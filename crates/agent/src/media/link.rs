//! Forwarding between the two legs of a link.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{Feedback, Kind, Leg, LegEvent};

/// At most this often is a key-frame request passed on, per track.
const KEY_FRAME_INTERVAL: Duration = Duration::from_secs(1);
/// How often a sender is told its bitrate limit.
const BITRATE_INTERVAL: Duration = Duration::from_secs(1);
/// A receiver's estimate older than this no longer counts.
const ESTIMATE_TTL: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy)]
pub struct LinkConfig {
    /// Bits per second a video sender is held to.
    pub max_video_bitrate: u64,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            max_video_bitrate: 1_500_000,
        }
    }
}

/// Feedback state for media flowing towards one leg's peer.
#[derive(Default)]
struct Receiver {
    last_key_frame: [Option<Instant>; 2],
    estimate: Option<(u64, Instant)>,
}

impl Receiver {
    /// The limit to give the sender: the receiver's estimate while it
    /// is fresh, never above the cap.
    fn limit(&self, cap: u64) -> u64 {
        match self.estimate {
            Some((bitrate, at)) if at.elapsed() < ESTIMATE_TTL => bitrate.min(cap),
            _ => cap,
        }
    }
}

/// Forwards media and feedback between two legs until either closes,
/// then closes both and calls `on_end`.
pub fn spawn(
    first: (Arc<dyn Leg>, mpsc::Receiver<LegEvent>),
    second: (Arc<dyn Leg>, mpsc::Receiver<LegEvent>),
    config: LinkConfig,
    on_end: impl FnOnce() + Send + 'static,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let (first, mut first_events) = first;
        let (second, mut second_events) = second;
        let legs = [first, second];
        // receivers[i] is the peer of legs[i], as a receiver of what
        // the other leg's peer sends.
        let mut receivers = [Receiver::default(), Receiver::default()];
        let mut tick = tokio::time::interval(BITRATE_INTERVAL);

        loop {
            let (from, event) = tokio::select! {
                e = first_events.recv() => (0, e),
                e = second_events.recv() => (1, e),
                _ = tick.tick() => {
                    for (i, receiver) in receivers.iter().enumerate() {
                        let limit = receiver.limit(config.max_video_bitrate);
                        legs[1 - i].feedback(Kind::Video, Feedback::MaxBitrate(limit)).await;
                    }
                    continue;
                }
            };
            let to = 1 - from;
            match event {
                Some(LegEvent::Media(packet)) => legs[to].send(&packet).await,
                Some(LegEvent::Feedback(kind, Feedback::KeyFrame)) => {
                    let last = &mut receivers[from].last_key_frame[kind.index()];
                    if last.is_none_or(|at| at.elapsed() >= KEY_FRAME_INTERVAL) {
                        *last = Some(Instant::now());
                        legs[to].feedback(kind, Feedback::KeyFrame).await;
                    }
                }
                Some(LegEvent::Feedback(kind, Feedback::MaxBitrate(bitrate))) => {
                    receivers[from].estimate = Some((bitrate, Instant::now()));
                    let limit = receivers[from].limit(config.max_video_bitrate);
                    legs[to].feedback(kind, Feedback::MaxBitrate(limit)).await;
                }
                Some(LegEvent::Closed) | None => break,
            }
        }

        for leg in &legs {
            leg.close().await;
        }
        on_end();
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::super::{Codec, LegStats, MediaPacket};
    use super::*;

    #[derive(Default)]
    struct Recorder {
        packets: Mutex<Vec<u16>>,
        feedback: Mutex<Vec<(Kind, Feedback)>>,
        closed: Mutex<bool>,
    }

    #[async_trait]
    impl Leg for Recorder {
        async fn send(&self, packet: &MediaPacket) {
            self.packets
                .lock()
                .unwrap()
                .push(packet.packet.header.sequence_number);
        }
        async fn feedback(&self, kind: Kind, feedback: Feedback) {
            self.feedback.lock().unwrap().push((kind, feedback));
        }
        async fn close(&self) {
            *self.closed.lock().unwrap() = true;
        }
        fn stats(&self) -> LegStats {
            LegStats::default()
        }
    }

    fn media(sequence_number: u16) -> LegEvent {
        let mut packet = webrtc::rtp::packet::Packet::default();
        packet.header.sequence_number = sequence_number;
        LegEvent::Media(MediaPacket {
            kind: Kind::Video,
            codec: Codec::Vp8,
            packet,
            abs_send_time: None,
        })
    }

    struct Fixture {
        legs: [Arc<Recorder>; 2],
        events: [mpsc::Sender<LegEvent>; 2],
        task: JoinHandle<()>,
        ended: Arc<Mutex<bool>>,
    }

    fn fixture() -> Fixture {
        let legs = [Arc::new(Recorder::default()), Arc::new(Recorder::default())];
        let (tx0, rx0) = mpsc::channel(64);
        let (tx1, rx1) = mpsc::channel(64);
        let ended = Arc::new(Mutex::new(false));
        let flag = ended.clone();
        let task = spawn(
            (legs[0].clone(), rx0),
            (legs[1].clone(), rx1),
            LinkConfig {
                max_video_bitrate: 1_000_000,
            },
            move || *flag.lock().unwrap() = true,
        );
        Fixture {
            legs,
            events: [tx0, tx1],
            task,
            ended,
        }
    }

    async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    fn bitrates(leg: &Recorder) -> Vec<u64> {
        leg.feedback
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(_, f)| match f {
                Feedback::MaxBitrate(b) => Some(*b),
                _ => None,
            })
            .collect()
    }

    fn key_frames(leg: &Recorder) -> usize {
        leg.feedback
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, f)| *f == Feedback::KeyFrame)
            .count()
    }

    #[tokio::test(start_paused = true)]
    async fn media_crosses_to_the_other_leg_only() {
        let f = fixture();
        f.events[0].send(media(1)).await.unwrap();
        f.events[0].send(media(2)).await.unwrap();
        f.events[1].send(media(9)).await.unwrap();
        settle().await;
        assert_eq!(*f.legs[1].packets.lock().unwrap(), vec![1, 2]);
        assert_eq!(*f.legs[0].packets.lock().unwrap(), vec![9]);
    }

    #[tokio::test(start_paused = true)]
    async fn key_frame_requests_are_passed_on_once_a_second_per_track() {
        let f = fixture();
        let ask = |kind| LegEvent::Feedback(kind, Feedback::KeyFrame);
        for _ in 0..5 {
            f.events[1].send(ask(Kind::Video)).await.unwrap();
        }
        settle().await;
        assert_eq!(key_frames(&f.legs[0]), 1, "burst collapses to one");
        assert_eq!(key_frames(&f.legs[1]), 0, "never back to the asker");

        tokio::time::advance(Duration::from_millis(1100)).await;
        f.events[1].send(ask(Kind::Video)).await.unwrap();
        settle().await;
        assert_eq!(key_frames(&f.legs[0]), 2);

        // The other direction has its own allowance.
        f.events[0].send(ask(Kind::Video)).await.unwrap();
        settle().await;
        assert_eq!(key_frames(&f.legs[1]), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_receivers_estimate_reaches_the_sender_lowered_to_the_cap() {
        let f = fixture();
        let estimate = |b| LegEvent::Feedback(Kind::Video, Feedback::MaxBitrate(b));
        f.events[1].send(estimate(400_000)).await.unwrap();
        settle().await;
        assert_eq!(bitrates(&f.legs[0]).last(), Some(&400_000));

        f.events[1].send(estimate(9_000_000)).await.unwrap();
        settle().await;
        assert_eq!(bitrates(&f.legs[0]).last(), Some(&1_000_000));
    }

    #[tokio::test(start_paused = true)]
    async fn with_no_fresh_estimate_the_sender_is_held_to_the_cap() {
        let f = fixture();
        settle().await;
        assert_eq!(bitrates(&f.legs[0]).last(), Some(&1_000_000));

        f.events[1]
            .send(LegEvent::Feedback(
                Kind::Video,
                Feedback::MaxBitrate(200_000),
            ))
            .await
            .unwrap();
        settle().await;
        tokio::time::advance(Duration::from_millis(1100)).await;
        settle().await;
        assert_eq!(
            bitrates(&f.legs[0]).last(),
            Some(&200_000),
            "repeated while fresh"
        );

        tokio::time::advance(Duration::from_secs(4)).await;
        settle().await;
        assert_eq!(
            bitrates(&f.legs[0]).last(),
            Some(&1_000_000),
            "back to the cap once stale"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn one_leg_closing_closes_both_and_ends_the_link() {
        let f = fixture();
        f.events[0].send(LegEvent::Closed).await.unwrap();
        f.task.await.unwrap();
        assert!(*f.legs[0].closed.lock().unwrap());
        assert!(*f.legs[1].closed.lock().unwrap());
        assert!(*f.ended.lock().unwrap());
    }
}
