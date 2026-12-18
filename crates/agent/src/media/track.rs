//! One kind of media on a peer connection, both ways: the agent's
//! sending track, and the readers for what the peer sends and for its
//! feedback. A leg owns one port per kind.

use std::any::Any;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};

use async_trait::async_trait;
use tokio::sync::mpsc;
use webrtc::api::interceptor_registry::{configure_nack, configure_rtcp_reports};
use webrtc::api::media_engine::MediaEngine;
use webrtc::interceptor::registry::Registry;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use webrtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use webrtc::rtcp::payload_feedbacks::receiver_estimated_maximum_bitrate::ReceiverEstimatedMaximumBitrate;
use webrtc::rtp_transceiver::rtp_codec::{
    RTCRtpCodecParameters, RTCRtpHeaderExtensionCapability, RTPCodecType,
};
use webrtc::rtp_transceiver::rtp_receiver::RTCRtpReceiver;
use webrtc::rtp_transceiver::rtp_sender::RTCRtpSender;
use webrtc::track::track_local::{TrackLocal, TrackLocalContext, TrackLocalWriter};
use webrtc::track::track_remote::TrackRemote;

use super::sdp::ABS_SEND_TIME_URI;
use super::{Codec, Feedback, Kind, LegEvent, LegStats, MediaPacket};

/// Packets waiting for a link. A link that falls this far behind
/// loses packets rather than adding delay.
pub(super) const EVENT_BACKLOG: usize = 512;

/// Every codec the agent forwards, in the order it offers them.
pub const ALL_CODECS: [Codec; 4] = [
    Codec::Opus,
    Codec::Vp8,
    Codec::H264 {
        packetization_mode: 1,
    },
    Codec::H264 {
        packetization_mode: 0,
    },
];

/// Registers `codecs` and what forwarding needs around them: the
/// send-time header extension for receive-side bitrate estimation (and
/// no transport-wide feedback), retransmission, and RTCP reports.
pub fn configure(
    engine: &mut MediaEngine,
    codecs: impl IntoIterator<Item = Codec>,
) -> Result<Registry, webrtc::Error> {
    for codec in codecs {
        engine.register_codec(codec.parameters(), codec.kind().into())?;
    }
    engine.register_header_extension(
        RTCRtpHeaderExtensionCapability {
            uri: ABS_SEND_TIME_URI.to_owned(),
        },
        RTPCodecType::Video,
        None,
    )?;
    Ok(configure_rtcp_reports(configure_nack(
        Registry::new(),
        engine,
    )))
}

#[derive(Default)]
struct Counters {
    packets_in: AtomicU64,
    bytes_in: AtomicU64,
    packets_out: AtomicU64,
    bytes_out: AtomicU64,
    key_frame_requests: AtomicU64,
    receive_estimate: AtomicU64,
}

pub(super) struct Port {
    pub(super) kind: Kind,
    /// Where what the peer sends, and its feedback, goes. `None`:
    /// nowhere, it is dropped.
    events: RwLock<Option<mpsc::Sender<LegEvent>>>,
    /// SSRC of what the peer sends; 0 until its track shows up.
    remote_ssrc: AtomicU32,
    /// A key frame was asked for before the peer's video track showed up.
    key_frame_wanted: AtomicBool,
    counters: Counters,
}

impl Port {
    pub(super) fn new(kind: Kind, events: Option<mpsc::Sender<LegEvent>>) -> Arc<Port> {
        Arc::new(Port {
            kind,
            events: RwLock::new(events),
            remote_ssrc: AtomicU32::new(0),
            key_frame_wanted: AtomicBool::new(false),
            counters: Counters::default(),
        })
    }

    /// Points the port's events somewhere else, and starts its
    /// counters again: it now serves another link.
    pub(super) fn redirect(&self, events: Option<mpsc::Sender<LegEvent>>) {
        *self.events.write().expect("events lock") = events;
        let c = &self.counters;
        for counter in [
            &c.packets_in,
            &c.bytes_in,
            &c.packets_out,
            &c.bytes_out,
            &c.key_frame_requests,
            &c.receive_estimate,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }

    fn emit(&self, event: LegEvent) {
        if let Some(events) = self.events.read().expect("events lock").as_ref() {
            // Dropped when the link is behind: late media is worth
            // less than none.
            let _ = events.try_send(event);
        }
    }

    /// Tells the peer what the far receiver asked for.
    pub(super) async fn feedback(&self, pc: &RTCPeerConnection, feedback: Feedback) {
        let media_ssrc = self.remote_ssrc.load(Ordering::Relaxed);
        if media_ssrc == 0 {
            if feedback == Feedback::KeyFrame {
                self.key_frame_wanted.store(true, Ordering::SeqCst);
            }
            return;
        }
        let packet: Box<dyn webrtc::rtcp::packet::Packet + Send + Sync> = match feedback {
            Feedback::KeyFrame => key_frame_request(media_ssrc),
            Feedback::MaxBitrate(bitrate) => Box::new(ReceiverEstimatedMaximumBitrate {
                sender_ssrc: 0,
                bitrate: bitrate as f32,
                ssrcs: vec![media_ssrc],
            }),
        };
        let _ = pc.write_rtcp(&[packet]).await;
    }

    pub(super) fn add_to(&self, stats: &mut LegStats) {
        let c = &self.counters;
        stats.packets_in += c.packets_in.load(Ordering::Relaxed);
        stats.bytes_in += c.bytes_in.load(Ordering::Relaxed);
        stats.packets_out += c.packets_out.load(Ordering::Relaxed);
        stats.bytes_out += c.bytes_out.load(Ordering::Relaxed);
        stats.key_frame_requests += c.key_frame_requests.load(Ordering::Relaxed);
        stats.receive_estimate = stats
            .receive_estimate
            .max(c.receive_estimate.load(Ordering::Relaxed));
    }
}

fn key_frame_request(media_ssrc: u32) -> Box<dyn webrtc::rtcp::packet::Packet + Send + Sync> {
    Box::new(PictureLossIndication {
        sender_ssrc: 0,
        media_ssrc,
    })
}

/// Reads what the peer sends on one track and hands it to the port.
pub(super) async fn read_media(
    track: Arc<TrackRemote>,
    receiver: Arc<RTCRtpReceiver>,
    port: Arc<Port>,
    pc: Weak<RTCPeerConnection>,
) {
    let kind = port.kind;
    port.remote_ssrc.store(track.ssrc(), Ordering::Relaxed);
    if kind == Kind::Video && port.key_frame_wanted.swap(false, Ordering::SeqCst) {
        if let Some(pc) = pc.upgrade() {
            let _ = pc.write_rtcp(&[key_frame_request(track.ssrc())]).await;
        }
    }
    let abs_send_time_id = receiver
        .get_parameters()
        .await
        .header_extensions
        .iter()
        .find(|e| e.uri == ABS_SEND_TIME_URI)
        .and_then(|e| u8::try_from(e.id).ok());

    let mut current: Option<(u8, Option<Codec>)> = None;
    while let Ok((packet, _)) = track.read_rtp().await {
        let payload_type = packet.header.payload_type;
        let codec = match current {
            Some((pt, codec)) if pt == payload_type => codec,
            _ => {
                let codec = Codec::from_capability(kind, &track.codec().capability);
                current = Some((payload_type, codec));
                codec
            }
        };
        let Some(codec) = codec else {
            continue;
        };
        let c = &port.counters;
        c.packets_in.fetch_add(1, Ordering::Relaxed);
        c.bytes_in
            .fetch_add(packet.payload.len() as u64, Ordering::Relaxed);
        let abs_send_time = abs_send_time_id.and_then(|id| packet.header.get_extension(id));
        port.emit(LegEvent::Media(MediaPacket {
            kind,
            codec,
            packet,
            abs_send_time,
        }));
    }
}

/// Reads the peer's RTCP about the track the agent sends it. Reading
/// is also what lets retransmission requests be answered.
pub(super) async fn read_feedback(sender: Arc<RTCRtpSender>, port: Arc<Port>) {
    while let Ok((packets, _)) = sender.read_rtcp().await {
        for packet in packets {
            let packet = packet.as_any();
            let feedback = if packet.is::<PictureLossIndication>()
                || packet.is::<FullIntraRequest>()
            {
                port.counters
                    .key_frame_requests
                    .fetch_add(1, Ordering::Relaxed);
                Feedback::KeyFrame
            } else if let Some(remb) = packet.downcast_ref::<ReceiverEstimatedMaximumBitrate>() {
                let bitrate = remb.bitrate as u64;
                port.counters
                    .receive_estimate
                    .store(bitrate, Ordering::Relaxed);
                Feedback::MaxBitrate(bitrate)
            } else {
                continue;
            };
            port.emit(LegEvent::Feedback(port.kind, feedback));
        }
    }
}

struct Bound {
    ssrc: u32,
    writer: Arc<dyn TrackLocalWriter + Send + Sync>,
    /// Payload type this connection negotiated for each codec.
    payload_types: Vec<(Codec, u8)>,
    abs_send_time_id: Option<u8>,
    context: TrackLocalContext,
}

/// Keeps a track's sequence numbers and timestamps running on when
/// what feeds it changes.
#[derive(Default)]
struct Continuity {
    sequence_offset: u16,
    timestamp_offset: u32,
    last: Option<(u16, u32)>,
    /// The next packet starts a new source.
    rebase: bool,
}

impl Continuity {
    /// The sequence number and timestamp to send a packet with.
    fn apply(&mut self, kind: Kind, sequence_number: u16, timestamp: u32) -> (u16, u32) {
        if self.rebase {
            self.rebase = false;
            if let Some((last_sequence_number, last_timestamp)) = self.last {
                // A gap in time, so the receiver starts a new frame.
                let step = match kind {
                    Kind::Audio => 4800,
                    Kind::Video => 9000,
                };
                self.sequence_offset = last_sequence_number
                    .wrapping_add(1)
                    .wrapping_sub(sequence_number);
                self.timestamp_offset = last_timestamp.wrapping_add(step).wrapping_sub(timestamp);
            }
        }
        let out = (
            sequence_number.wrapping_add(self.sequence_offset),
            timestamp.wrapping_add(self.timestamp_offset),
        );
        self.last = Some(out);
        out
    }
}

/// The agent's sending track on a connection. Unlike a static track
/// it is not tied to one codec: each packet gets the payload type this
/// connection negotiated for the codec it arrived in.
pub(super) struct ForwardTrack {
    port: Arc<Port>,
    id: String,
    bound: RwLock<Option<Arc<Bound>>>,
    continuity: Mutex<Continuity>,
}

impl ForwardTrack {
    pub(super) fn new(port: Arc<Port>, id: String) -> Arc<Self> {
        Arc::new(Self {
            port,
            id,
            bound: RwLock::new(None),
            continuity: Mutex::new(Continuity::default()),
        })
    }

    /// What is written next comes from a different source: its
    /// numbering is shifted to follow on from the last packet sent.
    pub(super) fn new_source(&self) {
        self.continuity.lock().expect("continuity lock").rebase = true;
    }

    pub(super) async fn write(&self, media: &MediaPacket) {
        let Some(bound) = self.bound.read().expect("bound lock").clone() else {
            return;
        };
        if bound.context.paused().load(Ordering::SeqCst) {
            return;
        }
        let Some(payload_type) = bound
            .payload_types
            .iter()
            .find(|(codec, _)| *codec == media.codec)
            .map(|(_, pt)| *pt)
        else {
            return;
        };

        let mut packet = media.packet.clone();
        let header = &mut packet.header;
        (header.sequence_number, header.timestamp) = self
            .continuity
            .lock()
            .expect("continuity lock")
            .apply(self.port.kind, header.sequence_number, header.timestamp);
        header.ssrc = bound.ssrc;
        header.payload_type = payload_type;
        header.csrc.clear();
        // The other connection's extension ids mean nothing here. Only
        // the send-time stamp crosses, under this connection's id.
        header.extension = false;
        header.extension_profile = 0;
        header.extensions.clear();
        header.extensions_padding = 0;
        if let (Some(id), Some(stamp)) = (bound.abs_send_time_id, &media.abs_send_time) {
            let _ = header.set_extension(id, stamp.clone());
        }

        if bound.writer.write_rtp(&packet).await.is_ok() {
            let c = &self.port.counters;
            c.packets_out.fetch_add(1, Ordering::Relaxed);
            c.bytes_out
                .fetch_add(packet.payload.len() as u64, Ordering::Relaxed);
        }
    }
}

#[async_trait]
impl TrackLocal for ForwardTrack {
    async fn bind(&self, t: &TrackLocalContext) -> webrtc::error::Result<RTCRtpCodecParameters> {
        let kind = self.port.kind;
        let payload_types: Vec<(Codec, u8)> = t
            .codec_parameters()
            .iter()
            .filter_map(|p| Some((Codec::from_capability(kind, &p.capability)?, p.payload_type)))
            .collect();
        let first = t
            .codec_parameters()
            .iter()
            .find(|p| Codec::from_capability(kind, &p.capability).is_some())
            .cloned()
            .ok_or(webrtc::Error::ErrUnsupportedCodec)?;
        let abs_send_time_id = t
            .header_extensions()
            .iter()
            .find(|e| e.uri == ABS_SEND_TIME_URI)
            .and_then(|e| u8::try_from(e.id).ok());
        *self.bound.write().expect("bound lock") = Some(Arc::new(Bound {
            ssrc: t.ssrc(),
            writer: t.write_stream(),
            payload_types,
            abs_send_time_id,
            context: t.clone(),
        }));
        // The peer can decode from here on, and needs a key frame to start.
        if kind == Kind::Video {
            self.port
                .emit(LegEvent::Feedback(Kind::Video, Feedback::KeyFrame));
        }
        Ok(first)
    }

    async fn unbind(&self, _t: &TrackLocalContext) -> webrtc::error::Result<()> {
        *self.bound.write().expect("bound lock") = None;
        Ok(())
    }

    fn id(&self) -> &str {
        &self.id
    }

    fn rid(&self) -> Option<&str> {
        None
    }

    fn stream_id(&self) -> &str {
        "p2claw"
    }

    fn kind(&self) -> RTPCodecType {
        self.port.kind.into()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbering_follows_on_when_the_source_changes() {
        let mut c = Continuity::default();
        assert_eq!(c.apply(Kind::Video, 65534, 1000), (65534, 1000));
        assert_eq!(c.apply(Kind::Video, 65535, 4000), (65535, 4000));
        // A new source, starting anywhere, continues the old numbering
        // across the sequence-number wrap.
        c.rebase = true;
        assert_eq!(c.apply(Kind::Video, 7, 500_000), (0, 13000));
        assert_eq!(c.apply(Kind::Video, 8, 503_000), (1, 16000));
        // Asking again before anything was sent changes nothing.
        let mut fresh = Continuity {
            rebase: true,
            ..Default::default()
        };
        assert_eq!(fresh.apply(Kind::Audio, 5, 50), (5, 50));
    }
}
