//! A leg that is an ordinary WebRTC connection between the agent and
//! a peer on this machine or network: host candidates only, no STUN,
//! no TURN, nothing from coordination.

use std::any::Any;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc;
use tracing::{debug, warn};
use webrtc::api::interceptor_registry::{configure_nack, configure_rtcp_reports};
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::setting_engine::SettingEngine;
use webrtc::api::APIBuilder;
use webrtc::ice::mdns::MulticastDnsMode;
use webrtc::interceptor::registry::Registry;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use webrtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use webrtc::rtcp::payload_feedbacks::receiver_estimated_maximum_bitrate::ReceiverEstimatedMaximumBitrate;
use webrtc::rtp_transceiver::rtp_codec::{
    RTCRtpCodecParameters, RTCRtpHeaderExtensionCapability, RTPCodecType,
};
use webrtc::rtp_transceiver::rtp_receiver::RTCRtpReceiver;
use webrtc::rtp_transceiver::rtp_sender::RTCRtpSender;
use webrtc::rtp_transceiver::rtp_transceiver_direction::RTCRtpTransceiverDirection;
use webrtc::rtp_transceiver::RTCRtpTransceiverInit;
use webrtc::track::track_local::{TrackLocal, TrackLocalContext, TrackLocalWriter};
use webrtc::track::track_remote::TrackRemote;

use super::sdp::ABS_SEND_TIME_URI;
use super::{Codec, Feedback, Kind, Leg, LegEvent, LegStats, MediaError, MediaPacket};

/// Packets waiting for the link. A link that falls this far behind
/// loses packets rather than adding delay.
const EVENT_BACKLOG: usize = 512;
const GATHERING_TIMEOUT: Duration = Duration::from_secs(3);
/// Silence after which a leg's connection counts as disconnected, and
/// how much longer until it counts as failed and the leg closes.
const DISCONNECTED_AFTER: Duration = Duration::from_secs(5);
const FAILED_AFTER: Duration = Duration::from_secs(5);

/// One section of a leg's description, from the agent's side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionPlan {
    /// The agent sends to the peer.
    pub send: bool,
    /// The agent receives from the peer.
    pub recv: bool,
    pub codecs: Vec<Codec>,
}

/// The sections of a leg's description, indexed by [`Kind::index`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan(pub [Option<SectionPlan>; 2]);

#[derive(Default)]
struct Counters {
    packets_in: AtomicU64,
    bytes_in: AtomicU64,
    packets_out: AtomicU64,
    bytes_out: AtomicU64,
    key_frame_requests: AtomicU64,
    receive_estimate: AtomicU64,
}

struct Shared {
    events: mpsc::Sender<LegEvent>,
    /// SSRC of what the peer sends, per kind; 0 until its track shows up.
    remote_ssrc: [AtomicU32; 2],
    /// A key frame was asked for before the peer's video track showed up.
    key_frame_wanted: AtomicBool,
    counters: Counters,
    state: Mutex<RTCPeerConnectionState>,
    closed: AtomicBool,
}

pub struct LocalLeg {
    pc: Arc<RTCPeerConnection>,
    tracks: [Option<Arc<ForwardTrack>>; 2],
    shared: Arc<Shared>,
}

impl LocalLeg {
    /// Opens a leg by offering `plan` to a peer. Returns the offer;
    /// the peer's answer goes to [`LocalLeg::accept`].
    pub async fn offer(
        plan: &Plan,
    ) -> Result<(Arc<LocalLeg>, mpsc::Receiver<LegEvent>, String), MediaError> {
        let (leg, events) = Self::build(plan, true).await?;
        match leg.describe(None).await {
            Ok(sdp) => Ok((leg, events, sdp)),
            Err(e) => {
                leg.close().await;
                Err(e)
            }
        }
    }

    /// Opens a leg by answering a peer's offer according to `plan`.
    pub async fn answer(
        offer: &str,
        plan: &Plan,
    ) -> Result<(Arc<LocalLeg>, mpsc::Receiver<LegEvent>, String), MediaError> {
        let (leg, events) = Self::build(plan, false).await?;
        match leg.describe(Some((offer, plan))).await {
            Ok(sdp) => Ok((leg, events, sdp)),
            Err(e) => {
                leg.close().await;
                Err(e)
            }
        }
    }

    /// Takes the peer's answer to the leg's offer.
    pub async fn accept(&self, answer: &str) -> Result<(), MediaError> {
        let answer = RTCSessionDescription::answer(answer.to_string())
            .map_err(|e| MediaError::BadSdp(e.to_string()))?;
        self.pc
            .set_remote_description(answer)
            .await
            .map_err(|e| MediaError::BadSdp(e.to_string()))
    }

    async fn build(
        plan: &Plan,
        offering: bool,
    ) -> Result<(Arc<LocalLeg>, mpsc::Receiver<LegEvent>), MediaError> {
        let mut engine = MediaEngine::default();
        for section in plan.0.iter().flatten() {
            for codec in &section.codecs {
                engine.register_codec(codec.parameters(), codec.kind().into())?;
            }
        }
        // Receive-side bitrate estimation: the send-time stamp, and no
        // transport-wide feedback.
        engine.register_header_extension(
            RTCRtpHeaderExtensionCapability {
                uri: ABS_SEND_TIME_URI.to_owned(),
            },
            RTPCodecType::Video,
            None,
        )?;
        let registry = configure_rtcp_reports(configure_nack(Registry::new(), &mut engine));

        let mut settings = SettingEngine::default();
        // The mDNS responder never gives up on a dead socket; the peer's
        // `.local` candidates are learned from its own checks instead.
        settings.set_ice_multicast_dns_mode(MulticastDnsMode::Disabled);
        settings.set_include_loopback_candidate(true);
        // A peer that goes away without closing is noticed in
        // DISCONNECTED_AFTER + FAILED_AFTER.
        settings.set_ice_timeouts(Some(DISCONNECTED_AFTER), Some(FAILED_AFTER), None);
        let now = Some(Duration::ZERO);
        settings.set_host_acceptance_min_wait(now);
        settings.set_prflx_acceptance_min_wait(now);

        let api = APIBuilder::new()
            .with_media_engine(engine)
            .with_interceptor_registry(registry)
            .with_setting_engine(settings)
            .build();
        // No ICE servers: host candidates only.
        let pc = Arc::new(api.new_peer_connection(RTCConfiguration::default()).await?);

        let (events_tx, events_rx) = mpsc::channel(EVENT_BACKLOG);
        let shared = Arc::new(Shared {
            events: events_tx,
            remote_ssrc: [AtomicU32::new(0), AtomicU32::new(0)],
            key_frame_wanted: AtomicBool::new(false),
            counters: Counters::default(),
            state: Mutex::new(RTCPeerConnectionState::New),
            closed: AtomicBool::new(false),
        });

        let mut tracks: [Option<Arc<ForwardTrack>>; 2] = [None, None];
        let added = async {
            for kind in Kind::ALL {
                let Some(section) = &plan.0[kind.index()] else {
                    continue;
                };
                if section.send {
                    let track = Arc::new(ForwardTrack::new(kind, shared.clone()));
                    // Answering, the transceiver stays sendrecv until the
                    // offer is applied: a section of the offer is matched to
                    // a local transceiver by direction, and a send-only one
                    // would not match a section that also sends. `describe`
                    // sets the exact direction afterwards.
                    let transceiver = pc
                        .add_transceiver_from_track(
                            track.clone() as Arc<dyn TrackLocal + Send + Sync>,
                            Some(RTCRtpTransceiverInit {
                                direction: RTCRtpTransceiverDirection::Sendrecv,
                                send_encodings: vec![],
                            }),
                        )
                        .await?;
                    if offering && !section.recv {
                        transceiver
                            .set_direction(RTCRtpTransceiverDirection::Sendonly)
                            .await;
                    }
                    tokio::spawn(read_feedback(
                        kind,
                        transceiver.sender().await,
                        shared.clone(),
                    ));
                    tracks[kind.index()] = Some(track);
                } else if section.recv {
                    pc.add_transceiver_from_kind(
                        kind.into(),
                        Some(RTCRtpTransceiverInit {
                            direction: RTCRtpTransceiverDirection::Recvonly,
                            send_encodings: vec![],
                        }),
                    )
                    .await?;
                }
            }
            Ok::<(), webrtc::Error>(())
        }
        .await;
        if let Err(e) = added {
            let _ = pc.close().await;
            return Err(e.into());
        }

        let on_track = shared.clone();
        let weak = Arc::downgrade(&pc);
        pc.on_track(Box::new(
            move |track: Arc<TrackRemote>, receiver: Arc<RTCRtpReceiver>, _| {
                let shared = on_track.clone();
                let pc = weak.clone();
                Box::pin(async move {
                    if let Some(kind) = Kind::of(track.kind()) {
                        tokio::spawn(read_media(kind, track, receiver, shared, pc));
                    }
                })
            },
        ));

        let on_state = shared.clone();
        pc.on_peer_connection_state_change(Box::new(move |state: RTCPeerConnectionState| {
            let shared = on_state.clone();
            Box::pin(async move {
                *shared.state.lock().expect("state lock") = state;
                if matches!(
                    state,
                    RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
                ) {
                    let _ = shared.events.send(LegEvent::Closed).await;
                }
            })
        }));

        Ok((Arc::new(LocalLeg { pc, tracks, shared }), events_rx))
    }

    /// Sets the local description (an answer to `offer`, or an offer)
    /// and returns it once candidates are gathered: the peer gets no
    /// trickled candidates, so they have to be in the description.
    async fn describe(&self, offer: Option<(&str, &Plan)>) -> Result<String, MediaError> {
        let description = match offer {
            None => self.pc.create_offer(None).await?,
            Some((offer, plan)) => {
                let offer = RTCSessionDescription::offer(offer.to_string())
                    .map_err(|e| MediaError::BadSdp(e.to_string()))?;
                self.pc
                    .set_remote_description(offer)
                    .await
                    .map_err(|e| MediaError::BadSdp(e.to_string()))?;
                for transceiver in self.pc.get_transceivers().await {
                    let section =
                        Kind::of(transceiver.kind()).and_then(|k| plan.0[k.index()].as_ref());
                    let (send, recv) = section.map(|s| (s.send, s.recv)).unwrap_or((false, false));
                    transceiver
                        .set_direction(RTCRtpTransceiverDirection::from_send_recv(send, recv))
                        .await;
                }
                self.pc.create_answer(None).await?
            }
        };
        let mut gathered = self.pc.gathering_complete_promise().await;
        self.pc.set_local_description(description).await?;
        let _ = tokio::time::timeout(GATHERING_TIMEOUT, gathered.recv()).await;
        self.pc
            .local_description()
            .await
            .map(|d| without_transport_cc(&d.sdp))
            .ok_or_else(|| MediaError::Internal("no local description".into()))
    }
}

/// Drops `transport-cc` feedback lines from a description. An answer
/// echoes every feedback type the offer listed for a codec, including
/// this one the leg does not do; left in, the peer would wait for
/// transport-wide feedback instead of using the receiver's estimate.
fn without_transport_cc(sdp: &str) -> String {
    sdp.split_inclusive('\n')
        .filter(|line| {
            let line = line.trim_end();
            !(line.starts_with("a=rtcp-fb:") && line.ends_with(" transport-cc"))
        })
        .collect()
}

#[async_trait]
impl Leg for LocalLeg {
    async fn send(&self, packet: &MediaPacket) {
        if let Some(track) = &self.tracks[packet.kind.index()] {
            track.write(packet).await;
        }
    }

    async fn feedback(&self, kind: Kind, feedback: Feedback) {
        let media_ssrc = self.shared.remote_ssrc[kind.index()].load(Ordering::Relaxed);
        if media_ssrc == 0 {
            if feedback == Feedback::KeyFrame {
                self.shared.key_frame_wanted.store(true, Ordering::SeqCst);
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
        if let Err(e) = self.pc.write_rtcp(&[packet]).await {
            debug!(error = %e, "media: feedback not sent");
        }
    }

    async fn close(&self) {
        if self.shared.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Err(e) = self.pc.close().await {
            warn!(error = %e, "media: closing a local leg");
        }
    }

    fn stats(&self) -> LegStats {
        let c = &self.shared.counters;
        LegStats {
            leg: "local",
            state: self.shared.state.lock().expect("state lock").to_string(),
            packets_in: c.packets_in.load(Ordering::Relaxed),
            bytes_in: c.bytes_in.load(Ordering::Relaxed),
            packets_out: c.packets_out.load(Ordering::Relaxed),
            bytes_out: c.bytes_out.load(Ordering::Relaxed),
            key_frame_requests: c.key_frame_requests.load(Ordering::Relaxed),
            receive_estimate: c.receive_estimate.load(Ordering::Relaxed),
        }
    }
}

fn key_frame_request(media_ssrc: u32) -> Box<dyn webrtc::rtcp::packet::Packet + Send + Sync> {
    Box::new(PictureLossIndication {
        sender_ssrc: 0,
        media_ssrc,
    })
}

/// Reads what the peer sends on one track and hands it to the link.
async fn read_media(
    kind: Kind,
    track: Arc<TrackRemote>,
    receiver: Arc<RTCRtpReceiver>,
    shared: Arc<Shared>,
    pc: Weak<RTCPeerConnection>,
) {
    shared.remote_ssrc[kind.index()].store(track.ssrc(), Ordering::Relaxed);
    if kind == Kind::Video && shared.key_frame_wanted.swap(false, Ordering::SeqCst) {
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
        shared.counters.packets_in.fetch_add(1, Ordering::Relaxed);
        shared
            .counters
            .bytes_in
            .fetch_add(packet.payload.len() as u64, Ordering::Relaxed);
        let abs_send_time = abs_send_time_id.and_then(|id| packet.header.get_extension(id));
        // Dropped when the link is behind: late media is worth less
        // than none.
        let _ = shared.events.try_send(LegEvent::Media(MediaPacket {
            kind,
            codec,
            packet,
            abs_send_time,
        }));
    }
}

/// Reads the peer's RTCP about one track the agent sends it. Reading
/// is also what lets the leg answer retransmission requests.
async fn read_feedback(kind: Kind, sender: Arc<RTCRtpSender>, shared: Arc<Shared>) {
    while let Ok((packets, _)) = sender.read_rtcp().await {
        for packet in packets {
            let packet = packet.as_any();
            let feedback = if packet.is::<PictureLossIndication>()
                || packet.is::<FullIntraRequest>()
            {
                shared
                    .counters
                    .key_frame_requests
                    .fetch_add(1, Ordering::Relaxed);
                Feedback::KeyFrame
            } else if let Some(remb) = packet.downcast_ref::<ReceiverEstimatedMaximumBitrate>() {
                let bitrate = remb.bitrate as u64;
                shared
                    .counters
                    .receive_estimate
                    .store(bitrate, Ordering::Relaxed);
                Feedback::MaxBitrate(bitrate)
            } else {
                continue;
            };
            let _ = shared.events.try_send(LegEvent::Feedback(kind, feedback));
        }
    }
}

struct Bound {
    ssrc: u32,
    writer: Arc<dyn TrackLocalWriter + Send + Sync>,
    /// Payload type this leg negotiated for each codec.
    payload_types: Vec<(Codec, u8)>,
    abs_send_time_id: Option<u8>,
    context: TrackLocalContext,
}

/// The agent's sending track on a leg. Unlike a static track it is not
/// tied to one codec: each packet gets the payload type this leg
/// negotiated for the codec it arrived in.
struct ForwardTrack {
    kind: Kind,
    id: String,
    shared: Arc<Shared>,
    bound: RwLock<Option<Arc<Bound>>>,
}

impl ForwardTrack {
    fn new(kind: Kind, shared: Arc<Shared>) -> Self {
        Self {
            kind,
            id: match kind {
                Kind::Audio => "audio".to_owned(),
                Kind::Video => "video".to_owned(),
            },
            shared,
            bound: RwLock::new(None),
        }
    }

    async fn write(&self, media: &MediaPacket) {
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
        header.ssrc = bound.ssrc;
        header.payload_type = payload_type;
        header.csrc.clear();
        // The other leg's extension ids mean nothing here. Only the
        // send-time stamp crosses, under this leg's id.
        header.extension = false;
        header.extension_profile = 0;
        header.extensions.clear();
        header.extensions_padding = 0;
        if let (Some(id), Some(stamp)) = (bound.abs_send_time_id, &media.abs_send_time) {
            let _ = header.set_extension(id, stamp.clone());
        }

        if bound.writer.write_rtp(&packet).await.is_ok() {
            let c = &self.shared.counters;
            c.packets_out.fetch_add(1, Ordering::Relaxed);
            c.bytes_out
                .fetch_add(packet.payload.len() as u64, Ordering::Relaxed);
        }
    }
}

#[async_trait]
impl TrackLocal for ForwardTrack {
    async fn bind(&self, t: &TrackLocalContext) -> webrtc::error::Result<RTCRtpCodecParameters> {
        let payload_types: Vec<(Codec, u8)> = t
            .codec_parameters()
            .iter()
            .filter_map(|p| {
                Some((
                    Codec::from_capability(self.kind, &p.capability)?,
                    p.payload_type,
                ))
            })
            .collect();
        let first = t
            .codec_parameters()
            .iter()
            .find(|p| Codec::from_capability(self.kind, &p.capability).is_some())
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
        if self.kind == Kind::Video {
            let _ = self
                .shared
                .events
                .try_send(LegEvent::Feedback(Kind::Video, Feedback::KeyFrame));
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
        self.kind.into()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_cc_feedback_is_dropped_and_nothing_else() {
        let sdp = "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=rtcp-fb:96 goog-remb\r\n\
a=rtcp-fb:96 transport-cc\r\n\
a=rtcp-fb:96 nack pli\r\n\
a=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\r\n";
        let out = without_transport_cc(sdp);
        assert!(!out.contains("a=rtcp-fb:96 transport-cc"));
        assert_eq!(out.lines().count(), sdp.lines().count() - 1);
        assert!(out.contains("a=rtcp-fb:96 goog-remb\r\n"));
        assert!(out.contains("a=rtcp-fb:96 nack pli\r\n"));
        assert!(out.contains("a=extmap:3 "));
    }
}
