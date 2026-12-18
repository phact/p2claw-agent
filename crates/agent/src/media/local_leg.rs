//! A leg that is an ordinary WebRTC connection between the agent and
//! a peer on this machine or network: host candidates only, no STUN,
//! no TURN, nothing from coordination.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc;
use tracing::warn;
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::setting_engine::SettingEngine;
use webrtc::api::APIBuilder;
use webrtc::ice::mdns::MulticastDnsMode;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::rtp_transceiver::rtp_receiver::RTCRtpReceiver;
use webrtc::rtp_transceiver::rtp_transceiver_direction::RTCRtpTransceiverDirection;
use webrtc::rtp_transceiver::RTCRtpTransceiverInit;
use webrtc::track::track_local::TrackLocal;
use webrtc::track::track_remote::TrackRemote;

use super::track::{self, ForwardTrack, Port, EVENT_BACKLOG};
use super::{Codec, Feedback, Kind, Leg, LegEvent, LegStats, MediaError, MediaPacket};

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

/// One kind on the leg: its port, and the track when the agent sends.
type Sides = (Arc<Port>, Option<Arc<ForwardTrack>>);

pub struct LocalLeg {
    pc: Arc<RTCPeerConnection>,
    ports: [Option<Sides>; 2],
    state: Arc<Mutex<RTCPeerConnectionState>>,
    closed: AtomicBool,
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

    /// Whether the connection to the peer is up.
    pub fn connected(&self) -> bool {
        *self.state.lock().expect("state lock") == RTCPeerConnectionState::Connected
    }

    async fn build(
        plan: &Plan,
        offering: bool,
    ) -> Result<(Arc<LocalLeg>, mpsc::Receiver<LegEvent>), MediaError> {
        let mut engine = MediaEngine::default();
        let codecs: Vec<Codec> = plan
            .0
            .iter()
            .flatten()
            .flat_map(|s| s.codecs.iter().copied())
            .collect();
        let registry = track::configure(&mut engine, codecs)?;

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
        let mut ports: [Option<Sides>; 2] = [None, None];
        let added = async {
            for kind in Kind::ALL {
                let Some(section) = &plan.0[kind.index()] else {
                    continue;
                };
                let port = Port::new(kind, Some(events_tx.clone()));
                if section.send {
                    let track = ForwardTrack::new(port.clone(), kind.as_str().to_owned());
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
                    tokio::spawn(track::read_feedback(
                        transceiver.sender().await,
                        port.clone(),
                    ));
                    ports[kind.index()] = Some((port, Some(track)));
                } else if section.recv {
                    pc.add_transceiver_from_kind(
                        kind.into(),
                        Some(RTCRtpTransceiverInit {
                            direction: RTCRtpTransceiverDirection::Recvonly,
                            send_encodings: vec![],
                        }),
                    )
                    .await?;
                    ports[kind.index()] = Some((port, None));
                }
            }
            Ok::<(), webrtc::Error>(())
        }
        .await;
        if let Err(e) = added {
            let _ = pc.close().await;
            return Err(e.into());
        }

        let receiving: [Option<Arc<Port>>; 2] =
            [0, 1].map(|i| ports[i].as_ref().map(|(port, _)| port.clone()));
        let weak = Arc::downgrade(&pc);
        pc.on_track(Box::new(
            move |track: Arc<TrackRemote>, receiver: Arc<RTCRtpReceiver>, _| {
                let port = Kind::of(track.kind()).and_then(|k| receiving[k.index()].clone());
                let pc = weak.clone();
                Box::pin(async move {
                    if let Some(port) = port {
                        tokio::spawn(track::read_media(track, receiver, port, pc));
                    }
                })
            },
        ));

        let state = Arc::new(Mutex::new(RTCPeerConnectionState::New));
        let on_state = (state.clone(), events_tx.clone());
        pc.on_peer_connection_state_change(Box::new(move |new: RTCPeerConnectionState| {
            let (state, events) = on_state.clone();
            Box::pin(async move {
                *state.lock().expect("state lock") = new;
                if matches!(
                    new,
                    RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
                ) {
                    let _ = events.send(LegEvent::Closed).await;
                }
            })
        }));

        Ok((
            Arc::new(LocalLeg {
                pc,
                ports,
                state,
                closed: AtomicBool::new(false),
            }),
            events_rx,
        ))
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
        if let Some((_, Some(track))) = &self.ports[packet.kind.index()] {
            track.write(packet).await;
        }
    }

    async fn feedback(&self, kind: Kind, feedback: Feedback) {
        if let Some((port, _)) = &self.ports[kind.index()] {
            port.feedback(&self.pc, feedback).await;
        }
    }

    async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Err(e) = self.pc.close().await {
            warn!(error = %e, "media: closing a local leg");
        }
    }

    fn stats(&self) -> LegStats {
        let mut stats = LegStats {
            leg: "local",
            state: self.state.lock().expect("state lock").to_string(),
            ..Default::default()
        };
        for (port, _) in self.ports.iter().flatten() {
            port.add_to(&mut stats);
        }
        stats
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
