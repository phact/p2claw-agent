//! Real-time audio and video for apps exposed with `--media`.
//!
//! The agent joins two WebRTC peers by standing between them: it
//! answers one, offers to the other, and forwards RTP between the two
//! connections without decoding it. Each connection to a peer is a
//! [`Leg`]; a [`link`] forwards between two legs. Forwarding is written
//! against the trait, so a leg need not be a peer connection.
//!
//! This module has the one kind of leg that exists so far, the
//! [`local_leg`]: an ordinary WebRTC connection to a peer on this
//! machine or network, on host candidates only.

pub mod link;
pub mod local_leg;
pub mod sdp;
pub mod session;
pub mod track;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use serde::Serialize;
use thiserror::Error;
use tokio::sync::mpsc;
use webrtc::api::media_engine::{MIME_TYPE_H264, MIME_TYPE_OPUS, MIME_TYPE_VP8};
use webrtc::rtp_transceiver::rtp_codec::{
    RTCRtpCodecCapability, RTCRtpCodecParameters, RTPCodecType,
};
use webrtc::rtp_transceiver::RTCPFeedback;

use self::link::LinkConfig;
use self::local_leg::{LocalLeg, Plan, SectionPlan};
use self::sdp::{Description, Origin, SectionKind, Tag};
use self::session::{Kinds, Record, SessionMedia};
use webrtc::peer_connection::RTCPeerConnection;

/// Endpoints one route may have at a time.
pub const MAX_ENDPOINTS_PER_ROUTE: usize = 16;
/// Endpoints the agent holds at a time, over all routes.
pub const MAX_ENDPOINTS: usize = 64;
/// How long an offer waits for its answer before the endpoint is dropped.
pub const PENDING_TTL: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Audio,
    Video,
}

impl Kind {
    pub const ALL: [Kind; 2] = [Kind::Audio, Kind::Video];

    pub fn index(self) -> usize {
        match self {
            Kind::Audio => 0,
            Kind::Video => 1,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Audio => "audio",
            Kind::Video => "video",
        }
    }

    pub fn of(kind: RTPCodecType) -> Option<Kind> {
        match kind {
            RTPCodecType::Audio => Some(Kind::Audio),
            RTPCodecType::Video => Some(Kind::Video),
            _ => None,
        }
    }
}

impl From<Kind> for RTPCodecType {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Audio => RTPCodecType::Audio,
            Kind::Video => RTPCodecType::Video,
        }
    }
}

/// A codec the agent forwards, identified the same way on every leg
/// whatever payload type each leg negotiated for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Codec {
    Opus,
    Vp8,
    /// Constrained baseline.
    H264 {
        packetization_mode: u8,
    },
}

impl Codec {
    pub fn kind(self) -> Kind {
        match self {
            Codec::Opus => Kind::Audio,
            Codec::Vp8 | Codec::H264 { .. } => Kind::Video,
        }
    }

    /// The codec an `a=rtpmap` name and its `a=fmtp` parameters
    /// describe, or `None` for one the agent does not forward.
    pub fn from_sdp(kind: Kind, name: &str, fmtp: &str) -> Option<Codec> {
        match kind {
            Kind::Audio if name.eq_ignore_ascii_case("opus") => Some(Codec::Opus),
            Kind::Video if name.eq_ignore_ascii_case("VP8") => Some(Codec::Vp8),
            Kind::Video if name.eq_ignore_ascii_case("H264") => {
                let param = |key: &str| {
                    fmtp.split(';').find_map(|p| {
                        let (k, v) = p.trim().split_once('=')?;
                        k.eq_ignore_ascii_case(key).then(|| v.trim())
                    })
                };
                // profile_idc 0x42 with constraint_set1: constrained baseline.
                let profile = param("profile-level-id")?;
                let idc = u8::from_str_radix(profile.get(0..2)?, 16).ok()?;
                let constraints = u8::from_str_radix(profile.get(2..4)?, 16).ok()?;
                if idc != 0x42 || constraints & 0x40 == 0 {
                    return None;
                }
                let packetization_mode = match param("packetization-mode") {
                    None | Some("0") => 0,
                    Some("1") => 1,
                    Some(_) => return None,
                };
                Some(Codec::H264 { packetization_mode })
            }
            _ => None,
        }
    }

    pub fn from_capability(kind: Kind, capability: &RTCRtpCodecCapability) -> Option<Codec> {
        let name = capability.mime_type.split('/').nth(1)?;
        Codec::from_sdp(kind, name, &capability.sdp_fmtp_line)
    }

    /// What the agent registers for this codec on a leg. The payload
    /// type is the one it offers; answering, it takes the offerer's.
    pub fn parameters(self) -> RTCRtpCodecParameters {
        let video_feedback = || {
            vec![
                RTCPFeedback {
                    typ: "goog-remb".to_owned(),
                    parameter: String::new(),
                },
                RTCPFeedback {
                    typ: "ccm".to_owned(),
                    parameter: "fir".to_owned(),
                },
            ]
        };
        let (mime_type, clock_rate, channels, sdp_fmtp_line, rtcp_feedback, payload_type) =
            match self {
                Codec::Opus => (
                    MIME_TYPE_OPUS,
                    48000,
                    2,
                    "minptime=10;useinbandfec=1".to_owned(),
                    vec![],
                    111,
                ),
                Codec::Vp8 => (MIME_TYPE_VP8, 90000, 0, String::new(), video_feedback(), 96),
                Codec::H264 { packetization_mode } => (
                    MIME_TYPE_H264,
                    90000,
                    0,
                    format!(
                        "level-asymmetry-allowed=1;packetization-mode={packetization_mode};\
                         profile-level-id=42e01f"
                    ),
                    video_feedback(),
                    if packetization_mode == 1 { 102 } else { 104 },
                ),
            };
        RTCRtpCodecParameters {
            capability: RTCRtpCodecCapability {
                mime_type: mime_type.to_owned(),
                clock_rate,
                channels,
                sdp_fmtp_line,
                rtcp_feedback,
            },
            payload_type,
            ..Default::default()
        }
    }
}

/// One RTP packet between legs. The header's payload type, SSRC and
/// extensions are the receiving leg's; the sending leg replaces them
/// with its own.
#[derive(Debug, Clone)]
pub struct MediaPacket {
    pub kind: Kind,
    pub codec: Codec,
    pub packet: webrtc::rtp::packet::Packet,
    /// The sender's abs-send-time stamp, carried across unchanged so
    /// the far receiver's bitrate estimate covers the whole path.
    pub abs_send_time: Option<Bytes>,
}

/// What a receiver asks of a sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feedback {
    KeyFrame,
    /// Bits per second.
    MaxBitrate(u64),
}

#[derive(Debug)]
pub enum LegEvent {
    /// A packet the leg's peer sent.
    Media(MediaPacket),
    /// Feedback from the leg's peer about what it receives.
    Feedback(Kind, Feedback),
    Closed,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LegStats {
    /// `local` or `session`.
    pub leg: &'static str,
    pub state: String,
    pub packets_in: u64,
    pub bytes_in: u64,
    pub packets_out: u64,
    pub bytes_out: u64,
    /// Key frames the leg's peer has asked for.
    pub key_frame_requests: u64,
    /// The peer's latest estimate of the video bitrate it can
    /// receive, in bits per second. 0 until it sends one.
    pub receive_estimate: u64,
}

/// The path between one peer and the agent.
#[async_trait]
pub trait Leg: Send + Sync + 'static {
    /// Sends a packet to the leg's peer.
    async fn send(&self, packet: &MediaPacket);
    /// Tells the leg's peer what the far receiver asked for.
    async fn feedback(&self, kind: Kind, feedback: Feedback);
    async fn close(&self);
    fn stats(&self) -> LegStats;
}

#[derive(Debug, Error)]
pub enum MediaError {
    #[error("bad session description: {0}")]
    BadSdp(String),
    #[error("not supported: {0}")]
    Unsupported(&'static str),
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    #[error("the description is not one this box is waiting for")]
    Refused,
    #[error("no such endpoint")]
    NotFound,
    #[error("the endpoint's offer is already answered")]
    AlreadyAnswered,
    #[error("too many media endpoints")]
    Limit,
    #[error("{0}")]
    Internal(String),
}

impl From<webrtc::Error> for MediaError {
    fn from(e: webrtc::Error) -> Self {
        MediaError::Internal(e.to_string())
    }
}

/// An agent-written description and the endpoint it belongs to.
#[derive(Debug, Clone, Serialize)]
pub struct Described {
    pub endpoint: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub sdp: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointInfo {
    pub endpoint: String,
    pub route: String,
    /// `pending` until the offer is answered, then `linked`. A
    /// session's endpoint is `open` until it is linked.
    pub state: &'static str,
    pub age_secs: u64,
    pub legs: Vec<LegStats>,
}

enum State {
    /// The agent's offer is out; the peer that made the original
    /// offer waits for its answer.
    Pending(Box<Pending>),
    Linked([Arc<dyn Leg>; 2]),
}

struct Pending {
    /// The original offer, answered once the agent's own is.
    offer_sdp: String,
    offer: Description,
    leg: Arc<LocalLeg>,
    events: mpsc::Receiver<LegEvent>,
}

struct Entry {
    route: String,
    created: Instant,
    state: State,
}

type Endpoints = Mutex<HashMap<String, Entry>>;

/// The agent's media endpoints.
///
/// With an ordinary WebRTC peer on each side, one endpoint id names
/// the pair: [`Media::offer`] takes the first peer's offer and returns
/// the agent's offer for the second; [`Media::answer`] takes the
/// second peer's answer and returns the agent's answer for the first.
#[derive(Clone)]
pub struct Media {
    peer_id: String,
    config: LinkConfig,
    endpoints: Arc<Endpoints>,
    /// Descriptions session endpoints wrote and nobody has taken, by
    /// the writing endpoint's id.
    records: Arc<Mutex<HashMap<String, Record>>>,
    sessions: Arc<Mutex<Vec<Weak<SessionMedia>>>>,
}

impl Media {
    pub fn new(peer_id: String) -> Self {
        Self::with_config(peer_id, LinkConfig::default())
    }

    pub fn with_config(peer_id: String, config: LinkConfig) -> Self {
        Self {
            peer_id,
            config,
            endpoints: Arc::new(Mutex::new(HashMap::new())),
            records: Arc::default(),
            sessions: Arc::default(),
        }
    }

    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    pub(crate) fn config(&self) -> LinkConfig {
        self.config
    }

    /// Media for a visitor's session, on the session's own peer
    /// connection (built with [`session::configure`]).
    pub fn session(&self, pc: Arc<RTCPeerConnection>) -> Arc<SessionMedia> {
        let session = SessionMedia::new(self.clone(), pc);
        let mut sessions = self.sessions.lock().expect("sessions lock");
        sessions.retain(|s| s.strong_count() > 0);
        sessions.push(Arc::downgrade(&session));
        session
    }

    fn record(&self, endpoint: &str, record: Record) {
        self.records
            .lock()
            .expect("records lock")
            .insert(endpoint.to_owned(), record);
    }

    fn forget(&self, endpoint: &str) {
        self.records.lock().expect("records lock").remove(endpoint);
    }

    /// Takes the offer a tag names, once: what its endpoint does with
    /// each kind. Refused if there is none, it was taken, or the
    /// secret is wrong.
    fn take_offer(&self, tag: &Tag) -> Result<Kinds, MediaError> {
        let mut records = self.records.lock().expect("records lock");
        match records.get(&tag.endpoint) {
            Some(Record::Offer { secret, .. }) if same(secret, &tag.secret) => {}
            _ => return Err(MediaError::Refused),
        }
        match records.remove(&tag.endpoint) {
            Some(Record::Offer { kinds, .. }) => Ok(kinds),
            _ => Err(MediaError::Refused),
        }
    }

    /// Takes the answer a tag names, once, if it answers `offerer`'s
    /// offer: the answering endpoint's leg.
    #[allow(clippy::type_complexity)]
    fn take_answer(
        &self,
        tag: &Tag,
        offerer: &str,
    ) -> Result<
        (
            Arc<dyn Leg>,
            mpsc::Receiver<LegEvent>,
            mpsc::Sender<LegEvent>,
            Box<dyn FnOnce() + Send>,
        ),
        MediaError,
    > {
        let mut records = self.records.lock().expect("records lock");
        match records.get(&tag.endpoint) {
            Some(Record::Answer { secret, to, .. })
                if same(secret, &tag.secret) && to == offerer => {}
            _ => return Err(MediaError::Refused),
        }
        match records.remove(&tag.endpoint) {
            Some(Record::Answer {
                leg,
                events,
                nudge,
                linked,
                ..
            }) => Ok((leg, events, nudge, linked)),
            _ => Err(MediaError::Refused),
        }
    }

    fn tag(&self, endpoint: &str) -> Tag {
        Tag {
            peer_id: self.peer_id.clone(),
            endpoint: endpoint.to_string(),
            secret: hex::encode(rand::random::<[u8; 16]>()),
        }
    }

    /// Parses a description that has to come from an ordinary peer.
    fn native(&self, sdp: &str) -> Result<Description, MediaError> {
        let description = Description::parse(sdp)?;
        match description.origin(&self.peer_id) {
            Origin::Native => Ok(description),
            Origin::Own(_) => Err(MediaError::Unsupported("linking two endpoints of this box")),
            Origin::Other(_) => Err(MediaError::Unsupported(
                "linking to an endpoint on another box",
            )),
        }
    }

    fn has_room(&self, route: &str) -> bool {
        let endpoints = self.endpoints.lock().expect("endpoints lock");
        endpoints.len() < MAX_ENDPOINTS
            && endpoints.values().filter(|e| e.route == route).count() < MAX_ENDPOINTS_PER_ROUTE
    }

    /// Takes a peer's offer and returns the agent's own offer, for
    /// the app to relay to the other peer.
    pub async fn offer(&self, route: &str, sdp: &str) -> Result<Described, MediaError> {
        let offer = self.native(sdp)?;
        let plan = offered_plan(&offer)?;
        if !self.has_room(route) {
            return Err(MediaError::Limit);
        }

        let (leg, events, own_offer) = LocalLeg::offer(&plan).await?;
        if !self.has_room(route) {
            leg.close().await;
            return Err(MediaError::Limit);
        }
        let endpoint = format!("ep_{}", ulid::Ulid::new());
        self.endpoints.lock().expect("endpoints lock").insert(
            endpoint.clone(),
            Entry {
                route: route.to_string(),
                created: Instant::now(),
                state: State::Pending(Box::new(Pending {
                    offer_sdp: sdp.to_string(),
                    offer,
                    leg,
                    events,
                })),
            },
        );

        let endpoints = Arc::downgrade(&self.endpoints);
        let id = endpoint.clone();
        tokio::spawn(async move {
            tokio::time::sleep(PENDING_TTL).await;
            let Some(endpoints) = endpoints.upgrade() else {
                return;
            };
            let expired = {
                let mut endpoints = endpoints.lock().expect("endpoints lock");
                match endpoints.get(&id).map(|e| &e.state) {
                    Some(State::Pending(_)) => endpoints.remove(&id),
                    _ => None,
                }
            };
            if let Some(Entry {
                state: State::Pending(pending),
                ..
            }) = expired
            {
                pending.leg.close().await;
            }
        });

        Ok(Described {
            sdp: sdp::tagged(&own_offer, &self.tag(&endpoint)),
            endpoint,
            kind: "offer",
        })
    }

    /// Takes the second peer's answer to the agent's offer, links the
    /// two peers, and returns the agent's answer for the first.
    pub async fn answer(&self, endpoint: &str, sdp: &str) -> Result<Described, MediaError> {
        let answer = self.native(sdp)?;
        let entry = {
            let mut endpoints = self.endpoints.lock().expect("endpoints lock");
            match endpoints.get(endpoint).map(|e| &e.state) {
                None => return Err(MediaError::NotFound),
                Some(State::Linked(_)) => return Err(MediaError::AlreadyAnswered),
                Some(State::Pending(_)) => endpoints.remove(endpoint).expect("present"),
            }
        };
        let State::Pending(pending) = entry.state else {
            unreachable!("checked under the lock");
        };
        let Pending {
            offer_sdp,
            offer,
            leg: second,
            events: second_events,
        } = *pending;

        let first = async {
            second.accept(sdp).await?;
            let plan = answering_plan(&offer, &answer)?;
            LocalLeg::answer(&offer_sdp, &plan).await
        }
        .await;
        let (first, first_events, own_answer) = match first {
            Ok(v) => v,
            Err(e) => {
                second.close().await;
                return Err(e);
            }
        };

        let legs: [Arc<dyn Leg>; 2] = [first, second];
        self.endpoints.lock().expect("endpoints lock").insert(
            endpoint.to_string(),
            Entry {
                route: entry.route,
                created: entry.created,
                state: State::Linked(legs.clone()),
            },
        );
        let endpoints: Weak<Endpoints> = Arc::downgrade(&self.endpoints);
        let id = endpoint.to_string();
        let [first, second] = legs;
        link::spawn(
            (first, first_events),
            (second, second_events),
            self.config,
            move || {
                if let Some(endpoints) = endpoints.upgrade() {
                    endpoints.lock().expect("endpoints lock").remove(&id);
                }
            },
        );

        Ok(Described {
            sdp: sdp::tagged(&own_answer, &self.tag(endpoint)),
            endpoint: endpoint.to_string(),
            kind: "answer",
        })
    }

    /// Closes an endpoint and its connections. False if there is none.
    pub async fn close(&self, endpoint: &str) -> bool {
        let entry = self
            .endpoints
            .lock()
            .expect("endpoints lock")
            .remove(endpoint);
        match entry.map(|e| e.state) {
            None => false,
            Some(State::Pending(pending)) => {
                pending.leg.close().await;
                true
            }
            Some(State::Linked(legs)) => {
                for leg in legs {
                    leg.close().await;
                }
                true
            }
        }
    }

    pub async fn close_all(&self) {
        let sessions: Vec<Arc<SessionMedia>> = self
            .sessions
            .lock()
            .expect("sessions lock")
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for session in sessions {
            session.close().await;
        }
        let ids: Vec<String> = self
            .endpoints
            .lock()
            .expect("endpoints lock")
            .keys()
            .cloned()
            .collect();
        for id in ids {
            self.close(&id).await;
        }
    }

    pub fn list(&self) -> Vec<EndpointInfo> {
        let endpoints = self.endpoints.lock().expect("endpoints lock");
        let mut out: Vec<EndpointInfo> = endpoints
            .iter()
            .map(|(id, e)| EndpointInfo {
                endpoint: id.clone(),
                route: e.route.clone(),
                state: match e.state {
                    State::Pending(_) => "pending",
                    State::Linked(_) => "linked",
                },
                age_secs: e.created.elapsed().as_secs(),
                legs: match &e.state {
                    State::Pending(p) => vec![p.leg.stats()],
                    State::Linked(legs) => legs.iter().map(|l| l.stats()).collect(),
                },
            })
            .collect();
        drop(endpoints);
        let sessions = self.sessions.lock().expect("sessions lock");
        for session in sessions.iter().filter_map(Weak::upgrade) {
            out.extend(session.info());
        }
        out.sort_by(|a, b| a.endpoint.cmp(&b.endpoint));
        out
    }
}

/// Compares two secrets without stopping at the first difference.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// What the agent offers the second peer: the first peer's sections,
/// directions and codecs, as the agent stands in for it.
fn offered_plan(offer: &Description) -> Result<Plan, MediaError> {
    if offer
        .sections
        .iter()
        .any(|s| s.kind == SectionKind::Application)
    {
        return Err(MediaError::Unsupported("data channels"));
    }
    let mut plan = Plan::default();
    for kind in Kind::ALL {
        let Some(section) = offer.media(kind)? else {
            continue;
        };
        let direction = section.direction;
        if section.accepted && !section.codecs.is_empty() && (direction.send || direction.recv) {
            plan.0[kind.index()] = Some(SectionPlan {
                send: direction.send,
                recv: direction.recv,
                codecs: section.codecs.clone(),
            });
        }
    }
    if plan.0.iter().all(Option::is_none) {
        return Err(MediaError::BadSdp(
            "no audio or video section with a codec the agent forwards".into(),
        ));
    }
    Ok(plan)
}

/// What the agent answers the first peer with, given what the second
/// accepted: it sends what the second sends and receives what the
/// second receives, in the codecs the second took.
fn answering_plan(offer: &Description, answer: &Description) -> Result<Plan, MediaError> {
    let mut plan = Plan::default();
    for kind in Kind::ALL {
        let Some(first) = offer.media(kind)? else {
            continue;
        };
        let second = answer.media(kind)?.filter(|s| s.accepted);
        let codecs: Vec<Codec> = second
            .map(|s| {
                s.codecs
                    .iter()
                    .copied()
                    .filter(|c| first.codecs.contains(c))
                    .collect()
            })
            .unwrap_or_default();
        let (second_sends, second_receives) = second
            .map(|s| (s.direction.send, s.direction.recv))
            .unwrap_or((false, false));
        let usable = !codecs.is_empty();
        plan.0[kind.index()] = Some(SectionPlan {
            send: usable && first.direction.recv && second_sends,
            recv: usable && first.direction.send && second_receives,
            // An unused section is answered inactive rather than
            // rejected, which needs a codec the offer has.
            codecs: if usable { codecs } else { first.codecs.clone() },
        });
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::sdp::Direction;
    use super::*;

    fn section(kind: Kind, direction: Direction, codecs: &[Codec]) -> sdp::Section {
        sdp::Section {
            kind: SectionKind::Media(kind),
            accepted: true,
            direction,
            codecs: codecs.to_vec(),
            abs_send_time_id: None,
        }
    }

    fn description(sections: Vec<sdp::Section>) -> Description {
        Description {
            sections,
            tag: None,
        }
    }

    const H264: Codec = Codec::H264 {
        packetization_mode: 1,
    };

    #[test]
    fn h264_is_recognised_only_as_constrained_baseline() {
        let h264 = |fmtp| Codec::from_sdp(Kind::Video, "H264", fmtp);
        assert_eq!(
            h264("level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"),
            Some(H264)
        );
        assert_eq!(
            h264("profile-level-id=42C02A"),
            Some(Codec::H264 {
                packetization_mode: 0
            })
        );
        assert_eq!(h264("packetization-mode=1;profile-level-id=42001f"), None);
        assert_eq!(h264("packetization-mode=1;profile-level-id=640032"), None);
        assert_eq!(h264("packetization-mode=1"), None);
        assert_eq!(
            Codec::from_sdp(Kind::Audio, "H264", "profile-level-id=42e01f"),
            None
        );
        assert_eq!(Codec::from_sdp(Kind::Video, "VP9", ""), None);
    }

    #[test]
    fn registered_parameters_parse_back_to_the_same_codec() {
        for codec in [
            Codec::Opus,
            Codec::Vp8,
            H264,
            Codec::H264 {
                packetization_mode: 0,
            },
        ] {
            let p = codec.parameters();
            assert_eq!(
                Codec::from_capability(codec.kind(), &p.capability),
                Some(codec)
            );
        }
    }

    #[test]
    fn the_agents_offer_mirrors_the_first_peer() {
        let offer = description(vec![
            section(Kind::Audio, Direction::SENDRECV, &[Codec::Opus]),
            section(
                Kind::Video,
                Direction {
                    send: true,
                    recv: false,
                },
                &[Codec::Vp8, H264],
            ),
        ]);
        let plan = offered_plan(&offer).unwrap();
        let audio = plan.0[0].as_ref().unwrap();
        assert!(audio.send && audio.recv);
        let video = plan.0[1].as_ref().unwrap();
        assert!(video.send && !video.recv);
        assert_eq!(video.codecs, vec![Codec::Vp8, H264]);
    }

    #[test]
    fn an_offer_with_a_data_channel_or_nothing_to_carry_is_refused() {
        let mut with_dc = description(vec![section(
            Kind::Audio,
            Direction::SENDRECV,
            &[Codec::Opus],
        )]);
        with_dc.sections.push(sdp::Section {
            kind: SectionKind::Application,
            accepted: true,
            direction: Direction::SENDRECV,
            codecs: vec![],
            abs_send_time_id: None,
        });
        assert!(matches!(
            offered_plan(&with_dc),
            Err(MediaError::Unsupported("data channels"))
        ));
        let nothing = description(vec![section(Kind::Video, Direction::SENDRECV, &[])]);
        assert!(matches!(offered_plan(&nothing), Err(MediaError::BadSdp(_))));
    }

    #[test]
    fn the_agents_answer_follows_what_the_second_peer_accepted() {
        let offer = description(vec![
            section(Kind::Audio, Direction::SENDRECV, &[Codec::Opus]),
            section(Kind::Video, Direction::SENDRECV, &[Codec::Vp8, H264]),
        ]);
        // The second peer takes audio both ways and only watches video, in H.264.
        let answer = description(vec![
            section(Kind::Audio, Direction::SENDRECV, &[Codec::Opus]),
            section(
                Kind::Video,
                Direction {
                    send: false,
                    recv: true,
                },
                &[H264],
            ),
        ]);
        let plan = answering_plan(&offer, &answer).unwrap();
        let audio = plan.0[0].as_ref().unwrap();
        assert!(audio.send && audio.recv);
        let video = plan.0[1].as_ref().unwrap();
        assert!(!video.send && video.recv);
        assert_eq!(video.codecs, vec![H264]);
    }

    #[test]
    fn no_common_video_codec_leaves_audio_only() {
        let offer = description(vec![
            section(Kind::Audio, Direction::SENDRECV, &[Codec::Opus]),
            section(Kind::Video, Direction::SENDRECV, &[Codec::Vp8]),
        ]);
        let mut rejected = section(Kind::Video, Direction::SENDRECV, &[]);
        rejected.accepted = false;
        let answer = description(vec![
            section(Kind::Audio, Direction::SENDRECV, &[Codec::Opus]),
            rejected,
        ]);
        let plan = answering_plan(&offer, &answer).unwrap();
        assert!(plan.0[0].as_ref().unwrap().send);
        let video = plan.0[1].as_ref().unwrap();
        assert!(!video.send && !video.recv);
        assert_eq!(video.codecs, vec![Codec::Vp8]);
    }
}
