//! Media on a visitor's session: the endpoints of the page's
//! `RTCPeerConnection` stand-ins, carried as extra sections on the
//! session's own peer connection, and the socket the page drives them
//! with.
//!
//! The page and the agent talk JSON over a WebSocket to
//! [`MEDIA_PATH`], which the agent answers itself. The page asks
//! (`open`, `describe`, `remote`, `renegotiate`, each with an `id` the
//! reply carries back, and `close`); the agent replies (`ok`, `error`)
//! and, on its own, renegotiates the session (`leg`, which the page
//! answers with `leg`) and reports an endpoint's state (`state`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use p2claw_translator::{WsConnection, WsMessage};
use p2claw_wire::WsOpcode;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, warn};
use webrtc::api::media_engine::MediaEngine;
use webrtc::api::APIBuilder;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::rtp_transceiver::rtp_receiver::RTCRtpReceiver;
use webrtc::rtp_transceiver::rtp_transceiver_direction::RTCRtpTransceiverDirection;
use webrtc::rtp_transceiver::{RTCRtpTransceiver, RTCRtpTransceiverInit};
use webrtc::track::track_local::TrackLocal;
use webrtc::track::track_remote::TrackRemote;

use super::local_leg::{LocalLeg, Plan, SectionPlan};
use super::sdp::{self, Description, Direction, Origin, Tag};
use super::track::{self, ForwardTrack, Port, ALL_CODECS, EVENT_BACKLOG};
use super::{
    link, Codec, EndpointInfo, Feedback, Kind, Leg, LegEvent, LegStats, Media, MediaError,
    MediaPacket,
};

/// The path of the socket a page drives its endpoints with. The agent
/// answers it itself; it never reaches the app.
pub const MEDIA_PATH: &str = "/_p2claw/media";
/// Endpoints one session may have open at a time.
pub const MAX_SESSION_ENDPOINTS: usize = 8;
/// How long the page has to answer when the session is renegotiated.
const LEG_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a native peer has to connect before the page stops being
/// told it will.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Makes a session's peer connection able to carry media sections
/// later: every codec the agent forwards, and what forwarding needs.
/// The first offer is unchanged by this; it has no media section until
/// an endpoint asks for one.
pub fn configure(builder: APIBuilder) -> Result<APIBuilder, webrtc::Error> {
    let mut engine = MediaEngine::default();
    let registry = track::configure(&mut engine, ALL_CODECS)?;
    Ok(builder
        .with_media_engine(engine)
        .with_interceptor_registry(registry))
}

/// What one side of a description does with each kind, indexed by
/// [`Kind::index`], from that side's point of view.
pub(super) type Kinds = [Option<Direction>; 2];

/// A description an endpoint wrote and nobody has taken yet.
pub(super) enum Record {
    Offer {
        secret: String,
        kinds: Kinds,
    },
    Answer {
        secret: String,
        /// The endpoint whose offer this answers.
        to: String,
        leg: Arc<dyn Leg>,
        events: mpsc::Receiver<LegEvent>,
        /// The answering leg's own events, to ask it for a key frame.
        nudge: mpsc::Sender<LegEvent>,
        /// Tells the answerer's page it is connected.
        linked: Box<dyn FnOnce() + Send>,
    },
}

/// One media section of the session, both ways. Sections are never
/// taken out of the session: a closed endpoint's go to the next one.
struct Slot {
    port: Arc<Port>,
    track: Arc<ForwardTrack>,
    transceiver: Arc<RTCRtpTransceiver>,
    /// The page's name for the endpoint using it.
    owner: Mutex<Option<String>>,
}

enum RemoteOffer {
    /// Written by another endpoint of this box.
    Own { endpoint: String, kinds: Kinds },
    /// Written by an ordinary WebRTC peer.
    Native {
        sdp: String,
        description: Description,
    },
}

struct Endpoint {
    /// The id other endpoints know it by, in its descriptions' tags.
    id: String,
    route: String,
    created: tokio::time::Instant,
    slots: [Option<Arc<Slot>>; 2],
    /// A connection its offer can be answered on by an ordinary peer.
    provisional: Option<(Arc<LocalLeg>, mpsc::Receiver<LegEvent>)>,
    remote_offer: Option<RemoteOffer>,
    /// Its leg's events while it has one: `Closed` here ends its link.
    link: Option<mpsc::Sender<LegEvent>>,
    /// Which of its legs is current.
    generation: u64,
}

#[derive(Default)]
struct State {
    /// By the page's name for each.
    endpoints: HashMap<String, Endpoint>,
    /// The session can no longer be renegotiated.
    broken: bool,
}

pub struct SessionMedia {
    media: Media,
    pc: Arc<RTCPeerConnection>,
    slots: Mutex<Vec<Arc<Slot>>>,
    state: tokio::sync::Mutex<State>,
    /// The page's socket, and which one it is.
    out: Mutex<Option<(u64, mpsc::UnboundedSender<String>)>>,
    sockets: AtomicU64,
    leg_answer: Mutex<Option<oneshot::Sender<String>>>,
    closed: AtomicBool,
}

#[derive(Deserialize)]
struct KindsBody {
    audio: Option<DirectionBody>,
    video: Option<DirectionBody>,
}

#[derive(Deserialize)]
struct DirectionBody {
    send: bool,
    recv: bool,
}

impl KindsBody {
    fn kinds(&self) -> Kinds {
        [&self.audio, &self.video].map(|d| {
            d.as_ref().map(|d| Direction {
                send: d.send,
                recv: d.recv,
            })
        })
    }
}

fn kinds_json(kinds: &Kinds) -> Value {
    let mut out = serde_json::Map::new();
    for kind in Kind::ALL {
        if let Some(d) = kinds[kind.index()] {
            out.insert(
                kind.as_str().to_owned(),
                json!({ "send": d.send, "recv": d.recv }),
            );
        }
    }
    Value::Object(out)
}

fn codecs_of(kind: Kind) -> Vec<Codec> {
    ALL_CODECS
        .iter()
        .copied()
        .filter(|c| c.kind() == kind)
        .collect()
}

impl SessionMedia {
    pub(super) fn new(media: Media, pc: Arc<RTCPeerConnection>) -> Arc<Self> {
        let session = Arc::new(Self {
            media,
            pc: pc.clone(),
            slots: Mutex::new(Vec::new()),
            state: tokio::sync::Mutex::new(State::default()),
            out: Mutex::new(None),
            sockets: AtomicU64::new(0),
            leg_answer: Mutex::new(None),
            closed: AtomicBool::new(false),
        });
        let weak = Arc::downgrade(&session);
        let weak_pc = Arc::downgrade(&pc);
        pc.on_track(Box::new(
            move |track: Arc<TrackRemote>,
                  receiver: Arc<RTCRtpReceiver>,
                  transceiver: Arc<RTCRtpTransceiver>| {
                let port = weak.upgrade().and_then(|session| {
                    let slots = session.slots.lock().expect("slots lock");
                    slots
                        .iter()
                        .find(|s| Arc::ptr_eq(&s.transceiver, &transceiver))
                        .map(|s| s.port.clone())
                });
                let pc = weak_pc.clone();
                Box::pin(async move {
                    if let Some(port) = port {
                        tokio::spawn(track::read_media(track, receiver, port, pc));
                    }
                })
            },
        ));
        session
    }

    /// Opens the page's socket for `route`. Text the page sends goes
    /// to [`Socket::push`]; what the agent sends comes out of the
    /// receiver. Dropping the socket closes the endpoints it opened.
    pub fn socket(self: &Arc<Self>, route: &str) -> (Socket, mpsc::UnboundedReceiver<String>) {
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (requests_tx, mut requests_rx) = mpsc::unbounded_channel::<Value>();
        let number = self.sockets.fetch_add(1, Ordering::SeqCst) + 1;
        *self.out.lock().expect("out lock") = Some((number, out_tx));

        let session = self.clone();
        let route = route.to_owned();
        tokio::spawn(async move {
            // A socket replacing another starts with nothing open.
            session.close_endpoints().await;
            while let Some(request) = requests_rx.recv().await {
                session.handle(&route, request).await;
            }
            let current = {
                let mut out = session.out.lock().expect("out lock");
                let current = out.as_ref().is_some_and(|(n, _)| *n == number);
                if current {
                    *out = None;
                }
                current
            };
            if current {
                session.close_endpoints().await;
            }
        });
        (
            Socket {
                session: self.clone(),
                requests: requests_tx,
            },
            out_rx,
        )
    }

    /// Serves the page's socket until either side closes it.
    pub async fn serve(self: Arc<Self>, route: String, conn: WsConnection) {
        let (socket, mut out) = self.socket(&route);
        loop {
            tokio::select! {
                received = conn.recv() => match received {
                    Ok(Some(msg)) if msg.opcode == WsOpcode::Text => {
                        if let Ok(text) = std::str::from_utf8(&msg.payload) {
                            socket.push(text);
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                },
                text = out.recv() => match text {
                    Some(text) => {
                        if conn.send(WsMessage::text(text)).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
            }
        }
        drop(socket);
        let _ = conn.close(1000, bytes::Bytes::new()).await;
    }

    /// Ends everything the session carries. For when the session ends.
    pub async fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        *self.out.lock().expect("out lock") = None;
        self.close_endpoints().await;
    }

    pub(super) fn info(&self) -> Vec<EndpointInfo> {
        let Ok(state) = self.state.try_lock() else {
            return Vec::new();
        };
        state
            .endpoints
            .values()
            .map(|e| EndpointInfo {
                endpoint: e.id.clone(),
                route: e.route.clone(),
                state: if e.link.is_some() { "linked" } else { "open" },
                age_secs: e.created.elapsed().as_secs(),
                legs: vec![leg_stats(&self.pc, &e.slots)],
            })
            .collect()
    }

    fn send(&self, message: Value) {
        if let Some((_, out)) = self.out.lock().expect("out lock").as_ref() {
            let _ = out.send(message.to_string());
        }
    }

    fn send_state(&self, local: &str, state: &str) {
        self.send(json!({ "t": "state", "endpoint": local, "state": state }));
    }

    async fn handle(self: &Arc<Self>, route: &str, request: Value) {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let kind = request.get("t").and_then(Value::as_str).unwrap_or("");
        let endpoint = request
            .get("endpoint")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let result = match kind {
            "open" => self.open(route, &endpoint).await,
            "describe" => self.describe(&endpoint, &request).await,
            "remote" => self.remote(&endpoint, &request).await,
            "renegotiate" => {
                let mut state = self.state.lock().await;
                self.renegotiate(&mut state).await.map(|()| json!({}))
            }
            "close" => {
                self.close_endpoint(&endpoint).await;
                return;
            }
            _ => Err(MediaError::Unsupported("this message")),
        };
        let mut reply = match result {
            Ok(Value::Object(fields)) => {
                let mut reply = fields;
                reply.insert("t".into(), "ok".into());
                reply
            }
            Ok(_) => serde_json::Map::from_iter([("t".to_owned(), Value::from("ok"))]),
            Err(e) => {
                debug!(error = %e, request = kind, "media: request refused");
                serde_json::Map::from_iter([
                    ("t".to_owned(), Value::from("error")),
                    ("message".to_owned(), Value::from(e.to_string())),
                ])
            }
        };
        reply.insert("id".into(), id);
        self.send(Value::Object(reply));
    }

    async fn open(&self, route: &str, local: &str) -> Result<Value, MediaError> {
        if local.is_empty() {
            return Err(MediaError::BadRequest("no endpoint named"));
        }
        let mut state = self.state.lock().await;
        if state.endpoints.contains_key(local) {
            return Err(MediaError::BadRequest("the endpoint is already open"));
        }
        if state.endpoints.len() >= MAX_SESSION_ENDPOINTS {
            return Err(MediaError::Limit);
        }
        let id = format!("ep_{}", ulid::Ulid::new());
        debug!(endpoint = %id, route, "media: session endpoint opened");
        state.endpoints.insert(
            local.to_owned(),
            Endpoint {
                id,
                route: route.to_owned(),
                created: tokio::time::Instant::now(),
                slots: [None, None],
                provisional: None,
                remote_offer: None,
                link: None,
                generation: 0,
            },
        );
        Ok(json!({}))
    }

    /// `createOffer` or `createAnswer`: writes the description the
    /// page hands its app.
    async fn describe(self: &Arc<Self>, local: &str, request: &Value) -> Result<Value, MediaError> {
        let kinds = KindsBody::deserialize(request.get("kinds").unwrap_or(&Value::Null))
            .map_err(|_| MediaError::BadRequest("kinds"))?
            .kinds();
        let answering = match request.get("type").and_then(Value::as_str) {
            Some("offer") => false,
            Some("answer") => true,
            _ => return Err(MediaError::BadRequest("type")),
        };
        let mut state = self.state.lock().await;
        let id = endpoint(&mut state, local)?.id.clone();
        let secret = hex::encode(rand::random::<[u8; 16]>());
        let tag = Tag {
            peer_id: self.media.peer_id().to_owned(),
            endpoint: id.clone(),
            secret: secret.clone(),
        };

        if !answering {
            if kinds.iter().all(Option::is_none) {
                return Err(MediaError::BadRequest("nothing to offer"));
            }
            self.assign_slots(&mut state, local, &kinds).await?;
            // An ordinary peer can answer this offer; another endpoint
            // of this box recognises the tag instead.
            let plan = Plan([0, 1].map(|i| {
                kinds[i].map(|d| SectionPlan {
                    send: d.send,
                    recv: d.recv,
                    codecs: codecs_of(Kind::ALL[i]),
                })
            }));
            let (leg, events, offer) = LocalLeg::offer(&plan).await?;
            let ep = endpoint(&mut state, local)?;
            if let Some((old, _)) = ep.provisional.replace((leg, events)) {
                old.close().await;
            }
            self.media.record(&id, Record::Offer { secret, kinds });
            return Ok(json!({ "type": "offer", "sdp": sdp::tagged(&offer, &tag) }));
        }

        let ep = endpoint(&mut state, local)?;
        match ep.remote_offer.take() {
            None => Err(MediaError::BadRequest("no offer to answer")),
            Some(RemoteOffer::Own {
                endpoint: to,
                kinds: offered,
            }) => {
                // Each kind goes the ways both sides want.
                let answered: Kinds = [0, 1].map(|i| {
                    offered[i].map(|o| {
                        let mine = kinds[i].unwrap_or(Direction::INACTIVE);
                        Direction {
                            send: mine.send && o.recv,
                            recv: mine.recv && o.send,
                        }
                    })
                });
                let (leg, events, nudge) = self.leg(ep, local);
                ep.link = Some(nudge.clone());
                let session = Arc::downgrade(self);
                let name = local.to_owned();
                self.media.record(
                    &id,
                    Record::Answer {
                        secret,
                        to,
                        leg,
                        events,
                        nudge,
                        linked: Box::new(move || {
                            if let Some(session) = session.upgrade() {
                                session.send_state(&name, "connected");
                            }
                        }),
                    },
                );
                Ok(json!({ "type": "answer", "sdp": sdp::tagged(&sdp::answer(&answered), &tag) }))
            }
            Some(RemoteOffer::Native {
                sdp: offer,
                description,
            }) => {
                let mut plan = Plan::default();
                for kind in Kind::ALL {
                    let Some(section) = description.media(kind)? else {
                        continue;
                    };
                    let mine = kinds[kind.index()].unwrap_or(Direction::INACTIVE);
                    let usable = section.accepted && !section.codecs.is_empty();
                    plan.0[kind.index()] = Some(SectionPlan {
                        send: usable && mine.send && section.direction.recv,
                        recv: usable && mine.recv && section.direction.send,
                        codecs: if usable {
                            section.codecs.clone()
                        } else {
                            codecs_of(kind)
                        },
                    });
                }
                let (peer, peer_events, answer) = LocalLeg::answer(&offer, &plan).await?;
                let (leg, events, nudge) = self.leg(ep, local);
                ep.link = Some(nudge);
                self.link_to_peer(local, ep.generation, (leg, events), peer, peer_events);
                Ok(json!({ "type": "answer", "sdp": sdp::tagged(&answer, &tag) }))
            }
        }
    }

    /// `setRemoteDescription`: takes a description the app relayed.
    async fn remote(self: &Arc<Self>, local: &str, request: &Value) -> Result<Value, MediaError> {
        let text = request
            .get("sdp")
            .and_then(Value::as_str)
            .ok_or(MediaError::BadRequest("sdp"))?;
        let offer = match request.get("type").and_then(Value::as_str) {
            Some("offer") => true,
            Some("answer") => false,
            _ => return Err(MediaError::BadRequest("type")),
        };
        let description = Description::parse(text)?;
        let origin = description.origin(self.media.peer_id());
        if let Origin::Other(_) = origin {
            return Err(MediaError::Unsupported(
                "linking to an endpoint on another box",
            ));
        }
        let mut state = self.state.lock().await;
        let id = endpoint(&mut state, local)?.id.clone();

        if offer {
            let (remote, offered) = match origin {
                Origin::Own(tag) => {
                    if tag.endpoint == id {
                        return Err(MediaError::BadRequest("an endpoint's own offer"));
                    }
                    let kinds = self.media.take_offer(&tag)?;
                    (
                        RemoteOffer::Own {
                            endpoint: tag.endpoint,
                            kinds,
                        },
                        kinds,
                    )
                }
                _ => {
                    if description
                        .sections
                        .iter()
                        .any(|s| s.kind == sdp::SectionKind::Application)
                    {
                        return Err(MediaError::Unsupported("data channels"));
                    }
                    let mut kinds: Kinds = [None, None];
                    for kind in Kind::ALL {
                        if let Some(s) = description.media(kind)? {
                            if s.accepted && !s.codecs.is_empty() {
                                kinds[kind.index()] = Some(s.direction);
                            }
                        }
                    }
                    (
                        RemoteOffer::Native {
                            sdp: text.to_owned(),
                            description,
                        },
                        kinds,
                    )
                }
            };
            if offered.iter().all(Option::is_none) {
                return Err(MediaError::BadSdp(
                    "no audio or video section with a codec the agent forwards".into(),
                ));
            }
            self.assign_slots(&mut state, local, &offered).await?;
            endpoint(&mut state, local)?.remote_offer = Some(remote);
            return Ok(json!({ "kinds": kinds_json(&offered) }));
        }

        let ep = endpoint(&mut state, local)?;
        if ep.provisional.is_none() {
            return Err(MediaError::BadRequest("no offer this answers"));
        }
        // A refused answer leaves the offer standing for the right one.
        let taken = match &origin {
            Origin::Own(tag) => Some(self.media.take_answer(tag, &id)?),
            _ => None,
        };
        let (provisional, provisional_events) = ep.provisional.take().expect("checked above");
        self.media.forget(&id);
        match taken {
            Some((peer, peer_events, peer_nudge, linked)) => {
                provisional.close().await;
                let (leg, events, nudge) = self.leg(ep, local);
                ep.link = Some(nudge.clone());
                link::spawn(
                    (leg, events),
                    (peer, peer_events),
                    self.media.config(),
                    || {},
                );
                // Each side starts from a key frame.
                let ask = || LegEvent::Feedback(Kind::Video, Feedback::KeyFrame);
                let _ = nudge.try_send(ask());
                let _ = peer_nudge.try_send(ask());
                linked();
                self.send_state(local, "connected");
            }
            None => {
                if let Err(e) = provisional.accept(text).await {
                    provisional.close().await;
                    return Err(e);
                }
                let (leg, events, nudge) = self.leg(ep, local);
                ep.link = Some(nudge);
                self.link_to_peer(
                    local,
                    ep.generation,
                    (leg, events),
                    provisional,
                    provisional_events,
                );
            }
        }
        Ok(json!({}))
    }

    /// Links an endpoint's leg to a connection with an ordinary peer,
    /// and tells the page once that peer has connected.
    fn link_to_peer(
        self: &Arc<Self>,
        local: &str,
        generation: u64,
        leg: (Arc<dyn Leg>, mpsc::Receiver<LegEvent>),
        peer: Arc<LocalLeg>,
        peer_events: mpsc::Receiver<LegEvent>,
    ) {
        link::spawn(
            leg,
            (peer.clone() as Arc<dyn Leg>, peer_events),
            self.media.config(),
            || {},
        );
        let session = Arc::downgrade(self);
        let local = local.to_owned();
        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
            while tokio::time::Instant::now() < deadline {
                if peer.connected() {
                    let Some(session) = session.upgrade() else {
                        return;
                    };
                    let state = session.state.lock().await;
                    let current = state
                        .endpoints
                        .get(&local)
                        .is_some_and(|e| e.generation == generation && e.link.is_some());
                    if current {
                        session.send_state(&local, "connected");
                    }
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
    }

    /// A leg over the endpoint's sections, taking what arrives on
    /// them from now on.
    fn leg(
        self: &Arc<Self>,
        ep: &mut Endpoint,
        local: &str,
    ) -> (
        Arc<dyn Leg>,
        mpsc::Receiver<LegEvent>,
        mpsc::Sender<LegEvent>,
    ) {
        let (tx, rx) = mpsc::channel(EVENT_BACKLOG);
        ep.generation += 1;
        for slot in ep.slots.iter().flatten() {
            slot.port.redirect(Some(tx.clone()));
            slot.track.new_source();
        }
        let leg = Arc::new(SessionLeg {
            pc: self.pc.clone(),
            slots: ep.slots.clone(),
            session: Arc::downgrade(self),
            local: local.to_owned(),
            generation: ep.generation,
            closed: AtomicBool::new(false),
        });
        (leg, rx, tx)
    }

    /// Gives the endpoint a section of the session for each kind it
    /// needs and has none for, adding sections when none is free.
    async fn assign_slots(
        &self,
        state: &mut State,
        local: &str,
        kinds: &Kinds,
    ) -> Result<(), MediaError> {
        if state.broken || self.closed.load(Ordering::SeqCst) {
            return Err(MediaError::Internal("the session can't carry media".into()));
        }
        let mut added = false;
        let mut changed = false;
        for kind in Kind::ALL {
            let ep = endpoint(state, local)?;
            if kinds[kind.index()].is_none() || ep.slots[kind.index()].is_some() {
                continue;
            }
            let free = {
                let slots = self.slots.lock().expect("slots lock");
                slots
                    .iter()
                    .find(|s| s.port.kind == kind && s.owner.lock().expect("owner lock").is_none())
                    .cloned()
            };
            let slot = match free {
                Some(slot) => slot,
                None => {
                    let number = self.slots.lock().expect("slots lock").len();
                    let port = Port::new(kind, None);
                    let track =
                        ForwardTrack::new(port.clone(), format!("{}-{number}", kind.as_str()));
                    let transceiver = self
                        .pc
                        .add_transceiver_from_track(
                            track.clone() as Arc<dyn TrackLocal + Send + Sync>,
                            Some(RTCRtpTransceiverInit {
                                direction: RTCRtpTransceiverDirection::Sendrecv,
                                send_encodings: vec![],
                            }),
                        )
                        .await?;
                    tokio::spawn(track::read_feedback(
                        transceiver.sender().await,
                        port.clone(),
                    ));
                    let slot = Arc::new(Slot {
                        port,
                        track,
                        transceiver,
                        owner: Mutex::new(None),
                    });
                    self.slots.lock().expect("slots lock").push(slot.clone());
                    added = true;
                    slot
                }
            };
            *slot.owner.lock().expect("owner lock") = Some(local.to_owned());
            ep.slots[kind.index()] = Some(slot);
            changed = true;
        }
        if added {
            self.renegotiate(state).await
        } else {
            if changed {
                self.send(json!({ "t": "leg", "map": self.map() }));
            }
            Ok(())
        }
    }

    /// Which endpoint each media section of the session belongs to.
    fn map(&self) -> Value {
        let slots = self.slots.lock().expect("slots lock");
        Value::Array(
            slots
                .iter()
                .map(|s| {
                    json!({
                        "mid": s.transceiver.mid().map(|m| m.to_string()),
                        "kind": s.port.kind.as_str(),
                        "endpoint": *s.owner.lock().expect("owner lock"),
                    })
                })
                .collect(),
        )
    }

    /// Offers the session again, with its sections as they now are,
    /// and waits for the page's answer.
    async fn renegotiate(&self, state: &mut State) -> Result<(), MediaError> {
        if state.broken {
            return Err(MediaError::Internal("the session can't carry media".into()));
        }
        let result = async {
            let offer = self.pc.create_offer(None).await?;
            let (tx, rx) = oneshot::channel();
            *self.leg_answer.lock().expect("leg lock") = Some(tx);
            self.pc.set_local_description(offer).await?;
            let sdp = self
                .pc
                .local_description()
                .await
                .map(|d| d.sdp)
                .ok_or_else(|| MediaError::Internal("no local description".into()))?;
            self.send(json!({ "t": "leg", "sdp": sdp, "map": self.map() }));
            let answer = tokio::time::timeout(LEG_TIMEOUT, rx)
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or_else(|| MediaError::Internal("the page did not answer".into()))?;
            let answer = RTCSessionDescription::answer(answer)
                .map_err(|e| MediaError::BadSdp(e.to_string()))?;
            self.pc.set_remote_description(answer).await?;
            Ok::<(), MediaError>(())
        }
        .await;
        if let Err(e) = &result {
            // Left half-negotiated, the session takes no further offer.
            warn!(error = %e, "media: renegotiating a session failed");
            state.broken = true;
            *self.leg_answer.lock().expect("leg lock") = None;
        }
        result
    }

    async fn close_endpoint(&self, local: &str) {
        let removed = self.state.lock().await.endpoints.remove(local);
        if let Some(ep) = removed {
            self.end(ep).await;
        }
    }

    async fn close_endpoints(&self) {
        let endpoints: Vec<Endpoint> = {
            let mut state = self.state.lock().await;
            state.endpoints.drain().map(|(_, e)| e).collect()
        };
        for ep in endpoints {
            self.end(ep).await;
        }
    }

    /// Ends an endpoint that is no longer in the session's table.
    async fn end(&self, ep: Endpoint) {
        self.media.forget(&ep.id);
        if let Some(events) = ep.link {
            let _ = events.send(LegEvent::Closed).await;
        }
        if let Some((provisional, _)) = ep.provisional {
            provisional.close().await;
        }
        for slot in ep.slots.iter().flatten() {
            slot.port.redirect(None);
            *slot.owner.lock().expect("owner lock") = None;
        }
    }

    /// A leg of this session was closed by its link.
    async fn leg_closed(&self, local: &str, generation: u64) {
        let mut state = self.state.lock().await;
        if let Some(ep) = state.endpoints.get_mut(local) {
            if ep.generation == generation && ep.link.take().is_some() {
                self.send_state(local, "failed");
            }
        }
    }
}

fn endpoint<'a>(state: &'a mut State, local: &str) -> Result<&'a mut Endpoint, MediaError> {
    state.endpoints.get_mut(local).ok_or(MediaError::NotFound)
}

fn leg_stats(pc: &RTCPeerConnection, slots: &[Option<Arc<Slot>>; 2]) -> LegStats {
    let mut stats = LegStats {
        leg: "session",
        state: pc.connection_state().to_string(),
        ..Default::default()
    };
    for slot in slots.iter().flatten() {
        slot.port.add_to(&mut stats);
    }
    stats
}

/// The page's end of its socket.
pub struct Socket {
    session: Arc<SessionMedia>,
    requests: mpsc::UnboundedSender<Value>,
}

impl Socket {
    /// Takes one text message from the page.
    pub fn push(&self, text: &str) {
        let Ok(message) = serde_json::from_str::<Value>(text) else {
            return;
        };
        // The answer to a renegotiation is waited for by the request
        // that caused it, so it can't queue behind that request.
        if message.get("t").and_then(Value::as_str) == Some("leg") {
            let waiting = self.session.leg_answer.lock().expect("leg lock").take();
            if let (Some(waiting), Some(sdp)) =
                (waiting, message.get("sdp").and_then(Value::as_str))
            {
                let _ = waiting.send(sdp.to_owned());
            }
            return;
        }
        let _ = self.requests.send(message);
    }
}

/// An endpoint's leg: its sections of the session's peer connection.
struct SessionLeg {
    pc: Arc<RTCPeerConnection>,
    slots: [Option<Arc<Slot>>; 2],
    session: Weak<SessionMedia>,
    local: String,
    generation: u64,
    closed: AtomicBool,
}

#[async_trait]
impl Leg for SessionLeg {
    async fn send(&self, packet: &MediaPacket) {
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        if let Some(slot) = &self.slots[packet.kind.index()] {
            slot.track.write(packet).await;
        }
    }

    async fn feedback(&self, kind: Kind, feedback: Feedback) {
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        if let Some(slot) = &self.slots[kind.index()] {
            slot.port.feedback(&self.pc, feedback).await;
        }
    }

    /// The session's connection stays; only the leg stops.
    async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(session) = self.session.upgrade() {
            let (local, generation) = (self.local.clone(), self.generation);
            tokio::spawn(async move { session.leg_closed(&local, generation).await });
        }
    }

    fn stats(&self) -> LegStats {
        leg_stats(&self.pc, &self.slots)
    }
}
