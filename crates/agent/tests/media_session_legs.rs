//! Media on visitors' sessions: endpoints driven over the page's
//! socket, carried as sections added to each session's own peer
//! connection, and linked inside the agent or to an ordinary peer.
//! Each "visitor" here is a peer connection answering the agent the
//! way a page's wrapper does. Loopback only, no browser.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use p2claw_agent::media::sdp::{Description, Origin, ABS_SEND_TIME_URI};
use p2claw_agent::media::session::{self, SessionMedia, Socket, MAX_SESSION_ENDPOINTS};
use p2claw_agent::media::Media;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use webrtc::api::interceptor_registry::{configure_nack, configure_rtcp_reports};
use webrtc::api::media_engine::{MediaEngine, MIME_TYPE_OPUS, MIME_TYPE_VP8};
use webrtc::api::setting_engine::SettingEngine;
use webrtc::api::APIBuilder;
use webrtc::data_channel::data_channel_state::RTCDataChannelState;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice::mdns::MulticastDnsMode;
use webrtc::interceptor::registry::Registry;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use webrtc::rtp_transceiver::rtp_codec::{
    RTCRtpCodecCapability, RTCRtpCodecParameters, RTCRtpHeaderExtensionCapability, RTPCodecType,
};
use webrtc::rtp_transceiver::rtp_transceiver_direction::RTCRtpTransceiverDirection;
use webrtc::rtp_transceiver::{RTCPFeedback, RTCRtpTransceiverInit};
use webrtc::track::track_local::track_local_static_rtp::TrackLocalStaticRTP;
use webrtc::track::track_local::{TrackLocal, TrackLocalWriter};

const PEER_ID: &str = "ytestpeer";
const WAIT: Duration = Duration::from_secs(20);

fn settings() -> SettingEngine {
    let mut settings = SettingEngine::default();
    settings.set_ice_multicast_dns_mode(MulticastDnsMode::Disabled);
    settings.set_include_loopback_candidate(true);
    settings
}

/// A peer connection with Opus and VP8, as a browser has.
async fn browser_pc() -> Arc<RTCPeerConnection> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut engine = MediaEngine::default();
    let codec = |mime: &str, clock_rate, channels, fmtp: &str, fb: Vec<RTCPFeedback>, pt| {
        RTCRtpCodecParameters {
            capability: RTCRtpCodecCapability {
                mime_type: mime.to_owned(),
                clock_rate,
                channels,
                sdp_fmtp_line: fmtp.to_owned(),
                rtcp_feedback: fb,
            },
            payload_type: pt,
            ..Default::default()
        }
    };
    engine
        .register_codec(
            codec(
                MIME_TYPE_OPUS,
                48000,
                2,
                "minptime=10;useinbandfec=1",
                vec![],
                109,
            ),
            RTPCodecType::Audio,
        )
        .unwrap();
    let remb = RTCPFeedback {
        typ: "goog-remb".to_owned(),
        parameter: String::new(),
    };
    engine
        .register_codec(
            codec(MIME_TYPE_VP8, 90000, 0, "", vec![remb], 120),
            RTPCodecType::Video,
        )
        .unwrap();
    engine
        .register_header_extension(
            RTCRtpHeaderExtensionCapability {
                uri: ABS_SEND_TIME_URI.to_owned(),
            },
            RTPCodecType::Video,
            None,
        )
        .unwrap();
    let registry = configure_rtcp_reports(configure_nack(Registry::new(), &mut engine));
    let api = APIBuilder::new()
        .with_media_engine(engine)
        .with_interceptor_registry(registry)
        .with_setting_engine(settings())
        .build();
    Arc::new(
        api.new_peer_connection(RTCConfiguration::default())
            .await
            .unwrap(),
    )
}

async fn gathered(pc: &RTCPeerConnection, description: RTCSessionDescription) -> String {
    let mut done = pc.gathering_complete_promise().await;
    pc.set_local_description(description).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), done.recv()).await;
    pc.local_description().await.unwrap().sdp
}

async fn connected(pc: &RTCPeerConnection) {
    tokio::time::timeout(WAIT, async {
        while pc.connection_state() != RTCPeerConnectionState::Connected {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("connects");
}

fn track(mime: &str, id: &str) -> Arc<TrackLocalStaticRTP> {
    Arc::new(TrackLocalStaticRTP::new(
        RTCRtpCodecCapability {
            mime_type: mime.to_owned(),
            ..Default::default()
        },
        id.to_owned(),
        "page".to_owned(),
    ))
}

#[derive(Debug)]
struct Received {
    mid: String,
    payload: Bytes,
}

/// What arrived on a peer connection, and the SSRC of each section's
/// incoming stream.
struct Inbox {
    received: mpsc::UnboundedReceiver<Received>,
    ssrcs: Arc<Mutex<HashMap<String, u32>>>,
}

fn inbox(pc: &RTCPeerConnection) -> Inbox {
    let (tx, received) = mpsc::unbounded_channel();
    let ssrcs: Arc<Mutex<HashMap<String, u32>>> = Arc::default();
    let seen = ssrcs.clone();
    pc.on_track(Box::new(move |track, _, transceiver| {
        let tx = tx.clone();
        let seen = seen.clone();
        Box::pin(async move {
            let mid = transceiver.mid().map(|m| m.to_string()).unwrap_or_default();
            seen.lock().unwrap().insert(mid.clone(), track.ssrc());
            tokio::spawn(async move {
                while let Ok((packet, _)) = track.read_rtp().await {
                    let _ = tx.send(Received {
                        mid: mid.clone(),
                        payload: packet.payload,
                    });
                }
            });
        })
    }));
    Inbox { received, ssrcs }
}

/// A visitor: the agent's session peer connection, the page's end of
/// it, and the page's media socket, driven the way the wrapper does.
struct Visitor {
    agent_dc: Arc<RTCDataChannel>,
    session: Arc<SessionMedia>,
    page: Arc<RTCPeerConnection>,
    socket: Socket,
    out: mpsc::UnboundedReceiver<String>,
    inbox: Inbox,
    next_id: u64,
    /// The latest section map: mid to (endpoint, kind).
    map: HashMap<String, (String, String)>,
    /// The page's sending track per (endpoint, kind), and its section.
    tracks: HashMap<(String, String), (Arc<TrackLocalStaticRTP>, Option<String>)>,
    states: Vec<(String, String)>,
    /// How many times the session was renegotiated.
    renegotiations: usize,
    key_frames: mpsc::UnboundedReceiver<u32>,
    key_frames_tx: mpsc::UnboundedSender<u32>,
}

async fn visitor(media: &Media) -> Visitor {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // The agent's side, as a session builds it: only a data channel.
    let builder = session::configure(APIBuilder::new().with_setting_engine(settings())).unwrap();
    let agent = Arc::new(
        builder
            .build()
            .new_peer_connection(RTCConfiguration::default())
            .await
            .unwrap(),
    );
    let agent_dc = agent.create_data_channel("p2claw", None).await.unwrap();
    let page = browser_pc().await;
    let inbox = inbox(&page);

    let offer = gathered(&agent, agent.create_offer(None).await.unwrap()).await;
    assert!(!offer.contains("m=audio") && !offer.contains("m=video"));
    page.set_remote_description(RTCSessionDescription::offer(offer).unwrap())
        .await
        .unwrap();
    let answer = gathered(&page, page.create_answer(None).await.unwrap()).await;
    agent
        .set_remote_description(RTCSessionDescription::answer(answer).unwrap())
        .await
        .unwrap();
    connected(&agent).await;
    connected(&page).await;

    let session = media.session(agent);
    let (socket, out) = session.socket("call");
    let (key_frames_tx, key_frames) = mpsc::unbounded_channel();
    Visitor {
        agent_dc,
        session,
        page,
        socket,
        out,
        inbox,
        next_id: 0,
        map: HashMap::new(),
        tracks: HashMap::new(),
        states: Vec::new(),
        renegotiations: 0,
        key_frames,
        key_frames_tx,
    }
}

impl Visitor {
    /// Sends a request and returns its reply, answering whatever the
    /// agent asks of the page meanwhile.
    async fn request(&mut self, mut body: Value) -> Value {
        self.next_id += 1;
        body["id"] = json!(self.next_id);
        self.socket.push(&body.to_string());
        let id = self.next_id;
        tokio::time::timeout(WAIT, async {
            loop {
                let message: Value =
                    serde_json::from_str(&self.out.recv().await.expect("socket open")).unwrap();
                if message["id"] == json!(id) {
                    return message;
                }
                self.on_message(message).await;
            }
        })
        .await
        .expect("the agent replies")
    }

    async fn ok(&mut self, body: Value) -> Value {
        let reply = self.request(body.clone()).await;
        assert_eq!(reply["t"], "ok", "{body} -> {reply}");
        reply
    }

    /// Handles messages until `done` says so.
    async fn pump_until(&mut self, what: &str, done: impl Fn(&Visitor) -> bool) {
        tokio::time::timeout(WAIT, async {
            while !done(self) {
                let message = serde_json::from_str(&self.out.recv().await.expect("socket open"));
                self.on_message(message.unwrap()).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    }

    async fn on_message(&mut self, message: Value) {
        match message["t"].as_str() {
            Some("state") => self.states.push((
                message["endpoint"].as_str().unwrap().to_owned(),
                message["state"].as_str().unwrap().to_owned(),
            )),
            Some("leg") => self.on_leg(message).await,
            other => panic!("unexpected message {other:?}: {message}"),
        }
    }

    /// The wrapper's part of a renegotiation: apply the offer, put the
    /// page's tracks on the sections the map gives its endpoints, and
    /// answer.
    async fn on_leg(&mut self, message: Value) {
        self.map.clear();
        for entry in message["map"].as_array().unwrap() {
            if let (Some(mid), Some(endpoint)) = (entry["mid"].as_str(), entry["endpoint"].as_str())
            {
                self.map.insert(
                    mid.to_owned(),
                    (
                        endpoint.to_owned(),
                        entry["kind"].as_str().unwrap().to_owned(),
                    ),
                );
            }
        }
        let Some(sdp) = message["sdp"].as_str() else {
            self.attach_to_existing().await;
            return;
        };
        self.renegotiations += 1;
        // A transceiver made here before the offer is applied is the
        // one the offer's new section of that kind is matched to.
        let mut created = Vec::new();
        for (mid, key) in self.map.clone() {
            let has = self.page_has(&mid).await;
            let Some((track, at)) = self.tracks.get_mut(&key) else {
                continue;
            };
            if at.is_some() || has {
                continue;
            }
            let transceiver = self
                .page
                .add_transceiver_from_track(
                    track.clone() as Arc<dyn TrackLocal + Send + Sync>,
                    Some(RTCRtpTransceiverInit {
                        direction: RTCRtpTransceiverDirection::Sendrecv,
                        send_encodings: vec![],
                    }),
                )
                .await
                .unwrap();
            *at = Some(mid.clone());
            created.push((mid, transceiver));
        }
        self.page
            .set_remote_description(RTCSessionDescription::offer(sdp.to_owned()).unwrap())
            .await
            .unwrap();
        for (mid, transceiver) in created {
            assert_eq!(transceiver.mid().map(|m| m.to_string()), Some(mid));
            let sender = transceiver.sender().await;
            let tx = self.key_frames_tx.clone();
            tokio::spawn(async move {
                while let Ok((packets, _)) = sender.read_rtcp().await {
                    for packet in packets {
                        if let Some(pli) = packet.as_any().downcast_ref::<PictureLossIndication>() {
                            let _ = tx.send(pli.media_ssrc);
                        }
                    }
                }
            });
        }
        let answer = self.page.create_answer(None).await.unwrap();
        self.page.set_local_description(answer).await.unwrap();
        let answer = self.page.local_description().await.unwrap().sdp;
        self.socket
            .push(&json!({ "t": "leg", "sdp": answer }).to_string());
    }

    async fn page_has(&self, mid: &str) -> bool {
        for t in self.page.get_transceivers().await {
            if t.mid().is_some_and(|m| m == mid) {
                return true;
            }
        }
        false
    }

    /// A section handed on from a closed endpoint keeps its sender:
    /// the new endpoint's track is the one already on it.
    async fn attach_to_existing(&mut self) {
        for (mid, key) in self.map.clone() {
            if self.tracks.get(&key).is_some_and(|(_, at)| at.is_some()) {
                continue;
            }
            let previous = self
                .tracks
                .iter()
                .find(|(_, (_, at))| at.as_deref() == Some(mid.as_str()))
                .map(|(k, (t, _))| (k.clone(), t.clone()));
            if let Some((old_key, track)) = previous {
                self.tracks.remove(&old_key);
                self.tracks.insert(key, (track, Some(mid)));
            }
        }
    }

    /// Opens an endpoint the page will send audio and video on.
    async fn open(&mut self, endpoint: &str) {
        for (kind, mime) in [("audio", MIME_TYPE_OPUS), ("video", MIME_TYPE_VP8)] {
            self.tracks.insert(
                (endpoint.to_owned(), kind.to_owned()),
                (track(mime, kind), None),
            );
        }
        self.ok(json!({ "t": "open", "endpoint": endpoint })).await;
    }

    async fn describe(&mut self, endpoint: &str, kind: &str) -> String {
        let both = json!({ "send": true, "recv": true });
        let reply = self
            .ok(json!({
                "t": "describe", "endpoint": endpoint, "type": kind,
                "kinds": { "audio": both, "video": both },
            }))
            .await;
        assert_eq!(reply["type"], kind);
        reply["sdp"].as_str().unwrap().to_owned()
    }

    async fn remote(&mut self, endpoint: &str, kind: &str, sdp: &str) -> Value {
        self.request(json!({ "t": "remote", "endpoint": endpoint, "type": kind, "sdp": sdp }))
            .await
    }

    fn track(&self, endpoint: &str, kind: &str) -> Arc<TrackLocalStaticRTP> {
        self.tracks[&(endpoint.to_owned(), kind.to_owned())]
            .0
            .clone()
    }

    fn mid(&self, endpoint: &str, kind: &str) -> String {
        self.map
            .iter()
            .find(|(_, (e, k))| e == endpoint && k == kind)
            .map(|(mid, _)| mid.clone())
            .unwrap_or_else(|| panic!("no section for {endpoint} {kind}"))
    }

    fn state(&self, endpoint: &str) -> Option<&str> {
        self.states
            .iter()
            .rev()
            .find(|(e, _)| e == endpoint)
            .map(|(_, s)| s.as_str())
    }

    async fn close(self) {
        drop(self.socket);
        self.session.close().await;
        let _ = self.page.close().await;
    }
}

fn packet(sequence_number: u16, payload: &'static [u8]) -> webrtc::rtp::packet::Packet {
    let mut p = webrtc::rtp::packet::Packet::default();
    p.header.version = 2;
    p.header.sequence_number = sequence_number;
    p.header.timestamp = sequence_number as u32 * 3000;
    p.payload = Bytes::from_static(payload);
    p
}

/// Keeps sending `payload` on `track` until it arrives in `inbox` on
/// section `mid` (any section when `None`).
async fn deliver(
    track: &TrackLocalStaticRTP,
    payload: &'static [u8],
    inbox: &mut Inbox,
    mid: Option<&str>,
) {
    tokio::time::timeout(WAIT, async {
        let mut sequence_number = 500u16;
        loop {
            let _ = track.write_rtp(&packet(sequence_number, payload)).await;
            sequence_number += 1;
            match tokio::time::timeout(Duration::from_millis(20), inbox.received.recv()).await {
                Ok(Some(r)) if r.payload == payload && mid.is_none_or(|m| m == r.mid) => return,
                _ => {}
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{:?} did not cross", std::str::from_utf8(payload)));
}

/// Offer from `a`'s endpoint, answered by `b`'s, both applied.
async fn link(a: &mut Visitor, a_endpoint: &str, b: &mut Visitor, b_endpoint: &str) {
    let offer = a.describe(a_endpoint, "offer").await;
    let reply = b.remote(b_endpoint, "offer", &offer).await;
    assert_eq!(reply["t"], "ok", "{reply}");
    assert_eq!(
        reply["kinds"]["video"],
        json!({ "send": true, "recv": true })
    );
    let answer = b.describe(b_endpoint, "answer").await;
    let reply = a.remote(a_endpoint, "answer", &answer).await;
    assert_eq!(reply["t"], "ok", "{reply}");
    let (ae, be) = (a_endpoint.to_owned(), b_endpoint.to_owned());
    a.pump_until("first connected", |v| v.state(&ae) == Some("connected"))
        .await;
    b.pump_until("second connected", |v| v.state(&be) == Some("connected"))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_visitors_are_linked_through_their_sessions() {
    let media = Media::new(PEER_ID.to_owned());
    let mut a = visitor(&media).await;
    let mut b = visitor(&media).await;
    a.open("one").await;
    b.open("uno").await;

    let offer = a.describe("one", "offer").await;
    match Description::parse(&offer).unwrap().origin(PEER_ID) {
        Origin::Own(_) => {}
        other => panic!("the offer is not tagged as this box's: {other:?}"),
    }
    // The session gained sections for the endpoint, on the transport
    // it already had, and the data channel is untouched.
    assert_eq!(a.renegotiations, 1);
    assert_eq!(a.map.len(), 2);
    assert_eq!(a.agent_dc.ready_state(), RTCDataChannelState::Open);

    assert_eq!(b.remote("uno", "offer", &offer).await["t"], "ok");
    let answer = b.describe("uno", "answer").await;
    assert_eq!(a.remote("one", "answer", &answer).await["t"], "ok");
    a.pump_until("connected", |v| v.state("one") == Some("connected"))
        .await;
    b.pump_until("connected", |v| v.state("uno") == Some("connected"))
        .await;

    let (a_video, a_audio) = (a.mid("one", "video"), a.mid("one", "audio"));
    let (b_video, b_audio) = (b.mid("uno", "video"), b.mid("uno", "audio"));
    deliver(
        &a.track("one", "video"),
        b"video a",
        &mut b.inbox,
        Some(&b_video),
    )
    .await;
    deliver(
        &a.track("one", "audio"),
        b"audio a",
        &mut b.inbox,
        Some(&b_audio),
    )
    .await;
    deliver(
        &b.track("uno", "video"),
        b"video b",
        &mut a.inbox,
        Some(&a_video),
    )
    .await;
    deliver(
        &b.track("uno", "audio"),
        b"audio b",
        &mut a.inbox,
        Some(&a_audio),
    )
    .await;

    // A key-frame request from one page reaches the other's sender.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    while a.key_frames.try_recv().is_ok() {}
    let media_ssrc = b.inbox.ssrcs.lock().unwrap()[&b_video];
    b.page
        .write_rtcp(&[Box::new(PictureLossIndication {
            sender_ssrc: 0,
            media_ssrc,
        })])
        .await
        .unwrap();
    tokio::time::timeout(WAIT, a.key_frames.recv())
        .await
        .expect("the request crosses")
        .unwrap();

    let listed = media.list();
    assert_eq!(listed.len(), 2);
    assert!(listed
        .iter()
        .all(|e| e.state == "linked" && e.route == "call" && e.legs[0].leg == "session"));
    assert!(listed
        .iter()
        .all(|e| e.legs[0].packets_in > 0 && e.legs[0].packets_out > 0));

    a.close().await;
    b.close().await;
    assert!(media.list().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_description_is_taken_once_and_only_with_its_secret() {
    let media = Media::new(PEER_ID.to_owned());
    let mut a = visitor(&media).await;
    let mut b = visitor(&media).await;
    let mut c = visitor(&media).await;
    a.open("a").await;
    b.open("b").await;
    c.open("c").await;

    let offer = a.describe("a", "offer").await;
    let secret = Description::parse(&offer).unwrap().tag.unwrap().secret;
    let forged = offer.replace(&secret, &"0".repeat(secret.len()));
    assert_eq!(b.remote("b", "offer", &forged).await["t"], "error");
    // The endpoint that wrote it can't take it either.
    assert_eq!(a.remote("a", "offer", &offer).await["t"], "error");
    assert_eq!(b.remote("b", "offer", &offer).await["t"], "ok");
    // Taken: a second endpoint gets nothing from it.
    assert_eq!(c.remote("c", "offer", &offer).await["t"], "error");

    let answer = b.describe("b", "answer").await;
    let secret = Description::parse(&answer).unwrap().tag.unwrap().secret;
    let forged = answer.replace(&secret, &"0".repeat(secret.len()));
    assert_eq!(a.remote("a", "answer", &forged).await["t"], "error");
    // An answer is only for the endpoint whose offer it answers.
    let other_offer = c.describe("c", "offer").await;
    assert_eq!(c.remote("c", "answer", &answer).await["t"], "error");
    // The refused tries cost the right one nothing.
    assert_eq!(a.remote("a", "answer", &answer).await["t"], "ok");
    assert_eq!(a.remote("a", "answer", &answer).await["t"], "error");
    drop(other_offer);

    // Another box's description is recognised and not acted on yet.
    let foreign = c.describe("c", "offer").await.replace(PEER_ID, "yotherbox");
    let reply = b.remote("b", "offer", &foreign).await;
    assert_eq!(reply["t"], "error");
    assert!(reply["message"].as_str().unwrap().contains("another box"));

    a.close().await;
    b.close().await;
    c.close().await;
}

/// An ordinary peer with audio and video to send.
struct Native {
    pc: Arc<RTCPeerConnection>,
    audio: Arc<TrackLocalStaticRTP>,
    video: Arc<TrackLocalStaticRTP>,
    inbox: Inbox,
}

async fn native() -> Native {
    let pc = browser_pc().await;
    let inbox = inbox(&pc);
    let audio = track(MIME_TYPE_OPUS, "audio");
    let video = track(MIME_TYPE_VP8, "video");
    for t in [&audio, &video] {
        let sender = pc
            .add_track(t.clone() as Arc<dyn TrackLocal + Send + Sync>)
            .await
            .unwrap();
        tokio::spawn(async move { while sender.read_rtcp().await.is_ok() {} });
    }
    Native {
        pc,
        audio,
        video,
        inbox,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_visitor_and_an_ordinary_peer_are_linked_either_way_round() {
    let media = Media::new(PEER_ID.to_owned());

    // The visitor offers; the peer answers the agent's description
    // as it would any offer.
    let mut a = visitor(&media).await;
    a.open("call").await;
    let offer = a.describe("call", "offer").await;
    let mut peer = native().await;
    peer.pc
        .set_remote_description(RTCSessionDescription::offer(offer).unwrap())
        .await
        .unwrap();
    let answer = gathered(&peer.pc, peer.pc.create_answer(None).await.unwrap()).await;
    assert_eq!(a.remote("call", "answer", &answer).await["t"], "ok");
    connected(&peer.pc).await;
    a.pump_until("connected", |v| v.state("call") == Some("connected"))
        .await;
    let video = a.mid("call", "video");
    deliver(
        &a.track("call", "video"),
        b"to the peer",
        &mut peer.inbox,
        None,
    )
    .await;
    deliver(&peer.video, b"from the peer", &mut a.inbox, Some(&video)).await;
    deliver(&peer.audio, b"peer audio", &mut a.inbox, None).await;

    // The peer going away fails the endpoint.
    peer.pc.close().await.unwrap();
    tokio::time::timeout(Duration::from_secs(40), async {
        a.pump_until("failed", |v| v.state("call") == Some("failed"))
            .await;
    })
    .await
    .unwrap();
    a.close().await;

    // The peer offers; the visitor's endpoint answers.
    let mut b = visitor(&media).await;
    b.open("call").await;
    let mut peer = native().await;
    let offer = gathered(&peer.pc, peer.pc.create_offer(None).await.unwrap()).await;
    let reply = b.remote("call", "offer", &offer).await;
    assert_eq!(reply["t"], "ok", "{reply}");
    let answer = b.describe("call", "answer").await;
    match Description::parse(&answer).unwrap().origin(PEER_ID) {
        Origin::Own(_) => {}
        other => panic!("the answer is not tagged as this box's: {other:?}"),
    }
    peer.pc
        .set_remote_description(RTCSessionDescription::answer(answer).unwrap())
        .await
        .unwrap();
    connected(&peer.pc).await;
    b.pump_until("connected", |v| v.state("call") == Some("connected"))
        .await;
    let video = b.mid("call", "video");
    deliver(
        &b.track("call", "video"),
        b"to the caller",
        &mut peer.inbox,
        None,
    )
    .await;
    deliver(&peer.video, b"from the caller", &mut b.inbox, Some(&video)).await;

    b.close().await;
    let _ = peer.pc.close().await;
    assert!(media.list().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_endpoints_sections_go_to_the_next_one() {
    let media = Media::new(PEER_ID.to_owned());
    let mut a = visitor(&media).await;
    let mut b = visitor(&media).await;
    a.open("first").await;
    b.open("first").await;
    link(&mut a, "first", &mut b, "first").await;
    let b_video = b.mid("first", "video");
    deliver(
        &a.track("first", "video"),
        b"call one",
        &mut b.inbox,
        Some(&b_video),
    )
    .await;
    assert_eq!((a.renegotiations, b.renegotiations), (1, 1));

    // One page hangs up: the other's endpoint fails, as a connection
    // that lost its peer does.
    a.socket
        .push(&json!({ "t": "close", "endpoint": "first" }).to_string());
    b.pump_until("failed", |v| v.state("first") == Some("failed"))
        .await;
    b.socket
        .push(&json!({ "t": "close", "endpoint": "first" }).to_string());

    // A second call reuses both sessions' sections: nothing is
    // renegotiated, and media flows on the same ones.
    a.open("second").await;
    b.open("second").await;
    link(&mut a, "second", &mut b, "second").await;
    assert_eq!((a.renegotiations, b.renegotiations), (1, 1));
    assert_eq!(b.mid("second", "video"), b_video);
    deliver(
        &a.track("second", "video"),
        b"call two",
        &mut b.inbox,
        Some(&b_video),
    )
    .await;
    let a_audio = a.mid("second", "audio");
    deliver(
        &b.track("second", "audio"),
        b"call two back",
        &mut a.inbox,
        Some(&a_audio),
    )
    .await;

    // The page's socket going away ends what it opened.
    assert_eq!(media.list().len(), 2);
    let Visitor {
        socket,
        session,
        page,
        mut out,
        ..
    } = a;
    drop(socket);
    tokio::time::timeout(WAIT, async { while out.recv().await.is_some() {} })
        .await
        .expect("the socket's endpoints are closed");
    b.pump_until("failed", |v| v.state("second") == Some("failed"))
        .await;
    assert_eq!(media.list().len(), 1);
    session.close().await;
    let _ = page.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_has_a_limit_of_endpoints_and_says_what_it_refuses() {
    let media = Media::new(PEER_ID.to_owned());
    let mut a = visitor(&media).await;
    for n in 0..MAX_SESSION_ENDPOINTS {
        a.ok(json!({ "t": "open", "endpoint": format!("e{n}") }))
            .await;
    }
    assert_eq!(
        a.request(json!({ "t": "open", "endpoint": "one-more" }))
            .await["t"],
        "error"
    );
    assert_eq!(
        a.request(json!({ "t": "open", "endpoint": "e0" })).await["t"],
        "error"
    );
    a.socket
        .push(&json!({ "t": "close", "endpoint": "e0" }).to_string());
    a.ok(json!({ "t": "open", "endpoint": "one-more" })).await;

    for refused in [
        json!({ "t": "describe", "endpoint": "nope", "type": "offer", "kinds": { "audio": { "send": true, "recv": true } } }),
        json!({ "t": "describe", "endpoint": "e1", "type": "offer", "kinds": {} }),
        json!({ "t": "describe", "endpoint": "e1", "type": "answer", "kinds": { "audio": { "send": true, "recv": true } } }),
        json!({ "t": "remote", "endpoint": "e1", "type": "answer", "sdp": "v=0\r\nm=audio 9 RTP/SAVPF 111\r\n" }),
        json!({ "t": "remote", "endpoint": "e1", "type": "offer", "sdp": "not sdp" }),
        json!({ "t": "nonsense" }),
    ] {
        let reply = a.request(refused.clone()).await;
        assert_eq!(reply["t"], "error", "{refused} -> {reply}");
        assert!(reply["message"].is_string());
    }
    // Nothing above added a section to the session.
    assert_eq!(a.renegotiations, 0);
    a.close().await;
}
