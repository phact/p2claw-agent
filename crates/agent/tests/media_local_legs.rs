//! Two ordinary WebRTC peers joined through the agent's media module:
//! the first peer's offer goes in, the agent's own offer goes to the
//! second, and RTP and feedback cross between the two connections.
//! Runs on loopback candidates, with no browser and no network.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use p2claw_agent::media::link::LinkConfig;
use p2claw_agent::media::sdp::{Description, Origin, ABS_SEND_TIME_URI};
use p2claw_agent::media::{Kind, Media, MediaError};
use tokio::sync::mpsc;
use webrtc::api::interceptor_registry::{configure_nack, configure_rtcp_reports};
use webrtc::api::media_engine::{MediaEngine, MIME_TYPE_OPUS, MIME_TYPE_VP8};
use webrtc::api::setting_engine::SettingEngine;
use webrtc::api::APIBuilder;
use webrtc::ice::mdns::MulticastDnsMode;
use webrtc::interceptor::registry::Registry;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;
use webrtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use webrtc::rtcp::payload_feedbacks::receiver_estimated_maximum_bitrate::ReceiverEstimatedMaximumBitrate;
use webrtc::rtp::extension::abs_send_time_extension::AbsSendTimeExtension;
use webrtc::rtp::extension::HeaderExtension;
use webrtc::rtp_transceiver::rtp_codec::{
    RTCRtpCodecCapability, RTCRtpCodecParameters, RTCRtpHeaderExtensionCapability, RTPCodecType,
};
use webrtc::rtp_transceiver::rtp_transceiver_direction::RTCRtpTransceiverDirection;
use webrtc::rtp_transceiver::RTCPFeedback;
use webrtc::track::track_local::track_local_static_rtp::TrackLocalStaticRTP;
use webrtc::track::track_local::{TrackLocal, TrackLocalWriter};

const PEER_ID: &str = "ytestpeer";
const WAIT: Duration = Duration::from_secs(20);

#[derive(Debug)]
struct Received {
    kind: Kind,
    payload_type: u8,
    payload: Bytes,
    abs_send_time: Option<Bytes>,
}

#[derive(Debug, PartialEq)]
enum Rtcp {
    KeyFrame { media_ssrc: u32 },
    Bitrate(u64),
}

struct Peer {
    pc: Arc<RTCPeerConnection>,
    audio: Arc<TrackLocalStaticRTP>,
    video: Arc<TrackLocalStaticRTP>,
    video_ssrc: u32,
    received: mpsc::UnboundedReceiver<Received>,
    rtcp: mpsc::UnboundedReceiver<Rtcp>,
    /// SSRC of the video this peer receives.
    remote_video_ssrc: Arc<AtomicU32>,
}

/// An ordinary peer with its own payload types and, when
/// `extra_extension`, a header extension ahead of abs-send-time so its
/// id for that one differs from the agent's.
async fn peer(opus_pt: u8, vp8_pt: u8, extra_extension: bool) -> Peer {
    // The agent's `main` does this in production.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut engine = MediaEngine::default();
    engine
        .register_codec(
            RTCRtpCodecParameters {
                capability: RTCRtpCodecCapability {
                    mime_type: MIME_TYPE_OPUS.to_owned(),
                    clock_rate: 48000,
                    channels: 2,
                    sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
                    rtcp_feedback: vec![],
                },
                payload_type: opus_pt,
                ..Default::default()
            },
            RTPCodecType::Audio,
        )
        .unwrap();
    engine
        .register_codec(
            RTCRtpCodecParameters {
                capability: RTCRtpCodecCapability {
                    mime_type: MIME_TYPE_VP8.to_owned(),
                    clock_rate: 90000,
                    channels: 0,
                    sdp_fmtp_line: String::new(),
                    rtcp_feedback: vec![RTCPFeedback {
                        typ: "goog-remb".to_owned(),
                        parameter: String::new(),
                    }],
                },
                payload_type: vp8_pt,
                ..Default::default()
            },
            RTPCodecType::Video,
        )
        .unwrap();
    if extra_extension {
        engine
            .register_header_extension(
                RTCRtpHeaderExtensionCapability {
                    uri: "urn:ietf:params:rtp-hdrext:toffset".to_owned(),
                },
                RTPCodecType::Video,
                None,
            )
            .unwrap();
    }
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
    let mut settings = SettingEngine::default();
    settings.set_ice_multicast_dns_mode(MulticastDnsMode::Disabled);
    settings.set_include_loopback_candidate(true);
    let api = APIBuilder::new()
        .with_media_engine(engine)
        .with_interceptor_registry(registry)
        .with_setting_engine(settings)
        .build();
    let pc = Arc::new(
        api.new_peer_connection(RTCConfiguration::default())
            .await
            .unwrap(),
    );

    let track = |mime: &str, id: &str| {
        Arc::new(TrackLocalStaticRTP::new(
            RTCRtpCodecCapability {
                mime_type: mime.to_owned(),
                ..Default::default()
            },
            id.to_owned(),
            "peer".to_owned(),
        ))
    };
    let audio = track(MIME_TYPE_OPUS, "audio");
    let video = track(MIME_TYPE_VP8, "video");
    let audio_sender = pc
        .add_track(audio.clone() as Arc<dyn TrackLocal + Send + Sync>)
        .await
        .unwrap();
    let video_sender = pc
        .add_track(video.clone() as Arc<dyn TrackLocal + Send + Sync>)
        .await
        .unwrap();
    let video_ssrc = video_sender.get_parameters().await.encodings[0].ssrc;

    let (rtcp_tx, rtcp) = mpsc::unbounded_channel();
    tokio::spawn(async move { while audio_sender.read_rtcp().await.is_ok() {} });
    tokio::spawn(async move {
        while let Ok((packets, _)) = video_sender.read_rtcp().await {
            for packet in packets {
                let packet = packet.as_any();
                if let Some(pli) = packet.downcast_ref::<PictureLossIndication>() {
                    let _ = rtcp_tx.send(Rtcp::KeyFrame {
                        media_ssrc: pli.media_ssrc,
                    });
                } else if let Some(remb) = packet.downcast_ref::<ReceiverEstimatedMaximumBitrate>()
                {
                    let _ = rtcp_tx.send(Rtcp::Bitrate(remb.bitrate as u64));
                }
            }
        }
    });

    let (received_tx, received) = mpsc::unbounded_channel();
    let remote_video_ssrc = Arc::new(AtomicU32::new(0));
    let ssrc = remote_video_ssrc.clone();
    pc.on_track(Box::new(move |track, receiver, _| {
        let tx = received_tx.clone();
        let ssrc = ssrc.clone();
        Box::pin(async move {
            let kind = Kind::of(track.kind()).unwrap();
            if kind == Kind::Video {
                ssrc.store(track.ssrc(), Ordering::SeqCst);
            }
            let abs_id = receiver
                .get_parameters()
                .await
                .header_extensions
                .iter()
                .find(|e| e.uri == ABS_SEND_TIME_URI)
                .map(|e| e.id as u8);
            tokio::spawn(async move {
                while let Ok((packet, _)) = track.read_rtp().await {
                    let _ = tx.send(Received {
                        kind,
                        payload_type: packet.header.payload_type,
                        abs_send_time: abs_id.and_then(|id| packet.header.get_extension(id)),
                        payload: packet.payload,
                    });
                }
            });
        })
    }));

    Peer {
        pc,
        audio,
        video,
        video_ssrc,
        received,
        rtcp,
        remote_video_ssrc,
    }
}

/// Sets `description` locally and returns it with candidates gathered.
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
    .expect("peer connects to the agent");
}

fn packet(sequence_number: u16, payload: &'static [u8]) -> webrtc::rtp::packet::Packet {
    let mut p = webrtc::rtp::packet::Packet::default();
    p.header.version = 2;
    p.header.sequence_number = sequence_number;
    p.header.timestamp = sequence_number as u32 * 3000;
    p.payload = Bytes::from_static(payload);
    p
}

/// Keeps sending `payload` on `track` until `to` has received it as
/// `kind`, and returns that packet.
async fn deliver(
    track: &TrackLocalStaticRTP,
    stamp: Option<u64>,
    payload: &'static [u8],
    kind: Kind,
    to: &mut mpsc::UnboundedReceiver<Received>,
) -> Received {
    tokio::time::timeout(WAIT, async {
        let mut sequence_number = 100u16;
        loop {
            let p = packet(sequence_number, payload);
            sequence_number += 1;
            match stamp {
                Some(timestamp) => {
                    let ext = HeaderExtension::AbsSendTime(AbsSendTimeExtension { timestamp });
                    let _ = track.write_rtp_with_extensions(&p, &[ext]).await;
                }
                None => {
                    let _ = track.write_rtp(&p).await;
                }
            }
            match tokio::time::timeout(Duration::from_millis(20), to.recv()).await {
                Ok(Some(r)) if r.kind == kind && r.payload == payload => return r,
                _ => {}
            }
        }
    })
    .await
    .expect("media crosses the agent")
}

async fn expect_rtcp(rx: &mut mpsc::UnboundedReceiver<Rtcp>, want: impl Fn(&Rtcp) -> bool) -> Rtcp {
    tokio::time::timeout(WAIT, async {
        loop {
            let got = rx.recv().await.expect("rtcp reader alive");
            if want(&got) {
                return got;
            }
        }
    })
    .await
    .expect("feedback crosses the agent")
}

struct Call {
    media: Media,
    endpoint: String,
    first: Peer,
    second: Peer,
}

/// What the second peer does with video.
#[derive(Clone, Copy, PartialEq)]
enum SecondVideo {
    Both,
    OnlyReceives,
    OnlySends,
}

async fn call(config: LinkConfig) -> Call {
    call_with(config, SecondVideo::Both).await
}

/// Joins two peers through the agent with the two-step flow.
async fn call_with(config: LinkConfig, second_video: SecondVideo) -> Call {
    let media = Media::with_config(PEER_ID.to_owned(), config);
    // Different payload types and extension ids from the agent's own
    // (111 / 96, abs-send-time at 1) on the first leg.
    let first = peer(109, 120, true).await;
    let second = peer(111, 96, false).await;
    if second_video == SecondVideo::OnlyReceives {
        for sender in second.pc.get_senders().await {
            if sender
                .track()
                .await
                .is_some_and(|t| t.kind() == RTPCodecType::Video)
            {
                second.pc.remove_track(&sender).await.unwrap();
            }
        }
        for t in second.pc.get_transceivers().await {
            if t.kind() == RTPCodecType::Video {
                t.set_direction(RTCRtpTransceiverDirection::Recvonly).await;
            }
        }
    }

    let offer = gathered(&first.pc, first.pc.create_offer(None).await.unwrap()).await;
    let agent_offer = media.offer("call", &offer).await.unwrap();
    assert_eq!(agent_offer.kind, "offer");
    match Description::parse(&agent_offer.sdp)
        .unwrap()
        .origin(PEER_ID)
    {
        Origin::Own(tag) => assert_eq!(tag.endpoint, agent_offer.endpoint),
        other => panic!("the agent's offer is not tagged as its own: {other:?}"),
    }
    assert_eq!(media.list()[0].state, "pending");

    second
        .pc
        .set_remote_description(RTCSessionDescription::offer(agent_offer.sdp.clone()).unwrap())
        .await
        .unwrap();
    if second_video == SecondVideo::OnlySends {
        for t in second.pc.get_transceivers().await {
            if t.kind() == RTPCodecType::Video {
                t.set_direction(RTCRtpTransceiverDirection::Sendonly).await;
            }
        }
    }
    let answer = gathered(&second.pc, second.pc.create_answer(None).await.unwrap()).await;
    let agent_answer = media.answer(&agent_offer.endpoint, &answer).await.unwrap();
    assert_eq!(agent_answer.kind, "answer");
    assert_eq!(agent_answer.endpoint, agent_offer.endpoint);
    // The agent stands in for the second peer towards the first.
    let video = Description::parse(&agent_answer.sdp).unwrap();
    let video = video.media(Kind::Video).unwrap().unwrap().direction;
    assert_eq!(
        (video.send, video.recv),
        match second_video {
            SecondVideo::Both => (true, true),
            SecondVideo::OnlyReceives => (false, true),
            SecondVideo::OnlySends => (true, false),
        }
    );
    first
        .pc
        .set_remote_description(RTCSessionDescription::answer(agent_answer.sdp).unwrap())
        .await
        .unwrap();

    connected(&first.pc).await;
    connected(&second.pc).await;
    Call {
        media,
        endpoint: agent_offer.endpoint,
        first,
        second,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn media_and_feedback_cross_between_two_native_peers() {
    let mut c = call(LinkConfig {
        max_video_bitrate: 1_000_000,
    })
    .await;

    // First to second: the second leg's payload types, and the
    // send-time stamp intact under the second leg's extension id.
    let got = deliver(
        &c.first.video,
        Some(0x00ab_cdef),
        b"video one",
        Kind::Video,
        &mut c.second.received,
    )
    .await;
    assert_eq!(got.payload_type, 96);
    assert_eq!(got.abs_send_time.as_deref(), Some(&[0xab, 0xcd, 0xef][..]));
    let got = deliver(
        &c.first.audio,
        None,
        b"audio one",
        Kind::Audio,
        &mut c.second.received,
    )
    .await;
    assert_eq!(got.payload_type, 111);

    // Second to first: the first peer's own payload types.
    let got = deliver(
        &c.second.video,
        Some(0x0012_3456),
        b"video two",
        Kind::Video,
        &mut c.first.received,
    )
    .await;
    assert_eq!(got.payload_type, 120);
    assert_eq!(got.abs_send_time.as_deref(), Some(&[0x12, 0x34, 0x56][..]));
    let got = deliver(
        &c.second.audio,
        None,
        b"audio two",
        Kind::Audio,
        &mut c.first.received,
    )
    .await;
    assert_eq!(got.payload_type, 109);

    // A key-frame request from the second peer reaches the first,
    // naming the first peer's own stream. Wait out the one sent when
    // the link came up, which shares the once-a-second allowance.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    while c.first.rtcp.try_recv().is_ok() {}
    let media_ssrc = c.second.remote_video_ssrc.load(Ordering::SeqCst);
    assert_ne!(media_ssrc, 0);
    c.second
        .pc
        .write_rtcp(&[Box::new(PictureLossIndication {
            sender_ssrc: 0,
            media_ssrc,
        })])
        .await
        .unwrap();
    let got = expect_rtcp(&mut c.first.rtcp, |r| matches!(r, Rtcp::KeyFrame { .. })).await;
    assert_eq!(
        got,
        Rtcp::KeyFrame {
            media_ssrc: c.first.video_ssrc
        }
    );

    // With no estimate from the receiver the sender is held to the cap;
    // an estimate below it is passed on.
    expect_rtcp(&mut c.first.rtcp, |r| *r == Rtcp::Bitrate(1_000_000)).await;
    c.second
        .pc
        .write_rtcp(&[Box::new(ReceiverEstimatedMaximumBitrate {
            sender_ssrc: 0,
            bitrate: 250_000.0,
            ssrcs: vec![media_ssrc],
        })])
        .await
        .unwrap();
    expect_rtcp(&mut c.first.rtcp, |r| *r == Rtcp::Bitrate(250_000)).await;

    let listed = c.media.list();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state, "linked");
    assert_eq!(listed[0].route, "call");
    assert_eq!(listed[0].legs.len(), 2);
    assert!(listed[0]
        .legs
        .iter()
        .all(|l| l.packets_in > 0 && l.packets_out > 0));

    assert!(c.media.close(&c.endpoint).await);
    assert!(c.media.list().is_empty());
    assert!(!c.media.close(&c.endpoint).await);
    let _ = c.first.pc.close().await;
    let _ = c.second.pc.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn video_flows_one_way_when_the_second_peer_only_receives_or_only_sends() {
    let mut c = call_with(LinkConfig::default(), SecondVideo::OnlyReceives).await;
    let got = deliver(
        &c.first.video,
        None,
        b"to the watcher",
        Kind::Video,
        &mut c.second.received,
    )
    .await;
    assert_eq!(got.payload_type, 96);
    // Audio still goes both ways.
    deliver(
        &c.second.audio,
        None,
        b"audio back",
        Kind::Audio,
        &mut c.first.received,
    )
    .await;
    c.media.close_all().await;
    let _ = c.first.pc.close().await;
    let _ = c.second.pc.close().await;

    let mut c = call_with(LinkConfig::default(), SecondVideo::OnlySends).await;
    let got = deliver(
        &c.second.video,
        None,
        b"from the camera",
        Kind::Video,
        &mut c.first.received,
    )
    .await;
    assert_eq!(got.payload_type, 120);
    deliver(
        &c.first.audio,
        None,
        b"audio out",
        Kind::Audio,
        &mut c.second.received,
    )
    .await;
    c.media.close_all().await;
    let _ = c.first.pc.close().await;
    let _ = c.second.pc.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_closing_its_connection_ends_the_endpoint() {
    let c = call(LinkConfig::default()).await;
    assert_eq!(c.media.list().len(), 1);
    c.first.pc.close().await.unwrap();
    tokio::time::timeout(Duration::from_secs(60), async {
        while !c.media.list().is_empty() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the endpoint goes away once a peer is gone");
    let _ = c.second.pc.close().await;
}

#[tokio::test]
async fn descriptions_the_agent_cannot_link_yet_are_refused() {
    let media = Media::new(PEER_ID.to_owned());
    let first = peer(111, 96, false).await;
    let offer = gathered(&first.pc, first.pc.create_offer(None).await.unwrap()).await;

    let agent_offer = media.offer("call", &offer).await.unwrap();
    // The agent's own description handed back to it: two endpoints of this box.
    assert!(matches!(
        media.offer("call", &agent_offer.sdp).await,
        Err(MediaError::Unsupported(_))
    ));
    // One written by another box.
    let other = agent_offer.sdp.replace(PEER_ID, "yotherbox");
    assert!(matches!(
        media.answer(&agent_offer.endpoint, &other).await,
        Err(MediaError::Unsupported(_))
    ));
    assert!(matches!(
        media.answer("ep_nope", &offer).await,
        Err(MediaError::NotFound)
    ));
    assert!(matches!(
        media.offer("call", "not sdp").await,
        Err(MediaError::BadSdp(_))
    ));

    // The refused answer left the pending endpoint in place.
    assert_eq!(media.list().len(), 1);
    media.close_all().await;
    assert!(media.list().is_empty());
    let _ = first.pc.close().await;
}
