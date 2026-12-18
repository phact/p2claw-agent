//! The parts of a session description the media module reads and
//! writes itself: which sections it has, their directions, codecs and
//! header extensions, and the attribute that marks a description as
//! written by an agent.

use super::{Codec, Kind, MediaError};

/// Session-level attribute on every agent-written description:
/// `a=x-p2claw:<peer_id> <endpoint id> <secret>`.
pub const TAG_ATTRIBUTE: &str = "x-p2claw";

pub const ABS_SEND_TIME_URI: &str = "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time";

/// Who wrote a description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// No tag: an ordinary WebRTC peer.
    Native,
    /// This box.
    Own(Tag),
    /// Another box.
    Other(Tag),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    pub peer_id: String,
    pub endpoint: String,
    pub secret: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionKind {
    Media(Kind),
    Application,
    Other,
}

/// A media direction, from the point of view of whoever wrote the
/// description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Direction {
    pub send: bool,
    pub recv: bool,
}

impl Direction {
    pub const SENDRECV: Direction = Direction {
        send: true,
        recv: true,
    };
    pub const INACTIVE: Direction = Direction {
        send: false,
        recv: false,
    };

    fn parse(attribute: &str) -> Option<Direction> {
        let (send, recv) = match attribute {
            "sendrecv" => (true, true),
            "sendonly" => (true, false),
            "recvonly" => (false, true),
            "inactive" => (false, false),
            _ => return None,
        };
        Some(Direction { send, recv })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub kind: SectionKind,
    /// False when the section is rejected (port 0).
    pub accepted: bool,
    pub direction: Direction,
    pub codecs: Vec<Codec>,
    /// Negotiated id of the abs-send-time header extension, if offered.
    pub abs_send_time_id: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    pub sections: Vec<Section>,
    pub tag: Option<Tag>,
}

impl Description {
    pub fn parse(sdp: &str) -> Result<Description, MediaError> {
        let mut sections: Vec<Section> = Vec::new();
        let mut session_direction = Direction::SENDRECV;
        let mut tag = None;
        // (payload type, encoding name, fmtp) per section, resolved at the end.
        let mut formats: Vec<Vec<(u8, String, String)>> = Vec::new();
        let mut explicit: Vec<bool> = Vec::new();

        for line in sdp.lines() {
            let line = line.trim_end_matches('\r');
            if let Some(media) = line.strip_prefix("m=") {
                let mut parts = media.split_whitespace();
                let kind = match parts.next() {
                    Some("audio") => SectionKind::Media(Kind::Audio),
                    Some("video") => SectionKind::Media(Kind::Video),
                    Some("application") => SectionKind::Application,
                    Some(_) => SectionKind::Other,
                    None => return Err(MediaError::BadSdp("empty m= line".into())),
                };
                let port = parts
                    .next()
                    .and_then(|p| p.split('/').next())
                    .and_then(|p| p.parse::<u32>().ok())
                    .ok_or_else(|| MediaError::BadSdp("m= line without a port".into()))?;
                sections.push(Section {
                    kind,
                    accepted: port != 0,
                    direction: session_direction,
                    codecs: Vec::new(),
                    abs_send_time_id: None,
                });
                formats.push(Vec::new());
                explicit.push(false);
                continue;
            }
            let Some(attribute) = line.strip_prefix("a=") else {
                continue;
            };
            let (name, value) = attribute.split_once(':').unwrap_or((attribute, ""));
            let Some(section) = sections.last_mut() else {
                if let Some(d) = Direction::parse(name) {
                    session_direction = d;
                } else if name == TAG_ATTRIBUTE {
                    tag = Some(parse_tag(value)?);
                }
                continue;
            };
            let index = formats.len() - 1;
            if let Some(d) = Direction::parse(name) {
                section.direction = d;
                explicit[index] = true;
            } else if name == "rtpmap" {
                // a=rtpmap:<pt> <name>/<clock>[/<channels>]
                if let Some((pt, encoding)) = value.split_once(' ') {
                    if let Ok(pt) = pt.parse::<u8>() {
                        let name = encoding.split('/').next().unwrap_or("").to_string();
                        formats[index].push((pt, name, String::new()));
                    }
                }
            } else if name == "fmtp" {
                if let Some((pt, params)) = value.split_once(' ') {
                    if let Ok(pt) = pt.parse::<u8>() {
                        match formats[index].iter_mut().find(|f| f.0 == pt) {
                            Some(f) => f.2 = params.to_string(),
                            None => formats[index].push((pt, String::new(), params.to_string())),
                        }
                    }
                }
            } else if name == "extmap" {
                // a=extmap:<id>[/<direction>] <uri>
                if let Some((id, uri)) = value.split_once(' ') {
                    let id = id.split('/').next().and_then(|i| i.parse::<u8>().ok());
                    if uri.split_whitespace().next() == Some(ABS_SEND_TIME_URI) {
                        section.abs_send_time_id = id;
                    }
                }
            }
        }

        for (section, formats) in sections.iter_mut().zip(formats) {
            let SectionKind::Media(kind) = section.kind else {
                continue;
            };
            for (_, name, fmtp) in formats {
                if let Some(codec) = Codec::from_sdp(kind, &name, &fmtp) {
                    if !section.codecs.contains(&codec) {
                        section.codecs.push(codec);
                    }
                }
            }
        }
        if sections.is_empty() {
            return Err(MediaError::BadSdp("no media sections".into()));
        }
        Ok(Description { sections, tag })
    }

    /// Classifies the description by its tag.
    pub fn origin(&self, own_peer_id: &str) -> Origin {
        match &self.tag {
            None => Origin::Native,
            Some(t) if t.peer_id.eq_ignore_ascii_case(own_peer_id) => Origin::Own(t.clone()),
            Some(t) => Origin::Other(t.clone()),
        }
    }

    /// The one section of `kind`, if any. More than one is an error:
    /// an endpoint carries one audio and one video track each way.
    pub fn media(&self, kind: Kind) -> Result<Option<&Section>, MediaError> {
        let mut found = self
            .sections
            .iter()
            .filter(|s| s.kind == SectionKind::Media(kind));
        let first = found.next();
        if found.next().is_some() {
            return Err(MediaError::Unsupported(match kind {
                Kind::Audio => "more than one audio section",
                Kind::Video => "more than one video section",
            }));
        }
        Ok(first)
    }
}

fn parse_tag(value: &str) -> Result<Tag, MediaError> {
    let mut parts = value.split(' ');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(peer_id), Some(endpoint), Some(secret), None)
            if [peer_id, endpoint, secret].iter().all(|p| token(p)) =>
        {
            Ok(Tag {
                peer_id: peer_id.to_string(),
                endpoint: endpoint.to_string(),
                secret: secret.to_string(),
            })
        }
        _ => Err(MediaError::BadSdp(format!(
            "malformed a={TAG_ATTRIBUTE} attribute"
        ))),
    }
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Adds the tag to a description as a session-level attribute.
pub fn tagged(sdp: &str, tag: &Tag) -> String {
    let line = format!(
        "a={TAG_ATTRIBUTE}:{} {} {}\r\n",
        tag.peer_id, tag.endpoint, tag.secret
    );
    match sdp.find("\nm=") {
        Some(at) => format!("{}{line}{}", &sdp[..=at], &sdp[at + 1..]),
        None => format!("{sdp}{line}"),
    }
}

/// An answer to an offer written by this box, for the app to relay
/// back to the offering endpoint. Only the box reads it, by its tag:
/// the two endpoints are joined inside the agent, so it describes
/// what each kind does and no transport.
pub fn answer(kinds: &[Option<Direction>; 2]) -> String {
    let mut out = format!(
        "v=0\r\no=- {} 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n",
        rand::random::<u32>()
    );
    let mids: Vec<String> = Kind::ALL
        .iter()
        .filter(|k| kinds[k.index()].is_some())
        .enumerate()
        .map(|(i, _)| i.to_string())
        .collect();
    out.push_str(&format!("a=group:BUNDLE {}\r\n", mids.join(" ")));
    let mut mid = 0;
    for kind in Kind::ALL {
        let Some(direction) = kinds[kind.index()] else {
            continue;
        };
        let (payload_type, codec) = match kind {
            Kind::Audio => (111, "opus/48000/2"),
            Kind::Video => (96, "VP8/90000"),
        };
        let direction = match (direction.send, direction.recv) {
            (true, true) => "sendrecv",
            (true, false) => "sendonly",
            (false, true) => "recvonly",
            (false, false) => "inactive",
        };
        out.push_str(&format!(
            "m={} 9 UDP/TLS/RTP/SAVPF {payload_type}\r\nc=IN IP4 0.0.0.0\r\na=mid:{mid}\r\n\
a={direction}\r\na=rtcp-mux\r\na=rtpmap:{payload_type} {codec}\r\n",
            kind.as_str()
        ));
        mid += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_for_this_box_says_what_each_kind_does() {
        let kinds = [
            Some(Direction::SENDRECV),
            Some(Direction {
                send: false,
                recv: true,
            }),
        ];
        let tag = Tag {
            peer_id: "ypeer".into(),
            endpoint: "ep_1".into(),
            secret: "ab".into(),
        };
        let d = Description::parse(&tagged(&answer(&kinds), &tag)).unwrap();
        assert_eq!(d.tag, Some(tag));
        assert_eq!(
            d.media(Kind::Audio).unwrap().unwrap().direction,
            Direction::SENDRECV
        );
        let video = d.media(Kind::Video).unwrap().unwrap();
        assert_eq!((video.direction.send, video.direction.recv), (false, true));

        let audio_only = Description::parse(&answer(&[Some(Direction::SENDRECV), None])).unwrap();
        assert!(audio_only.media(Kind::Video).unwrap().is_none());
    }

    const OFFER: &str = "v=0\r\n\
o=- 1 2 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
a=group:BUNDLE 0 1\r\n\
m=audio 9 UDP/TLS/RTP/SAVPF 111 0\r\n\
a=mid:0\r\n\
a=sendrecv\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=fmtp:111 minptime=10;useinbandfec=1\r\n\
a=rtpmap:0 PCMU/8000\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96 97 102 104 106\r\n\
a=mid:1\r\n\
a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\n\
a=extmap:3/sendonly urn:3gpp:video-orientation\r\n\
a=sendonly\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=rtpmap:97 rtx/90000\r\n\
a=fmtp:97 apt=96\r\n\
a=rtpmap:102 H264/90000\r\n\
a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n\
a=rtpmap:104 H264/90000\r\n\
a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f\r\n\
a=rtpmap:106 H264/90000\r\n\
a=fmtp:106 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640032\r\n";

    #[test]
    fn parses_sections_directions_codecs_and_extension() {
        let d = Description::parse(OFFER).unwrap();
        assert_eq!(d.tag, None);
        let audio = d.media(Kind::Audio).unwrap().unwrap();
        assert_eq!(audio.direction, Direction::SENDRECV);
        assert_eq!(audio.codecs, vec![Codec::Opus]);
        assert_eq!(audio.abs_send_time_id, None);
        let video = d.media(Kind::Video).unwrap().unwrap();
        assert_eq!(
            video.direction,
            Direction {
                send: true,
                recv: false
            }
        );
        assert_eq!(
            video.codecs,
            vec![
                Codec::Vp8,
                Codec::H264 {
                    packetization_mode: 1
                },
                Codec::H264 {
                    packetization_mode: 0
                },
            ]
        );
        assert_eq!(video.abs_send_time_id, Some(2));
    }

    #[test]
    fn rejected_section_and_session_level_direction() {
        let sdp = "v=0\r\na=recvonly\r\nm=audio 9 RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n\
m=video 0 RTP/SAVPF 96\r\na=inactive\r\n";
        let d = Description::parse(sdp).unwrap();
        let audio = d.media(Kind::Audio).unwrap().unwrap();
        assert!(audio.accepted);
        assert_eq!(
            audio.direction,
            Direction {
                send: false,
                recv: true
            }
        );
        let video = d.media(Kind::Video).unwrap().unwrap();
        assert!(!video.accepted);
        assert_eq!(video.direction, Direction::INACTIVE);
    }

    #[test]
    fn two_sections_of_a_kind_are_refused() {
        let sdp = format!("{OFFER}m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 VP8/90000\r\n");
        let d = Description::parse(&sdp).unwrap();
        assert!(matches!(
            d.media(Kind::Video),
            Err(MediaError::Unsupported(_))
        ));
    }

    #[test]
    fn no_sections_is_bad_sdp() {
        assert!(matches!(
            Description::parse("v=0\r\ns=-\r\n"),
            Err(MediaError::BadSdp(_))
        ));
    }

    fn tag(peer: &str) -> Tag {
        Tag {
            peer_id: peer.into(),
            endpoint: "ep_01ABC".into(),
            secret: "5f2c".into(),
        }
    }

    #[test]
    fn tag_roundtrips_at_session_level() {
        let out = tagged(OFFER, &tag("ypeer"));
        let at = out.find("a=x-p2claw:ypeer ep_01ABC 5f2c\r\n").unwrap();
        assert!(at < out.find("m=audio").unwrap(), "tag must precede media");
        let d = Description::parse(&out).unwrap();
        assert_eq!(d.tag, Some(tag("ypeer")));
        // The rest of the description is untouched.
        assert_eq!(d.sections, Description::parse(OFFER).unwrap().sections);
    }

    #[test]
    fn origin_is_native_own_or_other() {
        let native = Description::parse(OFFER).unwrap();
        assert_eq!(native.origin("ypeer"), Origin::Native);
        let own = Description::parse(&tagged(OFFER, &tag("ypeer"))).unwrap();
        assert_eq!(own.origin("YPEER"), Origin::Own(tag("ypeer")));
        assert_eq!(own.origin("zother"), Origin::Other(tag("ypeer")));
    }

    #[test]
    fn malformed_tag_is_refused() {
        for bad in [
            "a=x-p2claw:onlyone\r\n",
            "a=x-p2claw:a b c d\r\n",
            "a=x-p2claw:a b c/d\r\n",
            "a=x-p2claw:\r\n",
        ] {
            let sdp = OFFER.replacen("a=group", &format!("{bad}a=group"), 1);
            assert!(
                matches!(Description::parse(&sdp), Err(MediaError::BadSdp(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_tag_inside_a_media_section_is_not_a_tag() {
        let sdp = format!("{OFFER}a=x-p2claw:ypeer ep_1 s\r\n");
        assert_eq!(Description::parse(&sdp).unwrap().tag, None);
    }
}
