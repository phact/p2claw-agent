//! Named local port: `http://<app>-<alias>.localhost:<port>/` reaches
//! app `<app>` on the box `<alias>`.
//!
//! One loopback listener (IPv4 and IPv6) for every box and app, routed
//! by the request's `Host`. A request for another box takes the same
//! path as `/v1/proxy`: coordination resolves the alias only, and the
//! app is named to the hosting box alone. A request for this box's own
//! alias goes straight to the app's upstream.
//!
//! The port is well known and the names are guessable, so any page in
//! a local browser can aim requests at it. Two rules keep such pages
//! out: the `Host` must be a `.localhost` name (an attacker's domain
//! pointed at 127.0.0.1 is refused), and a request a browser marks as
//! coming from another origin is refused unless it is the user
//! following a link.

use std::convert::Infallible;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use p2claw_iroh_client::P2clawHost;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::local_api::{ApiBody, LocalApi};

pub const DEFAULT_PORT: u16 = 2529;
/// Port override.
pub const PORT_ENV: &str = "P2CLAW_LOCAL_PORT";
/// `true` / `1` turns the listener off.
pub const DISABLE_ENV: &str = "P2CLAW_AGENT_DISABLE_LOCAL_PORT";

/// The names' top-level label. Resolvers answer it with loopback
/// without being configured (RFC 6761).
const NAME_PARENT: &str = "localhost";

/// What `GET /v1/status` reports about the listener.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// `listening` or `off`.
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Loopback addresses bound.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    /// Why it is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Status {
    pub fn off(reason: impl Into<String>) -> Self {
        Self {
            state: "off".into(),
            reason: Some(reason.into()),
            ..Default::default()
        }
    }
}

/// `http://<app>-<alias>.localhost:<port>/`.
pub fn url_for(app: &str, alias: &str, port: u16) -> String {
    format!("http://{app}-{alias}.{NAME_PARENT}:{port}/")
}

/// Bind `port` on both loopback addresses. An address that can't be
/// bound is skipped; with none bound the listener is off. Port 0 picks
/// a free port, the same one for both.
pub async fn bind(port: u16) -> (Vec<TcpListener>, Status) {
    let mut listeners = Vec::new();
    let mut errors = Vec::new();
    let mut port = port;
    for ip in [
        std::net::IpAddr::from(Ipv4Addr::LOCALHOST),
        std::net::IpAddr::from(Ipv6Addr::LOCALHOST),
    ] {
        let addr = SocketAddr::new(ip, port);
        match TcpListener::bind(addr).await {
            Ok(l) => {
                if let Ok(local) = l.local_addr() {
                    port = local.port();
                }
                listeners.push(l);
            }
            Err(e) => errors.push(format!("{addr}: {e}")),
        }
    }
    if listeners.is_empty() {
        return (listeners, Status::off(errors.join("; ")));
    }
    for e in &errors {
        debug!(error = %e, "local names: address not bound");
    }
    let addresses = listeners
        .iter()
        .filter_map(|l| l.local_addr().ok())
        .map(|a| a.to_string())
        .collect();
    let status = Status {
        state: "listening".into(),
        port: Some(port),
        addresses,
        reason: None,
    };
    (listeners, status)
}

/// Serve `listeners` until `shutdown` flips to `true`.
pub fn spawn(listeners: Vec<TcpListener>, api: Arc<LocalApi>, shutdown: watch::Receiver<bool>) {
    for listener in listeners {
        let api = Arc::clone(&api);
        let mut shutdown = shutdown.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    r = listener.accept() => r,
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { return; }
                        continue;
                    }
                };
                let (tcp, _) = match accepted {
                    Ok(a) => a,
                    Err(e) => {
                        warn!(error = %e, "local names: accept failed");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let api = Arc::clone(&api);
                tokio::spawn(async move {
                    let svc = service_fn(move |req| {
                        let api = Arc::clone(&api);
                        async move { Ok::<_, Infallible>(handle(api, req).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .with_upgrades()
                        .await;
                });
            }
        });
    }
}

/// Start the listener as configured by the environment and return
/// what to report. Never fails: a port that can't be bound leaves the
/// listener off.
pub async fn start(api: Arc<LocalApi>, shutdown: watch::Receiver<bool>) -> Status {
    if env_true(DISABLE_ENV) {
        info!("{DISABLE_ENV} set; the local names port is off");
        return Status::off(format!("{DISABLE_ENV} is set"));
    }
    let port = match std::env::var(PORT_ENV) {
        Ok(v) if !v.trim().is_empty() => match v.trim().parse::<u16>() {
            Ok(p) => p,
            Err(_) => {
                warn!(value = %v, "{PORT_ENV} is not a port; using {DEFAULT_PORT}");
                DEFAULT_PORT
            }
        },
        _ => DEFAULT_PORT,
    };
    let (listeners, status) = bind(port).await;
    match &status.reason {
        Some(reason) => warn!(
            port,
            %reason,
            "local names port not bound; `<app>-<alias>.localhost` addresses are off \
             (set {PORT_ENV} to use another port)"
        ),
        None => info!(addresses = ?status.addresses, "local names port listening"),
    }
    spawn(listeners, api, shutdown);
    status
}

fn env_true(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| {
        let v = v.trim().to_ascii_lowercase();
        v == "true" || v == "1"
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Target {
    app: String,
    alias: String,
}

/// `Host` → the app and box it names. Only `<app>-<alias>.localhost`,
/// with or without a port, is accepted: no IP literal, no other
/// domain, no bare alias.
fn parse_host(host: &str) -> Option<Target> {
    if host.contains(['[', ']', '@', '/']) {
        return None;
    }
    let name = match host.rsplit_once(':') {
        Some((name, port)) => {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            name
        }
        None => host,
    };
    let parsed = P2clawHost::parse(&name.to_ascii_lowercase(), NAME_PARENT).ok()?;
    Some(Target {
        app: parsed.app?,
        alias: parsed.alias_label,
    })
}

/// Whether a browser sent the request on behalf of another origin.
/// Following a link to an app (a top-level navigation) is let
/// through; framing it, fetching from it, posting a form to it and
/// opening a WebSocket to it from another origin are not. Clients
/// that send none of these headers (curl, native programs) pass.
fn cross_origin(method: &hyper::Method, headers: &HeaderMap, host: &str) -> bool {
    let is = |name: &str, want: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case(want))
    };
    if let Some(origin) = headers.get(header::ORIGIN) {
        let own = format!("http://{host}");
        if !origin.to_str().is_ok_and(|o| o.eq_ignore_ascii_case(&own)) {
            return true;
        }
    }
    if headers.contains_key("sec-fetch-site")
        && !is("sec-fetch-site", "same-origin")
        && !is("sec-fetch-site", "none")
    {
        let navigation = (method == hyper::Method::GET || method == hyper::Method::HEAD)
            && is("sec-fetch-mode", "navigate")
            && is("sec-fetch-dest", "document");
        return !navigation;
    }
    false
}

fn refuse(status: StatusCode, msg: &str) -> Response<ApiBody> {
    let mut resp = Response::new(
        Full::new(Bytes::from(format!("p2claw: {msg}\n")))
            .map_err(|never| match never {})
            .boxed(),
    );
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    // A refused upgrade would otherwise hold its connection open.
    resp.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    resp
}

async fn handle(api: Arc<LocalApi>, mut req: Request<Incoming>) -> Response<ApiBody> {
    let Some(host) = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
    else {
        return refuse(StatusCode::MISDIRECTED_REQUEST, "no Host header");
    };
    let Some(target) = parse_host(&host) else {
        return refuse(
            StatusCode::MISDIRECTED_REQUEST,
            "this port serves http://<app>-<alias>.localhost names only",
        );
    };
    if cross_origin(req.method(), req.headers(), &host) {
        return refuse(
            StatusCode::FORBIDDEN,
            "requests from another origin are not accepted here",
        );
    }

    let own = api
        .state
        .read()
        .await
        .as_ref()
        .map(|s| (s.alias.clone(), s.parent_domain.clone()));
    if let Some((alias, parent)) = own {
        if alias == target.alias {
            return own_app(&api, req, &target, &parent).await;
        }
    }

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let uri = format!(
        "/v1/proxy/{}/{}{}",
        target.alias, target.app, path_and_query
    );
    match uri.parse() {
        Ok(uri) => *req.uri_mut() = uri,
        Err(_) => return refuse(StatusCode::BAD_REQUEST, "bad request path"),
    }
    crate::local_api::proxy_handler(&api, req).await
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

/// Request headers that describe the hop to us, not the request.
const HOP_BY_HOP: &[header::HeaderName] = &[
    header::CONNECTION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

/// One of this box's own apps, for a caller on this box: straight to
/// the app's upstream, whatever the route's visibility or sign-in
/// (the caller can reach that upstream anyway). Identity headers are
/// stripped and none are added, so the app sees an anonymous request.
async fn own_app(
    api: &LocalApi,
    mut req: Request<Incoming>,
    target: &Target,
    parent_domain: &str,
) -> Response<ApiBody> {
    let Some(route) = api.routes.get(&target.app).await else {
        return refuse(
            StatusCode::NOT_FOUND,
            &format!("no such app: {}", target.app),
        );
    };
    let websocket = is_websocket_upgrade(req.headers());
    let client_upgrade = websocket.then(|| hyper::upgrade::on(&mut req));

    let (mut parts, body) = req.into_parts();
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    parts.uri = match path_and_query.parse() {
        Ok(u) => u,
        Err(_) => return refuse(StatusCode::BAD_REQUEST, "bad request path"),
    };
    let names: Vec<_> = parts
        .headers
        .keys()
        .filter(|n| n.as_str().starts_with("x-p2claw-"))
        .cloned()
        .collect();
    for name in names {
        parts.headers.remove(name);
    }
    if !websocket {
        for name in HOP_BY_HOP {
            parts.headers.remove(name);
        }
    }
    // The address a visitor would use, as on every other path to the app.
    let host = format!("{}-{}.{parent_domain}", target.app, target.alias);
    match HeaderValue::from_str(&host) {
        Ok(v) => parts.headers.insert(header::HOST, v),
        Err(_) => return refuse(StatusCode::BAD_REQUEST, "bad host"),
    };
    let req = Request::from_parts(parts, body);

    let upstream = route.upstream_url();
    let sent = if let Some(sock) = p2claw_agent::validate::unix_upstream_path(upstream) {
        match UnixStream::connect(sock).await {
            Ok(s) => exchange(TokioIo::new(s), req).await,
            Err(e) => Err(e.to_string()),
        }
    } else {
        match connect_loopback(upstream).await {
            Ok(s) => exchange(TokioIo::new(s), req).await,
            Err(e) => Err(e),
        }
    };
    let mut resp = match sent {
        Ok(r) => r,
        Err(e) => {
            debug!(app = %target.app, error = %e, "local names: own app unreachable");
            return refuse(
                StatusCode::BAD_GATEWAY,
                &format!("could not reach {}: {e}", target.app),
            );
        }
    };
    if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(client_upgrade) = client_upgrade {
            let app_upgrade = hyper::upgrade::on(&mut resp);
            tokio::spawn(async move {
                if let (Ok(client), Ok(app)) = (client_upgrade.await, app_upgrade.await) {
                    let mut client = TokioIo::new(client);
                    let mut app = TokioIo::new(app);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut app).await;
                }
            });
        }
    }
    resp.map(until_error)
}

/// The upstream's body as far as it arrives: an error mid-body ends it.
fn until_error(body: Incoming) -> ApiBody {
    let frames = futures_util::stream::unfold(body, |mut body| async move {
        match body.frame().await {
            Some(Ok(frame)) => Some((Ok::<_, Infallible>(frame), body)),
            _ => None,
        }
    });
    StreamBody::new(frames).boxed()
}

async fn connect_loopback(upstream: &url::Url) -> Result<TcpStream, String> {
    let host = upstream
        .host_str()
        .ok_or("upstream has no host")?
        .to_string();
    let port = upstream
        .port_or_known_default()
        .ok_or("upstream has no port")?;
    let addrs =
        tokio::task::spawn_blocking(move || p2claw_agent::validate::resolve_loopback(&host, port))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
    let mut last = "no address".to_string();
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(s) => return Ok(s),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

async fn exchange<S>(io: TokioIo<S>, req: Request<Incoming>) -> Result<Response<Incoming>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Incoming>(io)
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    sender.send_request(req).await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(app: &str, alias: &str) -> Option<Target> {
        Some(Target {
            app: app.into(),
            alias: alias.into(),
        })
    }

    #[test]
    fn host_names_an_app_on_a_box() {
        let cases = [
            (
                "rex-odd-moon-8639.localhost",
                target("rex", "odd-moon-8639"),
            ),
            (
                "rex-odd-moon-8639.localhost:2529",
                target("rex", "odd-moon-8639"),
            ),
            (
                "REX-Odd-Moon-8639.LocalHost:2529",
                target("rex", "odd-moon-8639"),
            ),
            (
                "recipes-v2-blue-otter-7392.localhost",
                target("recipes-v2", "blue-otter-7392"),
            ),
            ("call-rosey.localhost:2529", target("call", "rosey")),
            (
                "rex-odd-moon-8639.localhost.",
                target("rex", "odd-moon-8639"),
            ),
            // No app named.
            ("odd-moon-8639.localhost", None),
            ("rosey.localhost", None),
            ("localhost", None),
            ("localhost:2529", None),
            // Not a .localhost name.
            ("127.0.0.1:2529", None),
            ("[::1]:2529", None),
            ("rex-odd-moon-8639.p2claw.com", None),
            ("rex-odd-moon-8639.localhost.evil.example", None),
            ("evil.example", None),
            ("a.rex-odd-moon-8639.localhost", None),
            // Malformed.
            ("rex-odd-moon-8639.localhost:", None),
            ("rex-odd-moon-8639.localhost:80a", None),
            ("user@rex-odd-moon-8639.localhost", None),
            ("", None),
        ];
        for (host, want) in cases {
            assert_eq!(parse_host(host), want, "{host}");
        }
    }

    #[test]
    fn requests_a_browser_sends_for_another_origin_are_refused() {
        const HOST: &str = "rex-odd-moon-8639.localhost:2529";
        const OWN: &str = "http://rex-odd-moon-8639.localhost:2529";
        struct Case {
            method: &'static str,
            origin: Option<&'static str>,
            site: Option<&'static str>,
            mode: Option<&'static str>,
            dest: Option<&'static str>,
            refused: bool,
        }
        let case = |method, origin, site, mode, dest, refused| Case {
            method,
            origin,
            site,
            mode,
            dest,
            refused,
        };
        let nav = (Some("navigate"), Some("document"));
        let cases = [
            // No browser headers: curl, native clients.
            case("GET", None, None, None, None, false),
            case("POST", None, None, None, None, false),
            // The app's own page.
            case("GET", None, Some("none"), nav.0, nav.1, false),
            case(
                "GET",
                None,
                Some("same-origin"),
                Some("cors"),
                Some("empty"),
                false,
            ),
            case(
                "POST",
                Some(OWN),
                Some("same-origin"),
                Some("cors"),
                Some("empty"),
                false,
            ),
            case("GET", Some(OWN), None, None, None, false),
            case(
                "GET",
                Some("HTTP://REX-odd-moon-8639.localhost:2529"),
                None,
                None,
                None,
                false,
            ),
            // A link followed from another site, or another local app.
            case("GET", None, Some("cross-site"), nav.0, nav.1, false),
            case("GET", None, Some("same-site"), nav.0, nav.1, false),
            case("HEAD", None, Some("cross-site"), nav.0, nav.1, false),
            // Framed, embedded or fetched by another site.
            case(
                "GET",
                None,
                Some("cross-site"),
                Some("navigate"),
                Some("iframe"),
                true,
            ),
            case(
                "GET",
                None,
                Some("cross-site"),
                Some("navigate"),
                Some("embed"),
                true,
            ),
            case(
                "GET",
                None,
                Some("cross-site"),
                Some("no-cors"),
                Some("image"),
                true,
            ),
            case(
                "GET",
                None,
                Some("cross-site"),
                Some("no-cors"),
                Some("script"),
                true,
            ),
            case(
                "GET",
                None,
                Some("cross-site"),
                Some("cors"),
                Some("empty"),
                true,
            ),
            case(
                "GET",
                None,
                Some("same-site"),
                Some("cors"),
                Some("empty"),
                true,
            ),
            case("GET", None, Some("cross-site"), None, None, true),
            case("GET", None, Some(""), nav.0, Some("empty"), true),
            // A form posted from another site: a navigation, but not a GET.
            case("POST", None, Some("cross-site"), nav.0, nav.1, true),
            case(
                "POST",
                Some("https://evil.example"),
                Some("cross-site"),
                nav.0,
                nav.1,
                true,
            ),
            // A foreign Origin is refused whatever else is claimed.
            case("GET", Some("https://evil.example"), None, None, None, true),
            case(
                "GET",
                Some("https://evil.example"),
                Some("cross-site"),
                nav.0,
                nav.1,
                true,
            ),
            case(
                "GET",
                Some("https://evil.example"),
                Some("cross-site"),
                Some("websocket"),
                Some("websocket"),
                true,
            ),
            case("GET", Some("null"), None, None, None, true),
            case(
                "GET",
                Some("http://notes-odd-moon-8639.localhost:2529"),
                None,
                None,
                None,
                true,
            ),
            case(
                "GET",
                Some("http://rex-odd-moon-8639.localhost:9999"),
                None,
                None,
                None,
                true,
            ),
            case(
                "GET",
                Some(OWN),
                Some("cross-site"),
                Some("cors"),
                Some("empty"),
                true,
            ),
        ];
        for c in cases {
            let mut headers = HeaderMap::new();
            let mut set = |name: &'static str, value: Option<&str>| {
                if let Some(v) = value {
                    headers.insert(name, HeaderValue::from_str(v).unwrap());
                }
            };
            set("origin", c.origin);
            set("sec-fetch-site", c.site);
            set("sec-fetch-mode", c.mode);
            set("sec-fetch-dest", c.dest);
            let method: hyper::Method = c.method.parse().unwrap();
            assert_eq!(
                cross_origin(&method, &headers, HOST),
                c.refused,
                "{} origin={:?} site={:?} mode={:?} dest={:?}",
                c.method,
                c.origin,
                c.site,
                c.mode,
                c.dest
            );
        }
    }

    #[tokio::test]
    async fn binds_both_loopback_addresses_on_one_port() {
        let (listeners, status) = bind(0).await;
        assert_eq!(status.state, "listening");
        let port = status.port.expect("port");
        assert_ne!(port, 0);
        assert!(!listeners.is_empty());
        for l in &listeners {
            let addr = l.local_addr().unwrap();
            assert!(addr.ip().is_loopback(), "{addr}");
            assert_eq!(addr.port(), port);
        }
        assert!(status.addresses.contains(&format!("127.0.0.1:{port}")));
    }

    #[tokio::test]
    async fn a_port_in_use_leaves_the_listener_off() {
        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = v4.local_addr().unwrap().port();
        // Hold the IPv6 side too where the host has one.
        let _v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await;
        let (listeners, status) = bind(port).await;
        assert!(listeners.is_empty());
        assert_eq!(status.state, "off");
        assert!(status.port.is_none());
        assert!(
            status.reason.as_deref().unwrap_or("").contains("127.0.0.1"),
            "{status:?}"
        );
    }

    #[test]
    fn url_names_the_app_first() {
        assert_eq!(
            url_for("rex", "odd-moon-8639", 2529),
            "http://rex-odd-moon-8639.localhost:2529/"
        );
    }
}
