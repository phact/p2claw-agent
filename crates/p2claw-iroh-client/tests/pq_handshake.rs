//! iroh's QUIC handshakes agree keys with the hybrid post-quantum
//! X25519MLKEM768, not plain X25519: iroh on aws-lc-rs and rustls's
//! `prefer-post-quantum` (ring has no ML-KEM). The dialer is a stock
//! `presets::Minimal` endpoint, as in production; the listener's
//! provider is the same aws-lc-rs default with each key exchange group
//! wrapped to record the one the handshake used.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey, TransportAddr};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SupportedKxGroup};
use rustls::{NamedGroup, ProtocolVersion};

const ALPN: &[u8] = b"p2claw-test/pq";

struct Recording {
    inner: &'static dyn SupportedKxGroup,
    used: Arc<Mutex<Vec<NamedGroup>>>,
}

impl fmt::Debug for Recording {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Recording({:?})", self.inner.name())
    }
}

impl SupportedKxGroup for Recording {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        self.inner.start()
    }

    // The server side of a TLS 1.3 handshake: the group it agreed on.
    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        self.used.lock().unwrap().push(self.inner.name());
        self.inner.start_and_complete(peer_pub_key)
    }

    fn name(&self) -> NamedGroup {
        self.inner.name()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.inner.usable_for_version(version)
    }
}

#[test]
fn aws_lc_rs_default_prefers_the_hybrid() {
    let groups = rustls::crypto::aws_lc_rs::default_provider().kx_groups;
    assert_eq!(groups[0].name(), NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn iroh_handshake_uses_x25519mlkem768() {
    let used = Arc::new(Mutex::new(Vec::new()));
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = provider
        .kx_groups
        .iter()
        .map(|g| {
            let g: &'static dyn SupportedKxGroup = Box::leak(Box::new(Recording {
                inner: *g,
                used: used.clone(),
            }));
            g
        })
        .collect();

    let listener = Endpoint::builder(presets::Minimal)
        .crypto_provider(Arc::new(provider as CryptoProvider))
        .secret_key(SecretKey::generate())
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .expect("bind listener");
    let port = listener
        .bound_sockets()
        .into_iter()
        .find_map(|s| s.is_ipv4().then(|| s.port()))
        .expect("listener binds IPv4");
    let accepting = tokio::spawn({
        let listener = listener.clone();
        async move {
            let conn = listener
                .accept()
                .await
                .expect("incoming")
                .await
                .expect("accept");
            let _ = conn.closed().await;
        }
    });

    let dialer = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .expect("bind dialer");
    let addr = EndpointAddr::from_parts(
        listener.id(),
        [TransportAddr::Ip(SocketAddr::new(
            Ipv4Addr::LOCALHOST.into(),
            port,
        ))],
    );
    let conn = tokio::time::timeout(Duration::from_secs(10), dialer.connect(addr, ALPN))
        .await
        .expect("handshake in time")
        .expect("connect");
    conn.close(0u32.into(), b"done");
    accepting.abort();

    assert_eq!(*used.lock().unwrap(), vec![NamedGroup::X25519MLKEM768]);
}
