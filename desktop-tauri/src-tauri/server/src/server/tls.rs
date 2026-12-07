//! Optional native HTTPS; certificate renewal keeps existing connections alive.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::serve::Listener;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HANDSHAKES: usize = 128;

#[cfg(unix)]
type ReloadSignal = tokio::signal::unix::Signal;
#[cfg(not(unix))]
type ReloadSignal = ();

fn reload_signal() -> std::io::Result<ReloadSignal> {
    #[cfg(unix)]
    {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
    }
    #[cfg(not(unix))]
    {
        Ok(())
    }
}

async fn reload_requested(signal: &mut ReloadSignal) {
    #[cfg(unix)]
    {
        if signal.recv().await.is_none() {
            std::future::pending::<()>().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = signal;
        std::future::pending::<()>().await;
    }
}

pub(super) async fn https_context(
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    // Existing URL builders use this header; derive it from the actual transport.
    request.headers_mut().insert(
        "x-forwarded-proto",
        axum::http::HeaderValue::from_static("https"),
    );
    let mut response = next.run(request).await;
    for (name, value) in response.headers_mut().iter_mut() {
        if name != axum::http::header::SET_COOKIE {
            continue;
        }
        if let Ok(cookie) = value.to_str() {
            let secure = cookie
                .split(';')
                .any(|part| part.trim().eq_ignore_ascii_case("secure"));
            if !secure {
                if let Ok(secure) = format!("{cookie}; Secure").parse() {
                    *value = secure;
                }
            }
        }
    }
    response
}

#[derive(Clone, PartialEq, Eq)]
struct FileStamp {
    modified: SystemTime,
    length: u64,
}

fn stamp(path: &Path) -> Result<FileStamp, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("TLS file {}: {error}", path.display()))?;
    Ok(FileStamp {
        modified: metadata
            .modified()
            .map_err(|error| error.to_string())?,
        length: metadata.len(),
    })
}

#[derive(Clone)]
pub(super) struct Settings {
    certificate: PathBuf,
    key: PathBuf,
    stamps: (FileStamp, FileStamp),
    acceptor: TlsAcceptor,
}

impl Settings {
    pub(super) fn from_env() -> Result<Option<Self>, String> {
        let path = |name| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        Self::from_paths(path("AGENT2API_TLS_CERT"), path("AGENT2API_TLS_KEY"))
    }

    fn from_paths(
        certificate: Option<PathBuf>,
        key: Option<PathBuf>,
    ) -> Result<Option<Self>, String> {
        match (certificate, key) {
            (None, None) => Ok(None),
            (Some(certificate), Some(key)) => {
                let stamps = (stamp(&certificate)?, stamp(&key)?);
                let acceptor = load_acceptor(&certificate, &key)?;
                Ok(Some(Self {
                    certificate,
                    key,
                    stamps,
                    acceptor,
                }))
            }
            _ => Err("AGENT2API_TLS_CERT and AGENT2API_TLS_KEY must both be set".into()),
        }
    }

    fn reload_if_changed(&mut self) -> Result<(), String> {
        let stamps = (stamp(&self.certificate)?, stamp(&self.key)?);
        if stamps != self.stamps {
            // Only replace the active configuration after both files validate.
            let acceptor = load_acceptor(&self.certificate, &self.key)?;
            self.acceptor = acceptor;
            self.stamps = stamps;
            super::logging::log(
                "[TLS]",
                "Certificate reloaded; established connections retained",
            );
        }
        Ok(())
    }
}

fn load_acceptor(certificate: &Path, key: &Path) -> Result<TlsAcceptor, String> {
    let certificates = CertificateDer::pem_file_iter(certificate)
        .map_err(|error| format!("TLS certificate {}: {error}", certificate.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("TLS certificate: {error}"))?;
    let private_key = PrivateKeyDer::from_pem_file(key)
        .map_err(|error| format!("TLS private key {}: {error}", key.display()))?;
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS protocol configuration: {error}"))?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)
        .map_err(|error| format!("TLS certificate/key pair: {error}"))?;
    // Match the existing Axum HTTP/1.1 feature set; do not advertise unsupported HTTP/2.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

type Handshake = Option<(TlsStream<TcpStream>, SocketAddr)>;

pub(super) struct TlsListener<L> {
    inner: L,
    settings: Settings,
    handshakes: JoinSet<Handshake>,
    reload: ReloadSignal,
}

impl<L> TlsListener<L> {
    pub(super) fn new(inner: L, settings: Settings) -> std::io::Result<Self> {
        Ok(Self {
            inner,
            settings,
            handshakes: JoinSet::new(),
            reload: reload_signal()?,
        })
    }
}

impl<L> Listener for TlsListener<L>
where
    L: Listener<Io = TcpStream, Addr = SocketAddr>,
{
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                completed = self.handshakes.join_next(), if !self.handshakes.is_empty() => {
                    if let Some(Ok(Some(connection))) = completed {
                        return connection;
                    }
                }
                (socket, address) = self.inner.accept(), if self.handshakes.len() < MAX_HANDSHAKES => {
                    let acceptor = self.settings.acceptor.clone();
                    // A silent or malformed client must not block other TLS handshakes.
                    self.handshakes.spawn(async move {
                        match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(socket)).await {
                            Ok(Ok(stream)) => Some((stream, address)),
                            _ => None,
                        }
                    });
                }
                _ = reload_requested(&mut self.reload) => {
                    if let Err(error) = self.settings.reload_if_changed() {
                        super::logging::log("[TLS]", &format!("Certificate reload failed; keeping current certificate: {error}"));
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::ConnectInfo, routing::get, serve::ListenerExt, Router};
    use tokio::io::AsyncWriteExt;

    const CERTIFICATE: &[u8] = include_bytes!("tls_fixtures/localhost-cert.pem");
    // This key is only for the localhost test certificate, never for a deployment.
    const KEY: &[u8] = include_bytes!("tls_fixtures/localhost-test-key.pem");

    fn fixture() -> (tempfile::TempDir, Settings) {
        let directory = tempfile::tempdir().unwrap();
        let certificate = directory.path().join("cert.pem");
        let key = directory.path().join("key.pem");
        std::fs::write(&certificate, CERTIFICATE).unwrap();
        std::fs::write(&key, KEY).unwrap();
        let settings = Settings::from_paths(Some(certificate), Some(key)).unwrap().unwrap();
        (directory, settings)
    }

    #[test]
    fn absent_tls_preserves_http_but_partial_or_invalid_tls_fails() {
        assert!(Settings::from_paths(None, None).unwrap().is_none());
        assert!(Settings::from_paths(Some("missing.pem".into()), None).is_err());
        assert!(Settings::from_paths(None, Some("missing.pem".into())).is_err());
        assert!(Settings::from_paths(Some("missing.pem".into()), Some("missing.key".into())).is_err());
        let (directory, _) = fixture();
        let certificate = directory.path().join("cert.pem");
        assert!(load_acceptor(&certificate, &certificate).is_err());
    }

    #[test]
    fn invalid_renewal_retains_current_certificate_then_recovers() {
        let (_directory, mut settings) = fixture();
        let previous = settings.stamps.clone();
        std::fs::write(&settings.key, b"incomplete renewal").unwrap();
        assert!(settings.reload_if_changed().is_err());
        assert!(settings.stamps == previous);
        std::fs::write(&settings.key, KEY).unwrap();
        settings.reload_if_changed().unwrap();
        assert!(settings.stamps == (stamp(&settings.certificate).unwrap(), stamp(&settings.key).unwrap()));
    }

    #[tokio::test]
    async fn silent_and_malformed_clients_do_not_block_https_or_shutdown() {
        let (_directory, settings) = fixture();
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let listener = TlsListener::new(socket, settings).unwrap()
            .tap_io(|_: &mut TlsStream<TcpStream>| {});
        let router = Router::new().route("/", get(|ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: axum::http::HeaderMap| async move {
            assert_eq!(headers["x-forwarded-proto"], "https");
            assert!(peer.ip().is_loopback());
            [(axum::http::header::SET_COOKIE, "test=value; HttpOnly")]
        })).layer(axum::middleware::from_fn(https_context));
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
                .with_graceful_shutdown(async move { let _ = stopped.await; })
                .await.unwrap();
        });
        let _silent_client = TcpStream::connect(address).await.unwrap();
        let mut malformed = TcpStream::connect(address).await.unwrap();
        malformed.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        malformed.shutdown().await.unwrap();
        let client = reqwest::Client::builder().no_proxy()
            .add_root_certificate(reqwest::Certificate::from_pem(CERTIFICATE).unwrap())
            .timeout(Duration::from_secs(3)).build().unwrap();
        let response = client.get(format!("https://localhost:{}/", address.port()))
            .header("x-forwarded-proto", "http").send().await.unwrap();
        assert!(response.status().is_success());
        assert_eq!(response.headers()[axum::http::header::SET_COOKIE], "test=value; HttpOnly; Secure");
        drop(response);
        drop(client);
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), server).await.unwrap().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn certificate_reload_waits_for_sighup() {
        let mut signal = reload_signal().unwrap();
        assert!(tokio::time::timeout(
            Duration::from_millis(20),
            reload_requested(&mut signal),
        ).await.is_err());
        // The signal handler is installed above; this targets only the test process.
        assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
        tokio::time::timeout(Duration::from_secs(3), reload_requested(&mut signal))
            .await.unwrap();
    }
}
