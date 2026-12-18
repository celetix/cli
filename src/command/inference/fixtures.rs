//! Test-only TLS peers. Synthetic evidence NEVER supplies a hardware success.
use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use nodekit::certificate::Certificate;
use rcgen::KeyPair;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::TlsAcceptor;

pub struct Task(JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Debug)]
struct FixedCertificate(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedCertificate {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

fn server(key: &KeyPair, der: Vec<u8>, protocol: &[u8]) -> Arc<rustls::ServerConfig> {
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into();
    let signer = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
    let resolver = FixedCertificate(Arc::new(rustls::sign::CertifiedKey::new(
        vec![der.into()],
        signer,
    )));
    let mut config =
        rustls::ServerConfig::builder_with_provider(nodekit::https::transport_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols = vec![protocol.to_vec()];
    Arc::new(config)
}

pub struct Ca {
    pub address: SocketAddr,
    pub certificate: Certificate,
    pub challenges: Arc<AtomicUsize>,
    _task: Task,
}

impl Ca {
    pub fn key_id(&self) -> String {
        use sha2::{Digest as _, Sha256};
        format!("{:x}", Sha256::digest(self.certificate.spki()))
    }

    pub fn route(&self) -> (String, SocketAddr) {
        (self.key_id(), self.address)
    }

    pub async fn new(key: &KeyPair, ca: bool) -> Self {
        let certificate = Certificate::create_self_signed(key, ca).unwrap();
        Self::with_certificate(key, certificate).await
    }

    pub async fn with_certificate(key: &KeyPair, certificate: Certificate) -> Self {
        let config = server(key, certificate.der().to_vec(), b"h2");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let challenges = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&challenges);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (socket, _) = accepted.unwrap();
                        let config = Arc::clone(&config);
                        let count = Arc::clone(&count);
                        connections.spawn(async move {
                            let Ok(stream) = TlsAcceptor::from(config).accept(socket).await else { return };
                            let service = service_fn(move |request: Request<Incoming>| {
                                let count = Arc::clone(&count);
                                async move {
                                    let response = if request.method() == hyper::Method::HEAD {
                                        assert!(!request.headers().contains_key(hyper::header::AUTHORIZATION));
                                        Response::builder().status(405).header("allow", "POST").body(Full::new(Bytes::new())).unwrap()
                                    } else {
                                        assert_eq!(request.method(), hyper::Method::POST);
                                        assert!(request.headers().get(hyper::header::AUTHORIZATION).is_some_and(|h| h == "Bearer fixture-key"));
                                        assert_eq!(request.uri().path(), "/attestation");
                                        let body = Limited::new(request.into_body(), 512).collect().await.unwrap().to_bytes();
                                        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
                                        assert_eq!(value.as_object().unwrap().len(), 1);
                                        let encoded = value["nonce"].as_str().unwrap();
                                        let nonce = URL_SAFE_NO_PAD.decode(encoded).unwrap();
                                        assert_eq!(nonce.len(), 32);
                                        assert_eq!(URL_SAFE_NO_PAD.encode(nonce), encoded);
                                        count.fetch_add(1, Ordering::SeqCst);
                                        let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs().try_into().unwrap();
                                        let metadata = nodekit::session::Metadata::fresh(wall).unwrap();
                                        let body = serde_json::json!({"provider":"gcp","revision":"00000000","format":"intel-tdx-v4","manifest":URL_SAFE_NO_PAD.encode(b"fixture"),"report":"BAACAIEAAAA","auxiliary":"","session":metadata});
                                        Response::builder().status(200).header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap()))).unwrap()
                                    };
                                    Ok::<_, std::convert::Infallible>(response)
                                }
                            });
                            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(stream), service).await;
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Self {
            address,
            certificate,
            challenges,
            _task: Task(task),
        }
    }
}

/// Test-only byte relay. No TLS identity/config/signing key exists here.
pub struct Coordinator {
    pub address: SocketAddr,
    pub requests: Arc<Mutex<Vec<String>>>,
    forced: Arc<Mutex<Option<usize>>>,
    _task: Task,
}

impl Coordinator {
    pub fn force(&self, index: Option<usize>) {
        *self.forced.lock().unwrap() = index;
    }

    pub async fn new(targets: Vec<(String, SocketAddr)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        let forced = Arc::new(Mutex::new(None));
        let policy = Arc::clone(&forced);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (socket, _) = accepted.unwrap();
                        let targets = targets.clone();
                        let seen = Arc::clone(&seen);
                        let forced = *policy.lock().unwrap();
                        connections.spawn(async move {
                            let _ = tokio::time::timeout(Duration::from_secs(15), forward(socket, targets, forced, seen)).await;
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Self {
            address,
            requests,
            forced,
            _task: Task(task),
        }
    }
}

async fn forward(
    mut client: TcpStream,
    targets: Vec<(String, SocketAddr)>,
    forced: Option<usize>,
    seen: Arc<Mutex<Vec<String>>>,
) -> Result<(), nodekit::https::Error> {
    let mut parser = rustls::server::Acceptor::default();
    let mut original = Vec::new();
    let name = loop {
        let mut buffer = [0; 1024];
        let count = client.read(&mut buffer).await?;
        if count == 0 || original.len() + count > 64 * 1024 {
            return Err("incomplete/oversized ClientHello".into());
        }
        original.extend_from_slice(&buffer[..count]);
        let consumed = parser.read_tls(&mut std::io::Cursor::new(&buffer[..count]))?;
        if consumed != count {
            return Err("ClientHello parser limit".into());
        }
        match parser.accept() {
            Ok(Some(accepted)) => {
                break accepted
                    .client_hello()
                    .server_name()
                    .ok_or("missing SNI")?
                    .to_owned();
            }
            Ok(None) => {}
            Err(_) => return Err("invalid ClientHello".into()),
        }
    };
    let hint = nodekit::https::routing::ca_hint(&name)?;
    seen.lock().unwrap().push(name);
    let preferred = targets
        .iter()
        .position(|(key, _)| hint.as_ref() == Some(key));
    let order: Vec<usize> = forced.map_or_else(
        || {
            preferred
                .into_iter()
                .chain((0..targets.len()).filter(|index| Some(*index) != preferred))
                .collect()
        },
        |index| vec![index],
    );
    for index in order {
        let Some((_, address)) = targets.get(index) else {
            continue;
        };
        if let Ok(Ok(mut upstream)) =
            tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(address)).await
        {
            // Send the ORIGINAL record bytes, not a rebuilt ClientHello. The
            // backend owns TLS, including CertificateVerify/Finished/transcript.
            upstream.write_all(&original).await?;
            tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
            return Ok(());
        }
    }
    Err("no available CA".into())
}
