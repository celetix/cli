//! CLI owns actual-peer CA appraisal. Nodekit supplies low-level primitives only.
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nodekit::{
    certificate::{self, Certificate},
    https::{Connection, routing},
    providers::gcp::expected::Expected,
    session::{self, Metadata, Session},
    verification::{self, Evidence, EvidenceBody, Verifier as _, tdx},
};
use sha2::{Digest as _, Sha256};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout, timeout_at},
};
use url::Url;

use super::image::Images;

const CONNECT_LIMIT: Duration = Duration::from_secs(10);
const EXCHANGE_LIMIT: Duration = Duration::from_secs(10);
const PREPARATION_LIMIT: Duration = Duration::from_mins(45);
const APPRAISAL_LIMIT: Duration = Duration::from_secs(120);
const TRUST_LIFETIME: Duration = Duration::from_secs(3600);
const TRUST_ENTRIES: usize = 8;

#[derive(Debug, thiserror::Error)]
pub(super) enum Failure {
    #[error("Could not initialize the inference CA connection.")]
    Configuration,
    #[error("A valid CELETIX_API_KEY is required for CA session initialization.")]
    ApiKey,
    #[error("Could not establish the CA TLS connection.")]
    Transport,
    #[error("The CA attestation exchange timed out.")]
    ExchangeTimeout,
    #[error("The CA returned invalid attestation evidence.")]
    Response,
    #[error("The CA certificate is invalid or expired.")]
    Certificate,
    #[error("Independent CA image reconstruction failed; inspect the preparation log.")]
    Preparation,
    #[error("The CA measurements differ from the independently reconstructed CA image.")]
    Image,
    #[error("The CA key or build changed during image preparation.")]
    Changed,
    #[error("The CA evidence does not match this challenge or TLS certificate.")]
    Binding,
    #[error("Could not obtain valid Intel collateral.")]
    Collateral,
    #[error("CA hardware attestation verification failed.")]
    Hardware,
    #[error("The CA does not satisfy the required TCB policy.")]
    Tcb,
    #[error("The CA verification expired before completion.")]
    Expired,
    #[error("Could not establish a valid verification time.")]
    Clock,
    #[error("Could not generate an attestation challenge.")]
    Entropy,
}

#[derive(Clone)]
struct VerifiedCa {
    certificate: Certificate,
    key_id: String,
    verified_at: i64,
    expires_at: i64,
    deadline: Instant,
}

impl VerifiedCa {
    fn reusable(&self, actual: &Certificate, wall: i64, monotonic: Instant) -> bool {
        // Full SPKI equality, not DER equality, a hint, or captured signature bytes.
        self.certificate.spki() == actual.spki()
            && wall >= self.verified_at
            && wall < self.expires_at
            && wall >= actual.not_before()
            && wall < actual.not_after()
            && monotonic < self.deadline
    }
}

struct Connected {
    connection: Connection,
    trust: VerifiedCa,
    reused: bool,
    session_deadline: Instant,
}

struct Proxy {
    authorization: hyper::header::HeaderValue,
    endpoint: Url,
    images: Images,
    trusted: Vec<VerifiedCa>,
    sessions: BTreeMap<String, Session>,
    hint: Option<String>,
}

impl Proxy {
    fn new(network: &crate::config::Network) -> Result<Self, Failure> {
        let endpoint = crate::config::endpoint(network.endpoint.as_str(), false, false)
            .map_err(|_| Failure::Configuration)?;
        if endpoint.scheme() != "https" {
            return Err(Failure::Configuration);
        }

        let authorization = std::env::var("CELETIX_API_KEY")
            .ok()
            .and_then(|key| session::bearer_header(&key))
            .ok_or(Failure::ApiKey)?;
        Ok(Self {
            authorization,
            endpoint,
            images: Images::new().map_err(|_| Failure::Configuration)?,
            trusted: Vec::new(),
            sessions: BTreeMap::new(),
            hint: None,
        })
    }

    async fn connect(&mut self) -> Result<Connected, Failure> {
        routing::ca_name(self.hint.as_deref()).map_err(|_| Failure::Transport)?;
        let host = self
            .endpoint
            .host_str()
            .ok_or(Failure::Configuration)?
            .trim_matches(['[', ']']);
        let port = self
            .endpoint
            .port_or_known_default()
            .ok_or(Failure::Configuration)?;
        let socket = timeout(CONNECT_LIMIT, TcpStream::connect((host, port)))
            .await
            .map_err(|_| Failure::Transport)?
            .map_err(|_| Failure::Transport)?;
        socket.set_nodelay(true).map_err(|_| Failure::Transport)?;
        let mut connection = timeout(
            CONNECT_LIMIT,
            Connection::connect_ca_routed_stream(socket, self.hint.as_deref()),
        )
        .await
        .map_err(|_| Failure::Transport)?
        .map_err(|_| Failure::Transport)?;

        let wall = now()?;
        let certificate =
            Certificate::verify_self_signed(connection.peer_certificate(), true, wall)
                .map_err(|_| Failure::Certificate)?;
        let monotonic = Instant::now();
        self.trusted.retain(|state| {
            wall >= state.verified_at && wall < state.expires_at && monotonic < state.deadline
        });
        self.sessions
            .retain(|_, session| session.root_at(wall).is_some());
        let cached = self
            .trusted
            .iter()
            .find(|state| {
                state.reusable(&certificate, wall, monotonic)
                    && self.sessions.contains_key(&state.key_id)
            })
            .cloned();
        let (trust, reused) = if let Some(mut trust) = cached {
            // Keep the original attestation limit; a shorter new TLS leaf may
            // shorten connection use but renewal never extends trust.
            trust.expires_at = trust.expires_at.min(certificate.not_after());
            trust.deadline = trust.deadline.min(wall_deadline(trust.expires_at)?);
            trust.certificate = certificate;
            confirm_reused_connection(&mut connection).await?;
            if !trust.reusable(&trust.certificate, now()?, Instant::now()) {
                return Err(Failure::Expired);
            }
            (trust, true)
        } else {
            let (trust, candidate) = self.verify_ca(&mut connection, certificate).await?;
            // Reappraisal does not rotate a surviving same-CA root.
            let wall = now()?;
            self.sessions
                .retain(|_, session| session.root_at(wall).is_some());
            self.sessions
                .entry(trust.key_id.clone())
                .or_insert(candidate);
            (trust, false)
        };
        let valid_at = now()?;
        let session_deadline = self
            .sessions
            .get(&trust.key_id)
            .filter(|s| s.root_at(valid_at).is_some())
            .ok_or(Failure::Expired)?
            .deadline();
        // Bound the secret store independently of trust expiry. Discarding a
        // local handle is not a remote revocation.
        if self.sessions.len() > TRUST_ENTRIES
            && let Some(old) = self
                .sessions
                .iter()
                .filter(|(k, _)| *k != &trust.key_id)
                .min_by_key(|(_, s)| s.deadline())
                .map(|(k, _)| k.clone())
        {
            self.sessions.remove(&old);
        }
        // Only complete appraisal/reuse publishes actual-key routing state.
        self.hint = Some(trust.key_id.clone());
        self.trusted.retain(|state| state.key_id != trust.key_id);
        if self.trusted.len() == TRUST_ENTRIES {
            self.trusted.remove(0);
        }
        self.trusted.push(trust.clone());
        Ok(Connected {
            connection,
            trust,
            reused,
            session_deadline,
        })
    }

    async fn verify_ca(
        &self,
        connection: &mut Connection,
        certificate: Certificate,
    ) -> Result<(VerifiedCa, Session), Failure> {
        let (first, first_nonce, provisional) = challenge(connection, &self.authorization).await?;
        // Authenticate the initial key-bound candidate before spending a build
        // slot. This is NOT image approval. Reuse only collateral, never this
        // Quote/verdict, after potentially long image preparation.
        let first_evidence = bound_evidence(&first, &first_nonce, &certificate)?;
        let first_binding = nodekit::attestation::report_data(&first_nonce, certificate.spki());
        let collateral = connection
            .while_open(timeout(APPRAISAL_LIMIT, async {
                let collateral =
                    verification::fetch_intel_collateral(&first_evidence, first_binding)
                        .await
                        .map_err(|_| Failure::Collateral)?;
                authenticate(&first_evidence, first_binding, &collateral).await?;
                Ok::<_, Failure>(collateral)
            }))
            .await
            .map_err(|_| Failure::Transport)?
            .map_err(|_| Failure::Expired)??;
        let expected = connection
            .while_open(timeout(PREPARATION_LIMIT, self.images.measure(&first)))
            .await
            .map_err(|_| Failure::Transport)?
            .map_err(|_| Failure::Expired)?
            .map_err(|error| {
                eprintln!("CA preparation: {error}");
                Failure::Preparation
            })?;
        let started = now()?;
        let start = Instant::now();
        timeout_at(start + APPRAISAL_LIMIT, async {
            let (fresh, nonce, metadata) = challenge(connection, &self.authorization).await?;
            if metadata.id == provisional.id {
                return Err(Failure::Response);
            }
            if !first.same_build(&fresh) || connection.spki() != certificate.spki() {
                return Err(Failure::Changed);
            }
            let evidence = bound_evidence(&fresh, &nonce, &certificate)?;
            let binding = nodekit::attestation::report_data(&nonce, certificate.spki());
            let quote = connection
                .while_open(authenticate(&evidence, binding, &collateral))
                .await
                .map_err(|_| Failure::Transport)??;
            Self::approve_ca(&quote, &expected)?;
            let collateral_expires = i64::try_from(quote.claims().earliest_expiration_date)
                .map_err(|_| Failure::Expired)?;
            let completed = now()?;
            let expires_at = check_freshness(&certificate, started, completed, collateral_expires)?;
            let deadline = (start + TRUST_LIFETIME).min(wall_deadline(expires_at)?);
            if Instant::now() >= start + APPRAISAL_LIMIT || Instant::now() >= deadline {
                return Err(Failure::Expired);
            }
            let root = connection
                .session_root(&metadata)
                .map_err(|_| Failure::Response)?;
            let session = Session::new(metadata, root, completed).map_err(|_| Failure::Expired)?;
            Ok((
                VerifiedCa {
                    key_id: format!("{:x}", Sha256::digest(certificate.spki())),
                    certificate,
                    verified_at: completed,
                    expires_at,
                    deadline,
                },
                session,
            ))
        })
        .await
        .map_err(|_| Failure::Expired)?
    }

    fn approve_ca(quote: &tdx::AuthenticatedQuote, expected: &Expected) -> Result<(), Failure> {
        verification::check_gcp_measurements(quote, expected).map_err(|_| Failure::Image)?;
        if !verification::gcp_tcb_allowed(quote) {
            return Err(Failure::Tcb);
        }
        Ok(())
    }
}

// Meet the first-request deadline on a reused trust state without another
// Quote, session allocation or bearer disclosure.
async fn confirm_reused_connection(connection: &mut Connection) -> Result<(), Failure> {
    let request = hyper::Request::builder()
        .method(hyper::Method::HEAD)
        .uri("https://nodekit/attestation")
        .body(())
        .map_err(|_| Failure::Configuration)?;
    let response = timeout(
        EXCHANGE_LIMIT,
        connection.request(request, hyper::body::Bytes::new(), 0),
    )
    .await
    .map_err(|_| Failure::ExchangeTimeout)?
    .map_err(|_| Failure::Transport)?;
    if response.status() != hyper::StatusCode::METHOD_NOT_ALLOWED {
        return Err(Failure::Response);
    }
    Ok(())
}

async fn challenge(
    connection: &mut Connection,
    authorization: &hyper::header::HeaderValue,
) -> Result<(EvidenceBody, [u8; 32], Metadata), Failure> {
    let nonce = certificate::entropy::<32>().map_err(|_| Failure::Entropy)?;
    let body = serde_json::to_vec(&serde_json::json!({"nonce": URL_SAFE_NO_PAD.encode(nonce)}))
        .map_err(|_| Failure::Response)?;
    let request = hyper::Request::builder()
        .method(hyper::Method::POST)
        .uri("https://nodekit/attestation")
        .header(hyper::header::AUTHORIZATION, authorization.clone())
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .body(())
        .map_err(|_| Failure::Configuration)?;
    let response = timeout(
        EXCHANGE_LIMIT,
        connection.request(request, body.into(), 768 * 1024),
    )
    .await
    .map_err(|_| Failure::ExchangeTimeout)?
    .map_err(|_| Failure::Transport)?;
    let mut types = response
        .headers()
        .get_all(hyper::header::CONTENT_TYPE)
        .iter();
    if response.status() != hyper::StatusCode::OK
        || !types
            .next()
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"application/json"))
        || types.next().is_some()
        || response
            .headers()
            .contains_key(hyper::header::CONTENT_ENCODING)
    {
        return Err(Failure::Response);
    }
    let (evidence, metadata) =
        session::parse_evidence(response.body()).map_err(|_| Failure::Response)?;
    if !metadata.live(now()?) {
        return Err(Failure::Expired);
    }
    if !evidence.is_gcp_tdx_v4() {
        return Err(Failure::Image);
    }
    Ok((evidence, nonce, metadata))
}

fn bound_evidence(
    body: &EvidenceBody,
    nonce: &[u8; 32],
    certificate: &Certificate,
) -> Result<Evidence, Failure> {
    let evidence = Evidence {
        report: body.report.clone(),
        auxiliary: body.auxiliary.clone(),
    };
    if evidence.report.get(..2) != Some(&4u16.to_le_bytes()) {
        return Err(Failure::Binding);
    }
    tdx::Verifier::check_evidence(
        &evidence,
        nodekit::attestation::report_data(nonce, certificate.spki()),
    )
    .map_err(|_| Failure::Binding)?;
    Ok(evidence)
}

async fn authenticate(
    evidence: &Evidence,
    binding: [u8; 64],
    collateral: &[u8],
) -> Result<tdx::AuthenticatedQuote, Failure> {
    let verifier = tdx::Verifier::new(verification::INTEL_ROOT, collateral)
        .map_err(|_| Failure::Collateral)?;
    let quote = verifier
        .authenticate(evidence, binding)
        .await
        .map_err(|_| Failure::Hardware)?;
    if !verification::gcp_tcb_allowed(&quote) {
        return Err(Failure::Tcb);
    }
    Ok(quote)
}

pub(super) fn now() -> Result<i64, Failure> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Failure::Clock)?
            .as_secs(),
    )
    .map_err(|_| Failure::Clock)
}

fn wall_deadline(expires: i64) -> Result<Instant, Failure> {
    let seconds = u64::try_from(expires).map_err(|_| Failure::Clock)?;
    let remaining = UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .ok_or(Failure::Clock)?
        .duration_since(SystemTime::now())
        .map_err(|_| Failure::Expired)?;
    Ok(Instant::now() + remaining.min(TRUST_LIFETIME))
}

fn check_freshness(
    certificate: &Certificate,
    started: i64,
    completed: i64,
    collateral_expires: i64,
) -> Result<i64, Failure> {
    let deadline = started
        .checked_add(i64::try_from(TRUST_LIFETIME.as_secs()).map_err(|_| Failure::Clock)?)
        .ok_or(Failure::Clock)?;
    let expires_at = certificate
        .not_after()
        .min(collateral_expires)
        .min(deadline);
    if completed < started || completed < certificate.not_before() || completed >= expires_at {
        return Err(Failure::Expired);
    }
    Ok(expires_at)
}

async fn interrupted() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

pub async fn run() -> Result<u8> {
    // No registration, machine keys, sudo, collectors, service mutation or benchmark.
    let network = crate::config::Network::from_env()?;
    let mut proxy = Proxy::new(&network)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let client = super::listener::upstream()?;
    let shutdown = interrupted();
    tokio::pin!(shutdown);
    let mut reconnects = 0u32;
    loop {
        if reconnects != 0 {
            let delay = Duration::from_millis(250 * (1u64 << (reconnects - 1)));
            tokio::select! {
                result = &mut shutdown => { result?; return Ok(0); }
                () = tokio::time::sleep(delay) => {}
            }
        }
        let result = tokio::select! {
            result = proxy.connect() => result,
            result = &mut shutdown => { result?; return Ok(0); }
        };
        let mut connected = match result {
            Ok(connected) => connected,
            Err(Failure::Transport) if reconnects < 3 => {
                reconnects += 1;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let session = proxy
            .sessions
            .get(&connected.trust.key_id)
            .ok_or(Failure::Expired)?;
        let id = session.metadata().id;
        let key = session
            .root_at(now()?)
            .ok_or(Failure::Expired)?
            .data_key(&id)
            .map_err(|_| Failure::Expired)?;
        let ready = std::sync::Arc::new(super::listener::Ready {
            client: client.clone(),
            origin: proxy.endpoint.clone(),
            authorization: proxy.authorization.clone(),
            issuer: connected.trust.key_id.clone(),
            id,
            key,
            start: connected.trust.verified_at,
            end: connected
                .trust
                .expires_at
                .min(session.metadata().expires_at),
            deadline: connected.trust.deadline.min(session.deadline()),
        });
        let addr = listener.local_addr()?;
        eprintln!(
            "OpenAI base URL: http://{addr}/v1; Anthropic base URL: http://{addr} (authenticated JSON and SSE; streaming requires a stream-enabled Node)"
        );
        eprintln!(
            "CA {}: {}; checked at {}; valid before {}.",
            if connected.reused {
                "trust reused"
            } else {
                "verified"
            },
            connected.trust.key_id,
            connected.trust.verified_at,
            connected.trust.expires_at
        );
        let opened = Instant::now();
        tokio::select! {
            result = &mut shutdown => { result?; return Ok(0); }
            result=super::listener::serve(&listener,ready)=>{result?;return Ok(0);}
            _ = connected.connection.while_open(tokio::time::sleep_until(connected.trust.deadline.min(connected.session_deadline))) => {}
        }
        // Dropping serve cancels all exchanges for this connection. Never replay.
        drop(connected);
        if opened.elapsed() >= Duration::from_secs(60) {
            reconnects = 0;
        }
        if reconnects == 3 {
            return Err(Failure::Transport.into());
        }
        reconnects += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::inference::fixtures::{Ca, Coordinator};
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};

    fn certificate() -> Certificate {
        Certificate::create_self_signed(
            &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
            true,
        )
        .unwrap()
    }

    fn state(certificate: Certificate) -> VerifiedCa {
        VerifiedCa {
            key_id: format!("{:x}", Sha256::digest(certificate.spki())),
            certificate,
            verified_at: now().unwrap(),
            expires_at: now().unwrap() + 60,
            deadline: Instant::now() + Duration::from_secs(60),
        }
    }

    async fn fixture(endpoint: &Coordinator, trusted: &[&Ca]) -> Proxy {
        let mut sessions = std::collections::BTreeMap::new();
        for ca in trusted {
            // Synthetic prior session, for these trust-reuse fixtures only.
            let connection = Connection::connect_ca(ca.address).await.unwrap();
            let wall = now().unwrap();
            let metadata = Metadata::fresh(wall).unwrap();
            let root = connection.session_root(&metadata).unwrap();
            sessions.insert(ca.key_id(), Session::new(metadata, root, wall).unwrap());
        }
        Proxy {
            authorization: session::bearer_header("fixture-key").unwrap(),
            sessions,
            endpoint: Url::parse(&format!("https://{}", endpoint.address)).unwrap(),
            images: Images::new().unwrap(),
            // Simulated prior appraisal, never synthetic hardware acceptance.
            trusted: trusted
                .iter()
                .map(|ca| state(ca.certificate.clone()))
                .collect(),
            hint: None,
        }
    }

    #[tokio::test]
    async fn challenge_uses_base64url_nonce_and_decodes_native_evidence_bytes() {
        let ca = Ca::new(
            &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
            true,
        )
        .await;
        let mut connection = Connection::connect_ca(ca.address).await.unwrap();
        // The peer checks the actual HTTP nonce string. Its report is synthetic
        // invalid evidence; this is a wire test, never a successful appraisal.
        let (body, nonce, _) = challenge(
            &mut connection,
            &session::bearer_header("fixture-key").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(body.report, [4, 0, 2, 0, 0x81, 0, 0, 0]);
        assert_eq!(body.manifest, "fixture");
        assert!(body.is_gcp_tdx_v4());
        assert_eq!(body.auxiliary, [] as [u8; 0]);
        assert_eq!(ca.challenges.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(bound_evidence(&body, &nonce, &ca.certificate).is_err());
    }

    #[tokio::test]
    async fn single_tls_and_advisory_selection() {
        let a = Ca::new(
            &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
            true,
        )
        .await;
        let b = Ca::new(
            &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
            true,
        )
        .await;
        let coordinator = Coordinator::new(vec![a.route(), b.route()]).await;
        let mut proxy = fixture(&coordinator, &[&a, &b]).await;
        for (hint, force, expected) in [
            (None, None, &a),
            (Some(b.key_id()), None, &b),
            (Some("f".repeat(64)), None, &a),
            (Some(a.key_id()), Some(1), &b),
        ] {
            coordinator.force(force);
            proxy.hint = hint;
            let mut connected = Box::pin(proxy.connect()).await.unwrap();
            assert!(connected.reused);
            assert_eq!(connected.connection.spki(), expected.certificate.spki());
            let request = hyper::Request::builder()
                .method("HEAD")
                .uri("https://nodekit/attestation")
                .body(())
                .unwrap();
            assert_eq!(
                connected
                    .connection
                    .request(request, hyper::body::Bytes::new(), 0)
                    .await
                    .unwrap()
                    .status(),
                405
            );
        }
        let seen = coordinator.requests.lock().unwrap();
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[0], "nodekit");
        assert_eq!(seen[1], routing::ca_name(Some(&b.key_id())).unwrap());
        assert_eq!(seen[3], routing::ca_name(Some(&a.key_id())).unwrap());
    }

    #[tokio::test]
    async fn unavailable_hint_falls_back_and_existing_connection_does_not_move() {
        let a = Ca::new(
            &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
            true,
        )
        .await;
        let b = Ca::new(
            &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
            true,
        )
        .await;
        let coordinator = Coordinator::new(vec![a.route(), b.route()]).await;
        let mut proxy = fixture(&coordinator, &[&a, &b]).await;
        proxy.hint = Some(a.key_id());
        let mut existing = Box::pin(proxy.connect()).await.unwrap();
        coordinator.force(Some(1));
        let replacement = Box::pin(proxy.connect()).await.unwrap();
        assert_eq!(replacement.connection.spki(), b.certificate.spki());
        let request = hyper::Request::builder()
            .method("HEAD")
            .uri("https://nodekit/attestation")
            .body(())
            .unwrap();
        assert_eq!(
            existing
                .connection
                .request(request, hyper::body::Bytes::new(), 0)
                .await
                .unwrap()
                .status(),
            405
        );
        assert_eq!(existing.connection.spki(), a.certificate.spki());
        drop(existing);
        let route = a.route();
        drop(a);
        let fallback = Coordinator::new(vec![route.clone(), b.route()]).await;
        let mut proxy = fixture(&fallback, &[&b]).await;
        proxy.hint = Some(route.0);
        let connected = Box::pin(proxy.connect()).await.unwrap();
        assert_eq!(connected.connection.spki(), b.certificate.spki());
    }

    #[tokio::test]
    async fn invalid_certificate_role_or_certificate_verify_never_becomes_a_ca_connection() {
        let signer = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let other = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        for ca in [
            Ca::new(&signer, false).await,
            Ca::with_certificate(
                &signer,
                Certificate::create_self_signed(&other, true).unwrap(),
            )
            .await,
        ] {
            let coordinator = Coordinator::new(vec![ca.route()]).await;
            let mut proxy = fixture(&coordinator, &[]).await;
            proxy.hint = Some("a".repeat(64));
            assert!(matches!(
                Box::pin(proxy.connect()).await,
                Err(Failure::Transport)
            ));
        }
    }

    #[test]
    fn no_http_downgrade_even_with_development_enabled() {
        for endpoint in [
            "http://127.0.0.1:443",
            "http://[::1]:443",
            "http://example.com:443",
        ] {
            let network = crate::config::Network {
                endpoint: Url::parse(endpoint).unwrap(),
                allow_http: true,
            };
            assert!(matches!(Proxy::new(&network), Err(Failure::Configuration)));
        }
    }

    #[tokio::test]
    async fn reconnect_reuses_actual_attested_key_even_with_renewed_certificate() {
        use std::sync::atomic::Ordering;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let first = Ca::new(&key, true).await;
        let renewed = Ca::new(&key, true).await;
        assert_ne!(first.certificate.der(), renewed.certificate.der());
        let coordinator = Coordinator::new(vec![first.route(), renewed.route()]).await;
        let original = state(first.certificate.clone());
        // Test-only simulated PRIOR successful appraisal. No product injection,
        // synthetic Quote acceptance or hardware-success claim.
        let mut proxy = fixture(&coordinator, &[&first]).await;
        proxy.trusted = vec![original.clone()];
        let original_session = proxy.sessions[&original.key_id].metadata().clone();
        for index in 0..2 {
            coordinator.force(Some(index));
            let connected = Box::pin(proxy.connect()).await.unwrap();
            assert!(connected.reused);
            assert_eq!(connected.trust.expires_at, original.expires_at);
            assert!(connected.trust.deadline <= original.deadline);
            let retained = proxy.sessions[&original.key_id].metadata();
            assert_eq!(retained.id, original_session.id);
            assert_eq!(retained.expires_at, original_session.expires_at);
        }
        assert_eq!(first.challenges.load(Ordering::SeqCst), 0);
        assert_eq!(renewed.challenges.load(Ordering::SeqCst), 0);
        let requests = coordinator.requests.lock().unwrap();
        assert_eq!(requests[0], "nodekit");
        assert_eq!(
            requests[1],
            nodekit::https::routing::ca_name(Some(&original.key_id)).unwrap()
        );
    }

    #[tokio::test]
    async fn first_use_expiry_and_hint_a_to_b_require_fresh_valid_hardware_evidence() {
        use std::sync::atomic::Ordering;
        for mode in ["first", "expired", "different"] {
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let ca = Ca::new(&key, true).await;
            let coordinator = Coordinator::new(vec![ca.route()]).await;
            let mut saved = state(if mode == "different" {
                certificate()
            } else {
                ca.certificate.clone()
            });
            if mode == "expired" {
                saved.expires_at = now().unwrap();
            }
            let mut proxy = Proxy {
                authorization: session::bearer_header("fixture-key").unwrap(),
                endpoint: Url::parse(&format!("https://{}", coordinator.address)).unwrap(),
                images: Images::new().unwrap(),
                sessions: BTreeMap::new(),
                hint: (mode != "first").then(|| saved.key_id.clone()),
                trusted: if mode == "first" { vec![] } else { vec![saved] },
            };
            assert!(
                matches!(Box::pin(proxy.connect()).await, Err(Failure::Binding)),
                "{mode}"
            );
            assert!(
                proxy.sessions.is_empty(),
                "failed appraisal published a root"
            );
            assert_eq!(ca.challenges.load(Ordering::SeqCst), 1, "{mode}");
            assert!(!proxy.trusted.iter().any(|v| v.reusable(
                &ca.certificate,
                now().unwrap(),
                Instant::now()
            )));
        }
    }

    #[tokio::test]
    async fn forced_selection_of_healthy_b_never_reuses_a_trust() {
        use std::sync::atomic::Ordering;
        let a = Ca::new(
            &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
            true,
        )
        .await;
        let b = Ca::new(
            &KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
            true,
        )
        .await;
        let coordinator = Coordinator::new(vec![a.route(), b.route()]).await;
        coordinator.force(Some(1));
        let saved = state(a.certificate.clone());
        let mut proxy = Proxy {
            authorization: session::bearer_header("fixture-key").unwrap(),
            endpoint: Url::parse(&format!("https://{}", coordinator.address)).unwrap(),
            images: Images::new().unwrap(),
            sessions: BTreeMap::new(),
            hint: Some(saved.key_id.clone()),
            trusted: vec![saved],
        };
        // Synthetic B evidence must fail rather than inheriting A's trust.
        assert!(matches!(
            Box::pin(proxy.connect()).await,
            Err(Failure::Binding)
        ));
        assert_eq!(a.challenges.load(Ordering::SeqCst), 0);
        assert_eq!(b.challenges.load(Ordering::SeqCst), 1);
        assert!(
            !proxy
                .trusted
                .iter()
                .any(|v| v.certificate.spki() == b.certificate.spki())
        );
    }

    #[test]
    fn actual_peer_key_not_hint_selects_reusable_trust() {
        let a = state(certificate());
        let b = certificate();
        assert!(a.reusable(&a.certificate, now().unwrap(), Instant::now()));
        assert!(!a.reusable(&b, now().unwrap(), Instant::now()));
        assert!(!a.reusable(&a.certificate, a.expires_at, Instant::now()));
        assert!(!a.reusable(&a.certificate, a.verified_at - 1, Instant::now()));
        assert!(!a.reusable(&a.certificate, now().unwrap(), a.deadline));
    }

    #[test]
    fn same_key_certificate_renewal_does_not_slide_attestation_deadline() {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let a = state(Certificate::create_self_signed(&key, true).unwrap());
        let renewed = Certificate::create_self_signed(&key, true).unwrap();
        assert!(a.reusable(&renewed, now().unwrap(), Instant::now()));
        assert!(!a.reusable(&renewed, a.expires_at, Instant::now()));
        assert!(!a.reusable(&renewed, now().unwrap(), a.deadline));
    }

    #[test]
    fn freshness_caps_original_time_certificate_and_collateral() {
        let ca = certificate();
        let start = now().unwrap();
        assert_eq!(
            check_freshness(&ca, start, start, i64::MAX).unwrap(),
            start + 3600
        );
        assert_eq!(
            check_freshness(&ca, start, start, start + 20).unwrap(),
            start + 20
        );
        for (completed, collateral) in [
            (start - 1, i64::MAX),
            (start + 3600, i64::MAX),
            (start, start),
        ] {
            assert!(check_freshness(&ca, start, completed, collateral).is_err());
        }
    }
}
