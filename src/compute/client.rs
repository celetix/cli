use super::{
    identity::Identity,
    network_test::report::NetworkTest,
    protocol::{self, Incoming, Outgoing},
    state::State,
};
use crate::config;
use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{SinkExt as _, StreamExt as _};
use serde::Deserialize;
use std::time::Duration;
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{Message, client::IntoClientRequest as _, protocol::WebSocketConfig},
};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error("This machine is already connected.")]
    Connected,
    #[error("Request rejected by Celetix.")]
    Rejected,
    #[error("Invalid registration code.")]
    InvalidRegistrationCode,
    #[error("Server authentication failed.")]
    Unauthorized,
    #[error("The server denied permission for this request.")]
    Forbidden,
    #[error("Service endpoint not found.")]
    EndpointNotFound,
    #[error("Registration not found.")]
    NotFound,
    #[error("Too many requests. Try again later.")]
    RateLimited(Duration),
    #[error("Could not connect to the server.")]
    RegistrationNotSent,
    #[error("Server connection timed out.")]
    RegistrationTimeout,
    #[error("Could not connect to the server.")]
    Network,
    #[error("Server request timed out.")]
    Timeout,
    #[error("Connection to the server was lost.")]
    ConnectionLost,
    #[error("Could not establish a secure connection to the server. Check its TLS configuration.")]
    Tls,
    #[error("Server returned HTTP {0}. Retry after the server recovers.")]
    ServerStatus(u16),
    #[error("The server could not complete the request.")]
    ServerRequest,
    #[error("Could not initialize the network client.")]
    ClientConfiguration,
    #[error("Unexpected response from the service.")]
    Protocol,
}

impl Failure {
    pub fn blocks_connection(&self) -> bool {
        matches!(
            self,
            Self::Connected
                | Self::Rejected
                | Self::Unauthorized
                | Self::Forbidden
                | Self::EndpointNotFound
                | Self::Protocol
                | Self::NotFound
        )
    }

    pub fn retryable(&self) -> bool {
        matches!(
            self,
            Self::Network
                | Self::Timeout
                | Self::ConnectionLost
                | Self::Tls
                | Self::ServerStatus(_)
                | Self::ServerRequest
        )
    }
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent negotiated protocol capabilities"
)]
pub struct Session {
    socket: Socket,
    pub machine_id: String,
    pub connection_id: String,
    pub interval: Duration,
    pub report_timeout: Duration,
    pub network_test_supported: bool,
    pub pci_capabilities_supported: bool,
    pub device_profile_supported: bool,
    pub storage_graph_supported: bool,
    pub network_test: Option<NetworkTest>,
}

pub enum Admission {
    Connected(Box<Session>),
    Recovered,
    Revoked,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Registered {
    machine_id: String,
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent negotiated capability bits and revocation state"
)]
struct Handshake {
    machine_id: String,
    connection_id: String,
    reporting: Option<(u32, u32)>,
    network_test_supported: bool,
    pci_capabilities_supported: bool,
    device_profile_supported: bool,
    storage_graph_supported: bool,
    network_test: Option<NetworkTest>,
    revoked: bool,
}

pub async fn register(
    network: &config::Network,
    identity: &Identity,
    code: &str,
) -> Result<String> {
    let url = network.endpoint.join("machine/enrollment/confirm")?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| Failure::ClientConfiguration)?;
    let payload = serde_json::json!({ "code": code, "publicKey": identity.public_key(), "proof": identity.enrollment_proof(code) });
    let mut response = client
        .post(url)
        .json(&payload)
        .send()
        .await
        .map_err(|error| {
            if error.is_connect() {
                if error.is_timeout() {
                    Failure::RegistrationTimeout
                } else {
                    Failure::RegistrationNotSent
                }
            } else if error.is_timeout() {
                Failure::Timeout
            } else {
                Failure::ConnectionLost
            }
        })?;
    if response.status().as_u16() == 429 {
        return Err(Failure::RateLimited(retry_after(
            response
                .headers()
                .get("retry-after")
                .and_then(|h| h.to_str().ok()),
        ))
        .into());
    }
    if response.status().is_server_error() {
        return Err(Failure::ServerStatus(response.status().as_u16()).into());
    }
    let status = response.status().as_u16();
    match status {
        200 | 400 => {}
        401 => return Err(Failure::Unauthorized.into()),
        403 => return Err(Failure::Forbidden.into()),
        404 => return Err(Failure::EndpointNotFound.into()),
        _ => return Err(Failure::Rejected.into()),
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        if error.is_timeout() {
            Failure::Timeout
        } else {
            Failure::ConnectionLost
        }
    })? {
        if body.len() + chunk.len() > 16_384 {
            return Err(Failure::Protocol.into());
        }
        body.extend_from_slice(&chunk);
    }
    if status == 400 {
        return Err(registration_rejection(&body).into());
    }
    let result: Registered = serde_json::from_slice(&body).map_err(|_| Failure::Protocol)?;
    if !protocol::machine_id(&result.machine_id) {
        return Err(Failure::Protocol.into());
    }
    Ok(result.machine_id)
}

fn registration_rejection(body: &[u8]) -> Failure {
    // Decode only the stable error code; never echo the service message/body.
    // Expired, unknown and unavailable codes deliberately share one response.
    #[derive(Deserialize)]
    struct Envelope {
        error: ErrorCode,
    }

    #[derive(Deserialize)]
    struct ErrorCode {
        code: String,
    }

    match serde_json::from_slice::<Envelope>(body) {
        Ok(value) if value.error.code == "machine.enrollment_invalid" => {
            Failure::InvalidRegistrationCode
        }
        _ => Failure::Rejected,
    }
}

fn retry_after(value: Option<&str>) -> Duration {
    Duration::from_secs(
        value
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(30)
            .clamp(1, 3600),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Connect,
    Recover,
    Unenroll,
}

impl Purpose {
    fn domain(self) -> &'static str {
        match self {
            Self::Connect => "celetix:machine:connect:v1",
            Self::Recover => "celetix:machine:recover:v1",
            Self::Unenroll => "celetix:machine:unenroll:v1",
        }
    }
}

fn challenge(
    value: &str,
    identity: &Identity,
    expected_id: Option<&str>,
    purpose: Purpose,
) -> Result<(String, String, String)> {
    if value.len() > 1024 {
        return Err(Failure::Protocol.into());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| Failure::Protocol)?;
    if URL_SAFE_NO_PAD.encode(&bytes) != value {
        return Err(Failure::Protocol.into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| Failure::Protocol)?;
    let fields: Vec<_> = text.split('\n').collect();
    let purpose = purpose.domain();
    if fields.len() != 4
        || fields[0] != purpose
        || !protocol::machine_id(fields[1])
        || expected_id.is_some_and(|id| id != fields[1])
        || uuid::Uuid::parse_str(fields[2]).is_err()
    {
        return Err(Failure::Protocol.into());
    }
    let nonce = URL_SAFE_NO_PAD
        .decode(fields[3])
        .map_err(|_| Failure::Protocol)?;
    if nonce.len() != 32 || URL_SAFE_NO_PAD.encode(&nonce) != fields[3] {
        return Err(Failure::Protocol.into());
    }
    Ok((fields[1].into(), fields[2].into(), identity.sign(&bytes)))
}

pub async fn connect(state: &State, recovery: bool) -> Result<Admission> {
    connect_for(
        state,
        if recovery {
            Purpose::Recover
        } else {
            Purpose::Connect
        },
    )
    .await
}

pub async fn unenroll(state: &State) -> Result<()> {
    let admission = timeout(
        Duration::from_secs(45),
        connect_for(state, Purpose::Unenroll),
    )
    .await
    .map_err(|_| Failure::Timeout)??;

    match admission {
        Admission::Revoked => Ok(()),
        _ => Err(Failure::Protocol.into()),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the ordered authentication exchange and all context checks together"
)]
async fn connect_for(state: &State, purpose: Purpose) -> Result<Admission> {
    let recovery = purpose == Purpose::Recover;
    let identity = state.identity.as_ref().ok_or(Failure::Protocol)?;
    let mut url = config::Network::from_env()?.endpoint.join("machine/ws")?;
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(scheme).map_err(|()| Failure::Protocol)?;
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|_| Failure::Protocol)?;
    let (name, value) = if recovery {
        ("X-Machine-Public-Key", identity.public_key())
    } else {
        (
            "X-Machine-Id",
            state.machine_id.clone().ok_or(Failure::Protocol)?,
        )
    };
    request
        .headers_mut()
        .insert(name, value.parse().map_err(|_| Failure::Protocol)?);
    if purpose == Purpose::Unenroll {
        request.headers_mut().insert(
            "X-Machine-Action",
            "unenroll".parse().map_err(|_| Failure::Protocol)?,
        );
    }
    request.headers_mut().insert(
        "X-Machine-Version",
        protocol::VERSION
            .to_string()
            .parse()
            .map_err(|_| Failure::Protocol)?,
    );
    if purpose == Purpose::Connect {
        request.headers_mut().insert(
            "X-Machine-Features",
            "network-profile-v1"
                .parse()
                .map_err(|_| Failure::Protocol)?,
        );
    }
    let config = WebSocketConfig::default()
        .max_message_size(Some(protocol::MAX_MESSAGE))
        .max_frame_size(Some(protocol::MAX_MESSAGE))
        .max_write_buffer_size(protocol::MAX_MESSAGE * 2);
    let connected = timeout(
        Duration::from_secs(15),
        connect_async_with_config(request, Some(config), false),
    )
    .await
    .map_err(|_| Failure::Timeout)?;
    let (mut socket, _) = connected.map_err(|error| match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => match response.status().as_u16() {
            404 if recovery => Failure::NotFound,
            429 => Failure::RateLimited(retry_after(
                response
                    .headers()
                    .get("retry-after")
                    .and_then(|h| h.to_str().ok()),
            )),
            401 => Failure::Unauthorized,
            403 => Failure::Forbidden,
            404 => Failure::EndpointNotFound,
            400..=499 => Failure::Rejected,
            status @ 500..=599 => Failure::ServerStatus(status),
            _ => Failure::Protocol,
        },
        tokio_tungstenite::tungstenite::Error::Tls(_) => Failure::Tls,
        tokio_tungstenite::tungstenite::Error::Io(error)
            if error.kind() == std::io::ErrorKind::TimedOut =>
        {
            Failure::Timeout
        }
        tokio_tungstenite::tungstenite::Error::Io(_) => Failure::Network,
        _ => Failure::Protocol,
    })?;
    let result: Result<Handshake> = timeout(Duration::from_secs(35), async {
        let Incoming::AuthChallenge {
            version,
            challenge: encoded,
            timeout_seconds,
        } = receive(&mut socket).await?
        else {
            return Err(Failure::Protocol.into());
        };
        if version != protocol::VERSION || timeout_seconds != 30 {
            return Err(Failure::Protocol.into());
        }
        let (machine_id, connection_id, signature) =
            challenge(&encoded, identity, state.machine_id.as_deref(), purpose)?;
        transmit(
            &mut socket,
            &Outgoing::AuthResponse {
                signature: &signature,
            },
        )
        .await?;
        match receive(&mut socket).await? {
            Incoming::Welcome {
                features,
                network_profile,
                version,
                connection_id: received,
                heartbeat_interval_seconds,
                heartbeat_timeout_seconds,
            } if purpose == Purpose::Connect
                && version == protocol::VERSION
                && received == connection_id
                && heartbeat_interval_seconds == 10
                && heartbeat_timeout_seconds == 30 =>
            {
                let network_test = network_profile.and_then(|section| section.benchmark);
                if network_test.as_ref().is_some_and(|test| !test.valid()) {
                    return Err(Failure::Protocol.into());
                }
                Ok(Handshake {
                    machine_id,
                    connection_id,
                    reporting: Some((heartbeat_interval_seconds, heartbeat_timeout_seconds)),
                    network_test_supported: features.iter().any(|f| f == "network-profile-v1"),
                    pci_capabilities_supported: features.iter().any(|f| f == "pci-capabilities-v1"),
                    device_profile_supported: features.iter().any(|f| f == "device-profile-v1"),
                    storage_graph_supported: features.iter().any(|f| f == "storage-graph-v1"),
                    network_test,
                    revoked: false,
                })
            }
            Incoming::IdentityRecovered {
                machine_id: id,
                connection_id: cid,
            } if recovery && id == machine_id && cid == connection_id => Ok(Handshake {
                machine_id,
                connection_id,
                reporting: None,
                network_test_supported: false,
                pci_capabilities_supported: false,
                device_profile_supported: false,
                storage_graph_supported: false,
                network_test: None,
                revoked: false,
            }),
            Incoming::Revoked {
                machine_id: id,
                connection_id: cid,
            } if id == machine_id && cid == connection_id => Ok(Handshake {
                machine_id,
                connection_id,
                reporting: None,
                network_test_supported: false,
                pci_capabilities_supported: false,
                device_profile_supported: false,
                storage_graph_supported: false,
                network_test: None,
                revoked: true,
            }),
            Incoming::Error { code } => Err(server_error(&code).into()),
            _ => Err(Failure::Protocol.into()),
        }
    })
    .await
    .map_err(|_| Failure::Timeout)?;
    let Handshake {
        machine_id,
        connection_id,
        reporting,
        network_test_supported,
        pci_capabilities_supported,
        device_profile_supported,
        storage_graph_supported,
        network_test,
        revoked,
    } = result?;
    if let Some((interval, report_timeout)) = reporting {
        return Ok(Admission::Connected(Box::new(Session {
            socket,
            machine_id,
            connection_id,
            interval: Duration::from_secs(u64::from(interval)),
            report_timeout: Duration::from_secs(u64::from(report_timeout)),
            network_test_supported,
            pci_capabilities_supported,
            device_profile_supported,
            storage_graph_supported,
            network_test,
        })));
    }
    let _ = timeout(Duration::from_secs(1), socket.close(None)).await;
    Ok(if revoked {
        Admission::Revoked
    } else {
        Admission::Recovered
    })
}

fn server_error(code: &str) -> Failure {
    match code {
        "machine.already_connected" => Failure::Connected,
        "machine.authentication_failed" => Failure::Unauthorized,
        "machine.report_timeout"
        | "machine.authentication_timeout"
        | "machine.unenroll_timeout" => Failure::Timeout,
        "machine.connection_expired" => Failure::ConnectionLost,
        code if code.ends_with("_failed") && !code.starts_with("machine.authentication") => {
            Failure::ServerRequest
        }
        _ => Failure::Protocol,
    }
}

async fn transmit(socket: &mut Socket, value: &Outgoing<'_>) -> Result<()> {
    let text = serde_json::to_string(value)?;
    if text.len() > protocol::MAX_MESSAGE {
        bail!("Machine report is too large.");
    }
    timeout(
        Duration::from_secs(5),
        socket.send(Message::Text(text.into())),
    )
    .await
    .map_err(|_| Failure::Timeout)?
    .map_err(|_| Failure::ConnectionLost)?;
    Ok(())
}

fn frame_error(error: tokio_tungstenite::tungstenite::Error) -> Failure {
    use tokio_tungstenite::tungstenite::Error;
    match error {
        Error::Io(error) if error.kind() == std::io::ErrorKind::TimedOut => Failure::Timeout,
        Error::Io(_)
        | Error::ConnectionClosed
        | Error::AlreadyClosed
        | Error::Protocol(
            tokio_tungstenite::tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
        ) => Failure::ConnectionLost,
        Error::Tls(_) => Failure::Tls,
        _ => Failure::Protocol,
    }
}

async fn receive(socket: &mut Socket) -> Result<Incoming> {
    loop {
        match socket.next().await {
            Some(Ok(Message::Text(text))) => {
                return serde_json::from_str(&text).map_err(|_| Failure::Protocol.into());
            }
            Some(Ok(Message::Ping(_))) => {
                socket.flush().await.map_err(|_| Failure::ConnectionLost)?;
            }
            Some(Ok(Message::Pong(_))) => {}
            Some(Err(error)) => return Err(frame_error(error).into()),
            Some(Ok(Message::Close(_))) | None => {
                return Err(Failure::ConnectionLost.into());
            }
            _ => return Err(Failure::Protocol.into()),
        }
    }
}

impl Session {
    pub async fn send(&mut self, value: &Outgoing<'_>) -> Result<()> {
        timeout(Duration::from_secs(5), transmit(&mut self.socket, value))
            .await
            .map_err(|_| Failure::Timeout)?
    }

    pub async fn recv(&mut self) -> Result<Incoming> {
        let value = receive(&mut self.socket).await?;
        match &value {
            Incoming::Revoked {
                machine_id,
                connection_id,
            } if machine_id == &self.machine_id && connection_id == &self.connection_id => {}
            Incoming::Revoked { .. }
            | Incoming::Welcome { .. }
            | Incoming::AuthChallenge { .. }
            | Incoming::IdentityRecovered { .. } => return Err(Failure::Protocol.into()),
            Incoming::Error { code } => return Err(server_error(code).into()),
            _ => {}
        }
        Ok(value)
    }

    pub async fn close(&mut self) {
        let _ = timeout(Duration::from_secs(1), self.socket.close(None)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corrupt_frames_and_server_errors_are_not_reported_as_connectivity_failures() {
        use tokio_tungstenite::tungstenite::{Error, error::ProtocolError};
        assert!(matches!(
            frame_error(Error::Protocol(ProtocolError::MaskedFrameFromServer)),
            Failure::Protocol
        ));
        assert!(matches!(
            frame_error(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake)),
            Failure::ConnectionLost
        ));
        assert!(matches!(
            frame_error(Error::Io(std::io::ErrorKind::TimedOut.into())),
            Failure::Timeout
        ));
        assert!(matches!(
            frame_error(Error::ConnectionClosed),
            Failure::ConnectionLost
        ));
        assert!(matches!(
            server_error("machine.authentication_failed"),
            Failure::Unauthorized
        ));
        assert!(matches!(
            server_error("machine.progress_failed"),
            Failure::ServerRequest
        ));
        assert!(matches!(
            server_error("machine.unenroll_timeout"),
            Failure::Timeout
        ));
        assert_eq!(
            Failure::Network.to_string(),
            "Could not connect to the server."
        );
    }

    #[test]
    fn challenge_is_not_an_arbitrary_signing_oracle() {
        let key = Identity::generate().unwrap();
        let text = format!(
            "celetix:machine:connect:v1\nabcdefgh\n{}\n{}",
            uuid::Uuid::new_v4(),
            URL_SAFE_NO_PAD.encode([7; 32])
        );
        let encoded = URL_SAFE_NO_PAD.encode(&text);
        assert!(challenge(&encoded, &key, Some("abcdefgh"), Purpose::Connect).is_ok());
        assert!(challenge(&encoded, &key, Some("jkmnpqrs"), Purpose::Connect).is_err());
        assert!(challenge(&encoded, &key, None, Purpose::Recover).is_err());
        assert!(challenge(&encoded, &key, Some("abcdefgh"), Purpose::Unenroll).is_err());
        let recovery = URL_SAFE_NO_PAD.encode(text.replace(":connect:", ":recover:"));
        assert!(challenge(&recovery, &key, None, Purpose::Recover).is_ok());
        assert!(challenge(&recovery, &key, Some("abcdefgh"), Purpose::Unenroll).is_err());
        assert!(challenge(&recovery, &key, Some("abcdefgh"), Purpose::Connect).is_err());
        let unenroll = URL_SAFE_NO_PAD.encode(text.replace(":connect:", ":unenroll:"));
        assert!(challenge(&unenroll, &key, Some("abcdefgh"), Purpose::Unenroll).is_ok());
        assert!(challenge(&unenroll, &key, Some("abcdefgh"), Purpose::Connect).is_err());
        assert!(challenge(&unenroll, &key, None, Purpose::Recover).is_err());
    }
}
