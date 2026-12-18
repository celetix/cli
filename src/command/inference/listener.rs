//! Loopback SDK ingress. Successful unary bodies must authenticate for this exact request.
#[cfg(test)]
mod tests;
use super::proxy::now;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use celetix::inference::{
    self, InputError, LIMIT,
    anthropic::MessageBody,
    openai::{ChatBody, ResponseBody},
};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::{
    HeaderMap, Request, Response,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use subtle::ConstantTimeEq as _;
use tokio::{
    net::TcpListener,
    task::JoinSet,
    time::{Instant, timeout},
};
use zeroize::Zeroizing;

pub(super) struct Ready {
    pub client: reqwest::Client,
    pub origin: url::Url,
    pub authorization: hyper::header::HeaderValue,
    pub issuer: String,
    pub id: [u8; 32],
    pub key: Zeroizing<[u8; 32]>,
    pub start: i64,
    pub end: i64,
    pub deadline: Instant,
}

impl Ready {
    fn live(&self) -> bool {
        Instant::now() < self.deadline && now().is_ok_and(|t| self.start <= t && t < self.end)
    }
}

pub(super) fn upstream() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(Duration::from_secs(65))
        .build()
}

fn one<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a [u8]> {
    let mut it = h.get_all(name).iter();
    let v = it.next()?;
    it.next().is_none().then_some(v.as_bytes())
}

fn problem(messages: bool, status: u16) -> Response<Full<Bytes>> {
    let (msg, kind) = match status {
        400 => ("Invalid inference request.", "invalid_request_error"),
        401 => ("Invalid API key.", "authentication_error"),
        403 => ("Permission denied.", "permission_error"),
        404 => ("Not found.", "not_found_error"),
        413 => ("Request too large.", "invalid_request_error"),
        415 => ("Expected application/json.", "invalid_request_error"),
        422 => ("The session has expired.", "invalid_request_error"),
        429 => ("Too many requests.", "rate_limit_error"),
        _ if messages => ("No protected response is available.", "api_error"),
        _ => ("No protected response is available.", "server_error"),
    };
    let value = if messages {
        serde_json::json!({"type":"error","error":{"type":kind,"message":msg}})
    } else {
        serde_json::json!({"error":{"type":kind,"message":msg,"param":null,"code":if status==422{Some("session_expired")}else{None}}})
    };
    let mut r = Response::new(Full::new(Bytes::from(value.to_string())));
    *r.status_mut() = hyper::StatusCode::from_u16(status).expect("fixed status");
    r.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/json"),
    );
    r
}

fn encrypt<R: serde::de::DeserializeOwned + inference::ConfidentialInput>(
    body: &Bytes,
    ready: &Ready,
) -> Result<(Vec<u8>, inference::reply::Decoder, bool, bool), u16> {
    let r = serde_json::from_slice::<R>(body).map_err(|_| 400u16)?;
    let (stream, usage) = (r.options().stream, r.options().usage);
    let sealed = inference::encrypt_input(r, &ready.id, &ready.key).map_err(|e| match e {
        InputError::Invalid => 400,
        InputError::TooLarge => 413,
        InputError::Crypto => 503u16,
    })?;
    let (wire, decoder) = sealed.into_wire();
    Ok((wire, decoder, stream, usage))
}

type Output = http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>;
fn boxed(value: Full<Bytes>) -> Output {
    value.map_err(|never| match never {}).boxed_unsync()
}

fn validate_ingress<'a>(
    parts: &hyper::http::request::Parts,
    local: SocketAddr,
    ready: &'a Ready,
) -> Result<&'a [u8], u16> {
    let path = parts.uri.path();
    let h = &parts.headers;
    let messages = path == "/v1/messages";
    if !matches!(
        path,
        "/v1/messages" | "/v1/chat/completions" | "/v1/responses"
    ) {
        return Err(404);
    }
    if parts.method != hyper::Method::POST
        || parts.uri.scheme().is_some()
        || parts.uri.authority().is_some()
        || parts.uri.query().is_some()
        || one(h, "host") != Some(local.to_string().as_bytes())
        || [
            "origin",
            "cookie",
            "confidential",
            "session-id",
            "sec-fetch-site",
            "anthropic-beta",
        ]
        .iter()
        .any(|k| h.contains_key(*k))
    {
        return Err(400);
    }
    let bearer = ready.authorization.as_bytes();
    let key = bearer.strip_prefix(b"Bearer ").ok_or(503u16)?;
    let auth = if h.contains_key("x-api-key") {
        messages
            && !h.contains_key("authorization")
            && one(h, "x-api-key").is_some_and(|v| bool::from(v.ct_eq(key)))
    } else {
        one(h, "authorization").is_some_and(|v| bool::from(v.ct_eq(bearer)))
    };
    if !auth {
        return Err(401);
    }
    if (messages
        && !one(h, "anthropic-version").is_some_and(inference::anthropic::supports_version))
        || (!messages && h.contains_key("anthropic-version"))
    {
        return Err(400);
    }
    if h.contains_key("content-encoding")
        || !one(h, "content-type").is_some_and(|v| {
            v.eq_ignore_ascii_case(b"application/json")
                || v.eq_ignore_ascii_case(b"application/json; charset=utf-8")
        })
    {
        return Err(415);
    }
    Ok(key)
}

async fn forward(
    req: Request<Incoming>,
    local: SocketAddr,
    ready: Arc<Ready>,
) -> Result<Response<Output>, u16> {
    let (parts, body) = req.into_parts();
    let key = validate_ingress(&parts, local, &ready)?;
    let path = parts.uri.path();
    let messages = path == "/v1/messages";
    let body = timeout(Duration::from_secs(5), Limited::new(body, LIMIT).collect())
        .await
        .map_err(|_| 400u16)?
        .map_err(|_| 413u16)?
        .to_bytes();
    if !ready.live() {
        return Err(503);
    }
    let (wire, decoder, stream, usage) = match path {
        "/v1/messages" => encrypt::<MessageBody>(&body, &ready),
        "/v1/responses" => encrypt::<ResponseBody>(&body, &ready),
        _ => encrypt::<ChatBody>(&body, &ready),
    }?;
    let url = ready.origin.join(path).map_err(|_| 503u16)?;
    let mut post = ready
        .client
        .post(url)
        .header("content-type", "application/json")
        .header("Confidential", "required")
        .header(
            "Session-ID",
            format!("{}.{}", ready.issuer, URL_SAFE_NO_PAD.encode(ready.id)),
        );
    // Preserve the SDK's credential form, but rebuild it from the configured key.
    post = if parts.headers.contains_key("x-api-key") {
        let mut secret = hyper::header::HeaderValue::from_bytes(key).map_err(|_| 503u16)?;
        secret.set_sensitive(true);
        post.header("x-api-key", secret)
    } else {
        post.header("Authorization", ready.authorization.clone())
    };
    if let Some(version) = parts.headers.get("anthropic-version") {
        post = post.header("anthropic-version", version.clone());
    }
    if !ready.live() {
        return Err(503);
    }
    let reply = post.body(wire).send().await.map_err(|_| 503u16)?;
    if matches!(reply.status().as_u16(), 422 | 503) {
        return session_error(reply, messages).await;
    }
    if stream {
        return restore_stream(
            reply,
            ready,
            decoder,
            usage,
            messages,
            path == "/v1/responses",
        );
    }
    restore(reply, &ready, &decoder).await.map(|r| r.map(boxed))
}

// Rebuild recognized provider errors locally. Never pass through upstream diagnostic text.
async fn session_error(
    mut reply: reqwest::Response,
    messages: bool,
) -> Result<Response<Output>, u16> {
    let expired = reply.status().as_u16() == 422;
    let fallback = if expired { 502u16 } else { 503 };
    if !one(reply.headers(), "content-type")
        .is_some_and(|v| v.eq_ignore_ascii_case(b"application/json"))
        || reply.headers().contains_key("content-encoding")
    {
        return Err(fallback);
    }
    let mut body = Vec::new();
    while let Some(chunk) = reply.chunk().await.map_err(|_| fallback)? {
        if chunk.len() > 512 - body.len() {
            return Err(fallback);
        }
        body.extend_from_slice(&chunk);
    }
    if expired {
        return Err(if expired_response(&body, messages) {
            422
        } else {
            502
        });
    }
    let unavailable = if messages {
        serde_json::json!({"type":"error","error":{"type":"api_error","message":"The CA is unavailable."}})
    } else {
        serde_json::json!({"error":{"type":"server_error","param":null,"code":"ca_unavailable","message":"The CA is unavailable."}})
    };
    if serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .as_ref()
        != Some(&unavailable)
    {
        return Err(503);
    }
    Response::builder()
        .status(503)
        .header("content-type", "application/json")
        .body(boxed(Full::new(Bytes::from(unavailable.to_string()))))
        .map_err(|_| 502u16)
}

fn expired_response(body: &[u8], messages: bool) -> bool {
    #[derive(serde::Deserialize)]
    struct Envelope<'a> {
        #[serde(rename = "type")]
        kind: Option<&'a str>,
        #[serde(borrow)]
        error: Problem<'a>,
    }
    #[derive(serde::Deserialize)]
    struct Problem<'a> {
        #[serde(rename = "type")]
        kind: &'a str,
        code: Option<&'a str>,
        message: &'a str,
    }
    serde_json::from_slice::<Envelope<'_>>(body).is_ok_and(|e| {
        e.error.kind == "invalid_request_error"
            && if messages {
                e.kind == Some("error")
                    && e.error.code.is_none()
                    && e.error.message == "The session has expired."
            } else {
                e.kind.is_none() && e.error.code == Some("session_expired")
            }
    })
}

fn restore_stream(
    mut reply: reqwest::Response,
    ready: Arc<Ready>,
    decoder: inference::reply::Decoder,
    usage: bool,
    messages: bool,
    responses: bool,
) -> Result<Response<Output>, u16> {
    use futures_util::StreamExt as _;
    use inference::stream::{error_event, events, verified_bound};
    let status = reply.status().as_u16();
    if status != 200 {
        return Err(match status {
            s @ (400 | 401 | 403 | 404 | 413 | 415 | 429 | 503 | 504) => s,
            _ => 502,
        });
    }
    if !one(reply.headers(), "content-type").is_some_and(|v| {
        v.eq_ignore_ascii_case(b"text/event-stream")
            || v.eq_ignore_ascii_case(b"text/event-stream; charset=utf-8")
    }) || reply.headers().contains_key("content-encoding")
    {
        return Err(502);
    }
    if !ready.live() {
        return Err(503);
    }
    let headers = reply.headers().clone();
    let chunks = async_stream::try_stream! {while let Some(b)=reply.chunk().await.map_err(|_|InputError::Invalid)?{yield b;}};
    let (sdk, sdk_events) =
        verified_bound(events(chunks), decoder, &ready.key, usage, &headers).map_err(|_| 502u16)?;
    let frames = async_stream::stream! {
        futures_util::pin_mut!(sdk_events);
        while let Some(next) = sdk_events.next().await {
            let (event,failed) = match next {
                Ok(e) if ready.live() => (e,false),
                _ => (error_event(messages,responses),true),
            };
            yield Ok::<_,std::io::Error>(hyper::body::Frame::data(Bytes::from(event.wire())));
            if failed { return; }
        }
    };
    let mut response = Response::builder()
        .header("content-type", "text/event-stream; charset=utf-8")
        .header("cache-control", "no-store")
        .body(http_body_util::StreamBody::new(frames).boxed_unsync())
        .map_err(|_| 502u16)?;
    response.headers_mut().extend(sdk);
    Ok(response)
}

async fn restore(
    mut reply: reqwest::Response,
    ready: &Ready,
    decoder: &inference::reply::Decoder,
) -> Result<Response<Full<Bytes>>, u16> {
    use inference::reply::OUTPUT_LIMIT;
    match reply.status().as_u16() {
        200 => (),
        s @ (400 | 401 | 403 | 404 | 413 | 415 | 429 | 503 | 504) => return Err(s),
        _ => return Err(502),
    }
    if !one(reply.headers(), "content-type")
        .is_some_and(|v| v.eq_ignore_ascii_case(b"application/json"))
        || reply.headers().contains_key("content-encoding")
        || reply
            .content_length()
            .is_some_and(|n| n > OUTPUT_LIMIT as u64)
    {
        return Err(502);
    }
    let mut bytes = vec![];
    while let Some(chunk) = reply.chunk().await.map_err(|_| 502u16)? {
        if chunk.len() > OUTPUT_LIMIT - bytes.len() {
            return Err(502);
        }
        bytes.extend_from_slice(&chunk);
    }
    if !ready.live() {
        return Err(503);
    }
    let public = serde_json::from_slice(&bytes).map_err(|_| 502u16)?;
    let (sdk, verified) = decoder
        .restore_bound(&ready.key, reply.headers(), &public)
        .map_err(|_| 502u16)?;
    let json = serde_json::to_vec(&verified).map_err(|_| 502u16)?;
    if json.len() > OUTPUT_LIMIT {
        return Err(502);
    }
    if !ready.live() {
        return Err(503);
    }
    let mut response = Response::builder()
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(json)))
        .map_err(|_| 502u16)?;
    response.headers_mut().extend(sdk);
    Ok(response)
}

async fn connection(socket: tokio::net::TcpStream, addr: SocketAddr, ready: Arc<Ready>) {
    let service = service_fn(move |req: Request<Incoming>| {
        let ready = ready.clone();
        async move {
            let messages = req.uri().path() == "/v1/messages";
            let response = forward(req, addr, ready)
                .await
                .unwrap_or_else(|s| problem(messages, s).map(boxed));
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let _ = timeout(
        Duration::from_secs(72),
        http1::Builder::new()
            .keep_alive(false)
            .max_buf_size(32 * 1024)
            .serve_connection(TokioIo::new(socket), service),
    )
    .await;
}

pub(super) async fn serve(listener: &TcpListener, ready: Arc<Ready>) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    let mut peers = JoinSet::new();
    loop {
        tokio::select! {
            _ = peers.join_next(), if !peers.is_empty() => (),
            accepted = listener.accept(), if peers.len() < 32 => {
                let (socket, _) = accepted?;
                peers.spawn(connection(socket, addr, ready.clone()));
            }
        }
    }
}
