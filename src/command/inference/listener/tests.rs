use super::*;
use nodekit::session::input::{self, Position};
use serde_json::{Value, json};
use tokio::sync::mpsc;

#[test]
fn upstream_expiry_must_match_the_provider_contract() {
    let oa = br#"{"error":{"code":"session_expired","type":"invalid_request_error","message":"The session has expired."}}"#;
    let an = br#"{"type":"error","error":{"type":"invalid_request_error","message":"The session has expired."}}"#;
    assert!(expired_response(oa, false));
    assert!(expired_response(an, true));
    assert!(!expired_response(oa, true));
    assert!(!expired_response(an, false));
    assert!(!expired_response(b"", false));
    assert!(!expired_response(
        br#"{"code":"binding_unavailable"}"#,
        false
    ));
}

const ID: [u8; 32] = [7; 32];
const KEY: [u8; 32] = [9; 32];
struct Sent {
    path: String,
    headers: HeaderMap,
    wire: Value,
}
struct Fixture {
    local: SocketAddr,
    client: reqwest::Client,
    rx: mpsc::Receiver<Sent>,
    jobs: JoinSet<()>,
}
impl Fixture {
    async fn new() -> Self {
        Self::with_result(false).await
    }
    async fn with_result(protected: bool) -> Self {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin =
            url::Url::parse(&format!("http://{}", upstream.local_addr().unwrap())).unwrap();
        let (tx, rx) = mpsc::channel(10);
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                let (socket, _) = upstream.accept().await.unwrap();
                let tx = tx.clone();
                conns.spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        capture(req, tx.clone(), protected)
                    });
                    let _ = http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(socket), svc)
                        .await;
                });
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap();
        let ready = Arc::new(Ready {
            client: client.clone(),
            origin,
            authorization: nodekit::session::bearer_header("fixture-key").unwrap(),
            issuer: "a".repeat(64),
            id: ID,
            key: Zeroizing::new(KEY),
            start: now().unwrap() - 1,
            end: now().unwrap() + 60,
            deadline: Instant::now() + Duration::from_secs(60),
        });
        jobs.spawn(async move {
            serve(&listener, ready).await.unwrap();
        });
        Self {
            local,
            client,
            rx,
            jobs,
        }
    }
    fn post(&self, path: &str, v: &Value) -> reqwest::RequestBuilder {
        let r = self
            .client
            .post(format!("http://{}/v1/{path}", self.local))
            .json(v);
        if path == "messages" {
            r.header("x-api-key", "fixture-key")
                .header("anthropic-version", "2023-06-01")
        } else {
            r.bearer_auth("fixture-key")
        }
    }
}
async fn capture(
    req: Request<Incoming>,
    tx: mpsc::Sender<Sent>,
    protected: bool,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let (parts, body) = req.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let mut response = Response::builder().header("content-type", "application/json");
    let bytes_out = if protected {
        let (header, result) = match parts.uri.path() {
            "/v1/responses" => protected_reply::<ResponseBody>(&bytes),
            "/v1/messages" => protected_reply::<MessageBody>(&bytes),
            _ => protected_reply::<ChatBody>(&bytes),
        };
        response = response
            .header("nodekit-model", header)
            .header("celetix-model-source", "untrusted/relay");
        Bytes::from(serde_json::to_vec(&result).unwrap())
    } else {
        Bytes::from_static(b"unverified upstream success")
    };
    tx.send(Sent {
        path: parts.uri.path().into(),
        headers: parts.headers,
        wire: serde_json::from_slice(&bytes).unwrap(),
    })
    .await
    .unwrap();
    Ok(response.body(Full::new(bytes_out)).unwrap())
}

fn protected_reply<R: serde::de::DeserializeOwned + inference::ConfidentialInput>(
    body: &[u8],
) -> (hyper::header::HeaderValue, Value) {
    use nodekit::session::output;
    let mut request: R = serde_json::from_slice(body).unwrap();
    let mut owned = Vec::new();
    request
        .visit_text_mut(|slot, t| {
            owned.push((
                Position {
                    role: match slot.role {
                        inference::Role::System => 0,
                        inference::Role::User => 1,
                        inference::Role::Assistant => 2,
                    },
                    message: u32::try_from(slot.message).unwrap(),
                    block: u32::try_from(slot.block).unwrap(),
                    array: slot.array,
                },
                t.clone(),
            ));
            Ok::<(), ()>(())
        })
        .unwrap();
    let slots: Vec<_> = owned.iter().map(|(p, s)| (*p, s.as_str())).collect();
    let o = request.options();
    let opened = input::decrypt_input(
        &KEY,
        &ID,
        o.model,
        o.max.map_or(1024, std::num::NonZeroU32::get),
        (o.stream, o.usage),
        &slots,
    )
    .unwrap();
    let reply = json!({"model":o.model,"id":"fixture-engine","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"verified answer"},"finish_reason":"length"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}});
    let result = output::GenerateResult::from_engine(&reply, o.model, 100).unwrap();
    let identity = nodekit::model::Identity::measure(
        "test/fixture",
        &"a".repeat(40),
        &[nodekit::model::ModelFile {
            path: "config.json".into(),
            size: 2,
            sha256: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a".into(),
        }],
        |_| Ok(&b"{}"[..]),
    )
    .unwrap();
    let bound = output::model::Record::seal(&KEY, opened.context, &identity).unwrap();
    let record = bound.encrypt_result(&KEY, &result).unwrap();
    let wire = result.carrier(o.model, &record).unwrap();
    let mut headers = hyper::HeaderMap::new();
    headers.insert(output::model::HEADER, bound.header().clone());
    let c = inference::reply::Carrier::read_bound(&wire, o.model, &headers).unwrap();
    (
        bound.header().clone(),
        request.reply().render(&c, &record).unwrap(),
    )
}

#[tokio::test]
async fn authenticated_metadata_replaces_plaintext_relay_claims() {
    let mut fixture = Fixture::with_result(true).await;
    let response = fixture
        .post("responses", &json!({"model":"m","input":"private"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["celetix-model-source"], "test/fixture");
    assert!(!response.headers().contains_key("nodekit-model"));
    assert_eq!(
        response.headers()["celetix-model-revision"]
            .to_str()
            .unwrap(),
        "a".repeat(40)
    );
    assert!(
        response.headers()["celetix-model-digest"]
            .to_str()
            .unwrap()
            .starts_with("sha256:")
    );
    fixture.jobs.abort_all();
}

#[tokio::test]
async fn messages_keep_the_approved_version_and_one_credential_through_encryption() {
    let mut f = Fixture::with_result(true).await;
    let url = format!("http://{}/v1/messages", f.local);
    let body =
        json!({"model":"m","max_tokens":8,"messages":[{"role":"user","content":"private prompt"}]});
    for version in ["2023-06-01", "2026-10-21"] {
        for (name, value, absent) in [
            ("authorization", "Bearer fixture-key", "x-api-key"),
            ("x-api-key", "fixture-key", "authorization"),
        ] {
            let reply = f
                .client
                .post(&url)
                .json(&body)
                .header(name, value)
                .header("anthropic-version", version)
                .send()
                .await
                .unwrap();
            assert_eq!(reply.status(), 200);
            assert_eq!(
                reply.json::<Value>().await.unwrap()["content"][0]["text"],
                "verified answer"
            );
            let sent = f.rx.try_recv().unwrap();
            assert_eq!(sent.path, "/v1/messages");
            assert_eq!(
                one(&sent.headers, "anthropic-version"),
                Some(version.as_bytes())
            );
            assert_eq!(one(&sent.headers, name), Some(value.as_bytes()));
            assert!(!sent.headers.contains_key(absent));
            assert!(!sent.wire.to_string().contains("private prompt"));
        }
    }
    assert!(f.rx.try_recv().is_err());
    f.jobs.abort_all();
}

#[tokio::test]
async fn invalid_anthropic_headers_never_reach_the_upstream() {
    let mut f = Fixture::new().await;
    let body = json!({"model":"m","max_tokens":8,"messages":[{"role":"user","content":"hello"}]});
    let post = || {
        f.client
            .post(format!("http://{}/v1/messages", f.local))
            .json(&body)
    };
    let versioned = || post().header("anthropic-version", "2026-10-21");
    let bearer = || versioned().bearer_auth("fixture-key");
    for (request, status) in [
        (post().bearer_auth("fixture-key"), 400),
        (post().header("x-api-key", "fixture-key"), 400),
        (
            post()
                .bearer_auth("fixture-key")
                .header("anthropic-version", "unknown"),
            400,
        ),
        (bearer().header("anthropic-version", "2023-06-01"), 400),
        (bearer().header("anthropic-beta", "test"), 400),
        (versioned(), 401),
        (versioned().bearer_auth("wrong"), 401),
        (bearer().header("x-api-key", "fixture-key"), 401),
        (bearer().bearer_auth("fixture-key"), 401),
        (
            versioned()
                .header("x-api-key", "fixture-key")
                .header("x-api-key", "fixture-key"),
            401,
        ),
        (
            f.post("responses", &json!({"model":"m","input":"hello"}))
                .header("anthropic-version", "2026-10-21"),
            400,
        ),
    ] {
        assert_eq!(request.send().await.unwrap().status(), status);
    }
    assert!(f.rx.try_recv().is_err());
    f.jobs.abort_all();
}

#[tokio::test]
async fn three_sdk_posts_encrypt_every_slot_before_the_only_upstream_post() {
    let mut f = Fixture::new().await;
    for (path, body, loc) in [
        (
            "chat/completions",
            json!({"model":"m","messages":[{"role":"system","content":"private A"},{"role":"user","content":"private B"}]}),
            ["/messages/0/content", "/messages/1/content"],
        ),
        (
            "responses",
            json!({"model":"m","instructions":"private A","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"private B"}]}],"store":false}),
            ["/instructions", "/input/0/content/0/text"],
        ),
        (
            "messages",
            json!({"model":"m","max_tokens":1024,"system":[{"type":"text","text":"private A"}],"messages":[{"role":"user","content":[{"type":"text","text":"private B"}]}]}),
            ["/system/0/text", "/messages/0/content/0/text"],
        ),
    ] {
        let reply = f.post(path, &body).send().await.unwrap();
        assert_eq!(reply.status(), 502);
        assert!(
            !reply
                .text()
                .await
                .unwrap()
                .contains("unverified upstream success")
        );
        let captured = f.rx.recv().await.unwrap();
        assert_eq!(captured.path, format!("/v1/{path}"));
        assert_eq!(captured.headers["confidential"], "required");
        assert_eq!(
            captured.headers["session-id"],
            format!("{}.{}", "a".repeat(64), URL_SAFE_NO_PAD.encode(ID))
        );
        if path == "messages" {
            assert_eq!(captured.headers["x-api-key"], "fixture-key");
            assert_eq!(captured.headers["anthropic-version"], "2023-06-01");
            assert!(!captured.headers.contains_key("authorization"));
        } else {
            assert_eq!(captured.headers["authorization"], "Bearer fixture-key");
        }
        let mut wire = captured.wire;
        assert!(!wire.to_string().contains("private"));
        let a = Position {
            role: 0,
            message: 0,
            block: 0,
            array: path == "messages",
        };
        let b = Position {
            role: 1,
            message: 1,
            block: 0,
            array: path != "chat/completions",
        };
        let slots = [
            (a, wire.pointer(loc[0]).unwrap().as_str().unwrap()),
            (b, wire.pointer(loc[1]).unwrap().as_str().unwrap()),
        ];
        let texts = input::decrypt_input(&KEY, &ID, "m", 1024, (false, false), &slots)
            .unwrap()
            .texts;
        for (i, text) in texts.iter().enumerate() {
            *wire.pointer_mut(loc[i]).unwrap() = json!(std::str::from_utf8(text).unwrap());
        }
        assert_eq!(wire, body);
    }
    assert!(f.rx.try_recv().is_err());
    f.jobs.abort_all();
}

#[tokio::test]
#[ignore = "requires python3 with openai and anthropic SDKs on PATH; uses loopback fixtures only"]
async fn official_sdks_send_all_three_inputs_through_the_local_proxy() {
    let mut f = Fixture::with_result(true).await;
    let script = r"import sys, openai, anthropic
url=sys.argv[1]
options=dict(trust_env=False,follow_redirects=False,timeout=4)
with openai.DefaultHttpxClient(**options) as oa_http, anthropic.DefaultHttpxClient(**options) as ant_http:
    oa=openai.OpenAI(api_key='fixture-key',base_url=url+'/v1',http_client=oa_http,max_retries=0)
    ant=anthropic.Anthropic(api_key='fixture-key',base_url=url,http_client=ant_http,max_retries=0)
    chat=oa.chat.completions.create(model='m',messages=[{'role':'user','content':'SDK test prompt'}]); assert chat.choices[0].message.content=='verified answer' and chat.choices[0].finish_reason=='length' and chat.usage.total_tokens==7
    res=oa.responses.create(model='m',instructions='local instructions',input='SDK test prompt'); assert res.output_text=='verified answer' and res.status=='incomplete' and res.instructions=='local instructions' and res.incomplete_details.reason=='max_output_tokens'
    msg=ant.messages.create(model='m',max_tokens=8,messages=[{'role':'user','content':'SDK test prompt'}]); assert msg.content[0].text=='verified answer' and msg.stop_reason=='max_tokens' and msg.usage.input_tokens==5";
    let status = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::process::Command::new("python3")
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .arg("-c")
            .arg(script)
            .arg(format!("http://{}", f.local))
            .kill_on_drop(true)
            .status(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(status.success());
    for route in ["chat/completions", "responses", "messages"] {
        let sent = f.rx.try_recv().unwrap();
        assert_eq!(sent.path, format!("/v1/{route}"));
        assert!(!sent.wire.to_string().contains("SDK test prompt"));
        assert_eq!(
            sent.headers["session-id"],
            format!("{}.{}", "a".repeat(64), URL_SAFE_NO_PAD.encode(ID))
        );
    }
    assert!(f.rx.try_recv().is_err());
    f.jobs.abort_all();
}

/// Invoked only by the Core native-stack test in a private network namespace.
/// Synthetic session, independently issued project credential; no production appraiser override.
#[tokio::test]
#[ignore = "requires Core native-stack fixture on stdin and the official SDKs"]
async fn native_stack_client() {
    use std::io::Read as _;
    use tokio::io::AsyncWriteExt as _;
    let expected = std::fs::read_to_string("/etc/nodekit/test-namespaces").unwrap();
    assert_eq!(
        expected.lines().next().unwrap(),
        std::fs::read_link("/proc/self/ns/net")
            .unwrap()
            .to_str()
            .unwrap()
    );
    let mut config = String::new();
    std::io::stdin()
        .take(8192)
        .read_to_string(&mut config)
        .unwrap();
    let config: Value = serde_json::from_str(&config).unwrap();
    let token = config["key"].as_str().unwrap();
    let origin = url::Url::parse(config["url"].as_str().unwrap()).unwrap();
    assert_eq!(origin.host_str(), Some("127.0.0.1"));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let ready = Arc::new(Ready {
        client,
        origin,
        authorization: nodekit::session::bearer_header(token).unwrap(),
        issuer: config["issuer"].as_str().unwrap().to_owned(),
        id: ID,
        key: Zeroizing::new(KEY),
        start: now().unwrap() - 1,
        end: now().unwrap() + 60,
        deadline: Instant::now() + Duration::from_secs(60),
    });
    let task = tokio::spawn(async move { serve(&listener, ready).await.unwrap() });
    let script = include_str!("../../../../tests/fixtures/protected-sdk.py");
    let mut child = tokio::process::Command::new("python3")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .args([
            "-c",
            script,
            &format!("http://{addr}"),
            config["url"].as_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(token.as_bytes())
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_secs(45), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    task.abort();
}

#[tokio::test]
async fn rejects_bad_auth_shape_reserved_headers_and_post_encryption_overflow_locally() {
    let mut f = Fixture::new().await;
    let p = "responses";
    let v = json!({"model":"m","input":"secret"});
    for (r, status) in [
        (
            f.client
                .post(format!("http://{}/v1/responses", f.local))
                .json(&v)
                .bearer_auth("wrong"),
            401,
        ),
        (f.post(p, &v).header("Session-ID", "client-value"), 400),
        (
            f.post(p, &v).header("origin", "https://untrusted.invalid"),
            400,
        ),
        (
            f.post(p, &json!({"model":"m","input":"secret","tools":[]})),
            400,
        ),
        (
            f.post(p, &json!({"model":"m","input":"s".repeat(800_000)})),
            413,
        ),
    ] {
        assert_eq!(r.send().await.unwrap().status(), status);
    }
    assert!(f.rx.try_recv().is_err());
    f.jobs.abort_all();
}
