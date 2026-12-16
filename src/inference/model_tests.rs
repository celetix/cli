//! Model-bound transport fixtures: opaque relay -> authenticated local SDK.
use super::{
    ConfidentialInput,
    anthropic::MessageBody,
    encrypt_input,
    openai::{ChatBody, ResponseBody},
    reply::Carrier,
    stream,
};
use futures_util::{StreamExt as _, stream::iter};
use hyper::header::{HeaderMap, HeaderValue};
use nodekit::{
    model::{Identity, ModelFile},
    session::output::{
        Completion, FinishReason, GenerateResult, OutputPart, Usage,
        model::{HEADER, Record},
    },
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const KEY: [u8; 32] = [7; 32];
const USAGE: Usage = Usage {
    input: 5,
    output: 1,
    cached: None,
    cache_write: None,
    reasoning: None,
};

fn identity() -> Identity {
    let file = ModelFile {
        path: "config.json".into(),
        size: 2,
        sha256: format!("{:x}", Sha256::digest(b"{}")),
    };
    Identity::measure("owner/repo", &"a".repeat(40), &[file], |_| Ok(&b"{}"[..])).unwrap()
}

fn relay_headers(record: &Record) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(HEADER, record.header().clone());
    headers.insert(
        "celetix-model-source",
        HeaderValue::from_static("spoofed/owner"),
    );
    headers
}

fn check_headers(headers: &HeaderMap, identity: &Identity) {
    assert_eq!(headers.len(), 3);
    assert_eq!(headers["celetix-model-source"], identity.source());
    assert_eq!(headers["celetix-model-revision"], identity.revision());
    assert_eq!(headers["celetix-model-digest"], identity.digest());
}

fn unary(request: impl ConfidentialInput) {
    let (body, decoder) = encrypt_input(request, &[1; 32], &KEY).unwrap().into_body();
    let model = identity();
    let receipt = Record::seal(&KEY, decoder.context, &model).unwrap();
    let headers = relay_headers(&receipt);
    let result = GenerateResult::new(
        vec![OutputPart::Text {
            text: "hello".into(),
        }],
        FinishReason::Stop,
        Some(USAGE),
        42,
    )
    .unwrap();
    let wire = receipt.encrypt_result(&KEY, &result).unwrap();
    let carrier = result.carrier("sku", &wire).unwrap();
    let frame = Carrier::read_bound(&carrier, "sku", &headers).unwrap();
    let public = body.reply().render(&frame, &wire).unwrap();
    let (sdk, plain) = decoder.restore_bound(&KEY, &headers, &public).unwrap();
    check_headers(&sdk, &model);
    assert_eq!(plain["model"], "sku");
    assert_eq!(plain.pointer(body.reply().record_path()).unwrap(), "hello");
    assert!(!plain.to_string().contains("owner/repo"));
    let swapped = Record::seal(&KEY, decoder.context, &model).unwrap();
    assert!(
        decoder
            .restore_bound(&KEY, &relay_headers(&swapped), &public)
            .is_err()
    );
    assert!(
        decoder
            .restore_bound(&KEY, &HeaderMap::new(), &public)
            .is_err()
    );
    assert!(decoder.restore(&KEY, &public).is_err());
}

async fn streaming(request: impl ConfidentialInput) {
    let usage = request.options().usage;
    let (body, decoder) = encrypt_input(request, &[1; 32], &KEY).unwrap().into_body();
    let model = identity();
    let receipt = Record::seal(&KEY, decoder.context, &model).unwrap();
    let headers = relay_headers(&receipt);
    let mut encoder = receipt.encoder(&KEY, 42);
    let text = encoder
        .encrypt_chunk("hello", usage.then_some(USAGE.input))
        .unwrap();
    let end = encoder
        .finish(Completion {
            finish: FinishReason::Stop,
            usage: usage.then_some(USAGE),
        })
        .unwrap();
    let chunk = |choices: Value| {
        stream::Event::json(json!({
            "object":"chat.completion.chunk", "id":format!("chatcmpl-{}", &text[..44]),
            "model":"sku", "created":42, "choices":choices
        }))
    };
    let mut raw = vec![
        chunk(json!([{"index":0, "finish_reason":null,"delta":{"content":text}}])),
        chunk(json!([{"index":0, "finish_reason":"stop","delta":{"content":end}}])),
    ];
    if usage {
        let mut counts = chunk(json!([]));
        counts.data["usage"] = USAGE.chat().unwrap();
        raw.push(counts);
    }
    raw.push(stream::Event::done());
    let swapped = Record::seal(&KEY, decoder.context, &model).unwrap();
    let bad = stream::project_bound(
        iter(raw.clone().into_iter().map(Ok)),
        body.reply(),
        usage,
        &relay_headers(&swapped),
    )
    .unwrap();
    assert!(bad.collect::<Vec<_>>().await[0].is_err());
    let public =
        stream::project_bound(iter(raw.into_iter().map(Ok)), body.reply(), usage, &headers)
            .unwrap();
    let (sdk, events) = stream::verified_bound(public, decoder, &KEY, usage, &headers).unwrap();
    check_headers(&sdk, &model);
    let output = events
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let wire: Vec<u8> = output.iter().flat_map(stream::Event::wire).collect();
    let wire = String::from_utf8(wire).unwrap();
    assert!(wire.contains("hello"));
    assert!(!wire.contains("owner/repo") && !wire.contains("provenance"));
}

#[tokio::test]
async fn three_profiles_keep_model_metadata_out_of_sdk_json_and_events() {
    let messages = json!([{"role":"user","content":"hi"}]);
    for stream in [false, true] {
        let chat = serde_json::from_value::<ChatBody>(
            json!({"model":"sku","stream":stream,"messages":messages}),
        )
        .unwrap();
        let response = serde_json::from_value::<ResponseBody>(
            json!({"model":"sku","stream":stream,"input":"hi"}),
        )
        .unwrap();
        let message = serde_json::from_value::<MessageBody>(
            json!({"model":"sku","stream":stream,"messages":messages,"max_tokens":16}),
        )
        .unwrap();
        if stream {
            streaming(chat).await;
            streaming(response).await;
            streaming(message).await;
        } else {
            unary(chat);
            unary(response);
            unary(message);
        }
    }
}
