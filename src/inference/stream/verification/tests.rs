use super::*;
use crate::inference::{ConfidentialInput, encrypt_input, openai::ResponseBody};
use futures_util::{StreamExt as _, stream::iter};
use nodekit::session::output::{Completion, FinishReason, Usage, stream::Encoder};
use serde_json::json;

fn sample() -> (Vec<Event>, reply::Decoder) {
    let sealed = encrypt_input(
        serde_json::from_value::<ResponseBody>(
            json!({"model":"m","stream":true,"instructions":"local only","input":"text"}),
        )
        .unwrap(),
        &[1; 32],
        &[2; 32],
    )
    .unwrap();
    let (body, decoder) = sealed.into_body();
    let mut out = Projection::new(body.reply(), true, true, None);
    let mut enc = Encoder::new(&[2; 32], decoder.context, 42);
    let mut events = vec![];
    for text in ["one", "two"] {
        let record = enc.encrypt_chunk(text, None).unwrap();
        events.extend(
            out.chunk(header(&record, None).unwrap(), &record, &record)
                .unwrap(),
        );
    }
    let u = Usage {
        input: 5,
        output: 2,
        cached: None,
        cache_write: None,
        reasoning: None,
    };
    let record = enc
        .finish(Completion {
            finish: FinishReason::TokenLimit,
            usage: Some(u),
        })
        .unwrap();
    events.extend(out.finish(&record, true, Some(&u.chat().unwrap())).unwrap());
    (events, decoder)
}

#[tokio::test]
async fn verifies_provider_terminal_projection_before_sdk_completion() {
    let (wire, decoder) = sample();
    let all = verified(iter(wire.into_iter().map(Ok)), decoder, &[2; 32], true)
        .collect::<Vec<_>>()
        .await;
    let values = all.into_iter().collect::<Result<Vec<_>>>().unwrap();
    let terminal = values.last().unwrap();
    assert_eq!(terminal.name.as_deref(), Some("response.incomplete"));
    assert_eq!(terminal.data["response"]["instructions"], "local only");
    assert_eq!(
        terminal.data["response"]["output"][0]["content"][0]["text"],
        "onetwo"
    );
    for case in [
        "missing-last",
        "wrong-usage",
        "wrong-status",
        "wrong-sequence",
        "missing-chunk",
        "repeat",
        "swap",
        "no-proof",
        "extra",
    ] {
        let (mut wire, decoder) = sample();
        let first = wire
            .iter()
            .position(|v| v.name.as_deref() == Some("response.output_text.delta"))
            .unwrap();
        match case {
            "missing-last" => {
                wire.pop();
            }
            "wrong-usage" => {
                wire.last_mut().unwrap().data["response"]["usage"]["output_tokens"] = 0.into();
            }
            "wrong-status" => {
                wire.last_mut().unwrap().data["response"]["status"] = "completed".into();
            }
            "wrong-sequence" => wire[0].data["sequence_number"] = 9.into(),
            "missing-chunk" => {
                wire.remove(first);
            }
            "repeat" => wire.insert(first, wire[first].clone()),
            "swap" => wire.swap(first, first + 1),
            "no-proof" => wire.retain(|v| v.name.as_deref() != Some("response.output_text.done")),
            _ => wire.push(Event::done()),
        }
        let got = verified(iter(wire.into_iter().map(Ok)), decoder, &[2; 32], true)
            .collect::<Vec<_>>()
            .await;
        assert!(got.last().unwrap().is_err(), "{case}");
        assert!(
            !got.iter().flatten().any(|e| matches!(
                e.name.as_deref(),
                Some("response.completed" | "response.incomplete")
            )),
            "{case}"
        );
    }
}
