use super::MessageReply;
use crate::inference::{
    InputError,
    reply::{Carrier, ResponseAdapter},
    stream::{Event, Meta, StreamAdapter},
};
use serde_json::json;

impl StreamAdapter for MessageReply {
    fn needs_input(&self) -> bool {
        true
    }

    fn start_events(&self, m: &Meta, input: Option<u64>) -> Result<Vec<Event>, InputError> {
        let input = input.ok_or(InputError::Invalid)?;
        let msg = json!({"id":format!("msg_{}",m.id.trim_start_matches("chatcmpl-")),"type":"message","role":"assistant","model":self.model(),"stop_reason":null,"stop_sequence":null,"content":[],"usage":{"input_tokens":input,"output_tokens":0}});
        Ok(vec![
            Event::named("message_start", json!({"message":msg})),
            Event::named(
                "content_block_start",
                json!({"index":0,"content_block":{"type":"text","text":""}}),
            ),
        ])
    }

    fn text_event(&self, _: &Meta, text: &str) -> Event {
        Event::named(
            "content_block_delta",
            json!({"index":0,"delta":{"type":"text_delta","text":text}}),
        )
    }

    fn finish_events(
        &self,
        c: &Carrier<'_>,
        _: &str,
        last: Option<&str>,
    ) -> Result<Vec<Event>, InputError> {
        let u = c.usage.ok_or(InputError::Invalid)?;
        let mut out = vec![];
        if let Some(record) = last {
            out.push(Event::named(
                "content_block_delta",
                json!({"index":0,"delta":{"type":"text_delta","text":record}}),
            ));
        }
        out.extend([Event::named("content_block_stop",json!({"index":0})),Event::named("message_delta",json!({"delta":{"stop_reason":if c.length{"max_tokens"}else{"end_turn"},"stop_sequence":null},"usage":{"output_tokens":u["completion_tokens"]}})),Event::named("message_stop",json!({}))]);
        Ok(out)
    }

    fn stream_record<'a>(&self, e: &'a Event) -> Option<&'a str> {
        (e.name.as_deref() == Some("content_block_delta"))
            .then(|| {
                e.data
                    .pointer("/delta/text")
                    .and_then(serde_json::Value::as_str)
            })
            .flatten()
    }
}
