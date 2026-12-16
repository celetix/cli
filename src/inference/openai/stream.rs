use super::{ChatReply, ResponsesReply};
use crate::inference::{
    InputError,
    reply::{Carrier, ResponseAdapter},
    stream::{Event, Meta, StreamAdapter},
};
use serde_json::{Value, json};

fn chat(id: &str, model: &str, created: i64, choices: Value, usage: Option<Value>) -> Event {
    let mut v = json!({"id":id,"model":model,"created":created,"object":"chat.completion.chunk"});
    v["choices"] = choices;
    if let Some(u) = usage {
        v["usage"] = u;
    }
    Event::json(v)
}

impl StreamAdapter for ChatReply {
    fn start_events(&self, m: &Meta, _: Option<u64>) -> Result<Vec<Event>, InputError> {
        Ok(vec![chat(
            &m.id,
            self.model(),
            m.created,
            json!([{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]),
            m.usage.then_some(Value::Null),
        )])
    }

    fn text_event(&self, m: &Meta, text: &str) -> Event {
        chat(
            &m.id,
            self.model(),
            m.created,
            json!([{"index":0,"delta":{"content":text},"finish_reason":null}]),
            m.usage.then_some(Value::Null),
        )
    }

    fn finish_events(
        &self,
        c: &Carrier<'_>,
        _: &str,
        last: Option<&str>,
    ) -> Result<Vec<Event>, InputError> {
        let delta = last.map_or_else(|| json!({}), |t| json!({"content":t}));
        let mut out = vec![chat(
            c.id,
            self.model(),
            c.created,
            json!([{"index":0,"delta":delta,"finish_reason":c.reason()}]),
            c.usage.map(|_| Value::Null),
        )];
        if let Some(u) = c.usage {
            out.push(chat(
                c.id,
                self.model(),
                c.created,
                json!([]),
                Some(u.clone()),
            ));
        }
        out.push(Event::done());
        Ok(out)
    }

    fn stream_record<'a>(&self, e: &'a Event) -> Option<&'a str> {
        e.data.pointer("/choices/0/delta/content")?.as_str()
    }
}

impl StreamAdapter for ResponsesReply {
    fn numbered(&self) -> bool {
        true
    }

    fn start_events(&self, m: &Meta, _: Option<u64>) -> Result<Vec<Event>, InputError> {
        let mut response = self.render(
            &Carrier {
                id: &m.id,
                model: self.model(),
                created: m.created,
                record: "",
                length: false,
                usage: None,
            },
            "",
        )?;
        let mut item = response["output"][0].take();
        let part = item["content"][0].take();
        item["content"] = json!([]);
        item["status"] = "in_progress".into();
        response["status"] = "in_progress".into();
        response["output"] = json!([]);
        Ok(vec![
            Event::named("response.created", json!({"response":response})),
            Event::named("response.in_progress", json!({"response":response})),
            Event::named(
                "response.output_item.added",
                json!({"output_index":0,"item":item}),
            ),
            Event::named(
                "response.content_part.added",
                json!({"output_index":0,"content_index":0,"item_id":item["id"],"part":part}),
            ),
        ])
    }

    fn text_event(&self, m: &Meta, text: &str) -> Event {
        Event::named(
            "response.output_text.delta",
            json!({"item_id":format!("msg_{}",m.id.trim_start_matches("chatcmpl-")),"output_index":0,"content_index":0,"delta":text,"logprobs":[]}),
        )
    }

    fn finish_events(
        &self,
        c: &Carrier<'_>,
        text: &str,
        _: Option<&str>,
    ) -> Result<Vec<Event>, InputError> {
        let response = self.render(c, text)?;
        let item = &response["output"][0];
        let id = &item["id"];
        Ok(vec![
            Event::named(
                "response.output_text.done",
                json!({"item_id":id,"output_index":0,"content_index":0,"text":text,"logprobs":[]}),
            ),
            Event::named(
                "response.content_part.done",
                json!({"item_id":id,"output_index":0,"content_index":0,"part":item["content"][0]}),
            ),
            Event::named(
                "response.output_item.done",
                json!({"output_index":0,"item":item}),
            ),
            Event::named(
                if c.length {
                    "response.incomplete"
                } else {
                    "response.completed"
                },
                json!({"response":response}),
            ),
        ])
    }

    fn stream_record<'a>(&self, e: &'a Event) -> Option<&'a str> {
        match e.name.as_deref()? {
            "response.output_text.delta" => e.data["delta"].as_str(),
            "response.output_text.done" => e.data["text"].as_str(),
            _ => None,
        }
    }
}
