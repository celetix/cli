//! Bounded, incremental provider event projection; keyless routing never concatenates ciphertext.
mod verification;

use super::{
    InputError,
    reply::{Carrier, OUTPUT_LIMIT, ResponseAdapter},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{Stream, StreamExt as _};
use hyper::header::HeaderMap;
use nodekit::session::output::{
    model,
    stream::{BOUND_CHUNK, BOUND_FINISH, BOUND_HEADER},
};
use serde_json::{Value, json};
pub use verification::{verified, verified_bound};

const EVENT_LIMIT: usize = 128 * 1024;
const TEXT_LIMIT: usize = 2 * 1024 * 1024;
type Result<T> = std::result::Result<T, InputError>;
const BAD: InputError = InputError::Invalid;

#[derive(Clone)]
pub struct Event {
    pub name: Option<String>,
    pub data: Value,
    done: bool,
}

impl Event {
    pub(super) fn json(data: Value) -> Self {
        Self {
            name: None,
            data,
            done: false,
        }
    }

    pub(super) fn named(name: &str, mut data: Value) -> Self {
        data["type"] = name.into();
        Self {
            name: Some(name.into()),
            data,
            done: false,
        }
    }

    pub(super) fn done() -> Self {
        Self {
            name: None,
            data: Value::Null,
            done: true,
        }
    }

    #[must_use]
    pub fn data_string(&self) -> String {
        if self.done {
            "[DONE]".into()
        } else {
            self.data.to_string()
        }
    }

    #[must_use]
    pub fn wire(&self) -> Vec<u8> {
        let mut w = String::new();
        if let Some(name) = &self.name {
            w.push_str("event: ");
            w.push_str(name);
            w.push('\n');
        }
        w.push_str("data: ");
        w.push_str(&self.data_string());
        w.push_str("\n\n");
        w.into_bytes()
    }

    fn parse(bytes: &[u8]) -> Result<Option<Self>> {
        if bytes.windows(2).any(|w| w[0] == b'\r' && w[1] != b'\n') {
            return Err(BAD);
        }
        let mut name = None;
        let mut data = None;
        for line in std::str::from_utf8(bytes).map_err(|_| BAD)?.lines() {
            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            if let Some(value) = line.strip_prefix("event:") {
                if name
                    .replace(value.trim_start_matches(' ').to_owned())
                    .is_some()
                {
                    return Err(BAD);
                }
            } else if let Some(value) = line.strip_prefix("data:") {
                if data.replace(value.trim_start_matches(' ')).is_some() {
                    return Err(BAD);
                }
            } else {
                return Err(BAD);
            }
        }
        match data {
            Some("[DONE]") if name.is_none() => Ok(Some(Self::done())),
            Some(s) => Ok(Some(Self {
                name,
                data: serde_json::from_str(s).map_err(|_| BAD)?,
                done: false,
            })),
            None if name.is_none() => Ok(None),
            _ => Err(BAD),
        }
    }
}

pub fn events<S, B>(chunks: S) -> impl Stream<Item = Result<Event>>
where
    S: Stream<Item = Result<B>>,
    B: AsRef<[u8]>,
{
    async_stream::try_stream! {
        futures_util::pin_mut!(chunks);
        let mut total = 0;
        let mut pending = Vec::new();
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk?;
            let bytes = chunk.as_ref();
            if bytes.len() > OUTPUT_LIMIT - total { Err(BAD)?; }
            total += bytes.len();
            for &byte in bytes {
                pending.push(byte);
                if pending.len() > EVENT_LIMIT { Err(BAD)?; }
                if pending.ends_with(b"\n\n") || pending.ends_with(b"\n\r\n") {
                    if let Some(event) = Event::parse(&pending)? { yield event; }
                    pending.clear();
                }
            }
        }
        if !pending.is_empty() { Err(BAD)?; }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    Finish,
}

#[derive(Clone, Copy)]
struct Header {
    kind: Kind,
    created: i64,
    input: Option<u64>,
}

fn header(record: &str, binding: Option<[u8; 32]>) -> Result<Header> {
    if record.len() > EVENT_LIMIT {
        return Err(BAD);
    }
    let b = URL_SAFE_NO_PAD.decode(record).map_err(|_| BAD)?;
    if b.len() < 66 || b[33] & 128 != 0 {
        return Err(BAD);
    }
    // Select the contract at entry, not from a possibly stripped wire header.
    let kind = match (binding, b[0]) {
        (None, 0x21) => Kind::Text,
        (None, 0x22) => Kind::Finish,
        (Some(hash), marker @ (BOUND_CHUNK | BOUND_FINISH))
            if b.len() >= BOUND_HEADER + 16 && b[50..BOUND_HEADER] == hash =>
        {
            if marker == BOUND_CHUNK {
                Kind::Text
            } else {
                Kind::Finish
            }
        }
        _ => return Err(BAD),
    };
    let n = u64::from_be_bytes(b[42..50].try_into().map_err(|_| BAD)?);
    let input = match b[41] {
        0 if n == 0 => None,
        1 => Some(n),
        _ => return Err(BAD),
    };
    Ok(Header {
        kind,
        created: i64::from_be_bytes(b[33..41].try_into().map_err(|_| BAD)?),
        input,
    })
}

/// Provider adapters own public event names and text locations; they do not authenticate work.
pub trait StreamAdapter {
    /// # Errors
    /// A provider-required initial count must be available.
    fn start_events(&self, meta: &Meta, input: Option<u64>) -> Result<Vec<Event>>;
    fn text_event(&self, meta: &Meta, text: &str) -> Event;
    /// # Errors
    /// Never synthesize missing completion metadata.
    fn finish_events(
        &self,
        c: &Carrier<'_>,
        aggregate: &str,
        last: Option<&str>,
    ) -> Result<Vec<Event>>;
    fn stream_record<'a>(&self, event: &'a Event) -> Option<&'a str>;
    fn needs_input(&self) -> bool {
        false
    }

    fn numbered(&self) -> bool {
        false
    }
}

pub struct Meta {
    pub(super) id: String,
    pub(super) created: i64,
    pub(super) usage: bool,
}

struct Projection {
    adapter: Box<dyn ResponseAdapter>,
    usage: bool,
    protected: bool,
    binding: Option<[u8; 32]>,
    meta: Option<Meta>,
    input: Option<u64>,
    started: bool,
    held: Vec<String>,
    held_size: usize,
    text: String,
    sequence: u32,
    sent: usize,
}

impl Projection {
    fn new(
        adapter: Box<dyn ResponseAdapter>,
        usage: bool,
        protected: bool,
        binding: Option<[u8; 32]>,
    ) -> Self {
        Self {
            adapter,
            usage,
            protected,
            binding,
            meta: None,
            input: None,
            started: false,
            held: vec![],
            held_size: 0,
            text: String::new(),
            sequence: 0,
            sent: 0,
        }
    }

    fn observe(&mut self, h: Header, record: &str) -> Result<Vec<Event>> {
        let meta = self.meta.get_or_insert_with(|| Meta {
            id: format!("chatcmpl-{}", &record[..44]),
            created: h.created,
            usage: self.usage,
        });
        if meta.created != h.created {
            return Err(BAD);
        }
        if let Some(input) = h.input {
            if self.input.is_some_and(|old| old != input) {
                return Err(BAD);
            }
            self.input = Some(input);
        }
        let mut ev = vec![];
        if !self.started && (!self.adapter.needs_input() || self.input.is_some()) {
            ev = self.adapter.start_events(meta, self.input)?;
            self.started = true;
            ev.extend(
                self.held
                    .drain(..)
                    .map(|s| self.adapter.text_event(meta, &s)),
            );
        }
        Ok(ev)
    }

    fn bounded(&mut self, mut events: Vec<Event>) -> Result<Vec<Event>> {
        for e in &mut events {
            if self.adapter.numbered() {
                e.data["sequence_number"] = self.sequence.into();
                self.sequence = self.sequence.checked_add(1).ok_or(BAD)?;
            }
            let bytes = e.wire().len();
            // Verified SDK aggregate snapshots may contain up to TEXT_LIMIT of real text.
            // Every protected wire event still obeys the independent EVENT_LIMIT.
            if (self.protected && bytes > EVENT_LIMIT) || bytes > OUTPUT_LIMIT - self.sent {
                return Err(BAD);
            }
            self.sent += bytes;
        }
        Ok(events)
    }

    fn chunk(&mut self, h: Header, record: &str, text: &str) -> Result<Vec<Event>> {
        if h.kind != Kind::Text {
            return Err(BAD);
        }
        let mut events = self.observe(h, record)?;
        if self.started {
            events.push(
                self.adapter
                    .text_event(self.meta.as_ref().ok_or(BAD)?, text),
            );
        } else {
            if self.held.len() >= 16384 || text.len() > OUTPUT_LIMIT - self.held_size {
                return Err(BAD);
            }
            self.held_size += text.len();
            self.held.push(text.into());
        }
        if !self.protected && self.adapter.numbered() {
            if text.len() > TEXT_LIMIT - self.text.len() {
                return Err(BAD);
            }
            self.text.push_str(text);
        }
        self.bounded(events)
    }

    fn finish(&mut self, record: &str, length: bool, usage: Option<&Value>) -> Result<Vec<Event>> {
        let h = header(record, self.binding)?;
        if h.kind != Kind::Finish
            || usage.is_some() != self.usage
            || usage.and_then(|u| u["prompt_tokens"].as_u64()) != h.input
        {
            return Err(BAD);
        }
        let mut events = self.observe(h, record)?;
        if !self.started {
            return Err(BAD);
        }
        let meta = self.meta.as_ref().ok_or(BAD)?;
        let c = Carrier {
            id: &meta.id,
            created: meta.created,
            model: self.adapter.model(),
            record,
            length,
            usage,
        };
        let text = if self.protected { record } else { &self.text };
        events.extend(
            self.adapter
                .finish_events(&c, text, self.protected.then_some(record))?,
        );
        self.bounded(events)
    }
}

struct NodeStream {
    out: Projection,
    finish: Option<(String, bool)>,
    usage: Option<Value>,
    done: bool,
    count: u32,
}

impl NodeStream {
    fn accept(&mut self, e: Event) -> Result<Vec<Event>> {
        if self.done || e.name.is_some() {
            return Err(BAD);
        }
        if e.done {
            if self.finish.is_none() || self.usage.is_some() != self.out.usage {
                return Err(BAD);
            }
            self.done = true;
            return Ok(vec![]);
        }
        let v = e.data;
        if v["object"] != "chat.completion.chunk" || v["model"] != self.out.adapter.model() {
            return Err(BAD);
        }
        let id = v["id"].as_str().ok_or(BAD)?;
        let created = v["created"].as_i64().ok_or(BAD)?;
        let choices = v["choices"].as_array().ok_or(BAD)?;
        if choices.is_empty() {
            if v.as_object().map(serde_json::Map::len) != Some(6)
                || !self.out.usage
                || self.finish.is_none()
                || self.usage.is_some()
            {
                return Err(BAD);
            }
            let u = v["usage"].clone();
            super::reply::validate_usage(&u)?;
            self.usage = Some(u);
            let (last, _) = self.finish.as_ref().ok_or(BAD)?;
            let expected = self
                .out
                .meta
                .as_ref()
                .map_or_else(|| format!("chatcmpl-{}", &last[..44]), |m| m.id.clone());
            if id != expected || created != header(last, self.out.binding)?.created {
                return Err(BAD);
            }
            return Ok(vec![]);
        }
        let [c] = choices.as_slice() else {
            return Err(BAD);
        };
        if v.as_object().map(serde_json::Map::len) != Some(5)
            || c.as_object().map(serde_json::Map::len) != Some(3)
            || c.get("finish_reason").is_none()
            || c["delta"].as_object().map(serde_json::Map::len) != Some(1)
            || self.finish.is_some()
            || c["index"] != 0
        {
            return Err(BAD);
        }
        let record = c["delta"]["content"].as_str().ok_or(BAD)?;
        let h = header(record, self.out.binding)?;
        let expected = self
            .out
            .meta
            .as_ref()
            .map_or_else(|| format!("chatcmpl-{}", &record[..44]), |m| m.id.clone());
        if id != expected || created != h.created {
            return Err(BAD);
        }
        match (c["finish_reason"].as_str(), h.kind) {
            (None, Kind::Text) if c["finish_reason"].is_null() => {
                self.count += 1;
                if self.count > 16384 {
                    return Err(BAD);
                }
                self.out.chunk(h, record, record)
            }
            (Some(reason @ ("stop" | "length")), Kind::Finish) => {
                self.finish = Some((record.into(), reason == "length"));
                Ok(vec![])
            }
            _ => Err(BAD),
        }
    }
}

pub fn project<S: Stream<Item = Result<Event>>>(
    upstream: S,
    profile: Box<dyn ResponseAdapter>,
    usage: bool,
) -> impl Stream<Item = Result<Event>> {
    project_records(upstream, Projection::new(profile, usage, true, None))
}

/// Project model-bound Node events without a data key. Check the hash on
/// every record, but leave AEAD authentication to the session peer.
/// # Errors
/// Rejects missing/duplicate/malformed response headers before starting SSE.
pub fn project_bound<S: Stream<Item = Result<Event>>>(
    upstream: S,
    profile: Box<dyn ResponseAdapter>,
    usage: bool,
    headers: &HeaderMap,
) -> Result<impl Stream<Item = Result<Event>> + use<S>> {
    let (_, hash) = model::opaque(headers).map_err(|_| BAD)?;
    Ok(project_records(
        upstream,
        Projection::new(profile, usage, true, Some(hash)),
    ))
}

fn project_records<S: Stream<Item = Result<Event>>>(
    upstream: S,
    out: Projection,
) -> impl Stream<Item = Result<Event>> {
    async_stream::try_stream! {
        let mut state = NodeStream {out, finish: None, usage: None, done: false, count: 0};
        futures_util::pin_mut!(upstream);
        while let Some(event) = upstream.next().await {
            for projected in state.accept(event?)? { yield projected; }
        }
        if !state.done { Err(BAD)?; }
        let (record,length) = state.finish.take().ok_or(BAD)?;
        for event in state.out.finish(&record,length,state.usage.as_ref())? { yield event; }
    }
}

#[must_use]
pub fn error_event(messages: bool, responses: bool) -> Event {
    let msg = "Incomplete or invalid inference stream.";
    if messages {
        Event::named("error", json!({"error":{"type":"api_error","message":msg}}))
    } else if responses {
        Event::named(
            "error",
            json!({"code":"inference_stream_error","message":msg,"param":null}),
        )
    } else {
        Event::json(
            json!({"error":{"type":"server_error","code":"inference_stream_error","message":msg}}),
        )
    }
}
