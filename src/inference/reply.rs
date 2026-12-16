//! Strict, bounded unary carrier. Never return arbitrary upstream JSON as an SDK result.
use super::InputError;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::header::{HeaderMap, HeaderValue};
use nodekit::session::output::{self, model};
use serde_json::{Value, json};

pub const OUTPUT_LIMIT: usize = 8 * 1024 * 1024;

pub struct Carrier<'a> {
    pub id: &'a str,
    pub model: &'a str,
    pub created: i64,
    pub record: &'a str,
    pub length: bool,
    pub usage: Option<&'a Value>,
}

impl<'a> Carrier<'a> {
    /// # Errors
    /// Refuses unprotected plaintext, noncanonical framing or unexpected choice/finish/usage.
    pub fn read(v: &'a Value, model: &str) -> Result<Self, InputError> {
        Self::read_kind(v, model, 0x11)
    }

    /// Check the framing of a model-bound Node reply without decrypting it.
    /// # Errors
    /// Rejects a missing model header, malformed carrier or wrong output version.
    pub fn read_bound(v: &'a Value, sku: &str, headers: &HeaderMap) -> Result<Self, InputError> {
        model::opaque(headers).map_err(|_| InputError::Invalid)?;
        Self::read_kind(v, sku, model::UNARY)
    }

    fn read_kind(v: &'a Value, model: &str, marker: u8) -> Result<Self, InputError> {
        let invalid = InputError::Invalid;
        let Some([c]) = v["choices"].as_array().map(Vec::as_slice) else {
            return Err(invalid);
        };
        let m = &c["message"];
        if v["object"] != "chat.completion"
            || v["model"] != model
            || c["index"] != 0
            || m["role"] != "assistant"
        {
            return Err(invalid);
        }
        let record = m["content"].as_str().ok_or(invalid)?;
        if record.len() > OUTPUT_LIMIT {
            return Err(invalid);
        }
        let bytes = URL_SAFE_NO_PAD.decode(record).map_err(|_| invalid)?;
        if bytes.len() < 49 || bytes[0] != marker {
            return Err(invalid);
        }
        let id = v["id"].as_str().ok_or(invalid)?;
        if id.strip_prefix("chatcmpl-") != record.get(..44) {
            return Err(invalid);
        }
        let created = v["created"].as_i64().filter(|n| *n >= 0).ok_or(invalid)?;
        let length = match c["finish_reason"].as_str() {
            Some("stop") => false,
            Some("length") => true,
            _ => return Err(invalid),
        };
        let usage = v.get("usage");
        if let Some(u) = usage {
            validate_usage(u)?;
        }
        Ok(Self {
            id,
            created,
            length,
            model: v["model"].as_str().ok_or(invalid)?,
            record,
            usage,
        })
    }

    #[must_use]
    pub fn reason(&self) -> &'static str {
        if self.length { "length" } else { "stop" }
    }
}

pub(super) fn validate_usage(u: &Value) -> Result<(), InputError> {
    let invalid = InputError::Invalid;
    let input = u["prompt_tokens"].as_u64().ok_or(invalid)?;
    let output = u["completion_tokens"].as_u64().ok_or(invalid)?;
    if input.checked_add(output) != Some(u["total_tokens"].as_u64().ok_or(invalid)?) {
        return Err(invalid);
    }
    for (group, keys) in [
        (
            "prompt_tokens_details",
            &["cached_tokens", "cache_write_tokens"][..],
        ),
        ("completion_tokens_details", &["reasoning_tokens"][..]),
    ] {
        if let Some(details) = u.get(group)
            && !details.as_object().is_some_and(|fields| {
                fields
                    .iter()
                    .all(|(key, count)| keys.contains(&key.as_str()) && count.is_u64())
            })
        {
            return Err(invalid);
        }
    }
    if !u.as_object().is_some_and(|m| {
        m.keys().all(|k| {
            matches!(
                k.as_str(),
                "prompt_tokens"
                    | "completion_tokens"
                    | "total_tokens"
                    | "prompt_tokens_details"
                    | "completion_tokens_details"
            )
        })
    }) {
        return Err(invalid);
    }
    Ok(())
}

pub trait ResponseAdapter: super::stream::StreamAdapter + Send + Sync {
    fn model(&self) -> &str;
    fn record_path(&self) -> &'static str;
    /// Render only supported public fields. Missing usage must not become zero.
    /// # Errors
    /// Rejects missing information required by this SDK profile.
    fn render(&self, c: &Carrier<'_>, text: &str) -> Result<Value, InputError>;
}

pub(super) fn responses_usage(u: &Value) -> Value {
    let mut v = json!({"input_tokens":u["prompt_tokens"],"output_tokens":u["completion_tokens"],"total_tokens":u["total_tokens"]});
    for (a, b) in [
        ("prompt_tokens_details", "input_tokens_details"),
        ("completion_tokens_details", "output_tokens_details"),
    ] {
        if let Some(d) = u.get(a) {
            v[b] = d.clone();
        }
    }
    v
}

pub struct Decoder {
    pub(super) context: nodekit::session::input::ResponseContext,
    pub(super) plain: Box<dyn ResponseAdapter>,
    pub(super) sealed: Box<dyn ResponseAdapter>,
}

impl Decoder {
    /// Verify the outer projection against the sealed outcome, then rebuild with local instructions and authenticated text.
    /// # Errors
    /// No SDK success on invalid context, metadata, shapes, or tags.
    pub fn restore(&self, key: &[u8; 32], public: &Value) -> Result<Value, InputError> {
        let record = self.record(public)?;
        let result =
            output::decrypt_result(key, self.context, record).map_err(|_| InputError::Crypto)?;
        self.render(public, record, &result, 0x11)
    }

    // Construct a fresh SDK header map; do not trust plaintext relay fields or
    // pass the session's opaque Nodekit-Model header to the application.
    pub(super) fn open_model(
        &self,
        key: &[u8; 32],
        headers: &HeaderMap,
    ) -> Result<(HeaderMap, model::Record), InputError> {
        let record =
            model::Record::open(key, self.context, headers).map_err(|_| InputError::Crypto)?;
        let id = record.identity();
        let mut sdk = HeaderMap::new();
        for (name, value) in [
            ("celetix-model-source", id.source()),
            ("celetix-model-revision", id.revision()),
            ("celetix-model-digest", id.digest()),
        ] {
            sdk.insert(
                name,
                HeaderValue::from_str(value).map_err(|_| InputError::Invalid)?,
            );
        }
        Ok((sdk, record))
    }

    /// Restore an authenticated model-bound result. No response-body extensions.
    /// # Errors
    /// Header, body, original request and public provider projection must agree.
    pub fn restore_bound(
        &self,
        key: &[u8; 32],
        headers: &HeaderMap,
        public: &Value,
    ) -> Result<(HeaderMap, Value), InputError> {
        let (sdk, bound) = self.open_model(key, headers)?;
        let record = self.record(public)?;
        let result = bound
            .decrypt_result(key, record)
            .map_err(|_| InputError::Crypto)?;
        Ok((sdk, self.render(public, record, &result, model::UNARY)?))
    }

    fn record<'a>(&self, public: &'a Value) -> Result<&'a str, InputError> {
        public
            .pointer(self.sealed.record_path())
            .and_then(Value::as_str)
            .ok_or(InputError::Invalid)
    }

    fn render(
        &self,
        public: &Value,
        record: &str,
        result: &output::GenerateResult,
        marker: u8,
    ) -> Result<Value, InputError> {
        let wire = result
            .carrier(self.sealed.model(), record)
            .map_err(|_| InputError::Invalid)?;
        let c = Carrier::read_kind(&wire, self.sealed.model(), marker)?;
        if self.sealed.render(&c, record)? != *public {
            return Err(InputError::Invalid);
        }
        self.plain
            .render(&c, result.text().map_err(|_| InputError::Invalid)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inference::{ConfidentialInput, encrypt_input, openai::ResponseBody};
    #[test]
    fn restore_rejects_cross_request_substitution_and_changed_public_facts() {
        let seal = || {
            encrypt_input(
                serde_json::from_value::<ResponseBody>(
                    json!({"model":"m","instructions":"private instructions","input":"hi"}),
                )
                .unwrap(),
                &[7; 32],
                &[9; 32],
            )
            .unwrap()
        };
        let a = seal();
        let b = seal();
        let engine = json!({"model":"m","id":"local-only-id","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":""},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":0,"total_tokens":10}});
        let result = output::GenerateResult::from_engine(&engine, "m", 42).unwrap();
        let record = output::encrypt_result(&[9; 32], a.decoder.context, &result).unwrap();
        let chat = result.carrier("m", &record).unwrap();
        let public = a
            .body
            .reply()
            .render(&Carrier::read(&chat, "m").unwrap(), &record)
            .unwrap();
        let answer = a.decoder.restore(&[9; 32], &public).unwrap();
        assert_eq!(answer["instructions"], "private instructions");
        assert_eq!(answer["output"][0]["content"][0]["text"], "");
        assert!(b.decoder.restore(&[9; 32], &public).is_err());
        assert!(a.decoder.restore(&[2; 32], &public).is_err());
        for (path, value) in [
            ("/usage/input_tokens", json!(0)),
            ("/status", json!("incomplete")),
            ("/output/0/content/0/text", json!("unprotected")),
            ("/instructions", json!("substituted")),
            ("/model", json!("other")),
        ] {
            let mut altered = public.clone();
            *altered.pointer_mut(path).unwrap() = value;
            assert!(a.decoder.restore(&[9; 32], &altered).is_err());
        }
    }
}
