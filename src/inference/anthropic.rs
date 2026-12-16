mod stream;
use super::{ConfidentialInput, Field, Options, Role, Slot};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;

/// Both API versions use the same supported text-only Messages contract.
#[must_use]
pub fn supports_version(version: &[u8]) -> bool {
    matches!(version, b"2023-06-01" | b"2026-10-21")
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageBody {
    pub model: String,
    pub max_tokens: NonZeroU32,
    pub messages: Vec<InputMessage>,
    #[serde(default, skip_serializing_if = "Field::absent")]
    pub system: Field<Content>,
    #[serde(
        default,
        deserialize_with = "super::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub stream: Option<bool>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputMessage {
    pub role: InputRole,
    pub content: Content,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum InputRole {
    User,
    Assistant,
}

impl From<InputRole> for Role {
    fn from(r: InputRole) -> Self {
        match r {
            InputRole::User => Self::User,
            InputRole::Assistant => Self::Assistant,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum Content {
    Text(String),
    Blocks(Vec<Block>),
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Block {
    #[serde(rename = "text")]
    Text { text: String },
}

impl Content {
    fn valid(&self) -> bool {
        match self {
            Self::Text(s) => !s.is_empty(),
            Self::Blocks(bs) => {
                !bs.is_empty() && bs.iter().all(|Block::Text { text }| !text.is_empty())
            }
        }
    }
    fn visit<E>(
        &mut self,
        role: Role,
        message: usize,
        visit: &mut impl FnMut(Slot, &mut String) -> Result<(), E>,
    ) -> Result<(), E> {
        let slot = Slot {
            role,
            message,
            block: 0,
            array: false,
        };
        match self {
            Self::Text(s) => visit(slot, s)?,
            Self::Blocks(bs) => {
                for (block, Block::Text { text }) in bs.iter_mut().enumerate() {
                    visit(
                        Slot {
                            array: true,
                            block,
                            ..slot
                        },
                        text,
                    )?;
                }
            }
        }
        Ok(())
    }
}

struct MessageReply(String);
impl super::reply::ResponseAdapter for MessageReply {
    fn model(&self) -> &str {
        &self.0
    }
    fn record_path(&self) -> &'static str {
        "/content/0/text"
    }
    fn render(
        &self,
        c: &super::reply::Carrier<'_>,
        text: &str,
    ) -> Result<serde_json::Value, super::InputError> {
        let u = c.usage.ok_or(super::InputError::Invalid)?;
        Ok(
            serde_json::json!({"id":format!("msg_{}",c.id.trim_start_matches("chatcmpl-")),"type":"message","role":"assistant","model":self.0,"content":[{"type":"text","text":text}],"stop_reason":if c.length{"max_tokens"}else{"end_turn"},"stop_sequence":null,"usage":{"input_tokens":u["prompt_tokens"],"output_tokens":u["completion_tokens"]}}),
        )
    }
}

impl ConfidentialInput for MessageBody {
    fn reply(&self) -> Box<dyn super::reply::ResponseAdapter> {
        Box::new(MessageReply(self.model.clone()))
    }
    fn options(&self) -> Options<'_> {
        let stream = self.stream.unwrap_or(false);
        Options {
            model: &self.model,
            max: Some(self.max_tokens),
            stream,
            usage: stream,
        }
    }
    fn valid(&self) -> bool {
        !self.messages.is_empty()
            && self.messages.len() <= 1024 - usize::from(self.system.get().is_some())
            && self.messages.iter().all(|m| m.content.valid())
            && self.system.get().is_none_or(Content::valid)
    }
    fn visit_text_mut<E>(
        &mut self,
        mut visit: impl FnMut(Slot, &mut String) -> Result<(), E>,
    ) -> Result<(), E> {
        let offset = usize::from(self.system.get().is_some());
        if let Some(c) = self.system.get_mut() {
            c.visit(Role::System, 0, &mut visit)?;
        }
        for (i, m) in self.messages.iter_mut().enumerate() {
            m.content.visit(m.role.into(), i + offset, &mut visit)?;
        }
        Ok(())
    }
}
