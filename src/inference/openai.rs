mod stream;
use super::{ConfidentialInput, Field, Options, Role, Slot, StreamOptions};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatBody {
    pub model: String,
    pub messages: Vec<Message>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "super::present"
    )]
    pub stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Field::absent")]
    pub stream_options: Field<StreamOptions>,
    #[serde(default, skip_serializing_if = "Field::absent")]
    pub max_completion_tokens: Field<NonZeroU32>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub role: Role,
    pub content: String,
}

struct ChatReply(String);
impl super::reply::ResponseAdapter for ChatReply {
    fn model(&self) -> &str {
        &self.0
    }
    fn record_path(&self) -> &'static str {
        "/choices/0/message/content"
    }
    fn render(
        &self,
        c: &super::reply::Carrier<'_>,
        text: &str,
    ) -> Result<serde_json::Value, super::InputError> {
        let mut v = serde_json::json!({"id":c.id,"created":c.created,"object":"chat.completion","model":c.model,"choices":[{"index":0,"message":{"role":"assistant","content":text},"finish_reason":c.reason()}]});
        if let Some(u) = c.usage {
            v["usage"] = u.clone();
        }
        Ok(v)
    }
}

impl ConfidentialInput for ChatBody {
    fn reply(&self) -> Box<dyn super::reply::ResponseAdapter> {
        Box::new(ChatReply(self.model.clone()))
    }
    fn options(&self) -> Options<'_> {
        Options {
            model: &self.model,
            max: self.max_completion_tokens.get().copied(),
            stream: self.stream.unwrap_or(false),
            usage: self.stream_options.get().is_some_and(|u| u.include_usage),
        }
    }
    fn valid(&self) -> bool {
        (1..=1024).contains(&self.messages.len())
            && (self.stream == Some(true) || self.stream_options.get().is_none())
    }
    fn visit_text_mut<E>(
        &mut self,
        mut visit: impl FnMut(Slot, &mut String) -> Result<(), E>,
    ) -> Result<(), E> {
        for (message, m) in self.messages.iter_mut().enumerate() {
            visit(
                Slot {
                    role: m.role,
                    message,
                    block: 0,
                    array: false,
                },
                &mut m.content,
            )?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseBody {
    pub model: String,
    pub input: Input,
    #[serde(default, skip_serializing_if = "Field::absent")]
    pub instructions: Field<String>,
    #[serde(default, skip_serializing_if = "Field::absent")]
    pub max_output_tokens: Field<NonZeroU32>,
    #[serde(
        default,
        deserialize_with = "super::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub stream: Option<bool>,
    #[serde(
        default,
        deserialize_with = "super::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub store: Option<bool>,
    #[serde(
        default,
        deserialize_with = "super::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub background: Option<bool>,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum Input {
    Text(String),
    Items(Vec<InputMessage>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputMessage {
    #[serde(rename = "type", default, skip_serializing_if = "Field::absent")]
    pub kind: Field<MessageType>,
    pub role: Role,
    pub content: InputContent,
}

#[derive(Serialize, Deserialize)]
pub enum MessageType {
    #[serde(rename = "message")]
    Message,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum InputContent {
    Text(String),
    Blocks(Vec<InputText>),
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum InputText {
    #[serde(rename = "input_text")]
    Text { text: String },
}

struct ResponsesReply {
    model: String,
    instructions: Option<String>,
    max: Option<NonZeroU32>,
}
impl super::reply::ResponseAdapter for ResponsesReply {
    fn model(&self) -> &str {
        &self.model
    }
    fn record_path(&self) -> &'static str {
        "/output/0/content/0/text"
    }
    fn render(
        &self,
        c: &super::reply::Carrier<'_>,
        text: &str,
    ) -> Result<serde_json::Value, super::InputError> {
        use serde_json::json;
        let status = if c.length { "incomplete" } else { "completed" };
        let suffix = c.id.trim_start_matches("chatcmpl-");
        Ok(
            json!({"id":format!("resp_{suffix}"),"object":"response","created_at":c.created,"model":self.model,"status":status,"error":null,"incomplete_details":c.length.then(||json!({"reason":"max_output_tokens"})),"instructions":self.instructions,"max_output_tokens":self.max,"store":false,"background":false,"tools":[],"tool_choice":"none","parallel_tool_calls":false,"metadata":{},"output":[{"id":format!("msg_{suffix}"),"type":"message","role":"assistant","status":status,"content":[{"type":"output_text","text":text,"annotations":[],"logprobs":[]}]}],"usage":c.usage.map(super::reply::responses_usage)}),
        )
    }
}

impl ConfidentialInput for ResponseBody {
    fn reply(&self) -> Box<dyn super::reply::ResponseAdapter> {
        Box::new(ResponsesReply {
            model: self.model.clone(),
            instructions: self.instructions.get().cloned(),
            max: self.max_output_tokens.get().copied(),
        })
    }
    fn options(&self) -> Options<'_> {
        let stream = self.stream.unwrap_or(false);
        Options {
            model: &self.model,
            max: self.max_output_tokens.get().copied(),
            stream,
            usage: stream,
        }
    }
    fn valid(&self) -> bool {
        self.store != Some(true)
            && self.background != Some(true)
            && match &self.input {
                Input::Text(t) => !t.is_empty(),
                Input::Items(items) => {
                    !items.is_empty()
                        && items.len() <= 1024 - usize::from(self.instructions.get().is_some())
                        && items.iter().all(|m| match &m.content {
                            InputContent::Text(t) => !t.is_empty(),
                            InputContent::Blocks(b) => !b.is_empty(),
                        })
                }
            }
    }
    fn visit_text_mut<E>(
        &mut self,
        mut visit: impl FnMut(Slot, &mut String) -> Result<(), E>,
    ) -> Result<(), E> {
        let offset = usize::from(self.instructions.get().is_some());
        if let Some(s) = self.instructions.get_mut() {
            visit(
                Slot {
                    role: Role::System,
                    message: 0,
                    block: 0,
                    array: false,
                },
                s,
            )?;
        }
        match &mut self.input {
            Input::Text(t) => visit(
                Slot {
                    role: Role::User,
                    message: offset,
                    block: 0,
                    array: false,
                },
                t,
            )?,
            Input::Items(items) => {
                for (i, m) in items.iter_mut().enumerate() {
                    let s = Slot {
                        role: m.role,
                        message: offset + i,
                        block: 0,
                        array: false,
                    };
                    match &mut m.content {
                        InputContent::Text(t) => visit(s, t)?,
                        InputContent::Blocks(bs) => {
                            for (block, InputText::Text { text }) in bs.iter_mut().enumerate() {
                                visit(
                                    Slot {
                                        block,
                                        array: true,
                                        ..s
                                    },
                                    text,
                                )?;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
