//! Private bounded worker protocol; not the Core authentication protocol.
use crate::compute::{
    observation::Measurement,
    profile::{Collection, ProfileData},
};
use serde::{Deserialize, Serialize};

pub const MAX_REQUEST: usize = 256;
pub const MAX_RESPONSE: usize = 1_048_576;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum Request {
    Profile { id: u64 },
    Observe { id: u64 },
}

impl Request {
    pub fn unavailable(self, code: &str) -> Response {
        match self {
            Self::Profile { id } => Response::Profile {
                id,
                result: Collection::unavailable(code),
            },
            Self::Observe { id } => Response::Observation {
                id,
                result: Collection::unavailable(code),
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
#[allow(
    clippy::large_enum_variant,
    reason = "One bounded owned report; avoid an additional allocation for the small fixed source envelope"
)]
pub enum Response {
    Profile {
        id: u64,
        result: Collection<ProfileData>,
    },
    Observation {
        id: u64,
        result: Collection<Vec<Measurement>>,
    },
}
