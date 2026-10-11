//! V2: independent source profiles, metrics and connection liveness.
use super::{
    observation::ObservationSection,
    profile::{Section, Source},
};
use serde::{Deserialize, Serialize};

pub const VERSION: u8 = 2;
pub const MAX_MESSAGE: usize = 262_144;

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Outgoing<'a> {
    Profile {
        id: &'a str,
        #[serde(rename = "bootId")]
        boot_id: Option<&'a str>,
        source: Source,
        profile: &'a serde_json::Value,
    },
    Metric {
        id: &'a str,
        #[serde(rename = "bootId")]
        boot_id: Option<&'a str>,
        source: Source,
        metric: &'a ObservationSection,
    },
    AuthResponse {
        signature: &'a str,
    },
    Heartbeat {
        id: &'a str,
    },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum Incoming {
    MetricAccepted {
        id: String,
    },
    AuthChallenge {
        version: u8,
        challenge: String,
        #[serde(rename = "timeoutSeconds")]
        timeout_seconds: u64,
    },
    Welcome {
        #[serde(default)]
        features: Vec<String>,
        #[serde(default, rename = "networkProfile")]
        network_profile: Option<Box<Section>>,
        version: u8,
        #[serde(rename = "connectionId")]
        connection_id: String,
        #[serde(rename = "heartbeatIntervalSeconds")]
        heartbeat_interval_seconds: u32,
        #[serde(rename = "heartbeatTimeoutSeconds")]
        heartbeat_timeout_seconds: u32,
    },
    ProfileAccepted {
        id: String,
        #[serde(rename = "profileRevision")]
        profile_revision: String,
        changed: bool,
    },
    Ack {
        id: String,
    },
    Revoked {
        #[serde(rename = "machineId")]
        machine_id: String,
        #[serde(rename = "connectionId")]
        connection_id: String,
    },
    IdentityRecovered {
        #[serde(rename = "machineId")]
        machine_id: String,
        #[serde(rename = "connectionId")]
        connection_id: String,
    },
    Error {
        code: String,
    },
}

pub fn machine_id(value: &str) -> bool {
    value.len() == 8
        && value
            .bytes()
            .all(|byte| b"23456789abcdefghjkmnpqrstuvwxyz".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute::profile::{Quality, Quantity};

    #[test]
    fn independent_v2_messages_have_no_legacy_hash_or_combined_report() {
        let value = serde_json::to_value(Outgoing::Heartbeat { id: "h" }).unwrap();
        assert_eq!(value, serde_json::json!({"type":"heartbeat", "id":"h"}));
        let metric = ObservationSection {
            observed_at: Quantity(1),
            quality: Quality::Unsupported,
            data: None,
            issues: vec![],
        };
        let value = serde_json::to_value(Outgoing::Metric {
            id: "m",
            boot_id: None,
            source: Source::Nvidia,
            metric: &metric,
        })
        .unwrap();
        assert_eq!(value["type"], "metric");
        assert!(value.get("bootId").is_some());
        assert!(value.get("hardwareHash").is_none());
        assert!(value.get("profile").is_none());
        assert!(value.get("report").is_none());
        let welcome = r#"{"type":"welcome","version":2,"connectionId":"c","heartbeatIntervalSeconds":10,"heartbeatTimeoutSeconds":30}"#;
        assert!(matches!(
            serde_json::from_str::<Incoming>(welcome).unwrap(),
            Incoming::Welcome { version: 2, .. }
        ));
        for old in ["hardwareAccepted", "hardwareRequired", "progressAccepted"] {
            assert!(
                serde_json::from_value::<Incoming>(serde_json::json!({"type":old,"id":"a"}))
                    .is_err()
            );
        }
    }
}
