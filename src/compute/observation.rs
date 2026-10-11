use super::profile::{Issue, Quality, Quantity, Source};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum Reading {
    Counter(Quantity),
    Quantity(Quantity),
    Gauge(f64),
    State(String),
    Flag(bool),
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Measurement {
    pub id: String,
    pub values: BTreeMap<String, Reading>,
}

impl Measurement {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            values: BTreeMap::new(),
        }
    }

    pub fn counter(&mut self, key: &str, value: Option<u64>) {
        if let Some(value) = value {
            self.values
                .insert(key.into(), Reading::Counter(Quantity(value)));
        }
    }

    pub fn quantity(&mut self, key: &str, value: Option<u64>) {
        if let Some(value) = value {
            self.values
                .insert(key.into(), Reading::Quantity(Quantity(value)));
        }
    }

    pub fn gauge(&mut self, key: &str, value: Option<f64>) {
        if let Some(value) = value.filter(|v| v.is_finite()) {
            self.values.insert(key.into(), Reading::Gauge(value));
        }
    }

    pub fn flag(&mut self, key: &str, value: Option<bool>) {
        if let Some(value) = value {
            self.values.insert(key.into(), Reading::Flag(value));
        }
    }

    pub fn state(&mut self, key: &str, value: Option<String>) {
        if let Some(value) = value {
            self.values.insert(key.into(), Reading::State(value));
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservationSection {
    pub observed_at: Quantity,
    pub quality: Quality,
    pub data: Option<Vec<Measurement>>,
    pub issues: Vec<Issue>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineObservation {
    pub boot_id: Option<String>,
    pub sections: BTreeMap<Source, ObservationSection>,
}
