//! One registration-scoped Ookla benchmark, independent of NIC counters and liveness.
use crate::compute::{profile::Quantity, telemetry::store::now};
use serde::{Deserialize, Serialize};

pub const MAX_SEQUENCE: u32 = 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    Running,
    Complete,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    Starting,
    Latency,
    Download,
    Upload,
    Finished,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Reason {
    NotInstalled,
    UnsupportedVersion,
    ExecutionFailed,
    InvalidOutput,
    Timeout,
    Interrupted,
    CacheUnavailable,
    UnsupportedPlatform,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Server {
    pub id: u32,
    pub name: String,
    pub location: String,
    pub country: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkTest {
    pub run_id: uuid::Uuid,
    pub sequence: u32,
    pub engine: String,
    pub engine_version: String,
    pub status: Status,
    pub stage: Stage,
    pub observed_at: Quantity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_at: Option<String>,
    pub download_bps: Option<Quantity>,
    pub upload_bps: Option<Quantity>,
    pub latency_ms: Option<f64>,
    pub server: Option<Server>,
    pub reason: Option<Reason>,
}

impl NetworkTest {
    pub fn initial() -> Self {
        Self {
            run_id: uuid::Uuid::new_v4(),
            sequence: 1,
            engine: "ookla-speedtest".into(),
            engine_version: "1.2.0".into(),
            status: Status::Running,
            stage: Stage::Starting,
            observed_at: Quantity(now()),
            received_at: None,
            download_bps: None,
            upload_bps: None,
            latency_ms: None,
            server: None,
            reason: None,
        }
    }

    pub fn advance(&mut self) {
        self.sequence += 1;
        self.observed_at = Quantity(self.observed_at.0.max(now()));
        self.received_at = None;
    }

    pub fn fail(&mut self, reason: Reason) {
        self.advance();
        self.status = Status::Unavailable;
        self.stage = Stage::Finished;
        self.reason = Some(reason);
        self.download_bps = None;
        self.upload_bps = None;
        self.latency_ms = None;
        self.server = None;
    }

    #[must_use]
    pub fn valid(&self) -> bool {
        let text = |s: &str| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control);
        self.sequence > 0
            && self.sequence <= MAX_SEQUENCE
            && self.engine == "ookla-speedtest"
            && self.engine_version == "1.2.0"
            && self.observed_at.0 > 0
            && self
                .download_bps
                .is_none_or(|v| v.0 <= 1_000_000_000_000_000)
            && self.upload_bps.is_none_or(|v| v.0 <= 1_000_000_000_000_000)
            && self
                .latency_ms
                .is_none_or(|v| v.is_finite() && (0.0..=120_000.0).contains(&v))
            && self
                .server
                .as_ref()
                .is_none_or(|v| v.id > 0 && text(&v.name) && text(&v.location) && text(&v.country))
            && match self.status {
                Status::Running => self.stage != Stage::Finished && self.reason.is_none(),
                Status::Complete => {
                    self.stage == Stage::Finished
                        && self.reason.is_none()
                        && self.download_bps.is_some()
                        && self.upload_bps.is_some()
                        && self.latency_ms.is_some()
                        && self.server.is_some()
                }
                Status::Unavailable => {
                    self.stage == Stage::Finished
                        && self.reason.is_some()
                        && self.download_bps.is_none()
                        && self.upload_bps.is_none()
                        && self.latency_ms.is_none()
                        && self.server.is_none()
                }
            }
    }

    /// Ignore receipt metadata, which belongs exclusively to Core.
    #[must_use]
    pub fn same_report(&self, old: &Self) -> bool {
        let mut a = self.clone();
        let mut b = old.clone();
        a.received_at = None;
        b.received_at = None;
        a == b
    }

    /// No second run or overwrite of a terminal result. Exact replay is idempotent.
    #[must_use]
    pub fn follows(&self, old: &Self) -> bool {
        self.same_report(old)
            || (self.run_id == old.run_id
                && old.status == Status::Running
                && self.sequence > old.sequence
                && self.stage >= old.stage
                && self.observed_at.0 >= old.observed_at.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn initial() -> NetworkTest {
        NetworkTest {
            run_id: uuid::Uuid::new_v4(),
            sequence: 1,
            engine: "ookla-speedtest".into(),
            engine_version: "1.2.0".into(),
            status: Status::Running,
            stage: Stage::Starting,
            observed_at: Quantity(100),
            received_at: None,
            download_bps: None,
            upload_bps: None,
            latency_ms: None,
            server: None,
            reason: None,
        }
    }

    #[test]
    fn terminal_results_are_immutable_and_replays_ignore_receipt_time() {
        let a = initial();
        assert!(a.valid());
        let mut b = a.clone();
        b.sequence = 2;
        b.status = Status::Unavailable;
        b.stage = Stage::Finished;
        b.reason = Some(Reason::Timeout);
        assert!(b.valid() && b.follows(&a));
        let mut replay = b.clone();
        replay.received_at = Some("server-owned".into());
        assert!(replay.follows(&b));
        replay.sequence += 1;
        assert!(!replay.follows(&b));
        assert!(!initial().follows(&a));
        assert!(!a.follows(&b));
    }

    #[test]
    fn incomplete_nonfinite_and_contradictory_results_are_rejected() {
        let mut value = initial();
        value.latency_ms = Some(f64::NAN);
        assert!(!value.valid());
        value.latency_ms = Some(0.0);
        value.status = Status::Complete;
        value.stage = Stage::Finished;
        assert!(!value.valid());
        value.download_bps = Some(Quantity(0));
        value.upload_bps = Some(Quantity(1));
        value.server = Some(Server {
            id: 1,
            name: "Test".into(),
            location: "Test".into(),
            country: "Test".into(),
        });
        assert!(value.valid());
        value.reason = Some(Reason::InvalidOutput);
        assert!(!value.valid());
    }
}
