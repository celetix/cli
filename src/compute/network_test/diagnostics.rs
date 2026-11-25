//! Bounded, redacted diagnostics on the existing daemon stderr log.
//! No provider payload, arbitrary field name, error text or identifier is logged.
use super::report::{NetworkTest, Reason, Stage};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    io::Write as _,
    os::unix::process::ExitStatusExt as _,
    process::ExitStatus,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Invalid {
    pub field: &'static str,
    pub actual: &'static str,
    pub rule: &'static str,
}

pub fn invalid(field: &'static str, value: Option<&Value>, rule: &'static str) -> Invalid {
    let actual = match value {
        None => "missing",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(n)) if n.is_u64() => "unsignedInteger",
        Some(Value::Number(n)) if n.is_i64() => "signedInteger",
        Some(Value::Number(_)) => "float",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    };
    Invalid {
        field,
        actual,
        rule,
    }
}

pub fn event(run_id: Uuid, event: &'static str, detail: Value) {
    let mut record = json!({
        "component": "network_test", "at": crate::compute::telemetry::store::now().to_string(),
        "runId": run_id, "event": event,
    });
    record["detail"] = detail;
    // A broken log destination must not change measurement or retirement behavior.
    let _ = writeln!(std::io::stderr().lock(), "{record}");
}

pub struct Trace {
    run_id: Uuid,
    started: Instant,
    last_progress: Instant,
    pub phase: &'static str,
    pub line: usize,
    pub bytes: usize,
    stage: Stage,
    frame_type: &'static str,
    exited_phase: Option<&'static str>,
    provider_logs: [usize; 5],
    unavailable_rates: [usize; 2],
    pub last_error: Option<&'static str>,
    finished: bool,
}

impl Trace {
    pub fn new(report: &NetworkTest) -> Self {
        let trace = Self {
            run_id: report.run_id,
            started: Instant::now(),
            last_progress: Instant::now(),
            phase: "preparation",
            line: 0,
            bytes: 0,
            stage: report.stage,
            frame_type: "none",
            exited_phase: None,
            provider_logs: [0; 5],
            unavailable_rates: [0; 2],
            last_error: None,
            finished: false,
        };
        trace.emit(
            "started",
            json!({"engine": "ookla-speedtest", "engineVersion": "1.2.0"}),
        );
        trace
    }

    fn context(&self, detail: Value) -> Value {
        let mut context = json!({"phase": self.phase, "stage": self.stage, "line": self.line,
            "bytes": self.bytes, "elapsedMs": self.started.elapsed().as_millis(),
            "exitStatusObserved": self.exited_phase == Some(self.phase), "errorCode": self.last_error, "frameType": self.frame_type,
            "providerLogs": {"error": self.provider_logs[0], "warning": self.provider_logs[1], "info": self.provider_logs[2], "debug": self.provider_logs[3], "other": self.provider_logs[4]},
            "unavailableProgressRates": {"download": self.unavailable_rates[0], "upload": self.unavailable_rates[1]}});
        context["data"] = detail;
        context
    }

    pub fn emit(&self, name: &'static str, detail: Value) {
        event(self.run_id, name, self.context(detail));
    }

    pub fn error(&mut self, reason: Reason, code: &'static str, detail: Value) -> Reason {
        self.last_error = Some(code);
        let mut diagnostic = json!({"reason": reason, "code": code});
        diagnostic["cause"] = detail;
        self.emit("error", diagnostic);
        reason
    }

    pub fn io_error(&mut self, code: &'static str, error: &std::io::Error) -> Reason {
        self.error(
            Reason::ExecutionFailed,
            code,
            json!({"ioKind": format!("{:?}", error.kind()), "osCode": error.raw_os_error()}),
        )
    }

    pub fn invalid(&mut self, error: &Invalid) -> Reason {
        self.error(Reason::InvalidOutput, "invalid_field", json!(error))
    }

    pub fn sample(&mut self, report: &NetworkTest) {
        let changed = self.stage != report.stage;
        self.stage = report.stage;
        if changed || self.last_progress.elapsed() >= Duration::from_secs(5) {
            self.emit(if changed { "stage" } else { "progress" }, metrics(report));
            self.last_progress = Instant::now();
        }
    }

    pub fn next_line(&mut self) {
        self.line += 1;
        self.frame_type = "unparsed";
    }

    pub fn eof(&mut self) {
        self.line -= 1;
        self.frame_type = "eof";
    }

    pub fn observe_frame(&mut self, value: &Value) {
        self.frame_type = match value.get("type").and_then(Value::as_str) {
            Some("testStart") => "testStart",
            Some("ping") => "ping",
            Some("download") => "download",
            Some("upload") => "upload",
            Some("result") => "result",
            Some("log") => "log",
            Some("cpuUsage") => "cpuUsage",
            Some("packetLoss") => "packetLoss",
            _ => "unrecognized",
        };
        if matches!(self.frame_type, "download" | "upload")
            && value
                .get(self.frame_type)
                .and_then(|v| v.get("bandwidth"))
                .and_then(Value::as_i64)
                .is_some_and(|n| n < 0)
        {
            let (index, field) = if self.frame_type == "download" {
                (0, "download.bandwidth")
            } else {
                (1, "upload.bandwidth")
            };
            self.unavailable_rates[index] += 1;
            if self.unavailable_rates[index] == 1 {
                self.emit("provisional_rate_unavailable", json!({"field": field, "cause": "negative_integer", "replacement": "unknown_not_zero"}));
            }
        }
        if self.frame_type != "log" {
            return;
        }
        let (index, level) = match value.get("level").and_then(Value::as_str) {
            Some("error") => (0, "error"),
            Some("warn" | "warning") => (1, "warning"),
            Some("info") => (2, "info"),
            Some("debug") => (3, "debug"),
            _ => (4, "other"),
        };
        self.provider_logs[index] += 1;
        // At most one record per severity, even for a hostile provider log flood.
        if self.provider_logs[index] == 1 {
            self.emit(
                "provider_log",
                json!({"level": level, "message": "redacted"}),
            );
        }
    }

    pub fn exit(&mut self, status: ExitStatus) {
        self.exited_phase = Some(self.phase);
        self.emit("process_exit", json!({"success": status.success(), "exitCode": status.code(), "signal": status.signal()}));
    }

    pub fn finish(&mut self, report: &NetworkTest, reason: Option<Reason>) {
        self.finished = true;
        self.emit(
            if reason.is_some() {
                "failed"
            } else {
                "completed"
            },
            json!({"reason": reason, "measurement": metrics(report)}),
        );
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        if !self.finished {
            self.emit("cancelled", json!({"exitStatus": "not_observed"}));
        }
    }
}

fn metrics(report: &NetworkTest) -> Value {
    json!({"sequence": report.sequence, "downloadBps": report.download_bps,
        "uploadBps": report.upload_bps, "latencyMs": report.latency_ms})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_record_field_types_without_provider_values() {
        for (value, kind) in [
            (
                json!("secret-token https://private.invalid/result"),
                "string",
            ),
            (json!(null), "null"),
            (json!(false), "boolean"),
            (json!(-1), "signedInteger"),
            (json!(1), "unsignedInteger"),
            (json!(1.5), "float"),
            (json!(["secret"]), "array"),
            (json!({"privateIp":"192.0.2.1"}), "object"),
        ] {
            let error = invalid(
                "download.bandwidth",
                Some(&value),
                "bounded_unsigned_integer",
            );
            assert_eq!(error.actual, kind);
            let encoded = serde_json::to_string(&error).unwrap();
            for secret in ["secret", "privateIp", "192.0.2.1", "https://"] {
                assert!(!encoded.contains(secret));
            }
        }
        assert_eq!(
            invalid("server.country", None, "bounded_text").actual,
            "missing"
        );
    }

    #[test]
    fn provider_log_counts_and_exit_observation_are_phase_scoped() {
        let report = NetworkTest::initial();
        let mut trace = Trace::new(&report);
        trace.phase = "version";
        trace.exit(ExitStatus::from_raw(0));
        assert_eq!(trace.context(json!(null))["exitStatusObserved"], true);
        trace.phase = "measurement";
        assert_eq!(trace.context(json!(null))["exitStatusObserved"], false);
        for _ in 0..100 {
            trace.observe_frame(&json!({"type":"log", "level":"error", "message":"secret-IP-token-provider-message"}));
        }
        let context = trace.context(json!(null));
        assert_eq!(context["providerLogs"]["error"], 100);
        assert!(!context.to_string().contains("secret"));
        for _ in 0..100 {
            trace.observe_frame(&json!({"type":"upload", "upload":{"bandwidth":-1}}));
        }
        assert_eq!(
            trace.context(json!(null))["unavailableProgressRates"]["upload"],
            100
        );
        trace.observe_frame(&json!({"type":"secret-unknown-provider-type"}));
        assert_eq!(trace.context(json!(null))["frameType"], "unrecognized");
        assert!(!trace.context(json!(null)).to_string().contains("secret"));
        trace.finish(&report, Some(Reason::ExecutionFailed));
    }

    #[test]
    fn progress_logging_is_stage_driven_or_at_most_every_five_seconds() {
        let mut report = NetworkTest::initial();
        let mut trace = Trace::new(&report);
        let initial = trace.last_progress;
        for _ in 0..1000 {
            trace.sample(&report);
        }
        assert_eq!(trace.last_progress, initial);
        report.stage = Stage::Download;
        trace.sample(&report);
        let stage_change = trace.last_progress;
        for _ in 0..1000 {
            trace.sample(&report);
        }
        assert_eq!(trace.last_progress, stage_change);
        trace.last_progress = Instant::now().checked_sub(Duration::from_secs(6)).unwrap();
        trace.sample(&report);
        assert!(trace.last_progress.elapsed() < Duration::from_secs(5));
        trace.finish(&report, Some(Reason::Interrupted));
    }

    #[test]
    fn progress_excludes_provider_and_receipt_metadata() {
        let mut report = NetworkTest::initial();
        report.received_at = Some("secret".into());
        report.server = Some(super::super::report::Server {
            id: 1,
            name: "private server".into(),
            location: "private location".into(),
            country: "private country".into(),
        });
        let encoded = metrics(&report).to_string();
        assert!(!encoded.contains("secret") && !encoded.contains("private"));
        assert!(!encoded.contains("server") && !encoded.contains("receivedAt"));
    }
}
