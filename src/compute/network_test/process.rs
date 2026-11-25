//! Explicit active benchmark exception, never a fallback for read-only collectors.
use super::{
    diagnostics::{Invalid, Trace, invalid},
    report::{MAX_SEQUENCE, NetworkTest, Reason, Server, Stage, Status},
};
use crate::compute::profile::Quantity;
use anyhow::{Result, bail};
use serde_json::json;
use std::{
    os::unix::{
        fs::{MetadataExt as _, PermissionsExt as _},
        process::CommandExt as _,
    },
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader},
    process::{Child, Command},
    time::timeout,
};

const MAX_LINE: usize = 65_536;
const MAX_OUTPUT: usize = 2_097_152;

pub fn trusted(path: &Path) -> Result<PathBuf> {
    let path = path.canonicalize()?;
    for entry in path.ancestors() {
        let meta = std::fs::symlink_metadata(entry)?;
        if meta.uid() != 0 || meta.mode() & 0o6022 != 0 || meta.mode() & 0o111 == 0 {
            bail!("Unsafe speed-test executable.");
        }
    }
    if !path.is_file() {
        bail!("Speed-test executable is not a file.");
    }
    Ok(path)
}

fn executable() -> Result<PathBuf> {
    trusted(Path::new(super::install::BINARY))
        .map_err(|_| anyhow::anyhow!("Ookla Speedtest is unavailable at /opt/celetix/bin/speedtest. Run enrollment to prepare it."))
}

/// Exec preserves the Linux parent-death fence; no registration or credentials
/// are provided to this unprivileged process, including through its environment.
pub fn worker(check_version: bool) -> Result<u8> {
    if !cfg!(target_os = "linux") || rustix::process::geteuid().is_root() {
        bail!("Speed tests require an unprivileged Linux worker.");
    }
    rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    let mut command = std::process::Command::new(executable()?);
    if check_version {
        command.arg("--version");
    } else {
        command.args([
            "--accept-license",
            "--accept-gdpr",
            "--format=jsonl",
            "--progress=yes",
            "--progress-update-interval=250",
        ]);
    }
    Err(command.exec().into())
}

pub struct Process {
    pub child: Child,
    pub output: tokio::net::UnixStream,
}

impl Process {
    pub fn launch(mut command: Command) -> Result<Self> {
        command.stdin(Stdio::null()).stderr(Stdio::null());
        command.as_std_mut().process_group(0);
        let (child, output) = crate::compute::service::spawn_worker(command)?;
        Ok(Self { child, output })
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if let Some(pid) = self
            .child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = self.child.start_kill();
    }
}

pub fn unprivileged() -> Result<Command> {
    let mut command = if rustix::process::geteuid().is_root() {
        let mut command = Command::new(trusted(Path::new("/usr/bin/setpriv"))?);
        command.args([
            "--reuid=65534",
            "--regid=65534",
            "--clear-groups",
            "--no-new-privs",
            "--bounding-set=-all",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--",
        ]);
        command.arg(trusted(&std::env::current_exe()?)?);
        command
    } else {
        Command::new(std::env::current_exe()?)
    };
    command.env_clear().env("PATH", "/usr/bin:/bin");
    Ok(command)
}

fn command(home: &Path, check_version: bool) -> Result<Command> {
    let mut command = unprivileged()?;
    command.args(["compute", "internal", "network-test"]);
    if check_version {
        command.arg("--check-version");
    }
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("TMPDIR", home)
        .current_dir(home);
    Ok(command)
}

pub async fn run(
    report: &mut NetworkTest,
    mut publish: impl FnMut(&NetworkTest),
) -> std::result::Result<(), Reason> {
    let mut trace = Trace::new(report);
    let result = run_traced(report, &mut publish, &mut trace).await;
    trace.finish(report, result.err());
    result
}

async fn run_traced(
    report: &mut NetworkTest,
    publish: &mut impl FnMut(&NetworkTest),
    trace: &mut Trace,
) -> std::result::Result<(), Reason> {
    if !cfg!(target_os = "linux") {
        return Err(trace.error(
            Reason::UnsupportedPlatform,
            "unsupported_platform",
            json!(null),
        ));
    }
    executable()
        .map_err(|_| trace.error(Reason::NotInstalled, "executable_unavailable", json!(null)))?;
    let home = tempfile::Builder::new()
        .prefix("celetix-speedtest-")
        .tempdir()
        .map_err(|error| trace.io_error("create_home", &error))?;
    std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700))
        .map_err(|error| trace.io_error("protect_home", &error))?;
    if rustix::process::geteuid().is_root() {
        rustix::fs::chown(
            home.path(),
            Some(rustix::process::Uid::from_raw(65534)),
            Some(rustix::process::Gid::from_raw(65534)),
        )
        .map_err(|error| trace.io_error("home_owner", &error.into()))?;
    }

    trace.phase = "version";
    let version = async {
        let mut process =
            Process::launch(command(home.path(), true).map_err(|_| {
                trace.error(Reason::ExecutionFailed, "prepare_worker", json!(null))
            })?)
            .map_err(|_| trace.error(Reason::ExecutionFailed, "spawn_worker", json!(null)))?;
        trace.emit("process_started", json!({"pid": process.child.id()}));
        let mut data = Vec::new();
        (&mut process.output)
            .take(4097)
            .read_to_end(&mut data)
            .await
            .map_err(|error| trace.io_error("read_version", &error))?;
        if data.len() > 4096 {
            return Err(trace.error(
                Reason::UnsupportedVersion,
                "version_output_limit",
                json!({"bytes": data.len()}),
            ));
        }
        let status = process
            .child
            .wait()
            .await
            .map_err(|error| trace.io_error("wait_version", &error))?;
        trace.exit(status);
        if !status.success() {
            return Err(trace.error(Reason::ExecutionFailed, "version_exit_failed", json!(null)));
        }
        let text = std::str::from_utf8(&data).map_err(|_| {
            trace.error(Reason::UnsupportedVersion, "version_encoding", json!(null))
        })?;
        if !supported_version(text) {
            return Err(trace.error(
                Reason::UnsupportedVersion,
                "unsupported_version",
                json!(null),
            ));
        }
        Ok(())
    };
    timeout(Duration::from_secs(5), version)
        .await
        .map_err(|_| {
            trace.error(
                Reason::Timeout,
                "version_timeout",
                json!({"exitStatus": "not_observed"}),
            )
        })??;

    trace.phase = "measurement";
    let command = command(home.path(), false)
        .map_err(|_| trace.error(Reason::ExecutionFailed, "prepare_worker", json!(null)))?;
    timeout(
        Duration::from_secs(120),
        measure(command, report, publish, trace),
    )
    .await
    .map_err(|_| {
        trace.error(
            Reason::Timeout,
            "measurement_timeout",
            json!({"exitStatus": "not_observed"}),
        )
    })?
}

// The official 1.2.0 package identifies its build as 1.2.0.84.
fn supported_version(text: &str) -> bool {
    text.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.by_ref().take(3).eq(["Speedtest", "by", "Ookla"])
            && matches!(words.next(), Some("1.2.0" | "1.2.0.84"))
    })
}

async fn measure(
    command: Command,
    report: &mut NetworkTest,
    publish: &mut impl FnMut(&NetworkTest),
    trace: &mut Trace,
) -> std::result::Result<(), Reason> {
    let mut process = Process::launch(command)
        .map_err(|_| trace.error(Reason::ExecutionFailed, "spawn_worker", json!(null)))?;
    trace.emit("process_started", json!({"pid": process.child.id()}));
    let mut reader = BufReader::new(&mut process.output);
    let mut completed = None;
    loop {
        trace.next_line();
        let mut line = Vec::new();
        loop {
            let bytes = reader.fill_buf().await.map_err(|error| {
                trace.error(
                    Reason::InvalidOutput,
                    "read_stdout",
                    json!({"osCode": error.raw_os_error()}),
                )
            })?;
            if bytes.is_empty() {
                break;
            }
            let take = bytes
                .iter()
                .position(|v| *v == b'\n')
                .map_or(bytes.len(), |v| v + 1);
            trace.bytes += take;
            if trace.bytes > MAX_OUTPUT || line.len() + take > MAX_LINE {
                return Err(trace.error(Reason::InvalidOutput, "output_limit", json!({"lineBytes": line.len() + take, "lineLimit": MAX_LINE, "outputLimit": MAX_OUTPUT})));
            }
            let done = bytes[take - 1] == b'\n';
            line.extend_from_slice(&bytes[..take]);
            reader.consume(take);
            if done {
                break;
            }
        }
        if line.is_empty() {
            trace.eof();
            break;
        }
        let value: serde_json::Value = serde_json::from_slice(&line).map_err(|error| trace.error(Reason::InvalidOutput, "invalid_json", json!({"category": format!("{:?}", error.classify()), "jsonLine": error.line(), "column": error.column()})))?;
        trace.observe_frame(&value);
        if value.get("type").and_then(serde_json::Value::as_str) == Some("result") {
            if completed.is_some() {
                return Err(trace.error(Reason::InvalidOutput, "duplicate_result", json!(null)));
            }
            let mut final_report = report.clone();
            update(&mut final_report, &value).map_err(|error| trace.invalid(&error))?;
            trace.emit("result_received", json!({"awaitingSuccessfulExit": true}));
            completed = Some(final_report);
        } else if completed.is_none() {
            let measured = update(report, &value).map_err(|error| trace.invalid(&error))?;
            if measured {
                publish_progress(report, publish, trace)?;
            }
        }
    }
    let status = process
        .child
        .wait()
        .await
        .map_err(|error| trace.io_error("wait_measurement", &error))?;
    trace.exit(status);
    if !status.success() {
        return Err(trace.error(
            Reason::ExecutionFailed,
            "measurement_exit_failed",
            json!(null),
        ));
    }
    *report = completed
        .ok_or_else(|| trace.error(Reason::InvalidOutput, "missing_result", json!(null)))?;
    report.advance();
    if !report.valid() {
        return Err(trace.error(
            Reason::InvalidOutput,
            "invalid_final_result",
            json!({"sequence": report.sequence, "observedAt": report.observed_at}),
        ));
    }
    trace.sample(report);
    Ok(())
}

fn publish_progress(
    report: &mut NetworkTest,
    publish: &mut impl FnMut(&NetworkTest),
    trace: &mut Trace,
) -> std::result::Result<(), Reason> {
    // Keep room for completion and failure finalization even if a provider
    // floods progress instead of respecting its interval.
    if report.sequence >= MAX_SEQUENCE - 2 {
        return Err(trace.error(
            Reason::InvalidOutput,
            "progress_sequence_limit",
            json!({"sequence": report.sequence}),
        ));
    }
    trace.sample(report);
    report.advance();
    if !report.valid() {
        return Err(trace.error(
            Reason::InvalidOutput,
            "invalid_progress",
            json!({"sequence": report.sequence, "observedAt": report.observed_at}),
        ));
    }
    // Update the latest-value watch immediately. Delivery alone owns the 4 Hz
    // wire limit and ACK backpressure; a second time filter skips jittery input.
    publish(report);
    Ok(())
}

fn bps(value: &serde_json::Value, key: &str) -> std::result::Result<Quantity, Invalid> {
    let number = value.get(key).and_then(|v| v.get("bandwidth"));
    number
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| n.checked_mul(8))
        .filter(|n| *n <= 1_000_000_000_000_000)
        .map(Quantity)
        .ok_or_else(|| {
            invalid(
                if key == "download" {
                    "download.bandwidth"
                } else {
                    "upload.bandwidth"
                },
                number,
                "bounded_unsigned_bytes_per_second",
            )
        })
}

// Ookla can emit a negative integer bandwidth while a throughput stage starts.
// It is an unavailable provisional rate, not zero and not a failed final result.
// Keep strict validation for every final bandwidth and other malformed values.
fn progress_bps(
    value: &serde_json::Value,
    key: &str,
) -> std::result::Result<Option<Quantity>, Invalid> {
    if value
        .get(key)
        .and_then(|v| v.get("bandwidth"))
        .and_then(serde_json::Value::as_i64)
        .is_some_and(|n| n < 0)
    {
        Ok(None)
    } else {
        bps(value, key).map(Some)
    }
}

fn latency(value: &serde_json::Value) -> std::result::Result<f64, Invalid> {
    let number = value.get("ping").and_then(|v| v.get("latency"));
    number
        .and_then(serde_json::Value::as_f64)
        .filter(|v| v.is_finite() && (0.0..=120_000.0).contains(v))
        .ok_or_else(|| invalid("ping.latency", number, "finite_milliseconds_0_to_120000"))
}

fn update(
    report: &mut NetworkTest,
    value: &serde_json::Value,
) -> std::result::Result<bool, Invalid> {
    let stage = match value.get("type").and_then(serde_json::Value::as_str) {
        Some("testStart" | "log") => return Ok(false),
        Some("ping") => {
            report.latency_ms = Some(latency(value)?);
            Stage::Latency
        }
        Some("download") => {
            report.download_bps = progress_bps(value, "download")?;
            Stage::Download
        }
        Some("upload") => {
            report.upload_bps = progress_bps(value, "upload")?;
            Stage::Upload
        }
        Some("result") => {
            report.download_bps = Some(bps(value, "download")?);
            report.upload_bps = Some(bps(value, "upload")?);
            report.latency_ms = Some(latency(value)?);
            report.server = Some(server(value)?);
            report.status = Status::Complete;
            Stage::Finished
        }
        _ => return Err(invalid("type", value.get("type"), "supported_event")),
    };
    if stage < report.stage {
        return Err(invalid("type", value.get("type"), "nondecreasing_stage"));
    }
    report.stage = stage;
    Ok(true)
}

// Deliberately discard client IP, ISP, interface/MAC, result URL/token and logs.
// Report the exact failing field, never the provider value or Serde error text.
fn server(value: &serde_json::Value) -> std::result::Result<Server, Invalid> {
    let source = value
        .get("server")
        .filter(|v| v.is_object())
        .ok_or_else(|| invalid("server", value.get("server"), "object"))?;
    let id = source
        .get("id")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n > 0)
        .ok_or_else(|| invalid("server.id", source.get("id"), "positive_u32"))?;
    let text = |key, path| {
        source
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
            .map(str::to_owned)
            .ok_or_else(|| {
                invalid(
                    path,
                    source.get(key),
                    "nonempty_text_up_to_256_bytes_without_controls",
                )
            })
    };
    Ok(Server {
        id,
        name: text("name", "server.name")?,
        location: text("location", "server.location")?,
        country: text("country", "server.country")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result() -> serde_json::Value {
        serde_json::json!({"type":"result","download":{"bandwidth":125_000_000},"upload":{"bandwidth":25_000_000},"ping":{"latency":2.5},"server":{"id":1,"name":"Fixture","location":"Test","country":"Test","ip":"private"},"interface":{"externalIp":"private"},"result":{"url":"private"}})
    }

    #[test]
    fn provider_logs_do_not_manufacture_measurement_progress() {
        let mut report = NetworkTest::initial();
        let initial = report.clone();
        for kind in ["testStart", "log"] {
            assert!(!update(&mut report, &serde_json::json!({"type": kind})).unwrap());
            assert!(report.same_report(&initial));
        }
        assert!(
            update(
                &mut report,
                &serde_json::json!({"type": "ping", "ping": {"latency": 2.5}})
            )
            .unwrap()
        );
    }

    #[test]
    fn units_are_bits_per_second_and_private_output_is_discarded() {
        let mut report = NetworkTest::initial();
        update(&mut report, &result()).unwrap();
        assert!(report.valid());
        assert_eq!(report.download_bps.unwrap().0, 1_000_000_000);
        assert_eq!(report.upload_bps.unwrap().0, 200_000_000);
        assert!(!serde_json::to_string(&report).unwrap().contains("private"));
        let mut bad = result();
        bad["download"]["bandwidth"] = serde_json::json!(u64::MAX);
        assert_eq!(
            update(&mut report, &bad).unwrap_err().field,
            "download.bandwidth"
        );
    }

    #[tokio::test]
    async fn closely_spaced_samples_reach_the_latest_value_watch_without_a_second_throttle() {
        let frames = [
            json!({"type":"testStart"}),
            json!({"type":"log", "level":"info", "message":"private fixture"}),
            json!({"type":"ping", "ping":{"latency":2.5}}),
            json!({"type":"download", "download":{"bandwidth":1}}),
            json!({"type":"download", "download":{"bandwidth":2}}),
            json!({"type":"upload", "upload":{"bandwidth":-1}}),
            json!({"type":"upload", "upload":{"bandwidth":3}}),
            result(),
        ];
        let lines = frames
            .iter()
            .map(|frame| format!("'{frame}'"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut command = Command::new("/bin/sh");
        command.args(["-c", &format!("printf '%s\\n' {lines}")]);
        let mut report = NetworkTest::initial();
        let mut trace = Trace::new(&report);
        trace.phase = "measurement";
        let mut updates = Vec::new();
        let outcome = measure(
            command,
            &mut report,
            &mut |test| updates.push(test.clone()),
            &mut trace,
        )
        .await;
        trace.finish(&report, outcome.err());
        outcome.unwrap();
        assert_eq!(
            updates.iter().map(|test| test.sequence).collect::<Vec<_>>(),
            [2, 3, 4, 5, 6]
        );
        assert!(
            updates
                .iter()
                .all(|test| test.status == Status::Running && test.valid())
        );
        assert_eq!(updates[1].download_bps, Some(Quantity(8)));
        assert_eq!(updates[2].download_bps, Some(Quantity(16)));
        assert_eq!(updates[3].upload_bps, None);
        assert_eq!(updates[4].upload_bps, Some(Quantity(24)));
        assert_eq!(report.sequence, 7);
        assert_eq!(report.status, Status::Complete);
    }

    #[tokio::test]
    async fn a_progress_flood_leaves_room_for_a_valid_terminal_failure() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "i=0; while [ \"$i\" -lt 1100 ]; do printf '%s\\n' '{\"type\":\"download\",\"download\":{\"bandwidth\":1}}'; i=$((i+1)); done"]);
        let mut report = NetworkTest::initial();
        let mut trace = Trace::new(&report);
        trace.phase = "measurement";
        let outcome = measure(command, &mut report, &mut |_| {}, &mut trace).await;
        trace.finish(&report, outcome.err());
        assert_eq!(outcome, Err(Reason::InvalidOutput));
        assert_eq!(trace.last_error, Some("progress_sequence_limit"));
        report.fail(outcome.unwrap_err());
        assert!(report.valid());
        assert_eq!(report.status, Status::Unavailable);
        assert!(report.sequence <= MAX_SEQUENCE);
    }

    #[test]
    fn negative_integer_progress_is_unavailable_but_final_rates_remain_strict() {
        for direction in ["download", "upload"] {
            let mut report = NetworkTest::initial();
            for rate in [json!(1), json!(-1), json!(i64::MIN), json!(0)] {
                let sample = json!({"type": direction, direction: {"bandwidth": rate}});
                assert!(update(&mut report, &sample).unwrap());
                let observed = if direction == "download" {
                    report.download_bps
                } else {
                    report.upload_bps
                };
                assert_eq!(observed, rate.as_u64().map(|v| Quantity(v * 8)));
                assert_eq!(report.status, Status::Running);
                assert!(report.valid());
            }
            for rate in [json!(-1), json!(i64::MIN)] {
                let mut final_value = result();
                final_value[direction]["bandwidth"] = rate;
                assert!(update(&mut report.clone(), &final_value).is_err());
            }
            for rate in [json!(-1.5), json!("-1"), json!(null), json!(u64::MAX)] {
                let sample = json!({"type": direction, direction: {"bandwidth": rate}});
                assert!(update(&mut report.clone(), &sample).is_err());
            }
            update(&mut report, &result()).unwrap();
            assert!(report.valid());
            assert_eq!(report.status, Status::Complete);
        }
    }

    #[test]
    fn invalid_fields_identify_location_type_and_rule_without_provider_contents() {
        for (path, replacement, field, actual) in [
            (
                "/download/bandwidth",
                json!("secret"),
                "download.bandwidth",
                "string",
            ),
            ("/upload/bandwidth", json!(1.5), "upload.bandwidth", "float"),
            ("/ping/latency", json!(-1), "ping.latency", "signedInteger"),
            ("/server/id", json!(0), "server.id", "unsignedInteger"),
            ("/server/name", json!("secret\n"), "server.name", "string"),
            ("/server/location", json!(null), "server.location", "null"),
            ("/server/country", json!(""), "server.country", "string"),
            ("/type", json!("secret-unrecognized-type"), "type", "string"),
        ] {
            let mut value = result();
            *value.pointer_mut(path).unwrap() = replacement;
            let error = update(&mut NetworkTest::initial(), &value).unwrap_err();
            assert_eq!((error.field, error.actual), (field, actual));
            assert!(!serde_json::to_string(&error).unwrap().contains("secret"));
        }
        let mut value = result();
        value["server"].as_object_mut().unwrap().remove("country");
        let error = update(&mut NetworkTest::initial(), &value).unwrap_err();
        assert_eq!((error.field, error.actual), ("server.country", "missing"));
    }

    #[tokio::test]
    async fn a_final_json_requires_successful_exit_and_cannot_be_missing_or_duplicated() {
        let line = result().to_string();
        for (script, expected) in [
            (format!("printf '%s\\n' '{line}'"), None),
            (
                format!("printf '%s\\n' '{line}'; exit 1"),
                Some((Reason::ExecutionFailed, "measurement_exit_failed")),
            ),
            ("printf '%s\\n' '{}'".into(), Some((Reason::InvalidOutput, "invalid_field"))),
            ("printf '%s\\n' '{bad-secret-json'".into(), Some((Reason::InvalidOutput, "invalid_json"))),
            ("printf '%s\\n' '{\"type\":\"log\",\"level\":\"error\",\"message\":\"private-provider-message\"}'".into(), Some((Reason::InvalidOutput, "missing_result"))),
            ("printf '%s\\n' '{\"type\":\"upload\",\"upload\":{\"bandwidth\":1}}' '{\"type\":\"ping\",\"ping\":{\"latency\":1}}'".into(), Some((Reason::InvalidOutput, "invalid_field"))),
            (
                format!("printf '%s\\n' '{line}' '{line}'"),
                Some((Reason::InvalidOutput, "duplicate_result")),
            ),
            (
                "head -c 65537 /dev/zero".into(),
                Some((Reason::InvalidOutput, "output_limit")),
            ),
        ] {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", &script]);
            let mut report = NetworkTest::initial();
            let mut trace = Trace::new(&report);
            trace.phase = "measurement";
            let result = measure(command, &mut report, &mut |_| {}, &mut trace).await;
            trace.finish(&report, result.err());
            assert_eq!(result.err(), expected.map(|(reason, _)| reason));
            assert_eq!(trace.last_error, expected.map(|(_, code)| code));
            assert!(trace.line > 0);
            assert!(trace.bytes > 0);
        }
    }

    #[tokio::test]
    async fn cancellation_kills_the_owned_process_group() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exec sleep 30"]);
        let process = Process::launch(command).unwrap();
        let pid =
            rustix::process::Pid::from_raw(i32::try_from(process.child.id().unwrap()).unwrap())
                .unwrap();
        drop(process);
        timeout(Duration::from_secs(2), async {
            while rustix::process::test_kill_process(pid).is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn official_build_is_supported_but_other_engines_and_versions_are_not() {
        assert!(supported_version(
            "Speedtest by Ookla 1.2.0.84 (ea6b6773cf) Linux/x86_64\n"
        ));
        assert!(supported_version("Speedtest by Ookla 1.2.0\n"));
        for text in [
            "speedtest-cli 2.1.3",
            "Speedtest by Ookla 1.2.0.evil",
            "Speedtest by Ookla 1.3.0",
            "Speedtest by Ookla",
        ] {
            assert!(!supported_version(text));
        }
    }
}
