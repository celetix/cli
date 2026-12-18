use std::process::{Command, Output};

mod common;

fn enrollment_stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_owned()
}

fn run(args: &[&str]) -> Output {
    run_configured(args, "https://example.invalid", false)
}

fn run_configured(args: &[&str], endpoint: &str, allow_http: bool) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cx"))
        .args(args)
        .env("CELETIX_ENDPOINT", endpoint)
        .env("CELETIX_ALLOW_HTTP", allow_http.to_string())
        .output()
        .expect("CLI should execute")
}

#[test]
fn help_lists_only_public_commands() {
    let output = run(&["--help"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    for command in ["compute", "inference"] {
        assert!(stdout.contains(command));
    }
    for command in ["enroll", "unenroll", "daemon", "status", "inspect"] {
        assert!(
            !stdout
                .lines()
                .any(|line| line.trim_start().starts_with(&format!("{command} ")))
        );
    }
    assert!(!stdout.contains("service-finalize"));
    assert!(!stdout.contains("telemetry-worker"));
    assert!(!stdout.contains("enrollment-install"));
    assert_eq!(
        run(&["compute", "internal", "registration-client"])
            .status
            .code(),
        Some(2)
    );
    assert!(!stdout.contains("speedtest-download"));
    assert!(!stdout.contains("network-test-worker"));
    assert!(stdout.contains("Usage: cx "));
    assert!(!stdout.contains("Usage: celetix "));
}

#[test]
fn grouped_help_and_legacy_state_commands_share_the_same_behavior() {
    let output = run(&["compute", "--help"]);
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    for command in ["enroll", "unenroll", "daemon", "status", "inspect"] {
        assert!(
            help.lines()
                .any(|line| line.trim_start().starts_with(&format!("{command} ")))
        );
    }
    assert!(run(&["inference", "proxy", "--help"]).status.success());
    assert_eq!(run(&["compute"]).status.code(), Some(2));
    assert_eq!(run(&["inference"]).status.code(), Some(2));
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("missing");
    let state = state.to_str().unwrap();
    let legacy = run(&["status", "--state-dir", state, "--json"]);
    let grouped = run(&["compute", "status", "--state-dir", state, "--json"]);
    assert_eq!(legacy.status.code(), grouped.status.code());
    assert_eq!(legacy.stdout, grouped.stdout);
    assert_eq!(legacy.stderr, grouped.stderr);
}

#[test]
fn inference_proxy_without_configuration_never_initializes_machine_state() {
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_cx"))
        .args(["inference", "proxy"])
        .env("HOME", home.path())
        .env_remove("CELETIX_ENDPOINT")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, [] as [u8; 0]);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("CELETIX_ENDPOINT is required"));
    assert!(!error.contains("secret-peer"));
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn inference_requires_a_key_without_echoing_it_or_opening_a_connection() {
    let home = tempfile::tempdir().unwrap();
    for key in [None, Some("bad fixture-secret")] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cx"));
        cmd.args(["inference", "proxy"])
            .env("CELETIX_ENDPOINT", "https://127.0.0.1:1")
            .env("HOME", home.path())
            .env_remove("CELETIX_API_KEY");
        if let Some(key) = key {
            cmd.env("CELETIX_API_KEY", key);
        }
        let output = cmd.output().unwrap();
        assert!(!output.status.success());
        assert_eq!(output.stdout, [] as [u8; 0]);
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("CELETIX_API_KEY"));
        assert!(!error.contains("fixture-secret"));
    }
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn obsolete_install_command_and_conflicting_code_inputs_are_rejected() {
    for args in [
        vec!["enrollment-install"],
        vec!["enroll", "ABCDEFGH", "--code-stdin"],
    ] {
        assert_eq!(run(&args).status.code(), Some(2));
    }
}

#[test]
fn stdin_code_errors_do_not_create_state_or_echo_input() {
    use std::io::Write as _;
    use std::process::Stdio;
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("private");
    let mut child = Command::new(env!("CARGO_BIN_EXE_cx"))
        .args([
            "enroll",
            "--code-stdin",
            "--no-service",
            "--state-dir",
            state.to_str().unwrap(),
        ])
        .env("CELETIX_ENDPOINT", "https://example.invalid")
        .env("CELETIX_ALLOW_HTTP", "false")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"fixture-not-a-code")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("fixture-not-a-code"));
    assert!(!state.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn managed_systemd_credentials_require_root_and_preserve_terminal_exit() {
    use std::os::unix::fs::PermissionsExt as _;
    if !rustix::process::geteuid().is_root() {
        let output = run(&[
            "daemon",
            "--managed",
            "--generation",
            &uuid::Uuid::nil().to_string(),
        ]);
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("must run as root"));
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let generation = uuid::Uuid::new_v4().to_string();
    let identity = directory.path().join("identity");
    std::fs::write(
        &identity,
        serde_json::to_vec(&serde_json::json!({
            "version": 1, "generation": generation, "phase": "retiring",
            "endpoint": "https://example.invalid/", "managed": true,
            "service": {"kind": "systemd"}, "identity": null, "machineId": null,
            "allowInsecureLoopback": false, "allowInsecureHttp": false
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o600)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_cx"))
        .args(["daemon", "--managed", "--generation", &generation])
        .env("CREDENTIALS_DIRECTORY", directory.path())
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(42),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(identity.exists());
    let output = Command::new("/usr/bin/setpriv")
        .args([
            "--reuid=65534",
            "--regid=65534",
            "--clear-groups",
            "--",
            env!("CARGO_BIN_EXE_cx"),
            "daemon",
            "--managed",
            "--generation",
            &generation,
        ])
        .env("CREDENTIALS_DIRECTORY", directory.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("must run as root"));
}

#[test]
fn version_matches_package() {
    let output = run(&["--version"]);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!(
            "cx {}{}",
            env!("CARGO_PKG_VERSION"),
            if cfg!(feature = "development") {
                "-dev"
            } else {
                ""
            }
        )
    );
}

#[test]
fn network_settings_are_environment_variables_not_command_flags() {
    let output = run(&["enroll", "--help"]);
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    for flag in [
        "--endpoint",
        "--allow-insecure-http",
        "--allow-insecure-loopback",
    ] {
        assert!(!help.contains(flag));
        assert_eq!(run(&["enroll", flag, "--help"]).status.code(), Some(2));
    }
}

#[test]
fn enrollment_code_is_optional_for_private_prompt() {
    let output = run(&["enroll", "--help"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("[CODE]"));
}

#[test]
fn argument_errors_do_not_echo_values() {
    let secret = "fixture-never-echo-this";
    for args in [
        vec![],
        vec!["unknown", secret],
        vec!["daemon", "--unknown", secret],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
    }
}

#[test]
fn invalid_code_never_reaches_registration_and_is_not_echoed() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("state");
    let code = "fixture-not-a-real-code";
    let output = run(&[
        "enroll",
        code,
        "--no-service",
        "--state-dir",
        state.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(code));
    assert!(!state.join("state.json").exists());
}

#[test]
fn missing_noninteractive_code_reports_the_missing_input_without_saving_a_key() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("private");
    let output = run(&[
        "enroll",
        "--no-service",
        "--state-dir",
        state.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "error: Registration code is required in noninteractive mode."
    );
    assert!(!state.join("state.json").exists());
}

#[cfg(feature = "development")]
#[test]
fn failed_connection_does_not_leave_a_new_pending_key() {
    common::prepared_speedtest();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("private");
    let output = run_configured(
        &[
            "enroll",
            "ABCDEFGH",
            "--no-service",
            "--state-dir",
            state.to_str().unwrap(),
        ],
        &format!("http://{address}"),
        true,
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        enrollment_stderr(&output),
        "Warning: HTTP traffic is not encrypted.\nerror: Could not connect to the server."
    );
    assert!(!state.join("state.json").exists());
}

#[test]
fn connection_handshake_timeout_does_not_leave_pending_credentials() {
    use std::io::Read as _;

    common::prepared_speedtest();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let receiver = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(7)))
            .unwrap();
        // Accept TCP but never complete TLS. No enrollment HTTP request can be sent.
        let mut buffer = [0; 1024];
        loop {
            match socket.read(&mut buffer) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
                Err(error) => panic!("TLS fixture read failed: {error}"),
            }
        }
    });
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("private");
    let output = run_configured(
        &[
            "compute",
            "enroll",
            "ABCDEFGH",
            "--no-service",
            "--state-dir",
            state.to_str().unwrap(),
        ],
        &format!("https://{address}"),
        false,
    );
    receiver.join().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        enrollment_stderr(&output),
        "error: Server connection timed out."
    );
    assert!(!state.join("state.json").exists());
}

#[cfg(feature = "development")]
#[test]
fn lost_response_does_not_persist_a_registration_attempt() {
    use std::io::Read as _;

    common::prepared_speedtest();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("private");
    let observed = state.clone();
    let receiver = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        loop {
            let mut buffer = [0; 1024];
            let count = match socket.read(&mut buffer) {
                Ok(count) => count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => panic!("HTTP fixture read failed: {error}"),
            };
            assert!(count > 0);
            request.extend_from_slice(&buffer[..count]);
            assert!(request.len() < 8192);
            if let Some(end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                let header = std::str::from_utf8(&request[..end]).unwrap();
                let length: usize = header
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(str::trim)
                            .map(str::to_owned)
                    })
                    .unwrap()
                    .parse()
                    .unwrap();
                if request.len() >= end + 4 + length {
                    break;
                }
            }
        }
        assert!(!observed.join("state.json").exists());
        // Even if the server committed, the client deliberately retains no attempt.
    });
    let output = run_configured(
        &[
            "enroll",
            "ABCDEFGH",
            "--no-service",
            "--state-dir",
            state.to_str().unwrap(),
        ],
        &format!("http://{address}"),
        true,
    );
    receiver.join().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        enrollment_stderr(&output),
        "Warning: HTTP traffic is not encrypted.\nerror: Connection to the server was lost."
    );
    assert!(!state.join("state.json").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn workers_require_the_original_socket_creator_as_parent() {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};

    for worker in ["speedtest-download", "network-test", "collect"] {
        let mut args = vec!["compute", "internal", worker];
        if worker == "collect" {
            args.push("platform");
        }
        let output = run(&args);
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(
            enrollment_stderr(&output),
            "Missing or disconnected worker parent."
        );
    }

    // A reader still exists, but the immediate parent is not the socket creator.
    let (_reader, writer) = UnixStream::pair().unwrap();
    let output = Command::new("/bin/sh")
        .args([
            "-c",
            "\"$1\" compute internal collect platform; exit $?",
            "sh",
            env!("CARGO_BIN_EXE_cx"),
        ])
        .stdout(OwnedFd::from(writer))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        enrollment_stderr(&output),
        "Missing or disconnected worker parent."
    );
}

#[cfg(target_os = "linux")]
#[test]
fn profile_and_metric_workers_return_one_real_result_without_progress_frames() {
    use std::{
        io::{Read as _, Write as _},
        os::{fd::OwnedFd, unix::net::UnixStream},
    };
    for profile in [true, false] {
        let (mut reader, writer) = UnixStream::pair().unwrap();
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_cx"))
            .args(["compute", "internal", "collect", "platform"])
            .stdin(std::process::Stdio::piped())
            .stdout(OwnedFd::from(writer))
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let request = if profile {
            r#"{"type":"profile","id":1}"#
        } else {
            r#"{"type":"observe","id":1}"#
        };
        writeln!(child.stdin.take().unwrap(), "{request}").unwrap();
        let mut output = String::new();
        reader.read_to_string(&mut output).unwrap();
        assert!(child.wait().unwrap().success());
        let frames: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(frames.len(), 1);
        assert_eq!(
            frames[0]["type"],
            if profile { "profile" } else { "observation" }
        );
    }
}

#[test]
fn user_messages_do_not_expose_internal_registration_details() {
    for args in [
        vec!["--help"],
        vec!["enroll", "--help"],
        vec!["daemon", "--help"],
        vec!["status", "--help"],
    ] {
        let output = run(&args);
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        for internal in ["Core", "credentials", "generation", "handoff", "tunnel"] {
            assert!(!text.contains(internal));
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("private");
    let output = run_configured(
        &[
            "enroll",
            "--no-service",
            "--state-dir",
            state.to_str().unwrap(),
        ],
        "https://name:private-password@example.invalid",
        false,
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "error: Server URL must not contain a username or password."
    );
    assert!(!state.join("state.json").exists());
}

#[test]
fn human_status_uses_readable_labels_without_changing_json() {
    use std::os::unix::fs::PermissionsExt as _;
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("private");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = state.join("state.json");
    let mut registration = serde_json::json!({
        "version": 1, "generation": uuid::Uuid::new_v4(), "phase": "prepared",
        "endpoint": "https://example.invalid/", "allowInsecureLoopback": false,
        "managed": false, "identity": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "machineId": null
    });
    for (phase, identity, machine, human, wire) in [
        (
            "prepared",
            registration["identity"].clone(),
            serde_json::Value::Null,
            "Not confirmed",
            "pending",
        ),
        (
            "enrolled",
            registration["identity"].clone(),
            serde_json::json!("abcdefgh"),
            "Registered",
            "enrolled",
        ),
        (
            "retiring",
            serde_json::Value::Null,
            serde_json::Value::Null,
            "Removal incomplete",
            "cleanupPending",
        ),
    ] {
        registration["phase"] = serde_json::json!(phase);
        registration["identity"] = identity;
        registration["machineId"] = machine;
        std::fs::write(&file, serde_json::to_vec(&registration).unwrap()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let output = run(&["status", "--state-dir", state.to_str().unwrap()]);
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).lines().next(),
            Some(format!("Registration: {human}").as_str())
        );
        let output = run(&["status", "--state-dir", state.to_str().unwrap(), "--json"]);
        assert!(output.status.success());
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["registration"], wire);
        assert_eq!(value["daemonStatusAvailable"], false);
    }
}

#[test]
fn missing_local_state_is_not_an_online_machine() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("absent");
    let output = run(&["status", "--state-dir", state.to_str().unwrap(), "--json"]);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "{\"registration\":\"unenrolled\"}"
    );
    assert!(!state.exists());
}
