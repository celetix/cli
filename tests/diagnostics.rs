#![cfg(feature = "development")]

mod common;

use sha2::{Digest as _, Sha256};
use std::{
    fs,
    io::{Read as _, Write as _},
    net::TcpListener,
    os::unix::fs::PermissionsExt as _,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn run(args: &[&str], endpoint: Option<&str>) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cx"));
    command
        .args(args)
        .env_remove("CELETIX_ENDPOINT")
        .env_remove("CELETIX_ALLOW_HTTP");
    if let Some(endpoint) = endpoint {
        command
            .env("CELETIX_ENDPOINT", endpoint)
            .env("CELETIX_ALLOW_HTTP", "true");
    }
    command.stdin(Stdio::null()).output().unwrap()
}

fn registration(path: &Path, endpoint: &str) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    // Nonfunctional fixture identity; no real registration or Core is used.
    let value = serde_json::json!({
        "version":1, "generation":uuid::Uuid::new_v4(), "phase":"enrolled",
        "endpoint":endpoint, "allowInsecureLoopback":true, "allowInsecureHttp":false,
        "managed":false, "service":null,
        "identity":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "machineId":"testmach"
    });
    fs::write(path.join("state.json"), serde_json::to_vec(&value).unwrap()).unwrap();
    fs::set_permissions(path.join("state.json"), fs::Permissions::from_mode(0o600)).unwrap();
}

fn server(status: &'static str) -> (String, std::thread::JoinHandle<()>) {
    server_with_body(status, "SENSITIVE_SERVER_BODY".into())
}

fn accept_request(listener: &TcpListener) -> (std::net::TcpStream, Vec<u8>) {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "request never arrived");
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("fixture accept failed: {error}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut bytes = Vec::new();
    loop {
        let mut buffer = [0; 1024];
        let count = match stream.read(&mut buffer) {
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                assert!(
                    Instant::now() < deadline,
                    "request read interrupted past deadline"
                );
                continue;
            }
            Err(error) => panic!("fixture request read failed: {error}"),
        };
        assert!(count > 0);
        bytes.extend_from_slice(&buffer[..count]);
        assert!(bytes.len() < 8192);
        if let Some(end) = bytes.windows(4).position(|value| value == b"\r\n\r\n") {
            let header = std::str::from_utf8(&bytes[..end]).unwrap();
            let length = header
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")?
                        .trim()
                        .parse::<usize>()
                        .ok()
                })
                .unwrap_or(0);
            if bytes.len() >= end + 4 + length {
                return (stream, bytes[end + 4..end + 4 + length].to_vec());
            }
        }
    }
}

fn server_with_body(status: &'static str, body: String) -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/", listener.local_addr().unwrap());
    let task = std::thread::spawn(move || {
        let (mut stream, _) = accept_request(&listener);
        let response = format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if let Err(error) = stream.write_all(response.as_bytes()) {
            assert!(matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ));
        }
    });
    (endpoint, task)
}

#[test]
fn unenroll_distinguishes_server_rejection_throttling_and_protocol_errors() {
    for (status, expected) in [
        ("503 Unavailable", "Server returned HTTP 503."),
        ("400 Bad Request", "Request rejected by Celetix."),
        ("401 Unauthorized", "Server authentication failed."),
        (
            "403 Forbidden",
            "The server denied permission for this request.",
        ),
        ("404 Not Found", "Service endpoint not found."),
        ("429 Too Many Requests", "Too many requests."),
        ("302 Found", "Unexpected response from the service."),
    ] {
        let (endpoint, task) = server(status);
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        registration(&state, "https://obsolete.invalid/");
        let original = fs::read(state.join("state.json")).unwrap();
        let result = run(
            &["unenroll", "--state-dir", state.to_str().unwrap()],
            Some(&endpoint),
        );
        task.join().unwrap();
        assert_eq!(result.status.code(), Some(1));
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("SENSITIVE_SERVER_BODY"));
        assert!(!error.contains("Core"));
        assert!(!error.contains("compatibility"));
        assert!(!error.contains("Could not connect"));
        assert_eq!(
            Sha256::digest(fs::read(state.join("state.json")).unwrap()),
            Sha256::digest(original)
        );
    }
}

#[test]
fn server_failure_is_reported_without_persisting_the_attempt() {
    common::prepared_speedtest();
    let (endpoint, task) = server("503 Unavailable");
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let result = run(
        &[
            "enroll",
            "ABCDEFGH",
            "--no-service",
            "--state-dir",
            state.to_str().unwrap(),
        ],
        Some(&endpoint),
    );
    task.join().unwrap();
    assert_eq!(result.status.code(), Some(1));
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(error.contains("Server returned HTTP 503."), "{error}");
    assert!(!error.contains("SENSITIVE_SERVER_BODY"));
    assert!(!error.contains("ABCDEFGH"));
    assert!(!state.join("state.json").exists());
}

#[test]
fn enrollment_invalid_code_uses_only_the_bounded_service_error_code() {
    common::prepared_speedtest();
    let invalid = r#"{"error":{"code":"machine.enrollment_invalid","message":"SENSITIVE_SERVER_BODY","traceId":"fixture"}}"#;
    for (status, body, expected) in [
        (
            "400 Bad Request",
            invalid.to_owned(),
            "Invalid registration code.",
        ),
        (
            "400 Bad Request",
            r#"{"error":{"code":"machine.enrollment\u005finvalid"}}"#.to_owned(),
            "Invalid registration code.",
        ),
        (
            "400 Bad Request",
            r#"{"error":{"code":"bad_request","message":"machine.enrollment_invalid"}}"#.to_owned(),
            "Request rejected by Celetix.",
        ),
        (
            "400 Bad Request",
            "SENSITIVE_SERVER_BODY".to_owned(),
            "Request rejected by Celetix.",
        ),
        (
            "400 Bad Request",
            "x".repeat(16_385),
            "Unexpected response from the service.",
        ),
        (
            "503 Unavailable",
            invalid.to_owned(),
            "Server returned HTTP 503. Retry after the server recovers.",
        ),
    ] {
        let (endpoint, task) = server_with_body(status, body);
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let result = run(
            &[
                "enroll",
                "ABCDEFGH",
                "--no-service",
                "--state-dir",
                state.to_str().unwrap(),
            ],
            Some(&endpoint),
        );
        task.join().unwrap();
        assert_eq!(result.status.code(), Some(1));
        let error = String::from_utf8_lossy(&result.stderr);
        assert_eq!(
            error.trim(),
            format!("Warning: HTTP traffic is not encrypted.\nerror: {expected}")
        );
        assert!(!error.contains("SENSITIVE_SERVER_BODY"));
        assert!(!error.contains("ABCDEFGH"));
        assert!(!state.join("state.json").exists());
    }
}

#[test]
fn old_attempt_does_not_restrict_new_endpoint_or_service_options() {
    common::prepared_speedtest();
    for managed in [false, true] {
        let (endpoint, task) = server_with_body("200 OK", r#"{"machineId":"abcdefgh"}"#.into());
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        registration(&state, "http://127.0.0.1:9/");
        let path = state.join("state.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        value["phase"] = "prepared".into();
        value["machineId"] = serde_json::Value::Null;
        value["managed"] = managed.into();
        if managed {
            value["service"] = serde_json::json!({"kind":"supervisor","config":"/etc/supervisor/supervisord.conf"});
        }
        let original = serde_json::to_vec(&value).unwrap();
        fs::write(&path, &original).unwrap();
        let result = run(
            &[
                "enroll",
                "ABCDEFGH",
                "--no-service",
                "--state-dir",
                state.to_str().unwrap(),
            ],
            Some(&endpoint),
        );
        task.join().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(saved["phase"], "enrolled");
        assert!(saved.get("endpoint").is_none());
        assert_eq!(saved["managed"], false);
        assert!(saved["service"].is_null());
        assert_ne!(saved["generation"], value["generation"]);
        // Never include private key values in assertion failures.
        let reused_identity = saved["identity"] == value["identity"];
        assert!(!reused_identity, "new attempt reused the discarded key");
    }
}

#[test]
fn registration_is_memory_only_until_success_even_after_signals_and_timeout() {
    common::prepared_speedtest();
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let mut keys = Vec::new();
    for outcome in ["interrupt", "kill", "timeout", "success"] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/", listener.local_addr().unwrap());
        let mut child = Command::new(env!("CARGO_BIN_EXE_cx"))
            .args([
                "enroll",
                "ABCDEFGH",
                "--no-service",
                "--state-dir",
                state.to_str().unwrap(),
            ])
            .env("CELETIX_ENDPOINT", &endpoint)
            .env("CELETIX_ALLOW_HTTP", "true")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (mut stream, body) = accept_request(&listener);
        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let key = request["publicKey"].as_str().unwrap().to_owned();
        assert!(!keys.contains(&key), "a failed attempt reused its key");
        keys.push(key);
        assert!(
            !state.join("state.json").exists(),
            "key persisted before confirmation"
        );
        match outcome {
            "interrupt" => rustix::process::kill_process(
                rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap(),
                rustix::process::Signal::INT,
            )
            .unwrap(),
            "kill" => child.kill().unwrap(),
            "success" => {
                let body = r#"{"machineId":"abcdefgh"}"#;
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            _ => {}
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                child.wait().unwrap();
                panic!("registration did not finish");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let output = child.wait_with_output().unwrap();
        if outcome == "success" {
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let saved: serde_json::Value =
                serde_json::from_slice(&fs::read(state.join("state.json")).unwrap()).unwrap();
            assert_eq!(saved["phase"], "enrolled");
            assert_eq!(saved["machineId"], "abcdefgh");
            assert!(saved.get("endpoint").is_none());
        } else {
            assert!(!output.status.success());
            assert!(!state.join("state.json").exists());
            for entry in fs::read_dir(&state).unwrap() {
                let entry = entry.unwrap();
                assert!(matches!(
                    entry.file_name().to_str(),
                    Some("state.lock" | "enrollment.lock")
                ));
                assert_eq!(entry.metadata().unwrap().len(), 0);
            }
        }
    }
}

#[test]
fn missing_status_socket_reports_a_reason_in_text_and_json() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    registration(&state, "http://127.0.0.1:9/");
    let result = run(&["status", "--state-dir", state.to_str().unwrap()], None);
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("file or directory not found"));
    let result = run(
        &["status", "--state-dir", state.to_str().unwrap(), "--json"],
        None,
    );
    let status: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(status["daemonStatusAvailable"], false);
    assert!(status["daemon"].is_null());
    assert!(
        status["daemonStatusError"]
            .as_str()
            .unwrap()
            .contains("file or directory not found")
    );
    assert!(status["serviceStatusError"].is_null());
}

#[test]
fn daemon_reconnect_log_includes_the_actual_connection_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/", listener.local_addr().unwrap());
    drop(listener);
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    registration(&state, &endpoint);
    let log = root.path().join("stderr");
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_cx"))
        .args(["daemon", "--state-dir", state.to_str().unwrap()])
        .env("CELETIX_ENDPOINT", &endpoint)
        .env("CELETIX_ALLOW_HTTP", "true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    let mut found = false;
    while Instant::now() < until {
        if fs::read_to_string(&log)
            .unwrap()
            .contains("Could not connect to the server. Reconnecting in")
        {
            found = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = daemon.kill();
    daemon.wait().unwrap();
    assert!(found);
    assert!(state.join("state.json").exists());
}
