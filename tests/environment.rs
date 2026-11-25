use std::process::{Command, Output};

mod common;

fn enroll(endpoint: Option<&str>, allow_http: Option<&str>) -> (Output, tempfile::TempDir) {
    common::prepared_speedtest();
    let root = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_cx"));
    command
        .args([
            "compute",
            "enroll",
            "ABCDEFGH",
            "--no-service",
            "--state-dir",
        ])
        .arg(root.path().join("state"))
        .env_remove("CELETIX_ENDPOINT")
        .env_remove("CELETIX_ALLOW_HTTP");
    if let Some(value) = endpoint {
        command.env("CELETIX_ENDPOINT", value);
    }
    if let Some(value) = allow_http {
        command.env("CELETIX_ALLOW_HTTP", value);
    }
    (command.output().unwrap(), root)
}

#[test]
fn missing_or_invalid_environment_never_creates_registration() {
    for (endpoint, allow_http, expected) in [
        (None, None, "CELETIX_ENDPOINT is required."),
        (
            Some("https://example.invalid"),
            Some("SENSITIVE_INVALID_VALUE"),
            "CELETIX_ALLOW_HTTP must be true, false, 1 or 0.",
        ),
        (
            Some("https://user:SENSITIVE_INVALID_VALUE@example.invalid"),
            None,
            "Server URL must not contain a username or password.",
        ),
        (
            Some("https://example.invalid/\nEnvironment=INJECTED"),
            None,
            "Invalid server URL.",
        ),
    ] {
        let (output, root) = enroll(endpoint, allow_http);
        assert_eq!(output.status.code(), Some(1));
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(expected));
        assert!(!error.contains("SENSITIVE_INVALID_VALUE"));
        assert!(!root.path().join("state/state.json").exists());
    }
}

#[test]
fn http_requires_explicit_environment_opt_in_and_distribution_stays_https_only() {
    for value in [None, Some("false"), Some("0")] {
        let (output, root) = enroll(Some("http://127.0.0.1:9"), value);
        assert_eq!(output.status.code(), Some(1));
        let expected = if cfg!(feature = "development") {
            "HTTP requires CELETIX_ALLOW_HTTP=true."
        } else {
            "HTTPS is required."
        };
        assert!(String::from_utf8_lossy(&output.stderr).contains(expected));
        assert!(!root.path().join("state/state.json").exists());
    }
    if !cfg!(feature = "development") {
        for value in ["true", "1"] {
            let (output, _) = enroll(Some("http://127.0.0.1:9"), Some(value));
            assert!(String::from_utf8_lossy(&output.stderr).contains("HTTPS is required."));
        }
    }
}
