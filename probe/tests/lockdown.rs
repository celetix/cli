#![cfg(target_os = "linux")]
use std::process::Command;

#[test]
fn lockdown_child() {
    if std::env::var_os("CELETIX_LOCKDOWN_TEST").is_none() {
        return;
    }
    let policy = celetix_probe::ReadOnlyProcess::enter().expect("install filter");
    if std::env::var_os("CELETIX_TEST_EMPTY_LVM").is_some() {
        assert!(
            !std::path::Path::new("/dev/mapper/control").exists(),
            "disposable empty-device test only"
        );
        let report = policy.lvm().expect("unchanged liblvm2cmd fullreport");
        assert_eq!(report["report"].as_array().unwrap().len(), 0);
    }
    let error = Command::new("/bin/true")
        .status()
        .expect_err("exec must be denied");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(
        std::fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .any(|line| line == "NoNewPrivs:\t1")
    );
}

#[test]
fn filter_is_inherited_without_restricting_the_test_runner() {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "lockdown_child"])
        .env("CELETIX_LOCKDOWN_TEST", "1")
        .status()
        .unwrap();
    assert!(status.success());
    assert!(Command::new("/bin/true").status().unwrap().success());
}
