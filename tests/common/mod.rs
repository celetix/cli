/// Enrollment integration tests must not install software or access Ookla implicitly.
/// Provision the pinned binary as data in the disposable Linux test container first.
pub fn prepared_speedtest() {
    use sha2::{Digest as _, Sha256};
    use std::os::unix::fs::MetadataExt as _;

    if !cfg!(target_os = "linux") {
        return;
    }
    let path = "/opt/celetix/bin/speedtest";
    let metadata = std::fs::symlink_metadata(path).expect("Provision the pinned Ookla binary in the disposable Linux test container; see README.md. Tests never download it automatically.");
    assert!(metadata.is_file());
    assert_eq!(metadata.uid(), 0);
    assert_eq!(metadata.mode() & 0o7777, 0o755);
    assert!(metadata.len() <= 16 * 1024 * 1024);
    let bytes = std::fs::read(path).unwrap();
    let expected = match std::env::consts::ARCH {
        "x86_64" => "31f1124c5ab8acdae6b9fe1741e704df420f9f2e7d429679fabe62075453c051",
        "aarch64" => "d99fa13293f658b53eaa79fe81f4b210db39fdfc1e9698f33da3f234a6008df7",
        _ => panic!("Unsupported Linux fixture architecture"),
    };
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)), expected);
}
