//! Enrollment-only preparation. Downloads never carry enrollment credentials or run as root.
use super::process::{Process, unprivileged};
use anyhow::{Context as _, Result, bail, ensure};
use flate2::read::GzDecoder;
use fs2::FileExt as _;
use sha2::{Digest as _, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    os::unix::fs::{
        DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
    },
    path::Path,
    time::Duration,
};
use tokio::io::AsyncReadExt as _;

pub const BINARY: &str = "/opt/celetix/bin/speedtest";
const LIMIT: u64 = 16 * 1024 * 1024;

struct Asset {
    url: &'static str,
    archive_hash: String,
    binary_hash: String,
}

fn asset(arch: &str) -> Result<Asset> {
    match arch {
        "x86_64" => Ok(Asset {
            url: "https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-x86_64.tgz",
            archive_hash: "5690596c54ff9bed63fa3732f818a05dbc2db19ad36ed68f21ca5f64d5cfeeb7".into(),
            binary_hash: "31f1124c5ab8acdae6b9fe1741e704df420f9f2e7d429679fabe62075453c051".into(),
        }),
        "aarch64" => Ok(Asset {
            url: "https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-aarch64.tgz",
            archive_hash: "3953d231da3783e2bf8904b6dd72767c5c6e533e163d3742fd0437affa431bd3".into(),
            binary_hash: "d99fa13293f658b53eaa79fe81f4b210db39fdfc1e9698f33da3f234a6008df7".into(),
        }),
        _ => bail!("Automatic Ookla preparation supports Linux x86_64 and aarch64 only."),
    }
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn directory(path: &Path, owner: u32, create: bool) -> Result<bool> {
    for item in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        if create {
            match fs::DirBuilder::new().mode(0o755).create(item) {
                Ok(()) => {
                    fs::set_permissions(item, fs::Permissions::from_mode(0o755))?;
                    File::open(item.parent().unwrap_or(item))?.sync_all()?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        let metadata = match fs::symlink_metadata(item) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        ensure!(
            metadata.is_dir()
                && metadata.uid() == owner
                && metadata.mode() & 0o6022 == 0
                && metadata.mode() & 0o005 == 0o005,
            "Unsafe Ookla installation directory; expected administrator-owned, traversable directories without writable groups or symlinks."
        );
    }
    Ok(true)
}

fn open_file(path: &Path, owner: u32, executable: bool) -> Result<Option<File>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        )
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == owner
            && metadata.mode() & 0o6022 == 0
            && (!executable || metadata.mode() & 0o111 == 0o111)
            && metadata.len() <= LIMIT,
        "Unsafe existing Ookla installation; it has not been changed."
    );
    Ok(Some(file))
}

fn installed(path: &Path, asset: &Asset, owner: u32) -> Result<bool> {
    let Some(file) = open_file(path, owner, true)? else {
        return Ok(false);
    };
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= LIMIT && hash(&bytes) == asset.binary_hash,
        "Existing /opt/celetix/bin/speedtest does not match the supported official binary; it has not been overwritten."
    );
    Ok(true)
}

struct Package {
    binary: Vec<u8>,
    manual: Vec<u8>,
    manpage: Vec<u8>,
}

fn unpack(bytes: &[u8], asset: &Asset) -> Result<Package> {
    ensure!(
        bytes.len() as u64 <= LIMIT && hash(bytes) == asset.archive_hash,
        "Ookla download checksum mismatch; nothing was installed."
    );
    let mut decoded = Vec::new();
    GzDecoder::new(bytes)
        .take(LIMIT + 1)
        .read_to_end(&mut decoded)?;
    ensure!(
        decoded.len() as u64 <= LIMIT,
        "Ookla archive exceeds its size limit."
    );
    let mut archive = tar::Archive::new(decoded.as_slice());
    let (mut binary, mut manual, mut manpage) = (None, None, None);
    for entry in archive.entries()? {
        let mut entry = entry?;
        ensure!(
            entry.header().entry_type().is_file(),
            "Unexpected Ookla archive entry."
        );
        let (slot, limit) = match entry.path_bytes().as_ref() {
            b"speedtest" => (&mut binary, LIMIT),
            b"speedtest.md" => (&mut manual, 65_536),
            b"speedtest.5" => (&mut manpage, 65_536),
            _ => bail!("Unexpected Ookla archive path."),
        };
        ensure!(
            slot.is_none() && entry.size() <= limit,
            "Invalid Ookla archive contents."
        );
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        *slot = Some(data);
    }
    let package = Package {
        binary: binary.context("Ookla binary missing from archive")?,
        manual: manual.context("Ookla license/manual missing from archive")?,
        manpage: manpage.context("Ookla manpage missing from archive")?,
    };
    ensure!(
        hash(&package.binary) == asset.binary_hash,
        "Ookla binary checksum mismatch."
    );
    Ok(package)
}

fn publish(directory: &Path, name: &str, bytes: &[u8], mode: u32, owner: u32) -> Result<()> {
    let path = directory.join(name);
    if let Some(file) = open_file(&path, owner, mode == 0o755)? {
        let mut existing = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut existing)?;
        ensure!(
            existing == bytes,
            "Existing Ookla installation file differs; it has not been overwritten."
        );
        return Ok(());
    }
    let mut temp = tempfile::NamedTempFile::new_in(directory)?;
    temp.write_all(bytes)?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

fn install(directory: &Path, bytes: &[u8], asset: &Asset, owner: u32) -> Result<()> {
    let package = unpack(bytes, asset)?;
    // Publish the executable last. A failed/aborted download never replaces anything.
    publish(directory, "speedtest.md", &package.manual, 0o644, owner)?;
    publish(directory, "speedtest.5", &package.manpage, 0o644, owner)?;
    publish(directory, "speedtest", &package.binary, 0o755, owner)
}

async fn download() -> Result<Vec<u8>> {
    let mut command = unprivileged()?;
    command
        .args(["compute", "internal", "speedtest-download"])
        .env("HOME", "/nonexistent")
        .current_dir("/");
    let mut process = Process::launch(command)?;
    let operation = async {
        let mut bytes = Vec::new();
        (&mut process.output)
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .await?;
        ensure!(
            bytes.len() as u64 <= LIMIT,
            "Ookla download exceeds its size limit."
        );
        ensure!(
            process.child.wait().await?.success(),
            "Ookla download failed; retry enroll after checking Internet access."
        );
        Ok(bytes)
    };
    tokio::time::timeout(Duration::from_secs(75), operation)
        .await
        .context("Ookla download timed out; retry enroll")?
}

/// Only this helper performs public HTTPS, after dropping privilege and clearing the environment.
pub async fn download_worker() -> Result<u8> {
    ensure!(
        cfg!(target_os = "linux") && !rustix::process::geteuid().is_root(),
        "Ookla downloads require an unprivileged Linux helper."
    );
    rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    let asset = asset(std::env::consts::ARCH)?;
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .build()?;
    let mut response = client.get(asset.url).send().await?.error_for_status()?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "Unexpected Ookla download response."
    );
    ensure!(
        response.content_length().is_none_or(|size| size <= LIMIT),
        "Ookla download exceeds its size limit."
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() as u64 + chunk.len() as u64 <= LIMIT,
            "Ookla download exceeds its size limit."
        );
        bytes.extend_from_slice(&chunk);
    }
    ensure!(
        hash(&bytes) == asset.archive_hash,
        "Ookla download checksum mismatch."
    );
    std::io::stdout().lock().write_all(&bytes)?;
    Ok(0)
}

pub async fn prepare() -> Result<()> {
    if !cfg!(target_os = "linux") {
        return Ok(());
    }
    let asset = asset(std::env::consts::ARCH)?;
    let path = Path::new(BINARY);
    let parent = path.parent().expect("constant absolute binary path");
    if directory(parent, 0, false)? && installed(path, &asset, 0)? {
        return Ok(());
    }
    ensure!(
        rustix::process::geteuid().is_root(),
        "Administrator access is required to prepare /opt/celetix/bin/speedtest. Manual enrollment does not automatically elevate."
    );
    directory(parent, 0, true)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        )
        .open(parent.join(".speedtest-install.lock"))?;
    let metadata = lock.metadata()?;
    ensure!(
        metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o7777 == 0o600,
        "Unsafe Ookla installation lock."
    );
    lock.try_lock_exclusive()
        .context("Ookla preparation is already in progress; retry enroll")?;
    if installed(path, &asset, 0)? {
        return Ok(());
    }

    let bytes = download().await?;
    ensure!(
        directory(parent, 0, false)?,
        "Ookla installation directory disappeared."
    );
    install(parent, &bytes, &asset, 0)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    fn fixture(entries: &[(&str, &[u8], tar::EntryType)]) -> (Vec<u8>, Asset) {
        let mut archive = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (name, data, kind) in entries {
            let mut header = tar::Header::new_gnu();
            // Raw names deliberately allow malicious paths in parser fixtures.
            header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_entry_type(*kind);
            header.set_cksum();
            archive.append(&header, *data).unwrap();
        }
        let bytes = archive.into_inner().unwrap().finish().unwrap();
        let asset = Asset {
            url: "https://example.invalid/unused",
            archive_hash: hash(&bytes),
            binary_hash: hash(b"fixture executable"),
        };
        (bytes, asset)
    }

    fn valid_fixture() -> (Vec<u8>, Asset) {
        fixture(&[
            ("speedtest", b"fixture executable", tar::EntryType::Regular),
            ("speedtest.md", b"license fixture", tar::EntryType::Regular),
            ("speedtest.5", b"manual fixture", tar::EntryType::Regular),
        ])
    }

    #[test]
    fn manifest_pins_both_supported_architectures_without_url_overrides() {
        for arch in ["x86_64", "aarch64"] {
            let item = asset(arch).unwrap();
            assert_eq!(
                item.url,
                format!(
                    "https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-{arch}.tgz"
                )
            );
            assert_eq!(item.archive_hash.len(), 64);
            assert_eq!(item.binary_hash.len(), 64);
        }
        assert!(asset("arm").is_err());
    }

    #[test]
    fn verified_package_publishes_license_first_and_reuses_exact_binary() {
        let dir = tempfile::tempdir().unwrap();
        let owner = rustix::process::geteuid().as_raw();
        let (bytes, asset) = valid_fixture();
        assert!(!installed(&dir.path().join("speedtest"), &asset, owner).unwrap());
        install(dir.path(), &bytes, &asset, owner).unwrap();
        let binary = dir.path().join("speedtest");
        assert!(installed(&binary, &asset, owner).unwrap());
        assert_eq!(fs::metadata(&binary).unwrap().mode() & 0o7777, 0o755);
        assert_eq!(
            fs::read(dir.path().join("speedtest.md")).unwrap(),
            b"license fixture"
        );
        let inode = fs::metadata(&binary).unwrap().ino();
        install(dir.path(), &bytes, &asset, owner).unwrap();
        assert_eq!(fs::metadata(&binary).unwrap().ino(), inode);
    }

    #[test]
    fn corrupted_download_and_wrong_binary_never_publish() {
        let dir = tempfile::tempdir().unwrap();
        let owner = rustix::process::geteuid().as_raw();
        let (mut bytes, mut asset) = valid_fixture();
        bytes[0] ^= 1;
        assert!(install(dir.path(), &bytes, &asset, owner).is_err());
        bytes[0] ^= 1;
        asset.binary_hash = hash(b"not this binary");
        assert!(install(dir.path(), &bytes, &asset, owner).is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn archive_paths_links_duplicates_missing_files_and_expansion_are_rejected() {
        for (name, kind) in [
            ("../speedtest", tar::EntryType::Regular),
            ("/speedtest", tar::EntryType::Regular),
            ("speedtest", tar::EntryType::Symlink),
            ("speedtest", tar::EntryType::Link),
            ("speedtest", tar::EntryType::Directory),
        ] {
            let (bytes, asset) = fixture(&[(name, b"", kind)]);
            assert!(unpack(&bytes, &asset).is_err());
        }
        let (bytes, asset) =
            fixture(&[("speedtest", b"fixture executable", tar::EntryType::Regular)]);
        assert!(unpack(&bytes, &asset).is_err());
        let (bytes, asset) = fixture(&[
            ("speedtest", b"fixture executable", tar::EntryType::Regular),
            ("speedtest", b"fixture executable", tar::EntryType::Regular),
        ]);
        assert!(unpack(&bytes, &asset).is_err());
        let oversized = vec![0; usize::try_from(LIMIT + 1).unwrap()];
        let (bytes, asset) = fixture(&[("speedtest", &oversized, tar::EntryType::Regular)]);
        assert!(unpack(&bytes, &asset).is_err());
    }

    #[test]
    fn modified_files_and_symlinks_are_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let owner = rustix::process::geteuid().as_raw();
        let (bytes, asset) = valid_fixture();
        let binary = dir.path().join("speedtest");
        fs::write(&binary, b"operator file").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(installed(&binary, &asset, owner).is_err());
        assert!(install(dir.path(), &bytes, &asset, owner).is_err());
        assert_eq!(fs::read(&binary).unwrap(), b"operator file");
        fs::remove_file(&binary).unwrap();
        std::os::unix::fs::symlink("speedtest.md", &binary).unwrap();
        assert!(installed(&binary, &asset, owner).is_err());
        assert!(install(dir.path(), &bytes, &asset, owner).is_err());
        assert_eq!(
            fs::read(dir.path().join("speedtest.md")).unwrap(),
            b"license fixture"
        );
    }

    #[test]
    fn unsafe_permissions_are_not_silently_fixed() {
        let dir = tempfile::tempdir().unwrap();
        let owner = rustix::process::geteuid().as_raw();
        let (bytes, asset) = valid_fixture();
        install(dir.path(), &bytes, &asset, owner).unwrap();
        let binary = dir.path().join("speedtest");
        for mode in [0o777, 0o4755, 0o644] {
            fs::set_permissions(&binary, fs::Permissions::from_mode(mode)).unwrap();
            assert!(installed(&binary, &asset, owner).is_err());
            assert_eq!(fs::metadata(&binary).unwrap().mode() & 0o7777, mode);
        }
        assert!(directory(dir.path(), 0, false).is_err());
    }

    #[test]
    #[ignore = "requires TEST_OOKLA_ASSETS containing downloaded release archives; never executes them"]
    fn official_release_archives_match_pins_and_extract_without_execution() {
        let assets = std::env::var("TEST_OOKLA_ASSETS").unwrap();
        for arch in ["x86_64", "aarch64"] {
            let bytes = fs::read(Path::new(&assets).join(format!("{arch}.tgz"))).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let item = asset(arch).unwrap();
            install(
                dir.path(),
                &bytes,
                &item,
                rustix::process::geteuid().as_raw(),
            )
            .unwrap();
            assert!(
                installed(
                    &dir.path().join("speedtest"),
                    &item,
                    rustix::process::geteuid().as_raw()
                )
                .unwrap()
            );
        }
    }
}
