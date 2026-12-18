//! Independent CA artifacts only; no Quotes, nonces, keys or trust decisions.
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use nodekit::{https::Error, providers::gcp::expected::Expected, verification::EvidenceBody};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::sync::Semaphore;

use nodekit::https::routing::key_id;

pub struct Images {
    source: PathBuf,
    image: PathBuf,
    cache: PathBuf,
    work: PathBuf,
    slots: Arc<Semaphore>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    key: String,
    inputs: Identity,
    artifact: PathBuf,
    payload_sha256: String,
    measurements: Expected,
}

// Preserve the producer's typed field order, independent of serde_json maps.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    target: String,
    revision: String,
    provider: String,
    format: Option<String>,
    manifest_sha256: String,
    image_sha256: String,
    workspace_sha256: String,
    environment_sha256: String,
    closure_sha256: String,
}

impl Prepared {
    fn check(&self, cache: &Path, candidate: &EvidenceBody) -> Result<(), Error> {
        let mut identity = b"nodekit:image-cache:v2\0".to_vec();
        identity.extend(serde_json::to_vec(&self.inputs)?);
        if self.key != format!("{:x}", Sha256::digest(identity))
            || self.inputs.target != "ca"
            || self.inputs.provider != candidate.provider
            || self.inputs.revision != candidate.revision
            || self.inputs.format.as_deref() != Some(candidate.format.as_str())
            || self.inputs.manifest_sha256
                != format!("{:x}", Sha256::digest(candidate.manifest.as_bytes()))
            || [
                &self.payload_sha256,
                &self.inputs.image_sha256,
                &self.inputs.workspace_sha256,
                &self.inputs.environment_sha256,
                &self.inputs.closure_sha256,
            ]
            .iter()
            .any(|v| !key_id(v))
            || !nodekit::providers::gcp::expected::boot_output(&self.artifact, "ca", &self.key)
            || std::fs::read_link(cache.join("roots").join(format!("native-{}", self.key)))?
                != self.artifact
        {
            return Err("prepared CA identity differs from requested independent artifacts".into());
        }
        self.measurements.measurements()?;
        Ok(())
    }
}

impl Images {
    pub fn new() -> Result<Self, Error> {
        let source = std::env::current_dir()?.canonicalize()?;
        let executable = std::env::current_exe()?.canonicalize()?;
        let image = executable
            .parent()
            .ok_or("missing executable directory")?
            .join("image");
        Ok(Self {
            cache: source.join("target/image/cache"),
            work: source.join("target/image/jobs"),
            image,
            source,
            slots: Arc::new(Semaphore::new(2)),
        })
    }

    #[cfg(target_os = "linux")]
    pub async fn measure(&self, candidate: &EvidenceBody) -> Result<Expected, Error> {
        use nodekit::worker;
        if rustix::process::geteuid().is_root() {
            return Err("CA image verification requires an unprivileged user".into());
        }
        if !candidate.is_gcp_tdx_v4() {
            return Err("CA preparation currently supports GCP TDX only".into());
        }
        if !self.source.join("manifest.toml").is_file() || !self.image.is_file() {
            return Err("run from the exact Nodekit source workspace with a trusted sibling image executable".into());
        }
        let slot = Arc::clone(&self.slots).acquire_owned().await?;
        for path in [&self.cache, &self.work] {
            private_directory(path)?;
        }
        let permit = worker::Work::create(&self.work, "cli-ca-", slot).await?;
        let work = permit.path();
        eprintln!("CA image preparation records: {}", work.display());
        let mut command = worker::command(&self.image, &self.source, work)?;
        worker::measurement(
            &mut command,
            work,
            "ca",
            &candidate.provider,
            &candidate.format,
            &candidate.revision,
            &candidate.manifest,
        )?;
        let output = worker::run(command, Arc::clone(&permit)).await?;
        let prepared: Prepared = serde_json::from_slice(&output)?;
        prepared.check(&self.cache, candidate)?;
        worker::verify_payload(&prepared.artifact, &prepared.payload_sha256, permit).await?;
        Ok(prepared.measurements)
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn measure(&self, _candidate: &EvidenceBody) -> Result<Expected, Error> {
        Err("local CA reconstruction currently requires native Linux".into())
    }
}

#[cfg(target_os = "linux")]
fn private_directory(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    std::fs::create_dir_all(path)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || path.canonicalize()? != path
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err("image working directory is not owned by the current user".into());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepared(target: &str) -> Prepared {
        let mut prepared = Prepared {
            key: String::new(),
            inputs: Identity {
                target: target.into(),
                provider: "gcp".into(),
                revision: "00000000".into(),
                format: Some("intel-tdx-v4".into()),
                manifest_sha256: format!("{:x}", Sha256::digest(b"fixture")),
                image_sha256: "1".repeat(64),
                workspace_sha256: "2".repeat(64),
                environment_sha256: "3".repeat(64),
                closure_sha256: "4".repeat(64),
            },
            artifact: PathBuf::new(),
            payload_sha256: "5".repeat(64),
            measurements: Expected {
                kind: nodekit::providers::gcp::expected::PROFILE.into(),
                firmware_sha384: nodekit::providers::gcp::expected::FIRMWARE_SHA384.into(),
                mrtd: "0".repeat(96),
                rtmr1: "0".repeat(96),
                rtmr2: "0".repeat(96),
                rtmr3: "0".repeat(96),
            },
        };
        let mut identity = b"nodekit:image-cache:v2\0".to_vec();
        identity.extend(serde_json::to_vec(&prepared.inputs).unwrap());
        prepared.key = format!("{:x}", Sha256::digest(identity));
        prepared.artifact = PathBuf::from(format!(
            "/nix/store/{}-nodekit-native-{target}-{}",
            "6".repeat(32),
            prepared.key
        ));
        prepared
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_result_is_role_build_identity_and_path_bound() {
        let candidate = EvidenceBody {
            provider: "gcp".into(),
            format: "intel-tdx-v4".into(),
            revision: "00000000".into(),
            manifest: "fixture".into(),
            report: vec![4, 0, 2, 0, 0x81, 0, 0, 0],
            auxiliary: vec![],
        };
        let directory = tempfile::tempdir().unwrap();
        let cache = directory.path();
        let good = prepared("ca");
        let root = cache.join("roots").join(format!("native-{}", good.key));
        assert!(good.check(cache, &candidate).is_err());
        std::fs::create_dir(cache.join("roots")).unwrap();
        std::os::unix::fs::symlink(&good.artifact, root).unwrap();
        assert!(good.check(cache, &candidate).is_ok());
        // Even a self-consistent Node v2 identity cannot become a CA result.
        assert!(prepared("node").check(cache, &candidate).is_err());
        let mut bad = prepared("ca");
        bad.key = "a".repeat(64);
        assert!(bad.check(cache, &candidate).is_err());
        let mut bad = prepared("ca");
        bad.artifact = PathBuf::from("/outside/artifact");
        assert!(bad.check(cache, &candidate).is_err());
        let mut changed = candidate.clone();
        changed.format = "intel-tdx-v5".into();
        assert!(prepared("ca").check(cache, &changed).is_err());
        let mut changed = candidate;
        changed.manifest.push(' ');
        assert!(prepared("ca").check(cache, &changed).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn measurement_stages_only_the_exact_manifest_and_public_arguments() {
        let job = tempfile::tempdir().unwrap();
        let mut command = std::process::Command::new("image");
        let text = "# exact bytes\r\nschema = 3\n";
        nodekit::worker::measurement(
            &mut command,
            job.path(),
            "ca",
            "gcp",
            "intel-tdx-v4",
            "00000000",
            text,
        )
        .unwrap();
        let path = job.path().join("manifest.toml");
        assert_eq!(std::fs::read(&path).unwrap(), text.as_bytes());
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "measure",
                "ca",
                path.to_str().unwrap(),
                "--provider",
                "gcp",
                "--format",
                "intel-tdx-v4",
                "--revision",
                "00000000"
            ]
        );
        assert!(
            nodekit::worker::measurement(
                &mut command,
                job.path(),
                "ca",
                "gcp",
                "intel-tdx-v4",
                "00000000",
                "other"
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), text.as_bytes());
    }
}
