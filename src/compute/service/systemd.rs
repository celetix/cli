use super::{ServiceManager, ServiceStatus};
use crate::{compute::state, config};
use anyhow::{Context as _, Result, bail};
use std::{
    fs::{self, File, OpenOptions},
    io::Write as _,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};
use uuid::Uuid;

const UNIT_PATH: &str = "/etc/systemd/system/celetix.service";
const MANIFEST: &str = "/var/lib/celetix/service-unit";

pub fn running() -> bool {
    Path::new("/run/systemd/system").is_dir()
        && fs::read_to_string("/proc/1/comm").is_ok_and(|name| name.trim() == "systemd")
}

pub struct Systemd {
    generation: Uuid,
    executable: PathBuf,
}

impl Systemd {
    pub fn new(generation: Uuid) -> Result<Self> {
        Ok(Self {
            generation,
            executable: std::env::current_exe()?,
        })
    }

    fn run(args: &[&str]) -> Result<super::supervisor::ControlOutput> {
        let mut command = Command::new("/usr/bin/systemctl");
        command.arg("--no-pager").args(args);
        super::supervisor::capture(command).map_err(|error| {
            crate::diagnostics::context(
                error,
                &format!("systemctl {} failed", args.first().unwrap_or(&"operation")),
            )
        })
    }

    fn require(args: &[&str]) -> Result<()> {
        let output = Self::run(args)?;
        if !output.status.success() {
            bail!(
                "systemctl {} failed ({}): {}.",
                args.first().unwrap_or(&"operation"),
                output.status,
                output.reason()
            );
        }
        Ok(())
    }

    fn query(operation: &str, negative: &[i32]) -> Result<bool> {
        let output = Self::run(&[operation, "--quiet", config::UNIT])?;
        query_result(
            operation,
            output.status,
            &format!("{}\n{}", output.stdout, output.stderr),
            negative,
        )
    }

    fn marker(&self) -> String {
        format!("# celetix generation={}\n", self.generation)
    }

    fn unit(&self, network: &config::Network) -> Result<String> {
        let executable = self
            .executable
            .to_str()
            .context("executable path is not UTF-8")?;
        if !executable
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        {
            bail!("Install celetix at a path without spaces or special characters.");
        }
        let endpoint = network.endpoint.as_str().replace('%', "%%");
        let allow_http = network.allow_http;
        Ok(format!(
            "{}[Unit]\nDescription=Celetix machine agent\nWants=network-online.target\nAfter=network-online.target\nStartLimitIntervalSec=120\nStartLimitBurst=5\n\n[Service]\nType=simple\nUser=root\nGroup=root\nEnvironment=\"CELETIX_ENDPOINT={endpoint}\" \"CELETIX_ALLOW_HTTP={allow_http}\"\nUnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH\nStateDirectory=celetix-agent\nStateDirectoryMode=0700\nLoadCredential=identity:{}/state.json\nSetCredential=generation:{}\nExecStart=/usr/bin/setpriv --clear-groups --no-new-privs -- {executable} compute daemon --managed\nRestart=on-failure\nRestartSec=10\nRestartPreventExitStatus={} {}\nTimeoutStopSec=15\nKillMode=control-group\nNoNewPrivileges=yes\nLimitCORE=0\nProtectSystem=strict\nReadWritePaths=/var/lib/celetix /etc/systemd/system\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=no\nRestrictSUIDSGID=yes\nUMask=0077\n\n[Install]\nWantedBy=multi-user.target\n",
            self.marker(),
            config::SYSTEM_STATE,
            self.generation,
            config::REVOKED_EXIT,
            config::BLOCKED_EXIT
        ))
    }

    fn remove_interrupted_unit(&self) -> Result<()> {
        let path = PathBuf::from(format!(
            "/etc/systemd/system/.celetix-{}.tmp",
            self.generation
        ));
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let expected = state::secure_read(Path::new(MANIFEST), true)?;
        let partial = state::secure_read(&path, false)?;
        if !meta.is_file()
            || meta.uid() != 0
            || meta.mode() & 0o022 != 0
            || !expected.starts_with(self.marker().as_bytes())
            || !expected.starts_with(&partial)
        {
            bail!("Unrecognized service file. Review it before continuing.");
        }
        fs::remove_file(path)?;
        File::open("/etc/systemd/system")?.sync_all()?;
        Ok(())
    }

    fn verify_owned(&self) -> Result<bool> {
        if !Path::new(UNIT_PATH).try_exists()? {
            return Ok(false);
        }
        if Path::new("/etc/systemd/system/celetix.service.d").try_exists()?
            || Path::new("/run/systemd/system/celetix.service.d").try_exists()?
        {
            bail!("Remove custom systemd overrides before removing the service.");
        }
        let meta = fs::symlink_metadata(UNIT_PATH)?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            bail!("Service file has unsafe permissions or ownership.");
        }
        let expected = state::secure_read(Path::new(MANIFEST), true)?;
        let actual = state::secure_read(Path::new(UNIT_PATH), false)?;
        if !expected.starts_with(self.marker().as_bytes()) || *expected != *actual {
            bail!("Service settings do not match this installation.");
        }
        Ok(true)
    }
}

impl ServiceManager for Systemd {
    fn preflight(&self) -> Result<()> {
        if !cfg!(target_os = "linux") || !rustix::process::geteuid().is_root() {
            bail!("Service installation requires Linux and root access.");
        }
        if !running() {
            bail!("systemd is not running.");
        }
        // Keep the protected credential handoff even though the service now runs as root.
        super::supervisor::trusted(Path::new("/usr/bin/setpriv"))?;
        let output = Self::run(&["--version"])?;
        if !output.status.success() {
            bail!(
                "Could not query systemd version ({}): {}.",
                output.status,
                output.reason()
            );
        }
        let version = output
            .stdout
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u32>().ok())
            .context("Could not parse the systemd version response.")?;
        if version < 247 {
            bail!("systemd 247 or newer is required.");
        }
        if ["/home", "/root", "/run/user"]
            .iter()
            .any(|root| self.executable.starts_with(root))
        {
            bail!("Install celetix outside home directories.");
        }
        for path in self.executable.ancestors() {
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink()
                || meta.uid() != 0
                || meta.mode() & 0o022 != 0
                || meta.mode() & 0o001 == 0
            {
                bail!(
                    "celetix and its parent directories must be root-owned, executable by other users, and not writable by them."
                );
            }
        }
        for path in [
            UNIT_PATH,
            "/run/systemd/system/celetix.service",
            "/usr/lib/systemd/system/celetix.service",
            "/lib/systemd/system/celetix.service",
            "/etc/systemd/system/celetix.service.d",
            "/run/systemd/system/celetix.service.d",
        ] {
            if fs::symlink_metadata(path).is_ok() {
                bail!("Remove the existing Celetix service before registering.");
            }
        }
        self.unit(&config::Network::from_env()?)?;
        Ok(())
    }

    fn install(&self) -> Result<()> {
        let text = self.unit(&config::Network::from_env()?)?;
        state::atomic_write(
            Path::new(config::SYSTEM_STATE),
            "service-unit",
            text.as_bytes(),
        )?;
        // Publish a complete file with create-if-absent semantics. An interrupted
        // write must not leave a truncated final unit that cannot be verified.
        let temp = format!("/etc/systemd/system/.celetix-{}.tmp", self.generation);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&temp)?;
        let result = (|| -> Result<()> {
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            fs::hard_link(&temp, UNIT_PATH)
                .context("Could not publish the systemd service file")?;
            File::open("/etc/systemd/system")?.sync_all()?;
            Ok(())
        })();
        let _ = fs::remove_file(&temp);
        File::open("/etc/systemd/system")?.sync_all()?;
        result?;
        Self::require(&["daemon-reload"])
    }

    fn set_autostart(&self, enabled: bool) -> Result<()> {
        if self.verify_owned()? {
            Self::require(&[if enabled { "enable" } else { "disable" }, config::UNIT])?;
        }
        Ok(())
    }

    fn start(&self) -> Result<()> {
        if !self.verify_owned()? {
            bail!("Celetix service is not installed.");
        }
        Self::require(&["start", config::UNIT])
    }

    fn stop(&self) -> Result<()> {
        if self.verify_owned()? {
            Self::require(&["stop", config::UNIT])?;
        }
        Ok(())
    }

    fn uninstall(&self) -> Result<()> {
        let owned = self.verify_owned()?;
        if !owned && Path::new(MANIFEST).try_exists()? {
            let receipt = state::secure_read(Path::new(MANIFEST), true)?;
            if !receipt.starts_with(self.marker().as_bytes()) {
                bail!("Service settings do not match this installation.");
            }
        }
        self.remove_interrupted_unit()?;
        if owned {
            fs::remove_file(UNIT_PATH)?;
            File::open("/etc/systemd/system")?.sync_all()?;
        }
        // Also retry reload after a previous crash between unlink and reload.
        Self::require(&["daemon-reload"])?;
        match fs::remove_file(MANIFEST) {
            Ok(()) => File::open(config::SYSTEM_STATE)?.sync_all()?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    fn status(&self) -> Result<ServiceStatus> {
        let installed = self.verify_owned()?;
        Ok(ServiceStatus {
            manager: "systemd",
            installed,
            enabled: installed && Self::query("is-enabled", &[1, 4])?,
            running: installed && Self::query("is-active", &[3, 4])?,
        })
    }
}

fn query_result(
    operation: &str,
    status: ExitStatus,
    output: &str,
    negative: &[i32],
) -> Result<bool> {
    if status.success() {
        return Ok(true);
    }
    // A disabled/inactive unit is not an error; a failed bus/access request is.
    let reason = crate::diagnostics::control_reason(output);
    if output.trim().is_empty() && status.code().is_some_and(|code| negative.contains(&code)) {
        return Ok(false);
    }
    bail!("systemctl {operation} failed ({status}): {reason}.")
}

pub fn load_identity(legacy_generation: Option<Uuid>) -> Result<state::State> {
    if !rustix::process::geteuid().is_root() {
        bail!("The managed Celetix agent must run as root.");
    }
    super::supervisor::protect_credentials()?;
    let credentials = std::env::var_os("CREDENTIALS_DIRECTORY")
        .ok_or_else(|| anyhow::anyhow!("Service registration is unavailable."))?;
    let state = load_credentials(Path::new(&credentials), legacy_generation)?;
    if legacy_generation.is_none()
        && state.phase == state::Phase::Enrolled
        && !state::revoked(Path::new(config::AGENT_STATE), state.generation)?
        && !Systemd::new(state.generation)?.verify_owned()?
    {
        bail!("Systemd service is not installed.");
    }
    Ok(state)
}

fn load_credentials(directory: &Path, legacy_generation: Option<Uuid>) -> Result<state::State> {
    let expected = match state::secure_read(&directory.join("generation"), false) {
        Ok(bytes) => {
            if legacy_generation.is_some() {
                bail!("Conflicting service registration sources.");
            }
            Uuid::parse_str(std::str::from_utf8(&bytes)?)?
        }
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            legacy_generation.context("Missing systemd generation credential.")?
        }
        Err(error) => return Err(error),
    };
    let bytes = state::secure_read(&directory.join("identity"), false)?;
    let state: state::State = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("Service registration is invalid."))?;
    state.validate()?;
    if !state.managed
        || expected != state.generation
        || matches!(
            state.service,
            Some(super::ManagedService::Supervisor { .. })
        )
    {
        bail!("Service registration does not match.");
    }
    Ok(state)
}

// Compatibility only: previously installed units invoke this through ExecStopPost.
pub fn finalize_managed(generation: Uuid) -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        bail!("Run as root to remove the service.");
    }
    let store = state::Store::open(Path::new(config::SYSTEM_STATE), false)?;
    let manager = Systemd::new(generation)?;
    let confirmed_exit = std::env::var("EXIT_CODE").as_deref() == Ok("exited")
        && std::env::var("EXIT_STATUS")
            .is_ok_and(|value| value == config::REVOKED_EXIT.to_string());
    if super::finalize(
        &store,
        generation,
        Path::new(config::AGENT_STATE),
        Some(&manager),
        confirmed_exit,
    )? {
        eprintln!("Registration and service removed.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_status_queries_are_not_reported_as_inactive_or_disabled() {
        use std::os::unix::process::ExitStatusExt as _;
        let status = |code| ExitStatus::from_raw(code << 8);
        assert!(!query_result("is-active", status(3), "", &[3, 4]).unwrap());
        assert!(!query_result("is-enabled", status(1), "", &[1, 4]).unwrap());
        assert!(
            query_result(
                "is-active",
                status(1),
                "Failed to connect to bus: secret",
                &[3, 4]
            )
            .is_err()
        );
        let error = query_result("is-enabled", status(1), "Access denied: secret", &[1, 4])
            .unwrap_err()
            .to_string();
        assert!(error.contains("permission denied"));
        assert!(!error.contains("secret"));
    }

    #[test]
    fn generation_credentials_cannot_be_missing_stale_or_overridden() {
        let dir = tempfile::tempdir().unwrap();
        let generation = Uuid::new_v4();
        let identity = serde_json::json!({"version":1,"generation":generation,"phase":"retiring","managed":true,"service":{"kind":"systemd"}});
        fs::write(dir.path().join("identity"), identity.to_string()).unwrap();
        assert!(load_credentials(dir.path(), None).is_err());
        assert!(load_credentials(dir.path(), Some(generation)).is_ok());
        let path = dir.path().join("generation");
        fs::write(&path, Uuid::new_v4().to_string()).unwrap();
        assert!(load_credentials(dir.path(), None).is_err());
        assert!(load_credentials(dir.path(), Some(generation)).is_err());
        fs::write(&path, generation.to_string()).unwrap();
        assert!(load_credentials(dir.path(), None).is_ok());
    }

    #[test]
    fn generated_unit_runs_as_root_with_protected_credentials_and_terminal_cleanup() {
        let systemd = Systemd {
            generation: Uuid::nil(),
            executable: "/usr/local/bin/celetix".into(),
        };
        let unit = systemd
            .unit(&config::Network::parse("https://example.invalid", false).unwrap())
            .unwrap();
        assert!(unit.contains(
            "Environment=\"CELETIX_ENDPOINT=https://example.invalid/\" \"CELETIX_ALLOW_HTTP=false\""
        ));
        assert!(unit.contains("User=root\nGroup=root\n"));
        assert!(!unit.contains("DynamicUser=yes"));
        assert!(unit.contains("/usr/bin/setpriv --clear-groups --no-new-privs --"));
        assert!(unit.contains("UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH"));
        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(unit.contains("LoadCredential=identity:"));
        assert!(unit.contains(&format!(
            "SetCredential=generation:{}\n",
            systemd.generation
        )));
        assert!(unit.contains("compute daemon --managed\n"));
        assert!(unit.contains(
            "ProtectSystem=strict\nReadWritePaths=/var/lib/celetix /etc/systemd/system\n"
        ));
        assert!(!unit.contains("--generation") && !unit.contains("ExecStopPost="));
        assert!(unit.contains("RestartPreventExitStatus=42 43"));
        assert!(!unit.contains("disable --now"));
        assert!(!unit.contains("PrivateDevices=yes"));
        if cfg!(target_os = "linux") && std::env::var_os("CELETIX_TEST_SYSTEMD_VERIFY").is_some() {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("celetix.service");
            fs::write(&path, unit).unwrap();
            let output = Command::new("/usr/bin/systemd-analyze")
                .arg("verify")
                .arg(path)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
