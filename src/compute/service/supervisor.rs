use super::{ManagedService, ServiceManager, ServiceStatus};
use crate::compute::state::{self, Phase, State, Store};
use crate::config;
use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write as _,
    os::unix::{
        fs::{DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _},
        process::CommandExt as _,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const RUNTIME: &str = "/var/lib/celetix-supervisor";
const MANIFEST: &str = "service-supervisor.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    generation: Uuid,
    config: PathBuf,
    file: PathBuf,
    enabled: String,
    disabled: String,
    retired: bool,
}

pub struct Supervisor {
    generation: Uuid,
    config: PathBuf,
    executable: PathBuf,
    // A running daemon must not ask Supervisor to stop/remove its own group.
    own_exit: bool,
}

impl Supervisor {
    pub fn new(generation: Uuid, config: &Path) -> Result<Self> {
        Ok(Self {
            generation,
            config: config.to_path_buf(),
            executable: std::env::current_exe()?,
            own_exit: false,
        })
    }

    pub fn for_daemon(generation: Uuid, config: &Path) -> Result<Self> {
        let mut manager = Self::new(generation, config)?;
        manager.own_exit = true;
        Ok(manager)
    }

    fn program(&self) -> String {
        format!("celetix-{}", self.generation)
    }

    fn ctl(&self, args: &[&str]) -> Result<ControlOutput> {
        let layout = Layout::load(&self.config)?;
        let mut command = Command::new(tool("supervisorctl")?);
        command.arg("-c").arg(&self.config).args(args);
        // Only a root-owned Unix socket is accepted, never an unauthenticated
        // TCP control endpoint or the caller's default supervisorctl config.
        let socket = fs::symlink_metadata(&layout.socket)
            .context("Supervisor control socket is unavailable")?;
        if !socket.file_type().is_socket() || socket.uid() != 0 || socket.mode() & 0o007 != 0 {
            bail!("Supervisor requires a root-owned Unix control socket without world access");
        }
        capture(command).map_err(|error| {
            crate::diagnostics::context(
                error,
                &format!("Supervisor {} failed", args.first().unwrap_or(&"operation")),
            )
        })
    }

    fn require(&self, args: &[&str]) -> Result<()> {
        let output = self.ctl(args)?;
        if !output.status.success() {
            bail!(
                "Supervisor {} failed ({}): {}.",
                args.first().unwrap_or(&"operation"),
                output.status,
                output.reason()
            );
        }
        Ok(())
    }

    fn manifest(&self) -> Result<Option<Manifest>> {
        let path = Path::new(config::SYSTEM_STATE).join(MANIFEST);
        match state::secure_read(&path, true) {
            Ok(bytes) => {
                let value: Manifest = serde_json::from_slice(&bytes)
                    .context("Invalid Supervisor installation record.")?;
                if value.generation != self.generation || value.config != self.config {
                    bail!("Supervisor configuration belongs to another registration");
                }
                let layout = Layout::load(&self.config)?;
                layout.check_conflicts(&self.program(), Some(&value.file))?;
                if value.file != layout.file {
                    bail!("Supervisor include directory changed. Review the configuration.");
                }
                Ok(Some(value))
            }
            Err(error) if missing(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn verify(&self, manifest: &Manifest) -> Result<bool> {
        match state::secure_read(&manifest.file, false) {
            Ok(bytes) => {
                trusted(&manifest.file)?;
                let marker = format!("; celetix generation={}\n", self.generation);
                if !manifest.enabled.starts_with(&marker)
                    || !manifest.disabled.starts_with(&marker)
                    || (bytes.as_slice() != manifest.enabled.as_bytes()
                        && bytes.as_slice() != manifest.disabled.as_bytes())
                {
                    bail!("Supervisor program was modified. Review the configuration.");
                }
                Ok(true)
            }
            Err(error) if missing(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn remove_temporary(&self, manifest: &Manifest) -> Result<()> {
        let parent = manifest
            .file
            .parent()
            .context("missing program directory")?;
        let temp = parent.join(format!(".celetix-{}.tmp", self.generation));
        match fs::symlink_metadata(&temp) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        trusted(&temp)?;
        let bytes = state::secure_read(&temp, false)?;
        if !manifest
            .enabled
            .starts_with(&format!("; celetix generation={}\n", self.generation))
            || !manifest.enabled.as_bytes().starts_with(&bytes)
        {
            bail!("Unrecognized Supervisor file. Review it before continuing.");
        }
        fs::remove_file(temp)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }

    fn configuration(&self, autostart: bool, network: &config::Network) -> Result<String> {
        let executable = safe_path(&self.executable)?;
        let endpoint = network.endpoint.as_str().replace('%', "%%");
        let allow_http = network.allow_http;
        Ok(format!(
            "; celetix generation={}\n[program:{}]\ncommand=/usr/bin/setpriv --reuid=0 --regid=0 --clear-groups --no-new-privs -- {executable} compute daemon --managed\ndirectory=/\nuser=root\nenvironment=CELETIX_ENDPOINT=\"{endpoint}\",CELETIX_ALLOW_HTTP=\"{allow_http}\",LD_PRELOAD=\"\",LD_LIBRARY_PATH=\"\"\numask=0077\nautostart={}\nautorestart=unexpected\nexitcodes=0,42,43\nstartsecs=0\nstartretries=3\nstopsignal=TERM\nstopwaitsecs=20\nstopasgroup=true\nkillasgroup=true\nredirect_stderr=true\nstdout_logfile=AUTO\nstdout_logfile_maxbytes=5MB\nstdout_logfile_backups=2\n",
            self.generation,
            self.program(),
            autostart
        ))
    }

    fn save_manifest(manifest: &Manifest) -> Result<()> {
        state::atomic_write(
            Path::new(config::SYSTEM_STATE),
            MANIFEST,
            &serde_json::to_vec(manifest)?,
        )
    }

    fn process_pid(&self) -> Result<Option<u32>> {
        process_pid_result(&self.ctl(&["pid", &self.program()])?)
    }

    fn remove_group(&self) -> Result<()> {
        if let Some(pid) = self.process_pid()? {
            if pid != 0 {
                bail!("Stop the previous Celetix service before continuing.");
            }
            self.require(&["remove", &self.program()])?;
        }
        Ok(())
    }

    fn finish_previous() -> Result<()> {
        let path = Path::new(config::SYSTEM_STATE).join(MANIFEST);
        let bytes = match state::secure_read(&path, true) {
            Ok(bytes) => bytes,
            Err(error) if missing(&error) => return Ok(()),
            Err(error) => return Err(error),
        };
        let previous: Manifest = serde_json::from_slice(&bytes)?;
        if !previous.retired
            || Store::open(Path::new(config::SYSTEM_STATE), false)?
                .load()?
                .is_some()
        {
            bail!("Remove the previous Celetix service before registering.");
        }
        let manager = Self::new(previous.generation, &previous.config)?;
        manager.uninstall()
    }
}

impl ServiceManager for Supervisor {
    fn preflight(&self) -> Result<()> {
        if !cfg!(target_os = "linux") || !rustix::process::geteuid().is_root() {
            bail!("Service installation requires Linux and root access.");
        }
        trusted(&self.executable)?;
        safe_path(&self.executable)?;
        for path in self.executable.ancestors() {
            if fs::metadata(path)?.mode() & 0o001 == 0 {
                bail!("The service account cannot access the celetix executable.");
            }
        }
        let layout = Layout::load(&self.config)?;
        let output = self.ctl(&["pid"])?;
        if !output.status.success() {
            bail!(
                "Supervisor pid query failed ({}): {}.",
                output.status,
                output.reason()
            );
        }
        let pid = output
            .stdout
            .trim()
            .parse::<u32>()
            .context("Supervisor did not return a process ID")?;
        if pid == 0 {
            bail!("Supervisor is not running.");
        }
        let status = fs::read_to_string(format!("/proc/{pid}/status"))
            .context("Could not verify the Supervisor process owner.")?;
        if !supervisor_is_root(&status) {
            bail!("Supervisor must be running as root.");
        }
        if !running_configs()?
            .iter()
            .any(|(running, config)| *running == pid && config == &self.config)
        {
            bail!("Configuration does not match the running Supervisor.");
        }
        trusted(Path::new("/usr/bin/setpriv"))?;
        Self::finish_previous()?;
        layout.check_conflicts(&self.program(), None)?;
        if fs::symlink_metadata(&layout.file).is_ok() {
            bail!("A Supervisor program file already exists.");
        }
        match fs::symlink_metadata(RUNTIME) {
            Ok(_) => prepare_runtime()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.configuration(true, &config::Network::from_env()?)?;
        Ok(())
    }

    fn install(&self) -> Result<()> {
        prepare_runtime()?;
        let layout = Layout::load(&self.config)?;
        layout.check_conflicts(&self.program(), None)?;
        let manifest = Manifest {
            generation: self.generation,
            config: self.config.clone(),
            file: layout.file,
            enabled: self.configuration(true, &config::Network::from_env()?)?,
            disabled: self.configuration(false, &config::Network::from_env()?)?,
            retired: false,
        };
        Self::save_manifest(&manifest)?;
        publish(&manifest.file, manifest.enabled.as_bytes(), self.generation)?;
        Ok(())
    }

    fn set_autostart(&self, enabled: bool) -> Result<()> {
        if let Some(manifest) = self.manifest()?
            && self.verify(&manifest)?
        {
            let text = if enabled {
                &manifest.enabled
            } else {
                &manifest.disabled
            };
            // Both complete versions are recorded before publication, so crash
            // recovery can recognize either version without trusting a prefix.
            state::atomic_write(
                manifest
                    .file
                    .parent()
                    .context("missing include directory")?,
                manifest
                    .file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .context("invalid config name")?,
                text.as_bytes(),
            )?;
        }
        Ok(())
    }

    fn start(&self) -> Result<()> {
        let manifest = self
            .manifest()?
            .context("Supervisor installation record is missing.")?;
        if manifest.retired || !self.verify(&manifest)? {
            bail!("Supervisor program is not installed");
        }
        // update is scoped; never restart/reload unrelated applications.
        self.require(&["update", &self.program()])?;
        if !self.status()?.running {
            self.require(&["start", &self.program()])?;
        }
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        let Some(manifest) = self.manifest()? else {
            return Ok(());
        };
        self.verify(&manifest)?;
        if self.process_pid()?.is_some_and(|pid| pid != 0) {
            self.require(&["stop", &self.program()])?;
        }
        Ok(())
    }

    fn uninstall(&self) -> Result<()> {
        let Some(mut manifest) = self.manifest()? else {
            return Ok(());
        };
        let installed = self.verify(&manifest)?;
        self.remove_temporary(&manifest)?;
        manifest.retired = true;
        Self::save_manifest(&manifest)?;
        if installed {
            fs::remove_file(&manifest.file)?;
            File::open(manifest.file.parent().unwrap())?.sync_all()?;
        }
        if !self.own_exit {
            self.remove_group()?;
            fs::remove_file(Path::new(config::SYSTEM_STATE).join(MANIFEST))?;
            File::open(config::SYSTEM_STATE)?.sync_all()?;
        }
        // Self cleanup leaves only a root-owned tombstone and an EXITED group.
        // A later external cleanup/enrollment removes that group, never itself.
        Ok(())
    }

    fn status(&self) -> Result<ServiceStatus> {
        let manifest = self.manifest()?;
        let installed = manifest
            .as_ref()
            .map(|m| self.verify(m))
            .transpose()?
            .unwrap_or(false);
        let enabled = if installed {
            state::secure_read(&manifest.as_ref().unwrap().file, false)?.as_slice()
                == manifest.as_ref().unwrap().enabled.as_bytes()
        } else {
            false
        };
        Ok(ServiceStatus {
            manager: "supervisor",
            installed,
            enabled,
            running: self.process_pid()?.is_some_and(|pid| pid != 0),
        })
    }
}

fn program_generation() -> Result<Uuid> {
    let name =
        std::env::var("SUPERVISOR_PROCESS_NAME").context("Missing Supervisor program name.")?;
    parse_program(&name)
}

fn parse_program(name: &str) -> Result<Uuid> {
    let id = name
        .strip_prefix("celetix-")
        .context("Invalid Supervisor program name.")?;
    let generation = Uuid::parse_str(id)?;
    if generation.to_string() != id {
        bail!("Invalid Supervisor generation.");
    }
    Ok(generation)
}

// Existing programs may still invoke supervisor-run. Replace the process image,
// retaining the PID tracked by supervisord rather than starting another daemon.
pub fn legacy_start(generation: Uuid) -> Result<u8> {
    if !rustix::process::geteuid().is_root() || program_generation()? != generation {
        bail!("Service registration does not match.");
    }
    let executable = std::env::current_exe()?;
    trusted(&executable)?;
    let error = Command::new(tool("setpriv")?)
        .args([
            "--reuid=0",
            "--regid=0",
            "--clear-groups",
            "--no-new-privs",
            "--",
        ])
        .arg(executable)
        .args(["compute", "daemon", "--managed"])
        .exec();
    Err(error.into())
}

fn daemon_command(executable: &Path, program: &str, network: &config::Network) -> Command {
    let mut command = Command::new(executable);
    command
        .args(["compute", "daemon", "--managed"])
        .env_clear()
        .envs(network.environment())
        .env("SUPERVISOR_PROCESS_NAME", program)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", "/nonexistent")
        .current_dir("/")
        .stdin(Stdio::null());
    command
}

pub fn protect_credentials() -> Result<()> {
    rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    Ok(())
}

pub fn load_identity() -> Result<State> {
    if !rustix::process::geteuid().is_root() {
        bail!("The managed Celetix agent must run as root.");
    }
    let generation = program_generation()?;
    #[cfg(target_os = "linux")]
    if !rustix::thread::no_new_privs()? || !rustix::process::getgroups()?.is_empty() {
        bail!("Supervisor daemon privilege restrictions are missing.");
    }
    let executable = std::env::current_exe()?;
    trusted(&executable)?;
    // Scrub inherited Supervisor variables before reading credentials. exec keeps
    // the same PID, parent and privilege restrictions; there is no wrapper.
    let mut clean = daemon_command(
        &executable,
        &format!("celetix-{generation}"),
        &config::Network::from_env()?,
    );
    if std::env::vars_os().any(|(key, value)| {
        !clean
            .get_envs()
            .any(|(k, v)| k == key && v == Some(value.as_os_str()))
    }) {
        return Err(clean.exec().into());
    }
    protect_credentials()?;
    let store = Store::open(Path::new(config::SYSTEM_STATE), false)?;
    let state = store.load()?.context("Missing service registration.")?;
    let Some(ManagedService::Supervisor { config }) = &state.service else {
        bail!("Registration does not match this service manager.");
    };
    if !state.managed || state.generation != generation {
        bail!("Service registration does not match.");
    }
    let parent = rustix::process::getppid()
        .context("Missing Supervisor parent.")?
        .as_raw_pid();
    if !running_configs()?
        .iter()
        .any(|(pid, path)| i32::try_from(*pid) == Ok(parent) && path == config)
    {
        bail!("Registration does not match the running Supervisor.");
    }
    let manager = Supervisor::new(generation, config)?;
    let manifest = manager
        .manifest()?
        .context("Supervisor installation record is missing.")?;
    if state.phase != Phase::Retiring
        && !state::revoked(Path::new(RUNTIME), generation)?
        && (manifest.retired || !manager.verify(&manifest)?)
    {
        bail!("Supervisor program is not installed.");
    }
    prepare_runtime()?;
    Ok(state)
}

pub fn discover() -> Result<PathBuf> {
    let configs = running_configs()?;
    if configs.len() != 1 {
        bail!("Could not select a service manager. Set --supervisor-config or use --no-service.");
    }
    Ok(configs[0].1.clone())
}

fn supervisor_is_root(status: &str) -> bool {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .is_some_and(|uids| uids.split_whitespace().eq(["0", "0", "0", "0"]))
}

fn running_configs() -> Result<Vec<(u32, PathBuf)>> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").context("service detection requires Linux")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let status = fs::read_to_string(entry.path().join("status")).unwrap_or_default();
        if !supervisor_is_root(&status) {
            continue;
        }
        let comm = fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        if comm.trim() != "supervisord"
            && !comm.trim().starts_with("python")
            && comm.trim() != "MainThread"
        {
            continue;
        }
        let Ok(args) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let args = Zeroizing::new(args);
        let args: Vec<_> = args
            .split(|b| *b == 0)
            .filter_map(|arg| std::str::from_utf8(arg).ok())
            .collect();
        if !args.iter().take(4).any(|arg| {
            Path::new(arg)
                .file_name()
                .is_some_and(|name| name == "supervisord")
                || *arg == "supervisor.supervisord"
        }) {
            continue;
        }
        let config = args
            .windows(2)
            .find(|args| matches!(args[0], "-c" | "--configuration"))
            .map(|args| args[1])
            .or_else(|| {
                args.iter().find_map(|arg| {
                    arg.strip_prefix("--configuration=")
                        .or_else(|| arg.strip_prefix("-c").filter(|value| !value.is_empty()))
                })
            });
        if let Some(config) = config {
            let path = if Path::new(config).is_absolute() {
                PathBuf::from(config)
            } else {
                fs::read_link(entry.path().join("cwd"))?.join(config)
            };
            found.push((pid, path));
        } else {
            for path in ["/etc/supervisord.conf", "/etc/supervisor/supervisord.conf"] {
                if Path::new(path).is_file() {
                    found.push((pid, PathBuf::from(path)));
                }
            }
        }
    }
    Ok(found)
}

struct Layout {
    config: PathBuf,
    file: PathBuf,
    socket: PathBuf,
    includes: Vec<String>,
}

impl Layout {
    fn load(config: &Path) -> Result<Self> {
        trusted(config)?;
        let text = fs::read_to_string(config)?;
        let here = config
            .parent()
            .context("Supervisor config needs an absolute parent")?;
        let values = settings(&text);
        let expand = |value: &str| -> Result<String> {
            let value = value.replace("%(here)s", safe_path(here)?);
            if value.contains('%') {
                bail!(
                    "Supervisor path interpolation is unsupported; use explicit paths or %(here)s"
                );
            }
            Ok(value)
        };
        let files =
            expand(values.get("include.files").context(
                "Supervisor needs an [include] files directory for managed installation",
            )?)?;
        let mut includes = Vec::new();
        let mut destination = None;
        for pattern in files.split_whitespace() {
            let path = if Path::new(pattern).is_absolute() {
                PathBuf::from(pattern)
            } else {
                here.join(pattern)
            };
            let pattern = path
                .to_str()
                .context("include path is not UTF-8")?
                .to_owned();
            if destination.is_none()
                && matches!(
                    path.file_name().and_then(|s| s.to_str()),
                    Some("*.conf" | "*.ini")
                )
            {
                let parent = path.parent().unwrap();
                trusted(parent)?;
                let suffix = path.extension().and_then(|s| s.to_str()).unwrap();
                destination = Some(parent.join(format!("celetix.{suffix}")));
            }
            includes.push(pattern);
        }
        let server = expand(
            values
                .get("supervisorctl.serverurl")
                .context("Supervisor control endpoint must be explicit")?,
        )?;
        let socket = PathBuf::from(
            server
                .strip_prefix("unix://")
                .context("only a local Unix Supervisor control endpoint is supported")?,
        );
        safe_path(&socket)?;
        trusted_socket_directory(
            socket
                .parent()
                .context("control socket needs an absolute parent")?,
        )?;
        Ok(Self {
            config: config.to_path_buf(),
            file: destination
                .context("Supervisor needs a trusted *.conf or *.ini include directory")?,
            socket,
            includes,
        })
    }

    fn check_conflicts(&self, program: &str, owned: Option<&Path>) -> Result<()> {
        let mut files = vec![self.config.clone()];
        for pattern in &self.includes {
            for path in glob::glob(pattern)? {
                files.push(path?);
                if files.len() > 4096 {
                    bail!("too many Supervisor includes");
                }
            }
        }
        for file in files {
            if owned == Some(file.as_path()) {
                continue;
            }
            trusted(&file)?;
            let text = fs::read_to_string(file)?;
            if references_program(&text, program) {
                bail!("an existing Supervisor group uses this registration's name");
            }
        }
        Ok(())
    }
}

fn references_program(text: &str, program: &str) -> bool {
    let mut group = false;
    let mut members = false;
    for raw in text.lines() {
        let line = raw.split_once(';').map_or(raw, |(text, _)| text).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            if line == format!("[program:{program}]") || line == format!("[group:{program}]") {
                return true;
            }
            group = line.starts_with("[group:");
            members = false;
        } else if group {
            let value = if let Some((key, value)) = line.split_once('=') {
                members = key.trim() == "programs";
                value
            } else if raw.starts_with(char::is_whitespace) && members {
                line
            } else {
                continue;
            };
            if members
                && (value.contains('%') || value.split(',').any(|name| name.trim() == program))
            {
                return true;
            }
        }
    }
    false
}

// Read only the path options needed for installation. Supervisor remains the
// configuration authority; other sections (including passwords) are untouched.
fn settings(text: &str) -> BTreeMap<String, String> {
    let mut values = BTreeMap::<String, String>::new();
    let mut section = "";
    let mut pending = None;
    for raw in text.lines() {
        let line = raw.split_once(';').map_or(raw, |(value, _)| value).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = name;
            pending = None;
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = format!("{section}.{}", key.trim());
            if matches!(key.as_str(), "include.files" | "supervisorctl.serverurl") {
                values.insert(key.clone(), value.trim().to_owned());
                pending = Some(key);
            } else {
                pending = None;
            }
        } else if raw.starts_with(char::is_whitespace)
            && let Some(key) = &pending
            && let Some(value) = values.get_mut(key)
        {
            value.push(' ');
            value.push_str(line);
        }
    }
    values
}

fn safe_path(path: &Path) -> Result<&str> {
    let text = path.to_str().context("service path is not UTF-8")?;
    if !path.is_absolute()
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("service paths must be absolute without expansion or traversal characters");
    }
    Ok(text)
}

pub fn trusted(path: &Path) -> Result<()> {
    safe_path(path)?;
    // Resolve system aliases (/var/run, /bin) only after verifying their root
    // ownership and parents. Never install through an untrusted writable path.
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor)?;
        if meta.uid() != 0 || (!meta.file_type().is_symlink() && meta.mode() & 0o022 != 0) {
            bail!("service paths must be root-owned and not group/world-writable");
        }
    }
    for ancestor in path.canonicalize()?.ancestors() {
        let meta = fs::metadata(ancestor)?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            bail!("unsafe service path target");
        }
    }
    Ok(())
}

fn trusted_socket_directory(path: &Path) -> Result<()> {
    safe_path(path)?;
    let canonical = path.canonicalize()?;
    for ancestor in path.ancestors().chain(canonical.ancestors()) {
        let meta = fs::symlink_metadata(ancestor)?;
        // A root-owned sticky /tmp protects a root-owned socket entry, but
        // remains forbidden as a writable configuration include directory.
        let sticky = meta.is_dir() && meta.mode() & 0o1000 != 0;
        if meta.uid() != 0
            || (!meta.file_type().is_symlink() && meta.mode() & 0o022 != 0 && !sticky)
        {
            bail!("Supervisor socket directory is not trusted");
        }
    }
    Ok(())
}

fn tool(name: &str) -> Result<PathBuf> {
    for directory in ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"] {
        let path = Path::new(directory).join(name);
        if path.is_file() {
            trusted(&path)?;
            return Ok(path);
        }
    }
    bail!("Required command not found: {name}.")
}

fn missing(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

pub struct ControlOutput {
    pub status: std::process::ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

impl ControlOutput {
    pub fn reason(&self) -> &'static str {
        // Only diagnostic classification may inspect both streams together.
        crate::diagnostics::control_reason(&format!("{}\n{}", self.stdout, self.stderr))
    }
}

fn process_pid_result(output: &ControlOutput) -> Result<Option<u32>> {
    // Exit 7 + stdout "0" means stopped, even with Python warnings on stderr.
    if let Ok(pid) = output.stdout.trim().parse::<u32>()
        && (output.status.success() || (output.status.code() == Some(7) && pid == 0))
    {
        return Ok(Some(pid));
    }
    if !output.status.success()
        && output
            .stdout
            .to_ascii_lowercase()
            .contains("no such process")
    {
        return Ok(None);
    }
    bail!(
        "Could not query Supervisor process state ({}): {}.",
        output.status,
        output.reason()
    )
}

pub fn capture(mut command: Command) -> Result<ControlOutput> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .process_group(0)
        .spawn()?;
    let mut stdout = child.stdout.take().context("missing control output")?;
    let mut stderr = child
        .stderr
        .take()
        .context("missing control error output")?;
    rustix::fs::fcntl_setfl(
        &stdout,
        rustix::fs::fcntl_getfl(&stdout)? | rustix::fs::OFlags::NONBLOCK,
    )?;
    rustix::fs::fcntl_setfl(
        &stderr,
        rustix::fs::fcntl_getfl(&stderr)? | rustix::fs::OFlags::NONBLOCK,
    )?;
    let result = (|| -> Result<_> {
        let start = Instant::now();
        let mut bytes = Vec::new();
        let mut errors = Vec::new();
        loop {
            drain_control(&mut stdout, &mut bytes, errors.len())?;
            drain_control(&mut stderr, &mut errors, bytes.len())?;
            if let Some(exit) = child.try_wait()? {
                // Output may arrive between the nonblocking reads and try_wait.
                drain_control(&mut stdout, &mut bytes, errors.len())?;
                drain_control(&mut stderr, &mut errors, bytes.len())?;
                return Ok(ControlOutput {
                    status: exit,
                    stdout: String::from_utf8(bytes).context("invalid control response")?,
                    stderr: String::from_utf8_lossy(&errors).into_owned(),
                });
            }
            if start.elapsed() > Duration::from_secs(20) {
                bail!("Service manager did not respond in time.");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        if let Some(pid) = i32::try_from(child.id())
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = child.kill();
        let start = Instant::now();
        while child.try_wait()?.is_none() && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    result
}

fn drain_control(reader: &mut impl std::io::Read, bytes: &mut Vec<u8>, other: usize) -> Result<()> {
    loop {
        let mut chunk = [0; 4096];
        match reader.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(count) => bytes.extend_from_slice(&chunk[..count]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        if bytes.len() + other > 65_536 {
            bail!("service control output exceeds limit");
        }
    }
}

fn prepare_runtime() -> Result<()> {
    prepare_runtime_at(Path::new(RUNTIME))
}

fn prepare_runtime_at(path: &Path) -> Result<()> {
    if fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        fs::DirBuilder::new().mode(0o700).create(path)?;
        std::os::unix::fs::chown(path, Some(0), Some(0))?;
        File::open(path.parent().unwrap())?.sync_all()?;
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.gid() != 0 || meta.mode() & 0o077 != 0 {
        bail!(
            "Supervisor runtime directory must be root-owned and private. Review any previous non-root installation before continuing."
        );
    }
    Ok(())
}

fn publish(path: &Path, bytes: &[u8], generation: Uuid) -> Result<()> {
    let parent = path.parent().context("program file needs a parent")?;
    let temp = parent.join(format!(".celetix-{generation}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::hard_link(&temp, path).context("Could not publish the Supervisor program file")?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    let _ = fs::remove_file(&temp);
    File::open(parent)?.sync_all()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_runtime_is_private_and_legacy_ownership_is_not_silently_changed() {
        if !rustix::process::geteuid().is_root() {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("runtime");
        prepare_runtime_at(&path).unwrap();
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert_eq!(metadata.uid(), 0);
        assert_eq!(metadata.gid(), 0);
        assert_eq!(metadata.mode() & 0o777, 0o700);
        std::os::unix::fs::chown(&path, Some(65534), Some(65534)).unwrap();
        assert!(prepare_runtime_at(&path).is_err());
        assert_eq!(fs::symlink_metadata(&path).unwrap().uid(), 65534);
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(prepare_runtime_at(&link).is_err());
    }

    #[test]
    fn daemon_retains_root_but_clears_groups_and_loader_environment() {
        let command = daemon_command(
            Path::new("/usr/local/bin/celetix"),
            "celetix-00000000-0000-0000-0000-000000000000",
            &config::Network::parse("https://example.invalid", false).unwrap(),
        );
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args, ["compute", "daemon", "--managed"]);
        let env: Vec<_> = command
            .get_envs()
            .map(|(key, _)| key.to_str().unwrap())
            .collect();
        assert_eq!(
            env,
            [
                "CELETIX_ALLOW_HTTP",
                "CELETIX_ENDPOINT",
                "HOME",
                "PATH",
                "SUPERVISOR_PROCESS_NAME"
            ]
        );
    }

    #[test]
    fn supervisor_program_requires_the_exact_registration_name() {
        let generation = Uuid::new_v4();
        assert_eq!(
            parse_program(&format!("celetix-{generation}")).unwrap(),
            generation
        );
        assert!(parse_program(&generation.to_string()).is_err());
        assert!(parse_program(&format!("celetix-{}", generation.simple())).is_err());
        assert!(parse_program("celetix-other").is_err());
    }

    #[test]
    fn supervisor_requires_verified_root_credentials() {
        assert!(supervisor_is_root("Name:\tsupervisord\nUid:\t0\t0\t0\t0\n"));
        for status in [
            "Uid:\t1000\t1000\t1000\t1000\n",
            "Uid:\t0\t1000\t0\t0\n",
            "Uid:\t1000\t0\t0\t0\n",
            "Uid:\t0\t0\t0\t1000\n",
            "Uid:\t0\n",
            "Uid:\tinvalid\t0\t0\t0\n",
            "Name:\tsupervisord\n",
            "",
        ] {
            assert!(!supervisor_is_root(status));
        }
    }

    #[test]
    fn configuration_is_generation_scoped_and_terminal_exits_do_not_restart() {
        let manager = Supervisor {
            generation: Uuid::nil(),
            config: "/etc/supervisor/supervisord.conf".into(),
            executable: "/usr/local/bin/celetix".into(),
            own_exit: false,
        };
        let network = config::Network::parse("https://example.invalid", false).unwrap();
        let text = manager.configuration(true, &network).unwrap();
        assert!(text.contains(
            "environment=CELETIX_ENDPOINT=\"https://example.invalid/\",CELETIX_ALLOW_HTTP=\"false\""
        ));
        assert!(text.contains("[program:celetix-00000000-0000-0000-0000-000000000000]"));
        assert!(text.contains("command=/usr/bin/setpriv --reuid=0 --regid=0 --clear-groups --no-new-privs -- /usr/local/bin/celetix compute daemon --managed\n"));
        assert!(!text.contains("--generation") && !text.contains("supervisor-run"));
        assert!(text.contains("user=root\n"));
        assert!(text.contains("startsecs=0\n"));
        assert!(text.contains("autorestart=unexpected\nexitcodes=0,42,43\n"));
        assert!(text.contains("stopasgroup=true\nkillasgroup=true"));
        assert!(!text.contains("identity"));
        assert!(
            manager
                .configuration(false, &network)
                .unwrap()
                .contains("autostart=false")
        );
    }

    #[test]
    fn only_path_options_are_parsed_without_exposing_credentials() {
        let values = settings(
            "[include]\nfiles=/etc/supervisor/conf.d/*.conf ; comment\n /etc/extra/*.ini\n[supervisorctl]\nserverurl=unix:///var/run/supervisor.sock ; comment\npassword=private\n[program:other]\ncommand=/bin/sleep 100\n",
        );
        assert_eq!(values.len(), 2);
        assert_eq!(
            values["include.files"],
            "/etc/supervisor/conf.d/*.conf /etc/extra/*.ini"
        );
        assert_eq!(
            values["supervisorctl.serverurl"],
            "unix:///var/run/supervisor.sock"
        );
    }

    #[test]
    fn foreign_groups_cannot_reference_an_automatically_removed_program() {
        assert!(references_program(
            "[group:other]\nprograms=other,\n celetix-example\n",
            "celetix-example"
        ));
        assert!(references_program(
            "[program:celetix-example]\ncommand=foreign\n",
            "celetix-example"
        ));
        assert!(references_program(
            "[group:other]\nprograms=%(ENV_GROUP_MEMBERS)s\n",
            "celetix-example"
        ));
        assert!(!references_program(
            "[program:other]\ncommand=/bin/echo celetix-example\n[group:other]\nprograms=other\n",
            "celetix-example"
        ));
    }

    #[test]
    fn expansion_traversal_and_unstable_paths_are_rejected() {
        for value in [
            "relative",
            "/usr/bin/../celetix",
            "/opt/my agent",
            "/opt/%(ENV_CMD)s",
            "/opt/$(command)",
            "/opt/a;command",
        ] {
            assert!(safe_path(Path::new(value)).is_err());
        }
        assert!(safe_path(Path::new("/usr/local/bin/celetix")).is_ok());
    }

    #[test]
    fn program_publication_never_overwrites_an_existing_file() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("celetix.conf");
        fs::write(&file, "administrator data").unwrap();
        assert!(publish(&file, b"new program", Uuid::new_v4()).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), "administrator data");
    }

    #[test]
    fn stopped_pid_ignores_python_warnings_but_not_real_query_failures() {
        for code in [0, 1, 7] {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", &format!("printf '0\\n'; printf 'UserWarning: pkg_resources is deprecated\\n' >&2; exit {code}")]);
            let output = capture(command).unwrap();
            assert_eq!(output.stdout, "0\n");
            assert!(output.stderr.contains("deprecated"));
            if code == 1 {
                assert!(process_pid_result(&output).is_err());
            } else {
                assert_eq!(process_pid_result(&output).unwrap(), Some(0));
            }
        }
    }

    #[test]
    fn control_output_is_drained_and_bounded() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf '12345\\n'; printf 'warning-private' >&2"]);
        let output = capture(command).unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, "12345\n");
        assert_eq!(output.stderr, "warning-private");
        for script in ["head -c 65537 /dev/zero", "head -c 65537 /dev/zero >&2"] {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            assert!(capture(command).is_err());
        }
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf 'permission denied: private' >&2; exit 7"]);
        let output = capture(command).unwrap();
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.reason(), "permission denied");
        assert!(process_pid_result(&output).is_err());
    }
}
