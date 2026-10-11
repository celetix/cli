use super::{identity::Identity, protocol, service::ManagedService};
use anyhow::{Context as _, Result, bail};
use fs2::FileExt as _;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    Prepared,
    Enrolled,
    Retiring,
}

// No Debug: this object contains the signing seed.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct State {
    pub version: u8,
    pub generation: Uuid,
    pub phase: Phase,
    // Read old files without losing confirmed keys. These obsolete settings
    // are ignored by networking and never written back.
    #[serde(default, skip_serializing)]
    #[allow(dead_code, reason = "Deserialize-only legacy field")]
    pub endpoint: String,
    #[serde(default, skip_serializing)]
    #[allow(dead_code, reason = "Deserialize-only legacy field")]
    pub allow_insecure_loopback: bool,
    #[serde(default, skip_serializing)]
    #[allow(dead_code, reason = "Deserialize-only legacy field")]
    pub allow_insecure_http: bool,
    pub managed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<ManagedService>,
    pub identity: Option<Identity>,
    pub machine_id: Option<String>,
}

impl State {
    pub fn validate(&self) -> Result<()> {
        if !self.managed && self.service.is_some() {
            bail!("Manual registration cannot use a service manager.");
        }
        if self.version != 1 {
            bail!("Unsupported registration format.");
        }
        let valid = match self.phase {
            Phase::Prepared => self.identity.is_some() && self.machine_id.is_none(),
            Phase::Enrolled => {
                self.identity.is_some()
                    && self.machine_id.as_deref().is_some_and(protocol::machine_id)
            }
            Phase::Retiring => self.identity.is_none() && self.machine_id.is_none(),
        };
        if !valid {
            bail!("Local registration is invalid.");
        }
        Ok(())
    }

    pub fn retire(&mut self) {
        self.phase = Phase::Retiring;
        self.identity = None;
        self.machine_id = None;
    }
}

pub struct Store {
    pub dir: PathBuf,
}

pub struct Locked<'a> {
    store: &'a Store,
    file: File,
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        // A concurrent worker spawn can briefly inherit the open description
        // before CLOEXEC takes effect. End the owner's lock scope explicitly;
        // merely closing this descriptor can leave that inherited copy locked.
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

pub struct DaemonLease(File);

impl Drop for DaemonLease {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.0);
    }
}

impl Store {
    pub fn open(path: &Path, create: bool) -> Result<Self> {
        let name = path
            .file_name()
            .context("state directory must have a final name")?;
        let parent = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .canonicalize()
            .context("Could not access the state directory parent")?;
        // Resolve system aliases such as macOS /var, but never accept an
        // ancestor that another account can replace beneath us. A root-owned
        // sticky directory (/tmp) protects the owned child entry.
        for ancestor in parent.ancestors() {
            let meta = fs::symlink_metadata(ancestor)?;
            let trusted_owner =
                meta.uid() == 0 || meta.uid() == rustix::process::geteuid().as_raw();
            let sticky_root = meta.uid() == 0 && meta.mode() & 0o1000 != 0;
            if !meta.is_dir() || !trusted_owner || (meta.mode() & 0o022 != 0 && !sticky_root) {
                bail!("state directory has an unsafe writable ancestor");
            }
        }
        let path = parent.join(name);
        if create && !path.exists() {
            // Private from creation, regardless of umask. Never follow the final link.
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .context("cannot create private state directory")?;
        }
        let meta = fs::symlink_metadata(&path).context("private state directory is unavailable")?;
        if !meta.is_dir()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
        {
            bail!("state directory must be owned by the current user and mode 0700");
        }
        Ok(Self { dir: path })
    }

    pub fn lock(&self) -> Result<Locked<'_>> {
        let file = self.open_lock("state.lock")?;
        file.try_lock_exclusive()
            .context("Could not lock local registration")?;
        self.remove_interrupted_writes()?;
        Ok(Locked { store: self, file })
    }

    /// Short state writes can overlap remote revocation and local unenrollment.
    /// Wait without blocking the runtime; never hold this lock while stopping a service.
    pub async fn wait_lock(&self) -> Result<Locked<'_>> {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match self.lock() {
                    Err(error)
                        if error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                            error.kind() == std::io::ErrorKind::WouldBlock
                        }) =>
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                    result => return result,
                }
            }
        })
        .await
        .context("Local registration is busy. Try again.")?
    }

    fn remove_interrupted_writes(&self) -> Result<()> {
        // Only state saves hold state.lock. Never touch another operation's
        // in-flight revocation/service write or any unrecognized user file.
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|name| name.strip_prefix(".celetix-state.json-"))
                .and_then(|name| name.strip_suffix(".tmp"))
            else {
                continue;
            };
            if Uuid::parse_str(id).is_err() {
                continue;
            }
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(
                    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                        .bits()
                        .cast_signed(),
                )
                .open(entry.path())?;
            check_file(&file)?;
            fs::remove_file(entry.path())?;
        }
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    /// Registration work only; never used as a lifetime daemon lock.
    pub fn enrollment_lock(&self) -> Result<File> {
        let file = self.open_lock("enrollment.lock")?;
        file.try_lock_exclusive()
            .context("Could not lock enrollment or cleanup")?;
        Ok(file)
    }

    /// Generation-specific lifetime fence; never unlink a potentially held lock.
    pub fn daemon_lease(&self, generation: Uuid) -> Result<Option<DaemonLease>> {
        let file = self.open_lock(&format!("daemon-{generation}.lock"))?;
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(Some(DaemonLease(file))),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn open_lock(&self, name: &str) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(self.dir.join(name))?;
        check_file(&file)?;
        Ok(file)
    }

    pub fn load(&self) -> Result<Option<State>> {
        let path = self.dir.join("state.json");
        match secure_read(&path, true) {
            Ok(data) => {
                let state: State = serde_json::from_slice(&data).map_err(|_| {
                    anyhow::anyhow!("Local registration file contains invalid data.")
                })?;
                state.validate()?;
                Ok(Some(state))
            }
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

impl Locked<'_> {
    pub fn load(&self) -> Result<Option<State>> {
        self.store.load()
    }

    pub fn save(&self, state: &State) -> Result<()> {
        if state.phase == Phase::Prepared {
            bail!("Unconfirmed registration cannot be saved.");
        }
        state.validate()?;
        let data = Zeroizing::new(serde_json::to_vec(state)?);
        atomic_write(&self.store.dir, "state.json", &data)
    }

    /// Discard an old unconfirmed attempt without touching a confirmed registration.
    pub fn discard_attempt(&self, generation: Uuid) -> Result<()> {
        if !self
            .load()?
            .is_some_and(|state| state.generation == generation && state.phase == Phase::Prepared)
        {
            bail!("Registration changed during this operation. Run cx compute status.");
        }
        fs::remove_file(self.store.dir.join("state.json"))?;
        File::open(&self.store.dir)?.sync_all()?;
        Ok(())
    }

    pub fn remove(&self, generation: Uuid) -> Result<()> {
        if self
            .load()?
            .is_some_and(|state| state.generation == generation && state.phase == Phase::Retiring)
        {
            fs::remove_file(self.store.dir.join("state.json"))?;
            File::open(&self.store.dir)?.sync_all()?;
        }
        Ok(())
    }
}

fn check_file(file: &File) -> Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        bail!("unsafe state file ownership, permissions or links");
    }
    Ok(())
}

pub fn secure_read(path: &Path, owner: bool) -> Result<Zeroizing<Vec<u8>>> {
    secure_read_limited(path, owner, 65_536)
}

pub fn secure_read_limited(path: &Path, owner: bool, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        )
        .open(path)?;
    if owner {
        check_file(&file)?;
    }
    if !file.metadata()?.is_file() {
        bail!("expected a regular state file");
    }
    let mut data = Zeroizing::new(Vec::new());
    file.take(u64::try_from(limit)?.saturating_add(1))
        .read_to_end(&mut data)?;
    if data.len() > limit {
        bail!("state file exceeds size limit");
    }
    Ok(data)
}

pub fn atomic_write(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    let temp = dir.join(format!(".celetix-{name}-{}.tmp", Uuid::new_v4()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&temp, dir.join(name))?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.context("Could not save local state.")
}

pub fn record_revocation(dir: &Path, generation: Uuid) -> Result<()> {
    // Separate receipts prevent a late old process from overwriting a newer
    // registration's durable terminal fence.
    atomic_write(
        dir,
        &format!("revoked-{generation}"),
        generation.to_string().as_bytes(),
    )
}

pub fn revoked(dir: &Path, generation: Uuid) -> Result<bool> {
    match secure_read(&dir.join(format!("revoked-{generation}")), false) {
        Ok(data) => {
            if data.as_slice() != generation.to_string().as_bytes() {
                bail!("Invalid registration removal record.");
            }
            Ok(true)
        }
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

pub fn clear_revocation(dir: &Path, generation: Uuid) -> Result<()> {
    if revoked(dir, generation)? {
        fs::remove_file(dir.join(format!("revoked-{generation}")))?;
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending() -> State {
        State {
            version: 1,
            generation: Uuid::new_v4(),
            phase: Phase::Prepared,
            endpoint: "https://example.com/".into(),
            allow_insecure_loopback: false,
            allow_insecure_http: false,
            managed: false,
            service: None,
            identity: Some(Identity::generate().unwrap()),
            machine_id: None,
        }
    }

    #[test]
    fn network_settings_are_not_persisted_and_old_files_keep_their_identity() {
        let state = pending();
        let public_key = state.identity.as_ref().unwrap().public_key();
        let mut old = serde_json::to_value(&state).unwrap();
        for field in ["endpoint", "allowInsecureLoopback", "allowInsecureHttp"] {
            assert!(old.get(field).is_none());
        }
        old["endpoint"] = "http://old.invalid/".into();
        old["allowInsecureLoopback"] = false.into();
        old["allowInsecureHttp"] = true.into();
        let restored: State = serde_json::from_value(old).unwrap();
        restored.validate().unwrap();
        assert_eq!(restored.identity.as_ref().unwrap().public_key(), public_key);
        let saved = serde_json::to_value(&restored).unwrap();
        for field in ["endpoint", "allowInsecureLoopback", "allowInsecureHttp"] {
            assert!(saved.get(field).is_none());
        }
    }

    #[test]
    fn attempts_cannot_be_saved_and_cleanup_protects_confirmed_keys() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("private"), true).unwrap();
        let mut state = pending();
        let lock = store.lock().unwrap();
        assert!(lock.save(&state).is_err());
        assert!(lock.load().unwrap().is_none());
        // Simulate a file written by an older binary.
        atomic_write(
            &store.dir,
            "state.json",
            &serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();
        assert!(lock.discard_attempt(Uuid::new_v4()).is_err());
        assert!(lock.load().unwrap().is_some());
        lock.discard_attempt(state.generation).unwrap();
        assert!(lock.load().unwrap().is_none());
        state.phase = Phase::Enrolled;
        state.machine_id = Some("abcdefgh".into());
        lock.save(&state).unwrap();
        assert!(lock.discard_attempt(state.generation).is_err());
        assert!(lock.load().unwrap().is_some());
        state.retire();
        lock.save(&state).unwrap();
        assert!(lock.discard_attempt(state.generation).is_err());
        assert!(lock.load().unwrap().is_some());
    }

    #[test]
    fn older_receipts_neither_overwrite_nor_remove_newer_revocation_fences() {
        let temp = tempfile::tempdir().unwrap();
        let old = Uuid::new_v4();
        let current = Uuid::new_v4();
        record_revocation(temp.path(), current).unwrap();
        record_revocation(temp.path(), old).unwrap();
        assert!(revoked(temp.path(), current).unwrap());
        clear_revocation(temp.path(), old).unwrap();
        assert!(revoked(temp.path(), current).unwrap());
        assert!(!revoked(temp.path(), old).unwrap());
    }

    #[test]
    fn lock_scope_ends_even_if_a_spawn_temporarily_inherits_the_description() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("state"), true).unwrap();
        let lock = store.lock().unwrap();
        let inherited = lock.file.try_clone().unwrap();
        assert!(store.lock().is_err());
        drop(lock);
        assert!(store.lock().is_ok());
        drop(inherited);
    }

    #[test]
    fn state_roundtrip_locks_and_generation_fence() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("private"), true).unwrap();
        let mut state = pending();
        state.phase = Phase::Enrolled;
        state.machine_id = Some("abcdefgh".into());
        let key = state.identity.as_ref().unwrap().public_key();
        let lock = store.lock().unwrap();
        assert!(store.lock().is_err());
        lock.save(&state).unwrap();
        assert_eq!(
            lock.load().unwrap().unwrap().identity.unwrap().public_key(),
            key
        );
        state.retire();
        lock.save(&state).unwrap();
        lock.remove(Uuid::new_v4()).unwrap();
        assert!(lock.load().unwrap().is_some());
        lock.remove(state.generation).unwrap();
        assert!(lock.load().unwrap().is_none());
    }

    #[test]
    fn unsafe_parents_hardlinks_permissions_and_corruption_are_rejected() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::tempdir().unwrap();
        let unsafe_parent = temp.path().join("shared");
        fs::create_dir(&unsafe_parent).unwrap();
        fs::set_permissions(&unsafe_parent, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Store::open(&unsafe_parent.join("state"), true).is_err());
        assert!(!unsafe_parent.join("state").exists());
        let store = Store::open(&temp.path().join("private"), true).unwrap();
        let mut state = pending();
        state.phase = Phase::Enrolled;
        state.machine_id = Some("abcdefgh".into());
        store.lock().unwrap().save(&state).unwrap();
        let path = store.dir.join("state.json");
        let link = store.dir.join("hardlink");
        fs::hard_link(&path, &link).unwrap();
        assert!(store.load().is_err());
        fs::remove_file(link).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(store.load().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, b"broken state").unwrap();
        assert!(store.load().is_err());
        assert_eq!(fs::read(&path).unwrap(), b"broken state");
        fs::write(&path, vec![b'x'; 65_537]).unwrap();
        assert!(store.load().is_err());
    }

    #[test]
    fn crashed_private_key_writes_are_removed_under_the_state_lock() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("private"), true).unwrap();
        let orphan = store
            .dir
            .join(format!(".celetix-state.json-{}.tmp", Uuid::new_v4()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&orphan)
            .unwrap();
        file.write_all(b"partial private state from an interrupted save")
            .unwrap();
        let unrelated = store.dir.join("settings");
        fs::write(&unrelated, b"keep").unwrap();
        let _lock = store.lock().unwrap();
        assert!(!orphan.exists());
        assert!(unrelated.exists());
    }

    #[test]
    fn symlinks_are_not_read_as_credentials() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("private"), true).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", store.dir.join("state.json")).unwrap();
        assert!(store.load().is_err());
    }
}
