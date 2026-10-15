use super::state::{self, Phase, Store};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub mod supervisor;
mod systemd;
pub use systemd::finalize_managed;

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum ManagedService {
    Systemd,
    Supervisor { config: PathBuf },
}

pub fn detect(supervisor_config: Option<PathBuf>) -> Result<ManagedService> {
    if let Some(config) = supervisor_config {
        return Ok(ManagedService::Supervisor { config });
    }
    if systemd::running() {
        return Ok(ManagedService::Systemd);
    }
    Ok(ManagedService::Supervisor {
        config: supervisor::discover()?,
    })
}

pub fn runtime(state: &state::State) -> &'static Path {
    match state.service {
        Some(ManagedService::Supervisor { .. }) => Path::new(supervisor::RUNTIME),
        _ => Path::new(crate::config::AGENT_STATE),
    }
}

/// Keep stdout one-way. The anonymous socket also records the spawning process
/// at pair creation, before fork, privilege changes and worker startup.
pub fn spawn_worker(
    mut command: tokio::process::Command,
) -> std::io::Result<(tokio::process::Child, tokio::net::UnixStream)> {
    use std::{net::Shutdown, os::fd::OwnedFd, os::unix::net::UnixStream};

    let (reader, writer) = UnixStream::pair()?;
    reader.shutdown(Shutdown::Write)?;
    reader.set_nonblocking(true)?;
    let output = tokio::net::UnixStream::from_std(reader)?;
    let child = command
        .stdout(OwnedFd::from(writer))
        .kill_on_drop(true)
        .spawn()?;
    Ok((child, output))
}

#[cfg(target_os = "linux")]
pub fn bind_parent() -> Result<()> {
    use rustix::process::{Signal, getppid, set_parent_process_death_signal};

    set_parent_process_death_signal(Some(Signal::KILL))?;
    // A lost parent before prctl is not signalled. Even if a sibling inherited
    // a copy of the reader, the socket creator cannot change on reparenting.
    let owner = rustix::net::sockopt::socket_peercred(std::io::stdout())?;
    if getppid() != Some(owner.pid) {
        anyhow::bail!("owning process exited before child startup");
    }
    Ok(())
}

pub fn load_identity(legacy_generation: Option<Uuid>) -> Result<state::State> {
    if legacy_generation.is_some() || std::env::var_os("CREDENTIALS_DIRECTORY").is_some() {
        return systemd::load_identity(legacy_generation);
    }
    supervisor::load_identity()
}

/// A managed daemon may retire its own installation, never stop or wait for itself.
pub async fn retire_daemon(store: &Store, state: &state::State) -> Result<bool> {
    let manager: Box<dyn ServiceManager> = match &state.service {
        Some(ManagedService::Supervisor { config }) => Box::new(
            supervisor::Supervisor::for_daemon(state.generation, config)?,
        ),
        _ => manager(state)?,
    };
    finalize_when_idle(
        store,
        state.generation,
        runtime(state),
        Some(manager.as_ref()),
    )
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatus {
    pub manager: &'static str,
    pub installed: bool,
    pub enabled: bool,
    pub running: bool,
}

pub trait ServiceManager {
    fn preflight(&self) -> Result<()>;
    fn install(&self) -> Result<()>;
    fn set_autostart(&self, enabled: bool) -> Result<()>;
    fn start(&self) -> Result<()>;
    fn stop(&self) -> Result<()>;
    fn uninstall(&self) -> Result<()>;
    fn status(&self) -> Result<ServiceStatus>;
}

pub fn manager(state: &state::State) -> Result<Box<dyn ServiceManager>> {
    manager_for(
        state.service.as_ref().unwrap_or(&ManagedService::Systemd),
        state.generation,
    )
}

pub fn manager_for(service: &ManagedService, generation: Uuid) -> Result<Box<dyn ServiceManager>> {
    match service {
        ManagedService::Systemd => Ok(Box::new(systemd::Systemd::new(generation)?)),
        ManagedService::Supervisor { config } => {
            Ok(Box::new(supervisor::Supervisor::new(generation, config)?))
        }
    }
}

pub fn activate(manager: &dyn ServiceManager) -> Result<()> {
    manager.install()?;
    manager.set_autostart(true)?;
    manager.start()
}

/// Same cleanup flow for managed/manual registrations. Caller must have a
/// verified revocation notice or already be resuming a durable Retiring state.
pub fn finalize(
    store: &Store,
    generation: Uuid,
    notice_dir: &Path,
    manager: Option<&dyn ServiceManager>,
    confirmed_exit: bool,
) -> Result<bool> {
    let lock = store.lock()?;
    let Some(mut current) = lock.load()? else {
        state::clear_revocation(notice_dir, generation)?;
        return Ok(false);
    };
    if current.generation != generation {
        state::clear_revocation(notice_dir, generation)?;
        return Ok(false);
    }
    if current.phase != Phase::Retiring
        && !confirmed_exit
        && !state::revoked(notice_dir, generation)?
    {
        return Ok(false);
    }
    current.retire();
    lock.save(&current)?; // Durable fence and logical credential deletion FIRST.
    if let Some(manager) = manager {
        manager.set_autostart(false)?;
        // Workers are stopped. Do not stop/wait for the unit from its own daemon.
        manager.uninstall()?;
    }
    state::clear_revocation(notice_dir, generation)?;
    lock.remove(generation)?;
    Ok(true)
}

/// An explicit unenroll and a server revocation can finish simultaneously.
/// Retry only lock contention; ownership/configuration failures remain visible.
pub async fn finalize_when_idle(
    store: &Store,
    generation: Uuid,
    notice_dir: &Path,
    manager: Option<&dyn ServiceManager>,
) -> Result<bool> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match finalize(store, generation, notice_dir, manager, false) {
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::WouldBlock) =>
                {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                result => return result,
            }
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("Local cleanup is busy. Run cx compute unenroll again."))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute::{identity::Identity, state::State};
    use anyhow::bail;
    use std::cell::RefCell;

    struct Manager {
        actions: RefCell<Vec<&'static str>>,
        fail: bool,
    }

    impl ServiceManager for Manager {
        fn preflight(&self) -> Result<()> {
            Ok(())
        }
        fn install(&self) -> Result<()> {
            Ok(())
        }
        fn set_autostart(&self, enabled: bool) -> Result<()> {
            assert!(!enabled);
            self.actions.borrow_mut().push("disable");
            Ok(())
        }
        fn start(&self) -> Result<()> {
            Ok(())
        }
        fn stop(&self) -> Result<()> {
            panic!("must not wait for own stop job")
        }
        fn uninstall(&self) -> Result<()> {
            self.actions.borrow_mut().push("uninstall");
            if self.fail {
                bail!("fixture failure");
            }
            Ok(())
        }
        fn status(&self) -> Result<ServiceStatus> {
            Ok(ServiceStatus {
                manager: "fixture",
                installed: true,
                enabled: false,
                running: false,
            })
        }
    }

    #[test]
    fn cleanup_is_generation_fenced_resumable_and_not_an_ordinary_stop() {
        let temp = tempfile::tempdir().unwrap();
        let store = Store::open(&temp.path().join("state"), true).unwrap();
        let generation = Uuid::new_v4();
        let state = State {
            version: 1,
            generation,
            phase: Phase::Enrolled,
            endpoint: "https://example.com/".into(),
            allow_insecure_loopback: false,
            allow_insecure_http: false,
            managed: true,
            service: None,
            identity: Some(Identity::generate().unwrap()),
            machine_id: Some("abcdefgh".into()),
        };
        store.lock().unwrap().save(&state).unwrap();
        let mut manager = Manager {
            actions: RefCell::new(vec![]),
            fail: true,
        };
        assert!(!finalize(&store, generation, &store.dir, Some(&manager), false).unwrap());
        state::record_revocation(&store.dir, generation).unwrap();
        assert!(!finalize(&store, Uuid::new_v4(), &store.dir, Some(&manager), false).unwrap());
        assert!(finalize(&store, generation, &store.dir, Some(&manager), false).is_err());
        let pending = store.load().unwrap().unwrap();
        assert!(pending.identity.is_none());
        assert!(pending.machine_id.is_none());
        assert!(pending.phase == Phase::Retiring);
        manager.fail = false;
        assert!(finalize(&store, generation, &store.dir, Some(&manager), false).unwrap());
        assert!(store.load().unwrap().is_none());
        assert!(!finalize(&store, generation, &store.dir, Some(&manager), true).unwrap());
    }
}
