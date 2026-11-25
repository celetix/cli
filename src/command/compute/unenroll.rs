use crate::compute::{
    client, service,
    state::{Phase, Store},
};
use crate::config;
use anyhow::{Context as _, Result, bail};
use std::{path::PathBuf, time::Duration};

/// Confirmed registrations require remote acknowledgement before local removal.
/// A durable Retiring journal permits cleanup retries without retaining the key.
pub async fn run(directory: Option<PathBuf>) -> Result<u8> {
    super::enroll_privilege::protect()?;
    if directory.is_none() && !rustix::process::geteuid().is_root() {
        return super::enroll_privilege::elevate_unenroll().await;
    }
    let directory = directory.unwrap_or_else(|| PathBuf::from(config::SYSTEM_STATE));
    match std::fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            println!("Machine is not registered.");
            return Ok(0);
        }
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let store = Store::open(&directory, false)?;
    let _operation = store.enrollment_lock()?;
    let Some(state) = store.wait_lock().await?.load()? else {
        println!("Machine is not registered.");
        return Ok(0);
    };
    if state.phase == Phase::Prepared {
        store.wait_lock().await?.discard_attempt(state.generation)?;
        println!("Unconfirmed registration attempt discarded.");
        return Ok(0);
    }
    if state.managed && store.dir != std::fs::canonicalize(config::SYSTEM_STATE)? {
        bail!("Use the original service state directory.");
    }
    if state.phase == Phase::Enrolled {
        client::unenroll(&state).await?;

        let lock = store.wait_lock().await?;
        if let Some(mut current) = lock.load()? {
            if current.generation != state.generation {
                bail!("Registration changed during this operation. Run cx compute status.");
            }
            current.retire();
            lock.save(&current)?;
        }
    }

    // Never hold state.lock across stop: service exit hooks use the same journal.
    let manager = state
        .managed
        .then(|| service::manager(&state))
        .transpose()?;
    if let Some(manager) = &manager {
        manager.set_autostart(false)?;
        manager.stop()?;
    }
    // Manual daemons observe Retiring even during an offline reconnect/backoff.
    // Wait for collectors/cache writers to stop before removing local state.
    let _lease = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(lease) = store.daemon_lease(state.generation)? {
                return Ok::<_, anyhow::Error>(lease);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .context("Agent is still stopping. Run cx compute unenroll again to finish cleanup.")??;
    let runtime = if state.managed {
        service::runtime(&state)
    } else {
        &store.dir
    };
    service::finalize_when_idle(&store, state.generation, runtime, manager.as_deref())
        .await
        .map_err(|error| {
            crate::diagnostics::context(
                error,
                "Registration removed, but local cleanup is incomplete",
            )
        })?;
    println!("Registration removed.");
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute::{identity::Identity, state::State};

    #[tokio::test]
    async fn old_attempt_is_discarded_and_retirement_can_resume_offline() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(&root.path().join("state"), true).unwrap();
        let mut state = State {
            version: 1,
            generation: uuid::Uuid::new_v4(),
            phase: Phase::Prepared,
            endpoint: "https://example.invalid/".into(),
            allow_insecure_loopback: false,
            allow_insecure_http: false,
            managed: false,
            service: None,
            identity: Some(Identity::generate().unwrap()),
            machine_id: None,
        };
        crate::compute::state::atomic_write(
            &store.dir,
            "state.json",
            &serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();
        assert_eq!(run(Some(store.dir.clone())).await.unwrap(), 0);
        assert!(store.load().unwrap().is_none());

        let lease = store.daemon_lease(state.generation).unwrap().unwrap();
        assert!(store.daemon_lease(state.generation).unwrap().is_none());
        assert!(store.daemon_lease(uuid::Uuid::new_v4()).unwrap().is_some());
        drop(lease);
        assert!(store.daemon_lease(state.generation).unwrap().is_some());

        state.retire();
        store.lock().unwrap().save(&state).unwrap();
        std::fs::write(store.dir.join("keep.txt"), b"not agent state").unwrap();
        let lock = store.lock().unwrap();
        let waiting = run(Some(store.dir.clone()));
        tokio::pin!(waiting);
        tokio::select! {
            _ = &mut waiting => panic!("unenroll must wait for the state writer"),
            () = tokio::time::sleep(Duration::from_millis(20)) => {},
        }
        drop(lock);
        assert_eq!(waiting.await.unwrap(), 0);
        assert!(store.load().unwrap().is_none());
        assert_eq!(
            std::fs::read(store.dir.join("keep.txt")).unwrap(),
            b"not agent state"
        );
        assert_eq!(run(Some(store.dir.clone())).await.unwrap(), 0);

        // The daemon's independent finalizer also tolerates this overlap.
        store.lock().unwrap().save(&state).unwrap();
        let lock = store.lock().unwrap();
        let finishing = service::finalize_when_idle(&store, state.generation, &store.dir, None);
        tokio::pin!(finishing);
        tokio::select! {
            _ = &mut finishing => panic!("finalizer must wait for the state writer"),
            () = tokio::time::sleep(Duration::from_millis(20)) => {},
        }
        drop(lock);
        assert!(finishing.await.unwrap());
    }
}
