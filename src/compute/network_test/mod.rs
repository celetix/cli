//! Registration-scoped active test. Durable before launch, never run on a timer.
mod diagnostics;
pub mod install;
pub mod process;
pub mod report;

use super::{state, telemetry::store::Cache};
use anyhow::{Result, bail};
use report::{NetworkTest, Reason, Status};
use serde::{Deserialize, Serialize};
use tokio::{sync::watch, task::JoinHandle};

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Journal {
    machine_id: String,
    generation: uuid::Uuid,
    test: NetworkTest,
}

fn load(cache: &Cache) -> Result<Option<NetworkTest>> {
    state::Store::open(&cache.directory, false)?;
    let path = cache
        .directory
        .join(format!("network-test-{}.json", cache.generation));
    let bytes = match state::secure_read_limited(&path, true, 16_384) {
        Ok(bytes) => bytes,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let journal: Journal = serde_json::from_slice(&bytes)?;
    if journal.machine_id != cache.machine_id
        || journal.generation != cache.generation
        || !journal.test.valid()
    {
        bail!("Invalid network test journal.");
    }
    Ok(Some(journal.test))
}

fn save(cache: &Cache, test: &NetworkTest) -> Result<()> {
    state::Store::open(&cache.directory, false)?;
    let data = serde_json::to_vec(&Journal {
        machine_id: cache.machine_id.clone(),
        generation: cache.generation,
        test: test.clone(),
    })?;
    state::atomic_write(
        &cache.directory,
        &format!("network-test-{}.json", cache.generation),
        &data,
    )
}

fn prepare(cache: &Cache, remote: Option<NetworkTest>) -> (NetworkTest, bool) {
    if let Some(test) = remote.as_ref().filter(|t| t.status != Status::Running) {
        return (test.clone(), false);
    }
    let Ok(cached) = load(cache) else {
        let mut test = remote.unwrap_or_else(NetworkTest::initial);
        test.fail(Reason::CacheUnavailable);
        return (test, false);
    };
    let fresh = cached.is_none() && remote.is_none();
    let mut test = match (cached, remote) {
        (Some(local), Some(remote)) if local.follows(&remote) => local,
        (_, Some(remote)) => remote,
        (Some(local), None) => local,
        (None, None) => NetworkTest::initial(),
    };
    if !fresh && test.status == Status::Running {
        test.fail(Reason::Interrupted);
    }
    // Missing/corrupt state is never a reason to repeat already admitted traffic.
    if save(cache, &test).is_err() {
        if test.status == Status::Running {
            test.fail(Reason::CacheUnavailable);
        }
        return (test, false);
    }
    (test, fresh)
}

pub struct Task {
    sender: watch::Sender<NetworkTest>,
    task: Option<JoinHandle<()>>,
}

impl Task {
    pub fn start(cache: Cache, remote: Option<NetworkTest>) -> Self {
        let (mut test, run) = prepare(&cache, remote);
        diagnostics::event(
            test.run_id,
            if run { "prepared" } else { "restored" },
            serde_json::json!({
                "generation": cache.generation, "execute": run, "status": test.status, "reason": test.reason,
            }),
        );
        let (sender, _) = watch::channel(test.clone());
        let task = run.then(|| {
            let sender = sender.clone();
            tokio::spawn(async move {
                if let Err(reason) = process::run(&mut test, |test| {
                    sender.send_replace(test.clone());
                })
                .await
                {
                    test.fail(reason);
                }

                // A failed save leaves the pre-launch journal fenced. Core's
                // final snapshot recovers a committed result after restart.
                if save(&cache, &test).is_err() {
                    diagnostics::event(
                        test.run_id,
                        "cache_write_failed",
                        serde_json::json!({"retry": false}),
                    );
                }

                sender.send_replace(test);
            })
        });
        Self { sender, task }
    }

    pub fn subscribe(&self) -> watch::Receiver<NetworkTest> {
        self.sender.subscribe()
    }

    pub async fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache(directory: &std::path::Path) -> Cache {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        Cache {
            directory: directory.to_path_buf(),
            machine_id: "abcdefgh".into(),
            generation: uuid::Uuid::new_v4(),
        }
    }

    #[test]
    fn only_a_fresh_registration_can_launch_and_crashes_are_not_retried() {
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path());
        let (a, run) = prepare(&cache, None);
        assert!(run);
        let (b, run) = prepare(&cache, None);
        assert!(!run && b.run_id == a.run_id && b.reason == Some(Reason::Interrupted));
        let (_, run) = prepare(&cache, None);
        assert!(!run);
    }

    #[test]
    fn remote_final_result_prevents_rerun_even_without_a_local_journal() {
        let dir = tempfile::tempdir().unwrap();
        let mut remote = NetworkTest::initial();
        remote.fail(Reason::Timeout);
        let (value, run) = prepare(&cache(dir.path()), Some(remote.clone()));
        assert!(!run && value.same_report(&remote));
    }

    #[test]
    fn corrupted_and_wrong_scope_cache_fail_closed_without_launching() {
        let dir = tempfile::tempdir().unwrap();
        let cache = cache(dir.path());
        save(&cache, &NetworkTest::initial()).unwrap();
        let mut other = cache.clone();
        other.machine_id = "bcdefghj".into();
        assert!(!prepare(&other, None).1);
        state::atomic_write(
            dir.path(),
            &format!("network-test-{}.json", cache.generation),
            b"{}",
        )
        .unwrap();
        let (value, run) = prepare(&cache, None);
        assert!(!run && value.reason == Some(Reason::CacheUnavailable));
    }
}
