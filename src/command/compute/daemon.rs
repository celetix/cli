use super::delivery::Delivery;
use crate::compute::{
    client::{self, Admission, Failure, Session},
    ipc::{self, Snapshot},
    network_test::Task,
    protocol::{Incoming, Outgoing},
    service,
    state::{self, Phase, State, Store},
    telemetry::{Telemetry, store::Cache},
};
use crate::config;
use anyhow::{Result, bail};
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::watch,
    time::{Instant, MissedTickBehavior},
};
use uuid::Uuid;

#[allow(
    clippy::too_many_lines,
    reason = "Keep manual/managed entry checks and durable terminal cleanup ordered together"
)]
pub async fn run(args: crate::cli::DaemonArgs) -> Result<u8> {
    let managed = args.managed;
    let legacy_hook = args.generation.is_some();
    let (state, runtime, store_path) = if managed {
        let state = match service::load_identity(args.generation) {
            Ok(state) => state,
            Err(error) if !legacy_hook && rustix::process::geteuid().is_root() => {
                eprintln!("Service stopped: {}", crate::diagnostics::message(&error));
                return Ok(config::BLOCKED_EXIT);
            }
            Err(error) => return Err(error),
        };
        let runtime = service::runtime(&state).to_path_buf();
        (state, runtime, PathBuf::from(config::SYSTEM_STATE))
    } else {
        let directory = args
            .state_dir
            .unwrap_or_else(|| PathBuf::from(config::SYSTEM_STATE));
        let store = Store::open(&directory, false)?;
        let state = store
            .load()?
            .ok_or_else(|| anyhow::anyhow!("Machine is not registered. Run cx compute enroll."))?;
        let runtime = if state.managed {
            if store.dir != std::fs::canonicalize(config::SYSTEM_STATE)? {
                bail!("Use the original service state directory.");
            }
            service::runtime(&state).to_path_buf()
        } else {
            store.dir.clone()
        };
        (state, runtime, store.dir)
    };
    if state.phase == Phase::Retiring || state::revoked(&runtime, state.generation)? {
        if managed {
            if !legacy_hook {
                let store = Store::open(&store_path, false)?;
                let Some(_lease) = store.daemon_lease(state.generation)? else {
                    return Ok(config::BLOCKED_EXIT);
                };
                return Ok(finish_managed(&store, &state).await);
            }
            return Ok(config::REVOKED_EXIT);
        }
        let store = Store::open(&store_path, false)?;
        let backend = service::manager(&state)?;
        if state.managed {
            backend.stop()?;
        } // external recovery, never our own stop hook
        service::finalize(
            &store,
            state.generation,
            &runtime,
            if state.managed {
                Some(backend.as_ref())
            } else {
                None
            },
            false,
        )?;
        return Ok(0);
    }
    if state.phase != Phase::Enrolled {
        bail!("Registration is incomplete. Run cx compute enroll again.");
    }
    config::Network::from_env()?;
    if state.managed && !managed {
        // Foreground recovery reconciles retirement; it must not start a second
        // daemon alongside the managed service or bypass its lifecycle fences.
        if !rustix::process::geteuid().is_root() {
            bail!("Run as root to manage the service.");
        }
        if matches!(client::connect(&state, true).await?, Admission::Revoked) {
            let store = Store::open(&store_path, false)?;
            {
                let lock = store.lock()?;
                if let Some(mut current) = lock.load()?.filter(|s| s.generation == state.generation)
                {
                    current.retire();
                    lock.save(&current)?;
                }
            }
            let backend = service::manager(&state)?;
            backend.stop()?; // external CLI, not the service's own stop hook
            service::finalize(
                &store,
                state.generation,
                &runtime,
                Some(backend.as_ref()),
                false,
            )?;
            return Ok(0);
        }
        bail!("Start the installed Celetix service with your service manager.");
    }
    let store = Store::open(&store_path, false)?;
    let Some(_lease) = store.daemon_lease(state.generation)? else {
        eprintln!("{}", Failure::Connected);
        return Ok(config::BLOCKED_EXIT);
    };
    if !store.lock()?.load()?.is_some_and(|current| {
        current.generation == state.generation && current.phase == Phase::Enrolled
    }) {
        bail!("Registration changed during this operation. Run cx compute status.");
    }
    let mut collector = None;
    let mut network_test = None;
    let outcome = tokio::select! {
        result = supervise(&state, &runtime, &mut collector, &mut network_test, legacy_hook) => result,
        result = retirement(&store, state.generation), if !managed => result,
        () = shutdown_signal() => Ok(0),
    };
    if let Some(test) = &mut network_test {
        test.stop().await;
    }
    if let Some(worker) = &mut collector {
        worker.stop().await;
    }
    let outcome = outcome?;
    if outcome == config::REVOKED_EXIT && managed && !legacy_hook {
        return Ok(finish_managed(&store, &state).await);
    }
    if outcome == config::REVOKED_EXIT && !managed {
        let store = Store::open(&store_path, false)?;
        if service::finalize_when_idle(&store, state.generation, &runtime, None).await? {
            println!("Registration removed. Agent stopped.");
        } else {
            println!("Agent stopped. Registration has changed; run cx compute status.");
        }
        return Ok(0);
    }
    Ok(outcome)
}

// A modified service file must not turn terminal revocation into a restart loop.
// An explicit unenroll can resume cleanup from the Retiring journal.
async fn finish_managed(store: &Store, state: &State) -> u8 {
    match service::retire_daemon(store, state).await {
        Ok(_) => config::REVOKED_EXIT,
        Err(error) => {
            eprintln!(
                "Service removal incomplete: {}",
                crate::diagnostics::message(&error)
            );
            config::BLOCKED_EXIT
        }
    }
}

async fn retirement(store: &Store, generation: Uuid) -> Result<u8> {
    loop {
        tokio::time::sleep(Duration::from_millis(250)).await;
        match store.wait_lock().await?.load()? {
            Some(current)
                if current.generation == generation && current.phase == Phase::Enrolled => {}
            Some(current)
                if current.generation == generation && current.phase == Phase::Retiring =>
            {
                return Ok(config::REVOKED_EXIT);
            }
            _ => return Ok(0),
        }
    }
}

async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep connection admission and generation-owned worker lifecycle together"
)]
async fn supervise(
    state: &State,
    runtime: &Path,
    collector: &mut Option<Telemetry>,
    network_test: &mut Option<Task>,
    legacy_hook: bool,
) -> Result<u8> {
    let mut failures = 0_u32;
    let mut reconnect_until = None;
    // Keep one collector across reconnects. A kernel-stalled child must be
    // reaped before replacement, not abandoned on every socket failure.
    let mut local_status = None;
    let mut local_server = None;
    loop {
        let result = match client::connect(state, false).await {
            Ok(Admission::Revoked) => {
                persist_revocation(state, runtime, legacy_hook)?;
                return Ok(config::REVOKED_EXIT);
            }
            Ok(Admission::Connected(mut session)) => {
                if local_status.is_none() {
                    let initial = Snapshot {
                        generation: state.generation,
                        machine_id: session.machine_id.clone(),
                        pid: std::process::id(),
                        connected: false,
                        last_ack_unix_seconds: None,
                        profile_available: false,
                    };
                    let (status, receiver) = watch::channel(initial);
                    local_server = match ipc::Server::start(runtime, receiver).await {
                        Ok(server) => Some(server),
                        Err(error) => {
                            eprintln!(
                                "Local status unavailable: {}",
                                crate::diagnostics::message(&error)
                            );
                            None
                        }
                    };
                    local_status = Some(status);
                }
                if collector.is_none() {
                    *collector = Some(Telemetry::start(Some(Cache {
                        directory: runtime.to_path_buf(),
                        machine_id: session.machine_id.clone(),
                        generation: state.generation,
                    })));
                }
                if session.network_test_supported && network_test.is_none() {
                    *network_test = Some(Task::start(
                        Cache {
                            directory: runtime.to_path_buf(),
                            machine_id: session.machine_id.clone(),
                            generation: state.generation,
                        },
                        session.network_test.clone(),
                    ));
                }
                let worker = collector.as_mut().expect("collector initialized");
                let mut acknowledged = false;
                let status = local_status.as_ref().expect("status initialized");
                let test = if session.network_test_supported {
                    network_test.as_ref()
                } else {
                    None
                };
                let result =
                    run_session(&mut session, worker, status, &mut acknowledged, test).await;
                status.send_modify(|value| value.connected = false);
                if matches!(result, Ok(true)) {
                    persist_revocation(state, runtime, legacy_hook)?;
                }
                session.close().await;
                if acknowledged {
                    failures = 0;
                }
                if matches!(result, Ok(true)) {
                    return Ok(config::REVOKED_EXIT);
                }
                // A reconnect may encounter our previous socket's still-live lease.
                // Retry briefly without ever replacing it; a fresh process fails busy.
                reconnect_until = Some(Instant::now() + Duration::from_secs(35));
                result.map(|_| ())
            }
            Ok(Admission::Recovered) => Err(Failure::Protocol.into()),
            Err(error) => Err(error),
        };
        let Err(error) = result else {
            return Ok(0);
        };
        let delay = match error.downcast_ref::<Failure>() {
            Some(Failure::Connected)
                if reconnect_until.is_some_and(|until| Instant::now() < until) =>
            {
                Duration::from_secs(2)
            }
            Some(failure) if failure.blocks_connection() => {
                eprintln!("{error}");
                return Ok(config::BLOCKED_EXIT);
            }
            Some(Failure::RateLimited(delay)) => *delay,
            Some(failure) if failure.retryable() => {
                // The welcome itself may have been lost after a successful DB
                // claim. Allow its lease to expire without evicting any owner.
                if reconnect_until.is_none() {
                    reconnect_until = Some(Instant::now() + Duration::from_secs(35));
                }
                let ceiling = (1_u64 << failures.min(6)).min(60);
                let mut random = [0; 8];
                getrandom::fill(&mut random)
                    .map_err(|_| anyhow::anyhow!("OS entropy unavailable"))?;
                Duration::from_millis(500 + u64::from_le_bytes(random) % (ceiling * 1000))
            }
            _ => return Err(error),
        };
        failures = failures.saturating_add(1);
        eprintln!(
            "{} Reconnecting in {}s.",
            crate::diagnostics::message(&error),
            delay.as_secs()
        );
        // Keep the admitted daemon's status socket through reconnect/backoff.
        let _ = &local_server;
        tokio::time::sleep(delay).await;
    }
}

fn persist_revocation(state: &State, runtime: &Path, legacy_hook: bool) -> Result<()> {
    if let Err(error) = state::record_revocation(runtime, state.generation) {
        if legacy_hook {
            eprintln!(
                "Revocation receipt unavailable; deferring cleanup to the installed stop hook."
            );
            return Ok(());
        }
        if !state.managed {
            return Err(error);
        }
        // A confirmed remote revocation must survive even if the runtime path fails.
        let store = Store::open(Path::new(config::SYSTEM_STATE), false)?;
        let lock = store.lock()?;
        if let Some(mut current) = lock.load()?.filter(|s| s.generation == state.generation) {
            current.retire();
            lock.save(&current)?;
        }
    }
    Ok(())
}

async fn run_session(
    session: &mut Session,
    worker: &mut Telemetry,
    status: &watch::Sender<Snapshot>,
    acknowledged: &mut bool,
    network_test: Option<&Task>,
) -> Result<bool> {
    let mut ticker = tokio::time::interval(session.interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut deadline = Instant::now() + session.report_timeout;
    let mut pending: Option<String> = None;
    let mut snapshots = worker.subscribe();
    let mut delivery = Delivery::default();
    let mut network_updates = network_test.map(Task::subscribe);
    loop {
        let snapshot = worker.snapshot();
        let available = snapshot
            .profile
            .sections
            .values()
            .any(|section| section.last_good.is_some());
        status.send_if_modified(|value| {
            if value.profile_available == available {
                return false;
            }
            value.profile_available = available;
            true
        });
        let test = network_updates
            .as_ref()
            .map(|updates| updates.borrow().clone());
        let wake = delivery
            .flush(session, &snapshot, test.as_ref())
            .await?
            .unwrap_or(deadline);
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => return Err(Failure::Network.into()),
            _ = ticker.tick(), if pending.is_none() => {
                let id = Uuid::new_v4().to_string();
                session.send(&Outgoing::Heartbeat { id: &id }).await?;
                pending = Some(id);
            }
            response = session.recv() => match response? {
                Incoming::Revoked { .. } => return Ok(true),
                Incoming::ProfileAccepted { id, profile_revision, changed } => {
                    if profile_revision.parse::<u64>().is_err() { return Err(Failure::Protocol.into()); }
                    let _ = changed;
                    delivery.accept_profile(&id)?;
                }
                Incoming::MetricAccepted { id } => delivery.accept_metric(&id)?,
                Incoming::Ack { id } => {
                    if pending.as_deref() != Some(&id) { return Err(Failure::Protocol.into()); }
                    pending = None;
                    *acknowledged = true;
                    deadline = Instant::now() + session.report_timeout;
                    status.send_modify(|value| {
                        value.connected = true;
                        value.last_ack_unix_seconds = SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
                    });
                }
                _ => return Err(Failure::Protocol.into()),
            },
            () = async {
                if let Some(updates) = &mut network_updates { let _ = updates.changed().await; }
                else { std::future::pending::<()>().await; }
            } => {},
            changed = snapshots.changed() => {
                if changed.is_err() { return Err(Failure::Protocol.into()); }
            }
            () = tokio::time::sleep_until(wake) => {}
        }
    }
}
