//! Collection is independent of the WebSocket. One bounded, supervised child
//! per source; never recreate a stuck worker merely because Core reconnects.
use super::{
    collector::{
        protocol::{Request, Response},
        rates::Rates,
    },
    profile::Source,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, MissedTickBehavior},
};

pub mod store;
mod worker;

use store::{Cache, ProfileStore, Snapshot, now};
use worker::Worker;

pub struct Telemetry {
    receiver: watch::Receiver<Arc<Snapshot>>,
    shutdown: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl Telemetry {
    pub fn start(cache: Option<Cache>) -> Self {
        let mut store = ProfileStore::new(None);
        let cache_io = cache.and_then(|cache| match cache_thread(cache) {
            Ok(thread) => Some(thread),
            Err(error) => {
                eprintln!(
                    "Could not start the machine-details cache: {}. Reporting continues.",
                    crate::diagnostics::io_reason(&error)
                );
                None
            }
        });
        let (publisher, receiver) = watch::channel(Arc::new(store.snapshot.clone()));
        let (shutdown, stopping) = watch::channel(false);
        let (results, mut updates) = mpsc::channel(32);
        let mut tasks = JoinSet::new();
        for source in Source::COLLECTED {
            tasks.spawn(supervise_source(source, results.clone(), stopping.clone()));
        }
        drop(results);
        let task = tokio::spawn(async move {
            let cache = if let Some((sender, loaded)) = cache_io {
                if let Ok(Ok(restored)) = tokio::time::timeout(Duration::from_secs(3), loaded).await
                {
                    store = restored;
                    publisher.send_replace(Arc::new(store.snapshot.clone()));
                }
                Some(sender)
            } else {
                None
            };
            let mut last_saved = Instant::now() - Duration::from_secs(10);
            let mut dirty = false;
            while let Some((source, response, time)) = updates.recv().await {
                dirty |= store.apply(source, response, time);
                publisher.send_replace(Arc::new(store.snapshot.clone()));
                if dirty
                    && last_saved.elapsed() >= Duration::from_secs(5)
                    && cache
                        .as_ref()
                        .is_none_or(|sender| sender.try_send(store.snapshot.clone()).is_ok())
                {
                    dirty = false;
                    last_saved = Instant::now();
                }
            }
            while tasks.join_next().await.is_some() {}
            if dirty && let Some(cache) = cache {
                let _ = cache.try_send(store.snapshot);
            }
        });
        Self {
            receiver,
            shutdown,
            task: Some(task),
        }
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.receiver.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<Arc<Snapshot>> {
        self.receiver.clone()
    }

    pub async fn stop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Telemetry {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

// A single bounded native thread isolates optional cache I/O. A stalled disk
// cannot hold the socket, collectors, key retirement or Tokio runtime shutdown.
// Cache writes are best-effort; identity persistence retains its existing fsync
// and transaction rules. Never start replacement cache threads on reconnect.
fn cache_thread(
    cache: Cache,
) -> std::io::Result<(
    std::sync::mpsc::SyncSender<Snapshot>,
    tokio::sync::oneshot::Receiver<ProfileStore>,
)> {
    let (sender, receiver) = std::sync::mpsc::sync_channel::<Snapshot>(1);
    let (loaded, load) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("profile-cache".into())
        .spawn(move || {
            let _ = loaded.send(ProfileStore::new(Some(&cache)));
            while let Ok(snapshot) = receiver.recv() {
                if let Err(error) = cache.save(&snapshot) {
                    eprintln!(
                        "Could not save machine details locally: {} Reporting continues.",
                        crate::diagnostics::message(&error)
                    );
                }
            }
        })?;
    Ok((sender, load))
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep ordered source scheduling and reap-before-replace fences together"
)]
async fn supervise_source(
    source: Source,
    results: mpsc::Sender<(Source, Response, u64)>,
    mut stopping: watch::Receiver<bool>,
) {
    let mut worker: Option<Worker> = None;
    let mut failed = false;
    let mut attempts = 0_u32;
    let mut retry_at = Instant::now();
    let mut next_profile = Instant::now();
    let mut id = 0_u64;
    let mut rates = Rates::default();
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = stopping.changed() => break,
            _ = tick.tick() => {}
        }
        if *stopping.borrow() {
            break;
        }
        if failed && worker.as_mut().is_some_and(Worker::exited) {
            worker = None;
        }
        if failed && worker.is_some() {
            continue;
        } // Never replace an unreaped child.
        if worker.is_none() {
            if Instant::now() < retry_at {
                continue;
            }
            if let Ok(value) = Worker::spawn(source) {
                worker = Some(value);
                if failed {
                    next_profile = Instant::now();
                }
                failed = false;
            } else {
                let response = Request::Profile { id }.unavailable("worker_start_failed");
                if results.send((source, response, now())).await.is_err() {
                    break;
                }
                retry_at = Instant::now() + Duration::from_secs(30);
                continue;
            }
        }
        let profile_due = Instant::now() >= next_profile;
        for profile in [true, false] {
            if profile && !profile_due {
                continue;
            }
            id = id.wrapping_add(1);
            let request = if profile {
                Request::Profile { id }
            } else {
                Request::Observe { id }
            };
            let current = worker.as_mut().expect("worker initialized");
            let response = tokio::select! {
                biased;
                _ = stopping.changed() => { current.stop().await; return; },
                response = current.request(request) => response,
            };
            let mut response = if let Ok(response) = response {
                response
            } else {
                failed = true;
                attempts = attempts.saturating_add(1);
                retry_at =
                    Instant::now() + Duration::from_secs((10_u64 << attempts.min(5)).min(300));
                request.unavailable("worker_failed_or_timed_out")
            };
            if let Response::Observation { result, .. } = &mut response {
                if let Some(data) = &mut result.data {
                    rates.apply(source, data, std::time::Instant::now());
                } else {
                    rates = Rates::default();
                }
            }
            tokio::select! {
                _ = stopping.changed() => { current.stop().await; return; },
                result = results.send((source, response, now())) => { if result.is_err() { current.stop().await; return; } }
            }
            if failed {
                break;
            }
        }
        if !failed {
            attempts = 0;
        }
        if profile_due {
            next_profile = Instant::now() + Duration::from_mins(1);
            if source == Source::Storage && !failed {
                // One LVM fullreport per process, without discarding rate baselines.
                let current = worker.as_mut().expect("worker initialized");
                current.stop().await;
                if current.exited() {
                    worker = None;
                } else {
                    failed = true;
                    retry_at = Instant::now() + Duration::from_secs(10);
                }
            }
        }
    }
    if let Some(mut worker) = worker {
        worker.stop().await;
    }
}

/// Read-only diagnostics use the exact production workers, without registration,
/// network access, service installation or special test-environment collectors.
pub async fn inspect() -> Snapshot {
    let mut tasks = JoinSet::new();
    for source in Source::COLLECTED {
        tasks.spawn(async move {
            let Ok(mut worker) = Worker::spawn(source) else {
                return (
                    source,
                    vec![Request::Profile { id: 1 }.unavailable("worker_start_failed")],
                );
            };
            let mut reports = Vec::new();
            for request in [Request::Profile { id: 1 }, Request::Observe { id: 2 }] {
                if let Ok(response) = worker.request(request).await {
                    reports.push(response);
                } else {
                    reports.push(request.unavailable("worker_failed_or_timed_out"));
                    break;
                }
            }
            worker.stop().await;
            (source, reports)
        });
    }
    let mut store = ProfileStore::new(None);
    while let Some(result) = tasks.join_next().await {
        if let Ok((source, reports)) = result {
            for report in reports {
                store.apply(source, report, now());
            }
        }
    }
    store.snapshot
}
