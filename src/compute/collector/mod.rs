use super::{
    observation::Measurement,
    profile::{Collection, ProfileData, Source},
};
use anyhow::{Result, bail};
use std::io::{BufRead as _, Write as _};

mod bmc;
mod cgroup;
pub mod cpu;
mod filesystems;
pub mod linux;
pub mod memory;
mod memory_topology;
pub mod network;
pub mod pci;
pub mod platform;
mod pressure;
pub mod protocol;
pub mod rates;
mod runtime;
pub mod sensors;
pub mod storage;
mod storage_graph;
mod storage_native;
pub mod vendor;

#[cfg(test)]
mod expansion_tests;
#[cfg(test)]
mod tests;

pub trait Collector {
    type Profile: Into<ProfileData>;
    type Observation: Into<Vec<Measurement>>;

    fn source(&self) -> Source;

    fn collect_profile(&mut self) -> Collection<Self::Profile>;

    fn observe(&mut self) -> Collection<Self::Observation>;
}

struct LinuxCollector {
    source: Source,
    linux: linux::Linux,
    native: Option<celetix_probe::ReadOnlyProcess>,
}

impl Collector for LinuxCollector {
    type Profile = ProfileData;
    type Observation = Vec<Measurement>;

    fn source(&self) -> Source {
        self.source
    }

    fn collect_profile(&mut self) -> Collection<ProfileData> {
        if !Source::COLLECTED.contains(&self.source) {
            return Collection::unavailable("collector_not_implemented");
        }
        if !cfg!(target_os = "linux") {
            return Collection::unsupported();
        }
        let linux = &mut self.linux;
        linux.issues.clear();
        if vendor::selection::vendor(self.source).is_some()
            && let Err(result) = vendor::selection::select(linux, self.source)
        {
            return result;
        }
        match self.source {
            Source::Platform => platform::profile(linux).map(ProfileData::Platform),
            Source::Cpu => cpu::profile(linux).map(ProfileData::Cpu),
            Source::Memory => memory::profile(linux).map(ProfileData::Memory),
            Source::Pci => pci::profile(linux).map(ProfileData::Pci),
            Source::Storage => {
                let collected = storage::profile(linux);
                linux.issues = collected.issues;
                let mut devices = collected.data.unwrap_or_default();
                if let Some(native) = &self.native {
                    storage_native::profile(linux, native, &mut devices);
                } else {
                    linux.issue("native", "sandbox_unavailable");
                }
                let report = storage_graph::report(linux, devices);
                if !report.valid() {
                    return Collection::unavailable("invalid_or_oversized_storage_graph");
                }
                linux.finish(ProfileData::StorageGraph(report))
            }
            Source::Network => {
                let collected = network::profile(linux);
                linux.issues = collected.issues;
                let mut devices = collected.data.unwrap_or_default();
                if let Some(native) = &self.native {
                    network::native_profile(linux, native, &mut devices);
                } else {
                    linux.issue("ethtool", "sandbox_unavailable");
                }
                linux.finish(ProfileData::Network(devices))
            }
            Source::Sensors => {
                let collected = sensors::profile(linux);
                linux.issues = collected.issues;
                let mut devices = collected.data.unwrap_or_default();
                if let Some(native) = &self.native {
                    bmc::profile(linux, native, &mut devices);
                } else {
                    linux.issue("bmc", "sandbox_unavailable");
                }
                linux.finish(ProfileData::Sensors(devices))
            }
            Source::Amd => vendor::amd::profile(linux),
            Source::Tenstorrent => vendor::tenstorrent::profile(linux),
            Source::Furiosa => vendor::furiosa::profile(linux),
            Source::Runtime => runtime::profile(linux),
            Source::Nvidia => Collection::unavailable("sandbox_unavailable"),
            Source::NvidiaSwitch
            | Source::NvidiaFabric
            | Source::Intel
            | Source::Rebellions
            | Source::Apple => Collection::unavailable("collector_not_implemented"),
        }
    }

    fn observe(&mut self) -> Collection<Vec<Measurement>> {
        if !Source::COLLECTED.contains(&self.source) {
            return Collection::unavailable("collector_not_implemented");
        }
        if !cfg!(target_os = "linux") {
            return Collection::unsupported();
        }
        let linux = &mut self.linux;
        linux.issues.clear();
        if vendor::selection::vendor(self.source).is_some()
            && let Err(result) = vendor::selection::select(linux, self.source)
        {
            return result;
        }
        match self.source {
            Source::Cpu => cpu::observe(linux),
            Source::Memory => memory::observe(linux),
            Source::Pci => pci::observe(linux),
            Source::Storage => {
                let collected = storage::observe(linux);
                linux.issues = collected.issues;
                let mut readings = collected.data.unwrap_or_default();
                if let Some(native) = &self.native {
                    storage_native::observe(linux, native, &mut readings);
                } else {
                    linux.issue("native", "sandbox_unavailable");
                }
                linux.finish(readings)
            }
            Source::Network => network::observe(linux),
            Source::Sensors => {
                let collected = sensors::observe(linux);
                linux.issues = collected.issues;
                let mut readings = collected.data.unwrap_or_default();
                if let Some(native) = &self.native {
                    bmc::observe(linux, native, &mut readings);
                } else {
                    linux.issue("bmc", "sandbox_unavailable");
                }
                linux.finish(readings)
            }
            Source::Amd => vendor::amd::observe(linux),
            Source::Tenstorrent => vendor::tenstorrent::observe(linux),
            Source::Furiosa => vendor::furiosa::observe(linux),
            Source::Nvidia => Collection::unavailable("sandbox_unavailable"),
            _ => Collection::unsupported(),
        }
    }
}

pub fn run(source: Source) -> Result<()> {
    // Static dispatch keeps native SDK handles inside their worker, without
    // Send/Sync requirements or a dynamic plugin ABI.
    // Install before any SDK is initialized, including NVML: a getter library
    // must not launch a hidden utility. Pure sysfs/proc readers can still run
    // without this policy, but native SDKs fail closed.
    let native = celetix_probe::ReadOnlyProcess::enter().ok();
    match source {
        Source::Nvidia if native.is_some() => {
            // Keep handles/events alive, but do not initialize a vendor SDK
            // before discovering a matching device. Failed initialization can retry.
            let nvml = std::cell::OnceCell::new();
            run_collector(vendor::nvidia::NvidiaCollector::new(&nvml))
        }
        source => run_collector(LinuxCollector {
            source,
            linux: linux::Linux::default(),
            native,
        }),
    }
}

fn run_collector<C: Collector>(mut collector: C) -> Result<()> {
    let input = std::io::stdin();
    let mut input = input.lock();
    loop {
        let mut bytes = Vec::new();
        loop {
            let chunk = input.fill_buf()?;
            if chunk.is_empty() {
                if bytes.is_empty() {
                    return Ok(());
                }
                bail!("truncated collector request");
            }
            let take = chunk
                .iter()
                .position(|b| *b == b'\n')
                .map_or(chunk.len(), |n| n + 1);
            if bytes.len() + take > protocol::MAX_REQUEST {
                bail!("collector request exceeds limit");
            }
            let done = chunk[take - 1] == b'\n';
            bytes.extend_from_slice(&chunk[..take]);
            input.consume(take);
            if done {
                break;
            }
        }
        let request: protocol::Request = serde_json::from_slice(&bytes)?;
        let response = match request {
            protocol::Request::Profile { id } => protocol::Response::Profile {
                id,
                result: collector.collect_profile().map(Into::into),
            },
            protocol::Request::Observe { id } => protocol::Response::Observation {
                id,
                result: collector.observe().map(Into::into),
            },
        };
        if let protocol::Response::Profile { result, .. } = &response
            && result
                .data
                .as_ref()
                .is_some_and(|data| !data.accepts(collector.source()))
        {
            bail!("collector returned another source's profile");
        }
        let bytes = serde_json::to_vec(&response)?;
        if bytes.len() > protocol::MAX_RESPONSE {
            bail!("collector response exceeds limit");
        }
        let mut output = std::io::stdout().lock();
        output.write_all(&bytes)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
}
