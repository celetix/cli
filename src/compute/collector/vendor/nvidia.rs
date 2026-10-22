//! Read-only NVML adapter. The parent process owns deadlines and termination.
use crate::compute::{
    collector::{
        Collector,
        linux::{Linux, pci_address},
    },
    observation::Measurement,
    profile::{Collection, Device, Issue, LegacyDeviceLink, ProfileData, Quantity, Source},
};
use nvml_wrapper::{
    EventSet, Nvml,
    enum_wrappers::device::{
        Clock, EccCounter, MemoryError, P2pCapabilitiesIndex, PcieUtilCounter, TemperatureSensor,
    },
    enums::event::XidError,
    error::NvmlError,
};

pub struct NvidiaCollector<'nvml> {
    nvml: &'nvml std::cell::OnceCell<Nvml>,
    linux: Linux,
    events: std::collections::BTreeMap<String, EventSet<'nvml>>,
    last_xids: std::collections::BTreeMap<String, (u64, u64)>,
}

pub fn initialize() -> Result<Nvml, NvmlError> {
    // PCI selection precedes this call; require the driver to be loaded too.
    if !std::path::Path::new("/sys/module/nvidia").is_dir() {
        return Err(NvmlError::DriverNotLoaded);
    }

    // Normal initialization permits GPU attachment for read-only queries.
    // NO_ATTACH can return zero devices even when PCI and the driver see a GPU.
    Nvml::init()
}

fn validate_count(count: u32, pci_count: usize) -> Result<Vec<Issue>, &'static str> {
    if count > 1024 {
        return Err("device_enumeration_failed");
    }
    if count == 0 && pci_count > 0 {
        return Err("pci_device_not_visible_to_nvml");
    }
    Ok(if (count as usize) < pci_count {
        vec![Issue {
            field: "devices".into(),
            code: "pci_device_not_visible_to_nvml".into(),
        }]
    } else {
        vec![]
    })
}

fn field<T>(result: Result<T, NvmlError>, key: &str, issues: &mut Vec<Issue>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            if issues.len() < 128 {
                let code = match error {
                    NvmlError::NotSupported => "unsupported",
                    NvmlError::NoPermission => "permission_denied",
                    NvmlError::GpuLost => "device_lost",
                    _ => "nvml_unavailable",
                };
                issues.push(Issue {
                    field: key.into(),
                    code: code.into(),
                });
            }
            None
        }
    }
}

fn partition_details(
    nvml: &Nvml,
    device: &nvml_wrapper::Device<'_>,
    index: u32,
    count: u32,
    issues: &mut Vec<Issue>,
) -> std::collections::BTreeMap<String, String> {
    let mut details = std::collections::BTreeMap::new();
    #[cfg(target_os = "linux")]
    if let Some(mode) = field(device.virtualization_mode(), "virtualizationMode", issues) {
        details.insert("virtualizationMode".into(), format!("{mode:?}"));
    }
    if let Some(mode) = field(device.vgpu_host_mode(), "vgpuHostMode", issues) {
        details.insert("vgpuHostMode".into(), format!("{mode:?}"));
    }
    #[cfg(target_os = "linux")]
    if let Some(instances) = field(device.active_vgpus(), "activeVgpus", issues) {
        // Count only: VM identities and process IDs are not telemetry authority.
        details.insert("activeVgpuCount".into(), instances.len().to_string());
    }
    if device.mig_mode().is_ok_and(|mode| mode.current == 1)
        && let Some(maximum) = field(device.mig_device_count(), "migSlots", issues)
    {
        if maximum > 16 {
            issues.push(Issue {
                field: "migDevices".into(),
                code: "node_limit".into(),
            });
        }
        for slot in 0..maximum.min(16) {
            // Empty MIG slots return NotFound, not a partial enumeration error.
            let child = match device.mig_device_by_index(slot) {
                Err(NvmlError::NotFound) => continue,
                value => field(value, "migDevice", issues),
            };
            let Some(child) = child else {
                continue;
            };
            if let Some(uuid) = field(child.uuid(), "migUuid", issues) {
                details.insert(format!("mig{slot}Uuid"), uuid);
            }
            if let Some(memory) = field(child.memory_info(), "migMemory", issues) {
                details.insert(
                    format!("mig{slot}ReportedMemoryBytes"),
                    memory.total.to_string(),
                );
            }
        }
    }
    if count > 16 {
        issues.push(Issue {
            field: "p2p".into(),
            code: "peer_limit".into(),
        });
    }
    for peer in 0..count.min(16) {
        if peer == index {
            continue;
        }
        let Some(other) = field(nvml.device_by_index(peer), "p2pPeer", issues) else {
            continue;
        };
        let Some(uuid) = field(other.uuid(), "p2pPeerUuid", issues) else {
            continue;
        };
        for (name, capability) in [
            ("Read", P2pCapabilitiesIndex::Read),
            ("Write", P2pCapabilitiesIndex::Write),
            ("Atomics", P2pCapabilitiesIndex::Atomics),
            ("NvLink", P2pCapabilitiesIndex::NvLink),
        ] {
            if let Some(status) = field(device.p2p_status(&other, capability), "p2p", issues) {
                details.insert(format!("peer{peer}{name}"), format!("{uuid}:{status:?}"));
            }
        }
    }
    details
}

fn read_links(device: &nvml_wrapper::Device<'_>) -> Vec<LegacyDeviceLink> {
    // Read-only getters within this SDK's link bound; never program counters.
    (0..18)
        .filter_map(|index| {
            let link = device.link_wrapper_for(index);
            let active = link.is_active().ok()?;
            Some(LegacyDeviceLink {
                index,
                active: Some(active),
                version: link.version().ok(),
                remote_pci_address: if active {
                    link.remote_pci_info()
                        .ok()
                        .and_then(|p| pci_address(&p.bus_id))
                } else {
                    None
                },
            })
        })
        .collect()
}

fn additional_metrics(
    device: &nvml_wrapper::Device<'_>,
    metric: &mut Measurement,
    issues: &mut Vec<Issue>,
) {
    metric.quantity(
        "throttleReasonBits",
        field(
            device.current_throttle_reasons_strict(),
            "throttleReasons",
            issues,
        )
        .map(|value| value.bits()),
    );
    metric.counter(
        "pcieReplayErrors",
        field(device.pcie_replay_counter(), "pcieReplay", issues).map(u64::from),
    );
    for (key, counter) in [
        ("pcieTxKBPerSecond", PcieUtilCounter::Send),
        ("pcieRxKBPerSecond", PcieUtilCounter::Receive),
    ] {
        // Preserve NVML's reported KB/s unit; this is not Internet throughput.
        metric.quantity(
            key,
            field(device.pcie_throughput(counter), key, issues).map(u64::from),
        );
    }
    for (key, error, counter) in [
        (
            "eccCorrectedVolatile",
            MemoryError::Corrected,
            EccCounter::Volatile,
        ),
        (
            "eccUncorrectedVolatile",
            MemoryError::Uncorrected,
            EccCounter::Volatile,
        ),
        (
            "eccCorrectedAggregate",
            MemoryError::Corrected,
            EccCounter::Aggregate,
        ),
        (
            "eccUncorrectedAggregate",
            MemoryError::Uncorrected,
            EccCounter::Aggregate,
        ),
    ] {
        metric.counter(
            key,
            field(device.total_ecc_errors(error, counter), key, issues),
        );
    }
    if let Some(count) = field(device.num_fans(), "fans", issues) {
        if count > 64 {
            if issues.len() < 128 {
                issues.push(Issue {
                    field: "fans".into(),
                    code: "source_exceeds_limit".into(),
                });
            }
        } else {
            for index in 0..count {
                let key = format!("fan{index}Percent");
                metric.gauge(
                    &key,
                    field(device.fan_speed(index), &key, issues).map(f64::from),
                );
            }
        }
    }
    metric.flag(
        "displayActive",
        field(device.is_display_active(), "displayActive", issues),
    );
}

impl<'nvml> NvidiaCollector<'nvml> {
    pub fn new(nvml: &'nvml std::cell::OnceCell<Nvml>) -> Self {
        Self {
            nvml,
            linux: Linux::default(),
            events: std::collections::BTreeMap::new(),
            last_xids: std::collections::BTreeMap::new(),
        }
    }

    fn prepare<T>(&mut self) -> Result<(&'nvml Nvml, u32, Vec<Issue>), Collection<T>> {
        self.linux.issues.clear();
        let pci = super::selection::select(&mut self.linux, Source::Nvidia)?;
        if self.nvml.get().is_none() {
            let nvml = initialize().map_err(|error| {
                Collection::unavailable(match error {
                    NvmlError::DriverNotLoaded => "driver_not_loaded",
                    NvmlError::NoPermission => "permission_denied",
                    _ => "nvml_initialization_failed",
                })
            })?;
            let _ = self.nvml.set(nvml);
        }
        let nvml = self.nvml.get().expect("NVML initialized");
        let count = nvml
            .device_count()
            .map_err(|_| Collection::unavailable("device_enumeration_failed"))?;
        let issues = validate_count(count, pci.len()).map_err(Collection::unavailable)?;
        Ok((nvml, count, issues))
    }

    fn register_xid(
        &mut self,
        device: &nvml_wrapper::Device<'nvml>,
        uuid: &str,
        issues: &mut Vec<Issue>,
    ) {
        #[cfg(target_os = "linux")]
        {
            if self.events.contains_key(uuid) {
                return;
            }
            if self.events.len() >= 1024 {
                if issues.len() < 128 {
                    issues.push(Issue {
                        field: "xidEvents".into(),
                        code: "node_limit".into(),
                    });
                }
                return;
            }
            let result = self
                .nvml
                .get()
                .expect("NVML initialized")
                .create_event_set()
                .and_then(|set| {
                    device
                        .register_events(
                            nvml_wrapper::bitmasks::event::EventTypes::CRITICAL_XID_ERROR,
                            set,
                        )
                        .map_err(|error| error.error)
                });
            if let Some(set) = field(result, "xidEvents", issues) {
                self.events.insert(uuid.into(), set);
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (self, device, uuid, issues);
    }

    fn xid(&mut self, uuid: &str, metric: &mut Measurement, issues: &mut Vec<Issue>) {
        let Some(set) = self.events.get(uuid) else {
            return;
        };
        // One nonblocking poll per device per observation. NVML returns the
        // latest Xid, not a lossless event history or a trustworthy event count.
        match set.wait(0) {
            Ok(event) => {
                if event.device.uuid().is_ok_and(|id| id == uuid)
                    && let Some(value) = event.event_data
                {
                    let code = match value {
                        XidError::Value(code) => code,
                        XidError::Unknown => 999,
                    };
                    self.last_xids
                        .insert(uuid.into(), (code, crate::compute::telemetry::store::now()));
                }
            }
            Err(NvmlError::Timeout) => {}
            Err(error) => {
                field::<()>(Err(error), "xidEvents", issues);
            }
        }
        if let Some(&(code, received)) = self.last_xids.get(uuid) {
            metric.quantity("lastXidCode", Some(code));
            metric.quantity("lastXidReceivedAt", Some(received));
        }
    }
}

impl Collector for NvidiaCollector<'_> {
    type Profile = ProfileData;
    type Observation = Vec<Measurement>;

    fn source(&self) -> Source {
        Source::Nvidia
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep independent NVML fields and enumeration completeness in one mapping"
    )]
    fn collect_profile(&mut self) -> Collection<ProfileData> {
        let (nvml, count, mut issues) = match self.prepare() {
            Ok(value) => value,
            Err(result) => return result,
        };
        let driver = field(nvml.sys_driver_version(), "driverVersion", &mut issues);
        let mut devices = Vec::new();
        for index in 0..count {
            let Some(device) = field(
                nvml.device_by_index(index),
                &format!("device/{index}"),
                &mut issues,
            ) else {
                continue;
            };
            let Some(uuid) = field(device.uuid(), "uuid", &mut issues) else {
                continue;
            };
            let issue_start = issues.len();
            self.register_xid(&device, &uuid, &mut issues);
            let ecc = field(device.is_ecc_enabled(), "ecc", &mut issues);
            let mig = field(device.mig_mode(), "mig", &mut issues);
            let limits = field(
                device.power_management_limit_constraints(),
                "powerLimits",
                &mut issues,
            );
            let profile = Device {
                id: uuid,
                identity_kind: "vendorUuid".into(),
                vendor: "nvidia".into(),
                name: field(device.name(), "name", &mut issues),
                pci_address: field(device.pci_info(), "pci", &mut issues)
                    .and_then(|p| pci_address(&p.bus_id)),
                architecture: field(device.architecture(), "architecture", &mut issues)
                    .map(|v| format!("{v:?}")),
                driver_version: driver.clone(),
                firmware_version: field(device.gsp_firmware_version(), "gspFirmware", &mut issues),
                vbios_version: field(device.vbios_version(), "vbios", &mut issues),
                board_part_number: field(
                    device.board_part_number(),
                    "boardPartNumber",
                    &mut issues,
                ),
                reported_memory_bytes: field(device.memory_info(), "memory", &mut issues)
                    .map(|v| Quantity(v.total)),
                // NVML total is driver-visible capacity, not physical backing proof.
                memory_kind: "driverReported".into(),
                memory_relationship: "unresolved".into(),
                compute_capability: field(
                    device.cuda_compute_capability(),
                    "computeCapability",
                    &mut issues,
                )
                .map(|v| format!("{}.{}", v.major, v.minor)),
                compute_units: field(device.num_cores(), "cudaCores", &mut issues),
                compute_unit_kind: Some("cudaCore".into()),
                memory_bus_bits: field(device.memory_bus_width(), "memoryBusWidth", &mut issues),
                maximum_graphics_mhz: field(
                    device.max_clock_info(Clock::Graphics),
                    "maximumGraphicsClock",
                    &mut issues,
                ),
                maximum_memory_mhz: field(
                    device.max_clock_info(Clock::Memory),
                    "maximumMemoryClock",
                    &mut issues,
                ),
                default_power_mw: field(
                    device.power_management_limit_default(),
                    "defaultPower",
                    &mut issues,
                )
                .map(|v| Quantity(u64::from(v))),
                minimum_power_mw: limits.as_ref().map(|v| Quantity(u64::from(v.min_limit))),
                maximum_power_mw: limits.as_ref().map(|v| Quantity(u64::from(v.max_limit))),
                ecc_current: ecc.as_ref().map(|v| v.currently_enabled),
                ecc_pending: ecc.map(|v| v.pending_enabled),
                mig_current: mig.as_ref().map(|v| v.current == 1),
                mig_pending: mig.map(|v| v.pending == 1),
                display_active: field(device.is_display_active(), "displayActive", &mut issues),
                multi_gpu_board: field(device.is_multi_gpu_board(), "multiGpuBoard", &mut issues),
                board_id: field(device.board_id(), "boardId", &mut issues),
                legacy_links: read_links(&device),
                details: partition_details(nvml, &device, index, count, &mut issues),
                ..Device::default()
            };
            if profile.legacy_links.is_empty() {
                issues.push(Issue {
                    field: "links".into(),
                    code: "not_exposed_by_nvml".into(),
                });
            }
            for issue in &mut issues[issue_start..] {
                issue.field = format!("{}/{}", profile.id, issue.field);
            }
            issues.truncate(128);
            devices.push(profile);
        }
        if devices.len() != usize::try_from(count).unwrap_or(usize::MAX) {
            issues.truncate(127);
            issues.push(Issue {
                field: "devices".into(),
                code: "partial_enumeration".into(),
            });
        }
        if devices.len() == count as usize {
            self.events
                .retain(|id, _| devices.iter().any(|device| device.id == *id));
            self.last_xids
                .retain(|id, _| devices.iter().any(|device| device.id == *id));
        }
        devices.sort_by(|a, b| a.id.cmp(&b.id));
        Collection::collected(ProfileData::Accelerators(devices), issues)
    }

    fn observe(&mut self) -> Collection<Vec<Measurement>> {
        let (nvml, count, mut issues) = match self.prepare() {
            Ok(value) => value,
            Err(result) => return result,
        };
        let mut result = Vec::new();
        for index in 0..count {
            let Some(device) = field(nvml.device_by_index(index), "device", &mut issues) else {
                continue;
            };
            let Some(uuid) = field(device.uuid(), "uuid", &mut issues) else {
                continue;
            };
            let issue_start = issues.len();
            let mut metric = Measurement::new(&uuid);
            self.register_xid(&device, &uuid, &mut issues);
            self.xid(&uuid, &mut metric, &mut issues);
            if let Some(utilization) = field(device.utilization_rates(), "utilization", &mut issues)
            {
                if utilization.gpu <= 100 {
                    metric.gauge("gpuPercent", Some(f64::from(utilization.gpu)));
                }
                if utilization.memory <= 100 {
                    metric.gauge("memoryBusyPercent", Some(f64::from(utilization.memory)));
                }
            }
            if let Some(memory) = field(device.memory_info(), "memory", &mut issues) {
                metric.quantity("memoryUsedBytes", Some(memory.used));
                metric.quantity("memoryFreeBytes", Some(memory.free));
            }
            metric.gauge(
                "temperatureCelsius",
                field(
                    device.temperature(TemperatureSensor::Gpu),
                    "temperature",
                    &mut issues,
                )
                .map(f64::from),
            );
            metric.quantity(
                "powerMilliwatts",
                field(device.power_usage(), "power", &mut issues).map(u64::from),
            );
            metric.quantity(
                "powerLimitMilliwatts",
                field(device.power_management_limit(), "powerLimit", &mut issues).map(u64::from),
            );
            metric.quantity(
                "graphicsClockMhz",
                field(
                    device.clock_info(Clock::Graphics),
                    "graphicsClock",
                    &mut issues,
                )
                .map(u64::from),
            );
            metric.quantity(
                "memoryClockMhz",
                field(device.clock_info(Clock::Memory), "memoryClock", &mut issues).map(u64::from),
            );
            metric.counter(
                "energyMillijoules",
                field(device.total_energy_consumption(), "energy", &mut issues),
            );
            additional_metrics(&device, &mut metric, &mut issues);
            for issue in &mut issues[issue_start..] {
                issue.field = format!("{}/{}", metric.id, issue.field);
            }
            result.push(metric);
        }
        Collection::collected(result, issues)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute::profile::Quality;

    #[test]
    fn pci_present_but_nvml_empty_or_incomplete_is_not_successful_enumeration() {
        assert_eq!(validate_count(0, 1), Err("pci_device_not_visible_to_nvml"));
        assert_eq!(
            validate_count(1, 2).unwrap()[0].code,
            "pci_device_not_visible_to_nvml"
        );
        assert!(validate_count(1, 1).is_ok());
        assert_eq!(validate_count(1025, 1), Err("device_enumeration_failed"));
    }

    #[test]
    fn auxiliary_nvidia_functions_do_not_initialize_nvml() {
        let root = tempfile::tempdir().unwrap();
        for (slot, class) in [
            ("0000:01:00.1", "0x040300"),
            ("0000:01:00.2", "0x0c0330"),
            ("0000:01:00.3", "0x0c8000"),
        ] {
            let path = root.path().join("sys/bus/pci/devices").join(slot);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("vendor"), "0x10de").unwrap();
            std::fs::write(path.join("class"), class).unwrap();
        }

        let nvml = std::cell::OnceCell::new();
        let mut reader = NvidiaCollector::new(&nvml);
        reader.linux.root = root.path().into();

        assert_eq!(reader.collect_profile().quality, Quality::Unsupported);
        assert_eq!(reader.observe().quality, Quality::Unsupported);
        assert!(nvml.get().is_none());
    }

    #[test]
    fn absent_or_unknown_pci_does_not_initialize_nvml() {
        let root = tempfile::tempdir().unwrap();
        let nvml = std::cell::OnceCell::new();
        let mut reader = NvidiaCollector::new(&nvml);
        reader.linux.root = root.path().into();
        assert_eq!(reader.collect_profile().quality, Quality::Unavailable);
        assert!(nvml.get().is_none());
        std::fs::create_dir_all(root.path().join("sys/bus/pci/devices")).unwrap();
        assert_eq!(reader.collect_profile().quality, Quality::Unsupported);
        assert_eq!(reader.observe().quality, Quality::Unsupported);
        assert!(nvml.get().is_none());
    }
}
