//! Furiosa's published device-api sysfs interfaces, Warboy and RNGD generations.
//! <https://github.com/furiosa-ai/device-api/tree/main/device-api/src/arch>
//! Only getters: no LEDs, clocks, performance policy or device control writes.
use crate::compute::{
    collector::linux::{Linux, pci_address},
    observation::Measurement,
    profile::{Collection, Device, ProfileData},
};

fn devices(linux: &mut Linux) -> Vec<(String, String, &'static str)> {
    let mut result = Vec::new();
    for (root, prefix, architecture) in [
        ("/sys/class/npu_mgmt", "npu", "Warboy"),
        ("/sys/class/rngd_mgmt", "rngd!npu", "RNGD"),
    ] {
        for name in linux.entries(root, false) {
            if name.starts_with(prefix) {
                result.push((name.clone(), format!("{root}/{name}"), architecture));
            }
        }
    }
    if result.is_empty() {
        linux.issue("furiosa", "driver_interface_unavailable");
    }
    result
}

fn identity(linux: &mut Linux, base: &str, name: &str) -> (String, String) {
    match linux
        .small(&format!("{base}/device_uuid"))
        .and_then(|value| uuid::Uuid::parse_str(&value).ok())
        .filter(|id| !id.is_nil())
    {
        Some(id) => (format!("furiosa:{id}"), "vendorUuid".into()),
        None => (name.into(), "bootLocal".into()),
    }
}

pub fn profile(linux: &mut Linux) -> Collection<ProfileData> {
    let mut result = Vec::new();
    let devices = devices(linux);
    if devices.is_empty() {
        return super::selection::missing_interface(linux);
    }
    for (name, base, architecture) in devices {
        let (id, identity_kind) = identity(linux, &base, &name);
        let device = Device {
            id,
            identity_kind,
            vendor: "furiosa".into(),
            architecture: Some(architecture.into()),
            name: linux.small(&format!("{base}/device_type")),
            pci_address: linux
                .small(&format!("{base}/busname"))
                .and_then(|s| pci_address(&s)),
            firmware_version: linux.small(&format!("{base}/fw_version")),
            driver_version: linux.small(&format!("{base}/version")),
            memory_kind: "unknown".into(),
            memory_relationship: "unresolved".into(),
            ..Device::default()
        };
        linux.issue(&format!("{name}/memory"), "not_exposed_by_read_only_sysfs");
        result.push(device);
    }
    linux.finish(ProfileData::Accelerators(result))
}

pub fn observe(linux: &mut Linux) -> Collection<Vec<Measurement>> {
    let mut result = Vec::new();
    let devices = devices(linux);
    if devices.is_empty() {
        return super::selection::missing_interface(linux);
    }
    for (name, base, architecture) in devices {
        let (id, _) = identity(linux, &base, &name);
        let mut metric = Measurement::new(id);
        metric.counter(
            "firmwareHeartbeat",
            linux.number(&format!("{base}/heartbeat")),
        );
        let state = if architecture == "RNGD" {
            "device_state"
        } else {
            "alive"
        };
        metric.state("deviceState", linux.small(&format!("{base}/{state}")));
        metric.state("clocks", linux.small(&format!("{base}/npu_clocks")));
        linux.issue(
            &format!("{name}/utilization"),
            "requires_generation_specific_performance_api",
        );
        result.push(metric);
    }
    linux.finish(result)
}
