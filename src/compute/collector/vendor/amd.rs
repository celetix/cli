//! Read-only amdgpu sysfs ABI. No `ROCm` installation or driver reconfiguration.
//! <https://docs.kernel.org/gpu/amdgpu/driver-misc.html>
#[path = "amd_metrics.rs"]
mod metrics;

use crate::compute::{
    collector::linux::{Linux, pci_address},
    observation::Measurement,
    profile::{Collection, Device, ProfileData, Quantity},
};

fn devices(linux: &mut Linux) -> Vec<(String, String)> {
    linux
        .entries("/sys/bus/pci/devices", true)
        .into_iter()
        .filter_map(|name| {
            let base = format!("/sys/bus/pci/devices/{name}");
            if pci_number(linux, &base, "vendor", 4)? != 0x1002 {
                return None;
            }
            if !matches!(pci_number(linux, &base, "class", 6)? >> 16, 0x03 | 0x12) {
                return None;
            }
            let Some(address) = pci_address(&name) else {
                linux.issue(&base, "partial_enumeration");
                return None;
            };
            Some((address, base))
        })
        .collect()
}

fn pci_number(linux: &mut Linux, base: &str, field: &str, digits: usize) -> Option<u32> {
    let path = format!("{base}/{field}");
    let value = linux.small(&path).and_then(|value| {
        let hex = value.strip_prefix("0x")?;
        (hex.len() == digits)
            .then(|| u32::from_str_radix(hex, 16).ok())
            .flatten()
    });
    if value.is_none() {
        // A disappearing or unreadable PCI identity is not proof of no GPUs.
        linux.issue(&path, "partial_enumeration");
    }
    value
}

fn identity(linux: &mut Linux, base: &str, address: &str) -> (String, String) {
    match linux
        .small(&format!("{base}/unique_id"))
        .and_then(|s| crate::compute::collector::linux::hex_identity(&s))
    {
        Some(id) => (format!("amd:{id}"), "vendorId".into()),
        None => (format!("pci:{address}"), "bootLocal".into()),
    }
}

pub fn profile(linux: &mut Linux) -> Collection<ProfileData> {
    let mut result = Vec::new();
    let devices = devices(linux);
    for (address, base) in devices {
        let (id, identity_kind) = identity(linux, &base, &address);
        let memory = linux
            .number(&format!("{base}/mem_info_vram_total"))
            .map(Quantity);
        if memory.is_none() {
            linux.issue(&format!("{address}/memory"), "driver_memory_unavailable");
        }
        let mut device = Device {
            id,
            identity_kind,
            vendor: "amd".into(),
            pci_address: Some(address),
            name: linux.small(&format!("{base}/product_name")),
            vbios_version: linux.small(&format!("{base}/vbios_version")),
            board_part_number: linux.small(&format!("{base}/product_number")),
            driver_version: linux.small("/sys/module/amdgpu/version"),
            reported_memory_bytes: memory,
            memory_kind: "driverReported".into(),
            memory_relationship: "unresolved".into(),
            ..Device::default()
        };
        for key in [
            "current_compute_partition",
            "available_compute_partition",
            "current_memory_partition",
            "available_memory_partition",
        ] {
            if let Some(value) = linux.small(&format!("{base}/{key}")) {
                device.details.insert(key.into(), value);
            }
        }
        result.push(device);
    }
    linux.finish(ProfileData::Accelerators(result))
}

pub fn observe(linux: &mut Linux) -> Collection<Vec<Measurement>> {
    let mut result = Vec::new();
    for (address, base) in devices(linux) {
        let (id, _) = identity(linux, &base, &address);
        let mut metric = Measurement::new(id);
        let busy = linux
            .number(&format!("{base}/gpu_busy_percent"))
            .filter(|v| *v <= 100);
        metric.gauge(
            "gpuPercent",
            busy.and_then(|v| u32::try_from(v).ok()).map(f64::from),
        );
        metrics::append(linux, &base, &mut metric);
        if !metric.values.contains_key("gpuPercent") {
            linux.issue(&format!("{address}/utilization"), "metric_unavailable");
        }
        metric.quantity(
            "memoryUsedBytes",
            linux.number(&format!("{base}/mem_info_vram_used")),
        );
        metric.quantity(
            "gttUsedBytes",
            linux.number(&format!("{base}/mem_info_gtt_used")),
        );
        result.push(metric);
    }
    linux.finish(result)
}
