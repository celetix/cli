//! tt-kmd documented read-only sysfs telemetry. Does not invoke UMD discovery,
//! tt-smi reset/reinitialization, or assume a card's remote-chip/memory topology.
//! <https://github.com/tenstorrent/tt-kmd/blob/main/docs/sysfs-attributes.md>
use crate::compute::{
    collector::linux::Linux,
    observation::Measurement,
    profile::{Collection, Device, ProfileData},
};

fn devices(linux: &mut Linux) -> Vec<(String, String)> {
    linux
        .entries("/sys/class/tenstorrent", true)
        .into_iter()
        .filter(|name| name.starts_with("tenstorrent!"))
        .map(|name| (name.clone(), format!("/sys/class/tenstorrent/{name}")))
        .collect()
}

fn identity(linux: &mut Linux, name: &str, base: &str) -> (String, String) {
    match linux
        .small(&format!("{base}/tt_asic_id"))
        .and_then(|s| crate::compute::collector::linux::hex_identity(&s))
    {
        Some(value) => (format!("tt:{value}"), "asicId".into()),
        None => (name.into(), "bootLocal".into()),
    }
}

pub fn profile(linux: &mut Linux) -> Collection<ProfileData> {
    let mut result = Vec::new();
    let devices = devices(linux);
    if devices.is_empty() {
        return super::selection::missing_interface(linux);
    }
    for (name, base) in devices {
        let (id, identity_kind) = identity(linux, &name, &base);
        let mut device = Device {
            id,
            identity_kind,
            vendor: "tenstorrent".into(),
            name: linux.small(&format!("{base}/tt_card_type")),
            pci_address: std::fs::canonicalize(linux.path(&base))
                .ok()
                .and_then(|p| super::super::linux::pci_parent(&p)),
            firmware_version: linux.small(&format!("{base}/tt_fw_bundle_ver")),
            driver_version: linux.small("/sys/module/tenstorrent/version"),
            memory_kind: "unknown".into(),
            memory_relationship: "unresolved".into(),
            ..Device::default()
        };
        for key in [
            "tt_m3app_fw_ver",
            "tt_m3bl_fw_ver",
            "tt_arc_fw_ver",
            "tt_eth_fw_ver",
            "tt_ttflash_ver",
        ] {
            if let Some(value) = linux.small(&format!("{base}/{key}")) {
                device.details.insert(key.into(), value);
            }
        }
        linux.issue(&format!("{name}/memory"), "not_exposed_by_read_only_sysfs");
        linux.issue(
            &format!("{name}/remoteChips"),
            "not_enumerated_by_pci_sysfs",
        );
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
    for (name, base) in devices {
        let (id, _) = identity(linux, &name, &base);
        let mut metric = Measurement::new(id);
        for (file, key) in [
            ("tt_aiclk", "aiClockMhz"),
            ("tt_axiclk", "axiClockMhz"),
            ("tt_arcclk", "arcClockMhz"),
            ("tt_heartbeat", "firmwareHeartbeat"),
            ("tt_therm_trip_count", "thermalTripCount"),
        ] {
            let value = linux.number(&format!("{base}/{file}"));
            if key.ends_with("Mhz") {
                metric.quantity(key, value);
            } else {
                metric.counter(key, value);
            }
        }
        for key in [
            "mst_rd_data_word_received",
            "mst_nonposted_wr_data_word_sent",
            "mst_posted_wr_data_word_sent",
            "slv_nonposted_wr_data_word_received",
            "slv_posted_wr_data_word_received",
            "slv_rd_data_word_sent",
        ] {
            for noc in 0..2 {
                metric.counter(
                    &format!("{key}{noc}Flits32BitCounter"),
                    linux.number(&format!("{base}/pcie_perf_counters/{key}{noc}")),
                );
            }
        }
        linux.issue(
            &format!("{name}/utilization"),
            "not_exposed_by_read_only_sysfs",
        );
        result.push(metric);
    }
    linux.finish(result)
}
