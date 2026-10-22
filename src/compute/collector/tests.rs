use super::{linux::Linux, memory, pci, vendor};
use crate::compute::{
    observation::Reading,
    profile::{ProfileData, Quality, Quantity},
};
use std::{fs, os::unix::fs::symlink};

fn put(linux: &Linux, path: &str, value: &str) {
    let path = linux.path(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, value).unwrap();
}

fn fixture() -> (tempfile::TempDir, Linux) {
    let root = tempfile::tempdir().unwrap();
    let linux = Linux {
        root: root.path().into(),
        issues: vec![],
    };
    (root, linux)
}

#[test]
fn pci_unknown_sysfs_link_widths_are_unavailable_not_255_lanes() {
    for width in ["0", "255", "17", "16", "12"] {
        let (_root, mut linux) = fixture();
        let base = "/sys/bus/pci/devices/0000:00:02.0";
        put(&linux, &format!("{base}/vendor"), "0x8086");
        put(&linux, &format!("{base}/device"), "0x1234");
        put(&linux, &format!("{base}/max_link_width"), width);
        put(&linux, &format!("{base}/current_link_width"), width);
        let expected = matches!(width, "16" | "12");
        let profile = pci::profile(&mut linux);
        assert_eq!(
            profile.data.unwrap()[0].maximum_link_width.is_some(),
            expected
        );
        let observation = pci::observe(&mut linux);
        assert_eq!(
            observation.data.unwrap()[0]
                .values
                .contains_key("linkWidth"),
            expected
        );
        if !expected {
            assert!(
                observation
                    .issues
                    .iter()
                    .any(|i| i.code == "pcie_link_width_unavailable")
            );
        }
    }
}

#[test]
fn pci_discovery_does_not_depend_on_a_vendor_driver() {
    let (_root, mut linux) = fixture();
    let base = "/sys/bus/pci/devices/0000:81:00.0";
    put(&linux, &format!("{base}/vendor"), "0x10de\n");
    put(&linux, &format!("{base}/device"), "0x2330\n");
    put(&linux, &format!("{base}/class"), "0x030200\n");
    symlink(
        "/sys/bus/pci/drivers/vfio-pci",
        linux.path(&format!("{base}/driver")),
    )
    .unwrap();
    let devices = pci::profile(&mut linux).data.unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].driver.as_deref(), Some("vfio-pci"));
    assert_eq!(devices[0].address, "0000:81:00.0");
    assert_eq!(devices[0].vendor_id.as_deref(), Some("0x10de"));
    assert_eq!(
        fs::read_link(linux.path(&format!("{base}/driver")))
            .unwrap()
            .to_str(),
        Some("/sys/bus/pci/drivers/vfio-pci")
    );
}

#[test]
fn amd_empty_enumeration_is_distinct_from_missing_or_malformed_pci_identity() {
    let (_root, mut linux) = fixture();
    fs::create_dir_all(linux.path("/sys/bus/pci/devices")).unwrap();
    assert_eq!(vendor::amd::profile(&mut linux).quality, Quality::Complete);

    let base = "/sys/bus/pci/devices/0000:21:00.0";
    fs::create_dir_all(linux.path(base)).unwrap();
    assert_eq!(vendor::amd::profile(&mut linux).quality, Quality::Partial);
    put(&linux, &format!("{base}/vendor"), "0x1002");
    assert_eq!(vendor::amd::profile(&mut linux).quality, Quality::Partial);
    put(&linux, &format!("{base}/class"), "invalid");
    assert_eq!(vendor::amd::profile(&mut linux).quality, Quality::Partial);

    // A known different vendor needs no AMD class/capability probing.
    put(&linux, &format!("{base}/vendor"), "0x10de");
    assert_eq!(vendor::amd::profile(&mut linux).quality, Quality::Complete);
}

#[test]
fn amd_zero_utilization_is_not_missing_telemetry() {
    let (_root, mut linux) = fixture();
    let base = "/sys/bus/pci/devices/0000:21:00.0";
    for (file, value) in [
        ("vendor", "0x1002"),
        ("class", "0x030200"),
        ("unique_id", "0xAb12"),
        ("product_name", "Fixture accelerator"),
        ("mem_info_vram_total", "17179869184"),
        ("mem_info_vram_used", "0"),
        ("gpu_busy_percent", "0"),
    ] {
        put(&linux, &format!("{base}/{file}"), value);
    }
    let Some(ProfileData::Accelerators(devices)) = vendor::amd::profile(&mut linux).data else {
        panic!("accelerator profile");
    };
    assert_eq!(devices[0].identity_kind, "vendorId");
    assert_eq!(
        devices[0].reported_memory_bytes,
        Some(Quantity(17_179_869_184))
    );
    let observed = vendor::amd::observe(&mut linux).data.unwrap();
    assert!(matches!(
        observed[0].values["gpuPercent"],
        Reading::Gauge(0.0)
    ));
    assert_eq!(
        observed[0].values["memoryUsedBytes"],
        Reading::Quantity(Quantity(0))
    );
    fs::remove_file(linux.path(&format!("{base}/gpu_busy_percent"))).unwrap();
    let missing = vendor::amd::observe(&mut linux);
    assert_eq!(missing.quality, Quality::Partial);
    assert!(!missing.data.unwrap()[0].values.contains_key("gpuPercent"));
}

#[test]
fn tenstorrent_and_furiosa_use_documented_generation_specific_interfaces() {
    let (_root, mut linux) = fixture();
    let tt = "/sys/class/tenstorrent/tenstorrent!0";
    put(&linux, &format!("{tt}/tt_asic_id"), "0xabc123");
    put(&linux, &format!("{tt}/tt_card_type"), "n150");
    put(&linux, &format!("{tt}/tt_fw_bundle_ver"), "fixture-fw");
    put(&linux, &format!("{tt}/tt_aiclk"), "900");
    let collected = vendor::tenstorrent::profile(&mut linux);
    assert_eq!(collected.quality, Quality::Partial);
    let Some(ProfileData::Accelerators(devices)) = collected.data else {
        panic!("accelerator profile");
    };
    assert_eq!(devices[0].name.as_deref(), Some("n150"));
    assert_eq!(devices[0].identity_kind, "asicId");
    assert_eq!(
        devices[0].reported_memory_bytes, None,
        "never invent RAM from a product name"
    );
    let observed = vendor::tenstorrent::observe(&mut linux).data.unwrap();
    assert_eq!(
        observed[0].values["aiClockMhz"],
        Reading::Quantity(Quantity(900))
    );
    assert!(!observed[0].values.contains_key("gpuPercent"));
    let rngd = "/sys/class/rngd_mgmt/rngd!npu0mgmt";
    let warboy = "/sys/class/npu_mgmt/npu1_mgmt";
    for base in [rngd, warboy] {
        put(&linux, &format!("{base}/fw_version"), "fixture-fw");
    }
    put(
        &linux,
        &format!("{rngd}/device_uuid"),
        "82540B87-1055-48C6-AAB1-C4CC84672C71",
    );
    put(&linux, &format!("{rngd}/busname"), "0000:41:00.0");
    let Some(ProfileData::Accelerators(devices)) = vendor::furiosa::profile(&mut linux).data else {
        panic!("accelerator profile");
    };
    assert_eq!(devices.len(), 2);
    let rngd = devices
        .iter()
        .find(|device| device.architecture.as_deref() == Some("RNGD"))
        .unwrap();
    assert_eq!(rngd.identity_kind, "vendorUuid");
    assert_eq!(rngd.pci_address.as_deref(), Some("0000:41:00.0"));
    assert_eq!(rngd.reported_memory_bytes, None);
    assert_eq!(
        devices
            .iter()
            .find(|device| device.architecture.as_deref() == Some("Warboy"))
            .unwrap()
            .identity_kind,
        "bootLocal"
    );
}

#[test]
fn unavailable_dmi_does_not_erase_os_memory_or_infer_ecc() {
    let (_root, mut linux) = fixture();
    put(
        &linux,
        "/proc/meminfo",
        "MemTotal: 8388608 kB\nMemAvailable: 0 kB\nHugepagesize: 2048 kB",
    );
    let profile = memory::profile(&mut linux);
    assert_eq!(profile.quality, Quality::Partial);
    let memory = profile.data.unwrap();
    assert_eq!(memory.os_total_bytes, Some(Quantity(8_589_934_592)));
    assert_eq!(memory.dimms, []);
    assert_eq!(memory.ecc_controllers, []);
    assert_eq!(memory.domains[0].physical_bytes, None);
    assert_eq!(memory.domains[0].relationship, "unresolved");
    let observation = super::memory::observe(&mut linux).data.unwrap();
    assert_eq!(
        observation[0].values["availableBytes"],
        Reading::Quantity(Quantity(0))
    );
}
