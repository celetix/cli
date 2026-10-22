use super::*;
use std::fs;

const RESOURCES: &str = "0x10000000 0x10ffffff 0x200\n0x100000000 0x4ffffffff 0x102200\n0 0 0\n0x1000 0x10ff 0x100\n0 0 0\n0 0 0\n0x20000000 0x200fffff 0x200\n";

fn config() -> Vec<u8> {
    let mut bytes = vec![0; 256];
    for (offset, value) in [
        (0, 0x1234_10de_u32),
        (4, 0x0010_0000),
        (0x34, 0x40),
        (0x40, 0x018a_6005),
        (0x60, 0x001f_0011),
        (0x64, 0x1000),
        (0x68, 0x2000),
    ] {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

fn reader(bytes: &[u8]) -> impl FnMut(u16) -> io::Result<u32> + '_ {
    move |offset| {
        let start = usize::from(offset);
        let raw = bytes
            .get(start..start + 4)
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        Ok(u32::from_le_bytes(raw.try_into().unwrap()))
    }
}

#[test]
fn resource_metadata_excludes_rom_and_upper_halves_without_exposing_addresses() {
    let result = bars(RESOURCES).unwrap();
    assert_eq!(result.len(), 3);
    assert_eq!(result[0].index, 0);
    assert_eq!(result[0].size_bytes.0, 16_777_216);
    assert_eq!(result[1].address_bits, 64);
    assert_eq!(result[1].size_bytes.0, 17_179_869_184);
    assert!(result[1].prefetchable);
    assert_eq!(result[2].index, 3);
    assert_eq!(result[2].kind, BarKind::Io);
    let json = serde_json::to_value(result).unwrap();
    assert_eq!(json[1]["sizeBytes"], "17179869184");
    assert!(json[1].get("start").is_none());
    assert!(bars("0 0 0\n").is_err());
    assert!(bars(&RESOURCES.replace("0x10ffffff", "0x0")).is_err());
    assert!(bars(&RESOURCES.replace("0x200", "0x300")).is_err());
    assert!(bars(&RESOURCES.replace("0 0 0\n0x1000", "1 2 0x200\n0x1000")).is_err());
    assert!(bars(&RESOURCES.replace("0x10000000 0x10ffffff", "0 0xffffffffffffffff")).is_err());
    assert_eq!(bars(&"0 0 0\n".repeat(6)).unwrap().len(), 0);
}

#[test]
fn conventional_capabilities_report_only_observed_interrupt_facts() {
    let bytes = config();
    let (msi, msix) = interrupts(&mut reader(&bytes), 0, 0x10).unwrap();
    assert!(msi.supported);
    assert_eq!(msi.max_vectors, Some(32));
    assert_eq!(msi.address64_bit, Some(true));
    assert_eq!(msi.per_vector_masking, Some(true));
    assert_eq!(msix.max_vectors, Some(32));
    assert_eq!(msix.table.as_ref().unwrap().offset_bytes.0, 4096);
    assert_eq!(
        msix.pending_bit_array.as_ref().unwrap().offset_bytes.0,
        8192
    );
    assert!(msix.valid(Some(&bars(RESOURCES).unwrap())));
    let json = serde_json::to_value(msi).unwrap();
    assert_eq!(json["address64Bit"], true);

    let absent = interrupts(
        &mut |_| panic!("no capability-list reads without the status flag"),
        0,
        0,
    )
    .unwrap();
    assert!(!absent.0.supported && !absent.1.supported);
    let mut unrelated = bytes.clone();
    unrelated[0x40..0x44].copy_from_slice(&1_u32.to_le_bytes());
    let absent = interrupts(&mut reader(&unrelated), 0, 0x10).unwrap();
    assert!(!absent.0.supported && !absent.1.supported);
}

#[test]
fn corrupt_truncated_or_denied_chains_do_not_establish_unsupported() {
    let bytes = config();
    for offset in [0_u8, 0x20, 0x41, 0xff] {
        let mut bad = bytes.clone();
        bad[0x34] = offset;
        assert!(interrupts(&mut reader(&bad), 0, 0x10).is_err());
    }
    for (offset, value) in [
        (0x40, 0x0000_4001_u32),
        (0x60, 0x0000_0005),
        (0x40, 0x000e_0005),
        (0x60, u32::MAX),
        (0x64, 0x1007),
    ] {
        let mut bad = bytes.clone();
        bad[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert!(interrupts(&mut reader(&bad), 0, 0x10).is_err());
    }
    assert!(interrupts(&mut reader(&bytes[..64]), 0, 0x10).is_err());
    assert!(
        interrupts(
            &mut |_| Err(io::ErrorKind::PermissionDenied.into()),
            0,
            0x10
        )
        .is_err()
    );
    let mut overlap = bytes.clone();
    overlap[0x40..0x44].copy_from_slice(&0x018a_4805_u32.to_le_bytes());
    assert!(interrupts(&mut reader(&overlap), 0, 0x10).is_err());
    for capability in [0x0000_0005_u32, 0x0000_0011] {
        let mut overrun = bytes.clone();
        overrun[0x34] = 0xfc;
        overrun[0xfc..].copy_from_slice(&capability.to_le_bytes());
        assert!(interrupts(&mut reader(&overrun), 0, 0x10).is_err());
    }
    let mut reads = 0;
    assert!(
        interrupts(
            &mut |offset| {
                reads += 1;
                Ok(if offset == 0x34 {
                    0x40
                } else {
                    u32::from(if offset == 0xfc { 0x40 } else { offset + 4 }) << 8 | 1
                })
            },
            0,
            0x10
        )
        .is_err()
    );
    assert!(reads <= 49);
}

#[test]
fn bridge_buses_and_cardbus_capability_pointer_are_read_from_their_headers() {
    assert!(
        bridge(&mut |_| panic!("endpoint is not a bridge"), 0)
            .unwrap()
            .is_none()
    );
    let value = bridge(
        &mut |offset| {
            assert_eq!(offset, 0x18);
            Ok(0x001f_1514)
        },
        1,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        (value.primary, value.secondary, value.subordinate),
        (20, 21, 31)
    );
    assert!(bridge(&mut |_| Ok(0x0001_0200), 1).is_err());
    let mut bytes = config();
    bytes[0x14] = 0x48;
    bytes[0x48..0x4c].copy_from_slice(&1_u32.to_le_bytes());
    assert!(
        !interrupts(&mut reader(&bytes), 2, 0x10)
            .unwrap()
            .0
            .supported
    );
    bytes[0] = 0xff;
    bytes[1] = 0xff;
    assert!(header(&mut reader(&bytes)).is_err());
}

#[test]
fn collection_is_read_only_and_skips_config_for_inactive_devices() {
    let root = std::env::temp_dir().join(format!("celetix-pci-{}", uuid::Uuid::new_v4()));
    let mut linux = Linux {
        root: root.clone(),
        issues: vec![],
    };
    let base = "/sys/bus/pci/devices/0000:01:00.0";
    fs::create_dir_all(linux.path(&format!("{base}/power"))).unwrap();
    fs::write(linux.path(&format!("{base}/resource")), RESOURCES).unwrap();
    fs::write(linux.path(&format!("{base}/config")), config()).unwrap();
    fs::write(linux.path(&format!("{base}/reset_method")), "flr bus").unwrap();
    fs::write(
        linux.path(&format!("{base}/power/runtime_status")),
        "active",
    )
    .unwrap();
    let mut device = PciDevice::default();
    collect(&mut linux, base, &mut device);
    assert!(device.valid_capabilities());
    assert!(device.msi.as_ref().unwrap().supported);
    assert!(device.msix.as_ref().unwrap().supported);
    assert_eq!(linux.issues.len(), 0);
    assert_eq!(
        fs::read(linux.path(&format!("{base}/config"))).unwrap(),
        config()
    );
    assert_eq!(
        fs::read_to_string(linux.path(&format!("{base}/resource"))).unwrap(),
        RESOURCES
    );
    assert_eq!(
        fs::read_to_string(linux.path(&format!("{base}/reset_method"))).unwrap(),
        "flr bus"
    );

    fs::write(
        linux.path(&format!("{base}/power/runtime_status")),
        "suspended",
    )
    .unwrap();
    fs::remove_file(linux.path(&format!("{base}/config"))).unwrap();
    let mut inactive = PciDevice::default();
    collect(&mut linux, base, &mut inactive);
    assert!(inactive.bars.is_some());
    assert!(inactive.msi.is_none() && inactive.msix.is_none());
    assert_eq!(linux.issues.len(), 1);
    assert_eq!(
        linux.issues[0].code,
        "pci_config_not_read_inactive_or_unknown"
    );

    linux.issues.clear();
    fs::write(
        linux.path(&format!("{base}/power/runtime_status")),
        "active",
    )
    .unwrap();
    collect(&mut linux, base, &mut PciDevice::default());
    assert_eq!(linux.issues[0].code, "pci_config_unavailable");
    fs::write(linux.path(&format!("{base}/config")), &config()[..64]).unwrap();
    let mut truncated = PciDevice::default();
    collect(&mut linux, base, &mut truncated);
    assert!(truncated.msi.is_none() && truncated.msix.is_none());
    assert!(
        linux
            .issues
            .iter()
            .any(|i| i.code == "pci_interrupt_capabilities_unavailable")
    );
    fs::write(linux.path(&format!("{base}/resource")), vec![b'0'; 4097]).unwrap();
    assert!(resource_bars(&linux, base).is_err());
    fs::remove_dir_all(root).unwrap();
}
