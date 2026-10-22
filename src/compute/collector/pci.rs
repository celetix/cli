use super::linux::{Linux, pci_address, pci_parent};
use crate::compute::{
    observation::Measurement,
    profile::{Collection, PciDevice},
};

mod capabilities;

pub fn profile(linux: &mut Linux) -> Collection<Vec<PciDevice>> {
    let mut devices = Vec::new();
    for name in linux.entries("/sys/bus/pci/devices", true) {
        let Some(address) = pci_address(&name) else {
            continue;
        };
        let base = format!("/sys/bus/pci/devices/{name}");
        let mut device = PciDevice {
            address,
            vendor_id: linux.small(&format!("{base}/vendor")),
            device_id: linux.small(&format!("{base}/device")),
            subsystem_vendor_id: linux.small(&format!("{base}/subsystem_vendor")),
            subsystem_device_id: linux.small(&format!("{base}/subsystem_device")),
            class_code: linux.small(&format!("{base}/class")),
            driver: linux.link(&format!("{base}/driver")),
            iommu_group: linux.link(&format!("{base}/iommu_group")),
            numa_node: linux.signed(&format!("{base}/numa_node")),
            parent_address: std::fs::canonicalize(linux.path(&base))
                .ok()
                .and_then(|p| pci_parent(&p)),
            maximum_link_speed: linux.small(&format!("{base}/max_link_speed")),
            maximum_link_width: link_width(linux, &format!("{base}/max_link_width"))
                .and_then(|v| u32::try_from(v).ok()),
            reset_methods: linux.small(&format!("{base}/reset_method")),
            sriov_total_vfs: linux
                .number(&format!("{base}/sriov_totalvfs"))
                .and_then(|v| u32::try_from(v).ok()),
            ..PciDevice::default()
        };
        device.virtual_function_of = std::fs::canonicalize(linux.path(&format!("{base}/physfn")))
            .ok()
            .and_then(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .and_then(pci_address)
            });
        capabilities::collect(linux, &base, &mut device);
        if device.vendor_id.is_none() || device.device_id.is_none() {
            linux.issue(&base, "identity_incomplete");
        }
        devices.push(device);
    }
    linux.finish(devices)
}

pub fn observe(linux: &mut Linux) -> Collection<Vec<Measurement>> {
    let mut result = Vec::new();
    for name in linux.entries("/sys/bus/pci/devices", true) {
        let Some(address) = pci_address(&name) else {
            continue;
        };
        let base = format!("/sys/bus/pci/devices/{name}");
        let mut metric = Measurement::new(address);
        metric.state("boundDriver", linux.link(&format!("{base}/driver")));
        metric.state(
            "linkSpeed",
            linux.small(&format!("{base}/current_link_speed")),
        );
        metric.quantity(
            "linkWidth",
            link_width(linux, &format!("{base}/current_link_width")),
        );
        // Do not resume a runtime-suspended device just to inspect configuration.
        if linux
            .small(&format!("{base}/power/runtime_status"))
            .as_deref()
            == Some("active")
        {
            match acs(linux, &base) {
                Ok(Some((capability, control))) => {
                    metric.flag("acsPresent", Some(true));
                    metric.quantity("acsCapabilityBits", Some(u64::from(capability)));
                    metric.quantity("acsControlBits", Some(u64::from(control)));
                }
                Ok(None) => metric.flag("acsPresent", Some(false)),
                Err(_) => linux.issue(&format!("{name}/acs"), "pci_config_unavailable"),
            }
        }
        result.push(metric);
    }
    linux.finish(result)
}

// Linux exposes PCIe link-width unknown as 255; zero is not a negotiated width.
fn link_width(linux: &mut Linux, path: &str) -> Option<u64> {
    let width = linux.number(path)?;
    if [1, 2, 4, 8, 12, 16, 32].contains(&width) {
        Some(width)
    } else {
        linux.issue(path, "pcie_link_width_unavailable");
        None
    }
}

fn acs(linux: &Linux, base: &str) -> std::io::Result<Option<(u16, u16)>> {
    use std::os::unix::fs::FileExt as _;
    let file = std::fs::File::open(linux.path(&format!("{base}/config")))?;
    read_acs(|offset| {
        let mut data = [0; 4];
        file.read_exact_at(&mut data, u64::from(offset))?;
        Ok(u32::from_le_bytes(data))
    })
}

fn read_acs(
    mut read: impl FnMut(u16) -> std::io::Result<u32>,
) -> std::io::Result<Option<(u16, u16)>> {
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid PCI capability chain",
        )
    };
    let mut offset = 0x100_u16;
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..256 {
        if !(0x100..=0xff8).contains(&offset) || !offset.is_multiple_of(4) || !seen.insert(offset) {
            return Err(invalid());
        }
        let header = read(offset)?;
        if header == u32::MAX {
            return Err(invalid());
        }
        if header == 0 {
            return Ok(None);
        }
        if header & 0xffff == 0x0d {
            let value = read(offset + 4)?;
            if value == u32::MAX {
                return Err(invalid());
            }
            let bytes = value.to_le_bytes();
            return Ok(Some((
                u16::from_le_bytes([bytes[0], bytes[1]]),
                u16::from_le_bytes([bytes[2], bytes[3]]),
            )));
        }
        offset = u16::try_from(header >> 20).map_err(|_| invalid())?;
        if offset == 0 {
            return Ok(None);
        }
    }
    Err(invalid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acs_reads_only_headers_and_acs_control_without_inventing_isolation() {
        let mut reads = Vec::new();
        let result = read_acs(|offset| {
            reads.push(offset);
            Ok(match offset {
                0x100 => 0x1400_0001,
                0x140 => 0x0001_000d,
                0x144 => 0x0005_001f,
                _ => panic!("unexpected read"),
            })
        })
        .unwrap();
        assert_eq!(result, Some((31, 5)));
        assert_eq!(reads, [0x100, 0x140, 0x144]);
        assert!(read_acs(|_| Ok(0x1000_0001)).is_err());
        assert!(read_acs(|_| Ok(u32::MAX)).is_err());
        assert_eq!(read_acs(|_| Ok(0)).unwrap(), None);
    }
}
