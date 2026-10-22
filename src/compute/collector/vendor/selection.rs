//! Select vendor readers from bounded PCI evidence, not missing driver directories.
//! PCI IDs: pciutils/pciids (10de NVIDIA, 1002 AMD, 1e52 Tenstorrent, 1ed2 Furiosa).
use crate::compute::{
    collector::linux::{Linux, pci_address},
    profile::{Collection, Issue, Quality, Source},
};

pub fn vendor(source: Source) -> Option<u16> {
    match source {
        Source::Nvidia => Some(0x10de),
        Source::Amd => Some(0x1002),
        Source::Tenstorrent => Some(0x1e52),
        Source::Furiosa => Some(0x1ed2),
        _ => None,
    }
}

/// An incomplete scan is not evidence of absence. Auxiliary NVIDIA/AMD audio,
/// USB and bridge functions are not GPUs; mixed-vendor hosts remain supported.
pub fn discover(linux: &mut Linux, source: Source) -> Result<Vec<String>, Vec<Issue>> {
    let expected = vendor(source).expect("vendor source");
    let mut devices = Vec::new();
    for name in linux.entries("/sys/bus/pci/devices", true) {
        let base = format!("/sys/bus/pci/devices/{name}");
        let Some(id) = number(linux, &format!("{base}/vendor"), 4) else {
            continue;
        };
        if id != u32::from(expected) {
            continue;
        }
        if matches!(source, Source::Nvidia | Source::Amd) {
            let Some(class) = number(linux, &format!("{base}/class"), 6) else {
                continue;
            };
            if !matches!(class >> 16, 0x03 | 0x12) {
                continue;
            }
        }
        if let Some(address) = pci_address(&name) {
            devices.push(address);
        } else {
            linux.issue(&base, "partial_enumeration");
        }
    }
    if linux.issues.is_empty() {
        Ok(devices)
    } else {
        Err(linux.issues.clone())
    }
}

fn number(linux: &mut Linux, path: &str, digits: usize) -> Option<u32> {
    let value = linux.text(path, true).and_then(|text| {
        let hex = text.strip_prefix("0x")?;
        (hex.len() == digits)
            .then(|| u32::from_str_radix(hex, 16).ok())
            .flatten()
    });
    if value.is_none() {
        linux.issue(path, "partial_enumeration");
    }
    value
}

pub fn select<T>(linux: &mut Linux, source: Source) -> Result<Vec<String>, Collection<T>> {
    let result = match discover(linux, source) {
        Ok(devices) if !devices.is_empty() => return Ok(devices),
        Ok(_) => Collection::unsupported(),
        Err(issues) => Collection {
            quality: Quality::Unavailable,
            data: None,
            issues,
        },
    };
    // Proven absence is unsupported, not an unavailable driver or an empty success.
    Err(result)
}

pub fn missing_interface<T>(linux: &Linux) -> Collection<T> {
    if linux.issues.is_empty() {
        Collection::unavailable("driver_interface_unavailable")
    } else {
        Collection {
            quality: Quality::Unavailable,
            data: None,
            issues: linux.issues.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture() -> (tempfile::TempDir, Linux) {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("sys/bus/pci/devices")).unwrap();
        let linux = Linux {
            root: root.path().into(),
            issues: vec![],
        };
        (root, linux)
    }

    fn device(linux: &Linux, slot: &str, vendor: &str, class: &str) {
        let base = linux.path(&format!("/sys/bus/pci/devices/{slot}"));
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("vendor"), vendor).unwrap();
        fs::write(base.join("class"), class).unwrap();
    }

    #[test]
    fn absent_vendors_never_become_driver_errors() {
        let (_root, mut linux) = fixture();
        device(&linux, "0000:01:00.0", "0x10de", "0x030000");
        assert_eq!(discover(&mut linux, Source::Nvidia).unwrap().len(), 1);
        for source in [Source::Amd, Source::Tenstorrent, Source::Furiosa] {
            let skipped = select::<()>(&mut linux, source).unwrap_err();
            assert_eq!(skipped.quality, Quality::Unsupported);
            assert_eq!(skipped.issues, Vec::<Issue>::new());
        }
    }

    #[test]
    fn mixed_vendors_are_independent_and_auxiliary_functions_are_not_gpus() {
        let (_root, mut linux) = fixture();
        for (slot, vendor, class) in [
            ("0000:01:00.0", "0x10de", "0x030000"),
            ("0000:01:00.1", "0x10de", "0x040300"),
            ("0000:01:00.2", "0x10de", "0x0c0330"),
            ("0000:02:00.0", "0x1002", "0x030000"),
            ("0000:03:00.0", "0x1e52", "0x120000"),
            ("0000:04:00.0", "0x1ed2", "0x120000"),
        ] {
            device(&linux, slot, vendor, class);
        }
        for source in [
            Source::Nvidia,
            Source::Amd,
            Source::Tenstorrent,
            Source::Furiosa,
        ] {
            assert_eq!(select::<()>(&mut linux, source).unwrap().len(), 1);
        }
    }

    #[test]
    fn missing_invalid_and_unreadable_pci_are_not_proof_of_absence() {
        for case in [
            "missing-root",
            "missing-vendor",
            "invalid-vendor",
            "unreadable-vendor",
            "missing-class",
        ] {
            let (_root, mut linux) = fixture();
            let path = linux.path("/sys/bus/pci/devices");
            if case == "missing-root" {
                fs::remove_dir(path).unwrap();
            } else {
                device(&linux, "0000:01:00.0", "0x10de", "0x030000");
                let base = path.join("0000:01:00.0");
                match case {
                    "missing-vendor" => fs::remove_file(base.join("vendor")).unwrap(),
                    "invalid-vendor" => fs::write(base.join("vendor"), "not a vendor").unwrap(),
                    "unreadable-vendor" => {
                        fs::remove_file(base.join("vendor")).unwrap();
                        fs::create_dir(base.join("vendor")).unwrap();
                    }
                    _ => fs::remove_file(base.join("class")).unwrap(),
                }
            }
            let failed = select::<()>(&mut linux, Source::Nvidia).unwrap_err();
            assert_eq!(failed.quality, Quality::Unavailable);
            assert_ne!(failed.issues, Vec::<Issue>::new());
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn readers_are_skipped_without_devices_but_missing_driver_on_present_devices_is_not_skipped() {
        use crate::compute::collector::Collector as _;

        let (_root, linux) = fixture();
        let mut reader = crate::compute::collector::LinuxCollector {
            source: Source::Tenstorrent,
            linux,
            native: None,
        };
        assert_eq!(reader.collect_profile().quality, Quality::Unsupported);
        device(&reader.linux, "0000:01:00.0", "0x1e52", "0x120000");
        assert_eq!(reader.collect_profile().quality, Quality::Unavailable);
        assert_eq!(reader.observe().quality, Quality::Unavailable);
        reader.source = Source::Furiosa;
        assert_eq!(reader.collect_profile().quality, Quality::Unsupported);
        device(&reader.linux, "0000:02:00.0", "0x1ed2", "0x120000");
        assert_eq!(reader.collect_profile().quality, Quality::Unavailable);
    }
}
