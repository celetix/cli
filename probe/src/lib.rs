//! Narrow read-only native boundary. No caller-supplied commands, ioctl numbers,
//! libraries or device paths. The agent itself continues to forbid unsafe Rust.
use std::io;

#[cfg(target_os = "linux")]
mod dm;
#[cfg(target_os = "linux")]
mod ethtool;
#[cfg(target_os = "linux")]
mod ipmi;
#[cfg(target_os = "linux")]
mod ipmi_sdr;
#[cfg(target_os = "linux")]
mod kvm;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod lvm;
#[cfg(target_os = "linux")]
mod nvme;
#[cfg(target_os = "linux")]
mod scsi;
#[cfg(target_os = "linux")]
mod smart;
#[cfg(target_os = "linux")]
mod zfs;

#[derive(Debug)]
pub struct Kvm {
    pub api_version: u32,
    pub capabilities: std::collections::BTreeMap<String, u32>,
}

pub fn kvm_capabilities() -> io::Result<Kvm> {
    #[cfg(target_os = "linux")]
    return kvm::query();
    #[cfg(not(target_os = "linux"))]
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[derive(Debug)]
pub struct NetworkInfo {
    pub interface_index: u32,
    pub details: std::collections::BTreeMap<String, String>,
    pub unavailable: Vec<&'static str>,
    pub driver: Option<String>,
    pub driver_version: Option<String>,
    pub firmware: Option<String>,
    pub speed_mbps: Option<u32>,
    pub autoneg: Option<bool>,
    pub port: Option<u8>,
    pub supported_legacy: Option<u32>,
    pub advertising_legacy: Option<u32>,
}

#[derive(Debug)]
pub struct DmStatus {
    pub suspended: bool,
    pub read_only: bool,
    pub active: bool,
    pub targets: Vec<String>,
    pub thin_pools: Vec<ThinPoolStatus>,
}

#[derive(Debug)]
pub struct ThinPoolStatus {
    pub start_sector: u64,
    pub mode: String,
    pub metadata_used_blocks: u64,
    pub metadata_total_blocks: u64,
    pub data_used_blocks: u64,
    pub data_total_blocks: u64,
}

#[derive(Debug, serde::Serialize)]
pub struct Pool {
    pub name: String,
    pub guid: u64,
    pub size: Option<u64>,
    pub allocated: Option<u64>,
    pub free: Option<u64>,
    pub health: Option<String>,
    pub devices: Vec<Vdev>,
    pub datasets: Vec<Dataset>,
}

#[derive(Debug, serde::Serialize)]
pub struct Vdev {
    pub guid: u64,
    pub parent: Option<u64>,
    pub kind: String,
    pub ashift: Option<u64>,
    pub state: Option<u64>,
    pub auxiliary: Option<u64>,
    pub allocated: Option<u64>,
    pub size: Option<u64>,
    pub read_errors: Option<u64>,
    pub write_errors: Option<u64>,
    pub checksum_errors: Option<u64>,
}

#[derive(Debug, serde::Serialize)]
pub struct Dataset {
    pub guid: u64,
    pub name: String,
    pub kind: String,
    pub used: Option<u64>,
    pub available: Option<u64>,
    pub referenced: Option<u64>,
    pub quota: Option<u64>,
    pub reservation: Option<u64>,
    pub refquota: Option<u64>,
    pub refreservation: Option<u64>,
    pub volume_size: Option<u64>,
}

#[derive(Debug)]
pub struct Bmc {
    pub device_id: u8,
    pub firmware_major: u8,
    pub firmware_minor_bcd: u8,
    pub ipmi_version: u8,
    pub manufacturer_id: u32,
    pub product_id: u16,
    pub sensors: Vec<BmcSensor>,
    pub sel_entries: Option<u16>,
    pub sel_overflow: Option<bool>,
    pub last_event: Option<BmcEvent>,
    pub partial: bool,
    pub inventory_complete: bool,
    pub oem_records: Vec<(u16, u8, Option<u32>, usize)>,
}

#[derive(Clone, Debug)]
pub struct BmcSensor {
    pub channel: u8,
    pub owner: u8,
    pub observed_at: Option<u64>,
    pub number: u8,
    pub lun: u8,
    pub entity: u8,
    pub entity_instance: u8,
    pub sensor_type: u8,
    pub event_type: u8,
    pub label: Option<String>,
    pub unit: String,
    pub raw: Option<u8>,
    pub value: Option<f64>,
    pub scanning: Option<bool>,
    pub state_bits: Option<u16>,
    pub state_valid_mask: Option<u16>,
    pub thresholds: Vec<(u8, f64)>,
}

#[derive(Debug)]
pub struct BmcEvent {
    pub record_id: u16,
    pub timestamp: u32,
    pub sensor_type: u8,
    pub sensor_number: u8,
    pub event_type: u8,
    pub deassertion: bool,
    pub data: [u8; 3],
}

#[derive(Debug, Default)]
pub struct SmartAttribute {
    pub flags: u16,
    pub threshold: Option<u8>,
    pub id: u8,
    pub current: u8,
    pub worst: u8,
    /// Vendor-defined raw 48-bit payload, not presumed hours/bytes/errors.
    pub raw: u64,
}

#[derive(Debug, Default)]
pub struct DiskHealth {
    pub model: Option<String>,
    pub firmware: Option<String>,
    pub interpretation: Option<&'static str>,
    pub gauges: Vec<(String, f64)>,
    pub issues: Vec<&'static str>,
    pub transport: &'static str,
    pub failing: Option<bool>,
    pub temperature_celsius: Option<u8>,
    pub attributes: Vec<SmartAttribute>,
    pub counters: Vec<(String, u64)>,
}

#[derive(Debug, PartialEq)]
pub struct NvmeHealth {
    pub critical_warning: u8,
    pub temperature_kelvin: Option<u16>,
    pub available_spare_percent: u8,
    pub spare_threshold_percent: u8,
    pub percentage_used: u8,
    pub counters: [u128; 10],
}

/// Decode the fixed NVMe SMART log without narrowing its 128-bit counters.
pub fn decode_nvme_health(bytes: &[u8]) -> io::Result<NvmeHealth> {
    if bytes.len() != 512 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SMART length",
        ));
    }
    let mut counters = [0; 10];
    for (index, value) in counters.iter_mut().enumerate() {
        let offset = 32 + index * 16;
        *value = u128::from_le_bytes(bytes[offset..offset + 16].try_into().expect("fixed size"));
    }
    let temperature = u16::from_le_bytes([bytes[1], bytes[2]]);
    Ok(NvmeHealth {
        critical_warning: bytes[0],
        temperature_kelvin: (temperature != 0 && temperature != u16::MAX).then_some(temperature),
        available_spare_percent: bytes[3],
        spare_threshold_percent: bytes[4],
        percentage_used: bytes[5],
        counters,
    })
}

/// Enter once inside an isolated collector worker, never in the daemon.
/// The private token prevents native library entry before exec is blocked.
/// This blocks executable launch; it is not a general write/ioctl sandbox.
pub struct ReadOnlyProcess {
    #[cfg(target_os = "linux")]
    bmc: std::cell::RefCell<std::collections::BTreeMap<u8, ipmi_sdr::Inventory>>,
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl ReadOnlyProcess {
    pub fn enter() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        linux::deny_exec()?;
        #[cfg(not(target_os = "linux"))]
        return Err(io::Error::new(io::ErrorKind::Unsupported, "Linux required"));
        #[cfg(target_os = "linux")]
        Ok(Self {
            bmc: std::cell::RefCell::default(),
            _thread: std::marker::PhantomData,
        })
    }

    pub fn bmc(&self, index: u8) -> io::Result<Bmc> {
        #[cfg(target_os = "linux")]
        return ipmi::snapshot(index, self.bmc.borrow_mut().entry(index).or_default());
        #[cfg(not(target_os = "linux"))]
        {
            let _ = index;
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    pub fn network(&self, interface: &str) -> io::Result<NetworkInfo> {
        #[cfg(target_os = "linux")]
        return ethtool::query(interface);
        #[cfg(not(target_os = "linux"))]
        {
            let _ = interface;
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    pub fn lvm(&self) -> io::Result<serde_json::Value> {
        #[cfg(target_os = "linux")]
        return lvm::report();
        #[cfg(not(target_os = "linux"))]
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    pub fn zfs(&self) -> io::Result<Vec<Pool>> {
        #[cfg(target_os = "linux")]
        return zfs::pools();
        #[cfg(not(target_os = "linux"))]
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    pub fn device_mapper(&self, name: &str) -> io::Result<DmStatus> {
        #[cfg(target_os = "linux")]
        return dm::status(name);
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    pub fn disk_health(&self, disk: &str) -> io::Result<DiskHealth> {
        #[cfg(target_os = "linux")]
        return scsi::health(disk);
        #[cfg(not(target_os = "linux"))]
        {
            let _ = disk;
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    pub fn nvme(&self, controller: &str) -> io::Result<NvmeHealth> {
        #[cfg(target_os = "linux")]
        return nvme::health(controller);
        #[cfg(not(target_os = "linux"))]
        {
            let _ = controller;
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvme_preserves_wide_counters_and_unknown_temperature() {
        let mut bytes = [0; 512];
        bytes[32..48].copy_from_slice(&((1_u128 << 80) + 123).to_le_bytes());
        let health = decode_nvme_health(&bytes).unwrap();
        assert_eq!(health.counters[0], (1_u128 << 80) + 123);
        assert_eq!(health.temperature_kelvin, None);
        bytes[1..3].copy_from_slice(&300_u16.to_le_bytes());
        assert_eq!(
            decode_nvme_health(&bytes).unwrap().temperature_kelvin,
            Some(300)
        );
        assert!(decode_nvme_health(&bytes[..511]).is_err());
    }
}
