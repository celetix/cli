//! Machine facts, not a SKU catalogue or a declaration of assignable capacity.
//! Large quantities use decimal strings on the wire; missing facts are never zero.
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{collections::BTreeMap, fmt, str::FromStr};

pub const PROFILE_VERSION: u8 = 1;
pub const MAX_NODES: usize = 4096;
pub const MAX_SECTION_BYTES: usize = 240_000;

pub fn bounded(value: &serde_json::Value, depth: u8) -> bool {
    if depth > 20 {
        return false;
    }
    match value {
        serde_json::Value::String(text) => {
            text.len() <= 2048 && !text.chars().any(char::is_control)
        }
        serde_json::Value::Array(items) => {
            items.len() <= MAX_NODES && items.iter().all(|v| bounded(v, depth + 1))
        }
        serde_json::Value::Object(fields) => {
            fields.len() <= MAX_NODES
                && fields.iter().all(|(key, value)| {
                    key.len() <= 256
                        && !key.chars().any(char::is_control)
                        && bounded(value, depth + 1)
                })
        }
        _ => true,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Quantity(pub u64);

impl Serialize for Quantity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for Quantity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(de::Error::custom("invalid unsigned quantity"));
        }
        value.parse().map(Self).map_err(de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Source {
    Platform,
    Cpu,
    Memory,
    Pci,
    Storage,
    Network,
    Sensors,
    Nvidia,
    Amd,
    Tenstorrent,
    Furiosa,
    Runtime,
    NvidiaSwitch,
    NvidiaFabric,
    Intel,
    Rebellions,
    Apple,
}

impl Source {
    // Sources with implemented workers; schema support does not imply collector support.
    pub const COLLECTED: [Self; 12] = [
        Self::Platform,
        Self::Cpu,
        Self::Memory,
        Self::Pci,
        Self::Storage,
        Self::Network,
        Self::Sensors,
        Self::Nvidia,
        Self::Amd,
        Self::Tenstorrent,
        Self::Furiosa,
        Self::Runtime,
    ];

    pub const ALL: [Self; 17] = [
        Self::Platform,
        Self::Cpu,
        Self::Memory,
        Self::Pci,
        Self::Storage,
        Self::Network,
        Self::Sensors,
        Self::Nvidia,
        Self::Amd,
        Self::Tenstorrent,
        Self::Furiosa,
        Self::Runtime,
        Self::NvidiaSwitch,
        Self::NvidiaFabric,
        Self::Intel,
        Self::Rebellions,
        Self::Apple,
    ];

    pub fn device_vendor(self) -> Option<&'static str> {
        match self {
            Self::Nvidia | Self::NvidiaSwitch | Self::NvidiaFabric => Some("nvidia"),
            Self::Amd => Some("amd"),
            Self::Intel => Some("intel"),
            Self::Furiosa => Some("furiosa"),
            Self::Rebellions => Some("rebellions"),
            Self::Tenstorrent => Some("tenstorrent"),
            Self::Apple => Some("apple"),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::Pci => "pci",
            Self::Storage => "storage",
            Self::Network => "network",
            Self::Sensors => "sensors",
            Self::Nvidia => "nvidia",
            Self::Amd => "amd",
            Self::Tenstorrent => "tenstorrent",
            Self::Furiosa => "furiosa",
            Self::Runtime => "runtime",
            Self::NvidiaSwitch => "nvidiaSwitch",
            Self::NvidiaFabric => "nvidiaFabric",
            Self::Intel => "intel",
            Self::Rebellions => "rebellions",
            Self::Apple => "apple",
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Source {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|s| s.name() == value)
            .ok_or("unknown collector")
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Quality {
    Complete,
    Partial,
    Unavailable,
    Unsupported,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Issue {
    pub field: String,
    pub code: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Collection<T> {
    pub quality: Quality,
    pub data: Option<T>,
    pub issues: Vec<Issue>,
}

impl<T> Collection<T> {
    pub fn valid(&self) -> bool {
        matches!(self.quality, Quality::Complete | Quality::Partial) == self.data.is_some()
            && self.issues.len() <= 128
            && (self.quality != Quality::Complete || self.issues.is_empty())
    }

    pub fn collected(data: T, issues: Vec<Issue>) -> Self {
        Self {
            quality: if issues.is_empty() {
                Quality::Complete
            } else {
                Quality::Partial
            },
            data: Some(data),
            issues,
        }
    }

    pub fn unavailable(code: &str) -> Self {
        Self {
            quality: Quality::Unavailable,
            data: None,
            issues: vec![Issue {
                field: "collector".into(),
                code: code.into(),
            }],
        }
    }

    pub fn unsupported() -> Self {
        Self {
            quality: Quality::Unsupported,
            data: None,
            issues: vec![],
        }
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Collection<U> {
        Collection {
            quality: self.quality,
            data: self.data.map(f),
            issues: self.issues,
        }
    }
}

// Each source retains its own last successful facts. PCI addresses are locations,
// never durable identity; consumers must not merge cached devices by BDF alone.
#[derive(Clone, Debug, Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineProfile {
    pub version: u8,
    pub boot_id: Option<String>,
    pub sections: BTreeMap<Source, Section>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Section {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<interconnect::ReportScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub benchmark: Option<super::network_test::report::NetworkTest>,
    // Welcome snapshots include a Core-owned receipt; agents never publish it.
    #[serde(default, skip_serializing, rename = "receivedAt")]
    pub _received_at: Option<String>,
    #[serde(default)]
    pub retained: bool,
    pub last_good: Option<ProfileData>,
    pub last_success_at: Option<Quantity>,
    pub observed_at: Quantity,
    pub quality: Quality,
    pub issues: Vec<Issue>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "camelCase",
    deny_unknown_fields
)]
pub enum ProfileData {
    Platform(PlatformProfile),
    Cpu(CpuProfile),
    Memory(MemoryProfile),
    Pci(Vec<PciDevice>),
    Storage(Vec<StorageDevice>),
    StorageGraph(storage::StorageReport),
    Network(Vec<NetworkDevice>),
    Sensors(Vec<Sensor>),
    // Read-only compatibility with persisted/profile-v1 agent reports.
    #[serde(rename = "accelerators")]
    Accelerators(#[serde(serialize_with = "compatibility::serialize_legacy_devices")] Vec<Device>),
    Devices(interconnect::DeviceReport),
    Runtime(Vec<RuntimeProfile>),
}

impl ProfileData {
    pub fn accepts(&self, source: Source) -> bool {
        if matches!(self, Self::Devices(_)) {
            return source.device_vendor().is_some();
        }
        matches!(
            (source, self),
            (Source::Platform, Self::Platform(_))
                | (Source::Cpu, Self::Cpu(_))
                | (Source::Memory, Self::Memory(_))
                | (Source::Pci, Self::Pci(_))
                | (Source::Storage, Self::Storage(_) | Self::StorageGraph(_))
                | (Source::Network, Self::Network(_))
                | (Source::Sensors, Self::Sensors(_))
                | (Source::Runtime, Self::Runtime(_))
                | (
                    Source::Nvidia | Source::Amd | Source::Tenstorrent | Source::Furiosa,
                    Self::Accelerators(_)
                )
        )
    }
}

macro_rules! record {
    ($name:ident { $($(#[$attr:meta])* $field:ident: $ty:ty),* $(,)? }) => {
        #[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub struct $name { $($(#[$attr])* pub $field: $ty),* }
    };
}

pub mod compatibility;
#[cfg(test)]
mod compatibility_tests;
pub mod interconnect;
pub mod pci;
pub use interconnect::{Device, LegacyDeviceLink};

record!(PlatformProfile {
    os: Option<String>, distribution: Option<String>, version: Option<String>,
    kernel: Option<String>, architecture: String, container: Option<bool>,
    manufacturer: Option<String>, model: Option<String>, board: Option<String>,
    bios_vendor: Option<String>, bios_version: Option<String>, bios_date: Option<String>,
    uefi: Option<bool>, secure_boot: Option<bool>, agent_version: String,
});

record!(CpuProfile {
    model: Option<String>, vendor: Option<String>, architecture: String,
    allowed_cpu_list: Option<String>, cpu_quota: Option<String>,
    features: Vec<String>, logical_cpus: Vec<LogicalCpu>, caches: Vec<CpuCache>, numa: Vec<NumaNode>,
});

record!(LogicalCpu {
    id: u32, package_id: Option<i32>, core_id: Option<i32>,
    siblings: Option<String>, online: Option<bool>, core_type: Option<String>,
    minimum_khz: Option<Quantity>, maximum_khz: Option<Quantity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    model: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    features: Vec<String>,
});

record!(CpuCache {
    level: Option<u32>, kind: Option<String>, size: Option<String>,
    shared_cpu_list: Option<String>, line_bytes: Option<u32>,
});

record!(NumaNode { id: u32, cpu_list: Option<String>, total_bytes: Option<Quantity>, distances: Option<String> });

record!(MemoryProfile {
    os_total_bytes: Option<Quantity>, cgroup_limit_bytes: Option<Quantity>,
    huge_page_bytes: Option<Quantity>, dimms: Vec<Dimm>,
    ecc_controllers: Vec<EccController>, domains: Vec<MemoryDomain>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    topology: Vec<MemoryLink>,
});

record!(MemoryLink {
    source: String, target: String, evidence: String,
    start_bytes: Option<Quantity>, end_bytes: Option<Quantity>,
});

record!(Dimm {
    handle: u32, locator: Option<String>, bank: Option<String>,
    capacity_bytes: Option<Quantity>, memory_type: Option<u32>,
    total_width_bits: Option<u32>, data_width_bits: Option<u32>,
    rated_speed_mt: Option<u32>, configured_speed_mt: Option<u32>,
    manufacturer: Option<String>, part_number: Option<String>,
});

record!(EccController {
    id: String, name: Option<String>,
});

record!(MemoryDomain {
    id: String, kind: String, physical_bytes: Option<Quantity>,
    reported_bytes: Option<Quantity>, consumers: Vec<String>,
    relationship: String, enforcement: String,
});

record!(PciDevice {
    address: String, vendor_id: Option<String>, device_id: Option<String>,
    subsystem_vendor_id: Option<String>, subsystem_device_id: Option<String>,
    class_code: Option<String>, driver: Option<String>, iommu_group: Option<String>,
    numa_node: Option<i32>, parent_address: Option<String>,
    maximum_link_speed: Option<String>, maximum_link_width: Option<u32>,
    reset_methods: Option<String>, sriov_total_vfs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bars: Option<Vec<pci::Bar>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    msi: Option<pci::Msi>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    msix: Option<pci::Msix>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bridge_buses: Option<pci::BridgeBuses>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    express_type: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port_number: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acs: Option<interconnect::AcsFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    virtual_function_of: Option<String>,
});

pub mod storage;

record!(StorageDevice {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    topology: Option<storage::Node>,
    name: String, kind: String, model: Option<String>, vendor: Option<String>,
    firmware: Option<String>, wwid: Option<String>, capacity_bytes: Option<Quantity>,
    logical_block_bytes: Option<u32>, physical_block_bytes: Option<u32>,
    rotational: Option<bool>, removable: Option<bool>, parent: Option<String>,
    filesystem_mounts: Vec<FilesystemMount>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    components: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    details: BTreeMap<String, String>,
});

record!(FilesystemMount {
    id: u32,
    parent_id: u32,
    major_minor: String,
    filesystem: String,
    read_only: bool,
});

record!(NetworkDevice {
    name: String, interface_index: Option<u32>, link_index: Option<u32>,
    kind: Option<u32>, mtu: Option<u32>, driver: Option<String>,
    pci_address: Option<String>, parent_links: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    details: BTreeMap<String, String>,
});

record!(Sensor { id: String, chip: Option<String>, label: Option<String>, kind: String, unit: String });

record!(RuntimeProfile {
    name: String, endpoint_present: bool, accessible: Option<bool>, verified: bool,
    version: Option<String>, capabilities: Vec<String>,
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantities_are_lossless_strings() {
        let value = Quantity(u64::MAX);
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            "\"18446744073709551615\""
        );
        assert_eq!(
            serde_json::from_str::<Quantity>("\"18446744073709551615\"").unwrap(),
            value
        );
        assert!(serde_json::from_str::<Quantity>("9007199254740993").is_err());
        assert!(serde_json::from_str::<Quantity>("\"-1\"").is_err());
    }
}
