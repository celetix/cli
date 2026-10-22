//! Observed single-host device connectivity. Not allocation or isolation authority.
use super::{Collection, MachineProfile, PciDevice, ProfileData, Quality, Quantity, Source};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

macro_rules! record {
    ($name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        #[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub struct $name { $(pub $field: $ty),* }
    };
}

macro_rules! choice {
    ($name:ident { $($variant:ident),* $(,)? }) => {
        #[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
        #[serde(rename_all = "camelCase")]
        #[allow(clippy::enum_variant_names, reason = "Wire units retain their explicit dimension")]
        pub enum $name { $($variant),* }
    };
}

choice!(Enumeration {
    Complete,
    Partial,
    Unknown
});
choice!(ViewScope {
    Host,
    SelectedDevices,
    ApiVisible,
    Unknown
});
choice!(IdentityScope {
    Device,
    Boot,
    Driver,
    Report
});
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum DeviceKind {
    Gpu,
    Npu,
    Compute,
    Switch,
    Board,
    Partition,
    #[default]
    Unknown,
}

choice!(LinkTechnology {
    Pcie,
    NvLink,
    NvLinkC2c,
    Xgmi,
    XeLink,
    Ethernet
});
choice!(LinkScope {
    Port,
    Bundle,
    DevicePair
});
choice!(EndpointScope {
    Host,
    OutsideHost,
    Unknown
});
choice!(Direction {
    Tx,
    Rx,
    Bidirectional,
    Unspecified
});
choice!(RateKind {
    Maximum,
    Negotiated,
    Reported
});
choice!(RateScope {
    LocalPort,
    DeviceAggregate,
    DevicePairAggregate
});
choice!(RateUnit {
    BytesPerSecond,
    MegabytesPerSecond,
    GigabytesPerSecond,
    BitsPerSecond
});
choice!(CapabilityStatus {
    Supported,
    Unsupported,
    Unknown
});
choice!(MemoryRelationship {
    Dedicated,
    SharedWithHost,
    PartitionOf,
    Unresolved
});

// API name/version and explicit query scope are retained even for empty/failed results.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FactSet<T> {
    pub api: String,
    pub api_version: Option<String>,
    pub targets: Vec<NodeRef>,
    pub enumeration: Enumeration,
    pub result: Collection<Vec<T>>,
}

record!(ReportScope { kind: ViewScope, targets: Vec<NodeRef> });

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceReport {
    pub devices: Vec<Device>,
    #[serde(default)]
    pub links: Vec<FactSet<LinkObservation>>,
    #[serde(default)]
    pub peers: Vec<FactSet<PeerAccess>>,
    #[serde(default)]
    pub memory_relations: Vec<FactSet<MemoryRelation>>,
    #[serde(default)]
    pub partitioning: Vec<FactSet<PartitionFacts>>,
    #[serde(default)]
    pub fabric: Vec<FactSet<FabricFacts>>,
}

// Existing product/driver/firmware/compute specification fields remain in production Device.
// pciAddresses=None means unknown; Some([]) means reported no direct PCI function.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Device {
    pub id: String,
    pub kind: DeviceKind,
    pub vendor: String,
    pub name: Option<String>,
    pub identifiers: Vec<Identifier>,
    pub parent: Option<NodeRef>,
    pub pci_addresses: Option<Vec<String>>,
    pub host_numa_nodes: Option<Vec<u32>>,
    pub cpu_affinity: Option<String>,
    pub properties: Vec<NativeValue>,
    // Existing specification fields remain lossless, including legacy identity metadata.
    pub identity_kind: String,
    pub pci_address: Option<String>,
    pub architecture: Option<String>,
    pub driver_version: Option<String>,
    pub firmware_version: Option<String>,
    pub vbios_version: Option<String>,
    pub board_part_number: Option<String>,
    pub reported_memory_bytes: Option<Quantity>,
    pub memory_kind: String,
    pub memory_relationship: String,
    pub compute_capability: Option<String>,
    pub compute_units: Option<u32>,
    pub compute_unit_kind: Option<String>,
    pub memory_bus_bits: Option<u32>,
    pub maximum_graphics_mhz: Option<u32>,
    pub maximum_memory_mhz: Option<u32>,
    pub default_power_mw: Option<Quantity>,
    pub minimum_power_mw: Option<Quantity>,
    pub maximum_power_mw: Option<Quantity>,
    pub ecc_current: Option<bool>,
    pub ecc_pending: Option<bool>,
    pub mig_current: Option<bool>,
    pub mig_pending: Option<bool>,
    pub display_active: Option<bool>,
    pub multi_gpu_board: Option<bool>,
    pub board_id: Option<u32>,
    // Only legacy readers/writers use this field. Modern observations live in DeviceReport.
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "links")]
    pub legacy_links: Vec<LegacyDeviceLink>,
    pub details: BTreeMap<String, String>,
}
record!(LegacyDeviceLink { index: u32, active: Option<bool>, version: Option<u32>, remote_pci_address: Option<String> });
record!(Identifier {
    namespace: String,
    value: String,
    scope: IdentityScope
});

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum NodeRef {
    Device { source: Source, id: String },
    Pci { address: String },
    CpuPackage { id: i32 },
    NumaNode { id: u32 },
    Memory { id: String },
}

record!(AcsFacts { supported: bool, capability_bits: Option<u16>, control_bits: Option<u16> });

// Node resolution may be absent while real remote UUID/BDF/GUID/port observations exist.
// Ports are API/device scoped; zero is valid. They are not invented chassis connector IDs.
record!(Port {
    namespace: String,
    value: String
});
record!(Endpoint {
    node: Option<NodeRef>, identifiers: Vec<Identifier>, port: Option<Port>,
    reported_type: Option<NativeValue>, scope: EndpointScope,
});
record!(LinkObservation {
    id: String, technology: LinkTechnology, scope: LinkScope,
    local: Endpoint, remote: Option<Endpoint>,
    version: Option<u32>, reported_link_count: Option<u32>, reported_hop_count: Option<u32>,
    state: Option<NativeValue>, rates: Vec<ReportedRate>,
});
record!(NativeValue {
    namespace: String,
    value: Scalar
});

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(untagged)]
pub enum Scalar {
    Flag(bool),
    Code(i64),
    Text(String),
}

record!(ReportedRate {
    value: Quantity,
    unit: RateUnit,
    direction: Direction,
    kind: RateKind,
    scope: RateScope,
});
record!(CapabilityResult { status: CapabilityStatus, reported: Option<NativeValue> });
record!(PeerAccess {
    from: NodeRef, to: NodeRef, transport: Option<LinkTechnology>,
    access: Option<CapabilityResult>, read: Option<CapabilityResult>,
    write: Option<CapabilityResult>, atomics: Option<CapabilityResult>,
    relationship: Option<NativeValue>, distance: Option<Quantity>,
});
record!(MemoryRelation {
    device: NodeRef, domain: Option<NodeRef>, relationship: MemoryRelationship,
    reported_bytes: Option<Quantity>,
});

// Different partition mechanisms are not flattened into a fictional universal slice.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum PartitionFacts {
    NvidiaMig {
        device: NodeRef,
        current: Option<bool>,
        pending: Option<bool>,
        profiles: Option<Vec<MigProfile>>,
        instances: Option<Vec<NodeRef>>,
    },
    Amd {
        device: NodeRef,
        compute_modes: Option<Vec<String>>,
        memory_modes: Option<Vec<String>>,
        current_compute_mode: Option<String>,
        current_memory_mode: Option<String>,
    },
    Sriov {
        function: NodeRef,
        total_vfs: Option<u32>,
        enabled_vfs: Option<u32>,
        virtual_functions: Option<Vec<NodeRef>>,
    },
    FabricManager {
        api_version: u32,
        supported: Option<Vec<FabricPartition>>,
        activated_ids: Option<Vec<u32>>,
    },
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum MigProfileScope {
    GpuInstance,
    ComputeInstance {
        gpu_instance_id: u32,
        engine_profile_id: u32,
    },
}

record!(MigProfile {
    scope: MigProfileScope, id: u32, slice_count: Option<u32>,
    memory_size_megabytes: Option<Quantity>, multiprocessor_count: Option<u32>,
});
record!(FabricPartition { id: u32, members: Vec<FabricMember> });
record!(FabricMember {
    device: Option<NodeRef>, physical_id: u32, uuid: Option<String>, pci_address: Option<String>,
    available_nvlinks: Option<u32>, maximum_nvlinks: Option<u32>,
    line_rate_megabytes_per_second: Option<Quantity>,
});
record!(FabricFacts {
    device: NodeRef, api_version: u32, state: NativeValue, status: Option<NativeValue>,
    cluster_uuid: Option<String>, cliques: Option<Vec<FabricClique>>,
    health_mask: Option<Quantity>, health_summary: Option<NativeValue>,
});
record!(FabricClique { kind: u8, id: u32 });

#[allow(
    dead_code,
    reason = "Read-only graph APIs are shared with Core; the agent only collects facts"
)]
pub mod derive;
mod validate;

#[cfg(test)]
#[allow(
    clippy::assert_is_empty,
    clippy::items_after_statements,
    reason = "Fixture tests assert absence and keep one-off helpers next to their cases"
)]
mod tests;
