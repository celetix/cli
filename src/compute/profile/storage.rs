//! Storage observations, not offer eligibility, reservations or execution authority.
//! Names identify records within this source report. Identifiers are evidence, not
//! globally unique keys: cloned filesystem UUIDs must never merge devices.
use super::interconnect::{Enumeration, Identifier, ViewScope};
use super::{
    Collection, MAX_NODES, MAX_SECTION_BYTES, ProfileData, Quality, Quantity, Section,
    StorageDevice,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageReport {
    pub scope: ViewScope,
    pub devices: Vec<StorageDevice>,
    pub relations: Vec<RelationSet>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Node {
    pub identifiers: Vec<Identifier>,
    pub aliases: Vec<String>,
    pub facts: Vec<Facts>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Facts {
    Block {
        major_minor: String,
        virtual_device: Option<bool>,
        read_only: Option<bool>,
        disk_sequence: Option<Quantity>,
        partition_start_bytes: Option<Quantity>,
    },
    Filesystem {
        filesystem: String,
    },
    Signature {
        api: String,
        signature_type: String,
    },
    Mount {
        mount_id: u32,
        parent_mount_id: u32,
        read_only: bool,
        filesystem_read_only: Option<bool>,
        system_root: bool,
        subtree: bool,
    },
    DeviceMapper {
        targets: Vec<String>,
    },
    Raid {
        level: Option<String>,
        members: Option<u32>,
    },
    LvmPv {
        uuid: String,
        vg_uuid: Option<String>,
    },
    LvmVg {
        uuid: String,
        extent_bytes: Option<Quantity>,
    },
    LvmLv {
        uuid: String,
        vg_uuid: String,
        reported_size_bytes: Option<Quantity>,
        segment_types: Vec<String>,
    },
    ZfsPool {
        guid: String,
    },
    ZfsVdev {
        guid: String,
        pool_guid: String,
        vdev_type: String,
    },
    ZfsDataset {
        guid: String,
        pool_guid: String,
        dataset_type: String,
    },
    // Representable now; collecting these facts requires a qualified Btrfs reader.
    BtrfsSubvolume {
        filesystem_uuid: String,
        subvolume_id: Quantity,
        uuid: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Relationship {
    PartitionOf,
    MemberOf,
    BackedBy,
    AllocatesFrom,
    UsesPool,
    Origin,
    FilesystemOn,
    MountOf,
    SnapshotOf,
    NamespaceParent,
    Contains,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Role {
    Data,
    Metadata,
    Cache,
    Log,
    Spare,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Endpoint {
    pub node: Option<String>,
    pub identifiers: Vec<Identifier>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Relation {
    pub from: String,
    pub to: Endpoint,
    pub relationship: Relationship,
    pub role: Option<Role>,
    // Actual queried mapping only, never VG membership interpreted as extents.
    pub range: Option<MappingRange>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[allow(
    clippy::struct_field_names,
    reason = "Every wire quantity retains its unit"
)]
pub struct MappingRange {
    pub source_offset_bytes: Quantity,
    pub target_offset_bytes: Quantity,
    pub length_bytes: Quantity,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RelationSet {
    pub api: String,
    pub enumeration: Enumeration,
    pub result: Collection<Vec<Relation>>,
}

impl StorageReport {
    /// Validate bounded facts and same-report references without turning an
    /// incomplete API-visible graph into a complete host/allocation claim.
    ///
    /// # Panics
    /// Only if an internal invariant changes after node/reference validation.
    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "Bounded graph validation and iterative cycle detection stay together"
    )]
    pub fn valid(&self) -> bool {
        if self.devices.len() > MAX_NODES || self.relations.len() > 64 {
            return false;
        }
        let Ok(value) = serde_json::to_value(self) else {
            return false;
        };
        if !bounded(&value, 0)
            || serde_json::to_vec(&value).map_or(true, |v| v.len() > MAX_SECTION_BYTES)
        {
            return false;
        }
        let mut names = BTreeSet::new();
        let mut aliases = BTreeSet::new();
        for device in &self.devices {
            if device.name.is_empty()
                || !names.insert(device.name.as_str())
                || device.topology.is_none()
            {
                return false;
            }
        }
        for device in &self.devices {
            let node = device.topology.as_ref().unwrap();
            if node
                .identifiers
                .iter()
                .any(|id| id.namespace.is_empty() || id.value.is_empty())
                || node
                    .aliases
                    .iter()
                    .any(|id| id.is_empty() || names.contains(id.as_str()) || !aliases.insert(id))
                || node.facts.iter().any(|fact| !fact.valid())
            {
                return false;
            }
        }
        let mut unique = BTreeSet::new();
        // Containment runs opposite to membership/allocation. Check each relation
        // family independently, not a union that rejects legitimate pool sharing.
        let mut graphs: [BTreeMap<&str, Vec<&str>>; 4] = Default::default();
        for query in &self.relations {
            if query.api.is_empty()
                || !collection_valid(&query.result)
                || query.enumeration == Enumeration::Complete
                    && query.result.quality != Quality::Complete
            {
                return false;
            }
            for link in query.result.data.iter().flatten() {
                if !names.contains(link.from.as_str())
                    || link
                        .to
                        .node
                        .as_ref()
                        .is_some_and(|id| id == &link.from || !names.contains(id.as_str()))
                    || link.to.node.is_none() && link.to.identifiers.is_empty()
                    || link
                        .to
                        .identifiers
                        .iter()
                        .any(|id| id.namespace.is_empty() || id.value.is_empty())
                    || link.range.as_ref().is_some_and(|r| {
                        r.length_bytes.0 == 0
                            || r.source_offset_bytes
                                .0
                                .checked_add(r.length_bytes.0)
                                .is_none()
                            || r.target_offset_bytes
                                .0
                                .checked_add(r.length_bytes.0)
                                .is_none()
                    })
                {
                    return false;
                }
                let key = serde_json::to_string(link).unwrap();
                if !unique.insert(key) {
                    return false;
                }
                if let Some(target) = &link.to.node {
                    let family = match link.relationship {
                        Relationship::Contains => 1,
                        Relationship::MemberOf | Relationship::NamespaceParent => 2,
                        Relationship::SnapshotOf | Relationship::Origin => 3,
                        _ => 0,
                    };
                    graphs[family].entry(&link.from).or_default().push(target);
                }
            }
        }
        // Iterative topological removal: bounded and no recursive stack on hostile chains.
        for dependencies in graphs {
            let mut indegree: BTreeMap<&str, usize> = names.iter().map(|id| (*id, 0)).collect();
            for targets in dependencies.values() {
                for target in targets {
                    *indegree.get_mut(target).unwrap() += 1;
                }
            }
            let mut queue: Vec<_> = indegree
                .iter()
                .filter_map(|(id, n)| (*n == 0).then_some(*id))
                .collect();
            let mut visited = 0;
            while let Some(id) = queue.pop() {
                visited += 1;
                for target in dependencies.get(id).into_iter().flatten() {
                    let n = indegree.get_mut(target).unwrap();
                    *n -= 1;
                    if *n == 0 {
                        queue.push(*target);
                    }
                }
            }
            if visited != names.len() {
                return false;
            }
        }
        true
    }
}

impl Facts {
    fn valid(&self) -> bool {
        match self {
            Self::Block { major_minor, .. } => major_minor
                .split_once(':')
                .is_some_and(|(a, b)| a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok()),
            Self::Filesystem { filesystem } => !filesystem.is_empty(),
            Self::Mount { mount_id, .. } => *mount_id != 0,
            Self::LvmPv { uuid, .. } | Self::LvmVg { uuid, .. } => !uuid.is_empty(),
            Self::LvmLv { uuid, vg_uuid, .. } => !uuid.is_empty() && !vg_uuid.is_empty(),
            Self::ZfsPool { guid } => guid.parse::<u64>().is_ok(),
            Self::ZfsVdev {
                guid, pool_guid, ..
            }
            | Self::ZfsDataset {
                guid, pool_guid, ..
            } => guid.parse::<u64>().is_ok() && pool_guid.parse::<u64>().is_ok(),
            Self::BtrfsSubvolume {
                filesystem_uuid, ..
            } => !filesystem_uuid.is_empty(),
            _ => true,
        }
    }
}

fn bounded(value: &serde_json::Value, depth: u8) -> bool {
    if depth > 20 {
        return false;
    }
    match value {
        serde_json::Value::String(s) => s.len() <= 2048 && !s.chars().any(char::is_control),
        serde_json::Value::Array(a) => {
            a.len() <= MAX_NODES && a.iter().all(|v| bounded(v, depth + 1))
        }
        serde_json::Value::Object(o) => {
            o.len() <= MAX_NODES
                && o.iter().all(|(k, v)| {
                    k.len() <= 256 && !k.chars().any(char::is_control) && bounded(v, depth + 1)
                })
        }
        _ => true,
    }
}

fn collection_valid<T>(value: &Collection<T>) -> bool {
    matches!(value.quality, Quality::Complete | Quality::Partial) == value.data.is_some()
        && value.issues.len() <= 128
        && (value.quality != Quality::Complete || value.issues.is_empty())
}

/// Down-project a clone before wire hashing. Old JSONB stays in its old shape;
/// neither old-agent ingress nor unrelated profile updates normalize it eagerly.
pub fn compatible(section: &mut Section, supported: bool) {
    if supported {
        return;
    }
    if let Some(ProfileData::StorageGraph(report)) = &section.last_good {
        let devices = report
            .devices
            .iter()
            .filter(|d| !matches!(d.kind.as_str(), "filesystem" | "mount" | "btrfsSubvolume"))
            .cloned()
            .map(|mut d| {
                d.topology = None;
                d
            })
            .collect();
        section.last_good = Some(ProfileData::Storage(devices));
    }
    if let Some(ProfileData::Storage(devices)) = &mut section.last_good {
        for device in devices {
            device.topology = None;
        }
    }
}

#[cfg(test)]
mod tests;
