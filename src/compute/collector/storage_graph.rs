//! Connect existing bounded readers. No mount/format/activation/table or raw-device probes.
use super::linux::Linux;
use crate::compute::profile::{
    self, Collection, Issue, Quantity, StorageDevice,
    interconnect::{Enumeration, Identifier, IdentityScope, ViewScope},
    storage::{Endpoint, Facts, Node, Relation, RelationSet, Relationship, Role, StorageReport},
};
use std::collections::{BTreeMap, BTreeSet};

pub fn identifier(namespace: &str, value: &str, scope: IdentityScope) -> Identifier {
    Identifier {
        namespace: namespace.into(),
        value: value.into(),
        scope,
    }
}

pub fn node(device: &mut StorageDevice) -> &mut Node {
    device.topology.get_or_insert_with(Node::default)
}

pub fn edge(from: &str, to: &str, relationship: Relationship, role: Option<Role>) -> Relation {
    Relation {
        from: from.into(),
        to: Endpoint {
            node: Some(to.into()),
            identifiers: vec![],
        },
        relationship,
        role,
        range: None,
    }
}

// Udev properties are explicitly cache observations, not a filesystem probe or
// proof of UUID uniqueness. Never upload labels, mount paths or encryption data.
pub fn block(linux: &mut Linux, device: &mut StorageDevice, major_minor: Option<&str>) {
    let base = format!("/sys/class/block/{}", device.name);
    let Some(number) = major_minor else {
        node(device);
        linux.issue(&device.name, "block_identity_unavailable");
        return;
    };
    let sequence = linux.number(&format!("{base}/diskseq"));
    let block = Facts::Block {
        major_minor: number.into(),
        virtual_device: std::fs::canonicalize(linux.path(&base))
            .ok()
            .and_then(|path| {
                path.strip_prefix(linux.path("/sys/devices"))
                    .ok()
                    .map(|relative| {
                        relative
                            .components()
                            .any(|part| part.as_os_str() == "virtual")
                    })
            }),
        read_only: linux.boolean(&format!("{base}/ro")),
        disk_sequence: sequence.map(Quantity),
        partition_start_bytes: linux
            .number(&format!("{base}/start"))
            .and_then(|n| n.checked_mul(512))
            .map(Quantity),
    };
    let mut facts = Node {
        facts: vec![block],
        ..Node::default()
    };
    for (namespace, value) in [
        ("linux.wwid", device.wwid.as_ref()),
        ("linux.dmUuid", device.details.get("deviceMapperUuid")),
    ] {
        if let Some(value) = value {
            facts
                .identifiers
                .push(identifier(namespace, value, IdentityScope::Device));
        }
    }
    if let Some(value) = linux.small(&format!("{base}/md/uuid")) {
        facts
            .identifiers
            .push(identifier("linux.mdUuid", &value, IdentityScope::Device));
    }
    if let Some(level) = device.details.get("raidLevel") {
        facts.facts.push(Facts::Raid {
            level: Some(level.clone()),
            members: device.details.get("raidDisks").and_then(|v| v.parse().ok()),
        });
    }
    if let Some(properties) = linux.text(&format!("/run/udev/data/b{number}"), false) {
        for line in properties.lines() {
            if let Some(kind) = line.strip_prefix("E:ID_FS_TYPE=").filter(|s| {
                !s.is_empty()
                    && s.len() <= 64
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            }) {
                facts.facts.push(Facts::Signature {
                    api: "udev.cache".into(),
                    signature_type: kind.into(),
                });
            }
            for (key, namespace) in [
                ("E:ID_FS_UUID=", "udev.ID_FS_UUID"),
                ("E:ID_PART_ENTRY_UUID=", "udev.ID_PART_ENTRY_UUID"),
            ] {
                if let Some(value) = line
                    .strip_prefix(key)
                    .filter(|v| !v.is_empty() && v.len() <= 256 && !v.chars().any(char::is_control))
                {
                    facts
                        .identifiers
                        .push(identifier(namespace, value, IdentityScope::Device));
                }
            }
        }
    }
    if sequence != linux.number(&format!("{base}/diskseq"))
        || linux.small(&format!("{base}/dev")).as_deref() != Some(number)
    {
        linux.issue(&device.name, "block_identity_changed_during_read");
        device.topology = Some(Node::default());
        return;
    }
    device.topology = Some(facts);
}

fn normalized_lvm(value: &str) -> String {
    value.chars().filter(|c| *c != '-').collect()
}

// Exact VG+LV UUID evidence only. Ambiguous aliases remain separate observations.
fn merge_lvm(
    devices: &mut Vec<StorageDevice>,
    issues: &mut Vec<Issue>,
) -> BTreeMap<String, String> {
    let mut aliases = BTreeMap::new();
    let mut remove = BTreeSet::new();
    for index in 0..devices.len() {
        if devices[index].kind != "lvmLogicalVolume" {
            continue;
        }
        let facts = devices[index].topology.as_ref().map(|n| &n.facts);
        let Some((uuid, vg)) = facts.into_iter().flatten().find_map(|f| match f {
            Facts::LvmLv { uuid, vg_uuid, .. } => Some((uuid.clone(), vg_uuid.clone())),
            _ => None,
        }) else {
            continue;
        };
        let (vg_id, lv_id) = (normalized_lvm(&vg), normalized_lvm(&uuid));
        if [&vg_id, &lv_id]
            .iter()
            .any(|id| id.len() != 32 || !id.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            continue;
        }
        let key = format!("LVM-{vg_id}{lv_id}");
        let matches: Vec<_> = devices
            .iter()
            .enumerate()
            .filter_map(|(i, d)| {
                (d.kind == "block" && d.details.get("deviceMapperUuid") == Some(&key)).then_some(i)
            })
            .collect();
        if matches.len() > 1 {
            if issues.len() < 128 {
                issues.push(Issue {
                    field: "lvm".into(),
                    code: "ambiguous_block_alias".into(),
                });
            }
            continue;
        }
        let Some(&target) = matches.first() else {
            continue;
        };
        let prior = devices[index].clone();
        let target_name = devices[target].name.clone();
        aliases.insert(prior.name.clone(), target_name);
        let to = node(&mut devices[target]);
        to.aliases.push(prior.name);
        if let Some(facts) = prior.topology {
            to.identifiers.extend(facts.identifiers);
            to.facts.extend(facts.facts);
        }
        // Preserve native LV details and Linux block inventory on the same record.
        for (key, value) in prior.details {
            devices[target].details.entry(key).or_insert(value);
        }
        remove.insert(index);
    }
    let mut index = 0;
    devices.retain(|_| {
        let keep = !remove.contains(&index);
        index += 1;
        keep
    });
    aliases
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep native evidence and its query provenance together"
)]
pub fn report(linux: &mut Linux, mut devices: Vec<StorageDevice>) -> StorageReport {
    for device in &mut devices {
        node(device);
    }
    let aliases = merge_lvm(&mut devices, &mut linux.issues);
    let mut relations = Vec::new();
    let mut lvm = Vec::new();
    let mut zfs = Vec::new();
    for d in &devices {
        if d.kind == "partition" {
            if let Some(parent) = &d.parent {
                relations.push(edge(&d.name, parent, Relationship::PartitionOf, None));
            }
        } else if d.kind == "block" {
            for child in &d.components {
                relations.push(edge(&d.name, child, Relationship::BackedBy, None));
            }
        }
        for fact in &d.topology.as_ref().unwrap().facts {
            match fact {
                Facts::LvmPv {
                    vg_uuid: Some(vg), ..
                }
                | Facts::LvmLv { vg_uuid: vg, .. } => lvm.push(edge(
                    &d.name,
                    &format!("lvm-vg:{vg}"),
                    Relationship::MemberOf,
                    None,
                )),
                Facts::ZfsDataset { pool_guid, .. } => {
                    zfs.push(edge(
                        &d.name,
                        &format!("zfs-pool:{pool_guid}"),
                        Relationship::AllocatesFrom,
                        None,
                    ));
                    if let Some(parent) =
                        d.parent.as_ref().filter(|p| p.starts_with("zfs-dataset:"))
                    {
                        zfs.push(edge(&d.name, parent, Relationship::NamespaceParent, None));
                    }
                }
                _ => {}
            }
        }
        if matches!(d.kind.as_str(), "zfsPool" | "zfsVdev") {
            for child in &d.components {
                // The existing libzfs tree includes spares and L2ARC. Without
                // allocation-class evidence containment is not data backing.
                zfs.push(edge(&d.name, child, Relationship::Contains, None));
            }
        }
        if let Some((vg, segments)) =
            d.topology
                .as_ref()
                .unwrap()
                .facts
                .iter()
                .find_map(|f| match f {
                    Facts::LvmLv {
                        vg_uuid,
                        segment_types,
                        ..
                    } => Some((vg_uuid, segment_types)),
                    _ => None,
                })
        {
            let thin = segments.iter().any(|s| s == "thin");
            let cache = segments
                .iter()
                .any(|s| matches!(s.as_str(), "cache" | "writecache"));
            let snapshot = thin || segments.iter().any(|s| s == "snapshot");
            let pool = if thin {
                (Relationship::AllocatesFrom, None)
            } else if cache {
                (Relationship::BackedBy, Some(Role::Cache))
            } else {
                (Relationship::UsesPool, None)
            };
            let origin = if snapshot {
                (Relationship::SnapshotOf, None)
            } else if cache {
                (Relationship::BackedBy, Some(Role::Data))
            } else {
                (Relationship::Origin, None)
            };
            for (key, relationship, role) in [
                ("pool_lv_uuid", pool.0, pool.1),
                ("data_lv_uuid", Relationship::BackedBy, Some(Role::Data)),
                (
                    "metadata_lv_uuid",
                    Relationship::BackedBy,
                    Some(Role::Metadata),
                ),
                ("origin_uuid", origin.0, origin.1),
            ] {
                if let Some(uuid) = d.details.get(key) {
                    lvm.push(edge(
                        &d.name,
                        &format!("lvm-lv:{vg}:{uuid}"),
                        relationship,
                        role,
                    ));
                }
            }
        }
    }
    let mut mounted = Vec::new();
    mounts(linux, &mut devices, &mut mounted);
    let names: BTreeSet<_> = devices.iter().map(|d| d.name.clone()).collect();
    let queries = [
        ("linux.sysfs", relations, "sysfs"),
        ("lvm2cmd.fullreport", lvm, "lvm"),
        ("libzfs", zfs, "zfs"),
        ("linux.mountinfo", mounted, "mountinfo"),
    ];
    let mut reports = Vec::new();
    for (api, mut relations, source) in queries {
        let mut issues: Vec<_> = linux
            .issues
            .iter()
            .filter(|i| {
                i.field == source
                    || i.field == "native" && matches!(source, "lvm" | "zfs")
                    || source == "sysfs" && i.field.starts_with("/sys/")
                    || source == "mountinfo" && i.field == "/proc/self/mountinfo"
            })
            .cloned()
            .collect();
        let failed = !issues.is_empty()
            && relations.is_empty()
            && matches!(source, "lvm" | "zfs" | "mountinfo");
        for link in &mut relations {
            if let Some(target) = &mut link.to.node {
                if let Some(canonical) = aliases.get(target) {
                    *target = canonical.clone();
                }
                if !names.contains(target) {
                    link.to.identifiers.push(identifier(
                        "storage.reportName",
                        target,
                        IdentityScope::Report,
                    ));
                    link.to.node = None;
                    linux.issue("storage.relations", "target_not_visible");
                    if issues.len() < 128 {
                        issues.push(Issue {
                            field: "storage.relations".into(),
                            code: "target_not_visible".into(),
                        });
                    }
                }
            }
        }
        let mut seen = BTreeSet::new();
        relations.retain(|r| seen.insert(serde_json::to_string(r).unwrap()));
        relations.sort_by_cached_key(|r| serde_json::to_string(r).unwrap());
        let result = if failed {
            Collection {
                quality: profile::Quality::Unavailable,
                data: None,
                issues,
            }
        } else {
            Collection::collected(relations, issues)
        };
        reports.push(RelationSet {
            api: api.into(),
            enumeration: Enumeration::Unknown,
            result,
        });
    }
    for device in &mut devices {
        let metadata = device.topology.as_mut().unwrap();
        metadata.identifiers.sort_by(|a, b| {
            (&a.namespace, &a.value, a.scope).cmp(&(&b.namespace, &b.value, b.scope))
        });
        metadata.aliases.sort();
        metadata
            .facts
            .sort_by_cached_key(|fact| serde_json::to_string(fact).unwrap());
        device.filesystem_mounts.sort_by_key(|mount| mount.id);
    }
    devices.sort_by(|a, b| a.name.cmp(&b.name));
    StorageReport {
        scope: ViewScope::ApiVisible,
        devices,
        relations: reports,
    }
}

fn mounts(linux: &mut Linux, devices: &mut Vec<StorageDevice>, relations: &mut Vec<Relation>) {
    let Some(text) = linux.text("/proc/self/mountinfo", true) else {
        return;
    };
    let blocks: BTreeMap<_, _> = devices
        .iter()
        .filter_map(|d| {
            d.topology.as_ref()?.facts.iter().find_map(|f| match f {
                Facts::Block { major_minor, .. } => Some((major_minor.clone(), d.name.clone())),
                _ => None,
            })
        })
        .collect();
    let mut filesystems = BTreeSet::new();
    for line in text.lines().take(profile::MAX_NODES) {
        let Some((left, right)) = line.split_once(" - ") else {
            linux.issue("mountinfo", "invalid_record");
            continue;
        };
        let fields: Vec<_> = left.split_whitespace().collect();
        let after: Vec<_> = right.split_whitespace().collect();
        if fields.len() < 6 || after.len() < 3 {
            linux.issue("mountinfo", "invalid_record");
            continue;
        }
        let (Ok(id), Ok(parent)) = (fields[0].parse::<u32>(), fields[1].parse::<u32>()) else {
            linux.issue("mountinfo", "invalid_identity");
            continue;
        };
        let Some(block) = blocks.get(fields[2]) else {
            continue;
        };
        if devices.len() + 2 > profile::MAX_NODES {
            linux.issue("storage", "node_limit");
            break;
        }
        let fs = format!("filesystem:{}:{}", fields[2], after[0]);
        if filesystems.insert(fs.clone()) {
            let ids = devices
                .iter()
                .find(|d| &d.name == block)
                .and_then(|d| d.topology.as_ref())
                .filter(|n| n.facts.iter().any(|f| matches!(f, Facts::Signature { signature_type, .. } if signature_type == after[0])))
                .map_or_else(Vec::new, |n| {
                    n.identifiers
                        .iter()
                        .filter(|id| id.namespace == "udev.ID_FS_UUID")
                        .cloned()
                        .collect()
                });
            devices.push(StorageDevice {
                name: fs.clone(),
                kind: "filesystem".into(),
                topology: Some(Node {
                    identifiers: ids,
                    aliases: vec![],
                    facts: vec![Facts::Filesystem {
                        filesystem: after[0].into(),
                    }],
                }),
                ..StorageDevice::default()
            });
            relations.push(edge(&fs, block, Relationship::FilesystemOn, None));
            if matches!(after[0], "btrfs" | "zfs") {
                linux.issue(
                    "storage.filesystems",
                    "filesystem_internal_topology_not_collected",
                );
            }
        }
        let name = format!("mount:{id}");
        devices.push(StorageDevice {
            name: name.clone(),
            kind: "mount".into(),
            topology: Some(Node {
                facts: vec![Facts::Mount {
                    mount_id: id,
                    parent_mount_id: parent,
                    read_only: fields[5].split(',').any(|v| v == "ro"),
                    filesystem_read_only: Some(after[2].split(',').any(|v| v == "ro")),
                    system_root: fields[4] == "/",
                    subtree: fields[3] != "/",
                }],
                ..Node::default()
            }),
            ..StorageDevice::default()
        });
        relations.push(edge(&name, &fs, Relationship::MountOf, None));
    }
}

#[cfg(test)]
mod tests;
