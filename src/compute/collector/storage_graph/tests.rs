use super::*;
use crate::compute::profile::storage::Facts;

fn block_device(name: &str, number: &str) -> StorageDevice {
    StorageDevice {
        name: name.into(),
        kind: "block".into(),
        topology: Some(Node {
            facts: vec![Facts::Block {
                major_minor: number.into(),
                virtual_device: Some(false),
                read_only: Some(false),
                disk_sequence: Some(Quantity(1)),
                partition_start_bytes: None,
            }],
            ..Node::default()
        }),
        ..StorageDevice::default()
    }
}

#[test]
fn mount_aliases_share_filesystem_without_uploading_paths_or_merging_uuid_clones() {
    let root = std::env::temp_dir().join(format!("celetix-storage-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(root.join("proc/self")).unwrap();
    std::fs::write(root.join("proc/self/mountinfo"), "31 20 8:1 / / rw - xfs /dev/sda1 rw\n32 20 8:1 /private /secret/path ro - xfs /dev/sda1 rw\n33 20 8:2 / /other rw - xfs /dev/sdb1 rw\n").unwrap();
    let mut linux = Linux {
        root: root.clone(),
        issues: vec![],
    };
    let mut devices = vec![block_device("sda1", "8:1"), block_device("sdb1", "8:2")];
    for d in &mut devices {
        node(d).facts.push(Facts::Signature {
            api: "udev.cache".into(),
            signature_type: "xfs".into(),
        });
        node(d).identifiers.push(identifier(
            "udev.ID_FS_UUID",
            "cloned-uuid",
            IdentityScope::Device,
        ));
    }
    let graph = report(&mut linux, devices);
    assert!(graph.valid());
    assert_eq!(
        graph
            .devices
            .iter()
            .filter(|d| d.kind == "filesystem")
            .count(),
        2
    );
    assert_eq!(
        graph.devices.iter().filter(|d| d.kind == "mount").count(),
        3
    );
    let encoded = serde_json::to_string(&graph).unwrap();
    assert!(!encoded.contains("secret") && !encoded.contains("private"));
    assert!(
        graph
            .devices
            .iter()
            .flat_map(|d| &d.topology.as_ref().unwrap().facts)
            .any(|f| matches!(
                f,
                Facts::Mount {
                    system_root: true,
                    ..
                }
            ))
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn exact_lvm_alias_merge_preserves_thin_pool_roles_and_unresolved_targets() {
    let (vg, lv) = ("v".repeat(32), "l".repeat(32));
    let alias = format!("lvm-lv:{vg}:{lv}");
    let data = serde_json::json!({"report":[{"vg":[{"vg_uuid":vg, "vg_size":"1000"}], "lv":[
        {"lv_uuid":lv, "vg_uuid":vg, "lv_size":"2000", "pool_lv_uuid":"pool-1"},
        {"lv_uuid":"pool-1", "vg_uuid":vg, "lv_size":"1000", "data_lv_uuid":"data-1", "metadata_lv_uuid":"meta-1"}
    ], "seg":[{"lv_uuid":lv, "vg_uuid":vg, "segtype":"thin"}]}]});
    let mut devices = super::super::storage_native::lvm_devices(&data).unwrap();
    let mut dm = block_device("dm-0", "253:0");
    dm.capacity_bytes = Some(Quantity(1500));
    dm.details
        .insert("deviceMapperUuid".into(), format!("LVM-{vg}{lv}"));
    devices.push(dm);
    let mut linux = Linux {
        root: std::env::temp_dir().join(uuid::Uuid::new_v4().to_string()),
        issues: vec![],
    };
    let graph = report(&mut linux, devices);
    assert!(graph.valid());
    assert!(!graph.devices.iter().any(|d| d.name == alias));
    let dm = graph.devices.iter().find(|d| d.name == "dm-0").unwrap();
    assert_eq!(dm.topology.as_ref().unwrap().aliases, [alias]);
    assert_eq!(dm.capacity_bytes, Some(Quantity(1500)));
    assert!(dm.topology.as_ref().unwrap().facts.iter().any(|f| matches!(
        f,
        Facts::LvmLv {
            reported_size_bytes: Some(Quantity(2000)),
            ..
        }
    )));
    let links = graph.relations[1].result.data.as_ref().unwrap();
    assert!(
        links
            .iter()
            .any(|r| r.from == "dm-0" && r.relationship == Relationship::AllocatesFrom)
    );
    assert!(
        links
            .iter()
            .any(|r| r.role == Some(Role::Metadata) && r.to.node.is_none())
    );
    assert!(linux.issues.iter().any(|i| i.code == "target_not_visible"));
}

#[test]
fn cached_signature_ids_are_not_promoted_across_different_signature_types() {
    let root = std::env::temp_dir().join(format!("celetix-storage-cache-{}", uuid::Uuid::new_v4()));
    for path in ["sys/class/block/sda", "run/udev/data", "proc/self"] {
        std::fs::create_dir_all(root.join(path)).unwrap();
    }
    std::fs::write(root.join("sys/class/block/sda/dev"), "8:0").unwrap();
    std::fs::write(root.join("sys/class/block/sda/diskseq"), "1").unwrap();
    std::fs::write(root.join("sys/class/block/sda/ro"), "0").unwrap();
    std::fs::write(
        root.join("proc/self/mountinfo"),
        "31 20 8:0 / /private rw - xfs /dev/sda rw\n",
    )
    .unwrap();
    for kind in ["xfs", "LVM2_member"] {
        std::fs::write(
            root.join("run/udev/data/b8:0"),
            format!("E:ID_FS_TYPE={kind}\nE:ID_FS_UUID=cached\nE:ID_FS_LABEL=private-label\n"),
        )
        .unwrap();
        let mut linux = Linux {
            root: root.clone(),
            issues: vec![],
        };
        let mut device = StorageDevice {
            name: "sda".into(),
            kind: "block".into(),
            ..StorageDevice::default()
        };
        block(&mut linux, &mut device, Some("8:0"));
        let graph = report(&mut linux, vec![device]);
        assert!(graph.valid());
        let fs = graph
            .devices
            .iter()
            .find(|d| d.kind == "filesystem")
            .unwrap();
        assert_eq!(
            fs.topology.as_ref().unwrap().identifiers.len(),
            usize::from(kind == "xfs")
        );
        assert!(!serde_json::to_string(&graph).unwrap().contains("private"));
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn zfs_native_tree_is_containment_not_a_claim_that_spares_are_data_devices() {
    let devices = [
        ("zfs-pool:1", "zfsPool", vec!["zfs-vdev:1:2"]),
        ("zfs-vdev:1:2", "zfsVdev", vec!["spare", "cache"]),
        ("spare", "zfsVdev", vec![]),
        ("cache", "zfsVdev", vec![]),
    ]
    .into_iter()
    .map(|(name, kind, children)| StorageDevice {
        name: name.into(),
        kind: kind.into(),
        components: children.into_iter().map(str::to_owned).collect(),
        ..StorageDevice::default()
    })
    .collect();
    let mut linux = Linux {
        root: std::env::temp_dir().join(uuid::Uuid::new_v4().to_string()),
        issues: vec![],
    };
    let graph = report(&mut linux, devices);
    assert!(graph.valid());
    assert!(
        graph.relations[2]
            .result
            .data
            .as_ref()
            .unwrap()
            .iter()
            .all(|r| r.relationship == Relationship::Contains)
    );
}

#[test]
fn cache_and_unclassified_pools_are_not_thin_capacity_or_snapshot_origins() {
    for (segment, pool_kind, origin_kind, role) in [
        (
            "cache",
            Relationship::BackedBy,
            Relationship::BackedBy,
            Some(Role::Cache),
        ),
        (
            "unknown",
            Relationship::UsesPool,
            Relationship::Origin,
            None,
        ),
        (
            "thin",
            Relationship::AllocatesFrom,
            Relationship::SnapshotOf,
            None,
        ),
    ] {
        let data = serde_json::json!({"report":[{"vg":[{"vg_uuid":"vg"}],"lv":[{"lv_uuid":"lv", "vg_uuid":"vg", "pool_lv_uuid":"pool", "origin_uuid":"origin"}], "seg":[{"lv_uuid":"lv", "vg_uuid":"vg", "segtype": segment}]}]});
        let mut linux = Linux {
            root: std::env::temp_dir().join(uuid::Uuid::new_v4().to_string()),
            issues: vec![],
        };
        let graph = report(
            &mut linux,
            super::super::storage_native::lvm_devices(&data).unwrap(),
        );
        assert!(graph.valid());
        let edges = graph.relations[1].result.data.as_ref().unwrap();
        let pool = edges
            .iter()
            .find(|e| e.to.identifiers.iter().any(|i| i.value.ends_with(":pool")))
            .unwrap();
        assert_eq!(pool.relationship, pool_kind);
        assert_eq!(pool.role, role);
        let origin = edges
            .iter()
            .find(|e| {
                e.to.identifiers
                    .iter()
                    .any(|i| i.value.ends_with(":origin"))
            })
            .unwrap();
        assert_eq!(origin.relationship, origin_kind);
    }
}

#[test]
fn vg_membership_never_becomes_physical_backing() {
    let data = serde_json::json!({"report":[{"vg":[{"vg_uuid":"vg"}],"pv":[{"pv_uuid":"pv", "vg_uuid":"vg"}],"lv":[{"lv_uuid":"lv", "vg_uuid":"vg"}]}]});
    let mut linux = Linux {
        root: std::env::temp_dir().join(uuid::Uuid::new_v4().to_string()),
        issues: vec![],
    };
    let graph = report(
        &mut linux,
        super::super::storage_native::lvm_devices(&data).unwrap(),
    );
    assert!(graph.valid());
    let links = graph.relations[1].result.data.as_ref().unwrap();
    assert_eq!(links.len(), 2);
    assert!(
        links
            .iter()
            .all(|r| r.relationship == Relationship::MemberOf)
    );
}
