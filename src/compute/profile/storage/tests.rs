use super::*;

fn report() -> StorageReport {
    StorageReport {
        scope: ViewScope::ApiVisible,
        devices: ["disk", "lv", "pool", "fs"]
            .into_iter()
            .map(|name| StorageDevice {
                name: name.into(),
                kind: "block".into(),
                topology: Some(Node::default()),
                ..StorageDevice::default()
            })
            .collect(),
        relations: vec![RelationSet {
            api: "fixture".into(),
            enumeration: Enumeration::Partial,
            result: Collection {
                quality: Quality::Complete,
                issues: vec![],
                data: Some(vec![Relation {
                    from: "lv".into(),
                    to: Endpoint {
                        node: Some("pool".into()),
                        identifiers: vec![],
                    },
                    relationship: Relationship::AllocatesFrom,
                    role: None,
                    range: None,
                }]),
            },
        }],
    }
}

#[test]
fn round_trip_and_legacy_inventory_do_not_duplicate_graph_objects() {
    let value = report();
    assert!(value.valid());
    let encoded = serde_json::to_value(ProfileData::StorageGraph(value.clone())).unwrap();
    assert_eq!(encoded["kind"], "storageGraph");
    assert_eq!(
        serde_json::from_value::<ProfileData>(encoded).unwrap(),
        ProfileData::StorageGraph(value)
    );
    let old = ProfileData::Storage(vec![StorageDevice {
        name: "sda".into(),
        ..StorageDevice::default()
    }]);
    let encoded = serde_json::to_value(&old).unwrap();
    assert!(encoded["data"][0].get("topology").is_none());
    assert_eq!(serde_json::from_value::<ProfileData>(encoded).unwrap(), old);
}

#[test]
fn rejects_duplicates_dangling_refs_and_cycles() {
    let mut value = report();
    value.devices.push(value.devices[0].clone());
    assert!(!value.valid());
    let mut value = report();
    value.relations[0].result.data.as_mut().unwrap()[0].to.node = Some("missing".into());
    assert!(!value.valid());
    let mut value = report();
    let mut inverse = value.relations[0].result.data.as_ref().unwrap()[0].clone();
    inverse.from = "pool".into();
    inverse.to.node = Some("lv".into());
    value.relations[0]
        .result
        .data
        .as_mut()
        .unwrap()
        .push(inverse);
    assert!(!value.valid());
}

#[test]
fn unresolved_and_failed_queries_remain_distinct_from_empty() {
    let mut value = report();
    let relation = &mut value.relations[0].result.data.as_mut().unwrap()[0];
    relation.to.node = None;
    assert!(!value.valid());
    let relation = &mut value.relations[0].result.data.as_mut().unwrap()[0];
    relation.to.identifiers.push(Identifier {
        namespace: "lvm.lvUuid".into(),
        value: "external".into(),
        scope: super::super::interconnect::IdentityScope::Device,
    });
    assert!(value.valid());
    value.relations[0].result = Collection {
        quality: Quality::Unavailable,
        data: None,
        issues: vec![],
    };
    assert!(value.valid());
    value.relations[0].enumeration = Enumeration::Complete;
    assert!(!value.valid());
}

#[test]
fn containment_does_not_reverse_the_allocation_dependency_graph() {
    let mut value = report();
    let mut containment = value.relations[0].result.data.as_ref().unwrap()[0].clone();
    containment.from = "pool".into();
    containment.to.node = Some("lv".into());
    containment.relationship = Relationship::Contains;
    value.relations[0]
        .result
        .data
        .as_mut()
        .unwrap()
        .push(containment);
    assert!(value.valid());
}

#[test]
fn rejects_invalid_ranges_and_conflicting_aliases() {
    let mut value = report();
    value.devices[0]
        .topology
        .as_mut()
        .unwrap()
        .aliases
        .push("lv".into());
    assert!(!value.valid());
    let mut value = report();
    value.relations[0].result.data.as_mut().unwrap()[0].range = Some(MappingRange {
        source_offset_bytes: Quantity(u64::MAX),
        target_offset_bytes: Quantity(0),
        length_bytes: Quantity(1),
    });
    assert!(!value.valid());
}

#[test]
fn synthetic_cases_and_feature_projection_preserve_canonical_facts() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/storage/cases.json");
    let cases: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(cases.len(), 6);
    for case in cases {
        assert_eq!(case["evidence"], "synthetic");
        let section: Section = serde_json::from_value(case["section"].clone()).unwrap();
        let Some(ProfileData::StorageGraph(graph)) = &section.last_good else {
            panic!()
        };
        assert!(graph.valid(), "{}", case["id"]);
        let before = serde_json::to_value(&section).unwrap();
        let mut copy = section.clone();
        compatible(&mut copy, true);
        assert_eq!(serde_json::to_value(&copy).unwrap(), before);
        compatible(&mut copy, false);
        let old = serde_json::to_value(copy).unwrap();
        assert_eq!(old["lastGood"]["kind"], "storage");
        for device in old["lastGood"]["data"].as_array().unwrap() {
            assert!(device.get("topology").is_none());
            assert_ne!(device["kind"], "mount");
            assert_ne!(device["kind"], "filesystem");
        }
        assert_eq!(serde_json::to_value(&section).unwrap(), before);
    }
}

#[test]
fn typed_future_btrfs_and_zfs_facts_do_not_grant_support() {
    let mut value = report();
    value.devices[0].topology.as_mut().unwrap().facts = vec![
        Facts::BtrfsSubvolume {
            filesystem_uuid: "fsid".into(),
            subvolume_id: Quantity(256),
            uuid: None,
        },
        Facts::ZfsDataset {
            guid: "9007199254740993".into(),
            pool_guid: "9".into(),
            dataset_type: "filesystem".into(),
        },
    ];
    assert!(value.valid());
    assert_eq!(value.scope, ViewScope::ApiVisible);
}
