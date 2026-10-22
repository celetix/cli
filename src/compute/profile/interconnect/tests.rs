use super::super::super::observation::{MachineObservation, Reading};
use super::super::MachineProfile as Profile;
use super::derive::{example_nvlink_subsets, pci_path, port_graph};
use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum EvidenceKind {
    LiveMeasurement,
    ArchivedMeasurement,
    PublishedReport,
    VendorFixture,
    Synthetic,
}

#[derive(Deserialize, Serialize)]
struct Evidence {
    kind: EvidenceKind,
    references: Vec<String>,
    notes: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct Fixture {
    id: String,
    title: String,
    evidence: Evidence,
    profile: MachineProfile,
    observation: MachineObservation,
}

impl Fixture {
    fn validate(&self) -> Result<(), String> {
        self.profile.validate_topology()?;
        if self.profile.boot_id != self.observation.boot_id {
            return Err("profile/observation boot mismatch".into());
        }
        for (source, s) in &self.observation.sections {
            if s.data.is_some() != matches!(s.quality, Quality::Complete | Quality::Partial)
                || s.issues.len() > 128
                || (s.quality == Quality::Complete && !s.issues.is_empty())
            {
                return Err("observation quality mismatch".into());
            }
            if *source == Source::Pci {
                for m in s.data.iter().flatten() {
                    if !self.profile.pci().contains_key(&m.id) {
                        return Err("measurement PCI identity missing".into());
                    }
                    if let Some(Reading::Quantity(w)) = m.values.get("linkWidth")
                        && ![0, 1, 2, 4, 8, 12, 16, 32].contains(&w.0)
                    {
                        return Err("invalid negotiated PCI width".into());
                    }
                }
            }
        }
        Ok(())
    }
}
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/interconnect")
}

fn index() -> Vec<Value> {
    serde_json::from_slice(&std::fs::read(root().join("scenarios.json")).unwrap()).unwrap()
}

fn value(number: usize) -> Value {
    let list = index();
    let file = list[number - 1]["file"].as_str().unwrap();
    serde_json::from_slice(&std::fs::read(root().join(file)).unwrap()).unwrap()
}

fn fixture(number: usize) -> Fixture {
    serde_json::from_value(value(number)).unwrap()
}

fn nr(source: Source, id: &str) -> NodeRef {
    NodeRef::Device {
        source,
        id: id.into(),
    }
}

fn report(p: &Profile, source: Source) -> &DeviceReport {
    match p.sections[&source].last_good.as_ref().unwrap() {
        ProfileData::Devices(d) => d,
        _ => panic!("wrong source"),
    }
}

fn mutation_rejected(mut v: Value, f: impl FnOnce(&mut Value)) {
    f(&mut v);
    if let Ok(x) = serde_json::from_value::<Fixture>(v) {
        assert!(x.validate().is_err());
    }
}

#[test]
fn exactly_twenty_fully_typed_payloads_round_trip() {
    assert_eq!(index().len(), 20);
    assert_eq!(
        std::fs::read_dir(root().join("fixtures")).unwrap().count(),
        20
    );
    for n in 1..=20 {
        let v = value(n);
        let f: Fixture = serde_json::from_value(v.clone()).unwrap();
        f.validate().unwrap_or_else(|e| panic!("{}: {e}", f.id));
        assert_eq!(serde_json::to_value(&f).unwrap(), v, "{}", f.id);
    }
}

#[test]
fn evidence_classes_are_not_all_labeled_measurements() {
    let kinds = (1..=20)
        .map(|n| fixture(n).evidence.kind)
        .collect::<Vec<_>>();
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == EvidenceKind::LiveMeasurement)
            .count(),
        2
    );
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == EvidenceKind::ArchivedMeasurement)
            .count(),
        2
    );
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == EvidenceKind::PublishedReport)
            .count(),
        1
    );
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == EvidenceKind::VendorFixture)
            .count(),
        1
    );
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == EvidenceKind::Synthetic)
            .count(),
        14
    );
}

#[test]
fn current_vast_ancestors_survive_but_missing_port_types_block() {
    let f = fixture(1);
    assert_eq!(f.profile.pci().len(), 12);
    assert!(f.profile.pci().values().all(|p| p.express_type.is_none()));
    let p = pci_path(&f.profile, &f.observation, "0000:05:00.0");
    assert!(!p.missing.is_empty());
    assert!(p.physical_links.is_empty());
    let obs = f.observation.sections[&Source::Pci].data.as_ref().unwrap();
    let widths = [
        "0000:05:00.0",
        "0000:06:00.0",
        "0000:0a:00.0",
        "0000:0b:00.0",
    ]
    .map(
        |id| match obs.iter().find(|m| m.id == id).unwrap().values["linkWidth"] {
            Reading::Quantity(q) => q.0,
            _ => panic!(),
        },
    );
    assert_eq!(widths, [16, 8, 8, 8]);
}

#[test]
fn historical_nv12_does_not_invent_remote_ports() {
    let f = fixture(2);
    let ls = f.profile.links();
    assert_eq!(ls.len(), 24);
    assert!(ls.iter().all(|l| l.remote.is_none()));
    assert!(port_graph(&f.profile).edges.is_empty());
    assert!(
        report(&f.profile, Source::Nvidia).peers[0]
            .result
            .data
            .as_ref()
            .unwrap()
            .iter()
            .all(|p| p.transport.is_none())
    );
}

#[test]
fn historical_islands_and_generic_p2p_remain_distinct() {
    let f = fixture(3);
    let r = report(&f.profile, Source::Nvidia);
    let peers = r.peers[0].result.data.as_ref().unwrap();
    let paired = peers
        .iter()
        .filter(|p| {
            p.relationship
                .as_ref()
                .is_some_and(|v| v.value == Scalar::Text("NV4".into()))
        })
        .count();
    assert_eq!(paired, 4);
    assert!(peers.iter().any(|p| {
        p.read
            .as_ref()
            .is_some_and(|r| r.status == CapabilityStatus::Unsupported)
    }));
    assert!(peers.iter().all(|p| p.transport.is_none()));
}

#[test]
fn published_h200_matrix_is_not_a_physical_port_map() {
    let f = fixture(4);
    assert!(f.profile.links().is_empty());
    let peers = report(&f.profile, Source::Nvidia).peers[0]
        .result
        .data
        .as_ref()
        .unwrap();
    assert_eq!(peers.len(), 56);
    assert_eq!(
        peers
            .iter()
            .filter(|p| p
                .relationship
                .as_ref()
                .is_some_and(|x| x.value == Scalar::Text("NV6".into())))
            .count(),
        24
    );
    assert!(peers.iter().all(|p| p.access.is_none() && p.read.is_none()));
}

#[test]
fn reciprocal_port_observations_are_not_double_capacity() {
    let f = fixture(5);
    assert_eq!(f.profile.links().len(), 72);
    let graph = port_graph(&f.profile);
    assert_eq!(graph.edges.len(), 36);
    assert!(graph.conflicts.is_empty());
    assert!(
        f.profile
            .links()
            .iter()
            .any(|l| l.local.port != l.remote.as_ref().unwrap().port)
    );
    let f = fixture(6);
    assert_eq!(port_graph(&f.profile).edges.len(), 144);
}

#[test]
fn same_candidate_result_does_not_flatten_mesh_and_switch() {
    let a = fixture(5);
    let b = fixture(6);
    let free = (0..4)
        .map(|i| nr(Source::Nvidia, &format!("g{i}")))
        .collect::<Vec<_>>();
    let left = example_nvlink_subsets(&a.profile, &free, 2);
    let right = example_nvlink_subsets(&b.profile, &free, 2);
    assert_eq!(left.len(), 6);
    assert_eq!(left, right);
    assert_ne!(port_graph(&a.profile).edges, port_graph(&b.profile).edges);
    assert!(
        b.profile
            .devices()
            .values()
            .any(|d| d.kind == DeviceKind::Switch)
    );
}

#[test]
fn partial_switch_does_not_create_a_phantom_device() {
    let f = fixture(7);
    assert_eq!(f.profile.devices().len(), 1);
    let remote = f.profile.links()[0].remote.as_ref().unwrap();
    assert!(remote.node.is_none());
    assert!(remote.port.is_none());
    assert_eq!(remote.identifiers.len(), 1);
    assert_eq!(
        f.profile.sections[&Source::NvidiaSwitch].quality,
        Quality::Unavailable
    );
}

#[test]
fn guid_switches_and_trunks_do_not_require_pci_addresses() {
    let f = fixture(8);
    let ds = f.profile.devices();
    assert!(
        ds.values()
            .filter(|d| d.kind == DeviceKind::Switch)
            .all(|d| d.pci_addresses.is_none())
    );
    let g = port_graph(&f.profile);
    assert_eq!(g.edges.len(), 10);
    assert_eq!(
        g.edges
            .iter()
            .filter(|(_, a, b)| matches!(
                (&a.0, &b.0),
                (
                    NodeRef::Device {
                        source: Source::NvidiaSwitch,
                        ..
                    },
                    NodeRef::Device {
                        source: Source::NvidiaSwitch,
                        ..
                    }
                )
            ))
            .count(),
        2
    );
}

#[test]
fn shared_pcie_link_is_not_the_internal_switch_bus() {
    let f = fixture(10);
    let mut paths = Vec::new();
    let mut union = BTreeSet::new();
    for i in 3..7 {
        let p = pci_path(&f.profile, &f.observation, &format!("0000:{i:02x}:00.0"));
        assert!(p.missing.is_empty(), "{:?}", p.missing);
        assert_eq!(p.physical_links.len(), 2);
        union.extend(p.physical_links.clone());
        paths.push(p.physical_links);
    }
    assert_eq!(union.len(), 5);
    assert_eq!(
        paths[0]
            .intersection(&paths[1])
            .cloned()
            .collect::<Vec<_>>(),
        vec![("0000:00:01.0".into(), "0000:01:00.0".into())]
    );
    assert!(!union.contains(&("0000:01:00.0".into(), "0000:02:00.0".into())));
}

#[test]
fn independent_roots_do_not_get_a_fake_shared_link() {
    let f = fixture(9);
    let a = pci_path(&f.profile, &f.observation, "0000:01:00.0");
    let b = pci_path(&f.profile, &f.observation, "0000:02:00.0");
    assert!(a.missing.is_empty() && b.missing.is_empty());
    assert_eq!(a.physical_links.intersection(&b.physical_links).count(), 0);
}

#[test]
fn missing_negotiation_is_not_zero_or_ready() {
    let mut f = fixture(10);
    f.observation.sections.clear();
    let p = pci_path(&f.profile, &f.observation, "0000:03:00.0");
    assert!(!p.missing.is_empty());
    assert_eq!(p.physical_links.len(), 2);
}

#[test]
fn nic_and_nvme_contend_without_invented_p2p_capabilities() {
    let f = fixture(11);
    assert_eq!(f.profile.devices().len(), 2);
    let pci = f.profile.pci();
    let nvme = pci
        .values()
        .find(|p| p.class_code.as_deref() == Some("0x010802"))
        .unwrap();
    assert_eq!(nvme.maximum_link_width, Some(4));
    let a = pci_path(&f.profile, &f.observation, "0000:03:00.0");
    let b = pci_path(&f.profile, &f.observation, &nvme.address);
    assert_eq!(a.physical_links.intersection(&b.physical_links).count(), 1);
    assert!(report(&f.profile, Source::Nvidia).peers.is_empty());
}

#[test]
fn pair_level_xgmi_stays_pair_level() {
    let f = fixture(12);
    assert!(
        f.profile
            .links()
            .iter()
            .all(|l| l.scope == LinkScope::DevicePair && l.local.port.is_none())
    );
    assert!(port_graph(&f.profile).edges.is_empty());
    assert!(matches!(
        &report(&f.profile, Source::Amd).partitioning[0]
            .result
            .data
            .as_ref()
            .unwrap()[0],
        PartitionFacts::Amd { .. }
    ));
}

#[test]
fn pci_structure_does_not_override_unsupported_p2p() {
    let f = fixture(13);
    assert!(
        pci_path(&f.profile, &f.observation, "0000:03:00.0")
            .missing
            .is_empty()
    );
    assert!(
        report(&f.profile, Source::Amd).peers[0]
            .result
            .data
            .as_ref()
            .unwrap()
            .iter()
            .all(|p| p.access.as_ref().unwrap().status == CapabilityStatus::Unsupported)
    );
}

#[test]
fn intel_keeps_composite_port_identity() {
    let f = fixture(14);
    assert_eq!(port_graph(&f.profile).edges.len(), 2);
    assert!(
        f.profile.links().iter().all(|l| l
            .local
            .port
            .as_ref()
            .unwrap()
            .value
            .starts_with("fabric="))
    );
}

#[test]
fn furiosa_bridge_relationship_does_not_invent_read_write_results() {
    let f = fixture(15);
    let ps = report(&f.profile, Source::Furiosa).peers[0]
        .result
        .data
        .as_ref()
        .unwrap();
    assert!(
        ps.iter()
            .all(|p| p.read.is_none() && p.write.is_none() && p.access.is_some())
    );
}

#[test]
fn rebellions_distance_is_not_four_links_or_hops() {
    let f = fixture(16);
    assert!(f.profile.links().is_empty());
    assert!(
        report(&f.profile, Source::Rebellions).peers[0]
            .result
            .data
            .as_ref()
            .unwrap()
            .iter()
            .all(|p| p.distance == Some(Quantity(4)) && p.access.is_none())
    );
}

#[test]
fn tenstorrent_remote_chip_needs_no_fake_bdf() {
    let f = fixture(17);
    let ds = f.profile.devices();
    assert_eq!(ds.len(), 3);
    assert_eq!(
        ds[&nr(Source::Tenstorrent, "chip1")].pci_addresses,
        Some(vec![])
    );
    assert_eq!(ds[&nr(Source::Tenstorrent, "chip0")].pci_addresses, None);
    assert_eq!(port_graph(&f.profile).edges.len(), 2);
    assert!(
        f.profile
            .links()
            .iter()
            .all(|l| l.technology == LinkTechnology::Ethernet)
    );
}

#[test]
fn apple_physical_memory_is_not_added_to_a_gpu_budget() {
    let f = fixture(18);
    let Some(ProfileData::Memory(pools)) = &f.profile.sections[&Source::Memory].last_good else {
        panic!()
    };
    assert_eq!(pools.domains.len(), 1);
    assert_eq!(
        pools.domains[0].physical_bytes,
        Some(Quantity(34_359_738_368))
    );
    let r = report(&f.profile, Source::Apple);
    assert_eq!(r.devices[0].name.as_deref(), Some("Apple M5"));
    assert_eq!(
        r.memory_relations[0].result.data.as_ref().unwrap()[0].relationship,
        MemoryRelationship::SharedWithHost
    );
    assert_eq!(r.partitioning[0].result.quality, Quality::Unavailable);
}

#[test]
fn c2c_unknown_cpu_is_not_invented_from_numa_or_product_name() {
    let f = fixture(19);
    let l = f.profile.links()[0];
    assert_eq!(l.technology, LinkTechnology::NvLinkC2c);
    assert!(l.remote.is_none() && l.rates.is_empty());
    assert_eq!(l.scope, LinkScope::Bundle);
    let Some(ProfileData::Memory(m)) = &f.profile.sections[&Source::Memory].last_good else {
        panic!()
    };
    assert_eq!(m.domains.len(), 2);
}

#[test]
fn partitions_can_share_a_bdf_without_duplicating_physical_links() {
    let f = fixture(20);
    f.validate().unwrap();
    let d = f.profile.devices();
    assert_eq!(d.len(), 3);
    assert!(
        d.values()
            .all(|d| d.pci_addresses.as_ref().unwrap() == &["0000:01:00.0"])
    );
    assert_eq!(f.profile.pci().len(), 2);
}

#[test]
fn namespace_is_required_to_interpret_native_state() {
    let a = native("nvml.linkState", 2);
    let b = native("dcgm.linkStatus", 2);
    assert_ne!(a, b);
    fn native(namespace: &str, code: i64) -> NativeValue {
        NativeValue {
            namespace: namespace.into(),
            value: Scalar::Code(code),
        }
    }
}

#[test]
fn malformed_quantities_and_derived_guarantees_are_rejected() {
    for input in ["123", "\"-1\"", "\"18446744073709551616\"", "\"1.5\""] {
        assert!(serde_json::from_str::<Quantity>(input).is_err());
    }
    assert_eq!(
        serde_json::from_str::<Quantity>("\"18446744073709551615\"").unwrap(),
        Quantity(u64::MAX)
    );
    mutation_rejected(value(6), |v| {
        v["profile"]["sections"]["nvidia"]["lastGood"]["data"]["nonBlocking"] = json!(true);
    });
    mutation_rejected(value(10), |v| {
        v["profile"]["sections"]["pci"]["lastGood"]["data"][0]["guaranteedBytesPerSecond"] =
            json!("1000");
    });
}

#[test]
fn invalid_references_and_cycles_are_rejected() {
    mutation_rejected(value(5), |v| {
        v["profile"]["sections"]["nvidia"]["lastGood"]["data"]["links"][0]["result"]["data"][0]["remote"]
            ["node"]["id"] = json!("missing");
    });
    mutation_rejected(value(10), |v| {
        v["profile"]["sections"]["pci"]["lastGood"]["data"][0]["parentAddress"] =
            json!("0000:03:00.0");
    });
    mutation_rejected(value(20), |v| {
        v["profile"]["sections"]["nvidia"]["lastGood"]["data"]["devices"][0]["parent"] =
            json!({"kind":"device","source":"nvidia","id":"slice0"});
    });
}

#[test]
fn incomplete_query_cannot_be_hidden_behind_complete_source() {
    mutation_rejected(value(7), |v| {
        v["profile"]["sections"]["nvidia"]["quality"] = json!("complete");
        v["profile"]["sections"]["nvidia"]["issues"] = json!([]);
    });
    mutation_rejected(value(18), |v| {
        v["profile"]["sections"]["apple"]["lastGood"]["data"]["partitioning"][0]["result"]["quality"] =
            json!("complete");
    });
}

#[test]
fn aggregate_link_cannot_claim_fictional_physical_port() {
    mutation_rejected(value(12), |v| {
        v["profile"]["sections"]["amd"]["lastGood"]["data"]["links"][0]["result"]["data"][0]["local"]
            ["port"] = json!({"namespace":"invented","value":"0"});
    });
}

#[test]
fn fabric_member_mapping_requires_reported_identity_not_vector_position() {
    mutation_rejected(value(6), |v| {
        v["profile"]["sections"]["nvidiaFabric"]["lastGood"]["data"]["partitioning"][0]["result"]
            ["data"][0]["supported"][0]["members"][0]["physicalId"] = json!(999);
    });
}

#[test]
fn conflicting_port_reports_are_diagnosed_not_arbitrarily_selected() {
    let mut f = fixture(5);
    let Some(ProfileData::Devices(r)) = &mut f
        .profile
        .sections
        .get_mut(&Source::Nvidia)
        .unwrap()
        .last_good
    else {
        panic!()
    };
    let ls = r.links[0].result.data.as_mut().unwrap();
    let mut conflicting = ls[0].clone();
    conflicting.id = "conflicting-report".into();
    conflicting.remote = ls[20].remote.clone();
    ls.push(conflicting);
    assert!(!port_graph(&f.profile).conflicts.is_empty());
}

#[test]
fn source_payloads_are_bounded_and_no_profile_version_is_silently_changed() {
    for n in 1..=20 {
        let f = fixture(n);
        assert_eq!(f.profile.version, 1);
        for s in f.profile.sections.values() {
            assert!(serde_json::to_vec(s).unwrap().len() <= 240_000);
        }
    }
    assert!(value(1)["profile"].get("designVersion").is_none());
}

#[test]
fn vf_uses_pf_link_instead_of_inventing_an_extra_cable() {
    let mut f = fixture(9);
    let Some(ProfileData::Pci(rows)) =
        &mut f.profile.sections.get_mut(&Source::Pci).unwrap().last_good
    else {
        panic!()
    };
    let mut vf = rows
        .iter()
        .find(|r| r.address == "0000:01:00.0")
        .unwrap()
        .clone();
    vf.address = "0000:01:00.1".into();
    vf.virtual_function_of = Some("0000:01:00.0".into());
    rows.push(vf);
    f.validate().unwrap();
    let pf = pci_path(&f.profile, &f.observation, "0000:01:00.0");
    let vf = pci_path(&f.profile, &f.observation, "0000:01:00.1");
    assert!(vf.missing.is_empty());
    assert_eq!(pf.physical_links, vf.physical_links);
}

#[test]
fn sriov_schema_and_ownership_checks_are_real() {
    let mut v = value(9);
    let pf = "0000:01:00.0";
    let vf = "0000:01:00.1";
    let mut row = v["profile"]["sections"]["pci"]["lastGood"]["data"][1].clone();
    row["address"] = json!(vf);
    row["virtualFunctionOf"] = json!(pf);
    v["profile"]["sections"]["pci"]["lastGood"]["data"]
        .as_array_mut()
        .unwrap()
        .push(row);
    v["profile"]["sections"]["nvidia"]["lastGood"]["data"]["partitioning"] = json!([{
        "api":"linux sriov sysfs (synthetic type test)","apiVersion":null,"targets":[{"kind":"pci","address":pf}],"enumeration":"complete",
        "result":{"quality":"complete","issues":[],"data":[{"type":"sriov","function":{"kind":"pci","address":pf},"totalVfs":8,"enabledVfs":1,"virtualFunctions":[{"kind":"pci","address":vf}]}]}
    }]);
    serde_json::from_value::<Fixture>(v.clone())
        .unwrap()
        .validate()
        .unwrap();
    mutation_rejected(v, |v| {
        v["profile"]["sections"]["pci"]["lastGood"]["data"][4]["virtualFunctionOf"] =
            json!("0000:02:00.0");
    });
}

#[test]
fn retained_and_cross_boot_facts_do_not_pass_path_checks() {
    let mut f = fixture(10);
    f.profile.sections.get_mut(&Source::Pci).unwrap().retained = true;
    assert!(
        pci_path(&f.profile, &f.observation, "0000:03:00.0")
            .missing
            .contains("retained-pci-snapshot")
    );
    f.profile.boot_id = Some("new-boot".into());
    assert!(f.validate().is_err());
    assert!(
        pci_path(&f.profile, &f.observation, "0000:03:00.0")
            .missing
            .contains("boot-mismatch")
    );
}

#[test]
fn api_visible_view_cannot_claim_full_host_readiness() {
    let mut f = fixture(10);
    f.profile
        .sections
        .get_mut(&Source::Pci)
        .unwrap()
        .scope
        .as_mut()
        .unwrap()
        .kind = ViewScope::ApiVisible;
    assert!(
        pci_path(&f.profile, &f.observation, "0000:03:00.0")
            .missing
            .contains("full-host-pci-scope-unverified")
    );
}

#[test]
fn fragmented_topology_example_preserves_four_gpu_island() {
    let f = fixture(4);
    let peers = report(&f.profile, Source::Nvidia).peers[0]
        .result
        .data
        .as_ref()
        .unwrap();
    let free = [2, 3, 4, 5, 6, 7].map(|i| nr(Source::Nvidia, &format!("g{i}")));
    let topological_sets = |available: &[NodeRef], n: u32| -> Vec<Vec<NodeRef>> {
        (0_u32..(1 << available.len()))
            .filter(|m| m.count_ones() == n)
            .filter_map(|m| {
                let group: Vec<_> = available
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| m & (1 << i) != 0)
                    .map(|(_, x)| x.clone())
                    .collect();
                group
                    .iter()
                    .all(|a| {
                        group.iter().all(|b| {
                            a == b
                                || peers.iter().any(|p| {
                                    &p.from == a
                                        && &p.to == b
                                        && p.relationship
                                            .as_ref()
                                            .is_some_and(|r| r.value == Scalar::Text("NV6".into()))
                                })
                        })
                    })
                    .then_some(group)
            })
            .collect()
    };
    let candidates = topological_sets(&free, 2);
    assert_eq!(candidates.len(), 7);
    let preserving: Vec<_> = candidates
        .into_iter()
        .filter(|pair| {
            let left: Vec<_> = free.iter().filter(|n| !pair.contains(n)).cloned().collect();
            !topological_sets(&left, 4).is_empty()
        })
        .collect();
    assert_eq!(
        preserving,
        vec![vec![nr(Source::Nvidia, "g2"), nr(Source::Nvidia, "g3")]]
    );
    // The published matrix did not report a capability getter; do not promote it to VM admission.
    assert!(example_nvlink_subsets(&f.profile, &free, 2).is_empty());
}

#[test]
fn gi_and_ci_profile_ids_are_scoped_not_globally_unique() {
    let mut v = value(20);
    let profiles = &mut v["profile"]["sections"]["nvidia"]["lastGood"]["data"]["partitioning"][0]["result"]
        ["data"][0]["profiles"];
    let mut ci = profiles[0].clone();
    ci["scope"] = json!({"type":"computeInstance","gpuInstanceId":0,"engineProfileId":0});
    profiles.as_array_mut().unwrap().push(ci);
    serde_json::from_value::<Fixture>(v)
        .unwrap()
        .validate()
        .unwrap();
}

#[test]
fn schema_has_no_legacy_eighteen_link_limit() {
    let mut v = value(7);
    let data =
        &mut v["profile"]["sections"]["nvidia"]["lastGood"]["data"]["links"][0]["result"]["data"];
    let template = data[0].clone();
    let mut links = Vec::new();
    for i in 0..36 {
        let mut l = template.clone();
        l["id"] = json!(format!("local-port-{i}"));
        l["local"]["port"]["value"] = json!(i.to_string());
        links.push(l);
    }
    *data = json!(links);
    // Cardinality test only: no 36-link product, wiring, speed or live query is claimed.
    serde_json::from_value::<Fixture>(v)
        .unwrap()
        .validate()
        .unwrap();
}
