use super::{compatibility::*, interconnect::*, *};
use serde_json::json;

fn legacy() -> Section {
    serde_json::from_value(json!({
        "quality":"complete", "observedAt":"100", "issues":[],
        "lastGood":{"kind":"accelerators", "data":[{
            "id":"GPU-a", "vendor":"nvidia", "identityKind":"vendorUuid",
            "name":"Reported GPU", "pciAddress":"0000:01:00.0",
            "reportedMemoryBytes":"9007199254740993", "driverVersion":"580.test",
            "links":[{"index":0,"active":true,"version":4,"remotePciAddress":"0000:02:00.0"}],
            "details":{"peer1Read":"GPU-b:Ok"}
        }]}
    }))
    .unwrap()
}

#[test]
fn cached_pcie_unknown_widths_are_not_real_lane_counts() {
    let mut section: Section = serde_json::from_value(json!({
        "quality":"complete", "observedAt":"100", "issues":[],
        "lastGood":{"kind":"pci", "data":[
            {"address":"0000:00:02.0", "maximumLinkWidth":255},
            {"address":"0000:00:03.0", "maximumLinkWidth":0},
            {"address":"0000:00:04.0", "maximumLinkWidth":16},
            {"address":"0000:00:05.0", "maximumLinkWidth":17}
        ]}
    }))
    .unwrap();
    let original = section.clone();
    normalize(Source::Pci, &mut section);
    let Some(ProfileData::Pci(devices)) = &section.last_good else {
        panic!("not PCI")
    };
    assert_eq!(
        devices
            .iter()
            .map(|d| d.maximum_link_width)
            .collect::<Vec<_>>(),
        vec![None, None, Some(16), Some(17)]
    );
    assert_eq!(section.quality, Quality::Partial);
    assert_eq!(section.issues.len(), 2);
    let once = serde_json::to_value(&section).unwrap();
    normalize(Source::Pci, &mut section);
    assert_eq!(serde_json::to_value(&section).unwrap(), once);
    assert_eq!(
        serde_json::to_value(original).unwrap()["lastGood"]["data"][0]["maximumLinkWidth"],
        255
    );
}

#[test]
fn legacy_jsonb_does_not_acquire_new_fields_when_reserialized() {
    let value = serde_json::to_value(legacy()).unwrap();
    assert_eq!(value["lastGood"]["kind"], "accelerators");
    let device = &value["lastGood"]["data"][0];
    for key in [
        "kind",
        "identifiers",
        "parent",
        "pciAddresses",
        "hostNumaNodes",
        "cpuAffinity",
        "properties",
    ] {
        assert!(device.get(key).is_none(), "legacy JSONB changed: {key}");
    }
    assert_eq!(device["reportedMemoryBytes"], "9007199254740993");
    assert_eq!(device["links"][0]["active"], true);
}

#[test]
fn modern_inventory_preserves_specs_and_does_not_invent_remote_ports() {
    let mut section = legacy();
    normalize(Source::Nvidia, &mut section);
    let Some(ProfileData::Devices(report)) = &section.last_good else {
        panic!("not upgraded")
    };
    assert_eq!(report.devices.len(), 1);
    assert_eq!(
        report.devices[0].reported_memory_bytes,
        Some(Quantity(9_007_199_254_740_993))
    );
    assert_eq!(
        report.devices[0].driver_version.as_deref(),
        Some("580.test")
    );
    assert_eq!(report.devices[0].identifiers[0].namespace, "nvml.uuid");
    assert_eq!(report.devices[0].kind, DeviceKind::Gpu);
    assert_eq!(report.devices[0].legacy_links.len(), 0);
    let link = &report.links[0].result.data.as_ref().unwrap()[0];
    assert!(link.remote.as_ref().unwrap().node.is_none());
    assert!(link.remote.as_ref().unwrap().port.is_none());
    assert_eq!(report.links[0].enumeration, Enumeration::Unknown);
    assert_eq!(section.quality, Quality::Partial);
    let once = serde_json::to_value(&section).unwrap();
    normalize(Source::Nvidia, &mut section);
    assert_eq!(once, serde_json::to_value(section).unwrap());
}

#[test]
fn old_reader_projection_is_lossless_for_old_fields_and_does_not_mutate_modern_data() {
    let original = legacy();
    let before = legacy_section(Source::Nvidia, &original).unwrap().unwrap();
    let mut section = original.clone();
    normalize(Source::Nvidia, &mut section);
    section.scope = Some(ReportScope {
        kind: ViewScope::ApiVisible,
        targets: vec![],
    });
    let canonical = serde_json::to_value(&section).unwrap();
    let wire = legacy_section(Source::Nvidia, &section).unwrap().unwrap();
    assert_eq!(wire["lastGood"], before["lastGood"]);
    assert_eq!(canonical, serde_json::to_value(section).unwrap());
    assert!(wire.get("scope").is_none());
    let device = &wire["lastGood"]["data"][0];
    for key in [
        "kind",
        "identifiers",
        "parent",
        "pciAddresses",
        "hostNumaNodes",
        "cpuAffinity",
        "properties",
    ] {
        assert!(
            device.get(key).is_none(),
            "new field reached old reader: {key}"
        );
    }
    assert_eq!(device["links"][0]["index"], 0);
    assert!(
        legacy_section(Source::NvidiaSwitch, &original)
            .unwrap()
            .is_none()
    );
    assert!(legacy_section(Source::Intel, &original).unwrap().is_none());
}

#[test]
fn pci_extensions_are_negotiated_separately_from_existing_capabilities() {
    let section: Section = serde_json::from_value(json!({
        "quality":"complete", "observedAt":"100", "issues":[],
        "lastGood":{"kind":"pci", "data":[{
            "address":"0000:01:00.0", "expressType":0, "portNumber":0,
            "virtualFunctionOf":"0000:02:00.0", "bars":[],
            "bridgeBuses":{"primary":0,"secondary":1,"subordinate":1}
        }]}
    }))
    .unwrap();
    let wire = legacy_section(Source::Pci, &section).unwrap().unwrap();
    let device = &wire["lastGood"]["data"][0];
    for key in ["expressType", "portNumber", "acs", "virtualFunctionOf"] {
        assert!(device.get(key).is_none());
    }
    assert!(device.get("bars").is_some());
    assert!(device.get("bridgeBuses").is_some());
}

#[test]
fn partitions_and_boards_do_not_become_physical_gpus_for_old_readers() {
    let mut section = legacy();
    normalize(Source::Nvidia, &mut section);
    let Some(ProfileData::Devices(report)) = &mut section.last_good else {
        panic!()
    };
    for kind in [DeviceKind::Partition, DeviceKind::Board, DeviceKind::Switch] {
        report.devices.push(Device {
            id: format!("{kind:?}"),
            kind,
            vendor: "nvidia".into(),
            ..Device::default()
        });
    }
    report.devices.push(Device {
        id: "child".into(),
        kind: DeviceKind::Gpu,
        vendor: "nvidia".into(),
        parent: Some(NodeRef::Device {
            source: Source::Nvidia,
            id: "Board".into(),
        }),
        pci_addresses: Some(vec!["0000:03:00.0".into()]),
        ..Device::default()
    });
    report.devices.push(Device {
        id: "unclassified".into(),
        vendor: "nvidia".into(),
        ..Device::default()
    });
    let wire = legacy_section(Source::Nvidia, &section).unwrap().unwrap();
    assert_eq!(wire["lastGood"]["data"].as_array().unwrap().len(), 2);
    assert_eq!(wire["lastGood"]["data"][1]["pciAddress"], "0000:03:00.0");
}
