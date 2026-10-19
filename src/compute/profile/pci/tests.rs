use super::*;
use serde_json::{Value, json};

fn fixture() -> Value {
    json!({
        "address": "0000:01:00.0",
        "bars": [{"index":0,"kind":"memory","addressBits":32,"prefetchable":false,"sizeBytes":"16777216"}],
        "msi": {"supported":true,"maxVectors":32,"address64Bit":true,"perVectorMasking":false},
        "msix": {"supported":true,"maxVectors":32,"table":{"barIndex":0,"offsetBytes":"4096"},
            "pendingBitArray":{"barIndex":0,"offsetBytes":"8192"}},
        "bridgeBuses": null
    })
}

#[test]
fn legacy_devices_and_explicit_unknown_or_unsupported_remain_distinct() {
    let old: PciDevice = serde_json::from_value(json!({"address":"0000:01:00.0"})).unwrap();
    assert!(old.valid_capabilities());
    assert!(
        old.bars.is_none() && old.msi.is_none() && old.msix.is_none() && old.bridge_buses.is_none()
    );
    let absent: PciDevice = serde_json::from_value(json!({"address":"0000:01:00.0", "bars":[],
        "msi":{"supported":false}, "msix":{"supported":false}}))
    .unwrap();
    assert!(absent.valid_capabilities());
    assert_eq!(absent.bars.as_ref().unwrap().len(), 0);
    assert!(!absent.msi.as_ref().unwrap().supported);
}

#[test]
fn new_facts_round_trip_with_decimal_quantities_and_camel_case() {
    let value: PciDevice = serde_json::from_value(fixture()).unwrap();
    assert!(value.valid_capabilities());
    let encoded = serde_json::to_value(&value).unwrap();
    for key in ["bars", "msi", "msix", "bridgeBuses"] {
        assert_eq!(encoded[key], fixture()[key]);
    }
    assert!(
        serde_json::from_value::<PciDevice>(encoded)
            .unwrap()
            .valid_capabilities()
    );
}

#[test]
fn malformed_capabilities_cannot_be_accepted_as_hardware_facts() {
    for (path, bad) in [
        ("/bars/0/index", json!(6)),
        ("/bars/0/addressBits", json!(31)),
        ("/bars/0/sizeBytes", json!("0")),
        ("/bars/0/sizeBytes", json!(16_777_216)),
        ("/bars/0/kind", json!("other")),
        ("/msi/maxVectors", json!(3)),
        ("/msi/supported", json!(false)),
        ("/msix/maxVectors", json!(2049)),
        ("/msix/table/barIndex", json!(6)),
        ("/msix/table/offsetBytes", json!("3")),
        ("/msix/pendingBitArray/offsetBytes", json!("4096")),
        ("/msix/table/offsetBytes", json!("16777200")),
        (
            "/bridgeBuses",
            json!({"primary":0,"secondary":2,"subordinate":1}),
        ),
    ] {
        let mut value = fixture();
        *value.pointer_mut(path).unwrap() = bad;
        assert!(
            !serde_json::from_value::<PciDevice>(value).is_ok_and(|d| d.valid_capabilities()),
            "{path}"
        );
    }
    let mut duplicate = fixture();
    let bar = duplicate["bars"][0].clone();
    duplicate["bars"].as_array_mut().unwrap().push(bar);
    assert!(
        !serde_json::from_value::<PciDevice>(duplicate)
            .unwrap()
            .valid_capabilities()
    );
    let mut overlap = fixture();
    overlap["bars"][0]["addressBits"] = json!(64);
    let mut upper = overlap["bars"][0].clone();
    upper["index"] = json!(1);
    overlap["bars"].as_array_mut().unwrap().push(upper);
    assert!(
        !serde_json::from_value::<PciDevice>(overlap)
            .unwrap()
            .valid_capabilities()
    );
}
