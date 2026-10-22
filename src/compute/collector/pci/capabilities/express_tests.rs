use super::*;

#[test]
fn pcie_types_and_zero_port_are_read_without_configuration_writes() {
    for kind in [0, 1, 4, 5, 6, 7, 8] {
        let mut offsets = Vec::new();
        let result = express(
            &mut |offset| {
                offsets.push(offset);
                Ok(match offset {
                    0x34 => 0x40,
                    0x40 => 0x0001_0010 | (kind << 20),
                    0x4c => 0,
                    _ => panic!("unexpected config read"),
                })
            },
            0,
            0x10,
        )
        .unwrap();
        assert_eq!(result, Some((u8::try_from(kind).unwrap(), Some(0))));
        assert_eq!(offsets, [0x34, 0x40, 0x4c]);
    }
}

#[test]
fn root_integrated_devices_do_not_gain_fictional_link_ports() {
    for kind in [9, 10] {
        let result = express(
            &mut |offset| {
                Ok(match offset {
                    0x34 => 0x40,
                    0x40 => 0x0001_0010 | (kind << 20),
                    _ => panic!("integrated device has no Link Capabilities read"),
                })
            },
            0,
            0x10,
        )
        .unwrap();
        assert_eq!(result, Some((u8::try_from(kind).unwrap(), None)));
    }
}

#[test]
fn pcie_metadata_cannot_hide_inside_an_msi_body_or_overlap_v2_registers() {
    assert!(
        express(
            &mut |offset| Ok(match offset {
                0x34 => 0x40,
                0x40 => 0x0080_4405, // 64-bit MSI body includes 0x44.
                _ => panic!("must reject overlap before interpreting another header"),
            }),
            0,
            0x10
        )
        .is_err()
    );
    assert!(
        express(
            &mut |offset| Ok(match offset {
                0x34 => 0x40,
                0x40 => 0x0002_6810, // v2 endpoint next pointer aliases Device Capabilities 2.
                0x4c => 0,
                _ => panic!("must reject v2 body overlap"),
            }),
            0,
            0x10
        )
        .is_err()
    );
}

#[test]
fn truncated_cyclic_and_overlapping_capabilities_stay_unknown() {
    for header in [0x0001_4010, 0x0001_4c10] {
        assert!(
            express(
                &mut |offset| Ok(match offset {
                    0x34 => 0x40,
                    0x40 => header,
                    0x4c => 0,
                    _ => panic!("invalid chain must stop"),
                }),
                0,
                0x10
            )
            .is_err()
        );
    }
    assert!(
        express(
            &mut |offset| {
                assert!(offset <= 0xfc);
                if offset == 0x34 {
                    Ok(0xfc)
                } else {
                    Ok(0x0001_0010)
                }
            },
            0,
            0x10
        )
        .is_err()
    );
    assert!(
        express(
            &mut |_| Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            0,
            0x10
        )
        .is_err()
    );
    assert_eq!(
        express(
            &mut |_| panic!("absent capability list needs no reads"),
            0,
            0
        )
        .unwrap(),
        None
    );
}
