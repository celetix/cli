//! IPMI 2.0 SDR table decoding. Never promote OEM payloads into guessed units.
use crate::{BmcSensor, linux::invalid};
use std::{collections::BTreeSet, io};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub channel: u8,
    pub owner: u8,
    pub lun: u8,
}

impl Route {
    pub fn local(self) -> bool {
        self.owner == 0x20 && matches!(self.channel, 0 | 15)
    }
    pub fn valid(self) -> bool {
        self.lun <= 3
            && (self.local() || (self.channel <= 11 && self.owner != 0 && self.owner & 1 == 0))
    }
}

#[derive(Clone)]
pub struct Definition {
    pub sensor: BmcSensor,
    pub record: Vec<u8>,
    pub kind: u8,
}

#[derive(Default)]
pub struct Inventory {
    pub identity: Vec<u8>,
    pub marker: Vec<u8>,
    pub next: u16,
    pub complete: bool,
    expected_records: u16,
    pub seen: BTreeSet<u16>,
    pub definitions: Vec<Definition>,
    pub opaque: Vec<(u16, u8, Option<u32>, usize)>,
    pub reading_cursor: usize,
    completed_at: Option<std::time::Instant>,
}

fn sensor_key(sensor: &BmcSensor) -> (u8, u8, u8, u8) {
    let channel = if sensor.owner == 0x20 && matches!(sensor.channel, 0 | 15) {
        0
    } else {
        sensor.channel
    };
    (channel, sensor.owner, sensor.lun, sensor.number)
}

impl Inventory {
    pub fn scope(&mut self, identity: &[u8], info: &[u8]) -> io::Result<()> {
        if info.len() < 14 {
            return Err(invalid("short SDR repository information"));
        }
        let marker = [info[..3].to_vec(), info[5..13].to_vec()].concat();
        if self.identity != identity
            || self.marker != marker
            || self
                .completed_at
                .is_some_and(|at| at.elapsed() > std::time::Duration::from_secs(60))
        {
            *self = Self {
                identity: identity.to_vec(),
                marker,
                complete: info[1..3] == [0, 0],
                expected_records: u16::from_le_bytes([info[1], info[2]]),
                ..Self::default()
            };
        }
        Ok(())
    }

    /// Called only after checking the same repository marker again. No partial
    /// page can enter the inventory before that check. Pagination covers the
    /// whole bounded repository across requests rather than rereading its prefix.
    pub fn commit(&mut self, page: Vec<(u16, u16, Vec<u8>)>) -> io::Result<()> {
        let mut next = self.next;
        let mut seen = self.seen.clone();
        let mut definitions = Vec::new();
        let mut opaque = Vec::new();
        let mut identities: BTreeSet<_> = self
            .definitions
            .iter()
            .map(|v| sensor_key(&v.sensor))
            .collect();
        let mut complete = self.complete;
        for (requested, successor, bytes) in page {
            if complete
                || requested != next
                || bytes.len() < 5
                || bytes[2] != 0x51
                || bytes.len() != 5 + usize::from(bytes[4])
            {
                return Err(invalid("invalid SDR page sequence"));
            }
            let actual = u16::from_le_bytes([bytes[0], bytes[1]]);
            if (requested != 0 && actual != requested) || !seen.insert(actual) || seen.len() > 4096
            {
                return Err(invalid("SDR cycle or record limit"));
            }
            match bytes[3] {
                kind @ 1..=3 => {
                    for definition in decode(&bytes[5..], kind)? {
                        let s = &definition.sensor;
                        if !identities.insert(sensor_key(s)) {
                            return Err(invalid("duplicate sensor identity"));
                        }
                        definitions.push(definition);
                    }
                }
                kind @ 0xc0..=0xff => {
                    let manufacturer = bytes.get(5..8).map(|v| {
                        u32::from(v[0]) | (u32::from(v[1]) << 8) | (u32::from(v[2]) << 16)
                    });
                    opaque.push((actual, kind, manufacturer, bytes.len() - 5));
                }
                _ => {} // locator/entity records do not themselves expose readings
            }
            if self.definitions.len() + definitions.len() > 4096 {
                return Err(invalid("sensor limit"));
            }
            next = successor;
            complete = next == 0xffff;
        }
        if complete && seen.len() != usize::from(self.expected_records) {
            return Err(invalid("SDR repository count does not match traversal"));
        }
        self.next = next;
        self.complete = complete;
        if complete {
            self.completed_at = Some(std::time::Instant::now());
        }
        self.seen = seen;
        self.definitions.extend(definitions);
        self.opaque.extend(opaque);
        Ok(())
    }
}

fn signed(value: u16, bits: u8) -> f64 {
    if value & (1 << (bits - 1)) == 0 {
        f64::from(value)
    } else {
        f64::from(value) - f64::from(1_u16 << bits)
    }
}

pub fn convert(record: &[u8], raw: u8) -> Option<f64> {
    if record.len() < 25 {
        return None;
    }
    let x = match record[15] >> 6 {
        0 => f64::from(raw),
        1 if raw & 0x80 != 0 => -f64::from(!raw),
        1 => f64::from(raw),
        2 => signed(u16::from(raw), 8),
        _ => return None,
    };
    let m = signed(
        u16::from(record[19]) | (u16::from(record[20] & 0xc0) << 2),
        10,
    );
    let b = signed(
        u16::from(record[21]) | (u16::from(record[22] & 0xc0) << 2),
        10,
    );
    let value = (m * x + b * 10_f64.powf(signed(u16::from(record[24] & 15), 4)))
        * 10_f64.powf(signed(u16::from(record[24] >> 4), 4));
    let value = match record[18] & 0x7f {
        0 => value,
        1 if value > 0.0 => value.ln(),
        2 if value > 0.0 => value.log10(),
        3 if value > 0.0 => value.log2(),
        4 => value.exp(),
        5 => 10_f64.powf(value),
        6 => 2_f64.powf(value),
        7 if value != 0.0 => value.recip(),
        8 => value * value,
        9 => value * value * value,
        10 if value >= 0.0 => value.sqrt(),
        11 => value.cbrt(),
        _ => return None,
    };
    value.is_finite().then_some(value)
}

fn label(kind: u8, bytes: &[u8]) -> Option<String> {
    let value = match kind {
        3 => bytes.iter().map(|v| char::from(*v)).collect(), // 8-bit Latin-1, not assumed UTF-8
        2 => {
            let mut value = String::new();
            let mut bits = 0_u32;
            let mut count = 0;
            for byte in bytes {
                bits |= u32::from(*byte) << count;
                count += 8;
                while count >= 6 {
                    value.push(char::from((bits & 63) as u8 + 32));
                    bits >>= 6;
                    count -= 6;
                }
            }
            value
        }
        1 => {
            let alphabet = b"0123456789 -.:,_";
            let mut value = String::new();
            for byte in bytes {
                for nibble in [byte & 15, byte >> 4] {
                    value.push(char::from(*alphabet.get(usize::from(nibble))?));
                }
            }
            value
        }
        _ => return None,
    };
    let value = value.trim();
    (!value.is_empty() && !value.chars().any(char::is_control)).then(|| value.to_owned())
}

fn unit(record: &[u8]) -> String {
    let name = |code| match code {
        0 => "unspecified".into(),
        1 => "celsius".into(),
        2 => "fahrenheit".into(),
        3 => "kelvin".into(),
        4 => "volts".into(),
        5 => "amperes".into(),
        6 => "watts".into(),
        7 => "joules".into(),
        18 => "rpm".into(),
        19 => "hertz".into(),
        v => format!("ipmiUnit{v}"),
    };
    let mut result = if record[15] & 1 != 0 {
        "percent".into()
    } else {
        name(record[16])
    };
    match (record[15] >> 1) & 3 {
        1 => result += &format!("/{}", name(record[17])),
        2 => result += &format!("*{}", name(record[17])),
        3 => result += "[reservedModifier]",
        _ => {}
    }
    let rate = [
        "",
        "/microsecond",
        "/millisecond",
        "/second",
        "/minute",
        "/hour",
        "/day",
        "[reservedRate]",
    ][usize::from((record[15] >> 3) & 7)];
    result + rate
}

pub fn decode(record: &[u8], kind: u8) -> io::Result<Vec<Definition>> {
    let label_offset = match kind {
        1 => 42,
        2 => 26,
        3 => 11,
        _ => return Err(invalid("unsupported SDR kind")),
    };
    if record.len() <= label_offset {
        return Err(invalid("short sensor SDR"));
    }
    let route = Route {
        channel: record[1] >> 4,
        owner: record[0],
        lun: record[1] & 3,
    };
    // Software-owned sensors cannot be queried through IPMB. Preserve their
    // facts and route identity; the transport will report unsupported reads.
    let length = usize::from(record[label_offset] & 31);
    let label = label(
        record[label_offset] >> 6,
        record
            .get(label_offset + 1..label_offset + 1 + length)
            .ok_or_else(|| invalid("short SDR label"))?,
    );
    let (count, modifier, offset, entity_increment) = if kind == 1 {
        (1, 0, 0, false)
    } else {
        let share = if kind == 2 { 18 } else { 7 };
        (
            (record[share] & 15).max(1),
            (record[share] >> 4) & 3,
            record[share + 1] & 127,
            record[share + 1] & 128 != 0,
        )
    };
    let mut result = Vec::new();
    for n in 0..count {
        let number = record[2]
            .checked_add(n)
            .ok_or_else(|| invalid("shared sensor number overflow"))?;
        let instance = if entity_increment {
            let value = (record[4] & 127)
                .checked_add(n)
                .filter(|v| *v <= 127)
                .ok_or_else(|| invalid("shared entity overflow"))?;
            record[4] & 128 | value
        } else {
            record[4]
        };
        let label = if count > 1 {
            let suffix = u16::from(offset) + u16::from(n);
            label.as_ref().map(|label| match modifier {
                0 => format!("{label}{suffix}"),
                1 if suffix < 26 => format!("{label}{}", char::from(b'A' + suffix as u8)),
                _ => format!("{label} [sensor {number}]"),
            })
        } else {
            label.clone()
        };
        result.push(Definition {
            sensor: BmcSensor {
                channel: route.channel,
                owner: route.owner,
                number,
                lun: route.lun,
                entity: record[3],
                entity_instance: instance,
                sensor_type: record[if kind == 3 { 5 } else { 7 }],
                event_type: record[if kind == 3 { 6 } else { 8 }],
                label,
                unit: if kind == 1 {
                    unit(record)
                } else {
                    "raw".into()
                },
                raw: None,
                value: None,
                scanning: None,
                state_bits: None,
                state_valid_mask: None,
                thresholds: Vec::new(),
                observed_at: None,
            },
            record: record.to_vec(),
            kind,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(number: u8) -> Vec<u8> {
        let mut r = vec![0; 27];
        r[0] = 0x30;
        r[1] = 0x21;
        r[2] = number;
        r[4] = 1;
        r[18] = 3;
        r[19] = 128;
        r
    }

    #[test]
    fn shared_bridged_sensors_keep_channel_owner_lun_and_expand_numbers_and_entities() {
        let values = decode(&record(7), 2).unwrap();
        assert_eq!(values.len(), 3);
        for (i, v) in values.iter().enumerate() {
            assert_eq!(
                (v.sensor.channel, v.sensor.owner, v.sensor.lun),
                (2, 0x30, 1)
            );
            assert_eq!(usize::from(v.sensor.number), 7 + i);
            assert_eq!(usize::from(v.sensor.entity_instance), 1 + i);
        }
        assert!(decode(&record(254), 2).is_err());
    }

    #[test]
    fn pagination_passes_record_64_and_invalidates_atomically_on_generation_change() {
        let mut inv = Inventory::default();
        let mut info = vec![0; 14];
        info[1] = 130;
        inv.scope(b"controller", &info).unwrap();
        for start in [0_u16, 64, 128] {
            let page = (start..(start + 64).min(130))
                .map(|id| {
                    (
                        id,
                        if id == 129 { 0xffff } else { id + 1 },
                        vec![id as u8, (id >> 8) as u8, 0x51, 0x10, 0],
                    )
                })
                .collect();
            inv.commit(page).unwrap();
        }
        assert!(inv.complete);
        assert_eq!(inv.seen.len(), 130);
        info[5] = 1;
        inv.scope(b"controller", &info).unwrap();
        assert!(!inv.complete);
        assert!(inv.seen.is_empty());
        assert!(inv.commit(vec![(5, 6, vec![5, 0, 0x51, 0x10, 0])]).is_err());
        assert!(inv.seen.is_empty());
    }

    #[test]
    fn malformed_pages_do_not_commit_a_prefix_and_oem_payloads_stay_opaque() {
        let mut inv = Inventory::default();
        let mut info = vec![0; 14];
        info[1] = 2;
        inv.scope(b"a", &info).unwrap();
        assert!(
            inv.commit(vec![
                (0, 1, vec![0, 0, 0x51, 0x10, 0]),
                (1, 0xffff, vec![0, 0, 0x51, 0x10, 0])
            ])
            .is_err()
        );
        assert!(inv.seen.is_empty());
        assert_eq!(inv.next, 0);
        assert!(
            inv.commit(vec![(0, 0xffff, vec![0, 0, 0x51, 0x10, 0])])
                .is_err()
        );
        info[1] = 1;
        inv.scope(b"a", &info).unwrap();
        inv.commit(vec![(0, 0xffff, vec![0, 0, 0x51, 0xc0, 4, 1, 2, 3, 0xfe])])
            .unwrap();
        assert!(inv.definitions.is_empty());
        assert_eq!(inv.opaque, [(0, 0xc0, Some(0x030201), 4)]);
        inv.scope(b"replacement", &info).unwrap();
        assert!(inv.opaque.is_empty());
        assert!(!inv.complete);
        for length in 0..=255 {
            for kind in 1..=3 {
                let _ = decode(&vec![0xff; length], kind);
            }
        }
    }

    #[test]
    fn nonlinear_math_checks_domains_and_does_not_turn_unknown_into_zero() {
        let mut r = vec![0; 43];
        r[19] = 1;
        r[18] = 10;
        assert_eq!(convert(&r, 81), Some(9.0));
        r[18] = 2;
        assert_eq!(convert(&r, 100), Some(2.0));
        assert_eq!(convert(&r, 0), None);
        r[18] = 7;
        assert_eq!(convert(&r, 0), None);
        r[18] = 0x70;
        assert_eq!(convert(&r, 100), None);
        r[18] = 0;
        r[15] = 128;
        assert_eq!(convert(&r, 246), Some(-10.0));
    }
}
