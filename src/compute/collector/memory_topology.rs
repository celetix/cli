//! Joins documented firmware handles and physical address ranges, not labels
//! promoted into identity. EDAC labels are writable: matches remain candidates.
use super::linux::{Linux, numbered};
use crate::compute::profile::{Dimm, MAX_NODES, MemoryLink, Quantity};
use std::collections::{BTreeMap, BTreeSet};

type Range = (u64, u64);

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn dword(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn qword(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn range(record: &[u8], extended: usize) -> Option<Range> {
    let (start, end) = match (dword(record, 4)?, dword(record, 8)?) {
        (u32::MAX, u32::MAX) => (qword(record, extended)?, qword(record, extended + 8)?),
        (u32::MAX, _) | (_, u32::MAX) => return None,
        (start, end) => (u64::from(start) * 1024, u64::from(end) * 1024 + 1023),
    };
    (start <= end).then_some((start, end))
}

fn records(bytes: &[u8]) -> Result<BTreeMap<u16, &[u8]>, ()> {
    let mut result = BTreeMap::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let header = bytes.get(offset..offset + 4).ok_or(())?;
        let length = usize::from(header[1]);
        if length < 4 || result.len() >= MAX_NODES {
            return Err(());
        }
        let record = bytes.get(offset..offset + length).ok_or(())?;
        if header[0] == 127 {
            break;
        }
        let tail = bytes.get(offset + length..).ok_or(())?;
        let strings = tail.windows(2).position(|v| v == [0, 0]).ok_or(())?;
        if result.insert(word(record, 2).ok_or(())?, record).is_some() {
            return Err(());
        }
        offset += length + strings + 2;
    }
    Ok(result)
}

fn link(source: String, target: String, evidence: &str, range: Option<Range>) -> MemoryLink {
    MemoryLink {
        source,
        target,
        evidence: evidence.into(),
        start_bytes: range.map(|v| Quantity(v.0)),
        end_bytes: range.map(|v| Quantity(v.1)),
    }
}

fn numa_ranges(linux: &mut Linux) -> Vec<(u32, Range)> {
    let Some(size) = linux
        .small("/sys/devices/system/memory/block_size_bytes")
        .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
        .filter(|v| *v > 0)
    else {
        return vec![];
    };
    let mut result = Vec::new();
    for node in linux.entries("/sys/devices/system/node", false) {
        let Some(id) = numbered(&node, "node") else {
            continue;
        };
        for entry in linux.entries(&format!("/sys/devices/system/node/{node}"), false) {
            let Some(block) = numbered(&entry, "memory") else {
                continue;
            };
            if let Some(start) = u64::from(block).checked_mul(size)
                && let Some(end) = start.checked_add(size - 1)
            {
                result.push((id, (start, end)));
            } else {
                linux.issue("memoryTopology", "numa_address_exceeds_wire_u64");
            }
            if result.len() >= MAX_NODES {
                linux.issue("memoryTopology", "node_limit");
                return result;
            }
        }
    }
    result
}

// Linux ghes_edac.c copies each DMI-walk entry's SMBIOS handle into the
// corresponding ALL_MEM DIMM index (including unpopulated slots). Unlike
// writable labels this is a driver-specific, checked association. Do not apply
// this ordering to other EDAC drivers, or sort firmware entries by handle.
fn ghes_handles(linux: &mut Linux, base: &str, bytes: Option<&[u8]>) -> Vec<u16> {
    if linux.small(&format!("{base}/mc_name")).as_deref() != Some("ghes_edac") {
        return vec![];
    }
    let Some(records) = bytes.and_then(|bytes| records(bytes).ok()) else {
        return vec![];
    };
    let mut records: Vec<_> = records
        .into_values()
        .filter(|record| record[0] == 17)
        .collect();
    // All slices borrow the same input allocation, so address order is the
    // original firmware walk order, not an uploaded memory address.
    records.sort_by_key(|record| record.as_ptr());
    if records.is_empty()
        || linux.small(&format!("{base}/max_location"))
            != Some(format!("memory {}", records.len() - 1))
    {
        return vec![];
    }
    records
        .iter()
        .filter_map(|record| word(record, 2))
        .collect()
}

fn ghes_handle(
    linux: &mut Linux,
    base: &str,
    dimm: &str,
    handles: &[u16],
    dimms: &[Dimm],
) -> Option<u16> {
    let index = numbered(dimm, "dimm")?;
    let handle = *handles.get(index as usize)?;
    if linux.small(&format!("{base}/{dimm}/dimm_location")) != Some(format!("memory {index}")) {
        return None;
    }
    let size = linux
        .number(&format!("{base}/{dimm}/size"))?
        .checked_mul(1024 * 1024)?;
    (size > 0
        && dimms
            .iter()
            .any(|d| d.handle == u32::from(handle) && d.capacity_bytes == Some(Quantity(size))))
    .then_some(handle)
}

pub fn collect(linux: &mut Linux, bytes: Option<&[u8]>, dimms: &[Dimm]) -> Vec<MemoryLink> {
    let mut result = Vec::new();
    let nodes = numa_ranges(linux);
    if let Some(bytes) = bytes {
        match firmware(bytes, &nodes) {
            Ok(links) => result = links,
            Err(()) => linux.issue("memoryTopology", "invalid_smbios_topology"),
        }
    }
    let mut labels: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
    for dimm in dimms {
        for label in [dimm.locator.as_deref(), dimm.bank.as_deref()]
            .into_iter()
            .flatten()
        {
            labels.entry(label).or_default().insert(dimm.handle);
        }
    }
    for controller in linux.entries("/sys/devices/system/edac/mc", false) {
        if numbered(&controller, "mc").is_none() {
            continue;
        }
        let base = format!("/sys/devices/system/edac/mc/{controller}");
        let target = format!("edac-mc:{controller}");
        let ghes = ghes_handles(linux, &base, bytes);
        if let Some(node) = linux.signed(&format!("{base}/device/numa_node")) {
            result.push(link(
                target.clone(),
                format!("numa:{node}"),
                "kernelDeviceNumaNode",
                None,
            ));
        }
        for dimm in linux.entries(&base, false) {
            if numbered(&dimm, "dimm").is_none() && numbered(&dimm, "rank").is_none() {
                continue;
            }
            let source = format!("edac-dimm:{controller}/{dimm}");
            result.push(link(
                source.clone(),
                target.clone(),
                "kernelEdacHierarchy",
                None,
            ));
            if let Some(handle) = ghes_handle(linux, &base, &dimm, &ghes, dimms) {
                result.push(link(
                    source.clone(),
                    format!("smbios-dimm:{handle}"),
                    "linuxGhesDmiWalkIndex",
                    None,
                ));
            }
            if let Some(label) = linux.small(&format!("{base}/{dimm}/dimm_label"))
                && let Some(handles) = labels.get(label.as_str())
            {
                // Even a unique label is not physical-identity proof. Expose all
                // candidates so ambiguity is visible instead of picking one.
                for handle in handles {
                    result.push(link(
                        source.clone(),
                        format!("smbios-dimm:{handle}"),
                        "unverifiedLabelCandidate",
                        None,
                    ));
                    if result.len() >= MAX_NODES {
                        break;
                    }
                }
            }
            if result.len() >= MAX_NODES {
                result.truncate(MAX_NODES);
                linux.issue("memoryTopology", "node_limit");
                return result;
            }
        }
    }
    if result.len() > MAX_NODES {
        result.truncate(MAX_NODES);
        linux.issue("memoryTopology", "node_limit");
    }
    result.sort_by(|a, b| {
        (
            &a.source,
            &a.target,
            &a.evidence,
            a.start_bytes.map(|v| v.0),
        )
            .cmp(&(
                &b.source,
                &b.target,
                &b.evidence,
                b.start_bytes.map(|v| v.0),
            ))
    });
    result.dedup();
    result
}

fn firmware(bytes: &[u8], nodes: &[(u32, Range)]) -> Result<Vec<MemoryLink>, ()> {
    let records = records(bytes)?;
    let mut result = Vec::new();
    for (&handle, record) in &records {
        if record[0] == 17
            && let Some(array) = word(record, 4)
            && records.get(&array).is_some_and(|record| record[0] == 16)
        {
            result.push(link(
                format!("smbios-dimm:{handle}"),
                format!("smbios-array:{array}"),
                "smbiosArrayHandle",
                None,
            ));
        }
        if record[0] != 20 {
            continue;
        }
        let (Some(dimm), Some(mapped), Some((start, end))) =
            (word(record, 12), word(record, 14), range(record, 19))
        else {
            return Err(());
        };
        let Some(dimm_record) = records.get(&dimm).filter(|v| v[0] == 17) else {
            return Err(());
        };
        let Some(array_record) = records.get(&mapped).filter(|v| v[0] == 19) else {
            return Err(());
        };
        let Some((array_start, array_end)) = range(array_record, 15) else {
            return Err(());
        };
        if start < array_start || end > array_end || word(array_record, 12) != word(dimm_record, 4)
        {
            return Err(());
        }
        // Type 20 can be interleaved. These are address associations, never
        // additive installed bytes or evidence of contiguous DIMM ownership.
        result.push(link(
            format!("smbios-dimm:{dimm}"),
            format!("smbios-mapped-array:{mapped}"),
            "smbiosMappedAddress",
            Some((start, end)),
        ));
        for &(node, (ns, ne)) in nodes {
            let intersection = (start.max(ns), end.min(ne));
            if intersection.0 <= intersection.1 {
                result.push(link(
                    format!("smbios-dimm:{dimm}"),
                    format!("numa:{node}"),
                    "firmwareRangeKernelNumaIntersection",
                    Some(intersection),
                ));
                if result.len() >= MAX_NODES {
                    return Err(());
                }
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, length: usize, handle: u16) -> Vec<u8> {
        let mut v = vec![0; length + 2];
        v[0] = kind;
        v[1] = u8::try_from(length).unwrap();
        v[2..4].copy_from_slice(&handle.to_le_bytes());
        v
    }

    #[test]
    fn firmware_handles_and_numa_ranges_join_without_summing_interleaved_capacity() {
        let array = record(16, 15, 1);
        let mut dimm = record(17, 28, 2);
        dimm[4..6].copy_from_slice(&1_u16.to_le_bytes());
        let mut mapped = record(19, 15, 3);
        mapped[8..12].copy_from_slice(&7_u32.to_le_bytes());
        mapped[12..14].copy_from_slice(&1_u16.to_le_bytes());
        let mut device = record(20, 19, 4);
        device[8..12].copy_from_slice(&7_u32.to_le_bytes());
        device[12..14].copy_from_slice(&2_u16.to_le_bytes());
        device[14..16].copy_from_slice(&3_u16.to_le_bytes());
        let bytes = [array, dimm, mapped, device].concat();
        let links = firmware(&bytes, &[(0, (0, 4095)), (1, (4096, 8191))]).unwrap();
        assert_eq!(links.len(), 4);
        assert!(links.iter().any(|l| l.target == "numa:1"
            && l.start_bytes == Some(Quantity(4096))
            && l.end_bytes == Some(Quantity(8191))));
        assert!(records(&[bytes.clone(), bytes].concat()).is_err());
    }

    #[test]
    fn extended_ranges_preserve_u64_and_reject_reversal_or_partial_sentinels() {
        let mut v = record(20, 35, 7);
        v[4..12].fill(0xff);
        v[19..27].copy_from_slice(&(1_u64 << 54).to_le_bytes());
        v[27..35].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(range(&v, 19), Some((1_u64 << 54, u64::MAX)));
        v[27..35].copy_from_slice(&1_u64.to_le_bytes());
        assert_eq!(range(&v, 19), None);
        v[8] = 0;
        assert_eq!(range(&v, 19), None);
    }
}
