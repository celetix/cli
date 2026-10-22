use super::linux::{Linux, kib_field, numbered};
use crate::compute::{
    observation::Measurement,
    profile::{Collection, Dimm, EccController, MAX_NODES, MemoryDomain, MemoryProfile, Quantity},
};

pub fn profile(linux: &mut Linux) -> Collection<MemoryProfile> {
    let meminfo = linux.text("/proc/meminfo", true).unwrap_or_default();
    let total = kib_field(&meminfo, "MemTotal:").map(Quantity);
    let mut result = MemoryProfile {
        os_total_bytes: total,
        // Visible effective ceiling, shared with siblings; not reservable RAM.
        cgroup_limit_bytes: super::cgroup::memory_limit(linux).map(Quantity),
        huge_page_bytes: kib_field(&meminfo, "Hugepagesize:").map(Quantity),
        domains: vec![MemoryDomain {
            id: "system-memory".into(),
            kind: "system".into(),
            reported_bytes: total,
            consumers: vec!["cpu".into()],
            relationship: "unresolved".into(),
            enforcement: "unknown".into(),
            ..MemoryDomain::default()
        }],
        ..MemoryProfile::default()
    };
    let dmi = linux.bytes("/sys/firmware/dmi/tables/DMI", true);
    if let Some(bytes) = &dmi {
        match parse_dmi(bytes) {
            Ok(dimms) => result.dimms = dimms,
            Err(()) => linux.issue("dmi", "invalid_smbios"),
        }
    }
    for name in linux.entries("/sys/devices/system/edac/mc", false) {
        if numbered(&name, "mc").is_none() {
            continue;
        }
        let base = format!("/sys/devices/system/edac/mc/{name}");
        result.ecc_controllers.push(EccController {
            id: name,
            name: linux.small(&format!("{base}/mc_name")),
        });
    }
    result.topology = super::memory_topology::collect(linux, dmi.as_deref(), &result.dimms);
    linux.finish(result)
}

// DMTF SMBIOS type 17. No serial numbers are uploaded. Unknown/extended sizes
// and short older records are handled separately; widths do not prove active ECC.
pub fn parse_dmi(bytes: &[u8]) -> Result<Vec<Dimm>, ()> {
    let mut offset = 0;
    let mut dimms = Vec::new();
    while offset < bytes.len() {
        let head = bytes.get(offset..offset + 4).ok_or(())?;
        let length = usize::from(head[1]);
        if length < 4 {
            return Err(());
        }
        let record = bytes.get(offset..offset + length).ok_or(())?;
        let strings_start = offset + length;
        let tail = bytes.get(strings_start..).ok_or(())?;
        let end = tail.windows(2).position(|w| w == [0, 0]).ok_or(())?;
        let strings: Vec<_> = tail[..end].split(|b| *b == 0).collect();
        let string = |index: usize| -> Option<String> {
            let number = usize::from(*record.get(index)?);
            let value = strings.get(number.checked_sub(1)?)?;
            let text = std::str::from_utf8(value).ok()?.trim();
            (!text.is_empty() && text.len() <= 512 && !text.chars().any(char::is_control))
                .then(|| text.to_owned())
        };
        let word = |index: usize| -> Option<u16> {
            Some(u16::from_le_bytes(
                record.get(index..index + 2)?.try_into().ok()?,
            ))
        };
        let dword = |index: usize| -> Option<u32> {
            Some(u32::from_le_bytes(
                record.get(index..index + 4)?.try_into().ok()?,
            ))
        };
        if head[0] == 17 {
            let capacity_bytes = match word(0x0c) {
                Some(0 | 0xffff) | None => None,
                Some(0x7fff) => dword(0x1c).map(|v| u64::from(v & 0x7fff_ffff) * 1024 * 1024),
                Some(v) if v & 0x8000 != 0 => Some(u64::from(v & 0x7fff) * 1024),
                Some(v) => Some(u64::from(v) * 1024 * 1024),
            }
            .map(Quantity);
            let speed = |index, extended| match word(index) {
                Some(0) | None => None,
                Some(0xffff) => dword(extended),
                Some(v) => Some(u32::from(v)),
            };
            dimms.push(Dimm {
                handle: u32::from(u16::from_le_bytes([head[2], head[3]])),
                locator: string(0x10),
                bank: string(0x11),
                capacity_bytes,
                memory_type: record.get(0x12).map(|v| u32::from(*v)),
                total_width_bits: word(8).filter(|v| *v != 0xffff).map(u32::from),
                data_width_bits: word(10).filter(|v| *v != 0xffff).map(u32::from),
                rated_speed_mt: speed(0x15, 0x54),
                configured_speed_mt: speed(0x20, 0x58),
                manufacturer: string(0x17),
                part_number: string(0x1a),
            });
        }
        if dimms.len() > MAX_NODES {
            return Err(());
        }
        if head[0] == 127 {
            break;
        }
        offset = strings_start + end + 2;
    }
    Ok(dimms)
}

pub fn observe(linux: &mut Linux) -> Collection<Vec<Measurement>> {
    let Some(text) = linux.text("/proc/meminfo", true) else {
        return Collection::unavailable("meminfo_unavailable");
    };
    let mut metric = Measurement::new("system-memory");
    for (field, key) in [
        ("MemTotal:", "osTotalBytes"),
        ("MemAvailable:", "availableBytes"),
        ("MemFree:", "freeBytes"),
        ("Cached:", "cachedBytes"),
        ("SwapTotal:", "swapTotalBytes"),
        ("SwapFree:", "swapFreeBytes"),
        ("SReclaimable:", "reclaimableSlabBytes"),
        ("SUnreclaim:", "unreclaimableSlabBytes"),
        ("Dirty:", "dirtyBytes"),
        ("Writeback:", "writebackBytes"),
        ("AnonHugePages:", "anonymousHugePageBytes"),
    ] {
        metric.quantity(key, kib_field(&text, field));
    }
    metric.quantity(
        "cgroupCurrentBytes",
        linux
            .cgroup_file("memory", "memory.current")
            .or_else(|| linux.cgroup_file("memory", "memory.usage_in_bytes"))
            .and_then(|s| s.parse().ok()),
    );
    for (field, key) in [
        ("HugePages_Total:", "hugePagesTotal"),
        ("HugePages_Free:", "hugePagesFree"),
        ("HugePages_Rsvd:", "hugePagesReserved"),
        ("HugePages_Surp:", "hugePagesSurplus"),
    ] {
        metric.quantity(
            key,
            text.lines()
                .find_map(|line| line.strip_prefix(field).and_then(|v| v.trim().parse().ok())),
        );
    }
    if let Some(vmstat) = linux.text("/proc/vmstat", false) {
        for line in vmstat.lines() {
            let mut fields = line.split_whitespace();
            let key = match fields.next() {
                Some("pgfault") => "pageFaults",
                Some("pgmajfault") => "majorPageFaults",
                Some("pswpin") => "swapPagesIn",
                Some("pswpout") => "swapPagesOut",
                Some("oom_kill") => "oomKills",
                _ => continue,
            };
            metric.counter(key, fields.next().and_then(|v| v.parse().ok()));
        }
    }
    if let Some(events) = linux.cgroup_file("memory", "memory.events") {
        for line in events.lines() {
            let mut fields = line.split_whitespace();
            let key = match fields.next() {
                Some("oom") => "cgroupOomEvents",
                Some("oom_kill") => "cgroupOomKills",
                Some("high") => "cgroupHighEvents",
                Some("max") => "cgroupMaxEvents",
                _ => continue,
            };
            metric.counter(key, fields.next().and_then(|v| v.parse().ok()));
        }
    }
    let mut result = vec![metric];
    append_numa(linux, &mut result);
    super::pressure::append(linux, "memory", &mut result);
    append_edac(linux, &mut result);
    linux.finish(result)
}

fn append_numa(linux: &mut Linux, result: &mut Vec<Measurement>) {
    for node in linux.entries("/sys/devices/system/node", false) {
        if numbered(&node, "node").is_none() {
            continue;
        }
        if let Some(info) = linux.text(&format!("/sys/devices/system/node/{node}/meminfo"), false) {
            let mut metric = Measurement::new(&node);
            for (field, key) in [
                ("MemTotal:", "totalBytes"),
                ("MemFree:", "freeBytes"),
                ("MemUsed:", "usedBytes"),
            ] {
                metric.quantity(key, kib_field(&info, field));
            }
            if let Some(stat) =
                linux.text(&format!("/sys/devices/system/node/{node}/numastat"), false)
            {
                for line in stat.lines() {
                    let mut words = line.split_whitespace();
                    let key = match words.next() {
                        Some("numa_hit") => "numaHits",
                        Some("numa_miss") => "numaMisses",
                        Some("numa_foreign") => "numaForeign",
                        Some("interleave_hit") => "interleaveHits",
                        Some("local_node") => "localNodeAllocations",
                        Some("other_node") => "otherNodeAllocations",
                        _ => continue,
                    };
                    metric.counter(key, words.next().and_then(|v| v.parse().ok()));
                }
            }
            result.push(metric);
        }
    }
}

fn append_edac(linux: &mut Linux, result: &mut Vec<Measurement>) {
    for name in linux.entries("/sys/devices/system/edac/mc", false) {
        if numbered(&name, "mc").is_none() {
            continue;
        }
        let base = format!("/sys/devices/system/edac/mc/{name}");
        let mut metric = Measurement::new(name.clone());
        metric.quantity(
            "numaNode",
            linux
                .signed(&format!("{base}/device/numa_node"))
                .and_then(|v| u64::try_from(v).ok()),
        );
        metric.counter(
            "correctableErrors",
            linux.number(&format!("{base}/ce_count")),
        );
        metric.counter(
            "uncorrectableErrors",
            linux.number(&format!("{base}/ue_count")),
        );
        result.push(metric);
        for dimm in linux.entries(&base, false) {
            if numbered(&dimm, "dimm").is_none() && numbered(&dimm, "rank").is_none() {
                continue;
            }
            let path = format!("{base}/{dimm}");
            let mut metric = Measurement::new(format!("{name}/{dimm}"));
            for (file, key) in [
                ("dimm_label", "label"),
                ("dimm_location", "location"),
                ("dimm_mem_type", "memoryType"),
                ("dimm_dev_type", "deviceType"),
                ("dimm_edac_mode", "edacMode"),
            ] {
                metric.state(key, linux.small(&format!("{path}/{file}")));
            }
            metric.quantity(
                "sizeBytes",
                linux
                    .number(&format!("{path}/size"))
                    .and_then(|v| v.checked_mul(1024 * 1024)),
            );
            metric.counter(
                "correctableErrors",
                linux.number(&format!("{path}/dimm_ce_count")),
            );
            metric.counter(
                "uncorrectableErrors",
                linux.number(&format!("{path}/dimm_ue_count")),
            );
            result.push(metric);
            if result.len() >= MAX_NODES {
                linux.issue("edac", "node_limit");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smbios_does_not_invent_unknown_capacity_or_ecc() {
        let mut data = vec![0; 0x28];
        data[0] = 17;
        data[1] = 0x28;
        data[0x0c..0x0e].copy_from_slice(&0xffff_u16.to_le_bytes());
        data.extend([0, 0]);
        assert_eq!(parse_dmi(&data).unwrap()[0].capacity_bytes, None);
        data[0x0c..0x0e].copy_from_slice(&0x7fff_u16.to_le_bytes());
        data[0x1c..0x20].copy_from_slice(&32768_u32.to_le_bytes());
        assert_eq!(
            parse_dmi(&data).unwrap()[0].capacity_bytes,
            Some(Quantity(34_359_738_368))
        );
        assert!(parse_dmi(&data[..10]).is_err());
    }
}
