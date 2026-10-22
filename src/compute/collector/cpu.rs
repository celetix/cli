use super::linux::{Linux, kib_field, numbered};
use crate::compute::{
    observation::Measurement,
    profile::{Collection, CpuCache, CpuProfile, LogicalCpu, NumaNode, Quantity},
};
use std::collections::BTreeMap;

fn features(fields: &BTreeMap<&str, &str>) -> Vec<String> {
    fields
        .get("flags")
        .or_else(|| fields.get("Features"))
        .map_or_else(Vec::new, |value| {
            value.split_whitespace().map(str::to_owned).collect()
        })
}

fn processor_info(info: &str) -> BTreeMap<u32, BTreeMap<&str, &str>> {
    info.split("\n\n")
        .filter_map(|record| {
            let fields: BTreeMap<_, _> = record
                .lines()
                .filter_map(|line| line.split_once(':').map(|(k, v)| (k.trim(), v.trim())))
                .collect();
            Some((fields.get("processor")?.parse().ok()?, fields))
        })
        .collect()
}

pub fn profile(linux: &mut Linux) -> Collection<CpuProfile> {
    let info = linux.text("/proc/cpuinfo", true).unwrap_or_default();
    let fields: BTreeMap<_, _> = info
        .split("\n\n")
        .next()
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once(':').map(|(k, v)| (k.trim(), v.trim())))
        .collect();
    let per_core = processor_info(&info);
    let status = linux.text("/proc/self/status", true).unwrap_or_default();
    let mut result = CpuProfile {
        model: fields
            .get("model name")
            .or_else(|| fields.get("Processor"))
            .or_else(|| fields.get("CPU part"))
            .map(|s| (*s).into()),
        vendor: fields
            .get("vendor_id")
            .or_else(|| fields.get("CPU implementer"))
            .map(|s| (*s).into()),
        architecture: std::env::consts::ARCH.into(),
        features: features(&fields),
        allowed_cpu_list: status.lines().find_map(|line| {
            line.strip_prefix("Cpus_allowed_list:")
                .map(|s| s.trim().into())
        }),
        cpu_quota: super::cgroup::cpu_quota(linux),
        ..CpuProfile::default()
    };
    let online_cpus = linux.small("/sys/devices/system/cpu/online");
    for name in linux.entries("/sys/devices/system/cpu", true) {
        let Some(id) = numbered(&name, "cpu") else {
            continue;
        };
        let base = format!("/sys/devices/system/cpu/{name}");
        result.logical_cpus.push(LogicalCpu {
            id,
            model: per_core
                .get(&id)
                .and_then(|fields| fields.get("model name").or_else(|| fields.get("CPU part")))
                .map(|v| (*v).to_owned()),
            features: per_core
                .get(&id)
                .and_then(|fields| fields.get("flags").or_else(|| fields.get("Features")))
                .map_or_else(Vec::new, |v| {
                    v.split_whitespace().map(str::to_owned).collect()
                }),
            package_id: linux.signed(&format!("{base}/topology/physical_package_id")),
            core_id: linux.signed(&format!("{base}/topology/core_id")),
            siblings: linux.small(&format!("{base}/topology/thread_siblings_list")),
            online: online_cpu(linux, &base, id, online_cpus.as_deref()),
            core_type: linux.small(&format!("{base}/topology/core_type")),
            minimum_khz: linux
                .number(&format!("{base}/cpufreq/cpuinfo_min_freq"))
                .map(Quantity),
            maximum_khz: linux
                .number(&format!("{base}/cpufreq/cpuinfo_max_freq"))
                .map(Quantity),
        });
        for index in linux.entries(&format!("{base}/cache"), false) {
            if numbered(&index, "index").is_none() {
                continue;
            }
            let cache = format!("{base}/cache/{index}");
            let entry = CpuCache {
                level: linux
                    .number(&format!("{cache}/level"))
                    .and_then(|v| u32::try_from(v).ok()),
                kind: linux.small(&format!("{cache}/type")),
                size: linux.small(&format!("{cache}/size")),
                shared_cpu_list: linux.small(&format!("{cache}/shared_cpu_list")),
                line_bytes: linux
                    .number(&format!("{cache}/coherency_line_size"))
                    .and_then(|v| u32::try_from(v).ok()),
            };
            if !result.caches.contains(&entry) {
                result.caches.push(entry);
            }
        }
    }
    for name in linux.entries("/sys/devices/system/node", false) {
        let Some(id) = numbered(&name, "node") else {
            continue;
        };
        let base = format!("/sys/devices/system/node/{name}");
        result.numa.push(NumaNode {
            id,
            cpu_list: linux.small(&format!("{base}/cpulist")),
            total_bytes: linux
                .text(&format!("{base}/meminfo"), false)
                .and_then(|s| kib_field(&s, "MemTotal:"))
                .map(Quantity),
            distances: linux.small(&format!("{base}/distance")),
        });
    }
    result.features.sort();
    result.features.dedup();
    result.logical_cpus.sort_by_key(|cpu| cpu.id);
    linux.finish(result)
}

fn online_cpu(linux: &mut Linux, base: &str, id: u32, global: Option<&str>) -> Option<bool> {
    if let Some(online) = linux.boolean(&format!("{base}/online")) {
        return Some(online);
    }
    let mut found = false;
    for range in global?.split(',') {
        let (start, end) = range.split_once('-').unwrap_or((range, range));
        let (start, end): (u32, u32) = (start.parse().ok()?, end.parse().ok()?);
        if start > end {
            return None;
        }
        found |= (start..=end).contains(&id);
    }
    Some(found)
}

pub fn observe(linux: &mut Linux) -> Collection<Vec<Measurement>> {
    let Some(stat) = linux.text("/proc/stat", true) else {
        return Collection::unavailable("proc_stat_unavailable");
    };
    let mut result = Vec::new();
    for line in stat.lines() {
        let mut fields = line.split_whitespace();
        let Some(id) = fields.next() else {
            continue;
        };
        if id != "cpu" && numbered(id, "cpu").is_none() {
            continue;
        }
        let mut metric = Measurement::new(id);
        for key in [
            "userTicks",
            "niceTicks",
            "systemTicks",
            "idleTicks",
            "ioWaitTicks",
            "irqTicks",
            "softIrqTicks",
            "stealTicks",
            "guestTicks",
            "guestNiceTicks",
        ] {
            metric.counter(key, fields.next().and_then(|s| s.parse().ok()));
        }
        if numbered(id, "cpu").is_some() {
            let base = format!("/sys/devices/system/cpu/{id}");
            metric.quantity(
                "currentFrequencyKhz",
                linux.number(&format!("{base}/cpufreq/scaling_cur_freq")),
            );
            metric.counter(
                "coreThrottleEvents",
                linux.number(&format!("{base}/thermal_throttle/core_throttle_count")),
            );
            metric.counter(
                "packageThrottleEvents",
                linux.number(&format!("{base}/thermal_throttle/package_throttle_count")),
            );
        }
        result.push(metric);
    }
    if let Some(text) = linux.cgroup_file("cpu", "cpu.stat") {
        let mut metric = Measurement::new("cgroup-cpu");
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let (Some(key), Some(value)) =
                (fields.next(), fields.next().and_then(|v| v.parse().ok()))
            else {
                continue;
            };
            let key = match key {
                "usage_usec" => "usageMicroseconds",
                "user_usec" => "userMicroseconds",
                "system_usec" => "systemMicroseconds",
                "nr_periods" => "periods",
                "nr_throttled" => "throttledPeriods",
                "throttled_usec" => "throttledMicroseconds",
                _ => continue,
            };
            metric.counter(key, Some(value));
        }
        result.push(metric);
    }
    super::pressure::append(linux, "cpu", &mut result);
    linux.finish(result)
}
