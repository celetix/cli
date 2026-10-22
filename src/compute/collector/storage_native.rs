//! Native storage results mapped into facts and readings, never execution authority.
use super::linux::Linux;
use crate::compute::{
    observation::Measurement,
    profile::{
        MAX_NODES, Quantity, StorageDevice,
        interconnect::IdentityScope,
        storage::{Facts, Node},
    },
};
use celetix_probe::ReadOnlyProcess;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

fn issue(linux: &mut Linux, source: &str, error: &io::Error) {
    linux.issue(
        source,
        match error.kind() {
            io::ErrorKind::PermissionDenied => "permission_denied",
            io::ErrorKind::NotFound => "native_source_unavailable",
            io::ErrorKind::Unsupported => "native_source_unsupported",
            io::ErrorKind::WouldBlock => "device_asleep_or_readiness_unknown",
            _ => "native_read_failed",
        },
    );
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)?
        .as_str()
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 512 && !v.chars().any(char::is_control))
}

fn rows<'a>(report: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    report
        .get("report")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(move |section| {
            section
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
}

pub fn byte_quantity(value: &str) -> Option<u64> {
    let (integer, fraction) = value.trim().split_once('.').unwrap_or((value.trim(), ""));
    if integer.is_empty()
        || !integer.bytes().all(|v| v.is_ascii_digit())
        || !fraction.bytes().all(|v| v == b'0')
    {
        return None;
    }
    integer.parse().ok()
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep bounded native rows, identities and typed LVM facts together"
)]
pub fn lvm_devices(report: &Value) -> Option<Vec<StorageDevice>> {
    report.get("report")?.as_array()?;
    let mut devices = Vec::new();
    for (kind, key, uuid, label, size) in [
        ("lvmVolumeGroup", "vg", "vg_uuid", "vg_name", "vg_size"),
        ("lvmPhysicalVolume", "pv", "pv_uuid", "pv_name", "pv_size"),
        ("lvmLogicalVolume", "lv", "lv_uuid", "lv_name", "lv_size"),
    ] {
        for row in rows(report, key) {
            let identity = text(row, uuid)?;
            let group = text(row, "vg_uuid");
            let name = if key == "lv" {
                format!("lvm-{key}:{}:{identity}", group?)
            } else {
                format!("lvm-{key}:{identity}")
            };
            let mut details = BTreeMap::from([("uuid".into(), identity.into())]);
            if key != "pv"
                && let Some(label) = text(row, label)
            {
                details.insert("label".into(), label.into());
            }
            for field in [
                "vg_extent_size",
                "vg_seqno",
                "vg_missing_pv_count",
                "lv_attr",
                "pool_lv_uuid",
                "data_lv_uuid",
                "metadata_lv_uuid",
                "origin_uuid",
            ] {
                if let Some(value) = text(row, field) {
                    details.insert(field.into(), value.into());
                }
            }
            let components = if key == "vg" {
                rows(report, "pv")
                    .filter(|pv| text(pv, "vg_uuid") == Some(identity))
                    .filter_map(|pv| text(pv, "pv_uuid").map(|id| format!("lvm-pv:{id}")))
                    .collect()
            } else {
                Vec::new()
            };
            if key == "lv" {
                let types: BTreeSet<_> = rows(report, "seg")
                    .filter(|segment| {
                        text(segment, "lv_uuid") == Some(identity)
                            && text(segment, "vg_uuid") == group
                    })
                    .filter_map(|segment| text(segment, "segtype"))
                    .collect();
                if !types.is_empty() {
                    details.insert(
                        "segmentTypes".into(),
                        types.into_iter().collect::<Vec<_>>().join(","),
                    );
                }
            }
            let fact = match key {
                "pv" => Facts::LvmPv {
                    uuid: identity.into(),
                    vg_uuid: group.map(str::to_owned),
                },
                "vg" => Facts::LvmVg {
                    uuid: identity.into(),
                    extent_bytes: text(row, "vg_extent_size")
                        .and_then(byte_quantity)
                        .map(Quantity),
                },
                _ => Facts::LvmLv {
                    uuid: identity.into(),
                    vg_uuid: group?.into(),
                    reported_size_bytes: text(row, size).and_then(byte_quantity).map(Quantity),
                    segment_types: details
                        .get("segmentTypes")
                        .map_or_else(Vec::new, |s| s.split(',').map(str::to_owned).collect()),
                },
            };
            devices.push(StorageDevice {
                topology: Some(Node {
                    identifiers: vec![super::storage_graph::identifier(
                        &format!("lvm.{key}Uuid"),
                        identity,
                        IdentityScope::Device,
                    )],
                    facts: vec![fact],
                    ..Node::default()
                }),
                name,
                kind: kind.into(),
                parent: (key == "lv")
                    .then(|| group.map(|g| format!("lvm-vg:{g}")))
                    .flatten(),
                capacity_bytes: text(row, size).and_then(byte_quantity).map(Quantity),
                components,
                details,
                ..StorageDevice::default()
            });
            if devices.len() > MAX_NODES {
                return None;
            }
        }
    }
    let unique: BTreeSet<_> = devices.iter().map(|d| &d.name).collect();
    (unique.len() == devices.len()).then_some(devices)
}

fn device_mapper(linux: &mut Linux, native: &ReadOnlyProcess, result: &mut Vec<Measurement>) {
    for device in linux.entries("/sys/class/block", false) {
        let base = format!("/sys/class/block/{device}/dm");
        let Some(name) = linux.small(&format!("{base}/name")) else {
            continue;
        };
        match native.device_mapper(&name) {
            Ok(status) => {
                let mut metric = Measurement::new(format!("dm:{device}"));
                metric.state("deviceMapperUuid", linux.small(&format!("{base}/uuid")));
                metric.flag("suspended", Some(status.suspended));
                metric.flag("readOnly", Some(status.read_only));
                metric.flag("activeTablePresent", Some(status.active));
                result.push(metric);
                for pool in status.thin_pools {
                    let mut metric =
                        Measurement::new(format!("dm:{device}:thinPool:{}", pool.start_sector));
                    metric.state("deviceMapperUuid", linux.small(&format!("{base}/uuid")));
                    metric.state("mode", Some(pool.mode));
                    metric.quantity("metadataUsedBlocks", Some(pool.metadata_used_blocks));
                    metric.quantity("metadataTotalBlocks", Some(pool.metadata_total_blocks));
                    metric.quantity("dataUsedBlocks", Some(pool.data_used_blocks));
                    metric.quantity("dataTotalBlocks", Some(pool.data_total_blocks));
                    // Data-block size is not returned by STATUS. Do not invent bytes
                    // or read a potentially key-bearing DM table to obtain it.
                    result.push(metric);
                }
            }
            Err(error) => issue(linux, &format!("{device}/deviceMapper"), &error),
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep independent native results and failure reporting in one adapter"
)]
pub fn profile(linux: &mut Linux, native: &ReadOnlyProcess, devices: &mut Vec<StorageDevice>) {
    for device in &mut *devices {
        if let Some(name) = device.details.get("deviceMapperName") {
            match native.device_mapper(name) {
                Ok(status) => {
                    super::storage_graph::node(device)
                        .facts
                        .push(Facts::DeviceMapper {
                            targets: status.targets.clone(),
                        });
                    device
                        .details
                        .insert("deviceMapperTargets".into(), status.targets.join(","));
                }
                Err(error) => issue(linux, &format!("{}/deviceMapper", device.name), &error),
            }
        }
    }
    match native.lvm() {
        Ok(report) => match lvm_devices(&report) {
            Some(nodes) => devices.extend(nodes),
            None => linux.issue("lvm", "invalid_native_report"),
        },
        Err(error) => issue(linux, "lvm", &error),
    }
    // An absent /dev/zfs is an unavailable optional source, never proof that
    // no pools exist on the host outside this worker's device namespace.
    match native.zfs() {
        Ok(pools) => {
            for pool in pools {
                let id = format!("zfs-pool:{}", pool.guid);
                devices.push(StorageDevice {
                    name: id.clone(),
                    topology: Some(Node {
                        facts: vec![Facts::ZfsPool {
                            guid: pool.guid.to_string(),
                        }],
                        ..Node::default()
                    }),
                    kind: "zfsPool".into(),
                    capacity_bytes: pool.size.map(Quantity),
                    components: pool
                        .devices
                        .iter()
                        .filter(|v| v.parent.is_none())
                        .map(|v| format!("zfs-vdev:{}:{}", pool.guid, v.guid))
                        .collect(),
                    details: BTreeMap::from([("label".into(), pool.name)]),
                    ..StorageDevice::default()
                });
                for dataset in &pool.datasets {
                    let parent = dataset
                        .name
                        .rsplit_once('/')
                        .and_then(|(name, _)| pool.datasets.iter().find(|d| d.name == name));
                    devices.push(StorageDevice {
                        name: format!("zfs-dataset:{}:{}", pool.guid, dataset.guid),
                        kind: "zfsDataset".into(),
                        topology: Some(Node {
                            facts: vec![Facts::ZfsDataset {
                                guid: dataset.guid.to_string(),
                                pool_guid: pool.guid.to_string(),
                                dataset_type: dataset.kind.clone(),
                            }],
                            ..Node::default()
                        }),
                        parent: Some(parent.map_or_else(
                            || id.clone(),
                            |d| format!("zfs-dataset:{}:{}", pool.guid, d.guid),
                        )),
                        capacity_bytes: dataset.volume_size.map(Quantity),
                        details: BTreeMap::from([
                            ("label".into(), dataset.name.clone()),
                            ("type".into(), dataset.kind.clone()),
                        ]),
                        ..StorageDevice::default()
                    });
                }
                for device in &pool.devices {
                    let mut details = BTreeMap::from([("type".into(), device.kind.clone())]);
                    if let Some(ashift) = device.ashift {
                        details.insert("ashift".into(), ashift.to_string());
                    }
                    devices.push(StorageDevice {
                        name: format!("zfs-vdev:{}:{}", pool.guid, device.guid),
                        kind: "zfsVdev".into(),
                        topology: Some(Node {
                            facts: vec![Facts::ZfsVdev {
                                guid: device.guid.to_string(),
                                pool_guid: pool.guid.to_string(),
                                vdev_type: device.kind.clone(),
                            }],
                            ..Node::default()
                        }),
                        capacity_bytes: device.size.map(Quantity),
                        parent: Some(
                            device.parent.map_or_else(
                                || id.clone(),
                                |p| format!("zfs-vdev:{}:{p}", pool.guid),
                            ),
                        ),
                        components: pool
                            .devices
                            .iter()
                            .filter(|v| v.parent == Some(device.guid))
                            .map(|v| format!("zfs-vdev:{}:{}", pool.guid, v.guid))
                            .collect(),
                        details,
                        ..StorageDevice::default()
                    });
                }
            }
        }
        Err(error) => issue(linux, "zfs", &error),
    }
    if devices.len() > MAX_NODES {
        devices.truncate(MAX_NODES);
        linux.issue("storage", "node_limit");
    }
}

fn disk_health(linux: &mut Linux, native: &ReadOnlyProcess, result: &mut Vec<Measurement>) {
    for device in linux.entries("/sys/class/block", false) {
        if !device
            .strip_prefix("sd")
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_lowercase()))
        {
            continue;
        }
        let sequence = linux.number(&format!("/sys/class/block/{device}/diskseq"));
        match native.disk_health(&device) {
            Ok(health) => {
                let after = linux.number(&format!("/sys/class/block/{device}/diskseq"));
                if sequence != after {
                    linux.issue(&format!("{device}/health"), "disk_identity_changed");
                    continue;
                }
                if sequence.is_none() {
                    linux.issue(&format!("{device}/health"), "disk_sequence_unavailable");
                }
                for code in health.issues {
                    linux.issue(&format!("{device}/health"), code);
                }
                let mut metric = Measurement::new(format!("health:{device}"));
                metric.quantity("diskSequence", sequence);
                metric.state("model", health.model);
                metric.state("firmware", health.firmware);
                metric.state("interpretation", health.interpretation.map(str::to_owned));
                metric.state("transport", Some(health.transport.into()));
                metric.flag("healthFailureReported", health.failing);
                metric.gauge(
                    "temperatureCelsius",
                    health.temperature_celsius.map(f64::from),
                );
                for attribute in health.attributes {
                    metric.quantity(
                        &format!("smart{}Current", attribute.id),
                        Some(u64::from(attribute.current)),
                    );
                    metric.quantity(
                        &format!("smart{}Worst", attribute.id),
                        Some(u64::from(attribute.worst)),
                    );
                    metric.quantity(&format!("smart{}Raw", attribute.id), Some(attribute.raw));
                    let mut detail =
                        Measurement::new(format!("health:{device}/smart:{}", attribute.id));
                    detail.quantity("diskSequence", sequence);
                    detail.quantity("flags", Some(u64::from(attribute.flags)));
                    detail.quantity("threshold", attribute.threshold.map(u64::from));
                    detail.flag("preFailureAttribute", Some(attribute.flags & 1 != 0));
                    if let Some(threshold) = attribute.threshold.filter(|v| *v > 0)
                        && attribute.current != 0
                    {
                        detail.flag("atOrBelowThreshold", Some(attribute.current <= threshold));
                    }
                    result.push(detail);
                }
                for (key, value) in health.counters {
                    metric.counter(&key, Some(value));
                }
                for (key, value) in health.gauges {
                    metric.gauge(&key, Some(value));
                }
                result.push(metric);
            }
            Err(error) => issue(linux, &format!("{device}/health"), &error),
        }
    }
}

fn nvme_health(linux: &mut Linux, native: &ReadOnlyProcess, result: &mut Vec<Measurement>) {
    for controller in linux.entries("/sys/class/nvme", false) {
        if super::linux::numbered(&controller, "nvme").is_none() {
            continue;
        }
        match native.nvme(&controller) {
            Ok(health) => {
                let mut metric = Measurement::new(format!("nvme:{controller}"));
                metric.quantity(
                    "criticalWarningBits",
                    Some(u64::from(health.critical_warning)),
                );
                metric.gauge(
                    "temperatureCelsius",
                    health.temperature_kelvin.map(|v| f64::from(v) - 273.15),
                );
                metric.gauge(
                    "availableSparePercent",
                    (health.available_spare_percent <= 100)
                        .then(|| f64::from(health.available_spare_percent)),
                );
                metric.gauge(
                    "spareThresholdPercent",
                    (health.spare_threshold_percent <= 100)
                        .then(|| f64::from(health.spare_threshold_percent)),
                );
                // NVMe percentage_used is allowed to exceed 100 (remaining endurance is not inferred).
                metric.gauge(
                    "enduranceUsedPercent",
                    Some(f64::from(health.percentage_used)),
                );
                for (key, value) in [
                    "dataUnitsRead",
                    "dataUnitsWritten",
                    "hostReadCommands",
                    "hostWriteCommands",
                    "controllerBusyMinutes",
                    "powerCycles",
                    "powerOnHours",
                    "unsafeShutdowns",
                    "mediaErrors",
                    "errorLogEntries",
                ]
                .into_iter()
                .zip(health.counters)
                {
                    match u64::try_from(value) {
                        Ok(value) => metric.counter(key, Some(value)),
                        Err(_) => {
                            linux.issue(&format!("{controller}/{key}"), "counter_exceeds_wire_u64");
                        }
                    }
                }
                result.push(metric);
            }
            Err(error) => issue(linux, &controller, &error),
        }
    }
}

pub fn observe(linux: &mut Linux, native: &ReadOnlyProcess, result: &mut Vec<Measurement>) {
    device_mapper(linux, native, result);
    disk_health(linux, native, result);
    nvme_health(linux, native, result);
    match native.zfs() {
        Ok(pools) => {
            for pool in pools {
                let mut metric = Measurement::new(format!("zfs-pool:{}", pool.guid));
                metric.quantity("allocatedBytes", pool.allocated);
                metric.quantity("freeBytes", pool.free);
                metric.state("health", pool.health);
                result.push(metric);
                for vdev in pool.devices {
                    let mut metric =
                        Measurement::new(format!("zfs-vdev:{}:{}", pool.guid, vdev.guid));
                    metric.quantity("stateCode", vdev.state);
                    metric.quantity("auxiliaryCode", vdev.auxiliary);
                    metric.quantity("allocatedBytes", vdev.allocated);
                    metric.quantity("sizeBytes", vdev.size);
                    metric.counter("readErrors", vdev.read_errors);
                    metric.counter("writeErrors", vdev.write_errors);
                    metric.counter("checksumErrors", vdev.checksum_errors);
                    result.push(metric);
                }
                for dataset in pool.datasets {
                    let mut metric =
                        Measurement::new(format!("zfs-dataset:{}:{}", pool.guid, dataset.guid));
                    for (key, value) in [
                        ("usedBytes", dataset.used),
                        ("availableBytes", dataset.available),
                        ("referencedBytes", dataset.referenced),
                        ("quotaBytes", dataset.quota),
                        ("reservationBytes", dataset.reservation),
                        ("referenceQuotaBytes", dataset.refquota),
                        ("referenceReservationBytes", dataset.refreservation),
                    ] {
                        metric.quantity(key, value);
                    }
                    result.push(metric);
                }
            }
        }
        Err(error) => issue(linux, "zfs", &error),
    }
    if result.len() > MAX_NODES {
        result.truncate(MAX_NODES);
        linux.issue("storage", "node_limit");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lvm_quantities_and_uuid_scoping_are_lossless() {
        assert_eq!(
            byte_quantity("9007199254740993.00"),
            Some(9_007_199_254_740_993)
        );
        assert_eq!(byte_quantity("12.5"), None);
        assert_eq!(byte_quantity("-1"), None);
        let report = serde_json::json!({"report":[{"vg":[{"vg_uuid":"a","vg_name":"test","vg_size":"12.00"}],"pv":[{"pv_uuid":"p","pv_name":"/private/path","vg_uuid":"a","pv_size":"12.00"}],"lv":[{"lv_uuid":"l","vg_uuid":"a","lv_name":"data","lv_size":"8.00"}]}]});
        let devices = lvm_devices(&report).unwrap();
        assert_eq!(devices[0].components, ["lvm-pv:p"]);
        assert_eq!(devices[2].name, "lvm-lv:a:l");
        assert!(!serde_json::to_string(&devices).unwrap().contains("private"));
    }
}
