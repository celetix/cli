//! BMC facts and current readings share the sensor worker. Missing local IPMI
//! is unavailable, never evidence that the host has no BMC or hardware alarms.
use super::linux::{Linux, numbered};
use crate::compute::{
    observation::Measurement,
    profile::{MAX_NODES, Sensor},
};
use celetix_probe::{Bmc, ReadOnlyProcess};

fn snapshots(linux: &mut Linux, native: &ReadOnlyProcess) -> Vec<(String, Bmc)> {
    let interfaces: Vec<_> = linux
        .entries("/sys/class/ipmi", false)
        .into_iter()
        .filter_map(|name| Some((u8::try_from(numbered(&name, "ipmi")?).ok()?, name)))
        .collect();
    if interfaces.is_empty() {
        linux.issue("bmc", "local_ipmi_unavailable");
    }
    if interfaces.len() > 2 {
        linux.issue("bmc", "interface_limit");
    }
    interfaces
        .into_iter()
        .take(2)
        .filter_map(|(index, name)| match native.bmc(index) {
            Ok(value) => {
                if value.partial {
                    linux.issue(&name, "partial_ipmi_snapshot");
                }
                Some((name, value))
            }
            Err(error) => {
                linux.issue(
                    &name,
                    if error.kind() == std::io::ErrorKind::PermissionDenied {
                        "permission_denied"
                    } else {
                        "ipmi_unavailable"
                    },
                );
                None
            }
        })
        .collect()
}

fn sensor_id(name: &str, sensor: &celetix_probe::BmcSensor) -> String {
    if sensor.owner == 0x20 && matches!(sensor.channel, 0 | 15) {
        format!("{name}/{}:{}", sensor.lun, sensor.number)
    } else {
        format!(
            "{name}/ipmb:{}:{}:{}:{}",
            sensor.channel, sensor.owner, sensor.lun, sensor.number
        )
    }
}

pub fn profile(linux: &mut Linux, native: &ReadOnlyProcess, result: &mut Vec<Sensor>) {
    for (name, bmc) in snapshots(linux, native) {
        let chip = format!("ipmi:{}:{}", bmc.manufacturer_id, bmc.product_id);
        for sensor in bmc.sensors {
            if result.len() >= MAX_NODES {
                linux.issue("sensors", "node_limit");
                return;
            }
            result.push(Sensor {
                id: sensor_id(&name, &sensor),
                chip: Some(chip.clone()),
                label: sensor.label,
                kind: format!("ipmiType{}", sensor.sensor_type),
                unit: sensor.unit,
            });
        }
    }
}

pub fn observe(linux: &mut Linux, native: &ReadOnlyProcess, result: &mut Vec<Measurement>) {
    for (name, bmc) in snapshots(linux, native) {
        let mut controller = Measurement::new(format!("{name}/controller"));
        for (key, value) in [
            ("deviceId", u64::from(bmc.device_id)),
            ("manufacturerId", u64::from(bmc.manufacturer_id)),
            ("productId", u64::from(bmc.product_id)),
            ("firmwareMajor", u64::from(bmc.firmware_major)),
            ("firmwareMinorBcd", u64::from(bmc.firmware_minor_bcd)),
            ("ipmiVersionBcd", u64::from(bmc.ipmi_version)),
        ] {
            controller.quantity(key, Some(value));
        }
        controller.flag("inventoryComplete", Some(bmc.inventory_complete));
        controller.quantity("enumeratedSensors", u64::try_from(bmc.sensors.len()).ok());
        controller.quantity(
            "opaqueOemRecords",
            u64::try_from(bmc.oem_records.len()).ok(),
        );
        controller.quantity("selEntries", bmc.sel_entries.map(u64::from));
        controller.flag("selOverflow", bmc.sel_overflow);
        if let Some(event) = bmc.last_event {
            controller.quantity("lastEventRecordId", Some(u64::from(event.record_id)));
            // The BMC clock is not the agent/server clock. Pre-initialization
            // timestamps have bit 31 clear but are below the standard epoch range.
            if event.timestamp >= 0x2000_0000 && event.timestamp != u32::MAX {
                controller.quantity("lastEventBmcUnixSeconds", Some(u64::from(event.timestamp)));
            }
            controller.quantity("lastEventSensorType", Some(u64::from(event.sensor_type)));
            controller.quantity(
                "lastEventSensorNumber",
                Some(u64::from(event.sensor_number)),
            );
            controller.quantity("lastEventType", Some(u64::from(event.event_type)));
            controller.flag("lastEventDeassertion", Some(event.deassertion));
            for (index, byte) in event.data.into_iter().enumerate() {
                controller.quantity(&format!("lastEventData{index}"), Some(u64::from(byte)));
            }
        }
        result.push(controller);
        for (id, kind, manufacturer, bytes) in bmc.oem_records {
            let mut metric = Measurement::new(format!("{name}/oem:{id}"));
            metric.quantity("recordType", Some(u64::from(kind)));
            metric.quantity("manufacturerId", manufacturer.map(u64::from));
            metric.quantity("payloadBytes", u64::try_from(bytes).ok());
            metric.state("interpretation", Some("opaqueVendorSdr".into()));
            result.push(metric);
        }
        for sensor in bmc.sensors {
            // Descriptors belong to the profile. Do not upload thousands of
            // unread descriptor-only rows as if they were current observations.
            if sensor.observed_at.is_none() {
                continue;
            }
            let mut metric = Measurement::new(sensor_id(&name, &sensor));
            metric.quantity("readingObservedAt", sensor.observed_at);
            metric.quantity("ownerAddress", Some(u64::from(sensor.owner)));
            metric.quantity("channel", Some(u64::from(sensor.channel)));
            metric.quantity("rawReading", sensor.raw.map(u64::from));
            metric.gauge(&sensor.unit, sensor.value);
            metric.flag("scanningEnabled", sensor.scanning);
            metric.quantity("stateBits", sensor.state_bits.map(u64::from));
            metric.quantity("stateValidMask", sensor.state_valid_mask.map(u64::from));
            metric.quantity("entityId", Some(u64::from(sensor.entity)));
            metric.quantity("entityInstance", Some(u64::from(sensor.entity_instance)));
            metric.quantity("sensorType", Some(u64::from(sensor.sensor_type)));
            metric.quantity("eventType", Some(u64::from(sensor.event_type)));
            for (index, value) in sensor.thresholds {
                let key = [
                    "lowerNonCritical",
                    "lowerCritical",
                    "lowerNonRecoverable",
                    "upperNonCritical",
                    "upperCritical",
                    "upperNonRecoverable",
                ][usize::from(index)];
                metric.gauge(key, Some(value));
            }
            result.push(metric);
        }
        if result.len() >= MAX_NODES {
            result.truncate(MAX_NODES);
            linux.issue("sensors", "node_limit");
            return;
        }
    }
}
