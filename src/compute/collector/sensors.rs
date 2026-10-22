use super::linux::{Linux, numbered};
use crate::compute::{
    observation::Measurement,
    profile::{Collection, MAX_NODES, Sensor},
};

fn channels(linux: &mut Linux) -> Vec<(String, Sensor)> {
    let mut result = Vec::new();
    for hwmon in linux.entries("/sys/class/hwmon", false) {
        let base = format!("/sys/class/hwmon/{hwmon}");
        let chip = linux.small(&format!("{base}/name"));
        for file in linux.entries(&base, false) {
            let Some(stem) = file.strip_suffix("_input") else {
                continue;
            };
            let kind = [
                ("temp", "temperature", "millidegreesCelsius"),
                ("fan", "fan", "rpm"),
                ("power", "power", "microwatts"),
                ("in", "voltage", "millivolts"),
                ("curr", "current", "milliamps"),
            ]
            .into_iter()
            .find(|(prefix, _, _)| numbered(stem, prefix).is_some());
            let Some((_, kind, unit)) = kind else {
                continue;
            };
            // hwmon numbering is boot-local, not physical identity.
            result.push((
                format!("{base}/{file}"),
                Sensor {
                    id: format!("{hwmon}/{stem}"),
                    chip: chip.clone(),
                    label: linux.small(&format!("{base}/{stem}_label")),
                    kind: kind.into(),
                    unit: unit.into(),
                },
            ));
            if result.len() == MAX_NODES {
                linux.issue("sensors", "node_limit");
                return result;
            }
        }
    }
    result
}

pub fn profile(linux: &mut Linux) -> Collection<Vec<Sensor>> {
    let sensors = channels(linux)
        .into_iter()
        .map(|(_, sensor)| sensor)
        .collect();
    linux.finish(sensors)
}

pub fn observe(linux: &mut Linux) -> Collection<Vec<Measurement>> {
    let mut result = Vec::new();
    for (path, sensor) in channels(linux) {
        let mut metric = Measurement::new(sensor.id);
        metric.gauge(
            &sensor.unit,
            linux.small(&path).and_then(|s| s.parse().ok()),
        );
        let stem = path.strip_suffix("_input").expect("channel input suffix");
        for (suffix, key) in [
            ("min", "minimum"),
            ("max", "maximum"),
            ("crit", "critical"),
            ("lcrit", "lowerCritical"),
            ("emergency", "emergency"),
            ("max_hyst", "maximumHysteresis"),
            ("crit_hyst", "criticalHysteresis"),
        ] {
            // Same native unit as the channel input, including signed temperatures.
            metric.gauge(
                key,
                linux
                    .small(&format!("{stem}_{suffix}"))
                    .and_then(|s| s.parse().ok()),
            );
        }
        for (suffix, key) in [
            ("alarm", "alarm"),
            ("min_alarm", "minimumAlarm"),
            ("max_alarm", "maximumAlarm"),
            ("crit_alarm", "criticalAlarm"),
            ("lcrit_alarm", "lowerCriticalAlarm"),
            ("emergency_alarm", "emergencyAlarm"),
            ("fault", "fault"),
        ] {
            metric.flag(key, linux.boolean(&format!("{stem}_{suffix}")));
        }
        result.push(metric);
    }
    linux.finish(result)
}
