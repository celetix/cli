//! Interval-local derived rates. No history persistence and no first-sample zero.
use crate::compute::{
    observation::{Measurement, Reading},
    profile::Source,
};
use std::{collections::BTreeMap, time::Instant};

#[derive(Default)]
pub struct Rates {
    previous: BTreeMap<String, Measurement>,
    at: Option<Instant>,
}

impl Rates {
    pub fn apply(&mut self, source: Source, values: &mut [Measurement], now: Instant) {
        let derived: &[&str] = match source {
            Source::Cpu => &["cpuPercent"],
            Source::Network => &["rxBytesPerSecond", "txBytesPerSecond"],
            Source::Storage => &[
                "readBytesPerSecond",
                "writeBytesPerSecond",
                "readOperationsPerSecond",
                "writeOperationsPerSecond",
            ],
            _ => &[],
        };
        for metric in values.iter_mut() {
            for key in derived {
                metric.values.remove(*key);
            }
        }
        let seconds = self
            .at
            .map(|at| now.saturating_duration_since(at).as_secs_f64())
            .filter(|v| *v > 0.0 && *v <= 120.0);
        let current: BTreeMap<_, _> = values.iter().map(|v| (v.id.clone(), v.clone())).collect();
        if let Some(seconds) = seconds {
            for metric in values {
                let Some(old) = self.previous.get(&metric.id) else {
                    continue;
                };
                if matches!(source, Source::Network | Source::Storage) && old.values.iter().any(|(key, value)| {
                    matches!((value, metric.values.get(key)), (Reading::Counter(a), Some(Reading::Counter(b))) if b.0 < a.0)
                }) { continue; }
                match source {
                    Source::Cpu
                        if metric.id == "cpu"
                            || super::linux::numbered(&metric.id, "cpu").is_some() =>
                    {
                        cpu(old, metric);
                    }
                    Source::Network if same_identity(old, metric, "interfaceIndex") => {
                        rate(old, metric, "rxBytes", "rxBytesPerSecond", seconds, 1.0);
                        rate(old, metric, "txBytes", "txBytesPerSecond", seconds, 1.0);
                    }
                    Source::Storage if same_identity(old, metric, "diskSequence") => {
                        rate(
                            old,
                            metric,
                            "sectorsRead",
                            "readBytesPerSecond",
                            seconds,
                            512.0,
                        );
                        rate(
                            old,
                            metric,
                            "sectorsWritten",
                            "writeBytesPerSecond",
                            seconds,
                            512.0,
                        );
                        rate(
                            old,
                            metric,
                            "readsCompleted",
                            "readOperationsPerSecond",
                            seconds,
                            1.0,
                        );
                        rate(
                            old,
                            metric,
                            "writesCompleted",
                            "writeOperationsPerSecond",
                            seconds,
                            1.0,
                        );
                    }
                    _ => {}
                }
            }
        }
        self.previous = current;
        self.at = Some(now);
    }
}

fn same_identity(old: &Measurement, new: &Measurement, key: &str) -> bool {
    old.values
        .get(key)
        .is_some_and(|value| Some(value) == new.values.get(key))
}

fn delta(old: &Measurement, new: &Measurement, key: &str) -> Option<u64> {
    match (old.values.get(key)?, new.values.get(key)?) {
        (Reading::Counter(a), Reading::Counter(b)) => b.0.checked_sub(a.0),
        _ => None,
    }
}

#[allow(
    clippy::cast_precision_loss,
    reason = "Derived gauges are approximate; original integer counters remain lossless"
)]
fn rate(old: &Measurement, new: &mut Measurement, from: &str, to: &str, seconds: f64, scale: f64) {
    new.gauge(
        to,
        delta(old, new, from).map(|n| n as f64 * scale / seconds),
    );
}

#[allow(
    clippy::cast_precision_loss,
    reason = "Percent is a derived gauge, not a serialized integer quantity"
)]
fn cpu(old: &Measurement, new: &mut Measurement) {
    // guest and guest_nice are already included in user/nice. Do not double-count.
    let mut total = 0_u64;
    let mut idle = 0_u64;
    for key in [
        "userTicks",
        "niceTicks",
        "systemTicks",
        "idleTicks",
        "ioWaitTicks",
        "irqTicks",
        "softIrqTicks",
        "stealTicks",
    ] {
        let Some(value) = delta(old, new, key) else {
            return;
        };
        let Some(next) = total.checked_add(value) else {
            return;
        };
        total = next;
        if matches!(key, "idleTicks" | "ioWaitTicks") {
            let Some(next) = idle.checked_add(value) else {
                return;
            };
            idle = next;
        }
    }
    if total > 0 {
        new.gauge(
            "cpuPercent",
            Some((total - idle) as f64 / total as f64 * 100.0),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn rates_require_two_samples_and_same_device_and_never_wrap() {
        let now = Instant::now();
        let mut rates = Rates::default();
        let mut data = [Measurement::new("eth0")];
        data[0].quantity("interfaceIndex", Some(1));
        data[0].counter("rxBytes", Some(100));
        data[0].counter("txBytes", Some(0));
        rates.apply(Source::Network, &mut data, now);
        assert!(!data[0].values.contains_key("rxBytesPerSecond"));
        data[0].counter("rxBytes", Some(200));
        rates.apply(Source::Network, &mut data, now + Duration::from_secs(10));
        assert_eq!(
            data[0].values.get("rxBytesPerSecond"),
            Some(&Reading::Gauge(10.0))
        );
        data[0].counter("rxBytes", Some(10));
        data[0].counter("txBytes", Some(100));
        rates.apply(Source::Network, &mut data, now + Duration::from_secs(20));
        assert!(!data[0].values.contains_key("rxBytesPerSecond"));
        assert!(!data[0].values.contains_key("txBytesPerSecond"));
        data[0].quantity("interfaceIndex", Some(2));
        data[0].counter("rxBytes", Some(200));
        rates.apply(Source::Network, &mut data, now + Duration::from_secs(30));
        assert!(!data[0].values.contains_key("rxBytesPerSecond"));
    }
}
