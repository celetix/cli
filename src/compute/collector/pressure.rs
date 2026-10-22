use super::linux::Linux;
use crate::compute::observation::Measurement;

/// PSI percentages are gauges; total stall time is a cumulative microsecond counter.
pub fn append(linux: &mut Linux, resource: &str, result: &mut Vec<Measurement>) {
    let path = format!("/proc/pressure/{resource}");
    let Some(text) = linux.text(&path, false) else {
        return;
    };
    match parse(resource, &text) {
        Some(value) => result.push(value),
        None => linux.issue(&path, "invalid_pressure"),
    }
}

pub fn parse(resource: &str, text: &str) -> Option<Measurement> {
    let mut metric = Measurement::new(format!("pressure:{resource}"));
    let mut seen = std::collections::BTreeSet::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let class = words.next()?;
        if !matches!(class, "some" | "full") || !seen.insert(class) {
            return None;
        }
        let fields: std::collections::BTreeMap<_, _> = words
            .map(|word| word.split_once('='))
            .collect::<Option<_>>()?;
        for (key, suffix) in [
            ("avg10", "Avg10Percent"),
            ("avg60", "Avg60Percent"),
            ("avg300", "Avg300Percent"),
        ] {
            let value: f64 = fields.get(key)?.parse().ok()?;
            if !value.is_finite() || !(0.0..=100.0).contains(&value) {
                return None;
            }
            metric.gauge(&format!("{class}{suffix}"), Some(value));
        }
        metric.counter(
            &format!("{class}TotalMicroseconds"),
            Some(fields.get("total")?.parse().ok()?),
        );
    }
    (!seen.is_empty()).then_some(metric)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn zero_is_measured_and_invalid_samples_are_not_zero() {
        assert!(
            parse(
                "cpu",
                "some avg10=0.00 avg60=0.00 avg300=0.00 total=9007199254740993"
            )
            .is_some()
        );
        assert!(parse("cpu", "some avg10=NaN avg60=0 avg300=0 total=1").is_none());
        assert!(parse("cpu", "").is_none());
    }
}
