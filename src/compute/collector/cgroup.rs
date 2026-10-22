//! Effective ceilings within the agent's visible cgroup hierarchy, not host
//! availability. Ancestor quotas are shared with siblings, not reservations.
use super::linux::Linux;

pub fn cpu_quota(linux: &mut Linux) -> Option<String> {
    let (unified, root_visible, paths) = linux.cgroup_ancestors("cpu")?;
    let mut minimum: Option<(u64, u64)> = None;
    let mut period_seen = None;
    for (index, path) in paths.iter().enumerate() {
        let value = if unified {
            linux.small(&format!("{path}/cpu.max"))
        } else {
            linux
                .small(&format!("{path}/cpu.cfs_quota_us"))
                .and_then(|quota| {
                    linux
                        .small(&format!("{path}/cpu.cfs_period_us"))
                        .map(|period| format!("{quota} {period}"))
                })
        };
        let Some(value) = value else {
            // Unified root has no cpu.max. Missing intermediate files may mean
            // delegation/controller changes; do not report an invented ceiling.
            if unified && root_visible && index + 1 == paths.len() {
                continue;
            }
            linux.issue("cgroupCpuQuota", "ancestor_limit_unavailable");
            return None;
        };
        let Some((quota, period)) = parse_quota(&value) else {
            linux.issue("cgroupCpuQuota", "invalid_limit");
            return None;
        };
        period_seen = Some(period);
        if let Some(quota) = quota
            && minimum.is_none_or(|(q, p)| {
                u128::from(quota) * u128::from(p) < u128::from(q) * u128::from(period)
            })
        {
            minimum = Some((quota, period));
        }
    }
    minimum
        .map(|(q, p)| format!("{q} {p}"))
        .or_else(|| period_seen.map(|p| format!("max {p}")))
}

fn parse_quota(value: &str) -> Option<(Option<u64>, u64)> {
    let mut fields = value.split_whitespace();
    let quota = match fields.next()? {
        "max" | "-1" => None,
        value => Some(value.parse::<u64>().ok().filter(|v| *v > 0)?),
    };
    let period = fields.next()?.parse::<u64>().ok().filter(|v| *v > 0)?;
    fields.next().is_none().then_some((quota, period))
}

pub fn memory_limit(linux: &mut Linux) -> Option<u64> {
    let (unified, root_visible, paths) = linux.cgroup_ancestors("memory")?;
    if !unified {
        // Kernel computes this respecting memory.use_hierarchy, including
        // ancestors that might not be visible through a delegated v1 mount.
        let path = paths.first()?;
        let stat = linux.text(&format!("{path}/memory.stat"), false)?;
        let value = stat.lines().find_map(|line| {
            line.strip_prefix("hierarchical_memory_limit ")?
                .trim()
                .parse::<u64>()
                .ok()
        })?;
        // v1 uses LONG_MAX rounded down to PAGE_SIZE for unlimited. Do not
        // manufacture multi-exabyte physical capacity from that sentinel.
        return (value < (1_u64 << 60)).then_some(value);
    }
    let mut minimum = None;
    for (index, path) in paths.iter().enumerate() {
        match linux.small(&format!("{path}/memory.max")).as_deref() {
            Some("max") => {}
            Some(value) => {
                if let Ok(value) = value.parse::<u64>() {
                    minimum = Some(minimum.map_or(value, |old: u64| old.min(value)));
                } else {
                    linux.issue("cgroupMemoryLimit", "invalid_limit");
                    return None;
                }
            }
            None if root_visible && index + 1 == paths.len() => {} // unified root has no limit
            None => {
                linux.issue("cgroupMemoryLimit", "ancestor_limit_unavailable");
                return None;
            }
        }
    }
    minimum
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_parser_rejects_zero_negative_extra_and_overflow() {
        assert_eq!(parse_quota("max 100000"), Some((None, 100_000)));
        assert_eq!(parse_quota("-1 100000"), Some((None, 100_000)));
        for value in ["0 100", "12 0", "-2 100", "1 2 3", "18446744073709551616 1"] {
            assert!(parse_quota(value).is_none(), "{value}");
        }
    }
}
