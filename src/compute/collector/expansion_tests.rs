use super::{cgroup, linux::Linux, memory, network, sensors};
use crate::compute::{observation::Reading, profile::Quantity};

fn fixture() -> (tempfile::TempDir, Linux) {
    let root = tempfile::tempdir().unwrap();
    let linux = Linux {
        root: root.path().into(),
        issues: vec![],
    };
    (root, linux)
}

fn put(linux: &Linux, path: &str, value: &str) {
    let path = linux.path(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, value).unwrap();
}

fn unified(linux: &Linux) {
    put(linux, "/proc/self/cgroup", "0::/slice/agent");
    put(
        linux,
        "/proc/self/mountinfo",
        "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw",
    );
}

#[test]
fn effective_limits_include_ancestors_and_compare_quota_ratios_without_overflow() {
    let (_root, mut linux) = fixture();
    unified(&linux);
    put(
        &linux,
        "/sys/fs/cgroup/slice/agent/cpu.max",
        "400000 100000",
    );
    put(&linux, "/sys/fs/cgroup/slice/cpu.max", "150000 100000");
    put(&linux, "/sys/fs/cgroup/slice/agent/memory.max", "max");
    put(
        &linux,
        "/sys/fs/cgroup/slice/memory.max",
        "9007199254740993",
    );
    assert_eq!(
        cgroup::cpu_quota(&mut linux).as_deref(),
        Some("150000 100000")
    );
    assert_eq!(
        cgroup::memory_limit(&mut linux),
        Some(9_007_199_254_740_993)
    );
    put(
        &linux,
        "/sys/fs/cgroup/slice/agent/cpu.max",
        "18446744073709551615 18446744073709551615",
    );
    assert_eq!(
        cgroup::cpu_quota(&mut linux).as_deref(),
        Some("18446744073709551615 18446744073709551615")
    );
    put(&linux, "/sys/fs/cgroup/slice/agent/memory.max", "0");
    assert_eq!(cgroup::memory_limit(&mut linux), Some(0));
}

#[test]
fn missing_ancestor_is_unknown_and_delegation_cannot_escape_the_mount() {
    let (_root, mut linux) = fixture();
    unified(&linux);
    put(&linux, "/sys/fs/cgroup/slice/agent/cpu.max", "max 100000");
    assert_eq!(cgroup::cpu_quota(&mut linux), None);
    assert!(
        linux
            .issues
            .iter()
            .any(|issue| issue.code == "ancestor_limit_unavailable")
    );
    put(
        &linux,
        "/proc/self/mountinfo",
        "1 0 0:1 /slice /sys/fs/cgroup rw - cgroup2 cgroup rw",
    );
    put(&linux, "/sys/fs/cgroup/agent/cpu.max", "max 100000");
    put(&linux, "/sys/fs/cgroup/cpu.max", "100000 100000");
    put(&linux, "/sys/fs/cpu.max", "1 100000");
    assert_eq!(
        cgroup::cpu_quota(&mut linux).as_deref(),
        Some("100000 100000")
    );
    assert!(
        linux
            .issues
            .iter()
            .any(|issue| issue.code == "ancestors_outside_mount_not_visible")
    );
    put(&linux, "/proc/self/cgroup", "0::/../../host");
    assert_eq!(cgroup::cpu_quota(&mut linux), None);
}

#[test]
fn multiline_cgroup_statistics_are_not_rejected_as_single_line_labels() {
    let (_root, mut linux) = fixture();
    unified(&linux);
    put(
        &linux,
        "/sys/fs/cgroup/slice/agent/cpu.stat",
        "usage_usec 7\nnr_throttled 0\n",
    );
    assert_eq!(
        linux.cgroup_file("cpu", "cpu.stat").as_deref(),
        Some("usage_usec 7\nnr_throttled 0")
    );
    put(&linux, "/proc/meminfo", "MemTotal: 1024 kB");
    put(
        &linux,
        "/sys/fs/cgroup/slice/agent/memory.events",
        "oom 0\noom_kill 1\nhigh 7\n",
    );
    let result = memory::observe(&mut linux).data.unwrap();
    assert_eq!(
        result[0].values["cgroupOomEvents"],
        Reading::Counter(Quantity(0))
    );
    assert_eq!(
        result[0].values["cgroupOomKills"],
        Reading::Counter(Quantity(1))
    );
}

#[test]
fn v1_memory_uses_kernel_hierarchy_and_unlimited_is_not_exabyte_capacity() {
    let (_root, mut linux) = fixture();
    put(&linux, "/proc/self/cgroup", "2:memory:/agent");
    put(
        &linux,
        "/proc/self/mountinfo",
        "1 0 0:1 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory",
    );
    put(
        &linux,
        "/sys/fs/cgroup/memory/agent/memory.stat",
        "hierarchical_memory_limit 4096",
    );
    assert_eq!(cgroup::memory_limit(&mut linux), Some(4096));
    put(
        &linux,
        "/sys/fs/cgroup/memory/agent/memory.stat",
        "hierarchical_memory_limit 9223372036854771712",
    );
    assert_eq!(cgroup::memory_limit(&mut linux), None);
}

#[test]
fn thresholds_keep_native_units_signed_values_and_unknown_alarm_states() {
    let (_root, mut linux) = fixture();
    for (file, value) in [
        ("name", "test"),
        ("temp1_input", "-2000"),
        ("temp1_crit", "100000"),
        ("temp1_min", "-10000"),
        ("temp1_alarm", "0"),
        ("temp1_fault", "2"),
    ] {
        put(&linux, &format!("/sys/class/hwmon/hwmon0/{file}"), value);
    }
    let result = sensors::observe(&mut linux);
    let metric = &result.data.unwrap()[0];
    assert_eq!(
        metric.values["millidegreesCelsius"],
        Reading::Gauge(-2000.0)
    );
    assert_eq!(metric.values["minimum"], Reading::Gauge(-10_000.0));
    assert_eq!(metric.values["critical"], Reading::Gauge(100_000.0));
    assert_eq!(metric.values["alarm"], Reading::Flag(false));
    assert!(!metric.values.contains_key("fault"));
    assert!(
        result
            .issues
            .iter()
            .any(|issue| issue.code == "invalid_boolean")
    );
}

#[test]
fn vlan_uses_reported_identity_not_a_name_heuristic() {
    let (_root, mut linux) = fixture();
    put(
        &linux,
        "/proc/net/vlan/config",
        "VLAN Dev name | VLAN ID | Device\nblue | 100 | eth0\ninvalid | 4095 | eth0",
    );
    for name in ["blue", "eth0.123", "invalid"] {
        put(&linux, &format!("/sys/class/net/{name}/ifindex"), "7");
    }
    let devices = network::profile(&mut linux).data.unwrap();
    let blue = devices.iter().find(|d| d.name == "blue").unwrap();
    assert_eq!(blue.details["vlanId"], "100");
    assert_eq!(blue.details["vlanParent"], "eth0");
    assert!(
        devices
            .iter()
            .filter(|d| d.name != "blue")
            .all(|d| !d.details.contains_key("vlanId"))
    );
}

#[test]
fn ghes_mapping_uses_checked_firmware_walk_order_not_labels_or_sorted_handles() {
    use crate::compute::profile::Dimm;
    let (_root, mut linux) = fixture();
    let base = "/sys/devices/system/edac/mc/mc0";
    put(&linux, &format!("{base}/mc_name"), "ghes_edac");
    put(&linux, &format!("{base}/max_location"), "memory 1");
    put(&linux, &format!("{base}/dimm0/dimm_location"), "memory 0");
    put(&linux, &format!("{base}/dimm0/size"), "8192");
    put(
        &linux,
        &format!("{base}/dimm0/dimm_label"),
        "arbitrary writable label",
    );
    let mut bytes = vec![];
    for handle in [0x100_u16, 0x20] {
        let mut record = vec![0; 28];
        record[0] = 17;
        record[1] = 28;
        record[2..4].copy_from_slice(&handle.to_le_bytes());
        bytes.extend(record);
        bytes.extend([0, 0]);
    }
    let dimms = [Dimm {
        handle: 0x100,
        capacity_bytes: Some(Quantity(8 * 1024 * 1024 * 1024)),
        ..Dimm::default()
    }];
    let links = super::memory_topology::collect(&mut linux, Some(&bytes), &dimms);
    assert!(links.iter().any(|v| v.source == "edac-dimm:mc0/dimm0"
        && v.target == "smbios-dimm:256"
        && v.evidence == "linuxGhesDmiWalkIndex"));
    for (file, value) in [
        ("dimm0/size", "4096"),
        ("dimm0/dimm_location", "memory 1"),
        ("mc_name", "another_driver"),
    ] {
        put(&linux, &format!("{base}/{file}"), value);
        assert!(
            !super::memory_topology::collect(&mut linux, Some(&bytes), &dimms)
                .iter()
                .any(|v| v.evidence == "linuxGhesDmiWalkIndex")
        );
        put(&linux, &format!("{base}/dimm0/size"), "8192");
        put(&linux, &format!("{base}/dimm0/dimm_location"), "memory 0");
    }
}

#[test]
fn edac_dimm_mapping_is_controller_scoped_and_does_not_guess_a_smbios_handle() {
    let (_root, mut linux) = fixture();
    put(&linux, "/proc/meminfo", "MemTotal: 1024 kB");
    for controller in ["mc0", "mc1"] {
        for (file, value) in [
            ("dimm_label", "DIMM_A"),
            ("dimm_ce_count", "0"),
            ("size", "8192"),
            ("dimm_edac_mode", "SECDED"),
        ] {
            put(
                &linux,
                &format!("/sys/devices/system/edac/mc/{controller}/dimm0/{file}"),
                value,
            );
        }
    }
    let result = memory::observe(&mut linux).data.unwrap();
    for id in ["mc0/dimm0", "mc1/dimm0"] {
        let metric = result.iter().find(|m| m.id == id).unwrap();
        assert_eq!(
            metric.values["correctableErrors"],
            Reading::Counter(Quantity(0))
        );
        assert_eq!(
            metric.values["sizeBytes"],
            Reading::Quantity(Quantity(8_589_934_592))
        );
        assert!(!metric.values.contains_key("smbiosHandle"));
        assert!(!metric.values.contains_key("uncorrectableErrors"));
    }
}
