use super::linux::{Linux, pci_address};
use crate::compute::{
    observation::Measurement,
    profile::{Collection, MAX_NODES, NetworkDevice},
};

pub fn profile(linux: &mut Linux) -> Collection<Vec<NetworkDevice>> {
    let mut result = Vec::new();
    let vlans = vlan_config(
        linux
            .text("/proc/net/vlan/config", false)
            .as_deref()
            .unwrap_or(""),
    );
    for name in linux.entries("/sys/class/net", true) {
        let base = format!("/sys/class/net/{name}");
        let links: Vec<String> = linux
            .entries(&base, false)
            .into_iter()
            .filter_map(|s| s.strip_prefix("lower_").map(str::to_owned))
            .collect();
        let mut details = std::collections::BTreeMap::new();
        if linux.path(&format!("{base}/bridge")).is_dir() {
            details.insert("linkKind".into(), "bridge".into());
        }
        for (key, path) in [
            ("bondMode", "bonding/mode"),
            ("bondSlaves", "bonding/slaves"),
            ("bridgeStpState", "bridge/stp_state"),
        ] {
            if let Some(value) = linux.small(&format!("{base}/{path}")) {
                details.insert(key.into(), value);
            }
        }
        if let Some((id, parent)) = vlans.get(&name) {
            details.insert("linkKind".into(), "vlan".into());
            details.insert("vlanId".into(), id.to_string());
            details.insert("vlanParent".into(), parent.clone());
        }
        result.push(NetworkDevice {
            details,
            name,
            interface_index: linux
                .number(&format!("{base}/ifindex"))
                .and_then(|v| u32::try_from(v).ok()),
            link_index: linux
                .number(&format!("{base}/iflink"))
                .and_then(|v| u32::try_from(v).ok()),
            kind: linux
                .number(&format!("{base}/type"))
                .and_then(|v| u32::try_from(v).ok()),
            mtu: linux
                .number(&format!("{base}/mtu"))
                .and_then(|v| u32::try_from(v).ok()),
            driver: linux.link(&format!("{base}/device/driver")),
            pci_address: linux
                .link(&format!("{base}/device"))
                .and_then(|s| pci_address(&s)),
            parent_links: links,
        });
    }
    linux.finish(result)
}

fn vlan_config(text: &str) -> std::collections::BTreeMap<String, (u16, String)> {
    text.lines()
        .filter_map(|line| {
            let mut columns = line.split('|').map(str::trim);
            let name = columns.next()?;
            let id: u16 = columns.next()?.parse().ok()?;
            let parent = columns.next()?;
            (id <= 4094
                && !name.is_empty()
                && name.len() < 16
                && !parent.is_empty()
                && parent.len() < 16
                && columns.next().is_none())
            .then(|| (name.to_owned(), (id, parent.to_owned())))
        })
        .take(MAX_NODES)
        .collect()
}

pub fn native_profile(
    linux: &mut Linux,
    native: &celetix_probe::ReadOnlyProcess,
    devices: &mut [NetworkDevice],
) {
    for device in devices {
        match native.network(&device.name) {
            Ok(info) => {
                if device.interface_index != Some(info.interface_index) {
                    linux.issue(
                        &format!("{}/ethtool", device.name),
                        "interface_identity_changed",
                    );
                    continue;
                }
                device.details.extend(info.details);
                for field in info.unavailable {
                    linux.issue(
                        &format!("{}/ethtool/{field}", device.name),
                        "getter_unavailable",
                    );
                }
                for (key, value) in [
                    ("ethtoolDriver", info.driver),
                    ("driverVersion", info.driver_version),
                    ("firmwareVersion", info.firmware),
                    ("linkSpeedMbps", info.speed_mbps.map(|v| v.to_string())),
                    ("autoneg", info.autoneg.map(|v| v.to_string())),
                    ("port", info.port.map(|v| v.to_string())),
                    (
                        "supportedLegacyBits",
                        info.supported_legacy.map(|v| v.to_string()),
                    ),
                    (
                        "advertisingLegacyBits",
                        info.advertising_legacy.map(|v| v.to_string()),
                    ),
                ] {
                    if let Some(value) = value {
                        device.details.insert(key.into(), value);
                    }
                }
            }
            Err(_) => linux.issue(&format!("{}/ethtool", device.name), "ethtool_unavailable"),
        }
    }
}

pub fn observe(linux: &mut Linux) -> Collection<Vec<Measurement>> {
    let mut result = Vec::new();
    for name in linux.entries("/sys/class/net", true) {
        let base = format!("/sys/class/net/{name}");
        let mut metric = Measurement::new(name);
        metric.quantity("interfaceIndex", linux.number(&format!("{base}/ifindex")));
        metric.state("operState", linux.small(&format!("{base}/operstate")));
        metric.state("duplex", linux.small(&format!("{base}/duplex")));
        metric.state(
            "bondActiveSlave",
            linux.small(&format!("{base}/bonding/active_slave")),
        );
        metric.counter(
            "carrierChanges",
            linux.number(&format!("{base}/carrier_changes")),
        );
        // A down link may return EINVAL or -1; neither means a measured zero speed.
        metric.quantity(
            "linkSpeedMbps",
            linux
                .small(&format!("{base}/speed"))
                .and_then(|s| s.parse().ok()),
        );
        for (file, key) in [
            ("rx_bytes", "rxBytes"),
            ("tx_bytes", "txBytes"),
            ("rx_packets", "rxPackets"),
            ("tx_packets", "txPackets"),
            ("rx_errors", "rxErrors"),
            ("tx_errors", "txErrors"),
            ("rx_dropped", "rxDropped"),
            ("tx_dropped", "txDropped"),
        ] {
            metric.counter(key, linux.number(&format!("{base}/statistics/{file}")));
        }
        result.push(metric);
    }
    linux.finish(result)
}
