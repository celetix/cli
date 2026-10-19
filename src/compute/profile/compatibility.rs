//! Explicit old-reader projection; never mutate the retained canonical snapshot.
use super::{
    Device, LegacyDeviceLink, ProfileData, Quality, Section, Source,
    interconnect::{
        DeviceKind, DeviceReport, Endpoint, EndpointScope, Enumeration, FactSet, Identifier,
        IdentityScope, LinkObservation, LinkScope, LinkTechnology, NativeValue, NodeRef, Port,
        Scalar,
    },
};

/// Preserve the historical JSONB/wire shape until an agent sends a negotiated report.
/// A new Core processing an old agent must not introduce fields an old Core cannot read.
/// # Errors
/// Propagates JSON/serializer errors without changing inventory.
pub fn serialize_legacy_devices<S: serde::Serializer>(
    devices: &[Device],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let rows = devices
        .iter()
        .map(|device| {
            let mut value = serde_json::to_value(device).map_err(serde::ser::Error::custom)?;
            if let Some(fields) = value.as_object_mut() {
                for key in [
                    "kind",
                    "identifiers",
                    "parent",
                    "pciAddresses",
                    "hostNumaNodes",
                    "cpuAffinity",
                    "properties",
                ] {
                    fields.remove(key);
                }
                fields
                    .entry("links")
                    .or_insert_with(|| serde_json::json!([]));
            }
            Ok::<_, S::Error>(value)
        })
        .collect::<Result<Vec<_>, _>>()?;
    serde::Serialize::serialize(&rows, serializer)
}

impl ProfileData {
    #[must_use]
    pub fn devices(&self) -> Option<&[Device]> {
        match self {
            Self::Devices(report) => Some(&report.devices),
            Self::Accelerators(devices) => Some(devices),
            _ => None,
        }
    }

    pub fn devices_mut(&mut self) -> Option<&mut Vec<Device>> {
        match self {
            Self::Devices(report) => Some(&mut report.devices),
            Self::Accelerators(devices) => Some(devices),
            _ => None,
        }
    }
}

impl DeviceReport {
    /// Preserve legacy specifications without claiming newly collected topology.
    #[must_use]
    #[allow(
        clippy::too_many_lines,
        reason = "Preserve legacy inventory and explicitly incomplete link evidence together"
    )]
    pub fn from_devices(source: Source, mut devices: Vec<Device>) -> Self {
        let mut links = Vec::new();
        for device in &mut devices {
            if device.kind == DeviceKind::Unknown {
                device.kind = match source {
                    Source::Nvidia | Source::Amd | Source::Intel | Source::Apple => DeviceKind::Gpu,
                    Source::Furiosa | Source::Rebellions => DeviceKind::Npu,
                    Source::Tenstorrent => DeviceKind::Compute,
                    _ => DeviceKind::Unknown,
                };
            }
            if device.pci_addresses.is_none() {
                device.pci_addresses = device.pci_address.clone().map(|address| vec![address]);
            }
            if device.identifiers.is_empty() && !device.identity_kind.is_empty() {
                device.identifiers.push(Identifier {
                    namespace: if source == Source::Nvidia && device.identity_kind == "vendorUuid" {
                        "nvml.uuid".into()
                    } else {
                        format!("{}.{}", source.name(), device.identity_kind)
                    },
                    value: device.id.clone(),
                    scope: if device.identity_kind == "bootLocal" {
                        IdentityScope::Boot
                    } else {
                        IdentityScope::Device
                    },
                });
            }
            let node = NodeRef::Device {
                source,
                id: device.id.clone(),
            };
            let old_links = std::mem::take(&mut device.legacy_links);
            if source == Source::Nvidia && !old_links.is_empty() {
                let observations = old_links
                    .into_iter()
                    .map(|link| LinkObservation {
                        id: format!("{}/nvlink/{}", device.id, link.index),
                        technology: LinkTechnology::NvLink,
                        scope: LinkScope::Port,
                        local: Endpoint {
                            node: Some(node.clone()),
                            identifiers: vec![],
                            port: Some(Port {
                                namespace: "nvml.linkIndex".into(),
                                value: link.index.to_string(),
                            }),
                            reported_type: None,
                            scope: EndpointScope::Host,
                        },
                        remote: link.remote_pci_address.map(|address| Endpoint {
                            node: None,
                            identifiers: vec![Identifier {
                                namespace: "nvml.remotePciAddress".into(),
                                value: address,
                                scope: IdentityScope::Boot,
                            }],
                            port: None,
                            reported_type: None,
                            scope: EndpointScope::Unknown,
                        }),
                        version: link.version,
                        reported_link_count: None,
                        reported_hop_count: None,
                        state: link.active.map(|active| NativeValue {
                            namespace: "nvml.linkState".into(),
                            value: Scalar::Flag(active),
                        }),
                        rates: vec![],
                    })
                    .collect();
                links.push(FactSet {
                    api: "nvmlDeviceGetNvLinkState/Version/RemotePciInfo (legacy bounded scan)"
                        .into(),
                    api_version: None,
                    targets: vec![node],
                    enumeration: Enumeration::Unknown,
                    result: super::Collection {
                        quality: Quality::Partial,
                        data: Some(observations),
                        issues: vec![super::Issue {
                            field: "links".into(),
                            code: "legacy_scan_coverage_and_remote_ports_unknown".into(),
                        }],
                    },
                });
            } else {
                // Other vendors did not previously expose this format.
                device.legacy_links = old_links;
            }
        }
        Self {
            devices,
            links,
            ..Self::default()
        }
    }
}

pub fn normalize(source: Source, section: &mut Section) {
    // Older CLI caches preserved Linux's unknown sentinel as an actual width.
    // Normalize only known unavailable encodings, never invent a valid lane count.
    if let Some(ProfileData::Pci(devices)) = &mut section.last_good {
        for device in devices {
            if matches!(device.maximum_link_width, Some(0 | 255)) {
                device.maximum_link_width = None;
                if section.quality == Quality::Complete {
                    section.quality = Quality::Partial;
                }
                if section.issues.len() < 128 {
                    section.issues.push(super::Issue {
                        field: format!("{}/max_link_width", device.address),
                        code: "pcie_link_width_unavailable".into(),
                    });
                }
            }
        }
    }
    if let Some(ProfileData::Accelerators(devices)) = &mut section.last_good {
        section.last_good = Some(ProfileData::Devices(DeviceReport::from_devices(
            source,
            std::mem::take(devices),
        )));
    }
    if let Some(ProfileData::Devices(report)) = &section.last_good {
        let incomplete = report
            .links
            .iter()
            .any(|f| matches!(f.result.quality, Quality::Partial | Quality::Unavailable));
        if incomplete && section.quality == Quality::Complete {
            section.quality = Quality::Partial;
            section.issues.push(super::Issue {
                field: "links".into(),
                code: "topology_collection_incomplete".into(),
            });
        }
    }
}

/// A serialization-only value: new fields must never reach an unnegotiated reader.
/// Unsupported new sources return None, including their metrics.
/// # Errors
/// Returns a serialization error without changing the canonical snapshot.
#[allow(
    clippy::too_many_lines,
    reason = "Keep the explicit legacy field projection auditable in one place"
)]
pub fn legacy_section(
    source: Source,
    section: &Section,
) -> Result<Option<serde_json::Value>, serde_json::Error> {
    if matches!(
        source,
        Source::NvidiaSwitch
            | Source::NvidiaFabric
            | Source::Intel
            | Source::Rebellions
            | Source::Apple
    ) {
        return Ok(None);
    }
    let mut projected = section.clone();
    projected.scope = None;
    if let Some(ProfileData::Devices(report)) = &projected.last_good {
        let mut devices = report.devices.clone();
        // Only legacy-compatible physical inventory may appear in old GPU readers.
        devices.retain(|d| {
            matches!(
                d.kind,
                DeviceKind::Gpu | DeviceKind::Npu | DeviceKind::Compute
            )
        });
        for device in &mut devices {
            if device.pci_address.is_none()
                && let Some(addresses) = &device.pci_addresses
                && addresses.len() == 1
            {
                device.pci_address = addresses.first().cloned();
            }
            for fact in &report.links {
                for link in fact.result.data.iter().flatten() {
                    if link.technology != LinkTechnology::NvLink
                        || link.scope != LinkScope::Port
                        || link.local.node
                            != Some(NodeRef::Device {
                                source,
                                id: device.id.clone(),
                            })
                    {
                        continue;
                    }
                    let Some(port) = &link.local.port else {
                        continue;
                    };
                    if port.namespace != "nvml.linkIndex" {
                        continue;
                    }
                    let Ok(index) = port.value.parse() else {
                        continue;
                    };
                    let active = link.state.as_ref().and_then(|s| {
                        if s.namespace != "nvml.linkState" {
                            return None;
                        }
                        match s.value {
                            Scalar::Flag(v) => Some(v),
                            Scalar::Code(0) => Some(false),
                            Scalar::Code(1) => Some(true),
                            _ => None,
                        }
                    });
                    device.legacy_links.push(LegacyDeviceLink {
                        index,
                        active,
                        version: link.version,
                        remote_pci_address: link
                            .remote
                            .as_ref()
                            .and_then(|e| {
                                e.identifiers
                                    .iter()
                                    .find(|i| i.namespace == "nvml.remotePciAddress")
                            })
                            .map(|i| i.value.clone()),
                    });
                }
            }
        }
        projected.last_good = Some(ProfileData::Accelerators(devices));
    }
    let mut value = serde_json::to_value(projected)?;
    if let Some(fact) = value
        .get_mut("lastGood")
        .and_then(serde_json::Value::as_object_mut)
    {
        let kind = fact
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        if let Some(rows) = fact
            .get_mut("data")
            .and_then(serde_json::Value::as_array_mut)
        {
            for row in rows {
                if let Some(fields) = row.as_object_mut() {
                    if kind == "accelerators" {
                        for key in [
                            "kind",
                            "identifiers",
                            "parent",
                            "pciAddresses",
                            "hostNumaNodes",
                            "cpuAffinity",
                            "properties",
                        ] {
                            fields.remove(key);
                        }
                        fields
                            .entry("links")
                            .or_insert_with(|| serde_json::json!([]));
                    }
                    if kind == "pci" {
                        for key in ["expressType", "portNumber", "acs", "virtualFunctionOf"] {
                            fields.remove(key);
                        }
                    }
                }
            }
        }
    }
    Ok(Some(value))
}
