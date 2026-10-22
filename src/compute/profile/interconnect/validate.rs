//! Structural validation only; not execution authorization or an offer-publication validator.
use super::{
    Collection, Device, DeviceKind, Endpoint, EndpointScope, Enumeration, FactSet, LinkObservation,
    LinkScope, MachineProfile, NodeRef, PartitionFacts, PciDevice, ProfileData, Quality, RateScope,
    Scalar, Source, ViewScope,
};
use std::collections::{BTreeMap, BTreeSet};

type Check = Result<(), String>;

fn need(ok: bool, message: &str) -> Check {
    if ok { Ok(()) } else { Err(message.into()) }
}

fn collection<T>(c: &Collection<T>) -> Check {
    need(
        c.data.is_some() == matches!(c.quality, Quality::Complete | Quality::Partial),
        "collection data/quality mismatch",
    )?;
    need(c.issues.len() <= 128, "too many collection issues")?;
    need(
        c.quality != Quality::Complete || c.issues.is_empty(),
        "complete collection has errors",
    )
}

fn bounded(v: &serde_json::Value, depth: usize) -> bool {
    if depth > 20 {
        return false;
    }
    match v {
        serde_json::Value::String(s) => s.len() <= 2048 && !s.chars().any(char::is_control),
        serde_json::Value::Array(xs) => {
            xs.len() <= 4096 && xs.iter().all(|x| bounded(x, depth + 1))
        }
        serde_json::Value::Object(xs) => {
            xs.len() <= 4096
                && xs
                    .iter()
                    .all(|(k, v)| k.len() <= 256 && bounded(v, depth + 1))
        }
        _ => true,
    }
}

fn bdf(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 12
        && b[4] == b':'
        && b[7] == b':'
        && b[10] == b'.'
        && (b'0'..=b'7').contains(&b[11])
        && b.iter()
            .enumerate()
            .all(|(i, c)| [4, 7, 10].contains(&i) || c.is_ascii_hexdigit())
}

impl MachineProfile {
    #[must_use]
    pub fn devices(&self) -> BTreeMap<NodeRef, &Device> {
        self.sections
            .iter()
            .filter_map(|(src, s)| match &s.last_good {
                Some(ProfileData::Devices(r)) => Some(r.devices.iter().map(move |d| {
                    (
                        NodeRef::Device {
                            source: *src,
                            id: d.id.clone(),
                        },
                        d,
                    )
                })),
                _ => None,
            })
            .flatten()
            .collect()
    }

    #[must_use]
    pub fn pci(&self) -> BTreeMap<String, &PciDevice> {
        match self
            .sections
            .get(&Source::Pci)
            .and_then(|s| s.last_good.as_ref())
        {
            Some(ProfileData::Pci(rows)) => rows.iter().map(|r| (r.address.clone(), r)).collect(),
            _ => BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn links(&self) -> Vec<&LinkObservation> {
        self.sections
            .values()
            .filter_map(|s| match &s.last_good {
                Some(ProfileData::Devices(r)) => Some(
                    r.links
                        .iter()
                        .filter_map(|x| x.result.data.as_ref())
                        .flatten(),
                ),
                _ => None,
            })
            .flatten()
            .collect()
    }

    #[must_use]
    pub fn contains(&self, node: &NodeRef) -> bool {
        match node {
            NodeRef::Device { .. } => self.devices().contains_key(node),
            NodeRef::Pci { address } => self.pci().contains_key(address),
            NodeRef::CpuPackage { id } => {
                matches!(self.sections.get(&Source::Cpu).and_then(|s|s.last_good.as_ref()), Some(ProfileData::Cpu(x)) if x.logical_cpus.iter().any(|cpu| cpu.package_id == Some(*id)))
            }
            NodeRef::NumaNode { id } => {
                matches!(self.sections.get(&Source::Cpu).and_then(|s|s.last_good.as_ref()), Some(ProfileData::Cpu(x)) if x.numa.iter().any(|node| node.id == *id))
            }
            NodeRef::Memory { id } => {
                matches!(self.sections.get(&Source::Memory).and_then(|s|s.last_good.as_ref()), Some(ProfileData::Memory(x)) if x.domains.iter().any(|m| &m.id==id))
            }
        }
    }

    fn reference(&self, node: &NodeRef, strict: bool) -> bool {
        if match node {
            NodeRef::Device { source, id } => source.device_vendor().is_none() || id.is_empty(),
            NodeRef::Pci { address } => !bdf(address),
            NodeRef::Memory { id } => id.is_empty(),
            _ => false,
        } {
            return false;
        }
        let source = match node {
            NodeRef::Device { source, .. } => *source,
            NodeRef::Pci { .. } => Source::Pci,
            NodeRef::CpuPackage { .. } | NodeRef::NumaNode { .. } => Source::Cpu,
            NodeRef::Memory { .. } => Source::Memory,
        };
        (!strict && !self.sections.contains_key(&source)) || self.contains(node)
    }

    fn endpoint(&self, e: &Endpoint, strict: bool) -> Check {
        if let Some(n) = &e.node {
            need(self.reference(n, strict), "dangling endpoint node")?;
            need(
                e.scope != EndpointScope::OutsideHost,
                "outside-host endpoint cannot resolve to host inventory",
            )?;
        }
        need(
            e.node.is_some()
                || !e.identifiers.is_empty()
                || e.port.is_some()
                || e.reported_type.is_some(),
            "empty endpoint",
        )?;
        if let Some(p) = &e.port {
            need(
                !p.namespace.is_empty() && !p.value.is_empty(),
                "empty port identity",
            )?;
        }
        Ok(())
    }

    fn facts<T>(&self, f: &FactSet<T>, strict: bool) -> Check {
        need(!f.api.is_empty(), "missing API provenance")?;
        collection(&f.result)?;
        need(
            f.targets.iter().all(|n| self.reference(n, strict)),
            "dangling query target",
        )?;
        need(
            f.targets.iter().collect::<BTreeSet<_>>().len() == f.targets.len(),
            "duplicate query target",
        )?;
        need(
            f.result.data.as_ref().is_none_or(|d| d.len() <= 4096),
            "too many query results",
        )?;
        need(
            f.enumeration != Enumeration::Complete
                || f.result.data.is_some()
                || f.result.quality == Quality::Unsupported,
            "failed enumeration cannot be complete",
        )
    }

    /// Validate a resolved snapshot. Does not establish freshness or execution safety.
    /// # Errors
    /// Rejects contradictory, oversized or unresolved topology facts.
    #[allow(
        dead_code,
        reason = "Complete snapshot validation is used by offline readers and parity tests"
    )]
    pub fn validate_topology(&self) -> Check {
        self.validate_topology_mode(true)
    }

    /// Independent source frames may arrive before referenced sources. Only cross-source
    /// resolution is deferred; malformed facts and dangling local references are rejected.
    /// # Errors
    /// Rejects malformed facts, source mismatches and invalid local references.
    pub fn validate_topology_section(&self) -> Check {
        self.validate_topology_mode(false)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep source and typed-fact invariants together"
    )]
    fn validate_topology_mode(&self, strict: bool) -> Check {
        need(
            self.version == super::super::PROFILE_VERSION,
            "wrong profile version",
        )?;
        need(
            bounded(&serde_json::to_value(self).map_err(|e| e.to_string())?, 0),
            "profile exceeds bounded field limits",
        )?;
        let devices = self.devices();
        let mut count = 0;
        for (source, s) in &self.sections {
            need(
                s.scope
                    .as_ref()
                    .is_none_or(|scope| scope.targets.iter().all(|n| self.reference(n, strict))),
                "dangling section scope target",
            )?;
            need(
                s.scope.as_ref().is_none_or(|scope| {
                    scope.kind != ViewScope::SelectedDevices || !scope.targets.is_empty()
                }),
                "selected scope needs explicit targets",
            )?;
            need(
                serde_json::to_vec(s).map_err(|e| e.to_string())?.len() <= 240_000,
                "source exceeds 240000-byte bound",
            )?;
            need(s.issues.len() <= 128, "too many section issues")?;
            need(
                s.quality != Quality::Complete || s.issues.is_empty(),
                "complete section has errors",
            )?;
            if s.last_good.is_none() {
                need(
                    matches!(s.quality, Quality::Unavailable | Quality::Unsupported),
                    "successful section without data",
                )?;
                continue;
            }
            if matches!(s.quality, Quality::Unavailable | Quality::Unsupported) {
                need(s.retained, "failed data must be marked retained")?;
            }
            need(
                s.last_good.as_ref().unwrap().accepts(*source),
                "source/data mismatch",
            )?;
            match s.last_good.as_ref().unwrap() {
                ProfileData::Cpu(x) => {
                    need(*source == Source::Cpu, "CPU facts in wrong source")?;
                    need(
                        x.logical_cpus
                            .iter()
                            .map(|cpu| cpu.id)
                            .collect::<BTreeSet<_>>()
                            .len()
                            == x.logical_cpus.len(),
                        "duplicate logical CPU",
                    )?;
                }
                ProfileData::Memory(x) => {
                    need(*source == Source::Memory, "memory facts in wrong source")?;
                    need(
                        x.domains
                            .iter()
                            .map(|m| &m.id)
                            .collect::<BTreeSet<_>>()
                            .len()
                            == x.domains.len(),
                        "duplicate memory domain",
                    )?;
                }
                ProfileData::Pci(x) => {
                    need(*source == Source::Pci, "PCI facts in wrong source")?;
                    need(self.pci().len() == x.len(), "duplicate PCI function")?;
                }
                ProfileData::Devices(r) => {
                    need(
                        !matches!(source, Source::Cpu | Source::Memory | Source::Pci),
                        "Device report in wrong source",
                    )?;
                    count += r.devices.len();
                    let incomplete = r
                        .links
                        .iter()
                        .map(|f| f.result.quality)
                        .chain(r.peers.iter().map(|f| f.result.quality))
                        .chain(r.memory_relations.iter().map(|f| f.result.quality))
                        .chain(r.partitioning.iter().map(|f| f.result.quality))
                        .chain(r.fabric.iter().map(|f| f.result.quality))
                        .any(|q| matches!(q, Quality::Partial | Quality::Unavailable));
                    need(
                        !incomplete || s.quality != Quality::Complete,
                        "complete source hides incomplete query",
                    )?;
                    let mut ids = BTreeSet::new();
                    for d in &r.devices {
                        need(!d.id.is_empty(), "empty Device reference")?;
                        need(
                            Some(d.vendor.as_str()) == source.device_vendor(),
                            "wrong device vendor",
                        )?;
                        if let Some(p) = &d.parent {
                            need(
                                matches!(p, NodeRef::Device { .. }) && self.reference(p, strict),
                                "parent must resolve to Device",
                            )?;
                        }
                        if let Some(addresses) = &d.pci_addresses {
                            need(
                                addresses.iter().all(|a| bdf(a)),
                                "invalid Device PCI address",
                            )?;
                        }
                        let mut seen = BTreeSet::new();
                        let mut parent = d.parent.as_ref();
                        while let Some(p) = parent {
                            need(seen.insert(p.clone()), "Device parent cycle")?;
                            parent = devices.get(p).and_then(|d| d.parent.as_ref());
                        }
                    }
                    for f in &r.links {
                        self.facts(f, strict)?;
                        for l in f.result.data.iter().flatten() {
                            need(ids.insert((&f.api, &l.id)), "duplicate link observation ID")?;
                            self.endpoint(&l.local, strict)?;
                            if let Some(e) = &l.remote {
                                self.endpoint(e, strict)?;
                            }
                            need(
                                l.local.node.as_ref().is_some_and(|n| f.targets.contains(n)),
                                "local endpoint outside query scope",
                            )?;
                            if l.scope == LinkScope::Port {
                                need(
                                    l.local.port.is_some(),
                                    "port-level observation needs real local port",
                                )?;
                            }
                            if l.scope == LinkScope::DevicePair {
                                need(
                                    l.local.port.is_none()
                                        && l.remote.as_ref().is_none_or(|r| r.port.is_none()),
                                    "pair data cannot invent physical ports",
                                )?;
                                need(l.remote.is_some(), "pair observation needs remote endpoint")?;
                            }
                            for rate in &l.rates {
                                need(
                                    l.scope == LinkScope::Port
                                        || rate.scope != RateScope::LocalPort,
                                    "aggregate rate mislabeled local-port rate",
                                )?;
                            }
                        }
                    }
                    for f in &r.peers {
                        self.facts(f, strict)?;
                        let mut seen = BTreeSet::new();
                        for p in f.result.data.iter().flatten() {
                            need(
                                self.reference(&p.from, strict) && self.reference(&p.to, strict),
                                "dangling peer",
                            )?;
                            need(p.from != p.to, "self peer check")?;
                            need(
                                seen.insert((&p.from, &p.to, p.transport)),
                                "duplicate peer check",
                            )?;
                        }
                    }
                    for f in &r.memory_relations {
                        self.facts(f, strict)?;
                        for m in f.result.data.iter().flatten() {
                            need(
                                matches!(m.device, NodeRef::Device { .. })
                                    && self.reference(&m.device, strict),
                                "memory consumer not Device",
                            )?;
                            if let Some(n) = &m.domain {
                                need(
                                    matches!(n, NodeRef::Memory { .. })
                                        && self.reference(n, strict),
                                    "memory domain missing",
                                )?;
                            }
                        }
                    }
                    for f in &r.fabric {
                        self.facts(f, strict)?;
                        for x in f.result.data.iter().flatten() {
                            need(
                                matches!(x.device, NodeRef::Device { .. })
                                    && self.reference(&x.device, strict),
                                "fabric Device missing",
                            )?;
                            if x.state.namespace == "nvml.fabricState"
                                && x.state.value != Scalar::Code(3)
                            {
                                need(
                                    x.status.is_none(),
                                    "fabric status meaningful only after completion",
                                )?;
                            }
                        }
                    }
                    for f in &r.partitioning {
                        self.facts(f, strict)?;
                        for p in f.result.data.iter().flatten() {
                            self.partition(p, strict)?;
                        }
                    }
                }
                _ => {}
            }
        }
        need(count == devices.len(), "duplicate Device ID within source")?;
        let pci = self.pci();
        for p in pci.values() {
            need(bdf(&p.address), "invalid PCI BDF")?;
            need(p.valid_capabilities(), "invalid PCI capabilities")?;
            need(
                p.express_type.is_none_or(|x| x <= 15),
                "invalid PCIe type bits",
            )?;
            need(
                p.maximum_link_width
                    .is_none_or(|w| [1, 2, 4, 8, 12, 16, 32].contains(&w)),
                "invalid maximum PCIe width",
            )?;
            if let Some(b) = &p.bridge_buses {
                need(b.secondary <= b.subordinate, "invalid bridge bus range")?;
            }
            let mut seen = BTreeSet::from([p.address.as_str()]);
            let mut parent = p.parent_address.as_ref();
            while let Some(a) = parent {
                need(bdf(a), "invalid parent BDF")?;
                need(seen.insert(a), "PCI parent cycle")?;
                parent = pci.get(a).and_then(|p| p.parent_address.as_ref());
            }
            let mut seen = BTreeSet::from([p.address.as_str()]);
            let mut pf = p.virtual_function_of.as_ref();
            while let Some(a) = pf {
                need(bdf(a), "invalid PF BDF")?;
                need(seen.insert(a), "VF ownership cycle")?;
                pf = pci.get(a).and_then(|p| p.virtual_function_of.as_ref());
            }
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Distinct partition mechanisms require distinct validation"
    )]
    fn partition(&self, p: &PartitionFacts, strict: bool) -> Check {
        let devices = self.devices();
        match p {
            PartitionFacts::NvidiaMig {
                device,
                profiles,
                instances,
                ..
            } => {
                need(devices.contains_key(device), "MIG parent missing")?;
                if let Some(ps) = profiles {
                    need(
                        ps.iter()
                            .map(|p| (&p.scope, p.id))
                            .collect::<BTreeSet<_>>()
                            .len()
                            == ps.len(),
                        "duplicate MIG profile",
                    )?;
                    need(
                        ps.iter().all(|p| p.slice_count != Some(0)),
                        "zero MIG slice",
                    )?;
                }
                for n in instances.iter().flatten() {
                    let is_partition = devices
                        .get(n)
                        .is_some_and(|d| d.kind == DeviceKind::Partition);
                    let mut parent = devices.get(n).and_then(|d| d.parent.as_ref());
                    let mut seen = BTreeSet::new();
                    let mut descends_from_gpu = false;
                    while let Some(p) = parent {
                        if !seen.insert(p) {
                            break;
                        }
                        if p == device {
                            descends_from_gpu = true;
                            break;
                        }
                        parent = devices.get(p).and_then(|d| d.parent.as_ref());
                    }
                    need(
                        is_partition && descends_from_gpu,
                        "MIG instance parent mismatch",
                    )?;
                }
            }
            PartitionFacts::Amd { device, .. } => {
                need(devices.contains_key(device), "AMD partition Device missing")?;
            }
            PartitionFacts::Sriov {
                function,
                total_vfs,
                enabled_vfs,
                virtual_functions,
            } => {
                need(
                    matches!(function, NodeRef::Pci { .. }) && self.contains(function),
                    "SR-IOV PF missing",
                )?;
                if let (Some(total), Some(enabled)) = (total_vfs, enabled_vfs) {
                    need(enabled <= total, "VF count exceeds total")?;
                }
                for n in virtual_functions.iter().flatten() {
                    need(
                        matches!(n, NodeRef::Pci { .. }) && self.contains(n),
                        "VF missing",
                    )?;
                    if let (NodeRef::Pci { address: vf }, NodeRef::Pci { address: pf }) =
                        (n, function)
                    {
                        need(
                            self.pci()
                                .get(vf)
                                .is_some_and(|p| p.virtual_function_of.as_ref() == Some(pf)),
                            "VF ownership mismatch",
                        )?;
                    }
                }
            }
            PartitionFacts::FabricManager {
                supported,
                activated_ids,
                ..
            } => {
                if let Some(ps) = supported {
                    let ids: BTreeSet<_> = ps.iter().map(|p| p.id).collect();
                    need(ids.len() == ps.len(), "duplicate fabric partition")?;
                    for id in activated_ids.iter().flatten() {
                        need(ids.contains(id), "active fabric partition not supported")?;
                    }
                    for p in ps {
                        need(!p.members.is_empty(), "empty fabric partition")?;
                        need(
                            p.members
                                .iter()
                                .map(|m| m.physical_id)
                                .collect::<BTreeSet<_>>()
                                .len()
                                == p.members.len(),
                            "duplicate fabric member",
                        )?;
                        for m in &p.members {
                            if let (Some(a), Some(b)) = (m.available_nvlinks, m.maximum_nvlinks) {
                                need(a <= b, "available links exceeds maximum")?;
                            }
                            if let Some(n) = &m.device {
                                let Some(d) = devices.get(n) else {
                                    need(
                                        self.reference(n, strict),
                                        "fabric member Device missing",
                                    )?;
                                    continue;
                                };
                                let matched = d.identifiers.iter().any(|i| {
                                    (i.namespace == "nvml.moduleId"
                                        && i.value == m.physical_id.to_string())
                                        || (i.namespace == "nvml.uuid"
                                            && Some(&i.value) == m.uuid.as_ref())
                                });
                                need(matched, "fabric Device mapping lacks identity evidence")?;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
