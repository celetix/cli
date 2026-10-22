//! Offline examples over observations; not an allocator, bandwidth guarantee or publication gate.
use super::super::super::observation::{MachineObservation, Reading};
#[cfg(test)]
use super::{CapabilityStatus, ProfileData};
use super::{
    Endpoint, LinkScope, LinkTechnology, MachineProfile, NodeRef, Quantity, Source, ViewScope,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default)]
pub struct PciPathCheck {
    pub physical_links: BTreeSet<(String, String)>,
    pub missing: BTreeSet<String>,
}

/// Classify known physical edges separately from the logical bus inside a `PCIe` switch.
/// Missing fields block this check; partial ancestry is not repaired from GPU model names.
#[must_use]
pub fn pci_path(
    profile: &MachineProfile,
    observation: &MachineObservation,
    address: &str,
) -> PciPathCheck {
    let pci = profile.pci();
    let measurements: BTreeMap<_, _> = observation
        .sections
        .get(&Source::Pci)
        .and_then(|s| s.data.as_ref())
        .into_iter()
        .flatten()
        .map(|m| (&m.id, &m.values))
        .collect();
    let mut out = PciPathCheck::default();
    if profile.boot_id != observation.boot_id {
        out.missing.insert("boot-mismatch".into());
        return out;
    }
    if let Some(s) = profile.sections.get(&Source::Pci) {
        if s.retained {
            out.missing.insert("retained-pci-snapshot".into());
        }
        if s.scope
            .as_ref()
            .is_none_or(|scope| scope.kind != ViewScope::Host)
        {
            out.missing.insert("full-host-pci-scope-unverified".into());
        }
    }
    let mut current = address.to_owned();
    let mut visited = BTreeSet::new();
    while visited.insert(current.clone()) {
        let Some(child) = pci.get(&current) else {
            out.missing.insert(format!("{current}:function"));
            break;
        };
        if let Some(pf) = &child.virtual_function_of {
            current = pf.clone();
            continue; // a VF shares its PF's attachment, not another physical PCIe cable
        }
        let Some(parent) = &child.parent_address else {
            if child.express_type != Some(4) {
                out.missing
                    .insert(format!("{current}:root-port-classification"));
            }
            break;
        };
        let Some(up) = pci.get(parent) else {
            out.missing.insert(format!("{parent}:parent-function"));
            break;
        };
        match (up.express_type, child.express_type) {
            (Some(5), Some(6)) => {} // internal logical switch bus, NOT another x16 cable
            (Some(4 | 6), Some(0 | 1 | 5 | 7)) => {
                let mut pair = [parent.clone(), current.clone()];
                pair.sort();
                out.physical_links
                    .insert((pair[0].clone(), pair[1].clone()));
                for p in [*up, *child] {
                    if p.maximum_link_speed.is_none() || p.maximum_link_width.is_none() {
                        out.missing.insert(format!("{}:maximum-link", p.address));
                    }
                    let m = measurements.get(&p.address);
                    let width = m.and_then(|v| v.get("linkWidth"));
                    let speed = m.and_then(|v| v.get("linkSpeed"));
                    if !matches!(width,Some(Reading::Quantity(Quantity(w))) if *w>0)
                        || !matches!(speed,Some(Reading::State(s)) if s.split_whitespace().next().and_then(|n|n.parse::<f64>().ok()).is_some_and(|v|v>0.0))
                    {
                        out.missing.insert(format!("{}:negotiated-link", p.address));
                    }
                }
            }
            _ => {
                out.missing
                    .insert(format!("{parent}->{current}:edge-classification"));
            }
        }
        current = parent.clone();
    }
    if visited.contains(&current)
        && pci.get(&current).is_some_and(|p| {
            p.virtual_function_of
                .as_ref()
                .or(p.parent_address.as_ref())
                .is_some_and(|a| visited.contains(a))
        })
    {
        out.missing.insert("pci-cycle".into());
    }
    out
}

pub type PortKey = (NodeRef, String, String);
pub type PhysicalEdge = (LinkTechnology, PortKey, PortKey);

#[derive(Debug, Default)]
pub struct PortGraph {
    pub edges: BTreeSet<PhysicalEdge>,
    pub conflicts: BTreeSet<(LinkTechnology, PortKey)>,
}

fn port(e: &Endpoint) -> Option<PortKey> {
    Some((
        e.node.clone()?,
        e.port.as_ref()?.namespace.clone(),
        e.port.as_ref()?.value.clone(),
    ))
}

/// A local observation alone is retained, but does not acquire a fabricated remote port.
/// Contradictory resolved reports are excluded and diagnosed instead of arbitrarily choosing one.
#[must_use]
pub fn port_graph(profile: &MachineProfile) -> PortGraph {
    let mut reported: BTreeMap<(LinkTechnology, PortKey), BTreeSet<PortKey>> = BTreeMap::new();
    for l in profile
        .links()
        .into_iter()
        .filter(|l| l.scope == LinkScope::Port)
    {
        if let (Some(a), Some(b)) = (port(&l.local), l.remote.as_ref().and_then(port)) {
            reported.entry((l.technology, a)).or_default().insert(b);
        }
    }
    let mut graph = PortGraph::default();
    for ((tech, a), bs) in &reported {
        if bs.len() != 1 {
            graph.conflicts.insert((*tech, a.clone()));
            continue;
        }
        let Some(b) = bs.first() else {
            continue;
        };
        if reported
            .get(&(*tech, b.clone()))
            .is_some_and(|back| back.len() != 1 || !back.contains(a))
        {
            graph.conflicts.insert((*tech, a.clone()));
            continue;
        }
        let mut pair = [a.clone(), b.clone()];
        pair.sort();
        graph
            .edges
            .insert((*tech, pair[0].clone(), pair[1].clone()));
    }
    graph
}

/// Illustrative subset filter on reported `NVLink` peer capability. No VM/partition admission,
/// throughput, collective algorithm, independent ownership or concurrent packing is implied.
#[cfg(test)]
#[must_use]
pub fn example_nvlink_subsets(
    profile: &MachineProfile,
    free: &[NodeRef],
    count: usize,
) -> Vec<Vec<NodeRef>> {
    if count == 0 || count > free.len() || free.len() > 16 {
        return vec![];
    }
    let supported: BTreeSet<_> = profile
        .sections
        .values()
        .filter_map(|s| match &s.last_good {
            Some(ProfileData::Devices(r)) => Some(
                r.peers
                    .iter()
                    .filter_map(|f| f.result.data.as_ref())
                    .flatten(),
            ),
            _ => None,
        })
        .flatten()
        .filter(|p| {
            p.transport == Some(LinkTechnology::NvLink)
                && p.access
                    .as_ref()
                    .is_some_and(|a| a.status == CapabilityStatus::Supported)
        })
        .map(|p| (p.from.clone(), p.to.clone()))
        .collect();
    (0_u32..(1_u32 << free.len()))
        .filter(|mask| mask.count_ones() as usize == count)
        .filter_map(|mask| {
            let group: Vec<_> = free
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, n)| n.clone())
                .collect();
            group
                .iter()
                .all(|a| {
                    group
                        .iter()
                        .all(|b| a == b || supported.contains(&(a.clone(), b.clone())))
                })
                .then_some(group)
        })
        .collect()
}
