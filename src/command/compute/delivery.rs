//! Independent, bounded v2 lanes. Each source retains only its latest snapshot;
//! ACKs never advance the heartbeat deadline or wait for an entire fleet scan.
use crate::compute::{
    client::{Failure, Session},
    network_test::report::NetworkTest,
    observation::ObservationSection,
    profile::{self, Issue, MAX_SECTION_BYTES, Quality, Section, Source},
    protocol::Outgoing,
    telemetry::store::Snapshot,
};
use anyhow::Result;
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeMap, time::Duration};
use tokio::time::Instant;
use uuid::Uuid;

type Digest = [u8; 32];

#[derive(Default)]
struct Lane {
    sent: BTreeMap<Source, Digest>,
    pending: Option<(String, Source, Digest, Digest, Instant)>,
    identities: BTreeMap<Source, Digest>,
    next_send: Option<Instant>,
    cursor: usize,
}

impl Lane {
    fn accept(&mut self, id: &str) -> Result<()> {
        let Some((expected, source, digest, identity, _)) = self.pending.take() else {
            return Err(Failure::Protocol.into());
        };
        if expected != id {
            return Err(Failure::Protocol.into());
        }
        self.sent.insert(source, digest);
        self.identities.insert(source, identity);
        Ok(())
    }

    fn next(&mut self) -> Source {
        let source = Source::ALL[self.cursor];
        self.cursor = (self.cursor + 1) % Source::ALL.len();
        source
    }

    fn sent(
        &mut self,
        id: String,
        source: Source,
        digest: Digest,
        identity: Digest,
        timeout: Duration,
    ) {
        let now = Instant::now();
        self.pending = Some((id, source, digest, identity, now + timeout));
        self.next_send = Some(now + Duration::from_millis(250));
    }
}

#[derive(Default)]
pub struct Delivery {
    profiles: Lane,
    metrics: Lane,
}

fn digest<T: serde::Serialize>(boot: Option<&str>, value: &T) -> Result<Digest> {
    Ok(Sha256::digest(serde_json::to_vec(&(boot, value))?).into())
}

fn identity_digest<T: serde::Serialize>(boot: Option<&str>, section: &T) -> Result<Digest> {
    let mut value = serde_json::to_value(section)?;
    if let Some(fields) = value.as_object_mut() {
        fields.remove("benchmark");
    }
    digest(boot, &value)
}

fn unavailable(field: &str, code: &str) -> Vec<Issue> {
    vec![Issue {
        field: field.into(),
        code: code.into(),
    }]
}

fn profile(
    snapshot: &Snapshot,
    source: Source,
    benchmark: Option<&NetworkTest>,
) -> Result<Option<Section>> {
    let section = snapshot.profile.sections.get(&source).cloned();
    let Some(mut section) = section.or_else(|| {
        (source == Source::Network)
            .then(|| {
                benchmark.map(|test| Section {
                    scope: None,
                    benchmark: None,
                    _received_at: None,
                    retained: false,
                    last_good: None,
                    last_success_at: None,
                    observed_at: test.observed_at,
                    quality: Quality::Unavailable,
                    issues: vec![],
                })
            })
            .flatten()
    }) else {
        return Ok(None);
    };
    if source == Source::Network {
        section.benchmark = benchmark.cloned();
    }
    if serde_json::to_vec(&section)?.len() > MAX_SECTION_BYTES - 512 {
        section.last_good = None;
        section.retained = false;
        section.quality = Quality::Unavailable;
        section.issues = unavailable("profile", "section_exceeds_wire_limit");
    }
    Ok(Some(section))
}

fn compatible_pci(section: &mut Section, supported: bool) {
    if !supported && let Some(profile::ProfileData::Pci(devices)) = &mut section.last_good {
        for device in devices {
            device.bars = None;
            device.msi = None;
            device.msix = None;
            device.bridge_buses = None;
        }
    }
}

// Old readers cannot receive metrics for partitions/boards omitted from their inventory.
// Unknown IDs are deliberately not hidden: the server still rejects broken identity joins.
fn compatible_metric(
    profile: &Section,
    wire_profile: &serde_json::Value,
    metric: &mut ObservationSection,
) {
    if wire_profile["lastGood"]["kind"] != "accelerators" {
        return;
    }
    let Some(devices) = profile
        .last_good
        .as_ref()
        .and_then(profile::ProfileData::devices)
    else {
        return;
    };
    let Some(visible) = wire_profile["lastGood"]["data"].as_array() else {
        return;
    };
    if let Some(rows) = &mut metric.data {
        let before = rows.len();
        rows.retain(|row| {
            !devices.iter().any(|device| device.id == row.id)
                || visible
                    .iter()
                    .any(|device| device["id"].as_str() == Some(row.id.as_str()))
        });
        if rows.len() != before {
            metric.quality = Quality::Partial;
            if metric.issues.len() < 128 {
                metric.issues.extend(unavailable(
                    "metric",
                    "device_rows_omitted_for_legacy_reader",
                ));
            }
        }
    }
}

fn metric(
    snapshot: &Snapshot,
    source: Source,
    profile: &Section,
) -> Result<Option<ObservationSection>> {
    let Some(mut section) = snapshot.observation.sections.get(&source).cloned() else {
        return Ok(None);
    };
    if serde_json::to_vec(&section)?.len() > MAX_SECTION_BYTES - 512 {
        section.data = None;
        section.quality = Quality::Unavailable;
        section.issues = unavailable("metric", "section_exceeds_wire_limit");
    }
    if matches!(
        source,
        Source::Nvidia | Source::Amd | Source::Tenstorrent | Source::Furiosa
    ) && profile.last_good.is_none()
        && section.data.is_some()
    {
        section.data = None;
        section.quality = Quality::Unavailable;
        section.issues = unavailable("metric", "device_identity_not_reported");
    }
    Ok(Some(section))
}

impl Delivery {
    pub fn accept_profile(&mut self, id: &str) -> Result<()> {
        self.profiles.accept(id)
    }

    pub fn accept_metric(&mut self, id: &str) -> Result<()> {
        self.metrics.accept(id)
    }

    /// Called on snapshot changes and ACKs. A timer is armed only for an ACK
    /// deadline or a ready report held by the lane's bounded send rate.
    pub async fn flush(
        &mut self,
        session: &mut Session,
        snapshot: &Snapshot,
        benchmark: Option<&NetworkTest>,
    ) -> Result<Option<Instant>> {
        let mut wake = None;
        for metrics in [false, true] {
            let lane = if metrics {
                &mut self.metrics
            } else {
                &mut self.profiles
            };
            if let Some((_, _, _, _, deadline)) = &lane.pending {
                if Instant::now() >= *deadline {
                    return Err(Failure::Network.into());
                }
                wake = Some(wake.map_or(*deadline, |old: Instant| old.min(*deadline)));
                continue;
            }
            for _ in Source::ALL {
                let source = if metrics {
                    self.metrics.next()
                } else {
                    self.profiles.next()
                };
                let Some(mut profile) = profile(snapshot, source, benchmark)? else {
                    continue;
                };
                compatible_pci(&mut profile, session.pci_capabilities_supported);
                profile::storage::compatible(&mut profile, session.storage_graph_supported);
                let wire_profile = if session.device_profile_supported {
                    serde_json::to_value(&profile)?
                } else {
                    let Some(value) = profile::compatibility::legacy_section(source, &profile)?
                    else {
                        continue;
                    };
                    value
                };
                let profile_digest = digest(snapshot.profile.boot_id.as_deref(), &wire_profile)?;
                let identity = identity_digest(snapshot.profile.boot_id.as_deref(), &wire_profile)?;
                let observation = if metrics {
                    // Never race a new boot/device identity ahead of its profile ACK.
                    if self.profiles.identities.get(&source) != Some(&identity) {
                        continue;
                    }
                    let mut observation = metric(snapshot, source, &profile)?;
                    if let Some(value) = &mut observation {
                        compatible_metric(&profile, &wire_profile, value);
                    }
                    observation
                } else {
                    None
                };
                if metrics && observation.is_none() {
                    continue;
                }
                let hash = if let Some(value) = &observation {
                    digest(snapshot.observation.boot_id.as_deref(), value)?
                } else {
                    profile_digest
                };
                let lane = if metrics {
                    &mut self.metrics
                } else {
                    &mut self.profiles
                };
                if lane.sent.get(&source) == Some(&hash) {
                    continue;
                }
                if let Some(next) = lane.next_send.filter(|next| *next > Instant::now()) {
                    wake = Some(wake.map_or(next, |old: Instant| old.min(next)));
                    break;
                }
                let id = Uuid::new_v4().to_string();
                if let Some(metric) = &observation {
                    session
                        .send(&Outgoing::Metric {
                            id: &id,
                            boot_id: snapshot.observation.boot_id.as_deref(),
                            source,
                            metric,
                        })
                        .await?;
                } else {
                    session
                        .send(&Outgoing::Profile {
                            id: &id,
                            boot_id: snapshot.profile.boot_id.as_deref(),
                            source,
                            profile: &wire_profile,
                        })
                        .await?;
                }
                lane.sent(id, source, hash, identity, session.report_timeout);
                let deadline = lane.pending.as_ref().expect("sent report").4;
                wake = Some(wake.map_or(deadline, |old: Instant| old.min(deadline)));
                break;
            }
        }
        Ok(wake)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pci_extensions_are_sent_only_when_the_server_advertises_support() {
        let original: Section = serde_json::from_value(serde_json::json!({
            "quality": "complete", "observedAt": "100", "issues": [],
            "lastGood": {"kind": "pci", "data": [{"address": "0000:00:01.0",
                "bars": [], "msi": {"supported": false}, "msix": {"supported": false},
                "bridgeBuses": {"primary": 0, "secondary": 1, "subordinate": 1}}]}
        }))
        .unwrap();
        let full = serde_json::to_value(&original).unwrap();
        for supported in [false, true] {
            let mut copy = original.clone();
            compatible_pci(&mut copy, supported);
            let value = serde_json::to_value(&copy).unwrap();
            let device = &value["lastGood"]["data"][0];
            for field in ["bars", "msi", "msix", "bridgeBuses"] {
                assert_eq!(device.get(field).is_some(), supported);
            }
            assert_eq!(device["address"], "0000:00:01.0");
            if supported {
                assert_eq!(value, full);
            }
            compatible_pci(&mut copy, supported);
            assert_eq!(serde_json::to_value(copy).unwrap(), value);
        }
        assert_eq!(serde_json::to_value(original).unwrap(), full);
    }

    #[test]
    fn legacy_metrics_follow_projected_inventory_without_hiding_unknown_ids() {
        let section: Section = serde_json::from_value(serde_json::json!({
            "quality":"complete", "observedAt":"100", "issues":[],
            "lastGood":{"kind":"devices","data":{"devices":[
                {"id":"gpu","kind":"gpu","vendor":"nvidia"},
                {"id":"slice","kind":"partition","vendor":"nvidia"}
            ]}}
        }))
        .unwrap();
        let original = ObservationSection {
            observed_at: profile::Quantity(100),
            quality: Quality::Complete,
            issues: vec![],
            data: Some(
                ["gpu", "slice", "unreported"]
                    .into_iter()
                    .map(crate::compute::observation::Measurement::new)
                    .collect(),
            ),
        };
        let wire = profile::compatibility::legacy_section(Source::Nvidia, &section)
            .unwrap()
            .unwrap();
        let mut copy = original.clone();
        compatible_metric(&section, &wire, &mut copy);
        assert_eq!(
            copy.data
                .as_ref()
                .unwrap()
                .iter()
                .map(|row| row.id.as_str())
                .collect::<Vec<_>>(),
            ["gpu", "unreported"]
        );
        assert_eq!(copy.quality, Quality::Partial);
        assert_eq!(original.data.as_ref().unwrap().len(), 3);
        let mut modern = original.clone();
        compatible_metric(
            &section,
            &serde_json::to_value(&section).unwrap(),
            &mut modern,
        );
        assert_eq!(modern.data.as_ref().unwrap().len(), 3);
    }

    #[test]
    fn acknowledgements_are_lane_scoped_and_commit_only_after_matching_id() {
        let mut delivery = Delivery::default();
        delivery.profiles.sent(
            "p".into(),
            Source::Cpu,
            [1; 32],
            [3; 32],
            Duration::from_secs(30),
        );
        delivery.metrics.sent(
            "m".into(),
            Source::Cpu,
            [2; 32],
            [3; 32],
            Duration::from_secs(30),
        );
        assert!(delivery.profiles.sent.is_empty());
        delivery.accept_profile("p").unwrap();
        assert_eq!(delivery.profiles.sent[&Source::Cpu], [1; 32]);
        assert!(delivery.metrics.sent.is_empty());
        delivery.accept_metric("m").unwrap();
        assert_eq!(delivery.metrics.sent[&Source::Cpu], [2; 32]);
        assert!(delivery.accept_profile("p").is_err());
    }

    #[test]
    fn oversized_profile_is_explicit_unavailable_without_erasing_local_facts() {
        use crate::compute::{
            collector::protocol::Response,
            profile::{Collection, CpuProfile, ProfileData},
            telemetry::store::ProfileStore,
        };
        let mut store = ProfileStore::new(None);
        store.apply(
            Source::Cpu,
            Response::Profile {
                id: 1,
                result: Collection::collected(
                    ProfileData::Cpu(CpuProfile {
                        features: vec!["x".repeat(2000); 200],
                        ..CpuProfile::default()
                    }),
                    vec![],
                ),
            },
            10,
        );
        let bounded = profile(&store.snapshot, Source::Cpu, None)
            .unwrap()
            .unwrap();
        assert_eq!(bounded.quality, Quality::Unavailable);
        assert!(bounded.last_good.is_none());
        assert_eq!(bounded.issues[0].code, "section_exceeds_wire_limit");
        assert!(
            store.snapshot.profile.sections[&Source::Cpu]
                .last_good
                .is_some()
        );
    }

    #[test]
    fn benchmark_updates_reuse_profile_ack_without_invalidating_nic_metric_identity() {
        use crate::compute::{
            collector::protocol::Response,
            profile::{Collection, ProfileData},
            telemetry::store::ProfileStore,
        };
        let mut store = ProfileStore::new(None);
        let mut test = NetworkTest::initial();
        let unknown = profile(&store.snapshot, Source::Network, Some(&test))
            .unwrap()
            .unwrap();
        assert_eq!(unknown.quality, Quality::Unavailable);
        assert!(unknown.last_good.is_none() && unknown.benchmark.is_some());
        assert!(
            profile(&store.snapshot, Source::Cpu, Some(&test))
                .unwrap()
                .is_none()
        );
        store.apply(
            Source::Network,
            Response::Profile {
                id: 1,
                result: Collection::collected(ProfileData::Network(vec![]), vec![]),
            },
            10,
        );
        let first = profile(&store.snapshot, Source::Network, Some(&test))
            .unwrap()
            .unwrap();
        test.sequence += 1;
        test.stage = crate::compute::network_test::report::Stage::Download;
        test.download_bps = Some(profile::Quantity(10));
        let next = profile(&store.snapshot, Source::Network, Some(&test))
            .unwrap()
            .unwrap();
        assert_eq!(first.last_good, next.last_good);
        assert_ne!(digest(None, &first).unwrap(), digest(None, &next).unwrap());
        assert_eq!(
            identity_digest(None, &first).unwrap(),
            identity_digest(None, &next).unwrap()
        );
        let mut delivery = Delivery::default();
        delivery.profiles.sent(
            "p".into(),
            Source::Network,
            digest(None, &first).unwrap(),
            identity_digest(None, &first).unwrap(),
            Duration::from_secs(30),
        );
        assert!(delivery.profiles.identities.is_empty());
        delivery.accept_profile("p").unwrap();
        assert_eq!(
            delivery.profiles.identities[&Source::Network],
            identity_digest(None, &next).unwrap()
        );
        assert!(
            store.snapshot.profile.sections[&Source::Network]
                .benchmark
                .is_none()
        );
        assert!(
            profile(&store.snapshot, Source::Network, None)
                .unwrap()
                .unwrap()
                .benchmark
                .is_none()
        );
    }

    #[test]
    fn source_round_robin_is_independent_for_each_lane() {
        let mut delivery = Delivery::default();
        for _ in 0..2 {
            for source in Source::ALL {
                assert_eq!(delivery.profiles.next(), source);
            }
        }
        assert_eq!(delivery.metrics.next(), Source::Platform);
    }
}
