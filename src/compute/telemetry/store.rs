use crate::compute::{
    collector::protocol::{MAX_RESPONSE, Response},
    observation::{MachineObservation, ObservationSection},
    profile::{
        self, Issue, MachineProfile, PROFILE_VERSION, ProfileData, Quality, Quantity, Section,
        Source,
    },
    state,
};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot {
    pub revision: Quantity,
    pub profile: MachineProfile,
    pub observation: MachineObservation,
}

#[derive(Clone)]
pub struct Cache {
    pub directory: PathBuf,
    pub machine_id: String,
    pub generation: Uuid,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Cached {
    machine_id: String,
    generation: Uuid,
    snapshot: Snapshot,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |v| v.as_secs())
}

impl Cache {
    fn name(&self) -> String {
        format!("profile-{}.json", self.generation)
    }

    fn load(&self, boot_id: Option<&str>) -> Option<Snapshot> {
        state::Store::open(&self.directory, false).ok()?;
        let bytes =
            state::secure_read_limited(&self.directory.join(self.name()), true, 4_194_304).ok()?;
        let cached: Cached = serde_json::from_slice(&bytes).ok()?;
        if cached.machine_id != self.machine_id
            || cached.generation != self.generation
            || cached.snapshot.profile.version != PROFILE_VERSION
            || boot_id.is_none()
            || cached.snapshot.profile.boot_id.as_deref() != boot_id
        {
            return None;
        }
        if !profile::bounded(&serde_json::to_value(&cached.snapshot).ok()?, 0)
            || cached
                .snapshot
                .profile
                .sections
                .iter()
                .any(|(source, section)| {
                    section
                        .last_good
                        .as_ref()
                        .is_some_and(|data| !data.accepts(*source))
                })
        {
            return None;
        }
        let mut snapshot = cached.snapshot;
        // Never replay cached measurements or promote facts to a fresh scan.
        snapshot.observation.sections.clear();
        for (&source, section) in &mut snapshot.profile.sections {
            profile::compatibility::normalize(source, section);
            section.quality = Quality::Unavailable;
            section.retained = section.last_good.is_some();
            section.issues = vec![Issue {
                field: "cache".into(),
                code: "awaiting_live_confirmation".into(),
            }];
        }
        Some(snapshot)
    }

    pub fn save(&self, snapshot: &Snapshot) -> anyhow::Result<()> {
        state::Store::open(&self.directory, false)?;
        let bytes = serde_json::to_vec(&Cached {
            machine_id: self.machine_id.clone(),
            generation: self.generation,
            snapshot: snapshot.clone(),
        })?;
        anyhow::ensure!(bytes.len() <= 4_194_304, "profile cache exceeds limit");
        state::atomic_write(&self.directory, &self.name(), &bytes)
    }
}

pub struct ProfileStore {
    pub snapshot: Snapshot,
}

impl ProfileStore {
    pub fn new(cache: Option<&Cache>) -> Self {
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|s| s.trim().to_owned());
        if let Some(snapshot) = cache.and_then(|c| c.load(boot_id.as_deref())) {
            return Self { snapshot };
        }
        Self {
            snapshot: Snapshot {
                revision: Quantity(0),
                profile: MachineProfile {
                    version: PROFILE_VERSION,
                    boot_id: boot_id.clone(),
                    ..MachineProfile::default()
                },
                observation: MachineObservation {
                    boot_id,
                    ..MachineObservation::default()
                },
            },
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep source authority, semantic revision and retained-data freshness changes together"
    )]
    pub fn apply(&mut self, source: Source, response: Response, time: u64) -> bool {
        match response {
            Response::Profile { mut result, .. } => {
                if let Some(ProfileData::Accelerators(devices)) = &mut result.data {
                    result.data = Some(ProfileData::Devices(
                        profile::interconnect::DeviceReport::from_devices(
                            source,
                            std::mem::take(devices),
                        ),
                    ));
                }
                let section = self
                    .snapshot
                    .profile
                    .sections
                    .entry(source)
                    .or_insert(Section {
                        scope: Some(profile::interconnect::ReportScope {
                            kind: profile::interconnect::ViewScope::ApiVisible,
                            targets: vec![],
                        }),
                        benchmark: None,
                        _received_at: None,
                        retained: false,
                        last_good: None,
                        last_success_at: None,
                        observed_at: Quantity(time),
                        quality: Quality::Unavailable,
                        issues: vec![],
                    });
                let mut retained = result.data.is_none() && section.last_good.is_some();
                // An SDK enumerates its currently visible devices, not every
                // physical PCI device. Keep disappeared UUID facts as explicitly
                // stale, never turn a VFIO handoff into a removal or deallocation.
                if let (Some(old), Some(new)) = (
                    section.last_good.as_ref().and_then(ProfileData::devices),
                    result.data.as_mut().and_then(ProfileData::devices_mut),
                ) {
                    for prior in old {
                        if let Some(current) = new.iter_mut().find(|device| {
                            device.id == prior.id && same_device_identity(prior, device)
                        }) && retain_device_fields(prior, current)
                        {
                            retained = true;
                            result.quality = Quality::Partial;
                            if result.issues.len() < 128 {
                                result.issues.push(Issue {
                                    field: current.id.clone(),
                                    code: "retained_fields_not_revalidated".into(),
                                });
                            }
                        }
                        if !new.iter().any(|device| {
                            device.id == prior.id || same_device_identity(prior, device)
                        }) && !durable_identity(prior).is_empty()
                            && new.len() < profile::MAX_NODES
                        {
                            retained = true;
                            new.push(prior.clone());
                            result.quality = Quality::Partial;
                            if result.issues.len() < 128 {
                                result.issues.push(Issue {
                                    field: prior.id.clone(),
                                    code: "retained_not_currently_observed".into(),
                                });
                            }
                        }
                    }
                }
                if let (Some(ProfileData::Memory(old)), Some(ProfileData::Memory(new))) =
                    (&section.last_good, &mut result.data)
                    && result.quality == Quality::Partial
                    && new.dimms.is_empty()
                    && !old.dimms.is_empty()
                {
                    retained = true;
                    new.dimms.clone_from(&old.dimms);
                    if result.issues.len() < 128 {
                        result.issues.push(Issue {
                            field: "dimms".into(),
                            code: "retained_fields_not_revalidated".into(),
                        });
                    }
                }
                if let (Some(ProfileData::Storage(old)), Some(ProfileData::Storage(new))) =
                    (&section.last_good, &mut result.data)
                {
                    for prior in old {
                        let unavailable = result.issues.iter().any(|issue| {
                            issue.field == "native"
                                || (prior.kind.starts_with("lvm") && issue.field == "lvm")
                                || (prior.kind.starts_with("zfs") && issue.field == "zfs")
                        });
                        let identified = (prior.kind.starts_with("lvm")
                            && prior.name.starts_with("lvm-"))
                            || (prior.kind.starts_with("zfs") && prior.name.starts_with("zfs-"));
                        if identified
                            && unavailable
                            && !new.iter().any(|device| device.name == prior.name)
                            && new.len() < profile::MAX_NODES
                        {
                            new.push(prior.clone());
                            retained = true;
                            result.quality = Quality::Partial;
                        }
                    }
                    if retained && result.issues.len() < 128 {
                        result.issues.push(Issue {
                            field: "storage".into(),
                            code: "retained_not_currently_observed".into(),
                        });
                    }
                }
                if let Some(ProfileData::Storage(devices)) = &mut result.data {
                    devices.sort_by(|a, b| a.name.cmp(&b.name));
                }
                if let Some(devices) = result.data.as_mut().and_then(ProfileData::devices_mut) {
                    devices.sort_by(|a, b| a.id.cmp(&b.id));
                }
                if retained
                    && result.data.as_ref().is_some_and(|data| {
                        serde_json::to_vec(data).map_or(true, |bytes| bytes.len() > MAX_RESPONSE)
                    })
                {
                    // Never grow a history of disappeared devices without a
                    // byte bound; retain the prior facts and fail this update.
                    result = profile::Collection::unavailable("retained_profile_exceeds_limit");
                }
                let changed = result
                    .data
                    .as_ref()
                    .is_some_and(|data| section.last_good.as_ref() != Some(data));
                if let Some(data) = result.data {
                    section.last_good = Some(data);
                    if !retained {
                        section.last_success_at = Some(Quantity(time));
                    }
                }
                section.retained = retained;
                section.observed_at = Quantity(time);
                section.quality = result.quality;
                section.issues = result.issues;
                profile::compatibility::normalize(source, section);
                if changed {
                    self.snapshot.revision.0 = self.snapshot.revision.0.saturating_add(1);
                }
                true
            }
            Response::Observation { result, .. } => {
                // Do not preserve a previous reading as if newly measured.
                self.snapshot.observation.sections.insert(
                    source,
                    ObservationSection {
                        observed_at: Quantity(time),
                        quality: result.quality,
                        data: result.data,
                        issues: result.issues,
                    },
                );
                false
            }
        }
    }
}

fn durable_identity(device: &profile::Device) -> std::collections::BTreeSet<(&str, &str)> {
    device
        .identifiers
        .iter()
        .filter(|id| {
            id.scope == profile::interconnect::IdentityScope::Device
                && !id.namespace.is_empty()
                && !id.value.is_empty()
        })
        .map(|id| (id.namespace.as_str(), id.value.as_str()))
        .collect()
}

fn same_device_identity(old: &profile::Device, new: &profile::Device) -> bool {
    let old_ids = durable_identity(old);
    old.vendor == new.vendor && !old_ids.is_empty() && old_ids == durable_identity(new)
}

fn retain_device_fields(old: &profile::Device, new: &mut profile::Device) -> bool {
    let mut retained = false;
    macro_rules! fields {
        ($($field:ident),* $(,)?) => { $(if new.$field.is_none() && old.$field.is_some() { new.$field.clone_from(&old.$field); retained = true; })* };
    }
    // UUID/ASIC identity is required by the caller. Never use a PCI address or
    // enumeration index to copy a previous card's facts into its replacement.
    fields!(
        name,
        architecture,
        firmware_version,
        vbios_version,
        board_part_number,
        reported_memory_bytes,
        compute_capability,
        compute_units,
        memory_bus_bits,
        maximum_graphics_mhz,
        maximum_memory_mhz,
        default_power_mw,
        minimum_power_mw,
        maximum_power_mw,
        multi_gpu_board,
        board_id
    );
    retained
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute::profile::{Collection, CpuProfile, Device as Accelerator};
    use std::os::unix::fs::PermissionsExt as _;

    fn response(result: Collection<ProfileData>) -> Response {
        Response::Profile { id: 1, result }
    }

    #[test]
    fn partial_sources_do_not_clear_other_sources_or_last_good() {
        let mut store = ProfileStore::new(None);
        store.apply(
            Source::Cpu,
            Response::Profile {
                id: 1,
                result: Collection::collected(
                    ProfileData::Cpu(CpuProfile {
                        model: Some("fixture".into()),
                        ..CpuProfile::default()
                    }),
                    vec![],
                ),
            },
            1,
        );
        let revision = store.snapshot.revision;
        store.apply(
            Source::Cpu,
            Response::Profile {
                id: 2,
                result: Collection::unavailable("permission_denied"),
            },
            2,
        );
        assert_eq!(revision, store.snapshot.revision);
        assert!(
            store.snapshot.profile.sections[&Source::Cpu]
                .last_good
                .is_some()
        );
        store.apply(
            Source::Nvidia,
            Response::Profile {
                id: 3,
                result: Collection::unavailable("library_unavailable"),
            },
            3,
        );
        assert!(
            store.snapshot.profile.sections[&Source::Cpu]
                .last_good
                .is_some()
        );
    }

    #[test]
    fn native_storage_failure_retains_uuid_facts_but_successful_empty_clears_them() {
        use crate::compute::profile::StorageDevice;
        let mut store = ProfileStore::new(None);
        store.apply(
            Source::Storage,
            Response::Profile {
                id: 1,
                result: Collection::collected(
                    ProfileData::Storage(vec![StorageDevice {
                        name: "lvm-vg:verified-uuid".into(),
                        kind: "lvmVolumeGroup".into(),
                        ..StorageDevice::default()
                    }]),
                    vec![],
                ),
            },
            100,
        );
        store.apply(
            Source::Storage,
            Response::Profile {
                id: 2,
                result: Collection::collected(
                    ProfileData::Storage(vec![]),
                    vec![Issue {
                        field: "lvm".into(),
                        code: "permission_denied".into(),
                    }],
                ),
            },
            200,
        );
        let section = &store.snapshot.profile.sections[&Source::Storage];
        assert!(section.retained);
        assert_eq!(section.last_success_at, Some(Quantity(100)));
        assert!(
            matches!(&section.last_good, Some(ProfileData::Storage(devices)) if devices.len() == 1)
        );
        store.apply(
            Source::Storage,
            Response::Profile {
                id: 3,
                result: Collection::collected(
                    ProfileData::Storage(vec![]),
                    vec![Issue {
                        field: "ataScsiHealth".into(),
                        code: "unsupported".into(),
                    }],
                ),
            },
            300,
        );
        let section = &store.snapshot.profile.sections[&Source::Storage];
        assert!(!section.retained);
        assert!(
            matches!(&section.last_good, Some(ProfileData::Storage(devices)) if devices.is_empty())
        );
    }

    #[test]
    fn cached_facts_are_private_scoped_and_never_cached_measurements() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let cache = Cache {
            directory: directory.path().into(),
            machine_id: "abcdefgh".into(),
            generation: Uuid::new_v4(),
        };
        let boot = Uuid::new_v4().to_string();
        let mut store = ProfileStore::new(None);
        store.snapshot.profile.boot_id = Some(boot.clone());
        store.apply(
            Source::Cpu,
            Response::Profile {
                id: 1,
                result: Collection::collected(ProfileData::Cpu(CpuProfile::default()), vec![]),
            },
            100,
        );
        store.apply(
            Source::Cpu,
            Response::Observation {
                id: 2,
                result: Collection::collected(vec![], vec![]),
            },
            101,
        );
        assert_eq!(store.snapshot.profile.version, 1);
        assert_eq!(store.snapshot.profile.version, 1);
        cache.save(&store.snapshot).unwrap();
        let restored = cache.load(Some(&boot)).unwrap();
        assert!(restored.observation.sections.is_empty());
        assert_eq!(
            restored.profile.sections[&Source::Cpu].quality,
            Quality::Unavailable
        );
        assert_eq!(
            restored.profile.sections[&Source::Cpu].last_success_at,
            Some(Quantity(100))
        );
        assert!(cache.load(Some("different-boot")).is_none());
        assert!(cache.load(None).is_none());
        assert!(
            Cache {
                machine_id: "other-id".into(),
                ..cache.clone()
            }
            .load(Some(&boot))
            .is_none()
        );
        assert!(
            Cache {
                generation: Uuid::new_v4(),
                ..cache.clone()
            }
            .load(Some(&boot))
            .is_none()
        );
        let mut old_format = store.snapshot.clone();
        old_format.profile.version = 2;
        cache.save(&old_format).unwrap();
        assert!(cache.load(Some(&boot)).is_none());
        cache.save(&store.snapshot).unwrap();

        let path = directory.path().join(cache.name());
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(cache.load(Some(&boot)).is_none());
    }

    #[test]
    fn failed_fields_require_stable_identity_and_keep_original_freshness() {
        let mut store = ProfileStore::new(None);
        let old = Accelerator {
            id: "GPU-original".into(),
            identity_kind: "vendorUuid".into(),
            vendor: "nvidia".into(),
            pci_address: Some("0000:01:00.0".into()),
            reported_memory_bytes: Some(Quantity(8_589_934_592)),
            ..Accelerator::default()
        };
        store.apply(
            Source::Nvidia,
            Response::Profile {
                id: 1,
                result: Collection::collected(ProfileData::Accelerators(vec![old.clone()]), vec![]),
            },
            10,
        );
        let mut missing = old.clone();
        missing.reported_memory_bytes = None;
        store.apply(
            Source::Nvidia,
            Response::Profile {
                id: 2,
                result: Collection::collected(ProfileData::Accelerators(vec![missing]), vec![]),
            },
            20,
        );
        assert_eq!(
            store.snapshot.profile.sections[&Source::Nvidia].last_success_at,
            Some(Quantity(10))
        );
        let mut replacement = old;
        replacement.id = "GPU-replacement".into();
        replacement.reported_memory_bytes = None;
        store.apply(
            Source::Nvidia,
            Response::Profile {
                id: 3,
                result: Collection::collected(ProfileData::Accelerators(vec![replacement]), vec![]),
            },
            30,
        );
        let Some(devices) = store.snapshot.profile.sections[&Source::Nvidia]
            .last_good
            .as_ref()
            .and_then(ProfileData::devices)
        else {
            panic!("accelerator profile");
        };
        assert_eq!(
            devices
                .iter()
                .find(|d| d.id == "GPU-replacement")
                .unwrap()
                .reported_memory_bytes,
            None
        );
        assert_eq!(
            devices
                .iter()
                .find(|d| d.id == "GPU-original")
                .unwrap()
                .reported_memory_bytes,
            Some(Quantity(8_589_934_592))
        );
        assert!(
            store.snapshot.profile.sections[&Source::Nvidia]
                .issues
                .iter()
                .any(|issue| issue.field == "GPU-original"
                    && issue.code == "retained_not_currently_observed")
        );
    }

    #[test]
    fn observation_failure_is_not_zero_and_does_not_change_profile_revision() {
        let mut store = ProfileStore::new(None);
        let revision = store.snapshot.revision;
        store.apply(
            Source::Cpu,
            Response::Observation {
                id: 1,
                result: Collection::collected(vec![], vec![]),
            },
            10,
        );
        store.apply(
            Source::Cpu,
            Response::Observation {
                id: 2,
                result: Collection::unavailable("read_failed"),
            },
            20,
        );
        assert_eq!(store.snapshot.revision, revision);
        assert_eq!(store.snapshot.observation.sections[&Source::Cpu].data, None);
    }

    #[test]
    fn accelerator_order_does_not_change_semantic_revision() {
        let mut store = ProfileStore::new(None);
        let devices = vec![
            Accelerator {
                id: "z".into(),
                vendor: "amd".into(),
                identity_kind: "vendorId".into(),
                ..Accelerator::default()
            },
            Accelerator {
                id: "a".into(),
                vendor: "amd".into(),
                identity_kind: "vendorId".into(),
                ..Accelerator::default()
            },
        ];
        store.apply(
            Source::Amd,
            response(Collection::collected(
                ProfileData::Accelerators(devices.clone()),
                vec![],
            )),
            10,
        );
        let revision = store.snapshot.revision;
        store.apply(
            Source::Amd,
            response(Collection::collected(
                ProfileData::Accelerators(devices.into_iter().rev().collect()),
                vec![],
            )),
            20,
        );
        assert_eq!(store.snapshot.revision, revision);
    }

    #[test]
    fn retained_history_has_a_byte_bound_without_erasing_prior_facts() {
        let mut store = ProfileStore::new(None);
        let devices = |prefix: &str| {
            (0..300)
                .map(|index| Accelerator {
                    id: format!("{prefix}:{index}"),
                    vendor: "nvidia".into(),
                    identity_kind: "vendorUuid".into(),
                    name: Some("x".repeat(2000)),
                    ..Accelerator::default()
                })
                .collect()
        };
        store.apply(
            Source::Nvidia,
            response(Collection::collected(
                ProfileData::Accelerators(devices("old")),
                vec![],
            )),
            10,
        );
        let revision = store.snapshot.revision;
        store.apply(
            Source::Nvidia,
            response(Collection::collected(
                ProfileData::Accelerators(devices("new")),
                vec![],
            )),
            20,
        );
        let section = &store.snapshot.profile.sections[&Source::Nvidia];
        assert!(section.retained);
        assert_eq!(section.quality, Quality::Unavailable);
        assert_eq!(section.issues[0].code, "retained_profile_exceeds_limit");
        assert_eq!(store.snapshot.revision, revision);
        let Some(values) = section.last_good.as_ref().and_then(ProfileData::devices) else {
            panic!("prior facts erased")
        };
        assert_eq!(values.len(), 300);
        assert!(values.iter().all(|device| device.id.starts_with("old:")));
    }

    #[test]
    fn report_local_device_ids_cannot_copy_another_devices_retained_specs() {
        use crate::compute::profile::interconnect::{
            DeviceKind, DeviceReport, Identifier, IdentityScope,
        };
        for scope in [
            IdentityScope::Report,
            IdentityScope::Boot,
            IdentityScope::Driver,
            IdentityScope::Device,
        ] {
            let mut store = ProfileStore::new(None);
            let make = |value: &str, memory| {
                ProfileData::Devices(DeviceReport {
                    devices: vec![profile::Device {
                        id: "g0".into(),
                        vendor: "nvidia".into(),
                        kind: DeviceKind::Gpu,
                        identifiers: vec![Identifier {
                            namespace: "test.identity".into(),
                            value: value.into(),
                            scope,
                        }],
                        reported_memory_bytes: memory,
                        ..Default::default()
                    }],
                    ..Default::default()
                })
            };
            store.apply(
                Source::Nvidia,
                response(Collection::collected(
                    make("old", Some(Quantity(100))),
                    vec![],
                )),
                10,
            );
            store.apply(
                Source::Nvidia,
                response(Collection::collected(make("replacement", None), vec![])),
                20,
            );
            let section = &store.snapshot.profile.sections[&Source::Nvidia];
            assert!(!section.retained);
            assert_eq!(
                section.last_good.as_ref().unwrap().devices().unwrap()[0].reported_memory_bytes,
                None
            );
        }
    }

    #[test]
    fn driver_disappearance_retains_uuid_facts_but_not_freshness() {
        let mut store = ProfileStore::new(None);
        let device = Accelerator {
            id: "GPU-a".into(),
            identity_kind: "vendorUuid".into(),
            ..Accelerator::default()
        };
        store.apply(
            Source::Nvidia,
            Response::Profile {
                id: 1,
                result: Collection::collected(ProfileData::Accelerators(vec![device]), vec![]),
            },
            10,
        );
        store.apply(
            Source::Nvidia,
            Response::Profile {
                id: 2,
                result: Collection::collected(ProfileData::Accelerators(vec![]), vec![]),
            },
            20,
        );
        let section = &store.snapshot.profile.sections[&Source::Nvidia];
        assert_eq!(section.last_success_at, Some(Quantity(10)));
        assert!(section.retained);
        assert_eq!(section.quality, Quality::Partial);
    }
}
