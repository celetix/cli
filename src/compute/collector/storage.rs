use super::linux::Linux;
use crate::compute::{
    observation::Measurement,
    profile::{Collection, FilesystemMount, MAX_NODES, Quantity, StorageDevice},
};

pub fn mounts(text: &str) -> Vec<FilesystemMount> {
    text.lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            let fields: Vec<_> = left.split_whitespace().collect();
            Some(FilesystemMount {
                id: fields.first()?.parse().ok()?,
                parent_id: fields.get(1)?.parse().ok()?,
                major_minor: (*fields.get(2)?).into(),
                read_only: fields.get(5)?.split(',').any(|s| s == "ro"),
                filesystem: right.split_whitespace().next()?.into(),
            })
        })
        .take(MAX_NODES)
        .collect()
}

pub fn profile(linux: &mut Linux) -> Collection<Vec<StorageDevice>> {
    let mounted = linux
        .text("/proc/self/mountinfo", true)
        .as_deref()
        .map_or_else(Vec::new, mounts);
    let mut result = Vec::new();
    for name in linux.entries("/sys/class/block", true) {
        let base = format!("/sys/class/block/{name}");
        let major_minor = linux.small(&format!("{base}/dev"));
        // Linux sysfs size is always in 512-byte sectors, not logical block size.
        let capacity_bytes = linux
            .number(&format!("{base}/size"))
            .and_then(|v| v.checked_mul(512))
            .map(Quantity);
        let canonical = std::fs::canonicalize(linux.path(&base)).ok();
        let partition = linux.path(&format!("{base}/partition")).exists();
        let mut details = std::collections::BTreeMap::new();
        for (key, path) in [
            ("deviceMapperUuid", "dm/uuid"),
            ("deviceMapperName", "dm/name"),
            ("raidLevel", "md/level"),
            ("raidDisks", "md/raid_disks"),
            ("raidMetadataVersion", "md/metadata_version"),
            ("raidChunkBytes", "md/chunk_size"),
        ] {
            if let Some(value) = linux.small(&format!("{base}/{path}")) {
                details.insert(key.into(), value);
            }
        }
        let mut device = StorageDevice {
            components: linux.entries(&format!("{base}/slaves"), false),
            details,
            name,
            kind: if partition { "partition" } else { "block" }.into(),
            model: linux.small(&format!("{base}/device/model")),
            vendor: linux.small(&format!("{base}/device/vendor")),
            firmware: linux
                .small(&format!("{base}/device/firmware_rev"))
                .or_else(|| linux.small(&format!("{base}/device/rev"))),
            wwid: linux.small(&format!("{base}/wwid")),
            capacity_bytes,
            logical_block_bytes: linux
                .number(&format!("{base}/queue/logical_block_size"))
                .and_then(|v| u32::try_from(v).ok()),
            physical_block_bytes: linux
                .number(&format!("{base}/queue/physical_block_size"))
                .and_then(|v| u32::try_from(v).ok()),
            rotational: linux.boolean(&format!("{base}/queue/rotational")),
            removable: linux.boolean(&format!("{base}/removable")),
            parent: if partition {
                canonical.and_then(|p| p.parent()?.file_name()?.to_str().map(str::to_owned))
            } else {
                None
            },
            filesystem_mounts: mounted
                .iter()
                .filter(|m| Some(&m.major_minor) == major_minor.as_ref())
                .cloned()
                .collect(),
            topology: None,
        };
        super::storage_graph::block(linux, &mut device, major_minor.as_deref());
        result.push(device);
    }
    // No raw /dev probing or implicit SMART commands. Block counters do not prove health.
    linux.finish(result)
}

pub fn observe(linux: &mut Linux) -> Collection<Vec<Measurement>> {
    let mut result = Vec::new();
    for name in linux.entries("/sys/class/block", true) {
        let base = format!("/sys/class/block/{name}");
        let Some(stat) = linux.small(&format!("{base}/stat")) else {
            continue;
        };
        let mut values = stat.split_whitespace();
        let mut metric = Measurement::new(name);
        metric.quantity("diskSequence", linux.number(&format!("{base}/diskseq")));
        metric.quantity(
            "raidDegradedDevices",
            linux.number(&format!("{base}/md/degraded")),
        );
        metric.state("raidState", linux.small(&format!("{base}/md/array_state")));
        metric.state(
            "raidSyncAction",
            linux.small(&format!("{base}/md/sync_action")),
        );
        for key in [
            "readsCompleted",
            "readsMerged",
            "sectorsRead",
            "readMilliseconds",
            "writesCompleted",
            "writesMerged",
            "sectorsWritten",
            "writeMilliseconds",
            "ioInProgress",
            "ioMilliseconds",
            "weightedIoMilliseconds",
            "discardsCompleted",
            "discardsMerged",
            "sectorsDiscarded",
            "discardMilliseconds",
            "flushesCompleted",
            "flushMilliseconds",
        ] {
            let value = values.next().and_then(|v| v.parse().ok());
            if key == "ioInProgress" {
                metric.quantity(key, value);
            } else {
                metric.counter(key, value);
            }
        }
        result.push(metric);
    }
    super::filesystems::observe(linux, &mut result);
    super::pressure::append(linux, "io", &mut result);
    linux.finish(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_parser_does_not_upload_host_paths() {
        let parsed =
            mounts("31 20 8:1 / /private\\040directory rw,relatime shared:2 - ext4 /dev/sda1 rw\n");
        assert_eq!(parsed[0].filesystem, "ext4");
        assert_eq!(parsed[0].major_minor, "8:1");
        assert!(!serde_json::to_string(&parsed).unwrap().contains("private"));
    }
}
