use super::linux::Linux;
use crate::compute::{observation::Measurement, profile::MAX_NODES};

#[cfg(target_os = "linux")]
pub fn observe(linux: &mut Linux, result: &mut Vec<Measurement>) {
    use rustix::fs::{Mode, OFlags};
    let Some(text) = linux.text("/proc/self/mountinfo", false) else {
        return;
    };
    let local: std::collections::BTreeSet<_> = linux
        .entries("/sys/class/block", false)
        .into_iter()
        .filter_map(|name| linux.small(&format!("/sys/class/block/{name}/dev")))
        .collect();
    for line in text.lines().take(MAX_NODES) {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<_> = left.split_whitespace().collect();
        if fields.len() < 6
            || !local.contains(fields[2])
            || !matches!(
                right.split_whitespace().next(),
                Some(
                    "ext4"
                        | "ext3"
                        | "ext2"
                        | "xfs"
                        | "btrfs"
                        | "f2fs"
                        | "vfat"
                        | "exfat"
                        | "ntfs3"
                )
            )
        {
            continue;
        }
        let path = unescape(fields[4]);
        if !path.starts_with('/') || path.contains('\0') {
            continue;
        }
        let key = format!("mount:{}", fields[0]);
        let read = || {
            let fd = rustix::fs::open(
                linux.path(&path),
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let stat = rustix::fs::fstat(&fd)?;
            if format!(
                "{}:{}",
                rustix::fs::major(stat.st_dev),
                rustix::fs::minor(stat.st_dev)
            ) != fields[2]
            {
                return Err(rustix::io::Errno::STALE);
            }
            rustix::fs::fstatvfs(&fd)
        };
        match read() {
            Ok(stat) => {
                let mut metric = Measurement::new(key);
                metric.state("majorMinor", Some(fields[2].to_owned()));
                metric.state(
                    "filesystem",
                    right.split_whitespace().next().map(str::to_owned),
                );
                metric.quantity("totalBytes", stat.f_blocks.checked_mul(stat.f_frsize));
                metric.quantity("freeBytes", stat.f_bfree.checked_mul(stat.f_frsize));
                metric.quantity("availableBytes", stat.f_bavail.checked_mul(stat.f_frsize));
                metric.quantity(
                    "usedBytes",
                    stat.f_blocks
                        .checked_sub(stat.f_bfree)
                        .and_then(|v| v.checked_mul(stat.f_frsize)),
                );
                metric.quantity("inodesTotal", Some(stat.f_files));
                metric.quantity("inodesFree", Some(stat.f_ffree));
                result.push(metric);
            }
            Err(_) => linux.issue(&key, "filesystem_space_unavailable"),
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn observe(_linux: &mut Linux, _result: &mut Vec<Measurement>) {}

#[cfg(any(target_os = "linux", test))]
fn unescape(value: &str) -> String {
    // Decode once, with backslash last: an escaped literal \040 is not a space.
    value
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mount_escapes_are_not_decoded_twice() {
        assert_eq!(unescape("/one\\040two"), "/one two");
        assert_eq!(unescape("/one\\134040two"), "/one\\040two");
    }
}
