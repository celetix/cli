//! Bounded, read-only Linux sources. Fixture roots are injected in tests, never
//! accepted from remote messages. These reads may block and run only in workers.
use crate::compute::profile::{Collection, Issue, MAX_NODES};
use std::{
    fs::File,
    io::Read as _,
    path::{Path, PathBuf},
};

pub const MAX_FILE: u64 = 1_048_576;
pub const MAX_ISSUES: usize = 128;

pub struct Linux {
    pub root: PathBuf,
    pub issues: Vec<Issue>,
}

impl Default for Linux {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            issues: Vec::new(),
        }
    }
}

impl Linux {
    pub fn path(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    pub fn issue(&mut self, field: &str, code: &str) {
        if self.issues.len() < MAX_ISSUES
            && !self
                .issues
                .iter()
                .any(|issue| issue.field == field && issue.code == code)
        {
            self.issues.push(Issue {
                field: field.into(),
                code: code.into(),
            });
        }
    }

    pub fn bytes(&mut self, path: &str, required: bool) -> Option<Vec<u8>> {
        let result = (|| {
            let file = File::open(self.path(path))?;
            let mut bytes = Vec::new();
            file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_FILE {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "source exceeds limit",
                ));
            }
            Ok::<_, std::io::Error>(bytes)
        })();
        match result {
            Ok(bytes) => Some(bytes),
            Err(error) => {
                let code = match error.kind() {
                    std::io::ErrorKind::NotFound => "not_available",
                    std::io::ErrorKind::PermissionDenied => "permission_denied",
                    std::io::ErrorKind::InvalidData => "source_exceeds_limit",
                    _ => "read_failed",
                };
                if required || error.kind() != std::io::ErrorKind::NotFound {
                    self.issue(path, code);
                }
                None
            }
        }
    }

    pub fn text(&mut self, path: &str, required: bool) -> Option<String> {
        let bytes = self.bytes(path, required)?;
        if let Ok(text) = String::from_utf8(bytes) {
            Some(text.trim().to_owned())
        } else {
            self.issue(path, "invalid_utf8");
            None
        }
    }

    pub fn small(&mut self, path: &str) -> Option<String> {
        let value = self.text(path, false)?;
        if value.len() > 2048 || value.chars().any(|c| c.is_control() && c != '\t') {
            self.issue(path, "invalid_text");
            return None;
        }
        (!value.is_empty()).then_some(value)
    }

    pub fn number(&mut self, path: &str) -> Option<u64> {
        let text = self.small(path)?;
        if let Ok(value) = text.parse() {
            Some(value)
        } else {
            self.issue(path, "invalid_number");
            None
        }
    }

    pub fn signed(&mut self, path: &str) -> Option<i32> {
        let text = self.small(path)?;
        let value: i32 = text.parse().ok()?;
        (value >= 0).then_some(value)
    }

    pub fn boolean(&mut self, path: &str) -> Option<bool> {
        match self.number(path)? {
            0 => Some(false),
            1 => Some(true),
            _ => {
                self.issue(path, "invalid_boolean");
                None
            }
        }
    }

    pub fn entries(&mut self, path: &str, required: bool) -> Vec<String> {
        let entries = match std::fs::read_dir(self.path(path)) {
            Ok(entries) => entries,
            Err(error) => {
                if required || error.kind() != std::io::ErrorKind::NotFound {
                    self.issue(
                        path,
                        if error.kind() == std::io::ErrorKind::PermissionDenied {
                            "permission_denied"
                        } else {
                            "directory_unavailable"
                        },
                    );
                }
                return vec![];
            }
        };
        let mut names = Vec::new();
        for entry in entries.take(MAX_NODES + 1) {
            match entry {
                Ok(entry) => {
                    if let Some(name) = entry.file_name().to_str() {
                        names.push(name.to_owned());
                    }
                }
                Err(_) => self.issue(path, "entry_unavailable"),
            }
        }
        if names.len() > MAX_NODES {
            self.issue(path, "node_limit");
            names.truncate(MAX_NODES);
        }
        names.sort();
        names
    }

    pub fn link(&self, path: &str) -> Option<String> {
        std::fs::read_link(self.path(path))
            .ok()?
            .file_name()?
            .to_str()
            .map(str::to_owned)
    }

    /// Resolve the agent's actual cgroup, including non-root systemd scopes,
    /// delegated mounts and cgroup v1 controllers. Never read a guessed root
    /// quota or traverse a namespace-escaped `..` membership path.
    pub fn cgroup_file(&mut self, controller: &str, file: &str) -> Option<String> {
        let membership = self.text("/proc/self/cgroup", false)?;
        let mounts = self.text("/proc/self/mountinfo", false)?;
        let directory = cgroup_directory(&membership, &mounts, controller);
        let Some(directory) = directory else {
            self.issue("cgroup", "membership_not_visible");
            return None;
        };
        self.text(
            &format!("{}/{file}", directory.trim_end_matches('/')),
            false,
        )
    }

    /// Visible ancestors only, leaf first. The mount boundary is authoritative:
    /// never walk into another filesystem looking for host limits.
    pub fn cgroup_ancestors(&mut self, controller: &str) -> Option<(bool, bool, Vec<String>)> {
        let membership = self.text("/proc/self/cgroup", false)?;
        let mounts = self.text("/proc/self/mountinfo", false)?;
        let Some((directory, mount, unified, delegated)) =
            cgroup_location(&membership, &mounts, controller)
        else {
            self.issue("cgroup", "membership_not_visible");
            return None;
        };
        if delegated {
            self.issue("cgroup", "ancestors_outside_mount_not_visible");
        }
        let mut paths = Vec::new();
        for path in Path::new(&directory).ancestors() {
            if !path.starts_with(&mount) {
                break;
            }
            if paths.len() == 64 {
                self.issue("cgroup", "ancestor_limit");
                return None;
            }
            paths.push(path.to_str()?.to_owned());
        }
        Some((unified, !delegated, paths))
    }

    pub fn finish<T>(&mut self, data: T) -> Collection<T> {
        Collection::collected(data, std::mem::take(&mut self.issues))
    }
}

fn cgroup_directory(membership: &str, mounts: &str, controller: &str) -> Option<String> {
    cgroup_location(membership, mounts, controller).map(|(directory, _, _, _)| directory)
}

fn cgroup_location(
    membership: &str,
    mounts: &str,
    controller: &str,
) -> Option<(String, String, bool, bool)> {
    let safe = |value: &str| {
        let path = Path::new(value);
        path.is_absolute()
            && !path
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
    };
    let unescape = |value: &str| {
        value
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\")
    };
    let mut candidates = Vec::new();
    for member in membership.lines() {
        let mut parts = member.splitn(3, ':');
        let (_, Some(controllers), Some(group)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let unified = controllers.is_empty();
        if !unified && !controllers.split(',').any(|value| value == controller) {
            continue;
        }
        if !safe(group) {
            continue;
        }
        for mount in mounts.lines() {
            let Some((before, after)) = mount.split_once(" - ") else {
                continue;
            };
            let before: Vec<_> = before.split_whitespace().collect();
            let after: Vec<_> = after.split_whitespace().collect();
            if before.len() < 5 || after.len() < 3 {
                continue;
            }
            if unified && after[0] != "cgroup2"
                || !unified
                    && (after[0] != "cgroup" || !after[2].split(',').any(|v| v == controller))
            {
                continue;
            }
            let root = unescape(before[3]);
            let mount = unescape(before[4]);
            if !safe(&root) || !safe(&mount) {
                continue;
            }
            let Ok(relative) = Path::new(group).strip_prefix(&root) else {
                continue;
            };
            let path = Path::new(&mount).join(relative);
            if let Some(path) = path.to_str() {
                candidates.push((
                    Path::new(&root).components().count(),
                    (path.to_owned(), mount.clone(), unified, root != "/"),
                ));
            }
        }
    }
    candidates
        .into_iter()
        .min_by_key(|(depth, _)| *depth)
        .map(|(_, path)| path)
}

pub fn numbered(name: &str, prefix: &str) -> Option<u32> {
    let value = name.strip_prefix(prefix)?;
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub fn kib_field(text: &str, key: &str) -> Option<u64> {
    for line in text.lines() {
        let Some((prefix, tail)) = line.split_once(key) else {
            continue;
        };
        if !prefix.is_empty() && !prefix.ends_with(char::is_whitespace) {
            continue;
        }
        let mut words = tail.split_whitespace();
        let number: u64 = words.next()?.parse().ok()?;
        if words.next()? != "kB" {
            return None;
        }
        return number.checked_mul(1024);
    }
    None
}

pub fn pci_address(value: &str) -> Option<String> {
    // NVML can use an eight-digit zero-padded domain; sysfs uses at least four.
    let mut parts = value.split(':');
    let domain = u32::from_str_radix(parts.next()?, 16).ok()?;
    let bus = u8::from_str_radix(parts.next()?, 16).ok()?;
    let (device, function) = parts.next()?.split_once('.')?;
    if parts.next().is_some() {
        return None;
    }
    let device = u8::from_str_radix(device, 16).ok()?;
    let function = u8::from_str_radix(function, 16).ok()?;
    if device > 31 || function > 7 {
        return None;
    }
    Some(format!("{domain:04x}:{bus:02x}:{device:02x}.{function:x}"))
}

pub fn hex_identity(value: &str) -> Option<String> {
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    let number = u128::from_str_radix(value, 16).ok()?;
    (number != 0).then(|| format!("{number:032x}"))
}

pub fn pci_parent(path: &Path) -> Option<String> {
    path.parent()?
        .ancestors()
        .filter_map(|p| p.file_name()?.to_str())
        .find_map(pci_address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_membership_is_not_assumed_to_be_the_mount_root() {
        let mounts = "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw";
        assert_eq!(
            cgroup_directory("0::/system.slice/celetix.service", mounts, "cpu").as_deref(),
            Some("/sys/fs/cgroup/system.slice/celetix.service")
        );
        let delegated = "1 0 0:1 /slice /sys/fs/cgroup rw - cgroup2 cgroup rw";
        assert_eq!(
            cgroup_directory("0::/slice/agent", delegated, "memory").as_deref(),
            Some("/sys/fs/cgroup/agent")
        );
        assert!(cgroup_directory("0::/../../host", mounts, "cpu").is_none());
        assert!(cgroup_directory("0::/other", delegated, "cpu").is_none());
        let legacy = "1 0 0:1 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory";
        assert_eq!(
            cgroup_directory("3:memory:/agent", legacy, "memory").as_deref(),
            Some("/sys/fs/cgroup/memory/agent")
        );
        assert!(cgroup_directory("3:memory:/agent", legacy, "cpu").is_none());
    }

    #[test]
    fn memory_fields_preserve_units_and_do_not_match_suffixes() {
        assert_eq!(
            kib_field("SwapCached: 99 kB\nCached: 2 kB", "Cached:"),
            Some(2048)
        );
        assert_eq!(kib_field("Node 0 MemTotal: 4 kB", "MemTotal:"), Some(4096));
        assert_eq!(kib_field("MemFree: 0 kB", "MemFree:"), Some(0));
        assert_eq!(kib_field("MemFree: 1 MB", "MemFree:"), None);
    }
}
