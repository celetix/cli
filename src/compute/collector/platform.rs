use super::linux::Linux;
use crate::compute::profile::{Collection, PlatformProfile};
use std::collections::BTreeMap;

pub fn profile(linux: &mut Linux) -> Collection<PlatformProfile> {
    let release = linux.text("/etc/os-release", true).unwrap_or_default();
    let fields: BTreeMap<_, _> = release
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            Some((key, value.trim_matches(['\"', '\'']).to_owned()))
        })
        .collect();
    let dmi = "/sys/class/dmi/id";
    let secure_boot = linux
        .entries("/sys/firmware/efi/efivars", false)
        .into_iter()
        .find(|name| name.starts_with("SecureBoot-"))
        .and_then(|name| linux.bytes(&format!("/sys/firmware/efi/efivars/{name}"), false))
        .and_then(|bytes| bytes.get(4).copied())
        .and_then(|value| match value {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        });
    let profile = PlatformProfile {
        os: Some(std::env::consts::OS.into()),
        distribution: fields.get("ID").cloned(),
        version: fields.get("VERSION_ID").cloned(),
        kernel: linux.small("/proc/sys/kernel/osrelease"),
        architecture: std::env::consts::ARCH.into(),
        // Missing markers/firmware mounts are not proof of a bare-metal BIOS host.
        container: (linux.path("/.dockerenv").exists()
            || linux.path("/run/.containerenv").exists())
        .then_some(true),
        manufacturer: linux.small(&format!("{dmi}/sys_vendor")),
        model: linux.small(&format!("{dmi}/product_name")),
        board: linux.small(&format!("{dmi}/board_name")),
        bios_vendor: linux.small(&format!("{dmi}/bios_vendor")),
        bios_version: linux.small(&format!("{dmi}/bios_version")),
        bios_date: linux.small(&format!("{dmi}/bios_date")),
        uefi: linux.path("/sys/firmware/efi").is_dir().then_some(true),
        secure_boot,
        agent_version: crate::config::VERSION.into(),
    };
    linux.finish(profile)
}
