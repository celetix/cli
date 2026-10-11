//! Fixed getter-only ethtool ioctls. No arbitrary commands, strings requests,
//! register/EEPROM dumps, feature toggles or link negotiation are exposed.
use crate::{NetworkInfo, linux::invalid};
use std::{
    io,
    os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd},
};

#[repr(C)]
struct Ifreq {
    name: [u8; 16],
    data: *mut libc::c_void,
    padding: [u8; 16],
}

#[repr(C)]
#[derive(Default)]
struct DriverInfo {
    cmd: u32,
    driver: [u8; 32],
    version: [u8; 32],
    firmware: [u8; 32],
    bus: [u8; 32],
    erom: [u8; 32],
    reserved: [u8; 12],
    private_flags: u32,
    stats: u32,
    tests: u32,
    eeprom: u32,
    registers: u32,
}

#[repr(C)]
#[derive(Default)]
struct LinkSettings {
    cmd: u32,
    supported: u32,
    advertising: u32,
    speed: u16,
    duplex: u8,
    port: u8,
    phy_address: u8,
    transceiver: u8,
    autoneg: u8,
    mdio_support: u8,
    max_tx: u32,
    max_rx: u32,
    speed_hi: u16,
    eth_tp_mdix: u8,
    eth_tp_mdix_ctrl: u8,
    lp_advertising: u32,
    reserved: [u32; 2],
}

fn name(value: &str) -> io::Result<[u8; 16]> {
    if value.is_empty()
        || value.len() >= 16
        || value
            .bytes()
            .any(|b| b == 0 || b == b'/' || b.is_ascii_whitespace())
    {
        return Err(invalid("invalid interface name"));
    }
    let mut name = [0; 16];
    name[..value.len()].copy_from_slice(value.as_bytes());
    Ok(name)
}

fn text(value: &[u8]) -> Option<String> {
    let end = value.iter().position(|&v| v == 0)?;
    let value = std::str::from_utf8(&value[..end]).ok()?;
    (!value.is_empty() && !value.chars().any(char::is_control)).then(|| value.to_owned())
}

const MAX_LINK_WORDS: usize = 127; // signed UAPI byte, all representable link modes

#[repr(C)]
struct ModernLink {
    cmd: u32,
    speed: u32,
    duplex: u8,
    port: u8,
    phy: u8,
    autoneg: u8,
    mdio: u8,
    mdix: u8,
    mdix_control: u8,
    words: i8,
    transceiver: u8,
    master_slave_config: u8,
    master_slave_state: u8,
    rate_matching: u8,
    reserved: [u32; 7],
    masks: [u32; MAX_LINK_WORDS * 3],
}

impl ModernLink {
    fn empty() -> Self {
        Self {
            cmd: 0x4c,
            speed: 0,
            duplex: 0,
            port: 0,
            phy: 0,
            autoneg: 0,
            mdio: 0,
            mdix: 0,
            mdix_control: 0,
            words: 0,
            transceiver: 0,
            master_slave_config: 0,
            master_slave_state: 0,
            rate_matching: 0,
            reserved: [0; 7],
            masks: [0; MAX_LINK_WORDS * 3],
        }
    }
}

fn request(socket: &OwnedFd, name: [u8; 16], data: *mut libc::c_void) -> io::Result<()> {
    let mut request = Ifreq {
        name,
        data,
        padding: [0; 16],
    };
    // Private call sites pass only fixed getter buffers whose lifetimes cover ioctl.
    if unsafe { libc::ioctl(socket.as_raw_fd(), 0x8946, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn interface_index(socket: &OwnedFd, name: [u8; 16]) -> io::Result<u32> {
    // The ifreq union is at offset 16; this getter writes an integer, not a pointer.
    let mut data = Ifreq {
        name,
        data: std::ptr::null_mut(),
        padding: [0; 16],
    };
    if unsafe { libc::ioctl(socket.as_raw_fd(), 0x8933, &mut data) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let value = data.data as usize as u32;
    if value == 0 || value > i32::MAX as u32 {
        return Err(invalid("invalid interface index"));
    }
    Ok(value)
}

fn modern_link(mut get: impl FnMut(&mut ModernLink) -> io::Result<()>) -> io::Result<ModernLink> {
    let mut link = ModernLink::empty();
    get(&mut link)?;
    let required = link
        .words
        .checked_neg()
        .filter(|v| *v > 0)
        .ok_or_else(|| invalid("invalid link mask handshake"))?;
    link.words = required;
    get(&mut link)?;
    if link.words != required {
        return Err(invalid("link mask size changed"));
    }
    Ok(link)
}

fn words(values: &[u32]) -> String {
    values
        .iter()
        .map(|v| format!("{v:08x}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn query(interface: &str) -> io::Result<NetworkInfo> {
    let name = name(interface)?;
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket just returned a unique owned descriptor.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let index = interface_index(&socket, name)?;
    let modern = modern_link(|link| request(&socket, name, (link as *mut ModernLink).cast()));
    let mut extra = std::collections::BTreeMap::new();
    let mut unavailable = Vec::new();
    if let Ok(link) = &modern {
        let n = link.words as usize;
        for (key, data) in [
            ("supportedLinkModeWords", &link.masks[..n]),
            ("advertisingLinkModeWords", &link.masks[n..2 * n]),
            ("peerAdvertisingLinkModeWords", &link.masks[2 * n..3 * n]),
        ] {
            extra.insert(key.into(), words(data));
        }
        for (key, value) in [
            ("duplexCode", link.duplex),
            ("mdioSupportBits", link.mdio),
            ("mdixCode", link.mdix),
            ("masterSlaveConfig", link.master_slave_config),
            ("masterSlaveState", link.master_slave_state),
            ("rateMatchingCode", link.rate_matching),
        ] {
            extra.insert(key.into(), value.to_string());
        }
    } else {
        unavailable.push("linkModes");
    }
    // Public UAPI consists of u32 words; request sizes are fixed, never driver supplied.
    for (command, names) in [
        (0x12, &["pauseAutoneg", "rxPause", "txPause"][..]),
        (
            0x50,
            &["activeFecBits", "configuredFecBits", "reserved"][..],
        ),
        (
            0x3c,
            &[
                "channelRxMaximum",
                "channelTxMaximum",
                "channelOtherMaximum",
                "channelCombinedMaximum",
                "channelRx",
                "channelTx",
                "channelOther",
                "channelCombined",
            ][..],
        ),
        (
            0x10,
            &[
                "ringRxMaximum",
                "ringRxMiniMaximum",
                "ringRxJumboMaximum",
                "ringTxMaximum",
                "ringRx",
                "ringRxMini",
                "ringRxJumbo",
                "ringTx",
            ][..],
        ),
        (
            0x44,
            &[
                "eeeSupportedLegacyBits",
                "eeeAdvertisedLegacyBits",
                "eeePeerAdvertisedLegacyBits",
                "eeeActive",
                "eeeEnabled",
                "eeeTxLpiEnabled",
                "eeeTxLpiTimerMicroseconds",
                "reserved",
                "reserved",
            ][..],
        ),
    ] {
        let mut data = [0_u32; 10];
        data[0] = command;
        if request(&socket, name, data.as_mut_ptr().cast()).is_ok() {
            for (key, value) in names.iter().zip(&data[1..]) {
                if *key != "reserved" {
                    extra.insert((*key).into(), value.to_string());
                }
            }
        } else {
            unavailable.push(names[0]);
        }
    }
    // GFEATURES reports available/requested/active/immutable bitsets for every
    // feature, not just the legacy 32-bit masks. Cap allocation and size races.
    let mut feature_header = [0x3a_u32, 0];
    if request(&socket, name, feature_header.as_mut_ptr().cast()).is_ok()
        && (1..=128).contains(&feature_header[1])
    {
        let blocks = feature_header[1] as usize;
        let mut data = vec![0_u32; 2 + 4 * blocks];
        data[0] = 0x3a;
        data[1] = blocks as u32;
        if request(&socket, name, data.as_mut_ptr().cast()).is_ok() && data[1] as usize == blocks {
            for (offset, key) in [
                "featureAvailableWords",
                "featureRequestedWords",
                "featureActiveWords",
                "featureImmutableWords",
            ]
            .iter()
            .enumerate()
            {
                let values: Vec<_> = data[2..]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|block| block[offset])
                    .collect();
                extra.insert((*key).into(), words(&values));
            }
        } else {
            unavailable.push("features");
        }
    } else {
        unavailable.push("features");
    }
    let mut driver = DriverInfo {
        cmd: 3,
        ..DriverInfo::default()
    }; // GDRVINFO
    let mut request = Ifreq {
        name,
        data: (&mut driver as *mut DriverInfo).cast(),
        padding: [0; 16],
    };
    // SAFETY: public ifreq/ethtool_drvinfo layouts; buffers stay live throughout ioctl.
    let driver_ok = unsafe { libc::ioctl(socket.as_raw_fd(), 0x8946, &mut request) } == 0;
    let mut link = LinkSettings {
        cmd: 1,
        ..LinkSettings::default()
    }; // GSET
    request.data = (&mut link as *mut LinkSettings).cast();
    let link_ok =
        modern.is_err() && unsafe { libc::ioctl(socket.as_raw_fd(), 0x8946, &mut request) } == 0;
    if !driver_ok && !link_ok && modern.is_err() {
        return Err(io::Error::last_os_error());
    }
    if interface_index(&socket, name)? != index {
        return Err(invalid("interface replaced during collection"));
    }
    let speed = modern.as_ref().map_or(
        u32::from(link.speed) | (u32::from(link.speed_hi) << 16),
        |v| v.speed,
    );
    let autoneg = modern.as_ref().map_or(link.autoneg, |v| v.autoneg);
    let port = modern.as_ref().map_or(link.port, |v| v.port);
    let current = modern.is_ok() || link_ok;
    Ok(NetworkInfo {
        interface_index: index,
        details: extra,
        unavailable,
        driver: driver_ok.then(|| text(&driver.driver)).flatten(),
        driver_version: driver_ok.then(|| text(&driver.version)).flatten(),
        firmware: driver_ok.then(|| text(&driver.firmware)).flatten(),
        speed_mbps: (current
            && speed > 0
            && speed != u32::MAX
            && (modern.is_ok() || speed != 0xffff))
            .then_some(speed),
        autoneg: (current && autoneg <= 1).then_some(autoneg == 1),
        port: current.then_some(port),
        // Legacy mask is explicitly labeled; it is not the full modern link-mode set.
        supported_legacy: link_ok.then_some(link.supported),
        advertising_legacy: link_ok.then_some(link.advertising),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modern_masks_cover_high_bits_and_reject_size_races() {
        assert_eq!(std::mem::offset_of!(ModernLink, masks), 48);
        let mut calls = 0;
        let link = modern_link(|link| {
            calls += 1;
            if calls == 1 {
                link.words = -4;
            } else {
                assert_eq!(link.words, 4);
                link.masks[3] = 0x8000_0000;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(
            words(&link.masks[..4]),
            "00000000:00000000:00000000:80000000"
        );
        assert!(
            modern_link(|v| {
                v.words = i8::MIN;
                Ok(())
            })
            .is_err()
        );
        let mut calls = 0;
        assert!(
            modern_link(|v| {
                calls += 1;
                v.words = if calls == 1 { -4 } else { 5 };
                Ok(())
            })
            .is_err()
        );
    }

    #[test]
    fn fixed_getter_layouts_and_name_bounds() {
        assert_eq!(size_of::<Ifreq>(), 40);
        assert_eq!(size_of::<DriverInfo>(), 196);
        assert_eq!(size_of::<LinkSettings>(), 44);
        assert_eq!(std::mem::offset_of!(Ifreq, data), 16);
        for value in ["", "../eth0", "eth0\0bad", "abcdefghijklmnop"] {
            assert!(name(value).is_err());
        }
        assert!(name("eth0.100").is_ok());
        assert_eq!(text(&[b'a', 0]), Some("a".into()));
        assert_eq!(text(b"a"), None);
    }
}
