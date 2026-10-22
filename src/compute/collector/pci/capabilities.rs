//! Bounded metadata/configuration reads only. Never map resourceN or probe BARs by writing.
use crate::compute::{
    collector::linux::Linux,
    profile::{
        PciDevice, Quantity,
        pci::{Bar, BarKind, BarLocation, BridgeBuses, Msi, Msix},
    },
};
use std::{
    fs::File,
    io::{self, Read as _},
    os::unix::fs::FileExt as _,
};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid PCI capability metadata",
    )
}

pub fn collect(linux: &mut Linux, base: &str, device: &mut PciDevice) {
    match resource_bars(linux, base) {
        Ok(bars) => device.bars = Some(bars),
        Err(_) => linux.issue(&format!("{base}/resource"), "pci_bars_unavailable"),
    }

    // Match the existing ACS policy: do not explicitly wake runtime-suspended devices.
    if linux
        .small(&format!("{base}/power/runtime_status"))
        .as_deref()
        != Some("active")
    {
        linux.issue(base, "pci_config_not_read_inactive_or_unknown");
        return;
    }
    let Ok(file) = File::open(linux.path(&format!("{base}/config"))) else {
        linux.issue(base, "pci_config_unavailable");
        return;
    };
    let mut read = |offset: u16| {
        if offset > 0xfc || !offset.is_multiple_of(4) {
            return Err(invalid());
        }
        let mut bytes = [0; 4];
        file.read_exact_at(&mut bytes, u64::from(offset))?;
        Ok(u32::from_le_bytes(bytes))
    };
    let Ok((identity, header, status)) = header(&mut read) else {
        linux.issue(base, "pci_config_header_unavailable");
        return;
    };

    match bridge(&mut read, header) {
        Ok(buses) => device.bridge_buses = buses,
        Err(_) => linux.issue(base, "pci_bridge_buses_unavailable"),
    }
    if let Ok(capabilities) = conventional(&mut read, header, status) {
        if let Some((kind, port)) = capabilities.express {
            device.express_type = Some(kind);
            device.port_number = port;
        }
        device.msi = Some(capabilities.msi);
        if capabilities.msix.valid(device.bars.as_deref()) {
            device.msix = Some(capabilities.msix);
        } else {
            linux.issue(base, "pci_msix_location_invalid");
        }
    } else {
        linux.issue(base, "pci_interrupt_capabilities_unavailable");
        linux.issue(base, "pcie_port_metadata_unavailable");
    }
    // Disappearance/identity replacement during the read cannot establish absence.
    let invalid_reason = if read(0).ok() != Some(identity) {
        Some("pci_identity_changed_during_read")
    } else if !device.valid_capabilities() {
        Some("pci_capabilities_invalid")
    } else {
        None
    };
    if let Some(reason) = invalid_reason {
        device.express_type = None;
        device.port_number = None;
        device.msi = None;
        device.msix = None;
        device.bridge_buses = None;
        device.bars = None;
        linux.issue(base, reason);
    }
}

fn resource_bars(linux: &Linux, base: &str) -> io::Result<Vec<Bar>> {
    let mut bytes = Vec::new();
    File::open(linux.path(&format!("{base}/resource")))?
        .take(4097)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err(invalid());
    }
    bars(std::str::from_utf8(&bytes).map_err(|_| invalid())?)
}

fn bars(text: &str) -> io::Result<Vec<Bar>> {
    let mut bars = Vec::new();
    let mut lines = text.lines();
    let mut upper_half = false;
    // Resource 6 is the expansion ROM; bridge windows start later. Neither is a BAR.
    for index in 0..6 {
        let mut fields = lines.next().ok_or_else(invalid)?.split_whitespace();
        let mut hex = || {
            u64::from_str_radix(
                fields.next().ok_or_else(invalid)?.trim_start_matches("0x"),
                16,
            )
            .map_err(|_| invalid())
        };
        let (start, end, flags) = (hex()?, hex()?, hex()?);
        if fields.next().is_some() {
            return Err(invalid());
        }
        if flags == 0 {
            if start != 0 || end != 0 {
                return Err(invalid());
            }
            upper_half = false;
            continue;
        }
        if upper_half {
            return Err(invalid());
        }
        let kind = match flags & 0x1f00 {
            0x100 => BarKind::Io,
            0x200 => BarKind::Memory,
            _ => return Err(invalid()),
        };
        let address_bits = if flags & 0x0010_0000 != 0 { 64 } else { 32 };
        let bar = Bar {
            index,
            kind,
            address_bits,
            prefetchable: flags & 0x2000 != 0,
            size_bytes: Quantity(
                end.checked_sub(start)
                    .and_then(|n| n.checked_add(1))
                    .ok_or_else(invalid)?,
            ),
        };
        if !bar.valid() {
            return Err(invalid());
        }
        upper_half = address_bits == 64;
        bars.push(bar);
    }
    Ok(bars)
}

fn header(read: &mut impl FnMut(u16) -> io::Result<u32>) -> io::Result<(u32, u8, u16)> {
    let identity = read(0)?;
    if matches!(identity & 0xffff, 0 | 0xffff) {
        return Err(invalid());
    }
    let header = u8::try_from((read(0x0c)? >> 16) & 0x7f).map_err(|_| invalid())?;
    if header > 2 {
        return Err(invalid());
    }
    let status = u16::try_from(read(4)? >> 16).map_err(|_| invalid())?;
    if status == u16::MAX {
        return Err(invalid());
    }
    Ok((identity, header, status))
}

fn bridge(
    read: &mut impl FnMut(u16) -> io::Result<u32>,
    header: u8,
) -> io::Result<Option<BridgeBuses>> {
    if header == 0 {
        return Ok(None);
    }
    let bytes = read(0x18)?.to_le_bytes();
    if bytes == [0xff; 4] || bytes[1] > bytes[2] {
        return Err(invalid());
    }
    Ok(Some(BridgeBuses {
        primary: bytes[0],
        secondary: bytes[1],
        subordinate: bytes[2],
    }))
}

#[derive(Default)]
struct Capabilities {
    msi: Msi,
    msix: Msix,
    express: Option<(u8, Option<u8>)>,
}

#[cfg(test)]
fn express(
    read: &mut impl FnMut(u16) -> io::Result<u32>,
    header: u8,
    status: u16,
) -> io::Result<Option<(u8, Option<u8>)>> {
    conventional(read, header, status).map(|value| value.express)
}

#[cfg(test)]
fn interrupts(
    read: &mut impl FnMut(u16) -> io::Result<u32>,
    header: u8,
    status: u16,
) -> io::Result<(Msi, Msix)> {
    conventional(read, header, status).map(|value| (value.msi, value.msix))
}

// One traversal shares overlap/cycle checks across PCIe, MSI and MSI-X capabilities.
#[allow(
    clippy::too_many_lines,
    reason = "Keep one bounded capability traversal and overlap map"
)]
fn conventional(
    read: &mut impl FnMut(u16) -> io::Result<u32>,
    header: u8,
    status: u16,
) -> io::Result<Capabilities> {
    let (mut msi, mut msix, mut express) = (None, None, None);
    if status & 0x10 == 0 {
        return Ok(Capabilities::default());
    }
    let mut offset = u16::try_from(read(if header == 2 { 0x14 } else { 0x34 })? & 0xff)
        .map_err(|_| invalid())?;
    if offset == 0 {
        return Err(invalid());
    }
    let mut seen = [false; 64];
    while offset != 0 {
        if !(if header == 2 { 0x48 } else { 0x40 }..=0xfc).contains(&offset)
            || !offset.is_multiple_of(4)
            || std::mem::replace(&mut seen[usize::from(offset / 4)], true)
        {
            return Err(invalid());
        }
        let value = read(offset)?;
        if value == u32::MAX {
            return Err(invalid());
        }
        let control = u16::try_from(value >> 16).map_err(|_| invalid())?;
        match value & 0xff {
            0x10 => {
                if express.is_some() || ![1, 2].contains(&(control & 15)) {
                    return Err(invalid());
                }
                let kind = ((control >> 4) & 15) as u8;
                if ![0, 1, 4, 5, 6, 7, 8, 9, 10].contains(&kind) {
                    return Err(invalid());
                }
                let no_link = matches!(kind, 9 | 10);
                // PCI_EXP register layouts: do not let a following capability alias
                // a slot/root register or the v2 device/link extension.
                let length = if control & 15 == 2 {
                    if control & 0x100 != 0 {
                        0x3c
                    } else if no_link {
                        0x2c
                    } else {
                        0x34
                    }
                } else if matches!(kind, 4 | 10) {
                    0x24
                } else if control & 0x100 != 0 {
                    0x1c
                } else if no_link {
                    12
                } else {
                    20
                };
                claim(&mut seen, offset, length)?;
                let port = if no_link {
                    None
                } else {
                    let caps = read(offset + 12)?;
                    if caps == u32::MAX {
                        return Err(invalid());
                    }
                    Some((caps >> 24) as u8)
                };
                express = Some((kind, port));
            }
            0x05 => {
                if msi.is_some() {
                    return Err(invalid());
                }
                let exponent = (control >> 1) & 7;
                if exponent > 5 {
                    return Err(invalid());
                }
                let address64 = control & 0x80 != 0;
                let masking = control & 0x100 != 0;
                let length = match (address64, masking) {
                    (true, true) => 24,
                    (false, true) => 20,
                    (true, false) => 14,
                    (false, false) => 10,
                };
                claim(&mut seen, offset, length)?;
                msi = Some(Msi {
                    supported: true,
                    max_vectors: Some(1 << exponent),
                    address64_bit: Some(control & 0x80 != 0),
                    per_vector_masking: Some(control & 0x100 != 0),
                });
            }
            0x11 => {
                if msix.is_some() || offset > 0xf4 {
                    return Err(invalid());
                }
                claim(&mut seen, offset, 12)?;
                let result = Msix {
                    supported: true,
                    max_vectors: Some((control & 0x7ff) + 1),
                    table: Some(location(read(offset + 4)?)),
                    pending_bit_array: Some(location(read(offset + 8)?)),
                };
                if !result.valid(None) {
                    return Err(invalid());
                }
                msix = Some(result);
            }
            _ => {}
        }
        offset = u16::try_from((value >> 8) & 0xff).map_err(|_| invalid())?;
    }
    Ok(Capabilities {
        msi: msi.unwrap_or_default(),
        msix: msix.unwrap_or_default(),
        express,
    })
}

fn claim(seen: &mut [bool; 64], offset: u16, length: u16) -> io::Result<()> {
    if offset + length > 256 {
        return Err(invalid());
    }
    let body = &mut seen[usize::from(offset / 4 + 1)..usize::from((offset + length).div_ceil(4))];
    if body.iter().any(|used| *used) {
        return Err(invalid());
    }
    body.fill(true);
    Ok(())
}

fn location(value: u32) -> BarLocation {
    BarLocation {
        bar_index: u8::try_from(value & 7).expect("three-bit BAR index"),
        offset_bytes: Quantity(u64::from(value & !7)),
    }
}

#[cfg(test)]
mod express_tests;
#[cfg(test)]
mod tests;
