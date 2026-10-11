//! Bounded SG_IO getters for kernel-enumerated SCSI disks. No SG arbitrary-CDB
//! API, SMART enable/self-test, START STOP UNIT or vendor passthrough is exported.
use crate::{DiskHealth, SmartAttribute, linux::invalid};
use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::AsRawFd as _,
        unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _},
    },
};

#[repr(C)]
struct SgIo {
    interface_id: i32,
    direction: i32,
    command_len: u8,
    max_sense_len: u8,
    iovec_count: u16,
    data_len: u32,
    data: *mut libc::c_void,
    command: *mut u8,
    sense: *mut u8,
    timeout: u32,
    flags: u32,
    pack_id: i32,
    user: *mut libc::c_void,
    status: u8,
    masked_status: u8,
    message_status: u8,
    sense_len: u8,
    host_status: u16,
    driver_status: u16,
    residual: i32,
    duration: u32,
    info: u32,
}

fn disk(name: &str) -> io::Result<File> {
    if !name
        .strip_prefix("sd")
        .is_some_and(|v| !v.is_empty() && v.len() <= 8 && v.bytes().all(|b| b.is_ascii_lowercase()))
    {
        return Err(invalid("invalid SCSI disk identity"));
    }
    let base = format!("/sys/class/block/{name}");
    if crate::linux::small(&format!("{base}/device/type"))?.trim() != "0"
        || crate::linux::small(&format!("{base}/device/power/runtime_status"))?.trim() != "active"
        || std::path::Path::new(&format!("{base}/partition")).exists()
    {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "disk is not an active direct-access device",
        ));
    }
    let (major, minor) = crate::linux::device_number(&format!("{base}/dev"))?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(format!("/dev/{name}"))?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_block_device()
        || libc::major(metadata.rdev()) != major
        || libc::minor(metadata.rdev()) != minor
    {
        return Err(invalid("disk identity changed"));
    }
    Ok(file)
}

struct Response {
    status: u8,
    sense: Vec<u8>,
    transferred: usize,
}

fn send(file: &File, command: &mut [u8], data: &mut [u8]) -> io::Result<Response> {
    let mut sense = [0; 64];
    let mut io = SgIo {
        interface_id: i32::from(b'S'),
        direction: if data.is_empty() { -1 } else { -3 },
        command_len: u8::try_from(command.len()).map_err(|_| invalid("CDB length"))?,
        max_sense_len: 64,
        iovec_count: 0,
        data_len: u32::try_from(data.len()).map_err(|_| invalid("data length"))?,
        data: data.as_mut_ptr().cast(),
        command: command.as_mut_ptr(),
        sense: sense.as_mut_ptr(),
        timeout: 1000,
        flags: 0,
        pack_id: 0,
        user: std::ptr::null_mut(),
        status: 0,
        masked_status: 0,
        message_status: 0,
        sense_len: 0,
        host_status: 0,
        driver_status: 0,
        residual: 0,
        duration: 0,
        info: 0,
    };
    // SAFETY: Linux sg_io_hdr_t ABI and synchronous caller-owned buffers.
    if unsafe { libc::ioctl(file.as_raw_fd(), 0x2285, &mut io) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if io.host_status != 0
        || !matches!(io.driver_status, 0 | 8)
        || (io.driver_status == 8 && io.status != 2)
        || io.message_status != 0
        || !matches!(io.status, 0 | 2)
        || usize::from(io.sense_len) > sense.len()
        || io.residual < 0
        || usize::try_from(io.residual).is_err()
        || io.residual as usize > data.len()
    {
        return Err(invalid("SCSI transport did not complete"));
    }
    Ok(Response {
        status: io.status,
        sense: sense[..usize::from(io.sense_len)].to_vec(),
        transferred: data.len() - io.residual as usize,
    })
}

// SAT ATA Return Descriptor: never infer successful ATA status from SCSI's
// CHECK CONDITION alone. Require descriptor sense, valid length and clear ERR/DF.
fn ata_return(sense: &[u8]) -> io::Result<[u8; 14]> {
    if sense.len() < 8
        || sense[0] & 0x7f != 0x72
        || !matches!(sense[1] & 0xf, 0 | 1)
        || sense[2] != 0
        || sense[3] != 0x1d
    {
        return Err(invalid("ATA return sense unavailable"));
    }
    let end = 8 + usize::from(sense[7]);
    if end > sense.len() {
        return Err(invalid("truncated sense"));
    }
    let mut offset = 8;
    while offset < end {
        let header = sense
            .get(offset..offset + 2)
            .ok_or_else(|| invalid("truncated descriptor"))?;
        let length = 2 + usize::from(header[1]);
        if offset + length > end {
            return Err(invalid("truncated descriptor"));
        }
        if header[0] == 9 {
            if length != 14 {
                return Err(invalid("ATA descriptor length"));
            }
            let descriptor: [u8; 14] = sense[offset..offset + 14].try_into().expect("fixed length");
            if descriptor[13] & 0x21 != 0 {
                return Err(io::Error::other("ATA command rejected"));
            }
            return Ok(descriptor);
        }
        offset += length;
    }
    Err(invalid("ATA return descriptor missing"))
}

fn ata_command(feature: u8, command: u8, data: bool) -> [u8; 16] {
    let mut cdb = [0; 16];
    cdb[0] = 0x85; // ATA PASS THROUGH (16)
    cdb[1] = if data { 4 << 1 } else { 3 << 1 }; // PIO data-in / non-data
    cdb[2] = if data { 0x2e } else { 0x20 }; // CK_COND; input, blocks, sector-count
    cdb[4] = feature;
    if data {
        cdb[6] = 1;
    }
    if command == 0xb0 {
        cdb[10] = 0x4f;
        cdb[12] = 0xc2;
    }
    cdb[14] = command;
    cdb
}

fn sat_command(feature: u8, command: u8, data: bool, short: bool) -> Vec<u8> {
    let long = ata_command(feature, command, data);
    if !short {
        return long.to_vec();
    }
    vec![
        0xa1, long[1], long[2], long[4], long[6], long[8], long[10], long[12], long[13], long[14],
        0, 0,
    ]
}

fn unsupported_cdb(response: &Response) -> bool {
    if response.status != 2 {
        return false;
    }
    let s = &response.sense;
    match s.first().map(|v| v & 0x7f) {
        Some(0x70) if s.len() >= 14 => s[2] & 15 == 5 && matches!(s[12], 0x20 | 0x24) && s[13] == 0,
        Some(0x72) if s.len() >= 4 => s[1] & 15 == 5 && matches!(s[2], 0x20 | 0x24) && s[3] == 0,
        _ => false,
    }
}

fn ata_data(file: &File, feature: u8, command: u8, short: bool) -> io::Result<[u8; 512]> {
    let mut data = [0; 512];
    let response = send(
        file,
        &mut sat_command(feature, command, true, short),
        &mut data,
    )?;
    if response.status != 0 {
        ata_return(&response.sense)?;
    }
    if response.transferred != 512 {
        return Err(invalid("short ATA read"));
    }
    Ok(data)
}

fn identify_text(data: &[u8; 512], begin: usize, end: usize) -> Option<String> {
    let bytes: Vec<_> = data[begin..end]
        .as_chunks::<2>()
        .0
        .iter()
        .flat_map(|v| [v[1], v[0]])
        .collect();
    let value = std::str::from_utf8(&bytes).ok()?.trim();
    (!value.is_empty() && !value.chars().any(char::is_control)).then(|| value.to_owned())
}

fn thresholds(data: &[u8]) -> io::Result<std::collections::BTreeMap<u8, u8>> {
    if data.len() != 512
        || data.iter().fold(0_u8, |n, b| n.wrapping_add(*b)) != 0
        || data[..2] == [0, 0]
    {
        return Err(invalid("invalid SMART thresholds"));
    }
    let mut result = std::collections::BTreeMap::new();
    for entry in data[2..362].as_chunks::<12>().0 {
        if entry[0] != 0 && result.insert(entry[0], entry[1]).is_some() {
            return Err(invalid("duplicate SMART threshold"));
        }
    }
    Ok(result)
}

fn ata(file: &File) -> io::Result<DiskHealth> {
    // CHECK POWER MODE is first. No IDENTIFY/SMART read is sent to a standby
    // disk or a bridge that cannot return trustworthy power-state registers.
    let mut response = send(file, &mut sat_command(0, 0xe5, false, false), &mut [])?;
    // Retry only a rejected CDB format, never a timeout, busy device, ATA error
    // or missing power registers. Both attempts are CHECK POWER MODE only.
    let short = unsupported_cdb(&response);
    if short {
        response = send(file, &mut sat_command(0, 0xe5, false, true), &mut [])?;
    }
    let power = ata_return(&response.sense)?[5];
    if !matches!(power, 0x80 | 0xff) {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "disk is in standby or unknown power mode",
        ));
    }
    let identify = ata_data(file, 0, 0xec, short)?;
    if identify[510] == 0xa5 && identify.iter().fold(0_u8, |n, b| n.wrapping_add(*b)) != 0 {
        return Err(invalid("invalid ATA identify checksum"));
    }
    let word = |index: usize| u16::from_le_bytes([identify[index * 2], identify[index * 2 + 1]]);
    if word(83) & 0xc000 != 0x4000 || word(82) & 1 == 0 || word(85) & 1 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SMART not already supported and enabled",
        ));
    }
    let mut result = DiskHealth {
        model: identify_text(&identify, 54, 94),
        firmware: identify_text(&identify, 46, 54),
        transport: if short { "ataSat12" } else { "ataSat16" },
        attributes: decode_smart(&ata_data(file, 0xd0, 0xb0, short)?)?,
        ..DiskHealth::default()
    };
    match ata_data(file, 0xd1, 0xb0, short).and_then(|data| thresholds(&data)) {
        Ok(thresholds) => {
            for attribute in &mut result.attributes {
                attribute.threshold = thresholds.get(&attribute.id).copied();
            }
        }
        Err(_) => result.issues.push("smart_thresholds_unavailable"),
    }
    match send(file, &mut sat_command(0xda, 0xb0, false, short), &mut [])
        .and_then(|response| ata_return(&response.sense))
    {
        Ok(registers) => {
            result.failing = match (registers[9], registers[11]) {
                (0x4f, 0xc2) => Some(false),
                (0xf4, 0x2c) => Some(true),
                _ => None,
            }
        }
        Err(_) => result.issues.push("smart_return_status_unavailable"),
    }
    crate::smart::interpret(&mut result);
    Ok(result)
}

pub fn decode_smart(data: &[u8]) -> io::Result<Vec<SmartAttribute>> {
    if data.len() != 512
        || data.iter().fold(0_u8, |sum, v| sum.wrapping_add(*v)) != 0
        || u16::from_le_bytes([data[0], data[1]]) == 0
    {
        return Err(invalid("invalid SMART data"));
    }
    let mut result = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for bytes in data[2..362].as_chunks::<12>().0 {
        if bytes[0] == 0 {
            continue;
        }
        if !seen.insert(bytes[0]) {
            return Err(invalid("duplicate SMART attribute"));
        }
        let mut raw = [0; 8];
        raw[..6].copy_from_slice(&bytes[5..11]);
        result.push(SmartAttribute {
            id: bytes[0],
            current: bytes[3],
            worst: bytes[4],
            raw: u64::from_le_bytes(raw),
            flags: u16::from_le_bytes([bytes[1], bytes[2]]),
            threshold: None,
        });
    }
    Ok(result)
}

fn log_page(file: &File, page: u8) -> io::Result<Vec<u8>> {
    let mut cdb = [0x4d, 0, 0x40 | page, 0, 0, 0, 0, 2, 0, 0]; // LOG SENSE current cumulative, 512 bytes
    let mut data = [0; 512];
    let response = send(file, &mut cdb, &mut data)?;
    if response.status != 0 || response.transferred < 4 {
        return Err(io::Error::other("LOG SENSE unavailable"));
    }
    let length = 4 + usize::from(u16::from_be_bytes([data[2], data[3]]));
    if data[0] & 0x3f != page || data[0] & 0x40 != 0 || length > response.transferred {
        return Err(invalid("invalid LOG SENSE page"));
    }
    Ok(data[..length].to_vec())
}

fn scsi(file: &File) -> io::Result<DiskHealth> {
    // TUR reports readiness without START STOP, media I/O or clearing sense.
    // Refuse NOT READY instead of spinning up the disk to obtain telemetry.
    if send(file, &mut [0; 6], &mut [])?.status != 0 {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "SCSI disk not ready",
        ));
    }
    let supported = log_page(file, 0)?;
    let mut result = DiskHealth {
        transport: "scsi",
        failing: None,
        temperature_celsius: None,
        attributes: Vec::new(),
        counters: Vec::new(),
        ..DiskHealth::default()
    };
    for page in [0x0d, 0x2f, 2, 3, 6] {
        if !supported[4..].contains(&page) {
            continue;
        }
        let Ok(data) = log_page(file, page) else {
            result.issues.push("scsi_log_page_unavailable");
            continue;
        };
        let Ok(parameters) = parameters(&data[4..]) else {
            result.issues.push("invalid_scsi_log_parameters");
            continue;
        };
        for (code, value) in parameters {
            match (page, code) {
                (0x0d, 0) if value.len() >= 2 && value[1] != 0xff => {
                    result.temperature_celsius = Some(value[1])
                }
                (0x2f, 0) if value.len() >= 2 => {
                    result.failing = match (value[0], value[1]) {
                        (0, 0) => Some(false),
                        (0x5d, _) => Some(true), // failure prediction threshold exceeded
                        _ => None,               // other ASC/ASCQ is not a generic failure flag
                    };
                    if value.len() >= 3 && value[2] != 0xff {
                        result.temperature_celsius = Some(value[2]);
                    }
                }
                (2 | 3, 0..=6) | (6, 0) if !value.is_empty() && value.len() <= 8 => {
                    let count = value.iter().fold(0_u64, |n, b| (n << 8) | u64::from(*b));
                    result
                        .counters
                        .push((format!("log{page}Parameter{code}"), count));
                    let label = if page == 6 {
                        "nonMediumErrors".into()
                    } else {
                        let prefix = if page == 2 { "write" } else { "read" };
                        let suffix = [
                            "ErrorsCorrectedWithoutDelay",
                            "ErrorsCorrectedWithDelay",
                            "Retries",
                            "ErrorsCorrected",
                            "CorrectionAlgorithmInvocations",
                            "ProcessedBytes",
                            "UncorrectedErrors",
                        ][usize::from(code)];
                        format!("{prefix}{suffix}")
                    };
                    result.counters.push((label, count));
                }
                _ => {}
            }
        }
    }
    Ok(result)
}

fn parameters(data: &[u8]) -> io::Result<Vec<(u16, &[u8])>> {
    let mut offset = 0;
    let mut result = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while offset < data.len() {
        let header = data
            .get(offset..offset + 4)
            .ok_or_else(|| invalid("short log parameter"))?;
        let code = u16::from_be_bytes([header[0], header[1]]);
        let end = offset + 4 + usize::from(header[3]);
        let value = data
            .get(offset + 4..end)
            .ok_or_else(|| invalid("short log value"))?;
        if !seen.insert(code) {
            return Err(invalid("duplicate log parameter"));
        }
        result.push((code, value));
        offset = end;
    }
    Ok(result)
}

fn sat_bridge(vendor: u16, product: u16, revision: u16) -> bool {
    // Known SAT-capable USB adapters. In particular, do not send ATA CDBs to
    // similarly named NVMe bridges or old JMicron vendor-command-only devices.
    match (vendor, product) {
        (
            0x152d,
            0x0561 | 0x0565 | 0x0567 | 0x0578 | 0x0579 | 0x0580 | 0x2351 | 0x2567 | 0x2590,
        ) => true,
        (0x152d, 0x2509) => revision == 0x0107,
        (0x174c, 0x55aa | 0x1153 | 0x1351 | 0x235c) | (0x174d, 0x1352) | (0x0080, 0x0578) => true,
        _ => false,
    }
}

fn usb_bridge(name: &str) -> Option<bool> {
    let device = std::fs::canonicalize(format!("/sys/class/block/{name}/device")).ok()?;
    for parent in device.ancestors().take(24) {
        let value = |file| {
            crate::linux::small(parent.join(file).to_str()?)
                .ok()
                .and_then(|v| u16::from_str_radix(&v, 16).ok())
        };
        if let (Some(vendor), Some(product)) = (value("idVendor"), value("idProduct")) {
            return Some(sat_bridge(vendor, product, value("bcdDevice").unwrap_or(0)));
        }
    }
    None
}

pub fn health(name: &str) -> io::Result<DiskHealth> {
    let file = disk(name)?;
    let vendor = crate::linux::small(&format!("/sys/class/block/{name}/device/vendor"))?;
    let bridge = usb_bridge(name);
    if bridge == Some(false) && vendor.trim() != "ATA" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "USB bridge transport is not in the read-only adapter table",
        ));
    }
    if vendor.trim() == "ATA" || bridge == Some(true) {
        ata(&file)
    } else {
        scsi(&file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridges_and_sat12_are_allowlisted_without_blind_vendor_probes() {
        assert!(sat_bridge(0x152d, 0x0578, 0x0100));
        assert!(!sat_bridge(0x152d, 0x0583, 0x0100));
        assert!(!sat_bridge(0x174c, 0x2362, 0x0100));
        assert!(!sat_bridge(0x152d, 0x2509, 0x0100));
        assert!(sat_bridge(0x152d, 0x2509, 0x0107));
        assert_eq!(
            sat_command(0xd0, 0xb0, true, true),
            [0xa1, 8, 0x2e, 0xd0, 1, 0, 0x4f, 0xc2, 0, 0xb0, 0, 0]
        );
        assert!(!unsupported_cdb(&Response {
            status: 2,
            sense: vec![0x72, 2, 4, 0],
            transferred: 0
        }));
        assert!(unsupported_cdb(&Response {
            status: 2,
            sense: vec![0x72, 5, 0x20, 0],
            transferred: 0
        }));
    }

    #[test]
    fn threshold_checksums_duplicates_and_identify_word_order_are_validated() {
        let mut data = [0_u8; 512];
        data[0] = 1;
        data[2] = 5;
        data[3] = 10;
        data[511] = 0_u8.wrapping_sub(data[..511].iter().fold(0_u8, |n, b| n.wrapping_add(*b)));
        assert_eq!(thresholds(&data).unwrap().get(&5), Some(&10));
        data[14] = 5;
        data[511] = 0_u8.wrapping_sub(data[..511].iter().fold(0_u8, |n, b| n.wrapping_add(*b)));
        assert!(thresholds(&data).is_err());
        data[14] = 0;
        assert!(thresholds(&data).is_err());
        assert!(thresholds(&data[..511]).is_err());
        let mut identify = [b' '; 512];
        for (at, bytes) in b"TEST MODEL".as_chunks::<2>().0.iter().enumerate() {
            identify[54 + at * 2..56 + at * 2].copy_from_slice(&[bytes[1], bytes[0]]);
        }
        assert_eq!(
            identify_text(&identify, 54, 94).as_deref(),
            Some("TEST MODEL")
        );
    }

    #[test]
    fn sat_getters_and_transport_layout_are_fixed() {
        assert_eq!(size_of::<SgIo>(), 88);
        assert_eq!(std::mem::offset_of!(SgIo, residual), 72);
        assert_eq!(ata_command(0, 0xe5, false)[14], 0xe5);
        let cdb = ata_command(0xd0, 0xb0, true);
        assert_eq!(
            (cdb[1], cdb[2], cdb[4], cdb[6], cdb[10], cdb[12]),
            (8, 0x2e, 0xd0, 1, 0x4f, 0xc2)
        );
        assert!(disk("../sda").is_err());
        assert!(disk("sda1").is_err());
    }

    #[test]
    fn sense_requires_complete_successful_ata_registers() {
        let mut sense = [0; 22];
        sense[0] = 0x72;
        sense[3] = 0x1d;
        sense[7] = 14;
        sense[8] = 9;
        sense[9] = 12;
        sense[13] = 0xff;
        assert_eq!(ata_return(&sense).unwrap()[5], 0xff);
        assert!(ata_return(&sense[..21]).is_err());
        sense[21] = 1;
        assert!(ata_return(&sense).is_err());
    }

    #[test]
    fn smart_checksum_duplicates_and_log_bounds() {
        let mut data = [0_u8; 512];
        data[0] = 1;
        data[2] = 5;
        data[5] = 100;
        data[6] = 99;
        data[7..13].fill(0xff);
        data[511] = 0_u8.wrapping_sub(data[..511].iter().fold(0_u8, |a, b| a.wrapping_add(*b)));
        let attributes = decode_smart(&data).unwrap();
        assert_eq!(attributes[0].raw, (1_u64 << 48) - 1);
        assert_eq!(attributes[0].current, 100);
        data[20] = 1;
        assert!(decode_smart(&data).is_err());
        assert!(parameters(&[0, 1, 0, 2, 7]).is_err());
        assert!(parameters(&[0, 1, 0, 0, 0, 1, 0, 0]).is_err());
        assert_eq!(parameters(&[0, 1, 0, 1, 7]).unwrap(), [(1, &[7][..])]);
    }
}
