use crate::linux::invalid;
use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    },
};

use crate::DmStatus as Status;

#[repr(C)]
#[derive(Clone, Copy)]
struct Header {
    version: [u32; 3],
    size: u32,
    start: u32,
    count: u32,
    open_count: i32,
    flags: u32,
    event: u32,
    padding: u32,
    dev: u64,
    name: [u8; 128],
    uuid: [u8; 129],
    data: [u8; 7],
}
const _: () = assert!(size_of::<Header>() == 312);
const NOFLUSH: u32 = 1 << 11;
const TABLE: u32 = 1 << 4;
const FULL: u32 = 1 << 8;
const TABLE_STATUS: libc::c_ulong = 0xc138_fd0c;

fn control() -> io::Result<File> {
    let (major, minor) = crate::linux::device_number("/sys/class/misc/device-mapper/dev")?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/mapper/control")?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_char_device()
        || libc::major(metadata.rdev()) != major
        || libc::minor(metadata.rdev()) != minor
    {
        return Err(invalid("invalid device mapper control"));
    }
    Ok(file)
}

pub fn status(name: &str) -> io::Result<Status> {
    if name.is_empty()
        || name.len() >= 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+_.-".contains(&b))
    {
        return Err(invalid("invalid device mapper name"));
    }
    let file = control()?;
    let mut words = vec![0_u64; 8192]; // aligned, bounded 64 KiB ioctl buffer
    // SAFETY: Header contains only integer arrays; all-zero is valid. The buffer
    // has sufficient alignment/length and remains alive throughout the ioctl.
    let mut header: Header = unsafe { std::mem::zeroed() };
    header.version = [4, 0, 0];
    header.size = (words.len() * 8) as u32;
    header.start = size_of::<Header>() as u32;
    header.flags = NOFLUSH;
    header.name[..name.len()].copy_from_slice(name.as_bytes());
    unsafe {
        words.as_mut_ptr().cast::<Header>().write(header);
    }
    // Fixed STATUS operation only; NEVER DM_STATUS_TABLE or a key-bearing table read.
    if unsafe { libc::ioctl(file.as_raw_fd(), TABLE_STATUS, words.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: same initialized fixed allocation; decoder validates all kernel offsets.
    let bytes = unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 8) };
    decode(bytes)
}

fn decode(bytes: &[u8]) -> io::Result<Status> {
    if bytes.len() < size_of::<Header>() {
        return Err(invalid("short device mapper status"));
    }
    // SAFETY: length checked; unaligned read also supports test byte buffers.
    let header = unsafe { bytes.as_ptr().cast::<Header>().read_unaligned() };
    let end = header.size as usize;
    if header.version[0] != 4
        || header.flags & (TABLE | FULL) != 0
        || end > bytes.len()
        || end < size_of::<Header>()
        || header.count > 4096
        || header.start as usize > end
    {
        return Err(invalid("incomplete device mapper status"));
    }
    let mut cursor = header.start as usize;
    let mut targets = Vec::new();
    let mut thin_pools = Vec::new();
    for index in 0..header.count {
        if cursor < size_of::<Header>() || cursor.checked_add(40).is_none_or(|n| n > end) {
            return Err(invalid("invalid target offset"));
        }
        let next = u32::from_ne_bytes(bytes[cursor + 20..cursor + 24].try_into().unwrap()) as usize;
        let kind = &bytes[cursor + 24..cursor + 40];
        let length = kind
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| invalid("invalid target type"))?;
        let kind =
            std::str::from_utf8(&kind[..length]).map_err(|_| invalid("invalid target type"))?;
        if kind.is_empty()
            || !kind
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(invalid("invalid target type"));
        }
        if kind == "thin-pool" {
            let limit = if index + 1 < header.count {
                (header.start as usize)
                    .checked_add(next)
                    .filter(|n| *n <= end && *n > cursor + 40)
                    .ok_or_else(|| invalid("invalid target length"))?
            } else {
                end
            };
            let payload = &bytes[cursor + 40..limit];
            let terminator = payload
                .iter()
                .position(|v| *v == 0)
                .ok_or_else(|| invalid("unterminated thin status"))?;
            let text = std::str::from_utf8(&payload[..terminator])
                .map_err(|_| invalid("invalid thin status"))?;
            let mut fields = text.split_ascii_whitespace();
            fields
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(|| invalid("thin pool unavailable"))?;
            let (metadata_used_blocks, metadata_total_blocks) = usage(fields.next())?;
            let (data_used_blocks, data_total_blocks) = usage(fields.next())?;
            fields
                .next()
                .ok_or_else(|| invalid("missing held metadata root"))?;
            let mode = fields
                .next()
                .filter(|v| matches!(*v, "ro" | "rw" | "out_of_data_space"))
                .ok_or_else(|| invalid("unknown thin pool mode"))?;
            thin_pools.push(crate::ThinPoolStatus {
                start_sector: u64::from_ne_bytes(bytes[cursor..cursor + 8].try_into().unwrap()),
                metadata_used_blocks,
                metadata_total_blocks,
                data_used_blocks,
                data_total_blocks,
                mode: mode.into(),
            });
        }
        targets.push(kind.to_owned());
        if index + 1 < header.count {
            let next_cursor = (header.start as usize)
                .checked_add(next)
                .ok_or_else(|| invalid("target offset overflow"))?;
            if next_cursor < cursor + 40 {
                return Err(invalid("invalid target length"));
            }
            cursor = next_cursor;
        }
    }
    targets.sort();
    targets.dedup();
    Ok(Status {
        suspended: header.flags & 2 != 0,
        read_only: header.flags & 1 != 0,
        active: header.flags & (1 << 5) != 0,
        targets,
        thin_pools,
    })
}

fn usage(value: Option<&str>) -> io::Result<(u64, u64)> {
    let (used, total) = value
        .and_then(|v| v.split_once('/'))
        .ok_or_else(|| invalid("invalid thin usage"))?;
    let used: u64 = used.parse().map_err(|_| invalid("invalid thin usage"))?;
    let total: u64 = total.parse().map_err(|_| invalid("invalid thin usage"))?;
    if used > total || total == 0 {
        return Err(invalid("invalid thin usage"));
    }
    Ok((used, total))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn thin_pool_status_uses_reported_blocks_and_rejects_failed_or_invalid_payloads() {
        for (text, valid) in [
            (
                "3 1/10 20/100 - rw discard_passdown queue_if_no_space -",
                true,
            ),
            ("Fail", false),
            ("3 11/10 1/100 - rw", false),
            ("3 0/0 1/100 - rw", false),
            ("3 1/10 20/100 - out_of_data_space", true),
            ("3 1/10 20/100 - unknown", false),
        ] {
            let mut bytes = [0_u8; 512];
            bytes[0..4].copy_from_slice(&4_u32.to_ne_bytes());
            bytes[12..16].copy_from_slice(&512_u32.to_ne_bytes());
            bytes[16..20].copy_from_slice(&312_u32.to_ne_bytes());
            bytes[20..24].copy_from_slice(&1_u32.to_ne_bytes());
            bytes[28..32].copy_from_slice(&(NOFLUSH | 32).to_ne_bytes());
            bytes[336..345].copy_from_slice(b"thin-pool");
            bytes[352..352 + text.len()].copy_from_slice(text.as_bytes());
            let result = decode(&bytes);
            assert_eq!(result.is_ok(), valid, "{text}");
            if let Ok(status) = result {
                assert_eq!(status.thin_pools.len(), 1);
                assert_eq!(status.thin_pools[0].metadata_used_blocks, 1);
                assert_eq!(status.thin_pools[0].data_total_blocks, 100);
            }
        }
    }

    #[test]
    fn never_accept_table_payloads_or_unbounded_kernel_offsets() {
        let mut bytes = [0_u8; 352];
        bytes[0..4].copy_from_slice(&4_u32.to_ne_bytes());
        bytes[12..16].copy_from_slice(&352_u32.to_ne_bytes());
        bytes[16..20].copy_from_slice(&312_u32.to_ne_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_ne_bytes());
        bytes[28..32].copy_from_slice(&(NOFLUSH | 32).to_ne_bytes());
        bytes[336..341].copy_from_slice(b"crypt");
        let result = decode(&bytes).unwrap();
        assert_eq!(result.targets, ["crypt"]);
        assert!(result.active);
        bytes[28..32].copy_from_slice(&TABLE.to_ne_bytes());
        assert!(decode(&bytes).is_err());
        bytes[28..32].copy_from_slice(&NOFLUSH.to_ne_bytes());
        bytes[16..20].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(decode(&bytes).is_err());
    }
}
