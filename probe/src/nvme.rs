use crate::{NvmeHealth, decode_nvme_health, linux::invalid};
use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::AsRawFd as _,
        unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _},
    },
};

#[repr(C)]
#[derive(Default)]
struct AdminCommand {
    opcode: u8,
    flags: u8,
    reserved: u16,
    nsid: u32,
    cdw2: u32,
    cdw3: u32,
    metadata: u64,
    address: u64,
    metadata_len: u32,
    data_len: u32,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    cdw13: u32,
    cdw14: u32,
    cdw15: u32,
    timeout_ms: u32,
    result: u32,
}

fn controller(name: &str) -> io::Result<File> {
    let suffix = name
        .strip_prefix("nvme")
        .filter(|s| !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| invalid("invalid controller identity"))?;
    let _ = suffix;
    let (major, minor) = crate::linux::device_number(&format!("/sys/class/nvme/{name}/dev"))?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(format!("/dev/{name}"))?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_char_device()
        || libc::major(metadata.rdev()) != major
        || libc::minor(metadata.rdev()) != minor
    {
        return Err(invalid("controller identity changed"));
    }
    Ok(file)
}

fn smart_command(data: &mut [u8; 512]) -> AdminCommand {
    AdminCommand {
        opcode: 0x02,
        nsid: u32::MAX,
        address: data.as_mut_ptr() as u64,
        data_len: 512,
        cdw10: 2 | (1 << 15) | (127 << 16),
        timeout_ms: 1000,
        ..AdminCommand::default()
    }
}

pub fn health(name: &str) -> io::Result<NvmeHealth> {
    let file = controller(name)?;
    let mut data = [0_u8; 512];
    let mut command = smart_command(&mut data);
    const _: () = assert!(std::mem::size_of::<AdminCommand>() == 72);
    // SAFETY: Linux NVME_IOCTL_ADMIN_CMD, fixed read-only SMART command with
    // RAE=1; the live stack buffer spans data_len and outlives synchronous ioctl.
    let result = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            0xc048_4e41_u64 as libc::c_ulong,
            &mut command,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if result != 0 {
        return Err(io::Error::other("NVMe rejected SMART read"));
    }
    decode_nvme_health(&data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_retains_events_and_has_fixed_read_only_bounds() {
        let mut data = [0; 512];
        let command = smart_command(&mut data);
        assert_eq!(size_of::<AdminCommand>(), 72);
        assert_eq!(std::mem::offset_of!(AdminCommand, timeout_ms), 64);
        assert_eq!(command.opcode, 2);
        assert_eq!(command.nsid, u32::MAX);
        assert_eq!(command.data_len, 512);
        assert_eq!(command.cdw10, 2 | (1 << 15) | (127 << 16));
        assert_eq!(command.timeout_ms, 1000);
        assert_eq!(command.metadata_len, 0);
        assert!(controller("../sda").is_err());
        assert!(controller("nvme0n1").is_err());
    }
}
