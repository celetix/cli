use crate::{Kvm, linux::invalid};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    },
};

pub fn query() -> io::Result<Kvm> {
    let (major, minor) = crate::linux::device_number("/sys/class/misc/kvm/dev")?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/kvm")?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_char_device()
        || libc::major(metadata.rdev()) != major
        || libc::minor(metadata.rdev()) != minor
    {
        return Err(invalid("invalid KVM endpoint"));
    }
    // Fixed GET_API_VERSION and CHECK_EXTENSION only. Never create a VM/vCPU.
    let version = unsafe { libc::ioctl(file.as_raw_fd(), 0xae00, 0 as libc::c_ulong) };
    if version < 0 {
        return Err(io::Error::last_os_error());
    }
    if version != 12 {
        return Err(invalid("unsupported KVM API"));
    }
    let mut capabilities = BTreeMap::new();
    for (name, capability) in [
        ("userMemory", 3),
        ("recommendedVcpus", 9),
        ("maximumVcpus", 66),
        ("immediateExit", 136),
    ] {
        let value = unsafe { libc::ioctl(file.as_raw_fd(), 0xae03, capability as libc::c_ulong) };
        if value < 0 {
            return Err(io::Error::last_os_error());
        }
        capabilities.insert(name.into(), value as u32);
    }
    Ok(Kvm {
        api_version: version as u32,
        capabilities,
    })
}
