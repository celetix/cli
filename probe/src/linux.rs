use libloading::Library;
use std::{fs, io, os::unix::fs::MetadataExt as _, path::Path};

pub fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn small(path: &str) -> io::Result<String> {
    use std::io::Read as _;
    let mut value = String::new();
    fs::File::open(path)?.take(129).read_to_string(&mut value)?;
    if value.len() > 128 {
        return Err(invalid("sysfs value exceeds limit"));
    }
    Ok(value.trim().to_owned())
}

pub fn device_number(path: &str) -> io::Result<(u32, u32)> {
    let value = small(path)?;
    let (major, minor) = value
        .trim()
        .split_once(':')
        .ok_or_else(|| invalid("invalid device number"))?;
    Ok((
        major
            .parse()
            .map_err(|_| invalid("invalid device number"))?,
        minor
            .parse()
            .map_err(|_| invalid("invalid device number"))?,
    ))
}

pub fn library(name: &str) -> io::Result<Library> {
    for directory in [
        "/usr/lib/x86_64-linux-gnu",
        "/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/usr/lib64",
        "/lib64",
        "/usr/lib",
        "/lib",
    ] {
        let Ok(path) = fs::canonicalize(Path::new(directory).join(name)) else {
            continue;
        };
        if !path
            .ancestors()
            .all(|part| fs::metadata(part).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0))
        {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        // SAFETY: only fixed system-library names in root-owned, non-writable
        // ancestors; callers retain Library for every borrowed symbol/handle.
        return unsafe { Library::new(path) }.map_err(|_| invalid("native library could not load"));
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "native library unavailable",
    ))
}

pub unsafe fn symbol<T: Copy>(library: &Library, name: &[u8]) -> io::Result<T> {
    // SAFETY: each call site supplies the documented C function signature.
    unsafe { library.get::<T>(name) }
        .map(|value| *value)
        .map_err(|_| invalid("native API unavailable"))
}

pub fn deny_exec() -> io::Result<()> {
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc000_00b7;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return Err(io::Error::from(io::ErrorKind::Unsupported));
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        const DENY: u32 = 0x0005_0000 | libc::EPERM as u32;
        let statement = |code, k| libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        };
        let equal = |k| libc::sock_filter {
            code: 0x15,
            jt: 0,
            jf: 1,
            k,
        };
        let mut filters = [
            statement(0x20, 4), // seccomp_data.arch
            libc::sock_filter {
                code: 0x15,
                jt: 1,
                jf: 0,
                k: ARCH,
            },
            statement(0x06, 0x8000_0000), // kill on another syscall ABI
            statement(0x20, 0),
            libc::sock_filter {
                code: 0x35,
                jt: 0,
                jf: 1,
                k: 0x4000_0000,
            },
            statement(0x06, DENY), // reject x32 syscall ABI too
            equal(libc::SYS_execve as u32),
            statement(0x06, DENY),
            equal(libc::SYS_execveat as u32),
            statement(0x06, DENY),
            statement(0x06, 0x7fff_0000),
        ];
        let program = libc::sock_fprog {
            len: filters.len() as u16,
            filter: filters.as_mut_ptr(),
        };
        // SAFETY: fixed valid BPF instructions; kernel copies the complete local
        // program before returning. TSYNC covers already-existing runtime threads.
        unsafe {
            if libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            let result = libc::syscall(libc::SYS_seccomp, 1, 1, &program);
            if result != 0 {
                return Err(if result < 0 {
                    io::Error::last_os_error()
                } else {
                    io::Error::from(io::ErrorKind::PermissionDenied)
                });
            }
        }
        Ok(())
    }
}
