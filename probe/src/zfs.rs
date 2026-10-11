use crate::{
    Dataset, Pool, Vdev,
    linux::{invalid, library, symbol},
};
use std::{
    collections::HashSet,
    ffi::{CStr, c_char, c_int, c_uint, c_void},
    fs::OpenOptions,
    io,
    os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _},
    ptr,
};
type Handle = *mut c_void;
type Close = unsafe extern "C" fn(Handle);
type Name = unsafe extern "C" fn(Handle) -> *const c_char;
type Property = unsafe extern "C" fn(*const c_char) -> c_int;
type Get = unsafe extern "C" fn(Handle, c_int, *mut c_char, usize, *mut c_int, c_int) -> c_int;
type Config = unsafe extern "C" fn(Handle, *mut Handle) -> Handle;
type Number = unsafe extern "C" fn(Handle, *const c_char, *mut u64) -> c_int;
type Text = unsafe extern "C" fn(Handle, *const c_char, *mut *mut c_char) -> c_int;
type List = unsafe extern "C" fn(Handle, *const c_char, *mut Handle) -> c_int;
type Children = unsafe extern "C" fn(Handle, *const c_char, *mut *mut Handle, *mut c_uint) -> c_int;
type Numbers = unsafe extern "C" fn(Handle, *const c_char, *mut *mut u64, *mut c_uint) -> c_int;
struct Api {
    close: Close,
    name: Name,
    property: Property,
    get: Get,
    config: Config,
    number: Number,
    text: Text,
    list: List,
    children: Children,
    numbers: Numbers,
}
struct Context<'a> {
    api: &'a Api,
    pools: Vec<Pool>,
    error: Option<io::Error>,
    count: usize,
}

static SESSION: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn pools() -> io::Result<Vec<Pool>> {
    let _session = SESSION
        .lock()
        .map_err(|_| invalid("ZFS session unavailable"))?;
    // Require an already registered driver before opening its device, then pin
    // the open device before native initialization. Exec denial separately
    // blocks libzfs's userspace module-loading helpers, including version races.
    let (major, minor) = crate::linux::device_number("/sys/class/misc/zfs/dev")?;
    let device = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open("/dev/zfs")?;
    let metadata = device.metadata()?;
    if !metadata.file_type().is_char_device()
        || libc::major(metadata.rdev()) != major
        || libc::minor(metadata.rdev()) != minor
    {
        return Err(invalid("invalid ZFS endpoint"));
    }
    let lib = library("libzfs.so.4")?;
    let nvp = library("libnvpair.so.3")?;
    type Init = unsafe extern "C" fn() -> Handle;
    type Iterate = unsafe extern "C" fn(
        Handle,
        Option<extern "C" fn(Handle, Handle) -> c_int>,
        Handle,
    ) -> c_int;
    // SAFETY: public libzfs/libnvpair C ABI, no private structure layouts.
    let (init, fini, iterate): (Init, Close, Iterate) = unsafe {
        (
            symbol(&lib, b"libzfs_init\0")?,
            symbol(&lib, b"libzfs_fini\0")?,
            symbol(&lib, b"zpool_iter\0")?,
        )
    };
    let api = unsafe {
        Api {
            close: symbol(&lib, b"zpool_close\0")?,
            name: symbol(&lib, b"zpool_get_name\0")?,
            property: symbol(&lib, b"zpool_name_to_prop\0")?,
            get: symbol(&lib, b"zpool_get_prop\0")?,
            config: symbol(&lib, b"zpool_get_config\0")?,
            number: symbol(&nvp, b"nvlist_lookup_uint64\0")?,
            text: symbol(&nvp, b"nvlist_lookup_string\0")?,
            list: symbol(&nvp, b"nvlist_lookup_nvlist\0")?,
            children: symbol(&nvp, b"nvlist_lookup_nvlist_array\0")?,
            numbers: symbol(&nvp, b"nvlist_lookup_uint64_array\0")?,
        }
    };
    let handle = unsafe { init() };
    if handle.is_null() {
        return Err(io::Error::other("ZFS initialization unavailable"));
    }
    let mut context = Context {
        api: &api,
        pools: Vec::new(),
        error: None,
        count: 0,
    };
    // SAFETY: synchronous iteration; context, API and both libraries remain
    // alive; callback closes each independently owned pool handle exactly once.
    let status = unsafe {
        iterate(
            handle,
            Some(visit),
            (&mut context as *mut Context<'_>).cast(),
        )
    };
    let datasets = if status == 0 && context.error.is_none() {
        datasets(&lib, handle)
    } else {
        Ok(Vec::new())
    };
    unsafe { fini(handle) };
    let datasets = datasets?;
    for dataset in datasets {
        if let Some(pool) = context
            .pools
            .iter_mut()
            .find(|p| dataset.name.split('/').next() == Some(p.name.as_str()))
        {
            pool.datasets.push(dataset);
        } else {
            return Err(invalid("dataset pool changed during enumeration"));
        }
    }
    if let Some(error) = context.error {
        return Err(error);
    }
    if status != 0 {
        return Err(io::Error::other("ZFS enumeration incomplete"));
    }
    Ok(context.pools)
}

extern "C" fn visit(pool: Handle, opaque: Handle) -> c_int {
    if pool.is_null() || opaque.is_null() {
        return 1;
    }
    // SAFETY: zpool_iter callback contract; no pointer escapes this invocation.
    let context = unsafe { &mut *opaque.cast::<Context<'_>>() };
    let result = read_pool(pool, context);
    unsafe { (context.api.close)(pool) };
    match result {
        Ok(value) => {
            context.pools.push(value);
            0
        }
        Err(error) => {
            context.error = Some(error);
            1
        }
    }
}

fn string(pointer: *const c_char) -> io::Result<String> {
    if pointer.is_null() {
        return Err(invalid("missing native string"));
    }
    // SAFETY: only libzfs/libnvpair-owned NUL-terminated strings are passed.
    let value = unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .map_err(|_| invalid("invalid native string"))?;
    if value.len() > 1024 || value.chars().any(char::is_control) {
        return Err(invalid("invalid native string"));
    }
    Ok(value.to_owned())
}

fn property(api: &Api, pool: Handle, name: &CStr) -> Option<String> {
    let mut data = [0_u8; 128];
    let mut source = 0;
    let id = unsafe { (api.property)(name.as_ptr()) };
    if id < 0
        || unsafe {
            (api.get)(
                pool,
                id,
                data.as_mut_ptr().cast(),
                data.len(),
                &mut source,
                1,
            )
        } != 0
    {
        return None;
    }
    // Never scan beyond the caller-owned output buffer.
    let end = data.iter().position(|&b| b == 0)?;
    String::from_utf8(data[..end].to_vec()).ok()
}

fn number(api: &Api, list: Handle, key: &CStr) -> Option<u64> {
    let mut value = 0;
    (unsafe { (api.number)(list, key.as_ptr(), &mut value) } == 0).then_some(value)
}

fn read_pool(pool: Handle, context: &mut Context<'_>) -> io::Result<Pool> {
    if context.pools.len() >= 4096 {
        return Err(invalid("pool limit"));
    }
    let api = context.api;
    let name = string(unsafe { (api.name)(pool) })?;
    let guid = property(api, pool, c"guid")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| invalid("missing pool identity"))?;
    let numeric = |key| property(api, pool, key).and_then(|v| v.parse().ok());
    let config = unsafe { (api.config)(pool, ptr::null_mut()) };
    if config.is_null() {
        return Err(invalid("missing pool configuration"));
    }
    let mut root = ptr::null_mut();
    if unsafe { (api.list)(config, c"vdev_tree".as_ptr(), &mut root) } != 0 || root.is_null() {
        return Err(invalid("missing vdev tree"));
    }
    let mut devices = Vec::new();
    walk(
        api,
        root,
        None,
        0,
        &mut devices,
        &mut context.count,
        &mut HashSet::new(),
    )?;
    Ok(Pool {
        name,
        guid,
        size: numeric(c"size"),
        allocated: numeric(c"allocated"),
        free: numeric(c"free"),
        health: property(api, pool, c"health"),
        devices,
        datasets: Vec::new(),
    })
}

type Iterate =
    unsafe extern "C" fn(Handle, Option<extern "C" fn(Handle, Handle) -> c_int>, Handle) -> c_int;
type Numeric =
    unsafe extern "C" fn(Handle, c_int, *mut u64, *mut c_int, *mut c_char, usize) -> c_int;

struct DatasetContext {
    close: Close,
    name: Name,
    property: Property,
    numeric: Numeric,
    children: Iterate,
    kind: unsafe extern "C" fn(Handle) -> c_int,
    values: Vec<Dataset>,
    seen: HashSet<(String, u64)>,
    depth: usize,
    error: Option<io::Error>,
}

fn datasets(lib: &libloading::Library, handle: Handle) -> io::Result<Vec<Dataset>> {
    // All symbols are resolved before callbacks begin. No mounting, loading
    // keys, opening zvols, snapshot iteration or user-defined properties.
    let root: Iterate = unsafe { symbol(lib, b"zfs_iter_root\0")? };
    let mut context = unsafe {
        DatasetContext {
            close: symbol(lib, b"zfs_close\0")?,
            name: symbol(lib, b"zfs_get_name\0")?,
            property: symbol(lib, b"zfs_name_to_prop\0")?,
            numeric: symbol(lib, b"zfs_prop_get_numeric\0")?,
            children: symbol(lib, b"zfs_iter_filesystems\0")?,
            kind: symbol(lib, b"zfs_get_type\0")?,
            values: Vec::new(),
            seen: HashSet::new(),
            depth: 0,
            error: None,
        }
    };
    let rc = unsafe {
        root(
            handle,
            Some(visit_dataset),
            (&mut context as *mut DatasetContext).cast(),
        )
    };
    if let Some(error) = context.error {
        return Err(error);
    }
    if rc != 0 {
        return Err(io::Error::other("dataset enumeration incomplete"));
    }
    Ok(context.values)
}

extern "C" fn visit_dataset(handle: Handle, opaque: Handle) -> c_int {
    if handle.is_null() || opaque.is_null() {
        return 1;
    }
    // Synchronous callbacks exclusively own this context and each zfs handle.
    let context = unsafe { &mut *opaque.cast::<DatasetContext>() };
    let result = read_dataset(handle, context);
    unsafe { (context.close)(handle) };
    if let Err(error) = result {
        context.error = Some(error);
        1
    } else {
        0
    }
}

fn read_dataset(handle: Handle, context: &mut DatasetContext) -> io::Result<()> {
    if context.values.len() >= 4096 || context.depth >= 32 {
        return Err(invalid("dataset enumeration limit"));
    }
    let number = |key: &CStr| {
        let id = unsafe { (context.property)(key.as_ptr()) };
        let mut value = 0;
        (id >= 0
            && unsafe {
                (context.numeric)(handle, id, &mut value, ptr::null_mut(), ptr::null_mut(), 0)
            } == 0)
            .then_some(value)
    };
    let guid = number(c"guid").ok_or_else(|| invalid("dataset identity missing"))?;
    let name = string(unsafe { (context.name)(handle) })?;
    let pool = name
        .split('/')
        .next()
        .ok_or_else(|| invalid("dataset pool missing"))?;
    if !context.seen.insert((pool.to_owned(), guid)) {
        return Err(invalid("duplicate dataset identity"));
    }
    let kind = match unsafe { (context.kind)(handle) } {
        1 => "filesystem",
        4 => "volume",
        _ => return Err(invalid("unexpected dataset kind")),
    };
    context.values.push(Dataset {
        guid,
        name,
        kind: kind.into(),
        used: number(c"used"),
        available: number(c"available"),
        referenced: number(c"referenced"),
        quota: number(c"quota"),
        reservation: number(c"reservation"),
        refquota: number(c"refquota"),
        refreservation: number(c"refreservation"),
        volume_size: (kind == "volume").then(|| number(c"volsize")).flatten(),
    });
    context.depth += 1;
    let status = unsafe {
        (context.children)(
            handle,
            Some(visit_dataset),
            (context as *mut DatasetContext).cast(),
        )
    };
    context.depth -= 1;
    if status != 0 || context.error.is_some() {
        return Err(io::Error::other("dataset enumeration incomplete"));
    }
    Ok(())
}

fn walk(
    api: &Api,
    node: Handle,
    parent: Option<u64>,
    depth: usize,
    result: &mut Vec<Vdev>,
    count: &mut usize,
    seen: &mut HashSet<u64>,
) -> io::Result<()> {
    if node.is_null() || depth > 16 || *count >= 4096 {
        return Err(invalid("vdev tree limit"));
    }
    let guid = number(api, node, c"guid").ok_or_else(|| invalid("missing vdev identity"))?;
    if !seen.insert(guid) {
        return Err(invalid("duplicate vdev identity"));
    }
    let mut kind = ptr::null_mut();
    if unsafe { (api.text)(node, c"type".as_ptr(), &mut kind) } != 0 {
        return Err(invalid("missing vdev kind"));
    }
    let mut stats = ptr::null_mut();
    let mut length = 0;
    let stats =
        if unsafe { (api.numbers)(node, c"vdev_stats".as_ptr(), &mut stats, &mut length) } == 0 {
            if stats.is_null() || length > 256 {
                return Err(invalid("invalid vdev stats"));
            }
            // Public uint64 array, not a private C struct. Only the stable prefix
            // is interpreted, and each field requires its actual array length.
            unsafe { std::slice::from_raw_parts(stats, length as usize) }
        } else {
            &[]
        };
    result.push(Vdev {
        guid,
        parent,
        kind: string(kind)?,
        ashift: number(api, node, c"ashift"),
        state: stats.get(1).copied(),
        auxiliary: stats.get(2).copied(),
        allocated: stats.get(3).copied(),
        size: stats.get(4).copied(),
        read_errors: stats.get(20).copied(),
        write_errors: stats.get(21).copied(),
        checksum_errors: stats.get(22).copied(),
    });
    *count += 1;
    for key in [c"children", c"spares", c"l2cache"] {
        let mut children = ptr::null_mut();
        let mut length = 0;
        let rc = unsafe { (api.children)(node, key.as_ptr(), &mut children, &mut length) };
        if rc == libc::ENOENT {
            continue;
        }
        if rc != 0 || length as usize > 4096 - *count || (length != 0 && children.is_null()) {
            return Err(invalid("invalid vdev children"));
        }
        for index in 0..length as usize {
            // SAFETY: successful nvlist lookup guarantees length owned pointers,
            // borrowed for the lifetime of the pool's config (closed afterwards).
            walk(
                api,
                unsafe { *children.add(index) },
                Some(guid),
                depth + 1,
                result,
                count,
                seen,
            )?;
        }
    }
    Ok(())
}
