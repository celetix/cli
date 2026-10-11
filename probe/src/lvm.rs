use crate::linux::{invalid, library, symbol};
use std::{
    ffi::{CStr, c_char, c_int, c_void},
    io,
    sync::Mutex,
};

const LIMIT: usize = 240_000;
static SESSION: Mutex<()> = Mutex::new(());
static OUTPUT: Mutex<Capture> = Mutex::new(Capture {
    bytes: Vec::new(),
    failed: false,
});
struct Capture {
    bytes: Vec<u8>,
    failed: bool,
}

extern "C" fn capture(
    level: c_int,
    _file: *const c_char,
    _line: c_int,
    _error: c_int,
    message: *const c_char,
) {
    let Ok(mut output) = OUTPUT.lock() else {
        return;
    };
    if message.is_null() {
        output.failed = true;
        return;
    }
    if level == 2 || level == 3 {
        output.failed = true;
    }
    if level != 4 {
        return;
    }
    // SAFETY: native logger supplies a borrowed NUL-terminated message valid
    // for the duration of this callback. Never retain its pointer or unwind.
    let bytes = unsafe { CStr::from_ptr(message) }.to_bytes();
    // liblvm2cmd emits this exact confirmation at PRINT before the JSON when
    // activation=0 is requested. Do not suppress any other warning or error.
    if bytes == b"WARNING: Activation disabled. No device-mapper interaction will be attempted." {
        return;
    }
    if bytes.len() > LIMIT.saturating_sub(output.bytes.len()) {
        output.failed = true;
        return;
    }
    output.bytes.extend_from_slice(bytes);
}

type Log =
    unsafe extern "C" fn(Option<extern "C" fn(c_int, *const c_char, c_int, c_int, *const c_char)>);
type Run = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;

pub fn report() -> io::Result<serde_json::Value> {
    let _session = SESSION
        .lock()
        .map_err(|_| invalid("LVM session unavailable"))?;
    let lib = library("liblvm2cmd.so.2.03")?;
    // SAFETY: documented lvm2cmd.h signatures. A NULL handle delegates both
    // allocation and destruction to lvm2_run; never Box a C-owned allocation.
    let (log, run): (Log, Run) = unsafe {
        (
            symbol(&lib, b"lvm2_log_fn\0")?,
            symbol(&lib, b"lvm2_run\0")?,
        )
    };
    reset()?;
    let query = c"fullreport --all --readonly --nolocking --nohints --reportformat json --units b --nosuffix --config 'global { activation=0 metadata_read_only=1 } backup { backup=0 archive=0 }' --configreport vg -o vg_uuid,vg_name,vg_size,vg_free,vg_extent_size,vg_seqno,vg_missing_pv_count --configreport pv -o pv_uuid,pv_name,pv_size,pv_free,vg_uuid --configreport lv -o lv_uuid,lv_name,lv_size,vg_uuid,lv_attr,pool_lv_uuid,data_lv_uuid,metadata_lv_uuid,origin_uuid --configreport seg -o lv_uuid,vg_uuid,segtype,seg_start,seg_size,devices";
    let status = unsafe {
        log(Some(capture));
        let status = run(std::ptr::null_mut(), query.as_ptr());
        log(None);
        status
    };
    // Always drain, including failure. No Completed-log marker or condition
    // variable, and no failed response can become a subsequent success.
    let mut output = OUTPUT
        .lock()
        .map_err(|_| invalid("LVM output unavailable"))?;
    let bytes = std::mem::take(&mut output.bytes);
    let failed = std::mem::replace(&mut output.failed, false);
    if status != 1 || failed {
        return Err(io::Error::other("LVM read incomplete"));
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid("invalid LVM report"))
}

fn reset() -> io::Result<()> {
    let mut output = OUTPUT
        .lock()
        .map_err(|_| invalid("LVM output unavailable"))?;
    output.bytes.clear();
    output.failed = false;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn callback_is_bounded_and_does_not_require_utf8() {
        let _guard = SESSION.lock().unwrap();
        reset().unwrap();
        capture(
            4,
            std::ptr::null(),
            0,
            0,
            c"WARNING: Activation disabled. No device-mapper interaction will be attempted."
                .as_ptr(),
        );
        assert!(OUTPUT.lock().unwrap().bytes.is_empty());
        capture(4, std::ptr::null(), 0, 0, c"old failed output".as_ptr());
        capture(3, std::ptr::null(), 0, 0, c"failure".as_ptr());
        reset().unwrap();
        assert!(OUTPUT.lock().unwrap().bytes.is_empty());
        let malformed = [255_u8, 0];
        capture(4, std::ptr::null(), 0, 0, malformed.as_ptr().cast());
        assert_eq!(OUTPUT.lock().unwrap().bytes, [255]);
        OUTPUT.lock().unwrap().bytes.resize(LIMIT, b'x');
        capture(4, std::ptr::null(), 0, 0, c"overflow".as_ptr());
        assert!(OUTPUT.lock().unwrap().failed);
        assert_eq!(OUTPUT.lock().unwrap().bytes.len(), LIMIT);
        reset().unwrap();
    }
}
