//! Fixed read-only local/IPMB IPMI getters. No arbitrary/OEM commands, LAN,
//! controller configuration, SDR reservations, SEL clearing or power control.
use crate::{
    Bmc, BmcEvent, BmcSensor,
    ipmi_sdr::{Inventory, Route, convert},
    linux::invalid,
};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io,
    os::{
        fd::AsRawFd as _,
        unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[repr(C)]
struct Address {
    kind: i32,
    channel: i16,
    first: u8,
    second: u8,
}

#[repr(C)]
struct Message {
    netfn: u8,
    command: u8,
    length: u16,
    data: *mut u8,
}

#[repr(C)]
struct Request {
    address: *mut Address,
    address_len: u32,
    id: libc::c_long,
    message: Message,
}

#[repr(C)]
struct TimedRequest {
    request: Request,
    retries: i32,
    retry_ms: u32,
}

#[repr(C)]
struct Response {
    kind: i32,
    address: *mut u8,
    address_len: u32,
    id: libc::c_long,
    message: Message,
}

struct Session {
    file: File,
    sequence: libc::c_long,
    deadline: Instant,
    channels: BTreeMap<u8, bool>,
}

#[derive(Clone, Copy)]
enum Getter {
    DeviceId,
    DeviceGuid,
    Channel(u8),
    SdrInfo,
    Sdr(u16, u8, u8),
    Sensor(Route, u8),
    Thresholds(Route, u8),
    Factors(Route, u8, u8),
    SelInfo,
    LastEvent,
}

impl Session {
    fn open(index: u8) -> io::Result<Self> {
        if index > 15 {
            return Err(invalid("invalid local IPMI index"));
        }
        let (major, minor) =
            crate::linux::device_number(&format!("/sys/class/ipmi/ipmi{index}/dev"))?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(format!("/dev/ipmi{index}"))?;
        let metadata = file.metadata()?;
        if !metadata.file_type().is_char_device()
            || libc::major(metadata.rdev()) != major
            || libc::minor(metadata.rdev()) != minor
        {
            return Err(invalid("IPMI endpoint changed"));
        }
        Ok(Self {
            file,
            sequence: 0,
            deadline: Instant::now() + Duration::from_millis(1400),
            channels: BTreeMap::new(),
        })
    }

    fn get(&mut self, getter: Getter) -> io::Result<Vec<u8>> {
        let local = Route {
            channel: 15,
            owner: 0x20,
            lun: 0,
        };
        let (netfn, command, route, mut payload) = match getter {
            Getter::DeviceId => (6, 1, local, vec![]),
            Getter::DeviceGuid => (6, 0x37, local, vec![]),
            Getter::Channel(channel) => (6, 0x42, local, vec![channel]),
            Getter::SdrInfo => (10, 0x20, local, vec![]),
            Getter::Sdr(id, offset, count) => {
                let [lo, hi] = id.to_le_bytes();
                (10, 0x23, local, vec![0, 0, lo, hi, offset, count])
            }
            Getter::Sensor(route, number) => (4, 0x2d, route, vec![number]),
            Getter::Thresholds(route, number) => (4, 0x27, route, vec![number]),
            Getter::Factors(route, number, raw) => (4, 0x23, route, vec![number, raw]),
            Getter::SelInfo => (10, 0x40, local, vec![]),
            Getter::LastEvent => (10, 0x43, local, vec![0, 0, 0xff, 0xff, 0, 0xff]),
        };
        if !route.valid() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "sensor route is not a hardware IPMB endpoint",
            ));
        }
        if !route.local() {
            if !self.channels.contains_key(&route.channel) {
                let info = self.get(Getter::Channel(route.channel))?;
                let ipmb = info.len() >= 3
                    && info[0] & 15 == route.channel
                    && info[1] & 0x7f == 1
                    && info[2] & 0x1f == 1;
                self.channels.insert(route.channel, ipmb);
            }
            if !self.channels[&route.channel] {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "channel is not IPMB",
                ));
            }
        }
        if Instant::now() >= self.deadline {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        self.sequence += 1;
        let mut address = if route.local() {
            Address {
                kind: 0x0c,
                channel: 15,
                first: route.lun,
                second: 0,
            }
        } else {
            Address {
                kind: 1,
                channel: i16::from(route.channel),
                first: route.owner,
                second: route.lun,
            }
        };
        let expected_address = (address.kind, address.channel, address.first, address.second);
        let mut request = TimedRequest {
            request: Request {
                address: &mut address,
                address_len: size_of::<Address>() as u32,
                id: self.sequence,
                message: Message {
                    netfn,
                    command,
                    length: payload.len() as u16,
                    data: payload.as_mut_ptr(),
                },
            },
            retries: 0,
            retry_ms: 200,
        };
        // Public Linux IPMI ABI. All buffers outlive synchronous ioctl copying;
        // only the getter enum above can select an IPMI command or route.
        if unsafe {
            libc::ioctl(
                self.file.as_raw_fd(),
                0x8030_6915_u64 as libc::c_ulong,
                &mut request,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let end = self
            .deadline
            .min(Instant::now() + Duration::from_millis(200));
        loop {
            let remaining = end.saturating_duration_since(Instant::now()).as_millis() as i32;
            if remaining == 0 {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            let mut poll = libc::pollfd {
                fd: self.file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut poll, 1, remaining) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            if rc == 0 {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            if poll.revents & libc::POLLIN == 0 {
                return Err(io::Error::other("IPMI endpoint unavailable"));
            }
            let mut data = [0; 1024];
            let mut addr = [0; 40];
            let mut response = Response {
                kind: 0,
                address: addr.as_mut_ptr(),
                address_len: addr.len() as u32,
                id: 0,
                message: Message {
                    netfn: 0,
                    command: 0,
                    length: data.len() as u16,
                    data: data.as_mut_ptr(),
                },
            };
            if unsafe {
                libc::ioctl(
                    self.file.as_raw_fd(),
                    0xc030_690c_u64 as libc::c_ulong,
                    &mut response,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            // A timed-out older request may arrive later. Drain it without
            // attributing its data to this command, under the same deadline.
            if response.id != self.sequence || response.kind != 1 {
                continue;
            }
            if response.message.netfn != netfn + 1
                || response.message.command != command
                || response.message.length == 0
                || usize::from(response.message.length) > data.len()
                || !(8..=40).contains(&response.address_len)
            {
                return Err(invalid("IPMI response does not match request"));
            }
            let got = (
                i32::from_ne_bytes(addr[..4].try_into().unwrap()),
                i16::from_ne_bytes(addr[4..6].try_into().unwrap()),
                addr[6],
                if route.local() { 0 } else { addr[7] },
            );
            if got != expected_address {
                return Err(invalid("IPMI response route mismatch"));
            }
            if data[0] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "IPMI getter rejected",
                ));
            }
            return Ok(data[1..usize::from(response.message.length)].to_vec());
        }
    }
}

fn sdr(get: &mut impl FnMut(Getter) -> io::Result<Vec<u8>>, id: u16) -> io::Result<(u16, Vec<u8>)> {
    match get(Getter::Sdr(id, 0, 0xff)) {
        Ok(bytes) if bytes.len() >= 7 && bytes.len() == usize::from(bytes[6]) + 7 => {
            return Ok((
                u16::from_le_bytes([bytes[0], bytes[1]]),
                bytes[2..].to_vec(),
            ));
        }
        Ok(_) => return Err(invalid("invalid SDR length")),
        Err(error) if error.kind() != io::ErrorKind::Unsupported => return Err(error),
        Err(_) => {}
    }
    // Some controllers cap each reply. Header and chunks share the same next-ID
    // and are accepted only after the final repository-generation check.
    let header = get(Getter::Sdr(id, 0, 5))?;
    if header.len() != 7 {
        return Err(invalid("short SDR header"));
    }
    let next = u16::from_le_bytes([header[0], header[1]]);
    let length = usize::from(header[6]) + 5;
    let mut record = header[2..].to_vec();
    while record.len() < length {
        let size = (length - record.len()).min(16);
        let chunk = get(Getter::Sdr(
            id,
            u8::try_from(record.len()).map_err(|_| invalid("SDR offset limit"))?,
            size as u8,
        ))?;
        if chunk.len() != size + 2 || chunk[..2] != header[..2] {
            return Err(invalid("SDR chunk changed"));
        }
        record.extend_from_slice(&chunk[2..]);
    }
    Ok((next, record))
}

fn inventory(session: &mut Session, cache: &mut Inventory, identity: &[u8]) -> io::Result<()> {
    let info = session.get(Getter::SdrInfo)?;
    cache.scope(identity, &info)?;
    if cache.complete {
        return Ok(());
    }
    let began = Instant::now();
    let mut page = Vec::new();
    let mut next = cache.next;
    for _ in 0..64 {
        if began.elapsed() > Duration::from_millis(300)
            || session.deadline.saturating_duration_since(Instant::now())
                < Duration::from_millis(450)
        {
            break;
        }
        let (successor, record) = sdr(&mut |request| session.get(request), next)?;
        page.push((next, successor, record));
        next = successor;
        if next == 0xffff {
            break;
        }
    }
    let after = session.get(Getter::SdrInfo)?;
    if after.len() < 14 || info[..3] != after[..3] || info[5..13] != after[5..13] {
        cache.scope(identity, &after)?;
        return Err(invalid("SDR repository changed"));
    }
    cache.commit(page)
}

fn value(session: &mut Session, route: Route, number: u8, record: &[u8], raw: u8) -> Option<f64> {
    if record.len() < 25 {
        return None;
    }
    if record[18] & 0x7f < 0x70 {
        return convert(record, raw);
    }
    // Dynamic/OEM linearization uses the standard per-reading factor getter.
    // Fetch again for each threshold; factors for one raw reading are not global.
    let factors = session.get(Getter::Factors(route, number, raw)).ok()?;
    if factors.len() != 7 {
        return None;
    }
    let mut adjusted = record.to_vec();
    adjusted[18] = 0;
    adjusted[19..25].copy_from_slice(&factors[1..7]);
    convert(&adjusted, raw)
}

fn read_sensor(
    session: &mut Session,
    definition: &crate::ipmi_sdr::Definition,
    sensor: &mut BmcSensor,
) -> io::Result<()> {
    if definition.kind == 3 {
        return Ok(());
    }
    let route = Route {
        channel: sensor.channel,
        owner: sensor.owner,
        lun: sensor.lun,
    };
    let reading = session.get(Getter::Sensor(route, sensor.number))?;
    if reading.len() < 3 {
        return Err(invalid("short sensor reading"));
    }
    sensor.observed_at = Some(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid("invalid clock"))?
            .as_secs(),
    );
    sensor.scanning = Some(reading[1] & 0x40 == 0);
    if reading[1] & 0x60 != 0 {
        return Ok(());
    }
    if definition.kind == 1 && definition.record[15] >> 6 != 3 {
        sensor.raw = Some(reading[0]);
        sensor.value = value(
            session,
            route,
            sensor.number,
            &definition.record,
            reading[0],
        );
    }
    let mask = if sensor.event_type == 1 {
        0x3f
    } else if reading.len() >= 4 {
        0x7fff
    } else {
        0xff
    };
    sensor.state_valid_mask = Some(mask);
    sensor.state_bits =
        Some((u16::from(reading[2]) | (u16::from(*reading.get(3).unwrap_or(&0)) << 8)) & mask);
    if definition.kind == 1 && sensor.event_type == 1 {
        let thresholds = session.get(Getter::Thresholds(route, sensor.number))?;
        if thresholds.len() != 7 {
            return Err(invalid("short sensor thresholds"));
        }
        for (index, &raw) in thresholds[1..].iter().enumerate() {
            if thresholds[0] & (1 << index) != 0
                && let Some(value) = value(session, route, sensor.number, &definition.record, raw)
            {
                sensor.thresholds.push((index as u8, value));
            }
        }
    }
    if sensor.raw.is_some() && sensor.value.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "sensor conversion unavailable",
        ));
    }
    Ok(())
}

fn event(data: &[u8]) -> Option<BmcEvent> {
    if data.len() != 18 || data[4] != 2 {
        return None;
    }
    Some(BmcEvent {
        record_id: u16::from_le_bytes([data[2], data[3]]),
        timestamp: u32::from_le_bytes(data[5..9].try_into().ok()?),
        sensor_type: data[12],
        sensor_number: data[13],
        event_type: data[14] & 0x7f,
        deassertion: data[14] & 128 != 0,
        data: [data[15], data[16], data[17]],
    })
}

pub fn snapshot(index: u8, cache: &mut Inventory) -> io::Result<Bmc> {
    let mut session = Session::open(index)?;
    let id = session.get(Getter::DeviceId)?;
    if id.len() < 11 {
        return Err(invalid("short BMC identity"));
    }
    let mut identity = id.clone();
    if let Ok(guid) = session.get(Getter::DeviceGuid)
        && guid.len() == 16
    {
        identity.extend(guid);
    }
    let valid = inventory(&mut session, cache, &identity).is_ok();
    let mut result = Bmc {
        device_id: id[0],
        firmware_major: id[2] & 0x7f,
        firmware_minor_bcd: id[3],
        ipmi_version: id[4],
        manufacturer_id: u32::from(id[6]) | (u32::from(id[7]) << 8) | (u32::from(id[8]) << 16),
        product_id: u16::from_le_bytes([id[9], id[10]]),
        sensors: Vec::new(),
        sel_entries: None,
        sel_overflow: None,
        last_event: None,
        partial: !valid || !cache.complete,
        inventory_complete: valid && cache.complete,
        oem_records: Vec::new(),
    };
    if valid {
        // Copy descriptors only. Cached readings are never reused as current.
        result.sensors = cache
            .definitions
            .iter()
            .map(|definition| definition.sensor.clone())
            .collect();
        result.oem_records.clone_from(&cache.opaque);
        if !cache.opaque.is_empty() {
            result.partial = true;
        }
        let count = cache.definitions.len();
        let mut read = 0;
        while read < count
            && read < 32
            && session.deadline.saturating_duration_since(Instant::now())
                > Duration::from_millis(450)
        {
            let index = cache.reading_cursor % count;
            cache.reading_cursor = (index + 1) % count;
            if read_sensor(
                &mut session,
                &cache.definitions[index],
                &mut result.sensors[index],
            )
            .is_err()
            {
                result.partial = true;
            }
            read += 1;
        }
        if read < count {
            result.partial = true;
        }
        // The repository can change while readings/factors are in flight too.
        // Do not publish readings converted with a prior sensor's coefficients.
        let marker = cache.marker.clone();
        let verified = session
            .get(Getter::SdrInfo)
            .and_then(|after| cache.scope(&identity, &after))
            .is_ok()
            && cache.marker == marker;
        if !verified {
            result.sensors.clear();
            result.oem_records.clear();
            result.inventory_complete = false;
            result.partial = true;
        }
    }
    match session.get(Getter::SelInfo) {
        Ok(info) if info.len() >= 14 => {
            result.sel_entries = Some(u16::from_le_bytes([info[1], info[2]]));
            result.sel_overflow = Some(info[13] & 128 != 0);
            if result.sel_entries.is_some_and(|v| v > 0) {
                result.last_event = session
                    .get(Getter::LastEvent)
                    .ok()
                    .and_then(|data| event(&data));
                if result.last_event.is_none() {
                    result.partial = true;
                }
            }
        }
        _ => result.partial = true,
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_fixed_local_or_ipmb_routes_and_kernel_abi_are_supported() {
        assert_eq!(size_of::<Address>(), 8);
        assert_eq!(size_of::<Message>(), 16);
        assert_eq!(size_of::<Request>(), 40);
        assert_eq!(size_of::<TimedRequest>(), 48);
        assert_eq!(size_of::<Response>(), 48);
        assert!(Session::open(16).is_err());
        assert!(
            Route {
                channel: 0,
                owner: 0x30,
                lun: 2
            }
            .valid()
        );
        assert!(
            !Route {
                channel: 12,
                owner: 0x30,
                lun: 0
            }
            .valid()
        );
        assert!(
            !Route {
                channel: 0,
                owner: 0x31,
                lun: 0
            }
            .valid()
        );
    }

    #[test]
    fn chunked_sdr_fallback_is_bounded_and_rejects_a_changed_successor() {
        let mut calls = 0;
        let result = sdr(
            &mut |request| {
                calls += 1;
                match request {
                    Getter::Sdr(7, 0, 255) => Err(io::Error::from(io::ErrorKind::Unsupported)),
                    Getter::Sdr(7, 0, 5) => Ok(vec![8, 0, 7, 0, 0x51, 0xc0, 3]),
                    Getter::Sdr(7, 5, 3) => Ok(vec![8, 0, 1, 2, 3]),
                    _ => panic!("unexpected command"),
                }
            },
            7,
        )
        .unwrap();
        assert_eq!(calls, 3);
        assert_eq!(result, (8, vec![7, 0, 0x51, 0xc0, 3, 1, 2, 3]));
        assert!(sdr(&mut |_| Ok(vec![0; 6]), 0).is_err());
        assert!(
            sdr(
                &mut |request| match request {
                    Getter::Sdr(7, 0, 255) => Err(io::Error::from(io::ErrorKind::Unsupported)),
                    Getter::Sdr(7, 0, 5) => Ok(vec![8, 0, 7, 0, 0x51, 0xc0, 3]),
                    Getter::Sdr(7, 5, 3) => Ok(vec![9, 0, 1, 2, 3]),
                    _ => panic!("unexpected command"),
                },
                7
            )
            .is_err()
        );
    }

    #[test]
    fn only_complete_standard_sel_events_are_decoded() {
        let mut data = [0; 18];
        data[4] = 2;
        data[14] = 0x81;
        assert!(event(&data).unwrap().deassertion);
        data[4] = 0xc0;
        assert!(event(&data).is_none());
    }
}
