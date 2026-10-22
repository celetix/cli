//! `gpu_metrics` byte parsing only: never initialize libdrm or AMD-SMI.
use crate::compute::{collector::linux::Linux, observation::Measurement};
#[cfg(target_os = "linux")]
use libdrm_amdgpu_sys::AMDGPU::{self, GpuMetrics, MetricsInfo};

#[cfg(target_os = "linux")]
fn decode(raw: &[u8]) -> Option<GpuMetrics> {
    if raw.len() < 4 {
        return None;
    }
    // Exact public layouts only. APU units are mapped separately below.
    let expected = match (raw[2], raw[3]) {
        (1, 0) => size_of::<AMDGPU::gpu_metrics_v1_0>(),
        (1, 1) => size_of::<AMDGPU::gpu_metrics_v1_1>(),
        (1, 2) => size_of::<AMDGPU::gpu_metrics_v1_2>(),
        (1, 3) => size_of::<AMDGPU::gpu_metrics_v1_3>(),
        (1, 4) => size_of::<AMDGPU::gpu_metrics_v1_4>(),
        (1, 5) => size_of::<AMDGPU::gpu_metrics_v1_5>(),
        (2, 0) => size_of::<AMDGPU::gpu_metrics_v2_0>(),
        (2, 1) => size_of::<AMDGPU::gpu_metrics_v2_1>(),
        (2, 2) => size_of::<AMDGPU::gpu_metrics_v2_2>(),
        (2, 3) => size_of::<AMDGPU::gpu_metrics_v2_3>(),
        (2, 4) => size_of::<AMDGPU::gpu_metrics_v2_4>(),
        (3, 0) => size_of::<AMDGPU::gpu_metrics_v3_0>(),
        _ => return None,
    };
    if raw.len() != expected || usize::from(u16::from_le_bytes([raw[0], raw[1]])) != expected {
        return None;
    }
    Some(GpuMetrics::from_raw(raw))
}

#[cfg(target_os = "linux")]
pub fn append(linux: &mut Linux, base: &str, metric: &mut Measurement) {
    let path = format!("{base}/gpu_metrics");
    let Some(raw) = linux.bytes(&path, false) else {
        return;
    };
    let Some(data) = decode(&raw) else {
        linux.issue(&path, "unsupported_metrics_layout");
        return;
    };
    if raw[2] >= 2 {
        append_apu(&data, raw[2], raw[3], metric);
        if raw[2] == 2 && raw[3] < 4 {
            // Identical v2.2 layouts expose W on Renoir and mW on Yellow Carp.
            // A layout version alone cannot authorize a power unit conversion.
            linux.issue(
                &format!("{base}/gpu_metrics/power"),
                "platform_power_units_unresolved",
            );
        }
        return;
    }
    let known = |v: Option<u16>| v.filter(|&v| v != u16::MAX);
    if !metric.values.contains_key("gpuPercent") {
        metric.gauge(
            "gpuPercent",
            known(data.get_average_gfx_activity())
                .filter(|&v| v <= 100)
                .map(f64::from),
        );
    }
    metric.gauge(
        "memoryBusyPercent",
        known(data.get_average_umc_activity())
            .filter(|&v| v <= 100)
            .map(f64::from),
    );
    for (key, value) in [
        ("temperatureCelsius", data.get_temperature_edge()),
        ("hotspotCelsius", data.get_temperature_hotspot()),
        ("memoryTemperatureCelsius", data.get_temperature_mem()),
    ] {
        metric.gauge(key, known(value).map(f64::from));
    }
    metric.quantity(
        "graphicsClockMhz",
        known(data.get_average_gfxclk_frequency()).map(u64::from),
    );
    metric.quantity(
        "memoryClockMhz",
        known(data.get_average_uclk_frequency()).map(u64::from),
    );
    metric.quantity("fanRpm", known(data.get_current_fan_speed()).map(u64::from));
    let watts = data
        .get_average_socket_power()
        .filter(|&v| v != u32::from(u16::MAX) && v != u32::MAX)
        .or_else(|| known(data.get_current_socket_power()).map(u32::from));
    metric.quantity("powerMilliwatts", watts.map(|v| u64::from(v) * 1000));
    metric.quantity(
        "throttleReasonBits",
        data.get_throttle_status()
            .filter(|&v| v != u32::MAX)
            .map(u64::from),
    );
}

#[cfg(target_os = "linux")]
fn append_apu(data: &GpuMetrics, format: u8, content: u8, metric: &mut Measurement) {
    let known = |v: Option<u16>| v.filter(|&v| v != u16::MAX);
    let scale = if format == 2 { 100.0 } else { 1.0 };
    if !metric.values.contains_key("gpuPercent") {
        metric.gauge(
            "gpuPercent",
            known(data.get_average_gfx_activity())
                .map(|v| f64::from(v) / scale)
                .filter(|v| *v <= 100.0),
        );
    }
    for (key, value) in [
        ("temperatureCelsius", data.get_temperature_gfx()),
        ("socTemperatureCelsius", data.get_temperature_soc()),
    ] {
        metric.gauge(key, known(value).map(|v| f64::from(v) / 100.0));
    }
    metric.quantity(
        "graphicsClockMhz",
        known(data.get_average_gfxclk_frequency()).map(u64::from),
    );
    metric.quantity(
        "memoryClockMhz",
        known(data.get_average_uclk_frequency()).map(u64::from),
    );
    if format == 3 || (format == 2 && content == 4) {
        let maximum = if format == 3 {
            u32::MAX
        } else {
            u32::from(u16::MAX)
        };
        // Socket scope may include CPU and dGPU. Never relabel it GPU power.
        metric.quantity(
            "socketPowerMilliwatts",
            data.get_average_socket_power()
                .filter(|v| *v != maximum)
                .map(u64::from),
        );
        metric.quantity(
            "gpuPowerMilliwatts",
            data.get_average_gfx_power_u32()
                .filter(|v| *v != maximum)
                .map(u64::from),
        );
    }
    metric.quantity(
        "throttleReasonBits",
        data.get_throttle_status()
            .filter(|v| *v != u32::MAX)
            .map(u64::from),
    );
}

#[cfg(not(target_os = "linux"))]
pub fn append(_linux: &mut Linux, _base: &str, _metric: &mut Measurement) {}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    fn table(length: usize, format: u8, content: u8) -> Vec<u8> {
        let mut bytes = vec![0xff; length];
        bytes[..2].copy_from_slice(&u16::try_from(length).unwrap().to_le_bytes());
        bytes[2] = format;
        bytes[3] = content;
        bytes
    }

    #[test]
    fn apu_units_do_not_turn_socket_power_into_gpu_power_or_centi_into_percent() {
        use crate::compute::{observation::Reading, profile::Quantity};
        let mut raw = table(size_of::<AMDGPU::gpu_metrics_v2_4>(), 2, 4);
        for (offset, value) in [
            (
                std::mem::offset_of!(AMDGPU::gpu_metrics_v2_4, average_gfx_activity),
                1250_u16,
            ),
            (
                std::mem::offset_of!(AMDGPU::gpu_metrics_v2_4, temperature_gfx),
                6300,
            ),
            (
                std::mem::offset_of!(AMDGPU::gpu_metrics_v2_4, average_socket_power),
                45_000,
            ),
        ] {
            raw[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        let mut metric = Measurement::new("apu");
        append_apu(&decode(&raw).unwrap(), 2, 4, &mut metric);
        assert_eq!(metric.values["gpuPercent"], Reading::Gauge(12.5));
        assert_eq!(metric.values["temperatureCelsius"], Reading::Gauge(63.0));
        assert_eq!(
            metric.values["socketPowerMilliwatts"],
            Reading::Quantity(Quantity(45_000))
        );
        assert!(!metric.values.contains_key("gpuPowerMilliwatts"));
        assert!(!metric.values.contains_key("powerMilliwatts"));
        let mut metric = Measurement::new("older-apu");
        let raw = table(size_of::<AMDGPU::gpu_metrics_v2_2>(), 2, 2);
        append_apu(&decode(&raw).unwrap(), 2, 2, &mut metric);
        assert!(!metric.values.contains_key("gpuPercent"));
        assert!(!metric.values.contains_key("socketPowerMilliwatts"));
    }

    #[test]
    fn v3_socket_power_is_u32_milliwatts_not_a_u16_sentinel() {
        use crate::compute::{observation::Reading, profile::Quantity};
        let mut raw = table(size_of::<AMDGPU::gpu_metrics_v3_0>(), 3, 0);
        let offset = std::mem::offset_of!(AMDGPU::gpu_metrics_v3_0, average_socket_power);
        raw[offset..offset + 4].copy_from_slice(&65_535_u32.to_le_bytes());
        let offset = std::mem::offset_of!(AMDGPU::gpu_metrics_v3_0, average_gfx_activity);
        raw[offset..offset + 2].copy_from_slice(&0_u16.to_le_bytes());
        let mut metric = Measurement::new("apu");
        append_apu(&decode(&raw).unwrap(), 3, 0, &mut metric);
        assert_eq!(
            metric.values["socketPowerMilliwatts"],
            Reading::Quantity(Quantity(65_535))
        );
        assert_eq!(metric.values["gpuPercent"], Reading::Gauge(0.0));
    }

    #[test]
    fn short_and_future_structures_cannot_become_measured_zero() {
        assert!(decode(&[4, 0, 1, 0]).is_none());
        let mut data = vec![0; size_of::<AMDGPU::gpu_metrics_v1_0>()];
        let length = u16::try_from(data.len()).unwrap();
        data[..2].copy_from_slice(&length.to_le_bytes());
        data[2] = 1;
        assert!(decode(&data).is_some());
        data[3] = 255;
        assert!(decode(&data).is_none());
    }
}
