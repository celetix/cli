//! Explicit model-family interpretations. Attribute IDs alone are not units.
//! Facts checked against smartmontools RELEASE_7_5 drivedb.h and vendor SMART
//! definitions; unknown models keep their raw attributes, not generic guesses.
use crate::DiskHealth;
use regex::Regex;
use std::sync::LazyLock;

static SAMSUNG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Samsung SSD (8[4-7]0 EVO (mSATA |M\.2 )?((120|250|500|750)G|[124]T)B|8[56]0 PRO ((128|256|512)G|[124]T)B|8[67]0 QVO [1248]TB)$").expect("fixed model regex")
});
static INTEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^INTEL SSDSC(2|K)(J|B)B(240G|480G|960G|150G|760G|800G|012T|016T)7.?$")
        .expect("fixed model regex")
});
static MICRON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^CT(250|500|1000|2000|4000)MX500SSD[14]$").expect("fixed model regex")
});

static WD_RED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^WDC WD([1-6]0EFRX|[2-8]0EFPX|[23468]0E[FZ]ZX|80EFZZ|[2346]0EFAX|(80|10[01]|1[24]0|1[68]1)(JFC|EF[ABFR])X)-[A-Z0-9]+$").expect("fixed model regex")
});
static EXOS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^ST((18|20)000NM00[0347]D|2[02]000NM001E)-[A-Z0-9]+$").expect("fixed model regex")
});

pub fn interpret(health: &mut DiskHealth) {
    let Some(model) = &health.model else {
        health.issues.push("smart_model_unavailable");
        return;
    };
    let family = if SAMSUNG.is_match(model) {
        "samsungConsumerSata"
    } else if INTEL.is_match(model) {
        "intelS3520"
    } else if MICRON.is_match(model) {
        "crucialMx500"
    } else if WD_RED.is_match(model) {
        "wdRedHdd"
    } else if EXOS.is_match(model) {
        "seagateExosX20X22"
    } else {
        health
            .issues
            .push("smart_model_not_in_interpretation_table");
        return;
    };
    health.interpretation = Some(family);
    for attribute in &health.attributes {
        let value = attribute.raw;
        // Raw formats differ even within a vendor: never widen this match to
        // "all Samsung/Intel/Micron" or infer units from attribute 241 alone.
        let decoded = match (family, attribute.id) {
            (_, 9) => Some(("powerOnHours", value & 0x00ff_ffff, 1)),
            (_, 12) => Some(("powerCycles", value, 1)),
            (_, 194) => {
                health.temperature_celsius = u8::try_from(value & 0xff).ok().filter(|v| *v != 0xff);
                None
            }
            (_, 199) => Some(("interfaceCrcErrors", value, 1)),
            ("wdRedHdd" | "seagateExosX20X22", 4) => Some(("startStopCycles", value, 1)),
            ("wdRedHdd" | "seagateExosX20X22", 193) => Some(("loadUnloadCycles", value, 1)),
            ("wdRedHdd" | "seagateExosX20X22", 197) => {
                health.gauges.push(("pendingSectors".into(), value as f64));
                None
            }
            ("wdRedHdd" | "seagateExosX20X22", 198) => {
                health
                    .gauges
                    .push(("offlineUncorrectableSectors".into(), value as f64));
                None
            }
            ("samsungConsumerSata", 187) | ("intelS3520", 187) => {
                Some(("uncorrectableErrors", value, 1))
            }
            ("samsungConsumerSata", 241) => Some(("hostWrites512ByteSectors", value, 1)),
            ("samsungConsumerSata", 242) => Some(("hostReads512ByteSectors", value, 1)),
            ("intelS3520", 225) if !health.attributes.iter().any(|v| v.id == 241) => {
                Some(("hostWrittenBytes", value, 32 * 1024 * 1024))
            }
            ("intelS3520", 241) => Some(("hostWrittenBytes", value, 32 * 1024 * 1024)),
            ("intelS3520", 242) => Some(("hostReadBytes", value, 32 * 1024 * 1024)),
            ("intelS3520", 243) => Some(("nandWrittenBytes", value, 32 * 1024 * 1024)),
            ("intelS3520" | "crucialMx500", 171) => Some(("programFailures", value, 1)),
            ("intelS3520" | "crucialMx500", 172) => Some(("eraseFailures", value, 1)),
            ("crucialMx500", 174) => Some(("unexpectedPowerLosses", value, 1)),
            ("intelS3520", 192) => Some(("unsafeShutdowns", value, 1)),
            ("samsungConsumerSata", 235) => Some(("powerOnRecoveries", value, 1)),
            ("crucialMx500", 202) => {
                // This model's raw value is USED, despite the historical
                // attribute display name Percent_Lifetime_Remain. >100 is valid.
                health
                    .gauges
                    .push(("enduranceUsedPercent".into(), value as f64));
                if attribute.current <= 100 {
                    health.gauges.push((
                        "enduranceRemainingPercent".into(),
                        f64::from(attribute.current),
                    ));
                }
                None
            }
            ("crucialMx500", 246) => Some(("hostWrittenLogicalBlocks", value, 1)),
            ("crucialMx500", 247) => Some(("hostProgramPages", value, 1)),
            ("crucialMx500", 248) => Some(("ftlProgramPages", value, 1)),
            _ => None,
        };
        if let Some((key, value, multiplier)) = decoded {
            if let Some(value) = value.checked_mul(multiplier) {
                health.counters.push((key.into(), value));
            } else {
                health.issues.push("interpreted_counter_exceeds_wire_u64");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SmartAttribute;

    fn sample(model: &str, raw: u64) -> DiskHealth {
        DiskHealth {
            model: Some(model.into()),
            attributes: vec![SmartAttribute {
                id: 241,
                raw,
                ..SmartAttribute::default()
            }],
            ..DiskHealth::default()
        }
    }

    #[test]
    fn hdd_families_do_not_turn_packed_read_error_rates_into_error_counts() {
        for (model, family) in [
            ("WDC WD40EFRX-68WT0N0", "wdRedHdd"),
            ("ST20000NM007D-3DJ103", "seagateExosX20X22"),
        ] {
            let mut health = sample(model, 0);
            health.attributes = vec![
                SmartAttribute {
                    id: 1,
                    raw: 999999,
                    ..SmartAttribute::default()
                },
                SmartAttribute {
                    id: 197,
                    raw: 0,
                    ..SmartAttribute::default()
                },
            ];
            interpret(&mut health);
            assert_eq!(health.interpretation, Some(family));
            assert!(health.counters.is_empty());
            assert_eq!(health.gauges, [("pendingSectors".into(), 0.0)]);
        }
    }

    #[test]
    fn micron_lifetime_used_is_not_mislabeled_as_remaining() {
        let mut health = DiskHealth {
            model: Some("CT1000MX500SSD1".into()),
            attributes: vec![SmartAttribute {
                id: 202,
                raw: 120,
                current: 0,
                ..SmartAttribute::default()
            }],
            ..DiskHealth::default()
        };
        interpret(&mut health);
        assert_eq!(
            health.gauges,
            [
                ("enduranceUsedPercent".into(), 120.0),
                ("enduranceRemainingPercent".into(), 0.0)
            ]
        );
    }

    #[test]
    fn the_same_id_has_different_units_and_unknown_models_are_not_guessed() {
        let mut samsung = sample("Samsung SSD 870 EVO 1TB", 7);
        interpret(&mut samsung);
        assert_eq!(samsung.counters, [("hostWrites512ByteSectors".into(), 7)]);
        let mut intel = sample("INTEL SSDSC2BB960G7", 7);
        interpret(&mut intel);
        assert_eq!(
            intel.counters,
            [("hostWrittenBytes".into(), 7 * 32 * 1024 * 1024)]
        );
        let mut unknown = sample("INTEL OTHER", 7);
        interpret(&mut unknown);
        assert!(unknown.counters.is_empty());
        assert!(!unknown.issues.is_empty());
        let mut overflow = sample("INTEL SSDSC2BB960G7", (1_u64 << 48) - 1);
        interpret(&mut overflow);
        assert!(overflow.counters.is_empty());
        assert!(
            overflow
                .issues
                .contains(&"interpreted_counter_exceeds_wire_u64")
        );
    }
}
