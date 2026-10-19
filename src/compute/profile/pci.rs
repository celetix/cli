//! Observed PCI facts, not a declaration of passthrough or reset safety.
#[cfg(test)]
mod tests;
use super::{PciDevice, Quantity};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum BarKind {
    Io,
    #[default]
    Memory,
}

record!(Bar {
    index: u8,
    kind: BarKind,
    address_bits: u8,
    prefetchable: bool,
    size_bytes: Quantity,
});

record!(Msi {
    supported: bool, max_vectors: Option<u8>,
    address64_bit: Option<bool>, per_vector_masking: Option<bool>,
});

record!(BarLocation {
    bar_index: u8,
    offset_bytes: Quantity
});

record!(Msix {
    supported: bool, max_vectors: Option<u16>,
    table: Option<BarLocation>, pending_bit_array: Option<BarLocation>,
});

record!(BridgeBuses {
    primary: u8,
    secondary: u8,
    subordinate: u8
});

impl Bar {
    #[must_use]
    pub fn valid(&self) -> bool {
        self.index < 6
            && self.size_bytes.0 > 0
            && match (self.kind, self.address_bits) {
                (BarKind::Io, 32) => !self.prefetchable && self.size_bytes.0 <= 1_u64 << 32,
                (BarKind::Memory, 32) => self.size_bytes.0 <= 1_u64 << 32,
                (BarKind::Memory, 64) => self.index < 5,
                _ => false,
            }
    }
}

impl Msi {
    #[must_use]
    pub fn valid(&self) -> bool {
        if self.supported {
            self.max_vectors
                .is_some_and(|n| n.is_power_of_two() && n <= 32)
                && self.address64_bit.is_some()
                && self.per_vector_masking.is_some()
        } else {
            self.max_vectors.is_none()
                && self.address64_bit.is_none()
                && self.per_vector_masking.is_none()
        }
    }
}

impl BarLocation {
    fn valid(&self, bytes: u64, bars: Option<&[Bar]>) -> bool {
        self.bar_index < 6
            && u32::try_from(self.offset_bytes.0).is_ok()
            && self.offset_bytes.0.is_multiple_of(8)
            && bars.is_none_or(|bars| {
                bars.iter().any(|bar| {
                    bar.index == self.bar_index
                        && bar.kind == BarKind::Memory
                        && self
                            .offset_bytes
                            .0
                            .checked_add(bytes)
                            .is_some_and(|end| end <= bar.size_bytes.0)
                })
            })
    }
}

impl Msix {
    #[must_use]
    pub fn valid(&self, bars: Option<&[Bar]>) -> bool {
        if !self.supported {
            return self.max_vectors.is_none()
                && self.table.is_none()
                && self.pending_bit_array.is_none();
        }
        let Some(vectors) = self.max_vectors.filter(|n| (1..=2048).contains(n)) else {
            return false;
        };
        let (Some(table), Some(pending)) = (&self.table, &self.pending_bit_array) else {
            return false;
        };
        let table_bytes = u64::from(vectors) * 16;
        let pending_bytes = u64::from(vectors).div_ceil(64) * 8;
        table.valid(table_bytes, bars)
            && pending.valid(pending_bytes, bars)
            && (table.bar_index != pending.bar_index
                || table.offset_bytes.0 + table_bytes <= pending.offset_bytes.0
                || pending.offset_bytes.0 + pending_bytes <= table.offset_bytes.0)
    }
}

impl PciDevice {
    #[must_use]
    pub fn valid_capabilities(&self) -> bool {
        let mut occupied = 0_u8;
        self.bars.as_ref().is_none_or(|bars| {
            bars.len() <= 6
                && bars.iter().all(|bar| {
                    if !bar.valid() {
                        return false;
                    }
                    let slots = (if bar.address_bits == 64 { 3 } else { 1 }) << bar.index;
                    let unique = occupied & slots == 0;
                    occupied |= slots;
                    unique
                })
        }) && self.msi.as_ref().is_none_or(Msi::valid)
            && self
                .msix
                .as_ref()
                .is_none_or(|msix| msix.valid(self.bars.as_deref()))
            && self
                .bridge_buses
                .as_ref()
                .is_none_or(|b| b.secondary <= b.subordinate)
    }
}
