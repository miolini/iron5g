//! DCI format pack/unpack engine (TS 38.212 V19.4.0 §7.3.1) and size alignment.
//!
//! Every format is described by an ordered [`Layout`] of named fields. A field
//! is mapped MSB first and the first field occupies `a_0` (§7.3.1). The widths
//! of RRC-configured fields are explicit inputs of the per-format width structs
//! (`0` = field absent); helper functions in this module implement the
//! width formulas given in the clauses (RIV, BWP indicator, TDRA, RBG count).
//! Fields whose width comes from large selection tables (precoding
//! information, antenna ports, SRS resource indicator, PTRS-DMRS association)
//! are taken as caller-supplied widths: the table lookups themselves are not
//! implemented (PROGRESS.md open question).
//!
//! Sub-modules: [`sched`] (0_0, 0_1, 0_2, 1_0, 1_1, 1_2), [`group`] (2_x),
//! [`sidelink`] (3_0), [`align`] (§7.3.1.0 size alignment).

use crate::prelude::*;

pub mod align;
pub mod group;
pub mod sched;
pub mod sidelink;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DciFormatError {
    /// A named value does not exist in the layout.
    UnknownField,
    /// Value does not fit the field width.
    ValueOutOfRange { width: u8, value: u32 },
    /// Payload length differs from the layout size.
    WrongLength { expected: usize, actual: usize },
    NonBinaryBit { index: usize },
    /// A field wider than 32 bits was requested.
    FieldTooWide,
    /// A target size is smaller than the unpadded layout.
    TargetTooSmall { target: usize, actual: usize },
}

/// One DCI field: name (as used in the clause) and width in bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    pub name: &'static str,
    pub width: u8,
}

/// Name of padding/reserved filler fields; values are always zero.
pub const PADDING: &str = "padding";
/// Name of reserved fields that carry no information (always zero on pack).
pub const RESERVED: &str = "reserved";

/// Ordered field list of one DCI format instance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layout {
    pub fields: Vec<Field>,
}

/// Decoded field values in layout order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Values {
    pub entries: Vec<(&'static str, u32)>,
}

impl Values {
    /// Value of the first field with this name (`None` if absent from the layout).
    pub fn get(&self, name: &str) -> Option<u32> {
        self.entries.iter().find(|(n, _)| *n == name).map(|&(_, v)| v)
    }
    /// Value of a field, treating an absent (zero-width) field as `0`.
    pub fn get_or_zero(&self, name: &str) -> u32 {
        self.get(name).unwrap_or(0)
    }
}

impl Layout {
    /// Append a field; zero-width fields are skipped (absent per the clause).
    pub fn push(&mut self, name: &'static str, width: u8) -> &mut Self {
        if width > 0 {
            self.fields.push(Field { name, width });
        }
        self
    }

    /// Total payload bits before any padding to a target size.
    pub fn bits(&self) -> usize {
        self.fields.iter().map(|f| usize::from(f.width)).sum()
    }

    /// Append `padding` filler so the payload reaches `target` bits.
    pub fn pad_to(&mut self, target: usize) -> Result<&mut Self, DciFormatError> {
        let actual = self.bits();
        if target < actual {
            return Err(DciFormatError::TargetTooSmall { target, actual });
        }
        let mut remaining = target - actual;
        while remaining > 0 {
            let chunk = remaining.min(32) as u8;
            self.push(PADDING, chunk);
            remaining -= usize::from(chunk);
        }
        Ok(self)
    }

    /// TS 38.212 §7.3.1: a payload shorter than 12 bits is zero-extended to 12.
    pub fn pad_min_12(&mut self) -> &mut Self {
        let bits = self.bits();
        if bits < 12 {
            let _ = self.pad_to(12);
        }
        self
    }

    /// Pack named values (missing fields are zero) MSB first.
    pub fn pack(&self, values: &[(&str, u32)]) -> Result<Vec<u8>, DciFormatError> {
        for (name, _) in values {
            if !self.fields.iter().any(|f| f.name == *name) {
                return Err(DciFormatError::UnknownField);
            }
        }
        let mut bits = Vec::with_capacity(self.bits());
        for field in &self.fields {
            if field.width > 32 {
                return Err(DciFormatError::FieldTooWide);
            }
            let value = if field.name == PADDING || field.name == RESERVED {
                0
            } else {
                values
                    .iter()
                    .find(|(n, _)| *n == field.name)
                    .map(|&(_, v)| v)
                    .unwrap_or(0)
            };
            if field.width < 32 && value >> field.width != 0 {
                return Err(DciFormatError::ValueOutOfRange {
                    width: field.width,
                    value,
                });
            }
            for shift in (0..field.width).rev() {
                bits.push(((value >> shift) & 1) as u8);
            }
        }
        Ok(bits)
    }

    /// Unpack a payload; its length must equal [`Layout::bits`].
    pub fn unpack(&self, bits: &[u8]) -> Result<Values, DciFormatError> {
        let expected = self.bits();
        if bits.len() != expected {
            return Err(DciFormatError::WrongLength {
                expected,
                actual: bits.len(),
            });
        }
        if let Some(index) = bits.iter().position(|&b| b > 1) {
            return Err(DciFormatError::NonBinaryBit { index });
        }
        let mut cursor = 0;
        let mut entries = Vec::with_capacity(self.fields.len());
        for field in &self.fields {
            let mut value = 0u32;
            for &bit in &bits[cursor..cursor + usize::from(field.width)] {
                value = (value << 1) | u32::from(bit);
            }
            cursor += usize::from(field.width);
            entries.push((field.name, value));
        }
        Ok(Values { entries })
    }
}

/// Generate a width struct (`pub u8` per field, in clause order) with a
/// `layout()` that emits the fields in that order. Defaults are the fixed
/// widths of the clause; configurable fields default to 0 (absent).
macro_rules! format_widths {
    ($(#[$meta:meta])* $name:ident { $($field:ident = $default:expr),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name { $(pub $field: u8),* }
        impl Default for $name {
            fn default() -> Self { Self { $($field: $default),* } }
        }
        impl $name {
            /// Field layout in clause order (absent fields skipped).
            pub fn layout(&self) -> $crate::phy::dci_formats::Layout {
                let mut layout = $crate::phy::dci_formats::Layout::default();
                $( layout.push(stringify!($field), self.$field); )*
                layout
            }
        }
    };
}
pub(crate) use format_widths;

/// `ceil(log2(x))`, with `ceil(log2(0)) = ceil(log2(1)) = 0`.
pub fn ceil_log2(x: u32) -> u8 {
    if x <= 1 {
        0
    } else {
        (32 - (x - 1).leading_zeros()) as u8
    }
}

/// Bits of a resource-allocation type 1 RIV: `ceil(log2(N (N+1) / 2))`
/// (§7.3.1.1.1, §7.3.1.2.1).
pub fn riv_bits(n_rb: u16) -> u8 {
    let n = u32::from(n_rb);
    ceil_log2(n * (n + 1) / 2)
}

/// Bandwidth part indicator width (§7.3.1.1.2): `ceil(log2(n_BWP))` with
/// `n_BWP = n_BWP,RRC + 1` when `n_BWP,RRC <= 3`, else `n_BWP,RRC`
/// (RRC count excludes the initial BWP).
pub fn bwp_indicator_bits(n_bwp_rrc: u8) -> u8 {
    let n = if n_bwp_rrc <= 3 {
        u32::from(n_bwp_rrc) + 1
    } else {
        u32::from(n_bwp_rrc)
    };
    ceil_log2(n)
}

/// Time-domain resource assignment width: `ceil(log2(I))` for `I` table
/// entries (default table has 16 rows for PDSCH, 16 for PUSCH).
pub fn tdra_bits(entries: u32) -> u8 {
    ceil_log2(entries)
}

/// Nominal RBG size `P` (TS 38.214 V19.5.0 Table 5.1.2.2.1-1); `config` is
/// 1, 2 or 3.
pub fn nominal_rbg_size(bwp_size_rb: u16, config: u8) -> Option<u16> {
    let row = match bwp_size_rb {
        1..=36 => 0,
        37..=72 => 1,
        73..=144 => 2,
        145..=275 => 3,
        _ => return None,
    };
    let table = [[2, 4, 8], [4, 8, 16], [8, 16, 32], [16, 16, 32]];
    table[row].get(usize::from(config.checked_sub(1)?)).copied()
}

/// `N_RBG = ceil((N_size + (N_start mod P)) / P)` (TS 38.214 §5.1.2.2.1).
pub fn rbg_count(bwp_size_rb: u16, bwp_start_rb: u16, p: u16) -> u16 {
    (bwp_size_rb + bwp_start_rb % p).div_ceil(p)
}

/// Resource-allocation configuration of a scheduling DCI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceAllocation {
    Type0Only,
    Type1Only,
    DynamicSwitch,
}

/// FDRA field width of DCI 0_1/1_1/0_2/1_2 for the active BWP
/// (§7.3.1.1.2 / §7.3.1.2.2): `N_RBG`, RIV bits, or `max(RIV, N_RBG) + 1`.
pub fn fdra_bits(ra: ResourceAllocation, n_rb: u16, n_rbg: u16) -> u8 {
    let riv = riv_bits(n_rb);
    let rbg = n_rbg.min(255) as u8;
    match ra {
        ResourceAllocation::Type0Only => rbg,
        ResourceAllocation::Type1Only => riv,
        ResourceAllocation::DynamicSwitch => riv.max(rbg) + 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_formulas() {
        assert_eq!(riv_bits(24), 9); // CORESET#0 24 RB: 300 values -> 9 bits
        assert_eq!(riv_bits(106), 13);
        assert_eq!(riv_bits(273), 16);
        assert_eq!(bwp_indicator_bits(0), 0);
        assert_eq!(bwp_indicator_bits(1), 1);
        assert_eq!(bwp_indicator_bits(3), 2);
        assert_eq!(bwp_indicator_bits(4), 2);
        assert_eq!(nominal_rbg_size(106, 1), Some(8));
        assert_eq!(nominal_rbg_size(106, 2), Some(16));
        assert_eq!(rbg_count(106, 0, 8), 14);
        assert_eq!(fdra_bits(ResourceAllocation::DynamicSwitch, 106, 14), 15); // max(13, 14) + 1
    }

    #[test]
    fn layout_packs_msb_first_and_rejects_bad_values() {
        let mut l = Layout::default();
        l.push("a", 3).push("b", 0).push("c", 5);
        let bits = l.pack(&[("a", 0b101), ("c", 0b00011)]).unwrap();
        assert_eq!(bits, vec![1, 0, 1, 0, 0, 0, 1, 1]);
        let v = l.unpack(&bits).unwrap();
        assert_eq!(v.get("a"), Some(5));
        assert_eq!(v.get("b"), None);
        assert_eq!(v.get("c"), Some(3));
        assert_eq!(
            l.pack(&[("a", 8)]),
            Err(DciFormatError::ValueOutOfRange { width: 3, value: 8 })
        );
        assert_eq!(l.pack(&[("zzz", 1)]), Err(DciFormatError::UnknownField));
        assert_eq!(
            l.unpack(&bits[..7]),
            Err(DciFormatError::WrongLength { expected: 8, actual: 7 })
        );
        let mut p = Layout::default();
        p.push("x", 4).pad_min_12();
        assert_eq!(p.bits(), 12);
    }
}
