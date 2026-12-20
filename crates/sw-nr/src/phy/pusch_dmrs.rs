//! Single-symbol PUSCH DM-RS for transform-precoding-disabled Msg3.
//!
//! This implements the type-1, single-layer antenna-port-0 resource mapping
//! from TS 38.211 §§6.4.1.1.1.1 and 6.4.1.1.3. The caller supplies the
//! scheduled DM-RS symbol and allocation; this module does not infer either
//! from RRC/DCI or implement additional DM-RS symbols, hopping, other ports,
//! or transform precoding.
//!
//! The sequence index is counted from the 6.4.1.1.3 reference point for `k`
//! (TS 38.211 V19.5.0: subcarrier 0 in CRB 0 when transform precoding is not
//! enabled), not from the first allocated PRB.

use super::gold::{gold_sequence, GoldSequenceError};
use super::Complex64;

const MAX_PRBS: u16 = 275;
const MAX_SLOT_NUMEROLOGY: u8 = 4;
const SYMBOLS_PER_SLOT: u8 = 14;
const RE_PER_PRB: usize = 6;
const INV_SQRT_2: f64 = core::f64::consts::FRAC_1_SQRT_2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PuschDmrsError {
    NumerologyOutOfRange(u8),
    SlotOutOfRange { numerology: u8, slot: u16 },
    SymbolOutOfRange(u8),
    InvalidCellId(u16),
    InvalidPrbRange { first_prb: u16, prb_count: u16 },
    ArithmeticOverflow,
    GoldSequence(GoldSequenceError),
}

/// One type-1 PUSCH DM-RS resource element for antenna port 0.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PuschDmrsRe {
    pub prb: u16,
    pub subcarrier: u8,
    pub symbol: u8,
    pub value: Complex64,
}

/// Derive `c_init` for transform-precoding-disabled PUSCH DM-RS using the
/// serving-cell identity and `n_SCID = 0`. This is the Msg3 default when no
/// dedicated DMRS-UplinkConfig overrides the identity.
pub fn pusch_msg3_dmrs_c_init(
    numerology: u8,
    slot: u16,
    symbol: u8,
    physical_cell_id: u16,
) -> Result<u32, PuschDmrsError> {
    if numerology > MAX_SLOT_NUMEROLOGY {
        return Err(PuschDmrsError::NumerologyOutOfRange(numerology));
    }
    if physical_cell_id > 1007 {
        return Err(PuschDmrsError::InvalidCellId(physical_cell_id));
    }
    if symbol >= SYMBOLS_PER_SLOT {
        return Err(PuschDmrsError::SymbolOutOfRange(symbol));
    }
    let slots_per_frame = 10u16
        .checked_shl(u32::from(numerology))
        .ok_or(PuschDmrsError::ArithmeticOverflow)?;
    if slot >= slots_per_frame {
        return Err(PuschDmrsError::SlotOutOfRange { numerology, slot });
    }

    let n_id = u64::from(physical_cell_id);
    let symbol_slot = u64::from(SYMBOLS_PER_SLOT) * u64::from(slot) + u64::from(symbol) + 1;
    let c_init = (1u64 << 17)
        .checked_mul(symbol_slot)
        .and_then(|value| value.checked_mul(2 * n_id + 1))
        .and_then(|value| value.checked_add(2 * n_id))
        .ok_or(PuschDmrsError::ArithmeticOverflow)?
        % (1u64 << 31);
    Ok(c_init as u32)
}

/// Map one type-1, port-0 PUSCH DM-RS symbol over contiguous common PRBs.
/// Each PRB carries six QPSK references at subcarrier offsets 0, 2, 4, 6, 8,
/// and 10. The selected identity and timing follow the Msg3 default; scheduled
/// symbol, PRBs, and amplitude normalization remain caller inputs.
/// `reference_prb` is the grid PRB of CRB 0 ([`super::N48_CRB0_CARRIER_PRB`]);
/// it must not exceed `first_prb` (else `InvalidPrbRange`).
pub fn map_pusch_msg3_dmrs_type1_port0(
    numerology: u8,
    slot: u16,
    symbol: u8,
    physical_cell_id: u16,
    reference_prb: u16,
    first_prb: u16,
    prb_count: u16,
) -> Result<Vec<PuschDmrsRe>, PuschDmrsError> {
    if prb_count == 0
        || reference_prb > first_prb
        || first_prb >= MAX_PRBS
        || first_prb
            .checked_add(prb_count)
            .is_none_or(|end| end > MAX_PRBS)
    {
        return Err(PuschDmrsError::InvalidPrbRange {
            first_prb,
            prb_count,
        });
    }
    let c_init = pusch_msg3_dmrs_c_init(numerology, slot, symbol, physical_cell_id)?;
    // r(m) for m < skip belongs to the PRBs between CRB 0 and the allocation
    let skip = usize::from(first_prb - reference_prb) * RE_PER_PRB;
    let sequence_len = usize::from(prb_count)
        .checked_mul(RE_PER_PRB)
        .ok_or(PuschDmrsError::ArithmeticOverflow)?;
    let gold_len = (skip + sequence_len)
        .checked_mul(2)
        .ok_or(PuschDmrsError::ArithmeticOverflow)?;
    let sequence = gold_sequence(c_init, gold_len).map_err(PuschDmrsError::GoldSequence)?;

    let mut output = Vec::with_capacity(sequence_len);
    for i in 0..sequence_len {
        let m = skip + i;
        output.push(PuschDmrsRe {
            prb: first_prb + (i / RE_PER_PRB) as u16,
            subcarrier: ((i % RE_PER_PRB) * 2) as u8,
            symbol,
            value: Complex64::new(
                INV_SQRT_2 * (1.0 - 2.0 * f64::from(sequence[2 * m])),
                INV_SQRT_2 * (1.0 - 2.0 * f64::from(sequence[2 * m + 1])),
            ),
        });
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_is_counted_from_crb0_not_the_allocation() {
        // 6.4.1.1.3 (transform precoding disabled): PRB p uses r(6 p ..) wherever the allocation starts
        let wide = map_pusch_msg3_dmrs_type1_port0(1, 13, 2, 517, 0, 0, 12).unwrap();
        let alloc = map_pusch_msg3_dmrs_type1_port0(1, 13, 2, 517, 0, 5, 7).unwrap();
        assert_eq!(&wide[30..], &alloc[..]);
        let restart = map_pusch_msg3_dmrs_type1_port0(1, 13, 2, 517, 5, 5, 7).unwrap();
        assert_ne!(restart, alloc);
        assert_eq!(map_pusch_msg3_dmrs_type1_port0(1, 13, 2, 517, 6, 5, 7),
            Err(PuschDmrsError::InvalidPrbRange { first_prb: 5, prb_count: 7 }));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
