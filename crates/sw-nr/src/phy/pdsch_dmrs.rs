//! Single-symbol, single-layer PDSCH DM-RS (configuration type 1, port 1000).
//!
//! This is a bounded subset of TS 38.211 §§7.4.1.1.1–7.4.1.1.2. The caller
//! supplies the already-derived DM-RS symbol and scrambling identity. It does
//! not derive DM-RS time positions from a PDSCH allocation or RRC configuration.
//!
//! The sequence index is counted from the DM-RS reference point for `k`
//! (TS 38.211 V19.5.0 7.4.1.1.2: subcarrier 0 of the lowest-numbered RB of
//! CORESET 0 when the PDCCH is associated with CORESET 0 and Type0-PDCCH CSS
//! and is addressed to SI-RNTI, otherwise subcarrier 0 in CRB 0), not from the
//! first allocated PRB: a PRB `p` uses `r(6 (p - reference_prb) ..)`.

use super::gold::{gold_sequence, GoldSequenceError};
use super::Complex64;

/// Grid (carrier) PRB index of common resource block 0 in the n48 profiles:
/// `offsetToCarrier` is 0 (`radio::N48_OFFSET_TO_CARRIER_PRBS`, the 40 MHz
/// profile, `Sib1Carrier`) and the initial DL/UL BWPs start at CRB 0
/// (`locationAndBandwidth = 275 (N - 1)`, `gnb_sib1`), so carrier PRB `n` is
/// CRB `n`. This is the DM-RS reference PRB of every PDSCH except SI-RNTI
/// Type0 (7.4.1.1.2) and of the PUSCH without transform precoding (6.4.1.1.3).
pub const N48_CRB0_CARRIER_PRB: u16 = 0;

const MAX_PRBS: u16 = 275;
const MAX_SLOT_NUMEROLOGY: u8 = 4;
const SYMBOLS_PER_SLOT: u8 = 14;
const RE_PER_PRB: usize = 6;
const INV_SQRT_2: f64 = core::f64::consts::FRAC_1_SQRT_2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdschDmrsError {
    NumerologyOutOfRange(u8),
    SlotOutOfRange { numerology: u8, slot: u16 },
    SymbolOutOfRange(u8),
    InvalidScramblingIdentity(u16),
    InvalidNScid(u8),
    InvalidPrbRange { first_prb: u16, prb_count: u16 },
    ArithmeticOverflow,
    GoldSequence(GoldSequenceError),
}

/// One configuration-type-1 PDSCH DM-RS resource element for antenna port 1000.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdschDmrsRe {
    pub prb: u16,
    pub subcarrier: u8,
    pub symbol: u8,
    pub value: Complex64,
}

/// Derive the PDSCH DM-RS Gold-sequence initialization value for one OFDM
/// symbol in a slot, as specified by TS 38.211 §7.4.1.1.1.
pub fn pdsch_dmrs_c_init(
    numerology: u8,
    slot: u16,
    symbol: u8,
    scrambling_id: u16,
    n_scid: u8,
) -> Result<u32, PdschDmrsError> {
    if numerology > MAX_SLOT_NUMEROLOGY {
        return Err(PdschDmrsError::NumerologyOutOfRange(numerology));
    }
    let slots_per_frame = 10u16
        .checked_shl(u32::from(numerology))
        .ok_or(PdschDmrsError::ArithmeticOverflow)?;
    if slot >= slots_per_frame {
        return Err(PdschDmrsError::SlotOutOfRange { numerology, slot });
    }
    if symbol >= SYMBOLS_PER_SLOT {
        return Err(PdschDmrsError::SymbolOutOfRange(symbol));
    }
    if n_scid > 1 {
        return Err(PdschDmrsError::InvalidNScid(n_scid));
    }

    let n_id = u64::from(scrambling_id);
    let symbol_slot = u64::from(SYMBOLS_PER_SLOT) * u64::from(slot) + u64::from(symbol) + 1;
    let c_init = (1u64 << 17)
        .checked_mul(symbol_slot)
        .and_then(|value| value.checked_mul(2 * n_id + 1))
        .and_then(|value| value.checked_add(2 * n_id + u64::from(n_scid)))
        .ok_or(PdschDmrsError::ArithmeticOverflow)?
        % (1u64 << 31);
    Ok(c_init as u32)
}

/// Generate the DM-RS REs for one front-loaded symbol, contiguous PRBs,
/// configuration type 1, and antenna port 1000. REs are returned in increasing
/// frequency order. DM-RS type 1 places six QPSK references per PRB at offsets
/// 0, 2, 4, 6, 8, and 10.
///
/// `reference_prb` is the grid PRB of the 7.4.1.1.2 reference point for `k`
/// (CORESET#0's lowest RB for SI-RNTI Type0, else [`N48_CRB0_CARRIER_PRB`]);
/// it must not exceed `first_prb` (else `InvalidPrbRange`).
#[allow(clippy::too_many_arguments)]
pub fn map_pdsch_dmrs_type1_port1000(
    numerology: u8,
    slot: u16,
    symbol: u8,
    scrambling_id: u16,
    n_scid: u8,
    reference_prb: u16,
    first_prb: u16,
    prb_count: u16,
) -> Result<Vec<PdschDmrsRe>, PdschDmrsError> {
    if prb_count == 0
        || reference_prb > first_prb
        || first_prb >= MAX_PRBS
        || first_prb
            .checked_add(prb_count)
            .is_none_or(|end| end > MAX_PRBS)
    {
        return Err(PdschDmrsError::InvalidPrbRange {
            first_prb,
            prb_count,
        });
    }
    let c_init = pdsch_dmrs_c_init(numerology, slot, symbol, scrambling_id, n_scid)?;
    // r(m) for m < skip belongs to the PRBs between the reference point and the allocation
    let skip = usize::from(first_prb - reference_prb) * RE_PER_PRB;
    let sequence_len = usize::from(prb_count)
        .checked_mul(RE_PER_PRB)
        .ok_or(PdschDmrsError::ArithmeticOverflow)?;
    let gold_len = (skip + sequence_len)
        .checked_mul(2)
        .ok_or(PdschDmrsError::ArithmeticOverflow)?;
    let sequence = gold_sequence(c_init, gold_len).map_err(PdschDmrsError::GoldSequence)?;

    let mut output = Vec::with_capacity(sequence_len);
    for i in 0..sequence_len {
        let m = skip + i;
        let prb_offset = i / RE_PER_PRB;
        let local_re = i % RE_PER_PRB;
        let subcarrier = (local_re * 2) as u8;
        output.push(PdschDmrsRe {
            prb: first_prb + prb_offset as u16,
            subcarrier,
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
    fn sequence_is_counted_from_the_reference_point_not_the_allocation() {
        // PRBs 0..10 from the reference, restricted to 4..10, equal the allocation 4..10 (7.4.1.1.2 reference for k)
        let wide = map_pdsch_dmrs_type1_port1000(1, 7, 2, 301, 0, 0, 0, 10).unwrap();
        let alloc = map_pdsch_dmrs_type1_port1000(1, 7, 2, 301, 0, 0, 4, 6).unwrap();
        assert_eq!(&wide[24..], &alloc[..]);
        // the same allocation with the reference at the first PRB (the pre-fix restart) is a different sequence
        let restart = map_pdsch_dmrs_type1_port1000(1, 7, 2, 301, 0, 4, 4, 6).unwrap();
        assert_eq!(restart.iter().map(|re| (re.prb, re.subcarrier)).collect::<Vec<_>>(),
            alloc.iter().map(|re| (re.prb, re.subcarrier)).collect::<Vec<_>>());
        assert_ne!(restart, alloc);
        // a shifted reference (CORESET#0 at PRB 3) shifts the sequence: PRB p uses r(6 (p - 3) ..)
        let shifted = map_pdsch_dmrs_type1_port1000(1, 7, 2, 301, 0, 3, 7, 3).unwrap();
        let base = map_pdsch_dmrs_type1_port1000(1, 7, 2, 301, 0, 0, 4, 3).unwrap();
        assert!(shifted.iter().zip(&base).all(|(a, b)| a.prb == b.prb + 3 && a.subcarrier == b.subcarrier && a.value == b.value));
        assert_ne!(shifted.iter().map(|re| re.value).collect::<Vec<_>>(),
            map_pdsch_dmrs_type1_port1000(1, 7, 2, 301, 0, 0, 7, 3).unwrap().iter().map(|re| re.value).collect::<Vec<_>>());
        // the reference may not lie above the allocation
        assert_eq!(map_pdsch_dmrs_type1_port1000(1, 7, 2, 301, 0, 5, 4, 6),
            Err(PdschDmrsError::InvalidPrbRange { first_prb: 4, prb_count: 6 }));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
