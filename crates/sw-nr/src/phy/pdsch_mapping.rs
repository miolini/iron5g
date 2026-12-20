//! Single-layer PDSCH data RE mapping from TS 38.211 §7.3.1.5.

use super::pdsch_dmrs::PdschDmrsRe;
use super::Complex64;

const MAX_PRBS: u16 = 275;
const SYMBOLS_PER_SLOT: u8 = 14;
const SUBCARRIERS_PER_PRB: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdschMappingError {
    InvalidPrbRange { first_prb: u16, prb_count: u16 },
    EmptySymbolAllocation,
    SymbolOutOfRange(u8),
    SymbolsNotStrictlyIncreasing,
    InvalidDmrsLocation,
    InvalidDmrsCdmGroupCount(u8),
    DuplicateDmrsLocation,
    ArithmeticOverflow,
    WrongModulationSymbolCount { expected: usize, actual: usize },
}

/// A single-layer PDSCH data resource element after codeword modulation.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdschDataRe {
    pub prb: u16,
    pub subcarrier: u8,
    pub symbol: u8,
    pub value: Complex64,
}

/// Map already-modulated symbols to a contiguous PDSCH allocation.
///
/// The selected symbol indexes and DM-RS coordinates must already have been
/// derived from DCI/RRC. The mapper implements the TS 38.211 frequency-first,
/// then time ordering across the assigned virtual RBs for the single-layer,
/// non-interleaved contiguous-PRB case. DM-RS REs supplied in `dmrs` are
/// excluded from data mapping. Other reserved resources (CSI-RS, PT-RS,
/// unavailable REs, rate-match patterns) are not yet represented and must not
/// overlap this call's allocation.
pub fn map_pdsch_data_re(
    first_prb: u16,
    prb_count: u16,
    allocated_symbols: &[u8],
    dmrs: &[PdschDmrsRe],
    modulation_symbols: &[Complex64],
) -> Result<Vec<PdschDataRe>, PdschMappingError> {
    map_pdsch_data_re_with_cdm_groups(
        first_prb,
        prb_count,
        allocated_symbols,
        dmrs,
        1,
        modulation_symbols,
    )
}

/// Map PDSCH data while reserving every DM-RS CDM group without data.
/// Configuration type 1 has six RE per PRB in each CDM group. The actual
/// reference symbols in `dmrs` remain the only values transmitted as DM-RS;
/// additional groups are excluded from data but are not populated here.
pub fn map_pdsch_data_re_with_cdm_groups(
    first_prb: u16,
    prb_count: u16,
    allocated_symbols: &[u8],
    dmrs: &[PdschDmrsRe],
    dmrs_cdm_groups_without_data: u8,
    modulation_symbols: &[Complex64],
) -> Result<Vec<PdschDataRe>, PdschMappingError> {
    if !matches!(dmrs_cdm_groups_without_data, 1 | 2) {
        return Err(PdschMappingError::InvalidDmrsCdmGroupCount(
            dmrs_cdm_groups_without_data,
        ));
    }
    if prb_count == 0
        || first_prb >= MAX_PRBS
        || first_prb
            .checked_add(prb_count)
            .is_none_or(|end| end > MAX_PRBS)
    {
        return Err(PdschMappingError::InvalidPrbRange {
            first_prb,
            prb_count,
        });
    }
    if allocated_symbols.is_empty() {
        return Err(PdschMappingError::EmptySymbolAllocation);
    }
    for (index, &symbol) in allocated_symbols.iter().enumerate() {
        if symbol >= SYMBOLS_PER_SLOT {
            return Err(PdschMappingError::SymbolOutOfRange(symbol));
        }
        if index > 0 && allocated_symbols[index - 1] >= symbol {
            return Err(PdschMappingError::SymbolsNotStrictlyIncreasing);
        }
    }

    let rb_count = usize::from(prb_count);
    let slot_re_count = rb_count
        .checked_mul(SUBCARRIERS_PER_PRB)
        .and_then(|v| v.checked_mul(usize::from(SYMBOLS_PER_SLOT)))
        .ok_or(PdschMappingError::ArithmeticOverflow)?;
    let mut reserved = vec![false; slot_re_count];
    for re in dmrs {
        if re.prb < first_prb
            || re.prb >= first_prb + prb_count
            || re.subcarrier >= SUBCARRIERS_PER_PRB as u8
            || !allocated_symbols.contains(&re.symbol)
        {
            return Err(PdschMappingError::InvalidDmrsLocation);
        }
        let index = slot_re_index(
            rb_count,
            usize::from(re.prb - first_prb),
            usize::from(re.subcarrier),
            usize::from(re.symbol),
        );
        if reserved[index] {
            return Err(PdschMappingError::DuplicateDmrsLocation);
        }
        reserved[index] = true;
    }
    if dmrs_cdm_groups_without_data == 2 {
        for &symbol in allocated_symbols {
            if !dmrs.iter().any(|re| re.symbol == symbol) {
                continue;
            }
            for prb_offset in 0..rb_count {
                for subcarrier in (1..SUBCARRIERS_PER_PRB).step_by(2) {
                    let index =
                        slot_re_index(rb_count, prb_offset, subcarrier, usize::from(symbol));
                    if reserved[index] {
                        return Err(PdschMappingError::DuplicateDmrsLocation);
                    }
                    reserved[index] = true;
                }
            }
        }
    }

    // TS 38.211 7.3.1.5: "in increasing order of first the index k' over the assigned virtual resource blocks ...
    // and then the index l": the subcarrier runs fastest (checked against srsRAN_4G, tests/mapping_srsran_oracle.rs).
    let mut data_re_count = 0usize;
    for &symbol in allocated_symbols {
        for subcarrier in 0..rb_count * SUBCARRIERS_PER_PRB {
            if !reserved[slot_re_index(
                rb_count,
                subcarrier / SUBCARRIERS_PER_PRB,
                subcarrier % SUBCARRIERS_PER_PRB,
                usize::from(symbol),
            )] {
                data_re_count += 1;
            }
        }
    }
    if modulation_symbols.len() != data_re_count {
        return Err(PdschMappingError::WrongModulationSymbolCount {
            expected: data_re_count,
            actual: modulation_symbols.len(),
        });
    }

    let mut output = Vec::with_capacity(data_re_count);
    let mut data_index = 0;
    for &symbol in allocated_symbols {
        for subcarrier in 0..rb_count * SUBCARRIERS_PER_PRB {
            if reserved[slot_re_index(
                rb_count,
                subcarrier / SUBCARRIERS_PER_PRB,
                subcarrier % SUBCARRIERS_PER_PRB,
                usize::from(symbol),
            )] {
                continue;
            }
            output.push(PdschDataRe {
                prb: first_prb + (subcarrier / SUBCARRIERS_PER_PRB) as u16,
                subcarrier: (subcarrier % SUBCARRIERS_PER_PRB) as u8,
                symbol,
                value: modulation_symbols[data_index],
            });
            data_index += 1;
        }
    }
    Ok(output)
}

fn slot_re_index(rb_count: usize, prb_offset: usize, subcarrier: usize, symbol: usize) -> usize {
    (symbol * rb_count + prb_offset) * SUBCARRIERS_PER_PRB + subcarrier
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
