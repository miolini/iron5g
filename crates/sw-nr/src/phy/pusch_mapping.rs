//! Msg3 PUSCH data-RE mapping for contiguous, non-hopped allocations.

use super::pusch_dmrs::PuschDmrsRe;
use super::Complex64;

const MAX_PRBS: u16 = 275;
const SYMBOLS_PER_SLOT: u8 = 14;
const SUBCARRIERS_PER_PRB: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PuschMappingError {
    InvalidPrbRange {
        first_prb: u16,
        prb_count: u16,
    },
    EmptySymbolAllocation,
    SymbolOutOfRange(u8),
    SymbolsNotStrictlyIncreasing,
    InvalidDmrsCdmGroupCount(u8),
    EmptyDmrs,
    InvalidDmrsLocation,
    IncompleteDmrs {
        symbol: u8,
        expected: usize,
        actual: usize,
    },
    DuplicateReservedLocation,
    ArithmeticOverflow,
    WrongModulationSymbolCount {
        expected: usize,
        actual: usize,
    },
}

/// One modulated PUSCH data resource element.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PuschDataRe {
    pub prb: u16,
    pub subcarrier: u8,
    pub symbol: u8,
    pub value: Complex64,
}

/// Map already modulated Msg3 symbols into a contiguous, non-hopped PUSCH
/// allocation. The ordering is increasing subcarrier across the assigned VRBs,
/// then increasing OFDM symbol as specified by TS 38.211 §6.3.1.6. Supplied
/// DM-RS REs and all REs in additional configured type-1 CDM groups without
/// data are excluded. PT-RS, muting, co-scheduled UE exclusions, VRB hopping,
/// and interleaved mapping are not represented by this bounded interface.
pub fn map_msg3_pusch_data_re_type1(
    first_prb: u16,
    prb_count: u16,
    allocated_symbols: &[u8],
    dmrs: &[PuschDmrsRe],
    dmrs_cdm_groups_without_data: u8,
    modulation_symbols: &[Complex64],
) -> Result<Vec<PuschDataRe>, PuschMappingError> {
    if !matches!(dmrs_cdm_groups_without_data, 1 | 2) {
        return Err(PuschMappingError::InvalidDmrsCdmGroupCount(
            dmrs_cdm_groups_without_data,
        ));
    }
    if prb_count == 0
        || first_prb >= MAX_PRBS
        || first_prb
            .checked_add(prb_count)
            .is_none_or(|end| end > MAX_PRBS)
    {
        return Err(PuschMappingError::InvalidPrbRange {
            first_prb,
            prb_count,
        });
    }
    if allocated_symbols.is_empty() {
        return Err(PuschMappingError::EmptySymbolAllocation);
    }
    for (index, &symbol) in allocated_symbols.iter().enumerate() {
        if symbol >= SYMBOLS_PER_SLOT {
            return Err(PuschMappingError::SymbolOutOfRange(symbol));
        }
        if index > 0 && allocated_symbols[index - 1] >= symbol {
            return Err(PuschMappingError::SymbolsNotStrictlyIncreasing);
        }
    }

    let rb_count = usize::from(prb_count);
    let slot_re_count = rb_count
        .checked_mul(SUBCARRIERS_PER_PRB)
        .and_then(|value| value.checked_mul(usize::from(SYMBOLS_PER_SLOT)))
        .ok_or(PuschMappingError::ArithmeticOverflow)?;
    let mut reserved = vec![false; slot_re_count];
    for re in dmrs {
        if re.prb < first_prb
            || re.prb >= first_prb + prb_count
            || usize::from(re.subcarrier) >= SUBCARRIERS_PER_PRB
            || re.subcarrier % 2 != 0
            || !allocated_symbols.contains(&re.symbol)
        {
            return Err(PuschMappingError::InvalidDmrsLocation);
        }
        let index = slot_re_index(
            usize::from(re.prb - first_prb),
            usize::from(re.subcarrier),
            usize::from(re.symbol),
        );
        if reserved[index] {
            return Err(PuschMappingError::DuplicateReservedLocation);
        }
        reserved[index] = true;
    }
    if dmrs.is_empty() {
        return Err(PuschMappingError::EmptyDmrs);
    }
    let expected_dmrs_per_symbol = usize::from(prb_count)
        .checked_mul(6)
        .ok_or(PuschMappingError::ArithmeticOverflow)?;
    for &symbol in allocated_symbols {
        let actual = dmrs.iter().filter(|re| re.symbol == symbol).count();
        if actual != 0 && actual != expected_dmrs_per_symbol {
            return Err(PuschMappingError::IncompleteDmrs {
                symbol,
                expected: expected_dmrs_per_symbol,
                actual,
            });
        }
    }

    if dmrs_cdm_groups_without_data == 2 {
        for &symbol in allocated_symbols {
            if !dmrs.iter().any(|re| re.symbol == symbol) {
                continue;
            }
            for prb_offset in 0..rb_count {
                for subcarrier in (1..SUBCARRIERS_PER_PRB).step_by(2) {
                    let index = slot_re_index(prb_offset, subcarrier, usize::from(symbol));
                    if reserved[index] {
                        return Err(PuschMappingError::DuplicateReservedLocation);
                    }
                    reserved[index] = true;
                }
            }
        }
    }

    // TS 38.211 6.3.1.6: "in increasing order of first the index k' over the assigned virtual resource blocks ...
    // and then the index l": the subcarrier runs fastest (checked against srsRAN_4G, tests/mapping_srsran_oracle.rs).
    let data_re_count = allocated_symbols
        .iter()
        .flat_map(|&symbol| (0..rb_count * SUBCARRIERS_PER_PRB).map(move |subcarrier| (subcarrier, symbol)))
        .filter(|&(subcarrier, symbol)| {
            !reserved[slot_re_index(
                subcarrier / SUBCARRIERS_PER_PRB,
                subcarrier % SUBCARRIERS_PER_PRB,
                usize::from(symbol),
            )]
        })
        .count();
    if modulation_symbols.len() != data_re_count {
        return Err(PuschMappingError::WrongModulationSymbolCount {
            expected: data_re_count,
            actual: modulation_symbols.len(),
        });
    }

    let mut output = Vec::with_capacity(data_re_count);
    let mut data_index = 0;
    for &symbol in allocated_symbols {
        for subcarrier in 0..rb_count * SUBCARRIERS_PER_PRB {
            if reserved[slot_re_index(
                subcarrier / SUBCARRIERS_PER_PRB,
                subcarrier % SUBCARRIERS_PER_PRB,
                usize::from(symbol),
            )] {
                continue;
            }
            output.push(PuschDataRe {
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

fn slot_re_index(rb: usize, subcarrier: usize, symbol: usize) -> usize {
    (rb * SUBCARRIERS_PER_PRB + subcarrier) * usize::from(SYMBOLS_PER_SLOT) + symbol
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
