//! Bounded Msg3 PUSCH waveform composition for the 40 MHz n48 carrier.

use super::rar_grant::N48Msg3GrantSchedule;
use super::{
    map_msg3_pusch_data_re_type1, map_pusch_msg3_dmrs_type1_port0, modulate_msg3_pusch_qpsk,
    prepare_n48_msg3_pusch_codeword, scramble_msg3_pusch_codeword, Complex64, Msg3PuschCodingError,
    OfdmConfig, OfdmError, OfdmSlotGrid, PdschModulationError, PreparedMsg3PuschCodeword,
    PuschDataRe, PuschDmrsError, PuschDmrsRe, PuschMappingError, SYMBOLS_PER_SLOT,
};

const CARRIER_PRBS: u16 = 106;
const CARRIER_SUBCARRIERS: usize = CARRIER_PRBS as usize * 12;
const CARRIER_ZERO_SUBCARRIER: usize = CARRIER_SUBCARRIERS / 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Msg3PuschWaveformError {
    InvalidGrant,
    UnsupportedCarrier,
    InvalidDmrsSymbols,
    Coding(Msg3PuschCodingError),
    Scrambling(super::DlSchScramblingError),
    Modulation(PdschModulationError),
    Dmrs(PuschDmrsError),
    Mapping(PuschMappingError),
    Ofdm(OfdmError),
    ResourceOutsideFft {
        prb: u16,
        subcarrier: u8,
    },
    ResourceCollision {
        symbol: u8,
        prb: u16,
        subcarrier: u8,
    },
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48Msg3PuschTransmission {
    pub coding: PreparedMsg3PuschCodeword,
    pub dmrs_re: Vec<PuschDmrsRe>,
    pub data_re: Vec<PuschDataRe>,
    pub grid: OfdmSlotGrid,
    pub iq_samples: Vec<Complex64>,
}

/// Prepare and transmit one caller-supplied Msg3 MAC transport block using the
/// bounded n48/40 MHz, μ=1, single-layer QPSK profile. The caller provides the
/// DM-RS symbols selected from the active PUSCH configuration. Only contiguous
/// non-hopped mapping, type-1 DM-RS port 0, and one or two CDM groups without
/// data are represented; UCI, PT-RS, muting, transform precoding, and other
/// configured resource exclusions are not included.
pub fn transmit_n48_msg3_pusch_single_layer(
    transport_block: &[u8],
    grant: N48Msg3GrantSchedule,
    tc_rnti: u16,
    physical_cell_id: u16,
    dmrs_symbols: &[u8],
    dmrs_cdm_groups_without_data: u8,
    tp_pi2_bpsk_enabled: bool,
    ofdm: OfdmConfig,
) -> Result<N48Msg3PuschTransmission, Msg3PuschWaveformError> {
    if ofdm.numerology != 1
        || ofdm.validate().is_err()
        || grant.target_slot_in_frame >= 20
        || grant.start_symbol >= SYMBOLS_PER_SLOT as u8
        || grant.symbol_count == 0
        || grant
            .start_symbol
            .checked_add(grant.symbol_count)
            .is_none_or(|end| end > SYMBOLS_PER_SLOT as u8)
        || grant.prb_count == 0
        || grant
            .start_prb
            .checked_add(grant.prb_count)
            .is_none_or(|end| end > CARRIER_PRBS)
        || grant.mapping_type != super::Sib1PdschMappingType::TypeA
    {
        return Err(Msg3PuschWaveformError::InvalidGrant);
    }
    if dmrs_symbols.is_empty()
        || dmrs_symbols.windows(2).any(|pair| pair[0] >= pair[1])
        || dmrs_symbols.iter().any(|&symbol| {
            symbol < grant.start_symbol || symbol >= grant.start_symbol + grant.symbol_count
        })
    {
        return Err(Msg3PuschWaveformError::InvalidDmrsSymbols);
    }
    if ofdm.fft_size < CARRIER_SUBCARRIERS {
        return Err(Msg3PuschWaveformError::UnsupportedCarrier);
    }

    let symbols: Vec<u8> = (grant.start_symbol..grant.start_symbol + grant.symbol_count).collect();
    let coding_profile = super::derive_n48_msg3_pusch_coding_profile_for_grant(
        grant,
        tp_pi2_bpsk_enabled,
        dmrs_symbols.len() as u8,
        dmrs_cdm_groups_without_data,
    )
    .map_err(Msg3PuschWaveformError::Coding)?;
    let coding = prepare_n48_msg3_pusch_codeword(transport_block, coding_profile)
        .map_err(Msg3PuschWaveformError::Coding)?;
    let scrambled =
        scramble_msg3_pusch_codeword(&coding.rate_matched.bits, tc_rnti, physical_cell_id)
            .map_err(Msg3PuschWaveformError::Scrambling)?;
    let modulated =
        modulate_msg3_pusch_qpsk(&scrambled).map_err(Msg3PuschWaveformError::Modulation)?;

    let mut dmrs_re = Vec::new();
    for &symbol in dmrs_symbols {
        dmrs_re.extend(
            map_pusch_msg3_dmrs_type1_port0(
                ofdm.numerology,
                grant.target_slot_in_frame.into(),
                symbol,
                physical_cell_id,
                // transform precoding disabled: reference point CRB 0 (TS 38.211 6.4.1.1.3)
                super::N48_CRB0_CARRIER_PRB,
                grant.start_prb,
                grant.prb_count,
            )
            .map_err(Msg3PuschWaveformError::Dmrs)?,
        );
    }
    let data_re = map_msg3_pusch_data_re_type1(
        grant.start_prb,
        grant.prb_count,
        &symbols,
        &dmrs_re,
        dmrs_cdm_groups_without_data,
        &modulated,
    )
    .map_err(Msg3PuschWaveformError::Mapping)?;

    let slot_in_subframe = usize::from(grant.target_slot_in_frame % 2);
    let mut grid = OfdmSlotGrid {
        config: ofdm,
        slot_in_subframe,
        symbols: vec![vec![Complex64::ZERO; ofdm.fft_size]; SYMBOLS_PER_SLOT],
    };
    let mut occupied = vec![false; SYMBOLS_PER_SLOT * CARRIER_SUBCARRIERS];
    for re in &dmrs_re {
        place_resource_element(
            &mut grid,
            &mut occupied,
            re.prb,
            re.subcarrier,
            re.symbol,
            re.value,
        )?;
    }
    if dmrs_cdm_groups_without_data == 2 {
        for &symbol in dmrs_symbols {
            for prb in grant.start_prb..grant.start_prb + grant.prb_count {
                for subcarrier in (1u8..12).step_by(2) {
                    // The second type-1 CDM group has no data. It is reserved
                    // even though this single-port transmitter emits no DM-RS
                    // value on that group.
                    let carrier_sc = usize::from(prb) * 12 + usize::from(subcarrier);
                    let index = usize::from(symbol) * CARRIER_SUBCARRIERS + carrier_sc;
                    occupied[index] = true;
                }
            }
        }
    }
    for re in &data_re {
        place_resource_element(
            &mut grid,
            &mut occupied,
            re.prb,
            re.subcarrier,
            re.symbol,
            re.value,
        )?;
    }
    let iq_samples = grid.modulate().map_err(Msg3PuschWaveformError::Ofdm)?;
    Ok(N48Msg3PuschTransmission {
        coding,
        dmrs_re,
        data_re,
        grid,
        iq_samples,
    })
}

fn place_resource_element(
    grid: &mut OfdmSlotGrid,
    occupied: &mut [bool],
    prb: u16,
    subcarrier: u8,
    symbol: u8,
    value: Complex64,
) -> Result<(), Msg3PuschWaveformError> {
    let carrier_sc = usize::from(prb) * 12 + usize::from(subcarrier);
    let fft_bin = (carrier_sc as isize - CARRIER_ZERO_SUBCARRIER as isize)
        .rem_euclid(grid.config.fft_size as isize) as usize;
    if fft_bin >= grid.config.fft_size {
        return Err(Msg3PuschWaveformError::ResourceOutsideFft { prb, subcarrier });
    }
    let index = usize::from(symbol) * CARRIER_SUBCARRIERS + carrier_sc;
    if occupied[index] {
        return Err(Msg3PuschWaveformError::ResourceCollision {
            symbol,
            prb,
            subcarrier,
        });
    }
    occupied[index] = true;
    grid.symbols[usize::from(symbol)][fft_bin] = value;
    Ok(())
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
