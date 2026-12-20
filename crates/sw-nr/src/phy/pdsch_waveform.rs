//! Compose the implemented single-layer QPSK PDSCH path onto an OFDM slot.

use super::dci::{RaRntiDciFields, SiDciFields};
use super::dl_sch_scramble::{scramble_dl_sch_codeword, DlSchScramblingError};
use super::ofdm::{OfdmError, OfdmSlotGrid};
use super::pdsch_dmrs::{
    map_pdsch_dmrs_type1_port1000, PdschDmrsError, PdschDmrsRe, N48_CRB0_CARRIER_PRB,
};
use super::pdsch_mapping::{map_pdsch_data_re_with_cdm_groups, PdschDataRe, PdschMappingError};
use super::pdsch_modulation::{modulate_pdsch_qpsk, PdschModulationError};
use super::pdsch_schedule::Sib1PdschAllocation;
use super::pdsch_tbs::{
    derive_n48_ra_rnti_pdsch_coding_profile, prepare_n48_ra_rnti_pdsch_codeword,
    prepare_n48_sib1_pdsch_codeword, PreparedRaRntiPdschCodeword, PreparedSib1PdschCodeword,
    RaRntiPdschCodingProfile, Sib1TbsError,
};
use super::Complex64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdschWaveformError {
    Ofdm(OfdmError),
    Scrambling(DlSchScramblingError),
    Modulation(PdschModulationError),
    Dmrs(PdschDmrsError),
    Mapping(PdschMappingError),
    GridShape,
    InvalidGridSlot {
        slot: usize,
        slots_per_subframe: usize,
    },
    InvalidCarrierGeometry {
        carrier_subcarriers: usize,
        zero_frequency_subcarrier: usize,
        fft_size: usize,
    },
    InvalidPowerScale,
    UnsupportedAdditionalDmrs,
    FrequencyBinOutsideFft {
        bin: usize,
        fft_size: usize,
    },
    ResourceElementCollision {
        symbol: usize,
        bin: usize,
    },
    NonFiniteSymbol,
    Sib1Coding(Sib1TbsError),
    RaRntiCoding(Sib1TbsError),
}

/// A one-layer QPSK PDSCH mapped and modulated as one OFDM slot.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdschQpskTransmission {
    pub scrambled_bits: Vec<u8>,
    pub modulation_symbols: Vec<Complex64>,
    pub dmrs_re: Vec<PdschDmrsRe>,
    pub data_re: Vec<PdschDataRe>,
    pub iq_samples: Vec<Complex64>,
}

/// The composed result of preparing an SI-RNTI SIB1 transport block and
/// mapping its rate-matched codeword into one PDSCH OFDM slot.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1PdschTransmission {
    pub codeword: PreparedSib1PdschCodeword,
    pub waveform: PdschQpskTransmission,
}

/// The composed result of preparing and transmitting an RA-RNTI/MsgB-RNTI
/// transport block through the bounded one-layer QPSK PDSCH path.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RaRntiPdschTransmission {
    pub coding_profile: RaRntiPdschCodingProfile,
    pub codeword: PreparedRaRntiPdschCodeword,
    pub waveform: PdschQpskTransmission,
}

/// Prepare a byte-aligned RAR TB from an RA-RNTI DCI grant and map its
/// rate-matched codeword into one PDSCH slot. This bounded profile supports
/// one front-loaded type-1 DM-RS symbol and derives data REs from the resolved
/// allocation and CDM groups without data. Allocations that require additional
/// DM-RS under the DCI 1_0 default are rejected. The caller still supplies the
/// serving-cell scrambling identities and amplitude scales, places the PDSCH
/// in the K0-selected slot, and must avoid any other unavailable resources.
#[allow(clippy::too_many_arguments)]
pub fn transmit_n48_ra_rnti_pdsch_single_layer(
    grid: &mut OfdmSlotGrid,
    carrier_subcarriers: usize,
    zero_frequency_subcarrier: usize,
    slot_within_frame: u16,
    dci: RaRntiDciFields,
    allocation: Sib1PdschAllocation,
    ra_rnti: u16,
    data_scrambling_id: u16,
    dmrs_scrambling_id: u16,
    dmrs_n_scid: u8,
    data_amplitude_scale: f64,
    dmrs_amplitude_scale: f64,
    transport_block: &[u8],
) -> Result<RaRntiPdschTransmission, PdschWaveformError> {
    if allocation.prb_count == 0
        || allocation.symbol_count == 0
        || allocation.symbol_count > 14
        || u16::from(allocation.start_symbol) + u16::from(allocation.symbol_count) > 14
        || allocation.dmrs_symbol < allocation.start_symbol
        || allocation.dmrs_symbol >= allocation.start_symbol + allocation.symbol_count
        || !matches!(allocation.dmrs_cdm_groups_without_data, 1 | 2)
    {
        return Err(PdschWaveformError::RaRntiCoding(
            Sib1TbsError::InvalidResourceAllocation,
        ));
    }
    if allocation.requires_additional_dmrs_for_dci_1_0() {
        return Err(PdschWaveformError::UnsupportedAdditionalDmrs);
    }
    let dmrs_re_per_prb = usize::from(allocation.dmrs_cdm_groups_without_data) * 6;
    let data_re_per_prb = usize::from(allocation.symbol_count)
        .checked_mul(12)
        .and_then(|re| re.checked_sub(dmrs_re_per_prb))
        .ok_or(PdschWaveformError::RaRntiCoding(
            Sib1TbsError::NoDataResourceElements,
        ))?;
    let coding_profile = derive_n48_ra_rnti_pdsch_coding_profile(
        dci,
        data_re_per_prb,
        usize::from(allocation.prb_count),
    )
    .map_err(PdschWaveformError::RaRntiCoding)?;
    let codeword = prepare_n48_ra_rnti_pdsch_codeword(transport_block, coding_profile)
        .map_err(PdschWaveformError::RaRntiCoding)?;
    let allocated_symbols = (allocation.start_symbol
        ..allocation.start_symbol + allocation.symbol_count)
        .collect::<Vec<_>>();
    let waveform = transmit_pdsch_qpsk_single_layer(
        grid,
        carrier_subcarriers,
        zero_frequency_subcarrier,
        slot_within_frame,
        // not SI-RNTI: the DM-RS reference point is CRB 0 (TS 38.211 7.4.1.1.2)
        N48_CRB0_CARRIER_PRB,
        allocation.first_prb,
        allocation.prb_count,
        &allocated_symbols,
        allocation.dmrs_symbol,
        allocation.dmrs_cdm_groups_without_data,
        ra_rnti,
        data_scrambling_id,
        dmrs_scrambling_id,
        dmrs_n_scid,
        data_amplitude_scale,
        dmrs_amplitude_scale,
        &codeword.rate_matched.bits,
    )?;
    Ok(RaRntiPdschTransmission {
        coding_profile,
        codeword,
        waveform,
    })
}

/// Compose the implemented single-layer SI-RNTI DL-SCH preparation and QPSK
/// PDSCH transmit slices. The input is a caller-provided transport-block bit
/// vector of the grant-derived TBS size; this function does not encode RRC
/// SIB1, construct transparent MAC, derive all DM-RS positions, or infer
/// serving-cell scrambling/power configuration.
#[allow(clippy::too_many_arguments)]
pub fn transmit_n48_sib1_pdsch_single_layer(
    grid: &mut OfdmSlotGrid,
    carrier_subcarriers: usize,
    zero_frequency_subcarrier: usize,
    slot_within_frame: u16,
    dci: SiDciFields,
    allocation: Sib1PdschAllocation,
    rnti: u16,
    data_scrambling_id: u16,
    dmrs_scrambling_id: u16,
    dmrs_n_scid: u8,
    data_amplitude_scale: f64,
    dmrs_amplitude_scale: f64,
    transport_block_bits: &[u8],
) -> Result<Sib1PdschTransmission, PdschWaveformError> {
    let codeword = prepare_n48_sib1_pdsch_codeword(transport_block_bits, dci, allocation)
        .map_err(PdschWaveformError::Sib1Coding)?;
    transmit_prepared_n48_sib1_pdsch_single_layer(
        grid,
        carrier_subcarriers,
        zero_frequency_subcarrier,
        slot_within_frame,
        sib1_coreset0_first_prb(dci, allocation)?,
        allocation,
        rnti,
        data_scrambling_id,
        dmrs_scrambling_id,
        dmrs_n_scid,
        data_amplitude_scale,
        dmrs_amplitude_scale,
        codeword,
    )
}

/// Grid PRB of CORESET#0's lowest RB for an SI-RNTI Type0 allocation: the
/// DCI 1_0 frequency assignment counts RBs from it, and
/// [`super::resolve_n48_sib1_pdsch_allocation`] places `first_prb` at
/// `coreset_first_prb + start_rb`.
pub fn sib1_coreset0_first_prb(
    dci: SiDciFields,
    allocation: Sib1PdschAllocation,
) -> Result<u16, PdschWaveformError> {
    allocation
        .first_prb
        .checked_sub(u16::from(dci.start_rb))
        .ok_or(PdschWaveformError::Dmrs(PdschDmrsError::InvalidPrbRange {
            first_prb: allocation.first_prb,
            prb_count: allocation.prb_count,
        }))
}

/// Transmit an already prepared grant-sized SIB1 codeword through the bounded
/// PDSCH waveform mapper. This lets upper layers compose RRC and transparent
/// MAC once, then reuse that exact coded transport block here.
/// `coreset0_first_prb` (grid PRB of CORESET#0's lowest RB) is the DM-RS
/// reference point for this SI-RNTI Type0 PDSCH (TS 38.211 7.4.1.1.2).
#[allow(clippy::too_many_arguments)]
pub fn transmit_prepared_n48_sib1_pdsch_single_layer(
    grid: &mut OfdmSlotGrid,
    carrier_subcarriers: usize,
    zero_frequency_subcarrier: usize,
    slot_within_frame: u16,
    coreset0_first_prb: u16,
    allocation: Sib1PdschAllocation,
    rnti: u16,
    data_scrambling_id: u16,
    dmrs_scrambling_id: u16,
    dmrs_n_scid: u8,
    data_amplitude_scale: f64,
    dmrs_amplitude_scale: f64,
    codeword: PreparedSib1PdschCodeword,
) -> Result<Sib1PdschTransmission, PdschWaveformError> {
    let allocated_symbols = (allocation.start_symbol
        ..allocation.start_symbol + allocation.symbol_count)
        .collect::<Vec<_>>();
    let waveform = transmit_pdsch_qpsk_single_layer(
        grid,
        carrier_subcarriers,
        zero_frequency_subcarrier,
        slot_within_frame,
        coreset0_first_prb,
        allocation.first_prb,
        allocation.prb_count,
        &allocated_symbols,
        allocation.dmrs_symbol,
        allocation.dmrs_cdm_groups_without_data,
        rnti,
        data_scrambling_id,
        dmrs_scrambling_id,
        dmrs_n_scid,
        data_amplitude_scale,
        dmrs_amplitude_scale,
        &codeword.rate_matched.bits,
    )?;
    Ok(Sib1PdschTransmission { codeword, waveform })
}

/// Build the bounded PDSCH transmit subset implemented in this crate:
/// DL-SCH codeword scrambling, QPSK, type-1/port-1000 DM-RS for one supplied
/// DM-RS symbol, contiguous single-layer data-RE mapping, carrier-bin
/// placement, and OFDM modulation.
///
/// `slot_within_frame`, `dmrs_symbol`, `first_prb`, and `prb_count` are already
/// resolved by higher-layer/DCI procedures. Scrambling identities and linear
/// amplitude scales are explicit inputs; this function does not infer RRC
/// state, the PDSCH allocation, or standards power-control values. The grid is
/// updated only after all REs have passed collision and geometry checks.
/// `dmrs_reference_prb` is the grid PRB of the DM-RS reference point for `k`
/// (TS 38.211 7.4.1.1.2: CORESET#0's lowest RB for SI-RNTI Type0, otherwise
/// CRB 0 = [`N48_CRB0_CARRIER_PRB`]).
#[allow(clippy::too_many_arguments)]
pub fn transmit_pdsch_qpsk_single_layer(
    grid: &mut OfdmSlotGrid,
    carrier_subcarriers: usize,
    zero_frequency_subcarrier: usize,
    slot_within_frame: u16,
    dmrs_reference_prb: u16,
    first_prb: u16,
    prb_count: u16,
    allocated_symbols: &[u8],
    dmrs_symbol: u8,
    dmrs_cdm_groups_without_data: u8,
    rnti: u16,
    data_scrambling_id: u16,
    dmrs_scrambling_id: u16,
    dmrs_n_scid: u8,
    data_amplitude_scale: f64,
    dmrs_amplitude_scale: f64,
    rate_matched_bits: &[u8],
) -> Result<PdschQpskTransmission, PdschWaveformError> {
    let config = grid.config.validate().map_err(PdschWaveformError::Ofdm)?;
    let slots_per_subframe = 1usize << config.numerology;
    if grid.slot_in_subframe >= slots_per_subframe {
        return Err(PdschWaveformError::InvalidGridSlot {
            slot: grid.slot_in_subframe,
            slots_per_subframe,
        });
    }
    if grid.symbols.len() != 14
        || grid
            .symbols
            .iter()
            .any(|symbol| symbol.len() != config.fft_size)
    {
        return Err(PdschWaveformError::GridShape);
    }
    if !data_amplitude_scale.is_finite()
        || data_amplitude_scale <= 0.0
        || !dmrs_amplitude_scale.is_finite()
        || dmrs_amplitude_scale <= 0.0
    {
        return Err(PdschWaveformError::InvalidPowerScale);
    }
    if carrier_subcarriers == 0
        || carrier_subcarriers > config.fft_size
        || zero_frequency_subcarrier >= carrier_subcarriers
    {
        return Err(PdschWaveformError::InvalidCarrierGeometry {
            carrier_subcarriers,
            zero_frequency_subcarrier,
            fft_size: config.fft_size,
        });
    }

    let scrambled_bits = scramble_dl_sch_codeword(rate_matched_bits, rnti, 0, data_scrambling_id)
        .map_err(PdschWaveformError::Scrambling)?;
    let modulation_symbols =
        modulate_pdsch_qpsk(&scrambled_bits).map_err(PdschWaveformError::Modulation)?;
    let dmrs_re = map_pdsch_dmrs_type1_port1000(
        config.numerology,
        slot_within_frame,
        dmrs_symbol,
        dmrs_scrambling_id,
        dmrs_n_scid,
        dmrs_reference_prb,
        first_prb,
        prb_count,
    )
    .map_err(PdschWaveformError::Dmrs)?;
    let data_re = map_pdsch_data_re_with_cdm_groups(
        first_prb,
        prb_count,
        allocated_symbols,
        &dmrs_re,
        dmrs_cdm_groups_without_data,
        &modulation_symbols,
    )
    .map_err(PdschWaveformError::Mapping)?;

    // Preflight all placements, including duplicates within either list and
    // collisions with already-composed PDCCH/SSB resources.
    let mut occupied = vec![false; grid.symbols.len() * config.fft_size];
    let mut placements = Vec::with_capacity(data_re.len() + dmrs_re.len());
    for (prb, subcarrier, symbol, value, scale) in data_re
        .iter()
        .map(|re| {
            (
                re.prb,
                re.subcarrier,
                re.symbol,
                re.value,
                data_amplitude_scale,
            )
        })
        .chain(dmrs_re.iter().map(|re| {
            (
                re.prb,
                re.subcarrier,
                re.symbol,
                re.value,
                dmrs_amplitude_scale,
            )
        }))
    {
        let carrier_subcarrier = usize::from(prb)
            .checked_mul(12)
            .and_then(|value| value.checked_add(usize::from(subcarrier)))
            .ok_or(PdschWaveformError::InvalidCarrierGeometry {
                carrier_subcarriers,
                zero_frequency_subcarrier,
                fft_size: config.fft_size,
            })?;
        if carrier_subcarrier >= carrier_subcarriers {
            return Err(PdschWaveformError::InvalidCarrierGeometry {
                carrier_subcarriers,
                zero_frequency_subcarrier,
                fft_size: config.fft_size,
            });
        }
        let bin =
            (carrier_subcarrier + config.fft_size - zero_frequency_subcarrier) % config.fft_size;
        if bin >= config.fft_size {
            return Err(PdschWaveformError::FrequencyBinOutsideFft {
                bin,
                fft_size: config.fft_size,
            });
        }
        let symbol_index = usize::from(symbol);
        let occupancy_index = symbol_index * config.fft_size + bin;
        if occupied[occupancy_index] || grid.symbols[symbol_index][bin] != Complex64::ZERO {
            return Err(PdschWaveformError::ResourceElementCollision {
                symbol: symbol_index,
                bin,
            });
        }
        if !value.re.is_finite() || !value.im.is_finite() {
            return Err(PdschWaveformError::NonFiniteSymbol);
        }
        if !(value.re * scale).is_finite() || !(value.im * scale).is_finite() {
            return Err(PdschWaveformError::NonFiniteSymbol);
        }
        occupied[occupancy_index] = true;
        placements.push((symbol_index, bin, value, scale));
    }

    for (symbol, bin, value, scale) in placements {
        grid.symbols[symbol][bin] = Complex64::new(value.re * scale, value.im * scale);
    }
    let iq_samples = grid.modulate().map_err(PdschWaveformError::Ofdm)?;
    Ok(PdschQpskTransmission {
        scrambled_bits,
        modulation_symbols,
        dmrs_re,
        data_re,
        iq_samples,
    })
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
