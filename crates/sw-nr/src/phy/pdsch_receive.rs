//! Bounded single-layer QPSK PDSCH receive processing.
//!
//! This receiver estimates one flat complex channel from one front-loaded
//! type-1/port-1000 DM-RS symbol, extracts mapped data REs, produces QPSK LLRs,
//! and applies DL-SCH descrambling. It does not decode LDPC or validate TB CRC.

use super::dl_sch_scramble::{dl_sch_scrambling_c_init, DlSchScramblingError};
use super::gold::{gold_sequence, GoldSequenceError};
use super::ofdm::{OfdmError, OfdmSlotGrid};
use super::pdsch_dmrs::{map_pdsch_dmrs_type1_port1000, PdschDmrsError};
use super::pdsch_mapping::{map_pdsch_data_re_with_cdm_groups, PdschMappingError};
use super::Complex64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdschReceiveError {
    Ofdm(OfdmError),
    Dmrs(PdschDmrsError),
    Mapping(PdschMappingError),
    Scrambling(DlSchScramblingError),
    GoldSequence(GoldSequenceError),
    InvalidCarrierGeometry {
        carrier_subcarriers: usize,
        zero_frequency_subcarrier: usize,
        fft_size: usize,
    },
    GridSlotMismatch {
        grid_slot_in_subframe: usize,
        expected_slot_in_subframe: usize,
    },
    GridShape,
    InvalidNoiseVariance,
    InvalidAmplitudeScale,
    ChannelEstimateTooSmall,
    NonFiniteSample {
        symbol: u8,
        bin: usize,
    },
}

/// Frequency-flat, single-layer PDSCH receive result before channel decoding.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdschQpskReception {
    /// Least-squares estimate from all DM-RS REs in the selected symbol.
    pub channel_estimate: Complex64,
    /// Equalized data symbols in TS 38.211 data-RE mapping order.
    pub equalized_symbols: Vec<Complex64>,
    /// Descrambled soft bits in rate-matched codeword order; positive favors 0.
    pub rate_matched_llr: Vec<f64>,
}

/// Receive one contiguous PDSCH allocation from an FFT-bin slot grid.
///
/// The linear amplitude scales and `noise_variance` must match the transmitter
/// and channel model; noise variance is complex variance at FFT-bin samples
/// before equalization. `allocated_symbols` and remaining radio parameters must
/// come from decoded scheduling and serving-cell configuration. This bounded
/// path assumes a flat channel across the allocation and one supplied DM-RS
/// symbol; it does not infer missing RRC/DCI state. `dmrs_reference_prb` is
/// the grid PRB of the DM-RS reference point for `k` (TS 38.211 7.4.1.1.2:
/// CORESET#0's lowest RB for SI-RNTI Type0, otherwise CRB 0).
#[allow(clippy::too_many_arguments)]
pub fn receive_pdsch_qpsk_single_layer(
    grid: &OfdmSlotGrid,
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
    noise_variance: f64,
) -> Result<PdschQpskReception, PdschReceiveError> {
    let config = grid.config.validate().map_err(PdschReceiveError::Ofdm)?;
    let slots_per_subframe = 1usize << config.numerology;
    let expected_slot_in_subframe = usize::from(slot_within_frame) % slots_per_subframe;
    if grid.slot_in_subframe != expected_slot_in_subframe {
        return Err(PdschReceiveError::GridSlotMismatch {
            grid_slot_in_subframe: grid.slot_in_subframe,
            expected_slot_in_subframe,
        });
    }
    if grid.symbols.len() != 14
        || grid
            .symbols
            .iter()
            .any(|symbol| symbol.len() != config.fft_size)
    {
        return Err(PdschReceiveError::GridShape);
    }
    if carrier_subcarriers == 0
        || carrier_subcarriers > config.fft_size
        || zero_frequency_subcarrier >= carrier_subcarriers
    {
        return Err(PdschReceiveError::InvalidCarrierGeometry {
            carrier_subcarriers,
            zero_frequency_subcarrier,
            fft_size: config.fft_size,
        });
    }
    if !noise_variance.is_finite() || noise_variance <= 0.0 {
        return Err(PdschReceiveError::InvalidNoiseVariance);
    }
    if !data_amplitude_scale.is_finite()
        || data_amplitude_scale <= 0.0
        || !dmrs_amplitude_scale.is_finite()
        || dmrs_amplitude_scale <= 0.0
    {
        return Err(PdschReceiveError::InvalidAmplitudeScale);
    }

    let dmrs = map_pdsch_dmrs_type1_port1000(
        config.numerology,
        slot_within_frame,
        dmrs_symbol,
        dmrs_scrambling_id,
        dmrs_n_scid,
        dmrs_reference_prb,
        first_prb,
        prb_count,
    )
    .map_err(PdschReceiveError::Dmrs)?;
    let mut channel_sum = Complex64::ZERO;
    let mut reference_energy = 0.0;
    for re in &dmrs {
        let bin = carrier_bin(
            usize::from(re.prb) * 12 + usize::from(re.subcarrier),
            carrier_subcarriers,
            zero_frequency_subcarrier,
            config.fft_size,
        )?;
        let received = grid.symbols[usize::from(re.symbol)][bin];
        if !received.re.is_finite() || !received.im.is_finite() {
            return Err(PdschReceiveError::NonFiniteSample {
                symbol: re.symbol,
                bin,
            });
        }
        // LS numerator: y * conj(x). Include the configured DM-RS EPRE scale.
        let reference = Complex64::new(
            re.value.re * dmrs_amplitude_scale,
            re.value.im * dmrs_amplitude_scale,
        );
        channel_sum.re += received.re * reference.re + received.im * reference.im;
        channel_sum.im += received.im * reference.re - received.re * reference.im;
        reference_energy += reference.re * reference.re + reference.im * reference.im;
    }
    let channel = Complex64::new(
        channel_sum.re / reference_energy,
        channel_sum.im / reference_energy,
    );
    let channel_power = channel.re * channel.re + channel.im * channel.im;
    if !channel_power.is_finite() || channel_power <= 1.0e-18 {
        return Err(PdschReceiveError::ChannelEstimateTooSmall);
    }

    let data_re_count = usize::from(prb_count)
        .checked_mul(12)
        .and_then(|per_symbol| per_symbol.checked_mul(allocated_symbols.len()))
        .and_then(|total| {
            let dmrs_group_count = usize::from(dmrs_cdm_groups_without_data);
            let reserved = if allocated_symbols.contains(&dmrs_symbol) {
                usize::from(prb_count) * 6 * dmrs_group_count
            } else {
                0
            };
            total.checked_sub(reserved)
        })
        .ok_or(PdschReceiveError::Mapping(
            PdschMappingError::ArithmeticOverflow,
        ))?;
    let placeholders = vec![Complex64::ZERO; data_re_count];
    let data_re = map_pdsch_data_re_with_cdm_groups(
        first_prb,
        prb_count,
        allocated_symbols,
        &dmrs,
        dmrs_cdm_groups_without_data,
        &placeholders,
    )
    .map_err(PdschReceiveError::Mapping)?;

    let inverse_channel_power = 1.0 / channel_power;
    let equalized_noise_variance =
        noise_variance * inverse_channel_power / (data_amplitude_scale * data_amplitude_scale);
    let llr_scale = 2.0 * core::f64::consts::SQRT_2 / equalized_noise_variance;
    let mut equalized_symbols = Vec::with_capacity(data_re.len());
    let mut descrambled_llr = Vec::with_capacity(data_re.len() * 2);
    for re in &data_re {
        let bin = carrier_bin(
            usize::from(re.prb) * 12 + usize::from(re.subcarrier),
            carrier_subcarriers,
            zero_frequency_subcarrier,
            config.fft_size,
        )?;
        let received = grid.symbols[usize::from(re.symbol)][bin];
        if !received.re.is_finite() || !received.im.is_finite() {
            return Err(PdschReceiveError::NonFiniteSample {
                symbol: re.symbol,
                bin,
            });
        }
        // y * conj(h) / |h|^2
        let equalized = Complex64::new(
            (received.re * channel.re + received.im * channel.im) * inverse_channel_power
                / data_amplitude_scale,
            (received.im * channel.re - received.re * channel.im) * inverse_channel_power
                / data_amplitude_scale,
        );
        equalized_symbols.push(equalized);
        descrambled_llr.push(llr_scale * equalized.re);
        descrambled_llr.push(llr_scale * equalized.im);
    }

    let c_init = dl_sch_scrambling_c_init(rnti, 0, data_scrambling_id)
        .map_err(PdschReceiveError::Scrambling)?;
    let scrambling =
        gold_sequence(c_init, descrambled_llr.len()).map_err(PdschReceiveError::GoldSequence)?;
    for (llr, bit) in descrambled_llr.iter_mut().zip(scrambling) {
        if bit != 0 {
            *llr = -*llr;
        }
    }

    Ok(PdschQpskReception {
        channel_estimate: channel,
        equalized_symbols,
        rate_matched_llr: descrambled_llr,
    })
}

fn carrier_bin(
    carrier_subcarrier: usize,
    carrier_subcarriers: usize,
    zero_frequency_subcarrier: usize,
    fft_size: usize,
) -> Result<usize, PdschReceiveError> {
    if carrier_subcarrier >= carrier_subcarriers {
        return Err(PdschReceiveError::InvalidCarrierGeometry {
            carrier_subcarriers,
            zero_frequency_subcarrier,
            fft_size,
        });
    }
    Ok((carrier_subcarrier + fft_size - zero_frequency_subcarrier) % fft_size)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
