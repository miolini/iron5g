//! Bounded single-layer Msg3 PUSCH receive processing for a flat channel.

use super::dl_sch::{derive_dl_sch_segmentation_profile, DlSchError};
use super::dl_sch_scramble::{dl_sch_scrambling_c_init, DlSchScramblingError};
use super::gold::{gold_sequence, GoldSequenceError};
use super::ldpc_decode::{
    decode_dl_sch_transport_block_min_sum, DecodedDlSchTransportBlock, DlSchDecodeError,
    NormalizedMinSumConfig,
};
use super::ldpc_rate_match::{
    allocate_dl_sch_codeblock_lengths, derive_dl_sch_n_cb_for_geometry,
    recover_dl_sch_codeblock_llr, LdpcRateMatchError,
};
use super::ofdm::{OfdmError, OfdmSlotGrid};
use super::pusch_dmrs::{map_pusch_msg3_dmrs_type1_port0, PuschDmrsError};
use super::pusch_mapping::{map_msg3_pusch_data_re_type1, PuschMappingError};
use super::pusch_tbs::{derive_n48_msg3_pusch_coding_profile_for_grant, Msg3PuschCodingError};
use super::rar_grant::N48Msg3GrantSchedule;
use super::{Complex64, Msg3PuschCodingProfile, PuschDataRe, PuschDmrsRe};

const CARRIER_PRBS: u16 = 106;
const CARRIER_SUBCARRIERS: usize = CARRIER_PRBS as usize * 12;
const CARRIER_ZERO_SUBCARRIER: usize = CARRIER_SUBCARRIERS / 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Msg3PuschReceiveError {
    InvalidGrant,
    InvalidDmrsSymbols,
    Coding(Msg3PuschCodingError),
    Ofdm(OfdmError),
    GridShape,
    GridSlotMismatch,
    InvalidNoiseVariance,
    NonFiniteSample {
        symbol: u8,
        prb: u16,
        subcarrier: u8,
    },
    Dmrs(PuschDmrsError),
    Mapping(PuschMappingError),
    ChannelEstimateTooSmall,
    GoldSequence(GoldSequenceError),
    Scrambling(DlSchScramblingError),
    Segmentation(DlSchError),
    RateMatch(LdpcRateMatchError),
    Decode(DlSchDecodeError),
    InvalidTransportBlockBits(usize),
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48Msg3PuschReception {
    pub coding_profile: Msg3PuschCodingProfile,
    pub dmrs_re: Vec<PuschDmrsRe>,
    pub data_re: Vec<PuschDataRe>,
    pub channel_estimate: Complex64,
    /// Descrambled LLRs in UL-SCH rate-matched codeword order; positive favors 0.
    pub rate_matched_llr: Vec<f64>,
    pub decoded: DecodedDlSchTransportBlock,
    pub transport_block: Vec<u8>,
}

/// Receive one scheduled Msg3 PUSCH from an FFT-bin grid. This bounded path
/// assumes a flat single-layer channel, known slot/grant/DM-RS configuration,
/// QPSK, RV 0, and default cell-identity data scrambling. It does not acquire
/// timing or frequency offset, estimate a frequency-selective channel, or
/// decode UCI/PT-RS and other excluded-resource configurations.
#[allow(clippy::too_many_arguments)]
pub fn receive_n48_msg3_pusch_single_layer(
    grid: &OfdmSlotGrid,
    grant: N48Msg3GrantSchedule,
    tc_rnti: u16,
    physical_cell_id: u16,
    dmrs_symbols: &[u8],
    dmrs_cdm_groups_without_data: u8,
    tp_pi2_bpsk_enabled: bool,
    noise_variance: f64,
    decoder: NormalizedMinSumConfig,
) -> Result<N48Msg3PuschReception, Msg3PuschReceiveError> {
    let config = grid
        .config
        .validate()
        .map_err(Msg3PuschReceiveError::Ofdm)?;
    if config.numerology != 1
        || grant.target_slot_in_frame >= 20
        || grant.start_symbol >= 14
        || grant.symbol_count == 0
        || grant
            .start_symbol
            .checked_add(grant.symbol_count)
            .is_none_or(|end| end > 14)
        || grant.prb_count == 0
        || grant
            .start_prb
            .checked_add(grant.prb_count)
            .is_none_or(|end| end > CARRIER_PRBS)
        || grant.mapping_type != super::Sib1PdschMappingType::TypeA
    {
        return Err(Msg3PuschReceiveError::InvalidGrant);
    }
    if dmrs_symbols.is_empty()
        || dmrs_symbols.windows(2).any(|pair| pair[0] >= pair[1])
        || dmrs_symbols.iter().any(|&symbol| {
            symbol < grant.start_symbol || symbol >= grant.start_symbol + grant.symbol_count
        })
    {
        return Err(Msg3PuschReceiveError::InvalidDmrsSymbols);
    }
    if grid.slot_in_subframe != usize::from(grant.target_slot_in_frame % 2) {
        return Err(Msg3PuschReceiveError::GridSlotMismatch);
    }
    if grid.symbols.len() != 14
        || grid
            .symbols
            .iter()
            .any(|symbol| symbol.len() != config.fft_size)
    {
        return Err(Msg3PuschReceiveError::GridShape);
    }
    if !noise_variance.is_finite() || noise_variance <= 0.0 {
        return Err(Msg3PuschReceiveError::InvalidNoiseVariance);
    }

    let coding_profile = derive_n48_msg3_pusch_coding_profile_for_grant(
        grant,
        tp_pi2_bpsk_enabled,
        dmrs_symbols.len() as u8,
        dmrs_cdm_groups_without_data,
    )
    .map_err(Msg3PuschReceiveError::Coding)?;
    let allocated_symbols: Vec<u8> =
        (grant.start_symbol..grant.start_symbol + grant.symbol_count).collect();
    let mut dmrs_re = Vec::new();
    for &symbol in dmrs_symbols {
        dmrs_re.extend(
            map_pusch_msg3_dmrs_type1_port0(
                config.numerology,
                grant.target_slot_in_frame.into(),
                symbol,
                physical_cell_id,
                // transform precoding disabled: reference point CRB 0 (TS 38.211 6.4.1.1.3)
                super::N48_CRB0_CARRIER_PRB,
                grant.start_prb,
                grant.prb_count,
            )
            .map_err(Msg3PuschReceiveError::Dmrs)?,
        );
    }
    let mut reference_sum = Complex64::ZERO;
    let mut reference_energy = 0.0;
    for re in &dmrs_re {
        let bin = carrier_bin(
            usize::from(re.prb) * 12 + usize::from(re.subcarrier),
            config.fft_size,
        );
        let received = grid.symbols[usize::from(re.symbol)][bin];
        if !received.re.is_finite() || !received.im.is_finite() {
            return Err(Msg3PuschReceiveError::NonFiniteSample {
                symbol: re.symbol,
                prb: re.prb,
                subcarrier: re.subcarrier,
            });
        }
        reference_sum.re += received.re * re.value.re + received.im * re.value.im;
        reference_sum.im += received.im * re.value.re - received.re * re.value.im;
        reference_energy += re.value.re * re.value.re + re.value.im * re.value.im;
    }
    if !reference_energy.is_finite() || reference_energy <= 0.0 {
        return Err(Msg3PuschReceiveError::ChannelEstimateTooSmall);
    }
    let channel = Complex64::new(
        reference_sum.re / reference_energy,
        reference_sum.im / reference_energy,
    );
    let channel_power = channel.re * channel.re + channel.im * channel.im;
    if !channel_power.is_finite() || channel_power <= 1.0e-18 {
        return Err(Msg3PuschReceiveError::ChannelEstimateTooSmall);
    }

    let placeholders = vec![Complex64::ZERO; coding_profile.total_data_re];
    let data_re = map_msg3_pusch_data_re_type1(
        grant.start_prb,
        grant.prb_count,
        &allocated_symbols,
        &dmrs_re,
        dmrs_cdm_groups_without_data,
        &placeholders,
    )
    .map_err(Msg3PuschReceiveError::Mapping)?;
    let llr_scale = 2.0 * core::f64::consts::SQRT_2 * channel_power / noise_variance;
    let mut rate_matched_llr = Vec::with_capacity(data_re.len() * 2);
    for re in &data_re {
        let bin = carrier_bin(
            usize::from(re.prb) * 12 + usize::from(re.subcarrier),
            config.fft_size,
        );
        let received = grid.symbols[usize::from(re.symbol)][bin];
        if !received.re.is_finite() || !received.im.is_finite() {
            return Err(Msg3PuschReceiveError::NonFiniteSample {
                symbol: re.symbol,
                prb: re.prb,
                subcarrier: re.subcarrier,
            });
        }
        let equalized_re = (received.re * channel.re + received.im * channel.im) / channel_power;
        let equalized_im = (received.im * channel.re - received.re * channel.im) / channel_power;
        rate_matched_llr.push(llr_scale * equalized_re);
        rate_matched_llr.push(llr_scale * equalized_im);
    }
    let c_init = dl_sch_scrambling_c_init(tc_rnti, 0, physical_cell_id)
        .map_err(Msg3PuschReceiveError::Scrambling)?;
    let rate_matched_bit_count = rate_matched_llr.len();
    for (llr, scrambling_bit) in rate_matched_llr.iter_mut().zip(
        gold_sequence(c_init, rate_matched_bit_count)
            .map_err(Msg3PuschReceiveError::GoldSequence)?,
    ) {
        if scrambling_bit != 0 {
            *llr = -*llr;
        }
    }

    let segmentation = derive_dl_sch_segmentation_profile(
        coding_profile.transport_block_size_bits,
        coding_profile.target_code_rate_x1024,
    )
    .map_err(Msg3PuschReceiveError::Segmentation)?;
    let e_per_codeblock = allocate_dl_sch_codeblock_lengths(
        rate_matched_llr.len(),
        segmentation.code_block_count,
        1,
        coding_profile.modulation_order,
        None,
    )
    .map_err(Msg3PuschReceiveError::RateMatch)?;
    let n_cb = derive_dl_sch_n_cb_for_geometry(
        segmentation.base_graph,
        segmentation.lifting_size,
        segmentation.lifting_set_index,
        segmentation.code_block_count,
        None,
    )
    .map_err(Msg3PuschReceiveError::RateMatch)?;
    let mut recovered_blocks = Vec::with_capacity(segmentation.code_block_count);
    let mut cursor = 0usize;
    for e_r in e_per_codeblock {
        let end = cursor
            .checked_add(e_r)
            .filter(|&end| end <= rate_matched_llr.len())
            .ok_or(Msg3PuschReceiveError::InvalidGrant)?;
        recovered_blocks.push(
            recover_dl_sch_codeblock_llr(
                segmentation.base_graph,
                segmentation.lifting_size,
                segmentation.lifting_set_index,
                segmentation.filler_bits_per_code_block,
                &rate_matched_llr[cursor..end],
                coding_profile.modulation_order,
                0,
                n_cb,
            )
            .map_err(Msg3PuschReceiveError::RateMatch)?,
        );
        cursor = end;
    }
    if cursor != rate_matched_llr.len() {
        return Err(Msg3PuschReceiveError::InvalidGrant);
    }
    let decoded = decode_dl_sch_transport_block_min_sum(
        &recovered_blocks,
        &vec![segmentation.filler_bits_per_code_block; segmentation.code_block_count],
        coding_profile.transport_block_size_bits,
        decoder,
    )
    .map_err(Msg3PuschReceiveError::Decode)?;
    if decoded.transport_block_bits.len() % 8 != 0 {
        return Err(Msg3PuschReceiveError::InvalidTransportBlockBits(
            decoded.transport_block_bits.len(),
        ));
    }
    let transport_block = decoded
        .transport_block_bits
        .chunks_exact(8)
        .map(|bits| bits.iter().fold(0u8, |value, &bit| (value << 1) | bit))
        .collect();
    Ok(N48Msg3PuschReception {
        coding_profile,
        dmrs_re,
        data_re,
        channel_estimate: channel,
        rate_matched_llr,
        decoded,
        transport_block,
    })
}

fn carrier_bin(carrier_subcarrier: usize, fft_size: usize) -> usize {
    (carrier_subcarrier + fft_size - CARRIER_ZERO_SUBCARRIER) % fft_size
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
