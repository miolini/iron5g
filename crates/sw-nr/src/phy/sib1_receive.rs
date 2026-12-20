//! Connected SI-RNTI PDSCH receive path through DL-SCH transport-block CRC.

use super::carrier_grid::{
    N48_40MHZ_CARRIER_SUBCARRIERS, N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER,
};
use super::dci::SiDciFields;
use super::dci::{unpack_si_rnti_dci_1_0, PdcchAggregationLevel, SiDciError};
use super::dl_sch::{derive_dl_sch_segmentation_profile, DlSchError};
use super::ldpc_decode::{
    decode_dl_sch_transport_block_min_sum, DecodedDlSchTransportBlock, DlSchDecodeError,
    NormalizedMinSumConfig,
};
use super::ldpc_rate_match::{
    allocate_dl_sch_codeblock_lengths, derive_dl_sch_n_cb_for_geometry,
    recover_dl_sch_codeblock_llr, LdpcRateMatchError, RateRecoveredDlSchCodeBlock,
};
use super::mib::MasterInformationBlock;
use super::ofdm::OfdmSlotGrid;
use super::pdcch_receive::{
    receive_n48_type0_si_rnti_candidate, receive_n48_type0_si_rnti_candidates,
    DecodedPdcchCandidate, PdcchReceiveError,
};
use super::pdsch_receive::{receive_pdsch_qpsk_single_layer, PdschReceiveError};
use super::pdsch_schedule::{
    resolve_n48_sib1_pdsch_allocation, Sib1PdschAllocation, Sib1ScheduleError,
};
use super::pdsch_tbs::{
    derive_n48_sib1_pdsch_coding_profile, Sib1PdschCodingProfile, Sib1TbsError,
};
use super::rrc::{decode_bcch_dl_sch_sib1, Sib1RootPrefix, UperBitString, UperDecodeError};
use super::Complex64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1PdschReceiveError {
    Schedule(Sib1ScheduleError),
    CodingProfile(Sib1TbsError),
    Segmentation(DlSchError),
    RateMatch(LdpcRateMatchError),
    Pdsch(PdschReceiveError),
    Decoder(DlSchDecodeError),
    InvalidGridForCarrier { fft_size: usize },
    RateMatchedLength { expected: usize, actual: usize },
    ArithmeticOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sib1PdcchToPdschReceiveError {
    Pdcch(PdcchReceiveError),
    Dci(SiDciError),
    Pdsch(Sib1PdschReceiveError),
    TransportBlockCrcInvalid,
    Rrc(UperDecodeError),
    NoValidSib1Dci,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1PdcchToPdschReception {
    pub pdcch: DecodedPdcchCandidate,
    pub pdsch: Sib1PdschTransportBlockReception,
}

/// SIB1 received through Type0 PDCCH, PDSCH, DL-SCH CRC, transparent MAC,
/// BCCH choice decoding, and the supported SIB1 root profile.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1RrcReception {
    pub radio: Sib1PdcchToPdschReception,
    pub sib1: Sib1RootPrefix,
}

/// Search every configured Type0 SI-RNTI candidate in one aligned monitoring
/// occasion, then decode the scheduled SIB1 transport block from that grid.
/// Slot/SSB occasion acquisition is intentionally still an explicit input.
#[allow(clippy::too_many_arguments)]
pub fn receive_n48_sib1_from_type0_occasion(
    grid: &OfdmSlotGrid,
    mib: MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    slot_in_frame: u16,
    ssb_index: u8,
    physical_cell_id: u16,
    data_scrambling_id: u16,
    dmrs_scrambling_id: u16,
    dmrs_n_scid: u8,
    data_amplitude_scale: f64,
    dmrs_amplitude_scale: f64,
    noise_variance: f64,
    tbs_lbrm_bits: Option<usize>,
    decoder_config: NormalizedMinSumConfig,
) -> Result<Sib1PdcchToPdschReception, Sib1PdcchToPdschReceiveError> {
    let coreset = crate::coreset::n48_coreset_zero(mib.pdcch_config_sib1.control_resource_set_zero)
        .ok_or(Sib1PdcchToPdschReceiveError::Pdcch(
            PdcchReceiveError::InvalidProfile,
        ))?;
    let occasions = crate::coreset::type0_monitoring_fr1_30khz(
        mib.pdcch_config_sib1.search_space_zero,
        ssb_index,
        coreset.duration_symbols,
    )
    .map_err(|error| Sib1PdcchToPdschReceiveError::Pdcch(PdcchReceiveError::Timing(error)))?;
    let candidates = receive_n48_type0_si_rnti_candidates(
        grid,
        slot_in_frame,
        occasions.first_symbol,
        ssb_index,
        physical_cell_id,
        mib,
        ssb_subcarrier_offset,
    )
    .map_err(Sib1PdcchToPdschReceiveError::Pdcch)?;
    for pdcch in candidates {
        let dci = match unpack_si_rnti_dci_1_0(
            &pdcch.payload,
            mib.pdcch_config_sib1.control_resource_set_zero,
        ) {
            Ok(dci) if dci.si_indicator == super::dci::SiIndicator::Sib1 => dci,
            Ok(_) | Err(_) => continue,
        };
        let pdsch = receive_n48_sib1_pdsch_transport_block(
            grid,
            mib,
            ssb_subcarrier_offset,
            slot_in_frame,
            dci,
            0xffff,
            data_scrambling_id,
            dmrs_scrambling_id,
            dmrs_n_scid,
            data_amplitude_scale,
            dmrs_amplitude_scale,
            noise_variance,
            tbs_lbrm_bits,
            decoder_config,
        )
        .map_err(Sib1PdcchToPdschReceiveError::Pdsch)?;
        return Ok(Sib1PdcchToPdschReception { pdcch, pdsch });
    }
    Err(Sib1PdcchToPdschReceiveError::NoValidSib1Dci)
}

/// Receive SIB1 from a Type0 occasion through PHY/MAC/BCCH and decode the
/// supported RRC root. The input grid must contain the byte-aligned
/// transparent-MAC TB; zero fill is checked by the BCCH decoder.
#[allow(clippy::too_many_arguments)]
pub fn receive_n48_sib1_rrc_from_type0_occasion(
    grid: &OfdmSlotGrid,
    mib: MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    slot_in_frame: u16,
    ssb_index: u8,
    physical_cell_id: u16,
    data_scrambling_id: u16,
    dmrs_scrambling_id: u16,
    dmrs_n_scid: u8,
    data_amplitude_scale: f64,
    dmrs_amplitude_scale: f64,
    noise_variance: f64,
    tbs_lbrm_bits: Option<usize>,
    decoder_config: NormalizedMinSumConfig,
) -> Result<Sib1RrcReception, Sib1PdcchToPdschReceiveError> {
    let radio = receive_n48_sib1_from_type0_occasion(
        grid,
        mib,
        ssb_subcarrier_offset,
        slot_in_frame,
        ssb_index,
        physical_cell_id,
        data_scrambling_id,
        dmrs_scrambling_id,
        dmrs_n_scid,
        data_amplitude_scale,
        dmrs_amplitude_scale,
        noise_variance,
        tbs_lbrm_bits,
        decoder_config,
    )?;
    if !radio.pdsch.decoded.transport_block_crc_valid {
        return Err(Sib1PdcchToPdschReceiveError::TransportBlockCrcInvalid);
    }
    let bits = &radio.pdsch.decoded.transport_block_bits;
    if bits.iter().any(|bit| *bit > 1) {
        return Err(Sib1PdcchToPdschReceiveError::Rrc(
            UperDecodeError::UnsupportedProfile("decoded DL-SCH transport-block bit outside {0,1}"),
        ));
    }
    let mut bytes = vec![0_u8; bits.len().div_ceil(8)];
    for (index, &bit) in bits.iter().enumerate() {
        bytes[index / 8] |= bit << (7 - index % 8);
    }
    let mac_tb = UperBitString {
        bytes,
        bit_len: bits.len(),
    };
    let sib1 = decode_bcch_dl_sch_sib1(&mac_tb).map_err(Sib1PdcchToPdschReceiveError::Rrc)?;
    Ok(Sib1RrcReception { radio, sib1 })
}

/// One composed SIB1 PDSCH reception through DL-SCH TB CRC checking.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1PdschTransportBlockReception {
    pub allocation: Sib1PdschAllocation,
    pub coding_profile: Sib1PdschCodingProfile,
    pub channel_estimate: Complex64,
    pub decoded: DecodedDlSchTransportBlock,
}

/// Decode one configured SI-RNTI Type0 candidate, unpack its DCI 1_0, then
/// receive the scheduled SIB1 PDSCH from the same carrier-wide slot grid.
/// The cell timing/acquisition and candidate search remain caller-owned.
#[allow(clippy::too_many_arguments)]
pub fn receive_n48_sib1_from_type0_candidate(
    grid: &OfdmSlotGrid,
    mib: MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    slot_in_frame: u16,
    ssb_index: u8,
    physical_cell_id: u16,
    aggregation: PdcchAggregationLevel,
    candidate_index: u8,
    data_scrambling_id: u16,
    dmrs_scrambling_id: u16,
    dmrs_n_scid: u8,
    data_amplitude_scale: f64,
    dmrs_amplitude_scale: f64,
    noise_variance: f64,
    tbs_lbrm_bits: Option<usize>,
    decoder_config: NormalizedMinSumConfig,
) -> Result<Sib1PdcchToPdschReception, Sib1PdcchToPdschReceiveError> {
    let coreset_zero_index = mib.pdcch_config_sib1.control_resource_set_zero;
    let coreset = crate::coreset::n48_coreset_zero(coreset_zero_index).ok_or(
        Sib1PdcchToPdschReceiveError::Pdcch(PdcchReceiveError::InvalidProfile),
    )?;
    let occasions = crate::coreset::type0_monitoring_fr1_30khz(
        mib.pdcch_config_sib1.search_space_zero,
        ssb_index,
        coreset.duration_symbols,
    )
    .map_err(|error| Sib1PdcchToPdschReceiveError::Pdcch(PdcchReceiveError::Timing(error)))?;
    let pdcch = receive_n48_type0_si_rnti_candidate(
        grid,
        slot_in_frame,
        occasions.first_symbol,
        ssb_index,
        physical_cell_id,
        mib,
        ssb_subcarrier_offset,
        coreset_zero_index,
        aggregation,
        candidate_index,
    )
    .map_err(Sib1PdcchToPdschReceiveError::Pdcch)?;
    let dci = unpack_si_rnti_dci_1_0(&pdcch.payload, coreset_zero_index)
        .map_err(Sib1PdcchToPdschReceiveError::Dci)?;
    let pdsch = receive_n48_sib1_pdsch_transport_block(
        grid,
        mib,
        ssb_subcarrier_offset,
        slot_in_frame,
        dci,
        0xffff,
        data_scrambling_id,
        dmrs_scrambling_id,
        dmrs_n_scid,
        data_amplitude_scale,
        dmrs_amplitude_scale,
        noise_variance,
        tbs_lbrm_bits,
        decoder_config,
    )
    .map_err(Sib1PdcchToPdschReceiveError::Pdsch)?;
    Ok(Sib1PdcchToPdschReception { pdcch, pdsch })
}

/// Receive the selected n48 SI-RNTI SIB1 PDSCH from a carrier-wide FFT grid,
/// derive segmentation and rate-recovery geometry from the grant/TBS, decode
/// all code blocks, and validate code-block and transport-block CRCs.
///
/// LBRM remains explicit because Ncb depends on the serving-cell/UE profile;
/// pass `None` when the applicable procedure selects the unrestricted buffer.
#[allow(clippy::too_many_arguments)]
pub fn receive_n48_sib1_pdsch_transport_block(
    grid: &OfdmSlotGrid,
    mib: MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    slot_within_frame: u16,
    dci: SiDciFields,
    rnti: u16,
    data_scrambling_id: u16,
    dmrs_scrambling_id: u16,
    dmrs_n_scid: u8,
    data_amplitude_scale: f64,
    dmrs_amplitude_scale: f64,
    noise_variance: f64,
    tbs_lbrm_bits: Option<usize>,
    decoder_config: NormalizedMinSumConfig,
) -> Result<Sib1PdschTransportBlockReception, Sib1PdschReceiveError> {
    if grid.config.fft_size < N48_40MHZ_CARRIER_SUBCARRIERS {
        return Err(Sib1PdschReceiveError::InvalidGridForCarrier {
            fft_size: grid.config.fft_size,
        });
    }
    let allocation = resolve_n48_sib1_pdsch_allocation(mib, ssb_subcarrier_offset, dci)
        .map_err(Sib1PdschReceiveError::Schedule)?;
    let coding_profile = derive_n48_sib1_pdsch_coding_profile(dci, allocation)
        .map_err(Sib1PdschReceiveError::CodingProfile)?;
    let segmentation = derive_dl_sch_segmentation_profile(
        coding_profile.transport_block_size_bits,
        coding_profile.target_code_rate_x1024,
    )
    .map_err(Sib1PdschReceiveError::Segmentation)?;

    let allocated_symbols = (allocation.start_symbol
        ..allocation.start_symbol + allocation.symbol_count)
        .collect::<Vec<_>>();
    // SI-RNTI in Type0-PDCCH CSS on CORESET 0: the DM-RS reference point is CORESET#0's lowest RB (TS 38.211
    // 7.4.1.1.2), located from the MIB like the PDCCH
    let (_, coreset0_first_prb) =
        crate::coreset::n48_40mhz_coreset_placement_for_mib(mib, ssb_subcarrier_offset)
            .map_err(|e| Sib1PdschReceiveError::Schedule(Sib1ScheduleError::CoresetPlacement(e)))?;
    let reception = receive_pdsch_qpsk_single_layer(
        grid,
        N48_40MHZ_CARRIER_SUBCARRIERS,
        N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER,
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
        noise_variance,
    )
    .map_err(Sib1PdschReceiveError::Pdsch)?;

    let total_coded_bits = coding_profile
        .total_data_re
        .checked_mul(usize::from(coding_profile.modulation_order))
        .ok_or(Sib1PdschReceiveError::ArithmeticOverflow)?;
    if reception.rate_matched_llr.len() != total_coded_bits {
        return Err(Sib1PdschReceiveError::RateMatchedLength {
            expected: total_coded_bits,
            actual: reception.rate_matched_llr.len(),
        });
    }
    let code_block_lengths = allocate_dl_sch_codeblock_lengths(
        total_coded_bits,
        segmentation.code_block_count,
        1,
        coding_profile.modulation_order,
        None,
    )
    .map_err(Sib1PdschReceiveError::RateMatch)?;
    let mut recovered_blocks =
        Vec::<RateRecoveredDlSchCodeBlock>::with_capacity(segmentation.code_block_count);
    let mut cursor = 0usize;
    for &e in &code_block_lengths {
        let end = cursor
            .checked_add(e)
            .ok_or(Sib1PdschReceiveError::ArithmeticOverflow)?;
        let code_block_llr = reception.rate_matched_llr.get(cursor..end).ok_or(
            Sib1PdschReceiveError::RateMatchedLength {
                expected: total_coded_bits,
                actual: reception.rate_matched_llr.len(),
            },
        )?;
        let n_cb = derive_dl_sch_n_cb_for_geometry(
            segmentation.base_graph,
            segmentation.lifting_size,
            segmentation.lifting_set_index,
            segmentation.code_block_count,
            tbs_lbrm_bits,
        )
        .map_err(Sib1PdschReceiveError::RateMatch)?;
        recovered_blocks.push(
            recover_dl_sch_codeblock_llr(
                segmentation.base_graph,
                segmentation.lifting_size,
                segmentation.lifting_set_index,
                segmentation.filler_bits_per_code_block,
                code_block_llr,
                coding_profile.modulation_order,
                dci.redundancy_version,
                n_cb,
            )
            .map_err(Sib1PdschReceiveError::RateMatch)?,
        );
        cursor = end;
    }
    if cursor != reception.rate_matched_llr.len() {
        return Err(Sib1PdschReceiveError::RateMatchedLength {
            expected: reception.rate_matched_llr.len(),
            actual: cursor,
        });
    }
    let filler_bits = vec![segmentation.filler_bits_per_code_block; segmentation.code_block_count];
    let decoded = decode_dl_sch_transport_block_min_sum(
        &recovered_blocks,
        &filler_bits,
        coding_profile.transport_block_size_bits,
        decoder_config,
    )
    .map_err(Sib1PdschReceiveError::Decoder)?;

    Ok(Sib1PdschTransportBlockReception {
        allocation,
        coding_profile,
        channel_estimate: reception.channel_estimate,
        decoded,
    })
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
