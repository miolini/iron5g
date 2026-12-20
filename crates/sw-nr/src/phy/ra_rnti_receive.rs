//! RA-RNTI/MsgB-RNTI PDSCH reception through DL-SCH TB CRC.

use super::carrier_grid::N48_40MHZ_CARRIER_SUBCARRIERS;
use super::carrier_grid::N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER;
use super::dci::RaRntiDciFields;
use super::dci::{unpack_ra_rnti_dci_1_0, RaDciError};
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
    receive_n48_ra_rnti_css_candidates, DecodedPdcchCandidate, PdcchReceiveError,
};
use super::pdsch_receive::{receive_pdsch_qpsk_single_layer, PdschReceiveError};
use super::pdsch_schedule::{
    resolve_n48_ra_rnti_pdsch_allocation, PdschAllocation, PdschScheduleError,
};
use super::pdsch_tbs::{
    derive_n48_ra_rnti_pdsch_coding_profile, RaRntiPdschCodingProfile, Sib1TbsError,
};
use super::rrc::Sib1PdschTimeDomainAllocation;
use super::rrc::Sib1RaSearchSpace;
use super::Complex64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RaRntiPdschReceiveError {
    Schedule(PdschScheduleError),
    CodingProfile(Sib1TbsError),
    Segmentation(DlSchError),
    RateMatch(LdpcRateMatchError),
    Pdsch(PdschReceiveError),
    Decoder(DlSchDecodeError),
    InvalidGridForCarrier { fft_size: usize },
    UnsupportedAdditionalDmrs,
    RateMatchedLength { expected: usize, actual: usize },
    ArithmeticOverflow,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RaRntiPdschTransportBlockReception {
    pub allocation: PdschAllocation,
    pub coding_profile: RaRntiPdschCodingProfile,
    pub channel_estimate: Complex64,
    pub decoded: DecodedDlSchTransportBlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RaRntiRandomAccessReceiveError {
    Pdcch(PdcchReceiveError),
    Dci(RaDciError),
    Schedule(PdschScheduleError),
    Pdsch(RaRntiPdschReceiveError),
    Mac(crate::mac::RandomAccessResponseError),
    WrongPdschSlot { expected: u16, actual: u16 },
    NonByteAlignedTransportBlock(usize),
    NoValidRarDci,
    NoValidRarTransportBlock,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RaRntiRandomAccessReception {
    pub pdcch: DecodedPdcchCandidate,
    pub dci: RaRntiDciFields,
    pub pdsch: RaRntiPdschTransportBlockReception,
    pub rar: crate::mac::RandomAccessResponse,
}

/// Blind-decode the configured Type 1 RA-RNTI CSS in one monitoring occasion,
/// resolve each accepted DCI's K0 PDSCH slot, then recover and parse a
/// CRC-valid single-RAPID RAR transport block. Cell and PRACH timing
/// acquisition, the RAR response-window scheduler, and additional-DM-RS
/// allocations remain outside this caller-timed entry point.
#[allow(clippy::too_many_arguments)]
pub fn receive_n48_random_access_response(
    pdcch_grid: &OfdmSlotGrid,
    pdsch_grid: &OfdmSlotGrid,
    pdcch_slot: u16,
    pdcch_first_symbol: u8,
    pdsch_slot: u16,
    physical_cell_id: u16,
    mib: MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    search_space: Sib1RaSearchSpace,
    time_domain_allocations: Option<&[Sib1PdschTimeDomainAllocation]>,
    ra_rnti: u16,
    data_scrambling_id: u16,
    dmrs_scrambling_id: u16,
    dmrs_n_scid: u8,
    data_amplitude_scale: f64,
    dmrs_amplitude_scale: f64,
    noise_variance: f64,
    decoder_config: NormalizedMinSumConfig,
) -> Result<RaRntiRandomAccessReception, RaRntiRandomAccessReceiveError> {
    let candidates = receive_n48_ra_rnti_css_candidates(
        pdcch_grid,
        pdcch_slot,
        pdcch_first_symbol,
        physical_cell_id,
        mib,
        ssb_subcarrier_offset,
        search_space,
        ra_rnti,
    )
    .map_err(RaRntiRandomAccessReceiveError::Pdcch)?;
    if candidates.is_empty() {
        return Err(RaRntiRandomAccessReceiveError::NoValidRarDci);
    }
    for pdcch in candidates {
        let dci = unpack_ra_rnti_dci_1_0(
            &pdcch.payload,
            mib.pdcch_config_sib1.control_resource_set_zero,
        )
        .map_err(RaRntiRandomAccessReceiveError::Dci)?;
        let allocation = resolve_n48_ra_rnti_pdsch_allocation(
            mib,
            ssb_subcarrier_offset,
            dci,
            time_domain_allocations,
        )
        .map_err(RaRntiRandomAccessReceiveError::Schedule)?;
        let expected_pdsch_slot = (pdcch_slot + u16::from(allocation.slot_offset)) % 20;
        if expected_pdsch_slot != pdsch_slot {
            return Err(RaRntiRandomAccessReceiveError::WrongPdschSlot {
                expected: expected_pdsch_slot,
                actual: pdsch_slot,
            });
        }
        let pdsch = receive_n48_ra_rnti_pdsch_transport_block(
            pdsch_grid,
            mib,
            ssb_subcarrier_offset,
            pdsch_slot,
            dci,
            time_domain_allocations,
            ra_rnti,
            data_scrambling_id,
            dmrs_scrambling_id,
            dmrs_n_scid,
            data_amplitude_scale,
            dmrs_amplitude_scale,
            noise_variance,
            decoder_config,
        )
        .map_err(RaRntiRandomAccessReceiveError::Pdsch)?;
        if !pdsch.decoded.transport_block_crc_valid {
            continue;
        }
        let bits = &pdsch.decoded.transport_block_bits;
        if bits.len() % 8 != 0 {
            return Err(RaRntiRandomAccessReceiveError::NonByteAlignedTransportBlock(bits.len()));
        }
        let transport_block = bits
            .chunks_exact(8)
            .map(|octet| octet.iter().fold(0u8, |value, &bit| (value << 1) | bit))
            .collect::<Vec<_>>();
        let rar = crate::mac::decode_random_access_response_transport_block(&transport_block)
            .map_err(RaRntiRandomAccessReceiveError::Mac)?;
        return Ok(RaRntiRandomAccessReception {
            pdcch,
            dci,
            pdsch,
            rar,
        });
    }
    Err(RaRntiRandomAccessReceiveError::NoValidRarTransportBlock)
}

/// Resolve an RA-RNTI/MsgB-RNTI DCI allocation and decode its one-layer QPSK
/// PDSCH through DL-SCH CRC. This matches the transmitter's bounded
/// single-front-loaded-DM-RS profile; additional-DM-RS allocations are rejected.
/// Slot acquisition, K0 timing, scrambling identities, noise variance, and
/// receiver convergence settings are explicit inputs.
#[allow(clippy::too_many_arguments)]
pub fn receive_n48_ra_rnti_pdsch_transport_block(
    grid: &OfdmSlotGrid,
    mib: MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    slot_within_frame: u16,
    dci: RaRntiDciFields,
    time_domain_allocations: Option<&[Sib1PdschTimeDomainAllocation]>,
    ra_rnti: u16,
    data_scrambling_id: u16,
    dmrs_scrambling_id: u16,
    dmrs_n_scid: u8,
    data_amplitude_scale: f64,
    dmrs_amplitude_scale: f64,
    noise_variance: f64,
    decoder_config: NormalizedMinSumConfig,
) -> Result<RaRntiPdschTransportBlockReception, RaRntiPdschReceiveError> {
    if grid.config.fft_size < N48_40MHZ_CARRIER_SUBCARRIERS {
        return Err(RaRntiPdschReceiveError::InvalidGridForCarrier {
            fft_size: grid.config.fft_size,
        });
    }
    let allocation = resolve_n48_ra_rnti_pdsch_allocation(
        mib,
        ssb_subcarrier_offset,
        dci,
        time_domain_allocations,
    )
    .map_err(RaRntiPdschReceiveError::Schedule)?;
    if allocation.requires_additional_dmrs_for_dci_1_0() {
        return Err(RaRntiPdschReceiveError::UnsupportedAdditionalDmrs);
    }
    let data_re_per_prb = usize::from(allocation.symbol_count)
        .checked_mul(12)
        .and_then(|re| re.checked_sub(usize::from(allocation.dmrs_cdm_groups_without_data) * 6))
        .ok_or(RaRntiPdschReceiveError::CodingProfile(
            Sib1TbsError::NoDataResourceElements,
        ))?;
    let coding_profile = derive_n48_ra_rnti_pdsch_coding_profile(
        dci,
        data_re_per_prb,
        usize::from(allocation.prb_count),
    )
    .map_err(RaRntiPdschReceiveError::CodingProfile)?;
    let segmentation = derive_dl_sch_segmentation_profile(
        coding_profile.transport_block_size_bits,
        coding_profile.target_code_rate_x1024,
    )
    .map_err(RaRntiPdschReceiveError::Segmentation)?;
    let allocated_symbols = (allocation.start_symbol
        ..allocation.start_symbol + allocation.symbol_count)
        .collect::<Vec<_>>();
    let reception = receive_pdsch_qpsk_single_layer(
        grid,
        N48_40MHZ_CARRIER_SUBCARRIERS,
        N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER,
        slot_within_frame,
        // not SI-RNTI: the DM-RS reference point is CRB 0 (TS 38.211 7.4.1.1.2)
        super::pdsch_dmrs::N48_CRB0_CARRIER_PRB,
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
        noise_variance,
    )
    .map_err(RaRntiPdschReceiveError::Pdsch)?;
    let total_coded_bits = coding_profile
        .total_data_re
        .checked_mul(usize::from(coding_profile.modulation_order))
        .ok_or(RaRntiPdschReceiveError::ArithmeticOverflow)?;
    if reception.rate_matched_llr.len() != total_coded_bits {
        return Err(RaRntiPdschReceiveError::RateMatchedLength {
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
    .map_err(RaRntiPdschReceiveError::RateMatch)?;
    let mut recovered_blocks =
        Vec::<RateRecoveredDlSchCodeBlock>::with_capacity(segmentation.code_block_count);
    let mut cursor = 0usize;
    for &e in &code_block_lengths {
        let end = cursor
            .checked_add(e)
            .ok_or(RaRntiPdschReceiveError::ArithmeticOverflow)?;
        let code_block_llr = reception.rate_matched_llr.get(cursor..end).ok_or(
            RaRntiPdschReceiveError::RateMatchedLength {
                expected: total_coded_bits,
                actual: reception.rate_matched_llr.len(),
            },
        )?;
        let n_cb = derive_dl_sch_n_cb_for_geometry(
            segmentation.base_graph,
            segmentation.lifting_size,
            segmentation.lifting_set_index,
            segmentation.code_block_count,
            None,
        )
        .map_err(RaRntiPdschReceiveError::RateMatch)?;
        recovered_blocks.push(
            recover_dl_sch_codeblock_llr(
                segmentation.base_graph,
                segmentation.lifting_size,
                segmentation.lifting_set_index,
                segmentation.filler_bits_per_code_block,
                code_block_llr,
                coding_profile.modulation_order,
                0,
                n_cb,
            )
            .map_err(RaRntiPdschReceiveError::RateMatch)?,
        );
        cursor = end;
    }
    if cursor != reception.rate_matched_llr.len() {
        return Err(RaRntiPdschReceiveError::RateMatchedLength {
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
    .map_err(RaRntiPdschReceiveError::Decoder)?;
    Ok(RaRntiPdschTransportBlockReception {
        allocation,
        coding_profile,
        channel_estimate: reception.channel_estimate,
        decoded,
    })
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
