//! SI-RNTI PDSCH MCS and transport-block sizing from TS 38.214.

use super::dci::{RaRntiDciFields, SiDciFields, SiIndicator};
use super::dl_sch::{prepare_dl_sch_codeblocks, DlSchError};
use super::ldpc::{encode_dl_sch_codeblock, LdpcEncodeError};
use super::ldpc_rate_match::{
    rate_match_dl_sch_codeblocks, LdpcRateMatchError, RateMatchedDlSchCodeword,
};
use super::pdsch_schedule::Sib1PdschAllocation;

const TBS_SMALL: [usize; 93] = [
    24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144, 152, 160, 168, 176, 184,
    192, 208, 224, 240, 256, 272, 288, 304, 320, 336, 352, 368, 384, 408, 432, 456, 480, 504, 528,
    552, 576, 608, 640, 672, 704, 736, 768, 808, 848, 888, 928, 984, 1032, 1064, 1128, 1160, 1192,
    1224, 1256, 1288, 1320, 1352, 1416, 1480, 1544, 1608, 1672, 1736, 1800, 1864, 1928, 2024, 2088,
    2152, 2216, 2280, 2408, 2472, 2536, 2600, 2664, 2728, 2792, 2856, 2976, 3104, 3240, 3368, 3496,
    3624, 3752, 3824,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1TbsError {
    NotSib1,
    UnsupportedMcsForSi(u8),
    UnsupportedMcsForRaRnti(u8),
    ReservedRaRntiTbScaling(u8),
    UnsupportedModulationOrder(u8),
    InvalidResourceAllocation,
    TransportBlockSizeMismatch { expected: usize, actual: usize },
    TransportBlockSizeNotByteAligned(usize),
    NoDataResourceElements,
    TbsExceedsSiLimit(usize),
    ArithmeticOverflow,
    DlSch(DlSchError),
    Ldpc(LdpcEncodeError),
    RateMatch(LdpcRateMatchError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1PdschCodingProfile {
    pub modulation_order: u8,
    /// Target code rate, scaled by 1024, from PDSCH MCS table 1.
    pub target_code_rate_x1024: u16,
    pub data_re_per_prb: u16,
    pub total_data_re: usize,
    pub transport_block_size_bits: usize,
}

/// TBS inputs resolved for DCI 1_0 scheduled by RA-RNTI/MsgB-RNTI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RaRntiPdschCodingProfile {
    pub modulation_order: u8,
    pub target_code_rate_x1024: u16,
    pub total_data_re: usize,
    pub tb_scaling: u8,
    pub transport_block_size_bits: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PreparedSib1PdschCodeword {
    pub coding_profile: Sib1PdschCodingProfile,
    pub code_block_count: usize,
    pub rate_matched: RateMatchedDlSchCodeword,
}

/// Prepared RA-RNTI/MsgB-RNTI codeword after DL-SCH CRC, segmentation, LDPC,
/// and rate matching. The supported path is one initial transmission (RV 0),
/// one layer, and QPSK.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PreparedRaRntiPdschCodeword {
    pub coding_profile: RaRntiPdschCodingProfile,
    pub code_block_count: usize,
    pub rate_matched: RateMatchedDlSchCodeword,
}

/// Convert an octet-aligned MAC transport block to the TS 38.212 DL-SCH bit
/// ordering, then prepare it at the DCI-derived TBS and data-RE capacity.
/// RA-RNTI/MsgB-RNTI DCI 1_0 has no RV field; this supports its initial
/// transmission with RV 0. The caller supplies the already resolved coding
/// profile so unsupported RE reservations cannot be silently guessed here.
pub fn prepare_n48_ra_rnti_pdsch_codeword(
    transport_block: &[u8],
    coding_profile: RaRntiPdschCodingProfile,
) -> Result<PreparedRaRntiPdschCodeword, Sib1TbsError> {
    if coding_profile.modulation_order != 2 {
        return Err(Sib1TbsError::UnsupportedModulationOrder(
            coding_profile.modulation_order,
        ));
    }
    if coding_profile.total_data_re == 0 {
        return Err(Sib1TbsError::NoDataResourceElements);
    }
    let expected_bytes = coding_profile.transport_block_size_bits / 8;
    if coding_profile.transport_block_size_bits % 8 != 0 {
        return Err(Sib1TbsError::TransportBlockSizeNotByteAligned(
            coding_profile.transport_block_size_bits,
        ));
    }
    if transport_block.len() != expected_bytes {
        return Err(Sib1TbsError::TransportBlockSizeMismatch {
            expected: coding_profile.transport_block_size_bits,
            actual: transport_block.len().saturating_mul(8),
        });
    }
    let mut transport_block_bits = Vec::with_capacity(coding_profile.transport_block_size_bits);
    for &octet in transport_block {
        for bit in (0..8).rev() {
            transport_block_bits.push((octet >> bit) & 1);
        }
    }
    let prepared =
        prepare_dl_sch_codeblocks(&transport_block_bits, coding_profile.target_code_rate_x1024)
            .map_err(Sib1TbsError::DlSch)?;
    let encoded = prepared
        .code_blocks
        .iter()
        .map(encode_dl_sch_codeblock)
        .collect::<Result<Vec<_>, _>>()
        .map_err(Sib1TbsError::Ldpc)?;
    let total_coded_bits = coding_profile
        .total_data_re
        .checked_mul(usize::from(coding_profile.modulation_order))
        .ok_or(Sib1TbsError::ArithmeticOverflow)?;
    let rate_matched = rate_match_dl_sch_codeblocks(
        &encoded,
        total_coded_bits,
        1,
        coding_profile.modulation_order,
        0,
        None,
        None,
    )
    .map_err(Sib1TbsError::RateMatch)?;
    Ok(PreparedRaRntiPdschCodeword {
        coding_profile,
        code_block_count: encoded.len(),
        rate_matched,
    })
}

/// Prepare a SIB1 transport block through CRC, segmentation, LDPC encoding,
/// and rate matching using the allocation-derived TBS and SI-RNTI DCI fields.
/// The supplied transport block is already a bit vector; BCCH-BCH/SIB1 ASN.1,
/// MAC subheaders, PDSCH scrambling, modulation, and resource mapping are
/// separate procedures.
pub fn prepare_n48_sib1_pdsch_codeword(
    transport_block_bits: &[u8],
    dci: SiDciFields,
    allocation: Sib1PdschAllocation,
) -> Result<PreparedSib1PdschCodeword, Sib1TbsError> {
    let coding_profile = derive_n48_sib1_pdsch_coding_profile(dci, allocation)?;
    if transport_block_bits.len() != coding_profile.transport_block_size_bits {
        return Err(Sib1TbsError::TransportBlockSizeMismatch {
            expected: coding_profile.transport_block_size_bits,
            actual: transport_block_bits.len(),
        });
    }
    let prepared =
        prepare_dl_sch_codeblocks(transport_block_bits, coding_profile.target_code_rate_x1024)
            .map_err(Sib1TbsError::DlSch)?;
    let encoded = prepared
        .code_blocks
        .iter()
        .map(encode_dl_sch_codeblock)
        .collect::<Result<Vec<_>, _>>()
        .map_err(Sib1TbsError::Ldpc)?;
    let total_coded_bits = coding_profile
        .total_data_re
        .checked_mul(usize::from(coding_profile.modulation_order))
        .ok_or(Sib1TbsError::ArithmeticOverflow)?;
    let rate_matched = rate_match_dl_sch_codeblocks(
        &encoded,
        total_coded_bits,
        1,
        coding_profile.modulation_order,
        dci.redundancy_version,
        None,
        None,
    )
    .map_err(Sib1TbsError::RateMatch)?;
    Ok(PreparedSib1PdschCodeword {
        coding_profile,
        code_block_count: encoded.len(),
        rate_matched,
    })
}

/// Derive the RA-RNTI/MsgB-RNTI PDSCH transport-block size from table-1 MCS,
/// the DCI TB scaling field, data REs per PRB after DM-RS exclusions, and PRB
/// count. This applies the TS 38.214 per-PRB 156-RE cap. The selected profile
/// supports only QPSK MCS 0..=9. It does not resolve the DCI allocation or
/// derive DM-RS RE exclusions.
pub fn derive_n48_ra_rnti_pdsch_coding_profile(
    dci: RaRntiDciFields,
    data_re_per_prb: usize,
    prb_count: usize,
) -> Result<RaRntiPdschCodingProfile, Sib1TbsError> {
    const TABLE_1_QPSK_RATES_X1024: [u16; 10] = [120, 157, 193, 251, 308, 379, 449, 526, 602, 679];
    let target_code_rate_x1024 = *TABLE_1_QPSK_RATES_X1024
        .get(usize::from(dci.mcs))
        .ok_or(Sib1TbsError::UnsupportedMcsForRaRnti(dci.mcs))?;
    let scale_x4 = match dci.tb_scaling {
        0 => 4, // S = 1
        1 => 2, // S = 1/2
        2 => 1, // S = 1/4
        value => return Err(Sib1TbsError::ReservedRaRntiTbScaling(value)),
    };
    if data_re_per_prb == 0 || prb_count == 0 {
        return Err(Sib1TbsError::NoDataResourceElements);
    }
    let total_data_re = data_re_per_prb
        .min(156)
        .checked_mul(prb_count)
        .ok_or(Sib1TbsError::ArithmeticOverflow)?;
    let transport_block_size_bits =
        determine_tbs_bits_scaled(total_data_re, target_code_rate_x1024, scale_x4)?;
    Ok(RaRntiPdschCodingProfile {
        modulation_order: 2,
        target_code_rate_x1024,
        total_data_re,
        tb_scaling: dci.tb_scaling,
        transport_block_size_bits,
    })
}

/// Resolve the SI-RNTI MCS and TBS for a DCI 1_0 grant.
///
/// SI-RNTI uses PDSCH MCS table 1; this UE profile accepts MCS 0..=9 because
/// those entries use QPSK. The DCI 1_0 DM-RS assumption reserves one type-1
/// CDM group for a two-symbol allocation and two groups otherwise. The
/// standard's SI-RNTI TBS expectation limit (2976 bits) is enforced.
pub fn derive_n48_sib1_pdsch_coding_profile(
    dci: SiDciFields,
    allocation: Sib1PdschAllocation,
) -> Result<Sib1PdschCodingProfile, Sib1TbsError> {
    if dci.si_indicator != SiIndicator::Sib1 {
        return Err(Sib1TbsError::NotSib1);
    }
    if dci.mcs > 9 {
        return Err(Sib1TbsError::UnsupportedMcsForSi(dci.mcs));
    }
    if allocation.prb_count == 0
        || allocation.symbol_count == 0
        || allocation.symbol_count > 14
        || u16::from(allocation.start_symbol) + u16::from(allocation.symbol_count) > 14
        || allocation
            .first_prb
            .checked_add(allocation.prb_count)
            .is_none_or(|end| end > 106)
    {
        return Err(Sib1TbsError::InvalidResourceAllocation);
    }
    let target_code_rate_x1024 =
        [120, 157, 193, 251, 308, 379, 449, 526, 602, 679][usize::from(dci.mcs)];
    let dmrs_re_per_prb = match allocation.dmrs_cdm_groups_without_data {
        1 => 6,
        2 => 12,
        _ => return Err(Sib1TbsError::InvalidResourceAllocation),
    };
    if allocation.dmrs_cdm_groups_without_data != if allocation.symbol_count == 2 { 1 } else { 2 } {
        return Err(Sib1TbsError::InvalidResourceAllocation);
    }
    let data_re_per_prb = u16::from(allocation.symbol_count)
        .checked_mul(12)
        .and_then(|value| value.checked_sub(dmrs_re_per_prb))
        .ok_or(Sib1TbsError::NoDataResourceElements)?;
    if data_re_per_prb == 0 {
        return Err(Sib1TbsError::NoDataResourceElements);
    }
    let total_data_re = usize::from(data_re_per_prb)
        .checked_mul(usize::from(allocation.prb_count))
        .ok_or(Sib1TbsError::ArithmeticOverflow)?;
    let tbs = determine_tbs_bits_scaled(total_data_re, target_code_rate_x1024, 4)?;
    if tbs > 2976 {
        return Err(Sib1TbsError::TbsExceedsSiLimit(tbs));
    }
    Ok(Sib1PdschCodingProfile {
        modulation_order: 2,
        target_code_rate_x1024,
        data_re_per_prb,
        total_data_re,
        transport_block_size_bits: tbs,
    })
}

pub(super) fn determine_tbs_bits_scaled(
    total_re: usize,
    rate_x1024: u16,
    scale_x4: usize,
) -> Result<usize, Sib1TbsError> {
    let n_info_num = total_re
        .checked_mul(2)
        .and_then(|value| value.checked_mul(usize::from(rate_x1024)))
        .and_then(|value| value.checked_mul(scale_x4))
        .ok_or(Sib1TbsError::ArithmeticOverflow)?;
    let scale = 4096usize;
    if n_info_num <= 3824 * scale {
        let log2_n_info = floor_log2_ratio(n_info_num, scale);
        let n = log2_n_info.saturating_sub(6).max(3);
        let quantum = 1usize << n;
        let n_info_prime = 24usize.max((n_info_num / (scale * quantum)) * quantum);
        return TBS_SMALL
            .iter()
            .copied()
            .find(|&tbs| tbs >= n_info_prime)
            .ok_or(Sib1TbsError::ArithmeticOverflow);
    }

    let n_info_minus_crc_num = n_info_num
        .checked_sub(24 * scale)
        .ok_or(Sib1TbsError::ArithmeticOverflow)?;
    let n = floor_log2_ratio(n_info_minus_crc_num, scale).saturating_sub(5);
    let quantum = 1usize << n;
    let denominator = scale
        .checked_mul(quantum)
        .ok_or(Sib1TbsError::ArithmeticOverflow)?;
    let rounded_units = n_info_minus_crc_num
        .checked_add(denominator / 2)
        .ok_or(Sib1TbsError::ArithmeticOverflow)?
        / denominator;
    let n_info_prime = 3840usize.max(
        rounded_units
            .checked_mul(quantum)
            .ok_or(Sib1TbsError::ArithmeticOverflow)?,
    );
    let limit = if rate_x1024 <= 256 {
        3816usize
    } else if n_info_prime > 8424 {
        8424usize
    } else {
        let tbs = n_info_prime
            .checked_add(24)
            .and_then(|value| value.checked_add(7))
            .ok_or(Sib1TbsError::ArithmeticOverflow)?
            / 8
            * 8
            - 24;
        return Ok(tbs);
    };
    let numerator = n_info_prime
        .checked_add(24)
        .ok_or(Sib1TbsError::ArithmeticOverflow)?;
    let code_blocks = numerator.div_ceil(limit);
    let block_quantum = 8usize
        .checked_mul(code_blocks)
        .ok_or(Sib1TbsError::ArithmeticOverflow)?;
    let block_bits = numerator
        .checked_add(block_quantum - 1)
        .ok_or(Sib1TbsError::ArithmeticOverflow)?
        / block_quantum
        * block_quantum;
    block_bits
        .checked_sub(24)
        .ok_or(Sib1TbsError::ArithmeticOverflow)
}

fn floor_log2_ratio(numerator: usize, denominator: usize) -> u32 {
    if numerator < denominator {
        return 0;
    }
    let mut exponent = 0;
    while exponent < usize::BITS - 1
        && (1usize << (exponent + 1))
            .checked_mul(denominator)
            .is_some_and(|threshold| threshold <= numerator)
    {
        exponent += 1;
    }
    exponent
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
