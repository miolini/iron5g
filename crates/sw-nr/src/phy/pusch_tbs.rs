//! Msg3 PUSCH transport-block sizing and UL-SCH codeword preparation.

use super::dl_sch::{prepare_dl_sch_codeblocks, DlSchError};
use super::ldpc::{encode_dl_sch_codeblock, LdpcEncodeError};
use super::ldpc_rate_match::{
    rate_match_dl_sch_codeblocks, LdpcRateMatchError, RateMatchedDlSchCodeword,
};
use super::pdsch_tbs::{determine_tbs_bits_scaled, Sib1TbsError};
use super::rar_grant::N48Msg3GrantSchedule;

const MCS_TABLE_1_QPSK_RATES_X1024: [u16; 10] = [120, 157, 193, 251, 308, 379, 449, 526, 602, 679];
const MAX_PRBS: u16 = 275;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Msg3PuschCodingError {
    UnsupportedMcs(u8),
    UnsupportedPi2Bpsk,
    InvalidAllocation,
    InvalidDmrsSymbolCount(u8),
    ArithmeticOverflow,
    TransportBlockSizeNotByteAligned(usize),
    TransportBlockSizeMismatch { expected: usize, actual: usize },
    EmptyTransportBlock,
    TbsSizing(Sib1TbsError),
    DlSch(DlSchError),
    Ldpc(LdpcEncodeError),
    RateMatch(LdpcRateMatchError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Msg3PuschCodingProfile {
    pub modulation_order: u8,
    pub target_code_rate_x1024: u16,
    /// Actual data REs per PRB after DM-RS exclusions, before the TBS cap.
    pub data_re_per_prb: u16,
    /// Actual REs for rate matching, before the per-PRB TBS cap.
    pub total_data_re: usize,
    /// Per-PRB RE count after the TS 38.214 156-RE TBS cap.
    pub tbs_re_per_prb: u16,
    /// Total RE count used by the TBS calculation.
    pub tbs_total_data_re: usize,
    pub transport_block_size_bits: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PreparedMsg3PuschCodeword {
    pub coding_profile: Msg3PuschCodingProfile,
    pub code_block_count: usize,
    pub rate_matched: RateMatchedDlSchCodeword,
}

/// Resolve the bounded Msg3 QPSK/MCS 0..=9 coding profile. `dmrs_symbol_count`
/// and `dmrs_cdm_groups_without_data` must already be derived from the
/// applicable PUSCH DM-RS configuration and allocation. Msg3 has no xOverhead
/// subtraction; the per-PRB RE count is capped at 156 before TBS calculation.
pub fn derive_n48_msg3_pusch_coding_profile(
    mcs: u8,
    tp_pi2_bpsk_enabled: bool,
    symbol_count: u8,
    dmrs_symbol_count: u8,
    dmrs_cdm_groups_without_data: u8,
    prb_count: u16,
) -> Result<Msg3PuschCodingProfile, Msg3PuschCodingError> {
    let target_code_rate_x1024 = *MCS_TABLE_1_QPSK_RATES_X1024
        .get(usize::from(mcs))
        .ok_or(Msg3PuschCodingError::UnsupportedMcs(mcs))?;
    if tp_pi2_bpsk_enabled && mcs <= 1 {
        return Err(Msg3PuschCodingError::UnsupportedPi2Bpsk);
    }
    if !(1..=14).contains(&symbol_count)
        || prb_count == 0
        || prb_count > MAX_PRBS
        || !matches!(dmrs_cdm_groups_without_data, 1 | 2)
    {
        return Err(Msg3PuschCodingError::InvalidAllocation);
    }
    if dmrs_symbol_count == 0 || dmrs_symbol_count > symbol_count {
        return Err(Msg3PuschCodingError::InvalidDmrsSymbolCount(
            dmrs_symbol_count,
        ));
    }

    let dmrs_re_per_prb = usize::from(dmrs_symbol_count)
        .checked_mul(6)
        .and_then(|value| value.checked_mul(usize::from(dmrs_cdm_groups_without_data)))
        .ok_or(Msg3PuschCodingError::ArithmeticOverflow)?;
    let data_re_per_prb = usize::from(symbol_count)
        .checked_mul(12)
        .and_then(|value| value.checked_sub(dmrs_re_per_prb))
        .ok_or(Msg3PuschCodingError::InvalidAllocation)?;
    if data_re_per_prb == 0 {
        return Err(Msg3PuschCodingError::InvalidAllocation);
    }
    let total_data_re = data_re_per_prb
        .checked_mul(usize::from(prb_count))
        .ok_or(Msg3PuschCodingError::ArithmeticOverflow)?;
    let tbs_re_per_prb = data_re_per_prb.min(156);
    let tbs_total_data_re = tbs_re_per_prb
        .checked_mul(usize::from(prb_count))
        .ok_or(Msg3PuschCodingError::ArithmeticOverflow)?;
    let transport_block_size_bits = derive_tbs_bits(tbs_total_data_re, target_code_rate_x1024)?;

    Ok(Msg3PuschCodingProfile {
        modulation_order: 2,
        target_code_rate_x1024,
        data_re_per_prb: data_re_per_prb as u16,
        total_data_re,
        tbs_re_per_prb: tbs_re_per_prb as u16,
        tbs_total_data_re,
        transport_block_size_bits,
    })
}

/// Derive the Msg3 coding profile from the resolved RAR grant's MCS, PRB
/// allocation, and TDRA symbol length. DM-RS geometry remains explicit because
/// it must come from the active PUSCH DM-RS configuration.
pub fn derive_n48_msg3_pusch_coding_profile_for_grant(
    grant: N48Msg3GrantSchedule,
    tp_pi2_bpsk_enabled: bool,
    dmrs_symbol_count: u8,
    dmrs_cdm_groups_without_data: u8,
) -> Result<Msg3PuschCodingProfile, Msg3PuschCodingError> {
    derive_n48_msg3_pusch_coding_profile(
        grant.mcs,
        tp_pi2_bpsk_enabled,
        grant.symbol_count,
        dmrs_symbol_count,
        dmrs_cdm_groups_without_data,
        grant.prb_count,
    )
}

/// Prepare a byte-aligned Msg3 MAC transport block through UL-SCH CRC,
/// segmentation, LDPC encoding, and initial RV 0 rate matching. The TS
/// 38.212 block-processing algorithms are shared with the existing DL-SCH
/// primitives; PUSCH scrambling, modulation, and resource mapping follow
/// separately.
pub fn prepare_n48_msg3_pusch_codeword(
    transport_block: &[u8],
    coding_profile: Msg3PuschCodingProfile,
) -> Result<PreparedMsg3PuschCodeword, Msg3PuschCodingError> {
    if coding_profile.modulation_order != 2 {
        return Err(Msg3PuschCodingError::InvalidAllocation);
    }
    if coding_profile.transport_block_size_bits % 8 != 0 {
        return Err(Msg3PuschCodingError::TransportBlockSizeNotByteAligned(
            coding_profile.transport_block_size_bits,
        ));
    }
    let actual_bits = transport_block
        .len()
        .checked_mul(8)
        .ok_or(Msg3PuschCodingError::ArithmeticOverflow)?;
    if actual_bits != coding_profile.transport_block_size_bits {
        return Err(Msg3PuschCodingError::TransportBlockSizeMismatch {
            expected: coding_profile.transport_block_size_bits,
            actual: actual_bits,
        });
    }
    if transport_block.is_empty() {
        return Err(Msg3PuschCodingError::EmptyTransportBlock);
    }
    let mut bits = Vec::with_capacity(coding_profile.transport_block_size_bits);
    for &octet in transport_block {
        for bit in (0..8).rev() {
            bits.push((octet >> bit) & 1);
        }
    }
    let code_blocks = prepare_dl_sch_codeblocks(&bits, coding_profile.target_code_rate_x1024)
        .map_err(Msg3PuschCodingError::DlSch)?;
    let encoded = code_blocks
        .code_blocks
        .iter()
        .map(encode_dl_sch_codeblock)
        .collect::<Result<Vec<_>, _>>()
        .map_err(Msg3PuschCodingError::Ldpc)?;
    let total_coded_bits = coding_profile
        .total_data_re
        .checked_mul(usize::from(coding_profile.modulation_order))
        .ok_or(Msg3PuschCodingError::ArithmeticOverflow)?;
    let rate_matched = rate_match_dl_sch_codeblocks(
        &encoded,
        total_coded_bits,
        1,
        coding_profile.modulation_order,
        0,
        None,
        None,
    )
    .map_err(Msg3PuschCodingError::RateMatch)?;
    Ok(PreparedMsg3PuschCodeword {
        coding_profile,
        code_block_count: encoded.len(),
        rate_matched,
    })
}

fn derive_tbs_bits(
    total_data_re: usize,
    target_code_rate_x1024: u16,
) -> Result<usize, Msg3PuschCodingError> {
    determine_tbs_bits_scaled(total_data_re, target_code_rate_x1024, 4)
        .map_err(Msg3PuschCodingError::TbsSizing)
}

/// DCI format `0_1`/`0_2` UL grant parameters (TS 38.214 §6.1, `PHY-059`):
/// multi-layer UL MIMO, TPMI/SRI precoding indicator, and PUSCH Repetition Type A/B.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PuschDci0xGrant {
    pub k2: u8,
    pub n_prb: u16,
    pub n_layers: u8,
    pub q_m: u8,
    pub code_rate_x1024: u16,
    pub tpmi: u8,
    pub sri: u8,
    pub rep_type_b: bool,
    pub repetitions: u8,
}

impl PuschDci0xGrant {
    /// Transport block size in bits across `n_layers` UL layers (TS 38.214 §6.1.4.2).
    pub fn tbs_bits(&self, data_re_per_prb: usize) -> Option<usize> {
        let total_re = usize::from(self.n_prb) * data_re_per_prb;
        let qm_layers = usize::from(self.q_m) * usize::from(self.n_layers.clamp(1, 4));
        determine_tbs_bits_scaled(total_re, self.code_rate_x1024, qm_layers).ok()
    }
}

#[cfg(test)]
mod dci0x_tests {
    use super::*;

    #[test]
    fn pusch_dci0x_multi_layer_tbs_scales_with_layers() {
        let g1 = PuschDci0xGrant { k2: 4, n_prb: 10, n_layers: 1, q_m: 4, code_rate_x1024: 490, tpmi: 0, sri: 0, rep_type_b: false, repetitions: 1 };
        let g2 = PuschDci0xGrant { n_layers: 2, rep_type_b: true, repetitions: 4, ..g1 };
        let t1 = g1.tbs_bits(120).unwrap();
        let t2 = g2.tbs_bits(120).unwrap();
        assert!(t2 > t1 * 3 / 2);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
