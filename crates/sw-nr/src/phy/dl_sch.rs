//! DL-SCH transport-block CRC and code-block segmentation.
//!
//! The coding input follows TS 38.212 V19.4.0 §§7.2.1–7.2.4 and 5.2.2.
//! This module segments a transport block and attaches CRCs, preparing LDPC
//! input blocks including NULL filler positions. It does not yet perform LDPC
//! encoding, rate matching, scrambling, or PDSCH resource mapping.

use super::crc::{crc16_parity, crc24a_parity, crc24b_parity, crc_attach_with_parity, CrcError};

const LIFTING_SIZES: [usize; 51] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 26, 28, 30, 32, 36, 40, 44,
    48, 52, 56, 60, 64, 72, 80, 88, 96, 104, 112, 120, 128, 144, 160, 176, 192, 208, 224, 240, 256,
    288, 320, 352, 384,
];

const LIFTING_SIZE_SETS: [&[usize]; 8] = [
    &[2, 4, 8, 16, 32, 64, 128, 256],
    &[3, 6, 12, 24, 48, 96, 192, 384],
    &[5, 10, 20, 40, 80, 160, 320],
    &[7, 14, 28, 56, 112, 224],
    &[9, 18, 36, 72, 144, 288],
    &[11, 22, 44, 88, 176, 352],
    &[13, 26, 52, 104, 208],
    &[15, 30, 60, 120, 240],
];

pub(super) fn lifting_set_index_for_size(lifting_size: usize) -> Option<usize> {
    LIFTING_SIZE_SETS
        .iter()
        .position(|set| set.contains(&lifting_size))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum LdpcBaseGraph {
    Bg1,
    Bg2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum DlSchError {
    EmptyTransportBlock,
    NonBinaryInput {
        index: usize,
        value: u8,
    },
    InvalidCodeRate(u16),
    SegmentationRequired {
        bits_with_tb_crc: usize,
        base_graph: LdpcBaseGraph,
    },
    InvalidSegmentationAlignment {
        bits_after_cb_crc: usize,
        code_blocks: usize,
    },
    NoLiftingSize {
        information_bits: usize,
        kb: usize,
    },
    ArithmeticOverflow,
    Crc(CrcError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DlSchCodeBlock {
    pub base_graph: LdpcBaseGraph,
    pub lifting_size: usize,
    /// TS 38.212 Table 5.3.2-1 lifting-set index used by the base matrix.
    pub lifting_set_index: usize,
    pub index: usize,
    pub code_block_count: usize,
    /// K bits presented to the LDPC encoder; `None` denotes a NULL filler bit.
    pub bits: Vec<Option<u8>>,
    pub filler_bits: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DlSchCodeBlockSet {
    pub base_graph: LdpcBaseGraph,
    pub lifting_size: usize,
    pub lifting_set_index: usize,
    pub transport_block_with_crc: Vec<u8>,
    pub code_blocks: Vec<DlSchCodeBlock>,
}

/// DL-SCH segmentation geometry derived without transport-block contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DlSchSegmentationProfile {
    pub transport_block_size_bits: usize,
    pub transport_block_crc_bits: usize,
    pub base_graph: LdpcBaseGraph,
    pub code_block_count: usize,
    pub code_block_crc_bits: usize,
    /// K' after any per-code-block CRC has been appended.
    pub code_block_information_bits: usize,
    pub lifting_size: usize,
    pub lifting_set_index: usize,
    pub systematic_bits: usize,
    pub filler_bits_per_code_block: usize,
}

/// Derive DL-SCH TB CRC and code-block segmentation geometry from TBS and code
/// rate, without requiring or fabricating TB data bits.
pub fn derive_dl_sch_segmentation_profile(
    transport_block_size_bits: usize,
    code_rate_x1024: u16,
) -> Result<DlSchSegmentationProfile, DlSchError> {
    if transport_block_size_bits == 0 {
        return Err(DlSchError::EmptyTransportBlock);
    }
    if code_rate_x1024 == 0 || code_rate_x1024 > 1024 {
        return Err(DlSchError::InvalidCodeRate(code_rate_x1024));
    }
    let transport_block_crc_bits = if transport_block_size_bits > 3824 {
        24
    } else {
        16
    };
    let base_graph = if transport_block_size_bits <= 292
        || (transport_block_size_bits <= 3824 && u32::from(code_rate_x1024) * 100 <= 67 * 1024)
        || code_rate_x1024 <= 256
    {
        LdpcBaseGraph::Bg2
    } else {
        LdpcBaseGraph::Bg1
    };
    let bits_with_tb_crc = transport_block_size_bits
        .checked_add(transport_block_crc_bits)
        .ok_or(DlSchError::ArithmeticOverflow)?;
    let max_code_block = match base_graph {
        LdpcBaseGraph::Bg1 => 8448,
        LdpcBaseGraph::Bg2 => 3840,
    };
    let code_block_crc_bits = if bits_with_tb_crc > max_code_block {
        24
    } else {
        0
    };
    let code_block_count = if code_block_crc_bits == 0 {
        1
    } else {
        bits_with_tb_crc.div_ceil(max_code_block - code_block_crc_bits)
    };
    let cb_crc_total = code_block_count
        .checked_mul(code_block_crc_bits)
        .ok_or(DlSchError::ArithmeticOverflow)?;
    let bits_after_cb_crc = bits_with_tb_crc
        .checked_add(cb_crc_total)
        .ok_or(DlSchError::ArithmeticOverflow)?;
    if bits_after_cb_crc % code_block_count != 0 {
        return Err(DlSchError::InvalidSegmentationAlignment {
            bits_after_cb_crc,
            code_blocks: code_block_count,
        });
    }
    let code_block_information_bits = bits_after_cb_crc / code_block_count;
    let kb = match base_graph {
        LdpcBaseGraph::Bg1 => 22,
        LdpcBaseGraph::Bg2 if bits_with_tb_crc > 640 => 10,
        LdpcBaseGraph::Bg2 if bits_with_tb_crc > 560 => 9,
        LdpcBaseGraph::Bg2 if bits_with_tb_crc > 192 => 8,
        LdpcBaseGraph::Bg2 => 6,
    };
    let lifting_size = LIFTING_SIZES
        .iter()
        .copied()
        .find(|&z| kb * z >= code_block_information_bits)
        .ok_or(DlSchError::NoLiftingSize {
            information_bits: code_block_information_bits,
            kb,
        })?;
    let lifting_set_index = lifting_set_index_for_size(lifting_size)
        .expect("every allowed lifting size belongs to exactly one set");
    let systematic_columns = match base_graph {
        LdpcBaseGraph::Bg1 => 22,
        LdpcBaseGraph::Bg2 => 10,
    };
    let systematic_bits = systematic_columns * lifting_size;
    Ok(DlSchSegmentationProfile {
        transport_block_size_bits,
        transport_block_crc_bits,
        base_graph,
        code_block_count,
        code_block_crc_bits,
        code_block_information_bits,
        lifting_size,
        lifting_set_index,
        systematic_bits,
        filler_bits_per_code_block: systematic_bits - code_block_information_bits,
    })
}

/// Prepare DL-SCH code blocks using TS 38.212 V19.4.0 §§5.2.2, 7.2.1–7.2.3.
/// `code_rate_x1024` is the MCS target rate scaled by 1024.
pub fn prepare_dl_sch_codeblocks(
    transport_block: &[u8],
    code_rate_x1024: u16,
) -> Result<DlSchCodeBlockSet, DlSchError> {
    if transport_block.is_empty() {
        return Err(DlSchError::EmptyTransportBlock);
    }
    if code_rate_x1024 == 0 || code_rate_x1024 > 1024 {
        return Err(DlSchError::InvalidCodeRate(code_rate_x1024));
    }
    if let Some((index, &value)) = transport_block
        .iter()
        .enumerate()
        .find(|(_, value)| **value > 1)
    {
        return Err(DlSchError::NonBinaryInput { index, value });
    }

    let profile = derive_dl_sch_segmentation_profile(transport_block.len(), code_rate_x1024)?;
    let transport_block_with_crc = if profile.transport_block_crc_bits == 24 {
        crc_attach_with_parity(
            transport_block,
            &crc24a_parity(transport_block).map_err(DlSchError::Crc)?,
        )
        .map_err(DlSchError::Crc)?
    } else {
        crc_attach_with_parity(
            transport_block,
            &crc16_parity(transport_block).map_err(DlSchError::Crc)?,
        )
        .map_err(DlSchError::Crc)?
    };
    let base_graph = profile.base_graph;
    let code_block_count = profile.code_block_count;
    let cb_crc_len = profile.code_block_crc_bits;
    let k_prime = profile.code_block_information_bits;
    let lifting_size = profile.lifting_size;
    let lifting_set_index = profile.lifting_set_index;
    let k = profile.systematic_bits;
    let code_block_payload_len = k_prime - cb_crc_len;
    let mut source_offset = 0;
    let mut code_blocks = Vec::with_capacity(code_block_count);
    for index in 0..code_block_count {
        let payload_end = source_offset + code_block_payload_len;
        let payload = &transport_block_with_crc[source_offset..payload_end];
        source_offset = payload_end;
        let mut block_bits = payload.to_vec();
        if cb_crc_len != 0 {
            let parity = crc24b_parity(payload).map_err(DlSchError::Crc)?;
            block_bits.extend_from_slice(&parity);
        }
        let filler_bits = profile.filler_bits_per_code_block;
        let mut bits = Vec::with_capacity(k);
        bits.extend(block_bits.into_iter().map(Some));
        bits.resize(k, None);
        code_blocks.push(DlSchCodeBlock {
            base_graph,
            lifting_size,
            lifting_set_index,
            index,
            code_block_count,
            bits,
            filler_bits,
        });
    }
    debug_assert_eq!(source_offset, transport_block_with_crc.len());
    Ok(DlSchCodeBlockSet {
        base_graph,
        lifting_size,
        lifting_set_index,
        transport_block_with_crc,
        code_blocks,
    })
}

/// Prepare a single DL-SCH code block. Use `prepare_dl_sch_codeblocks` when
/// the transport block may require segmentation.
pub fn prepare_dl_sch_codeblock(
    transport_block: &[u8],
    code_rate_x1024: u16,
) -> Result<DlSchCodeBlock, DlSchError> {
    let mut set = prepare_dl_sch_codeblocks(transport_block, code_rate_x1024)?;
    if set.code_blocks.len() != 1 {
        return Err(DlSchError::SegmentationRequired {
            bits_with_tb_crc: set.transport_block_with_crc.len(),
            base_graph: set.base_graph,
        });
    }
    Ok(set.code_blocks.remove(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifting_sets_partition_the_allowed_sizes() {
        let indexed = LIFTING_SIZE_SETS
            .iter()
            .enumerate()
            .flat_map(|(set_index, set)| set.iter().map(move |&z| (z, set_index)))
            .collect::<Vec<_>>();
        assert_eq!(indexed.len(), LIFTING_SIZES.len());
        for &z in &LIFTING_SIZES {
            assert_eq!(
                indexed
                    .iter()
                    .filter(|(candidate, _)| *candidate == z)
                    .count(),
                1
            );
        }
        assert!(indexed.iter().all(|(z, _)| LIFTING_SIZES.contains(z)));
    }

    #[test]
    fn small_sib1_sized_block_uses_bg2_crc16_and_null_fillers() {
        let tb = (0..100).map(|i| (i % 2) as u8).collect::<Vec<_>>();
        let block = prepare_dl_sch_codeblock(&tb, 700).unwrap();
        assert_eq!(block.base_graph, LdpcBaseGraph::Bg2);
        assert_eq!(block.lifting_size, 20);
        assert_eq!(block.lifting_set_index, 2);
        assert_eq!(block.bits.len(), 200);
        assert_eq!(block.filler_bits, 84);
        assert!(block.bits[..116].iter().all(Option::is_some));
        assert!(block.bits[116..].iter().all(Option::is_none));
    }

    #[test]
    fn bg2_lifting_index_uses_transport_block_thresholds() {
        let tb = vec![1; 700];
        let block = prepare_dl_sch_codeblock(&tb, 650).unwrap();
        // K'=716 selects Kb=10; 10*72 is the first allowed size >= 716.
        assert_eq!(block.base_graph, LdpcBaseGraph::Bg2);
        assert_eq!(block.lifting_size, 72);
        assert_eq!(block.lifting_set_index, 4);
        assert_eq!(block.bits.len(), 720);
        assert_eq!(block.filler_bits, 4);
    }

    #[test]
    fn large_block_requires_segmentation_instead_of_truncating() {
        let tb = vec![0; 9000];
        assert_eq!(
            prepare_dl_sch_codeblock(&tb, 900),
            Err(DlSchError::SegmentationRequired {
                bits_with_tb_crc: 9024,
                base_graph: LdpcBaseGraph::Bg1,
            })
        );
    }

    #[test]
    fn segmentation_attaches_crc24b_and_preserves_block_order() {
        // A=16824, B=16848; BG1 gives C=2 and K'=8448 exactly.
        let tb = (0..16_824).map(|i| (i % 7 == 0) as u8).collect::<Vec<_>>();
        let set = prepare_dl_sch_codeblocks(&tb, 900).unwrap();
        assert_eq!(set.base_graph, LdpcBaseGraph::Bg1);
        assert_eq!(set.transport_block_with_crc.len(), 16_848);
        assert_eq!(set.code_blocks.len(), 2);
        assert_eq!(set.lifting_size, 384);
        assert_eq!(set.lifting_set_index, 1);
        for (index, block) in set.code_blocks.iter().enumerate() {
            assert_eq!(block.index, index);
            assert_eq!(block.code_block_count, 2);
            assert_eq!(block.bits.len(), 8_448);
            assert_eq!(block.filler_bits, 0);
        }
        assert_eq!(
            set.code_blocks[0].bits[..8_424]
                .iter()
                .map(|bit| bit.unwrap())
                .collect::<Vec<_>>(),
            set.transport_block_with_crc[..8_424]
        );
        let payload = set.code_blocks[0].bits[..8_424]
            .iter()
            .map(|bit| bit.unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            crc24b_parity(&payload).unwrap().as_slice(),
            &set.code_blocks[0].bits[8_424..8_448]
                .iter()
                .map(|bit| bit.unwrap())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn three_code_block_segmentation_consumes_the_full_transport_block() {
        // A=16896, B=16920; C=3, B'=16992, K'=5664.
        let tb = (0..16_896).map(|i| (i % 5 == 1) as u8).collect::<Vec<_>>();
        let set = prepare_dl_sch_codeblocks(&tb, 900).unwrap();
        assert_eq!(set.code_blocks.len(), 3);
        assert_eq!(set.lifting_size, 288);
        assert_eq!(set.lifting_set_index, 4);
        assert!(set.code_blocks.iter().all(|block| {
            block.bits.len() == 6_336
                && block.filler_bits == 672
                && block.bits[..5_664].iter().all(Option::is_some)
                && block.bits[5_664..].iter().all(Option::is_none)
        }));
        let segmented_payload = set
            .code_blocks
            .iter()
            .flat_map(|block| block.bits[..5_640].iter().map(|bit| bit.unwrap()))
            .collect::<Vec<_>>();
        assert_eq!(segmented_payload, set.transport_block_with_crc);
    }

    #[test]
    fn code_rate_thresholds_select_base_graph_normatively() {
        let tb = vec![0; 1000];
        assert_eq!(
            prepare_dl_sch_codeblock(&tb, 685).unwrap().base_graph,
            LdpcBaseGraph::Bg2
        );
        assert_eq!(
            prepare_dl_sch_codeblock(&tb, 687).unwrap().base_graph,
            LdpcBaseGraph::Bg1
        );
    }

    /// TS 38.214 5.1.3.2 step 4 (Ninfo' > 3824) as written in the spec: every transport block size it can produce segments into
    /// equal code blocks under 38.212 5.2.2 (K' = B'/C), so the alignment check must never fire for a standard TBS.
    fn spec_tbs_large(ninfo_prime: usize, r_le_quarter: bool) -> usize {
        let c = if r_le_quarter { (ninfo_prime + 24).div_ceil(3816) } else { (ninfo_prime + 24).div_ceil(8424) };
        8 * c * (ninfo_prime + 24).div_ceil(8 * c) - 24
    }

    #[test]
    fn every_standard_large_tbs_segments_into_equal_blocks_within_the_base_graph_limits() {
        for (rate, quarter, kcb, kb) in [(300u16, false, 8448usize, 22usize), (700, false, 8448, 22), (200, true, 3840, 10)] {
            let mut n = 3825usize;
            while n < 1_100_000 {
                let tbs = spec_tbs_large(n, quarter);
                let p = derive_dl_sch_segmentation_profile(tbs, rate).unwrap_or_else(|e| panic!("TBS {tbs} R {rate}: {e:?}"));
                let b = tbs + 24;
                let c = p.code_block_count;
                let l = if b > kcb { 24 } else { 0 }; // 5.2.2: no segmentation and no CB CRC when B <= Kcb
                assert_eq!(c, if l == 0 { 1 } else { b.div_ceil(kcb - l) }, "C for TBS {tbs}");
                assert_eq!(p.code_block_information_bits * c, b + c * l, "K' = B'/C for TBS {tbs}");
                assert!(p.code_block_information_bits <= kcb);
                assert!(p.systematic_bits >= p.code_block_information_bits && kb * p.lifting_size >= p.code_block_information_bits);
                // smallest allowed Z: the next smaller one in the list is too small
                let smaller = LIFTING_SIZES.iter().copied().filter(|&z| z < p.lifting_size).max();
                assert!(smaller.is_none_or(|z| kb * z < p.code_block_information_bits), "Z not minimal for TBS {tbs}");
                n += 37;
            }
        }
    }

    #[test]
    fn hand_derived_large_tbs_geometry() {
        // Ninfo' = 20000, R > 1/4: C = ceil(20024/8424) = 3, TBS = 24 * ceil(20024/24) - 24 = 24 * 835 - 24 = 20016, B = 20040,
        // B' = 20040 + 3*24 = 20112, K' = 6704, Z = min{z : 22 z >= 6704} = 320 (set index 2), K = 22 * 320 = 7040, filler 336.
        let tbs = spec_tbs_large(20000, false);
        assert_eq!(tbs, 20016);
        let p = derive_dl_sch_segmentation_profile(tbs, 500).unwrap();
        assert_eq!((p.code_block_count, p.code_block_information_bits, p.lifting_size, p.lifting_set_index, p.systematic_bits, p.filler_bits_per_code_block), (3, 6704, 320, 2, 7040, 336));
    }

    #[test]
    fn a_nonstandard_size_that_does_not_split_evenly_is_rejected_and_one_more_bit_is_not_silently_padded() {
        // B = 8449 + 24 -> C = 2, B' = 8497 + ... odd total: 5.2.2 only defines equal blocks, so a non-TBS-table size is an error.
        let r = derive_dl_sch_segmentation_profile(8449, 700);
        assert!(matches!(r, Err(DlSchError::InvalidSegmentationAlignment { .. })), "{r:?}");
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
