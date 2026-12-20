//! DL-SCH LDPC bit selection and bit interleaving from TS 38.212 §5.4.2.

use super::dl_sch::LdpcBaseGraph;
use super::ldpc::EncodedLdpcCodeBlock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum LdpcRateMatchError {
    InvalidEncodedLength {
        expected: usize,
        actual: usize,
    },
    InvalidRedundancyVersion(u8),
    InvalidModulationOrder(u8),
    InvalidOutputLength(usize),
    InvalidCircularBufferLength {
        maximum: usize,
        actual: usize,
    },
    NoSelectableBits,
    InvalidCodeBlockCount,
    InvalidScheduleLength {
        expected: usize,
        actual: usize,
    },
    NoScheduledCodeBlocks,
    InvalidLayerCount,
    InvalidTotalCodedBits {
        total: usize,
        quantum: usize,
    },
    InconsistentCodeBlocks,
    InvalidTbsLbrm,
    ArithmeticOverflow,
    InvalidLiftingSet {
        lifting_size: usize,
        set_index: usize,
    },
    InvalidEncodedBit {
        index: usize,
        value: u8,
    },
    InvalidFillerBitCount {
        maximum: usize,
        actual: usize,
    },
    InvalidRateMatchedLlr(usize),
    NonFiniteRateMatchedLlr {
        index: usize,
    },
    NonFiniteRecoveredLlr {
        index: usize,
    },
}

/// Concatenated DL-SCH codeword bits after per-codeblock rate matching.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RateMatchedDlSchCodeword {
    pub bits: Vec<u8>,
    /// E_r, in codeblock order. Unscheduled codeblocks have E_r=0.
    pub e_per_codeblock: Vec<usize>,
    /// N_cb used for each codeblock (also reported for unscheduled blocks).
    pub n_cb_per_codeblock: Vec<usize>,
}

/// Soft LDPC input recovered from one rate-matched code block.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RateRecoveredDlSchCodeBlock {
    pub base_graph: LdpcBaseGraph,
    pub lifting_size: usize,
    pub lifting_set_index: usize,
    /// Full base-graph codeword LLR vector, including the two punctured Zc
    /// columns restored as zero-information LLRs.
    pub llr: Vec<f64>,
    /// Known-zero filler positions in the full codeword coordinate system.
    pub known_zero: Vec<bool>,
}

/// Allocate G coded bits among the C codeblocks according to TS 38.212
/// §5.4.2.1. If `scheduled_codeblocks` is present it represents CBGTI: zero
/// output lengths are assigned to unscheduled blocks, and the remaining G is
/// distributed over scheduled blocks in ascending codeblock order.
pub fn allocate_dl_sch_codeblock_lengths(
    total_coded_bits: usize,
    code_block_count: usize,
    num_layers: u8,
    modulation_order: u8,
    scheduled_codeblocks: Option<&[bool]>,
) -> Result<Vec<usize>, LdpcRateMatchError> {
    if code_block_count == 0 {
        return Err(LdpcRateMatchError::InvalidCodeBlockCount);
    }
    if num_layers == 0 {
        return Err(LdpcRateMatchError::InvalidLayerCount);
    }
    validate_modulation_order(modulation_order)?;
    if let Some(scheduled) = scheduled_codeblocks {
        if scheduled.len() != code_block_count {
            return Err(LdpcRateMatchError::InvalidScheduleLength {
                expected: code_block_count,
                actual: scheduled.len(),
            });
        }
    }
    let quantum = usize::from(num_layers)
        .checked_mul(usize::from(modulation_order))
        .ok_or(LdpcRateMatchError::ArithmeticOverflow)?;
    if total_coded_bits == 0 || total_coded_bits % quantum != 0 {
        return Err(LdpcRateMatchError::InvalidTotalCodedBits {
            total: total_coded_bits,
            quantum,
        });
    }
    let scheduled_count = scheduled_codeblocks.map_or(code_block_count, |scheduled| {
        scheduled.iter().filter(|&&scheduled| scheduled).count()
    });
    if scheduled_count == 0 {
        return Err(LdpcRateMatchError::NoScheduledCodeBlocks);
    }
    let g_prime = total_coded_bits / quantum;
    let floor_groups = g_prime / scheduled_count;
    let larger_block_count = g_prime % scheduled_count;
    let floor_e = quantum
        .checked_mul(floor_groups)
        .ok_or(LdpcRateMatchError::ArithmeticOverflow)?;
    let ceil_e = floor_e
        .checked_add(if larger_block_count == 0 { 0 } else { quantum })
        .ok_or(LdpcRateMatchError::ArithmeticOverflow)?;
    let floor_block_count = scheduled_count - larger_block_count;
    let mut scheduled_index = 0;
    let mut lengths = Vec::with_capacity(code_block_count);
    for block_index in 0..code_block_count {
        let is_scheduled = scheduled_codeblocks.map_or(true, |scheduled| scheduled[block_index]);
        if !is_scheduled {
            lengths.push(0);
            continue;
        }
        let length = if scheduled_index < floor_block_count {
            floor_e
        } else {
            ceil_e
        };
        lengths.push(length);
        scheduled_index += 1;
    }
    Ok(lengths)
}

/// Derive N_cb for one LDPC codeblock using TS 38.212 §5.4.2.1. If
/// `tbs_lbrm_bits` is absent, LBRM is not active and N_cb=N. When present, it
/// is the caller's standards-derived TBS_LBRM; its derivation depends on the
/// applicable TS 38.214 PDSCH profile and is kept explicit here.
pub fn derive_dl_sch_n_cb(
    code_block: &EncodedLdpcCodeBlock,
    code_block_count: usize,
    tbs_lbrm_bits: Option<usize>,
) -> Result<usize, LdpcRateMatchError> {
    let maximum = validate_encoded_code_block(code_block)?;
    derive_dl_sch_n_cb_for_geometry(
        code_block.base_graph,
        code_block.lifting_size,
        code_block.lifting_set_index,
        code_block_count,
        tbs_lbrm_bits,
    )
    .map(|n_cb| n_cb.min(maximum))
}

/// Derive the LDPC circular-buffer length from graph geometry and optional
/// LBRM TBS without needing encoded code-block contents.
pub fn derive_dl_sch_n_cb_for_geometry(
    base_graph: LdpcBaseGraph,
    lifting_size: usize,
    lifting_set_index: usize,
    code_block_count: usize,
    tbs_lbrm_bits: Option<usize>,
) -> Result<usize, LdpcRateMatchError> {
    if super::dl_sch::lifting_set_index_for_size(lifting_size) != Some(lifting_set_index) {
        return Err(LdpcRateMatchError::InvalidLiftingSet {
            lifting_size,
            set_index: lifting_set_index,
        });
    }
    let maximum = expected_encoded_length(base_graph, lifting_size)?;
    let Some(tbs_lbrm) = tbs_lbrm_bits else {
        return Ok(maximum);
    };
    if code_block_count == 0 || tbs_lbrm == 0 {
        return Err(LdpcRateMatchError::InvalidTbsLbrm);
    }
    // N_ref = floor(TBS_LBRM / (C * R_LBRM)), R_LBRM=2/3.
    let numerator = tbs_lbrm
        .checked_mul(3)
        .ok_or(LdpcRateMatchError::ArithmeticOverflow)?;
    let denominator = code_block_count
        .checked_mul(2)
        .ok_or(LdpcRateMatchError::ArithmeticOverflow)?;
    let n_ref = numerator / denominator;
    if n_ref == 0 {
        return Err(LdpcRateMatchError::InvalidTbsLbrm);
    }
    Ok(maximum.min(n_ref))
}

/// Rate-match all codeblocks of one DL-SCH transport block and concatenate
/// their outputs in codeblock order as specified by TS 38.212 §5.5.
/// `tbs_lbrm_bits` is the TS 38.214-derived TBS_LBRM when LBRM is enabled.
pub fn rate_match_dl_sch_codeblocks(
    code_blocks: &[EncodedLdpcCodeBlock],
    total_coded_bits: usize,
    num_layers: u8,
    modulation_order: u8,
    redundancy_version: u8,
    scheduled_codeblocks: Option<&[bool]>,
    tbs_lbrm_bits: Option<usize>,
) -> Result<RateMatchedDlSchCodeword, LdpcRateMatchError> {
    let first = code_blocks
        .first()
        .ok_or(LdpcRateMatchError::InvalidCodeBlockCount)?;
    if code_blocks.iter().any(|block| {
        block.base_graph != first.base_graph
            || block.lifting_size != first.lifting_size
            || block.lifting_set_index != first.lifting_set_index
    }) {
        return Err(LdpcRateMatchError::InconsistentCodeBlocks);
    }
    let e_per_codeblock = allocate_dl_sch_codeblock_lengths(
        total_coded_bits,
        code_blocks.len(),
        num_layers,
        modulation_order,
        scheduled_codeblocks,
    )?;
    let mut n_cb_per_codeblock = Vec::with_capacity(code_blocks.len());
    let mut output = Vec::with_capacity(total_coded_bits);
    for (index, (code_block, &e)) in code_blocks.iter().zip(&e_per_codeblock).enumerate() {
        let n_cb = derive_dl_sch_n_cb(code_block, code_blocks.len(), tbs_lbrm_bits)?;
        n_cb_per_codeblock.push(n_cb);
        if e == 0 {
            continue;
        }
        let matched = rate_match_dl_sch_codeblock(
            code_block,
            e,
            modulation_order,
            redundancy_version,
            Some(n_cb),
        )?;
        debug_assert_eq!(matched.len(), e, "codeblock {index}");
        output.extend(matched);
    }
    debug_assert_eq!(output.len(), total_coded_bits);
    Ok(RateMatchedDlSchCodeword {
        bits: output,
        e_per_codeblock,
        n_cb_per_codeblock,
    })
}

fn expected_encoded_length(
    base_graph: LdpcBaseGraph,
    lifting_size: usize,
) -> Result<usize, LdpcRateMatchError> {
    let columns: usize = match base_graph {
        LdpcBaseGraph::Bg1 => 66,
        LdpcBaseGraph::Bg2 => 50,
    };
    columns
        .checked_mul(lifting_size)
        .ok_or(LdpcRateMatchError::ArithmeticOverflow)
}

fn validate_encoded_code_block(
    code_block: &EncodedLdpcCodeBlock,
) -> Result<usize, LdpcRateMatchError> {
    if super::dl_sch::lifting_set_index_for_size(code_block.lifting_size)
        != Some(code_block.lifting_set_index)
    {
        return Err(LdpcRateMatchError::InvalidLiftingSet {
            lifting_size: code_block.lifting_size,
            set_index: code_block.lifting_set_index,
        });
    }
    let expected = expected_encoded_length(code_block.base_graph, code_block.lifting_size)?;
    if code_block.bits.len() != expected {
        return Err(LdpcRateMatchError::InvalidEncodedLength {
            expected,
            actual: code_block.bits.len(),
        });
    }
    for (index, bit) in code_block.bits.iter().enumerate() {
        if let Some(value) = bit {
            if *value > 1 {
                return Err(LdpcRateMatchError::InvalidEncodedBit {
                    index,
                    value: *value,
                });
            }
        }
    }
    Ok(expected)
}

fn validate_modulation_order(modulation_order: u8) -> Result<(), LdpcRateMatchError> {
    if !matches!(modulation_order, 1 | 2 | 4 | 6 | 8 | 10) {
        return Err(LdpcRateMatchError::InvalidModulationOrder(modulation_order));
    }
    Ok(())
}

/// Rate-match one encoded DL-SCH code block using TS 38.212 V19.4.0
/// §5.4.2. The optional circular-buffer length is `Ncb`; omit it for the
/// unrestricted `Ncb=N` case. `output_length` is E for this code block, and
/// `modulation_order` is Qm for the scheduled modulation.
pub fn rate_match_dl_sch_codeblock(
    code_block: &EncodedLdpcCodeBlock,
    output_length: usize,
    modulation_order: u8,
    redundancy_version: u8,
    circular_buffer_length: Option<usize>,
) -> Result<Vec<u8>, LdpcRateMatchError> {
    let graph_denominator = match code_block.base_graph {
        LdpcBaseGraph::Bg1 => 66_usize,
        LdpcBaseGraph::Bg2 => 50_usize,
    };
    let z = code_block.lifting_size;
    let expected = validate_encoded_code_block(code_block)?;
    if redundancy_version > 3 {
        return Err(LdpcRateMatchError::InvalidRedundancyVersion(
            redundancy_version,
        ));
    }
    validate_modulation_order(modulation_order)?;
    if output_length == 0 || output_length % usize::from(modulation_order) != 0 {
        return Err(LdpcRateMatchError::InvalidOutputLength(output_length));
    }
    let n_cb = circular_buffer_length.unwrap_or(expected);
    if n_cb == 0 || n_cb > expected {
        return Err(LdpcRateMatchError::InvalidCircularBufferLength {
            maximum: expected,
            actual: n_cb,
        });
    }

    // TS 38.212 Table 5.4.2.1-2. The coefficient is applied to Ncb/(66Zc)
    // for BG1 or Ncb/(50Zc) for BG2, then multiplied by Zc.
    let rv_numerator = match (code_block.base_graph, redundancy_version) {
        (_, 0) => 0,
        (LdpcBaseGraph::Bg1, 1) => 17,
        (LdpcBaseGraph::Bg1, 2) => 33,
        (LdpcBaseGraph::Bg1, 3) => 56,
        (LdpcBaseGraph::Bg2, 1) => 13,
        (LdpcBaseGraph::Bg2, 2) => 25,
        (LdpcBaseGraph::Bg2, 3) => 43,
        (_, _) => unreachable!(),
    };
    let k0 = if rv_numerator == 0 {
        0
    } else {
        (rv_numerator * n_cb / (graph_denominator * z)) * z
    };

    if !code_block.bits[..n_cb].iter().any(Option::is_some) {
        return Err(LdpcRateMatchError::NoSelectableBits);
    }
    let mut selected = Vec::with_capacity(output_length);
    let mut circular_index = k0 % n_cb;
    while selected.len() < output_length {
        if let Some(bit) = code_block.bits[circular_index] {
            selected.push(bit);
        }
        circular_index += 1;
        if circular_index == n_cb {
            circular_index = 0;
        }
    }

    // Bit interleaving: f[i + j Qm] = e[i E/Qm + j].
    let qm = usize::from(modulation_order);
    let columns = output_length / qm;
    let mut interleaved = vec![0_u8; output_length];
    for j in 0..columns {
        for i in 0..qm {
            interleaved[i + j * qm] = selected[i * columns + j];
        }
    }
    Ok(interleaved)
}

/// Reverse DL-SCH circular-buffer selection and Qm interleaving for one code
/// block as specified by TS 38.212 §5.4.2. Soft values are summed where rate
/// matching repeats a coded bit. Filler locations are returned as explicit
/// known-zero constraints; the first 2Zc punctured positions have zero LLR.
pub fn recover_dl_sch_codeblock_llr(
    base_graph: LdpcBaseGraph,
    lifting_size: usize,
    lifting_set_index: usize,
    filler_bits: usize,
    rate_matched_llr: &[f64],
    modulation_order: u8,
    redundancy_version: u8,
    circular_buffer_length: usize,
) -> Result<RateRecoveredDlSchCodeBlock, LdpcRateMatchError> {
    if super::dl_sch::lifting_set_index_for_size(lifting_size) != Some(lifting_set_index) {
        return Err(LdpcRateMatchError::InvalidLiftingSet {
            lifting_size,
            set_index: lifting_set_index,
        });
    }
    if redundancy_version > 3 {
        return Err(LdpcRateMatchError::InvalidRedundancyVersion(
            redundancy_version,
        ));
    }
    validate_modulation_order(modulation_order)?;
    if rate_matched_llr.is_empty()
        || rate_matched_llr.len() > 1 << 17
        || rate_matched_llr.len() % usize::from(modulation_order) != 0
    {
        return Err(LdpcRateMatchError::InvalidRateMatchedLlr(
            rate_matched_llr.len(),
        ));
    }
    for (index, value) in rate_matched_llr.iter().enumerate() {
        if !value.is_finite() {
            return Err(LdpcRateMatchError::NonFiniteRateMatchedLlr { index });
        }
    }

    let (graph_denominator, systematic_columns, output_columns) = match base_graph {
        LdpcBaseGraph::Bg1 => (66usize, 22usize, 66usize),
        LdpcBaseGraph::Bg2 => (50usize, 10usize, 50usize),
    };
    let output_length = graph_denominator
        .checked_mul(lifting_size)
        .ok_or(LdpcRateMatchError::ArithmeticOverflow)?;
    if circular_buffer_length == 0 || circular_buffer_length > output_length {
        return Err(LdpcRateMatchError::InvalidCircularBufferLength {
            maximum: output_length,
            actual: circular_buffer_length,
        });
    }
    let punctured = 2usize
        .checked_mul(lifting_size)
        .ok_or(LdpcRateMatchError::ArithmeticOverflow)?;
    let systematic_after_puncture = (systematic_columns - 2)
        .checked_mul(lifting_size)
        .ok_or(LdpcRateMatchError::ArithmeticOverflow)?;
    if filler_bits > systematic_after_puncture {
        return Err(LdpcRateMatchError::InvalidFillerBitCount {
            maximum: systematic_after_puncture,
            actual: filler_bits,
        });
    }

    let full_columns = output_columns + 2;
    let full_length = full_columns
        .checked_mul(lifting_size)
        .ok_or(LdpcRateMatchError::ArithmeticOverflow)?;
    let mut llr = vec![0.0; full_length];
    let mut known_zero = vec![false; full_length];
    let filler_start = punctured + systematic_after_puncture - filler_bits;
    for index in 0..filler_bits {
        known_zero[filler_start + index] = true;
    }

    // Invert f[i + j*Qm] = e[i*E/Qm + j].
    let qm = usize::from(modulation_order);
    let columns = rate_matched_llr.len() / qm;
    let mut selected = vec![0.0; rate_matched_llr.len()];
    for j in 0..columns {
        for i in 0..qm {
            selected[i * columns + j] = rate_matched_llr[i + j * qm];
        }
    }

    let rv_numerator = match (base_graph, redundancy_version) {
        (_, 0) => 0usize,
        (LdpcBaseGraph::Bg1, 1) => 17,
        (LdpcBaseGraph::Bg1, 2) => 33,
        (LdpcBaseGraph::Bg1, 3) => 56,
        (LdpcBaseGraph::Bg2, 1) => 13,
        (LdpcBaseGraph::Bg2, 2) => 25,
        (LdpcBaseGraph::Bg2, 3) => 43,
        (_, _) => unreachable!(),
    };
    let k0 = if rv_numerator == 0 {
        0
    } else {
        (rv_numerator * circular_buffer_length / output_length) * lifting_size
    };
    let mut circular_index = k0 % circular_buffer_length;
    let mut recovered = 0usize;
    let mut selectable = 0usize;
    for index in 0..circular_buffer_length {
        let full_index = punctured + index;
        if full_index >= known_zero.len() || !known_zero[full_index] {
            selectable += 1;
        }
    }
    if selectable == 0 {
        return Err(LdpcRateMatchError::NoSelectableBits);
    }
    while recovered < selected.len() {
        let full_index = punctured + circular_index;
        if !known_zero[full_index] {
            llr[full_index] += selected[recovered];
            if !llr[full_index].is_finite() {
                return Err(LdpcRateMatchError::NonFiniteRecoveredLlr { index: full_index });
            }
            recovered += 1;
        }
        circular_index += 1;
        if circular_index == circular_buffer_length {
            circular_index = 0;
        }
    }

    Ok(RateRecoveredDlSchCodeBlock {
        base_graph,
        lifting_size,
        lifting_set_index,
        llr,
        known_zero,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packed_hex(bits: &[u8]) -> String {
        let mut packed = vec![0_u8; bits.len().div_ceil(8)];
        for (index, bit) in bits.iter().enumerate() {
            if *bit == 1 {
                packed[index / 8] |= 1 << (7 - index % 8);
            }
        }
        packed.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn synthetic(base_graph: LdpcBaseGraph, lifting_size: usize) -> EncodedLdpcCodeBlock {
        let columns = match base_graph {
            LdpcBaseGraph::Bg1 => 66,
            LdpcBaseGraph::Bg2 => 50,
        };
        EncodedLdpcCodeBlock {
            base_graph,
            lifting_size,
            lifting_set_index: 0,
            bits: (0..columns * lifting_size)
                .map(|index| Some((index % 2) as u8))
                .collect(),
        }
    }

    #[test]
    fn distributes_g_across_codeblocks_and_honors_cbgt_mask_order() {
        assert_eq!(
            allocate_dl_sch_codeblock_lengths(1040, 3, 2, 4, None).unwrap(),
            vec![344, 344, 352]
        );
        assert_eq!(
            allocate_dl_sch_codeblock_lengths(1048, 3, 1, 8, Some(&[true, false, true])).unwrap(),
            vec![520, 0, 528]
        );
    }

    #[test]
    fn derives_bounded_n_cb_from_tbs_lbrm_and_codeblock_count() {
        let code_block = synthetic(LdpcBaseGraph::Bg2, 2);
        assert_eq!(derive_dl_sch_n_cb(&code_block, 2, None).unwrap(), 100);
        assert_eq!(derive_dl_sch_n_cb(&code_block, 2, Some(40)).unwrap(), 30);
        assert_eq!(derive_dl_sch_n_cb(&code_block, 1, Some(1)).unwrap(), 1);
        assert!(matches!(
            derive_dl_sch_n_cb(&code_block, 0, Some(40)),
            Err(LdpcRateMatchError::InvalidTbsLbrm)
        ));
    }

    #[test]
    fn rate_matches_and_concatenates_all_codeblocks_in_order() {
        let blocks = [
            synthetic(LdpcBaseGraph::Bg2, 2),
            synthetic(LdpcBaseGraph::Bg2, 2),
        ];
        let codeword = rate_match_dl_sch_codeblocks(&blocks, 160, 2, 4, 3, None, Some(40)).unwrap();
        assert_eq!(codeword.e_per_codeblock, vec![80, 80]);
        assert_eq!(codeword.n_cb_per_codeblock, vec![30, 30]);
        assert_eq!(codeword.bits.len(), 160);
        let first = rate_match_dl_sch_codeblock(&blocks[0], 80, 4, 3, Some(30)).unwrap();
        let second = rate_match_dl_sch_codeblock(&blocks[1], 80, 4, 3, Some(30)).unwrap();
        assert_eq!(&codeword.bits[..80], first);
        assert_eq!(&codeword.bits[80..], second);
    }

    #[test]
    fn interleaves_bits_for_qpsk_and_skips_null_filler_positions() {
        let mut code_block = synthetic(LdpcBaseGraph::Bg2, 2);
        code_block.bits[0] = None;
        code_block.bits[3] = None;
        let output = rate_match_dl_sch_codeblock(&code_block, 16, 4, 0, None).unwrap();
        let selected = [1, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1];
        let expected = [
            selected[0],
            selected[4],
            selected[8],
            selected[12],
            selected[1],
            selected[5],
            selected[9],
            selected[13],
            selected[2],
            selected[6],
            selected[10],
            selected[14],
            selected[3],
            selected[7],
            selected[11],
            selected[15],
        ];
        assert_eq!(output, expected);
    }

    #[test]
    fn redundancy_versions_use_graph_specific_starting_positions() {
        for base_graph in [LdpcBaseGraph::Bg1, LdpcBaseGraph::Bg2] {
            let code_block = synthetic(base_graph, 2);
            let denominator = match base_graph {
                LdpcBaseGraph::Bg1 => 66,
                LdpcBaseGraph::Bg2 => 50,
            };
            let numerators = match base_graph {
                LdpcBaseGraph::Bg1 => [0, 17, 33, 56],
                LdpcBaseGraph::Bg2 => [0, 13, 25, 43],
            };
            for (rv, numerator) in numerators.into_iter().enumerate() {
                let expected_k0 = numerator * code_block.bits.len() / (denominator * 2) * 2;
                let selected = (0..8)
                    .map(|offset| Some(((expected_k0 + offset) % 2) as u8).unwrap())
                    .collect::<Vec<_>>();
                let expected = [
                    selected[0],
                    selected[4],
                    selected[1],
                    selected[5],
                    selected[2],
                    selected[6],
                    selected[3],
                    selected[7],
                ];
                let actual =
                    rate_match_dl_sch_codeblock(&code_block, 8, 2, rv as u8, None).unwrap();
                assert_eq!(actual, expected, "graph={base_graph:?}, rv={rv}");
            }
        }
    }

    #[test]
    fn bg1_encoded_block_matches_independent_dense_rate_match_vector() {
        let bits = (0..44)
            .map(|index| (index < 30).then_some(((index * 17 + index / 3) % 2) as u8))
            .collect();
        let input = super::super::dl_sch::DlSchCodeBlock {
            base_graph: LdpcBaseGraph::Bg1,
            lifting_size: 2,
            lifting_set_index: 0,
            index: 0,
            code_block_count: 1,
            bits,
            filler_bits: 14,
        };
        let encoded = super::super::ldpc::encode_dl_sch_codeblock(&input).unwrap();
        let output = rate_match_dl_sch_codeblock(&encoded, 24, 4, 2, None).unwrap();
        // Dense lifted-matrix elimination followed by the Table 5.4.2.1-2
        // RV=2 selection and §5.4.2.2 interleaving yields these bits.
        assert_eq!(packed_hex(&output), "488bd3");
    }

    #[test]
    fn bounded_buffer_skips_nulls_and_repeats_selected_bits() {
        let mut code_block = synthetic(LdpcBaseGraph::Bg1, 2);
        code_block.bits[8..12].fill(None);
        let output = rate_match_dl_sch_codeblock(&code_block, 24, 2, 1, Some(12)).unwrap();
        assert_eq!(output.len(), 24);
        assert!(output.iter().all(|bit| *bit <= 1));
        assert!(output.windows(2).any(|pair| pair[0] == pair[1]));
    }

    #[test]
    fn rejects_invalid_rate_matching_parameters() {
        let code_block = synthetic(LdpcBaseGraph::Bg2, 2);
        assert_eq!(
            rate_match_dl_sch_codeblock(&code_block, 8, 2, 4, None),
            Err(LdpcRateMatchError::InvalidRedundancyVersion(4))
        );
        assert_eq!(
            rate_match_dl_sch_codeblock(&code_block, 7, 2, 0, None),
            Err(LdpcRateMatchError::InvalidOutputLength(7))
        );
        assert_eq!(
            rate_match_dl_sch_codeblock(&code_block, 8, 3, 0, None),
            Err(LdpcRateMatchError::InvalidModulationOrder(3))
        );
        assert!(matches!(
            rate_match_dl_sch_codeblock(&code_block, 8, 2, 0, Some(101)),
            Err(LdpcRateMatchError::InvalidCircularBufferLength { .. })
        ));
        let mut invalid_lifting_set = code_block.clone();
        invalid_lifting_set.lifting_set_index = 1;
        assert!(matches!(
            rate_match_dl_sch_codeblock(&invalid_lifting_set, 8, 2, 0, None),
            Err(LdpcRateMatchError::InvalidLiftingSet { .. })
        ));
        let mut invalid_bit = code_block;
        invalid_bit.bits[0] = Some(2);
        assert_eq!(
            rate_match_dl_sch_codeblock(&invalid_bit, 8, 2, 0, None),
            Err(LdpcRateMatchError::InvalidEncodedBit { index: 0, value: 2 })
        );
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
