//! From-scratch normalized min-sum decoding for NR LDPC code blocks.
//!
//! The Tanner graph comes from the same TS 38.212 base-graph tables used by
//! the encoder. Normalized min-sum is an implementation choice; iteration
//! count, normalization, and finite LLR clipping are explicit caller inputs.

use super::crc::{crc16_parity, crc24a_parity, crc24b_parity};
use super::dl_sch::LdpcBaseGraph;
use super::ldpc_bg1_table::BG1_ENTRIES;
use super::ldpc_bg2_table::BG2_ENTRIES;
use super::ldpc_rate_match::RateRecoveredDlSchCodeBlock;

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NormalizedMinSumConfig {
    pub max_iterations: u16,
    /// Check-node output multiplier in `(0, 1]`.
    pub normalization: f64,
    /// Finite saturation level used for channel and message LLRs.
    pub llr_clip: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum LdpcDecodeError {
    InvalidConfiguration,
    InvalidLlrLength { expected: usize, actual: usize },
    InvalidKnownZeroLength { expected: usize, actual: usize },
    NonFiniteLlr { index: usize },
    InvalidKnownZeroPosition { index: usize },
    InvalidBaseGraphStructure,
    ArithmeticOverflow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedLdpcCodeBlock {
    pub base_graph: LdpcBaseGraph,
    pub lifting_size: usize,
    pub lifting_set_index: usize,
    /// Hard decisions in full base-graph variable-node order.
    pub codeword_bits: Vec<u8>,
    /// First K systematic bits, including known-zero filler locations.
    pub systematic_bits: Vec<u8>,
    pub iterations_used: u16,
    pub syndrome_weight: usize,
    pub converged: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum DlSchDecodeError {
    EmptyCodeBlockSet,
    InvalidTransportBlockSize(usize),
    FillerMetadataLength {
        expected: usize,
        actual: usize,
    },
    InvalidFillerCount {
        block: usize,
        filler_bits: usize,
        systematic_bits: usize,
    },
    InvalidFillerLayout {
        block: usize,
        bit: usize,
    },
    InconsistentCodeBlocks,
    InvalidReassembledLength {
        expected: usize,
        actual: usize,
    },
    Ldpc(LdpcDecodeError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedDlSchTransportBlock {
    pub transport_block_bits: Vec<u8>,
    pub code_blocks: Vec<DecodedLdpcCodeBlock>,
    /// `None` for an unsegmented transport block; otherwise one result per block.
    pub code_block_crc24b_valid: Vec<Option<bool>>,
    pub transport_block_crc_valid: bool,
}

impl DecodedDlSchTransportBlock {
    pub fn all_checks_pass(&self) -> bool {
        self.code_blocks.iter().all(|block| block.converged)
            && self
                .code_block_crc24b_valid
                .iter()
                .all(|valid| valid.unwrap_or(true))
            && self.transport_block_crc_valid
    }
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct TannerEdge {
    variable: usize,
}

/// Decode one rate-recovered DL-SCH code block with normalized min-sum.
/// Positive LLR favors bit zero. Filler constraints are enforced as clipped
/// known-zero inputs; punctured columns enter with zero-information LLRs.
pub fn decode_dl_sch_codeblock_min_sum(
    recovered: &RateRecoveredDlSchCodeBlock,
    config: NormalizedMinSumConfig,
) -> Result<DecodedLdpcCodeBlock, LdpcDecodeError> {
    if config.max_iterations == 0
        || !config.normalization.is_finite()
        || config.normalization <= 0.0
        || config.normalization > 1.0
        || !config.llr_clip.is_finite()
        || config.llr_clip <= 0.0
    {
        return Err(LdpcDecodeError::InvalidConfiguration);
    }
    let (rows, columns, systematic_columns, entries) = match recovered.base_graph {
        LdpcBaseGraph::Bg1 => (46usize, 68usize, 22usize, &BG1_ENTRIES[..]),
        LdpcBaseGraph::Bg2 => (42usize, 52usize, 10usize, &BG2_ENTRIES[..]),
    };
    let z = recovered.lifting_size;
    if super::dl_sch::lifting_set_index_for_size(z) != Some(recovered.lifting_set_index) {
        return Err(LdpcDecodeError::InvalidBaseGraphStructure);
    }
    let variable_count = columns
        .checked_mul(z)
        .ok_or(LdpcDecodeError::ArithmeticOverflow)?;
    let check_count = rows
        .checked_mul(z)
        .ok_or(LdpcDecodeError::ArithmeticOverflow)?;
    if recovered.llr.len() != variable_count {
        return Err(LdpcDecodeError::InvalidLlrLength {
            expected: variable_count,
            actual: recovered.llr.len(),
        });
    }
    if recovered.known_zero.len() != variable_count {
        return Err(LdpcDecodeError::InvalidKnownZeroLength {
            expected: variable_count,
            actual: recovered.known_zero.len(),
        });
    }
    for (index, &llr) in recovered.llr.iter().enumerate() {
        if !llr.is_finite() {
            return Err(LdpcDecodeError::NonFiniteLlr { index });
        }
        if recovered.known_zero[index] {
            let punctured_end = 2 * z;
            let systematic_end = systematic_columns * z;
            if index < punctured_end || index >= systematic_end {
                return Err(LdpcDecodeError::InvalidKnownZeroPosition { index });
            }
        }
    }

    let edge_count = entries
        .len()
        .checked_mul(z)
        .ok_or(LdpcDecodeError::ArithmeticOverflow)?;
    let mut edges = Vec::with_capacity(edge_count);
    let mut check_edges = vec![Vec::new(); check_count];
    let mut variable_edges = vec![Vec::new(); variable_count];
    for entry in entries {
        let row = usize::from(entry.row);
        let column = usize::from(entry.column);
        if row >= rows || column >= columns {
            return Err(LdpcDecodeError::InvalidBaseGraphStructure);
        }
        let shift = usize::from(entry.shifts[recovered.lifting_set_index]) % z;
        for check_in_row in 0..z {
            let check = row * z + check_in_row;
            let variable = column * z + (check_in_row + shift) % z;
            let edge_index = edges.len();
            edges.push(TannerEdge { variable });
            check_edges[check].push(edge_index);
            variable_edges[variable].push(edge_index);
        }
    }
    if edges.len() != edge_count
        || check_edges.iter().any(Vec::is_empty)
        || variable_edges.iter().any(Vec::is_empty)
    {
        return Err(LdpcDecodeError::InvalidBaseGraphStructure);
    }

    let channel = recovered
        .llr
        .iter()
        .zip(&recovered.known_zero)
        .map(|(&value, &known_zero)| {
            if known_zero {
                config.llr_clip
            } else {
                clip(value, config.llr_clip)
            }
        })
        .collect::<Vec<_>>();
    let mut variable_to_check = edges
        .iter()
        .map(|edge| channel[edge.variable])
        .collect::<Vec<_>>();
    let mut check_to_variable = vec![0.0; edges.len()];
    let mut beliefs = vec![0.0; variable_count];
    let mut hard_bits = vec![0_u8; variable_count];
    let mut syndrome_weight = check_count;
    let mut iterations_used = 0;

    for iteration in 1..=config.max_iterations {
        for edge_indices in &check_edges {
            let mut sign_product = 1.0;
            let mut minimum = f64::INFINITY;
            let mut second_minimum = f64::INFINITY;
            for &edge_index in edge_indices {
                let value = variable_to_check[edge_index];
                if value.is_sign_negative() {
                    sign_product = -sign_product;
                }
                let magnitude = value.abs();
                if magnitude < minimum {
                    second_minimum = minimum;
                    minimum = magnitude;
                } else if magnitude < second_minimum {
                    second_minimum = magnitude;
                }
            }
            for &edge_index in edge_indices {
                let incoming = variable_to_check[edge_index];
                let outgoing_sign = if incoming.is_sign_negative() {
                    -sign_product
                } else {
                    sign_product
                };
                let outgoing_magnitude = if incoming.abs() == minimum {
                    second_minimum
                } else {
                    minimum
                };
                check_to_variable[edge_index] = clip(
                    outgoing_sign * config.normalization * outgoing_magnitude,
                    config.llr_clip,
                );
            }
        }

        beliefs.copy_from_slice(&channel);
        for (edge_index, edge) in edges.iter().enumerate() {
            beliefs[edge.variable] = clip(
                beliefs[edge.variable] + check_to_variable[edge_index],
                config.llr_clip,
            );
        }
        for (index, belief) in beliefs.iter().enumerate() {
            hard_bits[index] = u8::from(*belief < 0.0 && !recovered.known_zero[index]);
        }
        syndrome_weight = 0;
        for edge_indices in &check_edges {
            let parity = edge_indices
                .iter()
                .fold(0_u8, |sum, &edge| sum ^ hard_bits[edges[edge].variable]);
            syndrome_weight += usize::from(parity != 0);
        }
        iterations_used = iteration;
        if syndrome_weight == 0 {
            break;
        }
        for (edge_index, edge) in edges.iter().enumerate() {
            variable_to_check[edge_index] = if recovered.known_zero[edge.variable] {
                config.llr_clip
            } else {
                clip(
                    beliefs[edge.variable] - check_to_variable[edge_index],
                    config.llr_clip,
                )
            };
        }
    }

    let systematic_len = systematic_columns * z;
    Ok(DecodedLdpcCodeBlock {
        base_graph: recovered.base_graph,
        lifting_size: z,
        lifting_set_index: recovered.lifting_set_index,
        codeword_bits: hard_bits[..variable_count].to_vec(),
        systematic_bits: hard_bits[..systematic_len].to_vec(),
        iterations_used,
        syndrome_weight,
        converged: syndrome_weight == 0,
    })
}

/// Decode, validate, and reassemble one DL-SCH transport block from its
/// rate-recovered code blocks. Segmentation metadata is explicit so this
/// receive path does not infer or fabricate TBS/filler values.
pub fn decode_dl_sch_transport_block_min_sum(
    recovered_blocks: &[RateRecoveredDlSchCodeBlock],
    filler_bits_per_block: &[usize],
    transport_block_size_bits: usize,
    config: NormalizedMinSumConfig,
) -> Result<DecodedDlSchTransportBlock, DlSchDecodeError> {
    if recovered_blocks.is_empty() {
        return Err(DlSchDecodeError::EmptyCodeBlockSet);
    }
    if transport_block_size_bits == 0 {
        return Err(DlSchDecodeError::InvalidTransportBlockSize(
            transport_block_size_bits,
        ));
    }
    if filler_bits_per_block.len() != recovered_blocks.len() {
        return Err(DlSchDecodeError::FillerMetadataLength {
            expected: recovered_blocks.len(),
            actual: filler_bits_per_block.len(),
        });
    }
    let first = &recovered_blocks[0];
    if recovered_blocks.iter().any(|block| {
        block.base_graph != first.base_graph
            || block.lifting_size != first.lifting_size
            || block.lifting_set_index != first.lifting_set_index
    }) {
        return Err(DlSchDecodeError::InconsistentCodeBlocks);
    }

    let code_block_count = recovered_blocks.len();
    let mut decoded_blocks = Vec::with_capacity(code_block_count);
    let mut code_block_crc24b_valid = Vec::with_capacity(code_block_count);
    let mut reassembled_with_tb_crc = Vec::new();
    let mut systematic_length = None;
    for (block_index, (recovered, &filler_bits)) in recovered_blocks
        .iter()
        .zip(filler_bits_per_block)
        .enumerate()
    {
        let decoded =
            decode_dl_sch_codeblock_min_sum(recovered, config).map_err(DlSchDecodeError::Ldpc)?;
        let k = decoded.systematic_bits.len();
        if systematic_length
            .replace(k)
            .is_some_and(|previous| previous != k)
        {
            return Err(DlSchDecodeError::InconsistentCodeBlocks);
        }
        if filler_bits > k {
            return Err(DlSchDecodeError::InvalidFillerCount {
                block: block_index,
                filler_bits,
                systematic_bits: k,
            });
        }
        let filler_start = k - filler_bits;
        for bit_index in 0..k {
            if recovered.known_zero[bit_index] != (bit_index >= filler_start) {
                return Err(DlSchDecodeError::InvalidFillerLayout {
                    block: block_index,
                    bit: bit_index,
                });
            }
        }
        let valid_systematic = &decoded.systematic_bits[..filler_start];
        if code_block_count == 1 {
            reassembled_with_tb_crc.extend_from_slice(valid_systematic);
            code_block_crc24b_valid.push(None);
        } else {
            if valid_systematic.len() < 24 {
                return Err(DlSchDecodeError::InvalidFillerCount {
                    block: block_index,
                    filler_bits,
                    systematic_bits: k,
                });
            }
            let segment_payload_len = valid_systematic.len() - 24;
            let cb_crc_valid = crc24b_parity(valid_systematic) == Ok([0; 24]);
            code_block_crc24b_valid.push(Some(cb_crc_valid));
            reassembled_with_tb_crc.extend_from_slice(&valid_systematic[..segment_payload_len]);
        }
        decoded_blocks.push(decoded);
    }

    let tb_crc_bits = if transport_block_size_bits > 3824 {
        24
    } else {
        16
    };
    let expected_reassembled = transport_block_size_bits.checked_add(tb_crc_bits).ok_or(
        DlSchDecodeError::InvalidTransportBlockSize(transport_block_size_bits),
    )?;
    if reassembled_with_tb_crc.len() != expected_reassembled {
        return Err(DlSchDecodeError::InvalidReassembledLength {
            expected: expected_reassembled,
            actual: reassembled_with_tb_crc.len(),
        });
    }
    let transport_block_crc_valid = if tb_crc_bits == 24 {
        crc24a_parity(&reassembled_with_tb_crc) == Ok([0; 24])
    } else {
        crc16_parity(&reassembled_with_tb_crc) == Ok([0; 16])
    };

    Ok(DecodedDlSchTransportBlock {
        transport_block_bits: reassembled_with_tb_crc[..transport_block_size_bits].to_vec(),
        code_blocks: decoded_blocks,
        code_block_crc24b_valid,
        transport_block_crc_valid,
    })
}

fn clip(value: f64, limit: f64) -> f64 {
    value.clamp(-limit, limit)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
