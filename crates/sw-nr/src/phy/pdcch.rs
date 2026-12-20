//! PDCCH codeword scrambling and modulation (TS 38.211 §7.3.2).

use super::dci::PdcchAggregationLevel;
use super::gold::{gold_sequence, GoldSequenceError};
use super::Complex64;
use crate::coreset::n48_coreset_zero;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdcchDmrsError {
    NumerologyOutOfRange(u8),
    SlotOutOfRange { numerology: u8, slot: u16 },
    SymbolOutOfRange(u8),
    ResourceBlockCountOutOfRange(u16),
    WrongSequenceLength { expected: usize, actual: usize },
    ResourceBlockOutOfRange(u16),
    ResourceBlocksNotStrictlyIncreasing,
    Gold(GoldSequenceError),
}

/// A PDCCH DM-RS resource element within a CORESET, with subcarrier zero at
/// the lowest-frequency subcarrier of its lowest-numbered RB.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdcchDmrsRe {
    pub resource_block: u16,
    pub subcarrier_offset: u8,
    pub coreset_subcarrier: u16,
    pub value: Complex64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdcchMappingError {
    InvalidPhysicalCellId(u16),
    InvalidCoresetZeroIndex(u8),
    InvalidCoresetShape,
    UnsupportedType0AggregationLevel,
    InvalidCandidateIndex { index: u8, candidate_count: u8 },
    InvalidCommonSearchSpaceCceCount(u16),
    WrongDataSymbolCount { expected: usize, actual: usize },
    SymbolOutsideSlot { first_symbol: u8, duration: u8 },
    Dmrs(PdcchDmrsError),
}

/// Resolve the CCE indices of one configured common-search-space PDCCH
/// candidate. For CSS, the UE-specific hashing and carrier-indicator terms
/// are zero. Candidate `m` starts at
/// `L * (floor(m * N_CCE / (L * M)) mod floor(N_CCE / L))`, where `M` is the
/// configured candidate count, as specified by TS 38.213 V19.5.0 §10.1.
/// `candidate_count` comes from the applicable search-space configuration.
pub fn common_search_space_candidate_cces(
    n_cce: u16,
    aggregation_level: PdcchAggregationLevel,
    candidate_count: u8,
    candidate_index: u8,
) -> Result<Vec<u8>, PdcchMappingError> {
    if n_cce == 0 || n_cce > u16::from(u8::MAX) {
        return Err(PdcchMappingError::InvalidCommonSearchSpaceCceCount(n_cce));
    }
    if candidate_count == 0 || candidate_index >= candidate_count {
        return Err(PdcchMappingError::InvalidCandidateIndex {
            index: candidate_index,
            candidate_count,
        });
    }
    let aggregation = u16::from(aggregation_level.cces());
    let candidate_groups = n_cce / aggregation;
    if candidate_groups == 0 {
        return Err(PdcchMappingError::InvalidCommonSearchSpaceCceCount(n_cce));
    }
    let candidate_group = (u32::from(candidate_index) * u32::from(n_cce)
        / (u32::from(aggregation) * u32::from(candidate_count))) as u16;
    let first_cce = aggregation * (candidate_group % candidate_groups);
    Ok((first_cce..first_cce + aggregation)
        .map(|cce| cce as u8)
        .collect())
}

/// Number of configured Type0 SI-RNTI candidates at one aggregation level,
/// bounded by the available CORESET#0 CCE groups.
pub fn n48_type0_pdcch_candidate_count(
    coreset_zero_index: u8,
    aggregation_level: PdcchAggregationLevel,
) -> Result<u8, PdcchMappingError> {
    let coreset = n48_coreset_zero(coreset_zero_index).ok_or(
        PdcchMappingError::InvalidCoresetZeroIndex(coreset_zero_index),
    )?;
    let n_regs = u16::from(coreset.resource_blocks) * u16::from(coreset.duration_symbols);
    if n_regs % 6 != 0 {
        return Err(PdcchMappingError::InvalidCoresetShape);
    }
    let n_cce = n_regs / 6;
    let aggregation = u16::from(aggregation_level.cces());
    let table_candidates = match aggregation_level {
        PdcchAggregationLevel::Four => 4,
        PdcchAggregationLevel::Eight => 2,
        PdcchAggregationLevel::Sixteen => 1,
        PdcchAggregationLevel::One | PdcchAggregationLevel::Two => {
            return Err(PdcchMappingError::UnsupportedType0AggregationLevel);
        }
    };
    Ok(table_candidates.min((n_cce / aggregation).min(u16::from(u8::MAX)) as u8))
}

/// Candidate CCE and REG selection plus the PDCCH/DM-RS symbols placed in a
/// local CORESET#0 grid. Grid storage is symbol-major, then RB-major, with 12
/// subcarriers per RB; all channel symbols are unscaled pending power control.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdcchCoresetGrid {
    pub resource_blocks: u8,
    pub first_symbol: u8,
    pub duration_symbols: u8,
    pub cces: Vec<u8>,
    pub regs: Vec<u16>,
    pub subcarriers: Vec<Complex64>,
}

impl PdcchCoresetGrid {
    pub fn at(&self, symbol_offset: u8, resource_block: u8, subcarrier: u8) -> Option<Complex64> {
        if symbol_offset >= self.duration_symbols
            || resource_block >= self.resource_blocks
            || subcarrier >= 12
        {
            return None;
        }
        let index = (usize::from(symbol_offset) * usize::from(self.resource_blocks)
            + usize::from(resource_block))
            * 12
            + usize::from(subcarrier);
        Some(self.subcarriers[index])
    }
}

/// Derive and map a SI-RNTI Type0 candidate for the selected n48 CORESET#0.
///
/// Candidate aggregation levels/counts are from TS 38.213 V19.5.0 Table
/// 10.1-1 (AL4: 4, AL8: 2, AL16: 1), bounded by available CCE groups. CSS
/// candidates use the CSS placement equation with zero hashing and the
/// configured candidate count. CORESET#0 uses the interleaved CCE-to-REG
/// mapping in TS 38.211 §7.3.2.2 (REG bundle 6, R=2, shift index equal to the
/// physical cell ID); data REs and DM-RS use the frequency-first resource
/// ordering in §§7.3.2.5 and 7.4.1.3.2.
pub fn map_n48_type0_pdcch_candidate(
    coreset_zero_index: u8,
    physical_cell_id: u16,
    slot: u16,
    first_symbol: u8,
    aggregation_level: PdcchAggregationLevel,
    candidate_index: u8,
    pdcch_symbols: &[Complex64],
) -> Result<PdcchCoresetGrid, PdcchMappingError> {
    let candidate_count = n48_type0_pdcch_candidate_count(coreset_zero_index, aggregation_level)?;
    map_n48_common_search_space_pdcch_candidate(
        coreset_zero_index,
        physical_cell_id,
        slot,
        first_symbol,
        aggregation_level,
        candidate_count,
        candidate_index,
        pdcch_symbols,
    )
}

/// Map one configured common-search-space candidate on the selected n48
/// CORESET#0. `candidate_count` must come from the applicable SearchSpace
/// configuration. This supports Type 1 RA-RNTI CSS placement, but does not
/// derive its monitoring occasion or SearchSpace fields from SIB1.
pub fn map_n48_common_search_space_pdcch_candidate(
    coreset_zero_index: u8,
    physical_cell_id: u16,
    slot: u16,
    first_symbol: u8,
    aggregation_level: PdcchAggregationLevel,
    candidate_count: u8,
    candidate_index: u8,
    pdcch_symbols: &[Complex64],
) -> Result<PdcchCoresetGrid, PdcchMappingError> {
    if physical_cell_id > 1007 {
        return Err(PdcchMappingError::InvalidPhysicalCellId(physical_cell_id));
    }
    let coreset = n48_coreset_zero(coreset_zero_index).ok_or(
        PdcchMappingError::InvalidCoresetZeroIndex(coreset_zero_index),
    )?;
    let n_rb = u16::from(coreset.resource_blocks);
    let duration = u16::from(coreset.duration_symbols);
    if n_rb == 0
        || duration == 0
        || first_symbol
            .checked_add(coreset.duration_symbols)
            .is_none_or(|end| end > 14)
    {
        return Err(PdcchMappingError::SymbolOutsideSlot {
            first_symbol,
            duration: coreset.duration_symbols,
        });
    }
    let n_regs = n_rb * duration;
    if n_regs % 6 != 0 {
        return Err(PdcchMappingError::InvalidCoresetShape);
    }
    let n_cce = n_regs / 6;
    if n_cce % 2 != 0 {
        return Err(PdcchMappingError::InvalidCoresetShape);
    }
    let aggregation = u16::from(aggregation_level.cces());
    if candidate_index >= candidate_count {
        return Err(PdcchMappingError::InvalidCandidateIndex {
            index: candidate_index,
            candidate_count,
        });
    }
    let expected_symbols = aggregation_level.coded_bits() / 2;
    if pdcch_symbols.len() != expected_symbols {
        return Err(PdcchMappingError::WrongDataSymbolCount {
            expected: expected_symbols,
            actual: pdcch_symbols.len(),
        });
    }

    // TS 38.211 §7.3.2.2 interleaver: x=cR+r and
    // f(x)=(rC+c+n_shift) mod N_bundle. For CORESET#0, R=2 and
    // n_shift=N_ID^cell. Each CCE contains one six-REG bundle.
    let n_bundles = n_regs / 6;
    let rows = 2_u16;
    let columns = n_bundles / rows;
    let mut bundle_for_cce = vec![0_u16; usize::from(n_bundles)];
    for column in 0..columns {
        for row in 0..rows {
            let x = column * rows + row;
            let mapped = (row * columns + column + u16::from(physical_cell_id)) % n_bundles;
            bundle_for_cce[usize::from(x)] = mapped;
        }
    }
    let cces = common_search_space_candidate_cces(
        n_cce,
        aggregation_level,
        candidate_count,
        candidate_index,
    )?;
    let mut regs = Vec::with_capacity(usize::from(aggregation) * 6);
    let mut selected_regs = Vec::with_capacity(usize::from(aggregation) * 6);
    for &cce in &cces {
        let bundle = bundle_for_cce[usize::from(cce)];
        for within_bundle in 0..6_u16 {
            let reg = bundle * 6 + within_bundle;
            regs.push(reg);
            // TS 38.211 §7.3.2.2: REGs are numbered time-first.
            let symbol_offset = (reg % duration) as u8;
            let resource_block = (reg / duration) as u8;
            selected_regs.push((symbol_offset, resource_block));
        }
    }

    let grid_len =
        usize::from(coreset.duration_symbols) * usize::from(coreset.resource_blocks) * 12;
    let mut grid = vec![Complex64::ZERO; grid_len];
    let mut data_re = Vec::with_capacity(expected_symbols);
    for &(symbol_offset, resource_block) in &selected_regs {
        let rb_sc = u16::from(resource_block) * 12;
        for subcarrier in 0..12_u8 {
            if matches!(subcarrier, 1 | 5 | 9) {
                continue;
            }
            let coreset_subcarrier = rb_sc + u16::from(subcarrier);
            let grid_index = (usize::from(symbol_offset) * usize::from(coreset.resource_blocks)
                + usize::from(resource_block))
                * 12
                + usize::from(subcarrier);
            data_re.push((coreset_subcarrier, symbol_offset, grid_index));
        }
    }
    // TS 38.211 7.3.2.5: "in increasing order of first k, then l": subcarrier fastest within each symbol (checked
    // against srsRAN_4G, tests/mapping_srsran_oracle.rs).
    data_re.sort_unstable_by_key(|&(subcarrier, symbol_offset, _)| (symbol_offset, subcarrier));
    for (index, &(_, _, grid_index)) in data_re.iter().enumerate() {
        grid[grid_index] = pdcch_symbols[index];
    }

    for symbol_offset in 0..coreset.duration_symbols {
        let mut rbs = selected_regs
            .iter()
            .filter_map(|&(offset, rb)| (offset == symbol_offset).then_some(u16::from(rb)))
            .collect::<Vec<_>>();
        rbs.sort_unstable();
        rbs.dedup();
        if rbs.is_empty() {
            continue;
        }
        let absolute_symbol = first_symbol + symbol_offset;
        let sequence = pdcch_dmrs_sequence(physical_cell_id, 1, slot, absolute_symbol, n_rb)
            .map_err(PdcchMappingError::Dmrs)?;
        let mapped = map_pdcch_dmrs_resource_blocks(&sequence, n_rb, &rbs)
            .map_err(PdcchMappingError::Dmrs)?;
        for re in mapped {
            let grid_index = (usize::from(symbol_offset) * usize::from(coreset.resource_blocks)
                + usize::from(re.resource_block))
                * 12
                + usize::from(re.subcarrier_offset);
            grid[grid_index] = re.value;
        }
    }

    Ok(PdcchCoresetGrid {
        resource_blocks: coreset.resource_blocks,
        first_symbol,
        duration_symbols: coreset.duration_symbols,
        cces,
        regs,
        subcarriers: grid,
    })
}

/// Generate one complete, unscaled PDCCH DM-RS sequence for a slot symbol and
/// CORESET bandwidth. `scrambling_id` is `N_ID^cell` for CORESET#0 unless a
/// configured `pdcch-DMRS-ScramblingID` applies. The caller selects only the
/// RBs belonging to its PDCCH candidate when mapping the sequence.
///
/// Implements TS 38.211 V19.4.0 §7.4.1.3.1. The seed is
/// `2^17(14*n_slot + l + 1)(2*N_ID + 1) + 2*N_ID (mod 2^31)`.
pub fn pdcch_dmrs_sequence(
    scrambling_id: u16,
    numerology: u8,
    slot: u16,
    symbol: u8,
    coreset_resource_blocks: u16,
) -> Result<Vec<Complex64>, PdcchDmrsError> {
    if numerology > 4 {
        return Err(PdcchDmrsError::NumerologyOutOfRange(numerology));
    }
    let slots_per_frame = 10_u16 << numerology;
    if slot >= slots_per_frame {
        return Err(PdcchDmrsError::SlotOutOfRange { numerology, slot });
    }
    if symbol >= 14 {
        return Err(PdcchDmrsError::SymbolOutOfRange(symbol));
    }
    if !(1..=275).contains(&coreset_resource_blocks) {
        return Err(PdcchDmrsError::ResourceBlockCountOutOfRange(
            coreset_resource_blocks,
        ));
    }
    let n_id = u64::from(scrambling_id);
    let seed = ((1_u64 << 17) * (14 * u64::from(slot) + u64::from(symbol) + 1) * (2 * n_id + 1)
        + 2 * n_id)
        & ((1_u64 << 31) - 1);
    let bit_count = usize::from(coreset_resource_blocks) * 6;
    let bits = gold_sequence(seed as u32, bit_count).map_err(PdcchDmrsError::Gold)?;
    let scale = core::f64::consts::FRAC_1_SQRT_2;
    Ok(bits
        .chunks_exact(2)
        .map(|pair| {
            Complex64::new(
                scale * (1.0 - 2.0 * f64::from(pair[0])),
                scale * (1.0 - 2.0 * f64::from(pair[1])),
            )
        })
        .collect())
}

/// Map generated PDCCH DM-RS symbols to the requested frequency-ordered RBs.
/// Each RB uses subcarrier offsets 1, 5, and 9. The returned sequence is
/// unscaled; apply the configured `β_PDCCH^DMRS` when building the grid.
pub fn map_pdcch_dmrs_resource_blocks(
    sequence: &[Complex64],
    coreset_resource_blocks: u16,
    resource_blocks: &[u16],
) -> Result<Vec<PdcchDmrsRe>, PdcchDmrsError> {
    if !(1..=275).contains(&coreset_resource_blocks) {
        return Err(PdcchDmrsError::ResourceBlockCountOutOfRange(
            coreset_resource_blocks,
        ));
    }
    let expected = usize::from(coreset_resource_blocks) * 3;
    if sequence.len() != expected {
        return Err(PdcchDmrsError::WrongSequenceLength {
            expected,
            actual: sequence.len(),
        });
    }
    if resource_blocks.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(PdcchDmrsError::ResourceBlocksNotStrictlyIncreasing);
    }
    if let Some(&rb) = resource_blocks
        .iter()
        .find(|&&rb| rb >= coreset_resource_blocks)
    {
        return Err(PdcchDmrsError::ResourceBlockOutOfRange(rb));
    }
    let mut mapped = Vec::with_capacity(resource_blocks.len() * 3);
    for &rb in resource_blocks {
        for (within_rb, subcarrier_offset) in [1_u8, 5, 9].into_iter().enumerate() {
            mapped.push(PdcchDmrsRe {
                resource_block: rb,
                subcarrier_offset,
                coreset_subcarrier: rb * 12 + u16::from(subcarrier_offset),
                value: sequence[usize::from(rb) * 3 + within_rb],
            });
        }
    }
    Ok(mapped)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdcchCodeError {
    InvalidPhysicalCellId(u16),
    OddBitCount(usize),
    NonBinaryInput { index: usize, value: u8 },
    Gold(GoldSequenceError),
}

/// Scramble a PDCCH codeword in a common search space using SI-RNTI.
///
/// For the SI-RNTI common-search-space case, TS 38.211 §7.3.2.3 sets
/// `n_RNTI=0` and `n_ID=N_ID^cell`, so `c_init` is the physical cell ID.
/// UE-specific search spaces and MBS RNTIs use different identity selection
/// rules and are deliberately outside this function's contract.
pub fn pdcch_si_rnti_scramble(
    rate_matched_bits: &[u8],
    physical_cell_id: u16,
) -> Result<Vec<u8>, PdcchCodeError> {
    pdcch_common_search_space_scramble(rate_matched_bits, physical_cell_id)
}

/// Scramble a PDCCH codeword in a common search space for a cell-RNTI CSS.
/// TS 38.211 §7.3.2.3 uses `n_RNTI=0` and `n_ID=N_ID^cell`, so `c_init` is
/// the physical cell ID. This applies to SI-RNTI and RA-RNTI common search
/// spaces; UE-specific search spaces use different identity selection.
pub fn pdcch_common_search_space_scramble(
    rate_matched_bits: &[u8],
    physical_cell_id: u16,
) -> Result<Vec<u8>, PdcchCodeError> {
    if physical_cell_id > 1007 {
        return Err(PdcchCodeError::InvalidPhysicalCellId(physical_cell_id));
    }
    validate_bits(rate_matched_bits)?;
    let sequence = gold_sequence(u32::from(physical_cell_id), rate_matched_bits.len())
        .map_err(PdcchCodeError::Gold)?;
    Ok(rate_matched_bits
        .iter()
        .zip(sequence)
        .map(|(&bit, scrambling_bit)| bit ^ scrambling_bit)
        .collect())
}

/// QPSK modulate PDCCH bits per TS 38.211 §5.1.3 / §7.3.2.4. Each pair
/// `(b[2i], b[2i+1])` maps to `((1-2b[2i])+j(1-2b[2i+1]))/sqrt(2)`.
pub fn modulate_pdcch_qpsk(bits: &[u8]) -> Result<Vec<Complex64>, PdcchCodeError> {
    if bits.len() % 2 != 0 {
        return Err(PdcchCodeError::OddBitCount(bits.len()));
    }
    validate_bits(bits)?;
    let scale = core::f64::consts::FRAC_1_SQRT_2;
    Ok(bits
        .chunks_exact(2)
        .map(|pair| {
            Complex64::new(
                scale * (1.0 - 2.0 * f64::from(pair[0])),
                scale * (1.0 - 2.0 * f64::from(pair[1])),
            )
        })
        .collect())
}

/// Apply SI-RNTI common-search-space scrambling and then QPSK modulation.
pub fn encode_si_rnti_pdcch(
    rate_matched_bits: &[u8],
    physical_cell_id: u16,
) -> Result<Vec<Complex64>, PdcchCodeError> {
    encode_common_search_space_pdcch(rate_matched_bits, physical_cell_id)
}

/// Apply CSS PDCCH scrambling and QPSK modulation for SI-RNTI or RA-RNTI.
pub fn encode_common_search_space_pdcch(
    rate_matched_bits: &[u8],
    physical_cell_id: u16,
) -> Result<Vec<Complex64>, PdcchCodeError> {
    let scrambled = pdcch_common_search_space_scramble(rate_matched_bits, physical_cell_id)?;
    modulate_pdcch_qpsk(&scrambled)
}

fn validate_bits(bits: &[u8]) -> Result<(), PdcchCodeError> {
    if let Some((index, &value)) = bits.iter().enumerate().find(|(_, bit)| **bit > 1) {
        return Err(PdcchCodeError::NonBinaryInput { index, value });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn si_rnti_common_search_space_scrambler_uses_cell_id_seed() {
        let bits = (0..32).map(|i| ((i * 3 + 1) % 2) as u8).collect::<Vec<_>>();
        // Independently generated by a small Python recurrence implementation
        // of TS 38.211 §5.2.1 with c_init=N_ID^cell=321.
        let expected = [
            0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1,
            1, 0, 0,
        ];
        assert_eq!(pdcch_si_rnti_scramble(&bits, 321), Ok(expected.to_vec()));
        assert_eq!(pdcch_si_rnti_scramble(&expected, 321), Ok(bits));
    }

    #[test]
    fn qpsk_maps_msb_first_bit_pairs_to_unit_energy_symbols() {
        let symbols = modulate_pdcch_qpsk(&[0, 0, 0, 1, 1, 0, 1, 1]).unwrap();
        let s = core::f64::consts::FRAC_1_SQRT_2;
        assert_eq!(
            symbols,
            [
                Complex64::new(s, s),
                Complex64::new(s, -s),
                Complex64::new(-s, s),
                Complex64::new(-s, -s),
            ]
        );
        assert!(symbols
            .iter()
            .all(|symbol| (symbol.re * symbol.re + symbol.im * symbol.im - 1.0).abs() < 1e-12));
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert_eq!(
            pdcch_si_rnti_scramble(&[0], 1008),
            Err(PdcchCodeError::InvalidPhysicalCellId(1008))
        );
        assert_eq!(
            pdcch_si_rnti_scramble(&[0, 2], 321),
            Err(PdcchCodeError::NonBinaryInput { index: 1, value: 2 })
        );
        assert_eq!(
            modulate_pdcch_qpsk(&[1]),
            Err(PdcchCodeError::OddBitCount(1))
        );
        assert_eq!(
            modulate_pdcch_qpsk(&[0, 2]),
            Err(PdcchCodeError::NonBinaryInput { index: 1, value: 2 })
        );
    }

    #[test]
    fn pdcch_dmrs_seed_sequence_matches_independent_recurrence_vector() {
        let sequence = pdcch_dmrs_sequence(321, 1, 4, 2, 2).unwrap();
        let s = core::f64::consts::FRAC_1_SQRT_2;
        assert_eq!(
            &sequence[..3],
            &[
                Complex64::new(-s, -s),
                Complex64::new(s, -s),
                Complex64::new(s, -s),
            ]
        );
        assert_eq!(sequence.len(), 6);
    }

    #[test]
    fn pdcch_dmrs_maps_only_selected_rbs_at_offsets_one_five_nine() {
        let sequence = pdcch_dmrs_sequence(321, 1, 4, 2, 4).unwrap();
        let mapped = map_pdcch_dmrs_resource_blocks(&sequence, 4, &[0, 2]).unwrap();
        assert_eq!(mapped.len(), 6);
        assert_eq!(
            mapped
                .iter()
                .map(|re| (
                    re.resource_block,
                    re.subcarrier_offset,
                    re.coreset_subcarrier
                ))
                .collect::<Vec<_>>(),
            [
                (0, 1, 1),
                (0, 5, 5),
                (0, 9, 9),
                (2, 1, 25),
                (2, 5, 29),
                (2, 9, 33),
            ]
        );
        assert_eq!(mapped[3].value, sequence[6]);
    }

    #[test]
    fn pdcch_dmrs_rejects_invalid_timing_and_resource_sets() {
        assert_eq!(
            pdcch_dmrs_sequence(321, 1, 20, 0, 24),
            Err(PdcchDmrsError::SlotOutOfRange {
                numerology: 1,
                slot: 20,
            })
        );
        let sequence = pdcch_dmrs_sequence(321, 1, 0, 0, 4).unwrap();
        assert_eq!(
            map_pdcch_dmrs_resource_blocks(&sequence, 4, &[1, 1]),
            Err(PdcchDmrsError::ResourceBlocksNotStrictlyIncreasing)
        );
        assert_eq!(
            map_pdcch_dmrs_resource_blocks(&sequence, 4, &[4]),
            Err(PdcchDmrsError::ResourceBlockOutOfRange(4))
        );
    }

    #[test]
    fn type0_candidate_maps_interleaved_cce_to_regs_and_grid_re_order() {
        let symbols = (0..216)
            .map(|index| Complex64::new(f64::from(index), -f64::from(index)))
            .collect::<Vec<_>>();
        let grid =
            map_n48_type0_pdcch_candidate(0, 321, 4, 1, PdcchAggregationLevel::Four, 0, &symbols)
                .unwrap();
        assert_eq!(grid.cces, [0, 1, 2, 3]);
        assert_eq!(
            grid.regs,
            [
                6, 7, 8, 9, 10, 11, 30, 31, 32, 33, 34, 35, 12, 13, 14, 15, 16, 17, 36, 37, 38, 39,
                40, 41
            ]
        );
        assert_eq!(grid.subcarriers.len(), 24 * 2 * 12);
        // REG numbering is time-first (TS 38.211 §7.3.2.2): REG 6 is RB 3,
        // symbol 0 and REG 7 is RB 3, symbol 1 (duration 2). Modulation
        // symbols run "first k, then l" (§7.3.2.5): every data RE of symbol 0
        // (12 RBs x 9 REs) in increasing subcarrier, then symbol 1.
        assert_eq!(grid.at(0, 3, 0), Some(symbols[0]));
        assert_eq!(grid.at(0, 3, 2), Some(symbols[1]));
        assert_eq!(grid.at(0, 4, 0), Some(symbols[9]));
        assert_eq!(grid.at(0, 20, 11), Some(symbols[107]));
        assert_eq!(grid.at(1, 3, 0), Some(symbols[108]));
        assert_ne!(grid.at(0, 3, 1), Some(Complex64::ZERO)); // DM-RS at offset 1
    }

    #[test]
    fn type0_candidate_counts_are_bounded_by_available_aligned_cce_groups() {
        // CORESET#0 index 0 has eight CCEs: two distinct AL4 candidates and
        // one AL8 candidate fit; AL16 has no available CCE group.
        assert!(matches!(
            map_n48_type0_pdcch_candidate(
                0,
                321,
                0,
                0,
                PdcchAggregationLevel::Four,
                2,
                &vec![Complex64::ZERO; 216],
            ),
            Err(PdcchMappingError::InvalidCandidateIndex {
                index: 2,
                candidate_count: 2,
            })
        ));
        assert!(matches!(
            map_n48_type0_pdcch_candidate(
                0,
                321,
                0,
                0,
                PdcchAggregationLevel::Sixteen,
                0,
                &vec![Complex64::ZERO; 864],
            ),
            Err(PdcchMappingError::InvalidCandidateIndex {
                index: 0,
                candidate_count: 0,
            })
        ));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
