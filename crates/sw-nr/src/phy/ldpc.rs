//! DL-SCH LDPC encoding from the 3GPP base-graph equations.

use super::dl_sch::{lifting_set_index_for_size, DlSchCodeBlock, LdpcBaseGraph};
use super::ldpc_bg1_table::BG1_ENTRIES;
use super::ldpc_bg2_table::{BaseGraphEntry, BG2_ENTRIES};

const BG1_ROWS: usize = 46;
const BG1_COLUMNS: usize = 68;
const BG1_SYSTEMATIC_COLUMNS: usize = 22;
const BG1_OUTPUT_COLUMNS: usize = 66;
const BG2_ROWS: usize = 42;
const BG2_COLUMNS: usize = 52;
const BG2_SYSTEMATIC_COLUMNS: usize = 10;
const BG2_OUTPUT_COLUMNS: usize = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum LdpcEncodeError {
    UnsupportedBaseGraph(LdpcBaseGraph),
    InvalidCodeBlockLength {
        expected: usize,
        actual: usize,
    },
    InvalidLiftingSet {
        lifting_size: usize,
        set_index: usize,
    },
    InvalidInformationBit {
        index: usize,
        value: u8,
    },
    InvalidBaseGraphStructure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct EncodedLdpcCodeBlock {
    pub base_graph: LdpcBaseGraph,
    pub lifting_size: usize,
    pub lifting_set_index: usize,
    /// Length `66Zc` for BG1 or `50Zc` for BG2. `None` preserves DL-SCH NULL filler positions;
    /// punctured `c[0..2Zc]` bits are omitted as specified.
    pub bits: Vec<Option<u8>>,
}

/// Encode one DL-SCH code block using its QC parity-check matrix in
/// 3GPP TS 38.212 V19.4.0 §5.3.2 and Table 5.3.2-2 (BG1) or 5.3.2-3
/// (BG2). NULL fillers are zero for parity generation and remain NULL only
/// in transmitted systematic positions.
pub fn encode_dl_sch_codeblock(
    code_block: &DlSchCodeBlock,
) -> Result<EncodedLdpcCodeBlock, LdpcEncodeError> {
    let (rows, columns, systematic_columns, output_columns, entries) = match code_block.base_graph {
        LdpcBaseGraph::Bg1 => (
            BG1_ROWS,
            BG1_COLUMNS,
            BG1_SYSTEMATIC_COLUMNS,
            BG1_OUTPUT_COLUMNS,
            &BG1_ENTRIES[..],
        ),
        LdpcBaseGraph::Bg2 => (
            BG2_ROWS,
            BG2_COLUMNS,
            BG2_SYSTEMATIC_COLUMNS,
            BG2_OUTPUT_COLUMNS,
            &BG2_ENTRIES[..],
        ),
    };
    let z = code_block.lifting_size;
    let expected_set = lifting_set_index_for_size(z);
    if expected_set != Some(code_block.lifting_set_index) {
        return Err(LdpcEncodeError::InvalidLiftingSet {
            lifting_size: z,
            set_index: code_block.lifting_set_index,
        });
    }
    let expected_k = systematic_columns * z;
    if code_block.bits.len() != expected_k {
        return Err(LdpcEncodeError::InvalidCodeBlockLength {
            expected: expected_k,
            actual: code_block.bits.len(),
        });
    }
    for (index, bit) in code_block.bits.iter().enumerate() {
        if let Some(value) = bit {
            if *value > 1 {
                return Err(LdpcEncodeError::InvalidInformationBit {
                    index,
                    value: *value,
                });
            }
        }
    }

    let information = code_block
        .bits
        .iter()
        .map(|bit| bit.unwrap_or(0))
        .collect::<Vec<_>>();
    let mut parity = vec![vec![0_u8; z]; rows];
    let mut first_four_syndromes = vec![vec![0_u8; z]; 4];
    for entry in entries.iter().filter(|entry| entry.row < 4) {
        if entry.column as usize >= systematic_columns {
            continue;
        }
        let source = &information[entry.column as usize * z..(entry.column as usize + 1) * z];
        add_circulant(
            &mut first_four_syndromes[entry.row as usize],
            source,
            entry.shifts[code_block.lifting_set_index] as usize % z,
        );
    }

    // Both base graphs have an efficiently solvable top-left 4x4 parity
    // submatrix. Table entries, including zero-shift identity circulants, are
    // used to solve it without constructing a dense lifted matrix.
    let (pa_row, pb_row) = match code_block.base_graph {
        LdpcBaseGraph::Bg1 => (0, 1),
        LdpcBaseGraph::Bg2 => (0, 2),
    };
    let pa = find_entry(entries, rows, columns, pa_row, systematic_columns as u8)
        .ok_or(LdpcEncodeError::InvalidBaseGraphStructure)?;
    let pb = find_entry(entries, rows, columns, pb_row, systematic_columns as u8)
        .ok_or(LdpcEncodeError::InvalidBaseGraphStructure)?;
    let pa_shift = pa.shifts[code_block.lifting_set_index] as usize % z;
    let pb_shift = pb.shifts[code_block.lifting_set_index] as usize % z;
    let mut combined = vec![0_u8; z];
    for syndrome in &first_four_syndromes {
        xor_into(&mut combined, syndrome);
    }
    parity[0] = (0..z)
        .map(|index| combined[(index + z - pb_shift) % z])
        .collect();
    match code_block.base_graph {
        LdpcBaseGraph::Bg1 => {
            // BG1 rows 0..3: [PA I 0 0; PB I I 0; 0 0 I I; PA 0 0 I].
            parity[1] = first_four_syndromes[0].clone();
            let parity_zero = parity[0].clone();
            add_circulant(&mut parity[1], &parity_zero, pa_shift);
            parity[2] = first_four_syndromes[1].clone();
            let parity_one = parity[1].clone();
            let parity_zero = parity[0].clone();
            add_circulant(&mut parity[2], &parity_zero, pb_shift);
            xor_into(&mut parity[2], &parity_one);
            parity[3] = first_four_syndromes[2].clone();
            let parity_two = parity[2].clone();
            xor_into(&mut parity[3], &parity_two);
        }
        LdpcBaseGraph::Bg2 => {
            // BG2 rows 0..3: [PA I 0 0; 0 I I 0; PB 0 I I; PA 0 0 I].
            parity[1] = first_four_syndromes[0].clone();
            let parity_zero = parity[0].clone();
            add_circulant(&mut parity[1], &parity_zero, pa_shift);
            parity[2] = first_four_syndromes[1].clone();
            let parity_one = parity[1].clone();
            xor_into(&mut parity[2], &parity_one);
            parity[3] = first_four_syndromes[3].clone();
            add_circulant(&mut parity[3], &parity_zero, pa_shift);
        }
    }

    // Rows 4 onward form a lower triangular parity section with an identity
    // circulant at column Kb+row for each graph.
    for row in 4..rows {
        let diagonal_column = systematic_columns + row;
        let diagonal = find_entry(entries, rows, columns, row as u8, diagonal_column as u8)
            .ok_or(LdpcEncodeError::InvalidBaseGraphStructure)?;
        if diagonal.shifts[code_block.lifting_set_index] as usize % z != 0 {
            return Err(LdpcEncodeError::InvalidBaseGraphStructure);
        }
        for entry in entries.iter().filter(|entry| entry.row as usize == row) {
            if entry.column as usize == diagonal_column {
                continue;
            }
            let column = entry.column as usize;
            let source = if column < systematic_columns {
                information[column * z..(column + 1) * z].to_vec()
            } else if column < diagonal_column {
                parity[column - systematic_columns].clone()
            } else {
                return Err(LdpcEncodeError::InvalidBaseGraphStructure);
            };
            add_circulant(
                &mut parity[row],
                &source,
                entry.shifts[code_block.lifting_set_index] as usize % z,
            );
        }
    }

    let punctured = 2 * z;
    let systematic_end = systematic_columns * z;
    let mut bits = Vec::with_capacity(output_columns * z);
    bits.extend_from_slice(&code_block.bits[punctured..systematic_end]);
    bits.extend(parity.into_iter().flatten().map(Some));
    debug_assert_eq!(bits.len(), output_columns * z);

    Ok(EncodedLdpcCodeBlock {
        base_graph: code_block.base_graph,
        lifting_size: z,
        lifting_set_index: code_block.lifting_set_index,
        bits,
    })
}

fn find_entry(
    entries: &'static [BaseGraphEntry],
    rows: usize,
    columns: usize,
    row: u8,
    column: u8,
) -> Option<&'static BaseGraphEntry> {
    if row as usize >= rows || column as usize >= columns {
        return None;
    }
    entries
        .iter()
        .find(|entry| entry.row == row && entry.column == column)
}

fn add_circulant(destination: &mut [u8], source: &[u8], shift: usize) {
    debug_assert_eq!(destination.len(), source.len());
    let z = source.len();
    for row in 0..z {
        destination[row] ^= source[(row + shift) % z];
    }
}

fn xor_into(destination: &mut [u8], source: &[u8]) {
    debug_assert_eq!(destination.len(), source.len());
    for (destination, source) in destination.iter_mut().zip(source) {
        *destination ^= *source;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(z: usize, set_index: usize, information_bits: usize) -> DlSchCodeBlock {
        let k = BG2_SYSTEMATIC_COLUMNS * z;
        let bits = (0..k)
            .map(|index| (index < information_bits).then_some(((index * 7 + 3) % 2) as u8))
            .collect();
        DlSchCodeBlock {
            base_graph: LdpcBaseGraph::Bg2,
            lifting_size: z,
            lifting_set_index: set_index,
            index: 0,
            code_block_count: 1,
            bits,
            filler_bits: k - information_bits,
        }
    }

    fn bg1_block(z: usize, set_index: usize, information_bits: usize) -> DlSchCodeBlock {
        let k = BG1_SYSTEMATIC_COLUMNS * z;
        let bits = (0..k)
            .map(|index| (index < information_bits).then_some(((index * 11 + 1) % 2) as u8))
            .collect();
        DlSchCodeBlock {
            base_graph: LdpcBaseGraph::Bg1,
            lifting_size: z,
            lifting_set_index: set_index,
            index: 0,
            code_block_count: 1,
            bits,
            filler_bits: k - information_bits,
        }
    }

    fn assert_zero_syndrome(input: &DlSchCodeBlock, encoded: &EncodedLdpcCodeBlock) {
        let z = input.lifting_size;
        let set = input.lifting_set_index;
        let information = input
            .bits
            .iter()
            .map(|bit| bit.unwrap_or(0))
            .collect::<Vec<_>>();
        let (entries, rows, systematic_columns) = match input.base_graph {
            LdpcBaseGraph::Bg1 => (&BG1_ENTRIES[..], BG1_ROWS, BG1_SYSTEMATIC_COLUMNS),
            LdpcBaseGraph::Bg2 => (&BG2_ENTRIES[..], BG2_ROWS, BG2_SYSTEMATIC_COLUMNS),
        };
        let parity_start = (systematic_columns - 2) * z;
        for row in 0..rows {
            for check in 0..z {
                let mut syndrome = 0;
                for entry in entries.iter().filter(|entry| entry.row as usize == row) {
                    let column = entry.column as usize;
                    let bit_index = (check + entry.shifts[set] as usize % z) % z;
                    let bit = if column < systematic_columns {
                        information[column * z + bit_index]
                    } else {
                        encoded.bits[parity_start + (column - systematic_columns) * z + bit_index]
                            .expect("encoded parity bits are never NULL")
                    };
                    syndrome ^= bit;
                }
                assert_eq!(syndrome, 0, "row={row}, check={check}, z={z}");
            }
        }
    }

    fn packed_hex(bits: &[Option<u8>]) -> String {
        let mut packed = vec![0_u8; bits.len().div_ceil(8)];
        for (index, bit) in bits.iter().enumerate() {
            if bit.unwrap_or(0) == 1 {
                packed[index / 8] |= 1 << (7 - index % 8);
            }
        }
        packed.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn bg2_transcription_covers_every_coordinate_and_row() {
        const EXPECTED_EDGES_PER_ROW: [usize; BG2_ROWS] = [
            8, 10, 8, 10, 4, 6, 6, 6, 4, 5, 5, 5, 4, 5, 5, 4, 5, 5, 4, 4, 4, 4, 3, 4, 4, 3, 5, 3,
            4, 3, 5, 3, 4, 4, 4, 4, 4, 3, 4, 4, 4, 4,
        ];
        assert_eq!(BG2_ENTRIES.len(), 197);
        for row in 0..BG2_ROWS {
            assert_eq!(
                BG2_ENTRIES
                    .iter()
                    .filter(|entry| entry.row as usize == row)
                    .count(),
                EXPECTED_EDGES_PER_ROW[row]
            );
        }
        assert!(find_entry(&BG2_ENTRIES, BG2_ROWS, BG2_COLUMNS, 36, 7).is_some());
        assert!(find_entry(&BG2_ENTRIES, BG2_ROWS, BG2_COLUMNS, 36, 46).is_some());
        for (index, entry) in BG2_ENTRIES.iter().enumerate() {
            assert!(entry.row < BG2_ROWS as u8);
            assert!(entry.column < BG2_COLUMNS as u8);
            assert!(BG2_ENTRIES[..index]
                .iter()
                .all(|previous| { (previous.row, previous.column) != (entry.row, entry.column) }));
        }
        for (row, column) in [(0, 11), (1, 11), (1, 12), (2, 12), (2, 13), (3, 13)] {
            assert_eq!(
                find_entry(&BG2_ENTRIES, BG2_ROWS, BG2_COLUMNS, row, column)
                    .unwrap()
                    .shifts,
                [0; 8]
            );
        }
        assert_eq!(
            find_entry(&BG2_ENTRIES, BG2_ROWS, BG2_COLUMNS, 0, 10)
                .unwrap()
                .shifts,
            find_entry(&BG2_ENTRIES, BG2_ROWS, BG2_COLUMNS, 3, 10)
                .unwrap()
                .shifts
        );
    }

    #[test]
    fn bg1_transcription_covers_every_coordinate_and_row() {
        const EXPECTED_EDGES_PER_ROW: [usize; BG1_ROWS] = [
            19, 19, 19, 19, 3, 8, 9, 7, 10, 9, 7, 8, 7, 6, 7, 7, 6, 6, 6, 6, 6, 6, 5, 5, 6, 5, 5,
            4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 4, 5, 5, 4, 5, 4, 5, 5, 4,
        ];
        assert_eq!(BG1_ENTRIES.len(), 316);
        for row in 0..BG1_ROWS {
            assert_eq!(
                BG1_ENTRIES
                    .iter()
                    .filter(|entry| entry.row as usize == row)
                    .count(),
                EXPECTED_EDGES_PER_ROW[row]
            );
        }
        for (index, entry) in BG1_ENTRIES.iter().enumerate() {
            assert!(entry.row < BG1_ROWS as u8);
            assert!(entry.column < BG1_COLUMNS as u8);
            assert!(BG1_ENTRIES[..index]
                .iter()
                .all(|previous| (previous.row, previous.column) != (entry.row, entry.column)));
        }
        assert_eq!(
            find_entry(&BG1_ENTRIES, BG1_ROWS, BG1_COLUMNS, 0, 23)
                .unwrap()
                .shifts,
            [0; 8]
        );
        assert_eq!(
            find_entry(&BG1_ENTRIES, BG1_ROWS, BG1_COLUMNS, 1, 22)
                .unwrap()
                .shifts,
            [0, 0, 0, 0, 0, 0, 105, 0]
        );
    }

    #[test]
    fn bg2_encoder_matches_dense_matrix_vector_and_zero_syndrome() {
        // Fixed vector from direct GF(2) elimination on the fully lifted
        // parity-check matrix, independent of the structured solver below.
        let input = block(5, 2, 30);
        let encoded = encode_dl_sch_codeblock(&input).unwrap();
        assert_eq!(encoded.bits.len(), 250);
        assert_eq!(
            packed_hex(&encoded.bits),
            "aaaaa0000018de66e51713f8d043dcb96b6b120d87ed55bfec13665c012e1000"
        );
        assert_eq!(&encoded.bits[..40], &input.bits[10..]);
        assert_zero_syndrome(&input, &encoded);
    }

    #[test]
    fn bg1_encoder_matches_dense_matrix_vector_and_zero_syndrome() {
        // Fixed vector from direct GF(2) elimination on the fully lifted
        // parity-check matrix, independent of the structured solver below.
        let input = bg1_block(2, 0, 30);
        let encoded = encode_dl_sch_codeblock(&input).unwrap();
        assert_eq!(encoded.bits.len(), 132);
        assert_eq!(
            packed_hex(&encoded.bits),
            "aaaaaa8000dffb1f7f7609f5f862111e90"
        );
        assert_eq!(&encoded.bits[..40], &input.bits[4..]);
        assert_zero_syndrome(&input, &encoded);
    }

    #[test]
    fn bg1_encoder_handles_all_lifting_sets_and_prepared_codeblock() {
        for (z, set_index, information_bits) in [
            (2, 0, 31),
            (3, 1, 48),
            (5, 2, 80),
            (7, 3, 112),
            (9, 4, 145),
            (11, 5, 180),
            (13, 6, 215),
            (15, 7, 250),
        ] {
            let input = bg1_block(z, set_index, information_bits);
            let encoded = encode_dl_sch_codeblock(&input).unwrap();
            assert_eq!(encoded.bits.len(), BG1_OUTPUT_COLUMNS * z);
            assert!(encoded.bits[..20 * z]
                .iter()
                .zip(&input.bits[2 * z..])
                .all(|(output, source)| output == source));
            assert!(encoded.bits[20 * z..].iter().all(Option::is_some));
            assert_zero_syndrome(&input, &encoded);
        }

        let transport_block = (0..3900)
            .map(|index| (index * 7 % 11 < 5) as u8)
            .collect::<Vec<_>>();
        let prepared =
            super::super::dl_sch::prepare_dl_sch_codeblock(&transport_block, 900).unwrap();
        assert_eq!(prepared.base_graph, LdpcBaseGraph::Bg1);
        let encoded = encode_dl_sch_codeblock(&prepared).unwrap();
        assert_eq!(
            encoded.bits.len(),
            BG1_OUTPUT_COLUMNS * prepared.lifting_size
        );
        assert_eq!(
            encoded.bits.iter().filter(|bit| bit.is_none()).count(),
            prepared.filler_bits
        );
        assert_zero_syndrome(&prepared, &encoded);
    }

    #[test]
    fn bg2_encodes_prepared_dl_sch_with_crc_and_filler_bits() {
        let transport_block = (0..100)
            .map(|index| (index % 3 != 0) as u8)
            .collect::<Vec<_>>();
        let prepared =
            super::super::dl_sch::prepare_dl_sch_codeblock(&transport_block, 700).unwrap();
        assert_eq!(prepared.base_graph, LdpcBaseGraph::Bg2);
        assert_eq!(prepared.lifting_size, 20);
        let encoded = encode_dl_sch_codeblock(&prepared).unwrap();
        assert_eq!(encoded.bits.len(), 1000);
        assert_eq!(
            encoded.bits.iter().filter(|bit| bit.is_none()).count(),
            prepared.filler_bits
        );
        assert_zero_syndrome(&prepared, &encoded);
    }

    #[test]
    fn bg2_encoder_handles_other_lifting_sets_and_null_fillers() {
        for (z, set_index, information_bits) in [
            (2, 0, 17),
            (3, 1, 25),
            (5, 2, 41),
            (7, 3, 61),
            (9, 4, 80),
            (11, 5, 99),
            (13, 6, 117),
            (15, 7, 135),
        ] {
            let input = block(z, set_index, information_bits);
            let encoded = encode_dl_sch_codeblock(&input).unwrap();
            assert_eq!(encoded.bits.len(), 50 * z);
            assert!(encoded.bits[..8 * z]
                .iter()
                .zip(&input.bits[2 * z..])
                .all(|(output, source)| output == source));
            assert!(encoded.bits[8 * z..].iter().all(Option::is_some));
            assert_zero_syndrome(&input, &encoded);
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
