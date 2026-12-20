//! Complete PBCH payload through coded bits and QPSK modulation.

use super::crc::{crc24c_attach, CrcError};
use super::gold::gold_sequence;
use super::pbch::{pbch_payload_scramble_for_frame, PbchDmrsError, PbchPayload, SsbCandidateSet};
use super::polar::{pbch_polar_encode, PolarError, PBCH_POLAR_INPUT_BITS, PBCH_RATE_MATCHED_BITS};
use super::Complex64;

pub const PBCH_MODULATED_SYMBOLS: usize = PBCH_RATE_MATCHED_BITS / 2;
const INV_SQRT_2: f64 = core::f64::consts::FRAC_1_SQRT_2;

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PbchCodedSymbols {
    pub bits: [u8; PBCH_RATE_MATCHED_BITS],
    pub symbols: [Complex64; PBCH_MODULATED_SYMBOLS],
    pub(super) physical_cell_id: u16,
    pub(super) system_frame_number: u16,
    pub(super) candidate_index: u8,
    pub(super) candidate_set: SsbCandidateSet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PbchCodeError {
    Scrambling(PbchDmrsError),
    Crc(CrcError),
    Polar(PolarError),
}

/// Demap equalized QPSK symbols to soft values and remove the PBCH physical
/// channel scrambling. Positive values favor bit zero. Values retain relative
/// amplitude but are not calibrated log-likelihood ratios.
pub fn demap_pbch_soft(
    symbols: &[Complex64; PBCH_MODULATED_SYMBOLS],
    physical_cell_id: u16,
    candidate_index: u8,
    candidate_set: SsbCandidateSet,
) -> Result<[f64; PBCH_RATE_MATCHED_BITS], PbchDmrsError> {
    let mask = pbch_codeword_scramble(
        [0; PBCH_RATE_MATCHED_BITS],
        physical_cell_id,
        candidate_index,
        candidate_set,
    )?;
    Ok(core::array::from_fn(|i| {
        let value = if i % 2 == 0 {
            symbols[i / 2].re
        } else {
            symbols[i / 2].im
        };
        if mask[i] == 0 {
            value
        } else {
            -value
        }
    }))
}

/// Apply the TS 38.211 §7.3.3.1 physical-channel scrambling to the
/// rate-matched PBCH codeword. This is separate from the BCH payload
/// scrambling in TS 38.212 §7.1.2.
pub fn pbch_codeword_scramble(
    bits: [u8; PBCH_RATE_MATCHED_BITS],
    physical_cell_id: u16,
    candidate_index: u8,
    candidate_set: SsbCandidateSet,
) -> Result<[u8; PBCH_RATE_MATCHED_BITS], PbchDmrsError> {
    if physical_cell_id > 1007 {
        return Err(PbchDmrsError::InvalidPhysicalCellIdentity(physical_cell_id));
    }
    let count = match candidate_set {
        SsbCandidateSet::Four => 4,
        SsbCandidateSet::Eight => 8,
        SsbCandidateSet::Ten => 10,
        SsbCandidateSet::Twenty => 20,
        SsbCandidateSet::SixtyFour => 64,
    };
    if candidate_index >= count {
        return Err(PbchDmrsError::CandidateIndexOutOfRange {
            index: candidate_index,
            candidate_count: count,
        });
    }
    for (index, &value) in bits.iter().enumerate() {
        if value > 1 {
            return Err(PbchDmrsError::NonBinaryPayloadBit { index, value });
        }
    }
    let v = match candidate_set {
        SsbCandidateSet::Four => candidate_index & 0b11,
        _ => candidate_index & 0b111,
    };
    let offset = usize::from(v) * PBCH_RATE_MATCHED_BITS;
    let sequence = gold_sequence(u32::from(physical_cell_id), offset + PBCH_RATE_MATCHED_BITS)?;
    Ok(core::array::from_fn(|index| {
        bits[index] ^ sequence[offset + index]
    }))
}

/// Apply TS 38.212 V19.4.0 §§7.1.2–7.1.5 and TS 38.211 §7.3.3.1 to a
/// prepared PBCH payload: scramble, attach CRC24C, polar encode/rate match,
/// and QPSK modulate. The resulting 432 symbols still need SSB RE mapping.
pub fn encode_pbch(
    payload: &PbchPayload,
    physical_cell_id: u16,
    system_frame_number: u16,
    candidate_index: u8,
    candidate_set: SsbCandidateSet,
) -> Result<PbchCodedSymbols, PbchCodeError> {
    let scrambled = pbch_payload_scramble_for_frame(
        payload.bits,
        payload.scramble_exempt,
        physical_cell_id,
        system_frame_number,
        candidate_set,
    )
    .map_err(PbchCodeError::Scrambling)?;
    let attached = crc24c_attach(&scrambled).map_err(PbchCodeError::Crc)?;
    let input: [u8; PBCH_POLAR_INPUT_BITS] = attached
        .try_into()
        .expect("32 PBCH payload bits plus 24 CRC bits");
    let bits = pbch_polar_encode(input).map_err(PbchCodeError::Polar)?;
    let bits = pbch_codeword_scramble(bits, physical_cell_id, candidate_index, candidate_set)
        .map_err(PbchCodeError::Scrambling)?;
    let symbols = core::array::from_fn(|i| {
        Complex64::new(
            if bits[2 * i] == 0 {
                INV_SQRT_2
            } else {
                -INV_SQRT_2
            },
            if bits[2 * i + 1] == 0 {
                INV_SQRT_2
            } else {
                -INV_SQRT_2
            },
        )
    });
    Ok(PbchCodedSymbols {
        bits,
        symbols,
        physical_cell_id,
        system_frame_number,
        candidate_index,
        candidate_set,
    })
}

impl PbchPayload {
    /// Encode to 864 coded bits and 432 QPSK symbols, before RE mapping.
    pub fn encode(
        &self,
        physical_cell_id: u16,
        system_frame_number: u16,
        candidate_index: u8,
        candidate_set: SsbCandidateSet,
    ) -> Result<PbchCodedSymbols, PbchCodeError> {
        encode_pbch(
            self,
            physical_cell_id,
            system_frame_number,
            candidate_index,
            candidate_set,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_432_qpsk_symbols_from_the_864_rate_matched_bits() {
        let payload = PbchPayload {
            bits: [0; 32],
            scramble_exempt: core::array::from_fn(|i| matches!(i, 25 | 26 | 28)),
        };
        let encoded = payload.encode(0, 0, 0, SsbCandidateSet::Four).unwrap();
        assert_eq!(encoded.bits.len(), 864);
        assert_eq!(encoded.symbols.len(), 432);
        for (i, symbol) in encoded.symbols.iter().enumerate() {
            assert_eq!(
                symbol.re,
                if encoded.bits[2 * i] == 0 {
                    INV_SQRT_2
                } else {
                    -INV_SQRT_2
                }
            );
            assert_eq!(
                symbol.im,
                if encoded.bits[2 * i + 1] == 0 {
                    INV_SQRT_2
                } else {
                    -INV_SQRT_2
                }
            );
            assert!((symbol.re * symbol.re + symbol.im * symbol.im - 1.0).abs() < 1e-15);
        }
    }

    #[test]
    fn rejects_invalid_scrambler_mask_before_channel_coding() {
        let payload = PbchPayload {
            bits: [0; 32],
            scramble_exempt: [false; 32],
        };
        assert!(matches!(
            payload.encode(0, 0, 0, SsbCandidateSet::Four),
            Err(PbchCodeError::Scrambling(
                PbchDmrsError::InvalidExemptBitCount {
                    expected: 3,
                    actual: 0
                }
            ))
        ));
    }

    #[test]
    fn codeword_scrambler_uses_ssb_index_and_rejects_invalid_inputs() {
        let bits = [0; PBCH_RATE_MATCHED_BITS];
        let scrambled = pbch_codeword_scramble(bits, 321, 5, SsbCandidateSet::Eight).unwrap();
        let sequence = gold_sequence(321, 6 * PBCH_RATE_MATCHED_BITS).unwrap();
        let expected: [u8; PBCH_RATE_MATCHED_BITS] =
            sequence[5 * PBCH_RATE_MATCHED_BITS..].try_into().unwrap();
        assert_eq!(scrambled, expected);
        assert_ne!(
            scrambled,
            pbch_codeword_scramble(bits, 321, 1, SsbCandidateSet::Eight).unwrap()
        );
        assert_eq!(
            pbch_codeword_scramble(bits, 321, 8, SsbCandidateSet::Eight),
            Err(PbchDmrsError::CandidateIndexOutOfRange {
                index: 8,
                candidate_count: 8
            })
        );
    }

    #[test]
    fn soft_demapper_recovers_rate_matched_bits() {
        let payload = PbchPayload {
            bits: [0; 32],
            scramble_exempt: core::array::from_fn(|i| matches!(i, 25 | 26 | 28)),
        };
        let coded = payload.encode(321, 0, 5, SsbCandidateSet::Eight).unwrap();
        let soft = demap_pbch_soft(&coded.symbols, 321, 5, SsbCandidateSet::Eight).unwrap();
        let scrambled = payload.scramble(321, 0, SsbCandidateSet::Eight).unwrap();
        let attached = crc24c_attach(&scrambled).unwrap();
        let expected = pbch_polar_encode(attached.try_into().unwrap()).unwrap();
        assert!(soft
            .iter()
            .zip(expected)
            .all(|(value, bit)| u8::from(*value < 0.0) == bit));
    }
}
