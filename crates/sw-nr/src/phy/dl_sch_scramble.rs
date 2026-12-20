//! DL-SCH physical-channel scrambling from TS 38.211 §7.3.1.1.

use super::gold::{gold_sequence, GoldSequenceError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum DlSchScramblingError {
    InvalidCodewordIndex(u8),
    InvalidScramblingIdentity(u16),
    NonBinaryBit { index: usize, value: u8 },
    GoldSequence(GoldSequenceError),
}

/// Compute the §7.3.1.1 initialization value for an explicitly selected
/// RNTI, codeword index q, and PDSCH scrambling identity n_ID. The caller
/// resolves n_ID from the applicable RRC configuration and RNTI rule (for
/// SI-RNTI, n_ID is the physical cell identity).
pub fn dl_sch_scrambling_c_init(
    rnti: u16,
    codeword_index: u8,
    scrambling_identity: u16,
) -> Result<u32, DlSchScramblingError> {
    if codeword_index > 1 {
        return Err(DlSchScramblingError::InvalidCodewordIndex(codeword_index));
    }
    if scrambling_identity > 1023 {
        return Err(DlSchScramblingError::InvalidScramblingIdentity(
            scrambling_identity,
        ));
    }
    Ok(
        (u32::from(rnti) << 15)
            | (u32::from(codeword_index) << 14)
            | u32::from(scrambling_identity),
    )
}

/// XOR a rate-matched DL-SCH codeword with the TS 38.211 §5.2.1 Gold
/// sequence, before modulation. `scrambling_identity` is n_ID selected by
/// the caller from the applicable RRC and RNTI rules.
pub fn scramble_dl_sch_codeword(
    bits: &[u8],
    rnti: u16,
    codeword_index: u8,
    scrambling_identity: u16,
) -> Result<Vec<u8>, DlSchScramblingError> {
    for (index, &value) in bits.iter().enumerate() {
        if value > 1 {
            return Err(DlSchScramblingError::NonBinaryBit { index, value });
        }
    }
    let c_init = dl_sch_scrambling_c_init(rnti, codeword_index, scrambling_identity)?;
    let sequence = gold_sequence(c_init, bits.len()).map_err(DlSchScramblingError::GoldSequence)?;
    Ok(bits
        .iter()
        .zip(sequence)
        .map(|(&bit, scrambling_bit)| bit ^ scrambling_bit)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn si_rnti_initialization_uses_cell_identity_and_codeword_zero() {
        assert_eq!(dl_sch_scrambling_c_init(0xffff, 0, 321), Ok(2_147_451_201));
        assert_eq!(dl_sch_scrambling_c_init(0xffff, 1, 321), Ok(2_147_467_585));
    }

    #[test]
    fn scrambles_bits_with_the_physical_channel_gold_sequence() {
        let bits = [0; 32];
        assert_eq!(
            scramble_dl_sch_codeword(&bits, 0xffff, 0, 321).unwrap(),
            [
                1, 0, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0, 1, 1, 1,
                0, 1, 1, 1,
            ]
        );
        assert_eq!(
            scramble_dl_sch_codeword(&[0; 32], 0xffff, 0, 321).unwrap(),
            scramble_dl_sch_codeword(&[1; 32], 0xffff, 0, 321)
                .unwrap()
                .iter()
                .map(|&bit| bit ^ 1)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn rejects_invalid_bits_and_scrambling_parameters() {
        assert_eq!(
            scramble_dl_sch_codeword(&[0, 2], 1, 0, 1),
            Err(DlSchScramblingError::NonBinaryBit { index: 1, value: 2 })
        );
        assert_eq!(
            dl_sch_scrambling_c_init(1, 2, 1),
            Err(DlSchScramblingError::InvalidCodewordIndex(2))
        );
        assert_eq!(
            dl_sch_scrambling_c_init(1, 0, 1024),
            Err(DlSchScramblingError::InvalidScramblingIdentity(1024))
        );
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
