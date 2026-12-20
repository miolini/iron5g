//! 31-bit Gold sequence generator from 3GPP TS 38.211 §5.2.1.

const NC: usize = 1600;
const REGISTER_LEN: usize = 31;
const C_INIT_LIMIT: u32 = 1 << 31;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum GoldSequenceError {
    InitializationOutOfRange(u32),
    LengthOverflow,
}

/// Generate `length` bits of the TS 38.211 pseudo-random sequence.
pub fn gold_sequence(c_init: u32, length: usize) -> Result<Vec<u8>, GoldSequenceError> {
    if c_init >= C_INIT_LIMIT {
        return Err(GoldSequenceError::InitializationOutOfRange(c_init));
    }
    let state_len = NC
        .checked_add(length)
        .and_then(|n| n.checked_add(REGISTER_LEN))
        .ok_or(GoldSequenceError::LengthOverflow)?;
    let mut x1 = vec![0_u8; state_len];
    let mut x2 = vec![0_u8; state_len];
    x1[0] = 1;
    for (bit, state) in x2.iter_mut().take(REGISTER_LEN).enumerate() {
        *state = ((c_init >> bit) & 1) as u8;
    }

    for n in 0..(NC + length) {
        x1[n + REGISTER_LEN] = x1[n + 3] ^ x1[n];
        x2[n + REGISTER_LEN] = x2[n + 3] ^ x2[n + 2] ^ x2[n + 1] ^ x2[n];
    }

    Ok((0..length).map(|n| x1[n + NC] ^ x2[n + NC]).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gold_sequence_matches_independently_calculated_prefixes() {
        assert_eq!(
            gold_sequence(0, 32).unwrap(),
            [
                0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 1,
                1, 0, 1, 0,
            ]
        );
        assert_eq!(
            gold_sequence(1, 32).unwrap(),
            [
                0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1,
                0, 1, 0, 0,
            ]
        );
    }

    #[test]
    fn rejects_initialization_values_outside_31_bits() {
        assert_eq!(
            gold_sequence(C_INIT_LIMIT, 1),
            Err(GoldSequenceError::InitializationOutOfRange(C_INIT_LIMIT))
        );
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
