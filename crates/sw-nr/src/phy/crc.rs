//! NR CRC procedures from 3GPP TS 38.212 §5.1.

const CRC24C_POLYNOMIAL: u32 = 0xB2B117;
const CRC24C_MASK: u32 = 0x00FF_FFFF;
const CRC24C_WIDTH: usize = 24;
const CRC24A_POLYNOMIAL: u32 = 0x864cfb;
const CRC24B_POLYNOMIAL: u32 = 0x800063;
const CRC16_POLYNOMIAL: u32 = 0x1021;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum CrcError {
    NonBinaryInput { index: usize, value: u8 },
}

/// Compute the 24 CRC parity bits for BCH transport blocks (CRC24C).
///
/// Input bits are consumed in the order provided, with the first bit as the
/// highest-order bit of the input polynomial. Returned parity is MSB first.
pub fn crc24c_parity(input: &[u8]) -> Result<[u8; CRC24C_WIDTH], CrcError> {
    let mut register = 0_u32;
    for (index, &bit) in input.iter().enumerate() {
        if bit > 1 {
            return Err(CrcError::NonBinaryInput { index, value: bit });
        }
        let feedback = ((register >> 23) as u8) ^ bit;
        register = (register << 1) & CRC24C_MASK;
        if feedback != 0 {
            register ^= CRC24C_POLYNOMIAL;
        }
    }

    Ok(core::array::from_fn(|index| {
        ((register >> (CRC24C_WIDTH - 1 - index)) & 1) as u8
    }))
}

/// Attach the BCH transport-block CRC24C parity bits to an input bit sequence.
pub fn crc24c_attach(input: &[u8]) -> Result<Vec<u8>, CrcError> {
    let parity = crc24c_parity(input)?;
    let mut codeword = Vec::with_capacity(input.len() + CRC24C_WIDTH);
    codeword.extend_from_slice(input);
    codeword.extend_from_slice(&parity);
    Ok(codeword)
}

/// Compute DL-SCH CRC24A parity (TS 38.212 V19.4.0 §§5.1 and 7.2.1).
pub fn crc24a_parity(input: &[u8]) -> Result<[u8; 24], CrcError> {
    let parity = crc_parity(input, CRC24A_POLYNOMIAL, 24)?;
    Ok(core::array::from_fn(|i| ((parity >> (23 - i)) & 1) as u8))
}

/// Compute code-block CRC24B parity (TS 38.212 V19.4.0 §§5.1 and 5.2.2).
pub fn crc24b_parity(input: &[u8]) -> Result<[u8; 24], CrcError> {
    let parity = crc_parity(input, CRC24B_POLYNOMIAL, 24)?;
    Ok(core::array::from_fn(|i| ((parity >> (23 - i)) & 1) as u8))
}

/// Compute the DL-SCH CRC16 parity (TS 38.212 V19.4.0 §§5.1 and 7.2.1).
pub fn crc16_parity(input: &[u8]) -> Result<[u8; 16], CrcError> {
    let parity = crc_parity(input, CRC16_POLYNOMIAL, 16)?;
    Ok(core::array::from_fn(|i| ((parity >> (15 - i)) & 1) as u8))
}

pub(crate) fn crc_parity(input: &[u8], polynomial: u32, width: usize) -> Result<u32, CrcError> {
    let mask = (1_u32 << width) - 1;
    let mut register = 0_u32;
    for (index, &bit) in input.iter().enumerate() {
        if bit > 1 {
            return Err(CrcError::NonBinaryInput { index, value: bit });
        }
        let feedback = ((register >> (width - 1)) as u8) ^ bit;
        register = (register << 1) & mask;
        if feedback != 0 {
            register ^= polynomial;
        }
    }
    Ok(register)
}

pub(crate) fn crc_attach_with_parity(input: &[u8], parity: &[u8]) -> Result<Vec<u8>, CrcError> {
    if let Some((index, &value)) = input.iter().enumerate().find(|(_, bit)| **bit > 1) {
        return Err(CrcError::NonBinaryInput { index, value });
    }
    let mut codeword = Vec::with_capacity(input.len() + parity.len());
    codeword.extend_from_slice(input);
    codeword.extend_from_slice(parity);
    Ok(codeword)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ascii_bits(bytes: &[u8]) -> Vec<u8> {
        bytes
            .iter()
            .flat_map(|byte| (0..8).rev().map(move |bit| (byte >> bit) & 1))
            .collect()
    }

    #[test]
    fn crc24c_matches_fixed_msb_first_check_vector() {
        let bits = ascii_bits(b"123456789");
        let expected = [
            1, 1, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1,
        ];
        assert_eq!(crc24c_parity(&bits), Ok(expected));
    }

    #[test]
    fn attached_codeword_has_zero_crc_remainder() {
        let payload = ascii_bits(b"NR BCH transport block");
        let codeword = crc24c_attach(&payload).unwrap();
        assert_eq!(crc24c_parity(&codeword), Ok([0; CRC24C_WIDTH]));
        assert_eq!(&codeword[..payload.len()], payload);
    }

    #[test]
    fn rejects_non_binary_input_with_index() {
        assert_eq!(
            crc24c_parity(&[0, 1, 2]),
            Err(CrcError::NonBinaryInput { index: 2, value: 2 })
        );
    }

    #[test]
    fn dl_sch_crc_polynomials_match_independent_check_values() {
        let bits = ascii_bits(b"123456789");
        assert_eq!(
            crc24a_parity(&bits).unwrap().to_vec(),
            bits_msb(0xcde703, 24)
        );
        assert_eq!(
            crc24b_parity(&bits).unwrap().to_vec(),
            bits_msb(0x23ef52, 24)
        );
        assert_eq!(crc16_parity(&bits).unwrap().to_vec(), bits_msb(0x31c3, 16));
    }

    fn bits_msb(value: u32, width: usize) -> Vec<u8> {
        (0..width)
            .map(|index| ((value >> (width - 1 - index)) & 1) as u8)
            .collect()
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
