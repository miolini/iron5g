//! PDSCH modulation from TS 38.211 §7.3.1.2.

use super::Complex64;

const INV_SQRT_2: f64 = core::f64::consts::FRAC_1_SQRT_2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdschModulationError {
    OddBitCount(usize),
    NonBinaryBit { index: usize, value: u8 },
}

/// Map scrambled DL-SCH codeword bits to QPSK symbols in transmission order.
/// The input scrambling stage is separate; each pair maps to
/// `((1-2*b[2i]) + j*(1-2*b[2i+1]))/sqrt(2)` as specified by
/// TS 38.211 §§5.1.3.1 and 7.3.1.2.
pub fn modulate_pdsch_qpsk(bits: &[u8]) -> Result<Vec<Complex64>, PdschModulationError> {
    if bits.len() % 2 != 0 {
        return Err(PdschModulationError::OddBitCount(bits.len()));
    }
    for (index, &value) in bits.iter().enumerate() {
        if value > 1 {
            return Err(PdschModulationError::NonBinaryBit { index, value });
        }
    }
    Ok(bits
        .chunks_exact(2)
        .map(|pair| {
            Complex64::new(
                INV_SQRT_2 * (1.0 - 2.0 * f64::from(pair[0])),
                INV_SQRT_2 * (1.0 - 2.0 * f64::from(pair[1])),
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_all_qpsk_points_with_unit_symbol_energy() {
        let symbols = modulate_pdsch_qpsk(&[0, 0, 0, 1, 1, 0, 1, 1]).unwrap();
        let scale = INV_SQRT_2;
        assert_eq!(
            symbols,
            [
                Complex64::new(scale, scale),
                Complex64::new(scale, -scale),
                Complex64::new(-scale, scale),
                Complex64::new(-scale, -scale),
            ]
        );
        assert!(symbols
            .iter()
            .all(|symbol| (symbol.re * symbol.re + symbol.im * symbol.im - 1.0).abs() < 1e-15));
    }

    #[test]
    fn rejects_invalid_qpsk_input() {
        assert_eq!(
            modulate_pdsch_qpsk(&[0]),
            Err(PdschModulationError::OddBitCount(1))
        );
        assert_eq!(
            modulate_pdsch_qpsk(&[0, 2]),
            Err(PdschModulationError::NonBinaryBit { index: 1, value: 2 })
        );
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
