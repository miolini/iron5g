//! Single-layer QPSK modulation for the bounded Msg3 PUSCH path.

use super::pdsch_modulation::{modulate_pdsch_qpsk, PdschModulationError};
use super::Complex64;

/// Modulate scrambled Msg3 UL-SCH bits with the TS 38.211 QPSK mapping.
/// The constellation is the same QPSK mapping used for PDSCH; transform
/// precoding, pi/2-BPSK, and higher modulation orders are outside this API.
pub fn modulate_msg3_pusch_qpsk(
    scrambled_bits: &[u8],
) -> Result<Vec<Complex64>, PdschModulationError> {
    modulate_pdsch_qpsk(scrambled_bits)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
