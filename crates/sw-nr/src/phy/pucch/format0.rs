//! One-bit PUCCH format 0 for the common resource index 0 profile.
//!
//! Sequence generation and cyclic shifts follow TS 38.211 §§5.2.1, 5.2.2,
//! 6.3.2.2–6.3.2.3; common-resource and ACK/NACK selection follow TS 38.213
//! §§9.2.1, 9.2.3, and 9.2.5. This deliberately does not implement other
//! common resource indices, interlacing, group hopping, SR, or two-bit UCI.

use crate::phy::{
    gold::gold_sequence,
    ofdm::{Complex64, OfdmSlotGrid},
};
use core::f64::consts::TAU;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pucch0Error {
    InvalidProfile,
    WrongGrid,
    Gold,
}

// TS 38.211 Table 5.2.2.2-2, phi(n) for M_ZC=12 (generated from the spec text, see tables.rs).
// The previous hand-typed copy had a wrong u = 1 row.
use super::tables::PHI_12 as PHI;

fn sequence(
    physical_cell_id: u16,
    slot_in_frame: u16,
    symbol: u8,
    m_cs: u8,
) -> Result<[Complex64; 12], Pucch0Error> {
    let u = usize::from(physical_cell_id % 30);
    let bits = gold_sequence(
        u32::from(physical_cell_id),
        8 * 14 * usize::from(slot_in_frame) + 8 * usize::from(symbol) + 8,
    )
    .map_err(|_| Pucch0Error::Gold)?;
    let offset = 8 * 14 * usize::from(slot_in_frame) + 8 * usize::from(symbol);
    let n_cs = (0..8)
        .map(|i| u16::from(bits[offset + i]) << i)
        .sum::<u16>();
    let alpha = TAU * f64::from((u16::from(m_cs) + n_cs) % 12) / 12.0;
    Ok(core::array::from_fn(|n| {
        let phase = f64::from(PHI[u][n]) * core::f64::consts::PI / 4.0 + alpha * n as f64;
        Complex64::new(phase.cos(), phase.sin())
    }))
}

/// Map ACK/NACK to the 12 subcarriers of common PUCCH resource 0 in symbols
/// 12–13. `slot_in_frame` is the μ=1 slot number (0..20).
pub fn map_common_resource0_harq_ack(
    grid: &mut OfdmSlotGrid,
    slot_in_frame: u16,
    physical_cell_id: u16,
    ack: bool,
) -> Result<(), Pucch0Error> {
    if slot_in_frame >= 20
        || physical_cell_id >= 1008
        || grid.symbols.len() != 14
        || grid.config.numerology != 1
    {
        return Err(Pucch0Error::InvalidProfile);
    }
    if grid.config.fft_size < 1272 {
        return Err(Pucch0Error::WrongGrid);
    }
    let m_cs = if ack { 9 } else { 3 };
    for (hop, symbol) in [12_u8, 13].into_iter().enumerate() {
        let seq = sequence(physical_cell_id, slot_in_frame, symbol, m_cs)?;
        let prb = if hop == 0 { 0 } else { 105 };
        for (n, value) in seq.into_iter().enumerate() {
            let carrier_sc = prb * 12 + n;
            let bin =
                (carrier_sc as isize - 106 * 6).rem_euclid(grid.config.fft_size as isize) as usize;
            grid.symbols[usize::from(symbol)][bin] = value;
        }
    }
    Ok(())
}

/// Correlate the two common-resource-0 symbols and decide one HARQ-ACK bit.
/// The supplied grid is the channel's frequency-domain receive grid.
pub fn detect_common_resource0_harq_ack(
    grid: &OfdmSlotGrid,
    slot_in_frame: u16,
    physical_cell_id: u16,
) -> Result<(bool, f64), Pucch0Error> {
    if slot_in_frame >= 20
        || physical_cell_id >= 1008
        || grid.symbols.len() != 14
        || grid.config.numerology != 1
        || grid.config.fft_size < 1272
    {
        return Err(Pucch0Error::InvalidProfile);
    }
    let mut scores = [0.0_f64; 2];
    for (candidate, m_cs) in [3_u8, 9].into_iter().enumerate() {
        for symbol in [12_u8, 13] {
            let seq = sequence(physical_cell_id, slot_in_frame, symbol, m_cs)?;
            let prb = if symbol == 12 { 0 } else { 105 };
            let mut corr = Complex64::ZERO;
            for (n, reference) in seq.into_iter().enumerate() {
                let carrier_sc = prb * 12 + n;
                let bin = (carrier_sc as isize - 106 * 6).rem_euclid(grid.config.fft_size as isize)
                    as usize;
                let received = grid.symbols[usize::from(symbol)][bin];
                corr = Complex64::new(
                    corr.re + received.re * reference.re + received.im * reference.im,
                    corr.im + received.im * reference.re - received.re * reference.im,
                );
            }
            scores[candidate] += corr.re.hypot(corr.im);
        }
    }
    let ack = scores[1] > scores[0];
    let confidence = scores[usize::from(ack)] / scores[usize::from(!ack)].max(f64::MIN_POSITIVE);
    Ok((ack, confidence))
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
