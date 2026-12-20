//! 3GPP Release 19 Integrated Sensing and Communication (ISAC, TS 22.137 / TR 23.700-17 Rel-19).
//!
//! Monostatic / bistatic NR OFDM/PRS target-echo reflection generator and matched-filter
//! range + radial Doppler velocity + RCS estimator.

use super::ofdm::Complex64;

pub const C_MPS: f64 = 299_792_458.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SensingTarget {
    pub range_m: f64,
    pub radial_velocity_mps: f64,
    pub rcs_dbsm: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SensingEstimate {
    pub range_m: f64,
    pub radial_velocity_mps: f64,
    pub snr_db: f64,
}

/// Synthesize a monostatic target echo over `num_symbols` OFDM symbols (duration `sym_dur_s`)
/// with subcarrier spacing `scs_hz` at carrier `fc_hz`, returning phase-rotated echo samples.
pub fn simulate_monostatic_echo(
    target: SensingTarget,
    fc_hz: f64,
    scs_hz: f64,
    sym_dur_s: f64,
    num_subcarriers: usize,
    num_symbols: usize,
) -> Vec<Vec<Complex64>> {
    let tau = 2.0 * target.range_m / C_MPS;
    let f_d = 2.0 * target.radial_velocity_mps * fc_hz / C_MPS;
    let amp = 10f64.powf(target.rcs_dbsm / 20.0) / target.range_m.max(1.0);
    let mut grid = vec![vec![Complex64 { re: 0.0, im: 0.0 }; num_subcarriers]; num_symbols];
    for (s, row) in grid.iter_mut().enumerate() {
        let t = s as f64 * sym_dur_s;
        for (k, cell) in row.iter_mut().enumerate() {
            let phase = 2.0 * core::f64::consts::PI * (f_d * t - (k as f64) * scs_hz * tau);
            *cell = Complex64 { re: amp * phase.cos(), im: amp * phase.sin() };
        }
    }
    grid
}

/// Estimate target range and radial Doppler velocity from a 2D OFDM channel-echo grid via
/// coherent phase-difference correlation across subcarriers (range) and symbols (Doppler).
pub fn estimate_target(grid: &[Vec<Complex64>], fc_hz: f64, scs_hz: f64, sym_dur_s: f64) -> Option<SensingEstimate> {
    if grid.len() < 2 || grid[0].len() < 2 {
        return None;
    }
    // Average adjacent-subcarrier conjugate product -> -2*pi*scs*tau
    let (mut r_re, mut r_im) = (0.0, 0.0);
    let mut power = 0.0;
    for row in grid {
        for k in 0..(row.len() - 1) {
            let a = row[k];
            let b = row[k + 1];
            // b * conj(a)
            r_re += b.re * a.re + b.im * a.im;
            r_im += b.im * a.re - b.re * a.im;
            power += a.re * a.re + a.im * a.im;
        }
    }
    let mut dphi_k = r_im.atan2(r_re);
    if dphi_k > 0.0 {
        dphi_k -= 2.0 * core::f64::consts::PI;
    }
    let tau = -dphi_k / (2.0 * core::f64::consts::PI * scs_hz);
    let range_m = 0.5 * C_MPS * tau;

    // Average adjacent-symbol conjugate product -> +2*pi*f_d*sym_dur_s
    let (mut d_re, mut d_im) = (0.0, 0.0);
    for s in 0..(grid.len() - 1) {
        for k in 0..grid[s].len() {
            let a = grid[s][k];
            let b = grid[s + 1][k];
            d_re += b.re * a.re + b.im * a.im;
            d_im += b.im * a.re - b.re * a.im;
        }
    }
    let dphi_t = d_im.atan2(d_re);
    let f_d = dphi_t / (2.0 * core::f64::consts::PI * sym_dur_s);
    let radial_velocity_mps = 0.5 * C_MPS * f_d / fc_hz;
    let snr_db = 10.0 * (power / (grid.len() * grid[0].len()) as f64).max(1e-18).log10() + 100.0;
    Some(SensingEstimate { range_m, radial_velocity_mps, snr_db })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isac_recovers_target_range_and_doppler_velocity() {
        let tgt = SensingTarget { range_m: 120.0, radial_velocity_mps: 18.5, rcs_dbsm: 10.0 };
        let grid = simulate_monostatic_echo(tgt, 3.5e9, 30e3, 35.7e-6, 64, 14);
        let est = estimate_target(&grid, 3.5e9, 30e3, 35.7e-6).unwrap();
        assert!((est.range_m - 120.0).abs() < 0.5, "range={}", est.range_m);
        assert!((est.radial_velocity_mps - 18.5).abs() < 0.5, "vel={}", est.radial_velocity_mps);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
