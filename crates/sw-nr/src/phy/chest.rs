//! Per-slot channel estimation from DM-RS pilots (not flat).
//!
//! 1. Least squares at every pilot RE: `h_ls = y / x`.
//! 2. Frequency interpolation within each pilot symbol (linear between pilot
//!    subcarriers, nearest-pilot extension at the edges).
//! 3. Time interpolation across pilot symbols (linear between the two
//!    surrounding pilot symbols, linear extrapolation from the last two
//!    outside the pilot span, hold if a single pilot symbol exists).
//! 4. Noise variance from the second difference of adjacent pilots in
//!    frequency: `d = h[k-1] - 2 h[k] + h[k+1]` has noise power `6 sigma^2` and
//!    almost no channel content for a smooth channel (bias is documented in
//!    tests).
//!
//! The estimator is an implementation choice, not a spec procedure; TS 38.214
//! only fixes DM-RS placement. Its accuracy is characterised in the unit tests
//! against known frequency-selective and time-varying channels.

use super::Complex64;

#[derive(Debug, Clone, Copy)]
pub struct PilotObservation {
    pub symbol: usize,
    pub subcarrier: usize,
    /// Received (FFT-bin) value.
    pub rx: Complex64,
    /// Transmitted reference value (sequence times weights times beta).
    pub tx: Complex64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ChestError {
    NoPilots,
    PilotOutOfGrid { symbol: usize, subcarrier: usize },
    ZeroReference,
}

#[derive(Debug, Clone)]
pub struct ChannelEstimate {
    /// `h[symbol][subcarrier]`.
    pub h: Vec<Vec<Complex64>>,
    /// Estimated complex noise variance `E|n|^2` per RE at the pilot scale
    /// (`|tx|` normalised); `None` if fewer than 3 pilots per symbol exist.
    pub noise_var: Option<f64>,
}

fn cmul(a: Complex64, b: Complex64) -> Complex64 {
    Complex64::new(a.re * b.re - a.im * b.im, a.re * b.im + a.im * b.re)
}
fn cdiv(a: Complex64, b: Complex64) -> Complex64 {
    let d = b.re * b.re + b.im * b.im;
    Complex64::new(
        (a.re * b.re + a.im * b.im) / d,
        (a.im * b.re - a.re * b.im) / d,
    )
}
fn lerp(a: Complex64, b: Complex64, t: f64) -> Complex64 {
    Complex64::new(a.re + (b.re - a.re) * t, a.im + (b.im - a.im) * t)
}

/// Estimate the channel over an `n_symbols x n_subcarriers` grid.
pub fn estimate_channel(
    pilots: &[PilotObservation],
    n_symbols: usize,
    n_subcarriers: usize,
) -> Result<ChannelEstimate, ChestError> {
    if pilots.is_empty() {
        return Err(ChestError::NoPilots);
    }
    // group by symbol
    let mut symbols: Vec<usize> = pilots.iter().map(|p| p.symbol).collect();
    symbols.sort_unstable();
    symbols.dedup();
    let mut freq_interp: Vec<Vec<Complex64>> = Vec::with_capacity(symbols.len());
    let mut noise_acc = 0.0f64;
    let mut noise_n = 0usize;
    for &sym in &symbols {
        let mut ls: Vec<(usize, Complex64)> = Vec::new();
        for p in pilots.iter().filter(|p| p.symbol == sym) {
            if p.symbol >= n_symbols || p.subcarrier >= n_subcarriers {
                return Err(ChestError::PilotOutOfGrid {
                    symbol: p.symbol,
                    subcarrier: p.subcarrier,
                });
            }
            if p.tx.re == 0.0 && p.tx.im == 0.0 {
                return Err(ChestError::ZeroReference);
            }
            // normalise to unit-modulus reference so noise var is per-RE
            let scale = (p.tx.re * p.tx.re + p.tx.im * p.tx.im).sqrt();
            let unit_tx = Complex64::new(p.tx.re / scale, p.tx.im / scale);
            ls.push((p.subcarrier, cdiv(p.rx, unit_tx)));
        }
        ls.sort_by_key(|(k, _)| *k);
        // noise estimate
        for w in ls.windows(3) {
            let d = Complex64::new(
                w[0].1.re - 2.0 * w[1].1.re + w[2].1.re,
                w[0].1.im - 2.0 * w[1].1.im + w[2].1.im,
            );
            noise_acc += (d.re * d.re + d.im * d.im) / 6.0;
            noise_n += 1;
        }
        // frequency interpolation
        let mut row = vec![Complex64::ZERO; n_subcarriers];
        let mut idx = 0usize;
        for (k, slot) in row.iter_mut().enumerate() {
            while idx + 1 < ls.len() && ls[idx + 1].0 <= k {
                idx += 1;
            }
            *slot = if k <= ls[0].0 {
                ls[0].1
            } else if idx + 1 >= ls.len() {
                ls[ls.len() - 1].1
            } else {
                let (k0, h0) = ls[idx];
                let (k1, h1) = ls[idx + 1];
                lerp(h0, h1, (k - k0) as f64 / (k1 - k0) as f64)
            };
        }
        freq_interp.push(row);
    }
    // time interpolation
    let mut h = vec![vec![Complex64::ZERO; n_subcarriers]; n_symbols];
    for (t, row) in h.iter_mut().enumerate() {
        let after = symbols.partition_point(|&s| s < t);
        for (k, slot) in row.iter_mut().enumerate() {
            *slot = if symbols.len() == 1 {
                freq_interp[0][k]
            } else if after < symbols.len() && symbols[after] == t {
                freq_interp[after][k]
            } else {
                // pick bracketing/extrapolation pair
                let (i0, i1) = if after == 0 {
                    (0, 1)
                } else if after == symbols.len() {
                    (symbols.len() - 2, symbols.len() - 1)
                } else {
                    (after - 1, after)
                };
                let (t0, t1) = (symbols[i0] as f64, symbols[i1] as f64);
                lerp(
                    freq_interp[i0][k],
                    freq_interp[i1][k],
                    (t as f64 - t0) / (t1 - t0),
                )
            };
        }
    }
    Ok(ChannelEstimate {
        h,
        noise_var: if noise_n > 0 {
            Some(noise_acc / noise_n as f64)
        } else {
            None
        },
    })
}

/// Zero-forcing equalisation of one RE. Returns `(y/h, noise_var/|h|^2)`.
pub fn equalize(y: Complex64, h: Complex64, noise_var: f64) -> (Complex64, f64) {
    let p = h.re * h.re + h.im * h.im;
    (cdiv(y, h), noise_var / p.max(1e-30))
}

/// Multiply helper exposed for the PT-RS module.
pub(super) fn complex_mul(a: Complex64, b: Complex64) -> Complex64 {
    cmul(a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lcg(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *state >> 33
    }
    fn gauss(state: &mut u64) -> f64 {
        let u1 = (lcg(state) as f64 + 1.0) / 2147483649.0;
        let u2 = lcg(state) as f64 / 2147483648.0;
        (-2.0 * u1.ln()).sqrt() * (core::f64::consts::TAU * u2).cos()
    }

    /// Two-path channel with Doppler-like phase ramp per symbol.
    fn truth(sym: usize, k: usize, n_sc: usize) -> Complex64 {
        let tau = 0.6; // samples of the second path relative to FFT size
        let a = 2.0 * core::f64::consts::PI * (k as f64) / n_sc as f64 * tau * 3.0;
        let p1 = 2.0 * core::f64::consts::PI * 0.004 * sym as f64; // slow rotation
        let h0 = Complex64::new(1.0, 0.0);
        let h1 = Complex64::new(0.4 * (-a).cos(), 0.4 * (-a).sin());
        let c = Complex64::new(p1.cos(), p1.sin());
        cmul(Complex64::new(h0.re + h1.re, h0.im + h1.im), c)
    }

    fn make(
        n_sc: usize,
        sym_list: &[usize],
        comb: usize,
        noise_var: f64,
        st: &mut u64,
    ) -> Vec<PilotObservation> {
        let mut v = Vec::new();
        for &s in sym_list {
            for k in (0..n_sc).step_by(comb) {
                let ph = (lcg(st) & 3) as f64 * core::f64::consts::FRAC_PI_2 + 0.785;
                let tx = Complex64::new(ph.cos(), ph.sin());
                let h = truth(s, k, n_sc);
                let sd = (noise_var / 2.0).sqrt();
                let rx = cmul(h, tx);
                v.push(PilotObservation {
                    symbol: s,
                    subcarrier: k,
                    rx: Complex64::new(rx.re + sd * gauss(st), rx.im + sd * gauss(st)),
                    tx,
                });
            }
        }
        v
    }

    fn mse(est: &ChannelEstimate, n_sc: usize, from: usize, to: usize) -> f64 {
        let mut e = 0.0;
        let mut n = 0.0;
        for s in from..to {
            for k in 0..n_sc {
                let t = truth(s, k, n_sc);
                let d = est.h[s][k];
                e += (t.re - d.re).powi(2) + (t.im - d.im).powi(2);
                n += 1.0;
            }
        }
        e / n
    }

    #[test]
    fn noiseless_tracking_of_frequency_selective_time_varying_channel() {
        let mut st = 3;
        let pil = make(144, &[2, 11], 2, 0.0, &mut st);
        let est = estimate_channel(&pil, 14, 144).unwrap();
        // interpolation error small (smooth channel), including between and
        // after the two pilot symbols
        assert!(mse(&est, 144, 0, 14) < 5e-3, "{}", mse(&est, 144, 0, 14));
        // pilots themselves are exact
        for p in &pil {
            let h = est.h[p.symbol][p.subcarrier];
            let t = truth(p.symbol, p.subcarrier, 144);
            assert!((h.re - t.re).abs() < 1e-12 && (h.im - t.im).abs() < 1e-12);
        }
    }

    #[test]
    fn beats_flat_estimate_on_selective_channel() {
        let mut st = 5;
        let pil = make(144, &[2], 2, 0.0, &mut st);
        let est = estimate_channel(&pil, 14, 144).unwrap();
        // flat estimate = mean over the pilots
        let mut m = Complex64::ZERO;
        for p in &pil {
            let h = cdiv(p.rx, p.tx);
            m = Complex64::new(m.re + h.re, m.im + h.im);
        }
        m = Complex64::new(m.re / pil.len() as f64, m.im / pil.len() as f64);
        let mut e_flat = 0.0;
        for k in 0..144 {
            let t = truth(2, k, 144);
            e_flat += (t.re - m.re).powi(2) + (t.im - m.im).powi(2);
        }
        e_flat /= 144.0;
        let mut e_est = 0.0;
        for k in 0..144 {
            let t = truth(2, k, 144);
            let d = est.h[2][k];
            e_est += (t.re - d.re).powi(2) + (t.im - d.im).powi(2);
        }
        e_est /= 144.0;
        assert!(e_est < e_flat / 50.0, "{e_est} vs flat {e_flat}");
    }

    #[test]
    fn noise_variance_estimate_is_unbiased_within_20_percent() {
        let mut st = 11;
        for nv in [0.01f64, 0.1] {
            let pil = make(1200, &[2, 7, 11], 2, nv, &mut st);
            let est = estimate_channel(&pil, 14, 1200).unwrap();
            let got = est.noise_var.unwrap();
            // the channel's second difference adds a small bias for nv << 0.01
            assert!((got / nv - 1.0).abs() < 0.2, "nv {nv} got {got}");
        }
    }

    #[test]
    fn noisy_estimate_improves_on_raw_ls_through_interpolation_and_time_averaging() {
        // raw LS error per pilot is `nv`; time interpolation of 2 pilot
        // symbols at the midpoint averages -> about nv/2
        let mut st = 21;
        let nv = 0.05;
        let pil = make(288, &[2, 4], 2, nv, &mut st);
        let est = estimate_channel(&pil, 14, 288).unwrap();
        let mid = mse(&est, 288, 3, 4);
        assert!(mid < 0.7 * nv, "mid-symbol mse {mid}");
    }

    #[test]
    fn errors_and_equalizer() {
        assert_eq!(
            estimate_channel(&[], 14, 12).unwrap_err(),
            ChestError::NoPilots
        );
        let bad = PilotObservation {
            symbol: 20,
            subcarrier: 0,
            rx: Complex64::new(1.0, 0.0),
            tx: Complex64::new(1.0, 0.0),
        };
        assert!(matches!(
            estimate_channel(&[bad], 14, 12),
            Err(ChestError::PilotOutOfGrid { .. })
        ));
        let z = PilotObservation {
            symbol: 1,
            subcarrier: 0,
            rx: Complex64::new(1.0, 0.0),
            tx: Complex64::ZERO,
        };
        assert_eq!(
            estimate_channel(&[z], 14, 12).unwrap_err(),
            ChestError::ZeroReference
        );
        let (y, nv) = equalize(Complex64::new(0.0, 2.0), Complex64::new(0.0, 2.0), 0.4);
        assert!((y.re - 1.0).abs() < 1e-12 && y.im.abs() < 1e-12);
        assert!((nv - 0.1).abs() < 1e-12);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
