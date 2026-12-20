//! Shared helpers of the PUCCH formats: modulation (TS 38.211 5.1), detection thresholds.

use super::cx::Cx;
use core::f64::consts::FRAC_1_SQRT_2;

/// QPSK (5.1.3): `d = ((1 - 2 b0) + j (1 - 2 b1)) / sqrt 2`.
pub fn qpsk(b0: u8, b1: u8) -> Cx {
    Cx::new((1.0 - 2.0 * b0 as f64) * FRAC_1_SQRT_2, (1.0 - 2.0 * b1 as f64) * FRAC_1_SQRT_2)
}
/// BPSK (5.1.2): `d = ((1 - 2 b) + j (1 - 2 b)) / sqrt 2`.
pub fn bpsk(b: u8) -> Cx {
    qpsk(b, b)
}
/// pi/2-BPSK (5.1.1): `d(i) = e^{j pi/2 (i mod 2)} ((1 - 2 b) + j (1 - 2 b)) / sqrt 2`.
pub fn pi2_bpsk(i: usize, b: u8) -> Cx {
    let rot = if i % 2 == 0 { Cx::ONE } else { Cx::new(0.0, 1.0) };
    rot * bpsk(b)
}

/// `P(Gamma(k, 1) > t)`: tail of the sum of `k` unit-mean exponentials (noise-only energy statistic).
pub fn gamma_tail(k: usize, t: f64) -> f64 {
    let mut term = 1.0;
    let mut sum = 1.0;
    for i in 1..k {
        term *= t / i as f64;
        sum += term;
    }
    (-t).exp() * sum
}

/// Smallest threshold `t` with `n_hyp * P(Gamma(k) > t) <= p_fa` (union bound over the hypotheses).
pub fn fa_threshold(k: usize, n_hyp: usize, p_fa: f64) -> f64 {
    let (mut lo, mut hi) = (0.0f64, 200.0f64);
    for _ in 0..80 {
        let mid = 0.5 * (lo + hi);
        if n_hyp as f64 * gamma_tail(k, mid) > p_fa {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    hi
}

/// LLR (`> 0` means bit 0) of one QPSK bit from the equalised value `x` (real or imaginary part)
/// and the post-equalisation noise variance `nv` (complex, per RE).
pub fn qpsk_llr(x: f64, nv: f64) -> f64 {
    2.0 * 2f64.sqrt() * x / nv
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gamma_tail_known_values() {
        assert!((gamma_tail(1, 2.0) - (-2.0f64).exp()).abs() < 1e-12);
        // P(Gamma(2,1) > 3) = e^-3 (1 + 3)
        assert!((gamma_tail(2, 3.0) - 4.0 * (-3.0f64).exp()).abs() < 1e-12);
        let t = fa_threshold(2, 8, 0.01);
        assert!((8.0 * gamma_tail(2, t) - 0.01).abs() < 1e-6);
    }
    #[test]
    fn constellations_unit_energy() {
        for b in 0..4u8 {
            assert!((qpsk(b & 1, b >> 1).norm_sqr() - 1.0).abs() < 1e-12);
        }
        assert!((pi2_bpsk(1, 1).norm_sqr() - 1.0).abs() < 1e-12);
        assert_eq!(pi2_bpsk(0, 0), bpsk(0));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
