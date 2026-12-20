//! Transform precoding for DFT-s-OFDM PUSCH (TS 38.211 6.3.1.4).
//!
//! `z(l*M + k) = 1/sqrt(M) * sum_{i=0}^{M-1} d(l*M + i) e^{-j 2 pi i k / M}`
//! with `M = M_RB * 12` and `M_RB = 2^a * 3^b * 5^c` (6.3.1.4, 6.1.2.2
//! constraint on the allocation). Naive O(M^2) DFT with exact twiddles is used
//! (M <= 3300); an FFT would be an optimisation, not a behaviour change.
//! `deprecode` is the inverse used by the gNB receiver after equalisation.

use super::Complex64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrecodeError {
    /// Allocation size is not of the form 2^a 3^b 5^c RBs.
    InvalidRbCount(usize),
    /// Input length is not a multiple of M.
    LengthNotMultiple { len: usize, m: usize },
}

/// Whether `n_rb` is an allowed DFT-s-OFDM PUSCH allocation size.
pub fn is_valid_rb_count(n_rb: usize) -> bool {
    if n_rb == 0 || n_rb > 275 {
        return false;
    }
    let mut n = n_rb;
    for p in [2usize, 3, 5] {
        while n % p == 0 {
            n /= p;
        }
    }
    n == 1
}

fn dft(input: &[Complex64], inverse: bool) -> Vec<Complex64> {
    let m = input.len();
    let sign = if inverse { 1.0 } else { -1.0 };
    let scale = 1.0 / (m as f64).sqrt();
    let tw: Vec<(f64, f64)> = (0..m)
        .map(|n| {
            let a = sign * core::f64::consts::TAU * n as f64 / m as f64;
            (a.cos(), a.sin())
        })
        .collect();
    (0..m)
        .map(|k| {
            let (mut re, mut im) = (0.0, 0.0);
            for (i, x) in input.iter().enumerate() {
                let (c, s) = tw[(i * k) % m];
                re += x.re * c - x.im * s;
                im += x.re * s + x.im * c;
            }
            Complex64::new(re * scale, im * scale)
        })
        .collect()
}

fn apply(
    symbols: &[Complex64],
    n_rb: usize,
    inverse: bool,
) -> Result<Vec<Complex64>, PrecodeError> {
    if !is_valid_rb_count(n_rb) {
        return Err(PrecodeError::InvalidRbCount(n_rb));
    }
    let m = n_rb * 12;
    if symbols.len() % m != 0 {
        return Err(PrecodeError::LengthNotMultiple {
            len: symbols.len(),
            m,
        });
    }
    Ok(symbols
        .chunks_exact(m)
        .flat_map(|c| dft(c, inverse))
        .collect())
}

/// Transform-precode modulation symbols `d` into `z` (per OFDM symbol blocks of
/// `M = 12 * n_rb`).
pub fn precode(d: &[Complex64], n_rb: usize) -> Result<Vec<Complex64>, PrecodeError> {
    apply(d, n_rb, false)
}

/// Inverse of [`precode`].
pub fn deprecode(z: &[Complex64], n_rb: usize) -> Result<Vec<Complex64>, PrecodeError> {
    apply(z, n_rb, true)
}

#[cfg(test)]
mod tests {
    use super::super::pdsch_link::Rng;
    use super::super::qam::{modulate, Modulation};
    use super::*;

    #[test]
    fn valid_sizes_follow_2_3_5_rule() {
        let valid: Vec<usize> = (1..=30).filter(|&n| is_valid_rb_count(n)).collect();
        assert_eq!(
            valid,
            vec![1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 15, 16, 18, 20, 24, 25, 27, 30]
        );
        assert!(!is_valid_rb_count(7) && !is_valid_rb_count(0) && !is_valid_rb_count(276));
        assert!(is_valid_rb_count(270) && is_valid_rb_count(256) && is_valid_rb_count(243));
        assert_eq!(
            precode(&[Complex64::ZERO; 84], 7),
            Err(PrecodeError::InvalidRbCount(7))
        );
        assert_eq!(
            precode(&[Complex64::ZERO; 13], 1),
            Err(PrecodeError::LengthNotMultiple { len: 13, m: 12 })
        );
    }

    #[test]
    fn roundtrip_and_energy_preserved() {
        let mut rng = Rng::new(2);
        for n_rb in [1usize, 3, 5, 8] {
            let m = n_rb * 12;
            let bits: Vec<u8> = (0..m * 2 * 2)
                .map(|_| (rng.next_u64() >> 63) as u8)
                .collect();
            let d = modulate(Modulation::Qpsk, &bits).unwrap();
            let z = precode(&d, n_rb).unwrap();
            let ed: f64 = d.iter().map(|x| x.re * x.re + x.im * x.im).sum();
            let ez: f64 = z.iter().map(|x| x.re * x.re + x.im * x.im).sum();
            assert!((ed - ez).abs() < 1e-9 * ed);
            let back = deprecode(&z, n_rb).unwrap();
            for (a, b) in d.iter().zip(&back) {
                assert!((a.re - b.re).abs() < 1e-9 && (a.im - b.im).abs() < 1e-9);
            }
        }
    }

    #[test]
    fn dc_symbol_goes_to_dc_bin_with_sqrt_m_gain() {
        let m = 12;
        let d = vec![Complex64::new(1.0, 0.0); m];
        let z = precode(&d, 1).unwrap();
        assert!((z[0].re - (m as f64).sqrt()).abs() < 1e-12);
        assert!(z[1..]
            .iter()
            .all(|x| x.re.abs() < 1e-12 && x.im.abs() < 1e-12));
    }

    /// Peak-to-average power ratio of the (4x oversampled) time-domain
    /// waveform of one DFT-s-OFDM block.
    fn papr(z: &[Complex64]) -> f64 {
        let m = z.len();
        let n = 4 * m;
        let mut p = Vec::with_capacity(n);
        for t in 0..n {
            let (mut re, mut im) = (0.0, 0.0);
            for (k, x) in z.iter().enumerate() {
                let a = core::f64::consts::TAU * (k * t) as f64 / n as f64;
                re += x.re * a.cos() - x.im * a.sin();
                im += x.re * a.sin() + x.im * a.cos();
            }
            p.push(re * re + im * im);
        }
        let mean = p.iter().sum::<f64>() / n as f64;
        p.iter().cloned().fold(0.0, f64::max) / mean
    }

    #[test]
    fn pi2_bpsk_has_lower_papr_than_qpsk_after_precoding() {
        // The reason pi/2-BPSK exists (TS 38.211 6.3.1.2): mean PAPR over
        // random blocks is lower than for QPSK with the same precoder.
        let mut rng = Rng::new(7);
        let (mut sum_b, mut sum_q) = (0.0, 0.0);
        let blocks = 40;
        for _ in 0..blocks {
            let bits_b: Vec<u8> = (0..24).map(|_| (rng.next_u64() >> 63) as u8).collect();
            let bits_q: Vec<u8> = (0..48).map(|_| (rng.next_u64() >> 63) as u8).collect();
            let zb = precode(&modulate(Modulation::PiOver2Bpsk, &bits_b).unwrap(), 2).unwrap();
            let zq = precode(&modulate(Modulation::Qpsk, &bits_q).unwrap(), 2).unwrap();
            sum_b += papr(&zb);
            sum_q += papr(&zq);
        }
        assert!(
            sum_b < sum_q,
            "pi/2-BPSK mean PAPR {} vs QPSK {}",
            sum_b / blocks as f64,
            sum_q / blocks as f64
        );
    }

    #[test]
    fn pusch_dft_s_ofdm_chain_round_trips_pi2_bpsk() {
        let bits: Vec<u8> = (0..24).map(|i| (i % 2) as u8).collect();
        let tx = pusch_dft_s_ofdm_tx(&bits, 2, true).unwrap();
        let rx = deprecode(&tx, 2).unwrap();
        assert_eq!(rx.len(), 24);
        let orig = modulate(Modulation::PiOver2Bpsk, &bits).unwrap();
        for (a, b) in rx.iter().zip(&orig) {
            assert!((a.re - b.re).abs() < 1e-9 && (a.im - b.im).abs() < 1e-9);
        }
    }
}

/// End-to-end PUSCH DFT-s-OFDM modulation ($\pi/2$-BPSK or QPSK) + transform precoding (`PHY-088`).
pub fn pusch_dft_s_ofdm_tx(bits: &[u8], m_rb: usize, pi2_bpsk: bool) -> Result<Vec<Complex64>, PrecodeError> {
    let m = if pi2_bpsk { crate::phy::qam::Modulation::PiOver2Bpsk } else { crate::phy::qam::Modulation::Qpsk };
    let syms = crate::phy::qam::modulate(m, bits).map_err(|_| PrecodeError::LengthNotMultiple { len: bits.len(), m: m_rb * 12 })?;
    precode(&syms, m_rb)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
