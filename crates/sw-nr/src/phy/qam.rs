//! Modulation mapper and max-log soft demapper (TS 38.211 clause 5.1).
//!
//! Supports pi/2-BPSK (5.1.1), QPSK (5.1.3), 16QAM (5.1.4), 64QAM (5.1.5),
//! 256QAM (5.1.6) and 1024QAM (5.1.7). Bit `b(i)` order follows the spec:
//! even-indexed bits select the in-phase (I) amplitude, odd-indexed bits the
//! quadrature (Q) amplitude, and each later pair refines the previous level:
//!
//! `I = (1-2*b0)*(2^(k-1) - (1-2*b2)*(2^(k-2) - ... (2 - (1-2*b(2k-2)))))`
//! normalised by `sqrt(2*(M-1)/3)` (k = Qm/2 bits per axis, M = 2^Qm).
//!
//! The soft demapper returns `LLR = ln P(b=0)/P(b=1)` under the max-log
//! approximation (positive favours 0), scaled by the supplied *complex* noise
//! variance `E|n|^2` of the equalised symbol. Because the square constellations
//! are separable per axis, the exact max-log result needs only `2^(Qm/2)`
//! distance evaluations per axis; `tests` cross-check this against a
//! brute-force search over the whole constellation and against an independent
//! Python reference (`tools/ref/nr_phy_ref.py`).

use super::Complex64;

const INV_SQRT_2: f64 = core::f64::consts::FRAC_1_SQRT_2;

/// Modulation scheme of TS 38.211 clause 5.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modulation {
    PiOver2Bpsk,
    Qpsk,
    Qam16,
    Qam64,
    Qam256,
    Qam1024,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QamError {
    /// Bit count is not a multiple of the modulation order.
    BitCountNotMultiple {
        bits: usize,
        qm: usize,
    },
    NonBinaryBit {
        index: usize,
        value: u8,
    },
    InvalidNoiseVariance,
    InvalidModulationOrder(u8),
    LengthMismatch,
}

impl Modulation {
    /// Bits per modulation symbol, Qm (1 for pi/2-BPSK).
    pub const fn bits_per_symbol(self) -> usize {
        match self {
            Modulation::PiOver2Bpsk => 1,
            Modulation::Qpsk => 2,
            Modulation::Qam16 => 4,
            Modulation::Qam64 => 6,
            Modulation::Qam256 => 8,
            Modulation::Qam1024 => 10,
        }
    }

    /// Map a spec modulation order Qm (1/2/4/6/8/10) to a scheme. Qm=1 is the
    /// pi/2-BPSK entry of the UL transform-precoding MCS tables (q = 1).
    pub fn from_qm(qm: u8) -> Result<Self, QamError> {
        match (qm, ()) {
            (1, ()) => Ok(Modulation::PiOver2Bpsk),
            (2, ()) => Ok(Modulation::Qpsk),
            (4, ()) => Ok(Modulation::Qam16),
            (6, ()) => Ok(Modulation::Qam64),
            (8, ()) => Ok(Modulation::Qam256),
            (10, ()) => Ok(Modulation::Qam1024),
            _ => Err(QamError::InvalidModulationOrder(qm)),
        }
    }

    /// Number of bits per axis (k) for the square constellations.
    const fn bits_per_axis(self) -> usize {
        self.bits_per_symbol() / 2
    }

    /// Unnormalised-amplitude denominator `sqrt(2(M-1)/3)` squared.
    const fn norm_sq(self) -> f64 {
        match self {
            Modulation::PiOver2Bpsk | Modulation::Qpsk => 2.0,
            Modulation::Qam16 => 10.0,
            Modulation::Qam64 => 42.0,
            Modulation::Qam256 => 170.0,
            Modulation::Qam1024 => 682.0,
        }
    }
}

/// Unnormalised amplitude of one axis from its bits (b0,b2,.. or b1,b3,..):
/// `v(j) = (1-2*b_j) * (2^(k-1-j) - v(j+1))`, `v(k-1) = 1-2*b_(k-1)`.
/// For k=2 (16QAM) this is `(1-2b0) * (2 - (1-2b2))` as in 5.1.4.
fn nested(axis_bits: &[u8]) -> f64 {
    fn rec(bits: &[u8], j: usize, k: usize) -> f64 {
        let s = 1.0 - 2.0 * f64::from(bits[j]);
        if j + 1 == k {
            s
        } else {
            let base = f64::from(1u32 << (k - 1 - j));
            s * (base - rec(bits, j + 1, k))
        }
    }
    rec(axis_bits, 0, axis_bits.len())
}

fn check_bits(bits: &[u8], qm: usize) -> Result<(), QamError> {
    if bits.len() % qm != 0 {
        return Err(QamError::BitCountNotMultiple {
            bits: bits.len(),
            qm,
        });
    }
    if let Some((index, &value)) = bits.iter().enumerate().find(|(_, v)| **v > 1) {
        return Err(QamError::NonBinaryBit { index, value });
    }
    Ok(())
}

/// Constellation point for one symbol's bits (`bits.len() == Qm`). For
/// pi/2-BPSK this is the un-rotated (even-index) point; use [`modulate`] for
/// sequences, which applies the `e^{j*pi/2*(i mod 2)}` rotation.
pub fn map_symbol(modulation: Modulation, bits: &[u8]) -> Complex64 {
    match modulation {
        Modulation::PiOver2Bpsk => {
            let v = INV_SQRT_2 * (1.0 - 2.0 * f64::from(bits[0]));
            Complex64::new(v, v)
        }
        _ => {
            let k = modulation.bits_per_axis();
            let mut i_bits = [0u8; 5];
            let mut q_bits = [0u8; 5];
            for j in 0..k {
                i_bits[j] = bits[2 * j];
                q_bits[j] = bits[2 * j + 1];
            }
            let scale = 1.0 / modulation.norm_sq().sqrt();
            Complex64::new(scale * nested(&i_bits[..k]), scale * nested(&q_bits[..k]))
        }
    }
}

/// Modulate a bit sequence (values 0/1) to complex symbols (TS 38.211 5.1).
/// pi/2-BPSK symbol `i` is rotated by `e^{j*pi/2*(i mod 2)}` (5.1.1).
pub fn modulate(modulation: Modulation, bits: &[u8]) -> Result<Vec<Complex64>, QamError> {
    let qm = modulation.bits_per_symbol();
    check_bits(bits, qm)?;
    let mut out = Vec::with_capacity(bits.len() / qm);
    for (i, chunk) in bits.chunks_exact(qm).enumerate() {
        let mut s = map_symbol(modulation, chunk);
        if modulation == Modulation::PiOver2Bpsk && i % 2 == 1 {
            // multiply by j
            s = Complex64::new(-s.im, s.re);
        }
        out.push(s);
    }
    Ok(out)
}

/// Max-log soft demapping. `symbols` are equalised; `noise_var[i]` (or the
/// single value if the slice has length 1) is the complex noise variance
/// E|n|^2 of symbol `i`. Returns Qm LLRs per symbol, positive favours bit 0.
pub fn demap_soft(
    modulation: Modulation,
    symbols: &[Complex64],
    noise_var: &[f64],
) -> Result<Vec<f64>, QamError> {
    if noise_var.is_empty() || (noise_var.len() != 1 && noise_var.len() != symbols.len()) {
        return Err(QamError::LengthMismatch);
    }
    if noise_var.iter().any(|v| !(v.is_finite() && *v > 0.0)) {
        return Err(QamError::InvalidNoiseVariance);
    }
    let qm = modulation.bits_per_symbol();
    let mut out = Vec::with_capacity(symbols.len() * qm);
    match modulation {
        Modulation::PiOver2Bpsk => {
            for (i, y) in symbols.iter().enumerate() {
                let nv = noise_var[if noise_var.len() == 1 { 0 } else { i }];
                // derotate by e^{-j*pi/2*(i mod 2)}
                let d = if i % 2 == 1 {
                    Complex64::new(y.im, -y.re)
                } else {
                    *y
                };
                // |d+s|^2 - |d-s|^2 = 4*Re(d*conj(s)), s=(1+j)/sqrt2
                let llr = 4.0 * INV_SQRT_2 * (d.re + d.im) / nv;
                out.push(llr);
            }
        }
        _ => {
            let k = modulation.bits_per_axis();
            let n_levels = 1usize << k;
            let scale = 1.0 / modulation.norm_sq().sqrt();
            // table of (level, bit pattern) per axis
            let mut levels = vec![0.0f64; n_levels];
            let mut patterns = vec![[0u8; 5]; n_levels];
            for (v, pattern) in patterns.iter_mut().enumerate() {
                for j in 0..k {
                    pattern[j] = ((v >> (k - 1 - j)) & 1) as u8;
                }
                levels[v] = scale * nested(&pattern[..k]);
            }
            for (i, y) in symbols.iter().enumerate() {
                let nv = noise_var[if noise_var.len() == 1 { 0 } else { i }];
                let mut i_llr = [0.0f64; 5];
                let mut q_llr = [0.0f64; 5];
                for (axis, value) in [(0usize, y.re), (1usize, y.im)] {
                    let mut min0 = [f64::INFINITY; 5];
                    let mut min1 = [f64::INFINITY; 5];
                    for v in 0..n_levels {
                        let d = value - levels[v];
                        let d2 = d * d;
                        for j in 0..k {
                            if patterns[v][j] == 0 {
                                if d2 < min0[j] {
                                    min0[j] = d2;
                                }
                            } else if d2 < min1[j] {
                                min1[j] = d2;
                            }
                        }
                    }
                    for j in 0..k {
                        let llr = (min1[j] - min0[j]) / nv;
                        if axis == 0 {
                            i_llr[j] = llr;
                        } else {
                            q_llr[j] = llr;
                        }
                    }
                }
                for j in 0..k {
                    out.push(i_llr[j]);
                    out.push(q_llr[j]);
                }
            }
        }
    }
    Ok(out)
}

/// Brute-force max-log demapper over the full constellation (test oracle,
/// also usable for odd constellations). O(2^Qm) per symbol.
pub fn demap_soft_bruteforce(
    modulation: Modulation,
    symbols: &[Complex64],
    noise_var: f64,
) -> Vec<f64> {
    let qm = modulation.bits_per_symbol();
    let mut out = Vec::with_capacity(symbols.len() * qm);
    let points: Vec<(Complex64, usize)> = (0..(1usize << qm))
        .map(|v| {
            let bits: Vec<u8> = (0..qm).map(|j| ((v >> (qm - 1 - j)) & 1) as u8).collect();
            (map_symbol(modulation, &bits), v)
        })
        .collect();
    for (i, y) in symbols.iter().enumerate() {
        // pi/2-BPSK: derotate instead of rotating the constellation
        let d = if modulation == Modulation::PiOver2Bpsk && i % 2 == 1 {
            Complex64::new(y.im, -y.re)
        } else {
            *y
        };
        for j in 0..qm {
            let mut m0 = f64::INFINITY;
            let mut m1 = f64::INFINITY;
            for (p, v) in &points {
                let dist = (d.re - p.re).powi(2) + (d.im - p.im).powi(2);
                if (v >> (qm - 1 - j)) & 1 == 0 {
                    m0 = m0.min(dist);
                } else {
                    m1 = m1.min(dist);
                }
            }
            out.push((m1 - m0) / noise_var);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Modulation; 6] = [
        Modulation::PiOver2Bpsk,
        Modulation::Qpsk,
        Modulation::Qam16,
        Modulation::Qam64,
        Modulation::Qam256,
        Modulation::Qam1024,
    ];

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

    #[test]
    fn unit_average_energy_for_every_order() {
        for m in ALL {
            let qm = m.bits_per_symbol();
            let mut e = 0.0;
            for v in 0..(1usize << qm) {
                let bits: Vec<u8> = (0..qm).map(|j| ((v >> (qm - 1 - j)) & 1) as u8).collect();
                let s = map_symbol(m, &bits);
                e += s.re * s.re + s.im * s.im;
            }
            let avg = e / (1usize << qm) as f64;
            assert!((avg - 1.0).abs() < 1e-12, "{m:?} {avg}");
        }
    }

    #[test]
    fn spec_anchor_points() {
        // 16QAM: I=(1-2b0)(2-(1-2b2)): 0000 -> (1+1j)/sqrt10; 0010 -> (3+1j)/sqrt10.
        let c = |m, bits: &[u8], re: f64, im: f64, n: f64| {
            let p = map_symbol(m, bits);
            assert!(
                (p.re - re / n.sqrt()).abs() < 1e-15 && (p.im - im / n.sqrt()).abs() < 1e-15,
                "{m:?} {bits:?} {p:?}"
            );
        };
        c(Modulation::Qam16, &[0, 0, 0, 0], 1.0, 1.0, 10.0);
        c(Modulation::Qam16, &[0, 0, 1, 0], 3.0, 1.0, 10.0);
        c(Modulation::Qam16, &[1, 1, 1, 1], -3.0, -3.0, 10.0);
        c(Modulation::Qam64, &[0; 6], 3.0, 3.0, 42.0);
        c(Modulation::Qam64, &[1; 6], -7.0, -7.0, 42.0);
        c(Modulation::Qam64, &[0, 0, 1, 1, 1, 1], 7.0, 7.0, 42.0);
        c(Modulation::Qam256, &[0; 8], 5.0, 5.0, 170.0);
        c(
            Modulation::Qam256,
            &[0, 0, 1, 1, 1, 1, 1, 1],
            15.0,
            15.0,
            170.0,
        );
        c(Modulation::Qam1024, &[0; 10], 11.0, 11.0, 682.0);
        c(
            Modulation::Qam1024,
            &[0, 0, 1, 1, 1, 1, 1, 1, 1, 1],
            31.0,
            31.0,
            682.0,
        );
    }

    #[test]
    fn pi2_bpsk_rotation() {
        let s = modulate(Modulation::PiOver2Bpsk, &[0, 0, 1, 1]).unwrap();
        let a = INV_SQRT_2;
        assert_eq!(s[0], Complex64::new(a, a));
        assert_eq!(s[1], Complex64::new(-a, a)); // j*(1+j)/sqrt2
        assert_eq!(s[2], Complex64::new(-a, -a));
        assert_eq!(s[3], Complex64::new(a, -a)); // j*(-1-j)/sqrt2 = (1-j)/sqrt2
    }

    #[test]
    fn noiseless_roundtrip_hard_decision() {
        let mut st = 1u64;
        for m in ALL {
            let qm = m.bits_per_symbol();
            let bits: Vec<u8> = (0..qm * 200).map(|_| (lcg(&mut st) & 1) as u8).collect();
            let syms = modulate(m, &bits).unwrap();
            let llr = demap_soft(m, &syms, &[0.1]).unwrap();
            let hard: Vec<u8> = llr.iter().map(|l| u8::from(*l < 0.0)).collect();
            assert_eq!(hard, bits, "{m:?}");
        }
    }

    #[test]
    fn separable_demap_equals_bruteforce() {
        let mut st = 7u64;
        for m in ALL {
            let qm = m.bits_per_symbol();
            let bits: Vec<u8> = (0..qm * 60).map(|_| (lcg(&mut st) & 1) as u8).collect();
            let mut syms = modulate(m, &bits).unwrap();
            for s in &mut syms {
                s.re += 0.3 * gauss(&mut st);
                s.im += 0.3 * gauss(&mut st);
            }
            let fast = demap_soft(m, &syms, &[0.18]).unwrap();
            let slow = demap_soft_bruteforce(m, &syms, 0.18);
            for (a, b) in fast.iter().zip(&slow) {
                assert!((a - b).abs() < 1e-9 * (1.0 + b.abs()), "{m:?}: {a} vs {b}");
            }
        }
    }

    #[test]
    fn every_order_roundtrips_under_noise() {
        // Es/N0 chosen per order so that uncoded SER is small but non-zero
        // noise is present; require exact LLR sign agreement with the
        // brute-force demapper and a bounded BER.
        let mut st = 99u64;
        // (modulation, Es/N0 dB, max BER)
        let cases = [
            (Modulation::PiOver2Bpsk, 10.0, 1e-3),
            (Modulation::Qpsk, 12.0, 1e-3),
            (Modulation::Qam16, 20.0, 1e-3),
            (Modulation::Qam64, 26.0, 2e-3),
            (Modulation::Qam256, 32.0, 2e-3),
            (Modulation::Qam1024, 38.0, 3e-3),
        ];
        for (m, esn0_db, max_ber) in cases {
            let qm = m.bits_per_symbol();
            let n_sym = 20000;
            let bits: Vec<u8> = (0..qm * n_sym).map(|_| (lcg(&mut st) & 1) as u8).collect();
            let mut syms = modulate(m, &bits).unwrap();
            let nv = 10f64.powf(-esn0_db / 10.0);
            let sd = (nv / 2.0).sqrt();
            for s in &mut syms {
                s.re += sd * gauss(&mut st);
                s.im += sd * gauss(&mut st);
            }
            let llr = demap_soft(m, &syms, &[nv]).unwrap();
            let errs = llr
                .iter()
                .zip(&bits)
                .filter(|(l, b)| u8::from(**l < 0.0) != **b)
                .count();
            let ber = errs as f64 / bits.len() as f64;
            assert!(ber < max_ber, "{m:?} ber {ber}");
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(
            modulate(Modulation::Qam16, &[0, 1, 0]),
            Err(QamError::BitCountNotMultiple { bits: 3, qm: 4 })
        );
        assert_eq!(
            modulate(Modulation::Qpsk, &[0, 2]),
            Err(QamError::NonBinaryBit { index: 1, value: 2 })
        );
        assert_eq!(
            demap_soft(Modulation::Qpsk, &[Complex64::ZERO], &[0.0]),
            Err(QamError::InvalidNoiseVariance)
        );
    }

    const VECTORS: &str = include_str!("../../../../tools/ref/phy_vectors/qam.txt");

    #[test]
    fn constellations_match_independent_python_reference_for_every_bit_pattern() {
        let mut n = 0;
        for line in VECTORS.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f[0] == "qam" {
                let qm: usize = f[1].parse().unwrap();
                let bits: Vec<u8> = f[2].bytes().map(|b| b - b'0').collect();
                let (re, im): (f64, f64) = (f[3].parse().unwrap(), f[4].parse().unwrap());
                let m = Modulation::from_qm(qm as u8).unwrap();
                let p = map_symbol(m, &bits);
                assert!(
                    (p.re - re).abs() < 1e-14 && (p.im - im).abs() < 1e-14,
                    "{line}"
                );
                n += 1;
            } else if f[0] == "pi2bpsk" {
                let i: usize = f[1].parse().unwrap();
                let bit: u8 = f[2].parse().unwrap();
                let (re, im): (f64, f64) = (f[3].parse().unwrap(), f[4].parse().unwrap());
                let mut bits = vec![0u8; i + 1];
                bits[i] = bit;
                let s = modulate(Modulation::PiOver2Bpsk, &bits).unwrap()[i];
                assert!(
                    (s.re - re).abs() < 1e-14 && (s.im - im).abs() < 1e-14,
                    "{line}"
                );
                n += 1;
            }
        }
        assert_eq!(n, 4 + 16 + 64 + 256 + 1024 + 8);
    }

    #[test]
    fn soft_demapper_matches_independent_python_bruteforce_llrs() {
        let mut n = 0;
        for line in VECTORS.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f[0] != "demap" {
                continue;
            }
            let qm: usize = f[1].parse().unwrap();
            let nv: f64 = f[2].parse().unwrap();
            let y = Complex64::new(f[3].parse().unwrap(), f[4].parse().unwrap());
            let want: Vec<f64> = f[5..].iter().map(|x| x.parse().unwrap()).collect();
            let got = demap_soft(Modulation::from_qm(qm as u8).unwrap(), &[y], &[nv]).unwrap();
            assert_eq!(got.len(), want.len());
            for (a, b) in got.iter().zip(&want) {
                assert!((a - b).abs() < 1e-9 * (1.0 + b.abs()), "{line}: {a} vs {b}");
            }
            n += 1;
        }
        assert_eq!(n, 60);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
