//! Low-PAPR sequences (TS 38.211 5.2.2) and PUCCH sequence/cyclic-shift hopping (6.3.2.2).

use super::cx::Cx;
use super::tables::{PHI_12, PHI_18, PHI_24, PHI_6};
use crate::phy::gold::gold_sequence;
use core::f64::consts::PI;

/// 38.211 5.2.1 sequence `c(0..len)`.
pub fn c_bits(c_init: u32, len: usize) -> Vec<u8> {
    gold_sequence(c_init, len).expect("c_init < 2^31")
}

/// Largest prime strictly below `n`.
fn largest_prime_below(n: usize) -> usize {
    (2..n).rev().find(|&p| (2..p).take_while(|d| d * d <= p).all(|d| p % d != 0)).unwrap()
}

/// Base sequence `r_{u,v}(n)` of length `m_zc` (TS 38.211 5.2.2.1 / 5.2.2.2). `m_zc` must be a
/// multiple of 6 (the lengths `N_RB^sc * m / 2^delta` used by PUCCH, SRS).
pub fn base_sequence(u: usize, v: usize, m_zc: usize) -> Vec<Cx> {
    assert!(u < 30 && m_zc % 6 == 0 && m_zc >= 6);
    match m_zc {
        6 => PHI_6[u].iter().map(|&p| Cx::cis(p as f64 * PI / 4.0)).collect(),
        12 => PHI_12[u].iter().map(|&p| Cx::cis(p as f64 * PI / 4.0)).collect(),
        18 => PHI_18[u].iter().map(|&p| Cx::cis(p as f64 * PI / 4.0)).collect(),
        24 => PHI_24[u].iter().map(|&p| Cx::cis(p as f64 * PI / 4.0)).collect(),
        30 => (0..30)
            .map(|n| {
                let n = n as f64;
                Cx::cis(-PI * (u as f64 + 1.0) * (n + 1.0) * (n + 2.0) / 31.0)
            })
            .collect(),
        _ => {
            let n_zc = largest_prime_below(m_zc);
            let qbar = n_zc as f64 * (u as f64 + 1.0) / 31.0;
            let sign = if ((2.0 * qbar).floor() as i64) % 2 == 0 { 1.0 } else { -1.0 };
            let q = ((qbar + 0.5).floor() + v as f64 * sign) as i64;
            (0..m_zc)
                .map(|n| {
                    let m = (n % n_zc) as i64;
                    // exp(-j pi q m (m+1) / N_ZC) with an exact integer exponent reduction
                    let e = (q * m * (m + 1)).rem_euclid(2 * n_zc as i64);
                    Cx::cis(-PI * e as f64 / n_zc as f64)
                })
                .collect()
        }
    }
}

/// `r_{u,v}^{(alpha,delta)}(n) = exp(j alpha n) r_{u,v}(n)`.
pub fn low_papr(u: usize, v: usize, m_zc: usize, alpha: f64) -> Vec<Cx> {
    base_sequence(u, v, m_zc)
        .into_iter()
        .enumerate()
        .map(|(n, r)| r * Cx::cis(alpha * n as f64))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupHopping {
    Neither,
    Enable,
    Disable,
}

/// Hopping parameters shared by PUCCH formats 0, 1, 3, 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hopping {
    /// `n_ID`: hoppingId if configured, else the physical cell id.
    pub n_id: u16,
    pub group: GroupHopping,
}

/// Group `u` and sequence `v` (TS 38.211 6.3.2.2.1) for slot `n_s` (slot in frame) and hop index
/// `n_hop` (0 for the first hop or without intra-slot hopping, 1 for the second hop).
pub fn group_and_sequence(h: Hopping, n_s: u16, n_hop: u8) -> (usize, usize) {
    let f_ss = (h.n_id % 30) as usize;
    let idx = 2 * n_s as usize + n_hop as usize;
    match h.group {
        GroupHopping::Neither => (f_ss, 0),
        GroupHopping::Enable => {
            let c = c_bits((h.n_id / 30) as u32, 8 * (idx + 1));
            let f_gh: usize = (0..8).map(|m| (c[8 * idx + m] as usize) << m).sum::<usize>() % 30;
            ((f_gh + f_ss) % 30, 0)
        }
        GroupHopping::Disable => {
            let c = c_bits(32 * (h.n_id / 30) as u32 + (h.n_id % 30) as u32, idx + 1);
            (f_ss, c[idx] as usize)
        }
    }
}

/// `n_cs(n_s, l)` of TS 38.211 6.3.2.2.2 for the absolute OFDM symbol `l` of slot `n_s`.
pub fn n_cs(n_id: u16, n_s: u16, l: usize) -> u16 {
    let base = 8 * 14 * n_s as usize + 8 * l;
    let c = c_bits(n_id as u32, base + 8);
    (0..8).map(|m| (c[base + m] as u16) << m).sum()
}

/// Cyclic shift `alpha_l` of TS 38.211 6.3.2.2.2 (`n_int = 0`): `m0 + m_cs + n_cs(n_s, l + l')` mod 12.
pub fn alpha(n_id: u16, n_s: u16, l_abs: usize, m0: u8, m_cs: u8) -> f64 {
    let s = (m0 as u32 + m_cs as u32 + n_cs(n_id, n_s, l_abs) as u32) % 12;
    2.0 * PI * s as f64 / 12.0
}

/// Orthogonal cover `w_i(m)` of PUCCH format 1 (Table 6.3.2.4.1-2) of length `n_sf` (1..=7).
pub fn f1_occ(n_sf: usize, i: usize) -> Vec<Cx> {
    let rows = super::tables::F1_OCC_PHI[n_sf - 1];
    rows[i]
        .iter()
        .map(|&p| Cx::cis(2.0 * PI * p as f64 / n_sf as f64))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_sequences_have_unit_modulus_and_low_cross_correlation() {
        for &m in &[6usize, 12, 18, 24, 30, 36, 48, 60, 72, 120] {
            for u in [0usize, 7, 29] {
                let r = base_sequence(u, 0, m);
                assert_eq!(r.len(), m);
                assert!(r.iter().all(|c| (c.abs() - 1.0).abs() < 1e-12));
            }
        }
        // cyclic shifts of a base sequence are orthogonal (zero periodic correlation) for ZC (m >= 36)
        let r0 = low_papr(3, 0, 48, 0.0);
        let r1 = low_papr(3, 0, 48, 2.0 * PI * 4.0 / 12.0);
        let mut c = Cx::ZERO;
        for n in 0..48 {
            c += r0[n].conj() * r1[n];
        }
        assert!(c.abs() < 1e-9 * 48.0 + 1e-6, "{}", c.abs());
    }

    #[test]
    fn m12_shifts_are_nearly_orthogonal() {
        // CAZAC property of the Table 5.2.2.2-2 sequences: |sum| of a 12-point sequence against
        // its own cyclic shift is small relative to 12 (they are not exactly orthogonal).
        for u in 0..30 {
            let r = low_papr(u, 0, 12, 0.0);
            let s = low_papr(u, 0, 12, 2.0 * PI * 6.0 / 12.0);
            let mut c = Cx::ZERO;
            for n in 0..12 {
                c += r[n].conj() * s[n];
            }
            assert!(c.abs() < 2.5, "u={u} {}", c.abs());
        }
    }

    #[test]
    fn occ_sequences_orthogonal() {
        for n in 2..=7usize {
            let n_i = super::super::tables::F1_OCC_PHI[n - 1].len();
            assert_eq!(n_i, n, "table 6.3.2.4.1-2 has N_SF orthogonal sequences");
            for i in 0..n_i {
                for j in 0..n_i {
                    let a = f1_occ(n, i);
                    let b = f1_occ(n, j);
                    let mut c = Cx::ZERO;
                    for m in 0..n {
                        c += a[m].conj() * b[m];
                    }
                    assert!((c.abs() - if i == j { n as f64 } else { 0.0 }).abs() < 1e-9);
                }
            }
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
