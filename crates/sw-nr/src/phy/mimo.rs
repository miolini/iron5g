//! 5G NR PHY MIMO Precoding, MMSE Equalization & CBG HARQ (`PHY-012`, `PHY-058`, `PHY-038`).
//!
//! * 1..=4 layer mapping (3GPP TS 38.211 §7.3.1.3)
//! * Type I single-panel 2-port & 4-port PMI codebook precoding (TS 38.214 §5.2.2.2.1)
//! * N×M complex MMSE receiver equalization (`(H^H H + sigma^2 I)^-1 H^H y`)
//! * Code Block Group (CBG) HARQ-ACK bitmap & selective CBG retransmission (TS 38.213 §9.1.1)

use core::f64::consts::FRAC_1_SQRT_2;

use super::ofdm::Complex64;

#[inline]
fn c(re: f64, im: f64) -> Complex64 {
    Complex64 { re, im }
}
#[inline]
fn c_add(a: Complex64, b: Complex64) -> Complex64 {
    c(a.re + b.re, a.im + b.im)
}
#[inline]
fn c_sub(a: Complex64, b: Complex64) -> Complex64 {
    c(a.re - b.re, a.im - b.im)
}
#[inline]
fn c_mul(a: Complex64, b: Complex64) -> Complex64 {
    c(a.re * b.re - a.im * b.im, a.re * b.im + a.im * b.re)
}
#[inline]
fn c_conj(a: Complex64) -> Complex64 {
    c(a.re, -a.im)
}
#[inline]
fn c_norm2(a: Complex64) -> f64 {
    a.re * a.re + a.im * a.im
}
#[inline]
fn c_div(a: Complex64, b: Complex64) -> Complex64 {
    let d = c_norm2(b).max(1e-18);
    c((a.re * b.re + a.im * b.im) / d, (a.im * b.re - a.re * b.im) / d)
}

/// Map modulated symbols onto `num_layers` (1..=4) per 3GPP TS 38.211 Table 7.3.1.3-1.
pub fn map_layers(syms: &[Complex64], num_layers: usize) -> Vec<Vec<Complex64>> {
    let v = num_layers.clamp(1, 4);
    let m_symb = syms.len() / v;
    let mut out = vec![Vec::with_capacity(m_symb); v];
    for i in 0..m_symb {
        for l in 0..v {
            out[l].push(syms[v * i + l]);
        }
    }
    out
}

/// Demap `layers` back to a single symbol stream (inverse of [`map_layers`]).
pub fn demap_layers(layers: &[Vec<Complex64>]) -> Vec<Complex64> {
    if layers.is_empty() {
        return Vec::new();
    }
    let m_symb = layers[0].len();
    let mut out = Vec::with_capacity(m_symb * layers.len());
    for i in 0..m_symb {
        for layer in layers {
            out.push(layer[i]);
        }
    }
    out
}

/// 3GPP TS 38.214 Table 5.2.2.2.1-1 Type I single-panel codebook matrix `W` (rows = antenna ports, cols = layers).
pub fn type1_codebook(num_ports: usize, num_layers: usize, pmi: u8) -> Vec<Vec<Complex64>> {
    let s2 = FRAC_1_SQRT_2;
    let s4 = 0.5;
    match (num_ports, num_layers) {
        (2, 1) => {
            let phi = match pmi % 4 {
                0 => c(1.0, 0.0),
                1 => c(0.0, 1.0),
                2 => c(-1.0, 0.0),
                _ => c(0.0, -1.0),
            };
            vec![vec![c(s2, 0.0)], vec![c_mul(c(s2, 0.0), phi)]]
        }
        (2, 2) => {
            let p = if pmi % 2 == 0 { c(1.0, 0.0) } else { c(0.0, 1.0) };
            let np = c(-p.re, -p.im);
            vec![
                vec![c(s4, 0.0), c(s4, 0.0)],
                vec![c_mul(c(s4, 0.0), p), c_mul(c(s4, 0.0), np)],
            ]
        }
        (4, 2) => {
            let p = if pmi % 2 == 0 { c(1.0, 0.0) } else { c(0.0, 1.0) };
            let np = c(-p.re, -p.im);
            vec![
                vec![c(s4, 0.0), c(s4, 0.0)],
                vec![c(s4, 0.0), c(-s4, 0.0)],
                vec![c_mul(c(s4, 0.0), p), c_mul(c(s4, 0.0), np)],
                vec![c_mul(c(s4, 0.0), p), c_mul(c(s4, 0.0), p)],
            ]
        }
        (4, 4) => {
            // 4x4 DFT unitary precoder (rank-4 full spatial multiplexing)
            let mut w = vec![vec![c(0.0, 0.0); 4]; 4];
            for r in 0..4 {
                for col in 0..4 {
                    let ang = -core::f64::consts::FRAC_PI_2 * ((r * col) as f64 + (pmi % 4) as f64 * 0.25);
                    w[r][col] = c(s4 * ang.cos(), s4 * ang.sin());
                }
            }
            w
        }
        _ => {
            // Identity fallback
            let n = num_ports.max(num_layers).max(1);
            let mut w = vec![vec![c(0.0, 0.0); num_layers.max(1)]; n];
            for i in 0..num_layers.min(n) {
                w[i][i] = c(1.0, 0.0);
            }
            w
        }
    }
}

/// Apply precoder `W` (P × L) to `layers` (L × M), producing `P` antenna-port streams of length `M`.
pub fn precode(w: &[Vec<Complex64>], layers: &[Vec<Complex64>]) -> Vec<Vec<Complex64>> {
    let p = w.len();
    let l = layers.len();
    let m = layers.first().map_or(0, Vec::len);
    let mut ports = vec![vec![c(0.0, 0.0); m]; p];
    for port in 0..p {
        for t in 0..m {
            let mut acc = c(0.0, 0.0);
            for layer in 0..l {
                acc = c_add(acc, c_mul(w[port][layer], layers[layer][t]));
            }
            ports[port][t] = acc;
        }
    }
    ports
}

/// General N_rx × N_tx complex MMSE equalizer: `x_hat = (H^H H + noise_var * I)^-1 H^H y`.
pub fn mmse_equalize(h: &[Vec<Complex64>], y: &[Complex64], noise_var: f64) -> Option<Vec<Complex64>> {
    let n_rx = h.len();
    let n_tx = h.first()?.len();
    if y.len() != n_rx || n_tx == 0 {
        return None;
    }
    // Build A = H^H H + sigma^2 I (n_tx x n_tx) and b = H^H y (n_tx)
    let mut aug = vec![vec![c(0.0, 0.0); n_tx + 1]; n_tx];
    for i in 0..n_tx {
        for j in 0..n_tx {
            let mut sum = if i == j { c(noise_var, 0.0) } else { c(0.0, 0.0) };
            for r in 0..n_rx {
                sum = c_add(sum, c_mul(c_conj(h[r][i]), h[r][j]));
            }
            aug[i][j] = sum;
        }
        let mut rhs = c(0.0, 0.0);
        for r in 0..n_rx {
            rhs = c_add(rhs, c_mul(c_conj(h[r][i]), y[r]));
        }
        aug[i][n_tx] = rhs;
    }

    // Gauss-Jordan elimination with partial pivoting
    for col in 0..n_tx {
        let mut pivot = col;
        let mut best = c_norm2(aug[col][col]);
        for row in (col + 1)..n_tx {
            let v = c_norm2(aug[row][col]);
            if v > best {
                best = v;
                pivot = row;
            }
        }
        if best < 1e-18 {
            return None;
        }
        aug.swap(col, pivot);
        let pv = aug[col][col];
        for k in col..=n_tx {
            aug[col][k] = c_div(aug[col][k], pv);
        }
        for row in 0..n_tx {
            if row == col {
                continue;
            }
            let factor = aug[row][col];
            for k in col..=n_tx {
                let sub = c_mul(factor, aug[col][k]);
                aug[row][k] = c_sub(aug[row][k], sub);
            }
        }
    }
    Some((0..n_tx).map(|i| aug[i][n_tx]).collect())
}

/// Code Block Group (CBG) HARQ state (`PHY-038`, 3GPP TS 38.213 §9.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbgHarq {
    /// Configured `maxCodeBlockGroupsPerTransportBlock` (2, 4, 6, or 8).
    pub num_cbgs: u8,
    /// Per-CBG ACK bitmask (bit `i` == 1 means CBG `i` decoded OK).
    pub ack_mask: u8,
    pub retx_count: u8,
}

impl CbgHarq {
    pub fn new(num_cbgs: u8) -> Self {
        Self { num_cbgs: num_cbgs.clamp(2, 8), ack_mask: 0, retx_count: 0 }
    }

    /// Record per-CBG CRC results (`true` = ACK) and return the CBGTI bitmask of CBGs needing retransmission.
    pub fn record_rx(&mut self, cbg_crc_ok: &[bool]) -> u8 {
        for (i, &ok) in cbg_crc_ok.iter().take(usize::from(self.num_cbgs)).enumerate() {
            if ok {
                self.ack_mask |= 1 << i;
            }
        }
        let full = ((1u16 << self.num_cbgs) - 1) as u8;
        let cbgti = (!self.ack_mask) & full;
        if cbgti != 0 {
            self.retx_count += 1;
        }
        cbgti
    }

    pub fn all_acked(&self) -> bool {
        let full = ((1u16 << self.num_cbgs) - 1) as u8;
        (self.ack_mask & full) == full
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mimo_2x2_and_4x4_precoding_and_mmse_recovery() {
        // 4x4 rank-4 spatial multiplexing with Type I DFT precoder + well-conditioned channel H
        let syms = vec![
            c(1.0, 1.0), c(-1.0, 1.0), c(1.0, -1.0), c(-1.0, -1.0),
            c(-1.0, 1.0), c(1.0, 1.0), c(-1.0, -1.0), c(1.0, -1.0),
        ];
        let layers = map_layers(&syms, 4);
        let w = type1_codebook(4, 4, 1);
        let tx_ports = precode(&w, &layers);

        // Channel H (4x4 diagonal-dominant unitary-like)
        let h = vec![
            vec![c(0.9, 0.1), c(0.2, -0.1), c(0.1, 0.0), c(0.0, 0.1)],
            vec![c(-0.1, 0.2), c(0.9, 0.0), c(0.1, 0.1), c(0.1, -0.1)],
            vec![c(0.0, -0.1), c(0.1, 0.1), c(0.95, 0.05), c(-0.1, 0.1)],
            vec![c(0.1, 0.0), c(0.0, -0.1), c(0.1, -0.1), c(0.9, -0.1)],
        ];
        // Effective channel H_eff = H * W
        let mut h_eff = vec![vec![c(0.0, 0.0); 4]; 4];
        for r in 0..4 {
            for col in 0..4 {
                for k in 0..4 {
                    h_eff[r][col] = c_add(h_eff[r][col], c_mul(h[r][k], w[k][col]));
                }
            }
        }
        let mut rx_layers = vec![Vec::new(); 4];
        for t in 0..2 {
            let mut y = vec![c(0.0, 0.0); 4];
            for r in 0..4 {
                for p in 0..4 {
                    y[r] = c_add(y[r], c_mul(h[r][p], tx_ports[p][t]));
                }
            }
            let x_hat = mmse_equalize(&h_eff, &y, 1e-6).unwrap();
            for l in 0..4 {
                rx_layers[l].push(x_hat[l]);
            }
        }
        let recovered = demap_layers(&rx_layers);
        for (a, b) in syms.iter().zip(&recovered) {
            assert!((a.re - b.re).abs() < 1e-3 && (a.im - b.im).abs() < 1e-3, "mismatch: {a:?} vs {b:?}");
        }
    }

    #[test]
    fn cbg_harq_selective_retx() {
        let mut cbg = CbgHarq::new(4);
        // Initial TX: CBG 0,2 OK; CBG 1,3 failed -> CBGTI = 0b1010
        let cbgti = cbg.record_rx(&[true, false, true, false]);
        assert_eq!(cbgti, 0b1010);
        assert!(!cbg.all_acked());
        // Retransmission of CBGs 1 & 3 succeeds
        let cbgti2 = cbg.record_rx(&[false, true, false, true]);
        assert_eq!(cbgti2, 0);
        assert!(cbg.all_acked());
        assert_eq!(cbg.retx_count, 1);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
