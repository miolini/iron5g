//! PUCCH formats 3 and 4 (TS 38.211 6.3.2.6 and DM-RS 6.4.1.3.3): 4-14 symbols, DFT-s-OFDM with
//! QPSK or pi/2-BPSK, low-PAPR DM-RS symbols per Table 6.4.1.3.3.2-1; format 4 is one PRB with
//! block-wise spreading (OCC length 2 or 4). Not implemented: interlaced mapping, the dedicated
//! pi/2-BPSK DM-RS of 38.211 5.2.3 (`dmrs-UplinkTransformPrecodingPUCCH`).

use super::common::{pi2_bpsk, qpsk, qpsk_llr};
use super::cx::Cx;
use super::grid::UlGrid;
use super::seq::{alpha, c_bits, group_and_sequence, low_papr, Hopping};
use super::tables::F34_DMRS_POS;
use crate::phy::ofdm::Complex64;
use crate::phy::pusch_transform_precode::{deprecode, precode};
use crate::phy::uci::{scramble, Tag};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pucch34 {
    /// 3 or 4.
    pub format: u8,
    pub n_id: u16,
    pub n_rnti: u16,
    pub hop: Hopping,
    pub first_symbol: u8,
    pub n_symb: u8,
    /// `M_RB^PUCCH` (format 4: 1; format 3: `2^a 3^b 5^c`).
    pub n_prb: u16,
    pub prb: u16,
    pub prb2: Option<u16>,
    pub additional_dmrs: bool,
    pub pi2_bpsk: bool,
    /// Format 4: OCC length 2 or 4; format 3: 1.
    pub occ_len: u8,
    pub occ_idx: u8,
}

fn w4(sf: usize, n: usize) -> Vec<Cx> {
    // Tables 6.3.2.6.3-1 / -2
    let j = Cx::new(0.0, 1.0);
    let one = Cx::ONE;
    match (sf, n) {
        (1, _) => vec![one],
        (2, 0) => vec![one, one],
        (2, 1) => vec![one, -one],
        (4, 0) => vec![one, one, one, one],
        (4, 1) => vec![one, -j, -one, j],
        (4, 2) => vec![one, -one, one, -one],
        (4, 3) => vec![one, j, -one, -j],
        _ => panic!("invalid OCC"),
    }
}

impl Pucch34 {
    fn hopping(&self) -> bool {
        self.prb2.is_some()
    }
    fn m_sc(&self) -> usize {
        12 * self.n_prb as usize
    }
    /// DM-RS symbols (relative to the PUCCH start) per Table 6.4.1.3.3.2-1.
    pub fn dmrs_symbols(&self) -> Vec<usize> {
        let row = F34_DMRS_POS[self.n_symb as usize - 4];
        let idx = (self.additional_dmrs as usize) * 2 + self.hopping() as usize;
        row[idx].iter().map(|&x| x as usize).collect()
    }
    pub fn data_symbols(&self) -> Vec<usize> {
        let d = self.dmrs_symbols();
        (0..self.n_symb as usize).filter(|l| !d.contains(l)).collect()
    }
    pub fn e_tot(&self) -> usize {
        let per = if self.pi2_bpsk { 12 } else { 24 };
        per * self.data_symbols().len() * self.n_prb as usize / self.occ_len.max(1) as usize
    }
    fn sym_prb(&self, l_rel: usize) -> (usize, u8) {
        let n1 = if self.hopping() { self.n_symb as usize / 2 } else { self.n_symb as usize };
        if l_rel >= n1 {
            (self.prb2.unwrap() as usize, 1)
        } else {
            (self.prb as usize, 0)
        }
    }
    fn m0(&self) -> u8 {
        if self.format == 3 {
            0
        } else {
            match (self.occ_len, self.occ_idx) {
                (2, 0) | (4, 0) => 0,
                (2, 1) | (4, 1) => 6,
                (4, 2) => 3,
                (4, 3) => 9,
                _ => panic!("invalid OCC index"),
            }
        }
    }
    fn dmrs_seq(&self, slot: u16, l_rel: usize) -> Vec<Cx> {
        let (_, hop) = self.sym_prb(l_rel);
        let (u, v) = group_and_sequence(self.hop, slot, hop);
        low_papr(u, v, self.m_sc(), alpha(self.hop.n_id, slot, self.first_symbol as usize + l_rel, self.m0(), 0))
    }
    fn scr_seq(&self, e: usize) -> Vec<u8> {
        c_bits(((self.n_rnti as u32) << 15) + self.n_id as u32, e)
    }

    pub fn tx(&self, grid: &mut UlGrid, slot: u16, coded: &[Tag]) {
        assert_eq!(coded.len(), self.e_tot());
        let bits = scramble(coded, &self.scr_seq(coded.len()));
        let d: Vec<Cx> = if self.pi2_bpsk {
            bits.iter().enumerate().map(|(i, &b)| pi2_bpsk(i, b)).collect()
        } else {
            bits.chunks(2).map(|c| qpsk(c[0], c[1])).collect()
        };
        let m = self.m_sc();
        let sf = self.occ_len.max(1) as usize;
        let w = w4(sf, self.occ_idx as usize);
        let data = self.data_symbols();
        for (li, &l_rel) in data.iter().enumerate() {
            // block-wise spreading: y(l M + k) = w(floor(k / (M/SF))) d(l M/SF + k mod (M/SF))
            let seg = m / sf;
            let y: Vec<Complex64> = (0..m)
                .map(|k| {
                    let v = w[k / seg] * d[li * seg + k % seg];
                    Complex64::new(v.re, v.im)
                })
                .collect();
            let z = precode(&y, self.n_prb as usize).expect("valid PUCCH PRB count");
            let (prb, _) = self.sym_prb(l_rel);
            let l = self.first_symbol as usize + l_rel;
            for (k, v) in z.iter().enumerate() {
                grid.put(l, prb * 12 + k, Cx::new(v.re, v.im));
            }
        }
        for &l_rel in &self.dmrs_symbols() {
            let r = self.dmrs_seq(slot, l_rel);
            let (prb, _) = self.sym_prb(l_rel);
            for (k, v) in r.into_iter().enumerate() {
                grid.put(self.first_symbol as usize + l_rel, prb * 12 + k, v);
            }
        }
    }

    /// DM-RS least-squares channel estimate per DM-RS symbol (per RE, 3-RE moving average).
    fn chan_est(&self, grid: &UlGrid, slot: u16) -> Vec<(usize, Vec<Cx>)> {
        let m = self.m_sc();
        self.dmrs_symbols()
            .iter()
            .map(|&l_rel| {
                let r = self.dmrs_seq(slot, l_rel);
                let (prb, _) = self.sym_prb(l_rel);
                let ls: Vec<Cx> = (0..m).map(|k| grid.at(self.first_symbol as usize + l_rel, prb * 12 + k) * r[k].conj()).collect();
                let sm: Vec<Cx> = (0..m)
                    .map(|k| {
                        let lo = k.saturating_sub(1);
                        let hi = (k + 1).min(m - 1);
                        let mut a = Cx::ZERO;
                        for x in &ls[lo..=hi] {
                            a += *x;
                        }
                        a.scale(1.0 / (hi - lo + 1) as f64)
                    })
                    .collect();
                (l_rel, sm)
            })
            .collect()
    }

    /// LLRs (`> 0` = 0) of the `E_tot` scrambled coded bits.
    pub fn rx_llr(&self, grid: &UlGrid, slot: u16, noise_var: f64) -> Vec<f64> {
        let m = self.m_sc();
        let est = self.chan_est(grid, slot);
        let sf = self.occ_len.max(1) as usize;
        let w = w4(sf, self.occ_idx as usize);
        let seg = m / sf;
        let n1 = if self.hopping() { self.n_symb as usize / 2 } else { self.n_symb as usize };
        let mut llr = Vec::new();
        let mut sym_idx = 0usize;
        for &l_rel in &self.data_symbols() {
            // channel at l_rel: linear interpolation in time between the DM-RS symbols of the same hop
            let same: Vec<&(usize, Vec<Cx>)> = est.iter().filter(|(x, _)| (*x < n1) == (l_rel < n1)).collect();
            let h: Vec<Cx> = (0..m)
                .map(|k| {
                    let before = same.iter().filter(|(x, _)| *x < l_rel).last();
                    let after = same.iter().find(|(x, _)| *x > l_rel);
                    match (before, after) {
                        (Some(b), Some(a)) => {
                            let t = (l_rel - b.0) as f64 / (a.0 - b.0) as f64;
                            b.1[k].scale(1.0 - t) + a.1[k].scale(t)
                        }
                        (Some(b), None) => b.1[k],
                        (None, Some(a)) => a.1[k],
                        _ => Cx::ONE,
                    }
                })
                .collect();
            let (prb, _) = self.sym_prb(l_rel);
            let l = self.first_symbol as usize + l_rel;
            let mut nv_acc = 0.0;
            let eq: Vec<Complex64> = (0..m)
                .map(|k| {
                    let y = grid.at(l, prb * 12 + k);
                    let g = h[k].norm_sqr().max(1e-12);
                    nv_acc += noise_var / g;
                    let x = y * h[k].conj();
                    Complex64::new(x.re / g, x.im / g)
                })
                .collect();
            let nv = nv_acc / m as f64;
            let y = deprecode(&eq, self.n_prb as usize).expect("valid PUCCH PRB count");
            // despread
            let d: Vec<Cx> = (0..seg)
                .map(|j| {
                    let mut a = Cx::ZERO;
                    for s in 0..sf {
                        let v = y[s * seg + j];
                        a += Cx::new(v.re, v.im) * w[s].conj();
                    }
                    a.scale(1.0 / sf as f64)
                })
                .collect();
            let nvd = nv / sf as f64;
            for (j, v) in d.iter().enumerate() {
                if self.pi2_bpsk {
                    let i = sym_idx * seg + j;
                    let rot = if i % 2 == 0 { Cx::ONE } else { Cx::new(0.0, -1.0) };
                    let u = *v * rot;
                    let p = (u.re + u.im) * core::f64::consts::FRAC_1_SQRT_2;
                    llr.push(4.0 * p / nvd);
                } else {
                    llr.push(qpsk_llr(v.re, nvd));
                    llr.push(qpsk_llr(v.im, nvd));
                }
            }
            sym_idx += 1;
        }
        llr
    }

    pub fn dmrs_energy(&self, grid: &UlGrid, noise_var: f64) -> (f64, usize) {
        let mut e = 0.0;
        let mut n = 0;
        for &l_rel in &self.dmrs_symbols() {
            let (prb, _) = self.sym_prb(l_rel);
            for k in 0..self.m_sc() {
                e += grid.at(self.first_symbol as usize + l_rel, prb * 12 + k).norm_sqr() / noise_var;
                n += 1;
            }
        }
        (e, n)
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
