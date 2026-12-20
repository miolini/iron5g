//! PUCCH format 2 (TS 38.211 6.3.2.5 and DM-RS 6.4.1.3.2): 1-2 symbols, > 2 UCI bits, QPSK,
//! 8 data REs and 4 DM-RS REs (`k mod 3 = 1`) per PRB and symbol. Only `N_SF = 1` (no OCC).

use super::common::qpsk;
use super::common::qpsk_llr;
use super::cx::Cx;
use super::grid::UlGrid;
use super::seq::c_bits;
use crate::phy::uci::{scramble, Tag};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pucch2 {
    /// `n_ID` of the data scrambling (dataScramblingIdentityPUSCH or the cell id).
    pub n_id: u16,
    /// C-RNTI.
    pub n_rnti: u16,
    /// `n_ID^0` of the DM-RS (scramblingID0 or the cell id).
    pub n_id0: u16,
    pub first_symbol: u8,
    /// 1 or 2 symbols.
    pub n_symb: u8,
    pub prb: u16,
    pub prb2: Option<u16>,
    pub n_prb: u16,
}

impl Pucch2 {
    /// Number of coded bits `E_tot = 16 N_symb N_PRB`.
    pub fn e_tot(&self) -> usize {
        16 * self.n_symb as usize * self.n_prb as usize
    }

    fn sym_prb(&self, i: usize) -> usize {
        (if i == 1 && self.prb2.is_some() { self.prb2.unwrap() } else { self.prb }) as usize
    }

    fn dmrs(&self, slot: u16, l: usize) -> Vec<Cx> {
        let n = 4 * self.n_prb as usize;
        let c_init = ((1u64 << 17) * (14 * slot as u64 + l as u64 + 1) * (2 * self.n_id0 as u64 + 1) + 2 * self.n_id0 as u64) % (1u64 << 31);
        let c = c_bits(c_init as u32, 2 * n);
        let s = core::f64::consts::FRAC_1_SQRT_2;
        (0..n)
            .map(|m| Cx::new(s * (1.0 - 2.0 * c[2 * m] as f64), s * (1.0 - 2.0 * c[2 * m + 1] as f64)))
            .collect()
    }

    fn scr_seq(&self, e: usize) -> Vec<u8> {
        c_bits(((self.n_rnti as u32) << 15) + self.n_id as u32, e)
    }

    pub fn tx(&self, grid: &mut UlGrid, slot: u16, coded: &[Tag]) {
        assert_eq!(coded.len(), self.e_tot());
        let bits = scramble(coded, &self.scr_seq(coded.len()));
        let per_sym = 8 * self.n_prb as usize;
        for i in 0..self.n_symb as usize {
            let l = self.first_symbol as usize + i;
            let k0 = self.sym_prb(i) * 12;
            let dm = self.dmrs(slot, l);
            let (mut di, mut mi) = (0usize, 0usize);
            for k in 0..12 * self.n_prb as usize {
                if k % 3 == 1 {
                    grid.put(l, k0 + k, dm[mi]);
                    mi += 1;
                } else {
                    let b = (i * per_sym + di) * 2;
                    grid.put(l, k0 + k, qpsk(bits[b], bits[b + 1]));
                    di += 1;
                }
            }
        }
    }

    /// LLRs (`> 0` = 0) of the `E_tot` scrambled coded bits; DM-RS least-squares channel estimate
    /// interpolated linearly across frequency within each symbol.
    pub fn rx_llr(&self, grid: &UlGrid, slot: u16, noise_var: f64) -> Vec<f64> {
        let mut out = Vec::with_capacity(self.e_tot());
        for i in 0..self.n_symb as usize {
            let l = self.first_symbol as usize + i;
            let k0 = self.sym_prb(i) * 12;
            let dm = self.dmrs(slot, l);
            let n = 12 * self.n_prb as usize;
            let pil: Vec<(usize, Cx)> = (0..4 * self.n_prb as usize)
                .map(|m| (3 * m + 1, grid.at(l, k0 + 3 * m + 1) * dm[m].conj()))
                .collect();
            for k in 0..n {
                if k % 3 == 1 {
                    continue;
                }
                let h = interp(&pil, k);
                let y = grid.at(l, k0 + k);
                let x = y * h.conj();
                let g = h.norm_sqr().max(1e-12);
                // x / g is the equalised symbol, noise variance nv / g
                out.push(qpsk_llr(x.re / g, noise_var / g));
                out.push(qpsk_llr(x.im / g, noise_var / g));
            }
        }
        out
    }

    /// Energy of the DM-RS REs over the noise (`Gamma(4 N_PRB N_symb)` under noise only): the DTX test.
    pub fn dmrs_energy(&self, grid: &UlGrid, noise_var: f64) -> (f64, usize) {
        let mut e = 0.0;
        let mut n = 0;
        for i in 0..self.n_symb as usize {
            let l = self.first_symbol as usize + i;
            let k0 = self.sym_prb(i) * 12;
            for m in 0..4 * self.n_prb as usize {
                e += grid.at(l, k0 + 3 * m + 1).norm_sqr() / noise_var;
                n += 1;
            }
        }
        (e, n)
    }
}

/// Linear interpolation of `(k, h)` pilots (sorted by k) at `k`, holding the edge values.
pub fn interp(p: &[(usize, Cx)], k: usize) -> Cx {
    if k <= p[0].0 {
        return p[0].1;
    }
    for w in p.windows(2) {
        if k <= w[1].0 {
            let t = (k - w[0].0) as f64 / (w[1].0 - w[0].0) as f64;
            return w[0].1.scale(1.0 - t) + w[1].1.scale(t);
        }
    }
    p[p.len() - 1].1
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
