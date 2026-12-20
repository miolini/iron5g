//! PUCCH format 1 (TS 38.211 6.3.2.4 and DM-RS 6.4.1.3.1): 4-14 symbols, 1-2 bits, BPSK/QPSK
//! symbol spread by a low-PAPR sequence and an orthogonal cover code; DM-RS on the even symbols.

use super::common::{bpsk, fa_threshold, qpsk};
use super::cx::Cx;
use super::grid::UlGrid;
use super::seq::{alpha, f1_occ, group_and_sequence, low_papr, Hopping};
use super::tables::{F1_NSF_DATA, F1_NSF_DMRS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pucch1 {
    pub hop: Hopping,
    pub first_symbol: u8,
    /// 4..=14 symbols.
    pub n_symb: u8,
    pub prb: u16,
    pub prb2: Option<u16>,
    pub m0: u8,
    /// Orthogonal cover code index `i` (`timeDomainOCC`).
    pub occ: u8,
}

#[derive(Debug, Clone, Copy)]
struct Sym {
    l_abs: usize,
    prb: u16,
    hop: u8,
    dmrs: bool,
    /// index among the DM-RS (or data) symbols of its hop
    idx: usize,
}

impl Pucch1 {
    fn layout(&self) -> (Vec<Sym>, [usize; 2], [usize; 2]) {
        let n = self.n_symb as usize;
        let n1 = if self.prb2.is_some() { n / 2 } else { n };
        let mut out = Vec::new();
        let mut cnt_d = [0usize; 2];
        let mut cnt_x = [0usize; 2];
        for l in 0..n {
            let hop = if l < n1 { 0 } else { 1 };
            let dmrs = l % 2 == 0;
            let c = if dmrs { &mut cnt_x } else { &mut cnt_d };
            let idx = c[hop];
            c[hop] += 1;
            out.push(Sym {
                l_abs: self.first_symbol as usize + l,
                prb: if hop == 1 { self.prb2.unwrap() } else { self.prb },
                hop: hop as u8,
                dmrs,
                idx,
            });
        }
        (out, cnt_d, cnt_x)
    }

    /// N_SF of the data / DM-RS symbols of each hop (Tables 6.3.2.4.1-1 and 6.4.1.3.1.1-1).
    pub fn n_sf(&self) -> ([usize; 2], [usize; 2]) {
        let (_, d, x) = self.layout();
        (d, x)
    }

    fn occ_for(&self, n_sf: usize) -> Vec<Cx> {
        f1_occ(n_sf, self.occ as usize)
    }

    fn base(&self, slot: u16, s: &Sym) -> Vec<Cx> {
        let (u, v) = group_and_sequence(self.hop, slot, s.hop);
        low_papr(u, v, 12, alpha(self.hop.n_id, slot, s.l_abs, self.m0, 0))
    }

    fn d_symbol(bits: &[u8]) -> Cx {
        match bits.len() {
            1 => bpsk(bits[0]),
            2 => qpsk(bits[0], bits[1]),
            _ => panic!("format 1 carries 1 or 2 bits"),
        }
    }

    pub fn tx(&self, grid: &mut UlGrid, slot: u16, bits: &[u8]) {
        let d = Self::d_symbol(bits);
        let (syms, nd, nx) = self.layout();
        for s in &syms {
            let n_sf = if s.dmrs { nx[s.hop as usize] } else { nd[s.hop as usize] };
            let w = self.occ_for(n_sf)[s.idx];
            let r = self.base(slot, s);
            let amp = if s.dmrs { Cx::ONE } else { d };
            for (n, rv) in r.iter().enumerate() {
                grid.put(s.l_abs, s.prb as usize * 12 + n, *rv * w * amp);
            }
        }
    }

    /// Coherent reception with the DM-RS; returns the hard bits and the detection statistic of the
    /// DM-RS energy (the 1 % DTX-to-ACK bound of TS 38.104 8.3.1.2 sets the threshold).
    pub fn rx(&self, grid: &UlGrid, slot: u16, n_bits: usize, noise_var: f64, p_fa: f64) -> Detect1 {
        let (syms, nd, nx) = self.layout();
        let mut h_hop = [Cx::ZERO; 2];
        let mut cnt = [0usize; 2];
        let mut energy = 0.0;
        let mut n_dmrs = 0usize;
        let despread = |s: &Sym| -> Cx {
            let r = self.base(slot, s);
            let mut z = Cx::ZERO;
            for (n, rv) in r.iter().enumerate() {
                z += grid.at(s.l_abs, s.prb as usize * 12 + n) * rv.conj();
            }
            z.scale(1.0 / 12.0)
        };
        for s in syms.iter().filter(|s| s.dmrs) {
            let w = self.occ_for(nx[s.hop as usize])[s.idx];
            let h = despread(s) * w.conj();
            h_hop[s.hop as usize] += h;
            cnt[s.hop as usize] += 1;
            energy += 12.0 * h.norm_sqr() / noise_var;
            n_dmrs += 1;
        }
        for hp in 0..2 {
            if cnt[hp] > 0 {
                h_hop[hp] = h_hop[hp].scale(1.0 / cnt[hp] as f64);
            }
        }
        let mut num = Cx::ZERO;
        let mut den = 0.0;
        for s in syms.iter().filter(|s| !s.dmrs) {
            let w = self.occ_for(nd[s.hop as usize])[s.idx];
            let z = despread(s) * w.conj();
            let h = h_hop[s.hop as usize];
            num += h.conj() * z;
            den += h.norm_sqr();
        }
        let dhat = if den > 0.0 { num.scale(1.0 / den) } else { Cx::ZERO };
        let thr = fa_threshold(n_dmrs.max(1), 1, p_fa);
        let bits: Vec<u8> = if n_bits == 1 {
            // project onto (1 + j)/sqrt 2
            let p = (dhat.re + dhat.im) * core::f64::consts::FRAC_1_SQRT_2;
            vec![(p < 0.0) as u8]
        } else {
            vec![(dhat.re < 0.0) as u8, (dhat.im < 0.0) as u8]
        };
        Detect1 { present: energy > thr, bits, stat: energy, threshold: thr, dhat }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Detect1 {
    pub present: bool,
    pub bits: Vec<u8>,
    pub stat: f64,
    pub threshold: f64,
    pub dhat: Cx,
}

/// `N_SF` tables as exposed for tests: (data, DM-RS) of Tables 6.3.2.4.1-1 / 6.4.1.3.1.1-1.
pub fn n_sf_tables(n_symb: usize, hopping: bool) -> ([usize; 2], [usize; 2]) {
    let d = F1_NSF_DATA[n_symb - 4];
    let x = F1_NSF_DMRS[n_symb - 4];
    if hopping {
        ([d[1] as usize, d[2] as usize], [x[1] as usize, x[2] as usize])
    } else {
        ([d[0] as usize, 0], [x[0] as usize, 0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::pucch::seq::GroupHopping;

    #[test]
    fn symbol_layout_matches_the_nsf_tables() {
        for n in 4..=14u8 {
            for hopping in [false, true] {
                let c = Pucch1 {
                    hop: Hopping { n_id: 0, group: GroupHopping::Neither },
                    first_symbol: 0,
                    n_symb: n,
                    prb: 0,
                    prb2: if hopping { Some(5) } else { None },
                    m0: 0,
                    occ: 0,
                };
                let (d, x) = c.n_sf();
                let (td, tx) = n_sf_tables(n as usize, hopping);
                assert_eq!(d, td, "data N_SF, N_symb={n} hop={hopping}");
                assert_eq!(x, tx, "DM-RS N_SF, N_symb={n} hop={hopping}");
            }
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
