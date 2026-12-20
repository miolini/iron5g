//! PUCCH format 0 (TS 38.211 6.3.2.3, TS 38.213 9.2.3/9.2.4/9.2.5.1): 1-2 symbols, up to 2 HARQ-ACK
//! bits and a positive/negative SR carried by the cyclic shift of one PRB-wide low-PAPR sequence.

use super::common::fa_threshold;
use super::cx::Cx;
use super::grid::UlGrid;
use super::seq::{alpha, group_and_sequence, low_papr, Hopping};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pucch0 {
    pub hop: Hopping,
    pub first_symbol: u8,
    /// 1 or 2 symbols.
    pub n_symb: u8,
    pub prb: u16,
    /// Second-hop PRB (intra-slot frequency hopping, only with two symbols).
    pub prb2: Option<u16>,
    /// Initial cyclic shift index `m_0`.
    pub m0: u8,
}

/// `m_cs` of Tables 9.2.3-3, 9.2.3-4 (negative/no SR) and 9.2.5-1, 9.2.5-2 (positive SR);
/// `None` for the empty/invalid combination.
pub fn m_cs(harq: &[u8], sr_positive: bool) -> Option<u8> {
    match (harq.len(), sr_positive) {
        (0, true) => Some(0), // 9.2.4: positive SR alone, m_cs = 0
        (1, false) => Some(if harq[0] == 0 { 0 } else { 6 }),
        (1, true) => Some(if harq[0] == 0 { 3 } else { 9 }),
        (2, sr) => {
            let base = match (harq[0], harq[1]) {
                (0, 0) => 0,
                (0, 1) => 3,
                (1, 1) => 6,
                _ => 9,
            };
            Some(base + sr as u8)
        }
        _ => None,
    }
}

impl Pucch0 {
    fn symbols(&self) -> Vec<(usize, u16, u8)> {
        (0..self.n_symb as usize)
            .map(|i| {
                let hop = (i == 1 && self.prb2.is_some()) as u8;
                (self.first_symbol as usize + i, if hop == 1 { self.prb2.unwrap() } else { self.prb }, hop)
            })
            .collect()
    }

    fn seq(&self, slot: u16, l: usize, hop: u8, m_cs: u8) -> Vec<Cx> {
        let (u, v) = group_and_sequence(self.hop, slot, hop);
        low_papr(u, v, 12, alpha(self.hop.n_id, slot, l, self.m0, m_cs))
    }

    /// Map the sequence for the given UCI (amplitude 1) into `grid`.
    pub fn tx(&self, grid: &mut UlGrid, slot: u16, harq: &[u8], sr_positive: bool) {
        let m = m_cs(harq, sr_positive).expect("format 0 carries 1-2 HARQ-ACK bits and/or a positive SR");
        for (l, prb, hop) in self.symbols() {
            let s = self.seq(slot, l, hop, m);
            for (n, v) in s.into_iter().enumerate() {
                grid.put(l, prb as usize * 12 + n, v);
            }
        }
    }

    /// Non-coherent detection among the cyclic-shift hypotheses.
    ///
    /// `n_harq` HARQ-ACK bits are expected; `sr_occasion` says whether a positive SR is possible in
    /// this slot (then the SR hypotheses are added). `noise_var` is the noise variance per RE.
    /// The decision threshold keeps the probability that anything is detected when nothing was
    /// sent below `p_fa` (the 1 % DTX-to-ACK bound of TS 38.104 8.3.1.2).
    pub fn rx(&self, grid: &UlGrid, slot: u16, n_harq: usize, sr_occasion: bool, noise_var: f64, p_fa: f64) -> Detect0 {
        let mut hyps: Vec<(Vec<u8>, bool)> = Vec::new();
        let combos: Vec<Vec<u8>> = match n_harq {
            0 => vec![vec![]],
            1 => vec![vec![0], vec![1]],
            2 => vec![vec![0, 0], vec![0, 1], vec![1, 1], vec![1, 0]],
            _ => panic!("format 0 carries at most 2 HARQ-ACK bits"),
        };
        for c in &combos {
            if n_harq > 0 {
                hyps.push((c.clone(), false));
            }
            if sr_occasion {
                hyps.push((c.clone(), true));
            }
        }
        let k = self.n_symb as usize;
        let thr = fa_threshold(k, hyps.len(), p_fa);
        let mut best = (f64::NEG_INFINITY, 0usize);
        for (hi, (harq, sr)) in hyps.iter().enumerate() {
            let m = m_cs(harq, *sr).unwrap();
            let mut stat = 0.0;
            for (l, prb, hop) in self.symbols() {
                let s = self.seq(slot, l, hop, m);
                let mut z = Cx::ZERO;
                for (n, r) in s.iter().enumerate() {
                    z += grid.at(l, prb as usize * 12 + n) * r.conj();
                }
                stat += z.norm_sqr() / (12.0 * noise_var);
            }
            if stat > best.0 {
                best = (stat, hi);
            }
        }
        let present = !hyps.is_empty() && best.0 > thr;
        let (harq, sr) = if hyps.is_empty() { (vec![], false) } else { hyps[best.1].clone() };
        Detect0 { present, harq, sr_positive: sr, stat: best.0, threshold: thr }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Detect0 {
    pub present: bool,
    pub harq: Vec<u8>,
    pub sr_positive: bool,
    pub stat: f64,
    pub threshold: f64,
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
