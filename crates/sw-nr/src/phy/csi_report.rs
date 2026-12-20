//! CSI reporting (TS 38.214 5.2.2, TS 38.212 6.3.1.1.2): CQI tables and SINR-to-CQI mapping against
//! the 10 % BLER rule of 5.2.2.1, RI/PMI selection with the Type I single-panel codebook (2 ports and
//! 4 ports with `N1 = 2, N2 = 1`, ranks 1-2, codebookMode 1), the wideband CSI report bit layout of
//! Table 6.3.1.1.2-7, L1-RSRP quantisation (TS 38.133 10.1.6.1), and CQI-to-MCS selection with an
//! outer loop (gNB link adaptation) on top of the WP-09 MCS tables.
//!
//! Not implemented: sub-band CQI/PMI, Type I multi-panel, Type II codebooks, more than 4 ports, rank
//! above 2, CQI with `cqi-BitsPerSubband`, two-part CSI.

use crate::phy::pdsch_link::LinkConfig;
#[cfg(test)]
use crate::phy::pdsch_link::{awgn_block_errors, Rng, CHARACTERISATION_DECODER};
use crate::phy::pdsch_mcs::{McsLookup, McsTable};
use crate::phy::pucch::cx::Cx;
use crate::phy::pucch::tables::{CQI_TABLE1, CQI_TABLE2, CQI_TABLE3, CQI_TABLE4};
use core::f64::consts::PI;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CqiTable {
    /// `table1`: Table 5.2.2.1-2
    T1,
    /// `table2`: Table 5.2.2.1-3 (256QAM)
    T2,
    /// `table3`: Table 5.2.2.1-4 (BLER 1e-5)
    T3,
    /// `table4-r17`: Table 5.2.2.1-5 (1024QAM)
    T4,
}

impl CqiTable {
    fn rows(self) -> &'static [(u8, u16, f64); 15] {
        match self {
            CqiTable::T1 => &CQI_TABLE1,
            CqiTable::T2 => &CQI_TABLE2,
            CqiTable::T3 => &CQI_TABLE3,
            CqiTable::T4 => &CQI_TABLE4,
        }
    }
    /// `(Qm, code rate x 1024, efficiency)` of CQI index `1..=15`.
    pub fn entry(self, cqi: u8) -> (u8, u16, f64) {
        self.rows()[cqi as usize - 1]
    }
    /// Transport block error probability bound of 5.2.2.1.
    pub fn target_bler(self) -> f64 {
        if self == CqiTable::T3 { 1e-5 } else { 0.1 }
    }
}

/// Smallest per-RE SINR (dB, AWGN, SISO) at which the CQI's (modulation, code rate) meets the BLER
/// target on the CSI reference resource of 38.214 5.2.2.5.1 (12 PDSCH+DM-RS symbols of which one carries
/// DM-RS, 20 PRBs, no overhead, RV 0), measured with `pdsch_link` (see `tests::print_thresholds`).
#[derive(Debug, Clone, PartialEq)]
pub struct CqiThresholds {
    pub table: CqiTable,
    pub snr_db: [f64; 15],
}

impl CqiThresholds {
    /// Measured thresholds for tables 1, 2 and 4; `None` for table 3 (BLER target 1e-5 cannot be established
    /// by Monte Carlo here: supply a threshold set explicitly).
    pub fn default_for(table: CqiTable) -> Option<Self> {
        let snr_db = match table {
            CqiTable::T1 => CQI_SNR_T1,
            CqiTable::T2 => CQI_SNR_T2,
            CqiTable::T4 => CQI_SNR_T4,
            CqiTable::T3 => return None,
        };
        Some(CqiThresholds { table, snr_db })
    }
    /// Highest CQI whose threshold does not exceed `sinr_db` (0 = out of range).
    pub fn cqi(&self, sinr_db: f64) -> u8 {
        (0..15).rev().find(|&i| sinr_db >= self.snr_db[i]).map_or(0, |i| i as u8 + 1)
    }
}

// Measured on this implementation's AWGN link (tests::print_thresholds, 150 trials per point, 0.25 dB steps).
/// PRBs of the reference allocation used for the thresholds.
pub const N_PRB_REF: usize = 6;
const CQI_SNR_T1: [f64; 15] = [-6.75, -5.0, -3.0, -1.0, 1.0, 2.5, 4.5, 6.25, 8.25, 9.75, 11.75, 13.5, 15.75, 17.5, 19.25];
const CQI_SNR_T2: [f64; 15] = [-6.75, -3.0, 1.0, 4.5, 6.25, 8.25, 9.75, 11.75, 13.5, 15.75, 17.5, 19.0, 20.75, 23.25, 25.25];
const CQI_SNR_T4: [f64; 15] = [-6.75, -3.0, 1.0, 4.5, 8.25, 11.75, 13.5, 15.75, 17.5, 19.0, 20.75, 23.25, 25.25, 27.25, 30.5];

/// SINR offsets (dB, relative to the CQI's `CQI_SNR_T1` threshold) of the measured BLER curve points.
pub const CQI_BLER_OFFSETS_DB: [f64; 8] = [-2.0, -1.5, -1.0, -0.5, 0.0, 0.5, 1.0, 1.5];
/// Trials per curve point of `CQI_BLER_T1`.
pub const CQI_BLER_TRIALS: usize = 300;
/// BLER of each CQI-table-1 reference link (`cqi_link(T1, cqi, N_PRB_REF)`, AWGN, this receiver) at
/// `CQI_BLER_OFFSETS_DB` around its threshold; measured by `tests::print_bler_curves` (CQI_BLER_TRIALS trials per point).
pub const CQI_BLER_T1: [[f64; 8]; 15] = [
    [0.9667, 0.8233, 0.5767, 0.25, 0.0633, 0.0067, 0.0, 0.0],
    [0.9967, 0.92, 0.62, 0.22, 0.04, 0.0, 0.0, 0.0],
    [1.0, 0.9767, 0.8667, 0.5033, 0.0933, 0.01, 0.0, 0.0],
    [1.0, 1.0, 0.9167, 0.52, 0.0533, 0.0, 0.0, 0.0],
    [1.0, 1.0, 0.8967, 0.4467, 0.02, 0.0, 0.0, 0.0],
    [1.0, 1.0, 0.99, 0.56, 0.04, 0.0, 0.0, 0.0],
    [1.0, 1.0, 0.98, 0.5333, 0.0333, 0.0, 0.0, 0.0],
    [1.0, 1.0, 0.9967, 0.69, 0.0167, 0.0, 0.0, 0.0],
    [1.0, 1.0, 0.99, 0.6133, 0.0167, 0.0, 0.0, 0.0],
    [1.0, 1.0, 0.9933, 0.64, 0.0133, 0.0, 0.0, 0.0],
    [1.0, 1.0, 1.0, 0.8033, 0.0533, 0.0, 0.0, 0.0],
    [1.0, 1.0, 1.0, 0.9033, 0.0833, 0.0033, 0.0, 0.0],
    [1.0, 1.0, 1.0, 0.68, 0.0233, 0.0, 0.0, 0.0],
    [1.0, 1.0, 0.9967, 0.6967, 0.0, 0.0, 0.0, 0.0],
    [1.0, 1.0, 0.9967, 0.72, 0.02, 0.0, 0.0, 0.0],
];

/// BLER of the table-1 CQI's reference link at per-RE SINR `sinr_db` (AWGN), interpolated in log10(BLER) between the
/// measured points of `CQI_BLER_T1`; below the first point the first value, above the last point the log-linear
/// extrapolation of the last two non-zero points (a zero measured point is taken as 1 / (2 trials)).
pub fn cqi_bler_t1(cqi: u8, sinr_db: f64) -> f64 {
    let c = usize::from(cqi.clamp(1, 15)) - 1;
    let x = sinr_db - CQI_SNR_T1[c];
    let floor = 0.5 / CQI_BLER_TRIALS as f64;
    // monotone (running minimum) log curve
    let mut y = [0.0f64; 8];
    let mut m = 1.0f64;
    for (i, v) in CQI_BLER_T1[c].iter().enumerate() {
        m = m.min(v.max(floor));
        y[i] = m.log10();
    }
    let o = &CQI_BLER_OFFSETS_DB;
    if x <= o[0] {
        return 10f64.powf(y[0]);
    }
    let i = o.iter().rposition(|p| *p <= x).unwrap_or(0).min(o.len() - 2);
    let slope = (y[i + 1] - y[i]) / (o[i + 1] - o[i]);
    // past the last point keep the last measured slope (never rising)
    10f64.powf(y[i] + slope.min(0.0) * (x - o[i])).min(1.0)
}

/// The reference-resource link of a CQI: the MCS-table row with exactly the CQI's `(Qm, R)`, searching
/// the table of the same family first.
pub fn cqi_link(table: CqiTable, cqi: u8, n_prb: usize) -> Option<LinkConfig> {
    let (qm, rate, _) = table.entry(cqi);
    let order: [McsTable; 4] = match table {
        CqiTable::T1 | CqiTable::T3 => [McsTable::Qam64, McsTable::Qam64LowSe, McsTable::Qam256, McsTable::Qam1024],
        CqiTable::T2 => [McsTable::Qam256, McsTable::Qam64, McsTable::Qam64LowSe, McsTable::Qam1024],
        CqiTable::T4 => [McsTable::Qam1024, McsTable::Qam256, McsTable::Qam64, McsTable::Qam64LowSe],
    };
    for t in order {
        for idx in 0..t.valid_count() as u8 {
            if let Some(McsLookup::Valid(e)) = t.lookup(idx) {
                if e.qm == qm && e.rate_x2048 == 2 * rate {
                    return Some(LinkConfig { table: t, mcs: idx, n_prb, n_symb: 12, n_dmrs_per_prb: 12, n_oh_per_prb: 0, redundancy_version: 0 });
                }
            }
        }
    }
    None
}

/// gNB: MCS index for a reported CQI: the highest valid index of `mcs_table` whose spectral efficiency
/// `Qm R` does not exceed that of the CQI (exact `(Qm, R)` matches are picked identically); `0` (the most
/// robust entry) when even index 0 is above the CQI. `None` for CQI 0 (out of range).
pub fn cqi_to_mcs(cqi_table: CqiTable, cqi: u8, mcs_table: McsTable) -> Option<u8> {
    if cqi == 0 {
        return None;
    }
    let (qm, rate, _) = cqi_table.entry(cqi);
    let eff = qm as u32 * rate as u32 * 2; // x2048
    let mut best = 0u8;
    for idx in 0..mcs_table.valid_count() as u8 {
        if let Some(McsLookup::Valid(e)) = mcs_table.lookup(idx) {
            if e.qm as u32 * e.rate_x2048 as u32 <= eff {
                best = idx;
            }
        }
    }
    Some(best)
}

/// Outer-loop link adaptation (gNB): the delta applied to the reported SINR moves up by `step_up` on
/// ACK and down by `step_up (1 - bler) / bler` on NACK, which holds the BLER at `target` (the standard
/// OLLA rule; implementation choice, not a spec item).
#[derive(Debug, Clone)]
pub struct OuterLoop {
    pub offset_db: f64,
    pub step_up_db: f64,
    pub target: f64,
    pub min_db: f64,
    pub max_db: f64,
}

impl OuterLoop {
    pub fn new(target: f64, step_up_db: f64) -> Self {
        OuterLoop { offset_db: 0.0, step_up_db, target, min_db: -15.0, max_db: 15.0 }
    }
    pub fn on_harq(&mut self, ack: bool) {
        if ack {
            self.offset_db += self.step_up_db;
        } else {
            self.offset_db -= self.step_up_db * (1.0 - self.target) / self.target;
        }
        self.offset_db = self.offset_db.clamp(self.min_db, self.max_db);
    }
}

/// gNB link adaptation: reported CQI -> MCS with the outer loop. The SINR behind the reported CQI (its
/// threshold) plus the outer-loop offset selects the CQI actually used, which `cqi_to_mcs` maps to an MCS.
#[derive(Debug, Clone)]
pub struct LinkAdaptation {
    pub thr: CqiThresholds,
    pub mcs_table: McsTable,
    pub olla: OuterLoop,
}

impl LinkAdaptation {
    pub fn new(thr: CqiThresholds, mcs_table: McsTable, step_up_db: f64) -> Self {
        let target = thr.table.target_bler();
        LinkAdaptation { thr, mcs_table, olla: OuterLoop::new(target, step_up_db) }
    }
    /// MCS for the latest reported CQI (`None` for CQI 0: out of range, do not schedule).
    pub fn select_mcs(&self, reported_cqi: u8) -> Option<u8> {
        if reported_cqi == 0 {
            return None;
        }
        let sinr = self.thr.snr_db[reported_cqi as usize - 1] + self.olla.offset_db;
        let cqi = self.thr.cqi(sinr).max(1);
        cqi_to_mcs(self.thr.table, cqi, self.mcs_table)
    }
    pub fn on_harq(&mut self, ack: bool) {
        self.olla.on_harq(ack);
    }
}

// ---- Type I single-panel codebook (38.214 5.2.2.2.1) -------------------------------------------

/// Precoding matrix `W` (`P x v`, row-major) of the Type I single-panel codebook.
pub type Precoder = Vec<Vec<Cx>>;

fn phi(n: usize) -> Cx {
    Cx::cis(PI * n as f64 / 2.0)
}

/// `v_l` of 5.2.2.2.1 for `N1 = 2, N2 = 1, O1 = 4`: `[1, e^{j 2 pi l / 8}]`.
fn v4(l: usize) -> [Cx; 2] {
    [Cx::ONE, Cx::cis(2.0 * PI * l as f64 / 8.0)]
}

/// Number of codebook indices `(i11, i13, i2)` per rank: 2 ports: rank 1: i2 0..3; rank 2: i2 0..1.
/// 4 ports (`N1 = 2, N2 = 1`, mode 1): rank 1: i11 0..7, i2 0..3; rank 2: i11 0..7, i13 0..1, i2 0..1.
pub fn codebook_size(ports: usize, rank: usize) -> Vec<(usize, usize, usize)> {
    let mut out = Vec::new();
    match (ports, rank) {
        (2, 1) => (0..4).for_each(|i2| out.push((0, 0, i2))),
        (2, 2) => (0..2).for_each(|i2| out.push((0, 0, i2))),
        (4, 1) => (0..8).for_each(|l| (0..4).for_each(|i2| out.push((l, 0, i2)))),
        (4, 2) => (0..8).for_each(|l| (0..2).for_each(|i13| (0..2).for_each(|i2| out.push((l, i13, i2))))),
        _ => panic!("supported: 2 or 4 ports, rank 1 or 2"),
    }
    out
}

/// Precoder for `(ports, rank)` and codebook indices `(i11, i13, i2)` (`i12 = 0` since `N2 = 1`).
pub fn precoder(ports: usize, rank: usize, i11: usize, i13: usize, i2: usize) -> Precoder {
    let c = |re: f64, im: f64| Cx::new(re, im);
    match (ports, rank) {
        (2, 1) => {
            // Table 5.2.2.2.1-1: (1/sqrt2) [1, x], x = 1, j, -1, -j
            let x = [c(1.0, 0.0), c(0.0, 1.0), c(-1.0, 0.0), c(0.0, -1.0)][i2];
            let s = 0.5f64.sqrt();
            vec![vec![Cx::new(s, 0.0)], vec![x.scale(s)]]
        }
        (2, 2) => {
            // (1/2) [[1, 1], [1, -1]] and (1/2) [[1, 1], [j, -j]]
            let x = [c(1.0, 0.0), c(0.0, 1.0)][i2];
            vec![vec![c(0.5, 0.0), c(0.5, 0.0)], vec![x.scale(0.5), (-x).scale(0.5)]]
        }
        (4, 1) => {
            // W = (1/sqrt P) [v_l; phi_n v_l], P = 4
            let v = v4(i11);
            let s = 0.5;
            let p = phi(i2);
            vec![vec![v[0].scale(s)], vec![v[1].scale(s)], vec![(p * v[0]).scale(s)], vec![(p * v[1]).scale(s)]]
        }
        (4, 2) => {
            // i1,3 -> k1 (Table 5.2.2.2.1-3, N1 = 2, N2 = 1): 0 -> 0, 1 -> O1 = 4; l' = l + k1
            let k1 = if i13 == 0 { 0 } else { 4 };
            let l2 = (i11 + k1) % 32;
            let v = v4(i11);
            let w = v4(l2);
            let s = 1.0 / 8f64.sqrt(); // 1 / sqrt(2 P)
            let p = phi(i2);
            vec![
                vec![v[0].scale(s), w[0].scale(s)],
                vec![v[1].scale(s), w[1].scale(s)],
                vec![(p * v[0]).scale(s), (-(p * w[0])).scale(s)],
                vec![(p * v[1]).scale(s), (-(p * w[1])).scale(s)],
            ]
        }
        _ => panic!("supported: 2 or 4 ports, rank 1 or 2"),
    }
}

// ---- small complex linear algebra (<= 2 x 2 inverse suffices: rank <= 2) --------------------------

/// Per-layer MMSE SINR (linear) of the effective channel `G = H W` (`n_rx x v`): `1 / [(I + G^H G / nv)^-1]_ll - 1`.
pub fn mmse_sinr(h: &[Vec<Cx>], w: &Precoder, noise_var: f64) -> Vec<f64> {
    let (nrx, p, v) = (h.len(), w.len(), w[0].len());
    let mut g = vec![vec![Cx::ZERO; v]; nrx];
    for r in 0..nrx {
        for l in 0..v {
            for t in 0..p {
                g[r][l] += h[r][t] * w[t][l];
            }
        }
    }
    // A = I + G^H G / nv  (v x v)
    let mut a = vec![vec![Cx::ZERO; v]; v];
    for i in 0..v {
        for j in 0..v {
            let mut s = Cx::ZERO;
            for r in 0..nrx {
                s += g[r][i].conj() * g[r][j];
            }
            a[i][j] = s.scale(1.0 / noise_var) + if i == j { Cx::ONE } else { Cx::ZERO };
        }
    }
    let inv = if v == 1 {
        vec![vec![Cx::ONE / a[0][0]]]
    } else {
        let det = a[0][0] * a[1][1] - a[0][1] * a[1][0];
        vec![vec![a[1][1] / det, (-a[0][1]) / det], vec![(-a[1][0]) / det, a[0][0] / det]]
    };
    (0..v).map(|l| (1.0 / inv[l][l].re - 1.0).max(0.0)).collect()
}

/// Result of the UE-side RI/PMI/CQI selection.
#[derive(Debug, Clone, PartialEq)]
pub struct CsiChoice {
    pub rank: usize,
    pub i11: usize,
    pub i13: usize,
    pub i2: usize,
    pub cqi: u8,
    /// mean layer SINR (dB) behind the CQI
    pub sinr_db: f64,
}

/// Choose `(RI, PMI)` maximising `rank x efficiency(CQI)` for the wideband channel `h` (`n_rx x ports`,
/// per-RE gain relative to unit-power CSI-RS) and noise-plus-interference variance `noise_var`; CQI from
/// the mean (in dB) MMSE layer SINR against `thr` (one CQI for all layers: single codeword up to rank 4).
pub fn select_ri_pmi(h: &[Vec<Cx>], noise_var: f64, thr: &CqiThresholds, allowed_ranks: &[usize]) -> CsiChoice {
    let ports = h[0].len();
    let mut best: Option<(f64, CsiChoice)> = None;
    for &rank in allowed_ranks {
        if rank > ports.min(2) || rank > h.len() {
            continue;
        }
        for (i11, i13, i2) in codebook_size(ports, rank) {
            let w = precoder(ports, rank, i11, i13, i2);
            let sinr = mmse_sinr(h, &w, noise_var);
            // mean in the dB domain: a weak layer pulls the single codeword's CQI down (conservative UE choice)
            let mean_db = sinr.iter().map(|&x| 10.0 * x.max(1e-6).log10()).sum::<f64>() / sinr.len() as f64;
            let cqi = thr.cqi(mean_db);
            let metric = if cqi == 0 { 0.0 } else { rank as f64 * thr.table.entry(cqi).2 } + 1e-6 * mean_db;
            if best.as_ref().map_or(true, |(m, _)| metric > *m) {
                best = Some((metric, CsiChoice { rank, i11, i13, i2, cqi, sinr_db: mean_db }));
            }
        }
    }
    best.expect("at least rank 1 must be allowed").1
}

// ---- CSI report bits (TS 38.212 Table 6.3.1.1.2-1, -3, -7) --------------------------------------

fn bits_of(v: usize, n: usize) -> Vec<u8> {
    (0..n).map(|i| ((v >> (n - 1 - i)) & 1) as u8).collect()
}

fn ceil_log2(x: usize) -> usize {
    let mut n = 0;
    while (1usize << n) < x {
        n += 1;
    }
    n
}

/// Configuration of a wideband `cri-RI-PMI-CQI` report on a Type I single-panel codebook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportConfig {
    pub ports: usize,
    pub allowed_ranks: Vec<usize>,
    /// `K_s^CSI-RS` (CRI present when > 1)
    pub n_csi_rs_resources: usize,
    pub li: bool,
}

impl ReportConfig {
    fn ri_bits(&self) -> usize {
        let n_ri = ceil_log2(self.allowed_ranks.len());
        match self.ports {
            1 => 0,
            2 => n_ri.min(1),
            _ => n_ri.min(2),
        }
    }
    fn li_bits(&self, rank: usize) -> usize {
        if !self.li || self.ports == 1 {
            0
        } else if self.ports == 2 {
            ceil_log2(rank)
        } else {
            ceil_log2(rank).min(2)
        }
    }
    /// `(X1 bits, X2 bits)` of the PMI for `rank` (Table 6.3.1.1.2-1, codebookMode 1, N2 = 1).
    fn pmi_bits(&self, rank: usize) -> (usize, usize) {
        match (self.ports, rank) {
            (1, _) => (0, 0),
            (2, 1) => (0, 2),
            (2, 2) => (0, 1),
            (_, 1) => (3, 2),
            (_, 2) => (3 + 1, 1),
            _ => panic!("rank > 2 not supported"),
        }
    }
    /// `B(r)` of Table 6.3.1.1.2-7: PMI + CQI + LI bits.
    fn b(&self, rank: usize) -> usize {
        let (x1, x2) = self.pmi_bits(rank);
        x1 + x2 + 4 + self.li_bits(rank)
    }
    /// Pack the report in the field order of Table 6.3.1.1.2-7: CRI, RI, LI, zero padding, PMI X1, PMI X2, CQI.
    pub fn pack(&self, cri: usize, c: &CsiChoice) -> Vec<u8> {
        let mut out = Vec::new();
        if self.n_csi_rs_resources > 1 {
            out.extend(bits_of(cri, ceil_log2(self.n_csi_rs_resources)));
        }
        let ri_idx = self.allowed_ranks.iter().position(|&r| r == c.rank).expect("rank not allowed");
        out.extend(bits_of(ri_idx, self.ri_bits()));
        if self.li && c.rank >= 1 {
            out.extend(bits_of(0, self.li_bits(c.rank)));
        }
        let n_max = self.allowed_ranks.iter().map(|&r| self.b(r)).max().unwrap();
        let pad = n_max - self.b(c.rank);
        out.extend(core::iter::repeat(0u8).take(pad));
        let (x1, x2) = self.pmi_bits(c.rank);
        if self.ports > 1 {
            // X1 = (i11, i12 [absent], i13): i11 first, then i13 (rank 2)
            let i11_bits = if self.ports > 2 { 3 } else { 0 };
            out.extend(bits_of(c.i11, i11_bits));
            if self.ports > 2 && c.rank == 2 {
                out.extend(bits_of(c.i13, 1));
            }
            debug_assert_eq!(i11_bits + usize::from(self.ports > 2 && c.rank == 2), x1);
            out.extend(bits_of(c.i2, x2));
        }
        out.extend(bits_of(c.cqi as usize, 4));
        out
    }
    /// Total payload size for `rank` (padded to the maximum over the allowed ranks).
    pub fn payload_bits(&self, rank: usize) -> usize {
        let cri = if self.n_csi_rs_resources > 1 { ceil_log2(self.n_csi_rs_resources) } else { 0 };
        let n_max = self.allowed_ranks.iter().map(|&r| self.b(r)).max().unwrap();
        cri + self.ri_bits() + self.li_bits(rank) + (n_max - self.b(rank)) + self.b(rank)
    }
}

// ---- L1-RSRP (TS 38.133 Table 10.1.6.1-1/-2, TS 38.214 5.2.1.4.3, 38.212 Table 6.3.1.1.2-6/-8) ----

/// 7-bit L1-RSRP report value for `rsrp_dbm`: 0 for `< -140 dBm`, `i` for `[-141 + i, -140 + i)`, 97 for `>= -44`.
pub fn l1_rsrp_index(rsrp_dbm: f64) -> u8 {
    if rsrp_dbm < -140.0 {
        0
    } else if rsrp_dbm >= -44.0 {
        97
    } else {
        (rsrp_dbm.floor() as i32 + 141) as u8
    }
}
/// Lower edge of the interval of a 7-bit L1-RSRP index (dBm).
pub fn l1_rsrp_lower_dbm(idx: u8) -> f64 {
    if idx == 0 { f64::NEG_INFINITY } else { idx as f64 - 141.0 }
}
/// 4-bit differential L1-RSRP (2 dB steps below the largest value, 0..=15).
pub fn l1_rsrp_diff_index(best_dbm: f64, dbm: f64) -> u8 {
    (((best_dbm - dbm).max(0.0) / 2.0).floor() as i32).min(15) as u8
}

/// L1-RSRP report (Table 6.3.1.1.2-8 order): CRI #1..#n, RSRP #1 (7 bits), differential RSRP #2..#n (4 bits).
/// `meas` are `(cri, rsrp_dbm)`; the `n` strongest are reported, strongest first.
pub fn l1_rsrp_report(meas: &[(usize, f64)], n: usize, n_resources: usize) -> Vec<u8> {
    let mut m = meas.to_vec();
    m.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap());
    m.truncate(n);
    let cri_bits = ceil_log2(n_resources);
    let mut out = Vec::new();
    for &(cri, _) in &m {
        out.extend(bits_of(cri, cri_bits));
    }
    out.extend(bits_of(l1_rsrp_index(m[0].1) as usize, 7));
    for &(_, r) in m.iter().skip(1) {
        out.extend(bits_of(l1_rsrp_diff_index(m[0].1, r) as usize, 4));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cqi_tables_have_the_spec_values() {
        assert_eq!(CqiTable::T1.entry(1), (2, 78, 0.1523));
        assert_eq!(CqiTable::T1.entry(15), (6, 948, 5.5547));
        assert_eq!(CqiTable::T2.entry(12), (8, 711, 5.5547));
        assert_eq!(CqiTable::T3.entry(1), (2, 30, 0.0586));
        assert_eq!(CqiTable::T4.entry(15), (10, 948, 9.2578));
        // efficiency = Qm R / 1024 to the table's 4 decimals
        for t in [CqiTable::T1, CqiTable::T2, CqiTable::T3, CqiTable::T4] {
            for i in 1..=15 {
                let (q, r, e) = t.entry(i);
                assert!((q as f64 * r as f64 / 1024.0 - e).abs() < 6e-4, "{t:?} {i}");
            }
        }
    }

    #[test]
    fn every_cqi_has_an_exact_mcs_row() {
        for t in [CqiTable::T1, CqiTable::T2, CqiTable::T4] {
            for i in 1..=15 {
                assert!(cqi_link(t, i, 20).is_some(), "{t:?} CQI {i}");
            }
        }
    }

    #[test]
    fn cqi_to_mcs_is_monotone_and_exact_where_rows_match() {
        for (ct, mt) in [(CqiTable::T1, McsTable::Qam64), (CqiTable::T2, McsTable::Qam256), (CqiTable::T4, McsTable::Qam1024), (CqiTable::T3, McsTable::Qam64LowSe)] {
            let mut prev = 0u8;
            for cqi in 1..=15 {
                let m = cqi_to_mcs(ct, cqi, mt).unwrap();
                assert!(m >= prev, "{ct:?} cqi {cqi}");
                prev = m;
                // the chosen MCS never exceeds the CQI's spectral efficiency (except the lowest-entry fallback)
                if let Some(McsLookup::Valid(e)) = mt.lookup(m) {
                    let (q, r, _) = ct.entry(cqi);
                    assert!(m == 0 || e.qm as u32 * e.rate_x2048 as u32 <= q as u32 * r as u32 * 2);
                }
            }
        }
        // CQI 7 of table 1 (16QAM, 378) is MCS 11 of Table 5.1.3.1-1 (16QAM 378)
        assert_eq!(cqi_to_mcs(CqiTable::T1, 7, McsTable::Qam64), Some(11));
        assert_eq!(cqi_to_mcs(CqiTable::T1, 0, McsTable::Qam64), None);
    }

    #[test]
    fn precoders_have_unit_total_power_and_orthogonal_columns() {
        for (p, r) in [(2usize, 1usize), (2, 2), (4, 1), (4, 2)] {
            for (a, b, c) in codebook_size(p, r) {
                let w = precoder(p, r, a, b, c);
                let n: f64 = w.iter().flatten().map(|x| x.norm_sqr()).sum();
                assert!((n - 1.0).abs() < 1e-12, "P={p} rank={r}: total power of W is 1");
                // columns orthogonal for rank 2
                if r == 2 {
                    let mut s = Cx::ZERO;
                    for row in &w {
                        s += row[0].conj() * row[1];
                    }
                    assert!(s.abs() < 1e-12, "P={p} {a} {b} {c}");
                }
            }
        }
    }

    #[test]
    fn two_port_table_matches_38214_table_5_2_2_2_1_1() {
        let w = precoder(2, 1, 0, 0, 3);
        assert!((w[1][0] - Cx::new(0.0, -0.5f64.sqrt())).abs() < 1e-12);
        let w = precoder(2, 2, 0, 0, 1);
        assert!((w[1][0] - Cx::new(0.0, 0.5)).abs() < 1e-12 && (w[1][1] - Cx::new(0.0, -0.5)).abs() < 1e-12);
    }

    #[test]
    fn pmi_picks_the_beam_of_a_line_of_sight_channel() {
        // 4 ports, single RX antenna, channel = [v_5; phi_2 v_5] direction
        let v = v4(5);
        let p = phi(2);
        // the receive-side channel is the conjugate of the matched precoder (G = H W)
        let h = vec![vec![v[0].conj(), v[1].conj(), (p * v[0]).conj(), (p * v[1]).conj()]];
        let thr = CqiThresholds { table: CqiTable::T1, snr_db: core::array::from_fn(|i| -6.0 + 2.0 * i as f64) };
        let c = select_ri_pmi(&h, 0.1, &thr, &[1, 2]);
        assert_eq!((c.rank, c.i11, c.i2), (1, 5, 2));
        // beamforming gain: |h w|^2 = 4 for the matched beam
        let w = precoder(4, 1, 5, 0, 2);
        let s = mmse_sinr(&h, &w, 0.1);
        assert!((s[0] - 4.0 / 0.1).abs() < 1e-9);
    }

    #[test]
    fn rank_two_for_well_conditioned_channels_at_high_snr_only() {
        // 2 RX, 2 ports, identity channel
        let h = vec![vec![Cx::ONE, Cx::ZERO], vec![Cx::ZERO, Cx::ONE]];
        let thr = CqiThresholds { table: CqiTable::T1, snr_db: core::array::from_fn(|i| -6.0 + 2.2 * i as f64) };
        let hi = select_ri_pmi(&h, 0.001, &thr, &[1, 2]);
        assert_eq!(hi.rank, 2);
        let lo = select_ri_pmi(&h, 3.0, &thr, &[1, 2]);
        assert_eq!(lo.rank, 1);
        // rank-1 channel (both RX see the same combination) never selects rank 2
        let h1 = vec![vec![Cx::ONE, Cx::ONE], vec![Cx::ONE, Cx::ONE]];
        assert_eq!(select_ri_pmi(&h1, 0.001, &thr, &[1, 2]).rank, 1);
    }

    #[test]
    fn report_bit_layout_follows_table_6_3_1_1_2() {
        let cfg2 = ReportConfig { ports: 2, allowed_ranks: vec![1, 2], n_csi_rs_resources: 1, li: false };
        // 2 ports: RI 1 bit; rank 1: PMI 2 + CQI 4 = 6, rank 2: PMI 1 + CQI 4 = 5 -> padded to 6 (O_P = 1)
        assert_eq!(cfg2.payload_bits(1), 1 + 6);
        assert_eq!(cfg2.payload_bits(2), 1 + 1 + 5);
        let c = CsiChoice { rank: 2, i11: 0, i13: 0, i2: 1, cqi: 9, sinr_db: 0.0 };
        let b = cfg2.pack(0, &c);
        assert_eq!(b, vec![1, /*pad*/ 0, /*X2*/ 1, /*CQI*/ 1, 0, 0, 1]);
        let cfg4 = ReportConfig { ports: 4, allowed_ranks: vec![1, 2], n_csi_rs_resources: 4, li: true };
        // CRI 2 bits, RI 1 bit, LI (rank 1: 0 bits; rank 2: 1 bit); rank 1: X1 3 + X2 2 + CQI 4 = 9 (+LI 0); rank 2: 4 + 1 + 4 + LI 1 = 10
        assert_eq!(cfg4.payload_bits(1), 2 + 1 + 0 + 1 + 9);
        assert_eq!(cfg4.payload_bits(2), 2 + 1 + 1 + 0 + 10);
        let c1 = CsiChoice { rank: 1, i11: 6, i13: 0, i2: 3, cqi: 5, sinr_db: 0.0 };
        let b = cfg4.pack(2, &c1);
        assert_eq!(b.len(), cfg4.payload_bits(1));
        assert_eq!(&b[..2], &[1, 0], "CRI");
        assert_eq!(b[2], 0, "RI index 0 = rank 1");
    }

    #[test]
    fn l1_rsrp_quantisation() {
        assert_eq!(l1_rsrp_index(-150.0), 0);
        assert_eq!(l1_rsrp_index(-140.0), 1);
        assert_eq!(l1_rsrp_index(-139.5), 1);
        assert_eq!(l1_rsrp_index(-139.0), 2);
        assert_eq!(l1_rsrp_index(-44.0), 97);
        assert_eq!(l1_rsrp_index(-20.0), 97);
        assert_eq!(l1_rsrp_index(-45.0), 96);
        assert_eq!(l1_rsrp_diff_index(-80.0, -81.9), 0);
        assert_eq!(l1_rsrp_diff_index(-80.0, -82.0), 1);
        assert_eq!(l1_rsrp_diff_index(-80.0, -200.0), 15);
        let r = l1_rsrp_report(&[(0, -90.0), (3, -70.5), (2, -75.0)], 3, 4);
        // CRI 3, 2, 0 (2 bits each), RSRP#1 = index(-70.5) = 70 (7 bits), diffs 2 (-75: 4.5/2 -> 2) and 9 (-90: 19.5/2 -> 9)
        assert_eq!(&r[..6], &[1, 1, 1, 0, 0, 0]);
        assert_eq!(r.len(), 6 + 7 + 8);
        assert_eq!(&r[6..13], &[1, 0, 0, 0, 1, 1, 0]);
        assert_eq!(&r[13..17], &[0, 0, 1, 0]);
        assert_eq!(&r[17..21], &[1, 0, 0, 1]);
    }

    /// CQI -> MCS loop in an end-to-end test (CSI-driven link adaptation over the AWGN link): the UE reports
    /// the CQI of its (biased) SINR estimate, the gNB maps CQI to MCS with the outer loop, the TB is sent
    /// through the real PDSCH chain (`pdsch_link`), and ACK/NACK drives the loop. Whatever the UE bias, the
    /// MCS settles on the same value and the BLER on the 10 % target of 38.214 5.2.2.1.
    #[test]
    fn cqi_to_mcs_loop_converges_to_the_bler_target_despite_ue_bias() {
        let thr = CqiThresholds::default_for(CqiTable::T1).unwrap();
        let true_sinr = 14.0;
        let slots = if cfg!(debug_assertions) { 450 } else { 900 };
        let step_up = if cfg!(debug_assertions) { 0.25 } else { 0.1 };
        let mut final_mcs = Vec::new();
        for (case, bias) in [("unbiased", 0.0), ("UE under-reports by 6 dB", -6.0), ("UE over-reports by 4 dB", 4.0)] {
            let mut la = LinkAdaptation::new(thr.clone(), McsTable::Qam64, step_up);
            let mut mcs_hist = Vec::new();
            let (mut tx, mut nack) = (0usize, 0usize);
            for slot in 0..slots {
                let cqi = thr.cqi(true_sinr + bias);
                let Some(mcs) = la.select_mcs(cqi) else { continue };
                let cfg = LinkConfig { table: McsTable::Qam64, mcs, n_prb: 6, n_symb: 12, n_dmrs_per_prb: 12, n_oh_per_prb: 0, redundancy_version: 0 };
                let errs = awgn_block_errors(&cfg, true_sinr, 1, 7000 + slot as u64, CHARACTERISATION_DECODER).unwrap();
                la.on_harq(errs == 0);
                mcs_hist.push(mcs);
                if slot >= slots / 2 {
                    tx += 1;
                    nack += errs;
                }
            }
            let bler = nack as f64 / tx as f64;
            let tail = &mcs_hist[mcs_hist.len() / 2..];
            let mean_mcs = tail.iter().map(|&m| m as f64).sum::<f64>() / tail.len() as f64;
            assert!((0.03..=0.22).contains(&bler), "{case}: BLER {bler} (offset {:.1} dB, mean MCS {mean_mcs:.1})", la.olla.offset_db);
            final_mcs.push(mean_mcs);
        }
        let (lo, hi) = (final_mcs.iter().cloned().fold(f64::MAX, f64::min), final_mcs.iter().cloned().fold(f64::MIN, f64::max));
        assert!(hi - lo <= 2.5, "settled MCS differs by bias: {final_mcs:?}");
    }

    /// Regenerates the SINR thresholds of `CQI_SNR_T*` (run with
    /// `CARGO_PROFILE_DEV_OPT_LEVEL=3 cargo test -p sw-nr --lib print_thresholds -- --ignored --nocapture`).
    /// One threshold per distinct `(Qm, R)` pair (the CQI tables share many rows).
    #[test]
    #[ignore]
    fn print_thresholds() {
        let mut done: alloc::collections::BTreeMap<(u8, u16), f64> = alloc::collections::BTreeMap::new();
        for t in [CqiTable::T1, CqiTable::T2, CqiTable::T4] {
            for cqi in 1..=15u8 {
                let (qm, rate, eff) = t.entry(cqi);
                if done.contains_key(&(qm, rate)) {
                    continue;
                }
                let cfg = cqi_link(t, cqi, N_PRB_REF).unwrap();
                // start 3 dB below the Shannon bound of the efficiency and walk up in 1 dB steps
                let mut snr = (10.0 * (2f64.powf(eff) - 1.0).log10() - 1.0).floor();
                let bler = |snr: f64, n: usize, seed: u64| awgn_block_errors(&cfg, snr, n, seed, CHARACTERISATION_DECODER).unwrap() as f64 / n as f64;
                while bler(snr, 30, 100 + cqi as u64) > t.target_bler() {
                    snr += 1.0;
                }
                // refine within the last dB with more trials
                let mut s = snr - 1.0;
                let mut res = snr;
                while s <= snr {
                    if bler(s, 150, 900 + cqi as u64) <= t.target_bler() {
                        res = s;
                        break;
                    }
                    s += 0.25;
                }
                done.insert((qm, rate), res);
            }
        }
        for t in [CqiTable::T1, CqiTable::T2, CqiTable::T4] {
            let v: Vec<f64> = (1..=15).map(|c| done[&{ let (q, r, _) = t.entry(c); (q, r) }]).collect();
            println!("{t:?} = {:?}", v);
        }
        let _ = Rng::new(0);
    }

    /// Regenerates `CQI_BLER_T1` (run with `CARGO_PROFILE_DEV_OPT_LEVEL=3 cargo test -p sw-nr --lib print_bler_curves --
    /// --ignored --nocapture`): BLER of each table-1 CQI's reference link at `CQI_BLER_OFFSETS_DB` around its threshold.
    #[test]
    #[ignore]
    fn print_bler_curves() {
        for cqi in 1..=15u8 {
            let cfg = cqi_link(CqiTable::T1, cqi, N_PRB_REF).unwrap();
            let thr = CQI_SNR_T1[cqi as usize - 1];
            let v: Vec<f64> = CQI_BLER_OFFSETS_DB
                .iter()
                .enumerate()
                .map(|(i, o)| awgn_block_errors(&cfg, thr + o, CQI_BLER_TRIALS, 7000 + 100 * cqi as u64 + i as u64, CHARACTERISATION_DECODER).unwrap() as f64 / CQI_BLER_TRIALS as f64)
                .collect();
            println!("    {v:?},");
        }
    }

    #[test]
    fn bler_curves_are_monotone_and_meet_the_threshold() {
        for cqi in 1..=15u8 {
            let thr = CQI_SNR_T1[cqi as usize - 1];
            let mut last = 1.0;
            for s in (-40..=40).map(|i| thr + i as f64 * 0.1) {
                let b = cqi_bler_t1(cqi, s);
                assert!(b <= last + 1e-12 && (0.0..=1.0).contains(&b), "cqi {cqi} at {s}: {b} after {last}");
                last = b;
            }
            // the CQI threshold is the 10 % point (measured with fewer trials: within the trial resolution)
            assert!(cqi_bler_t1(cqi, thr) <= 0.2, "cqi {cqi}: {}", cqi_bler_t1(cqi, thr));
            assert!(cqi_bler_t1(cqi, thr - 2.0) > cqi_bler_t1(cqi, thr + 1.5));
        }
    }

    /// Spot re-measurement of a few curve points (guards against the table drifting from the decoder).
    #[test]
    fn bler_curve_points_match_the_decoder() {
        for (cqi, i) in [(3u8, 2usize), (7, 3), (11, 4)] {
            let cfg = cqi_link(CqiTable::T1, cqi, N_PRB_REF).unwrap();
            let s = CQI_SNR_T1[cqi as usize - 1] + CQI_BLER_OFFSETS_DB[i];
            let n = 120;
            let m = awgn_block_errors(&cfg, s, n, 31 + cqi as u64, CHARACTERISATION_DECODER).unwrap() as f64 / n as f64;
            let t = CQI_BLER_T1[cqi as usize - 1][i];
            // binomial: 4 sigma of the two estimates
            let sd = (t.max(0.02) * (1.0 - t.min(0.98)) * (1.0 / n as f64 + 1.0 / CQI_BLER_TRIALS as f64)).sqrt();
            assert!((m - t).abs() <= 4.0 * sd + 0.02, "cqi {cqi} offset {}: measured {m}, table {t}", CQI_BLER_OFFSETS_DB[i]);
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
