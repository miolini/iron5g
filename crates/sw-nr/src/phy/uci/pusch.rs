//! UCI on PUSCH (TS 38.212 6.3.2.4.1 coded-symbol counts `Q'`, 6.2.7 data/control multiplexing,
//! TS 38.213 9.3 beta offsets). Single PUSCH transmission, no CG-UCI/UTO-UCI, no repetition type B,
//! no multi-slot TB: the cases "with UL-SCH" and "without UL-SCH" of the text.

use crate::phy::pucch::tables::{BETA_CSI, BETA_HARQ};
use crate::phy::uci::crc_len;

/// `beta_offset^{HARQ-ACK}` for `I_offset` (Table 9.3-1).
pub fn beta_harq(i: usize) -> f64 {
    BETA_HARQ[i]
}
/// `beta_offset^{CSI-part1/2}` for `I_offset` (Table 9.3-2).
pub fn beta_csi(i: usize) -> f64 {
    BETA_CSI[i]
}

/// Geometry of the scheduled PUSCH that the UCI counts depend on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Geometry {
    pub n_symb: usize,
    /// `M_sc^PUSCH`: scheduled bandwidth in subcarriers.
    pub n_sc: usize,
    /// OFDM symbols (0-based in the PUSCH) that carry DM-RS.
    pub dmrs: Vec<usize>,
    /// PT-RS subcarriers per symbol (`M_sc^PT-RS(l)`), may be empty (= 0).
    pub ptrs: Vec<usize>,
}

impl Geometry {
    /// `M_sc^UCI(l)`.
    pub fn m_uci(&self, l: usize) -> usize {
        if self.dmrs.contains(&l) {
            0
        } else {
            self.n_sc - self.ptrs.get(l).copied().unwrap_or(0)
        }
    }
    pub fn sum_m(&self) -> usize {
        (0..self.n_symb).map(|l| self.m_uci(l)).sum()
    }
    /// `l_0`: first symbol without DM-RS after the first DM-RS symbol(s).
    pub fn l0(&self) -> usize {
        let mut l = 0;
        while l < self.n_symb && !self.dmrs.contains(&l) {
            l += 1;
        }
        while l < self.n_symb && self.dmrs.contains(&l) {
            l += 1;
        }
        l
    }
    pub fn sum_m_from_l0(&self) -> usize {
        (self.l0()..self.n_symb).map(|l| self.m_uci(l)).sum()
    }
}

fn l_of(o: usize) -> usize {
    if o >= 360 { 11 } else { crc_len(o) }
}

fn ceil_div(a: f64) -> usize {
    // protects against 3.0000000000000004-style rounding of exact products
    (a - 1e-9).ceil().max(0.0) as usize
}

/// `Q'_ACK` with UL-SCH (6.3.2.4.1.1): `min(ceil((O+L) beta sum_M / sum_K), ceil(alpha sum_{l>=l0} M))`.
pub fn q_ack_ulsch(o_ack: usize, beta: f64, geom: &Geometry, sum_k: usize, alpha: f64) -> usize {
    let a = ceil_div((o_ack + l_of(o_ack)) as f64 * beta * geom.sum_m() as f64 / sum_k as f64);
    let b = ceil_div(alpha * geom.sum_m_from_l0() as f64);
    a.min(b)
}

/// `Q'_ACK` without UL-SCH: `min(ceil((O+L) beta / (R Qm)), ceil(alpha sum_{l>=l0} M))`.
pub fn q_ack_no_ulsch(o_ack: usize, beta: f64, geom: &Geometry, r: f64, qm: usize, alpha: f64) -> usize {
    let a = ceil_div((o_ack + l_of(o_ack)) as f64 * beta / (r * qm as f64));
    let b = ceil_div(alpha * geom.sum_m_from_l0() as f64);
    a.min(b)
}

/// `Q'_CSI-1` with UL-SCH; `q_ack_star` is `Q'_ACK` for more than 2 HARQ-ACK bits and `sum M_rvd`
/// (the reserved REs) for at most 2 bits.
pub fn q_csi1_ulsch(o: usize, beta: f64, geom: &Geometry, sum_k: usize, alpha: f64, q_ack_star: usize) -> usize {
    let a = ceil_div((o + l_of(o)) as f64 * beta * geom.sum_m() as f64 / sum_k as f64);
    let b = ceil_div(alpha * geom.sum_m() as f64).saturating_sub(q_ack_star);
    a.min(b)
}

/// `Q'_CSI-1` without UL-SCH.
pub fn q_csi1_no_ulsch(o: usize, beta: f64, geom: &Geometry, r: f64, qm: usize, _alpha: f64, q_ack_star: usize, has_part2: bool) -> usize {
    if has_part2 {
        let a = ceil_div((o + l_of(o)) as f64 * beta / (r * qm as f64));
        a.min(geom.sum_m().saturating_sub(q_ack_star))
    } else {
        geom.sum_m().saturating_sub(q_ack_star)
    }
}

/// `Q'_CSI-2` with UL-SCH; `q_ack` is `Q'_ACK` for more than 2 bits and 0 for at most 2 bits.
pub fn q_csi2_ulsch(o: usize, beta: f64, geom: &Geometry, sum_k: usize, alpha: f64, q_ack: usize, q_csi1: usize) -> usize {
    let a = ceil_div((o + l_of(o)) as f64 * beta * geom.sum_m() as f64 / sum_k as f64);
    let b = ceil_div(alpha * geom.sum_m() as f64).saturating_sub(q_ack).saturating_sub(q_csi1);
    a.min(b)
}

/// `Q'_CSI-2` without UL-SCH: all remaining REs.
pub fn q_csi2_no_ulsch(geom: &Geometry, q_ack: usize, q_csi1: usize) -> usize {
    geom.sum_m().saturating_sub(q_ack).saturating_sub(q_csi1)
}

/// Source of one multiplexed coded bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// UL-SCH coded bit `g^{UL-SCH}_i`
    Data,
    /// HARQ-ACK coded bit
    Ack,
    Csi1,
    Csi2,
}

/// Inputs of the multiplexing procedure of 6.2.7.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxInput {
    pub geom: Geometry,
    pub n_l: usize,
    pub qm: usize,
    /// Number of OFDM symbols of the first hop (`None`: no frequency hopping).
    pub hop_split: Option<usize>,
    pub g_ack: usize,
    pub ack_bits: usize,
    /// `G^ACK_rvd` for at most 2 HARQ-ACK bits (computed with `O_ACK = 2`), else 0.
    pub g_ack_rvd: usize,
    pub g_csi1: usize,
    pub g_csi2: usize,
}

/// The multiplexed sequence `g_0, g_1, ...` of step 6 of 6.2.7, as `(source, index into that
/// source's coded-bit sequence)`. UL-SCH bits run from the remaining REs; the number of UL-SCH
/// bits is the number of `Data` entries.
pub fn multiplex(inp: &MuxInput) -> Vec<(Kind, usize)> {
    let g = &inp.geom;
    let nlq = inp.n_l * inp.qm;
    let n_symb = g.n_symb;
    let hops: Vec<(usize, usize)> = match inp.hop_split {
        Some(h) => vec![(0, h), (h, n_symb)],
        None => vec![(0, n_symb)],
    };
    let nh = hops.len();
    let first_after_dmrs = |lo: usize, hi: usize| {
        let mut k = lo;
        while k < hi && !g.dmrs.contains(&k) {
            k += 1;
        }
        while k < hi && g.dmrs.contains(&k) {
            k += 1;
        }
        k
    };
    let first_no_dmrs = |lo: usize, hi: usize| {
        let mut k = lo;
        while k < hi && g.dmrs.contains(&k) {
            k += 1;
        }
        k
    };
    let l_ack: Vec<usize> = hops.iter().map(|&(lo, hi)| first_after_dmrs(lo, hi)).collect();
    let l_csi: Vec<usize> = hops.iter().map(|&(lo, hi)| first_no_dmrs(lo, hi)).collect();
    // G(1), G(2) split (6.2.7)
    let split = |total: usize| -> Vec<usize> {
        if nh == 1 {
            vec![total]
        } else {
            let h1 = nlq * (total / (2 * nlq));
            vec![h1, total - h1]
        }
    };
    let mut phi_uci: Vec<Vec<usize>> = (0..n_symb).map(|l| if g.dmrs.contains(&l) { vec![] } else { (0..g.n_sc).collect() }).collect();
    // DM-RS symbols carry no data (all CDM groups of the DM-RS symbol are without data)
    let mut phi_ul: Vec<Vec<usize>> = (0..n_symb).map(|l| if g.dmrs.contains(&l) { vec![] } else { (0..g.n_sc).collect() }).collect();
    let mut place: Vec<Vec<Option<(Kind, usize)>>> = vec![vec![None; g.n_sc]; n_symb]; // per RE; the v loop is the NL*Qm bits of an RE

    // Fill helper: distribute `gt` bits (per hop) over the REs of `avail` starting at symbols `start`,
    // as in the while-loops of 6.2.7 (stride d), calling `emit(l, k, first_bit_index)` for each RE.
    fn run(
        gt: &[usize],
        start: &[usize],
        nlq: usize,
        avail: &mut Vec<Vec<usize>>,
        remove_from_ul: Option<&mut Vec<Vec<usize>>>,
        mut emit: impl FnMut(usize, usize, usize),
        remove_from_avail: bool,
    ) {
        let mut all = 0usize;
        let mut ul = remove_from_ul;
        for (i, &gi) in gt.iter().enumerate() {
            let mut l = start[i];
            let mut cnt = 0usize;
            while cnt < gi {
                if l >= avail.len() {
                    break;
                }
                let m = avail[l].len();
                if m > 0 {
                    let rem = gi - cnt;
                    let (d, mc) = if rem >= m * nlq { (1, m) } else { (m / (rem / nlq), rem / nlq) };
                    let chosen: Vec<usize> = (0..mc).map(|j| avail[l][j * d]).collect();
                    for &k in &chosen {
                        emit(l, k, all);
                        all += nlq;
                        cnt += nlq;
                    }
                    if remove_from_avail {
                        avail[l].retain(|k| !chosen.contains(k));
                    }
                    if let Some(u) = ul.as_deref_mut() {
                        u[l].retain(|k| !chosen.contains(k));
                    }
                }
                l += 1;
            }
        }
    }

    // Step 1: reserved REs for 1-2 bit HARQ-ACK
    let mut rvd: Vec<Vec<usize>> = vec![vec![]; n_symb];
    if inp.ack_bits <= 2 && inp.g_ack_rvd > 0 {
        let gr = split(inp.g_ack_rvd);
        let mut avail = phi_ul.clone();
        // the reserved REs are taken from the UL-SCH set but stay in it
        run(&gr, &l_ack, nlq, &mut avail, None, |l, k, _| rvd[l].push(k), false);
        for r in rvd.iter_mut() {
            r.sort_unstable();
        }
    }
    // Step 2: HARQ-ACK with more than 2 bits
    if inp.ack_bits > 2 && inp.g_ack > 0 {
        let ga = split(inp.g_ack);
        let mut tmp = phi_uci.clone();
        run(&ga, &l_ack, nlq, &mut tmp, Some(&mut phi_ul), |l, k, idx| place[l][k] = Some((Kind::Ack, idx)), true);
        // the used REs also leave Phi^UCI
        phi_uci = tmp;
    }
    // Step 3: CSI part 1 then part 2 on Phi^UCI \ Phi^rvd
    if inp.g_csi1 > 0 || inp.g_csi2 > 0 {
        for (kind, gt) in [(Kind::Csi1, inp.g_csi1), (Kind::Csi2, inp.g_csi2)] {
            if gt == 0 {
                continue;
            }
            let gs = split(gt);
            let mut avail: Vec<Vec<usize>> = (0..n_symb).map(|l| phi_uci[l].iter().copied().filter(|k| !rvd[l].contains(k)).collect()).collect();
            let mut used: Vec<(usize, usize)> = Vec::new();
            run(&gs, &l_csi, nlq, &mut avail, Some(&mut phi_ul), |l, k, idx| {
                place[l][k] = Some((kind, idx));
                used.push((l, k));
            }, true);
            for (l, k) in used {
                phi_uci[l].retain(|x| *x != k);
            }
        }
    }
    // Step 4: UL-SCH on the remaining REs
    let mut data_idx = 0usize;
    for l in 0..n_symb {
        for &k in &phi_ul[l] {
            place[l][k] = Some((Kind::Data, data_idx));
            data_idx += nlq;
        }
    }
    // Step 5: HARQ-ACK with at most 2 bits over the reserved REs
    if inp.ack_bits >= 1 && inp.ack_bits <= 2 && inp.g_ack > 0 {
        let ga = split(inp.g_ack);
        let mut avail = rvd.clone();
        run(&ga, &l_ack, nlq, &mut avail, None, |l, k, idx| place[l][k] = Some((Kind::Ack, idx)), false);
    }
    // Step 6: l-major, k ascending, v
    let mut out = Vec::new();
    for l in 0..n_symb {
        for k in 0..g.n_sc {
            if let Some((kind, idx)) = place[l][k] {
                for v in 0..nlq {
                    out.push((kind, idx + v));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geom() -> Geometry {
        Geometry { n_symb: 14, n_sc: 12 * 12, dmrs: vec![2, 11], ptrs: vec![] }
    }

    #[test]
    fn geometry_helpers() {
        let g = geom();
        assert_eq!(g.l0(), 3);
        assert_eq!(g.sum_m(), 12 * 144);
        assert_eq!(g.sum_m_from_l0(), 11 * 144 - 144);
        let g2 = Geometry { n_symb: 14, n_sc: 12, dmrs: vec![0, 1], ptrs: vec![] };
        assert_eq!(g2.l0(), 2);
    }

    #[test]
    fn beta_tables_follow_the_spec_text() {
        assert_eq!(beta_harq(0), 1.0);
        assert_eq!(beta_harq(15), 126.0);
        assert_eq!(beta_harq(20), 0.05);
        assert_eq!(beta_csi(0), 1.125);
        assert_eq!(beta_csi(18), 20.0);
    }

    #[test]
    fn q_prime_limits() {
        let g = geom();
        // cap by alpha * sum M(l >= l0)
        let q = q_ack_ulsch(2, 50.0, &g, 100, 0.5);
        assert_eq!(q, ((0.5 * g.sum_m_from_l0() as f64).ceil()) as usize);
        // small payload, large TB: rate-driven
        let q = q_ack_ulsch(2, 2.0, &g, 8000, 1.0);
        assert_eq!(q, (2.0 * 2.0 * g.sum_m() as f64 / 8000.0).ceil() as usize);
        assert_eq!(q_csi2_no_ulsch(&g, 10, 20), g.sum_m() - 30);
    }

    #[test]
    fn multiplex_partitions_all_resource_elements() {
        for hop in [None, Some(7)] {
            let g = Geometry { n_symb: 14, n_sc: 24, dmrs: vec![1, 8], ptrs: vec![] };
            let inp = MuxInput { geom: g.clone(), n_l: 1, qm: 4, hop_split: hop, g_ack: 96, ack_bits: 5, g_ack_rvd: 0, g_csi1: 128, g_csi2: 64 };
            let seq = multiplex(&inp);
            assert_eq!(seq.len(), 12 * 24 * 4);
            let count = |k: Kind| seq.iter().filter(|(x, _)| *x == k).count();
            assert_eq!(count(Kind::Ack), 96);
            assert_eq!(count(Kind::Csi1), 128);
            assert_eq!(count(Kind::Csi2), 64);
            assert_eq!(count(Kind::Data), 12 * 24 * 4 - 96 - 128 - 64);
            // every coded bit of each source appears exactly once
            for k in [Kind::Ack, Kind::Csi1, Kind::Csi2, Kind::Data] {
                let mut idx: Vec<usize> = seq.iter().filter(|(x, _)| *x == k).map(|(_, i)| *i).collect();
                idx.sort_unstable();
                assert!(idx.iter().enumerate().all(|(a, &b)| a == b), "{k:?}");
            }
        }
    }

    #[test]
    fn small_ack_punctures_reserved_resource_elements() {
        let g = Geometry { n_symb: 14, n_sc: 12, dmrs: vec![2], ptrs: vec![] };
        let inp = MuxInput { geom: g, n_l: 1, qm: 2, hop_split: None, g_ack: 8, ack_bits: 2, g_ack_rvd: 8, g_csi1: 0, g_csi2: 0 };
        let seq = multiplex(&inp);
        assert_eq!(seq.iter().filter(|(k, _)| *k == Kind::Ack).count(), 8);
        // the total is the RE count; data lost exactly the punctured bits
        assert_eq!(seq.len(), 13 * 12 * 2);
        assert_eq!(seq.iter().filter(|(k, _)| *k == Kind::Data).count(), 13 * 12 * 2 - 8);
    }

    const VECTORS: &str = include_str!("../../../../../tools/ref/phy_vectors/uci_pusch.txt");

    fn kv(line: &str) -> crate::maps::HashMap<&str, &str> {
        line.split(' ').filter_map(|p| p.split_once('=')).collect()
    }
    fn list(s: &str) -> Vec<usize> {
        s.split(',').filter(|x| !x.is_empty() && *x != "-").map(|x| x.parse().unwrap()).collect()
    }

    /// `tools/ref/uci_ref.py pusch` (written from the 38.212 6.3.2.4.1 / 6.2.7 text): Q' counts for
    /// HARQ-ACK / CSI-1 / CSI-2 with and without UL-SCH, and nine multiplexing layouts.
    #[test]
    fn pusch_uci_matches_independent_python_reference() {
        let (mut nq, mut nm) = (0, 0);
        for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
            let f = kv(line);
            if line.starts_with("q ") {
                let n_symb: usize = f["n_symb"].parse().unwrap();
                let g = Geometry { n_symb, n_sc: f["n_sc"].parse().unwrap(), dmrs: list(f["dmrs"]), ptrs: list(f["ptrs"]) };
                let (o, beta, sk): (usize, f64, usize) = (f["o"].parse().unwrap(), f["beta"].parse().unwrap(), f["sum_k"].parse().unwrap());
                let alpha: f64 = f["alpha"].parse().unwrap();
                let (r, qm): (f64, usize) = (f["R"].parse().unwrap(), f["qm"].parse().unwrap());
                let qa: usize = f["qa"].parse().unwrap();
                let (o1, o2): (usize, usize) = (f["o1"].parse().unwrap(), f["o2"].parse().unwrap());
                assert_eq!(q_ack_ulsch(o, beta, &g, sk, alpha), f["qack_ul"].parse::<usize>().unwrap(), "{line}");
                assert_eq!(q_ack_no_ulsch(o, beta, &g, r, qm, alpha), f["qack_noul"].parse::<usize>().unwrap(), "{line}");
                let q1 = q_csi1_ulsch(o1, beta, &g, sk, alpha, qa);
                assert_eq!(q1, f["q1_ul"].parse::<usize>().unwrap(), "{line}");
                assert_eq!(q_csi1_no_ulsch(o1, beta, &g, r, qm, alpha, qa, true), f["q1_noul_p2"].parse::<usize>().unwrap());
                assert_eq!(q_csi1_no_ulsch(o1, beta, &g, r, qm, alpha, qa, false), f["q1_noul"].parse::<usize>().unwrap());
                assert_eq!(q_csi2_ulsch(o2, beta, &g, sk, alpha, qa, q1), f["q2_ul"].parse::<usize>().unwrap());
                nq += 1;
            } else if line.starts_with("mux ") {
                let hop: usize = f["hop"].parse().unwrap();
                let inp = MuxInput {
                    geom: Geometry { n_symb: f["n_symb"].parse().unwrap(), n_sc: f["n_sc"].parse().unwrap(), dmrs: list(f["dmrs"]), ptrs: vec![] },
                    n_l: f["n_l"].parse().unwrap(),
                    qm: f["qm"].parse().unwrap(),
                    hop_split: if hop == 0 { None } else { Some(hop) },
                    g_ack: f["g_ack"].parse().unwrap(),
                    ack_bits: f["ack_bits"].parse().unwrap(),
                    g_ack_rvd: f["g_rvd"].parse().unwrap(),
                    g_csi1: f["g_csi1"].parse().unwrap(),
                    g_csi2: f["g_csi2"].parse().unwrap(),
                };
                let got: Vec<String> = multiplex(&inp)
                    .into_iter()
                    .map(|(k, i)| format!("{}{}", match k { Kind::Data => "D", Kind::Ack => "A", Kind::Csi1 => "1", Kind::Csi2 => "2" }, i))
                    .collect();
                let want: Vec<&str> = line.split("seq=").nth(1).unwrap().split(' ').collect();
                assert_eq!(got.len(), want.len(), "{line:.120}");
                for (i, (a, b)) in got.iter().zip(&want).enumerate() {
                    assert_eq!(a, b, "position {i}: {line:.140}");
                }
                nm += 1;
            }
        }
        assert!(nq >= 60 && nm >= 9, "{nq} {nm}");
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
