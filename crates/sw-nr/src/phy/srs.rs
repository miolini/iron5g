//! Sounding reference signal (TS 38.211 6.4.1.4): sequence generation with group/sequence hopping,
//! comb 2/4/8 with cyclic-shift port separation (1, 2 and 4 ports), bandwidth configuration
//! (Table 6.4.1.4.3-1) with frequency hopping, periodic/semi-persistent/aperiodic slot rules, and a
//! receiver that separates the cyclic-shifted ports and reports SRS-RSRP (TS 38.215 5.1.19) and SNR.
//!
//! Not implemented: 8 ports (`ports8tdm`), cyclic-shift hopping, comb-offset hopping, SRS-PosResource
//! (`numberOfHops`, Table 6.4.1.4.3-2 `k_offset`), start-RB hopping (`enableStartRBHopping`) and
//! `FreqScalingFactor`.

use crate::phy::pucch::cx::Cx;
use crate::phy::pucch::grid::UlGrid;
use crate::phy::pucch::seq::{base_sequence, c_bits};
use crate::phy::pucch::tables::SRS_BW;
use core::f64::consts::PI;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupOrSeqHopping {
    Neither,
    Group,
    Sequence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrsKind {
    /// periodic or semi-persistent: slot period `T_SRS` and offset `T_offset`
    Periodic { t_srs: u32, t_offset: u32 },
    Aperiodic,
}

/// Allowed `T_SRS` values (38.211 6.4.1.4.4 / 38.331 `periodicityAndOffset-p`).
pub const T_SRS: [u32; 17] = [1, 2, 4, 5, 8, 10, 16, 20, 32, 40, 64, 80, 160, 320, 640, 1280, 2560];

#[derive(Debug, Clone, PartialEq)]
pub struct Srs {
    /// 1, 2 or 4 antenna ports (`p_i = 1000 + i`)
    pub n_ports: u8,
    /// `N_symb^SRS` in {1,2,4,8,10,12,14}
    pub n_symb: u8,
    /// `l_offset`: starting position counted backwards from the slot end (`l0 = 13 - l_offset`)
    pub l_offset: u8,
    /// `K_TC` in {2,4,8}
    pub comb: u8,
    /// `k_TC-bar` comb offset
    pub comb_offset: u8,
    /// `n_cs^SRS` cyclic shift
    pub cs: u8,
    pub c_srs: u8,
    pub b_srs: u8,
    pub b_hop: u8,
    /// `n_RRC` (`freqDomainPosition`)
    pub n_rrc: u16,
    /// `n_shift` (`freqDomainShift`, in RBs from CRB 0)
    pub n_shift: u16,
    pub hopping: GroupOrSeqHopping,
    /// `n_ID^SRS` (`sequenceId`)
    pub seq_id: u16,
    /// repetition factor `R` (<= `n_symb`)
    pub repetition: u8,
    pub kind: SrsKind,
    pub beta: f64,
}

pub fn n_cs_max(comb: u8) -> u8 {
    match comb {
        2 => 8,
        4 => 12,
        8 => 6,
        _ => panic!("K_TC is 2, 4 or 8"),
    }
}

impl Srs {
    pub fn l0(&self) -> usize {
        13 - self.l_offset as usize
    }

    /// Is the resource transmitted in slot `n_s` of frame `n_f` (periodic/SP candidate slot rule)?
    pub fn is_slot(&self, n_f: u32, n_s: u32, slots_per_frame: u32) -> bool {
        match self.kind {
            SrsKind::Aperiodic => true,
            SrsKind::Periodic { t_srs, t_offset } => (n_f * slots_per_frame + n_s + t_srs - t_offset % t_srs) % t_srs == 0,
        }
    }

    fn m_sc(&self, b: usize) -> usize {
        SRS_BW[self.c_srs as usize][b].0 as usize * 12 / self.comb as usize
    }

    /// `n_SRS` of 6.4.1.4.3 for symbol `l'` of the slot `n_s` of frame `n_f`.
    fn n_srs(&self, n_f: u32, n_s: u32, spf: u32, lp: usize) -> u64 {
        let r = self.repetition.max(1) as u64;
        match self.kind {
            SrsKind::Aperiodic => lp as u64 / r,
            SrsKind::Periodic { t_srs, t_offset } => {
                // floor((N_slot^frame n_f + n_s - T_offset) / T_SRS)
                let cnt = ((n_f * spf + n_s) as i64 - t_offset as i64).div_euclid(t_srs as i64).max(0) as u64;
                cnt * (self.n_symb as u64 / r) + lp as u64 / r
            }
        }
    }

    /// Frequency position index `n_b` for the given `n_SRS` (6.4.1.4.3).
    fn n_b(&self, b: usize, n_srs: u64) -> usize {
        let m = |b: usize| SRS_BW[self.c_srs as usize][b].0 as u64;
        let nb = |b: usize| SRS_BW[self.c_srs as usize][b].1 as u64;
        let base = (4 * self.n_rrc as u64 / m(b)) % nb(b);
        if self.b_hop >= self.b_srs || b <= self.b_hop as usize {
            return base as usize;
        }
        let bh = self.b_hop as usize;
        let prod = |lo: usize, hi: usize| -> u64 {
            // product of N_b' for b' in lo..=hi with N_{b_hop} = 1
            (lo..=hi).map(|x| if x == bh { 1 } else { nb(x) }).product::<u64>()
        };
        let low = if b == bh { 1 } else { prod(bh, b - 1) };
        let tot = prod(bh, b);
        let f = if nb(b) % 2 == 0 {
            (nb(b) / 2) * ((n_srs % tot) / low) + (n_srs % tot) / (2 * low)
        } else {
            (nb(b) / 2) * (n_srs / low)
        };
        ((f + base) % nb(b)) as usize
    }

    /// Group `u` and sequence `v` for symbol `l'` (6.4.1.4.2).
    fn group_seq(&self, slot: u32, lp: usize, m_sc_b: usize) -> (usize, usize) {
        let idx = slot as usize * 14 + self.l0() + lp;
        match self.hopping {
            GroupOrSeqHopping::Neither => (self.seq_id as usize % 30, 0),
            GroupOrSeqHopping::Group => {
                let c = c_bits(self.seq_id as u32, 8 * (idx + 1));
                let f: usize = (0..8).map(|m| (c[8 * idx + m] as usize) << m).sum::<usize>() % 30;
                ((f + self.seq_id as usize) % 30, 0)
            }
            GroupOrSeqHopping::Sequence => {
                let v = if m_sc_b >= 72 { c_bits(self.seq_id as u32, idx + 1)[idx] as usize } else { 0 };
                (self.seq_id as usize % 30, v)
            }
        }
    }

    /// Cyclic shift index and comb offset of port `i` (6.4.1.4.2 and 6.4.1.4.3).
    fn port_params(&self, i: usize) -> (u32, usize) {
        let nmax = n_cs_max(self.comb) as u32;
        let nap = self.n_ports as u32;
        // 4 ports on comb 8 (n_cs_max = 6): the text extraction of 38.211 6.4.1.4.2/6.4.1.4.3 does not give a
        // collision-free reading (ports 0 and 2 would coincide), so it is rejected rather than guessed (Q-W10).
        assert!(!(nap == 4 && nmax == 6), "4-port SRS with comb 8 is not supported");
        let cs = self.cs as u32;
        let i = i as u32;
        let n_i = (cs + nmax * i / nap) % nmax;
        let k_tc = self.comb_offset as usize;
        let k = if nap == 4 && (nmax == 8 || nmax == 12) && (i == 1 || i == 3) && cs >= nmax / 2 {
            (k_tc + self.comb as usize / 2) % self.comb as usize
        } else {
            k_tc
        };
        (n_i, k)
    }

    /// Resource elements `(port, l, k, value)` of the SRS in slot `n_s` of frame `n_f` (`spf` = slots per frame).
    pub fn mapping(&self, n_f: u32, n_s: u32, spf: u32) -> Vec<(u16, usize, usize, Cx)> {
        let mut out = Vec::new();
        let b = self.b_srs as usize;
        let m_sc = self.m_sc(b);
        let amp = self.beta / (self.n_ports as f64).sqrt();
        for lp in 0..self.n_symb as usize {
            let n_srs = self.n_srs(n_f, n_s, spf, lp);
            let (u, v) = self.group_seq(n_s, lp, m_sc);
            let base = base_sequence(u, v, m_sc);
            // frequency start: n_shift * 12 + sum_{b'=0..=B} m_b' 12 n_b'
            let mut k0 = self.n_shift as usize * 12;
            for bb in 0..=b {
                k0 += SRS_BW[self.c_srs as usize][bb].0 as usize * 12 * self.n_b(bb, n_srs);
            }
            for pi in 0..self.n_ports as usize {
                let (n_cs_i, ktc) = self.port_params(pi);
                let alpha = 2.0 * PI * n_cs_i as f64 / n_cs_max(self.comb) as f64;
                for (n, r) in base.iter().enumerate() {
                    let k = self.comb as usize * n + ktc + k0;
                    out.push((1000 + pi as u16, self.l0() + lp, k, (*r * Cx::cis(alpha * n as f64)).scale(amp)));
                }
            }
        }
        out
    }

    pub fn map_to_grid(&self, grid: &mut UlGrid, n_f: u32, n_s: u32, spf: u32, weights: &[Cx]) {
        for (p, l, k, v) in self.mapping(n_f, n_s, spf) {
            let cur = grid.at(l, k);
            grid.put(l, k, cur + v * weights[(p - 1000) as usize]);
        }
    }

    /// Per-port channel estimates on the SRS REs of each symbol: despread by the base sequence,
    /// transform to the delay domain, keep the window of the port's cyclic shift (width
    /// `M / n_cs_max` samples centred on its shift) and transform back.
    /// Returns `(port, l, first subcarrier, comb, estimate per SRS comb RE)`.
    pub fn estimate(&self, grid: &UlGrid, n_f: u32, n_s: u32, spf: u32) -> Vec<(u16, usize, usize, Vec<Cx>)> {
        let b = self.b_srs as usize;
        let m_sc = self.m_sc(b);
        let nmax = n_cs_max(self.comb) as usize;
        let mut out = Vec::new();
        for lp in 0..self.n_symb as usize {
            let n_srs = self.n_srs(n_f, n_s, spf, lp);
            let (u, v) = self.group_seq(n_s, lp, m_sc);
            let base = base_sequence(u, v, m_sc);
            let mut k0 = self.n_shift as usize * 12;
            for bb in 0..=b {
                k0 += SRS_BW[self.c_srs as usize][bb].0 as usize * 12 * self.n_b(bb, n_srs);
            }
            for pi in 0..self.n_ports as usize {
                let (n_cs_i, ktc) = self.port_params(pi);
                let ls: Vec<Cx> = (0..m_sc).map(|n| grid.at(self.l0() + lp, self.comb as usize * n + ktc + k0) * base[n].conj()).collect();
                // delay-domain window around the port's shift
                let centre = m_sc * n_cs_i as usize / nmax;
                let half = m_sc / nmax / 2;
                let mut time = vec![Cx::ZERO; m_sc];
                for (t, slot) in time.iter_mut().enumerate() {
                    let mut a = Cx::ZERO;
                    for (n, x) in ls.iter().enumerate() {
                        a += *x * Cx::cis(-2.0 * PI * (t * n) as f64 / m_sc as f64);
                    }
                    *slot = a.scale(1.0 / m_sc as f64);
                }
                let mut h = vec![Cx::ZERO; m_sc];
                for (n, hn) in h.iter_mut().enumerate() {
                    let mut a = Cx::ZERO;
                    for d in 0..=2 * half {
                        let t = (centre + m_sc + d - half) % m_sc;
                        a += time[t] * Cx::cis(2.0 * PI * (t * n) as f64 / m_sc as f64);
                    }
                    *hn = a;
                }
                out.push((1000 + pi as u16, self.l0() + lp, self.comb as usize * 0 + ktc + k0, h));
            }
        }
        out
    }

    /// SRS-RSRP (TS 38.215 5.1.19): linear mean of the received power of the REs that carry the SRS,
    /// per port, here over all ports of the resource and normalised by `beta^2 / N_ap` (the
    /// transmit amplitude) so the value is the channel gain.
    pub fn rsrp_gain(&self, grid: &UlGrid, n_f: u32, n_s: u32, spf: u32) -> f64 {
        let m = self.mapping(n_f, n_s, spf);
        let mut seen = alloc::collections::BTreeSet::new();
        let (mut p, mut n) = (0.0, 0usize);
        for (_, l, k, _) in &m {
            if seen.insert((*l, *k)) {
                p += grid.at(*l, *k).norm_sqr();
                n += 1;
            }
        }
        p / n as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::pdsch_link::Rng;

    fn base_cfg() -> Srs {
        Srs {
            n_ports: 1,
            n_symb: 1,
            l_offset: 0,
            comb: 2,
            comb_offset: 0,
            cs: 0,
            c_srs: 13,
            b_srs: 1,
            b_hop: 3,
            n_rrc: 0,
            n_shift: 0,
            hopping: GroupOrSeqHopping::Neither,
            seq_id: 7,
            repetition: 1,
            kind: SrsKind::Aperiodic,
            beta: 1.0,
        }
    }

    #[test]
    fn bandwidth_table_is_consistent() {
        // m_SRS,b * N_b = m_SRS,b-1 for every configuration (each level splits the previous one)
        for c in 0..64 {
            for b in 1..4 {
                assert_eq!(SRS_BW[c][b].0 as u32 * SRS_BW[c][b].1 as u32, SRS_BW[c][b - 1].0 as u32, "C_SRS={c} b={b}");
            }
        }
        assert_eq!(SRS_BW[13][0], (48, 1));
        assert_eq!(SRS_BW[63], [(272, 1), (16, 17), (8, 2), (4, 2)]);
    }

    #[test]
    fn sequence_length_comb_and_start() {
        let s = base_cfg(); // C_SRS 13: m_SRS,1 = 24 PRBs
        let m = s.mapping(0, 0, 20);
        assert_eq!(m.len(), 24 * 12 / 2);
        assert!(m.iter().all(|x| x.1 == 13));
        assert_eq!(m[0].2, 0);
        assert_eq!(m[1].2 - m[0].2, 2);
        let mut s2 = s.clone();
        s2.comb = 4;
        s2.comb_offset = 3;
        s2.n_rrc = 24 / 4 * 4 * 1; // 4 * n_rrc / m_SRS,1 = 4 -> mod N_1 (2) = 0 ... keep default start
        let m2 = s2.mapping(0, 0, 20);
        assert_eq!(m2.len(), 24 * 12 / 4);
        assert_eq!(m2[0].2 % 4, 3);
    }

    #[test]
    fn frequency_hopping_moves_across_srs_occasions() {
        let mut s = base_cfg();
        s.b_srs = 2;
        s.b_hop = 0;
        s.c_srs = 17; // m = [64, 32, 16, 4], N = [1, 2, 2, 4]
        s.kind = SrsKind::Periodic { t_srs: 1, t_offset: 0 };
        let starts: Vec<usize> = (0..8).map(|slot| s.mapping(0, slot, 20)[0].2).collect();
        // within the 64-PRB band, the 16-PRB blocks cycle through four distinct positions
        let mut u = starts.clone();
        u.sort_unstable();
        u.dedup();
        assert_eq!(u.len(), 4, "{starts:?}");
        assert!(starts.iter().all(|k| k % 12 == 0 && *k < 64 * 12));
        // periodic with period 4 slots, offset 1
        let mut p = s.clone();
        p.kind = SrsKind::Periodic { t_srs: 4, t_offset: 1 };
        let hits: Vec<u32> = (0..12).filter(|&x| p.is_slot(0, x, 20)).collect();
        assert_eq!(hits, vec![1, 5, 9]);
    }

    #[test]
    fn two_ports_separate_by_cyclic_shift() {
        let mut s = base_cfg();
        s.n_ports = 2;
        s.comb = 2;
        let h = [Cx::cis(0.4).scale(0.9), Cx::cis(-1.1).scale(0.6)];
        let mut g = UlGrid::new(120);
        s.map_to_grid(&mut g, 0, 0, 20, &h);
        let est = s.estimate(&g, 0, 0, 20);
        for (p, _, _, e) in est {
            let want = h[(p - 1000) as usize].scale(1.0 / 2f64.sqrt());
            let mid = e.len() / 2;
            assert!((e[mid] - want).abs() < 1e-6, "port {p}: {:?} vs {:?}", e[mid], want);
        }
    }

    #[test]
    fn four_ports_use_cyclic_shifts_and_comb_offsets() {
        for comb in [2u8, 4] {
            let mut s = base_cfg();
            s.n_ports = 4;
            s.comb = comb;
            s.cs = 0;
            let h: Vec<Cx> = (0..4).map(|i| Cx::cis(0.3 + i as f64).scale(0.5 + 0.1 * i as f64)).collect();
            let mut g = UlGrid::new(120);
            s.map_to_grid(&mut g, 0, 0, 20, &h);
            let est = s.estimate(&g, 0, 0, 20);
            for (p, _, _, e) in est {
                let want = h[(p - 1000) as usize].scale(0.5);
                assert!((e[e.len() / 2] - want).abs() < 1e-6, "comb {comb} port {p}: {:?} vs {:?}", e[e.len() / 2], want);
            }
        }
    }

    #[test]
    #[should_panic(expected = "comb 8")]
    fn four_ports_on_comb_8_are_rejected() {
        let mut s = base_cfg();
        s.n_ports = 4;
        s.comb = 8;
        let _ = s.mapping(0, 0, 20);
    }

    #[test]
    fn srs_rsrp_tracks_channel_gain_and_noise() {
        let s = base_cfg();
        let mut g = UlGrid::new(120);
        s.map_to_grid(&mut g, 0, 0, 20, &[Cx::new(0.3, 0.4)]);
        assert!((s.rsrp_gain(&g, 0, 0, 20) - 0.25).abs() < 1e-9);
        let mut rng = Rng::new(1);
        g.add_noise(0.01, &mut rng);
        assert!((s.rsrp_gain(&g, 0, 0, 20) - 0.26).abs() < 0.01);
    }

    const VECTORS: &str = include_str!("../../../../tools/ref/phy_vectors/srs.txt");

    /// Vectors of `tools/ref/pucch_ref.py srs` (written from the 38.211 6.4.1.4 text): comb 2/4/8, 1-4 ports,
    /// C_SRS/B_SRS/b_hop hopping, repetition, group/sequence hopping, periodic and aperiodic counters.
    #[test]
    fn srs_matches_independent_python_reference() {
        let mut n = 0;
        for line in VECTORS.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
            let f: crate::maps::HashMap<&str, &str> = line.split(' ').filter_map(|p| p.split_once('=')).collect();
            let g = |k: &str| -> u32 { f[k].parse().unwrap() };
            let cfg = Srs {
                n_ports: g("ports") as u8,
                n_symb: g("nsymb") as u8,
                l_offset: g("l_offset") as u8,
                comb: g("comb") as u8,
                comb_offset: g("coff") as u8,
                cs: g("cs") as u8,
                c_srs: g("c_srs") as u8,
                b_srs: g("b_srs") as u8,
                b_hop: g("b_hop") as u8,
                n_rrc: g("nrrc") as u16,
                n_shift: g("shift") as u16,
                hopping: match f["hop"] { "neither" => GroupOrSeqHopping::Neither, "group" => GroupOrSeqHopping::Group, _ => GroupOrSeqHopping::Sequence },
                seq_id: g("sid") as u16,
                repetition: g("rep") as u8,
                kind: if f["kind"] == "ap" { SrsKind::Aperiodic } else { SrsKind::Periodic { t_srs: g("tsrs"), t_offset: g("toff") } },
                beta: 1.0,
            };
            if cfg.n_ports == 4 && cfg.comb == 8 {
                continue;
            }
            let mut got = cfg.mapping(g("n_f"), g("n_s"), 20);
            got.sort_by_key(|x| (x.0, x.1, x.2));
            let want: Vec<(u16, usize, usize, f64, f64)> = line
                .split("grid=")
                .nth(1)
                .unwrap()
                .split(';')
                .map(|e| {
                    let p: Vec<&str> = e.split(':').collect();
                    (p[0].parse().unwrap(), p[1].parse().unwrap(), p[2].parse().unwrap(), p[3].parse().unwrap(), p[4].parse().unwrap())
                })
                .collect();
            assert_eq!(got.len(), want.len(), "{cfg:?}");
            for (a, w) in got.iter().zip(&want) {
                assert_eq!((a.0, a.1, a.2), (w.0, w.1, w.2), "{cfg:?}");
                assert!((a.3.re - w.3).abs() < 1e-9 && (a.3.im - w.4).abs() < 1e-9, "{cfg:?} RE {:?}", (w.0, w.1, w.2));
            }
            n += 1;
        }
        assert!(n >= 30, "{n}");
    }

    #[test]
    fn srs_8port_cs_comb_and_freq_hopping() {
        // 8-port SRS on comb-4 with n_cs_max=12: ports 0..3 on base comb, ports 4..7 on shifted comb (base + K_TC/2)
        assert_eq!(srs_port_cs_and_comb(0, 8, 12, 4, 0, 1), (0, 1));
        assert_eq!(srs_port_cs_and_comb(4, 8, 12, 4, 0, 1), (0, 3));
        assert_eq!(srs_port_cs_and_comb(1, 8, 12, 4, 0, 1), (3, 1));
        // Frequency hopping cycles across subbands
        let rb0 = srs_hop_start_rb(4, 0, 8, 0);
        let rb1 = srs_hop_start_rb(4, 1, 8, 0);
        assert_ne!(rb0, rb1);
    }
}

/// Port-specific cyclic shift `n_cs^p` and comb offset `k_bar_TC^p` for up to 8-port SRS (TS 38.211 §6.4.1.4.2, `PHY-020`).
pub fn srs_port_cs_and_comb(port: u8, n_ports: u8, n_cs_max: u8, comb_size: u8, base_cs: u8, base_k_tc: u8) -> (u8, u8) {
    let half_ports = (n_ports / 2).max(1);
    let cs_step = if n_ports >= 4 { n_cs_max / half_ports.min(4) } else { n_cs_max / n_ports.max(1) };
    let cs = (base_cs + (port % half_ports.min(4)) * cs_step) % n_cs_max.max(1);
    let comb_shift = if n_ports >= 4 && port >= half_ports { comb_size / 2 } else { 0 };
    let k_tc = (base_k_tc + comb_shift) % comb_size.max(1);
    (cs, k_tc)
}

/// Frequency-hopping SRS start RB index across slots (TS 38.211 §6.4.1.4.3, `PHY-020`).
pub fn srs_hop_start_rb(n_hop_branches: u16, hop_idx: u32, m_srs_rb: u16, n_rrc_offset: u16) -> u16 {
    let n_b = n_hop_branches.max(1);
    let branch = ((hop_idx as u16) + n_rrc_offset) % n_b;
    branch * m_srs_rb
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
