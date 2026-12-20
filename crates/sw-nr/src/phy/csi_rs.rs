//! CSI reference signals (TS 38.211 7.4.1.5): NZP-CSI-RS (1-32 ports, Table 7.4.1.5.3-1 rows 1-18,
//! CDM types, densities), ZP-CSI-RS patterns (same RE pattern, zero power), TRS (density 3, one port,
//! two resources four symbols apart), and the CSI-IM patterns of TS 38.214 5.2.2.4. Receiver side:
//! per-port channel estimation by CDM despreading, CSI-RSRP, interference power from CSI-IM, TRS
//! delay/frequency-offset estimates.
//!
//! Not implemented: 48/64/128-port aggregated resources (Table 7.4.1.5.3-6), CSI-RS in FR2 beam
//! management specifics, `powerControlOffset` (amplitude `beta` is a plain parameter).

use crate::phy::pucch::cx::Cx;
use crate::phy::pucch::grid::UlGrid;
use crate::phy::pucch::seq::c_bits;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdmType {
    NoCdm,
    FdCdm2,
    Cdm4Fd2Td2,
    Cdm8Fd2Td4,
}

impl CdmType {
    /// CDM group size `L`.
    pub fn size(self) -> usize {
        match self {
            CdmType::NoCdm => 1,
            CdmType::FdCdm2 => 2,
            CdmType::Cdm4Fd2Td2 => 4,
            CdmType::Cdm8Fd2Td4 => 8,
        }
    }
    fn k_prime(self) -> usize {
        match self {
            CdmType::NoCdm => 1,
            _ => 2,
        }
    }
    fn l_prime(self) -> usize {
        match self {
            CdmType::NoCdm | CdmType::FdCdm2 => 1,
            CdmType::Cdm4Fd2Td2 => 2,
            CdmType::Cdm8Fd2Td4 => 4,
        }
    }
}

/// One `(k_i, l_i)` entry of a Table 7.4.1.5.3-1 row: frequency index `ki` (position in the bitmap
/// order, or a fixed subcarrier offset `dk` for rows 1 and 4), time index (0: `l0`, 1: `l1`) plus
/// `dl`, and the CDM group `j`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub ki: u8,
    pub dk: u8,
    pub li: u8,
    pub dl: u8,
    pub j: u8,
}

const fn en(ki: u8, dk: u8, li: u8, dl: u8, j: u8) -> Entry {
    Entry { ki, dk, li, dl, j }
}

/// Table 7.4.1.5.3-1: `(ports, cdm, entries)` for rows 1..=18.
pub fn row(r: u8) -> (usize, CdmType, Vec<Entry>) {
    use CdmType::*;
    let ks = |n: u8, li: u8, dl: u8, j0: u8| -> Vec<Entry> { (0..n).map(|i| en(i, 0, li, dl, j0 + i)).collect() };
    match r {
        1 => (1, NoCdm, vec![en(0, 0, 0, 0, 0), en(0, 4, 0, 0, 0), en(0, 8, 0, 0, 0)]),
        2 => (1, NoCdm, vec![en(0, 0, 0, 0, 0)]),
        3 => (2, FdCdm2, vec![en(0, 0, 0, 0, 0)]),
        4 => (4, FdCdm2, vec![en(0, 0, 0, 0, 0), en(0, 2, 0, 0, 1)]),
        5 => (4, FdCdm2, vec![en(0, 0, 0, 0, 0), en(0, 0, 0, 1, 1)]),
        6 => (8, FdCdm2, ks(4, 0, 0, 0)),
        7 => (8, FdCdm2, vec![en(0, 0, 0, 0, 0), en(1, 0, 0, 0, 1), en(0, 0, 0, 1, 2), en(1, 0, 0, 1, 3)]),
        8 => (8, Cdm4Fd2Td2, ks(2, 0, 0, 0)),
        9 => (12, FdCdm2, ks(6, 0, 0, 0)),
        10 => (12, Cdm4Fd2Td2, ks(3, 0, 0, 0)),
        11 => (16, FdCdm2, [ks(4, 0, 0, 0), ks(4, 0, 1, 4)].concat()),
        12 => (16, Cdm4Fd2Td2, ks(4, 0, 0, 0)),
        13 => (24, FdCdm2, [ks(3, 0, 0, 0), ks(3, 0, 1, 3), ks(3, 1, 0, 6), ks(3, 1, 1, 9)].concat()),
        14 => (24, Cdm4Fd2Td2, [ks(3, 0, 0, 0), ks(3, 1, 0, 3)].concat()),
        15 => (24, Cdm8Fd2Td4, ks(3, 0, 0, 0)),
        16 => (32, FdCdm2, [ks(4, 0, 0, 0), ks(4, 0, 1, 4), ks(4, 1, 0, 8), ks(4, 1, 1, 12)].concat()),
        17 => (32, Cdm4Fd2Td2, [ks(4, 0, 0, 0), ks(4, 1, 0, 4)].concat()),
        18 => (32, Cdm8Fd2Td4, ks(4, 0, 0, 0)),
        _ => panic!("Table 7.4.1.5.3-1 has rows 1..=18"),
    }
}

/// `w_f`, `w_t` of Tables 7.4.1.5.3-2..-5 for CDM index `s`.
pub fn cdm_codes(cdm: CdmType, s: usize) -> (Vec<f64>, Vec<f64>) {
    match cdm {
        CdmType::NoCdm => (vec![1.0], vec![1.0]),
        CdmType::FdCdm2 => (if s == 0 { vec![1.0, 1.0] } else { vec![1.0, -1.0] }, vec![1.0]),
        CdmType::Cdm4Fd2Td2 => (
            if s % 2 == 0 { vec![1.0, 1.0] } else { vec![1.0, -1.0] },
            if s < 2 { vec![1.0, 1.0] } else { vec![1.0, -1.0] },
        ),
        CdmType::Cdm8Fd2Td4 => {
            let wt: [[f64; 4]; 4] = [[1.0, 1.0, 1.0, 1.0], [1.0, -1.0, 1.0, -1.0], [1.0, 1.0, -1.0, -1.0], [1.0, -1.0, -1.0, 1.0]];
            (if s % 2 == 0 { vec![1.0, 1.0] } else { vec![1.0, -1.0] }, wt[s / 2].to_vec())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Density {
    /// 3 REs per RB (row 1, TRS)
    Three,
    One,
    /// 0.5, even or odd RBs
    HalfEven,
    HalfOdd,
}

impl Density {
    fn rho(self) -> f64 {
        match self {
            Density::Three => 3.0,
            Density::One => 1.0,
            _ => 0.5,
        }
    }
}

/// An NZP-CSI-RS / ZP-CSI-RS resource (the RE pattern; ZP only drops the values).
#[derive(Debug, Clone, PartialEq)]
pub struct CsiRsResource {
    /// row of Table 7.4.1.5.3-1
    pub row: u8,
    pub density: Density,
    /// `frequencyDomainAllocation` bitmap (bit `b0` = LSB) as an integer
    pub freq_bitmap: u16,
    /// `firstOFDMSymbolInTimeDomain` (`l0`) and `firstOFDMSymbolInTimeDomain2` (`l1`)
    pub l0: u8,
    pub l1: u8,
    /// first CRB and number of RBs (multiples of 4 outside TRS; not checked here)
    pub start_rb: u16,
    pub n_rb: u16,
    /// `scramblingID`
    pub n_id: u16,
    pub beta: f64,
}

/// A mapped RE: port (3000 + p'), OFDM symbol, subcarrier from CRB 0, value.
pub type CsiRe = (u16, usize, usize, Cx);

impl CsiRsResource {
    pub fn n_ports(&self) -> usize {
        row(self.row).0
    }

    /// `k_i` offsets from the bitmap (38.211 7.4.1.5.3: bit positions, scaled per row).
    fn k_offsets(&self) -> Vec<usize> {
        let unit = match self.row {
            1 | 2 => 1,
            4 => 4,
            _ => 2,
        };
        (0..12).filter(|b| (self.freq_bitmap >> b) & 1 == 1).map(|b| b * unit).collect()
    }

    /// Sequence value `r(m)` for OFDM symbol `l` of slot `n_s` (7.4.1.5.2).
    fn seq(n_id: u16, slot: u16, l: usize, len: usize) -> Vec<Cx> {
        let c_init = (((1u64 << 10) * (14 * slot as u64 + l as u64 + 1) * (2 * n_id as u64 + 1) + n_id as u64) % (1u64 << 31)) as u32;
        let c = c_bits(c_init, 2 * len);
        let s = core::f64::consts::FRAC_1_SQRT_2;
        (0..len).map(|m| Cx::new(s * (1.0 - 2.0 * c[2 * m] as f64), s * (1.0 - 2.0 * c[2 * m + 1] as f64))).collect()
    }

    fn rb_included(&self, n: usize) -> bool {
        n >= self.start_rb as usize
            && n < (self.start_rb + self.n_rb) as usize
            && match self.density {
                Density::HalfEven => n % 2 == 0,
                Density::HalfOdd => n % 2 == 1,
                _ => true,
            }
    }

    /// Every RE of the resource per port with its value (`slot` = slot in the frame).
    pub fn mapping(&self, slot: u16) -> Vec<CsiRe> {
        let (x, cdm, entries) = row(self.row);
        let l_sz = cdm.size();
        let rho = self.density.rho();
        let alpha = if x == 1 { rho } else { 2.0 * rho };
        let ks = self.k_offsets();
        let mut out = Vec::new();
        let n_max = (self.start_rb + self.n_rb) as usize;
        // sequences per symbol
        let mut seqs: crate::maps::HashMap<usize, Vec<Cx>> = crate::maps::HashMap::new();
        for e in &entries {
            for lp in 0..cdm.l_prime() {
                let l = (if e.li == 0 { self.l0 } else { self.l1 }) as usize + e.dl as usize + lp;
                seqs.entry(l).or_insert_with(|| Self::seq(self.n_id, slot, l, (n_max as f64 * alpha) as usize + 8 + 12));
            }
        }
        for n in 0..n_max {
            if !self.rb_included(n) {
                continue;
            }
            for e in &entries {
                // k_i: fixed offset rows (1, 4) use the single set bit plus dk
                let kbar = if self.row == 1 || self.row == 4 {
                    ks[0] + e.dk as usize
                } else if self.row == 2 || self.row == 3 || self.row == 5 {
                    ks[0]
                } else {
                    ks[e.ki as usize]
                } + e.dk as usize * (self.row != 1 && self.row != 4) as usize;
                for s in 0..l_sz {
                    let port = 3000 + s as u16 + e.j as u16 * l_sz as u16;
                    let (wf, wt) = cdm_codes(cdm, s);
                    for kp in 0..cdm.k_prime() {
                        for lp in 0..cdm.l_prime() {
                            let l = (if e.li == 0 { self.l0 } else { self.l1 }) as usize + e.dl as usize + lp;
                            let k = 12 * n + kbar + kp;
                            let m = (n as f64 * alpha).floor() as usize + kp + (kbar as f64 * rho / 12.0).floor() as usize;
                            let r = seqs[&l][m];
                            out.push((port, l, k, r.scale(self.beta * wf[kp] * wt[lp])));
                        }
                    }
                }
            }
        }
        out
    }

    /// All REs `(l, k)` of the pattern (the ZP-CSI-RS / rate-matching footprint).
    pub fn occupied(&self) -> Vec<(usize, usize)> {
        let mut v: Vec<(usize, usize)> = self.mapping(0).into_iter().map(|(_, l, k, _)| (l, k)).collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Superimpose all ports with unit weights (`weights[p]` per port) onto `grid`.
    pub fn map_to_grid(&self, grid: &mut UlGrid, slot: u16, weights: &[Cx]) {
        for (port, l, k, v) in self.mapping(slot) {
            let w = weights[(port - 3000) as usize];
            let cur = grid.at(l, k);
            grid.put(l, k, cur + v * w);
        }
    }

    /// Per-port, per-RE-group channel estimates by CDM despreading: `(port, l_first, k_first, h)`.
    pub fn estimate(&self, grid: &UlGrid, slot: u16) -> Vec<(u16, usize, usize, Cx)> {
        let (x, cdm, _) = row(self.row);
        let l_sz = cdm.size();
        let mapping = self.mapping(slot);
        // reference values without CDM codes: regenerate with weights = unit and invert w
        let mut out = Vec::new();
        let mut by_port: alloc::collections::BTreeMap<u16, Vec<&CsiRe>> = alloc::collections::BTreeMap::new();
        for m in &mapping {
            by_port.entry(m.0).or_default().push(m);
        }
        let _ = x;
        let group = cdm.k_prime() * cdm.l_prime();
        for (port, res) in by_port {
            for chunk in res.chunks(group) {
                // chunk: the RE group of this port in one CDM group (kp-major then lp as generated)
                let mut acc = Cx::ZERO;
                let mut en = 0.0;
                for (_, l, k, v) in chunk {
                    acc += grid.at(*l, *k) * v.conj();
                    en += v.norm_sqr();
                }
                let h = acc.scale(1.0 / en);
                out.push((port, chunk[0].1, chunk[0].2, h));
            }
        }
        let _ = l_sz;
        out
    }

    /// Wideband per-port channel `(mean of the group estimates)`, RSRP-like linear power per RE
    /// (`beta^2 |h|^2`-free: the estimates are relative to `beta`).
    pub fn port_channels(&self, grid: &UlGrid, slot: u16) -> Vec<Cx> {
        let est = self.estimate(grid, slot);
        let n_ports = self.n_ports();
        let mut acc = vec![Cx::ZERO; n_ports];
        let mut cnt = vec![0usize; n_ports];
        for (p, _, _, h) in est {
            acc[(p - 3000) as usize] += h;
            cnt[(p - 3000) as usize] += 1;
        }
        acc.iter().zip(&cnt).map(|(a, &c)| a.scale(1.0 / c.max(1) as f64)).collect()
    }
}

/// CSI-IM resource (TS 38.214 5.2.2.4): `pattern0` is 2x2 REs, `pattern1` is 4 consecutive REs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsiIm {
    pub pattern1: bool,
    pub k: u16,
    pub l: u8,
    pub start_rb: u16,
    pub n_rb: u16,
}

impl CsiIm {
    pub fn occupied(&self) -> Vec<(usize, usize)> {
        let mut v = Vec::new();
        for rb in self.start_rb..self.start_rb + self.n_rb {
            let k0 = 12 * rb as usize + self.k as usize;
            let l0 = self.l as usize;
            if self.pattern1 {
                for d in 0..4 {
                    v.push((l0, k0 + d));
                }
            } else {
                v.extend([(l0, k0), (l0 + 1, k0), (l0, k0 + 1), (l0 + 1, k0 + 1)]);
            }
        }
        v
    }
    /// Interference + noise power per RE: mean `|y|^2` over the CSI-IM REs.
    pub fn measure(&self, grid: &UlGrid) -> f64 {
        let r = self.occupied();
        r.iter().map(|&(l, k)| grid.at(l, k).norm_sqr()).sum::<f64>() / r.len() as f64
    }
}

/// Tracking reference signal: one NZP-CSI-RS resource set of four one-port resources, two per slot
/// (`l0` and `l0 + 4`) in two consecutive slots, density 3 (row 1).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Trs {
    pub l0: u8,
    /// bit position of the single set bit of the 4-bit bitmap (`k0`)
    pub k0: u8,
    pub start_rb: u16,
    pub n_rb: u16,
    pub n_id: u16,
}

impl Trs {
    pub fn resource(&self, second: bool) -> CsiRsResource {
        CsiRsResource {
            row: 1,
            density: Density::Three,
            freq_bitmap: 1 << self.k0,
            l0: self.l0 + if second { 4 } else { 0 },
            l1: 0,
            start_rb: self.start_rb,
            n_rb: self.n_rb,
            n_id: self.n_id,
            beta: 1.0,
        }
    }

    /// `(delay samples per FFT-size-free unit, frequency offset)` estimates: delay `tau` in units of
    /// subcarrier-spacing periods (`tau * df` cycles; positive = late) from the phase slope across the
    /// 4-subcarrier spacing of one symbol, and the per-symbol-gap phase rotation (radians per 4 symbols)
    /// between the two resources of a slot.
    pub fn estimate(&self, g_first: &UlGrid, g_second: &UlGrid, slot: u16) -> (f64, f64) {
        let r1 = self.resource(false);
        let r2 = self.resource(true);
        let h1 = r1.estimate(g_first, slot);
        let h2 = r2.estimate(g_second, slot);
        // delay: sum_n h(n+1) conj(h(n)) over successive REs spaced 4 subcarriers apart
        let mut slope = Cx::ZERO;
        for w in h1.windows(2) {
            slope += w[1].3 * w[0].3.conj();
        }
        let delay = -slope.im.atan2(slope.re) / (2.0 * core::f64::consts::PI * 4.0);
        let mut rot = Cx::ZERO;
        for (a, b) in h1.iter().zip(&h2) {
            rot += b.3 * a.3.conj();
        }
        (delay, rot.im.atan2(rot.re))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn res(row_: u8, density: Density, bitmap: u16) -> CsiRsResource {
        CsiRsResource { row: row_, density, freq_bitmap: bitmap, l0: 3, l1: 9, start_rb: 2, n_rb: 8, n_id: 11, beta: 1.0 }
    }

    #[test]
    fn rows_have_the_documented_port_counts_and_cdm_groups() {
        let want: [(u8, usize, usize, usize); 18] = [
            // (row, ports, entries, CDM size)
            (1, 1, 3, 1), (2, 1, 1, 1), (3, 2, 1, 2), (4, 4, 2, 2), (5, 4, 2, 2), (6, 8, 4, 2), (7, 8, 4, 2), (8, 8, 2, 4),
            (9, 12, 6, 2), (10, 12, 3, 4), (11, 16, 8, 2), (12, 16, 4, 4), (13, 24, 12, 2), (14, 24, 6, 4), (15, 24, 3, 8),
            (16, 32, 16, 2), (17, 32, 8, 4), (18, 32, 4, 8),
        ];
        for (r, ports, n_e, l) in want {
            let (p, cdm, e) = row(r);
            assert_eq!((p, e.len(), cdm.size()), (ports, n_e, l), "row {r}");
            if r != 1 {
                assert_eq!(e.len() * cdm.size(), ports, "ports = groups x CDM size, row {r}");
            }
        }
    }

    #[test]
    fn cdm_codes_are_orthogonal() {
        for cdm in [CdmType::FdCdm2, CdmType::Cdm4Fd2Td2, CdmType::Cdm8Fd2Td4] {
            for a in 0..cdm.size() {
                for b in 0..cdm.size() {
                    let (fa, ta) = cdm_codes(cdm, a);
                    let (fb, tb) = cdm_codes(cdm, b);
                    let mut s = 0.0;
                    for (i, x) in fa.iter().enumerate() {
                        for (j, y) in ta.iter().enumerate() {
                            s += x * y * fb[i] * tb[j];
                        }
                    }
                    let n = (fa.len() * ta.len()) as f64;
                    assert!((s - if a == b { n } else { 0.0 }).abs() < 1e-12, "{cdm:?} {a} {b}");
                }
            }
        }
    }

    #[test]
    fn re_counts_and_no_collisions_per_row() {
        // one slot, bitmap with the right number of set bits for each row; density 1
        let bitmaps: [(u8, u16); 18] = [
            (1, 0b0001), (2, 1 << 5), (3, 1 << 5), (4, 0b001), (5, 0b000100), (6, 0b001111), (7, 0b000011), (8, 0b000011),
            (9, 0b111111), (10, 0b000111), (11, 0b001111), (12, 0b001111), (13, 0b000111), (14, 0b000111), (15, 0b000111),
            (16, 0b001111), (17, 0b001111), (18, 0b001111),
        ];
        for (r, bm) in bitmaps {
            let d = if r == 1 { Density::Three } else { Density::One };
            let rs = res(r, d, bm);
            let m = rs.mapping(4);
            let (ports, cdm, e) = row(r);
            let per_rb = if r == 1 { 3 } else { e.len() * cdm.k_prime() * cdm.l_prime() };
            assert_eq!(rs.occupied().len(), per_rb * 8, "row {r}: distinct REs");
            // every port appears on exactly the RE-group count
            let mut ports_seen: Vec<u16> = m.iter().map(|x| x.0).collect();
            ports_seen.sort_unstable();
            ports_seen.dedup();
            assert_eq!(ports_seen.len(), ports, "row {r} ports");
            assert!(m.iter().all(|x| (x.3.norm_sqr() - 1.0).abs() < 1e-9 || (x.3.norm_sqr() - 0.5).abs() < 1e-9 || x.3.norm_sqr() > 0.0));
        }
    }

    #[test]
    fn density_half_uses_alternate_rbs() {
        let even = res(2, Density::HalfEven, 1 << 3).occupied();
        let odd = res(2, Density::HalfOdd, 1 << 3).occupied();
        assert!(even.iter().all(|&(_, k)| (k / 12) % 2 == 0));
        assert!(odd.iter().all(|&(_, k)| (k / 12) % 2 == 1));
        assert_eq!(even.len(), 4);
    }

    #[test]
    fn channel_estimation_recovers_each_port() {
        for r in [3u8, 4, 5, 6, 7, 8, 10, 13, 15, 18] {
            let bm = match r {
                3 | 2 => 1 << 4,
                4 => 0b010,
                5 => 0b000010,
                6 => 0b001111,
                7 => 0b000101,
                8 => 0b000101,
                10 => 0b001101,
                13 => 0b000111,
                15 => 0b000111,
                _ => 0b001111,
            };
            let rs = res(r, Density::One, bm);
            let n = rs.n_ports();
            let h: Vec<Cx> = (0..n).map(|p| Cx::cis(0.37 * (p as f64 + 1.0)).scale(0.5 + 0.1 * p as f64)).collect();
            let mut g = UlGrid::new(16);
            rs.map_to_grid(&mut g, 4, &h);
            let est = rs.port_channels(&g, 4);
            for p in 0..n {
                assert!((est[p] - h[p]).abs() < 1e-9, "row {r} port {p}: {:?} vs {:?}", est[p], h[p]);
            }
        }
    }

    #[test]
    fn csi_im_patterns_and_interference_measurement() {
        let p0 = CsiIm { pattern1: false, k: 4, l: 6, start_rb: 1, n_rb: 2 };
        assert_eq!(p0.occupied().len(), 8);
        assert!(p0.occupied().contains(&(7, 12 + 5)));
        let p1 = CsiIm { pattern1: true, k: 0, l: 5, start_rb: 0, n_rb: 3 };
        assert_eq!(p1.occupied().len(), 12);
        let mut g = UlGrid::new(4);
        let mut rng = crate::phy::pdsch_link::Rng::new(4);
        g.add_noise(0.25, &mut rng);
        let big = CsiIm { pattern1: true, k: 0, l: 5, start_rb: 0, n_rb: 4 };
        let p = big.measure(&g);
        assert!((p - 0.25).abs() < 0.12, "{p}");
    }

    #[test]
    fn trs_estimates_delay_and_frequency_offset() {
        let t = Trs { l0: 5, k0: 0, start_rb: 0, n_rb: 24, n_id: 3 };
        let r1 = t.resource(false);
        let r2 = t.resource(true);
        assert_eq!(r2.l0, 9);
        // delay of 0.1 sample periods of the subcarrier spacing (tau * df = 0.1), CFO rotation 0.3 rad per 4 symbols
        let (tau, rot) = (0.1f64, 0.3f64);
        let mut g1 = UlGrid::new(24);
        let mut g2 = UlGrid::new(24);
        r1.map_to_grid(&mut g1, 2, &[Cx::ONE]);
        r2.map_to_grid(&mut g2, 2, &[Cx::ONE]);
        let phase = |k: usize| Cx::cis(-2.0 * core::f64::consts::PI * tau * k as f64);
        g1.apply_channel(|_, k| phase(k));
        g2.apply_channel(|_, k| phase(k) * Cx::cis(rot));
        let (d, f) = t.estimate(&g1, &g2, 2);
        assert!((d - tau).abs() < 1e-9, "delay {d}");
        assert!((f - rot).abs() < 1e-9, "rot {f}");
    }

    const VECTORS: &str = include_str!("../../../../tools/ref/phy_vectors/csirs.txt");

    /// 42 vectors of `tools/ref/pucch_ref.py csirs`: every row of Table 7.4.1.5.3-1 with density 3/1/0.5,
    /// bitmaps, scrambling ids and slots; port, symbol, subcarrier and value of every RE.
    #[test]
    fn nzp_csi_rs_matches_independent_python_reference() {
        let mut n = 0;
        for line in VECTORS.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
            let f: crate::maps::HashMap<&str, &str> = line.split(' ').filter_map(|p| p.split_once('=')).collect();
            let density = match f["density"] {
                "3" => Density::Three,
                "1" => Density::One,
                "half-even" => Density::HalfEven,
                _ => Density::HalfOdd,
            };
            let rs = CsiRsResource {
                row: f["row"].parse().unwrap(),
                density,
                freq_bitmap: f["bitmap"].parse().unwrap(),
                l0: f["l0"].parse().unwrap(),
                l1: f["l1"].parse().unwrap(),
                start_rb: f["start_rb"].parse().unwrap(),
                n_rb: f["n_rb"].parse().unwrap(),
                n_id: f["n_id"].parse().unwrap(),
                beta: f["beta"].parse().unwrap(),
            };
            let mut got = rs.mapping(f["slot"].parse().unwrap());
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
            assert_eq!(got.len(), want.len(), "row {}", rs.row);
            for (g, w) in got.iter().zip(&want) {
                assert_eq!((g.0, g.1, g.2), (w.0, w.1, w.2), "row {} density {:?}", rs.row, rs.density);
                assert!((g.3.re - w.3).abs() < 1e-9 && (g.3.im - w.4).abs() < 1e-9, "row {} RE {:?}", rs.row, (w.0, w.1, w.2));
            }
            n += 1;
        }
        assert!(n >= 40);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
