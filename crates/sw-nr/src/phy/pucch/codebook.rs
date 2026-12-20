//! HARQ-ACK codebooks of TS 38.213 9.1: Type-1 (semi-static, 9.1.2.1), Type-2 (dynamic, counter and
//! total DAI, 9.1.3.1) and Type-3 (one-shot, 9.1.4). Single UL carrier, unicast DCI formats, no CBG,
//! no multicast, no time-domain bundling, equal DL/UL numerology, no `ca-SlotOffset`/sub-slot PUCCH.

/// One row of the PDSCH time-domain allocation table: start symbol `S`, length `L`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdschRow {
    pub s: u8,
    pub l: u8,
}

impl PdschRow {
    fn last(&self) -> u8 {
        self.s + self.l - 1
    }
}

/// TDD pattern: `ul[slot % period][symbol]` is true for symbols configured as UL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TddPattern {
    pub ul: Vec<[bool; 14]>,
}

impl TddPattern {
    pub fn is_ul(&self, slot: i64, sym: usize) -> bool {
        self.ul[slot.rem_euclid(self.ul.len() as i64) as usize][sym]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Type1Config {
    /// `K_1` set (slot timing values)
    pub k1: Vec<u8>,
    pub rows: Vec<PdschRow>,
    pub tdd: Option<TddPattern>,
    /// `maxNrofCodeWordsScheduledByDCI` (1 or 2)
    pub n_tb: u8,
    pub spatial_bundling: bool,
}

/// A candidate PDSCH reception occasion of the Type-1 codebook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Occasion {
    pub k1: u8,
    /// indices of the rows (time-domain allocations) that share this occasion
    pub rows: Vec<usize>,
}

impl Type1Config {
    /// Set `M_{A,c}` of candidate occasions for HARQ-ACK in UL slot `n_u`: slot timings are processed in
    /// descending order, rows with a UL symbol in the PDSCH slot are dropped, and the remaining rows are
    /// grouped by the smallest-last-symbol rule (9.1.2.1).
    pub fn occasions(&self, n_u: i64) -> Vec<Occasion> {
        let mut k1s = self.k1.clone();
        k1s.sort_unstable_by(|a, b| b.cmp(a));
        k1s.dedup();
        let mut out = Vec::new();
        for k1 in k1s {
            let slot = n_u - k1 as i64;
            let mut r: Vec<usize> = (0..self.rows.len())
                .filter(|&i| {
                    let row = self.rows[i];
                    match &self.tdd {
                        Some(t) => !(row.s..row.s + row.l).any(|s| t.is_ul(slot, s as usize)),
                        None => true,
                    }
                })
                .collect();
            while !r.is_empty() {
                let last = r.iter().map(|&i| self.rows[i].last()).min().unwrap();
                let (grp, rest): (Vec<usize>, Vec<usize>) = r.iter().partition(|&&i| self.rows[i].s <= last);
                out.push(Occasion { k1, rows: grp });
                r = rest;
            }
        }
        out
    }

    /// Bits per occasion: 2 transport blocks without spatial bundling, else 1.
    pub fn bits_per_occasion(&self) -> usize {
        if self.n_tb == 2 && !self.spatial_bundling {
            2
        } else {
            1
        }
    }

    /// Codebook for `occs`; `reception(k1, row)` returns the per-TB ACK values of the PDSCH received for
    /// (slot timing, row) if any. Occasions with nothing received report NACK (0).
    pub fn bits(&self, occs: &[Occasion], reception: impl Fn(u8, usize) -> Option<[bool; 2]>) -> Vec<u8> {
        let mut out = Vec::new();
        for o in occs {
            let rx = o.rows.iter().find_map(|&r| reception(o.k1, r));
            match (rx, self.n_tb, self.spatial_bundling) {
                (Some(a), 2, false) => {
                    out.push(a[0] as u8);
                    out.push(a[1] as u8);
                }
                (Some(a), 2, true) => out.push((a[0] && a[1]) as u8),
                (Some(a), _, _) => out.push(a[0] as u8),
                (None, 2, false) => out.extend([0, 0]),
                (None, _, _) => out.push(0),
            }
        }
        out
    }
}

/// A received DCI (scheduling a PDSCH or having associated HARQ-ACK) with its DAI fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DciRx {
    /// PDCCH monitoring occasion index `m`
    pub m: usize,
    pub cell: usize,
    /// counter DAI value 1..=4 (2 bits)
    pub c_dai: u8,
    /// total DAI value 1..=4 if the DCI carries it (e.g. DCI format 1_1 with 2 DAI bits)
    pub t_dai: Option<u8>,
    pub ack: [bool; 2],
}

/// gNB side: counter/total DAI of a schedule of `(m, cell)` pairs (sorted by cell within `m`): the
/// counter is `((n - 1) mod 4) + 1` for the `n`-th DCI, the total is the same for the number of DCIs up
/// to and including monitoring occasion `m`.
pub fn assign_dai(schedule: &[(usize, usize)]) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    for (i, &(m, _)) in schedule.iter().enumerate() {
        let n = i + 1;
        let upto = schedule.iter().filter(|&&(mm, _)| mm <= m).count();
        out.push((((n - 1) % 4 + 1) as u8, ((upto - 1) % 4 + 1) as u8));
    }
    out
}

/// Type-2 codebook generation (9.1.3.1 pseudo-code). `dcis` must be ordered by (m, cell). `two_tb`
/// selects 2 bits per DAI value (`maxNrofCodeWordsScheduledByDCI = 2` without spatial bundling).
pub fn type2_codebook(dcis: &[DciRx], two_tb: bool, spatial_bundling: bool) -> Vec<u8> {
    let (mut j, mut v_temp, mut v_temp2) = (0usize, 0usize, 0usize);
    let mut placed: Vec<(usize, [u8; 2])> = Vec::new(); // (bit index of first bit, bits)
    for d in dcis {
        let c = d.c_dai as usize;
        if c <= v_temp {
            j += 1;
        }
        v_temp = c;
        v_temp2 = match d.t_dai {
            Some(t) => t as usize,
            None => c,
        };
        if two_tb && !spatial_bundling {
            placed.push((2 * (4 * j + c - 1), [d.ack[0] as u8, d.ack[1] as u8]));
        } else if two_tb && spatial_bundling {
            placed.push((4 * j + c - 1, [(d.ack[0] && d.ack[1]) as u8, 0]));
        } else {
            placed.push((4 * j + c - 1, [d.ack[0] as u8, 0]));
        }
    }
    if v_temp2 < v_temp {
        j += 1;
    }
    let n = if two_tb && !spatial_bundling { 2 * (4 * j + v_temp2) } else { 4 * j + v_temp2 };
    let mut out = vec![0u8; n];
    for (idx, b) in placed {
        out[idx] = b[0];
        if two_tb && !spatial_bundling {
            out[idx + 1] = b[1];
        }
    }
    out
}

/// Type-3 (one-shot) codebook (9.1.4): for every serving cell, HARQ process and TB (ascending) the
/// HARQ-ACK bit of the last reception (0 if none), followed by its NDI bit when `with_ndi`.
pub fn type3_codebook(n_harq: &[usize], n_tb: usize, with_ndi: bool, state: impl Fn(usize, usize, usize) -> Option<(bool, bool)>) -> Vec<u8> {
    let mut out = Vec::new();
    for (c, &nh) in n_harq.iter().enumerate() {
        for h in 0..nh {
            for t in 0..n_tb {
                let s = state(c, h, t);
                out.push(s.map_or(0, |(a, _)| a as u8));
                if with_ndi {
                    out.push(s.map_or(0, |(_, n)| n as u8));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::pdsch_link::Rng;

    fn fdd(k1: &[u8], rows: &[(u8, u8)]) -> Type1Config {
        Type1Config { k1: k1.to_vec(), rows: rows.iter().map(|&(s, l)| PdschRow { s, l }).collect(), tdd: None, n_tb: 1, spatial_bundling: false }
    }

    #[test]
    fn type1_fdd_one_occasion_per_slot_for_overlapping_rows() {
        // rows (0,14), (2,12), (7,7) all overlap in time -> a single occasion per K1
        let c = fdd(&[1, 2, 4], &[(0, 14), (2, 12), (7, 7)]);
        let o = c.occasions(10);
        assert_eq!(o.len(), 3);
        assert_eq!(o.iter().map(|x| x.k1).collect::<Vec<_>>(), vec![4, 2, 1], "descending K1");
        assert!(o.iter().all(|x| x.rows == vec![0, 1, 2]));
    }

    #[test]
    fn type1_non_overlapping_rows_make_several_occasions_per_slot() {
        // (0,4) and (7,7) cannot overlap: two occasions; (0,4) and (2,6) overlap: first group {0,1}
        let c = fdd(&[1], &[(0, 4), (2, 6), (8, 6)]);
        let o = c.occasions(5);
        assert_eq!(o, vec![Occasion { k1: 1, rows: vec![0, 1] }, Occasion { k1: 1, rows: vec![2] }]);
        // smallest-last-symbol rule: rows (0,2) last=1, (1,6) start 1 <= 1 -> same occasion, (5,2) start 5 > 1 separate
        let c = fdd(&[1], &[(0, 2), (1, 6), (5, 2)]);
        assert_eq!(c.occasions(3).iter().map(|o| o.rows.clone()).collect::<Vec<_>>(), vec![vec![0, 1], vec![2]]);
    }

    #[test]
    fn type1_tdd_drops_rows_hitting_uplink_symbols() {
        // DDDSU: slot 3 has 10 DL, 2 flexible, 2 UL symbols; slot 4 all UL
        let mut ul = vec![[false; 14]; 5];
        for s in 12..14 {
            ul[3][s] = true;
        }
        ul[4] = [true; 14];
        let c = Type1Config { k1: vec![1, 2, 3, 4], rows: vec![PdschRow { s: 0, l: 14 }, PdschRow { s: 0, l: 10 }], tdd: Some(TddPattern { ul }), n_tb: 1, spatial_bundling: false };
        // ACK in UL slot 4 (5-periodic): PDSCH slots 4 - k1: k1=1 -> slot 3 (row 0 hits UL symbols, row 1 ok),
        // k1=2 -> slot 2 (both ok), k1=3 -> slot 1, k1=4 -> slot 0
        let o = c.occasions(4);
        let sizes: Vec<(u8, Vec<usize>)> = o.iter().map(|x| (x.k1, x.rows.clone())).collect();
        assert_eq!(sizes, vec![(4, vec![0, 1]), (3, vec![0, 1]), (2, vec![0, 1]), (1, vec![1])]);
        // slot 4 as a PDSCH slot would have no occasion at all (k1 = 0 is not in the set), K1 = 5 would be slot 4-5=-1 = slot 4 (UL)
        let c2 = Type1Config { k1: vec![5], ..c.clone() };
        assert!(c2.occasions(4).is_empty());
    }

    #[test]
    fn type1_bits_nack_for_missing_and_tb_handling() {
        let mut c = fdd(&[1, 2], &[(0, 14)]);
        let occs = c.occasions(5);
        let rx = |k1: u8, _row: usize| if k1 == 1 { Some([true, false]) } else { None };
        assert_eq!(c.bits(&occs, rx), vec![0, 1]);
        c.n_tb = 2;
        assert_eq!(c.bits(&occs, rx), vec![0, 0, 1, 0], "two TBs without bundling: 2 bits per occasion");
        c.spatial_bundling = true;
        assert_eq!(c.bits(&occs, rx), vec![0, 0], "bundled AND of TB0 and TB1");
    }

    #[test]
    fn dai_assignment_wraps_modulo_four() {
        let sched: Vec<(usize, usize)> = (0..6).map(|i| (i / 2, i % 2)).collect(); // 2 cells, 3 occasions
        let d = assign_dai(&sched);
        assert_eq!(d.iter().map(|x| x.0).collect::<Vec<_>>(), vec![1, 2, 3, 4, 1, 2]);
        assert_eq!(d.iter().map(|x| x.1).collect::<Vec<_>>(), vec![2, 2, 4, 4, 2, 2]);
    }

    #[test]
    fn type2_codebook_places_bits_and_detects_lost_dci() {
        let mut rng = Rng::new(5);
        for trial in 0..400 {
            let n = 1 + (rng.next_u64() % 11) as usize; // 1..=11 DCIs
            let sched: Vec<(usize, usize)> = (0..n).map(|i| (i / 2, i % 2)).collect();
            let dai = assign_dai(&sched);
            let acks: Vec<[bool; 2]> = (0..n).map(|_| [rng.next_u64() & 1 == 1, rng.next_u64() & 1 == 1]).collect();
            let two_tb = trial % 2 == 0;
            // drop each DCI with probability 1/4 but never the last one (its T-DAI defines the size) and
            // never four in a row (a 2-bit counter DAI cannot see a gap of four or more)
            let mut kept: Vec<usize> = Vec::new();
            let mut run = 0;
            for i in 0..n {
                if i == n - 1 || run == 3 || rng.next_u64() % 4 != 0 {
                    kept.push(i);
                    run = 0;
                } else {
                    run += 1;
                }
            }
            let rx: Vec<DciRx> = kept
                .iter()
                .map(|&i| DciRx { m: sched[i].0, cell: sched[i].1, c_dai: dai[i].0, t_dai: Some(dai[i].1), ack: acks[i] })
                .collect();
            let cb = type2_codebook(&rx, two_tb, false);
            let per = if two_tb { 2 } else { 1 };
            assert_eq!(cb.len(), per * n, "trial {trial} n={n}");
            for i in 0..n {
                let got = &cb[per * i..per * (i + 1)];
                if kept.contains(&i) {
                    let want: Vec<u8> = if two_tb { vec![acks[i][0] as u8, acks[i][1] as u8] } else { vec![acks[i][0] as u8] };
                    assert_eq!(got, &want[..], "trial {trial} dci {i}");
                } else {
                    assert!(got.iter().all(|&b| b == 0), "lost DCI {i} must be NACK");
                }
            }
        }
    }

    #[test]
    fn type2_spatial_bundling_and_no_total_dai() {
        let rx = vec![
            DciRx { m: 0, cell: 0, c_dai: 1, t_dai: None, ack: [true, true] },
            DciRx { m: 1, cell: 0, c_dai: 2, t_dai: None, ack: [true, false] },
            DciRx { m: 2, cell: 0, c_dai: 4, t_dai: None, ack: [true, true] },
        ];
        // c_dai 3 lost; without T-DAI the size follows the last counter value
        assert_eq!(type2_codebook(&rx, true, true), vec![1, 0, 0, 1]);
    }

    #[test]
    fn type3_codebook_layout() {
        let state = |c: usize, h: usize, t: usize| if c == 1 && h == 2 && t == 0 { Some((true, true)) } else if c == 0 && h == 0 { Some((true, false)) } else { None };
        let cb = type3_codebook(&[2, 4], 1, true, state);
        assert_eq!(cb.len(), (2 + 4) * 2);
        assert_eq!(&cb[0..2], &[1, 0]);
        assert_eq!(&cb[2..4], &[0, 0]);
        assert_eq!(&cb[(2 + 2) * 2..(2 + 2) * 2 + 2], &[1, 1]);
        let cb = type3_codebook(&[3], 2, false, |_, h, t| Some((h == 1 && t == 1, false)));
        assert_eq!(cb, vec![0, 0, 0, 1, 0, 0]);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
