//! TBS procedure (TS 38.214 V19.5.0 5.1.3.2 / 6.1.4.2) and UL/DL-SCH TB CRC, LDPC base graph and code-block count
//! (TS 38.212 V19.4.0 5.2.2, 6.2.1-6.2.2, 7.2.1-7.2.2) against the published reference channels of TS 38.101-1
//! V19.7.0 Annex A (A.2.2 PUSCH, A.3.2/A.3.3 PDSCH): 595 cells extracted from the specification text by
//! `tools/ref/extract_rmc_tbs.py` (`--check` re-extracts from the cached text). The payload sizes are RAN4's values,
//! an oracle independent of this implementation (verification rule (b), docs/5g-conformance.md 0.5).
//!
//! Inputs are taken from the table cells and the table notes only: N'_RE per PRB = modulated symbols / L_CRB (UL,
//! NOTE 1: DM-RS symbols 2, 7, 11 not counted -> 132) or 108 (DL, Table A.3.1-1: S = 2, L = 12, DM-RS type 1 with two
//! additional positions, no FDM, overhead 0); the MCS table from NOTE 2 (UL) or the "MCS Table for TBS
//! determination" row (DL); one layer, scaling 1.

use sw_nr::phy::pdsch_mcs::{tbs_for_allocation, McsLookup, McsTable};
use sw_nr::phy::{derive_dl_sch_segmentation_profile, LdpcBaseGraph};

#[derive(Debug, Clone)]
struct Cell {
    table: String,
    dir: String,
    mcs_table: String,
    mcs: u8,
    n_prb: usize,
    nre_per_prb: usize,
    qm: u8,
    tbs: usize,
    tb_crc: usize,
    bg: u8,
    n_cb: usize,
    channel_bits: usize,
}

fn cells() -> Vec<Cell> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/ref/rmc_tbs_vectors.txt");
    let text = std::fs::read_to_string(path).expect("tools/ref/rmc_tbs_vectors.txt");
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            assert_eq!(f.len(), 12, "{l}");
            let n = |i: usize| f[i].parse::<usize>().unwrap();
            Cell {
                table: f[0].into(),
                dir: f[1].into(),
                mcs_table: f[2].into(),
                mcs: n(3) as u8,
                n_prb: n(4),
                nre_per_prb: n(5),
                qm: n(6) as u8,
                tbs: n(7),
                tb_crc: n(8),
                bg: n(9) as u8,
                n_cb: n(10),
                channel_bits: n(11),
            }
        })
        .collect()
}

fn table(name: &str) -> McsTable {
    match name {
        "TP64" => McsTable::TransformPrecodingQam64 { pi2_bpsk: false },
        "TP64PI2" => McsTable::TransformPrecodingQam64 { pi2_bpsk: true },
        "Q64" => McsTable::Qam64,
        "Q256" => McsTable::Qam256,
        "Q1024" => McsTable::Qam1024,
        other => panic!("unknown MCS table {other}"),
    }
}

/// N'_RE per PRB = 12 * N_symb^sh - N_DMRS^PRB - N_oh^PRB; the cells give N'_RE directly, so the procedure gets
/// N_symb = 14 (UL: 11 data + 3 DM-RS symbols, N_DMRS = 36) or 12 (DL: N_DMRS = 36) with that difference.
fn split_re(c: &Cell) -> (usize, usize) {
    let symb = if c.dir == "UL" { 14 } else { 12 };
    (symb, 12 * symb - c.nre_per_prb)
}

/// Compare the implementation with one published cell; `Err` names every field that differs.
fn check(c: &Cell, mcs_table: McsTable, nre_delta: isize, scale_x4: u8) -> Result<(), String> {
    let (symb, dmrs) = split_re(c);
    let dmrs = (dmrs as isize - nre_delta) as usize;
    let (entry, tbs) = match tbs_for_allocation(mcs_table, c.mcs, c.n_prb, symb, dmrs, 0, 1, scale_x4) {
        Ok(Some(v)) => v,
        other => return Err(format!("no TBS: {other:?}")),
    };
    let mut err = Vec::new();
    if entry.qm != c.qm {
        err.push(format!("Qm {} != {}", entry.qm, c.qm));
    }
    if tbs != c.tbs {
        err.push(format!("TBS {tbs} != {}", c.tbs));
    }
    match derive_dl_sch_segmentation_profile(tbs, entry.rate_x2048 / 2) {
        Ok(p) => {
            if p.transport_block_crc_bits != c.tb_crc {
                err.push(format!("TB CRC {} != {}", p.transport_block_crc_bits, c.tb_crc));
            }
            let bg = if p.base_graph == LdpcBaseGraph::Bg1 { 1 } else { 2 };
            if bg != c.bg {
                err.push(format!("BG {bg} != {}", c.bg));
            }
            if p.code_block_count != c.n_cb {
                err.push(format!("C {} != {}", p.code_block_count, c.n_cb));
            }
        }
        Err(e) => err.push(format!("segmentation {e:?}")),
    }
    if err.is_empty() {
        Ok(())
    } else {
        Err(err.join(", "))
    }
}

/// Mismatches are accepted only where the published set contradicts itself; the reason is computed from published
/// cells, never from this implementation's TBS:
/// * every TS 38.214 5.1.3.2 TBS is a multiple of 8, and above 3824 bits (TBS + 24) = 8 * C * k (step 4);
/// * a code block is at most K_cb = 8448 (BG1) / 3840 (BG2) bits including its CRC (TS 38.212 5.2.2);
/// * the same inputs (Q_m, R, N_RE) or, for C, the same TBS and base graph, published with another value;
/// * table path (N_info <= 3824): the code-rate window [lo, hi) / (N_RE * Q_m) in which the published TBS can come
///   out is disjoint from the window of another published cell with the same MCS (Q_m and R from TS 38.214 Tables
///   5.1.3.1-x / 6.1.4.1-1, VERIFIED in PHY-053); lo / hi are the smallest quantised N'_info above the previous Table
///   5.1.3.2-1 entry / above the TBS.
fn contradiction(c: &Cell, all: &[Cell]) -> Option<String> {
    if c.tbs % 8 != 0 {
        return Some(format!("TBS {} is not a multiple of 8", c.tbs));
    }
    if c.tbs > 3824 && (c.tbs + 24) % (8 * c.n_cb) != 0 {
        return Some(format!("TBS {} + 24 is not a multiple of 8 x C = {}", c.tbs, 8 * c.n_cb));
    }
    let kcb = if c.bg == 1 { 8448 } else { 3840 };
    let l = if c.n_cb > 1 { 24 } else { 0 };
    if c.tbs + c.tb_crc + c.n_cb * l > c.n_cb * kcb {
        return Some(format!("C = {} code blocks cannot carry TBS {} + CRC with K_cb {kcb}", c.n_cb, c.tbs));
    }
    let key = |x: &Cell| match table(&x.mcs_table).lookup(x.mcs) {
        Some(McsLookup::Valid(e)) => Some((e.qm, e.rate_x2048)),
        _ => None,
    };
    for o in all {
        if core::ptr::eq(o, c) {
            continue;
        }
        if key(o) == key(c) && o.nre_per_prb * o.n_prb == c.nre_per_prb * c.n_prb && o.tbs != c.tbs {
            return Some(format!("{} {} PRB has the same Q_m, R and N_RE and TBS {}", o.table, o.n_prb, o.tbs));
        }
        if o.tbs == c.tbs && o.bg == c.bg && o.n_cb != c.n_cb {
            let n = all.iter().filter(|x| x.tbs == c.tbs && x.bg == c.bg && x.n_cb == o.n_cb).count();
            return Some(format!("{n} cells with the same TBS and base graph publish C = {} ({} {} PRB)", o.n_cb, o.table, o.n_prb));
        }
    }
    if c.tbs <= 3824 {
        let (lo, hi) = ninfo_window(c.tbs);
        let a = (c.nre_per_prb * c.n_prb * usize::from(c.qm)) as u128;
        for o in all.iter().filter(|o| o.tbs <= 3824 && key(o) == key(c) && !core::ptr::eq(*o, c)) {
            let (lo2, hi2) = ninfo_window(o.tbs);
            let a2 = (o.nre_per_prb * o.n_prb * usize::from(o.qm)) as u128;
            // R in [lo/a, hi/a) and [lo2/a2, hi2/a2) disjoint
            if hi * a2 <= lo2 * a || hi2 * a <= lo * a2 {
                return Some(format!(
                    "needs R in [{lo}/{a}, {hi}/{a}), {} {} PRB (TBS {}) needs R in [{lo2}/{a2}, {hi2}/{a2})",
                    o.table, o.n_prb, o.tbs
                ));
            }
        }
    }
    None
}

/// Table-path cells of the same table and MCS whose code-rate windows are pairwise disjoint: no single R reproduces
/// that published region, so a cell there that no other cell contradicts individually is still not usable evidence.
fn region_contradiction(c: &Cell, all: &[Cell]) -> Option<String> {
    if c.tbs > 3824 {
        return None;
    }
    let group: Vec<&Cell> = all.iter().filter(|o| o.table == c.table && o.mcs == c.mcs && o.tbs <= 3824).collect();
    for x in &group {
        for y in &group {
            let (_, hx) = ninfo_window(x.tbs);
            let (ly, _) = ninfo_window(y.tbs);
            let ax = (x.nre_per_prb * x.n_prb * usize::from(x.qm)) as u128;
            let ay = (y.nre_per_prb * y.n_prb * usize::from(y.qm)) as u128;
            if hx * ay <= ly * ax {
                return Some(format!(
                    "{} {} PRB (TBS {}) needs R < {hx}/{ax}, {} PRB (TBS {}) needs R >= {ly}/{ay}",
                    x.table, x.n_prb, x.tbs, y.n_prb, y.tbs
                ));
            }
        }
    }
    None
}

/// Integer N'_info values produced by step 3 of 5.1.3.2: multiples of 2^max(3, floor(log2 v) - 6), at least 24.
fn quantised(v: u128) -> bool {
    let log2 = 127 - v.leading_zeros();
    let n = log2.saturating_sub(6).max(3);
    v >= 24 && v % (1u128 << n) == 0
}

/// N_info window [lo, hi) that yields the table TBS `t` (N_info below 24 quantises to 24).
fn ninfo_window(t: usize) -> (u128, u128) {
    let tab = &sw_nr::phy::pdsch_mcs::TBS_TABLE_5_1_3_2_1;
    let i = tab.iter().position(|&x| x as usize == t).expect("TBS from Table 5.1.3.2-1");
    let next = |x: u128| (x + 1..).find(|&v| quantised(v)).unwrap();
    let lo = if i == 0 { 0 } else { next(u128::from(tab[i - 1])) };
    (lo, next(t as u128))
}

/// Cells of TS 38.101-1 V19.7.0 Annex A that contradict published cells (see `contradiction`, `region_contradiction`): 9 pi/2-BPSK
/// cells of A.2.2.1-1, the 1-PRB 16QAM cells of A.2.2.3-1/A.2.2.7-1, 13/18 PRB of A.2.2.6-1, 61 PRB of A.2.2.8-1, 95 PRB
/// of A.2.2.9-1, the code-block rows of A.3.3.4-1/-2/-3 and 189 PRB of A.3.3.5-2.
const PUBLISHED_INCONSISTENT_CELLS: usize = 32;
/// Of those, cells that no single published cell contradicts but that lie in the table-path region of A.2.2.1-1
/// (pi/2-BPSK MCS 0), which is self-contradictory (1 PRB TBS 24 needs R < 32/132, 5 PRB TBS 160 needs R >= 160/660).
const PUBLISHED_REGION_ONLY_CELLS: usize = 2;

#[test]
fn published_reference_channels_match_tbs_crc_base_graph_and_code_blocks() {
    let cells = cells();
    assert!(cells.len() >= 500, "only {} cells: extraction broken?", cells.len());
    let mut bad = Vec::new();
    let mut reached = [0usize; 4]; // table lookup, >3824 R<=1/4, >3824 one CB, >3824 several CBs
    for c in &cells {
        if let Err(e) = check(c, table(&c.mcs_table), 0, 4) {
            bad.push((c, e));
        }
        let ninfo_gt = c.tbs > 3824;
        let r_le_q = matches!(table(&c.mcs_table).lookup(c.mcs), Some(McsLookup::Valid(e)) if e.rate_x2048 <= 512);
        let k = if !ninfo_gt {
            0
        } else if r_le_q {
            1
        } else if c.n_cb == 1 {
            2
        } else {
            3
        };
        reached[k] += 1;
        // total channel bits = N'_RE * N_PRB * Qm (one inconsistency is printed in the table: see the vectors header)
        if c.channel_bits != c.nre_per_prb * c.n_prb * usize::from(c.qm) {
            eprintln!("published channel bits differ from N_RE x Qm: {c:?}");
        }
    }
    eprintln!("cells {}, branches: table {}, >3824 R<=1/4 {}, >3824 C=1 {}, >3824 C>1 {}", cells.len(), reached[0], reached[1], reached[2], reached[3]);
    let mut unexplained = Vec::new();
    let mut region_only = 0;
    for (c, e) in &bad {
        match contradiction(c, &cells) {
            Some(why) => eprintln!("published inconsistency: {} {} MCS {} {} PRB: ours {e}; {why}", c.table, c.mcs_table, c.mcs, c.n_prb),
            None => match region_contradiction(c, &cells) {
                Some(why) => {
                    region_only += 1;
                    eprintln!("in a self-contradictory published region: {} {} MCS {} {} PRB: ours {e}; {why}", c.table, c.mcs_table, c.mcs, c.n_prb)
                }
                None => unexplained.push(format!("{} {} MCS {} {} PRB: {e}", c.table, c.mcs_table, c.mcs, c.n_prb)),
            },
        }
    }
    eprintln!("differing cells {}: {} contradicted by another published cell, {region_only} only in a self-contradictory region", bad.len(), bad.len() - region_only - unexplained.len());
    assert_eq!(region_only, PUBLISHED_REGION_ONLY_CELLS, "cells accepted only by the region rule changed");
    assert!(unexplained.is_empty(), "{} of {} cells differ without a published contradiction:\n{}", unexplained.len(), cells.len(), unexplained.join("\n"));
    // the count is pinned so that a change of the extraction or of the implementation is looked at
    assert_eq!(bad.len(), PUBLISHED_INCONSISTENT_CELLS, "number of self-contradicting published cells changed");
    assert!(reached.iter().all(|&n| n > 0), "a TBS branch is not reached: {reached:?}");
}

/// Negative controls: the same comparison must fail when the implementation gets a wrong input or path.
#[test]
fn negative_controls_are_detected() {
    let cells = cells();
    let n = cells.len();
    let count = |f: &dyn Fn(&Cell) -> Result<(), String>| cells.iter().filter(|c| f(c).is_err()).count();
    // one OFDM symbol of REs per PRB too few (N_oh = 12, e.g. a DM-RS symbol counted twice)
    let a = count(&|c| check(c, table(&c.mcs_table), -12, 4));
    // TB scaling 1/2 (DCI 1_0 P-RNTI path) instead of 1
    let b = count(&|c| check(c, table(&c.mcs_table), 0, 2));
    // the neighbouring MCS index
    let d = count(&|c| {
        let mut m = c.clone();
        m.mcs += 1;
        check(&m, table(&c.mcs_table), 0, 4)
    });
    // 256QAM rows with the 64QAM table
    let q256: Vec<&Cell> = cells.iter().filter(|c| c.mcs_table == "Q256").collect();
    let e = q256.iter().filter(|c| check(c, McsTable::Qam64, 0, 4).is_err()).count();
    // S = 1/2 cannot change a TBS that is already the minimum 24
    let floor24 = cells.iter().filter(|c| c.tbs == 24).count();
    eprintln!("negative controls: N_oh=12 {a}/{n}, S=1/2 {b}/{n} ({floor24} at TBS 24), MCS+1 {d}/{n}, Q256 as Q64 {e}/{}", q256.len());
    assert!(a * 10 > n * 9 && b + floor24 == n && d * 10 > n * 9 && e == q256.len(), "a negative control was not detected");
}
