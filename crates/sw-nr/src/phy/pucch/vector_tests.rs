//! Bit-/RE-exact comparison of the PUCCH transmit grids with `tools/ref/pucch_ref.py` (90 vectors
//! generated from the 38.211 text: formats 0-4, group/sequence/cyclic-shift hopping, OCC, DM-RS).

use super::cx::Cx;
use super::f0::Pucch0;
use super::f1::Pucch1;
use super::f2::Pucch2;
use super::f34::Pucch34;
use super::grid::UlGrid;
use super::seq::{GroupHopping, Hopping};
use crate::phy::uci::Tag;
use crate::maps::HashMap;

const VECTORS: &str = include_str!("../../../../../tools/ref/phy_vectors/pucch.txt");

fn kv(line: &str) -> HashMap<&str, &str> {
    line.split(' ').filter_map(|p| p.split_once('=')).collect()
}
fn mode(s: &str) -> GroupHopping {
    match s {
        "neither" => GroupHopping::Neither,
        "enable" => GroupHopping::Enable,
        _ => GroupHopping::Disable,
    }
}
fn bits(s: &str) -> Vec<u8> {
    if s == "-" { vec![] } else { s.bytes().map(|b| b - b'0').collect() }
}
fn tags(s: &str) -> Vec<Tag> {
    s.chars().map(|c| match c { 'x' => Tag::X, 'y' => Tag::Y, '0' => Tag::Bit(0), _ => Tag::Bit(1) }).collect()
}
fn opt(s: &str) -> Option<u16> {
    let v: i32 = s.parse().unwrap();
    if v < 0 { None } else { Some(v as u16) }
}

fn compare(line: &str, grid: &UlGrid, what: &str) {
    let g = line.split("grid=").nth(1).unwrap();
    let mut want: HashMap<(usize, usize), Cx> = HashMap::new();
    for e in g.split(';').filter(|e| !e.is_empty()) {
        let p: Vec<&str> = e.split(':').collect();
        want.insert((p[0].parse().unwrap(), p[1].parse().unwrap()), Cx::new(p[2].parse().unwrap(), p[3].parse().unwrap()));
    }
    let mut n = 0;
    for l in 0..14 {
        for k in 0..grid.n_sc {
            let got = grid.at(l, k);
            match want.get(&(l, k)) {
                Some(w) => {
                    assert!((got - *w).abs() < 1e-9, "{what}: RE ({l},{k}) got {got:?} want {w:?}");
                    n += 1;
                }
                None => assert!(got.abs() < 1e-9, "{what}: unexpected RE ({l},{k}) = {got:?}"),
            }
        }
    }
    assert_eq!(n, want.len(), "{what}");
}

#[test]
fn pucch_grids_match_independent_python_reference() {
    let mut count = [0usize; 5];
    for line in VECTORS.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let f = kv(line);
        let fmt: usize = f["fmt"].parse().unwrap();
        let slot: u16 = f["slot"].parse().unwrap();
        let mut grid = UlGrid::new(106);
        match fmt {
            0 => {
                let c = Pucch0 {
                    hop: Hopping { n_id: f["n_id"].parse().unwrap(), group: mode(f["mode"]) },
                    first_symbol: f["first"].parse().unwrap(),
                    n_symb: f["nsym"].parse().unwrap(),
                    prb: f["prb"].parse().unwrap(),
                    prb2: opt(f["prb2"]),
                    m0: f["m0"].parse().unwrap(),
                };
                c.tx(&mut grid, slot, &bits(f["harq"]), f["sr"] == "1");
            }
            1 => {
                let c = Pucch1 {
                    hop: Hopping { n_id: f["n_id"].parse().unwrap(), group: mode(f["mode"]) },
                    first_symbol: f["first"].parse().unwrap(),
                    n_symb: f["nsym"].parse().unwrap(),
                    prb: f["prb"].parse().unwrap(),
                    prb2: opt(f["prb2"]),
                    m0: f["m0"].parse().unwrap(),
                    occ: f["occ"].parse().unwrap(),
                };
                c.tx(&mut grid, slot, &bits(f["bits"]));
            }
            2 => {
                let c = Pucch2 {
                    n_id: f["n_id"].parse().unwrap(),
                    n_rnti: f["rnti"].parse().unwrap(),
                    n_id0: f["n_id0"].parse().unwrap(),
                    first_symbol: f["first"].parse().unwrap(),
                    n_symb: f["nsym"].parse().unwrap(),
                    prb: f["prb"].parse().unwrap(),
                    prb2: opt(f["prb2"]),
                    n_prb: f["nprb"].parse().unwrap(),
                };
                c.tx(&mut grid, slot, &tags(f["coded"]));
            }
            3 | 4 => {
                let c = Pucch34 {
                    format: fmt as u8,
                    n_id: f["n_id"].parse().unwrap(),
                    n_rnti: f["rnti"].parse().unwrap(),
                    hop: Hopping { n_id: f["hop_id"].parse().unwrap(), group: mode(f["mode"]) },
                    first_symbol: f["first"].parse().unwrap(),
                    n_symb: f["nsym"].parse().unwrap(),
                    n_prb: f["nprb"].parse().unwrap(),
                    prb: f["prb"].parse().unwrap(),
                    prb2: opt(f["prb2"]),
                    additional_dmrs: f["add"] == "1",
                    pi2_bpsk: f["pi2"] == "1",
                    occ_len: if fmt == 4 { f["sf"].parse().unwrap() } else { 1 },
                    occ_idx: f["occ"].parse().unwrap(),
                };
                c.tx(&mut grid, slot, &tags(f["coded"]));
            }
            _ => unreachable!(),
        }
        compare(line, &grid, &format!("fmt {fmt} slot {slot}"));
        count[fmt] += 1;
    }
    assert!(count.iter().all(|&c| c >= 6), "{count:?}");
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
