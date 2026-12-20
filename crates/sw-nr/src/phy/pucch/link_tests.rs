//! Link-level tests of PUCCH formats 0-4 on an AWGN channel (one RX antenna, per-RE SNR).
//!
//! Targets (TS 38.104 V20.1.0 clause 8.3, "minimum requirements" for BS reception): DTX-to-ACK
//! <= 1 % (8.3.1.2); format 0/1/2 ACK missed detection <= 1 % and format 1 NACK-to-ACK <= 0.1 %,
//! format 2/3/4 UCI BLER <= 1 %, each at the SNR of the "1 TX, 2 RX, TDLC300-100 Low, 20 MHz,
//! 15 kHz" rows. Those rows are for a fading channel with two RX antennas: running them on a
//! single-antenna AWGN channel at the same SNR is a weak check of the implementation (AWGN is
//! easier) and is recorded as such; the SNR sweeps in `docs/5g-nr-phy.md` give the measured margin.

use super::cx::Cx;
use super::f0::Pucch0;
use super::f1::Pucch1;
use super::f2::Pucch2;
use super::f34::Pucch34;
use super::grid::UlGrid;
use super::seq::{GroupHopping, Hopping};
use crate::phy::pdsch_link::Rng;
use crate::phy::uci::{decode_uci, encode_uci, UciDecode};

const P_FA: f64 = 0.005;

fn nv_of(snr_db: f64) -> f64 {
    10f64.powf(-snr_db / 10.0)
}

fn hop(group: GroupHopping) -> Hopping {
    Hopping { n_id: 17, group }
}

fn rand_bits(rng: &mut Rng, n: usize) -> Vec<u8> {
    (0..n).map(|_| (rng.next_u64() >> 63) as u8).collect()
}

// ---- format 0 ---------------------------------------------------------------------------------

fn f0(n_symb: u8, group: GroupHopping) -> Pucch0 {
    Pucch0 { hop: hop(group), first_symbol: if n_symb == 1 { 13 } else { 12 }, n_symb, prb: 0, prb2: if n_symb == 2 { Some(7) } else { None }, m0: 0 }
}

#[test]
fn format0_noiseless_every_hypothesis() {
    for &g in &[GroupHopping::Neither, GroupHopping::Enable, GroupHopping::Disable] {
        for n_symb in [1u8, 2] {
            for slot in [0u16, 3, 19, 159] {
                let c = f0(n_symb, g);
                let hyps: Vec<(Vec<u8>, bool)> = vec![
                    (vec![], true),
                    (vec![0], false), (vec![1], false), (vec![0], true), (vec![1], true),
                    (vec![0, 0], false), (vec![0, 1], false), (vec![1, 1], false), (vec![1, 0], false),
                    (vec![0, 0], true), (vec![0, 1], true), (vec![1, 1], true), (vec![1, 0], true),
                ];
                for (harq, sr) in hyps {
                    let mut grid = UlGrid::new(8);
                    c.tx(&mut grid, slot, &harq, sr);
                    let d = c.rx(&grid, slot, harq.len(), true, 1e-3, P_FA);
                    assert!(d.present, "{harq:?} {sr}");
                    assert_eq!((d.harq.clone(), d.sr_positive), (harq.clone(), sr), "{g:?} n={n_symb} slot={slot}");
                }
            }
        }
    }
}

#[test]
fn format0_cyclic_shift_values_follow_the_tables() {
    use super::f0::m_cs;
    // 9.2.3-3, 9.2.3-4, 9.2.5-1, 9.2.5-2, 9.2.4
    assert_eq!([m_cs(&[0], false), m_cs(&[1], false)], [Some(0), Some(6)]);
    assert_eq!([m_cs(&[0], true), m_cs(&[1], true)], [Some(3), Some(9)]);
    assert_eq!([m_cs(&[0, 0], false), m_cs(&[0, 1], false), m_cs(&[1, 1], false), m_cs(&[1, 0], false)], [Some(0), Some(3), Some(6), Some(9)]);
    assert_eq!([m_cs(&[0, 0], true), m_cs(&[0, 1], true), m_cs(&[1, 1], true), m_cs(&[1, 0], true)], [Some(1), Some(4), Some(7), Some(10)]);
    assert_eq!(m_cs(&[], true), Some(0));
}

fn f0_stats(n_symb: u8, n_harq: usize, snr_db: f64, trials: usize, seed: u64) -> (f64, f64) {
    let c = f0(n_symb, GroupHopping::Neither);
    let nv = nv_of(snr_db);
    let mut rng = Rng::new(seed);
    let (mut miss, mut fa) = (0, 0);
    for t in 0..trials {
        // ACK missed detection: all HARQ bits = ACK (1)
        let harq: Vec<u8> = vec![1; n_harq];
        let mut g = UlGrid::new(8);
        c.tx(&mut g, (t % 20) as u16, &harq, false);
        g.add_noise(nv, &mut rng);
        let d = c.rx(&g, (t % 20) as u16, n_harq, false, nv, P_FA);
        if !(d.present && d.harq == harq) {
            miss += 1;
        }
        // DTX: noise only
        let mut g = UlGrid::new(8);
        g.add_noise(nv, &mut rng);
        if c.rx(&g, (t % 20) as u16, n_harq, false, nv, P_FA).present {
            fa += 1;
        }
    }
    (miss as f64 / trials as f64, fa as f64 / trials as f64)
}

#[test]
fn format0_ack_missed_and_dtx_to_ack_meet_38104_targets() {
    // Table 8.3.2.2-1, 1 TX / 2 RX / 20 MHz row: 1 bit 9.3 dB (1 symbol), 3.3 dB (2 symbols)
    for (n_symb, snr) in [(1u8, 9.3), (2, 3.3)] {
        let (miss, fa) = f0_stats(n_symb, 1, snr, 4000, 11 + n_symb as u64);
        assert!(miss <= 0.01, "n_symb={n_symb} miss={miss}");
        assert!(fa <= 0.01, "n_symb={n_symb} DTX->ACK={fa}");
    }
}

// ---- format 1 ---------------------------------------------------------------------------------

fn f1(n_symb: u8, hopping: bool, occ: u8, m0: u8, group: GroupHopping) -> Pucch1 {
    Pucch1 { hop: hop(group), first_symbol: 14 - n_symb, n_symb, prb: 0, prb2: if hopping { Some(7) } else { None }, m0, occ }
}

#[test]
fn format1_noiseless_roundtrip_all_lengths() {
    for n in 4..=14u8 {
        for hopping in [false, true] {
            for &g in &[GroupHopping::Neither, GroupHopping::Enable, GroupHopping::Disable] {
                let (nd, _) = f1(n, hopping, 0, 0, g).n_sf();
                let max_occ = nd[0].min(if hopping { nd[1] } else { nd[0] }).max(1);
                for occ in 0..max_occ as u8 {
                    for bits in [vec![0u8], vec![1], vec![0, 0], vec![0, 1], vec![1, 0], vec![1, 1]] {
                        let c = f1(n, hopping, occ, 3, g);
                        let mut grid = UlGrid::new(8);
                        c.tx(&mut grid, 5, &bits);
                        let d = c.rx(&grid, 5, bits.len(), 1e-3, P_FA);
                        assert!(d.present);
                        assert_eq!(d.bits, bits, "n={n} hop={hopping} g={g:?} occ={occ}");
                    }
                }
            }
        }
    }
}

#[test]
fn format1_users_separate_by_cyclic_shift_and_occ() {
    // four users on the same PRB: two cyclic shifts x two orthogonal covers (N_symb = 14: N_SF = 7/7)
    let users = [(0u8, 0u8, [1u8, 0u8]), (6, 0, [0, 0]), (0, 3, [1, 1]), (6, 5, [0, 1])];
    let mut grid = UlGrid::new(8);
    for (m0, occ, bits) in &users {
        let c = f1(14, false, *occ, *m0, GroupHopping::Neither);
        let mut g = UlGrid::new(8);
        c.tx(&mut g, 2, bits);
        grid.superpose(&g);
    }
    for (m0, occ, bits) in &users {
        let c = f1(14, false, *occ, *m0, GroupHopping::Neither);
        let d = c.rx(&grid, 2, 2, 1e-3, P_FA);
        assert_eq!(d.bits, bits.to_vec(), "m0={m0} occ={occ}");
    }
}

#[test]
fn format1_ack_nack_dtx_meet_38104_targets() {
    // Tables 8.3.3.1.2-1 (NACK->ACK <= 0.1 % at -3.6 dB, 2 bits, 14 symbols, hopping) and
    // 8.3.3.2.2 (ACK missed <= 1 %, same test parameters; the SNR is the row of Table 8.3.3.2.2-1
    // for 2 RX / 20 MHz).
    let snr = -3.6;
    let nv = nv_of(snr);
    let c = f1(14, true, 0, 0, GroupHopping::Neither);
    let mut rng = Rng::new(99);
    let trials = 4000;
    let (mut nack_to_ack, mut miss, mut fa) = (0usize, 0usize, 0usize);
    for t in 0..trials {
        let slot = (t % 20) as u16;
        // ACK missed: both bits ACK (1,1)
        let mut g = UlGrid::new(8);
        c.tx(&mut g, slot, &[1, 1]);
        g.add_noise(nv, &mut rng);
        let d = c.rx(&g, slot, 2, nv, P_FA);
        if !(d.present && d.bits == [1, 1]) {
            miss += 1;
        }
        // NACK -> ACK: random 2-bit word of NACK/ACK; count bits sent 0 that are decoded 1 while present
        let bits = rand_bits(&mut rng, 2);
        let mut g = UlGrid::new(8);
        c.tx(&mut g, slot, &bits);
        g.add_noise(nv, &mut rng);
        let d = c.rx(&g, slot, 2, nv, P_FA);
        if d.present && bits.iter().zip(&d.bits).any(|(&s, &r)| s == 0 && r == 1) {
            nack_to_ack += 1;
        }
        let mut g = UlGrid::new(8);
        g.add_noise(nv, &mut rng);
        if c.rx(&g, slot, 2, nv, P_FA).present {
            fa += 1;
        }
    }
    let f = |x: usize| x as f64 / trials as f64;
    assert!(f(miss) <= 0.01, "ACK missed {}", f(miss));
    assert!(f(nack_to_ack) <= 0.001, "NACK->ACK {}", f(nack_to_ack));
    assert!(f(fa) <= 0.01, "DTX->ACK {}", f(fa));
}

// ---- format 2 ---------------------------------------------------------------------------------

fn f2(n_symb: u8, n_prb: u16) -> Pucch2 {
    Pucch2 { n_id: 5, n_rnti: 0x1234, n_id0: 0, first_symbol: if n_symb == 1 { 13 } else { 12 }, n_symb, prb: 0, prb2: if n_symb == 2 { Some(24) } else { None }, n_prb }
}

fn f2_roundtrip(c: &Pucch2, a: &[u8], slot: u16, snr_db: Option<f64>, rng: &mut Rng) -> bool {
    let tags = encode_uci(a, c.e_tot(), 2);
    let mut grid = UlGrid::new(48);
    c.tx(&mut grid, slot, &tags);
    let nv = snr_db.map_or(1e-4, nv_of);
    if snr_db.is_some() {
        grid.add_noise(nv, rng);
    }
    let llr = c.rx_llr(&grid, slot, nv);
    let sc = super::seq::c_bits(((c.n_rnti as u32) << 15) + c.n_id as u32, llr.len());
    decode_uci(a.len(), &llr, Some(&sc), 2, 8) == UciDecode::Ok(a.to_vec())
}

#[test]
fn format2_noiseless_roundtrip() {
    let mut rng = Rng::new(3);
    for (n_symb, n_prb, a) in [(1u8, 1u16, 3usize), (1, 4, 4), (2, 2, 11), (2, 3, 12), (1, 8, 22), (2, 9, 22), (2, 16, 60), (1, 16, 100)] {
        let c = f2(n_symb, n_prb);
        let bits = rand_bits(&mut rng, a);
        assert!(f2_roundtrip(&c, &bits, 7, None, &mut rng), "A={a} n_symb={n_symb} n_prb={n_prb}");
    }
}

#[test]
fn format2_ack_missed_bler_and_dtx_meet_38104_targets() {
    let mut rng = Rng::new(21);
    // Table 8.3.4.1.2-1: 4 UCI bits, 4 PRBs, 1 symbol, 5.9 dB (20 MHz, 2 RX)
    let c = f2(1, 4);
    let trials = 1500;
    let mut miss = 0;
    for t in 0..trials {
        let a = rand_bits(&mut rng, 4);
        if !f2_roundtrip(&c, &a, (t % 20) as u16, Some(5.9), &mut rng) {
            miss += 1;
        }
    }
    assert!(miss as f64 / trials as f64 <= 0.01, "4-bit miss {miss}/{trials}");
    // Table 8.3.4.2.2-1: 22 UCI bits, 9 PRBs, 2 symbols, 1.2 dB
    let c = f2(2, 9);
    let trials = 300;
    let mut err = 0;
    for t in 0..trials {
        let a = rand_bits(&mut rng, 22);
        if !f2_roundtrip(&c, &a, (t % 20) as u16, Some(1.2), &mut rng) {
            err += 1;
        }
    }
    assert!(err as f64 / trials as f64 <= 0.01, "22-bit BLER {err}/{trials}");
    // DTX -> ACK: DM-RS energy detector at the P_FA design point
    let c = f2(1, 4);
    let nv = nv_of(5.9);
    let (_, n) = {
        let g = UlGrid::new(16);
        c.dmrs_energy(&g, nv)
    };
    let thr = super::common::fa_threshold(n, 1, P_FA);
    let trials = 8000;
    let mut fa = 0;
    for _ in 0..trials {
        let mut g = UlGrid::new(16);
        g.add_noise(nv, &mut rng);
        if c.dmrs_energy(&g, nv).0 > thr {
            fa += 1;
        }
    }
    assert!(fa as f64 / trials as f64 <= 0.01, "DTX->ACK {fa}/{trials}");
}

// ---- formats 3, 4 -----------------------------------------------------------------------------

fn f3(n_symb: u8, n_prb: u16, add_dmrs: bool, pi2: bool, hopping: bool) -> Pucch34 {
    Pucch34 {
        format: 3,
        n_id: 9,
        n_rnti: 0x4321,
        hop: hop(GroupHopping::Neither),
        first_symbol: 14 - n_symb,
        n_symb,
        n_prb,
        prb: 0,
        prb2: if hopping { Some(11) } else { None },
        additional_dmrs: add_dmrs,
        pi2_bpsk: pi2,
        occ_len: 1,
        occ_idx: 0,
    }
}

fn f4(n_symb: u8, occ_len: u8, occ_idx: u8, hopping: bool) -> Pucch34 {
    Pucch34 { format: 4, occ_len, occ_idx, n_prb: 1, ..f3(n_symb, 1, false, false, hopping) }
}

fn f34_roundtrip(c: &Pucch34, a: &[u8], slot: u16, snr_db: Option<f64>, rng: &mut Rng) -> bool {
    let qm = if c.pi2_bpsk { 1 } else { 2 };
    let tags = encode_uci(a, c.e_tot(), qm);
    let mut grid = UlGrid::new(16);
    c.tx(&mut grid, slot, &tags);
    let nv = snr_db.map_or(1e-4, nv_of);
    if snr_db.is_some() {
        grid.add_noise(nv, rng);
    }
    let llr = c.rx_llr(&grid, slot, nv);
    assert_eq!(llr.len(), c.e_tot());
    let sc = super::seq::c_bits(((c.n_rnti as u32) << 15) + c.n_id as u32, llr.len());
    decode_uci(a.len(), &llr, Some(&sc), qm, 8) == UciDecode::Ok(a.to_vec())
}

#[test]
fn format3_and_4_noiseless_roundtrip() {
    let mut rng = Rng::new(31);
    for (n_symb, n_prb, add, pi2, hopping, a) in [
        (14u8, 1u16, false, false, false, 16usize),
        (14, 1, true, false, true, 16),
        (4, 3, false, false, true, 16),
        (10, 2, true, true, false, 11),
        (12, 4, false, false, false, 40),
        (14, 5, false, true, true, 30),
        (7, 6, false, false, false, 100),
        (5, 8, false, false, false, 64),
    ] {
        let c = f3(n_symb, n_prb, add, pi2, hopping);
        let bits = rand_bits(&mut rng, a);
        assert!(f34_roundtrip(&c, &bits, 11, None, &mut rng), "f3 {n_symb} {n_prb} add={add} pi2={pi2} hop={hopping} A={a}");
    }
    for (n_symb, sf, idx, hopping, a) in [(14u8, 2u8, 0u8, true, 22usize), (14, 2, 1, false, 22), (10, 4, 0, false, 15), (14, 4, 1, true, 15), (8, 4, 2, false, 22), (6, 4, 3, true, 12)] {
        let c = f4(n_symb, sf, idx, hopping);
        let bits = rand_bits(&mut rng, a);
        assert!(f34_roundtrip(&c, &bits, 4, None, &mut rng), "f4 n={n_symb} sf={sf} idx={idx} hop={hopping}");
    }
}

#[test]
fn format4_orthogonal_users_share_one_prb() {
    // Two UEs with OCC length 4, indices 0 and 2, same PRB: each decodes its payload.
    let c0 = f4(14, 4, 0, false);
    let c1 = f4(14, 4, 2, false);
    let mut rng = Rng::new(77);
    let a0 = rand_bits(&mut rng, 12);
    let a1 = rand_bits(&mut rng, 12);
    let mut grid = UlGrid::new(16);
    for (c, a) in [(&c0, &a0), (&c1, &a1)] {
        let tags = encode_uci(a, c.e_tot(), 2);
        let mut g = UlGrid::new(16);
        c.tx(&mut g, 3, &tags);
        grid.superpose(&g);
    }
    for (c, a) in [(&c0, &a0), (&c1, &a1)] {
        let llr = c.rx_llr(&grid, 3, 1e-4);
        let sc = super::seq::c_bits(((c.n_rnti as u32) << 15) + c.n_id as u32, llr.len());
        assert_eq!(decode_uci(12, &llr, Some(&sc), 2, 8), UciDecode::Ok(a.clone()));
    }
}

#[test]
fn format3_and_4_bler_meet_38104_targets() {
    let mut rng = Rng::new(41);
    // Table 8.3.5.2-1 test 1: 16 bits, 1 PRB, 14 symbols, hopping, no additional DM-RS, 0.3 dB (20 MHz)
    // test 2: 16 bits, 3 PRBs, 4 symbols, 2.0 dB; Table 8.3.6.2-1: format 4, 22 bits, 2.2 dB
    let trials = 300;
    for (name, c, a, snr) in [
        ("f3 test1", f3(14, 1, false, false, true), 16usize, 0.3),
        ("f3 test2", f3(4, 3, false, false, true), 16, 2.0),
        ("f4", f4(14, 2, 0, true), 22, 2.2),
    ] {
        let mut err = 0;
        for t in 0..trials {
            let bits = rand_bits(&mut rng, a);
            if !f34_roundtrip(&c, &bits, (t % 20) as u16, Some(snr), &mut rng) {
                err += 1;
            }
        }
        assert!(err as f64 / trials as f64 <= 0.01, "{name}: BLER {err}/{trials} at {snr} dB");
    }
}

#[test]
fn format34_dtx_false_alarm_within_one_percent() {
    let c = f3(14, 1, false, false, true);
    let nv = nv_of(0.3);
    let (_, n) = c.dmrs_energy(&UlGrid::new(16), nv);
    let thr = super::common::fa_threshold(n, 1, P_FA);
    let mut rng = Rng::new(8);
    let trials = 6000;
    let mut fa = 0;
    for _ in 0..trials {
        let mut g = UlGrid::new(16);
        g.add_noise(nv, &mut rng);
        if c.dmrs_energy(&g, nv).0 > thr {
            fa += 1;
        }
    }
    assert!(fa as f64 / trials as f64 <= 0.01, "{fa}/{trials}");
    let _ = Cx::ZERO;
}

/// Prints the single-antenna AWGN SNR (per RE) at which each format reaches its 38.104 target, for the
/// documentation (`CARGO_PROFILE_DEV_OPT_LEVEL=3 cargo test -p sw-nr --lib sweep_required_snr -- --ignored --nocapture`).
#[test]
#[ignore]
fn sweep_required_snr() {
    fn scan(name: &str, target: f64, trials: usize, mut run: impl FnMut(f64, usize) -> usize) {
        let mut snr = -14.0;
        while snr < 14.0 {
            let e = run(snr, trials);
            let p = e as f64 / trials as f64;
            if p <= target {
                println!("{name}: {snr:+.1} dB (error rate {p:.4} <= {target})");
                return;
            }
            snr += 0.5;
        }
        println!("{name}: not reached");
    }
    let mut rng = Rng::new(123);
    for (n_symb, label) in [(1u8, "format 0, 1 symbol, ACK missed <= 1 %"), (2, "format 0, 2 symbols, ACK missed <= 1 %")] {
        scan(label, 0.01, 2000, |snr, n| (f0_stats(n_symb, 1, snr, n, 5).0 * n as f64).round() as usize);
    }
    let c = f1(14, true, 0, 0, GroupHopping::Neither);
    scan("format 1, 14 symbols, 2 bits, ACK missed <= 1 %", 0.01, 2000, |snr, n| {
        let nv = nv_of(snr);
        let mut miss = 0;
        for t in 0..n {
            let mut g = UlGrid::new(8);
            c.tx(&mut g, (t % 20) as u16, &[1, 1]);
            g.add_noise(nv, &mut rng);
            let d = c.rx(&g, (t % 20) as u16, 2, nv, P_FA);
            if !(d.present && d.bits == [1, 1]) {
                miss += 1;
            }
        }
        miss
    });
    let c = f2(1, 4);
    scan("format 2, 4 bits, 4 PRB, 1 symbol, miss <= 1 %", 0.01, 600, |snr, n| (0..n).filter(|&t| !f2_roundtrip(&c, &rand_bits(&mut rng, 4), (t % 20) as u16, Some(snr), &mut rng)).count());
    let c = f2(2, 9);
    scan("format 2, 22 bits, 9 PRB, 2 symbols, BLER <= 1 %", 0.01, 300, |snr, n| (0..n).filter(|&t| !f2_roundtrip(&c, &rand_bits(&mut rng, 22), (t % 20) as u16, Some(snr), &mut rng)).count());
    for (name, c, a) in [("format 3, 16 bits, 1 PRB, 14 symbols, BLER <= 1 %", f3(14, 1, false, false, true), 16usize), ("format 3, 16 bits, 3 PRB, 4 symbols, BLER <= 1 %", f3(4, 3, false, false, true), 16), ("format 4, 22 bits, 1 PRB, 14 symbols, OCC 2, BLER <= 1 %", f4(14, 2, 0, true), 22)] {
        scan(name, 0.01, 300, |snr, n| (0..n).filter(|&t| !f34_roundtrip(&c, &rand_bits(&mut rng, a), (t % 20) as u16, Some(snr), &mut rng)).count());
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
