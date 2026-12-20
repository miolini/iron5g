//! Uplink control information coding (TS 38.212 5.1, 5.2.1, 5.3.1, 5.3.3, 5.4.1, 5.4.3, 6.3.1) and
//! the PUCCH-side rules of TS 38.213 9.2.5 that feed it.
//!
//! * payload `A <= 11`: small-block code (1 bit, 2 bits, `(32, K)` Reed-Muller), `E`-bit repetition,
//!   with the `x`/`y` placeholders that the scrambling of 38.211 6.3.2.5.1/6.3.2.6.1 resolves;
//! * payload `A >= 12`: CRC6 (`A <= 19`) / CRC11, optional two code blocks, polar code with PC bits
//!   (`uci::polar`), rate matching with the triangular bit interleaver.

pub mod polar;
mod polar_tables;
pub mod pusch;

use crate::phy::pucch::tables::{MAX_CODE_RATE, RM_BASIS};

/// A coded UCI bit or a scrambling placeholder (TS 38.212 Table 5.3.3.1-1 / 5.3.3.2-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tag {
    Bit(u8),
    /// `x`: scrambled to 1.
    X,
    /// `y`: scrambled to the previous scrambled bit.
    Y,
}

/// CRC of TS 38.212 5.1 (`g_CRC6 = D^6 + D^5 + 1`, `g_CRC11 = D^11 + D^10 + D^9 + D^5 + 1`),
/// parity bits MSB first.
pub fn crc(bits: &[u8], poly_low: u32, l: usize) -> Vec<u8> {
    let mask = (1u32 << l) - 1;
    let mut reg = 0u32;
    for &b in bits {
        let fb = ((reg >> (l - 1)) as u8 & 1) ^ b;
        reg = (reg << 1) & mask;
        if fb != 0 {
            reg ^= poly_low;
        }
    }
    (0..l).map(|i| ((reg >> (l - 1 - i)) & 1) as u8).collect()
}
pub fn crc6(bits: &[u8]) -> Vec<u8> {
    crc(bits, 0b100001, 6) // D^5 + 1 (D^6 implicit)
}
pub fn crc11(bits: &[u8]) -> Vec<u8> {
    crc(bits, 0x621, 11) // D^10 + D^9 + D^5 + 1 (D^11 implicit)
}
pub fn crc_len(a: usize) -> usize {
    if a <= 11 {
        0
    } else if a <= 19 {
        6
    } else {
        11
    }
}

/// `(32, K)` code, K = 3..=11 (38.212 5.3.3.3): `d_i = sum_k c_k M(i,k) mod 2`.
fn rm_encode(c: &[u8]) -> Vec<u8> {
    (0..32)
        .map(|i| (0..c.len()).map(|k| c[k] & RM_BASIS[i][k]).fold(0, |a, b| a ^ b))
        .collect()
}

/// Small-block code of 38.212 5.3.3 (`K = 1..=11`) for modulation order `qm` (K = 1, 2 depend on it).
pub fn small_block_encode(c: &[u8], qm: usize) -> Vec<Tag> {
    use Tag::*;
    match c.len() {
        1 => {
            let c0 = Bit(c[0]);
            let mut v = vec![c0];
            if qm >= 2 {
                v.push(Y);
            }
            while v.len() < qm {
                v.push(X);
            }
            v
        }
        2 => {
            let c2 = (c[0] ^ c[1]) & 1;
            let (c0, c1, c2) = (Bit(c[0]), Bit(c[1]), Bit(c2));
            if qm == 1 {
                vec![c0, c1, c2]
            } else {
                // qm = 2: [c0 c1 c2 c0 c1 c2]; qm = 4, 6, 8: x placeholders after each pair/bit
                let xs = qm - 2;
                let mut v = vec![c0, c1];
                v.extend(core::iter::repeat(X).take(xs));
                v.push(c2);
                v.push(c0);
                v.extend(core::iter::repeat(X).take(xs));
                v.push(c1);
                v.push(c2);
                v.extend(core::iter::repeat(X).take(xs));
                if qm == 2 {
                    // Table 5.3.3.2-1, Qm = 2: [c0 c1 c2 c0 c1 c2]
                    return vec![c0, c1, c2, c0, c1, c2];
                }
                v
            }
        }
        3..=11 => rm_encode(c).into_iter().map(Tag::Bit).collect(),
        _ => panic!("small block code is defined for K = 1..=11"),
    }
}

/// 5.4.3: `f_k = d_{k mod N}`.
pub fn small_block_rate_match(d: &[Tag], e: usize) -> Vec<Tag> {
    (0..e).map(|k| d[k % d.len()]).collect()
}

/// Scrambling of 38.211 6.3.2.5.1 / 6.3.2.6.1 (and 6.3.1.1 for PUSCH): `c` is the 5.2.1 sequence.
pub fn scramble(tags: &[Tag], c: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(tags.len());
    for (i, t) in tags.iter().enumerate() {
        out.push(match *t {
            Tag::X => 1,
            Tag::Y => out[i - 1],
            Tag::Bit(b) => (b + c[i]) & 1,
        });
    }
    out
}

/// Polar segmentation of 38.212 6.3.1.2.1: number of code blocks.
pub fn polar_blocks(a: usize, e_uci: usize) -> usize {
    if (a >= 360 && e_uci >= 1088) || a >= 1013 {
        2
    } else {
        1
    }
}

/// Encode a UCI payload `a` into `e_uci` coded bits (`g` of 38.212 6.3.1.5; for polar the
/// `E mod C` trailing bits are zero). `qm` is the modulation order (1: pi/2-BPSK, 2: QPSK).
pub fn encode_uci(a: &[u8], e_uci: usize, qm: usize) -> Vec<Tag> {
    let n = a.len();
    if n <= 11 {
        let d = small_block_encode(a, qm);
        return small_block_rate_match(&d, e_uci);
    }
    let c = polar_blocks(n, e_uci);
    let l = crc_len(n);
    let a_prime = (n + c - 1) / c * c;
    let mut padded = vec![0u8; a_prime - n];
    padded.extend_from_slice(a);
    let e_r = e_uci / c;
    let mut g: Vec<Tag> = Vec::with_capacity(e_uci);
    for r in 0..c {
        let mut cr: Vec<u8> = padded[r * a_prime / c..(r + 1) * a_prime / c].to_vec();
        let p = if l == 6 { crc6(&cr) } else { crc11(&cr) };
        cr.extend(p);
        g.extend(polar::encode(&cr, e_r).into_iter().map(Tag::Bit));
    }
    while g.len() < e_uci {
        g.push(Tag::Bit(0));
    }
    g
}

/// Result of [`decode_uci`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UciDecode {
    Ok(Vec<u8>),
    /// CRC of no list candidate matched.
    CrcFail,
}

/// Decode a UCI payload of `a_len` bits from LLRs (`> 0` means scrambled bit 0) of the `e_uci`
/// scrambled coded bits; `c` is the scrambling sequence used (`None`: no scrambling).
pub fn decode_uci(a_len: usize, llr: &[f64], c: Option<&[u8]>, qm: usize, list: usize) -> UciDecode {
    let e_uci = llr.len();
    if a_len <= 11 {
        // exhaustive ML over the 2^K hypotheses
        let mut best = (f64::NEG_INFINITY, 0u32);
        for h in 0..(1u32 << a_len) {
            let bits: Vec<u8> = (0..a_len).map(|i| ((h >> i) & 1) as u8).collect();
            let d = small_block_encode(&bits, qm);
            let f = small_block_rate_match(&d, e_uci);
            let sc: Vec<u8> = match c {
                Some(c) => scramble(&f, c),
                None => scramble(&f, &vec![0u8; e_uci]),
            };
            let m: f64 = sc.iter().zip(llr).map(|(&b, &l)| if b == 0 { l } else { -l }).sum();
            if m > best.0 {
                best = (m, h);
            }
        }
        return UciDecode::Ok((0..a_len).map(|i| ((best.1 >> i) & 1) as u8).collect());
    }
    let cb = polar_blocks(a_len, e_uci);
    let l = crc_len(a_len);
    let a_prime = (a_len + cb - 1) / cb * cb;
    let e_r = e_uci / cb;
    let llr_d: Vec<f64> = match c {
        Some(c) => llr.iter().zip(c).map(|(&l, &c)| if c == 0 { l } else { -l }).collect(),
        None => llr.to_vec(),
    };
    let k_r = a_prime / cb + l;
    let mut out: Vec<u8> = Vec::with_capacity(a_prime);
    for r in 0..cb {
        let cands = polar::decode_list(&llr_d[r * e_r..(r + 1) * e_r], k_r, list);
        let mut found = None;
        for cand in cands {
            let (info, par) = cand.split_at(a_prime / cb);
            let want = if l == 6 { crc6(info) } else { crc11(info) };
            if par == &want[..] {
                found = Some(info.to_vec());
                break;
            }
        }
        match found {
            Some(i) => out.extend(i),
            None => return UciDecode::CrcFail,
        }
    }
    UciDecode::Ok(out[a_prime - a_len..].to_vec())
}

// ---- PUCCH formats 2/3/4: sizes (TS 38.212 6.3.1.4, TS 38.213 9.2.5.2) -------------------------

/// `E_tot` of Table 6.3.1.4-1. `n_sf` is the spreading factor (1 for format 2/3 without OCC).
pub fn e_tot(format: u8, n_symb_uci: usize, n_prb: usize, n_sf: usize, pi2_bpsk: bool) -> usize {
    let per = match (format, pi2_bpsk) {
        (2, _) => 16,
        (3 | 4, false) => 24,
        (3 | 4, true) => 12,
        _ => panic!("format 2, 3 or 4"),
    };
    per * n_symb_uci * n_prb / n_sf
}

/// `E_UCI` of the two-part CSI rows of Table 6.3.1.4.1-1: `(E_part1, E_part2)` for
/// `a_part1 = O_ACK + O_SR + O_CSI-part1` and the maximum code rate `r_max`.
pub fn e_uci_two_part(e_tot: usize, a_part1: usize, r_max: f64, qm: usize) -> (usize, usize) {
    let l = if a_part1 >= 360 { 11 } else { crc_len(a_part1) };
    let e1 = e_tot.min((((a_part1 + l) as f64 / r_max / qm as f64).floor() as usize) * qm);
    (e1, e_tot - e1)
}

/// Minimum number of PRBs for `o_uci + o_crc` bits (9.2.5.2): smallest `N_RB <= n_rb_cfg` with
/// `bits <= N_RB * n_sc_ctrl * n_symb_uci * qm * r` (clamped to `n_rb_cfg`), for format 3 rounded up to
/// the next count of the form `2^a2 3^a3 5^a5`.
pub fn min_prbs(bits: usize, n_rb_cfg: usize, n_sc_ctrl: usize, n_symb_uci: usize, qm: usize, max_code_rate_idx: usize, format3: bool) -> usize {
    let r = MAX_CODE_RATE[max_code_rate_idx];
    let mut n = 1;
    while n < n_rb_cfg && (bits as f64) > (n * n_sc_ctrl * n_symb_uci * qm) as f64 * r {
        n += 1;
    }
    if format3 {
        while n < n_rb_cfg && !is_235(n) {
            n += 1;
        }
    }
    n
}

pub fn is_235(mut n: usize) -> bool {
    if n == 0 {
        return false;
    }
    for p in [2, 3, 5] {
        while n % p == 0 {
            n /= p;
        }
    }
    n == 1
}

/// `ceil(log2(K + 1))` SR bits for `K` SR configurations (TS 38.213 9.2.5.1).
pub fn sr_bits(k_sr: usize) -> usize {
    let mut b = 0;
    while (1usize << b) < k_sr + 1 {
        b += 1;
    }
    b
}

/// SR bit value for a positive SR of configuration index `i` (0-based, ascending resource id);
/// `None` (negative SR) is all zeros.
pub fn sr_value(k_sr: usize, positive: Option<usize>) -> Vec<u8> {
    let nb = sr_bits(k_sr);
    let v = positive.map_or(0, |i| i + 1);
    (0..nb).map(|j| ((v >> (nb - 1 - j)) & 1) as u8).collect()
}

/// UCI bit sequence of TS 38.212 6.3.1.1.3 (no two-part CSI): HARQ-ACK, SR, CSI.
pub fn uci_sequence(harq: &[u8], sr: &[u8], csi: &[u8]) -> Vec<u8> {
    let mut a = harq.to_vec();
    a.extend_from_slice(sr);
    a.extend_from_slice(csi);
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::pdsch_link::Rng;

    #[test]
    fn crc_lengths_and_zero_remainder() {
        let bits: Vec<u8> = (0..30).map(|i| ((i * 7 + 3) % 5 < 2) as u8).collect();
        for (p, l) in [(crc6(&bits), 6), (crc11(&bits), 11)] {
            assert_eq!(p.len(), l);
            let mut all = bits.clone();
            all.extend(&p);
            let rem = if l == 6 { crc6(&all) } else { crc11(&all) };
            assert!(rem.iter().all(|&b| b == 0), "systematic form: codeword divisible by g(D)");
        }
    }

    #[test]
    fn small_block_tables() {
        use Tag::*;
        assert_eq!(small_block_encode(&[1], 1), vec![Bit(1)]);
        assert_eq!(small_block_encode(&[1], 2), vec![Bit(1), Y]);
        assert_eq!(small_block_encode(&[0], 4), vec![Bit(0), Y, X, X]);
        assert_eq!(small_block_encode(&[1, 0], 2), vec![Bit(1), Bit(0), Bit(1), Bit(1), Bit(0), Bit(1)]);
        assert_eq!(
            small_block_encode(&[1, 1], 4),
            vec![Bit(1), Bit(1), X, X, Bit(0), Bit(1), X, X, Bit(1), Bit(0), X, X]
        );
    }

    #[test]
    fn small_block_roundtrip_all_sizes_noiseless() {
        for k in 1..=11usize {
            for h in [0u32, 1, (1 << k) - 1, 0x2aa & ((1 << k) - 1)] {
                let a: Vec<u8> = (0..k).map(|i| ((h >> i) & 1) as u8).collect();
                let qm = 2;
                let e = 48;
                let tags = encode_uci(&a, e, qm);
                let c = polar_free_scrambler(e);
                let bits = scramble(&tags, &c);
                let llr: Vec<f64> = bits.iter().map(|&b| if b == 0 { 4.0 } else { -4.0 }).collect();
                assert_eq!(decode_uci(k, &llr, Some(&c), qm, 8), UciDecode::Ok(a));
            }
        }
    }

    fn polar_free_scrambler(n: usize) -> Vec<u8> {
        crate::phy::pucch::seq::c_bits(0x1234, n)
    }

    #[test]
    fn polar_roundtrip_noiseless_all_regimes() {
        let mut rng = Rng::new(7);
        for &(a, e) in &[(12usize, 64usize), (19, 96), (20, 128), (40, 192), (100, 400), (200, 1024), (500, 2300), (1000, 2200)] {
            let bits: Vec<u8> = (0..a).map(|_| (rng.next_u64() >> 63) as u8).collect();
            let tags = encode_uci(&bits, e, 2);
            let llr: Vec<f64> = tags
                .iter()
                .map(|t| if let Tag::Bit(b) = t { if *b == 0 { 6.0 } else { -6.0 } } else { 0.0 })
                .collect();
            assert_eq!(decode_uci(a, &llr, None, 2, 8), UciDecode::Ok(bits), "A={a} E={e}");
        }
    }

    const VECTORS: &str = include_str!("../../../../tools/ref/phy_vectors/uci.txt");

    fn tags_of(s: &str) -> Vec<Tag> {
        s.chars()
            .map(|c| match c {
                'x' => Tag::X,
                'y' => Tag::Y,
                '0' => Tag::Bit(0),
                _ => Tag::Bit(1),
            })
            .collect()
    }

    /// 38 vectors of `tools/ref/uci_ref.py` (independent, spec-text based): coded bits with
    /// placeholders and the scrambled bits must be identical.
    #[test]
    fn uci_coding_matches_independent_python_reference() {
        let mut n = 0;
        for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
            let f: crate::maps::HashMap<&str, &str> =
                line.split(' ').filter_map(|kv| kv.split_once('=')).collect();
            let a: Vec<u8> = f["A"].bytes().map(|b| b - b'0').collect();
            let e: usize = f["E"].parse().unwrap();
            let qm: usize = f["qm"].parse().unwrap();
            let c_init: u32 = f["c_init"].parse().unwrap();
            let g = encode_uci(&a, e, qm);
            assert_eq!(g, tags_of(f["g"]), "A={} E={e} qm={qm}", a.len());
            let s = scramble(&g, &crate::phy::pucch::seq::c_bits(c_init, e));
            let want: Vec<u8> = f["s"].bytes().map(|b| b - b'0').collect();
            assert_eq!(s, want);
            n += 1;
        }
        assert!(n >= 30);
    }

    #[test]
    fn polar_decodes_in_noise() {
        // A = 22 (CRC11, K = 33), E = 192 (code rate 0.17): decodes at Es/N0 = -1 dB on QPSK AWGN.
        let mut rng = Rng::new(11);
        let (a, e) = (22usize, 192usize);
        let nv = 10f64.powf(0.1);
        let mut errs = 0;
        let n = 60;
        for _ in 0..n {
            let bits: Vec<u8> = (0..a).map(|_| (rng.next_u64() >> 63) as u8).collect();
            let tags = encode_uci(&bits, e, 2);
            let llr: Vec<f64> = tags
                .iter()
                .map(|t| {
                    let b = if let Tag::Bit(b) = t { *b } else { 0 };
                    // QPSK bit: amplitude 1/sqrt2 per dimension, noise var nv/2 per dimension
                    let x = (1.0 - 2.0 * b as f64) / 2f64.sqrt() + (nv / 2.0).sqrt() * rng.gauss();
                    2.0 * 2f64.sqrt() * x / nv
                })
                .collect();
            if decode_uci(a, &llr, None, 2, 8) != UciDecode::Ok(bits) {
                errs += 1;
            }
        }
        assert!(errs <= 3, "{errs}/{n}");
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
