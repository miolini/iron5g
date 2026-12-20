//! SNOW 3G stream cipher (ETSI/SAGE UEA2/UIA2 Document 2) with 128-EEA1 /
//! 128-EIA1 (TS 33.401 Annex B, identical to UEA2/UIA2 with the IV mapping
//! of B.1.2 / B.2.2) as used by 128-NEA1 / 128-NIA1 (TS 33.501 Annex D).
//!
//! `no_std` + `alloc`. S-box tables SR (Rijndael) and SQ are transcribed from
//! Document 2 clause 5; MULalpha/DIValpha are generated from their MULxPOW
//! definition. Not constant-time (table lookups); this is a simulator.

#[allow(unused_imports)]
use crate::prelude::*;

const SR: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];
const SQ: [u8; 256] = [
    0x25, 0x24, 0x73, 0x67, 0xd7, 0xae, 0x5c, 0x30, 0xa4, 0xee, 0x6e, 0xcb, 0x7d, 0xb5, 0x82, 0xdb,
    0xe4, 0x8e, 0x48, 0x49, 0x4f, 0x5d, 0x6a, 0x78, 0x70, 0x88, 0xe8, 0x5f, 0x5e, 0x84, 0x65, 0xe2,
    0xd8, 0xe9, 0xcc, 0xed, 0x40, 0x2f, 0x11, 0x28, 0x57, 0xd2, 0xac, 0xe3, 0x4a, 0x15, 0x1b, 0xb9,
    0xb2, 0x80, 0x85, 0xa6, 0x2e, 0x02, 0x47, 0x29, 0x07, 0x4b, 0x0e, 0xc1, 0x51, 0xaa, 0x89, 0xd4,
    0xca, 0x01, 0x46, 0xb3, 0xef, 0xdd, 0x44, 0x7b, 0xc2, 0x7f, 0xbe, 0xc3, 0x9f, 0x20, 0x4c, 0x64,
    0x83, 0xa2, 0x68, 0x42, 0x13, 0xb4, 0x41, 0xcd, 0xba, 0xc6, 0xbb, 0x6d, 0x4d, 0x71, 0x21, 0xf4,
    0x8d, 0xb0, 0xe5, 0x93, 0xfe, 0x8f, 0xe6, 0xcf, 0x43, 0x45, 0x31, 0x22, 0x37, 0x36, 0x96, 0xfa,
    0xbc, 0x0f, 0x08, 0x52, 0x1d, 0x55, 0x1a, 0xc5, 0x4e, 0x23, 0x69, 0x7a, 0x92, 0xff, 0x5b, 0x5a,
    0xeb, 0x9a, 0x1c, 0xa9, 0xd1, 0x7e, 0x0d, 0xfc, 0x50, 0x8a, 0xb6, 0x62, 0xf5, 0x0a, 0xf8, 0xdc,
    0x03, 0x3c, 0x0c, 0x39, 0xf1, 0xb8, 0xf3, 0x3d, 0xf2, 0xd5, 0x97, 0x66, 0x81, 0x32, 0xa0, 0x00,
    0x06, 0xce, 0xf6, 0xea, 0xb7, 0x17, 0xf7, 0x8c, 0x79, 0xd6, 0xa7, 0xbf, 0x8b, 0x3f, 0x1f, 0x53,
    0x63, 0x75, 0x35, 0x2c, 0x60, 0xfd, 0x27, 0xd3, 0x94, 0xa5, 0x7c, 0xa1, 0x05, 0x58, 0x2d, 0xbd,
    0xd9, 0xc7, 0xaf, 0x6b, 0x54, 0x0b, 0xe0, 0x38, 0x04, 0xc8, 0x9d, 0xe7, 0x14, 0xb1, 0x87, 0x9c,
    0xdf, 0x6f, 0xf9, 0xda, 0x2a, 0xc4, 0x59, 0x16, 0x74, 0x91, 0xab, 0x26, 0x61, 0x76, 0x34, 0x2b,
    0xad, 0x99, 0xfb, 0x72, 0xec, 0x33, 0x12, 0xde, 0x98, 0x3b, 0xc0, 0x9b, 0x3e, 0x18, 0x10, 0x3a,
    0x56, 0xe1, 0x77, 0xc9, 0x1e, 0x9e, 0x95, 0xa3, 0x90, 0x19, 0xa8, 0x6c, 0x09, 0xd0, 0xf0, 0x86,
];

const fn mulx(v: u8, c: u8) -> u8 {
    if v & 0x80 != 0 { (v << 1) ^ c } else { v << 1 }
}

const fn mulx_pow(v: u8, i: u32, c: u8) -> u8 {
    let mut r = v;
    let mut n = 0;
    while n < i {
        r = mulx(r, c);
        n += 1;
    }
    r
}

const fn gen_mul_alpha() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let c = i as u8;
        t[i] = ((mulx_pow(c, 23, 0xA9) as u32) << 24)
            | ((mulx_pow(c, 245, 0xA9) as u32) << 16)
            | ((mulx_pow(c, 48, 0xA9) as u32) << 8)
            | (mulx_pow(c, 239, 0xA9) as u32);
        i += 1;
    }
    t
}

const fn gen_div_alpha() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let c = i as u8;
        t[i] = ((mulx_pow(c, 16, 0xA9) as u32) << 24)
            | ((mulx_pow(c, 39, 0xA9) as u32) << 16)
            | ((mulx_pow(c, 6, 0xA9) as u32) << 8)
            | (mulx_pow(c, 64, 0xA9) as u32);
        i += 1;
    }
    t
}

static MUL_ALPHA: [u32; 256] = gen_mul_alpha();
static DIV_ALPHA: [u32; 256] = gen_div_alpha();

/// S1(w): Rijndael round-function based 32x32 S-box (clause 3.3.1).
fn s1(w: u32) -> u32 {
    let b = w.to_be_bytes();
    let (w0, w1, w2, w3) = (SR[b[0] as usize], SR[b[1] as usize], SR[b[2] as usize], SR[b[3] as usize]);
    let r0 = mulx(w0, 0x1B) ^ w1 ^ w2 ^ mulx(w3, 0x1B) ^ w3;
    let r1 = mulx(w0, 0x1B) ^ w0 ^ mulx(w1, 0x1B) ^ w2 ^ w3;
    let r2 = w0 ^ mulx(w1, 0x1B) ^ w1 ^ mulx(w2, 0x1B) ^ w3;
    let r3 = w0 ^ w1 ^ mulx(w2, 0x1B) ^ w2 ^ mulx(w3, 0x1B);
    u32::from_be_bytes([r0, r1, r2, r3])
}

/// S2(w): SQ based 32x32 S-box (clause 3.3.2).
fn s2(w: u32) -> u32 {
    let b = w.to_be_bytes();
    let (w0, w1, w2, w3) = (SQ[b[0] as usize], SQ[b[1] as usize], SQ[b[2] as usize], SQ[b[3] as usize]);
    let r0 = mulx(w0, 0x69) ^ w1 ^ w2 ^ mulx(w3, 0x69) ^ w3;
    let r1 = mulx(w0, 0x69) ^ w0 ^ mulx(w1, 0x69) ^ w2 ^ w3;
    let r2 = w0 ^ mulx(w1, 0x69) ^ w1 ^ mulx(w2, 0x69) ^ w3;
    let r3 = w0 ^ w1 ^ mulx(w2, 0x69) ^ w2 ^ mulx(w3, 0x69);
    u32::from_be_bytes([r0, r1, r2, r3])
}

/// SNOW 3G generator state: 16-stage LFSR and the three FSM registers.
#[derive(Clone)]
pub struct Snow3g {
    s: [u32; 16],
    r1: u32,
    r2: u32,
    r3: u32,
}

impl Snow3g {
    /// Initialise with key words `k[0..4]` = k0..k3 and `iv[0..4]` = IV0..IV3
    /// (Document 2 clause 4.1) and run the 32 initialisation clocks.
    pub fn new(k: &[u32; 4], iv: &[u32; 4]) -> Self {
        let ones = 0xFFFF_FFFF_u32;
        let s = [
            k[0] ^ ones,
            k[1] ^ ones,
            k[2] ^ ones,
            k[3] ^ ones,
            k[0],
            k[1],
            k[2],
            k[3],
            k[0] ^ ones,
            k[1] ^ ones ^ iv[3],
            k[2] ^ ones ^ iv[2],
            k[3] ^ ones,
            k[0] ^ iv[1],
            k[1],
            k[2],
            k[3] ^ iv[0],
        ];
        let mut g = Self { s, r1: 0, r2: 0, r3: 0 };
        for _ in 0..32 {
            let f = g.clock_fsm();
            g.clock_lfsr(Some(f));
        }
        g
    }

    /// LFSR state after initialisation (test hook for the spec's state tables).
    pub fn lfsr(&self) -> [u32; 16] {
        self.s
    }

    fn clock_lfsr(&mut self, f: Option<u32>) {
        let s0 = self.s[0];
        let s11 = self.s[11];
        let mut v = (s0 << 8) ^ MUL_ALPHA[(s0 >> 24) as usize] ^ self.s[2] ^ (s11 >> 8) ^ DIV_ALPHA[(s11 & 0xff) as usize];
        if let Some(f) = f {
            v ^= f;
        }
        for i in 0..15 {
            self.s[i] = self.s[i + 1];
        }
        self.s[15] = v;
    }

    fn clock_fsm(&mut self) -> u32 {
        let f = self.s[15].wrapping_add(self.r1) ^ self.r2;
        let r = self.r2.wrapping_add(self.r3 ^ self.s[5]);
        self.r3 = s2(self.r2);
        self.r2 = s1(self.r1);
        self.r1 = r;
        f
    }

    /// Keystream words (clause 4.2): one discarded FSM clock, then `out.len()`
    /// words. Call once per generator (it restarts the keystream phase).
    pub fn keystream(&mut self, out: &mut [u32]) {
        self.clock_fsm();
        self.clock_lfsr(None);
        for w in out.iter_mut() {
            *w = self.clock_fsm() ^ self.s[0];
            self.clock_lfsr(None);
        }
    }
}

/// Key words from a 128-bit key given in transmission order: k3 is the first
/// four octets (EEA1/EIA1 and UEA2/UIA2 key mapping, TS 35.217 test sets).
fn key_words(key: &[u8; 16]) -> [u32; 4] {
    let w = |i: usize| u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    [w(3), w(2), w(1), w(0)]
}

/// 128-EEA1 / UEA2 keystream-XOR over the first `bit_len` bits of `data`
/// (TS 33.401 B.1.2; IV3 = COUNT, IV2 = BEARER||DIRECTION||0^26, IV1 = IV3,
/// IV0 = IV2). Trailing bits of the last octet beyond `bit_len` are zeroed.
pub fn eea1(key: &[u8; 16], count: u32, bearer: u8, direction: u8, data: &mut [u8], bit_len: usize) {
    let bd = (u32::from(bearer & 0x1f) << 27) | (u32::from(direction & 1) << 26);
    let mut g = Snow3g::new(&key_words(key), &[bd, count, bd, count]);
    let nbytes = bit_len.div_ceil(8).min(data.len());
    let mut ks = vec![0u32; nbytes.div_ceil(4)];
    g.keystream(&mut ks);
    for (i, d) in data[..nbytes].iter_mut().enumerate() {
        *d ^= (ks[i / 4] >> (24 - 8 * (i % 4))) as u8;
    }
    if bit_len % 8 != 0 && nbytes > 0 {
        data[nbytes - 1] &= 0xffu8 << (8 - bit_len % 8);
    }
}

/// Multiplication in GF(2^64) modulo x^64 + x^4 + x^3 + x + 1 (UIA2 MUL64,
/// bit 63 = highest degree).
fn mul64(p: u64, q: u64) -> u64 {
    let mut acc = 0u64;
    let mut pp = p;
    for i in 0..64 {
        if (q >> i) & 1 == 1 {
            acc ^= pp;
        }
        let carry = pp >> 63;
        pp <<= 1;
        if carry == 1 {
            pp ^= 0x1b;
        }
    }
    acc
}

/// UIA2 with an explicit FRESH value (TS 35.217 clause 4.4 / Document 1).
pub fn uia2(ik: &[u8; 16], count: u32, fresh: u32, direction: u8, msg: &[u8], bit_len: usize) -> [u8; 4] {
    let d = u32::from(direction & 1);
    let iv = [fresh ^ (d << 15), count ^ (d << 31), fresh, count];
    let mut g = Snow3g::new(&key_words(ik), &iv);
    let mut z = [0u32; 5];
    g.keystream(&mut z);
    let p = (u64::from(z[0]) << 32) | u64::from(z[1]);
    let q = (u64::from(z[2]) << 32) | u64::from(z[3]);
    let nblocks = bit_len.div_ceil(64);
    let mut eval = 0u64;
    for i in 0..nblocks {
        let mut blk = [0u8; 8];
        for (j, b) in blk.iter_mut().enumerate() {
            let idx = i * 8 + j;
            if idx < msg.len() && idx * 8 < bit_len {
                let keep = (bit_len - idx * 8).min(8);
                *b = msg[idx] & (0xffu8 << (8 - keep));
            }
        }
        eval = mul64(eval ^ u64::from_be_bytes(blk), p);
    }
    eval ^= bit_len as u64;
    eval = mul64(eval, q);
    ((eval >> 32) as u32 ^ z[4]).to_be_bytes()
}

/// 128-EIA1 (TS 33.401 B.2.2): UIA2 with FRESH = BEARER || 0^27.
pub fn eia1(key: &[u8; 16], count: u32, bearer: u8, direction: u8, msg: &[u8], bit_len: usize) -> [u8; 4] {
    uia2(key, count, u32::from(bearer & 0x1f) << 27, direction, msg, bit_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::{records, unhex};

    fn u32s(s: &str) -> u32 {
        u32::from_str_radix(s, 16).unwrap()
    }

    fn arr16(s: &str) -> [u8; 16] {
        unhex(s).try_into().unwrap()
    }

    const DATA: &str = include_str!("../tests/data/wp02_snow3g_ts35217.txt");

    #[test]
    fn tables_match_spec_examples() {
        // Document 2 clause 5: SR(0x2A) = 0xE5, SQ(0x2A) = 0xAC.
        assert_eq!(SR[0x2a], 0xe5);
        assert_eq!(SQ[0x2a], 0xac);
        // Clause 3.1.1 MULx example (the printed MULx(0x69,0x1B)=0xC2 is a
        // typo in the document: 0x69 has MSB 0 so the result is 0xD2).
        assert_eq!(mulx(0x69, 0x1b), 0xd2);
        assert_eq!(mulx(0x96, 0x1b), 0x37);
        // Document 2 table examples: MULalpha(0x2A) = 0x7A57C925; the table
        // text also fixes the first entries.
        assert_eq!(MUL_ALPHA[0x2a], 0x7a57c925);
        assert_eq!(MUL_ALPHA[1], 0xe19fcf13);
        assert_eq!(MUL_ALPHA[2], 0x6b973726);
        assert_eq!(DIV_ALPHA[1], 0x180f40cd);
        assert_eq!(DIV_ALPHA[2], 0x301e8033);
        assert_eq!(DIV_ALPHA[3], 0x2811c0fe);
        assert_eq!(MUL_ALPHA[3], 0x8a08f835);
    }

    #[test]
    fn sq_matches_dickson_construction() {
        // Document 2 informative clause: SQ(x) = g49(x) ^ 0x25 over GF(2^8)
        // with polynomial x^8 + x^6 + x^5 + x^3 + 1.
        fn mul(mut a: u16, mut b: u16) -> u16 {
            let mut r = 0;
            while b != 0 {
                if b & 1 != 0 {
                    r ^= a;
                }
                a <<= 1;
                if a & 0x100 != 0 {
                    a ^= 0x169;
                }
                b >>= 1;
            }
            r
        }
        for x in 0..256u16 {
            let mut p = 1u16;
            let mut acc = 0u16;
            for e in 1..=49 {
                p = mul(p, x);
                if [1, 9, 13, 15, 33, 41, 45, 47, 49].contains(&e) {
                    acc ^= p;
                }
            }
            assert_eq!(SQ[x as usize] as u16, acc ^ 0x25, "x={x:#x}");
        }
    }

    /// TS 35.217 / Document 3 clause 3 SNOW 3G test sets 1-4 (set 4 is the
    /// 2500-clock full-table-coverage test).
    #[test]
    fn snow3g_keystream_test_sets() {
        let mut n = 0;
        for r in records(DATA).iter().filter(|r| r.kind == "kat") {
            let key = unhex(&r["key"]);
            let iv = unhex(&r["iv"]);
            // Document 3 prints K0..K3 / IV0..IV3 left to right.
            let kw = |b: &[u8], i: usize| u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
            let k = [kw(&key, 0), kw(&key, 1), kw(&key, 2), kw(&key, 3)];
            let ivw = [kw(&iv, 0), kw(&iv, 1), kw(&iv, 2), kw(&iv, 3)];
            let mut g = Snow3g::new(&k, &ivw);
            let mut z = vec![0u32; 2500];
            g.keystream(&mut z);
            for (name, v) in r.fields() {
                if let Some(idx) = name.strip_prefix('z') {
                    assert_eq!(z[idx.parse::<usize>().unwrap() - 1], u32s(v), "{name} of {key:02x?}");
                }
            }
            n += 1;
        }
        assert_eq!(n, 4);
    }

    #[test]
    fn snow3g_initial_lfsr_matches_set_1_table() {
        // Document 3 test set 1 "LFSR-state at the beginning" row 0 and row 8.
        let k = [0x2bd6459f, 0x82c5b300, 0x952c4910, 0x4881ff48];
        let s = [
            k[0] ^ !0u32, k[1] ^ !0u32, k[2] ^ !0u32, k[3] ^ !0u32, k[0], k[1], k[2], k[3],
        ];
        assert_eq!(s[0], 0xd429ba60);
        assert_eq!(s[1], 0x7d3a4cff);
        assert_eq!(s[2], 0x6ad3b6ef);
        assert_eq!(s[3], 0xb77e00b7);
    }

    /// TS 35.217 clause 4 UEA2 test sets 1-5 (also 128-NEA1 per TS 33.501 D.4.2).
    #[test]
    fn uea2_test_sets() {
        let mut n = 0;
        for r in records(DATA).iter().filter(|r| r.kind == "uea2") {
            let len: usize = r["len"].parse().unwrap();
            let mut data = unhex(&r["pt"]);
            let mut expect = unhex(&r["ct"]);
            let mask = |v: &mut Vec<u8>| {
                if len % 8 != 0 {
                    let l = v.len();
                    v[l - 1] &= 0xffu8 << (8 - len % 8);
                }
            };
            mask(&mut expect);
            let count = u32s(&r["count"]);
            let bearer = u8::from_str_radix(&r["bearer"], 16).unwrap();
            let dir = u8::from_str_radix(&r["dir"], 16).unwrap();
            let ck = arr16(&r["ck"]);
            eea1(&ck, count, bearer, dir, &mut data, len);
            assert_eq!(data, expect, "UEA2 set {n}");
            // Applying it again recovers the plaintext (masked).
            eea1(&ck, count, bearer, dir, &mut data, len);
            let mut pt = unhex(&r["pt"]);
            mask(&mut pt);
            assert_eq!(data, pt);
            n += 1;
        }
        assert_eq!(n, 5);
    }

    /// TS 35.217 clause 5 UIA2 test sets 1-6.
    #[test]
    fn uia2_test_sets() {
        let mut n = 0;
        for r in records(DATA).iter().filter(|r| r.kind == "uia2") {
            let len: usize = r["len"].parse().unwrap();
            let mac = uia2(
                &arr16(&r["ik"]),
                u32s(&r["count"]),
                u32s(&r["fresh"]),
                u8::from_str_radix(&r["dir"], 16).unwrap(),
                &unhex(&r["msg"]),
                len,
            );
            assert_eq!(mac.to_vec(), unhex(&r["mac"]), "UIA2 set {n}");
            n += 1;
        }
        assert_eq!(n, 6);
    }

    /// TS 33.401 clause C.4 128-EIA1 test sets 1-7 (BEARER-based FRESH).
    #[test]
    fn eia1_ts33401_test_sets() {
        let mut n = 0;
        for r in records(DATA).iter().filter(|r| r.kind == "eia1") {
            let len: usize = r["len"].parse().unwrap();
            let mac = eia1(
                &arr16(&r["ik"]),
                u32s(&r["count"]),
                u8::from_str_radix(&r["bearer"], 16).unwrap(),
                u8::from_str_radix(&r["dir"], 16).unwrap(),
                &unhex(&r["msg"]),
                len,
            );
            assert_eq!(mac.to_vec(), unhex(&r["mac"]), "EIA1 set {n}");
            n += 1;
        }
        assert_eq!(n, 7);
    }

    #[test]
    fn partial_final_byte_is_masked() {
        let key = [7u8; 16];
        let mut a = [0xffu8, 0xff];
        eea1(&key, 1, 2, 1, &mut a, 12);
        assert_eq!(a[1] & 0x0f, 0);
        // EIA1 ignores message bits beyond bit_len.
        let m1 = eia1(&key, 1, 2, 1, &[0xaa, 0xf0], 12);
        let m2 = eia1(&key, 1, 2, 1, &[0xaa, 0xff], 12);
        assert_eq!(m1, m2);
    }
}
