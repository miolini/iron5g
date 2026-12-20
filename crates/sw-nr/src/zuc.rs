//! ZUC stream cipher (ETSI/SAGE ZUC specification v1.6) with 128-EEA3 and
//! 128-EIA3 (3GPP TS 35.221/35.222), used as 128-NEA3 / 128-NIA3
//! (TS 33.501 Annex D). `no_std` + `alloc`; S-boxes S0/S1 and the constants D
//! are transcribed from the specification's C reference (Appendix A).
//! Not constant-time (table lookups); this is a simulator.

#[allow(unused_imports)]
use crate::prelude::*;

const S0: [u8; 256] = [
    0x3e, 0x72, 0x5b, 0x47, 0xca, 0xe0, 0x00, 0x33, 0x04, 0xd1, 0x54, 0x98, 0x09, 0xb9, 0x6d, 0xcb,
    0x7b, 0x1b, 0xf9, 0x32, 0xaf, 0x9d, 0x6a, 0xa5, 0xb8, 0x2d, 0xfc, 0x1d, 0x08, 0x53, 0x03, 0x90,
    0x4d, 0x4e, 0x84, 0x99, 0xe4, 0xce, 0xd9, 0x91, 0xdd, 0xb6, 0x85, 0x48, 0x8b, 0x29, 0x6e, 0xac,
    0xcd, 0xc1, 0xf8, 0x1e, 0x73, 0x43, 0x69, 0xc6, 0xb5, 0xbd, 0xfd, 0x39, 0x63, 0x20, 0xd4, 0x38,
    0x76, 0x7d, 0xb2, 0xa7, 0xcf, 0xed, 0x57, 0xc5, 0xf3, 0x2c, 0xbb, 0x14, 0x21, 0x06, 0x55, 0x9b,
    0xe3, 0xef, 0x5e, 0x31, 0x4f, 0x7f, 0x5a, 0xa4, 0x0d, 0x82, 0x51, 0x49, 0x5f, 0xba, 0x58, 0x1c,
    0x4a, 0x16, 0xd5, 0x17, 0xa8, 0x92, 0x24, 0x1f, 0x8c, 0xff, 0xd8, 0xae, 0x2e, 0x01, 0xd3, 0xad,
    0x3b, 0x4b, 0xda, 0x46, 0xeb, 0xc9, 0xde, 0x9a, 0x8f, 0x87, 0xd7, 0x3a, 0x80, 0x6f, 0x2f, 0xc8,
    0xb1, 0xb4, 0x37, 0xf7, 0x0a, 0x22, 0x13, 0x28, 0x7c, 0xcc, 0x3c, 0x89, 0xc7, 0xc3, 0x96, 0x56,
    0x07, 0xbf, 0x7e, 0xf0, 0x0b, 0x2b, 0x97, 0x52, 0x35, 0x41, 0x79, 0x61, 0xa6, 0x4c, 0x10, 0xfe,
    0xbc, 0x26, 0x95, 0x88, 0x8a, 0xb0, 0xa3, 0xfb, 0xc0, 0x18, 0x94, 0xf2, 0xe1, 0xe5, 0xe9, 0x5d,
    0xd0, 0xdc, 0x11, 0x66, 0x64, 0x5c, 0xec, 0x59, 0x42, 0x75, 0x12, 0xf5, 0x74, 0x9c, 0xaa, 0x23,
    0x0e, 0x86, 0xab, 0xbe, 0x2a, 0x02, 0xe7, 0x67, 0xe6, 0x44, 0xa2, 0x6c, 0xc2, 0x93, 0x9f, 0xf1,
    0xf6, 0xfa, 0x36, 0xd2, 0x50, 0x68, 0x9e, 0x62, 0x71, 0x15, 0x3d, 0xd6, 0x40, 0xc4, 0xe2, 0x0f,
    0x8e, 0x83, 0x77, 0x6b, 0x25, 0x05, 0x3f, 0x0c, 0x30, 0xea, 0x70, 0xb7, 0xa1, 0xe8, 0xa9, 0x65,
    0x8d, 0x27, 0x1a, 0xdb, 0x81, 0xb3, 0xa0, 0xf4, 0x45, 0x7a, 0x19, 0xdf, 0xee, 0x78, 0x34, 0x60,
];
const S1: [u8; 256] = [
    0x55, 0xc2, 0x63, 0x71, 0x3b, 0xc8, 0x47, 0x86, 0x9f, 0x3c, 0xda, 0x5b, 0x29, 0xaa, 0xfd, 0x77,
    0x8c, 0xc5, 0x94, 0x0c, 0xa6, 0x1a, 0x13, 0x00, 0xe3, 0xa8, 0x16, 0x72, 0x40, 0xf9, 0xf8, 0x42,
    0x44, 0x26, 0x68, 0x96, 0x81, 0xd9, 0x45, 0x3e, 0x10, 0x76, 0xc6, 0xa7, 0x8b, 0x39, 0x43, 0xe1,
    0x3a, 0xb5, 0x56, 0x2a, 0xc0, 0x6d, 0xb3, 0x05, 0x22, 0x66, 0xbf, 0xdc, 0x0b, 0xfa, 0x62, 0x48,
    0xdd, 0x20, 0x11, 0x06, 0x36, 0xc9, 0xc1, 0xcf, 0xf6, 0x27, 0x52, 0xbb, 0x69, 0xf5, 0xd4, 0x87,
    0x7f, 0x84, 0x4c, 0xd2, 0x9c, 0x57, 0xa4, 0xbc, 0x4f, 0x9a, 0xdf, 0xfe, 0xd6, 0x8d, 0x7a, 0xeb,
    0x2b, 0x53, 0xd8, 0x5c, 0xa1, 0x14, 0x17, 0xfb, 0x23, 0xd5, 0x7d, 0x30, 0x67, 0x73, 0x08, 0x09,
    0xee, 0xb7, 0x70, 0x3f, 0x61, 0xb2, 0x19, 0x8e, 0x4e, 0xe5, 0x4b, 0x93, 0x8f, 0x5d, 0xdb, 0xa9,
    0xad, 0xf1, 0xae, 0x2e, 0xcb, 0x0d, 0xfc, 0xf4, 0x2d, 0x46, 0x6e, 0x1d, 0x97, 0xe8, 0xd1, 0xe9,
    0x4d, 0x37, 0xa5, 0x75, 0x5e, 0x83, 0x9e, 0xab, 0x82, 0x9d, 0xb9, 0x1c, 0xe0, 0xcd, 0x49, 0x89,
    0x01, 0xb6, 0xbd, 0x58, 0x24, 0xa2, 0x5f, 0x38, 0x78, 0x99, 0x15, 0x90, 0x50, 0xb8, 0x95, 0xe4,
    0xd0, 0x91, 0xc7, 0xce, 0xed, 0x0f, 0xb4, 0x6f, 0xa0, 0xcc, 0xf0, 0x02, 0x4a, 0x79, 0xc3, 0xde,
    0xa3, 0xef, 0xea, 0x51, 0xe6, 0x6b, 0x18, 0xec, 0x1b, 0x2c, 0x80, 0xf7, 0x74, 0xe7, 0xff, 0x21,
    0x5a, 0x6a, 0x54, 0x1e, 0x41, 0x31, 0x92, 0x35, 0xc4, 0x33, 0x07, 0x0a, 0xba, 0x7e, 0x0e, 0x34,
    0x88, 0xb1, 0x98, 0x7c, 0xf3, 0x3d, 0x60, 0x6c, 0x7b, 0xca, 0xd3, 0x1f, 0x32, 0x65, 0x04, 0x28,
    0x64, 0xbe, 0x85, 0x9b, 0x2f, 0x59, 0x8a, 0xd7, 0xb0, 0x25, 0xac, 0xaf, 0x12, 0x03, 0xe2, 0xf2,
];

const EK_D: [u32; 16] = [
    0x44D7, 0x26BC, 0x626B, 0x135E, 0x5789, 0x35E2, 0x7135, 0x09AF, 0x4D78, 0x2F13, 0x6BC4, 0x1AF1, 0x5E26, 0x3C4D,
    0x789A, 0x47AC,
];

fn add_m(a: u32, b: u32) -> u32 {
    let c = a.wrapping_add(b);
    (c & 0x7FFF_FFFF).wrapping_add(c >> 31)
}

fn mul_pow2(x: u32, k: u32) -> u32 {
    ((x << k) | (x >> (31 - k))) & 0x7FFF_FFFF
}

fn l1(x: u32) -> u32 {
    x ^ x.rotate_left(2) ^ x.rotate_left(10) ^ x.rotate_left(18) ^ x.rotate_left(24)
}

fn l2(x: u32) -> u32 {
    x ^ x.rotate_left(8) ^ x.rotate_left(14) ^ x.rotate_left(22) ^ x.rotate_left(30)
}

fn sbox_word(x: u32) -> u32 {
    let b = x.to_be_bytes();
    u32::from_be_bytes([S0[b[0] as usize], S1[b[1] as usize], S0[b[2] as usize], S1[b[3] as usize]])
}

/// ZUC generator: 16 31-bit LFSR cells and the two 32-bit registers of F.
#[derive(Clone)]
pub struct Zuc {
    s: [u32; 16],
    r1: u32,
    r2: u32,
}

impl Zuc {
    /// Key/IV loading and the 32 initialisation rounds (spec clause 3.5).
    pub fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        let mut s = [0u32; 16];
        for i in 0..16 {
            s[i] = (u32::from(key[i]) << 23) | (EK_D[i] << 8) | u32::from(iv[i]);
        }
        let mut z = Self { s, r1: 0, r2: 0 };
        for _ in 0..32 {
            let x = z.bit_reorganization();
            let w = z.f(&x);
            z.lfsr(Some(w >> 1));
        }
        z
    }

    /// Internal state after initialisation: (LFSR cells, R1, R2), as printed
    /// by the specification's test data.
    pub fn state(&self) -> ([u32; 16], u32, u32) {
        (self.s, self.r1, self.r2)
    }

    fn lfsr(&mut self, u: Option<u32>) {
        let s = &self.s;
        let mut f = s[0];
        f = add_m(f, mul_pow2(s[0], 8));
        f = add_m(f, mul_pow2(s[4], 20));
        f = add_m(f, mul_pow2(s[10], 21));
        f = add_m(f, mul_pow2(s[13], 17));
        f = add_m(f, mul_pow2(s[15], 15));
        if let Some(u) = u {
            f = add_m(f, u);
        }
        for i in 0..15 {
            self.s[i] = self.s[i + 1];
        }
        self.s[15] = f;
    }

    fn bit_reorganization(&self) -> [u32; 4] {
        let s = &self.s;
        [
            ((s[15] & 0x7FFF_8000) << 1) | (s[14] & 0xFFFF),
            ((s[11] & 0xFFFF) << 16) | (s[9] >> 15),
            ((s[7] & 0xFFFF) << 16) | (s[5] >> 15),
            ((s[2] & 0xFFFF) << 16) | (s[0] >> 15),
        ]
    }

    fn f(&mut self, x: &[u32; 4]) -> u32 {
        let w = (x[0] ^ self.r1).wrapping_add(self.r2);
        let w1 = self.r1.wrapping_add(x[1]);
        let w2 = self.r2 ^ x[2];
        let u = l1((w1 << 16) | (w2 >> 16));
        let v = l2((w2 << 16) | (w1 >> 16));
        self.r1 = sbox_word(u);
        self.r2 = sbox_word(v);
        w
    }

    /// Keystream words (spec clause 3.6): one discarded round, then
    /// `out.len()` words Z = F(X) ^ X3.
    pub fn keystream(&mut self, out: &mut [u32]) {
        let x = self.bit_reorganization();
        self.f(&x);
        self.lfsr(None);
        for w in out.iter_mut() {
            let x = self.bit_reorganization();
            *w = self.f(&x) ^ x[3];
            self.lfsr(None);
        }
    }
}

/// 128-EEA3 keystream-XOR over the first `bit_len` bits (TS 33.401 / 35.221:
/// IV[0..4] = COUNT, IV[4] = BEARER<<3 | DIRECTION<<2, IV[5..8] = 0,
/// IV[8..16] = IV[0..8]). Bits of the last octet beyond `bit_len` are zeroed.
pub fn eea3(key: &[u8; 16], count: u32, bearer: u8, direction: u8, data: &mut [u8], bit_len: usize) {
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&count.to_be_bytes());
    iv[4] = ((bearer & 0x1f) << 3) | ((direction & 1) << 2);
    let (lo, hi) = iv.split_at_mut(8);
    hi.copy_from_slice(lo);
    let nbytes = bit_len.div_ceil(8).min(data.len());
    let mut ks = vec![0u32; nbytes.div_ceil(4)];
    Zuc::new(key, &iv).keystream(&mut ks);
    for (i, d) in data[..nbytes].iter_mut().enumerate() {
        *d ^= (ks[i / 4] >> (24 - 8 * (i % 4))) as u8;
    }
    if bit_len % 8 != 0 && nbytes > 0 {
        data[nbytes - 1] &= 0xffu8 << (8 - bit_len % 8);
    }
}

/// 128-EIA3 MAC-I (TS 35.221): IV as for EEA3 except IV[4] = BEARER<<3 and
/// IV[8] / IV[14] additionally XOR DIRECTION<<7.
pub fn eia3(key: &[u8; 16], count: u32, bearer: u8, direction: u8, msg: &[u8], bit_len: usize) -> [u8; 4] {
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&count.to_be_bytes());
    iv[4] = (bearer & 0x1f) << 3;
    let (lo, hi) = iv.split_at_mut(8);
    hi.copy_from_slice(lo);
    iv[8] ^= (direction & 1) << 7;
    iv[14] ^= (direction & 1) << 7;
    let words = bit_len.div_ceil(32) + 2;
    let mut z = vec![0u32; words];
    Zuc::new(key, &iv).keystream(&mut z);
    // 32-bit window of the keystream starting at bit `i`.
    let window = |i: usize| -> u32 {
        let (w, b) = (i / 32, (i % 32) as u32);
        if b == 0 {
            z[w]
        } else {
            (z[w] << b) | (z[w + 1] >> (32 - b))
        }
    };
    let mut t = 0u32;
    for i in 0..bit_len {
        if i / 8 < msg.len() && (msg[i / 8] >> (7 - i % 8)) & 1 == 1 {
            t ^= window(i);
        }
    }
    t ^= window(bit_len);
    (t ^ z[words - 1]).to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::{records, unhex};

    const DATA: &str = include_str!("../tests/data/wp02_zuc_ts35223.txt");

    fn arr16(s: &str) -> [u8; 16] {
        unhex(s).try_into().unwrap()
    }

    fn u32s(s: &str) -> u32 {
        u32::from_str_radix(s, 16).unwrap()
    }

    #[test]
    fn s_box_spec_examples() {
        // ZUC spec Example 7: S0(0x12) = 0xF9, S1(0x34) = 0xC0; S(0x12345678) = 0xF9C05A4E.
        assert_eq!(S0[0x12], 0xf9);
        assert_eq!(S1[0x34], 0xc0);
        assert_eq!(sbox_word(0x1234_5678), 0xf9c0_5a4e);
    }

    /// TS 35.223 clause 3 ZUC test sets 1-4 (set 4 also fixes z2000).
    #[test]
    fn zuc_keystream_test_sets() {
        let mut n = 0;
        for r in records(DATA).iter().filter(|r| r.kind == "zuc") {
            let mut z = Zuc::new(&arr16(&r["key"]), &arr16(&r["iv"]));
            let mut ks = vec![0u32; 2000];
            z.keystream(&mut ks);
            for (name, v) in r.fields() {
                if let Some(idx) = name.strip_prefix('z') {
                    assert_eq!(ks[idx.parse::<usize>().unwrap() - 1], u32s(v), "{name} set {n}");
                }
            }
            n += 1;
        }
        assert_eq!(n, 4);
    }

    /// TS 35.223 clause 4 128-EEA3 test sets 1-5.
    #[test]
    fn eea3_test_sets() {
        let mut n = 0;
        for r in records(DATA).iter().filter(|r| r.kind == "eea3") {
            let len: usize = r["len"].parse().unwrap();
            let mask = |v: &mut Vec<u8>| {
                if len % 8 != 0 {
                    let l = v.len();
                    v[l - 1] &= 0xffu8 << (8 - len % 8);
                }
            };
            let mut data = unhex(&r["pt"]);
            let mut expect = unhex(&r["ct"]);
            mask(&mut expect);
            let key = arr16(&r["key"]);
            let (count, bearer, dir) =
                (u32s(&r["count"]), u8::from_str_radix(&r["bearer"], 16).unwrap(), u8::from_str_radix(&r["dir"], 16).unwrap());
            eea3(&key, count, bearer, dir, &mut data, len);
            assert_eq!(data, expect, "EEA3 set {n}");
            eea3(&key, count, bearer, dir, &mut data, len);
            let mut pt = unhex(&r["pt"]);
            mask(&mut pt);
            assert_eq!(data, pt);
            n += 1;
        }
        assert_eq!(n, 5);
    }

    /// TS 35.223 clause 5 128-EIA3 test sets 1-5.
    #[test]
    fn eia3_test_sets() {
        let mut n = 0;
        for r in records(DATA).iter().filter(|r| r.kind == "eia3") {
            let mac = eia3(
                &arr16(&r["key"]),
                u32s(&r["count"]),
                u8::from_str_radix(&r["bearer"], 16).unwrap(),
                u8::from_str_radix(&r["dir"], 16).unwrap(),
                &unhex(&r["msg"]),
                r["len"].parse().unwrap(),
            );
            assert_eq!(mac.to_vec(), unhex(&r["mac"]), "EIA3 set {n}");
            n += 1;
        }
        assert_eq!(n, 5);
    }

    #[test]
    fn partial_final_byte_is_masked() {
        let key = [3u8; 16];
        let mut a = [0xffu8, 0xff];
        eea3(&key, 9, 4, 0, &mut a, 9);
        assert_eq!(a[1] & 0x7f, 0);
        assert_eq!(eia3(&key, 9, 4, 0, &[0xaa, 0x80], 9), eia3(&key, 9, 4, 0, &[0xaa, 0xff], 9));
    }
}
