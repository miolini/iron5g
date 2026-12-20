//! AES-128 (FIPS-197) and the 3GPP MILENAGE authentication functions
//! f1, f1*, f2, f3, f4, f5, f5* (TS 35.206 §4), used by 5G-AKA
//! (TS 33.501 §6.1.3.2) to compute MAC-A, XRES/RES, CK, IK, and AK.
//!
//! From scratch, no dependencies. The S-box is derived from the GF(2^8)
//! inverse and affine transform rather than typed in. This is a reference
//! implementation for the simulator: it is not constant time.

#[allow(unused_imports)]
use crate::prelude::*;

const fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

/// The S-box is computed at compile time (it used to be recomputed on every key expansion).
const SBOX: [u8; 256] = {
    let mut s = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        // Multiplicative inverse by exponentiation: x^254.
        let x = i as u8;
        let mut inv = 1u8;
        let mut base = x;
        let mut e = 254u32;
        while e != 0 {
            if e & 1 != 0 {
                inv = gmul(inv, base);
            }
            base = gmul(base, base);
            e >>= 1;
        }
        if x == 0 {
            inv = 0;
        }
        let b = inv;
        s[i] = b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63;
        i += 1;
    }
    s
};

fn sbox() -> [u8; 256] {
    SBOX
}

/// AES-128 block encryption with an expanded key schedule.
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
#[derive(Clone)]
pub struct Aes128 {
    round_keys: [[u8; 16]; 11],
    sbox: [u8; 256],
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Self {
        let sbox = sbox();
        let mut w = [[0u8; 4]; 44];
        for i in 0..4 {
            w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        let mut rcon = 1u8;
        for i in 4..44 {
            let mut t = w[i - 1];
            if i % 4 == 0 {
                t = [sbox[t[1] as usize] ^ rcon, sbox[t[2] as usize], sbox[t[3] as usize], sbox[t[0] as usize]];
                rcon = xtime(rcon);
            }
            for j in 0..4 {
                w[i][j] = w[i - 4][j] ^ t[j];
            }
        }
        let mut round_keys = [[0u8; 16]; 11];
        for (r, rk) in round_keys.iter_mut().enumerate() {
            for c in 0..4 {
                rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
        }
        Self { round_keys, sbox }
    }

    /// Same as `new`, but with the expanded schedule memoized per key (bearer key contexts such as PDCP
    /// NEA2/NIA2 re-use one key for every PDU). Pure function of `key`, so behaviour is unchanged; with
    /// `std` a small per-thread direct-mapped cache is used, without `std` (firmware) this is `new`.
    pub fn for_key(key: &[u8; 16]) -> Self {
        #[cfg(feature = "std")]
        {
            use std::cell::RefCell;
            thread_local! {
                static CACHE: RefCell<[Option<([u8; 16], Aes128)>; 16]> = const { RefCell::new([const { None }; 16]) };
            }
            let idx = key.iter().fold(0usize, |h, b| h.wrapping_mul(31).wrapping_add(*b as usize)) & 15;
            return CACHE.with(|c| {
                let mut c = c.borrow_mut();
                if let Some((k, a)) = &c[idx] {
                    if k == key {
                        return a.clone();
                    }
                }
                let a = Self::new(key);
                c[idx] = Some((*key, a.clone()));
                a
            });
        }
        #[cfg(not(feature = "std"))]
        Self::new(key)
    }

    pub fn encrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        xor_in(&mut s, &self.round_keys[0]);
        for round in 1..=10 {
            for b in s.iter_mut() {
                *b = self.sbox[*b as usize];
            }
            // ShiftRows: state is column-major (s[row + 4*col]).
            let t = s;
            for row in 1..4 {
                for col in 0..4 {
                    s[row + 4 * col] = t[row + 4 * ((col + row) % 4)];
                }
            }
            if round != 10 {
                for col in 0..4 {
                    let a = [s[4 * col], s[4 * col + 1], s[4 * col + 2], s[4 * col + 3]];
                    s[4 * col] = xtime(a[0]) ^ (xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3];
                    s[4 * col + 1] = a[0] ^ xtime(a[1]) ^ (xtime(a[2]) ^ a[2]) ^ a[3];
                    s[4 * col + 2] = a[0] ^ a[1] ^ xtime(a[2]) ^ (xtime(a[3]) ^ a[3]);
                    s[4 * col + 3] = (xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ xtime(a[3]);
                }
            }
            xor_in(&mut s, &self.round_keys[round]);
        }
        s
    }
}

fn xor_in(a: &mut [u8; 16], b: &[u8; 16]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

fn rot(x: &[u8; 16], r_bits: usize) -> [u8; 16] {
    // Cyclic rotation toward the most significant end by r bits (r % 8 == 0).
    let n = r_bits / 8;
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = x[(i + n) % 16];
    }
    out
}

/// MILENAGE outputs for one authentication vector.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct MilenageOutput {
    pub mac_a: [u8; 8],
    pub mac_s: [u8; 8],
    pub res: [u8; 8],
    pub ck: [u8; 16],
    pub ik: [u8; 16],
    pub ak: [u8; 6],
    pub ak_star: [u8; 6],
}

/// OPc = OP XOR E_K(OP) (TS 35.206 §4.1).
pub fn derive_opc(k: &[u8; 16], op: &[u8; 16]) -> [u8; 16] {
    let mut opc = Aes128::new(k).encrypt(op);
    xor_in(&mut opc, op);
    opc
}

/// Compute f1–f5* with the default constants c1..c5 and r1..r5 (§4.1).
pub fn milenage(k: &[u8; 16], opc: &[u8; 16], rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> MilenageOutput {
    let aes = Aes128::new(k);
    let mut x = *rand;
    xor_in(&mut x, opc);
    let temp = aes.encrypt(&x);

    // f1/f1*: IN1 = SQN || AMF || SQN || AMF.
    let mut in1 = [0u8; 16];
    in1[0..6].copy_from_slice(sqn);
    in1[6..8].copy_from_slice(amf);
    in1[8..14].copy_from_slice(sqn);
    in1[14..16].copy_from_slice(amf);
    let mut t = in1;
    xor_in(&mut t, opc);
    let mut t = rot(&t, 64); // r1 = 64
    xor_in(&mut t, &temp); // c1 = 0
    let mut out1 = aes.encrypt(&t);
    xor_in(&mut out1, opc);

    let out = |r: usize, c_last: u8| {
        let mut t = temp;
        xor_in(&mut t, opc);
        let mut t = rot(&t, r);
        t[15] ^= c_last;
        let mut o = aes.encrypt(&t);
        xor_in(&mut o, opc);
        o
    };
    let out2 = out(0, 1); // r2 = 0, c2 = ...01
    let out3 = out(32, 2); // r3 = 32, c3 = ...02
    let out4 = out(64, 4); // r4 = 64, c4 = ...04
    let out5 = out(96, 8); // r5 = 96, c5 = ...08

    MilenageOutput {
        mac_a: out1[0..8].try_into().unwrap(),
        mac_s: out1[8..16].try_into().unwrap(),
        res: out2[8..16].try_into().unwrap(),
        ck: out3,
        ik: out4,
        ak: out2[0..6].try_into().unwrap(),
        ak_star: out5[0..6].try_into().unwrap(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h<const N: usize>(s: &str) -> [u8; N] {
        let v: Vec<u8> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
        v.try_into().unwrap()
    }

    #[test]
    fn aes128_fips197_appendix_c1() {
        let aes = Aes128::new(&h("000102030405060708090a0b0c0d0e0f"));
        assert_eq!(aes.encrypt(&h("00112233445566778899aabbccddeeff")), h::<16>("69c4e0d86a7b0430d8cdb78070b4c55a"));
    }

    #[test]
    fn aes128_fips197_appendix_b() {
        let aes = Aes128::new(&h("2b7e151628aed2a6abf7158809cf4f3c"));
        assert_eq!(aes.encrypt(&h("3243f6a8885a308d313198a2e0370734")), h::<16>("3925841d02dc09fbdc118597196a0b32"));
    }

    /// TS 35.208 §4.3 Test Set 1.
    #[test]
    fn milenage_ts35208_test_set_1() {
        let k = h("465b5ce8b199b49faa5f0a2ee238a6bc");
        let op = h("cdc202d5123e20f62b6d676ac72cb318");
        let opc = derive_opc(&k, &op);
        assert_eq!(opc, h::<16>("cd63cb71954a9f4e48a5994e37a02baf"));
        let o = milenage(&k, &opc, &h("23553cbe9637a89d218ae64dae47bf35"), &h("ff9bb4d0b607"), &h("b9b9"));
        assert_eq!(o.mac_a, h::<8>("4a9ffac354dfafb3"));
        assert_eq!(o.mac_s, h::<8>("01cfaf9ec4e871e9"));
        assert_eq!(o.res, h::<8>("a54211d5e3ba50bf"));
        assert_eq!(o.ck, h::<16>("b40ba9a3c58b2a05bbf0d987b21bf8cb"));
        assert_eq!(o.ik, h::<16>("f769bcd751044604127672711c6d3441"));
        assert_eq!(o.ak, h::<6>("aa689c648370"));
        assert_eq!(o.ak_star, h::<6>("451e8beca43b"));
    }

    /// TS 35.208 clause 4.3: all 20 design-conformance test sets (OP -> OPc,
    /// f1, f1*, f2, f3, f4, f5, f5*). Sets 1 and 2 are identical in the spec.
    #[test]
    fn milenage_ts35208_all_test_sets() {
        use crate::crypto::testutil::{records, unhex};
        let recs = records(include_str!("../tests/data/wp02_milenage_ts35208.txt"));
        assert_eq!(recs.len(), 20);
        for r in &recs {
            let a = |k: &str| -> Vec<u8> { unhex(&r[k]) };
            let k: [u8; 16] = a("k").try_into().unwrap();
            let op: [u8; 16] = a("op").try_into().unwrap();
            let opc = derive_opc(&k, &op);
            assert_eq!(opc.to_vec(), a("opc"), "OPc set {}", r["set"]);
            let o = milenage(&k, &opc, &a("rand").try_into().unwrap(), &a("sqn").try_into().unwrap(), &a("amf").try_into().unwrap());
            assert_eq!(o.mac_a.to_vec(), a("f1"), "f1 set {}", r["set"]);
            assert_eq!(o.mac_s.to_vec(), a("f1s"), "f1* set {}", r["set"]);
            assert_eq!(o.res.to_vec(), a("f2"), "f2 set {}", r["set"]);
            assert_eq!(o.ck.to_vec(), a("f3"), "f3 set {}", r["set"]);
            assert_eq!(o.ik.to_vec(), a("f4"), "f4 set {}", r["set"]);
            assert_eq!(o.ak.to_vec(), a("f5"), "f5 set {}", r["set"]);
            assert_eq!(o.ak_star.to_vec(), a("f5s"), "f5* set {}", r["set"]);
        }
    }
}
