//! TUAK authentication and key generation algorithm set (TS 35.231) over
//! Keccak-f[1600], an alternative to MILENAGE for the 3GPP functions f1,
//! f1*, f2, f3, f4, f5 and f5*. `no_std` + `alloc`.
//!
//! Bit mapping (TS 35.231 clause 5.2): every field is stored in the 1600-bit
//! Keccak state byte-reversed (the specification numbers a value MSB-first
//! but the permutation input little-endian), the padding is `1111` || `10*1`
//! at rate 1088, i.e. byte 96 = 0x1f and byte 135 = 0x80. Test data:
//! TS 35.233 clauses 5 and 6.

#[allow(unused_imports)]
use crate::prelude::*;

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const ROTC: [u32; 24] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const PILN: [usize; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

/// Keccak-f[1600] on a 200-byte state (lane i = little-endian bytes 8i..8i+8).
pub fn keccak_f1600(state: &mut [u8; 200]) {
    let mut a = [0u64; 25];
    for (i, lane) in a.iter_mut().enumerate() {
        *lane = u64::from_le_bytes(state[8 * i..8 * i + 8].try_into().unwrap());
    }
    for rc in RC {
        // theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // rho and pi
        let mut t = a[1];
        for i in 0..24 {
            let j = PILN[i];
            let tmp = a[j];
            a[j] = t.rotate_left(ROTC[i]);
            t = tmp;
        }
        // chi
        for y in 0..5 {
            let row = [a[5 * y], a[5 * y + 1], a[5 * y + 2], a[5 * y + 3], a[5 * y + 4]];
            for x in 0..5 {
                a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        // iota
        a[0] ^= rc;
    }
    for (i, lane) in a.iter().enumerate() {
        state[8 * i..8 * i + 8].copy_from_slice(&lane.to_le_bytes());
    }
}

/// Operator-chosen lengths (bits) and Keccak iteration count (TS 35.231 5.1, 7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TuakParams {
    pub k_bits: usize,
    pub mac_bits: usize,
    pub res_bits: usize,
    pub ck_bits: usize,
    pub ik_bits: usize,
    pub iterations: u32,
}

impl TuakParams {
    /// 3GPP-compatible choice (TS 35.231 7.2): K = 128, MAC = 64, RES = 64,
    /// CK = IK = 128, one permutation.
    pub const COMPATIBLE: TuakParams = TuakParams { k_bits: 128, mac_bits: 64, res_bits: 64, ck_bits: 128, ik_bits: 128, iterations: 1 };

    fn valid(&self) -> bool {
        matches!(self.k_bits, 128 | 256)
            && matches!(self.mac_bits, 64 | 128 | 256)
            && matches!(self.res_bits, 32 | 64 | 128 | 256)
            && matches!(self.ck_bits, 128 | 256)
            && matches!(self.ik_bits, 128 | 256)
            && self.iterations >= 1
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuakError {
    BadParams,
    BadKeyLength,
}

/// Outputs of f2, f3, f4 and f5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuakF2345 {
    pub res: Vec<u8>,
    pub ck: Vec<u8>,
    pub ik: Vec<u8>,
    pub ak: [u8; 6],
}

/// A TUAK instance bound to a configuration and a TOPc value.
#[derive(Debug, Clone)]
pub struct Tuak {
    params: TuakParams,
    topc: [u8; 32],
}

fn put_rev(buf: &mut [u8; 200], at: usize, v: &[u8]) {
    for (i, b) in v.iter().rev().enumerate() {
        buf[at + i] = *b;
    }
}

fn take_rev(out: &[u8; 200], at: usize, len: usize) -> Vec<u8> {
    out[at..at + len].iter().rev().copied().collect()
}

impl Tuak {
    /// Derive TOPc from TOP and K (TS 35.231 clause 6.1).
    pub fn new(params: TuakParams, top: &[u8; 32], k: &[u8]) -> Result<Self, TuakError> {
        if !params.valid() {
            return Err(TuakError::BadParams);
        }
        if k.len() * 8 != params.k_bits {
            return Err(TuakError::BadKeyLength);
        }
        let mut s = Self::base(&params, 0x00, k);
        put_rev(&mut s, 0, top);
        let out = Self::permute(&params, s);
        Ok(Self { params, topc: take_rev(&out, 0, 32).try_into().unwrap() })
    }

    /// Use a precomputed TOPc (recommended on a UICC, TS 35.231 clause 7.1).
    pub fn from_topc(params: TuakParams, topc: [u8; 32]) -> Result<Self, TuakError> {
        if !params.valid() {
            return Err(TuakError::BadParams);
        }
        Ok(Self { params, topc })
    }

    pub fn topc(&self) -> [u8; 32] {
        self.topc
    }

    fn kbit(params: &TuakParams) -> u8 {
        u8::from(params.k_bits == 256)
    }

    /// Common part of IN: INSTANCE, ALGONAME, K and the padding.
    fn base(params: &TuakParams, instance: u8, k: &[u8]) -> [u8; 200] {
        let mut s = [0u8; 200];
        s[32] = instance | Self::kbit(params);
        // ALGONAME = "TUAK1.0", stored byte-reversed.
        put_rev(&mut s, 33, b"TUAK1.0");
        put_rev(&mut s, 64, k);
        s[96] = 0x1f;
        s[135] = 0x80;
        s
    }

    fn permute(params: &TuakParams, mut s: [u8; 200]) -> [u8; 200] {
        for _ in 0..params.iterations {
            keccak_f1600(&mut s);
        }
        s
    }

    fn mac_code(bits: usize) -> u8 {
        match bits {
            64 => 0x08,
            128 => 0x10,
            _ => 0x20,
        }
    }

    fn res_code(bits: usize) -> u8 {
        match bits {
            32 => 0x00,
            64 => 0x08,
            128 => 0x10,
            _ => 0x20,
        }
    }

    fn f1_common(&self, instance: u8, k: &[u8], rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> Vec<u8> {
        let mut s = Self::base(&self.params, instance | Self::mac_code(self.params.mac_bits), k);
        put_rev(&mut s, 0, &self.topc);
        put_rev(&mut s, 40, rand);
        put_rev(&mut s, 56, amf);
        put_rev(&mut s, 58, sqn);
        let out = Self::permute(&self.params, s);
        take_rev(&out, 0, self.params.mac_bits / 8)
    }

    /// f1: MAC-A (clause 6.2).
    pub fn f1(&self, k: &[u8], rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> Vec<u8> {
        self.f1_common(0x00, k, rand, sqn, amf)
    }

    /// f1*: MAC-S (clause 6.3); `sqn` is SQNms.
    pub fn f1_star(&self, k: &[u8], rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> Vec<u8> {
        self.f1_common(0x80, k, rand, sqn, amf)
    }

    fn f2345_in(&self, instance: u8, k: &[u8], rand: &[u8; 16]) -> [u8; 200] {
        let mut s = Self::base(&self.params, instance, k);
        put_rev(&mut s, 0, &self.topc);
        put_rev(&mut s, 40, rand);
        s
    }

    /// f2, f3, f4 and f5 (clause 6.4).
    pub fn f2345(&self, k: &[u8], rand: &[u8; 16]) -> TuakF2345 {
        let p = &self.params;
        let instance = 0x40
            | Self::res_code(p.res_bits)
            | if p.ck_bits == 256 { 0x04 } else { 0 }
            | if p.ik_bits == 256 { 0x02 } else { 0 };
        let out = Self::permute(p, self.f2345_in(instance, k, rand));
        TuakF2345 {
            res: take_rev(&out, 0, p.res_bits / 8),
            ck: take_rev(&out, 32, p.ck_bits / 8),
            ik: take_rev(&out, 64, p.ik_bits / 8),
            ak: take_rev(&out, 96, 6).try_into().unwrap(),
        }
    }

    /// f5*: resynchronisation anonymity key (clause 6.5).
    pub fn f5_star(&self, k: &[u8], rand: &[u8; 16]) -> [u8; 6] {
        let out = Self::permute(&self.params, self.f2345_in(0xc0, k, rand));
        take_rev(&out, 96, 6).try_into().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::{records, unhex};

    const DATA: &str = include_str!("../tests/data/wp02_tuak_ts35233.txt");

    /// TS 35.233 clause 5: Keccak-f[1600] test sets 1-6.
    #[test]
    fn keccak_f1600_test_sets() {
        let mut n = 0;
        for r in records(DATA).iter().filter(|r| r.kind == "keccak") {
            let mut s: [u8; 200] = unhex(&r["in"]).try_into().unwrap();
            keccak_f1600(&mut s);
            assert_eq!(s.to_vec(), unhex(&r["out"]), "keccak set {n}");
            n += 1;
        }
        assert_eq!(n, 6);
    }

    /// TS 35.233 clause 6: TUAK test sets 1-6 (K 128/256, MAC 64/128/256,
    /// RES 32..256, CK/IK 128/256, one and two Keccak iterations).
    #[test]
    fn tuak_test_sets() {
        let mut n = 0;
        for r in records(DATA).iter().filter(|r| r.kind == "tuak") {
            let num = |k: &str| r[k].parse::<usize>().unwrap();
            let params = TuakParams {
                k_bits: num("klen"),
                mac_bits: num("maclen"),
                res_bits: num("reslen"),
                ck_bits: num("cklen"),
                ik_bits: num("iklen"),
                iterations: r["iter"].parse().unwrap(),
            };
            let k = unhex(&r["k"]);
            let top: [u8; 32] = unhex(&r["top"]).try_into().unwrap();
            let rand: [u8; 16] = unhex(&r["rand"]).try_into().unwrap();
            let sqn: [u8; 6] = unhex(&r["sqn"]).try_into().unwrap();
            let amf: [u8; 2] = unhex(&r["amf"]).try_into().unwrap();
            let t = Tuak::new(params, &top, &k).unwrap();
            assert_eq!(t.topc().to_vec(), unhex(&r["topc"]), "TOPc set {n}");
            assert_eq!(t.f1(&k, &rand, &sqn, &amf), unhex(&r["f1"]), "f1 set {n}");
            assert_eq!(t.f1_star(&k, &rand, &sqn, &amf), unhex(&r["f1s"]), "f1* set {n}");
            let o = t.f2345(&k, &rand);
            assert_eq!(o.res, unhex(&r["f2"]), "f2 set {n}");
            assert_eq!(o.ck, unhex(&r["f3"]), "f3 set {n}");
            assert_eq!(o.ik, unhex(&r["f4"]), "f4 set {n}");
            assert_eq!(o.ak.to_vec(), unhex(&r["f5"]), "f5 set {n}");
            assert_eq!(t.f5_star(&k, &rand).to_vec(), unhex(&r["f5s"]), "f5* set {n}");
            // A precomputed TOPc gives identical outputs.
            let t2 = Tuak::from_topc(params, t.topc()).unwrap();
            assert_eq!(t2.f1(&k, &rand, &sqn, &amf), unhex(&r["f1"]));
            n += 1;
        }
        assert_eq!(n, 6);
    }

    #[test]
    fn rejects_bad_configuration() {
        let bad = TuakParams { k_bits: 192, ..TuakParams::COMPATIBLE };
        assert_eq!(Tuak::new(bad, &[0; 32], &[0; 24]).unwrap_err(), TuakError::BadParams);
        assert_eq!(Tuak::new(TuakParams::COMPATIBLE, &[0; 32], &[0; 32]).unwrap_err(), TuakError::BadKeyLength);
    }
}
