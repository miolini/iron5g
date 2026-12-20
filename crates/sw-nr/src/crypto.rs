//! SHA-256 (FIPS 180-4), HMAC-SHA-256 (RFC 2104), ANSI X9.63 KDF (SEC 1
//! v2 clause 3.6.1) and AES-128-CTR, shared by SCTP cookies, 5G key
//! derivation and SUCI ECIES. `no_std` + `alloc`.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::vec::Vec;

use crate::milenage::Aes128;

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0_u8; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    let mut outer = Vec::with_capacity(96);
    for byte in block {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(message);
    outer.extend_from_slice(&sha256(&inner));
    sha256(&outer)
}

pub fn sha256(message: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state = [
        0x6a09e667_u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (message.len() as u64).wrapping_mul(8);
    let padded_len = (message.len() + 9 + 63) & !63;
    let mut padded = vec![0_u8; padded_len];
    padded[..message.len()].copy_from_slice(message);
    padded[message.len()] = 0x80;
    padded[padded_len - 8..].copy_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut words = [0_u32; 64];
        for (i, word) in words[..16].iter_mut().enumerate() {
            *word = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let x = words[i - 15];
            let y = words[i - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            words[i] = words[i - 16]
                .wrapping_add(s0)
                .wrapping_add(words[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(sum1)
                .wrapping_add(choose)
                .wrapping_add(K[i])
                .wrapping_add(words[i]);
            let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t2 = sum0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (value, addition) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *value = value.wrapping_add(addition);
        }
    }
    let mut digest = [0_u8; 32];
    for (index, value) in state.into_iter().enumerate() {
        digest[index * 4..index * 4 + 4].copy_from_slice(&value.to_be_bytes());
    }
    digest
}

/// Constant-time (data-independent timing) equality of two byte strings.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

/// ANSI X9.63 key derivation function with SHA-256 (SEC 1 v2 clause 3.6.1):
/// K = Hash(Z || Counter || SharedInfo) for Counter = 1, 2, ... (32-bit
/// big-endian), truncated to `out_len` octets.
pub fn x963_kdf(z: &[u8], shared_info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 32);
    let mut counter = 1u32;
    while out.len() < out_len {
        let mut input = Vec::with_capacity(z.len() + 4 + shared_info.len());
        input.extend_from_slice(z);
        input.extend_from_slice(&counter.to_be_bytes());
        input.extend_from_slice(shared_info);
        out.extend_from_slice(&sha256(&input));
        counter += 1;
    }
    out.truncate(out_len);
    out
}

/// AES-128 in CTR mode with the standard incrementing function of NIST SP
/// 800-38A Appendix B.1 over the low 32 bits of the counter block (m = 32,
/// as TS 33.501 clause C.3.4.0 requires). Encrypts and decrypts in place.
pub fn aes128_ctr(key: &[u8; 16], icb: &[u8; 16], data: &mut [u8]) {
    let aes = Aes128::new(key);
    let mut block = *icb;
    for chunk in data.chunks_mut(16) {
        let ks = aes.encrypt(&block);
        for (d, k) in chunk.iter_mut().zip(&ks) {
            *d ^= k;
        }
        let ctr = u32::from_be_bytes([block[12], block[13], block[14], block[15]]).wrapping_add(1);
        block[12..].copy_from_slice(&ctr.to_be_bytes());
    }
}

/// Test-only helpers: hex decoding and a tiny `kind key=value ...` record
/// format used by the spec test-vector files in `tests/data/`.
#[cfg(test)]
pub(crate) mod testutil {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::ops::Index;

    pub fn unhex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert!(s.len() % 2 == 0, "odd hex length");
        s.chunks(2)
            .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    pub fn hex(b: &[u8]) -> String {
        b.iter().map(|x| alloc::format!("{x:02x}")).collect()
    }

    pub struct Record {
        pub kind: String,
        map: BTreeMap<String, String>,
    }

    impl Record {
        pub fn fields(&self) -> impl Iterator<Item = (&String, &String)> {
            self.map.iter()
        }
    }

    impl Index<&str> for Record {
        type Output = String;
        fn index(&self, k: &str) -> &String {
            self.map.get(k).unwrap_or_else(|| panic!("missing field {k}"))
        }
    }

    pub fn records(data: &str) -> Vec<Record> {
        let mut out = Vec::new();
        for line in data.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut kind = String::new();
            let mut map = BTreeMap::new();
            for tok in line.split_whitespace() {
                match tok.split_once('=') {
                    Some((k, v)) => {
                        map.insert(k.into(), v.into());
                    }
                    None => kind = tok.into(),
                }
            }
            out.push(Record { kind, map });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::{hex, unhex};
    use super::*;

    #[test]
    fn sha256_fips180_abc() {
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    /// TS 33.501 Annex C.4.3.1 (Profile A): Z -> EK(16) || ICB(16) || MK(32)
    /// via the ANSI X9.63 KDF with SharedInfo1 = ephemeral public key.
    #[test]
    fn x963_kdf_ts33501_c43_profile_a() {
        let z = unhex("028ddf890ec83cdf163947ce45f6ec1a0e3070ea5fe57e2b1f05139f3e82422a");
        let si = unhex("b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457d");
        let k = x963_kdf(&z, &si, 64);
        assert_eq!(hex(&k[..16]), "2ba342cabd2b3b1e5e4e890da11b65f6");
        assert_eq!(hex(&k[16..32]), "e2622cb0cdd08204e721c8ea9b95a7c6");
        assert_eq!(hex(&k[32..]), "d9846966fb7cf5fcf11266c5957dea60b83fff2b7c940690a4bfe57b1eb52bd2");
    }

    /// NIST SP 800-38A F.5.1 CTR-AES128.Encrypt blocks 1 and 2.
    #[test]
    fn aes128_ctr_sp800_38a_f51() {
        let key: [u8; 16] = unhex("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
        let icb: [u8; 16] = unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").try_into().unwrap();
        let mut d = unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        aes128_ctr(&key, &icb, &mut d);
        assert_eq!(hex(&d), "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff");
    }

    #[test]
    fn aes128_ctr_counter_wraps_low_32_bits_only() {
        let key = [1u8; 16];
        let icb: [u8; 16] = unhex("000102030405060708090a0bffffffff").try_into().unwrap();
        let mut two = [0u8; 32];
        aes128_ctr(&key, &icb, &mut two);
        let mut icb2 = icb;
        icb2[12..].copy_from_slice(&[0, 0, 0, 0]);
        let mut one = [0u8; 16];
        aes128_ctr(&key, &icb2, &mut one);
        assert_eq!(&two[16..], &one[..]);
    }

    #[test]
    fn ct_eq_basic() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }

    /// ANSI X9.63 KDF against the independent Python reference
    /// (tools/crypto_reference.py), including a multi-block output.
    #[test]
    fn x963_kdf_matches_python_reference() {
        let mut n = 0;
        for r in super::testutil::records(include_str!("../tests/data/wp02_reference.txt")).iter().filter(|r| r.kind == "x963") {
            let out = x963_kdf(&unhex(&r["z"]), &unhex(&r["si"]), r["len"].parse().unwrap());
            assert_eq!(hex(&out), r["out"]);
            n += 1;
        }
        assert_eq!(n, 4);
    }
}
