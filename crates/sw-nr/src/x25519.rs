//! X25519 Diffie-Hellman function (RFC 7748 section 5) over the field
//! GF(2^255 - 19), five 51-bit limbs. `no_std`, no allocation.
//!
//! The Montgomery ladder uses a constant-time conditional swap; the field
//! code has no secret-dependent branches or indexing. Used by SUCI ECIES
//! Profile A (TS 33.501 Annex C.3.4.1).

const MASK51: u64 = (1 << 51) - 1;

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Fe = Fe([0; 5]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    fn from_bytes(b: &[u8; 32]) -> Fe {
        let w = |i: usize| u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
        let (w0, w1, w2, w3) = (w(0), w(1), w(2), w(3) & 0x7fff_ffff_ffff_ffff);
        Fe([
            w0 & MASK51,
            ((w0 >> 51) | (w1 << 13)) & MASK51,
            ((w1 >> 38) | (w2 << 26)) & MASK51,
            ((w2 >> 25) | (w3 << 39)) & MASK51,
            (w3 >> 12) & MASK51,
        ])
    }

    fn carry(mut h: [u64; 5]) -> Fe {
        for _ in 0..2 {
            let c = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c;
            let c = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c;
            let c = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c;
            let c = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c;
            let c = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c * 19;
        }
        Fe(h)
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut t = Fe::carry(self.0).0;
        // Conditionally subtract p: compute whether t + 19 overflows 2^255.
        let mut q = (t[0] + 19) >> 51;
        q = (t[1] + q) >> 51;
        q = (t[2] + q) >> 51;
        q = (t[3] + q) >> 51;
        q = (t[4] + q) >> 51;
        t[0] += 19 * q;
        let c = t[0] >> 51;
        t[0] &= MASK51;
        t[1] += c;
        let c = t[1] >> 51;
        t[1] &= MASK51;
        t[2] += c;
        let c = t[2] >> 51;
        t[2] &= MASK51;
        t[3] += c;
        let c = t[3] >> 51;
        t[3] &= MASK51;
        t[4] += c;
        t[4] &= MASK51;
        let w0 = t[0] | (t[1] << 51);
        let w1 = (t[1] >> 13) | (t[2] << 38);
        let w2 = (t[2] >> 26) | (t[3] << 25);
        let w3 = (t[3] >> 39) | (t[4] << 12);
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..].copy_from_slice(&w3.to_le_bytes());
        out
    }

    fn add(self, o: Fe) -> Fe {
        let a = self.0;
        let b = o.0;
        Fe::carry([a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3], a[4] + b[4]])
    }

    fn sub(self, o: Fe) -> Fe {
        // Add 2p before subtracting so limbs stay non-negative.
        let a = self.0;
        let b = o.0;
        Fe::carry([
            a[0] + 0xfffffffffffda - b[0],
            a[1] + 0xffffffffffffe - b[1],
            a[2] + 0xffffffffffffe - b[2],
            a[3] + 0xffffffffffffe - b[3],
            a[4] + 0xffffffffffffe - b[4],
        ])
    }

    fn mul(self, o: Fe) -> Fe {
        let a = self.0.map(u128::from);
        let b = o.0.map(u128::from);
        let b19 = [b[0] * 19, b[1] * 19, b[2] * 19, b[3] * 19, b[4] * 19];
        let r0 = a[0] * b[0] + a[1] * b19[4] + a[2] * b19[3] + a[3] * b19[2] + a[4] * b19[1];
        let r1 = a[0] * b[1] + a[1] * b[0] + a[2] * b19[4] + a[3] * b19[3] + a[4] * b19[2];
        let r2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b19[4] + a[4] * b19[3];
        let r3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b19[4];
        let r4 = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];
        let m = u128::from(MASK51);
        let c = r0 >> 51;
        let r1 = r1 + c;
        let c = r1 >> 51;
        let r2 = r2 + c;
        let c = r2 >> 51;
        let r3 = r3 + c;
        let c = r3 >> 51;
        let r4 = r4 + c;
        let c = r4 >> 51;
        let h0 = (r0 & m) + c * 19;
        Fe::carry([h0 as u64, (r1 & m) as u64, (r2 & m) as u64, (r3 & m) as u64, (r4 & m) as u64])
    }

    fn square(self) -> Fe {
        self.mul(self)
    }

    /// Multiply by a small constant (< 2^51).
    fn mul_small(self, k: u64) -> Fe {
        self.mul(Fe([k, 0, 0, 0, 0]))
    }

    /// self^(p-2) by square-and-multiply; the exponent is public.
    fn invert(self) -> Fe {
        // p - 2 = 2^255 - 21: every bit 0..=254 set except bits 2 and 4.
        let mut r = Fe::ONE;
        for i in (0..255).rev() {
            r = r.square();
            if i != 2 && i != 4 {
                r = r.mul(self);
            }
        }
        r
    }

    fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
        let mask = 0u64.wrapping_sub(swap);
        for i in 0..5 {
            let t = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= t;
            b.0[i] ^= t;
        }
    }
}

/// The u-coordinate of the base point (9), RFC 7748 section 4.1.
pub const BASEPOINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

/// X25519(k, u) per RFC 7748 section 5: clamp the scalar, mask the top bit
/// of u and run the Montgomery ladder.
pub fn x25519(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *k;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let x1 = Fe::from_bytes(u);
    let mut x2 = Fe::ONE;
    let mut z2 = Fe::ZERO;
    let mut x3 = x1;
    let mut z3 = Fe::ONE;
    let mut swap = 0u64;
    for t in (0..255).rev() {
        let kt = u64::from((k[t / 8] >> (t % 8)) & 1);
        swap ^= kt;
        Fe::cswap(swap, &mut x2, &mut x3);
        Fe::cswap(swap, &mut z2, &mut z3);
        swap = kt;
        let a = x2.add(z2);
        let aa = a.square();
        let b = x2.sub(z2);
        let bb = b.square();
        let e = aa.sub(bb);
        let c = x3.add(z3);
        let d = x3.sub(z3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x3 = da.add(cb).square();
        z3 = x1.mul(da.sub(cb).square());
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(e.mul_small(121665)));
    }
    Fe::cswap(swap, &mut x2, &mut x3);
    Fe::cswap(swap, &mut z2, &mut z3);
    x2.mul(z2.invert()).to_bytes()
}

/// Public key X25519(k, 9).
pub fn x25519_base(k: &[u8; 32]) -> [u8; 32] {
    x25519(k, &BASEPOINT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::unhex;

    fn a32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    /// RFC 7748 section 5.2 function test vectors.
    #[test]
    fn rfc7748_5_2_vectors() {
        assert_eq!(
            x25519(
                &a32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                &a32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
            ),
            a32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        );
        assert_eq!(
            x25519(
                &a32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
                &a32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
            ),
            a32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")
        );
    }

    /// RFC 7748 section 5.2 iterated test: 1 and 1000 iterations
    /// (k = u = 9, then k, u = X25519(k, u), k).
    #[test]
    fn rfc7748_5_2_iterated() {
        let mut k = BASEPOINT;
        let mut u = BASEPOINT;
        for i in 1..=1000 {
            let r = x25519(&k, &u);
            u = k;
            k = r;
            if i == 1 {
                assert_eq!(k, a32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"));
            }
        }
        assert_eq!(k, a32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"));
    }

    /// RFC 7748 section 6.1 Diffie-Hellman example.
    #[test]
    fn rfc7748_6_1_diffie_hellman() {
        let a = a32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b = a32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let ap = x25519_base(&a);
        let bp = x25519_base(&b);
        assert_eq!(ap, a32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
        assert_eq!(bp, a32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
        let k = a32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(x25519(&a, &bp), k);
        assert_eq!(x25519(&b, &ap), k);
    }

    /// TS 33.501 Annex C.4.3.1: Profile A key pairs and shared secret.
    #[test]
    fn ts33501_c431_profile_a() {
        let hn_priv = a32("c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d");
        let hn_pub = a32("5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650");
        let eph_priv = a32("c80949f13ebe61af4ebdbd293ea4f942696b9e815d7e8f0096bbf6ed7de62256");
        let eph_pub = a32("b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457d");
        let z = a32("028ddf890ec83cdf163947ce45f6ec1a0e3070ea5fe57e2b1f05139f3e82422a");
        assert_eq!(x25519_base(&hn_priv), hn_pub);
        assert_eq!(x25519_base(&eph_priv), eph_pub);
        assert_eq!(x25519(&eph_priv, &hn_pub), z);
        assert_eq!(x25519(&hn_priv, &eph_pub), z);
    }

    #[test]
    fn field_inverse_and_encoding_roundtrip() {
        let x = Fe::from_bytes(&a32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"));
        let one = x.mul(x.invert()).to_bytes();
        assert_eq!(one, Fe::ONE.to_bytes());
        // Non-canonical encodings (value >= p) reduce: p + 5 == 5.
        let mut p5 = [0xffu8; 32];
        p5[0] = 0xed + 5;
        p5[31] = 0x7f;
        assert_eq!(Fe::from_bytes(&p5).to_bytes()[0], 5);
    }

    /// Random-scalar agreement with the independent Python reference
    /// (tools/crypto_reference.py).
    #[test]
    fn matches_python_reference() {
        use crate::crypto::testutil::records;
        let mut n = 0;
        for r in records(include_str!("../tests/data/wp02_reference.txt")).iter().filter(|r| r.kind == "x25519") {
            assert_eq!(x25519(&a32(&r["k"]), &a32(&r["u"])), a32(&r["out"]));
            n += 1;
        }
        assert_eq!(n, 6);
    }
}
