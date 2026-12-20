//! NIST P-256 (secp256r1) ECDH for SUCI ECIES Profile B (TS 33.501 Annex
//! C.3.4.2): point validation, SEC 1 point (de)compression, public-key
//! derivation and the (cofactor, h = 1) Diffie-Hellman primitive.
//! `no_std`, no allocation.
//!
//! Field arithmetic is 4x64-bit Montgomery (R = 2^256, N0' = 1 because
//! p = -1 mod 2^64). Jacobian coordinates with a = -3. The scalar
//! multiplication is a plain left-to-right double-and-add: NOT constant-time
//! (acceptable for the simulator; a hardened build must replace it).

type U256 = [u64; 4];

/// Field prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1.
const P: U256 = [0xffff_ffff_ffff_ffff, 0x0000_0000_ffff_ffff, 0, 0xffff_ffff_0000_0001];
/// Group order n.
const N: U256 = [0xf3b9_cac2_fc63_2551, 0xbce6_faad_a717_9e84, 0xffff_ffff_ffff_ffff, 0xffff_ffff_0000_0000];
/// Curve coefficient b (a = -3).
const B: U256 = [0x3bce_3c3e_27d2_604b, 0x651d_06b0_cc53_b0f6, 0xb3eb_bd55_7698_86bc, 0x5ac6_35d8_aa3a_93e7];
const GX: U256 = [0xf4a1_3945_d898_c296, 0x7703_7d81_2deb_33a0, 0xf8bc_e6e5_63a4_40f2, 0x6b17_d1f2_e12c_4247];
const GY: U256 = [0xcbb6_4068_37bf_51f5, 0x2bce_3357_6b31_5ece, 0x8ee7_eb4a_7c0f_9e16, 0x4fe3_42e2_fe1a_7f9b];
/// R mod p (Montgomery one) and R^2 mod p.
const R1: U256 = [1, 0xffff_ffff_0000_0000, 0xffff_ffff_ffff_ffff, 0x0000_0000_ffff_fffe];
const R2: U256 = [3, 0xffff_fffb_ffff_ffff, 0xffff_ffff_ffff_fffe, 0x0000_0004_ffff_fffd];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P256Error {
    /// Not a valid SEC 1 point encoding, coordinate out of range, or not on the curve.
    InvalidPublicKey,
    /// Private key is zero or not below the group order.
    InvalidScalar,
}

fn cmp(a: &U256, b: &U256) -> core::cmp::Ordering {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    core::cmp::Ordering::Equal
}

fn sub_borrow(a: &U256, b: &U256) -> (U256, bool) {
    let mut r = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (v, b1) = a[i].overflowing_sub(b[i]);
        let (v, b2) = v.overflowing_sub(borrow);
        r[i] = v;
        borrow = u64::from(b1 | b2);
    }
    (r, borrow != 0)
}

fn add_carry(a: &U256, b: &U256) -> (U256, bool) {
    let mut r = [0u64; 4];
    let mut carry = 0u64;
    for i in 0..4 {
        let (v, c1) = a[i].overflowing_add(b[i]);
        let (v, c2) = v.overflowing_add(carry);
        r[i] = v;
        carry = u64::from(c1 | c2);
    }
    (r, carry != 0)
}

fn mod_add(a: &U256, b: &U256) -> U256 {
    let (s, c) = add_carry(a, b);
    if c || cmp(&s, &P) != core::cmp::Ordering::Less {
        sub_borrow(&s, &P).0
    } else {
        s
    }
}

fn mod_sub(a: &U256, b: &U256) -> U256 {
    let (d, borrow) = sub_borrow(a, b);
    if borrow {
        add_carry(&d, &P).0
    } else {
        d
    }
}

/// Montgomery multiplication (CIOS), result in [0, p).
fn mont_mul(a: &U256, b: &U256) -> U256 {
    let mut t = [0u64; 6];
    for i in 0..4 {
        let mut c = 0u128;
        for j in 0..4 {
            let v = u128::from(t[j]) + u128::from(a[j]) * u128::from(b[i]) + c;
            t[j] = v as u64;
            c = v >> 64;
        }
        let v = u128::from(t[4]) + c;
        t[4] = v as u64;
        t[5] = (v >> 64) as u64;
        let m = t[0]; // N0' = 1
        let mut c = (u128::from(t[0]) + u128::from(m) * u128::from(P[0])) >> 64;
        for j in 1..4 {
            let v = u128::from(t[j]) + u128::from(m) * u128::from(P[j]) + c;
            t[j - 1] = v as u64;
            c = v >> 64;
        }
        let v = u128::from(t[4]) + c;
        t[3] = v as u64;
        t[4] = t[5] + (v >> 64) as u64;
        t[5] = 0;
    }
    let r = [t[0], t[1], t[2], t[3]];
    if t[4] != 0 || cmp(&r, &P) != core::cmp::Ordering::Less {
        sub_borrow(&r, &P).0
    } else {
        r
    }
}

fn to_mont(a: &U256) -> U256 {
    mont_mul(a, &R2)
}

fn from_mont(a: &U256) -> U256 {
    mont_mul(a, &[1, 0, 0, 0])
}

fn mont_pow(base: &U256, exp: &U256) -> U256 {
    let mut r = R1;
    for i in (0..256).rev() {
        r = mont_mul(&r, &r);
        if (exp[i / 64] >> (i % 64)) & 1 == 1 {
            r = mont_mul(&r, base);
        }
    }
    r
}

fn mont_inv(a: &U256) -> U256 {
    // p - 2
    let e = sub_borrow(&P, &[2, 0, 0, 0]).0;
    mont_pow(a, &e)
}

fn is_zero(a: &U256) -> bool {
    a.iter().all(|&x| x == 0)
}

fn from_be(b: &[u8]) -> U256 {
    let mut r = [0u64; 4];
    for i in 0..4 {
        r[3 - i] = u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
    }
    r
}

fn to_be(a: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&a[3 - i].to_be_bytes());
    }
    out
}

/// Jacobian point in Montgomery form; Z = 0 is the point at infinity.
#[derive(Clone, Copy)]
struct Jac {
    x: U256,
    y: U256,
    z: U256,
}

const INF: Jac = Jac { x: R1, y: R1, z: [0; 4] };

fn msub(a: &U256, b: &U256) -> U256 {
    mod_sub(a, b)
}

fn mdbl(a: &U256) -> U256 {
    mod_add(a, a)
}

fn jac_double(p: &Jac) -> Jac {
    if is_zero(&p.z) || is_zero(&p.y) {
        return INF;
    }
    // dbl-2001-b (a = -3)
    let delta = mont_mul(&p.z, &p.z);
    let gamma = mont_mul(&p.y, &p.y);
    let beta = mont_mul(&p.x, &gamma);
    let t = mont_mul(&msub(&p.x, &delta), &mod_add(&p.x, &delta));
    let alpha = mod_add(&mdbl(&t), &t);
    let beta4 = mdbl(&mdbl(&beta));
    let beta8 = mdbl(&beta4);
    let x3 = msub(&mont_mul(&alpha, &alpha), &beta8);
    let yz = mod_add(&p.y, &p.z);
    let z3 = msub(&msub(&mont_mul(&yz, &yz), &gamma), &delta);
    let g2 = mont_mul(&gamma, &gamma);
    let g8 = mdbl(&mdbl(&mdbl(&g2)));
    let y3 = msub(&mont_mul(&alpha, &msub(&beta4, &x3)), &g8);
    Jac { x: x3, y: y3, z: z3 }
}

fn jac_add(p: &Jac, q: &Jac) -> Jac {
    if is_zero(&p.z) {
        return *q;
    }
    if is_zero(&q.z) {
        return *p;
    }
    let z1z1 = mont_mul(&p.z, &p.z);
    let z2z2 = mont_mul(&q.z, &q.z);
    let u1 = mont_mul(&p.x, &z2z2);
    let u2 = mont_mul(&q.x, &z1z1);
    let s1 = mont_mul(&mont_mul(&p.y, &q.z), &z2z2);
    let s2 = mont_mul(&mont_mul(&q.y, &p.z), &z1z1);
    if u1 == u2 {
        return if s1 == s2 { jac_double(p) } else { INF };
    }
    let h = msub(&u2, &u1);
    let r = msub(&s2, &s1);
    let h2 = mont_mul(&h, &h);
    let h3 = mont_mul(&h, &h2);
    let u1h2 = mont_mul(&u1, &h2);
    let x3 = msub(&msub(&mont_mul(&r, &r), &h3), &mdbl(&u1h2));
    let y3 = msub(&mont_mul(&r, &msub(&u1h2, &x3)), &mont_mul(&s1, &h3));
    let z3 = mont_mul(&mont_mul(&p.z, &q.z), &h);
    Jac { x: x3, y: y3, z: z3 }
}

fn scalar_mul(k: &U256, p: &Jac) -> Jac {
    let mut r = INF;
    for i in (0..256).rev() {
        r = jac_double(&r);
        if (k[i / 64] >> (i % 64)) & 1 == 1 {
            r = jac_add(&r, p);
        }
    }
    r
}

/// Affine (x, y) as plain big-endian integers; None for infinity.
fn to_affine(p: &Jac) -> Option<([u8; 32], [u8; 32])> {
    if is_zero(&p.z) {
        return None;
    }
    let zi = mont_inv(&p.z);
    let zi2 = mont_mul(&zi, &zi);
    let zi3 = mont_mul(&zi2, &zi);
    let x = from_mont(&mont_mul(&p.x, &zi2));
    let y = from_mont(&mont_mul(&p.y, &zi3));
    Some((to_be(&x), to_be(&y)))
}

fn on_curve_rhs(x_m: &U256) -> U256 {
    // x^3 - 3x + b
    let x2 = mont_mul(x_m, x_m);
    let x3 = mont_mul(&x2, x_m);
    let three_x = mod_add(&mdbl(x_m), x_m);
    mod_add(&msub(&x3, &three_x), &to_mont(&B))
}

fn point_from_affine(x: &[u8], y: &[u8]) -> Result<Jac, P256Error> {
    let (xi, yi) = (from_be(x), from_be(y));
    if cmp(&xi, &P) != core::cmp::Ordering::Less || cmp(&yi, &P) != core::cmp::Ordering::Less {
        return Err(P256Error::InvalidPublicKey);
    }
    let (xm, ym) = (to_mont(&xi), to_mont(&yi));
    if mont_mul(&ym, &ym) != on_curve_rhs(&xm) {
        return Err(P256Error::InvalidPublicKey);
    }
    Ok(Jac { x: xm, y: ym, z: R1 })
}

/// Parse a SEC 1 public key: 33-octet compressed (02/03) or 65-octet
/// uncompressed (04) encoding; validates range and curve membership.
fn parse_point(enc: &[u8]) -> Result<Jac, P256Error> {
    match enc.first() {
        Some(0x04) if enc.len() == 65 => point_from_affine(&enc[1..33], &enc[33..65]),
        Some(&t @ (0x02 | 0x03)) if enc.len() == 33 => {
            let xi = from_be(&enc[1..33]);
            if cmp(&xi, &P) != core::cmp::Ordering::Less {
                return Err(P256Error::InvalidPublicKey);
            }
            let xm = to_mont(&xi);
            let rhs = on_curve_rhs(&xm);
            // p = 3 mod 4: sqrt(a) = a^((p+1)/4)
            let e = {
                let (s, _) = add_carry(&P, &[1, 0, 0, 0]);
                [(s[0] >> 2) | (s[1] << 62), (s[1] >> 2) | (s[2] << 62), (s[2] >> 2) | (s[3] << 62), s[3] >> 2]
            };
            let ym = mont_pow(&rhs, &e);
            if mont_mul(&ym, &ym) != rhs {
                return Err(P256Error::InvalidPublicKey);
            }
            let mut y = from_mont(&ym);
            if (y[0] & 1) as u8 != (t & 1) {
                y = sub_borrow(&P, &y).0;
            }
            Ok(Jac { x: xm, y: to_mont(&y), z: R1 })
        }
        _ => Err(P256Error::InvalidPublicKey),
    }
}

fn check_scalar(d: &[u8; 32]) -> Result<U256, P256Error> {
    let k = from_be(d);
    if is_zero(&k) || cmp(&k, &N) != core::cmp::Ordering::Less {
        return Err(P256Error::InvalidScalar);
    }
    Ok(k)
}

fn generator() -> Jac {
    Jac { x: to_mont(&GX), y: to_mont(&GY), z: R1 }
}

/// Uncompressed public key 04 || X || Y for private scalar `d`.
pub fn public_key_uncompressed(d: &[u8; 32]) -> Result<[u8; 65], P256Error> {
    let k = check_scalar(d)?;
    let (x, y) = to_affine(&scalar_mul(&k, &generator())).ok_or(P256Error::InvalidScalar)?;
    let mut out = [0u8; 65];
    out[0] = 4;
    out[1..33].copy_from_slice(&x);
    out[33..].copy_from_slice(&y);
    Ok(out)
}

/// Compressed public key (02/03 || X) for private scalar `d`.
pub fn public_key_compressed(d: &[u8; 32]) -> Result<[u8; 33], P256Error> {
    let u = public_key_uncompressed(d)?;
    Ok(compress(&u).expect("generated point is valid"))
}

/// Compress a valid uncompressed point.
pub fn compress(uncompressed: &[u8]) -> Result<[u8; 33], P256Error> {
    if uncompressed.len() != 65 || uncompressed[0] != 4 {
        return Err(P256Error::InvalidPublicKey);
    }
    point_from_affine(&uncompressed[1..33], &uncompressed[33..65])?;
    let mut out = [0u8; 33];
    out[0] = 2 | (uncompressed[64] & 1);
    out[1..].copy_from_slice(&uncompressed[1..33]);
    Ok(out)
}

/// Decompress a valid compressed point to 04 || X || Y.
pub fn decompress(compressed: &[u8]) -> Result<[u8; 65], P256Error> {
    if compressed.len() != 33 {
        return Err(P256Error::InvalidPublicKey);
    }
    let p = parse_point(compressed)?;
    let (x, y) = to_affine(&p).ok_or(P256Error::InvalidPublicKey)?;
    let mut out = [0u8; 65];
    out[0] = 4;
    out[1..33].copy_from_slice(&x);
    out[33..].copy_from_slice(&y);
    Ok(out)
}

/// ECDH (SEC 1 clause 3.3.1 with cofactor h = 1, also 3.3.2): the x
/// coordinate of `d * peer`. `peer` may be compressed or uncompressed.
pub fn ecdh(d: &[u8; 32], peer: &[u8]) -> Result<[u8; 32], P256Error> {
    let k = check_scalar(d)?;
    let q = parse_point(peer)?;
    let (x, _) = to_affine(&scalar_mul(&k, &q)).ok_or(P256Error::InvalidPublicKey)?;
    Ok(x)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::{hex, unhex};

    fn a32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    #[test]
    fn constants_are_consistent() {
        // R1 = 2^256 mod p and R2 = 2^512 mod p by repeated modular doubling.
        let mut r = [1u64, 0, 0, 0];
        for _ in 0..256 {
            r = mod_add(&r, &r);
        }
        assert_eq!(r, R1);
        for _ in 0..256 {
            r = mod_add(&r, &r);
        }
        assert_eq!(r, R2);
        // p = 2^256 - 2^224 + 2^192 + 2^96 - 1
        let (negp, _) = sub_borrow(&[0; 4], &P);
        assert_eq!(negp, [1, 0xffff_ffff_0000_0000, 0xffff_ffff_ffff_ffff, 0x0000_0000_ffff_fffe]);
        // G is on the curve.
        assert_eq!(mont_mul(&to_mont(&GY), &to_mont(&GY)), on_curve_rhs(&to_mont(&GX)));
    }

    #[test]
    fn group_order_annihilates_generator() {
        // n * G = infinity and (n - 1) * G = -G.
        assert!(is_zero(&scalar_mul(&N, &generator()).z));
        let nm1 = sub_borrow(&N, &[1, 0, 0, 0]).0;
        let (x, y) = to_affine(&scalar_mul(&nm1, &generator())).unwrap();
        assert_eq!(x, to_be(&GX));
        assert_eq!(to_be(&sub_borrow(&P, &from_be(&y)).0), to_be(&GY));
    }

    /// Group-law consistency: (a + b) G = aG + bG and 2G = G + G.
    #[test]
    fn group_law() {
        let g = generator();
        let two = jac_double(&g);
        assert_eq!(to_affine(&two), to_affine(&jac_add(&g, &g)));
        let a = [0x1234_5678_9abc_def0u64, 7, 0, 0];
        let b = [0xfedc_ba98_7654_3210u64, 9, 0, 0];
        let ab = add_carry(&a, &b).0;
        let lhs = scalar_mul(&ab, &g);
        let rhs = jac_add(&scalar_mul(&a, &g), &scalar_mul(&b, &g));
        assert_eq!(to_affine(&lhs), to_affine(&rhs));
    }

    /// TS 33.501 Annex C.4.4.1: Profile B (IMSI) keys, compression and Z.
    #[test]
    fn ts33501_c441_profile_b_imsi() {
        let hn_priv = a32("f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda");
        let hn_unc = unhex("0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd15a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4");
        let hn_cmp = unhex("0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1");
        let eph_priv = a32("99798858a1dc6a2c68637149a4b1dbfd1fdff5addd62a2142f06699ed7602529");
        let eph_cmp = unhex("039aab8376597021e855679a9778ea0b67396e68c66df32c0f41e9acca2da9b9d1");
        let eph_unc = unhex("049aab8376597021e855679a9778ea0b67396e68c66df32c0f41e9acca2da9b9d1d1f44ea1c87aa7478b954537bde79951e748a43294a4f4cf86eaff1789c9c81f");
        let z = a32("6c7e6518980025b982fbb2ff746e3c2e85a196d252099a7ad23ea7b4c0959cae");
        assert_eq!(public_key_uncompressed(&hn_priv).unwrap().to_vec(), hn_unc);
        assert_eq!(public_key_compressed(&hn_priv).unwrap().to_vec(), hn_cmp);
        assert_eq!(public_key_uncompressed(&eph_priv).unwrap().to_vec(), eph_unc);
        assert_eq!(public_key_compressed(&eph_priv).unwrap().to_vec(), eph_cmp);
        assert_eq!(decompress(&hn_cmp).unwrap().to_vec(), hn_unc);
        assert_eq!(decompress(&eph_cmp).unwrap().to_vec(), eph_unc);
        assert_eq!(compress(&hn_unc).unwrap().to_vec(), hn_cmp);
        assert_eq!(ecdh(&eph_priv, &hn_cmp).unwrap(), z);
        assert_eq!(ecdh(&eph_priv, &hn_unc).unwrap(), z);
        assert_eq!(ecdh(&hn_priv, &eph_cmp).unwrap(), z);
        assert_eq!(ecdh(&hn_priv, &eph_unc).unwrap(), z);
    }

    /// TS 33.501 Annex C.4.4.2: Profile B (network-specific identifier).
    #[test]
    fn ts33501_c442_profile_b_nai() {
        let hn_priv = a32("f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda");
        let eph_priv = a32("90a5898bd29ffa3f261e00e980067c70a2b1b992a21f5b4fef6d4df69fe804ad");
        let eph_cmp = unhex("03759bb22c563d9f4a6b3c1419e543fc2f39d6823f02a9d71162b39399218b244b");
        let z = a32("bc3529ed79541cf8c007ce9806330f4a5ff15064d7cf4b16943ef8f007597872");
        assert_eq!(public_key_compressed(&eph_priv).unwrap().to_vec(), eph_cmp);
        assert_eq!(hex(&ecdh(&hn_priv, &eph_cmp).unwrap()), hex(&z));
    }

    #[test]
    fn rejects_invalid_inputs() {
        let d = a32("f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda");
        // Off-curve uncompressed point (valid X, Y + 1).
        let mut bad = decompress(&unhex("0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1")).unwrap();
        bad[64] ^= 1;
        assert_eq!(ecdh(&d, &bad), Err(P256Error::InvalidPublicKey));
        // Bad prefix / length.
        assert_eq!(ecdh(&d, &[0x05; 33]), Err(P256Error::InvalidPublicKey));
        assert_eq!(ecdh(&d, &[0x02; 32]), Err(P256Error::InvalidPublicKey));
        assert_eq!(ecdh(&d, &[]), Err(P256Error::InvalidPublicKey));
        // X >= p.
        let mut big = [0xffu8; 33];
        big[0] = 2;
        assert_eq!(ecdh(&d, &big), Err(P256Error::InvalidPublicKey));
        // Scalars 0 and n.
        let hn = unhex("0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1");
        assert_eq!(ecdh(&[0; 32], &hn), Err(P256Error::InvalidScalar));
        assert_eq!(ecdh(&to_be(&N), &hn), Err(P256Error::InvalidScalar));
    }

    /// Random-scalar agreement with the independent Python reference
    /// (tools/crypto_reference.py): public keys and ECDH shared secrets.
    #[test]
    fn matches_python_reference() {
        use crate::crypto::testutil::records;
        let mut n = 0;
        for r in records(include_str!("../tests/data/wp02_reference.txt")).iter().filter(|r| r.kind == "p256") {
            let d = a32(&r["d"]);
            assert_eq!(ecdh(&d, &unhex(&r["peer"])).unwrap().to_vec(), unhex(&r["z"]));
            assert_eq!(public_key_compressed(&d).unwrap().to_vec(), unhex(&r["pub"]));
            n += 1;
        }
        assert_eq!(n, 6);
    }
}
