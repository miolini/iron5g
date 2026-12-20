//! Pure-Rust `no_std` Module-LWE KEM (ML-KEM-768 parameters: n=256, q=3329, k=3, eta=2;
//! FIPS 203 / 3GPP SA3 TR 33.841 hybrid Post-Quantum SUCI Profile C).
//!
//! Uses SHA-256 / HMAC-SHA-256 XOF from `crate::crypto` (zero external dependencies) with exact
//! negacyclic polynomial arithmetic in R_q = Z_3329[X]/(X^256 + 1), centered binomial noise
//! (eta = 2), 12-bit/10-bit/4-bit compression, and Fujisaki-Okamoto implicit rejection.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::crypto::{ct_eq, hmac_sha256, sha256};

pub const N: usize = 256;
pub const Q: i32 = 3329;
pub const K: usize = 3;

/// Encoded public key size: 3 * 384 (12-bit coeffs) + 32 (rho) = 1184 bytes (FIPS 203 ML-KEM-768).
pub const PK_BYTES: usize = K * 384 + 32;
/// Encoded ciphertext size: 3 * 320 (du=10) + 128 (dv=4) = 1088 bytes (FIPS 203 ML-KEM-768).
pub const CT_BYTES: usize = K * 320 + 128;
/// Shared secret size: 32 bytes.
pub const SS_BYTES: usize = 32;

type Poly = [i16; N];

#[inline]
fn mod_q(x: i32) -> i16 {
    let r = x % Q;
    (if r < 0 { r + Q } else { r }) as i16
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut c = [0i16; N];
    for i in 0..N {
        c[i] = mod_q(i32::from(a[i]) + i32::from(b[i]));
    }
    c
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut c = [0i16; N];
    for i in 0..N {
        c[i] = mod_q(i32::from(a[i]) - i32::from(b[i]));
    }
    c
}

/// Exact negacyclic multiplication in Z_3329[X] / (X^256 + 1).
fn poly_mul(a: &Poly, b: &Poly) -> Poly {
    let mut acc = [0i32; N];
    for i in 0..N {
        let ai = i32::from(a[i]);
        if ai == 0 {
            continue;
        }
        for j in 0..N {
            let p = ai * i32::from(b[j]);
            if i + j < N {
                acc[i + j] += p;
            } else {
                acc[i + j - N] -= p;
            }
        }
    }
    let mut out = [0i16; N];
    for i in 0..N {
        out[i] = mod_q(acc[i]);
    }
    out
}

fn xof_bytes(seed: &[u8], domain: &[u8], out: &mut [u8]) {
    let mut ctr = 0u32;
    for chunk in out.chunks_mut(32) {
        let mut msg = Vec::with_capacity(domain.len() + 4);
        msg.extend_from_slice(domain);
        msg.extend_from_slice(&ctr.to_be_bytes());
        let blk = hmac_sha256(seed, &msg);
        chunk.copy_from_slice(&blk[..chunk.len()]);
        ctr += 1;
    }
}

/// Sample uniform polynomial A[i][j] mod q from seed `rho`.
fn sample_uniform(rho: &[u8; 32], i: u8, j: u8) -> Poly {
    let mut buf = [0u8; 672];
    xof_bytes(rho, &[b'A', i, j], &mut buf);
    let mut p = [0i16; N];
    let mut idx = 0;
    let mut pos = 0;
    while idx < N && pos + 3 <= buf.len() {
        let d1 = u16::from(buf[pos]) | (u16::from(buf[pos + 1] & 0x0f) << 8);
        let d2 = (u16::from(buf[pos + 1]) >> 4) | (u16::from(buf[pos + 2]) << 4);
        pos += 3;
        if (d1 as i32) < Q {
            p[idx] = d1 as i16;
            idx += 1;
        }
        if idx < N && (d2 as i32) < Q {
            p[idx] = d2 as i16;
            idx += 1;
        }
    }
    p
}

/// Centered binomial distribution CBD_2 (eta = 2).
fn sample_cbd2(sigma: &[u8; 32], nonce: u8) -> Poly {
    let mut buf = [0u8; 128];
    xof_bytes(sigma, &[b'E', nonce], &mut buf);
    let mut p = [0i16; N];
    for i in 0..N {
        let byte = buf[i / 2];
        let nib = if i % 2 == 0 { byte & 0x0f } else { byte >> 4 };
        let a = ((nib & 1) + ((nib >> 1) & 1)) as i32;
        let b = (((nib >> 2) & 1) + ((nib >> 3) & 1)) as i32;
        p[i] = mod_q(a - b);
    }
    p
}

fn encode_poly12(p: &Poly, out: &mut [u8]) {
    for i in 0..(N / 2) {
        let t0 = p[2 * i] as u16;
        let t1 = p[2 * i + 1] as u16;
        out[3 * i] = (t0 & 0xff) as u8;
        out[3 * i + 1] = ((t0 >> 8) | ((t1 & 0x0f) << 4)) as u8;
        out[3 * i + 2] = (t1 >> 4) as u8;
    }
}

fn decode_poly12(inp: &[u8]) -> Poly {
    let mut p = [0i16; N];
    for i in 0..(N / 2) {
        let b0 = u16::from(inp[3 * i]);
        let b1 = u16::from(inp[3 * i + 1]);
        let b2 = u16::from(inp[3 * i + 2]);
        p[2 * i] = mod_q(i32::from(b0 | ((b1 & 0x0f) << 8)));
        p[2 * i + 1] = mod_q(i32::from((b1 >> 4) | (b2 << 4)));
    }
    p
}

#[inline]
fn compress(x: i16, d: u32) -> u16 {
    let m = (1u32 << d) - 1;
    let v = ((u32::from(x as u16) << d) + (Q as u32 / 2)) / (Q as u32);
    (v & m) as u16
}

#[inline]
fn decompress(y: u16, d: u32) -> i16 {
    let v = (u32::from(y) * (Q as u32) + (1u32 << (d - 1))) >> d;
    v as i16
}

fn encode_u10(u: &[Poly; K], out: &mut [u8]) {
    let mut pos = 0;
    for poly in u {
        for chunk in poly.chunks_exact(4) {
            let t0 = compress(chunk[0], 10);
            let t1 = compress(chunk[1], 10);
            let t2 = compress(chunk[2], 10);
            let t3 = compress(chunk[3], 10);
            out[pos] = (t0 & 0xff) as u8;
            out[pos + 1] = ((t0 >> 8) | ((t1 & 0x3f) << 2)) as u8;
            out[pos + 2] = ((t1 >> 6) | ((t2 & 0x0f) << 4)) as u8;
            out[pos + 3] = ((t2 >> 4) | ((t3 & 0x03) << 6)) as u8;
            out[pos + 4] = (t3 >> 2) as u8;
            pos += 5;
        }
    }
}

fn decode_u10(inp: &[u8]) -> [Poly; K] {
    let mut u = [[0i16; N]; K];
    let mut pos = 0;
    for poly in &mut u {
        for i in (0..N).step_by(4) {
            let b0 = u16::from(inp[pos]);
            let b1 = u16::from(inp[pos + 1]);
            let b2 = u16::from(inp[pos + 2]);
            let b3 = u16::from(inp[pos + 3]);
            let b4 = u16::from(inp[pos + 4]);
            pos += 5;
            poly[i] = decompress(b0 | ((b1 & 0x03) << 8), 10);
            poly[i + 1] = decompress((b1 >> 2) | ((b2 & 0x0f) << 6), 10);
            poly[i + 2] = decompress((b2 >> 4) | ((b3 & 0x3f) << 4), 10);
            poly[i + 3] = decompress((b3 >> 6) | (b4 << 2), 10);
        }
    }
    u
}

fn encode_v4(v: &Poly, out: &mut [u8]) {
    for i in 0..(N / 2) {
        let c0 = compress(v[2 * i], 4) as u8;
        let c1 = compress(v[2 * i + 1], 4) as u8;
        out[i] = (c0 & 0x0f) | ((c1 & 0x0f) << 4);
    }
}

fn decode_v4(inp: &[u8]) -> Poly {
    let mut v = [0i16; N];
    for i in 0..(N / 2) {
        v[2 * i] = decompress(u16::from(inp[i] & 0x0f), 4);
        v[2 * i + 1] = decompress(u16::from(inp[i] >> 4), 4);
    }
    v
}

fn msg_to_poly(m: &[u8; 32]) -> Poly {
    let mut p = [0i16; N];
    let half = ((Q + 1) / 2) as i16;
    for i in 0..32 {
        for b in 0..8 {
            if (m[i] >> b) & 1 != 0 {
                p[8 * i + b] = half;
            }
        }
    }
    p
}

fn poly_to_msg(p: &Poly) -> [u8; 32] {
    let mut m = [0u8; 32];
    for i in 0..32 {
        let mut byte = 0u8;
        for b in 0..8 {
            let bit = compress(p[8 * i + b], 1) as u8;
            byte |= bit << b;
        }
        m[i] = byte;
    }
    m
}

/// ML-KEM-768 key pair derived deterministically from a 32-byte seed.
#[derive(Clone)]
pub struct KeyPair {
    pub pk: Vec<u8>,
    s: [Poly; K],
    z: [u8; 32],
}

/// Generate an ML-KEM-768 key pair from a 32-byte seed.
pub fn keygen(seed: &[u8; 32]) -> KeyPair {
    let rho = hmac_sha256(seed, b"ML-KEM-768-RHO");
    let sigma = hmac_sha256(seed, b"ML-KEM-768-SIGMA");
    let z = hmac_sha256(seed, b"ML-KEM-768-Z");

    let mut s = [[0i16; N]; K];
    let mut e = [[0i16; N]; K];
    for i in 0..K {
        s[i] = sample_cbd2(&sigma, i as u8);
        e[i] = sample_cbd2(&sigma, (K + i) as u8);
    }

    let mut t = [[0i16; N]; K];
    for i in 0..K {
        let mut acc = e[i];
        for j in 0..K {
            let aij = sample_uniform(&rho, i as u8, j as u8);
            acc = poly_add(&acc, &poly_mul(&aij, &s[j]));
        }
        t[i] = acc;
    }

    let mut pk = vec![0u8; PK_BYTES];
    for i in 0..K {
        encode_poly12(&t[i], &mut pk[i * 384..(i + 1) * 384]);
    }
    pk[K * 384..].copy_from_slice(&rho);
    KeyPair { pk, s, z }
}

fn encrypt_raw(pk: &[u8], m: &[u8; 32], coins: &[u8; 32]) -> Option<Vec<u8>> {
    if pk.len() != PK_BYTES {
        return None;
    }
    let mut t = [[0i16; N]; K];
    for i in 0..K {
        t[i] = decode_poly12(&pk[i * 384..(i + 1) * 384]);
    }
    let rho: [u8; 32] = pk[K * 384..].try_into().ok()?;

    let mut r = [[0i16; N]; K];
    let mut e1 = [[0i16; N]; K];
    for i in 0..K {
        r[i] = sample_cbd2(coins, i as u8);
        e1[i] = sample_cbd2(coins, (K + i) as u8);
    }
    let e2 = sample_cbd2(coins, (2 * K) as u8);

    let mut u = [[0i16; N]; K];
    for i in 0..K {
        let mut acc = e1[i];
        for j in 0..K {
            let aji = sample_uniform(&rho, j as u8, i as u8);
            acc = poly_add(&acc, &poly_mul(&aji, &r[j]));
        }
        u[i] = acc;
    }

    let mut v = poly_add(&e2, &msg_to_poly(m));
    for i in 0..K {
        v = poly_add(&v, &poly_mul(&t[i], &r[i]));
    }

    let mut ct = vec![0u8; CT_BYTES];
    encode_u10(&u, &mut ct[..K * 320]);
    encode_v4(&v, &mut ct[K * 320..]);
    Some(ct)
}

/// Encapsulate to `pk` using 32-byte randomness `m_seed`; returns `(ciphertext, shared_secret)`.
pub fn encaps(pk: &[u8], m_seed: &[u8; 32]) -> Option<(Vec<u8>, [u8; SS_BYTES])> {
    let m = sha256(m_seed);
    let pk_hash = sha256(pk);
    let mut kr_in = [0u8; 64];
    kr_in[..32].copy_from_slice(&m);
    kr_in[32..].copy_from_slice(&pk_hash);
    let k_bar = hmac_sha256(&kr_in, b"ML-KEM-768-K");
    let coins = hmac_sha256(&kr_in, b"ML-KEM-768-R");
    let ct = encrypt_raw(pk, &m, &coins)?;
    let ct_hash = sha256(&ct);
    let mut ss_in = [0u8; 64];
    ss_in[..32].copy_from_slice(&k_bar);
    ss_in[32..].copy_from_slice(&ct_hash);
    let ss = hmac_sha256(&ss_in, b"ML-KEM-768-SS");
    Some((ct, ss))
}

/// Decapsulate `ct` with `kp` (Fujisaki-Okamoto implicit rejection on modified ciphertext).
pub fn decaps(kp: &KeyPair, ct: &[u8]) -> Option<[u8; SS_BYTES]> {
    if ct.len() != CT_BYTES {
        return None;
    }
    let u = decode_u10(&ct[..K * 320]);
    let v = decode_v4(&ct[K * 320..]);
    let mut su = [0i16; N];
    for i in 0..K {
        su = poly_add(&su, &poly_mul(&kp.s[i], &u[i]));
    }
    let m_prime = poly_to_msg(&poly_sub(&v, &su));

    let pk_hash = sha256(&kp.pk);
    let mut kr_in = [0u8; 64];
    kr_in[..32].copy_from_slice(&m_prime);
    kr_in[32..].copy_from_slice(&pk_hash);
    let k_bar = hmac_sha256(&kr_in, b"ML-KEM-768-K");
    let coins = hmac_sha256(&kr_in, b"ML-KEM-768-R");
    let ct_prime = encrypt_raw(&kp.pk, &m_prime, &coins)?;
    let ct_hash = sha256(ct);

    let mut ss_ok_in = [0u8; 64];
    ss_ok_in[..32].copy_from_slice(&k_bar);
    ss_ok_in[32..].copy_from_slice(&ct_hash);
    let ss_ok = hmac_sha256(&ss_ok_in, b"ML-KEM-768-SS");

    let mut ss_rej_in = [0u8; 64];
    ss_rej_in[..32].copy_from_slice(&kp.z);
    ss_rej_in[32..].copy_from_slice(&ct_hash);
    let ss_rej = hmac_sha256(&ss_rej_in, b"ML-KEM-768-REJ");

    if ct_eq(ct, &ct_prime) {
        Some(ss_ok)
    } else {
        Some(ss_rej)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mlkem768_round_trip_and_implicit_rejection() {
        let kp = keygen(&[0x42; 32]);
        assert_eq!(kp.pk.len(), PK_BYTES);
        let (mut ct, ss_tx) = encaps(&kp.pk, &[0x99; 32]).unwrap();
        assert_eq!(ct.len(), CT_BYTES);
        let ss_rx = decaps(&kp, &ct).unwrap();
        assert_eq!(ss_tx, ss_rx, "ML-KEM-768 shared secrets must match");
        // Tamper ciphertext -> FO implicit rejection yields distinct pseudorandom secret
        ct[17] ^= 0x01;
        let ss_bad = decaps(&kp, &ct).unwrap();
        assert_ne!(ss_tx, ss_bad, "tampered ciphertext must trigger FO implicit rejection");
    }
}
