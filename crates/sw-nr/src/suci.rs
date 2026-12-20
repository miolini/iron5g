//! SUCI concealment and de-concealment (TS 33.501 Annex C): null-scheme,
//! ECIES Profile A (X25519) and Profile B (secp256r1, point compression).
//!
//! ECIES per SEC 1 v2 with the TS 33.501 C.3 changes: ANSI X9.63 KDF with
//! SHA-256 and SharedInfo1 = the ephemeral public key octet string produces
//! EK (16) || ICB (16) || MK (32); the scheme input is encrypted with
//! AES-128-CTR (32-bit counter increment) and authenticated with the 8 most
//! significant octets of HMAC-SHA-256(MK, ciphertext) (SharedInfo2 empty).
//! Scheme output = ephemeral public key || ciphertext || MAC tag.
//! `no_std` + `alloc`. The caller supplies the ephemeral private key (the
//! UE firmware owns the random number generator).

#[allow(unused_imports)]
use crate::prelude::*;

use crate::crypto::{aes128_ctr, ct_eq, hmac_sha256, x963_kdf};
use crate::{p256, x25519};

/// Protection Scheme Identifier (TS 33.501 C.1 + SA3 TR 33.841 lab PQC Profile C).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionScheme {
    Null = 0,
    ProfileA = 1,
    ProfileB = 2,
    /// Hybrid Post-Quantum X25519 + ML-KEM-768 SUCI concealment (SA3 TR 33.841).
    ProfileCPqc = 3,
}

impl ProtectionScheme {
    pub fn from_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::Null),
            1 => Some(Self::ProfileA),
            2 => Some(Self::ProfileB),
            3 => Some(Self::ProfileCPqc),
            _ => None,
        }
    }

    /// Length of the ephemeral public key / encapsulation in the scheme output.
    pub fn ephemeral_key_len(self) -> usize {
        match self {
            Self::Null => 0,
            Self::ProfileA => 32,
            Self::ProfileB => 33,
            Self::ProfileCPqc => 32 + crate::mlkem768::CT_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuciError {
    /// Public or private key malformed, off-curve or low-order.
    BadKey,
    /// Scheme output shorter than ephemeral key + MAC tag.
    Truncated,
    /// MAC tag verification failed.
    MacFailure,
    /// MSIN contains a non-digit.
    BadMsin,
}

const MAC_LEN: usize = 8;

/// Pack MSIN digits as BCD for the scheme input (C.3.1): the first digit in
/// the low nibble of each octet, a trailing odd digit padded with 0xF in the
/// high nibble.
pub fn msin_to_scheme_input(msin: &str) -> Result<Vec<u8>, SuciError> {
    let digits: Vec<u8> = msin.bytes().map(|b| if b.is_ascii_digit() { Ok(b - b'0') } else { Err(SuciError::BadMsin) }).collect::<Result<_, _>>()?;
    Ok(digits.chunks(2).map(|c| c[0] | (c.get(1).copied().unwrap_or(0xf) << 4)).collect())
}

/// Inverse of [`msin_to_scheme_input`].
pub fn scheme_input_to_msin(input: &[u8]) -> Result<String, SuciError> {
    let mut s = String::new();
    for (i, b) in input.iter().enumerate() {
        let (lo, hi) = (b & 0xf, b >> 4);
        if lo > 9 {
            return Err(SuciError::BadMsin);
        }
        s.push((b'0' + lo) as char);
        if hi == 0xf && i + 1 == input.len() {
            break;
        }
        if hi > 9 {
            return Err(SuciError::BadMsin);
        }
        s.push((b'0' + hi) as char);
    }
    Ok(s)
}

/// Home network public key for a private key: 32 octets (Profile A) or the
/// 33-octet compressed point (Profile B).
pub fn home_network_public_key(scheme: ProtectionScheme, private: &[u8; 32]) -> Result<Vec<u8>, SuciError> {
    match scheme {
        ProtectionScheme::Null => Ok(Vec::new()),
        ProtectionScheme::ProfileA => Ok(x25519::x25519_base(private).to_vec()),
        ProtectionScheme::ProfileB => p256::public_key_compressed(private).map(|k| k.to_vec()).map_err(|_| SuciError::BadKey),
        ProtectionScheme::ProfileCPqc => {
            let mut out = x25519::x25519_base(private).to_vec();
            out.extend_from_slice(&crate::mlkem768::keygen(private).pk);
            Ok(out)
        }
    }
}

/// (ephemeral public key octets, shared secret Z) on the UE side.
fn ephemeral_exchange(scheme: ProtectionScheme, eph_private: &[u8; 32], hn_public: &[u8]) -> Result<(Vec<u8>, [u8; 32]), SuciError> {
    match scheme {
        ProtectionScheme::ProfileA => {
            let hn: [u8; 32] = hn_public.try_into().map_err(|_| SuciError::BadKey)?;
            let z = x25519::x25519(eph_private, &hn);
            if z == [0u8; 32] {
                return Err(SuciError::BadKey); // low-order point (RFC 7748 clause 6.1)
            }
            Ok((x25519::x25519_base(eph_private).to_vec(), z))
        }
        ProtectionScheme::ProfileB => {
            let z = p256::ecdh(eph_private, hn_public).map_err(|_| SuciError::BadKey)?;
            let eph = p256::public_key_compressed(eph_private).map_err(|_| SuciError::BadKey)?;
            Ok((eph.to_vec(), z))
        }
        ProtectionScheme::ProfileCPqc => {
            if hn_public.len() != 32 + crate::mlkem768::PK_BYTES {
                return Err(SuciError::BadKey);
            }
            let hn_x: [u8; 32] = hn_public[..32].try_into().map_err(|_| SuciError::BadKey)?;
            let z_x = x25519::x25519(eph_private, &hn_x);
            if z_x == [0u8; 32] {
                return Err(SuciError::BadKey);
            }
            let (kem_ct, z_pq) = crate::mlkem768::encaps(&hn_public[32..], eph_private).ok_or(SuciError::BadKey)?;
            let mut comb = [0u8; 64];
            comb[..32].copy_from_slice(&z_x);
            comb[32..].copy_from_slice(&z_pq);
            let z = hmac_sha256(&comb, b"SUCI-HYBRID-X25519-MLKEM768");
            let mut eph = x25519::x25519_base(eph_private).to_vec();
            eph.extend_from_slice(&kem_ct);
            Ok((eph, z))
        }
        ProtectionScheme::Null => unreachable!(),
    }
}

/// Derive (EK, ICB, MK) from Z with SharedInfo1 = ephemeral public key.
fn derive(z: &[u8; 32], eph_pub: &[u8]) -> ([u8; 16], [u8; 16], [u8; 32]) {
    let k = x963_kdf(z, eph_pub, 64);
    (k[..16].try_into().unwrap(), k[16..32].try_into().unwrap(), k[32..].try_into().unwrap())
}

fn mac_tag(mk: &[u8; 32], ciphertext: &[u8]) -> [u8; MAC_LEN] {
    hmac_sha256(mk, ciphertext)[..MAC_LEN].try_into().unwrap()
}

/// Compute the scheme output for `scheme_input` (UE side, C.3.2). For the
/// null scheme the output equals the input.
pub fn conceal(scheme: ProtectionScheme, scheme_input: &[u8], hn_public: &[u8], eph_private: &[u8; 32]) -> Result<Vec<u8>, SuciError> {
    if scheme == ProtectionScheme::Null {
        return Ok(scheme_input.to_vec());
    }
    let (eph_pub, z) = ephemeral_exchange(scheme, eph_private, hn_public)?;
    let (ek, icb, mk) = derive(&z, &eph_pub);
    let mut ct = scheme_input.to_vec();
    aes128_ctr(&ek, &icb, &mut ct);
    let tag = mac_tag(&mk, &ct);
    let mut out = eph_pub;
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Recover the scheme input from a scheme output (home network / SIDF side,
/// C.3.3), verifying the MAC tag in constant time before decrypting.
pub fn deconceal(scheme: ProtectionScheme, scheme_output: &[u8], hn_private: &[u8; 32]) -> Result<Vec<u8>, SuciError> {
    if scheme == ProtectionScheme::Null {
        return Ok(scheme_output.to_vec());
    }
    let klen = scheme.ephemeral_key_len();
    if scheme_output.len() < klen + MAC_LEN {
        return Err(SuciError::Truncated);
    }
    let (eph_pub, rest) = scheme_output.split_at(klen);
    let (ct, tag) = rest.split_at(rest.len() - MAC_LEN);
    let z = match scheme {
        ProtectionScheme::ProfileA => {
            let z = x25519::x25519(hn_private, eph_pub.try_into().unwrap());
            if z == [0u8; 32] {
                return Err(SuciError::BadKey);
            }
            z
        }
        ProtectionScheme::ProfileCPqc => {
            let eph_x: [u8; 32] = eph_pub[..32].try_into().map_err(|_| SuciError::BadKey)?;
            let z_x = x25519::x25519(hn_private, &eph_x);
            if z_x == [0u8; 32] {
                return Err(SuciError::BadKey);
            }
            let kp = crate::mlkem768::keygen(hn_private);
            let z_pq = crate::mlkem768::decaps(&kp, &eph_pub[32..]).ok_or(SuciError::BadKey)?;
            let mut comb = [0u8; 64];
            comb[..32].copy_from_slice(&z_x);
            comb[32..].copy_from_slice(&z_pq);
            hmac_sha256(&comb, b"SUCI-HYBRID-X25519-MLKEM768")
        }
        _ => p256::ecdh(hn_private, eph_pub).map_err(|_| SuciError::BadKey)?,
    };
    let (ek, icb, mk) = derive(&z, eph_pub);
    if !ct_eq(&mac_tag(&mk, ct), tag) {
        return Err(SuciError::MacFailure);
    }
    let mut pt = ct.to_vec();
    aes128_ctr(&ek, &icb, &mut pt);
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testutil::{hex, unhex};

    fn a32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    const INPUT_IMSI: &str = "00012080f6";
    const INPUT_NAI: &str = "766572796c6f6e67757365726e616d6531";

    #[test]
    fn msin_bcd_coding_ts33501_c4() {
        // Annex C.4: MSIN '001002086' -> scheme input '00012080F6'.
        assert_eq!(hex(&msin_to_scheme_input("001002086").unwrap()), INPUT_IMSI);
        assert_eq!(scheme_input_to_msin(&unhex(INPUT_IMSI)).unwrap(), "001002086");
        // Even length, no padding nibble.
        assert_eq!(hex(&msin_to_scheme_input("0123").unwrap()), "1032");
        assert_eq!(scheme_input_to_msin(&unhex("1032")).unwrap(), "0123");
        assert_eq!(msin_to_scheme_input("12a"), Err(SuciError::BadMsin));
    }

    /// TS 33.501 C.4.2: null-scheme output equals input.
    #[test]
    fn null_scheme_vectors() {
        let input = unhex(INPUT_IMSI);
        assert_eq!(conceal(ProtectionScheme::Null, &input, &[], &[0; 32]).unwrap(), input);
        assert_eq!(deconceal(ProtectionScheme::Null, &input, &[0; 32]).unwrap(), input);
        let nai = unhex(INPUT_NAI);
        assert_eq!(conceal(ProtectionScheme::Null, &nai, &[], &[0; 32]).unwrap(), nai);
        // SA3 TR 33.841 Profile C Hybrid Post-Quantum (X25519 + ML-KEM-768) SUCI round-trip
        let hn_priv = [0x21u8; 32];
        let hn_pub = home_network_public_key(ProtectionScheme::ProfileCPqc, &hn_priv).unwrap();
        let eph_priv = [0x37u8; 32];
        let out = conceal(ProtectionScheme::ProfileCPqc, &input, &hn_pub, &eph_priv).unwrap();
        assert_eq!(deconceal(ProtectionScheme::ProfileCPqc, &out, &hn_priv).unwrap(), input);
    }

    /// TS 33.501 C.4.3.1 (Profile A, IMSI-based SUPI), complete scheme output.
    #[test]
    fn profile_a_imsi_vector() {
        let hn_priv = a32("c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d");
        let hn_pub = unhex("5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650");
        let eph_priv = a32("c80949f13ebe61af4ebdbd293ea4f942696b9e815d7e8f0096bbf6ed7de62256");
        assert_eq!(home_network_public_key(ProtectionScheme::ProfileA, &hn_priv).unwrap(), hn_pub);
        let out = conceal(ProtectionScheme::ProfileA, &unhex(INPUT_IMSI), &hn_pub, &eph_priv).unwrap();
        assert_eq!(
            hex(&out),
            "b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457dcb02352410cddd9e730ef3fa87"
        );
        assert_eq!(deconceal(ProtectionScheme::ProfileA, &out, &hn_priv).unwrap(), unhex(INPUT_IMSI));
    }

    /// TS 33.501 C.4.3.2 (Profile A, network specific identifier): the spec
    /// prints ecckey / cip / mac separately.
    #[test]
    fn profile_a_nai_vector() {
        let hn_priv = a32("c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d");
        let hn_pub = unhex("5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650");
        let eph_priv = a32("be9eff3e9f22a4b42a3d236e7a6c500b3f2e7e0c7449988ba800d664bf4fcd97");
        let out = conceal(ProtectionScheme::ProfileA, &unhex(INPUT_NAI), &hn_pub, &eph_priv).unwrap();
        let expect = "977d8b2fdaa7b64aa700d04227d5b440630ea4ec50f9082273a26bb678c92222".to_string()
            + "8e358a1582adb15322c10e515141d2039a"
            + "12e1d7783a97f1ac";
        assert_eq!(hex(&out), expect);
        assert_eq!(deconceal(ProtectionScheme::ProfileA, &out, &hn_priv).unwrap(), unhex(INPUT_NAI));
    }

    /// TS 33.501 C.4.4.1 (Profile B, IMSI-based SUPI), complete scheme output.
    #[test]
    fn profile_b_imsi_vector() {
        let hn_priv = a32("f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda");
        let hn_pub = unhex("0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1");
        let eph_priv = a32("99798858a1dc6a2c68637149a4b1dbfd1fdff5addd62a2142f06699ed7602529");
        assert_eq!(home_network_public_key(ProtectionScheme::ProfileB, &hn_priv).unwrap(), hn_pub);
        let out = conceal(ProtectionScheme::ProfileB, &unhex(INPUT_IMSI), &hn_pub, &eph_priv).unwrap();
        assert_eq!(
            hex(&out),
            "039aab8376597021e855679a9778ea0b67396e68c66df32c0f41e9acca2da9b9d146a33fc2716ac7dae96aa30a4d"
        );
        assert_eq!(deconceal(ProtectionScheme::ProfileB, &out, &hn_priv).unwrap(), unhex(INPUT_IMSI));
        // The uncompressed home network key gives the same output.
        let hn_unc = p256::decompress(&hn_pub).unwrap();
        assert_eq!(conceal(ProtectionScheme::ProfileB, &unhex(INPUT_IMSI), &hn_unc, &eph_priv).unwrap(), out);
    }

    /// TS 33.501 C.4.4.2 (Profile B, network specific identifier).
    #[test]
    fn profile_b_nai_vector() {
        let hn_priv = a32("f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda");
        let hn_pub = unhex("0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1");
        let eph_priv = a32("90a5898bd29ffa3f261e00e980067c70a2b1b992a21f5b4fef6d4df69fe804ad");
        let out = conceal(ProtectionScheme::ProfileB, &unhex(INPUT_NAI), &hn_pub, &eph_priv).unwrap();
        let expect = "03759bb22c563d9f4a6b3c1419e543fc2f39d6823f02a9d71162b39399218b244b".to_string()
            + "be22d8b9f856a52ed381cd7eaf4cf2d525"
            + "3cddc61a0a7882eb";
        assert_eq!(hex(&out), expect);
        assert_eq!(deconceal(ProtectionScheme::ProfileB, &out, &hn_priv).unwrap(), unhex(INPUT_NAI));
    }

    #[test]
    fn tamper_truncation_and_bad_keys_are_rejected() {
        let hn_priv = a32("c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d");
        let hn_pub = home_network_public_key(ProtectionScheme::ProfileA, &hn_priv).unwrap();
        let out = conceal(ProtectionScheme::ProfileA, &unhex(INPUT_IMSI), &hn_pub, &[7; 32]).unwrap();
        for i in 0..out.len() {
            let mut bad = out.clone();
            bad[i] ^= 0x01;
            let r = deconceal(ProtectionScheme::ProfileA, &bad, &hn_priv);
            assert!(r.is_err(), "byte {i} tamper accepted");
        }
        assert_eq!(deconceal(ProtectionScheme::ProfileA, &out[..39], &hn_priv), Err(SuciError::Truncated));
        // Low-order public key (all zero) is rejected.
        assert_eq!(conceal(ProtectionScheme::ProfileA, b"x", &[0; 32], &[7; 32]), Err(SuciError::BadKey));
        assert_eq!(conceal(ProtectionScheme::ProfileA, b"x", &[1; 31], &[7; 32]), Err(SuciError::BadKey));
        // Profile B: off-curve key and a Profile B output under the wrong key.
        let off_curve = (1u8..=255)
            .map(|i| {
                let mut k = [0u8; 33];
                k[0] = 2;
                k[32] = i;
                k
            })
            .find(|k| p256::decompress(k).is_err())
            .expect("some small x is not on the curve");
        assert_eq!(conceal(ProtectionScheme::ProfileB, b"x", &off_curve, &[7; 32]), Err(SuciError::BadKey));
        let bpriv = a32("f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda");
        let bpub = home_network_public_key(ProtectionScheme::ProfileB, &bpriv).unwrap();
        let bout = conceal(ProtectionScheme::ProfileB, &unhex(INPUT_IMSI), &bpub, &[9; 32]).unwrap();
        let other = a32("90a5898bd29ffa3f261e00e980067c70a2b1b992a21f5b4fef6d4df69fe804ad");
        assert_eq!(deconceal(ProtectionScheme::ProfileB, &bout, &other), Err(SuciError::MacFailure));
    }

    #[test]
    fn round_trip_variable_lengths() {
        let priv_a = [0x21u8; 32];
        let pub_a = home_network_public_key(ProtectionScheme::ProfileA, &priv_a).unwrap();
        let priv_b = [0x42u8; 32];
        let pub_b = home_network_public_key(ProtectionScheme::ProfileB, &priv_b).unwrap();
        for len in [0usize, 1, 5, 15, 16, 17, 33, 100] {
            let msg: Vec<u8> = (0..len as u8).collect();
            let a = conceal(ProtectionScheme::ProfileA, &msg, &pub_a, &[3; 32]).unwrap();
            assert_eq!(a.len(), 32 + len + 8);
            assert_eq!(deconceal(ProtectionScheme::ProfileA, &a, &priv_a).unwrap(), msg);
            let b = conceal(ProtectionScheme::ProfileB, &msg, &pub_b, &[5; 32]).unwrap();
            assert_eq!(b.len(), 33 + len + 8);
            assert_eq!(deconceal(ProtectionScheme::ProfileB, &b, &priv_b).unwrap(), msg);
        }
    }

    #[test]
    fn scheme_ids() {
        assert_eq!(ProtectionScheme::from_id(1), Some(ProtectionScheme::ProfileA));
        assert_eq!(ProtectionScheme::from_id(2), Some(ProtectionScheme::ProfileB));
        assert_eq!(ProtectionScheme::from_id(0xc), None);
    }
}
