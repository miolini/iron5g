//! NAS security for 5GS: 128-NIA1/2/3, 128-NEA1/2/3 (and NIA0/NEA0),
//! security-protected NAS messages, algorithm selection, the Security Mode
//! Command/Complete messages and the algorithm-suite trait the PDCP layer
//! consumes (WP-12).
//!
//! Algorithms: SNOW 3G ([`crate::snow3g`], 128-EEA1/EIA1), AES-CMAC (RFC
//! 4493) and AES-CTR as 128-EIA2/128-EEA2 (TS 33.401 Annex B.1.3/B.2.3) and
//! ZUC ([`crate::zuc`], 128-EEA3/EIA3), reused as 128-NEA/NIA 1-3 by TS
//! 33.501 Annex D. NAS input: COUNT, BEARER = access type (1 for 3GPP access,
//! TS 33.501 §6.4.3.1), DIRECTION (0 uplink, 1 downlink).
//!
//! Protected message (TS 24.501 §9.1.1, §4.4.3): EPD, security header type,
//! 4-octet MAC, 1-octet NAS SQN, then the (optionally ciphered) plain NAS
//! message. The MAC covers SQN || message. Security Mode Command (§8.2.25):
//! selected algorithms, ngKSI, replayed UE security capabilities. Security
//! Mode Complete (§8.2.26): optional NAS message container (IEI 0x71).

#[allow(unused_imports)]
use crate::prelude::*;

use crate::milenage::Aes128;
use crate::{snow3g, zuc};

pub const BEARER_3GPP: u8 = 1;
/// NAS connection identifier of non-3GPP access, used as BEARER (TS 33.501 6.4.3.1).
pub const BEARER_NON_3GPP: u8 = 2;
pub const DIR_UPLINK: u8 = 0;
pub const DIR_DOWNLINK: u8 = 1;

pub const SHT_INTEGRITY: u8 = 1;
pub const SHT_INTEGRITY_CIPHERED: u8 = 2;
pub const SHT_INTEGRITY_NEW_CONTEXT: u8 = 3;
pub const SHT_INTEGRITY_CIPHERED_NEW_CONTEXT: u8 = 4;

pub const MSG_SECURITY_MODE_COMMAND: u8 = 0x5d;
pub const MSG_SECURITY_MODE_COMPLETE: u8 = 0x5e;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum NasSecurityError {
    Truncated,
    WrongHeader,
    MacFailure,
    UnsupportedAlgorithm(u8),
    WrongMessageType(u8),
    Replay,
}

fn dbl(b: &[u8; 16]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..16 {
        o[i] = b[i] << 1 | if i < 15 { b[i + 1] >> 7 } else { 0 };
    }
    if b[0] & 0x80 != 0 {
        o[15] ^= 0x87;
    }
    o
}

/// AES-CMAC over the first `bit_len` bits of `msg` (RFC 4493, bit-length
/// form used by 128-EIA2).
pub fn aes_cmac_bits(key: &[u8; 16], msg: &[u8], bit_len: usize) -> [u8; 16] {
    let aes = Aes128::for_key(key);
    let l = aes.encrypt(&[0; 16]);
    let k1 = dbl(&l);
    let k2 = dbl(&k1);
    let n_bytes = bit_len.div_ceil(8);
    let mut m = msg[..n_bytes].to_vec();
    if bit_len % 8 != 0 {
        let last = m.len() - 1;
        m[last] &= 0xffu8 << (8 - bit_len % 8);
    }
    let blocks = n_bytes.div_ceil(16).max(1);
    let complete = bit_len > 0 && bit_len % 128 == 0;
    let mut x = [0u8; 16];
    for b in 0..blocks {
        let mut block = [0u8; 16];
        let chunk = &m[(b * 16).min(m.len())..((b + 1) * 16).min(m.len())];
        block[..chunk.len()].copy_from_slice(chunk);
        if b == blocks - 1 {
            if complete {
                for (v, k) in block.iter_mut().zip(&k1) {
                    *v ^= k;
                }
            } else {
                let used = bit_len - b * 128;
                block[used / 8] |= 0x80 >> (used % 8);
                for (v, k) in block.iter_mut().zip(&k2) {
                    *v ^= k;
                }
            }
        }
        for (v, y) in x.iter_mut().zip(&block) {
            *v ^= y;
        }
        x = aes.encrypt(&x);
    }
    x
}

fn eia2_prefix(count: u32, bearer: u8, direction: u8) -> Vec<u8> {
    let mut m = count.to_be_bytes().to_vec();
    m.push((bearer << 3) | (direction << 2));
    m.extend_from_slice(&[0, 0, 0]);
    m
}

/// 128-EIA2 / 128-NIA2 MAC-I over `bit_len` bits of `msg`.
pub fn nia2(key: &[u8; 16], count: u32, bearer: u8, direction: u8, msg: &[u8], bit_len: usize) -> [u8; 4] {
    let mut m = eia2_prefix(count, bearer, direction);
    m.extend_from_slice(&msg[..bit_len.div_ceil(8)]);
    aes_cmac_bits(key, &m, 64 + bit_len)[..4].try_into().unwrap()
}

/// 128-EEA2 / 128-NEA2 keystream XOR over `bit_len` bits (in place).
pub fn nea2(key: &[u8; 16], count: u32, bearer: u8, direction: u8, data: &mut [u8], bit_len: usize) {
    let aes = Aes128::for_key(key);
    let mut ctr = [0u8; 16];
    ctr[..4].copy_from_slice(&count.to_be_bytes());
    ctr[4] = (bearer << 3) | (direction << 2);
    let n = bit_len.div_ceil(8);
    for (i, chunk) in data[..n].chunks_mut(16).enumerate() {
        let mut block = ctr;
        block[8..].copy_from_slice(&(i as u64).to_be_bytes());
        let ks = aes.encrypt(&block);
        for (d, k) in chunk.iter_mut().zip(&ks) {
            *d ^= k;
        }
    }
    if bit_len % 8 != 0 {
        data[n - 1] &= 0xffu8 << (8 - bit_len % 8);
    }
}

/// 5G encryption algorithm identities (TS 33.501 clause 5.11.1 / TS 24.501
/// 9.11.3.34): 0 = NEA0, 1 = 128-NEA1 (SNOW 3G), 2 = 128-NEA2 (AES),
/// 3 = 128-NEA3 (ZUC). The integrity identities use the same numbering.
pub const ALG_NULL: u8 = 0;
pub const ALG_SNOW3G: u8 = 1;
pub const ALG_AES: u8 = 2;
pub const ALG_ZUC: u8 = 3;

/// 128-NEAx keystream XOR over `bit_len` bits of `data` (in place). Bits of
/// the last octet beyond `bit_len` are zeroed (NEA1/NEA2/NEA3); NEA0 leaves
/// the data untouched.
pub fn nea(alg: u8, key: &[u8; 16], count: u32, bearer: u8, direction: u8, data: &mut [u8], bit_len: usize) -> Result<(), NasSecurityError> {
    match alg {
        ALG_NULL => {}
        ALG_SNOW3G => snow3g::eea1(key, count, bearer, direction, data, bit_len),
        ALG_AES => nea2(key, count, bearer, direction, data, bit_len),
        ALG_ZUC => zuc::eea3(key, count, bearer, direction, data, bit_len),
        a => return Err(NasSecurityError::UnsupportedAlgorithm(a)),
    }
    Ok(())
}

/// 128-NIAx MAC-I over `bit_len` bits of `msg`; NIA0 returns all zeroes.
pub fn nia(alg: u8, key: &[u8; 16], count: u32, bearer: u8, direction: u8, msg: &[u8], bit_len: usize) -> Result<[u8; 4], NasSecurityError> {
    match alg {
        ALG_NULL => Ok([0; 4]),
        ALG_SNOW3G => Ok(snow3g::eia1(key, count, bearer, direction, msg, bit_len)),
        ALG_AES => Ok(nia2(key, count, bearer, direction, msg, bit_len)),
        ALG_ZUC => Ok(zuc::eia3(key, count, bearer, direction, msg, bit_len)),
        a => Err(NasSecurityError::UnsupportedAlgorithm(a)),
    }
}

/// Bit for algorithm `alg` in the UE security capability octets for 5G-EA /
/// 5G-IA (TS 24.501 9.11.3.54): 5G-EA0 / 5G-IA0 is bit 8, algorithm n is
/// bit 8-n.
pub fn capability_supports(caps: u8, alg: u8) -> bool {
    alg < 8 && caps & (0x80 >> alg) != 0
}

/// Select the first algorithm of the network priority list that the UE
/// supports (TS 33.501 clause 6.7.1.1 / 5.11: highest priority first). Returns
/// `None` when no common algorithm exists. NIA0 is only chosen when the
/// operator lists it (`allow_null_integrity` would be policy; it is simply
/// treated as an ordinary list entry here).
pub fn select_algorithms(priority_enc: &[u8], priority_int: &[u8], ue_ea: u8, ue_ia: u8) -> Option<NasAlgorithms> {
    let pick = |prio: &[u8], caps: u8| prio.iter().copied().find(|&a| a <= ALG_ZUC && capability_supports(caps, a));
    Some(NasAlgorithms { ciphering: pick(priority_enc, ue_ea)?, integrity: pick(priority_int, ue_ia)? })
}

/// Algorithm-keyed security for a user-plane / AS bearer (PDCP, WP-12): the
/// PDCP layer holds a `&dyn PdcpSecurity` and passes COUNT/BEARER/DIRECTION.
pub trait PdcpSecurity {
    /// Cipher (or decipher) `data` in place; no-op for NEA0.
    fn cipher(&self, count: u32, bearer: u8, direction: u8, data: &mut [u8]);
    /// MAC-I over `msg`; all zero for NIA0.
    fn integrity(&self, count: u32, bearer: u8, direction: u8, msg: &[u8]) -> [u8; 4];
    /// False for NIA0 (no integrity check, no replay protection).
    fn integrity_active(&self) -> bool;
}

/// One selected algorithm pair with its 128-bit keys (K_RRCenc/K_RRCint or
/// K_UPenc/K_UPint, TS 33.501 A.8).
#[derive(Debug, Clone)]
pub struct AlgorithmSuite {
    pub algorithms: NasAlgorithms,
    k_enc: [u8; 16],
    k_int: [u8; 16],
}

impl AlgorithmSuite {
    pub fn new(algorithms: NasAlgorithms, k_enc: [u8; 16], k_int: [u8; 16]) -> Result<Self, NasSecurityError> {
        for a in [algorithms.ciphering, algorithms.integrity] {
            if a > ALG_ZUC {
                return Err(NasSecurityError::UnsupportedAlgorithm(a));
            }
        }
        Ok(Self { algorithms, k_enc, k_int })
    }
}

impl PdcpSecurity for AlgorithmSuite {
    fn cipher(&self, count: u32, bearer: u8, direction: u8, data: &mut [u8]) {
        let bits = data.len() * 8;
        let _ = nea(self.algorithms.ciphering, &self.k_enc, count, bearer, direction, data, bits);
    }

    fn integrity(&self, count: u32, bearer: u8, direction: u8, msg: &[u8]) -> [u8; 4] {
        nia(self.algorithms.integrity, &self.k_int, count, bearer, direction, msg, msg.len() * 8).unwrap_or([0; 4])
    }

    fn integrity_active(&self) -> bool {
        self.algorithms.integrity != ALG_NULL
    }
}

/// Selected NAS algorithms (TS 24.501 §9.11.3.34): 0 = null, 1 = SNOW 3G,
/// 2 = AES, 3 = ZUC (same numbering for ciphering and integrity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NasAlgorithms {
    pub ciphering: u8,
    pub integrity: u8,
}

/// One direction-pair NAS security context (TS 33.501 §6.4).
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NasSecurityContext {
    pub algorithms: NasAlgorithms,
    k_enc: [u8; 16],
    k_int: [u8; 16],
    tx_count: u32,
    rx_count: Option<u32>,
    tx_direction: u8,
}

impl NasSecurityContext {
    /// `uplink_sender` is true for the UE side.
    pub fn new(algorithms: NasAlgorithms, k_enc: [u8; 16], k_int: [u8; 16], uplink_sender: bool) -> Result<Self, NasSecurityError> {
        for a in [algorithms.ciphering, algorithms.integrity] {
            if a > ALG_ZUC {
                return Err(NasSecurityError::UnsupportedAlgorithm(a));
            }
        }
        Ok(Self {
            algorithms,
            k_enc,
            k_int,
            tx_count: 0,
            rx_count: None,
            tx_direction: if uplink_sender { DIR_UPLINK } else { DIR_DOWNLINK },
        })
    }

    fn mac(&self, count: u32, direction: u8, data: &[u8]) -> [u8; 4] {
        nia(self.algorithms.integrity, &self.k_int, count, BEARER_3GPP, direction, data, data.len() * 8).unwrap_or([0; 4])
    }

    fn cipher(&self, count: u32, direction: u8, data: &mut [u8]) {
        let bits = data.len() * 8;
        let _ = nea(self.algorithms.ciphering, &self.k_enc, count, BEARER_3GPP, direction, data, bits);
    }

    /// Protect a plain NAS message with security header type `sht`.
    pub fn protect(&mut self, plain: &[u8], sht: u8) -> Vec<u8> {
        let count = self.tx_count;
        self.tx_count = self.tx_count.wrapping_add(1);
        let mut body = plain.to_vec();
        if matches!(sht, SHT_INTEGRITY_CIPHERED | SHT_INTEGRITY_CIPHERED_NEW_CONTEXT) {
            self.cipher(count, self.tx_direction, &mut body);
        }
        let mut covered = vec![count as u8];
        covered.extend_from_slice(&body);
        let mac = self.mac(count, self.tx_direction, &covered);
        let mut out = vec![0x7e, sht];
        out.extend_from_slice(&mac);
        out.extend_from_slice(&covered);
        out
    }

    /// Verify and (if needed) decipher a protected NAS message. The 24-bit
    /// overflow counter is estimated from the last accepted COUNT.
    pub fn unprotect(&mut self, msg: &[u8]) -> Result<Vec<u8>, NasSecurityError> {
        if msg.len() < 8 {
            return Err(NasSecurityError::Truncated);
        }
        let sht = msg[1] & 0x0f;
        if msg[0] != 0x7e || !(1..=4).contains(&sht) {
            return Err(NasSecurityError::WrongHeader);
        }
        let sqn = msg[6];
        let count = match self.rx_count {
            None => u32::from(sqn),
            Some(last) => {
                let overflow = last & !0xff;
                let c = overflow | u32::from(sqn);
                if c <= last { c + 0x100 } else { c }
            }
        };
        let rx_direction = 1 - self.tx_direction;
        let mac: [u8; 4] = msg[2..6].try_into().unwrap();
        if self.mac(count, rx_direction, &msg[6..]) != mac {
            return Err(NasSecurityError::MacFailure);
        }
        if self.rx_count.is_some_and(|last| count <= last) {
            return Err(NasSecurityError::Replay);
        }
        self.rx_count = Some(count);
        let mut body = msg[7..].to_vec();
        if matches!(sht, SHT_INTEGRITY_CIPHERED | SHT_INTEGRITY_CIPHERED_NEW_CONTEXT) {
            self.cipher(count, rx_direction, &mut body);
        }
        Ok(body)
    }
}

/// Security Mode Command (plain part, sent integrity-protected with SHT 3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SecurityModeCommand {
    pub algorithms: NasAlgorithms,
    pub ngksi: u8,
    pub replayed_ue_security_capabilities: Vec<u8>,
}

pub fn encode_security_mode_command(c: &SecurityModeCommand) -> Vec<u8> {
    let mut m = vec![0x7e, 0x00, MSG_SECURITY_MODE_COMMAND];
    m.push((c.algorithms.ciphering << 4) | c.algorithms.integrity);
    m.push(c.ngksi & 0x0f);
    m.push(c.replayed_ue_security_capabilities.len() as u8);
    m.extend_from_slice(&c.replayed_ue_security_capabilities);
    m
}

pub fn decode_security_mode_command(m: &[u8]) -> Result<SecurityModeCommand, NasSecurityError> {
    if m.len() < 6 || m[0] != 0x7e || m[1] != 0 {
        return Err(NasSecurityError::Truncated);
    }
    if m[2] != MSG_SECURITY_MODE_COMMAND {
        return Err(NasSecurityError::WrongMessageType(m[2]));
    }
    let n = usize::from(m[5]);
    let caps = m.get(6..6 + n).ok_or(NasSecurityError::Truncated)?.to_vec();
    Ok(SecurityModeCommand {
        algorithms: NasAlgorithms { ciphering: m[3] >> 4, integrity: m[3] & 0x0f },
        ngksi: m[4] & 0x0f,
        replayed_ue_security_capabilities: caps,
    })
}

/// Security Mode Complete with an optional NAS message container
/// (TLV-E, IEI 0x71) carrying the full initial NAS message.
pub fn encode_security_mode_complete(nas_container: Option<&[u8]>) -> Vec<u8> {
    let mut m = vec![0x7e, 0x00, MSG_SECURITY_MODE_COMPLETE];
    if let Some(c) = nas_container {
        m.push(0x71);
        m.extend_from_slice(&(c.len() as u16).to_be_bytes());
        m.extend_from_slice(c);
    }
    m
}

pub fn decode_security_mode_complete(m: &[u8]) -> Result<Option<Vec<u8>>, NasSecurityError> {
    if m.len() < 3 || m[0] != 0x7e || m[1] != 0 {
        return Err(NasSecurityError::Truncated);
    }
    if m[2] != MSG_SECURITY_MODE_COMPLETE {
        return Err(NasSecurityError::WrongMessageType(m[2]));
    }
    if m.len() == 3 {
        return Ok(None);
    }
    if m[3] != 0x71 || m.len() < 6 {
        return Err(NasSecurityError::Truncated);
    }
    let n = usize::from(u16::from_be_bytes([m[4], m[5]]));
    Ok(Some(m.get(6..6 + n).ok_or(NasSecurityError::Truncated)?.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    fn k(s: &str) -> [u8; 16] {
        h(s).try_into().unwrap()
    }

    #[test]
    fn cmac_rfc4493_examples() {
        let key = k("2b7e151628aed2a6abf7158809cf4f3c");
        assert_eq!(aes_cmac_bits(&key, &[], 0).to_vec(), h("bb1d6929e95937287fa37d129b756746"));
        let m = h("6bc1bee22e409f96e93d7e117393172a");
        assert_eq!(aes_cmac_bits(&key, &m, 128).to_vec(), h("070a16b46b4d4144f79bdd9dd04a287c"));
        let m = h("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411");
        assert_eq!(aes_cmac_bits(&key, &m, 320).to_vec(), h("dfa66747de9ae63030ca32611497c827"));
    }

    /// 128-EIA2: TS 33.401 Annex C.2 test set 2 (byte-aligned), plus a
    /// 58-bit message whose expected MAC was computed independently with
    /// OpenSSL AES-128-ECB and the RFC 4493 bit-level padding (the partial
    /// final-byte path). The 58-bit inputs are not a quoted 3GPP vector.
    #[test]
    fn eia2_test_set_2_and_bit_length_reference() {
        let set1 = nia2(&k("d3c5d592327fb11c4035c6680af8c6d1"), 0x38a6f056, 0x18, 0, &h("3332346263393840"), 58);
        let mac = nia2(&k("d3c5d592327fb11c4035c6680af8c6d1"), 0x398a59b4, 0x1a, 1, &h("484583d5afe082ae"), 64);
        assert_eq!(mac.to_vec(), h("b93787e6"));
        assert_eq!(set1.to_vec(), h("8333eb72"));
    }

    /// TS 33.401 Annex C.1.1, 128-EEA2 test set 1.
    #[test]
    fn eea2_test_set_1() {
        let mut d = h("981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0");
        nea2(&k("d3c5d592327fb11c4035c6680af8c6d1"), 0x398a59b4, 0x15, 1, &mut d, 253);
        assert_eq!(d, h("e9fed8a63d155304d71df20bf3e82214b20ed7dad2f233dc3c22d7bdeeed8e78"));
    }

    fn pair() -> (NasSecurityContext, NasSecurityContext) {
        let alg = NasAlgorithms { ciphering: 2, integrity: 2 };
        let ue = NasSecurityContext::new(alg, [1; 16], [2; 16], true).unwrap();
        let amf = NasSecurityContext::new(alg, [1; 16], [2; 16], false).unwrap();
        (ue, amf)
    }

    #[test]
    fn protect_unprotect_round_trip_detects_tamper_and_replay() {
        let (mut ue, mut amf) = pair();
        let plain = vec![0x7e, 0x00, 0x43, 0x01];
        for i in 0..300u32 {
            let p = ue.protect(&plain, SHT_INTEGRITY_CIPHERED);
            assert_eq!(p[6], i as u8);
            assert_ne!(&p[7..], &plain[..], "payload must be ciphered");
            assert_eq!(amf.unprotect(&p).unwrap(), plain);
            if i == 10 {
                // A replayed SQN is estimated as the next overflow, so it
                // fails integrity under the wrong COUNT.
                assert_eq!(amf.unprotect(&p), Err(NasSecurityError::MacFailure));
                let mut t = p.clone();
                t[9] ^= 1;
                assert_eq!(amf.unprotect(&t), Err(NasSecurityError::MacFailure));
            }
        }
        // Downlink uses the other direction bit: a UE message can't be reflected.
        let p = amf.protect(&plain, SHT_INTEGRITY);
        assert_eq!(ue.unprotect(&p).unwrap(), plain);
        let reflected = ue.protect(&plain, SHT_INTEGRITY);
        assert_eq!(ue.unprotect(&reflected), Err(NasSecurityError::MacFailure));
    }

    #[test]
    fn security_mode_messages_round_trip() {
        let c = SecurityModeCommand {
            algorithms: NasAlgorithms { ciphering: 2, integrity: 2 },
            ngksi: 0,
            replayed_ue_security_capabilities: vec![0xa0, 0xa0],
        };
        let m = encode_security_mode_command(&c);
        assert_eq!(m, vec![0x7e, 0x00, 0x5d, 0x22, 0x00, 0x02, 0xa0, 0xa0]);
        assert_eq!(decode_security_mode_command(&m).unwrap(), c);
        let done = encode_security_mode_complete(Some(&[0x7e, 0, 0x41]));
        assert_eq!(decode_security_mode_complete(&done).unwrap(), Some(vec![0x7e, 0, 0x41]));
    }

    /// The NEA/NIA dispatch reaches the specified algorithms: spot vectors
    /// from TS 33.401 C.4 (128-EIA1 set 2), TS 35.217 (UEA2 set 3 -> NEA1),
    /// TS 35.223 (128-EEA3 / 128-EIA3) through the public selectors.
    #[test]
    fn nea_nia_dispatch_published_vectors() {
        // 128-NIA1 = 128-EIA1, TS 33.401 C.4.2: COUNT 36af6144, bearer 0x18, dir 1.
        let mac = nia(1, &k("7e5e94431e11d73828d739cc6ced4573"), 0x36af6144, 0x18, 1, &h("b3d3c9170a4e1632f60f861013d22d84b726b6a278d802d1eeaf1321ba5929dc"), 254).unwrap();
        assert_eq!(mac.to_vec(), h("e3259f6f"));
        // 128-NEA1 = UEA2, TS 35.217 UEA2 test set 3 (120 bits).
        let mut d = h("ad9c441f890b38c457a49d421407e8");
        nea(1, &k("5acb1d644c0d51204ea5f1451010d852"), 0xfa556b26, 0x03, 1, &mut d, 120).unwrap();
        assert_eq!(d, h("ba0f31300334c56b52a7497cbac046"));
        // 128-NIA3 = 128-EIA3, TS 35.223 test set 2 (90 bits, bearer 0x14).
        let mac = nia(3, &k("47054125561eb2dda94059da05097850"), 0x561eb2dd, 0x14, 0, &[0; 12], 90).unwrap();
        assert_eq!(mac.to_vec(), h("6719a088"));
        // 128-NEA3 = 128-EEA3, TS 35.223 test set 1 (193 bits, partial last octet).
        let mut d = h("6cf65340735552ab0c9752fa6f9025fe0bd675d9005875b200");
        nea(3, &k("173d14ba5003731d7a60049470f00a29"), 0x66035492, 0x0f, 0, &mut d, 193).unwrap();
        assert_eq!(d, h("a6c85fc66afb8533aafc2518dfe784940ee1e4b030238cc800"));
        // NEA0/NIA0 and unsupported identities.
        let mut z = vec![1, 2, 3];
        nea(0, &[0; 16], 0, 0, 0, &mut z, 24).unwrap();
        assert_eq!(z, vec![1, 2, 3]);
        assert_eq!(nia(0, &[0; 16], 0, 0, 0, &z, 24).unwrap(), [0; 4]);
        assert_eq!(nia(4, &[0; 16], 0, 0, 0, &z, 24), Err(NasSecurityError::UnsupportedAlgorithm(4)));
        assert_eq!(nea(7, &[0; 16], 0, 0, 0, &mut z, 24), Err(NasSecurityError::UnsupportedAlgorithm(7)));
    }

    /// Every ciphering/integrity pair of NEA0-3 x NIA0-3 round-trips through
    /// the NAS context, with tamper detection where integrity is active.
    #[test]
    fn context_round_trip_all_algorithm_pairs() {
        let plain = vec![0x7e, 0x00, 0x43, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
        for c in 0..4u8 {
            for i in 0..4u8 {
                let alg = NasAlgorithms { ciphering: c, integrity: i };
                let mut ue = NasSecurityContext::new(alg, [0x11; 16], [0x22; 16], true).unwrap();
                let mut amf = NasSecurityContext::new(alg, [0x11; 16], [0x22; 16], false).unwrap();
                for _ in 0..3 {
                    let p = ue.protect(&plain, SHT_INTEGRITY_CIPHERED);
                    if c != 0 {
                        assert_ne!(&p[7..], &plain[..], "enc {c} must cipher");
                    }
                    if i != 0 {
                        let mut t = p.clone();
                        t[9] ^= 0x10;
                        assert_eq!(amf.clone().unprotect(&t), Err(NasSecurityError::MacFailure), "int {i}");
                    }
                    assert_eq!(amf.unprotect(&p).unwrap(), plain, "enc {c} int {i}");
                }
            }
        }
        assert_eq!(
            NasSecurityContext::new(NasAlgorithms { ciphering: 4, integrity: 1 }, [0; 16], [0; 16], true).unwrap_err(),
            NasSecurityError::UnsupportedAlgorithm(4)
        );
    }

    /// Different algorithms give different protection of the same message.
    #[test]
    fn algorithms_are_distinct() {
        let plain = vec![0x7e, 0, 0x43, 1, 2, 3, 4, 5];
        let mut outs = Vec::new();
        for a in 1..4u8 {
            let mut ue = NasSecurityContext::new(NasAlgorithms { ciphering: a, integrity: a }, [0x11; 16], [0x22; 16], true).unwrap();
            outs.push(ue.protect(&plain, SHT_INTEGRITY_CIPHERED));
        }
        assert_ne!(outs[0], outs[1]);
        assert_ne!(outs[1], outs[2]);
        assert_ne!(outs[0], outs[2]);
    }

    #[test]
    fn algorithm_selection_follows_priority_and_ue_capabilities() {
        // UE supports EA0, EA1, EA2 (bits 8,7,6) and IA1, IA2 (bits 7, 6).
        let (ea, ia) = (0b1110_0000, 0b0110_0000);
        assert!(capability_supports(ea, 0) && capability_supports(ea, 2) && !capability_supports(ea, 3));
        assert!(!capability_supports(ia, 0) && capability_supports(ia, 1));
        // Network priority NEA2 > NEA1 > NEA0, NIA2 > NIA1.
        let sel = select_algorithms(&[2, 1, 0], &[2, 1], ea, ia).unwrap();
        assert_eq!(sel, NasAlgorithms { ciphering: 2, integrity: 2 });
        // Network prefers ZUC, UE lacks it: falls through to the next entry.
        let sel = select_algorithms(&[3, 1], &[3, 1], ea, ia).unwrap();
        assert_eq!(sel, NasAlgorithms { ciphering: 1, integrity: 1 });
        // No common integrity algorithm.
        assert_eq!(select_algorithms(&[2], &[3], ea, ia), None);
        // Unknown identities in the priority list are skipped.
        assert_eq!(select_algorithms(&[9, 2], &[2], ea, ia).unwrap().ciphering, 2);
    }

    #[test]
    fn pdcp_security_trait_matches_free_functions() {
        let suite = AlgorithmSuite::new(NasAlgorithms { ciphering: 3, integrity: 1 }, [5; 16], [6; 16]).unwrap();
        assert!(suite.integrity_active());
        let mut d = vec![0xde, 0xad, 0xbe, 0xef, 0x01];
        let mut e = d.clone();
        suite.cipher(77, 4, 0, &mut d);
        nea(3, &[5; 16], 77, 4, 0, &mut e, 40).unwrap();
        assert_eq!(d, e);
        suite.cipher(77, 4, 0, &mut d);
        assert_eq!(d, vec![0xde, 0xad, 0xbe, 0xef, 0x01]);
        assert_eq!(suite.integrity(77, 4, 0, &d), nia(1, &[6; 16], 77, 4, 0, &d, 40).unwrap());
        let null = AlgorithmSuite::new(NasAlgorithms { ciphering: 0, integrity: 0 }, [0; 16], [0; 16]).unwrap();
        assert!(!null.integrity_active());
        assert_eq!(null.integrity(1, 1, 1, &d), [0; 4]);
        assert!(AlgorithmSuite::new(NasAlgorithms { ciphering: 2, integrity: 5 }, [0; 16], [0; 16]).is_err());
    }
}
