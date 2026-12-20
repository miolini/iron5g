//! 5G NAS security context for the procedure machines (TS 24.501 4.4, TS 33.501 6.4).
//!
//! Wire format and algorithms are those of `nas_security` (`nea`/`nia`); this context additionally exposes the NAS
//! COUNT used for each message so the partially ciphered initial NAS message (4.4.6: NAS message container ciphered
//! with the COUNT of the carrying message) and K_gNB derivation (TS 33.501 A.9, uplink NAS COUNT) can be built.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::kdf5g::{k_nas, NasKeyType};
use crate::nas_security::{nea, nia, NasAlgorithms, BEARER_3GPP, DIR_DOWNLINK, DIR_UPLINK};
use crate::nas_ie::{SEC_INTEGRITY, SEC_INTEGRITY_CIPHERED, SEC_INTEGRITY_CIPHERED_NEW_CTX, SEC_INTEGRITY_NEW_CTX};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SecError {
    Truncated,
    WrongHeader,
    MacFailure,
    Replay,
    Algorithm,
}

/// One 5G NAS security context (keys derived from K_AMF, ngKSI, selected algorithms, both NAS COUNTs).
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sec5g {
    pub ngksi: u8,
    pub algorithms: NasAlgorithms,
    k_amf: [u8; 32],
    k_enc: [u8; 16],
    k_int: [u8; 16],
    /// Next NAS COUNT of messages this entity sends.
    tx_count: u32,
    /// Highest accepted NAS COUNT of received messages.
    rx_last: Option<u32>,
    /// True for the UE side (sends uplink, receives downlink).
    ue_side: bool,
    /// NAS connection identifier used as BEARER (TS 33.501 6.4.3.1): None = 0x01 (3GPP access); 0x02 for non-3GPP access
    /// (N3IWF, docs/n3iwf.md). Not in snapshots (a restored context is a 3GPP one).
    #[cfg_attr(feature = "snap", snap(skip))]
    bearer_override: Option<u8>,
}

/// Result of unprotecting a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unprotected {
    pub plain: Vec<u8>,
    pub sec_hdr: u8,
    /// NAS COUNT the sender used.
    pub count: u32,
}

impl Sec5g {
    pub fn new(k_amf: [u8; 32], ngksi: u8, algorithms: NasAlgorithms, ue_side: bool) -> Result<Sec5g, SecError> {
        if algorithms.ciphering > 3 || algorithms.integrity > 3 {
            return Err(SecError::Algorithm);
        }
        Ok(Sec5g {
            ngksi,
            algorithms,
            k_amf,
            k_enc: k_nas(&k_amf, NasKeyType::Encryption, algorithms.ciphering),
            k_int: k_nas(&k_amf, NasKeyType::Integrity, algorithms.integrity),
            tx_count: 0,
            rx_last: None,
            ue_side,
            bearer_override: None,
        })
    }

    pub fn k_amf(&self) -> &[u8; 32] {
        &self.k_amf
    }

    /// BEARER of this context's NAS connection (0x01 3GPP, 0x02 non-3GPP).
    pub fn bearer(&self) -> u8 {
        self.bearer_override.unwrap_or(BEARER_3GPP)
    }

    /// Use the non-3GPP NAS connection (identifier 0x02) for integrity and ciphering (TS 33.501 6.4.3.1).
    pub fn set_bearer(&mut self, bearer: u8) {
        self.bearer_override = (bearer != BEARER_3GPP).then_some(bearer);
    }

    pub fn tx_dir(&self) -> u8 {
        if self.ue_side { DIR_UPLINK } else { DIR_DOWNLINK }
    }

    pub fn rx_dir(&self) -> u8 {
        1 - self.tx_dir()
    }

    /// COUNT the next transmitted message will carry.
    pub fn next_tx_count(&self) -> u32 {
        self.tx_count
    }

    /// Highest accepted received COUNT.
    pub fn rx_count(&self) -> Option<u32> {
        self.rx_last
    }

    fn mac(&self, count: u32, dir: u8, data: &[u8]) -> [u8; 4] {
        nia(self.algorithms.integrity, &self.k_int, count, self.bearer(), dir, data, data.len() * 8).unwrap_or([0; 4])
    }

    /// Cipher or decipher `data` for `count` and direction `dir` (NEA is symmetric).
    pub fn cipher(&self, count: u32, dir: u8, data: &mut [u8]) {
        let bits = data.len() * 8;
        let _ = nea(self.algorithms.ciphering, &self.k_enc, count, self.bearer(), dir, data, bits);
    }

    /// Protect `plain` with security header type `sht` (1-4); returns the wire PDU.
    pub fn protect(&mut self, plain: &[u8], sht: u8) -> Vec<u8> {
        let count = self.tx_count;
        self.tx_count = self.tx_count.wrapping_add(1);
        let mut body = plain.to_vec();
        if matches!(sht, SEC_INTEGRITY_CIPHERED | SEC_INTEGRITY_CIPHERED_NEW_CTX) {
            self.cipher(count, self.tx_dir(), &mut body);
        }
        let mut covered = vec![count as u8];
        covered.extend_from_slice(&body);
        let mac = self.mac(count, self.tx_dir(), &covered);
        let mut out = vec![0x7e, sht];
        out.extend_from_slice(&mac);
        out.extend_from_slice(&covered);
        out
    }

    /// Verify and decipher a protected PDU. On success the receive COUNT advances; a replayed or
    /// stale COUNT is rejected.
    pub fn unprotect(&mut self, msg: &[u8]) -> Result<Unprotected, SecError> {
        let (u, count) = self.check(msg)?;
        self.rx_last = Some(count);
        Ok(u)
    }

    /// Like [`Self::unprotect`] but does not advance the receive COUNT (used to validate an initial NAS message
    /// before deciding to adopt the context).
    pub fn verify(&self, msg: &[u8]) -> Result<Unprotected, SecError> {
        self.check(msg).map(|x| x.0)
    }

    pub fn accept_count(&mut self, count: u32) {
        self.rx_last = Some(count);
    }

    fn check(&self, msg: &[u8]) -> Result<(Unprotected, u32), SecError> {
        if msg.len() < 7 {
            return Err(SecError::Truncated);
        }
        let sht = msg[1] & 0x0f;
        if msg[0] != 0x7e || !(SEC_INTEGRITY..=SEC_INTEGRITY_CIPHERED_NEW_CTX).contains(&sht) {
            return Err(SecError::WrongHeader);
        }
        let sn = u32::from(msg[6]);
        let count = match self.rx_last {
            None => sn,
            Some(last) => {
                let c = (last & !0xff) | sn;
                if c <= last { c + 0x100 } else { c }
            }
        };
        let mac: [u8; 4] = msg[2..6].try_into().unwrap();
        if self.mac(count, self.rx_dir(), &msg[6..]) != mac {
            return Err(SecError::MacFailure);
        }
        if self.rx_last.is_some_and(|l| count <= l) {
            return Err(SecError::Replay);
        }
        let mut body = msg[7..].to_vec();
        if matches!(sht, SEC_INTEGRITY_CIPHERED | SEC_INTEGRITY_CIPHERED_NEW_CTX) {
            self.cipher(count, self.rx_dir(), &mut body);
        }
        Ok((Unprotected { plain: body, sec_hdr: sht, count }, count))
    }

    /// SHT "integrity protected with new security context" is only valid for the Security Mode Command.
    pub fn is_new_ctx(sht: u8) -> bool {
        matches!(sht, SEC_INTEGRITY_NEW_CTX | SEC_INTEGRITY_CIPHERED_NEW_CTX)
    }
}
