//! 5G ProSe Sidelink (PC5) & Layer-3 UE-to-Network (U2N) Relay (3GPP TS 23.304, TS 24.554, TS 33.503):
//! * Model A/B Direct Discovery (`ProSeBeacon` with HMAC-authenticated ProSe Application Code)
//! * PC5-S Control Plane (`DirectCommRequest`, `DirectSmc`, `DirectSmcComplete`, `DirectCommAccept`)
//! * TS 33.503 Security (`PGK` -> `K_NRP` -> `K_NRP_enc` / `K_NRP_int`) + encrypted PC5 frame protection
//! * Off-network distributed floor control (TS 24.380 Clause 7) & Layer-3 U2N Relay (`RelayServiceCode`).

#[allow(unused_imports)]
use crate::prelude::*;

use crate::crypto::{aes128_ctr, ct_eq, hmac_sha256};

/// Direct Discovery beacon (Model A announcement / Model B solicitation, TS 24.554).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProSeBeacon {
    pub src_l2_id: u32,
    pub app_code: [u8; 8],
    /// Non-zero when this peer advertises Layer-3 UE-to-Network (U2N) Relay service (RSC).
    pub relay_service_code: Option<u32>,
    pub mac: [u8; 8],
}

impl ProSeBeacon {
    pub fn sign(pgk: &[u8; 32], src_l2_id: u32, app_code: [u8; 8], relay_service_code: Option<u32>) -> Self {
        let mut m = src_l2_id.to_be_bytes().to_vec();
        m.extend_from_slice(&app_code);
        m.extend_from_slice(&relay_service_code.unwrap_or(0).to_be_bytes());
        let tag = hmac_sha256(pgk, &m);
        let mac: [u8; 8] = tag[..8].try_into().unwrap();
        Self { src_l2_id, app_code, relay_service_code, mac }
    }

    pub fn verify(&self, pgk: &[u8; 32]) -> bool {
        let expected = Self::sign(pgk, self.src_l2_id, self.app_code, self.relay_service_code);
        ct_eq(&self.mac, &expected.mac)
    }
}

/// PC5-S Control Plane signalling messages (TS 24.554 §8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pc5Signalling {
    DirectCommRequest { src_l2_id: u32, dst_l2_id: u32, nonce1: [u8; 16], rsc: Option<u32> },
    DirectSmc { nonce2: [u8; 16], k_nrp_id: u32 },
    DirectSmcComplete { k_nrp_id: u32 },
    DirectCommAccept { assigned_remote_ip6: Option<[u8; 16]> },
}

/// TS 33.503 §6.2 PC5 security context derived from ProSe Group Key (`PGK`) + nonces.
#[derive(Debug, Clone)]
pub struct Pc5Security {
    pub k_nrp_enc: [u8; 16],
    pub k_nrp_int: [u8; 32],
    tx_cnt: u32,
}

impl Pc5Security {
    pub fn derive(pgk: &[u8; 32], nonce1: &[u8; 16], nonce2: &[u8; 16]) -> Self {
        let mut s = Vec::with_capacity(32);
        s.extend_from_slice(nonce1);
        s.extend_from_slice(nonce2);
        let k_nrp = hmac_sha256(pgk, &s);
        let enc_full = hmac_sha256(&k_nrp, b"PC5-K-NRP-ENC");
        let mut k_nrp_enc = [0u8; 16];
        k_nrp_enc.copy_from_slice(&enc_full[..16]);
        let k_nrp_int = hmac_sha256(&k_nrp, b"PC5-K-NRP-INT");
        Self { k_nrp_enc, k_nrp_int, tx_cnt: 0 }
    }

    /// Encrypt and integrity-protect a PC5-U payload (Opus voice, MCVideo, MCData, or relayed IPv6).
    pub fn protect(&mut self, plain: &[u8]) -> Vec<u8> {
        self.tx_cnt = self.tx_cnt.wrapping_add(1);
        let mut iv = [0u8; 16];
        iv[..4].copy_from_slice(&self.tx_cnt.to_be_bytes());
        let mut ct = plain.to_vec();
        aes128_ctr(&self.k_nrp_enc, &iv, &mut ct);
        let mut out = Vec::with_capacity(4 + ct.len() + 8);
        out.extend_from_slice(&self.tx_cnt.to_be_bytes());
        out.extend_from_slice(&ct);
        let mac = hmac_sha256(&self.k_nrp_int, &out);
        out.extend_from_slice(&mac[..8]);
        out
    }

    pub fn unprotect(&self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 12 {
            return None;
        }
        let (body, mac) = frame.split_at(frame.len() - 8);
        let expected = hmac_sha256(&self.k_nrp_int, body);
        if !ct_eq(&expected[..8], mac) {
            return None;
        }
        let mut iv = [0u8; 16];
        iv[..4].copy_from_slice(&body[..4]);
        let mut pt = body[4..].to_vec();
        aes128_ctr(&self.k_nrp_enc, &iv, &mut pt);
        Some(pt)
    }
}

/// Off-network distributed floor arbitration (TS 24.380 Clause 7): highest priority (then lowest L2 ID) wins.
#[derive(Debug, Clone, Default)]
pub struct OffNetFloor {
    pub holder: Option<(u32, u8)>, // (l2_id, priority)
}

impl OffNetFloor {
    pub fn request(&mut self, l2_id: u32, priority: u8) -> bool {
        match self.holder {
            None => {
                self.holder = Some((l2_id, priority));
                true
            }
            Some((cur_id, cur_prio)) if priority > cur_prio || (priority == cur_prio && l2_id < cur_id) => {
                self.holder = Some((l2_id, priority));
                true
            }
            _ => false,
        }
    }

    pub fn release(&mut self, l2_id: u32) {
        if self.holder.is_some_and(|(id, _)| id == l2_id) {
            self.holder = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prose_discovery_pc5_security_and_offnet_floor() {
        let pgk = [0x77u8; 32];
        let b = ProSeBeacon::sign(&pgk, 0x1001, *b"SW-MCX01", Some(0x00_00_57));
        assert!(b.verify(&pgk));
        assert!(!b.verify(&[0x78u8; 32]));

        let mut tx = Pc5Security::derive(&pgk, &[1; 16], &[2; 16]);
        let rx = Pc5Security::derive(&pgk, &[1; 16], &[2; 16]);
        let enc = tx.protect(b"off-grid opus voice frame");
        assert_eq!(rx.unprotect(&enc).unwrap(), b"off-grid opus voice frame");

        let mut floor = OffNetFloor::default();
        assert!(floor.request(0x1002, 100));
        assert!(!floor.request(0x1003, 100)); // higher L2 ID loses tie
        assert!(floor.request(0x1001, 200));  // higher priority preempts
        floor.release(0x1001);
        assert!(floor.holder.is_none());
    }
}
