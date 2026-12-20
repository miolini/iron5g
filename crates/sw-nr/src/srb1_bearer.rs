//! Stateful SRB1 bearer: RRC SDU ↔ PDCP (TS 38.323, with AS security once
//! activated) ↔ RLC AM (TS 38.322, segmentation + STATUS/ARQ) ↔ MAC subPDU
//! on LCID 1 (TS 38.321 §6.1.2, R/F/LCID/L with 8- or 16-bit L) padded to a
//! transport-block size.
//!
//! One RLC PDU per transport block; STATUS PDUs travel on the same logical
//! channel. The PHY transport-block carriage, HARQ, and scheduling are the
//! caller's; this module produces and consumes transport-block bytes.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::pdcp::{PdcpError, PdcpSecurity, PdcpSrb};
use crate::rlc_am::{AmRx, AmSnLen, AmTx, RlcAmError};

pub const LCID_SRB1: u8 = 1;
const LCID_PADDING: u8 = 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Srb1BearerError {
    Pdcp(PdcpError),
    Rlc(RlcAmError),
    TransportBlockTooSmall,
    InvalidMac,
}

impl From<PdcpError> for Srb1BearerError {
    fn from(e: PdcpError) -> Self {
        Srb1BearerError::Pdcp(e)
    }
}
impl From<RlcAmError> for Srb1BearerError {
    fn from(e: RlcAmError) -> Self {
        Srb1BearerError::Rlc(e)
    }
}

/// Wrap one MAC SDU for LCID 1 and pad to `tb_bytes` (§6.1.2; LCID 63 padding).
pub fn encode_dcch_mac_pdu(sdu: &[u8], tb_bytes: usize) -> Result<Vec<u8>, Srb1BearerError> {
    let mut pdu = if sdu.len() < 256 {
        vec![LCID_SRB1, sdu.len() as u8]
    } else {
        let n = u16::try_from(sdu.len()).map_err(|_| Srb1BearerError::TransportBlockTooSmall)?;
        vec![0x40 | LCID_SRB1, (n >> 8) as u8, n as u8]
    };
    pdu.extend_from_slice(sdu);
    if pdu.len() > tb_bytes {
        return Err(Srb1BearerError::TransportBlockTooSmall);
    }
    if pdu.len() < tb_bytes {
        pdu.push(LCID_PADDING);
    }
    pdu.resize(tb_bytes, 0);
    Ok(pdu)
}

pub fn decode_dcch_mac_pdu(tb: &[u8]) -> Result<Vec<u8>, Srb1BearerError> {
    let h = *tb.first().ok_or(Srb1BearerError::InvalidMac)?;
    if h & 0x80 != 0 || h & 0x3f != LCID_SRB1 {
        return Err(Srb1BearerError::InvalidMac);
    }
    let (len, start) = if h & 0x40 == 0 {
        (usize::from(*tb.get(1).ok_or(Srb1BearerError::InvalidMac)?), 2)
    } else {
        (usize::from(u16::from_be_bytes([*tb.get(1).ok_or(Srb1BearerError::InvalidMac)?, *tb.get(2).ok_or(Srb1BearerError::InvalidMac)?])), 3)
    };
    let end = start + len;
    if len == 0 || end > tb.len() {
        return Err(Srb1BearerError::InvalidMac);
    }
    if end < tb.len() && (tb[end] != LCID_PADDING || tb[end + 1..].iter().any(|&b| b != 0)) {
        return Err(Srb1BearerError::InvalidMac);
    }
    Ok(tb[start..end].to_vec())
}

/// MAC subheader bytes for an SDU of `len` octets.
fn mac_overhead(len: usize) -> usize {
    if len < 256 { 2 } else { 3 }
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]

pub struct Srb1Bearer {
    pdcp: PdcpSrb,
    rlc_tx: AmTx,
    rlc_rx: AmRx,
    tb_bytes: usize,
}

impl Srb1Bearer {
    /// `uplink_sender` is true for the UE side. Security starts as NIA0/NEA0.
    pub fn new(uplink_sender: bool, tb_bytes: usize) -> Self {
        let null = PdcpSecurity { ciphering: 0, integrity: 0, k_enc: [0; 16], k_int: [0; 16], rb_identity: 1 };
        Self {
            pdcp: PdcpSrb::new(null, uplink_sender),
            rlc_tx: AmTx::new(AmSnLen::Twelve),
            rlc_rx: AmRx::new(AmSnLen::Twelve),
            tb_bytes,
        }
    }

    pub fn set_security(&mut self, sec: PdcpSecurity) {
        self.pdcp.set_security(sec);
    }

    fn max_rlc_pdu(&self) -> usize {
        // Leave room for the MAC subheader and one padding subheader octet.
        self.tb_bytes.saturating_sub(mac_overhead(self.tb_bytes) + 1)
    }

    /// Transport blocks carrying one RRC message.
    pub fn send(&mut self, rrc: &[u8]) -> Result<Vec<Vec<u8>>, Srb1BearerError> {
        let pdcp = self.pdcp.protect(rrc)?;
        let max = self.max_rlc_pdu();
        self.rlc_tx
            .send(&pdcp, max)?
            .into_iter()
            .map(|p| encode_dcch_mac_pdu(&p, self.tb_bytes))
            .collect()
    }

    /// Process one received transport block. Returns delivered RRC messages
    /// and any transport blocks to send in reply (STATUS or retransmissions).
    pub fn receive(&mut self, tb: &[u8]) -> Result<(Vec<Vec<u8>>, Vec<Vec<u8>>), Srb1BearerError> {
        let rlc = decode_dcch_mac_pdu(tb)?;
        let mut delivered = Vec::new();
        let mut reply = Vec::new();
        if rlc[0] & 0x80 == 0 {
            // RLC control PDU (STATUS): free acknowledged SDUs, resend NACKed.
            let max = self.max_rlc_pdu();
            for p in self.rlc_tx.on_status(&rlc, max)? {
                reply.push(encode_dcch_mac_pdu(&p, self.tb_bytes)?);
            }
        } else if let Some(pdcp) = self.rlc_rx.receive(&rlc)? {
            // TS 38.323 5.2.2.1: RLC AM delivers out of order across HARQ processes; PDCP reorders
            delivered.extend(self.pdcp.receive(&pdcp)?);
        }
        if self.rlc_rx.status_requested() {
            reply.push(encode_dcch_mac_pdu(&self.rlc_rx.build_status(), self.tb_bytes)?);
        }
        Ok((delivered, reply))
    }

    /// As [`Srb1Bearer::receive`], with the PDCP key chosen from the received SDU (`PdcpSrb::receive_keyed`: the
    /// RRCReestablishment, TS 38.331 5.3.7.5). `keys` is called at most once, for a PDCP data PDU completed by RLC.
    pub fn receive_keyed(&mut self, tb: &[u8], keys: impl FnOnce(&[u8]) -> Option<PdcpSecurity>) -> Result<(Vec<Vec<u8>>, Vec<Vec<u8>>), Srb1BearerError> {
        let rlc = decode_dcch_mac_pdu(tb)?;
        if rlc[0] & 0x80 == 0 {
            return self.receive(tb);
        }
        let mut delivered = Vec::new();
        let mut reply = Vec::new();
        if let Some(pdcp) = self.rlc_rx.receive(&rlc)? {
            delivered.extend(self.pdcp.receive_keyed(&pdcp, keys)?);
        }
        if self.rlc_rx.status_requested() {
            reply.push(encode_dcch_mac_pdu(&self.rlc_rx.build_status(), self.tb_bytes)?);
        }
        Ok((delivered, reply))
    }

    pub fn unacknowledged(&self) -> usize {
        self.rlc_tx.outstanding()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Move TBs between the two ends until quiet; `drop` loses matching TBs once.
    fn exchange(a: &mut Srb1Bearer, b: &mut Srb1Bearer, tbs: Vec<Vec<u8>>, drop_nth: Option<usize>) -> Vec<Vec<u8>> {
        let mut to_b = tbs;
        let mut to_a: Vec<Vec<u8>> = Vec::new();
        let mut got = Vec::new();
        let mut n = 0;
        for _ in 0..32 {
            for tb in to_b.drain(..) {
                n += 1;
                if Some(n) == drop_nth {
                    continue;
                }
                let (d, r) = b.receive(&tb).unwrap();
                got.extend(d);
                to_a.extend(r);
            }
            for tb in to_a.drain(..) {
                let (_, r) = a.receive(&tb).unwrap();
                to_b.extend(r);
            }
            if to_b.is_empty() {
                break;
            }
        }
        got
    }

    #[test]
    fn mac_subheader_forms() {
        let small = encode_dcch_mac_pdu(&[1, 2], 6).unwrap();
        assert_eq!(small, vec![0x01, 0x02, 1, 2, 0x3f, 0]);
        assert_eq!(decode_dcch_mac_pdu(&small).unwrap(), vec![1, 2]);
        let big = encode_dcch_mac_pdu(&[7; 300], 303).unwrap();
        assert_eq!(&big[..3], &[0x41, 0x01, 0x2c]);
        assert_eq!(decode_dcch_mac_pdu(&big).unwrap(), vec![7; 300]);
    }

    #[test]
    fn segments_secures_and_recovers_loss() {
        let mut ue = Srb1Bearer::new(true, 24);
        let mut gnb = Srb1Bearer::new(false, 24);
        let sec = PdcpSecurity { ciphering: 2, integrity: 2, k_enc: [5; 16], k_int: [6; 16], rb_identity: 1 };
        ue.set_security(sec.clone());
        gnb.set_security(sec);
        let msg: Vec<u8> = (0..100).collect();
        let tbs = gnb.send(&msg).unwrap();
        assert!(tbs.len() > 4, "must segment into several TBs");
        // Lose the second TB; the poll on the last segment triggers STATUS,
        // the NACK triggers retransmission, and the message is delivered.
        let got = exchange(&mut gnb, &mut ue, tbs, Some(2));
        assert_eq!(got, vec![msg]);
        assert_eq!(gnb.unacknowledged(), 0);
    }
}
