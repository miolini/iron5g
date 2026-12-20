//! Data radio bearer and the gNB user-plane relay.
//!
//! DRB stack: IP packet ↔ PDCP DRB Data PDU (18-bit SN, 128-NEA2 ciphering
//! of the data part with K_UPenc, TS 38.323 §§5.8, 6.2.2.3) ↔ RLC UM
//! (12-bit SN, segmentation, TS 38.322 §5.2.3) ↔ MAC subPDU on a DRB
//! logical channel (LCID 4 by default; R/F/LCID/L, TS 38.321 §6.1.2) padded
//! to a transport-block size. SDAP is configured absent (no SDAP header),
//! which TS 37.324 allows for a DRB with a single QoS flow.
//!
//! `GnbUserPlane` relays between a DRB and the N3 GTP-U tunnel (TS 29.281
//! with the TS 38.415 PDU Session Container carrying the QFI).

#[allow(unused_imports)]
use crate::prelude::*;

use crate::gtpu::{GtpUPdu, PduSessionContainer, PduSessionDirection};
use crate::pdcp::{PdcpError, PdcpRx, PdcpSecurity, PdcpSnLen, PdcpTx};
use crate::rlc_um::{RlcUmError, SnLen, UmRx, UmTx};

pub const LCID_DRB1: u8 = 4;
/// PDCP t-Reordering (TS 38.323 5.2.2.2) in 0.5 ms radio slots: 100 ms.
/// TBD: the real value is an RRC-configured network parameter.
pub const T_REORDERING_SLOTS: u32 = 200;
const LCID_PADDING: u8 = 63;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum DrbError {
    Pdcp(PdcpError),
    Rlc(RlcUmError),
    TransportBlockTooSmall,
    InvalidMac,
    Gtpu(String),
    WrongTunnel(u32),
}

impl From<PdcpError> for DrbError {
    fn from(e: PdcpError) -> Self {
        DrbError::Pdcp(e)
    }
}
impl From<RlcUmError> for DrbError {
    fn from(e: RlcUmError) -> Self {
        DrbError::Rlc(e)
    }
}

pub fn encode_mac_sdu(lcid: u8, sdu: &[u8], tb_bytes: usize) -> Result<Vec<u8>, DrbError> {
    let mut pdu = if sdu.len() < 256 {
        vec![lcid & 0x3f, sdu.len() as u8]
    } else {
        let n = u16::try_from(sdu.len()).map_err(|_| DrbError::TransportBlockTooSmall)?;
        vec![0x40 | (lcid & 0x3f), (n >> 8) as u8, n as u8]
    };
    pdu.extend_from_slice(sdu);
    if pdu.len() > tb_bytes {
        return Err(DrbError::TransportBlockTooSmall);
    }
    if pdu.len() < tb_bytes {
        pdu.push(LCID_PADDING);
    }
    pdu.resize(tb_bytes, 0);
    Ok(pdu)
}

pub fn decode_mac_sdu(lcid: u8, tb: &[u8]) -> Result<Vec<u8>, DrbError> {
    let h = *tb.first().ok_or(DrbError::InvalidMac)?;
    if h & 0x80 != 0 || h & 0x3f != lcid {
        return Err(DrbError::InvalidMac);
    }
    let (len, start) = if h & 0x40 == 0 {
        (usize::from(*tb.get(1).ok_or(DrbError::InvalidMac)?), 2)
    } else {
        let b = tb.get(1..3).ok_or(DrbError::InvalidMac)?;
        (usize::from(u16::from_be_bytes([b[0], b[1]])), 3)
    };
    let end = start + len;
    if len == 0 || end > tb.len() {
        return Err(DrbError::InvalidMac);
    }
    if end < tb.len() && (tb[end] != LCID_PADDING || tb[end + 1..].iter().any(|&b| b != 0)) {
        return Err(DrbError::InvalidMac);
    }
    Ok(tb[start..end].to_vec())
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]

pub struct DrbBearer {
    lcid: u8,
    pdcp_tx: PdcpTx,
    pdcp_rx: PdcpRx,
    rlc_tx: UmTx,
    rlc_rx: UmRx,
    tb_bytes: usize,
    /// Slot at which the PDCP receiver first buffered behind a gap.
    reorder_since: Option<u32>,
    /// PDCP t-Reordering in 0.5 ms slots (`T_REORDERING_SLOTS` unless RRC configured another value).
    t_reordering_slots: u32,
    /// RLC UM t-Reassembly in 0.5 ms slots, when RRC configured one (TS 38.322 V19.3.0 5.2.2.2.4; `None`: no timer).
    t_reassembly_slots: Option<u32>,
}

impl DrbBearer {
    /// `sec` carries K_UPenc and the DRB identity (BEARER = DRB id − 1).
    pub fn new(uplink_sender: bool, sec: PdcpSecurity, lcid: u8, tb_bytes: usize) -> Self {
        Self {
            lcid,
            pdcp_tx: PdcpTx::new(PdcpSnLen::Eighteen).with_ciphering(sec.clone(), uplink_sender),
            pdcp_rx: PdcpRx::new(PdcpSnLen::Eighteen).with_ciphering(sec, uplink_sender),
            rlc_tx: UmTx::new(SnLen::Twelve),
            rlc_rx: UmRx::new(SnLen::Twelve),
            tb_bytes,
            reorder_since: None,
            t_reordering_slots: T_REORDERING_SLOTS,
            t_reassembly_slots: None,
        }
    }

    /// RLC UM `t-Reassembly` of the receiving side from RRC (TS 38.331 V19.4.0 RLC-Config ul/dl-UM-RLC; TS 38.322 V19.3.0
    /// 5.2.2.2.4: on expiry the SDUs not yet reassembled below the trigger are discarded and reassembly moves on), ms (slots
    /// of 0.5 ms). Without it an SDU whose segment was lost stays pending until the window slides past it.
    pub fn with_t_reassembly_ms(mut self, ms: Option<u32>) -> Self {
        if let Some(ms) = ms {
            let slots = ms * 2;
            self.t_reassembly_slots = Some(slots);
            self.rlc_rx = UmRx::new(SnLen::Twelve).with_t_reassembly(u64::from(slots));
        }
        self
    }

    pub fn t_reassembly_ms(&self) -> Option<u32> {
        self.t_reassembly_slots.map(|s| s / 2)
    }

    /// RLC SDUs the receiving side gave up on (t-Reassembly expiry or window slide).
    pub fn rlc_discarded(&self) -> u32 {
        self.rlc_rx.discarded()
    }

    /// PDCP `t-Reordering` from RRC (TS 38.323 V19.2.0 5.2.2.2), ms (slots of 0.5 ms).
    pub fn with_t_reordering_ms(mut self, ms: Option<u32>) -> Self {
        if let Some(ms) = ms {
            self.t_reordering_slots = ms * 2;
        }
        self
    }

    pub fn t_reordering_slots(&self) -> u32 {
        self.t_reordering_slots
    }

    pub fn send(&mut self, ip_packet: &[u8]) -> Result<Vec<Vec<u8>>, DrbError> {
        let pdcp = self.pdcp_tx.send(ip_packet)?;
        let max = self.tb_bytes.saturating_sub(4);
        self.rlc_tx
            .segment(&pdcp, max)?
            .into_iter()
            .map(|p| encode_mac_sdu(self.lcid, &p, self.tb_bytes))
            .collect()
    }

    /// As [`DrbBearer::receive`], starting the PDCP t-Reordering timer at
    /// `now` when a PDU is missing (a lost TB: no HARQ, RLC UM never
    /// retransmits).
    pub fn receive_at(&mut self, tb: &[u8], now: u32) -> Result<Vec<Vec<u8>>, DrbError> {
        let out = self.receive_rlc_at(tb, u64::from(now));
        if !self.pdcp_rx.has_gap() {
            self.reorder_since = None;
        } else if self.reorder_since.is_none() {
            self.reorder_since = Some(now);
        }
        out
    }

    /// t-Reordering expiry: deliver what is buffered past the gap.
    pub fn tick(&mut self, now: u32) -> Vec<Vec<u8>> {
        // RLC UM t-Reassembly expiry (no SDU comes out of it: incomplete SDUs are discarded)
        self.rlc_rx.tick(u64::from(now));
        match self.reorder_since {
            Some(t0) if now.wrapping_sub(t0) >= self.t_reordering_slots => {
                self.reorder_since = None;
                self.pdcp_rx.flush()
            }
            _ => Vec::new(),
        }
    }

    /// Returns IP packets delivered in order.
    pub fn receive(&mut self, tb: &[u8]) -> Result<Vec<Vec<u8>>, DrbError> {
        let rlc = decode_mac_sdu(self.lcid, tb)?;
        match self.rlc_rx.receive(&rlc)? {
            Some(pdcp) => Ok(self.pdcp_rx.receive(&pdcp)?),
            None => Ok(Vec::new()),
        }
    }

    fn receive_rlc_at(&mut self, tb: &[u8], now: u64) -> Result<Vec<Vec<u8>>, DrbError> {
        let rlc = decode_mac_sdu(self.lcid, tb)?;
        match self.rlc_rx.receive_at(now, &rlc)? {
            Some(pdcp) => Ok(self.pdcp_rx.receive(&pdcp)?),
            None => Ok(Vec::new()),
        }
    }
}

/// gNB user plane for one PDU session: DRB ↔ N3 GTP-U tunnel.
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct GnbUserPlane {
    pub uplink_teid: u32,
    pub downlink_teid: u32,
    pub qfi: u8,
}

impl GnbUserPlane {
    /// Encapsulate an uplink IP packet from the DRB for the UPF.
    pub fn to_n3(&self, ip_packet: Vec<u8>) -> Result<Vec<u8>, DrbError> {
        let container = PduSessionContainer { direction: PduSessionDirection::Uplink, qfi: self.qfi, rqi: false };
        GtpUPdu {
            teid: self.uplink_teid,
            sequence_number: None,
            npdu_number: None,
            extension_headers: vec![container.to_extension_header().map_err(|e| DrbError::Gtpu(format!("{e:?}")))?],
            payload: ip_packet,
        }
        .encode()
        .map_err(|e| DrbError::Gtpu(format!("{e:?}")))
    }

    /// Decapsulate a downlink G-PDU from the UPF for the DRB.
    pub fn from_n3(&self, wire: &[u8]) -> Result<Vec<u8>, DrbError> {
        let pdu = GtpUPdu::parse(wire).map_err(|e| DrbError::Gtpu(format!("{e:?}")))?;
        if pdu.teid != self.downlink_teid {
            return Err(DrbError::WrongTunnel(pdu.teid));
        }
        Ok(pdu.payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sec() -> PdcpSecurity {
        PdcpSecurity { ciphering: 2, integrity: 0, k_enc: [8; 16], k_int: [0; 16], rb_identity: 1 }
    }

    #[test]
    fn ip_packets_cross_the_drb_segmented_and_ciphered() {
        let mut ue = DrbBearer::new(true, sec(), LCID_DRB1, 40);
        let mut gnb = DrbBearer::new(false, sec(), LCID_DRB1, 40);
        for n in [20usize, 100, 1400] {
            let pkt: Vec<u8> = (0..n).map(|i| (i * 7) as u8).collect();
            let tbs = ue.send(&pkt).unwrap();
            assert!(tbs.iter().all(|t| t.len() == 40));
            let mut got = Vec::new();
            for tb in tbs.iter().rev() {
                got.extend(gnb.receive(tb).unwrap());
            }
            assert_eq!(got, vec![pkt]);
        }
        let down = gnb.send(b"downlink").unwrap();
        assert_eq!(ue.receive(&down[0]).unwrap(), vec![b"downlink".to_vec()]);
    }

    /// TS 38.322 V19.3.0 5.2.2.2.4: a segment of an SDU is lost (no HARQ, RLC UM never retransmits). With the configured
    /// t-Reassembly (35 ms) the receiver discards the incomplete SDU when the timer expires and the next SDU is reassembled; the
    /// receiver without the timer keeps the incomplete SDU.
    #[test]
    fn lost_segment_is_discarded_on_t_reassembly_expiry() {
        for (cfg, want) in [(Some(35u32), 1u32), (None, 0)] {
            let mut ue = DrbBearer::new(true, sec(), LCID_DRB1, 40);
            let mut gnb = DrbBearer::new(false, sec(), LCID_DRB1, 40).with_t_reassembly_ms(cfg);
            let a: Vec<u8> = (0..100u32).map(|i| i as u8).collect();
            let tbs = ue.send(&a).unwrap();
            assert!(tbs.len() >= 3, "segmented");
            gnb.receive_at(&tbs[0], 10).unwrap();
            gnb.receive_at(tbs.last().unwrap(), 11).unwrap(); // the middle segment(s) are lost
            let b = ue.send(b"next").unwrap();
            gnb.receive_at(&b[0], 12).unwrap();
            for slot in 13..200 {
                gnb.tick(slot);
            }
            assert_eq!(gnb.rlc_discarded(), want, "t-Reassembly {cfg:?}");
        }
    }

    #[test]
    fn mac_lcid_is_checked() {
        let tb = encode_mac_sdu(LCID_DRB1, &[1], 4).unwrap();
        assert_eq!(tb, vec![0x04, 1, 1, 0x3f]);
        assert_eq!(decode_mac_sdu(1, &tb), Err(DrbError::InvalidMac));
    }
}
