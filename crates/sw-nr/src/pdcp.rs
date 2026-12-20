//! PDCP for data radio bearers: Data PDU framing, COUNT maintenance, and
//! in-order delivery.
//!
//! Follows TS 38.323 §6.2.2.2 (12-bit SN DRB Data PDU), §6.2.2.3 (18-bit SN
//! DRB Data PDU), §5.2.1 (transmit COUNT), and §5.2.2.1–5.2.2.2 (receive
//! COUNT derivation, duplicate discard, and in-order delivery).
//!
//! `PdcpTx`/`PdcpRx` are the original lightweight DRB halves (null security or
//! NEA2 via `PdcpSecurity`; `flush` stands in for t-Reordering expiry);
//! `PdcpSrb` adds integrity and ciphering for SRBs (§§5.8-5.9). `PdcpEntity`
//! is the complete DRB entity: algorithm-agnostic ciphering/integrity through
//! the `PdcpCrypto` trait, t-Reordering and discardTimer under virtual time,
//! PDCP status report (control PDU type 0), re-establishment, data recovery
//! (§5.1.2, §5.4) and SN-status export/import for handover forwarding.
//! ROHC/UDC are not implemented.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdcpError {
    EmptySdu,
    InvalidPdu,
    ControlPduUnsupported,
    CountWrap,
    IntegrityFailure,
    Duplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdcpSnLen {
    Twelve,
    Eighteen,
}

impl PdcpSnLen {
    fn bits(self) -> u32 {
        match self {
            PdcpSnLen::Twelve => 12,
            PdcpSnLen::Eighteen => 18,
        }
    }
    fn header_len(self) -> usize {
        match self {
            PdcpSnLen::Twelve => 2,
            PdcpSnLen::Eighteen => 3,
        }
    }
    fn window(self) -> u32 {
        1 << (self.bits() - 1)
    }
}

/// Encode a DRB Data PDU (D/C = 1, reserved bits zero).
pub fn encode_drb_data_pdu(sn_len: PdcpSnLen, sn: u32, sdu: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(sn_len.header_len() + sdu.len());
    match sn_len {
        PdcpSnLen::Twelve => {
            out.push(0x80 | ((sn >> 8) as u8 & 0x0f));
            out.push(sn as u8);
        }
        PdcpSnLen::Eighteen => {
            out.push(0x80 | ((sn >> 16) as u8 & 0x03));
            out.push((sn >> 8) as u8);
            out.push(sn as u8);
        }
    }
    out.extend_from_slice(sdu);
    out
}

/// Parse a DRB Data PDU into (SN, SDU).
pub fn parse_drb_data_pdu(sn_len: PdcpSnLen, pdu: &[u8]) -> Result<(u32, &[u8]), PdcpError> {
    let hl = sn_len.header_len();
    if pdu.len() <= hl {
        return Err(PdcpError::InvalidPdu);
    }
    if pdu[0] & 0x80 == 0 {
        return Err(PdcpError::ControlPduUnsupported);
    }
    let sn = match sn_len {
        PdcpSnLen::Twelve => {
            if pdu[0] & 0x70 != 0 {
                return Err(PdcpError::InvalidPdu);
            }
            (u32::from(pdu[0] & 0x0f) << 8) | u32::from(pdu[1])
        }
        PdcpSnLen::Eighteen => {
            if pdu[0] & 0x7c != 0 {
                return Err(PdcpError::InvalidPdu);
            }
            (u32::from(pdu[0] & 0x03) << 16) | (u32::from(pdu[1]) << 8) | u32::from(pdu[2])
        }
    };
    Ok((sn, &pdu[hl..]))
}

/// Transmitting PDCP entity (TX_NEXT, §5.2.1).
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdcpTx {
    sn_len: PdcpSnLen,
    tx_next: u32,
    cipher: Option<(PdcpSecurity, u8)>,
}

impl PdcpTx {
    pub fn new(sn_len: PdcpSnLen) -> Self {
        Self { sn_len, tx_next: 0, cipher: None }
    }

    /// Enable user-plane ciphering (TS 38.323 §5.8: data part only).
    pub fn with_ciphering(mut self, sec: PdcpSecurity, uplink_sender: bool) -> Self {
        self.cipher = Some((sec, if uplink_sender { 0 } else { 1 }));
        self
    }

    pub fn tx_next(&self) -> u32 {
        self.tx_next
    }

    pub fn send(&mut self, sdu: &[u8]) -> Result<Vec<u8>, PdcpError> {
        if sdu.is_empty() {
            return Err(PdcpError::EmptySdu);
        }
        if self.tx_next == u32::MAX {
            return Err(PdcpError::CountWrap);
        }
        let count = self.tx_next;
        let sn = count & ((1 << self.sn_len.bits()) - 1);
        self.tx_next += 1;
        let mut data = sdu.to_vec();
        if let Some((sec, dir)) = &self.cipher {
            sec.cipher(count, *dir, &mut data);
        }
        Ok(encode_drb_data_pdu(self.sn_len, sn, &data))
    }
}

/// Receiving PDCP entity (RX_NEXT / RX_DELIV, §5.2.2).
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdcpRx {
    sn_len: PdcpSnLen,
    rx_next: u32,
    rx_deliv: u32,
    buffer: BTreeMap<u32, Vec<u8>>,
    cipher: Option<(PdcpSecurity, u8)>,
}

impl PdcpRx {
    pub fn new(sn_len: PdcpSnLen) -> Self {
        Self { sn_len, rx_next: 0, rx_deliv: 0, buffer: BTreeMap::new(), cipher: None }
    }

    /// Enable user-plane deciphering; `uplink_sender` names the local side.
    pub fn with_ciphering(mut self, sec: PdcpSecurity, uplink_sender: bool) -> Self {
        self.cipher = Some((sec, if uplink_sender { 1 } else { 0 }));
        self
    }

    pub fn rx_deliv(&self) -> u32 {
        self.rx_deliv
    }

    /// SDUs are buffered behind a missing PDU (t-Reordering would run).
    pub fn has_gap(&self) -> bool {
        !self.buffer.is_empty()
    }

    /// §5.2.2.1: derive RCVD_COUNT from the received SN and RX_DELIV.
    fn rcvd_count(&self, rcvd_sn: u32) -> u32 {
        let bits = self.sn_len.bits();
        let window = self.sn_len.window() as i64;
        let deliv_sn = (self.rx_deliv & ((1 << bits) - 1)) as i64;
        let deliv_hfn = (self.rx_deliv >> bits) as i64;
        let sn = rcvd_sn as i64;
        let hfn = if sn < deliv_sn - window {
            deliv_hfn + 1
        } else if sn >= deliv_sn + window {
            deliv_hfn - 1
        } else {
            deliv_hfn
        };
        ((hfn.max(0) as u32) << bits) | rcvd_sn
    }

    /// Process one PDU; returns SDUs delivered in COUNT order.
    pub fn receive(&mut self, pdu: &[u8]) -> Result<Vec<Vec<u8>>, PdcpError> {
        let (sn, sdu) = parse_drb_data_pdu(self.sn_len, pdu)?;
        let count = self.rcvd_count(sn);
        // §5.2.2.1: discard if already delivered or already buffered.
        if count < self.rx_deliv || self.buffer.contains_key(&count) {
            return Ok(Vec::new());
        }
        let mut data = sdu.to_vec();
        if let Some((sec, dir)) = &self.cipher {
            sec.cipher(count, *dir, &mut data);
        }
        self.buffer.insert(count, data);
        if count >= self.rx_next {
            self.rx_next = count + 1;
        }
        Ok(self.deliver_consecutive())
    }

    fn deliver_consecutive(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(sdu) = self.buffer.remove(&self.rx_deliv) {
            out.push(sdu);
            self.rx_deliv += 1;
        }
        out
    }

    /// t-Reordering expiry (§5.2.2.2): deliver everything buffered in COUNT
    /// order, skipping gaps, and advance RX_DELIV past it.
    pub fn flush(&mut self) -> Vec<Vec<u8>> {
        let buffered = core::mem::take(&mut self.buffer);
        let mut out = Vec::with_capacity(buffered.len());
        for (count, sdu) in buffered {
            out.push(sdu);
            self.rx_deliv = count + 1;
        }
        self.rx_deliv = self.rx_deliv.max(self.rx_next);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_layouts_match_38_323() {
        assert_eq!(encode_drb_data_pdu(PdcpSnLen::Twelve, 0xabc, &[9]), vec![0x8a, 0xbc, 9]);
        assert_eq!(
            encode_drb_data_pdu(PdcpSnLen::Eighteen, 0x2_1234, &[9]),
            vec![0x82, 0x12, 0x34, 9]
        );
        assert_eq!(parse_drb_data_pdu(PdcpSnLen::Twelve, &[0x8a, 0xbc, 9]), Ok((0xabc, &[9][..])));
    }

    #[test]
    fn rejects_control_and_reserved_bits() {
        assert_eq!(
            parse_drb_data_pdu(PdcpSnLen::Twelve, &[0x00, 0, 1]),
            Err(PdcpError::ControlPduUnsupported)
        );
        assert_eq!(parse_drb_data_pdu(PdcpSnLen::Twelve, &[0x90, 0, 1]), Err(PdcpError::InvalidPdu));
        assert_eq!(parse_drb_data_pdu(PdcpSnLen::Eighteen, &[0x80, 0, 0]), Err(PdcpError::InvalidPdu));
    }

    #[test]
    fn delivers_in_order_across_hfn_wrap() {
        let mut tx = PdcpTx::new(PdcpSnLen::Twelve);
        let mut rx = PdcpRx::new(PdcpSnLen::Twelve);
        let mut delivered = Vec::new();
        let mut pending = Vec::new();
        for i in 0..10_000u32 {
            pending.push(tx.send(&i.to_be_bytes()).unwrap());
            // Swap neighbours to force reordering.
            if pending.len() == 2 {
                for p in pending.drain(..).rev() {
                    delivered.extend(rx.receive(&p).unwrap());
                }
            }
        }
        assert_eq!(delivered.len(), 10_000);
        for (i, sdu) in delivered.iter().enumerate() {
            assert_eq!(sdu.as_slice(), (i as u32).to_be_bytes());
        }
        assert_eq!(rx.rx_deliv(), 10_000);
    }

    #[test]
    fn discards_duplicates_and_flush_skips_gaps() {
        let mut tx = PdcpTx::new(PdcpSnLen::Eighteen);
        let mut rx = PdcpRx::new(PdcpSnLen::Eighteen);
        let p0 = tx.send(&[0]).unwrap();
        let _lost = tx.send(&[1]).unwrap();
        let p2 = tx.send(&[2]).unwrap();
        assert_eq!(rx.receive(&p0).unwrap(), vec![vec![0]]);
        assert!(rx.receive(&p0).unwrap().is_empty());
        assert!(rx.receive(&p2).unwrap().is_empty());
        assert_eq!(rx.flush(), vec![vec![2]]);
        assert_eq!(rx.rx_deliv(), 3);
    }
}

/// AS security material for one radio bearer (TS 38.323 §§5.8–5.9).
/// Algorithms use the NEA/NIA numbering: 0 = null, 1 = SNOW 3G, 2 = AES, 3 = ZUC.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdcpSecurity {
    pub ciphering: u8,
    pub integrity: u8,
    pub k_enc: [u8; 16],
    pub k_int: [u8; 16],
    /// RB identity; BEARER input is RB identity − 1.
    pub rb_identity: u8,
}

impl PdcpSecurity {
    fn bearer(&self) -> u8 {
        self.rb_identity.saturating_sub(1) & 0x1f
    }

    fn mac(&self, count: u32, direction: u8, data: &[u8]) -> [u8; 4] {
        PdcpCrypto::integrity(self, count, self.bearer(), direction, data)
    }

    pub(crate) fn cipher(&self, count: u32, direction: u8, data: &mut [u8]) {
        PdcpCrypto::cipher(self, count, self.bearer(), direction, data)
    }
}

/// Algorithm-agnostic AS security for a PDCP entity (TS 38.323 §5.8-5.9,
/// TS 33.501 Annex D). The entity passes COUNT, BEARER (RB identity - 1) and
/// DIRECTION (0 = UL, 1 = DL); the implementation owns algorithm and keys.
/// `PdcpSecurity` below is the adapter over `nas_security::{nea,nia}`
/// (NEA0/1/2/3, NIA0/1/2/3); `SuiteCrypto` adapts any WP-02
/// `nas_security::PdcpSecurity` implementation (e.g. `AlgorithmSuite`).
pub trait PdcpCrypto: core::fmt::Debug {
    /// Cipher (or decipher) `data` in place; no-op for NEA0.
    fn cipher(&self, count: u32, bearer: u8, direction: u8, data: &mut [u8]);
    /// MAC-I over `msg` (header and data); all zero for NIA0.
    fn integrity(&self, count: u32, bearer: u8, direction: u8, msg: &[u8]) -> [u8; 4];
    /// False for NIA0: no MAC-I is carried or checked.
    fn integrity_active(&self) -> bool;
    /// Object-safe clone so entities stay `Clone`.
    fn clone_box(&self) -> Box<dyn PdcpCrypto>;
}

impl PdcpCrypto for PdcpSecurity {
    fn cipher(&self, count: u32, bearer: u8, direction: u8, data: &mut [u8]) {
        let bits = data.len() * 8;
        let _ = crate::nas_security::nea(self.ciphering, &self.k_enc, count, bearer, direction, data, bits);
    }

    fn integrity(&self, count: u32, bearer: u8, direction: u8, msg: &[u8]) -> [u8; 4] {
        crate::nas_security::nia(self.integrity, &self.k_int, count, bearer, direction, msg, msg.len() * 8)
            .unwrap_or([0; 4])
    }

    fn integrity_active(&self) -> bool {
        self.integrity != 0
    }

    fn clone_box(&self) -> Box<dyn PdcpCrypto> {
        Box::new(self.clone())
    }
}

/// Adapter from the WP-02 suite trait to `PdcpCrypto`.
#[derive(Debug, Clone)]
pub struct SuiteCrypto<T>(pub T);

impl<T> PdcpCrypto for SuiteCrypto<T>
where
    T: crate::nas_security::PdcpSecurity + core::fmt::Debug + Clone + 'static,
{
    fn cipher(&self, count: u32, bearer: u8, direction: u8, data: &mut [u8]) {
        self.0.cipher(count, bearer, direction, data)
    }

    fn integrity(&self, count: u32, bearer: u8, direction: u8, msg: &[u8]) -> [u8; 4] {
        self.0.integrity(count, bearer, direction, msg)
    }

    fn integrity_active(&self) -> bool {
        self.0.integrity_active()
    }

    fn clone_box(&self) -> Box<dyn PdcpCrypto> {
        Box::new(self.clone())
    }
}

/// SRB PDCP entity with integrity protection and ciphering (12-bit SN,
/// TS 38.323 §6.2.2.1: R R R R | SN | data | MAC-I).
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdcpSrb {
    sec: PdcpSecurity,
    tx_direction: u8,
    tx_next: u32,
    rx_deliv: u32,
    /// TS 38.323 5.2.2.1 RX_NEXT: COUNT following the highest COUNT received.
    rx_next: u32,
    /// Reception buffer: SDUs received above a gap (COUNT -> SDU), delivered once the gap is filled. t-Reordering is
    /// infinity for SRBs (TS 38.331 9.2.1 default SRB configuration), so a gap is closed only by the lower layer (RLC AM
    /// retransmission) or by re-establishment.
    rx_buf: BTreeMap<u32, Vec<u8>>,
}

impl PdcpSrb {
    /// `uplink_sender` is true for the UE side.
    pub fn new(sec: PdcpSecurity, uplink_sender: bool) -> Self {
        Self { sec, tx_direction: if uplink_sender { 0 } else { 1 }, tx_next: 0, rx_deliv: 0, rx_next: 0, rx_buf: BTreeMap::new() }
    }

    /// (RX_DELIV, RX_NEXT, buffered SDUs) of the receiving side.
    pub fn rx_state(&self) -> (u32, u32, usize) {
        (self.rx_deliv, self.rx_next, self.rx_buf.len())
    }

    /// Change algorithms/keys on a live entity; COUNTs continue (used when
    /// AS security is activated by RRC SecurityModeCommand, TS 38.331 §5.3.4).
    pub fn set_security(&mut self, sec: PdcpSecurity) {
        self.sec = sec;
    }

    pub fn protect(&mut self, sdu: &[u8]) -> Result<Vec<u8>, PdcpError> {
        if sdu.is_empty() {
            return Err(PdcpError::EmptySdu);
        }
        let count = self.tx_next;
        self.tx_next = self.tx_next.checked_add(1).ok_or(PdcpError::CountWrap)?;
        let sn = count & 0x0fff;
        let mut pdu = vec![(sn >> 8) as u8, sn as u8];
        pdu.extend_from_slice(sdu);
        let mac = self.sec.mac(count, self.tx_direction, &pdu);
        let mut tail = pdu.split_off(2);
        tail.extend_from_slice(&mac);
        self.sec.cipher(count, self.tx_direction, &mut tail);
        pdu.extend_from_slice(&tail);
        Ok(pdu)
    }

    /// Receive one SRB PDU (TS 38.323 V19.1.0 5.2.2.1): RCVD_COUNT from RX_DELIV, deciphering and integrity verification,
    /// discard of a COUNT below RX_DELIV or already received (`Duplicate`), storage in the reception buffer, RX_NEXT update
    /// and in-order delivery of every stored SDU with consecutive COUNTs from RX_DELIV. Returns the SDUs delivered now
    /// (empty when the PDU is stored above a gap). No outOfOrderDelivery and no t-Reordering (infinity) on SRBs.
    pub fn receive(&mut self, pdu: &[u8]) -> Result<Vec<Vec<u8>>, PdcpError> {
        let (count, sdu) = self.verify(pdu)?;
        if count < self.rx_deliv || self.rx_buf.contains_key(&count) {
            return Err(PdcpError::Duplicate);
        }
        self.rx_buf.insert(count, sdu);
        if count >= self.rx_next {
            self.rx_next = count + 1;
        }
        let mut out = Vec::new();
        if count == self.rx_deliv {
            while let Some(s) = self.rx_buf.remove(&self.rx_deliv) {
                out.push(s);
                self.rx_deliv += 1;
            }
        }
        Ok(out)
    }

    /// Receive one SRB PDU whose integrity key depends on its own content: the RRCReestablishment carries the
    /// nextHopChainingCount from which the UE derives K_gNB* and K_RRCint before the lower layers verify the message (TS
    /// 38.331 5.3.7.5). SRB1 ciphering is suspended at that point (5.3.7.4), so the SDU is readable before verification:
    /// `keys` sees the plaintext SDU and returns the security to verify it with (kept on success), or `None` to discard
    /// the PDU (`IntegrityFailure`). On a failed check the previous security stays.
    pub fn receive_keyed(&mut self, pdu: &[u8], keys: impl FnOnce(&[u8]) -> Option<PdcpSecurity>) -> Result<Vec<Vec<u8>>, PdcpError> {
        if pdu.len() < 2 + 1 + 4 || pdu[0] & 0xf0 != 0 || self.sec.ciphering != 0 {
            return Err(PdcpError::InvalidPdu);
        }
        let sec = keys(&pdu[2..pdu.len() - 4]).filter(|s| s.ciphering == 0).ok_or(PdcpError::IntegrityFailure)?;
        let old = core::mem::replace(&mut self.sec, sec);
        let r = self.receive(pdu);
        if r.is_err() {
            self.sec = old;
        }
        r
    }

    /// Re-establishment of the receiving side for an SRB (TS 38.323 5.1.2): discard the stored SDUs, RX_NEXT = RX_DELIV
    /// = 0; the transmitting side restarts at TX_NEXT = 0.
    pub fn reestablish(&mut self, sec: PdcpSecurity) {
        self.sec = sec;
        self.tx_next = 0;
        self.rx_deliv = 0;
        self.rx_next = 0;
        self.rx_buf.clear();
    }

    /// RCVD_COUNT (5.2.2.1, 12-bit SN), deciphering and integrity verification; nothing is stored.
    fn verify(&self, pdu: &[u8]) -> Result<(u32, Vec<u8>), PdcpError> {
        if pdu.len() < 2 + 1 + 4 || pdu[0] & 0xf0 != 0 {
            return Err(PdcpError::InvalidPdu);
        }
        let sn = (u32::from(pdu[0] & 0x0f) << 8) | u32::from(pdu[1]);
        // §5.2.2.1 RCVD_COUNT derivation for a 12-bit SN.
        let deliv_sn = self.rx_deliv & 0x0fff;
        let mut hfn = self.rx_deliv >> 12;
        if sn + 2048 < deliv_sn {
            hfn += 1;
        } else if sn >= deliv_sn + 2048 && hfn > 0 {
            hfn -= 1;
        }
        let count = (hfn << 12) | sn;
        let rx_direction = 1 - self.tx_direction;
        let mut tail = pdu[2..].to_vec();
        self.sec.cipher(count, rx_direction, &mut tail);
        let (sdu, mac) = tail.split_at(tail.len() - 4);
        let mut covered = pdu[..2].to_vec();
        covered.extend_from_slice(sdu);
        if self.sec.mac(count, rx_direction, &covered) != mac {
            return Err(PdcpError::IntegrityFailure);
        }
        Ok((count, sdu.to_vec()))
    }
}

// ---------------------------------------------------------------------------
// Complete DRB entity (TS 38.323 §5)
// ---------------------------------------------------------------------------

/// PDCP-Config for one DRB (TS 38.331 `PDCP-Config`). Timer values (ms) are
/// whatever RRC configured; `None` is "infinity" (timer never expires).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdcpConfig {
    pub sn_len: PdcpSnLen,
    /// DRB identity; BEARER input is `rb_id - 1`.
    pub rb_id: u8,
    /// True when the local side is the UE (it transmits in the uplink).
    pub uplink_sender: bool,
    /// The bearer runs over RLC AM (status report, data recovery apply).
    pub rlc_am: bool,
    pub t_reordering: Option<u64>,
    pub discard_timer: Option<u64>,
    pub status_report_required: bool,
}

/// SN status transfer content (TS 38.423 §9.1.1.1 semantics): the next DL
/// COUNT to assign, the next in-sequence UL COUNT expected, and the UL COUNTs
/// above it that were already received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnStatus {
    pub dl_count: u32,
    pub ul_count: u32,
    pub ul_received: Vec<u32>,
}

/// Outcome of re-establishment (§5.1.2).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reestablished {
    /// UM: SDUs flushed from the reordering buffer in ascending COUNT order.
    pub delivered: Vec<Vec<u8>>,
    /// AM: PDUs to transmit now: the status report when configured, then the
    /// data-recovery retransmissions (ascending COUNT, new security).
    pub transmit: Vec<Vec<u8>>,
}

/// DRB PDCP entity: TX and RX halves with security, timers and recovery.
/// Time is virtual (monotonic ms passed by the caller).
#[derive(Debug)]
pub struct PdcpEntity {
    cfg: PdcpConfig,
    crypto: Box<dyn PdcpCrypto>,
    tx_next: u32,
    /// COUNT -> (SDU, discard deadline) for SDUs not yet confirmed delivered.
    tx_buf: BTreeMap<u32, (Vec<u8>, Option<u64>)>,
    discarded: Vec<u32>,
    rx_next: u32,
    rx_deliv: u32,
    rx_reord: u32,
    rx_buf: BTreeMap<u32, Vec<u8>>,
    rx_dup: alloc::collections::BTreeSet<u32>,
    t_reord_expiry: Option<u64>,
    integrity_failures: u32,
}

impl Clone for PdcpEntity {
    fn clone(&self) -> Self {
        Self {
            cfg: self.cfg,
            crypto: self.crypto.clone_box(),
            tx_next: self.tx_next,
            tx_buf: self.tx_buf.clone(),
            discarded: self.discarded.clone(),
            rx_next: self.rx_next,
            rx_deliv: self.rx_deliv,
            rx_reord: self.rx_reord,
            rx_buf: self.rx_buf.clone(),
            rx_dup: self.rx_dup.clone(),
            t_reord_expiry: self.t_reord_expiry,
            integrity_failures: self.integrity_failures,
        }
    }
}

/// §5.2.2.1: RCVD_COUNT from the received SN and RX_DELIV.
fn derive_rcvd_count(sn_len: PdcpSnLen, rx_deliv: u32, rcvd_sn: u32) -> u32 {
    let bits = sn_len.bits();
    let window = i64::from(sn_len.window());
    let deliv_sn = i64::from(rx_deliv & ((1u32 << bits) - 1));
    let deliv_hfn = i64::from(rx_deliv >> bits);
    let sn = i64::from(rcvd_sn);
    let hfn = if sn < deliv_sn - window {
        deliv_hfn + 1
    } else if sn >= deliv_sn + window {
        deliv_hfn - 1
    } else {
        deliv_hfn
    };
    ((hfn.max(0) as u32) << bits) | rcvd_sn
}

impl PdcpEntity {
    pub fn new(cfg: PdcpConfig, crypto: Box<dyn PdcpCrypto>) -> Self {
        Self {
            cfg,
            crypto,
            tx_next: 0,
            tx_buf: BTreeMap::new(),
            discarded: Vec::new(),
            rx_next: 0,
            rx_deliv: 0,
            rx_reord: 0,
            rx_buf: BTreeMap::new(),
            rx_dup: Default::default(),
            t_reord_expiry: None,
            integrity_failures: 0,
        }
    }

    pub fn config(&self) -> &PdcpConfig {
        &self.cfg
    }
    pub fn tx_next(&self) -> u32 {
        self.tx_next
    }
    pub fn rx_deliv(&self) -> u32 {
        self.rx_deliv
    }
    pub fn rx_next(&self) -> u32 {
        self.rx_next
    }
    /// SDUs awaiting delivery confirmation (retransmission/forwarding set).
    pub fn unconfirmed(&self) -> usize {
        self.tx_buf.len()
    }
    pub fn integrity_failures(&self) -> u32 {
        self.integrity_failures
    }
    pub fn next_deadline(&self) -> Option<u64> {
        let d = self.tx_buf.values().filter_map(|(_, d)| *d).min();
        [d, self.t_reord_expiry].into_iter().flatten().min()
    }

    fn tx_dir(&self) -> u8 {
        if self.cfg.uplink_sender { 0 } else { 1 }
    }
    fn rx_dir(&self) -> u8 {
        1 - self.tx_dir()
    }
    fn bearer(&self) -> u8 {
        self.cfg.rb_id.saturating_sub(1) & 0x1f
    }

    /// Build the PDU for `count` (§5.9 integrity over header+data, §5.8 cipher over data+MAC-I).
    fn build_pdu(&self, count: u32, sdu: &[u8]) -> Vec<u8> {
        let mask = (1u32 << self.cfg.sn_len.bits()) - 1;
        let mut pdu = encode_drb_data_pdu(self.cfg.sn_len, count & mask, &[]);
        let hl = pdu.len();
        let mut data = sdu.to_vec();
        if self.crypto.integrity_active() {
            let mut covered = pdu.clone();
            covered.extend_from_slice(sdu);
            let mac = self.crypto.integrity(count, self.bearer(), self.tx_dir(), &covered);
            data.extend_from_slice(&mac);
        }
        self.crypto.cipher(count, self.bearer(), self.tx_dir(), &mut data);
        pdu.truncate(hl);
        pdu.extend_from_slice(&data);
        pdu
    }

    fn store_tx(&mut self, now: u64, count: u32, sdu: &[u8]) {
        if self.cfg.rlc_am || self.cfg.discard_timer.is_some() {
            self.tx_buf.insert(count, (sdu.to_vec(), self.cfg.discard_timer.map(|t| now + t)));
        }
    }

    /// §5.2.1: assign COUNT, protect and return the PDU for RLC.
    pub fn send(&mut self, now: u64, sdu: &[u8]) -> Result<Vec<u8>, PdcpError> {
        if sdu.is_empty() {
            return Err(PdcpError::EmptySdu);
        }
        if self.tx_next == u32::MAX {
            return Err(PdcpError::CountWrap);
        }
        let count = self.tx_next;
        self.tx_next += 1;
        self.store_tx(now, count, sdu);
        Ok(self.build_pdu(count, sdu))
    }

    /// Handover forwarding: send an SDU forwarded by the source node under
    /// the COUNT the source assigned (so the UE can discard duplicates).
    pub fn send_forwarded(&mut self, now: u64, count: u32, sdu: &[u8]) -> Result<Vec<u8>, PdcpError> {
        if sdu.is_empty() {
            return Err(PdcpError::EmptySdu);
        }
        self.tx_next = self.tx_next.max(count.checked_add(1).ok_or(PdcpError::CountWrap)?);
        self.store_tx(now, count, sdu);
        Ok(self.build_pdu(count, sdu))
    }

    /// RLC confirmed successful delivery (AM) of the PDU carrying `count`.
    pub fn confirm_delivery(&mut self, count: u32) {
        self.tx_buf.remove(&count);
    }

    /// COUNTs discarded by discardTimer since the last call; lower layers
    /// must drop the matching PDUs (§5.3).
    pub fn take_discarded(&mut self) -> Vec<u32> {
        core::mem::take(&mut self.discarded)
    }

    /// Process one PDU from RLC (data or control) at virtual time `now`;
    /// returns SDUs delivered to the upper layer in COUNT order.
    pub fn receive(&mut self, now: u64, pdu: &[u8]) -> Result<Vec<Vec<u8>>, PdcpError> {
        let mut out = self.tick(now);
        let first = *pdu.first().ok_or(PdcpError::InvalidPdu)?;
        if first & 0x80 == 0 {
            self.on_control_pdu(pdu)?;
            return Ok(out);
        }
        let (sn, body) = parse_drb_data_pdu(self.cfg.sn_len, pdu)?;
        let hl = pdu.len() - body.len();
        let count = derive_rcvd_count(self.cfg.sn_len, self.rx_deliv, sn);
        let mut data = body.to_vec();
        self.crypto.cipher(count, self.bearer(), self.rx_dir(), &mut data);
        if self.crypto.integrity_active() {
            if data.len() < 4 + 1 {
                return Err(PdcpError::InvalidPdu);
            }
            let (sdu, mac) = data.split_at(data.len() - 4);
            let mut covered = pdu[..hl].to_vec();
            covered.extend_from_slice(sdu);
            if self.crypto.integrity(count, self.bearer(), self.rx_dir(), &covered) != mac {
                self.integrity_failures += 1;
                return Err(PdcpError::IntegrityFailure);
            }
            let n = sdu.len();
            data.truncate(n);
        }
        // §5.2.2.1: discard duplicates / already delivered.
        if count < self.rx_deliv || self.rx_buf.contains_key(&count) || self.rx_dup.contains(&count) {
            return Ok(out);
        }
        self.rx_buf.insert(count, data);
        if count >= self.rx_next {
            self.rx_next = count + 1;
        }
        if count == self.rx_deliv {
            self.rx_deliv = self.deliver_from(self.rx_deliv, &mut out);
        }
        self.update_reordering_timer(now);
        out.extend(self.tick(now));
        Ok(out)
    }

    /// Deliver consecutive stored SDUs from `c`; COUNTs the source already
    /// delivered (SN status transfer) are skipped. Returns the first COUNT not delivered.
    fn deliver_from(&mut self, mut c: u32, out: &mut Vec<Vec<u8>>) -> u32 {
        loop {
            if let Some(d) = self.rx_buf.remove(&c) {
                out.push(d);
            } else if !self.rx_dup.remove(&c) {
                return c;
            }
            c += 1;
        }
    }

    fn update_reordering_timer(&mut self, now: u64) {
        if self.t_reord_expiry.is_some() && self.rx_deliv >= self.rx_reord {
            self.t_reord_expiry = None;
        }
        if let Some(t) = self.cfg.t_reordering {
            if self.t_reord_expiry.is_none() && self.rx_deliv < self.rx_next {
                self.t_reord_expiry = Some(now + t);
                self.rx_reord = self.rx_next;
            }
        }
    }

    /// Run timers: t-Reordering expiry (§5.2.2.2) delivers; discardTimer
    /// expiry (§5.3) drops stored SDUs (see `take_discarded`).
    pub fn tick(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let expired: Vec<u32> = self.tx_buf.iter().filter(|(_, (_, d))| d.is_some_and(|d| now >= d)).map(|(&c, _)| c).collect();
        for c in expired {
            self.tx_buf.remove(&c);
            self.discarded.push(c);
        }
        while self.t_reord_expiry.is_some_and(|e| now >= e) {
            self.t_reord_expiry = None;
            let below: Vec<u32> = self.rx_buf.range(..self.rx_reord).map(|(&c, _)| c).collect();
            for c in below {
                out.push(self.rx_buf.remove(&c).unwrap());
            }
            self.rx_deliv = self.deliver_from(self.rx_reord, &mut out);
            self.update_reordering_timer(now);
        }
        out
    }

    // ------------------------------------------------------- status report

    /// §6.2.3.1 PDCP status report: D/C=0, PDU type 000, FMC = RX_DELIV,
    /// bitmap of COUNTs above FMC that were received (MSB = FMC+1).
    pub fn build_status_report(&self) -> Vec<u8> {
        let mut out = vec![0x00];
        out.extend_from_slice(&self.rx_deliv.to_be_bytes());
        if let Some((&last, _)) = self.rx_buf.iter().next_back() {
            let bits = (last - self.rx_deliv) as usize; // FMC+1 ..= last
            let mut bm = vec![0u8; bits.div_ceil(8)];
            for &c in self.rx_buf.keys() {
                let i = (c - self.rx_deliv - 1) as usize;
                bm[i / 8] |= 0x80 >> (i % 8);
            }
            out.extend_from_slice(&bm);
        }
        out
    }

    fn on_control_pdu(&mut self, pdu: &[u8]) -> Result<(), PdcpError> {
        // PDU type is bits 6..4; only type 0 (status report) is defined for DRBs without ROHC feedback.
        if pdu[0] & 0x70 != 0 || pdu[0] & 0x0f != 0 || pdu.len() < 5 {
            return Err(PdcpError::InvalidPdu);
        }
        let fmc = u32::from_be_bytes([pdu[1], pdu[2], pdu[3], pdu[4]]);
        let confirmed: Vec<u32> = self.tx_buf.range(..fmc).map(|(&c, _)| c).collect();
        for c in confirmed {
            self.tx_buf.remove(&c);
        }
        for (i, b) in pdu[5..].iter().enumerate() {
            for bit in 0..8 {
                if b & (0x80 >> bit) != 0 {
                    self.tx_buf.remove(&(fmc + 1 + (i * 8 + bit) as u32));
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------- re-establishment, recovery

    /// §5.1.2 re-establishment with new security. UM resets COUNTs and
    /// flushes the reordering buffer; AM keeps state and returns the status
    /// report (if configured) followed by data recovery (§5.4): every SDU
    /// not confirmed delivered, in ascending COUNT order, re-protected.
    pub fn reestablish(&mut self, new_crypto: Box<dyn PdcpCrypto>) -> Reestablished {
        self.crypto = new_crypto;
        let mut r = Reestablished::default();
        if self.cfg.rlc_am {
            if self.cfg.status_report_required {
                r.transmit.push(self.build_status_report());
            }
            let pending: Vec<(u32, Vec<u8>)> = self.tx_buf.iter().map(|(&c, (s, _))| (c, s.clone())).collect();
            for (c, sdu) in pending {
                r.transmit.push(self.build_pdu(c, &sdu));
            }
        } else {
            r.delivered = core::mem::take(&mut self.rx_buf).into_values().collect();
            self.tx_next = 0;
            self.tx_buf.clear();
            self.rx_next = 0;
            self.rx_deliv = 0;
            self.rx_reord = 0;
            self.t_reord_expiry = None;
        }
        r
    }

    /// Source side of Xn data forwarding: SN status transfer content plus
    /// the SDUs (with their COUNTs) that must be forwarded because delivery
    /// was never confirmed.
    pub fn export_for_handover(&self) -> (SnStatus, Vec<(u32, Vec<u8>)>) {
        let dl = self.tx_buf.keys().next().copied().unwrap_or(self.tx_next);
        let st = SnStatus { dl_count: dl, ul_count: self.rx_deliv, ul_received: self.rx_buf.keys().copied().collect() };
        (st, self.tx_buf.iter().map(|(&c, (s, _))| (c, s.clone())).collect())
    }

    /// Target side: continue COUNTs from the transferred status.
    pub fn import_sn_status(&mut self, st: &SnStatus) {
        self.tx_next = st.dl_count;
        self.rx_deliv = st.ul_count;
        self.rx_next = st.ul_received.iter().max().map_or(st.ul_count, |m| m + 1);
        self.rx_reord = st.ul_count;
        self.rx_buf.clear();
        self.rx_dup = st.ul_received.iter().copied().collect();
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    fn sec(integrity: u8, ciphering: u8) -> PdcpSecurity {
        PdcpSecurity { ciphering, integrity, k_enc: [3; 16], k_int: [4; 16], rb_identity: 1 }
    }

    #[test]
    fn srb_protection_round_trips_and_detects_tamper() {
        let mut ue = PdcpSrb::new(sec(2, 2), true);
        let mut gnb = PdcpSrb::new(sec(2, 2), false);
        for i in 0..5000u32 {
            let sdu = i.to_be_bytes();
            let pdu = ue.protect(&sdu).unwrap();
            assert_ne!(&pdu[2..6], &sdu, "data must be ciphered");
            assert_eq!(gnb.receive(&pdu).unwrap(), vec![sdu.to_vec()]);
        }
        let mut pdu = gnb.protect(b"rrc").unwrap();
        pdu[3] ^= 0x01;
        assert_eq!(ue.receive(&pdu), Err(PdcpError::IntegrityFailure));
    }

    #[test]
    fn drb_ciphering_round_trips_across_hfn_wrap() {
        let mut tx = PdcpTx::new(PdcpSnLen::Twelve).with_ciphering(sec(0, 2), true);
        let mut rx = PdcpRx::new(PdcpSnLen::Twelve).with_ciphering(sec(0, 2), false);
        for i in 0..5000u32 {
            let sdu = i.to_be_bytes();
            let pdu = tx.send(&sdu).unwrap();
            assert_ne!(&pdu[2..], &sdu);
            assert_eq!(rx.receive(&pdu).unwrap(), vec![sdu.to_vec()]);
        }
    }

    /// TS 38.323 5.2.2.1 on an SRB: PDUs arriving out of order (HARQ processes overtaking each other below RLC) are stored
    /// above the gap and delivered in COUNT order once it is filled; a repeat is discarded.
    #[test]
    fn srb_reception_reorders_and_discards_duplicates() {
        let mut ue = PdcpSrb::new(sec(2, 2), true);
        let mut gnb = PdcpSrb::new(sec(2, 2), false);
        let pdus: Vec<Vec<u8>> = (0..6u8).map(|i| ue.protect(&[i]).unwrap()).collect();
        assert_eq!(gnb.receive(&pdus[0]).unwrap(), vec![vec![0]]);
        assert!(gnb.receive(&pdus[2]).unwrap().is_empty());
        assert!(gnb.receive(&pdus[3]).unwrap().is_empty());
        assert_eq!(gnb.rx_state(), (1, 4, 2));
        assert_eq!(gnb.receive(&pdus[3]), Err(PdcpError::Duplicate));
        assert_eq!(gnb.receive(&pdus[1]).unwrap(), vec![vec![1], vec![2], vec![3]]);
        assert_eq!(gnb.receive(&pdus[0]), Err(PdcpError::Duplicate), "below RX_DELIV");
        assert_eq!(gnb.receive(&pdus[5]).unwrap(), Vec::<Vec<u8>>::new());
        assert_eq!(gnb.receive(&pdus[4]).unwrap(), vec![vec![4], vec![5]]);
        assert_eq!(gnb.rx_state(), (6, 6, 0));
        // a tampered PDU is not considered received: the gap stays open for the genuine one
        let p6 = ue.protect(&[6]).unwrap();
        let p7 = ue.protect(&[7]).unwrap();
        let mut bad = p6.clone();
        bad[3] ^= 1;
        assert!(gnb.receive(&p7).unwrap().is_empty());
        assert_eq!(gnb.receive(&bad), Err(PdcpError::IntegrityFailure));
        assert_eq!(gnb.receive(&p6).unwrap(), vec![vec![6], vec![7]]);
    }

    #[test]
    fn null_algorithms_keep_zero_mac_i() {
        let mut ue = PdcpSrb::new(sec(0, 0), true);
        let pdu = ue.protect(&[0xaa]).unwrap();
        assert_eq!(pdu, vec![0x00, 0x00, 0xaa, 0, 0, 0, 0]);
    }

    #[test]
    fn wrong_direction_or_bearer_fails_integrity() {
        let mut ue = PdcpSrb::new(sec(2, 0), true);
        let mut ue2 = PdcpSrb::new(sec(2, 0), true);
        let pdu = ue.protect(b"x").unwrap();
        assert_eq!(ue2.receive(&pdu), Err(PdcpError::IntegrityFailure));
        let mut other_rb = PdcpSrb::new(PdcpSecurity { rb_identity: 2, ..sec(2, 0) }, false);
        assert_eq!(other_rb.receive(&pdu), Err(PdcpError::IntegrityFailure));
    }

    /// TS 38.331 5.3.7.5: the key of the RRCReestablishment depends on its NCC; the receiver reads the (unciphered) SDU,
    /// picks the key, verifies, and keeps the key only when the check passes.
    #[test]
    fn keyed_reception_picks_the_key_from_the_sdu() {
        let k = |b: u8| PdcpSecurity { ciphering: 0, integrity: 2, k_enc: [0; 16], k_int: [b; 16], rb_identity: 1 };
        let mut gnb = PdcpSrb::new(k(7), false);
        let pdu = gnb.protect(&[1, 7]).unwrap();
        let mut ue = PdcpSrb::new(k(0), true);
        // wrong key chosen: discarded, old security kept, COUNT not consumed
        assert_eq!(ue.receive_keyed(&pdu, |_| Some(k(9))), Err(PdcpError::IntegrityFailure));
        assert_eq!(ue.receive_keyed(&pdu, |_| None), Err(PdcpError::IntegrityFailure));
        assert_eq!(ue.rx_state(), (0, 0, 0));
        // key chosen from the content (second octet = key byte)
        assert_eq!(ue.receive_keyed(&pdu, |sdu| Some(k(sdu[1]))), Ok(vec![vec![1, 7]]));
        assert_eq!(ue.receive(&gnb.protect(&[2]).unwrap()), Ok(vec![vec![2]]), "the verified key stays");
        // a ciphered entity does not offer keyed reception
        let mut c = PdcpSrb::new(sec(2, 2), true);
        assert_eq!(c.receive_keyed(&pdu, |_| Some(k(7))), Err(PdcpError::InvalidPdu));
    }
}

#[cfg(test)]
mod entity_tests {
    use super::*;
    use crate::nas_security::{AlgorithmSuite, NasAlgorithms};

    fn sec(cip: u8, int: u8, rb: u8) -> PdcpSecurity {
        PdcpSecurity { ciphering: cip, integrity: int, k_enc: [0x11; 16], k_int: [0x22; 16], rb_identity: rb }
    }

    fn cfg(sn_len: PdcpSnLen, ue: bool) -> PdcpConfig {
        PdcpConfig {
            sn_len,
            rb_id: 1,
            uplink_sender: ue,
            rlc_am: true,
            t_reordering: Some(40),
            discard_timer: None,
            status_report_required: true,
        }
    }

    fn pair(sn_len: PdcpSnLen, mk: impl Fn() -> Box<dyn PdcpCrypto>) -> (PdcpEntity, PdcpEntity) {
        (PdcpEntity::new(cfg(sn_len, true), mk()), PdcpEntity::new(cfg(sn_len, false), mk()))
    }

    #[test]
    fn every_nea_nia_pair_round_trips_through_the_trait_and_the_suite_adapter() {
        for sn_len in [PdcpSnLen::Twelve, PdcpSnLen::Eighteen] {
            for cip in 0..4u8 {
                for int in 0..4u8 {
                    // gNB uses the PdcpSecurity adapter, UE uses the WP-02 suite through SuiteCrypto.
                    let suite = AlgorithmSuite::new(NasAlgorithms { ciphering: cip, integrity: int }, [0x11; 16], [0x22; 16]).unwrap();
                    let mut ue = PdcpEntity::new(cfg(sn_len, true), Box::new(SuiteCrypto(suite)));
                    let mut gnb = PdcpEntity::new(cfg(sn_len, false), Box::new(sec(cip, int, 1)));
                    for i in 0..300u32 {
                        let sdu: Vec<u8> = (0..(5 + i % 20)).map(|k| (k + i) as u8).collect();
                        let up = ue.send(0, &sdu).unwrap();
                        if cip != 0 {
                            assert_ne!(&up[sn_len.header_len()..][..sdu.len()], &sdu[..], "ciphered cip={cip}");
                        }
                        assert_eq!(up.len(), sn_len.header_len() + sdu.len() + if int != 0 { 4 } else { 0 });
                        assert_eq!(gnb.receive(0, &up).unwrap(), vec![sdu.clone()], "UL cip={cip} int={int}");
                        let dn = gnb.send(0, &sdu).unwrap();
                        assert_eq!(ue.receive(0, &dn).unwrap(), vec![sdu], "DL cip={cip} int={int}");
                    }
                    assert_eq!(gnb.integrity_failures(), 0);
                }
            }
        }
    }

    #[test]
    fn integrity_failure_discards_without_state_change() {
        let (mut ue, mut gnb) = pair(PdcpSnLen::Twelve, || Box::new(sec(2, 2, 1)));
        let mut pdu = ue.send(0, b"hello world").unwrap();
        pdu[4] ^= 1;
        assert_eq!(gnb.receive(0, &pdu), Err(PdcpError::IntegrityFailure));
        assert_eq!(gnb.integrity_failures(), 1);
        assert_eq!((gnb.rx_deliv(), gnb.rx_next()), (0, 0));
        // Wrong bearer (different DRB id) fails too.
        let mut other = PdcpEntity::new(PdcpConfig { rb_id: 2, ..cfg(PdcpSnLen::Twelve, false) }, Box::new(sec(2, 2, 2)));
        let ok = ue.send(0, b"second").unwrap();
        assert_eq!(other.receive(0, &ok), Err(PdcpError::IntegrityFailure));
    }

    /// In-order delivery under bounded reordering plus loss, with t-Reordering in virtual time.
    #[test]
    fn in_order_delivery_under_reordering_and_loss_with_t_reordering() {
        for sn_len in [PdcpSnLen::Twelve, PdcpSnLen::Eighteen] {
            let (mut ue, mut gnb) = pair(sn_len, || Box::new(sec(2, 2, 1)));
            let mut x = 0x9e37_79b9_7f4a_7c15u64;
            let mut rnd = move || {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 20) as u32
            };
            // PDUs leave one per ms; each gets a random extra delay of 0..30 ms (reordering); 3% are lost.
            let n = 4_500u32; // wraps the 12-bit SN space
            let mut inflight: alloc::collections::BTreeMap<(u64, u32), Vec<u8>> = Default::default();
            let mut lost = alloc::collections::BTreeSet::new();
            let mut delivered: Vec<(u64, u32)> = Vec::new();
            let mut now = 0u64;
            let mut sent = 0u32;
            while sent < n || !inflight.is_empty() || gnb.next_deadline().is_some() {
                if sent < n {
                    let pdu = ue.send(now, &sent.to_be_bytes()).unwrap();
                    if rnd() % 100 < 3 {
                        lost.insert(sent);
                    } else {
                        inflight.insert((now + 5 + u64::from(rnd() % 30), sent), pdu);
                    }
                    sent += 1;
                }
                while inflight.keys().next().is_some_and(|k| k.0 <= now) {
                    let (_, p) = inflight.pop_first().unwrap();
                    for s in gnb.receive(now, &p).unwrap() {
                        delivered.push((now, u32::from_be_bytes(s.try_into().unwrap())));
                    }
                }
                for s in gnb.tick(now) {
                    delivered.push((now, u32::from_be_bytes(s.try_into().unwrap())));
                }
                now += 1;
            }
            let ids: Vec<u32> = delivered.iter().map(|d| d.1).collect();
            assert!(ids.windows(2).all(|w| w[0] < w[1]), "{sn_len:?}: strictly in COUNT order, no duplicates");
            let expect: Vec<u32> = (0..n).filter(|i| !lost.contains(i)).collect();
            // Delay (30 + 5 ms) < t-Reordering (40) after a gap fills, so nothing intact may be skipped,
            // except SDUs that overtook a lost PDU's slot beyond the timer, which are still delivered (late is not lost).
            assert_eq!(ids, expect, "{sn_len:?}: all intact SDUs delivered exactly once, in order");
            assert!(lost.len() > 100);
        }
    }

    #[test]
    fn t_reordering_expiry_releases_buffered_sdus_after_exactly_the_timer() {
        let (mut ue, mut gnb) = pair(PdcpSnLen::Twelve, || Box::new(sec(0, 0, 1)));
        let p: Vec<Vec<u8>> = (0..4u8).map(|i| ue.send(0, &[i]).unwrap()).collect();
        assert_eq!(gnb.receive(0, &p[0]).unwrap(), vec![vec![0]]);
        assert!(gnb.receive(10, &p[2]).unwrap().is_empty());
        assert_eq!(gnb.next_deadline(), Some(50));
        assert!(gnb.receive(20, &p[3]).unwrap().is_empty());
        assert!(gnb.tick(49).is_empty());
        assert_eq!(gnb.tick(50), vec![vec![2], vec![3]], "expiry delivers buffered SDUs in COUNT order");
        assert_eq!(gnb.rx_deliv(), 4);
        // late PDU 1 is below RX_DELIV: dropped
        assert!(gnb.receive(60, &p[1]).unwrap().is_empty());
        assert_eq!(gnb.next_deadline(), None);
    }

    #[test]
    fn discard_timer_drops_unconfirmed_sdus() {
        let c = PdcpConfig { discard_timer: Some(100), ..cfg(PdcpSnLen::Twelve, true) };
        let mut ue = PdcpEntity::new(c, Box::new(sec(0, 0, 1)));
        ue.send(0, &[1]).unwrap();
        ue.send(50, &[2]).unwrap();
        ue.confirm_delivery(1);
        assert_eq!(ue.next_deadline(), Some(100));
        ue.tick(99);
        assert!(ue.take_discarded().is_empty());
        ue.tick(100);
        assert_eq!(ue.take_discarded(), vec![0]);
        assert_eq!(ue.unconfirmed(), 0);
    }

    #[test]
    fn status_report_layout_and_effect() {
        let (mut ue, mut gnb) = pair(PdcpSnLen::Twelve, || Box::new(sec(0, 0, 1)));
        let dl: Vec<Vec<u8>> = (0..9u8).map(|i| gnb.send(0, &[i]).unwrap()).collect();
        for i in [0usize, 1, 3, 4, 7] {
            ue.receive(0, &dl[i]).unwrap();
        }
        // FMC = 2; bitmap bit i is COUNT FMC+1+i: COUNT 3->bit0, 4->bit1, 7->bit4.
        let rep = ue.build_status_report();
        assert_eq!(rep, vec![0x00, 0, 0, 0, 2, 0b1100_1000]);
        assert_eq!(gnb.unconfirmed(), 9);
        gnb.receive(1, &rep).unwrap();
        let left: Vec<u32> = gnb.export_for_handover().1.iter().map(|x| x.0).collect();
        assert_eq!(left, vec![2, 5, 6, 8]);
        // malformed control PDUs
        assert_eq!(gnb.receive(1, &[0x10, 0, 0, 0, 0]), Err(PdcpError::InvalidPdu)); // type 1 (ROHC feedback) unsupported
        assert_eq!(gnb.receive(1, &[0x00, 0, 0]), Err(PdcpError::InvalidPdu));
        assert_eq!(gnb.receive(1, &[]), Err(PdcpError::InvalidPdu));
        assert_eq!(gnb.receive(1, &[0x80]), Err(PdcpError::InvalidPdu));
    }

    #[test]
    fn am_reestablishment_runs_status_report_and_data_recovery_with_new_keys() {
        let (mut ue, mut gnb) = pair(PdcpSnLen::Eighteen, || Box::new(sec(2, 2, 1)));
        let dl: Vec<Vec<u8>> = (0..10u8).map(|i| gnb.send(0, &[i; 6]).unwrap()).collect();
        let mut got = Vec::new();
        for (i, p) in dl.iter().enumerate() {
            if i % 2 == 0 {
                got.extend(ue.receive(1, p).unwrap());
            }
        }
        // Re-establish both ends with a fresh K_gNB-derived key set.
        let fresh = || -> Box<dyn PdcpCrypto> { Box::new(PdcpSecurity { k_enc: [0x33; 16], k_int: [0x44; 16], ..sec(2, 2, 1) }) };
        let ue_r = ue.reestablish(fresh());
        let gnb_r = gnb.reestablish(fresh());
        // UE sends its status report first (statusReportRequired) and has no data of its own.
        assert_eq!(ue_r.transmit.len(), 1);
        assert_eq!(ue_r.transmit[0][0] & 0x80, 0, "control PDU");
        // gNB retransmits every unconfirmed SDU (all 10: report not yet processed), ascending COUNT.
        assert_eq!(gnb_r.transmit.len(), 1 + 10);
        gnb.receive(2, &ue_r.transmit[0]).unwrap();
        assert_eq!(gnb.unconfirmed(), 5, "status report confirmed the five received SDUs");
        for p in &gnb_r.transmit[1..] {
            got.extend(ue.receive(3, p).unwrap());
        }
        got.extend(ue.tick(100));
        let all: Vec<Vec<u8>> = (0..10u8).map(|i| vec![i; 6]).collect();
        let mut sorted = got.clone();
        sorted.sort();
        assert_eq!(sorted, all, "each SDU exactly once across re-establishment");
        // old keys no longer verify
        let stale = dl[0].clone();
        assert!(ue.receive(4, &stale).is_err() || ue.receive(4, &stale).unwrap().is_empty());
    }

    #[test]
    fn um_reestablishment_resets_counts_and_flushes_reordering_buffer() {
        let c = |ue| PdcpConfig { rlc_am: false, status_report_required: false, ..cfg(PdcpSnLen::Twelve, ue) };
        let mut ue = PdcpEntity::new(c(true), Box::new(sec(2, 0, 1)));
        let mut gnb = PdcpEntity::new(c(false), Box::new(sec(2, 0, 1)));
        let p: Vec<Vec<u8>> = (0..4u8).map(|i| ue.send(0, &[i]).unwrap()).collect();
        gnb.receive(0, &p[0]).unwrap();
        gnb.receive(0, &p[2]).unwrap();
        gnb.receive(0, &p[3]).unwrap();
        let r = gnb.reestablish(Box::new(sec(2, 0, 1)));
        assert_eq!(r.delivered, vec![vec![2], vec![3]]);
        assert!(r.transmit.is_empty());
        assert_eq!((gnb.rx_deliv(), gnb.rx_next(), gnb.tx_next()), (0, 0, 0));
        assert_eq!(gnb.next_deadline(), None);
    }

    /// Xn handover semantics: source SN status transfer + forwarding, target continues COUNTs; the UE
    /// (re-established, AM) sees every SDU exactly once and in order, with already-acked ones suppressed.
    #[test]
    fn handover_data_forwarding_preserves_count_and_exactly_once_in_order() {
        let mk = |k: u8| -> Box<dyn PdcpCrypto> { Box::new(PdcpSecurity { k_enc: [k; 16], k_int: [k ^ 0xff; 16], ..sec(2, 2, 1) }) };
        let mut ue = PdcpEntity::new(cfg(PdcpSnLen::Twelve, true), mk(1));
        let mut src = PdcpEntity::new(cfg(PdcpSnLen::Twelve, false), mk(1));
        let mut got: Vec<Vec<u8>> = Vec::new();
        let pdus: Vec<Vec<u8>> = (0..12u8).map(|i| src.send(0, &[i, i, i]).unwrap()).collect();
        // UE receives 0,1,2 and 5 (out of order); source learns about 0,1,2 only (5 confirmed later is unknown to it).
        for i in [0usize, 1, 2, 5] {
            got.extend(ue.receive(1, &pdus[i]).unwrap());
        }
        for c in 0..3 {
            src.confirm_delivery(c);
        }
        let (st, forward) = src.export_for_handover();
        assert_eq!(st.dl_count, 3);
        assert_eq!(forward.iter().map(|f| f.0).collect::<Vec<_>>(), (3..12).collect::<Vec<_>>());
        // Target: new keys, imports status, sends forwarded SDUs under their original COUNTs, then new data.
        let mut tgt = PdcpEntity::new(cfg(PdcpSnLen::Twelve, false), mk(7));
        tgt.import_sn_status(&st);
        let r = ue.reestablish(mk(7));
        assert_eq!(r.transmit.len(), 1, "UE status report");
        tgt.receive(2, &r.transmit[0]).unwrap();
        for (c, sdu) in &forward {
            let p = tgt.send_forwarded(3, *c, sdu).unwrap();
            got.extend(ue.receive(4, &p).unwrap());
        }
        let fresh = tgt.send(5, &[99, 99, 99]).unwrap();
        got.extend(ue.receive(6, &fresh).unwrap());
        got.extend(ue.tick(1000));
        let mut expect: Vec<Vec<u8>> = (0..12u8).map(|i| vec![i, i, i]).collect();
        expect.push(vec![99; 3]);
        assert_eq!(got, expect, "in order, exactly once (SDU 5 not duplicated, new COUNT 12 follows)");
        assert_eq!(tgt.tx_next(), 13);
        // uplink: target honours already-received UL COUNTs from the status transfer.
        let mut ue2 = PdcpEntity::new(cfg(PdcpSnLen::Twelve, true), mk(7));
        let ul: Vec<Vec<u8>> = (0..4u8).map(|i| ue2.send(0, &[i]).unwrap()).collect();
        let mut tgt2 = PdcpEntity::new(cfg(PdcpSnLen::Twelve, false), mk(7));
        tgt2.import_sn_status(&SnStatus { dl_count: 0, ul_count: 1, ul_received: vec![2] });
        assert!(tgt2.receive(0, &ul[2]).unwrap().is_empty(), "COUNT 2 was delivered by the source: discarded");
        assert_eq!(tgt2.receive(0, &ul[1]).unwrap(), vec![vec![1]]);
        assert_eq!(tgt2.rx_deliv(), 3, "skips COUNT 2");
        assert_eq!(tgt2.receive(0, &ul[3]).unwrap(), vec![vec![3]]);
    }
}
