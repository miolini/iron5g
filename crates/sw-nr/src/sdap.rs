//! SDAP (TS 37.324) and a multi-DRB user-plane stack (SDAP -> PDCP -> RLC).
//!
//! Header formats (§6.2.2.2 DL data PDU, §6.2.2.3 UL data PDU), QoS flow to
//! DRB mapping with the default DRB (§5.2.1, §5.3.1), reflective mapping
//! (RDI, §5.3.2) and the reflective-QoS indication to NAS (RQI, §5.3.2). The
//! SDAP-Config fields come from TS 38.331 `SDAP-Config`.
//!
//! `UserPlane` composes SDAP with per-DRB `PdcpEntity` and an RLC leg (AM with
//! timers, or UM with t-Reassembly) so one UE can carry several DRBs, each
//! with its own security, timers and RLC mode. MAC multiplexing is out of
//! scope: callers `pull` a PDU per DRB for a grant and `receive` per DRB.
//!
//! Not implemented: the SDAP end-marker control PDU (§6.2.2.3 control format
//! is not transcribed here; the need for one is reported as
//! `SdapEvent::EndMarkerRequired`), ROHC/UDC, RLC re-establishment.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::{BTreeMap, VecDeque};

use crate::pdcp::{PdcpCrypto, PdcpEntity, PdcpError, Reestablished};
use crate::rlc_am::{AmConfig, AmEntity, AmEvent, RlcAmError};
use crate::rlc_um::{RlcUmError, SnLen, UmRx, UmTx};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SdapError {
    EmptySdu,
    InvalidPdu,
    /// UL SDAP control PDU (D/C = 0): not supported.
    ControlPduUnsupported,
    InvalidQfi(u8),
    UnknownDrb(u8),
    NoDefaultDrb,
    /// RDI/RQI requested on a DRB whose DL header is absent.
    HeaderAbsent,
}

pub const QFI_MAX: u8 = 63;

/// DL data PDU header octet: RDI | RQI | QFI(6).
pub fn encode_dl_header(rdi: bool, rqi: bool, qfi: u8) -> Result<u8, SdapError> {
    if qfi > QFI_MAX {
        return Err(SdapError::InvalidQfi(qfi));
    }
    Ok((u8::from(rdi) << 7) | (u8::from(rqi) << 6) | qfi)
}

/// UL data PDU header octet: D/C=1 | R=0 | QFI(6).
pub fn encode_ul_header(qfi: u8) -> Result<u8, SdapError> {
    if qfi > QFI_MAX {
        return Err(SdapError::InvalidQfi(qfi));
    }
    Ok(0x80 | qfi)
}

/// Parsed DL header: (RDI, RQI, QFI).
pub fn parse_dl_header(b: u8) -> (bool, bool, u8) {
    (b & 0x80 != 0, b & 0x40 != 0, b & 0x3f)
}

/// Parsed UL data header: QFI. A control PDU or set reserved bit is an error.
pub fn parse_ul_header(b: u8) -> Result<u8, SdapError> {
    if b & 0x80 == 0 {
        return Err(SdapError::ControlPduUnsupported);
    }
    if b & 0x40 != 0 {
        return Err(SdapError::InvalidPdu);
    }
    Ok(b & 0x3f)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SdapRole {
    Ue,
    Gnb,
}

/// Per-DRB part of `SDAP-Config`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SdapDrbConfig {
    pub header_dl: bool,
    pub header_ul: bool,
    pub default_drb: bool,
    /// mappedQoS-FlowsToAdd.
    pub mapped_qfis: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SdapEvent {
    /// UL mapping of `qfi` moved away from `drb`: an end-marker must be sent
    /// on `drb` before using the new DRB (§5.3.1, §5.3.2).
    EndMarkerRequired { drb: u8, qfi: u8 },
    /// RDI=1 received: UL rule `qfi -> drb` stored (reflective mapping).
    ReflectiveMapping { qfi: u8, drb: u8 },
    /// RQI=1 received: tell NAS to derive a reflective QoS rule for `qfi`.
    ReflectiveQosToNas { qfi: u8 },
}

/// One received SDAP SDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdapSdu {
    pub drb: u8,
    /// None when the DRB carries no SDAP header and several QFIs map to it.
    pub qfi: Option<u8>,
    pub rdi: bool,
    pub rqi: bool,
    pub sdu: Vec<u8>,
}

/// SDAP entity of one PDU session.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SdapEntity {
    role: SdapRole,
    pub pdu_session: u8,
    drbs: BTreeMap<u8, SdapDrbConfig>,
    /// gNB: DL QFI -> DRB. UE: UL QFI -> DRB (RRC rules plus reflective).
    map: BTreeMap<u8, u8>,
    events: Vec<SdapEvent>,
}

impl SdapEntity {
    pub fn new(role: SdapRole, pdu_session: u8) -> Self {
        Self { role, pdu_session, drbs: BTreeMap::new(), map: BTreeMap::new(), events: Vec::new() }
    }

    pub fn default_drb(&self) -> Option<u8> {
        self.drbs.iter().find(|(_, c)| c.default_drb).map(|(&d, _)| d)
    }

    /// Apply a DRB's SDAP-Config: register it and (re)map its QoS flows.
    pub fn configure_drb(&mut self, drb: u8, cfg: SdapDrbConfig) -> Result<(), SdapError> {
        if cfg.mapped_qfis.iter().any(|&q| q > QFI_MAX) {
            return Err(SdapError::InvalidQfi(*cfg.mapped_qfis.iter().find(|&&q| q > QFI_MAX).unwrap()));
        }
        if cfg.default_drb {
            for (&d, c) in self.drbs.iter_mut() {
                if d != drb {
                    c.default_drb = false; // only one default DRB per PDU session
                }
            }
        }
        for &q in &cfg.mapped_qfis {
            self.remap(q, drb);
        }
        self.drbs.insert(drb, cfg);
        Ok(())
    }

    /// mappedQoS-FlowsToRelease: the flow falls back to the default DRB.
    pub fn release_qfi(&mut self, qfi: u8) {
        if let Some(old) = self.map.remove(&qfi) {
            if let Some(c) = self.drbs.get_mut(&old) {
                c.mapped_qfis.retain(|&q| q != qfi);
            }
            if self.role == SdapRole::Ue && self.default_drb().is_some_and(|d| d != old) {
                self.events.push(SdapEvent::EndMarkerRequired { drb: old, qfi });
            }
        }
    }

    fn remap(&mut self, qfi: u8, drb: u8) {
        if let Some(old) = self.map.insert(qfi, drb) {
            if old != drb {
                if let Some(c) = self.drbs.get_mut(&old) {
                    c.mapped_qfis.retain(|&q| q != qfi);
                }
                if self.role == SdapRole::Ue {
                    self.events.push(SdapEvent::EndMarkerRequired { drb: old, qfi });
                }
            }
        }
    }

    pub fn take_events(&mut self) -> Vec<SdapEvent> {
        core::mem::take(&mut self.events)
    }

    /// DRB a QoS flow currently uses (stored rule, else the default DRB).
    pub fn drb_for(&self, qfi: u8) -> Result<u8, SdapError> {
        self.map.get(&qfi).copied().or_else(|| self.default_drb()).ok_or(SdapError::NoDefaultDrb)
    }

    /// gNB, DL: map the flow to a DRB and prepend the DL header when configured.
    pub fn tx_dl(&self, qfi: u8, sdu: &[u8], rqi: bool, rdi: bool) -> Result<(u8, Vec<u8>), SdapError> {
        if sdu.is_empty() {
            return Err(SdapError::EmptySdu);
        }
        let drb = self.drb_for(qfi)?;
        let cfg = self.drbs.get(&drb).ok_or(SdapError::UnknownDrb(drb))?;
        if !cfg.header_dl {
            if rqi || rdi {
                return Err(SdapError::HeaderAbsent);
            }
            return Ok((drb, sdu.to_vec()));
        }
        let mut pdu = vec![encode_dl_header(rdi, rqi, qfi)?];
        pdu.extend_from_slice(sdu);
        Ok((drb, pdu))
    }

    /// UE, UL: map the flow to a DRB (stored rule or default) and prepend the UL header when configured.
    pub fn tx_ul(&self, qfi: u8, sdu: &[u8]) -> Result<(u8, Vec<u8>), SdapError> {
        if sdu.is_empty() {
            return Err(SdapError::EmptySdu);
        }
        let drb = self.drb_for(qfi)?;
        let cfg = self.drbs.get(&drb).ok_or(SdapError::UnknownDrb(drb))?;
        if !cfg.header_ul {
            return Ok((drb, sdu.to_vec()));
        }
        let mut pdu = vec![encode_ul_header(qfi)?];
        pdu.extend_from_slice(sdu);
        Ok((drb, pdu))
    }

    fn sole_qfi(&self, drb: u8) -> Option<u8> {
        let cfg = self.drbs.get(&drb)?;
        (cfg.mapped_qfis.len() == 1).then(|| cfg.mapped_qfis[0])
    }

    /// UE, DL PDU received on `drb`: strip the header; RDI stores the
    /// reflective UL rule, RQI is reported for NAS (§5.3.2).
    pub fn rx_dl(&mut self, drb: u8, pdu: &[u8]) -> Result<SdapSdu, SdapError> {
        let cfg = self.drbs.get(&drb).ok_or(SdapError::UnknownDrb(drb))?;
        if !cfg.header_dl {
            if pdu.is_empty() {
                return Err(SdapError::InvalidPdu);
            }
            return Ok(SdapSdu { drb, qfi: self.sole_qfi(drb), rdi: false, rqi: false, sdu: pdu.to_vec() });
        }
        if pdu.len() < 2 {
            return Err(SdapError::InvalidPdu);
        }
        let (rdi, rqi, qfi) = parse_dl_header(pdu[0]);
        if rdi && self.map.get(&qfi) != Some(&drb) {
            self.remap(qfi, drb);
            if let Some(c) = self.drbs.get_mut(&drb) {
                if !c.mapped_qfis.contains(&qfi) {
                    c.mapped_qfis.push(qfi);
                }
            }
            self.events.push(SdapEvent::ReflectiveMapping { qfi, drb });
        }
        if rqi {
            self.events.push(SdapEvent::ReflectiveQosToNas { qfi });
        }
        Ok(SdapSdu { drb, qfi: Some(qfi), rdi, rqi, sdu: pdu[1..].to_vec() })
    }

    /// gNB, UL PDU received on `drb`.
    pub fn rx_ul(&self, drb: u8, pdu: &[u8]) -> Result<SdapSdu, SdapError> {
        let cfg = self.drbs.get(&drb).ok_or(SdapError::UnknownDrb(drb))?;
        if !cfg.header_ul {
            if pdu.is_empty() {
                return Err(SdapError::InvalidPdu);
            }
            return Ok(SdapSdu { drb, qfi: self.sole_qfi(drb), rdi: false, rqi: false, sdu: pdu.to_vec() });
        }
        if pdu.len() < 2 {
            return Err(SdapError::InvalidPdu);
        }
        let qfi = parse_ul_header(pdu[0])?;
        Ok(SdapSdu { drb, qfi: Some(qfi), rdi: false, rqi: false, sdu: pdu[1..].to_vec() })
    }
}

// ---------------------------------------------------------------------------
// Multi-DRB user plane
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserPlaneError {
    Sdap(SdapError),
    Pdcp(PdcpError),
    RlcAm(RlcAmError),
    RlcUm(RlcUmError),
    UnknownDrb(u8),
}

impl From<SdapError> for UserPlaneError {
    fn from(e: SdapError) -> Self {
        Self::Sdap(e)
    }
}
impl From<PdcpError> for UserPlaneError {
    fn from(e: PdcpError) -> Self {
        Self::Pdcp(e)
    }
}
impl From<RlcAmError> for UserPlaneError {
    fn from(e: RlcAmError) -> Self {
        Self::RlcAm(e)
    }
}
impl From<RlcUmError> for UserPlaneError {
    fn from(e: RlcUmError) -> Self {
        Self::RlcUm(e)
    }
}

/// RLC configuration of one DRB.
#[derive(Debug, Clone, Copy)]
pub enum RlcSpec {
    Am(AmConfig),
    Um { sn_len: SnLen, t_reassembly_ms: u64 },
}

#[derive(Debug, Clone)]
enum RlcLeg {
    Am { ent: Box<AmEntity>, submitted: BTreeMap<u64, u32>, n_submitted: u64 },
    Um { tx: UmTx, rx: UmRx, pending: VecDeque<Vec<u8>>, /** PDCP COUNT of each `pending` SDU (same order), for the discardTimer */ pending_counts: VecDeque<Option<u32>>, ready: VecDeque<Vec<u8>> },
}

#[derive(Debug, Clone)]
struct DrbLeg {
    pdcp: PdcpEntity,
    rlc: RlcLeg,
}

impl DrbLeg {
    #[cfg(test)]
    fn rlc_buf_len(&self) -> usize { match &self.rlc { RlcLeg::Am { ent, .. } => ent.tx_buffered(), _ => 0 } }
    fn submit(&mut self, pdcp_pdu: Vec<u8>, count: Option<u32>) -> Result<(), UserPlaneError> {
        match &mut self.rlc {
            RlcLeg::Am { ent, submitted, n_submitted } => {
                ent.submit(&pdcp_pdu)?;
                if let Some(c) = count {
                    submitted.insert(*n_submitted, c);
                }
                *n_submitted += 1;
            }
            RlcLeg::Um { pending, pending_counts, .. } => {
                pending.push_back(pdcp_pdu);
                pending_counts.push_back(count);
            }
        }
        Ok(())
    }

    /// Propagate RLC acknowledgements to PDCP (delivery confirmation, §5.4).
    fn sync_acks(&mut self) {
        if let RlcLeg::Am { ent, submitted, .. } = &mut self.rlc {
            for sn in ent.take_acked() {
                if let Some(c) = submitted.remove(&sn) {
                    self.pdcp.confirm_delivery(c);
                }
            }
        }
    }
}

/// SDAP + per-DRB PDCP/RLC for one PDU session of one UE (either side).
#[derive(Debug, Clone)]
pub struct UserPlane {
    pub sdap: SdapEntity,
    legs: BTreeMap<u8, DrbLeg>,
    rlf: Vec<u8>,
}

impl UserPlane {
    pub fn new(sdap: SdapEntity) -> Self {
        Self { sdap, legs: BTreeMap::new(), rlf: Vec::new() }
    }

    /// Establish a DRB: SDAP mapping, PDCP entity and RLC leg.
    pub fn add_drb(&mut self, drb: u8, sdap_cfg: SdapDrbConfig, pdcp: PdcpEntity, rlc: RlcSpec) -> Result<(), UserPlaneError> {
        self.sdap.configure_drb(drb, sdap_cfg)?;
        let rlc = match rlc {
            RlcSpec::Am(c) => RlcLeg::Am { ent: Box::new(AmEntity::new(c)), submitted: BTreeMap::new(), n_submitted: 0 },
            RlcSpec::Um { sn_len, t_reassembly_ms } => RlcLeg::Um {
                tx: UmTx::new(sn_len),
                rx: UmRx::new(sn_len).with_t_reassembly(t_reassembly_ms),
                pending: VecDeque::new(),
                pending_counts: VecDeque::new(),
                ready: VecDeque::new(),
            },
        };
        self.legs.insert(drb, DrbLeg { pdcp, rlc });
        Ok(())
    }

    pub fn drbs(&self) -> Vec<u8> {
        self.legs.keys().copied().collect()
    }

    pub fn pdcp(&self, drb: u8) -> Option<&PdcpEntity> {
        self.legs.get(&drb).map(|l| &l.pdcp)
    }

    fn enqueue(&mut self, now: u64, drb: u8, sdap_pdu: &[u8]) -> Result<(), UserPlaneError> {
        let leg = self.legs.get_mut(&drb).ok_or(UserPlaneError::UnknownDrb(drb))?;
        let count = leg.pdcp.tx_next();
        let pdu = leg.pdcp.send(now, sdap_pdu)?;
        leg.submit(pdu, Some(count))
    }

    /// UE: send one UL IP packet of QoS flow `qfi`; returns the DRB used.
    pub fn send_ul(&mut self, now: u64, qfi: u8, sdu: &[u8]) -> Result<u8, UserPlaneError> {
        let (drb, pdu) = self.sdap.tx_ul(qfi, sdu)?;
        self.enqueue(now, drb, &pdu)?;
        Ok(drb)
    }

    /// gNB: send one DL packet of QoS flow `qfi` with RQI/RDI; returns the DRB used.
    pub fn send_dl(&mut self, now: u64, qfi: u8, sdu: &[u8], rqi: bool, rdi: bool) -> Result<u8, UserPlaneError> {
        let (drb, pdu) = self.sdap.tx_dl(qfi, sdu, rqi, rdi)?;
        self.enqueue(now, drb, &pdu)?;
        Ok(drb)
    }

    /// DRBs that have something to transmit for a grant at `now`.
    pub fn ready_drbs(&self, now: u64) -> Vec<u8> {
        self.legs
            .iter()
            .filter(|(_, l)| match &l.rlc {
                RlcLeg::Am { ent, .. } => ent.has_data(now),
                RlcLeg::Um { pending, ready, .. } => !pending.is_empty() || !ready.is_empty(),
            })
            .map(|(&d, _)| d)
            .collect()
    }

    /// Next RLC PDU of `drb` for a MAC grant of `max_pdu` bytes.
    pub fn pull(&mut self, now: u64, drb: u8, max_pdu: usize) -> Result<Option<Vec<u8>>, UserPlaneError> {
        let leg = self.legs.get_mut(&drb).ok_or(UserPlaneError::UnknownDrb(drb))?;
        let out = match &mut leg.rlc {
            RlcLeg::Am { ent, .. } => ent.pull_pdu(now, max_pdu)?,
            RlcLeg::Um { tx, pending, pending_counts, ready, .. } => {
                // One SDU may need several grants: its segments are built for this grant and
                // queued; a later, smaller grant holds a PDU back until a large enough one comes.
                if ready.is_empty() {
                    if let Some(sdu) = pending.pop_front() {
                        pending_counts.pop_front();
                        ready.extend(tx.segment(&sdu, max_pdu)?);
                    }
                }
                if ready.front().is_some_and(|p| p.len() <= max_pdu) { ready.pop_front() } else { None }
            }
        };
        leg.sync_acks();
        Ok(out)
    }

    /// Process an RLC PDU received on `drb`; returns SDAP SDUs for the IP layer.
    pub fn receive(&mut self, now: u64, drb: u8, rlc_pdu: &[u8]) -> Result<Vec<SdapSdu>, UserPlaneError> {
        let role = self.sdap_role();
        let leg = self.legs.get_mut(&drb).ok_or(UserPlaneError::UnknownDrb(drb))?;
        let pdcp_pdus: Vec<Vec<u8>> = match &mut leg.rlc {
            RlcLeg::Am { ent, .. } => ent.receive(now, rlc_pdu)?,
            RlcLeg::Um { rx, .. } => rx.receive_at(now, rlc_pdu)?.into_iter().collect(),
        };
        leg.sync_acks();
        let mut sdus = Vec::new();
        for p in pdcp_pdus {
            sdus.extend(leg.pdcp.receive(now, &p)?);
        }
        self.finish_rx(drb, role, sdus)
    }

    fn sdap_role(&self) -> SdapRole {
        self.sdap.role
    }

    fn finish_rx(&mut self, drb: u8, role: SdapRole, sdus: Vec<Vec<u8>>) -> Result<Vec<SdapSdu>, UserPlaneError> {
        let mut out = Vec::new();
        for s in sdus {
            out.push(match role {
                SdapRole::Ue => self.sdap.rx_dl(drb, &s)?,
                SdapRole::Gnb => self.sdap.rx_ul(drb, &s)?,
            });
        }
        Ok(out)
    }

    /// Advance timers of every leg; returns SDAP SDUs released by t-Reordering.
    pub fn tick(&mut self, now: u64) -> Result<Vec<SdapSdu>, UserPlaneError> {
        let role = self.sdap_role();
        let mut released: Vec<(u8, Vec<Vec<u8>>)> = Vec::new();
        for (&drb, leg) in self.legs.iter_mut() {
            match &mut leg.rlc {
                RlcLeg::Am { ent, .. } => {
                    ent.tick(now);
                    if ent.take_events().iter().any(|e| matches!(e, AmEvent::MaxRetxReached { .. })) {
                        self.rlf.push(drb);
                    }
                }
                RlcLeg::Um { rx, .. } => rx.tick(now),
            }
            leg.sync_acks();
            let s = leg.pdcp.tick(now);
            // discardTimer expiry (TS 38.323 5.3): the PDU is removed from the RLC queue unless transmission has started
            let gone = leg.pdcp.take_discarded();
            match &mut leg.rlc {
                RlcLeg::Am { ent, submitted, .. } => {
                    for c in gone {
                        if let Some(n) = submitted.iter().find(|(_, &v)| v == c).map(|(&n, _)| n) {
                            if ent.discard_queued(n) { submitted.remove(&n); }
                        }
                    }
                }
                // UM: only an SDU still in `pending` (not yet segmented for any grant) can go; segments already built stay
                RlcLeg::Um { pending, pending_counts, .. } => {
                    for c in gone {
                        if let Some(pos) = pending_counts.iter().position(|&x| x == Some(c)) {
                            pending_counts.remove(pos);
                            pending.remove(pos);
                        }
                    }
                }
            }
            if !s.is_empty() {
                released.push((drb, s));
            }
        }
        let mut out = Vec::new();
        for (drb, s) in released {
            out.extend(self.finish_rx(drb, role, s)?);
        }
        Ok(out)
    }

    /// DRBs whose AM RLC reached maxRetxThreshold since the last call (RRC: RLF).
    pub fn take_rlf(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.rlf)
    }

    pub fn next_deadline(&self) -> Option<u64> {
        self.legs
            .values()
            .flat_map(|l| {
                let r = match &l.rlc {
                    RlcLeg::Am { ent, .. } => ent.next_deadline(),
                    RlcLeg::Um { rx, .. } => rx.next_deadline(),
                };
                [r, l.pdcp.next_deadline()]
            })
            .flatten()
            .min()
    }

    /// PDCP re-establishment of one DRB (§5.1.2); AM outputs are queued into RLC.
    pub fn reestablish_drb(&mut self, drb: u8, crypto: Box<dyn PdcpCrypto>) -> Result<Vec<SdapSdu>, UserPlaneError> {
        let role = self.sdap_role();
        let leg = self.legs.get_mut(&drb).ok_or(UserPlaneError::UnknownDrb(drb))?;
        let Reestablished { delivered, transmit } = leg.pdcp.reestablish(crypto);
        for p in transmit {
            leg.submit(p, None)?;
        }
        self.finish_rx(drb, role, delivered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdcp::{PdcpConfig, PdcpSecurity, PdcpSnLen};

    #[test]
    fn header_octets_match_37_324() {
        // DL: RDI(1) RQI(1) QFI(6); UL: D/C(1) R(1) QFI(6).
        assert_eq!(encode_dl_header(false, true, 9).unwrap(), 0x49);
        assert_eq!(encode_dl_header(true, false, 63).unwrap(), 0xbf);
        assert_eq!(encode_ul_header(9).unwrap(), 0x89);
        assert_eq!(parse_dl_header(0xc5), (true, true, 5));
        assert_eq!(parse_ul_header(0x89), Ok(9));
        assert_eq!(parse_ul_header(0x09), Err(SdapError::ControlPduUnsupported));
        assert_eq!(parse_ul_header(0xc9), Err(SdapError::InvalidPdu));
        assert_eq!(encode_dl_header(false, false, 64), Err(SdapError::InvalidQfi(64)));
    }

    fn cfg(default_drb: bool, qfis: &[u8], hdr: bool) -> SdapDrbConfig {
        SdapDrbConfig { header_dl: hdr, header_ul: hdr, default_drb, mapped_qfis: qfis.to_vec() }
    }

    #[test]
    fn qfi_to_drb_mapping_default_drb_and_remap() {
        let mut gnb = SdapEntity::new(SdapRole::Gnb, 1);
        assert_eq!(gnb.tx_dl(1, &[1], false, false), Err(SdapError::NoDefaultDrb));
        gnb.configure_drb(1, cfg(true, &[1], true)).unwrap();
        gnb.configure_drb(2, cfg(false, &[5, 6], true)).unwrap();
        assert_eq!(gnb.tx_dl(5, &[0xaa], false, false).unwrap(), (2, vec![0x05, 0xaa]));
        assert_eq!(gnb.tx_dl(7, &[0xaa], true, true).unwrap(), (1, vec![0xc7, 0xaa]), "unmapped flow -> default DRB");
        // RRC moves QFI 6 to a third DRB.
        gnb.configure_drb(3, cfg(false, &[6], true)).unwrap();
        assert_eq!(gnb.drb_for(6), Ok(3));
        assert_eq!(gnb.drb_for(5), Ok(2));
        // headerless DRB cannot carry RDI/RQI
        gnb.configure_drb(4, cfg(false, &[8], false)).unwrap();
        assert_eq!(gnb.tx_dl(8, &[1], true, false), Err(SdapError::HeaderAbsent));
        assert_eq!(gnb.tx_dl(8, &[1], false, false).unwrap(), (4, vec![1]));
        assert_eq!(gnb.rx_ul(4, &[7]).unwrap().qfi, Some(8), "sole mapped QFI recovered without header");
        assert_eq!(gnb.rx_ul(1, &[0x89, 1]).unwrap().qfi, Some(9));
        assert_eq!(gnb.rx_ul(1, &[0x89]), Err(SdapError::InvalidPdu));
        assert_eq!(gnb.rx_ul(9, &[0x89, 1]), Err(SdapError::UnknownDrb(9)));
        assert_eq!(gnb.configure_drb(5, cfg(false, &[64], true)), Err(SdapError::InvalidQfi(64)));
        // default DRB moves: only one default at a time
        gnb.configure_drb(2, cfg(true, &[5], true)).unwrap();
        assert_eq!(gnb.default_drb(), Some(2));
    }

    #[test]
    fn reflective_qos_updates_ul_mapping_and_reports_rqi() {
        let mut ue = SdapEntity::new(SdapRole::Ue, 1);
        ue.configure_drb(1, cfg(true, &[1], true)).unwrap();
        ue.configure_drb(2, cfg(false, &[], true)).unwrap();
        assert_eq!(ue.tx_ul(9, &[1]).unwrap().0, 1, "no rule yet: default DRB");
        // DL PDU for QFI 9 on DRB2 with RDI+RQI.
        let r = ue.rx_dl(2, &[0xc9, 0xde, 0xad]).unwrap();
        assert_eq!((r.qfi, r.rdi, r.rqi, r.sdu.clone()), (Some(9), true, true, vec![0xde, 0xad]));
        assert_eq!(ue.tx_ul(9, &[1]).unwrap(), (2, vec![0x89, 1]), "reflected rule now routes QFI 9 to DRB2");
        assert_eq!(ue.take_events(), vec![SdapEvent::ReflectiveMapping { qfi: 9, drb: 2 }, SdapEvent::ReflectiveQosToNas { qfi: 9 }]);
        // RDI=0 does not touch the rule; later reflection to DRB1 moves it and requires an end-marker on DRB2.
        ue.rx_dl(1, &[0x09, 1]).unwrap();
        assert_eq!(ue.drb_for(9), Ok(2));
        ue.rx_dl(1, &[0x89, 1]).unwrap();
        assert_eq!(ue.drb_for(9), Ok(1));
        assert!(ue.take_events().contains(&SdapEvent::EndMarkerRequired { drb: 2, qfi: 9 }));
    }

    fn pdcp(sn: PdcpSnLen, drb: u8, ue: bool, am: bool) -> PdcpEntity {
        let sec = PdcpSecurity { ciphering: 2, integrity: 2, k_enc: [drb; 16], k_int: [drb ^ 0x55; 16], rb_identity: drb };
        PdcpEntity::new(
            PdcpConfig {
                sn_len: sn,
                rb_id: drb,
                uplink_sender: ue,
                rlc_am: am,
                // AM: must outlast RLC ARQ recovery (poll/status rounds), else PDCP skips repairable gaps.
                t_reordering: Some(if am { 600 } else { 40 }),
                discard_timer: None,
                status_report_required: am,
            },
            Box::new(sec),
        )
    }

    fn am_cfg() -> AmConfig {
        AmConfig {
            sn_len: crate::rlc_am::AmSnLen::Twelve,
            t_poll_retransmit: 45,
            poll_pdu: Some(4),
            poll_byte: None,
            max_retx_threshold: 16,
            t_reassembly: 35,
            t_status_prohibit: 10,
        }
    }

    fn plane(role: SdapRole) -> UserPlane {
        let ue = role == SdapRole::Ue;
        let mut up = UserPlane::new(SdapEntity::new(role, 1));
        up.add_drb(1, cfg(true, &[1], true), pdcp(PdcpSnLen::Twelve, 1, ue, false), RlcSpec::Um { sn_len: SnLen::Twelve, t_reassembly_ms: 35 }).unwrap();
        up.add_drb(2, cfg(false, &[5], true), pdcp(PdcpSnLen::Eighteen, 2, ue, true), RlcSpec::Am(am_cfg())).unwrap();
        // DRB3 exists on the gNB with QFI 9; the UE learns that only through reflective QoS.
        let q9: &[u8] = if ue { &[] } else { &[9] };
        up.add_drb(3, cfg(false, q9, true), pdcp(PdcpSnLen::Twelve, 3, ue, true), RlcSpec::Am(am_cfg())).unwrap();
        up
    }

    /// TS 38.323 5.3 + 38.322 5.4: when the PDCP discardTimer expires, an SDU whose transmission has not started leaves the RLC queue;
    /// an SDU already handed to MAC stays (RLC has begun sending it).
    #[test]
    fn discard_timer_removes_untransmitted_sdus_from_the_rlc_queue() {
        let sec = PdcpSecurity { ciphering: 2, integrity: 2, k_enc: [1; 16], k_int: [0x54; 16], rb_identity: 1 };
        let pd = PdcpEntity::new(
            PdcpConfig { sn_len: PdcpSnLen::Twelve, rb_id: 1, uplink_sender: true, rlc_am: true, t_reordering: Some(600), discard_timer: Some(100), status_report_required: false },
            Box::new(sec),
        );
        let build = |discard: bool| {
            let mut up = UserPlane::new(SdapEntity::new(SdapRole::Ue, 1));
            let p = if discard { pd.clone() } else { pdcp(PdcpSnLen::Twelve, 1, true, true) }; // control: no discardTimer
            up.add_drb(1, cfg(true, &[1], true), p, RlcSpec::Am(am_cfg())).unwrap();
            for i in 0..3u8 { up.send_ul(0, 1, &[i; 20]).unwrap(); }
            // MAC grant: the first SDU goes out whole, two stay queued
            assert!(up.pull(1, 1, 200).unwrap().is_some());
            up
        };
        let mut up = build(true);
        assert!(up.ready_drbs(50).contains(&1), "two SDUs still queued before expiry");
        up.tick(100).unwrap();
        assert!(!up.ready_drbs(100).contains(&1), "expired queued SDUs are gone from the RLC queue");
        let mut ctl = build(false);
        ctl.tick(100).unwrap();
        assert!(ctl.ready_drbs(100).contains(&1), "negative control: without discardTimer they stay queued");
        // the transmitted SDU is not removed: its COUNT is reported discarded by PDCP, RLC keeps it for ARQ
        assert!(up.legs[&1].rlc_buf_len() >= 1);
    }

    /// Same as the AM test for an RLC UM leg: an SDU not yet segmented leaves the queue at discardTimer expiry; one already
    /// segmented for a grant stays (its remaining segments are still sent).
    #[test]
    fn discard_timer_removes_unsegmented_sdus_from_a_um_leg() {
        let sec = PdcpSecurity { ciphering: 2, integrity: 2, k_enc: [1; 16], k_int: [0x54; 16], rb_identity: 1 };
        let timed = PdcpEntity::new(
            PdcpConfig { sn_len: PdcpSnLen::Twelve, rb_id: 1, uplink_sender: true, rlc_am: false, t_reordering: Some(40), discard_timer: Some(100), status_report_required: false },
            Box::new(sec),
        );
        let build = |discard: bool, grant: usize| {
            let mut up = UserPlane::new(SdapEntity::new(SdapRole::Ue, 1));
            let p = if discard { timed.clone() } else { pdcp(PdcpSnLen::Twelve, 1, true, false) }; // control: no discardTimer
            up.add_drb(1, cfg(true, &[1], true), p, RlcSpec::Um { sn_len: SnLen::Twelve, t_reassembly_ms: 35 }).unwrap();
            for i in 0..3u8 { up.send_ul(0, 1, &[i; 40]).unwrap(); }
            // first SDU is segmented into several PDUs by a small grant; the other two stay whole in `pending`
            assert!(up.pull(1, 1, grant).unwrap().is_some());
            up
        };
        let mut up = build(true, 20);
        up.tick(100).unwrap();
        // the in-progress SDU still has queued segments, the two unsegmented SDUs are gone
        let mut left = 0;
        while up.pull(101, 1, 20).unwrap().is_some() { left += 1; }
        assert!(left >= 1 && left <= 4, "only the segments of the SDU already in progress remain, got {left}");
        let mut ctl = build(false, 20);
        ctl.tick(100).unwrap();
        let mut n = 0;
        while ctl.pull(101, 1, 20).unwrap().is_some() { n += 1; }
        assert!(n > left + 2, "negative control keeps the two unsegmented SDUs too ({n} vs {left})");
    }

    /// Three DRBs (UM default + two AM) between a UE and a gNB over a lossy 4 ms channel in virtual time.
    #[test]
    fn multi_drb_user_plane_over_lossy_channel() {
        let mut ue = plane(SdapRole::Ue);
        let mut gnb = plane(SdapRole::Gnb);
        let mut x = 0xdead_beef_1234_5678u64;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u32
        };
        let mut wire: BTreeMap<(u64, u32), (bool, u8, Vec<u8>)> = BTreeMap::new(); // (to_gnb, drb, pdu)
        let mut seq = 0u32;
        let mut ul: BTreeMap<u8, Vec<(u8, Vec<u8>)>> = BTreeMap::new();
        let mut dl: BTreeMap<u8, Vec<(u8, Vec<u8>)>> = BTreeMap::new();
        let (mut ul_sent, mut dl_sent) = (BTreeMap::<u8, usize>::new(), BTreeMap::<u8, usize>::new());
        let mut events = Vec::new();
        for now in 0..40_000u64 {
            if now < 3000 && now % 3 == 0 {
                let i = (now / 3) as u32;
                // UL: QFI 1 (DRB1 UM), QFI 5 (DRB2 AM); DL: QFI 5, QFI 9 (DRB3, with RDI|RQI on the first)
                let p = i.to_be_bytes().repeat(1 + (i % 15) as usize);
                let d = ue.send_ul(now, 1, &p).unwrap();
                *ul_sent.entry(d).or_default() += 1;
                let d = ue.send_ul(now, 5, &p).unwrap();
                *ul_sent.entry(d).or_default() += 1;
                let d = gnb.send_dl(now, 5, &p, false, false).unwrap();
                *dl_sent.entry(d).or_default() += 1;
                let d = gnb.send_dl(now, 9, &p, i == 0, i == 0).unwrap();
                *dl_sent.entry(d).or_default() += 1;
            }
            // UE learns the reflective rule from the first DL QFI-9 PDU; afterwards UL QFI 9 uses DRB3.
            if now > 2000 && now < 2300 && now % 10 == 0 {
                let d = ue.send_ul(now, 9, &(now as u32).to_be_bytes()).unwrap();
                assert_eq!(d, 3, "reflective mapping routes QFI 9 to DRB3");
                *ul_sent.entry(d).or_default() += 1;
            }
            let due: Vec<_> = wire.range(..(now + 1, 0)).map(|(k, _)| *k).collect();
            for k in due {
                let (to_gnb, drb, pdu) = wire.remove(&k).unwrap();
                let (rx, sink) = if to_gnb { (&mut gnb, &mut ul) } else { (&mut ue, &mut dl) };
                for s in rx.receive(now, drb, &pdu).unwrap() {
                    sink.entry(s.drb).or_default().push((s.qfi.unwrap(), s.sdu));
                }
            }
            for (to_gnb, side) in [(true, &mut ue), (false, &mut gnb)] {
                // SDUs released by t-Reordering are received by this side: the UE receives DL, the gNB UL.
                let rx_sink = if to_gnb { &mut dl } else { &mut ul };
                for s in side.tick(now).unwrap() {
                    rx_sink.entry(s.drb).or_default().push((s.qfi.unwrap(), s.sdu));
                }
                for drb in side.ready_drbs(now) {
                    if let Some(p) = side.pull(now, drb, 64).unwrap() {
                        let lossy = rnd() % 100 < if drb == 1 { 5 } else { 12 };
                        if !lossy {
                            seq += 1;
                            wire.insert((now + 4, seq), (to_gnb, drb, p));
                        }
                    }
                }
            }
            events.extend(ue.sdap.take_events());
        }
        assert!(ue.take_rlf().is_empty() && gnb.take_rlf().is_empty());
        // AM DRBs: exactly once, in order, nothing lost.
        let mk = |i: u32| i.to_be_bytes().repeat(1 + (i % 15) as usize);
        for (name, got, drb, qfi) in [("UL DRB2", &ul, 2u8, 5u8), ("DL DRB2", &dl, 2, 5), ("DL DRB3", &dl, 3, 9)] {
            let v = &got[&drb];
            assert!(v.iter().all(|(q, _)| *q == qfi), "{name} QFI");
            assert_eq!(v.len(), 1000, "{name} count");
            for (i, (_, s)) in v.iter().enumerate() {
                assert_eq!(*s, mk(i as u32), "{name} #{i}");
            }
        }
        // UM DRB1 (5% loss, t-Reassembly discards partials): only intact SDUs, in order, never corrupted.
        let v = &ul[&1];
        assert!(v.len() > 800 && v.len() <= 1000, "UM delivered {}", v.len());
        let ids: Vec<u32> = v.iter().map(|(_, s)| u32::from_be_bytes(s[..4].try_into().unwrap())).collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
        for (id, (_, s)) in ids.iter().zip(v) {
            assert_eq!(*s, mk(*id));
        }
        // UL QFI 9 on DRB3 (reflective rule) got through exactly once.
        assert_eq!(ul_sent[&3], 29);
        assert_eq!(ul[&3].len(), 29);
        assert!(events.contains(&SdapEvent::ReflectiveMapping { qfi: 9, drb: 3 }));
        assert!(events.contains(&SdapEvent::ReflectiveQosToNas { qfi: 9 }));
        // PDCP learned delivery confirmations from RLC acks: nothing left unconfirmed on AM DRBs.
        for (up, name) in [(&ue, "ue"), (&gnb, "gnb")] {
            for d in [2u8, 3] {
                assert_eq!(up.pdcp(d).unwrap().unconfirmed(), 0, "{name} DRB{d} fully confirmed");
            }
        }
        let _ = dl_sent;
    }
}
