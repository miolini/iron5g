//! 5GSM procedures at the UE and at the SMF (TS 24.501 clause 6): UE-requested PDU session establishment (6.4.1),
//! modification (6.4.2) and release (6.4.3), network-requested modification (6.3.2) and release (6.3.3), 5GSM status
//! (6.5). The machines exchange *plain 5GSM messages*; carrying them in (UL/DL) NAS TRANSPORT and the security
//! protection is the 5GMM layer's job (`ue_mm`, `amf_mm`).

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;

use super::{sm_name, status_5gsm, Timer, Trace, MAX_EXPIRIES};
use crate::nas_ie::*;
use crate::nas_session::PduSessionType;
use crate::nas_sm::*;

/// 5GSM cause values (table 9.11.4.2.1).
pub mod scause {
    pub const INSUFFICIENT_RESOURCES: u8 = 26;
    pub const MISSING_OR_UNKNOWN_DNN: u8 = 27;
    /// #67 "insufficient resources for specific slice and DNN" (TS 24.501 V19.8.0 9.11.4.2).
    pub const INSUFFICIENT_RESOURCES_SLICE_DNN: u8 = 67;
    /// #69 "insufficient resources for specific slice".
    pub const INSUFFICIENT_RESOURCES_SLICE: u8 = 69;
    pub const UNKNOWN_PDU_SESSION_TYPE: u8 = 28;
    pub const USER_AUTH_FAILED: u8 = 29;
    pub const REGULAR_DEACTIVATION: u8 = 36;
    pub const REACTIVATION_REQUESTED: u8 = 39;
    pub const INVALID_PDU_SESSION_ID: u8 = 43;
    pub const SEMANTIC_ERROR_PACKET_FILTER: u8 = 44;
    pub const SEMANTIC_ERROR_QOS: u8 = 83;
    pub const PDU_SESSION_DOES_NOT_EXIST: u8 = 54;
    pub const INVALID_PTI: u8 = 81;
    pub const MSG_TYPE_NONEXISTENT: u8 = 97;
    pub const MSG_NOT_COMPATIBLE_STATE: u8 = 98;
    pub const PROTOCOL_ERROR: u8 = 111;
}

/// PDU session state (24.501 6.1.3.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PduState {
    Inactive,
    ActivePending,
    Active,
    InactivePending,
    ModificationPending,
}

/// A 5GSM message to carry in UL (UE) / DL (SMF) NAS TRANSPORT.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SmTx {
    pub pdu_session_id: u8,
    /// Plain 5GSM message.
    pub payload: Vec<u8>,
    /// UL only: "Request type" value for the transport IE (1 initial request, 2 existing PDU session), if any.
    pub request_type: Option<u8>,
    /// UL only: DNN IE content for an establishment request.
    pub dnn: Option<Vec<u8>>,
    pub msg_type: u8,
}

/// What the machines tell their owner beside messages.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SmEvent {
    Established(u8),
    Rejected(u8, u8),
    Modified(u8),
    Released(u8),
    /// UE released the session locally after T3582 exhaustion or a routing failure: the 5GMM must run a
    /// mobility registration update with the PDU session status IE (6.4.3.5 a).
    LocalReleaseNeedsRegistration(u8),
    Aborted(u8),
    /// Multicast MBS outcome on PDU session `.0` (TS 24.501 6.3.2.3 / 6.4.2.3 / 6.4.2.4, docs/mcptt.md 7): MBS decision
    /// (`nas_mbs::md`, or `md::REMOVED` for a local leave after a reject), rejection cause, MBS Service ID of the TMGI.
    Mbs(u8, u8, u8, u32),
}

pub fn pdu_session_type_from(v: u8) -> Option<PduSessionType> {
    match v & 7 {
        1 => Some(PduSessionType::Ipv4),
        2 => Some(PduSessionType::Ipv6),
        3 => Some(PduSessionType::Ipv4v6),
        _ => None,
    }
}

// ===========================================================================================================
// UE side

#[derive(Debug, Clone)]
pub struct UeSession {
    pub id: u8,
    pub state: PduState,
    pub session_type: PduSessionType,
    /// PDU address IE content (type octet + address) as received.
    pub address: Vec<u8>,
    pub qos_rules: Vec<QosRule>,
    pub flow_descs: Vec<QosFlowDesc>,
    pub ambr: Option<SessionAmbr>,
    pub dnn: Option<String>,
    /// Cause of the last reject / release.
    pub last_cause: u8,
    /// S-NSSAI requested for this session (UL NAS TRANSPORT, TS 24.501 8.7.2.1); `None` = the UE's configured PDU S-NSSAI.
    pub snssai: Option<Snssai>,
    /// P-CSCF IPv6 address the network gave in the accept's extended PCO (6.4.1.3), when the request asked for it.
    pub pcscf: Option<[u8; 16]>,
    /// The network accepted it as an always-on PDU session (Always-on PDU session indication 9.11.4.3 "required" in the
    /// accept, 6.4.1.3, or in a modification command, 6.4.2.2): its user plane is requested at every service request
    /// from 5GMM-IDLE (5.6.1.2.1).
    pub always_on: bool,
    /// Multicast MBS sessions the network accepted this PDU session into (Received MBS container, 6.3.2.3).
    pub mbs: Vec<crate::nas_mbs::Tmgi>,
    /// The MBS join / leave of the running UE-requested modification (operation, TMGI).
    mbs_pending: Option<(u8, crate::nas_mbs::Tmgi)>,
    /// ATSSS container negotiated for an MA-PDU session (TS 24.501 §6.4.1.2 / §9.11.4.22, NAS-061).
    pub atsss: Option<crate::atsss::AtsssContainer>,
    /// Reflective QoS timer in seconds (TS 24.501 §9.11.4.12) and active derived `(qfi, expires_at_ms)` rules.
    pub rq_timer_s: u32,
    pub reflective_rules: Vec<(u8, u64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
enum TxnKind {
    Establish,
    Modify,
    Release,
}

#[derive(Debug, Clone)]
struct Txn {
    /// Timer duration calculated at the start of the procedure (TS 24.501 4.23.4: not re-calculated).
    dur: u64,
    pti: u8,
    id: u8,
    kind: TxnKind,
    tx: SmTx,
    timer: Timer,
}

/// The UE 5GSM entity.
#[derive(Default)]
pub struct UeSm {
    /// NAS timer set for new procedures (table 10.3.1 terrestrial by default; the 5GMM entity sets the satellite
    /// values at procedure start, `nas_proc::ntn`).
    pub timers: super::ntn::NasTimerSet,
    pub sessions: BTreeMap<u8, UeSession>,
    txns: Vec<Txn>,
    next_pti: u8,
    pub events: Vec<SmEvent>,
    pub trace: Trace,
    /// Include the Always-on PDU session requested IE (9.11.4.4, value 1) in establishment requests (6.4.1.2; a router
    /// that keeps its WAN session up, docs/core-network.md 15.2 T9).
    pub always_on_request: bool,
    /// SSC mode IE (9.11.4.16) of establishment requests; `None` = not included (the network picks the default).
    pub ssc_mode: Option<u8>,
    /// T3396 per DNN (DNN IE content; TS 24.501 V19.8.0 6.2.7, 6.4.1.4.2): `Some(expiry ms)` running, `None` "deactivated"
    /// (no new request for that DNN until the timer is stopped). No entry: not running.
    pub t3396: BTreeMap<Vec<u8>, Option<u64>>,
    /// Back-off timers of PDU session establishment rejects not due to congestion control (TS 24.501 V19.8.0 6.4.1.4.3), per
    /// [DNN IE content, S-NSSAI (SST, SD) or none, DNN-only (#27 "missing or unknown DNN": every S-NSSAI)]: `Some(expiry ms)`
    /// running, `None` deactivated (until switch-off).
    pub sm_backoff: BTreeMap<(Vec<u8>, Option<(u8, Option<[u8; 3]>)>, bool), Option<u64>>,
    /// S-NSSAI based congestion control (TS 24.501 V19.8.0 6.2.8, 6.4.1.4.2): T3585 per S-NSSAI (#69, key DNN `None`) and
    /// T3584 per [S-NSSAI, DNN] (#67); `Some(expiry ms)` running, `None` deactivated.
    pub slice_backoff: BTreeMap<(Option<Vec<u8>>, Option<(u8, Option<[u8; 3]>)>), Option<u64>>,
}

/// 5GSM causes of 6.4.1.4.3 that do not start the establishment back-off timer (congestion #26 has T3396, #69 / #67 the
/// S-NSSAI based back-off, the others their own handling).
const BACKOFF_EXCLUDED: [u8; 14] = [26, 28, 39, 46, 50, 51, 54, 57, 58, 61, 67, 68, 69, 86];

/// Extended protocol configuration options (TS 24.008 10.5.6.3A, carried in 5GSM messages by TS 24.501 6.4.1.2 / 6.4.1.3):
/// octet 1 = ext bit + configuration protocol 000 (PPP for use with IP PDP type or IP PDN type), then containers
/// `[id (2 octets), length, contents]`. Container 0001H = P-CSCF IPv6 Address (the UE sends it empty to request, the network
/// answers with the 16-octet address; TS 24.229 B.2.2.1 / TS 24.008 10.5.6.3A table 10.5.154a).
pub const EPCO_PCSCF_IPV6: u16 = 0x0001;
const EPCO_HEADER: u8 = 0x80;

/// ePCO content of a request for the P-CSCF IPv6 address.
pub fn epco_pcscf_request() -> Vec<u8> {
    vec![EPCO_HEADER, (EPCO_PCSCF_IPV6 >> 8) as u8, EPCO_PCSCF_IPV6 as u8, 0]
}

/// ePCO content carrying the P-CSCF IPv6 address.
pub fn epco_pcscf_answer(addr: [u8; 16]) -> Vec<u8> {
    let mut v = vec![EPCO_HEADER, (EPCO_PCSCF_IPV6 >> 8) as u8, EPCO_PCSCF_IPV6 as u8, 16];
    v.extend_from_slice(&addr);
    v
}

/// The containers of an ePCO content as `(id, contents)`; `None` when it is malformed (bad header, truncated container).
pub fn epco_containers(b: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    if *b.first()? != EPCO_HEADER {
        return None;
    }
    let (mut i, mut v) = (1, Vec::new());
    while i < b.len() {
        let id = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]);
        let n = usize::from(*b.get(i + 2)?);
        v.push((id, b.get(i + 3..i + 3 + n)?));
        i += 3 + n;
    }
    Some(v)
}

/// The UE asks for the P-CSCF address (an empty 0001H container).
pub fn epco_asks_pcscf(b: &[u8]) -> bool {
    epco_containers(b).is_some_and(|c| c.iter().any(|(id, d)| *id == EPCO_PCSCF_IPV6 && d.is_empty()))
}

/// The P-CSCF IPv6 address of an answer (a 16-octet 0001H container).
pub fn epco_pcscf_of(b: &[u8]) -> Option<[u8; 16]> {
    epco_containers(b)?.into_iter().find(|(id, d)| *id == EPCO_PCSCF_IPV6 && d.len() == 16).map(|(_, d)| d.try_into().unwrap())
}

fn half(m: &NasMessage, name: &str) -> Option<u8> {
    m.get(name).and_then(|v| v.first().copied())
}

impl UeSm {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn session(&self, id: u8) -> Option<&UeSession> {
        self.sessions.get(&id)
    }

    pub fn state(&self, id: u8) -> PduState {
        self.sessions.get(&id).map_or(PduState::Inactive, |s| s.state)
    }

    /// Bitmap of active PDU sessions for the PDU session status IE (9.11.3.44): octet 1 bits for ids 0-7, octet 2 8-15.
    pub fn pdu_session_status(&self) -> [u8; 2] {
        let mut b = [0u8; 2];
        for (id, s) in &self.sessions {
            if matches!(s.state, PduState::Active | PduState::ModificationPending | PduState::InactivePending) && *id < 16 {
                b[usize::from(*id / 8)] |= 1 << (id % 8);
            }
        }
        b
    }

    fn alloc_pti(&mut self) -> u8 {
        loop {
            self.next_pti = if self.next_pti >= 254 { 1 } else { self.next_pti + 1 };
            if !self.txns.iter().any(|t| t.pti == self.next_pti) {
                return self.next_pti;
            }
        }
    }

    fn start_txn(&mut self, now: u64, tx: SmTx, pti: u8, kind: TxnKind, dur: u64, name: &'static str) -> SmTx {
        let mut timer = Timer::default();
        timer.start(now, dur);
        self.trace.push(|| format!("START {name}"));
        self.trace.push(|| format!("TX {}", sm_name(tx.msg_type)));
        self.txns.push(Txn { dur, pti, id: tx.pdu_session_id, kind, tx: tx.clone(), timer });
        tx
    }

    /// UE-requested PDU session establishment (6.4.1.2). `dnn` is the DNN string (e.g. "internet").
    pub fn establish(&mut self, now: u64, id: u8, session_type: PduSessionType, dnn: &str) -> Result<SmTx, u8> {
        self.establish_with(now, id, session_type, dnn, None)
    }

    /// As [`UeSm::establish`] on the S-NSSAI `snssai` (several sessions on different slices, TS 23.501 5.15.5.3).
    pub fn establish_with(&mut self, now: u64, id: u8, session_type: PduSessionType, dnn: &str, snssai: Option<Snssai>) -> Result<SmTx, u8> {
        if id == 0 || id > 15 {
            return Err(scause::INVALID_PDU_SESSION_ID);
        }
        if self.sessions.get(&id).is_some_and(|s| s.state != PduState::Inactive) {
            return Err(scause::MSG_NOT_COMPATIBLE_STATE);
        }
        let dnn_ie = encode_dnn(dnn).map_err(|_| scause::PROTOCOL_ERROR)?;
        // TS 24.501 V19.8.0 6.4.1.4.2 a) 1): no PDU SESSION ESTABLISHMENT REQUEST for a DNN whose T3396 runs (or is deactivated)
        if self.t3396_running(now, &dnn_ie) {
            self.trace.push(|| format!("T3396 running for DNN {dnn}: no establishment request"));
            return Err(scause::INSUFFICIENT_RESOURCES);
        }
        // 6.4.1.4.3: an establishment back-off for [DNN, S-NSSAI] (or [DNN] after #27) blocks the request
        let key = snssai.map(|n| (n.sst, n.sd));
        let blocked = |k: &(Vec<u8>, Option<(u8, Option<[u8; 3]>)>, bool)| self.sm_backoff.get(k).is_some_and(|e| e.map_or(true, |x| now < x));
        let slice_blocked = |k: &(Option<Vec<u8>>, Option<(u8, Option<[u8; 3]>)>)| self.slice_backoff.get(k).is_some_and(|e| e.map_or(true, |x| now < x));
        if slice_blocked(&(None, key)) || slice_blocked(&(Some(dnn_ie.clone()), key)) {
            self.trace.push(|| format!("T3585 / T3584 running for S-NSSAI {key:?} (DNN {dnn}): no establishment request"));
            return Err(scause::INSUFFICIENT_RESOURCES);
        }
        if blocked(&(dnn_ie.clone(), key, false)) || blocked(&(dnn_ie.clone(), None, true)) {
            self.trace.push(|| format!("establishment back-off running for DNN {dnn} / S-NSSAI {key:?}: no establishment request"));
            return Err(scause::INSUFFICIENT_RESOURCES);
        }
        let pti = self.alloc_pti();
        let mut msg = NasMessage::sm(MT_PDU_SESSION_ESTABLISHMENT_REQUEST, id, pti)
            .with("Integrity protection maximum data rate", &[0xff, 0xff])
            .with("PDU session type", &[session_type as u8]);
        if let Some(m) = self.ssc_mode {
            msg.set("SSC mode", &[m & 7]);
        }
        if self.always_on_request {
            msg.set("Always-on PDU session requested", &[1]);
        }
        // IMS registration needs a P-CSCF: ask for its IPv6 address in the ePCO (TS 24.501 6.4.1.2, TS 24.229 B.2.2.1); the MC
        // client registers from the mission-critical session too (DNN `mcx`, docs/mcptt.md 9)
        if (dnn.eq_ignore_ascii_case("ims") || dnn.eq_ignore_ascii_case(crate::fw_session::MC_DNN)) && session_type != PduSessionType::Ipv4 {
            msg.set("Extended protocol configuration options", &epco_pcscf_request());
        }
        let payload = msg.encode().map_err(|_| scause::PROTOCOL_ERROR)?;
        self.sessions.insert(
            id,
            UeSession {
                id,
                state: PduState::ActivePending,
                session_type,
                address: Vec::new(),
                qos_rules: Vec::new(),
                flow_descs: Vec::new(),
                ambr: None,
                dnn: Some(dnn.to_string()),
                last_cause: 0,
                snssai,
                pcscf: None,
                always_on: false,
                mbs: Vec::new(),
                mbs_pending: None,
                atsss: None,
                rq_timer_s: 0,
                reflective_rules: Vec::new(),
            },
        );
        let tx = SmTx { pdu_session_id: id, payload, request_type: Some(1), dnn: Some(dnn_ie), msg_type: MT_PDU_SESSION_ESTABLISHMENT_REQUEST };
        Ok(self.start_txn(now, tx, pti, TxnKind::Establish, self.timers.t3580, "T3580"))
    }

    /// UE-requested Multi-Access (MA) PDU session establishment with ATSSS (TS 24.501 §6.4.1.2, Request type = 4).
    pub fn establish_ma_pdu(
        &mut self,
        now: u64,
        id: u8,
        session_type: PduSessionType,
        dnn: &str,
        snssai: Option<Snssai>,
        atsss: crate::atsss::AtsssContainer,
    ) -> Result<SmTx, u8> {
        let mut tx = self.establish_with(now, id, session_type, dnn, snssai)?;
        tx.request_type = Some(4); // TS 24.501 9.11.3.47: MA PDU request
        if let Some(s) = self.sessions.get_mut(&id) {
            s.atsss = Some(atsss);
        }
        Ok(tx)
    }

    /// Install or refresh a Reflective QoS UL rule on receiving DL SDAP `RQI = 1` (TS 24.501 §6.2.5).
    pub fn on_reflective_qos(&mut self, now: u64, id: u8, qfi: u8) -> bool {
        let Some(s) = self.sessions.get_mut(&id) else { return false };
        if s.state != PduState::Active || s.rq_timer_s == 0 {
            return false;
        }
        let exp = now.saturating_add(u64::from(s.rq_timer_s) * 1_000);
        if let Some(entry) = s.reflective_rules.iter_mut().find(|(q, _)| *q == qfi) {
            entry.1 = exp;
        } else {
            s.reflective_rules.push((qfi, exp));
        }
        true
    }

    /// Expire Reflective QoS rules whose RQ timer elapsed.
    pub fn prune_reflective_qos(&mut self, now: u64, id: u8) {
        if let Some(s) = self.sessions.get_mut(&id) {
            s.reflective_rules.retain(|&(_, exp)| now < exp);
        }
    }

    /// UE-requested PDU session modification (6.4.2.2) asking for `rules` (Requested QoS rules IE) if non-empty.
    pub fn modify(&mut self, now: u64, id: u8, rules: &[QosRule]) -> Result<SmTx, u8> {
        match self.sessions.get(&id) {
            Some(s) if s.state == PduState::Active => {}
            Some(_) => return Err(scause::MSG_NOT_COMPATIBLE_STATE),
            None => return Err(scause::INVALID_PDU_SESSION_ID),
        }
        if self.modification_blocked(now, id) {
            return Err(scause::INSUFFICIENT_RESOURCES);
        }
        let pti = self.alloc_pti();
        let mut m = NasMessage::sm(MT_PDU_SESSION_MODIFICATION_REQUEST, id, pti);
        if !rules.is_empty() {
            m.set("Requested QoS rules", &encode_qos_rules(rules).map_err(|_| scause::SEMANTIC_ERROR_QOS)?);
        }
        let payload = m.encode().map_err(|_| scause::PROTOCOL_ERROR)?;
        let s = self.sessions.get_mut(&id).unwrap();
        s.state = PduState::ModificationPending;
        s.mbs_pending = None;
        let tx = SmTx { pdu_session_id: id, payload, request_type: None, dnn: None, msg_type: MT_PDU_SESSION_MODIFICATION_REQUEST };
        Ok(self.start_txn(now, tx, pti, TxnKind::Modify, self.timers.t3581, "T3581"))
    }

    /// Join (`nas_mbs::OP_JOIN`) or leave (`OP_LEAVE`) a multicast MBS session: UE-requested PDU session modification with the
    /// Requested MBS container (6.4.2.2, TS 23.247 7.2.1.3).
    pub fn mbs(&mut self, now: u64, id: u8, op: u8, tmgi: crate::nas_mbs::Tmgi) -> Result<SmTx, u8> {
        match self.sessions.get(&id) {
            Some(s) if s.state == PduState::Active => {}
            Some(_) => return Err(scause::MSG_NOT_COMPATIBLE_STATE),
            None => return Err(scause::INVALID_PDU_SESSION_ID),
        }
        if self.modification_blocked(now, id) {
            return Err(scause::INSUFFICIENT_RESOURCES);
        }
        let pti = self.alloc_pti();
        let c = crate::nas_mbs::RequestedMbs { sessions: vec![(op, crate::nas_mbs::MbsSessionId::Tmgi(tmgi))] }.encode();
        let payload = NasMessage::sm(MT_PDU_SESSION_MODIFICATION_REQUEST, id, pti).with("Requested MBS container", &c).encode().map_err(|_| scause::PROTOCOL_ERROR)?;
        let s = self.sessions.get_mut(&id).unwrap();
        s.state = PduState::ModificationPending;
        s.mbs_pending = Some((op, tmgi));
        let tx = SmTx { pdu_session_id: id, payload, request_type: None, dnn: None, msg_type: MT_PDU_SESSION_MODIFICATION_REQUEST };
        Ok(self.start_txn(now, tx, pti, TxnKind::Modify, self.timers.t3581, "T3581"))
    }

    /// UE-requested PDU session release (6.4.3.2).
    pub fn release(&mut self, now: u64, id: u8) -> Result<SmTx, u8> {
        match self.sessions.get(&id) {
            Some(s) if matches!(s.state, PduState::Active | PduState::ModificationPending) => {}
            Some(_) => return Err(scause::MSG_NOT_COMPATIBLE_STATE),
            None => return Err(scause::INVALID_PDU_SESSION_ID),
        }
        let pti = self.alloc_pti();
        let payload = NasMessage::sm(MT_PDU_SESSION_RELEASE_REQUEST, id, pti).encode().map_err(|_| scause::PROTOCOL_ERROR)?;
        // An ongoing UE-requested modification is aborted by the release request.
        self.txns.retain(|x| !(x.id == id && x.kind == TxnKind::Modify));
        self.sessions.get_mut(&id).unwrap().state = PduState::InactivePending;
        let tx = SmTx { pdu_session_id: id, payload, request_type: None, dnn: None, msg_type: MT_PDU_SESSION_RELEASE_REQUEST };
        Ok(self.start_txn(now, tx, pti, TxnKind::Release, self.timers.t3582, "T3582"))
    }

    fn end_txn(&mut self, pti: u8, id: u8, timer: &'static str) -> Option<Txn> {
        let i = self.txns.iter().position(|x| x.pti == pti && x.id == id)?;
        let x = self.txns.remove(i);
        self.trace.push(|| format!("STOP {timer}"));
        Some(x)
    }

    fn local_release(&mut self, id: u8) {
        self.txns.retain(|x| x.id != id);
        if let Some(s) = self.sessions.get_mut(&id) {
            s.state = PduState::Inactive;
        }
    }

    /// Release every session locally (N1 context lost: deregistration, registration reject).
    pub fn release_all_local(&mut self) {
        let ids: Vec<u8> = self.sessions.keys().copied().collect();
        for id in ids {
            self.local_release(id);
        }
        self.txns.clear();
    }

    /// The AMF returned the UE's own uplink 5GSM message `payload` in a DL NAS TRANSPORT with 5GMM cause `cause` (#90 "payload
    /// was not forwarded" / #91, TS 24.501 V19.8.0 5.4.5.3.1 case e): an indication that it "was not forwarded due to routing
    /// failure". For a PDU SESSION ESTABLISHMENT REQUEST of a running establishment the UE "shall stop timer T3580 and shall
    /// abort the procedure" (6.4.1.7 b): the transaction ends and the session stays inactive (`SmEvent::Aborted`).
    pub fn on_not_forwarded(&mut self, id_ie: u8, payload: &[u8], cause: u8) {
        let Ok(m) = decode_message(payload) else { return };
        if m.epd != EPD_5GSM {
            return;
        }
        let id = if m.pdu_session_id != 0 { m.pdu_session_id } else { id_ie };
        self.trace.push(|| format!("RX {} not forwarded (5GMM cause #{cause})", sm_name(m.msg_type)));
        if m.msg_type == MT_PDU_SESSION_ESTABLISHMENT_REQUEST && self.end_txn(m.pti, id, "T3580").is_some_and(|x| x.kind == TxnKind::Establish) {
            if let Some(s) = self.sessions.get_mut(&id) {
                s.state = PduState::Inactive;
            }
            self.events.push(SmEvent::Aborted(id));
        }
    }

    /// TS 24.501 V19.8.0 6.4.1.4.2 / 6.4.2.1: while T3396 (the session's DNN), T3585 (its S-NSSAI) or T3584 ([S-NSSAI, DNN])
    /// runs or is deactivated the UE sends no PDU SESSION MODIFICATION REQUEST for the session (the PS data off exception of
    /// 6.4.2.1 is not modelled).
    fn modification_blocked(&self, now: u64, id: u8) -> bool {
        let Some(s) = self.sessions.get(&id) else { return false };
        let dnn = s.dnn.as_deref().and_then(|d| encode_dnn(d).ok()).unwrap_or_default();
        let key = s.snssai.map(|n| (n.sst, n.sd));
        let slice = |k: &(Option<Vec<u8>>, Option<(u8, Option<[u8; 3]>)>)| self.slice_backoff.get(k).is_some_and(|e| e.map_or(true, |x| now < x));
        self.t3396_running(now, &dnn) || slice(&(None, key)) || slice(&(Some(dnn.clone()), key))
    }

    /// True while T3396 runs (or is deactivated) for the DNN IE content `dnn` at `now` (ms).
    pub fn t3396_running(&self, now: u64, dnn: &[u8]) -> bool {
        match self.t3396.get(dnn) {
            Some(None) => true,
            Some(Some(expiry)) => now < *expiry,
            None => false,
        }
    }

    /// Process a downlink plain 5GSM message for PDU session `id` (from DL NAS TRANSPORT).
    pub fn on_dl(&mut self, now: u64, id_ie: u8, payload: &[u8]) -> Vec<SmTx> {
        let m = match decode_message(payload) {
            Ok(m) if m.epd == EPD_5GSM => m,
            Ok(_) => return Vec::new(),
            Err(e) => {
                let c = e.cause().unwrap_or(scause::PROTOCOL_ERROR);
                return vec![self.status(id_ie, 0, c)];
            }
        };
        self.trace.push(|| format!("RX {}", sm_name(m.msg_type)));
        let id = if m.pdu_session_id != 0 { m.pdu_session_id } else { id_ie };
        let mut out = Vec::new();
        match m.msg_type {
            MT_PDU_SESSION_ESTABLISHMENT_ACCEPT => {
                let Some(tx) = self.end_txn(m.pti, id, "T3580").filter(|x| x.kind == TxnKind::Establish) else {
                    // Unknown PTI: 5GSM STATUS #81 "invalid PTI value" (7.3.1).
                    out.push(self.status(id, m.pti, scause::INVALID_PTI));
                    return out;
                };
                let _ = tx;
                let st = half(&m, "Selected PDU session type").and_then(pdu_session_type_from);
                let rules = m.get("Authorized QoS rules").and_then(|b| decode_qos_rules(b).ok());
                let Some(rules) = rules else {
                    // Semantic problem: abort with a release request is optional; keep inactive.
                    self.local_release(id);
                    self.events.push(SmEvent::Aborted(id));
                    return out;
                };
                if let Some(s) = self.sessions.get_mut(&id) {
                    s.state = PduState::Active;
                    if let Some(st) = st {
                        s.session_type = st;
                    }
                    s.qos_rules = rules;
                    s.ambr = m.get("Session AMBR").and_then(|b| SessionAmbr::decode(b).ok());
                    s.address = m.get("PDU address").map(|b| b.to_vec()).unwrap_or_default();
                    s.flow_descs = m.get("Authorized QoS flow descriptions").and_then(|b| decode_qos_flow_descs(b).ok()).unwrap_or_default();
                    // 5GSM cause of the Accept: #50 / #51 when an "IPv4v6" request was narrowed to IPv4 / IPv6 only (6.4.1.3);
                    // the UE then does not request another PDU session of the other IP version to this DNN / S-NSSAI
                    s.last_cause = m.get("5GSM cause").and_then(|b| b.first().copied()).unwrap_or(0);
                    s.pcscf = m.get("Extended protocol configuration options").and_then(epco_pcscf_of);
                    s.always_on = half(&m, "Always-on PDU session indication").is_some_and(|v| v & 1 == 1);
                }
                self.events.push(SmEvent::Established(id));
            }
            MT_PDU_SESSION_ESTABLISHMENT_REJECT => {
                let Some(x) = self.end_txn(m.pti, id, "T3580") else {
                    out.push(self.status(id, m.pti, scause::INVALID_PTI));
                    return out;
                };
                let c = m.get("5GSM cause").and_then(|b| b.first().copied()).unwrap_or(0);
                // TS 24.501 V19.8.0 6.4.1.4.2: #26 with a Back-off timer value (GPRS timer 3): T3396 for the DNN of the request
                // (a) started with the value, (b) deactivated, (c) zero: stopped
                if let (scause::INSUFFICIENT_RESOURCES, Some(v)) = (c, m.get("Back-off timer value").and_then(|b| b.first().copied())) {
                    let dnn = x.tx.dnn.clone().unwrap_or_default();
                    match crate::nas_ie::gprs_timer3_secs(v) {
                        None => {
                            self.t3396.insert(dnn, None);
                        }
                        Some(0) => {
                            self.t3396.remove(&dnn);
                        }
                        Some(secs) => {
                            self.t3396.insert(dnn, Some(now + u64::from(secs) * 1000));
                        }
                    }
                    self.trace.push(|| format!("T3396 {}", crate::nas_ie::gprs_timer3_secs(v).map_or("deactivated".into(), |s| format!("{s} s"))));
                }
                // 6.4.1.4.2: #69 (T3585 for the S-NSSAI) / #67 (T3584 for [S-NSSAI, DNN]) with a Back-off timer value: a)
                // started, b) deactivated, c) zero: stopped
                if let (scause::INSUFFICIENT_RESOURCES_SLICE | scause::INSUFFICIENT_RESOURCES_SLICE_DNN, Some(v)) = (c, m.get("Back-off timer value").and_then(|b| b.first().copied())) {
                    let sn = self.sessions.get(&id).and_then(|s| s.snssai).map(|n| (n.sst, n.sd));
                    let key = if c == scause::INSUFFICIENT_RESOURCES_SLICE { (None, sn) } else { (Some(x.tx.dnn.clone().unwrap_or_default()), sn) };
                    match crate::nas_ie::gprs_timer3_secs(v) {
                        None => {
                            self.slice_backoff.insert(key, None);
                        }
                        Some(0) => {
                            self.slice_backoff.remove(&key);
                        }
                        Some(secs) => {
                            self.slice_backoff.insert(key, Some(now + u64::from(secs) * 1000));
                        }
                    }
                }
                // 6.4.1.4.3: other causes with a Back-off timer value: a) start the back-off timer for [DNN, S-NSSAI] ([DNN]
                // for #27 "missing or unknown DNN"), b) deactivated: blocked until switch-off, c) zero: nothing
                if let (false, Some(v)) = (BACKOFF_EXCLUDED.contains(&c), m.get("Back-off timer value").and_then(|b| b.first().copied())) {
                    let dnn = x.tx.dnn.clone().unwrap_or_default();
                    let sn = self.sessions.get(&id).and_then(|s| s.snssai).map(|n| (n.sst, n.sd));
                    let key = if c == scause::MISSING_OR_UNKNOWN_DNN { (dnn, None, true) } else { (dnn, sn, false) };
                    match crate::nas_ie::gprs_timer3_secs(v) {
                        None => {
                            self.sm_backoff.insert(key, None);
                        }
                        Some(0) => {}
                        Some(secs) => {
                            self.sm_backoff.insert(key, Some(now + u64::from(secs) * 1000));
                        }
                    }
                }
                self.local_release(id);
                if let Some(s) = self.sessions.get_mut(&id) {
                    s.last_cause = c;
                }
                self.events.push(SmEvent::Rejected(id, c));
            }
            MT_PDU_SESSION_MODIFICATION_COMMAND => {
                if self.state(id) == PduState::Inactive {
                    out.push(self.status(id, m.pti, scause::INVALID_PDU_SESSION_ID));
                    return out;
                }
                // Collision with a UE-requested release: ignore the command (6.4.3.5 b).
                if self.state(id) == PduState::InactivePending {
                    return out;
                }
                let own = self.txns.iter().find(|x| x.id == id && x.kind == TxnKind::Modify).map(|x| x.pti);
                let rules = match m.get("Authorized QoS rules") {
                    Some(b) => match decode_qos_rules(b) {
                        Ok(r) => Some(r),
                        Err(_) => {
                            out.push(self.reject_cmd(id, m.pti, scause::SEMANTIC_ERROR_QOS));
                            return out;
                        }
                    },
                    None => None,
                };
                if let Some(own) = own {
                    if m.pti == own {
                        self.end_txn(own, id, "T3581");
                    } else if m.pti == 0 {
                        // Network-requested modification wins (6.3.2.6 b): abort ours.
                        self.end_txn(own, id, "T3581");
                    }
                }
                if let Some(s) = self.sessions.get_mut(&id) {
                    s.state = PduState::Active;
                    if let Some(r) = rules {
                        for r in r {
                            match r.op {
                                QR_DELETE => s.qos_rules.retain(|x| x.id != r.id),
                                QR_CREATE => {
                                    s.qos_rules.retain(|x| x.id != r.id);
                                    s.qos_rules.push(r);
                                }
                                _ => {
                                    if let Some(x) = s.qos_rules.iter_mut().find(|x| x.id == r.id) {
                                        *x = r;
                                    } else {
                                        s.qos_rules.push(r);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(a) = m.get("Session AMBR").and_then(|b| SessionAmbr::decode(b).ok()) {
                        s.ambr = Some(a);
                    }
                    // 6.4.2.2 / 6.3.2.2: the network may make the session always-on (e.g. for a URLLC QoS flow) or not
                    if let Some(v) = half(&m, "Always-on PDU session indication") {
                        s.always_on = v & 1 == 1;
                    }
                    let rx = m.get("Received MBS container").and_then(|b| crate::nas_mbs::ReceivedMbs::decode(b).ok());
                    if let Some(f) = m.get("Authorized QoS flow descriptions").and_then(|b| decode_qos_flow_descs(b).ok()) {
                        if rx.is_some() {
                            // an MBS command adds or deletes the multicast flows only (op 1 create, 2 delete, 3 modify)
                            for d in f {
                                s.flow_descs.retain(|x| x.qfi != d.qfi);
                                if d.op != 2 {
                                    s.flow_descs.push(d);
                                }
                            }
                        } else {
                            s.flow_descs = f;
                        }
                    }
                    if let Some(rx) = rx {
                        s.mbs_pending = None;
                        for i in rx.infos {
                            match i.decision {
                                crate::nas_mbs::md::JOIN_ACCEPTED if !s.mbs.iter().any(|t| t.service_id == i.tmgi.service_id) => s.mbs.push(i.tmgi),
                                crate::nas_mbs::md::REMOVED => s.mbs.retain(|t| t.service_id != i.tmgi.service_id),
                                _ => {}
                            }
                            let sid = u32::from_be_bytes([0, i.tmgi.service_id[0], i.tmgi.service_id[1], i.tmgi.service_id[2]]);
                            self.events.push(SmEvent::Mbs(id, i.decision, i.cause, sid));
                        }
                    }
                }
                let complete = NasMessage::sm(MT_PDU_SESSION_MODIFICATION_COMPLETE, id, m.pti).encode().unwrap_or_default();
                self.trace.push(|| "TX PDU session modification complete".to_string());
                out.push(SmTx { pdu_session_id: id, payload: complete, request_type: None, dnn: None, msg_type: MT_PDU_SESSION_MODIFICATION_COMPLETE });
                self.events.push(SmEvent::Modified(id));
            }
            MT_PDU_SESSION_MODIFICATION_REJECT => {
                if self.end_txn(m.pti, id, "T3581").is_none() {
                    out.push(self.status(id, m.pti, scause::INVALID_PTI));
                    return out;
                }
                if let Some(s) = self.sessions.get_mut(&id) {
                    s.state = PduState::Active;
                    s.last_cause = m.get("5GSM cause").and_then(|b| b.first().copied()).unwrap_or(0);
                    // 6.4.2.4: a rejected join is not joined; a rejected leave is a local leave
                    if let Some((op, t)) = s.mbs_pending.take() {
                        let sid = u32::from_be_bytes([0, t.service_id[0], t.service_id[1], t.service_id[2]]);
                        if op == crate::nas_mbs::OP_LEAVE {
                            s.mbs.retain(|x| x.service_id != t.service_id);
                            self.events.push(SmEvent::Mbs(id, crate::nas_mbs::md::REMOVED, s.last_cause, sid));
                        } else {
                            self.events.push(SmEvent::Mbs(id, crate::nas_mbs::md::JOIN_REJECTED, s.last_cause, sid));
                        }
                    }
                }
            }
            MT_PDU_SESSION_RELEASE_COMMAND => {
                if self.state(id) == PduState::Inactive {
                    out.push(self.status(id, m.pti, scause::INVALID_PDU_SESSION_ID));
                    return out;
                }
                // Collision with a UE-requested release and PTI 0: abort ours, proceed with the command (6.4.3.5 c).
                if m.pti == 0 {
                    if let Some(own) = self.txns.iter().find(|x| x.id == id && x.kind == TxnKind::Release).map(|x| x.pti) {
                        self.end_txn(own, id, "T3582");
                    }
                } else if let Some(own) = self.txns.iter().find(|x| x.id == id && x.kind == TxnKind::Release).map(|x| x.pti) {
                    // Response to our own release request (PTI of the request).
                    if own == m.pti {
                        self.end_txn(own, id, "T3582");
                    }
                }
                let c = m.get("5GSM cause").and_then(|b| b.first().copied()).unwrap_or(0);
                self.local_release(id);
                if let Some(s) = self.sessions.get_mut(&id) {
                    s.last_cause = c;
                }
                let complete = NasMessage::sm(MT_PDU_SESSION_RELEASE_COMPLETE, id, m.pti).encode().unwrap_or_default();
                self.trace.push(|| "TX PDU session release complete".to_string());
                out.push(SmTx { pdu_session_id: id, payload: complete, request_type: None, dnn: None, msg_type: MT_PDU_SESSION_RELEASE_COMPLETE });
                self.events.push(SmEvent::Released(id));
            }
            MT_PDU_SESSION_RELEASE_REJECT => {
                if self.end_txn(m.pti, id, "T3582").is_none() {
                    out.push(self.status(id, m.pti, scause::INVALID_PTI));
                    return out;
                }
                let c = m.get("5GSM cause").and_then(|b| b.first().copied()).unwrap_or(0);
                if c == scause::INVALID_PDU_SESSION_ID {
                    self.local_release(id);
                    self.events.push(SmEvent::Released(id));
                } else if let Some(s) = self.sessions.get_mut(&id) {
                    s.state = PduState::Active;
                    s.last_cause = c;
                }
            }
            MT_STATUS_5GSM => {
                let c = m.get("5GSM cause").and_then(|b| b.first().copied()).unwrap_or(0);
                match c {
                    // 6.5.2: #43 -> locally release; #81 -> abort the procedure with that PTI.
                    scause::INVALID_PDU_SESSION_ID => {
                        self.local_release(id);
                        self.events.push(SmEvent::Released(id));
                    }
                    scause::INVALID_PTI => {
                        if let Some(i) = self.txns.iter().position(|x| x.pti == m.pti) {
                            let x = self.txns.remove(i);
                            self.trace.push(|| "STOP timer".to_string());
                            if let Some(s) = self.sessions.get_mut(&x.id) {
                                s.state = if x.kind == TxnKind::Establish { PduState::Inactive } else { PduState::Active };
                            }
                        }
                    }
                    _ => {}
                }
            }
            other if lookup(EPD_5GSM, other).is_none() => out.push(self.status(id, m.pti, scause::MSG_TYPE_NONEXISTENT)),
            _ => out.push(self.status(id, m.pti, scause::MSG_NOT_COMPATIBLE_STATE)),
        }
        out
    }

    fn status(&mut self, id: u8, pti: u8, cause: u8) -> SmTx {
        self.trace.push(|| "TX 5GSM status".to_string());
        SmTx { pdu_session_id: id, payload: status_5gsm(id, pti, cause), request_type: None, dnn: None, msg_type: MT_STATUS_5GSM }
    }

    fn reject_cmd(&mut self, id: u8, pti: u8, cause: u8) -> SmTx {
        self.trace.push(|| "TX PDU session modification command reject".to_string());
        let p = NasMessage::sm(MT_PDU_SESSION_MODIFICATION_COMMAND_REJECT, id, pti).with("5GSM cause", &[cause]).encode().unwrap_or_default();
        SmTx { pdu_session_id: id, payload: p, request_type: None, dnn: None, msg_type: MT_PDU_SESSION_MODIFICATION_COMMAND_REJECT }
    }

    /// Run the timers; returns retransmissions.
    pub fn poll(&mut self, now: u64) -> Vec<SmTx> {
        let mut out = Vec::new();
        let mut done = Vec::new();
        for i in 0..self.txns.len() {
            if !self.txns[i].timer.poll(now) {
                continue;
            }
            let (kind, id, n) = (self.txns[i].kind, self.txns[i].id, self.txns[i].timer.expiries);
            let dur = self.txns[i].dur;
            let name = match kind {
                TxnKind::Establish => "T3580",
                TxnKind::Modify => "T3581",
                TxnKind::Release => "T3582",
            };
            self.trace.push(|| format!("EXPIRY {name} #{n}"));
            if n < MAX_EXPIRIES {
                self.txns[i].timer.start(now, dur);
                self.trace.push(|| format!("START {name}"));
                self.trace.push(|| format!("TX {}", sm_name(self.txns[i].tx.msg_type)));
                out.push(self.txns[i].tx.clone());
            } else {
                done.push((i, kind, id));
            }
        }
        for (i, kind, id) in done.into_iter().rev() {
            self.txns.remove(i);
            match kind {
                TxnKind::Establish => {
                    self.local_release(id);
                    self.events.push(SmEvent::Aborted(id));
                }
                TxnKind::Modify => {
                    if let Some(s) = self.sessions.get_mut(&id) {
                        s.state = PduState::Active;
                        // the MBS join / leave died with the procedure (no later reject may act on it)
                        s.mbs_pending = None;
                    }
                    self.events.push(SmEvent::Aborted(id));
                }
                TxnKind::Release => {
                    self.local_release(id);
                    self.events.push(SmEvent::LocalReleaseNeedsRegistration(id));
                }
            }
        }
        out
    }

    pub fn timers_running(&self) -> usize {
        self.txns.len()
    }
}

// ===========================================================================================================
// SMF side

/// UE request as seen by the SMF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionReq {
    pub ue: u32,
    pub pdu_session_id: u8,
    pub session_type: PduSessionType,
    pub dnn: Option<String>,
    /// Request type of the UL NAS TRANSPORT (1 initial request, 2 existing PDU session ...).
    pub request_type: u8,
}

/// What the SMF decided for an establishment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionGrant {
    pub session_type: PduSessionType,
    /// IPv4 address (4 octets) or IPv6 interface identifier (8 octets) of the PDU address IE.
    pub address: Vec<u8>,
    pub qfi: u8,
    pub ambr_dl_kbps: u64,
    pub ambr_ul_kbps: u64,
    pub dnn: Option<String>,
}

/// Session policy decisions and user-plane control at the SMF (the UPF/N4 side lives with the caller).
pub trait SmfBackend {
    /// Decide an establishment; `Err(cause)` becomes PDU SESSION ESTABLISHMENT REJECT with that 5GSM cause.
    fn establish(&mut self, req: &SessionReq) -> Result<SessionGrant, u8>;
    /// The PDU session is gone (released, locally released, or re-established).
    fn release(&mut self, ue: u32, pdu_session_id: u8);
    /// UE-requested modification: the authorized rules/AMBR to command, or a 5GSM cause for the reject.
    fn modify(&mut self, ue: u32, pdu_session_id: u8, requested: &[QosRule]) -> Result<NetModify, u8> {
        let _ = (ue, pdu_session_id);
        Ok(NetModify { rules: requested.to_vec(), ambr: None, flow_descs: Vec::new() })
    }
}

/// Parameters of a PDU SESSION MODIFICATION COMMAND.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetModify {
    pub rules: Vec<QosRule>,
    pub ambr: Option<SessionAmbr>,
    pub flow_descs: Vec<QosFlowDesc>,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct NetTxn {
    /// Duration calculated at the start of the procedure (4.23.4).
    dur: u64,
    kind: TxnKind,
    tx: SmTx,
    timer: Timer,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SmfSession {
    pub state: PduState,
    pub session_type: PduSessionType,
    pub qfi: u8,
    txn: Option<NetTxn>,
}

/// The SMF 5GSM entity for all UEs of an AMF (keyed by UE connection key and PDU session ID).
#[derive(Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SmfSm {
    /// Per-UE NAS timer set (TS 24.501 4.23.4: the AMF indicates the use of the extended NAS timers for access via a
    /// satellite NG-RAN cell, table 10.3.2); a UE without an entry uses the terrestrial values.
    pub ue_timers: BTreeMap<u32, super::ntn::NasTimerSet>,
    pub sessions: BTreeMap<(u32, u8), SmfSession>,
    pub events: Vec<(u32, SmEvent)>,
    pub trace: Trace,
}

/// DL message with the UE it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmfTx {
    pub ue: u32,
    pub tx: SmTx,
}

fn dl(id: u8, payload: Vec<u8>, msg_type: u8) -> SmTx {
    SmTx { pdu_session_id: id, payload, request_type: None, dnn: None, msg_type }
}

impl SmfSm {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self, ue: u32, id: u8) -> PduState {
        self.sessions.get(&(ue, id)).map_or(PduState::Inactive, |s| s.state)
    }

    fn timers_of(&self, ue: u32) -> super::ntn::NasTimerSet {
        self.ue_timers.get(&ue).copied().unwrap_or_default()
    }

    /// The AMF indicates the access of `ue` (TS 24.501 4.23.4): later procedures of that UE use the table 10.3.2 values
    /// for access via a satellite NG-RAN cell (NR(GEO)/NR(MEO)); running timers keep their duration.
    pub fn set_ue_access(&mut self, ue: u32, a: super::ntn::AccessInfo) {
        self.ue_timers.insert(ue, super::ntn::NasTimerSet::for_access(a));
    }

    fn accept(&mut self, id: u8, pti: u8, g: &SessionGrant) -> Result<SmTx, u8> {
        let mut address = vec![g.session_type as u8];
        address.extend_from_slice(&g.address);
        let rule = QosRule { id: 1, op: QR_CREATE, default_rule: true, filters: vec![PacketFilter { id: 1, direction: 3, components: vec![PfComponent { ty: 0x01, value: Vec::new() }] }], precedence: 255, qfi: g.qfi, segregation: false };
        let ambr = SessionAmbr::from_kbps(g.ambr_dl_kbps, g.ambr_ul_kbps);
        let mut m = NasMessage::sm(MT_PDU_SESSION_ESTABLISHMENT_ACCEPT, id, pti)
            .with("Selected PDU session type", &[g.session_type as u8])
            .with("Selected SSC mode", &[1])
            .with("Authorized QoS rules", &encode_qos_rules(&[rule]).map_err(|_| scause::PROTOCOL_ERROR)?)
            .with("Session AMBR", &ambr.encode())
            .with("PDU address", &address);
        if let Some(d) = &g.dnn {
            m.set("DNN", &encode_dnn(d).map_err(|_| scause::PROTOCOL_ERROR)?);
        }
        let p = m.encode().map_err(|_| scause::PROTOCOL_ERROR)?;
        Ok(dl(id, p, MT_PDU_SESSION_ESTABLISHMENT_ACCEPT))
    }

    /// Process an uplink 5GSM message from `ue`; `id_ie` is the PDU session ID of the UL NAS TRANSPORT.
    pub fn on_ul(&mut self, now: u64, ue: u32, id_ie: u8, request_type: Option<u8>, dnn_ie: Option<&[u8]>, payload: &[u8], be: &mut dyn SmfBackend) -> Vec<SmfTx> {
        let mut out = Vec::new();
        let m = match decode_message(payload) {
            Ok(m) if m.epd == EPD_5GSM => m,
            Ok(_) => return out,
            Err(e) => {
                out.push(SmfTx { ue, tx: dl(id_ie, status_5gsm(id_ie, 0, e.cause().unwrap_or(scause::PROTOCOL_ERROR)), MT_STATUS_5GSM) });
                return out;
            }
        };
        self.trace.push(|| format!("RX {}", sm_name(m.msg_type)));
        let id = if m.pdu_session_id != 0 { m.pdu_session_id } else { id_ie };
        let key = (ue, id);
        match m.msg_type {
            MT_PDU_SESSION_ESTABLISHMENT_REQUEST => {
                // PTI must be assigned for a UE-requested procedure (7.3.1).
                if m.pti == 0 || m.pti == 255 {
                    out.push(SmfTx { ue, tx: dl(id, status_5gsm(id, m.pti, scause::INVALID_PTI), MT_STATUS_5GSM) });
                    return out;
                }
                let rt = request_type.unwrap_or(1);
                // A network-requested modification of this session is aborted by a re-establishment (6.3.2.5 h).
                if let Some(s) = self.sessions.get_mut(&key) {
                    if let Some(x) = s.txn.take() {
                        let _ = x;
                    }
                }
                if rt == 2 || rt == 4 {
                    if !self.sessions.contains_key(&key) {
                        out.push(self.reject(ue, id, m.pti, scause::PDU_SESSION_DOES_NOT_EXIST));
                        return out;
                    }
                } else if self.sessions.remove(&key).is_some() {
                    // 6.4.1.7 c: locally release the existing session and proceed.
                    be.release(ue, id);
                }
                let st = m.get("PDU session type").and_then(|b| b.first().copied()).and_then(pdu_session_type_from).unwrap_or(PduSessionType::Ipv4);
                let dnn = dnn_ie.or_else(|| m.get("DNN")).and_then(|b| decode_dnn(b).ok());
                let req = SessionReq { ue, pdu_session_id: id, session_type: st, dnn, request_type: rt };
                match be.establish(&req) {
                    Ok(g) => match self.accept(id, m.pti, &g) {
                        Ok(tx) => {
                            self.sessions.insert(key, SmfSession { state: PduState::Active, session_type: g.session_type, qfi: g.qfi, txn: None });
                            self.trace.push(|| "TX PDU session establishment accept".to_string());
                            self.events.push((ue, SmEvent::Established(id)));
                            out.push(SmfTx { ue, tx });
                        }
                        Err(c) => {
                            be.release(ue, id);
                            out.push(self.reject(ue, id, m.pti, c));
                        }
                    },
                    Err(c) => out.push(self.reject(ue, id, m.pti, c)),
                }
            }
            MT_PDU_SESSION_MODIFICATION_REQUEST => {
                let Some(s) = self.sessions.get_mut(&key) else {
                    out.push(self.mod_reject(ue, id, m.pti, scause::INVALID_PDU_SESSION_ID));
                    return out;
                };
                // Collision with a network-requested procedure on the same session: ignore (6.3.2.5 d, 6.3.3.5 b).
                if s.txn.is_some() {
                    return out;
                }
                let requested = m.get("Requested QoS rules").and_then(|b| decode_qos_rules(b).ok()).unwrap_or_default();
                match be.modify(ue, id, &requested) {
                    Ok(nm) => {
                        let tx = Self::build_mod_command(id, m.pti, &nm);
                        let dur = self.timers_of(ue).t3591;
                        let mut timer = Timer::default();
                        timer.start(now, dur);
                        self.trace.push(|| "START T3591".to_string());
                        self.trace.push(|| "TX PDU session modification command".to_string());
                        let s = self.sessions.get_mut(&key).unwrap();
                        s.state = PduState::ModificationPending;
                        s.txn = Some(NetTxn { dur, kind: TxnKind::Modify, tx: tx.clone(), timer });
                        out.push(SmfTx { ue, tx });
                    }
                    Err(c) => out.push(self.mod_reject(ue, id, m.pti, c)),
                }
            }
            MT_PDU_SESSION_MODIFICATION_COMPLETE | MT_PDU_SESSION_MODIFICATION_COMMAND_REJECT => {
                if let Some(s) = self.sessions.get_mut(&key) {
                    if s.txn.as_ref().is_some_and(|x| x.kind == TxnKind::Modify) {
                        s.txn = None;
                        s.state = PduState::Active;
                        self.trace.push(|| "STOP T3591".to_string());
                        if m.msg_type == MT_PDU_SESSION_MODIFICATION_COMPLETE {
                            self.events.push((ue, SmEvent::Modified(id)));
                        }
                    }
                }
            }
            MT_PDU_SESSION_RELEASE_REQUEST => {
                let Some(s) = self.sessions.get_mut(&key) else {
                    let p = NasMessage::sm(MT_PDU_SESSION_RELEASE_REJECT, id, m.pti).with("5GSM cause", &[scause::INVALID_PDU_SESSION_ID]).encode().unwrap_or_default();
                    self.trace.push(|| "TX PDU session release reject".to_string());
                    out.push(SmfTx { ue, tx: dl(id, p, MT_PDU_SESSION_RELEASE_REJECT) });
                    return out;
                };
                // Collision with a network-requested release (PTI 0 command sent): ignore the request (6.3.3.5 c).
                if s.txn.as_ref().is_some_and(|x| x.kind == TxnKind::Release) {
                    return out;
                }
                // Release request during a network-requested modification: abort modification (6.3.2.5 c).
                s.txn = None;
                let tx = Self::build_rel_command(id, m.pti, scause::REGULAR_DEACTIVATION);
                let dur = self.ue_timers.get(&ue).copied().unwrap_or_default().t3592;
                let mut timer = Timer::default();
                timer.start(now, dur);
                self.trace.push(|| "START T3592".to_string());
                self.trace.push(|| "TX PDU session release command".to_string());
                s.state = PduState::InactivePending;
                s.txn = Some(NetTxn { dur, kind: TxnKind::Release, tx: tx.clone(), timer });
                out.push(SmfTx { ue, tx });
            }
            MT_PDU_SESSION_RELEASE_COMPLETE => {
                if self.sessions.get(&key).is_some_and(|s| s.txn.as_ref().is_some_and(|x| x.kind == TxnKind::Release)) {
                    self.sessions.remove(&key);
                    self.trace.push(|| "STOP T3592".to_string());
                    be.release(ue, id);
                    self.events.push((ue, SmEvent::Released(id)));
                }
            }
            MT_STATUS_5GSM => {
                let c = m.get("5GSM cause").and_then(|b| b.first().copied()).unwrap_or(0);
                if c == scause::INVALID_PDU_SESSION_ID && self.sessions.remove(&key).is_some() {
                    be.release(ue, id);
                    self.events.push((ue, SmEvent::Released(id)));
                }
            }
            other if lookup(EPD_5GSM, other).is_none() => {
                out.push(SmfTx { ue, tx: dl(id, status_5gsm(id, m.pti, scause::MSG_TYPE_NONEXISTENT), MT_STATUS_5GSM) })
            }
            _ => out.push(SmfTx { ue, tx: dl(id, status_5gsm(id, m.pti, scause::MSG_NOT_COMPATIBLE_STATE), MT_STATUS_5GSM) }),
        }
        out
    }

    fn reject(&mut self, ue: u32, id: u8, pti: u8, cause: u8) -> SmfTx {
        self.trace.push(|| "TX PDU session establishment reject".to_string());
        let p = NasMessage::sm(MT_PDU_SESSION_ESTABLISHMENT_REJECT, id, pti).with("5GSM cause", &[cause]).encode().unwrap_or_default();
        self.events.push((ue, SmEvent::Rejected(id, cause)));
        SmfTx { ue, tx: dl(id, p, MT_PDU_SESSION_ESTABLISHMENT_REJECT) }
    }

    fn mod_reject(&mut self, ue: u32, id: u8, pti: u8, cause: u8) -> SmfTx {
        self.trace.push(|| "TX PDU session modification reject".to_string());
        let p = NasMessage::sm(MT_PDU_SESSION_MODIFICATION_REJECT, id, pti).with("5GSM cause", &[cause]).encode().unwrap_or_default();
        SmfTx { ue, tx: dl(id, p, MT_PDU_SESSION_MODIFICATION_REJECT) }
    }

    fn build_mod_command(id: u8, pti: u8, nm: &NetModify) -> SmTx {
        let mut m = NasMessage::sm(MT_PDU_SESSION_MODIFICATION_COMMAND, id, pti);
        if !nm.rules.is_empty() {
            if let Ok(r) = encode_qos_rules(&nm.rules) {
                m.set("Authorized QoS rules", &r);
            }
        }
        if let Some(a) = &nm.ambr {
            m.set("Session AMBR", &a.encode());
        }
        if !nm.flow_descs.is_empty() {
            if let Ok(f) = encode_qos_flow_descs(&nm.flow_descs) {
                m.set("Authorized QoS flow descriptions", &f);
            }
        }
        dl(id, m.encode().unwrap_or_default(), MT_PDU_SESSION_MODIFICATION_COMMAND)
    }

    fn build_rel_command(id: u8, pti: u8, cause: u8) -> SmTx {
        let p = NasMessage::sm(MT_PDU_SESSION_RELEASE_COMMAND, id, pti).with("5GSM cause", &[cause]).encode().unwrap_or_default();
        dl(id, p, MT_PDU_SESSION_RELEASE_COMMAND)
    }

    /// Network-requested PDU session modification (6.3.2.2), PTI 0 ("no procedure transaction identity assigned").
    pub fn network_modify(&mut self, now: u64, ue: u32, id: u8, nm: &NetModify) -> Result<SmfTx, u8> {
        let dur = self.ue_timers.get(&ue).copied().unwrap_or_default().t3591;
        let s = self.sessions.get_mut(&(ue, id)).ok_or(scause::INVALID_PDU_SESSION_ID)?;
        if s.state != PduState::Active {
            return Err(scause::MSG_NOT_COMPATIBLE_STATE);
        }
        let tx = Self::build_mod_command(id, 0, nm);
        let mut timer = Timer::default();
        timer.start(now, dur);
        s.state = PduState::ModificationPending;
        s.txn = Some(NetTxn { dur, kind: TxnKind::Modify, tx: tx.clone(), timer });
        self.trace.push(|| "START T3591".to_string());
        self.trace.push(|| "TX PDU session modification command".to_string());
        Ok(SmfTx { ue, tx })
    }

    /// Network-requested PDU session release (6.3.3.2) with `cause` (36 regular deactivation, 39 reactivation requested).
    pub fn network_release(&mut self, now: u64, ue: u32, id: u8, cause: u8) -> Result<SmfTx, u8> {
        let dur = self.ue_timers.get(&ue).copied().unwrap_or_default().t3592;
        let s = self.sessions.get_mut(&(ue, id)).ok_or(scause::INVALID_PDU_SESSION_ID)?;
        let tx = Self::build_rel_command(id, 0, cause);
        let mut timer = Timer::default();
        timer.start(now, dur);
        s.state = PduState::InactivePending;
        s.txn = Some(NetTxn { dur, kind: TxnKind::Release, tx: tx.clone(), timer });
        self.trace.push(|| "START T3592".to_string());
        self.trace.push(|| "TX PDU session release command".to_string());
        Ok(SmfTx { ue, tx })
    }

    /// Drop every session of `ue` (5GMM deregistration, 23.502 4.2.2.3).
    pub fn release_ue(&mut self, ue: u32, be: &mut dyn SmfBackend) {
        let ids: Vec<(u32, u8)> = self.sessions.keys().filter(|k| k.0 == ue).copied().collect();
        for k in ids {
            self.sessions.remove(&k);
            be.release(k.0, k.1);
        }
    }

    pub fn poll(&mut self, now: u64, be: &mut dyn SmfBackend) -> Vec<SmfTx> {
        let mut out = Vec::new();
        let keys: Vec<(u32, u8)> = self.sessions.keys().copied().collect();
        for k in keys {
            let Some(s) = self.sessions.get_mut(&k) else { continue };
            let Some(x) = s.txn.as_mut() else { continue };
            if !x.timer.poll(now) {
                continue;
            }
            let (name, dur) = (if x.kind == TxnKind::Modify { "T3591" } else { "T3592" }, x.dur);
            let n = x.timer.expiries;
            self.trace.push(|| format!("EXPIRY {name} #{n}"));
            if n < MAX_EXPIRIES {
                x.timer.start(now, dur);
                self.trace.push(|| format!("START {name}"));
                self.trace.push(|| format!("TX {}", sm_name(x.tx.msg_type)));
                out.push(SmfTx { ue: k.0, tx: x.tx.clone() });
            } else if x.kind == TxnKind::Modify {
                // 6.3.2.5 a: abort, back to PDU SESSION ACTIVE.
                s.txn = None;
                s.state = PduState::Active;
                self.events.push((k.0, SmEvent::Aborted(k.1)));
            } else {
                // 6.3.3.5 a: abort and release locally.
                self.sessions.remove(&k);
                be.release(k.0, k.1);
                self.events.push((k.0, SmEvent::Released(k.1)));
            }
        }
        out
    }
}

#[cfg(test)]
mod t3396_tests {
    use super::*;

    /// TS 24.501 V19.8.0 6.4.1.4.2: PDU SESSION ESTABLISHMENT REJECT #26 with a Back-off timer value starts T3396 for the DNN of
    /// the request (no new request for it until expiry; another DNN is not blocked); "deactivated" blocks until stopped; a
    /// zero value stops it.
    #[test]
    fn reject_26_with_back_off_runs_t3396_per_dnn() {
        let mut sm = UeSm::new();
        let reject = |sm: &mut UeSm, now: u64, id: u8, dnn: &str, backoff: u8| {
            let tx = sm.establish(now, id, PduSessionType::Ipv6, dnn).unwrap();
            let pti = tx.payload[2];
            let p = NasMessage::sm(MT_PDU_SESSION_ESTABLISHMENT_REJECT, id, pti).with("5GSM cause", &[26]).with("Back-off timer value", &[backoff]).encode().unwrap();
            sm.on_dl(now, id, &p);
        };
        // GPRS timer 3 (TS 24.008 10.5.7.4a): unit 011 = 2 s, value 5 -> 10 s
        reject(&mut sm, 0, 1, "internet", 0b011_00101);
        assert_eq!(sm.establish(1_000, 1, PduSessionType::Ipv6, "internet").err(), Some(scause::INSUFFICIENT_RESOURCES), "T3396 runs");
        assert!(sm.establish(1_000, 2, PduSessionType::Ipv6, "ims").is_ok(), "another DNN is not blocked");
        assert!(sm.establish(10_001, 1, PduSessionType::Ipv6, "internet").is_ok(), "T3396 expired");
        // deactivated (unit 111): blocked however long
        reject(&mut sm, 20_000, 3, "urllc", 0b111_00000);
        assert_eq!(sm.establish(u64::MAX / 2, 3, PduSessionType::Ipv6, "urllc").err(), Some(scause::INSUFFICIENT_RESOURCES));
        // zero (unit 000, value 0): T3396 stopped, the UE may request again at once
        reject(&mut sm, 30_000, 4, "mms", 0b000_00000);
        assert!(sm.establish(30_001, 4, PduSessionType::Ipv6, "mms").is_ok());
        // #26 without a Back-off timer value: no T3396
        let tx = sm.establish(40_000, 5, PduSessionType::Ipv6, "sos-test").unwrap();
        let p = NasMessage::sm(MT_PDU_SESSION_ESTABLISHMENT_REJECT, 5, tx.payload[2]).with("5GSM cause", &[26]).encode().unwrap();
        sm.on_dl(40_000, 5, &p);
        assert!(sm.establish(40_001, 5, PduSessionType::Ipv6, "sos-test").is_ok());
    }

    /// TS 24.501 V19.8.0 6.4.1.4.3: a reject not due to congestion with a Back-off timer value blocks the same [DNN, S-NSSAI]
    /// (another slice of the DNN is free); #27 "missing or unknown DNN" blocks the DNN on every slice; deactivated blocks
    /// until switch-off; zero blocks nothing.
    #[test]
    fn reject_with_back_off_blocks_the_dnn_and_slice_combination() {
        let s1 = Some(Snssai::new(1, None));
        let s2 = Some(Snssai::new(2, None));
        let mut sm = UeSm::new();
        let reject = |sm: &mut UeSm, now: u64, id: u8, dnn: &str, sn: Option<Snssai>, cause: u8, backoff: u8| {
            let tx = sm.establish_with(now, id, PduSessionType::Ipv6, dnn, sn).unwrap();
            let p = NasMessage::sm(MT_PDU_SESSION_ESTABLISHMENT_REJECT, id, tx.payload[2]).with("5GSM cause", &[cause]).with("Back-off timer value", &[backoff]).encode().unwrap();
            sm.on_dl(now, id, &p);
        };
        // #29 user authentication or authorization failed, 10 s: [internet, SST 1] blocked, [internet, SST 2] free
        reject(&mut sm, 0, 1, "internet", s1, 29, 0b011_00101);
        assert_eq!(sm.establish_with(1_000, 1, PduSessionType::Ipv6, "internet", s1).err(), Some(scause::INSUFFICIENT_RESOURCES));
        assert!(sm.establish_with(1_000, 2, PduSessionType::Ipv6, "internet", s2).is_ok(), "another slice");
        assert!(sm.establish_with(10_001, 1, PduSessionType::Ipv6, "internet", s1).is_ok(), "expired");
        // #27 missing or unknown DNN, deactivated: the DNN on every slice until switch-off
        reject(&mut sm, 20_000, 3, "nosuch", s1, scause::MISSING_OR_UNKNOWN_DNN, 0b111_00000);
        assert!(sm.establish_with(u64::MAX / 2, 3, PduSessionType::Ipv6, "nosuch", s2).is_err(), "#27 blocks every slice");
        // zero: nothing blocked
        reject(&mut sm, 30_000, 4, "mms", s1, 29, 0);
        assert!(sm.establish_with(30_001, 4, PduSessionType::Ipv6, "mms", s1).is_ok());
        // an excluded cause (#50 IPv4 only allowed) starts no back-off
        reject(&mut sm, 40_000, 5, "v4", s1, 50, 0b011_00101);
        assert!(sm.establish_with(40_001, 5, PduSessionType::Ipv4, "v4", s1).is_ok());
    }

    /// TS 24.501 V19.8.0 6.4.1.4.2: #69 with a Back-off timer value runs T3585 for the S-NSSAI (every DNN on it blocked, another
    /// slice free); #67 runs T3584 for [S-NSSAI, DNN] (another DNN on the slice free); zero stops the timer.
    #[test]
    fn slice_congestion_runs_t3585_and_t3584() {
        let s1 = Some(Snssai::new(1, None));
        let s2 = Some(Snssai::new(2, None));
        let mut sm = UeSm::new();
        let reject = |sm: &mut UeSm, now: u64, id: u8, dnn: &str, sn: Option<Snssai>, cause: u8, backoff: u8| {
            let tx = sm.establish_with(now, id, PduSessionType::Ipv6, dnn, sn).unwrap();
            let p = NasMessage::sm(MT_PDU_SESSION_ESTABLISHMENT_REJECT, id, tx.payload[2]).with("5GSM cause", &[cause]).with("Back-off timer value", &[backoff]).encode().unwrap();
            sm.on_dl(now, id, &p);
        };
        reject(&mut sm, 0, 1, "internet", s1, scause::INSUFFICIENT_RESOURCES_SLICE, 0b011_00101);
        assert!(sm.establish_with(1_000, 1, PduSessionType::Ipv6, "ims", s1).is_err(), "T3585: every DNN on SST 1");
        assert!(sm.establish_with(1_000, 2, PduSessionType::Ipv6, "internet", s2).is_ok(), "another slice");
        assert!(sm.establish_with(10_001, 1, PduSessionType::Ipv6, "ims", s1).is_ok(), "T3585 expired");
        reject(&mut sm, 20_000, 3, "urllc", s2, scause::INSUFFICIENT_RESOURCES_SLICE_DNN, 0b011_00101);
        assert!(sm.establish_with(21_000, 3, PduSessionType::Ipv6, "urllc", s2).is_err(), "T3584: [SST 2, urllc]");
        assert!(sm.establish_with(21_000, 4, PduSessionType::Ipv6, "mms", s2).is_ok(), "another DNN on SST 2");
        // zero: no T3584 for the combination, a new request may go at once
        reject(&mut sm, 30_000, 5, "video", s2, scause::INSUFFICIENT_RESOURCES_SLICE_DNN, 0);
        assert!(sm.establish_with(30_001, 5, PduSessionType::Ipv6, "video", s2).is_ok());
    }

    /// TS 24.501 V19.8.0 6.4.2.1: while T3585 runs for its S-NSSAI an active session gets no PDU SESSION MODIFICATION REQUEST.
    #[test]
    fn modification_request_waits_for_the_slice_back_off() {
        let mut sm = UeSm::new();
        let tx = sm.establish_with(0, 1, PduSessionType::Ipv6, "internet", Some(Snssai::new(1, None))).unwrap();
        sm.sessions.get_mut(&1).unwrap().state = PduState::Active;
        let _ = tx;
        assert!(sm.modify(10, 1, &[]).is_ok(), "no timer: allowed");
        sm.sessions.get_mut(&1).unwrap().state = PduState::Active;
        sm.slice_backoff.insert((None, Some((1, None))), Some(20_000));
        assert_eq!(sm.modify(100, 1, &[]).err(), Some(scause::INSUFFICIENT_RESOURCES), "T3585 running");
        assert!(sm.modify(20_001, 1, &[]).is_ok(), "T3585 expired");
    }
}

#[cfg(test)]
mod epco_tests {
    use super::*;

    const ADDR: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0x15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];

    #[test]
    fn epco_pcscf_request_and_answer_round_trip() {
        let rq = epco_pcscf_request();
        assert_eq!(rq, [0x80, 0x00, 0x01, 0x00]);
        assert!(epco_asks_pcscf(&rq));
        assert_eq!(epco_pcscf_of(&rq), None, "a request carries no address");
        let an = epco_pcscf_answer(ADDR);
        assert_eq!(&an[..4], &[0x80, 0x00, 0x01, 16]);
        assert_eq!(epco_pcscf_of(&an), Some(ADDR));
        assert!(!epco_asks_pcscf(&an), "an answer is not a request");
        // other containers (e.g. DNS server IPv6 0003H) are skipped
        let mut mixed = vec![0x80, 0x00, 0x03, 16];
        mixed.extend_from_slice(&[0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        mixed.extend_from_slice(&an[1..]);
        assert_eq!(epco_pcscf_of(&mixed), Some(ADDR));
    }

    #[test]
    fn malformed_epco_is_rejected() {
        assert_eq!(epco_containers(&[]), None);
        assert_eq!(epco_containers(&[0x00, 0, 1, 0]), None, "bad header (ext bit 0)");
        assert_eq!(epco_containers(&[0x80, 0, 1, 16, 1, 2]), None, "truncated container");
        assert_eq!(epco_pcscf_of(&[0x80, 0, 1, 15, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]), None, "15-octet address");
        assert!(!epco_asks_pcscf(&[0x80, 0, 1]));
    }

    #[test]
    fn ims_dnn_request_asks_for_the_pcscf_and_internet_does_not() {
        let mut sm = UeSm::default();
        let ims = sm.establish(0, 2, PduSessionType::Ipv6, "ims").unwrap();
        let m = decode_message(&ims.payload).unwrap();
        assert!(m.get("Extended protocol configuration options").is_some_and(epco_asks_pcscf));
        let net = sm.establish(0, 1, PduSessionType::Ipv6, "internet").unwrap();
        assert!(decode_message(&net.payload).unwrap().get("Extended protocol configuration options").is_none());
        // an IPv4-only IMS session has no IPv6 P-CSCF to ask for
        let v4 = sm.establish(0, 3, PduSessionType::Ipv4, "ims").unwrap();
        assert!(decode_message(&v4.payload).unwrap().get("Extended protocol configuration options").is_none());
    }
}

#[cfg(test)]
mod mbs_tests {
    use super::*;
    use crate::nas_mbs::{md, rej, ReceivedMbs, ReceivedMbsInfo, RequestedMbs, Tmgi, OP_JOIN, OP_LEAVE};

    const T: Tmgi = Tmgi { service_id: [0, 0, 1], plmn: Some([0x00, 0xf1, 0x10]) };

    fn active() -> UeSm {
        let mut sm = UeSm::default();
        sm.establish(0, 5, PduSessionType::Ipv4, "internet").unwrap();
        sm.sessions.get_mut(&5).unwrap().state = PduState::Active;
        sm.events.clear();
        sm
    }

    fn command(pti: u8, info: ReceivedMbsInfo, flow: Option<QosFlowDesc>) -> Vec<u8> {
        let mut m = NasMessage::sm(MT_PDU_SESSION_MODIFICATION_COMMAND, 5, pti).with("Received MBS container", &ReceivedMbs { infos: vec![info] }.encode());
        if let Some(f) = flow {
            m.set("Authorized QoS flow descriptions", &encode_qos_flow_descs(&[f]).unwrap());
        }
        m.encode().unwrap()
    }

    /// TS 24.501 6.4.2.2 - 6.4.2.4 (docs/mcptt.md 7): the join request carries the Requested MBS container; an accepted join adds
    /// the TMGI and the multicast flow, a removal deletes both, a rejected join or a rejected leave are reported.
    #[test]
    fn join_accept_leave_and_rejects() {
        let mut sm = active();
        let tx = sm.mbs(0, 5, OP_JOIN, T).unwrap();
        let m = decode_message(&tx.payload).unwrap();
        assert_eq!(RequestedMbs::decode(m.get("Requested MBS container").unwrap()).unwrap(), RequestedMbs::join(T));
        let flow = QosFlowDesc { qfi: 2, op: 1, params: vec![(0x01, vec![65])] };
        let out = sm.on_dl(1, 5, &command(m.pti, ReceivedMbsInfo { decision: md::JOIN_ACCEPTED, cause: 0, tmgi: T, ssm: None }, Some(flow)));
        assert_eq!(out[0].msg_type, MT_PDU_SESSION_MODIFICATION_COMPLETE);
        let s = sm.session(5).unwrap();
        assert_eq!((s.mbs.clone(), s.flow_descs.len(), s.state), (vec![T], 1, PduState::Active));
        assert!(sm.events.contains(&SmEvent::Mbs(5, md::JOIN_ACCEPTED, 0, 1)));
        // leave: removed, the multicast flow is deleted
        let tx = sm.mbs(2, 5, OP_LEAVE, T).unwrap();
        let pti = decode_message(&tx.payload).unwrap().pti;
        sm.on_dl(3, 5, &command(pti, ReceivedMbsInfo { decision: md::REMOVED, cause: 0, tmgi: T, ssm: None }, Some(QosFlowDesc { qfi: 2, op: 2, params: vec![] })));
        let s = sm.session(5).unwrap();
        assert!(s.mbs.is_empty() && s.flow_descs.is_empty());
        // rejected join (not a member): nothing joined
        let tx = sm.mbs(4, 5, OP_JOIN, T).unwrap();
        let pti = decode_message(&tx.payload).unwrap().pti;
        sm.on_dl(5, 5, &command(pti, ReceivedMbsInfo { decision: md::JOIN_REJECTED, cause: rej::NOT_AUTHORIZED, tmgi: T, ssm: None }, None));
        assert!(sm.session(5).unwrap().mbs.is_empty());
        assert!(sm.events.contains(&SmEvent::Mbs(5, md::JOIN_REJECTED, rej::NOT_AUTHORIZED, 1)));
        // a Modification Reject of a leave is a local leave
        sm.sessions.get_mut(&5).unwrap().mbs.push(T);
        let tx = sm.mbs(6, 5, OP_LEAVE, T).unwrap();
        let pti = decode_message(&tx.payload).unwrap().pti;
        sm.on_dl(7, 5, &NasMessage::sm(MT_PDU_SESSION_MODIFICATION_REJECT, 5, pti).with("5GSM cause", &[95]).encode().unwrap());
        assert!(sm.session(5).unwrap().mbs.is_empty());
        assert!(sm.events.contains(&SmEvent::Mbs(5, md::REMOVED, 95, 1)));
    }

    #[test]
    fn ma_pdu_atsss_and_reflective_qos_lifecycle() {
        let mut sm = UeSm::new();
        let atsss = crate::atsss::AtsssContainer {
            func: crate::atsss::SteeringFunctionality::Mpquic,
            mode: crate::atsss::SteeringMode::SmallestDelay,
            pmf_port_3gpp: 12345,
            pmf_port_non3gpp: 12346,
        };
        let tx = sm.establish_ma_pdu(0, 4, PduSessionType::Ipv6, "internet", None, atsss.clone()).unwrap();
        assert_eq!(tx.request_type, Some(4)); // MA PDU request
        assert_eq!(sm.session(4).unwrap().atsss, Some(atsss));
        // Mark active with RQ timer = 10s, trigger reflective QoS rule on QFI 7, verify expiry
        let s = sm.sessions.get_mut(&4).unwrap();
        s.state = PduState::Active;
        s.rq_timer_s = 10;
        assert!(sm.on_reflective_qos(1_000, 4, 7));
        assert_eq!(sm.session(4).unwrap().reflective_rules, vec![(7, 11_000)]);
        sm.prune_reflective_qos(5_000, 4);
        assert_eq!(sm.session(4).unwrap().reflective_rules.len(), 1);
        sm.prune_reflective_qos(11_000, 4);
        assert!(sm.session(4).unwrap().reflective_rules.is_empty());
    }
}
