//! NGAP Phase A procedure state machines: a gNB-side core ([`GnbNgap`]) and
//! an AMF-side core ([`AmfNgap`], one instance for all gNB associations).
//!
//! Both are plain in-process objects that consume and produce encoded NGAP
//! PDUs (the SCTP stream choice is the caller's, TS 38.412). Every received
//! PDU goes through the clause 10 criticality evaluation before dispatch;
//! protocol errors become Error Indication / failure messages, never panics.
//! Procedure timers (TNGRELOCprep etc.) are not modelled: TBD with the
//! virtual-clock integration (WP-17).

use alloc::collections::{BTreeMap, BTreeSet};

use super::aper::*;
use super::ids::*;
use super::msg::*;
use super::pdu::*;
use super::schema::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NgError {
    Codec(AperError),
    NoSuchUe(u64),
    InvalidState(&'static str),
    NoSuchGnb(u32),
}

impl From<AperError> for NgError {
    fn from(e: AperError) -> Self {
        NgError::Codec(e)
    }
}

pub type GnbId = u32;

/// What a received PDU caused, for the host (NAS, RRC, SMF glue).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NgEvent {
    SetupDone,
    SetupFailed { cause: V, time_to_wait: Option<u16> },
    NasDelivered { ran: u32, nas: Vec<u8> },
    UeContextReleased { amf: u64, ran: u32, cause: V },
    ReleaseRequested { amf: u64, ran: u32, cause: V },
    UeModified { amf: u64, ran: u32 },
    UeModificationFailed { amf: u64, ran: u32, cause: V },
    PduSessionsModified { ran: u32, ok: Vec<u8>, failed: Vec<u8>, nas: Vec<Vec<u8>> },
    PduSessionsReleased { amf: u64, ran: u32, sessions: Vec<u8> },
    PduSessionNotify { amf: u64, ran: u32, notify: Vec<u8>, released: Vec<u8> },
    Paged { tmsi: u32, tacs: Vec<[u8; 3]> },
    HandoverCommand { amf: u64, ran: u32 },
    HandoverPreparationFailed { amf: u64, ran: u32, cause: V },
    HandoverAdmitted { amf: u64, target_gnb: GnbId, target_ran: u32 },
    HandoverCompleted { amf: u64, from: GnbId, to: GnbId, to_ran: u32 },
    HandoverCancelled { amf: u64, ran: u32 },
    HandoverRequested { amf: u64, ran: u32 },
    PathSwitched { amf: u64, ran: u32, gnb: GnbId },
    PathSwitchFailed { amf: u64, ran: u32 },
    PathSwitchRefused { ran: u32 },
    RanStatus { amf: u64, ran: u32, drbs: usize },
    NgResetReceived { all: bool, ues: Vec<(Option<u64>, Option<u32>)> },
    NgResetDone,
    Overload { start: bool, action: Option<u16>, reduction: Option<u8> },
    /// NG Removal done (8.7.9.2): the NG-RAN node removes the TNL association; its UE contexts towards the AMF are gone.
    NgRemoved,
    /// NG Removal refused by the AMF (8.7.9.3).
    NgRemovalRefused { cause: V },
    /// AMF side: a gNB removed its NG interface (its association and UE contexts are erased).
    GnbRemoved { gnb: GnbId },
    /// AMF Status Indication received: number of GUAMIs now unavailable at this AMF.
    AmfStatus { unavailable: usize },
    ConfigUpdated,
    ConfigUpdateRefused { cause: V },
    RrcState { amf: u64, ran: u32, connected: bool },
    UeSuspended { amf: u64, ran: u32 },
    UeSuspendFailed { amf: u64, ran: u32, cause: V },
    UeResumed { amf: u64, ran: u32, sessions: Vec<u8> },
    UeResumeFailed { amf: u64, ran: u32, cause: V },
    RadioCapability { amf: u64, ran: u32 },
    RadioCapabilityChecked { amf: u64, ran: u32, ims_voice: bool },
    NasNonDelivery { amf: u64, ran: u32 },
    Rerouted { ran: u32, amf_set: u16 },
    ErrorIndicationReceived { amf: Option<u64>, ran: Option<u32>, cause: Option<V>, diag: Option<CritDiag> },
    /// A PDU was rejected or reported under clause 10 / clause 10.6.
    ProtocolError { what: &'static str },
}

/// Result of feeding one PDU: PDUs to send back and events for the host.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reaction {
    pub replies: Vec<Vec<u8>>,
    pub events: Vec<NgEvent>,
}

impl Reaction {
    fn send(&mut self, p: Pdu) {
        self.replies.push(encode(&p).expect("reply encodes"));
    }
    fn ev(&mut self, e: NgEvent) {
        self.events.push(e);
    }
}

fn ids_of(p: &Pdu) -> (Option<u64>, Option<u32>) {
    p.ue_ngap_ids()
}

fn cause_of(p: &Pdu) -> V {
    p.get(ID_CAUSE).cloned().unwrap_or_else(|| cause_protocol(PROTOCOL_UNSPECIFIED))
}

fn list_ids(v: Option<&V>) -> Vec<u8> {
    v.map(|l| l.items().iter().filter_map(|i| i.get("pDUSessionID").and_then(V::int)).map(|x| x as u8).collect()).unwrap_or_default()
}

/// Common pre-processing: decode, evaluate clause 10, answer errors.
fn preprocess(bytes: &[u8], r: &mut Reaction) -> Option<Pdu> {
    let d = match decode(bytes) {
        Ok(d) => d,
        Err(_) => {
            r.send(error_indication((None, None), Some(cause_protocol(PROTOCOL_TRANSFER_SYNTAX_ERROR)), None));
            r.ev(NgEvent::ProtocolError { what: "transfer syntax error" });
            return None;
        }
    };
    let verdict = evaluate(&d);
    let Decoded::Msg(pdu, _) = d else {
        // unknown procedure code (clause 10.3.1)
        if let Verdict::Reject(diag) = &verdict {
            r.send(error_indication((None, None), Some(cause_protocol(PROTOCOL_ABSTRACT_SYNTAX_ERROR_REJECT)), Some(diag)));
            r.ev(NgEvent::ProtocolError { what: "unknown procedure rejected" });
        } else if let Verdict::NotifyUnknownProcedure(diag) = &verdict {
            r.send(notify_reply((None, None), diag));
            r.ev(NgEvent::ProtocolError { what: "unknown procedure notified" });
        }
        return None;
    };
    match verdict {
        Verdict::Reject(diag) => {
            if let Some(p) = reject_reply(pdu.proc, pdu.kind, ids_of(&pdu), &diag) {
                r.send(p);
            }
            r.ev(NgEvent::ProtocolError { what: "abstract syntax error (reject)" });
            None
        }
        Verdict::ProceedNotify(diag) => {
            r.send(notify_reply(ids_of(&pdu), &diag));
            r.ev(NgEvent::ProtocolError { what: "abstract syntax error (notify)" });
            Some(pdu)
        }
        _ => Some(pdu),
    }
}

// ============================================================ gNB side

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GnbUeState {
    Connected,
    Inactive,
    /// UE Context Suspend sent, response outstanding.
    SuspendPending,
    Suspended,
    /// UE Context Resume sent, response outstanding.
    ResumePending,
    /// Handover Required sent, Command outstanding.
    HandoverPreparing,
    /// Handover Command received: waiting for UE Context Release.
    HandoverExecuting,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnbUe {
    pub ran: u32,
    pub amf: u64,
    pub state: GnbUeState,
    pub sessions: BTreeSet<u8>,
    pub security_key_updates: u32,
    pub rrc_inactive_report_requested: bool,
    pub index_to_rfsp: Option<u16>,
    pub radio_capability_checked: bool,
    /// Core Network Assistance Information for RRC INACTIVE last received (UE Context Modification replaces it, 8.3.4.2).
    pub cn_assist: Option<CnAssistInactive>,
    /// Emergency Fallback Indicator received: `Some(target CN)` (0 fiveGC, 1 epc, None = not given). 8.3.4.2: the node "may"
    /// take mobility actions; this lab gNB has no E-UTRA / EPC target, so it only stores it for the host.
    pub emergency_fallback: Option<Option<u16>>,
    /// {NCC, NH} of the last Path Switch Request Acknowledge (kept for the next handover, TS 33.501 6.9.2.3.2).
    pub nh_ncc: Option<(u8, [u8; 32])>,
    /// UP security policies the SMF sent back in the Path Switch Request Acknowledge (session, (integrity, confidentiality)).
    pub up_policy_updates: Vec<(u8, (u16, u16))>,
    /// N2 handover context (TS 38.413 V19.4.0 8.4.1.2 / 8.4.2.2).
    pub ho: HoUeContext,
    /// QoS flows per PDU session set up through PDU Session Resource Modify: QFI -> (5QI, ARP priority level) (8.2.3.2). Flows of
    /// the initial PDU Session Resource Setup (legacy codec) are not tracked here.
    pub qos_flows: BTreeMap<u8, BTreeMap<u8, (u16, u8)>>,
    /// PDU Session Aggregate Maximum Bit Rate (DL, UL) per session from PDU Session Resource Modify.
    pub session_ambr: BTreeMap<u8, (u64, u64)>,
}

/// What an N2 handover leaves in the UE context. Target side (8.4.2.2, "store ... in the UE context"): Trace Activation, Mobility
/// Restriction List, Location Reporting Request Type of the HANDOVER REQUEST and the Handover Request Acknowledge Transfer of each
/// admitted session. Source side (8.4.1.2): the Handover Command Transfer of each session (forwarding tunnels, QoS flows to forward).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HoUeContext {
    pub trace: Option<TraceActivationInfo>,
    pub mobility_restriction: Option<MobilityRestriction>,
    pub location_reporting: Option<LocationReportingRequest>,
    pub admitted: Vec<(u8, HoAckTransfer)>,
    pub forwarding: Vec<(u8, HoCommandTransfer)>,
    /// UE History Information received in the Source to Target container (8.4.2.2: stored "to be used for future handover
    /// preparations"): (NR Cell Identity, time stayed in s), most recent first.
    pub history: Vec<(u64, u16)>,
    /// Source side: PDU sessions the target did not admit (PDU Session Resource to Release List of the HANDOVER COMMAND).
    pub not_admitted: Vec<u8>,
}

/// One item of the Overload Start NSSAI List (TS 38.413 V19.4.0 8.7.7.2): overloaded slices, Slice Overload Response action,
/// Slice Traffic Load Reduction Indication (percent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceOverload {
    pub slices: Vec<(u8, Option<[u8; 3]>)>,
    pub action: Option<u16>,
    pub reduction: Option<u8>,
}

/// Whether Overload Action `action` (OverloadAction index) covers RRC establishment cause `cause` (TS 38.331 EstablishmentCause
/// index: 0 emergency, 1 highPriorityAccess, 2 mt-Access, 3 mo-Signalling, 4 mo-Data, 5 mo-VoiceCall, 6 mo-VideoCall, 7 mo-SMS,
/// 8 mps-PriorityAccess, 9 mcs-PriorityAccess), per the list of TS 38.413 V19.4.0 8.7.7.2. `None` action = all traffic.
pub fn overload_action_covers(action: Option<u16>, cause: u16) -> bool {
    match action {
        None => true,
        Some(0) => matches!(cause, 4 | 5 | 6 | 7),                  // reject non-emergency mo-dt
        Some(1) => matches!(cause, 3 | 4 | 5 | 6 | 7),              // reject RRC connection establishments for signalling
        Some(2) => !matches!(cause, 0 | 2),                         // only emergency and mt-Access
        Some(3) => !matches!(cause, 1 | 2 | 8 | 9),                 // only high priority and mt-Access
        Some(_) => false,                                           // extension values: not understood, nothing rejected
    }
}

/// One AMF TNL association endpoint the gNB knows from AMF Configuration Update (TS 38.413 V19.4.0 8.7.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmfTnl {
    pub addr: Vec<u8>,
    /// TNL Association Usage (0 ue, 1 non-ue, 2 both), if given.
    pub usage: Option<u16>,
    pub weight: u8,
}

#[derive(Debug, Clone)]
pub struct GnbConfig {
    pub plmn: [u8; 3],
    pub gnb_id: u32,
    pub gnb_id_bits: u32,
    pub tac: [u8; 3],
    pub nci: u64,
    pub gnb_ip: [u8; 4],
}

pub struct GnbNgap {
    pub cfg: GnbConfig,
    pub ues: BTreeMap<u32, GnbUe>,
    /// Outstanding class-1 procedures this node initiated: (procedure, ue key).
    pending: BTreeSet<(u8, u64)>,
    pub overload: Option<(Option<u16>, Option<u8>)>,
    next_ran: u32,
    next_teid: u32,
    /// Test/host policy: refuse every UE Context Modification with this cause.
    pub refuse_modification: Option<V>,
    /// Policy: refuse admission of every handover request with this cause.
    pub refuse_handover: Option<V>,
    /// Target side: the RRC message (RRCReconfiguration with `reconfigurationWithSync`, as the host built it for the
    /// admitted UE) returned in the Target-to-Source transparent container of the next Handover Request Acknowledge.
    pub ho_command_rrc: Option<Vec<u8>>,
    /// Source side: the RRC container of the last Handover Command received.
    pub last_command_rrc: Option<Vec<u8>>,
    /// Target side: `(RAN UE NGAP ID, PDU session, downlink TEID)` of every admitted session (what the Handover
    /// Request Acknowledge's transfer carries; the host needs the TEID for the user-plane path switch).
    pub admitted_teids: Vec<(u32, u8, u32)>,
    /// Human-readable AMF name: Extended AMF Name if received (it overrides AMF Name, 8.7.1.2 / 8.7.3.2), else AMF Name.
    pub amf_name: Option<String>,
    /// The AMF announced IAB support in NG Setup Response (8.7.1.2: stored for AMF selection of an IAB-MT).
    pub amf_iab_supported: bool,
    /// The AMF accepted UE retention in NG Setup Response (UE Retention Information "ues-retained").
    pub amf_ues_retained: bool,
    /// AMF TNL associations established on AMF Configuration Update (add / update / remove lists).
    pub amf_tnl: Vec<AmfTnl>,
    /// Host policy: AMF endpoints this node cannot reach; an add-list entry for one of them is reported in the AMF TNL
    /// Association Failed to Setup List (cause transport-resource-unavailable).
    pub unreachable_amf_tnl: BTreeSet<Vec<u8>>,
    /// Overload Start NSSAI List of the ongoing overload (replaced by each Overload Start, cleared by Overload Stop).
    pub overload_slices: Vec<SliceOverload>,
    /// GUAMIs the AMF announced as unavailable (AMF Status Indication, 8.7.6.2): not used for AMF selection any more
    /// ([`GnbNgap::guami_available`]); an item with a Backup AMF Name names the AMF that takes over its UEs.
    pub unavailable_guamis: Vec<UnavailableGuami>,
    /// The NG interface was removed by NG Removal (8.7.9): no NG procedure runs until a new NG Setup.
    pub removed: bool,
    /// Traffic load reduction accumulators (percent, one for the AMF-wide rule, one per NSSAI item): a reduction of p % rejects
    /// the covered attempt whenever the accumulator passes 100, i.e. a deterministic p-in-100 rejection (no randomness, so
    /// runs stay reproducible).
    overload_acc: Vec<u16>,
    /// TNGRELOCprep (9.6: maximum time of the Handover Preparation procedure in the source node) in ms. TS 38.413 gives no value:
    /// `None` = not run; the host sets it (open question Q-R19-5).
    pub tngrelocprep_ms: Option<u64>,
    /// Host clock (ms) of the last [`GnbNgap::tick`]; TNGRELOCprep deadlines per RAN UE NGAP ID.
    clock_ms: u64,
    reloc_prep_deadline: BTreeMap<u32, u64>,
    /// Target policy: support of UP integrity protection on DRBs (a "preferred" Security Indication gives "performed" only with
    /// it; "required" without it fails the session, 8.2.1.2 behaviour).
    pub up_integrity_supported: bool,
}

impl GnbNgap {
    pub fn new(cfg: GnbConfig) -> Self {
        Self {
            cfg,
            ues: BTreeMap::new(),
            pending: BTreeSet::new(),
            overload: None,
            next_ran: 1000,
            next_teid: 0x5000,
            refuse_modification: None,
            refuse_handover: None,
            ho_command_rrc: None,
            last_command_rrc: None,
            admitted_teids: Vec::new(),
            amf_name: None,
            amf_iab_supported: false,
            amf_ues_retained: false,
            amf_tnl: Vec::new(),
            unreachable_amf_tnl: BTreeSet::new(),
            overload_slices: Vec::new(),
            unavailable_guamis: Vec::new(),
            removed: false,
            overload_acc: Vec::new(),
            tngrelocprep_ms: None,
            clock_ms: 0,
            reloc_prep_deadline: BTreeMap::new(),
            up_integrity_supported: true,
        }
    }

    /// Advance the host clock: a Handover Preparation still unanswered when TNGRELOCprep expires is cancelled with cause
    /// "TNGRELOCprep expiry" (8.4.1.2 Interaction with Handover Cancel procedure). Returns the HANDOVER CANCEL messages to send.
    pub fn tick(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        self.clock_ms = now_ms;
        let due: Vec<u32> = self.reloc_prep_deadline.iter().filter(|(_, d)| **d <= now_ms).map(|(r, _)| *r).collect();
        let mut out = Vec::new();
        for ran in due {
            self.reloc_prep_deadline.remove(&ran);
            if let Ok(b) = self.handover_cancel(ran, cause_radio(radio::TNGRELOCPREP_EXPIRY)) {
                out.push(b);
            }
        }
        out
    }

    pub fn register_ue(&mut self, ran: u32, amf: u64, sessions: &[u8]) {
        self.ues.insert(
            ran,
            GnbUe {
                ran,
                amf,
                state: GnbUeState::Connected,
                sessions: sessions.iter().copied().collect(),
                security_key_updates: 0,
                rrc_inactive_report_requested: false,
                index_to_rfsp: None,
                radio_capability_checked: false,
                cn_assist: None,
                emergency_fallback: None,
                nh_ncc: None,
                up_policy_updates: Vec::new(),
                ho: HoUeContext::default(),
                qos_flows: BTreeMap::new(),
                session_ambr: BTreeMap::new(),
            },
        );
    }

    fn ue_mut(&mut self, ran: u32) -> Result<&mut GnbUe, NgError> {
        self.ues.get_mut(&ran).ok_or(NgError::NoSuchUe(u64::from(ran)))
    }

    fn uli(&self) -> V {
        uli_nr(self.cfg.plmn, self.cfg.nci, self.cfg.tac)
    }

    /// Clause 10.6: UE-associated message with unknown or inconsistent ids.
    fn check_ids(&self, p: &Pdu, r: &mut Reaction) -> bool {
        let (amf, ran) = ids_of(p);
        let Some(ran_id) = ran else { return true };
        match self.ues.get(&ran_id) {
            None => {
                r.send(error_indication((amf, ran), Some(cause_radio(radio::UNKNOWN_LOCAL_UE_NGAP_ID)), None));
                r.ev(NgEvent::ProtocolError { what: "unknown RAN UE NGAP ID" });
                false
            }
            Some(ue) if amf.is_some_and(|a| a != ue.amf) => {
                r.send(error_indication((amf, ran), Some(cause_radio(radio::INCONSISTENT_REMOTE_UE_NGAP_ID)), None));
                r.ev(NgEvent::ProtocolError { what: "inconsistent AMF UE NGAP ID" });
                false
            }
            Some(_) => true,
        }
    }

    fn unexpected(&self, p: &Pdu, r: &mut Reaction) {
        r.send(error_indication(ids_of(p), Some(cause_protocol(PROTOCOL_MESSAGE_NOT_COMPATIBLE_WITH_RECEIVER_STATE)), None));
        r.ev(NgEvent::ProtocolError { what: "message not compatible with receiver state" });
    }

    fn take_pending(&mut self, proc: u8, ran: u32) -> bool {
        self.pending.remove(&(proc, u64::from(ran)))
    }

    pub fn handle(&mut self, bytes: &[u8]) -> Reaction {
        let mut r = Reaction::default();
        let Some(p) = preprocess(bytes, &mut r) else { return r };
        self.dispatch(p, &mut r);
        r
    }

    fn dispatch(&mut self, p: Pdu, r: &mut Reaction) {
        use Kind::*;
        let key = (p.proc, p.kind);
        // UE-associated messages carry RAN-UE-NGAP-ID except these.
        let ue_assoc = !matches!(
            key,
            (PROC_NG_SETUP, _)
                | (PROC_NG_RESET, _)
                | (PROC_OVERLOAD_START, _)
                | (PROC_OVERLOAD_STOP, _)
                | (PROC_AMF_STATUS_INDICATION, _)
                | (PROC_PAGING, _)
                | (PROC_AMF_CONFIGURATION_UPDATE, _)
                | (PROC_RAN_CONFIGURATION_UPDATE, _)
                | (PROC_NG_REMOVAL, _)
                | (PROC_ERROR_INDICATION, _)
                | (PROC_HANDOVER_RESOURCE_ALLOCATION, _)
        );
        if ue_assoc && !self.check_ids(&p, r) {
            return;
        }
        match key {
            (PROC_NG_SETUP, Successful) => {
                // 8.7.1.2: the Extended AMF Name, if present, is the name and the AMF Name is ignored; IAB Supported and UE
                // Retention Information are stored.
                self.amf_name = p.get(ID_EXTENDED_AMF_NAME).and_then(extended_name_text).or_else(|| match p.get(ID_AMF_NAME) {
                    Some(V::Str(s)) => Some(s.clone()),
                    _ => None,
                });
                self.amf_iab_supported = p.get(ID_IAB_SUPPORTED).is_some();
                self.amf_ues_retained = p.get(ID_UE_RETENTION_INFORMATION).is_some();
                r.ev(NgEvent::SetupDone)
            }
            (PROC_NG_SETUP, Unsuccessful) => {
                r.ev(NgEvent::SetupFailed { cause: cause_of(&p), time_to_wait: p.get(ID_TIME_TO_WAIT).and_then(V::en) })
            }
            (PROC_DOWNLINK_NAS_TRANSPORT, Initiating) => {
                let nas = p.get(ID_NAS_PDU).and_then(V::bytes).unwrap_or_default().to_vec();
                r.ev(NgEvent::NasDelivered { ran: p.ran_ue_id().unwrap(), nas });
            }
            (PROC_UE_CONTEXT_RELEASE, Initiating) => self.on_release_command(&p, r),
            (PROC_UE_CONTEXT_MODIFICATION, Initiating) => self.on_ue_modification(&p, r),
            (PROC_PDU_SESSION_RESOURCE_MODIFY, Initiating) => self.on_pdu_modify(&p, r),
            (PROC_PDU_SESSION_RESOURCE_RELEASE, Initiating) => self.on_pdu_release(&p, r),
            (PROC_PAGING, Initiating) => {
                let t = p.get(ID_UE_PAGING_IDENTITY).and_then(|c| if let V::Choice(_, v) = c { Some(v) } else { None });
                let tmsi = t.and_then(|v| v.get("fiveG-TMSI")).and_then(V::bytes).map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                let tais: Vec<[u8; 3]> = p
                    .get(ID_TAI_LIST_FOR_PAGING)
                    .map(|l| {
                        l.items()
                            .iter()
                            .filter_map(|i| i.get("tAI").and_then(|t| t.get("tAC")).and_then(V::bytes))
                            .map(|b| [b[0], b[1], b[2]])
                            .collect()
                    })
                    .unwrap_or_default();
                // Clause 8.5.1: page only when the TAI list covers this node's TA.
                if tais.contains(&self.cfg.tac) {
                    r.ev(NgEvent::Paged { tmsi, tacs: tais });
                }
            }
            (PROC_HANDOVER_PREPARATION, Successful) => {
                let ran = p.ran_ue_id().unwrap();
                if !self.take_pending(PROC_HANDOVER_PREPARATION, ran) {
                    // 8.4.1.2: a HANDOVER COMMAND received after the initiation of the Handover Cancel procedure is ignored.
                    if self.pending.contains(&(PROC_HANDOVER_CANCEL, u64::from(ran))) {
                        return;
                    }
                    return self.unexpected(&p, r);
                }
                // 8.4.1.2: stop TNGRELOCprep (TNGRELOCoverall is not modelled).
                self.reloc_prep_deadline.remove(&ran);
                let forwarding: Vec<(u8, HoCommandTransfer)> = p
                    .get(ID_PDU_SESSION_RESOURCE_HANDOVER_LIST)
                    .map(V::items)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|it| {
                        let s = it.get("pDUSessionID").and_then(V::int)? as u8;
                        Some((s, parse_tr_handover_command(it.get("handoverCommandTransfer")?.bytes()?)?))
                    })
                    .collect();
                // Sessions of the PDU Session Resource to Release List were not admitted by the target (8.4.1.2).
                let not_admitted = list_ids(p.get(ID_PDU_SESSION_RESOURCE_TO_RELEASE_LIST_HO_CMD));
                let ue = self.ue_mut(ran).unwrap();
                ue.state = GnbUeState::HandoverExecuting;
                ue.ho.forwarding = forwarding;
                ue.ho.not_admitted = not_admitted;
                let amf = ue.amf;
                self.last_command_rrc = p
                    .get(ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER)
                    .and_then(V::bytes)
                    .and_then(|b| decode_standalone(&TGT_TO_SRC_CONTAINER, b).ok())
                    .and_then(|v| v.get("rRCContainer").and_then(V::bytes).map(<[u8]>::to_vec));
                r.ev(NgEvent::HandoverCommand { amf, ran });
            }
            (PROC_HANDOVER_PREPARATION, Unsuccessful) => {
                let ran = p.ran_ue_id().unwrap();
                if !self.take_pending(PROC_HANDOVER_PREPARATION, ran) {
                    if self.pending.contains(&(PROC_HANDOVER_CANCEL, u64::from(ran))) {
                        return;
                    }
                    return self.unexpected(&p, r);
                }
                self.reloc_prep_deadline.remove(&ran);
                let ue = self.ue_mut(ran).unwrap();
                ue.state = GnbUeState::Connected;
                r.ev(NgEvent::HandoverPreparationFailed { amf: ue.amf, ran, cause: cause_of(&p) });
            }
            (PROC_HANDOVER_RESOURCE_ALLOCATION, Initiating) => self.on_handover_request(&p, r),
            (PROC_HANDOVER_CANCEL, Successful) => {
                let ran = p.ran_ue_id().unwrap();
                if !self.take_pending(PROC_HANDOVER_CANCEL, ran) {
                    return self.unexpected(&p, r);
                }
                let ue = self.ue_mut(ran).unwrap();
                ue.state = GnbUeState::Connected;
                r.ev(NgEvent::HandoverCancelled { amf: ue.amf, ran });
            }
            (PROC_PATH_SWITCH_REQUEST, Successful) => {
                let ran = p.ran_ue_id().unwrap();
                if !self.take_pending(PROC_PATH_SWITCH_REQUEST, ran) {
                    return self.unexpected(&p, r);
                }
                let amf = p.amf_ue_id().unwrap();
                // TS 33.501 6.9.2.3.2: store the received {NH, NCC} pair; TS 33.501 6.6.1: a Security Indication in a switched
                // session's transfer replaces the UE's UP security policy (an intra-cell handover follows if the activation
                // differs: recorded for the host in up_policy_updates).
                let nh_ncc = p.get(ID_SECURITY_CONTEXT).and_then(|s| {
                    let ncc = s.get("nextHopChainingCount").and_then(V::int)? as u8;
                    let nh: [u8; 32] = s.get("nextHopNH").and_then(V::bytes)?.try_into().ok()?;
                    Some((ncc, nh))
                });
                let updates: Vec<(u8, (u16, u16))> = p
                    .get(ID_PDU_SESSION_RESOURCE_SWITCHED_LIST)
                    .map(V::items)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|it| {
                        let psi = it.get("pDUSessionID").and_then(V::int)? as u8;
                        let tr = decode_standalone(&TR_PS_ACK, it.get("pathSwitchRequestAcknowledgeTransfer").and_then(V::bytes)?).ok()?;
                        let si = tr.get("securityIndication")?;
                        Some((psi, (si.get("integrityProtectionIndication")?.en()?, si.get("confidentialityProtectionIndication")?.en()?)))
                    })
                    .collect();
                let ue = self.ue_mut(ran).unwrap();
                ue.amf = amf;
                ue.nh_ncc = nh_ncc;
                ue.up_policy_updates = updates;
                r.ev(NgEvent::PathSwitched { amf, ran, gnb: self.cfg.gnb_id });
            }
            (PROC_PATH_SWITCH_REQUEST, Unsuccessful) => {
                let ran = p.ran_ue_id().unwrap();
                if !self.take_pending(PROC_PATH_SWITCH_REQUEST, ran) {
                    return self.unexpected(&p, r);
                }
                r.ev(NgEvent::PathSwitchFailed { amf: p.amf_ue_id().unwrap(), ran });
            }
            (PROC_DOWNLINK_RAN_STATUS_TRANSFER, Initiating) => {
                let n = p
                    .get(ID_RAN_STATUS_TRANSFER_TRANSPARENT_CONTAINER)
                    .and_then(|c| c.get("dRBsSubjectToStatusTransferList"))
                    .map_or(0, |l| l.items().len());
                r.ev(NgEvent::RanStatus { amf: p.amf_ue_id().unwrap(), ran: p.ran_ue_id().unwrap(), drbs: n });
            }
            (PROC_NG_RESET, Initiating) => self.on_ng_reset(&p, r),
            (PROC_NG_RESET, Successful) => {
                if !self.pending.remove(&(PROC_NG_RESET, 0)) {
                    return self.unexpected(&p, r);
                }
                r.ev(NgEvent::NgResetDone);
            }
            (PROC_OVERLOAD_START, Initiating) => {
                let action = p.get(ID_AMF_OVERLOAD_RESPONSE).and_then(|c| if let V::Choice(_, v) = c { v.en() } else { None });
                let red = p.get(ID_AMF_TRAFFIC_LOAD_REDUCTION_INDICATION).and_then(V::int).map(|x| x as u8);
                // 8.7.7.2: a further Overload Start replaces the ongoing action and the previously received information.
                self.overload = Some((action, red));
                self.overload_slices = p
                    .get(ID_OVERLOAD_START_NSSAI_LIST)
                    .map(V::items)
                    .unwrap_or_default()
                    .iter()
                    .map(|it| SliceOverload {
                        slices: it
                            .get("sliceOverloadList")
                            .map(V::items)
                            .unwrap_or_default()
                            .iter()
                            .filter_map(|s| s.get("s-NSSAI"))
                            .filter_map(|n| {
                                let sst = *n.get("sST")?.bytes()?.first()?;
                                Some((sst, n.get("sD").and_then(V::bytes).and_then(|d| d.try_into().ok())))
                            })
                            .collect(),
                        action: it.get("sliceOverloadResponse").and_then(|c| if let V::Choice(_, v) = c { v.en() } else { None }),
                        reduction: it.get("sliceTrafficLoadReductionIndication").and_then(V::int).map(|x| x as u8),
                    })
                    .collect();
                self.overload_acc = vec![0; 1 + self.overload_slices.len()];
                r.ev(NgEvent::Overload { start: true, action, reduction: red });
            }
            (PROC_OVERLOAD_STOP, Initiating) => {
                self.overload = None;
                self.overload_slices.clear();
                self.overload_acc.clear();
                r.ev(NgEvent::Overload { start: false, action: None, reduction: None });
            }
            (PROC_AMF_STATUS_INDICATION, Initiating) => {
                // 8.7.6.2: the node considers the indicated GUAMIs unavailable and reselects the AMF for them; a GUAMI
                // indicated again keeps one entry with the latest timer approach / backup AMF.
                for g in p.get(ID_UNAVAILABLE_GUAMI_LIST).map(parse_unavailable_guamis).unwrap_or_default() {
                    self.unavailable_guamis.retain(|u| (u.plmn, u.region, u.set, u.ptr) != (g.plmn, g.region, g.set, g.ptr));
                    self.unavailable_guamis.push(g);
                }
                r.ev(NgEvent::AmfStatus { unavailable: self.unavailable_guamis.len() });
            }
            (PROC_NG_REMOVAL, Successful) => {
                if !self.pending.remove(&(PROC_NG_REMOVAL, 0)) {
                    return self.unexpected(&p, r);
                }
                // 8.7.9.2: the Extended AMF Name, if present, is the name (the AMF Name is ignored); the node removes the TNL
                // association and the resources of the interface: UE contexts and the AMF's state are erased
                self.amf_name = p.get(ID_EXTENDED_AMF_NAME).and_then(extended_name_text).or_else(|| match p.get(ID_AMF_NAME) {
                    Some(V::Str(s)) => Some(s.clone()),
                    _ => None,
                });
                self.ues.clear();
                self.overload = None;
                self.overload_slices.clear();
                self.unavailable_guamis.clear();
                self.amf_tnl.clear();
                self.removed = true;
                r.ev(NgEvent::NgRemoved);
            }
            (PROC_NG_REMOVAL, Unsuccessful) => {
                if !self.pending.remove(&(PROC_NG_REMOVAL, 0)) {
                    return self.unexpected(&p, r);
                }
                r.ev(NgEvent::NgRemovalRefused { cause: cause_of(&p) });
            }
            (PROC_RAN_CONFIGURATION_UPDATE, Successful) => {
                if !self.pending.remove(&(PROC_RAN_CONFIGURATION_UPDATE, 0)) {
                    return self.unexpected(&p, r);
                }
                r.ev(NgEvent::ConfigUpdated);
            }
            (PROC_RAN_CONFIGURATION_UPDATE, Unsuccessful) => {
                if !self.pending.remove(&(PROC_RAN_CONFIGURATION_UPDATE, 0)) {
                    return self.unexpected(&p, r);
                }
                r.ev(NgEvent::ConfigUpdateRefused { cause: cause_of(&p) });
            }
            (PROC_AMF_CONFIGURATION_UPDATE, Initiating) => self.on_amf_configuration_update(&p, r),
            (PROC_UE_RADIO_CAPABILITY_CHECK, Initiating) => {
                let ran = p.ran_ue_id().unwrap();
                self.ue_mut(ran).unwrap().radio_capability_checked = true;
                // Clause 8.14.1: the gNB reports whether IMS voice is supported.
                r.send(ue_radio_capability_check_response(p.amf_ue_id().unwrap(), ran, true));
            }
            (PROC_UE_CONTEXT_SUSPEND, Successful) => {
                let ran = p.ran_ue_id().unwrap();
                if !self.take_pending(PROC_UE_CONTEXT_SUSPEND, ran) {
                    return self.unexpected(&p, r);
                }
                let ue = self.ue_mut(ran).unwrap();
                ue.state = GnbUeState::Suspended;
                r.ev(NgEvent::UeSuspended { amf: ue.amf, ran });
            }
            (PROC_UE_CONTEXT_SUSPEND, Unsuccessful) => {
                let ran = p.ran_ue_id().unwrap();
                if !self.take_pending(PROC_UE_CONTEXT_SUSPEND, ran) {
                    return self.unexpected(&p, r);
                }
                let ue = self.ue_mut(ran).unwrap();
                ue.state = GnbUeState::Inactive;
                r.ev(NgEvent::UeSuspendFailed { amf: ue.amf, ran, cause: cause_of(&p) });
            }
            (PROC_UE_CONTEXT_RESUME, Successful) => {
                let ran = p.ran_ue_id().unwrap();
                if !self.take_pending(PROC_UE_CONTEXT_RESUME, ran) {
                    return self.unexpected(&p, r);
                }
                let sessions = list_ids(p.get(ID_PDU_SESSION_RESOURCE_RESUME_LIST_RES_RES));
                let ue = self.ue_mut(ran).unwrap();
                ue.state = GnbUeState::Connected;
                r.ev(NgEvent::UeResumed { amf: ue.amf, ran, sessions });
            }
            (PROC_UE_CONTEXT_RESUME, Unsuccessful) => {
                let ran = p.ran_ue_id().unwrap();
                if !self.take_pending(PROC_UE_CONTEXT_RESUME, ran) {
                    return self.unexpected(&p, r);
                }
                let ue = self.ue_mut(ran).unwrap();
                ue.state = GnbUeState::Suspended;
                r.ev(NgEvent::UeResumeFailed { amf: ue.amf, ran, cause: cause_of(&p) });
            }
            (PROC_REROUTE_NAS_REQUEST, Initiating) => {
                let set = p.get(ID_AMF_SET_ID).and_then(V::bytes).map_or(0, |b| (u16::from(b[0]) << 2) | u16::from(b[1] >> 6));
                r.ev(NgEvent::Rerouted { ran: p.ran_ue_id().unwrap(), amf_set: set });
            }
            (PROC_ERROR_INDICATION, Initiating) => {
                let (amf, ran) = ids_of(&p);
                if let Some(rn) = ran {
                    // The peer refused our procedure: drop outstanding state for the UE.
                    self.pending.retain(|(_, k)| *k != u64::from(rn));
                }
                r.ev(NgEvent::ErrorIndicationReceived {
                    amf,
                    ran,
                    cause: p.get(ID_CAUSE).cloned(),
                    diag: p.get(ID_CRITICALITY_DIAGNOSTICS).and_then(CritDiag::from_v),
                });
            }
            _ => self.unexpected(&p, r),
        }
    }

    fn on_release_command(&mut self, p: &Pdu, r: &mut Reaction) {
        let (Some(amf), ran) = p.ue_ngap_ids() else { return };
        // Locate the context: by RAN id when given, else by AMF id.
        let found = match ran {
            Some(rn) => self.ues.get(&rn).map(|u| (rn, u.amf)),
            None => self.ues.values().find(|u| u.amf == amf).map(|u| (u.ran, u.amf)),
        };
        match found {
            Some((rn, a)) if a == amf => {
                let ue = self.ues.remove(&rn).unwrap();
                self.pending.retain(|(_, k)| *k != u64::from(rn));
                let sessions: Vec<u8> = ue.sessions.iter().copied().collect();
                r.send(ue_context_release_complete(amf, rn, Some(self.uli()), &sessions));
                r.ev(NgEvent::UeContextReleased { amf, ran: rn, cause: cause_of(p) });
            }
            Some((rn, _)) => {
                r.send(error_indication((Some(amf), Some(rn)), Some(cause_radio(radio::INCONSISTENT_REMOTE_UE_NGAP_ID)), None));
                r.ev(NgEvent::ProtocolError { what: "inconsistent AMF UE NGAP ID" });
            }
            None => {
                r.send(error_indication((Some(amf), ran), Some(cause_radio(radio::UNKNOWN_LOCAL_UE_NGAP_ID)), None));
                r.ev(NgEvent::ProtocolError { what: "release for unknown UE" });
            }
        }
    }

    fn on_ue_modification(&mut self, p: &Pdu, r: &mut Reaction) {
        let (amf, ran) = (p.amf_ue_id().unwrap(), p.ran_ue_id().unwrap());
        let busy = matches!(self.ues[&ran].state, GnbUeState::HandoverPreparing | GnbUeState::HandoverExecuting);
        if let Some(c) = self.refuse_modification.clone() {
            r.send(ue_context_modification_failure(amf, ran, c.clone()));
            r.ev(NgEvent::UeModificationFailed { amf, ran, cause: c });
            return;
        }
        if busy {
            let c = cause_radio(radio::INTERACTION_WITH_OTHER_PROCEDURE);
            r.send(ue_context_modification_failure(amf, ran, c.clone()));
            r.ev(NgEvent::UeModificationFailed { amf, ran, cause: c });
            return;
        }
        let new_amf = p.get(ID_NEW_AMF_UE_NGAP_ID).and_then(V::int).map(|x| x as u64);
        let report = p.get(ID_RRC_INACTIVE_TRANSITION_REPORT_REQUEST).is_some();
        let key = p.get(ID_SECURITY_KEY).is_some();
        let rfsp = p.get(ID_INDEX_TO_RFSP).and_then(V::int).map(|x| x as u16);
        let ue = self.ue_mut(ran).unwrap();
        if let Some(n) = new_amf {
            ue.amf = n; // clause 8.3.4.2: the gNB replaces the AMF UE NGAP ID
        }
        if key {
            ue.security_key_updates += 1;
        }
        if report {
            ue.rrc_inactive_report_requested = true;
        }
        if rfsp.is_some() {
            ue.index_to_rfsp = rfsp;
        }
        // 8.3.4.2: a received Core Network Assistance Information for RRC INACTIVE replaces the stored one.
        if let Some(v) = p.get(ID_CORE_NETWORK_ASSISTANCE_INFORMATION_FOR_INACTIVE) {
            ue.cn_assist = encode_standalone(&CN_ASSIST_INACTIVE, v).ok().and_then(|b| parse_cn_assist_inactive(&b));
        }
        if let Some(v) = p.get(ID_EMERGENCY_FALLBACK_INDICATOR) {
            ue.emergency_fallback = Some(v.get("emergencyServiceTargetCN").and_then(V::en));
        }
        let state = if report { Some(u16::from(ue.state != GnbUeState::Inactive)) } else { None };
        let amf_now = ue.amf;
        r.send(ue_context_modification_response(amf_now, ran, state));
        r.ev(NgEvent::UeModified { amf: amf_now, ran });
        let _ = amf;
    }

    /// AMF Configuration Update (TS 38.413 V19.4.0 8.7.3.2): names (Extended AMF Name wins), and the AMF TNL association
    /// lists: every add-list endpoint is set up (Setup List) unless the host marked it unreachable (Failed to Setup List,
    /// cause transport-resource-unavailable); the remove list drops the associations of that AMF endpoint (no port number:
    /// all ports); the update list changes usage / weight factor of a known endpoint.
    fn on_amf_configuration_update(&mut self, p: &Pdu, r: &mut Reaction) {
        if let Some(n) = p.get(ID_EXTENDED_AMF_NAME).and_then(extended_name_text) {
            self.amf_name = Some(n);
        } else if let Some(V::Str(s)) = p.get(ID_AMF_NAME) {
            self.amf_name = Some(s.clone());
        }
        let (mut setup, mut failed) = (Vec::new(), Vec::new());
        for it in p.get(ID_AMF_TNL_ASSOCIATION_TO_ADD_LIST).map(V::items).unwrap_or_default() {
            let Some(addr) = it.get("aMF-TNLAssociationAddress").and_then(cp_tnl_addr) else { continue };
            if self.unreachable_amf_tnl.contains(&addr) {
                failed.push((addr, cause_transport(transport::UNAVAILABLE)));
                continue;
            }
            let usage = it.get("tNLAssociationUsage").and_then(V::en);
            let weight = it.get("tNLAddressWeightFactor").and_then(V::int).unwrap_or(0) as u8;
            self.amf_tnl.retain(|t| t.addr != addr);
            self.amf_tnl.push(AmfTnl { addr: addr.clone(), usage, weight });
            setup.push(addr);
        }
        for it in p.get(ID_AMF_TNL_ASSOCIATION_TO_REMOVE_LIST).map(V::items).unwrap_or_default() {
            if let Some(addr) = it.get("aMF-TNLAssociationAddress").and_then(cp_tnl_addr) {
                self.amf_tnl.retain(|t| t.addr != addr);
            }
        }
        for it in p.get(ID_AMF_TNL_ASSOCIATION_TO_UPDATE_LIST).map(V::items).unwrap_or_default() {
            let Some(addr) = it.get("aMF-TNLAssociationAddress").and_then(cp_tnl_addr) else { continue };
            if let Some(t) = self.amf_tnl.iter_mut().find(|t| t.addr == addr) {
                if let Some(u) = it.get("tNLAssociationUsage").and_then(V::en) {
                    t.usage = Some(u);
                }
                if let Some(w) = it.get("tNLAddressWeightFactor").and_then(V::int) {
                    t.weight = w as u8;
                }
            }
        }
        r.send(amf_configuration_update_ack_tnl(&setup, &failed));
        r.ev(NgEvent::ConfigUpdated);
    }

    fn on_pdu_modify(&mut self, p: &Pdu, r: &mut Reaction) {
        let (amf, ran) = (p.amf_ue_id().unwrap(), p.ran_ue_id().unwrap());
        let known = self.ues[&ran].sessions.clone();
        let mut ok = Vec::new();
        let mut failed = Vec::new();
        let mut nas = Vec::new();
        for item in p.get(ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_REQ).map(V::items).unwrap_or_default() {
            let id = item.get("pDUSessionID").and_then(V::int).unwrap() as u8;
            if known.contains(&id) {
                // 8.2.3.2: flows of the QoS Flow Add or Modify Request List are set up, or overwritten when the QFI exists; a new
                // QFI without QoS Flow Level QoS Parameters cannot be set up (failed, semantic error); flows of the QoS Flow to
                // Release List are de-associated; the PDU Session Aggregate Maximum Bit Rate replaces the stored one.
                let t = item.get("pDUSessionResourceModifyRequestTransfer").and_then(V::bytes).and_then(parse_tr_modify_request).unwrap_or_default();
                let ue = self.ues.get_mut(&ran).unwrap();
                let flows = ue.qos_flows.entry(id).or_default();
                let mut set = Vec::new();
                let mut bad = Vec::new();
                for f in &t.add_or_modify {
                    match (f.params, flows.contains_key(&f.qfi)) {
                        (Some(pr), _) => {
                            flows.insert(f.qfi, pr);
                            set.push(f.qfi);
                        }
                        (None, true) => set.push(f.qfi),
                        (None, false) => bad.push((f.qfi, cause_protocol(PROTOCOL_SEMANTIC_ERROR))),
                    }
                }
                for (q, _) in &t.release {
                    flows.remove(q);
                }
                if let Some(a) = t.session_ambr {
                    ue.session_ambr.insert(id, a);
                }
                ok.push((id, tr_modify_response(&set, &bad)));
                if let Some(n) = item.get("nAS-PDU").and_then(V::bytes) {
                    nas.push(n.to_vec());
                }
            } else {
                failed.push((id, tr_mod_unsuccessful(cause_radio(radio::UNKNOWN_PDU_SESSION_ID))));
            }
        }
        r.send(pdu_session_resource_modify_response_transfers(amf, ran, &ok, &failed));
        r.ev(NgEvent::PduSessionsModified { ran, ok: ok.iter().map(|o| o.0).collect(), failed: failed.iter().map(|f| f.0).collect(), nas });
    }

    fn on_pdu_release(&mut self, p: &Pdu, r: &mut Reaction) {
        let (amf, ran) = (p.amf_ue_id().unwrap(), p.ran_ue_id().unwrap());
        let ids = list_ids(p.get(ID_PDU_SESSION_RESOURCE_TO_RELEASE_LIST_REL_CMD));
        let ue = self.ue_mut(ran).unwrap();
        for id in &ids {
            ue.sessions.remove(id);
        }
        r.send(pdu_session_resource_release_response(amf, ran, &ids));
        r.ev(NgEvent::PduSessionsReleased { amf, ran, sessions: ids });
    }

    fn on_handover_request(&mut self, p: &Pdu, r: &mut Reaction) {
        let amf = p.amf_ue_id().unwrap();
        let container = tgt_to_src_container(self.ho_command_rrc.as_deref().unwrap_or(&[0x00]));
        if let Some(c) = self.refuse_handover.clone() {
            r.send(handover_failure(amf, c));
            return;
        }
        let ran = self.next_ran;
        self.next_ran += 1;
        let mut admitted = Vec::new();
        let mut failed = Vec::new();
        let mut acks = Vec::new();
        let mut sessions = BTreeSet::new();
        // Source to Target container: the source's DL forwarding proposals and DRB mapping per session (9.3.1.29).
        let info = p.get(ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER).and_then(V::bytes).map(parse_src_to_tgt_sessions).unwrap_or_default();
        for item in p.get(ID_PDU_SESSION_RESOURCE_SETUP_LIST_HO_REQ).map(V::items).unwrap_or_default() {
            let id = item.get("pDUSessionID").and_then(V::int).unwrap() as u8;
            let (no_fwd, sec, qfis) = item.get("handoverRequestTransfer").and_then(V::bytes).map(parse_setup_request_forwarding).unwrap_or((false, None, Vec::new()));
            // Security Result (8.4.2.2 "the security result associated to the PDU session"; Security Indication 9.3.1.27, Security
            // Result 9.3.1.59): required -> performed; preferred -> performed when this node supports it; not-needed -> not
            // performed. Ciphering is always supported. Integrity "required" without support fails the session (8.2.1.2).
            let sec_result = sec.map(|(ip, cp)| (u16::from(!(ip == 0 || (ip == 1 && self.up_integrity_supported))), u16::from(cp == 2)));
            if sec.is_some_and(|(ip, _)| ip == 0) && !self.up_integrity_supported {
                failed.push((id, tr_mod_unsuccessful(cause_radio(radio::UP_INTEGRITY_PROTECTION_NOT_POSSIBLE))));
                continue;
            }
            sessions.insert(id);
            let teid = self.next_teid;
            self.next_teid += 1;
            self.admitted_teids.push((ran, id, teid));
            let flows = if qfis.is_empty() { vec![1] } else { qfis };
            let s_info = info.iter().find(|s| s.session == id);
            // 8.4.2.2: with Data Forwarding Not Possible the target "may not include" the forwarding tunnels (this node never
            // does); otherwise it accepts DL forwarding for every flow the source proposed and offers one DL forwarding tunnel
            // for the session plus one per DRB carrying an accepted flow.
            let accepted: Vec<u8> = if no_fwd { Vec::new() } else { s_info.map(|s| s.dl_forwarding.iter().copied().filter(|q| flows.contains(q)).collect()).unwrap_or_default() };
            let mut alloc = || {
                let t = self.next_teid;
                self.next_teid += 1;
                (self.cfg.gnb_ip, t)
            };
            let dl_forwarding = (!accepted.is_empty()).then(&mut alloc);
            let drb_forwarding: Vec<(u8, ([u8; 4], u32))> = s_info
                .map(|s| s.drbs.iter().filter(|(_, qs)| qs.iter().any(|q| accepted.contains(q))).map(|(d, _)| (*d, alloc())).collect())
                .unwrap_or_default();
            let ack = HoAckTransfer {
                dl: (self.cfg.gnb_ip, teid),
                dl_forwarding,
                security_result: sec_result,
                flows: flows.iter().map(|q| (*q, accepted.contains(q))).collect(),
                failed: Vec::new(),
                drb_forwarding,
            };
            admitted.push((id, tr_handover_ack_full(&ack)));
            acks.push((id, ack));
        }
        if admitted.is_empty() {
            // 8.4.2.3: no PDU session resource could be admitted -> HANDOVER FAILURE.
            r.send(handover_failure(amf, cause_radio(radio::NO_RADIO_RESOURCES_IN_TARGET_CELL)));
            return;
        }
        let cn_assist = p.get(ID_CORE_NETWORK_ASSISTANCE_INFORMATION_FOR_INACTIVE).and_then(|v| encode_standalone(&CN_ASSIST_INACTIVE, v).ok()).and_then(|b| parse_cn_assist_inactive(&b));
        let ho = HoUeContext {
            trace: p.get(ID_TRACE_ACTIVATION).and_then(parse_trace_activation),
            mobility_restriction: p.get(ID_MOBILITY_RESTRICTION_LIST).and_then(parse_mobility_restriction_list),
            location_reporting: p.get(ID_LOCATION_REPORTING_REQUEST_TYPE).and_then(parse_location_reporting_request_type),
            admitted: acks,
            forwarding: Vec::new(),
            history: p.get(ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER).and_then(V::bytes).map(parse_src_to_tgt_history).unwrap_or_default(),
            not_admitted: Vec::new(),
        };
        self.ues.insert(
            ran,
            GnbUe {
                ran,
                amf,
                state: GnbUeState::HandoverExecuting,
                sessions,
                security_key_updates: 0,
                rrc_inactive_report_requested: false,
                index_to_rfsp: None,
                radio_capability_checked: false,
                cn_assist,
                emergency_fallback: None,
                nh_ncc: None,
                up_policy_updates: Vec::new(),
                ho,
                qos_flows: BTreeMap::new(),
                session_ambr: BTreeMap::new(),
            },
        );
        r.send(handover_request_ack_failed(amf, ran, &admitted, &failed, &container));
        r.ev(NgEvent::HandoverRequested { amf, ran });
    }

    fn on_ng_reset(&mut self, p: &Pdu, r: &mut Reaction) {
        let rt = p.get(ID_RESET_TYPE);
        match rt {
            Some(V::Choice(n, v)) if *n == "nG-Interface" => {
                let _ = v;
                self.ues.clear();
                self.pending.clear();
                r.send(ng_reset_ack(None));
                r.ev(NgEvent::NgResetReceived { all: true, ues: vec![] });
            }
            Some(V::Choice(_, v)) => {
                let mut ues = Vec::new();
                let mut ack = Vec::new();
                for item in v.items() {
                    let amf = item.get("aMF-UE-NGAP-ID").and_then(V::int).map(|x| x as u64);
                    let ran = item.get("rAN-UE-NGAP-ID").and_then(V::int).map(|x| x as u32);
                    let victim = self
                        .ues
                        .values()
                        .find(|u| ran.map_or(true, |x| x == u.ran) && amf.map_or(true, |x| x == u.amf))
                        .map(|u| u.ran);
                    if let Some(rn) = victim {
                        self.ues.remove(&rn);
                        self.pending.retain(|(_, k)| *k != u64::from(rn));
                    }
                    ack.push(conn_item(amf, ran));
                    ues.push((amf, ran));
                }
                r.send(ng_reset_ack(Some(ack)));
                r.ev(NgEvent::NgResetReceived { all: false, ues });
            }
            _ => {}
        }
    }

    // ---- gNB-initiated procedures ---------------------------------------

    fn out(&self, p: Pdu) -> Result<Vec<u8>, NgError> {
        Ok(encode(&p)?)
    }

    pub fn ue_context_release_request(&mut self, ran: u32, cause: V) -> Result<Vec<u8>, NgError> {
        let ue = self.ues.get(&ran).ok_or(NgError::NoSuchUe(u64::from(ran)))?;
        let sessions: Vec<u8> = ue.sessions.iter().copied().collect();
        self.out(ue_context_release_request(ue.amf, ran, &sessions, cause))
    }

    pub fn pdu_session_notify(&mut self, ran: u32, notify: &[(u8, Vec<u8>)], released: &[(u8, V)]) -> Result<Vec<u8>, NgError> {
        let ue = self.ue_mut(ran)?;
        for (s, _) in released {
            ue.sessions.remove(s);
        }
        let amf = ue.amf;
        self.out(pdu_session_resource_notify(amf, ran, notify, released))
    }

    pub fn handover_required(&mut self, ran: u32, target_gnb: (GnbId, u32), target_tac: [u8; 3], cause: V, container: &[u8]) -> Result<Vec<u8>, NgError> {
        let plmn = self.cfg.plmn;
        let ue = self.ue_mut(ran)?;
        if ue.state != GnbUeState::Connected {
            return Err(NgError::InvalidState("handover requires a connected UE"));
        }
        ue.state = GnbUeState::HandoverPreparing;
        let amf = ue.amf;
        let sessions: Vec<u8> = ue.sessions.iter().copied().collect();
        self.pending.insert((PROC_HANDOVER_PREPARATION, u64::from(ran)));
        // 8.4.1.2: the source starts TNGRELOCprep when it sends HANDOVER REQUIRED.
        if let Some(t) = self.tngrelocprep_ms {
            self.reloc_prep_deadline.insert(ran, self.clock_ms + t);
        }
        self.out(handover_required(amf, ran, cause, (plmn, target_gnb.0, target_gnb.1, target_tac), &sessions, container))
    }

    /// The UE History Information for the next handover of UE `ran` (9.3.1.95, most recent first, at most 16 cells): this cell
    /// with the time the UE stayed in it (`stayed_s`, from the host) on top of the history the UE arrived with (8.4.2.2).
    pub fn ue_history(&self, ran: u32, stayed_s: u16) -> Vec<(u64, u16)> {
        let mut h = vec![(self.cfg.nci, stayed_s)];
        if let Some(u) = self.ues.get(&ran) {
            h.extend(u.ho.history.iter().copied());
        }
        h.truncate(16);
        h
    }

    pub fn handover_cancel(&mut self, ran: u32, cause: V) -> Result<Vec<u8>, NgError> {
        let ue = self.ue_mut(ran)?;
        if !matches!(ue.state, GnbUeState::HandoverPreparing | GnbUeState::HandoverExecuting) {
            return Err(NgError::InvalidState("no handover to cancel"));
        }
        let amf = ue.amf;
        // The Command may still be in flight: drop the Preparation wait.
        self.pending.remove(&(PROC_HANDOVER_PREPARATION, u64::from(ran)));
        self.reloc_prep_deadline.remove(&ran);
        self.pending.insert((PROC_HANDOVER_CANCEL, u64::from(ran)));
        self.out(handover_cancel(amf, ran, cause))
    }

    /// Target side: the UE arrived (RRCReconfigurationComplete received).
    pub fn handover_notify(&mut self, ran: u32) -> Result<Vec<u8>, NgError> {
        let uli = self.uli();
        let ue = self.ue_mut(ran)?;
        if ue.state != GnbUeState::HandoverExecuting {
            return Err(NgError::InvalidState("no handover in execution"));
        }
        ue.state = GnbUeState::Connected;
        let amf = ue.amf;
        self.out(handover_notify(amf, ran, uli))
    }

    pub fn ul_ran_status_transfer(&mut self, ran: u32, drbs: Vec<V>) -> Result<Vec<u8>, NgError> {
        let ue = self.ue_mut(ran)?;
        if ue.state != GnbUeState::HandoverExecuting {
            return Err(NgError::InvalidState("status transfer only during handover execution"));
        }
        let amf = ue.amf;
        self.out(ran_status_transfer(true, amf, ran, drbs))
    }

    /// Xn-handover target: switch the NG-U path of a UE that arrived over Xn.
    pub fn path_switch_request(&mut self, ran: u32, source_amf: u64, sec: V, sessions: &[(u8, Vec<u8>)]) -> Result<Vec<u8>, NgError> {
        self.pending.insert((PROC_PATH_SWITCH_REQUEST, u64::from(ran)));
        let uli = self.uli();
        self.out(path_switch_request(ran, source_amf, uli, sec, sessions))
    }

    pub fn rrc_inactive_report(&mut self, ran: u32, connected: bool) -> Result<Vec<u8>, NgError> {
        let uli = self.uli();
        let ue = self.ue_mut(ran)?;
        if !ue.rrc_inactive_report_requested {
            return Err(NgError::InvalidState("AMF did not request RRC inactive transition reports"));
        }
        ue.state = if connected { GnbUeState::Connected } else { GnbUeState::Inactive };
        let amf = ue.amf;
        self.out(rrc_inactive_transition_report(amf, ran, connected, uli))
    }

    pub fn ue_radio_capability_info(&mut self, ran: u32, cap: &[u8]) -> Result<Vec<u8>, NgError> {
        let amf = self.ue_mut(ran)?.amf;
        self.out(ue_radio_capability_info_indication(amf, ran, cap))
    }

    /// UE Radio Capability Info Indication with the paging capability of NR (an encoded UERadioPagingInformation) and, for a
    /// UE that has one, the E-UTRA format capability (8.14.1.2).
    pub fn ue_radio_capability_info_full(&mut self, ran: u32, cap: &[u8], paging_nr: Option<&[u8]>, eutra: Option<&[u8]>) -> Result<Vec<u8>, NgError> {
        let amf = self.ue_mut(ran)?.amf;
        self.out(ue_radio_capability_info_indication_full(amf, ran, cap, paging_nr, None, eutra))
    }

    pub fn nas_non_delivery(&mut self, ran: u32, nas: &[u8], cause: V) -> Result<Vec<u8>, NgError> {
        let amf = self.ue_mut(ran)?.amf;
        self.out(nas_non_delivery(amf, ran, nas, cause))
    }

    pub fn ue_context_suspend(&mut self, ran: u32) -> Result<Vec<u8>, NgError> {
        let ue = self.ue_mut(ran)?;
        if ue.state != GnbUeState::Inactive && ue.state != GnbUeState::Connected {
            return Err(NgError::InvalidState("suspend needs an active UE"));
        }
        ue.state = GnbUeState::SuspendPending;
        let (amf, sessions) = (ue.amf, ue.sessions.iter().copied().collect::<Vec<_>>());
        self.pending.insert((PROC_UE_CONTEXT_SUSPEND, u64::from(ran)));
        self.out(ue_context_suspend_request(amf, ran, &sessions))
    }

    pub fn ue_context_resume(&mut self, ran: u32) -> Result<Vec<u8>, NgError> {
        let ue = self.ue_mut(ran)?;
        if ue.state != GnbUeState::Suspended {
            return Err(NgError::InvalidState("resume needs a suspended UE"));
        }
        ue.state = GnbUeState::ResumePending;
        let (amf, sessions) = (ue.amf, ue.sessions.iter().copied().collect::<Vec<_>>());
        self.pending.insert((PROC_UE_CONTEXT_RESUME, u64::from(ran)));
        self.out(ue_context_resume_request(amf, ran, &sessions, &[]))
    }

    pub fn ng_reset(&mut self, cause: V, ues: Option<Vec<(Option<u64>, Option<u32>)>>) -> Result<Vec<u8>, NgError> {
        self.pending.insert((PROC_NG_RESET, 0));
        match ues {
            None => {
                self.ues.clear();
                self.out(ng_reset_all(cause))
            }
            Some(list) => {
                for (_, ran) in &list {
                    if let Some(rn) = ran {
                        self.ues.remove(rn);
                    }
                }
                self.out(ng_reset_part(cause, list.into_iter().map(|(a, rn)| conn_item(a, rn)).collect()))
            }
        }
    }

    /// NG Removal (8.7.9): ask the AMF to remove the NG interface in a controlled manner (e.g. a satellite gNB leaving the
    /// AMF's coverage, TS 38.300 16.14).
    pub fn ng_removal(&mut self) -> Result<Vec<u8>, NgError> {
        self.pending.insert((PROC_NG_REMOVAL, 0));
        self.out(ng_removal_request(self.cfg.plmn, self.cfg.gnb_id, self.cfg.gnb_id_bits))
    }

    pub fn ran_configuration_update(&mut self, name: Option<&str>, tas: Option<V>, drx: Option<u16>) -> Result<Vec<u8>, NgError> {
        self.pending.insert((PROC_RAN_CONFIGURATION_UPDATE, 0));
        self.out(ran_configuration_update(name, tas, drx))
    }

    /// Admission of an RRC connection establishment towards the AMF while it is overloaded (TS 38.413 V19.4.0 8.7.7.2): `cause`
    /// is the RRC EstablishmentCause index, `requested` the UE's requested NSSAI. The AMF-wide rule applies when the Overload
    /// Action is given; an Overload Start NSSAI List item applies to a UE whose requested NSSAI only includes S-NSSAIs of that
    /// item (its action, or all traffic when the item has none). A Traffic Load Reduction Indication of p % rejects p in 100
    /// covered attempts (deterministic accumulator); without it every covered attempt is rejected. `true` = admit.
    /// Whether this AMF may still be selected for a UE identified by the GUAMI `(plmn, region, set, pointer)` (TS 38.413
    /// V19.4.0 8.7.6.2: GUAMIs of an AMF Status Indication are unavailable). `Err` carries the Backup AMF Name when the
    /// indication gave one (the AMF to route that UE's NAS to instead).
    pub fn guami_available(&self, plmn: [u8; 3], region: u8, set: u16, ptr: u8) -> Result<(), Option<&str>> {
        match self.unavailable_guamis.iter().find(|u| (u.plmn, u.region, u.set, u.ptr) == (plmn, region, set, ptr)) {
            Some(u) => Err(u.backup_amf.as_deref()),
            None => Ok(()),
        }
    }

    pub fn admit(&mut self, cause: u16, requested: &[(u8, Option<[u8; 3]>)]) -> bool {
        let Some((action, reduction)) = self.overload else { return true };
        if self.overload_acc.len() != 1 + self.overload_slices.len() {
            self.overload_acc = vec![0; 1 + self.overload_slices.len()];
        }
        let mut rules: Vec<(usize, Option<u16>, Option<u8>)> = Vec::new();
        if action.is_some() {
            rules.push((0, action, reduction));
        }
        if !requested.is_empty() {
            for (k, it) in self.overload_slices.iter().enumerate() {
                if requested.iter().all(|s| it.slices.contains(s)) {
                    rules.push((1 + k, it.action, it.reduction));
                }
            }
        }
        let mut admit = true;
        for (k, a, red) in rules {
            if !overload_action_covers(a, cause) {
                continue;
            }
            let reject = match red {
                None => true,
                Some(p) => {
                    self.overload_acc[k] += u16::from(p);
                    if self.overload_acc[k] >= 100 {
                        self.overload_acc[k] -= 100;
                        true
                    } else {
                        false
                    }
                }
            };
            admit &= !reject;
        }
        admit
    }

    /// RAN Configuration Update with the Extended RAN Node Name (`ext_name`, from [`extended_name`]) and the NG-RAN TNL
    /// Association to Remove List (`remove`: NG-RAN endpoint address, optional AMF endpoint address), 8.7.2.2.
    pub fn ran_configuration_update_ext(
        &mut self,
        name: Option<&str>,
        ext_name: Option<V>,
        remove: &[(Vec<u8>, Option<Vec<u8>>)],
    ) -> Result<Vec<u8>, NgError> {
        self.pending.insert((PROC_RAN_CONFIGURATION_UPDATE, 0));
        let mut p = ran_configuration_update(name, None, None).with_opt(ID_EXTENDED_RAN_NODE_NAME, ext_name);
        if !remove.is_empty() {
            let l = remove
                .iter()
                .map(|(g, a)| {
                    let mut f = vec![("tNLAssociationTransportLayerAddress", cp_tnl(g))];
                    if let Some(a) = a {
                        f.push(("tNLAssociationTransportLayerAddressAMF", cp_tnl(a)));
                    }
                    V::seq(f)
                })
                .collect();
            p = p.with(ID_NGRAN_TNL_ASSOCIATION_TO_REMOVE_LIST, V::List(l));
        }
        self.out(p)
    }
}

// ============================================================ AMF side

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmfUeState {
    Connected,
    Inactive,
    Suspended,
    HandoverPreparing,
    HandoverResourceAllocation,
    HandoverCommanded,
    ReleasePending,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub snssai: (u8, Option<[u8; 3]>),
    /// PDUSessionResourceSetupRequestTransfer, reused in handover requests.
    pub setup_transfer: Vec<u8>,
    /// The SMF's stored UP security policy of the session (integrity, confidentiality indication: 0 required, 1 preferred,
    /// 2 not-needed), checked against the one a Path Switch Request reports (TS 33.501 V19.6.0 6.6.1). None = no check.
    pub up_policy: Option<(u16, u16)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UeInfo {
    pub ambr: (u64, u64),
    pub sec_cap: [u16; 4],
    pub ncc: u8,
    pub nh: [u8; 32],
    /// K_AMF of the active 5G NAS security context: with it the Path Switch Request Acknowledge carries a fresh NH (TS 33.501
    /// V19.6.0 6.9.2.3.2, Annex A.10); without it the NCC advances on the stored NH (model shortcut of the earlier tests).
    pub k_amf: Option<[u8; 32]>,
    pub guami: ([u8; 3], u8, u16, u8),
    pub allowed: Vec<(u8, Option<[u8; 3]>)>,
    pub sessions: BTreeMap<u8, SessionInfo>,
    /// Optional IEs the AMF puts into a HANDOVER REQUEST for this UE (CN assistance, trace, mobility restriction, location
    /// reporting; 9.2.3.4).
    pub ho_optional: HoRequestOptional,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmfUe {
    pub amf: u64,
    pub gnb: GnbId,
    pub ran: u32,
    pub state: AmfUeState,
    pub info: UeInfo,
    /// Target of an ongoing handover: (gNB, target RAN id once known).
    pub ho_target: Option<(GnbId, Option<u32>)>,
    pub radio_capability: Option<Vec<u8>>,
    /// UE Radio Capability for Paging (NR, E-UTRA) and UE Radio Capability - E-UTRA Format from the last UE Radio Capability Info
    /// Indication (8.14.1.2: the received information replaces the stored one).
    pub radio_capability_paging: (Option<Vec<u8>>, Option<Vec<u8>>),
    pub radio_capability_eutra: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnbAssoc {
    pub gnb_id: u32,
    pub tacs: Vec<[u8; 3]>,
    pub overloaded: bool,
    /// Human-readable node name: Extended RAN Node Name if received (RAN Node Name ignored then, 8.7.2.2), else RAN Node Name.
    pub name: Option<String>,
    /// TNL associations with this node: (NG-RAN endpoint address, AMF endpoint address).
    pub tnl: Vec<(Vec<u8>, Vec<u8>)>,
    /// Outcome of the last AMF Configuration Update's AMF TNL Association to Add List, from the Acknowledge.
    pub amf_tnl_setup: Vec<Vec<u8>>,
    pub amf_tnl_failed: Vec<(Vec<u8>, V)>,
}

pub struct AmfNgap {
    pub gnbs: BTreeMap<GnbId, GnbAssoc>,
    pub ues: BTreeMap<u64, AmfUe>,
    pending: BTreeSet<(GnbId, u8, u64)>,
    /// Policy: answer UE Context Release Request with a Release Command.
    pub auto_release: bool,
    pub amf_set_id: u16,
    /// QoS flow notifications of PDU Session Resource Notify: (AMF UE NGAP ID, PDU session, (QFI, notification cause) list,
    /// released QFIs).
    pub qos_notifications: Vec<(u64, u8, Vec<(u8, u16)>, Vec<u8>)>,
    /// Results of PDU Session Resource Modify: (AMF UE NGAP ID, PDU session, QFIs set up or modified, QFIs failed).
    pub qos_modify_results: Vec<(u64, u8, Vec<u8>, Vec<u8>)>,
    /// AMF Name sent in NG Removal Response (and wherever the AMF names itself).
    pub amf_name: String,
    /// Policy: refuse NG Removal with this cause (8.7.9.3).
    pub refuse_ng_removal: Option<V>,
}

pub struct AmfOut {
    pub to: Vec<(GnbId, Vec<u8>)>,
    pub events: Vec<NgEvent>,
}

impl AmfOut {
    fn new() -> Self {
        Self { to: Vec::new(), events: Vec::new() }
    }
    fn send(&mut self, g: GnbId, p: Pdu) {
        self.to.push((g, encode(&p).expect("AMF reply encodes")));
    }
    fn ev(&mut self, e: NgEvent) {
        self.events.push(e);
    }
}

impl Default for AmfNgap {
    fn default() -> Self {
        Self::new()
    }
}

impl AmfNgap {
    pub fn new() -> Self {
        Self { gnbs: BTreeMap::new(), ues: BTreeMap::new(), pending: BTreeSet::new(), auto_release: true, amf_set_id: 1, qos_notifications: Vec::new(), qos_modify_results: Vec::new(), amf_name: "sw-amf".into(), refuse_ng_removal: None }
    }

    pub fn add_gnb(&mut self, id: GnbId, gnb_id: u32, tacs: Vec<[u8; 3]>) {
        self.gnbs.insert(
            id,
            GnbAssoc { gnb_id, tacs, overloaded: false, name: None, tnl: Vec::new(), amf_tnl_setup: Vec::new(), amf_tnl_failed: Vec::new() },
        );
    }

    /// Record a TNL association (NG-RAN endpoint, AMF endpoint) with gNB `id` (the host's SCTP layer owns the association).
    pub fn add_tnl(&mut self, id: GnbId, ngran: &[u8], amf: &[u8]) {
        if let Some(g) = self.gnbs.get_mut(&id) {
            g.tnl.push((ngran.to_vec(), amf.to_vec()));
        }
    }

    pub fn register_ue(&mut self, gnb: GnbId, ran: u32, amf: u64, info: UeInfo) {
        self.ues.insert(
            amf,
            AmfUe {
                amf,
                gnb,
                ran,
                state: AmfUeState::Connected,
                info,
                ho_target: None,
                radio_capability: None,
                radio_capability_paging: (None, None),
                radio_capability_eutra: None,
            },
        );
    }

    fn by_ran(&self, gnb: GnbId, ran: u32) -> Option<&AmfUe> {
        self.ues.values().find(|u| u.gnb == gnb && u.ran == ran)
    }

    /// Clause 10.6 for the AMF: unknown or inconsistent UE ids from a gNB.
    fn check_ids(&self, gnb: GnbId, p: &Pdu, out: &mut AmfOut) -> bool {
        let (amf, ran) = ids_of(p);
        let ok = match (amf, ran) {
            (Some(a), Some(rn)) => match self.ues.get(&a) {
                None => {
                    out.send(gnb, error_indication((amf, ran), Some(cause_radio(radio::UNKNOWN_LOCAL_UE_NGAP_ID)), None));
                    false
                }
                // During handover the target gNB's id is also valid for the UE.
                Some(u) if (u.gnb == gnb && u.ran == rn) || u.ho_target.is_some_and(|(g, r)| g == gnb && r.map_or(true, |x| x == rn)) => true,
                Some(_) => {
                    out.send(gnb, error_indication((amf, ran), Some(cause_radio(radio::INCONSISTENT_REMOTE_UE_NGAP_ID)), None));
                    false
                }
            },
            _ => true,
        };
        if !ok {
            out.ev(NgEvent::ProtocolError { what: "unknown or inconsistent UE NGAP ID" });
        }
        ok
    }

    pub fn handle(&mut self, gnb: GnbId, bytes: &[u8]) -> AmfOut {
        let mut out = AmfOut::new();
        let mut r = Reaction::default();
        let p = preprocess(bytes, &mut r);
        for rep in r.replies {
            out.to.push((gnb, rep));
        }
        out.events.extend(r.events);
        let Some(p) = p else { return out };
        if !self.gnbs.contains_key(&gnb) {
            return out;
        }
        self.dispatch(gnb, p, &mut out);
        out
    }

    fn unexpected(&self, gnb: GnbId, p: &Pdu, out: &mut AmfOut) {
        out.send(gnb, error_indication(ids_of(p), Some(cause_protocol(PROTOCOL_MESSAGE_NOT_COMPATIBLE_WITH_RECEIVER_STATE)), None));
        out.ev(NgEvent::ProtocolError { what: "message not compatible with receiver state" });
    }

    fn take(&mut self, gnb: GnbId, proc: u8, amf: u64) -> bool {
        self.pending.remove(&(gnb, proc, amf))
    }

    fn dispatch(&mut self, gnb: GnbId, p: Pdu, out: &mut AmfOut) {
        use Kind::*;
        let key = (p.proc, p.kind);
        let ue_assoc = !matches!(
            key,
            (PROC_NG_SETUP, _)
                | (PROC_NG_RESET, _)
                | (PROC_RAN_CONFIGURATION_UPDATE, _)
                | (PROC_NG_REMOVAL, _)
                | (PROC_AMF_CONFIGURATION_UPDATE, _)
                | (PROC_ERROR_INDICATION, _)
                | (PROC_PATH_SWITCH_REQUEST, _)
                | (PROC_HANDOVER_RESOURCE_ALLOCATION, _)
                | (PROC_UE_RADIO_CAPABILITY_ID_MAPPING, _)
                | (PROC_UE_CONTEXT_RELEASE, Successful)
        );
        if ue_assoc && !self.check_ids(gnb, &p, out) {
            return;
        }
        let amf = p.amf_ue_id();
        let ran = p.ran_ue_id();
        match key {
            (PROC_UE_CONTEXT_RELEASE_REQUEST, Initiating) => {
                let (a, rn) = (amf.unwrap(), ran.unwrap());
                out.ev(NgEvent::ReleaseRequested { amf: a, ran: rn, cause: cause_of(&p) });
                if self.auto_release {
                    self.pending.insert((gnb, PROC_UE_CONTEXT_RELEASE, a));
                    self.ues.get_mut(&a).unwrap().state = AmfUeState::ReleasePending;
                    out.send(gnb, ue_context_release_command(a, Some(rn), cause_of(&p)));
                }
            }
            (PROC_UE_CONTEXT_RELEASE, Successful) => {
                let (a, rn) = (amf.unwrap(), ran.unwrap());
                if !self.take(gnb, PROC_UE_CONTEXT_RELEASE, a) {
                    return self.unexpected(gnb, &p, out);
                }
                // A release that ends a handover frees the source gNB's context
                // and keeps the UE on the target association.
                let ho_done = self.ues.get(&a).filter(|u| u.state == AmfUeState::HandoverCommanded).and_then(|u| u.ho_target);
                if let Some((tg, Some(tr))) = ho_done {
                    let u = self.ues.get_mut(&a).unwrap();
                    let from = u.gnb;
                    u.gnb = tg;
                    u.ran = tr;
                    u.ho_target = None;
                    u.state = AmfUeState::Connected;
                    out.ev(NgEvent::HandoverCompleted { amf: a, from, to: tg, to_ran: tr });
                } else {
                    self.ues.remove(&a);
                }
                out.ev(NgEvent::UeContextReleased { amf: a, ran: rn, cause: cause_radio(radio::UNSPECIFIED) });
            }
            (PROC_UE_CONTEXT_MODIFICATION, Successful) => {
                if !self.take(gnb, PROC_UE_CONTEXT_MODIFICATION, amf.unwrap()) {
                    return self.unexpected(gnb, &p, out);
                }
                if let Some(s) = p.get(ID_RRC_STATE).and_then(V::en) {
                    self.ues.get_mut(&amf.unwrap()).unwrap().state = if s == 0 { AmfUeState::Inactive } else { AmfUeState::Connected };
                }
                out.ev(NgEvent::UeModified { amf: amf.unwrap(), ran: ran.unwrap() });
            }
            (PROC_UE_CONTEXT_MODIFICATION, Unsuccessful) => {
                if !self.take(gnb, PROC_UE_CONTEXT_MODIFICATION, amf.unwrap()) {
                    return self.unexpected(gnb, &p, out);
                }
                out.ev(NgEvent::UeModificationFailed { amf: amf.unwrap(), ran: ran.unwrap(), cause: cause_of(&p) });
            }
            (PROC_PDU_SESSION_RESOURCE_MODIFY, Successful) => {
                let a = amf.unwrap();
                if !self.take(gnb, PROC_PDU_SESSION_RESOURCE_MODIFY, a) {
                    return self.unexpected(gnb, &p, out);
                }
                let ok = list_ids(p.get(ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_RES));
                let failed = list_ids(p.get(ID_PDU_SESSION_RESOURCE_FAILED_TO_MODIFY_LIST_MOD_RES));
                // The AMF passes each Modify Response Transfer to the SMF (8.2.3.2): kept per session as (flows set up or
                // modified, flows failed with cause).
                for it in p.get(ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_RES).map(V::items).unwrap_or_default() {
                    let s = it.get("pDUSessionID").and_then(V::int).map_or(0, |x| x as u8);
                    if let Some((set, bad)) = it.get("pDUSessionResourceModifyResponseTransfer").and_then(V::bytes).and_then(parse_tr_modify_response) {
                        self.qos_modify_results.push((a, s, set, bad.into_iter().map(|(q, _)| q).collect()));
                    }
                }
                out.ev(NgEvent::PduSessionsModified { ran: ran.unwrap(), ok, failed, nas: vec![] });
            }
            (PROC_PDU_SESSION_RESOURCE_RELEASE, Successful) => {
                let a = amf.unwrap();
                if !self.take(gnb, PROC_PDU_SESSION_RESOURCE_RELEASE, a) {
                    return self.unexpected(gnb, &p, out);
                }
                let ids = list_ids(p.get(ID_PDU_SESSION_RESOURCE_RELEASED_LIST_REL_RES));
                let u = self.ues.get_mut(&a).unwrap();
                for id in &ids {
                    u.info.sessions.remove(id);
                }
                out.ev(NgEvent::PduSessionsReleased { amf: a, ran: ran.unwrap(), sessions: ids });
            }
            (PROC_PDU_SESSION_RESOURCE_NOTIFY, Initiating) => {
                let a = amf.unwrap();
                // Notify transfers (9.3.4.5): per QoS flow notification cause / released flows, kept for the SMF.
                for it in p.get(ID_PDU_SESSION_RESOURCE_NOTIFY_LIST).map(V::items).unwrap_or_default() {
                    let psi = it.get("pDUSessionID").and_then(V::int).unwrap_or(0) as u8;
                    if let Some((n, r)) = it.get("pDUSessionResourceNotifyTransfer").and_then(V::bytes).and_then(parse_tr_notify) {
                        self.qos_notifications.push((a, psi, n, r.into_iter().map(|(q, _)| q).collect()));
                    }
                }
                let released = list_ids(p.get(ID_PDU_SESSION_RESOURCE_RELEASED_LIST_NOT));
                let u = self.ues.get_mut(&a).unwrap();
                for id in &released {
                    u.info.sessions.remove(id);
                }
                out.ev(NgEvent::PduSessionNotify {
                    amf: a,
                    ran: ran.unwrap(),
                    notify: list_ids(p.get(ID_PDU_SESSION_RESOURCE_NOTIFY_LIST)),
                    released,
                });
            }
            (PROC_UL_NAS, Initiating) => {}
            (PROC_HANDOVER_PREPARATION, Initiating) => self.on_handover_required(gnb, &p, out),
            (PROC_HANDOVER_RESOURCE_ALLOCATION, Successful) => self.on_handover_ack(gnb, &p, out),
            (PROC_HANDOVER_RESOURCE_ALLOCATION, Unsuccessful) => {
                let a = amf.unwrap();
                if !self.take(gnb, PROC_HANDOVER_RESOURCE_ALLOCATION, a) {
                    return self.unexpected(gnb, &p, out);
                }
                let Some(u) = self.ues.get_mut(&a) else { return };
                u.state = AmfUeState::Connected;
                u.ho_target = None;
                let (src, sran) = (u.gnb, u.ran);
                out.send(src, handover_preparation_failure(a, sran, cause_of(&p)));
                out.ev(NgEvent::HandoverPreparationFailed { amf: a, ran: sran, cause: cause_of(&p) });
            }
            (PROC_HANDOVER_NOTIFICATION, Initiating) => {
                let (a, tr) = (amf.unwrap(), ran.unwrap());
                let Some(u) = self.ues.get_mut(&a) else { return };
                match u.ho_target {
                    Some((tg, _)) if tg == gnb && u.state == AmfUeState::HandoverCommanded => {
                        u.ho_target = Some((tg, Some(tr)));
                        // Clause 8.4.3.2: the AMF releases the source gNB context.
                        let (src, sran) = (u.gnb, u.ran);
                        u.state = AmfUeState::HandoverCommanded;
                        self.pending.insert((src, PROC_UE_CONTEXT_RELEASE, a));
                        out.send(src, ue_context_release_command(a, Some(sran), cause_radio(radio::SUCCESSFUL_HANDOVER)));
                    }
                    _ => self.unexpected(gnb, &p, out),
                }
            }
            (PROC_HANDOVER_CANCEL, Initiating) => {
                let (a, rn) = (amf.unwrap(), ran.unwrap());
                let Some(u) = self.ues.get_mut(&a) else { return };
                if u.ho_target.is_none() {
                    return self.unexpected(gnb, &p, out);
                }
                u.state = AmfUeState::Connected;
                u.ho_target = None;
                self.pending.retain(|(_, pr, k)| !(*k == a && *pr == PROC_HANDOVER_RESOURCE_ALLOCATION));
                out.send(gnb, handover_cancel_ack(a, rn));
                out.ev(NgEvent::HandoverCancelled { amf: a, ran: rn });
            }
            (PROC_PATH_SWITCH_REQUEST, Initiating) => self.on_path_switch(gnb, &p, out),
            (PROC_UPLINK_RAN_STATUS_TRANSFER, Initiating) => self.on_ul_status(gnb, &p, out),
            (PROC_NG_RESET, Initiating) => {
                let mut ues = Vec::new();
                let mut ack = Vec::new();
                match p.get(ID_RESET_TYPE) {
                    Some(V::Choice(n, _)) if *n == "nG-Interface" => {
                        self.ues.retain(|_, u| u.gnb != gnb);
                        out.send(gnb, ng_reset_ack(None));
                        out.ev(NgEvent::NgResetReceived { all: true, ues });
                    }
                    Some(V::Choice(_, v)) => {
                        for item in v.items() {
                            let a = item.get("aMF-UE-NGAP-ID").and_then(V::int).map(|x| x as u64);
                            let rn = item.get("rAN-UE-NGAP-ID").and_then(V::int).map(|x| x as u32);
                            let victim = self
                                .ues
                                .values()
                                .find(|u| u.gnb == gnb && rn.map_or(true, |x| x == u.ran) && a.map_or(true, |x| x == u.amf))
                                .map(|u| u.amf);
                            if let Some(v) = victim {
                                self.ues.remove(&v);
                            }
                            ack.push(conn_item(a, rn));
                            ues.push((a, rn));
                        }
                        out.send(gnb, ng_reset_ack(Some(ack)));
                        out.ev(NgEvent::NgResetReceived { all: false, ues });
                    }
                    _ => {}
                }
            }
            (PROC_NG_RESET, Successful) => {
                if !self.pending.remove(&(gnb, PROC_NG_RESET, 0)) {
                    return self.unexpected(gnb, &p, out);
                }
                out.ev(NgEvent::NgResetDone);
            }
            (PROC_NG_REMOVAL, Initiating) => {
                // 8.7.9.2 / 8.7.9.3: answer, then remove the resources of the node (its association and its UEs), unless the
                // policy refuses
                if let Some(c) = self.refuse_ng_removal.clone() {
                    out.send(gnb, ng_removal_failure(c));
                    return;
                }
                out.send(gnb, ng_removal_response(&self.amf_name));
                self.gnbs.remove(&gnb);
                self.ues.retain(|_, u| u.gnb != gnb);
                self.pending.retain(|(g, _, _)| *g != gnb);
                out.ev(NgEvent::GnbRemoved { gnb });
            }
            (PROC_RAN_CONFIGURATION_UPDATE, Initiating) => {
                if let Some(tas) = p.get(ID_SUPPORTED_TA_LIST) {
                    let tacs: Vec<[u8; 3]> =
                        tas.items().iter().filter_map(|i| i.get("tAC").and_then(V::bytes)).map(|b| [b[0], b[1], b[2]]).collect();
                    if let Some(g) = self.gnbs.get_mut(&gnb) {
                        g.tacs = tacs;
                    }
                }
                if let Some(g) = self.gnbs.get_mut(&gnb) {
                    // 8.7.2.2: the Extended RAN Node Name, if present, is the name; the RAN Node Name is then ignored.
                    if let Some(n) = p.get(ID_EXTENDED_RAN_NODE_NAME).and_then(extended_name_text) {
                        g.name = Some(n);
                    } else if let Some(V::Str(s)) = p.get(ID_RAN_NODE_NAME) {
                        g.name = Some(s.clone());
                    }
                    // NG-RAN TNL Association to Remove List: drop the associations of that NG-RAN endpoint (and AMF
                    // endpoint when the TNL Association Transport Layer Address at AMF is given).
                    for it in p.get(ID_NGRAN_TNL_ASSOCIATION_TO_REMOVE_LIST).map(V::items).unwrap_or_default() {
                        let Some(ng) = it.get("tNLAssociationTransportLayerAddress").and_then(cp_tnl_addr) else { continue };
                        let at = it.get("tNLAssociationTransportLayerAddressAMF").and_then(cp_tnl_addr);
                        g.tnl.retain(|(n, a)| !(*n == ng && at.as_ref().is_none_or(|x| x == a)));
                    }
                }
                out.send(gnb, ran_configuration_update_ack());
                out.ev(NgEvent::ConfigUpdated);
            }
            (PROC_AMF_CONFIGURATION_UPDATE, Successful) => {
                if !self.pending.remove(&(gnb, PROC_AMF_CONFIGURATION_UPDATE, 0)) {
                    return self.unexpected(gnb, &p, out);
                }
                if let Some(g) = self.gnbs.get_mut(&gnb) {
                    g.amf_tnl_setup = p
                        .get(ID_AMF_TNL_ASSOCIATION_SETUP_LIST)
                        .map(V::items)
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|i| i.get("aMF-TNLAssociationAddress").and_then(cp_tnl_addr))
                        .collect();
                    g.amf_tnl_failed = p
                        .get(ID_AMF_TNL_ASSOCIATION_FAILED_TO_SETUP_LIST)
                        .map(V::items)
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|i| Some((i.get("tNLAssociationAddress").and_then(cp_tnl_addr)?, i.get("cause")?.clone())))
                        .collect();
                }
                out.ev(NgEvent::ConfigUpdated);
            }
            (PROC_AMF_CONFIGURATION_UPDATE, Unsuccessful) => {
                if !self.pending.remove(&(gnb, PROC_AMF_CONFIGURATION_UPDATE, 0)) {
                    return self.unexpected(gnb, &p, out);
                }
                out.ev(NgEvent::ConfigUpdateRefused { cause: cause_of(&p) });
            }
            (PROC_UE_RADIO_CAPABILITY_INFO_INDICATION, Initiating) => {
                let a = amf.unwrap();
                let cap = p.get(ID_UE_RADIO_CAPABILITY).and_then(V::bytes).unwrap_or_default().to_vec();
                let pg = p.get(ID_UE_RADIO_CAPABILITY_FOR_PAGING);
                let field = |n: &str| pg.and_then(|v| v.get(n)).and_then(V::bytes).map(<[u8]>::to_vec);
                let u = self.ues.get_mut(&a).unwrap();
                u.radio_capability = Some(cap);
                u.radio_capability_paging = (field("uERadioCapabilityForPagingOfNR"), field("uERadioCapabilityForPagingOfEUTRA"));
                u.radio_capability_eutra = p.get(ID_UE_RADIO_CAPABILITY_EUTRA_FORMAT).and_then(V::bytes).map(<[u8]>::to_vec);
                out.ev(NgEvent::RadioCapability { amf: a, ran: ran.unwrap() });
            }
            (PROC_UE_RADIO_CAPABILITY_CHECK, Successful) => {
                let a = amf.unwrap();
                if !self.take(gnb, PROC_UE_RADIO_CAPABILITY_CHECK, a) {
                    return self.unexpected(gnb, &p, out);
                }
                let ims = p.get(ID_IMS_VOICE_SUPPORT_INDICATOR).and_then(V::en) == Some(0);
                out.ev(NgEvent::RadioCapabilityChecked { amf: a, ran: ran.unwrap(), ims_voice: ims });
            }
            (PROC_UE_RADIO_CAPABILITY_ID_MAPPING, Initiating) => {
                let id = p.get(ID_UE_RADIO_CAPABILITY_ID).and_then(V::bytes).unwrap_or_default().to_vec();
                // The AMF resolves the id against its capability store; the
                // simulator's store maps an id to the capability of the UE
                // that registered it (TBD with WP-14 UE capability storage).
                let cap = self.ues.values().find_map(|u| u.radio_capability.clone()).unwrap_or_default();
                out.send(
                    gnb,
                    Pdu::new(&UE_RADIO_CAP_ID_MAPPING_RESPONSE)
                        .with(ID_UE_RADIO_CAPABILITY_ID, oct(&id))
                        .with(ID_UE_RADIO_CAPABILITY, oct(&cap)),
                );
            }
            (PROC_RRC_INACTIVE_TRANSITION_REPORT, Initiating) => {
                let a = amf.unwrap();
                let connected = p.get(ID_RRC_STATE).and_then(V::en) == Some(1);
                self.ues.get_mut(&a).unwrap().state = if connected { AmfUeState::Connected } else { AmfUeState::Inactive };
                out.ev(NgEvent::RrcState { amf: a, ran: ran.unwrap(), connected });
            }
            (PROC_UE_CONTEXT_SUSPEND, Initiating) => {
                let (a, rn) = (amf.unwrap(), ran.unwrap());
                let u = self.ues.get_mut(&a).unwrap();
                if matches!(u.state, AmfUeState::Connected | AmfUeState::Inactive) {
                    u.state = AmfUeState::Suspended;
                    out.send(gnb, ue_context_suspend_response(a, rn, None));
                    out.ev(NgEvent::UeSuspended { amf: a, ran: rn });
                } else {
                    out.send(gnb, ue_context_suspend_failure(a, rn, cause_radio(radio::INTERACTION_WITH_OTHER_PROCEDURE)));
                }
            }
            (PROC_UE_CONTEXT_RESUME, Initiating) => {
                let (a, rn) = (amf.unwrap(), ran.unwrap());
                let u = self.ues.get_mut(&a).unwrap();
                if u.state == AmfUeState::Suspended {
                    u.state = AmfUeState::Connected;
                    let requested = list_ids(p.get(ID_PDU_SESSION_RESOURCE_RESUME_LIST_RES_REQ));
                    let sessions: Vec<u8> = requested.iter().copied().filter(|s| u.info.sessions.contains_key(s)).collect();
                    let sec = security_context(u.info.ncc, u.info.nh);
                    out.send(gnb, ue_context_resume_response(a, rn, &sessions, Some(sec)));
                    out.ev(NgEvent::UeResumed { amf: a, ran: rn, sessions });
                } else {
                    out.send(gnb, ue_context_resume_failure(a, rn, cause_radio(radio::INTERACTION_WITH_OTHER_PROCEDURE)));
                    out.ev(NgEvent::UeResumeFailed { amf: a, ran: rn, cause: cause_radio(radio::INTERACTION_WITH_OTHER_PROCEDURE) });
                }
            }
            (PROC_NAS_NON_DELIVERY_INDICATION, Initiating) => {
                out.ev(NgEvent::NasNonDelivery { amf: amf.unwrap(), ran: ran.unwrap() });
            }
            (PROC_ERROR_INDICATION, Initiating) => {
                if let Some(a) = amf {
                    self.pending.retain(|(g, _, k)| !(*g == gnb && *k == a));
                }
                out.ev(NgEvent::ErrorIndicationReceived {
                    amf,
                    ran,
                    cause: p.get(ID_CAUSE).cloned(),
                    diag: p.get(ID_CRITICALITY_DIAGNOSTICS).and_then(CritDiag::from_v),
                });
            }
            _ => self.unexpected(gnb, &p, out),
        }
    }

    fn on_handover_required(&mut self, gnb: GnbId, p: &Pdu, out: &mut AmfOut) {
        let (a, rn) = (p.amf_ue_id().unwrap(), p.ran_ue_id().unwrap());
        let fail = |out: &mut AmfOut, c: V| out.send(gnb, handover_preparation_failure(a, rn, c));
        let u = self.ues.get(&a).unwrap();
        if u.state != AmfUeState::Connected {
            return fail(out, cause_radio(radio::INTERACTION_WITH_OTHER_PROCEDURE));
        }
        let target_gnb_id = p
            .get(ID_TARGET_ID)
            .and_then(|c| if let V::Choice(_, v) = c { v.get("globalRANNodeID") } else { None })
            .and_then(|c| if let V::Choice(_, v) = c { v.get("gNB-ID") } else { None })
            .and_then(|c| if let V::Choice(_, v) = c { Some(&**v) } else { None })
            .and_then(|b| if let V::Bits(bytes, n) = b { Some((bytes.clone(), *n)) } else { None });
        let Some((bytes, nbits)) = target_gnb_id else {
            return fail(out, cause_radio(radio::UNKNOWN_TARGET_ID));
        };
        let mut gid = 0u64;
        for k in 0..nbits as usize {
            gid = (gid << 1) | u64::from((bytes[k / 8] >> (7 - k % 8)) & 1);
        }
        let Some((&tg, _)) = self.gnbs.iter().find(|(_, g)| u64::from(g.gnb_id) == gid) else {
            return fail(out, cause_radio(radio::UNKNOWN_TARGET_ID));
        };
        if tg == gnb {
            return fail(out, cause_radio(radio::HO_TARGET_NOT_ALLOWED));
        }
        let container = p.get(ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER).and_then(V::bytes).unwrap_or_default().to_vec();
        let wanted = list_ids(p.get(ID_PDU_SESSION_RESOURCE_LIST_HO_RQD));
        let sessions: Vec<(u8, V, Vec<u8>)> = wanted
            .iter()
            .filter_map(|s| u.info.sessions.get(s).map(|i| (*s, snssai(i.snssai.0, i.snssai.1), i.setup_transfer.clone())))
            .collect();
        let allowed: Vec<V> = u.info.allowed.iter().map(|(sst, sd)| snssai(*sst, *sd)).collect();
        let (g, s) = (u.info.guami, u.info.sec_cap);
        let req = handover_request(
            a,
            cause_of(p),
            u.info.ambr,
            sec_cap(s[0], s[1], s[2], s[3]),
            security_context(u.info.ncc, u.info.nh),
            &sessions,
            &allowed,
            &container,
            guami(g.0, g.1, g.2, g.3),
        );
        let req = handover_request_optional(req, &u.info.ho_optional);
        let u = self.ues.get_mut(&a).unwrap();
        u.state = AmfUeState::HandoverResourceAllocation;
        u.ho_target = Some((tg, None));
        self.pending.insert((tg, PROC_HANDOVER_RESOURCE_ALLOCATION, a));
        out.send(tg, req);
        let _ = rn;
    }

    fn on_handover_ack(&mut self, gnb: GnbId, p: &Pdu, out: &mut AmfOut) {
        let (a, tr) = (p.amf_ue_id().unwrap(), p.ran_ue_id().unwrap());
        if !self.take(gnb, PROC_HANDOVER_RESOURCE_ALLOCATION, a) {
            return self.unexpected(gnb, p, out);
        }
        let Some(u) = self.ues.get_mut(&a) else { return };
        if u.state != AmfUeState::HandoverResourceAllocation {
            return self.unexpected(gnb, p, out);
        }
        u.ho_target = Some((gnb, Some(tr)));
        u.state = AmfUeState::HandoverCommanded;
        let (src, sran) = (u.gnb, u.ran);
        let container = p.get(ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER).and_then(V::bytes).unwrap_or_default().to_vec();
        // The SMF's part (TS 23.502 4.9.1.3.2, direct forwarding): each Handover Command Transfer carries the target's forwarding
        // tunnels and the QoS flows it accepted for forwarding, from the Handover Request Acknowledge Transfer.
        let forwarded: Vec<(u8, Vec<u8>)> = p
            .get(ID_PDU_SESSION_RESOURCE_ADMITTED_LIST)
            .map(V::items)
            .unwrap_or_default()
            .iter()
            .filter_map(|it| {
                let s = it.get("pDUSessionID").and_then(V::int)? as u8;
                let ack = it.get("handoverRequestAcknowledgeTransfer").and_then(V::bytes).and_then(parse_tr_handover_ack);
                let cmd = ack.map_or_else(HoCommandTransfer::default, |t| HoCommandTransfer {
                    dl_forwarding: t.dl_forwarding,
                    flows: t.flows.iter().filter(|(_, acc)| *acc).map(|(q, _)| *q).collect(),
                    drb_forwarding: t.drb_forwarding,
                });
                Some((s, tr_handover_command(&cmd)))
            })
            .collect();
        // 8.4.1.2: "If there are any PDU sessions that could not be admitted in the target, they shall be indicated in the PDU
        // Session Resource to Release List IE" (Handover Preparation Unsuccessful Transfer with the target's cause, built by the
        // SMF from the Handover Resource Allocation Unsuccessful Transfer).
        let to_release: Vec<V> = p
            .get(ID_PDU_SESSION_RESOURCE_FAILED_TO_SETUP_LIST_HO_ACK)
            .map(V::items)
            .unwrap_or_default()
            .iter()
            .filter_map(|it| {
                let s = it.get("pDUSessionID").and_then(V::int)? as u8;
                let cause = it
                    .get("handoverResourceAllocationUnsuccessfulTransfer")
                    .and_then(V::bytes)
                    .and_then(|b| decode_standalone(&TR_MOD_UNSUCC, b).ok())
                    .and_then(|v| v.get("cause").cloned())
                    .unwrap_or_else(|| cause_radio(radio::UNSPECIFIED));
                Some(pdu_item(s, "handoverPreparationUnsuccessfulTransfer", &tr_cause(cause)))
            })
            .collect();
        let cmd = handover_command_transfers(a, sran, &container, &forwarded);
        let cmd = if to_release.is_empty() { cmd } else { cmd.with(ID_PDU_SESSION_RESOURCE_TO_RELEASE_LIST_HO_CMD, V::List(to_release)).ordered() };
        out.send(src, cmd);
        out.ev(NgEvent::HandoverAdmitted { amf: a, target_gnb: gnb, target_ran: tr });
    }

    fn on_ul_status(&mut self, gnb: GnbId, p: &Pdu, out: &mut AmfOut) {
        let (a, rn) = (p.amf_ue_id().unwrap(), p.ran_ue_id().unwrap());
        let u = self.ues.get(&a).unwrap();
        let Some((tg, Some(tr))) = u.ho_target.filter(|_| u.state == AmfUeState::HandoverCommanded && u.gnb == gnb) else {
            return self.unexpected(gnb, p, out);
        };
        let c = p.get(ID_RAN_STATUS_TRANSFER_TRANSPARENT_CONTAINER).cloned().unwrap();
        let n = c.get("dRBsSubjectToStatusTransferList").map_or(0, |l| l.items().len());
        let fwd = Pdu::new(&DL_RAN_STATUS_TRANSFER)
            .with(ID_AMF_UE_NGAP_ID, amf_ue(a))
            .with(ID_RAN_UE_NGAP_ID, ran_ue(tr))
            .with(ID_RAN_STATUS_TRANSFER_TRANSPARENT_CONTAINER, c);
        out.send(tg, fwd);
        out.ev(NgEvent::RanStatus { amf: a, ran: rn, drbs: n });
    }

    fn on_path_switch(&mut self, gnb: GnbId, p: &Pdu, out: &mut AmfOut) {
        let new_ran = p.ran_ue_id().unwrap();
        let src_amf = p.get(ID_SOURCE_AMF_UE_NGAP_ID).and_then(V::int).unwrap() as u64;
        let requested = p
            .get(ID_PDU_SESSION_RESOURCE_TO_BE_SWITCHED_DL_LIST)
            .map(V::items)
            .unwrap_or_default()
            .iter()
            .filter_map(|i| i.get("pDUSessionID").and_then(V::int))
            .map(|x| x as u8)
            .collect::<Vec<_>>();
        let Some(u) = self.ues.get_mut(&src_amf).filter(|u| u.state == AmfUeState::Connected || u.state == AmfUeState::Inactive) else {
            // Unknown UE: refuse with every requested session released.
            let rel: Vec<(u8, Vec<u8>)> = requested.iter().map(|s| (*s, tr_cause(cause_radio(radio::UNKNOWN_LOCAL_UE_NGAP_ID)))).collect();
            let rel = if rel.is_empty() { vec![(0, tr_cause(cause_radio(radio::UNKNOWN_LOCAL_UE_NGAP_ID)))] } else { rel };
            out.send(gnb, path_switch_request_failure(src_amf, new_ran, &rel));
            out.ev(NgEvent::PathSwitchFailed { amf: src_amf, ran: new_ran });
            return;
        };
        let (switched, released): (Vec<&u8>, Vec<&u8>) = requested.iter().partition(|s| u.info.sessions.contains_key(s));
        if switched.is_empty() {
            let rel: Vec<(u8, Vec<u8>)> = requested.iter().map(|s| (*s, tr_cause(cause_radio(radio::UNKNOWN_PDU_SESSION_ID)))).collect();
            out.send(gnb, path_switch_request_failure(src_amf, new_ran, &rel));
            out.ev(NgEvent::PathSwitchFailed { amf: src_amf, ran: new_ran });
            return;
        }
        // Clause 8.4.4.2: the UE context moves to the new association. TS 33.501 V19.6.0 6.9.2.3.2: the AMF increases its NCC
        // by one and computes a fresh NH from K_AMF and the previous NH (Annex A.10, SYNC-input); without K_AMF the model only
        // advances the chain count.
        u.info.ncc = (u.info.ncc + 1) % 8;
        if let Some(k) = u.info.k_amf {
            u.info.nh = crate::kdf5g::nh(&k, &u.info.nh);
        }
        u.gnb = gnb;
        u.ran = new_ran;
        let sec = security_context(u.info.ncc, u.info.nh);
        let allowed: Vec<V> = u.info.allowed.iter().map(|(a, b)| snssai(*a, *b)).collect();
        // TS 33.501 6.6.1 (SMF side, here in the AMF model): the UE's UP security policy reported by the target node is
        // compared with the stored one; on a mismatch the stored policy goes back in the Acknowledge Transfer.
        let reported: BTreeMap<u8, (u16, u16)> = p
            .get(ID_PDU_SESSION_RESOURCE_TO_BE_SWITCHED_DL_LIST)
            .map(V::items)
            .unwrap_or_default()
            .iter()
            .filter_map(|it| {
                let psi = it.get("pDUSessionID").and_then(V::int)? as u8;
                let tr = decode_standalone(&TR_PS_REQ, it.get("pathSwitchRequestTransfer").and_then(V::bytes)?).ok()?;
                let si = tr.get("userPlaneSecurityInformation")?.get("securityIndication")?.clone();
                Some((psi, (si.get("integrityProtectionIndication")?.en()?, si.get("confidentialityProtectionIndication")?.en()?)))
            })
            .collect();
        let sw: Vec<(u8, Vec<u8>)> = switched
            .iter()
            .map(|s| {
                let stored = u.info.sessions.get(s).and_then(|x| x.up_policy);
                let fix = match (stored, reported.get(s)) {
                    (Some(st), Some(rep)) if st != *rep => Some(st),
                    _ => None,
                };
                (**s, tr_path_switch_ack_sec(None, fix))
            })
            .collect();
        let mut ack = path_switch_request_ack(src_amf, new_ran, sec, &sw, &allowed);
        if !released.is_empty() {
            ack = ack.with(
                ID_PDU_SESSION_RESOURCE_RELEASED_LIST_PS_ACK,
                V::List(
                    released
                        .iter()
                        .map(|s| pdu_item(**s, "pathSwitchRequestUnsuccessfulTransfer", &tr_cause(cause_radio(radio::UNKNOWN_PDU_SESSION_ID))))
                        .collect(),
                ),
            );
        }
        out.send(gnb, ack);
        out.ev(NgEvent::PathSwitched { amf: src_amf, ran: new_ran, gnb });
    }

    // ---- AMF-initiated procedures ---------------------------------------

    fn ue(&self, amf: u64) -> Result<&AmfUe, NgError> {
        self.ues.get(&amf).ok_or(NgError::NoSuchUe(amf))
    }

    fn put(&self, gnb: GnbId, p: Pdu) -> Result<(GnbId, Vec<u8>), NgError> {
        Ok((gnb, encode(&p)?))
    }

    pub fn ue_context_release(&mut self, amf: u64, cause: V) -> Result<(GnbId, Vec<u8>), NgError> {
        let u = self.ue(amf)?;
        let (g, rn) = (u.gnb, u.ran);
        self.ues.get_mut(&amf).unwrap().state = AmfUeState::ReleasePending;
        self.pending.insert((g, PROC_UE_CONTEXT_RELEASE, amf));
        self.put(g, ue_context_release_command(amf, Some(rn), cause))
    }

    pub fn ue_context_modification(&mut self, amf: u64, key: Option<[u8; 32]>, new_amf: Option<u64>, report: bool) -> Result<(GnbId, Vec<u8>), NgError> {
        let u = self.ue(amf)?;
        let (g, rn) = (u.gnb, u.ran);
        self.pending.insert((g, PROC_UE_CONTEXT_MODIFICATION, amf));
        let mut p = ue_context_modification_request(amf, rn)
            .with_opt(ID_SECURITY_KEY, key.map(|k| V::Bits(k.to_vec(), 256)))
            .with_opt(ID_NEW_AMF_UE_NGAP_ID, new_amf.map(amf_ue));
        if report {
            p = p.with(ID_RRC_INACTIVE_TRANSITION_REPORT_REQUEST, V::Enum(0));
        }
        if let Some(n) = new_amf {
            // The AMF context is re-keyed once the gNB acknowledges; keep the
            // old key until then (clause 8.3.4.2 note).
            let _ = n;
        }
        self.put(g, p)
    }

    pub fn pdu_session_modify(&mut self, amf: u64, items: Vec<(u8, Option<Vec<u8>>, Vec<u8>)>) -> Result<(GnbId, Vec<u8>), NgError> {
        let u = self.ue(amf)?;
        let (g, rn) = (u.gnb, u.ran);
        self.pending.insert((g, PROC_PDU_SESSION_RESOURCE_MODIFY, amf));
        self.put(g, pdu_session_resource_modify_request(amf, rn, items))
    }

    pub fn pdu_session_release(&mut self, amf: u64, nas: Option<&[u8]>, sessions: &[(u8, V)]) -> Result<(GnbId, Vec<u8>), NgError> {
        let u = self.ue(amf)?;
        let (g, rn) = (u.gnb, u.ran);
        self.pending.insert((g, PROC_PDU_SESSION_RESOURCE_RELEASE, amf));
        self.put(g, pdu_session_resource_release_command(amf, rn, nas, sessions))
    }

    /// Page a UE in every TA of `tais` (clause 8.5.1): one Paging per gNB
    /// that serves at least one of the TAIs.
    pub fn paging(&self, tmsi: u32, plmn: [u8; 3], tacs: &[[u8; 3]]) -> Result<Vec<(GnbId, Vec<u8>)>, NgError> {
        let mut out = Vec::new();
        for (g, a) in &self.gnbs {
            let mine: Vec<([u8; 3], [u8; 3])> = tacs.iter().filter(|t| a.tacs.contains(t)).map(|t| (plmn, *t)).collect();
            if !mine.is_empty() {
                let p = paging(five_g_s_tmsi(self.amf_set_id, 0, tmsi), mine, Some(2), None, None);
                out.push(self.put(*g, p)?);
            }
        }
        Ok(out)
    }

    pub fn ng_reset(&mut self, gnb: GnbId, cause: V, ues: Option<Vec<(Option<u64>, Option<u32>)>>) -> Result<(GnbId, Vec<u8>), NgError> {
        if !self.gnbs.contains_key(&gnb) {
            return Err(NgError::NoSuchGnb(gnb));
        }
        self.pending.insert((gnb, PROC_NG_RESET, 0));
        match ues {
            None => {
                self.ues.retain(|_, u| u.gnb != gnb);
                self.put(gnb, ng_reset_all(cause))
            }
            Some(list) => {
                for (a, rn) in &list {
                    let victim = self.ues.values().find(|u| u.gnb == gnb && rn.map_or(true, |x| x == u.ran) && a.map_or(true, |x| x == u.amf)).map(|u| u.amf);
                    if let Some(v) = victim {
                        self.ues.remove(&v);
                    }
                }
                self.put(gnb, ng_reset_part(cause, list.into_iter().map(|(a, rn)| conn_item(a, rn)).collect()))
            }
        }
    }

    pub fn overload_start(&mut self, gnb: GnbId, action: Option<u16>, reduction: Option<u8>) -> Result<(GnbId, Vec<u8>), NgError> {
        self.gnbs.get_mut(&gnb).ok_or(NgError::NoSuchGnb(gnb))?.overloaded = true;
        self.put(gnb, overload_start(action, reduction))
    }

    /// Overload Start with an Overload Start NSSAI List (`items` from [`overload_start_nssai_item`]), 8.7.7.2.
    pub fn overload_start_nssai(&mut self, gnb: GnbId, action: Option<u16>, reduction: Option<u8>, items: Vec<V>) -> Result<(GnbId, Vec<u8>), NgError> {
        self.gnbs.get_mut(&gnb).ok_or(NgError::NoSuchGnb(gnb))?.overloaded = true;
        self.put(gnb, overload_start(action, reduction).with(ID_OVERLOAD_START_NSSAI_LIST, V::List(items)))
    }

    /// AMF Status Indication (8.7.6): tells `gnb` that these GUAMIs become unavailable at this AMF.
    pub fn amf_status_indication(&mut self, gnb: GnbId, items: &[UnavailableGuami]) -> Result<(GnbId, Vec<u8>), NgError> {
        if !self.gnbs.contains_key(&gnb) {
            return Err(NgError::NoSuchGnb(gnb));
        }
        self.put(gnb, amf_status_indication(items))
    }

    pub fn overload_stop(&mut self, gnb: GnbId) -> Result<(GnbId, Vec<u8>), NgError> {
        self.gnbs.get_mut(&gnb).ok_or(NgError::NoSuchGnb(gnb))?.overloaded = false;
        self.put(gnb, overload_stop())
    }

    pub fn amf_configuration_update(&mut self, gnb: GnbId, name: Option<&str>, capacity: Option<u8>) -> Result<(GnbId, Vec<u8>), NgError> {
        if !self.gnbs.contains_key(&gnb) {
            return Err(NgError::NoSuchGnb(gnb));
        }
        self.pending.insert((gnb, PROC_AMF_CONFIGURATION_UPDATE, 0));
        self.put(gnb, amf_configuration_update(name, None, capacity, None))
    }

    /// AMF Configuration Update with the AMF TNL association lists (8.7.3.2) and the Extended AMF Name: `add` = (AMF endpoint,
    /// usage, weight factor), `remove` = AMF endpoints, `update` = (AMF endpoint, usage, weight factor).
    pub fn amf_configuration_update_tnl(
        &mut self,
        gnb: GnbId,
        ext_name: Option<V>,
        add: &[(Vec<u8>, Option<u16>, u8)],
        remove: &[Vec<u8>],
        update: &[(Vec<u8>, Option<u16>, Option<u8>)],
    ) -> Result<(GnbId, Vec<u8>), NgError> {
        if !self.gnbs.contains_key(&gnb) {
            return Err(NgError::NoSuchGnb(gnb));
        }
        self.pending.insert((gnb, PROC_AMF_CONFIGURATION_UPDATE, 0));
        let item = |a: &[u8], u: Option<u16>, w: Option<u8>| {
            let mut f = vec![("aMF-TNLAssociationAddress", cp_tnl(a))];
            if let Some(u) = u {
                f.push(("tNLAssociationUsage", V::Enum(u)));
            }
            if let Some(w) = w {
                f.push(("tNLAddressWeightFactor", i(u64::from(w))));
            }
            V::seq(f)
        };
        let mut p = amf_configuration_update(None, None, None, None);
        if !add.is_empty() {
            p = p.with(ID_AMF_TNL_ASSOCIATION_TO_ADD_LIST, V::List(add.iter().map(|(a, u, w)| item(a, *u, Some(*w))).collect()));
        }
        if !remove.is_empty() {
            p = p.with(ID_AMF_TNL_ASSOCIATION_TO_REMOVE_LIST, V::List(remove.iter().map(|a| item(a, None, None)).collect()));
        }
        if !update.is_empty() {
            p = p.with(ID_AMF_TNL_ASSOCIATION_TO_UPDATE_LIST, V::List(update.iter().map(|(a, u, w)| item(a, *u, *w)).collect()));
        }
        self.put(gnb, p.with_opt(ID_EXTENDED_AMF_NAME, ext_name))
    }

    /// UE Context Modification Request with the Core Network Assistance Information for RRC INACTIVE (`cn_assist`, the APER
    /// value from [`cn_assist_inactive`]) and/or the Emergency Fallback Indicator (`fallback`: Some(target CN)), 8.3.4.2.
    pub fn ue_context_modification_assist(&mut self, amf: u64, cn_assist: Option<&[u8]>, fallback: Option<Option<u16>>) -> Result<(GnbId, Vec<u8>), NgError> {
        let u = self.ue(amf)?;
        let (g, rn) = (u.gnb, u.ran);
        let cn = match cn_assist {
            Some(b) => Some(decode_standalone(&CN_ASSIST_INACTIVE, b)?),
            None => None,
        };
        self.pending.insert((g, PROC_UE_CONTEXT_MODIFICATION, amf));
        let p = ue_context_modification_request(amf, rn)
            .with_opt(ID_CORE_NETWORK_ASSISTANCE_INFORMATION_FOR_INACTIVE, cn)
            .with_opt(ID_EMERGENCY_FALLBACK_INDICATOR, fallback.map(emergency_fallback));
        self.put(g, p)
    }

    pub fn ue_radio_capability_check(&mut self, amf: u64) -> Result<(GnbId, Vec<u8>), NgError> {
        let u = self.ue(amf)?;
        let (g, rn) = (u.gnb, u.ran);
        self.pending.insert((g, PROC_UE_RADIO_CAPABILITY_CHECK, amf));
        self.put(g, ue_radio_capability_check_request(amf, rn, None))
    }

    pub fn reroute_nas(&self, gnb: GnbId, ran: u32, amf: Option<u64>, inner: &[u8], set: u16) -> Result<(GnbId, Vec<u8>), NgError> {
        self.put(gnb, reroute_nas_request(ran, amf, inner, set))
    }

    pub fn downlink_nas(&self, amf: u64, nas: &[u8]) -> Result<(GnbId, Vec<u8>), NgError> {
        let u = self.ue(amf)?;
        let p = Pdu::new(&DL_NAS_TRANSPORT)
            .with(ID_AMF_UE_NGAP_ID, amf_ue(amf))
            .with(ID_RAN_UE_NGAP_ID, ran_ue(u.ran))
            .with(ID_NAS_PDU, oct(nas));
        self.put(u.gnb, p)
    }

    pub fn ue_state(&self, amf: u64) -> Option<AmfUeState> {
        self.ues.get(&amf).map(|u| u.state)
    }

    pub fn find_by_ran(&self, gnb: GnbId, ran: u32) -> Option<u64> {
        self.by_ran(gnb, ran).map(|u| u.amf)
    }
}

// Procedure code alias missing from the generated table name.
const PROC_UL_NAS: u8 = PROC_UPLINK_NAS_TRANSPORT;

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
