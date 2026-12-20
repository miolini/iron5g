//! AMF 5GMM state machine (TS 24.501 clause 5, timers of table 10.2.2) and its SBI/SMF consumer plumbing.
//!
//! One [`AmfMm`] serves all UE connections of an AMF, keyed by the RAN-side connection key (RAN UE NGAP ID). The
//! AMF is an SBI consumer of AUSF/UDM through [`AuthBackend`] and of the SMF through [`SmfBackend`]; both are
//! passed per call so the caller owns them (in-process adapters or the HTTP/2 clients of `sw-fabric`).
//!
//! Procedures: registration (initial, mobility, periodic) incl. identification, 5G-AKA, NAS security mode control
//! with algorithm selection and the bidding-down replay, GUTI allocation; de-registration (both directions);
//! service request; generic UE configuration update / GUTI reallocation; notification; 5GMM status; and the
//! retransmission of every network-initiated message on its table-10.2.2 timer (fifth expiry aborts).

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;

use super::auth::*;
use super::sec::Sec5g;
use super::sm::{NetModify, SmEvent, SmTx, SmfBackend, SmfSm, SmfTx};
use super::*;
use crate::nas_ie::{Snssai, *};
use crate::nas_mm::*;
use crate::nas_security::{select_algorithms as nas_algs_select, DIR_UPLINK};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum AmfState {
    Deregistered,
    CommonProcedureInitiated,
    Registered,
    DeregisteredInitiated,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct AmfCfg {
    /// PLMN of the AMF in the 3-octet NAS encoding.
    pub plmn: [u8; 3],
    pub amf_region: u8,
    pub amf_set: u16,
    pub amf_pointer: u8,
    pub tac: u32,
    pub snn: String,
    /// Priority order of 5G-EA / 5G-IA algorithms (TS 33.501 6.7.1.1).
    pub enc_priority: Vec<u8>,
    pub int_priority: Vec<u8>,
    /// T3512 value IE (GPRS timer 3 code, TS 24.008 10.5.7.4a). The UE default of 54 min is not representable
    /// (unit 10 min x5 = 50 min is the nearest); the default here is 50 min.
    pub t3512_code: u8,
    /// Allowed NSSAI as (SST, SD or 0xffff_ffff).
    pub allowed_nssai: Vec<(u8, u32)>,
    /// Allocate a fresh 5G-GUTI in every registration accept (TS 33.501 6.12.3).
    pub realloc_guti: bool,
    pub request_imeisv: bool,
    /// Fault injection for the bidding-down tests: replay these octets instead of the UE's security capabilities
    /// in the Security Mode Command (a real AMF never sets this).
    pub fault_replay_caps: Option<Vec<u8>>,
    /// 5GS network feature support of every REGISTRATION ACCEPT (TS 24.501 V19.8.0 5.5.1.2.4 / 5.5.1.3.4, 9.11.3.5).
    pub network_features: crate::nas_ie::NetworkFeatureSupport,
}

impl AmfCfg {
    pub fn new(plmn: [u8; 3], snn: &str) -> AmfCfg {
        AmfCfg {
            plmn,
            amf_region: 2,
            amf_set: 1,
            amf_pointer: 0,
            tac: 1,
            snn: snn.into(),
            enc_priority: vec![2, 1, 3, 0],
            int_priority: vec![2, 1, 3],
            t3512_code: 0x05,
            allowed_nssai: vec![(1, 0xffff_ffff)],
            realloc_guti: true,
            request_imeisv: false,
            fault_replay_caps: None,
            // DESIGN (lab core): IMS voice over PS sessions over 3GPP and non-3GPP access (the IMS core serves voice / push to
            // talk over NR and over the N3IWF, docs/ims-voice.md, docs/n3iwf.md); no emergency services (EMC / EMF 0)
            network_features: crate::nas_ie::NetworkFeatureSupport { ims_vops_3gpp: true, ims_vops_n3gpp: true, ..Default::default() },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
enum SlotKind {
    Auth,
    Identity,
    Smc,
    RegAccept,
    Dereg,
    ConfigUpdate,
    Notification,
}

impl SlotKind {
    /// Timer name and duration for the UE's NAS timer set (table 10.2.2; satellite values per TS 24.501 4.23.3).
    fn timer(self, set: &super::ntn::NasTimerSet) -> (&'static str, u64) {
        match self {
            SlotKind::Auth | SlotKind::Smc => ("T3560", set.t3560),
            SlotKind::Identity => ("T3570", set.t3570),
            SlotKind::RegAccept => ("T3550", set.t3550),
            SlotKind::Dereg => ("T3522", set.t3522),
            SlotKind::ConfigUpdate => ("T3555", set.t3555),
            SlotKind::Notification => ("T3565", set.t3565),
        }
    }
}

/// A network-initiated message awaiting its response, retransmitted on timer expiry.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Slot {
    kind: SlotKind,
    timer: Timer,
    /// Duration calculated at the start of the procedure and kept until it completes, restarts or aborts (4.23.3).
    dur: u64,
    plain: Vec<u8>,
    /// 0 plain, 1 integrity+ciphered with the current context, 2 SMC with the pending (new) context.
    mode: u8,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct AmfUe {
    /// NAS timer set for this UE's access (table 10.2.2; terrestrial unless the lower layers indicated satellite access).
    timers: super::ntn::NasTimerSet,
    state: AmfState,
    supi: Option<String>,
    guti: Option<Guti5g>,
    old_guti: Option<Guti5g>,
    sec: Option<Sec5g>,
    pending_sec: Option<Sec5g>,
    ngksi_next: u8,
    ue_caps_ie: Vec<u8>,
    /// Negotiated DRX value (TS 24.501 V19.8.0 9.11.3.2A, 1..4 = T 32 / 64 / 128 / 256 frames), the UE specific DRX of paging.
    drx: Option<u8>,
    /// A UE Configuration Update with "registration requested" and no other parameter than the slicing indication is in
    /// flight: its completion releases the N1 NAS signalling connection (5.4.4.2).
    release_after_ucu: bool,
    reg_type: RegType,
    /// Cleartext key (type, ngKSI, identity, capabilities) of the registration in progress, for collision checks.
    reg_key: Vec<u8>,
    /// Full plain REGISTRATION REQUEST of the procedure in progress (merged with the container).
    reg_req: Vec<u8>,
    reg_in_progress: bool,
    attempt: Option<SeafAttempt>,
    /// EAP-Success of a completed EAP-AKA' authentication, carried in the SECURITY MODE COMMAND (TS 24.501 5.4.2.2).
    eap_success: Option<Vec<u8>>,
    /// An SBI request to the AUSF is in flight (fabric core): the procedure continues in `auth_resume`.
    pending_auth: Option<PendingAuth>,
    resync_tries: u8,
    /// True when the initial message identified the UE by 5G-GUTI (affects authentication failure handling).
    used_guti: bool,
    id_str: String,
    slots: Vec<Slot>,
    kgnb_count: u32,
    registered_once: bool,
}

impl AmfUe {
    fn new() -> AmfUe {
        AmfUe {
            timers: super::ntn::NasTimerSet::TERRESTRIAL,
            state: AmfState::Deregistered,
            supi: None,
            guti: None,
            old_guti: None,
            sec: None,
            pending_sec: None,
            ngksi_next: 0,
            ue_caps_ie: Vec::new(),
            drx: None,
            release_after_ucu: false,
            reg_type: RegType::Initial,
            reg_key: Vec::new(),
            reg_req: Vec::new(),
            reg_in_progress: false,
            attempt: None,
            eap_success: None,
            pending_auth: None,
            resync_tries: 0,
            used_guti: false,
            id_str: String::new(),
            slots: Vec::new(),
            kgnb_count: 0,
            registered_once: false,
        }
    }
}

/// What the AMF waits for from the AUSF while a request is in flight.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
enum PendingAuth {
    /// Nausf_UEAuthentication_Authenticate (the challenge); `ngksi` was chosen already.
    Start { ngksi: u8, resynced: bool },
    /// 5G-AKA confirmation of the RES* already checked against HXRES*.
    Confirm,
    /// EAP-AKA': the UE's EAP-Response is at the AUSF (eap-session).
    Eap,
}

/// The late answer of the AUSF (see [`AuthError::Pending`]).
#[derive(Debug, Clone)]
pub enum AuthResume {
    Challenge(Result<AuthChallenge, AuthError>),
    Confirm(Result<Option<AuthSuccess>, AuthError>),
    /// Answer to `AuthBackend::start_any` (5G-AKA or EAP-AKA').
    Started(Result<Challenge, AuthError>),
    /// Answer to `AuthBackend::eap_round`.
    Eap(Result<EapStep, AuthError>),
}

/// A UE context that survives the release of the N1 connection (5GMM-IDLE), found again by 5G-TMSI.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Idle {
    ue: AmfUe,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownKind {
    Nas,
    /// DL NAS TRANSPORT carrying the 5GSM message `msg_type` of PDU session `pdu_session_id`.
    Sm { pdu_session_id: u8, msg_type: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Down {
    pub conn: u32,
    pub pdu: Vec<u8>,
    pub kind: DownKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AmfEvent {
    /// Authentication of `supi` succeeded.
    Authenticated { conn: u32, supi: String },
    RegistrationComplete { conn: u32 },
    /// Registration Accept sent; (T3550 running).
    RegistrationAccepted { conn: u32 },
    RegistrationRejected { conn: u32, cause: u8 },
    /// AUSF/UDM does not know the subscriber (the UE got a Registration Reject).
    UnknownSubscriber { conn: u32, id: String },
    /// Authentication failed (RES* mismatch / MAC failure with SUCI): Authentication Reject sent.
    AuthenticationRejected { conn: u32 },
    Deregistered { conn: u32 },
    ServiceAccepted { conn: u32 },
    ServiceRejected { conn: u32, cause: u8 },
    /// A procedure was aborted on its fifth timer expiry: release the N1 connection.
    ReleaseConnection { conn: u32 },
    Guti { conn: u32 },
    Sm { conn: u32, event: SmEvent },
}

#[derive(Debug, Default)]
pub struct AmfOut {
    pub down: Vec<Down>,
    pub events: Vec<AmfEvent>,
}

/// A request the AMF parks a procedure on when it runs in a service-based core (`AmfMm::set_sbi`): the owner
/// performs the SBI exchange and resumes with [`AmfMm::slices_resume`] / [`AmfMm::sm_downlink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SbiCall {
    /// Nnssf_NSSelection_Get for registration (TS 23.502 4.2.2.2.2 step 14 / 4.2.2.2.3, TS 29.531 5.2.2.2.2) with the
    /// Requested NSSAI of the (full) REGISTRATION REQUEST (TS 24.501 5.5.1.2.2, IE 9.11.3.37). The Registration Accept
    /// waits for the answer.
    SelectSlices { conn: u32, supi: String, requested: Vec<Snssai> },
    /// UL NAS TRANSPORT carrying N1 SM information (TS 24.501 5.4.5.2.2): the 5GSM message is forwarded untouched to the
    /// SMF (Nsmf_PDUSession, TS 29.502) instead of the in-process 5GSM entity.
    SmUplink { conn: u32, supi: String, psi: u8, request_type: Option<u8>, snssai: Option<Snssai>, dnn: Option<String>, payload: Vec<u8> },
    /// Registration with "SMS requested" accepted with "SMS allowed": Nsmsf_SMService_Activate (TS 23.502 4.13.3.1,
    /// TS 29.540 5.2.2.2: `PUT .../ue-contexts/{supi}`).
    SmsActivate { conn: u32, supi: String },
    /// UL NAS TRANSPORT with payload container type SMS (TS 24.501 5.4.5.2.2 / Table 9.11.3.40.1): the CP-PDU goes to the
    /// SMSF with Nsmsf_SMService_UplinkSMS (TS 23.502 4.13.3.3, TS 29.540 5.2.2.4: `POST .../ue-contexts/{supi}/sendsms`).
    SmsUplink { conn: u32, supi: String, payload: Vec<u8> },
    /// Mobility or periodic registration update (TS 24.501 V19.8.0 5.5.1.3.4): the SM contexts of the UE are found by SUPI
    /// (the UE may arrive on another N2 connection, e.g. another gNB) and the user plane of every PSI of the Uplink data
    /// status IE (`requested`, 9.11.3.57) is activated (Nsmf_PDUSession_UpdateSMContext upCnxState ACTIVATING, TS 23.502
    /// 4.2.2.2.2). The Registration Accept waits for [`AmfMm::reactivation_resume`] (PDU session status and PDU session
    /// reactivation result IEs). `service`: the same for a SERVICE REQUEST (TS 24.501 5.6.1.4.1, TS 23.502 V19.9.0 4.2.3.2):
    /// the Service Accept waits instead. `follow_on`: the Follow-on request indicator of the 5GS registration type (TS 24.501
    /// V19.8.0 9.11.3.7, bit 4) was "Follow-on request pending": the AMF keeps the N1 signalling connection (5.5.1.3.4).
    Reactivate { conn: u32, supi: String, requested: Vec<u8>, service: bool, follow_on: bool },
    /// The UE is 5GMM-DEREGISTERED (UE- or network-initiated de-registration, TS 24.501 5.5.2): every SM context of the UE at
    /// the SMF is released (TS 23.502 V19.9.0 4.2.2.3.2 step 2: Nsmf_PDUSession_ReleaseSMContext, TS 29.502 5.2.2.4).
    Deregistered { conn: u32, supi: String },
}

/// The owner's answer to [`SbiCall::Reactivate`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reactivation {
    /// PSIs the network holds a PDU session for (PDU session status IE, TS 24.501 9.11.3.44).
    pub sessions: Vec<u8>,
    /// PSIs of the Uplink data status IE whose user-plane resources could not be activated (PDU session reactivation
    /// result IE bit = 1, 9.11.3.42).
    pub failed: Vec<u8>,
}

/// PSI bitmap of the PDU session status / Uplink data status / PDU session reactivation result IEs (TS 24.501 9.11.3.44,
/// 9.11.3.57, 9.11.3.42: octet 3 PSI(7)..PSI(0), octet 4 PSI(15)..PSI(8); PSI(0) spare).
pub fn psi_bitmap(psis: &[u8]) -> [u8; 2] {
    let mut b = [0u8; 2];
    for &id in psis {
        if (1..16).contains(&id) {
            b[usize::from(id / 8)] |= 1 << (id % 8);
        }
    }
    b
}

/// PSIs set in a PSI bitmap IE value (see [`psi_bitmap`]; octets beyond the second are spare).
pub fn psis_of_bitmap(b: &[u8]) -> Vec<u8> {
    (1..16u8).filter(|id| b.get(usize::from(id / 8)).is_some_and(|x| x & (1 << (id % 8)) != 0)).collect()
}

/// The NSSF answer for a registration (TS 29.531 6.1.6.2.5 AuthorizedNetworkSliceInfo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceResult {
    pub allowed: Vec<Snssai>,
    /// Rejected S-NSSAIs with the rejected-S-NSSAI cause of TS 24.501 table 9.11.3.46.1 (0: not available in the current
    /// PLMN, 1: not available in the current registration area).
    pub rejected: Vec<(Snssai, u8)>,
    /// Configured NSSAI for the serving PLMN (`configuredNssai`): the subscribed S-NSSAIs the PLMN serves.
    pub configured: Vec<Snssai>,
}

/// 5GMM cause #62 "No network slices available" (TS 24.501 9.11.3.2; in-tree table `nas_ie` cause names).
pub const CAUSE_NO_NETWORK_SLICES: u8 = 62;

/// Rejected NSSAI IE value (TS 24.501 9.11.3.46): each Rejected S-NSSAI is one octet "length of the S-NSSAI contents"
/// (bits 8-5) | "cause value" (bits 4-1), then SST and, if present, SD.
pub fn encode_rejected_nssai(list: &[(Snssai, u8)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (s, c) in list {
        let mut body = vec![s.sst];
        if let Some(sd) = s.sd {
            body.extend_from_slice(&sd);
        }
        v.push(((body.len() as u8) << 4) | (c & 0x0f));
        v.extend(body);
    }
    v
}

#[derive(Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct AmfMm {
    cfg: Option<AmfCfg>,
    ues: BTreeMap<u32, AmfUe>,
    idle: BTreeMap<u32, Idle>,
    next_tmsi: u32,
    pub smf: SmfSm,
    pub trace: Trace,
    /// Service-based core (fabric SBA): slice selection by the NSSF and 5GSM by a separate SMF (see [`SbiCall`]).
    /// Not snapshotted (the SBA services are volatile, docs/core-network.md 14.2); the owner sets it again.
    #[cfg_attr(feature = "snap", snap(skip))]
    sbi: bool,
    #[cfg_attr(feature = "snap", snap(skip))]
    sbi_calls: Vec<SbiCall>,
    /// UEs whose Registration Accept waits for the NSSF.
    #[cfg_attr(feature = "snap", snap(skip))]
    slices_pending: alloc::collections::BTreeSet<u32>,
    /// N1 connections over non-3GPP access (through an N3IWF, docs/n3iwf.md): NAS BEARER 0x02 and K_N3IWF as the AN key
    /// (TS 33.501 6.4.3.1, A.9). Not snapshotted (an N3IWF re-registers its UEs).
    #[cfg_attr(feature = "snap", snap(skip))]
    non3gpp: alloc::collections::BTreeSet<u32>,
    /// UEs whose slice selection of the current procedure is done (consumed by the accept).
    #[cfg_attr(feature = "snap", snap(skip))]
    slices_ok: alloc::collections::BTreeSet<u32>,
    /// Allowed / rejected NSSAI per UE as decided by the NSSF.
    #[cfg_attr(feature = "snap", snap(skip))]
    slices: BTreeMap<u32, SliceResult>,
    /// An SMSF serves this AMF (SMS over NAS, TS 23.502 4.13.3): "SMS allowed" for UEs that request it ([`SbiCall::SmsActivate`]).
    #[cfg_attr(feature = "snap", snap(skip))]
    sms: bool,
    /// UEs with SMS over NAS allowed in the current registration.
    #[cfg_attr(feature = "snap", snap(skip))]
    sms_ues: alloc::collections::BTreeSet<u32>,
    /// SUPIs whose subscribed network slicing data the UDM reported changed (Nudm_SDM notification): the next Registration
    /// Accept carries the Network slicing indication (NSSCI) and the new Configured NSSAI (TS 24.501 V19.8.0 5.5.1.3.4),
    /// cleared by the REGISTRATION COMPLETE.
    slicing_changed: alloc::collections::BTreeSet<String>,
    /// UEs whose mobility/periodic Registration Accept waits for the SM contexts ([`SbiCall::Reactivate`]).
    #[cfg_attr(feature = "snap", snap(skip))]
    react_pending: alloc::collections::BTreeSet<u32>,
    /// The owner's [`Reactivation`] answer per UE (consumed by the accept).
    #[cfg_attr(feature = "snap", snap(skip))]
    react_ok: BTreeMap<u32, Reactivation>,
    /// UEs whose SERVICE ACCEPT waits for the SM contexts ([`SbiCall::Reactivate`]): (PDU session status IE present in the
    /// SERVICE REQUEST, Uplink data status PSIs).
    #[cfg_attr(feature = "snap", snap(skip))]
    service_pending: BTreeMap<u32, (bool, Vec<u8>)>,
}

fn ie<'a>(m: &'a NasMessage, n: &str) -> &'a [u8] {
    m.get(n).unwrap_or(&[])
}

impl AmfMm {
    pub fn new(cfg: AmfCfg) -> AmfMm {
        AmfMm { cfg: Some(cfg), ues: BTreeMap::new(), idle: BTreeMap::new(), next_tmsi: 1, smf: SmfSm::new(), trace: Trace::default(), ..AmfMm::default() }
    }

    /// Run as the AMF of a service-based core: slice selection through the NSSF and 5GSM through a separate SMF
    /// ([`SbiCall`]); the in-process 5GSM entity (`smf`) is not used for new sessions.
    pub fn set_sbi(&mut self, on: bool) {
        self.sbi = on;
    }

    pub fn sbi(&self) -> bool {
        self.sbi
    }

    /// An SMSF is reachable (SBA mode only): UEs that set "SMS requested" get "SMS allowed".
    pub fn set_sms(&mut self, on: bool) {
        self.sms = on;
    }

    pub fn sms_allowed(&self, conn: u32) -> bool {
        self.sms_ues.contains(&conn)
    }

    /// CP-PDU from the SMSF (N1N2MessageTransfer, `n1MessageClass` SMS): the protected DL NAS TRANSPORT with payload
    /// container type SMS (TS 24.501 5.4.5.3, 8.2.11), or `None` without a NAS security context.
    pub fn sms_downlink(&mut self, conn: u32, cp: &[u8]) -> Option<Vec<u8>> {
        self.ues.get(&conn)?.sec.as_ref()?;
        let m = NasMessage::mm(MT_DL_NAS_TRANSPORT).with("Payload container type", &[2]).with("Spare half octet", &[0]).with("Payload container", cp);
        let plain = m.encode().ok()?;
        self.trace.push(|| "TX DL NAS transport (SMS)".to_string());
        self.trace.push_plain(&plain);
        Some(self.protect_for(conn, &plain, 1))
    }

    /// SBI requests queued since the last call.
    pub fn take_sbi_calls(&mut self) -> Vec<SbiCall> {
        core::mem::take(&mut self.sbi_calls)
    }

    /// Allowed NSSAI of `conn`: the NSSF's decision in a service-based core, else the configured one.
    /// The UE security capability IE content the UE sent in its Registration Request (TS 24.501 V19.8.0 9.11.3.54: 5G-EA
    /// octet, 5G-IA octet, then the optional EPS EEA / EIA octets), as the AMF stored it; `None` before a registration.
    /// Negotiated DRX value (1..4 = T 32 / 64 / 128 / 256 frames) of the UE on `conn`.
    pub fn ue_drx(&self, conn: u32) -> Option<u8> {
        self.ues.get(&conn).and_then(|u| u.drx)
    }

    /// Negotiated DRX value of the UE whose 5G-GUTI has the 5G-TMSI `tmsi` (for paging).
    pub fn ue_drx_by_tmsi(&self, tmsi: u32) -> Option<u8> {
        // a CM-IDLE UE (the one paged) keeps its context in `idle`, keyed by the 5G-TMSI; a connected one in `ues`
        self.idle.get(&tmsi).and_then(|i| i.ue.drx).or_else(|| self.ues.values().filter(|u| u.guti.is_some_and(|g| g.tmsi == tmsi)).find_map(|u| u.drx))
    }

    pub fn ue_security_capability(&self, conn: u32) -> Option<&[u8]> {
        self.ues.get(&conn).map(|u| u.ue_caps_ie.as_slice()).filter(|c| c.len() >= 2)
    }

    pub fn allowed_nssai(&self, conn: u32) -> Vec<Snssai> {
        match self.slices.get(&conn) {
            Some(r) => r.allowed.clone(),
            None => self.cfg().allowed_nssai.iter().map(|(sst, sd)| Snssai::new(*sst, if *sd == 0xffff_ffff { None } else { Some(*sd) })).collect(),
        }
    }

    /// Continue the registration of `conn` with the NSSF answer (`Err(cause)`: the NSSF could not be used, the
    /// registration is rejected with that 5GMM cause). With no S-NSSAI allowed the AMF rejects the registration with
    /// cause #62 and the Rejected NSSAI (TS 24.501 5.5.1.2.5; TS 23.502 4.2.2.2.3).
    pub fn slices_resume(&mut self, now: u64, conn: u32, res: Result<SliceResult, u8>) -> AmfOut {
        let mut out = AmfOut::default();
        if !self.slices_pending.remove(&conn) || !self.ues.contains_key(&conn) {
            return out;
        }
        match res {
            Ok(r) if !r.allowed.is_empty() => {
                self.trace.push(|| format!("NSSF allowed {} S-NSSAI(s), rejected {}", r.allowed.len(), r.rejected.len()));
                self.slices.insert(conn, r);
                self.slices_ok.insert(conn);
                self.send_registration_accept(now, conn, &mut out);
            }
            Ok(r) => {
                self.trace.push(|| "NSSF allowed no S-NSSAI: Registration reject #62".to_string());
                // 5.5.1.2.5: with #62 the rejected NSSAI holds all the S-NSSAI(s) of the requested NSSAI (cause as the
                // NSSF classified it, else "not available in the current PLMN"); at most eight (table 9.11.3.46.1 NOTE 0).
                // The Extended rejected NSSAI IE (ER-NSSAI capable UEs) is not produced: TBD, PROGRESS.md Q-SBA-SLICE2.
                let requested = self.ues.get(&conn).and_then(|u| decode_message(&u.reg_req).ok()).and_then(|m| m.get("Requested NSSAI").and_then(|b| decode_nssai(b).ok())).unwrap_or_default();
                let mut rej: Vec<(Snssai, u8)> = requested.iter().map(|s| (s.clone(), r.rejected.iter().find(|(x, _)| x.sst == s.sst && x.sd == s.sd).map_or(0, |x| x.1))).collect();
                if rej.is_empty() {
                    rej = r.rejected.clone();
                }
                rej.truncate(8);
                let m = NasMessage::mm(MT_REGISTRATION_REJECT).with("5GMM cause", &[CAUSE_NO_NETWORK_SLICES]).with("Rejected NSSAI", &encode_rejected_nssai(&rej));
                self.tx_mm(conn, &m, 0, &mut out);
                if let Some(u) = self.ues.get_mut(&conn) {
                    u.state = AmfState::Deregistered;
                    u.slots.clear();
                    u.reg_in_progress = false;
                }
                out.events.push(AmfEvent::RegistrationRejected { conn, cause: CAUSE_NO_NETWORK_SLICES });
            }
            Err(c) => self.reject_registration(conn, c, &mut out),
        }
        out
    }

    /// Continue the mobility/periodic registration of `conn` parked on [`SbiCall::Reactivate`] with the owner's answer.
    pub fn reactivation_resume(&mut self, now: u64, conn: u32, r: Reactivation) -> AmfOut {
        let mut out = AmfOut::default();
        if let Some((have_status, ul_data)) = self.service_pending.remove(&conn) {
            if self.ues.contains_key(&conn) {
                self.trace.push(|| format!("SM contexts {:?}, reactivation failed for {:?} (service request)", r.sessions, r.failed));
                self.send_service_accept(conn, have_status, &ul_data, Some(&r), &mut out);
            }
            return out;
        }
        if !self.react_pending.remove(&conn) || !self.ues.contains_key(&conn) {
            return out;
        }
        self.trace.push(|| format!("SM contexts {:?}, reactivation failed for {:?}", r.sessions, r.failed));
        self.react_ok.insert(conn, r);
        self.send_registration_accept(now, conn, &mut out);
        out
    }

    /// A 5GSM message from the SMF (N1N2MessageTransfer, or the n1SmMsg of a Create SM Context error) for PDU session
    /// `psi` of `conn`: the protected DL NAS TRANSPORT carrying it (TS 24.501 5.4.5.3), or `None` without a NAS context.
    pub fn sm_downlink(&mut self, conn: u32, psi: u8, n1: &[u8]) -> Option<Vec<u8>> {
        self.ues.get(&conn)?.sec.as_ref()?;
        let tx = SmTx { pdu_session_id: psi, payload: n1.to_vec(), request_type: None, dnn: None, msg_type: n1.get(3).copied().unwrap_or(0) };
        let mut out = AmfOut::default();
        self.wrap_dl(conn, &tx, &mut out);
        out.down.pop().map(|d| d.pdu)
    }

    /// TS 24.501 V19.8.0 5.4.5.2.5 a) 1) / 5.4.5.3.1 case e): the uplink 5GSM message of PDU session `psi` was not forwarded
    /// because SMF selection failed (e.g. the NSSF allows no slice for it): the protected DL NAS TRANSPORT that returns it
    /// (Payload container type "N1 SM information", the 5GSM message, the PDU session ID and 5GMM cause #90 "payload was not
    /// forwarded", or `cause` #91 when the DNN is not supported or not subscribed in the slice), or `None` without a NAS context.
    /// The Back-off timer value IE (optional with #91, 5.4.5.2.5 e) is not sent.
    pub fn sm_not_forwarded(&mut self, conn: u32, psi: u8, n1: &[u8], cause_5gmm: u8) -> Option<Vec<u8>> {
        self.ues.get(&conn)?.sec.as_ref()?;
        let m = NasMessage::mm(MT_DL_NAS_TRANSPORT)
            .with("Payload container type", &[1])
            .with("Spare half octet", &[0])
            .with("Payload container", n1)
            .with("PDU session ID", &[psi])
            .with("5GMM cause", &[cause_5gmm]);
        let plain = m.encode().ok()?;
        self.trace.push(|| format!("TX DL NAS transport (5GSM message of PSI {psi} not forwarded, #{cause_5gmm})"));
        self.trace.push_plain(&plain);
        Some(self.protect_for(conn, &plain, 1))
    }

    pub fn cfg(&self) -> &AmfCfg {
        self.cfg.as_ref().expect("AmfMm configured")
    }

    pub fn set_trace(&mut self, on: bool) {
        self.trace.enabled = on;
        self.smf.trace.enabled = on;
    }

    pub fn take_trace(&mut self) -> Vec<String> {
        self.drain_smf_trace();
        self.trace.take()
    }

    /// Access of `conn` indicated by the lower layers (NGAP RAT type, `NR NTN TAI Information`): stored by the AMF; the
    /// NAS timers of later procedures of that UE use table 10.2.2 for access via a satellite NG-RAN cell (NR(GEO)/NR(MEO))
    /// and the SMF is told to use table 10.3.2 (TS 24.501 4.23.3, 4.23.4). Running timers keep their duration.
    pub fn set_access(&mut self, conn: u32, a: super::ntn::AccessInfo) {
        // The access is known from the Initial UE Message, before the first uplink NAS PDU creates the context.
        self.ues.entry(conn).or_insert_with(AmfUe::new).timers = super::ntn::NasTimerSet::for_access(a);
        self.smf.set_ue_access(conn, a);
    }

    /// NAS timer set in force for `conn` (tests).
    pub fn timers_of(&self, conn: u32) -> Option<super::ntn::NasTimerSet> {
        self.ues.get(&conn).map(|u| u.timers)
    }

    pub fn state(&self, conn: u32) -> Option<AmfState> {
        self.ues.get(&conn).map(|u| u.state)
    }

    pub fn supi(&self, conn: u32) -> Option<&str> {
        self.ues.get(&conn).and_then(|u| u.supi.as_deref())
    }

    pub fn guti(&self, conn: u32) -> Option<Guti5g> {
        self.ues.get(&conn).and_then(|u| u.guti)
    }

    /// 5G-GUTI of the stored 5GMM-IDLE context (no NAS connection, `connection_released`) of the UE with SUPI `supi` (with or
    /// without the "imsi-" prefix): the paging identity of a CM-IDLE UE (TS 24.501 5.6.2.2.1, 5G-S-TMSI of the 5G-GUTI).
    pub fn idle_guti(&self, supi: &str) -> Option<Guti5g> {
        let bare = supi.strip_prefix("imsi-").unwrap_or(supi);
        self.idle.values().find(|i| i.ue.supi.as_deref().map(|s| s.strip_prefix("imsi-").unwrap_or(s)) == Some(bare)).and_then(|i| i.ue.guti)
    }

    /// RM / CM state of every UE the AMF knows (Namf_EventExposure REGISTRATION_STATE_REPORT / CONNECTIVITY_STATE_REPORT, TS
    /// 29.518 V19.8.0 5.3): (SUPI with "imsi-", registered, CM-CONNECTED, non-3GPP access). A UE with a registered NAS connection
    /// is RM-REGISTERED and CM-CONNECTED; one with only a stored 5GMM-IDLE context is RM-REGISTERED and CM-IDLE. A UE known to
    /// neither is RM-DEREGISTERED (absent).
    pub fn ue_states(&self) -> Vec<(String, bool, bool, bool)> {
        let norm = |s: &str| if s.starts_with("imsi-") { s.to_string() } else { format!("imsi-{s}") };
        let mut out: Vec<(String, bool, bool, bool)> = Vec::new();
        for (c, u) in &self.ues {
            if let (Some(s), AmfState::Registered) = (u.supi.as_deref(), u.state) {
                out.push((norm(s), true, true, self.non3gpp.contains(c)));
            }
        }
        for i in self.idle.values() {
            if let Some(s) = i.ue.supi.as_deref() {
                let s = norm(s);
                if !out.iter().any(|o| o.0 == s) {
                    out.push((s, true, false, false));
                }
            }
        }
        out
    }

    pub fn is_registered(&self, conn: u32) -> bool {
        self.ues.get(&conn).is_some_and(|u| u.state == AmfState::Registered)
    }

    /// The AN key for the AS context of the current NAS COUNT trigger (TS 33.501 A.9): K_gNB, or K_N3IWF for a connection over
    /// non-3GPP access ([`Self::set_non_3gpp`]).
    pub fn k_gnb(&self, conn: u32) -> Option<[u8; 32]> {
        let u = self.ues.get(&conn)?;
        let s = u.sec.as_ref()?;
        if self.non3gpp.contains(&conn) {
            return Some(crate::kdf5g::k_n3iwf(s.k_amf(), u.kgnb_count));
        }
        Some(crate::kdf5g::k_gnb(s.k_amf(), u.kgnb_count))
    }

    /// `conn` is an N1 connection over non-3GPP access (the N2 peer is an N3IWF): its NAS security uses BEARER 0x02, its AN key
    /// is K_N3IWF (TS 33.501 6.4.3.1, A.9; docs/n3iwf.md P3).
    pub fn set_non_3gpp(&mut self, conn: u32) {
        self.non3gpp.insert(conn);
        if let Some(u) = self.ues.get_mut(&conn) {
            for s in [u.sec.as_mut(), u.pending_sec.as_mut()].into_iter().flatten() {
                s.set_bearer(crate::nas_security::BEARER_NON_3GPP);
            }
        }
    }

    /// `conn` is (again) an N1 connection over 3GPP access (an Initial UE Message with an NR / E-UTRA location for its key).
    pub fn clear_non_3gpp(&mut self, conn: u32) {
        if self.non3gpp.remove(&conn) {
            if let Some(u) = self.ues.get_mut(&conn) {
                for s in [u.sec.as_mut(), u.pending_sec.as_mut()].into_iter().flatten() {
                    s.set_bearer(crate::nas_security::BEARER_3GPP);
                }
            }
        }
    }

    pub fn is_non_3gpp(&self, conn: u32) -> bool {
        self.non3gpp.contains(&conn)
    }

    /// K_AMF of the NAS security context of `conn` (the AMF derives NH for handovers from it, TS 33.501 6.9.2.1.1).
    pub fn k_amf(&self, conn: u32) -> Option<[u8; 32]> {
        self.ues.get(&conn)?.sec.as_ref().map(|s| *s.k_amf())
    }

    /// Number of retransmission timers running for `conn` (tests).
    pub fn timers_running(&self, conn: u32) -> usize {
        self.ues.get(&conn).map_or(0, |u| u.slots.len())
    }

    // ---- helpers -------------------------------------------------------------------------------------

    fn new_guti(&mut self) -> Guti5g {
        let c = self.cfg().clone();
        let tmsi = self.next_tmsi;
        self.next_tmsi += 1;
        Guti5g { plmn: c.plmn, amf_region: c.amf_region, amf_set: c.amf_set, amf_pointer: c.amf_pointer, tmsi }
    }

    fn tx_mm(&mut self, conn: u32, m: &NasMessage, mode: u8, out: &mut AmfOut) {
        let t = m.msg_type;
        self.trace.push(|| format!("TX {}", mm_name(t)));
        let plain = m.encode().unwrap_or_default();
        self.trace.push_plain(&plain);
        let pdu = self.protect_for(conn, &plain, mode);
        out.down.push(Down { conn, pdu, kind: DownKind::Nas });
    }

    fn protect_for(&mut self, conn: u32, plain: &[u8], mode: u8) -> Vec<u8> {
        let Some(u) = self.ues.get_mut(&conn) else { return plain.to_vec() };
        match mode {
            1 => match &mut u.sec {
                Some(s) => s.protect(plain, SEC_INTEGRITY_CIPHERED),
                None => plain.to_vec(),
            },
            2 => match &mut u.pending_sec {
                Some(s) => s.protect(plain, SEC_INTEGRITY_NEW_CTX),
                None => plain.to_vec(),
            },
            _ => plain.to_vec(),
        }
    }

    /// Send `m` and arm the retransmission slot of `kind`.
    fn tx_slot(&mut self, now: u64, conn: u32, kind: SlotKind, m: &NasMessage, mode: u8, out: &mut AmfOut) {
        let plain = m.encode().unwrap_or_default();
        self.tx_mm(conn, m, mode, out);
        let set = self.ues.get(&conn).map_or(super::ntn::NasTimerSet::TERRESTRIAL, |u| u.timers);
        let (name, dur) = kind.timer(&set);
        let mut timer = Timer::default();
        timer.start(now, dur);
        self.trace.push(|| format!("START {name}"));
        if let Some(u) = self.ues.get_mut(&conn) {
            u.slots.retain(|s| s.kind != kind);
            u.slots.push(Slot { kind, timer, dur, plain, mode });
        }
    }

    fn stop_slot(&mut self, conn: u32, kind: SlotKind) -> bool {
        let Some(u) = self.ues.get_mut(&conn) else { return false };
        let n = u.slots.len();
        u.slots.retain(|s| s.kind != kind);
        let stopped = u.slots.len() != n;
        if stopped {
            let (name, _) = kind.timer(&super::ntn::NasTimerSet::TERRESTRIAL);
            self.trace.push(|| format!("STOP {name}"));
        }
        stopped
    }

    fn has_slot(&self, conn: u32, kind: SlotKind) -> bool {
        self.ues.get(&conn).is_some_and(|u| u.slots.iter().any(|s| s.kind == kind))
    }

    fn status(&mut self, conn: u32, cause: u8, out: &mut AmfOut) {
        let m = NasMessage::mm(MT_STATUS_5GMM).with("5GMM cause", &[cause]);
        let mode = u8::from(self.ues.get(&conn).is_some_and(|u| u.sec.is_some()));
        self.tx_mm(conn, &m, mode, out);
    }

    fn reject_registration(&mut self, conn: u32, cause: u8, out: &mut AmfOut) {
        let m = NasMessage::mm(MT_REGISTRATION_REJECT).with("5GMM cause", &[cause]);
        // Registration Reject is sent plain (no valid context guaranteed, 4.4.4.3).
        self.tx_mm(conn, &m, 0, out);
        if let Some(u) = self.ues.get_mut(&conn) {
            u.state = AmfState::Deregistered;
            u.slots.clear();
            u.reg_in_progress = false;
        }
        out.events.push(AmfEvent::RegistrationRejected { conn, cause });
    }

    // ---- uplink entry --------------------------------------------------------------------------------

    /// Process one uplink NAS PDU of connection `conn`.
    pub fn on_uplink(&mut self, now: u64, conn: u32, pdu: &[u8], auth: &mut dyn AuthBackend, smf: &mut dyn SmfBackend) -> AmfOut {
        let mut out = AmfOut::default();
        self.ues.entry(conn).or_insert_with(AmfUe::new);
        if self.non3gpp.contains(&conn) {
            // a context adopted from an idle UE or created elsewhere: the non-3GPP NAS connection's BEARER
            if let Some(u) = self.ues.get_mut(&conn) {
                for s in [u.sec.as_mut(), u.pending_sec.as_mut()].into_iter().flatten() {
                    s.set_bearer(crate::nas_security::BEARER_NON_3GPP);
                }
            }
        }
        if pdu.len() >= 2 && pdu[0] != EPD_5GMM && pdu[0] != EPD_5GSM {
            return out; // unknown EPD ignored (7.2)
        }
        let sht = if pdu.len() >= 2 && pdu[0] == EPD_5GMM { pdu[1] & 0x0f } else { 0 };
        let mut verified = false;
        let mut count = 0u32;
        let plain: Vec<u8> = if sht == 0 {
            pdu.to_vec()
        } else if sht > SEC_INTEGRITY_CIPHERED_NEW_CTX || pdu.len() < 7 {
            return out;
        } else {
            match self.unprotect_uplink(conn, pdu, sht) {
                Some((p, c, v)) => {
                    count = c;
                    verified = v;
                    p
                }
                None => {
                    // Integrity failure of an initial message: treat as sent without a valid context.
                    match self.fallback_unverified(conn, pdu) {
                        Some(p) => p,
                        None => {
                            self.trace.push(|| "DISCARD integrity failure".to_string());
                            return out;
                        }
                    }
                }
            }
        };
        let m = match decode_message(&plain) {
            Ok(m) => m,
            Err(e) => {
                if let Some(c) = e.cause() {
                    // Protocol errors in initial messages: Registration/Service Reject, otherwise 5GMM status.
                    match plain.get(2).copied() {
                        Some(MT_REGISTRATION_REQUEST) => self.reject_registration(conn, c, &mut out),
                        Some(MT_SERVICE_REQUEST) => {
                            let r = NasMessage::mm(MT_SERVICE_REJECT).with("5GMM cause", &[c]);
                            self.tx_mm(conn, &r, 0, &mut out);
                            out.events.push(AmfEvent::ServiceRejected { conn, cause: c });
                        }
                        _ => self.status(conn, c, &mut out),
                    }
                }
                return out;
            }
        };
        if m.epd == EPD_5GSM {
            return out;
        }
        let t = m.msg_type;
        self.trace.push(|| format!("RX {}", mm_name(t)));
        match t {
            MT_REGISTRATION_REQUEST => self.on_registration_request(now, conn, m, verified, count, sht, auth, &mut out),
            MT_AUTHENTICATION_RESPONSE => self.on_auth_response(now, conn, &m, auth, &mut out),
            MT_AUTHENTICATION_FAILURE => self.on_auth_failure(now, conn, &m, auth, &mut out),
            MT_IDENTITY_RESPONSE => self.on_identity_response(now, conn, &m, auth, &mut out),
            MT_SECURITY_MODE_COMPLETE => self.on_smc_complete(now, conn, &m, sht, &mut out),
            MT_SECURITY_MODE_REJECT => self.on_smc_reject(conn, &m, &mut out),
            MT_REGISTRATION_COMPLETE => self.on_registration_complete(conn, &mut out),
            MT_DEREGISTRATION_REQUEST_UE_ORIG => self.on_dereg_request(conn, m, verified, count, smf, &mut out),
            MT_DEREGISTRATION_ACCEPT_UE_TERM => self.on_dereg_accept(conn, smf, &mut out),
            MT_SERVICE_REQUEST => self.on_service_request(now, conn, m, verified, count, &mut out),
            MT_CONFIGURATION_UPDATE_COMPLETE => self.on_config_complete(conn, &mut out),
            MT_NOTIFICATION_RESPONSE => {
                self.stop_slot(conn, SlotKind::Notification);
            }
            MT_UL_NAS_TRANSPORT => self.on_ul_transport(now, conn, &m, smf, &mut out),
            MT_STATUS_5GMM => {}
            other => {
                if lookup(EPD_5GMM, other).is_none() {
                    self.status(conn, CAUSE_MSG_TYPE_NONEXISTENT, &mut out);
                } else {
                    self.status(conn, CAUSE_MSG_NOT_COMPATIBLE_STATE, &mut out);
                }
            }
        }
        out
    }

    /// Unprotect with the connection's context, or find the context of an initial message by 5G-TMSI.
    /// Returns (plain, count, integrity verified with an existing context).
    fn unprotect_uplink(&mut self, conn: u32, pdu: &[u8], sht: u8) -> Option<(Vec<u8>, u32, bool)> {
        if sht == SEC_INTEGRITY_CIPHERED_NEW_CTX {
            let u = self.ues.get_mut(&conn)?;
            let s = u.pending_sec.as_mut()?;
            let r = s.unprotect(pdu).ok()?;
            return Some((r.plain, r.count, true));
        }
        if sht == SEC_INTEGRITY_NEW_CTX {
            return None;
        }
        // Existing context on this connection.
        if let Some(u) = self.ues.get_mut(&conn) {
            if let Some(s) = u.sec.as_mut() {
                if let Ok(r) = s.unprotect(pdu) {
                    return Some((self.merge_container(r.plain, r.count, conn), r.count, true));
                }
            }
        }
        // Initial message of a UE with a stored context (5G-TMSI lookup).
        if sht != SEC_INTEGRITY {
            return None;
        }
        let inner = decode_message(&pdu[7..]).ok()?;
        let tmsi = match inner.msg_type {
            MT_REGISTRATION_REQUEST | MT_DEREGISTRATION_REQUEST_UE_ORIG => match MobileIdentity::decode(ie(&inner, "5GS mobile identity")).ok()? {
                MobileIdentity::Guti5g { tmsi, .. } => tmsi,
                _ => return None,
            },
            MT_SERVICE_REQUEST => match MobileIdentity::decode(ie(&inner, "5G-S-TMSI")).ok()? {
                MobileIdentity::STmsi { tmsi, .. } => tmsi,
                _ => return None,
            },
            _ => return None,
        };
        // The stored 5GMM-IDLE context, else a registered context still attached to another N2 connection: the UE moved to
        // another cell / gNB while that gNB's release of the old association (UE Context Release Request -> Command ->
        // Complete) is still in flight (e.g. across the GEO feeder); its Complete then finds no context there.
        let other = if self.idle.contains_key(&tmsi) {
            None
        } else {
            Some(self.ues.iter().find(|(c, u)| **c != conn && u.state == AmfState::Registered && u.sec.is_some() && u.guti.is_some_and(|g| g.tmsi == tmsi)).map(|(c, _)| *c)?)
        };
        let mut cand = match other {
            None => self.idle.get(&tmsi)?.ue.sec.clone()?,
            Some(o) => self.ues.get(&o)?.sec.clone()?,
        };
        let r = cand.unprotect(pdu).ok()?;
        // Adopt the stored context on this connection.
        let mut adopted = match other {
            None => self.idle.remove(&tmsi)?.ue,
            Some(o) => {
                self.trace.push(|| format!("context of NAS connection {o} moved to {conn}"));
                self.ues.remove(&o)?
            }
        };
        adopted.sec = Some(cand);
        adopted.slots.clear();
        adopted.kgnb_count = r.count;
        // the access of this connection (indicated before the first uplink PDU) replaces the stored one
        if let Some(cur) = self.ues.get(&conn) {
            adopted.timers = cur.timers;
        }
        self.ues.insert(conn, adopted);
        Some((self.merge_container(r.plain, r.count, conn), r.count, true))
    }

    /// Decipher the NAS message container of a protected initial message and replace the message by the full one.
    fn merge_container(&mut self, plain: Vec<u8>, count: u32, conn: u32) -> Vec<u8> {
        let Ok(mut m) = decode_message(&plain) else { return plain };
        let Some(c) = m.get("NAS message container").map(|c| c.to_vec()) else { return plain };
        let Some(s) = self.ues.get(&conn).and_then(|u| u.sec.as_ref()) else { return plain };
        let mut d = c;
        s.cipher(count, DIR_UPLINK, &mut d);
        let Ok(full) = decode_message(&d) else { return plain };
        // Cleartext IEs of the outer message win; the container adds the rest.
        for iev in &full.ies {
            if m.get(iev.name).is_none() {
                m.set(iev.name, &iev.value);
            }
        }
        m.ies.retain(|i| i.name != "NAS message container");
        m.encode().unwrap_or(plain)
    }

    /// Integrity check failed on an initial message: when it is a REGISTRATION REQUEST / SERVICE REQUEST /
    /// DEREGISTRATION REQUEST, process its cleartext IEs as if unprotected (the context is unusable).
    fn fallback_unverified(&mut self, _conn: u32, pdu: &[u8]) -> Option<Vec<u8>> {
        if pdu.get(1).map(|b| b & 0x0f) != Some(SEC_INTEGRITY) {
            return None;
        }
        let mut m = decode_message(&pdu[7..]).ok()?;
        if !matches!(m.msg_type, MT_REGISTRATION_REQUEST | MT_SERVICE_REQUEST | MT_DEREGISTRATION_REQUEST_UE_ORIG) {
            return None;
        }
        m.ies.retain(|i| i.name != "NAS message container");
        m.encode().ok()
    }

    // ---- registration --------------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn on_registration_request(&mut self, now: u64, conn: u32, m: NasMessage, verified: bool, count: u32, sht: u8, auth: &mut dyn AuthBackend, out: &mut AmfOut) {
        let _ = (sht, count);
        let reg_type = RegType::from_value(ie(&m, "5GS registration type").first().copied().unwrap_or(1));
        let ngksi_in = ie(&m, "ngKSI").first().copied().unwrap_or(7);
        let caps = m.get("UE security capability").map(|c| c.to_vec()).unwrap_or_default();
        let id_b = ie(&m, "5GS mobile identity").to_vec();
        let identity = MobileIdentity::decode(&id_b);
        // Protocol error handling (5.5.1.2.8 b).
        let Ok(identity) = identity else {
            self.reject_registration(conn, CAUSE_INVALID_MANDATORY_INFO, out);
            return;
        };
        // UE security capabilities invalid or unacceptable (5.5.1.2.8 i).
        if caps.len() < 2 || caps[0] == 0 || caps[1] == 0 {
            self.reject_registration(conn, cause::UE_SEC_CAPS_MISMATCH, out);
            return;
        }
        let mut key = vec![reg_type as u8, ngksi_in];
        key.extend_from_slice(&id_b);
        key.extend_from_slice(&caps);
        let req_plain = m.encode().unwrap_or_default();

        let (state, in_progress, same_key, accept_pending) = {
            let u = self.ues.get(&conn).unwrap();
            (u.state, u.reg_in_progress, u.reg_key == key, self.has_slot(conn, SlotKind::RegAccept))
        };
        // Collisions (5.5.1.2.8 d, e, g; 5.5.2.2.7 e; 5.5.2.3.5 d).
        if accept_pending {
            if reg_type == RegType::Initial {
                if same_key {
                    // d-2: resend the accept, restart T3550 without incrementing the counter.
                    let (plain, mode) = {
                        let s = self.ues.get(&conn).unwrap().slots.iter().find(|s| s.kind == SlotKind::RegAccept).map(|s| (s.plain.clone(), s.mode)).unwrap();
                        s
                    };
                    let pdu = self.protect_for(conn, &plain, mode);
                    self.trace.push(|| "TX Registration accept (collision resend)".to_string());
                    out.down.push(Down { conn, pdu, kind: DownKind::Nas });
                    if let Some(sl) = self.ues.get_mut(&conn).unwrap().slots.iter_mut().find(|s| s.kind == SlotKind::RegAccept) {
                        sl.timer.start(now, sl.dur);
                    }
                    return;
                }
                // d-1: abort the previous procedure, progress the new one.
                self.stop_slot(conn, SlotKind::RegAccept);
            } else {
                // g: T3550 stopped, allocated GUTI valid, progress the mobility/periodic update.
                self.stop_slot(conn, SlotKind::RegAccept);
            }
        } else if in_progress && state == AmfState::CommonProcedureInitiated {
            if same_key {
                // e-2 / identification d, e: same IEs, continue the previous procedure and ignore this one.
                self.trace.push(|| "IGNORE duplicate Registration request".to_string());
                return;
            }
            // New request supersedes the common procedures of the old one.
            if let Some(u) = self.ues.get_mut(&conn) {
                u.slots.clear();
            }
        } else if state == AmfState::DeregisteredInitiated {
            // 5.5.2.3.5 d: abort the network-initiated de-registration, progress the registration.
            self.stop_slot(conn, SlotKind::Dereg);
        }
        // Per-request state.
        let used_guti = matches!(identity, MobileIdentity::Guti5g { .. });
        {
            let u = self.ues.get_mut(&conn).unwrap();
            u.reg_type = reg_type;
            u.reg_key = key;
            u.reg_req = req_plain;
            u.reg_in_progress = true;
            u.ue_caps_ie = caps;
            u.used_guti = used_guti;
            u.resync_tries = 0;
            if state == AmfState::Deregistered || reg_type == RegType::Initial {
                u.state = AmfState::CommonProcedureInitiated;
            }
        }
        // Verified integrity of a mobility/periodic update with a known context: no authentication needed.
        if verified && reg_type != RegType::Initial && self.ues.get(&conn).and_then(|u| u.sec.as_ref()).is_some() {
            {
                let u = self.ues.get_mut(&conn).unwrap();
                u.kgnb_count = count;
            }
            self.send_registration_accept(now, conn, out);
            return;
        }
        // TS 24.501 §5.5.1.2.2 / TS 23.502 §4.2.2.2.2: Emergency registration (E911/eCall) is accepted
        // for limited emergency service even without USIM authentication.
        if reg_type == RegType::Emergency {
            self.send_registration_accept(now, conn, out);
            return;
        }
        // Otherwise identify and authenticate.
        match identity {
            MobileIdentity::SuciImsi { plmn, routing_indicator, scheme, hn_key_id, output } => {
                let s = suci_string(&plmn.mcc, &plmn.mnc[..plmn.mnc_digits as usize], &routing_indicator, scheme, hn_key_id, &output);
                self.start_auth(now, conn, &s, None, auth, out);
            }
            MobileIdentity::Guti5g { tmsi, .. } => {
                // A stored context for this GUTI that was not verified: ask for the SUCI (5.4.3 / 5.4.1.3.5).
                let _ = tmsi;
                self.send_identity_request(now, conn, 1, out);
            }
            MobileIdentity::NoIdentity | MobileIdentity::Imei(_) | MobileIdentity::Imeisv(_) | MobileIdentity::STmsi { .. } => {
                self.send_identity_request(now, conn, 1, out);
            }
            _ => self.reject_registration(conn, CAUSE_INVALID_MANDATORY_INFO, out),
        }
    }

    fn send_identity_request(&mut self, now: u64, conn: u32, ty: u8, out: &mut AmfOut) {
        let m = NasMessage::mm(MT_IDENTITY_REQUEST).with("Identity type", &[ty]).with("Spare half octet", &[0]);
        self.tx_slot(now, conn, SlotKind::Identity, &m, 0, out);
        if let Some(u) = self.ues.get_mut(&conn) {
            u.state = AmfState::CommonProcedureInitiated;
        }
    }

    fn on_identity_response(&mut self, now: u64, conn: u32, m: &NasMessage, auth: &mut dyn AuthBackend, out: &mut AmfOut) {
        if !self.stop_slot(conn, SlotKind::Identity) {
            self.status(conn, CAUSE_MSG_NOT_COMPATIBLE_STATE, out);
            return;
        }
        let id = MobileIdentity::decode(ie(m, "Mobile identity"));
        match id {
            Ok(MobileIdentity::SuciImsi { plmn, routing_indicator, scheme, hn_key_id, output }) => {
                let s = suci_string(&plmn.mcc, &plmn.mnc[..plmn.mnc_digits as usize], &routing_indicator, scheme, hn_key_id, &output);
                if let Some(u) = self.ues.get_mut(&conn) {
                    u.used_guti = false;
                }
                self.start_auth(now, conn, &s, None, auth, out);
            }
            _ => {
                // "No identity" or an unusable identity: the registration cannot continue.
                self.reject_registration(conn, cause::UE_IDENTITY_NOT_DERIVED, out);
            }
        }
    }

    fn start_auth(&mut self, now: u64, conn: u32, id_str: &str, resync: Option<([u8; 16], [u8; 14])>, auth: &mut dyn AuthBackend, out: &mut AmfOut) {
        let ngksi_v = {
            let u = self.ues.get_mut(&conn).unwrap();
            u.id_str = id_str.to_string();
            // ngKSI different from the one in use (cause #71 avoidance).
            let in_use = u.sec.as_ref().map(|s| s.ngksi);
            let mut n = u.ngksi_next % 7;
            if in_use == Some(n) {
                n = (n + 1) % 7;
            }
            u.ngksi_next = n;
            n
        };
        let snn = self.cfg().snn.clone();
        match auth.start_any(id_str, &snn, resync) {
            Ok(c) => self.challenge_ue(now, conn, ngksi_v, resync.is_some(), c, out),
            Err(AuthError::Pending) => {
                self.ues.get_mut(&conn).unwrap().pending_auth = Some(PendingAuth::Start { ngksi: ngksi_v, resynced: resync.is_some() });
                self.trace.push(|| "AUSF request pending".to_string());
            }
            Err(e) => self.auth_start_failed(conn, id_str, e, out),
        }
    }

    /// The AUSF answered the Authenticate request: 5G-AKA or EAP-AKA' challenge to the UE.
    fn challenge_ue(&mut self, now: u64, conn: u32, ngksi_v: u8, resynced: bool, c: Challenge, out: &mut AmfOut) {
        match c {
            Challenge::Aka(c) => {
                let a = Seaf::attempt(c, ngksi(false, ngksi_v), &[0, 0], resynced);
                self.auth_challenged(now, conn, ngksi_v, a, out);
            }
            Challenge::Eap { ctx_id, eap } => {
                let a = Seaf::eap_attempt(ctx_id, ngksi(false, ngksi_v), &[0, 0], resynced);
                self.ues.get_mut(&conn).unwrap().attempt = Some(a);
                self.eap_request(now, conn, ngksi_v, &eap, out);
            }
        }
    }

    /// AUTHENTICATION REQUEST with an EAP-Request (TS 24.501 5.4.1.2.2.1; ABBA as for 5G-AKA).
    fn eap_request(&mut self, now: u64, conn: u32, ngksi_v: u8, eap: &[u8], out: &mut AmfOut) {
        let abba = self.ues.get(&conn).and_then(|u| u.attempt.as_ref().map(|a| a.abba.clone())).unwrap_or_else(|| vec![0, 0]);
        let m = NasMessage::mm(MT_AUTHENTICATION_REQUEST).with("ngKSI", &[ngksi(false, ngksi_v)]).with("Spare half octet", &[0]).with("ABBA", &abba).with("EAP message", eap);
        self.ues.get_mut(&conn).unwrap().state = AmfState::CommonProcedureInitiated;
        self.tx_slot(now, conn, SlotKind::Auth, &m, 0, out);
    }

    /// One answer of the AUSF eap-session.
    fn eap_step(&mut self, now: u64, conn: u32, r: Result<EapStep, AuthError>, auth: &mut dyn AuthBackend, out: &mut AmfOut) {
        let Some(a) = self.ues.get(&conn).and_then(|u| u.attempt.clone()) else { return };
        match r {
            Ok(EapStep::Continue(eap)) => {
                let ngksi_v = self.ues.get(&conn).unwrap().ngksi_next;
                self.eap_request(now, conn, ngksi_v, &eap, out);
            }
            Ok(EapStep::Success { eap, supi, kseaf }) => {
                let (digits, kamf) = Seaf::eap_finish(&a, &supi, &kseaf);
                self.ues.get_mut(&conn).unwrap().eap_success = Some(eap);
                self.auth_finished(now, conn, Ok(Some((digits, kamf))), auth, out);
            }
            Ok(EapStep::Failure(eap)) => {
                // TS 24.501 5.4.1.2.2.x / 5.4.1.3.5: AUTHENTICATION REJECT with the EAP-Failure
                let m = NasMessage::mm(MT_AUTHENTICATION_REJECT).with("EAP message", &eap);
                self.tx_mm(conn, &m, 0, out);
                if let Some(u) = self.ues.get_mut(&conn) {
                    u.state = AmfState::Deregistered;
                    u.slots.clear();
                    u.attempt = None;
                    u.reg_in_progress = false;
                }
                out.events.push(AmfEvent::AuthenticationRejected { conn });
            }
            Err(_) => self.authentication_not_accepted(now, conn, auth, out),
        }
    }

    fn auth_challenged(&mut self, now: u64, conn: u32, ngksi_v: u8, a: SeafAttempt, out: &mut AmfOut) {
        let m = NasMessage::mm(MT_AUTHENTICATION_REQUEST)
            .with("ngKSI", &[ngksi(false, ngksi_v)])
            .with("Spare half octet", &[0])
            .with("ABBA", &a.abba)
            .with("Authentication parameter RAND", &a.rand)
            .with("Authentication parameter AUTN", &a.autn);
        self.ues.get_mut(&conn).unwrap().attempt = Some(a);
        self.ues.get_mut(&conn).unwrap().state = AmfState::CommonProcedureInitiated;
        self.tx_slot(now, conn, SlotKind::Auth, &m, 0, out);
    }

    fn auth_start_failed(&mut self, conn: u32, id_str: &str, e: AuthError, out: &mut AmfOut) {
        match e {
            AuthError::UserNotFound | AuthError::NotAuthorized | AuthError::Rejected(_) => {
                out.events.push(AmfEvent::UnknownSubscriber { conn, id: id_str.to_string() });
                // 5GMM cause #3 (illegal UE) for an unknown subscriber; #7 would also be valid (5.5.1.2.8 note 3).
                self.reject_registration(conn, cause::ILLEGAL_UE, out);
            }
            _ => {
                // AUSF unreachable: reject with congestion (22) so the UE retries later.
                self.reject_registration(conn, cause::CONGESTION, out);
            }
        }
    }

    /// Continue a procedure that returned [`AuthError::Pending`] with the AUSF answer. Unknown or released
    /// connections are ignored.
    pub fn auth_resume(&mut self, now: u64, conn: u32, res: AuthResume, auth: &mut dyn AuthBackend) -> AmfOut {
        let mut out = AmfOut::default();
        let Some(pending) = self.ues.get_mut(&conn).and_then(|u| u.pending_auth.take()) else { return out };
        match (pending, res) {
            (PendingAuth::Start { ngksi: ngksi_v, resynced }, AuthResume::Challenge(r)) => match r {
                Ok(c) => {
                    let a = Seaf::attempt(c, ngksi(false, ngksi_v), &[0, 0], resynced);
                    self.auth_challenged(now, conn, ngksi_v, a, &mut out);
                }
                Err(e) => {
                    let id = self.ues.get(&conn).map(|u| u.id_str.clone()).unwrap_or_default();
                    self.auth_start_failed(conn, &id, e, &mut out);
                }
            },
            (PendingAuth::Start { ngksi: ngksi_v, resynced }, AuthResume::Started(r)) => match r {
                Ok(c) => self.challenge_ue(now, conn, ngksi_v, resynced, c, &mut out),
                Err(e) => {
                    let id = self.ues.get(&conn).map(|u| u.id_str.clone()).unwrap_or_default();
                    self.auth_start_failed(conn, &id, e, &mut out);
                }
            },
            (PendingAuth::Eap, AuthResume::Eap(r)) => self.eap_step(now, conn, r, auth, &mut out),
            (PendingAuth::Confirm, AuthResume::Confirm(r)) => {
                let Some(attempt) = self.ues.get(&conn).and_then(|u| u.attempt.clone()) else { return out };
                self.auth_finished(now, conn, Seaf::finish_with(&attempt, r), auth, &mut out);
            }
            _ => {}
        }
        out
    }

    /// True while an AUSF request of `conn` is in flight.
    pub fn auth_pending(&self, conn: u32) -> bool {
        self.ues.get(&conn).is_some_and(|u| u.pending_auth.is_some())
    }

    fn on_auth_response(&mut self, now: u64, conn: u32, m: &NasMessage, auth: &mut dyn AuthBackend, out: &mut AmfOut) {
        if !self.has_slot(conn, SlotKind::Auth) {
            self.status(conn, CAUSE_MSG_NOT_COMPATIBLE_STATE, out);
            return;
        }
        self.stop_slot(conn, SlotKind::Auth);
        if self.ues.get(&conn).and_then(|u| u.attempt.as_ref()).is_some_and(|a| a.eap) {
            let eap = ie(m, "EAP message").to_vec();
            if eap.is_empty() {
                self.status(conn, CAUSE_INVALID_MANDATORY_INFO, out);
                return;
            }
            let ctx = self.ues.get(&conn).unwrap().attempt.as_ref().unwrap().ctx_id.clone();
            match auth.eap_round(&ctx, &eap) {
                Err(AuthError::Pending) => {
                    self.ues.get_mut(&conn).unwrap().pending_auth = Some(PendingAuth::Eap);
                    self.trace.push(|| "AUSF eap-session pending".to_string());
                }
                r => self.eap_step(now, conn, r, auth, out),
            }
            return;
        }
        let res: Option<[u8; 16]> = ie(m, "Authentication response parameter").try_into().ok();
        let Some(res) = res else {
            self.status(conn, CAUSE_INVALID_MANDATORY_INFO, out);
            return;
        };
        let attempt = self.ues.get(&conn).unwrap().attempt.clone().unwrap();
        let r = Seaf::finish(auth, &attempt, &res);
        if matches!(r, Err(AuthError::Pending)) {
            self.ues.get_mut(&conn).unwrap().pending_auth = Some(PendingAuth::Confirm);
            self.trace.push(|| "AUSF confirmation pending".to_string());
            return;
        }
        self.auth_finished(now, conn, r, auth, out);
    }

    fn auth_finished(&mut self, now: u64, conn: u32, r: Result<Option<(String, [u8; 32])>, AuthError>, auth: &mut dyn AuthBackend, out: &mut AmfOut) {
        match r {
            Ok(Some((supi, kamf))) => {
                out.events.push(AmfEvent::Authenticated { conn, supi: supi.clone() });
                let (ngksi_v, caps) = {
                    let u = self.ues.get_mut(&conn).unwrap();
                    u.supi = Some(supi);
                    u.attempt = None;
                    (u.ngksi_next, u.ue_caps_ie.clone())
                };
                let c = self.cfg().clone();
                let (ea, ia) = (caps.first().copied().unwrap_or(0), caps.get(1).copied().unwrap_or(0));
                let Some(algs) = nas_algs_select(&c.enc_priority, &c.int_priority, ea, ia) else {
                    self.reject_registration(conn, cause::UE_SEC_CAPS_MISMATCH, out);
                    return;
                };
                let Ok(mut pending) = Sec5g::new(kamf, ngksi_v, algs, false) else {
                    self.reject_registration(conn, cause::UE_SEC_CAPS_MISMATCH, out);
                    return;
                };
                if self.non3gpp.contains(&conn) {
                    pending.set_bearer(crate::nas_security::BEARER_NON_3GPP);
                }
                self.ues.get_mut(&conn).unwrap().pending_sec = Some(pending);
                let mut smc = NasMessage::mm(MT_SECURITY_MODE_COMMAND)
                    .with("Selected NAS security algorithms", &[nas_sec_algs(algs.ciphering, algs.integrity)])
                    .with("ngKSI", &[ngksi(false, ngksi_v)])
                    .with("Spare half octet", &[0])
                    .with("Replayed UE security capabilities", c.fault_replay_caps.as_deref().unwrap_or(&caps));
                if c.request_imeisv {
                    smc.set("IMEISV request", &[1]);
                }
                // EAP-AKA': the EAP-Success goes to the UE with the SMC (TS 24.501 5.4.2.2, TS 33.501 6.1.3.1 step 11)
                if let Some(eap) = self.ues.get_mut(&conn).and_then(|u| u.eap_success.take()) {
                    smc.set("EAP message", &eap);
                    smc.set("ABBA", &[0, 0]);
                }
                self.tx_slot(now, conn, SlotKind::Smc, &smc, 2, out);
            }
            Ok(None) | Err(_) => self.authentication_not_accepted(now, conn, auth, out),
        }
    }

    /// 5.4.1.3.5: with a 5G-GUTI identification fetch the SUCI and restart; with a SUCI send Authentication Reject.
    fn authentication_not_accepted(&mut self, now: u64, conn: u32, auth: &mut dyn AuthBackend, out: &mut AmfOut) {
        let _ = auth;
        let used_guti = self.ues.get(&conn).unwrap().used_guti;
        if used_guti {
            self.send_identity_request(now, conn, 1, out);
            return;
        }
        let m = NasMessage::mm(MT_AUTHENTICATION_REJECT);
        self.tx_mm(conn, &m, 0, out);
        if let Some(u) = self.ues.get_mut(&conn) {
            u.state = AmfState::Deregistered;
            u.slots.clear();
            u.attempt = None;
            u.reg_in_progress = false;
        }
        out.events.push(AmfEvent::AuthenticationRejected { conn });
    }

    fn on_auth_failure(&mut self, now: u64, conn: u32, m: &NasMessage, auth: &mut dyn AuthBackend, out: &mut AmfOut) {
        if !self.has_slot(conn, SlotKind::Auth) {
            self.status(conn, CAUSE_MSG_NOT_COMPATIBLE_STATE, out);
            return;
        }
        self.stop_slot(conn, SlotKind::Auth);
        let c = ie(m, "5GMM cause").first().copied().unwrap_or(0);
        let attempt = self.ues.get(&conn).unwrap().attempt.clone().unwrap();
        let id_str = self.ues.get(&conn).unwrap().id_str.clone();
        match c {
            cause::SYNCH_FAILURE => {
                let tries = {
                    let u = self.ues.get_mut(&conn).unwrap();
                    u.resync_tries += 1;
                    u.resync_tries
                };
                let auts: Option<[u8; 14]> = ie(m, "Authentication failure parameter").try_into().ok();
                // Two consecutive synch failures: terminate with Authentication Reject (5.4.1.3.7 f, note 4).
                if tries >= 2 || auts.is_none() {
                    self.authentication_reject(conn, out);
                    return;
                }
                self.start_auth(now, conn, &id_str, Some((attempt.rand, auts.unwrap())), auth, out);
            }
            cause::MAC_FAILURE | cause::NON_5G_AUTH_UNACCEPTABLE => {
                let used_guti = self.ues.get(&conn).unwrap().used_guti;
                if used_guti {
                    // First MAC failure: identification to learn the SUCI, then a new challenge.
                    self.send_identity_request(now, conn, 1, out);
                    if let Some(u) = self.ues.get_mut(&conn) {
                        u.used_guti = false;
                    }
                } else {
                    self.authentication_reject(conn, out);
                }
            }
            cause::NGKSI_IN_USE => {
                // Select a new ngKSI and send the same challenge (5.4.1.3.7 e).
                let ngksi_v = {
                    let u = self.ues.get_mut(&conn).unwrap();
                    u.ngksi_next = (u.ngksi_next + 1) % 7;
                    u.ngksi_next
                };
                let m = NasMessage::mm(MT_AUTHENTICATION_REQUEST)
                    .with("ngKSI", &[ngksi(false, ngksi_v)])
                    .with("Spare half octet", &[0])
                    .with("ABBA", &attempt.abba)
                    .with("Authentication parameter RAND", &attempt.rand)
                    .with("Authentication parameter AUTN", &attempt.autn);
                self.tx_slot(now, conn, SlotKind::Auth, &m, 0, out);
            }
            _ => self.authentication_reject(conn, out),
        }
    }

    fn authentication_reject(&mut self, conn: u32, out: &mut AmfOut) {
        let m = NasMessage::mm(MT_AUTHENTICATION_REJECT);
        self.tx_mm(conn, &m, 0, out);
        if let Some(u) = self.ues.get_mut(&conn) {
            u.state = AmfState::Deregistered;
            u.slots.clear();
            u.attempt = None;
            u.reg_in_progress = false;
        }
        out.events.push(AmfEvent::AuthenticationRejected { conn });
    }

    fn on_smc_complete(&mut self, now: u64, conn: u32, m: &NasMessage, sht: u8, out: &mut AmfOut) {
        if sht != SEC_INTEGRITY_CIPHERED_NEW_CTX || !self.has_slot(conn, SlotKind::Smc) {
            self.status(conn, CAUSE_MSG_NOT_COMPATIBLE_STATE, out);
            return;
        }
        self.stop_slot(conn, SlotKind::Smc);
        {
            let u = self.ues.get_mut(&conn).unwrap();
            u.sec = u.pending_sec.take();
            u.kgnb_count = 0;
        }
        // The container carries the full REGISTRATION REQUEST (4.4.6 a): it must name the authenticated UE.
        if let Some(c) = m.get("NAS message container") {
            if let Ok(full) = decode_message(c) {
                let orig = decode_message(&self.ues.get(&conn).unwrap().reg_req).ok();
                if full.msg_type != MT_REGISTRATION_REQUEST || orig.as_ref().is_some_and(|o| o.get("5GS mobile identity") != full.get("5GS mobile identity")) {
                    self.reject_registration(conn, CAUSE_PROTOCOL_ERROR, out);
                    return;
                }
                self.ues.get_mut(&conn).unwrap().reg_req = c.to_vec();
            }
        }
        self.send_registration_accept(now, conn, out);
    }

    fn on_smc_reject(&mut self, conn: u32, m: &NasMessage, out: &mut AmfOut) {
        if !self.has_slot(conn, SlotKind::Smc) {
            return;
        }
        self.stop_slot(conn, SlotKind::Smc);
        let c = ie(m, "5GMM cause").first().copied().unwrap_or(0);
        // 5.4.2.5: keep the old context, abort the procedure. A registration cannot continue.
        if let Some(u) = self.ues.get_mut(&conn) {
            u.pending_sec = None;
        }
        self.reject_registration(conn, if c == 0 { cause::SEC_MODE_REJECTED_UNSPECIFIED } else { c }, out);
    }

    fn send_registration_accept(&mut self, now: u64, conn: u32, out: &mut AmfOut) {
        // Service-based core: the Allowed NSSAI comes from Nnssf_NSSelection (TS 23.502 4.2.2.2.2 step 14 /
        // 4.2.2.2.3 step 3, TS 29.531 5.2.2.2.2). Park the accept until the NSSF answers (`slices_resume`).
        if self.sbi && !self.slices_ok.contains(&conn) {
            let requested = self.ues.get(&conn).and_then(|u| decode_message(&u.reg_req).ok()).and_then(|m| m.get("Requested NSSAI").and_then(|b| decode_nssai(b).ok())).unwrap_or_default();
            let supi = self.supi(conn).unwrap_or_default().to_string();
            self.trace.push(|| "NSSF selection pending".to_string());
            self.slices_pending.insert(conn);
            self.sbi_calls.push(SbiCall::SelectSlices { conn, supi, requested });
            return;
        }
        let c = self.cfg().clone();
        let (reg_type, realloc, have_guti, status_req, ul_data, follow_on) = {
            let u = self.ues.get(&conn).unwrap();
            let req = decode_message(&u.reg_req).ok();
            let status = req.as_ref().and_then(|m| m.get("PDU session status").map(|b| b.to_vec()));
            let ul_data = req.as_ref().and_then(|m| m.get("Uplink data status").map(psis_of_bitmap));
            let follow_on = req.as_ref().and_then(|m| m.get("5GS registration type")).and_then(|v| v.first()).is_some_and(|v| v & 0x08 != 0);
            (u.reg_type, c.realloc_guti, u.guti.is_some(), status, ul_data, follow_on)
        };
        // Service-based core, mobility/periodic update (TS 24.501 5.5.1.3.4): the SM contexts are at the SMF; the accept
        // waits for the owner's lookup and the user-plane activation of the Uplink data status PSIs.
        if self.sbi && reg_type != RegType::Initial && !self.react_ok.contains_key(&conn) {
            let supi = self.supi(conn).unwrap_or_default().to_string();
            let requested = ul_data.clone().unwrap_or_default();
            self.trace.push(|| format!("SM contexts / user-plane activation of {requested:?} pending"));
            self.react_pending.insert(conn);
            self.sbi_calls.push(SbiCall::Reactivate { conn, supi, requested, service: false, follow_on });
            return;
        }
        self.slices_ok.remove(&conn);
        let react = self.react_ok.remove(&conn);
        // SMS over NAS (TS 24.501 5.5.1.2.4): "SMS requested" = 5GS update type octet 3 bit 1 (9.11.3.9A) of the
        // REGISTRATION REQUEST; "SMS allowed" = 5GS registration result octet 3 bit 4 (9.11.3.6) when an SMSF serves us.
        let sms_req = self.ues.get(&conn).and_then(|u| decode_message(&u.reg_req).ok()).and_then(|m| m.get("5GS update type").and_then(|b| b.first().copied())).map_or(false, |b| b & 1 != 0);
        let sms_ok = sms_req && self.sms && self.sbi;
        if sms_ok {
            if self.sms_ues.insert(conn) {
                let supi = self.supi(conn).unwrap_or_default().to_string();
                self.sbi_calls.push(SbiCall::SmsActivate { conn, supi });
            }
        } else {
            self.sms_ues.remove(&conn);
        }
        let mut m = NasMessage::mm(MT_REGISTRATION_ACCEPT).with("5GS registration result", &[if sms_ok { 0x09 } else { 0x01 }]);
        let new = if realloc || !have_guti { Some(self.new_guti()) } else { None };
        if let Some(g) = new {
            if let Ok(id) = g.identity().and_then(|i| i.encode()) {
                m.set("5G-GUTI", &id);
            }
            let u = self.ues.get_mut(&conn).unwrap();
            u.old_guti = u.guti;
            u.guti = Some(g);
        }
        // TS 24.501 V19.8.0 5.5.1.2.4 / 5.5.1.3.4: the UE's Requested DRX parameters are answered with the Negotiated DRX
        // parameters (this AMF accepts the requested value); the value is the UE specific DRX of NGAP Paging and of the
        // Core Network Assistance Information for RRC INACTIVE
        let req_drx = decode_message(&self.ues[&conn].reg_req).ok().and_then(|r| r.get("Requested DRX parameters").and_then(|b| b.first().copied())).map(|v| v & 0x0f).filter(|v| (1..=4).contains(v));
        if let Some(d) = req_drx {
            m.set("Negotiated DRX parameters", &[d]);
            self.ues.get_mut(&conn).unwrap().drx = Some(d);
        }
        if let Ok(plmn) = Plmn::decode(&c.plmn) {
            if let Ok(t) = encode_tai_list(&[PartialTaiList::NonConsecutive { plmn, tacs: vec![c.tac] }]) {
                m.set("TAI list", &t);
            }
        }
        let nssai = self.allowed_nssai(conn);
        if let Ok(n) = encode_nssai(&nssai) {
            m.set("Allowed NSSAI", &n);
        }
        // TS 24.501 V19.8.0 5.5.1.2.4: the network informs the UE about IMS voice over PS session, emergency services etc. in
        // the 5GS network feature support IE
        if let Ok(f) = c.network_features.encode() {
            m.set("5GS network feature support", &f);
        }
        // Requested S-NSSAIs the NSSF did not allow (TS 24.501 5.5.1.2.4, IE 9.11.3.46).
        if let Some(r) = self.slices.get(&conn).filter(|r| !r.rejected.is_empty()) {
            m.set("Rejected NSSAI", &encode_rejected_nssai(&r.rejected));
        }
        // TS 24.501 V19.8.0 5.5.1.3.4: "The AMF shall include the Network slicing indication IE with the Network slicing
        // subscription change indication set to "Network slicing subscription changed" ... if the UDM has indicated that the
        // subscription data for network slicing has changed" (T3550 runs: the accept always waits for the COMPLETE here),
        // and "If the AMF has a new configured NSSAI for the current PLMN ... the AMF shall include the configured NSSAI"
        // (NOTE 13A: available after that indication): the NSSF's configuredNssai
        if self.supi(conn).is_some_and(|s| self.slicing_changed.contains(s.trim_start_matches("imsi-"))) {
            m.set("Network slicing indication", &[0x01]);
            if let Some(n) = self.slices.get(&conn).filter(|r| !r.configured.is_empty()).and_then(|r| encode_nssai(&r.configured).ok()) {
                m.set("Configured NSSAI", &n);
            }
            self.trace.push(|| "Registration Accept with the Network slicing subscription change indication".to_string());
        }
        m.set("T3512 value", &[c.t3512_code]);
        if status_req.is_some() {
            // the SMF's sessions: the owner's lookup in a service-based core, else the in-process 5GSM entity, which cannot
            // re-establish a user plane after an AN release: its sessions of the Uplink data status IE are reported inactive
            // (the UE releases them locally and establishes them again, the behaviour before mobility updates existed)
            let conn_sessions = match &react {
                Some(r) => r.sessions.clone(),
                None => self.smf.sessions.keys().filter(|k| k.0 == conn).map(|k| k.1).filter(|p| !ul_data.as_ref().is_some_and(|u| u.contains(p))).collect::<Vec<_>>(),
            };
            m.set("PDU session status", &psi_bitmap(&conn_sessions));
        }
        // 5.5.1.3.4 b) 2): result of the user-plane re-establishment for the PSIs of the Uplink data status IE (bit 1 = not
        // successful, 9.11.3.42). Without the SM-context lookup (in-process 5GSM entity) none was re-established.
        if let Some(req) = ul_data.as_ref().filter(|r| !r.is_empty()) {
            let failed: Vec<u8> = match &react {
                Some(r) => req.iter().copied().filter(|p| r.failed.contains(p) || !r.sessions.contains(p)).collect(),
                None => req.clone(),
            };
            m.set("PDU session reactivation result", &psi_bitmap(&failed));
        }
        self.tx_slot(now, conn, SlotKind::RegAccept, &m, 1, out);
        if let Some(u) = self.ues.get_mut(&conn) {
            u.state = AmfState::CommonProcedureInitiated;
        }
        out.events.push(AmfEvent::RegistrationAccepted { conn });
    }

    fn on_registration_complete(&mut self, conn: u32, out: &mut AmfOut) {
        if !self.stop_slot(conn, SlotKind::RegAccept) {
            self.status(conn, CAUSE_MSG_NOT_COMPATIBLE_STATE, out);
            return;
        }
        // the UE has the slicing change of its accept (5.5.1.3.4): a later accept no longer indicates it
        if let Some(s) = self.supi(conn).map(|s| s.trim_start_matches("imsi-").to_string()) {
            self.slicing_changed.remove(&s);
        }
        let u = self.ues.get_mut(&conn).unwrap();
        u.state = AmfState::Registered;
        u.reg_in_progress = false;
        u.old_guti = None;
        u.registered_once = true;
        out.events.push(AmfEvent::RegistrationComplete { conn });
    }

    // ---- deregistration ------------------------------------------------------------------------------

    fn on_dereg_request(&mut self, conn: u32, m: NasMessage, verified: bool, count: u32, smf: &mut dyn SmfBackend, out: &mut AmfOut) {
        let _ = (verified, count);
        let ty = ie(&m, "De-registration type").first().copied().unwrap_or(0);
        let switch_off = ty & 8 != 0;
        // Collision with a network-initiated de-registration (5.5.2.3.5 c): both complete; accept if not switch off.
        let net_pending = self.has_slot(conn, SlotKind::Dereg);
        // Registration in progress waiting for Complete: abort the registration (5.5.1.2.8 h).
        self.stop_slot(conn, SlotKind::RegAccept);
        self.stop_slot(conn, SlotKind::Dereg);
        // Common procedures in progress (5.4.2.7 c): abort and proceed with the UE initiated procedure.
        if let Some(u) = self.ues.get_mut(&conn) {
            u.slots.clear();
        }
        if !switch_off {
            let a = NasMessage::mm(MT_DEREGISTRATION_ACCEPT_UE_ORIG);
            let mode = u8::from(self.ues.get(&conn).is_some_and(|u| u.sec.is_some() && verified));
            self.tx_mm(conn, &a, mode, out);
        }
        let _ = net_pending;
        self.smf.release_ue(conn, smf);
        if let Some(u) = self.ues.get_mut(&conn) {
            u.state = AmfState::Deregistered;
            u.reg_in_progress = false;
        }
        self.deregistered(conn, out);
    }

    /// 5GMM-DEREGISTERED: the event for the owner and, with an SBA SMF, the release of the UE's SM contexts.
    fn deregistered(&mut self, conn: u32, out: &mut AmfOut) {
        if self.sbi {
            let supi = self.supi(conn).unwrap_or_default().to_string();
            self.sbi_calls.push(SbiCall::Deregistered { conn, supi });
        }
        out.events.push(AmfEvent::Deregistered { conn });
    }

    /// Network-initiated de-registration (5.5.2.3): `cause` per 9.11.3.2, `reregistration` per 9.11.3.20.
    pub fn network_deregister(&mut self, now: u64, conn: u32, reregistration: bool, cause_v: Option<u8>) -> AmfOut {
        let mut out = AmfOut::default();
        if !self.is_registered(conn) {
            return out;
        }
        let mut m = NasMessage::mm(MT_DEREGISTRATION_REQUEST_UE_TERM)
            .with("De-registration type", &[dereg_type_ie(false, reregistration, 1)])
            .with("Spare half octet", &[0]);
        if let Some(c) = cause_v {
            m.set("5GMM cause", &[c]);
        }
        self.tx_slot(now, conn, SlotKind::Dereg, &m, 1, &mut out);
        self.ues.get_mut(&conn).unwrap().state = AmfState::DeregisteredInitiated;
        out
    }

    fn on_dereg_accept(&mut self, conn: u32, smf: &mut dyn SmfBackend, out: &mut AmfOut) {
        if !self.stop_slot(conn, SlotKind::Dereg) {
            self.status(conn, CAUSE_MSG_NOT_COMPATIBLE_STATE, out);
            return;
        }
        self.smf.release_ue(conn, smf);
        if let Some(u) = self.ues.get_mut(&conn) {
            u.state = AmfState::Deregistered;
        }
        self.deregistered(conn, out);
    }

    // ---- service request -----------------------------------------------------------------------------

    /// Send AUTHENTICATION RESULT (TS 24.501 §5.4.1.3.4 / §8.2.3, NAS-059) carrying EAP-Success + ABBA.
    pub fn send_authentication_result(&mut self, conn: u32, ngksi: u8, eap_success: &[u8], abba: &[u8], out: &mut AmfOut) {
        let mut m = NasMessage::mm(MT_AUTHENTICATION_RESULT)
            .with("ngKSI", &[ngksi & 0x0f])
            .with("EAP message", eap_success);
        if !abba.is_empty() {
            m.set("ABBA", abba);
        }
        self.tx_mm(conn, &m, 0, out);
    }

    /// Derive refreshed `K_AMF'` on re-authentication / mobility key refresh (TS 33.501 §6.9.4.1, SEC-009).
    pub fn refresh_nas_keys_on_reauth(&mut self, conn: u32, ul_count: u32) -> Option<[u8; 32]> {
        let cur = self.k_amf(conn)?;
        Some(crate::kdf5g::k_amf_prime(&cur, 0x01, ul_count))
    }

    fn service_reject(&mut self, conn: u32, cause_v: u8, out: &mut AmfOut) {
        let m = NasMessage::mm(MT_SERVICE_REJECT).with("5GMM cause", &[cause_v]);
        self.tx_mm(conn, &m, 0, out);
        out.events.push(AmfEvent::ServiceRejected { conn, cause: cause_v });
    }

    fn on_service_request(&mut self, now: u64, conn: u32, m: NasMessage, verified: bool, count: u32, out: &mut AmfOut) {
        let _ = now;
        // A SERVICE REQUEST must be integrity protected with a context the AMF holds (5.6.1.4); otherwise #9.
        let registered = self.ues.get(&conn).is_some_and(|u| u.state == AmfState::Registered && u.sec.is_some());
        if !verified || !registered {
            self.service_reject(conn, cause::UE_IDENTITY_NOT_DERIVED, out);
            return;
        }
        if MobileIdentity::decode(ie(&m, "5G-S-TMSI")).is_err() {
            self.service_reject(conn, CAUSE_INVALID_MANDATORY_INFO, out);
            return;
        }
        let have_status = m.get("PDU session status").is_some();
        // 5.6.1.4.1: the user plane of the Uplink data status PSIs is re-established by the SMF; the SERVICE ACCEPT carries the
        // PDU session reactivation result for them (9.11.3.42)
        let ul_data = m.get("Uplink data status").map(psis_of_bitmap).unwrap_or_default();
        {
            // K_gNB of this NAS connection: uplink NAS COUNT of the SERVICE REQUEST (TS 33.501 A.9)
            let u = self.ues.get_mut(&conn).unwrap();
            u.kgnb_count = count;
        }
        if self.sbi {
            // Service-based core: the PDU sessions are at the SMF (TS 23.502 V19.9.0 4.2.3.2 steps 4-11: Nsmf_PDUSession
            // UpdateSMContext upCnxState ACTIVATING per PSI); the accept waits for the owner (`reactivation_resume`)
            let supi = self.supi(conn).unwrap_or_default().to_string();
            self.trace.push(|| format!("service request: SM contexts / user-plane activation of {ul_data:?} pending"));
            self.service_pending.insert(conn, (have_status, ul_data.clone()));
            self.sbi_calls.push(SbiCall::Reactivate { conn, supi, requested: ul_data, service: true, follow_on: false });
            return;
        }
        self.send_service_accept(conn, have_status, &ul_data, None, out);
    }

    /// SERVICE ACCEPT (TS 24.501 V19.8.0 5.6.1.4.1, 8.2.18) with the PDU session status IE (9.11.3.44) when the request had one
    /// and the PDU session reactivation result IE (9.11.3.42) for the Uplink data status PSIs `ul_data`. `react`: the owner's SM
    /// context lookup / user-plane activation of a service-based core; without it the in-process 5GSM entity answers, which
    /// cannot re-establish a user plane after an AN release: its sessions of the Uplink data status IE are reported inactive
    /// (the UE releases them locally and establishes them again), as for the mobility registration update.
    fn send_service_accept(&mut self, conn: u32, have_status: bool, ul_data: &[u8], react: Option<&Reactivation>, out: &mut AmfOut) {
        let mut a = NasMessage::mm(MT_SERVICE_ACCEPT);
        if have_status {
            let sessions: Vec<u8> = match react {
                Some(r) => r.sessions.clone(),
                None => self.smf.sessions.keys().filter(|k| k.0 == conn).map(|k| k.1).filter(|p| !ul_data.contains(p)).collect(),
            };
            a.set("PDU session status", &psi_bitmap(&sessions));
        }
        if !ul_data.is_empty() {
            let failed: Vec<u8> = match react {
                Some(r) => ul_data.iter().copied().filter(|p| r.failed.contains(p) || !r.sessions.contains(p)).collect(),
                None => ul_data.to_vec(),
            };
            a.set("PDU session reactivation result", &psi_bitmap(&failed));
        }
        self.tx_mm(conn, &a, 1, out);
        out.events.push(AmfEvent::ServiceAccepted { conn });
    }

    // ---- configuration update / GUTI reallocation / notification ---------------------------------------

    /// Generic UE configuration update (5.4.4.2) with an optional new 5G-GUTI (GUTI reallocation, 5.4.4.1) and the
    /// "registration requested" bit; the acknowledgement bit is always set so T3555 runs.
    /// UE Configuration Update after a change of the subscribed S-NSSAIs (TS 24.501 V19.8.0 5.4.4.2): the Network slicing
    /// indication with "Network slicing subscription changed" (9.11.3.36, NSSCI bit 1) and "registration requested", no
    /// allowed NSSAI (the UE registers again and the registration gets the new one); on its completion the AMF releases the
    /// N1 NAS signalling connection.
    /// The UDM reported a change of the subscribed network slicing data of `supi` (TS 23.502 V19.9.0 4.2.4.2): remembered for
    /// the next Registration Accept (TS 24.501 V19.8.0 5.5.1.3.4), also for a UE in 5GMM-IDLE.
    pub fn mark_slicing_changed(&mut self, supi: &str) {
        self.slicing_changed.insert(supi.trim_start_matches("imsi-").to_string());
    }

    pub fn slicing_change_update(&mut self, now: u64, conn: u32) -> AmfOut {
        let mut out = AmfOut::default();
        if let Some(s) = self.supi(conn).map(str::to_string) {
            self.mark_slicing_changed(&s);
        }
        if !self.is_registered(conn) {
            return out;
        }
        let m = NasMessage::mm(MT_CONFIGURATION_UPDATE_COMMAND).with("Configuration update indication", &[1 | (1 << 1)]).with("Network slicing indication", &[0x01]);
        if let Some(u) = self.ues.get_mut(&conn) {
            u.release_after_ucu = true;
        }
        self.tx_slot(now, conn, SlotKind::ConfigUpdate, &m, 1, &mut out);
        out
    }

    pub fn configuration_update(&mut self, now: u64, conn: u32, realloc_guti: bool, registration_requested: bool) -> AmfOut {
        let mut out = AmfOut::default();
        if !self.is_registered(conn) {
            return out;
        }
        let mut m = NasMessage::mm(MT_CONFIGURATION_UPDATE_COMMAND).with("Configuration update indication", &[1 | (u8::from(registration_requested) << 1)]);
        if realloc_guti {
            let g = self.new_guti();
            if let Ok(id) = g.identity().and_then(|i| i.encode()) {
                m.set("5G-GUTI", &id);
            }
            let u = self.ues.get_mut(&conn).unwrap();
            u.old_guti = u.guti;
            u.guti = Some(g);
        }
        self.tx_slot(now, conn, SlotKind::ConfigUpdate, &m, 1, &mut out);
        out
    }

    fn on_config_complete(&mut self, conn: u32, out: &mut AmfOut) {
        if !self.stop_slot(conn, SlotKind::ConfigUpdate) {
            self.status(conn, CAUSE_MSG_NOT_COMPATIBLE_STATE, out);
            return;
        }
        if let Some(u) = self.ues.get_mut(&conn) {
            u.old_guti = None;
            // TS 24.501 V19.8.0 5.4.4.2: "registration requested" with the Network slicing indication (and no emergency PDU
            // session) -> "the AMF shall initiate the release of the N1 NAS signalling connection"
            if core::mem::take(&mut u.release_after_ucu) {
                out.events.push(AmfEvent::ReleaseConnection { conn });
            }
        }
        out.events.push(AmfEvent::Guti { conn });
    }

    /// NOTIFICATION (5.6.3) with T3565.
    pub fn notify(&mut self, now: u64, conn: u32, access_type: u8) -> AmfOut {
        let mut out = AmfOut::default();
        if !self.is_registered(conn) {
            return out;
        }
        let m = NasMessage::mm(MT_NOTIFICATION).with("Access type", &[access_type & 3]).with("Spare half octet", &[0]);
        self.tx_slot(now, conn, SlotKind::Notification, &m, 1, &mut out);
        out
    }

    // ---- 5GSM ----------------------------------------------------------------------------------------

    fn wrap_dl(&mut self, conn: u32, tx: &SmTx, out: &mut AmfOut) {
        let m = NasMessage::mm(MT_DL_NAS_TRANSPORT).with("Payload container type", &[1]).with("Spare half octet", &[0]).with("Payload container", &tx.payload).with("PDU session ID", &[tx.pdu_session_id]);
        let plain = m.encode().unwrap_or_default();
        self.trace.push(|| "TX DL NAS transport".to_string());
        self.trace.push_plain(&plain);
        let pdu = self.protect_for(conn, &plain, 1);
        out.down.push(Down { conn, pdu, kind: DownKind::Sm { pdu_session_id: tx.pdu_session_id, msg_type: tx.msg_type } });
    }

    fn drain_smf_trace(&mut self) {
        if self.trace.enabled {
            let v = self.smf.trace.take();
            self.trace.entries.extend(v);
        }
    }

    fn sm_out(&mut self, v: Vec<SmfTx>, out: &mut AmfOut) {
        self.drain_smf_trace();
        for x in v {
            self.wrap_dl(x.ue, &x.tx, out);
        }
        for (ue, ev) in core::mem::take(&mut self.smf.events) {
            out.events.push(AmfEvent::Sm { conn: ue, event: ev });
        }
    }

    fn on_ul_transport(&mut self, now: u64, conn: u32, m: &NasMessage, smf: &mut dyn SmfBackend, out: &mut AmfOut) {
        if !self.is_registered(conn) {
            self.status(conn, CAUSE_MSG_NOT_COMPATIBLE_STATE, out);
            return;
        }
        let ty = ie(m, "Payload container type").first().copied().unwrap_or(0);
        if ty == 2 && self.sms_ues.contains(&conn) {
            let supi = self.supi(conn).unwrap_or_default().to_string();
            let payload = ie(m, "Payload container").to_vec();
            self.trace.push(|| "UL NAS transport (SMS): CP-PDU forwarded to the SMSF".to_string());
            self.sbi_calls.push(SbiCall::SmsUplink { conn, supi, payload });
            return;
        }
        if ty != 1 {
            // Only N1 SM information is supported; others get a 5GMM status.
            self.status(conn, CAUSE_MSG_NOT_COMPATIBLE_STATE, out);
            return;
        }
        let id = ie(m, "PDU session ID").first().copied().unwrap_or(0);
        let rt = m.get("Request type").and_then(|b| b.first().copied());
        let dnn = m.get("DNN").map(|d| d.to_vec());
        let payload = ie(m, "Payload container").to_vec();
        if self.sbi {
            // TS 24.501 5.4.5.2.2 / TS 23.502 4.3.2.2.1 step 1-3: the AMF forwards the 5GSM message to the SMF
            // (Nsmf_PDUSession_CreateSMContext / UpdateSMContext), with the S-NSSAI and DNN of the transport.
            let supi = self.supi(conn).unwrap_or_default().to_string();
            let snssai = m.get("S-NSSAI").and_then(|b| Snssai::decode(b).ok());
            let dnn = dnn.and_then(|d| decode_dnn(&d).ok());
            self.trace.push(|| format!("UL NAS transport PSI {id}: 5GSM forwarded to the SMF"));
            self.sbi_calls.push(SbiCall::SmUplink { conn, supi, psi: id, request_type: rt.map(|r| r & 0x07), snssai, dnn, payload });
            return;
        }
        let v = self.smf.on_ul(now, conn, id, rt, dnn.as_deref(), &payload, smf);
        self.sm_out(v, out);
    }

    /// Network-requested PDU session modification (6.3.2) for `conn`.
    pub fn network_modify_session(&mut self, now: u64, conn: u32, id: u8, nm: &NetModify) -> AmfOut {
        let mut out = AmfOut::default();
        if let Ok(x) = self.smf.network_modify(now, conn, id, nm) {
            self.sm_out(vec![x], &mut out);
        }
        out
    }

    /// Network-requested PDU session release (6.3.3) for `conn`.
    pub fn network_release_session(&mut self, now: u64, conn: u32, id: u8, cause_v: u8) -> AmfOut {
        let mut out = AmfOut::default();
        if let Ok(x) = self.smf.network_release(now, conn, id, cause_v) {
            self.sm_out(vec![x], &mut out);
        }
        out
    }

    // ---- connection and timers -----------------------------------------------------------------------

    /// Lower layer failure / N1 release for `conn`. Procedures in progress are aborted; the context of a
    /// registered UE is kept for the next initial message (5GMM-IDLE).
    pub fn connection_released(&mut self, conn: u32) {
        self.react_pending.remove(&conn);
        self.react_ok.remove(&conn);
        self.service_pending.remove(&conn);
        let Some(mut u) = self.ues.remove(&conn) else { return };
        let accept_pending = u.slots.iter().any(|s| s.kind == SlotKind::RegAccept);
        u.slots.clear();
        u.attempt = None;
        u.pending_auth = None;
        u.pending_sec = None;
        // 5.5.1.2.8 a: Registration Accept sent but no Complete: AMF enters 5GMM-REGISTERED (both GUTIs valid).
        if accept_pending || u.state == AmfState::Registered {
            u.state = AmfState::Registered;
            u.reg_in_progress = false;
        }
        if u.state == AmfState::Registered && u.sec.is_some() {
            if let Some(g) = u.guti {
                if let Some(o) = u.old_guti {
                    self.idle.insert(o.tmsi, Idle { ue: u.clone() });
                }
                self.idle.insert(g.tmsi, Idle { ue: u });
            }
        }
    }

    /// Run all retransmission timers.
    pub fn poll(&mut self, now: u64, smf: &mut dyn SmfBackend) -> AmfOut {
        let mut out = AmfOut::default();
        let conns: Vec<u32> = self.ues.keys().copied().collect();
        for conn in conns {
            let n_slots = self.ues.get(&conn).map_or(0, |u| u.slots.len());
            for i in (0..n_slots).rev() {
                let Some(u) = self.ues.get_mut(&conn) else { break };
                if i >= u.slots.len() || !u.slots[i].timer.poll(now) {
                    continue;
                }
                let (kind, n, plain, mode) = (u.slots[i].kind, u.slots[i].timer.expiries, u.slots[i].plain.clone(), u.slots[i].mode);
                let dur = u.slots[i].dur;
                let (name, _) = kind.timer(&super::ntn::NasTimerSet::TERRESTRIAL);
                self.trace.push(|| format!("EXPIRY {name} #{n}"));
                if n < MAX_EXPIRIES {
                    let pdu = self.protect_for(conn, &plain, mode);
                    let mt = peek(&plain).map_or(0, |p| p.1);
                    self.trace.push(|| format!("TX {}", mm_name(mt)));
                    out.down.push(Down { conn, pdu, kind: DownKind::Nas });
                    self.trace.push(|| format!("START {name}"));
                    if let Some(u) = self.ues.get_mut(&conn) {
                        u.slots[i].timer.start(now, dur);
                    }
                } else {
                    self.abort_on_fifth_expiry(conn, kind, &mut out);
                }
            }
        }
        let v = self.smf.poll(now, smf);
        self.sm_out(v, &mut out);
        out
    }

    fn abort_on_fifth_expiry(&mut self, conn: u32, kind: SlotKind, out: &mut AmfOut) {
        self.stop_slot_silent(conn, kind);
        let supi = self.supi(conn).unwrap_or_default().to_string();
        let Some(u) = self.ues.get_mut(&conn) else { return };
        match kind {
            // 5.4.1.3.7 b, 5.4.2.7 b, 5.4.3.6 b: abort the procedure and any ongoing 5GMM procedure, release N1.
            SlotKind::Auth | SlotKind::Smc | SlotKind::Identity => {
                u.state = AmfState::Deregistered;
                u.reg_in_progress = false;
                u.attempt = None;
                u.pending_sec = None;
                u.slots.clear();
                out.events.push(AmfEvent::ReleaseConnection { conn });
            }
            // 5.5.1.2.8 c: abort; the AMF enters 5GMM-REGISTERED, old and new GUTI both valid.
            SlotKind::RegAccept => {
                u.state = AmfState::Registered;
                u.reg_in_progress = false;
            }
            // 5.5.2.3.5 a: abort, 5GMM-DEREGISTERED.
            SlotKind::Dereg => {
                u.state = AmfState::Deregistered;
                if self.sbi {
                    self.sbi_calls.push(SbiCall::Deregistered { conn, supi });
                }
                out.events.push(AmfEvent::Deregistered { conn });
            }
            SlotKind::ConfigUpdate | SlotKind::Notification => {}
        }
    }

    fn stop_slot_silent(&mut self, conn: u32, kind: SlotKind) {
        if let Some(u) = self.ues.get_mut(&conn) {
            u.slots.retain(|s| s.kind != kind);
        }
    }
}
