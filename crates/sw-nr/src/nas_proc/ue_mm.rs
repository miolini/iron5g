//! UE 5GMM state machine (TS 24.501 clause 5; timers of table 10.2.1).
//!
//! Implemented procedures: initial / mobility / periodic registration (5.5.1), UE-initiated and network-initiated
//! de-registration (5.5.2), service request (5.6.1), primary authentication with 5G AKA incl. the MAC/synch/non-5G
//! failures (5.4.1.3), NAS security mode control with bidding-down check (5.4.2), identification (5.4.3), generic UE
//! configuration update with 5G-GUTI reallocation (5.4.4), notification (5.6.3), 5GMM status (5.3.3) and the 5GSM
//! transport of [`super::sm::UeSm`]. The clock is the caller's: every entry point takes `now` in milliseconds.

#[allow(unused_imports)]
use crate::prelude::*;

use super::sec::Sec5g;
use super::sm::{PduState, SmEvent, SmTx, UeSm};
use super::*;
use crate::aka::{CardAuth, UsimPort};
use crate::eap_aka;
use crate::crypto::sha256;
use crate::nas::InitialRegistrationIdentity;
use crate::nas_auth::{AuthenticationOutcome, AuthenticationRequest};
use crate::nas_mm::*;
use crate::nas_security::{NasAlgorithms, DIR_UPLINK};
use crate::nas_session::PduSessionType;
use crate::suci::{conceal, msin_to_scheme_input, ProtectionScheme};

/// 5GMM main states (24.501 5.1.3.2.1.1) with the sub-states that matter to the procedures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum MmState {
    Null,
    Deregistered(DeregSub),
    RegisteredInitiated,
    Registered(RegSub),
    DeregisteredInitiated,
    ServiceRequestInitiated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum DeregSub {
    NormalService,
    AttemptingRegistration,
    PlmnSearch,
    LimitedService,
    /// USIM invalid (5U3 after authentication reject / illegal UE).
    NoSupi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RegSub {
    NormalService,
    AttemptingRegistrationUpdate,
    NonAllowedService,
}

/// 5GS update status (24.501 5.1.3.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum UpdateStatus {
    U1Updated,
    U2NotUpdated,
    U3RoamingNotAllowed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ConnMode {
    Idle,
    Connected,
}

/// SUCI protection configuration read from the USIM (TS 33.501 C.2): home network public key and the seed from which
/// per-SUCI ephemeral keys are derived (no_std: the caller provides the entropy).
#[derive(Debug, Clone)]
pub struct SuciConfig {
    pub scheme: ProtectionScheme,
    pub hn_key_id: u8,
    pub hn_public: Vec<u8>,
    pub eph_seed: [u8; 32],
}

#[derive(Clone)]
pub struct UeConfig {
    pub identity: InitialRegistrationIdentity,
    /// 5G-EA and 5G-IA capability octets (EA0..EA3 in bits 8..5).
    pub sec_caps: [u8; 2],
    /// `None`: null scheme (as configured by the USIM when no home network key is provisioned).
    pub suci: Option<SuciConfig>,
    pub requested_nssai: Vec<Snssai>,
    pub imeisv: Option<Vec<u8>>,
    pub imei: Option<Vec<u8>>,
    /// Current TAC of the serving cell (3 octets) for the "last visited registered TAI" IE.
    pub tac: [u8; 3],
    /// S-NSSAI of the UL NAS TRANSPORT of a PDU session establishment (TS 24.501 8.2.10, 9.11.2.8).
    pub pdu_snssai: Snssai,
    /// DNN of the UE-requested PDU session (`UeNas::request_pdu_session_of_type`).
    pub dnn: String,
    /// Requested DRX parameters of the REGISTRATION REQUEST (TS 24.501 V19.8.0 9.11.3.2A DRX value: 1..4 = T 32 / 64 / 128 /
    /// 256 frames); `None`: not requested (the cell default applies).
    pub requested_drx: Option<u8>,
}

impl UeConfig {
    pub fn new(identity: InitialRegistrationIdentity) -> UeConfig {
        UeConfig {
            identity,
            sec_caps: [0xf0, 0xf0],
            suci: None,
            requested_nssai: vec![Snssai::new(1, None)],
            imeisv: None,
            imei: None,
            tac: [0, 0, 1],
            pdu_snssai: Snssai::new(1, None),
            dnn: "internet".into(),
            requested_drx: None,
        }
    }
}

/// What the UE 5GMM tells the layers around it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UeEvent {
    Registered,
    RegistrationRejected(u8),
    RegistrationAborted,
    Deregistered,
    NetworkDeregistration { cause: Option<u8>, reregister: bool },
    AuthenticationRejected,
    ServiceAccepted,
    ServiceRejected(u8),
    GutiChanged,
    /// Release the N1 NAS signalling connection (ask RRC to release locally).
    ReleaseConnection,
    NetworkFalse,
    Sm(SmEvent),
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
enum Proc {
    None,
    Registration { kind: RegType },
    Dereg { switch_off: bool },
    Service { service_type: u8 },
}

pub struct UeMm {
    pub(crate) cfg: UeConfig,
    usim: Box<dyn UsimPort>,
    pub state: MmState,
    pub conn: ConnMode,
    pub update_status: UpdateStatus,
    pub sec: Option<Sec5g>,
    pub guti: Option<Guti5g>,
    pub tai_list: Vec<u8>,
    pub last_tai: Option<[u8; 6]>,
    pub allowed_nssai: Vec<Snssai>,
    /// Configured NSSAI of the current PLMN from the network (REGISTRATION ACCEPT / CONFIGURATION UPDATE COMMAND, TS 24.501
    /// V19.8.0 4.6.2.2); empty until one is received
    pub configured_nssai: Vec<Snssai>,
    pub reg_attempts: u8,
    pub sr_attempts: u8,
    proc: Proc,
    last_reg_type: RegType,
    /// The registration request as last sent in full (cleartext + non-cleartext IEs), for the SMC container.
    full_reg_request: Vec<u8>,
    // timers
    pub t3510: Timer,
    pub t3511: Timer,
    pub t3502: Timer,
    pub t3512: Timer,
    pub t3516: Timer,
    pub t3517: Timer,
    pub t3519: Timer,
    pub t3520: Timer,
    pub t3521: Timer,
    pub t3525: Timer,
    pub t3346: Timer,
    pub t3502_ms: u64,
    pub t3512_ms: u64,
    /// Upper-layer signalling pending (e.g. an SMS over NAS to send): the next REGISTRATION REQUEST sets the Follow-on request
    /// indicator to "Follow-on request pending" (TS 24.501 V19.8.0 9.11.3.7) and the AMF keeps the connection (5.5.1.3.4).
    pub follow_on_request: bool,
    /// Negotiated DRX parameters of the last REGISTRATION ACCEPT (DRX value 1..4, TS 24.501 V19.8.0 5.5.1.2.4 / 9.11.3.2A):
    /// the UE specific DRX cycle T of TS 38.304 7.1.
    pub negotiated_drx: Option<u8>,
    // auth
    rand_res: Option<([u8; 16], [u8; 16])>,
    /// K_AMF of the last EAP-AKA' authentication (TS 33.501 6.1.3.1: K_AUSF = EMSK[0..32] -> K_SEAF -> K_AMF), used by
    /// the following SMC instead of the USIM's 5G-AKA K_AMF.
    eap_kamf: Option<[u8; 32]>,
    /// Last EAP-AKA' challenge and the answer to it (a retransmitted AUTHENTICATION REQUEST gets the same answer).
    eap_last: Option<(Vec<u8>, Vec<u8>)>,
    last_auth_ngksi: u8,
    auth_pending_kamf: bool,
    /// Retransmission timers stopped by an authentication failure, to restart on a valid challenge.
    stopped_retx: bool,
    suci_counter: u64,
    stored_suci: Option<MobileIdentity>,
    pub usim_invalid: bool,
    /// Uplink NAS COUNT used to derive K_gNB (TS 33.501 A.9).
    pub kgnb_count: u32,
    /// This NAS entity runs over non-3GPP access (an N3IWF client, docs/n3iwf.md): BEARER 0x02, K_N3IWF instead of K_gNB.
    pub non3gpp: bool,
    pub sm: UeSm,
    pub events: Vec<UeEvent>,
    pub trace: Trace,
    /// Initiate a registration after the current procedure ended (re-registration required, configuration update RED).
    pending_registration: Option<RegType>,
    /// Registration requested by a CONFIGURATION UPDATE COMMAND: started once the N1 NAS signalling connection is released
    /// (TS 24.501 V19.8.0 5.4.4.3).
    register_after_release: bool,
    /// WP-NTN07: satellite access state (timer set latched at procedure start, GNSS hold, #78 list), see `nas_proc::ntn`.
    pub ntn: super::ntn::UeNtn,
    /// Request SMS over NAS at registration ("SMS requested", 5GS update type octet 3 bit 1, TS 24.501 9.11.3.9A).
    pub sms_requested: bool,
    /// "SMS allowed" of the last REGISTRATION ACCEPT (5GS registration result octet 3 bit 4, 9.11.3.6).
    pub sms_allowed: bool,
    /// 5GS network feature support of the last REGISTRATION ACCEPT (content octets, TS 24.501 V19.8.0 9.11.3.5; empty when the
    /// accept had none): the IMS voice over PS session indicator etc. for the upper layers (5.5.1.2.4 / 5.5.1.3.4)
    pub network_features: Vec<u8>,
    /// CP-PDUs of DL NAS TRANSPORT messages with payload container type SMS (TS 24.501 5.4.5.3.3), for the SMS entity.
    pub sms_in: Vec<Vec<u8>>,
    /// PSIs for the Uplink data status IE (9.11.3.57) of the next mobility registration update (5.5.1.3.2; set by
    /// [`UeMm::start_mobility_registration`], cleared by the accept).
    pub ul_data_status: Vec<u8>,
    /// PSIs the last REGISTRATION ACCEPT reported in its PDU session reactivation result IE (9.11.3.42) as not
    /// re-established (the sessions stay; their user plane is not up).
    pub reactivation_failed: Vec<u8>,
}

impl UeMm {
    pub fn new(cfg: UeConfig, usim: Box<dyn UsimPort>) -> UeMm {
        UeMm {
            cfg,
            usim,
            state: MmState::Deregistered(DeregSub::NormalService),
            conn: ConnMode::Idle,
            update_status: UpdateStatus::U2NotUpdated,
            sec: None,
            guti: None,
            tai_list: Vec::new(),
            last_tai: None,
            allowed_nssai: Vec::new(),
            configured_nssai: Vec::new(),
            reg_attempts: 0,
            sr_attempts: 0,
            proc: Proc::None,
            last_reg_type: RegType::Initial,
            full_reg_request: Vec::new(),
            t3510: Timer::default(),
            t3511: Timer::default(),
            t3502: Timer::default(),
            t3512: Timer::default(),
            t3516: Timer::default(),
            t3517: Timer::default(),
            t3519: Timer::default(),
            t3520: Timer::default(),
            t3521: Timer::default(),
            t3525: Timer::default(),
            t3346: Timer::default(),
            t3502_ms: t::T3502_DEFAULT,
            t3512_ms: t::T3512_DEFAULT,
            follow_on_request: false,
            negotiated_drx: None,
            rand_res: None,
            eap_kamf: None,
            eap_last: None,
            last_auth_ngksi: 7,
            auth_pending_kamf: false,
            stopped_retx: false,
            suci_counter: 0,
            stored_suci: None,
            usim_invalid: false,
            kgnb_count: 0,
            non3gpp: false,
            sm: UeSm::new(),
            events: Vec::new(),
            trace: Trace::default(),
            pending_registration: None,
            register_after_release: false,
            ntn: super::ntn::UeNtn::default(),
            ul_data_status: Vec::new(),
            reactivation_failed: Vec::new(),
            sms_requested: false,
            sms_allowed: false,
            network_features: Vec::new(),
            sms_in: Vec::new(),
        }
    }

    /// UL NAS TRANSPORT with payload container type SMS carrying `cp` (a CP-PDU, TS 24.011; TS 24.501 5.4.5.2.2,
    /// 8.2.10). `None` unless registered with SMS allowed and a NAS security context.
    pub fn sms_uplink(&mut self, cp: &[u8]) -> Option<Vec<u8>> {
        if !self.sms_allowed || self.sec.is_none() || !matches!(self.state, MmState::Registered(_)) {
            return None;
        }
        let m = NasMessage::mm(MT_UL_NAS_TRANSPORT).with("Payload container type", &[2]).with("Payload container", cp);
        Some(self.out_protected(&m))
    }

    /// Change the configuration (requested NSSAI, PDU session S-NSSAI/DNN) before the procedures that use it start.
    pub fn config_mut(&mut self) -> &mut UeConfig {
        &mut self.cfg
    }

    pub fn config(&self) -> &UeConfig {
        &self.cfg
    }

    pub fn set_trace(&mut self, on: bool) {
        self.trace.enabled = on;
        self.sm.trace.enabled = on;
    }

    /// Trace entries of the 5GMM and 5GSM entities in emission order.
    pub fn take_trace(&mut self) -> Vec<String> {
        self.drain_sm_trace();
        self.trace.take()
    }

    /// K_N3IWF over non-3GPP access (TS 33.501 A.9): the MSK of the final IKE_AUTH towards the N3IWF.
    pub fn k_n3iwf(&self) -> Option<[u8; 32]> {
        self.sec.as_ref().map(|s| crate::kdf5g::k_n3iwf(s.k_amf(), self.kgnb_count))
    }

    /// K_gNB for the AS security context established by the last NAS COUNT trigger.
    pub fn k_gnb(&self) -> Option<[u8; 32]> {
        if self.non3gpp {
            return self.k_n3iwf();
        }
        self.sec.as_ref().map(|s| crate::kdf5g::k_gnb(s.k_amf(), self.kgnb_count)).or_else(|| self.auth_k_amf().map(|k| crate::kdf5g::k_gnb(&k, 0)))
    }

    /// K_AMF of the current NAS security context: the root of the NH chain for vertical K_gNB* derivation (TS 33.501
    /// 6.9.2.1.1, A.10), used by RRC at an RRCReestablishment / handover with a new nextHopChainingCount.
    pub fn k_amf(&self) -> Option<[u8; 32]> {
        self.sec.as_ref().map(|s| *s.k_amf()).or_else(|| self.auth_k_amf())
    }

    /// K_AMF of the last authentication: EAP-AKA' (ME-derived) or 5G-AKA (the USIM port's).
    fn auth_k_amf(&self) -> Option<[u8; 32]> {
        self.eap_kamf.or_else(|| self.usim.k_amf())
    }

    pub fn is_registered(&self) -> bool {
        matches!(self.state, MmState::Registered(_) | MmState::ServiceRequestInitiated | MmState::DeregisteredInitiated)
    }

    /// Access reported by the lower layers (RRC: SIB19 present, RAT type NR(GEO)/NR(MEO)/...). The matching NAS timer
    /// set (tables 10.2.1/10.3.1) is calculated at the start of the next NAS procedure and not re-calculated until
    /// the procedure ends (TS 24.501 4.23.3); with no procedure running it is latched immediately.
    pub fn set_access(&mut self, a: super::ntn::AccessInfo) {
        self.ntn.access = a;
        if matches!(self.proc, Proc::None) {
            self.ntn.latch();
        }
    }

    /// The lower layers delay transmission of the next initial UL NAS message (GNSS fix, TS 24.501 5.1.1 NOTE: up to
    /// 100 s in the cold state): its retransmission timer (T3510/T3517/T3521) is started by [`UeMm::tx_released`]
    /// when the message is actually transmitted, not when it is handed down.
    pub fn set_tx_hold(&mut self, hold: bool) {
        self.ntn.tx_hold = hold;
    }

    /// The lower layers transmitted the initial UL NAS message: start the retransmission timer that was held.
    pub fn tx_released(&mut self, now: u64) {
        self.ntn.tx_hold = false;
        match self.ntn.held.take() {
            Some(super::ntn::HeldTimer::T3510) => self.start_t3510(now),
            Some(super::ntn::HeldTimer::T3517) => self.start_t3517(now),
            Some(super::ntn::HeldTimer::T3521) => self.start_t3521(now),
            None => {}
        }
    }

    fn start_t3510(&mut self, now: u64) {
        if self.ntn.tx_hold {
            self.ntn.held = Some(super::ntn::HeldTimer::T3510);
            return;
        }
        self.t3510.start(now, self.ntn.timers.t3510);
        self.trace.push(|| "START T3510".to_string());
    }

    fn start_t3517(&mut self, now: u64) {
        if self.ntn.tx_hold {
            self.ntn.held = Some(super::ntn::HeldTimer::T3517);
            return;
        }
        self.t3517.start(now, self.ntn.timers.t3517);
        self.trace.push(|| "START T3517".to_string());
    }

    fn start_t3521(&mut self, now: u64) {
        if self.ntn.tx_hold {
            self.ntn.held = Some(super::ntn::HeldTimer::T3521);
            return;
        }
        self.t3521.start(now, self.ntn.timers.t3521);
        self.trace.push(|| "START T3521".to_string());
    }

    pub fn take_events(&mut self) -> Vec<UeEvent> {
        core::mem::take(&mut self.events)
    }

    fn set_state(&mut self, s: MmState) {
        if self.state != s {
            self.trace.push(|| format!("STATE {s:?}"));
        }
        self.state = s;
    }

    // ---- identity ------------------------------------------------------------------------------------

    fn home_plmn(&self) -> Plmn {
        Plmn::new(self.cfg.identity.mcc, &self.cfg.identity.mnc).unwrap_or(Plmn { mcc: [0, 0, 1], mnc: [0, 1, 0xf], mnc_digits: 2 })
    }

    fn msin_string(&self) -> String {
        self.cfg.identity.msin.iter().map(|d| char::from(b'0' + d)).collect()
    }

    fn routing_indicator(&self) -> Vec<u8> {
        self.cfg.identity.routing_indicator.to_vec()
    }

    /// Fresh SUCI (TS 33.501 6.12.2: a new ephemeral key per SUCI), null scheme when not configured.
    fn fresh_suci(&mut self) -> MobileIdentity {
        let plmn = self.home_plmn();
        let ri = self.routing_indicator();
        let Some(c) = self.cfg.suci.clone() else {
            return MobileIdentity::suci_null(plmn, &ri, &self.cfg.identity.msin);
        };
        self.suci_counter += 1;
        let mut seed = c.eph_seed.to_vec();
        seed.extend_from_slice(&self.suci_counter.to_be_bytes());
        let eph = sha256(&seed);
        let input = match msin_to_scheme_input(&self.msin_string()) {
            Ok(i) => i,
            Err(_) => return MobileIdentity::suci_null(plmn, &ri, &self.cfg.identity.msin),
        };
        match conceal(c.scheme, &input, &c.hn_public, &eph) {
            Ok(out) => MobileIdentity::SuciImsi { plmn, routing_indicator: ri, scheme: c.scheme as u8, hn_key_id: c.hn_key_id, output: out },
            Err(_) => MobileIdentity::suci_null(plmn, &ri, &self.cfg.identity.msin),
        }
    }

    /// Identity for the 5GS mobile identity IE of an initial message: GUTI if valid, else SUCI.
    fn initial_identity(&mut self, now: u64) -> MobileIdentity {
        if let Some(g) = &self.guti {
            if let Ok(i) = g.identity() {
                return i;
            }
        }
        if self.t3519.running() {
            if let Some(s) = &self.stored_suci {
                return s.clone();
            }
        }
        let id = self.fresh_suci();
        // T3519: started when a message with a freshly generated SUCI is sent; the SUCI is stored (5.4.3, 5.5.1.2.2).
        self.stored_suci = Some(id.clone());
        self.t3519.start(now, self.ntn.timers.t3519);
        self.trace.push(|| "START T3519".to_string());
        id
    }

    fn ngksi_half(&self) -> u8 {
        match &self.sec {
            Some(s) => ngksi(false, s.ngksi),
            None => ngksi(false, 7),
        }
    }

    // ---- sending -------------------------------------------------------------------------------------

    fn log_tx(&mut self, m: &NasMessage) {
        let t = m.msg_type;
        self.trace.push(|| format!("TX {}", mm_name(t)));
    }

    /// Send a non-initial message: protected with the current context when there is one.
    fn out_protected(&mut self, m: &NasMessage) -> Vec<u8> {
        self.log_tx(m);
        let plain = m.encode().unwrap_or_default();
        self.trace.push_plain(&plain);
        match &mut self.sec {
            Some(s) => s.protect(&plain, SEC_INTEGRITY_CIPHERED),
            None => plain,
        }
    }

    fn out_plain(&mut self, m: &NasMessage) -> Vec<u8> {
        self.log_tx(m);
        let p = m.encode().unwrap_or_default();
        self.trace.push_plain(&p);
        p
    }

    /// Initial NAS message (REGISTRATION/DEREGISTRATION/SERVICE REQUEST) per 4.4.6: with a valid context it is
    /// integrity protected; `non_cleartext` IEs travel ciphered in the NAS message container. `outer` carries the
    /// cleartext IEs only; `full` is the complete message.
    fn out_initial(&mut self, mut outer: NasMessage, full: &NasMessage, has_non_cleartext: bool) -> Vec<u8> {
        self.log_tx(&outer);
        self.trace.push_plain(&full.encode().unwrap_or_default());
        let Some(sec) = &mut self.sec else {
            return outer.encode().unwrap_or_default();
        };
        if has_non_cleartext {
            let mut c = full.encode().unwrap_or_default();
            sec.cipher(sec.next_tx_count(), DIR_UPLINK, &mut c);
            outer.set("NAS message container", &c);
        }
        self.kgnb_count = sec.next_tx_count();
        let plain = outer.encode().unwrap_or_default();
        sec.protect(&plain, SEC_INTEGRITY)
    }

    fn wrap_ul(&mut self, tx: &SmTx) -> Vec<u8> {
        let mut m = NasMessage::mm(MT_UL_NAS_TRANSPORT).with("Payload container type", &[1]).with("Payload container", &tx.payload).with("PDU session ID", &[tx.pdu_session_id]);
        if let Some(rt) = tx.request_type {
            m.set("Request type", &[rt]);
            let sn = self.sm.session(tx.pdu_session_id).and_then(|x| x.snssai.as_ref()).unwrap_or(&self.cfg.pdu_snssai);
            if let Ok(s) = sn.encode() {
                m.set("S-NSSAI", &s);
            }
        }
        if let Some(d) = &tx.dnn {
            m.set("DNN", d);
        }
        self.out_protected(&m)
    }

    fn drain_sm_trace(&mut self) {
        if self.trace.enabled {
            let v = self.sm.trace.take();
            self.trace.entries.extend(v);
        }
    }

    fn sm_out(&mut self, v: Vec<SmTx>) -> Vec<Vec<u8>> {
        self.drain_sm_trace();
        let mut out = Vec::new();
        for tx in v {
            out.push(self.wrap_ul(&tx));
        }
        let evs: Vec<SmEvent> = core::mem::take(&mut self.sm.events);
        for e in evs {
            if let SmEvent::LocalReleaseNeedsRegistration(_) = e {
                self.pending_registration = Some(RegType::Mobility);
            }
            self.events.push(UeEvent::Sm(e));
        }
        out
    }

    // ---- registration --------------------------------------------------------------------------------

    /// Start a registration procedure of `kind` (5.5.1.2.2 / 5.5.1.3.2).
    pub fn start_registration(&mut self, now: u64, kind: RegType) -> Vec<Vec<u8>> {
        if self.usim_invalid {
            return Vec::new();
        }
        // 5.5.1.2.7 a: no initial registration while T3346 runs.
        if self.t3346.running() && kind == RegType::Initial {
            self.trace.push(|| "BLOCKED T3346".to_string());
            return Vec::new();
        }
        if matches!(self.state, MmState::RegisteredInitiated | MmState::DeregisteredInitiated) {
            return Vec::new();
        }
        if matches!(self.proc, Proc::None) {
            self.ntn.latch();
        }
        self.t3511.stop();
        self.t3502.stop();
        self.t3512.stop();
        self.t3510.reset_count();
        self.last_reg_type = kind;
        let (outer, full, nc) = self.build_registration(now, kind);
        self.full_reg_request = full.encode().unwrap_or_default();
        let pdu = self.out_initial(outer, &full, nc);
        self.proc = Proc::Registration { kind };
        self.start_t3510(now);
        self.conn = ConnMode::Connected;
        self.set_state(MmState::RegisteredInitiated);
        vec![pdu]
    }

    /// Registration procedure for mobility registration update (5.5.1.3.2) with the Uplink data status IE for `ul_data`
    /// (PDU sessions whose user plane is to be re-established). Used after an RRC connection failure (case f) or a release
    /// on a cell outside the TAI list (case a); the NAS security context, 5G-GUTI and PDU sessions are kept.
    pub fn start_mobility_registration(&mut self, now: u64, ul_data: &[u8]) -> Vec<Vec<u8>> {
        self.ul_data_status = ul_data.iter().copied().filter(|p| self.sm.state(*p) == PduState::Active).collect();
        // 5.5.1.3.2: for every trigger except b) (T3512 expiry, not this path) active always-on PDU sessions without
        // user-plane resources are indicated as having pending user data
        self.ul_data_status.extend(self.sm.sessions.values().filter(|s| s.state == PduState::Active && s.always_on).map(|s| s.id));
        self.ul_data_status.sort_unstable();
        self.ul_data_status.dedup();
        self.start_registration(now, RegType::Mobility)
    }

    /// (cleartext message, full message, has non-cleartext IEs)
    fn build_registration(&mut self, now: u64, kind: RegType) -> (NasMessage, NasMessage, bool) {
        let id = self.initial_identity(now);
        let mut outer = NasMessage::mm(MT_REGISTRATION_REQUEST)
            .with("5GS registration type", &[reg_type_ie(kind, self.follow_on_request)])
            .with("ngKSI", &[self.ngksi_half()])
            .with("5GS mobile identity", &id.encode().unwrap_or_default())
            .with("UE security capability", &ue_sec_cap_ie(self.cfg.sec_caps[0], self.cfg.sec_caps[1]));
        // Requested DRX parameters (9.11.3.2A) travel outside the cleartext set: added to the full message below
        let mut full = outer.clone();
        let mut nc = false;
        if let Ok(n) = encode_nssai(&self.requested_nssai()) {
            full.set("Requested NSSAI", &n);
            nc = true;
        }
        if let Some(d) = self.cfg.requested_drx.filter(|d| (1..=4).contains(d)) {
            // TS 24.501 V19.8.0 5.5.1.2.2: the UE that wants a UE specific DRX includes the Requested DRX parameters
            full.set("Requested DRX parameters", &[d]);
            nc = true;
        }
        if self.sms_requested {
            // 5GS update type (TS 24.501 9.11.3.9A): "SMS requested"; not a cleartext IE, so it travels in the full message.
            full.set("5GS update type", &[0x01]);
            nc = true;
        }
        if let (RegType::Mobility | RegType::Periodic, Some(tai)) = (kind, self.last_tai) {
            full.set("Last visited registered TAI", &tai);
            nc = true;
        }
        if kind != RegType::Initial || self.sec.is_some() {
            full.set("PDU session status", &self.sm.pdu_session_status());
            nc = true;
        }
        if kind == RegType::Mobility && !self.ul_data_status.is_empty() {
            // 5.5.1.3.2: PDU sessions with pending user data / whose user plane was active before the RRC connection
            // failure (case f) or the fallback indication (case o); 9.11.3.57 coding as the PDU session status IE
            full.set("Uplink data status", &super::amf_mm::psi_bitmap(&self.ul_data_status));
            nc = true;
        }
        // The full message always repeats the identity IEs (cleartext part) and the non-cleartext ones.
        if self.sec.is_none() {
            // 4.4.6 a: cleartext IEs only on the wire; the full message goes into the SMC Complete.
            let _ = &mut outer;
        }
        (outer, full, nc)
    }

    fn registration_failed_attempt(&mut self, now: u64, lower_layer: bool) {
        let _ = lower_layer;
        self.t3510.stop();
        let initial = matches!(self.proc, Proc::Registration { kind: RegType::Initial });
        if self.reg_attempts < ATTEMPT_LIMIT {
            self.reg_attempts += 1;
        }
        self.proc = Proc::None;
        self.events.push(UeEvent::RegistrationAborted);
        if self.reg_attempts < ATTEMPT_LIMIT {
            self.t3511.start(now, t::T3511);
            self.trace.push(|| "START T3511".to_string());
            if initial || self.update_status != UpdateStatus::U1Updated || self.guti.is_none() {
                self.update_status = if initial { self.update_status } else { UpdateStatus::U2NotUpdated };
                self.set_state(if initial || !self.is_registered_ctx() {
                    MmState::Deregistered(DeregSub::AttemptingRegistration)
                } else {
                    MmState::Registered(RegSub::AttemptingRegistrationUpdate)
                });
            } else {
                self.set_state(MmState::Registered(RegSub::NormalService));
            }
        } else {
            // Counter equals 5 (5.5.1.2.7 / 5.5.1.3.7): T3502, 5U2, delete TAI list and last visited TAI.
            self.update_status = UpdateStatus::U2NotUpdated;
            self.tai_list.clear();
            self.last_tai = None;
            if initial {
                self.guti = None;
                self.sec = None;
            }
            if self.t3502_ms > 0 {
                self.t3502.start(now, self.t3502_ms);
                self.trace.push(|| "START T3502".to_string());
            }
            self.set_state(if initial || !self.is_registered_ctx() {
                MmState::Deregistered(DeregSub::AttemptingRegistration)
            } else {
                MmState::Registered(RegSub::AttemptingRegistrationUpdate)
            });
        }
        self.release_n1();
    }

    fn is_registered_ctx(&self) -> bool {
        self.guti.is_some() && self.last_reg_type != RegType::Initial
    }

    fn release_n1(&mut self) {
        if self.conn == ConnMode::Connected {
            self.events.push(UeEvent::ReleaseConnection);
        }
    }

    /// Requested NSSAI of a REGISTRATION REQUEST (TS 24.501 V19.8.0 5.5.1.2.2 / 5.5.1.3.2): with an allowed or configured NSSAI
    /// for the current PLMN, the S-NSSAIs the UE intends to use (its configuration) that are in either of them (case c: allowed
    /// plus configured, subsets thereof); if none of them is, the configured NSSAI (else the allowed NSSAI). Without either, the
    /// UE's own configuration (default configured NSSAI).
    pub fn requested_nssai(&self) -> Vec<Snssai> {
        if self.allowed_nssai.is_empty() && self.configured_nssai.is_empty() {
            return self.cfg.requested_nssai.clone();
        }
        let known = |s: &Snssai| self.allowed_nssai.iter().chain(&self.configured_nssai).any(|k| k.sst == s.sst && k.sd == s.sd);
        let want: Vec<Snssai> = self.cfg.requested_nssai.iter().filter(|s| known(s)).cloned().collect();
        if !want.is_empty() {
            want
        } else if !self.configured_nssai.is_empty() {
            self.configured_nssai.clone()
        } else {
            self.allowed_nssai.clone()
        }
    }

    /// Network slicing information of a REGISTRATION ACCEPT (TS 24.501 V19.8.0 5.5.1.2.4 / 5.5.1.3.4): a new Configured NSSAI
    /// replaces the stored one; the Network slicing subscription change indication deletes the network slicing information of
    /// every PLMN except the current one (this UE stores slicing information for the current PLMN only: nothing else to
    /// delete) and the S-NSSAI-based "5GS forbidden tracking areas for roaming" (not kept by this UE).
    fn accept_slicing(&mut self, m: &NasMessage) {
        if let Some(n) = m.get("Configured NSSAI").and_then(|b| decode_nssai(b).ok()) {
            self.trace.push(|| format!("configured NSSAI stored ({} S-NSSAI(s))", n.len()));
            self.configured_nssai = n;
        }
        if m.get("Network slicing indication").and_then(|b| b.first()).is_some_and(|v| v & 0x01 != 0) {
            self.trace.push(|| "network slicing subscription changed: slicing information of other PLMNs deleted".to_string());
        }
    }

    /// N1 NAS signalling connection released (RRC release): 5GMM-IDLE. Starts T3512 in 5GMM-REGISTERED.
    pub fn n1_released(&mut self, now: u64) {
        self.conn = ConnMode::Idle;
        if let MmState::Registered(_) = self.state {
            self.t3512.start(now, self.t3512_ms);
            self.trace.push(|| "START T3512".to_string());
        }
    }

    /// The RRC connection was released (RRCRelease, TS 38.331 5.3.8 -> RRC_IDLE): the N1 NAS signalling connection is released
    /// (5GMM-IDLE, 5.3.1.3). A service request in progress is aborted as for a lower layer failure ([`UeMm::lower_layer_failure`]:
    /// T3517 stopped, 5GMM-REGISTERED); in 5GMM-REGISTERED T3512 starts. Other states (a registration or de-registration in
    /// progress) are left to their own abnormal-case handling.
    pub fn rrc_connection_released(&mut self, now: u64) {
        match self.state {
            MmState::ServiceRequestInitiated => {
                self.ul_data_status.clear();
                let _ = self.lower_layer_failure(now);
            }
            MmState::Registered(_) => self.n1_released(now),
            _ => {}
        }
    }

    pub fn n1_established(&mut self) {
        self.conn = ConnMode::Connected;
        self.t3512.stop();
    }

    /// Lower layer failure / RRC connection release before the procedure completed.
    pub fn lower_layer_failure(&mut self, now: u64) -> Vec<Vec<u8>> {
        match self.state {
            MmState::RegisteredInitiated => {
                if self.reg_attempts == 0 && self.t3510.running() {
                    // case e: abort and apply the attempt counter handling
                }
                self.registration_failed_attempt(now, true);
            }
            MmState::DeregisteredInitiated => {
                self.t3521.stop();
                self.proc = Proc::None;
                self.finish_deregistration();
            }
            MmState::ServiceRequestInitiated => {
                self.t3517.stop();
                self.proc = Proc::None;
                self.set_state(MmState::Registered(RegSub::NormalService));
            }
            _ => {}
        }
        self.n1_released(now);
        Vec::new()
    }

    /// The 5GS network feature support of the last REGISTRATION ACCEPT (all "not supported" when it had none).
    pub fn network_feature_support(&self) -> crate::nas_ie::NetworkFeatureSupport {
        crate::nas_ie::NetworkFeatureSupport::decode(&self.network_features).unwrap_or_default()
    }

    /// The IMS voice over PS session indicator for the upper layers' access domain selection (TS 24.501 V19.8.0 5.5.1.2.4):
    /// IMS-VoPS-N3GPP over non-3GPP access, IMS-VoPS-3GPP otherwise.
    pub fn ims_voice_over_ps(&self, non_3gpp: bool) -> bool {
        let f = self.network_feature_support();
        if non_3gpp { f.ims_vops_n3gpp } else { f.ims_vops_3gpp }
    }

    fn handle_registration_accept(&mut self, now: u64, m: &NasMessage) -> Vec<Vec<u8>> {
        let _ = now;
        // A retransmitted accept in 5GMM-REGISTERED (the AMF missed our Registration Complete) is processed again
        // and answered with another Registration Complete (5.5.1.2.8 c on the network side).
        let was_initiated = self.state == MmState::RegisteredInitiated;
        if !was_initiated && !matches!(self.state, MmState::Registered(_)) {
            return vec![self.status(CAUSE_MSG_NOT_COMPATIBLE_STATE)];
        }
        self.sms_allowed = m.get("5GS registration result").and_then(|b| b.first().copied()).map_or(false, |r| r & 0x08 != 0);
        self.network_features = m.get("5GS network feature support").map(<[u8]>::to_vec).unwrap_or_default();
        if was_initiated {
            self.t3510.stop();
            self.trace.push(|| "STOP T3510".to_string());
        }
        self.t3511.stop();
        self.t3502.stop();
        self.reg_attempts = 0;
        self.update_status = UpdateStatus::U1Updated;
        let mut guti_changed = false;
        if let Some(g) = m.get("5G-GUTI").and_then(|b| MobileIdentity::decode(b).ok()).and_then(|i| Guti5g::from_identity(&i)) {
            guti_changed = self.guti != Some(g);
            self.guti = Some(g);
            // T3519: delete stored SUCI when a new 5G-GUTI is received.
            self.t3519.stop();
            self.stored_suci = None;
        }
        if let Some(t) = m.get("TAI list") {
            self.tai_list = t.to_vec();
            if let Some(tac) = self.first_tac(t) {
                let mut tai = [0u8; 6];
                if let Some(g) = &self.guti {
                    tai[..3].copy_from_slice(&g.plmn);
                }
                tai[3..].copy_from_slice(&tac);
                self.last_tai = Some(tai);
            }
        }
        if let Some(n) = m.get("Allowed NSSAI").and_then(|b| decode_nssai(b).ok()) {
            self.allowed_nssai = n;
        }
        self.accept_slicing(&m);
        if let Some(v) = m.get("T3512 value").and_then(|b| b.first().copied()) {
            self.t3512_ms = gprs_timer3_secs(v).map_or(0, |s| u64::from(s) * 1000);
        }
        // TS 24.501 V19.8.0 5.5.1.2.4: the Negotiated DRX parameters replace the UE's stored DRX value ("DRX value not
        // specified" / absent: none)
        self.negotiated_drx = m.get("Negotiated DRX parameters").and_then(|b| b.first().copied()).map(|v| v & 0x0f).filter(|v| (1..=4).contains(v));
        if let Some(v) = m.get("T3502 value").and_then(|b| b.first().copied()) {
            self.t3502_ms = gprs_timer2_secs(v).map_or(0, |s| u64::from(s) * 1000);
        }
        if let Some(b) = m.get("PDU session status") {
            // Release locally the sessions the AMF reports as inactive (5.5.1.3.4).
            let ids: Vec<u8> = self.sm.sessions.keys().copied().collect();
            for id in ids {
                let on = id < 16 && b.get(usize::from(id / 8)).is_some_and(|x| x & (1 << (id % 8)) != 0);
                if !on && self.sm.state(id) == PduState::Active {
                    self.sm.sessions.get_mut(&id).unwrap().state = PduState::Inactive;
                }
            }
        }
        // 9.11.3.42: bit 1 = user-plane resources requested in the Uplink data status IE not re-established
        self.reactivation_failed = m.get("PDU session reactivation result").map(super::amf_mm::psis_of_bitmap).unwrap_or_default();
        self.ul_data_status.clear();
        self.proc = Proc::None;
        self.set_state(MmState::Registered(RegSub::NormalService));
        if was_initiated {
            self.events.push(UeEvent::Registered);
        }
        if guti_changed {
            self.events.push(UeEvent::GutiChanged);
        }
        // REGISTRATION COMPLETE (5.5.1.2.4): required when a new 5G-GUTI or other parameter was assigned.
        let pdu = self.out_protected(&NasMessage::mm(MT_REGISTRATION_COMPLETE));
        vec![pdu]
    }

    fn first_tac(&self, taili: &[u8]) -> Option<[u8; 3]> {
        match decode_tai_list(taili).ok()?.into_iter().next()? {
            PartialTaiList::NonConsecutive { tacs, .. } => tacs.first().map(|t| [(t >> 16) as u8, (t >> 8) as u8, *t as u8]),
            PartialTaiList::Consecutive { first_tac, .. } => Some([(first_tac >> 16) as u8, (first_tac >> 8) as u8, first_tac as u8]),
            PartialTaiList::DifferentPlmns(v) => v.first().map(|(_, t)| [(t >> 16) as u8, (t >> 8) as u8, *t as u8]),
        }
    }

    /// 5GMM cause #78 (TS 24.501 4.23.2, 5.5.1.2.5): via a satellite cell the UE behaves as for "PLMN not allowed"
    /// (5U3, TAI list/GUTI deleted, PLMN search) and stores the serving PLMN and the location in the list of "PLMNs not
    /// allowed to operate at the present UE location"; from a non-satellite cell it is an abnormal case (unchanged).
    fn map_cause_78(&mut self, now: u64, c: u8) -> u8 {
        if c != super::ntn::CAUSE_PLMN_NOT_ALLOWED_AT_LOCATION || !self.ntn.access.satellite {
            return c;
        }
        if let Some(plmn) = self.ntn.serving_plmn {
            let loc = self.ntn.location_ecef_m;
            self.ntn.plmns_not_allowed.add(now, plmn, loc, None);
            self.trace.push(|| "STORE PLMN not allowed at location".to_string());
        }
        self.reg_attempts = 0;
        cause::PLMN_NOT_ALLOWED
    }

    fn handle_registration_reject(&mut self, now: u64, m: &NasMessage) -> Vec<Vec<u8>> {
        if self.state != MmState::RegisteredInitiated {
            return Vec::new();
        }
        let c = m.get("5GMM cause").and_then(|b| b.first().copied()).unwrap_or(0);
        self.t3510.stop();
        self.trace.push(|| "STOP T3510".to_string());
        self.events.push(UeEvent::RegistrationRejected(c));
        if let Some(v) = m.get("T3346 value").and_then(|b| b.first().copied()) {
            if let Some(s) = gprs_timer2_secs(v) {
                self.t3346.start(now, u64::from(s) * 1000);
            }
        }
        self.proc = Proc::None;
        let c = self.map_cause_78(now, c);
        match c {
            cause::ILLEGAL_UE | cause::ILLEGAL_ME | cause::SERVICES_NOT_ALLOWED | cause::PLMN_NOT_ALLOWED | cause::TA_NOT_ALLOWED
            | cause::ROAMING_NOT_ALLOWED_IN_TA | cause::NO_SUITABLE_CELLS | cause::N1_MODE_NOT_ALLOWED => {
                self.update_status = UpdateStatus::U3RoamingNotAllowed;
                self.guti = None;
                self.tai_list.clear();
                self.last_tai = None;
                self.sec = None;
                self.reg_attempts = 0;
                self.sm.release_all_local();
                let sub = match c {
                    cause::ILLEGAL_UE | cause::ILLEGAL_ME => {
                        self.usim_invalid = true;
                        DeregSub::NoSupi
                    }
                    cause::PLMN_NOT_ALLOWED | cause::ROAMING_NOT_ALLOWED_IN_TA | cause::NO_SUITABLE_CELLS => DeregSub::PlmnSearch,
                    cause::TA_NOT_ALLOWED => DeregSub::LimitedService,
                    _ => DeregSub::NormalService,
                };
                self.set_state(MmState::Deregistered(sub));
                self.release_n1();
                Vec::new()
            }
            cause::CONGESTION => {
                // 5.5.1.2.5: T3346 backoff; counter incremented, normal attempt handling.
                self.registration_failed_attempt(now, false);
                Vec::new()
            }
            _ => {
                // Other causes are abnormal cases (5.5.1.2.7 d): protocol errors set the counter to 5 for initial.
                if matches!(c, 95 | 96 | 97 | 99 | 111) {
                    self.reg_attempts = ATTEMPT_LIMIT - 1;
                }
                self.registration_failed_attempt(now, false);
                Vec::new()
            }
        }
    }

    // ---- authentication ------------------------------------------------------------------------------

    fn handle_auth_request(&mut self, now: u64, m: &NasMessage) -> Vec<Vec<u8>> {
        if let Some(eap) = m.get("EAP message") {
            let eap = eap.to_vec();
            return self.handle_eap_auth(now, m, &eap);
        }
        let (Some(rand), Some(autn)) = (m.get("Authentication parameter RAND"), m.get("Authentication parameter AUTN")) else {
            return vec![self.status(CAUSE_INVALID_MANDATORY_INFO)];
        };
        let (Ok(rand), Ok(autn)): (Result<[u8; 16], _>, Result<[u8; 16], _>) = (rand.try_into(), autn.try_into()) else {
            return vec![self.status(CAUSE_INVALID_MANDATORY_INFO)];
        };
        let ng = m.get("ngKSI").and_then(|b| b.first().copied()).unwrap_or(7);
        let abba = m.get("ABBA").map(|b| b.to_vec()).unwrap_or_else(|| vec![0, 0]);
        self.t3520.stop();
        // Same RAND as the stored challenge while T3516 runs: the AMF retransmitted; answer identically (5.4.1.3.3).
        if let (true, Some((r, res))) = (self.t3516.running(), self.rand_res) {
            if r == rand {
                let pdu = self.auth_response(&res);
                self.restart_retx(now);
                return vec![pdu];
            }
        }
        // ngKSI already in use (cause #71): a native key set with that value exists.
        if ng & 7 != 7 && self.sec.as_ref().is_some_and(|s| s.ngksi == ng & 7) {
            return vec![self.auth_failure(now, cause::NGKSI_IN_USE, None)];
        }
        let req = AuthenticationRequest { ngksi: ng, abba, rand, autn };
        match self.usim.authenticate(&req) {
            AuthenticationOutcome::Response { res_star } => {
                self.eap_kamf = None;
                self.eap_last = None;
                self.rand_res = Some((rand, res_star));
                self.t3516.start(now, self.ntn.timers.t3516);
                self.trace.push(|| "START T3516".to_string());
                self.last_auth_ngksi = ng & 7;
                self.auth_pending_kamf = true;
                let pdu = self.auth_response(&res_star);
                self.restart_retx(now);
                vec![pdu]
            }
            AuthenticationOutcome::Failure { cause, auts } => vec![self.auth_failure(now, cause, auts)],
        }
    }

    /// Serving network name of the K_AUSF / K_SEAF derivation and the AT_KDF_INPUT check (TS 33.501 6.1.1.4): the home
    /// PLMN's (roaming: TBD, the UE does not track a different serving PLMN for authentication yet).
    fn snn(&self) -> String {
        let d = |v: &[u8]| v.iter().map(|x| char::from(b'0' + (x % 10))).collect::<String>();
        crate::kdf5g::serving_network_name(&d(&self.cfg.identity.mcc), &d(&self.cfg.identity.mnc))
    }

    /// SUPI digits (IMSI: MCC + MNC + MSIN, TS 23.003 2.2) for the EAP-AKA' key identity (Annex F.3) and K_AMF.
    fn supi_digits(&self) -> String {
        self.usim.supi().unwrap_or_else(|| {
            let id = &self.cfg.identity;
            id.mcc.iter().chain(id.mnc.iter()).chain(id.msin.iter()).map(|x| char::from(b'0' + (x % 10))).collect()
        })
    }

    /// EAP-AKA' primary authentication (TS 24.501 5.4.1.2.2, TS 33.501 6.1.3.1 steps 5-7): the challenge in the EAP
    /// message IE; the UE answers with AUTHENTICATION RESPONSE carrying the EAP-Response and keeps K_AMF for the SMC.
    fn handle_eap_auth(&mut self, now: u64, m: &NasMessage, eap: &[u8]) -> Vec<Vec<u8>> {
        let ng = m.get("ngKSI").and_then(|b| b.first().copied()).unwrap_or(7);
        let abba = m.get("ABBA").map(|b| b.to_vec()).unwrap_or_else(|| vec![0, 0]);
        self.t3520.stop();
        if let (true, Some((req, resp))) = (self.t3516.running(), self.eap_last.clone()) {
            if req == eap {
                let pdu = self.eap_response(&resp);
                self.restart_retx(now);
                return vec![pdu];
            }
        }
        if ng & 7 != 7 && self.sec.as_ref().is_some_and(|s| s.ngksi == ng & 7) {
            return vec![self.auth_failure(now, cause::NGKSI_IN_USE, None)];
        }
        let (snn, supi) = (self.snn(), self.supi_digits());
        let usim = &mut self.usim;
        let mut card = |r: &[u8; 16], a: &[u8; 16]| match usim.card_auth(r, a) {
            Some(CardAuth::Success { res, ck, ik }) => eap_aka::CardResult::Success { res: res.to_vec(), ck, ik },
            Some(CardAuth::SyncFailure { auts }) => eap_aka::CardResult::SyncFailure { auts },
            // a USIM port without raw AUTHENTICATE cannot run EAP-AKA': answer as a refused AUTN
            Some(CardAuth::MacFailure) | None => eap_aka::CardResult::MacFailure,
        };
        match eap_aka::peer_challenge(eap, &snn, &supi, &mut card) {
            None => vec![self.status(CAUSE_INVALID_MANDATORY_INFO)],
            Some(eap_aka::PeerOutcome::Response { eap: resp, k_ausf }) => {
                self.eap_kamf = Some(crate::kdf5g::k_amf(&crate::kdf5g::k_seaf(&k_ausf, &snn), &supi, &abba));
                self.rand_res = None;
                self.eap_last = Some((eap.to_vec(), resp.clone()));
                self.last_auth_ngksi = ng & 7;
                self.auth_pending_kamf = true;
                self.t3516.start(now, self.ntn.timers.t3516);
                self.trace.push(|| "EAP-AKA' challenge answered, START T3516".to_string());
                let pdu = self.eap_response(&resp);
                self.restart_retx(now);
                vec![pdu]
            }
            Some(eap_aka::PeerOutcome::Reply(resp)) => {
                // synchronization failure / authentication reject / client error go back inside the EAP message
                self.eap_kamf = None;
                self.eap_last = None;
                self.trace.push(|| "EAP-AKA' challenge refused".to_string());
                vec![self.eap_response(&resp)]
            }
        }
    }

    fn eap_response(&mut self, eap: &[u8]) -> Vec<u8> {
        let m = NasMessage::mm(MT_AUTHENTICATION_RESPONSE).with("EAP message", eap);
        self.out_plain(&m)
    }

    /// AUTHENTICATION RESULT (TS 24.501 5.4.1.2.2.x): EAP-Success keeps the derived K_AMF for the SMC; EAP-Failure drops it.
    fn handle_auth_result(&mut self, m: &NasMessage) -> Vec<Vec<u8>> {
        let code = m.get("EAP message").and_then(|e| e.first().copied());
        self.t3516.stop();
        if code != Some(eap_aka::SUCCESS) {
            self.eap_kamf = None;
            self.auth_pending_kamf = false;
            self.trace.push(|| "EAP-Failure in AUTHENTICATION RESULT".to_string());
        }
        self.eap_last = None;
        Vec::new()
    }

    fn auth_response(&mut self, res: &[u8; 16]) -> Vec<u8> {
        let m = NasMessage::mm(MT_AUTHENTICATION_RESPONSE).with("Authentication response parameter", res);
        self.out_plain(&m)
    }

    fn auth_failure(&mut self, now: u64, cause: u8, auts: Option<[u8; 14]>) -> Vec<u8> {
        let mut m = NasMessage::mm(MT_AUTHENTICATION_FAILURE).with("5GMM cause", &[cause]);
        if let Some(a) = auts {
            m.set("Authentication failure parameter", &a);
        }
        self.t3516.stop();
        self.rand_res = None;
        self.t3520.start(now, self.ntn.timers.t3520);
        self.trace.push(|| "START T3520".to_string());
        // Stop the retransmission timers that are running (T3510, T3517, T3521).
        if self.t3510.running() || self.t3517.running() || self.t3521.running() {
            self.stopped_retx = true;
            self.t3510.stop();
            self.t3517.stop();
            self.t3521.stop();
            self.trace.push(|| "STOP retransmission timers".to_string());
        }
        self.out_plain(&m)
    }

    fn restart_retx(&mut self, now: u64) {
        if self.stopped_retx {
            self.stopped_retx = false;
            match self.state {
                MmState::RegisteredInitiated => self.t3510.start(now, self.ntn.timers.t3510),
                MmState::ServiceRequestInitiated => self.t3517.start(now, self.ntn.timers.t3517),
                MmState::DeregisteredInitiated => self.t3521.start(now, self.ntn.timers.t3521),
                _ => {}
            }
            self.trace.push(|| "RESTART retransmission timers".to_string());
        }
    }

    fn handle_auth_reject(&mut self) -> Vec<Vec<u8>> {
        self.t3510.stop();
        self.t3516.stop();
        self.t3517.stop();
        self.t3520.stop();
        self.t3521.stop();
        self.update_status = UpdateStatus::U3RoamingNotAllowed;
        self.guti = None;
        self.tai_list.clear();
        self.last_tai = None;
        self.sec = None;
        self.reg_attempts = 0;
        self.sr_attempts = 0;
        self.usim_invalid = true;
        self.proc = Proc::None;
        self.sm.release_all_local();
        self.set_state(MmState::Deregistered(DeregSub::NoSupi));
        self.events.push(UeEvent::AuthenticationRejected);
        self.release_n1();
        Vec::new()
    }

    // ---- security mode control -----------------------------------------------------------------------

    fn handle_smc(&mut self, now: u64, pdu: &[u8], m_plain: Option<&NasMessage>) -> Vec<Vec<u8>> {
        let _ = (now, m_plain);
        // The SMC is integrity protected with the *new* context (SHT 3): derive it from K_AMF of the last
        // authentication and the algorithms it selects, then verify the MAC.
        let Some(kamf) = self.auth_k_amf().filter(|_| self.auth_pending_kamf || self.sec.is_none()) else {
            return Vec::new();
        };
        let Ok(hdr) = crate::nas_ie::decode_pdu(pdu) else { return Vec::new() };
        let crate::nas_ie::NasPdu::Protected(p) = hdr else { return Vec::new() };
        // Peek the selected algorithms from the (not ciphered) SMC body: first IE octet after the header.
        let Ok(inner) = p.inner() else { return Vec::new() };
        let Some(sel) = inner.get("Selected NAS security algorithms").and_then(|b| b.first().copied()) else { return Vec::new() };
        let algs = NasAlgorithms { ciphering: sel >> 4, integrity: sel & 15 };
        let ng_in = inner.get("ngKSI").and_then(|b| b.first().copied()).unwrap_or(7) & 7;
        let Ok(mut cand) = Sec5g::new(kamf, ng_in, algs, true) else {
            return vec![self.smc_reject(cause::UE_SEC_CAPS_MISMATCH)];
        };
        if self.non3gpp {
            cand.set_bearer(crate::nas_security::BEARER_NON_3GPP);
        }
        // MAC failure: discard silently (4.4.4.3).
        let Ok(un) = cand.unprotect(pdu) else {
            self.trace.push(|| "DISCARD SMC integrity failure".to_string());
            return Vec::new();
        };
        let Ok(m) = decode_message(&un.plain) else { return Vec::new() };
        self.trace.push(|| "RX Security mode command".to_string());
        // Bidding-down check (5.4.2.3): replayed UE security capabilities must equal what the UE sent.
        let replayed = m.get("Replayed UE security capabilities").unwrap_or(&[]);
        let sent = ue_sec_cap_ie(self.cfg.sec_caps[0], self.cfg.sec_caps[1]);
        let padded_ok = replayed.len() >= 2 && replayed[..2] == sent && replayed[2..].iter().all(|&b| b == 0);
        if !padded_ok {
            return vec![self.smc_reject(cause::UE_SEC_CAPS_MISMATCH)];
        }
        // The selected algorithms must be supported by the UE and the ngKSI must be the one just authenticated.
        let supported = crate::nas_security::capability_supports(self.cfg.sec_caps[0], algs.ciphering) && crate::nas_security::capability_supports(self.cfg.sec_caps[1], algs.integrity);
        if !supported || (self.auth_pending_kamf && ng_in != self.last_auth_ngksi) {
            return vec![self.smc_reject(cause::SEC_MODE_REJECTED_UNSPECIFIED)];
        }
        // Accept: new current context; SECURITY MODE COMPLETE ciphered with the new context.
        self.auth_pending_kamf = false;
        self.t3516.stop();
        self.rand_res = None;
        self.sec = Some(cand);
        self.kgnb_count = 0;
        let mut c = NasMessage::mm(MT_SECURITY_MODE_COMPLETE);
        if let Some(i) = &self.cfg.imeisv {
            if m.get("IMEISV request").is_some() {
                if let Ok(id) = MobileIdentity::Imeisv(i.clone()).encode() {
                    c.set("IMEISV", &id);
                }
            }
        }
        if matches!(self.state, MmState::RegisteredInitiated) {
            // 4.4.6 a: the whole REGISTRATION REQUEST travels in the NAS message container.
            c.set("NAS message container", &self.full_reg_request.clone());
        }
        self.log_tx(&c);
        let plain = c.encode().unwrap_or_default();
        self.trace.push_plain(&plain);
        let out = self.sec.as_mut().unwrap().protect(&plain, SEC_INTEGRITY_CIPHERED_NEW_CTX);
        vec![out]
    }

    fn smc_reject(&mut self, cause: u8) -> Vec<u8> {
        let m = NasMessage::mm(MT_SECURITY_MODE_REJECT).with("5GMM cause", &[cause]);
        // Plain: the context was not accepted (5.4.2.5).
        self.out_plain(&m)
    }

    // ---- identification ------------------------------------------------------------------------------

    fn handle_identity_request(&mut self, now: u64, m: &NasMessage) -> Vec<Vec<u8>> {
        let ty = m.get("Identity type").and_then(|b| b.first().copied()).unwrap_or(1) & 7;
        let id = match ty {
            2 => self.guti.as_ref().and_then(|g| g.identity().ok()).unwrap_or(MobileIdentity::NoIdentity),
            3 => self.cfg.imei.clone().map(MobileIdentity::Imei).unwrap_or(MobileIdentity::NoIdentity),
            5 => self.cfg.imeisv.clone().map(MobileIdentity::Imeisv).unwrap_or(MobileIdentity::NoIdentity),
            4 => self.guti.as_ref().map(|g| g.s_tmsi()).unwrap_or(MobileIdentity::NoIdentity),
            _ => {
                // SUCI: fresh unless T3519 runs (then the stored one), T3519 started on transmission.
                let id = if self.t3519.running() && self.stored_suci.is_some() { self.stored_suci.clone().unwrap() } else { self.fresh_suci() };
                self.stored_suci = Some(id.clone());
                self.t3519.start(now, self.ntn.timers.t3519);
                self.trace.push(|| "START T3519".to_string());
                id
            }
        };
        let r = NasMessage::mm(MT_IDENTITY_RESPONSE).with("Mobile identity", &id.encode().unwrap_or_default());
        // A SUCI response is plain; others are protected when there is a context (4.4.4.3 / 5.4.3.3).
        let pdu = if ty == 1 { self.out_plain(&r) } else { self.out_protected(&r) };
        vec![pdu]
    }

    // ---- deregistration ------------------------------------------------------------------------------

    /// UE-initiated de-registration (5.5.2.2); `switch_off` per 9.11.3.20.
    pub fn deregister(&mut self, now: u64, switch_off: bool) -> Vec<Vec<u8>> {
        if !matches!(self.state, MmState::Registered(_) | MmState::RegisteredInitiated) {
            return Vec::new();
        }
        if matches!(self.proc, Proc::None) {
            self.ntn.latch();
        }
        let id = self.initial_identity(now);
        let outer = NasMessage::mm(MT_DEREGISTRATION_REQUEST_UE_ORIG)
            .with("De-registration type", &[dereg_type_ie(switch_off, false, 1)])
            .with("ngKSI", &[self.ngksi_half()])
            .with("5GS mobile identity", &id.encode().unwrap_or_default());
        let full = outer.clone();
        let pdu = self.out_initial(outer, &full, false);
        self.t3510.stop();
        self.proc = Proc::Dereg { switch_off };
        self.conn = ConnMode::Connected;
        self.t3512.stop();
        if switch_off {
            self.finish_deregistration();
            self.set_state(MmState::Null);
        } else {
            self.t3521.reset_count();
            self.start_t3521(now);
            self.set_state(MmState::DeregisteredInitiated);
        }
        vec![pdu]
    }

    fn finish_deregistration(&mut self) {
        self.proc = Proc::None;
        self.sm.release_all_local();
        self.t3512.stop();
        self.set_state(MmState::Deregistered(DeregSub::NormalService));
        self.events.push(UeEvent::Deregistered);
    }

    fn handle_network_dereg(&mut self, now: u64, m: &NasMessage) -> Vec<Vec<u8>> {
        let ty = m.get("De-registration type").and_then(|b| b.first().copied()).unwrap_or(0);
        let rereg = ty & 4 != 0;
        let c = m.get("5GMM cause").and_then(|b| b.first().copied());
        match self.state {
            // 5.5.1.2.7 g: registration in progress wins, the network's de-registration is aborted.
            MmState::RegisteredInitiated => {
                self.trace.push(|| "IGNORE de-registration (collision with registration)".to_string());
                return Vec::new();
            }
            MmState::DeregisteredInitiated => {
                // 5.5.2.2.6 d: UE-initiated normal de-registration collision: treat as network-initiated.
                self.t3521.stop();
                self.proc = Proc::None;
            }
            MmState::Registered(_) | MmState::ServiceRequestInitiated => {}
            _ => return vec![self.status(CAUSE_MSG_NOT_COMPATIBLE_STATE)],
        }
        self.t3517.stop();
        let accept = self.out_protected(&NasMessage::mm(MT_DEREGISTRATION_ACCEPT_UE_TERM));
        self.t3512.stop();
        self.sm.release_all_local();
        if rereg {
            // TS 24.501 V19.8.0 5.5.2.3.2: with "re-registration required" the UE "shall stop the timer(s) T3346, T3396, T3584,
            // T3585 ... if running" (T3346 / T3584 / T3585 are not run by this UE)
            self.sm.t3396.clear();
        }
        self.events.push(UeEvent::NetworkDeregistration { cause: c, reregister: rereg });
        let c = c.map(|x| self.map_cause_78(now, x));
        match c {
            Some(cause::ILLEGAL_UE) | Some(cause::ILLEGAL_ME) | Some(cause::SERVICES_NOT_ALLOWED) => {
                self.update_status = UpdateStatus::U3RoamingNotAllowed;
                self.guti = None;
                self.tai_list.clear();
                self.last_tai = None;
                self.sec = None;
                if matches!(c, Some(cause::ILLEGAL_UE) | Some(cause::ILLEGAL_ME)) {
                    self.usim_invalid = true;
                }
                self.set_state(MmState::Deregistered(DeregSub::NoSupi));
            }
            Some(cause::PLMN_NOT_ALLOWED) | Some(cause::ROAMING_NOT_ALLOWED_IN_TA) | Some(cause::NO_SUITABLE_CELLS) => {
                self.update_status = UpdateStatus::U3RoamingNotAllowed;
                self.guti = None;
                self.tai_list.clear();
                self.last_tai = None;
                self.set_state(MmState::Deregistered(DeregSub::PlmnSearch));
            }
            Some(_) if !rereg => {
                // 5.5.2.3.5 b-like abnormal causes: delete TAI list, 5U2, start T3502.
                self.update_status = UpdateStatus::U2NotUpdated;
                self.tai_list.clear();
                self.last_tai = None;
                self.t3502.start(now, self.t3502_ms);
                self.trace.push(|| "START T3502".to_string());
                self.set_state(MmState::Deregistered(DeregSub::AttemptingRegistration));
            }
            _ => self.set_state(MmState::Deregistered(DeregSub::NormalService)),
        }
        self.proc = Proc::None;
        let mut out = vec![accept];
        if rereg {
            // "re-registration required": initiate initial registration (5.5.2.3.2).
            self.guti = None;
            self.sec = None;
            out.extend(self.start_registration(now, RegType::Initial));
        }
        out
    }

    // ---- service request -----------------------------------------------------------------------------

    /// Service request from 5GMM-IDLE (5.6.1.2); `service_type` per 9.11.3.50 (0 signalling, 1 data, 2 mobile terminated).
    pub fn service_request(&mut self, now: u64, service_type: u8) -> Vec<Vec<u8>> {
        self.service_request_with(now, service_type, &[])
    }

    /// Service request from 5GMM-IDLE (5.6.1.2.1) with the Uplink data status IE (9.11.3.57) for `ul_data`: the PDU sessions
    /// with pending uplink user data (cases d/e of 5.6.1.1, service type "data"). Only PSIs of active sessions are listed;
    /// the IE is left out when none is (5.6.1.2.1: "Otherwise, the Uplink data status IE shall not be included").
    pub fn service_request_with(&mut self, now: u64, service_type: u8, ul_data: &[u8]) -> Vec<Vec<u8>> {
        if self.state != MmState::Registered(RegSub::NormalService) || self.conn != ConnMode::Idle {
            return Vec::new();
        }
        if self.t3525.running() || self.sec.is_none() {
            return Vec::new();
        }
        // T3346 (mobility management congestion back-off): a paging response stops it and goes ahead (5.3.9, 5.6.2.2.1
        // "Upon reception of a paging indication, the UE shall stop the timer T3346"); any other service request waits
        // (5.6.1.7; the high-priority access and emergency exceptions are not modelled: the lab UE uses access identity 0)
        const SERVICE_TYPE_MOBILE_TERMINATED: u8 = 2;
        if self.t3346.running() {
            if service_type & 15 != SERVICE_TYPE_MOBILE_TERMINATED {
                self.trace.push(|| "SERVICE REQUEST BLOCKED T3346".to_string());
                return Vec::new();
            }
            self.t3346.stop();
            self.trace.push(|| "T3346 stopped by paging".to_string());
        }
        let Some(g) = self.guti else { return Vec::new() };
        if matches!(self.proc, Proc::None) {
            self.ntn.latch();
        }
        let outer = NasMessage::mm(MT_SERVICE_REQUEST)
            .with("ngKSI", &[self.ngksi_half()])
            .with("Service type", &[service_type & 15])
            .with("5G-S-TMSI", &g.s_tmsi().encode().unwrap_or_default());
        let mut full = outer.clone();
        full.set("PDU session status", &self.sm.pdu_session_status());
        self.ul_data_status = ul_data.iter().copied().filter(|p| self.sm.state(*p) == PduState::Active).collect();
        // 5.6.1.2.1: active always-on PDU sessions without user-plane resources (all of them in 5GMM-IDLE) are indicated as
        // having pending user data (cases o and p, rejection of paging, are not initiated by this UE)
        self.ul_data_status.extend(self.sm.sessions.values().filter(|s| s.state == PduState::Active && s.always_on).map(|s| s.id));
        self.ul_data_status.sort_unstable();
        self.ul_data_status.dedup();
        if !self.ul_data_status.is_empty() {
            full.set("Uplink data status", &super::amf_mm::psi_bitmap(&self.ul_data_status));
        }
        let pdu = self.out_initial(outer, &full, true);
        self.proc = Proc::Service { service_type };
        self.start_t3517(now);
        self.t3512.stop();
        self.conn = ConnMode::Connected;
        self.set_state(MmState::ServiceRequestInitiated);
        vec![pdu]
    }

    /// Service request in 5GMM-CONNECTED mode (TS 24.501 V19.8.0 5.6.1.1: purpose b), initiation case e)): user data pending for active PDU sessions `ul_data`
    /// without user-plane resources while the N1 NAS signalling connection is up. The SERVICE REQUEST (service type "data",
    /// PDU session status, Uplink data status) is not an initial NAS message here: integrity protected and ciphered with the
    /// current NAS security context as a whole (4.4.6 applies to initial messages only). T3517 runs as in 5GMM-IDLE.
    pub fn service_request_connected(&mut self, now: u64, ul_data: &[u8]) -> Vec<Vec<u8>> {
        if self.state != MmState::Registered(RegSub::NormalService) || self.conn != ConnMode::Connected || self.sec.is_none() || self.t3525.running() {
            return Vec::new();
        }
        let Some(g) = self.guti else { return Vec::new() };
        let ul: Vec<u8> = ul_data.iter().copied().filter(|p| self.sm.state(*p) == PduState::Active).collect();
        if ul.is_empty() {
            return Vec::new();
        }
        let mut m = NasMessage::mm(MT_SERVICE_REQUEST)
            .with("ngKSI", &[self.ngksi_half()])
            .with("Service type", &[1])
            .with("5G-S-TMSI", &g.s_tmsi().encode().unwrap_or_default());
        m.set("PDU session status", &self.sm.pdu_session_status());
        m.set("Uplink data status", &super::amf_mm::psi_bitmap(&ul));
        self.ul_data_status = ul;
        let pdu = self.out_protected(&m);
        self.proc = Proc::Service { service_type: 1 };
        self.start_t3517(now);
        self.set_state(MmState::ServiceRequestInitiated);
        vec![pdu]
    }

    fn handle_service_accept(&mut self, m: &NasMessage) -> Vec<Vec<u8>> {
        if self.state != MmState::ServiceRequestInitiated {
            return Vec::new();
        }
        self.t3517.stop();
        self.trace.push(|| "STOP T3517".to_string());
        // 5.6.1.4.1: local release of the single access PDU sessions not INACTIVE / ACTIVE PENDING here that the AMF reports
        // as PDU SESSION INACTIVE (PDU session status IE, 9.11.3.44)
        if let Some(b) = m.get("PDU session status") {
            let on = super::amf_mm::psis_of_bitmap(b);
            let ids: Vec<u8> = self.sm.sessions.keys().copied().collect();
            for id in ids {
                if !on.contains(&id) && self.sm.state(id) == PduState::Active {
                    self.sm.sessions.get_mut(&id).unwrap().state = PduState::Inactive;
                    self.trace.push(|| format!("PDU session {id} released locally (PDU session status of the SERVICE ACCEPT)"));
                }
            }
        }
        // PDU session reactivation result IE (9.11.3.42): bit 1 = the user plane requested in the Uplink data status IE was not
        // re-established
        self.reactivation_failed = m.get("PDU session reactivation result").map(super::amf_mm::psis_of_bitmap).unwrap_or_default();
        self.ul_data_status.clear();
        self.sr_attempts = 0;
        self.proc = Proc::None;
        self.set_state(MmState::Registered(RegSub::NormalService));
        self.events.push(UeEvent::ServiceAccepted);
        Vec::new()
    }

    fn handle_service_reject(&mut self, now: u64, m: &NasMessage) -> Vec<Vec<u8>> {
        if self.state != MmState::ServiceRequestInitiated {
            return Vec::new();
        }
        let c = m.get("5GMM cause").and_then(|b| b.first().copied()).unwrap_or(0);
        self.t3517.stop();
        self.proc = Proc::None;
        self.events.push(UeEvent::ServiceRejected(c));
        let c = self.map_cause_78(now, c);
        match c {
            cause::UE_IDENTITY_NOT_DERIVED | cause::IMPLICITLY_DEREGISTERED => {
                // 5.6.1.5: delete the 5G-GUTI, TAI list, last visited TAI and ngKSI, 5U2, then initial registration.
                self.update_status = UpdateStatus::U2NotUpdated;
                self.guti = None;
                self.tai_list.clear();
                self.last_tai = None;
                self.sec = None;
                self.sm.release_all_local();
                self.set_state(MmState::Deregistered(DeregSub::NormalService));
                self.start_registration(now, RegType::Initial)
            }
            cause::ILLEGAL_UE | cause::ILLEGAL_ME | cause::SERVICES_NOT_ALLOWED | cause::PLMN_NOT_ALLOWED | cause::TA_NOT_ALLOWED
            | cause::ROAMING_NOT_ALLOWED_IN_TA | cause::NO_SUITABLE_CELLS => {
                self.update_status = UpdateStatus::U3RoamingNotAllowed;
                self.guti = None;
                self.tai_list.clear();
                self.last_tai = None;
                self.sec = None;
                if matches!(c, cause::ILLEGAL_UE | cause::ILLEGAL_ME) {
                    self.usim_invalid = true;
                }
                self.sm.release_all_local();
                self.set_state(MmState::Deregistered(if self.usim_invalid { DeregSub::NoSupi } else { DeregSub::PlmnSearch }));
                Vec::new()
            }
            _ => {
                self.set_state(MmState::Registered(RegSub::NormalService));
                Vec::new()
            }
        }
    }

    // ---- 5GSM ----------------------------------------------------------------------------------------

    /// Establish PDU session `id` (UL NAS TRANSPORT carrying PDU SESSION ESTABLISHMENT REQUEST).
    pub fn establish_pdu_session(&mut self, now: u64, id: u8, ty: PduSessionType, dnn: &str) -> Vec<Vec<u8>> {
        self.establish_pdu_session_on(now, id, ty, dnn, None)
    }

    /// As [`UeMm::establish_pdu_session`] on S-NSSAI `snssai` (`None` = `UeConfig::pdu_snssai`).
    pub fn establish_pdu_session_on(&mut self, now: u64, id: u8, ty: PduSessionType, dnn: &str, snssai: Option<crate::nas_ie::Snssai>) -> Vec<Vec<u8>> {
        if !matches!(self.state, MmState::Registered(_)) || self.sec.is_none() {
            return Vec::new();
        }
        // TS 23.501 V19.9.0 5.15.5.3: "The UE includes the appropriate S-NSSAI from this Allowed NSSAI": no request on a slice
        // the network did not allow (e.g. the mission-critical slice of a subscription without it, docs/mcptt.md 9)
        if let Some(s) = snssai.as_ref().filter(|s| !self.allowed_nssai.is_empty() && !self.allowed_nssai.iter().any(|a| a.sst == s.sst && a.sd == s.sd)) {
            let (sst, sd) = (s.sst, s.sd);
            self.trace.push(|| format!("S-NSSAI {sst}/{sd:?} is not in the Allowed NSSAI: no PDU session {id} establishment request"));
            return Vec::new();
        }
        self.sm.timers = super::ntn::NasTimerSet::for_access(self.ntn.access);
        match self.sm.establish_with(now, id, ty, dnn, snssai) {
            Ok(tx) => self.sm_out(vec![tx]),
            Err(_) => Vec::new(),
        }
    }

    pub fn modify_pdu_session(&mut self, now: u64, id: u8, rules: &[crate::nas_ie::QosRule]) -> Vec<Vec<u8>> {
        self.sm.timers = super::ntn::NasTimerSet::for_access(self.ntn.access);
        match self.sm.modify(now, id, rules) {
            Ok(tx) => self.sm_out(vec![tx]),
            Err(_) => Vec::new(),
        }
    }

    pub fn release_pdu_session(&mut self, now: u64, id: u8) -> Vec<Vec<u8>> {
        self.sm.timers = super::ntn::NasTimerSet::for_access(self.ntn.access);
        match self.sm.release(now, id) {
            Ok(tx) => self.sm_out(vec![tx]),
            Err(_) => Vec::new(),
        }
    }

    /// Multicast MBS join / leave on PDU session `id` (5GSM `UeSm::mbs`, docs/mcptt.md 7).
    pub fn mbs(&mut self, now: u64, id: u8, op: u8, tmgi: crate::nas_mbs::Tmgi) -> Vec<Vec<u8>> {
        self.sm.timers = super::ntn::NasTimerSet::for_access(self.ntn.access);
        match self.sm.mbs(now, id, op, tmgi) {
            Ok(tx) => self.sm_out(vec![tx]),
            Err(_) => Vec::new(),
        }
    }

    // ---- downlink ------------------------------------------------------------------------------------

    fn status(&mut self, cause: u8) -> Vec<u8> {
        let m = NasMessage::mm(MT_STATUS_5GMM).with("5GMM cause", &[cause]);
        self.out_protected(&m)
    }

    /// Process one downlink NAS PDU; returns the uplink PDUs to send.
    pub fn on_downlink(&mut self, now: u64, pdu: &[u8]) -> Vec<Vec<u8>> {
        let out = self.on_downlink_inner(now, pdu);
        let mut out = out;
        if let Some(k) = self.pending_registration.take() {
            if matches!(self.state, MmState::Registered(_)) && self.conn == ConnMode::Connected {
                out.extend(self.start_registration(now, k));
            }
        }
        out
    }

    fn on_downlink_inner(&mut self, now: u64, pdu: &[u8]) -> Vec<Vec<u8>> {
        if pdu.len() >= 2 && pdu[0] != EPD_5GMM && pdu[0] != EPD_5GSM {
            return Vec::new(); // unknown EPD: ignored (7.2)
        }
        let sht = if pdu.len() >= 2 && pdu[0] == EPD_5GMM { pdu[1] & 0x0f } else { 0 };
        let (plain, protected) = if sht != 0 {
            if sht == SEC_INTEGRITY_NEW_CTX {
                // Only the Security Mode Command uses the new-context header.
                return self.handle_smc(now, pdu, None);
            }
            if sht == SEC_INTEGRITY_CIPHERED_NEW_CTX {
                return Vec::new();
            }
            let Some(sec) = &mut self.sec else { return Vec::new() };
            match sec.unprotect(pdu) {
                Ok(u) => (u.plain, true),
                Err(_) => {
                    self.trace.push(|| "DISCARD integrity failure".to_string());
                    return Vec::new();
                }
            }
        } else {
            (pdu.to_vec(), false)
        };
        let m = match decode_message(&plain) {
            Ok(m) => m,
            Err(e) => {
                return match e.cause() {
                    Some(c) => vec![self.status(c)],
                    None => Vec::new(),
                }
            }
        };
        if m.epd == EPD_5GSM {
            return Vec::new();
        }
        let t = m.msg_type;
        self.trace.push(|| format!("RX {}", mm_name(t)));
        // Plain messages once a context exists: only the messages allowed before security (4.4.4.3).
        if !protected && self.sec.is_some() {
            let ok = matches!(t, MT_AUTHENTICATION_REQUEST | MT_AUTHENTICATION_RESULT | MT_AUTHENTICATION_REJECT | MT_IDENTITY_REQUEST | MT_REGISTRATION_REJECT | MT_SERVICE_REJECT | MT_DEREGISTRATION_REQUEST_UE_TERM);
            if !ok {
                self.trace.push(|| "DISCARD plain message in secured state".to_string());
                return Vec::new();
            }
        }
        match t {
            MT_AUTHENTICATION_REQUEST => self.handle_auth_request(now, &m),
            MT_AUTHENTICATION_RESULT => self.handle_auth_result(&m),
            MT_AUTHENTICATION_REJECT => self.handle_auth_reject(),
            MT_IDENTITY_REQUEST => self.handle_identity_request(now, &m),
            MT_REGISTRATION_ACCEPT => self.handle_registration_accept(now, &m),
            MT_REGISTRATION_REJECT => self.handle_registration_reject(now, &m),
            MT_DEREGISTRATION_ACCEPT_UE_ORIG => {
                if self.state == MmState::DeregisteredInitiated {
                    self.t3521.stop();
                    self.trace.push(|| "STOP T3521".to_string());
                    self.finish_deregistration();
                    Vec::new()
                } else {
                    vec![self.status(CAUSE_MSG_NOT_COMPATIBLE_STATE)]
                }
            }
            MT_DEREGISTRATION_REQUEST_UE_TERM => self.handle_network_dereg(now, &m),
            MT_SERVICE_ACCEPT => self.handle_service_accept(&m),
            MT_SERVICE_REJECT => self.handle_service_reject(now, &m),
            MT_CONFIGURATION_UPDATE_COMMAND => self.handle_config_update(&m),
            MT_NOTIFICATION => {
                let r = self.out_protected(&NasMessage::mm(MT_NOTIFICATION_RESPONSE));
                vec![r]
            }
            MT_DL_NAS_TRANSPORT => {
                let ty = m.get("Payload container type").and_then(|b| b.first().copied()).unwrap_or(0);
                let id = m.get("PDU session ID").and_then(|b| b.first().copied()).unwrap_or(0);
                if ty == 2 {
                    self.sms_in.push(m.get("Payload container").unwrap_or(&[]).to_vec());
                    return Vec::new();
                }
                if ty != 1 {
                    return Vec::new();
                }
                let payload = m.get("Payload container").unwrap_or(&[]).to_vec();
                // with a 5GMM cause the payload is the UE's own uplink 5GSM message, returned (TS 24.501 V19.8.0 5.4.5.3.1 e)
                if let Some(c) = m.get("5GMM cause").and_then(|b| b.first().copied()) {
                    self.sm.on_not_forwarded(id, &payload, c);
                    return Vec::new();
                }
                let v = self.sm.on_dl(now, id, &payload);
                self.sm_out(v)
            }
            MT_STATUS_5GMM => Vec::new(),
            other => {
                if lookup(EPD_5GMM, other).is_none() {
                    vec![self.status(CAUSE_MSG_TYPE_NONEXISTENT)]
                } else {
                    vec![self.status(CAUSE_MSG_NOT_COMPATIBLE_STATE)]
                }
            }
        }
    }

    fn handle_config_update(&mut self, m: &NasMessage) -> Vec<Vec<u8>> {
        if !matches!(self.state, MmState::Registered(_)) {
            return vec![self.status(CAUSE_MSG_NOT_COMPATIBLE_STATE)];
        }
        let ind = m.get("Configuration update indication").and_then(|b| b.first().copied()).unwrap_or(0);
        let ack = ind & 1 != 0;
        let red = ind & 2 != 0;
        if let Some(g) = m.get("5G-GUTI").and_then(|b| MobileIdentity::decode(b).ok()).and_then(|i| Guti5g::from_identity(&i)) {
            if self.guti != Some(g) {
                self.events.push(UeEvent::GutiChanged);
            }
            self.guti = Some(g);
            self.t3519.stop();
            self.stored_suci = None;
        }
        if let Some(t) = m.get("TAI list") {
            self.tai_list = t.to_vec();
        }
        if let Some(n) = m.get("Allowed NSSAI").and_then(|b| decode_nssai(b).ok()) {
            self.allowed_nssai = n;
        }
        // 5.4.4.3: a new Configured NSSAI and the Network slicing subscription change indication as in the accept
        self.accept_slicing(m);
        let mut out = Vec::new();
        if ack {
            out.push(self.out_protected(&NasMessage::mm(MT_CONFIGURATION_UPDATE_COMPLETE)));
        }
        if red {
            // TS 24.501 V19.8.0 5.4.4.3: "after the completion of the generic UE configuration update procedure and the release
            // of the existing N1 NAS signalling connection", a registration for mobility and periodic registration update
            self.register_after_release = true;
        }
        out
    }

    // ---- timers --------------------------------------------------------------------------------------

    /// Run the timers; returns uplink PDUs (retransmissions, new registration attempts).
    pub fn poll(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.ntn.plmns_not_allowed.expire(now);
        if matches!(self.proc, Proc::None) {
            self.ntn.latch();
        }
        if self.t3510.poll(now) {
            let n = self.t3510.expiries;
            self.trace.push(|| format!("EXPIRY T3510 #{n}"));
            // T3510: abort the procedure, release the connection locally and apply the attempt counter handling.
            self.registration_failed_attempt(now, false);
        }
        if self.t3511.poll(now) {
            self.trace.push(|| "EXPIRY T3511".to_string());
            let kind = if self.last_reg_type == RegType::Initial && self.guti.is_none() { RegType::Initial } else { self.last_reg_type };
            self.state_for_retry();
            out.extend(self.start_registration(now, kind));
        }
        if self.t3502.poll(now) {
            self.trace.push(|| "EXPIRY T3502".to_string());
            self.reg_attempts = 0;
            let kind = if matches!(self.state, MmState::Registered(_)) { RegType::Mobility } else { RegType::Initial };
            self.state_for_retry();
            out.extend(self.start_registration(now, kind));
        }
        if self.t3512.poll(now) {
            self.trace.push(|| "EXPIRY T3512".to_string());
            if matches!(self.state, MmState::Registered(_)) && self.conn == ConnMode::Idle {
                out.extend(self.start_registration(now, RegType::Periodic));
            }
        }
        if self.t3517.poll(now) {
            let n = self.t3517.expiries;
            self.trace.push(|| format!("EXPIRY T3517 #{n}"));
            self.proc = Proc::None;
            self.sr_attempts += 1;
            self.set_state(MmState::Registered(RegSub::NormalService));
            if self.sr_attempts >= ATTEMPT_LIMIT {
                self.t3525.start(now, t::T3525_DEFAULT);
                self.trace.push(|| "START T3525".to_string());
            }
            self.release_n1();
            self.conn = ConnMode::Idle;
        }
        if self.t3521.poll(now) {
            let n = self.t3521.expiries;
            self.trace.push(|| format!("EXPIRY T3521 #{n}"));
            if n < MAX_EXPIRIES {
                // Retransmit the DEREGISTRATION REQUEST and restart T3521.
                let id = self.initial_identity(now);
                let outer = NasMessage::mm(MT_DEREGISTRATION_REQUEST_UE_ORIG)
                    .with("De-registration type", &[dereg_type_ie(false, false, 1)])
                    .with("ngKSI", &[self.ngksi_half()])
                    .with("5GS mobile identity", &id.encode().unwrap_or_default());
                let full = outer.clone();
                out.push(self.out_initial(outer, &full, false));
                self.t3521.start(now, self.ntn.timers.t3521);
                self.trace.push(|| "START T3521".to_string());
            } else {
                // Fifth expiry: abort, DEREGISTERED.
                self.finish_deregistration();
            }
        }
        if self.t3520.poll(now) {
            self.trace.push(|| "EXPIRY T3520".to_string());
            // First expiry: the network is considered false; release locally and treat the cell as barred.
            self.events.push(UeEvent::NetworkFalse);
            self.stopped_retx = false;
            if self.state == MmState::RegisteredInitiated {
                self.registration_failed_attempt(now, false);
            } else {
                self.release_n1();
            }
        }
        if self.t3516.poll(now) {
            self.trace.push(|| "EXPIRY T3516".to_string());
            self.rand_res = None;
        }
        if self.t3519.poll(now) {
            self.trace.push(|| "EXPIRY T3519".to_string());
            self.stored_suci = None;
        }
        if self.t3525.poll(now) {
            self.trace.push(|| "EXPIRY T3525".to_string());
            self.sr_attempts = 0;
        }
        self.t3346.poll(now);
        let v = self.sm.poll(now);
        out.extend(self.sm_out(v));
        if self.register_after_release && self.conn == ConnMode::Idle {
            self.register_after_release = false;
            self.pending_registration = Some(RegType::Mobility);
        }
        if let Some(k) = self.pending_registration.take() {
            if matches!(self.state, MmState::Registered(_)) {
                out.extend(self.start_registration(now, k));
            } else {
                self.pending_registration = Some(k);
            }
        }
        out
    }

    /// Before a timer-triggered registration the UE is in the matching "attempting" sub-state; move to a state
    /// from which `start_registration` is allowed.
    fn state_for_retry(&mut self) {
        if matches!(self.state, MmState::Deregistered(_) | MmState::Registered(_)) {
            return;
        }
        self.state = MmState::Deregistered(DeregSub::NormalService);
    }
}
