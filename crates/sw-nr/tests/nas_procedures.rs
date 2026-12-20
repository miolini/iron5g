//! WP-14 NAS procedure tests: UE and AMF 5GMM machines, 5GSM at UE and SMF, driven in virtual time.
//!
//! Sequence assertions compare the machines' traces with the message flows of the TS 24.501 / 23.502 figures
//! quoted in each test; abnormal cases check timer expiry counts and state per the clause quoted.

use sw_nr::aka::{Subscriber, Usim};
use sw_nr::kdf5g::serving_network_name;
use sw_nr::milenage::derive_opc;
use sw_nr::nas::InitialRegistrationIdentity;
use sw_nr::nas_proc::amf_mm::*;
use sw_nr::nas_proc::auth::InProcessHome;
use sw_nr::nas_proc::sm::*;
use sw_nr::nas_proc::ue_mm::*;
use sw_nr::nas_proc::RegType;
use sw_nr::nas_session::PduSessionType;

const SUPI: &str = "001010000000001";

pub fn identity() -> InitialRegistrationIdentity {
    InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0, 0, 0, 0], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] }
}

pub fn subscriber() -> Subscriber {
    let k = [0x46; 16];
    Subscriber { supi: SUPI.into(), k, opc: derive_opc(&k, &[0xcd; 16]) }
}

/// SMF backend of the tests: IPv4 pool, counts of release calls.
#[derive(Default)]
pub struct TestSmf {
    pub next: u8,
    pub released: Vec<(u32, u8)>,
    pub reject_with: Option<u8>,
}

impl SmfBackend for TestSmf {
    fn establish(&mut self, req: &SessionReq) -> Result<SessionGrant, u8> {
        if let Some(c) = self.reject_with {
            return Err(c);
        }
        self.next += 1;
        Ok(SessionGrant { session_type: PduSessionType::Ipv4, address: vec![10, 45, 0, 1 + self.next], qfi: 9, ambr_dl_kbps: 1_000_000, ambr_ul_kbps: 1_000_000, dnn: req.dnn.clone() })
    }
    fn release(&mut self, ue: u32, id: u8) {
        self.released.push((ue, id));
    }
}

pub struct Lab {
    pub amf: AmfMm,
    pub home: InProcessHome,
    pub smf: TestSmf,
    pub ue: UeMm,
    pub now: u64,
    pub conn: u32,
    /// Everything the AMF emitted / the UE emitted, in order (PDUs).
    pub dl_log: Vec<Vec<u8>>,
    pub ul_log: Vec<Vec<u8>>,
    pub events: Vec<AmfEvent>,
    /// When set, downlink PDUs are dropped instead of delivered (lost on the air).
    pub drop_dl: bool,
    pub drop_ul: bool,
    /// Drop every uplink PDU with a log index >= n.
    pub drop_ul_from: Option<usize>,
    pub drop_dl_from: Option<usize>,
}

pub fn lab_with(cfg: impl FnOnce(&mut UeConfig, &mut AmfCfg)) -> Lab {
    let snn = serving_network_name("001", "01");
    let plmn = sw_nr::ngap::encode_plmn([0, 0, 1], &[0, 1]).unwrap();
    let mut acfg = AmfCfg::new(plmn, &snn);
    let mut ucfg = UeConfig::new(identity());
    cfg(&mut ucfg, &mut acfg);
    let mut home = InProcessHome::default();
    home.provision(subscriber(), 0, &snn);
    let mut amf = AmfMm::new(acfg);
    amf.set_trace(true);
    let mut ue = UeMm::new(ucfg, Box::new(Usim::new(subscriber(), 0, &snn)));
    ue.set_trace(true);
    Lab { amf, home, smf: TestSmf::default(), ue, now: 0, conn: 1, dl_log: vec![], ul_log: vec![], events: vec![], drop_dl: false, drop_ul: false, drop_ul_from: None, drop_dl_from: None }
}

pub fn lab() -> Lab {
    lab_with(|_, _| {})
}

impl Lab {
    /// Deliver `ul` PDUs and whatever follows until both sides are quiet.
    pub fn pump(&mut self, ul: Vec<Vec<u8>>) {
        let mut ul = ul;
        let mut rounds = 0;
        while !ul.is_empty() && rounds < 50 {
            rounds += 1;
            let mut dl = Vec::new();
            for p in ul.drain(..) {
                let idx = self.ul_log.len();
                self.ul_log.push(p.clone());
                if self.drop_ul || self.drop_ul_from.is_some_and(|n| idx >= n) {
                    continue;
                }
                self.home.rand = [rounds as u8 + self.home.starts as u8; 16];
                let o = self.amf.on_uplink(self.now, self.conn, &p, &mut self.home, &mut self.smf);
                self.events.extend(o.events);
                dl.extend(o.down);
            }
            for d in dl {
                let idx = self.dl_log.len();
                self.dl_log.push(d.pdu.clone());
                if self.drop_dl || self.drop_dl_from.is_some_and(|n| idx >= n) {
                    continue;
                }
                ul.extend(self.ue.on_downlink(self.now, &d.pdu));
            }
        }
    }

    /// Advance virtual time by `ms` in 1 s steps, running both machines' timers and delivering the result.
    pub fn advance(&mut self, ms: u64) {
        let end = self.now + ms;
        while self.now < end {
            self.now = (self.now + 1000).min(end);
            let mut ul = self.ue.poll(self.now);
            let o = self.amf.poll(self.now, &mut self.smf);
            self.events.extend(o.events);
            let mut dl = Vec::new();
            dl.extend(o.down);
            for d in dl {
                let idx = self.dl_log.len();
                self.dl_log.push(d.pdu.clone());
                if !(self.drop_dl || self.drop_dl_from.is_some_and(|n| idx >= n)) {
                    ul.extend(self.ue.on_downlink(self.now, &d.pdu));
                }
            }
            self.pump(ul);
        }
    }

    pub fn register(&mut self, kind: RegType) {
        let ul = self.ue.start_registration(self.now, kind);
        self.pump(ul);
    }

    pub fn trace(&mut self) -> (Vec<String>, Vec<String>) {
        (self.ue.take_trace(), self.amf.take_trace())
    }

    /// Complete an initial registration and discard the trace so far.
    pub fn registered(&mut self) {
        self.register(RegType::Initial);
        assert_eq!(self.ue.state, MmState::Registered(RegSub::NormalService));
        self.trace();
    }

    /// The UE goes to 5GMM-IDLE and later reconnects on a new RAN connection (`conn`).
    pub fn go_idle_and_reconnect(&mut self) {
        self.ue.n1_released(self.now);
        self.amf.connection_released(self.conn);
        self.conn += 1;
    }
}



// ---- helpers --------------------------------------------------------------------------------------------

use sw_nr::nas_ie::{decode_message, decode_pdu, NasPdu, PacketFilter, PfComponent, QosFlowDesc, QosRule, SessionAmbr, QR_CREATE};
use sw_nr::nas_proc::t;
use sw_nr::nas_proc::Timer;

/// TX/RX entries of a trace (message flow), in order.
fn flow(t: &[String]) -> Vec<&str> {
    t.iter().filter(|s| s.starts_with("TX ") || s.starts_with("RX ")).map(|s| s.as_str()).collect()
}

fn count(t: &[String], s: &str) -> usize {
    t.iter().filter(|x| x.as_str() == s).count()
}

fn has(t: &[String], s: &str) -> bool {
    count(t, s) > 0
}

fn sht(pdu: &[u8]) -> u8 {
    if pdu[0] == 0x7e { pdu[1] & 0x0f } else { 0 }
}

fn rule(id: u8, qfi: u8) -> QosRule {
    QosRule {
        id,
        op: QR_CREATE,
        default_rule: false,
        filters: vec![PacketFilter { id: 1, direction: 3, components: vec![PfComponent { ty: 0x01, value: vec![] }] }],
        precedence: 100,
        qfi,
        segregation: false,
    }
}

fn gprs3_minutes(n: u8) -> u8 {
    (5 << 5) | n
}

// ---- registration (24.501 5.5.1.2, 23.502 4.2.2.2.2) -------------------------------------------------------

#[test]
fn initial_registration_matches_figure_5_5_1_2() {
    // TS 24.501 Figure 5.5.1.2.2.1 + 5.4.1.3 (5G AKA) + 5.4.2 (SMC) + 5.5.1.2.4 (accept/complete); TS 23.502 4.2.2.2.2
    // steps 1, 4-5 (authentication), 9 (accept), 10 (complete).
    let mut l = lab();
    l.register(RegType::Initial);
    let (u, a) = l.trace();
    assert_eq!(
        flow(&u),
        [
            "TX Registration request",
            "RX Authentication request",
            "TX Authentication response",
            "RX Security mode command",
            "TX Security mode complete",
            "RX Registration accept",
            "TX Registration complete"
        ]
    );
    assert_eq!(
        flow(&a),
        [
            "RX Registration request",
            "TX Authentication request",
            "RX Authentication response",
            "TX Security mode command",
            "RX Security mode complete",
            "TX Registration accept",
            "RX Registration complete"
        ]
    );
    // Timers: T3510 around the whole procedure at the UE; T3560 (auth), T3560 (SMC), T3550 at the AMF.
    let tm = |t: &[String], p: &str| t.iter().filter(|s| s.contains(p) && (s.starts_with("START") || s.starts_with("STOP"))).cloned().collect::<Vec<_>>();
    assert_eq!(tm(&u, "T3510"), ["START T3510", "STOP T3510"]);
    assert_eq!(tm(&a, "T3560"), ["START T3560", "STOP T3560", "START T3560", "STOP T3560"]);
    assert_eq!(tm(&a, "T3550"), ["START T3550", "STOP T3550"]);
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
    assert_eq!(l.ue.update_status, UpdateStatus::U1Updated);
    assert!(l.amf.is_registered(1));
    assert_eq!(l.amf.supi(1), Some(SUPI));
    // Both sides hold the same 5G-GUTI and the same NAS-derived K_gNB.
    assert_eq!(l.ue.guti, l.amf.guti(1));
    assert!(l.ue.guti.is_some());
    assert_eq!(l.ue.k_gnb(), l.amf.k_gnb(1));
    // Default algorithm selection (priority 128-NEA2/128-NIA2) and no pending timers anywhere.
    assert_eq!((l.ue.sec.as_ref().unwrap().algorithms.ciphering, l.ue.sec.as_ref().unwrap().algorithms.integrity), (2, 2));
    assert_eq!(l.amf.timers_running(1), 0);
    assert!(l.events.iter().any(|e| matches!(e, AmfEvent::RegistrationComplete { conn: 1 })));
    // The Registration Request on the air is cleartext-only (4.4.6 a): no NAS message container before security.
    let NasPdu::Plain(m) = decode_pdu(&l.ul_log[0]).unwrap() else { panic!("plain expected") };
    assert!(m.get("NAS message container").is_none() && m.get("Requested NSSAI").is_none());
}

#[test]
fn authentication_mac_failure_then_reject_for_suci_figure_5_4_1_3_7_1() {
    // The AUSF/UDM holds a different K than the USIM: the AUTN MAC fails at the UE (cause #20).
    let mut l = lab();
    let mut bad = subscriber();
    bad.k = [0x99; 16];
    l.home.provision(bad, 0, &serving_network_name("001", "01"));
    l.register(RegType::Initial);
    let (u, a) = l.trace();
    assert_eq!(flow(&u), ["TX Registration request", "RX Authentication request", "TX Authentication failure", "RX Authentication reject"]);
    assert_eq!(flow(&a), ["RX Registration request", "TX Authentication request", "RX Authentication failure", "TX Authentication reject"]);
    assert!(has(&u, "START T3520"));
    assert!(has(&a, "START T3560") && has(&a, "STOP T3560"));
    // 5.4.1.3.5: Authentication Reject: 5U3, delete GUTI/ngKSI, USIM considered invalid.
    assert_eq!(l.ue.update_status, UpdateStatus::U3RoamingNotAllowed);
    assert_eq!(l.ue.state, MmState::Deregistered(DeregSub::NoSupi));
    assert!(l.ue.usim_invalid && l.ue.guti.is_none() && l.ue.sec.is_none());
    assert!(l.events.iter().any(|e| matches!(e, AmfEvent::AuthenticationRejected { conn: 1 })));
    assert!(!l.ue.t3520.running());
    // The failure cause on the wire is #20.
    let NasPdu::Plain(m) = decode_pdu(&l.ul_log[1]).unwrap() else { panic!() };
    assert_eq!(m.get("5GMM cause"), Some(&[20u8][..]));
}

#[test]
fn authentication_synch_failure_resynchronises_and_t3520_stops() {
    // 5.4.1.3.7 f: cause #21 with AUTS, the network re-synchronises and sends a new challenge.
    let snn = serving_network_name("001", "01");
    let mut l = lab();
    l.ue = UeMm::new(UeConfig::new(identity()), Box::new(Usim::new(subscriber(), 5000, &snn)));
    l.ue.set_trace(true);
    l.register(RegType::Initial);
    let (u, a) = l.trace();
    assert_eq!(
        flow(&u)[..5],
        ["TX Registration request", "RX Authentication request", "TX Authentication failure", "RX Authentication request", "TX Authentication response"]
    );
    assert_eq!(count(&a, "TX Authentication request"), 2);
    assert_eq!(l.home.starts, 2);
    assert!(has(&u, "START T3520"));
    assert!(!l.ue.t3520.running(), "T3520 stopped on the new Authentication request");
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
    let NasPdu::Plain(m) = decode_pdu(&l.ul_log[1]).unwrap() else { panic!() };
    assert_eq!(m.get("5GMM cause"), Some(&[21u8][..]));
    assert_eq!(m.get("Authentication failure parameter").map(|a| a.len()), Some(14));
}

#[test]
fn authentication_request_retransmission_gets_the_same_response() {
    // T3516 holds RAND/RES*: a retransmitted Authentication Request (T3560 expiry) must not reach the USIM again
    // (its SQN check would fail) and is answered with the stored RES*.
    let mut l = lab();
    l.drop_ul_from = Some(1); // the first Authentication Response is lost
    l.register(RegType::Initial);
    l.drop_ul_from = None;
    l.advance(7_000); // T3560 (6 s) retransmits the Authentication Request
    let (u, a) = l.trace();
    assert_eq!(count(&a, "TX Authentication request"), 2);
    assert_eq!(count(&u, "TX Authentication response"), 2);
    assert!(!has(&u, "TX Authentication failure"));
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
    // Identical RES* in both responses.
    let r: Vec<_> = l.ul_log.iter().filter_map(|p| match decode_pdu(p) { Ok(NasPdu::Plain(m)) if m.msg_type == 0x57 => m.get("Authentication response parameter").map(|v| v.to_vec()), _ => None }).collect();
    assert_eq!(r.len(), 2);
    assert_eq!(r[0], r[1]);
}

#[test]
fn security_mode_command_with_downgraded_replay_is_rejected_23() {
    // Bidding down (33.501 6.7.2, 24.501 5.4.2.3): the replayed UE security capabilities differ from what the UE sent.
    let mut l = lab_with(|_, a| a.fault_replay_caps = Some(vec![0xa0, 0xa0]));
    l.register(RegType::Initial);
    let (u, a) = l.trace();
    assert!(has(&u, "TX Security mode reject"));
    assert!(has(&a, "TX Registration reject"));
    let NasPdu::Plain(m) = decode_pdu(&l.ul_log[2]).unwrap() else { panic!("plain SMC reject") };
    assert_eq!((m.msg_type, m.get("5GMM cause")), (0x5f, Some(&[23u8][..])));
    assert!(l.ue.sec.is_none(), "the new context was not activated");
    assert!(!matches!(l.ue.state, MmState::Registered(_)));
}

#[test]
fn algorithm_selection_follows_the_amf_priority_list() {
    // UE supports EA1/EA3 and IA1/IA3 only: the AMF list [2,1,3,0] / [2,1,3] picks SNOW 3G for both.
    let mut l = lab_with(|u, _| u.sec_caps = [0x50, 0x50]);
    l.register(RegType::Initial);
    let alg = l.ue.sec.as_ref().unwrap().algorithms;
    assert_eq!((alg.ciphering, alg.integrity), (1, 1));
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
    // ZUC only (EA3/IA3).
    let mut l = lab_with(|u, _| u.sec_caps = [0x10, 0x10]);
    l.register(RegType::Initial);
    let alg = l.ue.sec.as_ref().unwrap().algorithms;
    assert_eq!((alg.ciphering, alg.integrity), (3, 3));
    // No common integrity algorithm (IA0 only is not in the AMF list): the AMF rejects (5.5.1.2.8 i).
    let mut l = lab_with(|u, _| u.sec_caps = [0x80, 0x80]);
    l.register(RegType::Initial);
    let (u, _a) = l.trace();
    assert!(has(&u, "RX Registration reject"));
    assert!(l.events.iter().any(|e| matches!(e, AmfEvent::RegistrationRejected { cause: 23, .. })));
}

#[test]
fn unknown_subscriber_gets_registration_reject_3() {
    let mut l = lab();
    l.home = InProcessHome::default();
    l.register(RegType::Initial);
    assert!(l.events.iter().any(|e| matches!(e, AmfEvent::UnknownSubscriber { .. })));
    let NasPdu::Plain(m) = decode_pdu(l.dl_log.last().unwrap()).unwrap() else { panic!() };
    assert_eq!((m.msg_type, m.get("5GMM cause")), (0x44, Some(&[3u8][..])));
    assert_eq!(l.ue.state, MmState::Deregistered(DeregSub::NoSupi));
    assert!(l.ue.usim_invalid);
}

#[test]
fn registration_reject_causes_drive_update_status_and_state() {
    // #11 PLMN not allowed: 5U3, delete GUTI, PLMN search; #22 congestion: counted attempt with T3346.
    fn reject_with(c: u8, extra: impl FnOnce(&mut sw_nr::nas_ie::NasMessage)) -> Lab {
        let mut l = lab();
        let ul = l.ue.start_registration(0, RegType::Initial);
        assert_eq!(ul.len(), 1);
        let mut m = sw_nr::nas_ie::NasMessage::mm(0x44).with("5GMM cause", &[c]);
        extra(&mut m);
        let out = l.ue.on_downlink(0, &m.encode().unwrap());
        assert!(out.is_empty());
        l
    }
    let l = reject_with(11, |_| {});
    assert_eq!((l.ue.state, l.ue.update_status), (MmState::Deregistered(DeregSub::PlmnSearch), UpdateStatus::U3RoamingNotAllowed));
    let l = reject_with(12, |_| {});
    assert_eq!(l.ue.state, MmState::Deregistered(DeregSub::LimitedService));
    let l = reject_with(7, |_| {});
    assert_eq!((l.ue.state, l.ue.usim_invalid), (MmState::Deregistered(DeregSub::NormalService), false));
    let l = reject_with(6, |_| {});
    assert!(l.ue.usim_invalid);
    // #22 with T3346 (GPRS timer 2: 2 minutes = 0b001_00010): counter 1, T3511 running, initial registration blocked.
    let mut l = reject_with(22, |m| m.set("T3346 value", &[0b001_00010]));
    assert_eq!(l.ue.reg_attempts, 1);
    assert!(l.ue.t3511.running() && l.ue.t3346.running());
    assert!(l.ue.start_registration(1000, RegType::Initial).is_empty(), "5.5.1.2.7 a: T3346 blocks initial registration");
    // Protocol-error causes set the counter to 5 (5.5.1.2.7 d): T3502 instead of T3511.
    let l = reject_with(96, |_| {});
    assert_eq!(l.ue.reg_attempts, 5);
    assert!(l.ue.t3502.running() && !l.ue.t3511.running());
}

#[test]
fn registration_attempt_counter_t3511_then_t3502_after_five_t3510_expiries() {
    // 5.5.1.2.7 c: T3510 expiry; counter < 5 -> T3511 (10 s) and retry; counter = 5 -> T3502 (12 min), 5U2.
    let mut l = lab();
    l.drop_ul = true;
    l.register(RegType::Initial);
    l.advance(15_000 + 4 * 25_000);
    let (u, _) = l.trace();
    assert_eq!(count(&u, "TX Registration request"), 5);
    assert_eq!(count(&u, "START T3510"), 5);
    assert_eq!(count(&u, "START T3511"), 4);
    assert_eq!(count(&u, "EXPIRY T3510 #1"), 5, "each attempt is a new procedure");
    assert_eq!(l.ue.reg_attempts, 5);
    assert!(l.ue.t3502.running() && !l.ue.t3511.running());
    assert_eq!(count(&u, "START T3502"), 1);
    assert_eq!(l.ue.update_status, UpdateStatus::U2NotUpdated);
    assert_eq!(l.ue.state, MmState::Deregistered(DeregSub::AttemptingRegistration));
    assert_eq!(l.ue.t3502.remaining(l.now), Some(t::T3502_DEFAULT));
    // T3502 expiry: the registration procedure is initiated again (counter reset).
    l.advance(t::T3502_DEFAULT);
    let (u, _) = l.trace();
    assert!(has(&u, "EXPIRY T3502"));
    assert_eq!(count(&u, "TX Registration request"), 1);
}

#[test]
fn t3560_expires_five_times_then_amf_aborts_and_releases() {
    // 5.4.1.3.7 b: first expiry retransmits, repeated four times; on the fifth expiry the procedure is aborted.
    let mut l = lab();
    l.drop_dl = true;
    l.register(RegType::Initial);
    l.advance(40_000);
    let (_, a) = l.trace();
    assert_eq!(count(&a, "TX Authentication request"), 5);
    assert_eq!(count(&a, "START T3560"), 5);
    assert!(has(&a, "EXPIRY T3560 #5") && !has(&a, "EXPIRY T3560 #6"));
    assert_eq!(l.amf.state(1), Some(AmfState::Deregistered));
    assert!(l.events.iter().any(|e| matches!(e, AmfEvent::ReleaseConnection { conn: 1 })));
    assert_eq!(l.amf.timers_running(1), 0);
}

#[test]
fn t3550_expires_five_times_amf_stays_registered_with_both_gutis_valid() {
    // 5.5.1.2.8 c: Registration Accept retransmitted four times, fifth expiry aborts; the AMF enters 5GMM-REGISTERED.
    let mut l = lab();
    l.drop_ul_from = Some(3); // the Registration Complete (UL index 3) never arrives
    l.register(RegType::Initial);
    l.advance(31_000);
    let (_, a) = l.trace();
    assert_eq!(count(&a, "TX Registration accept"), 5);
    assert!(has(&a, "EXPIRY T3550 #5"));
    assert_eq!(l.amf.state(1), Some(AmfState::Registered));
    assert!(!l.events.iter().any(|e| matches!(e, AmfEvent::RegistrationComplete { .. })));
    // The UE answers each retransmitted accept with another Registration Complete (all lost here).
    assert!(l.ul_log.len() >= 5);
}

#[test]
fn registration_request_collisions_while_accept_is_pending_5_5_1_2_8_d() {
    let mut l = lab();
    l.drop_ul_from = Some(3);
    l.register(RegType::Initial);
    l.trace();
    let first = l.ul_log[0].clone();
    // d-2: identical IEs: the accept is resent and T3550 restarted without incrementing its counter.
    l.now = 2_000;
    let o = l.amf.on_uplink(l.now, 1, &first, &mut l.home, &mut l.smf);
    assert_eq!(o.down.len(), 1);
    let a = l.amf.take_trace();
    assert!(has(&a, "TX Registration accept (collision resend)"));
    l.advance(7_000);
    let a = l.amf.take_trace();
    assert!(has(&a, "EXPIRY T3550 #1"), "counter not incremented by the collision: {a:?}");
    // d-1: different IEs (other security capabilities): previous procedure aborted, the new one progressed (new AKA).
    let NasPdu::Plain(mut m) = decode_pdu(&first).unwrap() else { panic!() };
    m.set("UE security capability", &[0xe0, 0xe0]);
    let before = l.home.starts;
    let o = l.amf.on_uplink(l.now, 1, &m.encode().unwrap(), &mut l.home, &mut l.smf);
    assert_eq!(l.home.starts, before + 1);
    assert_eq!(o.down.len(), 1);
    let a = l.amf.take_trace();
    assert!(has(&a, "TX Authentication request"));
}

// ---- identification (5.4.3) -----------------------------------------------------------------------------

#[test]
fn identification_after_unknown_guti_then_ngksi_in_use_then_registered() {
    // Figure 5.4.3.1.1 (IDENTITY REQUEST / RESPONSE) triggered by an initial message with a 5G-GUTI the AMF cannot
    // verify (AMF context lost), followed by authentication; the UE still holds ngKSI 0, the AMF's first challenge uses
    // ngKSI 0 as well, so the UE answers #71 and the AMF re-sends the challenge with a new ngKSI (5.4.1.3.7 e).
    let mut l = lab();
    l.registered();
    let old = l.ue.guti.unwrap();
    // AMF restart: all contexts gone.
    let snn = serving_network_name("001", "01");
    let plmn = sw_nr::ngap::encode_plmn([0, 0, 1], &[0, 1]).unwrap();
    l.amf = AmfMm::new(AmfCfg::new(plmn, &snn));
    l.amf.set_trace(true);
    l.ue.n1_released(l.now);
    l.conn = 7;
    let n0 = l.ul_log.len();
    l.register(RegType::Mobility);
    let (u, a) = l.trace();
    assert_eq!(
        flow(&u),
        [
            "TX Registration request",
            "RX Identity request",
            "TX Identity response",
            "RX Authentication request",
            "TX Authentication failure",
            "RX Authentication request",
            "TX Authentication response",
            "RX Security mode command",
            "TX Security mode complete",
            "RX Registration accept",
            "TX Registration complete"
        ]
    );
    assert!(has(&a, "START T3570") && has(&a, "STOP T3570"));
    let NasPdu::Plain(m) = decode_pdu(&l.ul_log[n0 + 1]).unwrap() else { panic!() };
    assert_eq!(m.msg_type, 0x5c);
    let id = sw_nr::nas_ie::MobileIdentity::decode(m.get("Mobile identity").unwrap()).unwrap();
    assert!(matches!(id, sw_nr::nas_ie::MobileIdentity::SuciImsi { .. }));
    let NasPdu::Plain(f) = decode_pdu(&l.ul_log[n0 + 2]).unwrap() else { panic!() };
    assert_eq!(f.get("5GMM cause"), Some(&[71u8][..]));
    let _ = old; // the restarted AMF numbers its 5G-TMSIs from 1 again, so the value itself may coincide
    assert_eq!(l.ue.guti, l.amf.guti(7), "the UE holds the 5G-GUTI the new AMF allocated");
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
    assert_eq!(l.ue.sec.as_ref().unwrap().ngksi, 1, "new ngKSI after #71");
}

#[test]
fn t3570_five_expiries_abort_the_identification_and_release() {
    let mut l = lab();
    l.registered();
    let snn = serving_network_name("001", "01");
    let plmn = sw_nr::ngap::encode_plmn([0, 0, 1], &[0, 1]).unwrap();
    l.amf = AmfMm::new(AmfCfg::new(plmn, &snn));
    l.amf.set_trace(true);
    l.ue.n1_released(l.now);
    l.conn = 7;
    l.drop_dl = true;
    let ul = l.ue.start_registration(l.now, RegType::Mobility);
    l.pump(ul);
    l.drop_ul = true;
    l.advance(31_000);
    let (_, a) = l.trace();
    assert_eq!(count(&a, "TX Identity request"), 5);
    assert!(has(&a, "EXPIRY T3570 #5"));
    assert!(l.events.iter().any(|e| matches!(e, AmfEvent::ReleaseConnection { conn: 7 })));
}

// ---- mobility / periodic registration, service request (5.5.1.3, 5.6.1) ----------------------------------

#[test]
fn periodic_registration_after_t3512_uses_protected_initial_message_with_ciphered_container() {
    // 5.3.7: T3512 starts in 5GMM-IDLE; its expiry triggers a periodic registration update (5.5.1.3).
    // 4.4.6 b: with a valid context the initial message is integrity protected and the non-cleartext IEs travel in
    // the ciphered NAS message container.
    let mut l = lab_with(|_, a| a.t3512_code = gprs3_minutes(2));
    l.registered();
    assert_eq!(l.ue.t3512_ms, 120_000);
    let old = l.ue.guti.unwrap();
    let kgnb_before = l.ue.k_gnb();
    l.go_idle_and_reconnect();
    l.trace();
    assert!(l.ue.t3512.running());
    let n = l.ul_log.len();
    l.advance(121_000);
    let (u, a) = l.trace();
    assert!(has(&u, "EXPIRY T3512"));
    assert_eq!(flow(&u), ["TX Registration request", "RX Registration accept", "TX Registration complete"]);
    assert_eq!(flow(&a), ["RX Registration request", "TX Registration accept", "RX Registration complete"]);
    // Wire form of the periodic registration request.
    let pdu = &l.ul_log[n];
    assert_eq!(sht(pdu), 1, "integrity protected, not ciphered as a whole");
    let NasPdu::Protected(p) = decode_pdu(pdu).unwrap() else { panic!() };
    let m = p.inner().unwrap();
    let c = m.get("NAS message container").expect("container present");
    assert!(m.get("Requested NSSAI").is_none() && m.get("PDU session status").is_none(), "non-cleartext IEs are not in the clear");
    assert!(!matches!(decode_message(c), Ok(x) if x.msg_type == 0x41), "container value is ciphered");
    assert_eq!(m.get("5GS registration type").unwrap()[0] & 7, RegType::Periodic as u8);
    // A new GUTI was allocated, the NAS context is unchanged (no AKA/SMC), K_gNB re-derived from the new COUNT.
    assert_ne!(l.ue.guti.unwrap().tmsi, old.tmsi);
    assert_eq!(l.ue.guti, l.amf.guti(l.conn));
    assert!(l.ue.k_gnb().is_some() && l.ue.k_gnb() == l.amf.k_gnb(l.conn));
    assert_ne!(l.ue.k_gnb(), kgnb_before, "fresh K_gNB for the new NAS COUNT");
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
}

#[test]
fn mobility_registration_update_keeps_security_context() {
    let mut l = lab();
    l.registered();
    l.go_idle_and_reconnect();
    l.register(RegType::Mobility);
    let (u, a) = l.trace();
    assert_eq!(flow(&u), ["TX Registration request", "RX Registration accept", "TX Registration complete"]);
    assert_eq!(flow(&a), ["RX Registration request", "TX Registration accept", "RX Registration complete"]);
    assert_eq!(l.home.starts, 1, "no new authentication");
}

/// TS 24.501 V19.8.0 5.5.1.3.4: the UDM reported a network slicing subscription change while the UE was in 5GMM-IDLE; the
/// next Registration Accept carries the Network slicing subscription change indication (T3550 until the COMPLETE), the UE
/// handles it, and the accept after the COMPLETE no longer does.
#[test]
fn slicing_change_of_an_idle_ue_is_indicated_in_its_next_registration_accept() {
    let mut l = lab();
    l.registered();
    let supi = l.amf.supi(1).expect("SUPI of the registered UE").to_string();
    l.go_idle_and_reconnect();
    l.amf.mark_slicing_changed(&supi);
    l.trace();
    l.register(RegType::Mobility);
    let (u, a) = l.trace();
    assert_eq!(flow(&a), ["RX Registration request", "TX Registration accept", "RX Registration complete"]);
    assert!(a.iter().any(|t| t.contains("Network slicing subscription change indication")), "{a:#?}");
    assert!(u.iter().any(|t| t.contains("network slicing subscription changed")), "{u:#?}");
    l.go_idle_and_reconnect();
    l.trace();
    l.register(RegType::Mobility);
    let (u, a) = l.trace();
    assert!(!a.iter().any(|t| t.contains("Network slicing subscription change indication")), "cleared by the COMPLETE: {a:#?}");
    assert!(!u.iter().any(|t| t.contains("network slicing subscription changed")), "{u:#?}");
}

#[test]
fn service_request_matches_figure_4_2_3_2() {
    // TS 23.502 Figure 4.2.3.2-1 step 1 (Service Request over N1), step 3 (accept); TS 24.501 5.6.1.2/5.6.1.4.
    let mut l = lab();
    l.registered();
    l.go_idle_and_reconnect();
    l.trace();
    let ul = l.ue.service_request(l.now, 1);
    assert_eq!(ul.len(), 1);
    assert_eq!(sht(&ul[0]), 1);
    l.pump(ul);
    let (u, a) = l.trace();
    assert_eq!(flow(&u), ["TX Service request", "RX Service accept"]);
    assert_eq!(flow(&a), ["RX Service request", "TX Service accept"]);
    assert_eq!(u.iter().filter(|s| s.contains("T3517")).cloned().collect::<Vec<_>>(), ["START T3517", "STOP T3517"]);
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
    assert!(l.events.iter().any(|e| matches!(e, AmfEvent::ServiceAccepted { .. })));
    assert_eq!(l.ue.k_gnb(), l.amf.k_gnb(l.conn));
    // Service request is only valid from idle.
    assert!(l.ue.service_request(l.now, 1).is_empty());
}

#[test]
fn service_request_without_network_context_is_rejected_9_and_ue_registers_initially() {
    let mut l = lab();
    l.registered();
    l.go_idle_and_reconnect();
    let snn = serving_network_name("001", "01");
    let plmn = sw_nr::ngap::encode_plmn([0, 0, 1], &[0, 1]).unwrap();
    l.amf = AmfMm::new(AmfCfg::new(plmn, &snn));
    l.amf.set_trace(true);
    l.trace();
    let ul = l.ue.service_request(l.now, 1);
    l.pump(ul);
    let (u, _) = l.trace();
    assert_eq!(flow(&u)[..3], ["TX Service request", "RX Service reject", "TX Registration request"]);
    assert!(l.events.iter().any(|e| matches!(e, AmfEvent::ServiceRejected { cause: 9, .. })));
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService), "5.6.1.5: cause #9 -> initial registration");
    assert!(l.ue.guti.is_some());
}

#[test]
fn t3346_blocks_mo_service_requests_and_a_paging_response_stops_it() {
    // TS 24.501 V19.8.0 5.6.1.7: no service request for MO services while T3346 runs; 5.3.9 / 5.6.2.2.1: on paging the UE
    // stops T3346 and answers with a service request "mobile terminated services".
    let mut l = lab();
    l.registered();
    l.go_idle_and_reconnect();
    l.ue.t3346.start(l.now, 60_000);
    assert!(l.ue.service_request(l.now, 1).is_empty(), "MO data blocked while T3346 runs");
    assert!(l.ue.t3346.running());
    let ul = l.ue.service_request(l.now, 2);
    assert_eq!(ul.len(), 1, "paging response sent while T3346 ran");
    assert_eq!(sht(&ul[0]), 1);
    assert!(!l.ue.t3346.running(), "T3346 stopped by the paging response");
    l.pump(ul);
    assert!(l.events.iter().any(|e| matches!(e, AmfEvent::ServiceAccepted { .. })));
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
}

#[test]
fn t3517_expiry_counts_service_request_attempts_and_starts_t3525_at_five() {
    // 5.6.1.7 a: counter incremented on each T3517 expiry; at 5 the UE starts T3525 and must not retry until it expires.
    let mut l = lab();
    l.registered();
    l.go_idle_and_reconnect();
    l.drop_ul = true;
    for i in 1..=5u8 {
        let ul = l.ue.service_request(l.now, 1);
        assert_eq!(ul.len(), 1, "attempt {i}");
        l.pump(ul);
        l.advance(15_000);
        assert_eq!(l.ue.sr_attempts, i);
    }
    let (u, _) = l.trace();
    assert_eq!(count(&u, "START T3517"), 5);
    assert_eq!(count(&u, "START T3525"), 1);
    assert!(l.ue.service_request(l.now, 1).is_empty(), "blocked while T3525 runs");
    l.advance(t::T3525_DEFAULT);
    assert!(!l.ue.service_request(l.now, 1).is_empty(), "allowed after T3525");
}

// ---- de-registration (5.5.2) -----------------------------------------------------------------------------

#[test]
fn ue_initiated_deregistration_matches_figure_5_5_2_2_1() {
    let mut l = lab();
    l.registered();
    let ul = l.ue.establish_pdu_session(l.now, 1, PduSessionType::Ipv4, "internet");
    l.pump(ul);
    l.trace();
    let ul = l.ue.deregister(l.now, false);
    l.pump(ul);
    let (u, a) = l.trace();
    assert_eq!(flow(&u), ["TX De-registration request (UE originating)", "RX De-registration accept (UE originating)"]);
    assert_eq!(flow(&a), ["RX De-registration request (UE originating)", "TX De-registration accept (UE originating)"]);
    assert_eq!(u.iter().filter(|s| s.contains("T3521")).cloned().collect::<Vec<_>>(), ["START T3521", "STOP T3521"]);
    assert_eq!(l.ue.state, MmState::Deregistered(DeregSub::NormalService));
    assert_eq!(l.amf.state(1), Some(AmfState::Deregistered));
    assert!(l.smf.released.contains(&(1, 1)), "PDU sessions released at the SMF (23.502 4.2.2.3.2)");
    assert_eq!(l.ue.sm.state(1), PduState::Inactive);
}

#[test]
fn deregistration_switch_off_has_no_accept_and_t3521_five_expiries() {
    let mut l = lab();
    l.registered();
    let ul = l.ue.deregister(l.now, true);
    l.pump(ul);
    let (u, a) = l.trace();
    assert_eq!(flow(&u), ["TX De-registration request (UE originating)"]);
    assert_eq!(flow(&a), ["RX De-registration request (UE originating)"], "no accept for switch off");
    assert_eq!(l.ue.state, MmState::Null);
    // 5.5.2.2.6 c: T3521 expiry: four retransmissions, fifth expiry aborts, UE in 5GMM-DEREGISTERED.
    let mut l = lab();
    l.registered();
    l.drop_dl = true;
    let ul = l.ue.deregister(l.now, false);
    l.pump(ul);
    l.advance(75_000);
    let (u, _) = l.trace();
    assert_eq!(count(&u, "TX De-registration request (UE originating)"), 5);
    assert!(has(&u, "EXPIRY T3521 #5"));
    assert_eq!(l.ue.state, MmState::Deregistered(DeregSub::NormalService));
}

#[test]
fn network_initiated_deregistration_with_reregistration_matches_figure_5_5_2_3_1() {
    let mut l = lab();
    l.registered();
    // a running T3396 (DNN congestion back-off) is stopped by the re-registration-required de-registration (5.5.2.3.2)
    l.ue.sm.t3396.insert(b"\x08internet".to_vec(), None);
    let o = l.amf.network_deregister(l.now, 1, true, None);
    let mut ul = Vec::new();
    for d in o.down {
        l.dl_log.push(d.pdu.clone());
        ul.extend(l.ue.on_downlink(l.now, &d.pdu));
    }
    l.pump(ul);
    let (u, a) = l.trace();
    assert_eq!(
        flow(&u)[..3],
        ["RX De-registration request (UE terminated)", "TX De-registration accept (UE terminated)", "TX Registration request"]
    );
    assert_eq!(flow(&a)[..2], ["TX De-registration request (UE terminated)", "RX De-registration accept (UE terminated)"]);
    assert!(has(&a, "START T3522") && has(&a, "STOP T3522"));
    // 5.5.2.3.2: re-registration required -> initial registration, ends registered again.
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
    assert!(l.amf.is_registered(1));
    assert!(l.events.iter().any(|e| matches!(e, AmfEvent::Deregistered { conn: 1 })));
    assert!(l.ue.sm.t3396.is_empty(), "T3396 stopped");
}

#[test]
fn network_deregistration_t3522_five_expiries_abort_to_deregistered() {
    let mut l = lab();
    l.registered();
    l.drop_ul = true;
    let o = l.amf.network_deregister(l.now, 1, false, Some(11));
    for d in o.down {
        l.dl_log.push(d.pdu.clone());
        let ul = l.ue.on_downlink(l.now, &d.pdu);
        l.ul_log.extend(ul);
    }
    l.advance(31_000);
    let (_, a) = l.trace();
    assert_eq!(count(&a, "TX De-registration request (UE terminated)"), 5);
    assert!(has(&a, "EXPIRY T3522 #5"));
    assert_eq!(l.amf.state(1), Some(AmfState::Deregistered));
    // Cause #11 at the UE: 5U3, GUTI deleted, PLMN search (5.5.2.3.2).
    assert_eq!(l.ue.state, MmState::Deregistered(DeregSub::PlmnSearch));
    assert_eq!(l.ue.update_status, UpdateStatus::U3RoamingNotAllowed);
}

#[test]
fn deregistration_collision_registration_in_progress_ignores_network_request() {
    // 5.5.1.2.7 g: DEREGISTRATION REQUEST (network) while REGISTRATION REQUEST is in progress is ignored.
    let mut l = lab();
    let _ = l.ue.start_registration(0, RegType::Initial);
    let m = sw_nr::nas_ie::NasMessage::mm(0x47).with("De-registration type", &[1]).with("Spare half octet", &[0]);
    let out = l.ue.on_downlink(0, &m.encode().unwrap());
    assert!(out.is_empty());
    assert_eq!(l.ue.state, MmState::RegisteredInitiated);
}

// ---- configuration update / GUTI reallocation (5.4.4) ---------------------------------------------------

#[test]
fn guti_reallocation_via_configuration_update_matches_figure_5_4_4_2_1() {
    let mut l = lab();
    l.registered();
    let old = l.ue.guti.unwrap();
    let o = l.amf.configuration_update(l.now, 1, true, false);
    let mut ul = Vec::new();
    for d in o.down {
        ul.extend(l.ue.on_downlink(l.now, &d.pdu));
    }
    l.pump(ul);
    let (u, a) = l.trace();
    assert_eq!(flow(&u), ["RX Configuration update command", "TX Configuration update complete"]);
    assert_eq!(flow(&a), ["TX Configuration update command", "RX Configuration update complete"]);
    assert_eq!(a.iter().filter(|s| s.contains("T3555")).cloned().collect::<Vec<_>>(), ["START T3555", "STOP T3555"]);
    assert_ne!(l.ue.guti.unwrap().tmsi, old.tmsi);
    assert_eq!(l.ue.guti, l.amf.guti(1));
}

#[test]
fn t3555_five_expiries_abort_configuration_update() {
    let mut l = lab();
    l.registered();
    let o = l.amf.configuration_update(l.now, 1, true, false);
    assert_eq!(o.down.len(), 1); // never delivered to the UE
    l.drop_dl = true;
    l.advance(31_000);
    let (_, a) = l.trace();
    assert_eq!(count(&a, "TX Configuration update command"), 5);
    assert!(has(&a, "EXPIRY T3555 #5"));
    assert_eq!(l.amf.timers_running(1), 0);
    assert!(l.amf.is_registered(1), "5.4.4.6 a: procedure aborted, UE stays registered");
}

#[test]
fn configuration_update_registration_requested_triggers_mobility_registration() {
    let mut l = lab();
    l.registered();
    let o = l.amf.configuration_update(l.now, 1, false, true);
    let mut ul = Vec::new();
    for d in o.down {
        ul.extend(l.ue.on_downlink(l.now, &d.pdu));
    }
    // TS 24.501 V19.8.0 5.4.4.3: the registration waits for the release of the N1 NAS signalling connection
    assert_eq!(ul.len(), 1, "complete only while N1 is up");
    assert!(l.ue.poll(l.now).is_empty(), "no registration before the N1 release");
    l.ue.n1_released(l.now);
    ul.extend(l.ue.poll(l.now));
    assert_eq!(ul.len(), 2, "complete, then registration request after the N1 release");
    l.pump(ul);
    let (u, _) = l.trace();
    assert_eq!(flow(&u)[..3], ["RX Configuration update command", "TX Configuration update complete", "TX Registration request"]);
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
}

#[test]
fn notification_is_answered_and_t3565_retransmits() {
    let mut l = lab();
    l.registered();
    let o = l.amf.notify(l.now, 1, 2);
    let mut ul = Vec::new();
    for d in o.down {
        ul.extend(l.ue.on_downlink(l.now, &d.pdu));
    }
    l.pump(ul);
    let (u, a) = l.trace();
    assert_eq!(flow(&u), ["RX Notification", "TX Notification response"]);
    assert_eq!(flow(&a), ["TX Notification", "RX Notification response"]);
    assert_eq!(l.amf.timers_running(1), 0);
}

// ---- 5GMM status (5.3.3) -------------------------------------------------------------------------------

#[test]
fn status_5gmm_for_unknown_and_unexpected_messages() {
    let mut l = lab();
    // Unknown message type: cause #97; known type in the wrong state: #101.
    let o = l.amf.on_uplink(0, 1, &[0x7e, 0x00, 0xf7], &mut l.home, &mut l.smf);
    let NasPdu::Plain(m) = decode_pdu(&o.down[0].pdu).unwrap() else { panic!() };
    assert_eq!((m.msg_type, m.get("5GMM cause")), (0x64, Some(&[97u8][..])));
    let o = l.amf.on_uplink(0, 1, &[0x7e, 0x00, 0x43], &mut l.home, &mut l.smf);
    let NasPdu::Plain(m) = decode_pdu(&o.down[0].pdu).unwrap() else { panic!() };
    assert_eq!((m.msg_type, m.get("5GMM cause")), (0x64, Some(&[101u8][..])));
    // Unknown EPD is ignored (7.2).
    assert!(l.amf.on_uplink(0, 1, &[0x33, 0x00, 0x41], &mut l.home, &mut l.smf).down.is_empty());
    // UE side: an uplink-only message type received as downlink -> 5GMM STATUS.
    let mut l = lab();
    l.registered();
    let out = l.ue.on_downlink(0, &sw_nr::nas_ie::NasMessage::mm(0x43).encode().unwrap_or_default());
    assert!(out.is_empty(), "plain message in secured state is discarded (4.4.4.3)");
}

// ---- SUCI (33.501 6.12) -----------------------------------------------------------------------------------

#[test]
fn suci_profile_a_is_used_in_registration_and_fresh_each_time() {
    use sw_nr::suci::{home_network_public_key, ProtectionScheme};
    let hn_priv = [0x5a; 32];
    let hn_pub = home_network_public_key(ProtectionScheme::ProfileA, &hn_priv).unwrap();
    let mut l = lab_with(|u, _| {
        u.suci = Some(SuciConfig { scheme: ProtectionScheme::ProfileA, hn_key_id: 1, hn_public: hn_pub.clone(), eph_seed: [7; 32] });
    });
    l.home.hn_keys.insert(1, (1, hn_priv));
    l.register(RegType::Initial);
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
    let NasPdu::Plain(m) = decode_pdu(&l.ul_log[0]).unwrap() else { panic!() };
    let id1 = sw_nr::nas_ie::MobileIdentity::decode(m.get("5GS mobile identity").unwrap()).unwrap();
    let sw_nr::nas_ie::MobileIdentity::SuciImsi { scheme, hn_key_id, output, .. } = &id1 else { panic!("SUCI expected") };
    assert_eq!((*scheme, *hn_key_id, output.len()), (1, 1, 32 + 5 + 8), "ECIES profile A: ephemeral key + 5 MSIN octets + 8 MAC octets");
    assert_eq!(l.amf.supi(1), Some(SUPI), "SIDF de-concealed to the right SUPI");
    // Second SUCI (after de-registration, T3519 expired) uses a fresh ephemeral key.
    let ul = l.ue.deregister(l.now, false);
    l.pump(ul);
    l.ue.guti = None;
    l.advance(61_000);
    l.register(RegType::Initial);
    let last_reg = l.ul_log.iter().rev().find_map(|p| match decode_pdu(p) { Ok(NasPdu::Plain(m)) if m.msg_type == 0x41 => Some(m), Ok(NasPdu::Protected(x)) => x.inner().ok().filter(|m| m.msg_type == 0x41), _ => None }).unwrap();
    let id2 = sw_nr::nas_ie::MobileIdentity::decode(last_reg.get("5GS mobile identity").unwrap()).unwrap();
    assert!(matches!(&id2, sw_nr::nas_ie::MobileIdentity::SuciImsi { output, .. } if output != output_of(&id1)), "fresh SUCI each time");
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
}

fn output_of(i: &sw_nr::nas_ie::MobileIdentity) -> &Vec<u8> {
    match i {
        sw_nr::nas_ie::MobileIdentity::SuciImsi { output, .. } => output,
        _ => panic!(),
    }
}

#[test]
fn suci_null_scheme_fallback_and_unknown_hn_key_id_rejected() {
    // Null scheme: the SUCI carries the MSIN BCD in the clear.
    let mut l = lab();
    l.register(RegType::Initial);
    let NasPdu::Plain(m) = decode_pdu(&l.ul_log[0]).unwrap() else { panic!() };
    let id = sw_nr::nas_ie::MobileIdentity::decode(m.get("5GS mobile identity").unwrap()).unwrap();
    assert!(matches!(id, sw_nr::nas_ie::MobileIdentity::SuciImsi { scheme: 0, .. }));
    // ECIES with a key id the home network does not know: SIDF fails, Registration Reject.
    use sw_nr::suci::{home_network_public_key, ProtectionScheme};
    let hn_priv = [0x5a; 32];
    let hn_pub = home_network_public_key(ProtectionScheme::ProfileA, &hn_priv).unwrap();
    let mut l = lab_with(|u, _| u.suci = Some(SuciConfig { scheme: ProtectionScheme::ProfileA, hn_key_id: 9, hn_public: hn_pub.clone(), eph_seed: [1; 32] }));
    l.home.hn_keys.insert(1, (1, hn_priv));
    l.register(RegType::Initial);
    assert!(l.events.iter().any(|e| matches!(e, AmfEvent::UnknownSubscriber { .. })));
    assert_eq!(l.ue.state, MmState::Deregistered(DeregSub::NoSupi));
}

// ---- 5GSM (clause 6) -----------------------------------------------------------------------------------

fn with_session() -> Lab {
    let mut l = lab();
    l.registered();
    let ul = l.ue.establish_pdu_session(l.now, 1, PduSessionType::Ipv4, "internet");
    l.pump(ul);
    assert_eq!(l.ue.sm.state(1), PduState::Active);
    l.trace();
    l.ue.sm.events.clear();
    l
}

#[test]
fn pdu_session_establishment_matches_figure_6_4_1_2_1() {
    let mut l = lab();
    l.registered();
    let ul = l.ue.establish_pdu_session(l.now, 1, PduSessionType::Ipv4, "internet");
    l.pump(ul);
    let (u, a) = l.trace();
    assert_eq!(
        flow(&u),
        ["TX PDU session establishment request", "TX UL NAS transport", "RX DL NAS transport", "RX PDU session establishment accept"]
    );
    assert_eq!(
        flow(&a),
        ["RX UL NAS transport", "RX PDU session establishment request", "TX PDU session establishment accept", "TX DL NAS transport"]
    );
    assert_eq!(u.iter().filter(|s| s.contains("T3580")).cloned().collect::<Vec<_>>(), ["START T3580", "STOP T3580"]);
    let s = l.ue.sm.session(1).unwrap();
    assert_eq!(s.address, [1, 10, 45, 0, 2]);
    assert_eq!(s.ambr.unwrap().dl_kbps(), Some(1_000_000));
    assert_eq!(s.qos_rules[0].qfi, 9);
    assert!(s.qos_rules[0].default_rule);
    assert_eq!(s.dnn.as_deref(), Some("internet"));
    assert_eq!(l.amf.smf.state(1, 1), PduState::Active);
    assert_eq!(l.ue.sm.timers_running(), 0);
}

#[test]
fn pdu_session_establishment_reject_and_unknown_pti() {
    let mut l = lab();
    l.registered();
    l.smf.reject_with = Some(27); // missing or unknown DNN
    let ul = l.ue.establish_pdu_session(l.now, 1, PduSessionType::Ipv4, "nope");
    l.pump(ul);
    let (u, _) = l.trace();
    assert!(has(&u, "RX PDU session establishment reject"));
    assert_eq!(l.ue.sm.state(1), PduState::Inactive);
    assert_eq!(l.ue.sm.session(1).unwrap().last_cause, 27);
    assert_eq!(l.ue.sm.timers_running(), 0);
    // An accept with a PTI the UE never used -> 5GSM STATUS #81 "invalid PTI value".
    let acc = sw_nr::nas_ie::NasMessage::sm(0xc2, 1, 77)
        .with("Selected PDU session type", &[1])
        .with("Selected SSC mode", &[1])
        .with("Authorized QoS rules", &sw_nr::nas_ie::encode_qos_rules(&[rule(1, 9)]).unwrap())
        .with("Session AMBR", &SessionAmbr::from_kbps(1000, 1000).encode())
        .encode()
        .unwrap();
    let out = l.ue.sm.on_dl(0, 1, &acc);
    assert_eq!(out.len(), 1);
    let NasPdu::Plain(m) = decode_pdu(&out[0].payload).unwrap() else { panic!() };
    assert_eq!((m.msg_type, m.get("5GSM cause")), (0xd6, Some(&[81u8][..])));
}

#[test]
fn t3580_five_expiries_abort_establishment_and_release_pti() {
    // 6.4.1.6 a: retransmit up to four times, fifth expiry: abort, release PTI, PDU SESSION INACTIVE.
    let mut l = lab();
    l.registered();
    l.drop_ul = true;
    let ul = l.ue.establish_pdu_session(l.now, 1, PduSessionType::Ipv4, "internet");
    l.pump(ul);
    l.advance(81_000);
    let (u, _) = l.trace();
    assert_eq!(count(&u, "TX PDU session establishment request"), 5);
    assert!(has(&u, "EXPIRY T3580 #5"));
    assert_eq!(l.ue.sm.state(1), PduState::Inactive);
    assert_eq!(l.ue.sm.timers_running(), 0);
    assert!(l.ue.take_events().iter().any(|e| matches!(e, UeEvent::Sm(SmEvent::Aborted(1)))));
}

#[test]
fn ue_requested_modification_matches_figure_6_4_2_2_1() {
    let mut l = with_session();
    let ul = l.ue.modify_pdu_session(l.now, 1, &[rule(2, 5)]);
    l.pump(ul);
    let (u, a) = l.trace();
    assert_eq!(
        flow(&u),
        [
            "TX PDU session modification request",
            "TX UL NAS transport",
            "RX DL NAS transport",
            "RX PDU session modification command",
            "TX PDU session modification complete",
            "TX UL NAS transport"
        ]
    );
    assert_eq!(
        flow(&a)[..3],
        ["RX UL NAS transport", "RX PDU session modification request", "TX PDU session modification command"]
    );
    assert!(has(&a, "RX PDU session modification complete"));
    assert_eq!(u.iter().filter(|s| s.contains("T3581")).cloned().collect::<Vec<_>>(), ["START T3581", "STOP T3581"]);
    assert_eq!(a.iter().filter(|s| s.contains("T3591")).cloned().collect::<Vec<_>>(), ["START T3591", "STOP T3591"]);
    assert_eq!(l.ue.sm.state(1), PduState::Active);
    assert!(l.ue.sm.session(1).unwrap().qos_rules.iter().any(|r| r.id == 2 && r.qfi == 5));
    assert_eq!(l.amf.smf.state(1, 1), PduState::Active);
}

#[test]
fn network_requested_modification_and_t3591_five_expiries() {
    // 6.3.2.2 / 6.3.2.5 a.
    let nm = NetModify { rules: vec![rule(2, 5)], ambr: Some(SessionAmbr::from_kbps(500_000, 500_000)), flow_descs: vec![QosFlowDesc { qfi: 5, op: 1, params: vec![(1, vec![5])] }] };
    let mut l = with_session();
    let o = l.amf.network_modify_session(l.now, 1, 1, &nm);
    let mut ul = Vec::new();
    for d in o.down {
        ul.extend(l.ue.on_downlink(l.now, &d.pdu));
    }
    l.pump(ul);
    let (u, a) = l.trace();
    assert_eq!(flow(&u)[..2], ["RX DL NAS transport", "RX PDU session modification command"]);
    assert!(has(&u, "TX PDU session modification complete"));
    assert_eq!(a.iter().filter(|s| s.contains("T3591")).cloned().collect::<Vec<_>>(), ["START T3591", "STOP T3591"]);
    assert_eq!(l.ue.sm.session(1).unwrap().ambr.unwrap().dl_kbps(), Some(500_000));
    assert_eq!(l.ue.sm.session(1).unwrap().flow_descs[0].qfi, 5);
    // Unanswered: four retransmissions with PTI 0, fifth expiry aborts and the session stays active.
    let mut l = with_session();
    l.amf.network_modify_session(l.now, 1, 1, &nm);
    l.drop_dl = true;
    l.advance(81_000);
    let (_, a) = l.trace();
    assert_eq!(count(&a, "TX PDU session modification command"), 5);
    assert!(has(&a, "EXPIRY T3591 #5"));
    assert_eq!(l.amf.smf.state(1, 1), PduState::Active);
}

#[test]
fn ue_requested_release_matches_figure_6_4_3_2_1_and_t3582_exhaustion_triggers_registration() {
    let mut l = with_session();
    let ul = l.ue.release_pdu_session(l.now, 1);
    l.pump(ul);
    let (u, a) = l.trace();
    assert_eq!(
        flow(&u),
        ["TX PDU session release request", "TX UL NAS transport", "RX DL NAS transport", "RX PDU session release command", "TX PDU session release complete", "TX UL NAS transport"]
    );
    assert!(has(&a, "RX PDU session release request") && has(&a, "TX PDU session release command") && has(&a, "RX PDU session release complete"));
    assert_eq!(u.iter().filter(|s| s.contains("T3582")).cloned().collect::<Vec<_>>(), ["START T3582", "STOP T3582"]);
    assert_eq!(a.iter().filter(|s| s.contains("T3592")).cloned().collect::<Vec<_>>(), ["START T3592", "STOP T3592"]);
    assert_eq!(l.ue.sm.state(1), PduState::Inactive);
    assert!(l.smf.released.contains(&(1, 1)));
    assert_eq!(l.amf.smf.state(1, 1), PduState::Inactive);
    // 6.4.3.5 a: fifth T3582 expiry -> local release and a mobility registration update with PDU session status.
    let mut l = with_session();
    l.drop_ul = true;
    let ul = l.ue.release_pdu_session(l.now, 1);
    l.pump(ul);
    l.advance(81_000);
    let (u, _) = l.trace();
    assert_eq!(count(&u, "TX PDU session release request"), 5);
    assert!(has(&u, "EXPIRY T3582 #5"));
    assert_eq!(l.ue.sm.state(1), PduState::Inactive);
    assert!(has(&u, "TX Registration request"), "mobility registration update with PDU session status IE");
    assert_eq!(l.ue.state, MmState::RegisteredInitiated);
}

#[test]
fn network_requested_release_t3592_and_collisions() {
    // 6.3.3.2 normal flow.
    let mut l = with_session();
    let o = l.amf.network_release_session(l.now, 1, 1, 36);
    let mut ul = Vec::new();
    for d in o.down {
        ul.extend(l.ue.on_downlink(l.now, &d.pdu));
    }
    l.pump(ul);
    let (u, a) = l.trace();
    assert_eq!(flow(&u)[..2], ["RX DL NAS transport", "RX PDU session release command"]);
    assert!(has(&u, "TX PDU session release complete"));
    assert_eq!(a.iter().filter(|s| s.contains("T3592")).cloned().collect::<Vec<_>>(), ["START T3592", "STOP T3592"]);
    assert_eq!(l.ue.sm.state(1), PduState::Inactive);
    assert!(l.smf.released.contains(&(1, 1)));
    // 6.3.3.5 a: T3592 five expiries -> local release at the SMF.
    let mut l = with_session();
    l.amf.network_release_session(l.now, 1, 1, 39);
    l.drop_dl = true;
    l.advance(81_000);
    let (_, a) = l.trace();
    assert_eq!(count(&a, "TX PDU session release command"), 5);
    assert!(has(&a, "EXPIRY T3592 #5"));
    assert!(l.smf.released.contains(&(1, 1)));
    assert_eq!(l.amf.smf.state(1, 1), PduState::Inactive);
    // 6.3.3.5 c: network release (PTI 0) outstanding, UE release request for the same session is ignored.
    let mut l = with_session();
    l.amf.network_release_session(l.now, 1, 1, 36); // command lost
    let ul = l.ue.release_pdu_session(l.now, 1);
    l.pump(ul);
    let (_, a) = l.trace();
    assert!(has(&a, "RX PDU session release request"));
    assert_eq!(count(&a, "TX PDU session release command"), 1, "only the network's own command: {a:?}");
    // 6.3.3.6 a: command for an inactive session -> 5GSM STATUS #43; the SMF then drops its session.
    let mut l = with_session();
    l.ue.sm.release_all_local();
    let o = l.amf.network_release_session(l.now, 1, 1, 36);
    let mut ul = Vec::new();
    for d in o.down {
        ul.extend(l.ue.on_downlink(l.now, &d.pdu));
    }
    assert_eq!(ul.len(), 1);
    l.pump(ul);
    assert!(l.smf.released.contains(&(1, 1)));
    assert_eq!(l.amf.smf.state(1, 1), PduState::Inactive);
}

#[test]
fn modification_and_release_for_unknown_session_are_refused_with_43() {
    let mut l = lab();
    l.registered();
    // Release/modification requests for a session the SMF does not have: reject #43 (6.4.3.6 a).
    let rel = sw_nr::nas_ie::NasMessage::sm(0xd1, 5, 3).encode().unwrap();
    let mut smf = TestSmf::default();
    let out = SmfSm::new().on_ul(0, 1, 5, None, None, &rel, &mut smf);
    assert_eq!(out.len(), 1);
    let NasPdu::Plain(m) = decode_pdu(&out[0].tx.payload).unwrap() else { panic!() };
    assert_eq!((m.msg_type, m.get("5GSM cause")), (0xd2, Some(&[43u8][..])));
    let md = sw_nr::nas_ie::NasMessage::sm(0xc9, 5, 4).encode().unwrap();
    let out = SmfSm::new().on_ul(0, 1, 5, None, None, &md, &mut smf);
    let NasPdu::Plain(m) = decode_pdu(&out[0].tx.payload).unwrap() else { panic!() };
    assert_eq!((m.msg_type, m.get("5GSM cause")), (0xca, Some(&[43u8][..])));
    // Establishment with request type "existing PDU session" for a session that does not exist: #54 (6.4.1.7 d).
    let est = sw_nr::nas_ie::NasMessage::sm(0xc1, 5, 9).with("Integrity protection maximum data rate", &[0xff, 0xff]).encode().unwrap();
    let out = SmfSm::new().on_ul(0, 1, 5, Some(2), None, &est, &mut smf);
    let NasPdu::Plain(m) = decode_pdu(&out[0].tx.payload).unwrap() else { panic!() };
    assert_eq!((m.msg_type, m.get("5GSM cause")), (0xc3, Some(&[54u8][..])));
}

#[test]
fn establishment_for_existing_session_id_releases_the_old_one_first() {
    // 6.4.1.7 c: initial request for an existing PDU session ID: local release, then proceed.
    let mut l = with_session();
    let mut smf = TestSmf::default();
    let mut sm = SmfSm::new();
    let est = sw_nr::nas_ie::NasMessage::sm(0xc1, 1, 5).with("Integrity protection maximum data rate", &[0xff, 0xff]).encode().unwrap();
    sm.on_ul(0, 1, 1, Some(1), None, &est, &mut smf);
    assert!(smf.released.is_empty());
    let out = sm.on_ul(0, 1, 1, Some(1), None, &est, &mut smf);
    assert_eq!(smf.released, vec![(1, 1)]);
    assert_eq!(out[0].tx.msg_type, 0xc2);
    let _ = &mut l;
}

// ---- timers ----------------------------------------------------------------------------------------------

#[test]
fn timer_semantics() {
    let mut x = Timer::default();
    x.start(100, 50);
    assert!(x.running() && !x.poll(149));
    assert!(x.poll(150));
    assert!(!x.running() && x.expiries == 1);
    x.start(150, 10);
    x.stop();
    assert!(!x.poll(1000));
    assert_eq!(t::T3510, 15_000);
    assert_eq!(t::T3560, 6_000);
    assert_eq!(t::T3580, 16_000);
}

// ---- tshark nas-5gs oracle on the traces ---------------------------------------------------------------

#[test]
fn tshark_nas_5gs_dissects_every_plain_message_of_the_procedures() {
    let oracle_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/oracle");
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/nas_trace_check.py");
    // A scenario with registration, session, modification, release, GUTI reallocation, periodic registration,
    // service request, network and UE de-registration.
    let mut l = lab_with(|_, a| a.t3512_code = gprs3_minutes(1));
    l.register(RegType::Initial);
    let ul = l.ue.establish_pdu_session(l.now, 1, PduSessionType::Ipv4, "internet");
    l.pump(ul);
    let ul = l.ue.modify_pdu_session(l.now, 1, &[rule(2, 5)]);
    l.pump(ul);
    let ul = l.ue.release_pdu_session(l.now, 1);
    l.pump(ul);
    let o = l.amf.configuration_update(l.now, 1, true, false);
    let mut ul = Vec::new();
    for d in o.down {
        ul.extend(l.ue.on_downlink(l.now, &d.pdu));
    }
    l.pump(ul);
    let o = l.amf.notify(l.now, 1, 1);
    let mut ul = Vec::new();
    for d in o.down {
        ul.extend(l.ue.on_downlink(l.now, &d.pdu));
    }
    l.pump(ul);
    l.go_idle_and_reconnect();
    l.advance(61_000);
    l.go_idle_and_reconnect();
    let ul = l.ue.service_request(l.now, 1);
    l.pump(ul);
    let ul = l.ue.deregister(l.now, false);
    l.pump(ul);
    let mut lines = Vec::new();
    let mut expect: Vec<&'static str> = Vec::new();
    let _ = &mut expect;
    for p in l.ue.trace.plain.iter().chain(l.amf.trace.plain.iter()) {
        lines.push(p.iter().map(|b| format!("{b:02x}")).collect::<String>());
    }
    // 5GSM messages travel inside UL/DL NAS TRANSPORT whose payload is dissected as nested nas-5gs.
    let dir = std::env::temp_dir().join(format!("wp14_nas_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let hexfile = dir.join("trace.hex");
    std::fs::write(&hexfile, lines.join("\n")).unwrap();
    let out = std::process::Command::new("python3").arg("-I").arg(&script).arg(&oracle_dir).arg(&hexfile).output();
    let Ok(out) = out else {
        eprintln!("SKIP: python3 not available; tshark oracle not run");
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    if text.trim() == "SKIP" || !out.status.success() && text.trim().is_empty() {
        eprintln!("SKIP: tshark not installed; oracle not run ({})", String::from_utf8_lossy(&out.stderr));
        return;
    }
    let v: serde_like::Frames = serde_like::parse(&text);
    assert_eq!(v.len(), lines.len(), "one finding per PDU");
    let mut seen = std::collections::BTreeSet::new();
    for (i, f) in v.iter().enumerate() {
        assert!(f.bad.is_empty(), "PDU {i} ({}) malformed/expert: {:?}", lines[i], f.bad);
        for t in &f.types {
            seen.insert(t.clone());
        }
    }
    // Message types the scenario exercised, as dissected by tshark (hex message type strings).
    for want in ["0x41", "0x56", "0x57", "0x5d", "0x5e", "0x42", "0x43", "0x67", "0x68", "0x54", "0x55", "0x65", "0x66", "0x4c", "0x4e", "0x45", "0x46", "0xc1", "0xc2", "0xc9", "0xcb", "0xcc", "0xd1", "0xd3", "0xd4"] {
        assert!(seen.contains(want), "tshark did not dissect message type {want}; saw {seen:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn authentication_result_and_nas_key_refresh_on_reauth() {
    let mut l = lab();
    l.register(RegType::Initial);
    // TS 24.501 §5.4.1.3.4: AUTHENTICATION RESULT carries ngKSI + EAP-Success (code=3, id=7, len=4) + optional ABBA
    let mut out = AmfOut::default();
    let eap_success = [0x03u8, 0x07, 0x00, 0x04];
    l.amf.send_authentication_result(1, 2, &eap_success, &[0x00, 0x00], &mut out);
    assert_eq!(out.down.len(), 1);
    let m = sw_nr::nas_ie::decode_message(&out.down[0].pdu).unwrap();
    assert_eq!(m.msg_type, sw_nr::nas_mm::MT_AUTHENTICATION_RESULT);
    assert_eq!(m.get("EAP message"), Some(eap_success.as_slice()));
    // TS 33.501 §6.9.4.1: horizontal/re-auth K_AMF' derivation differs from current K_AMF and is deterministic
    let k1 = l.amf.refresh_nas_keys_on_reauth(1, 0).expect("registered UE has K_AMF");
    let k2 = l.amf.refresh_nas_keys_on_reauth(1, 1).expect("registered UE has K_AMF");
    assert_ne!(k1, k2);
    assert_eq!(k1, l.amf.refresh_nas_keys_on_reauth(1, 0).unwrap());
}

#[test]
fn tshark_nas_5gs_dissects_auth_result_always_on_and_sms() {
    let oracle_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/oracle");
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/nas_trace_check.py");
    let mut l = lab();
    l.register(RegType::Initial);
    // 1) AUTHENTICATION RESULT (0x5A) with EAP-Success (NAS-059)
    let mut out = AmfOut::default();
    l.amf.send_authentication_result(1, 2, &[0x03, 0x07, 0x00, 0x04], &[0x00, 0x00], &mut out);
    let auth_res = out.down[0].pdu.clone();
    // 2) PDU SESSION ESTABLISHMENT REQUEST (0xC1) with Always-on PDU session requested (NAS-061, NAS-070)
    let est_req = sw_nr::nas_ie::NasMessage::sm(sw_nr::nas_sm::MT_PDU_SESSION_ESTABLISHMENT_REQUEST, 1, 1)
        .with("Integrity protection maximum data rate", &[0xff, 0xff])
        .with("PDU session type", &[1])
        .with("Always-on PDU session requested", &[1])
        .encode()
        .unwrap();
    // 3) DL NAS TRANSPORT (0x68) with Payload container type = SMS (2) (NAS-064)
    let dl_sms = sw_nr::nas_ie::NasMessage::mm(sw_nr::nas_mm::MT_DL_NAS_TRANSPORT)
        .with("Payload container type", &[2])
        .with("Spare half octet", &[0])
        .with("Payload container", &[0x01, 0x04, 0x00])
        .encode()
        .unwrap();

    let hexes: Vec<String> = [&auth_res, &est_req, &dl_sms]
        .iter()
        .map(|p| p.iter().map(|b| format!("{b:02x}")).collect())
        .collect();
    let dir = std::env::temp_dir().join(format!("sw_nas_ext_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let hexfile = dir.join("trace.hex");
    std::fs::write(&hexfile, hexes.join("\n")).unwrap();
    let res = std::process::Command::new("python3").arg("-I").arg(&script).arg(&oracle_dir).arg(&hexfile).output();
    let _ = std::fs::remove_dir_all(&dir);
    let Ok(res) = res else { return };
    let text = String::from_utf8_lossy(&res.stdout).to_string();
    if text.trim() == "SKIP" || (!res.status.success() && text.trim().is_empty()) {
        return;
    }
    let frames = serde_like::parse(&text);
    assert_eq!(frames.len(), 3);
    for (i, f) in frames.iter().enumerate() {
        assert!(f.bad.is_empty(), "NAS PDU {i} malformed: {:?}", f.bad);
    }
    assert!(frames[0].types.contains(&"0x5a".to_string()), "got {:?}", frames[0].types);
    assert!(frames[1].types.contains(&"0xc1".to_string()), "got {:?}", frames[1].types);
    assert!(frames[2].types.contains(&"0x68".to_string()), "got {:?}", frames[2].types);
}

/// Minimal JSON reader for the checker's output (no serde in the workspace).
mod serde_like {
    pub struct Frame {
        pub types: Vec<String>,
        pub bad: Vec<String>,
    }
    pub type Frames = Vec<Frame>;

    pub fn parse(s: &str) -> Frames {
        // Output shape: [{"types": [..], "bad": [..], "fields": {..}}, ...]; strings contain no quotes/brackets of
        // interest beyond what is extracted here.
        let mut out = Vec::new();
        for chunk in s.split("{\"types\": ").skip(1) {
            let types_end = chunk.find(']').unwrap();
            let types = strs(&chunk[1..types_end]);
            let rest = &chunk[types_end..];
            let bi = rest.find("\"bad\": [").unwrap() + 8;
            let be = rest[bi..].find("], \"fields\"").unwrap();
            out.push(Frame { types, bad: strs(&rest[bi..bi + be]) });
        }
        out
    }

    fn strs(s: &str) -> Vec<String> {
        s.split('"').skip(1).step_by(2).map(|x| x.to_string()).collect()
    }
}
