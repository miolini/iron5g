//! WP-NTN07 tests: NAS over a satellite NG-RAN cell (TS 24.501 V19.8.0 4.23, tables 10.2.1/10.2.2/10.3.1/10.3.2).
//!
//! Virtual-time sequence tests: the satellite timer set (T3510 27 s, T3550 11 s, T3580 21 s, T3592 22 s, ...), "calculated at
//! start of a NAS procedure and not re-calculated until completed, restarted or aborted" (4.23.3), the GNSS fix delay
//! (5.1.1 NOTE: up to 100 s) that must not expire T3510, 5GMM cause #78 and its list (4.23.2), multiple TACs (4.23.5),
//! and tshark `nas-5gs` on the (unchanged) messages. The lab harness is the one of `nas_procedures.rs`.

#![allow(dead_code)]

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

use sw_nr::nas_ie::{NasMessage, QosRule};
use sw_nr::nas_proc::ntn::*;
use sw_nr::nas_proc::t;

fn flow_count(t: &[String], s: &str) -> usize {
    t.iter().filter(|x| x.as_str() == s).count()
}

fn sat_lab() -> Lab {
    let mut l = lab();
    l.ue.set_access(AccessInfo::NR_GEO);
    l.amf.set_access(l.conn, AccessInfo::NR_GEO);
    l
}

// ---- the timer sets -------------------------------------------------------------------------------------

#[test]
fn timer_sets_follow_tables_10_2_1_10_2_2_10_3_1_10_3_2() {
    let s = NasTimerSet::SATELLITE;
    assert_eq!((s.t3510, s.t3516, s.t3517, s.t3519, s.t3520, s.t3521), (27_000, 35_000, 27_000, 65_000, 20_000, 27_000));
    for v in [s.t3522, s.t3550, s.t3555, s.t3560, s.t3565, s.t3570] {
        assert_eq!(v, 11_000);
    }
    assert_eq!(s.t3575, 27_000); // AMF side (table 10.2.2), not UE side as docs/ntn.md 5.7 listed it
    assert_eq!((s.t3580, s.t3581, s.t3582, s.t3586), (21_000, 21_000, 21_000, 13_000));
    assert_eq!((s.t3590, s.t3591, s.t3592, s.t3594), (21_000, 22_000, 22_000, 21_000));
    // default column = the machines' terrestrial constants
    let d = NasTimerSet::default();
    assert_eq!(d, NasTimerSet::TERRESTRIAL);
    assert_eq!((d.t3510, d.t3550, d.t3580, d.t3592), (t::T3510, t::T3550, t::T3580, t::T3592));
    // only NR(GEO) and NR(MEO) select the satellite values (table notes 12, 4.23.3 NOTE 1A)
    assert_eq!(NasTimerSet::for_access(AccessInfo { satellite: true, rat: SatRat::Meo }), NasTimerSet::SATELLITE);
    assert_eq!(NasTimerSet::for_access(AccessInfo::NR_GEO), NasTimerSet::SATELLITE);
    assert_eq!(NasTimerSet::for_access(AccessInfo { satellite: true, rat: SatRat::Leo }), NasTimerSet::TERRESTRIAL);
    assert_eq!(NasTimerSet::for_access(AccessInfo { satellite: true, rat: SatRat::OtherSat }), NasTimerSet::TERRESTRIAL);
    assert_eq!(NasTimerSet::for_access(AccessInfo::TERRESTRIAL), NasTimerSet::TERRESTRIAL);
    // the terrestrial machines are untouched by default
    let l = lab();
    assert_eq!(l.ue.ntn.timers, NasTimerSet::TERRESTRIAL);
    assert_eq!(l.amf.timers_of(1), None);
}

// ---- UE side: T3510 27 s -----------------------------------------------------------------------------------

#[test]
fn t3510_is_27_s_over_a_satellite_cell_and_expiries_are_counted_per_attempt() {
    let mut l = sat_lab();
    l.drop_ul = true;
    l.register(RegType::Initial);
    assert_eq!(l.ue.t3510.remaining(l.now), Some(27_000));
    l.advance(26_999);
    assert!(l.ue.t3510.running(), "not expired at 26.999 s");
    l.advance(1);
    let (u, _) = l.trace();
    assert_eq!(flow_count(&u, "EXPIRY T3510 #1"), 1);
    assert_eq!(flow_count(&u, "START T3511"), 1, "5.5.1.2.7 c: T3511 after the first expiry");
    // four more attempts of 27 s each (T3511 = 10 s unchanged for satellite access: table 10.2.1 has no satellite value)
    l.advance(4 * (10_000 + 27_000));
    let (u, _) = l.trace();
    assert_eq!(flow_count(&u, "START T3510"), 4);
    assert_eq!(l.ue.reg_attempts, 5);
    assert!(l.ue.t3502.running());
    // the terrestrial machine in the same scenario expires after 15 s
    let mut t_ = lab();
    t_.drop_ul = true;
    t_.register(RegType::Initial);
    t_.advance(15_000);
    assert_eq!(flow_count(&t_.trace().0, "EXPIRY T3510 #1"), 1);
}

#[test]
fn the_timer_value_is_calculated_at_procedure_start_and_not_recalculated() {
    // 4.23.3: terrestrial at start, satellite access reported while the procedure runs: T3510 keeps 15 s.
    let mut l = lab();
    l.drop_ul = true;
    l.register(RegType::Initial);
    assert_eq!(l.ue.t3510.remaining(l.now), Some(15_000));
    l.ue.set_access(AccessInfo::NR_GEO);
    assert_eq!(l.ue.ntn.timers, NasTimerSet::TERRESTRIAL, "latched value unchanged during the procedure");
    l.advance(15_000);
    assert_eq!(flow_count(&l.trace().0, "EXPIRY T3510 #1"), 1);
    // the next registration attempt (T3511 expiry) starts a new procedure: now 27 s
    l.advance(10_000);
    assert_eq!(l.ue.t3510.remaining(l.now), Some(27_000));
    assert_eq!(l.ue.ntn.timers, NasTimerSet::SATELLITE);
    // and back: a procedure started after the UE returns to a terrestrial cell uses the 15 s again
    let mut l = sat_lab();
    l.registered();
    assert_eq!(l.ue.ntn.timers, NasTimerSet::SATELLITE);
    l.ue.set_access(AccessInfo::TERRESTRIAL);
    assert_eq!(l.ue.ntn.timers, NasTimerSet::TERRESTRIAL, "no procedure running: latched immediately");
}

#[test]
fn registration_completes_with_satellite_timers_and_messages_are_unchanged() {
    let mut s = sat_lab();
    s.register(RegType::Initial);
    assert_eq!(s.ue.state, MmState::Registered(RegSub::NormalService));
    let mut t_ = lab();
    t_.register(RegType::Initial);
    // NTN adds no IE to the NAS messages: the plain UE and AMF messages are byte-identical to the terrestrial run
    assert_eq!(s.ue.trace.plain.len(), t_.ue.trace.plain.len());
    assert_eq!(s.ue.trace.plain, t_.ue.trace.plain);
    assert_eq!(s.amf.trace.plain, t_.amf.trace.plain);
}

#[test]
fn a_100_s_gnss_fix_delay_does_not_expire_t3510() {
    // TS 24.501 5.1.1 NOTE: lower layers can delay transmission of an initial UL NAS message by up to 100 s (GNSS cold state).
    let mut l = sat_lab();
    l.ue.set_tx_hold(true);
    let ul = l.ue.start_registration(l.now, RegType::Initial);
    assert_eq!(ul.len(), 1);
    assert!(!l.ue.t3510.running(), "T3510 starts at transmission, not when the message is handed down");
    l.advance(100_000);
    assert_eq!(flow_count(&l.trace().0, "EXPIRY T3510 #1"), 0);
    // the GNSS fix arrived: the message goes out, T3510 (27 s) starts now
    l.ue.tx_released(l.now);
    assert_eq!(l.ue.t3510.remaining(l.now), Some(27_000));
    l.pump(ul);
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
    let (u, _) = l.trace();
    assert_eq!(flow_count(&u, "EXPIRY T3510 #1"), 0);
    assert_eq!(l.ue.reg_attempts, 0);
    // negative control: a UE that started T3510 when handing the message down would have given up after 27 s
    let mut c = sat_lab();
    c.drop_ul = true;
    c.register(RegType::Initial);
    c.advance(100_000);
    assert!(flow_count(&c.trace().0, "EXPIRY T3510 #1") >= 1);
}

#[test]
fn service_request_and_deregistration_timers_use_the_satellite_values_and_honour_the_hold() {
    let mut l = sat_lab();
    l.registered();
    l.go_idle_and_reconnect();
    l.drop_ul = true;
    let ul = l.ue.service_request(l.now, 1);
    l.pump(ul);
    assert_eq!(l.ue.t3517.remaining(l.now), Some(27_000));
    let mut l = sat_lab();
    l.registered();
    l.drop_ul = true;
    let ul = l.ue.deregister(l.now, false);
    l.pump(ul);
    assert_eq!(l.ue.t3521.remaining(l.now), Some(27_000));
    // hold: T3521 waits for the transmission as well
    let mut l = sat_lab();
    l.registered();
    l.ue.set_tx_hold(true);
    let ul = l.ue.deregister(l.now, false);
    assert!(!ul.is_empty() && !l.ue.t3521.running());
    l.advance(60_000);
    l.ue.tx_released(l.now);
    assert_eq!(l.ue.t3521.remaining(l.now), Some(27_000));
}

// ---- AMF side: T3550 / T3560 11 s ---------------------------------------------------------------------------

#[test]
fn amf_timers_are_11_s_for_a_satellite_ue_and_6_s_for_a_terrestrial_one() {
    // T3550: Registration Accept retransmitted every 11 s, fifth expiry at 55 s.
    let mut l = sat_lab();
    l.drop_ul_from = Some(3);
    l.register(RegType::Initial);
    assert_eq!(l.amf.timers_of(1), Some(NasTimerSet::SATELLITE));
    l.advance(10_999);
    assert_eq!(flow_count(&l.trace().1, "TX Registration accept"), 1);
    l.advance(1);
    assert_eq!(flow_count(&l.trace().1, "TX Registration accept"), 1, "first retransmission at 11 s");
    l.advance(44_000);
    let (_, a) = l.trace();
    assert_eq!(flow_count(&a, "TX Registration accept"), 3, "retransmissions at 22, 33 and 44 s; fifth expiry at 55 s aborts");
    assert_eq!(flow_count(&a, "EXPIRY T3550 #5"), 1);
    // T3560 on the authentication request
    let mut l = sat_lab();
    l.drop_dl = true;
    l.register(RegType::Initial);
    l.advance(10_999);
    assert_eq!(flow_count(&l.trace().1, "EXPIRY T3560 #1"), 0);
    l.advance(1);
    assert_eq!(flow_count(&l.trace().1, "EXPIRY T3560 #1"), 1);
    // terrestrial reference: 6 s
    let mut l = lab();
    l.drop_dl = true;
    l.register(RegType::Initial);
    l.advance(6_000);
    assert_eq!(flow_count(&l.trace().1, "EXPIRY T3560 #1"), 1);
}

#[test]
fn amf_duration_is_kept_for_a_running_timer_when_the_access_changes() {
    let mut l = lab();
    l.drop_dl = true;
    l.register(RegType::Initial);
    l.amf.set_access(l.conn, AccessInfo::NR_GEO); // arrives after T3560 started with 6 s
    l.advance(6_000);
    assert_eq!(flow_count(&l.trace().1, "EXPIRY T3560 #1"), 1);
    l.advance(6_000);
    assert_eq!(flow_count(&l.trace().1, "EXPIRY T3560 #2"), 1, "the retransmission keeps the duration of the procedure start (6 s)");
}

// ---- 5GSM: T3580 21 s (UE), T3591/T3592 22 s (SMF) --------------------------------------------------------

fn sat_session() -> Lab {
    let mut l = sat_lab();
    l.registered();
    let ul = l.ue.establish_pdu_session(l.now, 1, PduSessionType::Ipv4, "internet");
    l.pump(ul);
    assert_eq!(l.ue.sm.state(1), PduState::Active);
    l.trace();
    l
}

#[test]
fn t3580_is_21_s_over_a_satellite_cell() {
    let mut l = sat_lab();
    l.registered();
    l.drop_ul = true;
    let ul = l.ue.establish_pdu_session(l.now, 1, PduSessionType::Ipv4, "internet");
    l.pump(ul);
    l.advance(20_999);
    assert_eq!(flow_count(&l.trace().0, "EXPIRY T3580 #1"), 0);
    l.advance(1);
    assert_eq!(flow_count(&l.trace().0, "EXPIRY T3580 #1"), 1);
    l.advance(4 * 21_000);
    let (u, _) = l.trace();
    assert_eq!(flow_count(&u, "TX PDU session establishment request"), 3, "transmissions 3..5 at 42, 63 and 84 s (the first two were traced before)");
    assert_eq!(flow_count(&u, "EXPIRY T3580 #5"), 1);
}

#[test]
fn t3592_and_t3591_are_22_s_for_a_satellite_ue() {
    let nm = NetModify { rules: vec![rule(2, 5)], ambr: None, flow_descs: vec![] };
    // T3591: network-requested modification unanswered
    let mut l = sat_session();
    l.amf.network_modify_session(l.now, 1, 1, &nm);
    l.drop_dl = true;
    l.advance(21_999);
    assert_eq!(flow_count(&l.trace().1, "EXPIRY T3591 #1"), 0);
    l.advance(1);
    assert_eq!(flow_count(&l.trace().1, "EXPIRY T3591 #1"), 1);
    // T3592: network-requested release unanswered
    let mut l = sat_session();
    l.amf.network_release_session(l.now, 1, 1, 36);
    l.drop_dl = true;
    l.advance(21_999);
    assert_eq!(flow_count(&l.trace().1, "EXPIRY T3592 #1"), 0);
    l.advance(1);
    assert_eq!(flow_count(&l.trace().1, "EXPIRY T3592 #1"), 1);
    // terrestrial reference: 16 s
    let mut l = with_session();
    l.amf.network_release_session(l.now, 1, 1, 36);
    l.drop_dl = true;
    l.advance(16_000);
    assert_eq!(flow_count(&l.trace().1, "EXPIRY T3592 #1"), 1);
}

fn with_session() -> Lab {
    let mut l = lab();
    l.registered();
    let ul = l.ue.establish_pdu_session(l.now, 1, PduSessionType::Ipv4, "internet");
    l.pump(ul);
    l.trace();
    l
}

fn rule(id: u8, qfi: u8) -> QosRule {
    use sw_nr::nas_ie::{PacketFilter, PfComponent, QR_CREATE};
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

// ---- 5GMM cause #78 and the list of PLMNs not allowed at the present location (4.23.2) ---------------------

const PLMN: [u8; 3] = [0x00, 0xf1, 0x10];

fn reject_78(l: &mut Lab) {
    let rej = NasMessage::mm(sw_nr::nas_mm::MT_REGISTRATION_REJECT).with("5GMM cause", &[78]).encode().unwrap();
    l.ue.on_downlink(l.now, &rej);
}

#[test]
fn cause_78_over_a_satellite_cell_stores_the_plmn_and_location_and_searches_for_a_plmn() {
    let mut l = sat_lab();
    l.ue.ntn.serving_plmn = Some(PLMN);
    l.ue.ntn.location_ecef_m = Some([4_000_000.0, 0.0, 4_900_000.0]);
    let ul = l.ue.start_registration(l.now, RegType::Initial);
    assert_eq!(ul.len(), 1);
    reject_78(&mut l);
    assert_eq!(l.ue.state, MmState::Deregistered(DeregSub::PlmnSearch));
    assert_eq!(l.ue.update_status, UpdateStatus::U3RoamingNotAllowed);
    assert_eq!(l.ue.reg_attempts, 0);
    assert!(l.ue.guti.is_none() && l.ue.tai_list.is_empty() && l.ue.last_tai.is_none());
    assert_eq!(l.ue.ntn.plmns_not_allowed.entries().len(), 1);
    // 4.23.2: allowed again only when farther from the stored location than the distance value (or emergency)
    let here = l.ue.ntn.location_ecef_m;
    assert!(!l.ue.ntn.plmns_not_allowed.may_attempt(l.now, PLMN, here, false));
    assert!(!l.ue.ntn.plmns_not_allowed.may_attempt(l.now, PLMN, None, false), "location unknown: not allowed");
    assert!(l.ue.ntn.plmns_not_allowed.may_attempt(l.now, PLMN, here, true), "emergency services");
    assert!(l.ue.ntn.plmns_not_allowed.may_attempt(l.now, [1, 2, 3], here, false), "other PLMN");
    let far = Some([4_000_000.0 + 200_000.0, 0.0, 4_900_000.0]);
    assert!(l.ue.ntn.plmns_not_allowed.may_attempt(l.now, PLMN, far, false));
}

#[test]
fn cause_78_from_a_non_satellite_cell_is_an_abnormal_case() {
    let mut l = lab();
    l.ue.ntn.serving_plmn = Some(PLMN);
    let _ = l.ue.start_registration(l.now, RegType::Initial);
    reject_78(&mut l);
    assert!(l.ue.ntn.plmns_not_allowed.entries().is_empty());
    // 5.5.1.2.7: handled like other unlisted causes (attempt counter incremented, T3511 started)
    assert_eq!(l.ue.reg_attempts, 1);
    assert_eq!(l.ue.state, MmState::Deregistered(DeregSub::AttemptingRegistration));
}

#[test]
fn the_list_follows_4_23_2_rules() {
    let mut p = PlmnsNotAllowedAtLocation::with_capacity(3);
    assert!(p.entries().len() == 0);
    let loc = Some([1.0e6, 2.0e6, 3.0e6]);
    // timer: never smaller than the network's lower bound
    p.add(0, [1, 1, 1], loc, Some(30 * 60_000));
    assert_eq!(p.entries()[0].deadline_ms, 30 * 60_000);
    p.add(0, [1, 1, 1], loc, None); // same PLMN replaces the old entry
    assert_eq!(p.entries().len(), 1);
    assert_eq!(p.entries()[0].deadline_ms, p.default_timer_ms);
    // oldest entry deleted when full ("three or more entries")
    p.add(1, [2, 2, 2], None, None);
    p.add(2, [3, 3, 3], None, None);
    p.add(3, [4, 4, 4], None, None);
    let plmns: Vec<[u8; 3]> = p.entries().iter().map(|e| e.plmn).collect();
    assert_eq!(plmns, vec![[2, 2, 2], [3, 3, 3], [4, 4, 4]]);
    // expiry
    p.expire(1 + p.default_timer_ms);
    assert_eq!(p.entries().len(), 2);
    // registration removes the entry unless it was for emergency services
    p.on_registered([3, 3, 3], true);
    assert_eq!(p.entries().len(), 2);
    p.on_registered([3, 3, 3], false);
    assert_eq!(p.entries().len(), 1);
    // distance pruning only for entries with a stored location
    p.add(10, [9, 9, 9], loc, None);
    p.prune_by_distance([1.0e6 + 1.0e6, 2.0e6, 3.0e6]);
    let plmns: Vec<[u8; 3]> = p.entries().iter().map(|e| e.plmn).collect();
    assert_eq!(plmns, vec![[4, 4, 4]]);
}

// ---- 4.23.5 multiple TACs ---------------------------------------------------------------------------------

fn tai(tac: u8) -> Tai {
    Tai { plmn: PLMN, tac: [0, 0, tac] }
}

#[test]
fn tai_selection_from_multiple_tacs_follows_4_23_5() {
    let tacs = [[0, 0, 1], [0, 0, 2], [0, 0, 3], [0, 0, 4]];
    // a) a TAI in the registration area; prefer allowed and not non-allowed
    let area = [tai(3), tai(4), tai(9)];
    let allowed = [tai(4)];
    let l = TaiLists { registration_area: Some(&area), allowed: Some(&allowed), ..Default::default() };
    assert_eq!(select_tai(PLMN, &tacs, &l), Some(tai(4)));
    let non_allowed = [tai(3)];
    let l = TaiLists { registration_area: Some(&area), non_allowed: Some(&non_allowed), ..Default::default() };
    assert_eq!(select_tai(PLMN, &tacs, &l), Some(tai(4)));
    // a-2: nothing allowed -> equal, previous TAI kept when it is a candidate
    let l = TaiLists { registration_area: Some(&area), previous: Some(tai(4)), ..Default::default() };
    assert_eq!(select_tai(PLMN, &tacs, &l), Some(tai(4)));
    let l = TaiLists { registration_area: Some(&area), ..Default::default() };
    assert_eq!(select_tai(PLMN, &tacs, &l), Some(tai(3)));
    // b-1: no registration area: avoid forbidden TAIs
    let forb = [tai(1), tai(2)];
    let forb_reg = [tai(3)];
    let l = TaiLists { registration_area: None, forbidden_roaming: &forb, forbidden_regional: &forb_reg, ..Default::default() };
    assert_eq!(select_tai(PLMN, &tacs, &l), Some(tai(4)));
    // b-2: all forbidden -> equal
    let all: Vec<Tai> = (1..=4).map(tai).collect();
    let l = TaiLists { forbidden_roaming: &all, previous: Some(tai(2)), ..Default::default() };
    assert_eq!(select_tai(PLMN, &tacs, &l), Some(tai(2)));
    // registration area without any candidate falls to b)
    let other = [tai(77)];
    let l = TaiLists { registration_area: Some(&other), forbidden_roaming: &forb, ..Default::default() };
    assert_eq!(select_tai(PLMN, &tacs, &l), Some(tai(3)));
    assert_eq!(select_tai(PLMN, &[], &TaiLists::default()), None);
}

// ---- tshark nas-5gs on the traces -------------------------------------------------------------------------

#[test]
fn tshark_dissects_the_satellite_run_messages() {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/tshark_decode.sh");
    if std::process::Command::new("tshark").arg("-v").output().map(|o| !o.status.success()).unwrap_or(true) {
        eprintln!("SKIP: tshark not installed; nas-5gs oracle not run");
        return;
    }
    let mut l = sat_lab();
    l.register(RegType::Initial);
    let ul = l.ue.establish_pdu_session(l.now, 1, PduSessionType::Ipv4, "internet");
    l.pump(ul);
    let ul = l.ue.deregister(l.now, false);
    l.pump(ul);
    let mut n = 0;
    for p in l.ue.trace.plain.iter().chain(l.amf.trace.plain.iter()) {
        let hex: String = p.iter().map(|b| format!("{b:02x}")).collect();
        let out = std::process::Command::new("sh").arg(&script).arg("nas-5gs").arg(&hex).output().expect("run tshark_decode.sh");
        assert!(out.status.success(), "tshark flagged {hex}: {}", String::from_utf8_lossy(&out.stderr));
        n += 1;
    }
    assert!(n >= 10, "{n} messages dissected");
}

// ---- NGAP -> AMF -> NAS: a registration over the NTN cell ---------------------------------------------------

#[test]
fn registration_over_the_ntn_cell_shows_nr_geo_in_the_amf_and_runs_with_the_satellite_timers() {
    use sw_nr::ngap::aper::{V, Crit};
    use sw_nr::ngap::ids::*;
    use sw_nr::ngap::msg::*;
    use sw_nr::ngap::ntn::*;
    use sw_nr::ngap::pdu::{decode, encode, Decoded, Pdu};
    use sw_nr::ngap::schema::*;
    let plmn = [0x00, 0xf1, 0x10];
    let geo_tac = [0, 0, 7];
    let _ = Crit::Reject;
    // NG Setup Request of the NTN gNB, as the AMF receives it
    let item = supported_ta_item(geo_tac, vec![broadcast_plmn_item(plmn, &[(1, Some([0, 0, 1]))])], Some(RatInformation::NrGeo)).unwrap();
    let setup = encode(
        &Pdu::new(&NG_SETUP_REQUEST)
            .with(ID_GLOBAL_RAN_NODE_ID, V::choice("globalGNB-ID", V::seq(vec![("pLMNIdentity", oct(&plmn)), ("gNB-ID", V::choice("gNB-ID", bit_string(0x1234, 24)))])))
            .with(ID_SUPPORTED_TA_LIST, V::List(vec![item]))
            .with(ID_DEFAULT_PAGING_DRX, V::Enum(2)),
    )
    .unwrap();
    let Decoded::Msg(setup, _) = decode(&setup).unwrap() else { panic!() };
    let mut policy = NtnAmfPolicy::default();
    assert!(policy.observe_supported_ta_list(1, setup.get(ID_SUPPORTED_TA_LIST).unwrap()).unwrap().is_empty());
    // Initial UE Message with NR NTN TAI Information carrying the Registration Request
    let mut l = lab();
    let ul = l.ue.start_registration(l.now, RegType::Initial);
    let info = NrNtnTaiInformation { serving_plmn: plmn, tacs: vec![geo_tac], ue_location_derived_tac: None };
    let iue = encode(
        &Pdu::new(&INITIAL_UE_MESSAGE)
            .with(ID_RAN_UE_NGAP_ID, ran_ue(5))
            .with(ID_NAS_PDU, oct(&ul[0]))
            .with(ID_USER_LOCATION_INFORMATION, uli_nr_ntn(plmn, 0x42, geo_tac, &info).unwrap())
            .with(ID_RRC_ESTABLISHMENT_CAUSE, V::Enum(3)),
    )
    .unwrap();
    let Decoded::Msg(iue, _) = decode(&iue).unwrap() else { panic!() };
    let access = policy.access_of_initial_ue(1, iue.get(ID_USER_LOCATION_INFORMATION).unwrap()).unwrap();
    assert_eq!(access.rat, RatType::NrGeo);
    // the AMF stores the access before the first NAS PDU creates the UE context; the UE's lower layers report it too
    l.amf.set_access(l.conn, access.access_info);
    l.ue.set_access(access.access_info);
    l.ul_log.clear();
    l.pump(ul);
    assert_eq!(l.ue.state, MmState::Registered(RegSub::NormalService));
    assert_eq!(l.amf.timers_of(l.conn), Some(NasTimerSet::SATELLITE));
    policy.record_registration(0x1001, 1, &access);
    assert_eq!(policy.telemetry[0].rat, RatType::NrGeo);
    assert_eq!(policy.telemetry[0].rat.sbi_name(), "NR_GEO");
}
