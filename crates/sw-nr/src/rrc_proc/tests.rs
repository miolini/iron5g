//! Sequence tests (virtual time) for the RRC procedures, with every PDU
//! exchanged also dissected by tshark `nr-rrc` (fail on malformed/expert).

use super::cap::UeCapability;
use super::config::{BearerChange, BearerProfile, RadioConfig, RlfTimers};
use super::gnb::*;
use super::msg;
use super::types::*;
use super::ue::*;
use crate::rrc::engine::V;
use crate::rrc::oracle::{dissect, tshark_available};

// ---------------------------------------------------------------- harness

/// A PDU on the air with the dissector that decodes it.
#[derive(Default)]
struct Air {
    pdus: Vec<(&'static str, Vec<u8>)>,
}

impl Air {
    fn dl_dcch(&mut self, b: &[u8]) {
        self.pdus.push(("nr-rrc.dl.dcch", b.to_vec()));
    }
    fn ul_dcch(&mut self, b: &[u8]) {
        self.pdus.push(("nr-rrc.ul.dcch", b.to_vec()));
    }
    fn ul_ccch(&mut self, b: &[u8]) {
        self.pdus.push(("nr-rrc.ul.ccch", b.to_vec()));
    }
    fn ul_ccch1(&mut self, b: &[u8]) {
        self.pdus.push(("nr-rrc.ul.ccch1", b.to_vec()));
    }
    fn dl_ccch(&mut self, b: &[u8]) {
        self.pdus.push(("nr-rrc.dl.ccch", b.to_vec()));
    }

    /// tshark must dissect every recorded PDU without malformed/expert errors;
    /// returns the dissection texts (empty without tshark).
    fn verify(&self) -> Vec<String> {
        if !tshark_available() {
            eprintln!("SKIP: tshark/text2pcap not installed");
            return Vec::new();
        }
        self.pdus.iter().map(|(d, b)| dissect(d, &[b.clone()]).unwrap_or_else(|e| panic!("{d}: {e}")).remove(0)).collect()
    }
}

fn text_has(texts: &[String], needles: &[&str]) {
    if texts.is_empty() {
        return;
    }
    for n in needles {
        assert!(texts.iter().any(|t| t.contains(n)), "no dissected PDU contains {n:?}");
    }
}

const CELL: GnbCell = GnbCell { pci: 321, cell_identity: 0x1_2345_6789, arfcn_dl: 642_000 };

fn ctx() -> ConnContext {
    ConnContext { c_rnti: 0x4601, pci: CELL.pci, cell_identity: CELL.cell_identity, arfcn_dl: CELL.arfcn_dl }
}

fn k_gnb() -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    k
}

fn new_ue() -> RrcUe {
    RrcUe::new(UeCapability::lab_handheld(), BearerProfile::drb_bearer_v1(), UeTimerConfig::lab())
}

fn drb() -> DrbSpec {
    DrbSpec { drb_id: 1, pdu_session_id: 1, qfi: 1, lcid: 4 }
}

/// UE and gNB in RRC_CONNECTED with AS security.
fn connected(secure: bool) -> (RrcUe, RrcGnb) {
    let mut ue = new_ue();
    ue.connection_request(0).unwrap();
    ue.on_rrc_setup(100);
    ue.set_cell_context(ctx());
    let mut gnb = RrcGnb::new(CELL, ctx().c_rnti);
    gnb.on_rrc_setup_complete();
    if secure {
        ue.set_as_security(k_gnb(), 2, 2, Some([9; 32]));
        gnb.set_security(k_gnb(), 2, 2, Some([9; 32]));
    }
    (ue, gnb)
}

fn find_send(a: &[UeAction]) -> Vec<Vec<u8>> {
    a.iter()
        .filter_map(|x| match x {
            UeAction::SendDcch(b) | UeAction::SendCcch(b) | UeAction::SendCcch1(b) => Some(b.clone()),
            _ => None,
        })
        .collect()
}

fn has(a: &[UeAction], f: impl Fn(&UeAction) -> bool) -> bool {
    a.iter().any(f)
}

/// Run the SRB2 + DRB + NAS RRCReconfiguration between `gnb` and `ue`.
fn establish_bearers(ue: &mut RrcUe, gnb: &mut RrcGnb, air: &mut Air, now: Ms) -> Vec<UeAction> {
    let req = ReconfigRequest { add_srb2: true, add_drbs: vec![drb()], nas: vec![crate::rrc::oracle::VALID_NAS.to_vec()], ..Default::default() };
    let pdu = gnb.reconfigure(&req).unwrap();
    air.dl_dcch(&pdu);
    let actions = ue.on_dl_dcch(now, &pdu, true).unwrap().unwrap();
    for b in find_send(&actions) {
        air.ul_dcch(&b);
        assert!(matches!(gnb.on_ul_dcch(&b).unwrap(), GnbEvent::ReconfigurationComplete { .. }));
    }
    actions
}

// ---------------------------------------------------------------- timers

#[test]
fn timers_start_restart_stop_expire_in_order() {
    let mut t = Timers::new();
    t.start(TimerId::T300, 0, 100);
    t.start(TimerId::T302, 0, 50);
    t.start(TimerId::T310, 10, 30);
    assert!(t.is_running(TimerId::T300));
    assert_eq!(t.remaining(TimerId::T302, 20), Some(30));
    assert_eq!(t.elapsed(TimerId::T310, 25), Some(15));
    assert_eq!(t.expire(39), Vec::<TimerId>::new());
    assert_eq!(t.expire(50), vec![TimerId::T310, TimerId::T302]);
    t.start(TimerId::T300, 60, 100); // restart
    assert_eq!(t.remaining(TimerId::T300, 60), Some(100));
    assert!(t.stop(TimerId::T300));
    assert!(!t.stop(TimerId::T300));
    t.start(TimerId::T301, 0, 5);
    t.start(TimerId::T320, 0, 5);
    t.stop_all_except(&[TimerId::T320]);
    assert_eq!(t.expire(10), vec![TimerId::T320]);
}

#[test]
fn sib1_timer_values_follow_the_enumerations() {
    // t300 ms1500 (6), t301 ms100 (0), t310 ms2000 (6), n310 n20 (7), t311 ms30000 (6), n311 n10 (7), t319 ms600 (4)
    let v = V::seq(vec![("t300", V::Enum(6)), ("t301", V::Enum(0)), ("t310", V::Enum(6)), ("n310", V::Enum(7)), ("t311", V::Enum(6)), ("n311", V::Enum(7)), ("t319", V::Enum(4))]);
    let c = UeTimerConfig::from_sib1_ue_timers(&v).unwrap();
    assert_eq!((c.t300, c.t301, c.t310, c.n310, c.t311, c.n311, c.t319), (1500, 100, 2000, 20, 30000, 10, 600));
    assert_eq!(UeTimerConfig::from_sib1_ue_timers(&V::seq(vec![])), None);
}

// ----------------------------------------------- 5.3.3 setup, T300, T302

#[test]
fn rrc_setup_stops_t300_and_enters_connected() {
    let mut ue = new_ue();
    ue.connection_request(1000).unwrap();
    assert!(ue.timers().is_running(TimerId::T300));
    assert_eq!(ue.timers().remaining(TimerId::T300, 1000), Some(u64::from(UeTimerConfig::lab().t300)));
    let a = ue.on_rrc_setup(1200);
    assert_eq!(ue.state(), RrcState::Connected);
    assert!(!ue.timers().is_running(TimerId::T300));
    assert!(has(&a, |x| matches!(x, UeAction::StateChanged { from: RrcState::Idle, to: RrcState::Connected })));
    assert_eq!(ue.config, RadioConfig::after_setup());
    // a second request in RRC_CONNECTED is not valid
    assert!(ue.connection_request(1300).is_err());
}

#[test]
fn t300_expiry_counts_failures_and_informs_upper_layers() {
    let mut ue = new_ue();
    let t300 = u64::from(UeTimerConfig::lab().t300);
    ue.set_cell_context(ctx());
    for n in 1..=10u8 {
        let start = u64::from(n) * 10_000;
        ue.connection_request(start).unwrap();
        assert!(ue.tick(start + t300 - 1).is_empty(), "not yet");
        let a = ue.tick(start + t300);
        assert!(has(&a, |x| matches!(x, UeAction::ResetMac)));
        assert!(has(&a, |x| matches!(x, UeAction::ReestablishRlcAll)));
        assert!(has(&a, |x| matches!(x, UeAction::AbortRandomAccess)));
        assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ConnectionEstablishmentFailure)));
        assert_eq!(ue.state(), RrcState::Idle);
        let rep = ue.vars.conn_est_fail_report.as_ref().unwrap();
        assert_eq!(rep.number_of_conn_fail, n.min(8), "numberOfConnFail saturates at 8");
        assert_eq!(rep.failed_cell_identity, Some(CELL.cell_identity));
    }
}

#[test]
fn rrc_reject_starts_t302_and_bars_access_until_it_expires() {
    let mut air = Air::default();
    let mut ue = new_ue();
    ue.connection_request(0).unwrap();
    // a real RRCReject PDU with waitTime 3 s
    let pdu = RrcGnb::reject(Some(3)).unwrap();
    assert!(RrcGnb::reject(Some(0)).is_err() && RrcGnb::reject(Some(17)).is_err());
    assert!(RrcGnb::reject(None).is_ok());
    air.dl_ccch(&pdu);
    let a = ue.on_dl_ccch(500, &pdu).unwrap();
    assert!(!ue.timers().is_running(TimerId::T300), "T300 stopped");
    assert!(ue.timers().is_running(TimerId::T302));
    assert_eq!(ue.timers().remaining(TimerId::T302, 500), Some(3000));
    assert!(has(&a, |x| matches!(x, UeAction::ResetMac)));
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::AccessBarringApplicable { wait_time_s: Some(3) })));
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ConnectionEstablishmentFailure)));
    assert_eq!(ue.connection_request(1000), Err(RrcProcError::Barred));
    assert!(ue.tick(3499).is_empty());
    assert_eq!(ue.tick(3500), vec![UeAction::Indicate(UpperIndication::BarringAlleviated)]);
    ue.connection_request(3600).unwrap();
    let texts = air.verify();
    text_has(&texts, &["rrcReject", "waitTime: 3"]);
}

#[test]
fn rrc_setup_while_t302_runs_reports_alleviation() {
    let mut ue = new_ue();
    ue.on_rrc_reject(0, Some(16));
    let a = ue.on_rrc_setup(10);
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::BarringAlleviated)));
    assert!(!ue.timers().is_running(TimerId::T302));
}

#[test]
fn abort_of_connection_establishment_stops_t300() {
    let mut ue = new_ue();
    ue.connection_request(0).unwrap();
    let a = ue.abort_connection_establishment();
    assert!(has(&a, |x| matches!(x, UeAction::ResetMac)));
    assert!(!ue.timers().is_running(TimerId::T300));
}

// ------------------------------------ 5.3.5 RRCReconfiguration, bearers

#[test]
fn reconfiguration_creates_srb2_and_drb_by_signalling() {
    let mut air = Air::default();
    let (mut ue, mut gnb) = connected(true);
    let actions = establish_bearers(&mut ue, &mut gnb, &mut air, 200);
    // order: bearer changes, then NAS, then the Complete message
    let kinds: Vec<&str> = actions
        .iter()
        .map(|a| match a {
            UeAction::Bearer(BearerChange::SrbAdded(_)) => "srb",
            UeAction::Bearer(BearerChange::DrbAdded(_)) => "drb",
            UeAction::DeliverNas(_) => "nas",
            UeAction::SendDcch(_) => "complete",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds, vec!["srb", "drb", "nas", "complete"], "{actions:#?}");
    let Some(UeAction::Bearer(BearerChange::DrbAdded(d))) = actions.iter().find(|a| matches!(a, UeAction::Bearer(BearerChange::DrbAdded(_)))) else { panic!() };
    assert_eq!((d.drb_id, d.pdu_session, d.lcid, d.qfis.clone()), (1, 1, 4, vec![1]));
    assert_eq!((d.pdcp.sn_ul_bits, d.pdcp.sn_dl_bits, d.pdcp.rohc, d.sdap_header_dl, d.sdap_header_ul, d.default_drb), (18, 18, false, false, false, true));
    assert_eq!(d.rlc.ul_sn_bits, Some(12));
    assert_eq!(d.rlc.t_reassembly_ms, Some(50));
    assert_eq!(d.pdcp.t_reordering_ms, Some(100));
    assert_eq!(d.pdcp.discard_timer_ms, None, "infinity");
    assert!(ue.config.srb2_and_drb());
    assert_eq!(gnb.config(), &ue.config, "gNB and UE agree on the configuration");
    let texts = air.verify();
    text_has(&texts, &["rrcReconfiguration", "drb-Identity: 1", "pdu-Session: 1", "logicalChannelIdentity: 4", "rrcReconfigurationComplete", "srb-Identity: 2", "DedicatedNAS-Message"]);
}

#[test]
fn reconfiguration_complete_carries_the_received_transaction_identifier() {
    let (mut ue, mut gnb) = connected(true);
    for round in 0..5u8 {
        let req = ReconfigRequest { rlf_timers: Some(RlfTimers { t310_ms: 500, n310: 2, n311: 1, t311_ms: None }), ..Default::default() };
        let pdu = gnb.reconfigure(&req).unwrap();
        let (_, body) = msg::peek_dl_dcch(&pdu).unwrap();
        assert_eq!(msg::tx_id(&body), round % 4, "transaction identifiers cycle 0..3");
        let sent = find_send(&ue.on_dl_dcch(0, &pdu, true).unwrap().unwrap());
        let (alt, cbody) = msg::peek_ul_dcch(&sent[0]).unwrap();
        assert_eq!(alt, "rrcReconfigurationComplete");
        assert_eq!(msg::tx_id(&cbody), round % 4);
    }
}

#[test]
fn unknown_reconfiguration_transaction_is_rejected_by_the_gnb() {
    let (_ue, mut gnb) = connected(true);
    let complete = msg::enc_ul_dcch("rrcReconfigurationComplete", Some(2), V::seq(vec![])).unwrap();
    assert!(gnb.on_ul_dcch(&complete).is_err());
}

#[test]
fn drb_release_and_modification() {
    let mut air = Air::default();
    let (mut ue, mut gnb) = connected(true);
    establish_bearers(&mut ue, &mut gnb, &mut air, 200);
    let rel = ReconfigRequest { release_drbs: vec![1], ..Default::default() };
    let pdu = gnb.reconfigure(&rel).unwrap();
    air.dl_dcch(&pdu);
    let a = ue.on_dl_dcch(300, &pdu, true).unwrap().unwrap();
    assert!(has(&a, |x| *x == UeAction::Bearer(BearerChange::DrbReleased(1))));
    for b in find_send(&a) {
        air.ul_dcch(&b);
        gnb.on_ul_dcch(&b).unwrap();
    }
    assert!(ue.config.complete_drbs().is_empty());
    assert_eq!(gnb.config(), &ue.config);
    // re-adding the same DRB id after release is a new bearer
    let add = ReconfigRequest { add_drbs: vec![drb()], ..Default::default() };
    let pdu = gnb.reconfigure(&add).unwrap();
    let a = ue.on_dl_dcch(400, &pdu, true).unwrap().unwrap();
    assert!(has(&a, |x| matches!(x, UeAction::Bearer(BearerChange::DrbAdded(_)))));
    air.verify();
}

#[test]
fn inability_to_comply_keeps_the_old_configuration_and_reestablishes() {
    let (mut ue, mut gnb) = connected(true);
    let mut air = Air::default();
    establish_bearers(&mut ue, &mut gnb, &mut air, 200);
    let before = ue.config.clone();
    // an RLC AM DRB 2 is outside the UE's bearer profile (UM only)
    let ies = V::seq(vec![
        ("radioBearerConfig", V::seq(vec![("drb-ToAddModList", V::List(vec![V::seq(vec![
            ("cnAssociation", V::choice("sdap-Config", V::seq(vec![("pdu-Session", V::Int(2)), ("sdap-HeaderDL", V::Enum(1)), ("sdap-HeaderUL", V::Enum(1)), ("defaultDRB", V::Bool(false))]))),
            ("drb-Identity", V::Int(2)),
            ("pdcp-Config", V::seq(vec![("drb", V::seq(vec![("pdcp-SN-SizeUL", V::Enum(1)), ("pdcp-SN-SizeDL", V::Enum(1)), ("headerCompression", V::choice("notUsed", V::Null))]))])),
        ])]))])),
        ("nonCriticalExtension", V::seq(vec![("masterCellGroup", V::seq(vec![("cellGroupId", V::Int(0)), ("rlc-BearerToAddModList", V::List(vec![V::seq(vec![
            ("logicalChannelIdentity", V::Int(5)),
            ("servedRadioBearer", V::choice("drb-Identity", V::Int(2))),
            ("rlc-Config", V::choice("am", V::seq(vec![
                ("ul-AM-RLC", V::seq(vec![("sn-FieldLength", V::Enum(0)), ("t-PollRetransmit", V::Enum(9)), ("pollPDU", V::Enum(4)), ("pollByte", V::Enum(10)), ("maxRetxThreshold", V::Enum(5))])),
                ("dl-AM-RLC", V::seq(vec![("sn-FieldLength", V::Enum(0)), ("t-Reassembly", V::Enum(11)), ("t-StatusProhibit", V::Enum(10))])),
            ]))),
        ])]))]))])),
    ]);
    let pdu = msg::enc_dl_dcch("rrcReconfiguration", Some(1), ies).unwrap();
    air.dl_dcch(&pdu);
    let a = ue.on_dl_dcch(500, &pdu, true).unwrap().unwrap();
    assert!(!has(&a, |x| matches!(x, UeAction::SendDcch(_))), "no RRCReconfigurationComplete");
    assert_eq!(ue.config, before, "configuration used prior to the reception is kept");
    assert!(has(&a, |x| *x == UeAction::CellSelection(CellSelectionPurpose::Reestablishment)));
    assert!(ue.timers().is_running(TimerId::T311));
    // the cause reaches the network in the request
    let a = ue.on_cell_selected(600, CellInfo { pci: CELL.pci, cell_identity: CELL.cell_identity, arfcn_dl: CELL.arfcn_dl, suitable: true }).unwrap();
    let req = find_send(&a).remove(0);
    air.ul_ccch(&req);
    let (_, body) = msg::peek_ul_ccch(&req).unwrap();
    assert_eq!(body.path("rrcReestablishmentRequest.reestablishmentCause").and_then(|x| x.int()), Some(0), "reconfigurationFailure");
    air.verify();
}

#[test]
fn inability_to_comply_before_security_goes_to_idle() {
    let (mut ue, mut gnb) = connected(false);
    // DRB on LCID 2 is invalid (the gNB's own check refuses it, so build the PDU by hand)
    let req = ReconfigRequest { add_drbs: vec![DrbSpec { lcid: 2, ..drb() }], ..Default::default() };
    assert!(gnb.reconfigure(&req).is_err());
    let pdu = msg::enc_dl_dcch("rrcReconfiguration", Some(0), RrcGnb::reconfiguration_ies(&req)).unwrap();
    let a = ue.on_dl_dcch(0, &pdu, true).unwrap().unwrap();
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ConnectionReleased(ReleaseCause::Other))));
}

#[test]
fn full_config_and_secondary_cell_group_are_unsupported() {
    let (mut ue, _g) = connected(true);
    let ies = V::seq(vec![("nonCriticalExtension", V::seq(vec![("fullConfig", V::Enum(0))]))]);
    let pdu = msg::enc_dl_dcch("rrcReconfiguration", Some(0), ies).unwrap();
    let a = ue.on_dl_dcch(0, &pdu, true).unwrap().unwrap();
    assert!(has(&a, |x| *x == UeAction::CellSelection(CellSelectionPurpose::Reestablishment)));
}

#[test]
fn master_key_update_derives_keys_horizontally_or_asks_for_kamf() {
    let (mut ue, mut gnb) = connected(true);
    let mut air = Air::default();
    // same NCC: horizontal derivation from the current K_gNB with the cell's PCI/ARFCN (33.501 A.11)
    let pdu = gnb.reconfigure(&ReconfigRequest { master_key_update: Some((false, 0)), ..Default::default() }).unwrap();
    air.dl_dcch(&pdu);
    let a = ue.on_dl_dcch(0, &pdu, true).unwrap().unwrap();
    let expect = crate::kdf5g::k_gnb_star_horizontal(&k_gnb(), CELL.pci, CELL.arfcn_dl);
    assert!(has(&a, |x| matches!(x, UeAction::SetSecurity { k_gnb, .. } if *k_gnb == expect)));
    assert_eq!(ue.security().unwrap().k_gnb, expect);
    // keySetChangeIndicator: the host derives from K_AMF
    let pdu = gnb.reconfigure(&ReconfigRequest { master_key_update: Some((true, 0)), ..Default::default() }).unwrap();
    let a = ue.on_dl_dcch(1, &pdu, true).unwrap().unwrap();
    assert!(has(&a, |x| *x == UeAction::RekeyFromKamf { next_hop_chaining_count: 0 }));
    // a different NCC needs the NH chain (K_AMF was provided): vertical derivation
    let pdu = gnb.reconfigure(&ReconfigRequest { master_key_update: Some((false, 1)), ..Default::default() }).unwrap();
    air.dl_dcch(&pdu);
    let a = ue.on_dl_dcch(2, &pdu, true).unwrap().unwrap();
    assert!(has(&a, |x| matches!(x, UeAction::SetSecurity { .. })));
    assert_eq!(ue.security().unwrap().ncc, 1);
    air.verify();
}

// --------------------------------------------- 5.3.10 RLF, 5.3.7 re-establishment

fn cell_ok() -> CellInfo {
    CellInfo { pci: CELL.pci, cell_identity: CELL.cell_identity, arfcn_dl: CELL.arfcn_dl, suitable: true }
}

fn rlf_ready() -> (RrcUe, RrcGnb, Air) {
    let (mut ue, mut gnb) = connected(true);
    let mut air = Air::default();
    establish_bearers(&mut ue, &mut gnb, &mut air, 200);
    (ue, gnb, air)
}

#[test]
fn n310_out_of_sync_starts_t310_and_n311_in_sync_stops_it() {
    let (mut ue, _g, _air) = rlf_ready();
    let tc = UeTimerConfig::lab();
    for i in 1..tc.n310 {
        ue.on_out_of_sync(1000 + u64::from(i));
        assert!(!ue.timers().is_running(TimerId::T310), "after {i} of {} indications", tc.n310);
    }
    ue.on_out_of_sync(1100);
    assert!(ue.timers().is_running(TimerId::T310));
    assert_eq!(ue.timers().remaining(TimerId::T310, 1100), Some(u64::from(tc.t310)));
    // recovery: N311 consecutive in-sync indications stop T310 and the connection is kept
    for i in 1..tc.n311 {
        ue.on_in_sync(1200 + u64::from(i));
        assert!(ue.timers().is_running(TimerId::T310));
    }
    ue.on_in_sync(1300);
    assert!(!ue.timers().is_running(TimerId::T310));
    assert_eq!(ue.state(), RrcState::Connected);
    assert!(ue.tick(100_000).is_empty());
}

#[test]
fn out_of_sync_counting_is_consecutive_and_blocked_while_t300_t301_t311_t319_run() {
    let (mut ue, _g, _air) = rlf_ready();
    let tc = UeTimerConfig::lab();
    // an in-sync indication in between resets the N310 count
    for _ in 0..tc.n310 - 1 {
        ue.on_out_of_sync(0);
    }
    ue.on_in_sync(1);
    ue.on_out_of_sync(2);
    assert!(!ue.timers().is_running(TimerId::T310));
    // T311 running blocks T310
    let (mut ue2, _g2, _a) = rlf_ready();
    ue2.start_reestablishment(0, ReestablishmentCause::OtherFailure);
    for _ in 0..tc.n310 + 2 {
        ue2.on_out_of_sync(1);
    }
    assert!(!ue2.timers().is_running(TimerId::T310));
}

#[test]
fn rlf_timers_from_the_cell_group_override_sib1() {
    let (mut ue, mut gnb, _air) = rlf_ready();
    let req = ReconfigRequest { rlf_timers: Some(RlfTimers { t310_ms: 6000, n310: 1, n311: 1, t311_ms: Some(10_000) }), ..Default::default() };
    let pdu = gnb.reconfigure(&req).unwrap();
    ue.on_dl_dcch(0, &pdu, true).unwrap();
    ue.on_out_of_sync(10);
    assert_eq!(ue.timers().remaining(TimerId::T310, 10), Some(6000), "t310 ms6000 (index 8, nine-value enumeration)");
    let a = ue.tick(6010);
    assert!(has(&a, |x| *x == UeAction::CellSelection(CellSelectionPurpose::Reestablishment)));
    assert_eq!(ue.timers().remaining(TimerId::T311, 6010), Some(10_000));
}

#[test]
fn t310_expiry_triggers_reestablishment_which_succeeds_with_matching_keys() {
    let (mut ue, mut gnb, mut air) = rlf_ready();
    let tc = UeTimerConfig::lab();
    for _ in 0..tc.n310 {
        ue.on_out_of_sync(5000);
    }
    assert!(ue.tick(5000 + u64::from(tc.t310) - 1).is_empty());
    let a = ue.tick(5000 + u64::from(tc.t310));
    let t_rlf = 5000 + u64::from(tc.t310);
    assert!(has(&a, |x| matches!(x, UeAction::ResetMac)));
    assert!(has(&a, |x| matches!(x, UeAction::SuspendRbs)));
    assert!(has(&a, |x| *x == UeAction::CellSelection(CellSelectionPurpose::Reestablishment)));
    assert!(ue.timers().is_running(TimerId::T311));
    assert!(!ue.timers().is_running(TimerId::T310));
    assert_eq!(ue.vars.rlf_report.as_ref().unwrap().cause, RlfCause::T310Expiry);
    assert_eq!(ue.state(), RrcState::Connected, "stays RRC_CONNECTED during re-establishment");

    // cell selection finds a suitable cell: RRCReestablishmentRequest, T301
    let a = ue.on_cell_selected(t_rlf + 300, cell_ok()).unwrap();
    assert!(!ue.timers().is_running(TimerId::T311));
    assert!(ue.timers().is_running(TimerId::T301));
    for exp in [UeAction::ReestablishPdcpSrb1, UeAction::ReestablishRlcSrb1, UeAction::SuspendSrb1Security, UeAction::ResumeSrb1] {
        assert!(has(&a, |x| *x == exp), "missing {exp:?}");
    }
    let req = find_send(&a).remove(0);
    air.ul_ccch(&req);
    // the PDU carries C-RNTI, PCI and a shortMAC-I the gNB verifies independently
    let (alt, body) = msg::peek_ul_ccch(&req).unwrap();
    assert_eq!(alt, "rrcReestablishmentRequest");
    assert_eq!(body.path("rrcReestablishmentRequest.ue-Identity.c-RNTI").and_then(|x| x.int()), Some(0x4601));
    assert_eq!(body.path("rrcReestablishmentRequest.ue-Identity.physCellId").and_then(|x| x.int()), Some(321));
    assert_eq!(body.path("rrcReestablishmentRequest.reestablishmentCause").and_then(|x| x.int()), Some(2), "otherFailure");
    let CcchOutcome::Accept { pdu } = gnb.on_reestablishment_request(&req).unwrap() else { panic!("gNB must accept") };
    air.dl_dcch(&pdu);
    let a = ue.on_dl_dcch(t_rlf + 400, &pdu, true).unwrap().unwrap();
    assert!(!ue.timers().is_running(TimerId::T301));
    assert!(has(&a, |x| matches!(x, UeAction::ResumeSrb1Security)));
    // both ends derived the same K_gNB* (horizontal, this cell)
    assert_eq!(ue.security().unwrap().k_gnb, gnb.security().unwrap().k_gnb);
    assert_ne!(ue.security().unwrap().k_gnb, k_gnb(), "a fresh key");
    let sent = find_send(&a);
    air.ul_dcch(&sent[0]);
    assert!(matches!(gnb.on_ul_dcch(&sent[0]).unwrap(), GnbEvent::ReestablishmentComplete { conn_est_fail_info: false, rlf_info: true }));
    // 5.3.7.5 resumes SRB1 only; SRB2 and the DRBs wait for the first RRCReconfiguration (5.3.5.3)
    assert!(!has(&a, |x| matches!(x, UeAction::ResumeRbs)));
    assert_eq!(ue.state(), RrcState::Connected);
    // that RRCReconfiguration: reestablishPDCP (5.3.5.6.5) and reestablishRLC (5.3.5.5.4) for the current DRB
    let drb = ue.config.complete_drbs().remove(0);
    let pdu = gnb.reconfigure(&ReconfigRequest { reestablish_drbs: vec![(drb.drb_id, drb.lcid)], ..Default::default() }).unwrap();
    air.dl_dcch(&pdu);
    let a = ue.on_dl_dcch(t_rlf + 450, &pdu, true).unwrap().unwrap();
    let ip = |p: &dyn Fn(&UeAction) -> bool| a.iter().position(|x| p(x)).unwrap_or_else(|| panic!("{a:?}"));
    let (rlc, pdcp) = (ip(&|x| *x == UeAction::Bearer(BearerChange::RlcReestablish(drb.lcid))), ip(&|x| *x == UeAction::Bearer(BearerChange::DrbPdcpReestablish(drb.drb_id))));
    let (done, resume) = (ip(&|x| matches!(x, UeAction::SendDcch(_))), ip(&|x| matches!(x, UeAction::ResumeRbs)));
    assert!(rlc < pdcp && pdcp < done && done < resume, "RLC, PDCP re-established, complete submitted, then resume: {a:?}");
    assert_eq!(ue.config.complete_drbs(), vec![drb.clone()], "the DRB keeps its configuration (cnAssociation / pdcp-Config absent)");
    let sent = find_send(&a);
    air.ul_dcch(&sent[0]);
    assert!(matches!(gnb.on_ul_dcch(&sent[0]).unwrap(), GnbEvent::ReconfigurationComplete { .. }));
    // a later RRCReconfiguration does not resume anything again
    let pdu = gnb.reconfigure(&ReconfigRequest { rlf_timers: Some(RlfTimers { t310_ms: 1000, n310: 4, n311: 2, t311_ms: None }), ..Default::default() }).unwrap();
    assert!(!has(&ue.on_dl_dcch(t_rlf + 500, &pdu, true).unwrap().unwrap(), |x| matches!(x, UeAction::ResumeRbs)));
    let texts = air.verify();
    text_has(
        &texts,
        &["rrcReestablishmentRequest", "reestablishmentCause: otherFailure", "rrcReestablishment", "nextHopChainingCount: 0", "rrcReestablishmentComplete", "rlf-InfoAvailable-r16", "reestablishPDCP: true", "reestablishRLC: true"],
    );
}

#[test]
fn reestablishment_with_wrong_short_mac_falls_back_to_rrc_setup() {
    let (mut ue, mut gnb, _air) = rlf_ready();
    ue.on_rlc_max_retransmissions(0);
    // a UE with different keys than the gNB's stored context
    let mut other = new_ue();
    other.connection_request(0).unwrap();
    other.on_rrc_setup(1);
    other.set_cell_context(ctx());
    other.set_as_security([0x55; 32], 2, 2, None);
    other.config = ue.config.clone();
    other.start_reestablishment(2, ReestablishmentCause::OtherFailure);
    let req = find_send(&other.on_cell_selected(3, cell_ok()).unwrap()).remove(0);
    assert_eq!(gnb.on_reestablishment_request(&req).unwrap(), CcchOutcome::FallbackToSetup);
    // the UE then receives RRCSetup instead (5.3.7.8): old context released, new connection
    let a = other.on_rrc_setup(10);
    assert!(has(&a, |x| matches!(x, UeAction::ReleaseAllBearers)));
    assert!(!other.timers().is_running(TimerId::T301));
    assert_eq!(other.state(), RrcState::Connected);
    assert!(!other.as_security_active(), "security restarts with the new connection");
    assert_eq!(other.config, RadioConfig::after_setup());
}

#[test]
fn t301_expiry_goes_to_idle() {
    let (mut ue, _g, _air) = rlf_ready();
    ue.on_random_access_problem(0);
    ue.on_cell_selected(10, cell_ok()).unwrap();
    let t301 = u64::from(UeTimerConfig::lab().t301);
    assert!(ue.tick(10 + t301 - 1).is_empty());
    let a = ue.tick(10 + t301);
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ConnectionReleased(ReleaseCause::RrcConnectionFailure))));
    assert!(has(&a, |x| matches!(x, UeAction::ReleaseAllBearers)));
}

#[test]
fn t311_expiry_goes_to_idle_and_marks_no_suitable_cell() {
    let (mut ue, _g, _air) = rlf_ready();
    ue.on_rlc_max_retransmissions(100);
    let t311 = u64::from(UeTimerConfig::lab().t311);
    assert!(ue.on_cell_selected(200, CellInfo { suitable: false, ..cell_ok() }).unwrap().is_empty(), "an unsuitable cell does not stop T311");
    assert!(ue.timers().is_running(TimerId::T311));
    assert!(ue.tick(100 + t311 - 1).is_empty());
    let a = ue.tick(100 + t311);
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ConnectionReleased(ReleaseCause::RrcConnectionFailure))));
    assert!(ue.vars.rlf_report.as_ref().unwrap().no_suitable_cell_found);
}

#[test]
fn rlf_without_as_security_or_without_srb2_and_drb_goes_to_idle() {
    // AS security not activated: release cause other
    let (mut ue, _g) = connected(false);
    let a = ue.on_rlc_max_retransmissions(0);
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ConnectionReleased(ReleaseCause::Other))));
    // security active but SRB2 / DRB missing: RRC connection failure
    let (mut ue, _g) = connected(true);
    let a = ue.on_random_access_problem(0);
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ConnectionReleased(ReleaseCause::RrcConnectionFailure))));
    assert_eq!(ue.state(), RrcState::Idle);
}

#[test]
fn reestablishment_integrity_failure_of_the_response_goes_to_idle() {
    let (mut ue, mut gnb, _air) = rlf_ready();
    ue.on_rlc_max_retransmissions(0);
    let req = find_send(&ue.on_cell_selected(10, cell_ok()).unwrap()).remove(0);
    let CcchOutcome::Accept { pdu } = gnb.on_reestablishment_request(&req).unwrap() else { panic!() };
    let a = ue.on_dl_dcch(20, &pdu, false).unwrap().unwrap();
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ConnectionReleased(ReleaseCause::RrcConnectionFailure))));
}

#[test]
fn integrity_failure_on_srb_triggers_reestablishment_but_not_during_it() {
    let (mut ue, _g, _air) = rlf_ready();
    let a = ue.on_integrity_failure(0);
    assert!(has(&a, |x| *x == UeAction::CellSelection(CellSelectionPurpose::Reestablishment)));
    // a second failure indication while the procedure runs is ignored
    assert!(ue.on_integrity_failure(1).is_empty());
}

#[test]
fn reestablishment_with_nonmatching_ncc_uses_vertical_derivation_when_k_amf_is_known() {
    let (mut ue, mut gnb, _air) = rlf_ready();
    ue.on_rlc_max_retransmissions(0);
    let req = find_send(&ue.on_cell_selected(10, cell_ok()).unwrap()).remove(0);
    let CcchOutcome::Accept { .. } = gnb.on_reestablishment_request(&req).unwrap() else { panic!() };
    // hand-built RRCReestablishment with NCC 1 (the gNB used NCC 0): UE derives from NH(1)
    let pdu = msg::enc_dl_dcch("rrcReestablishment", Some(0), V::seq(vec![("nextHopChainingCount", V::Int(1))])).unwrap();
    let a = ue.on_dl_dcch(20, &pdu, true).unwrap().unwrap();
    let mut chain = crate::kdf5g::NhChain::new([9; 32], k_gnb());
    let (ncc, nh) = chain.next_hop();
    assert_eq!(ncc, 1);
    let expect = crate::kdf5g::k_gnb_star_vertical(&nh, CELL.pci, CELL.arfcn_dl);
    assert!(has(&a, |x| matches!(x, UeAction::SetSecurity { k_gnb, .. } if *k_gnb == expect)));
}

// ----------------------------------------------------- 5.3.8 RRCRelease

#[allow(dead_code)]
fn release_ies(pdu: &[u8]) -> V {
    let (_, body) = msg::peek_dl_dcch(pdu).unwrap();
    msg::crit_ies(&body, "rrcRelease").unwrap().clone()
}

#[test]
fn release_to_idle_acts_after_60_ms_or_on_acknowledgement() {
    let mut air = Air::default();
    let (mut ue, mut gnb, _a) = rlf_ready();
    let pdu = gnb.release(&ReleaseRequest::Idle { wait_time_s: None }).unwrap();
    air.dl_dcch(&pdu);
    assert!(ue.on_dl_dcch(1000, &pdu, true).unwrap().unwrap().is_empty(), "nothing happens at reception");
    assert_eq!(ue.state(), RrcState::Connected);
    assert!(ue.tick(1059).is_empty());
    let a = ue.tick(1060);
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ConnectionReleased(ReleaseCause::Other))));
    assert!(has(&a, |x| *x == UeAction::CellSelection(CellSelectionPurpose::Idle)));
    assert!(has(&a, |x| matches!(x, UeAction::ReleaseAllBearers)));
    assert!(ue.timers().clone().expire(1_000_000).is_empty(), "all timers stopped");
    // acknowledgement earlier than 60 ms
    let (mut ue, mut gnb, _a) = rlf_ready();
    let pdu = gnb.release(&ReleaseRequest::Idle { wait_time_s: None }).unwrap();
    ue.on_dl_dcch(2000, &pdu, true).unwrap();
    let a = ue.on_release_acknowledged(2010);
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(!a.is_empty());
    assert!(ue.tick(2060).is_empty(), "only once");
    assert_eq!(gnb.state, RrcState::Idle);
    air.verify();
}

#[test]
fn release_with_wait_time_starts_t302() {
    let (mut ue, mut gnb, _a) = rlf_ready();
    let pdu = gnb.release(&ReleaseRequest::Idle { wait_time_s: Some(5) }).unwrap();
    ue.on_dl_dcch(0, &pdu, true).unwrap();
    let a = ue.tick(60);
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::AccessBarringApplicable { wait_time_s: Some(5) })));
    assert_eq!(ue.timers().remaining(TimerId::T302, 60), Some(5000));
    assert_eq!(ue.connection_request(100), Err(RrcProcError::Barred));
    assert_eq!(ue.tick(5060), vec![UeAction::Indicate(UpperIndication::BarringAlleviated)]);
}

#[test]
fn release_with_redirect_priorities_and_deprioritisation() {
    let mut air = Air::default();
    let (mut ue, _gnb, _a) = rlf_ready();
    // hand-built: redirect to NR carrier, t320 min10, deprioritisation of NR for min15
    let ies = V::seq(vec![
        ("redirectedCarrierInfo", V::choice("nr", V::seq(vec![("carrierFreq", V::Int(632628)), ("ssbSubcarrierSpacing", V::Enum(1))]))),
        ("cellReselectionPriorities", V::seq(vec![("freqPriorityListNR", V::List(vec![V::seq(vec![("carrierFreq", V::Int(632628)), ("cellReselectionPriority", V::Int(5))])])), ("t320", V::Enum(1))])),
        ("deprioritisationReq", V::seq(vec![("deprioritisationType", V::Enum(1)), ("deprioritisationTimer", V::Enum(2))])),
    ]);
    let pdu = msg::enc_dl_dcch("rrcRelease", Some(1), ies).unwrap();
    air.dl_dcch(&pdu);
    ue.on_dl_dcch(0, &pdu, true).unwrap();
    let a = ue.tick(60);
    assert!(has(&a, |x| *x == UeAction::CellSelection(CellSelectionPurpose::Redirect(Redirect::Nr { arfcn: 632628, ssb_scs_index: 1 }))));
    assert!(ue.vars.stored_reselection_priorities.is_some());
    assert_eq!(ue.timers().remaining(TimerId::T320, 60), Some(10 * 60_000));
    assert_eq!(ue.timers().remaining(TimerId::T325, 60), Some(15 * 60_000));
    assert_eq!(ue.vars.deprioritisation, Some((1, 2)));
    // T320 expiry discards the stored priorities (5.3.8.4); T325 clears the deprioritisation
    ue.tick(60 + 10 * 60_000);
    assert!(ue.vars.stored_reselection_priorities.is_none());
    assert!(ue.vars.deprioritisation.is_some());
    ue.tick(60 + 15 * 60_000);
    assert!(ue.vars.deprioritisation.is_none());
    let texts = air.verify();
    text_has(&texts, &["carrierFreq: 632628", "t320: min10", "deprioritisationType: nr", "deprioritisationTimer: min15"]);
}

#[test]
fn release_with_eutra_redirect() {
    let (mut ue, mut gnb, _a) = rlf_ready();
    let pdu = gnb.release(&ReleaseRequest::Redirect(Redirect::Eutra { earfcn: 6300, cn_type_5gc: Some(true) })).unwrap();
    ue.on_dl_dcch(0, &pdu, true).unwrap();
    let a = ue.tick(60);
    assert!(has(&a, |x| *x == UeAction::CellSelection(CellSelectionPurpose::Redirect(Redirect::Eutra { earfcn: 6300, cn_type_5gc: Some(true) }))));
}

#[test]
fn release_before_as_security_ignores_everything_but_wait_time() {
    let (mut ue, _g) = connected(false);
    let ies = V::seq(vec![
        ("redirectedCarrierInfo", V::choice("nr", V::seq(vec![("carrierFreq", V::Int(1)), ("ssbSubcarrierSpacing", V::Enum(0))]))),
        ("suspendConfig", V::seq(vec![("fullI-RNTI", V::Bits(vec![1, 2, 3, 4, 5], 40)), ("shortI-RNTI", V::Bits(vec![1, 2, 3], 24)), ("ran-PagingCycle", V::Enum(0)), ("nextHopChainingCount", V::Int(0))])),
        ("nonCriticalExtension", V::seq(vec![("waitTime", V::Int(2))])),
    ]);
    let pdu = msg::enc_dl_dcch("rrcRelease", Some(0), ies).unwrap();
    ue.on_dl_dcch(0, &pdu, true).unwrap();
    let a = ue.tick(60);
    assert_eq!(ue.state(), RrcState::Idle, "no suspend without security");
    assert!(has(&a, |x| *x == UeAction::CellSelection(CellSelectionPurpose::Idle)), "no redirect");
    assert_eq!(ue.timers().remaining(TimerId::T302, 60), Some(2000));
}

// --------------------------------------- 5.3.8.3 suspend, 5.3.13 resume

fn suspended() -> (RrcUe, RrcGnb, Air) {
    let (mut ue, mut gnb, mut air) = rlf_ready();
    let pdu = gnb.release(&ReleaseRequest::Suspend { full_i_rnti: [0x12, 0x34, 0x56, 0x78, 0x9a], ran_paging_cycle: 1, t380_index: Some(0), wait_time_s: None }).unwrap();
    air.dl_dcch(&pdu);
    ue.on_dl_dcch(10_000, &pdu, true).unwrap();
    let a = ue.tick(10_060);
    assert_eq!(ue.state(), RrcState::Inactive);
    assert!(has(&a, |x| matches!(x, UeAction::SuspendRbs)));
    assert!(has(&a, |x| matches!(x, UeAction::ResetMac)));
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ConnectionSuspended)));
    assert!(has(&a, |x| *x == UeAction::CellSelection(CellSelectionPurpose::Inactive)));
    (ue, gnb, air)
}

#[test]
fn suspend_stores_the_inactive_context_and_starts_t380() {
    let (ue, gnb, air) = suspended();
    let c = ue.inactive_context().unwrap();
    assert_eq!(c.full_i_rnti, vec![0x12, 0x34, 0x56, 0x78, 0x9a]);
    assert_eq!(c.short_i_rnti, vec![0x12 ^ 0x78, 0x34 ^ 0x9a, 0x56]);
    assert_eq!(c.ran_paging_cycle, 1);
    assert_eq!(c.next_hop_chaining_count, 0);
    assert!(c.config.srb2_and_drb());
    assert_eq!(ue.timers().remaining(TimerId::T380, 10_060), Some(5 * 60_000), "t380 min5");
    assert_eq!(gnb.state, RrcState::Inactive);
    let texts = air.verify();
    text_has(&texts, &["fullI-RNTI: 123456789a", "ran-PagingCycle: rf64", "t380: min5"]);
}

#[test]
fn resume_with_short_and_full_identity_restores_bearers_and_keys() {
    for full in [false, true] {
        let (mut ue, mut gnb, mut air) = suspended();
        let a = ue.request_resume(20_000, 4, full, cell_ok()).unwrap(); // mo-Data
        assert!(ue.timers().is_running(TimerId::T319));
        assert_eq!(ue.state(), RrcState::Inactive, "INACTIVE until RRCResume");
        assert!(has(&a, |x| matches!(x, UeAction::SetSecurity { .. })));
        let (identity, mac, req_pdu) = if full {
            let pdu = a.iter().find_map(|x| if let UeAction::SendCcch1(b) = x { Some(b.clone()) } else { None }).expect("CCCH1");
            air.ul_ccch1(&pdu);
            let (alt, body) = msg::peek_ul_ccch1(&pdu).unwrap();
            assert_eq!(alt, "rrcResumeRequest1");
            let r = body.get("rrcResumeRequest1").unwrap().clone();
            (r.get("resumeIdentity").unwrap().octets().unwrap().to_vec(), r.get("resumeMAC-I").unwrap().octets().unwrap().to_vec(), pdu)
        } else {
            let pdu = a.iter().find_map(|x| if let UeAction::SendCcch(b) = x { Some(b.clone()) } else { None }).expect("CCCH");
            air.ul_ccch(&pdu);
            let (alt, body) = msg::peek_ul_ccch(&pdu).unwrap();
            assert_eq!(alt, "rrcResumeRequest");
            let r = body.get("rrcResumeRequest").unwrap().clone();
            (r.get("resumeIdentity").unwrap().octets().unwrap().to_vec(), r.get("resumeMAC-I").unwrap().octets().unwrap().to_vec(), pdu)
        };
        let _ = req_pdu;
        assert_eq!(identity.len(), if full { 5 } else { 3 });
        let CcchOutcome::Accept { pdu } = gnb.on_resume_request(&identity, &mac, (ctx().c_rnti, CELL.pci)).unwrap() else { panic!("accept") };
        air.dl_dcch(&pdu);
        let a = ue.on_dl_dcch(20_050, &pdu, true).unwrap().unwrap();
        assert_eq!(ue.state(), RrcState::Connected);
        assert!(!ue.timers().is_running(TimerId::T319));
        assert!(!ue.timers().is_running(TimerId::T380));
        assert!(ue.inactive_context().is_none());
        assert!(has(&a, |x| matches!(x, UeAction::ResumeRbs)));
        assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ConnectionResumed)));
        assert!(ue.config.srb2_and_drb(), "bearers restored from the stored context");
        assert_eq!(ue.security().unwrap().k_gnb, gnb.security().unwrap().k_gnb);
        let sent = find_send(&a);
        air.ul_dcch(&sent[0]);
        assert_eq!(gnb.on_ul_dcch(&sent[0]).unwrap(), GnbEvent::ResumeComplete);
        assert_eq!(gnb.state, RrcState::Connected);
        let texts = air.verify();
        text_has(&texts, &["rrcResume", "resumeCause: mo-Data", "rrcResumeComplete"]);
    }
}

#[test]
fn resume_request_with_unknown_identity_or_bad_mac_falls_back_to_setup() {
    let (mut ue, mut gnb, _air) = suspended();
    let a = ue.request_resume(0, 4, false, cell_ok()).unwrap();
    let pdu = a.iter().find_map(|x| if let UeAction::SendCcch(b) = x { Some(b.clone()) } else { None }).unwrap();
    let (_, body) = msg::peek_ul_ccch(&pdu).unwrap();
    let r = body.get("rrcResumeRequest").unwrap();
    let mac = r.get("resumeMAC-I").unwrap().octets().unwrap().to_vec();
    let id = r.get("resumeIdentity").unwrap().octets().unwrap().to_vec();
    assert_eq!(gnb.on_resume_request(&[0, 0, 1], &mac, (ctx().c_rnti, CELL.pci)).unwrap(), CcchOutcome::FallbackToSetup);
    assert_eq!(gnb.on_resume_request(&id, &[mac[0] ^ 1, mac[1]], (ctx().c_rnti, CELL.pci)).unwrap(), CcchOutcome::FallbackToSetup);
    // UE: RRCSetup in response to the resume request (5.3.13.7 -> 5.3.3.4)
    let a = ue.on_rrc_setup(100);
    assert_eq!(ue.state(), RrcState::Connected);
    assert!(ue.inactive_context().is_none(), "inactive context discarded");
    assert!(!ue.timers().is_running(TimerId::T319));
    assert!(has(&a, |x| matches!(x, UeAction::ReleaseAllBearers)));
}

#[test]
fn t319_expiry_is_a_resume_failure_to_idle() {
    let (mut ue, _g, _air) = suspended();
    ue.request_resume(20_000, 4, false, cell_ok()).unwrap();
    let t319 = u64::from(UeTimerConfig::lab().t319);
    assert!(ue.tick(20_000 + t319 - 1).is_empty());
    let a = ue.tick(20_000 + t319);
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ResumeFailure)));
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ConnectionReleased(ReleaseCause::RrcResumeFailure))));
    let rep = ue.vars.conn_est_fail_report.as_ref().unwrap();
    assert!(rep.resume_failure);
    assert_eq!(rep.number_of_conn_fail, 1);
    assert!(ue.inactive_context().is_none());
}

#[test]
fn rrc_reject_to_a_resume_request_keeps_inactive_and_discards_derived_keys() {
    let (mut ue, _g, _air) = suspended();
    let stored = ue.inactive_context().unwrap().sec.k_gnb;
    ue.request_resume(20_000, 4, false, cell_ok()).unwrap();
    let a = ue.on_rrc_reject(20_100, Some(4));
    assert_eq!(ue.state(), RrcState::Inactive);
    assert!(has(&a, |x| *x == UeAction::Indicate(UpperIndication::ResumeFailure)));
    assert!(!ue.timers().is_running(TimerId::T319));
    assert_eq!(ue.timers().remaining(TimerId::T302, 20_100), Some(4000));
    assert_eq!(ue.inactive_context().unwrap().sec.k_gnb, stored, "stored context untouched");
    assert_eq!(ue.request_resume(20_200, 4, false, cell_ok()).err(), Some(RrcProcError::Barred));
    // emergency (cause 0) is not barred
    assert!(ue.request_resume(20_300, 0, false, cell_ok()).is_ok());
}

#[test]
fn rrc_release_in_answer_to_resume_returns_to_inactive_with_the_new_context() {
    let (mut ue, mut gnb, _air) = suspended();
    ue.request_resume(20_000, 4, false, cell_ok()).unwrap();
    let pdu = gnb.release(&ReleaseRequest::Suspend { full_i_rnti: [1, 2, 3, 4, 5], ran_paging_cycle: 0, t380_index: None, wait_time_s: None }).unwrap();
    ue.on_dl_dcch(20_100, &pdu, true).unwrap();
    ue.tick(20_160);
    assert_eq!(ue.state(), RrcState::Inactive);
    assert!(!ue.timers().is_running(TimerId::T319), "T319 stopped by RRCRelease");
    assert_eq!(ue.inactive_context().unwrap().full_i_rnti, vec![1, 2, 3, 4, 5]);
}

#[test]
fn t380_expiry_requests_an_rna_update() {
    let (mut ue, _g, _air) = suspended();
    assert!(ue.tick(10_060 + 5 * 60_000 - 1).is_empty());
    let a = ue.tick(10_060 + 5 * 60_000);
    assert_eq!(a, vec![UeAction::RnaUpdateDue]);
    assert!(ue.vars.pending_rna_update);
    // resume cause rna-Update (index 8)
    assert!(ue.request_resume(400_000, 8, false, cell_ok()).is_ok());
}

#[test]
fn resume_outside_inactive_or_without_context_is_refused() {
    let (mut ue, _g) = connected(true);
    assert!(ue.request_resume(0, 4, false, cell_ok()).is_err());
    let mut idle = new_ue();
    assert!(idle.request_resume(0, 4, false, cell_ok()).is_err());
}

#[test]
fn rrc_resume_with_bearer_delta_is_applied_on_the_stored_configuration() {
    let (mut ue, mut gnb, _air) = suspended();
    ue.request_resume(20_000, 4, false, cell_ok()).unwrap();
    // RRCResume that releases DRB 1 (radioBearerConfig delta)
    let _ = &mut gnb;
    let ies = V::seq(vec![("radioBearerConfig", V::seq(vec![("drb-ToReleaseList", V::List(vec![V::Int(1)]))]))]);
    let pdu = msg::enc_dl_dcch("rrcResume", Some(2), ies).unwrap();
    let a = ue.on_dl_dcch(20_050, &pdu, true).unwrap().unwrap();
    assert!(has(&a, |x| *x == UeAction::Bearer(BearerChange::DrbReleased(1))));
    assert!(ue.config.complete_drbs().is_empty());
    let sent = find_send(&a);
    let (alt, body) = msg::peek_ul_dcch(&sent[0]).unwrap();
    assert_eq!((alt, msg::tx_id(&body)), ("rrcResumeComplete", 2));
}

// ----------------------------------------------- 5.6.1 capability, 5.3.6

#[test]
fn ue_capability_transfer_filters_bands_and_carries_mandatory_fields() {
    let mut air = Air::default();
    let (mut ue, mut gnb, _a) = rlf_ready();
    let pdu = gnb.capability_enquiry(&[48, 77]).unwrap();
    air.dl_dcch(&pdu);
    let a = ue.on_dl_dcch(0, &pdu, true).unwrap().unwrap();
    let info = find_send(&a).remove(0);
    air.ul_dcch(&info);
    let GnbEvent::CapabilityInformation(c) = gnb.on_ul_dcch(&info).unwrap() else { panic!() };
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].bands_nr, vec![48], "n77 is not supported and not reported");
    assert_eq!(c[0].access_stratum_release, 4);
    assert!(c[0].um_with_long_sn && c[0].inactive_state && !c[0].am_with_short_sn);
    assert_eq!(c[0].rohc_profiles, [false; 10]);
    let texts = air.verify();
    text_has(&texts, &["ueCapabilityEnquiry", "UE-NR-Capability", "bandNR: 48", "um-WithLongSN: supported", "inactiveState: supported", "appliedFreqBandListFilter", "rat-Type: nr"]);
    // a filter that excludes every supported band yields no NR container
    let pdu = gnb.capability_enquiry(&[77]).unwrap();
    let a = ue.on_dl_dcch(0, &pdu, true).unwrap().unwrap();
    let GnbEvent::CapabilityInformation(c) = gnb.on_ul_dcch(&find_send(&a)[0]).unwrap() else { panic!() };
    assert!(c.is_empty());
    // eutra and eutra-nr requests are not answered by this UE
    let ies = V::seq(vec![("ue-CapabilityRAT-RequestList", V::List(vec![V::seq(vec![("rat-Type", V::Enum(2))]), V::seq(vec![("rat-Type", V::Enum(1))])]))]);
    let pdu = msg::enc_dl_dcch("ueCapabilityEnquiry", Some(1), ies).unwrap();
    let a = ue.on_dl_dcch(0, &pdu, true).unwrap().unwrap();
    let GnbEvent::CapabilityInformation(c) = gnb.on_ul_dcch(&find_send(&a)[0]).unwrap() else { panic!() };
    assert!(c.is_empty());
}

#[test]
fn counter_check_reports_only_mismatching_or_unlisted_drbs() {
    let mut air = Air::default();
    let (mut ue, mut gnb, _a) = rlf_ready();
    ue.set_drb_count(1, 5000, 9000);
    // equal MSBs: no DRB reported
    let pdu = gnb.counter_check(&[(1, 5000, 9000)]).unwrap();
    air.dl_dcch(&pdu);
    let a = ue.on_dl_dcch(0, &pdu, true).unwrap().unwrap();
    air.ul_dcch(&find_send(&a)[0]);
    assert_eq!(gnb.on_ul_dcch(&find_send(&a)[0]).unwrap(), GnbEvent::CounterCheckResponse(vec![]));
    // the gNB thinks the UL COUNT is far away: the DRB is reported with real counts
    let pdu = gnb.counter_check(&[(1, 5000 + (1 << 7), 9000)]).unwrap();
    let a = ue.on_dl_dcch(0, &pdu, true).unwrap().unwrap();
    air.ul_dcch(&find_send(&a)[0]);
    assert_eq!(gnb.on_ul_dcch(&find_send(&a)[0]).unwrap(), GnbEvent::CounterCheckResponse(vec![(1, 5000, 9000)]));
    // a DRB the message does not list is reported too
    let pdu = gnb.counter_check(&[(2, 0, 0)]).unwrap();
    let a = ue.on_dl_dcch(0, &pdu, true).unwrap().unwrap();
    assert_eq!(gnb.on_ul_dcch(&find_send(&a)[0]).unwrap(), GnbEvent::CounterCheckResponse(vec![(1, 5000, 9000)]));
    let texts = air.verify();
    text_has(&texts, &["counterCheck", "countMSB-Uplink", "counterCheckResponse", "count-Uplink: 5000"]);
}

#[test]
fn failure_information_and_measurement_report_reach_the_gnb() {
    let mut air = Air::default();
    let (ue, mut gnb, _a) = rlf_ready();
    let pdu = ue.failure_information_rlc(0, 4).unwrap();
    air.ul_dcch(&pdu);
    assert_eq!(gnb.on_ul_dcch(&pdu).unwrap(), GnbEvent::FailureInformation { cell_group_id: 0, lcid: 4 });
    let q = V::seq(vec![("rsrp", V::Int(80)), ("sinr", V::Int(60))]);
    let cell = V::seq(vec![("physCellId", V::Int(7)), ("measResult", V::seq(vec![("cellResults", V::seq(vec![("resultsSSB-Cell", q)]))]))]);
    let mr = V::seq(vec![("measId", V::Int(1)), ("measResultServingMOList", V::List(vec![V::seq(vec![("servCellId", V::Int(0)), ("measResultServingCell", cell)])]))]);
    let pdu = msg::enc_ul_dcch("measurementReport", None, V::seq(vec![("measResults", mr)])).unwrap();
    air.ul_dcch(&pdu);
    assert!(matches!(gnb.on_ul_dcch(&pdu).unwrap(), GnbEvent::MeasurementReport(_)));
    let texts = air.verify();
    text_has(&texts, &["failureInformation", "failureType: rlc-failure", "measurementReport", "measId: 1"]);
}

// ----------------------------------------------------- malformed input

#[test]
fn malformed_pdus_are_errors_and_never_change_state() {
    let (mut ue, mut gnb, _a) = rlf_ready();
    let good = gnb.reconfigure(&ReconfigRequest { rlf_timers: Some(RlfTimers { t310_ms: 500, n310: 1, n311: 1, t311_ms: None }), ..Default::default() }).unwrap();
    for cut in 0..good.len().saturating_sub(1) {
        // truncated PDUs: error or a (possibly different) decode, never a panic
        let _ = ue.on_dl_dcch(0, &good[..cut], true);
    }
    assert_eq!(ue.state(), RrcState::Connected);
    assert!(ue.on_dl_dcch(0, &[], true).is_err());
    assert!(gnb.on_ul_dcch(&[]).is_err());
    let _ = gnb.on_ul_dcch(&[0xff, 0xff, 0xff]);
    // messageClassExtension / unknown critical extension
    let mut rnd = 0x1234_5678u32;
    for _ in 0..500 {
        let n = (rnd % 24) as usize + 1;
        let b: Vec<u8> = (0..n).map(|_| { rnd ^= rnd << 13; rnd ^= rnd >> 17; rnd ^= rnd << 5; rnd as u8 }).collect();
        let _ = ue.on_dl_dcch(0, &b, true);
        let _ = ue.on_dl_ccch(0, &b);
        let _ = gnb.on_ul_dcch(&b);
        let _ = gnb.on_reestablishment_request(&b);
    }
}

#[test]
fn dl_messages_handled_elsewhere_are_passed_through() {
    let (mut ue, _g) = connected(true);
    let pdu = msg::enc_dl_dcch("dlInformationTransfer", Some(0), V::seq(vec![("dedicatedNAS-Message", V::Octets(vec![0x7e, 0, 0x5b, 1]))])).unwrap();
    assert_eq!(ue.on_dl_dcch(0, &pdu, true).unwrap(), None);
}

#[test]
fn bearer_profile_rejects_each_unsupported_feature() {
    let mut air = Air::default();
    for (name, mutate) in [
        ("pdcp 12-bit", 0u8),
        ("rohc", 1),
        ("sdap header", 2),
    ] {
        let (mut ue, _g) = connected(true);
        let mut drb_v = V::seq(vec![]);
        let sn = if mutate == 0 { 0 } else { 1 };
        let hc = if mutate == 1 { V::choice("rohc", V::seq(vec![("profiles", V::seq(vec![("profile0x0001", V::Bool(true)), ("profile0x0002", V::Bool(false)), ("profile0x0003", V::Bool(false)), ("profile0x0004", V::Bool(false)), ("profile0x0006", V::Bool(false)), ("profile0x0101", V::Bool(false)), ("profile0x0102", V::Bool(false)), ("profile0x0103", V::Bool(false)), ("profile0x0104", V::Bool(false))]))])) } else { V::choice("notUsed", V::Null) };
        let hdr = if mutate == 2 { 0 } else { 1 };
        if let V::Seq(f) = &mut drb_v {
            f.push(("cnAssociation", V::choice("sdap-Config", V::seq(vec![("pdu-Session", V::Int(1)), ("sdap-HeaderDL", V::Enum(hdr)), ("sdap-HeaderUL", V::Enum(hdr)), ("defaultDRB", V::Bool(true))]))));
            f.push(("drb-Identity", V::Int(1)));
            f.push(("pdcp-Config", V::seq(vec![("drb", V::seq(vec![("pdcp-SN-SizeUL", V::Enum(sn)), ("pdcp-SN-SizeDL", V::Enum(sn)), ("headerCompression", hc)]))])));
        }
        let rlc = V::seq(vec![("logicalChannelIdentity", V::Int(4)), ("servedRadioBearer", V::choice("drb-Identity", V::Int(1))),
            ("rlc-Config", V::choice("um-Bi-Directional", V::seq(vec![("ul-UM-RLC", V::seq(vec![("sn-FieldLength", V::Enum(1))])), ("dl-UM-RLC", V::seq(vec![("sn-FieldLength", V::Enum(1)), ("t-Reassembly", V::Enum(10))]))])))]);
        let ies = V::seq(vec![
            ("radioBearerConfig", V::seq(vec![("drb-ToAddModList", V::List(vec![drb_v]))])),
            ("nonCriticalExtension", V::seq(vec![("masterCellGroup", V::seq(vec![("cellGroupId", V::Int(0)), ("rlc-BearerToAddModList", V::List(vec![rlc]))]))])),
        ]);
        let pdu = msg::enc_dl_dcch("rrcReconfiguration", Some(0), ies).unwrap();
        air.dl_dcch(&pdu);
        let a = ue.on_dl_dcch(0, &pdu, true).unwrap().unwrap();
        assert!(!has(&a, |x| matches!(x, UeAction::SendDcch(_))), "{name}: must not complete");
        assert!(ue.config.complete_drbs().is_empty(), "{name}");
    }
    air.verify();
}

#[test]
#[ignore]
fn show_reconfig() {
    let (_ue, mut gnb) = connected(true);
    let req = ReconfigRequest { add_srb2: true, add_drbs: vec![drb()], nas: vec![crate::rrc::oracle::VALID_NAS.to_vec()], ..Default::default() };
    let pdu = gnb.reconfigure(&req).unwrap();
    match dissect("nr-rrc.dl.dcch", &[pdu]) {
        Ok(t) => println!("{}", t[0]),
        Err(e) => println!("{e}"),
    }
}

// ------------------------------------------------- 5.3.5.5.2 / 5.3.5.8.3 (T304)

fn ho_sync(t304_ms: u32) -> ReconfigWithSync {
    ReconfigWithSync { target_pci: 322, target_arfcn_dl: CELL.arfcn_dl, new_c_rnti: 0x4602, t304_ms, ncc: Some(0), cfra: Some((0, 52)) }
}

#[test]
fn reconfiguration_with_sync_starts_t304_and_random_access_success_stops_it() {
    let (mut ue, _gnb, mut air) = rlf_ready();
    let a = ue.on_reconfiguration_with_sync(1000, 1, &ho_sync(100)).unwrap();
    assert!(has(&a, |x| matches!(x, UeAction::ResetMac)));
    assert!(has(&a, |x| *x == UeAction::ExecuteReconfigurationWithSync { target_pci: 322, new_c_rnti: 0x4602, cfra: Some((0, 52)) }));
    // masterKeyUpdate with the same NCC: horizontal K_gNB* for the target PCI (TS 33.501 6.9.2.3.2, A.11)
    let k = crate::kdf5g::k_gnb_star_horizontal(&k_gnb(), 322, CELL.arfcn_dl);
    assert!(has(&a, |x| *x == UeAction::SetSecurity { k_gnb: k, ciphering: 2, integrity: 2 }));
    assert_eq!(ue.security().unwrap().k_gnb, k);
    assert_eq!((ue.ctx.pci, ue.ctx.c_rnti), (322, 0x4602));
    // T304 runs with exactly the signalled value
    assert_eq!(ue.timers().remaining(TimerId::T304, 1000), Some(100));
    let done = find_send(&a);
    assert_eq!(done.len(), 1);
    air.ul_dcch(&done[0]);
    // a random access problem while T304 runs is not a radio link failure (5.3.10.3)
    assert!(ue.on_random_access_problem(1050).is_empty());
    assert!(ue.vars.rlf_report.is_none());
    assert!(ue.on_random_access_success(1060));
    assert!(!ue.timers().is_running(TimerId::T304));
    assert!(ue.tick(1100).is_empty(), "T304 was stopped: no expiry");
    assert!(!ue.on_random_access_success(1200), "nothing to stop any more");
    let texts = air.verify();
    text_has(&texts, &["rrcReconfigurationComplete"]);
}

#[test]
fn t304_expiry_reverts_to_the_source_and_reestablishes_with_cause_handover_failure() {
    let (mut ue, mut gnb, mut air) = rlf_ready();
    // t304 = ms50, the shortest value of the enumeration (distinct from the lab default of the N2 path)
    ue.on_reconfiguration_with_sync(5000, 2, &ho_sync(50)).unwrap();
    assert!(ue.on_random_access_problem(5030).is_empty(), "MAC gave up first: not an RLF while T304 runs");
    assert!(ue.tick(5049).is_empty());
    let a = ue.tick(5050);
    assert!(has(&a, |x| *x == UeAction::RevertToSourceConfig { pci: 321, c_rnti: 0x4601 }));
    assert!(has(&a, |x| *x == UeAction::SetSecurity { k_gnb: k_gnb(), ciphering: 2, integrity: 2 }), "source keys back");
    assert!(has(&a, |x| *x == UeAction::CellSelection(CellSelectionPurpose::Reestablishment)));
    assert!(ue.timers().is_running(TimerId::T311) && !ue.timers().is_running(TimerId::T304));
    let r = ue.vars.rlf_report.clone().unwrap();
    assert_eq!((r.cause, r.pci), (RlfCause::HandoverFailure, 322));
    assert_eq!((ue.ctx.pci, ue.ctx.c_rnti), (321, 0x4601));
    // re-establishment towards the source cell: c-RNTI/PCI of the source, cause handoverFailure (5.3.7.4)
    let a = ue.on_cell_selected(5100, cell_ok()).unwrap();
    let req = find_send(&a).remove(0);
    air.ul_ccch(&req);
    let (_, body) = msg::peek_ul_ccch(&req).unwrap();
    assert_eq!(body.path("rrcReestablishmentRequest.reestablishmentCause").and_then(|x| x.int()), Some(1), "handoverFailure");
    assert_eq!(body.path("rrcReestablishmentRequest.ue-Identity.c-RNTI").and_then(|x| x.int()), Some(0x4601));
    let CcchOutcome::Accept { pdu } = gnb.on_reestablishment_request(&req).unwrap() else { panic!("source gNB verifies the shortMAC-I made with the source keys") };
    air.dl_dcch(&pdu);
    let a = ue.on_dl_dcch(5200, &pdu, true).unwrap().unwrap();
    assert_eq!(ue.security().unwrap().k_gnb, gnb.security().unwrap().k_gnb);
    air.ul_dcch(&find_send(&a)[0]);
    assert_eq!(ue.state(), RrcState::Connected);
    let texts = air.verify();
    text_has(&texts, &["reestablishmentCause: handoverFailure", "rrcReestablishmentComplete"]);
}

/// NR NTN HARQ configuration (docs/ntn.md 16.4, D-N7; TS 38.331 PDSCH-ServingCellConfig / PUSCH-ServingCellConfig Rel-17
/// fields): 32 HARQ processes, DL HARQ feedback disabled and UL HARQ mode B on every process, in the SpCell's
/// ServingCellConfig of an RRCReconfiguration; tshark decodes the fields, the UE applies them to its radio configuration.
#[test]
fn ntn_harq_processes_and_feedback_disabling_are_signalled_and_applied() {
    use super::config::HarqConfig;
    let (mut ue, mut gnb) = connected(true);
    let mut air = Air::default();
    let pdu = gnb.reconfigure(&ReconfigRequest { harq: Some(HarqConfig::NTN_GEO), ..Default::default() }).unwrap();
    air.dl_dcch(&pdu);
    ue.on_dl_dcch(0, &pdu, true).unwrap();
    assert_eq!(ue.config.harq, Some(HarqConfig::NTN_GEO));
    if tshark_available() {
        let f = dissect("nr-rrc.dl.dcch", &[pdu.clone()]).unwrap().remove(0);
        for n in ["nrofHARQ-ProcessesForPUSCH-r17: n32 (0)", "uplinkHARQ-mode-r17: setup (1)", "downlinkHARQ-FeedbackDisabled-r17: setup (1)", "nrofHARQ-ProcessesForPDSCH-v1700: n32 (0)", "tag-Id: 0"] {
            assert!(f.contains(n), "tshark lacks {n:?}\n{f}");
        }
        assert!(f.contains("ffffffff") || f.contains("ff ff ff ff") || f.contains("FFFFFFFF"), "feedback-disabled bitmap all ones\n{f}");
    }
    // a terrestrial reconfiguration carries none of it
    let pdu = gnb.reconfigure(&ReconfigRequest::default()).unwrap();
    assert!(!format!("{:?}", msg::peek_dl_dcch(&pdu).map(|x| x.1)).contains("HARQ"));
    air.verify();
}

/// PHY-005 in RRC (TS 38.331 V19.4.0 ServingCellConfig, TS 38.321 5.15.1): the gNB adds BWP 1 and BWP 2 for both directions
/// with firstActive*BWP-Id 1, defaultDownlinkBWP-Id 2 and bwp-InactivityTimer ms20, together with the NTN HARQ fields in the
/// same ServingCellConfig; tshark decodes every field; the UE turns it into its MAC BWP configuration. Without the initial
/// BWP of the cell (no SIB1 information) the UE cannot comply.
#[test]
fn bandwidth_parts_are_signalled_in_the_serving_cell_config_and_applied() {
    use super::config::{BwpPlan, HarqConfig, InitialBwp};
    use crate::mac::bwp::{riv_of, Bwp};
    let (mut ue, mut gnb) = connected(true);
    let mut air = Air::default();
    let plan = BwpPlan { bwps: vec![Bwp { id: 1, start_rb: 0, size_rb: 106, mu: 1, prach: false }, Bwp { id: 2, start_rb: 27, size_rb: 52, mu: 1, prach: false }], first_active: 1, default_dl: Some(2), inactivity_ms: Some(20) };
    let init = Bwp { id: 0, start_rb: 0, size_rb: 106, mu: 1, prach: true };
    let initial = InitialBwp { dl: init, ul: init, unpaired: true };
    gnb.set_initial_bwp(Some(initial));
    let pdu = gnb.reconfigure(&ReconfigRequest { harq: Some(HarqConfig::NTN_GEO), bwp: Some(plan.clone()), ..Default::default() }).unwrap();
    air.dl_dcch(&pdu);
    if tshark_available() {
        let f = dissect("nr-rrc.dl.dcch", &[pdu.clone()]).unwrap().remove(0);
        for n in [
            format!("locationAndBandwidth: {}", riv_of(0, 106).unwrap()),
            format!("locationAndBandwidth: {}", riv_of(27, 52).unwrap()),
            "firstActiveDownlinkBWP-Id: 1".to_string(),
            "firstActiveUplinkBWP-Id: 1".to_string(),
            "defaultDownlinkBWP-Id: 2".to_string(),
            "bwp-InactivityTimer: ms20 (7)".to_string(),
            "subcarrierSpacing: kHz30 (1)".to_string(),
            "nrofHARQ-ProcessesForPUSCH-r17: n32 (0)".to_string(),
            "tag-Id: 0".to_string(),
        ] {
            assert!(f.contains(&n), "tshark lacks {n:?}\n{f}");
        }
        assert_eq!(f.matches("bwp-Id: 1").count(), 2, "BWP 1 in the downlink and the uplink list\n{f}");
        assert_eq!(f.matches("bwp-Id: 2").count(), 2);
    }
    // the UE does not know the initial BWP of the cell: it cannot comply, nothing is applied
    let (mut ue2, mut gnb2) = connected(true);
    gnb2.set_initial_bwp(Some(initial));
    let pdu2 = gnb2.reconfigure(&ReconfigRequest { bwp: Some(plan), ..Default::default() }).unwrap();
    let _ = ue2.on_dl_dcch(0, &pdu2, true);
    assert!(ue2.config.bwp.is_none());
    ue.config.initial_bwp = Some(initial);
    ue.on_dl_dcch(0, &pdu, true).unwrap();
    let b = ue.config.bwp.clone().expect("BWP configuration applied");
    assert_eq!(b.dl.iter().map(|x| (x.id, x.start_rb, x.size_rb)).collect::<Vec<_>>(), vec![(0, 0, 106), (1, 0, 106), (2, 27, 52)]);
    assert_eq!((b.first_active_dl, b.first_active_ul, b.default_dl, b.inactivity_ms, b.unpaired), (Some(1), Some(1), Some(2), Some(20), true));
    assert_eq!(ue.config.harq, Some(HarqConfig::NTN_GEO));
    air.verify();
}
