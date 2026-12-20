//! WP-18 tests: every RRC PDU the procedures build or consume is also dissected by tshark (`nr-rrc`),
//! NGAP Paging by the NGAP dissector; all procedure logic runs in virtual time.

use super::gnb::*;
use super::paging::*;
use super::reselect::*;
use super::sel::*;
use super::si::*;
use super::uac::*;
use super::ue::*;
use super::*;
use crate::gnb_sib1::{build_lab_sib1_message_idle, LabIdleSib1};
use crate::phy::*;
use crate::rrc::engine::{decode, encode, V};
use crate::rrc::oracle::{dissect, tshark_available};
use crate::rrc::sibs::BCCH_DL_SCH_MESSAGE;

const MCC: [u8; 3] = [0, 0, 1];
const MNC: [u8; 2] = [0, 1];

fn plmn() -> Plmn {
    Plmn::new(MCC, &MNC)
}

fn idle_cfg() -> LabIdleSib1 {
    let mut c = LabIdleSib1::default();
    c.cell_selection = Sib1CellSelectionInfo { q_rx_lev_min: -62, q_rx_lev_min_offset: Some(2), q_rx_lev_min_sul: None, q_qual_min: Some(-20), q_qual_min_offset: Some(3) };
    c.pcch = Sib1PcchConfig { default_paging_cycle: Sib1PagingCycle::Rf64, n_and_paging_frame_offset: Sib1PagingFrameOffset::QuarterT(1), ns: Sib1PagingNs::Two };
    c.bcch_modification_period_coeff = Sib1BcchModificationPeriodCoeff::N4;
    c.si_scheduling = Some(Sib1SiSchedulingInfo {
        scheduling_info_list: vec![
            Sib1SchedulingInfo { broadcasting: true, periodicity: Sib1SiPeriodicity::Rf16, sib_mapping: vec![Sib1MappedSib { sib_type: Sib1MappedSibType::Sib2, value_tag: Some(5), area_scope: false }, Sib1MappedSib { sib_type: Sib1MappedSibType::Sib3, value_tag: Some(5), area_scope: false }] },
            Sib1SchedulingInfo { broadcasting: false, periodicity: Sib1SiPeriodicity::Rf32, sib_mapping: vec![Sib1MappedSib { sib_type: Sib1MappedSibType::Sib4, value_tag: Some(7), area_scope: false }] },
        ],
        si_window_length: Sib1SiWindowLength::S20,
        si_request_config: Some(Sib1SiRequestConfig { rach_occasions: None, si_request_period: None, si_request_resources: vec![Sib1SiRequestResource { ra_preamble_start_index: 60, ra_association_period_index: None, ra_ssb_occasion_mask_index: None }] }),
        si_request_config_sul: None,
        system_information_area_id: None,
    });
    c.uac_barring = Some(Sib1UacBarringInfo {
        barring_for_common: Some(vec![Sib1UacBarringPerCategory { access_category: 3, barring_info_set_index: 1 }, Sib1UacBarringPerCategory { access_category: 7, barring_info_set_index: 2 }]),
        barring_per_plmn: None,
        barring_info_set_list: vec![
            Sib1UacBarringInfoSet { barring_factor: Sib1UacBarringFactor::P50, barring_time: Sib1UacBarringTime::S16, barring_for_access_identity: [false, false, true, false, false, false, false] },
            Sib1UacBarringInfoSet { barring_factor: Sib1UacBarringFactor::P00, barring_time: Sib1UacBarringTime::S4, barring_for_access_identity: [true; 7] },
        ],
        access_category1_selection_assistance: None,
    });
    c.ue_timers = Some(Sib1UeTimersAndConstants { t300_ms: 1000, t301_ms: 1000, t310_ms: 1000, n310: 4, t311_ms: 3000, n311: 2, t319_ms: 1000 });
    c
}

/// BCCH-DL-SCH SIB1 bytes and their engine decoding.
fn sib1(cfg: &LabIdleSib1, tac: u32, ci: u64) -> (Vec<u8>, V) {
    let msg = build_lab_sib1_message_idle(MCC, &MNC, tac, ci, 0, cfg).unwrap();
    let s = encode_sib1(&msg).unwrap();
    let b = encode_bcch_dl_sch_sib1(&s.bytes, s.bit_len).unwrap();
    let v = decode_sib1(&b.bytes).expect("engine decodes the SIB1 of the gNB builder");
    (b.bytes, v)
}

fn dissect_ok(d: &str, b: &[u8]) -> Option<String> {
    if !tshark_available() {
        eprintln!("SKIP: tshark/text2pcap not installed");
        return None;
    }
    Some(dissect(d, &[b.to_vec()]).unwrap_or_else(|e| panic!("{d}: {e}")).remove(0))
}

fn has(t: &Option<String>, needles: &[&str]) {
    if let Some(t) = t {
        for n in needles {
            assert!(t.contains(n), "dissection lacks {n:?}:\n{t}");
        }
    }
}

// ------------------------------------------------------------------ SIB1 content

#[test]
fn sib1_idle_fields_round_trip_and_are_dissected() {
    let cfg = idle_cfg();
    let (bytes, v) = sib1(&cfg, 0x0102, 0x1_2345_6789);
    let t = dissect_ok("nr-rrc.bcch.dl.sch", &bytes);
    has(&t, &["q-RxLevMin: -124dBm (-62)", "q-RxLevMinOffset: 4 dB (2)", "q-QualMin: -20 dB", "q-QualMinOffset: 3 dB", "defaultPagingCycle: rf64", "quarterT: 1", "ns: two", "modificationPeriodCoeff: n4", "si-WindowLength: s20", "ra-PreambleStartIndex: 60", "uac-BarringFactor: p50", "t300: ms1000"]);
    let sp = SelParams::from_sib1(&v).unwrap();
    assert_eq!(sp.q_rx_lev_min, -124.0);
    assert_eq!(sp.q_rx_lev_min_offset, 4.0);
    assert_eq!(sp.q_qual_min, Some(-20.0));
    assert_eq!(sp.q_qual_min_offset, 3.0);
    let pp = PagingParams::from_sib1(&v, 4, false).unwrap();
    assert_eq!((pp.default_cycle, pp.n_div, pp.pf_offset, pp.ns), (64, 4, 1, 2));
    let st = CellStatus::from_sib1(false, true, &v).unwrap();
    assert_eq!(st.plmns, vec![(plmn(), false)]);
    assert_eq!((st.tac, st.cell_identity), (Some(0x0102), Some(0x1_2345_6789)));
    let si = SiScheduling::from_sib1(&v).unwrap();
    assert_eq!(si.window_slots, 20);
    assert_eq!(si.messages.len(), 2);
    assert_eq!(si.messages[0].sibs, vec![(2, Some(5)), (3, Some(5))]);
    assert!(!si.messages[1].broadcasting);
    assert_eq!(si.request_resources.as_ref().unwrap()[0].preamble_start, 60);
    assert!(UacInfo::from_sib1(&v).is_some());
    let tc = crate::rrc_proc::types::UeTimerConfig::from_sib1_ue_timers(v.get("ue-TimersAndConstants").unwrap()).unwrap();
    assert_eq!((tc.t300, tc.t311, tc.n310), (1000, 3000, 4));
}

// ------------------------------------------------------------------ S criterion, cell status, PLMN

fn sel(q_rx: f32, q_qual: Option<f32>, p_emax: Option<f32>) -> SelParams {
    SelParams { q_rx_lev_min: q_rx, q_rx_lev_min_offset: 4.0, q_qual_min: q_qual, q_qual_min_offset: 2.0, p_emax }
}

#[test]
fn s_criterion_matches_hand_computed_values() {
    let rf = UeRfParams::default(); // 23 dBm
    // Srxlev = -100 - (-110) - max(26-23,0) - 0 = 7; Squal = -10 - (-20) = 10
    let s = sel(-110.0, Some(-20.0), Some(26.0)).evaluate(&rf, -100.0, Some(-10.0), 0.0, false);
    assert_eq!((s.srxlev, s.squal, s.fulfilled), (7.0, 10.0, true));
    // Pcompensation is zero when PEMAX1 <= UE power class and in FR2
    let s = sel(-110.0, None, Some(20.0)).evaluate(&rf, -100.0, None, 0.0, false);
    assert_eq!((s.srxlev, s.fulfilled), (10.0, true));
    let s = sel(-110.0, None, Some(40.0)).evaluate(&UeRfParams { fr2: true, ..rf }, -100.0, None, 0.0, false);
    assert_eq!(s.srxlev, 10.0);
    // exactly 0 is not "> 0"; Qoffsettemp subtracts from both
    assert!(!sel(-110.0, None, None).evaluate(&rf, -110.0, None, 0.0, false).fulfilled);
    assert!(!sel(-110.0, None, None).evaluate(&rf, -105.0, None, 5.0, false).fulfilled);
    // Qrxlevminoffset / Qqualminoffset only in the higher-priority PLMN search
    let p = sel(-110.0, Some(-20.0), None);
    assert_eq!(p.evaluate(&rf, -100.0, Some(-10.0), 0.0, true).srxlev, 6.0);
    assert_eq!(p.evaluate(&rf, -100.0, Some(-10.0), 0.0, true).squal, 8.0);
    // Qqualmin absent = -infinity: no RSRQ needed; present but no RSRQ sample: not fulfilled
    assert!(sel(-110.0, None, None).evaluate(&rf, -100.0, None, 0.0, false).fulfilled);
    assert!(!sel(-110.0, Some(-20.0), None).evaluate(&rf, -100.0, None, 0.0, false).fulfilled);
}

fn status(barred: bool, intra: bool, reserved_op: bool) -> CellStatus {
    CellStatus { barred, intra_freq_reselection_allowed: intra, reserved_other_use: false, reserved_future_use: false, plmns: vec![(plmn(), reserved_op)], tac: Some(7), cell_identity: Some(1) }
}

#[test]
fn cell_status_rules_of_38_304_5_3_1() {
    let normal = UeIdentity { ai_11_or_15: false, in_hplmn: false };
    assert_eq!(cell_access(&status(false, true, false), &plmn(), normal), CellAccess::Candidate);
    assert_eq!(cell_access(&status(true, true, false), &plmn(), normal), CellAccess::Barred { exclude_frequency: false });
    assert_eq!(cell_access(&status(true, false, false), &plmn(), normal), CellAccess::Barred { exclude_frequency: true });
    // reserved for operator use: only AI 11/15 in the HPLMN may camp
    assert_eq!(cell_access(&status(false, true, true), &plmn(), normal), CellAccess::Barred { exclude_frequency: false });
    let op = UeIdentity { ai_11_or_15: true, in_hplmn: true };
    assert_eq!(cell_access(&status(false, true, true), &plmn(), op), CellAccess::Candidate);
    let roaming_op = UeIdentity { ai_11_or_15: true, in_hplmn: false };
    assert_eq!(cell_access(&status(false, true, true), &plmn(), roaming_op), CellAccess::Barred { exclude_frequency: false });
    let mut s = status(false, true, false);
    s.reserved_other_use = true;
    assert!(matches!(cell_access(&s, &plmn(), normal), CellAccess::Barred { .. }));
    let mut s = status(false, true, false);
    s.reserved_future_use = true;
    assert!(matches!(cell_access(&s, &plmn(), normal), CellAccess::Barred { .. }));
}

#[test]
fn plmn_report_high_quality_threshold_and_selection_order() {
    let a = Plmn::new([0, 0, 1], &[0, 1]);
    let b = Plmn::new([2, 3, 4], &[5, 6]);
    let c = Plmn::new([3, 1, 0], &[2, 6, 0]);
    let r = report_plmns(&[FoundPlmn { plmn: a, rsrp: -110.0 }, FoundPlmn { plmn: b, rsrp: -110.5 }, FoundPlmn { plmn: c, rsrp: -80.0 }, FoundPlmn { plmn: b, rsrp: -120.0 }]);
    assert_eq!(r.high_quality, vec![a, c], ">= -110 dBm is high quality");
    assert_eq!(r.low_quality, vec![FoundPlmn { plmn: b, rsrp: -110.5 }], "best RSRP kept, reported with its value");
    let prefs = PlmnPrefs { home: vec![a], ..Default::default() };
    assert_eq!(select_plmn(&r, &prefs), Some(a));
    let prefs = PlmnPrefs { registered: Some(b), home: vec![a], ..Default::default() };
    assert_eq!(select_plmn(&r, &prefs), Some(b));
    let prefs = PlmnPrefs { registered: Some(b), forbidden: vec![b, a], ..Default::default() };
    assert_eq!(select_plmn(&r, &prefs), Some(c));
    assert_eq!(select_plmn(&PlmnReport::default(), &PlmnPrefs::default()), None);
}

fn cand(arfcn: u32, pci: u16, rsrp: f32, st: CellStatus) -> CandidateCell {
    CandidateCell { arfcn, pci, rsrp, rsrq: Some(-8.0), sel: sel(-120.0, Some(-30.0), None), status: st }
}

#[test]
fn cell_selection_takes_the_strongest_suitable_cell_and_excludes_barred_ones_for_300_s() {
    let cx = |now| SelectionContext { plmn: plmn(), rf: UeRfParams::default(), id: UeIdentity { ai_11_or_15: false, in_hplmn: false }, forbidden_tacs: &[], now };
    let cells = vec![cand(630000, 1, -70.0, status(true, true, false)), cand(630000, 2, -80.0, status(false, true, false)), cand(630000, 3, -125.0, status(false, true, false))];
    let mut ex = Exclusions::default();
    let (best, rej) = select_cell(&cells, &cx(1000), &mut ex);
    assert_eq!(best.unwrap().0, 1, "intraFreqReselection allowed: another cell of the frequency may be chosen");
    assert_eq!(rej, vec![(0, Reject::Barred)]);
    assert!(ex.is_excluded(630000, 1, 1000 + 299_999));
    assert!(!ex.is_excluded(630000, 1, 1000 + 300_000));
    assert!(!ex.is_excluded(630000, 2, 1000), "only the barred cell, not its frequency");
    // not allowed: the whole frequency is excluded for 300 s (licensed spectrum)
    let barred_no_intra = vec![cand(630000, 1, -70.0, status(true, false, false)), cells[1].clone()];
    let mut ex2 = Exclusions::default();
    let (best, rej) = select_cell(&barred_no_intra, &cx(1000), &mut ex2);
    assert!(best.is_none());
    assert_eq!(rej, vec![(0, Reject::Barred), (1, Reject::Excluded)]);
    assert!(ex2.is_excluded(630000, 9, 1000 + 299_999));
    assert!(!ex2.is_excluded(630000, 9, 1000 + 300_000));
    let (best, _) = select_cell(&cells[1..2], &cx(400_000), &mut ex2);
    assert_eq!(best.unwrap().0, 0);
    // a cell too weak for S is not suitable
    let (best, rej) = select_cell(&cells[2..], &cx(400_000), &mut ex);
    assert!(best.is_none());
    assert_eq!(rej, vec![(0, Reject::NotSuitableSCriterion)]);
    // forbidden TA and wrong PLMN
    let forbidden = [7u32];
    let mut c2 = cx(0);
    c2.forbidden_tacs = &forbidden;
    assert_eq!(evaluate_cell(&cells[1], &c2, &Exclusions::default()), Err(Reject::ForbiddenTa));
    let other = SelectionContext { plmn: Plmn::new([9, 9, 9], &[9, 9]), ..cx(0) };
    assert_eq!(evaluate_cell(&cells[1], &other, &Exclusions::default()), Err(Reject::PlmnNotBroadcast));
    // "any cell selection" clears the limitations
    ex.exclude_cell(1, 1, 0);
    ex.clear();
    assert!(!ex.is_excluded(1, 1, 1));
}

// ------------------------------------------------------------------ SIB2/SIB3 and SystemInformation

fn sib2_v(thresh_ns: i64, s_intra: i64, t_res: i64) -> V {
    V::seq(vec![
        ("cellReselectionInfoCommon", V::seq(vec![("q-Hyst", V::Enum(2))])), // dB2
        ("cellReselectionServingFreqInfo", V::seq(vec![("s-NonIntraSearchP", V::Int(thresh_ns)), ("threshServingLowP", V::Int(4)), ("cellReselectionPriority", V::Int(5))])),
        ("intraFreqCellReselectionInfo", V::seq(vec![("q-RxLevMin", V::Int(-62)), ("s-IntraSearchP", V::Int(s_intra)), ("t-ReselectionNR", V::Int(t_res)), ("deriveSSB-IndexFromCell", V::Bool(true))])),
    ])
}

fn sib3_v() -> V {
    V::seq(vec![
        ("intraFreqNeighCellList", V::List(vec![V::seq(vec![("physCellId", V::Int(101)), ("q-OffsetCell", V::Enum(15))]), V::seq(vec![("physCellId", V::Int(102)), ("q-OffsetCell", V::Enum(17))])])), // dB0, dB2
        ("intraFreqExcludedCellList", V::List(vec![V::seq(vec![("start", V::Int(300))]), V::seq(vec![("start", V::Int(400)), ("range", V::Enum(0))])])),
    ])
}

fn system_information(sibs: Vec<(&'static str, V)>) -> Vec<u8> {
    let list = V::List(sibs.into_iter().map(|(n, v)| V::choice(n, v)).collect());
    let si = V::seq(vec![("criticalExtensions", V::choice("systemInformation", V::seq(vec![("sib-TypeAndInfo", list)])))]);
    let v = V::seq(vec![("message", V::choice("c1", V::choice("systemInformation", si)))]);
    encode(&BCCH_DL_SCH_MESSAGE, &v).unwrap().0
}

#[test]
fn sib2_sib3_are_dissected_and_parsed_into_reselection_parameters() {
    let b = system_information(vec![("sib2", sib2_v(5, 31, 2)), ("sib3", sib3_v())]);
    let t = dissect_ok("nr-rrc.bcch.dl.sch", &b);
    has(&t, &["q-Hyst: dB2", "s-IntraSearchP: 62dB (31)", "s-NonIntraSearchP: 10dB (5)", "t-ReselectionNR: 2s", "physCellId: 101", "cellReselectionPriority: 5", "start: 300"]);
    let v = decode(&BCCH_DL_SCH_MESSAGE, &b).unwrap();
    let list = v.path("message.c1.systemInformation.criticalExtensions.systemInformation.sib-TypeAndInfo").unwrap().list().unwrap();
    let s2 = list[0].alt().unwrap().1;
    let s3 = list[1].alt().unwrap().1;
    let sf = ServingFreq::from_sibs(630000, s2, Some(s3)).unwrap();
    assert_eq!((sf.q_hyst, sf.s_intra_search_p, sf.s_non_intra_search_p, sf.thresh_serving_low_p), (2.0, 62.0, Some(10.0), 8.0));
    assert_eq!(sf.priority, Some(Priority { prio: 5, sub: None }));
    assert_eq!(sf.sel.q_rx_lev_min, -124.0);
    assert_eq!(sf.neighbours.iter().map(|n| (n.pci, n.q_offset_cell)).collect::<Vec<_>>(), vec![(101, 0.0), (102, 2.0)]);
    assert_eq!(sf.excluded, vec![(300, 300), (400, 403)]);
}

// ------------------------------------------------------------------ reselection

fn serving_freq(s_intra: f32, t_res: u8) -> ServingFreq {
    ServingFreq {
        arfcn: 630000,
        q_hyst: 2.0,
        s_intra_search_p: s_intra,
        s_intra_search_q: 0.0,
        s_non_intra_search_p: Some(10.0),
        s_non_intra_search_q: None,
        thresh_serving_low_p: 8.0,
        thresh_serving_low_q: None,
        priority: Some(Priority { prio: 5, sub: None }),
        t_reselection_s: t_res,
        sel: SelParams { q_rx_lev_min: -124.0, q_rx_lev_min_offset: 0.0, q_qual_min: None, q_qual_min_offset: 0.0, p_emax: None },
        neighbours: vec![],
        excluded: vec![],
    }
}

fn inter(arfcn: u32, prio: u8, t_res: u8) -> InterFreq {
    InterFreq {
        arfcn,
        sel: SelParams { q_rx_lev_min: -124.0, q_rx_lev_min_offset: 0.0, q_qual_min: None, q_qual_min_offset: 0.0, p_emax: None },
        t_reselection_s: t_res,
        thresh_x_high_p: 10.0,
        thresh_x_low_p: 10.0,
        thresh_x_high_q: None,
        thresh_x_low_q: None,
        priority: Some(Priority { prio, sub: None }),
        q_offset_freq: 0.0,
        neighbours: vec![],
        excluded: vec![],
    }
}

fn m(arfcn: u32, pci: u16, rsrp: f32) -> Measurement {
    Measurement { arfcn, pci, rsrp, rsrq: None }
}

#[test]
fn rsrp_ramp_between_two_cells_reselects_after_hysteresis_and_treselection() {
    // serving PCI 1 falls 1 dB per 100 ms from -90 dBm, neighbour PCI 101 rises from -110 dBm.
    // R_n > R_s = serving + Qhyst(2) first holds at k = 12 (1200 ms); Treselection 2 s -> 3200 ms.
    let mut r = Reselector::new(serving_freq(62.0, 2), 1, vec![], UeRfParams::default(), 0);
    let mut first_ok = None;
    let mut at = None;
    for k in 0..60u64 {
        let now = 100 * k;
        let s = -90.0 - k as f32;
        let n = -110.0 + k as f32;
        if first_ok.is_none() && n > s + 2.0 {
            first_ok = Some(now);
        }
        if let Some(x) = r.evaluate(&[m(630000, 1, s), m(630000, 101, n)], now) {
            assert_eq!((x.arfcn, x.pci, x.by_priority), (630000, 101, false));
            at = Some(now);
            break;
        }
    }
    assert_eq!(first_ok, Some(1200));
    assert_eq!(at, Some(3200), "Treselection (2 s) after the criterion first holds");
}

#[test]
fn hysteresis_one_second_rule_and_measurement_rules() {
    let rf = UeRfParams::default();
    // neighbour only 1 dB better: inside Qhyst = 2 dB, never reselected
    let mut r = Reselector::new(serving_freq(62.0, 0), 1, vec![], rf, 0);
    for k in 0..30u64 {
        assert!(r.evaluate(&[m(630000, 1, -90.0), m(630000, 101, -89.0)], 100 * k).is_none());
    }
    // Treselection 0 but the 1 s camping rule still holds the reselection back
    let mut r = Reselector::new(serving_freq(62.0, 0), 1, vec![], rf, 0);
    assert!(r.evaluate(&[m(630000, 1, -100.0), m(630000, 101, -80.0)], 500).is_none());
    assert!(r.evaluate(&[m(630000, 1, -100.0), m(630000, 101, -80.0)], 1000).is_none(), "more than 1 s required");
    assert!(r.evaluate(&[m(630000, 1, -100.0), m(630000, 101, -80.0)], 1001).is_some());
    // SIntraSearchP 20 dB: serving at -90 dBm (Srxlev 34) -> intra-frequency measurements not required, the
    // stronger neighbour is not considered
    let mut r = Reselector::new(serving_freq(20.0, 0), 1, vec![], rf, 0);
    let needs = r.needs(&m(630000, 1, -90.0), 5000);
    assert_eq!((needs.intra_freq, needs.higher_priority_inter_freq, needs.equal_or_lower_inter_freq), (false, true, false));
    assert!(r.evaluate(&[m(630000, 1, -90.0), m(630000, 101, -60.0)], 5000).is_none());
    // at -105 dBm (Srxlev 19) the UE measures and reselects
    assert!(r.needs(&m(630000, 1, -105.0), 5000).intra_freq);
    assert!(r.evaluate(&[m(630000, 1, -105.0), m(630000, 101, -60.0)], 5000).is_some());
    // a neighbour failing S (below Qrxlevmin) is not ranked
    let mut r = Reselector::new(serving_freq(62.0, 0), 1, vec![], rf, 0);
    assert!(r.evaluate(&[m(630000, 1, -110.0), m(630000, 101, -125.0)], 2000).is_none());
    // the timer restarts when the criterion stops holding
    let mut r = Reselector::new(serving_freq(62.0, 2), 1, vec![], rf, 0);
    assert!(r.evaluate(&[m(630000, 1, -100.0), m(630000, 101, -80.0)], 1500).is_none());
    assert!(r.evaluate(&[m(630000, 1, -100.0), m(630000, 101, -99.0)], 2500).is_none());
    assert!(r.evaluate(&[m(630000, 1, -100.0), m(630000, 101, -80.0)], 3000).is_none());
    assert!(r.evaluate(&[m(630000, 1, -100.0), m(630000, 101, -80.0)], 4999).is_none());
    assert!(r.evaluate(&[m(630000, 1, -100.0), m(630000, 101, -80.0)], 5000).is_some());
}

#[test]
fn neighbour_offsets_and_excluded_cells_apply() {
    let mut sf = serving_freq(62.0, 0);
    sf.neighbours = vec![IntraNeighbour { pci: 101, q_offset_cell: 6.0, q_rx_lev_min_offset_cell: 0.0, q_qual_min_offset_cell: 0.0 }];
    sf.excluded = vec![(200, 210)];
    let mut r = Reselector::new(sf, 1, vec![], UeRfParams::default(), 0);
    // 101 is 5 dB better but Qoffset 6 dB: R_n = -85 - 6 = -91 < R_s = -90 + 2... not better
    assert!(r.evaluate(&[m(630000, 1, -90.0), m(630000, 101, -85.0)], 2000).is_none());
    // PCI 205 is excluded by SIB3
    assert!(r.evaluate(&[m(630000, 1, -100.0), m(630000, 205, -70.0)], 2000).is_none());
    assert!(r.evaluate(&[m(630000, 1, -100.0), m(630000, 211, -70.0)], 2000).is_some());
}

#[test]
fn inter_frequency_priorities_thresholds_and_dedicated_priorities() {
    let rf = UeRfParams::default();
    let hi = 640000;
    let lo = 650000;
    let eq = 660000;
    let mk = || Reselector::new(serving_freq(62.0, 0), 1, vec![inter(hi, 6, 1), inter(lo, 3, 1), inter(eq, 5, 0)], rf, 0);
    // higher priority: Srxlev > ThreshX,HighP (10 dB): -100 dBm -> 24 dB; Treselection 1 s
    let mut r = mk();
    let meas = [m(630000, 1, -80.0), m(hi, 7, -100.0)];
    assert!(r.evaluate(&meas, 2000).is_none());
    let x = r.evaluate(&meas, 3000).unwrap();
    assert_eq!((x.arfcn, x.pci, x.by_priority), (hi, 7, true));
    // weak higher priority cell (-120: 4 dB < 10): no reselection
    let mut r = mk();
    assert!(r.evaluate(&[m(630000, 1, -80.0), m(hi, 7, -120.0)], 2000).is_none());
    assert!(r.evaluate(&[m(630000, 1, -80.0), m(hi, 7, -120.0)], 9000).is_none());
    // lower priority: only when the serving Srxlev < ThreshServing,LowP (8 dB) and the cell > ThreshX,LowP
    let mut r = mk();
    for t in [2000u64, 3000, 4000] {
        assert!(r.evaluate(&[m(630000, 1, -100.0), m(lo, 9, -90.0)], t).is_none(), "serving still above ThreshServing,LowP");
    }
    let mut r = mk();
    assert!(r.evaluate(&[m(630000, 1, -118.0), m(lo, 9, -90.0)], 2000).is_none());
    assert_eq!(r.evaluate(&[m(630000, 1, -118.0), m(lo, 9, -90.0)], 3000).map(|x| (x.arfcn, x.by_priority)), Some((lo, true)));
    // higher priority takes precedence over a better lower-priority cell
    let mut r = mk();
    let meas = [m(630000, 1, -118.0), m(hi, 7, -105.0), m(lo, 9, -70.0)];
    r.evaluate(&meas, 2000);
    assert_eq!(r.evaluate(&meas, 3500).unwrap().arfcn, hi);
    // equal priority frequency is ranked with Qoffsetfrequency
    let mut r = Reselector::new(serving_freq(62.0, 0), 1, vec![{
        let mut f = inter(eq, 5, 0);
        f.q_offset_freq = 4.0;
        f
    }], rf, 0);
    // serving at -115 dBm (Srxlev 9 < SnonIntraSearchP 10 dB): equal priority frequencies are measured
    assert!(r.evaluate(&[m(630000, 1, -115.0), m(eq, 5, -110.0)], 2000).is_none(), "R_n = -114 < R_s = -113");
    assert_eq!(r.evaluate(&[m(630000, 1, -115.0), m(eq, 5, -105.0)], 2000).map(|x| (x.arfcn, x.by_priority)), Some((eq, false)), "R_n = -109 > -113");
    // serving above SnonIntraSearchP: not measured at all
    assert!(r.evaluate(&[m(630000, 1, -90.0), m(eq, 5, -60.0)], 2000).is_none());
    // dedicated priorities (RRCRelease, T320) replace the broadcast ones: serving 7 vs hi 0 -> hi is lower
    let mut r = mk();
    r.set_dedicated(Some(DedicatedPriorities { freqs: vec![(630000, Priority { prio: 7, sub: None }), (hi, Priority { prio: 0, sub: None })], expires: 10_000 }));
    let meas = [m(630000, 1, -80.0), m(hi, 7, -100.0)];
    assert!(r.evaluate(&meas, 2000).is_none() && r.evaluate(&meas, 5000).is_none());
    // after T320 expiry the broadcast priority (6 > 5) applies again
    assert!(r.evaluate(&meas, 10_001).is_none(), "Treselection restarts");
    assert!(r.evaluate(&meas, 11_001).is_some());
    // dedicated list without the serving frequency: the serving frequency is the lowest priority
    let mut r = mk();
    r.set_dedicated(Some(DedicatedPriorities { freqs: vec![(lo, Priority { prio: 1, sub: None })], expires: 100_000 }));
    assert_eq!(r.priority_of(630000, 5), Some(-1.0));
    assert_eq!(r.priority_of(hi, 5), None, "frequencies without dedicated priority are not usable");
    // an unsuitable reselection target is excluded for 300 s
    let mut r = mk();
    let meas = [m(630000, 1, -80.0), m(hi, 7, -100.0)];
    assert!(r.evaluate(&meas, 2000).is_none());
    assert!(r.evaluate(&meas, 3100).is_some());
    r.mark_unsuitable(hi, 7, true, 3100);
    assert!(r.evaluate(&meas, 100_000).is_none());
    assert!(r.evaluate(&meas, 303_200).is_none(), "Treselection restarts after the exclusion");
    assert!(r.evaluate(&meas, 304_300).is_some());
}

// ------------------------------------------------------------------ unified access control

fn rand_seq(v: Vec<f32>) -> impl FnMut() -> f32 {
    let mut i = 0;
    move || {
        let x = v[i % v.len()];
        i += 1;
        x
    }
}

fn uac_info() -> UacInfo {
    let (_, v) = sib1(&idle_cfg(), 1, 1);
    UacInfo::from_sib1(&v).unwrap()
}

#[test]
fn uac_barring_check_t390_and_alleviation() {
    let info = uac_info();
    let mut u = UacState::default();
    // category 3: factor 0.5, time 16 s. rand 0.3 < 0.5: allowed
    assert_eq!(u.check(Some(&info), 3, &[], 1, false, 0, &mut rand_seq(vec![0.3])), UacResult::Allowed);
    // rand 0.7 >= 0.5: barred, T390 = (0.7 + 0.6 * 0.5) * 16 s = 16 s
    assert_eq!(u.check(Some(&info), 3, &[], 1, false, 1000, &mut rand_seq(vec![0.7, 0.5])), UacResult::Barred);
    assert!(u.t390_running(3, 1000 + 15_999));
    assert!(!u.t390_running(3, 1000 + 16_000));
    // while T390 runs the attempt is barred without drawing
    assert_eq!(u.check(Some(&info), 3, &[], 1, false, 5000, &mut || panic!("no draw while T390 runs")), UacResult::Barred);
    // other categories are independent; AC 0 is always allowed; unlisted categories are allowed
    assert_eq!(u.check(Some(&info), 0, &[], 1, false, 5000, &mut || panic!()), UacResult::Allowed);
    assert_eq!(u.check(Some(&info), 9, &[], 1, false, 5000, &mut || panic!()), UacResult::Allowed);
    // alleviation reported once T390 expired
    assert!(u.alleviated(10_000, false).is_empty());
    assert_eq!(u.alleviated(17_000, false), vec![3]);
    // category 7: factor p00: always barred; time s4: T390 = (0.7 + 0.6 * 0) * 4 s = 2.8 s
    assert_eq!(u.check(Some(&info), 7, &[], 1, false, 20_000, &mut rand_seq(vec![0.0, 0.0])), UacResult::Barred);
    assert!(u.t390_running(7, 22_799) && !u.t390_running(7, 22_800));
    // category 3 with Access Identity 1 (bit 0 = 0 in set 1): allowed without a draw; AI 11 (bit 1): subject to the check
    assert_eq!(u.check(Some(&info), 3, &[1], 1, false, 30_000, &mut || panic!()), UacResult::Allowed);
    assert_eq!(u.check(Some(&info), 3, &[11], 1, false, 30_000, &mut rand_seq(vec![0.9, 0.0])), UacResult::Barred);
    // no UAC info in SIB1: allowed
    assert_eq!(UacState::default().check(None, 3, &[], 1, false, 0, &mut || panic!()), UacResult::Allowed);
}

#[test]
fn uac_with_t302_running_and_per_plmn_lists() {
    let info = uac_info();
    let mut u = UacState::default();
    // T302 running: every category except 0 and 2 is barred; the UE tells upper layers
    assert_eq!(u.check(Some(&info), 9, &[], 1, true, 0, &mut || panic!()), UacResult::BarredAllExcept0And2);
    assert_eq!(u.check(Some(&info), 2, &[], 1, true, 0, &mut || panic!()), UacResult::Allowed);
    assert_eq!(u.check(Some(&info), 0, &[], 1, true, 0, &mut || panic!()), UacResult::Allowed);
    // AC 2 barred by T390 while T302 runs: "all except 0"
    u.t390_insert_for_test(2, 10_000);
    assert_eq!(u.check(Some(&info), 9, &[], 1, true, 0, &mut || panic!()), UacResult::BarredAllExcept0);
    // per-PLMN implicit list overrides uac-BarringForCommon: category 3 -> set index 2 (p00)
    let mut implicit: Vec<V> = (0..63).map(|_| V::Int(1)).collect();
    implicit[2] = V::Int(2);
    let sib = V::seq(vec![(
        "uac-BarringInfo",
        V::seq(vec![
            ("uac-BarringPerPLMN-List", V::List(vec![V::seq(vec![("plmn-IdentityIndex", V::Int(1)), ("uac-ACBarringListType", V::choice("uac-ImplicitACBarringList", V::List(implicit)))])])),
            (
                "uac-BarringInfoSetList",
                V::List(vec![
                    V::seq(vec![("uac-BarringFactor", V::Enum(15)), ("uac-BarringTime", V::Enum(0)), ("uac-BarringForAccessIdentity", V::Bits(vec![0xfe], 7))]),
                    V::seq(vec![("uac-BarringFactor", V::Enum(0)), ("uac-BarringTime", V::Enum(1)), ("uac-BarringForAccessIdentity", V::Bits(vec![0xfe], 7))]),
                ]),
            ),
        ]),
    )]);
    let info2 = UacInfo::from_sib1(&sib).unwrap();
    let p = info2.parameter_for(3, 1).unwrap();
    assert_eq!((p.factor, p.time_s), (0.0, 8));
    assert_eq!(info2.parameter_for(4, 1).map(|p| p.factor), Some(0.95));
    assert!(info2.parameter_for(3, 2).is_none(), "PLMN without an entry: no uac-BarringForCommon either -> allowed");
}

// ------------------------------------------------------------------ system information

#[test]
fn si_window_arithmetic_and_modification_period() {
    let (_, v) = sib1(&idle_cfg(), 1, 1);
    let s = SiScheduling::from_sib1(&v).unwrap();
    // w = 20 slots; 30 kHz SCS: N = 20 slots per frame. n=1: x=0 -> slot 0 of frames SFN mod 16 = 0
    assert_eq!(s.window_start(1, 20), Some((0, 0, 16)));
    // n=2: x = 20 -> a = 0, SFN mod 32 = floor(20/20) = 1
    assert_eq!(s.window_start(2, 20), Some((0, 1, 32)));
    // 15 kHz SCS: N = 10: n=2: x = 20 -> a = 0, SFN mod 32 = 2
    assert_eq!(s.window_start(2, 10), Some((0, 2, 32)));
    assert_eq!(s.window_start(3, 20), None);
    assert_eq!(s.next_window(2, 20, 100), Some((129, 0)));
    assert_eq!(s.next_window(2, 20, 97), Some((97, 0)));
    assert_eq!(s.next_window(1, 20, 17), Some((32, 0)));
    // BCCH modification period = coeff * defaultPagingCycle: n4 * rf64 = 256 frames
    assert_eq!(modification_period_frames(1, 1), Some(256));
    assert_eq!(next_modification_boundary(300, 256), 512);
    assert_eq!(next_modification_boundary(255, 256), 256);
    assert_eq!(next_modification_boundary(256, 256), 512, "a change announced at the boundary applies in the next period");
}

fn si_msg1() -> Vec<u8> {
    system_information(vec![("sib2", sib2_v(5, 31, 2)), ("sib3", sib3_v())])
}

#[test]
fn si_acquisition_stored_sib_validity_and_value_tags() {
    let (_, v) = sib1(&idle_cfg(), 1, 0xAB);
    let sched = SiScheduling::from_sib1(&v).unwrap();
    let mut a = SiAcquirer::new(sched.clone(), 0xAB, vec![2, 3, 4]);
    assert_eq!(a.missing(), (vec![1], vec![2]));
    assert_eq!(a.actions(), vec![SiAction::Receive(1), SiAction::Request(vec![2])]);
    assert!(!a.have_all_required());
    assert_eq!(a.on_system_information(&si_msg1(), 1000).unwrap(), vec![2, 3]);
    assert_eq!(a.missing(), (vec![], vec![2]));
    assert_eq!(a.stored(2).unwrap().value_tag, Some(5));
    // garbage / truncated SystemInformation is an error, not a panic
    assert!(a.on_system_information(&si_msg1()[..3], 1000).is_err());
    assert!(a.on_system_information(&[], 1000).is_err());
    // same SIB1 (same value tags, same cell): SIBs stay valid
    assert!(a.on_sib1(sched.clone(), 0xAB, 2000).is_empty());
    assert!(a.stored(2).is_some());
    // changed valueTag of the SI message 1 (5 -> 6): SIB2/SIB3 are invalid
    let mut changed = sched.clone();
    for s in &mut changed.messages[0].sibs {
        s.1 = Some(6);
    }
    let mut gone = a.on_sib1(changed, 0xAB, 3000);
    gone.sort();
    assert_eq!(gone, vec![2, 3]);
    assert!(a.stored(2).is_none());
    // another cell: nothing stored there is valid
    a.on_system_information(&si_msg1(), 4000).unwrap();
    assert!(!a.on_sib1(sched.clone(), 0xCD, 5000).is_empty());
    // validity ends 3 hours after the last confirmation
    let mut a = SiAcquirer::new(sched.clone(), 0xAB, vec![2, 3]);
    a.on_system_information(&si_msg1(), 0).unwrap();
    a.expire(SIB_VALIDITY_MS - 1);
    assert!(a.stored(2).is_some());
    a.expire(SIB_VALIDITY_MS);
    assert!(a.stored(2).is_none());
    // SI change indication (short message bit 1): re-acquire from the start of the next modification period
    let mut a = SiAcquirer::new(sched, 0xAB, vec![2]);
    assert_eq!(a.on_si_modification_indication(300, 256), 512);
    assert_eq!(a.tick(511), None);
    assert_eq!(a.tick(512), Some(SiAction::ReacquireSib1));
    assert_eq!(a.tick(513), None);
}

#[test]
fn on_demand_si_request_by_msg3_and_by_msg1() {
    let (_, v) = sib1(&idle_cfg(), 1, 1);
    let sched = SiScheduling::from_sib1(&v).unwrap();
    // Msg3 based: RRCSystemInfoRequest with requested-SI-List bit for SI message 2
    assert_eq!(SiAcquirer::requested_si_list(&[2]), [0x40, 0, 0, 0]);
    assert_eq!(SiAcquirer::requested_si_list(&[1, 2, 9, 32]), [0xC0, 0x80, 0, 0x01]);
    let req = SiAcquirer::build_system_info_request(&[2]).unwrap();
    let t = dissect_ok("nr-rrc.ul.ccch", &req);
    has(&t, &["rrcSystemInfoRequest", "requested-SI-List: 40000000"]);
    let (alt, body) = crate::rrc_proc::msg::peek_ul_ccch(&req).unwrap();
    assert_eq!(alt, "rrcSystemInfoRequest");
    let ies = crate::rrc_proc::msg::crit_ies(&body.get("criticalExtensions").map(|_| body.clone()).unwrap(), "rrcSystemInfoRequest").unwrap().clone();
    assert_eq!(ies.get("requested-SI-List").unwrap().octets().unwrap(), &[0x40, 0, 0, 0]);
    // Msg1 based: one resource entry applies to every not-broadcast message; ra-PreambleStartIndex + SSB index
    let res = sched.request_resource_for(2).unwrap();
    assert_eq!(res.preamble_start, 60);
    assert_eq!(si_request_preamble(res, 0), 60);
    assert_eq!(si_request_preamble(res, 3), 63);
    // run it through the WP-22 random access entity: preamble 60 on SSB 0, acknowledged by a RAPID-only RAR
    use crate::ra_proc::{encode_rar_pdu, Initiation, PreambleLayout, RarSub, SsbPerRo};
    use crate::radio_if::{ItemKind, RadioItem};
    use crate::ue_rach::{RaCompletion, RachParams, RandomAccess};
    let params = RachParams { preamble_trans_max: 3, ramping_step_db: 2, response_window_slots: 8, contention_timer_slots: 128, layout: PreambleLayout { total: 64, n: SsbPerRo::ONE, cb_per_ssb: 60, group_a: None }, msg3_size_group_a_bits: u32::MAX, message_power_offset_group_b_db: 0, msg3_delta_preamble_db: 0, rsrp_threshold_ssb: None, ssbs: vec![0], target_power_dbm: -100, prach_configuration_index: 67 };
    let mut ra = RandomAccess::new(params);
    let mut seed = 7u32;
    let mut rng = move || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        seed
    };
    ra.begin_with(Initiation::SiRequest { per_ssb: vec![(0, si_request_preamble(res, 0))] }, &mut rng);
    assert_eq!(ra.out[0].flags, 60);
    ra.on_prach_sent(&RadioItem::new(ItemKind::DlPrachSent, vec![]).with_slot(10).with_info(19 << 8));
    let pdu = encode_rar_pdu(&[RarSub::RapidOnly(60)], 0).unwrap();
    ra.on_rar(&RadioItem::new(ItemKind::DlRar, pdu).with_rnti(crate::ra_proc::ra_rnti(0, 19, 0, 0).unwrap()).with_slot(11).with_info(60), &mut rng);
    assert_eq!(ra.completion, Some(RaCompletion::SiRequestAck));
    // acknowledged: the UE acquires the message immediately and does not ask twice
    let mut a = SiAcquirer::new(sched, 1, vec![2, 3, 4]);
    a.on_request_acknowledged(&[2]);
    assert_eq!(a.actions(), vec![SiAction::Receive(1)]);
    a.on_request_failed(&[2]);
    assert_eq!(a.actions(), vec![SiAction::Receive(1), SiAction::Request(vec![2])], "RACH failure: may be requested again");
    // two resource entries: the i-th belongs to the i-th notBroadcasting message
    let mut two = SiScheduling::from_sib1(&v).unwrap();
    two.messages[0].broadcasting = false;
    two.request_resources = Some(vec![SiRequestResource { preamble_start: 10, association_period_index: None, ssb_occasion_mask_index: None }, SiRequestResource { preamble_start: 20, association_period_index: None, ssb_occasion_mask_index: None }]);
    assert_eq!(two.request_resource_for(1).unwrap().preamble_start, 10);
    assert_eq!(two.request_resource_for(2).unwrap().preamble_start, 20);
}

// ------------------------------------------------------------------ paging

#[test]
fn paging_arithmetic_agrees_with_the_phy_search_space_module() {
    use crate::phy::search_space::{is_paging_frame, paging_occasion_index, paging_occasion_range};
    for (t, n_div, off, ns) in [(64u32, 1u32, 0u32, 1u32), (64, 4, 1, 2), (128, 16, 3, 4), (32, 2, 1, 2), (256, 8, 5, 1)] {
        let p = PagingParams { default_cycle: t, n_div, pf_offset: off, ns, first_pdcch_occasion: Some(vec![0, 3, 6, 9]), search_space_zero: false, ssb_count: 3, occasions_per_ssb: 2 };
        let n = p.n(t);
        for ue in [0u32, 1, 13, 255, 511, 1000, 1023] {
            for sfn in 0..1024u32 {
                assert_eq!(p.is_paging_frame(sfn, t, ue), is_paging_frame(sfn, off, t, n, ue), "T={t} N={n} ue={ue} sfn={sfn}");
            }
            assert_eq!(p.i_s(t, ue), paging_occasion_index(ue, n, ns));
            let i_s = p.i_s(t, ue);
            assert_eq!(p.occasions(i_s), paging_occasion_range(i_s, 3, 2, Some(&[0, 3, 6, 9])));
        }
        let q = PagingParams { first_pdcch_occasion: None, ..p.clone() };
        assert_eq!(q.occasions(1), paging_occasion_range(1, 3, 2, None));
    }
    // exactly N paging frames per cycle T, one every T/N frames
    let p = PagingParams { default_cycle: 64, n_div: 4, pf_offset: 1, ns: 2, first_pdcch_occasion: None, search_space_zero: false, ssb_count: 1, occasions_per_ssb: 1 };
    let frames: Vec<u32> = (0..64).filter(|f| p.is_paging_frame(*f, 64, 5)).collect();
    assert_eq!(frames.len(), 1);
    let all: usize = (0..16u32).map(|ue| (0..64u32).filter(|f| p.is_paging_frame(*f, 64, ue)).count()).sum();
    assert_eq!(all, 16);
    // T is the shortest of the UE specific values and the default
    assert_eq!(p.t(&[]), 64);
    assert_eq!(p.t(&[128, 32]), 32);
    assert_eq!(p.n(32), 8);
}

const S_TMSI: u64 = 0x0040_0000_1234; // set 1, pointer 0, 5G-TMSI 0x1234... (48 bits)

fn paging_params() -> PagingParams {
    PagingParams { default_cycle: 64, n_div: 4, pf_offset: 1, ns: 2, first_pdcch_occasion: None, search_space_zero: false, ssb_count: 2, occasions_per_ssb: 1 }
}

#[test]
fn pcch_records_are_dissected_and_matched_by_idle_and_inactive_ues() {
    let id = [0x01u8, 0x23, 0x45, 0x67, 0x89];
    let pcch = encode_pcch(&[(PageTarget::STmsi(S_TMSI), false), (PageTarget::STmsi(0xAAAA_BBBB_CCCC), true), (PageTarget::IRnti(id), false)]).unwrap();
    let t = dissect_ok("nr-rrc.pcch", &pcch);
    has(&t, &["pagingRecordList: 3 items", "ng-5G-S-TMSI", "fullI-RNTI", "accessType: non3GPP", "ng-5G-S-TMSI: 004000001234", "ng-5G-S-TMSI: aaaabbbbcccc", "fullI-RNTI: 0123456789"]);
    // IDLE UE with the matching 5G-S-TMSI: forwarded to NAS; the I-RNTI record is not for it
    let mut ue = PagingUe::new();
    ue.s_tmsi = Some(S_TMSI);
    ue.full_i_rnti = Some(id);
    assert_eq!(ue.on_pcch(&pcch).unwrap(), vec![PagingEvent::CnPaging { s_tmsi: S_TMSI, access_type: None, from_inactive: false }]);
    // access type is forwarded
    ue.s_tmsi = Some(0xAAAA_BBBB_CCCC);
    assert_eq!(ue.on_pcch(&pcch).unwrap(), vec![PagingEvent::CnPaging { s_tmsi: 0xAAAA_BBBB_CCCC, access_type: Some(0), from_inactive: false }]);
    // INACTIVE UE: matching fullI-RNTI -> resume (mt-Access); CN paging -> NAS and back to idle
    ue.state = PagingState::Inactive;
    ue.s_tmsi = Some(S_TMSI);
    assert_eq!(ue.on_pcch(&pcch).unwrap(), vec![PagingEvent::CnPaging { s_tmsi: S_TMSI, access_type: None, from_inactive: true }, PagingEvent::RanPaging { resume_cause: RESUME_CAUSE_MT_ACCESS }]);
    ue.access_identities = vec![1];
    assert_eq!(ue.resume_cause(), 9, "AI 1: mps-PriorityAccess");
    ue.access_identities = vec![2];
    assert_eq!(ue.resume_cause(), 10, "AI 2: mcs-PriorityAccess");
    ue.access_identities = vec![12];
    assert_eq!(ue.resume_cause(), 1, "AI 11-15: highPriorityAccess");
    // an IDLE UE ignores RAN paging records; an unknown identity is ignored
    let mut idle = PagingUe::new();
    idle.s_tmsi = Some(5);
    idle.full_i_rnti = Some(id);
    assert!(idle.on_pcch(&pcch).unwrap().is_empty());
    // malformed input: truncated and garbage PCCH are errors, never a panic
    for n in 0..pcch.len() {
        let _ = idle.on_pcch(&pcch[..n]);
    }
    assert!(idle.on_pcch(&[]).is_err());
    assert!(idle.on_pcch(&[0xff; 3]).is_err() || idle.on_pcch(&[0xff; 3]).unwrap().is_empty());
}

#[test]
fn short_messages_and_dci_1_0_p_rnti_fields() {
    let mut ue = PagingUe::new();
    assert_eq!(ue.on_short_message(0b1000_0000), vec![PagingEvent::SystemInfoModification]);
    assert_eq!(ue.on_short_message(0b0100_0000), vec![PagingEvent::EtwsCmas]);
    assert_eq!(ue.on_short_message(0b1100_1000), vec![PagingEvent::SystemInfoModification, PagingEvent::EtwsCmas, PagingEvent::AdaptiveRaResources]);
    assert!(ue.on_short_message(0b0011_0111).is_empty(), "bits 3, 4, 6-8 are not acted on / ignored");
    for (s, sm, bits) in [(true, false, 0b01u8), (false, true, 0b10), (true, true, 0b11)] {
        assert_eq!(encode_short_message_indicator(s, sm), bits);
        assert_eq!(short_message_indicator(bits), (s, sm));
    }
    assert_eq!(short_message_indicator(0b00), (false, false));
    // the DCI field layout of WP-04 carries the two fields
    use crate::phy::dci_formats::sched::{layout_dci_1_0, Dci10Rnti, FallbackConfig};
    let l = layout_dci_1_0(FallbackConfig { n_rb: 48, channel_access_bits: 0 }, Dci10Rnti::PRnti { trs_bits: 0 }, None).unwrap();
    let bits = l.pack(&[("short_message_indicator", 0b11), ("short_messages", 0x80)]).unwrap();
    let v = l.unpack(&bits).unwrap();
    assert_eq!((v.get("short_message_indicator"), v.get("short_messages")), (Some(3), Some(0x80)));
}

struct Host {
    cn: Vec<(u64, Option<u8>, bool)>,
    ran: Vec<u32>,
    si: Vec<u32>,
}

impl IdleHost for Host {
    fn paged_by_cn(&mut self, s_tmsi: u64, access_type: Option<u8>, from_inactive: bool) {
        self.cn.push((s_tmsi, access_type, from_inactive));
    }
    fn paged_by_ran(&mut self, resume_cause: u32) {
        self.ran.push(resume_cause);
    }
    fn si_modification(&mut self, at_frame: u32) {
        self.si.push(at_frame);
    }
}

fn tai() -> ([u8; 3], [u8; 3]) {
    ([0x00, 0xf1, 0x10], [0, 1, 2])
}

fn ngap_paging_bytes(s_tmsi: u64, tacs: &[[u8; 3]], drx: Option<u16>) -> Vec<u8> {
    use crate::ngap::msg::{five_g_s_tmsi, paging};
    let tmsi = (s_tmsi & 0xffff_ffff) as u32;
    let ptr = ((s_tmsi >> 32) & 0x3f) as u8;
    let set = ((s_tmsi >> 38) & 0x3ff) as u16;
    crate::ngap::pdu::encode(&paging(five_g_s_tmsi(set, ptr, tmsi), tacs.iter().map(|t| (tai().0, *t)).collect(), drx, Some(3), None)).unwrap()
}

#[test]
fn ngap_paging_is_dissected_filtered_by_tai_and_scheduled_on_the_ue_paging_occasion() {
    let bytes = ngap_paging_bytes(S_TMSI, &[[0, 1, 2], [0, 1, 3]], Some(1));
    if tshark_available() {
        crate::ngap::oracle::check("wp18_paging", &bytes, &[("ngap.fiveG_TMSI", "4660"), ("ngap.tAC", "258"), ("ngap.tAC", "259"), ("ngap.PagingDRX", "1"), ("ngap.PagingPriority", "3")]);
    } else {
        eprintln!("SKIP: tshark/text2pcap not installed");
    }
    let p = decode_ngap_paging(&bytes, tai()).unwrap().unwrap();
    assert_eq!((p.s_tmsi, p.drx_frames, p.priority), (S_TMSI, Some(64), Some(3)));
    assert_eq!(decode_ngap_paging(&bytes, (tai().0, [0, 9, 9])).unwrap(), None, "TAI list does not cover the cell");
    assert!(decode_ngap_paging(&bytes[..bytes.len() - 3], tai()).is_err() || decode_ngap_paging(&bytes[..bytes.len() - 3], tai()).unwrap().is_none());
    assert!(decode_ngap_paging(&[], tai()).is_err());
    // gNB schedules the Paging at the UE's PF/PO only
    let mut g = PagingGnb::new(paging_params(), tai());
    assert!(g.on_ngap_paging(&bytes).unwrap());
    assert!(!g.on_ngap_paging(&ngap_paging_bytes(S_TMSI, &[[0, 9, 9]], None)).unwrap());
    assert_eq!(g.pending(), 1);
    let ue_id = ue_id(S_TMSI);
    let t = paging_params().t(&[64]);
    let (pf, i_s) = paging_params().next_po(0, t, ue_id);
    let mut tx = Vec::new();
    for f in 0..200 {
        for x in g.tick(f) {
            tx.push(x);
        }
    }
    assert_eq!(tx.len(), 1, "sent once");
    assert_eq!((tx[0].frame, tx[0].i_s, tx[0].indicator), (pf, i_s, 0b01));
    assert_eq!(tx[0].occasions, paging_params().occasions(i_s));
    assert_eq!(tx[0].paged, vec![PageTarget::STmsi(S_TMSI)]);
    assert_eq!(g.pending(), 0);
    // the UE (IdleUe) decodes it and calls the host
    let mut ue = IdleUe::new();
    ue.params = Some(paging_params());
    ue.set_nas_identity(Some(S_TMSI), Some(64));
    assert_eq!(ue.next_paging_occasion(0), Some((pf, i_s)));
    let mut h = Host { cn: vec![], ran: vec![], si: vec![] };
    assert!(ue.on_paging_dci(tx[0].indicator, tx[0].short_message, tx[0].frame, &mut h), "PDSCH with Paging follows");
    ue.on_pcch(tx[0].pcch.as_ref().unwrap(), tx[0].frame, &mut h);
    assert_eq!(h.cn, vec![(S_TMSI, None, false)]);
    // another UE with a different PO does not see it in this frame
    let other = (0..1024u64).find(|o| !paging_params().is_paging_frame(pf, 64, ue_id_of(*o)) || paging_params().i_s(64, ue_id_of(*o)) != i_s).unwrap();
    assert_ne!((ue_id_of(other), true), (ue_id, false));
}

fn ue_id_of(x: u64) -> u32 {
    super::paging::ue_id(x)
}

#[test]
fn ran_paging_of_inactive_ue_and_si_change_short_message() {
    let id = [9u8, 8, 7, 6, 5];
    let mut g = PagingGnb::new(paging_params(), tai());
    // inactive UE: RAN paging cycle rf32 -> T = 32; PO from its 5G-S-TMSI
    g.page_inactive(id, S_TMSI, 32);
    let mut pcch = None;
    let mut when = 0;
    for f in 0..100 {
        for x in g.tick(f) {
            when = x.frame;
            pcch = x.pcch;
        }
    }
    let t = paging_params().t(&[32]);
    assert_eq!(t, 32);
    assert_eq!(when, paging_params().next_po(0, 32, ue_id(S_TMSI)).0);
    let mut ue = IdleUe::new();
    ue.set_nas_identity(Some(S_TMSI), None);
    ue.set_state(PagingState::Inactive, Some(id), Some(32));
    assert_eq!(ue.ue_drx, vec![32]);
    ue.params = Some(paging_params());
    assert_eq!(ue.next_paging_occasion(0).unwrap().0, when);
    let mut h = Host { cn: vec![], ran: vec![], si: vec![] };
    ue.on_pcch(&pcch.unwrap(), when, &mut h);
    assert_eq!(h.ran, vec![RESUME_CAUSE_MT_ACCESS]);
    assert!(h.cn.is_empty());
    // SI modification: Short Message in every PO of every PF until the boundary, none after
    let mut g = PagingGnb::new(paging_params(), tai());
    g.announce_si_modification(256);
    let mut seen = 0;
    for f in 0..300 {
        for x in g.tick(f) {
            assert!(f < 256, "no short message after the modification period boundary");
            assert_eq!((x.indicator, x.short_message, x.pcch.is_none()), (0b10, 0x80, true));
            seen += 1;
        }
    }
    // N = 16 paging frames per T = 64? (64 / 4 = 16 frames/ cycle is N, each with Ns = 2 POs)
    let n = paging_params().n(64) as usize;
    assert_eq!(seen, n * 2 * 4, "N paging frames x Ns POs in each of the 4 cycles of 256 frames");
    // the UE reacts: re-acquire from the next modification period
    let mut ue = IdleUe::new();
    ue.bcch_modification_period = Some(256);
    let mut h = Host { cn: vec![], ran: vec![], si: vec![] };
    ue.on_paging_dci(0b10, 0x80, 300, &mut h);
    assert_eq!(h.si, vec![512]);
    // a Paging message and a short message in the same PO use indicator 11
    let mut g = PagingGnb::new(paging_params(), tai());
    g.announce_si_modification(10_000);
    g.on_ngap_paging(&ngap_paging_bytes(S_TMSI, &[[0, 1, 2]], None)).unwrap();
    let (pf, i_s) = paging_params().next_po(0, 64, ue_id(S_TMSI));
    let mut both = None;
    for f in 0..=pf {
        for x in g.tick(f) {
            if x.frame == pf && x.i_s == i_s {
                both = Some(x);
            }
        }
    }
    let b = both.unwrap();
    assert_eq!((b.indicator, b.short_message, b.pcch.is_some()), (0b11, 0x80, true));
}

#[test]
fn many_pages_share_a_po_and_are_capped_at_32_records() {
    let mut g = PagingGnb::new(PagingParams { default_cycle: 32, n_div: 1, pf_offset: 0, ns: 1, ..paging_params() }, tai());
    for k in 0..40u64 {
        g.on_ngap_paging(&ngap_paging_bytes(k * 1024, &[[0, 1, 2]], None)).unwrap();
    }
    let a = g.tick(0);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].paged.len(), MAX_RECORDS);
    assert_eq!(g.pending(), 8);
    let b = g.tick(32);
    assert_eq!(b[0].paged.len(), 8);
    let t = dissect_ok("nr-rrc.pcch", a[0].pcch.as_ref().unwrap());
    has(&t, &["pagingRecordList: 32 items"]);
}

// ------------------------------------------------------------------ RRC INACTIVE: RAN paging and RRCResume

mod inactive {
    use super::*;
    use crate::rrc_proc::cap::UeCapability;
    use crate::rrc_proc::config::BearerProfile;
    use crate::rrc_proc::gnb::{CcchOutcome, DrbSpec, GnbCell, ReconfigRequest, ReleaseRequest, RrcGnb};
    use crate::rrc_proc::types::{ReleaseCause, RrcState, UeAction, UeTimerConfig, UpperIndication};
    use crate::rrc_proc::ue::{CellInfo, ConnContext, RrcUe};

    const CELL: GnbCell = GnbCell { pci: 321, cell_identity: 0x1_2345_6789, arfcn_dl: 642_000 };
    const FULL_I_RNTI: [u8; 5] = [0x12, 0x34, 0x56, 0x78, 0x9a];

    fn k_gnb() -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        k
    }

    /// UE and gNB in RRC_INACTIVE (suspended with fullI-RNTI), UE at `now` = 10_060 ms.
    fn suspended() -> (RrcUe, RrcGnb) {
        let ctx = ConnContext { c_rnti: 0x4601, pci: CELL.pci, cell_identity: CELL.cell_identity, arfcn_dl: CELL.arfcn_dl };
        let mut ue = RrcUe::new(UeCapability::lab_handheld(), BearerProfile::drb_bearer_v1(), UeTimerConfig::lab());
        ue.connection_request(0).unwrap();
        ue.on_rrc_setup(100);
        ue.set_cell_context(ctx);
        let mut gnb = RrcGnb::new(CELL, ctx.c_rnti);
        gnb.on_rrc_setup_complete();
        ue.set_as_security(k_gnb(), 2, 2, Some([9; 32]));
        gnb.set_security(k_gnb(), 2, 2, Some([9; 32]));
        let req = ReconfigRequest { add_srb2: true, add_drbs: vec![DrbSpec { drb_id: 1, pdu_session_id: 1, qfi: 1, lcid: 4 }], nas: vec![crate::rrc::oracle::VALID_NAS.to_vec()], ..Default::default() };
        let pdu = gnb.reconfigure(&req).unwrap();
        let a = ue.on_dl_dcch(200, &pdu, true).unwrap().unwrap();
        for x in a {
            if let UeAction::SendDcch(b) = x {
                gnb.on_ul_dcch(&b).unwrap();
            }
        }
        let rel = gnb.release(&ReleaseRequest::Suspend { full_i_rnti: FULL_I_RNTI, ran_paging_cycle: 1, t380_index: None, wait_time_s: None }).unwrap();
        ue.on_dl_dcch(10_000, &rel, true).unwrap();
        ue.tick(10_060);
        assert_eq!(ue.state(), RrcState::Inactive);
        (ue, gnb)
    }

    fn cell_ok() -> CellInfo {
        CellInfo { pci: CELL.pci, cell_identity: CELL.cell_identity, arfcn_dl: CELL.arfcn_dl, suitable: true }
    }

    #[test]
    fn ran_paging_resumes_the_inactive_ue_with_mt_access() {
        let (mut rrc, mut gnb) = suspended();
        let ictx = rrc.inactive_context().unwrap();
        let (full, cycle) = (ictx.full_i_rnti.clone(), ictx.ran_paging_cycle);
        assert_eq!(full, FULL_I_RNTI);
        assert_eq!(cycle, 1, "ran-PagingCycle rf64");
        // idle-mode layer of the UE: INACTIVE with the stored I-RNTI; the PO comes from the 5G-S-TMSI
        let mut ue = IdleUe::new();
        ue.params = Some(paging_params());
        ue.set_nas_identity(Some(S_TMSI), None);
        let mut i_rnti = [0u8; 5];
        i_rnti.copy_from_slice(&full);
        ue.set_state(PagingState::Inactive, Some(i_rnti), Some(64));
        // network: RAN paging at the UE's PO (T = min(rf64, default rf64))
        let mut g = PagingGnb::new(paging_params(), tai());
        g.page_inactive(i_rnti, S_TMSI, 64);
        let (pf, _) = ue.next_paging_occasion(3).unwrap();
        let mut tx = None;
        for f in 3..200 {
            if let Some(x) = g.tick(f).pop() {
                tx = Some(x);
                break;
            }
        }
        let tx = tx.unwrap();
        assert_eq!(tx.frame, pf, "paged exactly in the PO the UE monitors");
        let t = dissect_ok("nr-rrc.pcch", tx.pcch.as_ref().unwrap());
        has(&t, &["fullI-RNTI: 123456789a"]);
        let mut h = Host { cn: vec![], ran: vec![], si: vec![] };
        ue.on_pcch(tx.pcch.as_ref().unwrap(), tx.frame, &mut h);
        assert_eq!(h.ran, vec![RESUME_CAUSE_MT_ACCESS]);
        // RRC: resume with that cause (UE time: the paging frame in ms)
        let now = 20_000 + u64::from(tx.frame) * 10;
        let a = rrc.request_resume(now, h.ran[0], false, cell_ok()).unwrap();
        let ccch = a.iter().find_map(|x| if let UeAction::SendCcch(b) = x { Some(b.clone()) } else { None }).unwrap();
        let t = dissect_ok("nr-rrc.ul.ccch", &ccch);
        has(&t, &["rrcResumeRequest", "resumeCause: mt-Access"]);
        let (_, body) = crate::rrc_proc::msg::peek_ul_ccch(&ccch).unwrap();
        let r = body.get("rrcResumeRequest").unwrap();
        let outcome = gnb.on_resume_request(r.get("resumeIdentity").unwrap().octets().unwrap(), r.get("resumeMAC-I").unwrap().octets().unwrap(), (0x4601, CELL.pci)).unwrap();
        let CcchOutcome::Accept { pdu } = outcome else { panic!("resume accepted") };
        let a = rrc.on_dl_dcch(now + 40, &pdu, true).unwrap().unwrap();
        assert_eq!(rrc.state(), RrcState::Connected);
        assert!(a.contains(&UeAction::Indicate(UpperIndication::ConnectionResumed)));
        assert_eq!(rrc.security().unwrap().k_gnb, gnb.security().unwrap().k_gnb);
    }

    #[test]
    fn cn_paging_of_an_inactive_ue_informs_nas_and_releases_the_inactive_context() {
        let (mut rrc, _gnb) = suspended();
        let mut ue = IdleUe::new();
        ue.params = Some(paging_params());
        ue.set_nas_identity(Some(S_TMSI), None);
        ue.set_state(PagingState::Inactive, Some(FULL_I_RNTI), Some(64));
        let pcch = encode_pcch(&[(PageTarget::STmsi(S_TMSI), false)]).unwrap();
        let mut h = Host { cn: vec![], ran: vec![], si: vec![] };
        ue.on_pcch(&pcch, 5, &mut h);
        assert_eq!(h.cn, vec![(S_TMSI, None, true)], "forwarded to upper layers");
        assert!(h.ran.is_empty());
        // 5.3.2.3: perform the actions upon going to RRC_IDLE with release cause 'other'
        let a = rrc.go_idle(30_000, ReleaseCause::Other, None, None, true);
        assert_eq!(rrc.state(), RrcState::Idle);
        assert!(rrc.inactive_context().is_none());
        assert!(a.contains(&UeAction::Indicate(UpperIndication::ConnectionReleased(ReleaseCause::Other))));
        ue.set_state(PagingState::Idle, None, None);
        assert!(ue.paging.full_i_rnti.is_none());
        assert!(ue.ue_drx.is_empty());
    }
}

/// TS 38.304 V19.3.0 5.2.4.2 for a UE camping on an NTN cell: location-based (distanceThresh in 50 m steps from SIB19,
/// distance to the reference location) and time-based (t-Service) measurement initiation, hand-computed outcomes.
#[test]
fn ntn_location_and_time_based_measurement_initiation() {
    use super::reselect::NtnMeasContext;
    let rf = UeRfParams::default();
    // SIntraSearchP 20 dB; serving at -90 dBm (Srxlev 34): above the threshold, so the location rule decides
    let r = Reselector::new(serving_freq(20.0, 0), 1, vec![], rf, 0);
    let near = NtnMeasContext { distance_thresh: Some(100), distance_to_reference_m: Some(4_999.0), supports_location_based: true, ..Default::default() };
    let far = NtnMeasContext { distance_to_reference_m: Some(5_000.0), ..near };
    assert!(!r.needs_ntn(&m(630000, 1, -90.0), 5000, &near).intra_freq, "closer than 100 x 50 m: may not measure");
    assert!(r.needs_ntn(&m(630000, 1, -90.0), 5000, &far).intra_freq, "at/after distanceThresh: shall measure");
    // without UE support or without its location the rule falls back to 'may not perform'
    let unsupported = NtnMeasContext { supports_location_based: false, ..far };
    assert!(!r.needs_ntn(&m(630000, 1, -90.0), 5000, &unsupported).intra_freq);
    let no_fix = NtnMeasContext { distance_to_reference_m: None, ..far };
    assert!(!r.needs_ntn(&m(630000, 1, -90.0), 5000, &no_fix).intra_freq);
    // below SIntraSearchP the UE measures whatever the distance
    assert!(r.needs_ntn(&m(630000, 1, -105.0), 5000, &near).intra_freq);
    // higher-priority frequencies are always measured
    assert!(r.needs_ntn(&m(630000, 1, -90.0), 5000, &near).higher_priority_inter_freq);
    // t-Service at 10 s, UE starts 2 s before (implementation choice): at 5 s the location rule still decides, at 8 s every
    // measurement is performed regardless of distance and thresholds
    let ts = NtnMeasContext { t_service_ms: Some(10_000), supports_time_based: true, measure_before_t_service_ms: 2_000, ..near };
    assert!(!r.needs_ntn(&m(630000, 1, -90.0), 5_000, &ts).intra_freq);
    let n = r.needs_ntn(&m(630000, 1, -90.0), 8_000, &ts);
    assert!(n.intra_freq && n.equal_or_lower_inter_freq);
    let no_time = NtnMeasContext { supports_time_based: false, ..ts };
    assert!(!r.needs_ntn(&m(630000, 1, -90.0), 8_000, &no_time).intra_freq);
}

/// The typed SIB1 decoder (`decode_bcch_dl_sch_sib1`, used by the gNB and the UE for the initial BWPs) reads uac-BarringInfo
/// back as the encoder wrote it (before: "UAC-BarringInfo in SIB1" unsupported, so a cell broadcasting UAC lost its initial
/// BWP), and the fields after it (useFullResumeID absent here) stay aligned: the generic engine agrees on the whole SIB1.
#[test]
fn typed_sib1_decoder_reads_uac_barring_info() {
    let mut cfg = idle_cfg();
    cfg.si_scheduling = None; // SI-RequestConfig is outside the typed decoder's profile (the generic engine reads it)
    let mut implicit = vec![1u8; 63];
    implicit[6] = 2;
    let uac = Sib1UacBarringInfo {
        barring_for_common: Some(vec![Sib1UacBarringPerCategory { access_category: 7, barring_info_set_index: 2 }, Sib1UacBarringPerCategory { access_category: 3, barring_info_set_index: 1 }]),
        barring_per_plmn: Some(vec![
            Sib1UacBarringPerPlmn { plmn_identity_index: 1, barring_list: Some(Sib1UacBarringListType::Implicit(implicit)) },
            Sib1UacBarringPerPlmn { plmn_identity_index: 2, barring_list: Some(Sib1UacBarringListType::Explicit(vec![Sib1UacBarringPerCategory { access_category: 9, barring_info_set_index: 1 }])) },
            Sib1UacBarringPerPlmn { plmn_identity_index: 3, barring_list: None },
        ]),
        barring_info_set_list: vec![
            Sib1UacBarringInfoSet { barring_factor: Sib1UacBarringFactor::P50, barring_time: Sib1UacBarringTime::S16, barring_for_access_identity: [false, true, false, false, false, false, true] },
            Sib1UacBarringInfoSet { barring_factor: Sib1UacBarringFactor::P00, barring_time: Sib1UacBarringTime::S4, barring_for_access_identity: [false; 7] },
        ],
        access_category1_selection_assistance: Some(Sib1UacAccessCategory1SelectionInfo::IndividualPlmnList(vec![Sib1UacAccessCategory1Selection::A, Sib1UacAccessCategory1Selection::C])),
    };
    for u in [cfg.uac_barring.clone().unwrap(), uac] {
        cfg.uac_barring = Some(u.clone());
        let (bytes, v) = sib1(&cfg, 1, 1);
        let d = decode_bcch_dl_sch_sib1(&UperBitString { bytes: bytes.clone(), bit_len: bytes.len() * 8 }).expect("typed decoder accepts UAC");
        assert_eq!(d.uac_barring_info.as_ref(), Some(&u));
        assert!(d.serving_cell_config_common.is_some() && d.ue_timers_and_constants.is_some() == cfg.ue_timers.is_some());
        assert!(crate::ue_modem::sib1_initial_bwps(&bytes).is_some(), "initial BWPs of a SIB1 with UAC");
        assert!(UacInfo::from_sib1(&v).is_some(), "generic engine reads the same uac-BarringInfo");
    }
}
