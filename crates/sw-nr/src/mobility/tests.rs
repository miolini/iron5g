use super::*;
use crate::rrc::engine::decode;
use crate::rrc::messages::{DL_DCCH_MESSAGE, UL_DCCH_MESSAGE};

/// Decode `pdu` with Wireshark's nr-rrc dissector (tools/tshark_decode.sh). `None` (test skipped) only when tshark or
/// text2pcap is not installed; malformed/expert findings fail the test.
pub(crate) fn tshark_rrc(dissector: &str, pdu: &[u8]) -> Option<String> {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/tshark_decode.sh");
    let hex: String = pdu.iter().map(|b| format!("{b:02x}")).collect();
    let out = std::process::Command::new("sh").arg(&script).arg(dissector).arg(&hex).output().ok()?;
    if out.status.code() == Some(2) {
        eprintln!("skipping tshark check: tshark not installed");
        return None;
    }
    assert!(out.status.success(), "tshark: malformed {dissector} {hex}: {}", String::from_utf8_lossy(&out.stderr));
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

fn has(text: &str, wants: &[&str]) {
    for w in wants {
        assert!(text.contains(w), "tshark output lacks {w:?}:\n{text}");
    }
}

#[test]
fn l3_filter_follows_the_formula_and_fc0_passes_through() {
    let mut f = L3Filter::new(4); // a = 1/2
    assert_eq!(f.update(-100.0), -100.0);
    assert_eq!(f.update(-90.0), -95.0);
    assert_eq!(f.update(-90.0), -92.5);
    let mut g = L3Filter::new(0); // a = 1
    g.update(-100.0);
    assert_eq!(g.update(-80.0), -80.0);
    let mut h = L3Filter::new(8); // a = 1/4
    h.update(0.0);
    assert!((h.update(8.0) - 2.0).abs() < 1e-12);
}

#[test]
fn l1_measurement_tracks_the_true_rsrp() {
    let mut rng = Rng::new(7);
    for true_dbm in [-70.0, -100.0, -110.0, -118.0] {
        let m: Vec<f64> = (0..20).map(|_| measure_cell_dbm(321, true_dbm, &mut rng)).collect();
        let mean = m.iter().sum::<f64>() / m.len() as f64;
        assert!((mean - true_dbm).abs() < 1.0, "true {true_dbm}: mean {mean}");
    }
}

fn run(spec: MeasSpec, steps: &[(u64, f64, f64)]) -> Vec<(u64, MeasReportValues)> {
    let mut e = MeasEngine::new(spec);
    steps.iter().filter_map(|&(t, s, n)| e.sample(t, (321, s), &[(322, n)]).map(|r| (t, r))).collect()
}

#[test]
fn a3_needs_offset_plus_hysteresis_held_for_ttt() {
    let spec = MeasSpec { filter_index: 0, ..MeasSpec::lab() }; // no filtering; offset 3 dB, hys 1 dB, TTT 160 ms
    // Neighbour 4.5 dB better: 4.5 - 1 > 3 holds from t = 0; report at the first sample >= 160 ms.
    let steps: Vec<_> = (0..10).map(|i| (i * 40, -100.0, -95.5)).collect();
    let r = run(spec, &steps);
    assert_eq!(r.len(), 1, "one report (reportAmount r1)");
    assert_eq!(r[0].0, 160);
    assert_eq!(r[0].1.serving.0, 321);
    assert_eq!(r[0].1.neighbours.iter().map(|n| n.0).collect::<Vec<_>>(), vec![322]);
    // 3.9 dB better: 3.9 - 1 = 2.9 < 3, never enters.
    let steps: Vec<_> = (0..20).map(|i| (i * 40, -100.0, -96.1)).collect();
    assert!(run(spec, &steps).is_empty());
    // A blip shorter than TTT does not report; the timer restarts after the leave condition.
    let mut steps: Vec<(u64, f64, f64)> = (0..3).map(|i| (i * 40, -100.0, -95.0)).collect();
    steps.extend((3..8).map(|i| (i * 40, -100.0, -104.0))); // leaving: n + hys < p + off
    steps.extend((8..11).map(|i| (i * 40, -100.0, -95.0)));
    assert!(run(spec, &steps).is_empty(), "two 120 ms blips, none reaches 160 ms");
    // Filtered: fc4 delays the entering condition by the filter's step response.
    let steps: Vec<_> = (0..30).map(|i| (i * 40, -100.0, -90.0)).collect();
    let filtered = run(MeasSpec::lab(), &steps);
    assert_eq!(filtered.len(), 1);
    assert!(filtered[0].0 >= 160);
}

#[test]
fn leaving_condition_cancels_the_pending_trigger_but_hysteresis_band_keeps_it() {
    let spec = MeasSpec { filter_index: 0, ..MeasSpec::lab() };
    // Inside the band (neither entering nor leaving): n - p = 3.5: entering needs > 4, leaving < 2.
    let mut steps: Vec<(u64, f64, f64)> = vec![(0, -100.0, -95.0), (40, -100.0, -95.0), (80, -100.0, -96.5), (120, -100.0, -96.5), (160, -100.0, -95.0)];
    // entering since 0; the in-band samples keep the timer; 160 ms reached at t = 160.
    assert_eq!(run(spec, &steps).len(), 1);
    steps[2].2 = -99.0; // leaving (n - p = 1 < 2) at t = 80: timer cleared, restarts at t = 160
    assert!(run(spec, &steps).is_empty());
}

#[test]
fn meas_config_survives_rrc_encoding_and_decodes_clean_in_tshark() {
    let spec = MeasSpec { meas_id: 5, a3: A3 { offset_half_db: -4, hysteresis_half_db: 3, ttt_ms: 320 }, filter_index: 6, max_report_cells: 3 };
    let pdu = meas_config_reconfiguration(&spec, 2).unwrap();
    assert_eq!(parse_meas_config(&pdu), Some(spec));
    assert!(decode(&DL_DCCH_MESSAGE, &pdu).is_ok());
    if let Some(t) = tshark_rrc("nr-rrc.dl.dcch", &pdu) {
        has(&t, &["rrcReconfiguration", "measConfig", "eventA3", "a3-Offset", "timeToTrigger: ms320", "measId: 5", "filterCoefficientRSRP: fc6"]);
    }
    let lab = meas_config_reconfiguration(&MeasSpec::lab(), 0).unwrap();
    assert_eq!(parse_meas_config(&lab), Some(MeasSpec::lab()));
    assert!(parse_meas_config(&[0x00]).is_none());
}

#[test]
fn measurement_report_round_trips_and_decodes_clean_in_tshark() {
    let r = MeasReportValues { meas_id: 1, serving: (321, rsrp_l3_index(-108.3)), neighbours: vec![(322, rsrp_l3_index(-104.1)), (323, rsrp_l3_index(-117.0))] };
    let pdu = encode_measurement_report(&r).unwrap();
    let (alt, body) = msg::peek_ul_dcch(&pdu).unwrap();
    assert_eq!(alt, "measurementReport");
    assert_eq!(MeasReportValues::from_ie(msg::crit_ies(&body, alt).unwrap()), Some(r.clone()));
    assert!((rsrp_index_dbm(r.neighbours[0].1) - (-105.0)).abs() < 1.0);
    assert!(decode(&UL_DCCH_MESSAGE, &pdu).is_ok());
    if let Some(t) = tshark_rrc("nr-rrc.ul.dcch", &pdu) {
        has(&t, &["measurementReport", "measId: 1", "physCellId: 321", "physCellId: 322", "physCellId: 323"]);
    }
}

#[test]
fn handover_command_carries_sync_c_rnti_t304_and_ncc() {
    let c = HoCommand { target_pci: 322, new_c_rnti: 0x4602, t304_ms: 1000, ncc: 1, cfra: None };
    let pdu = c.encode(1).unwrap();
    assert_eq!(HoCommand::parse(&pdu), Some((1, c)));
    // A plain reconfiguration is not a handover command.
    assert!(HoCommand::parse(&meas_config_reconfiguration(&MeasSpec::lab(), 0).unwrap()).is_none());
    assert!(HoCommand::parse(&[0xff, 0xff]).is_none());
    if let Some(t) = tshark_rrc("nr-rrc.dl.dcch", &pdu) {
        has(&t, &["rrcReconfiguration", "reconfigurationWithSync", "newUE-Identity: 17922", "t304: ms1000", "nextHopChainingCount: 1", "physCellId: 322"]);
    }
}

/// NTN-006 (5G session 10): a handover to an NTN cell carries the target NTN-Config in spCellConfigCommon (ntn-Config-r17 of
/// ServingCellConfigCommon); the no_std UE parser returns it with the reconfigurationWithSync (TS 38.331 5.3.5.5.2: T430 of the
/// target from its epochTime and ntn-UlSyncValidityDuration). Wireshark nr-rrc decodes the values; negative control below.
#[test]
fn handover_command_to_an_ntn_cell_carries_the_target_ntn_config() {
    use crate::rrc::ntn::{EpochTime, NtnConfig, UlSyncValidity};
    let c = HoCommand { target_pci: 7, new_c_rnti: 0x4777, t304_ms: 2000, ncc: 2, cfra: Some((0, 60)) };
    let ntn = NtnConfig { epoch_time: Some(EpochTime { sfn: 300, subframe: 4 }), ul_sync_validity: Some(UlSyncValidity::S20), kmac: Some(12), ..Default::default() };
    let pdu = c.encode_with_ntn(3, &ntn).unwrap();
    assert_eq!(HoCommand::parse(&pdu), Some((3, c)));
    let (tx, sync, got) = crate::rrc_proc::msg::parse_reconfiguration_with_sync(&pdu, 640_000).unwrap();
    assert_eq!((tx, sync.target_pci, sync.new_c_rnti, sync.t304_ms, sync.ncc, sync.cfra, sync.target_arfcn_dl), (3, 7, 0x4777, 2000, Some(2), Some((0, 60)), 640_000));
    assert_eq!(got.as_ref(), Some(&ntn));
    assert_eq!(HoCommand::target_ntn_config(&pdu), Some(ntn.clone()));
    // terrestrial target: no NTN-Config
    assert_eq!(crate::rrc_proc::msg::parse_reconfiguration_with_sync(&c.encode(3).unwrap(), 0).unwrap().2, None);
    if let Some(t) = tshark_rrc("nr-rrc.dl.dcch", &pdu) {
        has(&t, &["reconfigurationWithSync", "ntn-Config-r17", "sfn-r17: 300", "subFrameNR-r17: 4", "ntn-UlSyncValidityDuration-r17: s20", "kmac-r17: 12", "physCellId: 7"]);
        // negative control: another validity value is not what Wireshark decoded
        assert!(!t.contains("ntn-UlSyncValidityDuration-r17: s10"));
    }
}

#[test]
fn rf_scenario_has_a_crossover_between_the_cells() {
    let rf = RfScenario::two_cells(321, 322, 30.0);
    assert!(rf.rsrp_dbm(321, 0).unwrap() > rf.rsrp_dbm(322, 0).unwrap());
    let t_mid = 10_000; // 300 m: equal
    assert!((rf.rsrp_dbm(321, t_mid).unwrap() - rf.rsrp_dbm(322, t_mid).unwrap()).abs() < 1e-9);
    assert!(rf.rsrp_dbm(322, 19_000).unwrap() > rf.rsrp_dbm(321, 19_000).unwrap());
    assert!(rf.rsrp_dbm(999, 0).is_none());
}
