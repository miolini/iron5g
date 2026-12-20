//! Round-trip fuzz (1000 random valid values per top-level type) and tshark
//! `nr-rrc` oracle tests with value assertions.

use super::engine::*;
use super::messages::*;
use super::oracle::*;

/// (name, dissector, type, tshark value comparison fuzz count)
fn top_levels() -> Vec<(&'static str, &'static str, &'static Ty)> {
    vec![
        ("UL-CCCH", "nr-rrc.ul.ccch", &UL_CCCH_MESSAGE),
        ("UL-CCCH1", "nr-rrc.ul.ccch1", &UL_CCCH1_MESSAGE),
        ("DL-CCCH", "nr-rrc.dl.ccch", &DL_CCCH_MESSAGE),
        ("DL-DCCH", "nr-rrc.dl.dcch", &DL_DCCH_MESSAGE),
        ("UL-DCCH", "nr-rrc.ul.dcch", &UL_DCCH_MESSAGE),
        ("PCCH", "nr-rrc.pcch", &PCCH_MESSAGE),
        ("BCCH-BCH", "nr-rrc.bcch.bch", &BCCH_BCH_MESSAGE),
        ("BCCH-DL-SCH", "nr-rrc.bcch.dl.sch", &super::sibs::BCCH_DL_SCH_MESSAGE),
    ]
}

#[test]
fn top_level_round_trip_fuzz_1000() {
    for (name, _, ty) in top_levels() {
        fuzz_round_trip_pruned(ty, 1000, 0xC0FFEE).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

fn fuzz_round_trip_pruned(ty: &Ty, n: usize, seed: u64) -> Result<(), String> {
    fuzz_round_trip(ty, n, seed).map(|_| ())
}

/// Standalone IE types with their own tshark dissector (name, dissector, type).
fn ie_levels() -> Vec<(&'static str, &'static str, &'static Ty)> {
    use super::ies_cell::*;
    use super::ies_common::*;
    vec![
        ("RadioBearerConfig", "nr-rrc.radiobearerconfig", &RADIO_BEARER_CONFIG),
        ("CellGroupConfig", "nr-rrc.cellgroupconfig_msg", &CELL_GROUP_CONFIG),
        ("MeasConfig", "nr-rrc.measconfig_msg", &super::ies_meas::MEAS_CONFIG),
        ("SIB1", "nr-rrc.sib1", &super::sibs::SIB1),
        ("SIB2", "nr-rrc.sib2", &super::sibs::SIB2),
        ("SIB3", "nr-rrc.sib3", &super::sibs::SIB3),
        ("SIB6", "nr-rrc.sib6", &super::sibs::SIB6),
        ("SIB7", "nr-rrc.sib7", &super::sibs::SIB7),
        ("SIB8", "nr-rrc.sib8", &super::sibs::SIB8),
        ("SIB9", "nr-rrc.sib9", &super::sibs::SIB9),
    ]
}

#[test]
fn ie_round_trip_fuzz_1000() {
    for (name, _, ty) in ie_levels() {
        fuzz_round_trip(ty, 1000, 0xFACE).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn ie_tshark_fuzz() {
    for (name, d, ty) in ie_levels() {
        if !tshark_fuzz(d, ty, 80, 0xD00D, &[]).unwrap_or_else(|e| panic!("{name}: {e}")) {
            return;
        }
    }
}

#[test]
fn top_level_tshark_fuzz() {
    for (name, d, ty) in top_levels() {
        if !tshark_fuzz_avoid(d, ty, 200, 0xBEEF, &[], &["ueCapabilityInformation"]).unwrap_or_else(|e| panic!("{name}: {e}")) {
            return;
        }
    }
}

/// Print the tshark dissection of an encoded value (debug aid).
#[allow(dead_code)]
fn show(d: &str, ty: &Ty, v: &V) {
    let (b, _) = encode(ty, v).unwrap();
    let t = dissect(d, &[b]);
    match t {
        Ok(f) => println!("{}", f[0].lines().skip_while(|l| !l.starts_with("DLT:")).collect::<Vec<_>>().join("\n")),
        Err(e) => println!("ERR {e}"),
    }
}

#[test]
#[ignore]
fn scratch() {
    use super::ies_cell::*;
    let scc = V::seq(vec![
        (
            "initialDownlinkBWP",
            V::seq(vec![(
                "pdcch-Config",
                V::choice("setup", V::seq(vec![("controlResourceSetToReleaseList", V::List(vec![V::Int(1)]))])),
            )]),
        ),
        ("tag-Id", V::Int(2)),
    ]);
    let v = V::seq(vec![
        ("cellGroupId", V::Int(1)),
        ("spCellConfig", V::seq(vec![("spCellConfigDedicated", scc)])),
    ]);
    show("nr-rrc.cellgroupconfig_msg", &CELL_GROUP_CONFIG, &v);
}

#[test]
#[ignore]
fn scratch_meas() {
    use super::ies_meas::*;
    let q = |a, b, c| V::seq(vec![("rsrp", V::Bool(a)), ("rsrq", V::Bool(b)), ("sinr", V::Bool(c))]);
    let per = V::seq(vec![
        ("rsType", V::Enum(1)),
        ("reportInterval", V::Enum(9)),
        ("reportAmount", V::Enum(3)),
        ("reportQuantityCell", q(true, false, true)),
        ("maxReportCells", V::Int(3)),
        ("includeBeamMeasurements", V::Bool(true)),
        ("useAllowedCellList", V::Bool(false)),
    ]);
    let ev = V::seq(vec![
        (
            "eventId",
            V::choice(
                "eventA3",
                V::seq(vec![
                    ("a3-Offset", V::choice("rsrp", V::Int(-5))),
                    ("reportOnLeave", V::Bool(true)),
                    ("hysteresis", V::Int(3)),
                    ("timeToTrigger", V::Enum(5)),
                    ("useAllowedCellList", V::Bool(true)),
                ]),
            ),
        ),
        ("rsType", V::Enum(0)),
        ("reportInterval", V::Enum(2)),
        ("reportAmount", V::Enum(7)),
        ("reportQuantityCell", q(true, true, false)),
        ("maxReportCells", V::Int(4)),
        ("includeBeamMeasurements", V::Bool(false)),
    ]);
    let rc = |id, t, body| {
        V::seq(vec![
            ("reportConfigId", V::Int(id)),
            ("reportConfig", V::choice("reportConfigNR", V::seq(vec![("reportType", V::choice(t, body))]))),
        ])
    };
    let v = V::seq(vec![("reportConfigToAddModList", V::List(vec![rc(5, "periodical", per), rc(6, "eventTriggered", ev)]))]);
    show("nr-rrc.measconfig_msg", &MEAS_CONFIG, &v);
}

// ---- explicit value assertions for the messages WP-08 consumes ----

fn dcch_v(alt: &'static str, tx: Option<i64>, ies: V) -> V {
    let mut f = Vec::new();
    if let Some(t) = tx {
        f.push(("rrc-TransactionIdentifier", V::Int(t)));
    }
    f.push(("criticalExtensions", V::choice(alt, ies)));
    V::seq(vec![("message", V::choice("c1", V::choice(alt, V::seq(f))))])
}

/// Encode `v` as `ty`, require a clean tshark decode and that every named
/// leaf matches, then check each expected text fragment. Skips without tshark.
fn assert_tshark(d: &str, ty: &Ty, v: &V, expect: &[&str]) {
    let (bytes, _) = encode(ty, v).unwrap();
    assert_eq!(&decode(ty, &bytes).unwrap(), v, "round trip");
    let Some(t) = tshark_text(d, &bytes) else { return };
    compare(ty, v, &t, &[]).unwrap();
    for e in expect {
        assert!(t.contains(e), "tshark text lacks {e:?}:\n{t}");
    }
}

#[test]
fn rrc_reconfiguration_with_bearers_and_cell_group() {
    let cell_group = V::seq(vec![
        ("cellGroupId", V::Int(0)),
        ("rlc-BearerToAddModList", V::List(vec![V::seq(vec![
            ("logicalChannelIdentity", V::Int(4)),
            ("servedRadioBearer", V::choice("drb-Identity", V::Int(1))),
            ("rlc-Config", V::choice("am", V::seq(vec![
                ("ul-AM-RLC", V::seq(vec![("sn-FieldLength", V::Enum(0)), ("t-PollRetransmit", V::Enum(9)), ("pollPDU", V::Enum(4)), ("pollByte", V::Enum(10)), ("maxRetxThreshold", V::Enum(5))])),
                ("dl-AM-RLC", V::seq(vec![("sn-FieldLength", V::Enum(0)), ("t-Reassembly", V::Enum(11)), ("t-StatusProhibit", V::Enum(10))])),
            ]))),
        ])])),
        ("mac-CellGroupConfig", V::seq(vec![("skipUplinkTxDynamic", V::Bool(false))])),
        ("physicalCellGroupConfig", V::seq(vec![("pdsch-HARQ-ACK-Codebook", V::Enum(1))])),
    ]);
    let rbc = V::seq(vec![
        ("drb-ToAddModList", V::List(vec![V::seq(vec![
            ("cnAssociation", V::choice("sdap-Config", V::seq(vec![
                ("pdu-Session", V::Int(5)), ("sdap-HeaderDL", V::Enum(0)), ("sdap-HeaderUL", V::Enum(1)), ("defaultDRB", V::Bool(true)),
                ("mappedQoS-FlowsToAdd", V::List(vec![V::Int(1), V::Int(9)])),
            ]))),
            ("drb-Identity", V::Int(1)),
            ("pdcp-Config", V::seq(vec![("drb", V::seq(vec![
                ("discardTimer", V::Enum(7)), ("pdcp-SN-SizeUL", V::Enum(0)), ("pdcp-SN-SizeDL", V::Enum(0)),
                ("headerCompression", V::choice("notUsed", V::Null)),
            ])), ("t-Reordering", V::Enum(14))])),
        ])])),
        ("securityConfig", V::seq(vec![("securityAlgorithmConfig", V::seq(vec![("cipheringAlgorithm", V::Enum(2)), ("integrityProtAlgorithm", V::Enum(2))])), ("keyToUse", V::Enum(0))])),
    ]);
    let ies = V::seq(vec![
        ("radioBearerConfig", rbc),
        ("nonCriticalExtension", V::seq(vec![
            ("masterCellGroup", cell_group),
            ("dedicatedNAS-MessageList", V::List(vec![V::Octets(super::oracle::VALID_NAS.to_vec())])),
        ])),
    ]);
    let v = dcch_v("rrcReconfiguration", Some(2), ies);
    assert_tshark("nr-rrc.dl.dcch", &DL_DCCH_MESSAGE, &v, &[
        "c1: rrcReconfiguration", "rrc-TransactionIdentifier: 2", "drb-Identity: 1", "pdu-Session: 5", "cipheringAlgorithm: nea2",
        "t-PollRetransmit: ms50", "logicalChannelIdentity: 4", "DedicatedNAS-Message",
    ]);
}

#[test]
fn rrc_reconfiguration_complete_release_reestablishment_resume() {
    assert_tshark("nr-rrc.ul.dcch", &UL_DCCH_MESSAGE, &dcch_v("rrcReconfigurationComplete", Some(3), V::seq(vec![])), &["c1: rrcReconfigurationComplete", "rrc-TransactionIdentifier: 3"]);
    let rel = V::seq(vec![
        ("redirectedCarrierInfo", V::choice("nr", V::seq(vec![("carrierFreq", V::Int(632628)), ("ssbSubcarrierSpacing", V::Enum(1))]))),
        ("suspendConfig", V::seq(vec![
            ("fullI-RNTI", V::Bits(vec![0x12, 0x34, 0x56, 0x78, 0x9a], 40)), ("shortI-RNTI", V::Bits(vec![0xab, 0xcd, 0xef], 24)),
            ("ran-PagingCycle", V::Enum(1)), ("nextHopChainingCount", V::Int(3)),
        ])),
    ]);
    assert_tshark("nr-rrc.dl.dcch", &DL_DCCH_MESSAGE, &dcch_v("rrcRelease", Some(1), rel), &["c1: rrcRelease", "carrierFreq: 632628", "ran-PagingCycle: rf64", "nextHopChainingCount: 3", "fullI-RNTI: 123456789a"]);
    let reest = V::seq(vec![("nextHopChainingCount", V::Int(6))]);
    assert_tshark("nr-rrc.dl.dcch", &DL_DCCH_MESSAGE, &dcch_v("rrcReestablishment", Some(0), reest), &["c1: rrcReestablishment", "nextHopChainingCount: 6"]);
    let resume = V::seq(vec![("masterCellGroup", V::seq(vec![("cellGroupId", V::Int(0))])), ("fullConfig", V::Enum(0))]);
    assert_tshark("nr-rrc.dl.dcch", &DL_DCCH_MESSAGE, &dcch_v("rrcResume", Some(1), resume), &["c1: rrcResume", "fullConfig: true"]);
    let ccch = |alt: &'static str, ies: V| V::seq(vec![("message", V::choice("c1", V::choice(alt, V::seq(vec![(alt, ies)]))))]);
    let reest_req = V::seq(vec![
        ("ue-Identity", V::seq(vec![("c-RNTI", V::Int(0x4a5b)), ("physCellId", V::Int(321)), ("shortMAC-I", V::Bits(vec![0xde, 0xad], 16))])),
        ("reestablishmentCause", V::Enum(1)), ("spare", V::Bits(vec![0], 1)),
    ]);
    assert_tshark("nr-rrc.ul.ccch", &UL_CCCH_MESSAGE, &ccch("rrcReestablishmentRequest", reest_req), &["c-RNTI: 19035", "physCellId: 321", "reestablishmentCause: handoverFailure", "shortMAC-I: dead"]);
    let resume_req = V::seq(vec![
        ("resumeIdentity", V::Bits(vec![1, 2, 3], 24)), ("resumeMAC-I", V::Bits(vec![0xbe, 0xef], 16)), ("resumeCause", V::Enum(8)), ("spare", V::Bits(vec![0], 1)),
    ]);
    assert_tshark("nr-rrc.ul.ccch", &UL_CCCH_MESSAGE, &ccch("rrcResumeRequest", resume_req), &["resumeCause: rna-Update", "resumeMAC-I: beef"]);
    let resume_req1 = V::seq(vec![
        ("resumeIdentity", V::Bits(vec![1, 2, 3, 4, 5], 40)), ("resumeMAC-I", V::Bits(vec![0xbe, 0xef], 16)), ("resumeCause", V::Enum(4)), ("spare", V::Bits(vec![0], 1)),
    ]);
    let m1 = V::seq(vec![("message", V::choice("c1", V::choice("rrcResumeRequest1", V::seq(vec![("rrcResumeRequest1", resume_req1)]))))]);
    assert_tshark("nr-rrc.ul.ccch1", &UL_CCCH1_MESSAGE, &m1, &["resumeCause: mo-Data", "resumeIdentity: 0102030405"]);
}

#[test]
fn ue_capability_and_measurement_report() {
    let enquiry = V::seq(vec![("ue-CapabilityRAT-RequestList", V::List(vec![V::seq(vec![("rat-Type", V::Enum(0))]), V::seq(vec![("rat-Type", V::Enum(2))])]))]);
    assert_tshark("nr-rrc.dl.dcch", &DL_DCCH_MESSAGE, &dcch_v("ueCapabilityEnquiry", Some(1), enquiry), &["c1: ueCapabilityEnquiry", "rat-Type: nr", "rat-Type: eutra"]);
    let info = V::seq(vec![("ue-CapabilityRAT-ContainerList", V::List(vec![]))]);
    assert_tshark("nr-rrc.ul.dcch", &UL_DCCH_MESSAGE, &dcch_v("ueCapabilityInformation", Some(1), info), &["c1: ueCapabilityInformation"]);
    let q = |r, s| V::seq(vec![("rsrp", V::Int(r)), ("sinr", V::Int(s))]);
    let cell = |pci, r| V::seq(vec![("physCellId", V::Int(pci)), ("measResult", V::seq(vec![("cellResults", V::seq(vec![("resultsSSB-Cell", q(r, 60))]))]))]);
    let mr = V::seq(vec![
        ("measId", V::Int(7)),
        ("measResultServingMOList", V::List(vec![V::seq(vec![("servCellId", V::Int(0)), ("measResultServingCell", cell(11, 80)), ("measResultBestNeighCell", cell(12, 70))])])),
        ("measResultNeighCells", V::choice("measResultListNR", V::List(vec![cell(21, 65), cell(22, 55)]))),
    ]);
    assert_tshark("nr-rrc.ul.dcch", &UL_DCCH_MESSAGE, &dcch_v("measurementReport", None, V::seq(vec![("measResults", mr)])), &["c1: measurementReport", "measId: 7", "physCellId: 11", "physCellId: 22", "SS-RSRP < -76dBm (80)"]);
}
