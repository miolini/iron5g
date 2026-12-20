//! UE-NR-Capability (WP-08): 1000-value round-trip fuzz, tshark `nr-rrc`
//! fuzz over the same type, an explicit mandatory-fields value test, and the
//! container carried inside a UECapabilityInformation.

use super::engine::*;
use super::messages::*;
use super::oracle::*;
use super::ue_cap::*;

#[test]
fn ue_nr_capability_round_trip_fuzz_1000() {
    fuzz_round_trip(&UE_NR_CAPABILITY, 1000, 0x0CA9).unwrap();
}

#[test]
fn ue_nr_capability_tshark_fuzz() {
    // Wireshark 4.6.9 knows RLC-Parameters through Rel-18; the Rel-19 group is
    // decoded as an unknown extension (no malformed flag) but its names are absent.
    let r19 = ["remainingTimeBasedRetransmission-r19", "remainingTimeBasedPolling-r19", "rxRLC-Discard-r19", "txRLC-StopReTxDiscardedSDU-r19"];
    tshark_fuzz("nr-rrc.ue_nr_cap", &UE_NR_CAPABILITY, 300, 0xCA9, &r19).unwrap();
}

fn mandatory_only() -> V {
    let rohc = ["profile0x0000", "profile0x0001", "profile0x0002", "profile0x0003", "profile0x0004", "profile0x0006", "profile0x0101", "profile0x0102", "profile0x0103", "profile0x0104"];
    V::seq(vec![
        ("accessStratumRelease", V::Enum(3)),
        (
            "pdcp-Parameters",
            V::seq(vec![
                ("supportedROHC-Profiles", V::seq(rohc.iter().map(|n| (*n, V::Bool(false))).collect())),
                ("maxNumberROHC-ContextSessions", V::Enum(0)),
            ]),
        ),
        ("phy-Parameters", V::seq(vec![])),
        (
            "rf-Parameters",
            V::seq(vec![("supportedBandListNR", V::List(vec![V::seq(vec![("bandNR", V::Int(48))])]))]),
        ),
    ])
}

#[test]
fn ue_nr_capability_mandatory_fields_value_test() {
    let v = mandatory_only();
    let (bytes, _) = encode(&UE_NR_CAPABILITY, &v).unwrap();
    assert_eq!(decode(&UE_NR_CAPABILITY, &bytes).unwrap(), v);
    let Some(t) = tshark_text("nr-rrc.ue_nr_cap", &bytes) else { return };
    compare(&UE_NR_CAPABILITY, &v, &t, &[]).unwrap();
    for e in ["accessStratumRelease: rel18", "maxNumberROHC-ContextSessions: cs2", "bandNR: 48", "profile0x0104: False"] {
        assert!(t.contains(e), "{e}\n{t}");
    }
}

#[test]
fn ue_capability_information_carries_ue_nr_capability() {
    let mut v = mandatory_only();
    if let V::Seq(f) = &mut v {
        f.push(("rlc-Parameters", V::seq(vec![("am-WithShortSN", V::Enum(0)), ("um-WithLongSN", V::Enum(0))])));
        f.push(("mac-Parameters", V::seq(vec![("mac-ParametersCommon", V::seq(vec![("lcp-Restriction", V::Enum(0))]))])));
        f.push(("nonCriticalExtension", V::seq(vec![("inactiveState", V::Enum(0)), ("nonCriticalExtension", V::seq(vec![("sdap-Parameters", V::seq(vec![("as-ReflectiveQoS", V::Enum(0))]))]))])));
    }
    // field order matters for the encoder: rebuild in schema order
    let order = ["accessStratumRelease", "pdcp-Parameters", "rlc-Parameters", "mac-Parameters", "phy-Parameters", "rf-Parameters", "nonCriticalExtension"];
    if let V::Seq(f) = &mut v {
        f.sort_by_key(|(n, _)| order.iter().position(|o| o == n).unwrap());
    }
    let (cap, _) = encode(&UE_NR_CAPABILITY, &v).unwrap();
    let info = V::seq(vec![(
        "ue-CapabilityRAT-ContainerList",
        V::List(vec![V::seq(vec![("rat-Type", V::Enum(0)), ("ue-CapabilityRAT-Container", V::Octets(cap))])]),
    )]);
    let msg = V::seq(vec![(
        "message",
        V::choice("c1", V::choice("ueCapabilityInformation", V::seq(vec![("rrc-TransactionIdentifier", V::Int(1)), ("criticalExtensions", V::choice("ueCapabilityInformation", info))]))),
    )]);
    let (b, _) = encode(&UL_DCCH_MESSAGE, &msg).unwrap();
    let Some(t) = tshark_text("nr-rrc.ul.dcch", &b) else { return };
    for e in ["ueCapabilityInformation", "UE-NR-Capability", "accessStratumRelease: rel18", "am-WithShortSN: supported", "inactiveState: supported", "as-ReflectiveQoS: true", "lcp-Restriction: supported"] {
        assert!(t.contains(e), "{e}\n{t}");
    }
}

/// FreqBandList is SIZE (1..maxBandsMRDC) with maxBandsMRDC = 1280 (not
/// maxBands = 1024): the size determinant is 11 bits, visible only with
/// lists longer than 1024 or with an independent decoder behind the list.
#[test]
fn freq_band_list_bound_is_max_bands_mrdc() {
    let item = |b| V::choice("bandInformationNR", V::seq(vec![("bandNR", V::Int(b))]));
    for n in [1usize, 1024, 1025, 1280] {
        let v = V::List((0..n).map(|i| item(1 + (i % 1024) as i64)).collect());
        let (bytes, _) = encode(&FREQ_BAND_LIST, &v).unwrap();
        assert_eq!(decode(&FREQ_BAND_LIST, &bytes).unwrap(), v);
    }
    assert!(encode(&FREQ_BAND_LIST, &V::List((0..1281).map(|_| item(1)).collect())).is_err());
    // the size determinant is 11 bits: n = 3 encodes (n-1) = 2 in 11 bits, then the first item's choice bit
    let (b, _) = encode(&FREQ_BAND_LIST, &V::List(vec![item(1), item(1), item(1)])).unwrap();
    assert_eq!(b[0], 0x00);
    assert_eq!((u16::from(b[0]) << 8 | u16::from(b[1])) >> 5, 2);
}

#[test]
#[ignore]
fn scratch_t310() {
    use super::ies_cell::CELL_GROUP_CONFIG;
    for idx in [6u32, 7, 8] {
        let rlf = V::choice("setup", V::seq(vec![("t310", V::Enum(idx)), ("n310", V::Enum(1)), ("n311", V::Enum(2))]));
        let v = V::seq(vec![("cellGroupId", V::Int(0)), ("spCellConfig", V::seq(vec![("rlf-TimersAndConstants", rlf)]))]);
        let (b, _) = encode(&CELL_GROUP_CONFIG, &v).unwrap();
        match dissect("nr-rrc.cellgroupconfig_msg", &[b]) {
            Ok(t) => println!("T310 idx {idx}: {:?}", t[0].lines().filter(|l| l.contains("t310") || l.contains("n310") || l.contains("n311")).collect::<Vec<_>>()),
            Err(e) => println!("T310 idx {idx}: ERR {}", e.lines().take(3).collect::<Vec<_>>().join("|")),
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
