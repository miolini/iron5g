//! WP-NTN08 tests: RAT-Information nR-GEO, NR NTN TAI Information, RAT restriction bits, AMF RAT type NR(GEO).
//!
//! Oracle: Wireshark's NGAP dissector (`oracle::check`: no malformed PDU, no expert finding, field values compared).
use super::aper::*;
use super::ids::*;
use super::msg::*;
use super::ntn::*;
use super::oracle;
use super::pdu::*;
use super::schema::*;

const P1: [u8; 3] = [0x00, 0xf1, 0x10];
const NAS_OK: [u8; 4] = [0x7e, 0x00, 0x5b, 0x01];
const GEO_TAC: [u8; 3] = [0x00, 0x00, 0x07];
const GEO_TAC2: [u8; 3] = [0x00, 0x00, 0x08];
const TN_TAC: [u8; 3] = [0x00, 0x00, 0x01];

fn plmns() -> Vec<V> {
    vec![broadcast_plmn_item(P1, &[(1, Some([0, 0, 1]))])]
}

fn ta_list() -> V {
    V::List(vec![
        supported_ta_item(TN_TAC, plmns(), None).unwrap(),
        supported_ta_item(GEO_TAC, plmns(), Some(RatInformation::NrGeo)).unwrap(),
        supported_ta_item(GEO_TAC2, plmns(), Some(RatInformation::NrGeo)).unwrap(),
    ])
}

fn ng_setup_request(list: V) -> Pdu {
    Pdu::new(&NG_SETUP_REQUEST)
        .with(ID_GLOBAL_RAN_NODE_ID, V::choice("globalGNB-ID", V::seq(vec![("pLMNIdentity", oct(&P1)), ("gNB-ID", V::choice("gNB-ID", bit_string(0x1234, 24)))])))
        .with(ID_RAN_NODE_NAME, V::Str("sw-gnb-ntn".into()))
        .with(ID_SUPPORTED_TA_LIST, list)
        .with(ID_DEFAULT_PAGING_DRX, V::Enum(2))
}

fn info() -> NrNtnTaiInformation {
    NrNtnTaiInformation { serving_plmn: P1, tacs: vec![GEO_TAC, GEO_TAC2], ue_location_derived_tac: Some(GEO_TAC2) }
}

fn initial_ue(uli: V) -> Pdu {
    Pdu::new(&INITIAL_UE_MESSAGE)
        .with(ID_RAN_UE_NGAP_ID, ran_ue(5))
        .with(ID_NAS_PDU, oct(&NAS_OK))
        .with(ID_USER_LOCATION_INFORMATION, uli)
        .with(ID_RRC_ESTABLISHMENT_CAUSE, V::Enum(3))
}

fn tac_dec(t: [u8; 3]) -> String {
    format!("{}", u32::from_be_bytes([0, t[0], t[1], t[2]]))
}

// ---- encodings ----------------------------------------------------------------------------------------

#[test]
fn rat_information_encodes_root_and_extension_values() {
    // ENUMERATED { unlicensed, nb-IoT, ..., nR-LEO, nR-MEO, nR-GEO, nR-OTHERSAT }: extension bit, then index in the root
    // (1 bit) or, for additions, a normally small number (X.691 11.6) after extension bit 1.
    let enc = |r: RatInformation| encode_standalone(&RAT_INFORMATION, &V::Enum(r as u16)).unwrap();
    assert_eq!(enc(RatInformation::Unlicensed), [0x00]);
    assert_eq!(enc(RatInformation::NbIot), [0x40]);
    assert_eq!(enc(RatInformation::NrLeo), [0x80]); // 1 0 000000
    assert_eq!(enc(RatInformation::NrMeo), [0x81]); // 1 0 000001
    assert_eq!(enc(RatInformation::NrGeo), [0x82]); // 1 0 000010
    assert_eq!(enc(RatInformation::NrOtherSat), [0x83]); // 1 0 000011
    for i in 0..=5u16 {
        let r = RatInformation::from_index(i).unwrap();
        assert_eq!(decode_standalone(&RAT_INFORMATION, &enc(r)).unwrap(), V::Enum(i));
    }
    assert_eq!(RatInformation::from_index(6), None);
    // an addition beyond the 64 encodable by the engine is refused
    assert!(encode_standalone(&RAT_INFORMATION, &V::Enum(2 + 64)).is_err());
}

#[test]
fn nr_ntn_tai_information_round_trip_and_limits() {
    let i = info();
    assert_eq!(NrNtnTaiInformation::decode(&i.encode().unwrap()).unwrap(), i);
    let no_ue = NrNtnTaiInformation { ue_location_derived_tac: None, ..info() };
    assert_eq!(NrNtnTaiInformation::decode(&no_ue.encode().unwrap()).unwrap(), no_ue);
    // 1..12 TACs (maxnoofTACsinNTN)
    let twelve = NrNtnTaiInformation { tacs: (1..=12u8).map(|t| [0, 0, t]).collect(), ..info() };
    assert_eq!(NrNtnTaiInformation::decode(&twelve.encode().unwrap()).unwrap(), twelve);
    let thirteen = NrNtnTaiInformation { tacs: (1..=13u8).map(|t| [0, 0, t]).collect(), ..info() };
    assert!(thirteen.encode().is_err());
    assert!(NrNtnTaiInformation { tacs: vec![], ..info() }.encode().is_err());
    // truncated input is rejected
    let b = i.encode().unwrap();
    assert!(NrNtnTaiInformation::decode(&b[..b.len() - 2]).is_err());
}

// ---- tshark oracle -------------------------------------------------------------------------------------

#[test]
fn tshark_decodes_rat_information_in_ng_setup_request() {
    let bytes = encode(&ng_setup_request(ta_list())).unwrap();
    // the PDU decodes back with the extension intact
    let Decoded::Msg(p, f) = decode(&bytes).unwrap() else { panic!() };
    assert!(f.unknown.is_empty() && f.missing.is_empty());
    let items = p.get(ID_SUPPORTED_TA_LIST).unwrap().items().to_vec();
    assert_eq!(rat_information_of_item(&items[0]).unwrap(), None);
    assert_eq!(rat_information_of_item(&items[1]).unwrap(), Some(RatInformation::NrGeo));
    oracle::check(
        "ntn_ng_setup",
        &bytes,
        &[("ngap.RAT_Information", "4"), ("ngap.tAC", &tac_dec(GEO_TAC)), ("ngap.tAC", &tac_dec(GEO_TAC2)), ("ngap.tAC", &tac_dec(TN_TAC))],
    );
}

#[test]
fn tshark_decodes_rat_information_in_ran_configuration_update() {
    let p = ran_configuration_update(None, Some(ta_list()), None);
    let bytes = encode(&p).unwrap();
    oracle::check("ntn_ran_cfg_update", &bytes, &[("ngap.RAT_Information", "4"), ("ngap.tAC", &tac_dec(GEO_TAC))]);
    // every RAT-Information value is dissected
    for (r, v) in [(RatInformation::NrLeo, "2"), (RatInformation::NrMeo, "3"), (RatInformation::NrGeo, "4"), (RatInformation::NrOtherSat, "5"), (RatInformation::Unlicensed, "0"), (RatInformation::NbIot, "1")] {
        let l = V::List(vec![supported_ta_item(GEO_TAC, plmns(), Some(r)).unwrap()]);
        oracle::check("ntn_rat_values", &encode(&ran_configuration_update(None, Some(l), None)).unwrap(), &[("ngap.RAT_Information", v)]);
    }
}

#[test]
fn tshark_decodes_nr_ntn_tai_information_in_the_initial_ue_message() {
    let uli = uli_nr_ntn(P1, 0x123456789, GEO_TAC, &info()).unwrap();
    let bytes = encode(&initial_ue(uli.clone())).unwrap();
    oracle::check(
        "ntn_initial_ue",
        &bytes,
        &[
            ("ngap.servingPLMN", "00f110"),
            ("ngap.TAC", &tac_dec(GEO_TAC)),
            ("ngap.TAC", &tac_dec(GEO_TAC2)),
            ("ngap.uELocationDerivedTACInNRNTN", &tac_dec(GEO_TAC2)),
        ],
    );
    // and 12 TACs without the UE-location TAC
    let twelve = NrNtnTaiInformation { tacs: (1..=12u8).map(|t| [0, 0, t]).collect(), ue_location_derived_tac: None, serving_plmn: P1 };
    let uli12 = uli_nr_ntn(P1, 1, [0, 0, 1], &twelve).unwrap();
    oracle::check("ntn_initial_ue_12", &encode(&initial_ue(uli12)).unwrap(), &[("ngap.TAC", "12"), ("ngap.TAC", "1"), ("ngap.servingPLMN", "00f110")]);
    // the decoded message gives back the typed IE
    let Decoded::Msg(p, _) = decode(&bytes).unwrap() else { panic!() };
    assert_eq!(nr_ntn_tai_of_uli(p.get(ID_USER_LOCATION_INFORMATION).unwrap()).unwrap(), Some(info()));
}

fn mrl_pdu(item: V) -> Vec<u8> {
    let (id, crit, raw) = mobility_restriction_list_ie(P1, vec![item]).unwrap();
    let p = Pdu::new(&UE_CTX_MOD_REQUEST).with(ID_AMF_UE_NGAP_ID, amf_ue(77)).with(ID_RAN_UE_NGAP_ID, ran_ue(5)).with_raw(id, crit, &raw);
    encode(&p).unwrap()
}

#[test]
fn tshark_decodes_the_nr_geo_restriction_bit() {
    // Extended RAT Restriction Information: primary nR-GEO (5) restricted, nothing else
    let item = rat_restrictions_item(P1, 0, Some((rat_bitmap(&[rat_bit::NR_GEO]), 0))).unwrap();
    oracle::check(
        "ntn_ext_rat_restr",
        &mrl_pdu(item.clone()),
        &[
            ("ngap.primaryRATRestriction.nR_GEO", "True"),
            ("ngap.primaryRATRestriction.nR_LEO", "False"),
            ("ngap.primaryRATRestriction.nR_MEO", "False"),
            ("ngap.primaryRATRestriction.nR", "False"),
            ("ngap.primaryRATRestriction.nR_OTHERSAT", "False"),
            ("ngap.secondaryRATRestriction.nR", "False"),
        ],
    );
    // all four satellite bits and terrestrial NR
    let item = rat_restrictions_item(P1, 0, Some((rat_bitmap(&[rat_bit::NR, rat_bit::NR_LEO, rat_bit::NR_MEO, rat_bit::NR_GEO, rat_bit::NR_OTHERSAT]), 0x80))).unwrap();
    oracle::check(
        "ntn_ext_rat_restr_all",
        &mrl_pdu(item),
        &[("ngap.primaryRATRestriction.nR_GEO", "True"), ("ngap.primaryRATRestriction.nR_LEO", "True"), ("ngap.primaryRATRestriction.nR_MEO", "True"), ("ngap.primaryRATRestriction.nR", "True"), ("ngap.secondaryRATRestriction.e_UTRA", "True")],
    );
    // plain RAT Restriction Information (no extension): the dissector knows only the first three bits; terrestrial NR set
    let item = rat_restrictions_item(P1, rat_bitmap(&[rat_bit::NR]), None).unwrap();
    oracle::check("ntn_plain_rat_restr", &mrl_pdu(item), &[("ngap.RATRestrictionInformation.nR", "True"), ("ngap.RATRestrictionInformation.e_UTRA", "False")]);
}

#[test]
fn restriction_semantics() {
    let geo = rat_restrictions_item(P1, rat_bitmap(&[rat_bit::NR_GEO]), None).unwrap();
    assert_eq!(rat_restricted(&geo, RatType::NrGeo), Ok(true));
    assert_eq!(rat_restricted(&geo, RatType::NrMeo), Ok(false));
    assert_eq!(rat_restricted(&geo, RatType::Nr), Ok(false));
    // "NR not allowed as primary RAT, however any of the NR categories ... may still be allowed": the nR bit alone does not restrict NR(GEO)
    let nr = rat_restrictions_item(P1, rat_bitmap(&[rat_bit::NR]), None).unwrap();
    assert_eq!(rat_restricted(&nr, RatType::Nr), Ok(true));
    assert_eq!(rat_restricted(&nr, RatType::NrGeo), Ok(false));
    // 9.3.1.126: when the extended IE is present the plain one is ignored (plain says GEO restricted, extended says nothing)
    let both = rat_restrictions_item(P1, rat_bitmap(&[rat_bit::NR_GEO]), Some((0, 0))).unwrap();
    assert_eq!(rat_restricted(&both, RatType::NrGeo), Ok(false));
    let both2 = rat_restrictions_item(P1, 0, Some((rat_bitmap(&[rat_bit::NR_GEO]), 0))).unwrap();
    assert_eq!(rat_restricted(&both2, RatType::NrGeo), Ok(true));
    assert_eq!(rat_bitmap(&[rat_bit::NR_GEO]), 0b0000_0100);
    assert_eq!(rat_bitmap(&[rat_bit::E_UTRA, rat_bit::NR_OTHERSAT]), 0b1000_0010);
}

#[test]
fn amf_determines_rat_type_nr_geo_enforces_the_bit_and_records_telemetry() {
    let mut a = NtnAmfPolicy::default();
    // NG Setup: TN TAC and two GEO TACs
    let bytes = encode(&ng_setup_request(ta_list())).unwrap();
    let Decoded::Msg(p, _) = decode(&bytes).unwrap() else { panic!() };
    let v = a.observe_supported_ta_list(1, p.get(ID_SUPPORTED_TA_LIST).unwrap()).unwrap();
    assert!(v.is_empty(), "{v:?}");
    assert_eq!(a.rat_of_tac(1, GEO_TAC), Some(RatType::NrGeo));
    assert_eq!(a.rat_of_tac(1, TN_TAC), None);
    // Initial UE Message with NR NTN TAI Information (through the wire encoding)
    let uli = uli_nr_ntn(P1, 0xABC, GEO_TAC, &info()).unwrap();
    let wire = encode(&initial_ue(uli)).unwrap();
    let Decoded::Msg(m, _) = decode(&wire).unwrap() else { panic!() };
    let acc = a.access_of_initial_ue(1, m.get(ID_USER_LOCATION_INFORMATION).unwrap()).unwrap();
    assert_eq!(acc.rat, RatType::NrGeo);
    assert_eq!(acc.tac, Some(GEO_TAC2), "the UE-location-derived TAC identifies the TA");
    assert!(acc.access_info.uses_satellite_timers());
    assert_eq!(acc.rat.sbi_name(), "NR_GEO");
    a.record_registration(0x1001, 1, &acc);
    assert_eq!(a.telemetry, vec![RatTelemetry { ue: 0x1001, gnb: 1, rat: RatType::NrGeo, tac: Some(GEO_TAC2) }]);
    assert_eq!(a.pcf_rat.get(&0x1001), Some(&RatType::NrGeo));
    // a terrestrial cell (plain ULI, TN TAC): NR
    let plain = initial_ue(uli_nr(P1, 0x77, TN_TAC));
    let wire = encode(&plain).unwrap();
    let Decoded::Msg(m, _) = decode(&wire).unwrap() else { panic!() };
    let acc = a.access_of_initial_ue(1, m.get(ID_USER_LOCATION_INFORMATION).unwrap()).unwrap();
    assert_eq!((acc.rat, acc.ntn), (RatType::Nr, None));
    // without NR NTN TAI Information but with a GEO TAC in the TAI: still NR(GEO) via the TAC
    let acc = a.access_of_initial_ue(1, &uli_nr(P1, 0x77, GEO_TAC)).unwrap();
    assert_eq!(acc.rat, RatType::NrGeo);
    // enforcement with the restriction bit through a Mobility Restriction List on the wire
    let restricted = rat_restrictions_item(P1, 0, Some((rat_bitmap(&[rat_bit::NR_GEO]), 0))).unwrap();
    let (id, crit, raw) = mobility_restriction_list_ie(P1, vec![restricted]).unwrap();
    let Decoded::Msg(m, _) = decode(&encode(&Pdu::new(&UE_CTX_MOD_REQUEST).with(ID_AMF_UE_NGAP_ID, amf_ue(1)).with(ID_RAN_UE_NGAP_ID, ran_ue(5)).with_raw(id, crit, &raw)).unwrap()).unwrap() else { panic!() };
    assert!(m.get(ID_MOBILITY_RESTRICTION_LIST).is_none(), "not modelled in the message table: unknown IE, kept raw");
    let mrl = decode_standalone(&MOBILITY_RESTRICTION_LIST, &raw).unwrap();
    let item = rat_item_for_plmn(&mrl, P1);
    assert_eq!(a.check_access(RatType::NrGeo, item).unwrap(), AccessDecision::Rejected { nas_cause: RAT_RESTRICTED_NAS_CAUSE });
    assert_eq!(a.check_access(RatType::Nr, item).unwrap(), AccessDecision::Allowed);
    assert_eq!(a.check_access(RatType::NrGeo, None).unwrap(), AccessDecision::Allowed);
    assert!(rat_item_for_plmn(&mrl, [9, 9, 9]).is_none());
}

#[test]
fn ta_separation_rule_is_checked_across_gnbs() {
    // 23.501 5.4.10: a TA is deployed for one RAT type only
    let mut a = NtnAmfPolicy::default();
    assert!(a.observe_supported_ta_list(1, &ta_list()).unwrap().is_empty());
    // a second gNB announces the GEO TAC without RAT-Information (terrestrial): violation
    let l2 = V::List(vec![supported_ta_item(GEO_TAC, plmns(), None).unwrap()]);
    let v = a.observe_supported_ta_list(2, &l2).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].tac, GEO_TAC);
    assert_eq!(v[0].classes.len(), 2);
    // an LEO gNB on a GEO TAC is a violation too
    let mut a = NtnAmfPolicy::default();
    a.observe_supported_ta_list(1, &ta_list()).unwrap();
    let l3 = V::List(vec![supported_ta_item(GEO_TAC, plmns(), Some(RatInformation::NrLeo)).unwrap()]);
    assert_eq!(a.observe_supported_ta_list(3, &l3).unwrap().len(), 1);
    // a gNB re-announcing the same classes (RAN Configuration Update) is not
    let mut a = NtnAmfPolicy::default();
    a.observe_supported_ta_list(1, &ta_list()).unwrap();
    assert!(a.observe_supported_ta_list(1, &ta_list()).unwrap().is_empty());
    assert!(a.observe_supported_ta_list(2, &V::List(vec![supported_ta_item(GEO_TAC, plmns(), Some(RatInformation::NrGeo)).unwrap()])).unwrap().is_empty());
}

#[test]
fn mapped_cell_id_is_built_from_the_ue_location() {
    // gNB id 0x1234 (24 bit) leaves 12 bits of cell id
    let grid = [(39_000_000, 41_000_000, -1_000_000, 1_000_000), (41_000_000, 43_000_000, -1_000_000, 1_000_000)];
    assert_eq!(mapped_cell_id(0x1234, 24, &grid, Some((40_000_000, 0)), 99), (0x1234u64 << 12) | 0);
    assert_eq!(mapped_cell_id(0x1234, 24, &grid, Some((42_000_000, 0)), 99), (0x1234u64 << 12) | 1);
    assert_eq!(mapped_cell_id(0x1234, 24, &grid, Some((50_000_000, 0)), 99), (0x1234u64 << 12) | 99, "outside the grid: the beam's own cell");
    assert_eq!(mapped_cell_id(0x1234, 24, &grid, None, 7), (0x1234u64 << 12) | 7);
    assert!(mapped_cell_id(0x1234, 24, &grid, None, 7) < (1u64 << 36));
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
