//! WP-06 tests: engine round trips, Wireshark value assertions for every
//! Phase A PDU, clause 10 handling, and AMF/gNB state machines. Every PDU
//! that crosses the in-memory wire in the lab is also decoded by tshark.

use super::aper::*;
use super::ids::*;
use super::msg::*;
use super::oracle;
use super::pdu::*;
use super::proc::*;
use super::schema::*;

pub(crate) const P1: [u8; 3] = [0x00, 0xf1, 0x10]; // MCC 001 MNC 01
pub(crate) const NAS_OK: [u8; 3] = [0x7e, 0x00, 0x46]; // 5GMM Deregistration Accept (no IEs)
pub(crate) const TAC1: [u8; 3] = [0, 0, 1];
pub(crate) const TAC2: [u8; 3] = [0, 0, 2];

fn e(f: &'static str, v: impl ToString) -> (&'static str, String) {
    (f, v.to_string())
}

type Expect = Vec<(&'static str, String)>;

fn check(name: &str, p: &Pdu, expect: Expect) {
    let bytes = encode(p).unwrap_or_else(|er| panic!("{name}: encode {er:?}"));
    let mut ex: Vec<(&str, &str)> = expect.iter().map(|(f, v)| (*f, v.as_str())).collect();
    let proc = p.proc.to_string();
    ex.push(("ngap.procedureCode", &proc));
    oracle::check(name, &bytes, &ex);
    // The engine decodes its own output back to the same tree.
    match decode(&bytes).unwrap() {
        Decoded::Msg(d, f) => {
            assert_eq!(&d, p, "{name}: engine round trip");
            assert!(f.unknown.is_empty() && f.missing.is_empty(), "{name}: findings {f:?}");
        }
        other => panic!("{name}: {other:?}"),
    }
}

fn ngap_message_inner() -> Vec<u8> {
    use crate::ngap::{encode_initial_ue_message, NgapInitialUeMessage, RrcEstablishmentCause};
    encode_initial_ue_message(&NgapInitialUeMessage {
        ran_ue_ngap_id: 5,
        nas_pdu: NAS_OK.to_vec(),
        mcc: [0, 0, 1],
        mnc: vec![0, 1],
        nr_cell_identity: 1,
        tracking_area_code: 1,
        rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
    })
    .unwrap()
}

fn supported_tas() -> V {
    V::List(vec![V::seq(vec![
        ("tAC", oct(&TAC1)),
        (
            "broadcastPLMNList",
            V::List(vec![V::seq(vec![
                ("pLMNIdentity", oct(&P1)),
                ("tAISliceSupportList", V::List(vec![V::seq(vec![("s-NSSAI", snssai(1, Some([0, 0, 1])))])])),
            ])]),
        ),
    ])])
}

fn guami_list() -> V {
    V::List(vec![V::seq(vec![("gUAMI", guami(P1, 2, 1, 0)), ("backupAMFName", V::Str("amf-b".into()))])])
}

fn plmn_support() -> V {
    V::List(vec![V::seq(vec![
        ("pLMNIdentity", oct(&P1)),
        ("sliceSupportList", V::List(vec![V::seq(vec![("s-NSSAI", snssai(1, None))])])),
    ])])
}

fn diag_sample() -> CritDiag {
    CritDiag {
        proc: Some(PROC_UE_CONTEXT_MODIFICATION),
        trigger: Some(Kind::Initiating),
        proc_crit: Some(Crit::Reject),
        items: vec![
            DiagItem { crit: Crit::Reject, id: 3000, missing: false },
            DiagItem { crit: Crit::Notify, id: ID_AMF_UE_NGAP_ID, missing: true },
        ],
    }
}

const NH: [u8; 32] = [0x5a; 32];
const AMF: u64 = 0x12_3456_789a;

#[test]
fn every_phase_a_pdu_decodes_in_wireshark_with_values() {
    let amf = AMF;
    let cap = [0x00, 0x00]; // empty UERadioAccessCapabilityInformation
    let diag = diag_sample();
    let cases: Vec<(&str, Pdu, Expect)> = vec![
        (
            "ng_setup_failure",
            ng_setup_failure(cause_misc(misc::UNSPECIFIED), Some(2), Some(&diag)),
            vec![e("ngap.misc", 5), e("ngap.TimeToWait", 2), e("ngap.iE_ID", 3000), e("ngap.iE_ID", ID_AMF_UE_NGAP_ID), e("ngap.typeOfError", 1), e("ngap.iECriticality", 2)],
        ),
        (
            "ran_configuration_update",
            ran_configuration_update(Some("sw-gnb-2"), Some(supported_tas()), Some(1)),
            vec![e("ngap.RANNodeName", "sw-gnb-2"), e("ngap.tAC", 1), e("ngap.PagingDRX", 1)],
        ),
        ("ran_configuration_update_ack", ran_configuration_update_ack(), vec![]),
        (
            "ran_configuration_update_failure",
            ran_configuration_update_failure(cause_misc(misc::CONTROL_PROCESSING_OVERLOAD), Some(5)),
            vec![e("ngap.misc", 0), e("ngap.TimeToWait", 5)],
        ),
        (
            "amf_configuration_update",
            amf_configuration_update(Some("sw-amf-2"), Some(guami_list()), Some(200), Some(plmn_support())),
            vec![e("ngap.AMFName", "sw-amf-2"), e("ngap.RelativeAMFCapacity", 200)],
        ),
        ("amf_configuration_update_ack", amf_configuration_update_ack(), vec![]),
        (
            "amf_configuration_update_failure",
            amf_configuration_update_failure(cause_transport(transport::UNAVAILABLE), Some(0)),
            vec![e("ngap.transport", 0), e("ngap.TimeToWait", 0)],
        ),
        ("ng_reset_all", ng_reset_all(cause_transport(transport::UNAVAILABLE)), vec![e("ngap.nG_Interface", 0)]),
        (
            "ng_reset_part",
            ng_reset_part(cause_misc(misc::CONTROL_PROCESSING_OVERLOAD), vec![conn_item(Some(amf), Some(9)), conn_item(None, Some(10)), conn_item(Some(11), None)]),
            vec![e("ngap.AMF_UE_NGAP_ID", amf), e("ngap.RAN_UE_NGAP_ID", 9), e("ngap.RAN_UE_NGAP_ID", 10), e("ngap.AMF_UE_NGAP_ID", 11)],
        ),
        ("ng_reset_ack_all", ng_reset_ack(None), vec![]),
        (
            "ng_reset_ack_part",
            ng_reset_ack(Some(vec![conn_item(Some(amf), Some(9))])),
            vec![e("ngap.AMF_UE_NGAP_ID", amf), e("ngap.RAN_UE_NGAP_ID", 9)],
        ),
        (
            "error_indication",
            error_indication((Some(amf), Some(9)), Some(cause_protocol(PROTOCOL_ABSTRACT_SYNTAX_ERROR_REJECT)), Some(&diag)),
            vec![e("ngap.AMF_UE_NGAP_ID", amf), e("ngap.RAN_UE_NGAP_ID", 9), e("ngap.protocol", 1), e("ngap.procedureCriticality", 0), e("ngap.triggeringMessage", 0)],
        ),
        (
            "error_indication_no_ids",
            error_indication((None, None), Some(cause_radio(radio::UNKNOWN_LOCAL_UE_NGAP_ID)), None),
            vec![e("ngap.radioNetwork", 14)],
        ),
        (
            "overload_start",
            overload_start(Some(2), Some(40)),
            vec![e("ngap.overloadAction", 2), e("ngap.id", ID_AMF_OVERLOAD_RESPONSE), e("ngap.id", ID_AMF_TRAFFIC_LOAD_REDUCTION_INDICATION)],
        ),
        ("overload_stop", overload_stop(), vec![]),
        (
            "paging",
            paging(five_g_s_tmsi(1, 0, 0xc0ffee01), vec![(P1, TAC1), (P1, TAC2)], Some(2), Some(1), Some(0)),
            vec![e("ngap.fiveG_TMSI", 0xc0ffee01u32), e("ngap.tAC", 1), e("ngap.tAC", 2), e("ngap.PagingDRX", 2), e("ngap.PagingPriority", 1)],
        ),
        (
            "nas_non_delivery",
            nas_non_delivery(amf, 9, &NAS_OK, cause_radio(radio::RADIO_CONNECTION_WITH_UE_LOST)),
            vec![e("ngap.NAS_PDU", "7e0046"), e("ngap.radioNetwork", 21), e("ngap.AMF_UE_NGAP_ID", amf)],
        ),
        (
            "reroute_nas_request",
            reroute_nas_request(9, Some(amf), &ngap_message_inner(), 3),
            vec![e("ngap.RAN_UE_NGAP_ID", 9), e("ngap.AMF_UE_NGAP_ID", amf)],
        ),
        (
            "ue_context_release_request",
            ue_context_release_request(amf, 9, &[1, 5], cause_radio(radio::USER_INACTIVITY)),
            vec![e("ngap.radioNetwork", 20), e("ngap.pDUSessionID", 1), e("ngap.pDUSessionID", 5)],
        ),
        (
            "ue_context_release_command_pair",
            ue_context_release_command(amf, Some(9), cause_nas(nas_cause::DEREGISTER)),
            vec![e("ngap.nas", 2), e("ngap.AMF_UE_NGAP_ID", amf), e("ngap.RAN_UE_NGAP_ID", 9), e("ngap.UE_NGAP_IDs", 0)],
        ),
        (
            "ue_context_release_command_amf_only",
            ue_context_release_command(amf, None, cause_radio(radio::SUCCESSFUL_HANDOVER)),
            vec![e("ngap.radioNetwork", 2), e("ngap.UE_NGAP_IDs", 1), e("ngap.AMF_UE_NGAP_ID", amf)],
        ),
        (
            "ue_context_release_complete",
            ue_context_release_complete(amf, 9, Some(uli_nr(P1, 0x123456789, TAC1)), &[1, 2]),
            vec![e("ngap.pDUSessionID", 1), e("ngap.pDUSessionID", 2), e("ngap.tAC", 1)],
        ),
        (
            "ue_context_modification_request",
            {
                let mut p = ue_context_modification_request(amf, 9)
                    .with(ID_SECURITY_KEY, V::Bits(NH.to_vec(), 256))
                    .with(ID_UE_AGGREGATE_MAXIMUM_BIT_RATE, ambr(1_000_000_000, 500_000_000))
                    .with(ID_UE_SECURITY_CAPABILITIES, sec_cap(0xe000, 0xc000, 0, 0))
                    .with(ID_NEW_AMF_UE_NGAP_ID, amf_ue(77))
                    .with(ID_RRC_INACTIVE_TRANSITION_REPORT_REQUEST, V::Enum(0))
                    .with(ID_NEW_GUAMI, guami(P1, 2, 1, 3));
                p = p.with(ID_INDEX_TO_RFSP, V::Int(12)).with(ID_RAN_PAGING_PRIORITY, V::Int(3));
                p
            },
            vec![e("ngap.uEAggregateMaximumBitRateDL", 1_000_000_000u64), e("ngap.uEAggregateMaximumBitRateUL", 500_000_000u64), e("ngap.AMF_UE_NGAP_ID", 77), e("ngap.id", ID_NEW_GUAMI)],
        ),
        ("ue_context_modification_response", ue_context_modification_response(amf, 9, Some(0)), vec![e("ngap.RRCState", 0)]),
        (
            "ue_context_modification_failure",
            ue_context_modification_failure(amf, 9, cause_radio(radio::INTERACTION_WITH_OTHER_PROCEDURE)),
            vec![e("ngap.radioNetwork", 25)],
        ),
        (
            "pdu_session_resource_modify_request",
            pdu_session_resource_modify_request(amf, 9, vec![(1, Some(NAS_OK.to_vec()), tr_modify_request_empty()), (2, None, tr_modify_request_empty())]),
            vec![e("ngap.pDUSessionID", 1), e("ngap.pDUSessionID", 2), e("ngap.nAS_PDU", "7e0046")],
        ),
        (
            "pdu_session_resource_modify_response",
            pdu_session_resource_modify_response(amf, 9, &[1], &[(2, tr_mod_unsuccessful(cause_radio(radio::UNKNOWN_PDU_SESSION_ID)))]),
            vec![e("ngap.pDUSessionID", 1), e("ngap.pDUSessionID", 2), e("ngap.radioNetwork", 26)],
        ),
        (
            "pdu_session_resource_release_command",
            pdu_session_resource_release_command(amf, 9, Some(&NAS_OK), &[(1, cause_nas(nas_cause::NORMAL_RELEASE)), (3, cause_radio(radio::USER_INACTIVITY))]),
            vec![e("ngap.pDUSessionID", 1), e("ngap.pDUSessionID", 3), e("ngap.nas", 0), e("ngap.radioNetwork", 20), e("ngap.NAS_PDU", "7e0046")],
        ),
        (
            "pdu_session_resource_release_response",
            pdu_session_resource_release_response(amf, 9, &[1, 3]),
            vec![e("ngap.pDUSessionID", 1), e("ngap.pDUSessionID", 3)],
        ),
        (
            "pdu_session_resource_notify",
            pdu_session_resource_notify(amf, 9, &[(1, tr_empty())], &[(2, cause_radio(radio::UNKNOWN_PDU_SESSION_ID))]),
            vec![e("ngap.pDUSessionID", 1), e("ngap.pDUSessionID", 2), e("ngap.radioNetwork", 26)],
        ),
        (
            "handover_required",
            handover_required(amf, 9, cause_radio(radio::NG_INTRA_SYSTEM_HANDOVER_TRIGGERED), (P1, 0x1234, 24, TAC2), &[1, 2], &src_to_tgt_container(&[0x00], P1, 0x2, 0x1)),
            vec![e("ngap.radioNetwork", 31), e("ngap.HandoverType", 0), e("ngap.pDUSessionID", 1), e("ngap.pDUSessionID", 2), e("ngap.tAC", 2)],
        ),
        (
            "handover_command",
            handover_command(amf, 9, &tgt_to_src_container(&[0x00]), &[1]),
            vec![e("ngap.HandoverType", 0), e("ngap.pDUSessionID", 1)],
        ),
        (
            "handover_preparation_failure",
            handover_preparation_failure(amf, 9, cause_radio(radio::HO_TARGET_NOT_ALLOWED)),
            vec![e("ngap.radioNetwork", 8)],
        ),
        (
            "handover_request",
            handover_request(
                amf,
                cause_radio(radio::NG_INTRA_SYSTEM_HANDOVER_TRIGGERED),
                (2_000_000_000, 1_000_000_000),
                sec_cap(0xe000, 0xe000, 0, 0),
                security_context(2, NH),
                &[(1, snssai(1, Some([0, 0, 1])), tr_setup_request([192, 0, 2, 7], 0xabcd0001, 1, 9))],
                &[snssai(1, Some([0, 0, 1]))],
                &src_to_tgt_container(&[0x00], P1, 0x2, 0x1),
                guami(P1, 2, 1, 0),
            ),
            vec![e("ngap.nextHopChainingCount", 2), e("ngap.pDUSessionID", 1), e("ngap.uEAggregateMaximumBitRateDL", 2_000_000_000u64), e("ngap.gTP_TEID", "abcd0001")],
        ),
        (
            "handover_request_acknowledge",
            handover_request_ack(amf, 4000, &[(1, tr_handover_ack([192, 0, 2, 9], 0x5000, 1))], &tgt_to_src_container(&[0x00])),
            vec![e("ngap.RAN_UE_NGAP_ID", 4000), e("ngap.pDUSessionID", 1), e("ngap.gTP_TEID", "00005000")],
        ),
        ("handover_failure", handover_failure(amf, cause_radio(radio::NO_RADIO_RESOURCES_IN_TARGET_CELL)), vec![e("ngap.radioNetwork", 13)]),
        (
            "handover_notify",
            handover_notify(amf, 4000, uli_nr(P1, 0x2, TAC2)),
            vec![e("ngap.RAN_UE_NGAP_ID", 4000), e("ngap.tAC", 2)],
        ),
        ("handover_cancel", handover_cancel(amf, 9, cause_radio(radio::HANDOVER_CANCELLED)), vec![e("ngap.radioNetwork", 5)]),
        ("handover_cancel_acknowledge", handover_cancel_ack(amf, 9), vec![e("ngap.AMF_UE_NGAP_ID", amf)]),
        (
            "path_switch_request",
            path_switch_request(4001, amf, uli_nr(P1, 0x2, TAC2), sec_cap(0xe000, 0xe000, 0, 0), &[(1, tr_path_switch_request([10, 0, 0, 1], 0x11223344, &[1, 2]))]),
            vec![e("ngap.RAN_UE_NGAP_ID", 4001), e("ngap.AMF_UE_NGAP_ID", amf), e("ngap.gTP_TEID", "11223344"), e("ngap.qosFlowIdentifier", 2)],
        ),
        (
            "path_switch_request_acknowledge",
            path_switch_request_ack(amf, 4001, security_context(3, NH), &[(1, tr_path_switch_ack(Some(([10, 0, 0, 9], 0x99))))], &[snssai(1, None)]),
            vec![e("ngap.nextHopChainingCount", 3), e("ngap.pDUSessionID", 1), e("ngap.gTP_TEID", "00000099")],
        ),
        (
            "path_switch_request_failure",
            path_switch_request_failure(amf, 4001, &[(1, tr_cause(cause_radio(radio::UNKNOWN_PDU_SESSION_ID)))]),
            vec![e("ngap.pDUSessionID", 1), e("ngap.radioNetwork", 26)],
        ),
        (
            "uplink_ran_status_transfer",
            ran_status_transfer(true, amf, 9, vec![drb_status12(1, (100, 7), (200, 8), Some((vec![0xa5, 0x80], 9))), drb_status12(2, (4095, 1_048_575), (0, 0), None)]),
            vec![e("ngap.dRB_ID", 1), e("ngap.dRB_ID", 2), e("ngap.pDCP_SN12", 100), e("ngap.hFN_PDCP_SN12", 1_048_575), e("ngap.pDCP_SN12", 200)],
        ),
        (
            "downlink_ran_status_transfer",
            ran_status_transfer(false, amf, 4000, vec![drb_status12(1, (1, 1), (2, 2), None)]),
            vec![e("ngap.dRB_ID", 1), e("ngap.RAN_UE_NGAP_ID", 4000)],
        ),
        ("ue_radio_capability_info_indication", ue_radio_capability_info_indication(amf, 9, &cap), vec![e("ngap.UERadioCapability", "0000")]),
        ("ue_radio_capability_check_request", ue_radio_capability_check_request(amf, 9, Some(&cap)), vec![e("ngap.UERadioCapability", "0000")]),
        ("ue_radio_capability_check_response", ue_radio_capability_check_response(amf, 9, false), vec![e("ngap.IMSVoiceSupportIndicator", 1)]),
        (
            "ue_radio_capability_id_mapping_request",
            Pdu::new(&UE_RADIO_CAP_ID_MAPPING_REQUEST).with(ID_UE_RADIO_CAPABILITY_ID, oct(&[1, 2, 3, 4])),
            vec![e("ngap.UERadioCapabilityID", "01020304")],
        ),
        (
            "ue_radio_capability_id_mapping_response",
            Pdu::new(&UE_RADIO_CAP_ID_MAPPING_RESPONSE).with(ID_UE_RADIO_CAPABILITY_ID, oct(&[1, 2, 3, 4])).with(ID_UE_RADIO_CAPABILITY, oct(&cap)),
            vec![e("ngap.UERadioCapabilityID", "01020304"), e("ngap.UERadioCapability", "0000")],
        ),
        (
            "rrc_inactive_transition_report",
            rrc_inactive_transition_report(amf, 9, false, uli_nr(P1, 0x1, TAC1)),
            vec![e("ngap.RRCState", 0), e("ngap.tAC", 1)],
        ),
        ("ue_context_suspend_request", ue_context_suspend_request(amf, 9, &[1, 2]), vec![e("ngap.pDUSessionID", 1), e("ngap.pDUSessionID", 2)]),
        ("ue_context_suspend_response", ue_context_suspend_response(amf, 9, Some(security_context(4, NH))), vec![e("ngap.nextHopChainingCount", 4)]),
        ("ue_context_suspend_failure", ue_context_suspend_failure(amf, 9, cause_radio(radio::UNSPECIFIED)), vec![e("ngap.radioNetwork", 0)]),
        (
            "ue_context_resume_request",
            ue_context_resume_request(amf, 9, &[1], &[(2, cause_radio(radio::UNKNOWN_PDU_SESSION_ID))]),
            vec![e("ngap.pDUSessionID", 1), e("ngap.pDUSessionID", 2), e("ngap.radioNetwork", 26)],
        ),
        (
            "ue_context_resume_response",
            ue_context_resume_response(amf, 9, &[1], Some(security_context(5, NH))),
            vec![e("ngap.pDUSessionID", 1), e("ngap.nextHopChainingCount", 5)],
        ),
        ("ue_context_resume_failure", ue_context_resume_failure(amf, 9, cause_radio(radio::INTERACTION_WITH_OTHER_PROCEDURE)), vec![e("ngap.radioNetwork", 25)]),
    ];
    assert!(cases.len() >= 50);
    for (name, p, ex) in cases {
        check(name, &p, ex);
    }
}

#[test]
fn amf_ue_ngap_id_range_boundaries_round_trip() {
    for v in [0u64, 1, 255, 256, 65_535, 65_536, (1 << 32) - 1, 1 << 32, (1 << 40) - 1] {
        let p = ue_context_release_command(v, Some(u32::MAX), cause_nas(0));
        check("amf_id_range", &p, vec![e("ngap.AMF_UE_NGAP_ID", v), e("ngap.RAN_UE_NGAP_ID", u32::MAX)]);
    }
    assert!(encode(&ue_context_release_command(1 << 40, None, cause_nas(0))).is_err());
}

#[test]
fn engine_agrees_with_legacy_codecs() {
    use crate::ngap_nas::{decode_ngap_ue_message, encode_downlink_nas_transport, NgapUeMessage};
    use crate::ngap_setup::{encode_ng_setup_request, BroadcastPlmn, NgSetupRequest, PagingDrx, Snssai, SupportedTa};
    // Legacy bytes decode through the table engine with identical fields.
    let dl = encode_downlink_nas_transport(AMF, 9, &NAS_OK).unwrap();
    let Decoded::Msg(p, f) = decode(&dl).unwrap() else { panic!() };
    assert!(f.unknown.is_empty() && f.missing.is_empty());
    assert_eq!((p.amf_ue_id(), p.ran_ue_id(), p.get(ID_NAS_PDU).and_then(V::bytes)), (Some(AMF), Some(9), Some(&NAS_OK[..])));
    // Engine bytes decode through the legacy decoder.
    let mine = encode(&Pdu::new(&DL_NAS_TRANSPORT).with(ID_AMF_UE_NGAP_ID, amf_ue(AMF)).with(ID_RAN_UE_NGAP_ID, ran_ue(9)).with(ID_NAS_PDU, oct(&NAS_OK))).unwrap();
    assert_eq!(mine, dl, "DownlinkNASTransport is byte-identical");
    assert_eq!(decode_ngap_ue_message(&mine).unwrap(), NgapUeMessage::DownlinkNas { amf_ue_ngap_id: AMF, ran_ue_ngap_id: 9, nas_pdu: NAS_OK.to_vec() });
    // NG Setup Request: legacy encoder vs table engine, byte for byte.
    let legacy = encode_ng_setup_request(&NgSetupRequest {
        plmn: P1,
        gnb_id: 0x1234,
        gnb_id_bits: 24,
        ran_node_name: Some("sw-gnb".into()),
        supported_tas: vec![SupportedTa { tac: TAC1, plmns: vec![BroadcastPlmn { plmn: P1, slices: vec![Snssai { sst: 1, sd: Some([0, 0, 1]) }] }] }],
        default_paging_drx: PagingDrx::V128,
    })
    .unwrap();
    let eng = encode(
        &Pdu::new(&NG_SETUP_REQUEST)
            .with(
                ID_GLOBAL_RAN_NODE_ID,
                V::choice("globalGNB-ID", V::seq(vec![("pLMNIdentity", oct(&P1)), ("gNB-ID", V::choice("gNB-ID", bit_string(0x1234, 24)))])),
            )
            .with(ID_RAN_NODE_NAME, V::Str("sw-gnb".into()))
            .with(ID_SUPPORTED_TA_LIST, supported_tas())
            .with(ID_DEFAULT_PAGING_DRX, V::Enum(2)),
    )
    .unwrap();
    // supported_tas() carries SD 000001 for sst 1, as above.
    assert_eq!(eng, legacy, "NGSetupRequest is byte-identical");
}

// ------------------------------------------------------------ lab harness

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dest {
    Amf(GnbId),
    Gnb(GnbId),
}

struct Lab {
    amf: AmfNgap,
    gnbs: Vec<GnbNgap>,
    wire: usize,
    /// Events observed, tagged with the node that produced them.
    log: Vec<(String, NgEvent)>,
}

fn gnb_cfg(i: u32) -> GnbConfig {
    GnbConfig { plmn: P1, gnb_id: 0x100 + i, gnb_id_bits: 24, tac: [0, 0, i as u8], nci: u64::from(i), gnb_ip: [192, 0, 2, 10 + i as u8] }
}

fn ue_info() -> UeInfo {
    UeInfo {
        ambr: (1_000_000, 2_000_000),
        sec_cap: [0xe000, 0xe000, 0, 0],
        ncc: 1,
        nh: NH,
        k_amf: None,
        guami: (P1, 2, 1, 0),
        allowed: vec![(1, Some([0, 0, 1]))],
        sessions: [(1u8, SessionInfo { snssai: (1, Some([0, 0, 1])), setup_transfer: tr_setup_request([198, 51, 100, 5], 0x77, 1, 9), up_policy: None })]
            .into_iter()
            .collect(),
        ho_optional: HoRequestOptional::default(),
    }
}

impl Lab {
    fn new() -> Lab {
        let mut amf = AmfNgap::new();
        let g1 = GnbNgap::new(gnb_cfg(1));
        let g2 = GnbNgap::new(gnb_cfg(2));
        amf.add_gnb(1, g1.cfg.gnb_id, vec![[0, 0, 1]]);
        amf.add_gnb(2, g2.cfg.gnb_id, vec![[0, 0, 2]]);
        Lab { amf, gnbs: vec![g1, g2], wire: 0, log: Vec::new() }
    }

    /// UE 100 / RAN id 9 attached on gNB 1 with session 1.
    fn with_ue() -> Lab {
        let mut l = Lab::new();
        l.amf.register_ue(1, 9, AMF, ue_info());
        l.gnbs[0].register_ue(9, AMF, &[1]);
        l
    }

    fn gnb(&mut self, id: GnbId) -> &mut GnbNgap {
        &mut self.gnbs[id as usize - 1]
    }

    fn tap(&mut self, what: &str, bytes: &[u8]) {
        self.wire += 1;
        let name = format!("lab_{}_{}", self.wire, what);
        oracle::check(&name, bytes, &[]);
    }

    /// Deliver a PDU and everything it triggers until quiet; returns events.
    fn run(&mut self, first: Vec<(Dest, Vec<u8>)>) -> Vec<NgEvent> {
        let mut queue = alloc::collections::VecDeque::from(first);
        let mut events = Vec::new();
        let mut guard = 0;
        while let Some((dest, bytes)) = queue.pop_front() {
            guard += 1;
            assert!(guard < 64, "message storm");
            let name = peek(&bytes).map_or("garbage".to_string(), |(k, p)| format!("{p}_{k:?}"));
            self.tap(&name, &bytes);
            match dest {
                Dest::Amf(g) => {
                    let out = self.amf.handle(g, &bytes);
                    for (to, b) in out.to {
                        queue.push_back((Dest::Gnb(to), b));
                    }
                    for ev in out.events {
                        self.log.push((format!("amf<-g{g}"), ev.clone()));
                        events.push(ev);
                    }
                }
                Dest::Gnb(g) => {
                    let r = self.gnb(g).handle(&bytes);
                    for b in r.replies {
                        queue.push_back((Dest::Amf(g), b));
                    }
                    for ev in r.events {
                        self.log.push((format!("g{g}"), ev.clone()));
                        events.push(ev);
                    }
                }
            }
        }
        events
    }

    fn to_amf(&mut self, g: GnbId, b: Vec<u8>) -> Vec<NgEvent> {
        self.run(vec![(Dest::Amf(g), b)])
    }
    fn to_gnb(&mut self, (g, b): (GnbId, Vec<u8>)) -> Vec<NgEvent> {
        self.run(vec![(Dest::Gnb(g), b)])
    }
}

fn has(events: &[NgEvent], f: impl Fn(&NgEvent) -> bool) -> bool {
    events.iter().any(f)
}

// ------------------------------------------------------- state machines

#[test]
fn ue_context_release_gnb_initiated_and_amf_initiated() {
    let mut l = Lab::with_ue();
    // gNB asks, AMF answers with a command, gNB completes: context gone both sides.
    let req = l.gnb(1).ue_context_release_request(9, cause_radio(radio::USER_INACTIVITY)).unwrap();
    let ev = l.to_amf(1, req);
    assert!(has(&ev, |e| matches!(e, NgEvent::ReleaseRequested { amf, ran: 9, .. } if *amf == AMF)));
    assert!(has(&ev, |e| matches!(e, NgEvent::UeContextReleased { ran: 9, .. })));
    assert!(l.gnb(1).ues.is_empty());
    assert!(l.amf.ues.is_empty());

    // AMF initiated (deregistration).
    let mut l = Lab::with_ue();
    let cmd = l.amf.ue_context_release(AMF, cause_nas(nas_cause::DEREGISTER)).unwrap();
    assert_eq!(l.amf.ue_state(AMF), Some(AmfUeState::ReleasePending));
    let ev = l.to_gnb(cmd);
    assert!(has(&ev, |e| matches!(e, NgEvent::UeContextReleased { ran: 9, .. })));
    assert!(l.gnb(1).ues.is_empty() && l.amf.ues.is_empty());
}

#[test]
fn release_command_with_unknown_or_inconsistent_ids_gets_error_indication() {
    let mut l = Lab::with_ue();
    let unknown = encode(&ue_context_release_command(AMF, Some(77), cause_nas(0))).unwrap();
    let ev = l.run(vec![(Dest::Gnb(1), unknown)]);
    assert!(has(&ev, |e| matches!(e, NgEvent::ProtocolError { .. })));
    assert!(has(&ev, |e| matches!(e, NgEvent::ErrorIndicationReceived { cause: Some(c), .. } if *c == cause_radio(radio::UNKNOWN_LOCAL_UE_NGAP_ID))));
    let inconsistent = encode(&ue_context_release_command(AMF + 1, Some(9), cause_nas(0))).unwrap();
    let ev = l.run(vec![(Dest::Gnb(1), inconsistent)]);
    assert!(has(&ev, |e| matches!(e, NgEvent::ErrorIndicationReceived { cause: Some(c), .. } if *c == cause_radio(radio::INCONSISTENT_REMOTE_UE_NGAP_ID))));
    assert_eq!(l.gnb(1).ues.len(), 1, "context survives");
}

#[test]
fn release_complete_without_command_is_a_state_error() {
    let mut l = Lab::with_ue();
    let b = encode(&ue_context_release_complete(AMF, 9, None, &[])).unwrap();
    let ev = l.to_amf(1, b);
    assert!(has(&ev, |e| matches!(e, NgEvent::ProtocolError { what } if what.contains("not compatible"))));
    assert!(has(&ev, |e| matches!(e, NgEvent::ErrorIndicationReceived { cause: Some(c), .. } if *c == cause_protocol(PROTOCOL_MESSAGE_NOT_COMPATIBLE_WITH_RECEIVER_STATE))));
    assert!(l.amf.ues.contains_key(&AMF), "UE context kept");
}

#[test]
fn ue_context_modification_updates_and_refuses() {
    let mut l = Lab::with_ue();
    let m = l.amf.ue_context_modification(AMF, Some(NH), Some(AMF + 1), true).unwrap();
    let ev = l.to_gnb(m);
    assert!(has(&ev, |e| matches!(e, NgEvent::UeModified { amf, ran: 9 } if *amf == AMF + 1)));
    let ue = &l.gnb(1).ues[&9];
    assert_eq!((ue.amf, ue.security_key_updates, ue.rrc_inactive_report_requested), (AMF + 1, 1, true));
    // The response carried RRCState connected, so the AMF knows it.
    assert_eq!(l.amf.ue_state(AMF), Some(AmfUeState::Connected));

    // Refusal path.
    let mut l = Lab::with_ue();
    l.gnb(1).refuse_modification = Some(cause_radio(radio::UNSPECIFIED));
    let m = l.amf.ue_context_modification(AMF, None, None, false).unwrap();
    let ev = l.to_gnb(m);
    assert!(has(&ev, |e| matches!(e, NgEvent::UeModificationFailed { cause, .. } if *cause == cause_radio(radio::UNSPECIFIED))));
    // Unsolicited Response: no pending procedure.
    let stray = encode(&ue_context_modification_response(AMF, 9, None)).unwrap();
    let ev = l.to_amf(1, stray);
    assert!(has(&ev, |e| matches!(e, NgEvent::ProtocolError { .. })));
}

#[test]
fn rrc_inactive_transition_report_requires_a_request() {
    let mut l = Lab::with_ue();
    assert!(l.gnb(1).rrc_inactive_report(9, false).is_err(), "not requested yet");
    let m = l.amf.ue_context_modification(AMF, None, None, true).unwrap();
    l.to_gnb(m);
    let r = l.gnb(1).rrc_inactive_report(9, false).unwrap();
    let ev = l.to_amf(1, r);
    assert!(has(&ev, |e| matches!(e, NgEvent::RrcState { connected: false, .. })));
    assert_eq!(l.amf.ue_state(AMF), Some(AmfUeState::Inactive));
    assert_eq!(l.gnb(1).ues[&9].state, GnbUeState::Inactive);
    let r = l.gnb(1).rrc_inactive_report(9, true).unwrap();
    l.to_amf(1, r);
    assert_eq!(l.amf.ue_state(AMF), Some(AmfUeState::Connected));
}

#[test]
fn pdu_session_modify_release_and_notify() {
    let mut l = Lab::with_ue();
    let m = l.amf.pdu_session_modify(AMF, vec![(1, Some(NAS_OK.to_vec()), tr_modify_request_empty()), (7, None, tr_modify_request_empty())]).unwrap();
    let ev = l.to_gnb(m);
    assert!(has(&ev, |e| matches!(e, NgEvent::PduSessionsModified { ok, failed, .. } if ok == &[1] && failed == &[7])));
    // The AMF sees the same split from the response.
    assert!(ev.iter().filter(|e| matches!(e, NgEvent::PduSessionsModified { .. })).count() == 2);

    // gNB reports a QoS-related notify for session 1; then the AMF releases it.
    let n = l.gnb(1).pdu_session_notify(9, &[(1, tr_empty())], &[]).unwrap();
    let ev = l.to_amf(1, n);
    assert!(has(&ev, |e| matches!(e, NgEvent::PduSessionNotify { notify, .. } if notify == &[1])));
    let rel = l.amf.pdu_session_release(AMF, Some(&NAS_OK), &[(1, cause_nas(nas_cause::NORMAL_RELEASE))]).unwrap();
    let ev = l.to_gnb(rel);
    assert!(has(&ev, |e| matches!(e, NgEvent::PduSessionsReleased { sessions, .. } if sessions == &[1])));
    assert!(l.gnb(1).ues[&9].sessions.is_empty());
    assert!(l.amf.ues[&AMF].info.sessions.is_empty());

    // gNB-side release report: Notify with a released list removes the session at the AMF.
    let mut l = Lab::with_ue();
    let n = l.gnb(1).pdu_session_notify(9, &[], &[(1, cause_radio(radio::USER_INACTIVITY))]).unwrap();
    let ev = l.to_amf(1, n);
    assert!(has(&ev, |e| matches!(e, NgEvent::PduSessionNotify { released, .. } if released == &[1])));
    assert!(l.amf.ues[&AMF].info.sessions.is_empty());

    // Response to a modify the AMF never sent is refused.
    let stray = encode(&pdu_session_resource_modify_response(AMF, 9, &[1], &[])).unwrap();
    let ev = l.to_amf(1, stray);
    assert!(has(&ev, |e| matches!(e, NgEvent::ProtocolError { .. })));
}

#[test]
fn paging_reaches_only_gnbs_serving_the_tai() {
    let mut l = Lab::new();
    let out = l.amf.paging(0xc0ffee01, P1, &[[0, 0, 2], [0, 0, 9]]).unwrap();
    assert_eq!(out.iter().map(|(g, _)| *g).collect::<Vec<_>>(), vec![2]);
    let ev = l.to_gnb(out[0].clone());
    assert!(has(&ev, |e| matches!(e, NgEvent::Paged { tmsi: 0xc0ffee01, .. })));
    // Both TAs: both gNBs; a gNB whose TA is not in the list ignores a stray paging.
    let out = l.amf.paging(7, P1, &[[0, 0, 1], [0, 0, 2]]).unwrap();
    assert_eq!(out.len(), 2);
    let stray = paging(five_g_s_tmsi(1, 0, 7), vec![(P1, [0, 0, 9])], None, None, None);
    let ev = l.run(vec![(Dest::Gnb(1), encode(&stray).unwrap())]);
    assert!(!has(&ev, |e| matches!(e, NgEvent::Paged { .. })));
    assert!(l.amf.paging(7, P1, &[[0, 0, 9]]).unwrap().is_empty());
}

fn start_handover(l: &mut Lab) -> Vec<NgEvent> {
    let container = src_to_tgt_container(&[0x00], P1, 0x2, 0x1);
    let req = l.gnb(1).handover_required(9, (0x102, 24), TAC2, cause_radio(radio::NG_INTRA_SYSTEM_HANDOVER_TRIGGERED), &container).unwrap();
    l.to_amf(1, req)
}

#[test]
fn n2_handover_preparation_execution_notification_and_release() {
    let mut l = Lab::with_ue();
    let ev = start_handover(&mut l);
    // Required -> HandoverRequest(g2) -> Ack -> Command(g1).
    assert!(has(&ev, |e| matches!(e, NgEvent::HandoverRequested { amf, .. } if *amf == AMF)));
    assert!(has(&ev, |e| matches!(e, NgEvent::HandoverAdmitted { target_gnb: 2, target_ran: 1000, .. })));
    assert!(has(&ev, |e| matches!(e, NgEvent::HandoverCommand { ran: 9, .. })));
    assert_eq!(l.amf.ue_state(AMF), Some(AmfUeState::HandoverCommanded));
    assert_eq!(l.gnb(1).ues[&9].state, GnbUeState::HandoverExecuting);
    assert_eq!(l.gnb(2).ues[&1000].sessions.iter().copied().collect::<Vec<_>>(), vec![1]);

    // Uplink RAN Status Transfer is forwarded as Downlink to the target.
    let st = l.gnb(1).ul_ran_status_transfer(9, vec![drb_status12(1, (10, 1), (20, 2), None)]).unwrap();
    let ev = l.to_amf(1, st);
    assert!(has(&ev, |e| matches!(e, NgEvent::RanStatus { ran: 1000, drbs: 1, .. })), "target gNB got the DL status transfer: {ev:?}");

    // Handover Notify from the target: AMF releases the source context.
    let n = l.gnb(2).handover_notify(1000).unwrap();
    let ev = l.to_amf(2, n);
    assert!(has(&ev, |e| matches!(e, NgEvent::HandoverCompleted { from: 1, to: 2, to_ran: 1000, .. })));
    assert!(l.gnb(1).ues.is_empty(), "source context released");
    assert_eq!((l.amf.ues[&AMF].gnb, l.amf.ues[&AMF].ran, l.amf.ue_state(AMF)), (2, 1000, Some(AmfUeState::Connected)));
    assert_eq!(l.gnb(2).ues[&1000].state, GnbUeState::Connected);
}

#[test]
fn n2_handover_failures_and_cancel() {
    // Unknown target gNB id.
    let mut l = Lab::with_ue();
    let container = src_to_tgt_container(&[0x00], P1, 0x2, 0x1);
    let req = l.gnb(1).handover_required(9, (0x999, 24), TAC2, cause_radio(radio::UNSPECIFIED), &container).unwrap();
    let ev = l.to_amf(1, req);
    assert!(has(&ev, |e| matches!(e, NgEvent::HandoverPreparationFailed { cause, .. } if *cause == cause_radio(radio::UNKNOWN_TARGET_ID))));
    assert_eq!(l.gnb(1).ues[&9].state, GnbUeState::Connected, "source recovers");

    // Target refuses admission.
    let mut l = Lab::with_ue();
    l.gnb(2).refuse_handover = Some(cause_radio(radio::NO_RADIO_RESOURCES_IN_TARGET_CELL));
    let ev = start_handover(&mut l);
    assert!(has(&ev, |e| matches!(e, NgEvent::HandoverPreparationFailed { cause, .. } if *cause == cause_radio(radio::NO_RADIO_RESOURCES_IN_TARGET_CELL))));
    assert_eq!(l.amf.ue_state(AMF), Some(AmfUeState::Connected));
    assert_eq!(l.gnb(1).ues[&9].state, GnbUeState::Connected);
    assert!(l.gnb(2).ues.is_empty());

    // Cancel after the Command.
    let mut l = Lab::with_ue();
    start_handover(&mut l);
    let c = l.gnb(1).handover_cancel(9, cause_radio(radio::HANDOVER_CANCELLED)).unwrap();
    let ev = l.to_amf(1, c);
    assert!(has(&ev, |e| matches!(e, NgEvent::HandoverCancelled { ran: 9, .. })));
    assert_eq!(l.amf.ue_state(AMF), Some(AmfUeState::Connected));
    assert_eq!(l.gnb(1).ues[&9].state, GnbUeState::Connected);
    // A second Required while nothing pending works; a Cancel with nothing to cancel is refused.
    assert!(l.gnb(1).handover_cancel(9, cause_radio(radio::HANDOVER_CANCELLED)).is_err());

    // Second Required while a handover is in progress: failure with interaction cause.
    let mut l = Lab::with_ue();
    start_handover(&mut l);
    let container = src_to_tgt_container(&[0x00], P1, 0x2, 0x1);
    let again = encode(&handover_required(AMF, 9, cause_radio(radio::UNSPECIFIED), (P1, 0x102, 24, TAC2), &[1], &container)).unwrap();
    let ev = l.to_amf(1, again);
    assert!(has(&ev, |e| matches!(e, NgEvent::ErrorIndicationReceived { .. } | NgEvent::HandoverPreparationFailed { .. })), "{ev:?}");
}

#[test]
fn path_switch_success_and_failure() {
    let mut l = Lab::with_ue();
    // The UE moved to gNB 2 over Xn; gNB 2 asks the AMF to switch the path.
    l.gnb(2).register_ue(4001, AMF, &[1]);
    let req = l.gnb(2).path_switch_request(4001, AMF, sec_cap(0xe000, 0xe000, 0, 0), &[(1, tr_path_switch_request([192, 0, 2, 12], 0x4242, &[1]))]).unwrap();
    let ev = l.to_amf(2, req);
    assert!(has(&ev, |e| matches!(e, NgEvent::PathSwitched { gnb: 2, ran: 4001, .. })));
    assert_eq!(l.amf.ues[&AMF].gnb, 2);
    assert_eq!(l.amf.ues[&AMF].info.ncc, 2, "NCC advanced");

    // Unknown source AMF UE id: Failure.
    let mut l = Lab::with_ue();
    let req = l.gnb(2).path_switch_request(4001, 999, sec_cap(0xe000, 0xe000, 0, 0), &[(1, tr_path_switch_request([192, 0, 2, 12], 0x4242, &[1]))]).unwrap();
    let ev = l.to_amf(2, req);
    assert!(has(&ev, |e| matches!(e, NgEvent::PathSwitchFailed { .. })));
    assert_eq!(l.amf.ues[&AMF].gnb, 1, "UE stays on the old association");

    // Session unknown to the AMF: Failure too.
    let mut l = Lab::with_ue();
    let req = l.gnb(2).path_switch_request(4001, AMF, sec_cap(0xe000, 0xe000, 0, 0), &[(5, tr_path_switch_request([192, 0, 2, 12], 0x4242, &[1]))]).unwrap();
    let ev = l.to_amf(2, req);
    assert!(has(&ev, |e| matches!(e, NgEvent::PathSwitchFailed { .. })));
}

/// NGRAN-026 gap list: the AMF answers a Path Switch Request with a fresh {NH, NCC} (TS 33.501 V19.6.0 6.9.2.3.2: NCC + 1,
/// NH = KDF(K_AMF, 0x6F, previous NH), Annex A.10) and, for a session whose UP security policy reported in the User Plane
/// Security Information differs from the stored one, the stored policy in the Acknowledge Transfer's Security Indication
/// (TS 33.501 6.6.1); the target gNB stores both. Field values on Wireshark's NGAP dissector; negative control: matching
/// policies give no Security Indication.
#[test]
fn path_switch_fresh_nh_and_up_security_policy() {
    let k_amf = [0x11u8; 32];
    let setup = |stored: (u16, u16)| {
        let mut l = Lab::with_ue();
        let u = l.amf.ues.get_mut(&AMF).unwrap();
        u.info.k_amf = Some(k_amf);
        u.info.sessions.get_mut(&1).unwrap().up_policy = Some(stored);
        l.gnb(2).register_ue(4001, AMF, &[1]);
        l
    };
    // reported: integrity preferred (1), confidentiality required (0); result: integrity not performed, ciphering performed
    let tr = tr_path_switch_request_sec([192, 0, 2, 12], 0x4242, &[1], (1, 0), (1, 0));
    let mut l = setup((0, 0));
    let req = l.gnb(2).path_switch_request(4001, AMF, sec_cap(0xe000, 0xe000, 0, 0), &[(1, tr.clone())]).unwrap();
    oracle::check(
        "path_switch_request_upsec",
        &req,
        &[("ngap.integrityProtectionResult", "1"), ("ngap.confidentialityProtectionResult", "0"), ("ngap.integrityProtectionIndication", "1"), ("ngap.confidentialityProtectionIndication", "0")],
    );
    let out = l.amf.handle(2, &req);
    let ack = out.to[0].1.clone();
    let nh = crate::kdf5g::nh(&k_amf, &NH);
    let nh_hex: String = nh.iter().map(|b| format!("{b:02x}")).collect();
    oracle::check("path_switch_ack_nh_policy", &ack, &[("ngap.nextHopChainingCount", "2"), ("ngap.nextHopNH", &nh_hex), ("ngap.integrityProtectionIndication", "0")]);
    let r = l.gnb(2).handle(&ack);
    assert!(r.events.iter().any(|e| matches!(e, NgEvent::PathSwitched { ran: 4001, .. })));
    let ue = &l.gnb(2).ues[&4001];
    assert_eq!(ue.nh_ncc, Some((2, nh)));
    assert_eq!(ue.up_policy_updates, vec![(1, (0, 0))]);
    assert_eq!(l.amf.ues[&AMF].info.nh, nh, "the AMF keeps the new NH for the next path switch");
    // Negative control: the stored policy equals the reported one -> no Security Indication in the Acknowledge.
    let mut l = setup((1, 0));
    let req = l.gnb(2).path_switch_request(4001, AMF, sec_cap(0xe000, 0xe000, 0, 0), &[(1, tr)]).unwrap();
    let ack = l.amf.handle(2, &req).to[0].1.clone();
    assert!(std::panic::catch_unwind(|| oracle::check("neg_path_switch_policy", &ack, &[("ngap.integrityProtectionIndication", "0")])).is_err());
    l.gnb(2).handle(&ack);
    assert!(l.gnb(2).ues[&4001].up_policy_updates.is_empty());
}

/// NGRAN-013 / NGRAN-014 gap lists (TS 38.413 V19.4.0 8.4.1.2, 8.4.2.2; 9.3.1.29, 9.3.1.65, 9.3.1.77, 9.3.1.85, 9.3.4.10,
/// 9.3.4.11): HANDOVER REQUEST with CN assistance, Trace Activation, Mobility Restriction List and Location Reporting Request
/// Type stored by the target; the PDU Session Resource Information List with DL forwarding proposals in the source container;
/// the Handover Request Acknowledge Transfer with the security result, data forwarding accepted, DL forwarding tunnel and Data
/// Forwarding Response DRB List; the Handover Command Transfer with the forwarding tunnels stored by the source. Every PDU is
/// checked on Wireshark's NGAP dissector with field values; negative controls at the end.
fn ho_lab(no_forwarding: bool, security: Option<(u16, u16)>) -> (Lab, Vec<u8>) {
    let mut l = Lab::with_ue();
    let u = l.amf.ues.get_mut(&AMF).unwrap();
    u.info.sessions.get_mut(&1).unwrap().setup_transfer = tr_setup_request_ext([198, 51, 100, 5], 0x77, 1, 9, no_forwarding, security);
    u.info.ho_optional = HoRequestOptional {
        cn_assist: Some(cn_assist_inactive(0x2a5, 0x05, &[(P1, TAC2)]).unwrap()),
        trace: Some(TraceActivationInfo { trace_id: [1, 2, 3, 4, 5, 6, 7, 8], interfaces: 0xa0, depth: 1, tce: [192, 0, 2, 99] }),
        mobility_restriction: Some(MobilityRestriction { serving: P1, equivalent: vec![[0x00, 0xf1, 0x20]], rat: vec![(P1, 0x40)] }),
        location_reporting: Some(LocationReportingRequest { event: 1, area: 0, cancel_ref: None }),
    };
    let info = [PduSessionResourceInformation { session: 1, flows: vec![1], dl_forwarding: vec![1], drbs: vec![(1, vec![1])] }];
    let container = src_to_tgt_container_sessions(&[0x00], P1, 0x2, 0x1, &info);
    let req = l.gnb(1).handover_required(9, (0x102, 24), TAC2, cause_radio(radio::NG_INTRA_SYSTEM_HANDOVER_TRIGGERED), &container).unwrap();
    (l, req)
}

#[test]
fn handover_optional_ies_forwarding_and_security_result() {
    let (mut l, req) = ho_lab(false, Some((1, 0)));
    oracle::check("ho_required_session_info", &req, &[("ngap.dLForwarding", "0"), ("ngap.dRB_ID", "1"), ("ngap.qosFlowIdentifier", "1")]);
    let out = l.amf.handle(1, &req);
    let (tg, hreq) = out.to[0].clone();
    assert_eq!(tg, 2);
    oracle::check(
        "ho_request_optional_ies",
        &hreq,
        &[
            ("ngap.nGRANTraceID", "0102030405060708"),
            ("ngap.traceDepth", "1"),
            ("ngap.traceCollectionEntityIPAddress", "c0000263"),
            ("ngap.servingPLMN", "00f110"),
            ("ngap.rATRestrictionInformation", "40"),
            ("ngap.eventType", "1"),
            ("ngap.reportArea", "0"),
            ("ngap.indexLength10", "a940"),
            ("ngap.integrityProtectionIndication", "1"),
            ("ngap.dLForwarding", "0"),
        ],
    );
    let r = l.gnb(2).handle(&hreq);
    let ack = r.replies[0].clone();
    oracle::check(
        "ho_request_ack_forwarding",
        &ack,
        &[
            ("ngap.integrityProtectionResult", "0"),
            ("ngap.confidentialityProtectionResult", "0"),
            ("ngap.dataForwardingAccepted", "0"),
            ("ngap.gTP_TEID", "00005000"),
            ("ngap.gTP_TEID", "00005001"),
            ("ngap.gTP_TEID", "00005002"),
            ("ngap.dRB_ID", "1"),
        ],
    );
    let ue = l.gnb(2).ues[&1000].clone();
    assert_eq!(ue.ho.trace.as_ref().map(|t| (t.trace_id, t.interfaces, t.depth, t.tce)), Some(([1, 2, 3, 4, 5, 6, 7, 8], 0xa0, 1, [192, 0, 2, 99])));
    assert_eq!(ue.ho.mobility_restriction, Some(MobilityRestriction { serving: P1, equivalent: vec![[0x00, 0xf1, 0x20]], rat: vec![(P1, 0x40)] }));
    assert_eq!(ue.ho.location_reporting, Some(LocationReportingRequest { event: 1, area: 0, cancel_ref: None }));
    assert_eq!(ue.cn_assist.as_ref().map(|c| (c.ue_id, c.tais.clone())), Some((0x2a5, vec![(P1, TAC2)])));
    let a = &ue.ho.admitted[0].1;
    assert_eq!((a.security_result, a.flows.clone(), a.dl_forwarding, a.drb_forwarding.clone()), (Some((0, 0)), vec![(1, true)], Some(([192, 0, 2, 12], 0x5001)), vec![(1, ([192, 0, 2, 12], 0x5002))]));
    // AMF -> source: HANDOVER COMMAND with the Handover Command Transfer; the source stores the forwarding tunnels.
    let out = l.amf.handle(2, &ack);
    let (src, cmd) = out.to[0].clone();
    assert_eq!(src, 1);
    oracle::check("ho_command_transfer", &cmd, &[("ngap.gTP_TEID", "00005001"), ("ngap.gTP_TEID", "00005002"), ("ngap.qosFlowIdentifier", "1"), ("ngap.dRB_ID", "1")]);
    l.gnb(1).handle(&cmd);
    let f = &l.gnb(1).ues[&9].ho.forwarding;
    assert_eq!(f, &vec![(1, HoCommandTransfer { dl_forwarding: Some(([192, 0, 2, 12], 0x5001)), flows: vec![1], drb_forwarding: vec![(1, ([192, 0, 2, 12], 0x5002))] })]);

    // Data Forwarding Not Possible: no forwarding tunnel, no flow accepted; not-needed confidentiality -> not performed.
    let (mut l, req) = ho_lab(true, Some((2, 2)));
    let hreq = l.amf.handle(1, &req).to[0].1.clone();
    oracle::check("ho_request_no_forwarding", &hreq, &[("ngap.DataForwardingNotPossible", "0")]);
    let ack = l.gnb(2).handle(&hreq).replies[0].clone();
    oracle::check("ho_ack_no_forwarding", &ack, &[("ngap.integrityProtectionResult", "1"), ("ngap.confidentialityProtectionResult", "1")]);
    assert!(std::panic::catch_unwind(|| oracle::check("neg_ho_ack_no_forwarding", &ack, &[("ngap.dataForwardingAccepted", "0")])).is_err());
    let a = &l.gnb(2).ues[&1000].ho.admitted[0].1;
    assert_eq!((a.dl_forwarding, a.drb_forwarding.len(), a.flows.clone()), (None, 0, vec![(1, false)]));

    // Integrity "required" on a target without UP integrity: the only session fails -> HANDOVER FAILURE (8.4.2.3).
    let (mut l, req) = ho_lab(false, Some((0, 0)));
    l.gnb(2).up_integrity_supported = false;
    let ev = l.to_amf(1, req);
    assert!(has(&ev, |e| matches!(e, NgEvent::HandoverPreparationFailed { .. })), "{ev:?}");
    assert!(l.gnb(2).ues.is_empty());

    // Negative controls: the trace depth / event type / RAT restriction / forwarding tunnel of another value are rejected,
    // while the changed PDU still dissects cleanly.
    let (mut l, req) = ho_lab(false, Some((1, 0)));
    let hreq = l.amf.handle(1, &req).to[0].1.clone();
    for (f, v) in [("ngap.traceDepth", "2"), ("ngap.eventType", "0"), ("ngap.rATRestrictionInformation", "80"), ("ngap.nGRANTraceID", "0102030405060709")] {
        assert!(std::panic::catch_unwind(|| oracle::check("neg_ho_request", &hreq, &[(f, v)])).is_err(), "oracle accepted {f} = {v}");
    }
}

/// NGRAN-027 gap list (TS 38.413 V19.4.0 8.2.3.2, 9.3.4.3, 9.3.4.4): the Modify Request Transfer carries the PDU Session
/// Aggregate Maximum Bit Rate, the QoS Flow Add or Modify Request List (QoS Flow Level QoS Parameters) and the QoS Flow to
/// Release List; the gNB sets up / overwrites / releases flows and answers with the QoS Flow Add or Modify Response List and the
/// QoS Flow Failed to Add or Modify List; the AMF keeps the per-flow result. Field values on Wireshark, negative controls.
#[test]
fn pdu_session_modify_qos_flow_content() {
    let mut l = Lab::with_ue();
    let add = ModifyRequestTransfer {
        session_ambr: Some((50_000_000, 10_000_000)),
        add_or_modify: vec![QosFlowAddOrModify { qfi: 2, params: Some((5, 3)) }, QosFlowAddOrModify { qfi: 3, params: Some((7, 9)) }, QosFlowAddOrModify { qfi: 4, params: None }],
        release: vec![],
    };
    let tr = tr_modify_request(&add);
    let req = pdu_session_resource_modify_request(AMF, 9, vec![(1, None, tr.clone())]);
    check(
        "modify_request_qos_flows",
        &req,
        vec![
            e("ngap.pDUSessionAggregateMaximumBitRateDL", 50_000_000),
            e("ngap.pDUSessionAggregateMaximumBitRateUL", 10_000_000),
            e("ngap.qosFlowIdentifier", 2),
            e("ngap.qosFlowIdentifier", 4),
            e("ngap.fiveQI", 5),
            e("ngap.fiveQI", 7),
            e("ngap.priorityLevelARP", 9),
        ],
    );
    let (g, m) = l.amf.pdu_session_modify(AMF, vec![(1, None, tr)]).unwrap();
    let r = l.gnb(g).handle(&m);
    let resp = r.replies[0].clone();
    oracle::check(
        "modify_response_qos_flows",
        &resp,
        &[("ngap.qosFlowIdentifier", "2"), ("ngap.qosFlowIdentifier", "3"), ("ngap.qosFlowIdentifier", "4"), ("ngap.protocol", "4")],
    );
    let ue = &l.gnb(1).ues[&9];
    assert_eq!(ue.qos_flows[&1].iter().map(|(q, p)| (*q, *p)).collect::<Vec<_>>(), vec![(2, (5, 3)), (3, (7, 9))]);
    assert_eq!(ue.session_ambr[&1], (50_000_000, 10_000_000));
    l.amf.handle(1, &resp);
    assert_eq!(l.amf.qos_modify_results, vec![(AMF, 1, vec![2, 3], vec![4])]);

    // Modify flow 2 without parameters (existing: kept), overwrite flow 3 (5QI 9), release flow 2.
    let next = ModifyRequestTransfer {
        session_ambr: None,
        add_or_modify: vec![QosFlowAddOrModify { qfi: 3, params: Some((9, 9)) }],
        release: vec![(2, cause_nas(nas_cause::NORMAL_RELEASE))],
    };
    let (g, m) = l.amf.pdu_session_modify(AMF, vec![(1, None, tr_modify_request(&next))]).unwrap();
    oracle::check("modify_request_release", &m, &[("ngap.qosFlowIdentifier", "2"), ("ngap.nas", "0"), ("ngap.fiveQI", "9")]);
    let r = l.gnb(g).handle(&m);
    oracle::check("modify_response_overwrite", &r.replies[0], &[("ngap.qosFlowIdentifier", "3")]);
    assert_eq!(l.gnb(1).ues[&9].qos_flows[&1].iter().map(|(q, p)| (*q, *p)).collect::<Vec<_>>(), vec![(3, (9, 9))]);
    assert_eq!(parse_tr_modify_request(&tr_modify_request(&next)), Some(next));

    // Negative controls: 5QI 6 instead of 5, the failed flow 3 instead of 4 (cause semantic-error is on flow 4 only).
    assert!(std::panic::catch_unwind(|| oracle::check("neg_modify_5qi", &encode(&req).unwrap(), &[("ngap.fiveQI", "6")])).is_err());
    let only_fail = tr_modify_response(&[], &[(4, cause_protocol(PROTOCOL_SEMANTIC_ERROR))]);
    let p = pdu_session_resource_modify_response_transfers(AMF, 9, &[(1, only_fail)], &[]);
    oracle::check("modify_response_failed_only", &encode(&p).unwrap(), &[("ngap.qosFlowIdentifier", "4")]);
    assert!(std::panic::catch_unwind(|| oracle::check("neg_modify_failed_flow", &encode(&p).unwrap(), &[("ngap.qosFlowIdentifier", "3")])).is_err());
}

/// Partial admission (8.4.2.2 / 8.4.1.2): the target admits session 2 (integrity "preferred") and fails session 1 (integrity
/// "required" on a target without UP integrity: up-integrity-protection-not-possible, 8.2.1.2 behaviour) in the PDU Session
/// Resource Failed to Setup List; the AMF lists session 1 in the HANDOVER COMMAND's PDU Session Resource to Release List and the
/// source records it as not admitted. tshark field values on both PDUs.
#[test]
fn handover_partial_admission_releases_the_failed_session() {
    let mut l = Lab::with_ue();
    l.gnb(1).ues.get_mut(&9).unwrap().sessions.insert(2);
    let u = l.amf.ues.get_mut(&AMF).unwrap();
    u.info.sessions.get_mut(&1).unwrap().setup_transfer = tr_setup_request_ext([198, 51, 100, 5], 0x77, 1, 9, false, Some((0, 0)));
    u.info.sessions.insert(2, SessionInfo { snssai: (1, Some([0, 0, 1])), setup_transfer: tr_setup_request_ext([198, 51, 100, 5], 0x78, 1, 9, false, Some((1, 0))), up_policy: None });
    l.gnb(2).up_integrity_supported = false;
    let container = src_to_tgt_container(&[0x00], P1, 0x2, 0x1);
    let req = l.gnb(1).handover_required(9, (0x102, 24), TAC2, cause_radio(radio::NG_INTRA_SYSTEM_HANDOVER_TRIGGERED), &container).unwrap();
    let hreq = l.amf.handle(1, &req).to[0].1.clone();
    let ack = l.gnb(2).handle(&hreq).replies[0].clone();
    oracle::check("ho_ack_partial", &ack, &[("ngap.pDUSessionID", "2"), ("ngap.pDUSessionID", "1"), ("ngap.radioNetwork", "37"), ("ngap.integrityProtectionResult", "1")]);
    assert_eq!(l.gnb(2).ues[&1000].sessions.iter().copied().collect::<Vec<_>>(), vec![2]);
    let cmd = l.amf.handle(2, &ack).to[0].1.clone();
    oracle::check("ho_command_to_release", &cmd, &[("ngap.pDUSessionID", "1"), ("ngap.pDUSessionID", "2"), ("ngap.radioNetwork", "37")]);
    assert!(std::panic::catch_unwind(|| oracle::check("neg_ho_command_to_release", &cmd, &[("ngap.radioNetwork", "13")])).is_err());
    let r = l.gnb(1).handle(&cmd);
    assert!(r.events.iter().any(|e| matches!(e, NgEvent::HandoverCommand { ran: 9, .. })));
    assert_eq!(l.gnb(1).ues[&9].ho.not_admitted, vec![1]);
    assert_eq!(l.gnb(1).ues[&9].ho.forwarding.iter().map(|f| f.0).collect::<Vec<_>>(), vec![2]);
}

/// UE History Information (9.3.1.95, 8.4.2.2): the target stores the history of the container and the next handover's container
/// puts the cell the UE leaves on top (most recent first, at most 16). Two handovers g1 -> g2 -> g1; tshark field values.
#[test]
fn ue_history_is_collected_and_passed_on_at_the_next_handover() {
    let mut l = Lab::with_ue();
    let info = [PduSessionResourceInformation { session: 1, flows: vec![1], dl_forwarding: vec![], drbs: vec![] }];
    let c1 = src_to_tgt_container_history(&[0x00], P1, 0x2, &l.gnb(1).ue_history(9, 75), &info);
    let req = l.gnb(1).handover_required(9, (0x102, 24), TAC2, cause_radio(radio::NG_INTRA_SYSTEM_HANDOVER_TRIGGERED), &c1).unwrap();
    l.to_amf(1, req);
    assert_eq!(l.gnb(2).ues[&1000].ho.history, vec![(0x1, 75)]);
    let n = l.gnb(2).handover_notify(1000).unwrap();
    l.to_amf(2, n);
    // back to gNB 1 after 30 s on gNB 2: history = [cell 2 (30 s), cell 1 (75 s)]
    let h = l.gnb(2).ue_history(1000, 30);
    assert_eq!(h, vec![(0x2, 30), (0x1, 75)]);
    let c2 = src_to_tgt_container_history(&[0x00], P1, 0x1, &h, &info);
    let req = l.gnb(2).handover_required(1000, (0x101, 24), TAC1, cause_radio(radio::NG_INTRA_SYSTEM_HANDOVER_TRIGGERED), &c2).unwrap();
    oracle::check("ho_required_ue_history", &req, &[("ngap.timeUEStayedInCell", "30"), ("ngap.timeUEStayedInCell", "75")]);
    assert!(std::panic::catch_unwind(|| oracle::check("neg_ue_history", &req, &[("ngap.timeUEStayedInCell", "60")])).is_err());
    let ev = l.to_amf(2, req);
    assert!(has(&ev, |e| matches!(e, NgEvent::HandoverCommand { .. })), "{ev:?}");
    let back = l.gnb(1).ues.values().find(|u| u.state == GnbUeState::HandoverExecuting).unwrap();
    assert_eq!(back.ho.history, vec![(0x2, 30), (0x1, 75)]);
    // capped at 16 cells
    let long: Vec<(u64, u16)> = (0..20).map(|k| (k, 1)).collect();
    assert_eq!(parse_src_to_tgt_history(&src_to_tgt_container_history(&[0], P1, 1, &long, &[])).len(), 16);
}

/// TNGRELOCprep (8.4.1.2): with no answer from the AMF before expiry the source cancels with cause "TNGRELOCprep expiry" and
/// ignores a HANDOVER COMMAND that arrives after the cancel. No timer runs without a host value (TS 38.413 gives none).
#[test]
fn tngrelocprep_expiry_cancels_and_a_late_command_is_ignored() {
    let (mut l, _req) = ho_lab(false, None);
    assert!(l.gnb(1).tick(1_000_000).is_empty(), "no value -> no timer");
    // With a host value (test value 500 ms); the AMF's answer is held back until after the expiry.
    let mut l = Lab::with_ue();
    l.gnb(1).tngrelocprep_ms = Some(500);
    l.gnb(1).tick(10_000);
    let container = src_to_tgt_container(&[0x00], P1, 0x2, 0x1);
    let req = l.gnb(1).handover_required(9, (0x102, 24), TAC2, cause_radio(radio::NG_INTRA_SYSTEM_HANDOVER_TRIGGERED), &container).unwrap();
    let out = l.amf.handle(1, &req);
    let ack = l.gnb(2).handle(&out.to[0].1).replies[0].clone();
    let cmd = l.amf.handle(2, &ack).to[0].1.clone();
    assert!(l.gnb(1).tick(10_499).is_empty());
    let c = l.gnb(1).tick(10_500);
    assert_eq!(c.len(), 1);
    oracle::check("ho_cancel_tngrelocprep", &c[0], &[("ngap.radioNetwork", "10")]);
    assert!(std::panic::catch_unwind(|| oracle::check("neg_ho_cancel_cause", &c[0], &[("ngap.radioNetwork", "9")])).is_err());
    let r = l.gnb(1).handle(&cmd);
    assert!(r.replies.is_empty() && r.events.is_empty(), "late HANDOVER COMMAND ignored: {r:?}");
    assert_eq!(l.gnb(1).ues[&9].state, GnbUeState::HandoverPreparing);
    let ev = l.to_amf(1, c[0].clone());
    assert!(has(&ev, |e| matches!(e, NgEvent::HandoverCancelled { ran: 9, .. })));
    assert_eq!(l.gnb(1).ues[&9].state, GnbUeState::Connected);
}

#[test]
fn ng_reset_all_partial_and_acknowledge() {
    let mut l = Lab::with_ue();
    l.amf.register_ue(1, 10, AMF + 1, ue_info());
    l.gnb(1).register_ue(10, AMF + 1, &[1]);
    // gNB resets one UE (by RAN id only).
    let r = l.gnb(1).ng_reset(cause_misc(misc::CONTROL_PROCESSING_OVERLOAD), Some(vec![(None, Some(10))])).unwrap();
    let ev = l.to_amf(1, r);
    assert!(has(&ev, |e| matches!(e, NgEvent::NgResetReceived { all: false, .. })));
    assert!(has(&ev, |e| matches!(e, NgEvent::NgResetDone)));
    assert!(!l.amf.ues.contains_key(&(AMF + 1)) && l.amf.ues.contains_key(&AMF));
    // AMF resets everything on the interface.
    let r = l.amf.ng_reset(1, cause_transport(transport::UNAVAILABLE), None).unwrap();
    let ev = l.to_gnb(r);
    assert!(has(&ev, |e| matches!(e, NgEvent::NgResetReceived { all: true, .. })));
    assert!(has(&ev, |e| matches!(e, NgEvent::NgResetDone)));
    assert!(l.gnb(1).ues.is_empty() && l.amf.ues.is_empty());
    // Acknowledge without a Reset is refused.
    let stray = encode(&ng_reset_ack(None)).unwrap();
    let ev = l.to_amf(1, stray);
    assert!(has(&ev, |e| matches!(e, NgEvent::ProtocolError { .. })));
}

#[test]
fn overload_start_stop_and_configuration_updates() {
    let mut l = Lab::new();
    let o = l.amf.overload_start(1, Some(1), Some(30)).unwrap();
    let ev = l.to_gnb(o);
    assert!(has(&ev, |e| matches!(e, NgEvent::Overload { start: true, action: Some(1), reduction: Some(30) })));
    assert_eq!(l.gnb(1).overload, Some((Some(1), Some(30))));
    let o = l.amf.overload_stop(1).unwrap();
    l.to_gnb(o);
    assert_eq!(l.gnb(1).overload, None);
    assert!(!l.amf.gnbs[&1].overloaded);

    // RAN Configuration Update: the AMF learns the new TA list.
    let u = l.gnb(1).ran_configuration_update(Some("sw-gnb-1b"), Some(supported_tas_for(&[[0, 0, 7]])), None).unwrap();
    let ev = l.to_amf(1, u);
    assert!(has(&ev, |e| matches!(e, NgEvent::ConfigUpdated)));
    assert_eq!(l.amf.gnbs[&1].tacs, vec![[0, 0, 7]]);
    // AMF Configuration Update acknowledged by the gNB.
    let u = l.amf.amf_configuration_update(1, Some("sw-amf-x"), Some(100)).unwrap();
    let ev = l.to_gnb(u);
    assert!(ev.iter().filter(|e| matches!(e, NgEvent::ConfigUpdated)).count() == 2);
}

/// NGRAN-002, TS 38.413 V19.4.0 8.7.6 / 9.2.6.11: AMF Status Indication. Wireshark decodes the Unavailable GUAMI List, the
/// gNB stops selecting the indicated GUAMIs (with the backup AMF of the item), a repeated GUAMI keeps one entry, and an
/// indication without its mandatory list is answered with an Error Indication.
#[test]
fn amf_status_indication_marks_guamis_unavailable() {
    let g1 = UnavailableGuami { plmn: P1, region: 2, set: 1, ptr: 0, apply_timer: true, backup_amf: Some("sw-amf-b".into()) };
    let g2 = UnavailableGuami { plmn: P1, region: 2, set: 513, ptr: 33, apply_timer: false, backup_amf: None };
    let p = amf_status_indication(&[g1.clone(), g2.clone()]);
    check(
        "amf_status_indication",
        &p,
        vec![e("ngap.aMFRegionID", "02"), e("ngap.aMFSetID", "0040"), e("ngap.aMFSetID", "8040"), e("ngap.aMFPointer", "84"), e("ngap.timerApproachForGUAMIRemoval", 0), e("ngap.backupAMFName", "sw-amf-b")],
    );
    assert_eq!(parse_unavailable_guamis(p.get(ID_UNAVAILABLE_GUAMI_LIST).unwrap()), vec![g1.clone(), g2.clone()]);
    // Negative control: the oracle does not accept another backup AMF name.
    let b = encode(&p).unwrap();
    assert!(std::panic::catch_unwind(|| oracle::check("neg_backup_amf", &b, &[("ngap.backupAMFName", "sw-amf-c")])).is_err());

    let mut l = Lab::new();
    assert_eq!(l.gnb(1).guami_available(P1, 2, 1, 0), Ok(()));
    let o = l.amf.amf_status_indication(1, &[g1.clone(), g2]).unwrap();
    let ev = l.to_gnb(o);
    assert!(has(&ev, |e| matches!(e, NgEvent::AmfStatus { unavailable: 2 })));
    assert_eq!(l.gnb(1).guami_available(P1, 2, 1, 0), Err(Some("sw-amf-b")));
    assert_eq!(l.gnb(1).guami_available(P1, 2, 513, 33), Err(None));
    assert_eq!(l.gnb(1).guami_available(P1, 2, 2, 0), Ok(()));
    // The same GUAMI indicated again replaces its entry (now without a backup AMF).
    let o = l.amf.amf_status_indication(1, &[UnavailableGuami { backup_amf: None, ..g1 }]).unwrap();
    let ev = l.to_gnb(o);
    assert!(has(&ev, |e| matches!(e, NgEvent::AmfStatus { unavailable: 2 })));
    assert_eq!(l.gnb(1).guami_available(P1, 2, 1, 0), Err(None));
    assert!(matches!(l.amf.amf_status_indication(77, &[]), Err(NgError::NoSuchGnb(77))));

    // Without the Unavailable GUAMI List (mandatory, criticality reject) the message is answered with an Error Indication
    // (clause 10.3.5, class 2 procedure) and nothing is stored.
    assert!(matches!(encode(&Pdu::new(&AMF_STATUS_INDICATION)), Err(AperError::Missing(_))));
    let mut w = Writer::default();
    w.bit(false);
    encode_value(&mut w, &Ty::Ies(&[]), &V::Ies(vec![])).unwrap();
    let body = w.finish();
    let mut o = Writer::default();
    o.bit(false);
    o.bits(0, 2);
    o.constrained(u64::from(PROC_AMF_STATUS_INDICATION), 256).unwrap();
    o.bits(1, 2);
    o.open_type(&body).unwrap();
    let mut fresh = Lab::new();
    let r = fresh.gnb(1).handle(&o.finish());
    assert_eq!(r.replies.len(), 1);
    oracle::check("amf_status_missing_list", &r.replies[0], &[("ngap.procedureCode", "9"), ("ngap.iE_ID", "120"), ("ngap.typeOfError", "1")]);
    assert!(fresh.gnb(1).unavailable_guamis.is_empty());
}

fn supported_tas_for(tacs: &[[u8; 3]]) -> V {
    V::List(
        tacs.iter()
            .map(|t| {
                V::seq(vec![
                    ("tAC", oct(t)),
                    ("broadcastPLMNList", V::List(vec![V::seq(vec![("pLMNIdentity", oct(&P1)), ("tAISliceSupportList", V::List(vec![V::seq(vec![("s-NSSAI", snssai(1, None))])]))])])),
                ])
            })
            .collect(),
    )
}

#[test]
fn radio_capability_procedures_and_nas_non_delivery() {
    let mut l = Lab::with_ue();
    let c = l.gnb(1).ue_radio_capability_info(9, &[0x00, 0x00]).unwrap();
    let ev = l.to_amf(1, c);
    assert!(has(&ev, |e| matches!(e, NgEvent::RadioCapability { .. })));
    assert_eq!(l.amf.ues[&AMF].radio_capability.as_deref(), Some(&[0x00, 0x00][..]));
    let chk = l.amf.ue_radio_capability_check(AMF).unwrap();
    let ev = l.to_gnb(chk);
    assert!(has(&ev, |e| matches!(e, NgEvent::RadioCapabilityChecked { ims_voice: true, .. })));
    assert!(l.gnb(1).ues[&9].radio_capability_checked);
    // NAS Non Delivery Indication.
    let n = l.gnb(1).nas_non_delivery(9, &NAS_OK, cause_radio(radio::RADIO_CONNECTION_WITH_UE_LOST)).unwrap();
    let ev = l.to_amf(1, n);
    assert!(has(&ev, |e| matches!(e, NgEvent::NasNonDelivery { ran: 9, .. })));
    // UERadioCapabilityIDMapping request/response.
    let m = encode(&Pdu::new(&UE_RADIO_CAP_ID_MAPPING_REQUEST).with(ID_UE_RADIO_CAPABILITY_ID, oct(&[1, 2, 3, 4]))).unwrap();
    let out = l.amf.handle(1, &m);
    assert_eq!(out.to.len(), 1);
    l.tap("id_mapping_response", &out.to[0].1);
}

#[test]
fn reroute_nas_and_downlink_nas() {
    let mut l = Lab::with_ue();
    let r = l.amf.reroute_nas(1, 9, Some(AMF), &ngap_message_inner(), 3).unwrap();
    let ev = l.to_gnb(r);
    assert!(has(&ev, |e| matches!(e, NgEvent::Rerouted { ran: 9, amf_set: 3 })));
    let d = l.amf.downlink_nas(AMF, &NAS_OK).unwrap();
    let ev = l.to_gnb(d);
    assert!(has(&ev, |e| matches!(e, NgEvent::NasDelivered { ran: 9, nas } if nas == &NAS_OK)));
}

#[test]
fn suspend_and_resume() {
    let mut l = Lab::with_ue();
    let s = l.gnb(1).ue_context_suspend(9).unwrap();
    let ev = l.to_amf(1, s);
    assert!(has(&ev, |e| matches!(e, NgEvent::UeSuspended { .. })));
    assert_eq!((l.amf.ue_state(AMF), l.gnb(1).ues[&9].state), (Some(AmfUeState::Suspended), GnbUeState::Suspended));
    // Suspend again: refused locally; a stray response is a state error.
    assert!(l.gnb(1).ue_context_suspend(9).is_err());
    let r = l.gnb(1).ue_context_resume(9).unwrap();
    let ev = l.to_amf(1, r);
    assert!(has(&ev, |e| matches!(e, NgEvent::UeResumed { sessions, .. } if sessions == &[1])));
    assert_eq!((l.amf.ue_state(AMF), l.gnb(1).ues[&9].state), (Some(AmfUeState::Connected), GnbUeState::Connected));
    // Resume of a UE the AMF does not consider suspended -> Failure.
    let mut l = Lab::with_ue();
    l.gnb(1).ues.get_mut(&9).unwrap().state = GnbUeState::Suspended;
    let r = l.gnb(1).ue_context_resume(9).unwrap();
    let ev = l.to_amf(1, r);
    assert!(has(&ev, |e| matches!(e, NgEvent::UeResumeFailed { .. })));
    assert_eq!(l.gnb(1).ues[&9].state, GnbUeState::Suspended);
}

// ------------------------------------------------- clause 10 (criticality)

fn raw_pdu_with(p: Pdu) -> Vec<u8> {
    encode(&p).unwrap()
}

#[test]
fn unknown_ie_reject_on_initiating_message_yields_failure_with_diagnostics() {
    let mut l = Lab::with_ue();
    let _ = l.amf.ue_context_modification(AMF, None, None, false).unwrap(); // makes the failure expected
    let bad = raw_pdu_with(ue_context_modification_request(AMF, 9).with_raw(3000, Crit::Reject, &[0x00]));
    let before = l.gnb(1).ues[&9].clone();
    let ev = l.to_gnb((1, bad));
    // UEContextModificationFailure, cause protocol abstract-syntax-error-reject, with diagnostics.
    assert!(has(&ev, |e| matches!(e, NgEvent::UeModificationFailed { cause, .. } if *cause == cause_protocol(PROTOCOL_ABSTRACT_SYNTAX_ERROR_REJECT))));
    assert_eq!(l.gnb(1).ues[&9], before, "procedure not started");
    // Inspect the failure PDU itself with tshark value assertions.
    let r = l.gnb(1).handle(&raw_pdu_with(ue_context_modification_request(AMF, 9).with_raw(3000, Crit::Reject, &[0x00])));
    assert_eq!(r.replies.len(), 1);
    oracle::check(
        "clause10_reject_failure",
        &r.replies[0],
        &[
            ("ngap.procedureCode", "40"),
            ("ngap.protocol", "1"),
            ("ngap.iE_ID", "3000"),
            ("ngap.iECriticality", "0"),
            ("ngap.typeOfError", "0"),
            ("ngap.triggeringMessage", "0"),
            ("ngap.procedureCriticality", "0"),
        ],
    );
}

#[test]
fn unknown_ie_reject_without_failure_message_yields_error_indication() {
    let mut l = Lab::with_ue();
    // PDU Session Resource Notify has no failure message: Error Indication.
    let bad = raw_pdu_with(pdu_session_resource_notify(AMF, 9, &[(1, tr_empty())], &[]).with_raw(3001, Crit::Reject, &[0x01]));
    let r = l.amf.handle(1, &bad);
    assert_eq!(r.to.len(), 1);
    oracle::check(
        "clause10_reject_error_indication",
        &r.to[0].1,
        &[("ngap.procedureCode", "9"), ("ngap.protocol", "1"), ("ngap.iE_ID", "3001"), ("ngap.AMF_UE_NGAP_ID", &AMF.to_string()), ("ngap.RAN_UE_NGAP_ID", "9")],
    );
    assert!(!r.events.iter().any(|e| matches!(e, NgEvent::PduSessionNotify { .. })), "not processed");
}

#[test]
fn unknown_ie_notify_proceeds_and_reports_ignore_is_silent() {
    let mut l = Lab::with_ue();
    let ok = ue_context_modification_request(AMF, 9);
    // notify: processed, plus Error Indication with ignore-and-notify.
    let b = raw_pdu_with(ok.clone().with_raw(3002, Crit::Notify, &[0x02]));
    let r = l.gnb(1).handle(&b);
    assert!(r.events.iter().any(|e| matches!(e, NgEvent::UeModified { .. })));
    assert_eq!(r.replies.len(), 2, "response + error indication");
    let ei = r.replies.iter().find(|b| peek(b) == Some((Kind::Initiating, PROC_ERROR_INDICATION))).unwrap();
    oracle::check("clause10_notify", ei, &[("ngap.protocol", "2"), ("ngap.iE_ID", "3002"), ("ngap.iECriticality", "2"), ("ngap.typeOfError", "0")]);
    // ignore: processed, nothing extra.
    let b = raw_pdu_with(ok.with_raw(3003, Crit::Ignore, &[0x03]));
    let r = l.gnb(1).handle(&b);
    assert!(r.events.iter().any(|e| matches!(e, NgEvent::UeModified { .. })));
    assert_eq!(r.replies.len(), 1, "response only");
}

#[test]
fn missing_mandatory_ie_follows_its_criticality() {
    let mut l = Lab::with_ue();
    // UE Context Modification Request without RAN-UE-NGAP-ID (reject): failure.
    let p = Pdu::new(&UE_CTX_MOD_REQUEST).with(ID_AMF_UE_NGAP_ID, amf_ue(AMF));
    let mut bytes = Vec::new();
    // encode() refuses to build it, so craft the wire with the missing IE
    // by encoding a request and removing the IE from the tree via raw build.
    assert!(matches!(encode(&p), Err(AperError::Missing(_))));
    // Build it through a message def that tolerates the omission: use a
    // permissive copy of the table.
    static PERMISSIVE: MsgDef = MsgDef { proc: PROC_UE_CONTEXT_MODIFICATION, kind: Kind::Initiating, name: "perm", crit: Crit::Reject, opaque: false, ies: &[
        IeDef { id: ID_AMF_UE_NGAP_ID, name: "AMF-UE-NGAP-ID", crit: Crit::Reject, pres: Pres::Optional, ty: &AMF_UE_NGAP_ID },
    ] };
    let mut w = Writer::default();
    w.bit(false);
    encode_value(&mut w, &Ty::Ies(PERMISSIVE.ies), &V::Ies(vec![Ie { id: ID_AMF_UE_NGAP_ID, crit: Crit::Reject, val: IeVal::V(amf_ue(AMF)) }])).unwrap();
    let body = w.finish();
    let mut o = Writer::default();
    o.bit(false);
    o.bits(0, 2);
    o.constrained(u64::from(PROC_UE_CONTEXT_MODIFICATION), 256).unwrap();
    o.bits(0, 2);
    o.open_type(&body).unwrap();
    bytes.extend(o.finish());
    let r = l.gnb(1).handle(&bytes);
    assert_eq!(r.replies.len(), 1);
    oracle::check("clause10_missing", &r.replies[0], &[("ngap.procedureCode", "40"), ("ngap.iE_ID", "85"), ("ngap.typeOfError", "1"), ("ngap.iECriticality", "0")]);
}

#[test]
fn unknown_procedure_code_follows_procedure_criticality() {
    let mut l = Lab::with_ue();
    for (crit, expect_reply) in [(Crit::Reject, true), (Crit::Notify, true), (Crit::Ignore, false)] {
        let mut o = Writer::default();
        o.bit(false);
        o.bits(0, 2);
        o.constrained(200, 256).unwrap();
        o.bits(crit as u64, 2);
        o.open_type(&[0x00, 0x00, 0x00]).unwrap();
        let r = l.gnb(1).handle(&o.finish());
        assert_eq!(!r.replies.is_empty(), expect_reply, "{crit:?}");
        if expect_reply {
            let cause = if crit == Crit::Reject { "1" } else { "2" };
            oracle::check("clause10_unknown_procedure", &r.replies[0], &[("ngap.procedureCode", "9"), ("ngap.protocol", cause), ("ngap.procedureCode", "200")]);
        }
    }
}

#[test]
fn unknown_critical_ie_in_a_response_terminates_with_error_indication() {
    let mut l = Lab::with_ue();
    let m = l.amf.ue_context_modification(AMF, None, None, false).unwrap();
    // The gNB-side response carries a reject IE the AMF does not know.
    let resp = raw_pdu_with(ue_context_modification_response(AMF, 9, None).with_raw(3004, Crit::Reject, &[0x00]));
    let _ = m;
    let out = l.amf.handle(1, &resp);
    assert_eq!(out.to.len(), 1);
    assert_eq!(peek(&out.to[0].1), Some((Kind::Initiating, PROC_ERROR_INDICATION)));
    assert!(!out.events.iter().any(|e| matches!(e, NgEvent::UeModified { .. })));
}

#[test]
fn garbage_gets_transfer_syntax_error() {
    let mut l = Lab::with_ue();
    let r = l.gnb(1).handle(&[0x00, 0x29, 0x00]);
    assert_eq!(r.replies.len(), 1);
    oracle::check("transfer_syntax_error", &r.replies[0], &[("ngap.procedureCode", "9"), ("ngap.protocol", "0")]);
}

#[test]
fn unknown_ue_ids_get_error_indication_at_the_amf_too() {
    let mut l = Lab::with_ue();
    let b = encode(&rrc_inactive_transition_report(999, 9, false, uli_nr(P1, 1, TAC1))).unwrap();
    let ev = l.to_amf(1, b);
    assert!(has(&ev, |e| matches!(e, NgEvent::ErrorIndicationReceived { cause: Some(c), .. } if *c == cause_radio(radio::UNKNOWN_LOCAL_UE_NGAP_ID))));
    let b = encode(&rrc_inactive_transition_report(AMF, 77, false, uli_nr(P1, 1, TAC1))).unwrap();
    let ev = l.to_amf(1, b);
    assert!(has(&ev, |e| matches!(e, NgEvent::ErrorIndicationReceived { cause: Some(c), .. } if *c == cause_radio(radio::INCONSISTENT_REMOTE_UE_NGAP_ID))));
}

#[test]
fn error_indication_clears_pending_state() {
    let mut l = Lab::with_ue();
    let m = l.amf.ue_context_modification(AMF, None, None, false).unwrap();
    let _ = m; // the gNB never answers; it sends an Error Indication instead
    let ei = encode(&error_indication_msg(Some(AMF), Some(9), Some(cause_radio(radio::UNSPECIFIED)))).unwrap();
    let ev = l.to_amf(1, ei);
    assert!(has(&ev, |e| matches!(e, NgEvent::ErrorIndicationReceived { .. })));
    // A late response is now unexpected.
    let late = encode(&ue_context_modification_response(AMF, 9, None)).unwrap();
    let ev = l.to_amf(1, late);
    assert!(has(&ev, |e| matches!(e, NgEvent::ProtocolError { .. })));
}

#[test]
fn criticality_diagnostics_value_round_trip() {
    let d = diag_sample();
    assert_eq!(CritDiag::from_v(&d.to_v()), Some(d));
}

#[test]
fn engine_rejects_malformed_values() {
    // Out of range, wrong type, unknown field, missing mandatory field.
    assert!(encode_standalone(&PDU_SESSION_ID, &V::Int(256)).is_err());
    assert!(encode_standalone(&PDU_SESSION_ID, &V::Octets(vec![])).is_err());
    assert!(encode_standalone(&TAI, &V::seq(vec![("pLMNIdentity", oct(&P1))])).is_err());
    assert!(encode_standalone(&TAI, &V::seq(vec![("pLMNIdentity", oct(&P1)), ("tAC", oct(&TAC1)), ("bogus", V::Null)])).is_err());
    assert!(encode_standalone(&AMF_NAME, &V::Str(String::new())).is_err());
    // Truncated PDUs never panic.
    let full = encode(&handover_request_ack(AMF, 1, &[(1, tr_handover_ack([1, 2, 3, 4], 5, 1))], &tgt_to_src_container(&[0]))).unwrap();
    for n in 0..full.len() {
        let _ = decode(&full[..n]);
    }
}

#[test]
fn ng_setup_failure_over_the_sctp_link() {
    use crate::ng_link::{AmfN2, GnbN2};
    use crate::ngap_setup::{BroadcastPlmn, Guami, NgSetupRequest, NgSetupResponse, PagingDrx, Snssai, SupportedTa};
    use crate::sctp::{SctpInitChunk, SctpPacket};
    use core::net::SocketAddr;
    let init = |tag, tsn| SctpInitChunk { initiate_tag: tag, advertised_receiver_window: 65_535, outbound_streams: 2, inbound_streams: 2, initial_tsn: tsn, parameters: vec![] };
    let response = NgSetupResponse {
        amf_name: "sw-amf".into(),
        served_guamis: vec![Guami { plmn: P1, amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 }],
        relative_amf_capacity: 255,
        plmn_support: vec![BroadcastPlmn { plmn: P1, slices: vec![Snssai { sst: 1, sd: None }] }],
    };
    let from: SocketAddr = "[fd00::2]:40000".parse().unwrap();
    let amf_addr: SocketAddr = "[fd00::1]:38412".parse().unwrap();
    let mut gnb = GnbN2::new(40000, init(0x1111_2222, 7_000)).unwrap();
    let mut amf = AmfN2::new([7; 32], init(0x3333_4444, 9_000), amf_addr, response).unwrap();
    amf.refuse_setup(cause_misc(misc::UNSPECIFIED), Some(2)).unwrap();
    let pump = |gnb: &mut GnbN2, amf: &mut AmfN2, mut to_amf: Vec<Vec<u8>>, tap: &mut Vec<Vec<u8>>| {
        let mut to_gnb: Vec<Vec<u8>> = Vec::new();
        for _ in 0..16 {
            for p in to_amf.drain(..) {
                tap.push(p.clone());
                to_gnb.extend(amf.receive(&p, from, 100).unwrap());
            }
            for p in to_gnb.drain(..) {
                tap.push(p.clone());
                to_amf.extend(gnb.receive(&p).unwrap());
            }
            if to_amf.is_empty() && to_gnb.is_empty() {
                break;
            }
        }
    };
    let mut tap = Vec::new();
    let c = gnb.connect().unwrap();
    pump(&mut gnb, &mut amf, vec![c], &mut tap);
    let req = gnb
        .send_ng_setup(&NgSetupRequest {
            plmn: P1,
            gnb_id: 1,
            gnb_id_bits: 22,
            ran_node_name: None,
            supported_tas: vec![SupportedTa { tac: TAC1, plmns: vec![BroadcastPlmn { plmn: P1, slices: vec![Snssai { sst: 1, sd: None }] }] }],
            default_paging_drx: PagingDrx::V128,
        })
        .unwrap();
    pump(&mut gnb, &mut amf, vec![req], &mut tap);
    assert!(gnb.ng_setup_response().is_none());
    let failure = gnb.ng_setup_failure().expect("NGSetupFailure delivered over SCTP").to_vec();
    assert!(amf.connected_gnb().is_none());
    oracle::check("ng_setup_failure_link", &failure, &[("ngap.procedureCode", "21"), ("ngap.misc", "5"), ("ngap.TimeToWait", "2")]);
    assert!(gnb.send_ue_associated(1, &[0]).is_err(), "no UE signalling after a refused setup");
    let _ = SctpPacket::parse(&tap[0]);
    assert_eq!(gnb.outstanding() + amf.outstanding(), 0);
}

#[test]
fn non_ue_pdus_travel_on_stream_zero_after_setup() {
    use crate::ng_link::{AmfN2, GnbN2};
    use crate::ngap_setup::{BroadcastPlmn, Guami, NgSetupRequest, NgSetupResponse, PagingDrx, Snssai, SupportedTa};
    use crate::sctp::SctpInitChunk;
    use core::net::SocketAddr;
    let init = |tag, tsn| SctpInitChunk { initiate_tag: tag, advertised_receiver_window: 65_535, outbound_streams: 2, inbound_streams: 2, initial_tsn: tsn, parameters: vec![] };
    let response = NgSetupResponse {
        amf_name: "sw-amf".into(),
        served_guamis: vec![Guami { plmn: P1, amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 }],
        relative_amf_capacity: 255,
        plmn_support: vec![BroadcastPlmn { plmn: P1, slices: vec![Snssai { sst: 1, sd: None }] }],
    };
    let from: SocketAddr = "[fd00::2]:40000".parse().unwrap();
    let amf_addr: SocketAddr = "[fd00::1]:38412".parse().unwrap();
    let mut gnb = GnbN2::new(40000, init(0x1111_2222, 7_000)).unwrap();
    let mut amf = AmfN2::new([7; 32], init(0x3333_4444, 9_000), amf_addr, response).unwrap();
    let pump = |gnb: &mut GnbN2, amf: &mut AmfN2, mut to_amf: Vec<Vec<u8>>| {
        let mut to_gnb: Vec<Vec<u8>> = Vec::new();
        for _ in 0..16 {
            for p in to_amf.drain(..) {
                to_gnb.extend(amf.receive(&p, from, 100).unwrap());
            }
            for p in to_gnb.drain(..) {
                to_amf.extend(gnb.receive(&p).unwrap());
            }
            if to_amf.is_empty() && to_gnb.is_empty() {
                break;
            }
        }
    };
    let c = gnb.connect().unwrap();
    pump(&mut gnb, &mut amf, vec![c]);
    let req = gnb
        .send_ng_setup(&NgSetupRequest {
            plmn: P1,
            gnb_id: 1,
            gnb_id_bits: 22,
            ran_node_name: None,
            supported_tas: vec![SupportedTa { tac: TAC1, plmns: vec![BroadcastPlmn { plmn: P1, slices: vec![Snssai { sst: 1, sd: None }] }] }],
            default_paging_drx: PagingDrx::V128,
        })
        .unwrap();
    pump(&mut gnb, &mut amf, vec![req]);
    // gNB -> AMF: RAN Configuration Update; AMF -> gNB: Overload Start.
    let u = gnb.send_non_ue_associated(&encode(&ran_configuration_update(Some("sw-gnb-x"), None, None)).unwrap()).unwrap();
    pump(&mut gnb, &mut amf, vec![u]);
    let got = amf.take_non_ue_messages();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].stream_id, 0);
    assert_eq!(peek(&got[0].data), Some((Kind::Initiating, PROC_RAN_CONFIGURATION_UPDATE)));
    let o = amf.send_non_ue_associated(&encode(&overload_start(Some(0), None)).unwrap()).unwrap();
    let acks = gnb.receive(&o).unwrap();
    for p in acks {
        amf.receive(&p, from, 100).unwrap();
    }
    let got = gnb.take_non_ue_messages();
    assert_eq!(got.len(), 1);
    assert_eq!(peek(&got[0].data), Some((Kind::Initiating, PROC_OVERLOAD_START)));
}

// ---------------------------------------------- session 9: optional IEs of NGRAN-001/022/036/041

const AMF_IP2: [u8; 4] = [198, 51, 100, 20];
const AMF_IP3: [u8; 4] = [198, 51, 100, 21];
const AMF_IP6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20];
const GNB_IP: [u8; 4] = [192, 0, 2, 11];

fn ng_setup_request_ext() -> Pdu {
    Pdu::new(&NG_SETUP_REQUEST)
        .with(ID_GLOBAL_RAN_NODE_ID, V::choice("globalGNB-ID", V::seq(vec![("pLMNIdentity", oct(&P1)), ("gNB-ID", V::choice("gNB-ID", bit_string(0x101, 24)))])))
        .with(ID_RAN_NODE_NAME, V::Str("sw-gnb-1".into()))
        .with(ID_SUPPORTED_TA_LIST, supported_tas())
        .with(ID_DEFAULT_PAGING_DRX, V::Enum(2))
        .with(ID_UE_RETENTION_INFORMATION, V::Enum(0))
        .with(ID_EXTENDED_RAN_NODE_NAME, extended_name(true, Some("sw-gnb-1 lab"), Some("sw-gnb-1 Zürich")))
}

fn ng_setup_response_ext() -> Pdu {
    Pdu::new(&NG_SETUP_RESPONSE)
        .with(ID_AMF_NAME, V::Str("sw-amf".into()))
        .with(ID_SERVED_GUAMI_LIST, guami_list())
        .with(ID_RELATIVE_AMF_CAPACITY, i(255))
        .with(ID_PLMN_SUPPORT_LIST, plmn_support())
        .with(ID_UE_RETENTION_INFORMATION, V::Enum(0))
        .with(ID_IAB_SUPPORTED, V::Enum(0))
        .with(ID_EXTENDED_AMF_NAME, extended_name(false, Some("sw-amf lab"), Some("sw-amf Genève")))
}

fn amf_configuration_update_lists() -> Pdu {
    let a = |ip: &[u8], u: Option<u16>, w: Option<u8>| {
        let mut f = vec![("aMF-TNLAssociationAddress", cp_tnl(ip))];
        if let Some(u) = u {
            f.push(("tNLAssociationUsage", V::Enum(u)));
        }
        if let Some(w) = w {
            f.push(("tNLAddressWeightFactor", i(u64::from(w))));
        }
        V::seq(f)
    };
    amf_configuration_update(None, None, None, None)
        .with(ID_AMF_TNL_ASSOCIATION_TO_ADD_LIST, V::List(vec![a(&AMF_IP2, Some(1), Some(7)), a(&AMF_IP6, None, Some(3))]))
        .with(ID_AMF_TNL_ASSOCIATION_TO_REMOVE_LIST, V::List(vec![a(&AMF_IP3, None, None)]))
        .with(ID_AMF_TNL_ASSOCIATION_TO_UPDATE_LIST, V::List(vec![a(&AMF_IP3, Some(2), None)]))
        .with(ID_EXTENDED_AMF_NAME, extended_name(false, None, Some("sw-amf-2")))
}

fn ue_context_modification_assist_pdu() -> Pdu {
    let cn = decode_standalone(&CN_ASSIST_INACTIVE, &cn_assist_inactive(0x2a5, 0x05, &[(P1, TAC1)]).unwrap()).unwrap();
    ue_context_modification_request(AMF, 9)
        .with(ID_CORE_NETWORK_ASSISTANCE_INFORMATION_FOR_INACTIVE, cn)
        .with(ID_EMERGENCY_FALLBACK_INDICATOR, emergency_fallback(Some(1)))
}

/// The optional IEs closing the gap lists of NGRAN-001 (AMF TNL association lists, Extended AMF Name), NGRAN-022 (UE Retention
/// Information, IAB Supported, Extended RAN Node Name / Extended AMF Name), NGRAN-036 (NG-RAN TNL Association to Remove List,
/// Extended RAN Node Name) and NGRAN-041 (Core Network Assistance Information for RRC INACTIVE, Emergency Fallback Indicator):
/// field values asserted on Wireshark's NGAP dissector (TS 38.413 V19.4.0 9.2.6.1, 9.2.6.2, 9.2.6.4, 9.2.6.7, 9.2.6.8, 9.2.2.7).
#[test]
fn optional_ies_of_setup_configuration_and_modification_decode_in_wireshark() {
    let ack = amf_configuration_update_ack_tnl(&[AMF_IP2.to_vec()], &[(AMF_IP6.to_vec(), cause_transport(transport::UNAVAILABLE))]);
    let ran_upd = ran_configuration_update(None, None, None)
        .with(
            ID_NGRAN_TNL_ASSOCIATION_TO_REMOVE_LIST,
            V::List(vec![V::seq(vec![("tNLAssociationTransportLayerAddress", cp_tnl(&GNB_IP)), ("tNLAssociationTransportLayerAddressAMF", cp_tnl(&AMF_IP2))])]),
        )
        .with(ID_EXTENDED_RAN_NODE_NAME, extended_name(true, Some("sw-gnb-1b"), None));
    let cases: Vec<(&str, Pdu, Expect)> = vec![
        (
            "ng_setup_request_ext",
            ng_setup_request_ext(),
            vec![e("ngap.UERetentionInformation", 0), e("ngap.rANNodeNameVisibleString", "sw-gnb-1 lab"), e("ngap.rANNodeNameUTF8String", "sw-gnb-1 Zürich"), e("ngap.RANNodeName", "sw-gnb-1")],
        ),
        (
            "ng_setup_response_ext",
            ng_setup_response_ext(),
            vec![e("ngap.UERetentionInformation", 0), e("ngap.IAB_Supported", 0), e("ngap.aMFNameVisibleString", "sw-amf lab"), e("ngap.aMFNameUTF8String", "sw-amf Genève")],
        ),
        (
            "ran_configuration_update_ext",
            ran_upd,
            vec![e("ngap.TransportLayerAddressIPv4", "192.0.2.11"), e("ngap.TransportLayerAddressIPv4", "198.51.100.20"), e("ngap.rANNodeNameVisibleString", "sw-gnb-1b"), e("ngap.id", ID_NGRAN_TNL_ASSOCIATION_TO_REMOVE_LIST)],
        ),
        (
            "amf_configuration_update_tnl",
            amf_configuration_update_lists(),
            vec![
                e("ngap.TransportLayerAddressIPv4", "198.51.100.20"),
                e("ngap.TransportLayerAddressIPv6", "2001:db8::20"),
                e("ngap.TransportLayerAddressIPv4", "198.51.100.21"),
                e("ngap.tNLAssociationUsage", 1),
                e("ngap.tNLAssociationUsage", 2),
                e("ngap.tNLAddressWeightFactor", 7),
                e("ngap.tNLAddressWeightFactor", 3),
                e("ngap.aMFNameUTF8String", "sw-amf-2"),
                e("ngap.id", ID_AMF_TNL_ASSOCIATION_TO_REMOVE_LIST),
                e("ngap.id", ID_AMF_TNL_ASSOCIATION_TO_UPDATE_LIST),
            ],
        ),
        (
            "amf_configuration_update_ack_tnl",
            ack,
            vec![e("ngap.TransportLayerAddressIPv4", "198.51.100.20"), e("ngap.TransportLayerAddressIPv6", "2001:db8::20"), e("ngap.transport", 0), e("ngap.id", ID_AMF_TNL_ASSOCIATION_FAILED_TO_SETUP_LIST)],
        ),
        (
            "ue_context_modification_assist",
            ue_context_modification_assist_pdu(),
            vec![
                e("ngap.emergencyFallbackRequestIndicator", 0),
                e("ngap.emergencyServiceTargetCN", 1),
                e("ngap.indexLength10", "a940"),
                e("ngap.periodicRegistrationUpdateTimer", 5),
                e("ngap.tAC", 1),
                e("ngap.id", ID_CORE_NETWORK_ASSISTANCE_INFORMATION_FOR_INACTIVE),
            ],
        ),
    ];
    for (name, p, ex) in cases {
        check(name, &p, ex);
    }
}

/// Negative controls for the oracle above: the same PDUs with one value changed by the encoder input give another dissected
/// value, so each asserted field is read from the PDU (not satisfied by a default or by another IE).
#[test]
fn optional_ies_negative_controls() {
    // The changed PDU itself dissects cleanly (no malformed / expert finding: `oracle::check` with no field), so the panic
    // below comes from the value comparison alone.
    let fails = |name: &str, p: Pdu, f: &'static str, v: &'static str| {
        let b = encode(&p).unwrap();
        oracle::check(name, &b, &[]);
        let r = std::panic::catch_unwind(|| oracle::check(name, &b, &[(f, v)]));
        assert!(r.is_err(), "{name}: oracle accepted {f} = {v}");
    };
    // Emergency Service Target CN fiveGC (0) instead of epc (1).
    let p = ue_context_modification_request(AMF, 9).with(ID_EMERGENCY_FALLBACK_INDICATOR, emergency_fallback(Some(0)));
    fails("neg_efi_target", p, "ngap.emergencyServiceTargetCN", "1");
    // UE Identity Index Value 0x2a4 instead of 0x2a5.
    let cn = decode_standalone(&CN_ASSIST_INACTIVE, &cn_assist_inactive(0x2a4, 0x05, &[(P1, TAC1)]).unwrap()).unwrap();
    fails("neg_cn_assist_index", ue_context_modification_request(AMF, 9).with(ID_CORE_NETWORK_ASSISTANCE_INFORMATION_FOR_INACTIVE, cn), "ngap.indexLength10", "a940");
    // Weight factor 8 instead of 7, usage both (2) instead of non-ue (1).
    let add = V::List(vec![V::seq(vec![("aMF-TNLAssociationAddress", cp_tnl(&AMF_IP2)), ("tNLAssociationUsage", V::Enum(2)), ("tNLAddressWeightFactor", i(8))])]);
    let p = amf_configuration_update(None, None, None, None).with(ID_AMF_TNL_ASSOCIATION_TO_ADD_LIST, add);
    fails("neg_tnl_weight", p.clone(), "ngap.tNLAddressWeightFactor", "7");
    fails("neg_tnl_usage", p, "ngap.tNLAssociationUsage", "1");
    // An AMF endpoint one address up.
    let p = Pdu::new(&AMF_CONFIG_UPDATE_ACK).with(ID_AMF_TNL_ASSOCIATION_SETUP_LIST, V::List(vec![V::seq(vec![("aMF-TNLAssociationAddress", cp_tnl(&AMF_IP3))])]));
    fails("neg_tnl_setup_addr", p, "ngap.TransportLayerAddressIPv4", "198.51.100.20");
    // Extended names: another UTF-8 text; the setup response without IAB Supported.
    let mut p = ng_setup_response_ext();
    p.ies.retain(|ie| ie.id != ID_EXTENDED_AMF_NAME);
    fails("neg_ext_amf_name", p.with(ID_EXTENDED_AMF_NAME, extended_name(false, None, Some("sw-amf Geneve"))), "ngap.aMFNameUTF8String", "sw-amf Genève");
    let mut p = ng_setup_response_ext();
    p.ies.retain(|ie| ie.id != ID_IAB_SUPPORTED);
    fails("neg_iab_supported", p, "ngap.IAB_Supported", "0");
    let mut p = ng_setup_request_ext();
    p.ies.retain(|ie| ie.id != ID_EXTENDED_RAN_NODE_NAME);
    fails("neg_ext_ran_name", p.with(ID_EXTENDED_RAN_NODE_NAME, extended_name(true, Some("sw-gnb-2 lab"), None)), "ngap.rANNodeNameVisibleString", "sw-gnb-1 lab");
}

/// NGRAN-023 / NGRAN-031 gap lists: the Overload Start NSSAI List and the PDU Session Resource Notify Transfer content
/// (QoS Flow Notify List, QoS Flow Released List), field values on Wireshark's NGAP dissector (TS 38.413 V19.4.0 9.2.6.14,
/// 9.3.4.5), with negative controls.
#[test]
fn overload_nssai_list_and_notify_transfer_decode_in_wireshark() {
    let ov = overload_start(Some(1), None).with(
        ID_OVERLOAD_START_NSSAI_LIST,
        V::List(vec![overload_start_nssai_item(&[(2, Some([0, 0, 7])), (3, None)], Some(0), Some(40))]),
    );
    let tr = tr_notify(&[(1, 0), (5, 1)], &[(6, cause_radio(radio::UNSPECIFIED))]);
    let nt = pdu_session_resource_notify(AMF, 9, &[(1, tr.clone())], &[]);
    let cases: Vec<(&str, Pdu, Expect)> = vec![
        (
            "overload_start_nssai",
            ov.clone(),
            vec![e("ngap.overloadAction", 1), e("ngap.overloadAction", 0), e("ngap.sliceTrafficLoadReductionIndication", 40), e("ngap.sST", "02"), e("ngap.sST", "03"), e("ngap.sD", "000007")],
        ),
        (
            "pdu_session_resource_notify_transfer",
            nt,
            vec![e("ngap.qosFlowIdentifier", 1), e("ngap.qosFlowIdentifier", 5), e("ngap.qosFlowIdentifier", 6), e("ngap.notificationCause", 0), e("ngap.notificationCause", 1), e("ngap.radioNetwork", 0)],
        ),
    ];
    for (name, p, ex) in cases {
        check(name, &p, ex);
    }
    assert_eq!(parse_tr_notify(&tr), Some((vec![(1, 0), (5, 1)], vec![(6, cause_radio(radio::UNSPECIFIED))])));
    // Negative controls: the slice reduction 41 instead of 40; QFI 5 notified as fulfilled (0) instead of not-fulfilled.
    let neg = |name: &str, p: Pdu, f: &'static str, v: &'static str| {
        let b = encode(&p).unwrap();
        oracle::check(name, &b, &[]);
        assert!(std::panic::catch_unwind(|| oracle::check(name, &b, &[(f, v)])).is_err(), "{name}: oracle accepted {f} = {v}");
    };
    let ov41 = overload_start(Some(1), None).with(ID_OVERLOAD_START_NSSAI_LIST, V::List(vec![overload_start_nssai_item(&[(2, Some([0, 0, 7]))], Some(0), Some(41))]));
    neg("neg_slice_reduction", ov41, "ngap.sliceTrafficLoadReductionIndication", "40");
    let nt0 = pdu_session_resource_notify(AMF, 9, &[(1, tr_notify(&[(5, 0)], &[]))], &[]);
    neg("neg_notification_cause", nt0, "ngap.notificationCause", "1");
}

#[test]
fn overload_start_admission_control_follows_the_actions_and_slices() {
    let mut l = Lab::new();
    let causes = |g: &mut GnbNgap, req: &[(u8, Option<[u8; 3]>)]| (0..10u16).filter(|c| g.admit(*c, req)).collect::<Vec<_>>();
    assert_eq!(causes(l.gnb(1), &[]), (0..10).collect::<Vec<_>>(), "no overload: everything admitted");
    // The four actions of 8.7.7.2 against the TS 38.331 EstablishmentCause list.
    for (action, admitted) in [(0u16, vec![0, 1, 2, 3, 8, 9]), (1, vec![0, 1, 2, 8, 9]), (2, vec![0, 2]), (3, vec![1, 2, 8, 9])] {
        let o = l.amf.overload_start(1, Some(action), None).unwrap();
        l.to_gnb(o);
        assert_eq!(causes(l.gnb(1), &[(1, None)]), admitted, "action {action}");
    }
    // Traffic load reduction 25 %: one in four covered attempts rejected, deterministic.
    let o = l.amf.overload_start(1, Some(0), Some(25)).unwrap();
    l.to_gnb(o);
    let got: Vec<bool> = (0..8).map(|_| l.gnb(1).admit(4, &[])).collect();
    assert_eq!(got, vec![true, true, true, false, true, true, true, false]);
    assert!(l.gnb(1).admit(2, &[]), "mt-Access is not covered by action 0");
    // NSSAI list without an AMF-wide action: only UEs whose requested NSSAI is inside the overloaded slices are affected;
    // the item has no action, so all of their traffic (but not that of a UE also requesting another slice).
    let o = l.amf.overload_start_nssai(1, None, None, vec![overload_start_nssai_item(&[(2, None)], None, None)]).unwrap();
    l.to_gnb(o);
    assert_eq!(l.gnb(1).overload_slices, vec![SliceOverload { slices: vec![(2, None)], action: None, reduction: None }]);
    assert!(!l.gnb(1).admit(3, &[(2, None)]));
    assert!(l.gnb(1).admit(3, &[(2, None), (1, None)]));
    assert!(l.gnb(1).admit(3, &[(1, None)]));
    // Item with its own action (permit emergency and MT only).
    let o = l.amf.overload_start_nssai(1, None, None, vec![overload_start_nssai_item(&[(2, None)], Some(2), None)]).unwrap();
    l.to_gnb(o);
    assert!(l.gnb(1).admit(2, &[(2, None)]) && !l.gnb(1).admit(4, &[(2, None)]));
    // Overload Stop: everything admitted again.
    let o = l.amf.overload_stop(1).unwrap();
    l.to_gnb(o);
    assert!(l.gnb(1).overload_slices.is_empty() && l.gnb(1).admit(4, &[(2, None)]));
}

/// `Pdu::ue_ngap_ids` on every form of UE identification, and two UEs on one gNB: UE-associated procedures reach the UE they
/// name (top-level IEs, UE NGAP IDs pair, AMF UE NGAP ID alone), the other UE is untouched.
#[test]
fn ue_ngap_ids_helper_and_two_ues_on_one_gnb() {
    assert_eq!(ue_context_modification_request(AMF, 9).ue_ngap_ids(), (Some(AMF), Some(9)));
    assert_eq!(ue_context_release_command(AMF, Some(9), cause_nas(0)).ue_ngap_ids(), (Some(AMF), Some(9)));
    assert_eq!(ue_context_release_command(AMF, None, cause_nas(0)).ue_ngap_ids(), (Some(AMF), None));
    assert_eq!(overload_stop().ue_ngap_ids(), (None, None));
    assert_eq!(reroute_nas_request(9, None, &ngap_message_inner(), 3).ue_ngap_ids(), (None, Some(9)));

    let mut l = Lab::with_ue();
    let amf2 = AMF + 7;
    l.amf.register_ue(1, 10, amf2, ue_info());
    l.gnbs[0].register_ue(10, amf2, &[1]);
    // Modification of the second UE only.
    let m = l.amf.ue_context_modification(amf2, Some(NH), None, false).unwrap();
    l.to_gnb(m);
    assert_eq!((l.gnb(1).ues[&9].security_key_updates, l.gnb(1).ues[&10].security_key_updates), (0, 1));
    // AMF-only UE NGAP IDs choice releases the second UE; the first stays.
    let cmd = encode(&ue_context_release_command(amf2, None, cause_nas(nas_cause::DEREGISTER))).unwrap();
    let r = l.gnb(1).handle(&cmd);
    assert!(r.events.iter().any(|e| matches!(e, NgEvent::UeContextReleased { ran: 10, .. })));
    assert!(l.gnb(1).ues.contains_key(&9) && !l.gnb(1).ues.contains_key(&10));
    // Pair with the first UE's RAN id but the (gone) second UE's AMF id: inconsistent, Error Indication, UE 9 kept.
    let bad = encode(&ue_context_release_command(amf2, Some(9), cause_nas(nas_cause::DEREGISTER))).unwrap();
    let r = l.gnb(1).handle(&bad);
    assert!(r.events.iter().any(|e| matches!(e, NgEvent::ProtocolError { .. })));
    assert!(l.gnb(1).ues.contains_key(&9));
}

/// The lab handheld's radio capability as the gNB hands it to the AMF: UERadioAccessCapabilityInformation with the real
/// UE-NR-Capability container (rrc_proc::cap::UeCapability::lab_handheld, the one the modem sends in UECapabilityInformation)
/// and UERadioPagingInformation with band n48 (TS 38.331 V19.4.0 11.2.2).
fn lab_radio_capability() -> (Vec<u8>, Vec<u8>) {
    let nr = crate::rrc_proc::cap::UeCapability::lab_handheld().encode_nr(None).unwrap();
    let cap = crate::rrc::messages::encode_ue_radio_access_capability_information(&[(0, nr)]).unwrap();
    let pg = crate::rrc::messages::encode_ue_radio_paging_information(&[48]).unwrap();
    (cap, pg)
}

/// NGRAN-045 gap list: UE Radio Capability Info Indication with a real UE Radio Capability (Wireshark's NGAP dissector hands it
/// to its NR RRC dissector: rat-Type nr, accessStratumRelease, band n48, inactiveState) and the UE Radio Capability for Paging
/// of NR (UERadioPagingInformation, band 48); the AMF stores both; negative control: band 78 in the paging information.
#[test]
fn ue_radio_capability_info_indication_with_real_capability_and_paging_capability() {
    let (cap, pg) = lab_radio_capability();
    let p = ue_radio_capability_info_indication_full(AMF, 9, &cap, Some(&pg), None, None);
    check(
        "ue_radio_capability_info_real",
        &p,
        vec![
            e("nr-rrc.rat_Type", 0),
            e("nr-rrc.bandNR", 48),
            e("nr-rrc.inactiveState", 0),
            e("nr-rrc.FreqBandIndicatorNR", 48),
            e("ngap.id", ID_UE_RADIO_CAPABILITY_FOR_PAGING),
        ],
    );
    // the E-UTRA format IE is carried and dissected as an octet string container when present
    let b = encode(&ue_radio_capability_info_indication_full(AMF, 9, &cap, None, None, Some(&[0x00]))).unwrap();
    assert!(matches!(decode(&b).unwrap(), Decoded::Msg(d, _) if d.get(ID_UE_RADIO_CAPABILITY_EUTRA_FORMAT).and_then(V::bytes) == Some(&[0x00][..])));
    // negative control
    let pg78 = crate::rrc::messages::encode_ue_radio_paging_information(&[78]).unwrap();
    let b = encode(&ue_radio_capability_info_indication_full(AMF, 9, &cap, Some(&pg78), None, None)).unwrap();
    oracle::check("neg_paging_band", &b, &[]);
    assert!(std::panic::catch_unwind(|| oracle::check("neg_paging_band", &b, &[("nr-rrc.FreqBandIndicatorNR", "48")])).is_err());
    // procedure: the AMF replaces what it stored
    let mut l = Lab::with_ue();
    let c = l.gnb(1).ue_radio_capability_info_full(9, &cap, Some(&pg), None).unwrap();
    l.to_amf(1, c);
    let u = &l.amf.ues[&AMF];
    assert_eq!((u.radio_capability.as_deref(), u.radio_capability_paging.0.as_deref(), u.radio_capability_eutra.as_deref()), (Some(&cap[..]), Some(&pg[..]), None));
    let c = l.gnb(1).ue_radio_capability_info(9, &cap).unwrap();
    l.to_amf(1, c);
    assert_eq!(l.amf.ues[&AMF].radio_capability_paging, (None, None), "the paging capability is replaced as well (8.14.1.2)");
}

#[test]
fn notify_transfer_reaches_the_amf() {
    let mut l = Lab::with_ue();
    let tr = tr_notify(&[(1, 1)], &[(2, cause_radio(radio::UNSPECIFIED))]);
    let n = l.gnb(1).pdu_session_notify(9, &[(1, tr)], &[]).unwrap();
    let ev = l.to_amf(1, n);
    assert!(has(&ev, |e| matches!(e, NgEvent::PduSessionNotify { notify, .. } if notify == &vec![1])));
    assert_eq!(l.amf.qos_notifications, vec![(AMF, 1, vec![(1, 1)], vec![2])]);
}

#[test]
fn ue_context_modification_carries_cn_assistance_and_emergency_fallback() {
    let mut l = Lab::with_ue();
    let cn = cn_assist_inactive(0x2a5, 0x05, &[(P1, TAC1)]).unwrap();
    let m = l.amf.ue_context_modification_assist(AMF, Some(&cn), Some(Some(1))).unwrap();
    let ev = l.to_gnb(m);
    assert!(has(&ev, |e| matches!(e, NgEvent::UeModified { ran: 9, .. })));
    let ue = &l.gnb(1).ues[&9];
    assert_eq!(ue.cn_assist, Some(CnAssistInactive { ue_id: 0x2a5, ue_drx: None, periodic: 0x05, tais: vec![(P1, TAC1)] }));
    assert_eq!(ue.emergency_fallback, Some(Some(1)));
    // A second modification replaces the stored assistance information (8.3.4.2).
    let cn2 = cn_assist_inactive(0x011, 0x21, &[(P1, TAC2)]).unwrap();
    let m = l.amf.ue_context_modification_assist(AMF, Some(&cn2), None).unwrap();
    l.to_gnb(m);
    let ue = &l.gnb(1).ues[&9];
    assert_eq!(ue.cn_assist.as_ref().map(|c| (c.ue_id, c.periodic, c.tais.clone())), Some((0x011, 0x21, vec![(P1, TAC2)])));
    assert_eq!(ue.emergency_fallback, Some(Some(1)), "an absent indicator leaves the stored one");
}

/// The live hand-written NG Setup codec (ngap_setup.rs, used by ng_link / the fabric boxes) accepts NG Setup Request / Response
/// carrying the session-9 criticality-ignore IEs (UE Retention Information, IAB Supported, Extended RAN Node Name / AMF Name)
/// and skips them (TS 38.413 V19.4.0 10.3.4: ignore and continue).
#[test]
fn live_ng_setup_codec_skips_the_optional_ies() {
    let req = crate::ngap_setup::decode_ng_setup_request_rat(&encode(&ng_setup_request_ext()).unwrap()).unwrap().0;
    assert_eq!((req.gnb_id, req.ran_node_name.as_deref()), (0x101, Some("sw-gnb-1")));
    let resp = crate::ngap_setup::decode_ng_setup_response(&encode(&ng_setup_response_ext()).unwrap()).unwrap();
    assert_eq!((resp.amf_name.as_str(), resp.relative_amf_capacity), ("sw-amf", 255));
}

#[test]
fn ng_setup_response_names_iab_and_retention_are_stored() {
    let mut l = Lab::new();
    let r = l.gnb(1).handle(&encode(&ng_setup_response_ext()).unwrap());
    assert!(r.events.contains(&NgEvent::SetupDone));
    let g = l.gnb(1);
    assert_eq!(g.amf_name.as_deref(), Some("sw-amf Genève"), "Extended AMF Name wins over AMF Name (8.7.1.2)");
    assert!(g.amf_iab_supported && g.amf_ues_retained);
    // Without the optional IEs: the AMF Name is the name, no IAB, no retention.
    let mut p = ng_setup_response_ext();
    p.ies.retain(|ie| ![ID_EXTENDED_AMF_NAME, ID_IAB_SUPPORTED, ID_UE_RETENTION_INFORMATION].contains(&ie.id));
    l.gnb(1).handle(&encode(&p).unwrap());
    let g = l.gnb(1);
    assert_eq!(g.amf_name.as_deref(), Some("sw-amf"));
    assert!(!g.amf_iab_supported && !g.amf_ues_retained);
}

#[test]
fn amf_configuration_update_sets_up_removes_and_updates_tnl_associations() {
    let mut l = Lab::new();
    l.gnb(1).unreachable_amf_tnl.insert(AMF_IP6.to_vec());
    let u = l.amf.amf_configuration_update_tnl(1, Some(extended_name(false, None, Some("sw-amf-2"))), &[(AMF_IP2.to_vec(), Some(1), 7), (AMF_IP3.to_vec(), None, 1), (AMF_IP6.to_vec(), None, 3)], &[], &[]).unwrap();
    let ev = l.to_gnb(u);
    assert_eq!(ev.iter().filter(|e| matches!(e, NgEvent::ConfigUpdated)).count(), 2);
    assert_eq!(l.gnb(1).amf_name.as_deref(), Some("sw-amf-2"));
    assert_eq!(l.gnb(1).amf_tnl, vec![AmfTnl { addr: AMF_IP2.to_vec(), usage: Some(1), weight: 7 }, AmfTnl { addr: AMF_IP3.to_vec(), usage: None, weight: 1 }]);
    assert_eq!(l.amf.gnbs[&1].amf_tnl_setup, vec![AMF_IP2.to_vec(), AMF_IP3.to_vec()]);
    assert_eq!(l.amf.gnbs[&1].amf_tnl_failed, vec![(AMF_IP6.to_vec(), cause_transport(transport::UNAVAILABLE))]);
    // Remove one, update the other's usage and weight.
    let u = l.amf.amf_configuration_update_tnl(1, None, &[], &[AMF_IP3.to_vec()], &[(AMF_IP2.to_vec(), Some(2), Some(9))]).unwrap();
    l.to_gnb(u);
    assert_eq!(l.gnb(1).amf_tnl, vec![AmfTnl { addr: AMF_IP2.to_vec(), usage: Some(2), weight: 9 }]);
    assert!(l.amf.gnbs[&1].amf_tnl_setup.is_empty() && l.amf.gnbs[&1].amf_tnl_failed.is_empty());
}

#[test]
fn ran_configuration_update_removes_ngran_tnl_associations_and_renames() {
    let mut l = Lab::new();
    l.amf.add_tnl(1, &GNB_IP, &AMF_IP2);
    l.amf.add_tnl(1, &GNB_IP, &AMF_IP3);
    l.amf.add_tnl(1, &[192, 0, 2, 12], &AMF_IP2);
    // NG-RAN endpoint + AMF endpoint: only that association.
    let u = l.gnb(1).ran_configuration_update_ext(Some("sw-gnb-1"), Some(extended_name(true, None, Some("sw-gnb-1 Zürich"))), &[(GNB_IP.to_vec(), Some(AMF_IP2.to_vec()))]).unwrap();
    let ev = l.to_amf(1, u);
    assert!(has(&ev, |e| matches!(e, NgEvent::ConfigUpdated)));
    assert_eq!(l.amf.gnbs[&1].name.as_deref(), Some("sw-gnb-1 Zürich"), "Extended RAN Node Name wins (8.7.2.2)");
    assert_eq!(l.amf.gnbs[&1].tnl, vec![(GNB_IP.to_vec(), AMF_IP3.to_vec()), (vec![192, 0, 2, 12], AMF_IP2.to_vec())]);
    // NG-RAN endpoint only: every association of that endpoint.
    let u = l.gnb(1).ran_configuration_update_ext(Some("sw-gnb-1"), None, &[(GNB_IP.to_vec(), None)]).unwrap();
    l.to_amf(1, u);
    assert_eq!(l.amf.gnbs[&1].name.as_deref(), Some("sw-gnb-1"));
    assert_eq!(l.amf.gnbs[&1].tnl, vec![(vec![192, 0, 2, 12], AMF_IP2.to_vec())]);
}

/// NGRAN-045-style coverage for EP 81 NG Removal (TS 38.413 V19.4.0 8.7.9; NTN-043): request with the Global RAN Node ID,
/// response with the AMF Name, failure with a cause, all decoded by Wireshark; the AMF removes the gNB's association and its
/// UE contexts, the gNB erases its AMF state; a refusing AMF keeps everything; a response without a request is unexpected.
#[test]
fn ng_removal_request_response_and_failure() {
    // Wireshark 4.6.9 does not know procedure 81 (Rel-19): it confirms the procedure code and that nothing is malformed, not
    // the IE values; the IE layout is checked against the 38.413 ASN.1 by tools/ref/check_ngap_schema.py and by the
    // engine's own round trip inside `check`
    check("ng_removal_request", &ng_removal_request(P1, 0x101, 24), vec![]);
    check("ng_removal_response", &ng_removal_response("sw-amf-x"), vec![]);
    check("ng_removal_failure", &ng_removal_failure(cause_misc(misc::UNSPECIFIED)), vec![]);
    let d = |p: &Pdu| match decode(&encode(p).unwrap()).unwrap() {
        Decoded::Msg(m, _) => m,
        o => panic!("{o:?}"),
    };
    assert_eq!(d(&ng_removal_response("sw-amf-x")).get(ID_AMF_NAME), Some(&V::Str("sw-amf-x".into())));
    assert!(matches!(d(&ng_removal_request(P1, 0x101, 24)).get(ID_GLOBAL_RAN_NODE_ID), Some(V::Choice("globalGNB-ID", _))));
    // refused: nothing changes on either side
    let mut l = Lab::with_ue();
    l.amf.refuse_ng_removal = Some(cause_misc(misc::UNSPECIFIED));
    let req = l.gnb(1).ng_removal().unwrap();
    let ev = l.to_amf(1, req);
    assert!(has(&ev, |e| matches!(e, NgEvent::NgRemovalRefused { .. })), "{ev:?}");
    assert!(l.amf.gnbs.contains_key(&1) && !l.amf.ues.is_empty() && !l.gnb(1).ues.is_empty() && !l.gnb(1).removed);
    // accepted: the AMF forgets the gNB and its UEs, the gNB its UE contexts
    l.amf.refuse_ng_removal = None;
    l.amf.amf_name = "sw-amf-removal".into();
    let req = l.gnb(1).ng_removal().unwrap();
    let ev = l.to_amf(1, req);
    assert!(has(&ev, |e| matches!(e, NgEvent::GnbRemoved { gnb: 1 })) && has(&ev, |e| matches!(e, NgEvent::NgRemoved)), "{ev:?}");
    assert!(!l.amf.gnbs.contains_key(&1) && l.amf.ues.values().all(|u| u.gnb != 1));
    assert!(l.gnb(1).removed && l.gnb(1).ues.is_empty());
    assert_eq!(l.gnb(1).amf_name.as_deref(), Some("sw-amf-removal"));
    // a response the gNB did not ask for: Error Indication (clause 10)
    let stray = encode(&ng_removal_response("x")).unwrap();
    let r = l.gnb(1).handle(&stray);
    assert_eq!(r.replies.len(), 1, "one Error Indication for the unexpected response");
    oracle::check("ng_removal_unexpected", &r.replies[0], &[("ngap.procedureCode", "9")]);
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
