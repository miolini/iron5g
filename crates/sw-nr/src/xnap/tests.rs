//! XnAP round trips and the independent oracle: Wireshark's `xnap` dissector over SCTP (PPID 61, port 38422).
use super::*;
use std::io::Write;
use std::process::{Command, Stdio};

fn have_tools() -> bool {
    Command::new("tshark").arg("-v").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
        && Command::new("text2pcap").arg("-h").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Decode `pdu` with tshark, fail on malformed/expert findings, assert `(field, value)` pairs.
pub(crate) fn tshark_check(name: &str, pdu: &[u8], expect: &[(&str, &str)]) {
    assert!(have_tools(), "tshark/text2pcap not installed: XnAP oracle check for {name} cannot run");
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("xnap_oracle_{}_{}_{name}", std::process::id(), SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    std::fs::create_dir_all(&dir).unwrap();
    let (txt, pcap) = (dir.join("in.txt"), dir.join("in.pcap"));
    let mut text = String::new();
    for (n, chunk) in pdu.chunks(16).enumerate() {
        text.push_str(&format!("{:06x}", n * 16));
        for b in chunk {
            text.push_str(&format!(" {b:02x}"));
        }
        text.push('\n');
    }
    std::fs::File::create(&txt).unwrap().write_all(text.as_bytes()).unwrap();
    assert!(Command::new("text2pcap").args(["-q", "-S", "38422,38422,61"]).arg(&txt).arg(&pcap).status().unwrap().success());
    let mut fields: Vec<&str> = vec!["_ws.malformed", "_ws.expert.message", "xnap.procedureCode"];
    for (f, _) in expect {
        if !fields.contains(f) {
            fields.push(f);
        }
    }
    let mut cmd = Command::new("tshark");
    cmd.arg("-r").arg(&pcap).args(["-T", "fields", "-E", "separator=|", "-E", "occurrence=a", "-E", "aggregator=,"]);
    for f in &fields {
        cmd.args(["-e", f]);
    }
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let line = stdout.lines().next().unwrap_or("");
    let cols: Vec<&str> = line.split('|').collect();
    assert_eq!(cols.len(), fields.len(), "{name}: tshark gave no packet: {stdout:?} {}", String::from_utf8_lossy(&out.stderr));
    assert!(cols[0].is_empty(), "{name}: malformed PDU {}", hex(pdu));
    assert!(cols[1].is_empty(), "{name}: expert finding {:?} for {}", cols[1], hex(pdu));
    assert!(!cols[2].is_empty(), "{name}: no XnAP procedureCode in {}", hex(pdu));
    for (f, v) in expect {
        let idx = fields.iter().position(|x| x == f).unwrap();
        // byte strings compare without separators (tshark prints some with ':' and some without)
        assert!(cols[idx].split(',').any(|g| g.replace(':', "") == v.replace(':', "")), "{name}: tshark {f} = {:?}, expected {v:?} (pdu {})", cols[idx], hex(pdu));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

pub(crate) fn sample_request() -> HandoverRequest {
    HandoverRequest {
        source_ue_id: 0x0102_0304,
        cause_radio: radio::HANDOVER_DESIRABLE_FOR_RADIO_REASONS,
        target_plmn: [0x00, 0xf1, 0x10],
        target_nci: 0x0_0000_2002,
        guami: ([0x00, 0xf1, 0x10], 2, 1, 0),
        amf_ue_ngap_id: 0x12_3456_789a,
        source_cp_address: vec![192, 0, 2, 11],
        sec_cap: [0x2000, 0x2000, 0, 0],
        k_ng_ran_star: core::array::from_fn(|i| i as u8),
        ncc: 0,
        ue_ambr: (2_000_000, 1_000_000),
        sessions: vec![XnSession { id: 1, sst: 1, sd: None, ul_upf: (vec![198, 51, 100, 1], 0x0000_1001), session_type: 1, flows: vec![(9, 9, 8)], dl_forwarding: vec![9], security: Some((2, 0)) }],
        rrc_context: crate::mobility::handover_preparation_information().unwrap(),
        history: vec![crate::mobility::last_visited_ngran_cell([0x00, 0xf1, 0x10], 1, 60)],
    }
}

#[test]
fn handover_request_round_trip_and_tshark_fields() {
    let r = sample_request();
    let b = r.encode().unwrap();
    let back = HandoverRequest::from_pdu(&decode(&b).unwrap()).unwrap();
    assert_eq!(back, r);
    tshark_check(
        "ho_request",
        &b,
        &[
            ("xnap.procedureCode", "0"),
            ("xnap.NG_RANnodeUEXnAPID", "16909060"),
            ("xnap.radioNetwork", "1"),
            ("xnap.NR_Cell_Identity", "0x0000000000002002"),
            ("xnap.amf_region_id", "02"),
            ("xnap.ng_c_UE_reference", "78187493530"),
            ("xnap.ncc", "0"),
            ("xnap.dl_UE_AMBR", "2000000"),
            ("xnap.ul_UE_AMBR", "1000000"),
            ("xnap.pduSessionId", "1"),
            ("xnap.qfi", "9"),
            ("xnap.fiveQI", "9"),
            ("xnap.pduSessionType", "1"),
            ("xnap.gtp_teid", "00:00:10:01"),
            ("xnap.endpointIPAddress", "c0:00:02:0b"),
            ("xnap.rrc_Context", "00:00"),
            ("ngap.timeUEStayedInCell", "60"),
            ("xnap.nr_EncyptionAlgorithms", "20:00"),
            // dataforwardinginfofromSource: QFI 9, dl-forwarding-proposed (0), ul-forwarding-proposed (0)
            ("xnap.qosFlowIdentifier", "9"),
            ("xnap.dl_dataforwarding", "0"),
            ("xnap.ul_dataforwarding", "0"),
        ],
    );
    // negative control: without the proposal the IE is absent
    let mut n = sample_request();
    n.sessions[0].dl_forwarding.clear();
    let nb = n.encode().unwrap();
    assert!(nb.len() < b.len());
    assert_eq!(HandoverRequest::from_pdu(&decode(&nb).unwrap()).unwrap(), n);
}

#[test]
fn handover_cancel_tshark() {
    let c = handover_cancel(7, Some(9), radio::PROCEDURE_CANCELLED).unwrap();
    assert_eq!(decode(&c).unwrap().name(), "HandoverCancel");
    tshark_check("ho_cancel", &c, &[("xnap.procedureCode", "2"), ("xnap.NG_RANnodeUEXnAPID", "7"), ("xnap.NG_RANnodeUEXnAPID", "9"), ("xnap.radioNetwork", "32")]);
    let c2 = handover_cancel(7, None, radio::PROCEDURE_CANCELLED).unwrap();
    tshark_check("ho_cancel_no_target", &c2, &[("xnap.procedureCode", "2"), ("xnap.radioNetwork", "32")]);
}

#[test]
fn handover_request_ack_round_trip_and_tshark_fields() {
    let cmd = crate::mobility::HoCommand { target_pci: 322, new_c_rnti: 0x4602, t304_ms: 100, ncc: 0, cfra: Some((0, 52)) };
    let a = HandoverRequestAck { source_ue_id: 7, target_ue_id: 9, admitted: vec![(1, vec![9])], container: cmd.handover_command(1).unwrap(), forwarding: vec![(1, vec![9], ([192, 0, 2, 7], 0xd100_0009))] };
    let b = a.encode().unwrap();
    assert_eq!(HandoverRequestAck::from_pdu(&decode(&b).unwrap()).unwrap(), a);
    tshark_check(
        "ho_request_ack",
        &b,
        &[
            ("xnap.procedureCode", "0"),
            ("xnap.NG_RANnodeUEXnAPID", "7"),
            ("xnap.NG_RANnodeUEXnAPID", "9"),
            ("xnap.pduSessionId", "1"),
            ("xnap.qfi", "9"),
            // dataForwardingInfoFromTarget: QFI 9 accepted, PDU-session-level DL forwarding GTP tunnel
            ("xnap.qosFlowIdentifier", "9"),
            ("xnap.gtp_teid", "d1:00:00:09"),
            ("xnap.TransportLayerAddressIPv4", "192.0.2.7"),
        ],
    );
    // negative control: no forwarding info, no tunnel
    let n = HandoverRequestAck { forwarding: Vec::new(), ..a.clone() };
    assert_eq!(HandoverRequestAck::from_pdu(&decode(&n.encode().unwrap()).unwrap()).unwrap().forwarding, vec![]);
}

/// The RRC containers of the XnAP messages (Wireshark keeps them opaque inside XnAP) through tshark's nr-rrc
/// HandoverCommand / HandoverPreparationInformation dissectors.
#[test]
fn rrc_containers_decode_in_tshark_nr_rrc() {
    use crate::rrc::oracle::{dissect, tshark_available};
    assert!(tshark_available(), "tshark/text2pcap not installed");
    let cmd = crate::mobility::HoCommand { target_pci: 322, new_c_rnti: 0x4602, t304_ms: 100, ncc: 0, cfra: Some((0, 52)) };
    let hc = cmd.handover_command(1).unwrap();
    let t = dissect("nr-rrc.handovercommand_msg", &[hc.clone()]).unwrap().remove(0);
    for needle in ["handoverCommand", "physCellId: 322", "newUE-Identity: 17922", "t304: ms100 (1)", "rach-ConfigDedicated: uplink", "ssb: 0", "ra-PreambleIndex: 52", "nextHopChainingCount: 0"] {
        assert!(t.contains(needle), "{needle} not in\n{t}");
    }
    // the source forwards the contained RRCReconfiguration unchanged as a DL-DCCH message, which the UE parses
    let dl = crate::mobility::HoCommand::dl_dcch_from_handover_command(&hc).unwrap();
    assert_eq!(crate::mobility::HoCommand::parse(&dl), Some((1, cmd)));
    let t = dissect("nr-rrc.dl.dcch", &[dl]).unwrap().remove(0);
    assert!(t.contains("ra-PreambleIndex: 52") && t.contains("t304: ms100 (1)"), "{t}");
    let hpi = crate::mobility::handover_preparation_information().unwrap();
    let t = dissect("nr-rrc.handoverpreparationinformation_msg", &[hpi]).unwrap().remove(0);
    assert!(t.contains("handoverPreparationInformation") && t.contains("ue-CapabilityRAT-List: 0 items"), "{t}");
}

#[test]
fn preparation_failure_and_ue_context_release_tshark() {
    let f = handover_preparation_failure(7, radio::NO_RADIO_RESOURCES_AVAILABLE_IN_TARGET_CELL).unwrap();
    let p = decode(&f).unwrap();
    assert_eq!((p.name(), failure_cause(&p)), ("HandoverPreparationFailure", Some(4)));
    tshark_check("ho_prep_failure", &f, &[("xnap.procedureCode", "0"), ("xnap.radioNetwork", "4"), ("xnap.NG_RANnodeUEXnAPID", "7")]);
    let r = ue_context_release(7, 9).unwrap();
    assert_eq!(decode(&r).unwrap().name(), "UEContextRelease");
    tshark_check("ue_context_release", &r, &[("xnap.procedureCode", "6"), ("xnap.NG_RANnodeUEXnAPID", "9")]);
}

#[test]
fn missing_mandatory_ie_is_refused() {
    let mut p = sample_request().to_pdu();
    p.ies.retain(|i| i.id != ID_UE_HISTORY_INFORMATION);
    assert_eq!(encode(&p), Err(XnError::Missing("UEHistoryInformation")));
}

#[test]
fn xn_setup_sn_status_transfer_and_retrieve_ue_context_roundtrip() {
    let setup_req = xn_setup_request([0x00, 0xf1, 0x10], 0x123456).unwrap();
    let d_req = decode(&setup_req).unwrap();
    assert_eq!(d_req.name(), "XnSetupRequest");
    tshark_check("xn_setup_req", &setup_req, &[("xnap.procedureCode", "27")]);
    let setup_rsp = xn_setup_response([0x00, 0xf1, 0x10], 0x654321).unwrap();
    let d_rsp = decode(&setup_rsp).unwrap();
    assert_eq!(d_rsp.name(), "XnSetupResponse");
    tshark_check("xn_setup_rsp", &setup_rsp, &[("xnap.procedureCode", "27")]);

    let sn = sn_status_transfer(11, 22, &[(1, 0x0002_0123, 0x0005_0456)]).unwrap();
    let d_sn = decode(&sn).unwrap();
    assert_eq!(d_sn.name(), "SNStatusTransfer");
    assert_eq!(d_sn.get(ID_SOURCE_UE_XNAP_ID).and_then(V::int), Some(11));
    assert_eq!(d_sn.get(ID_TARGET_UE_XNAP_ID).and_then(V::int), Some(22));
    tshark_check("sn_status_transfer", &sn, &[("xnap.procedureCode", "1"), ("xnap.NG_RANnodeUEXnAPID", "11")]);

    let ret = retrieve_ue_context_request(33, &[0xaa, 0xbb, 0xcc, 0xdd, 0xee]).unwrap();
    let d_ret = decode(&ret).unwrap();
    assert_eq!(d_ret.name(), "RetrieveUEContextRequest");
    assert_eq!(d_ret.get(ID_NEW_NG_RAN_NODE_UE_XNAP_ID).and_then(V::int), Some(33));
}
