//! WP-26: eCPRI v2.0 message types 0-7, decoded by Wireshark's `ecpri` dissector (independent oracle).
use sw_nr::ecpri_msgs::*;

const ETHERTYPE_ECPRI: [u8; 2] = [0xae, 0xfe];

fn eth(pdu: &[u8]) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2];
    f.extend_from_slice(&ETHERTYPE_ECPRI);
    f.extend_from_slice(pdu);
    while f.len() < 60 {
        f.push(0);
    }
    f
}

fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    p.extend_from_slice(&2u16.to_le_bytes());
    p.extend_from_slice(&4u16.to_le_bytes());
    p.extend_from_slice(&[0; 8]);
    p.extend_from_slice(&65535u32.to_le_bytes());
    p.extend_from_slice(&1u32.to_le_bytes());
    for (i, f) in frames.iter().enumerate() {
        p.extend_from_slice(&(1_700_000_000u32 + i as u32).to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&(f.len() as u32).to_le_bytes());
        p.extend_from_slice(&(f.len() as u32).to_le_bytes());
        p.extend_from_slice(f);
    }
    p
}

fn have_tshark() -> bool {
    std::process::Command::new("tshark").arg("-v").output().is_ok()
}

/// tshark prints some integer fields in hex (`0x0a`); normalise comma lists of those to decimal.
fn norm(v: &str) -> String {
    v.split(',')
        .map(|x| match x.strip_prefix("0x") {
            Some(h) if x != "0xaefe" => u64::from_str_radix(h, 16).map(|n| n.to_string()).unwrap_or_else(|_| x.to_string()),
            _ => x.to_string(),
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Returns tshark `-T fields` rows (tab separated) for `fields`, plus the frames flagged malformed/expert-error.
fn tshark(name: &str, frames: &[Vec<u8>], fields: &[&str]) -> (Vec<Vec<String>>, String) {
    let dir = std::env::temp_dir().join(format!("sw_wp26_{}_{}", name, std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("t.pcap");
    std::fs::write(&path, pcap(frames)).unwrap();
    let mut args = vec!["-T".to_string(), "fields".to_string(), "-E".to_string(), "separator=/t".to_string(), "-E".to_string(), "occurrence=a".to_string(), "-E".to_string(), "aggregator=,".to_string()];
    for f in fields {
        args.push("-e".into());
        args.push((*f).into());
    }
    let out = std::process::Command::new("tshark").arg("-r").arg(&path).args(&args).output().unwrap();
    let rows = String::from_utf8_lossy(&out.stdout).lines().map(|l| l.split('\t').map(norm).collect()).collect();
    let bad = std::process::Command::new("tshark")
        .arg("-r")
        .arg(&path)
        .args(["-Y", "_ws.malformed || _ws.expert.severity >= 0x00600000", "-T", "fields", "-e", "frame.number", "-e", "_ws.expert.message"])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (rows, String::from_utf8_lossy(&bad.stdout).to_string())
}

#[test]
fn roundtrip_all_types_and_concatenation() {
    let msgs = vec![
        EcpriMessage::IqData { pc_id: 0x1234, seq_id: 0x0180, data: vec![1, 2, 3, 4] },
        EcpriMessage::BitSequence { pc_id: 7, seq_id: 9, data: vec![0xaa; 5] },
        EcpriMessage::RealTimeControl { rtc_id: 0x0102, seq_id: 0x0380, data: vec![9, 8, 7] },
        EcpriMessage::GenericData { pc_id: 0xdead_beef, seq_id: 0x0102_0304, data: vec![5; 6] },
        EcpriMessage::RemoteMemoryAccess { id: 3, rw: RwOp::Write, req_resp: ReqResp::Request, element_id: 0x55, address: 0x0000_1122_3344, length: 4, data: vec![1, 2, 3, 4] },
        EcpriMessage::OneWayDelay { measurement_id: 4, action: DelayAction::Request, timestamp: PtpTimestamp { seconds: 0x0001_0203_0405, nanoseconds: 123_456_789 }, compensation: compensation_from_ns(183.5), dummy: vec![0; 3] },
        EcpriMessage::RemoteReset { reset_id: 0x0a0b, response: false, vendor: vec![1, 2] },
        EcpriMessage::EventIndication {
            event_id: 9,
            event_type: EventType::FaultIndication,
            sequence: 3,
            items: vec![FaultNotif { element_id: 0xffff, raise_cease: 0, number: 0x401, additional_info: [1, 2, 3, 4] }],
        },
        EcpriMessage::Other { message_type: 64, payload: vec![0xde, 0xad] },
    ];
    let pdu = encode_messages(&msgs).unwrap();
    assert_eq!(decode_messages(&pdu).unwrap(), msgs);
    for m in &msgs {
        let one = encode_messages(core::slice::from_ref(m)).unwrap();
        assert_eq!(decode_messages(&one).unwrap(), vec![m.clone()]);
    }
    // spec example: compensation value 183.5 ns is 0x0000000000B78000 (clause 3.2.4.6.2)
    assert_eq!(compensation_from_ns(183.5), 0x0000_0000_00B7_8000);
}

#[test]
fn malformed_inputs_are_rejected_without_panic() {
    use sw_nr::ecpri::Message;
    for t in 0..12u8 {
        for n in 0..24usize {
            let payload = vec![0xffu8; n];
            let _ = EcpriMessage::decode(&Message { message_type: t, payload: &payload });
        }
    }
    let bad_action = Message { message_type: TYPE_ONE_WAY_DELAY, payload: &[0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
    assert_eq!(EcpriMessage::decode(&bad_action), Err(MsgError::BadField("action type")));
    let ev = Message { message_type: TYPE_EVENT_INDICATION, payload: &[0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0] };
    assert_eq!(EcpriMessage::decode(&ev), Err(MsgError::Truncated));
    assert!(EcpriMessage::RemoteMemoryAccess { id: 0, rw: RwOp::Read, req_resp: ReqResp::Request, element_id: 0, address: 1 << 48, length: 0, data: vec![] }.encode_payload().is_err());
    // fuzz
    let mut s = 1u64;
    for _ in 0..20000 {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let n = (s >> 40) as usize % 40;
        let b: Vec<u8> = (0..n).map(|i| (s.rotate_left(i as u32 * 3) >> 8) as u8).collect();
        let _ = decode_messages(&b);
    }
}

#[test]
fn one_way_delay_one_and_two_step_and_memory_and_events() {
    let t1 = PtpTimestamp { seconds: 100, nanoseconds: 1_000 };
    let t2 = PtpTimestamp { seconds: 100, nanoseconds: 31_000 };
    // tD = (t2 - tCV2) - (t1 + tCV1) = 30000 - 183.5 - 100 = 29716.5 ns (equation (1))
    let d = one_way_delay_ns(t1, compensation_from_ns(100.0), t2, compensation_from_ns(183.5));
    assert!((d - 29_716.5).abs() < 1e-6, "{d}");
    let mut r = DelayResponder::default();
    let req = EcpriMessage::OneWayDelay { measurement_id: 5, action: DelayAction::Request, timestamp: t1, compensation: compensation_from_ns(100.0), dummy: vec![0; 8] };
    let resp = r.on_request(&req, t2, compensation_from_ns(183.5)).unwrap();
    assert!((r.last_delay_ns.unwrap() - 29_716.5).abs() < 1e-6);
    assert_eq!(resp, EcpriMessage::OneWayDelay { measurement_id: 5, action: DelayAction::Response, timestamp: t2, compensation: compensation_from_ns(183.5), dummy: vec![] });
    // 2-step: request carries zero timestamp, Follow_Up carries t1/tCV1
    let req2 = EcpriMessage::OneWayDelay { measurement_id: 6, action: DelayAction::RequestWithFollowUp, timestamp: PtpTimestamp::default(), compensation: 0, dummy: vec![0; 8] };
    assert!(r.on_request(&req2, t2, 0).is_none());
    let fu = EcpriMessage::OneWayDelay { measurement_id: 6, action: DelayAction::FollowUp, timestamp: t1, compensation: 0, dummy: vec![] };
    let resp2 = r.on_follow_up(&fu).unwrap();
    assert!(matches!(resp2, EcpriMessage::OneWayDelay { action: DelayAction::Response, measurement_id: 6, .. }));
    assert!((r.last_delay_ns.unwrap() - 30_000.0).abs() < 1e-6);
    assert!(r.on_follow_up(&fu).is_none(), "second follow-up has no pending request");

    let mut mem = RemoteMemory::default();
    mem.elements.insert(1, vec![0; 64]);
    let w = EcpriMessage::RemoteMemoryAccess { id: 1, rw: RwOp::Write, req_resp: ReqResp::Request, element_id: 1, address: 8, length: 4, data: vec![1, 2, 3, 4] };
    assert!(matches!(mem.handle(&w), Some(EcpriMessage::RemoteMemoryAccess { req_resp: ReqResp::Response, length: 4, .. })));
    let rd = EcpriMessage::RemoteMemoryAccess { id: 2, rw: RwOp::Read, req_resp: ReqResp::Request, element_id: 1, address: 8, length: 4, data: vec![] };
    assert!(matches!(mem.handle(&rd), Some(EcpriMessage::RemoteMemoryAccess { req_resp: ReqResp::Response, data, .. }) if data == [1, 2, 3, 4]));
    let oob = EcpriMessage::RemoteMemoryAccess { id: 3, rw: RwOp::Write, req_resp: ReqResp::Request, element_id: 1, address: 62, length: 4, data: vec![1, 2, 3, 4] };
    assert!(matches!(mem.handle(&oob), Some(EcpriMessage::RemoteMemoryAccess { req_resp: ReqResp::Failure, .. })));
    let bad_el = EcpriMessage::RemoteMemoryAccess { id: 3, rw: RwOp::Read, req_resp: ReqResp::Request, element_id: 9, address: 0, length: 1, data: vec![] };
    assert!(matches!(mem.handle(&bad_el), Some(EcpriMessage::RemoteMemoryAccess { req_resp: ReqResp::Failure, .. })));
    let nr = EcpriMessage::RemoteMemoryAccess { id: 4, rw: RwOp::WriteNoResp, req_resp: ReqResp::Request, element_id: 1, address: 0, length: 1, data: vec![9] };
    assert!(mem.handle(&nr).is_none());
    assert_eq!(mem.elements[&1][0], 9);

    let mut ft = FaultTable::default();
    let a = ft.local_event(1, 0x401, true, [0; 4]);
    let _ = ft.local_event(2, 0x000, true, [1, 1, 1, 1]);
    let c = ft.local_event(1, 0x401, false, [0; 4]);
    assert!(matches!(a, EcpriMessage::EventIndication { sequence: 1, .. }));
    assert!(matches!(c, EcpriMessage::EventIndication { sequence: 3, .. }));
    assert_eq!(ft.active.len(), 1);
    let sync = EcpriMessage::EventIndication { event_id: 77, event_type: EventType::SyncRequest, sequence: 0, items: vec![] };
    let replay = ft.on_sync_request(&sync);
    assert_eq!(replay.len(), 3, "ack + 1 fault indication + end");
    assert!(matches!(&replay[0], EcpriMessage::EventIndication { event_id: 77, event_type: EventType::SyncAck, .. }));
    assert!(matches!(&replay[2], EcpriMessage::EventIndication { event_id: 77, event_type: EventType::SyncEndIndication, .. }));
}

#[test]
fn tshark_decodes_message_types_0_to_7() {
    if !have_tshark() {
        eprintln!("SKIP: tshark not installed");
        return;
    }
    let t1 = PtpTimestamp { seconds: 0x0001_0203_0405, nanoseconds: 123_456_789 };
    let cases: Vec<(EcpriMessage, Vec<(&str, &str)>)> = vec![
        // types 0 and 2 are handed to Wireshark's oran_fh_cus dissector (see oran_cplane tests)
        (EcpriMessage::BitSequence { pc_id: 7, seq_id: 9, data: vec![0xaa; 5] }, vec![("ecpri.type", "1"), ("ecpri.pcid", "7"), ("ecpri.bs.seqid", "9")]),
        (EcpriMessage::GenericData { pc_id: 0xdead_beef, seq_id: 0x0102_0304, data: vec![5; 6] }, vec![("ecpri.type", "3"), ("ecpri.pcid", "3735928559"), ("ecpri.gdt.seqid", "16909060")]),
        (
            EcpriMessage::RemoteMemoryAccess { id: 3, rw: RwOp::Write, req_resp: ReqResp::Request, element_id: 0x55, address: 0x0000_1122_3344, length: 4, data: vec![1, 2, 3, 4] },
            vec![("ecpri.type", "4"), ("ecpri.rma.rmaid", "3"), ("ecpri.rma.rw", "1"), ("ecpri.rma.reqresp", "0"), ("ecpri.rma.elementid", "85"), ("ecpri.rma.datalength", "4")],
        ),
        (
            EcpriMessage::OneWayDelay { measurement_id: 4, action: DelayAction::Request, timestamp: t1, compensation: compensation_from_ns(183.5), dummy: vec![0; 3] },
            vec![("ecpri.type", "5"), ("ecpri.owdm.measurementid", "4"), ("ecpri.owdm.actiontype", "0"), ("ecpri.owdm.sec", "4328719365"), ("ecpri.owdm.nanosec", "123456789")],
        ),
        (EcpriMessage::RemoteReset { reset_id: 0x0a0b, response: false, vendor: vec![1, 2] }, vec![("ecpri.type", "6"), ("ecpri.rr.resetid", "2571"), ("ecpri.rr.resetcode", "1")]),
        (
            EcpriMessage::EventIndication {
                event_id: 9,
                event_type: EventType::FaultIndication,
                sequence: 3,
                items: vec![
                    FaultNotif { element_id: 0xffff, raise_cease: 0, number: 0x001, additional_info: [0, 0, 0, 1] },
                    FaultNotif { element_id: 0x0002, raise_cease: 1, number: 0x000, additional_info: [0, 0, 0, 2] },
                ],
            },
            vec![("ecpri.type", "7"), ("ecpri.ei.eventid", "9"), ("ecpri.ei.eventtype", "0"), ("ecpri.ei.seqnum", "3"), ("ecpri.ei.numberfaultnotif", "2"), ("ecpri.ei.elementid", "65535,2"), ("ecpri.ei.raisecease", "0,1"), ("ecpri.ei.faultnotif", "1,0")],
        ),
    ];
    for (msg, expect) in cases {
        let pdu = encode_messages(core::slice::from_ref(&msg)).unwrap();
        let mut names: Vec<&str> = expect.iter().map(|e| e.0).collect();
        names.insert(0, "eth.type");
        let (rows, bad) = tshark(&format!("t{}", msg.message_type()), &[eth(&pdu)], &names);
        assert_eq!(rows.len(), 1, "{msg:?}");
        assert_eq!(rows[0][0], "0xaefe");
        for (k, (name, want)) in expect.iter().enumerate() {
            assert_eq!(&rows[0][k + 1], want, "{name} for {msg:?}: row {:?}", rows[0]);
        }
        assert!(bad.trim().is_empty(), "tshark flagged {msg:?}: {bad}");
    }
    // concatenated PDU: bit sequence + generic data in one frame
    let pdu = encode_messages(&[EcpriMessage::BitSequence { pc_id: 1, seq_id: 2, data: vec![7; 9] }, EcpriMessage::GenericData { pc_id: 3, seq_id: 4, data: vec![1] }]).unwrap();
    let (rows, bad) = tshark("concat", &[eth(&pdu)], &["ecpri.type", "ecpri.cbit"]);
    assert_eq!(rows[0][0], "1,3", "{rows:?}");
    assert_eq!(rows[0][1], "True,False");
    assert!(bad.trim().is_empty(), "{bad}");
}
