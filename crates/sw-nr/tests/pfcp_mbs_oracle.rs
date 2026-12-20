//! Independent oracle for the PFCP MBS IEs (TS 29.244 5.34.3, docs/mcptt.md 7): Wireshark's `pfcp` dissector on a Session
//! Modification Request (MBS Session N4 Control Information, DL PDR with MBS Session Identifier) and the responses (MBS Session N4
//! Information with N19mb DL Tunnel ID and MBSN4Resp-Flags), carried in IPv4/UDP port 8805 (LINKTYPE_IPV4, 228).

use core::net::Ipv4Addr;
use sw_nr::pfcp_rules::*;

fn tshark() -> Option<&'static str> {
    let t = ["tshark", "/opt/homebrew/bin/tshark", "/usr/local/bin/tshark"].into_iter().find(|t| std::process::Command::new(t).arg("-v").output().is_ok());
    if t.is_none() {
        assert!(std::env::var("ORACLE_REQUIRE").is_err(), "tshark required (ORACLE_REQUIRE set)");
        eprintln!("tshark not installed: oracle skipped");
    }
    t
}

/// IPv4 + UDP (UDP checksum 0: not computed, RFC 768) around a PFCP message.
fn ip4_udp(payload: &[u8]) -> Vec<u8> {
    let ulen = (8 + payload.len()) as u16;
    let tlen = 20 + ulen;
    let mut v = vec![0x45, 0];
    v.extend_from_slice(&tlen.to_be_bytes());
    v.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0, 10, 7, 0, 21, 10, 7, 0, 31]);
    let mut sum: u32 = v.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c[1]]))).sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    v[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    v.extend_from_slice(&8805u16.to_be_bytes());
    v.extend_from_slice(&8805u16.to_be_bytes());
    v.extend_from_slice(&ulen.to_be_bytes());
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(payload);
    v
}

fn fields(t: &str, frames: &[Vec<u8>], f: &[&str]) -> Vec<String> {
    let dir = std::env::temp_dir().join(format!("sw_pfcp_mbs_{}_{}", std::process::id(), frames.iter().map(Vec::len).sum::<usize>()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("c.pcap");
    let mut b = Vec::new();
    for v in [0xa1b2c3d4u32.to_le_bytes(), [2, 0, 4, 0], 0i32.to_le_bytes(), 0u32.to_le_bytes(), 65535u32.to_le_bytes(), 228u32.to_le_bytes()] {
        b.extend_from_slice(&v);
    }
    for (i, fr) in frames.iter().enumerate() {
        let pkt = ip4_udp(fr);
        for v in [(i as u32).to_le_bytes(), 0u32.to_le_bytes(), (pkt.len() as u32).to_le_bytes(), (pkt.len() as u32).to_le_bytes()] {
            b.extend_from_slice(&v);
        }
        b.extend_from_slice(&pkt);
    }
    std::fs::write(&p, b).unwrap();
    let mut args = vec!["-r".to_string(), p.display().to_string(), "-T".into(), "fields".into(), "-E".into(), "separator=|".into()];
    for x in f {
        args.push("-e".into());
        args.push(x.to_string());
    }
    let o = std::process::Command::new(t).args(&args).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    String::from_utf8_lossy(&o.stdout).lines().map(str::to_string).collect()
}

#[test]
fn wireshark_decodes_the_mbs_ies_as_encoded() {
    let Some(t) = tshark() else { return };
    let mbs = mbs_session_id_tmgi([0x00, 0xab, 0x0c], [0x99, 0xf9, 0x07]);
    let mut m = SessionModification { mbs_n4_control: vec![mbs.clone()], ..Default::default() };
    m.create.pdrs.push(Pdr {
        id: 10,
        precedence: Some(50),
        pdi: Some(Pdi { source_interface: IFACE_CORE, f_teid: Some(FTeid::choose_v4()), qfi: Some(1), mbs_session_id: Some(mbs.clone()), ..Default::default() }),
        far_id: Some(2),
        qer_ids: vec![10],
        ..Default::default()
    });
    let req = m.encode(20, 0x2001);
    let n4 = Ipv4Addr::new(10, 7, 1, 31);
    let join = SessionResponse { mbs_n4: vec![MbsN4Info { mbs_session_id: mbs.clone(), n19mb: Some(FTeid::given(0x1009, n4)), flags: MBSN4RESP_NN19DT }], ..SessionResponse::ok() }.encode(MT_SESSION_MODIFICATION_RESPONSE, 20, 0x77, n4);
    let leave = SessionResponse { mbs_n4: vec![MbsN4Info { mbs_session_id: mbs, n19mb: None, flags: MBSN4RESP_N19DTR }], ..SessionResponse::ok() }.encode(MT_SESSION_DELETION_RESPONSE, 21, 0x77, n4);
    // the codec reads back what it wrote
    assert_eq!(SessionModification::decode(&sw_nr::pfcp::PfcpMessage::parse(&req).unwrap()).unwrap(), m);
    let rows = fields(t, &[req, join, leave], &["pfcp.msg_type", "pfcp.mbs_session_identifier.tmgi", "pfcp.f_teid.teid", "pfcp.mbsn4resp_flags.nn19dt", "pfcp.mbsn4resp_flags.n19dtr", "_ws.malformed", "_ws.expert.message"]);
    assert_eq!(rows.len(), 3, "{rows:?}");
    let col = |r: &str, i: usize| r.split('|').nth(i).unwrap_or("").to_string();
    // request: type 52; the TMGI in N4 Control Information and in the PDI
    assert_eq!(col(&rows[0], 0), "52");
    assert_eq!(col(&rows[0], 1), "00ab0c99f907,00ab0c99f907", "{}", rows[0]);
    // modification response: N19mb DL Tunnel ID 0x1009, NN19DT
    assert_eq!(col(&rows[1], 0), "53");
    assert_eq!((col(&rows[1], 1), col(&rows[1], 2)), ("00ab0c99f907".into(), "0x00001009".into()), "{}", rows[1]);
    assert!(matches!(col(&rows[1], 3).as_str(), "True" | "1"), "{}", rows[1]);
    // deletion response: N19DTR
    assert_eq!(col(&rows[2], 0), "55");
    assert!(matches!(col(&rows[2], 4).as_str(), "True" | "1"), "{}", rows[2]);
    for r in &rows {
        assert!(col(r, 5).is_empty(), "malformed: {r}");
    }
}
