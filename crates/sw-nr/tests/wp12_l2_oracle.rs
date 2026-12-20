//! WP-12 oracle gate: RLC TM/AM (timers' PDUs), PDCP data + status report and SDAP PDUs produced by the
//! real entities are decoded by Wireshark (tshark `rlc-nr`, `pdcp-nr`, `sdap`) through the WP-07 framing in
//! `tools/oracle/framing.py`, via `tools/oracle/check_l2.py`. Fails on malformed/expert items or wrong field
//! values. Skipped (not failed) when tshark is missing unless `ORACLE_REQUIRE=1`.

use core::fmt::Write as _;
use std::process::Command;

use sw_nr::pdcp::{PdcpConfig, PdcpEntity, PdcpSecurity, PdcpSnLen};
use sw_nr::rlc_am::{encode_status, AmConfig, AmEntity, AmSnLen, Nack, StatusPdu};
use sw_nr::rlc_um::RlcTm;
use sw_nr::sdap::{SdapDrbConfig, SdapEntity, SdapRole};

struct V {
    name: String,
    kind: &'static str,
    pdu: Vec<u8>,
    meta: Vec<(&'static str, u32)>,
    expect: Vec<(&'static str, String)>,
    allow: Vec<&'static str>,
}

fn v(name: &str, kind: &'static str, pdu: Vec<u8>, meta: &[(&'static str, u32)], expect: &[(&'static str, &str)]) -> V {
    V {
        name: name.into(),
        kind,
        pdu,
        meta: meta.to_vec(),
        expect: expect.iter().map(|(k, x)| (*k, x.to_string())).collect(),
        allow: Vec::new(),
    }
}

fn ipv4_udp(dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut h = vec![0x45, 0, (total >> 8) as u8, total as u8, 0, 1, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 1];
    h.extend_from_slice(&dst);
    let mut sum: u32 = h.chunks(2).map(|c| u32::from(c[0]) << 8 | u32::from(c[1])).sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let c = !(sum as u16);
    h[10] = (c >> 8) as u8;
    h[11] = c as u8;
    let ulen = 8 + payload.len();
    h.extend_from_slice(&[0xc3, 0x50, 0xc3, 0x51, (ulen >> 8) as u8, ulen as u8, 0, 0]);
    h.extend_from_slice(payload);
    h
}

fn am_cfg(sn_len: AmSnLen) -> AmConfig {
    AmConfig {
        sn_len,
        t_poll_retransmit: 45,
        poll_pdu: Some(8),
        poll_byte: None,
        max_retx_threshold: 16,
        t_reassembly: 35,
        t_status_prohibit: 10,
    }
}

fn pdcp_cfg(sn_len: PdcpSnLen, ue: bool) -> PdcpConfig {
    PdcpConfig { sn_len, rb_id: 1, uplink_sender: ue, rlc_am: true, t_reordering: Some(40), discard_timer: None, status_report_required: true }
}

fn null_sec() -> Box<dyn sw_nr::pdcp::PdcpCrypto> {
    Box::new(PdcpSecurity { ciphering: 0, integrity: 0, k_enc: [0; 16], k_int: [0; 16], rb_identity: 1 })
}

fn vectors() -> Vec<V> {
    let mut out = Vec::new();
    // ---- RLC TM
    let tm = RlcTm.transmit(&[1, 2, 3, 4], 8).unwrap();
    out.push(v("rlc.tm", "rlc-nr", tm, &[("mode", 1), ("sn", 0), ("dir", 1)], &[("rlc-nr.mode", "1")]));

    // ---- RLC AM from the timed entity, both SN lengths
    for (len, bits) in [(AmSnLen::Twelve, 12u32), (AmSnLen::Eighteen, 18)] {
        let meta = [("mode", 4), ("sn", bits), ("dir", 1)];
        let mut a = AmEntity::new(am_cfg(len));
        a.submit(&[0xaa; 40]).unwrap();
        for i in 1..4u8 {
            a.submit(&[i; 5]).unwrap();
        }
        let mut pdus = Vec::new();
        while let Some(p) = a.pull_pdu(0, 14).unwrap() {
            pdus.push(p);
        }
        // first segment of SN0 (no poll), last PDU of the burst (SN3 complete, poll: buffers empty)
        out.push(v(
            &format!("l2.rlc.am{bits}.first_segment"),
            "rlc-nr",
            pdus[0].clone(),
            &meta,
            &[("rlc-nr.mode", "4"), ("rlc-nr.am.dc", "1"), ("rlc-nr.am.si", "0x01"), ("rlc-nr.am.sn", "0"), ("rlc-nr.seqnum-length", &bits.to_string())],
        ));
        out.push(v(
            &format!("l2.rlc.am{bits}.complete_poll"),
            "rlc-nr",
            pdus.last().unwrap().clone(),
            &meta,
            &[("rlc-nr.am.si", "0x00"), ("rlc-nr.am.p", "1"), ("rlc-nr.am.sn", "3")],
        ));
        // peer NACKs SN0 bytes 10..=19 and 30..=end: re-segmented retransmission with SO
        let st = StatusPdu {
            ack_sn: 4,
            nacks: vec![Nack { sn: 0, so: Some((10, 19)), range: None }, Nack { sn: 0, so: Some((30, 0xffff)), range: None }],
        };
        a.receive(100, &encode_status(len, &st)).unwrap();
        let r1 = a.pull_pdu(100, 12).unwrap().unwrap();
        out.push(v(
            &format!("l2.rlc.am{bits}.retx_segment"),
            "rlc-nr",
            r1,
            &meta,
            &[("rlc-nr.am.sn", "0"), ("rlc-nr.am.so", "10"), ("rlc-nr.am.si", "0x03")],
        ));
        // STATUS from the receiver after t-Reassembly: NACK range (SN1..SN3 missing) and a partial SN with SO.
        let c = AmConfig { poll_pdu: None, ..am_cfg(len) };
        let mut tx = AmEntity::new(c);
        let mut rx = AmEntity::new(c);
        tx.submit(&[1; 30]).unwrap(); // SN0 segmented (will arrive partially)
        for i in 1..5u8 {
            tx.submit(&[i; 4]).unwrap();
        }
        let mut p = Vec::new();
        while let Some(x) = tx.pull_pdu(0, 12).unwrap() {
            p.push(x);
        }
        // deliver only the first segment of SN0 and the last SN (SN4)
        rx.receive(1, &p[0]).unwrap();
        rx.receive(1, p.last().unwrap()).unwrap();
        // TS 38.322 5.2.3.2.3: a missing TAIL of SN0 does not start t-Reassembly; the arrival of SN4 does
        // (RX_Next_Highest 5 > RX_Next + 1, RX_Next_Status_Trigger = 5). Its single expiry reports the full picture
        // (ACK_SN = 5 = first SN >= trigger not fully received, NACK SN0 tail, NACK range SN1..SN3).
        let st = rx.pull_pdu(1 + 35, 64).unwrap().unwrap();
        let mut e = v(
            &format!("l2.rlc.am{bits}.status_so_range"),
            "rlc-nr",
            st,
            &meta,
            &[("rlc-nr.am.dc", "0"), ("rlc-nr.am.cpt", "0x00"), ("rlc-nr.am.ack-sn", "5"), ("rlc-nr.am.nack-sn", "0"), ("rlc-nr.am.so-start", &(if bits == 12 { 10 } else { 9 }).to_string()), ("rlc-nr.am.so-end", "65535"), ("rlc-nr.am.nack-range", "3")],
        );
        e.allow = vec!["Status PDU reports NACK"];
        out.push(e);
    }

    // ---- PDCP DRB data and status report (null security so the payload is visible to tshark)
    for (sn_len, bits) in [(PdcpSnLen::Twelve, 12u32), (PdcpSnLen::Eighteen, 18)] {
        let mut gnb = PdcpEntity::new(pdcp_cfg(sn_len, false), null_sec());
        let ip = ipv4_udp([8, 8, 8, 8], b"wp12");
        gnb.send(0, &ip).unwrap();
        let p1 = gnb.send(0, &ip).unwrap();
        out.push(v(
            &format!("l2.pdcp.drb{bits}.sn1"),
            "pdcp-nr",
            p1,
            &[("plane", 2), ("sn", bits), ("dir", 1)],
            &[("pdcp-nr.pdu-type", "1"), ("pdcp-nr.seq-num", "1"), ("pdcp-nr.seqnum_length", &bits.to_string()), ("ip.dst", "8.8.8.8")],
        ));
        // status report from a receiver that has COUNT 0,1,3 and misses 2: FMC=2, bitmap 0b1000_0000
        let mut ue = PdcpEntity::new(pdcp_cfg(sn_len, true), null_sec());
        let mut src = PdcpEntity::new(pdcp_cfg(sn_len, false), null_sec());
        let d: Vec<Vec<u8>> = (0..4).map(|_| src.send(0, &ip).unwrap()).collect();
        for i in [0usize, 1, 3] {
            ue.receive(0, &d[i]).unwrap();
        }
        out.push(v(
            &format!("l2.pdcp.drb{bits}.status_report"),
            "pdcp-nr",
            ue.build_status_report(),
            &[("plane", 2), ("sn", bits), ("dir", 0)],
            &[("pdcp-nr.pdu-type", "0"), ("pdcp-nr.fmc", "2"), ("pdcp-nr.bitmap.byte", "0x80")],
        ));
    }

    // ---- SDAP (decoded through PDCP-NR as WP-07 framing prescribes)
    let mut gnb = SdapEntity::new(SdapRole::Gnb, 1);
    gnb.configure_drb(1, SdapDrbConfig { header_dl: true, header_ul: true, default_drb: true, mapped_qfis: vec![1, 9] }).unwrap();
    let ue = {
        let mut u = SdapEntity::new(SdapRole::Ue, 1);
        u.configure_drb(1, SdapDrbConfig { header_dl: true, header_ul: true, default_drb: true, mapped_qfis: vec![1, 9] }).unwrap();
        u
    };
    let ip = ipv4_udp([8, 8, 8, 8], b"sdap");
    let (_, dl) = gnb.tx_dl(9, &ip, true, false).unwrap();
    out.push(v("l2.sdap.dl.rqi", "sdap", dl, &[("dir", 1)], &[("sdap.qfi", "9"), ("sdap.rqi", "1"), ("sdap.rdi", "0")]));
    let (_, dl) = gnb.tx_dl(1, &ip, false, true).unwrap();
    out.push(v("l2.sdap.dl.rdi", "sdap", dl, &[("dir", 1)], &[("sdap.qfi", "1"), ("sdap.rqi", "0"), ("sdap.rdi", "1")]));
    let (_, ul) = ue.tx_ul(9, &ip).unwrap();
    out.push(v("l2.sdap.ul", "sdap", ul, &[("dir", 0)], &[("sdap.qfi", "9"), ("sdap.pdu-type", "1")]));
    out
}

fn to_jsonl(vs: &[V]) -> String {
    let mut s = String::new();
    for x in vs {
        let hex: String = x.pdu.iter().map(|b| format!("{b:02x}")).collect();
        let meta: Vec<String> = x.meta.iter().map(|(k, n)| format!("\"{k}\":\"{n}\"")).collect();
        let expect: Vec<String> = x.expect.iter().map(|(k, val)| format!("\"{k}\":\"{val}\"")).collect();
        let allow: Vec<String> = x.allow.iter().map(|a| format!("\"{a}\"")).collect();
        writeln!(
            s,
            "{{\"name\":\"{}\",\"kind\":\"{}\",\"hex\":\"{}\",\"meta\":{{{}}},\"expect\":{{{}}},\"allow_expert\":[{}]}}",
            x.name,
            x.kind,
            hex,
            meta.join(","),
            expect.join(","),
            allow.join(",")
        )
        .unwrap();
    }
    s
}

#[test]
fn rlc_am_tm_pdcp_sdap_decode_clean_in_tshark() {
    let vs = vectors();
    assert!(vs.len() >= 14);
    let have = std::env::var_os("TSHARK").is_some()
        || Command::new("tshark").arg("-v").output().map(|o| o.status.success()).unwrap_or(false);
    if !have {
        assert!(std::env::var_os("ORACLE_REQUIRE").is_none(), "tshark missing and ORACLE_REQUIRE set");
        eprintln!("SKIP: tshark not installed; {} WP-12 vectors built but not decoded", vs.len());
        return;
    }
    let dir = std::env::temp_dir().join(format!("wp12-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("l2.jsonl");
    std::fs::write(&file, to_jsonl(&vs)).unwrap();
    // WP12_REPO overrides the repo root (scratch-crate runs when the workspace is mid-edit).
    let root = std::env::var_os("WP12_REPO")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."));
    let script = root.join("tools/oracle/check_l2.py");
    let mut cmd = Command::new("python3");
    cmd.arg("-I").arg(&script).arg(&file);
    if std::env::var_os("WP12_DUMP").is_some() {
        cmd.arg("--dump");
    }
    let out = cmd.output().expect("python3");
    let text = String::from_utf8_lossy(&out.stdout);
    eprintln!("{text}{}", String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "tshark oracle failures:\n{text}");
}
