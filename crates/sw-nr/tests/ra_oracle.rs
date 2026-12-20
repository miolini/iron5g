//! WP-22 oracle: RAR (TS 38.321 6.1.5, 6.2.3) and MSGB (6.1.5a, 6.2.3a) MAC PDUs built by
//! `sw_nr::ra_proc` are decoded by Wireshark's `mac-nr` dissector (tshark) and the field values are
//! compared with the values chosen below (never taken from the encoder output). The test is skipped, not
//! failed, when tshark or python3 is missing (set `ORACLE_REQUIRE=1` to make that fatal).
//!
//! Wireshark cannot tell a RAPID-only subPDU (SI request acknowledgement) from RAPID + MAC RAR, so that
//! case is covered by the round-trip unit tests of `ra_proc` only.

use std::process::Command;
use sw_nr::ra_proc::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn have(cmd: &str) -> bool {
    Command::new(cmd).arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

#[test]
fn rar_and_msgb_decode_cleanly_in_tshark_mac_nr() {
    // ---- RAR: BI 5 (40 ms), RAPID 17 and RAPID 33, padded to 40 bytes, RA-RNTI 0x00fd (DL, RA-RNTI)
    let r1 = MacRar { ta_command: 0xabc, ul_grant: 0x0123456, temporary_c_rnti: 0x4601 };
    let r2 = MacRar { ta_command: 31, ul_grant: 0x0555555, temporary_c_rnti: 0x4602 };
    let rar = encode_rar_pdu(&[RarSub::Bi(5), RarSub::Rapid { rapid: 17, rar: r1 }, RarSub::Rapid { rapid: 33, rar: r2 }], 40).unwrap();
    // ---- MSGB: BI 3, fallbackRAR for RAPID 33, successRAR with S=1 + one CCCH-less SDU subPDU (LCID 0, "aa bb")
    let fb = MacRar { ta_command: 0x123, ul_grant: 0x0aaaaaa, temporary_c_rnti: 0x1234 };
    let ok = SuccessRar { contention_resolution_id: [1, 2, 3, 4, 5, 6], channel_access_cpext: 0, tpc: 2, harq_feedback_timing: 5, pucch_resource_indicator: 9, ta_command: 0x7fe, c_rnti: 0x4601 };
    let msgb = encode_msgb_pdu(&MsgbPdu { subs: vec![MsgbSub::Bi(3), MsgbSub::FallbackRar { rapid: 33, rar: fb }, MsgbSub::SuccessRar { rar: ok, sdu_follow: true }], tail: vec![0x00, 0x02, 0xaa, 0xbb, 0x3f] }, 0).unwrap();
    // success-only MSGB with no SDUs (S=0) padded
    let msgb2 = encode_msgb_pdu(&MsgbPdu { subs: vec![MsgbSub::SuccessRar { rar: ok, sdu_follow: false }], tail: vec![] }, 32).unwrap();

    let vectors = format!(
        concat!(
            r#"{{"name":"ra.rar.bi_two_rapids","kind":"mac-nr","hex":"{}","meta":{{"dir":"1","rnti_type":"2","rnti":"0x00fd"}},"expect":{{"mac-nr.rar.bi":5,"mac-nr.rar.rapid":[17,33],"mac-nr.rar.ta":[2748,31],"mac-nr.rar.grant":["0x00123456","0x00555555"],"mac-nr.rar.temp_crnti":["0x4601","0x4602"]}}}}"#,
            "\n",
            r#"{{"name":"ra.msgb.fallback_and_success","kind":"mac-nr","hex":"{}","meta":{{"dir":"1","rnti_type":"6","rnti":"0x4701"}},"expect":{{"mac-nr.rar.bi":3,"mac-nr.rar.rapid":33,"mac-nr.rar.ta":291,"mac-nr.rar.grant":"0x00aaaaaa","mac-nr.rar.temp_crnti":["0x1234","0x4601"],"mac-nr.msgb.s":1,"mac-nr.msgb.tpc":2,"mac-nr.msgb.harq-feedback-timing-indicator":5,"mac-nr.msgb.pucch-resource-indicator":9,"mac-nr.msgb.ta-command":2046,"mac-nr.dlsch.lcid":[0,63],"mac-nr.dlsch.sdu":"aa:bb"}}}}"#,
            "\n",
            r#"{{"name":"ra.msgb.success_only","kind":"mac-nr","hex":"{}","meta":{{"dir":"1","rnti_type":"6","rnti":"0x4701"}},"expect":{{"mac-nr.msgb.s":0,"mac-nr.msgb.tpc":2,"mac-nr.msgb.ta-command":2046,"mac-nr.rar.temp_crnti":"0x4601"}}}}"#,
            "\n"
        ),
        hex(&rar),
        hex(&msgb),
        hex(&msgb2)
    );

    if !have("tshark") || !have("python3") {
        eprintln!("SKIP: tshark or python3 not installed");
        assert!(std::env::var("ORACLE_REQUIRE").is_err(), "ORACLE_REQUIRE set but tshark/python3 is missing");
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("tools/oracle/check_l2.py");
    let dir = std::env::temp_dir().join(format!("sw-ra-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("ra_vectors.jsonl");
    std::fs::write(&file, vectors).unwrap();
    let out = Command::new("python3").arg("-I").arg(&script).arg(&file).output().expect("run check_l2.py");
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "tshark oracle failed:\n{text}");
    assert!(text.contains("failed: 0"), "{text}");
    assert_eq!(text.matches("PASS ra.").count(), 3, "{text}");
}
