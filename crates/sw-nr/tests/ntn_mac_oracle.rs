//! NTN MAC CEs (TS 38.321 V19.4.0 6.1.3.56 Timing Advance Report, 6.1.3.57 Differential Koffset with the one-octet eLCID
//! subheader of 6.1.2) built by `sw_nr::mac::pdu::build_pdu` are decoded by Wireshark's `mac-nr` dissector (tshark 4.6.9)
//! and the field values are compared with the values chosen below (never taken from the encoder output). Skipped, not failed,
//! when tshark or python3 is missing (`ORACLE_REQUIRE=1` makes that fatal).
//!
//! Wireshark 4.6.9 knows UL LCID 44 (Timing Advance Report) and its 2-octet size, but shows the content with the 6-bit
//! TA Command layout (`mac-nr.control.ta-command.ta` = low 6 bits of octet 2, reserved always shown 0), so the 14-bit TA value
//! is asserted only through that low part plus the round trip; the full field layout follows Figure 6.1.3.56-1 of the cached
//! spec text (Wireshark disagreement recorded in docs/5g-conformance.csv NTN-012).

use std::process::Command;
use sw_nr::mac::ce::{dl_elcid, ul_lcid, MacCe, MacDir};
use sw_nr::mac::pdu::{build_pdu, parse_pdu, SubPdu};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn have(cmd: &str) -> bool {
    Command::new(cmd).arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

#[test]
fn ntn_mac_ces_layout_round_trip_and_tshark() {
    // DL: Differential Koffset 37 (eLCID 230) + TA command (TAG 1, 45) + 16 bytes of DTCH, padded to 32 bytes
    let dl_items = vec![
        SubPdu::Ce(MacCe::DifferentialKoffset { koffset: 37 }),
        SubPdu::Ce(MacCe::TimingAdvance { tag: 1, ta: 45 }),
        SubPdu::Sdu { lcid: 4, data: (0..16).collect() },
    ];
    let dl = build_pdu(MacDir::Dl, &dl_items, 32).unwrap();
    assert_eq!(&dl[..3], &[dl_elcid::ONE_OCTET, dl_elcid::DIFFERENTIAL_KOFFSET, 37], "R/LCID 34, eLCID 230, R R + 6 bits");
    let back = parse_pdu(MacDir::Dl, &dl).unwrap();
    assert_eq!(back[0], SubPdu::Ce(MacCe::DifferentialKoffset { koffset: 37 }));
    assert_eq!(back[1], SubPdu::Ce(MacCe::TimingAdvance { tag: 1, ta: 45 }));
    // UL: DTCH SDU then the Timing Advance Report 247 slots (GEO-S1 RTT 246.628 ms), padded to 24 bytes
    // the SDU starts with a complete-SDU RLC UM header (0x00): Wireshark hands LCID 4 to its RLC dissector
    let mut sdu = vec![0x00];
    sdu.extend_from_slice(&[0xaa; 7]);
    let ul_items = vec![SubPdu::Sdu { lcid: 4, data: sdu }, SubPdu::Ce(MacCe::TimingAdvanceReport { ta_slots: 247 })];
    let ul = build_pdu(MacDir::Ul, &ul_items, 24).unwrap();
    assert_eq!(&ul[10..13], &[ul_lcid::TA_REPORT, 0x00, 0xf7], "LCID 44, R R + 14-bit TA (247 = 0x00f7)");
    assert_eq!(parse_pdu(MacDir::Ul, &ul).unwrap()[1], SubPdu::Ce(MacCe::TimingAdvanceReport { ta_slots: 247 }));
    // the largest 14-bit value; 1 << 14 is rejected, as are R bits on decode and an unknown eLCID
    let big = build_pdu(MacDir::Ul, &[SubPdu::Ce(MacCe::TimingAdvanceReport { ta_slots: 16383 })], 4).unwrap();
    assert_eq!(&big[..3], &[44, 0x3f, 0xff]);
    assert!(build_pdu(MacDir::Ul, &[SubPdu::Ce(MacCe::TimingAdvanceReport { ta_slots: 16384 })], 4).is_err());
    assert!(parse_pdu(MacDir::Ul, &[44, 0x40, 0x00, 63]).is_err());
    assert!(parse_pdu(MacDir::Dl, &[34, 231, 0, 63]).is_err(), "eLCID 231 is not implemented: rejected, never skipped");

    let vectors = format!(
        concat!(
            r#"{{"name":"ntn.dl.differential_koffset","kind":"mac-nr","hex":"{}","meta":{{"dir":"1","rnti_type":"3","rnti":"0x4601"}},"expect":{{"mac-nr.dlsch.lcid":[34,61,4,63],"mac-nr.dlsch.elcid-1oct":230,"mac-nr.differential_koffset":37,"mac-nr.control.timing-advance.tag-id":1,"mac-nr.control.timing-advance.command":45}}}}"#,
            "\n",
            r#"{{"name":"ntn.ul.ta_report","kind":"mac-nr","hex":"{}","meta":{{"dir":"0","rnti_type":"3","rnti":"0x4601"}},"expect":{{"mac-nr.ulsch.lcid":[4,44,63],"mac-nr.control.ta-command.ta":55}}}}"#,
            "\n"
        ),
        hex(&dl),
        hex(&ul)
    );
    if !have("tshark") || !have("python3") {
        eprintln!("SKIP: tshark or python3 not installed");
        assert!(std::env::var("ORACLE_REQUIRE").is_err(), "ORACLE_REQUIRE set but tshark/python3 is missing");
        return;
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script = root.join("tools/oracle/check_l2.py");
    let dir = std::env::temp_dir().join(format!("sw-ntn-mac-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("ntn_mac_vectors.jsonl");
    std::fs::write(&file, vectors).unwrap();
    let out = Command::new("python3").arg("-I").arg(&script).arg(&file).output().expect("run check_l2.py");
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "tshark oracle failed:\n{text}");
    assert!(text.contains("failed: 0"), "{text}");
    assert_eq!(text.matches("PASS ntn.").count(), 2, "{text}");
}
