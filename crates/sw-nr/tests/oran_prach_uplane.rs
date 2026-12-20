//! Regression: PRACH Section Type 3 U-plane sections carry whole 12-RE blocks (O-RAN CUS clause 8.3.3: "PRACH data is
//! handled similarly ... zero-value REs shall be added to fill out the block to 12 REs"; reMask is C-plane applicability
//! only). Before the fix the first/last section ended in a partial PRB (10 / 9 REs) and tshark 4.6.9 flagged those
//! frames malformed. Independent oracle: tshark `oran_fh_cus`, skipped when missing unless `ORACLE_REQUIRE=1`.
use std::io::Write;
use std::process::Command;
use sw_nr::oran_fronthaul::*;
use sw_nr::phy::Complex64;

fn base() -> SectionType3Config {
    SectionType3Config {
        direction: Direction::Uplink,
        filter_index: 0,
        time: SymbolTime { frame_id: 1, subframe_id: 9, slot_id: 1, symbol_id: 0 },
        time_offset_ts: 0,
        frame_structure: (12 << 4) | 1,
        cp_length_ts: 576,
        section_id: 37,
        start_prb: 0,
        num_prbs: 12,
        re_mask: 0x0fff,
        num_symbols: 2,
        beam_id: 0,
        frequency_offset_half_subcarriers: 0,
    }
}

fn build() -> (Vec<Vec<u8>>, [Vec<Complex64>; 2]) {
    let rep = |k: f64| (0..139).map(|n| Complex64::new((n as f64 + 1.0) * k, -(n as f64 + 1.0) * k)).collect::<Vec<_>>();
    let reps = [rep(10.0), rep(20.0)];
    let pdus = encode_n48_prach_a1_uplink_sections(0, 0, base(), 106, &reps, IqQuantizationScale { numerator: 1, denominator: 1 }).unwrap();
    (pdus, reps)
}

#[test]
fn prach_sections_are_whole_12_re_blocks_and_round_trip() {
    let (pdus, reps) = build();
    assert_eq!(pdus.len(), 6);
    let sections = split_n48_prach_a1_section_type3(base(), 106).unwrap();
    for (i, pdu) in pdus.iter().enumerate() {
        let s = sections[i % 3];
        let d = decode_section_type3_uplink_iq(pdu, SectionType3Config { time: SymbolTime { symbol_id: (i / 3) as u8, ..s.time }, ..s }, 106).unwrap();
        // active REs come back in order, equal to the quantised sequence slice
        let first = (0..12).find(|re| s.re_mask & (1 << (11 - re)) != 0).unwrap();
        let off = (usize::from(s.start_prb) * 12 + first) - 2;
        for (k, smp) in d.samples.iter().enumerate() {
            assert_eq!(f64::from(smp.i), reps[i / 3][off + k].re);
        }
        // wire length: numPrbu * 12 REs * 4 bytes after the 10 byte section header (eCPRI header 4 + iq hdr 4 + 10)
        let n = usize::from(s.num_prbs) * 12 * 4;
        assert_eq!(pdu.len(), 4 + 4 + 10 + n, "section {i}");
    }
}

#[test]
fn tshark_finds_no_malformed_prach_uplane_frame() {
    let have = Command::new("tshark").arg("-v").output().map(|o| o.status.success()).unwrap_or(false);
    if !have {
        assert!(std::env::var_os("ORACLE_REQUIRE").is_none(), "tshark missing and ORACLE_REQUIRE set");
        eprintln!("SKIP: tshark not installed");
        return;
    }
    let (pdus, _) = build();
    let eth = EthernetConfig { destination: [2, 0, 0, 0, 0, 1], source: [2, 0, 0, 0, 0, 2], vlan: None };
    let mut pcap = Vec::new();
    pcap.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    for (n, p) in pdus.iter().enumerate() {
        let f = encode_ethernet_ecpri(eth, p).unwrap();
        pcap.extend_from_slice(&(n as u32).to_le_bytes());
        pcap.extend_from_slice(&[0; 4]);
        pcap.extend_from_slice(&(f.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&(f.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&f);
    }
    let path = std::env::temp_dir().join(format!("prach_uplane_{}.pcap", std::process::id()));
    std::fs::File::create(&path).unwrap().write_all(&pcap).unwrap();
    let out = Command::new("tshark").args(["-r"]).arg(&path).args(["-T", "fields", "-e", "oran_fh_cus.sectionId", "-e", "_ws.malformed"]).output().unwrap();
    let _ = std::fs::remove_file(&path);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.lines().count(), 6, "{text}");
    for l in text.lines() {
        assert!(l.starts_with("37"), "sectionId 37 dissected: {l}");
        assert!(l.split('\t').nth(1).unwrap_or("").is_empty(), "malformed frame: {l}");
    }
}
