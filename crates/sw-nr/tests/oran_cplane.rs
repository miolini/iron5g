//! WP-26: O-RAN C-plane Section Types 0/1/3/5/6/7/8/9, section extensions and U-plane compression,
//! decoded by Wireshark's `oran_fh_cus` dissector (independent oracle), plus malformed/fuzz tests.
use sw_nr::oran_compress::*;
use sw_nr::oran_cplane::*;
use sw_nr::oran_fronthaul::{Direction, SymbolTime};

fn eth(pdu: &[u8]) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0xae, 0xfe];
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

fn norm(v: &str) -> String {
    v.split(',')
        .map(|x| match x.strip_prefix("0x") {
            Some(h) if x.len() <= 12 => u64::from_str_radix(h, 16).map(|n| n.to_string()).unwrap_or_else(|_| x.to_string()),
            _ => x.to_string(),
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// One row (tab separated, multi-occurrence joined with ',') per frame plus the list of frames tshark flags
/// as malformed or with an expert item of severity warning or worse (message text included).
fn tshark(name: &str, frames: &[Vec<u8>], fields: &[&str], prefs: &[&str]) -> (Vec<Vec<String>>, String) {
    let dir = std::env::temp_dir().join(format!("sw_wp26c_{}_{}", name, std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("t.pcap");
    std::fs::write(&path, pcap(frames)).unwrap();
    let mut base: Vec<String> = Vec::new();
    for p in prefs {
        base.push("-o".into());
        base.push((*p).into());
    }
    let mut args = base.clone();
    for s in ["-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,"] {
        args.push(s.into());
    }
    for f in fields {
        args.push("-e".into());
        args.push((*f).into());
    }
    let out = std::process::Command::new("tshark").arg("-r").arg(&path).args(&args).output().unwrap();
    let rows = String::from_utf8_lossy(&out.stdout).lines().map(|l| l.split('\t').map(norm).collect()).collect();
    let mut args = base;
    for s in ["-Y", "_ws.malformed || _ws.expert.severity >= 0x00600000", "-T", "fields", "-e", "frame.number", "-e", "_ws.expert.message"] {
        args.push(s.into());
    }
    let bad = std::process::Command::new("tshark").arg("-r").arg(&path).args(&args).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (rows, String::from_utf8_lossy(&bad.stdout).to_string())
}

fn lcg(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    *seed >> 33
}

const T: SymbolTime = SymbolTime { frame_id: 0x5a, subframe_id: 7, slot_id: 13, symbol_id: 9 };

fn common(direction: Direction) -> Common {
    Common { direction, filter_index: 0, time: T }
}

fn sec(id: u16, start: u16, n: u8, mask: u16, nsym: u8, who: u16) -> Section {
    Section { section_id: id, rb: false, sym_inc: false, start_prbc: start, num_prbc: n, re_mask: mask, num_symbol: nsym, id: who, freq_offset: 0, extensions: vec![] }
}

fn all_messages() -> Vec<(&'static str, CPlane)> {
    let mut s0 = sec(9, 3, 4, 0xfff, 2, 0);
    s0.extensions = vec![Extension::EaxcMask(0x00f0)];
    let mut s1 = sec(0x123, 10, 20, 0xfff, 4, 0x1234);
    s1.extensions = vec![
        Extension::ModComp { csf: true, scaler: ModScaler::from_value(0.8944).0 },
        Extension::NonContiguous { repetition: false, rbg_size: 3, rbg_mask: 0x35, priority: 2, symbol_mask: 0x0f0f },
    ];
    let mut s1b = sec(0x124, 30, 5, 0xaaa, 1, 7);
    s1b.rb = true;
    s1b.sym_inc = true;
    s1b.extensions = vec![Extension::Dss(1)];
    let mut s3 = sec(0x055, 0, 12, 0xfff, 1, 0x0101);
    s3.freq_offset = -0x1234;
    s3.extensions = vec![Extension::Dss(1)];
    let mut s5 = sec(0x777, 40, 8, 0xfff, 14, 0x2345);
    s5.extensions = vec![Extension::Regularization(0x1234)];
    let ue = |id: u16, n_prb: u8, seed: i32| UeChannelInfo {
        ue_id: id,
        regularization_factor: 0x0102,
        sym_inc: false,
        start_prbc: 4,
        num_prbc: n_prb,
        ci: (0..n_prb).map(|p| (0..4).map(|a| (seed + i32::from(p) * 100 + a * 7, -seed + a * 3)).collect()).collect(),
        extensions: vec![],
    };
    vec![
        ("st0", CPlane::St0(St0 { common: common(Direction::Downlink), time_offset: 0x0102, frame_structure: 0xc1, cp_length: 0x0123, sections: vec![s0] })),
        ("st1", CPlane::St1(St1 { common: common(Direction::Uplink), ud_comp_hdr: CompHdr::new(9, CompMethod::Bfp).to_byte(), sections: vec![s1, s1b] })),
        ("st3", CPlane::St3(St3 { common: Common { direction: Direction::Uplink, filter_index: 1, time: T }, time_offset: 0x0abc, frame_structure: 0xc3, cp_length: 0x00ff, ud_comp_hdr: 0x91, sections: vec![s3] })),
        ("st5", CPlane::St5(St5 { common: common(Direction::Uplink), ud_comp_hdr: 0x00, sections: vec![s5, sec(0x778, 50, 2, 0xfff, 14, 0x0001)] })),
        ("st6", CPlane::St6(St6 { common: common(Direction::Downlink), ci_comp_hdr: CompHdr::new(12, CompMethod::None), ues: vec![ue(0x0042, 3, 100), ue(0x0043, 2, -50)] })),
        ("st7", CPlane::St7(St7 { frame_id: 0x33, subframe_id: 4, slot_id: 1, message: LaaMessage::PdschReq { handle: 0xcafe, offset: 0x2a5, mode: 2, defer_factor: 5, backoff_counter: 0x155, mcot: 9 } })),
        ("st8", CPlane::St8(St8 { direction: Direction::Uplink, scs: 3, time: T, ready: true, acks: vec![0x0102, 0x0304, 0x0506], nacks: vec![0x0a0b] })),
        (
            "st9",
            CPlane::St9(St9 {
                filter_index: 0,
                time: T,
                num_sinr_per_prb: 3,
                sinr_slot_mask_id: 0,
                sections: vec![St9Section { section_id: 0x0f, rb: false, sym_inc: false, start_prbu: 6, prbs: vec![vec![120, -30, 55, 7], vec![-4000, 3, 2000, -1]] }],
            }),
        ),
    ]
}

#[test]
fn every_section_type_roundtrips() {
    let ctx = Ctx::default();
    for (name, m) in all_messages() {
        let pdu = encode_cplane(0x0003, 17, &m, &ctx).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let (eaxc, seq, back) = decode_cplane(&pdu, &ctx).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!((eaxc, seq), (3, 17), "{name}");
        // ST9 SINR values are BFP-quantised; compare structure only there
        match (&m, &back) {
            (CPlane::St9(a), CPlane::St9(b)) => {
                assert_eq!(a.sections[0].prbs.len(), b.sections[0].prbs.len());
                for (pa, pb) in a.sections[0].prbs.iter().zip(&b.sections[0].prbs) {
                    let step = 1 << ((pa.iter().map(|v| v.abs()).max().unwrap() as f64).log2().floor() as i32 + 2 - 14).max(0);
                    for (x, y) in pa.iter().zip(pb) {
                        assert!((x - y).abs() <= step, "{x} {y}");
                    }
                }
            }
            _ => assert_eq!(m, back, "{name}"),
        }
    }
    // 4-byte alignment of every message but ST6/ST9 (7.3.1)
    for (name, m) in all_messages() {
        let app = encode_application(&m, &ctx).unwrap();
        if !matches!(m, CPlane::St6(_) | CPlane::St9(_)) {
            assert_eq!(app.len() % 4, 0, "{name}");
        }
    }
    // ST6 with 4-byte alignment configured by the O-RU
    let st6 = all_messages().into_iter().find(|m| m.0 == "st6").unwrap().1;
    let ctx4 = Ctx { st6_align4: true, ..ctx };
    let pdu = encode_cplane(1, 0, &st6, &ctx4).unwrap();
    assert_eq!(decode_cplane(&pdu, &ctx4).unwrap().2, st6);
}

#[test]
fn extension_codecs() {
    let ctx = Ctx::default();
    // SE 5 with 1, 2, 3 and 4 sets (3 vs 4 disambiguation by an all-zero last set, 7.7.5.1)
    for n in 1..=4usize {
        let sets: Vec<(u16, bool, u16)> = (0..n).map(|k| (0x0f0 >> k | 1, k % 2 == 0, 0x1000 + k as u16 * 77)).collect();
        let mut s = sec(1, 0, 1, 0xfff, 1, 0);
        s.extensions = vec![Extension::ModCompAdditional { sets: sets.clone() }, Extension::Dss(0)];
        let m = CPlane::St1(St1 { common: common(Direction::Downlink), ud_comp_hdr: 0, sections: vec![s.clone()] });
        let pdu = encode_cplane(0, 0, &m, &ctx).unwrap();
        let (_, _, back) = decode_cplane(&pdu, &ctx).unwrap();
        assert_eq!(back, m, "SE5 with {n} sets");
    }
    // SE 1 beamforming weights, 4 antennas, BFP 9 bit: weights recovered within the BFP step
    let w: Vec<(i32, i32)> = (0..8).map(|k| (3000 - k * 777, -2000 + k * 500)).collect();
    for hdr in [CompHdr::new(16, CompMethod::None), CompHdr::new(9, CompMethod::Bfp), CompHdr::new(8, CompMethod::MuLaw)] {
        let e = Extension::bfw(hdr, &w).unwrap();
        let mut s = sec(2, 0, 1, 0xfff, 1, 5);
        s.extensions = vec![e.clone()];
        let m = CPlane::St1(St1 { common: common(Direction::Downlink), ud_comp_hdr: 0, sections: vec![s] });
        let pdu = encode_cplane(0, 0, &m, &ctx).unwrap();
        let (_, _, CPlane::St1(back)) = decode_cplane(&pdu, &ctx).unwrap() else { panic!() };
        let got = back.sections[0].extensions[0].bfw_weights(w.len()).unwrap();
        let evm = evm_rms(&w.iter().map(|&(a, b)| (f64::from(a), f64::from(b))).collect::<Vec<_>>(), &got.iter().map(|&(a, b)| (f64::from(a), f64::from(b))).collect::<Vec<_>>());
        assert!(evm < 0.02, "{hdr:?} {evm}");
        if hdr.method == CompMethod::None {
            assert_eq!(got, w);
        }
    }
    // 16-bit extLen types (SE 11/19/20) and unknown reserved types survive as Raw
    let mut s = sec(3, 0, 1, 0xfff, 1, 1);
    s.extensions = vec![Extension::Raw { ext_type: 11, body: vec![1, 2, 3, 4, 5] }, Extension::Raw { ext_type: 100, body: vec![9; 6] }];
    let m = CPlane::St1(St1 { common: common(Direction::Downlink), ud_comp_hdr: 0, sections: vec![s] });
    let pdu = encode_cplane(0, 0, &m, &ctx).unwrap();
    let (_, _, CPlane::St1(back)) = decode_cplane(&pdu, &ctx).unwrap() else { panic!() };
    let Extension::Raw { ext_type: 11, body } = &back.sections[0].extensions[0] else { panic!() };
    assert_eq!(&body[..5], &[1, 2, 3, 4, 5]);
    assert_eq!(body.len() % 4, 1); // 3-byte header + body pads to a word: 3 + 5 -> 8 bytes
    assert!(matches!(back.sections[0].extensions[1], Extension::Raw { ext_type: 100, .. }));
    // SE 7 mask semantics (7.7.7.2)
    assert!(eaxc_mask_matches(0x00f0, 0x1234, 0x0034 | 0xff00 & 0x1200));
    assert!(!eaxc_mask_matches(0x00f0, 0x1234, 0x1224));
    assert!(eaxc_mask_matches(0x0000, 0x1234, 0xffff), "all-zero mask applies to every eAxC");
    // frame number from GPS time (11.7.2): alpha=0 beta=0 -> floor(t/0.01) mod 1024
    assert_eq!(frame_number_from_gps(10.004, 0, 0), 1000);
    assert_eq!(frame_number_from_gps(10.004, 0, 5), 995); // beta = 5 * 10 ms
    assert_eq!(frame_number_from_gps(10.004, 12_288_000, 0), 999); // alpha = 12 288 000 / 1.2288 ns = 10 ms
    assert_eq!(frame_number_from_gps(11.004, 0, 0), 1100 % 1024);
}

#[test]
fn malformed_and_fuzz_never_panic() {
    let ctx = Ctx::default();
    let mut seed = 0x1234_5678_9abc_def0;
    for (name, m) in all_messages() {
        let pdu = encode_cplane(5, 1, &m, &ctx).unwrap();
        // every truncation fails cleanly or decodes a prefix-valid message
        for n in 0..pdu.len() {
            let _ = decode_cplane(&pdu[..n], &ctx);
        }
        for _ in 0..3000 {
            let mut b = pdu.clone();
            for _ in 0..(1 + lcg(&mut seed) % 5) {
                let k = (lcg(&mut seed) as usize) % b.len();
                b[k] = lcg(&mut seed) as u8;
            }
            let _ = decode_cplane(&b, &ctx);
            let _ = decode_cplane(&b, &Ctx { st6_antennas: 3, st6_align4: true, ..ctx });
        }
        let _ = name;
    }
    for _ in 0..20000 {
        let n = (lcg(&mut seed) % 120) as usize;
        let mut b: Vec<u8> = (0..n).map(|_| lcg(&mut seed) as u8).collect();
        if b.len() > 14 {
            b[0] = 0x10;
            b[1] = 2;
            b[2] = 0;
            b[3] = (b.len() - 4) as u8;
            b[8] = 0x10 | (b[8] & 0x8f);
            b[13] = (lcg(&mut seed) % 10) as u8;
        }
        let _ = decode_cplane(&b, &ctx);
    }
    // targeted rejects
    assert!(matches!(decode_application(&[0x10, 0, 0, 0, 0, 2, 0, 0], &ctx), Err(CPlaneError::UnsupportedSectionType(2))));
    assert!(matches!(decode_application(&[0x20, 0, 0, 0, 0, 1, 0, 0], &ctx), Err(CPlaneError::BadVersion)));
    // extLen = 0 is reserved
    let mut s = sec(1, 0, 1, 0xfff, 1, 0);
    s.extensions = vec![Extension::EaxcMask(1)];
    let m = CPlane::St1(St1 { common: common(Direction::Downlink), ud_comp_hdr: 0, sections: vec![s] });
    let mut app = encode_application(&m, &ctx).unwrap();
    app[8 + 8 + 1] = 0;
    assert!(matches!(decode_application(&app, &ctx), Err(CPlaneError::BadField(_))));
    // encoder range checks
    let mut bad = sec(0x1000, 0, 1, 0xfff, 1, 0);
    assert!(encode_application(&CPlane::St1(St1 { common: common(Direction::Downlink), ud_comp_hdr: 0, sections: vec![bad.clone()] }), &ctx).is_err());
    bad.section_id = 1;
    bad.id = 0x8000;
    assert!(encode_application(&CPlane::St1(St1 { common: common(Direction::Downlink), ud_comp_hdr: 0, sections: vec![bad] }), &ctx).is_err());
}

/// Expert messages that are intended content of a stand-alone capture (an ACK/NACK without its request frame).
const ACK_NACK_NOTES: [&str; 2] = ["but no request found", "Received Nack"];

fn check(name: &str, m: &CPlane, ctx: &Ctx, fields: &[&str], prefs: &[&str], expect: &[(&str, &str)]) -> Vec<String> {
    check_allow(name, m, ctx, fields, prefs, expect, &[])
}

fn check_allow(name: &str, m: &CPlane, ctx: &Ctx, fields: &[&str], prefs: &[&str], expect: &[(&str, &str)], allow: &[&str]) -> Vec<String> {
    let pdu = encode_cplane(0x0003, 17, m, ctx).unwrap();
    let mut f = vec!["eth.type", "ecpri.type", "oran_fh_cus.sectionType"];
    f.extend_from_slice(fields);
    let (rows, bad) = tshark(name, &[eth(&pdu)], &f, prefs);
    assert_eq!(rows.len(), 1, "{name}: no frame decoded");
    let row = &rows[0];
    assert_eq!(row[0], "44798", "{name}: EtherType 0xaefe");
    assert_eq!(row[1], "2", "{name} eCPRI type");
    for (k, field) in fields.iter().enumerate() {
        if let Some((_, want)) = expect.iter().find(|e| e.0 == *field) {
            assert_eq!(&row[k + 3], want, "{name}: {field}; row {row:?}");
        }
    }
    let bad: String = bad.lines().filter(|l| !allow.iter().any(|a| l.contains(a)) || l.contains("alformed")).collect::<Vec<_>>().join("\n");
    if std::env::var("SW_WP26_DEBUG").is_ok() {
        eprintln!("{name}: {row:?}");
    }
    assert!(bad.trim().is_empty(), "{name}: tshark flagged: {bad}\nrow {row:?}");
    row.clone()
}

#[test]
fn tshark_decodes_each_section_type() {
    if !have_tshark() {
        eprintln!("SKIP: tshark not installed");
        return;
    }
    let ctx = Ctx::default();
    let msgs = all_messages();
    let get = |n: &str| msgs.iter().find(|m| m.0 == n).unwrap().1.clone();
    let common_fields = ["oran_fh_cus.data_direction", "oran_fh_cus.payloadVersion", "oran_fh_cus.frameId", "oran_fh_cus.subframe_id", "oran_fh_cus.slotId", "oran_fh_cus.startSymbolId", "oran_fh_cus.numberOfSections"];
    let sec_fields = ["oran_fh_cus.sectionId", "oran_fh_cus.startPrbc", "oran_fh_cus.numPrbc", "oran_fh_cus.reMask", "oran_fh_cus.numSymbol", "oran_fh_cus.rb", "oran_fh_cus.symInc"];
    let mut f: Vec<&str> = common_fields.to_vec();
    f.extend_from_slice(&sec_fields);

    // Section Type 0 (idle/guard) + SE 7 (eAxC mask): direction DL=1, frame 0x5a=90, subframe 7, slot 13, symbol 9
    let mut fl = f.clone();
    fl.extend_from_slice(&["oran_fh_cus.timeOffset", "oran_fh_cus.cpLength", "oran_fh_cus.eaxcmask"]);
    check("st0", &get("st0"), &ctx, &fl, &[], &[
        ("oran_fh_cus.sectionType", "0"), ("oran_fh_cus.data_direction", "1"), ("oran_fh_cus.payloadVersion", "1"), ("oran_fh_cus.frameId", "90"), ("oran_fh_cus.subframe_id", "7"),
        ("oran_fh_cus.slotId", "13"), ("oran_fh_cus.startSymbolId", "9"), ("oran_fh_cus.numberOfSections", "1"), ("oran_fh_cus.sectionId", "9"), ("oran_fh_cus.startPrbc", "3"),
        ("oran_fh_cus.numPrbc", "4"), ("oran_fh_cus.numSymbol", "2"), ("oran_fh_cus.eaxcmask", "240"), ("oran_fh_cus.timeOffset", "258"), ("oran_fh_cus.cpLength", "291"),
    ]);

    // Section Type 1 + SE 4 (modulation compression scaler) + SE 6 (non-contiguous) + SE 9 (DSS), two sections
    let mut fl = f.clone();
    fl.extend_from_slice(&["oran_fh_cus.beamId", "oran_fh_cus.extType", "oran_fh_cus.csf", "oran_fh_cus.repetition", "oran_fh_cus.rbgSize", "oran_fh_cus.rbgMask", "oran_fh_cus.priority", "oran_fh_cus.symbolMask", "oran_fh_cus.technology", "oran_fh_cus.udCompHdr"]);
    check("st1", &get("st1"), &ctx, &fl, &[], &[
        ("oran_fh_cus.sectionType", "1"), ("oran_fh_cus.data_direction", "0"), ("oran_fh_cus.numberOfSections", "2"), ("oran_fh_cus.sectionId", "291,292"), ("oran_fh_cus.startPrbc", "10,30"),
        ("oran_fh_cus.numPrbc", "20,5"), ("oran_fh_cus.numSymbol", "4,1"), ("oran_fh_cus.beamId", "4660,7"), ("oran_fh_cus.extType", "4,6,9"),
        ("oran_fh_cus.rbgSize", "3"), ("oran_fh_cus.rbgMask", "53"), ("oran_fh_cus.priority", "2"), ("oran_fh_cus.symbolMask", "3855"), ("oran_fh_cus.technology", "1"), ("oran_fh_cus.repetition", "False"),
    ]);

    // Section Type 3 + SE 9 (DSS). Note: Wireshark 4.6.9 rejects SE 7 in ST3 although TS 103 859 7.7.7.1 lists ST 0, 1 and 3 (PROGRESS.md Q).
    //, freqOffset -0x1234 half subcarriers (dissector prints the raw 24-bit two's complement)
    let mut fl = f.clone();
    fl.extend_from_slice(&["oran_fh_cus.beamId", "oran_fh_cus.freqOffset", "oran_fh_cus.technology", "oran_fh_cus.timeOffset", "oran_fh_cus.cpLength", "oran_fh_cus.filterIndex"]);
    check("st3", &get("st3"), &ctx, &fl, &[], &[
        ("oran_fh_cus.sectionType", "3"), ("oran_fh_cus.sectionId", "85"), ("oran_fh_cus.beamId", "257"), ("oran_fh_cus.freqOffset", "16772556"), ("oran_fh_cus.technology", "1"),
        ("oran_fh_cus.timeOffset", "2748"), ("oran_fh_cus.cpLength", "255"), ("oran_fh_cus.filterIndex", "1"),
    ]);

    // Section Type 5 (UE scheduling) + SE 8 regularization factor
    let mut fl = f.clone();
    fl.extend_from_slice(&["oran_fh_cus.ueId", "oran_fh_cus.regularizationFactor", "oran_fh_cus.extType"]);
    check("st5", &get("st5"), &ctx, &fl, &[], &[
        ("oran_fh_cus.sectionType", "5"), ("oran_fh_cus.numberOfSections", "2"), ("oran_fh_cus.sectionId", "1911,1912"), ("oran_fh_cus.ueId", "9029,1"),
        ("oran_fh_cus.regularizationFactor", "4660"), ("oran_fh_cus.extType", "8"), ("oran_fh_cus.numSymbol", "14,14"),
    ]);

    // Section Type 6 (channel information), 4 antennas, 8-bit uncompressed
    let mut fl = common_fields.to_vec();
    fl.extend_from_slice(&["oran_fh_cus.numberOfUEs", "oran_fh_cus.ciCompHdr", "oran_fh_cus.ueId", "oran_fh_cus.regularizationFactor", "oran_fh_cus.startPrbc", "oran_fh_cus.numPrbc", "oran_fh_cus.ciISample", "oran_fh_cus.ciQSample"]);
    let row = check("st6", &get("st6"), &ctx, &fl, &["oran_fh_cus.oran.num_bf_antennas:4"], &[
        ("oran_fh_cus.sectionType", "6"), ("oran_fh_cus.numberOfUEs", "2"), ("oran_fh_cus.ueId", "66,67"), ("oran_fh_cus.regularizationFactor", "258,258"), ("oran_fh_cus.startPrbc", "4,4"), ("oran_fh_cus.numPrbc", "3,2"),
    ]);
    // ciISample of UE 0x42 (3 PRBs x 4 antennas): input 100 + 100*prb + 7*ant, shown by the dissector as raw / 2^15;
    // ciQSample: the dissector does not sign-extend the 12-bit value (-100 + 3*ant shows as 4096 - 100 + 3*ant).
    let i_vals: Vec<f64> = row[row.len() - 2].split(',').map(|v| v.parse().unwrap()).collect();
    let q_vals: Vec<f64> = row[row.len() - 1].split(',').map(|v| v.parse().unwrap()).collect();
    assert_eq!(i_vals.len(), 20);
    for (k, want) in [100, 107, 114, 121, 200, 207, 214, 221, 300, 307, 314, 321].iter().enumerate() {
        assert!((i_vals[k] * 32768.0 - f64::from(*want)).abs() < 0.05, "ciISample[{k}] = {} want {want}", i_vals[k] * 32768.0);
    }
    for (k, want) in [-100, -97, -94, -91].iter().enumerate() {
        assert!((q_vals[k] * 32768.0 - f64::from(want + 4096)).abs() < 0.5, "ciQSample[{k}] = {}", q_vals[k] * 32768.0);
    }

    // Section Type 7 (LAA LBT_PDSCH_REQ)
    let fl = ["oran_fh_cus.laaMsgType", "oran_fh_cus.laaMsgLen", "oran_fh_cus.lbtHandle", "oran_fh_cus.lbtOffset", "oran_fh_cus.lbtMode", "oran_fh_cus.lbtDeferFactor", "oran_fh_cus.lbtBackoffCounter", "oran_fh_cus.MCOT"];
    check("st7", &get("st7"), &ctx, &fl, &[], &[
        ("oran_fh_cus.sectionType", "7"), ("oran_fh_cus.laaMsgType", "0"), ("oran_fh_cus.laaMsgLen", "2"), ("oran_fh_cus.lbtHandle", "51966"), ("oran_fh_cus.lbtOffset", "677"),
        ("oran_fh_cus.lbtMode", "2"), ("oran_fh_cus.lbtDeferFactor", "5"), ("oran_fh_cus.lbtBackoffCounter", "341"), ("oran_fh_cus.MCOT", "9"),
    ]);
    for (k, laa) in [
        LaaMessage::DrsReq { handle: 0x1111, offset: 0x155, mode: 1 },
        LaaMessage::PdschRsp { handle: 0x2222, result: 2, initial_partial_sf: true, sf_status: false, sfn_sf: 0xabc },
        LaaMessage::DrsRsp { handle: 0x3333, result: true },
        LaaMessage::BufferError { handle: 0x4444, error: true },
        LaaMessage::CwConfigReq { handle: 0x5555, harq_h: 3, tb_t: 4, mode: 2, traffic_class: 5 },
        LaaMessage::CwConfigRsp { handle: 0x6666, result: true },
    ]
    .into_iter()
    .enumerate()
    {
        let m = CPlane::St7(St7 { frame_id: 1, subframe_id: 2, slot_id: 3, message: laa });
        let t = (k + 1).to_string();
        check(&format!("st7_{k}"), &m, &ctx, &fl, &[], &[("oran_fh_cus.sectionType", "7"), ("oran_fh_cus.laaMsgType", &t)]);
    }

    // Section Type 8 (ACK/NACK)
    let fl = ["oran_fh_cus.data_direction", "oran_fh_cus.frameId", "oran_fh_cus.subframe_id", "oran_fh_cus.slotId", "oran_fh_cus.ready", "oran_fh_cus.numberOfAcks", "oran_fh_cus.numberOfNacks", "oran_fh_cus.ackId", "oran_fh_cus.nackId"];
    check_allow("st8", &get("st8"), &ctx, &fl, &[], &[
        ("oran_fh_cus.sectionType", "8"), ("oran_fh_cus.data_direction", "0"), ("oran_fh_cus.frameId", "90"), ("oran_fh_cus.numberOfAcks", "3"), ("oran_fh_cus.numberOfNacks", "1"),
        ("oran_fh_cus.ackId", "258,772,1286"), ("oran_fh_cus.nackId", "2571"), ("oran_fh_cus.ready", "True"),
    ], &ACK_NACK_NOTES);

    // Section Type 9 (SINR report), 4 values per PRB, 14-bit BFP
    let fl = ["oran_fh_cus.numSinrPerPrb", "oran_fh_cus.sectionId", "oran_fh_cus.startPrbu", "oran_fh_cus.numPrbu", "oran_fh_cus.sinrValue"];
    let row = check("st9", &get("st9"), &ctx, &fl, &["oran_fh_cus.oran.iq_bitwidth_sinr:14"], &[
        ("oran_fh_cus.sectionType", "9"), ("oran_fh_cus.numSinrPerPrb", "3"), ("oran_fh_cus.sectionId", "15"), ("oran_fh_cus.startPrbu", "6"), ("oran_fh_cus.numPrbu", "2"),
    ]);
    // sinrValue = mantissa * 2^-28 in the dissector's normalisation (BFP exponent 0 here)
    let v: Vec<f64> = row[row.len() - 1].split(',').map(|x| x.parse::<f64>().unwrap() * f64::powi(2.0, 28)).collect();
    let want = [120.0, -30.0, 55.0, 7.0, -4000.0, 3.0, 2000.0, -1.0];
    assert_eq!(v.len(), want.len());
    for (a, b) in v.iter().zip(want) {
        assert!((a - b).abs() < 0.05, "sinrValue {a} vs {b}");
    }
}

#[test]
fn tshark_decodes_se1_beamforming_weights_and_se5_modulation_compression() {
    if !have_tshark() {
        eprintln!("SKIP: tshark not installed");
        return;
    }
    let ctx = Ctx::default();
    // SE 1: 4 weights (num_bf_antennas pref = 4), uncompressed 16-bit and BFP 9-bit
    for (hdr, comp_meth) in [(CompHdr::new(16, CompMethod::None), "0"), (CompHdr::new(9, CompMethod::Bfp), "1")] {
        let weights = [(1000, -2000), (3000, 4000), (-5000, 600), (7, 8)];
        let mut s = sec(0x10, 0, 4, 0xfff, 1, 0x0042);
        s.extensions = vec![Extension::bfw(hdr, &weights).unwrap()];
        let m = CPlane::St1(St1 { common: common(Direction::Downlink), ud_comp_hdr: 0, sections: vec![s] });
        let fields = ["oran_fh_cus.extType", "oran_fh_cus.bfwCompHdr_compMeth", "oran_fh_cus.bfwCompHdr_iqWidth", "oran_fh_cus.bfwI", "oran_fh_cus.bfwQ"];
        let row = check(&format!("se1_{comp_meth}"), &m, &ctx, &fields, &["oran_fh_cus.oran.num_bf_antennas:4"], &[("oran_fh_cus.extType", "1"), ("oran_fh_cus.bfwCompHdr_compMeth", comp_meth)]);
        let i: Vec<f64> = row[row.len() - 2].split(',').map(|v| v.parse().unwrap()).collect();
        // the dissector derives the weight count from extLen, so zero padding bits can show up as extra trailing zeros
        assert!(i.len() >= 4 && i[4..].iter().all(|v| *v == 0.0), "{row:?}");
        // proportional to our own decompression of the weights (dissector normalisation differs per method)
        let ours = m_weights(&m);
        let c = i[1] / f64::from(ours[1].0);
        for k in 0..4 {
            assert!((i[k] - c * f64::from(ours[k].0)).abs() <= c.abs() * 1.0 + 1e-9, "bfwI[{k}] {} vs {}", i[k], c * f64::from(ours[k].0));
        }
    }
    // SE 5 with 1, 2 and 3 sets of (mcScaleReMask, csf, mcScaleOffset)
    for n in 1..=3usize {
        let sets: Vec<(u16, bool, u16)> = (0..n).map(|k| (0x00f << (4 * k), k % 2 == 0, 0x1000 + 0x111 * k as u16)).collect();
        let mut s = sec(1, 0, 1, 0xfff, 1, 0);
        s.extensions = vec![Extension::ModCompAdditional { sets: sets.clone() }];
        let m = CPlane::St1(St1 { common: common(Direction::Downlink), ud_comp_hdr: 0, sections: vec![s] });
        let fields = ["oran_fh_cus.extType", "oran_fh_cus.extLen", "oran_fh_cus.mcscaleremask", "oran_fh_cus.csf", "oran_fh_cus.mcscaleoffset"];
        // (the dissector's mcscaleremask is a bit-group boolean, so only csf and offset values are compared)
        let want_csf: Vec<String> = sets.iter().map(|s| if s.1 { "True" } else { "False" }.to_string()).collect();
        let want_off: Vec<String> = sets.iter().map(|s| s.2.to_string()).collect();
        let row = check(&format!("se5_{n}"), &m, &ctx, &fields, &[], &[("oran_fh_cus.extType", "5"), ("oran_fh_cus.csf", &want_csf.join(",")), ("oran_fh_cus.mcscaleoffset", &want_off.join(","))]);
        let _ = row;
    }
}

fn m_weights(m: &CPlane) -> Vec<(i32, i32)> {
    let CPlane::St1(s) = m else { panic!() };
    s.sections[0].extensions[0].bfw_weights(4).unwrap()
}
