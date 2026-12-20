//! WP-26: IQ compression (ETSI TS 103 859 Annex A) vectors, EVM bounds and fuzz.
use sw_nr::oran_compress::*;
use sw_nr::oran_fronthaul::{Direction, SymbolTime};

fn lcg(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    *seed >> 33
}

fn prb(seed: &mut u64, amp: i32) -> Vec<(i32, i32)> {
    (0..12)
        .map(|_| {
            let a = (lcg(seed) % (2 * amp as u64 + 1)) as i32 - amp;
            let b = (lcg(seed) % (2 * amp as u64 + 1)) as i32 - amp;
            (a, b)
        })
        .collect()
}

fn evm_i(r: &[(i32, i32)], t: &[(i32, i32)]) -> f64 {
    let f = |v: &[(i32, i32)]| v.iter().map(|&(a, b)| (f64::from(a), f64::from(b))).collect::<Vec<_>>();
    evm_rms(&f(r), &f(t))
}

#[test]
fn comp_hdr_roundtrip_and_width16() {
    let h = CompHdr::new(16, CompMethod::None);
    assert_eq!(h.to_byte(), 0x00);
    assert_eq!(CompHdr::from_byte(0x00).unwrap(), h);
    let h = CompHdr::new(9, CompMethod::Bfp);
    assert_eq!(h.to_byte(), 0x91);
    assert_eq!(CompHdr::from_byte(0x91).unwrap(), h);
    assert_eq!(CompHdr::from_byte(0x0f), Err(CompError::ReservedMethod(15)));
    assert!(CompHdr::new(0, CompMethod::Bfp).to_byte_checked().is_err());
}

#[test]
fn bfp_spec_algorithm_vectors() {
    // maxValue 1000 -> msb exponent: rawExp = floor(log2(1000))+1 = 10; width 9 -> exp = 10-9+1 = 2
    let mut v = vec![(0, 0); 12];
    v[0] = (1000, -3);
    v[1] = (-1001, 7);
    let (e, c) = bfp_compress(&v, 9);
    assert_eq!(e, 2);
    assert_eq!(c[0].0, 250);
    assert_eq!(c[1].0, -250); // (-1001+2)>>2 = -250
    // negative extreme: -32768 -> maxValue = 32767 -> rawExp 15 -> width 14 gives exp 2
    let (e, c) = bfp_compress(&[(-32768, 0)], 14);
    assert_eq!(e, 2);
    assert_eq!(c[0].0, -8192);
    // all zero
    let (e, c) = bfp_compress(&[(0, 0); 12], 9);
    assert_eq!((e, c[0]), (0, (0, 0)));
    // 16-bit mantissa is lossless for 16-bit input
    let mut s = 7;
    let p = prb(&mut s, 32000);
    let (e, c) = bfp_compress(&p, 16);
    assert_eq!(e, 0);
    assert_eq!(bfp_decompress(&c, e), p);
}

#[test]
fn bfp_error_vector_magnitude_bounds() {
    // Quantisation step 2^exp: per component error variance <= step^2/12 (uniform rounding),
    // so EVM^2 <= (step^2/6) / mean|x|^2. Check the 9- and 14-bit mantissas used by O-RAN O-RUs.
    for &(w, amp) in &[(9u8, 30000), (14, 30000), (9, 3000), (14, 300), (8, 20000)] {
        let mut seed = u64::from(w) * 1000 + amp as u64;
        let mut worst: f64 = 0.0;
        for _ in 0..500 {
            let p = prb(&mut seed, amp);
            let (e, c) = bfp_compress(&p, w);
            let d = bfp_decompress(&c, e);
            let evm = evm_i(&p, &d);
            let step = f64::powi(2.0, i32::from(e));
            let pw: f64 = p.iter().map(|&(a, b)| f64::from(a).powi(2) + f64::from(b).powi(2)).sum::<f64>() / 12.0;
            // worst-case per-sample error step/2 on I and Q => mean err^2 <= step^2/2
            let bound = (step * step / 2.0 / pw).sqrt();
            assert!(evm <= bound + 1e-12, "w={w} amp={amp} evm={evm} bound={bound}");
            worst = worst.max(evm);
        }
        // statistical sanity: uniform random PRB at full scale gives EVM ~ 2^-(w-1)-ish
        if amp >= 20000 {
            assert!(worst < 4.0 * f64::powi(2.0, -(i32::from(w) - 2)), "w={w} worst evm {worst}");
        }
    }
}

#[test]
fn block_scaling_algorithm() {
    let mut s = 99;
    let p = prb(&mut s, 30000);
    let (sc, codes) = block_scaling_compress(&p, 8).unwrap();
    assert!(sc >= 1);
    // spec: sblockScaler = ceil(maxValue/2^8)
    let mx = p.iter().flat_map(|&(a, b)| [a, b]).max().unwrap().max(p.iter().flat_map(|&(a, b)| [a, b]).min().unwrap().abs() - 1);
    assert_eq!(u32::from(sc), ((mx + 255) / 256) as u32);
    let d = block_scaling_decompress(&codes, sc, 8);
    let e = evm_i(&p, &d);
    assert!(e < 0.02, "evm {e}");
    let (sc12, codes12) = block_scaling_compress(&p, 12).unwrap();
    let e12 = evm_i(&p, &block_scaling_decompress(&codes12, sc12, 12));
    assert!(e12 < e / 4.0 && e12 < 0.002, "{e12} {e}");
    // 17-bit input is rejected
    assert_eq!(block_scaling_compress(&[(40000, 0)], 8), Err(CompError::InputOutOfRange));
}

#[test]
fn mulaw_algorithm_vectors() {
    assert_eq!(mulaw_comp_shift(1 << 14), 0);
    assert_eq!(mulaw_comp_shift((1 << 14) - 1), 1);
    assert_eq!(mulaw_comp_shift(1 << 8), 6);
    assert_eq!(mulaw_comp_shift((1 << 8) - 1), 7);
    assert_eq!(mulaw_comp_shift(0), 7);
    // known sample: cbw 8, value 20000 (>=2^14): shift 0; a=20000>2^14 -> (20000>>(15-8+2)) + 2^6 = 39+64 = 103
    let (sh, c) = mulaw_compress(&[(20000, -20000)], 8).unwrap();
    assert_eq!(sh, 0);
    assert_eq!(c[0], (103, -103));
    // decompress: 103 > 2^6+2^5=96 -> (103<<(15-8+2)) - 2^15 = 52736-32768 = 19968
    assert_eq!(mulaw_decompress(&c, 8, 0)[0], (19968, -19968));
    // compander is monotonic and decompress(compress(x)) error is bounded for 8-bit
    let mut seed = 5;
    let mut worst: f64 = 0.0;
    for _ in 0..500 {
        let p = prb(&mut seed, 30000);
        let (sh, c) = mulaw_compress(&p, 8).unwrap();
        let d = mulaw_decompress(&c, 8, sh);
        worst = worst.max(evm_i(&p, &d));
    }
    assert!(worst < 0.03, "mulaw8 worst evm {worst}");
    let mut worst9: f64 = 0.0;
    for _ in 0..500 {
        let p = prb(&mut seed, 30000);
        let (sh, c) = mulaw_compress(&p, 9).unwrap();
        worst9 = worst9.max(evm_i(&p, &mulaw_decompress(&c, 9, sh)));
    }
    assert!(worst9 < worst, "9-bit mu-law must beat 8-bit: {worst9} vs {worst}");
}

#[test]
fn mod_scaler_float_format() {
    // 0x7ff mantissa, exponent 0 -> 2047/2048
    assert_eq!(ModScaler(0x07ff).value(), 2047.0 / 2048.0);
    // exponent 1, mantissa 0.5 -> 0.25
    assert_eq!(ModScaler((1 << 11) | 0x400).value(), 0.25);
    let s = ModScaler::from_value(2.0 / 5.0f64.sqrt());
    assert!((s.value() - 2.0 / 5.0f64.sqrt()).abs() < 1.0 / 2048.0);
    assert_eq!(ModScaler::from_value(1.0).value(), 2047.0 / 2048.0);
    assert_eq!(ModScaler::from_value(0.0), ModScaler(0));
}

fn qam_points(bits: u32) -> Vec<f64> {
    // unit-average-power square QAM levels per axis (38.211 5.1): +-1, +-3, ... / sqrt(2*(M-1)/3 ...)
    let m = 1u32 << (bits / 2);
    let norm = ((2.0 / 3.0) * f64::from((1u32 << bits) - 1)).sqrt();
    (0..m).map(|k| (f64::from(2 * k as i32 - (m as i32 - 1))) / norm).collect()
}

#[test]
fn modulation_compression_is_lossless_up_to_scaler_precision() {
    // QPSK w=1, 16QAM w=2, 64QAM w=3, 256QAM w=4, 1024QAM w=5 (Table 7.7.4.2-1); csf = 1
    for (bits, w) in [(2u32, 1u8), (4, 2), (6, 3), (8, 4), (10, 5)] {
        // -6 dB back-off so that |iqSampleScaled| <= 1 (0 dBFS) also for 64QAM and above
        let lv: Vec<f64> = qam_points(bits).into_iter().map(|x| x * 0.5).collect();
        // Fx = x / (scaler*sqrt2): the outermost level maps to Fx = (m-1)/m (after unshift, 2^-w step)
        let m = lv.len() as f64;
        let amax = *lv.last().unwrap();
        let k = amax / ((m - 1.0) / m);
        let scaler = ModScaler::from_value(k / core::f64::consts::SQRT_2);
        let set = ModCompSet { re_mask: 0xfff, csf: true, scaler };
        let mut seed = u64::from(w);
        let pts: Vec<(f64, f64)> = (0..120).map(|_| (lv[(lcg(&mut seed) % lv.len() as u64) as usize], lv[(lcg(&mut seed) % lv.len() as u64) as usize])).collect();
        let mut out = Vec::new();
        for prb in pts.chunks(12) {
            let codes = mod_compress_prb(prb, w, &[set]);
            // codes fit the width
            assert!(codes.iter().all(|&(i, q)| (-(1 << (w - 1))..(1 << (w - 1))).contains(&i) && (-(1 << (w - 1))..(1 << (w - 1))).contains(&q)));
            out.extend(mod_decompress_prb(&codes, w, &[set]));
        }
        let evm = evm_rms(&pts, &out);
        assert!(evm < 1.5e-3, "bits={bits} evm={evm}"); // only the 11-bit mantissa of the scaler remains
        assert!(out.iter().all(|&(i, q)| i.abs() <= 1.0 + 1e-9 && q.abs() <= 1.0 + 1e-9), "|iqSampleScaled| <= 1: bits={bits} max={:?}", out.iter().fold(0.0f64, |a, p| a.max(p.0.abs())));
    }
}

#[test]
fn mixed_mcs_two_sets_use_re_mask_and_csf() {
    // 64QAM data REs (csf=1) and QPSK reference REs (csf=0) in one PRB, w=3
    let lv64 = qam_points(6);
    let q = 1.0 / 2.0f64.sqrt();
    let data_mask = 0b1111_0111_1110u16;
    let ref_mask = 0xfff & !data_mask;
    let k64 = lv64.last().unwrap() / (7.0 / 8.0);
    let s64 = ModCompSet { re_mask: data_mask, csf: true, scaler: ModScaler::from_value(k64 / core::f64::consts::SQRT_2) };
    // QPSK at w=3 unshifted: q = Fx*scaler*sqrt2 with Fx = +-1/2... code +-2 -> Fx=+-1/4 -> exactly representable if scaler*sqrt2*(1/4) = 1/sqrt2
    let sq = ModCompSet { re_mask: ref_mask, csf: false, scaler: ModScaler::from_value(1.0) };
    let mut pts = vec![(0.0, 0.0); 12];
    for (re, p) in pts.iter_mut().enumerate() {
        *p = if data_mask & (0x800 >> re) != 0 { (lv64[re % 8], lv64[(re * 3) % 8]) } else { (q, -q) };
    }
    let codes = mod_compress_prb(&pts, 3, &[s64, sq]);
    let back = mod_decompress_prb(&codes, 3, &[s64, sq]);
    assert!(evm_rms(&pts, &back) < 2e-3, "{}", evm_rms(&pts, &back));
}

#[test]
fn uplane_roundtrip_every_method() {
    let mut seed = 3;
    let samples: Vec<(i32, i32)> = (0..4).flat_map(|_| prb(&mut seed, 20000)).collect();
    for (hdr, tol) in [
        (CompHdr::new(16, CompMethod::None), 0.0),
        (CompHdr::new(9, CompMethod::Bfp), 0.01),
        (CompHdr::new(14, CompMethod::Bfp), 0.0005),
        (CompHdr::new(8, CompMethod::BlockScaling), 0.02),
        (CompHdr::new(8, CompMethod::MuLaw), 0.03),
    ] {
        for dynamic in [true, false] {
            let st = CompHdr::new(16, CompMethod::None);
            let (h_dyn, h_static) = if dynamic { (Some(hdr), st) } else { (None, hdr) };
            let sec = build_section(5, 10, h_dyn, h_static, &samples).unwrap();
            let msg = UPlaneMessage {
                direction: Direction::Downlink,
                filter_index: 0,
                time: SymbolTime { frame_id: 9, subframe_id: 3, slot_id: 1, symbol_id: 5 },
                sections: vec![sec],
            };
            let pdu = encode_uplane(0x0102, 7, &msg).unwrap();
            let (eaxc, seq, back) = decode_uplane(&pdu, if dynamic { None } else { Some(hdr) }, 273).unwrap();
            assert_eq!((eaxc, seq), (0x0102, 7));
            assert_eq!(back, msg);
            let out = back.sections[0].decompress(h_static).unwrap();
            assert_eq!(out.len(), samples.len());
            assert!(evm_i(&samples, &out) <= tol + 1e-12, "{hdr:?} evm {}", evm_i(&samples, &out));
        }
    }
}

#[test]
fn uplane_all_prbs_and_unsupported_methods() {
    let samples = vec![(1, 2); 12 * 3];
    let hdr = CompHdr::new(16, CompMethod::None);
    let mut sec = build_section(1, 0, None, hdr, &samples).unwrap();
    sec.num_prbu = 0; // all PRBs of a 3-PRB carrier
    let msg = UPlaneMessage { direction: Direction::Uplink, filter_index: 1, time: SymbolTime { frame_id: 0, subframe_id: 0, slot_id: 0, symbol_id: 0 }, sections: vec![sec] };
    let pdu = encode_uplane(1, 0, &msg).unwrap();
    let (_, _, back) = decode_uplane(&pdu, Some(hdr), 3).unwrap();
    assert_eq!(back.sections[0].data.len(), 3 * 48);
    assert!(matches!(
        compress_block(CompHdr::new(8, CompMethod::BfpSre), &[(0, 0); 12], &mut Vec::new()),
        Err(CompError::UnsupportedMethod(CompMethod::BfpSre))
    ));
}

#[test]
fn fuzz_decode_never_panics() {
    let mut seed = 0xdead_beef;
    let base_samples = prb(&mut seed, 1000);
    let hdr = CompHdr::new(9, CompMethod::Bfp);
    let sec = build_section(1, 0, Some(hdr), hdr, &base_samples).unwrap();
    let msg = UPlaneMessage { direction: Direction::Downlink, filter_index: 0, time: SymbolTime { frame_id: 1, subframe_id: 2, slot_id: 3, symbol_id: 4 }, sections: vec![sec] };
    let good = encode_uplane(3, 1, &msg).unwrap();
    for n in 0..good.len() {
        let _ = decode_uplane(&good[..n], None, 273);
    }
    for _ in 0..20000 {
        let mut b = good.clone();
        for _ in 0..(1 + lcg(&mut seed) % 4) {
            let k = (lcg(&mut seed) as usize) % b.len();
            b[k] = lcg(&mut seed) as u8;
        }
        let _ = decode_uplane(&b, None, 273);
        let _ = decode_uplane(&b, Some(hdr), 273);
    }
    for _ in 0..5000 {
        let n = (lcg(&mut seed) % 100) as usize;
        let b: Vec<u8> = (0..n).map(|_| lcg(&mut seed) as u8).collect();
        for m in 0..9u8 {
            let h = CompHdr { iq_width: 1 + (lcg(&mut seed) % 16) as u8, method: CompMethod::from_bits(m).unwrap() };
            let _ = decompress_block(h, &b, 12);
        }
    }
}

// ------------------------------------------------------------ tshark oracle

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

fn tshark_rows(name: &str, frame: &[u8], fields: &[&str], prefs: &[&str]) -> Option<(Vec<String>, String)> {
    std::process::Command::new("tshark").arg("-v").output().ok()?;
    let dir = std::env::temp_dir().join(format!("sw_wp26u_{}_{}", name, std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("t.pcap");
    std::fs::write(&path, pcap(&[eth(frame)])).unwrap();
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
    let row: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or("").split('\t').map(str::to_string).collect();
    let mut args = base;
    for s in ["-Y", "_ws.malformed || _ws.expert.severity >= 0x00600000", "-T", "fields", "-e", "frame.number", "-e", "_ws.expert.message"] {
        args.push(s.into());
    }
    let bad = std::process::Command::new("tshark").arg("-r").arg(&path).args(&args).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    Some((row, String::from_utf8_lossy(&bad.stdout).to_string()))
}

#[test]
fn tshark_decodes_compressed_uplane() {
    let mut seed = 77u64;
    let samples: Vec<(i32, i32)> = (0..2).flat_map(|_| prb(&mut seed, 9000)).collect();
    let t = SymbolTime { frame_id: 11, subframe_id: 2, slot_id: 5, symbol_id: 3 };
    let fields = ["oran_fh_cus.sectionId", "oran_fh_cus.startPrbu", "oran_fh_cus.numPrbu", "oran_fh_cus.udCompHdrWidth", "oran_fh_cus.udCompHdrMeth", "oran_fh_cus.exponent", "oran_fh_cus.compShift", "oran_fh_cus.blockScaler", "oran_fh_cus.iSample", "oran_fh_cus.qSample"];
    let prefs = ["oran_fh_cus.oran.ud_comp_hdr_down:PRESENT", "oran_fh_cus.oran.ud_comp_hdr_up:PRESENT"];
    // The dissector renders decompressed samples in its own float normalisation (a per-method constant factor),
    // so the independent check is proportionality: dissector(v_k) = c * our_decompressed(k) for one c per message.
    for (hdr, meth) in [
        (CompHdr::new(16, CompMethod::None), "0"),
        (CompHdr::new(9, CompMethod::Bfp), "1"),
        (CompHdr::new(14, CompMethod::Bfp), "1"),
        (CompHdr::new(8, CompMethod::BlockScaling), "2"),
        (CompHdr::new(8, CompMethod::MuLaw), "3"),
        (CompHdr::new(3, CompMethod::ModCompr), "4"),
    ] {
        let sec = if hdr.method == CompMethod::ModCompr {
            let codes: Vec<(i32, i32)> = samples.iter().map(|&(i, q)| ((i >> 12).clamp(-4, 3), (q >> 12).clamp(-4, 3))).collect();
            UPlaneSection::from_mod_codes(0x21, 4, Some(hdr), 3, &codes)
        } else {
            build_section(0x21, 4, Some(hdr), CompHdr::new(16, CompMethod::None), &samples).unwrap()
        };
        let msg = UPlaneMessage { direction: Direction::Downlink, filter_index: 0, time: t, sections: vec![sec] };
        let pdu = encode_uplane(0x0001, 3, &msg).unwrap();
        let Some((row, bad)) = tshark_rows("up", &pdu, &fields, &prefs) else {
            eprintln!("SKIP: tshark not installed");
            return;
        };
        if matches!(hdr.method, CompMethod::BlockScaling | CompMethod::MuLaw | CompMethod::ModCompr) {
            // Wireshark 4.6.9 decodes only methods 0 and 1 of U-plane IQ: only the "unsupported" notice is expected
            // (these methods are self-tested against the Annex A pseudo code only).
            assert!(bad.contains("not supported by dissector"), "{bad}");
            assert_eq!(row[4].split(',').next(), Some(meth), "header fields still parsed");
            continue;
        }
        assert!(bad.trim().is_empty(), "{hdr:?}: tshark flagged {bad}");
        assert_eq!(row[0], "33", "{hdr:?} sectionId {row:?}");
        assert_eq!(row[1], "4");
        assert_eq!(row[2], "2");
        assert!(row[4].split(',').all(|m| m == meth), "udCompMeth for {hdr:?}: {row:?}");
        let ws: Vec<f64> = row[8].split(',').map(|v| v.parse().unwrap()).collect();
        assert_eq!(ws.len(), 24, "iSample count {row:?}");
        let ours = msg.sections[0].decompress(CompHdr::new(16, CompMethod::None)).unwrap();
        let mut ratios = Vec::new();
        for (k, v) in ws.iter().enumerate() {
            if ours[k].0.abs() > 50 {
                ratios.push(v / f64::from(ours[k].0));
            }
        }
        let c = ratios[0];
        for r in &ratios {
            assert!(((r - c) / c).abs() < 2e-3, "{hdr:?}: dissector/ours not constant: {r} vs {c}");
        }
        eprintln!("{hdr:?}: dissector scale {c:e}");
    }
}
