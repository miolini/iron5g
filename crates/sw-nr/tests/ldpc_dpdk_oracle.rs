//! LDPC encoding (TS 38.212 V19.4.0 5.3.2), rate matching / bit interleaving (5.4.2.1, 5.4.2.2) and the soft
//! decoder against third-party vectors: DPDK test-bbdev `ldpc_enc_*` / `ldpc_dec_*` (BSD-3-Clause, Intel), extracted
//! unmodified by `tools/ref/extract_dpdk_ldpc.py` into `tools/ref/phy_vectors/ldpc_dpdk.txt` (provenance and SHA-256 of
//! every source file in that file; docs/5g-conformance.md 0.5 oracle list). Verification rule (b).
//!
//! Reached by the vectors: BG1 (Zc 176, 320: lifting sets 5, 2) and BG2 (Zc 7, 10, 72, 384: sets 3, 2, 4, 1; see
//! `lifting_sets_reached`), Qm 2/4/6, filler bits, CRC24B attach, full circular buffer (N_cb = N), RV0 on the
//! encoder; RV0/RV2/RV3 soft combining on the decoder (HARQ_1_*). Not reached: lifting sets 0, 6, 7 (and BG1 sets
//! 1, 3, 4; BG2 sets 5), LBRM (N_cb < N), RV1-3 on the encoder side, Qm 1/8/10, segmentation (C > 1).

use sw_nr::phy::{
    crc24b_parity, decode_dl_sch_codeblock_min_sum, encode_dl_sch_codeblock, rate_match_dl_sch_codeblock,
    recover_dl_sch_codeblock_llr, DlSchCodeBlock, LdpcBaseGraph, NormalizedMinSumConfig,
};

#[derive(Debug, Clone)]
struct Vector {
    kind: String,
    name: String,
    bg: u8,
    zc: usize,
    n_cb: usize,
    qm: u8,
    n_filler: usize,
    e: usize,
    rv: u8,
    crc: bool,
    /// Encoder: information bits; decoder: expected hard output.
    info: Vec<u8>,
    /// Encoder: expected rate-matched output.
    out: Vec<u8>,
    llr: Vec<i8>,
    status: String,
}

fn bits(hex: &str, n: usize) -> Vec<u8> {
    let bytes: Vec<u8> = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
    assert!(bytes.len() * 8 >= n && bytes.len() == n.div_ceil(8), "length {n} vs {} bytes", bytes.len());
    (0..n).map(|i| (bytes[i / 8] >> (7 - i % 8)) & 1).collect()
}

fn vectors() -> Vec<Vector> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/ref/phy_vectors/ldpc_dpdk.txt");
    let text = std::fs::read_to_string(path).expect("tools/ref/phy_vectors/ldpc_dpdk.txt");
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let n = |i: usize| f[i].parse::<usize>().unwrap();
            let mut v = Vector {
                kind: f[0].to_string(),
                name: f[1].to_string(),
                bg: n(2) as u8,
                zc: n(3),
                n_cb: n(4),
                qm: n(5) as u8,
                n_filler: n(6),
                e: n(7),
                rv: n(8) as u8,
                crc: n(9) == 1,
                info: Vec::new(),
                out: Vec::new(),
                llr: Vec::new(),
                status: String::new(),
            };
            if v.kind == "enc" {
                assert_eq!(f.len(), 14, "{}", v.name);
                v.info = bits(f[11], n(10));
                v.out = bits(f[13], n(12));
            } else {
                assert_eq!(f.len(), 14, "{}", v.name);
                v.status = f[10].to_string();
                v.llr = (0..f[11].len() / 2).map(|i| u8::from_str_radix(&f[11][2 * i..2 * i + 2], 16).unwrap() as i8).collect();
                assert_eq!(v.llr.len(), v.e, "{}", v.name);
                v.info = bits(f[13], n(12));
            }
            v
        })
        .collect()
}

/// TS 38.212 Table 5.3.2-1: Zc = a * 2^j, set index i_LS by a.
fn set_index(zc: usize) -> usize {
    if zc.is_power_of_two() {
        return 0;
    }
    let mut a = zc;
    while a % 2 == 0 {
        a /= 2;
    }
    [2, 3, 5, 7, 9, 11, 13, 15].iter().position(|&x| x == a).expect("lifting size")
}

fn graph(bg: u8) -> (LdpcBaseGraph, usize) {
    if bg == 1 { (LdpcBaseGraph::Bg1, 22) } else { (LdpcBaseGraph::Bg2, 10) }
}

/// Our chain: CRC24B attach (when the vector asks for it), fillers as NULL, LDPC encode, rate matching.
fn our_encode(v: &Vector, info: &[u8]) -> Vec<u8> {
    let (base_graph, kb) = graph(v.bg);
    let k = kb * v.zc;
    let mut cb: Vec<u8> = info.to_vec();
    if v.crc {
        cb.extend_from_slice(&crc24b_parity(info).unwrap());
    }
    assert_eq!(cb.len() + v.n_filler, k, "{}: K' + F = K", v.name);
    let mut b: Vec<Option<u8>> = cb.iter().map(|&x| Some(x)).collect();
    b.extend(core::iter::repeat(None).take(v.n_filler));
    let block = DlSchCodeBlock {
        base_graph,
        lifting_size: v.zc,
        lifting_set_index: set_index(v.zc),
        index: 0,
        code_block_count: 1,
        bits: b,
        filler_bits: v.n_filler,
    };
    let enc = encode_dl_sch_codeblock(&block).unwrap();
    rate_match_dl_sch_codeblock(&enc, v.e, v.qm, v.rv, Some(v.n_cb)).unwrap()
}

const DECODER: NormalizedMinSumConfig = NormalizedMinSumConfig { max_iterations: 50, normalization: 0.8, llr_clip: 30.0 };

/// Our receiver: rate recovery of each transmission (summed over the HARQ transmissions), then the min-sum decoder.
/// Returns (hard output K' bits, minus the CRC when `drop_crc`, converged).
fn our_decode(v: &Vector, transmissions: &[(&[i8], u8)], drop_crc: bool) -> (Vec<u8>, bool) {
    let (base_graph, kb) = graph(v.bg);
    let mut total: Option<sw_nr::phy::RateRecoveredDlSchCodeBlock> = None;
    for (llr, rv) in transmissions {
        // DPDK LLR: positive = bit 0, the sw-nr convention.
        let soft: Vec<f64> = llr.iter().map(|&x| f64::from(x) / 4.0).collect();
        let r = recover_dl_sch_codeblock_llr(base_graph, v.zc, set_index(v.zc), v.n_filler, &soft, v.qm, *rv, v.n_cb)
            .unwrap();
        total = Some(match total {
            None => r,
            Some(mut t) => {
                for (a, b) in t.llr.iter_mut().zip(r.llr.iter()) {
                    *a += *b;
                }
                t
            }
        });
    }
    let d = decode_dl_sch_codeblock_min_sum(&total.unwrap(), DECODER).unwrap();
    let kp = kb * v.zc - v.n_filler;
    let mut out = d.systematic_bits[..kp].to_vec();
    if drop_crc {
        assert_eq!(crc24b_parity(&out[..kp - 24]).unwrap().to_vec(), out[kp - 24..].to_vec(), "{}: CRC24B", v.name);
        out.truncate(kp - 24);
    }
    (out, d.converged)
}

#[test]
fn encoder_and_rate_matcher_match_every_dpdk_vector() {
    let vs: Vec<Vector> = vectors().into_iter().filter(|v| v.kind == "enc").collect();
    assert_eq!(vs.len(), 5);
    for v in &vs {
        let ours = our_encode(v, &v.info);
        let diff = ours.iter().zip(v.out.iter()).filter(|(a, b)| a != b).count();
        assert_eq!(ours.len(), v.out.len(), "{}", v.name);
        assert_eq!(diff, 0, "{}: {diff} of {} bits differ", v.name, v.e);
    }
}

#[test]
fn negative_controls_are_detected() {
    let vs: Vec<Vector> = vectors().into_iter().filter(|v| v.kind == "enc").collect();
    for v in &vs {
        // One information bit flipped.
        let mut info = v.info.clone();
        let mid = info.len() / 2;
        info[mid] ^= 1;
        assert_ne!(our_encode(v, &info), v.out, "{}: flipped info bit not detected", v.name);
        // Another lifting size of the same graph would change K; instead change the modulation order of the
        // interleaver (2 <-> 4) where E allows it, and the RV.
        let mut w = v.clone();
        w.qm = if v.qm == 2 { 4 } else { 2 };
        if v.e % usize::from(w.qm) == 0 {
            assert_ne!(our_encode(&w, &v.info), v.out, "{}: Qm change not detected", v.name);
        }
        let mut w = v.clone();
        w.rv = 1;
        assert_ne!(our_encode(&w, &v.info), v.out, "{}: RV change not detected", v.name);
    }
}

#[test]
fn lifting_sets_reached() {
    let mut sets: Vec<(u8, usize)> = vectors().iter().map(|v| (v.bg, set_index(v.zc))).collect();
    sets.sort();
    sets.dedup();
    assert_eq!(sets, vec![(1, 2), (1, 5), (2, 1), (2, 2), (2, 3), (2, 4)]);
}

#[test]
fn decoder_recovers_every_noiseless_dpdk_vector() {
    let vs: Vec<Vector> = vectors().into_iter().filter(|v| v.kind == "dec" && !v.name.contains("HARQ")).collect();
    assert_eq!(vs.len(), 6);
    for v in &vs {
        let (out, converged) = our_decode(v, &[(&v.llr, v.rv)], v.crc);
        assert!(converged, "{}", v.name);
        assert_eq!(out, v.info, "{}", v.name);
        // Negative control: the hard output must not survive a corrupted circular-buffer position
        // (RV 2 assumed for an RV 0 transmission).
        let (bad, conv2) = our_decode(v, &[(&v.llr, 2)], false);
        let kp = bad.len();
        assert!(!conv2 || bad[..kp.min(v.info.len())] != v.info[..kp.min(v.info.len())], "{}: wrong RV accepted", v.name);
    }
}

/// The noiseless decoder vectors are hard codewords (LLR +-127, sign = bit): our encoder applied to the published
/// hard output must give their signs (adds v8480: BG2 Zc 72 without fillers, E = 804).
#[test]
fn encoder_reproduces_the_noiseless_decoder_inputs() {
    let vs: Vec<Vector> = vectors().into_iter().filter(|v| v.kind == "dec" && !v.name.contains("HARQ")).collect();
    for v in &vs {
        let hard: Vec<u8> = v.llr.iter().map(|&x| u8::from(x < 0)).collect();
        assert!(v.llr.iter().all(|&x| x.unsigned_abs() >= 100), "{}: not a noiseless vector", v.name);
        assert_eq!(our_encode(v, &v.info), hard, "{}", v.name);
    }
}

/// Transmit-side k0 for RV2 and RV3 (and RV0): our encoder + rate matcher applied to the published HARQ payload
/// agrees with the signs of DPDK's noisy LLRs of that transmission far better than at a wrong RV.
#[test]
fn rate_matcher_at_rv0_rv2_rv3_matches_the_noisy_dpdk_transmissions() {
    let all = vectors();
    let payload = &all.iter().find(|v| v.name == "ldpc_dec_HARQ_1_2").unwrap().info;
    let agree = |v: &Vector, rv: u8| {
        let mut w = v.clone();
        w.rv = rv;
        let bits = our_encode(&w, payload);
        let same = bits.iter().zip(&v.llr).filter(|(b, l)| (**l < 0) == (**b == 1) && **l != 0).count();
        same as f64 / bits.len() as f64
    };
    for (name, rv) in [("ldpc_dec_HARQ_1_0", 0u8), ("ldpc_dec_HARQ_1_1", 2), ("ldpc_dec_HARQ_1_2", 3)] {
        let v = all.iter().find(|v| v.name == name).unwrap();
        assert_eq!(v.rv, rv);
        let right = agree(v, rv);
        let wrong: Vec<f64> = (0..4u8).filter(|&r| r != rv).map(|r| agree(v, r)).collect();
        eprintln!("{name}: RV{rv} sign agreement {right:.3}, other RVs {wrong:?}");
        assert!(right > 0.8, "{name}: RV{rv} agreement {right}");
        assert!(wrong.iter().all(|&w| w < 0.65), "{name}: a wrong RV agrees too well {wrong:?}");
    }
}

#[test]
fn decoder_combines_the_dpdk_harq_chain_rv0_rv2_rv3() {
    let all = vectors();
    let h: Vec<&Vector> = ["ldpc_dec_HARQ_1_0", "ldpc_dec_HARQ_1_1", "ldpc_dec_HARQ_1_2"]
        .iter()
        .map(|n| all.iter().find(|v| &v.name == n).unwrap())
        .collect();
    assert_eq!((h[0].rv, h[1].rv, h[2].rv), (0, 2, 3));
    assert_eq!((h[0].status.as_str(), h[1].status.as_str(), h[2].status.as_str()), ("SYN", "OK", "OK"));
    // After RV0 + RV2 (DPDK: OK) and after RV0 + RV2 + RV3 (OK) the published hard output.
    let (o1, c1) = our_decode(h[1], &[(&h[0].llr, 0), (&h[1].llr, 2)], false);
    assert!(c1);
    assert_eq!(o1, h[1].info, "RV0+RV2");
    let (o2, c2) = our_decode(h[2], &[(&h[0].llr, 0), (&h[1].llr, 2), (&h[2].llr, 3)], false);
    assert!(c2);
    assert_eq!(o2, h[2].info, "RV0+RV2+RV3");
    // Negative control: the second transmission combined at the wrong redundancy version does not give the output.
    let (bad, cbad) = our_decode(h[1], &[(&h[0].llr, 0), (&h[1].llr, 1)], false);
    assert!(!cbad || bad != h[1].info, "RV1 instead of RV2 accepted");
}
