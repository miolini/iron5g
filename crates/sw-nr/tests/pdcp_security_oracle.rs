//! L23-020 oracle: PDCP ciphering and integrity (TS 38.323 V19.1.0 5.8 / 5.9) of the real PDCP entities, checked by
//! Wireshark: tshark's `pdcp-nr` dissector deciphers each PDU and recomputes its MAC-I with the keys we hand it in the
//! `pdcp_nr_ue_keys` table (its own NEA2/NIA2 code over libgcrypt AES-CTR / AES-CMAC), so the COUNT, BEARER,
//! DIRECTION, key and algorithm inputs of our entities must agree with an independent implementation.
//!
//! Frames: AS keys from the TS 33.501 Annex A.8 KDF of a K_gNB; NEA2/NIA2 (and NEA0 with NIA2 for the security mode
//! exchange); SRB1 and SRB2 (`PdcpSrb`, UL and DL, MAC-I), DRB 1 (`PdcpTx`, the live DRB entity: 18-bit SN, ciphering only, UL and
//! DL) and DRB 2 (`PdcpEntity` with integrity, 12-bit SN, UL and DL); every bearer sends a few PDUs first so the
//! checked COUNTs are above 0 and differ per bearer. `tools/oracle/check_pdcp_security.py` asserts, per frame, the
//! deciphered bytes = SDU (+ MAC-I for integrity-protected PDUs) and, for every MAC-I, tshark's "MAC-I matches";
//! negative controls in the same run: a wrong integrity key gives `pdcp-nr.maci-wrong` on every protected frame, a wrong
//! cipher key changes every deciphered payload. Skipped (not failed) without tshark unless `ORACLE_REQUIRE=1`.

use core::fmt::Write as _;
use std::process::Command;

use sw_nr::kdf5g::{k_as, AsKeyType};
use sw_nr::pdcp::{PdcpConfig, PdcpEntity, PdcpSecurity, PdcpSnLen, PdcpSrb, PdcpTx};
use sw_nr::rrc_dcch::{encode_dl_dcch, encode_ul_dcch, DlDcch, UlDcch};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sec(alg: u8, k_gnb: &[u8; 32], user: bool, rb: u8, integrity: bool) -> PdcpSecurity {
    let (e, i) = if user { (AsKeyType::UpEncryption, AsKeyType::UpIntegrity) } else { (AsKeyType::RrcEncryption, AsKeyType::RrcIntegrity) };
    PdcpSecurity {
        ciphering: alg,
        integrity: if integrity { alg } else { 0 },
        k_enc: k_as(k_gnb, e, alg),
        k_int: if integrity { k_as(k_gnb, i, alg) } else { [0; 16] },
        rb_identity: rb,
    }
}

/// One line per frame, in capture order: `F alg ueid plane bearer_id dir sn_len maci ciphered count pdu sdu`, keys as `K alg ueid rrc_enc up_enc
/// rrc_int up_int`. plane 1 = signalling (SRB), 2 = user (DRB); dir 0 = UL, 1 = DL.
fn vectors() -> String {
    let mut out = String::new();
    // NEA2/NIA2 only: the tshark 4.6.9 build in use has libgcrypt (AES) but no SNOW 3G / ZUC (NEA1/NIA1, NEA3/NIA3 frames
    // are neither deciphered nor MAC-checked by it); those algorithms are VERIFIED by published vectors (SEC rows).
    for alg in [2u8] {
        let ueid = u16::from(alg) + 100;
        let mut k_gnb = [0u8; 32];
        for (i, b) in k_gnb.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(alg * 11);
        }
        let s = |user, rb, int| sec(alg, &k_gnb, user, rb, int);
        writeln!(out, "K {alg} {ueid} {} {} {} {}", hex(&s(false, 1, true).k_enc), hex(&s(true, 1, true).k_enc), hex(&s(false, 1, true).k_int), hex(&s(true, 1, true).k_int)).unwrap();
        // SRB1: the AS security mode exchange as on the live path (ran_core / ue_modem): RRC SecurityModeCommand and
        // SecurityModeComplete integrity protected and not ciphered (TS 38.331 5.3.4.2/5.3.4.3), then both PdcpSrb
        // switch to ciphering (`set_security`) with COUNTs continuing. tshark takes the algorithms from that
        // SecurityModeCommand and deciphers from the next uplink PDU on.
        let mut gnb1 = PdcpSrb::new(s(false, 1, true), false);
        let mut ue1 = PdcpSrb::new(s(false, 1, true), true);
        for (e, n) in [(&mut gnb1, 3u8), (&mut ue1, 2u8)] {
            for i in 0..n {
                e.protect(&[0x55, i]).unwrap(); // RRCSetup / RRCSetupComplete / DLInformationTransfer before security
            }
        }
        let integ_only = PdcpSecurity { ciphering: 0, ..s(false, 1, true) };
        gnb1.set_security(integ_only.clone());
        ue1.set_security(integ_only);
        let smc = encode_dl_dcch(&DlDcch::SecurityModeCommand { transaction_id: 0, ciphering: alg, integrity: alg }).unwrap().bytes;
        let pdu = gnb1.protect(&smc).unwrap();
        writeln!(out, "F {alg} {ueid} 1 1 1 12 1 0 3 {} {}", hex(&pdu), hex(&smc)).unwrap();
        let smc_c = encode_ul_dcch(&UlDcch::SecurityModeComplete { transaction_id: 0 }).unwrap().bytes;
        let pdu = ue1.protect(&smc_c).unwrap();
        writeln!(out, "F {alg} {ueid} 1 1 0 12 1 0 2 {} {}", hex(&pdu), hex(&smc_c)).unwrap();
        gnb1.set_security(s(false, 1, true));
        ue1.set_security(s(false, 1, true));
        let mut srbs = vec![(1u8, false, gnb1, 4u32), (1, true, ue1, 3)];
        // SRB2 entities start ciphered (set up after AS security, TS 38.331 5.3.5.6.3)
        for ue_side in [false, true] {
            let mut e = PdcpSrb::new(s(false, 2, true), ue_side);
            let warmup = 5 + u32::from(ue_side);
            for i in 0..warmup {
                e.protect(&[0x56, i as u8]).unwrap();
            }
            srbs.push((2, ue_side, e, warmup));
        }
        for (srb, ue_side, e, first) in srbs.iter_mut() {
            for n in 0..2u32 {
                // a decodable RRC message (tshark dissects the deciphered SRB payload as RRC): UL/DLInformationTransfer
                // carrying a plain 5GMM STATUS whose cause differs per frame
                let nas = vec![0x7e, 0x00, 0x64, [95u8, 96, 98, 99, 100, 101, 111][(usize::from(*srb) * 2 + n as usize + usize::from(alg)) % 7]];
                let sdu = if *ue_side {
                    encode_ul_dcch(&UlDcch::UlInformationTransfer { nas }).unwrap().bytes
                } else {
                    encode_dl_dcch(&DlDcch::DlInformationTransfer { transaction_id: (n % 4) as u8, nas }).unwrap().bytes
                };
                let pdu = e.protect(&sdu).unwrap();
                writeln!(out, "F {alg} {ueid} 1 {srb} {} 12 1 1 {} {} {}", u8::from(!*ue_side), *first + n, hex(&pdu), hex(&sdu)).unwrap();
            }
        }
        // DRB 1: the live DRB entity (drb_bearer.rs): 18-bit SN, ciphering only
        for ue_side in [true, false] {
            let mut tx = PdcpTx::new(PdcpSnLen::Eighteen).with_ciphering(s(true, 1, false), ue_side);
            let warmup = 4 + usize::from(ue_side);
            for n in 0..warmup {
                tx.send(&[0x45, n as u8]).unwrap();
            }
            for n in 0..2u32 {
                let sdu: Vec<u8> = (0..40u8).map(|i| i ^ 0xa5 ^ (n as u8) ^ alg).collect();
                let pdu = tx.send(&sdu).unwrap();
                writeln!(out, "F {alg} {ueid} 2 1 {} 18 0 1 {} {} {}", u8::from(!ue_side), warmup as u32 + n, hex(&pdu), hex(&sdu)).unwrap();
            }
        }
        // DRB 2: PdcpEntity with integrity protection, 12-bit SN
        for ue_side in [true, false] {
            let cfg = PdcpConfig {
                sn_len: PdcpSnLen::Twelve,
                rb_id: 2,
                uplink_sender: ue_side,
                rlc_am: false,
                t_reordering: None,
                discard_timer: None,
                status_report_required: false,
            };
            let mut e = PdcpEntity::new(cfg, Box::new(s(true, 2, true)));
            let warmup = 6 + usize::from(ue_side);
            for n in 0..warmup {
                e.send(0, &[0x45, n as u8]).unwrap();
            }
            for n in 0..2u32 {
                let sdu: Vec<u8> = (0..33u8).map(|i| i.wrapping_mul(7) ^ (n as u8) ^ alg).collect();
                let pdu = e.send(0, &sdu).unwrap();
                writeln!(out, "F {alg} {ueid} 2 2 {} 12 1 1 {} {} {}", u8::from(!ue_side), warmup as u32 + n, hex(&pdu), hex(&sdu)).unwrap();
            }
        }
    }
    out
}

#[test]
fn pdcp_ciphering_and_integrity_decoded_by_tshark() {
    let v = vectors();
    let frames = v.lines().filter(|l| l.starts_with("F ")).count();
    assert_eq!(frames, 2 + 8 + 4 + 4);
    let dir = std::env::temp_dir().join(format!("pdcp-sec-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vectors.txt");
    std::fs::write(&path, &v).unwrap();
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/oracle/check_pdcp_security.py");
    let out = Command::new("python3").arg("-I").arg(script).arg(&path).output().expect("python3");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    eprintln!("{text}");
    if out.status.code() == Some(77) {
        assert!(std::env::var("ORACLE_REQUIRE").as_deref() != Ok("1"), "tshark required: {text}");
        return;
    }
    assert!(out.status.success(), "PDCP security oracle failed:\n{text}");
    let _ = std::fs::remove_dir_all(&dir);
}
