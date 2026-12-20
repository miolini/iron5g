//! 5G key derivation (TS 33.501 Annex A, generic KDF of TS 33.220 Annex B.2).
//!
//! KDF(Key, S) = HMAC-SHA-256(Key, S) with S = FC || P0 || L0 || ... || Pn ||
//! Ln, where each Li is the two-octet big-endian length of Pi.
//! Implemented: K_AUSF (A.2), CK'/IK' (A.3 via TS 33.402 A.2), RES*/XRES*
//! (A.4), HRES*/HXRES* (A.5), K_SEAF (A.6), K_AMF (A.7), NAS/AS algorithm
//! keys (A.8), K_gNB (A.9), NH and the NH chain (A.10), K_NG-RAN* for target
//! gNB/ng-eNB (A.11/A.12, horizontal and vertical), K_AMF' (A.13), K'ASME /
//! K_AMF' interworking (A.14/A.15), K_SN (A.16), the EAP-AKA' primitives
//! (RFC 9048 PRF', MK split, K_AUSF = first 256 bits of EMSK, TS 33.501 A.2 /
//! Annex F), and the 5G-AKA AUTN construction (TS 33.102 §6.3.2:
//! AUTN = SQN⊕AK || AMF || MAC-A).

#[allow(unused_imports)]
use crate::prelude::*;

use crate::milenage::MilenageOutput;
use crate::crypto::{hmac_sha256, sha256};

pub fn kdf(key: &[u8], fc: u8, params: &[&[u8]]) -> [u8; 32] {
    let mut s = vec![fc];
    for p in params {
        s.extend_from_slice(p);
        s.extend_from_slice(&(p.len() as u16).to_be_bytes());
    }
    hmac_sha256(key, &s)
}

/// Serving network name "5G:mnc<MNC>.mcc<MCC>.3gppnetwork.org" (TS 24.501
/// §9.12.1); a two-digit MNC is zero-padded to three digits.
pub fn serving_network_name(mcc: &str, mnc: &str) -> String {
    format!("5G:mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org")
}

fn ck_ik(v: &MilenageOutput) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[..16].copy_from_slice(&v.ck);
    k[16..].copy_from_slice(&v.ik);
    k
}

pub fn sqn_xor_ak(sqn: &[u8; 6], ak: &[u8; 6]) -> [u8; 6] {
    let mut o = [0u8; 6];
    for i in 0..6 {
        o[i] = sqn[i] ^ ak[i];
    }
    o
}

pub fn autn(sqn: &[u8; 6], amf: &[u8; 2], v: &MilenageOutput) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[..6].copy_from_slice(&sqn_xor_ak(sqn, &v.ak));
    a[6..8].copy_from_slice(amf);
    a[8..].copy_from_slice(&v.mac_a);
    a
}

/// A.2: K_AUSF from CK||IK, the serving network name, and SQN⊕AK.
pub fn k_ausf(v: &MilenageOutput, snn: &str, sqn_xor_ak: &[u8; 6]) -> [u8; 32] {
    kdf(&ck_ik(v), 0x6a, &[snn.as_bytes(), sqn_xor_ak])
}

/// A.4: RES* (UE) / XRES* (home network): the 128 least significant bits.
pub fn res_star(v: &MilenageOutput, snn: &str, rand: &[u8; 16]) -> [u8; 16] {
    let out = kdf(&ck_ik(v), 0x6b, &[snn.as_bytes(), rand, &v.res]);
    out[16..].try_into().unwrap()
}

/// A.5: HRES* / HXRES* = 128 least significant bits of SHA-256(RAND || RES*).
pub fn h_res_star(rand: &[u8; 16], res_star: &[u8; 16]) -> [u8; 16] {
    let mut m = rand.to_vec();
    m.extend_from_slice(res_star);
    sha256(&m)[16..].try_into().unwrap()
}

/// A.6: K_SEAF from K_AUSF and the serving network name.
pub fn k_seaf(k_ausf: &[u8; 32], snn: &str) -> [u8; 32] {
    kdf(k_ausf, 0x6c, &[snn.as_bytes()])
}

/// A.7: K_AMF from K_SEAF, the SUPI (IMSI digits for IMSI-type SUPI), and ABBA.
pub fn k_amf(k_seaf: &[u8; 32], supi_imsi: &str, abba: &[u8]) -> [u8; 32] {
    kdf(k_seaf, 0x6d, &[supi_imsi.as_bytes(), abba])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum NasKeyType {
    Encryption = 0x01,
    Integrity = 0x02,
}

/// Algorithm type distinguishers for AS keys (TS 33.501 Annex A.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum AsKeyType {
    RrcEncryption = 0x03,
    RrcIntegrity = 0x04,
    UpEncryption = 0x05,
    UpIntegrity = 0x06,
}

/// A.9: K_gNB from K_AMF, the uplink NAS COUNT used for derivation, and the
/// access type distinguisher (0x01 = 3GPP access).
pub fn k_gnb(k_amf: &[u8; 32], uplink_nas_count: u32) -> [u8; 32] {
    kdf(k_amf, 0x6e, &[&uplink_nas_count.to_be_bytes(), &[0x01]])
}

/// K_N3IWF (TS 33.501 A.9): the K_gNB derivation with access type distinguisher 0x02 (non-3GPP), uplink NAS COUNT of the
/// non-3GPP NAS connection. Sent to the N3IWF in INITIAL CONTEXT SETUP REQUEST (Security Key) and used as the IKEv2 MSK.
pub fn k_n3iwf(k_amf: &[u8; 32], uplink_nas_count: u32) -> [u8; 32] {
    kdf(k_amf, 0x6e, &[&uplink_nas_count.to_be_bytes(), &[0x02]])
}

/// A.8: K_RRCenc/K_RRCint/K_UPenc/K_UPint = 128 LSBs of KDF(K_gNB, ...).
pub fn k_as(k_gnb: &[u8; 32], key_type: AsKeyType, algorithm_id: u8) -> [u8; 16] {
    let out = kdf(k_gnb, 0x69, &[&[key_type as u8], &[algorithm_id]]);
    out[16..].try_into().unwrap()
}

/// Horizontal and vertical K_gNB* handover key derivation context (TS 33.501 6.9.2.1.1 / Annex A.10-A.11, SEC-004/008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobilityKeyContext {
    pub k_amf: [u8; 32],
    pub k_gnb: [u8; 32],
    pub nh: [u8; 32],
    pub ncc: u8,
}

impl MobilityKeyContext {
    pub fn new(k_amf: [u8; 32], k_gnb: [u8; 32]) -> Self {
        // Initial NH (NCC = 1) = KDF(K_AMF, 0x6f, K_gNB)
        let nh = kdf(&k_amf, 0x6f, &[&k_gnb]);
        Self { k_amf, k_gnb, nh, ncc: 0 }
    }

    /// Derive K_gNB* for a target cell `(pci, arfcn_dl)` using either horizontal (`target_ncc == self.ncc`)
    /// or vertical (`target_ncc > self.ncc`) key derivation (TS 33.501 A.11).
    pub fn derive_handover_key(&mut self, target_pci: u16, target_arfcn_dl: u32, target_ncc: u8) -> [u8; 32] {
        let arfcn_bytes = [(target_arfcn_dl >> 16) as u8, (target_arfcn_dl >> 8) as u8, target_arfcn_dl as u8];
        let pci_bytes = target_pci.to_be_bytes();
        let base = if target_ncc == self.ncc {
            self.k_gnb
        } else {
            while self.ncc != target_ncc {
                self.ncc = (self.ncc + 1) & 0x07;
                if self.ncc > 1 {
                    self.nh = kdf(&self.k_amf, 0x6f, &[&self.nh]);
                }
            }
            self.nh
        };
        let next_k_gnb = kdf(&base, 0x70, &[&pci_bytes, &arfcn_bytes]);
        self.k_gnb = next_k_gnb;
        next_k_gnb
    }
}

/// TS 33.501 6.7.2 / SEC-009 SMC bidding-down check: verify the UE security capabilities echoed in
/// Security Mode Command match the UE's original Registration Request capabilities byte-for-byte.
pub fn verify_smc_capabilities(sent_ue_sec_cap: &[u8], echoed_smc_sec_cap: &[u8]) -> bool {
    !sent_ue_sec_cap.is_empty() && sent_ue_sec_cap == echoed_smc_sec_cap
}

/// A.8: K_NASenc / K_NASint = 128 least significant bits of the KDF output.
pub fn k_nas(k_amf: &[u8; 32], key_type: NasKeyType, algorithm_id: u8) -> [u8; 16] {
    let out = kdf(k_amf, 0x69, &[&[key_type as u8], &[algorithm_id]]);
    out[16..].try_into().unwrap()
}

/// A.10: NH = KDF(K_AMF, FC = 0x6F, P0 = SYNC-input). SYNC-input is the newly
/// derived K_gNB for the first NH and the previous NH afterwards.
pub fn nh(k_amf: &[u8; 32], sync_input: &[u8; 32]) -> [u8; 32] {
    kdf(k_amf, 0x6f, &[sync_input])
}

/// The NH chain of TS 33.501 §6.9.2.1.1: the next hop NCC increases by one
/// (modulo 8) per derivation; NCC = 0 is the initial K_gNB.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NhChain {
    k_amf: [u8; 32],
    sync: [u8; 32],
    ncc: u8,
}

impl NhChain {
    /// Start a chain from K_AMF and the initial K_gNB (NCC = 0).
    pub fn new(k_amf: [u8; 32], initial_k_gnb: [u8; 32]) -> Self {
        Self { k_amf, sync: initial_k_gnb, ncc: 0 }
    }

    /// NCC of the most recently derived NH (0 before the first derivation).
    pub fn ncc(&self) -> u8 {
        self.ncc
    }

    /// Derive the next NH; returns (NCC, NH).
    pub fn next_hop(&mut self) -> (u8, [u8; 32]) {
        let n = nh(&self.k_amf, &self.sync);
        self.sync = n;
        self.ncc = (self.ncc + 1) & 7;
        (self.ncc, n)
    }
}

fn pci_arfcn_kdf(key: &[u8; 32], fc: u8, pci: u16, arfcn_dl: u32) -> [u8; 32] {
    let a = arfcn_dl.to_be_bytes();
    kdf(key, fc, &[&pci.to_be_bytes(), &a[1..]])
}

/// A.11: K_NG-RAN* for a target gNB. `key` is the current K_gNB for a
/// horizontal derivation (NCC unchanged) or the fresh NH for a vertical one
/// (NCC increased); `arfcn_dl` is the 24-bit SSB ARFCN of the target PCell.
pub fn k_ng_ran_star(key: &[u8; 32], pci: u16, arfcn_dl: u32) -> [u8; 32] {
    pci_arfcn_kdf(key, 0x70, pci, arfcn_dl)
}

/// A.11, horizontal key derivation (from the current K_gNB).
pub fn k_gnb_star_horizontal(k_gnb: &[u8; 32], pci: u16, arfcn_dl: u32) -> [u8; 32] {
    k_ng_ran_star(k_gnb, pci, arfcn_dl)
}

/// A.11, vertical key derivation (from a fresh NH).
pub fn k_gnb_star_vertical(nh: &[u8; 32], pci: u16, earfcn_dl: u32) -> [u8; 32] {
    k_ng_ran_star(nh, pci, earfcn_dl)
}

/// A.12: K_NG-RAN* for a target ng-eNB (EARFCN-DL as the frequency).
pub fn k_ng_ran_star_enb(key: &[u8; 32], pci: u16, earfcn_dl: u32) -> [u8; 32] {
    pci_arfcn_kdf(key, 0x71, pci, earfcn_dl)
}

/// A.13: K_AMF' = KDF(K_AMF, 0x72, DIRECTION, COUNT). Handover: DIRECTION =
/// 0x01 and COUNT = downlink NAS COUNT; idle mobility: DIRECTION = 0x00 and
/// COUNT = uplink NAS COUNT of the Registration Request.
pub fn k_amf_prime(k_amf: &[u8; 32], direction: u8, count: u32) -> [u8; 32] {
    kdf(k_amf, 0x72, &[&[direction], &count.to_be_bytes()])
}

/// A.14.1: K'ASME from K_AMF, idle mode mobility (uplink NAS COUNT).
pub fn k_asme_prime_idle(k_amf: &[u8; 32], uplink_nas_count: u32) -> [u8; 32] {
    kdf(k_amf, 0x73, &[&uplink_nas_count.to_be_bytes()])
}

/// A.14.2: K'ASME from K_AMF at handover (downlink NAS COUNT).
pub fn k_asme_prime_handover(k_amf: &[u8; 32], downlink_nas_count: u32) -> [u8; 32] {
    kdf(k_amf, 0x74, &[&downlink_nas_count.to_be_bytes()])
}

/// A.15.1: K_AMF' from K_ASME, idle mode mobility.
pub fn k_amf_prime_from_asme_idle(k_asme: &[u8; 32], uplink_nas_count: u32) -> [u8; 32] {
    kdf(k_asme, 0x75, &[&uplink_nas_count.to_be_bytes()])
}

/// A.15.2: K_AMF' from K_ASME at handover (NH value).
pub fn k_amf_prime_from_asme_handover(k_asme: &[u8; 32], nh: &[u8; 32]) -> [u8; 32] {
    kdf(k_asme, 0x76, &[nh])
}

/// A.16: K_SN for dual connectivity from K_gNB (or K_eNB) and the SN counter.
pub fn k_sn(k_master: &[u8; 32], sn_counter: u16) -> [u8; 32] {
    kdf(k_master, 0x79, &[&sn_counter.to_be_bytes()])
}

/// CK' and IK' (TS 33.501 A.3 using TS 33.402 A.2): KDF over CK || IK with
/// FC = 0x20, P0 = access network identity (the serving network name) and
/// P1 = SQN XOR AK; CK' is the first and IK' the last 128 bits of the output.
pub fn ck_ik_prime(ck: &[u8; 16], ik: &[u8; 16], access_network_identity: &[u8], sqn_xor_ak: &[u8; 6]) -> ([u8; 16], [u8; 16]) {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(ck);
    key[16..].copy_from_slice(ik);
    let out = kdf(&key, 0x20, &[access_network_identity, sqn_xor_ak]);
    (out[..16].try_into().unwrap(), out[16..].try_into().unwrap())
}

/// RFC 9048 clause 3.4.1 PRF'(K, S) = T1 | T2 | ... with
/// T1 = HMAC-SHA-256(K, S | 0x01), Ti = HMAC-SHA-256(K, T(i-1) | S | i).
pub fn prf_prime(key: &[u8; 32], s: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 32);
    let mut t: Vec<u8> = Vec::new();
    let mut i = 1u8;
    while out.len() < out_len {
        let mut m = t.clone();
        m.extend_from_slice(s);
        m.push(i);
        t = hmac_sha256(key, &m).to_vec();
        out.extend_from_slice(&t);
        i += 1;
    }
    out.truncate(out_len);
    out
}

/// EAP-AKA' key material derived from MK (RFC 9048 clause 3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EapAkaPrimeKeys {
    pub k_encr: [u8; 16],
    pub k_aut: [u8; 32],
    pub k_re: [u8; 32],
    pub msk: [u8; 64],
    pub emsk: [u8; 64],
}

/// MK = PRF'(IK' | CK', "EAP-AKA'" | Identity), split into K_encr (128 bits),
/// K_aut (256), K_re (256), MSK (512) and EMSK (512).
pub fn eap_aka_prime_keys(ck_prime: &[u8; 16], ik_prime: &[u8; 16], identity: &[u8]) -> EapAkaPrimeKeys {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(ik_prime);
    key[16..].copy_from_slice(ck_prime);
    let mut s = b"EAP-AKA'".to_vec();
    s.extend_from_slice(identity);
    let mk = prf_prime(&key, &s, 208);
    EapAkaPrimeKeys {
        k_encr: mk[..16].try_into().unwrap(),
        k_aut: mk[16..48].try_into().unwrap(),
        k_re: mk[48..80].try_into().unwrap(),
        msk: mk[80..144].try_into().unwrap(),
        emsk: mk[144..208].try_into().unwrap(),
    }
}

/// TS 33.501 §6.1.3.1 / Annex F: with EAP-AKA' K_AUSF is the most
/// significant 256 bits of EMSK.
pub fn k_ausf_from_emsk(emsk: &[u8; 64]) -> [u8; 32] {
    emsk[..32].try_into().unwrap()
}

/// TS 33.501 Annex A.17: `SoR-MAC-IAUSF` (`FC = 0x77`, P0 = SoR header, P1 = Counter_SoR, optional P2 = PLMN/AT list).
pub fn sor_mac_iausf(k_ausf: &[u8; 32], sor_header: u8, counter_sor: u16, plmn_list: &[u8]) -> [u8; 16] {
    let hdr = [sor_header];
    let cnt = counter_sor.to_be_bytes();
    let full = if plmn_list.is_empty() {
        kdf(k_ausf, 0x77, &[&hdr, &cnt])
    } else {
        kdf(k_ausf, 0x77, &[&hdr, &cnt, plmn_list])
    };
    full[..16].try_into().unwrap()
}

/// TS 33.501 Annex A.18: `SoR-MAC-IUE` (`FC = 0x78`, P0 = 0x01, P1 = Counter_SoR).
pub fn sor_mac_iue(k_ausf: &[u8; 32], counter_sor: u16) -> [u8; 16] {
    let ack = [0x01u8];
    let cnt = counter_sor.to_be_bytes();
    kdf(k_ausf, 0x78, &[&ack, &cnt])[..16].try_into().unwrap()
}

/// TS 33.501 Annex A.19: `UPU-MAC-IAUSF` (`FC = 0x7B`, P0 = UPU data, P1 = Counter_UPU).
pub fn upu_mac_iausf(k_ausf: &[u8; 32], upu_data: &[u8], counter_upu: u16) -> [u8; 16] {
    let cnt = counter_upu.to_be_bytes();
    kdf(k_ausf, 0x7B, &[upu_data, &cnt])[..16].try_into().unwrap()
}

/// TS 33.501 Annex A.20: `UPU-MAC-IUE` (`FC = 0x7C`, P0 = 0x01, P1 = Counter_UPU).
pub fn upu_mac_iue(k_ausf: &[u8; 32], counter_upu: u16) -> [u8; 16] {
    let ack = [0x01u8];
    let cnt = counter_upu.to_be_bytes();
    kdf(k_ausf, 0x7C, &[&ack, &cnt])[..16].try_into().unwrap()
}

/// TS 33.535 Annex A.2: `K_AKMA` (`FC = 0x80`, P0 = `"AKMA"`, P1 = SUPI).
pub fn k_akma(k_ausf: &[u8; 32], supi: &str) -> [u8; 32] {
    kdf(k_ausf, 0x80, &[b"AKMA", supi.as_bytes()])
}

/// TS 33.535 Annex A.3: `A-TID` (`FC = 0x81`, P0 = `"A-TID"`, P1 = SUPI).
pub fn a_tid(k_ausf: &[u8; 32], supi: &str) -> [u8; 32] {
    kdf(k_ausf, 0x81, &[b"A-TID", supi.as_bytes()])
}

/// TS 33.535 Annex A.4: `K_AF` (`FC = 0x82`, P0 = AF_ID).
pub fn k_af(k_akma: &[u8; 32], af_id: &[u8]) -> [u8; 32] {
    kdf(k_akma, 0x82, &[af_id])
}

/// TS 33.501 §6.1.3 / key refresh: derive refreshed `K_AUSF'` from `(K_AUSF, counter)`.
pub fn k_ausf_refresh(k_ausf: &[u8; 32], counter: u32) -> [u8; 32] {
    kdf(k_ausf, 0x6A, &[&counter.to_be_bytes()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::milenage::{derive_opc, milenage};

    fn h<const N: usize>(s: &str) -> [u8; N] {
        let v: Vec<u8> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
        v.try_into().unwrap()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn serving_network_name_pads_two_digit_mnc() {
        assert_eq!(serving_network_name("001", "01"), "5G:mnc001.mcc001.3gppnetwork.org");
    }

    #[test]
    fn hmac_sha256_rfc4231_case_2() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    /// Key hierarchy from TS 35.208 test set 1 inputs; expected values were
    /// computed independently with Python's hmac/hashlib from the Annex A
    /// formulas (see tools/kdf5g_reference.py).
    #[test]
    fn key_hierarchy_matches_reference() {
        let k = h("465b5ce8b199b49faa5f0a2ee238a6bc");
        let opc = derive_opc(&k, &h("cdc202d5123e20f62b6d676ac72cb318"));
        let rand = h("23553cbe9637a89d218ae64dae47bf35");
        let sqn = h("ff9bb4d0b607");
        let amf = h("b9b9");
        let v = milenage(&k, &opc, &rand, &sqn, &amf);
        let snn = serving_network_name("001", "01");
        let sx = sqn_xor_ak(&sqn, &v.ak);
        let kausf = k_ausf(&v, &snn, &sx);
        let rs = res_star(&v, &snn, &rand);
        let kseaf = k_seaf(&kausf, &snn);
        let kamf = k_amf(&kseaf, "001010000000001", &[0, 0]);
        let line = format!(
            "autn={} kausf={} res*={} hres*={} kseaf={} kamf={} knasint2={} knasenc0={}",
            hex(&autn(&sqn, &amf, &v)),
            hex(&kausf),
            hex(&rs),
            hex(&h_res_star(&rand, &rs)),
            hex(&kseaf),
            hex(&kamf),
            hex(&k_nas(&kamf, NasKeyType::Integrity, 2)),
            hex(&k_nas(&kamf, NasKeyType::Encryption, 0)),
        );
        let kgnb = k_gnb(&kamf, 0);
        let line = format!(
            "{line} kgnb={} krrcint2={} kupenc2={}",
            hex(&kgnb),
            hex(&k_as(&kgnb, AsKeyType::RrcIntegrity, 2)),
            hex(&k_as(&kgnb, AsKeyType::UpEncryption, 2)),
        );
        println!("{line}");
        assert_eq!(line, include_str!("../tests/data/kdf5g_reference.txt").trim());
    }
}

#[cfg(test)]
mod wp02_tests {
    use super::*;
    use crate::crypto::testutil::{hex, records, unhex};

    fn a32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    fn a16(s: &str) -> [u8; 16] {
        unhex(s).try_into().unwrap()
    }

    const REF: &str = include_str!("../tests/data/wp02_reference.txt");

    fn rec(kind: &str) -> Vec<crate::crypto::testutil::Record> {
        records(REF).into_iter().filter(|r| r.kind == kind).collect()
    }

    /// Mobility KDFs against tools/crypto_reference.py (independent Python).
    #[test]
    fn mobility_kdfs_match_python_reference() {
        let r = &rec("nh")[0];
        let k_amf = a32(&r["k_amf"]);
        let mut chain = NhChain::new(k_amf, a32(&r["k_gnb"]));
        assert_eq!(chain.ncc(), 0);
        for (ncc, key) in [(1, "nh1"), (2, "nh2"), (3, "nh3")] {
            let (n, h) = chain.next_hop();
            assert_eq!(n, ncc);
            assert_eq!(hex(&h), r[key]);
        }
        // NCC wraps modulo 8.
        for _ in 0..5 {
            chain.next_hop();
        }
        assert_eq!(chain.ncc(), 0);

        let r = &rec("kgnbstar")[0];
        let key = a32(&r["key"]);
        let (pci, arfcn) = (r["pci"].parse().unwrap(), r["arfcn"].parse().unwrap());
        assert_eq!(hex(&k_ng_ran_star(&key, pci, arfcn)), r["out"]);
        assert_eq!(hex(&k_gnb_star_horizontal(&key, pci, arfcn)), r["out"]);
        assert_eq!(hex(&k_gnb_star_vertical(&key, pci, arfcn)), r["out"]);
        assert_eq!(hex(&k_ng_ran_star_enb(&key, pci, arfcn)), r["enb"]);

        let r = &rec("kamfprime")[0];
        let k = a32(&r["k_amf"]);
        assert_eq!(hex(&k_amf_prime(&k, 1, 0x1234)), r["ho"]);
        assert_eq!(hex(&k_amf_prime(&k, 0, 0x00ab_cdef)), r["idle"]);

        let r = &rec("interwork")[0];
        let (k, nh_in) = (a32(&r["k"]), a32(&rec("nh")[0]["k_gnb"]));
        assert_eq!(hex(&k_asme_prime_idle(&k, 7)), r["asme_idle"]);
        assert_eq!(hex(&k_asme_prime_handover(&k, 9)), r["asme_ho"]);
        assert_eq!(hex(&k_amf_prime_from_asme_idle(&k, 7)), r["amf_idle"]);
        assert_eq!(hex(&k_amf_prime_from_asme_handover(&k, &nh_in)), r["amf_ho"]);
        assert_eq!(hex(&k_sn(&nh_in, 513)), r["ksn"]);
    }

    #[test]
    fn eap_aka_prime_matches_python_reference() {
        let r = &rec("eapakap")[0];
        let (ck, ik, sx) = (a16(&r["ck"]), a16(&r["ik"]), unhex(&r["sqnak"]));
        let (ckp, ikp) = ck_ik_prime(&ck, &ik, &unhex(&r["nn"]), &sx.try_into().unwrap());
        assert_eq!(hex(&ckp), r["ckp"]);
        assert_eq!(hex(&ikp), r["ikp"]);
        let k = eap_aka_prime_keys(&ckp, &ikp, &unhex(&r["identity"]));
        assert_eq!(hex(&k.k_encr), r["k_encr"]);
        assert_eq!(hex(&k.k_aut), r["k_aut"]);
        assert_eq!(hex(&k.k_re), r["k_re"]);
        assert_eq!(hex(&k.msk), r["msk"]);
        assert_eq!(hex(&k.emsk), r["emsk"]);
        assert_eq!(k_ausf_from_emsk(&k.emsk).to_vec(), k.emsk[..32].to_vec());
    }

    /// RFC 9048 Appendix D (MILENAGE test set 19 of TS 35.208): CK', IK',
    /// K_encr, K_aut, K_re, MSK and EMSK for network names "WLAN" (case 1)
    /// and "HRPD" (case 2, the portion the RFC text provides: CK', IK',
    /// K_encr and the first 20 octets of K_aut).
    #[test]
    fn rfc9048_appendix_d_cases_1_and_2() {
        let ms = records(include_str!("../tests/data/wp02_milenage_ts35208.txt"));
        let set19 = ms.iter().find(|r| r["set"] == "19").unwrap();
        // The RFC's CK/IK/RAND are TS 35.208 set 19's f3/f4/RAND.
        let ck = a16("5349fbe098649f948f5d2e973a81c00f");
        let ik = a16("9744871ad32bf9bbd1dd5ce54e3e2e5a");
        assert_eq!(set19["f3"], hex(&ck));
        assert_eq!(set19["f4"], hex(&ik));
        assert_eq!(set19["rand"], "81e92b6c0ee0e12ebceba8d92a99dfa5");
        let sx: [u8; 6] = unhex("bb52e91c747a").try_into().unwrap(); // AUTN[0..6]
        let identity = b"0555444333222111";

        let (ckp, ikp) = ck_ik_prime(&ck, &ik, b"WLAN", &sx);
        assert_eq!(hex(&ckp), "0093962d0dd84aa5684b045c9edffa04");
        assert_eq!(hex(&ikp), "ccfc230ca74fcc96c0a5d61164f5a76c");
        let k = eap_aka_prime_keys(&ckp, &ikp, identity);
        assert_eq!(hex(&k.k_encr), "766fa0a6c317174b812d52fbcd11a179");
        assert_eq!(hex(&k.k_aut), "0842ea722ff6835bfa2032499fc3ec23c2f0e388b4f07543ffc677f1696d71ea");
        assert_eq!(hex(&k.k_re), "cf83aa8bc7e0aced892acc98e76a9b2095b558c7795c7094715cb3393aa7d17a");
        assert_eq!(
            hex(&k.msk),
            "67c42d9aa56c1b79e295e3459fc3d187d42be0bf818d3070e362c5e967a4d544e8ecfe19358ab3039aff03b7c930588c055babee58a02650b067ec4e9347c75a"
        );
        assert_eq!(
            hex(&k.emsk),
            "f861703cd775590e16c7679ea387 4ada866311de290764d760cf76df647ea01c313f69924bdd7650ca9bac141ea075c4ef9e8029c0e290cdbad5638b63bc23fb"
                .replace(' ', "")
        );

        let (ckp, ikp) = ck_ik_prime(&ck, &ik, b"HRPD", &sx);
        assert_eq!(hex(&ckp), "3820f0277fa5f77732b1fb1d90c1a0da");
        assert_eq!(hex(&ikp), "db94a0ab557ef6c9ab48619ca05b9a9f");
        let k = eap_aka_prime_keys(&ckp, &ikp, identity);
        assert_eq!(hex(&k.k_encr), "05ad73ac915fce89ac77e1520d82187b");
        assert_eq!(hex(&k.k_aut[..20]), "5b4acaef62c6ebb8882b2f3d534c4b35277337a0");
    }

    #[test]
    fn prf_prime_lengths_and_chaining() {
        let key = [9u8; 32];
        let a = prf_prime(&key, b"seed", 100);
        assert_eq!(a.len(), 100);
        // T1 = HMAC(K, S | 0x01); T2 = HMAC(K, T1 | S | 0x02).
        let t1 = hmac_sha256(&key, b"seed\x01");
        assert_eq!(&a[..32], &t1);
        let mut m = t1.to_vec();
        m.extend_from_slice(b"seed\x02");
        assert_eq!(&a[32..64], &hmac_sha256(&key, &m));
        assert_eq!(prf_prime(&key, b"seed", 40), a[..40].to_vec());
    }

    #[test]
    fn sor_upu_akma_and_k_ausf_refresh_derivations() {
        let k_ausf = [0x42u8; 32];
        let sor_n = sor_mac_iausf(&k_ausf, 0x01, 1, &[0x00, 0xf1, 0x10]);
        let sor_u = sor_mac_iue(&k_ausf, 1);
        assert_ne!(sor_n, sor_u);
        assert_ne!(sor_mac_iausf(&k_ausf, 0x01, 2, &[0x00, 0xf1, 0x10]), sor_n);

        let upu_n = upu_mac_iausf(&k_ausf, b"upu-data", 1);
        let upu_u = upu_mac_iue(&k_ausf, 1);
        assert_ne!(upu_n, upu_u);

        let kakma = k_akma(&k_ausf, "imsi-001010000000001");
        let atid = a_tid(&k_ausf, "imsi-001010000000001");
        let kaf = k_af(&kakma, b"af.sw.local");
        assert_ne!(kakma, atid);
        assert_ne!(kaf, kakma);
        assert_ne!(k_ausf_refresh(&k_ausf, 1), k_ausf_refresh(&k_ausf, 2));
    }
}
