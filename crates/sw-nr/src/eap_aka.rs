//! EAP-AKA' codec (RFC 3748 header, RFC 4187 attributes, RFC 9048) shared by the AUSF (`sw_fabric::nf::ausf::eap`, a
//! re-export of this module) and the UE's EAP-AKA' primary authentication (TS 33.501 V19.7.0 6.1.3.1, [`peer_challenge`]).
//! no_std + alloc: the modem firmware runs the UE NAS.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::crypto::{ct_eq, hmac_sha256};

pub const REQUEST: u8 = 1;
pub const RESPONSE: u8 = 2;
pub const SUCCESS: u8 = 3;
pub const FAILURE: u8 = 4;
pub const TYPE_AKA_PRIME: u8 = 50;
pub const ST_CHALLENGE: u8 = 1;
pub const ST_AUTH_REJECT: u8 = 2;
pub const ST_SYNC_FAILURE: u8 = 4;
pub const ST_CLIENT_ERROR: u8 = 14;
pub const AT_RAND: u8 = 1;
pub const AT_AUTN: u8 = 2;
pub const AT_RES: u8 = 3;
pub const AT_AUTS: u8 = 4;
pub const AT_MAC: u8 = 11;
pub const AT_KDF_INPUT: u8 = 23;
pub const AT_KDF: u8 = 24;
/// AT_CLIENT_ERROR_CODE (RFC 4187 10.20): 0 = unable to process packet.
pub const AT_CLIENT_ERROR_CODE: u8 = 22;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub code: u8,
    pub id: u8,
    pub ty: u8,
    pub subtype: u8,
    pub attrs: Vec<(u8, Vec<u8>)>,
}

impl Packet {
    pub fn attr(&self, t: u8) -> Option<&[u8]> {
        self.attrs.iter().find(|(a, _)| *a == t).map(|(_, v)| v.as_slice())
    }
}

/// Identity used in MK = PRF'(IK'|CK', "EAP-AKA'"|Identity). TS 33.501 V19.7.0 Annex F.3: for a full EAP-AKA'
/// authentication with AT_KDF = 1 and an AT_KDF_INPUT starting with "5G:", the Identity is the IMSI of clause 2.2
/// of TS 23.003 when the SUPI type is IMSI (the digit string, not the SBI form "imsi-<digits>"), and the NAI of
/// TS 23.003 28.7.2 when the SUPI type is a network specific identifier ("nai-<nai>" in the SBI form), whatever
/// identity (SUCI) the EAP exchange carried.
pub fn identity_for_mk(supi: &str) -> Vec<u8> {
    let bare = supi.strip_prefix("imsi-").or_else(|| supi.strip_prefix("nai-")).unwrap_or(supi);
    bare.as_bytes().to_vec()
}

pub fn parse(p: &[u8]) -> Option<Packet> {
    if p.len() < 4 || usize::from(u16::from_be_bytes([p[2], p[3]])) != p.len() {
        return None;
    }
    if p[0] == SUCCESS || p[0] == FAILURE {
        return (p.len() == 4).then(|| Packet { code: p[0], id: p[1], ty: 0, subtype: 0, attrs: vec![] });
    }
    if p.len() < 8 || p[4] != TYPE_AKA_PRIME {
        return None;
    }
    let mut attrs = Vec::new();
    let mut i = 8;
    while i < p.len() {
        let len = usize::from(*p.get(i + 1)?) * 4;
        if len == 0 || i + len > p.len() {
            return None;
        }
        attrs.push((p[i], p[i + 2..i + len].to_vec()));
        i += len;
    }
    Some(Packet { code: p[0], id: p[1], ty: p[4], subtype: p[5], attrs })
}

fn header(code: u8, id: u8, subtype: u8) -> Vec<u8> {
    vec![code, id, 0, 0, TYPE_AKA_PRIME, subtype, 0, 0]
}

fn attr_fixed(out: &mut Vec<u8>, t: u8, reserved_then: &[u8]) {
    let len = (2 + 2 + reserved_then.len()) / 4;
    out.extend_from_slice(&[t, len as u8, 0, 0]);
    out.extend_from_slice(reserved_then);
}

fn set_len(o: &mut [u8]) {
    let l = o.len() as u16;
    o[2..4].copy_from_slice(&l.to_be_bytes());
}

fn finish_with_mac(mut out: Vec<u8>, k_aut: &[u8; 32]) -> Vec<u8> {
    let mac_at = out.len();
    out.extend_from_slice(&[AT_MAC, 5, 0, 0]);
    out.extend_from_slice(&[0; 16]);
    set_len(&mut out);
    let mac = hmac_sha256(k_aut, &out);
    out[mac_at + 4..mac_at + 20].copy_from_slice(&mac[..16]);
    out
}

/// EAP-Request/AKA'-Challenge with AT_RAND, AT_AUTN, AT_KDF (1), AT_KDF_INPUT (network name), AT_MAC.
pub fn build_challenge(id: u8, rand: &[u8; 16], autn: &[u8; 16], network_name: &str, k_aut: &[u8; 32]) -> Vec<u8> {
    let mut o = header(REQUEST, id, ST_CHALLENGE);
    attr_fixed(&mut o, AT_RAND, rand);
    attr_fixed(&mut o, AT_AUTN, autn);
    o.extend_from_slice(&[AT_KDF, 1, 0, 1]);
    let nn = network_name.as_bytes();
    let padded = nn.len().div_ceil(4) * 4;
    o.extend_from_slice(&[AT_KDF_INPUT, ((4 + padded) / 4) as u8]);
    o.extend_from_slice(&(nn.len() as u16).to_be_bytes());
    o.extend_from_slice(nn);
    o.resize(o.len() + padded - nn.len(), 0);
    finish_with_mac(o, k_aut)
}

/// EAP-Response/AKA'-Challenge with AT_RES and AT_MAC (the UE side).
pub fn build_response(id: u8, res: &[u8], k_aut: &[u8; 32]) -> Vec<u8> {
    let mut o = header(RESPONSE, id, ST_CHALLENGE);
    let padded = res.len().div_ceil(4) * 4;
    o.extend_from_slice(&[AT_RES, ((4 + padded) / 4) as u8]);
    o.extend_from_slice(&((res.len() * 8) as u16).to_be_bytes());
    o.extend_from_slice(res);
    o.resize(o.len() + padded - res.len(), 0);
    finish_with_mac(o, k_aut)
}

/// EAP-Response/AKA'-Synchronization-Failure with AT_AUTS (no MAC, RFC 9048 / RFC 4187 9.6).
pub fn build_sync_failure(id: u8, auts: &[u8; 14]) -> Vec<u8> {
    let mut o = header(RESPONSE, id, ST_SYNC_FAILURE);
    o.extend_from_slice(&[AT_AUTS, 4]);
    o.extend_from_slice(auts);
    set_len(&mut o);
    o
}

/// EAP-Response/AKA'-Authentication-Reject (RFC 4187 9.5: AUTN rejected by the peer; no attributes).
pub fn build_auth_reject(id: u8) -> Vec<u8> {
    let mut o = header(RESPONSE, id, ST_AUTH_REJECT);
    set_len(&mut o);
    o
}

/// EAP-Response/AKA'-Client-Error with AT_CLIENT_ERROR_CODE 0 (RFC 4187 9.9: e.g. AT_MAC or AT_KDF_INPUT not acceptable).
pub fn build_client_error(id: u8) -> Vec<u8> {
    let mut o = header(RESPONSE, id, ST_CLIENT_ERROR);
    o.extend_from_slice(&[AT_CLIENT_ERROR_CODE, 1, 0, 0]);
    set_len(&mut o);
    o
}

pub fn build_status(code: u8, id: u8) -> Vec<u8> {
    vec![code, id, 0, 4]
}

/// Verify AT_MAC (HMAC-SHA-256-128 over the packet with the MAC value zeroed).
pub fn mac_ok(pkt: &[u8], k_aut: &[u8; 32]) -> bool {
    let Some(p) = parse(pkt) else { return false };
    let Some(mac) = p.attr(AT_MAC) else { return false };
    if mac.len() != 18 {
        return false;
    }
    // locate the attribute in the raw packet
    let mut i = 8;
    while i + 1 < pkt.len() {
        if pkt[i] == AT_MAC {
            let mut z = pkt.to_vec();
            z[i + 4..i + 20].fill(0);
            return ct_eq(&hmac_sha256(k_aut, &z)[..16], &pkt[i + 4..i + 20]);
        }
        i += usize::from(pkt[i + 1]) * 4;
    }
    false
}

/// What the peer (UE) answers to one EAP-Request/AKA'-Challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerOutcome {
    /// EAP-Response/AKA'-Challenge; `k_ausf` = EMSK octets 0..31 (TS 33.501 V19.7.0 6.1.3.1 step 7).
    Response { eap: Vec<u8>, k_ausf: [u8; 32] },
    /// Any other EAP-Response (synchronization failure, authentication reject, client error).
    Reply(Vec<u8>),
}

/// Result of the USIM part of one challenge (the card's AUTHENTICATE, TS 31.102 7.1.2).
pub enum CardResult {
    Success { res: Vec<u8>, ck: [u8; 16], ik: [u8; 16] },
    MacFailure,
    SyncFailure { auts: [u8; 14] },
}

/// The UE side of one EAP-AKA' challenge (RFC 9048 3, TS 33.501 V19.7.0 6.1.3.1 steps 5-7): check AT_KDF = 1 and
/// AT_KDF_INPUT = the UE's serving network name, run the USIM (`card`), derive CK' / IK' and the keys on the SUPI
/// identity (Annex F.3), verify AT_MAC, answer with RES. `None`: not an EAP-AKA' challenge request.
pub fn peer_challenge(req: &[u8], snn: &str, supi_imsi: &str, card: &mut dyn FnMut(&[u8; 16], &[u8; 16]) -> CardResult) -> Option<PeerOutcome> {
    let p = parse(req)?;
    if p.code != REQUEST || p.subtype != ST_CHALLENGE {
        return None;
    }
    let id = p.id;
    let fixed16 = |t: u8| p.attr(t).filter(|v| v.len() == 18).map(|v| <[u8; 16]>::try_from(&v[2..18]).unwrap());
    let (Some(rand), Some(autn)) = (fixed16(AT_RAND), fixed16(AT_AUTN)) else { return Some(PeerOutcome::Reply(build_client_error(id))) };
    // RFC 9048 3.2: KDF 1 only; the network name must be the one the peer expects (TS 33.501 6.1.3.1 step 5, the ME
    // checks it against its own serving network name)
    let kdf_ok = p.attr(AT_KDF).is_some_and(|v| v == [0, 1]);
    let nn = p.attr(AT_KDF_INPUT).and_then(|v| {
        let n = usize::from(u16::from_be_bytes([*v.first()?, *v.get(1)?]));
        v.get(2..2 + n)
    });
    if !kdf_ok || nn != Some(snn.as_bytes()) {
        return Some(PeerOutcome::Reply(build_client_error(id)));
    }
    let (res, ck, ik) = match card(&rand, &autn) {
        CardResult::Success { res, ck, ik } => (res, ck, ik),
        CardResult::MacFailure => return Some(PeerOutcome::Reply(build_auth_reject(id))),
        CardResult::SyncFailure { auts } => return Some(PeerOutcome::Reply(build_sync_failure(id, &auts))),
    };
    let sqn_xor_ak: [u8; 6] = autn[..6].try_into().unwrap();
    let (ckp, ikp) = crate::kdf5g::ck_ik_prime(&ck, &ik, snn.as_bytes(), &sqn_xor_ak);
    let keys = crate::kdf5g::eap_aka_prime_keys(&ckp, &ikp, &identity_for_mk(supi_imsi));
    if !mac_ok(req, &keys.k_aut) {
        return Some(PeerOutcome::Reply(build_client_error(id)));
    }
    Some(PeerOutcome::Response { eap: build_response(id, &res, &keys.k_aut), k_ausf: crate::kdf5g::k_ausf_from_emsk(&keys.emsk) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::milenage::{derive_opc, milenage};

    /// The peer against the network-side builder: RES, AT_MAC both ways, K_AUSF = EMSK[0..32] as the AUSF derives it.
    #[test]
    fn peer_answers_the_network_challenge_and_rejects_tampering() {
        let k = [0x46u8; 16];
        let opc = derive_opc(&k, &[0x11; 16]);
        let rand = [0x23u8; 16];
        let sqn = [0, 0, 0, 0, 0, 7];
        let amf = [0x80, 0];
        let v = milenage(&k, &opc, &rand, &sqn, &amf);
        let mut autn = [0u8; 16];
        for i in 0..6 {
            autn[i] = sqn[i] ^ v.ak[i];
        }
        autn[6..8].copy_from_slice(&amf);
        autn[8..].copy_from_slice(&v.mac_a);
        let snn = "5G:mnc001.mcc001.3gppnetwork.org";
        let supi = "001010000000002";
        let (ckp, ikp) = crate::kdf5g::ck_ik_prime(&v.ck, &v.ik, snn.as_bytes(), &autn[..6].try_into().unwrap());
        let net = crate::kdf5g::eap_aka_prime_keys(&ckp, &ikp, &identity_for_mk(&format!("imsi-{supi}")));
        let ch = build_challenge(9, &rand, &autn, snn, &net.k_aut);
        let mut card = |r: &[u8; 16], _a: &[u8; 16]| {
            let o = milenage(&k, &opc, r, &sqn, &amf);
            CardResult::Success { res: o.res.to_vec(), ck: o.ck, ik: o.ik }
        };
        let Some(PeerOutcome::Response { eap, k_ausf }) = peer_challenge(&ch, snn, supi, &mut card) else { panic!("no response") };
        assert!(mac_ok(&eap, &net.k_aut), "network verifies the peer's AT_MAC");
        let p = parse(&eap).unwrap();
        assert_eq!((p.code, p.id, p.subtype), (RESPONSE, 9, ST_CHALLENGE));
        assert_eq!(&p.attr(AT_RES).unwrap()[2..10], &v.res[..]);
        assert_eq!(k_ausf, crate::kdf5g::k_ausf_from_emsk(&net.emsk));
        // other serving network name, tampered packet, card refusals
        let sub = |o: Option<PeerOutcome>| match o {
            Some(PeerOutcome::Reply(r)) => parse(&r).unwrap().subtype,
            other => panic!("{other:?}"),
        };
        assert_eq!(sub(peer_challenge(&ch, "5G:mnc002.mcc001.3gppnetwork.org", supi, &mut card)), ST_CLIENT_ERROR);
        let mut t = ch.clone();
        t[12] ^= 1;
        assert_eq!(sub(peer_challenge(&t, snn, supi, &mut card)), ST_CLIENT_ERROR, "AT_MAC over the tampered challenge");
        assert_eq!(sub(peer_challenge(&ch, snn, supi, &mut |_, _| CardResult::MacFailure)), ST_AUTH_REJECT);
        assert_eq!(sub(peer_challenge(&ch, snn, supi, &mut |_, _| CardResult::SyncFailure { auts: [5; 14] })), ST_SYNC_FAILURE);
        assert!(peer_challenge(&build_status(SUCCESS, 3), snn, supi, &mut card).is_none());
    }

    #[cfg(feature = "std")]
    #[test]
    fn eap_aka_prime_challenge_and_response_decode_in_tshark() {
        use std::io::Write;
        use std::process::Command;
        if Command::new("tshark").arg("--version").output().is_err() {
            return;
        }
        let k = [0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e, 0xe2, 0x38, 0xa6, 0xbc];
        let op = [0xcd, 0xc2, 0x02, 0xd5, 0x12, 0x3e, 0x20, 0xf6, 0x2b, 0x6d, 0x67, 0x6a, 0xc7, 0x2c, 0xb3, 0x18];
        let opc = derive_opc(&k, &op);
        let rand = [0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d, 0x21, 0x8a, 0xe6, 0x4d, 0xae, 0x47, 0xbf, 0x35];
        let sqn = [0xff, 0x9b, 0xb4, 0xd0, 0xb6, 0x07];
        let amf = [0xb9, 0xb9];
        let v = milenage(&k, &opc, &rand, &sqn, &amf);
        let mut autn = [0u8; 16];
        for i in 0..6 {
            autn[i] = sqn[i] ^ v.ak[i];
        }
        autn[6..8].copy_from_slice(&amf);
        autn[8..].copy_from_slice(&v.mac_a);
        let snn = "5G:mnc001.mcc001.3gppnetwork.org";
        let supi = "001010000000002";
        let (ckp, ikp) = crate::kdf5g::ck_ik_prime(&v.ck, &v.ik, snn.as_bytes(), &autn[..6].try_into().unwrap());
        let net = crate::kdf5g::eap_aka_prime_keys(&ckp, &ikp, &identity_for_mk(&format!("imsi-{supi}")));
        let ch = build_challenge(9, &rand, &autn, snn, &net.k_aut);
        let mut card = |r: &[u8; 16], _a: &[u8; 16]| {
            let o = milenage(&k, &opc, r, &sqn, &amf);
            CardResult::Success { res: o.res.to_vec(), ck: o.ck, ik: o.ik }
        };
        let Some(PeerOutcome::Response { eap: rsp, .. }) = peer_challenge(&ch, snn, supi, &mut card) else { panic!() };

        // Write raw DLT 147 pcap with Challenge + Response and dissect with Wireshark `eap`.
        let pcap_path = std::env::temp_dir().join(format!("eap_aka_oracle_{}.pcap", std::process::id()));
        let mut f = std::fs::File::create(&pcap_path).unwrap();
        // Global header: magic, 2.4, tz=0, sigfigs=0, snaplen=65535, network=147 (USER0)
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        hdr.extend_from_slice(&2u16.to_le_bytes());
        hdr.extend_from_slice(&4u16.to_le_bytes());
        hdr.extend_from_slice(&0i32.to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes());
        hdr.extend_from_slice(&65535u32.to_le_bytes());
        hdr.extend_from_slice(&147u32.to_le_bytes());
        f.write_all(&hdr).unwrap();
        for pkt in [&ch, &rsp] {
            let l = pkt.len() as u32;
            f.write_all(&0u32.to_le_bytes()).unwrap();
            f.write_all(&0u32.to_le_bytes()).unwrap();
            f.write_all(&l.to_le_bytes()).unwrap();
            f.write_all(&l.to_le_bytes()).unwrap();
            f.write_all(pkt).unwrap();
        }
        drop(f);
        let out = Command::new("tshark")
            .args(["-r"])
            .arg(&pcap_path)
            .args([
                "-o",
                r#"uat:user_dlts:"User 0 (DLT=147)","eap","0","","0","""#,
                "-T",
                "fields",
                "-e",
                "eap.code",
                "-e",
                "eap.id",
                "-e",
                "eap.type",
                "-e",
                "_ws.malformed",
            ])
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&pcap_path);
        assert!(out.status.success(), "tshark failed: {}", String::from_utf8_lossy(&out.stderr));
        let txt = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = txt.lines().collect();
        assert_eq!(lines.len(), 2, "expected 2 EAP frames, got: {txt}");
        assert_eq!(lines[0].trim(), "1\t9\t50", "Challenge mismatch: {}", lines[0]);
        assert_eq!(lines[1].trim(), "2\t9\t50", "Response mismatch: {}", lines[1]);
    }
}
