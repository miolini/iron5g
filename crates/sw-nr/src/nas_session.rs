//! 5GMM registration completion, NAS transport, and 5GSM PDU session
//! establishment messages (TS 24.501).
//!
//! 5GMM: Registration Accept (§8.2.7: 5GS registration result, 5G-GUTI,
//! allowed NSSAI), Registration Complete (§8.2.8), UL NAS Transport (§8.2.10)
//! and DL NAS Transport (§8.2.11) with an N1 SM payload container and PDU
//! session ID. 5GSM: PDU Session Establishment Request (§8.3.1: integrity
//! protection maximum data rate, PDU session type) and Accept (§8.3.2:
//! selected type/SSC mode, authorized QoS rules with one match-all rule,
//! session AMBR, PDU address). Other optional IEs are not covered and are
//! rejected on decode rather than skipped silently.

#[allow(unused_imports)]
use crate::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum NasSessionError {
    Truncated,
    WrongHeader,
    WrongMessageType(u8),
    UnknownIe(u8),
    MissingIe(u8),
    InvalidValue,
}

type R<T> = Result<T, NasSessionError>;

const EPD_5GMM: u8 = 0x7e;
const EPD_5GSM: u8 = 0x2e;
pub const MSG_REGISTRATION_ACCEPT: u8 = 0x42;
pub const MSG_REGISTRATION_COMPLETE: u8 = 0x43;
pub const MSG_UL_NAS_TRANSPORT: u8 = 0x67;
pub const MSG_DL_NAS_TRANSPORT: u8 = 0x68;
pub const MSG_PDU_SESSION_EST_REQUEST: u8 = 0xc1;
pub const MSG_PDU_SESSION_EST_ACCEPT: u8 = 0xc2;
const PAYLOAD_N1_SM: u8 = 0x01;

fn get(m: &[u8], i: usize) -> R<u8> {
    m.get(i).copied().ok_or(NasSessionError::Truncated)
}

fn slice(m: &[u8], a: usize, n: usize) -> R<&[u8]> {
    m.get(a..a + n).ok_or(NasSessionError::Truncated)
}

fn mm_header(m: &[u8], t: u8) -> R<()> {
    if get(m, 0)? != EPD_5GMM || get(m, 1)? != 0 {
        return Err(NasSessionError::WrongHeader);
    }
    let got = get(m, 2)?;
    if got != t {
        return Err(NasSessionError::WrongMessageType(got));
    }
    Ok(())
}

// ---------------- Registration ----------------

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Guti {
    pub plmn: [u8; 3],
    pub amf_region_id: u8,
    pub amf_set_id: u16,
    pub amf_pointer: u8,
    pub tmsi: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RegistrationAccept {
    pub guti: Guti,
    /// Allowed S-NSSAIs as (SST, optional SD).
    pub allowed_nssai: Vec<(u8, Option<[u8; 3]>)>,
}

fn encode_guti(g: &Guti) -> Vec<u8> {
    // 5GS mobile identity, type 5G-GUTI (§9.11.3.4): 0xf2 = spare 1111, odd 0, type 010.
    let mut v = vec![0xf2];
    v.extend_from_slice(&g.plmn);
    v.push(g.amf_region_id);
    v.push((g.amf_set_id >> 2) as u8);
    v.push(((g.amf_set_id as u8 & 0x03) << 6) | (g.amf_pointer & 0x3f));
    v.extend_from_slice(&g.tmsi.to_be_bytes());
    v
}

fn decode_guti(v: &[u8]) -> R<Guti> {
    if v.len() != 11 || v[0] & 0x07 != 0x02 {
        return Err(NasSessionError::InvalidValue);
    }
    Ok(Guti {
        plmn: v[1..4].try_into().unwrap(),
        amf_region_id: v[4],
        amf_set_id: (u16::from(v[5]) << 2) | u16::from(v[6] >> 6),
        amf_pointer: v[6] & 0x3f,
        tmsi: u32::from_be_bytes(v[7..11].try_into().unwrap()),
    })
}

fn encode_nssai(list: &[(u8, Option<[u8; 3]>)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (sst, sd) in list {
        match sd {
            None => v.extend_from_slice(&[1, *sst]),
            Some(sd) => {
                v.extend_from_slice(&[4, *sst]);
                v.extend_from_slice(sd);
            }
        }
    }
    v
}

fn decode_nssai(v: &[u8]) -> R<Vec<(u8, Option<[u8; 3]>)>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let n = usize::from(v[i]);
        let s = slice(v, i + 1, n)?;
        out.push(match n {
            1 => (s[0], None),
            4 => (s[0], Some(s[1..4].try_into().unwrap())),
            _ => return Err(NasSessionError::InvalidValue),
        });
        i += 1 + n;
    }
    Ok(out)
}

pub fn encode_registration_accept(a: &RegistrationAccept) -> Vec<u8> {
    let mut m = vec![EPD_5GMM, 0, MSG_REGISTRATION_ACCEPT];
    m.extend_from_slice(&[1, 0x01]); // 5GS registration result: 3GPP access
    let g = encode_guti(&a.guti);
    m.push(0x77);
    m.extend_from_slice(&(g.len() as u16).to_be_bytes());
    m.extend_from_slice(&g);
    let n = encode_nssai(&a.allowed_nssai);
    m.push(0x15);
    m.push(n.len() as u8);
    m.extend_from_slice(&n);
    m
}

pub fn decode_registration_accept(m: &[u8]) -> R<RegistrationAccept> {
    mm_header(m, MSG_REGISTRATION_ACCEPT)?;
    if get(m, 3)? != 1 || get(m, 4)? & 0x07 != 0x01 {
        return Err(NasSessionError::InvalidValue);
    }
    let (mut guti, mut nssai) = (None, None);
    let mut i = 5;
    while i < m.len() {
        match m[i] {
            0x77 => {
                let n = usize::from(u16::from_be_bytes([get(m, i + 1)?, get(m, i + 2)?]));
                guti = Some(decode_guti(slice(m, i + 3, n)?)?);
                i += 3 + n;
            }
            0x15 => {
                let n = usize::from(get(m, i + 1)?);
                nssai = Some(decode_nssai(slice(m, i + 2, n)?)?);
                i += 2 + n;
            }
            iei => return Err(NasSessionError::UnknownIe(iei)),
        }
    }
    Ok(RegistrationAccept {
        guti: guti.ok_or(NasSessionError::MissingIe(0x77))?,
        allowed_nssai: nssai.ok_or(NasSessionError::MissingIe(0x15))?,
    })
}

pub fn encode_registration_complete() -> Vec<u8> {
    vec![EPD_5GMM, 0, MSG_REGISTRATION_COMPLETE]
}

pub fn decode_registration_complete(m: &[u8]) -> R<()> {
    mm_header(m, MSG_REGISTRATION_COMPLETE)
}

// ---------------- NAS transport ----------------

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NasTransport {
    pub pdu_session_id: u8,
    pub n1_sm: Vec<u8>,
    /// UL only: request type "initial request" (1) when present.
    pub initial_request: bool,
    /// UL only: DNN (already length-prefixed labels, e.g. b"\x08internet").
    pub dnn: Option<Vec<u8>>,
}

fn encode_transport(t: u8, x: &NasTransport) -> Vec<u8> {
    let mut m = vec![EPD_5GMM, 0, t, PAYLOAD_N1_SM];
    m.extend_from_slice(&(x.n1_sm.len() as u16).to_be_bytes());
    m.extend_from_slice(&x.n1_sm);
    m.extend_from_slice(&[0x12, x.pdu_session_id]);
    if x.initial_request {
        m.push(0x81);
    }
    if let Some(d) = &x.dnn {
        m.push(0x25);
        m.push(d.len() as u8);
        m.extend_from_slice(d);
    }
    m
}

fn decode_transport(t: u8, m: &[u8]) -> R<NasTransport> {
    mm_header(m, t)?;
    if get(m, 3)? & 0x0f != PAYLOAD_N1_SM {
        return Err(NasSessionError::InvalidValue);
    }
    let n = usize::from(u16::from_be_bytes([get(m, 4)?, get(m, 5)?]));
    let n1_sm = slice(m, 6, n)?.to_vec();
    let mut out = NasTransport { pdu_session_id: 0, n1_sm, initial_request: false, dnn: None };
    let mut psi = None;
    let mut i = 6 + n;
    while i < m.len() {
        match m[i] {
            0x12 => {
                psi = Some(get(m, i + 1)?);
                i += 2;
            }
            b if b >> 4 == 0x8 => {
                out.initial_request = b & 0x07 == 1;
                i += 1;
            }
            0x25 => {
                let l = usize::from(get(m, i + 1)?);
                out.dnn = Some(slice(m, i + 2, l)?.to_vec());
                i += 2 + l;
            }
            iei => return Err(NasSessionError::UnknownIe(iei)),
        }
    }
    out.pdu_session_id = psi.ok_or(NasSessionError::MissingIe(0x12))?;
    Ok(out)
}

pub fn encode_ul_nas_transport(x: &NasTransport) -> Vec<u8> {
    encode_transport(MSG_UL_NAS_TRANSPORT, x)
}
pub fn decode_ul_nas_transport(m: &[u8]) -> R<NasTransport> {
    decode_transport(MSG_UL_NAS_TRANSPORT, m)
}
pub fn encode_dl_nas_transport(x: &NasTransport) -> Vec<u8> {
    encode_transport(MSG_DL_NAS_TRANSPORT, &NasTransport { initial_request: false, dnn: None, ..x.clone() })
}
pub fn decode_dl_nas_transport(m: &[u8]) -> R<NasTransport> {
    decode_transport(MSG_DL_NAS_TRANSPORT, m)
}

// ---------------- 5GSM ----------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PduSessionType {
    Ipv4 = 1,
    Ipv6 = 2,
    Ipv4v6 = 3,
}

fn parse_session_type(v: u8) -> R<PduSessionType> {
    Ok(match v & 0x07 {
        1 => PduSessionType::Ipv4,
        2 => PduSessionType::Ipv6,
        3 => PduSessionType::Ipv4v6,
        _ => return Err(NasSessionError::InvalidValue),
    })
}

fn sm_header(m: &[u8], t: u8) -> R<(u8, u8)> {
    if get(m, 0)? != EPD_5GSM {
        return Err(NasSessionError::WrongHeader);
    }
    let got = get(m, 3)?;
    if got != t {
        return Err(NasSessionError::WrongMessageType(got));
    }
    Ok((m[1], m[2]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PduSessionEstablishmentRequest {
    pub pdu_session_id: u8,
    pub pti: u8,
    pub session_type: PduSessionType,
}

pub fn encode_pdu_session_establishment_request(r: &PduSessionEstablishmentRequest) -> Vec<u8> {
    // Integrity protection maximum data rate: full data rate both ways (0xff 0xff).
    vec![EPD_5GSM, r.pdu_session_id, r.pti, MSG_PDU_SESSION_EST_REQUEST, 0xff, 0xff, 0x90 | r.session_type as u8]
}

pub fn decode_pdu_session_establishment_request(m: &[u8]) -> R<PduSessionEstablishmentRequest> {
    let (psi, pti) = sm_header(m, MSG_PDU_SESSION_EST_REQUEST)?;
    slice(m, 4, 2)?;
    let mut session_type = PduSessionType::Ipv4v6;
    for &b in m.get(6..).unwrap_or(&[]) {
        if b >> 4 == 0x9 {
            session_type = parse_session_type(b)?;
        } else {
            return Err(NasSessionError::UnknownIe(b));
        }
    }
    Ok(PduSessionEstablishmentRequest { pdu_session_id: psi, pti, session_type })
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PduSessionEstablishmentAccept {
    pub pdu_session_id: u8,
    pub pti: u8,
    pub session_type: PduSessionType,
    /// QFI of the single match-all default QoS rule.
    pub qfi: u8,
    /// Session AMBR downlink/uplink in Mbps (unit 0x06 = 1 Mbps).
    pub ambr_dl_mbps: u16,
    pub ambr_ul_mbps: u16,
    /// IPv4 address (session type IPv4) or IPv6 interface identifier.
    pub address: Vec<u8>,
}

pub fn encode_pdu_session_establishment_accept(a: &PduSessionEstablishmentAccept) -> R<Vec<u8>> {
    let addr_len = match a.session_type {
        PduSessionType::Ipv4 => 4,
        PduSessionType::Ipv6 => 8,
        PduSessionType::Ipv4v6 => 12,
    };
    if a.address.len() != addr_len || a.qfi == 0 || a.qfi > 63 {
        return Err(NasSessionError::InvalidValue);
    }
    let mut m = vec![EPD_5GSM, a.pdu_session_id, a.pti, MSG_PDU_SESSION_EST_ACCEPT];
    m.push(0x10 | a.session_type as u8); // SSC mode 1 | selected PDU session type
    // Authorized QoS rules (LV-E): one rule, id 1, "create new QoS rule",
    // default rule, one match-all bidirectional packet filter.
    let rule = [
        0x01, // QoS rule identifier
        0x00, 0x06, // length of QoS rule
        0x31, // op code 001 (create), DQR=1, 1 packet filter
        0x31, // direction 11 (bidirectional), packet filter id 1
        0x01, // packet filter contents length
        0x01, // component type: match-all
        0xff, // precedence
        a.qfi & 0x3f, // segregation 0, QFI
    ];
    m.extend_from_slice(&(rule.len() as u16).to_be_bytes());
    m.extend_from_slice(&rule);
    // Session-AMBR (LV): unit, DL value, unit, UL value.
    m.push(6);
    m.push(0x06);
    m.extend_from_slice(&a.ambr_dl_mbps.to_be_bytes());
    m.push(0x06);
    m.extend_from_slice(&a.ambr_ul_mbps.to_be_bytes());
    // PDU address (TLV, IEI 0x29).
    m.push(0x29);
    m.push(1 + addr_len as u8);
    m.push(a.session_type as u8);
    m.extend_from_slice(&a.address);
    Ok(m)
}

pub fn decode_pdu_session_establishment_accept(m: &[u8]) -> R<PduSessionEstablishmentAccept> {
    let (psi, pti) = sm_header(m, MSG_PDU_SESSION_EST_ACCEPT)?;
    let session_type = parse_session_type(get(m, 4)?)?;
    let rl = usize::from(u16::from_be_bytes([get(m, 5)?, get(m, 6)?]));
    let rules = slice(m, 7, rl)?;
    // Accept exactly the single match-all default rule form we emit.
    if rules.len() != 9 || rules[3] != 0x31 || rules[6] != 0x01 {
        return Err(NasSessionError::InvalidValue);
    }
    let qfi = rules[8] & 0x3f;
    let i = 7 + rl;
    if get(m, i)? != 6 {
        return Err(NasSessionError::InvalidValue);
    }
    let a = slice(m, i + 1, 6)?;
    if a[0] != 0x06 || a[3] != 0x06 {
        return Err(NasSessionError::InvalidValue); // only 1 Mbps units handled
    }
    let ambr_dl_mbps = u16::from_be_bytes([a[1], a[2]]);
    let ambr_ul_mbps = u16::from_be_bytes([a[4], a[5]]);
    let mut address = None;
    let mut j = i + 7;
    while j < m.len() {
        match m[j] {
            0x29 => {
                let n = usize::from(get(m, j + 1)?);
                let v = slice(m, j + 2, n)?;
                if n == 0 || parse_session_type(v[0])? != session_type {
                    return Err(NasSessionError::InvalidValue);
                }
                address = Some(v[1..].to_vec());
                j += 2 + n;
            }
            iei => return Err(NasSessionError::UnknownIe(iei)),
        }
    }
    Ok(PduSessionEstablishmentAccept {
        pdu_session_id: psi,
        pti,
        session_type,
        qfi,
        ambr_dl_mbps,
        ambr_ul_mbps,
        address: address.ok_or(NasSessionError::MissingIe(0x29))?,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn accept() -> RegistrationAccept {
        RegistrationAccept {
            guti: Guti { plmn: [0x00, 0xf1, 0x10], amf_region_id: 2, amf_set_id: 1, amf_pointer: 0, tmsi: 0xc0ffee01 },
            allowed_nssai: vec![(1, None)],
        }
    }

    pub(crate) fn session_accept() -> PduSessionEstablishmentAccept {
        PduSessionEstablishmentAccept {
            pdu_session_id: 1,
            pti: 1,
            session_type: PduSessionType::Ipv4,
            qfi: 9,
            ambr_dl_mbps: 1000,
            ambr_ul_mbps: 500,
            address: vec![10, 45, 0, 2],
        }
    }

    pub(crate) fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn registration_messages_round_trip() {
        let m = encode_registration_accept(&accept());
        assert_eq!(decode_registration_accept(&m).unwrap(), accept());
        decode_registration_complete(&encode_registration_complete()).unwrap();
    }

    #[test]
    fn transport_and_session_messages_round_trip() {
        let req = PduSessionEstablishmentRequest { pdu_session_id: 1, pti: 1, session_type: PduSessionType::Ipv4 };
        let sm = encode_pdu_session_establishment_request(&req);
        assert_eq!(decode_pdu_session_establishment_request(&sm).unwrap(), req);
        let ul = NasTransport { pdu_session_id: 1, n1_sm: sm, initial_request: true, dnn: Some(b"\x08internet".to_vec()) };
        assert_eq!(decode_ul_nas_transport(&encode_ul_nas_transport(&ul)).unwrap(), ul);

        let acc = encode_pdu_session_establishment_accept(&session_accept()).unwrap();
        assert_eq!(decode_pdu_session_establishment_accept(&acc).unwrap(), session_accept());
        let dl = NasTransport { pdu_session_id: 1, n1_sm: acc, initial_request: false, dnn: None };
        assert_eq!(decode_dl_nas_transport(&encode_dl_nas_transport(&dl)).unwrap(), dl);
    }

    #[test]
    fn dump_for_wireshark() {
        let req = PduSessionEstablishmentRequest { pdu_session_id: 1, pti: 1, session_type: PduSessionType::Ipv4 };
        let ul = NasTransport {
            pdu_session_id: 1,
            n1_sm: encode_pdu_session_establishment_request(&req),
            initial_request: true,
            dnn: Some(b"\x08internet".to_vec()),
        };
        let dl = NasTransport {
            pdu_session_id: 1,
            n1_sm: encode_pdu_session_establishment_accept(&session_accept()).unwrap(),
            initial_request: false,
            dnn: None,
        };
        println!("NASHEX {}", hex(&encode_registration_accept(&accept())));
        println!("NASHEX {}", hex(&encode_registration_complete()));
        println!("NASHEX {}", hex(&encode_ul_nas_transport(&ul)));
        println!("NASHEX {}", hex(&encode_dl_nas_transport(&dl)));
    }

    #[test]
    fn rejects_bad_input() {
        let mut a = session_accept();
        a.address = vec![1, 2, 3];
        assert_eq!(encode_pdu_session_establishment_accept(&a), Err(NasSessionError::InvalidValue));
        assert_eq!(decode_registration_complete(&[0x7e, 0, 0x42]), Err(NasSessionError::WrongMessageType(0x42)));
        let mut m = encode_registration_accept(&accept());
        m.push(0x99);
        assert_eq!(decode_registration_accept(&m), Err(NasSessionError::UnknownIe(0x99)));
    }
}
