//! NGAP PDU Session Resource Setup (TS 38.413 section 8.2.1, procedure code 29).
//!
//! Request (AMF to gNB): AMF-UE-NGAP-ID, RAN-UE-NGAP-ID and one
//! PDUSessionResourceSetupItemSUReq whose request transfer carries the UPF's
//! UL NG-U UP TNL information (GTP tunnel), PDU session type (IPv4) and one
//! QoS flow with a non-dynamic 5QI. Response (gNB to AMF): the gNB's DL NG-U
//! UP TNL information and the associated QoS flow. Only the IPv4, single-item,
//! single-QoS-flow subset is encoded; NAS-PDU, aggregate bit rates, security
//! indication, failure lists and the failed-to-setup response are not covered.

use crate::ngap::{AperWriter, NgapCodecError};
use crate::ngap_setup::{AperReader, NgSetupError, Snssai};

pub const PROC_PDU_SESSION_RESOURCE_SETUP: u64 = 29;
const MAX_AMF_UE: u64 = (1 << 40) - 1;

const IE_AMF_UE_NGAP_ID: u16 = 10;
const IE_RAN_UE_NGAP_ID: u16 = 85;
const IE_SETUP_LIST_SU_REQ: u16 = 74;
const IE_SETUP_LIST_SU_RES: u16 = 75;
const IE_FAILED_TO_SETUP_LIST_SU_RES: u16 = 58;
const IE_MODIFY_LIST_MOD_CFM: u16 = 62;
const IE_MODIFY_LIST_MOD_IND: u16 = 63;
pub const PROC_PDU_SESSION_RESOURCE_MODIFY_INDICATION: u64 = 27;
const IE_PDU_SESSION_TYPE: u16 = 134;
const IE_SECURITY_INDICATION: u16 = 138;
const IE_QOS_FLOW_SETUP_REQUEST_LIST: u16 = 136;
const IE_ADDITIONAL_UL_NGU_UP_TNL_INFORMATION: u16 = 126;
const IE_UL_NGU_UP_TNL_INFORMATION: u16 = 139;
const IE_PDU_SESSION_AMBR: u16 = 130;
const IE_UE_AMBR: u16 = 110;
/// BitRate ::= INTEGER (0..4000000000000, ...) (TS 38.413 9.3.1.4), bit/s.
pub const MAX_BIT_RATE: u64 = 4_000_000_000_000;

/// GTP tunnel endpoint (IPv4 transport layer address and TEID).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct GtpTunnel {
    pub address: [u8; 4],
    pub teid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SessionType {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PduSessionResourceSetupRequest {
    pub amf_ue_ngap_id: u64,
    pub ran_ue_ngap_id: u32,
    pub pdu_session_id: u8,
    pub snssai: Snssai,
    /// UPF side of N3 (uplink destination).
    pub ul_tunnel: GtpTunnel,
    /// Further UPF transport addresses for the same TEID (1..=3); the gNB may
    /// send uplink to any of them (Additional UL NG-U UP TNL Information).
    pub additional_ul_tunnels: Vec<GtpTunnel>,
    pub session_type: SessionType,
    /// 5GSM message for the UE (PDU Session Establishment Accept), if any.
    pub nas_pdu: Option<Vec<u8>>,
    pub qfi: u8,
    pub five_qi: u8,
    /// Security Indication of the transfer (TS 38.413 V19.4.0 9.3.1.27): the UE's UP security policy for the session,
    /// (integrity, confidentiality) protection indication, 0 required / 1 preferred / 2 not-needed. For required / preferred
    /// integrity the encoder adds the Maximum Integrity Protected Data Rate UL as maximum-UE-rate; the decoder does not read it.
    pub security: Option<(u8, u8)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PduSessionResourceSetupResponse {
    pub amf_ue_ngap_id: u64,
    pub ran_ue_ngap_id: u32,
    pub pdu_session_id: u8,
    /// gNB side of N3 (downlink destination).
    pub dl_tunnel: GtpTunnel,
    pub qfi: u8,
    /// Security Result of the transfer (TS 38.413 V19.4.0 9.3.1.59): (integrity, confidentiality) protection result, 0
    /// performed / 1 not-performed. 8.2.1.2: included when the request's Security Indication was "preferred".
    pub security_result: Option<(u8, u8)>,
}

/// (PDU choice, procedure code) of an NGAP PDU: 0 initiating, 1 successful,
/// 2 unsuccessful outcome.
pub fn classify(pdu: &[u8]) -> Option<(u8, u8)> {
    if pdu.len() < 2 || pdu[0] & 0x80 != 0 {
        return None;
    }
    Some(((pdu[0] >> 5) & 3, pdu[1])) // procedure code is octet-aligned
}

fn int(v: u64, upper: u64) -> Vec<u8> {
    let mut w = AperWriter::default();
    w.constrained(v, upper);
    w.finish()
}

fn container(ies: &[(u16, u8, Vec<u8>)]) -> Result<Vec<u8>, NgSetupError> {
    let mut b = AperWriter::default();
    b.bit(false);
    b.align();
    b.constrained(ies.len() as u64, 65_535);
    for (id, c, v) in ies {
        b.constrained(u64::from(*id), 65_535);
        b.bits(u64::from(*c), 2);
        b.open_type(v).map_err(|e: NgapCodecError| NgSetupError::Codec(e))?;
    }
    Ok(b.finish())
}

fn wrap(choice: u64, crit: u64, ies: &[(u16, u8, Vec<u8>)]) -> Result<Vec<u8>, NgSetupError> {
    wrap_proc(PROC_PDU_SESSION_RESOURCE_SETUP, choice, crit, ies)
}

fn wrap_proc(proc_code: u64, choice: u64, crit: u64, ies: &[(u16, u8, Vec<u8>)]) -> Result<Vec<u8>, NgSetupError> {
    let body = container(ies)?;
    let mut p = AperWriter::default();
    p.bit(false);
    p.bits(choice, 2);
    p.constrained(proc_code, 255);
    p.bits(crit, 2);
    p.open_type(&body)?;
    Ok(p.finish())
}

/// UPTransportLayerInformation CHOICE { gTPTunnel, choice-Extensions }.
fn put_up_tnl(w: &mut AperWriter, t: &GtpTunnel) {
    w.bit(false); // CHOICE index: gTPTunnel
    w.bit(false); // GTPTunnel extension marker
    w.bit(false); // iE-Extensions absent
    w.bit(false); // TransportLayerAddress extension marker
    w.constrained(31, 159); // BIT STRING (SIZE(1..160)): 32 bits
    w.octets(&t.address);
    w.octets(&t.teid.to_be_bytes());
}

fn get_up_tnl(r: &mut AperReader) -> Result<GtpTunnel, NgSetupError> {
    if r.bit()? || r.bit()? || r.bit()? || r.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    if r.constrained(159)? != 31 {
        return Err(NgSetupError::InvalidValue); // only IPv4 addresses
    }
    let address: [u8; 4] = r.octets(4)?.try_into().unwrap();
    let teid = u32::from_be_bytes(r.octets(4)?.try_into().unwrap());
    Ok(GtpTunnel { address, teid })
}

fn put_snssai(w: &mut AperWriter, s: &Snssai) {
    w.bit(false);
    w.bit(s.sd.is_some());
    w.bit(false);
    w.bits(u64::from(s.sst), 8);
    if let Some(sd) = s.sd {
        w.octets(&sd);
    }
}

fn get_snssai(r: &mut AperReader) -> Result<Snssai, NgSetupError> {
    r.no_ext()?;
    let has_sd = r.bit()?;
    if r.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    let sst = r.bits(8)? as u8;
    let sd = if has_sd { Some(r.octets(3)?.try_into().unwrap()) } else { None };
    Ok(Snssai { sst, sd })
}

fn amf_ue(v: u64) -> Result<(u16, u8, Vec<u8>), NgSetupError> {
    if v > MAX_AMF_UE {
        return Err(NgSetupError::InvalidValue);
    }
    Ok((IE_AMF_UE_NGAP_ID, 0, int(v, MAX_AMF_UE)))
}

pub fn encode_pdu_session_resource_setup_request(m: &PduSessionResourceSetupRequest) -> Result<Vec<u8>, NgSetupError> {
    encode_pdu_session_resource_setup_request_ambr(m, None)
}

/// PDUSessionAggregateMaximumBitRate (TS 38.413 9.3.4.2 request transfer IE 130, 9.3.1.5): SEQUENCE { DL BitRate, UL BitRate, ... }.
fn put_session_ambr(dl: u64, ul: u64) -> Result<Vec<u8>, NgSetupError> {
    if dl > MAX_BIT_RATE || ul > MAX_BIT_RATE {
        return Err(NgSetupError::InvalidValue);
    }
    let mut w = AperWriter::default();
    w.bit(false); // SEQUENCE extension marker
    w.bit(false); // iE-Extensions absent
    for v in [dl, ul] {
        w.bit(false); // BitRate extension marker
        w.constrained(v, MAX_BIT_RATE);
    }
    Ok(w.finish())
}

fn get_session_ambr(v: &[u8]) -> Result<(u64, u64), NgSetupError> {
    let mut r = AperReader::new(v);
    r.no_ext()?;
    if r.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    let mut out = [0u64; 2];
    for o in &mut out {
        r.no_ext()?;
        let width = 64 - MAX_BIT_RATE.leading_zeros() as usize;
        let max_octets = width.div_ceil(8);
        let len_bits = (usize::BITS - (max_octets - 1).leading_zeros()) as usize;
        let n = r.bits(len_bits)? as usize + 1;
        *o = r.octets(n)?.iter().fold(0, |a, &x| (a << 8) | u64::from(x));
        if *o > MAX_BIT_RATE {
            return Err(NgSetupError::InvalidValue);
        }
    }
    Ok((out[0], out[1]))
}

/// As [`encode_pdu_session_resource_setup_request`], with the PDU session AMBR `(DL, UL)` in bit/s when given.
pub fn encode_pdu_session_resource_setup_request_ambr(m: &PduSessionResourceSetupRequest, session_ambr: Option<(u64, u64)>) -> Result<Vec<u8>, NgSetupError> {
    encode_pdu_session_resource_setup_request_ambrs(m, session_ambr, None)
}

/// As above, also with the UE aggregate maximum bit rate `(DL, UL)` bit/s (message IE 110, TS 38.413 9.3.1.58; same SEQUENCE layout as
/// the session AMBR, criticality ignore).
pub fn encode_pdu_session_resource_setup_request_ambrs(m: &PduSessionResourceSetupRequest, session_ambr: Option<(u64, u64)>, ue_ambr: Option<(u64, u64)>) -> Result<Vec<u8>, NgSetupError> {
    if m.qfi > 63 {
        return Err(NgSetupError::InvalidValue);
    }
    // PDUSessionResourceSetupRequestTransfer
    let mut ul = AperWriter::default();
    put_up_tnl(&mut ul, &m.ul_tunnel);
    let mut ty = AperWriter::default();
    ty.bit(false); // extension marker
    ty.bits(if m.session_type == SessionType::Ipv6 { 1 } else { 0 }, 3);
    let mut qos = AperWriter::default();
    qos.constrained(0, 63); // one QoS flow
    qos.bit(false); // item extension marker
    qos.bit(false); // e-RAB-ID absent
    qos.bit(false); // iE-Extensions absent
    qos.bit(false); // QosFlowIdentifier extension marker
    qos.constrained(u64::from(m.qfi), 63);
    qos.bit(false); // QosFlowLevelQosParameters extension marker
    qos.bits(0, 4); // gBR, reflective, additional, iE-Extensions absent
    qos.bits(0, 2); // QosCharacteristics: nonDynamic5QI
    qos.bit(false); // NonDynamic5QIDescriptor extension marker
    qos.bits(0, 4); // optional members absent
    qos.bit(false); // FiveQI extension marker
    qos.constrained(u64::from(m.five_qi), 255);
    qos.bit(false); // AllocationAndRetentionPriority extension marker
    qos.bit(false); // iE-Extensions absent
    qos.constrained(8 - 1, 14); // priorityLevelARP = 8
    qos.bit(false); // pre-emptionCapability extension marker
    qos.bit(false); // shall-not-trigger-pre-emption
    qos.bit(false); // pre-emptionVulnerability extension marker
    qos.bit(true); // pre-emptable
    let mut ies = Vec::new();
    if let Some((dl, ulr)) = session_ambr {
        ies.push((IE_PDU_SESSION_AMBR, 0, put_session_ambr(dl, ulr)?));
    }
    ies.push((IE_UL_NGU_UP_TNL_INFORMATION, 0, ul.finish()));
    if !m.additional_ul_tunnels.is_empty() {
        if m.additional_ul_tunnels.len() > 3 {
            return Err(NgSetupError::InvalidListSize);
        }
        let mut add = AperWriter::default();
        add.constrained(m.additional_ul_tunnels.len() as u64 - 1, 2); // SIZE(1..3)
        for t in &m.additional_ul_tunnels {
            add.bit(false); // item extension marker
            add.bit(false); // iE-Extensions absent
            put_up_tnl(&mut add, t);
        }
        ies.push((IE_ADDITIONAL_UL_NGU_UP_TNL_INFORMATION, 0, add.finish()));
    }
    ies.push((IE_PDU_SESSION_TYPE, 0, ty.finish()));
    if let Some((ip, cp)) = m.security {
        // SecurityIndication ::= SEQUENCE { integrityProtectionIndication, confidentialityProtectionIndication,
        // maximumIntegrityProtectedDataRate-UL OPTIONAL, iE-Extensions OPTIONAL, ... }; both indications ENUMERATED
        // { required, preferred, not-needed, ... }. The data rate "shall be present" for required / preferred integrity.
        if ip > 2 || cp > 2 {
            return Err(NgSetupError::InvalidValue);
        }
        let rate = ip != 2;
        let mut s = AperWriter::default();
        s.bit(false); // extension marker
        s.bit(rate); // maximumIntegrityProtectedDataRate-UL
        s.bit(false); // iE-Extensions absent
        s.bit(false);
        s.constrained(u64::from(ip), 2);
        s.bit(false);
        s.constrained(u64::from(cp), 2);
        if rate {
            // MaximumIntegrityProtectedDataRate ::= ENUMERATED { bitrate64kbs, maximum-UE-rate, ... }: maximum-UE-rate (DESIGN:
            // the lab has no subscribed integrity-protected rate)
            s.bit(false);
            s.constrained(1, 1);
        }
        ies.push((IE_SECURITY_INDICATION, 0, s.finish()));
    }
    ies.push((IE_QOS_FLOW_SETUP_REQUEST_LIST, 0, qos.finish()));
    let transfer = container(&ies)?;

    // PDUSessionResourceSetupListSUReq
    let mut list = AperWriter::default();
    list.constrained(0, 255); // SIZE(1..256): one item
    list.bit(false); // item extension marker
    list.bit(m.nas_pdu.is_some()); // pDUSessionNAS-PDU
    list.bit(false); // iE-Extensions absent
    list.constrained(u64::from(m.pdu_session_id), 255);
    if let Some(nas) = &m.nas_pdu {
        list.open_type(nas)?;
    }
    put_snssai(&mut list, &m.snssai);
    list.open_type(&transfer)?;

    let mut msg = vec![
        amf_ue(m.amf_ue_ngap_id)?,
        (IE_RAN_UE_NGAP_ID, 0, int(u64::from(m.ran_ue_ngap_id), u64::from(u32::MAX))),
        (IE_SETUP_LIST_SU_REQ, 0, list.finish()),
    ];
    if let Some((dl, ulr)) = ue_ambr {
        msg.push((IE_UE_AMBR, 1, put_session_ambr(dl, ulr)?));
    }
    wrap(0, 0, &msg)
}

pub fn encode_pdu_session_resource_setup_response(m: &PduSessionResourceSetupResponse) -> Result<Vec<u8>, NgSetupError> {
    if m.qfi > 63 || m.security_result.is_some_and(|(i, c)| i > 1 || c > 1) {
        return Err(NgSetupError::InvalidValue);
    }
    // PDUSessionResourceSetupResponseTransfer (a SEQUENCE, not an IE container)
    let mut t = AperWriter::default();
    t.bit(false); // extension marker
    t.bit(false); // additionalDLQosFlowPerTNLInformation absent
    t.bit(m.security_result.is_some()); // securityResult
    t.bits(0, 2); // qosFlowFailedToSetupList, iE-Extensions absent
    t.bit(false); // QosFlowPerTNLInformation extension marker
    t.bit(false); // iE-Extensions absent
    put_up_tnl(&mut t, &m.dl_tunnel);
    t.constrained(0, 63); // AssociatedQosFlowList: one item
    t.bit(false); // item extension marker
    t.bit(false); // qosFlowMappingIndication absent
    t.bit(false); // iE-Extensions absent
    t.bit(false); // QosFlowIdentifier extension marker
    t.constrained(u64::from(m.qfi), 63);
    if let Some((i, c)) = m.security_result {
        // SecurityResult ::= SEQUENCE { integrityProtectionResult, confidentialityProtectionResult, iE-Extensions OPTIONAL, ... };
        // both ENUMERATED { performed, not-performed, ... }
        t.bit(false);
        t.bit(false);
        t.bit(false);
        t.constrained(u64::from(i), 1);
        t.bit(false);
        t.constrained(u64::from(c), 1);
    }
    let transfer = t.finish();

    let mut list = AperWriter::default();
    list.constrained(0, 255);
    list.bit(false); // item extension marker
    list.bit(false); // iE-Extensions absent
    list.constrained(u64::from(m.pdu_session_id), 255);
    list.open_type(&transfer)?;

    let amf = amf_ue(m.amf_ue_ngap_id)?;
    wrap(
        1,
        0,
        &[
            (amf.0, 1, amf.2),
            (IE_RAN_UE_NGAP_ID, 1, int(u64::from(m.ran_ue_ngap_id), u64::from(u32::MAX))),
            (IE_SETUP_LIST_SU_RES, 1, list.finish()),
        ],
    )
}

fn read_ies(pdu: &[u8], choice: u64) -> Result<Vec<(u16, Vec<u8>)>, NgSetupError> {
    read_ies_proc(pdu, choice, PROC_PDU_SESSION_RESOURCE_SETUP)
}

fn read_ies_proc(pdu: &[u8], choice: u64, proc_code: u64) -> Result<Vec<(u16, Vec<u8>)>, NgSetupError> {
    let mut r = AperReader::new(pdu);
    r.no_ext()?;
    if r.bits(2)? != choice || r.constrained(255)? != proc_code {
        return Err(NgSetupError::UnexpectedPdu);
    }
    r.bits(2)?;
    read_container(r.open_type()?)
}

fn read_container(body: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, NgSetupError> {
    let mut b = AperReader::new(body);
    b.no_ext()?;
    b.align();
    let n = b.constrained(65_535)? as usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let id = b.constrained(65_535)? as u16;
        b.bits(2)?;
        out.push((id, b.open_type()?.to_vec()));
    }
    Ok(out)
}

fn read_int(v: &[u8], upper: u64) -> Result<u64, NgSetupError> {
    let width = 64 - upper.leading_zeros() as usize;
    let max_octets = width.div_ceil(8);
    let len_bits = (usize::BITS - (max_octets - 1).leading_zeros()) as usize;
    let mut r = AperReader::new(v);
    let n = r.bits(len_bits)? as usize + 1;
    Ok(r.octets(n)?.iter().fold(0, |a, &x| (a << 8) | u64::from(x)))
}

fn get<'a>(ies: &'a [(u16, Vec<u8>)], id: u16) -> Result<&'a [u8], NgSetupError> {
    ies.iter().find(|i| i.0 == id).map(|i| i.1.as_slice()).ok_or(NgSetupError::MissingIe(id))
}

pub fn decode_pdu_session_resource_setup_request(pdu: &[u8]) -> Result<PduSessionResourceSetupRequest, NgSetupError> {
    decode_pdu_session_resource_setup_request_ambr(pdu).map(|(m, _)| m)
}

/// As [`decode_pdu_session_resource_setup_request`], also returning the PDU session AMBR `(DL, UL)` bit/s if present.
pub fn decode_pdu_session_resource_setup_request_ambr(pdu: &[u8]) -> Result<(PduSessionResourceSetupRequest, Option<(u64, u64)>), NgSetupError> {
    decode_pdu_session_resource_setup_request_ambrs(pdu).map(|(m, s, _)| (m, s))
}

/// As above, also returning the UE AMBR `(DL, UL)` bit/s if present.
#[allow(clippy::type_complexity)]
pub fn decode_pdu_session_resource_setup_request_ambrs(pdu: &[u8]) -> Result<(PduSessionResourceSetupRequest, Option<(u64, u64)>, Option<(u64, u64)>), NgSetupError> {
    let ies = read_ies(pdu, 0)?;
    let ue_ambr = match get(&ies, IE_UE_AMBR) { Ok(v) => Some(get_session_ambr(v)?), Err(_) => None };
    let amf_ue_ngap_id = read_int(get(&ies, IE_AMF_UE_NGAP_ID)?, MAX_AMF_UE)?;
    let ran_ue_ngap_id = read_int(get(&ies, IE_RAN_UE_NGAP_ID)?, u64::from(u32::MAX))? as u32;
    let mut r = AperReader::new(get(&ies, IE_SETUP_LIST_SU_REQ)?);
    if r.constrained(255)? != 0 {
        return Err(NgSetupError::InvalidListSize); // single item only
    }
    r.no_ext()?;
    let has_nas = r.bit()?;
    if r.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    let pdu_session_id = r.constrained(255)? as u8;
    let nas_pdu = if has_nas { Some(r.open_type()?.to_vec()) } else { None };
    let snssai = get_snssai(&mut r)?;
    let transfer = read_container(r.open_type()?)?;

    let ambr = match get(&transfer, IE_PDU_SESSION_AMBR) { Ok(v) => Some(get_session_ambr(v)?), Err(_) => None };
    let mut t = AperReader::new(get(&transfer, IE_UL_NGU_UP_TNL_INFORMATION)?);
    let ul_tunnel = get_up_tnl(&mut t)?;
    let mut additional_ul_tunnels = Vec::new();
    if let Ok(add) = get(&transfer, IE_ADDITIONAL_UL_NGU_UP_TNL_INFORMATION) {
        let mut a = AperReader::new(add);
        let n = a.constrained(2)? as usize + 1;
        for _ in 0..n {
            if a.bit()? || a.bit()? {
                return Err(NgSetupError::InvalidValue);
            }
            additional_ul_tunnels.push(get_up_tnl(&mut a)?);
        }
    }
    let mut ty = AperReader::new(get(&transfer, IE_PDU_SESSION_TYPE)?);
    ty.no_ext()?;
    let session_type = match ty.bits(3)? {
        0 => SessionType::Ipv4,
        1 => SessionType::Ipv6,
        _ => return Err(NgSetupError::InvalidValue), // dual stack unsupported
    };
    let security = match get(&transfer, IE_SECURITY_INDICATION) {
        Ok(v) => {
            let mut s = AperReader::new(v);
            s.no_ext()?;
            // presence bits of maximumIntegrityProtectedDataRate-UL and iE-Extensions: those members follow the two
            // indications and are not read (the policy is)
            let _ = (s.bit()?, s.bit()?);
            s.no_ext()?;
            let ip = s.constrained(2)? as u8;
            s.no_ext()?;
            let cp = s.constrained(2)? as u8;
            Some((ip, cp))
        }
        Err(_) => None,
    };
    let mut q = AperReader::new(get(&transfer, IE_QOS_FLOW_SETUP_REQUEST_LIST)?);
    if q.constrained(63)? != 0 {
        return Err(NgSetupError::InvalidListSize);
    }
    q.no_ext()?;
    if q.bits(2)? != 0 {
        return Err(NgSetupError::InvalidValue);
    }
    q.no_ext()?; // QosFlowIdentifier extension marker
    let qfi = q.constrained(63)? as u8;
    q.no_ext()?;
    if q.bits(4)? != 0 || q.bits(2)? != 0 {
        return Err(NgSetupError::InvalidValue);
    }
    q.no_ext()?;
    if q.bits(4)? != 0 {
        return Err(NgSetupError::InvalidValue);
    }
    q.no_ext()?; // FiveQI extension marker
    let five_qi = q.constrained(255)? as u8;
    Ok((PduSessionResourceSetupRequest {
        amf_ue_ngap_id,
        ran_ue_ngap_id,
        pdu_session_id,
        snssai,
        ul_tunnel,
        additional_ul_tunnels,
        session_type,
        nas_pdu,
        qfi,
        five_qi,
        security,
    }, ambr, ue_ambr))
}

/// Cause (TS 38.413 9.3.1.2). Root enumeration sizes are those of the cached V19.4.0 text (counted from the ASN.1, 2026-11-17):
/// radioNetwork 45, transport 2, nas 4, protocol 7, misc 6; every enumeration is extensible and extension values are not carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Cause {
    /// radioNetwork 0..=44, e.g. 0 unspecified, 22 radio-resources-not-available, 26 unknown-PDU-session-ID, 44 release-due-to-cn-detected-mobility
    RadioNetwork(u8),
    /// transport: 0 transport-resource-unavailable, 1 unspecified
    Transport(u8),
    /// nas: 0 normal-release, 1 authentication-failure, 2 deregister, 3 unspecified
    Nas(u8),
    /// protocol: 0 transfer-syntax-error, 1 abstract-syntax-error-reject, 2 abstract-syntax-error-ignore-and-notify,
    /// 3 message-not-compatible-with-receiver-state, 4 semantic-error, 5 abstract-syntax-error-falsely-constructed-message, 6 unspecified
    Protocol(u8),
    /// misc: 0 control-processing-overload, 1 not-enough-user-plane-processing-resources, 2 hardware-failure,
    /// 3 om-intervention, 4 unknown-PLMN-or-SNPN, 5 unspecified
    Misc(u8),
}

/// CHOICE index and root size of each alternative (the CHOICE has six alternatives with choice-Extensions, so 3 bits, no extension marker).
const CAUSE_ALTS: [(u64, u8); 5] = [(0, 45), (1, 2), (2, 4), (3, 7), (4, 6)];

fn put_cause(w: &mut AperWriter, c: Cause) -> Result<(), NgSetupError> {
    let (alt, v) = match c {
        Cause::RadioNetwork(v) => (0usize, v),
        Cause::Transport(v) => (1, v),
        Cause::Nas(v) => (2, v),
        Cause::Protocol(v) => (3, v),
        Cause::Misc(v) => (4, v),
    };
    let (idx, n) = CAUSE_ALTS[alt];
    if v >= n {
        return Err(NgSetupError::InvalidValue);
    }
    w.bits(idx, 3);
    w.bit(false); // ENUMERATED extension marker
    let width = (8 - (n - 1).leading_zeros()) as usize; // ceil(log2 n)
    w.bits(u64::from(v), width);
    Ok(())
}

fn get_cause(r: &mut AperReader) -> Result<Cause, NgSetupError> {
    let alt = r.bits(3)? as usize;
    let Some(&(_, n)) = CAUSE_ALTS.get(alt) else { return Err(NgSetupError::InvalidValue) }; // choice-Extensions
    r.no_ext()?;
    let width = (8 - (n - 1).leading_zeros()) as usize;
    let v = r.bits(width)? as u8;
    if v >= n {
        return Err(NgSetupError::InvalidValue);
    }
    Ok(match alt {
        0 => Cause::RadioNetwork(v),
        1 => Cause::Transport(v),
        2 => Cause::Nas(v),
        3 => Cause::Protocol(v),
        _ => Cause::Misc(v),
    })
}

/// Response (successful outcome of procedure 29) for a session the gNB could not set up: PDUSessionResourceFailedToSetupListSURes
/// with one item whose PDUSessionResourceSetupUnsuccessfulTransfer carries the cause (TS 38.413 8.2.1.2, 9.2.1.2, 9.3.4.16).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PduSessionResourceSetupFailed {
    pub amf_ue_ngap_id: u64,
    pub ran_ue_ngap_id: u32,
    pub pdu_session_id: u8,
    pub cause: Cause,
}

pub fn encode_pdu_session_resource_setup_failed(m: &PduSessionResourceSetupFailed) -> Result<Vec<u8>, NgSetupError> {
    let mut t = AperWriter::default();
    t.bit(false); // extension marker
    t.bits(0, 2); // criticalityDiagnostics, iE-Extensions absent
    put_cause(&mut t, m.cause)?;
    let transfer = t.finish();
    let mut list = AperWriter::default();
    list.constrained(0, 255); // one item
    list.bit(false); // item extension marker
    list.bit(false); // iE-Extensions absent
    list.constrained(u64::from(m.pdu_session_id), 255);
    list.open_type(&transfer)?;
    let amf = amf_ue(m.amf_ue_ngap_id)?;
    wrap(
        1,
        0,
        &[
            (amf.0, 1, amf.2),
            (IE_RAN_UE_NGAP_ID, 1, int(u64::from(m.ran_ue_ngap_id), u64::from(u32::MAX))),
            (IE_FAILED_TO_SETUP_LIST_SU_RES, 1, list.finish()),
        ],
    )
}

pub fn decode_pdu_session_resource_setup_failed(pdu: &[u8]) -> Result<PduSessionResourceSetupFailed, NgSetupError> {
    let ies = read_ies(pdu, 1)?;
    let amf_ue_ngap_id = read_int(get(&ies, IE_AMF_UE_NGAP_ID)?, MAX_AMF_UE)?;
    let ran_ue_ngap_id = read_int(get(&ies, IE_RAN_UE_NGAP_ID)?, u64::from(u32::MAX))? as u32;
    let mut r = AperReader::new(get(&ies, IE_FAILED_TO_SETUP_LIST_SU_RES)?);
    if r.constrained(255)? != 0 {
        return Err(NgSetupError::InvalidListSize);
    }
    r.no_ext()?;
    if r.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    let pdu_session_id = r.constrained(255)? as u8;
    let mut t = AperReader::new(r.open_type()?);
    t.no_ext()?;
    if t.bits(2)? != 0 {
        return Err(NgSetupError::InvalidValue);
    }
    let cause = get_cause(&mut t)?;
    Ok(PduSessionResourceSetupFailed { amf_ue_ngap_id, ran_ue_ngap_id, pdu_session_id, cause })
}

pub fn decode_pdu_session_resource_setup_response(pdu: &[u8]) -> Result<PduSessionResourceSetupResponse, NgSetupError> {
    let ies = read_ies(pdu, 1)?;
    let amf_ue_ngap_id = read_int(get(&ies, IE_AMF_UE_NGAP_ID)?, MAX_AMF_UE)?;
    let ran_ue_ngap_id = read_int(get(&ies, IE_RAN_UE_NGAP_ID)?, u64::from(u32::MAX))? as u32;
    let mut r = AperReader::new(get(&ies, IE_SETUP_LIST_SU_RES)?);
    if r.constrained(255)? != 0 {
        return Err(NgSetupError::InvalidListSize);
    }
    r.no_ext()?;
    if r.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    let pdu_session_id = r.constrained(255)? as u8;
    let mut t = AperReader::new(r.open_type()?);
    t.no_ext()?;
    let (additional, has_result, failed, ext) = (t.bit()?, t.bit()?, t.bit()?, t.bit()?);
    if additional || failed || ext {
        return Err(NgSetupError::InvalidValue);
    }
    t.no_ext()?;
    if t.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    let dl_tunnel = get_up_tnl(&mut t)?;
    if t.constrained(63)? != 0 {
        return Err(NgSetupError::InvalidListSize);
    }
    t.no_ext()?;
    if t.bit()? || t.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    t.no_ext()?; // QosFlowIdentifier extension marker
    let qfi = t.constrained(63)? as u8;
    let security_result = if has_result {
        t.no_ext()?;
        if t.bit()? {
            return Err(NgSetupError::InvalidValue);
        }
        t.no_ext()?;
        let i = t.constrained(1)? as u8;
        t.no_ext()?;
        Some((i, t.constrained(1)? as u8))
    } else {
        None
    };
    Ok(PduSessionResourceSetupResponse { amf_ue_ngap_id, ran_ue_ngap_id, pdu_session_id, dl_tunnel, qfi, security_result })
}

/// PDU Session Resource Modify Indication (TS 38.413 section 8.2.5, procedure
/// code 27): the gNB reports a changed downlink NG-U tunnel (here: its N3
/// path moved to another transport address) so the SMF can update the UPF.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PduSessionResourceModifyIndication {
    pub amf_ue_ngap_id: u64,
    pub ran_ue_ngap_id: u32,
    pub pdu_session_id: u8,
    pub dl_tunnel: GtpTunnel,
    pub qfi: u8,
}

/// The AMF's Modify Confirm for one PDU session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PduSessionResourceModifyConfirm {
    pub amf_ue_ngap_id: u64,
    pub ran_ue_ngap_id: u32,
    pub pdu_session_id: u8,
    pub qfi: u8,
    /// UPF side of N3 (UL NG-U UP TNL Information, mandatory in the transfer).
    pub ul_tunnel: GtpTunnel,
}

pub fn encode_pdu_session_resource_modify_indication(m: &PduSessionResourceModifyIndication) -> Result<Vec<u8>, NgSetupError> {
    if m.qfi > 63 {
        return Err(NgSetupError::InvalidValue);
    }
    let mut t = AperWriter::default();
    t.bit(false); // extension marker
    t.bits(0, 2); // additionalDLQosFlowPerTNLInformation, iE-Extensions absent
    t.bit(false); // QosFlowPerTNLInformation extension marker
    t.bit(false); // iE-Extensions absent
    put_up_tnl(&mut t, &m.dl_tunnel);
    t.constrained(0, 63);
    t.bit(false);
    t.bit(false);
    t.bit(false);
    t.bit(false); // QosFlowIdentifier extension marker
    t.constrained(u64::from(m.qfi), 63);
    let transfer = t.finish();
    let mut list = AperWriter::default();
    list.constrained(0, 255);
    list.bit(false); // item extension marker
    list.bit(false); // iE-Extensions absent
    list.constrained(u64::from(m.pdu_session_id), 255);
    list.open_type(&transfer)?;
    wrap_proc(
        PROC_PDU_SESSION_RESOURCE_MODIFY_INDICATION,
        0,
        0,
        &[
            amf_ue(m.amf_ue_ngap_id)?,
            (IE_RAN_UE_NGAP_ID, 0, int(u64::from(m.ran_ue_ngap_id), u64::from(u32::MAX))),
            (IE_MODIFY_LIST_MOD_IND, 0, list.finish()),
        ],
    )
}

pub fn decode_pdu_session_resource_modify_indication(pdu: &[u8]) -> Result<PduSessionResourceModifyIndication, NgSetupError> {
    let ies = read_ies_proc(pdu, 0, PROC_PDU_SESSION_RESOURCE_MODIFY_INDICATION)?;
    let amf_ue_ngap_id = read_int(get(&ies, IE_AMF_UE_NGAP_ID)?, MAX_AMF_UE)?;
    let ran_ue_ngap_id = read_int(get(&ies, IE_RAN_UE_NGAP_ID)?, u64::from(u32::MAX))? as u32;
    let mut r = AperReader::new(get(&ies, IE_MODIFY_LIST_MOD_IND)?);
    if r.constrained(255)? != 0 {
        return Err(NgSetupError::InvalidListSize);
    }
    r.no_ext()?;
    if r.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    let pdu_session_id = r.constrained(255)? as u8;
    let mut t = AperReader::new(r.open_type()?);
    t.no_ext()?;
    if t.bits(2)? != 0 {
        return Err(NgSetupError::InvalidValue);
    }
    t.no_ext()?;
    if t.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    let dl_tunnel = get_up_tnl(&mut t)?;
    if t.constrained(63)? != 0 {
        return Err(NgSetupError::InvalidListSize);
    }
    t.no_ext()?;
    if t.bit()? || t.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    t.no_ext()?;
    let qfi = t.constrained(63)? as u8;
    Ok(PduSessionResourceModifyIndication { amf_ue_ngap_id, ran_ue_ngap_id, pdu_session_id, dl_tunnel, qfi })
}

pub fn encode_pdu_session_resource_modify_confirm(m: &PduSessionResourceModifyConfirm) -> Result<Vec<u8>, NgSetupError> {
    if m.qfi > 63 {
        return Err(NgSetupError::InvalidValue);
    }
    let mut t = AperWriter::default();
    t.bit(false); // extension marker
    t.bits(0, 3); // additionalNG-UUPTNLInformation, qosFlowFailedToModifyList, iE-Extensions absent
    t.constrained(0, 63); // QosFlowModifyConfirmList: one item
    t.bit(false); // item extension marker
    t.bit(false); // iE-Extensions absent
    t.bit(false); // QosFlowIdentifier extension marker
    t.constrained(u64::from(m.qfi), 63);
    put_up_tnl(&mut t, &m.ul_tunnel);
    let transfer = t.finish();
    let mut list = AperWriter::default();
    list.constrained(0, 255);
    list.bit(false);
    list.bit(false);
    list.constrained(u64::from(m.pdu_session_id), 255);
    list.open_type(&transfer)?;
    let amf = amf_ue(m.amf_ue_ngap_id)?;
    wrap_proc(
        PROC_PDU_SESSION_RESOURCE_MODIFY_INDICATION,
        1,
        0,
        &[
            (amf.0, 1, amf.2),
            (IE_RAN_UE_NGAP_ID, 1, int(u64::from(m.ran_ue_ngap_id), u64::from(u32::MAX))),
            (IE_MODIFY_LIST_MOD_CFM, 1, list.finish()),
        ],
    )
}

pub fn decode_pdu_session_resource_modify_confirm(pdu: &[u8]) -> Result<PduSessionResourceModifyConfirm, NgSetupError> {
    let ies = read_ies_proc(pdu, 1, PROC_PDU_SESSION_RESOURCE_MODIFY_INDICATION)?;
    let amf_ue_ngap_id = read_int(get(&ies, IE_AMF_UE_NGAP_ID)?, MAX_AMF_UE)?;
    let ran_ue_ngap_id = read_int(get(&ies, IE_RAN_UE_NGAP_ID)?, u64::from(u32::MAX))? as u32;
    let mut r = AperReader::new(get(&ies, IE_MODIFY_LIST_MOD_CFM)?);
    if r.constrained(255)? != 0 {
        return Err(NgSetupError::InvalidListSize);
    }
    r.no_ext()?;
    if r.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    let pdu_session_id = r.constrained(255)? as u8;
    let mut t = AperReader::new(r.open_type()?);
    t.no_ext()?;
    if t.bits(3)? != 0 {
        return Err(NgSetupError::InvalidValue);
    }
    if t.constrained(63)? != 0 {
        return Err(NgSetupError::InvalidListSize);
    }
    t.no_ext()?;
    if t.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    t.no_ext()?;
    let qfi = t.constrained(63)? as u8;
    let ul_tunnel = get_up_tnl(&mut t)?;
    Ok(PduSessionResourceModifyConfirm { amf_ue_ngap_id, ran_ue_ngap_id, pdu_session_id, qfi, ul_tunnel })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> PduSessionResourceSetupRequest {
        PduSessionResourceSetupRequest {
            amf_ue_ngap_id: 0x1_0001,
            ran_ue_ngap_id: 1,
            pdu_session_id: 5,
            snssai: Snssai { sst: 1, sd: None },
            ul_tunnel: GtpTunnel { address: [198, 51, 100, 31], teid: 0x0000_1001 },
            additional_ul_tunnels: vec![GtpTunnel { address: [203, 0, 113, 31], teid: 0x0000_1001 }],
            session_type: SessionType::Ipv6,
            nas_pdu: Some(vec![0x7e, 0x00, 0x68, 1, 2, 3]),
            qfi: 1,
            five_qi: 9,
            security: Some((2, 0)),
        }
    }

    #[test]
    fn request_round_trips_and_classifies() {
        let m = request();
        let pdu = encode_pdu_session_resource_setup_request(&m).unwrap();
        assert_eq!(classify(&pdu), Some((0, 29)));
        assert_eq!(decode_pdu_session_resource_setup_request(&pdu).unwrap(), m);
        assert!(decode_pdu_session_resource_setup_response(&pdu).is_err());
    }

    #[test]
    fn response_round_trips_and_classifies() {
        let m = PduSessionResourceSetupResponse {
            amf_ue_ngap_id: 0x1_0001,
            ran_ue_ngap_id: 1,
            pdu_session_id: 5,
            dl_tunnel: GtpTunnel { address: [198, 51, 100, 11], teid: 0xdead_0001 },
            qfi: 1,
            security_result: None,
        };
        let pdu = encode_pdu_session_resource_setup_response(&m).unwrap();
        assert_eq!(classify(&pdu), Some((1, 29)));
        // Security Result (8.2.1.2, "preferred" policy): integrity not-performed, confidentiality performed; Wireshark's NGAP
        // dissector is the independent oracle
        let with = PduSessionResourceSetupResponse { security_result: Some((1, 0)), ..m.clone() };
        let b = encode_pdu_session_resource_setup_response(&with).unwrap();
        assert_eq!(decode_pdu_session_resource_setup_response(&b).unwrap(), with);
        if std::process::Command::new("tshark").arg("-v").output().is_ok() {
            crate::ngap::oracle::check("setup_response_security_result", &b, &[("ngap.integrityProtectionResult", "1"), ("ngap.confidentialityProtectionResult", "0"), ("ngap.pDUSessionID", "5")]);
            crate::ngap::oracle::check("setup_response_plain", &pdu, &[("ngap.pDUSessionID", "5")]);
        }
        assert!(encode_pdu_session_resource_setup_response(&PduSessionResourceSetupResponse { security_result: Some((2, 0)), ..m.clone() }).is_err());
        assert_eq!(decode_pdu_session_resource_setup_response(&pdu).unwrap(), m);
    }

    #[test]
    fn modify_indication_and_confirm_round_trip() {
        let m = PduSessionResourceModifyIndication {
            amf_ue_ngap_id: 0x1_0001,
            ran_ue_ngap_id: 1,
            pdu_session_id: 5,
            dl_tunnel: GtpTunnel { address: [203, 0, 113, 11], teid: 0xd000_0001 },
            qfi: 1,
        };
        let pdu = encode_pdu_session_resource_modify_indication(&m).unwrap();
        assert_eq!(classify(&pdu), Some((0, 27)));
        assert_eq!(decode_pdu_session_resource_modify_indication(&pdu).unwrap(), m);
        let c = PduSessionResourceModifyConfirm {
            amf_ue_ngap_id: 0x1_0001,
            ran_ue_ngap_id: 1,
            pdu_session_id: 5,
            qfi: 1,
            ul_tunnel: GtpTunnel { address: [198, 51, 100, 31], teid: 0x1001 },
        };
        let pdu = encode_pdu_session_resource_modify_confirm(&c).unwrap();
        assert_eq!(classify(&pdu), Some((1, 27)));
        assert_eq!(decode_pdu_session_resource_modify_confirm(&pdu).unwrap(), c);
    }

    #[test]
    fn truncated_pdu_is_rejected() {
        let pdu = encode_pdu_session_resource_setup_request(&request()).unwrap();
        for n in 0..pdu.len() {
            assert!(decode_pdu_session_resource_setup_request(&pdu[..n]).is_err());
        }
    }

    #[test]
    fn failed_to_setup_round_trips_and_is_not_a_success_response() {
        for cause in [Cause::Transport(0), Cause::Transport(1), Cause::Nas(3), Cause::Misc(5)] {
            let m = PduSessionResourceSetupFailed { amf_ue_ngap_id: 0x1_0001, ran_ue_ngap_id: 7, pdu_session_id: 5, cause };
            let pdu = encode_pdu_session_resource_setup_failed(&m).unwrap();
            assert_eq!(classify(&pdu), Some((1, 29)));
            assert_eq!(decode_pdu_session_resource_setup_failed(&pdu).unwrap(), m);
            assert!(decode_pdu_session_resource_setup_response(&pdu).is_err(), "no success list in a failure response");
            for n in 0..pdu.len() { assert!(decode_pdu_session_resource_setup_failed(&pdu[..n]).is_err()); }
        }
        let bad = PduSessionResourceSetupFailed { amf_ue_ngap_id: 1, ran_ue_ngap_id: 1, pdu_session_id: 1, cause: Cause::Nas(4) };
        assert!(encode_pdu_session_resource_setup_failed(&bad).is_err());
    }

    /// Independent oracle: Wireshark's NGAP dissector must decode the failure response (cause and session id) with no malformed flag.
    #[test]
    fn tshark_decodes_the_failed_to_setup_response() {
        let Ok(ver) = std::process::Command::new("tshark").arg("-v").output() else { eprintln!("SKIP: no tshark"); return };
        if !ver.status.success() || std::process::Command::new("text2pcap").arg("-h").output().is_err() { eprintln!("SKIP: no tshark/text2pcap"); return; }
        let dir = std::env::temp_dir().join(format!("sw-ngap-fail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut hex = String::new();
        let cases = [Cause::Transport(0), Cause::Nas(2), Cause::Misc(2)];
        for (i, cause) in cases.iter().enumerate() {
            let pdu = encode_pdu_session_resource_setup_failed(&PduSessionResourceSetupFailed { amf_ue_ngap_id: 0x1_0001, ran_ue_ngap_id: 7 + i as u32, pdu_session_id: 5, cause: *cause }).unwrap();
            hex.push_str("0000");
            for b in &pdu { hex.push_str(&format!(" {b:02x}")); }
            hex.push('\n');
        }
        let (txt, pcap) = (dir.join("f.txt"), dir.join("f.pcap"));
        std::fs::write(&txt, hex).unwrap();
        let ok = std::process::Command::new("text2pcap").args(["-q", "-S", "38412,38412,60"]).arg(&txt).arg(&pcap).status().unwrap().success();
        assert!(ok, "text2pcap");
        let out = std::process::Command::new("tshark").args(["-r"]).arg(&pcap).args(["-Y", "ngap", "-T", "fields", "-e", "ngap.procedureCode", "-e", "ngap.pDUSessionID", "-e", "ngap.RAN_UE_NGAP_ID", "-e", "ngap.nas", "-e", "ngap.transport", "-e", "ngap.misc", "-e", "_ws.malformed"]).output().unwrap();
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        eprintln!("{s}{}", String::from_utf8_lossy(&out.stderr));
        let rows: Vec<&str> = s.lines().collect();
        assert_eq!(rows.len(), 3, "tshark dissected {} of 3 PDUs: {s}", rows.len());
        for (i, r) in rows.iter().enumerate() {
            let f: Vec<&str> = r.split('\t').collect();
            assert_eq!(f[0], "29", "{r}");
            assert_eq!(f[1], "5", "{r}");
            assert_eq!(f[2], (7 + i).to_string(), "{r}");
            assert!(f.get(6).is_none_or(|m| m.is_empty()), "malformed: {r}");
        }
        // the cause alternative and value as dissected: transport(0)/nas(2)/misc(2) land in exactly one of the three fields
        let f0: Vec<&str> = rows[0].split('\t').collect();
        let f1: Vec<&str> = rows[1].split('\t').collect();
        let f2: Vec<&str> = rows[2].split('\t').collect();
        assert_eq!(f0[4], "0", "transport cause value: {}", rows[0]);
        assert_eq!(f1[3], "2", "nas cause value: {}", rows[1]);
        assert_eq!(f2[5], "2", "misc cause value: {}", rows[2]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_ambr_round_trips_and_old_encoding_is_unchanged() {
        let m = request();
        assert_eq!(encode_pdu_session_resource_setup_request(&m).unwrap(), encode_pdu_session_resource_setup_request_ambr(&m, None).unwrap());
        for ambr in [(0u64, 0u64), (1, 1), (255, 256), (65_535, 65_536), (1_000_000_000, 100_000_000), (MAX_BIT_RATE, MAX_BIT_RATE)] {
            let pdu = encode_pdu_session_resource_setup_request_ambr(&m, Some(ambr)).unwrap();
            let (d, a) = decode_pdu_session_resource_setup_request_ambr(&pdu).unwrap();
            assert_eq!((d, a), (m.clone(), Some(ambr)));
            assert_eq!(decode_pdu_session_resource_setup_request(&pdu).unwrap(), m, "the plain decoder ignores the AMBR");
            for n in 0..pdu.len() { assert!(decode_pdu_session_resource_setup_request_ambr(&pdu[..n]).is_err()); }
        }
        assert!(encode_pdu_session_resource_setup_request_ambr(&m, Some((MAX_BIT_RATE + 1, 0))).is_err());
    }

    /// Wireshark's NGAP dissector must show the same DL and UL bit rates (and no malformed flag).
    #[test]
    fn tshark_decodes_the_session_ambr() {
        let Ok(ver) = std::process::Command::new("tshark").arg("-v").output() else { eprintln!("SKIP: no tshark"); return };
        if !ver.status.success() || std::process::Command::new("text2pcap").arg("-h").output().is_err() { eprintln!("SKIP: no tshark/text2pcap"); return; }
        let dir = std::env::temp_dir().join(format!("sw-ngap-ambr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cases = [(1_000_000_000u64, 100_000_000u64), (65_536, 255), (MAX_BIT_RATE, 1)];
        let mut hex = String::new();
        let mut req = request();
        req.nas_pdu = None; // the fixture's NAS bytes are not a real 5GSM message; keep tshark's NAS dissector out of this check
        for c in cases {
            let pdu = encode_pdu_session_resource_setup_request_ambr(&req, Some(c)).unwrap();
            hex.push_str("0000");
            for b in &pdu { hex.push_str(&format!(" {b:02x}")); }
            hex.push('\n');
        }
        let (txt, pcap) = (dir.join("a.txt"), dir.join("a.pcap"));
        std::fs::write(&txt, hex).unwrap();
        assert!(std::process::Command::new("text2pcap").args(["-q", "-S", "38412,38412,60"]).arg(&txt).arg(&pcap).status().unwrap().success());
        let out = std::process::Command::new("tshark").arg("-r").arg(&pcap).args(["-Y", "ngap", "-T", "fields", "-e", "ngap.procedureCode", "-e", "ngap.pDUSessionAggregateMaximumBitRateDL", "-e", "ngap.pDUSessionAggregateMaximumBitRateUL", "-e", "_ws.malformed"]).output().unwrap();
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        eprintln!("{s}{}", String::from_utf8_lossy(&out.stderr));
        let rows: Vec<Vec<&str>> = s.lines().map(|l| l.split('\t').collect()).collect();
        assert_eq!(rows.len(), 3, "{s}");
        for (r, c) in rows.iter().zip(cases) {
            assert_eq!(r[0], "29");
            assert_eq!(r[1], c.0.to_string(), "DL {r:?}");
            assert_eq!(r[2], c.1.to_string(), "UL {r:?}");
            assert!(r.get(3).is_none_or(|m| m.is_empty()), "malformed {r:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn all_causes() -> Vec<(Cause, &'static str, u8)> {
        let mut v = Vec::new();
        for i in 0..45 { v.push((Cause::RadioNetwork(i), "radioNetwork", i)); }
        for i in 0..2 { v.push((Cause::Transport(i), "transport", i)); }
        for i in 0..4 { v.push((Cause::Nas(i), "nas", i)); }
        for i in 0..7 { v.push((Cause::Protocol(i), "protocol", i)); }
        for i in 0..6 { v.push((Cause::Misc(i), "misc", i)); }
        v
    }

    #[test]
    fn every_cause_value_round_trips_and_out_of_range_is_rejected() {
        for (cause, _, _) in all_causes() {
            let m = PduSessionResourceSetupFailed { amf_ue_ngap_id: 1, ran_ue_ngap_id: 2, pdu_session_id: 3, cause };
            let pdu = encode_pdu_session_resource_setup_failed(&m).unwrap();
            assert_eq!(decode_pdu_session_resource_setup_failed(&pdu).unwrap(), m, "{cause:?}");
        }
        for bad in [Cause::RadioNetwork(45), Cause::Transport(2), Cause::Nas(4), Cause::Protocol(7), Cause::Misc(6)] {
            let m = PduSessionResourceSetupFailed { amf_ue_ngap_id: 1, ran_ue_ngap_id: 2, pdu_session_id: 3, cause: bad };
            assert!(encode_pdu_session_resource_setup_failed(&m).is_err(), "{bad:?}");
        }
    }

    /// Wireshark decodes the cause alternative and value of every defined Cause value (a wrong root width shifts the value).
    #[test]
    fn tshark_decodes_every_cause_value() {
        let Ok(ver) = std::process::Command::new("tshark").arg("-v").output() else { eprintln!("SKIP: no tshark"); return };
        if !ver.status.success() || std::process::Command::new("text2pcap").arg("-h").output().is_err() { eprintln!("SKIP: no tshark/text2pcap"); return; }
        let dir = std::env::temp_dir().join(format!("sw-ngap-cause-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let causes = all_causes();
        let mut hex = String::new();
        for (cause, _, _) in &causes {
            let pdu = encode_pdu_session_resource_setup_failed(&PduSessionResourceSetupFailed { amf_ue_ngap_id: 1, ran_ue_ngap_id: 2, pdu_session_id: 3, cause: *cause }).unwrap();
            hex.push_str("0000");
            for b in &pdu { hex.push_str(&format!(" {b:02x}")); }
            hex.push('\n');
        }
        let (txt, pcap) = (dir.join("c.txt"), dir.join("c.pcap"));
        std::fs::write(&txt, hex).unwrap();
        assert!(std::process::Command::new("text2pcap").args(["-q", "-S", "38412,38412,60"]).arg(&txt).arg(&pcap).status().unwrap().success());
        let out = std::process::Command::new("tshark").arg("-r").arg(&pcap).args(["-Y", "ngap", "-T", "fields", "-e", "ngap.radioNetwork", "-e", "ngap.transport", "-e", "ngap.nas", "-e", "ngap.protocol", "-e", "ngap.misc", "-e", "_ws.malformed"]).output().unwrap();
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        let rows: Vec<Vec<&str>> = s.lines().map(|l| l.split('\t').collect()).collect();
        assert_eq!(rows.len(), causes.len(), "{s}");
        let col = |n: &str| ["radioNetwork", "transport", "nas", "protocol", "misc"].iter().position(|c| *c == n).unwrap();
        for (r, (cause, alt, v)) in rows.iter().zip(&causes) {
            for (i, f) in r.iter().take(5).enumerate() {
                if i == col(alt) { assert_eq!(*f, v.to_string(), "{cause:?}: {r:?}"); } else { assert!(f.is_empty(), "{cause:?} leaked into another alternative: {r:?}"); }
            }
            assert!(r.get(5).is_none_or(|m| m.is_empty()), "malformed {cause:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ue_ambr_round_trips_alongside_the_session_ambr() {
        let m = request();
        let plain = encode_pdu_session_resource_setup_request_ambr(&m, Some((5, 6))).unwrap();
        assert_eq!(plain, encode_pdu_session_resource_setup_request_ambrs(&m, Some((5, 6)), None).unwrap(), "no UE AMBR: unchanged encoding");
        for (s_, u) in [(None, Some((1u64, 2u64))), (Some((10, 20)), Some((MAX_BIT_RATE, 0))), (Some((7, 8)), None), (None, None)] {
            let pdu = encode_pdu_session_resource_setup_request_ambrs(&m, s_, u).unwrap();
            assert_eq!(decode_pdu_session_resource_setup_request_ambrs(&pdu).unwrap(), (m.clone(), s_, u));
            assert_eq!(decode_pdu_session_resource_setup_request(&pdu).unwrap(), m);
            for n in 0..pdu.len() { assert!(decode_pdu_session_resource_setup_request_ambrs(&pdu[..n]).is_err()); }
        }
        assert!(encode_pdu_session_resource_setup_request_ambrs(&m, None, Some((0, MAX_BIT_RATE + 1))).is_err());
    }

    /// Wireshark shows the UE AMBR (message level) and the session AMBR (transfer level) as two different elements with the right values.
    #[test]
    fn tshark_decodes_the_ue_ambr() {
        let Ok(ver) = std::process::Command::new("tshark").arg("-v").output() else { eprintln!("SKIP: no tshark"); return };
        if !ver.status.success() || std::process::Command::new("text2pcap").arg("-h").output().is_err() { eprintln!("SKIP: no tshark/text2pcap"); return; }
        let dir = std::env::temp_dir().join(format!("sw-ngap-ueambr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cases = [((1_000_000_000u64, 100_000_000u64), (4_000_000u64, 2_000_000u64)), ((65_536, 255), (MAX_BIT_RATE, 1)), ((1, 1), (256, 65_535))];
        let mut req = request();
        req.nas_pdu = None;
        let mut hex = String::new();
        for (ue, ses) in cases {
            let pdu = encode_pdu_session_resource_setup_request_ambrs(&req, Some(ses), Some(ue)).unwrap();
            hex.push_str("0000");
            for b in &pdu { hex.push_str(&format!(" {b:02x}")); }
            hex.push('\n');
        }
        let (txt, pcap) = (dir.join("u.txt"), dir.join("u.pcap"));
        std::fs::write(&txt, hex).unwrap();
        assert!(std::process::Command::new("text2pcap").args(["-q", "-S", "38412,38412,60"]).arg(&txt).arg(&pcap).status().unwrap().success());
        let out = std::process::Command::new("tshark").arg("-r").arg(&pcap).args(["-Y", "ngap", "-T", "fields", "-e", "ngap.uEAggregateMaximumBitRateDL", "-e", "ngap.uEAggregateMaximumBitRateUL", "-e", "ngap.pDUSessionAggregateMaximumBitRateDL", "-e", "ngap.pDUSessionAggregateMaximumBitRateUL", "-e", "_ws.malformed"]).output().unwrap();
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        let rows: Vec<Vec<&str>> = s.lines().map(|l| l.split('\t').collect()).collect();
        assert_eq!(rows.len(), 3, "{s}");
        for (r, (ue, ses)) in rows.iter().zip(cases) {
            assert_eq!(&r[..4], &[ue.0.to_string(), ue.1.to_string(), ses.0.to_string(), ses.1.to_string()], "{r:?}");
            assert!(r.get(4).is_none_or(|m| m.is_empty()), "malformed {r:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
