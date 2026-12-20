//! Typed N4 rule model and complete message set on top of the PFCP framing of `pfcp.rs`
//! (TS 29.244 V19.6.0): PDR / FAR / QER / URR / BAR create-update-remove, association setup /
//! update / release, session establishment / modification / deletion / report, usage reports and
//! downlink data reports. IE layouts follow clause 8.2 of the ETSI text (fetched with
//! `tools/spec_text.sh 29244`), group tables follow clause 7.5.
//!
//! Scope limits (docs/5g-conformance.csv CORE-043): no Ethernet/traffic endpoints, MAR, predefined
//! rules, FQ-CSID, quotas, SDF filter semantics beyond IPFilterRule matching of the first Flow
//! Description, and no IPv6 outer headers.

use crate::pfcp::{encode_information_elements, parse_information_elements, PfcpError, PfcpIe, PfcpMessage};
use core::net::{Ipv4Addr, Ipv6Addr};

// ---- IE types (Table 8.1.2-1) ------------------------------------------------------------------------
pub const IE_CREATE_PDR: u16 = 1;
pub const IE_PDI: u16 = 2;
pub const IE_CREATE_FAR: u16 = 3;
pub const IE_FORWARDING_PARAMETERS: u16 = 4;
pub const IE_CREATE_URR: u16 = 6;
pub const IE_CREATE_QER: u16 = 7;
pub const IE_CREATED_PDR: u16 = 8;
pub const IE_UPDATE_PDR: u16 = 9;
pub const IE_UPDATE_FAR: u16 = 10;
pub const IE_UPDATE_FORWARDING_PARAMETERS: u16 = 11;
pub const IE_UPDATE_BAR_SRR: u16 = 12;
pub const IE_UPDATE_URR: u16 = 13;
pub const IE_UPDATE_QER: u16 = 14;
pub const IE_REMOVE_PDR: u16 = 15;
pub const IE_REMOVE_FAR: u16 = 16;
pub const IE_REMOVE_URR: u16 = 17;
pub const IE_REMOVE_QER: u16 = 18;
pub const IE_CAUSE: u16 = 19;
pub const IE_SOURCE_INTERFACE: u16 = 20;
pub const IE_F_TEID: u16 = 21;
pub const IE_NETWORK_INSTANCE: u16 = 22;
/// Transport Level Marking (TS 29.244 V19.6.0 8.2.12).
pub const IE_TRANSPORT_LEVEL_MARKING: u16 = 30;
pub const IE_SDF_FILTER: u16 = 23;
pub const IE_GATE_STATUS: u16 = 25;
pub const IE_MBR: u16 = 26;
pub const IE_GBR: u16 = 27;
pub const IE_QER_CORRELATION_ID: u16 = 28;
pub const IE_PRECEDENCE: u16 = 29;
pub const IE_VOLUME_THRESHOLD: u16 = 31;
pub const IE_TIME_THRESHOLD: u16 = 32;
pub const IE_REPORTING_TRIGGERS: u16 = 37;
pub const IE_REPORT_TYPE: u16 = 39;
pub const IE_OFFENDING_IE: u16 = 40;
pub const IE_DESTINATION_INTERFACE: u16 = 42;
pub const IE_UP_FUNCTION_FEATURES: u16 = 43;
pub const IE_APPLY_ACTION: u16 = 44;
pub const IE_DOWNLINK_DATA_SERVICE_INFORMATION: u16 = 45;
pub const IE_DL_BUFFERING_DURATION: u16 = 47;
pub const IE_PFCPSMREQ_FLAGS: u16 = 49;
pub const IE_PDR_ID: u16 = 56;
pub const IE_F_SEID: u16 = 57;
pub const IE_NODE_ID: u16 = 60;
pub const IE_MEASUREMENT_METHOD: u16 = 62;
pub const IE_USAGE_REPORT_TRIGGER: u16 = 63;
pub const IE_MEASUREMENT_PERIOD: u16 = 64;
pub const IE_VOLUME_MEASUREMENT: u16 = 66;
pub const IE_DURATION_MEASUREMENT: u16 = 67;
pub const IE_TIME_OF_FIRST_PACKET: u16 = 69;
pub const IE_TIME_OF_LAST_PACKET: u16 = 70;
pub const IE_START_TIME: u16 = 75;
pub const IE_END_TIME: u16 = 76;
pub const IE_QUERY_URR: u16 = 77;
pub const IE_USAGE_REPORT_SMR: u16 = 78;
pub const IE_USAGE_REPORT_SDR: u16 = 79;
pub const IE_USAGE_REPORT_SRR: u16 = 80;
pub const IE_URR_ID: u16 = 81;
pub const IE_DOWNLINK_DATA_REPORT: u16 = 83;
pub const IE_OUTER_HEADER_CREATION: u16 = 84;
pub const IE_CREATE_BAR: u16 = 85;
pub const IE_UPDATE_BAR_SMR: u16 = 86;
pub const IE_REMOVE_BAR: u16 = 87;
pub const IE_BAR_ID: u16 = 88;
pub const IE_CP_FUNCTION_FEATURES: u16 = 89;
pub const IE_UE_IP_ADDRESS: u16 = 93;
pub const IE_OUTER_HEADER_REMOVAL: u16 = 95;
pub const IE_RECOVERY_TIME_STAMP: u16 = 96;
pub const IE_UR_SEQN: u16 = 104;
pub const IE_FAR_ID: u16 = 108;
pub const IE_QER_ID: u16 = 109;
pub const IE_PFCP_ASSOCIATION_RELEASE_REQUEST: u16 = 111;
pub const IE_FAILED_RULE_ID: u16 = 114;
pub const IE_QFI: u16 = 124;
/// TS 29.244 8.2.109 / 8.2.111 (PDI, Table 7.5.2.2-2): RFC 2865 / RFC 3162 Framed-Route text values.
pub const IE_FRAMED_ROUTE: u16 = 153;
pub const IE_FRAMED_IPV6_ROUTE: u16 = 155;
/// TS 29.244 Table 8.1.2-1: ATSSS Multi-Access Rule (MAR) IEs (7.5.2.8).
pub const IE_CREATE_MAR: u16 = 165;
pub const IE_3GPP_ACCESS_FWD_ACTION_INFO: u16 = 166;
pub const IE_NON_3GPP_ACCESS_FWD_ACTION_INFO: u16 = 167;
pub const IE_REMOVE_MAR: u16 = 168;
pub const IE_UPDATE_MAR: u16 = 169;
pub const IE_MAR_ID: u16 = 170;
pub const IE_STEERING_FUNCTIONALITY: u16 = 171;
pub const IE_STEERING_MODE: u16 = 172;
pub const IE_WEIGHT: u16 = 173;
pub const IE_PRIORITY: u16 = 174;
pub const IE_QUERY_URR_REFERENCE: u16 = 125;
pub const IE_SUGGESTED_BUFFERING_PACKETS_COUNT: u16 = 140;
/// TS 29.244 5.34.3 (multicast MBS, 5GC Individual delivery over N19mb): 8.2.206 MBS Session Identifier (in the PDI of a DL PDR),
/// Table 7.5.2.1-5 MBS Session N4 Control Information (Establishment / Modification Request), Table 7.5.3.1-5 MBS Session N4
/// Information (responses), 8.2.211 MBSN4Resp-Flags.
pub const IE_MBS_SESSION_IDENTIFIER: u16 = 305;
pub const IE_MBS_SESSION_N4_CONTROL_INFORMATION: u16 = 310;
pub const IE_MBS_SESSION_N4_INFORMATION: u16 = 311;
pub const IE_MBSN4RESP_FLAGS: u16 = 312;
/// MBSN4Resp-Flags bits (8.2.211): new N19mb DL tunnel, joined the multicast tree, N19mb DL tunnel to be removed.
pub const MBSN4RESP_NN19DT: u8 = 0x01;
pub const MBSN4RESP_JMTI: u8 = 0x02;
pub const MBSN4RESP_N19DTR: u8 = 0x04;

// ---- message types (clause 7.3 table 7.3-1) ------------------------------------------------------------
pub const MT_HEARTBEAT_REQUEST: u8 = 1;
pub const MT_HEARTBEAT_RESPONSE: u8 = 2;
pub const MT_ASSOCIATION_SETUP_REQUEST: u8 = 5;
pub const MT_ASSOCIATION_SETUP_RESPONSE: u8 = 6;
pub const MT_ASSOCIATION_UPDATE_REQUEST: u8 = 7;
pub const MT_ASSOCIATION_UPDATE_RESPONSE: u8 = 8;
pub const MT_ASSOCIATION_RELEASE_REQUEST: u8 = 9;
pub const MT_ASSOCIATION_RELEASE_RESPONSE: u8 = 10;
pub const MT_SESSION_ESTABLISHMENT_REQUEST: u8 = 50;
pub const MT_SESSION_ESTABLISHMENT_RESPONSE: u8 = 51;
pub const MT_SESSION_MODIFICATION_REQUEST: u8 = 52;
pub const MT_SESSION_MODIFICATION_RESPONSE: u8 = 53;
pub const MT_SESSION_DELETION_REQUEST: u8 = 54;
pub const MT_SESSION_DELETION_RESPONSE: u8 = 55;
pub const MT_SESSION_REPORT_REQUEST: u8 = 56;
pub const MT_SESSION_REPORT_RESPONSE: u8 = 57;

// ---- cause values (8.2.1) ----------------------------------------------------------------------------------
pub const CAUSE_ACCEPTED: u8 = 1;
pub const CAUSE_REJECTED: u8 = 64;
pub const CAUSE_SESSION_NOT_FOUND: u8 = 65;
pub const CAUSE_MANDATORY_IE_MISSING: u8 = 66;
pub const CAUSE_CONDITIONAL_IE_MISSING: u8 = 67;
pub const CAUSE_INVALID_LENGTH: u8 = 68;
pub const CAUSE_MANDATORY_IE_INCORRECT: u8 = 69;
pub const CAUSE_INVALID_F_TEID_ALLOCATION: u8 = 71;
pub const CAUSE_NO_ESTABLISHED_ASSOCIATION: u8 = 72;
pub const CAUSE_RULE_FAILURE: u8 = 73;
pub const CAUSE_NO_RESOURCES: u8 = 75;
pub const CAUSE_SERVICE_NOT_SUPPORTED: u8 = 76;
pub const CAUSE_ALL_DYNAMIC_ADDRESSES_OCCUPIED: u8 = 79;

// ---- interfaces, actions ---------------------------------------------------------------------------------------
pub const IFACE_ACCESS: u8 = 0;
pub const IFACE_CORE: u8 = 1;
pub const ACT_DROP: u8 = 0x01;
pub const ACT_FORW: u8 = 0x02;
pub const ACT_BUFF: u8 = 0x04;
pub const ACT_NOCP: u8 = 0x08;

/// Report Type octet bits (8.2.21).
pub const RT_DLDR: u8 = 0x01;
pub const RT_USAR: u8 = 0x02;

/// Usage Report Trigger octet 5 (8.2.41) / Reporting Triggers octet 5 (8.2.19) bits.
pub const TRG_PERIO: u16 = 0x0100;
pub const TRG_VOLTH: u16 = 0x0200;
pub const TRG_TIMTH: u16 = 0x0400;
pub const TRG_IMMER: u16 = 0x8000; // Usage Report Trigger only
/// Octet 6 of the Usage Report Trigger.
pub const TRG_TERMR: u16 = 0x0008;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleError {
    Pfcp(PfcpError),
    Missing(&'static str),
    Malformed(&'static str),
}

impl From<PfcpError> for RuleError {
    fn from(e: PfcpError) -> Self {
        RuleError::Pfcp(e)
    }
}

type R<T> = Result<T, RuleError>;

// ---- low-level helpers -----------------------------------------------------------------------------------------

fn ie(t: u16, v: impl Into<Vec<u8>>) -> PfcpIe {
    PfcpIe::new(t, v)
}

fn grouped(t: u16, ch: Vec<PfcpIe>) -> PfcpIe {
    ie(t, encode_information_elements(&ch).expect("grouped IE fits"))
}

fn kids(i: &PfcpIe) -> R<Vec<PfcpIe>> {
    Ok(parse_information_elements(&i.value)?)
}

pub fn find(ies: &[PfcpIe], t: u16) -> Option<&PfcpIe> {
    ies.iter().find(|i| i.ie_type == t)
}

fn all(ies: &[PfcpIe], t: u16) -> impl Iterator<Item = &PfcpIe> {
    ies.iter().filter(move |i| i.ie_type == t)
}

fn need<'a>(ies: &'a [PfcpIe], t: u16, what: &'static str) -> R<&'a PfcpIe> {
    find(ies, t).ok_or(RuleError::Missing(what))
}

fn u32_of(i: &PfcpIe, what: &'static str) -> R<u32> {
    i.value.get(..4).map(|b| u32::from_be_bytes(b.try_into().unwrap())).ok_or(RuleError::Malformed(what))
}

fn u16_of(i: &PfcpIe, what: &'static str) -> R<u16> {
    i.value.get(..2).map(|b| u16::from_be_bytes(b.try_into().unwrap())).ok_or(RuleError::Malformed(what))
}

fn u8_of(i: &PfcpIe, what: &'static str) -> R<u8> {
    i.value.first().copied().ok_or(RuleError::Malformed(what))
}

/// Seconds since 1900-01-01 (RFC 5905 NTP seconds) as carried by Start/End Time (8.2.52/53).
pub fn ntp_seconds(unix_seconds: u64) -> u32 {
    (unix_seconds + 2_208_988_800) as u32
}

// ---- F-TEID, UE IP address ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct FTeid {
    /// CHOOSE: the UP function allocates TEID and address (TEID/address absent on the wire).
    pub choose: bool,
    pub choose_id: Option<u8>,
    pub teid: u32,
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
    /// Which address families are requested when `choose` is set.
    pub want_v4: bool,
    pub want_v6: bool,
}

impl FTeid {
    pub fn choose_v4() -> Self {
        Self { choose: true, want_v4: true, ..Default::default() }
    }

    pub fn given(teid: u32, addr: Ipv4Addr) -> Self {
        Self { teid, v4: Some(addr), want_v4: true, ..Default::default() }
    }

    pub fn encode(&self) -> PfcpIe {
        let mut f = 0u8;
        let mut v = vec![0];
        if self.choose {
            f |= 0x04;
            if self.want_v4 {
                f |= 0x01;
            }
            if self.want_v6 {
                f |= 0x02;
            }
            if let Some(id) = self.choose_id {
                f |= 0x08;
                v.push(id);
            }
        } else {
            v.extend_from_slice(&self.teid.to_be_bytes());
            if let Some(a) = self.v4 {
                f |= 0x01;
                v.extend_from_slice(&a.octets());
            }
            if let Some(a) = self.v6 {
                f |= 0x02;
                v.extend_from_slice(&a.octets());
            }
        }
        v[0] = f;
        ie(IE_F_TEID, v)
    }

    pub fn decode(i: &PfcpIe) -> R<Self> {
        let b = &i.value;
        let f = *b.first().ok_or(RuleError::Malformed("F-TEID"))?;
        let (v4f, v6f, ch, chid) = (f & 1 != 0, f & 2 != 0, f & 4 != 0, f & 8 != 0);
        if !v4f && !v6f {
            return Err(RuleError::Malformed("F-TEID needs V4 or V6"));
        }
        let mut o = 1;
        let mut r = FTeid { choose: ch, want_v4: v4f, want_v6: v6f, ..Default::default() };
        if !ch {
            r.teid = u32::from_be_bytes(b.get(o..o + 4).ok_or(RuleError::Malformed("F-TEID TEID"))?.try_into().unwrap());
            o += 4;
            if v4f {
                r.v4 = Some(Ipv4Addr::from(<[u8; 4]>::try_from(b.get(o..o + 4).ok_or(RuleError::Malformed("F-TEID v4"))?).unwrap()));
                o += 4;
            }
            if v6f {
                r.v6 = Some(Ipv6Addr::from(<[u8; 16]>::try_from(b.get(o..o + 16).ok_or(RuleError::Malformed("F-TEID v6"))?).unwrap()));
                o += 16;
            }
        }
        if chid {
            r.choose_id = Some(*b.get(o).ok_or(RuleError::Malformed("F-TEID CHOOSE ID"))?);
        }
        Ok(r)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UeIp {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
    pub choose_v4: bool,
    pub choose_v6: bool,
    /// S/D bit (PDI only): the address is a destination address.
    pub destination: bool,
    pub prefix_len: Option<u8>,
    /// IPv6D flag + "IPv6 Prefix Delegation Bits" (8.2.62, 5.14): bits delegated relative to the default /64, e.g. 8 = a /56.
    pub pd_bits: Option<u8>,
}

impl UeIp {
    pub fn encode(&self) -> PfcpIe {
        let mut f = 0u8;
        let mut v = vec![0];
        if self.v6.is_some() {
            f |= 0x01;
        }
        if self.v4.is_some() {
            f |= 0x02;
        }
        if self.destination {
            f |= 0x04;
        }
        if self.choose_v4 {
            f |= 0x10;
        }
        if self.choose_v6 {
            f |= 0x20;
        }
        let v6 = self.v6.is_some() || self.choose_v6;
        if self.pd_bits.is_some() && v6 {
            f |= 0x08;
        } else if self.prefix_len.is_some() && v6 {
            f |= 0x40;
        }
        if let Some(a) = self.v4 {
            v.extend_from_slice(&a.octets());
        }
        if let Some(a) = self.v6 {
            v.extend_from_slice(&a.octets());
        }
        if f & 0x08 != 0 {
            v.push(self.pd_bits.unwrap());
        }
        if f & 0x40 != 0 {
            v.push(self.prefix_len.unwrap());
        }
        v[0] = f;
        ie(IE_UE_IP_ADDRESS, v)
    }

    pub fn decode(i: &PfcpIe) -> R<Self> {
        let b = &i.value;
        let f = *b.first().ok_or(RuleError::Malformed("UE IP Address"))?;
        let mut o = 1;
        let mut r = UeIp { destination: f & 4 != 0, choose_v4: f & 0x10 != 0, choose_v6: f & 0x20 != 0, ..Default::default() };
        if f & 2 != 0 {
            r.v4 = Some(Ipv4Addr::from(<[u8; 4]>::try_from(b.get(o..o + 4).ok_or(RuleError::Malformed("UE IPv4"))?).unwrap()));
            o += 4;
        }
        if f & 1 != 0 {
            r.v6 = Some(Ipv6Addr::from(<[u8; 16]>::try_from(b.get(o..o + 16).ok_or(RuleError::Malformed("UE IPv6"))?).unwrap()));
            o += 16;
        }
        if f & 0x08 != 0 {
            r.pd_bits = Some(*b.get(o).ok_or(RuleError::Malformed("UE IPv6 prefix delegation bits"))?);
            o += 1;
        }
        if f & 0x40 != 0 && f & 0x08 == 0 {
            r.prefix_len = Some(*b.get(o).ok_or(RuleError::Malformed("UE IPv6 prefix length"))?);
        }
        Ok(r)
    }

    /// Length of the IPv6 prefix of the session this IE describes: /64 - IPv6D bits, the IP6PL length, else /64.
    pub fn v6_prefix_len(&self) -> u8 {
        match (self.pd_bits, self.prefix_len) {
            (Some(b), _) if b > 0 && b < 64 => 64 - b,
            (_, Some(l)) if l > 0 && l <= 128 => l,
            _ => 64,
        }
    }
}

// ---- PDR -------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Pdi {
    pub source_interface: u8,
    pub f_teid: Option<FTeid>,
    pub network_instance: Option<String>,
    pub ue_ip: Option<UeIp>,
    /// Flow Description of the SDF Filter IEs (IPFilterRule text, 8.2.5).
    pub sdf_filters: Vec<String>,
    pub qfi: Option<u8>,
    /// Framed-Route IEs (8.2.109, RFC 2865 text, e.g. "10.49.0.0/24 0.0.0.0 1").
    pub framed_routes: Vec<String>,
    /// Framed-IPv6-Route IEs (8.2.111, RFC 3162 text, e.g. "fd00:1::/48 :: 1").
    pub framed_ipv6_routes: Vec<String>,
    /// MBS Session Identifier value (8.2.206: flags octet, TMGI / SSM): a DL PDR receiving that MBS session's data from N19mb.
    pub mbs_session_id: Option<Vec<u8>>,
}

/// 8.2.206 MBS Session Identifier value for a TMGI: flags (TMGI bit 1), then TS 24.008 Figure 10.5.154 octets 3 to 8 (MBS
/// Service ID, MCC / MNC).
pub fn mbs_session_id_tmgi(service_id: [u8; 3], plmn: [u8; 3]) -> Vec<u8> {
    let mut v = vec![0x01];
    v.extend_from_slice(&service_id);
    v.extend_from_slice(&plmn);
    v
}

/// MBS Session N4 Information (Table 7.5.3.1-5) of a session establishment / modification / deletion response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct MbsN4Info {
    pub mbs_session_id: Vec<u8>,
    /// N19mb DL Tunnel ID, when the CP function asked the UP function to allocate one
    pub n19mb: Option<FTeid>,
    /// MBSN4Resp-Flags (`MBSN4RESP_*`)
    pub flags: u8,
}

impl MbsN4Info {
    fn encode(&self) -> PfcpIe {
        let mut c = vec![ie(IE_MBS_SESSION_IDENTIFIER, self.mbs_session_id.clone())];
        if let Some(f) = &self.n19mb {
            c.push(f.encode());
        }
        if self.flags != 0 {
            c.push(ie(IE_MBSN4RESP_FLAGS, vec![self.flags]));
        }
        grouped(IE_MBS_SESSION_N4_INFORMATION, c)
    }

    fn decode(i: &PfcpIe) -> R<Self> {
        let c = kids(i)?;
        Ok(Self {
            mbs_session_id: need(&c, IE_MBS_SESSION_IDENTIFIER, "MBS Session Identifier")?.value.clone(),
            n19mb: find(&c, IE_F_TEID).map(FTeid::decode).transpose()?,
            flags: find(&c, IE_MBSN4RESP_FLAGS).and_then(|f| f.value.first().copied()).unwrap_or(0),
        })
    }
}

impl Pdi {
    fn encode(&self) -> PfcpIe {
        let mut c = vec![ie(IE_SOURCE_INTERFACE, vec![self.source_interface])];
        if let Some(f) = &self.f_teid {
            c.push(f.encode());
        }
        if let Some(n) = &self.network_instance {
            c.push(ie(IE_NETWORK_INSTANCE, n.as_bytes()));
        }
        if let Some(u) = &self.ue_ip {
            c.push(u.encode());
        }
        for fd in &self.sdf_filters {
            // flags octet (FD=1), spare octet, length of flow description (2), flow description
            let mut v = vec![0x01, 0x00];
            v.extend_from_slice(&(fd.len() as u16).to_be_bytes());
            v.extend_from_slice(fd.as_bytes());
            c.push(ie(IE_SDF_FILTER, v));
        }
        if let Some(q) = self.qfi {
            c.push(ie(IE_QFI, vec![q & 0x3f]));
        }
        for r in &self.framed_routes {
            c.push(ie(IE_FRAMED_ROUTE, r.as_bytes()));
        }
        for r in &self.framed_ipv6_routes {
            c.push(ie(IE_FRAMED_IPV6_ROUTE, r.as_bytes()));
        }
        if let Some(m) = &self.mbs_session_id {
            c.push(ie(IE_MBS_SESSION_IDENTIFIER, m.clone()));
        }
        grouped(IE_PDI, c)
    }

    fn decode(i: &PfcpIe) -> R<Self> {
        let c = kids(i)?;
        let mut p = Pdi { source_interface: u8_of(need(&c, IE_SOURCE_INTERFACE, "Source Interface")?, "Source Interface")? & 0x0f, ..Default::default() };
        if let Some(f) = find(&c, IE_F_TEID) {
            p.f_teid = Some(FTeid::decode(f)?);
        }
        if let Some(n) = find(&c, IE_NETWORK_INSTANCE) {
            p.network_instance = Some(String::from_utf8_lossy(&n.value).into_owned());
        }
        if let Some(u) = find(&c, IE_UE_IP_ADDRESS) {
            p.ue_ip = Some(UeIp::decode(u)?);
        }
        for s in all(&c, IE_SDF_FILTER) {
            let b = &s.value;
            if b.first().is_some_and(|f| f & 1 != 0) {
                let len = u16::from_be_bytes(b.get(2..4).ok_or(RuleError::Malformed("SDF Filter"))?.try_into().unwrap()) as usize;
                let fd = b.get(4..4 + len).ok_or(RuleError::Malformed("SDF Filter flow description"))?;
                p.sdf_filters.push(String::from_utf8_lossy(fd).into_owned());
            }
        }
        if let Some(q) = find(&c, IE_QFI) {
            p.qfi = Some(u8_of(q, "QFI")? & 0x3f);
        }
        p.framed_routes = all(&c, IE_FRAMED_ROUTE).map(|r| String::from_utf8_lossy(&r.value).into_owned()).collect();
        p.framed_ipv6_routes = all(&c, IE_FRAMED_IPV6_ROUTE).map(|r| String::from_utf8_lossy(&r.value).into_owned()).collect();
        p.mbs_session_id = find(&c, IE_MBS_SESSION_IDENTIFIER).map(|m| m.value.clone());
        Ok(p)
    }
}

/// Create PDR and (with optional members) Update PDR.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Pdr {
    pub id: u16,
    pub precedence: Option<u32>,
    pub pdi: Option<Pdi>,
    /// Outer Header Removal description (0 = GTP-U/UDP/IPv4).
    pub outer_header_removal: Option<u8>,
    pub far_id: Option<u32>,
    pub urr_ids: Vec<u32>,
    pub qer_ids: Vec<u32>,
}

impl Pdr {
    pub fn encode(&self, update: bool) -> PfcpIe {
        let mut c = vec![ie(IE_PDR_ID, self.id.to_be_bytes().to_vec())];
        if let Some(p) = self.precedence {
            c.push(ie(IE_PRECEDENCE, p.to_be_bytes().to_vec()));
        }
        if let Some(p) = &self.pdi {
            c.push(p.encode());
        }
        if let Some(o) = self.outer_header_removal {
            c.push(ie(IE_OUTER_HEADER_REMOVAL, vec![o]));
        }
        if let Some(f) = self.far_id {
            c.push(ie(IE_FAR_ID, f.to_be_bytes().to_vec()));
        }
        for u in &self.urr_ids {
            c.push(ie(IE_URR_ID, u.to_be_bytes().to_vec()));
        }
        for q in &self.qer_ids {
            c.push(ie(IE_QER_ID, q.to_be_bytes().to_vec()));
        }
        grouped(if update { IE_UPDATE_PDR } else { IE_CREATE_PDR }, c)
    }

    pub fn decode(i: &PfcpIe, update: bool) -> R<Self> {
        let c = kids(i)?;
        let mut p = Pdr { id: u16_of(need(&c, IE_PDR_ID, "PDR ID")?, "PDR ID")?, ..Default::default() };
        if let Some(x) = find(&c, IE_PRECEDENCE) {
            p.precedence = Some(u32_of(x, "Precedence")?);
        } else if !update {
            return Err(RuleError::Missing("Precedence"));
        }
        match find(&c, IE_PDI) {
            Some(x) => p.pdi = Some(Pdi::decode(x)?),
            None if !update => return Err(RuleError::Missing("PDI")),
            None => {}
        }
        if let Some(x) = find(&c, IE_OUTER_HEADER_REMOVAL) {
            p.outer_header_removal = Some(u8_of(x, "Outer Header Removal")?);
        }
        if let Some(x) = find(&c, IE_FAR_ID) {
            p.far_id = Some(u32_of(x, "FAR ID")?);
        }
        for x in all(&c, IE_URR_ID) {
            p.urr_ids.push(u32_of(x, "URR ID")?);
        }
        for x in all(&c, IE_QER_ID) {
            p.qer_ids.push(u32_of(x, "QER ID")?);
        }
        Ok(p)
    }
}

// ---- FAR ----------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Ohc {
    /// Outer Header Creation Description bit 1 = GTP-U/UDP/IPv4 (8.2.56).
    pub teid: u32,
    pub addr: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Fwd {
    pub dest_interface: Option<u8>,
    pub network_instance: Option<String>,
    pub ohc: Option<Ohc>,
    /// Transport Level Marking (8.2.12): the ToS / Traffic Class octet (DSCP in the upper six bits) the UP function writes
    /// into the outer IP header; on the wire it is followed by the mask 0xFC, so the ECN bits are left alone.
    pub tlm: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Far {
    pub id: u32,
    pub apply_action: Option<u8>,
    pub fwd: Option<Fwd>,
    pub bar_id: Option<u8>,
}

impl Far {
    pub fn encode(&self, update: bool) -> PfcpIe {
        let mut c = vec![ie(IE_FAR_ID, self.id.to_be_bytes().to_vec())];
        if let Some(a) = self.apply_action {
            c.push(ie(IE_APPLY_ACTION, vec![a, 0]));
        }
        if let Some(f) = &self.fwd {
            let mut k = Vec::new();
            if let Some(d) = f.dest_interface {
                k.push(ie(IE_DESTINATION_INTERFACE, vec![d]));
            }
            if let Some(n) = &f.network_instance {
                k.push(ie(IE_NETWORK_INSTANCE, n.as_bytes()));
            }
            if let Some(o) = &f.ohc {
                // description (2 octets, 0x0100 = GTP-U/UDP/IPv4), TEID, IPv4
                let mut v = vec![0x01, 0x00];
                v.extend_from_slice(&o.teid.to_be_bytes());
                v.extend_from_slice(&o.addr.unwrap_or(Ipv4Addr::UNSPECIFIED).octets());
                k.push(ie(IE_OUTER_HEADER_CREATION, v));
            }
            if let Some(t) = f.tlm {
                k.push(ie(IE_TRANSPORT_LEVEL_MARKING, vec![t & 0xfc, 0xfc]));
            }
            c.push(grouped(if update { IE_UPDATE_FORWARDING_PARAMETERS } else { IE_FORWARDING_PARAMETERS }, k));
        }
        if let Some(b) = self.bar_id {
            c.push(ie(IE_BAR_ID, vec![b]));
        }
        grouped(if update { IE_UPDATE_FAR } else { IE_CREATE_FAR }, c)
    }

    pub fn decode(i: &PfcpIe, update: bool) -> R<Self> {
        let c = kids(i)?;
        let mut f = Far { id: u32_of(need(&c, IE_FAR_ID, "FAR ID")?, "FAR ID")?, ..Default::default() };
        match find(&c, IE_APPLY_ACTION) {
            Some(a) => f.apply_action = Some(u8_of(a, "Apply Action")?),
            None if !update => return Err(RuleError::Missing("Apply Action")),
            None => {}
        }
        if let Some(p) = find(&c, if update { IE_UPDATE_FORWARDING_PARAMETERS } else { IE_FORWARDING_PARAMETERS }) {
            let k = kids(p)?;
            let mut fw = Fwd::default();
            if let Some(d) = find(&k, IE_DESTINATION_INTERFACE) {
                fw.dest_interface = Some(u8_of(d, "Destination Interface")? & 0x0f);
            }
            if let Some(n) = find(&k, IE_NETWORK_INSTANCE) {
                fw.network_instance = Some(String::from_utf8_lossy(&n.value).into_owned());
            }
            if let Some(o) = find(&k, IE_OUTER_HEADER_CREATION) {
                let b = &o.value;
                if b.len() < 2 || b[0] & 0x01 == 0 {
                    return Err(RuleError::Malformed("Outer Header Creation (only GTP-U/UDP/IPv4)"));
                }
                if b.len() != 10 {
                    return Err(RuleError::Malformed("Outer Header Creation length"));
                }
                fw.ohc = Some(Ohc { teid: u32::from_be_bytes(b[2..6].try_into().unwrap()), addr: Some(Ipv4Addr::new(b[6], b[7], b[8], b[9])) });
            }
            if let Some(t) = find(&k, IE_TRANSPORT_LEVEL_MARKING) {
                if t.value.len() < 2 {
                    return Err(RuleError::Malformed("Transport Level Marking length"));
                }
                fw.tlm = Some(t.value[0] & t.value[1]);
            }
            f.fwd = Some(fw);
        }
        if let Some(b) = find(&c, IE_BAR_ID) {
            f.bar_id = Some(u8_of(b, "BAR ID")?);
        }
        Ok(f)
    }
}

// ---- QER ----------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Qer {
    pub id: u32,
    pub correlation_id: Option<u32>,
    /// (ul closed, dl closed); `None` leaves the gate as is on update.
    pub gate: Option<(bool, bool)>,
    /// (UL, DL) in kbps.
    pub mbr_kbps: Option<(u64, u64)>,
    pub gbr_kbps: Option<(u64, u64)>,
    pub qfi: Option<u8>,
}

fn kbps_pair(t: u16, v: (u64, u64)) -> PfcpIe {
    let mut b = Vec::with_capacity(10);
    b.extend_from_slice(&v.0.to_be_bytes()[3..]);
    b.extend_from_slice(&v.1.to_be_bytes()[3..]);
    ie(t, b)
}

fn kbps_of(i: &PfcpIe, what: &'static str) -> R<(u64, u64)> {
    let b = i.value.get(..10).ok_or(RuleError::Malformed(what))?;
    let r = |s: &[u8]| s.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x));
    Ok((r(&b[..5]), r(&b[5..])))
}

impl Qer {
    pub fn encode(&self, update: bool) -> PfcpIe {
        let mut c = vec![ie(IE_QER_ID, self.id.to_be_bytes().to_vec())];
        if let Some(x) = self.correlation_id {
            c.push(ie(IE_QER_CORRELATION_ID, x.to_be_bytes().to_vec()));
        }
        if let Some((ul, dl)) = self.gate {
            c.push(ie(IE_GATE_STATUS, vec![(u8::from(ul) << 2) | u8::from(dl)]));
        }
        if let Some(m) = self.mbr_kbps {
            c.push(kbps_pair(IE_MBR, m));
        }
        if let Some(g) = self.gbr_kbps {
            c.push(kbps_pair(IE_GBR, g));
        }
        if let Some(q) = self.qfi {
            c.push(ie(IE_QFI, vec![q & 0x3f]));
        }
        grouped(if update { IE_UPDATE_QER } else { IE_CREATE_QER }, c)
    }

    pub fn decode(i: &PfcpIe, update: bool) -> R<Self> {
        let c = kids(i)?;
        let mut q = Qer { id: u32_of(need(&c, IE_QER_ID, "QER ID")?, "QER ID")?, ..Default::default() };
        if let Some(x) = find(&c, IE_QER_CORRELATION_ID) {
            q.correlation_id = Some(u32_of(x, "QER Correlation ID")?);
        }
        match find(&c, IE_GATE_STATUS) {
            Some(g) => {
                let b = u8_of(g, "Gate Status")?;
                q.gate = Some((b >> 2 & 3 != 0, b & 3 != 0));
            }
            None if !update => return Err(RuleError::Missing("Gate Status")),
            None => {}
        }
        if let Some(x) = find(&c, IE_MBR) {
            q.mbr_kbps = Some(kbps_of(x, "MBR")?);
        }
        if let Some(x) = find(&c, IE_GBR) {
            q.gbr_kbps = Some(kbps_of(x, "GBR")?);
        }
        if let Some(x) = find(&c, IE_QFI) {
            q.qfi = Some(u8_of(x, "QFI")? & 0x3f);
        }
        Ok(q)
    }
}

// ---- URR ----------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct VolThreshold {
    pub total: Option<u64>,
    pub ul: Option<u64>,
    pub dl: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Urr {
    pub id: u32,
    /// Measurement Method: bit1 DURAT, bit2 VOLUM, bit3 EVENT.
    pub method: Option<u8>,
    /// Reporting Triggers, octet 5 in the high byte: PERIO 0x0100, VOLTH 0x0200, TIMTH 0x0400.
    pub triggers: Option<u16>,
    pub measurement_period: Option<u32>,
    pub volume_threshold: Option<VolThreshold>,
    pub time_threshold: Option<u32>,
}

fn vol_ie(t: u16, flags_total_ul_dl: (Option<u64>, Option<u64>, Option<u64>)) -> PfcpIe {
    let (t_, u_, d_) = flags_total_ul_dl;
    let mut f = 0u8;
    let mut v = vec![0];
    for (bit, x) in [(1u8, t_), (2, u_), (4, d_)] {
        if let Some(x) = x {
            f |= bit;
            v.extend_from_slice(&x.to_be_bytes());
        }
    }
    v[0] = f;
    ie(t, v)
}

impl Urr {
    pub fn encode(&self, update: bool) -> PfcpIe {
        let mut c = vec![ie(IE_URR_ID, self.id.to_be_bytes().to_vec())];
        if let Some(m) = self.method {
            c.push(ie(IE_MEASUREMENT_METHOD, vec![m]));
        }
        if let Some(t) = self.triggers {
            c.push(ie(IE_REPORTING_TRIGGERS, vec![(t >> 8) as u8, t as u8]));
        }
        if let Some(p) = self.measurement_period {
            c.push(ie(IE_MEASUREMENT_PERIOD, p.to_be_bytes().to_vec()));
        }
        if let Some(v) = &self.volume_threshold {
            c.push(vol_ie(IE_VOLUME_THRESHOLD, (v.total, v.ul, v.dl)));
        }
        if let Some(t) = self.time_threshold {
            c.push(ie(IE_TIME_THRESHOLD, t.to_be_bytes().to_vec()));
        }
        grouped(if update { IE_UPDATE_URR } else { IE_CREATE_URR }, c)
    }

    pub fn decode(i: &PfcpIe, update: bool) -> R<Self> {
        let c = kids(i)?;
        let mut u = Urr { id: u32_of(need(&c, IE_URR_ID, "URR ID")?, "URR ID")?, ..Default::default() };
        match find(&c, IE_MEASUREMENT_METHOD) {
            Some(m) => u.method = Some(u8_of(m, "Measurement Method")?),
            None if !update => return Err(RuleError::Missing("Measurement Method")),
            None => {}
        }
        match find(&c, IE_REPORTING_TRIGGERS) {
            Some(t) => {
                let b = t.value.first().copied().ok_or(RuleError::Malformed("Reporting Triggers"))?;
                u.triggers = Some(u16::from(b) << 8 | u16::from(t.value.get(1).copied().unwrap_or(0)));
            }
            None if !update => return Err(RuleError::Missing("Reporting Triggers")),
            None => {}
        }
        if let Some(p) = find(&c, IE_MEASUREMENT_PERIOD) {
            u.measurement_period = Some(u32_of(p, "Measurement Period")?);
        }
        if let Some(v) = find(&c, IE_VOLUME_THRESHOLD) {
            u.volume_threshold = Some(decode_vol3(v)?);
        }
        if let Some(t) = find(&c, IE_TIME_THRESHOLD) {
            u.time_threshold = Some(u32_of(t, "Time Threshold")?);
        }
        Ok(u)
    }
}

fn decode_vol3(i: &PfcpIe) -> R<VolThreshold> {
    let b = &i.value;
    let f = *b.first().ok_or(RuleError::Malformed("volume flags"))?;
    let mut o = 1;
    let mut r = VolThreshold::default();
    for (bit, slot) in [(1u8, &mut r.total), (2, &mut r.ul), (4, &mut r.dl)] {
        if f & bit != 0 {
            *slot = Some(u64::from_be_bytes(b.get(o..o + 8).ok_or(RuleError::Malformed("volume field"))?.try_into().unwrap()));
            o += 8;
        }
    }
    Ok(r)
}

// ---- BAR ----------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Bar {
    pub id: u8,
    /// Downlink Data Notification Delay in units of 50 ms.
    pub dl_notification_delay: Option<u8>,
    pub suggested_packets: Option<u8>,
}

impl Bar {
    pub fn encode(&self, kind: u16) -> PfcpIe {
        let mut c = vec![ie(IE_BAR_ID, vec![self.id])];
        if let Some(d) = self.dl_notification_delay {
            c.push(ie(46, vec![d]));
        }
        if let Some(s) = self.suggested_packets {
            c.push(ie(IE_SUGGESTED_BUFFERING_PACKETS_COUNT, vec![s]));
        }
        grouped(kind, c)
    }

    pub fn decode(i: &PfcpIe) -> R<Self> {
        let c = kids(i)?;
        Ok(Bar {
            id: u8_of(need(&c, IE_BAR_ID, "BAR ID")?, "BAR ID")?,
            dl_notification_delay: find(&c, 46).and_then(|x| x.value.first().copied()),
            suggested_packets: find(&c, IE_SUGGESTED_BUFFERING_PACKETS_COUNT).and_then(|x| x.value.first().copied()),
        })
    }
}

// ---- usage and DL data reports ----------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct VolMeasurement {
    pub total: u64,
    pub ul: u64,
    pub dl: u64,
    pub total_pkts: u64,
    pub ul_pkts: u64,
    pub dl_pkts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UsageReport {
    pub urr_id: u32,
    pub ur_seqn: u32,
    /// Usage Report Trigger octets 5 and 6 (octet 5 in the high byte).
    pub trigger: u16,
    pub start_time: Option<u32>,
    pub end_time: Option<u32>,
    pub volume: Option<VolMeasurement>,
    pub duration_s: Option<u32>,
    pub first_packet: Option<u32>,
    pub last_packet: Option<u32>,
    pub query_urr_reference: Option<u32>,
}

impl UsageReport {
    pub fn encode(&self, kind: u16) -> PfcpIe {
        let mut c = vec![
            ie(IE_URR_ID, self.urr_id.to_be_bytes().to_vec()),
            ie(IE_UR_SEQN, self.ur_seqn.to_be_bytes().to_vec()),
            ie(IE_USAGE_REPORT_TRIGGER, vec![(self.trigger >> 8) as u8, self.trigger as u8]),
        ];
        if let Some(t) = self.start_time {
            c.push(ie(IE_START_TIME, t.to_be_bytes().to_vec()));
        }
        if let Some(t) = self.end_time {
            c.push(ie(IE_END_TIME, t.to_be_bytes().to_vec()));
        }
        if let Some(v) = &self.volume {
            let mut b = vec![0x3f]; // TOVOL ULVOL DLVOL TONOP ULNOP DLNOP
            for x in [v.total, v.ul, v.dl, v.total_pkts, v.ul_pkts, v.dl_pkts] {
                b.extend_from_slice(&x.to_be_bytes());
            }
            c.push(ie(IE_VOLUME_MEASUREMENT, b));
        }
        if let Some(d) = self.duration_s {
            c.push(ie(IE_DURATION_MEASUREMENT, d.to_be_bytes().to_vec()));
        }
        if let Some(t) = self.first_packet {
            c.push(ie(IE_TIME_OF_FIRST_PACKET, t.to_be_bytes().to_vec()));
        }
        if let Some(t) = self.last_packet {
            c.push(ie(IE_TIME_OF_LAST_PACKET, t.to_be_bytes().to_vec()));
        }
        if let Some(q) = self.query_urr_reference {
            c.push(ie(IE_QUERY_URR_REFERENCE, q.to_be_bytes().to_vec()));
        }
        grouped(kind, c)
    }

    pub fn decode(i: &PfcpIe) -> R<Self> {
        let c = kids(i)?;
        let trig = need(&c, IE_USAGE_REPORT_TRIGGER, "Usage Report Trigger")?;
        let mut r = UsageReport {
            urr_id: u32_of(need(&c, IE_URR_ID, "URR ID")?, "URR ID")?,
            ur_seqn: u32_of(need(&c, IE_UR_SEQN, "UR-SEQN")?, "UR-SEQN")?,
            trigger: u16::from(u8_of(trig, "Usage Report Trigger")?) << 8 | u16::from(trig.value.get(1).copied().unwrap_or(0)),
            ..Default::default()
        };
        r.start_time = find(&c, IE_START_TIME).map(|x| u32_of(x, "Start Time")).transpose()?;
        r.end_time = find(&c, IE_END_TIME).map(|x| u32_of(x, "End Time")).transpose()?;
        r.duration_s = find(&c, IE_DURATION_MEASUREMENT).map(|x| u32_of(x, "Duration")).transpose()?;
        r.first_packet = find(&c, IE_TIME_OF_FIRST_PACKET).map(|x| u32_of(x, "Time of First Packet")).transpose()?;
        r.last_packet = find(&c, IE_TIME_OF_LAST_PACKET).map(|x| u32_of(x, "Time of Last Packet")).transpose()?;
        r.query_urr_reference = find(&c, IE_QUERY_URR_REFERENCE).map(|x| u32_of(x, "Query URR Reference")).transpose()?;
        if let Some(v) = find(&c, IE_VOLUME_MEASUREMENT) {
            let b = &v.value;
            let f = *b.first().ok_or(RuleError::Malformed("Volume Measurement"))?;
            let mut o = 1;
            let mut m = VolMeasurement::default();
            for (bit, slot) in [(1u8, &mut m.total), (2, &mut m.ul), (4, &mut m.dl), (8, &mut m.total_pkts), (16, &mut m.ul_pkts), (32, &mut m.dl_pkts)] {
                if f & bit != 0 {
                    *slot = u64::from_be_bytes(b.get(o..o + 8).ok_or(RuleError::Malformed("Volume Measurement field"))?.try_into().unwrap());
                    o += 8;
                }
            }
            r.volume = Some(m);
        }
        Ok(r)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DlDataReport {
    pub pdr_ids: Vec<u16>,
    /// Downlink Data Service Information per PDR: QFI of the buffered packet.
    pub qfi: Vec<Option<u8>>,
}

impl DlDataReport {
    fn encode(&self) -> PfcpIe {
        let mut c: Vec<PfcpIe> = self.pdr_ids.iter().map(|p| ie(IE_PDR_ID, p.to_be_bytes().to_vec())).collect();
        for q in &self.qfi {
            // flags: bit1 PPI, bit2 QFII; QFI present => QFII
            c.push(match q {
                Some(q) => ie(IE_DOWNLINK_DATA_SERVICE_INFORMATION, vec![0x02, q & 0x3f]),
                None => ie(IE_DOWNLINK_DATA_SERVICE_INFORMATION, vec![0x00]),
            });
        }
        grouped(IE_DOWNLINK_DATA_REPORT, c)
    }

    fn decode(i: &PfcpIe) -> R<Self> {
        let c = kids(i)?;
        let mut r = DlDataReport::default();
        for p in all(&c, IE_PDR_ID) {
            r.pdr_ids.push(u16_of(p, "PDR ID")?);
        }
        if r.pdr_ids.is_empty() {
            return Err(RuleError::Missing("PDR ID in Downlink Data Report"));
        }
        for s in all(&c, IE_DOWNLINK_DATA_SERVICE_INFORMATION) {
            let f = u8_of(s, "DL Data Service Information")?;
            let mut o = 1;
            if f & 1 != 0 {
                o += 1;
            }
            r.qfi.push(if f & 2 != 0 { s.value.get(o).map(|q| q & 0x3f) } else { None });
        }
        Ok(r)
    }
}

// ---- node-level messages -----------------------------------------------------------------------------------------------------------

pub fn node_id_v4(a: Ipv4Addr) -> PfcpIe {
    let mut v = vec![0];
    v.extend_from_slice(&a.octets());
    ie(IE_NODE_ID, v)
}

pub fn parse_node_id(i: &PfcpIe) -> R<Ipv4Addr> {
    if i.value.len() == 5 && i.value[0] == 0 {
        Ok(Ipv4Addr::new(i.value[1], i.value[2], i.value[3], i.value[4]))
    } else {
        Err(RuleError::Malformed("Node ID (IPv4 only)"))
    }
}

pub fn f_seid_v4(seid: u64, a: Ipv4Addr) -> PfcpIe {
    let mut v = vec![0x02];
    v.extend_from_slice(&seid.to_be_bytes());
    v.extend_from_slice(&a.octets());
    ie(IE_F_SEID, v)
}

pub fn parse_f_seid(i: &PfcpIe) -> R<(u64, Ipv4Addr)> {
    if i.value.len() == 13 && i.value[0] & 0x02 != 0 {
        Ok((u64::from_be_bytes(i.value[1..9].try_into().unwrap()), Ipv4Addr::new(i.value[9], i.value[10], i.value[11], i.value[12])))
    } else {
        Err(RuleError::Malformed("F-SEID (IPv4 only)"))
    }
}

pub fn cause_ie(c: u8) -> PfcpIe {
    ie(IE_CAUSE, vec![c])
}

pub fn recovery_ie(ts: u32) -> PfcpIe {
    ie(IE_RECOVERY_TIME_STAMP, ts.to_be_bytes().to_vec())
}

pub fn cause_of(ies: &[PfcpIe]) -> Option<u8> {
    find(ies, IE_CAUSE).and_then(|c| c.value.first().copied())
}

fn msg(message_type: u8, seid: Option<u64>, seq: u32, ies: Vec<PfcpIe>) -> Vec<u8> {
    PfcpMessage { message_type, seid, sequence_number: seq, information_elements: ies }.encode().expect("PFCP message encodes")
}

pub fn heartbeat_request(seq: u32, recovery: u32) -> Vec<u8> {
    msg(MT_HEARTBEAT_REQUEST, None, seq, vec![recovery_ie(recovery)])
}

pub fn heartbeat_response(seq: u32, recovery: u32) -> Vec<u8> {
    msg(MT_HEARTBEAT_RESPONSE, None, seq, vec![recovery_ie(recovery)])
}

/// UP Function Features octet 5/6 bits used by the model (8.2.25): bit1 BUCP, bit2 DDND, bit3 DLBD, bit4 TRST,
/// bit5 FTUP, bit6 PFDM, bit7 HEEU, bit8 TREU; octet 6: bit1 EMPU ...
pub const UPF_FEAT_BUCP: u16 = 0x0100;
pub const UPF_FEAT_DDND: u16 = 0x0200;
pub const UPF_FEAT_DLBD: u16 = 0x0400;
pub const UPF_FEAT_FTUP: u16 = 0x1000;

pub fn association_setup_request(seq: u32, node: Ipv4Addr, recovery: u32, cp_features: u8) -> Vec<u8> {
    let mut ies = vec![node_id_v4(node), recovery_ie(recovery)];
    if cp_features != 0 {
        ies.push(ie(IE_CP_FUNCTION_FEATURES, vec![cp_features]));
    }
    msg(MT_ASSOCIATION_SETUP_REQUEST, None, seq, ies)
}

pub fn association_setup_response(seq: u32, node: Ipv4Addr, cause: u8, recovery: u32, up_features: u16) -> Vec<u8> {
    let mut ies = vec![node_id_v4(node), cause_ie(cause), recovery_ie(recovery)];
    if up_features != 0 {
        ies.push(ie(IE_UP_FUNCTION_FEATURES, vec![(up_features >> 8) as u8, up_features as u8]));
    }
    msg(MT_ASSOCIATION_SETUP_RESPONSE, None, seq, ies)
}

/// Association Update Request (7.4.4.3): refreshed feature sets, optional release request by the UP function.
pub fn association_update_request(seq: u32, node: Ipv4Addr, up_features: Option<u16>, cp_features: Option<u8>, release_request: bool) -> Vec<u8> {
    let mut ies = vec![node_id_v4(node)];
    if let Some(f) = up_features {
        ies.push(ie(IE_UP_FUNCTION_FEATURES, vec![(f >> 8) as u8, f as u8]));
    }
    if let Some(f) = cp_features {
        ies.push(ie(IE_CP_FUNCTION_FEATURES, vec![f]));
    }
    if release_request {
        ies.push(ie(IE_PFCP_ASSOCIATION_RELEASE_REQUEST, vec![0x01])); // SARR
    }
    msg(MT_ASSOCIATION_UPDATE_REQUEST, None, seq, ies)
}

pub fn association_update_response(seq: u32, node: Ipv4Addr, cause: u8) -> Vec<u8> {
    msg(MT_ASSOCIATION_UPDATE_RESPONSE, None, seq, vec![node_id_v4(node), cause_ie(cause)])
}

pub fn association_release_request(seq: u32, node: Ipv4Addr) -> Vec<u8> {
    msg(MT_ASSOCIATION_RELEASE_REQUEST, None, seq, vec![node_id_v4(node)])
}

pub fn association_release_response(seq: u32, node: Ipv4Addr, cause: u8) -> Vec<u8> {
    msg(MT_ASSOCIATION_RELEASE_RESPONSE, None, seq, vec![node_id_v4(node), cause_ie(cause)])
}

// ---- session establishment ---------------------------------------------------------------------------------------------------------------

/// 3GPP TS 29.244 §7.5.2.8 Multi-Access Rule (MAR) for ATSSS MA-PDU sessions.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Mar {
    pub id: u16,
    /// 0 = ATSSS-LL, 1 = MPTCP, 2 = MPQUIC (TS 29.244 8.2.129).
    pub steering_functionality: u8,
    /// 0 = Active-Standby, 1 = Smallest Delay, 2 = Load Balancing, 3 = Priority-Based, 4 = Redundant (8.2.130).
    pub steering_mode: u8,
    pub tgpp_far_id: Option<u32>,
    pub non_tgpp_far_id: Option<u32>,
    pub tgpp_weight: Option<u8>,
    pub non_tgpp_weight: Option<u8>,
}

impl Mar {
    pub fn encode(&self, update: bool) -> PfcpIe {
        let mut c = vec![
            ie(IE_MAR_ID, self.id.to_be_bytes().to_vec()),
            ie(IE_STEERING_FUNCTIONALITY, vec![self.steering_functionality]),
            ie(IE_STEERING_MODE, vec![self.steering_mode]),
        ];
        if let Some(far) = self.tgpp_far_id {
            let mut g = vec![ie(IE_FAR_ID, far.to_be_bytes().to_vec())];
            if let Some(w) = self.tgpp_weight {
                g.push(ie(IE_WEIGHT, vec![w]));
            }
            c.push(grouped(IE_3GPP_ACCESS_FWD_ACTION_INFO, g));
        }
        if let Some(far) = self.non_tgpp_far_id {
            let mut g = vec![ie(IE_FAR_ID, far.to_be_bytes().to_vec())];
            if let Some(w) = self.non_tgpp_weight {
                g.push(ie(IE_WEIGHT, vec![w]));
            }
            c.push(grouped(IE_NON_3GPP_ACCESS_FWD_ACTION_INFO, g));
        }
        grouped(if update { IE_UPDATE_MAR } else { IE_CREATE_MAR }, c)
    }

    pub fn decode(i: &PfcpIe) -> R<Self> {
        let k = kids(i)?;
        let id = u16::from_be_bytes(
            find(&k, IE_MAR_ID)
                .and_then(|x| x.value.as_slice().try_into().ok())
                .ok_or(RuleError::Malformed("MAR ID"))?,
        );
        let steering_functionality = find(&k, IE_STEERING_FUNCTIONALITY).and_then(|x| x.value.first().copied()).unwrap_or(0);
        let steering_mode = find(&k, IE_STEERING_MODE).and_then(|x| x.value.first().copied()).unwrap_or(0);
        let parse_access = |t: u16| -> R<(Option<u32>, Option<u8>)> {
            let Some(g) = find(&k, t) else { return Ok((None, None)) };
            let gk = kids(g)?;
            let far = find(&gk, IE_FAR_ID).and_then(|x| x.value.as_slice().try_into().ok()).map(u32::from_be_bytes);
            let w = find(&gk, IE_WEIGHT).and_then(|x| x.value.first().copied());
            Ok((far, w))
        };
        let (tgpp_far_id, tgpp_weight) = parse_access(IE_3GPP_ACCESS_FWD_ACTION_INFO)?;
        let (non_tgpp_far_id, non_tgpp_weight) = parse_access(IE_NON_3GPP_ACCESS_FWD_ACTION_INFO)?;
        Ok(Self { id, steering_functionality, steering_mode, tgpp_far_id, non_tgpp_far_id, tgpp_weight, non_tgpp_weight })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Rules {
    pub pdrs: Vec<Pdr>,
    pub fars: Vec<Far>,
    pub qers: Vec<Qer>,
    pub urrs: Vec<Urr>,
    pub bars: Vec<Bar>,
    pub mars: Vec<Mar>,
}

impl Rules {
    fn encode_create(&self, ies: &mut Vec<PfcpIe>) {
        ies.extend(self.pdrs.iter().map(|p| p.encode(false)));
        ies.extend(self.fars.iter().map(|f| f.encode(false)));
        ies.extend(self.urrs.iter().map(|u| u.encode(false)));
        ies.extend(self.qers.iter().map(|q| q.encode(false)));
        ies.extend(self.bars.iter().map(|b| b.encode(IE_CREATE_BAR)));
        ies.extend(self.mars.iter().map(|m| m.encode(false)));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SessionEstablishment {
    pub node: Ipv4Addr,
    pub cp_seid: u64,
    pub cp_addr: Ipv4Addr,
    pub rules: Rules,
}

impl SessionEstablishment {
    pub fn encode(&self, seq: u32) -> Vec<u8> {
        let mut ies = vec![node_id_v4(self.node), f_seid_v4(self.cp_seid, self.cp_addr)];
        self.rules.encode_create(&mut ies);
        msg(MT_SESSION_ESTABLISHMENT_REQUEST, Some(0), seq, ies)
    }

    pub fn decode(m: &PfcpMessage) -> R<Self> {
        let c = &m.information_elements;
        let (cp_seid, cp_addr) = parse_f_seid(need(c, IE_F_SEID, "CP F-SEID")?)?;
        Ok(Self {
            node: parse_node_id(need(c, IE_NODE_ID, "Node ID")?)?,
            cp_seid,
            cp_addr,
            rules: Rules {
                pdrs: all(c, IE_CREATE_PDR).map(|i| Pdr::decode(i, false)).collect::<R<_>>()?,
                fars: all(c, IE_CREATE_FAR).map(|i| Far::decode(i, false)).collect::<R<_>>()?,
                urrs: all(c, IE_CREATE_URR).map(|i| Urr::decode(i, false)).collect::<R<_>>()?,
                qers: all(c, IE_CREATE_QER).map(|i| Qer::decode(i, false)).collect::<R<_>>()?,
                bars: all(c, IE_CREATE_BAR).map(Bar::decode).collect::<R<_>>()?,
                mars: all(c, IE_CREATE_MAR).map(Mar::decode).collect::<R<_>>()?,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct CreatedPdr {
    pub pdr_id: u16,
    pub local_f_teid: Option<FTeid>,
    pub ue_ips: Vec<UeIp>,
}

impl CreatedPdr {
    fn encode(&self) -> PfcpIe {
        let mut c = vec![ie(IE_PDR_ID, self.pdr_id.to_be_bytes().to_vec())];
        if let Some(f) = &self.local_f_teid {
            c.push(f.encode());
        }
        c.extend(self.ue_ips.iter().map(UeIp::encode));
        grouped(IE_CREATED_PDR, c)
    }

    fn decode(i: &PfcpIe) -> R<Self> {
        let c = kids(i)?;
        Ok(Self {
            pdr_id: u16_of(need(&c, IE_PDR_ID, "PDR ID")?, "PDR ID")?,
            local_f_teid: find(&c, IE_F_TEID).map(FTeid::decode).transpose()?,
            ue_ips: all(&c, IE_UE_IP_ADDRESS).map(UeIp::decode).collect::<R<_>>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SessionResponse {
    pub cause: u8,
    pub up_fseid: Option<(u64, Ipv4Addr)>,
    pub created_pdrs: Vec<CreatedPdr>,
    pub usage_reports: Vec<UsageReport>,
    pub offending_ie: Option<u16>,
    pub failed_rule_id: Option<(u8, u32)>,
    pub mbs_n4: Vec<MbsN4Info>,
}

impl SessionResponse {
    pub fn ok() -> Self {
        Self { cause: CAUSE_ACCEPTED, up_fseid: None, created_pdrs: vec![], usage_reports: vec![], offending_ie: None, failed_rule_id: None, mbs_n4: vec![] }
    }

    pub fn rejected(cause: u8) -> Self {
        Self { cause, ..Self::ok() }
    }

    /// Encode as the response `message_type` (51 establishment, 53 modification, 55 deletion).
    pub fn encode(&self, message_type: u8, seq: u32, cp_seid: u64, node: Ipv4Addr) -> Vec<u8> {
        let mut ies = Vec::new();
        if message_type == MT_SESSION_ESTABLISHMENT_RESPONSE {
            ies.push(node_id_v4(node));
        }
        ies.push(cause_ie(self.cause));
        if let Some(o) = self.offending_ie {
            ies.push(ie(IE_OFFENDING_IE, o.to_be_bytes().to_vec()));
        }
        if let Some((s, a)) = self.up_fseid {
            ies.push(f_seid_v4(s, a));
        }
        ies.extend(self.created_pdrs.iter().map(CreatedPdr::encode));
        let kind = if message_type == MT_SESSION_DELETION_RESPONSE { IE_USAGE_REPORT_SDR } else { IE_USAGE_REPORT_SMR };
        ies.extend(self.usage_reports.iter().map(|u| u.encode(kind)));
        if let Some((t, id)) = self.failed_rule_id {
            let mut v = vec![t];
            v.extend_from_slice(&id.to_be_bytes());
            ies.push(ie(IE_FAILED_RULE_ID, v));
        }
        ies.extend(self.mbs_n4.iter().map(MbsN4Info::encode));
        msg(message_type, Some(cp_seid), seq, ies)
    }

    pub fn decode(m: &PfcpMessage) -> R<Self> {
        let c = &m.information_elements;
        let cause = cause_of(c).ok_or(RuleError::Missing("Cause"))?;
        let mut usage = Vec::new();
        for i in c.iter().filter(|i| i.ie_type == IE_USAGE_REPORT_SMR || i.ie_type == IE_USAGE_REPORT_SDR) {
            usage.push(UsageReport::decode(i)?);
        }
        Ok(Self {
            cause,
            up_fseid: find(c, IE_F_SEID).map(parse_f_seid).transpose()?,
            created_pdrs: all(c, IE_CREATED_PDR).map(CreatedPdr::decode).collect::<R<_>>()?,
            usage_reports: usage,
            offending_ie: find(c, IE_OFFENDING_IE).map(|i| u16_of(i, "Offending IE")).transpose()?,
            failed_rule_id: find(c, IE_FAILED_RULE_ID).and_then(|i| Some((*i.value.first()?, u32::from_be_bytes(i.value.get(1..5)?.try_into().ok()?)))),
            mbs_n4: all(c, IE_MBS_SESSION_N4_INFORMATION).map(MbsN4Info::decode).collect::<R<_>>()?,
        })
    }
}

// ---- session modification ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SessionModification {
    pub create: Rules,
    pub update: Rules,
    pub remove_pdrs: Vec<u16>,
    pub remove_fars: Vec<u32>,
    pub remove_qers: Vec<u32>,
    pub remove_urrs: Vec<u32>,
    pub remove_bars: Vec<u8>,
    pub query_urrs: Vec<u32>,
    pub query_reference: Option<u32>,
    /// PFCPSMReq-Flags: bit1 DROBU, bit2 SNDEM, bit3 QAURR.
    pub flags: u8,
    /// MBS Session N4 Control Information IEs (Table 7.5.2.1-5): the MBS Session Identifier of each MBS session the PDU session
    /// is being associated with (unicast N19mb transport: no Multicast Transport Information).
    pub mbs_n4_control: Vec<Vec<u8>>,
}

impl SessionModification {
    pub fn encode(&self, seq: u32, up_seid: u64) -> Vec<u8> {
        let mut ies = Vec::new();
        self.create.encode_create(&mut ies);
        ies.extend(self.update.pdrs.iter().map(|p| p.encode(true)));
        ies.extend(self.update.fars.iter().map(|f| f.encode(true)));
        ies.extend(self.update.urrs.iter().map(|u| u.encode(true)));
        ies.extend(self.update.qers.iter().map(|q| q.encode(true)));
        ies.extend(self.update.bars.iter().map(|b| b.encode(IE_UPDATE_BAR_SMR)));
        ies.extend(self.remove_pdrs.iter().map(|p| grouped(IE_REMOVE_PDR, vec![ie(IE_PDR_ID, p.to_be_bytes().to_vec())])));
        ies.extend(self.remove_fars.iter().map(|p| grouped(IE_REMOVE_FAR, vec![ie(IE_FAR_ID, p.to_be_bytes().to_vec())])));
        ies.extend(self.remove_urrs.iter().map(|p| grouped(IE_REMOVE_URR, vec![ie(IE_URR_ID, p.to_be_bytes().to_vec())])));
        ies.extend(self.remove_qers.iter().map(|p| grouped(IE_REMOVE_QER, vec![ie(IE_QER_ID, p.to_be_bytes().to_vec())])));
        ies.extend(self.remove_bars.iter().map(|p| grouped(IE_REMOVE_BAR, vec![ie(IE_BAR_ID, vec![*p])])));
        for q in &self.query_urrs {
            ies.push(grouped(IE_QUERY_URR, vec![ie(IE_URR_ID, q.to_be_bytes().to_vec())]));
        }
        if let Some(r) = self.query_reference {
            ies.push(ie(IE_QUERY_URR_REFERENCE, r.to_be_bytes().to_vec()));
        }
        if self.flags != 0 {
            ies.push(ie(IE_PFCPSMREQ_FLAGS, vec![self.flags]));
        }
        ies.extend(self.mbs_n4_control.iter().map(|m| grouped(IE_MBS_SESSION_N4_CONTROL_INFORMATION, vec![ie(IE_MBS_SESSION_IDENTIFIER, m.clone())])));
        msg(MT_SESSION_MODIFICATION_REQUEST, Some(up_seid), seq, ies)
    }

    pub fn decode(m: &PfcpMessage) -> R<Self> {
        let c = &m.information_elements;
        let id32 = |t: u16, inner: u16, what: &'static str| -> R<Vec<u32>> { all(c, t).map(|i| u32_of(need(&kids(i)?, inner, what)?, what)).collect() };
        Ok(Self {
            create: Rules {
                pdrs: all(c, IE_CREATE_PDR).map(|i| Pdr::decode(i, false)).collect::<R<_>>()?,
                fars: all(c, IE_CREATE_FAR).map(|i| Far::decode(i, false)).collect::<R<_>>()?,
                urrs: all(c, IE_CREATE_URR).map(|i| Urr::decode(i, false)).collect::<R<_>>()?,
                qers: all(c, IE_CREATE_QER).map(|i| Qer::decode(i, false)).collect::<R<_>>()?,
                bars: all(c, IE_CREATE_BAR).map(Bar::decode).collect::<R<_>>()?,
                mars: all(c, IE_CREATE_MAR).map(Mar::decode).collect::<R<_>>()?,
            },
            update: Rules {
                pdrs: all(c, IE_UPDATE_PDR).map(|i| Pdr::decode(i, true)).collect::<R<_>>()?,
                fars: all(c, IE_UPDATE_FAR).map(|i| Far::decode(i, true)).collect::<R<_>>()?,
                urrs: all(c, IE_UPDATE_URR).map(|i| Urr::decode(i, true)).collect::<R<_>>()?,
                qers: all(c, IE_UPDATE_QER).map(|i| Qer::decode(i, true)).collect::<R<_>>()?,
                bars: all(c, IE_UPDATE_BAR_SMR).map(Bar::decode).collect::<R<_>>()?,
                mars: all(c, IE_UPDATE_MAR).map(Mar::decode).collect::<R<_>>()?,
            },
            remove_pdrs: all(c, IE_REMOVE_PDR).map(|i| u16_of(need(&kids(i)?, IE_PDR_ID, "PDR ID")?, "PDR ID")).collect::<R<_>>()?,
            remove_fars: id32(IE_REMOVE_FAR, IE_FAR_ID, "FAR ID")?,
            remove_qers: id32(IE_REMOVE_QER, IE_QER_ID, "QER ID")?,
            remove_urrs: id32(IE_REMOVE_URR, IE_URR_ID, "URR ID")?,
            remove_bars: all(c, IE_REMOVE_BAR).map(|i| u8_of(need(&kids(i)?, IE_BAR_ID, "BAR ID")?, "BAR ID")).collect::<R<_>>()?,
            query_urrs: id32(IE_QUERY_URR, IE_URR_ID, "URR ID")?,
            query_reference: find(c, IE_QUERY_URR_REFERENCE).map(|i| u32_of(i, "Query URR Reference")).transpose()?,
            flags: find(c, IE_PFCPSMREQ_FLAGS).and_then(|i| i.value.first().copied()).unwrap_or(0),
            mbs_n4_control: all(c, IE_MBS_SESSION_N4_CONTROL_INFORMATION).map(|i| Ok(need(&kids(i)?, IE_MBS_SESSION_IDENTIFIER, "MBS Session Identifier")?.value.clone())).collect::<R<_>>()?,
        })
    }
}

pub fn session_deletion_request(seq: u32, up_seid: u64) -> Vec<u8> {
    msg(MT_SESSION_DELETION_REQUEST, Some(up_seid), seq, vec![])
}

// ---- session report -----------------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SessionReport {
    pub dl_data: Option<DlDataReport>,
    pub usage: Vec<UsageReport>,
}

impl SessionReport {
    pub fn encode(&self, seq: u32, cp_seid: u64) -> Vec<u8> {
        let mut rt = 0u8;
        let mut ies = Vec::new();
        if self.dl_data.is_some() {
            rt |= RT_DLDR;
        }
        if !self.usage.is_empty() {
            rt |= RT_USAR;
        }
        ies.push(ie(IE_REPORT_TYPE, vec![rt]));
        if let Some(d) = &self.dl_data {
            ies.push(d.encode());
        }
        ies.extend(self.usage.iter().map(|u| u.encode(IE_USAGE_REPORT_SRR)));
        msg(MT_SESSION_REPORT_REQUEST, Some(cp_seid), seq, ies)
    }

    pub fn decode(m: &PfcpMessage) -> R<Self> {
        let c = &m.information_elements;
        let rt = u8_of(need(c, IE_REPORT_TYPE, "Report Type")?, "Report Type")?;
        let dl = if rt & RT_DLDR != 0 { Some(DlDataReport::decode(need(c, IE_DOWNLINK_DATA_REPORT, "Downlink Data Report")?)?) } else { None };
        let usage = all(c, IE_USAGE_REPORT_SRR).map(UsageReport::decode).collect::<R<Vec<_>>>()?;
        if rt & RT_USAR != 0 && usage.is_empty() {
            return Err(RuleError::Missing("Usage Report"));
        }
        Ok(Self { dl_data: dl, usage })
    }
}

/// Session Report Response (7.5.9): cause and an optional Update BAR.
pub fn session_report_response(seq: u32, up_seid: u64, cause: u8, update_bar: Option<&Bar>) -> Vec<u8> {
    let mut ies = vec![cause_ie(cause)];
    if let Some(b) = update_bar {
        ies.push(b.encode(IE_UPDATE_BAR_SRR));
    }
    msg(MT_SESSION_REPORT_RESPONSE, Some(up_seid), seq, ies)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt<T: PartialEq + core::fmt::Debug>(v: T, enc: impl Fn(&T) -> PfcpIe, dec: impl Fn(&PfcpIe) -> R<T>) {
        let i = enc(&v);
        let wire = encode_information_elements(&[i]).unwrap();
        let back = parse_information_elements(&wire).unwrap();
        assert_eq!(dec(&back[0]).unwrap(), v);
    }

    #[test]
    fn leaf_ies_round_trip() {
        rt(FTeid::choose_v4(), |x| x.encode(), FTeid::decode);
        rt(FTeid { choose: true, want_v4: true, choose_id: Some(7), ..Default::default() }, |x| x.encode(), FTeid::decode);
        rt(FTeid::given(0x1234, Ipv4Addr::new(10, 0, 0, 1)), |x| x.encode(), FTeid::decode);
        rt(UeIp { v4: Some(Ipv4Addr::new(10, 45, 0, 2)), destination: true, ..Default::default() }, |x| x.encode(), UeIp::decode);
        rt(UeIp { choose_v4: true, choose_v6: true, ..Default::default() }, |x| x.encode(), UeIp::decode);
        rt(UeIp { v6: Some("fd00::".parse().unwrap()), prefix_len: Some(64), ..Default::default() }, |x| x.encode(), UeIp::decode);
        let u = UsageReport {
            urr_id: 3,
            ur_seqn: 9,
            trigger: TRG_VOLTH,
            start_time: Some(5),
            end_time: Some(6),
            volume: Some(VolMeasurement { total: 3, ul: 1, dl: 2, total_pkts: 3, ul_pkts: 1, dl_pkts: 2 }),
            duration_s: Some(4),
            first_packet: Some(7),
            last_packet: Some(8),
            query_urr_reference: Some(11),
        };
        rt(u, |x| x.encode(IE_USAGE_REPORT_SRR), UsageReport::decode);
    }

    #[test]
    fn flag_octets_match_spec_bit_positions() {
        // F-TEID: V4 bit1, V6 bit2, CH bit3, CHID bit4
        assert_eq!(FTeid::choose_v4().encode().value, vec![0x05]);
        // UE IP: V6 bit1, V4 bit2, S/D bit3, IPv6D bit4, CHV4 bit5, CHV6 bit6, IP6PL bit7
        assert_eq!(UeIp { choose_v4: true, ..Default::default() }.encode().value, vec![0x10]);
        assert_eq!(UeIp { choose_v6: true, prefix_len: Some(64), ..Default::default() }.encode().value, vec![0x60, 64]);
        // Gate Status: UL bits 3-4, DL bits 1-2
        let q = Qer { id: 1, gate: Some((true, false)), ..Default::default() }.encode(false);
        let k = parse_information_elements(&q.value).unwrap();
        assert_eq!(find(&k, IE_GATE_STATUS).unwrap().value, vec![0x04]);
        // MBR: 5 octets UL then 5 octets DL, kbps
        let q = Qer { id: 1, gate: Some((false, false)), mbr_kbps: Some((1000, 2000)), ..Default::default() }.encode(false);
        let k = parse_information_elements(&q.value).unwrap();
        assert_eq!(find(&k, IE_MBR).unwrap().value, vec![0, 0, 0, 3, 0xe8, 0, 0, 0, 7, 0xd0]);
    }

    #[test]
    fn establishment_modification_and_report_round_trip() {
        let rules = Rules {
            pdrs: vec![Pdr {
                id: 1,
                precedence: Some(100),
                pdi: Some(Pdi { source_interface: IFACE_ACCESS, f_teid: Some(FTeid::choose_v4()), ue_ip: Some(UeIp { choose_v4: true, ..Default::default() }), qfi: Some(1), ..Default::default() }),
                outer_header_removal: Some(0),
                far_id: Some(1),
                urr_ids: vec![1],
                qer_ids: vec![1, 2],
            }],
            fars: vec![Far { id: 1, apply_action: Some(ACT_FORW), fwd: Some(Fwd { dest_interface: Some(IFACE_CORE), ..Default::default() }), bar_id: None }],
            qers: vec![Qer { id: 1, gate: Some((false, false)), mbr_kbps: Some((100, 200)), gbr_kbps: Some((10, 20)), qfi: Some(2), correlation_id: Some(5) }],
            urrs: vec![Urr { id: 1, method: Some(3), triggers: Some(TRG_PERIO | TRG_VOLTH), measurement_period: Some(60), volume_threshold: Some(VolThreshold { total: Some(1000), ul: None, dl: Some(5) }), time_threshold: Some(30) }],
            bars: vec![Bar { id: 1, dl_notification_delay: Some(2), suggested_packets: Some(10) }],
            mars: vec![],
        };
        let est = SessionEstablishment { node: Ipv4Addr::new(10, 0, 0, 1), cp_seid: 0x42, cp_addr: Ipv4Addr::new(10, 0, 0, 1), rules };
        let m = PfcpMessage::parse(&est.encode(7)).unwrap();
        assert_eq!((m.message_type, m.seid, m.sequence_number), (MT_SESSION_ESTABLISHMENT_REQUEST, Some(0), 7));
        assert_eq!(SessionEstablishment::decode(&m).unwrap(), est);

        let mut upd = SessionModification::default();
        upd.update.pdrs.push(Pdr { id: 1, far_id: Some(2), ..Default::default() });
        upd.update.fars.push(Far { id: 2, apply_action: Some(ACT_FORW), fwd: Some(Fwd { dest_interface: Some(IFACE_ACCESS), network_instance: None, ohc: Some(Ohc { teid: 9, addr: Some(Ipv4Addr::new(10, 0, 0, 9)) }), tlm: None }), bar_id: None });
        upd.update.qers.push(Qer { id: 1, mbr_kbps: Some((5, 5)), ..Default::default() });
        upd.create.qers.push(Qer { id: 9, gate: Some((false, false)), ..Default::default() });
        upd.remove_pdrs = vec![3];
        upd.remove_urrs = vec![4];
        upd.query_urrs = vec![1];
        upd.query_reference = Some(77);
        upd.flags = 0x04;
        let m = PfcpMessage::parse(&upd.encode(8, 0x99)).unwrap();
        assert_eq!(m.seid, Some(0x99));
        assert_eq!(SessionModification::decode(&m).unwrap(), upd);

        let rep = SessionReport {
            dl_data: Some(DlDataReport { pdr_ids: vec![2], qfi: vec![Some(5)] }),
            usage: vec![UsageReport { urr_id: 1, ur_seqn: 0, trigger: TRG_VOLTH, ..Default::default() }],
        };
        let m = PfcpMessage::parse(&rep.encode(3, 0x42)).unwrap();
        assert_eq!(SessionReport::decode(&m).unwrap(), rep);
        assert_eq!(find(&m.information_elements, IE_REPORT_TYPE).unwrap().value, vec![0x03]);
    }

    #[test]
    fn malformed_rules_are_rejected() {
        let mut m = PfcpMessage::parse(&SessionEstablishment { node: Ipv4Addr::LOCALHOST, cp_seid: 1, cp_addr: Ipv4Addr::LOCALHOST, rules: Rules { pdrs: vec![Pdr { id: 1, precedence: Some(1), pdi: Some(Pdi::default()), ..Default::default() }], ..Default::default() } }.encode(1)).unwrap();
        assert!(SessionEstablishment::decode(&m).is_ok());
        // truncate the PDR ID
        let pos = m.information_elements.iter().position(|i| i.ie_type == IE_CREATE_PDR).unwrap();
        let mut kids_ = parse_information_elements(&m.information_elements[pos].value).unwrap();
        kids_.retain(|i| i.ie_type != IE_PDR_ID);
        m.information_elements[pos] = grouped(IE_CREATE_PDR, kids_);
        assert_eq!(SessionEstablishment::decode(&m), Err(RuleError::Missing("PDR ID")));
        // short MBR
        let q = grouped(IE_CREATE_QER, vec![ie(IE_QER_ID, vec![0, 0, 0, 1]), ie(IE_GATE_STATUS, vec![0]), ie(IE_MBR, vec![1, 2, 3])]);
        assert_eq!(Qer::decode(&q, false), Err(RuleError::Malformed("MBR")));
        // F-TEID without V4/V6
        assert!(FTeid::decode(&ie(IE_F_TEID, vec![0x00])).is_err());
        // Outer Header Creation of unsupported kind
        let far = grouped(IE_CREATE_FAR, vec![ie(IE_FAR_ID, vec![0, 0, 0, 1]), ie(IE_APPLY_ACTION, vec![2, 0]), grouped(IE_FORWARDING_PARAMETERS, vec![ie(IE_OUTER_HEADER_CREATION, vec![0x04, 0x00, 1, 2, 3, 4])])]);
        assert!(Far::decode(&far, false).is_err());
        // missing report type
        let bad = PfcpMessage { message_type: MT_SESSION_REPORT_REQUEST, seid: Some(1), sequence_number: 1, information_elements: vec![] };
        assert_eq!(SessionReport::decode(&bad), Err(RuleError::Missing("Report Type")));
    }

    /// Transport Level Marking (TS 29.244 V19.6.0 8.2.12): type 30, two octets, ToS / Traffic Class then the mask 0xFC; the
    /// ECN bits never travel; a one-octet IE is malformed; an Update FAR carries it in Update Forwarding Parameters.
    #[test]
    fn transport_level_marking_round_trip_and_wire_octets() {
        for update in [false, true] {
            let far = Far { id: 2, apply_action: Some(ACT_FORW), fwd: Some(Fwd { dest_interface: Some(IFACE_ACCESS), network_instance: None, ohc: Some(Ohc { teid: 7, addr: Some(Ipv4Addr::new(10, 0, 0, 1)) }), tlm: Some(0xbb) }), bar_id: None };
            let e = far.encode(update);
            let fp = kids(&e).unwrap().into_iter().find(|i| i.ie_type == if update { IE_UPDATE_FORWARDING_PARAMETERS } else { IE_FORWARDING_PARAMETERS }).unwrap();
            let t = kids(&fp).unwrap().into_iter().find(|i| i.ie_type == IE_TRANSPORT_LEVEL_MARKING).unwrap();
            assert_eq!(t.value, vec![0xb8, 0xfc]);
            assert_eq!(Far::decode(&e, update).unwrap().fwd.unwrap().tlm, Some(0xb8));
        }
        let bad = grouped(IE_CREATE_FAR, vec![ie(IE_FAR_ID, vec![0, 0, 0, 1]), ie(IE_APPLY_ACTION, vec![2, 0]), grouped(IE_FORWARDING_PARAMETERS, vec![ie(IE_TRANSPORT_LEVEL_MARKING, vec![0xb8])])]);
        assert!(matches!(Far::decode(&bad, false), Err(RuleError::Malformed("Transport Level Marking length"))));
        let none = Far { id: 2, apply_action: Some(ACT_FORW), fwd: Some(Fwd { dest_interface: Some(IFACE_ACCESS), ..Default::default() }), bar_id: None };
        assert_eq!(Far::decode(&none.encode(false), false).unwrap().fwd.unwrap().tlm, None);
    }

    #[test]
    fn atsss_mar_round_trip_in_session_establishment() {
        let mar = Mar {
            id: 7,
            steering_functionality: 2, // MPQUIC
            steering_mode: 2,          // Load Balancing
            tgpp_far_id: Some(1),
            non_tgpp_far_id: Some(2),
            tgpp_weight: Some(70),
            non_tgpp_weight: Some(30),
        };
        let est = SessionEstablishment {
            node: Ipv4Addr::new(10, 0, 0, 47),
            cp_seid: 0x100,
            cp_addr: Ipv4Addr::new(10, 0, 0, 47),
            rules: Rules { mars: vec![mar.clone()], ..Default::default() },
        };
        let raw = est.encode(1);
        let msg = PfcpMessage::parse(&raw).unwrap();
        let dec = SessionEstablishment::decode(&msg).unwrap();
        assert_eq!(dec.rules.mars, vec![mar]);
    }

    #[test]
    fn tshark_pfcp_dissects_session_establishment_with_atsss_mar() {
        let Ok(v) = std::process::Command::new("tshark").arg("-v").output() else { return };
        if !v.status.success() || std::process::Command::new("text2pcap").arg("-h").output().is_err() {
            return;
        }
        let mar = Mar {
            id: 7,
            steering_functionality: 1, // MPTCP
            steering_mode: 2,          // Load Balancing
            tgpp_far_id: Some(1),
            non_tgpp_far_id: Some(2),
            tgpp_weight: Some(70),
            non_tgpp_weight: Some(30),
        };
        let est = SessionEstablishment {
            node: Ipv4Addr::new(192, 0, 2, 10),
            cp_seid: 0x100,
            cp_addr: Ipv4Addr::new(192, 0, 2, 10),
            rules: Rules { mars: vec![mar], ..Default::default() },
        };
        let raw = est.encode(1);
        let dir = std::env::temp_dir().join(format!("sw_pfcp_mar_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let txt = dir.join("in.txt");
        let pcap = dir.join("out.pcap");
        let hex: String = raw.iter().map(|b| format!("{b:02x} ")).collect();
        std::fs::write(&txt, format!("000000 {hex}\n")).unwrap();
        let st = std::process::Command::new("text2pcap")
            .args(["-u", "8805,8805", "-q"])
            .arg(&txt)
            .arg(&pcap)
            .status()
            .unwrap();
        assert!(st.success());
        let out = std::process::Command::new("tshark")
            .arg("-r")
            .arg(&pcap)
            .args(["-Y", "pfcp", "-T", "fields", "-e", "pfcp.msg_type", "-e", "pfcp.mar_id", "-e", "_ws.malformed"])
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&out.stdout);
        let _ = std::fs::remove_dir_all(&dir);
        let cols: Vec<&str> = s.trim().split('\t').collect();
        assert_eq!(cols.first().copied(), Some("50"), "tshark pfcp output: {s:?}");
        assert_eq!(cols.get(1).copied(), Some("7"), "tshark pfcp.mar_id: {s:?}");
        assert!(cols.get(2).copied().unwrap_or("").is_empty(), "malformed PFCP MAR: {s:?}");
    }

    #[test]
    fn tshark_pfcp_dissects_heartbeat_association_and_session_deletion() {
        let Ok(v) = std::process::Command::new("tshark").arg("-v").output() else { return };
        if !v.status.success() || std::process::Command::new("text2pcap").arg("-h").output().is_err() {
            return;
        }
        let ip = Ipv4Addr::new(192, 0, 2, 10);
        let pdus = [
            heartbeat_request(1, 100),
            heartbeat_response(1, 100),
            association_setup_request(2, ip, 100, 0),
            association_release_request(3, ip),
            session_deletion_request(4, 0x100),
        ];
        let dir = std::env::temp_dir().join(format!("sw_pfcp_node_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let txt = dir.join("in.txt");
        let pcap = dir.join("out.pcap");
        let mut dump = String::new();
        for p in &pdus {
            let hex: String = p.iter().map(|b| format!("{b:02x} ")).collect();
            dump.push_str(&format!("000000 {hex}\n"));
        }
        std::fs::write(&txt, dump).unwrap();
        let st = std::process::Command::new("text2pcap").args(["-u", "8805,8805", "-q"]).arg(&txt).arg(&pcap).status().unwrap();
        assert!(st.success());
        let out = std::process::Command::new("tshark")
            .arg("-r")
            .arg(&pcap)
            .args(["-Y", "pfcp", "-T", "fields", "-e", "pfcp.msg_type", "-e", "_ws.malformed"])
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&out.stdout);
        let _ = std::fs::remove_dir_all(&dir);
        let rows: Vec<Vec<&str>> = s.lines().map(|l| l.split('\t').collect()).collect();
        assert_eq!(rows.len(), 5, "tshark pfcp rows: {s:?}");
        for (want, r) in ["1", "2", "5", "9", "54"].iter().zip(&rows) {
            assert_eq!(r.first().copied(), Some(*want));
            assert!(r.get(1).copied().unwrap_or("").is_empty(), "malformed PFCP msg {want}: {r:?}");
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
