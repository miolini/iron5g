//! GTP-U signalling messages and extension headers (3GPP TS 29.281 V19.2.0).
//!
//! Messages: Echo Request/Response (7.2.1, 7.2.2), Supported Extension Headers
//! Notification (7.2.3), Error Indication (7.3.1), End Marker (7.3.2), Tunnel
//! Status (7.3.3); information elements of clause 8; extension headers of 5.2
//! (UDP Port, PDCP PDU Number, Long PDCP PDU Number) and the comprehension
//! rules of 5.2.1. G-PDU framing stays in `gtpu.rs`. Header rules: S flag set
//! for Echo, Error Indication and Supported Extension Headers Notification,
//! clear for End Marker and Tunnel Status (5.1); TEID zero for Echo,
//! Supported Extension Headers Notification and Error Indication (5.1).
//! Decoded by tshark `gtp` in `tests/transport_oracle.rs`.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::gtpu::{ExtensionHeader, GtpUError, PduSessionContainer, PduSessionDirection};

pub const MSG_ECHO_REQUEST: u8 = 1;
pub const MSG_ECHO_RESPONSE: u8 = 2;
pub const MSG_ERROR_INDICATION: u8 = 26;
pub const MSG_SUPPORTED_EXT_HDR_NOTIFICATION: u8 = 31;
pub const MSG_TUNNEL_STATUS: u8 = 253;
pub const MSG_END_MARKER: u8 = 254;
pub const MSG_G_PDU: u8 = 255;

/// Information element types (TS 29.281 Table 8.1-1).
pub const IE_RECOVERY: u8 = 14;
pub const IE_TEID_DATA_I: u8 = 16;
pub const IE_PEER_ADDRESS: u8 = 133;
pub const IE_EXT_HEADER_TYPE_LIST: u8 = 141;
pub const IE_TUNNEL_STATUS: u8 = 230;
pub const IE_RECOVERY_TIME_STAMP: u8 = 231;
pub const IE_PRIVATE_EXTENSION: u8 = 255;

/// Extension header types (Figure 5.2.1-3).
pub mod ext {
    pub const NONE: u8 = 0x00;
    pub const LONG_PDCP_PDU_NUMBER: u8 = 0x03;
    pub const PDU_SET_INFORMATION: u8 = 0x04;
    pub const SERVICE_CLASS_INDICATOR: u8 = 0x20;
    pub const UDP_PORT: u8 = 0x40;
    pub const RAN_CONTAINER: u8 = 0x81;
    pub const LONG_PDCP_PDU_NUMBER_PRE_REL8: u8 = 0x82;
    pub const XW_RAN_CONTAINER: u8 = 0x83;
    pub const NR_RAN_CONTAINER: u8 = 0x84;
    pub const PDU_SESSION_CONTAINER: u8 = 0x85;
    pub const PDU_SET_INFORMATION_PRE_REL19: u8 = 0x86;
    pub const PDCP_PDU_NUMBER: u8 = 0xc0;
}

/// Comprehension requirement from bits 8 and 7 of the extension type (Figure 5.2.1-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comprehension {
    /// 00: not required; an intermediate node forwards it.
    NotRequiredForward,
    /// 01: not required; an intermediate node discards the content.
    NotRequiredDiscard,
    /// 10: required by the endpoint receiver, not by an intermediate node.
    RequiredByEndpoint,
    /// 11: required by the recipient (endpoint or intermediate node).
    RequiredByAny,
}

pub fn comprehension(ext_type: u8) -> Comprehension {
    match ext_type >> 6 {
        0 => Comprehension::NotRequiredForward,
        1 => Comprehension::NotRequiredDiscard,
        2 => Comprehension::RequiredByEndpoint,
        _ => Comprehension::RequiredByAny,
    }
}

/// Extension types in `headers` that the recipient must understand but does
/// not (5.2.1). `endpoint` is true for the ultimate receiver (gNB, UPF
/// terminating N3) and false for an intermediate node (I-UPF on N9).
pub fn unsupported_required(headers: &[ExtensionHeader], supported: &[u8], endpoint: bool) -> Vec<u8> {
    headers
        .iter()
        .map(|h| h.header_type)
        .filter(|t| !supported.contains(t))
        .filter(|&t| match comprehension(t) {
            Comprehension::RequiredByAny => true,
            Comprehension::RequiredByEndpoint => endpoint,
            _ => false,
        })
        .collect()
}

/// UDP Port extension header (5.2.2.1): the UDP source port of the triggering G-PDU.
pub fn ext_udp_port(port: u16) -> ExtensionHeader {
    ExtensionHeader { header_type: ext::UDP_PORT, content: port.to_be_bytes().to_vec() }
}

pub fn parse_ext_udp_port(h: &ExtensionHeader) -> Option<u16> {
    (h.header_type == ext::UDP_PORT && h.content.len() == 2).then(|| u16::from_be_bytes([h.content[0], h.content[1]]))
}

/// PDCP PDU Number extension header (5.2.2.2) for NG-RAN forwarding: 12 bit
/// number, bits 5-8 of octet 2 spare.
pub fn ext_pdcp_pdu_number_nr(n: u16) -> Result<ExtensionHeader, GtpUError> {
    if n > 0x0fff {
        return Err(GtpUError::InvalidExtensionContentLength(usize::from(n)));
    }
    Ok(ExtensionHeader { header_type: ext::PDCP_PDU_NUMBER, content: vec![(n >> 8) as u8, n as u8] })
}

pub fn parse_ext_pdcp_pdu_number_nr(h: &ExtensionHeader) -> Option<u16> {
    (h.header_type == ext::PDCP_PDU_NUMBER && h.content.len() == 2 && h.content[0] & 0xf0 == 0)
        .then(|| u16::from_be_bytes([h.content[0], h.content[1]]))
}

/// Long PDCP PDU Number extension header (5.2.2.2A): 18 bit number, 8 octets long.
pub fn ext_long_pdcp_pdu_number(n: u32) -> Result<ExtensionHeader, GtpUError> {
    if n > 0x3_ffff {
        return Err(GtpUError::InvalidExtensionContentLength(n as usize));
    }
    Ok(ExtensionHeader {
        header_type: ext::LONG_PDCP_PDU_NUMBER,
        content: vec![(n >> 16) as u8, (n >> 8) as u8, n as u8, 0, 0, 0],
    })
}

pub fn parse_ext_long_pdcp_pdu_number(h: &ExtensionHeader) -> Option<u32> {
    (matches!(h.header_type, ext::LONG_PDCP_PDU_NUMBER | ext::LONG_PDCP_PDU_NUMBER_PRE_REL8)
        && h.content.len() == 6
        && h.content[0] & 0xfc == 0
        && h.content[3..] == [0, 0, 0])
        .then(|| u32::from(h.content[0]) << 16 | u32::from(h.content[1]) << 8 | u32::from(h.content[2]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GtpuIe {
    /// Restart counter: sent as 0, ignored on receipt (8.2).
    Recovery(u8),
    TeidDataI(u32),
    PeerAddress(IpAddr),
    ExtHeaderTypeList(Vec<u8>),
    /// GTP-U Tunnel Status Information: SPOC bit (8.7).
    TunnelStatus { spoc: bool },
    /// Seconds since 1900-01-01 (8.8, RFC 5905 first four octets).
    RecoveryTimeStamp(u32),
    PrivateExtension { identifier: u16, value: Vec<u8> },
    Unknown { ie_type: u8, value: Vec<u8> },
}

impl GtpuIe {
    pub fn ie_type(&self) -> u8 {
        match self {
            GtpuIe::Recovery(_) => IE_RECOVERY,
            GtpuIe::TeidDataI(_) => IE_TEID_DATA_I,
            GtpuIe::PeerAddress(_) => IE_PEER_ADDRESS,
            GtpuIe::ExtHeaderTypeList(_) => IE_EXT_HEADER_TYPE_LIST,
            GtpuIe::TunnelStatus { .. } => IE_TUNNEL_STATUS,
            GtpuIe::RecoveryTimeStamp(_) => IE_RECOVERY_TIME_STAMP,
            GtpuIe::PrivateExtension { .. } => IE_PRIVATE_EXTENSION,
            GtpuIe::Unknown { ie_type, .. } => *ie_type,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), GtpuMsgError> {
        out.push(self.ie_type());
        let tlv = |out: &mut Vec<u8>, v: &[u8]| -> Result<(), GtpuMsgError> {
            let len = u16::try_from(v.len()).map_err(|_| GtpuMsgError::IeTooLong)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(v);
            Ok(())
        };
        match self {
            GtpuIe::Recovery(c) => out.push(*c),
            GtpuIe::TeidDataI(t) => out.extend_from_slice(&t.to_be_bytes()),
            GtpuIe::PeerAddress(IpAddr::V4(a)) => tlv(out, &a.octets())?,
            GtpuIe::PeerAddress(IpAddr::V6(a)) => tlv(out, &a.octets())?,
            // 8.5: the length field is a single octet holding the number of types (Figure 8.5-1).
            GtpuIe::ExtHeaderTypeList(l) => {
                out.push(u8::try_from(l.len()).map_err(|_| GtpuMsgError::IeTooLong)?);
                out.extend_from_slice(l);
            }
            GtpuIe::TunnelStatus { spoc } => tlv(out, &[u8::from(*spoc)])?,
            GtpuIe::RecoveryTimeStamp(t) => tlv(out, &t.to_be_bytes())?,
            GtpuIe::PrivateExtension { identifier, value } => {
                let mut v = identifier.to_be_bytes().to_vec();
                v.extend_from_slice(value);
                tlv(out, &v)?;
            }
            GtpuIe::Unknown { ie_type, value } => {
                if *ie_type < 128 {
                    return Err(GtpuMsgError::UnknownTvIe(*ie_type));
                }
                tlv(out, value)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GtpuMsgError {
    Codec(GtpUError),
    Truncated,
    BadVersionOrProtocolType,
    LengthMismatch { declared: usize, actual: usize },
    IeTooLong,
    TruncatedIe(u8),
    BadIeLength { ie_type: u8, length: usize },
    UnknownTvIe(u8),
    MissingMandatoryIe(u8),
    TooLong(usize),
    /// Header flag rules of 5.1 violated (S flag, optional fields).
    BadFlags { message_type: u8 },
    BadExtensionChain,
}

impl From<GtpUError> for GtpuMsgError {
    fn from(e: GtpUError) -> Self {
        GtpuMsgError::Codec(e)
    }
}

/// One GTP-U signalling message (anything but a G-PDU).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GtpuSignalling {
    pub message_type: u8,
    pub teid: u32,
    pub sequence_number: Option<u16>,
    pub extension_headers: Vec<ExtensionHeader>,
    pub ies: Vec<GtpuIe>,
}

/// Whether the S flag must be 1 for this message type (5.1).
fn s_flag_required(t: u8) -> Option<bool> {
    match t {
        MSG_ECHO_REQUEST | MSG_ECHO_RESPONSE | MSG_ERROR_INDICATION | MSG_SUPPORTED_EXT_HDR_NOTIFICATION => Some(true),
        MSG_END_MARKER | MSG_TUNNEL_STATUS => Some(false),
        _ => None,
    }
}

impl GtpuSignalling {
    pub fn ie(&self, ie_type: u8) -> Option<&GtpuIe> {
        self.ies.iter().find(|i| i.ie_type() == ie_type)
    }

    /// Mandatory IEs per the message tables of clause 7.
    pub fn validate(&self) -> Result<(), GtpuMsgError> {
        let need: &[u8] = match self.message_type {
            MSG_ECHO_RESPONSE => &[IE_RECOVERY],
            MSG_ERROR_INDICATION => &[IE_TEID_DATA_I, IE_PEER_ADDRESS],
            MSG_SUPPORTED_EXT_HDR_NOTIFICATION => &[IE_EXT_HEADER_TYPE_LIST],
            MSG_TUNNEL_STATUS => &[IE_TUNNEL_STATUS],
            _ => &[],
        };
        for &t in need {
            if self.ie(t).is_none() {
                return Err(GtpuMsgError::MissingMandatoryIe(t));
            }
        }
        Ok(())
    }

    /// Echo Request (7.2.1): TEID 0, S flag, optional Recovery Time Stamp.
    pub fn echo_request(seq: u16, recovery_time_stamp: Option<u32>) -> Self {
        Self {
            message_type: MSG_ECHO_REQUEST,
            teid: 0,
            sequence_number: Some(seq),
            extension_headers: vec![],
            ies: recovery_time_stamp.map(GtpuIe::RecoveryTimeStamp).into_iter().collect(),
        }
    }

    /// Echo Response (7.2.2): copies the request's sequence number; the
    /// Recovery IE is mandatory (restart counter 0).
    pub fn echo_response(seq: u16, recovery_time_stamp: Option<u32>) -> Self {
        let mut ies = vec![GtpuIe::Recovery(0)];
        ies.extend(recovery_time_stamp.map(GtpuIe::RecoveryTimeStamp));
        Self { message_type: MSG_ECHO_RESPONSE, teid: 0, sequence_number: Some(seq), extension_headers: vec![], ies }
    }

    /// Error Indication (7.3.1): TEID of the offending G-PDU, destination
    /// address of that G-PDU, optional UDP Port extension header carrying its
    /// source port. Header TEID is zero (5.1).
    pub fn error_indication(teid_data_i: u32, peer: IpAddr, udp_source_port: Option<u16>, recovery_time_stamp: Option<u32>) -> Self {
        let mut ies = vec![GtpuIe::TeidDataI(teid_data_i), GtpuIe::PeerAddress(peer)];
        ies.extend(recovery_time_stamp.map(GtpuIe::RecoveryTimeStamp));
        Self {
            message_type: MSG_ERROR_INDICATION,
            teid: 0,
            sequence_number: Some(0),
            extension_headers: udp_source_port.map(ext_udp_port).into_iter().collect(),
            ies,
        }
    }

    /// End Marker (7.3.2): the tunnel's TEID, S flag clear; in 5GS forwarding
    /// tunnels with a PDU Session Container carrying the QFI (7.3.2.3).
    pub fn end_marker(teid: u32, qfi: Option<u8>) -> Result<Self, GtpuMsgError> {
        let extension_headers = match qfi {
            Some(q) => {
                vec![PduSessionContainer { direction: PduSessionDirection::Downlink, qfi: q, rqi: false }.to_extension_header()?]
            }
            None => vec![],
        };
        Ok(Self { message_type: MSG_END_MARKER, teid, sequence_number: None, extension_headers, ies: vec![] })
    }

    /// Supported Extension Headers Notification (7.2.3), TEID 0, IP addresses
    /// swapped relative to the triggering message (4.4.3.5, done by the caller).
    pub fn supported_extension_headers(types: &[u8]) -> Self {
        Self {
            message_type: MSG_SUPPORTED_EXT_HDR_NOTIFICATION,
            teid: 0,
            sequence_number: Some(0),
            extension_headers: vec![],
            ies: vec![GtpuIe::ExtHeaderTypeList(types.to_vec())],
        }
    }

    /// Tunnel Status (7.3.3).
    pub fn tunnel_status(teid: u32, spoc: bool) -> Self {
        Self {
            message_type: MSG_TUNNEL_STATUS,
            teid,
            sequence_number: None,
            extension_headers: vec![],
            ies: vec![GtpuIe::TunnelStatus { spoc }],
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, GtpuMsgError> {
        self.validate()?;
        let mut body = Vec::new();
        let s = match s_flag_required(self.message_type) {
            Some(true) => Some(self.sequence_number.unwrap_or(0)),
            Some(false) => None,
            None => self.sequence_number,
        };
        let has_ext = !self.extension_headers.is_empty();
        let optional = s.is_some() || has_ext;
        if optional {
            body.extend_from_slice(&s.unwrap_or(0).to_be_bytes());
            body.push(0); // N-PDU number: unused
            body.push(self.extension_headers.first().map_or(0, |e| e.header_type));
            for (i, e) in self.extension_headers.iter().enumerate() {
                let total = e.content.len() + 2;
                if e.header_type == 0 || total % 4 != 0 || total / 4 > 255 {
                    return Err(GtpuMsgError::BadExtensionChain);
                }
                body.push((total / 4) as u8);
                body.extend_from_slice(&e.content);
                body.push(self.extension_headers.get(i + 1).map_or(0, |n| n.header_type));
            }
        }
        // IEs sorted by ascending type (8.1).
        let mut ies: Vec<&GtpuIe> = self.ies.iter().collect();
        ies.sort_by_key(|i| i.ie_type());
        for ie in ies {
            ie.encode(&mut body)?;
        }
        let len = u16::try_from(body.len()).map_err(|_| GtpuMsgError::TooLong(body.len()))?;
        let mut flags = 0x30u8;
        if has_ext {
            flags |= 0x04;
        }
        if s.is_some() {
            flags |= 0x02;
        }
        let mut p = vec![flags, self.message_type];
        p.extend_from_slice(&len.to_be_bytes());
        p.extend_from_slice(&self.teid.to_be_bytes());
        p.extend_from_slice(&body);
        Ok(p)
    }

    /// Parse any non-G-PDU message. Unknown message types return their raw
    /// content with no IEs (the caller decides, 9.1 / TS 29.060 11.1).
    pub fn parse(bytes: &[u8]) -> Result<Self, GtpuMsgError> {
        if bytes.len() < 8 {
            return Err(GtpuMsgError::Truncated);
        }
        let flags = bytes[0];
        if flags >> 5 != 1 || flags & 0x10 == 0 {
            return Err(GtpuMsgError::BadVersionOrProtocolType);
        }
        let message_type = bytes[1];
        let declared = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        let actual = bytes.len() - 8;
        if declared != actual {
            return Err(GtpuMsgError::LengthMismatch { declared, actual });
        }
        let teid = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let (e, s, pn) = (flags & 4 != 0, flags & 2 != 0, flags & 1 != 0);
        if let Some(req) = s_flag_required(message_type) {
            if s != req {
                return Err(GtpuMsgError::BadFlags { message_type });
            }
        }
        let mut off = 8;
        let mut seq = None;
        let mut next = 0u8;
        if e || s || pn {
            let opt = bytes.get(off..off + 4).ok_or(GtpuMsgError::Truncated)?;
            if s {
                seq = Some(u16::from_be_bytes([opt[0], opt[1]]));
            }
            if e {
                next = opt[3];
            }
            off += 4;
        }
        let mut extension_headers = Vec::new();
        while next != 0 {
            let units = usize::from(*bytes.get(off).ok_or(GtpuMsgError::Truncated)?);
            if units == 0 {
                return Err(GtpuMsgError::BadExtensionChain);
            }
            let hdr = bytes.get(off..off + units * 4).ok_or(GtpuMsgError::Truncated)?;
            extension_headers.push(ExtensionHeader { header_type: next, content: hdr[1..units * 4 - 1].to_vec() });
            next = hdr[units * 4 - 1];
            off += units * 4;
        }
        let mut ies = Vec::new();
        while off < bytes.len() {
            let t = bytes[off];
            let (val, used) = if t < 128 {
                let n = match t {
                    IE_RECOVERY => 1,
                    IE_TEID_DATA_I => 4,
                    _ => return Err(GtpuMsgError::UnknownTvIe(t)),
                };
                (bytes.get(off + 1..off + 1 + n).ok_or(GtpuMsgError::TruncatedIe(t))?, 1 + n)
            } else if t == IE_EXT_HEADER_TYPE_LIST {
                let n = usize::from(*bytes.get(off + 1).ok_or(GtpuMsgError::TruncatedIe(t))?);
                (bytes.get(off + 2..off + 2 + n).ok_or(GtpuMsgError::TruncatedIe(t))?, 2 + n)
            } else {
                let l = bytes.get(off + 1..off + 3).ok_or(GtpuMsgError::TruncatedIe(t))?;
                let n = usize::from(u16::from_be_bytes([l[0], l[1]]));
                (bytes.get(off + 3..off + 3 + n).ok_or(GtpuMsgError::TruncatedIe(t))?, 3 + n)
            };
            ies.push(match t {
                IE_RECOVERY => GtpuIe::Recovery(val[0]),
                IE_TEID_DATA_I => GtpuIe::TeidDataI(u32::from_be_bytes([val[0], val[1], val[2], val[3]])),
                IE_PEER_ADDRESS => match val.len() {
                    4 => GtpuIe::PeerAddress(IpAddr::V4(Ipv4Addr::new(val[0], val[1], val[2], val[3]))),
                    16 => GtpuIe::PeerAddress(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(val).unwrap()))),
                    n => return Err(GtpuMsgError::BadIeLength { ie_type: t, length: n }),
                },
                IE_EXT_HEADER_TYPE_LIST => GtpuIe::ExtHeaderTypeList(val.to_vec()),
                IE_TUNNEL_STATUS => {
                    if val.is_empty() {
                        return Err(GtpuMsgError::BadIeLength { ie_type: t, length: 0 });
                    }
                    GtpuIe::TunnelStatus { spoc: val[0] & 1 != 0 }
                }
                IE_RECOVERY_TIME_STAMP => {
                    if val.len() < 4 {
                        return Err(GtpuMsgError::BadIeLength { ie_type: t, length: val.len() });
                    }
                    GtpuIe::RecoveryTimeStamp(u32::from_be_bytes([val[0], val[1], val[2], val[3]]))
                }
                IE_PRIVATE_EXTENSION => {
                    if val.len() < 2 {
                        return Err(GtpuMsgError::BadIeLength { ie_type: t, length: val.len() });
                    }
                    GtpuIe::PrivateExtension { identifier: u16::from_be_bytes([val[0], val[1]]), value: val[2..].to_vec() }
                }
                _ => GtpuIe::Unknown { ie_type: t, value: val.to_vec() },
            });
            off += used;
        }
        Ok(Self { message_type, teid, sequence_number: seq, extension_headers, ies })
    }
}

/// Per-tunnel sequence number state (4.3.1): sender increments modulo 2^16;
/// the receiver classifies each numbered T-PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SeqState {
    next_tx: u16,
    last_rx: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SeqCheck {
    /// First number seen, or exactly last + 1.
    InOrder,
    /// `missing` numbers were skipped.
    Gap { missing: u16 },
    /// Equal to or older than the last accepted number (within half the space).
    DuplicateOrLate,
}

impl SeqState {
    pub fn next_tx(&mut self) -> u16 {
        let s = self.next_tx;
        self.next_tx = s.wrapping_add(1);
        s
    }

    pub fn check_rx(&mut self, seq: u16) -> SeqCheck {
        match self.last_rx {
            None => {
                self.last_rx = Some(seq);
                SeqCheck::InOrder
            }
            Some(last) => {
                let d = seq.wrapping_sub(last);
                if d == 0 || d >= 0x8000 {
                    SeqCheck::DuplicateOrLate
                } else {
                    self.last_rx = Some(seq);
                    if d == 1 {
                        SeqCheck::InOrder
                    } else {
                        SeqCheck::Gap { missing: d - 1 }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_request_and_response_layout() {
        let req = GtpuSignalling::echo_request(0x1234, None).encode().unwrap();
        assert_eq!(req, [0x32, 1, 0, 4, 0, 0, 0, 0, 0x12, 0x34, 0, 0]);
        let resp = GtpuSignalling::echo_response(0x1234, Some(0xdead_beef)).encode().unwrap();
        assert_eq!(
            resp,
            [0x32, 2, 0, 13, 0, 0, 0, 0, 0x12, 0x34, 0, 0, 14, 0, 231, 0, 4, 0xde, 0xad, 0xbe, 0xef]
        );
        let m = GtpuSignalling::parse(&resp).unwrap();
        assert_eq!(m.sequence_number, Some(0x1234));
        assert_eq!(m.ie(IE_RECOVERY), Some(&GtpuIe::Recovery(0)));
        assert_eq!(m.ie(IE_RECOVERY_TIME_STAMP), Some(&GtpuIe::RecoveryTimeStamp(0xdead_beef)));
    }

    #[test]
    fn error_indication_carries_teid_peer_and_udp_port() {
        let m = GtpuSignalling::error_indication(0x0102_0304, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), Some(2152), None);
        let w = m.encode().unwrap();
        // E and S flags, TEID 0, UDP port extension, TEID Data I (TV), Peer Address (TLV).
        assert_eq!(w[0], 0x36);
        assert_eq!(w[1], 26);
        assert_eq!(&w[4..8], &[0, 0, 0, 0]);
        assert_eq!(&w[8..12], &[0, 0, 0, 0x40]);
        assert_eq!(&w[12..16], &[1, 0x08, 0x68, 0]);
        assert_eq!(&w[16..21], &[16, 1, 2, 3, 4]);
        assert_eq!(&w[21..], &[133, 0, 4, 10, 0, 0, 2]);
        let p = GtpuSignalling::parse(&w).unwrap();
        assert_eq!(p, m);
        assert_eq!(parse_ext_udp_port(&p.extension_headers[0]), Some(2152));
        // IPv6 peer.
        let v6 = GtpuSignalling::error_indication(7, IpAddr::V6("2001:db8::1".parse().unwrap()), None, Some(1)).encode().unwrap();
        assert_eq!(GtpuSignalling::parse(&v6).unwrap().ie(IE_PEER_ADDRESS), Some(&GtpuIe::PeerAddress(IpAddr::V6("2001:db8::1".parse().unwrap()))));
    }

    #[test]
    fn end_marker_has_no_sequence_number_and_optional_qfi() {
        let w = GtpuSignalling::end_marker(0xaabb_ccdd, None).unwrap().encode().unwrap();
        assert_eq!(w, [0x30, 254, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd]);
        let q = GtpuSignalling::end_marker(0xaabb_ccdd, Some(9)).unwrap().encode().unwrap();
        // E flag only; PDU Session Container (type 0x85, DL, QFI 9).
        assert_eq!(q, [0x34, 254, 0, 8, 0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0x85, 1, 0, 9, 0]);
        let p = GtpuSignalling::parse(&q).unwrap();
        assert_eq!(p.sequence_number, None);
        assert_eq!(p.extension_headers[0].header_type, ext::PDU_SESSION_CONTAINER);
    }

    #[test]
    fn supported_extension_headers_notification_lists_types() {
        let w = GtpuSignalling::supported_extension_headers(&[0x85, 0x40]).encode().unwrap();
        assert_eq!(w, [0x32, 31, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 141, 2, 0x85, 0x40]);
        let p = GtpuSignalling::parse(&w).unwrap();
        assert_eq!(p.ie(IE_EXT_HEADER_TYPE_LIST), Some(&GtpuIe::ExtHeaderTypeList(vec![0x85, 0x40])));
    }

    #[test]
    fn tunnel_status_round_trips() {
        let w = GtpuSignalling::tunnel_status(5, true).encode().unwrap();
        assert_eq!(w, [0x30, 253, 0, 4, 0, 0, 0, 5, 230, 0, 1, 1]);
        assert_eq!(GtpuSignalling::parse(&w).unwrap().ie(IE_TUNNEL_STATUS), Some(&GtpuIe::TunnelStatus { spoc: true }));
    }

    #[test]
    fn flag_rules_and_mandatory_ies_are_enforced() {
        // S flag clear on an Echo Request is a violation (5.1).
        assert_eq!(
            GtpuSignalling::parse(&[0x30, 1, 0, 0, 0, 0, 0, 0]),
            Err(GtpuMsgError::BadFlags { message_type: 1 })
        );
        // S flag set on an End Marker is a violation.
        assert_eq!(
            GtpuSignalling::parse(&[0x32, 254, 0, 4, 0, 0, 0, 1, 0, 0, 0, 0]),
            Err(GtpuMsgError::BadFlags { message_type: 254 })
        );
        let no_recovery = GtpuSignalling { message_type: MSG_ECHO_RESPONSE, teid: 0, sequence_number: Some(1), extension_headers: vec![], ies: vec![] };
        assert_eq!(no_recovery.encode(), Err(GtpuMsgError::MissingMandatoryIe(IE_RECOVERY)));
    }

    #[test]
    fn malformed_messages_are_rejected_not_panicking() {
        assert_eq!(GtpuSignalling::parse(&[0x32, 1]), Err(GtpuMsgError::Truncated));
        assert_eq!(GtpuSignalling::parse(&[0x52, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0]), Err(GtpuMsgError::BadVersionOrProtocolType));
        assert_eq!(GtpuSignalling::parse(&[0x32, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0]), Err(GtpuMsgError::LengthMismatch { declared: 9, actual: 4 }));
        // Truncated TLV, unknown TV, bad peer length, chain pointing past the end.
        assert!(GtpuSignalling::parse(&[0x32, 26, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 133, 0, 4, 1]).is_err());
        assert_eq!(GtpuSignalling::parse(&[0x32, 31, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 77]), Err(GtpuMsgError::UnknownTvIe(77)));
        assert_eq!(
            GtpuSignalling::parse(&[0x32, 26, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 133, 0, 3, 1, 2, 3]),
            Err(GtpuMsgError::BadIeLength { ie_type: 133, length: 3 })
        );
        assert_eq!(GtpuSignalling::parse(&[0x36, 26, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0x40]), Err(GtpuMsgError::Truncated));
        assert_eq!(GtpuSignalling::parse(&[0x36, 26, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0, 0]), Err(GtpuMsgError::BadExtensionChain));
    }

    #[test]
    fn extension_headers_pdcp_numbers_and_comprehension() {
        let nr = ext_pdcp_pdu_number_nr(0x0abc).unwrap();
        assert_eq!((nr.header_type, nr.content.clone()), (0xc0, vec![0x0a, 0xbc]));
        assert_eq!(parse_ext_pdcp_pdu_number_nr(&nr), Some(0x0abc));
        assert!(ext_pdcp_pdu_number_nr(0x1000).is_err());
        let long = ext_long_pdcp_pdu_number(0x2_abcd).unwrap();
        assert_eq!(long.content, vec![0x02, 0xab, 0xcd, 0, 0, 0]);
        assert_eq!(parse_ext_long_pdcp_pdu_number(&long), Some(0x2_abcd));
        assert!(ext_long_pdcp_pdu_number(0x4_0000).is_err());
        // Comprehension classes (Figure 5.2.1-2).
        assert_eq!(comprehension(0x40), Comprehension::NotRequiredDiscard);
        assert_eq!(comprehension(0x20), Comprehension::NotRequiredForward);
        assert_eq!(comprehension(0x85), Comprehension::RequiredByEndpoint);
        assert_eq!(comprehension(0xc0), Comprehension::RequiredByAny);
        let hs = vec![
            ExtensionHeader { header_type: 0x85, content: vec![0, 1] },
            ExtensionHeader { header_type: 0xc7, content: vec![0, 1] },
            ExtensionHeader { header_type: 0x44, content: vec![0, 1] },
            ExtensionHeader { header_type: 0x90, content: vec![0, 1] },
        ];
        assert_eq!(unsupported_required(&hs, &[0x85], true), vec![0xc7, 0x90]);
        // An intermediate node only has to understand "11".
        assert_eq!(unsupported_required(&hs, &[0x85], false), vec![0xc7]);
        assert_eq!(unsupported_required(&hs, &[0x85, 0xc7, 0x90], true), Vec::<u8>::new());
    }

    #[test]
    fn sequence_numbers_wrap_and_classify() {
        let mut s = SeqState::default();
        assert_eq!(s.next_tx(), 0);
        s.next_tx = 0xffff;
        assert_eq!(s.next_tx(), 0xffff);
        assert_eq!(s.next_tx(), 0);
        let mut r = SeqState::default();
        assert_eq!(r.check_rx(0xfffe), SeqCheck::InOrder);
        assert_eq!(r.check_rx(0xffff), SeqCheck::InOrder);
        assert_eq!(r.check_rx(0), SeqCheck::InOrder);
        assert_eq!(r.check_rx(3), SeqCheck::Gap { missing: 2 });
        assert_eq!(r.check_rx(2), SeqCheck::DuplicateOrLate);
        assert_eq!(r.check_rx(3), SeqCheck::DuplicateOrLate);
    }

    #[test]
    fn fuzz_parse_never_panics() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..50_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let n = (x % 48) as usize;
            let mut b: Vec<u8> = (0..n).map(|i| (x >> (i % 7 * 8)) as u8 ^ i as u8).collect();
            if !b.is_empty() && x % 3 == 0 {
                b[0] = 0x30 | (b[0] & 0x07);
            }
            if b.len() >= 4 && x % 5 != 0 {
                let l = (b.len() as u16).saturating_sub(8).to_be_bytes();
                b[2] = l[0];
                b[3] = l[1];
            }
            let _ = GtpuSignalling::parse(&b);
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
