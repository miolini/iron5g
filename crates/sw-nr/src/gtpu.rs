//! GTPv1-U G-PDU header encoding and parsing for the N3/N9 user plane.
//!
//! Header and extension framing follow 3GPP TS 29.281 V19.2.0 §§5.1–5.2 and
//! §6.1. This module does not implement UDP/IP transport, tunnel setup, path
//! management, or optional PDU Session Container information elements beyond
//! the basic QFI/RQI fields; callers supply the TEID established by control
//! plane and may carry other standardized extension headers as opaque content.

#[allow(unused_imports)]
use crate::prelude::*;

/// GTP-U destination port (3GPP TS 29.281 §4.4.2).
pub const GTP_U_UDP_PORT: u16 = 2152;

const VERSION_1_PT: u8 = 0x30;
const FLAG_E: u8 = 0x04;
const FLAG_S: u8 = 0x02;
const FLAG_PN: u8 = 0x01;
const G_PDU_MESSAGE_TYPE: u8 = 255;
const PDU_SESSION_CONTAINER_TYPE: u8 = 0x85;
const MANDATORY_HEADER_LEN: usize = 8;
const OPTIONAL_FIELDS_LEN: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct ExtensionHeader {
    /// Next Extension Header Type value from TS 29.281 Table 5.2.1-1.
    pub header_type: u8,
    /// Extension content excluding its length octet and trailing next-type octet.
    /// `content.len() + 2` must be a multiple of four.
    pub content: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct GtpUPdu {
    pub teid: u32,
    pub sequence_number: Option<u16>,
    pub npdu_number: Option<u8>,
    pub extension_headers: Vec<ExtensionHeader>,
    /// Inner T-PDU, commonly an IP packet on N3.
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PduSessionDirection {
    Downlink,
    Uplink,
}

/// Basic QFI/RQI information carried by the TS 29.281 PDU Session Container.
/// Optional QoS-monitoring, delay, paging, sequence, and future-extension IEs
/// are intentionally surfaced as unsupported until their full grammar is added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PduSessionContainer {
    pub direction: PduSessionDirection,
    pub qfi: u8,
    /// Reflective QoS Indicator is present only in downlink information.
    pub rqi: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum GtpUError {
    TruncatedHeader,
    UnsupportedVersion(u8),
    ProtocolTypeNotGtp(u8),
    ReservedFlagSet,
    UnsupportedMessageType(u8),
    LengthMismatch { declared: usize, actual: usize },
    TruncatedOptionalFields,
    InvalidExtensionType,
    InvalidExtensionContentLength(usize),
    TruncatedExtensionHeader,
    InvalidExtensionLength(u8),
    ExtensionChainMismatch,
    UnsupportedPduSessionType(u8),
    UnsupportedPduSessionFlags { pdu_type: u8, flags: u8 },
    UnsupportedPduSessionInformationLength(usize),
    InvalidQfi(u8),
    PayloadTooLong(usize),
}

impl PduSessionContainer {
    /// Encode the basic PDU Type 0 (DL) or Type 1 (UL) payload as GTP-U type
    /// 0x85, with no optional information elements or padding.
    pub fn to_extension_header(self) -> Result<ExtensionHeader, GtpUError> {
        if self.qfi > 63 {
            return Err(GtpUError::InvalidQfi(self.qfi));
        }
        let (pdu_type, second_octet) = match self.direction {
            PduSessionDirection::Downlink => (0, (u8::from(self.rqi) << 6) | self.qfi),
            PduSessionDirection::Uplink => {
                if self.rqi {
                    return Err(GtpUError::UnsupportedPduSessionFlags {
                        pdu_type: 1,
                        flags: 0x40,
                    });
                }
                (1, self.qfi)
            }
        };
        Ok(ExtensionHeader {
            header_type: PDU_SESSION_CONTAINER_TYPE,
            content: vec![pdu_type << 4, second_octet],
        })
    }

    /// Decode the basic QFI/RQI form. Unknown optional IE flags are rejected
    /// rather than silently discarded.
    pub fn from_extension_header(extension: &ExtensionHeader) -> Result<Self, GtpUError> {
        if extension.header_type != PDU_SESSION_CONTAINER_TYPE {
            return Err(GtpUError::InvalidExtensionType);
        }
        if extension.content.len() != 2 {
            return Err(GtpUError::UnsupportedPduSessionInformationLength(
                extension.content.len(),
            ));
        }
        let first = extension.content[0];
        let second = extension.content[1];
        let pdu_type = first >> 4;
        match pdu_type {
            0 => {
                // QMP, SNP, MSNP need additional IEs. The low spare bit is
                // ignored on receive, as required by TS 38.415 §5.5.1.
                let flags = (first & 0x0e) | (second & 0x80);
                if flags != 0 {
                    return Err(GtpUError::UnsupportedPduSessionFlags { pdu_type, flags });
                }
                Ok(Self {
                    direction: PduSessionDirection::Downlink,
                    qfi: second & 0x3f,
                    rqi: second & 0x40 != 0,
                })
            }
            1 => {
                // SNP, QMP and delay-indication flags introduce optional IEs.
                let flags = (first & 0x0f) | (second & 0xc0);
                if flags != 0 {
                    return Err(GtpUError::UnsupportedPduSessionFlags { pdu_type, flags });
                }
                Ok(Self {
                    direction: PduSessionDirection::Uplink,
                    qfi: second & 0x3f,
                    rqi: false,
                })
            }
            _ => Err(GtpUError::UnsupportedPduSessionType(pdu_type)),
        }
    }
}

impl GtpUPdu {
    /// Return the PDU Session Container when this G-PDU carries extension
    /// type 0x85. Other extension types remain opaque to this codec.
    pub fn pdu_session_container(&self) -> Result<Option<PduSessionContainer>, GtpUError> {
        self.extension_headers
            .iter()
            .find(|extension| extension.header_type == PDU_SESSION_CONTAINER_TYPE)
            .map(PduSessionContainer::from_extension_header)
            .transpose()
    }

    /// Encode one G-PDU. Length is the byte count following the mandatory
    /// eight-octet header, including optional fields and extension headers.
    pub fn encode(&self) -> Result<Vec<u8>, GtpUError> {
        let mut extension_bytes = 0usize;
        for extension in &self.extension_headers {
            if extension.header_type == 0 {
                return Err(GtpUError::InvalidExtensionType);
            }
            let total = extension.content.len() + 2;
            if total % 4 != 0 {
                return Err(GtpUError::InvalidExtensionContentLength(
                    extension.content.len(),
                ));
            }
            if total / 4 > usize::from(u8::MAX) {
                return Err(GtpUError::InvalidExtensionContentLength(
                    extension.content.len(),
                ));
            }
            extension_bytes = extension_bytes
                .checked_add(total)
                .ok_or(GtpUError::PayloadTooLong(usize::MAX))?;
        }

        let has_optional = self.sequence_number.is_some()
            || self.npdu_number.is_some()
            || !self.extension_headers.is_empty();
        let header_len = if has_optional { OPTIONAL_FIELDS_LEN } else { 0 };
        let following_len = header_len
            .checked_add(extension_bytes)
            .and_then(|n| n.checked_add(self.payload.len()))
            .ok_or(GtpUError::PayloadTooLong(usize::MAX))?;
        let length =
            u16::try_from(following_len).map_err(|_| GtpUError::PayloadTooLong(following_len))?;

        let mut flags = VERSION_1_PT;
        if !self.extension_headers.is_empty() {
            flags |= FLAG_E;
        }
        if self.sequence_number.is_some() {
            flags |= FLAG_S;
        }
        if self.npdu_number.is_some() {
            flags |= FLAG_PN;
        }

        let mut packet = Vec::with_capacity(MANDATORY_HEADER_LEN + following_len);
        packet.push(flags);
        packet.push(G_PDU_MESSAGE_TYPE);
        packet.extend_from_slice(&length.to_be_bytes());
        packet.extend_from_slice(&self.teid.to_be_bytes());

        if has_optional {
            packet.extend_from_slice(&self.sequence_number.unwrap_or(0).to_be_bytes());
            packet.push(self.npdu_number.unwrap_or(0));
            packet.push(
                self.extension_headers
                    .first()
                    .map_or(0, |extension| extension.header_type),
            );
        }

        for (index, extension) in self.extension_headers.iter().enumerate() {
            let units = u8::try_from((extension.content.len() + 2) / 4)
                .map_err(|_| GtpUError::InvalidExtensionContentLength(extension.content.len()))?;
            packet.push(units);
            packet.extend_from_slice(&extension.content);
            packet.push(
                self.extension_headers
                    .get(index + 1)
                    .map_or(0, |next| next.header_type),
            );
        }
        packet.extend_from_slice(&self.payload);
        Ok(packet)
    }

    /// Parse one complete UDP-payload G-PDU. Trailing bytes are rejected so a
    /// truncated or incorrectly length-framed datagram cannot reach the UPF.
    pub fn parse(packet: &[u8]) -> Result<Self, GtpUError> {
        if packet.len() < MANDATORY_HEADER_LEN {
            return Err(GtpUError::TruncatedHeader);
        }
        let flags = packet[0];
        let version = flags >> 5;
        if version != 1 {
            return Err(GtpUError::UnsupportedVersion(version));
        }
        if flags & 0x10 == 0 {
            return Err(GtpUError::ProtocolTypeNotGtp((flags >> 4) & 1));
        }
        if flags & 0x08 != 0 {
            return Err(GtpUError::ReservedFlagSet);
        }
        if packet[1] != G_PDU_MESSAGE_TYPE {
            return Err(GtpUError::UnsupportedMessageType(packet[1]));
        }

        let declared = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        let actual = packet.len() - MANDATORY_HEADER_LEN;
        if declared != actual {
            return Err(GtpUError::LengthMismatch { declared, actual });
        }
        let teid = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let has_optional = flags & (FLAG_E | FLAG_S | FLAG_PN) != 0;
        let mut offset = MANDATORY_HEADER_LEN;
        let mut sequence_number = None;
        let mut npdu_number = None;
        let mut next_extension = 0;
        if has_optional {
            let Some(optional) = packet.get(offset..offset + OPTIONAL_FIELDS_LEN) else {
                return Err(GtpUError::TruncatedOptionalFields);
            };
            if flags & FLAG_S != 0 {
                sequence_number = Some(u16::from_be_bytes([optional[0], optional[1]]));
            }
            if flags & FLAG_PN != 0 {
                npdu_number = Some(optional[2]);
            }
            if flags & FLAG_E != 0 {
                next_extension = optional[3];
                if next_extension == 0 {
                    return Err(GtpUError::ExtensionChainMismatch);
                }
            }
            offset += OPTIONAL_FIELDS_LEN;
        }

        let mut extension_headers = Vec::new();
        while next_extension != 0 {
            let Some(&units) = packet.get(offset) else {
                return Err(GtpUError::TruncatedExtensionHeader);
            };
            if units == 0 {
                return Err(GtpUError::InvalidExtensionLength(units));
            }
            let extension_len = usize::from(units) * 4;
            let Some(extension) = packet.get(offset..offset + extension_len) else {
                return Err(GtpUError::TruncatedExtensionHeader);
            };
            let following = extension[extension_len - 1];
            extension_headers.push(ExtensionHeader {
                header_type: next_extension,
                content: extension[1..extension_len - 1].to_vec(),
            });
            offset += extension_len;
            next_extension = following;
        }

        Ok(Self {
            teid,
            sequence_number,
            npdu_number,
            extension_headers,
            payload: packet[offset..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_parses_minimal_n3_g_pdu() {
        let pdu = GtpUPdu {
            teid: 0x0102_0304,
            sequence_number: None,
            npdu_number: None,
            extension_headers: vec![],
            payload: vec![0x45, 0x00],
        };
        let wire = [0x30, 0xff, 0x00, 0x02, 1, 2, 3, 4, 0x45, 0x00];
        assert_eq!(pdu.encode().unwrap(), wire);
        assert_eq!(GtpUPdu::parse(&wire).unwrap(), pdu);
    }

    #[test]
    fn encodes_optional_fields_and_extension_chain() {
        let pdu = GtpUPdu {
            teid: 0xaabb_ccdd,
            sequence_number: Some(0x1234),
            npdu_number: Some(7),
            extension_headers: vec![ExtensionHeader {
                header_type: 0x85,
                content: vec![0x10, 0x22],
            }],
            payload: vec![0x60, 0x01],
        };
        let wire = [
            0x37, 0xff, 0x00, 0x0a, 0xaa, 0xbb, 0xcc, 0xdd, 0x12, 0x34, 7, 0x85, 1, 0x10, 0x22, 0,
            0x60, 1,
        ];
        assert_eq!(pdu.encode().unwrap(), wire);
        assert_eq!(GtpUPdu::parse(&wire).unwrap(), pdu);
    }

    #[test]
    fn encodes_and_decodes_downlink_qfi_and_rqi_in_n3_extension() {
        let container = PduSessionContainer {
            direction: PduSessionDirection::Downlink,
            qfi: 42,
            rqi: true,
        };
        let extension = container.to_extension_header().unwrap();
        assert_eq!(extension.header_type, 0x85);
        assert_eq!(extension.content, [0x00, 0x6a]);
        assert_eq!(
            PduSessionContainer::from_extension_header(&extension),
            Ok(container)
        );

        let pdu = GtpUPdu {
            teid: 0x0102_0304,
            sequence_number: None,
            npdu_number: None,
            extension_headers: vec![extension],
            payload: vec![0x60, 0x00],
        };
        let wire = [
            0x34, 0xff, 0x00, 0x0a, 1, 2, 3, 4, 0, 0, 0, 0x85, 1, 0, 0x6a, 0, 0x60, 0,
        ];
        assert_eq!(pdu.encode().unwrap(), wire);
        let parsed = GtpUPdu::parse(&wire).unwrap();
        assert_eq!(parsed, pdu);
        assert_eq!(parsed.pdu_session_container(), Ok(Some(container)));
    }

    #[test]
    fn encodes_and_decodes_uplink_qfi_container() {
        let container = PduSessionContainer {
            direction: PduSessionDirection::Uplink,
            qfi: 17,
            rqi: false,
        };
        let extension = container.to_extension_header().unwrap();
        assert_eq!(extension.content, [0x10, 0x11]);
        assert_eq!(
            PduSessionContainer::from_extension_header(&extension),
            Ok(container)
        );
    }

    #[test]
    fn rejects_unknown_pdu_session_semantics_and_invalid_qfi() {
        assert_eq!(
            PduSessionContainer::from_extension_header(&ExtensionHeader {
                header_type: 0x85,
                content: vec![0x08, 0x2a],
            }),
            Err(GtpUError::UnsupportedPduSessionFlags {
                pdu_type: 0,
                flags: 0x08,
            })
        );
        assert_eq!(
            PduSessionContainer::from_extension_header(&ExtensionHeader {
                header_type: 0x85,
                content: vec![0x10, 0x51],
            }),
            Err(GtpUError::UnsupportedPduSessionFlags {
                pdu_type: 1,
                flags: 0x40,
            })
        );
        assert_eq!(
            PduSessionContainer {
                direction: PduSessionDirection::Downlink,
                qfi: 64,
                rqi: false,
            }
            .to_extension_header(),
            Err(GtpUError::InvalidQfi(64))
        );
    }

    #[test]
    fn rejects_inconsistent_lengths_and_extension_chains() {
        assert_eq!(
            GtpUPdu::parse(&[0x30, 0xff, 0, 1, 0, 0, 0, 1]),
            Err(GtpUError::LengthMismatch {
                declared: 1,
                actual: 0
            })
        );
        assert_eq!(
            GtpUPdu::parse(&[0x34, 0xff, 0, 4, 0, 0, 0, 1, 0, 0, 0, 0]),
            Err(GtpUError::ExtensionChainMismatch)
        );
        assert_eq!(
            GtpUPdu {
                teid: 1,
                sequence_number: None,
                npdu_number: None,
                extension_headers: vec![ExtensionHeader {
                    header_type: 0x85,
                    content: vec![1],
                }],
                payload: vec![],
            }
            .encode(),
            Err(GtpUError::InvalidExtensionContentLength(1))
        );
    }
}
