//! eCPRI v2.0 common-header parsing; application IQ mapping is separate.

#[derive(Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub message_type: u8,
    pub payload: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ParseError {
    TruncatedHeader,
    UnsupportedRevision(u8),
    TruncatedPayload,
    TruncatedConcatenation,
}

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum EncodeError {
    EmptyPdu,
    PayloadTooLong,
}

/// Encode common headers and payloads into one transport PDU. IQ sample
/// representation and PC_ID/SEQ_ID allocation are defined by the selected
/// application mapping, not by this common-header codec.
pub fn encode_pdu(messages: &[Message<'_>]) -> Result<Vec<u8>, EncodeError> {
    if messages.is_empty() {
        return Err(EncodeError::EmptyPdu);
    }
    let mut pdu = Vec::new();
    for (index, message) in messages.iter().enumerate() {
        let size = u16::try_from(message.payload.len()).map_err(|_| EncodeError::PayloadTooLong)?;
        let more = index + 1 < messages.len();
        pdu.push(0x10 | u8::from(more));
        pdu.push(message.message_type);
        pdu.extend_from_slice(&size.to_be_bytes());
        pdu.extend_from_slice(message.payload);
        if more {
            while pdu.len() % 4 != 0 {
                pdu.push(0);
            }
        }
    }
    Ok(pdu)
}

#[derive(Debug, PartialEq, Eq)]
pub struct IqData<'a> {
    pub pc_id: u16,
    pub seq_id: u16,
    /// Opaque application-defined IQ representation.
    pub data: &'a [u8],
}

impl IqData<'_> {
    /// Encode the eCPRI type 0 payload header followed by opaque IQ data.
    /// The caller supplies the separately specified sample representation.
    pub fn encode_payload(&self) -> Result<Vec<u8>, EncodeError> {
        if self.data.len() > usize::from(u16::MAX) - 4 {
            return Err(EncodeError::PayloadTooLong);
        }
        let mut payload = Vec::with_capacity(4 + self.data.len());
        payload.extend_from_slice(&self.pc_id.to_be_bytes());
        payload.extend_from_slice(&self.seq_id.to_be_bytes());
        payload.extend_from_slice(self.data);
        Ok(payload)
    }
}

impl<'a> Message<'a> {
    /// Interpret the type 0 message-specific header from eCPRI v2.0 §3.2.4.1.
    pub fn iq_data(&self) -> Option<IqData<'a>> {
        if self.message_type != 0 || self.payload.len() < 4 {
            return None;
        }
        Some(IqData {
            pc_id: u16::from_be_bytes([self.payload[0], self.payload[1]]),
            seq_id: u16::from_be_bytes([self.payload[2], self.payload[3]]),
            data: &self.payload[4..],
        })
    }
}

/// Parse a transport PDU, ignoring inter-message padding and transport padding.
/// C identifies another message in this PDU, never a later transport packet.
pub fn parse_pdu(pdu: &[u8]) -> Result<Vec<Message<'_>>, ParseError> {
    let mut messages = Vec::new();
    let mut offset = 0usize;
    loop {
        let header = pdu
            .get(offset..offset + 4)
            .ok_or(ParseError::TruncatedHeader)?;
        let revision = header[0] >> 4;
        if revision != 1 {
            return Err(ParseError::UnsupportedRevision(revision));
        }
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let end = offset + 4 + length;
        let payload = pdu
            .get(offset + 4..end)
            .ok_or(ParseError::TruncatedPayload)?;
        messages.push(Message {
            message_type: header[1],
            payload,
        });
        if header[0] & 1 == 0 {
            return Ok(messages);
        }
        offset = (end + 3) & !3;
        if pdu.len().saturating_sub(offset) < 4 {
            return Err(ParseError::TruncatedConcatenation);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_concatenated_messages_and_ignores_padding() {
        let pdu = [0x11, 0, 0, 3, 1, 2, 3, 0xff, 0x10, 2, 0, 2, 9, 8, 0xaa];
        assert_eq!(
            parse_pdu(&pdu).unwrap(),
            vec![
                Message {
                    message_type: 0,
                    payload: &[1, 2, 3]
                },
                Message {
                    message_type: 2,
                    payload: &[9, 8]
                }
            ]
        );
        assert_eq!(
            parse_pdu(&pdu[..8]),
            Err(ParseError::TruncatedConcatenation)
        );
        assert_eq!(
            parse_pdu(&[0x10, 0, 0, 5, 0]),
            Err(ParseError::TruncatedPayload)
        );
    }

    #[test]
    fn encodes_known_concatenated_wire_bytes_and_parses_iq_header() {
        let messages = [
            Message {
                message_type: 0,
                payload: &[0x12, 0x34, 0xab, 0xcd, 0x42],
            },
            Message {
                message_type: 2,
                payload: &[0x55],
            },
        ];
        let expected = [
            0x11, 0, 0, 5, 0x12, 0x34, 0xab, 0xcd, 0x42, 0, 0, 0, 0x10, 2, 0, 1, 0x55,
        ];
        assert_eq!(encode_pdu(&messages).unwrap(), expected);
        let parsed = parse_pdu(&expected).unwrap();
        assert_eq!(
            parsed[0].iq_data(),
            Some(IqData {
                pc_id: 0x1234,
                seq_id: 0xabcd,
                data: &[0x42]
            })
        );
        assert_eq!(parsed[1].iq_data(), None);
        assert_eq!(encode_pdu(&[]), Err(EncodeError::EmptyPdu));
    }

    #[test]
    fn emits_type_zero_header_in_network_order() {
        let iq = IqData {
            pc_id: 0x1234,
            seq_id: 0xabcd,
            data: &[0x10, 0x20],
        };
        assert_eq!(
            iq.encode_payload().unwrap(),
            [0x12, 0x34, 0xab, 0xcd, 0x10, 0x20]
        );
        let too_long = vec![0; usize::from(u16::MAX) - 3];
        assert_eq!(
            IqData {
                pc_id: 0,
                seq_id: 0,
                data: &too_long
            }
            .encode_payload(),
            Err(EncodeError::PayloadTooLong)
        );
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
