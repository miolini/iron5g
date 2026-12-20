//! SCTP control chunks beyond association setup (RFC 9260 section 3.3):
//! SHUTDOWN, SHUTDOWN ACK, SHUTDOWN COMPLETE, ABORT and ERROR with error
//! causes, and HEARTBEAT information. Verified against the RFC 9260 text
//! (3.3.5-3.3.10, 3.3.13, 8.5.1) and decoded by tshark `sctp` in
//! `tests/transport_oracle.rs`.

use crate::sctp::{
    SctpChunk, SCTP_CHUNK_ABORT, SCTP_CHUNK_ERROR, SCTP_CHUNK_HEARTBEAT, SCTP_CHUNK_HEARTBEAT_ACK,
    SCTP_CHUNK_SHUTDOWN, SCTP_CHUNK_SHUTDOWN_ACK, SCTP_CHUNK_SHUTDOWN_COMPLETE,
};

/// Error cause codes (RFC 9260 section 3.3.10).
pub mod cause {
    pub const INVALID_STREAM_IDENTIFIER: u16 = 1;
    pub const MISSING_MANDATORY_PARAMETER: u16 = 2;
    pub const STALE_COOKIE: u16 = 3;
    pub const OUT_OF_RESOURCE: u16 = 4;
    pub const UNRESOLVABLE_ADDRESS: u16 = 5;
    pub const UNRECOGNIZED_CHUNK_TYPE: u16 = 6;
    pub const INVALID_MANDATORY_PARAMETER: u16 = 7;
    pub const UNRECOGNIZED_PARAMETERS: u16 = 8;
    pub const NO_USER_DATA: u16 = 9;
    pub const COOKIE_RECEIVED_WHILE_SHUTTING_DOWN: u16 = 10;
    pub const RESTART_WITH_NEW_ADDRESSES: u16 = 11;
    pub const USER_INITIATED_ABORT: u16 = 12;
    pub const PROTOCOL_VIOLATION: u16 = 13;
}

/// HEARTBEAT Info parameter type (RFC 9260 section 3.3.5).
pub const PARAM_HEARTBEAT_INFO: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SctpCtlError {
    WrongChunkType(u8),
    BadLength(usize),
    BadFlags(u8),
    TruncatedCause,
    BadCauseLength(usize),
}

/// One error cause: 16-bit code, 16-bit length (header included), info bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpErrorCause {
    pub code: u16,
    pub info: Vec<u8>,
}

impl SctpErrorCause {
    pub fn new(code: u16, info: Vec<u8>) -> Self {
        Self { code, info }
    }
    /// 3.3.10.1: stream identifier plus 16 reserved bits.
    pub fn invalid_stream(stream: u16) -> Self {
        let mut v = stream.to_be_bytes().to_vec();
        v.extend_from_slice(&[0, 0]);
        Self::new(cause::INVALID_STREAM_IDENTIFIER, v)
    }
    /// 3.3.10.9: TSN of the DATA chunk without user data.
    pub fn no_user_data(tsn: u32) -> Self {
        Self::new(cause::NO_USER_DATA, tsn.to_be_bytes().to_vec())
    }
    /// 3.3.10.3: measure of staleness in microseconds.
    pub fn stale_cookie(staleness_us: u32) -> Self {
        Self::new(cause::STALE_COOKIE, staleness_us.to_be_bytes().to_vec())
    }
    /// 3.3.10.6: the whole unrecognized chunk (type, flags, length, value).
    pub fn unrecognized_chunk(chunk: &SctpChunk) -> Self {
        let mut v = vec![chunk.chunk_type, chunk.flags];
        v.extend_from_slice(&(chunk.wire_len() as u16).to_be_bytes());
        v.extend_from_slice(&chunk.value);
        Self::new(cause::UNRECOGNIZED_CHUNK_TYPE, v)
    }
    pub fn cookie_while_shutting_down() -> Self {
        Self::new(cause::COOKIE_RECEIVED_WHILE_SHUTTING_DOWN, Vec::new())
    }
    pub fn user_initiated_abort(reason: &[u8]) -> Self {
        Self::new(cause::USER_INITIATED_ABORT, reason.to_vec())
    }
    pub fn protocol_violation(info: &[u8]) -> Self {
        Self::new(cause::PROTOCOL_VIOLATION, info.to_vec())
    }
}

/// Serialize causes into a chunk value: each cause is padded to four octets
/// except the last, whose padding is chunk padding (not part of the chunk
/// length, RFC 9260 section 3.2.1).
pub fn encode_causes(causes: &[SctpErrorCause]) -> Vec<u8> {
    let mut v = Vec::new();
    for (i, c) in causes.iter().enumerate() {
        v.extend_from_slice(&c.code.to_be_bytes());
        v.extend_from_slice(&((4 + c.info.len()) as u16).to_be_bytes());
        v.extend_from_slice(&c.info);
        if i + 1 != causes.len() {
            while v.len() % 4 != 0 {
                v.push(0);
            }
        }
    }
    v
}

/// Parse a chunk value holding zero or more causes.
pub fn parse_causes(value: &[u8]) -> Result<Vec<SctpErrorCause>, SctpCtlError> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < value.len() {
        let rest = &value[off..];
        if rest.len() < 4 {
            return Err(SctpCtlError::TruncatedCause);
        }
        let code = u16::from_be_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        if len < 4 || len > rest.len() {
            return Err(SctpCtlError::BadCauseLength(len));
        }
        out.push(SctpErrorCause { code, info: rest[4..len].to_vec() });
        off += ((len + 3) & !3).min(rest.len());
    }
    Ok(out)
}

/// ABORT (RFC 9260 3.3.7). `t_bit` is set when the verification tag of the
/// carrying packet is reflected from the received packet (section 8.4/8.5.1).
pub fn abort_chunk(t_bit: bool, causes: &[SctpErrorCause]) -> SctpChunk {
    SctpChunk::new(SCTP_CHUNK_ABORT, u8::from(t_bit), encode_causes(causes))
}

/// Returns (T bit, causes). Reserved flag bits are ignored on receipt.
pub fn parse_abort(chunk: &SctpChunk) -> Result<(bool, Vec<SctpErrorCause>), SctpCtlError> {
    if chunk.chunk_type != SCTP_CHUNK_ABORT {
        return Err(SctpCtlError::WrongChunkType(chunk.chunk_type));
    }
    Ok((chunk.flags & 1 != 0, parse_causes(&chunk.value)?))
}

/// ERROR (RFC 9260 3.3.10): one or more causes, flags zero.
pub fn error_chunk(causes: &[SctpErrorCause]) -> SctpChunk {
    SctpChunk::new(SCTP_CHUNK_ERROR, 0, encode_causes(causes))
}

pub fn parse_error(chunk: &SctpChunk) -> Result<Vec<SctpErrorCause>, SctpCtlError> {
    if chunk.chunk_type != SCTP_CHUNK_ERROR {
        return Err(SctpCtlError::WrongChunkType(chunk.chunk_type));
    }
    parse_causes(&chunk.value)
}

/// SHUTDOWN (3.3.8): Length = 8, Cumulative TSN Ack.
pub fn shutdown_chunk(cumulative_tsn_ack: u32) -> SctpChunk {
    SctpChunk::new(SCTP_CHUNK_SHUTDOWN, 0, cumulative_tsn_ack.to_be_bytes().to_vec())
}

pub fn parse_shutdown(chunk: &SctpChunk) -> Result<u32, SctpCtlError> {
    if chunk.chunk_type != SCTP_CHUNK_SHUTDOWN {
        return Err(SctpCtlError::WrongChunkType(chunk.chunk_type));
    }
    if chunk.value.len() != 4 {
        return Err(SctpCtlError::BadLength(chunk.wire_len()));
    }
    Ok(u32::from_be_bytes([chunk.value[0], chunk.value[1], chunk.value[2], chunk.value[3]]))
}

/// SHUTDOWN ACK (3.3.9): no parameters.
pub fn shutdown_ack_chunk() -> SctpChunk {
    SctpChunk::new(SCTP_CHUNK_SHUTDOWN_ACK, 0, Vec::new())
}

/// SHUTDOWN COMPLETE (3.3.13): T bit set when the tag is reflected.
pub fn shutdown_complete_chunk(t_bit: bool) -> SctpChunk {
    SctpChunk::new(SCTP_CHUNK_SHUTDOWN_COMPLETE, u8::from(t_bit), Vec::new())
}

/// HEARTBEAT Info parameter wrapped in a HEARTBEAT chunk (3.3.5): the
/// opaque `info` is the sender-specific information field.
pub fn heartbeat_chunk(info: &[u8]) -> SctpChunk {
    SctpChunk::new(SCTP_CHUNK_HEARTBEAT, 0, heartbeat_param(info))
}

/// HEARTBEAT ACK (3.3.6): the Heartbeat Info parameter copied unchanged.
pub fn heartbeat_ack_chunk(request: &SctpChunk) -> Result<SctpChunk, SctpCtlError> {
    if request.chunk_type != SCTP_CHUNK_HEARTBEAT {
        return Err(SctpCtlError::WrongChunkType(request.chunk_type));
    }
    Ok(SctpChunk::new(SCTP_CHUNK_HEARTBEAT_ACK, 0, request.value.clone()))
}

fn heartbeat_param(info: &[u8]) -> Vec<u8> {
    let mut v = PARAM_HEARTBEAT_INFO.to_be_bytes().to_vec();
    v.extend_from_slice(&((4 + info.len()) as u16).to_be_bytes());
    v.extend_from_slice(info);
    v
}

/// Sender-specific info of the first Heartbeat Info parameter, if present.
pub fn parse_heartbeat_info(chunk: &SctpChunk) -> Option<Vec<u8>> {
    if chunk.chunk_type != SCTP_CHUNK_HEARTBEAT && chunk.chunk_type != SCTP_CHUNK_HEARTBEAT_ACK {
        return None;
    }
    let v = &chunk.value;
    if v.len() < 4 || u16::from_be_bytes([v[0], v[1]]) != PARAM_HEARTBEAT_INFO {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([v[2], v[3]]));
    (len >= 4 && len <= v.len()).then(|| v[4..len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn causes_round_trip_with_inner_padding() {
        let c = vec![
            SctpErrorCause::invalid_stream(7),
            SctpErrorCause::protocol_violation(b"abc"),
            SctpErrorCause::no_user_data(0xdead_beef),
            SctpErrorCause::cookie_while_shutting_down(),
        ];
        let wire = encode_causes(&c);
        assert_eq!(parse_causes(&wire).unwrap(), c);
        // 8 + (7 + 1 pad) + 8 + 4
        assert_eq!(wire.len(), 8 + 8 + 8 + 4);
    }

    #[test]
    fn malformed_causes_are_rejected() {
        assert_eq!(parse_causes(&[0, 1, 0]), Err(SctpCtlError::TruncatedCause));
        assert_eq!(parse_causes(&[0, 1, 0, 3]), Err(SctpCtlError::BadCauseLength(3)));
        assert_eq!(parse_causes(&[0, 1, 0, 9, 0]), Err(SctpCtlError::BadCauseLength(9)));
    }

    #[test]
    fn shutdown_family_round_trips() {
        assert_eq!(parse_shutdown(&shutdown_chunk(0xfffffffe)), Ok(0xfffffffe));
        assert_eq!(parse_shutdown(&SctpChunk::new(SCTP_CHUNK_SHUTDOWN, 0, vec![0; 3])), Err(SctpCtlError::BadLength(7)));
        assert_eq!(shutdown_complete_chunk(true).flags, 1);
        assert!(shutdown_ack_chunk().value.is_empty());
        let (t, causes) = parse_abort(&abort_chunk(true, &[SctpErrorCause::user_initiated_abort(b"bye")])).unwrap();
        assert!(t);
        assert_eq!(causes[0].info, b"bye");
    }

    #[test]
    fn heartbeat_info_is_echoed() {
        let hb = heartbeat_chunk(&[1, 2, 3, 4, 5]);
        assert_eq!(parse_heartbeat_info(&hb), Some(vec![1, 2, 3, 4, 5]));
        let ack = heartbeat_ack_chunk(&hb).unwrap();
        assert_eq!(ack.value, hb.value);
        assert_eq!(parse_heartbeat_info(&ack), Some(vec![1, 2, 3, 4, 5]));
        assert_eq!(parse_heartbeat_info(&SctpChunk::new(SCTP_CHUNK_HEARTBEAT, 0, vec![0, 2, 0, 4])), None);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
