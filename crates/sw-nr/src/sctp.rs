//! SCTP common-header, chunk framing, and CRC32c packet codec.
//!
//! SCTP packet framing and association establishment for the planned userspace
//! NG interface. DATA/SACK reliability, congestion control, and IP delivery
//! remain separate work.

use core::net::{IpAddr, SocketAddr};

pub(crate) use crate::crypto::hmac_sha256;

const SCTP_COMMON_HEADER_LEN: usize = 12;
const SCTP_CHUNK_HEADER_LEN: usize = 4;
const SCTP_CHECKSUM_OFFSET: usize = 8;
const SCTP_CHECKSUM_LEN: usize = 4;
const SCTP_CRC32C_REFLECTED_POLYNOMIAL: u32 = 0x82f6_3b78;
const SCTP_MIN_RECEIVER_WINDOW: u32 = 1500;

pub const SCTP_CHUNK_DATA: u8 = 0;
pub const SCTP_CHUNK_INIT: u8 = 1;
pub const SCTP_CHUNK_INIT_ACK: u8 = 2;
pub const SCTP_CHUNK_SACK: u8 = 3;
pub const SCTP_CHUNK_HEARTBEAT: u8 = 4;
pub const SCTP_CHUNK_HEARTBEAT_ACK: u8 = 5;
pub const SCTP_CHUNK_ABORT: u8 = 6;
pub const SCTP_CHUNK_SHUTDOWN: u8 = 7;
pub const SCTP_CHUNK_SHUTDOWN_ACK: u8 = 8;
pub const SCTP_CHUNK_ERROR: u8 = 9;
pub const SCTP_CHUNK_COOKIE_ECHO: u8 = 10;
pub const SCTP_CHUNK_COOKIE_ACK: u8 = 11;
pub const SCTP_CHUNK_SHUTDOWN_COMPLETE: u8 = 14;
pub const SCTP_PARAMETER_STATE_COOKIE: u16 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SctpAssociationState {
    Closed,
    CookieWait,
    CookieEchoed,
    Established,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SctpCodecError {
    TruncatedCommonHeader,
    InvalidPort(u16),
    EmptyChunkList,
    ChunkTooLarge(usize),
    ChunkLengthTooSmall(usize),
    TruncatedChunk { declared: usize, available: usize },
    MissingChunkPadding { required: usize, available: usize },
    InvalidChecksum { expected: u32, received: u32 },
    ForbiddenChunkBundling(u8),
    InvalidVerificationTagForInit(u32),
    InvalidInitiateTag,
    InvalidStreamCount,
    InvalidReceiverWindow(u32),
    InvalidParameterLength(usize),
    TruncatedParameter { declared: usize, available: usize },
    MissingParameterPadding { required: usize, available: usize },
    AssociationAlreadyStarted,
    AssociationNotStarted,
    UnexpectedAssociationState(SctpAssociationState),
    WrongAssociationPorts { source: u16, destination: u16 },
    WrongVerificationTag { expected: u32, received: u32 },
    UnexpectedAssociationChunk(u8),
    InvalidStateCookie,
    DuplicateStateCookie,
    InvalidCookieLifetime,
    StaleStateCookie,
    ClockBeforeCookieCreation,
    InvalidDataFlags(u8),
    InvalidSackLength(usize),
    InvalidGapAckBlock { start: u16, end: u16 },
    InvalidNgapStream(u16),
    EmptyUserMessage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpChunk {
    pub chunk_type: u8,
    pub flags: u8,
    /// Chunk-specific bytes; the common four-byte chunk header is not included.
    pub value: Vec<u8>,
}

impl SctpChunk {
    pub fn new(chunk_type: u8, flags: u8, value: Vec<u8>) -> Self {
        Self {
            chunk_type,
            flags,
            value,
        }
    }

    pub fn wire_len(&self) -> usize {
        SCTP_CHUNK_HEADER_LEN + self.value.len()
    }
}

/// RFC 9260 DATA chunk user-message fragment (fixed header is 12 octets).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpDataChunk {
    pub tsn: u32,
    pub stream_id: u16,
    pub stream_sequence: u16,
    pub payload_protocol_id: u32,
    pub unordered: bool,
    pub beginning: bool,
    pub ending: bool,
    pub sack_immediately: bool,
    pub user_data: Vec<u8>,
}

/// IANA SCTP payload protocol identifier for NGAP (TS 38.412 §7).
pub const SCTP_PPID_NGAP: u32 = 60;

impl SctpDataChunk {
    /// Wrap one UE-associated NGAP PDU as a complete, ordered DATA chunk.
    /// TS 38.412 §7: stream 0 is reserved for non-UE-associated signalling, so
    /// UE-associated messages must use a nonzero stream below the negotiated
    /// outbound stream count. The caller owns TSN and stream-sequence state.
    pub fn ngap_ue_associated(
        tsn: u32,
        stream_id: u16,
        stream_sequence: u16,
        negotiated_outbound_streams: u16,
        ngap_pdu: &[u8],
    ) -> Result<Self, SctpCodecError> {
        if stream_id == 0 || stream_id >= negotiated_outbound_streams {
            return Err(SctpCodecError::InvalidNgapStream(stream_id));
        }
        if ngap_pdu.is_empty() {
            return Err(SctpCodecError::EmptyUserMessage);
        }
        Ok(Self {
            tsn,
            stream_id,
            stream_sequence,
            payload_protocol_id: SCTP_PPID_NGAP,
            unordered: false,
            beginning: true,
            ending: true,
            sack_immediately: false,
            user_data: ngap_pdu.to_vec(),
        })
    }

    pub fn encode(&self) -> SctpChunk {
        let flags = (u8::from(self.unordered) << 2)
            | (u8::from(self.beginning) << 1)
            | u8::from(self.ending)
            | (u8::from(self.sack_immediately) << 3);
        let mut value = Vec::with_capacity(12 + self.user_data.len());
        value.extend_from_slice(&self.tsn.to_be_bytes());
        value.extend_from_slice(&self.stream_id.to_be_bytes());
        value.extend_from_slice(&self.stream_sequence.to_be_bytes());
        value.extend_from_slice(&self.payload_protocol_id.to_be_bytes());
        value.extend_from_slice(&self.user_data);
        SctpChunk::new(SCTP_CHUNK_DATA, flags, value)
    }

    pub fn parse(chunk: &SctpChunk) -> Result<Self, SctpCodecError> {
        if chunk.chunk_type != SCTP_CHUNK_DATA {
            return Err(SctpCodecError::UnexpectedAssociationChunk(chunk.chunk_type));
        }
        if chunk.flags & !0x0f != 0 {
            return Err(SctpCodecError::InvalidDataFlags(chunk.flags));
        }
        if chunk.value.len() < 12 {
            return Err(SctpCodecError::ChunkLengthTooSmall(chunk.wire_len()));
        }
        Ok(Self {
            tsn: read_u32(&chunk.value, 0),
            stream_id: read_u16(&chunk.value, 4),
            stream_sequence: read_u16(&chunk.value, 6),
            payload_protocol_id: read_u32(&chunk.value, 8),
            unordered: chunk.flags & 0x04 != 0,
            beginning: chunk.flags & 0x02 != 0,
            ending: chunk.flags & 0x01 != 0,
            sack_immediately: chunk.flags & 0x08 != 0,
            user_data: chunk.value[12..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpGapAckBlock {
    pub start: u16,
    pub end: u16,
}

/// RFC 9260 SACK acknowledgement details. Gap blocks are relative to the
/// cumulative TSN acknowledgement and remain in wire order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpSackChunk {
    pub cumulative_tsn_ack: u32,
    pub advertised_receiver_window: u32,
    pub gap_ack_blocks: Vec<SctpGapAckBlock>,
    pub duplicate_tsns: Vec<u32>,
}

impl SctpSackChunk {
    pub fn encode(&self) -> Result<SctpChunk, SctpCodecError> {
        let gaps = u16::try_from(self.gap_ack_blocks.len())
            .map_err(|_| SctpCodecError::InvalidSackLength(self.gap_ack_blocks.len()))?;
        let duplicates = u16::try_from(self.duplicate_tsns.len())
            .map_err(|_| SctpCodecError::InvalidSackLength(self.duplicate_tsns.len()))?;
        validate_gap_ack_blocks(&self.gap_ack_blocks)?;
        let mut value =
            Vec::with_capacity(12 + usize::from(gaps) * 4 + usize::from(duplicates) * 4);
        value.extend_from_slice(&self.cumulative_tsn_ack.to_be_bytes());
        value.extend_from_slice(&self.advertised_receiver_window.to_be_bytes());
        value.extend_from_slice(&gaps.to_be_bytes());
        value.extend_from_slice(&duplicates.to_be_bytes());
        for block in &self.gap_ack_blocks {
            value.extend_from_slice(&block.start.to_be_bytes());
            value.extend_from_slice(&block.end.to_be_bytes());
        }
        for tsn in &self.duplicate_tsns {
            value.extend_from_slice(&tsn.to_be_bytes());
        }
        Ok(SctpChunk::new(SCTP_CHUNK_SACK, 0, value))
    }

    pub fn parse(chunk: &SctpChunk) -> Result<Self, SctpCodecError> {
        if chunk.chunk_type != SCTP_CHUNK_SACK {
            return Err(SctpCodecError::UnexpectedAssociationChunk(chunk.chunk_type));
        }
        if chunk.flags != 0 || chunk.value.len() < 12 {
            return Err(SctpCodecError::InvalidSackLength(chunk.value.len()));
        }
        let gap_count = usize::from(read_u16(&chunk.value, 8));
        let duplicate_count = usize::from(read_u16(&chunk.value, 10));
        let expected = 12 + gap_count * 4 + duplicate_count * 4;
        if chunk.value.len() != expected {
            return Err(SctpCodecError::InvalidSackLength(chunk.value.len()));
        }
        let mut gap_ack_blocks = Vec::with_capacity(gap_count);
        let mut offset = 12;
        for _ in 0..gap_count {
            gap_ack_blocks.push(SctpGapAckBlock {
                start: read_u16(&chunk.value, offset),
                end: read_u16(&chunk.value, offset + 2),
            });
            offset += 4;
        }
        validate_gap_ack_blocks(&gap_ack_blocks)?;
        let mut duplicate_tsns = Vec::with_capacity(duplicate_count);
        for _ in 0..duplicate_count {
            duplicate_tsns.push(read_u32(&chunk.value, offset));
            offset += 4;
        }
        Ok(Self {
            cumulative_tsn_ack: read_u32(&chunk.value, 0),
            advertised_receiver_window: read_u32(&chunk.value, 4),
            gap_ack_blocks,
            duplicate_tsns,
        })
    }
}

fn validate_gap_ack_blocks(blocks: &[SctpGapAckBlock]) -> Result<(), SctpCodecError> {
    let mut previous_end = 0;
    for block in blocks {
        if block.start == 0 || block.end < block.start || block.start <= previous_end {
            return Err(SctpCodecError::InvalidGapAckBlock {
                start: block.start,
                end: block.end,
            });
        }
        previous_end = block.end;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpParameter {
    pub parameter_type: u16,
    /// Parameter-specific bytes; the four-byte parameter header is omitted.
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpInitChunk {
    pub initiate_tag: u32,
    pub advertised_receiver_window: u32,
    pub outbound_streams: u16,
    pub inbound_streams: u16,
    pub initial_tsn: u32,
    pub parameters: Vec<SctpParameter>,
}

impl SctpInitChunk {
    pub fn encode(&self, acknowledgement: bool) -> Result<SctpChunk, SctpCodecError> {
        if self.initiate_tag == 0 {
            return Err(SctpCodecError::InvalidInitiateTag);
        }
        if self.outbound_streams == 0 || self.inbound_streams == 0 {
            return Err(SctpCodecError::InvalidStreamCount);
        }
        if self.advertised_receiver_window < SCTP_MIN_RECEIVER_WINDOW {
            return Err(SctpCodecError::InvalidReceiverWindow(
                self.advertised_receiver_window,
            ));
        }
        let mut value = Vec::new();
        value.extend_from_slice(&self.initiate_tag.to_be_bytes());
        value.extend_from_slice(&self.advertised_receiver_window.to_be_bytes());
        value.extend_from_slice(&self.outbound_streams.to_be_bytes());
        value.extend_from_slice(&self.inbound_streams.to_be_bytes());
        value.extend_from_slice(&self.initial_tsn.to_be_bytes());
        for (index, parameter) in self.parameters.iter().enumerate() {
            let length = 4 + parameter.value.len();
            if length > u16::MAX as usize {
                return Err(SctpCodecError::InvalidParameterLength(length));
            }
            value.extend_from_slice(&parameter.parameter_type.to_be_bytes());
            value.extend_from_slice(&(length as u16).to_be_bytes());
            value.extend_from_slice(&parameter.value);
            // RFC 9260 section 3.2.1: padding after the final parameter is
            // chunk padding and is not part of the chunk length; the packet
            // encoder adds it.
            if index + 1 != self.parameters.len() {
                while value.len() % 4 != 0 {
                    value.push(0);
                }
            }
        }
        Ok(SctpChunk::new(
            if acknowledgement {
                SCTP_CHUNK_INIT_ACK
            } else {
                SCTP_CHUNK_INIT
            },
            0,
            value,
        ))
    }

    pub fn parse(chunk: &SctpChunk) -> Result<(Self, bool), SctpCodecError> {
        let acknowledgement = match chunk.chunk_type {
            SCTP_CHUNK_INIT => false,
            SCTP_CHUNK_INIT_ACK => true,
            _ => return Err(SctpCodecError::ChunkLengthTooSmall(chunk.wire_len())),
        };
        if chunk.flags != 0 {
            return Err(SctpCodecError::ChunkLengthTooSmall(chunk.wire_len()));
        }
        if chunk.value.len() < 16 {
            return Err(SctpCodecError::ChunkLengthTooSmall(
                SCTP_CHUNK_HEADER_LEN + chunk.value.len(),
            ));
        }
        let initiate_tag = u32::from_be_bytes(chunk.value[0..4].try_into().unwrap());
        let advertised_receiver_window = u32::from_be_bytes(chunk.value[4..8].try_into().unwrap());
        let outbound_streams = u16::from_be_bytes(chunk.value[8..10].try_into().unwrap());
        let inbound_streams = u16::from_be_bytes(chunk.value[10..12].try_into().unwrap());
        let initial_tsn = u32::from_be_bytes(chunk.value[12..16].try_into().unwrap());
        if initiate_tag == 0 {
            return Err(SctpCodecError::InvalidInitiateTag);
        }
        if outbound_streams == 0 || inbound_streams == 0 {
            return Err(SctpCodecError::InvalidStreamCount);
        }
        if advertised_receiver_window < SCTP_MIN_RECEIVER_WINDOW {
            return Err(SctpCodecError::InvalidReceiverWindow(
                advertised_receiver_window,
            ));
        }
        let parameters = parse_parameters(&chunk.value[16..])?;
        Ok((
            Self {
                initiate_tag,
                advertised_receiver_window,
                outbound_streams,
                inbound_streams,
                initial_tsn,
                parameters,
            },
            acknowledgement,
        ))
    }
}

fn parse_parameters(bytes: &[u8]) -> Result<Vec<SctpParameter>, SctpCodecError> {
    let mut parameters = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let available = bytes.len() - offset;
        if available < 4 {
            return Err(SctpCodecError::TruncatedParameter {
                declared: 4,
                available,
            });
        }
        let parameter_type = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let length = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        if length < 4 {
            return Err(SctpCodecError::InvalidParameterLength(length));
        }
        if length > available {
            return Err(SctpCodecError::TruncatedParameter {
                declared: length,
                available,
            });
        }
        let padded_length = (length + 3) & !3;
        // The final parameter's padding belongs to the chunk and is absent
        // from the chunk value (RFC 9260 section 3.2.1).
        let is_last = length == available;
        if padded_length > available && !is_last {
            return Err(SctpCodecError::MissingParameterPadding {
                required: padded_length,
                available,
            });
        }
        parameters.push(SctpParameter {
            parameter_type,
            value: bytes[offset + 4..offset + length].to_vec(),
        });
        offset += padded_length.min(available);
    }
    Ok(parameters)
}

/// Active-open SCTP association handshake state for the endpoint that sends
/// INIT. Transport, timeout scheduling, server-side cookies, and DATA/SACK
/// reliability are separate layers and are not covered by this state machine.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpAssociation {
    local_port: u16,
    remote_port: u16,
    local_init: SctpInitChunk,
    remote_tag: Option<u32>,
    remote_initial_tsn: Option<u32>,
    remote_outbound_streams: Option<u16>,
    remote_inbound_streams: Option<u16>,
    state_cookie: Option<Vec<u8>>,
    state: SctpAssociationState,
}

impl SctpAssociation {
    /// Create an unopened active association. The caller supplies a fresh
    /// nonzero initiate tag and randomized initial TSN from its entropy source.
    pub fn active_open(
        local_port: u16,
        remote_port: u16,
        local_init: SctpInitChunk,
    ) -> Result<Self, SctpCodecError> {
        validate_ports(local_port, remote_port)?;
        if local_init.initiate_tag == 0 {
            return Err(SctpCodecError::InvalidInitiateTag);
        }
        if local_init.outbound_streams == 0 || local_init.inbound_streams == 0 {
            return Err(SctpCodecError::InvalidStreamCount);
        }
        Ok(Self {
            local_port,
            remote_port,
            local_init,
            remote_tag: None,
            remote_initial_tsn: None,
            remote_outbound_streams: None,
            remote_inbound_streams: None,
            state_cookie: None,
            state: SctpAssociationState::Closed,
        })
    }

    pub fn state(&self) -> SctpAssociationState {
        self.state
    }

    /// Return the negotiated local outbound and inbound stream counts.
    pub fn negotiated_streams(&self) -> Option<(u16, u16)> {
        Some((
            self.local_init
                .outbound_streams
                .min(self.remote_inbound_streams?),
            self.local_init
                .inbound_streams
                .min(self.remote_outbound_streams?),
        ))
    }

    /// The peer's initiate tag, used as the verification tag on every
    /// packet sent after INIT ACK (RFC 9260 §8.5).
    pub fn peer_tag(&self) -> Option<u32> {
        self.remote_tag
    }

    /// The local initiate tag the peer must place in packets it sends.
    pub fn local_tag(&self) -> u32 {
        self.local_init.initiate_tag
    }

    /// The local initial TSN offered in INIT.
    pub fn local_initial_tsn(&self) -> u32 {
        self.local_init.initial_tsn
    }

    pub fn peer_initial_tsn(&self) -> Option<u32> {
        self.remote_initial_tsn
    }

    /// Start the RFC 9260 active-open procedure and return the INIT packet.
    pub fn initiate(&mut self) -> Result<SctpPacket, SctpCodecError> {
        if self.state != SctpAssociationState::Closed {
            return Err(SctpCodecError::AssociationAlreadyStarted);
        }
        let init = self.local_init.encode(false)?;
        self.state = SctpAssociationState::CookieWait;
        Ok(SctpPacket {
            source_port: self.local_port,
            destination_port: self.remote_port,
            verification_tag: 0,
            chunks: vec![init],
        })
    }

    /// Consume the peer packet during active association establishment.
    /// Returns the next packet to transmit; `None` means the association became
    /// Established. Unexpected chunks are surfaced instead of being ignored.
    pub fn receive_handshake_packet(
        &mut self,
        packet: &SctpPacket,
    ) -> Result<Option<SctpPacket>, SctpCodecError> {
        if self.state == SctpAssociationState::Closed {
            return Err(SctpCodecError::AssociationNotStarted);
        }
        if packet.source_port != self.remote_port || packet.destination_port != self.local_port {
            return Err(SctpCodecError::WrongAssociationPorts {
                source: packet.source_port,
                destination: packet.destination_port,
            });
        }
        if packet.chunks.len() != 1 {
            return Err(SctpCodecError::UnexpectedAssociationChunk(
                packet.chunks.first().map_or(255, |chunk| chunk.chunk_type),
            ));
        }
        let chunk = &packet.chunks[0];
        match self.state {
            SctpAssociationState::CookieWait => {
                if packet.verification_tag != self.local_init.initiate_tag {
                    return Err(SctpCodecError::WrongVerificationTag {
                        expected: self.local_init.initiate_tag,
                        received: packet.verification_tag,
                    });
                }
                if chunk.chunk_type != SCTP_CHUNK_INIT_ACK {
                    return Err(SctpCodecError::UnexpectedAssociationChunk(chunk.chunk_type));
                }
                let (peer, is_ack) = SctpInitChunk::parse(chunk)?;
                if !is_ack {
                    return Err(SctpCodecError::UnexpectedAssociationChunk(chunk.chunk_type));
                }
                let mut cookie = None;
                for parameter in &peer.parameters {
                    if parameter.parameter_type == SCTP_PARAMETER_STATE_COOKIE {
                        if cookie.is_some() {
                            return Err(SctpCodecError::DuplicateStateCookie);
                        }
                        if parameter.value.is_empty() {
                            return Err(SctpCodecError::InvalidStateCookie);
                        }
                        cookie = Some(parameter.value.clone());
                    }
                }
                let cookie = cookie.ok_or(SctpCodecError::InvalidStateCookie)?;
                let cookie_echo = SctpChunk::new(SCTP_CHUNK_COOKIE_ECHO, 0, cookie.clone());
                self.remote_tag = Some(peer.initiate_tag);
                self.remote_initial_tsn = Some(peer.initial_tsn);
                self.remote_outbound_streams = Some(peer.outbound_streams);
                self.remote_inbound_streams = Some(peer.inbound_streams);
                self.state_cookie = Some(cookie);
                self.state = SctpAssociationState::CookieEchoed;
                Ok(Some(SctpPacket {
                    source_port: self.local_port,
                    destination_port: self.remote_port,
                    verification_tag: peer.initiate_tag,
                    chunks: vec![cookie_echo],
                }))
            }
            SctpAssociationState::CookieEchoed => {
                // RFC 9260 §8.5: the sender places the receiver's initiate
                // tag in every packet, so COOKIE ACK carries our own tag.
                let local_tag = self.local_init.initiate_tag;
                if packet.verification_tag != local_tag {
                    return Err(SctpCodecError::WrongVerificationTag {
                        expected: local_tag,
                        received: packet.verification_tag,
                    });
                }
                if chunk.chunk_type != SCTP_CHUNK_COOKIE_ACK || !chunk.value.is_empty() {
                    return Err(SctpCodecError::UnexpectedAssociationChunk(chunk.chunk_type));
                }
                self.state_cookie = None;
                self.state = SctpAssociationState::Established;
                Ok(None)
            }
            state => Err(SctpCodecError::UnexpectedAssociationState(state)),
        }
    }
}

const COOKIE_MAGIC: &[u8; 4] = b"SWSC";
const COOKIE_VERSION: u8 = 1;
const COOKIE_BODY_LEN: usize = 4 + 1 + 8 + 4 + (4 + 4 + 2 + 2 + 4) * 2 + 4 + 17 * 2;
const HMAC_SHA256_LEN: usize = 32;

/// Stateless SCTP listener cookie authority. The caller must initialize the
/// secret from an operating-system CSPRNG and rotate it on its own schedule.
/// Cookie authentication uses HMAC-SHA-256; the cookie binds both transport
/// addresses, both ports, both verification tags, TSNs, windows, and streams.
#[derive(Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpCookieAuthority {
    secret: [u8; 32],
    lifetime_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpEstablishedPeer {
    pub client_initiate_tag: u32,
    pub server_initiate_tag: u32,
    pub client_initial_tsn: u32,
    pub server_initial_tsn: u32,
    pub client_receiver_window: u32,
    pub server_receiver_window: u32,
    pub outbound_streams: u16,
    pub inbound_streams: u16,
    pub client_address: SocketAddr,
    pub server_address: SocketAddr,
}

impl SctpCookieAuthority {
    /// `secret` must be fresh, unpredictable key material supplied by the
    /// runtime; this crate intentionally does not invent an entropy source.
    pub fn new(secret: [u8; 32], lifetime_seconds: u32) -> Result<Self, SctpCodecError> {
        if lifetime_seconds == 0 {
            return Err(SctpCodecError::InvalidCookieLifetime);
        }
        Ok(Self {
            secret,
            lifetime_seconds,
        })
    }

    /// Handle a checksum-validated INIT without retaining association state.
    /// `server_init` contains the listener's explicit tag, TSN, window, and
    /// stream offer; its tag/TSN must come from the runtime's CSPRNG.
    pub fn receive_init(
        &self,
        packet: &SctpPacket,
        client_address: SocketAddr,
        server_address: SocketAddr,
        now_seconds: u64,
        server_init: &SctpInitChunk,
    ) -> Result<SctpPacket, SctpCodecError> {
        if packet.verification_tag != 0
            || packet.chunks.len() != 1
            || packet.chunks[0].chunk_type != SCTP_CHUNK_INIT
        {
            return Err(SctpCodecError::UnexpectedAssociationChunk(
                packet.chunks.first().map_or(255, |chunk| chunk.chunk_type),
            ));
        }
        if packet.source_port != client_address.port()
            || packet.destination_port != server_address.port()
        {
            return Err(SctpCodecError::WrongAssociationPorts {
                source: packet.source_port,
                destination: packet.destination_port,
            });
        }
        let (client, is_ack) = SctpInitChunk::parse(&packet.chunks[0])?;
        if is_ack {
            return Err(SctpCodecError::UnexpectedAssociationChunk(
                SCTP_CHUNK_INIT_ACK,
            ));
        }
        if server_init.initiate_tag == 0 {
            return Err(SctpCodecError::InvalidInitiateTag);
        }
        if server_init.outbound_streams == 0 || server_init.inbound_streams == 0 {
            return Err(SctpCodecError::InvalidStreamCount);
        }
        let cookie = self.encode_cookie(
            now_seconds,
            packet.source_port,
            packet.destination_port,
            client_address,
            server_address,
            &client,
            server_init,
        );
        let mut response = server_init.clone();
        response.outbound_streams = response.outbound_streams.min(client.inbound_streams);
        response
            .parameters
            .retain(|parameter| parameter.parameter_type != SCTP_PARAMETER_STATE_COOKIE);
        response.parameters.push(SctpParameter {
            parameter_type: SCTP_PARAMETER_STATE_COOKIE,
            value: cookie,
        });
        Ok(SctpPacket {
            source_port: packet.destination_port,
            destination_port: packet.source_port,
            verification_tag: client.initiate_tag,
            chunks: vec![response.encode(true)?],
        })
    }

    /// Validate COOKIE ECHO, allocate the association only after MAC, expiry,
    /// port, verification-tag, and address checks, and return COOKIE ACK.
    pub fn receive_cookie_echo(
        &self,
        packet: &SctpPacket,
        client_address: SocketAddr,
        server_address: SocketAddr,
        now_seconds: u64,
    ) -> Result<(SctpPacket, SctpEstablishedPeer), SctpCodecError> {
        if packet.chunks.len() != 1
            || packet.chunks[0].chunk_type != SCTP_CHUNK_COOKIE_ECHO
            || packet.chunks[0].flags != 0
        {
            return Err(SctpCodecError::UnexpectedAssociationChunk(
                packet.chunks.first().map_or(255, |chunk| chunk.chunk_type),
            ));
        }
        if packet.source_port != client_address.port()
            || packet.destination_port != server_address.port()
        {
            return Err(SctpCodecError::WrongAssociationPorts {
                source: packet.source_port,
                destination: packet.destination_port,
            });
        }
        let peer = self.decode_cookie(
            &packet.chunks[0].value,
            packet.verification_tag,
            packet.source_port,
            packet.destination_port,
            client_address,
            server_address,
            now_seconds,
        )?;
        let response = SctpPacket {
            source_port: packet.destination_port,
            destination_port: packet.source_port,
            verification_tag: peer.client_initiate_tag,
            chunks: vec![SctpChunk::new(SCTP_CHUNK_COOKIE_ACK, 0, Vec::new())],
        };
        Ok((response, peer))
    }

    fn encode_cookie(
        &self,
        now_seconds: u64,
        client_port: u16,
        server_port: u16,
        client_address: SocketAddr,
        server_address: SocketAddr,
        client: &SctpInitChunk,
        server: &SctpInitChunk,
    ) -> Vec<u8> {
        let mut cookie = Vec::with_capacity(COOKIE_BODY_LEN + HMAC_SHA256_LEN);
        cookie.extend_from_slice(COOKIE_MAGIC);
        cookie.push(COOKIE_VERSION);
        cookie.extend_from_slice(&now_seconds.to_be_bytes());
        cookie.extend_from_slice(&self.lifetime_seconds.to_be_bytes());
        cookie.extend_from_slice(&client.initiate_tag.to_be_bytes());
        cookie.extend_from_slice(&client.advertised_receiver_window.to_be_bytes());
        cookie.extend_from_slice(&client.outbound_streams.to_be_bytes());
        cookie.extend_from_slice(&client.inbound_streams.to_be_bytes());
        cookie.extend_from_slice(&client.initial_tsn.to_be_bytes());
        cookie.extend_from_slice(&server.initiate_tag.to_be_bytes());
        cookie.extend_from_slice(&server.advertised_receiver_window.to_be_bytes());
        cookie.extend_from_slice(&server.outbound_streams.to_be_bytes());
        cookie.extend_from_slice(&server.inbound_streams.to_be_bytes());
        cookie.extend_from_slice(&server.initial_tsn.to_be_bytes());
        cookie.extend_from_slice(&client_port.to_be_bytes());
        cookie.extend_from_slice(&server_port.to_be_bytes());
        encode_cookie_address(client_address.ip(), &mut cookie);
        encode_cookie_address(server_address.ip(), &mut cookie);
        let mac = hmac_sha256(&self.secret, &cookie);
        cookie.extend_from_slice(&mac);
        cookie
    }

    fn decode_cookie(
        &self,
        cookie: &[u8],
        verification_tag: u32,
        source_port: u16,
        destination_port: u16,
        client_address: SocketAddr,
        server_address: SocketAddr,
        now_seconds: u64,
    ) -> Result<SctpEstablishedPeer, SctpCodecError> {
        if cookie.len() != COOKIE_BODY_LEN + HMAC_SHA256_LEN
            || &cookie[..4] != COOKIE_MAGIC
            || cookie[4] != COOKIE_VERSION
        {
            return Err(SctpCodecError::InvalidStateCookie);
        }
        let expected = hmac_sha256(&self.secret, &cookie[..COOKIE_BODY_LEN]);
        if !constant_time_eq(&expected, &cookie[COOKIE_BODY_LEN..]) {
            return Err(SctpCodecError::InvalidStateCookie);
        }
        let created = u64::from_be_bytes(cookie[5..13].try_into().unwrap());
        let lifetime = u32::from_be_bytes(cookie[13..17].try_into().unwrap());
        if lifetime == 0 || lifetime > self.lifetime_seconds {
            return Err(SctpCodecError::InvalidStateCookie);
        }
        if now_seconds < created {
            return Err(SctpCodecError::ClockBeforeCookieCreation);
        }
        if now_seconds - created > u64::from(lifetime) {
            return Err(SctpCodecError::StaleStateCookie);
        }
        let client_tag = read_u32(cookie, 17);
        let client_rwnd = read_u32(cookie, 21);
        let client_out = read_u16(cookie, 25);
        let client_in = read_u16(cookie, 27);
        let client_tsn = read_u32(cookie, 29);
        let server_tag = read_u32(cookie, 33);
        let server_rwnd = read_u32(cookie, 37);
        let server_out = read_u16(cookie, 41);
        let server_in = read_u16(cookie, 43);
        let server_tsn = read_u32(cookie, 45);
        let client_port = read_u16(cookie, 49);
        let server_port = read_u16(cookie, 51);
        let cookie_client_ip = decode_cookie_address(&cookie[53..70])?;
        let cookie_server_ip = decode_cookie_address(&cookie[70..87])?;
        if client_port != source_port
            || server_port != destination_port
            || server_tag != verification_tag
            || cookie_client_ip != client_address.ip()
            || cookie_server_ip != server_address.ip()
        {
            return Err(SctpCodecError::InvalidStateCookie);
        }
        Ok(SctpEstablishedPeer {
            client_initiate_tag: client_tag,
            server_initiate_tag: server_tag,
            client_initial_tsn: client_tsn,
            server_initial_tsn: server_tsn,
            client_receiver_window: client_rwnd,
            server_receiver_window: server_rwnd,
            outbound_streams: server_out.min(client_in),
            inbound_streams: server_in.min(client_out),
            client_address,
            server_address,
        })
    }
}

fn encode_cookie_address(address: IpAddr, out: &mut Vec<u8>) {
    match address {
        IpAddr::V4(address) => {
            out.push(4);
            out.extend_from_slice(&[0; 12]);
            out.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            out.push(6);
            out.extend_from_slice(&address.octets());
        }
    }
}

fn decode_cookie_address(bytes: &[u8]) -> Result<IpAddr, SctpCodecError> {
    if bytes.len() != 17 {
        return Err(SctpCodecError::InvalidStateCookie);
    }
    match bytes[0] {
        4 if bytes[1..13] == [0; 12] => {
            Ok(IpAddr::from(<[u8; 4]>::try_from(&bytes[13..17]).unwrap()))
        }
        6 => Ok(IpAddr::from(<[u8; 16]>::try_from(&bytes[1..17]).unwrap())),
        _ => Err(SctpCodecError::InvalidStateCookie),
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}





#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpPacket {
    pub source_port: u16,
    pub destination_port: u16,
    pub verification_tag: u32,
    pub chunks: Vec<SctpChunk>,
}

impl SctpPacket {
    /// Serialize a complete SCTP packet and calculate its mandatory CRC32c.
    pub fn encode(&self) -> Result<Vec<u8>, SctpCodecError> {
        validate_ports(self.source_port, self.destination_port)?;
        if self.chunks.is_empty() {
            return Err(SctpCodecError::EmptyChunkList);
        }
        if self.chunks.len() != 1 {
            for chunk in &self.chunks {
                if matches!(
                    chunk.chunk_type,
                    SCTP_CHUNK_INIT | SCTP_CHUNK_INIT_ACK | SCTP_CHUNK_SHUTDOWN_COMPLETE
                ) {
                    return Err(SctpCodecError::ForbiddenChunkBundling(chunk.chunk_type));
                }
            }
        }
        if self
            .chunks
            .iter()
            .any(|chunk| chunk.chunk_type == SCTP_CHUNK_INIT)
            && self.verification_tag != 0
        {
            return Err(SctpCodecError::InvalidVerificationTagForInit(
                self.verification_tag,
            ));
        }

        let mut packet = Vec::with_capacity(
            SCTP_COMMON_HEADER_LEN
                + self
                    .chunks
                    .iter()
                    .map(|chunk| (chunk.wire_len() + 3) & !3)
                    .sum::<usize>(),
        );
        packet.extend_from_slice(&self.source_port.to_be_bytes());
        packet.extend_from_slice(&self.destination_port.to_be_bytes());
        packet.extend_from_slice(&self.verification_tag.to_be_bytes());
        packet.extend_from_slice(&[0; SCTP_CHECKSUM_LEN]);

        for chunk in &self.chunks {
            let length = chunk.wire_len();
            if length > u16::MAX as usize {
                return Err(SctpCodecError::ChunkTooLarge(length));
            }
            packet.push(chunk.chunk_type);
            packet.push(chunk.flags);
            packet.extend_from_slice(&(length as u16).to_be_bytes());
            packet.extend_from_slice(&chunk.value);
            while packet.len() % 4 != 0 {
                packet.push(0);
            }
        }

        let checksum = sctp_crc32c(&packet);
        packet[SCTP_CHECKSUM_OFFSET..SCTP_CHECKSUM_OFFSET + SCTP_CHECKSUM_LEN]
            .copy_from_slice(&checksum.to_le_bytes());
        Ok(packet)
    }

    /// Parse and checksum-validate one complete SCTP packet.
    pub fn parse(packet: &[u8]) -> Result<Self, SctpCodecError> {
        if packet.len() < SCTP_COMMON_HEADER_LEN {
            return Err(SctpCodecError::TruncatedCommonHeader);
        }
        let source_port = u16::from_be_bytes([packet[0], packet[1]]);
        let destination_port = u16::from_be_bytes([packet[2], packet[3]]);
        validate_ports(source_port, destination_port)?;
        let verification_tag = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let received_checksum = u32::from_le_bytes([packet[8], packet[9], packet[10], packet[11]]);
        let expected_checksum = sctp_crc32c_with_zeroed_checksum(packet);
        if received_checksum != expected_checksum {
            return Err(SctpCodecError::InvalidChecksum {
                expected: expected_checksum,
                received: received_checksum,
            });
        }

        let mut chunks = Vec::new();
        let mut offset = SCTP_COMMON_HEADER_LEN;
        while offset < packet.len() {
            let available = packet.len() - offset;
            if available < SCTP_CHUNK_HEADER_LEN {
                return Err(SctpCodecError::TruncatedChunk {
                    declared: SCTP_CHUNK_HEADER_LEN,
                    available,
                });
            }
            let chunk_type = packet[offset];
            let flags = packet[offset + 1];
            let length = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
            if length < SCTP_CHUNK_HEADER_LEN {
                return Err(SctpCodecError::ChunkLengthTooSmall(length));
            }
            if length > available {
                return Err(SctpCodecError::TruncatedChunk {
                    declared: length,
                    available,
                });
            }
            let padded_length = (length + 3) & !3;
            if padded_length > available {
                return Err(SctpCodecError::MissingChunkPadding {
                    required: padded_length,
                    available,
                });
            }
            chunks.push(SctpChunk {
                chunk_type,
                flags,
                value: packet[offset + SCTP_CHUNK_HEADER_LEN..offset + length].to_vec(),
            });
            offset += padded_length;
        }
        if chunks.is_empty() {
            return Err(SctpCodecError::EmptyChunkList);
        }
        if chunks.len() != 1 {
            for chunk in &chunks {
                if matches!(
                    chunk.chunk_type,
                    SCTP_CHUNK_INIT | SCTP_CHUNK_INIT_ACK | SCTP_CHUNK_SHUTDOWN_COMPLETE
                ) {
                    return Err(SctpCodecError::ForbiddenChunkBundling(chunk.chunk_type));
                }
            }
        }
        if chunks
            .iter()
            .any(|chunk| chunk.chunk_type == SCTP_CHUNK_INIT)
            && verification_tag != 0
        {
            return Err(SctpCodecError::InvalidVerificationTagForInit(
                verification_tag,
            ));
        }
        Ok(Self {
            source_port,
            destination_port,
            verification_tag,
            chunks,
        })
    }
}

fn validate_ports(source: u16, destination: u16) -> Result<(), SctpCodecError> {
    if source == 0 {
        return Err(SctpCodecError::InvalidPort(source));
    }
    if destination == 0 {
        return Err(SctpCodecError::InvalidPort(destination));
    }
    Ok(())
}

fn sctp_crc32c(packet: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for (index, &byte) in packet.iter().enumerate() {
        let value =
            if (SCTP_CHECKSUM_OFFSET..SCTP_CHECKSUM_OFFSET + SCTP_CHECKSUM_LEN).contains(&index) {
                0
            } else {
                byte
            };
        crc ^= u32::from(value);
        for _ in 0..8 {
            let mask = 0_u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (SCTP_CRC32C_REFLECTED_POLYNOMIAL & mask);
        }
    }
    !crc
}

fn sctp_crc32c_with_zeroed_checksum(packet: &[u8]) -> u32 {
    sctp_crc32c(packet)
}

#[cfg(test)]
mod ngap_data_tests {
    use super::*;

    #[test]
    fn ngap_ue_associated_chunk_round_trips_with_ppid_60() {
        let chunk = SctpDataChunk::ngap_ue_associated(7, 1, 0, 2, &[0x00, 0x0f]).unwrap();
        assert_eq!(chunk.payload_protocol_id, 60);
        let wire = chunk.encode();
        assert_eq!(SctpDataChunk::parse(&wire).unwrap(), chunk);
        assert!(chunk.beginning && chunk.ending && !chunk.unordered);
    }

    #[test]
    fn ngap_ue_associated_rejects_stream_zero_and_out_of_range() {
        assert_eq!(
            SctpDataChunk::ngap_ue_associated(1, 0, 0, 2, &[1]),
            Err(SctpCodecError::InvalidNgapStream(0))
        );
        assert_eq!(
            SctpDataChunk::ngap_ue_associated(1, 2, 0, 2, &[1]),
            Err(SctpCodecError::InvalidNgapStream(2))
        );
        assert_eq!(
            SctpDataChunk::ngap_ue_associated(1, 1, 0, 2, &[]),
            Err(SctpCodecError::EmptyUserMessage)
        );
    }

    #[test]
    fn initial_ue_message_travels_in_one_sctp_packet() {
        use crate::ngap::{encode_initial_ue_message, NgapInitialUeMessage, RrcEstablishmentCause};
        let pdu = encode_initial_ue_message(&NgapInitialUeMessage {
            ran_ue_ngap_id: 1,
            nas_pdu: vec![0x7e, 0x00, 0x41],
            mcc: [0, 0, 1],
            mnc: vec![0, 1],
            nr_cell_identity: 1,
            tracking_area_code: 1,
            rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
        })
        .unwrap();
        let data = SctpDataChunk::ngap_ue_associated(100, 1, 0, 2, &pdu).unwrap();
        let packet = SctpPacket {
            source_port: 40000,
            destination_port: 38412,
            verification_tag: 0xabcd,
            chunks: vec![data.encode()],
        };
        let wire = packet.encode().unwrap();
        let parsed = SctpPacket::parse(&wire).unwrap();
        let back = SctpDataChunk::parse(&parsed.chunks[0]).unwrap();
        assert_eq!(back.user_data, pdu);
        assert_eq!(back.payload_protocol_id, SCTP_PPID_NGAP);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
