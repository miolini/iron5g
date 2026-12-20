//! Random Access Response MAC PDU (TS 38.321 V19.4.0 sections 5.1.4, 6.1.5, 6.2.2-6.2.3).

#[allow(unused_imports)]
use crate::prelude::*;

/// One contention-based NR Random Access Response payload for a single RAPID.
/// The TA command and UL grant are explicit scheduler outputs, not guessed by
/// this MAC serializer. Format follows 3GPP TS 38.321 V19.4.0 §§6.2.2–6.2.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RandomAccessResponse {
    pub rapid: u8,
    pub timing_advance_command: u16,
    pub uplink_grant: u32,
    pub temporary_c_rnti: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RandomAccessResponseError {
    RapidOutOfRange(u8),
    TimingAdvanceOutOfRange(u16),
    UplinkGrantOutOfRange(u32),
    InvalidMacPduLength(usize),
    InvalidSubheader(u8),
    ReservedBitsSet,
    InvalidTransportBlockPadding,
    TransportBlockNotByteAligned(usize),
    TransportBlockTooSmall {
        required_bytes: usize,
        actual_bytes: usize,
    },
}

/// Compute the RA-RNTI for one PRACH occasion using TS 38.321 V19.4.0 §5.1.4.
/// `t_id` is the first slot index in the frame at the PRACH SCS.
pub fn compute_ra_rnti(s_id: u8, t_id: u8, f_id: u8, ul_carrier_id: u8) -> Option<u16> {
    if s_id >= 14 || t_id >= 80 || f_id >= 8 || ul_carrier_id >= 2 {
        return None;
    }
    Some(
        1 + u16::from(s_id)
            + 14 * u16::from(t_id)
            + 14 * 80 * u16::from(f_id)
            + 14 * 80 * 8 * u16::from(ul_carrier_id),
    )
}

/// Serialize one octet-aligned MAC RAR subPDU (one RAPID subheader plus the
/// fixed 7-octet RAR payload). The payload's leading reserved bit is zero;
/// this codec covers the single-TAG format and one subPDU (E=0).
pub fn encode_random_access_response_mac_pdu(
    rar: RandomAccessResponse,
) -> Result<[u8; 8], RandomAccessResponseError> {
    if rar.rapid >= 64 {
        return Err(RandomAccessResponseError::RapidOutOfRange(rar.rapid));
    }
    if rar.timing_advance_command >= 4096 {
        return Err(RandomAccessResponseError::TimingAdvanceOutOfRange(
            rar.timing_advance_command,
        ));
    }
    if rar.uplink_grant >= (1 << 27) {
        return Err(RandomAccessResponseError::UplinkGrantOutOfRange(
            rar.uplink_grant,
        ));
    }
    let ta = rar.timing_advance_command;
    let grant = rar.uplink_grant;
    Ok([
        0x40 | rar.rapid,
        (ta >> 5) as u8,
        ((ta as u8 & 0x1f) << 3) | ((grant >> 24) as u8 & 0x07),
        (grant >> 16) as u8,
        (grant >> 8) as u8,
        grant as u8,
        (rar.temporary_c_rnti >> 8) as u8,
        rar.temporary_c_rnti as u8,
    ])
}

/// Fit a one-RAPID RAR MAC PDU into the DCI-derived byte-aligned transport
/// block. TS 38.321 makes trailing RAR-PDU padding implicit from the TB size;
/// this serializer materializes that padding as zero octets.
pub fn encode_random_access_response_transport_block(
    rar: RandomAccessResponse,
    transport_block_size_bits: usize,
) -> Result<Vec<u8>, RandomAccessResponseError> {
    if transport_block_size_bits % 8 != 0 {
        return Err(RandomAccessResponseError::TransportBlockNotByteAligned(
            transport_block_size_bits,
        ));
    }
    let mut transport_block = encode_random_access_response_mac_pdu(rar)?.to_vec();
    let actual_bytes = transport_block_size_bits / 8;
    if actual_bytes < transport_block.len() {
        return Err(RandomAccessResponseError::TransportBlockTooSmall {
            required_bytes: transport_block.len(),
            actual_bytes,
        });
    }
    transport_block.resize(actual_bytes, 0);
    Ok(transport_block)
}

/// Parse the bounded one-RAPID, single-TAG MAC RAR subPDU emitted above.
/// Multiple RARs, BI subheaders, two-TAG payloads and trailing padding are
/// deliberately outside this API.
pub fn decode_random_access_response_mac_pdu(
    bytes: &[u8],
) -> Result<RandomAccessResponse, RandomAccessResponseError> {
    if bytes.len() != 8 {
        return Err(RandomAccessResponseError::InvalidMacPduLength(bytes.len()));
    }
    let subheader = bytes[0];
    if subheader & 0xc0 != 0x40 {
        return Err(RandomAccessResponseError::InvalidSubheader(subheader));
    }
    if bytes[1] & 0x80 != 0 {
        return Err(RandomAccessResponseError::ReservedBitsSet);
    }
    let timing_advance_command = (u16::from(bytes[1]) << 5) | u16::from(bytes[2] >> 3);
    let uplink_grant = (u32::from(bytes[2] & 0x07) << 24)
        | (u32::from(bytes[3]) << 16)
        | (u32::from(bytes[4]) << 8)
        | u32::from(bytes[5]);
    Ok(RandomAccessResponse {
        rapid: subheader & 0x3f,
        timing_advance_command,
        uplink_grant,
        temporary_c_rnti: u16::from_be_bytes([bytes[6], bytes[7]]),
    })
}

/// Parse the one-RAPID RAR subPDU from a decoded transport block, consuming
/// implicit trailing zero padding emitted by
/// `encode_random_access_response_transport_block`.
pub fn decode_random_access_response_transport_block(
    transport_block: &[u8],
) -> Result<RandomAccessResponse, RandomAccessResponseError> {
    if transport_block.len() < 8 {
        return Err(RandomAccessResponseError::InvalidMacPduLength(
            transport_block.len(),
        ));
    }
    if transport_block[8..].iter().any(|&octet| octet != 0) {
        return Err(RandomAccessResponseError::InvalidTransportBlockPadding);
    }
    decode_random_access_response_mac_pdu(&transport_block[..8])
}
