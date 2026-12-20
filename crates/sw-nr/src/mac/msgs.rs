//! Single-purpose MAC PDUs of the access procedure and the first SRB1 transport block:
//! Msg3 (CCCH), Msg4 (contention resolution identity CE + CCCH SDU), SRB1 subPDU.
//! The generic multi-subPDU codec is in `pdu.rs`; these keep the original bounded API.

#[allow(unused_imports)]
use crate::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Msg3CcchMacError {
    InvalidCcchSduLength(usize),
    TransportBlockNotByteAligned(usize),
    TransportBlockTooSmall {
        required_bytes: usize,
        actual_bytes: usize,
    },
    InvalidCcchSubheader(u8),
    InvalidPadding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ContentionResolutionMacError {
    UlCcchSduTooShort(usize),
    TransportBlockNotByteAligned(usize),
    TransportBlockTooSmall {
        required_bytes: usize,
        actual_bytes: usize,
    },
    InvalidSubheader(u8),
    InvalidPadding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Msg4MacError {
    TransportBlockNotByteAligned(usize),
    TransportBlockTooSmall {
        required_bytes: usize,
        actual_bytes: usize,
    },
    DownlinkCcchSduTooLong(usize),
    InvalidSubheader(u8),
    InvalidLength,
    InvalidPadding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Srb1MacError {
    TransportBlockNotByteAligned(usize),
    EmptyRlcPdu,
    RlcPduTooLong(usize),
    TransportBlockTooSmall { required: usize, actual: usize },
    InvalidSubheader(u8),
    InvalidLength,
    InvalidPadding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedMsg4MacPdu {
    pub contention_resolution_identity: [u8; 6],
    pub dl_ccch_sdu: Vec<u8>,
}

/// Wrap one SRB1 RLC PDU in an uplink DCCH MAC SDU subPDU (LCID 1).
/// This profile uses the 8-bit L field and optional padding subheader.
pub fn encode_srb1_mac_pdu(
    rlc_pdu: &[u8],
    transport_block_size_bits: usize,
) -> Result<Vec<u8>, Srb1MacError> {
    if transport_block_size_bits % 8 != 0 {
        return Err(Srb1MacError::TransportBlockNotByteAligned(
            transport_block_size_bits,
        ));
    }
    if rlc_pdu.is_empty() {
        return Err(Srb1MacError::EmptyRlcPdu);
    }
    if rlc_pdu.len() > u8::MAX as usize {
        return Err(Srb1MacError::RlcPduTooLong(rlc_pdu.len()));
    }
    let actual = transport_block_size_bits / 8;
    let required = 2 + rlc_pdu.len();
    if actual < required {
        return Err(Srb1MacError::TransportBlockTooSmall { required, actual });
    }
    let mut pdu = Vec::with_capacity(actual);
    pdu.push(0x01); // R=0, F=0 (8-bit L), LCID=1 (DCCH/SRB1).
    pdu.push(rlc_pdu.len() as u8);
    pdu.extend_from_slice(rlc_pdu);
    if pdu.len() < actual {
        pdu.push(0x3f); // Padding subheader; remaining TB bytes are padding.
    }
    pdu.resize(actual, 0);
    Ok(pdu)
}

/// Decode one uplink DCCH MAC subPDU emitted by `encode_srb1_mac_pdu`.
pub fn decode_srb1_mac_pdu(transport_block: &[u8]) -> Result<Vec<u8>, Srb1MacError> {
    if transport_block.len() < 3 {
        return Err(Srb1MacError::InvalidLength);
    }
    let header = transport_block[0];
    if header != 0x01 {
        return Err(Srb1MacError::InvalidSubheader(header));
    }
    let end = 2 + usize::from(transport_block[1]);
    if transport_block[1] == 0 || end > transport_block.len() {
        return Err(Srb1MacError::InvalidLength);
    }
    if end < transport_block.len()
        && (transport_block[end] != 0x3f
            || transport_block[end + 1..].iter().any(|&octet| octet != 0))
    {
        return Err(Srb1MacError::InvalidPadding);
    }
    Ok(transport_block[2..end].to_vec())
}

/// Encode the fixed-size UE Contention Resolution Identity MAC PDU for a
/// decoded Msg3 CCCH SDU. LCID 62 identifies the six-octet CE (TS 38.321
/// V19.4.0 §§6.1.3.3 and 6.2.1-1).
pub fn encode_ue_contention_resolution_identity_mac_pdu(
    ul_ccch_sdu: &[u8],
) -> Result<[u8; 7], ContentionResolutionMacError> {
    if ul_ccch_sdu.len() < 6 {
        return Err(ContentionResolutionMacError::UlCcchSduTooShort(
            ul_ccch_sdu.len(),
        ));
    }
    let mut pdu = [0; 7];
    pdu[0] = 62; // R=0 | LCID=62; fixed-size CE has no L field.
    pdu[1..].copy_from_slice(&ul_ccch_sdu[..6]);
    Ok(pdu)
}

/// Fit a contention-resolution CE in a byte-aligned DL-SCH TB. If space
/// remains, LCID 63 starts the padding subPDU and the remaining octets are
/// padding.
pub fn encode_ue_contention_resolution_identity_transport_block(
    ul_ccch_sdu: &[u8],
    transport_block_size_bits: usize,
) -> Result<Vec<u8>, ContentionResolutionMacError> {
    if transport_block_size_bits % 8 != 0 {
        return Err(ContentionResolutionMacError::TransportBlockNotByteAligned(
            transport_block_size_bits,
        ));
    }
    let mut pdu = encode_ue_contention_resolution_identity_mac_pdu(ul_ccch_sdu)?.to_vec();
    let actual_bytes = transport_block_size_bits / 8;
    if actual_bytes < pdu.len() {
        return Err(ContentionResolutionMacError::TransportBlockTooSmall {
            required_bytes: pdu.len(),
            actual_bytes,
        });
    }
    if actual_bytes > pdu.len() {
        pdu.push(63); // Padding subheader; remaining bytes are padding.
    }
    pdu.resize(actual_bytes, 0);
    Ok(pdu)
}

/// Parse one UE Contention Resolution Identity CE and optional terminal
/// padding from a decoded DL-SCH transport block.
pub fn decode_ue_contention_resolution_identity_transport_block(
    transport_block: &[u8],
) -> Result<[u8; 6], ContentionResolutionMacError> {
    if transport_block.len() < 7 {
        return Err(ContentionResolutionMacError::TransportBlockTooSmall {
            required_bytes: 7,
            actual_bytes: transport_block.len(),
        });
    }
    if transport_block[0] != 62 {
        return Err(ContentionResolutionMacError::InvalidSubheader(
            transport_block[0],
        ));
    }
    if transport_block.len() > 7
        && (transport_block[7] != 63 || transport_block[8..].iter().any(|&octet| octet != 0))
    {
        return Err(ContentionResolutionMacError::InvalidPadding);
    }
    let mut identity = [0; 6];
    identity.copy_from_slice(&transport_block[1..7]);
    Ok(identity)
}

/// Encode a Release 19 DL-SCH Msg4 MAC PDU containing the fixed-size UE
/// Contention Resolution Identity CE followed by one DL-CCCH SDU. DL MAC CEs
/// precede SDUs; the CCCH SDU has LCID 0 and an 8-bit length field.
pub fn encode_msg4_mac_pdu(
    contention_resolution_identity: [u8; 6],
    dl_ccch_sdu: &[u8],
    transport_block_size_bits: usize,
) -> Result<Vec<u8>, Msg4MacError> {
    if transport_block_size_bits % 8 != 0 {
        return Err(Msg4MacError::TransportBlockNotByteAligned(
            transport_block_size_bits,
        ));
    }
    if dl_ccch_sdu.is_empty() || dl_ccch_sdu.len() > u8::MAX as usize {
        return Err(Msg4MacError::DownlinkCcchSduTooLong(dl_ccch_sdu.len()));
    }
    let actual_bytes = transport_block_size_bits / 8;
    let required_bytes = 9 + dl_ccch_sdu.len();
    if actual_bytes < required_bytes {
        return Err(Msg4MacError::TransportBlockTooSmall {
            required_bytes,
            actual_bytes,
        });
    }
    let mut pdu = Vec::with_capacity(actual_bytes);
    pdu.push(62); // R/LCID: fixed-size UE Contention Resolution Identity CE.
    pdu.extend_from_slice(&contention_resolution_identity);
    pdu.push(0); // R/F/LCID: variable-length DL-CCCH MAC SDU (LCID 0).
    pdu.push(dl_ccch_sdu.len() as u8); // F=0: 8-bit length.
    pdu.extend_from_slice(dl_ccch_sdu);
    if pdu.len() < actual_bytes {
        pdu.push(63); // R/LCID padding subheader; remaining octets are padding.
    }
    pdu.resize(actual_bytes, 0);
    Ok(pdu)
}

/// Decode the bounded Msg4 MAC PDU emitted by `encode_msg4_mac_pdu`.
pub fn decode_msg4_mac_pdu(transport_block: &[u8]) -> Result<DecodedMsg4MacPdu, Msg4MacError> {
    if transport_block.len() < 9 {
        return Err(Msg4MacError::InvalidLength);
    }
    if transport_block[0] != 62 {
        return Err(Msg4MacError::InvalidSubheader(transport_block[0]));
    }
    let mut contention_resolution_identity = [0; 6];
    contention_resolution_identity.copy_from_slice(&transport_block[1..7]);
    let sdu_header = transport_block[7];
    if sdu_header & 0x3f != 0 || sdu_header & 0xc0 != 0 {
        return Err(Msg4MacError::InvalidSubheader(sdu_header));
    }
    let sdu_length = usize::from(transport_block[8]);
    if sdu_length == 0 || 9 + sdu_length > transport_block.len() {
        return Err(Msg4MacError::InvalidLength);
    }
    let sdu_end = 9 + sdu_length;
    let dl_ccch_sdu = transport_block[9..sdu_end].to_vec();
    if sdu_end < transport_block.len()
        && (transport_block[sdu_end] != 63
            || transport_block[sdu_end + 1..]
                .iter()
                .any(|&octet| octet != 0))
    {
        return Err(Msg4MacError::InvalidPadding);
    }
    Ok(DecodedMsg4MacPdu {
        contention_resolution_identity,
        dl_ccch_sdu,
    })
}

/// Compose the ordinary-UE, 48-bit UL-CCCH SDU into one Msg3 MAC PDU using
/// UL-SCH LCID 52 (CCCH, 48 bits). The fixed-size CCCH subheader is one octet
/// with R=0 and no L field; remaining transport-block octets are implicit
/// zero padding.
pub fn encode_msg3_ccch_mac_pdu(
    ccch_sdu: &[u8],
    transport_block_size_bits: usize,
) -> Result<Vec<u8>, Msg3CcchMacError> {
    if ccch_sdu.len() != 6 {
        return Err(Msg3CcchMacError::InvalidCcchSduLength(ccch_sdu.len()));
    }
    if transport_block_size_bits % 8 != 0 {
        return Err(Msg3CcchMacError::TransportBlockNotByteAligned(
            transport_block_size_bits,
        ));
    }
    let actual_bytes = transport_block_size_bits / 8;
    if actual_bytes < 7 {
        return Err(Msg3CcchMacError::TransportBlockTooSmall {
            required_bytes: 7,
            actual_bytes,
        });
    }
    let mut transport_block = Vec::with_capacity(actual_bytes);
    transport_block.push(52); // R=0 | LCID=52 (48-bit UL-CCCH)
    transport_block.extend_from_slice(ccch_sdu);
    if transport_block.len() < actual_bytes {
        transport_block.push(63); // padding subPDU (TS 38.321 6.1.2); remaining octets are padding
    }
    transport_block.resize(actual_bytes, 0);
    Ok(transport_block)
}

/// Parse the bounded ordinary-UE Msg3 CCCH PDU encoded above. The PUSCH TB
/// size is known from its grant; this parser accepts only implicit zero padding.
pub fn decode_msg3_ccch_mac_pdu(transport_block: &[u8]) -> Result<[u8; 6], Msg3CcchMacError> {
    let Some(&subheader) = transport_block.first() else {
        return Err(Msg3CcchMacError::InvalidCcchSduLength(0));
    };
    if subheader != 52 {
        return Err(Msg3CcchMacError::InvalidCcchSubheader(subheader));
    }
    if transport_block.len() < 7 {
        return Err(Msg3CcchMacError::InvalidCcchSduLength(
            transport_block.len().saturating_sub(1),
        ));
    }
    // Padding is an LCID 63 subPDU followed by zeros. All-zero tails are still accepted for
    // interop with pre-WP-11 senders (bare zero padding, never produced by this encoder).
    let tail = &transport_block[7..];
    let legacy_zero_tail = tail.iter().all(|&octet| octet == 0);
    let lcid63_tail = tail.first() == Some(&63) && tail[1..].iter().all(|&octet| octet == 0);
    if !tail.is_empty() && !legacy_zero_tail && !lcid63_tail {
        return Err(Msg3CcchMacError::InvalidPadding);
    }
    let mut ccch_sdu = [0; 6];
    ccch_sdu.copy_from_slice(&transport_block[1..7]);
    Ok(ccch_sdu)
}
