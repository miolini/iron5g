//! Initial unprotected SRB1 framing for a single complete RRC SDU.
//!
//! This implements only first transmissions with no active AS security, no
//! segmentation, and sequence number zero. It is not a stateful RLC AM entity.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Srb1CodecError {
    SequenceNumberOutOfRange(u16),
    EmptySdu,
    InvalidPdcpPdu,
    InvalidRlcPdu,
    InvalidMacPdu,
    TransportBlockTooSmall { required: usize, actual: usize },
    TransportBlockNotByteAligned(usize),
    InvalidPadding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedSrb1Pdu {
    pub rlc_sequence_number: u16,
    pub pdcp_sequence_number: u16,
    pub rrc_sdu: Vec<u8>,
}

/// Encode a 12-bit SRB PDCP Data PDU without active integrity protection.
/// The mandatory 32-bit MAC-I is present and zero-filled per TS 38.323.
pub fn encode_unprotected_srb1_pdcp_pdu(
    pdcp_sequence_number: u16,
    rrc_sdu: &[u8],
) -> Result<Vec<u8>, Srb1CodecError> {
    if pdcp_sequence_number > 0x0fff {
        return Err(Srb1CodecError::SequenceNumberOutOfRange(
            pdcp_sequence_number,
        ));
    }
    if rrc_sdu.is_empty() {
        return Err(Srb1CodecError::EmptySdu);
    }
    let mut pdu = Vec::with_capacity(6 + rrc_sdu.len());
    pdu.push(0x80 | ((pdcp_sequence_number >> 8) as u8 & 0x0f)); // D/C=1, R=0.
    pdu.push(pdcp_sequence_number as u8);
    pdu.extend_from_slice(rrc_sdu);
    pdu.extend_from_slice(&[0; 4]); // MAC-I when integrity is not configured.
    Ok(pdu)
}

fn decode_unprotected_srb1_pdcp_pdu(pdu: &[u8]) -> Result<(u16, Vec<u8>), Srb1CodecError> {
    if pdu.len() < 7 || pdu[0] & 0xf0 != 0x80 || pdu[2..pdu.len() - 4].is_empty() {
        return Err(Srb1CodecError::InvalidPdcpPdu);
    }
    if pdu[pdu.len() - 4..] != [0; 4] {
        return Err(Srb1CodecError::InvalidPdcpPdu);
    }
    let sequence_number = (u16::from(pdu[0] & 0x0f) << 8) | u16::from(pdu[1]);
    Ok((sequence_number, pdu[2..pdu.len() - 4].to_vec()))
}

/// Encode one complete, unsegmented 12-bit-SN RLC AM Data PDU (AMD).
pub fn encode_initial_srb1_rlc_am_pdu(
    rlc_sequence_number: u16,
    pdcp_pdu: &[u8],
) -> Result<Vec<u8>, Srb1CodecError> {
    if rlc_sequence_number > 0x0fff {
        return Err(Srb1CodecError::SequenceNumberOutOfRange(
            rlc_sequence_number,
        ));
    }
    if pdcp_pdu.is_empty() {
        return Err(Srb1CodecError::EmptySdu);
    }
    let mut pdu = Vec::with_capacity(2 + pdcp_pdu.len());
    // D/C=1, P=0, SI=00 (complete SDU), followed by the 12-bit SN.
    pdu.push(0x80 | ((rlc_sequence_number >> 8) as u8 & 0x0f));
    pdu.push(rlc_sequence_number as u8);
    pdu.extend_from_slice(pdcp_pdu);
    Ok(pdu)
}

/// Decode the single-complete-SDU, no-poll subset of an RLC AM Data PDU.
pub fn decode_initial_srb1_rlc_am_pdu(pdu: &[u8]) -> Result<DecodedSrb1Pdu, Srb1CodecError> {
    if pdu.len() < 9 || pdu[0] & 0xf0 != 0x80 {
        return Err(Srb1CodecError::InvalidRlcPdu);
    }
    let rlc_sequence_number = (u16::from(pdu[0] & 0x0f) << 8) | u16::from(pdu[1]);
    let (pdcp_sequence_number, rrc_sdu) = decode_unprotected_srb1_pdcp_pdu(&pdu[2..])?;
    Ok(DecodedSrb1Pdu {
        rlc_sequence_number,
        pdcp_sequence_number,
        rrc_sdu,
    })
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
