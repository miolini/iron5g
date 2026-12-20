//! Bounded aligned-PER NGAP Initial UE Message codec.
//!
//! This module encodes the mandatory Release 19 InitialUEMessage IEs for the
//! simulator's NR cell: RAN UE NGAP ID, NAS-PDU, NR user location, and RRC
//! establishment cause. It is a message codec, not an NGAP association or a
//! complete NGAP ASN.1 implementation.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum NgapCodecError {
    EmptyNasPdu,
    InvalidMccDigit(u8),
    InvalidMncLength(usize),
    InvalidMncDigit(u8),
    InvalidCellIdentity(u64),
    InvalidTrackingAreaCode(u32),
    LengthTooLarge(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NgapInitialUeMessage {
    pub ran_ue_ngap_id: u32,
    pub nas_pdu: Vec<u8>,
    pub mcc: [u8; 3],
    pub mnc: Vec<u8>,
    pub nr_cell_identity: u64,
    pub tracking_area_code: u32,
    pub rrc_establishment_cause: RrcEstablishmentCause,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RrcEstablishmentCause {
    Emergency = 0,
    HighPriorityAccess = 1,
    MtAccess = 2,
    MoSignalling = 3,
    MoData = 4,
    MoVoiceCall = 5,
    MoVideoCall = 6,
    MoSms = 7,
    MpsPriorityAccess = 8,
    McsPriorityAccess = 9,
}

#[derive(Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub(crate) struct AperWriter {
    bytes: Vec<u8>,
    bit_len: usize,
}

impl AperWriter {
    pub(crate) fn bit(&mut self, value: bool) {
        let byte = self.bit_len / 8;
        if byte == self.bytes.len() {
            self.bytes.push(0);
        }
        if value {
            self.bytes[byte] |= 1 << (7 - self.bit_len % 8);
        }
        self.bit_len += 1;
    }

    pub(crate) fn bits(&mut self, value: u64, count: usize) {
        for shift in (0..count).rev() {
            self.bit((value >> shift) & 1 != 0);
        }
    }

    pub(crate) fn align(&mut self) {
        while self.bit_len % 8 != 0 {
            self.bit(false);
        }
    }

    pub(crate) fn constrained(&mut self, value: u64, upper: u64) {
        if upper == u64::MAX {
            self.align();
            self.bits(value, 64);
            return;
        }
        let range = upper + 1;
        let width = (64 - (range - 1).leading_zeros()) as usize;
        if range > 65_536 {
            let max_octets = width.div_ceil(8);
            let value_octets = ((64 - value.leading_zeros()) as usize).div_ceil(8).max(1);
            let length_width = (usize::BITS - (max_octets - 1).leading_zeros()) as usize;
            self.bits((value_octets - 1) as u64, length_width);
            self.align();
            self.bits(value, value_octets * 8);
            return;
        }
        if range > 255 {
            self.align();
            let octets = width.div_ceil(8);
            self.bits(value, octets * 8);
        } else {
            self.bits(value, width);
        }
    }

    pub(crate) fn length(&mut self, length: usize) -> Result<(), NgapCodecError> {
        self.align();
        if length < 128 {
            self.bytes.push(length as u8);
        } else if length < 16_384 {
            self.bytes.push(0x80 | ((length >> 8) as u8));
            self.bytes.push(length as u8);
        } else {
            return Err(NgapCodecError::LengthTooLarge(length));
        }
        self.bit_len = self.bytes.len() * 8;
        Ok(())
    }

    pub(crate) fn octets(&mut self, value: &[u8]) {
        self.align();
        self.bytes.extend_from_slice(value);
        self.bit_len = self.bytes.len() * 8;
    }

    pub(crate) fn open_type(&mut self, value: &[u8]) -> Result<(), NgapCodecError> {
        self.length(value.len())?;
        self.octets(value);
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        self.align();
        self.bytes
    }
}

pub fn encode_plmn(mcc: [u8; 3], mnc: &[u8]) -> Result<[u8; 3], NgapCodecError> {
    for digit in mcc {
        if digit > 9 {
            return Err(NgapCodecError::InvalidMccDigit(digit));
        }
    }
    if !(2..=3).contains(&mnc.len()) {
        return Err(NgapCodecError::InvalidMncLength(mnc.len()));
    }
    for &digit in mnc {
        if digit > 9 {
            return Err(NgapCodecError::InvalidMncDigit(digit));
        }
    }
    let mnc3 = mnc.get(2).copied().unwrap_or(0x0f);
    Ok([
        (mcc[1] << 4) | mcc[0],
        (mnc3 << 4) | mcc[2],
        (mnc[1] << 4) | mnc[0],
    ])
}

pub(crate) fn encode_nr_location(message: &NgapInitialUeMessage) -> Result<Vec<u8>, NgapCodecError> {
    if message.nr_cell_identity >= (1_u64 << 36) {
        return Err(NgapCodecError::InvalidCellIdentity(
            message.nr_cell_identity,
        ));
    }
    if message.tracking_area_code >= (1_u32 << 24) {
        return Err(NgapCodecError::InvalidTrackingAreaCode(
            message.tracking_area_code,
        ));
    }
    let plmn = encode_plmn(message.mcc, &message.mnc)?;
    let mut w = AperWriter::default();

    // UserLocationInformation has four root alternatives, with NR at index 1.
    w.bits(1, 2);
    w.bit(false);
    w.bits(0, 2);

    // NR-CGI: no extension additions or optional IE-Extensions.
    w.bit(false);
    w.bit(false);
    w.octets(&plmn);
    w.bits(message.nr_cell_identity, 36);

    // TAI: no extension fields; PLMNIdentity followed by 24-bit TAC.
    w.bit(false);
    w.bit(false);
    w.octets(&plmn);
    w.bits(u64::from(message.tracking_area_code), 24);
    Ok(w.finish())
}

/// UserLocationInformation choice userLocationInformationN3IWF (TS 38.413 V19.4.0 9.3.1.16): the UE's outer IP address
/// (4 or 16 octets) and UDP source port as seen by the N3IWF (TS 23.502 4.12.2.2 step 7a).
pub fn encode_n3iwf_location(ip: &[u8], port: u16) -> Vec<u8> {
    use crate::ngap::aper::V;
    let v = V::choice("userLocationInformationN3IWF", V::seq(vec![
        ("iPAddress", V::Bits(ip.to_vec(), ip.len() as u32 * 8)),
        ("portNumber", V::Octets(port.to_be_bytes().to_vec())),
    ]));
    crate::ngap::aper::encode_standalone(&crate::ngap::schema::USER_LOCATION, &v).expect("N3IWF ULI")
}

/// The N3IWF location of an encoded UserLocationInformation: `(ip, port)`, `None` for any other access (NR, E-UTRA).
pub fn decode_n3iwf_location(uli: &[u8]) -> Option<(Vec<u8>, u16)> {
    let v = crate::ngap::aper::decode_standalone(&crate::ngap::schema::USER_LOCATION, uli).ok()?;
    let crate::ngap::aper::V::Choice("userLocationInformationN3IWF", s) = v else { return None };
    let ip = s.get("iPAddress")?.bytes()?.to_vec();
    let p = s.get("portNumber")?.bytes()?;
    Some((ip, u16::from_be_bytes([p[0], p[1]])))
}

/// [`encode_initial_ue_message`] with a pre-encoded UserLocationInformation (e.g. [`encode_n3iwf_location`]); the location
/// fields of `message` are unused.
pub fn encode_initial_ue_message_uli(message: &NgapInitialUeMessage, uli: Vec<u8>) -> Result<Vec<u8>, NgapCodecError> {
    let body = encode_initial_ue_body_uli(message, uli)?;
    let mut pdu = AperWriter::default();
    pdu.bit(false);
    pdu.bits(0, 2);
    pdu.constrained(15, 255);
    pdu.bits(1, 2);
    pdu.open_type(&body)?;
    Ok(pdu.finish())
}

fn encode_initial_ue_body(message: &NgapInitialUeMessage) -> Result<Vec<u8>, NgapCodecError> {
    let user_location = encode_nr_location(message)?;
    encode_initial_ue_body_uli(message, user_location)
}

fn encode_initial_ue_body_uli(message: &NgapInitialUeMessage, user_location: Vec<u8>) -> Result<Vec<u8>, NgapCodecError> {
    if message.nas_pdu.is_empty() {
        return Err(NgapCodecError::EmptyNasPdu);
    }
    let mut body = AperWriter::default();
    // Extensible InitialUEMessage sequence, no extension additions.
    body.bit(false);
    body.align();
    body.constrained(4, 65_535); // Four mandatory ProtocolIE-Field entries.
    body.align();

    // ProtocolIE-Field { id, criticality, value }. Open types carry the
    // independently encoded value and are octet-aligned by APER.
    let mut nas_value = AperWriter::default();
    nas_value.length(message.nas_pdu.len())?;
    nas_value.octets(&message.nas_pdu);
    let ies: [(u16, u8, Vec<u8>); 4] = [
        (85, 0, encode_ran_ue_id(message.ran_ue_ngap_id)),
        (38, 0, nas_value.finish()),
        (121, 0, user_location),
        (90, 1, encode_rrc_cause(message.rrc_establishment_cause)),
    ];
    for (id, criticality, value) in ies {
        body.constrained(u64::from(id), 65_535);
        body.bits(u64::from(criticality), 2);
        body.open_type(&value)?;
    }
    Ok(body.finish())
}

fn encode_ran_ue_id(value: u32) -> Vec<u8> {
    let mut writer = AperWriter::default();
    writer.constrained(u64::from(value), u64::from(u32::MAX));
    writer.finish()
}

fn encode_rrc_cause(cause: RrcEstablishmentCause) -> Vec<u8> {
    let mut w = AperWriter::default();
    w.bit(false); // no extension enumeration
    w.bits(u64::from(cause as u8), 4); // 10 root values
    w.finish()
}

/// Encode a Release 19 NGAP InitialUEMessage with its four mandatory IEs.
/// The message is suitable as one NGAP user message; SCTP association
/// establishment and NG Setup are intentionally a separate layer.
pub fn encode_initial_ue_message(
    message: &NgapInitialUeMessage,
) -> Result<Vec<u8>, NgapCodecError> {
    let body = encode_initial_ue_body(message)?;
    let mut pdu = AperWriter::default();
    // NGAP-PDU.initiatingMessage; procedureCode 15; criticality ignore (1).
    pdu.bit(false);
    pdu.bits(0, 2);
    pdu.constrained(15, 255);
    pdu.bits(1, 2);
    pdu.open_type(&body)?;
    Ok(pdu.finish())
}

// WP-06: table-driven APER engine, message tables, procedures (see ngap/).
pub mod aper;
pub mod ids;
pub mod pdu;
pub mod schema;
pub mod msg;
#[cfg(test)]
pub(crate) mod oracle;
#[cfg(test)]
mod tests_wp06;
pub mod proc;
pub mod ep_ext;

pub mod ntn;
#[cfg(test)]
mod tests_ntn;

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
