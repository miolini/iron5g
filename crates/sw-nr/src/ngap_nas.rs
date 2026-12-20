//! NGAP UE-associated NAS carriage (TS 38.413 §8.6): InitialUEMessage
//! decode (AMF side), DownlinkNASTransport (procedure 4) and
//! UplinkNASTransport (procedure 46) encode/decode, in aligned PER.
//!
//! DownlinkNASTransport: AMF-UE-NGAP-ID, RAN-UE-NGAP-ID, NAS-PDU.
//! UplinkNASTransport: AMF-UE-NGAP-ID, RAN-UE-NGAP-ID, NAS-PDU, and NR
//! UserLocationInformation. Optional IEs are not emitted; decoders reject
//! unknown IEs with criticality reject.

use crate::ngap::{encode_nr_location, AperWriter, NgapInitialUeMessage, RrcEstablishmentCause};
use crate::ngap_setup::{AperReader, NgSetupError};

pub const PROC_DOWNLINK_NAS_TRANSPORT: u64 = 4;
pub const PROC_INITIAL_UE_MESSAGE: u64 = 15;
pub const PROC_UPLINK_NAS_TRANSPORT: u64 = 46;
const ID_AMF_UE: u16 = 10;
const ID_NAS_PDU: u16 = 38;
const ID_RAN_UE: u16 = 85;
const ID_RRC_CAUSE: u16 = 90;
const ID_ULI: u16 = 121;
const MAX_AMF_UE_NGAP_ID: u64 = (1 << 40) - 1;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum NgapUeMessage {
    InitialUe { ran_ue_ngap_id: u32, nas_pdu: Vec<u8> },
    DownlinkNas { amf_ue_ngap_id: u64, ran_ue_ngap_id: u32, nas_pdu: Vec<u8> },
    UplinkNas { amf_ue_ngap_id: u64, ran_ue_ngap_id: u32, nas_pdu: Vec<u8> },
}

fn ie_int(value: u64, upper: u64) -> Vec<u8> {
    let mut w = AperWriter::default();
    w.constrained(value, upper);
    w.finish()
}

fn ie_nas(nas: &[u8]) -> Result<Vec<u8>, NgSetupError> {
    let mut w = AperWriter::default();
    w.length(nas.len())?;
    w.octets(nas);
    Ok(w.finish())
}

fn build(proc_code: u64, crit: u64, ies: &[(u16, u8, Vec<u8>)]) -> Result<Vec<u8>, NgSetupError> {
    let mut body = AperWriter::default();
    body.bit(false);
    body.align();
    body.constrained(ies.len() as u64, 65_535);
    for (id, c, v) in ies {
        body.constrained(u64::from(*id), 65_535);
        body.bits(u64::from(*c), 2);
        body.open_type(v)?;
    }
    let body = body.finish();
    let mut pdu = AperWriter::default();
    pdu.bit(false);
    pdu.bits(0, 2); // initiatingMessage
    pdu.constrained(proc_code, 255);
    pdu.bits(crit, 2);
    pdu.open_type(&body)?;
    Ok(pdu.finish())
}

pub fn encode_downlink_nas_transport(amf_ue: u64, ran_ue: u32, nas: &[u8]) -> Result<Vec<u8>, NgSetupError> {
    if amf_ue > MAX_AMF_UE_NGAP_ID {
        return Err(NgSetupError::InvalidValue);
    }
    build(
        PROC_DOWNLINK_NAS_TRANSPORT,
        1,
        &[
            (ID_AMF_UE, 0, ie_int(amf_ue, MAX_AMF_UE_NGAP_ID)),
            (ID_RAN_UE, 0, ie_int(u64::from(ran_ue), u64::from(u32::MAX))),
            (ID_NAS_PDU, 0, ie_nas(nas)?),
        ],
    )
}

/// `location` supplies PLMN/NR-CGI/TAI; its NAS PDU and cause are unused.
pub fn encode_uplink_nas_transport(
    amf_ue: u64,
    ran_ue: u32,
    nas: &[u8],
    location: &NgapInitialUeMessage,
) -> Result<Vec<u8>, NgSetupError> {
    encode_uplink_nas_transport_uli(amf_ue, ran_ue, nas, encode_nr_location(location)?)
}

/// [`encode_uplink_nas_transport`] with a pre-encoded UserLocationInformation (an N3IWF: `ngap::encode_n3iwf_location`).
pub fn encode_uplink_nas_transport_uli(amf_ue: u64, ran_ue: u32, nas: &[u8], uli: Vec<u8>) -> Result<Vec<u8>, NgSetupError> {
    if amf_ue > MAX_AMF_UE_NGAP_ID {
        return Err(NgSetupError::InvalidValue);
    }
    build(
        PROC_UPLINK_NAS_TRANSPORT,
        1,
        &[
            (ID_AMF_UE, 0, ie_int(amf_ue, MAX_AMF_UE_NGAP_ID)),
            (ID_RAN_UE, 0, ie_int(u64::from(ran_ue), u64::from(u32::MAX))),
            (ID_NAS_PDU, 0, ie_nas(nas)?),
            (ID_ULI, 1, uli),
        ],
    )
}

fn read_large_int(b: &[u8], upper: u64) -> Result<u64, NgSetupError> {
    let mut r = AperReader::new(b);
    let width = 64 - upper.leading_zeros() as usize;
    let max_octets = width.div_ceil(8);
    let len_bits = (usize::BITS - (max_octets - 1).leading_zeros()) as usize;
    let n = r.bits(len_bits)? as usize + 1;
    let v = r.octets(n)?;
    Ok(v.iter().fold(0u64, |a, &x| (a << 8) | u64::from(x)))
}

fn read_nas(b: &[u8]) -> Result<Vec<u8>, NgSetupError> {
    let mut r = AperReader::new(b);
    let n = r.length()?;
    Ok(r.octets(n)?.to_vec())
}

/// Decode an InitialUEMessage, DownlinkNASTransport, or UplinkNASTransport.
pub fn decode_ngap_ue_message(pdu: &[u8]) -> Result<NgapUeMessage, NgSetupError> {
    let mut r = AperReader::new(pdu);
    r.no_ext()?;
    if r.bits(2)? != 0 {
        return Err(NgSetupError::UnexpectedPdu);
    }
    let proc_code = r.constrained(255)?;
    r.bits(2)?;
    let body = r.open_type()?;
    let mut b = AperReader::new(body);
    b.no_ext()?;
    b.align();
    let n = b.constrained(65_535)? as usize;
    let (mut amf, mut ran, mut nas) = (None, None, None);
    for _ in 0..n {
        let id = b.constrained(65_535)? as u16;
        let crit = b.bits(2)?;
        let v = b.open_type()?;
        match id {
            ID_AMF_UE => amf = Some(read_large_int(v, MAX_AMF_UE_NGAP_ID)?),
            ID_RAN_UE => ran = Some(read_large_int(v, u64::from(u32::MAX))? as u32),
            ID_NAS_PDU => nas = Some(read_nas(v)?),
            ID_ULI | ID_RRC_CAUSE => {}
            other if crit == 0 => return Err(NgSetupError::UnsupportedCriticalIe(other)),
            _ => {}
        }
    }
    let ran_ue_ngap_id = ran.ok_or(NgSetupError::MissingIe(ID_RAN_UE))?;
    let nas_pdu = nas.ok_or(NgSetupError::MissingIe(ID_NAS_PDU))?;
    Ok(match proc_code {
        PROC_INITIAL_UE_MESSAGE => NgapUeMessage::InitialUe { ran_ue_ngap_id, nas_pdu },
        PROC_DOWNLINK_NAS_TRANSPORT => NgapUeMessage::DownlinkNas {
            amf_ue_ngap_id: amf.ok_or(NgSetupError::MissingIe(ID_AMF_UE))?,
            ran_ue_ngap_id,
            nas_pdu,
        },
        PROC_UPLINK_NAS_TRANSPORT => NgapUeMessage::UplinkNas {
            amf_ue_ngap_id: amf.ok_or(NgSetupError::MissingIe(ID_AMF_UE))?,
            ran_ue_ngap_id,
            nas_pdu,
        },
        _ => return Err(NgSetupError::UnexpectedPdu),
    })
}

/// Location used by the simulator cell for UplinkNASTransport.
pub fn cell_location(mcc: [u8; 3], mnc: Vec<u8>, nci: u64, tac: u32) -> NgapInitialUeMessage {
    NgapInitialUeMessage {
        ran_ue_ngap_id: 0,
        nas_pdu: vec![0],
        mcc,
        mnc,
        nr_cell_identity: nci,
        tracking_area_code: tac,
        rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ngap::encode_initial_ue_message;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// N3IWF access (docs/n3iwf.md P3): Initial UE Message and Uplink NAS Transport with UserLocationInformationN3IWF (the
    /// UE's outer IPv6 address and NAT-T port). Oracles: our decoders, the generic NGAP engine, Wireshark's NGAP dissector.
    #[test]
    fn n3iwf_user_location_round_trips_and_dissects() {
        use crate::ngap::{decode_n3iwf_location, encode_initial_ue_message_uli, encode_n3iwf_location};
        let ip: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
        let uli = encode_n3iwf_location(&ip, 4500);
        assert_eq!(decode_n3iwf_location(&uli), Some((ip.to_vec(), 4500)));
        assert_eq!(decode_n3iwf_location(&encode_nr_location(&cell_location([0, 0, 1], vec![0, 1], 1, 1)).unwrap()), None);
        let mut init = cell_location([0, 0, 1], vec![0, 1], 0, 0);
        init.ran_ue_ngap_id = 9;
        let id = crate::nas::InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0; 4], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
        init.nas_pdu = crate::nas::encode_initial_registration_request(&id, 7, true).unwrap();
        let p = encode_initial_ue_message_uli(&init, uli.clone()).unwrap();
        assert_eq!(decode_ngap_ue_message(&p).unwrap(), NgapUeMessage::InitialUe { ran_ue_ngap_id: 9, nas_pdu: init.nas_pdu.clone() });
        let crate::ngap::pdu::Decoded::Msg(m, f) = crate::ngap::pdu::decode(&p).unwrap() else { panic!("generic decode") };
        assert!(f.unknown.is_empty() && f.missing.is_empty(), "{f:?}");
        assert!(m.get(crate::ngap::ids::ID_USER_LOCATION_INFORMATION).is_some());
        crate::ngap::oracle::check("initial_ue_n3iwf", &p, &[("ngap.portNumber", "4500"), ("ngap.iPAddress", "fd535757002a00000000000000000010")]);
        let u = encode_uplink_nas_transport_uli(3, 9, &init.nas_pdu, uli).unwrap();
        assert_eq!(decode_ngap_ue_message(&u).unwrap(), NgapUeMessage::UplinkNas { amf_ue_ngap_id: 3, ran_ue_ngap_id: 9, nas_pdu: init.nas_pdu.clone() });
        crate::ngap::oracle::check("ul_nas_n3iwf", &u, &[("ngap.portNumber", "4500")]);
    }

    #[test]
    fn round_trips_all_three() {
        let loc = cell_location([0, 0, 1], vec![0, 1], 1, 1);
        let mut init = loc.clone();
        init.ran_ue_ngap_id = 7;
        init.nas_pdu = vec![0x7e, 0, 0x41];
        let p = encode_initial_ue_message(&init).unwrap();
        assert_eq!(decode_ngap_ue_message(&p).unwrap(), NgapUeMessage::InitialUe { ran_ue_ngap_id: 7, nas_pdu: vec![0x7e, 0, 0x41] });

        let auth = crate::nas_auth::encode_authentication_request(&crate::nas_auth::AuthenticationRequest {
            ngksi: 0,
            abba: vec![0, 0],
            rand: [0x23; 16],
            autn: [0x55; 16],
        })
        .unwrap();
        let dl = encode_downlink_nas_transport(0x12_3456_789a, 7, &auth).unwrap();
        println!("NGAPHEX {}", hex(&dl));
        assert_eq!(
            decode_ngap_ue_message(&dl).unwrap(),
            NgapUeMessage::DownlinkNas { amf_ue_ngap_id: 0x12_3456_789a, ran_ue_ngap_id: 7, nas_pdu: auth.clone() }
        );
        let res = crate::nas_auth::encode_authentication_response(&[9; 16]);
        let ul = encode_uplink_nas_transport(1, u32::MAX, &res, &loc).unwrap();
        println!("NGAPHEX {}", hex(&ul));
        assert_eq!(
            decode_ngap_ue_message(&ul).unwrap(),
            NgapUeMessage::UplinkNas { amf_ue_ngap_id: 1, ran_ue_ngap_id: u32::MAX, nas_pdu: res }
        );
        assert_eq!(encode_downlink_nas_transport(1 << 40, 0, &[1]), Err(NgSetupError::InvalidValue));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
