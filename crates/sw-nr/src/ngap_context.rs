//! NGAP Initial Context Setup (TS 38.413 §8.3.1, procedure code 14), the
//! procedure by which the AMF gives the gNB the UE's K_gNB and security
//! capabilities before AS security is activated.
//!
//! Request (mandatory IEs): AMF-UE-NGAP-ID, RAN-UE-NGAP-ID, GUAMI,
//! AllowedNSSAI, UESecurityCapabilities, SecurityKey; NAS-PDU optional.
//! Response: AMF-UE-NGAP-ID, RAN-UE-NGAP-ID. PDU session lists, mobility
//! restrictions, and the failure message are not covered.

use crate::ngap::{AperWriter, NgapCodecError};
use crate::ngap_setup::{AperReader, Guami, NgSetupError, Snssai};

pub const PROC_INITIAL_CONTEXT_SETUP: u64 = 14;
const MAX_AMF_UE: u64 = (1 << 40) - 1;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UeSecurityCapabilities {
    /// Bitmaps, first (most significant) bit = algorithm 1 (NEA1/NIA1).
    pub nr_encryption: u16,
    pub nr_integrity: u16,
    pub eutra_encryption: u16,
    pub eutra_integrity: u16,
}

impl UeSecurityCapabilities {
    /// NGAP UE Security Capabilities (TS 38.413 V19.4.0 9.3.1.86: 16-bit maps, first bit = algorithm 1) from the NAS UE security
    /// capability IE content (TS 24.501 V19.8.0 9.11.3.54: bit 8 = algorithm 0, bit 7 = algorithm 1 ... bit 5 = algorithm 3;
    /// octets 3 / 4 = EPS EEA / EIA when present). Algorithms 4-7 (bits 4-1) have no NGAP bit here and are dropped.
    pub fn from_nas(ie: &[u8]) -> Self {
        let m = |o: Option<&u8>| o.map_or(0, |b| u16::from(b & 0x70) << 9);
        Self { nr_encryption: m(ie.first()), nr_integrity: m(ie.get(1)), eutra_encryption: m(ie.get(2)), eutra_integrity: m(ie.get(3)) }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct InitialContextSetupRequest {
    pub amf_ue_ngap_id: u64,
    pub ran_ue_ngap_id: u32,
    pub guami: Guami,
    pub allowed_nssai: Vec<Snssai>,
    pub security_capabilities: UeSecurityCapabilities,
    pub security_key: [u8; 32],
    pub nas_pdu: Option<Vec<u8>>,
}

fn int(v: u64, upper: u64) -> Vec<u8> {
    let mut w = AperWriter::default();
    w.constrained(v, upper);
    w.finish()
}

fn wrap(choice: u64, crit: u64, ies: &[(u16, u8, Vec<u8>)]) -> Result<Vec<u8>, NgSetupError> {
    let mut b = AperWriter::default();
    b.bit(false);
    b.align();
    b.constrained(ies.len() as u64, 65_535);
    for (id, c, v) in ies {
        b.constrained(u64::from(*id), 65_535);
        b.bits(u64::from(*c), 2);
        b.open_type(v)?;
    }
    let body = b.finish();
    let mut p = AperWriter::default();
    p.bit(false);
    p.bits(choice, 2);
    p.constrained(PROC_INITIAL_CONTEXT_SETUP, 255);
    p.bits(crit, 2);
    p.open_type(&body)?;
    Ok(p.finish())
}

pub fn encode_initial_context_setup_request(m: &InitialContextSetupRequest) -> Result<Vec<u8>, NgSetupError> {
    if m.amf_ue_ngap_id > MAX_AMF_UE || m.allowed_nssai.is_empty() || m.allowed_nssai.len() > 8 {
        return Err(NgSetupError::InvalidValue);
    }
    let g = &m.guami;
    if g.amf_set_id >= 1 << 10 || g.amf_pointer >= 1 << 6 {
        return Err(NgSetupError::InvalidValue);
    }
    let mut guami = AperWriter::default();
    guami.bit(false);
    guami.bit(false);
    guami.octets(&g.plmn);
    guami.bits(u64::from(g.amf_region_id), 8);
    guami.bits(u64::from(g.amf_set_id), 10);
    guami.bits(u64::from(g.amf_pointer), 6);

    let mut nssai = AperWriter::default();
    nssai.constrained(m.allowed_nssai.len() as u64 - 1, 7);
    for s in &m.allowed_nssai {
        nssai.bit(false); // AllowedNSSAI-Item: no extension
        nssai.bit(false); // no iE-Extensions
        nssai.bit(false); // S-NSSAI: no extension
        nssai.bit(s.sd.is_some());
        nssai.bit(false);
        nssai.bits(u64::from(s.sst), 8);
        if let Some(sd) = s.sd {
            nssai.octets(&sd);
        }
    }

    let c = &m.security_capabilities;
    let mut caps = AperWriter::default();
    caps.bit(false);
    caps.bit(false);
    for v in [c.nr_encryption, c.nr_integrity, c.eutra_encryption, c.eutra_integrity] {
        caps.bit(false); // SIZE(16, ...) within root
        caps.bits(u64::from(v), 16);
    }

    let mut key = AperWriter::default();
    key.octets(&m.security_key); // fixed 256-bit BIT STRING, octet-aligned

    let mut ies = vec![
        (10, 0, int(m.amf_ue_ngap_id, MAX_AMF_UE)),
        (85, 0, int(u64::from(m.ran_ue_ngap_id), u64::from(u32::MAX))),
        (28, 0, guami.finish()),
        (0, 0, nssai.finish()),
        (119, 0, caps.finish()),
        (94, 0, key.finish()),
    ];
    if let Some(nas) = &m.nas_pdu {
        let mut w = AperWriter::default();
        w.length(nas.len()).map_err(|e: NgapCodecError| NgSetupError::Codec(e))?;
        w.octets(nas);
        ies.push((38, 1, w.finish()));
    }
    wrap(0, 0, &ies)
}

/// Initial Context Setup Request with the Core Network Assistance Information for RRC INACTIVE IE (id 18, criticality ignore,
/// TS 38.413 V19.4.0 9.2.2.1) when `cn_assist_inactive` (its APER value, `ngap::msg::cn_assist_inactive`) is given: placed after
/// the RAN UE NGAP ID, in the order of the InitialContextSetupRequestIEs (no Old AMF / UE AMBR IE in between here).
pub fn encode_initial_context_setup_request_cn(m: &InitialContextSetupRequest, cn_assist_inactive: Option<&[u8]>) -> Result<Vec<u8>, NgSetupError> {
    let pdu = encode_initial_context_setup_request(m)?;
    let Some(v) = cn_assist_inactive else { return Ok(pdu) };
    let mut ies = read_ies(&pdu, 0)?;
    ies.insert(2, (18, 1, v.to_vec()));
    wrap(0, 0, &ies)
}

/// The value of IE `id` of an Initial Context Setup Request (e.g. 18, Core Network Assistance Information for RRC INACTIVE).
pub fn initial_context_setup_request_ie(pdu: &[u8], id: u16) -> Option<Vec<u8>> {
    read_ies(pdu, 0).ok()?.into_iter().find(|i| i.0 == id).map(|i| i.2)
}

pub fn encode_initial_context_setup_response(amf_ue: u64, ran_ue: u32) -> Result<Vec<u8>, NgSetupError> {
    if amf_ue > MAX_AMF_UE {
        return Err(NgSetupError::InvalidValue);
    }
    wrap(1, 0, &[(10, 1, int(amf_ue, MAX_AMF_UE)), (85, 1, int(u64::from(ran_ue), u64::from(u32::MAX)))])
}

fn read_ies(pdu: &[u8], choice: u64) -> Result<Vec<(u16, u8, Vec<u8>)>, NgSetupError> {
    let mut r = AperReader::new(pdu);
    r.no_ext()?;
    if r.bits(2)? != choice || r.constrained(255)? != PROC_INITIAL_CONTEXT_SETUP {
        return Err(NgSetupError::UnexpectedPdu);
    }
    r.bits(2)?;
    let body = r.open_type()?;
    let mut b = AperReader::new(body);
    b.no_ext()?;
    b.align();
    let n = b.constrained(65_535)? as usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let id = b.constrained(65_535)? as u16;
        let c = b.bits(2)? as u8;
        out.push((id, c, b.open_type()?.to_vec()));
    }
    Ok(out)
}

fn read_int(v: &[u8], upper: u64) -> Result<u64, NgSetupError> {
    let width = 64 - upper.leading_zeros() as usize;
    let max_octets = width.div_ceil(8);
    let len_bits = (usize::BITS - (max_octets - 1).leading_zeros()) as usize;
    let mut r = AperReader::new(v);
    let n = r.bits(len_bits)? as usize + 1;
    Ok(r.octets(n)?.iter().fold(0, |a, &x| (a << 8) | u64::from(x)))
}

fn get<'a>(ies: &'a [(u16, u8, Vec<u8>)], id: u16) -> Result<&'a [u8], NgSetupError> {
    ies.iter().find(|i| i.0 == id).map(|i| i.2.as_slice()).ok_or(NgSetupError::MissingIe(id))
}

pub fn decode_initial_context_setup_request(pdu: &[u8]) -> Result<InitialContextSetupRequest, NgSetupError> {
    let ies = read_ies(pdu, 0)?;
    for (id, c, _) in &ies {
        if *c == 0 && ![10, 85, 28, 0, 119, 94].contains(id) {
            return Err(NgSetupError::UnsupportedCriticalIe(*id));
        }
    }
    let mut r = AperReader::new(get(&ies, 28)?);
    r.no_ext()?;
    if r.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    let guami = Guami {
        plmn: r.plmn()?,
        amf_region_id: r.bits(8)? as u8,
        amf_set_id: r.bits(10)? as u16,
        amf_pointer: r.bits(6)? as u8,
    };
    let mut r = AperReader::new(get(&ies, 0)?);
    let n = r.constrained(7)? as usize + 1;
    let mut allowed_nssai = Vec::with_capacity(n);
    for _ in 0..n {
        r.no_ext()?;
        if r.bit()? {
            return Err(NgSetupError::InvalidValue);
        }
        r.no_ext()?;
        let has_sd = r.bit()?;
        if r.bit()? {
            return Err(NgSetupError::InvalidValue);
        }
        let sst = r.bits(8)? as u8;
        let sd = if has_sd { Some(r.octets(3)?.try_into().unwrap()) } else { None };
        allowed_nssai.push(Snssai { sst, sd });
    }
    let mut r = AperReader::new(get(&ies, 119)?);
    r.no_ext()?;
    if r.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    let mut v = [0u16; 4];
    for x in &mut v {
        r.no_ext()?;
        *x = r.bits(16)? as u16;
    }
    let key = AperReader::new(get(&ies, 94)?).octets(32)?.try_into().unwrap();
    let nas_pdu = match ies.iter().find(|i| i.0 == 38) {
        Some(i) => {
            let mut r = AperReader::new(&i.2);
            let n = r.length()?;
            Some(r.octets(n)?.to_vec())
        }
        None => None,
    };
    Ok(InitialContextSetupRequest {
        amf_ue_ngap_id: read_int(get(&ies, 10)?, MAX_AMF_UE)?,
        ran_ue_ngap_id: read_int(get(&ies, 85)?, u64::from(u32::MAX))? as u32,
        guami,
        allowed_nssai,
        security_capabilities: UeSecurityCapabilities { nr_encryption: v[0], nr_integrity: v[1], eutra_encryption: v[2], eutra_integrity: v[3] },
        security_key: key,
        nas_pdu,
    })
}

pub fn decode_initial_context_setup_response(pdu: &[u8]) -> Result<(u64, u32), NgSetupError> {
    let ies = read_ies(pdu, 1)?;
    Ok((read_int(get(&ies, 10)?, MAX_AMF_UE)?, read_int(get(&ies, 85)?, u64::from(u32::MAX))? as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample() -> InitialContextSetupRequest {
        InitialContextSetupRequest {
            amf_ue_ngap_id: 0x1_0001,
            ran_ue_ngap_id: 1,
            guami: Guami { plmn: [0x00, 0xf1, 0x10], amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 },
            allowed_nssai: vec![Snssai { sst: 1, sd: None }],
            security_capabilities: UeSecurityCapabilities { nr_encryption: 0x4000, nr_integrity: 0x4000, eutra_encryption: 0, eutra_integrity: 0 },
            security_key: core::array::from_fn(|i| i as u8),
            nas_pdu: None,
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn round_trips() {
        let m = sample();
        let p = encode_initial_context_setup_request(&m).unwrap();
        println!("NGAPHEX {}", hex(&p));
        assert_eq!(decode_initial_context_setup_request(&p).unwrap(), m);
        let mut with_nas = sample();
        with_nas.nas_pdu = Some(vec![0x7e, 0x02, 1, 2, 3, 4, 0, 0x42]);
        let p = encode_initial_context_setup_request(&with_nas).unwrap();
        assert_eq!(decode_initial_context_setup_request(&p).unwrap(), with_nas);
        let r = encode_initial_context_setup_response(0x1_0001, 1).unwrap();
        println!("NGAPHEX {}", hex(&r));
        assert_eq!(decode_initial_context_setup_response(&r).unwrap(), (0x1_0001, 1));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
