//! NGAP NG Setup procedure (TS 38.413 §8.7.1): NGSetupRequest from the gNB
//! and NGSetupResponse from the AMF, in aligned PER.
//!
//! Covered IEs. Request: GlobalRANNodeID (gNB, 22–32-bit gNB-ID),
//! RANNodeName (optional), SupportedTAList, DefaultPagingDRX. Response:
//! AMFName, ServedGUAMIList, RelativeAMFCapacity, PLMNSupportList. S-NSSAI
//! carries SST and optional SD. Other optional IEs and NGSetupFailure are
//! not covered; decoders reject unknown IEs whose criticality is reject.
//! ASN.1 source: NGAP Release 19 modules (procedure code id-NGSetup = 21).

use crate::ngap::{AperWriter, NgapCodecError};

pub const NGAP_PROCEDURE_NG_SETUP: u8 = 21;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Snssai {
    pub sst: u8,
    pub sd: Option<[u8; 3]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct BroadcastPlmn {
    pub plmn: [u8; 3],
    pub slices: Vec<Snssai>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SupportedTa {
    pub tac: [u8; 3],
    pub plmns: Vec<BroadcastPlmn>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PagingDrx {
    V32 = 0,
    V64 = 1,
    V128 = 2,
    V256 = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NgSetupRequest {
    pub plmn: [u8; 3],
    /// gNB-ID, or the 16-bit N3IWF-ID when `gnb_id_bits` is [`N3IWF_ID_BITS`] (GlobalRANNodeID choice globalN3IWF-ID,
    /// TS 38.413 9.3.1.57).
    pub gnb_id: u32,
    pub gnb_id_bits: u8,
    pub ran_node_name: Option<String>,
    pub supported_tas: Vec<SupportedTa>,
    pub default_paging_drx: PagingDrx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Guami {
    pub plmn: [u8; 3],
    pub amf_region_id: u8,
    pub amf_set_id: u16,
    pub amf_pointer: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NgSetupResponse {
    pub amf_name: String,
    pub served_guamis: Vec<Guami>,
    pub relative_amf_capacity: u8,
    pub plmn_support: Vec<BroadcastPlmn>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum NgSetupError {
    Codec(NgapCodecError),
    InvalidGnbId,
    InvalidName,
    InvalidListSize,
    Truncated,
    UnexpectedPdu,
    MissingIe(u16),
    UnsupportedCriticalIe(u16),
    InvalidValue,
}

impl From<NgapCodecError> for NgSetupError {
    fn from(e: NgapCodecError) -> Self {
        NgSetupError::Codec(e)
    }
}

// ---------- encoding ----------

fn check_list(len: usize, max: usize) -> Result<(), NgSetupError> {
    if len == 0 || len > max {
        return Err(NgSetupError::InvalidListSize);
    }
    Ok(())
}

fn is_printable(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&c)
}

/// PrintableString (SIZE(1..150, ...)) within the root range.
fn put_name(w: &mut AperWriter, name: &str) -> Result<(), NgSetupError> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 150 || !b.iter().all(|&c| is_printable(c)) {
        return Err(NgSetupError::InvalidName);
    }
    w.bit(false); // within extension root
    w.constrained(b.len() as u64 - 1, 149);
    w.octets(b); // 8 bits per char in APER, octet-aligned
    Ok(())
}

fn put_snssai(w: &mut AperWriter, s: &Snssai) {
    w.bit(false); // SliceSupportItem: no extension
    w.bit(false); // no iE-Extensions
    w.bit(false); // S-NSSAI: no extension
    w.bit(s.sd.is_some());
    w.bit(false);
    w.bits(u64::from(s.sst), 8);
    if let Some(sd) = s.sd {
        w.octets(&sd);
    }
}

fn put_slice_list(w: &mut AperWriter, slices: &[Snssai]) -> Result<(), NgSetupError> {
    check_list(slices.len(), 1024)?;
    w.constrained(slices.len() as u64 - 1, 1023);
    for s in slices {
        put_snssai(w, s);
    }
    Ok(())
}

fn put_plmn_slices(w: &mut AperWriter, list: &[BroadcastPlmn]) -> Result<(), NgSetupError> {
    check_list(list.len(), 12)?;
    w.constrained(list.len() as u64 - 1, 11);
    for p in list {
        w.bit(false);
        w.bit(false);
        w.octets(&p.plmn);
        put_slice_list(w, &p.slices)?;
    }
    Ok(())
}

fn put_ies(ies: &[(u16, u8, Vec<u8>)]) -> Result<Vec<u8>, NgSetupError> {
    let mut body = AperWriter::default();
    body.bit(false);
    body.align();
    body.constrained(ies.len() as u64, 65_535);
    for (id, crit, value) in ies {
        body.constrained(u64::from(*id), 65_535);
        body.bits(u64::from(*crit), 2);
        body.open_type(value)?;
    }
    Ok(body.finish())
}

fn wrap_pdu(choice: u64, body: &[u8]) -> Result<Vec<u8>, NgSetupError> {
    let mut pdu = AperWriter::default();
    pdu.bit(false);
    pdu.bits(choice, 2);
    pdu.constrained(u64::from(NGAP_PROCEDURE_NG_SETUP), 255);
    pdu.bits(0, 2); // criticality reject
    pdu.open_type(body)?;
    Ok(pdu.finish())
}

const REJECT: u8 = 0;
const IGNORE: u8 = 1;

pub fn encode_ng_setup_request(m: &NgSetupRequest) -> Result<Vec<u8>, NgSetupError> {
    encode_ng_setup_request_rat(m, &[])
}

/// [`encode_ng_setup_request`] with `RAT-Information` (TS 38.413 9.3.1.125, id 179, criticality reject) in the
/// `iE-Extensions` of `SupportedTAItem` `i` when `rat[i]` is `Some` (an NR NTN cell declares `nR-GEO` etc. for its TACs,
/// TS 23.501 5.4.10). `rat` shorter than the TA list = no RAT Information for the remaining TAs.
pub fn encode_ng_setup_request_rat(m: &NgSetupRequest, rat: &[Option<crate::ngap::ntn::RatInformation>]) -> Result<Vec<u8>, NgSetupError> {
    let mut node = AperWriter::default();
    if m.gnb_id_bits == N3IWF_ID_BITS {
        if m.gnb_id >= 1 << 16 {
            return Err(NgSetupError::InvalidGnbId);
        }
        node.bits(2, 2); // GlobalRANNodeID: globalN3IWF-ID
        node.bit(false); // GlobalN3IWF-ID: no extension
        node.bit(false); // no iE-Extensions
        node.octets(&m.plmn);
        node.bit(false); // N3IWF-ID: n3IWF-ID BIT STRING (SIZE (16)), fixed size <= 16 bits: no length, unaligned
        node.bits(u64::from(m.gnb_id), 16);
        return encode_ng_setup_rest(m, rat, node);
    }
    if !(22..=32).contains(&m.gnb_id_bits)
        || (m.gnb_id_bits < 32 && u64::from(m.gnb_id) >= 1u64 << m.gnb_id_bits)
    {
        return Err(NgSetupError::InvalidGnbId);
    }
    node.bits(0, 2); // GlobalRANNodeID: globalGNB-ID
    node.bit(false); // GlobalGNB-ID: no extension
    node.bit(false); // no iE-Extensions
    node.octets(&m.plmn);
    node.bit(false); // GNB-ID: gNB-ID
    node.bits(u64::from(m.gnb_id_bits - 22), 4);
    node.align();
    node.bits(u64::from(m.gnb_id), usize::from(m.gnb_id_bits));
    encode_ng_setup_rest(m, rat, node)
}

/// `gnb_id_bits` value marking an N3IWF: `gnb_id` is then the 16-bit N3IWF-ID (TS 38.413 9.3.1.57 / 9.3.1.6).
pub const N3IWF_ID_BITS: u8 = 16;

fn encode_ng_setup_rest(m: &NgSetupRequest, rat: &[Option<crate::ngap::ntn::RatInformation>], node: AperWriter) -> Result<Vec<u8>, NgSetupError> {
    let mut tas = AperWriter::default();
    check_list(m.supported_tas.len(), 256)?;
    tas.constrained(m.supported_tas.len() as u64 - 1, 255);
    for (i, ta) in m.supported_tas.iter().enumerate() {
        let r = rat.get(i).copied().flatten();
        tas.bit(false);
        tas.bit(r.is_some()); // iE-Extensions present
        tas.octets(&ta.tac);
        put_plmn_slices(&mut tas, &ta.plmns)?;
        if let Some(r) = r {
            // ProtocolExtensionContainer: SEQUENCE (SIZE (1..maxProtocolExtensions)) OF ProtocolExtensionField
            let (id, crit, val) = crate::ngap::ntn::rat_information_ext(r).map_err(|_| NgSetupError::InvalidValue)?;
            tas.constrained(0, 65_534);
            tas.constrained(u64::from(id), 65_535);
            tas.bits(crit as u64, 2);
            tas.open_type(&val)?;
        }
    }

    let mut drx = AperWriter::default();
    drx.bit(false);
    drx.bits(m.default_paging_drx as u64, 2);

    let mut ies = vec![(27, REJECT, node.finish())];
    if let Some(name) = &m.ran_node_name {
        let mut w = AperWriter::default();
        put_name(&mut w, name)?;
        ies.push((82, IGNORE, w.finish()));
    }
    ies.push((102, REJECT, tas.finish()));
    ies.push((21, IGNORE, drx.finish()));
    wrap_pdu(0, &put_ies(&ies)?)
}

pub fn encode_ng_setup_response(m: &NgSetupResponse) -> Result<Vec<u8>, NgSetupError> {
    let mut name = AperWriter::default();
    put_name(&mut name, &m.amf_name)?;

    let mut guamis = AperWriter::default();
    check_list(m.served_guamis.len(), 256)?;
    guamis.constrained(m.served_guamis.len() as u64 - 1, 255);
    for g in &m.served_guamis {
        if g.amf_set_id >= 1 << 10 || g.amf_pointer >= 1 << 6 {
            return Err(NgSetupError::InvalidValue);
        }
        guamis.bit(false); // ServedGUAMIItem: no extension
        guamis.bit(false); // no backupAMFName
        guamis.bit(false); // no iE-Extensions
        guamis.bit(false); // GUAMI: no extension
        guamis.bit(false); // no iE-Extensions
        guamis.octets(&g.plmn);
        guamis.bits(u64::from(g.amf_region_id), 8);
        guamis.bits(u64::from(g.amf_set_id), 10);
        guamis.bits(u64::from(g.amf_pointer), 6);
    }

    let mut cap = AperWriter::default();
    cap.constrained(u64::from(m.relative_amf_capacity), 255);

    let mut plmns = AperWriter::default();
    put_plmn_slices(&mut plmns, &m.plmn_support)?;

    let ies = [
        (1, REJECT, name.finish()),
        (96, REJECT, guamis.finish()),
        (86, IGNORE, cap.finish()),
        (80, REJECT, plmns.finish()),
    ];
    wrap_pdu(1, &put_ies(&ies)?)
}

// ---------- decoding ----------

pub(crate) struct AperReader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> AperReader<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }
    pub(crate) fn bit(&mut self) -> Result<bool, NgSetupError> {
        Ok(self.bits(1)? == 1)
    }
    pub(crate) fn bits(&mut self, n: usize) -> Result<u64, NgSetupError> {
        if self.pos + n > self.b.len() * 8 {
            return Err(NgSetupError::Truncated);
        }
        let mut v = 0u64;
        for _ in 0..n {
            v = (v << 1) | u64::from((self.b[self.pos / 8] >> (7 - self.pos % 8)) & 1);
            self.pos += 1;
        }
        Ok(v)
    }
    pub(crate) fn align(&mut self) {
        self.pos = self.pos.div_ceil(8) * 8;
    }
    pub(crate) fn constrained(&mut self, upper: u64) -> Result<u64, NgSetupError> {
        let range = upper + 1;
        let width = (64 - (range - 1).leading_zeros()) as usize;
        if range > 255 {
            self.align();
            self.bits(width.div_ceil(8) * 8)
        } else {
            self.bits(width)
        }
    }
    pub(crate) fn octets(&mut self, n: usize) -> Result<&'a [u8], NgSetupError> {
        self.align();
        let start = self.pos / 8;
        if start + n > self.b.len() {
            return Err(NgSetupError::Truncated);
        }
        self.pos += n * 8;
        Ok(&self.b[start..start + n])
    }
    pub(crate) fn length(&mut self) -> Result<usize, NgSetupError> {
        self.align();
        let first = self.bits(8)? as usize;
        if first & 0x80 == 0 {
            Ok(first)
        } else if first & 0x40 == 0 {
            Ok(((first & 0x3f) << 8) | self.bits(8)? as usize)
        } else {
            Err(NgSetupError::InvalidValue) // fragmentation unsupported
        }
    }
    pub(crate) fn open_type(&mut self) -> Result<&'a [u8], NgSetupError> {
        let n = self.length()?;
        self.octets(n)
    }
    pub(crate) fn plmn(&mut self) -> Result<[u8; 3], NgSetupError> {
        Ok(self.octets(3)?.try_into().unwrap())
    }
    pub(crate) fn no_ext(&mut self) -> Result<(), NgSetupError> {
        if self.bit()? {
            return Err(NgSetupError::InvalidValue);
        }
        Ok(())
    }
}

fn get_name(r: &mut AperReader) -> Result<String, NgSetupError> {
    r.no_ext()?;
    let n = r.constrained(149)? as usize + 1;
    let b = r.octets(n)?;
    if !b.iter().all(|&c| is_printable(c)) {
        return Err(NgSetupError::InvalidName);
    }
    Ok(String::from_utf8(b.to_vec()).unwrap())
}

fn get_plmn_slices(r: &mut AperReader) -> Result<Vec<BroadcastPlmn>, NgSetupError> {
    let n = r.constrained(11)? as usize + 1;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        r.no_ext()?;
        if r.bit()? {
            return Err(NgSetupError::InvalidValue); // iE-Extensions unsupported
        }
        let plmn = r.plmn()?;
        let k = r.constrained(1023)? as usize + 1;
        let mut slices = Vec::with_capacity(k);
        for _ in 0..k {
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
            slices.push(Snssai { sst, sd });
        }
        out.push(BroadcastPlmn { plmn, slices });
    }
    Ok(out)
}

/// Returns (choice, IEs) for an NG Setup PDU.
fn get_ies(pdu: &[u8], want_choice: u64) -> Result<Vec<(u16, u8, &[u8])>, NgSetupError> {
    let mut r = AperReader::new(pdu);
    r.no_ext()?;
    if r.bits(2)? != want_choice || r.constrained(255)? != u64::from(NGAP_PROCEDURE_NG_SETUP) {
        return Err(NgSetupError::UnexpectedPdu);
    }
    r.bits(2)?;
    let body = r.open_type()?;
    let mut b = AperReader::new(body);
    b.no_ext()?;
    b.align();
    let n = b.constrained(65_535)? as usize;
    let mut ies = Vec::with_capacity(n);
    for _ in 0..n {
        let id = b.constrained(65_535)? as u16;
        let crit = b.bits(2)? as u8;
        ies.push((id, crit, b.open_type()?));
    }
    Ok(ies)
}

fn find<'a>(ies: &[(u16, u8, &'a [u8])], id: u16) -> Result<&'a [u8], NgSetupError> {
    ies.iter().find(|ie| ie.0 == id).map(|ie| ie.2).ok_or(NgSetupError::MissingIe(id))
}

fn reject_unknown(ies: &[(u16, u8, &[u8])], known: &[u16]) -> Result<(), NgSetupError> {
    for (id, crit, _) in ies {
        if !known.contains(id) && *crit == REJECT {
            return Err(NgSetupError::UnsupportedCriticalIe(*id));
        }
    }
    Ok(())
}

pub fn decode_ng_setup_request(pdu: &[u8]) -> Result<NgSetupRequest, NgSetupError> {
    decode_ng_setup_request_rat(pdu).map(|(m, _)| m)
}

/// [`decode_ng_setup_request`] plus the `RAT-Information` of every `SupportedTAItem` (`None` = terrestrial TA). Other
/// TA item extensions are skipped (criticality ignore) or rejected (criticality reject).
pub fn decode_ng_setup_request_rat(pdu: &[u8]) -> Result<(NgSetupRequest, Vec<Option<crate::ngap::ntn::RatInformation>>), NgSetupError> {
    let ies = get_ies(pdu, 0)?;
    reject_unknown(&ies, &[27, 82, 102, 21])?;

    let mut r = AperReader::new(find(&ies, 27)?);
    let node = r.bits(2)?;
    if node != 0 && node != 2 {
        return Err(NgSetupError::InvalidGnbId); // gNB and N3IWF nodes
    }
    r.no_ext()?;
    if r.bit()? {
        return Err(NgSetupError::InvalidValue);
    }
    let plmn = r.plmn()?;
    if r.bit()? {
        return Err(NgSetupError::InvalidGnbId);
    }
    let (gnb_id, gnb_id_bits) = if node == 2 {
        (r.bits(16)? as u32, N3IWF_ID_BITS)
    } else {
        let gnb_id_bits = r.bits(4)? as u8 + 22;
        if gnb_id_bits > 32 {
            return Err(NgSetupError::InvalidGnbId);
        }
        r.align();
        (r.bits(usize::from(gnb_id_bits))? as u32, gnb_id_bits)
    };

    let ran_node_name = match ies.iter().find(|ie| ie.0 == 82) {
        Some(ie) => Some(get_name(&mut AperReader::new(ie.2))?),
        None => None,
    };

    let mut r = AperReader::new(find(&ies, 102)?);
    let n = r.constrained(255)? as usize + 1;
    let mut supported_tas = Vec::with_capacity(n);
    let mut rats = Vec::with_capacity(n);
    for _ in 0..n {
        r.no_ext()?;
        let has_ext = r.bit()?;
        let tac = r.octets(3)?.try_into().unwrap();
        supported_tas.push(SupportedTa { tac, plmns: get_plmn_slices(&mut r)? });
        let mut rat = None;
        if has_ext {
            let k = r.constrained(65_534)? as usize + 1;
            for _ in 0..k {
                let id = r.constrained(65_535)? as u16;
                let crit = r.bits(2)? as u8;
                let val = r.open_type()?;
                if id == crate::ngap::ids::ID_RAT_INFORMATION {
                    let v = crate::ngap::aper::decode_standalone(&crate::ngap::schema::RAT_INFORMATION, val).map_err(|_| NgSetupError::InvalidValue)?;
                    rat = v.en().and_then(crate::ngap::ntn::RatInformation::from_index);
                    if rat.is_none() {
                        return Err(NgSetupError::InvalidValue);
                    }
                } else if crit == REJECT {
                    return Err(NgSetupError::UnsupportedCriticalIe(id));
                }
            }
        }
        rats.push(rat);
    }

    let mut r = AperReader::new(find(&ies, 21)?);
    r.no_ext()?;
    let default_paging_drx = match r.bits(2)? {
        0 => PagingDrx::V32,
        1 => PagingDrx::V64,
        2 => PagingDrx::V128,
        _ => PagingDrx::V256,
    };
    Ok((NgSetupRequest { plmn, gnb_id, gnb_id_bits, ran_node_name, supported_tas, default_paging_drx }, rats))
}

pub fn decode_ng_setup_response(pdu: &[u8]) -> Result<NgSetupResponse, NgSetupError> {
    let ies = get_ies(pdu, 1)?;
    reject_unknown(&ies, &[1, 96, 86, 80])?;
    let amf_name = get_name(&mut AperReader::new(find(&ies, 1)?))?;

    let mut r = AperReader::new(find(&ies, 96)?);
    let n = r.constrained(255)? as usize + 1;
    let mut served_guamis = Vec::with_capacity(n);
    for _ in 0..n {
        r.no_ext()?;
        let has_backup = r.bit()?;
        if r.bit()? {
            return Err(NgSetupError::InvalidValue);
        }
        r.no_ext()?;
        if r.bit()? {
            return Err(NgSetupError::InvalidValue);
        }
        let plmn = r.plmn()?;
        let amf_region_id = r.bits(8)? as u8;
        let amf_set_id = r.bits(10)? as u16;
        let amf_pointer = r.bits(6)? as u8;
        if has_backup {
            get_name(&mut r)?;
        }
        served_guamis.push(Guami { plmn, amf_region_id, amf_set_id, amf_pointer });
    }

    let relative_amf_capacity = AperReader::new(find(&ies, 86)?).constrained(255)? as u8;
    let plmn_support = get_plmn_slices(&mut AperReader::new(find(&ies, 80)?))?;
    Ok(NgSetupResponse { amf_name, served_guamis, relative_amf_capacity, plmn_support })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ngap::encode_plmn;

    pub(crate) fn sample_request() -> NgSetupRequest {
        let plmn = encode_plmn([0, 0, 1], &[0, 1]).unwrap();
        NgSetupRequest {
            plmn,
            gnb_id: 1,
            gnb_id_bits: 22,
            ran_node_name: Some("iron5g-gnb".into()),
            supported_tas: vec![SupportedTa {
                tac: [0, 0, 1],
                plmns: vec![BroadcastPlmn {
                    plmn,
                    slices: vec![Snssai { sst: 1, sd: None }, Snssai { sst: 1, sd: Some([0, 0, 1]) }],
                }],
            }],
            default_paging_drx: PagingDrx::V128,
        }
    }

    /// The satellite cell's NG Setup (docs/ntn.md 16.5): a TN TA and an NTN TA with RAT-Information nR-GEO. Oracles: the
    /// generic NGAP engine (`ngap::pdu::decode` + `ntn::rat_information_of_item`) and Wireshark's NGAP dissector.
    #[test]
    fn request_with_rat_information_round_trips_and_dissects() {
        use crate::ngap::ntn::{rat_information_of_item, RatInformation};
        let mut m = sample_request();
        let mut ntn = m.supported_tas[0].clone();
        ntn.tac = [0, 0x4e, 0x01];
        m.supported_tas.push(ntn);
        let b = encode_ng_setup_request_rat(&m, &[None, Some(RatInformation::NrGeo)]).unwrap();
        let (back, rats) = decode_ng_setup_request_rat(&b).unwrap();
        assert_eq!(back, m);
        assert_eq!(rats, vec![None, Some(RatInformation::NrGeo)]);
        assert_eq!(decode_ng_setup_request(&b).unwrap(), m);
        // without RAT information the encoding is the legacy one
        assert_eq!(encode_ng_setup_request_rat(&m, &[]).unwrap(), encode_ng_setup_request(&m).unwrap());
        let crate::ngap::pdu::Decoded::Msg(p, f) = crate::ngap::pdu::decode(&b).unwrap() else { panic!("generic decode") };
        assert!(f.unknown.is_empty() && f.missing.is_empty(), "{f:?}");
        let items = p.get(crate::ngap::ids::ID_SUPPORTED_TA_LIST).unwrap().items().to_vec();
        assert_eq!(rat_information_of_item(&items[0]).unwrap(), None);
        assert_eq!(rat_information_of_item(&items[1]).unwrap(), Some(RatInformation::NrGeo));
        crate::ngap::oracle::check("ng_setup_rat", &b, &[("ngap.RAT_Information", "4"), ("ngap.tAC", "1"), ("ngap.tAC", "19969")]);
    }

    /// An N3IWF's NG Setup (docs/n3iwf.md P3): GlobalRANNodeID choice globalN3IWF-ID with a 16-bit N3IWF-ID. Oracles: the
    /// generic NGAP engine and Wireshark's NGAP dissector.
    #[test]
    fn n3iwf_request_round_trips_and_dissects() {
        let mut m = sample_request();
        m.gnb_id = 0x5357;
        m.gnb_id_bits = N3IWF_ID_BITS;
        m.ran_node_name = Some("sw-n3iwf".into());
        let b = encode_ng_setup_request(&m).unwrap();
        assert_eq!(decode_ng_setup_request(&b).unwrap(), m);
        let crate::ngap::pdu::Decoded::Msg(p, f) = crate::ngap::pdu::decode(&b).unwrap() else { panic!("generic decode") };
        assert!(f.unknown.is_empty() && f.missing.is_empty(), "{f:?}");
        let node = p.get(crate::ngap::ids::ID_GLOBAL_RAN_NODE_ID).unwrap();
        let crate::ngap::aper::V::Choice("globalN3IWF-ID", g) = node else { panic!("{node:?}") };
        let crate::ngap::aper::V::Choice("n3IWF-ID", id) = g.get("n3IWF-ID").unwrap() else { panic!() };
        assert_eq!(id.bytes().unwrap(), &[0x53, 0x57]);
        m.gnb_id = 1 << 16;
        assert_eq!(encode_ng_setup_request(&m), Err(NgSetupError::InvalidGnbId));
        crate::ngap::oracle::check("ng_setup_n3iwf", &b, &[("ngap.n3IWF_ID", "5357"), ("ngap.RANNodeName", "sw-n3iwf")]);
    }

    pub(crate) fn sample_response() -> NgSetupResponse {
        let plmn = encode_plmn([0, 0, 1], &[0, 1]).unwrap();
        NgSetupResponse {
            amf_name: "sw-amf".into(),
            served_guamis: vec![Guami { plmn, amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 }],
            relative_amf_capacity: 255,
            plmn_support: vec![BroadcastPlmn { plmn, slices: vec![Snssai { sst: 1, sd: None }] }],
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn request_round_trips() {
        let m = sample_request();
        let pdu = encode_ng_setup_request(&m).unwrap();
        println!("NGSetupRequest {}", hex(&pdu));
        assert_eq!(&pdu[..4], &[0x00, 0x15, 0x00, (pdu.len() - 4) as u8]);
        assert_eq!(decode_ng_setup_request(&pdu).unwrap(), m);
        // Decoded field-for-field by Wireshark 4.6.9 (tools/ngap_tshark.sh).
        assert_eq!(
            hex(&pdu),
            "00150040000004001b00080000f1100000000400524012078073656e7469656e74776176652d676e620066001200000000010000f1100001000880400000010015400140"
        );
    }

    #[test]
    fn response_round_trips() {
        let m = sample_response();
        let pdu = encode_ng_setup_response(&m).unwrap();
        println!("NGSetupResponse {}", hex(&pdu));
        assert_eq!(&pdu[..2], &[0x20, 0x15]);
        assert_eq!(decode_ng_setup_response(&pdu).unwrap(), m);
        // Decoded field-for-field by Wireshark 4.6.9 (tools/ngap_tshark.sh).
        assert_eq!(
            hex(&pdu),
            "2015002c00000400010008028073772d616d6600600008000000f11002004000564001ff005000080000f11000000008"
        );
    }

    #[test]
    fn rejects_wrong_direction_and_bad_fields() {
        let req = encode_ng_setup_request(&sample_request()).unwrap();
        assert_eq!(decode_ng_setup_response(&req), Err(NgSetupError::UnexpectedPdu));
        let mut m = sample_request();
        m.gnb_id = 1 << 22;
        assert_eq!(encode_ng_setup_request(&m), Err(NgSetupError::InvalidGnbId));
        m = sample_request();
        m.ran_node_name = Some("bad_name".into());
        assert_eq!(encode_ng_setup_request(&m), Err(NgSetupError::InvalidName));
        m = sample_request();
        m.supported_tas.clear();
        assert_eq!(encode_ng_setup_request(&m), Err(NgSetupError::InvalidListSize));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
