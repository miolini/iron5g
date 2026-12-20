//! O-RAN fronthaul C-plane Section Types 0, 1, 3, 5, 6, 7, 8 and 9 with Section Extensions
//! (ETSI TS 103 859 V17.1.0 clauses 7.3-7.7), carried in eCPRI type 2 (real-time control)
//! messages. Section Types 2/4/10/11 are not implemented (PROGRESS.md open questions).
//!
//! Typed extensions: SE 1 (beamforming weights, via [`crate::oran_compress`]), 4, 5, 6, 7, 8, 9.
//! Every other extension type is carried as [`Extension::Raw`] (opaque body, length preserved),
//! including SE 2 whose sidelobe/padding bit layout is ambiguous between Table 7.7.2.1-1 and
//! clause 7.7.2.9. SE 11, 19 and 20 use the 16-bit `extLen` (7.6.2.3).
//!
//! Fields not stated per message type are as in Tables 7.4.2-1, 7.4.3-1, 7.4.5-1, 7.4.7-1,
//! 7.4.8-1, 7.4.9-1..8, 7.4.10-1 and 7.4.11-1. C-plane and U-plane share `SymbolTime`.

use crate::oran_compress::{compress_block, decompress_block, BitReader, BitWriter, CompError, CompHdr, CompMethod};
use crate::oran_fronthaul::{Direction, SymbolTime};

pub const SECTION_TYPE_0: u8 = 0;
pub const SECTION_TYPE_1: u8 = 1;
pub const SECTION_TYPE_3: u8 = 3;
pub const SECTION_TYPE_5: u8 = 5;
pub const SECTION_TYPE_6: u8 = 6;
pub const SECTION_TYPE_7: u8 = 7;
pub const SECTION_TYPE_8: u8 = 8;
pub const SECTION_TYPE_9: u8 = 9;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Extension {
    /// SE 1: `bfwCompHdr`, then `bfwCompParam` and the I/Q weights (as produced by [`Extension::bfw`]).
    Bfw { comp_hdr: CompHdr, body: Vec<u8> },
    /// SE 4: one `(csf, modCompScaler)` set (15-bit float, see `ModScaler`).
    ModComp { csf: bool, scaler: u16 },
    /// SE 5: sets of `(mcScaleReMask, csf, mcScaleOffset)`.
    ModCompAdditional { sets: Vec<(u16, bool, u16)> },
    /// SE 6: non-contiguous PRB allocation (clause 7.7.6).
    NonContiguous { repetition: bool, rbg_size: u8, rbg_mask: u32, priority: u8, symbol_mask: u16 },
    /// SE 7: eAxC mask.
    EaxcMask(u16),
    /// SE 8: regularization factor.
    Regularization(u16),
    /// SE 9: DSS technology (0 LTE, 1 NR).
    Dss(u8),
    /// Any other extension; `body` is everything after the `extLen` field, zero padding included.
    Raw { ext_type: u8, body: Vec<u8> },
}

impl Extension {
    pub fn ext_type(&self) -> u8 {
        match self {
            Self::Bfw { .. } => 1,
            Self::ModComp { .. } => 4,
            Self::ModCompAdditional { .. } => 5,
            Self::NonContiguous { .. } => 6,
            Self::EaxcMask(_) => 7,
            Self::Regularization(_) => 8,
            Self::Dss(_) => 9,
            Self::Raw { ext_type, .. } => *ext_type,
        }
    }

    /// Build SE 1 from `weights` (I/Q integers) compressed as one block (7.7.1.2).
    pub fn bfw(hdr: CompHdr, weights: &[(i32, i32)]) -> Result<Self, CompError> {
        let mut body = Vec::new();
        compress_block(hdr, weights, &mut body)?;
        Ok(Self::Bfw { comp_hdr: hdr, body })
    }

    /// Decompress the `k` weights of an SE 1.
    pub fn bfw_weights(&self, k: usize) -> Result<Vec<(i32, i32)>, CompError> {
        let Self::Bfw { comp_hdr, body } = self else { return Err(CompError::BadParam) };
        decompress_block(*comp_hdr, body, k).map(|r| r.0)
    }
}

fn uses_16bit_len(ext_type: u8) -> bool {
    matches!(ext_type, 11 | 19 | 20)
}

fn encode_extensions(exts: &[Extension], out: &mut Vec<u8>) -> Result<(), CPlaneError> {
    for (idx, e) in exts.iter().enumerate() {
        let ef = u8::from(idx + 1 < exts.len()) << 7;
        let t = e.ext_type();
        if t > 0x7f {
            return Err(CPlaneError::BadField("extType"));
        }
        let body: Vec<u8> = match e {
            Extension::Bfw { comp_hdr, body } => {
                let mut b = vec![comp_hdr.to_byte_checked()?];
                b.extend_from_slice(body);
                b
            }
            Extension::ModComp { csf, scaler } => {
                if *scaler > 0x7fff {
                    return Err(CPlaneError::BadField("modCompScaler"));
                }
                let v = (u16::from(*csf) << 15) | scaler;
                v.to_be_bytes().to_vec()
            }
            Extension::ModCompAdditional { sets } => {
                if sets.is_empty() {
                    return Err(CPlaneError::BadField("SE5 sets"));
                }
                let mut bw = BitWriter::new();
                for (mask, csf, off) in sets {
                    if *mask > 0xfff || *off > 0x7fff {
                        return Err(CPlaneError::BadField("SE5 set"));
                    }
                    bw.put(u32::from(*mask), 12);
                    bw.put(u32::from(*csf), 1);
                    bw.put(u32::from(*off), 15);
                }
                bw.finish()
            }
            Extension::NonContiguous { repetition, rbg_size, rbg_mask, priority, symbol_mask } => {
                if *rbg_size > 7 || *rbg_mask > 0x0fff_ffff || *priority > 3 || *symbol_mask > 0x3fff {
                    return Err(CPlaneError::BadField("SE6"));
                }
                let mut b = Vec::with_capacity(6);
                b.push((u8::from(*repetition) << 7) | (rbg_size << 4) | (*rbg_mask >> 24) as u8);
                b.push((*rbg_mask >> 16) as u8);
                b.push((*rbg_mask >> 8) as u8);
                b.push(*rbg_mask as u8);
                b.push((priority << 6) | (*symbol_mask >> 8) as u8);
                b.push(*symbol_mask as u8);
                b
            }
            Extension::EaxcMask(m) => m.to_be_bytes().to_vec(),
            Extension::Regularization(r) => r.to_be_bytes().to_vec(),
            Extension::Dss(t) => vec![*t, 0],
            Extension::Raw { body, .. } => body.clone(),
        };
        let hdr_len = if uses_16bit_len(t) { 3 } else { 2 };
        let words = (hdr_len + body.len()).div_ceil(4);
        out.push(ef | t);
        if uses_16bit_len(t) {
            let w = u16::try_from(words).map_err(|_| CPlaneError::BadField("extLen"))?;
            out.extend_from_slice(&w.to_be_bytes());
        } else {
            out.push(u8::try_from(words).map_err(|_| CPlaneError::BadField("extLen"))?);
        }
        out.extend_from_slice(&body);
        out.resize(out.len() + (words * 4 - hdr_len - body.len()), 0);
    }
    Ok(())
}

/// Parse a chain of extensions starting at `off` (the first has been flagged by `ef`).
fn decode_extensions(app: &[u8], off: &mut usize) -> Result<Vec<Extension>, CPlaneError> {
    let mut v = Vec::new();
    loop {
        let b0 = *app.get(*off).ok_or(CPlaneError::Truncated)?;
        let more = b0 & 0x80 != 0;
        let t = b0 & 0x7f;
        let (len_words, hdr_len) = if uses_16bit_len(t) {
            let b = app.get(*off + 1..*off + 3).ok_or(CPlaneError::Truncated)?;
            (usize::from(u16::from_be_bytes([b[0], b[1]])), 3)
        } else {
            (usize::from(*app.get(*off + 1).ok_or(CPlaneError::Truncated)?), 2)
        };
        if len_words == 0 {
            return Err(CPlaneError::BadField("extLen is 0"));
        }
        let total = len_words * 4;
        let ext = app.get(*off..*off + total).ok_or(CPlaneError::Truncated)?;
        let body = &ext[hdr_len..];
        *off += total;
        v.push(match t {
            1 => {
                if body.is_empty() {
                    return Err(CPlaneError::Truncated);
                }
                Extension::Bfw { comp_hdr: CompHdr::from_byte(body[0])?, body: body[1..].to_vec() }
            }
            4 => {
                if body.len() < 2 {
                    return Err(CPlaneError::Truncated);
                }
                let v = u16::from_be_bytes([body[0], body[1]]);
                Extension::ModComp { csf: v >> 15 == 1, scaler: v & 0x7fff }
            }
            5 => {
                let bits = body.len() * 8;
                let mut n = bits / 28;
                let mut br = BitReader::new(body);
                let mut sets = Vec::new();
                for _ in 0..n {
                    let m = br.get(12)? as u16;
                    let c = br.get(1)? == 1;
                    let o = br.get(15)? as u16;
                    sets.push((m, c, o));
                }
                // 7.7.5.1: when extLen leaves room for exactly one more set than present, an all-zero last set is padding
                if bits % 28 == 0 && sets.last().is_some_and(|s| *s == (0, false, 0)) && n > 1 {
                    sets.pop();
                    n -= 1;
                }
                if n == 0 {
                    return Err(CPlaneError::Truncated);
                }
                Extension::ModCompAdditional { sets }
            }
            6 => {
                if body.len() < 6 {
                    return Err(CPlaneError::Truncated);
                }
                Extension::NonContiguous {
                    repetition: body[0] & 0x80 != 0,
                    rbg_size: (body[0] >> 4) & 0x07,
                    rbg_mask: (u32::from(body[0] & 0x0f) << 24) | (u32::from(body[1]) << 16) | (u32::from(body[2]) << 8) | u32::from(body[3]),
                    priority: body[4] >> 6,
                    symbol_mask: (u16::from(body[4] & 0x3f) << 8) | u16::from(body[5]),
                }
            }
            7 if body.len() >= 2 => Extension::EaxcMask(u16::from_be_bytes([body[0], body[1]])),
            8 if body.len() >= 2 => Extension::Regularization(u16::from_be_bytes([body[0], body[1]])),
            9 if !body.is_empty() => Extension::Dss(body[0]),
            7 | 8 | 9 => return Err(CPlaneError::Truncated),
            _ => Extension::Raw { ext_type: t, body: body.to_vec() },
        });
        if !more {
            return Ok(v);
        }
        if v.len() > 64 {
            return Err(CPlaneError::BadField("too many extensions"));
        }
    }
}

/// A data section description of Section Types 0, 1, 3 and 5.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Section {
    pub section_id: u16,
    pub rb: bool,
    pub sym_inc: bool,
    pub start_prbc: u16,
    pub num_prbc: u8,
    pub re_mask: u16,
    pub num_symbol: u8,
    /// `beamId` (ST1, ST3) or `ueId` (ST5); reserved zero in ST0.
    pub id: u16,
    /// ST3 `freqOffset`, signed 24-bit.
    pub freq_offset: i32,
    pub extensions: Vec<Extension>,
}

fn encode_section(kind: u8, s: &Section, out: &mut Vec<u8>) -> Result<(), CPlaneError> {
    if s.section_id > 0x0fff || s.start_prbc > 0x03ff || s.re_mask > 0x0fff || s.num_symbol > 0x0f || s.id > 0x7fff {
        return Err(CPlaneError::BadField("section field range"));
    }
    if kind == SECTION_TYPE_3 && !(-0x80_0000..=0x7f_ffff).contains(&s.freq_offset) {
        return Err(CPlaneError::BadField("freqOffset"));
    }
    if kind == SECTION_TYPE_0 && s.id != 0 {
        return Err(CPlaneError::BadField("reserved"));
    }
    out.push((s.section_id >> 4) as u8);
    out.push((((s.section_id & 0x0f) as u8) << 4) | (u8::from(s.rb) << 3) | (u8::from(s.sym_inc) << 2) | (s.start_prbc >> 8) as u8);
    out.push(s.start_prbc as u8);
    out.push(s.num_prbc);
    out.push((s.re_mask >> 4) as u8);
    out.push((((s.re_mask & 0x0f) as u8) << 4) | s.num_symbol);
    let ef = u8::from(!s.extensions.is_empty()) << 7;
    if kind == SECTION_TYPE_0 {
        out.push(ef);
        out.push(0);
    } else {
        out.push(ef | (s.id >> 8) as u8);
        out.push(s.id as u8);
    }
    if kind == SECTION_TYPE_3 {
        out.extend_from_slice(&((s.freq_offset as u32) & 0x00ff_ffff).to_be_bytes()[1..]);
        out.push(0);
    }
    encode_extensions(&s.extensions, out)
}

fn decode_section(kind: u8, app: &[u8], off: &mut usize) -> Result<Section, CPlaneError> {
    let len = if kind == SECTION_TYPE_3 { 12 } else { 8 };
    let b = app.get(*off..*off + len).ok_or(CPlaneError::Truncated)?;
    *off += len;
    let ef = b[6] & 0x80 != 0;
    let mut s = Section {
        section_id: (u16::from(b[0]) << 4) | u16::from(b[1] >> 4),
        rb: b[1] & 0x08 != 0,
        sym_inc: b[1] & 0x04 != 0,
        start_prbc: (u16::from(b[1] & 0x03) << 8) | u16::from(b[2]),
        num_prbc: b[3],
        re_mask: (u16::from(b[4]) << 4) | u16::from(b[5] >> 4),
        num_symbol: b[5] & 0x0f,
        id: if kind == SECTION_TYPE_0 { 0 } else { (u16::from(b[6] & 0x7f) << 8) | u16::from(b[7]) },
        freq_offset: 0,
        extensions: Vec::new(),
    };
    if kind == SECTION_TYPE_3 {
        let raw = (u32::from(b[8]) << 16) | (u32::from(b[9]) << 8) | u32::from(b[10]);
        s.freq_offset = if raw & 0x80_0000 != 0 { (raw | 0xff00_0000) as i32 } else { raw as i32 };
    }
    if ef {
        s.extensions = decode_extensions(app, off)?;
    }
    Ok(s)
}

/// Fields common to Section Types 0, 1, 3, 5 and 6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Common {
    pub direction: Direction,
    pub filter_index: u8,
    pub time: SymbolTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct St0 {
    pub common: Common,
    pub time_offset: u16,
    pub frame_structure: u8,
    pub cp_length: u16,
    pub sections: Vec<Section>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct St1 {
    pub common: Common,
    pub ud_comp_hdr: u8,
    pub sections: Vec<Section>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct St3 {
    pub common: Common,
    pub time_offset: u16,
    pub frame_structure: u8,
    pub cp_length: u16,
    pub ud_comp_hdr: u8,
    pub sections: Vec<Section>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct St5 {
    pub common: Common,
    pub ud_comp_hdr: u8,
    pub sections: Vec<Section>,
}

/// One UE's channel information in Section Type 6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UeChannelInfo {
    pub ue_id: u16,
    pub regularization_factor: u16,
    pub sym_inc: bool,
    pub start_prbc: u16,
    pub num_prbc: u8,
    /// Per PRB, one complex value per antenna (`ciIsample`/`ciQsample`), pre-compression integers.
    pub ci: Vec<Vec<(i32, i32)>>,
    pub extensions: Vec<Extension>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct St6 {
    pub common: Common,
    pub ci_comp_hdr: CompHdr,
    pub ues: Vec<UeChannelInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaaMessage {
    PdschReq { handle: u16, offset: u16, mode: u8, defer_factor: u8, backoff_counter: u16, mcot: u8 },
    DrsReq { handle: u16, offset: u16, mode: u8 },
    PdschRsp { handle: u16, result: u8, initial_partial_sf: bool, sf_status: bool, sfn_sf: u16 },
    DrsRsp { handle: u16, result: bool },
    BufferError { handle: u16, error: bool },
    CwConfigReq { handle: u16, harq_h: u8, tb_t: u8, mode: u8, traffic_class: u8 },
    CwConfigRsp { handle: u16, result: bool },
}

/// Section Type 7 (LAA). `direction` is 0 (uplink) for requests as sent by the O-DU in the spec's
/// field description; the time stamp only carries frame/subframe/slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct St7 {
    pub frame_id: u8,
    pub subframe_id: u8,
    pub slot_id: u8,
    pub message: LaaMessage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct St8 {
    pub direction: Direction,
    /// 4-bit `scs` field (replaces `filterIndex`).
    pub scs: u8,
    pub time: SymbolTime,
    pub ready: bool,
    pub acks: Vec<u16>,
    pub nacks: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct St9Section {
    pub section_id: u16,
    pub rb: bool,
    pub sym_inc: bool,
    pub start_prbu: u16,
    /// SINR values per PRB (`numSinrPerPrb` entries each), pre-compression signed integers.
    pub prbs: Vec<Vec<i32>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct St9 {
    pub filter_index: u8,
    pub time: SymbolTime,
    /// 3-bit `numSinrPerPrb` code (Table 7.5.2.19-1).
    pub num_sinr_per_prb: u8,
    pub sinr_slot_mask_id: u8,
    pub sections: Vec<St9Section>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CPlane {
    St0(St0),
    St1(St1),
    St3(St3),
    St5(St5),
    St6(St6),
    St7(St7),
    St8(St8),
    St9(St9),
}

/// Deployment configuration the wire format depends on (M-plane parameters).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ctx {
    /// Antennas per ST6 channel-information PRB (`ciIsample`/`ciQsample` pairs).
    pub st6_antennas: u16,
    /// `st6-4byte-alignment-required` (7.3.1).
    pub st6_align4: bool,
    /// ST9 `sinrCompParam`/`sinrValue` format (BFP or none; 14-bit BFP default of the dissector).
    pub sinr_hdr: CompHdr,
}

impl Default for Ctx {
    fn default() -> Self {
        Self { st6_antennas: 4, st6_align4: false, sinr_hdr: CompHdr::new(14, CompMethod::Bfp) }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CPlaneError {
    Ecpri(crate::ecpri::ParseError),
    NotRealTimeControl,
    Truncated,
    BadVersion,
    UnsupportedSectionType(u8),
    BadField(&'static str),
    Comp(CompError),
    TooLong,
}

impl From<CompError> for CPlaneError {
    fn from(e: CompError) -> Self {
        CPlaneError::Comp(e)
    }
}

fn dir_bit(d: Direction) -> u8 {
    u8::from(d == Direction::Downlink)
}

fn push_time(out: &mut Vec<u8>, dir: Direction, low4: u8, t: SymbolTime) -> Result<(), CPlaneError> {
    if t.subframe_id > 15 || t.slot_id > 63 || t.symbol_id > 63 || low4 > 15 {
        return Err(CPlaneError::BadField("time"));
    }
    out.push((dir_bit(dir) << 7) | (1 << 4) | low4);
    out.push(t.frame_id);
    out.push((t.subframe_id << 4) | (t.slot_id >> 2));
    out.push(((t.slot_id & 0x03) << 6) | t.symbol_id);
    Ok(())
}

fn read_time(a: &[u8]) -> Result<(Direction, u8, SymbolTime), CPlaneError> {
    if (a[0] >> 4) & 0x07 != 1 {
        return Err(CPlaneError::BadVersion);
    }
    Ok((
        if a[0] >> 7 == 1 { Direction::Downlink } else { Direction::Uplink },
        a[0] & 0x0f,
        SymbolTime { frame_id: a[1], subframe_id: a[2] >> 4, slot_id: ((a[2] & 0x0f) << 2) | (a[3] >> 6), symbol_id: a[3] & 0x3f },
    ))
}

/// Number of values per PRB for `numSinrPerPrb` (Table 7.5.2.19-1).
pub fn sinr_values_per_prb(code: u8) -> Option<usize> {
    Some(match code {
        0 => 1,
        1 => 2,
        2 => 3,
        3 => 4,
        4 => 6,
        5 => 12,
        _ => return None,
    })
}

fn pack_real_block(vals: &[i32], hdr: CompHdr) -> Result<Vec<u8>, CPlaneError> {
    let w = hdr.iq_width;
    let mut out = Vec::new();
    let mut bw = BitWriter::new();
    match hdr.method {
        CompMethod::None => {
            let lo = -(1i64 << (w - 1));
            let hi = (1i64 << (w - 1)) - 1;
            if vals.iter().any(|&v| i64::from(v) < lo || i64::from(v) > hi) {
                return Err(CPlaneError::BadField("sinrValue range"));
            }
            for &v in vals {
                bw.put_signed(v, w);
            }
        }
        CompMethod::Bfp => {
            // same algorithm as A.1.2 on real values
            let pairs: Vec<(i32, i32)> = vals.iter().map(|&v| (v, 0)).collect();
            let (e, codes) = crate::oran_compress::bfp_compress(&pairs, w);
            out.push(e);
            for (c, _) in codes {
                bw.put_signed(c, w);
            }
        }
        m => return Err(CPlaneError::Comp(CompError::UnsupportedMethod(m))),
    }
    out.extend_from_slice(&bw.finish());
    Ok(out)
}

fn unpack_real_block(data: &[u8], n: usize, hdr: CompHdr) -> Result<(Vec<i32>, usize), CPlaneError> {
    let w = hdr.iq_width;
    let (plen, exp) = match hdr.method {
        CompMethod::None => (0, 0u8),
        CompMethod::Bfp => (1, *data.first().ok_or(CPlaneError::Truncated)?),
        m => return Err(CPlaneError::Comp(CompError::UnsupportedMethod(m))),
    };
    if exp > 15 {
        return Err(CPlaneError::Comp(CompError::BadParam));
    }
    let nb = (n * usize::from(w)).div_ceil(8);
    let body = data.get(plen..plen + nb).ok_or(CPlaneError::Truncated)?;
    let mut br = BitReader::new(body);
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(br.get_signed(w)? << exp);
    }
    Ok((v, plen + nb))
}

fn laa_encode(m: &LaaMessage) -> Result<Vec<u8>, CPlaneError> {
    let mut b = Vec::new();
    let r = |c: bool, what: &'static str| if c { Err(CPlaneError::BadField(what)) } else { Ok(()) };
    match m {
        LaaMessage::PdschReq { handle, offset, mode, defer_factor, backoff_counter, mcot } => {
            r(*offset > 0x3ff || *mode > 3 || *defer_factor > 7 || *backoff_counter > 0x3ff || *mcot > 15, "LBT_PDSCH_REQ")?;
            b.push(2); // laaMsgType 0, laaMsgLen 2
            b.extend_from_slice(&handle.to_be_bytes());
            b.push((offset >> 2) as u8);
            b.push((((offset & 3) as u8) << 6) | (mode << 4) | defer_factor);
            b.push((backoff_counter >> 2) as u8);
            b.push((((backoff_counter & 3) as u8) << 6) | (mcot << 2));
            b.push(0);
        }
        LaaMessage::DrsReq { handle, offset, mode } => {
            r(*offset > 0x3ff || *mode > 3, "LBT_DRS_REQ")?;
            b.push(0x12); // laaMsgType 1, laaMsgLen 2
            b.extend_from_slice(&handle.to_be_bytes());
            b.push((offset >> 2) as u8);
            b.push((((offset & 3) as u8) << 6) | (mode << 4));
            b.resize(8, 0);
        }
        LaaMessage::PdschRsp { handle, result, initial_partial_sf, sf_status, sfn_sf } => {
            r(*result > 3 || *sfn_sf > 0xfff, "LBT_PDSCH_RSP")?;
            b.push(0x22);
            b.extend_from_slice(&handle.to_be_bytes());
            b.push((result << 6) | (u8::from(*initial_partial_sf) << 5) | (u8::from(*sf_status) << 4) | (sfn_sf >> 8) as u8);
            b.push(*sfn_sf as u8);
            b.extend_from_slice(&[0, 0, 0]);
        }
        LaaMessage::DrsRsp { handle, result } => {
            b.push(0x31);
            b.extend_from_slice(&handle.to_be_bytes());
            b.push(u8::from(*result) << 7);
        }
        LaaMessage::BufferError { handle, error } => {
            b.push(0x41);
            b.extend_from_slice(&handle.to_be_bytes());
            b.push(u8::from(*error) << 7);
        }
        LaaMessage::CwConfigReq { handle, harq_h, tb_t, mode, traffic_class } => {
            r(*mode > 3 || *traffic_class > 7, "LBT_CWCONFIG_REQ")?;
            b.push(0x52);
            b.extend_from_slice(&handle.to_be_bytes());
            b.push(*harq_h);
            b.push(*tb_t);
            b.push((mode << 6) | (traffic_class << 3));
            b.extend_from_slice(&[0, 0]);
        }
        LaaMessage::CwConfigRsp { handle, result } => {
            b.push(0x61);
            b.extend_from_slice(&handle.to_be_bytes());
            b.push(u8::from(*result) << 7);
        }
    }
    Ok(b)
}

fn laa_decode(b: &[u8]) -> Result<LaaMessage, CPlaneError> {
    let t = *b.first().ok_or(CPlaneError::Truncated)? >> 4;
    let words = usize::from(b[0] & 0x0f);
    let need = words * 4;
    if need == 0 || b.len() < need {
        return Err(CPlaneError::Truncated);
    }
    let b = &b[..need];
    let handle = |b: &[u8]| u16::from_be_bytes([b[1], b[2]]);
    Ok(match (t, words) {
        (0, 2) => LaaMessage::PdschReq {
            handle: handle(b),
            offset: (u16::from(b[3]) << 2) | u16::from(b[4] >> 6),
            mode: (b[4] >> 4) & 3,
            defer_factor: b[4] & 7,
            backoff_counter: (u16::from(b[5]) << 2) | u16::from(b[6] >> 6),
            mcot: (b[6] >> 2) & 0x0f,
        },
        (1, 2) => LaaMessage::DrsReq { handle: handle(b), offset: (u16::from(b[3]) << 2) | u16::from(b[4] >> 6), mode: (b[4] >> 4) & 3 },
        (2, 2) => LaaMessage::PdschRsp {
            handle: handle(b),
            result: b[3] >> 6,
            initial_partial_sf: b[3] & 0x20 != 0,
            sf_status: b[3] & 0x10 != 0,
            sfn_sf: (u16::from(b[3] & 0x0f) << 8) | u16::from(b[4]),
        },
        (3, 1) => LaaMessage::DrsRsp { handle: handle(b), result: b[3] & 0x80 != 0 },
        (4, 1) => LaaMessage::BufferError { handle: handle(b), error: b[3] & 0x80 != 0 },
        (5, 2) => LaaMessage::CwConfigReq { handle: handle(b), harq_h: b[3], tb_t: b[4], mode: b[5] >> 6, traffic_class: (b[5] >> 3) & 7 },
        (6, 1) => LaaMessage::CwConfigRsp { handle: handle(b), result: b[3] & 0x80 != 0 },
        _ => return Err(CPlaneError::BadField("laaMsgType/laaMsgLen")),
    })
}

/// Encode the application layer of a C-plane message.
pub fn encode_application(m: &CPlane, ctx: &Ctx) -> Result<Vec<u8>, CPlaneError> {
    let mut a = Vec::new();
    match m {
        CPlane::St0(s) => {
            push_time(&mut a, s.common.direction, s.common.filter_index, s.common.time)?;
            a.push(u8::try_from(s.sections.len()).map_err(|_| CPlaneError::BadField("numberOfsections"))?);
            a.push(SECTION_TYPE_0);
            a.extend_from_slice(&s.time_offset.to_be_bytes());
            a.push(s.frame_structure);
            a.extend_from_slice(&s.cp_length.to_be_bytes());
            a.push(0);
            for x in &s.sections {
                encode_section(SECTION_TYPE_0, x, &mut a)?;
            }
        }
        CPlane::St1(s) => {
            push_time(&mut a, s.common.direction, s.common.filter_index, s.common.time)?;
            a.push(u8::try_from(s.sections.len()).map_err(|_| CPlaneError::BadField("numberOfsections"))?);
            a.push(SECTION_TYPE_1);
            a.push(s.ud_comp_hdr);
            a.push(0);
            for x in &s.sections {
                encode_section(SECTION_TYPE_1, x, &mut a)?;
            }
        }
        CPlane::St3(s) => {
            push_time(&mut a, s.common.direction, s.common.filter_index, s.common.time)?;
            a.push(u8::try_from(s.sections.len()).map_err(|_| CPlaneError::BadField("numberOfsections"))?);
            a.push(SECTION_TYPE_3);
            a.extend_from_slice(&s.time_offset.to_be_bytes());
            a.push(s.frame_structure);
            a.extend_from_slice(&s.cp_length.to_be_bytes());
            a.push(s.ud_comp_hdr);
            for x in &s.sections {
                encode_section(SECTION_TYPE_3, x, &mut a)?;
            }
        }
        CPlane::St5(s) => {
            push_time(&mut a, s.common.direction, s.common.filter_index, s.common.time)?;
            a.push(u8::try_from(s.sections.len()).map_err(|_| CPlaneError::BadField("numberOfsections"))?);
            a.push(SECTION_TYPE_5);
            a.push(s.ud_comp_hdr);
            a.push(0);
            for x in &s.sections {
                encode_section(SECTION_TYPE_5, x, &mut a)?;
            }
        }
        CPlane::St6(s) => {
            push_time(&mut a, s.common.direction, s.common.filter_index, s.common.time)?;
            let n = u8::try_from(s.ues.len()).map_err(|_| CPlaneError::BadField("numberOfUEs"))?;
            a.push(n); // numberOfsections
            a.push(SECTION_TYPE_6);
            a.push(n); // numberOfUEs
            a.push(s.ci_comp_hdr.to_byte_checked()?);
            for ue in &s.ues {
                if ue.ue_id > 0x7fff || ue.start_prbc > 0x03ff || usize::from(ue.num_prbc) != ue.ci.len() {
                    return Err(CPlaneError::BadField("ST6 UE"));
                }
                let ef = u8::from(!ue.extensions.is_empty()) << 7;
                a.push(ef | (ue.ue_id >> 8) as u8);
                a.push(ue.ue_id as u8);
                a.extend_from_slice(&ue.regularization_factor.to_be_bytes());
                a.push((u8::from(ue.sym_inc) << 2) | (ue.start_prbc >> 8) as u8); // reserved(4) rb=0 symInc startPrbc[9:8]
                a.push(ue.start_prbc as u8);
                a.push(ue.num_prbc);
                for prb in &ue.ci {
                    if prb.len() != usize::from(ctx.st6_antennas) {
                        return Err(CPlaneError::BadField("ST6 antenna count"));
                    }
                    compress_block(s.ci_comp_hdr, prb, &mut a)?;
                }
                if ctx.st6_align4 {
                    while a.len() % 4 != 0 {
                        a.push(0);
                    }
                }
                encode_extensions(&ue.extensions, &mut a)?;
            }
        }
        CPlane::St7(s) => {
            if s.subframe_id > 15 || s.slot_id > 63 {
                return Err(CPlaneError::BadField("time"));
            }
            a.push(1 << 4); // dataDirection 0, payloadVersion 1, reserved
            a.push(s.frame_id);
            a.push((s.subframe_id << 4) | (s.slot_id >> 2));
            a.push((s.slot_id & 3) << 6);
            a.push(0);
            a.push(SECTION_TYPE_7);
            a.extend_from_slice(&[0, 0]);
            a.extend_from_slice(&laa_encode(&s.message)?);
        }
        CPlane::St8(s) => {
            if s.scs > 15 || s.acks.len() > 255 || s.nacks.len() > 255 {
                return Err(CPlaneError::BadField("ST8"));
            }
            push_time(&mut a, s.direction, s.scs, s.time)?;
            a.push(u8::from(s.ready));
            a.push(SECTION_TYPE_8);
            a.push(s.acks.len() as u8);
            a.push(s.nacks.len() as u8);
            for id in s.acks.iter().chain(&s.nacks) {
                a.extend_from_slice(&id.to_be_bytes());
            }
        }
        CPlane::St9(s) => {
            let per = sinr_values_per_prb(s.num_sinr_per_prb).ok_or(CPlaneError::BadField("numSinrPerPrb"))?;
            if s.sinr_slot_mask_id > 31 {
                return Err(CPlaneError::BadField("oruControlSinrSlotMaskId"));
            }
            push_time(&mut a, Direction::Uplink, s.filter_index, s.time)?;
            a.push(u8::try_from(s.sections.len()).map_err(|_| CPlaneError::BadField("numberOfsections"))?);
            a.push(SECTION_TYPE_9);
            a.push((s.num_sinr_per_prb << 5) | s.sinr_slot_mask_id);
            a.push(0);
            for sec in &s.sections {
                if sec.section_id > 0x0fff || sec.start_prbu > 0x03ff || sec.prbs.len() > 255 {
                    return Err(CPlaneError::BadField("ST9 section"));
                }
                a.push((sec.section_id >> 4) as u8);
                a.push((((sec.section_id & 0x0f) as u8) << 4) | (u8::from(sec.rb) << 3) | (u8::from(sec.sym_inc) << 2) | (sec.start_prbu >> 8) as u8);
                a.push(sec.start_prbu as u8);
                a.push(sec.prbs.len() as u8);
                for prb in &sec.prbs {
                    if prb.len() != per {
                        return Err(CPlaneError::BadField("SINR values per PRB"));
                    }
                    a.extend_from_slice(&pack_real_block(prb, ctx.sinr_hdr)?);
                }
            }
        }
    }
    // 4-byte alignment of the application layer (7.3.1); ST9 is 1-byte aligned
    if !matches!(m, CPlane::St9(_)) && !matches!(m, CPlane::St6(_)) {
        while a.len() % 4 != 0 {
            a.push(0);
        }
    }
    Ok(a)
}

pub fn decode_application(app: &[u8], ctx: &Ctx) -> Result<CPlane, CPlaneError> {
    if app.len() < 6 {
        return Err(CPlaneError::Truncated);
    }
    let st = app[5];
    let n_sections = usize::from(app[4]);
    let mut off;
    match st {
        SECTION_TYPE_0 | SECTION_TYPE_1 | SECTION_TYPE_3 | SECTION_TYPE_5 => {
            let (direction, filter_index, time) = read_time(app)?;
            let common = Common { direction, filter_index, time };
            let hdr_len = match st {
                SECTION_TYPE_0 => 12,
                SECTION_TYPE_3 => 12,
                _ => 8,
            };
            if app.len() < hdr_len {
                return Err(CPlaneError::Truncated);
            }
            off = hdr_len;
            let mut sections = Vec::new();
            for _ in 0..n_sections {
                sections.push(decode_section(st, app, &mut off)?);
            }
            Ok(match st {
                SECTION_TYPE_0 => CPlane::St0(St0 { common, time_offset: u16::from_be_bytes([app[6], app[7]]), frame_structure: app[8], cp_length: u16::from_be_bytes([app[9], app[10]]), sections }),
                SECTION_TYPE_1 => CPlane::St1(St1 { common, ud_comp_hdr: app[6], sections }),
                SECTION_TYPE_3 => CPlane::St3(St3 { common, time_offset: u16::from_be_bytes([app[6], app[7]]), frame_structure: app[8], cp_length: u16::from_be_bytes([app[9], app[10]]), ud_comp_hdr: app[11], sections }),
                _ => CPlane::St5(St5 { common, ud_comp_hdr: app[6], sections }),
            })
        }
        SECTION_TYPE_6 => {
            if app.len() < 8 {
                return Err(CPlaneError::Truncated);
            }
            let (direction, filter_index, time) = read_time(app)?;
            let n_ues = usize::from(app[6]);
            let hdr = CompHdr::from_byte(app[7])?;
            let n_ant = usize::from(ctx.st6_antennas);
            if n_ant == 0 {
                return Err(CPlaneError::BadField("st6_antennas"));
            }
            off = 8;
            let mut ues = Vec::new();
            for _ in 0..n_ues {
                let b = app.get(off..off + 7).ok_or(CPlaneError::Truncated)?;
                off += 7;
                let ef = b[0] & 0x80 != 0;
                let num_prbc = b[6];
                let mut ci = Vec::new();
                for _ in 0..num_prbc {
                    let (s, used) = decompress_block(hdr, app.get(off..).ok_or(CPlaneError::Truncated)?, n_ant)?;
                    ci.push(s);
                    off += used;
                }
                if ctx.st6_align4 {
                    while off % 4 != 0 {
                        off += 1;
                    }
                    if off > app.len() {
                        return Err(CPlaneError::Truncated);
                    }
                }
                let extensions = if ef { decode_extensions(app, &mut off)? } else { Vec::new() };
                ues.push(UeChannelInfo {
                    ue_id: (u16::from(b[0] & 0x7f) << 8) | u16::from(b[1]),
                    regularization_factor: u16::from_be_bytes([b[2], b[3]]),
                    sym_inc: b[4] & 0x04 != 0,
                    start_prbc: (u16::from(b[4] & 0x03) << 8) | u16::from(b[5]),
                    num_prbc,
                    ci,
                    extensions,
                });
            }
            Ok(CPlane::St6(St6 { common: Common { direction, filter_index, time }, ci_comp_hdr: hdr, ues }))
        }
        SECTION_TYPE_7 => {
            if app.len() < 12 {
                return Err(CPlaneError::Truncated);
            }
            if (app[0] >> 4) & 7 != 1 {
                return Err(CPlaneError::BadVersion);
            }
            Ok(CPlane::St7(St7 { frame_id: app[1], subframe_id: app[2] >> 4, slot_id: ((app[2] & 0x0f) << 2) | (app[3] >> 6), message: laa_decode(&app[8..])? }))
        }
        SECTION_TYPE_8 => {
            if app.len() < 8 {
                return Err(CPlaneError::Truncated);
            }
            let (direction, scs, time) = read_time(app)?;
            let na = usize::from(app[6]);
            let nn = usize::from(app[7]);
            let ids = app.get(8..8 + 2 * (na + nn)).ok_or(CPlaneError::Truncated)?;
            let v: Vec<u16> = ids.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            Ok(CPlane::St8(St8 { direction, scs, time, ready: app[4] & 1 != 0, acks: v[..na].to_vec(), nacks: v[na..].to_vec() }))
        }
        SECTION_TYPE_9 => {
            if app.len() < 8 {
                return Err(CPlaneError::Truncated);
            }
            let (_, filter_index, time) = read_time(app)?;
            let code = app[6] >> 5;
            let per = sinr_values_per_prb(code).ok_or(CPlaneError::BadField("numSinrPerPrb"))?;
            off = 8;
            let mut sections = Vec::new();
            for _ in 0..n_sections {
                let b = app.get(off..off + 4).ok_or(CPlaneError::Truncated)?;
                off += 4;
                let n_prb = usize::from(b[3]);
                let mut prbs = Vec::new();
                for _ in 0..n_prb {
                    let (vals, used) = unpack_real_block(app.get(off..).ok_or(CPlaneError::Truncated)?, per, ctx.sinr_hdr)?;
                    prbs.push(vals);
                    off += used;
                }
                sections.push(St9Section {
                    section_id: (u16::from(b[0]) << 4) | u16::from(b[1] >> 4),
                    rb: b[1] & 0x08 != 0,
                    sym_inc: b[1] & 0x04 != 0,
                    start_prbu: (u16::from(b[1] & 0x03) << 8) | u16::from(b[2]),
                    prbs,
                });
            }
            Ok(CPlane::St9(St9 { filter_index, time, num_sinr_per_prb: code, sinr_slot_mask_id: app[6] & 0x1f, sections }))
        }
        t => Err(CPlaneError::UnsupportedSectionType(t)),
    }
}

/// Encode one eCPRI type 2 PDU (transport header: eAxC id, sequence id, E bit set, subsequence 0).
pub fn encode_cplane(eaxc_id: u16, seq_id: u8, m: &CPlane, ctx: &Ctx) -> Result<Vec<u8>, CPlaneError> {
    let app = encode_application(m, ctx)?;
    let mut payload = Vec::with_capacity(4 + app.len());
    payload.extend_from_slice(&eaxc_id.to_be_bytes());
    payload.extend_from_slice(&((u16::from(seq_id) << 8) | 0x80).to_be_bytes());
    payload.extend_from_slice(&app);
    if payload.len() > usize::from(u16::MAX) {
        return Err(CPlaneError::TooLong);
    }
    crate::ecpri::encode_pdu(&[crate::ecpri::Message { message_type: 2, payload: &payload }]).map_err(|_| CPlaneError::TooLong)
}

pub fn decode_cplane(pdu: &[u8], ctx: &Ctx) -> Result<(u16, u8, CPlane), CPlaneError> {
    let msgs = crate::ecpri::parse_pdu(pdu).map_err(CPlaneError::Ecpri)?;
    let m = msgs.first().ok_or(CPlaneError::NotRealTimeControl)?;
    if m.message_type != 2 || m.payload.len() < 4 {
        return Err(CPlaneError::NotRealTimeControl);
    }
    let eaxc = u16::from_be_bytes([m.payload[0], m.payload[1]]);
    Ok((eaxc, m.payload[2], decode_application(&m.payload[4..], ctx)?))
}

/// SE 7 matching (7.7.7.2): does a C-plane message addressed to `message_eaxc` with `mask`
/// apply to the configured `candidate` eAxC id? Only bits set in the mask are compared.
pub fn eaxc_mask_matches(mask: u16, message_eaxc: u16, candidate: u16) -> bool {
    (message_eaxc ^ candidate) & mask == 0
}

/// Frame number from GPS seconds (clause 11.7.2): `floor((gps - beta*0.01 - alpha/(1.2288e9)) / 0.01) mod 1024`
/// with `alpha` in units of 1/1.2288 ns and `beta` in units of 10 ms.
pub fn frame_number_from_gps(gps_seconds: f64, alpha: u32, beta: i16) -> u16 {
    let t = gps_seconds - f64::from(beta) * 0.01 - f64::from(alpha) / 1.2288e9;
    ((t / 0.01).floor() as i64).rem_euclid(1024) as u16
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
