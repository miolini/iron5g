//! Generic 5GS NAS message/IE engine and typed information-element codecs.
//!
//! Scope: TS 24.007 V19.x clause 11.2 (L3 message and IE formats: V, LV, LV-E,
//! TV, TLV, TLV-E, half-octet type 1 IEs) and TS 24.501 V20.1.0 clause 9
//! (message organisation, 9.11 IE coding). Every 5GMM message (`nas_mm`) and
//! 5GSM message (`nas_sm`) is described by a static [`MsgDef`] table of
//! [`IeDef`] rows (name, IEI, format, M/O); one engine encodes and decodes all
//! of them. Typed codecs are provided for the IEs the procedures need
//! (mobile identity, S-NSSAI/NSSAI, TAI list, DNN, Session-AMBR, QoS rules,
//! QoS flow descriptions, GPRS timers, causes).
//!
//! Decoder rules (documented choices, see `PROGRESS.md` open questions):
//! * Optional IEs are accepted in any order; a repeated IEI keeps the first
//!   occurrence (TS 24.501 7.7.x "handle only the first").
//! * An unknown IEI is skipped and returned in [`NasMessage::unknown`]. The
//!   skip length follows the 24.007 IEI classes: IEI bit 8 set = one octet
//!   (type 1/2), IEI `0x70..=0x7F` = TLV-E, other = TLV.
//! * Truncation or a bad length anywhere, or a missing mandatory IE, maps to
//!   5GMM/5GSM cause #96 "invalid mandatory information"; an unknown message
//!   type maps to #97 ([`NasError::cause`]).
//! * Per-IE minimum/maximum content length from the clause 8 tables is not
//!   enforced beyond what the wire format can carry (the spec text is not
//!   available offline; tracked as an open question).

#[allow(unused_imports)]
use crate::prelude::*;

// ---------------------------------------------------------------------------
// Constants

/// 5GS mobility management extended protocol discriminator (TS 24.007 11.2.3.1.1A).
pub const EPD_5GMM: u8 = 0x7e;
/// 5GS session management extended protocol discriminator.
pub const EPD_5GSM: u8 = 0x2e;

/// Typed UE security capability IE (TS 24.501 §9.11.3.54): 5G-EA0..7, 5G-IA0..7, optional EPS EEA/EIA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UeSecurityCapability {
    pub ea_bits: u8,
    pub ia_bits: u8,
    pub eps_eea_eia: Option<(u8, u8)>,
}

impl UeSecurityCapability {
    pub fn encode(self) -> Vec<u8> {
        let mut out = vec![self.ea_bits, self.ia_bits];
        if let Some((eea, eia)) = self.eps_eea_eia {
            out.push(eea);
            out.push(eia);
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, NasError> {
        if b.len() < 2 {
            return Err(NasError::Truncated);
        }
        let eps_eea_eia = if b.len() >= 4 { Some((b[2], b[3])) } else { None };
        Ok(Self { ea_bits: b[0], ia_bits: b[1], eps_eea_eia })
    }
}

/// Typed PDU session reactivation result / status bitmap (TS 24.501 §9.11.3.42 / §9.11.3.44): PSI 0..=15.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PduSessionBitmap(pub u16);

impl PduSessionBitmap {
    pub fn set(&mut self, psi: u8) {
        if psi < 16 {
            self.0 |= 1u16 << psi;
        }
    }
    pub fn contains(self, psi: u8) -> bool {
        psi < 16 && ((self.0 >> psi) & 1) != 0
    }
    pub fn encode(self) -> [u8; 2] {
        self.0.to_le_bytes()
    }
    pub fn decode(b: &[u8]) -> Result<Self, NasError> {
        if b.len() < 2 {
            return Err(NasError::Truncated);
        }
        Ok(Self(u16::from_le_bytes([b[0], b[1]])))
    }
}

/// Security header types (TS 24.501 9.3, table 9.3.1).
pub const SEC_PLAIN: u8 = 0;
pub const SEC_INTEGRITY: u8 = 1;
pub const SEC_INTEGRITY_CIPHERED: u8 = 2;
pub const SEC_INTEGRITY_NEW_CTX: u8 = 3;
pub const SEC_INTEGRITY_CIPHERED_NEW_CTX: u8 = 4;

// ---------------------------------------------------------------------------
// Engine types

/// IE format (TS 24.007 11.2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fmt {
    /// Mandatory fixed-length value of n octets (format V).
    V(u8),
    /// Mandatory half octet (format V, type 1). Consecutive halves pack into
    /// one octet, the first listed in bits 1-4.
    Half,
    /// Mandatory length + value, 1-octet length (LV).
    Lv,
    /// Mandatory length + value, 2-octet length (LV-E).
    LvE,
    /// Optional IEI + fixed n content octets (TV).
    Tv(u8),
    /// Optional type 1 IE: IEI in bits 8-5, value in bits 4-1 (TV, half).
    /// The table stores the IEI as `nibble << 4`.
    TvHalf,
    /// Optional IEI + 1-octet length + value (TLV).
    Tlv,
    /// Optional IEI + 2-octet length + value (TLV-E).
    TlvE,
}

/// One row of a message definition table.
#[derive(Debug, Clone, Copy)]
pub struct IeDef {
    /// IEI (0 for mandatory IEs; `nibble << 4` for [`Fmt::TvHalf`]).
    pub iei: u8,
    pub name: &'static str,
    pub fmt: Fmt,
    pub mandatory: bool,
}

/// Mandatory IE row.
pub const fn m(name: &'static str, fmt: Fmt) -> IeDef {
    IeDef { iei: 0, name, fmt, mandatory: true }
}

/// Optional/conditional IE row.
pub const fn o(iei: u8, name: &'static str, fmt: Fmt) -> IeDef {
    IeDef { iei, name, fmt, mandatory: false }
}

/// A message type with its IE table.
#[derive(Debug, Clone, Copy)]
pub struct MsgDef {
    pub msg_type: u8,
    pub name: &'static str,
    pub ies: &'static [IeDef],
}

/// Decode/encode error. [`NasError::cause`] gives the reject/status cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NasError {
    Truncated,
    UnknownEpd(u8),
    BadSecurityHeader(u8),
    UnknownMessageType(u8),
    MissingMandatory(&'static str),
    BadLength(&'static str),
    InvalidIe(&'static str),
    UnknownIeName(String),
    /// Unknown IEI or out-of-sequence IE encoded as "comprehension required" (TS 24.007 11.2.6,
    /// TS 24.501 7.5.1 b/c): the message is rejected with cause #96.
    ComprehensionRequired(u8),
}

impl NasError {
    /// 5GMM/5GSM cause to report for this error (TS 24.501 table 9.11.3.2.1 /
    /// 9.11.4.2.1): #97 for an unknown message type, #96 for malformed or
    /// missing mandatory content. `None` for an unknown EPD: the message is
    /// ignored (TS 24.501 7.2).
    pub fn cause(&self) -> Option<u8> {
        match self {
            NasError::UnknownEpd(_) => None,
            NasError::UnknownMessageType(_) => Some(CAUSE_MSG_TYPE_NONEXISTENT),
            NasError::UnknownIeName(_) => Some(CAUSE_PROTOCOL_ERROR),
            _ => Some(CAUSE_INVALID_MANDATORY_INFO),
        }
    }
}

/// A decoded (or to-be-encoded) IE value: content octets only, without IEI or
/// length. Half-octet IEs hold one byte < 16.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IeValue {
    pub name: &'static str,
    pub value: Vec<u8>,
}

/// An IE skipped as unknown on decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownIe {
    pub iei: u8,
    pub value: Vec<u8>,
}

/// Why a known optional IE was dropped on decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreReason {
    /// Content length outside the clause 8 Length column: "syntactically incorrect optional IE is treated as
    /// not present" (TS 24.501 7.7.1).
    BadLength,
    /// IEI appears after an IE that follows it in the message table (TS 24.501 7.6.2).
    OutOfSequence,
}

/// A known optional IE that the decoder consumed but dropped (see [`IgnoreReason`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredIe {
    pub iei: u8,
    pub name: &'static str,
    pub reason: IgnoreReason,
}

/// A plain 5GMM or 5GSM message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NasMessage {
    pub epd: u8,
    /// PDU session identity (5GSM only).
    pub pdu_session_id: u8,
    /// Procedure transaction identity (5GSM only).
    pub pti: u8,
    pub msg_type: u8,
    pub ies: Vec<IeValue>,
    pub unknown: Vec<UnknownIe>,
    /// Known optional IEs dropped by the decoder (always empty for a message built by the caller).
    pub ignored: Vec<IgnoredIe>,
}

impl NasMessage {
    pub fn mm(msg_type: u8) -> Self {
        NasMessage { epd: EPD_5GMM, pdu_session_id: 0, pti: 0, msg_type, ies: Vec::new(), unknown: Vec::new(), ignored: Vec::new() }
    }

    pub fn sm(msg_type: u8, pdu_session_id: u8, pti: u8) -> Self {
        NasMessage { epd: EPD_5GSM, pdu_session_id, pti, msg_type, ies: Vec::new(), unknown: Vec::new(), ignored: Vec::new() }
    }

    /// Set (or replace) an IE by its table name; the name is validated on encode.
    pub fn with(mut self, name: &'static str, value: &[u8]) -> Self {
        self.set(name, value);
        self
    }

    pub fn set(&mut self, name: &'static str, value: &[u8]) {
        if let Some(ie) = self.ies.iter_mut().find(|i| i.name == name) {
            ie.value = value.to_vec();
        } else {
            self.ies.push(IeValue { name, value: value.to_vec() });
        }
    }

    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.ies.iter().find(|i| i.name == name).map(|i| i.value.as_slice())
    }

    pub fn def(&self) -> Option<&'static MsgDef> {
        lookup(self.epd, self.msg_type)
    }

    pub fn encode(&self) -> Result<Vec<u8>, NasError> {
        encode_message(self)
    }
}

/// Table lookup by EPD and message type.
pub fn lookup(epd: u8, msg_type: u8) -> Option<&'static MsgDef> {
    let t: &[MsgDef] = match epd {
        EPD_5GMM => &crate::nas_mm::MM_MESSAGES,
        EPD_5GSM => &crate::nas_sm::SM_MESSAGES,
        _ => return None,
    };
    t.iter().find(|d| d.msg_type == msg_type)
}

// ---------------------------------------------------------------------------
// Encoder

fn put_len(out: &mut Vec<u8>, name: &'static str, len: usize, ext: bool) -> Result<(), NasError> {
    if ext {
        let l = u16::try_from(len).map_err(|_| NasError::BadLength(name))?;
        out.extend_from_slice(&l.to_be_bytes());
    } else {
        out.push(u8::try_from(len).map_err(|_| NasError::BadLength(name))?);
    }
    Ok(())
}

/// Encode a plain message (security header type 0 for 5GMM).
pub fn encode_message(msg: &NasMessage) -> Result<Vec<u8>, NasError> {
    let def = lookup(msg.epd, msg.msg_type).ok_or(NasError::UnknownMessageType(msg.msg_type))?;
    for ie in &msg.ies {
        if !def.ies.iter().any(|d| d.name == ie.name) {
            return Err(NasError::UnknownIeName(ie.name.to_string()));
        }
    }
    let mut out = Vec::new();
    out.push(msg.epd);
    if msg.epd == EPD_5GMM {
        out.push(SEC_PLAIN);
    } else {
        out.push(msg.pdu_session_id);
        out.push(msg.pti);
    }
    out.push(msg.msg_type);
    let mut half: Option<u8> = None;
    for d in def.ies.iter().filter(|d| d.mandatory) {
        // A spare half octet needs no caller input; it is coded as 0.
        let v = match msg.get(d.name) {
            Some(v) => v,
            None if d.name == "Spare half octet" => &[0u8][..],
            None => return Err(NasError::MissingMandatory(d.name)),
        };
        match d.fmt {
            Fmt::Half => {
                if v.len() != 1 || v[0] > 0x0f {
                    return Err(NasError::BadLength(d.name));
                }
                match half.take() {
                    None => half = Some(v[0]),
                    Some(lo) => out.push(lo | (v[0] << 4)),
                }
            }
            Fmt::V(n) => {
                if v.len() != n as usize {
                    return Err(NasError::BadLength(d.name));
                }
                out.extend_from_slice(v);
            }
            Fmt::Lv => {
                put_len(&mut out, d.name, v.len(), false)?;
                out.extend_from_slice(v);
            }
            Fmt::LvE => {
                put_len(&mut out, d.name, v.len(), true)?;
                out.extend_from_slice(v);
            }
            _ => return Err(NasError::InvalidIe(d.name)),
        }
    }
    if let Some(lo) = half {
        out.push(lo);
    }
    for d in def.ies.iter().filter(|d| !d.mandatory) {
        let Some(v) = msg.get(d.name) else { continue };
        match d.fmt {
            Fmt::TvHalf => {
                if v.len() != 1 || v[0] > 0x0f {
                    return Err(NasError::BadLength(d.name));
                }
                out.push(d.iei | v[0]);
            }
            Fmt::Tv(n) => {
                if v.len() != n as usize {
                    return Err(NasError::BadLength(d.name));
                }
                out.push(d.iei);
                out.extend_from_slice(v);
            }
            Fmt::Tlv => {
                out.push(d.iei);
                put_len(&mut out, d.name, v.len(), false)?;
                out.extend_from_slice(v);
            }
            Fmt::TlvE => {
                out.push(d.iei);
                put_len(&mut out, d.name, v.len(), true)?;
                out.extend_from_slice(v);
            }
            _ => return Err(NasError::InvalidIe(d.name)),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Decoder

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    fn left(&self) -> usize {
        self.b.len() - self.p
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], NasError> {
        if self.left() < n {
            return Err(NasError::Truncated);
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, NasError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<usize, NasError> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]) as usize)
    }
}

/// Decode a plain 5GMM (EPD 0x7e, security header type 0) or 5GSM message.
pub fn decode_message(buf: &[u8]) -> Result<NasMessage, NasError> {
    decode_message_opts(buf, true)
}

/// [`decode_message`] with the per-IE Length-column limits of `nas_len` switched on or off. Off exists for the
/// Wireshark oracle tests, whose samples are the shortest content the dissector accepts, not the spec minimum.
pub fn decode_message_opts(buf: &[u8], enforce_lengths: bool) -> Result<NasMessage, NasError> {
    let mut r = Rd { b: buf, p: 0 };
    let epd = r.u8()?;
    let (pdu_session_id, pti);
    match epd {
        EPD_5GMM => {
            let sec = r.u8()?;
            if sec & 0x0f != SEC_PLAIN {
                return Err(NasError::BadSecurityHeader(sec & 0x0f));
            }
            pdu_session_id = 0;
            pti = 0;
        }
        EPD_5GSM => {
            pdu_session_id = r.u8()?;
            pti = r.u8()?;
        }
        e => return Err(NasError::UnknownEpd(e)),
    }
    let msg_type = r.u8()?;
    let def = lookup(epd, msg_type).ok_or(NasError::UnknownMessageType(msg_type))?;
    let mut msg = NasMessage { epd, pdu_session_id, pti, msg_type, ies: Vec::new(), unknown: Vec::new(), ignored: Vec::new() };
    let lens = crate::nas_len::lengths(epd, msg_type).filter(|l| enforce_lengths && l.len() == def.ies.len());
    let mut half_lo: Option<u8> = None; // low nibble of the octet being unpacked
    let mut half_pending = false;
    let lim = |i: usize| lens.map(|l| l[i]).unwrap_or((0, u32::MAX));
    let in_range = |i: usize, n: usize| {
        let (lo, hi) = lim(i);
        n as u64 >= u64::from(lo) && n as u64 <= u64::from(hi)
    };
    for (ri, d) in def.ies.iter().enumerate().filter(|(_, d)| d.mandatory) {
        match d.fmt {
            Fmt::Half => {
                let v = if half_pending {
                    half_pending = false;
                    half_lo.take().unwrap_or(0)
                } else {
                    let b = r.u8().map_err(|_| NasError::MissingMandatory(d.name))?;
                    half_lo = Some(b >> 4);
                    half_pending = true;
                    b & 0x0f
                };
                msg.ies.push(IeValue { name: d.name, value: vec![v] });
            }
            Fmt::V(n) => {
                let v = r.take(n as usize).map_err(|_| NasError::MissingMandatory(d.name))?;
                msg.ies.push(IeValue { name: d.name, value: v.to_vec() });
            }
            Fmt::Lv => {
                let l = r.u8().map_err(|_| NasError::MissingMandatory(d.name))? as usize;
                let v = r.take(l).map_err(|_| NasError::BadLength(d.name))?;
                if !in_range(ri, l) {
                    return Err(NasError::BadLength(d.name));
                }
                msg.ies.push(IeValue { name: d.name, value: v.to_vec() });
            }
            Fmt::LvE => {
                let l = r.u16().map_err(|_| NasError::MissingMandatory(d.name))?;
                let v = r.take(l).map_err(|_| NasError::BadLength(d.name))?;
                if !in_range(ri, l) {
                    return Err(NasError::BadLength(d.name));
                }
                msg.ies.push(IeValue { name: d.name, value: v.to_vec() });
            }
            _ => return Err(NasError::InvalidIe(d.name)),
        }
    }
    let opts: Vec<(usize, &IeDef)> = def.ies.iter().enumerate().filter(|(_, d)| !d.mandatory).collect();
    let mut last_idx: Option<usize> = None;
    while r.left() > 0 {
        let b = r.u8()?;
        let hit = opts.iter().find(|(_, d)| match d.fmt {
            Fmt::TvHalf => b & 0xf0 == d.iei,
            _ => b == d.iei,
        });
        match hit {
            Some(&(ri, d)) => {
                let v: Vec<u8> = match d.fmt {
                    Fmt::TvHalf => vec![b & 0x0f],
                    Fmt::Tv(n) => r.take(n as usize).map_err(|_| NasError::BadLength(d.name))?.to_vec(),
                    Fmt::Tlv => {
                        let l = r.u8()? as usize;
                        r.take(l).map_err(|_| NasError::BadLength(d.name))?.to_vec()
                    }
                    Fmt::TlvE => {
                        let l = r.u16()?;
                        r.take(l).map_err(|_| NasError::BadLength(d.name))?.to_vec()
                    }
                    _ => return Err(NasError::InvalidIe(d.name)),
                };
                let iei = if d.fmt == Fmt::TvHalf { d.iei } else { b };
                if !matches!(d.fmt, Fmt::TvHalf) && !in_range(ri, v.len()) {
                    // 7.7.1: a syntactically incorrect optional IE is treated as not present.
                    msg.ignored.push(IgnoredIe { iei, name: d.name, reason: IgnoreReason::BadLength });
                    continue;
                }
                if last_idx.is_some_and(|l| ri < l) {
                    // 7.6.2: out-of-sequence IEs (none of the table IEIs is "comprehension required") are ignored.
                    msg.ignored.push(IgnoredIe { iei, name: d.name, reason: IgnoreReason::OutOfSequence });
                    continue;
                }
                last_idx = Some(last_idx.map_or(ri, |l| l.max(ri)));
                if !msg.ies.iter().any(|i| i.name == d.name) {
                    msg.ies.push(IeValue { name: d.name, value: v });
                }
            }
            None => {
                let value = if b & 0x80 != 0 {
                    vec![b & 0x0f]
                } else if (0x70..=0x7f).contains(&b) {
                    let l = r.u16()?;
                    r.take(l).map_err(|_| NasError::Truncated)?.to_vec()
                } else {
                    let l = r.u8()? as usize;
                    r.take(l).map_err(|_| NasError::Truncated)?.to_vec()
                };
                // TS 24.007 11.2.6: type 4 IEs are "comprehension required" when IEI bits 8-5 are 0, type 6 IEs when
                // bit 8 is 0 and bits 7-2 are 1 (0x7E, 0x7F); TS 24.501 7.5.1 b): reject, cause #96.
                if b & 0xf0 == 0 || (b & 0xfe) == 0x7e {
                    return Err(NasError::ComprehensionRequired(b));
                }
                msg.unknown.push(UnknownIe { iei: b, value });
            }
        }
    }
    Ok(msg)
}

/// A NAS PDU as received on the wire: plain, or security protected
/// (TS 24.501 9.1.1, 9.3: header types 1-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NasPdu {
    Plain(NasMessage),
    Protected(SecurityProtected),
}

/// Security protected 5GS NAS message envelope (TS 24.501 9.1.1, figure 9.1.1.1):
/// EPD, security header type, 4-octet MAC, sequence number, payload. The
/// payload is the (possibly ciphered) plain NAS message; integrity checking
/// and deciphering belong to `nas_security`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityProtected {
    pub sec_hdr: u8,
    pub mac: [u8; 4],
    pub seq: u8,
    pub payload: Vec<u8>,
}

impl SecurityProtected {
    /// Decode the payload as a plain message; valid for header types 1 and 3
    /// (not ciphered) or after the caller has deciphered types 2 and 4.
    pub fn inner(&self) -> Result<NasMessage, NasError> {
        decode_message(&self.payload)
    }

    pub fn is_ciphered(&self) -> bool {
        matches!(self.sec_hdr, SEC_INTEGRITY_CIPHERED | SEC_INTEGRITY_CIPHERED_NEW_CTX)
    }

    pub fn encode(&self) -> Result<Vec<u8>, NasError> {
        if !(SEC_INTEGRITY..=SEC_INTEGRITY_CIPHERED_NEW_CTX).contains(&self.sec_hdr) {
            return Err(NasError::BadSecurityHeader(self.sec_hdr));
        }
        let mut out = vec![EPD_5GMM, self.sec_hdr];
        out.extend_from_slice(&self.mac);
        out.push(self.seq);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }
}

/// Decode any NAS PDU: plain 5GMM/5GSM or security protected 5GMM.
pub fn decode_pdu(buf: &[u8]) -> Result<NasPdu, NasError> {
    if buf.len() >= 2 && buf[0] == EPD_5GMM {
        let sec = buf[1] & 0x0f;
        if sec != SEC_PLAIN {
            if sec > SEC_INTEGRITY_CIPHERED_NEW_CTX {
                return Err(NasError::BadSecurityHeader(sec));
            }
            if buf.len() < 7 {
                return Err(NasError::Truncated);
            }
            return Ok(NasPdu::Protected(SecurityProtected {
                sec_hdr: sec,
                mac: [buf[2], buf[3], buf[4], buf[5]],
                seq: buf[6],
                payload: buf[7..].to_vec(),
            }));
        }
    }
    decode_message(buf).map(NasPdu::Plain)
}

// ---------------------------------------------------------------------------
// Cause tables (TS 24.501 tables 9.11.3.2.1 and 9.11.4.2.1)

pub const CAUSE_SEMANTICALLY_INCORRECT: u8 = 95;
pub const CAUSE_INVALID_MANDATORY_INFO: u8 = 96;
pub const CAUSE_MSG_TYPE_NONEXISTENT: u8 = 97;
pub const CAUSE_MSG_TYPE_NOT_COMPATIBLE: u8 = 98;
pub const CAUSE_IE_NONEXISTENT: u8 = 99;
pub const CAUSE_CONDITIONAL_IE_ERROR: u8 = 100;
pub const CAUSE_MSG_NOT_COMPATIBLE_STATE: u8 = 101;
pub const CAUSE_PROTOCOL_ERROR: u8 = 111;

/// 5GMM cause values (table 9.11.3.2.1).
pub const MM_CAUSES: &[(u8, &str)] = &[
    (3, "Illegal UE"),
    (5, "PEI not accepted"),
    (6, "Illegal ME"),
    (7, "5GS services not allowed"),
    (9, "UE identity cannot be derived by the network"),
    (10, "Implicitly deregistered"),
    (11, "PLMN not allowed"),
    (12, "Tracking area not allowed"),
    (13, "Roaming not allowed in this tracking area"),
    (15, "No suitable cells in tracking area"),
    (20, "MAC failure"),
    (21, "Synch failure"),
    (22, "Congestion"),
    (23, "UE security capabilities mismatch"),
    (24, "Security mode rejected, unspecified"),
    (26, "Non-5G authentication unacceptable"),
    (27, "N1 mode not allowed"),
    (28, "Restricted service area"),
    (31, "Redirection to EPC required"),
    (36, "IAB-node operation not authorized"),
    (43, "LADN not available"),
    (62, "No network slices available"),
    (65, "Maximum number of PDU sessions reached"),
    (67, "Insufficient resources for specific slice and DNN"),
    (69, "Insufficient resources for specific slice"),
    (71, "ngKSI already in use"),
    (72, "Non-3GPP access to 5GCN not allowed"),
    (73, "Serving network not authorized"),
    (74, "Temporarily not authorized for this SNPN"),
    (75, "Permanently not authorized for this SNPN"),
    (76, "Not authorized for this CAG or authorized for CAG cells only"),
    (77, "Wireline access area not allowed"),
    (78, "PLMN not allowed to operate at the present UE location"),
    (79, "UAS services not allowed"),
    (80, "Disaster roaming for the determined PLMN with disaster condition not allowed"),
    (81, "Selected N3IWF is not compatible with the allowed NSSAI"),
    (82, "Selected TNGF is not compatible with the allowed NSSAI"),
    (90, "Payload was not forwarded"),
    (91, "DNN not supported or not subscribed in the slice"),
    (92, "Insufficient user-plane resources for the PDU session"),
    (93, "Onboarding services terminated"),
    (94, "User plane positioning not authorized"),
    (95, "Semantically incorrect message"),
    (96, "Invalid mandatory information"),
    (97, "Message type non-existent or not implemented"),
    (98, "Message type not compatible with the protocol state"),
    (99, "Information element non-existent or not implemented"),
    (100, "Conditional IE error"),
    (101, "Message not compatible with the protocol state"),
    (111, "Protocol error, unspecified"),
];

/// 5GSM cause values (table 9.11.4.2.1).
pub const SM_CAUSES: &[(u8, &str)] = &[
    (8, "Operator determined barring"),
    (26, "Insufficient resources"),
    (27, "Missing or unknown DNN"),
    // #28 is in TS 24.501 table 9.11.4.2.1 but absent from the Wireshark 4.6.9 table
    // (the oracle test whitelists it).
    (28, "Unknown PDU session type"),
    (29, "User authentication or authorization failed"),
    (31, "Request rejected, unspecified"),
    (32, "Service option not supported"),
    (33, "Requested service option not subscribed"),
    (34, "Service option temporarily out of order"),
    (35, "PTI already in use"),
    (36, "Regular deactivation"),
    (37, "5GS QoS not accepted"),
    (38, "Network failure"),
    (39, "Reactivation requested"),
    (41, "Semantic error in the TFT operation"),
    (42, "Syntactical error in the TFT operation"),
    (43, "Invalid PDU session identity"),
    (44, "Semantic errors in packet filter(s)"),
    (45, "Syntactical error in packet filter(s)"),
    (46, "Out of LADN service area"),
    (47, "PTI mismatch"),
    (50, "PDU session type IPv4 only allowed"),
    (51, "PDU session type IPv6 only allowed"),
    (54, "PDU session does not exist"),
    (57, "PDU session type IPv4v6 only allowed"),
    (58, "PDU session type Unstructured only allowed"),
    (59, "Unsupported 5QI value"),
    (61, "PDU session type Ethernet only allowed"),
    (67, "Insufficient resources for specific slice and DNN"),
    (68, "Not supported SSC mode"),
    (69, "Insufficient resources for specific slice"),
    (70, "Missing or unknown DNN in a slice"),
    (81, "Invalid PTI value"),
    (82, "Maximum data rate per UE for user-plane integrity protection is too low"),
    (83, "Semantic error in the QoS operation"),
    (84, "Syntactical error in the QoS operation"),
    (85, "Invalid mapped EPS bearer identity"),
    (86, "UAS services not allowed"),
    (95, "Semantically incorrect message"),
    (96, "Invalid mandatory information"),
    (97, "Message type non-existent or not implemented"),
    (98, "Message type not compatible with the protocol state"),
    (99, "Information element non-existent or not implemented"),
    (100, "Conditional IE error"),
    (101, "Message not compatible with the protocol state"),
    (111, "Protocol error, unspecified"),
];

pub fn mm_cause_name(c: u8) -> Option<&'static str> {
    MM_CAUSES.iter().find(|(v, _)| *v == c).map(|(_, n)| *n)
}

pub fn sm_cause_name(c: u8) -> Option<&'static str> {
    SM_CAUSES.iter().find(|(v, _)| *v == c).map(|(_, n)| *n)
}

// ---------------------------------------------------------------------------
// Typed IEs

/// Result type of the typed IE codecs.
pub type IeResult<T> = Result<T, NasError>;

fn bad<T>(what: &'static str) -> IeResult<T> {
    Err(NasError::InvalidIe(what))
}

/// PLMN identity in the 3-octet BCD layout of TS 24.008 10.5.1.13
/// (MCC digit 2|1, MNC digit 3|MCC digit 3, MNC digit 2|1; MNC digit 3 = F
/// for a 2-digit MNC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plmn {
    pub mcc: [u8; 3],
    /// MNC digits; `mnc[2]` is unused when `mnc_digits == 2`.
    pub mnc: [u8; 3],
    pub mnc_digits: u8,
}

impl Plmn {
    pub fn new(mcc: [u8; 3], mnc: &[u8]) -> IeResult<Plmn> {
        if !matches!(mnc.len(), 2 | 3) || mcc.iter().chain(mnc).any(|&d| d > 9) {
            return bad("PLMN");
        }
        let mut m = [0xf; 3];
        m[..mnc.len()].copy_from_slice(mnc);
        Ok(Plmn { mcc, mnc: m, mnc_digits: mnc.len() as u8 })
    }

    pub fn encode(&self) -> [u8; 3] {
        [
            (self.mcc[1] << 4) | self.mcc[0],
            (self.mnc[2] << 4) | self.mcc[2],
            (self.mnc[1] << 4) | self.mnc[0],
        ]
    }

    pub fn decode(b: &[u8]) -> IeResult<Plmn> {
        if b.len() < 3 {
            return bad("PLMN");
        }
        let mcc = [b[0] & 0xf, b[0] >> 4, b[1] & 0xf];
        let mnc3 = b[1] >> 4;
        let mnc = [b[2] & 0xf, b[2] >> 4, mnc3];
        let digits = if mnc3 == 0xf { 2 } else { 3 };
        if mcc.iter().any(|&d| d > 9) || mnc[..digits].iter().any(|&d| d > 9) || (digits == 3 && mnc3 > 9) {
            return bad("PLMN");
        }
        Ok(Plmn { mcc, mnc, mnc_digits: digits as u8 })
    }
}

/// 5GS mobile identity (TS 24.501 9.11.3.4). The IE content excludes the
/// IEI/length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MobileIdentity {
    NoIdentity,
    /// SUCI, SUPI format IMSI.
    SuciImsi {
        plmn: Plmn,
        /// Routing indicator digits (0-4).
        routing_indicator: Vec<u8>,
        /// Protection scheme identifier (0 null, 1 profile A, 2 profile B,
        /// 3-15 reserved/operator).
        scheme: u8,
        hn_key_id: u8,
        /// Scheme output: MSIN BCD for the null scheme, ECIES output otherwise.
        output: Vec<u8>,
    },
    /// SUCI, SUPI format network-specific identifier (NAI).
    SuciNai(Vec<u8>),
    Guti5g { plmn: Plmn, amf_region: u8, amf_set: u16, amf_pointer: u8, tmsi: u32 },
    Imei(Vec<u8>),
    Imeisv(Vec<u8>),
    STmsi { amf_set: u16, amf_pointer: u8, tmsi: u32 },
    MacAddress([u8; 6]),
    Eui64([u8; 8]),
}

fn bcd_pack(first_in_octet1: Option<u8>, digits: &[u8]) -> Vec<u8> {
    let _ = first_in_octet1;
    let mut v = Vec::new();
    for pair in digits.chunks(2) {
        v.push(pair[0] | (pair.get(1).copied().unwrap_or(0xf) << 4));
    }
    v
}

impl MobileIdentity {
    /// Null-scheme SUCI of an IMSI (MSIN BCD packed, low digit first).
    pub fn suci_null(plmn: Plmn, routing_indicator: &[u8], msin: &[u8]) -> MobileIdentity {
        MobileIdentity::SuciImsi {
            plmn,
            routing_indicator: routing_indicator.to_vec(),
            scheme: 0,
            hn_key_id: 0,
            output: bcd_pack(None, msin),
        }
    }

    pub fn encode(&self) -> IeResult<Vec<u8>> {
        let mut v = Vec::new();
        match self {
            MobileIdentity::NoIdentity => v.push(0x00),
            MobileIdentity::SuciImsi { plmn, routing_indicator, scheme, hn_key_id, output } => {
                if routing_indicator.len() > 4 || routing_indicator.iter().any(|&d| d > 9) || *scheme > 15 {
                    return bad("SUCI");
                }
                v.push(0x01);
                v.extend_from_slice(&plmn.encode());
                let mut ri = [0xfu8; 4];
                ri[..routing_indicator.len()].copy_from_slice(routing_indicator);
                v.push((ri[1] << 4) | ri[0]);
                v.push((ri[3] << 4) | ri[2]);
                v.push(*scheme);
                v.push(*hn_key_id);
                v.extend_from_slice(output);
            }
            MobileIdentity::SuciNai(nai) => {
                v.push(0x11);
                v.extend_from_slice(nai);
            }
            MobileIdentity::Guti5g { plmn, amf_region, amf_set, amf_pointer, tmsi } => {
                if *amf_set > 0x3ff || *amf_pointer > 0x3f {
                    return bad("5G-GUTI");
                }
                v.push(0xf2);
                v.extend_from_slice(&plmn.encode());
                v.push(*amf_region);
                v.push((*amf_set >> 2) as u8);
                v.push(((*amf_set & 3) as u8) << 6 | amf_pointer);
                v.extend_from_slice(&tmsi.to_be_bytes());
            }
            MobileIdentity::STmsi { amf_set, amf_pointer, tmsi } => {
                if *amf_set > 0x3ff || *amf_pointer > 0x3f {
                    return bad("5G-S-TMSI");
                }
                v.push(0xf4);
                v.push((*amf_set >> 2) as u8);
                v.push(((*amf_set & 3) as u8) << 6 | amf_pointer);
                v.extend_from_slice(&tmsi.to_be_bytes());
            }
            MobileIdentity::Imei(d) | MobileIdentity::Imeisv(d) => {
                let (ty, name) = if matches!(self, MobileIdentity::Imei(_)) { (3, "IMEI") } else { (5, "IMEISV") };
                if d.is_empty() || d.iter().any(|&x| x > 9) {
                    return bad(name);
                }
                let odd = (d.len() % 2) as u8;
                v.push((d[0] << 4) | (odd << 3) | ty);
                v.extend_from_slice(&bcd_pack(None, &d[1..]));
                // Even digit count: the last octet carries the 1111 filler
                // (TS 24.008 10.5.1.4) which bcd_pack already provides for an
                // odd number of remaining digits.
            }
            MobileIdentity::MacAddress(a) => {
                v.push(0xf6);
                v.extend_from_slice(a);
            }
            MobileIdentity::Eui64(a) => {
                v.push(0xf7);
                v.extend_from_slice(a);
            }
        }
        Ok(v)
    }

    pub fn decode(b: &[u8]) -> IeResult<MobileIdentity> {
        let Some(&o1) = b.first() else { return bad("5GS mobile identity") };
        match o1 & 0x07 {
            0 => {
                if b.len() != 1 {
                    return bad("5GS mobile identity");
                }
                Ok(MobileIdentity::NoIdentity)
            }
            1 => match (o1 >> 4) & 7 {
                0 => {
                    if b.len() < 8 {
                        return bad("SUCI");
                    }
                    let plmn = Plmn::decode(&b[1..4])?;
                    let ri_raw = [b[4] & 0xf, b[4] >> 4, b[5] & 0xf, b[5] >> 4];
                    let mut ri = Vec::new();
                    for (i, &d) in ri_raw.iter().enumerate() {
                        if d == 0xf {
                            if ri_raw[i..].iter().any(|&x| x != 0xf) {
                                return bad("SUCI routing indicator");
                            }
                            break;
                        }
                        if d > 9 {
                            return bad("SUCI routing indicator");
                        }
                        ri.push(d);
                    }
                    Ok(MobileIdentity::SuciImsi {
                        plmn,
                        routing_indicator: ri,
                        scheme: b[6] & 0x0f,
                        hn_key_id: b[7],
                        output: b[8..].to_vec(),
                    })
                }
                1 => Ok(MobileIdentity::SuciNai(b[1..].to_vec())),
                _ => bad("SUCI SUPI format"),
            },
            2 => {
                if b.len() != 11 {
                    return bad("5G-GUTI");
                }
                Ok(MobileIdentity::Guti5g {
                    plmn: Plmn::decode(&b[1..4])?,
                    amf_region: b[4],
                    amf_set: ((b[5] as u16) << 2) | (b[6] >> 6) as u16,
                    amf_pointer: b[6] & 0x3f,
                    tmsi: u32::from_be_bytes([b[7], b[8], b[9], b[10]]),
                })
            }
            4 => {
                if b.len() != 7 {
                    return bad("5G-S-TMSI");
                }
                Ok(MobileIdentity::STmsi {
                    amf_set: ((b[1] as u16) << 2) | (b[2] >> 6) as u16,
                    amf_pointer: b[2] & 0x3f,
                    tmsi: u32::from_be_bytes([b[3], b[4], b[5], b[6]]),
                })
            }
            t @ (3 | 5) => {
                let odd = o1 & 0x08 != 0;
                let mut d = vec![o1 >> 4];
                for (i, &x) in b[1..].iter().enumerate() {
                    d.push(x & 0xf);
                    let hi = x >> 4;
                    if hi == 0xf && i + 2 == b.len() {
                        if odd {
                            return bad("IMEI digits");
                        }
                    } else {
                        d.push(hi);
                    }
                }
                if d.iter().any(|&x| x > 9) {
                    return bad("IMEI digits");
                }
                Ok(if t == 3 { MobileIdentity::Imei(d) } else { MobileIdentity::Imeisv(d) })
            }
            6 => {
                if b.len() != 7 {
                    return bad("MAC address");
                }
                let mut a = [0; 6];
                a.copy_from_slice(&b[1..]);
                Ok(MobileIdentity::MacAddress(a))
            }
            _ => {
                if b.len() != 9 {
                    return bad("EUI-64");
                }
                let mut a = [0; 8];
                a.copy_from_slice(&b[1..]);
                Ok(MobileIdentity::Eui64(a))
            }
        }
    }
}

/// S-NSSAI (TS 24.501 9.11.2.8): content without IEI/length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snssai {
    pub sst: u8,
    pub sd: Option<[u8; 3]>,
    pub mapped_sst: Option<u8>,
    pub mapped_sd: Option<[u8; 3]>,
}

impl Snssai {
    pub fn new(sst: u8, sd: Option<u32>) -> Snssai {
        Snssai { sst, sd: sd.map(|s| [(s >> 16) as u8, (s >> 8) as u8, s as u8]), mapped_sst: None, mapped_sd: None }
    }

    pub fn encode(&self) -> IeResult<Vec<u8>> {
        if self.mapped_sd.is_some() && (self.mapped_sst.is_none() || self.sd.is_none()) {
            return bad("S-NSSAI");
        }
        if self.sd.is_none() && self.mapped_sst.is_none() {
            return Ok(vec![self.sst]);
        }
        let mut v = vec![self.sst];
        if let Some(sd) = self.sd {
            v.extend_from_slice(&sd);
        }
        if let Some(ms) = self.mapped_sst {
            v.push(ms);
        }
        if let Some(sd) = self.mapped_sd {
            v.extend_from_slice(&sd);
        }
        Ok(v)
    }

    pub fn decode(b: &[u8]) -> IeResult<Snssai> {
        let sd = |s: &[u8]| [s[0], s[1], s[2]];
        match b.len() {
            1 => Ok(Snssai { sst: b[0], sd: None, mapped_sst: None, mapped_sd: None }),
            2 => Ok(Snssai { sst: b[0], sd: None, mapped_sst: Some(b[1]), mapped_sd: None }),
            4 => Ok(Snssai { sst: b[0], sd: Some(sd(&b[1..4])), mapped_sst: None, mapped_sd: None }),
            5 => Ok(Snssai { sst: b[0], sd: Some(sd(&b[1..4])), mapped_sst: Some(b[4]), mapped_sd: None }),
            8 => Ok(Snssai {
                sst: b[0],
                sd: Some(sd(&b[1..4])),
                mapped_sst: Some(b[4]),
                mapped_sd: Some(sd(&b[5..8])),
            }),
            _ => bad("S-NSSAI"),
        }
    }
}

/// NSSAI IE content (TS 24.501 9.11.3.37): a sequence of LV S-NSSAI.
pub fn encode_nssai(list: &[Snssai]) -> IeResult<Vec<u8>> {
    let mut v = Vec::new();
    for s in list {
        let e = s.encode()?;
        v.push(e.len() as u8);
        v.extend_from_slice(&e);
    }
    Ok(v)
}

pub fn decode_nssai(b: &[u8]) -> IeResult<Vec<Snssai>> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < b.len() {
        let l = b[p] as usize;
        let e = b.get(p + 1..p + 1 + l).ok_or(NasError::Truncated)?;
        out.push(Snssai::decode(e)?);
        p += 1 + l;
    }
    Ok(out)
}

/// One partial tracking area identity list (TS 24.501 9.11.3.9, figure
/// 9.11.3.9.1). TACs are 24-bit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartialTaiList {
    /// Type 00: TACs of one PLMN with non-consecutive values (1-16).
    NonConsecutive { plmn: Plmn, tacs: Vec<u32> },
    /// Type 01: `count` (1-16) consecutive TACs starting at `first_tac`.
    Consecutive { plmn: Plmn, first_tac: u32, count: u8 },
    /// Type 10: TAIs of different PLMNs (1-16).
    DifferentPlmns(Vec<(Plmn, u32)>),
}

fn tac3(t: u32) -> [u8; 3] {
    [(t >> 16) as u8, (t >> 8) as u8, t as u8]
}

fn rd_tac(b: &[u8]) -> u32 {
    ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32
}

pub fn encode_tai_list(lists: &[PartialTaiList]) -> IeResult<Vec<u8>> {
    let mut v = Vec::new();
    for l in lists {
        match l {
            PartialTaiList::NonConsecutive { plmn, tacs } => {
                if tacs.is_empty() || tacs.len() > 16 || tacs.iter().any(|&t| t > 0xff_ffff) {
                    return bad("TAI list");
                }
                v.push(tacs.len() as u8 - 1);
                v.extend_from_slice(&plmn.encode());
                for &t in tacs {
                    v.extend_from_slice(&tac3(t));
                }
            }
            PartialTaiList::Consecutive { plmn, first_tac, count } => {
                if *count == 0 || *count > 16 || *first_tac > 0xff_ffff {
                    return bad("TAI list");
                }
                v.push(0x20 | (count - 1));
                v.extend_from_slice(&plmn.encode());
                v.extend_from_slice(&tac3(*first_tac));
            }
            PartialTaiList::DifferentPlmns(items) => {
                if items.is_empty() || items.len() > 16 || items.iter().any(|(_, t)| *t > 0xff_ffff) {
                    return bad("TAI list");
                }
                v.push(0x40 | (items.len() as u8 - 1));
                for (p, t) in items {
                    v.extend_from_slice(&p.encode());
                    v.extend_from_slice(&tac3(*t));
                }
            }
        }
    }
    Ok(v)
}

pub fn decode_tai_list(b: &[u8]) -> IeResult<Vec<PartialTaiList>> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < b.len() {
        let h = b[p];
        p += 1;
        let n = (h & 0x1f) as usize + 1;
        if h & 0x80 != 0 || n > 16 {
            return bad("TAI list");
        }
        match (h >> 5) & 3 {
            0 => {
                let e = b.get(p..p + 3 + 3 * n).ok_or(NasError::Truncated)?;
                out.push(PartialTaiList::NonConsecutive {
                    plmn: Plmn::decode(&e[..3])?,
                    tacs: e[3..].chunks(3).map(rd_tac).collect(),
                });
                p += 3 + 3 * n;
            }
            1 => {
                let e = b.get(p..p + 6).ok_or(NasError::Truncated)?;
                out.push(PartialTaiList::Consecutive {
                    plmn: Plmn::decode(&e[..3])?,
                    first_tac: rd_tac(&e[3..6]),
                    count: n as u8,
                });
                p += 6;
            }
            2 => {
                let e = b.get(p..p + 6 * n).ok_or(NasError::Truncated)?;
                let mut items = Vec::new();
                for c in e.chunks(6) {
                    items.push((Plmn::decode(&c[..3])?, rd_tac(&c[3..6])));
                }
                out.push(PartialTaiList::DifferentPlmns(items));
                p += 6 * n;
            }
            _ => return bad("TAI list type"),
        }
    }
    Ok(out)
}

/// DNN (TS 24.501 9.11.2.1A, TS 23.003 9.1): dotted labels to length-prefixed
/// labels. The whole IE is at most 100 content octets.
pub fn encode_dnn(dnn: &str) -> IeResult<Vec<u8>> {
    let mut v = Vec::new();
    if dnn.is_empty() {
        return bad("DNN");
    }
    for label in dnn.split('.') {
        if label.is_empty() || label.len() > 63 {
            return bad("DNN");
        }
        v.push(label.len() as u8);
        v.extend_from_slice(label.as_bytes());
    }
    if v.len() > 100 {
        return bad("DNN");
    }
    Ok(v)
}

pub fn decode_dnn(b: &[u8]) -> IeResult<String> {
    let mut s = String::new();
    let mut p = 0;
    while p < b.len() {
        let l = b[p] as usize;
        let lab = b.get(p + 1..p + 1 + l).ok_or(NasError::Truncated)?;
        if l == 0 {
            return bad("DNN");
        }
        if !s.is_empty() {
            s.push('.');
        }
        s.push_str(core::str::from_utf8(lab).map_err(|_| NasError::InvalidIe("DNN"))?);
        p += 1 + l;
    }
    if s.is_empty() {
        return bad("DNN");
    }
    Ok(s)
}

/// 5GS network feature support (TS 24.501 V19.8.0 9.11.3.5): content (octets 3..6) without IEI / length. Octets 3 and 4 are
/// typed; octets 5 and 6 (UN-PER, PR, RPR, PIV, NCR, 5G-EHC-CP CIoT, ATS-IND, 5G-LCS / EF5L, MLCS, RSLP, SUPL UP, LCS-UPP,
/// NAPS) are kept as raw octets. A shorter content is read with the missing octets as zero (9.11.3.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NetworkFeatureSupport {
    /// IMS-VoPS-3GPP (octet 3 bit 1): IMS voice over PS session supported over 3GPP access
    pub ims_vops_3gpp: bool,
    /// IMS-VoPS-N3GPP (octet 3 bit 2)
    pub ims_vops_n3gpp: bool,
    /// EMC (octet 3 bits 4-3): 0 not supported, 1 NR, 2 E-UTRA, 3 both (connected to 5GCN)
    pub emc: u8,
    /// EMF (octet 3 bits 6-5): emergency services fallback, same coding as `emc`
    pub emf: u8,
    /// IWK N26 (octet 3 bit 7): interworking without N26 supported
    pub iwk_n26: bool,
    /// MPSI (octet 3 bit 8): access identity 1 valid
    pub mpsi: bool,
    /// EMCN3 (octet 4 bit 1): emergency services supported over non-3GPP access
    pub emcn3: bool,
    /// MCSI (octet 4 bit 2): access identity 2 valid
    pub mcsi: bool,
    /// RestrictEC (octet 4 bits 4-3)
    pub restrict_ec: u8,
    /// 5G-CP CIoT, N3 data, 5G-IPHC-CP CIoT, 5G-UP CIoT (octet 4 bits 5-8)
    pub cp_ciot: bool,
    pub n3_data: bool,
    pub iphc_cp_ciot: bool,
    pub up_ciot: bool,
    /// octets 5 and 6 as received (empty when absent)
    pub ext: Vec<u8>,
}

impl NetworkFeatureSupport {
    /// Content octets: octet 3, plus octet 4 when any of its bits is set or `ext` is present, plus `ext` (at most 2 octets).
    pub fn encode(&self) -> IeResult<Vec<u8>> {
        if self.emc > 3 || self.emf > 3 || self.restrict_ec > 3 || self.ext.len() > 2 {
            return bad("5GS network feature support");
        }
        let o3 = u8::from(self.ims_vops_3gpp) | u8::from(self.ims_vops_n3gpp) << 1 | self.emc << 2 | self.emf << 4 | u8::from(self.iwk_n26) << 6 | u8::from(self.mpsi) << 7;
        let o4 = u8::from(self.emcn3) | u8::from(self.mcsi) << 1 | self.restrict_ec << 2 | u8::from(self.cp_ciot) << 4 | u8::from(self.n3_data) << 5 | u8::from(self.iphc_cp_ciot) << 6 | u8::from(self.up_ciot) << 7;
        let mut v = vec![o3];
        if o4 != 0 || !self.ext.is_empty() {
            v.push(o4);
            v.extend_from_slice(&self.ext);
        }
        Ok(v)
    }

    /// Content of 1 to 4 octets (9.11.3.5: length 1..4); octets beyond 6 are ignored.
    pub fn decode(b: &[u8]) -> IeResult<Self> {
        let Some(&o3) = b.first() else { return bad("5GS network feature support") };
        let o4 = b.get(1).copied().unwrap_or(0);
        let bit = |o: u8, n: u8| o >> n & 1 != 0;
        Ok(Self {
            ims_vops_3gpp: bit(o3, 0),
            ims_vops_n3gpp: bit(o3, 1),
            emc: o3 >> 2 & 3,
            emf: o3 >> 4 & 3,
            iwk_n26: bit(o3, 6),
            mpsi: bit(o3, 7),
            emcn3: bit(o4, 0),
            mcsi: bit(o4, 1),
            restrict_ec: o4 >> 2 & 3,
            cp_ciot: bit(o4, 4),
            n3_data: bit(o4, 5),
            iphc_cp_ciot: bit(o4, 6),
            up_ciot: bit(o4, 7),
            ext: b.get(2..b.len().min(4)).map(<[u8]>::to_vec).unwrap_or_default(),
        })
    }
}

/// Session-AMBR (TS 24.501 9.11.4.14): unit + 16-bit value per direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionAmbr {
    pub dl_unit: u8,
    pub dl_value: u16,
    pub ul_unit: u8,
    pub ul_value: u16,
}

/// Session-AMBR unit code to kbit/s: code 1 = 1 kbit/s, each further code is
/// x4 (TS 24.501 table 9.11.4.14.1). Code 0 means "value not used".
pub fn ambr_unit_kbps(unit: u8) -> Option<u64> {
    if (1..=0x16).contains(&unit) {
        Some(1u64 << (2 * (unit as u32 - 1)))
    } else {
        None
    }
}

impl SessionAmbr {
    pub fn encode(&self) -> [u8; 6] {
        let d = self.dl_value.to_be_bytes();
        let u = self.ul_value.to_be_bytes();
        [self.dl_unit, d[0], d[1], self.ul_unit, u[0], u[1]]
    }

    pub fn decode(b: &[u8]) -> IeResult<SessionAmbr> {
        if b.len() != 6 {
            return bad("Session-AMBR");
        }
        Ok(SessionAmbr {
            dl_unit: b[0],
            dl_value: u16::from_be_bytes([b[1], b[2]]),
            ul_unit: b[3],
            ul_value: u16::from_be_bytes([b[4], b[5]]),
        })
    }

    /// Pick the smallest unit that represents `kbps` (<= 65535 units).
    pub fn from_kbps(dl_kbps: u64, ul_kbps: u64) -> SessionAmbr {
        fn pick(k: u64) -> (u8, u16) {
            let mut unit = 1u8;
            while unit < 0x16 && (k >> (2 * (unit as u32 - 1))) > 0xffff {
                unit += 1;
            }
            (unit, (k >> (2 * (unit as u32 - 1))).min(0xffff) as u16)
        }
        let (dl_unit, dl_value) = pick(dl_kbps);
        let (ul_unit, ul_value) = pick(ul_kbps);
        SessionAmbr { dl_unit, dl_value, ul_unit, ul_value }
    }

    pub fn dl_kbps(&self) -> Option<u64> {
        ambr_unit_kbps(self.dl_unit).map(|u| u * self.dl_value as u64)
    }

    pub fn ul_kbps(&self) -> Option<u64> {
        ambr_unit_kbps(self.ul_unit).map(|u| u * self.ul_value as u64)
    }
}

/// Packet filter component (TS 24.501 9.11.4.13, table 9.11.4.13.1): type
/// plus content octets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfComponent {
    pub ty: u8,
    pub value: Vec<u8>,
}

/// Fixed content length of a packet filter component type, `None` when the
/// type is variable (length-prefixed) or unknown.
fn pf_fixed_len(ty: u8) -> Option<usize> {
    Some(match ty {
        0x01 => 0,
        0x10 | 0x11 => 8,
        0x21 | 0x23 => 17,
        0x30 => 1,
        0x40 | 0x50 => 2,
        0x41 | 0x51 => 4,
        0x60 => 4,
        0x70 => 2,
        0x80 => 3,
        0x81 | 0x82 => 6,
        0x83 | 0x84 => 2,
        0x85 | 0x86 => 1,
        0x87 => 2,
        _ => return None,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketFilter {
    pub id: u8,
    /// 1 downlink only, 2 uplink only, 3 bidirectional (create/modify list).
    pub direction: u8,
    pub components: Vec<PfComponent>,
}

/// QoS rule operation codes (TS 24.501 9.11.4.13).
pub const QR_CREATE: u8 = 1;
pub const QR_DELETE: u8 = 2;
pub const QR_MODIFY_ADD: u8 = 3;
pub const QR_MODIFY_REPLACE: u8 = 4;
pub const QR_MODIFY_DELETE_FILTERS: u8 = 5;
pub const QR_MODIFY_NO_FILTERS: u8 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QosRule {
    pub id: u8,
    pub op: u8,
    pub default_rule: bool,
    /// Packet filters for create/add/replace; for "delete packet filters"
    /// only `id` is used.
    pub filters: Vec<PacketFilter>,
    pub precedence: u8,
    pub qfi: u8,
    pub segregation: bool,
}

pub fn encode_qos_rules(rules: &[QosRule]) -> IeResult<Vec<u8>> {
    let mut v = Vec::new();
    for r in rules {
        let mut c = Vec::new();
        let n = r.filters.len();
        if n > 15 || !(1..=6).contains(&r.op) || r.id == 0 {
            return bad("QoS rules");
        }
        c.push((r.op << 5) | (u8::from(r.default_rule) << 4) | n as u8);
        match r.op {
            QR_CREATE | QR_MODIFY_ADD | QR_MODIFY_REPLACE => {
                if n == 0 {
                    return bad("QoS rules");
                }
                for f in &r.filters {
                    if !(1..=3).contains(&f.direction) || f.id > 15 {
                        return bad("QoS rules");
                    }
                    c.push((f.direction << 4) | f.id);
                    let mut comp = Vec::new();
                    for pc in &f.components {
                        comp.push(pc.ty);
                        match pf_fixed_len(pc.ty) {
                            Some(l) if l == pc.value.len() => {}
                            Some(_) => return bad("QoS rules packet filter component"),
                            None => comp.push(u8::try_from(pc.value.len()).map_err(|_| NasError::InvalidIe("QoS rules"))?),
                        }
                        comp.extend_from_slice(&pc.value);
                    }
                    c.push(u8::try_from(comp.len()).map_err(|_| NasError::InvalidIe("QoS rules"))?);
                    c.extend_from_slice(&comp);
                }
            }
            QR_MODIFY_DELETE_FILTERS => {
                if n == 0 {
                    return bad("QoS rules");
                }
                for f in &r.filters {
                    c.push(f.id & 0x0f);
                }
            }
            _ => {
                if n != 0 {
                    return bad("QoS rules");
                }
            }
        }
        if r.op != QR_DELETE {
            c.push(r.precedence);
            c.push((u8::from(r.segregation) << 6) | (r.qfi & 0x3f));
        }
        v.push(r.id);
        v.extend_from_slice(&(c.len() as u16).to_be_bytes());
        v.extend_from_slice(&c);
    }
    Ok(v)
}

pub fn decode_qos_rules(b: &[u8]) -> IeResult<Vec<QosRule>> {
    let mut out = Vec::new();
    let mut r = Rd { b, p: 0 };
    while r.left() > 0 {
        let id = r.u8()?;
        let l = r.u16()?;
        let c = r.take(l)?;
        let mut q = Rd { b: c, p: 0 };
        let h = q.u8()?;
        let op = h >> 5;
        let n = (h & 0x0f) as usize;
        let mut filters = Vec::new();
        match op {
            QR_CREATE | QR_MODIFY_ADD | QR_MODIFY_REPLACE => {
                for _ in 0..n {
                    let fh = q.u8()?;
                    let fl = q.u8()? as usize;
                    let body = q.take(fl)?;
                    let mut cb = Rd { b: body, p: 0 };
                    let mut components = Vec::new();
                    while cb.left() > 0 {
                        let ty = cb.u8()?;
                        let len = match pf_fixed_len(ty) {
                            Some(l) => l,
                            None => cb.u8()? as usize,
                        };
                        components.push(PfComponent { ty, value: cb.take(len)?.to_vec() });
                    }
                    filters.push(PacketFilter { id: fh & 0x0f, direction: (fh >> 4) & 3, components });
                }
            }
            QR_MODIFY_DELETE_FILTERS => {
                for _ in 0..n {
                    filters.push(PacketFilter { id: q.u8()? & 0x0f, direction: 0, components: Vec::new() });
                }
            }
            QR_DELETE | QR_MODIFY_NO_FILTERS => {}
            _ => return bad("QoS rules operation"),
        }
        let (mut precedence, mut qfi, mut segregation) = (0, 0, false);
        if op != QR_DELETE {
            precedence = q.u8()?;
            let f = q.u8()?;
            qfi = f & 0x3f;
            segregation = f & 0x40 != 0;
        }
        if q.left() != 0 {
            return bad("QoS rules");
        }
        out.push(QosRule { id, op, default_rule: h & 0x10 != 0, filters, precedence, qfi, segregation });
    }
    Ok(out)
}

/// QoS flow description (TS 24.501 9.11.4.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QosFlowDesc {
    pub qfi: u8,
    /// 1 create, 2 delete, 3 modify.
    pub op: u8,
    /// Parameters as (identifier, content): 0x01 5QI, 0x02/0x03 GFBR UL/DL,
    /// 0x04/0x05 MFBR UL/DL, 0x06 averaging window, 0x07 EPS bearer identity.
    pub params: Vec<(u8, Vec<u8>)>,
}

pub fn encode_qos_flow_descs(list: &[QosFlowDesc]) -> IeResult<Vec<u8>> {
    let mut v = Vec::new();
    for d in list {
        if d.qfi > 0x3f || !(1..=3).contains(&d.op) || d.params.len() > 0x3f {
            return bad("QoS flow descriptions");
        }
        v.push(d.qfi);
        v.push(d.op << 5);
        let e = u8::from(!d.params.is_empty());
        v.push((e << 6) | d.params.len() as u8);
        for (id, c) in &d.params {
            v.push(*id);
            v.push(u8::try_from(c.len()).map_err(|_| NasError::InvalidIe("QoS flow descriptions"))?);
            v.extend_from_slice(c);
        }
    }
    Ok(v)
}

pub fn decode_qos_flow_descs(b: &[u8]) -> IeResult<Vec<QosFlowDesc>> {
    let mut out = Vec::new();
    let mut r = Rd { b, p: 0 };
    while r.left() > 0 {
        let qfi = r.u8()? & 0x3f;
        let op = r.u8()? >> 5;
        let h = r.u8()?;
        let n = (h & 0x3f) as usize;
        if h & 0x40 == 0 && n != 0 {
            return bad("QoS flow descriptions");
        }
        let mut params = Vec::new();
        for _ in 0..n {
            let id = r.u8()?;
            let l = r.u8()? as usize;
            params.push((id, r.take(l)?.to_vec()));
        }
        out.push(QosFlowDesc { qfi, op, params });
    }
    Ok(out)
}

/// GPRS timer 2 (TS 24.008 10.5.7.4): seconds, or `None` when deactivated.
pub fn gprs_timer2_secs(v: u8) -> Option<u32> {
    let n = (v & 0x1f) as u32;
    match v >> 5 {
        0 => Some(2 * n),
        1 => Some(60 * n),
        2 => Some(360 * n),
        7 => None,
        _ => Some(60 * n),
    }
}

/// GPRS timer 3 (TS 24.008 10.5.7.4a): seconds, or `None` when deactivated.
pub fn gprs_timer3_secs(v: u8) -> Option<u32> {
    let n = (v & 0x1f) as u32;
    match v >> 5 {
        0 => Some(600 * n),
        1 => Some(3600 * n),
        2 => Some(36000 * n),
        3 => Some(2 * n),
        4 => Some(30 * n),
        5 => Some(60 * n),
        6 => Some(1_152_000 * n),
        _ => None,
    }
}

/// Selected NAS security algorithms octet (TS 24.501 9.11.3.34): ciphering
/// algorithm in bits 8-5, integrity algorithm in bits 4-1.
pub fn nas_sec_algs(ciphering: u8, integrity: u8) -> u8 {
    (ciphering << 4) | (integrity & 0x0f)
}

/// NAS key set identifier half octet (TS 24.501 9.11.3.32): TSC in bit 4,
/// ngKSI value in bits 3-1; 7 = no key available.
pub fn ngksi(tsc: bool, value: u8) -> u8 {
    (u8::from(tsc) << 3) | (value & 7)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plmn() -> Plmn {
        Plmn::new([2, 0, 8], &[9, 3]).unwrap()
    }

    #[test]
    fn plmn_roundtrip_two_and_three_digit_mnc() {
        let p = plmn();
        assert_eq!(p.encode(), [0x02, 0xf8, 0x39]);
        assert_eq!(Plmn::decode(&p.encode()).unwrap(), p);
        let p3 = Plmn::new([3, 1, 0], &[4, 1, 0]).unwrap();
        assert_eq!(Plmn::decode(&p3.encode()).unwrap(), p3);
        assert!(Plmn::new([1, 2, 3], &[1]).is_err());
    }

    #[test]
    fn mobile_identity_roundtrips() {
        let ids = vec![
            MobileIdentity::NoIdentity,
            MobileIdentity::suci_null(plmn(), &[0, 0, 0, 0], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 0]),
            MobileIdentity::SuciImsi { plmn: plmn(), routing_indicator: vec![1, 2], scheme: 1, hn_key_id: 7, output: vec![9; 40] },
            MobileIdentity::SuciNai(b"user@example.com".to_vec()),
            MobileIdentity::Guti5g { plmn: plmn(), amf_region: 2, amf_set: 0x2ab, amf_pointer: 0x15, tmsi: 0xdead_beef },
            MobileIdentity::Imei(vec![3, 5, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            MobileIdentity::Imeisv(vec![3, 5, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]),
            MobileIdentity::STmsi { amf_set: 1023, amf_pointer: 63, tmsi: 1 },
            MobileIdentity::MacAddress([1, 2, 3, 4, 5, 6]),
            MobileIdentity::Eui64([1, 2, 3, 4, 5, 6, 7, 8]),
        ];
        for id in ids {
            let e = id.encode().unwrap();
            assert_eq!(MobileIdentity::decode(&e).unwrap(), id, "{id:?}");
        }
        assert_eq!(MobileIdentity::Guti5g { plmn: plmn(), amf_region: 0, amf_set: 0, amf_pointer: 0, tmsi: 1 }.encode().unwrap()[0], 0xf2);
        assert!(MobileIdentity::decode(&[]).is_err());
        assert!(MobileIdentity::decode(&[0xf2, 0, 0]).is_err());
    }

    /// TS 24.501 V19.8.0 9.11.3.5: bit positions of octets 3 / 4, the minimal content, and a short content read with the
    /// missing octets as zero.
    #[test]
    fn network_feature_support_bits_and_short_content() {
        let f = NetworkFeatureSupport { ims_vops_3gpp: true, ims_vops_n3gpp: true, emc: 1, emf: 2, mpsi: true, ..Default::default() };
        assert_eq!(f.encode().unwrap(), vec![0b1010_0111], "VoPS 3GPP + N3GPP, EMC 01, EMF 10, MPSI; octet 4 omitted");
        assert_eq!(NetworkFeatureSupport::decode(&[0b1010_0111]).unwrap(), f);
        let g = NetworkFeatureSupport { mcsi: true, restrict_ec: 3, up_ciot: true, ext: vec![0x80], ..Default::default() };
        assert_eq!(g.encode().unwrap(), vec![0, 0b1000_1110, 0x80]);
        assert_eq!(NetworkFeatureSupport::decode(&g.encode().unwrap()).unwrap(), g);
        assert!(NetworkFeatureSupport::decode(&[]).is_err());
        assert!(NetworkFeatureSupport { emc: 4, ..Default::default() }.encode().is_err());
    }

    #[test]
    fn nssai_tai_dnn_ambr_roundtrip() {
        let n = vec![Snssai::new(1, None), Snssai::new(2, Some(0x123456)), Snssai { sst: 1, sd: Some([1, 2, 3]), mapped_sst: Some(2), mapped_sd: Some([4, 5, 6]) }];
        assert_eq!(decode_nssai(&encode_nssai(&n).unwrap()).unwrap(), n);
        let t = vec![
            PartialTaiList::NonConsecutive { plmn: plmn(), tacs: vec![1, 5, 0xabcdef] },
            PartialTaiList::Consecutive { plmn: plmn(), first_tac: 100, count: 4 },
            PartialTaiList::DifferentPlmns(vec![(plmn(), 7), (Plmn::new([1, 1, 1], &[2, 2, 2]).unwrap(), 9)]),
        ];
        assert_eq!(decode_tai_list(&encode_tai_list(&t).unwrap()).unwrap(), t);
        assert_eq!(decode_dnn(&encode_dnn("internet.mnc093.mcc208.gprs").unwrap()).unwrap(), "internet.mnc093.mcc208.gprs");
        assert!(encode_dnn("a..b").is_err());
        let a = SessionAmbr::from_kbps(1_000_000, 50_000);
        assert_eq!(SessionAmbr::decode(&a.encode()).unwrap(), a);
        assert_eq!(a.dl_kbps(), Some(1_000_000));
        assert_eq!(ambr_unit_kbps(6), Some(1024));
    }

    #[test]
    fn qos_rules_and_flow_descs_roundtrip() {
        let f = |id, dir, comps| PacketFilter { id, direction: dir, components: comps };
        let rules = vec![
            QosRule { id: 1, op: QR_CREATE, default_rule: true, filters: vec![f(1, 3, vec![PfComponent { ty: 1, value: vec![] }])], precedence: 255, qfi: 1, segregation: false },
            QosRule { id: 2, op: QR_CREATE, default_rule: false, filters: vec![f(2, 2, vec![PfComponent { ty: 0x30, value: vec![17] }, PfComponent { ty: 0x41, value: vec![0, 80, 0, 90] }])], precedence: 10, qfi: 5, segregation: true },
            QosRule { id: 3, op: QR_MODIFY_DELETE_FILTERS, default_rule: false, filters: vec![f(2, 0, vec![])], precedence: 1, qfi: 5, segregation: false },
            QosRule { id: 4, op: QR_DELETE, default_rule: false, filters: vec![], precedence: 0, qfi: 0, segregation: false },
        ];
        assert_eq!(decode_qos_rules(&encode_qos_rules(&rules).unwrap()).unwrap(), rules);
        let d = vec![QosFlowDesc { qfi: 5, op: 1, params: vec![(1, vec![5]), (2, vec![1, 0, 10])] }, QosFlowDesc { qfi: 6, op: 2, params: vec![] }];
        assert_eq!(decode_qos_flow_descs(&encode_qos_flow_descs(&d).unwrap()).unwrap(), d);
    }

    #[test]
    fn timers_and_causes() {
        assert_eq!(gprs_timer2_secs(0b001_00011), Some(180));
        assert_eq!(gprs_timer2_secs(0xe0), None);
        assert_eq!(gprs_timer3_secs(0b000_00001), Some(600));
        assert_eq!(gprs_timer3_secs(0b100_00010), Some(60));
        assert_eq!(mm_cause_name(111), Some("Protocol error, unspecified"));
        assert_eq!(sm_cause_name(27), Some("Missing or unknown DNN"));
        assert_eq!(NasError::UnknownMessageType(0).cause(), Some(97));
        assert_eq!(NasError::Truncated.cause(), Some(96));
        assert_eq!(NasError::UnknownEpd(0).cause(), None);
    }
    #[test]
    fn unknown_optional_ie_is_ignored_and_reported() {
        use crate::nas_mm::*;
        let m = NasMessage::mm(MT_REGISTRATION_COMPLETE);
        let mut w = m.encode().unwrap();
        w.extend_from_slice(&[0x20, 0x02, 0xaa, 0xbb]); // unknown TLV (not comprehension required)
        w.extend_from_slice(&[0x7a, 0x00, 0x01, 0xcc]); // unknown TLV-E
        w.extend_from_slice(&[0xf5]); // unknown type 1
        w.extend_from_slice(&[0x73, 0x00, 0x11, 0x01, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]); // known SOR container (17 octets) after unknowns
        let d = decode_message(&w).unwrap();
        assert_eq!(d.get("SOR transparent container").map(|v| v.len()), Some(17));
        assert_eq!(d.unknown.len(), 3);
        assert_eq!(d.unknown[0], UnknownIe { iei: 0x20, value: vec![0xaa, 0xbb] });
        assert_eq!(d.unknown[1], UnknownIe { iei: 0x7a, value: vec![0xcc] });
        assert_eq!(d.unknown[2], UnknownIe { iei: 0xf5, value: vec![5] });
        // The same IE twice keeps the first occurrence (7.6.3).
        let sor = |fill: u8| [vec![0x73, 0x00, 0x11], vec![fill; 17]].concat();
        let mut w = m.encode().unwrap();
        w.extend_from_slice(&sor(0x11));
        w.extend_from_slice(&sor(0x22));
        assert_eq!(decode_message(&w).unwrap().get("SOR transparent container"), Some(&[0x11u8; 17][..]));
    }

    /// TS 24.007 11.2.6 + TS 24.501 7.5.1 b): unknown IEs coded "comprehension required" reject the message (#96).
    #[test]
    fn comprehension_required_unknown_ie_is_rejected_with_cause_96() {
        use crate::nas_mm::*;
        let base = NasMessage::mm(MT_REGISTRATION_COMPLETE).encode().unwrap();
        for ie in [&[0x03u8, 0x01, 0xaa][..], &[0x0f, 0x00][..], &[0x7e, 0x00, 0x01, 0xcc][..], &[0x7f, 0x00, 0x00][..]] {
            let mut w = base.clone();
            w.extend_from_slice(ie);
            let e = decode_message(&w).unwrap_err();
            assert_eq!(e, NasError::ComprehensionRequired(ie[0]));
            assert_eq!(e.cause(), Some(CAUSE_INVALID_MANDATORY_INFO));
        }
        // 0x10 (bits 8-5 = 0001) and 0x7d are not comprehension required (7C/7D were, before 24.007 V17.5).
        for ie in [&[0x10u8, 0x00][..], &[0x7d, 0x00, 0x00][..], &[0x7c, 0x00, 0x00][..]] {
            let mut w = base.clone();
            w.extend_from_slice(ie);
            assert_eq!(decode_message(&w).unwrap().unknown.len(), 1, "{ie:02x?}");
        }
    }

    /// TS 24.501 7.7.1 (syntactically incorrect optional IE = not present), 7.6.2 (out of sequence ignored) and the
    /// clause 8 Length column (`nas_len.rs`) as the definition of "syntactically incorrect".
    #[test]
    fn optional_ie_length_and_sequence_rules() {
        use crate::nas_mm::*;
        // Registration request: 5GS registration type + ngKSI (one octet), 5GS mobile identity (LV-E, 4..n).
        let mut w = vec![0x7e, 0x00, MT_REGISTRATION_REQUEST, 0x01, 0x00, 0x04, 0xf2, 0x00, 0x00, 0x00];
        // 5GMM capability (0x10, TLV 1..13): empty content is out of range -> dropped, the next IE still decodes.
        w.extend_from_slice(&[0x10, 0x00]);
        w.extend_from_slice(&[0x2e, 0x02, 0xaa, 0xbb]); // UE security capability (2..8): fine
        let d = decode_message(&w).unwrap();
        assert!(d.get("5GMM capability").is_none());
        assert_eq!(d.get("UE security capability"), Some(&[0xaau8, 0xbb][..]));
        assert_eq!(d.ignored, vec![IgnoredIe { iei: 0x10, name: "5GMM capability", reason: IgnoreReason::BadLength }]);
        // Out of sequence: 0x2e (UE security capability) is listed before 0x10 (5GMM capability)? No: 0x10 comes first
        // in the table, so 0x2e followed by 0x10 is out of sequence and 0x10 is ignored.
        let mut w = vec![0x7e, 0x00, MT_REGISTRATION_REQUEST, 0x01, 0x00, 0x04, 0xf2, 0x00, 0x00, 0x00];
        w.extend_from_slice(&[0x2e, 0x02, 0xaa, 0xbb, 0x10, 0x01, 0x07]);
        let d = decode_message(&w).unwrap();
        assert!(d.get("5GMM capability").is_none());
        assert_eq!(d.ignored.len(), 1);
        assert_eq!(d.ignored[0].reason, IgnoreReason::OutOfSequence);
        // A mandatory LV-E IE below its minimum (5GS mobile identity needs 4 octets): cause #96.
        let w = vec![0x7e, 0x00, MT_REGISTRATION_REQUEST, 0x01, 0x00, 0x02, 0xf2, 0x00];
        let e = decode_message(&w).unwrap_err();
        assert_eq!(e, NasError::BadLength("5GS mobile identity"));
        assert_eq!(e.cause(), Some(CAUSE_INVALID_MANDATORY_INFO));
    }

    #[test]
    fn bad_mandatory_information_maps_to_cause_96() {
        use crate::nas_mm::*;
        use crate::nas_sm::*;
        // Registration request cut inside / before the mandatory mobile identity.
        for w in [&[0x7e, 0x00, 0x41][..], &[0x7e, 0x00, 0x41, 0x01][..], &[0x7e, 0x00, 0x41, 0x01, 0x00][..], &[0x7e, 0x00, 0x41, 0x01, 0x00, 0x0b, 0xf2][..]] {
            let e = decode_message(w).unwrap_err();
            assert_eq!(e.cause(), Some(CAUSE_INVALID_MANDATORY_INFO), "{w:02x?} -> {e:?}");
        }
        // Mandatory LV length beyond the message (Authentication request ABBA).
        let e = decode_message(&[0x7e, 0x00, 0x56, 0x00, 0x05, 0x01]).unwrap_err();
        assert_eq!(e, NasError::BadLength("ABBA"));
        assert_eq!(e.cause(), Some(96));
        // 5GSM: PDU session establishment reject without its mandatory cause.
        let e = decode_message(&[0x2e, 0x01, 0x01, MT_PDU_SESSION_ESTABLISHMENT_REJECT]).unwrap_err();
        assert_eq!(e, NasError::MissingMandatory("5GSM cause"));
        // Optional IE with a length that overruns the message.
        let e = decode_message(&[0x7e, 0x00, MT_REGISTRATION_REJECT, 0x0b, 0x5f, 0x05, 0x01]).unwrap_err();
        assert_eq!(e.cause(), Some(96));
        // Unknown message types: #97; unknown EPD: ignored (no cause).
        assert_eq!(decode_message(&[0x7e, 0x00, 0x3f]).unwrap_err().cause(), Some(CAUSE_MSG_TYPE_NONEXISTENT));
        assert_eq!(decode_message(&[0x2e, 0x01, 0x01, 0xff]).unwrap_err().cause(), Some(97));
        assert_eq!(decode_message(&[0x00, 0x00, 0x41]).unwrap_err().cause(), None);
        // Security-protected message with reserved header type, and truncated envelope.
        assert!(matches!(decode_pdu(&[0x7e, 0x05, 0, 0, 0, 0, 0, 0x7e, 0, 0x64, 0x11]), Err(NasError::BadSecurityHeader(5))));
        assert_eq!(decode_pdu(&[0x7e, 0x01, 1, 2, 3]).unwrap_err(), NasError::Truncated);
        // Plain 5GMM message inside decode_message must have header type 0.
        assert_eq!(decode_message(&[0x7e, 0x01, 0x64, 0x11]).unwrap_err(), NasError::BadSecurityHeader(1));
    }

    #[test]
    fn encode_rejects_bad_input() {
        use crate::nas_mm::*;
        let e = NasMessage::mm(MT_REGISTRATION_REJECT).encode().unwrap_err();
        assert_eq!(e, NasError::MissingMandatory("5GMM cause"));
        let e = NasMessage::mm(MT_REGISTRATION_REJECT).with("5GMM cause", &[1, 2]).encode().unwrap_err();
        assert_eq!(e, NasError::BadLength("5GMM cause"));
        let e = NasMessage::mm(MT_REGISTRATION_REJECT).with("5GMM cause", &[1]).with("Nope", &[1]).encode().unwrap_err();
        assert_eq!(e, NasError::UnknownIeName("Nope".to_string()));
        let e = NasMessage::mm(0x3f).encode().unwrap_err();
        assert_eq!(e, NasError::UnknownMessageType(0x3f));
        let e = NasMessage::mm(MT_REGISTRATION_ACCEPT).with("5GS registration result", &[1]).with("T3512 value", &[0; 300]).encode().unwrap_err();
        assert_eq!(e, NasError::BadLength("T3512 value"));
    }

    #[test]
    fn security_protected_envelope_roundtrip() {
        use crate::nas_mm::*;
        let inner = NasMessage::mm(MT_STATUS_5GMM).with("5GMM cause", &[96]);
        for sec in SEC_INTEGRITY..=SEC_INTEGRITY_CIPHERED_NEW_CTX {
            let sp = SecurityProtected { sec_hdr: sec, mac: [1, 2, 3, 4], seq: 9, payload: inner.encode().unwrap() };
            let w = sp.encode().unwrap();
            assert_eq!(&w[..2], &[0x7e, sec]);
            match decode_pdu(&w).unwrap() {
                NasPdu::Protected(d) => {
                    assert_eq!(d, sp);
                    if !d.is_ciphered() {
                        assert_eq!(d.inner().unwrap(), inner);
                    }
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(decode_pdu(&inner.encode().unwrap()).unwrap(), NasPdu::Plain(inner.clone()));
        assert!(SecurityProtected { sec_hdr: 0, mac: [0; 4], seq: 0, payload: vec![] }.encode().is_err());
        assert!(SecurityProtected { sec_hdr: 5, mac: [0; 4], seq: 0, payload: vec![] }.encode().is_err());
    }

    #[test]
    fn decoder_never_panics_on_garbage_and_truncation() {
        let mut s = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..4000 {
            let n = (next() % 40) as usize;
            let mut b: Vec<u8> = (0..n).map(|_| next() as u8).collect();
            if n > 3 && next() % 2 == 0 {
                b[0] = if next() % 2 == 0 { EPD_5GMM } else { EPD_5GSM };
                b[1] = if b[0] == EPD_5GMM { 0 } else { b[1] };
            }
            let _ = decode_pdu(&b);
        }
        // Every strict prefix of a long valid message either fails cleanly or
        // decodes (when it ends on an IE boundary), and never panics.
        use crate::nas_mm::*;
        let m = NasMessage::mm(MT_REGISTRATION_ACCEPT).with("5GS registration result", &[1]).with("T3512 value", &[0x21]).with("EAP message", &[1, 2, 0, 5, 1]);
        let w = m.encode().unwrap();
        for k in 0..w.len() {
            let _ = decode_message(&w[..k]);
        }
        assert!(decode_message(&w[..w.len() - 1]).is_err());
    }

}

/// Independent-decoder oracle: messages are encoded with random IE presence
/// and content, decoded back by our decoder, and then decoded by Wireshark's
/// `nas-5gs` dissector (tshark). Skipped, not failed, when tshark/text2pcap
/// are missing.
#[cfg(test)]
mod oracle {
    use super::*;
    use crate::nas_mm::MM_MESSAGES;
    use crate::nas_sm::SM_MESSAGES;
    use alloc::collections::BTreeMap;
    use std::io::Write;
    use std::process::Command;

    pub(super) struct Rng(pub u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        pub(super) fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn byte(&mut self) -> u8 {
            self.next() as u8
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.byte()).collect()
        }
        fn digits(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.below(10) as u8).collect()
        }
        /// `base + below(span)` random bytes.
        fn rb(&mut self, base: usize, span: u64) -> Vec<u8> {
            let n = base + self.below(span) as usize;
            self.bytes(n)
        }
        fn ascii(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| b'a' + self.below(26) as u8).collect()
        }
    }

    fn tools_present() -> bool {
        Command::new("tshark").arg("--version").output().is_ok() && Command::new("text2pcap").arg("--version").output().is_ok()
    }

    /// Decode each hex PDU with tshark; returns one text block per frame.
    fn tshark_frames(hexes: &[String]) -> Vec<String> {
        let dir = std::env::temp_dir().join(format!("sw_nas_oracle_{}_{}", std::process::id(), hexes.len()));
        std::fs::create_dir_all(&dir).unwrap();
        let txt = dir.join("in.txt");
        let mut f = std::fs::File::create(&txt).unwrap();
        for h in hexes {
            let b: Vec<u8> = (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect();
            for (o, chunk) in b.chunks(16).enumerate() {
                write!(f, "{:06x}", o * 16).unwrap();
                for x in chunk {
                    write!(f, " {x:02x}").unwrap();
                }
                writeln!(f).unwrap();
            }
            writeln!(f).unwrap();
        }
        drop(f);
        let pcap = dir.join("in.pcap");
        let st = Command::new("text2pcap").args(["-q", "-l", "147"]).arg(&txt).arg(&pcap).status().unwrap();
        assert!(st.success(), "text2pcap failed");
        let out = Command::new("tshark")
            .args(["-o", "uat:user_dlts:\"User 0 (DLT=147)\",\"nas-5gs\",\"0\",\"\",\"0\",\"\"", "-r"])
            .arg(&pcap)
            .arg("-V")
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        let mut frames: Vec<String> = Vec::new();
        for l in s.lines() {
            if l.starts_with("Frame ") {
                frames.push(String::new());
            }
            if let Some(last) = frames.last_mut() {
                last.push_str(l);
                last.push('\n');
            }
        }
        assert_eq!(frames.len(), hexes.len(), "tshark frame count");
        frames
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// IEs whose content Wireshark 4.6.9 has no dissector for; its "IE not
    /// dissected yet" warning is tolerated for these (the IE is still located
    /// by IEI and length, which is what is checked).
    const ORACLE_OPAQUE: &[&str] = &[
        "N3QAI",
        "Non-3GPP delay budget",
        "Protocol description",
        "Received MBS container",
        "Remote UE context connected",
        "Remote UE context disconnected",
        "Requested MBS container",
        "URSP rule enforcement reports",
    ];

    /// IEs of TS 24.501 V19.8.0 that Wireshark 4.6.9 does not know at all (added from the spec text).
    const NOT_IN_WIRESHARK: &[&str] = &[
        "Requested LP-WUSPS assistance information",
        "Negotiated LP-WUSPS assistance information",
        "Updated LP-WUSPS assistance information",
        "LP-WUS status",
        "AUN3 device security key",
        "DS-TT Ethernet port MAC address",
        "ECN marking for L4S indication",
        "ATSSS container",
        "Non-3GPP device information",
    ];

    /// Rows (message type, IE) that exist in the V19.8.0 tables but that Wireshark 4.6.9 has no entry for in that message.
    const NOT_IN_WIRESHARK_ROWS: &[(u8, &str)] = &[
        (crate::nas_mm::MT_CONTROL_PLANE_SERVICE_REQUEST, "Additional information"),
        (crate::nas_mm::MT_SERVICE_REJECT, "Access technology utilization control"),
        (crate::nas_mm::MT_AUTHENTICATION_RESULT, "AUN3 device security key"),
        (crate::nas_mm::MT_RELAY_KEY_ACCEPT, "EAP message"),
        (crate::nas_mm::MT_RELAY_KEY_REJECT, "EAP message"),
    ];

    /// Expert/malformed findings in a tshark frame (any severity, including notes).
    fn bad_text(f: &str, opaque_present: bool) -> Option<String> {
        let lines: Vec<&str> = f.lines().collect();
        let mut found = Vec::new();
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim();
            if opaque_present && t.contains("IE not dissected yet") {
                continue;
            }
            if t.starts_with("[Expert Info") || t.contains("Extraneous Data") && !t.starts_with('[') {
                found.push(t.to_string());
            } else if t.starts_with("[Malformed") {
                found.push(format!("{} (after: {})", t, lines.get(i.wrapping_sub(1)).map(|s| s.trim()).unwrap_or("")));
            }
        }
        if found.is_empty() {
            None
        } else {
            found.dedup();
            Some(found.join(" | "))
        }
    }

    fn plmn(r: &mut Rng) -> Plmn {
        let n = 2 + r.below(2) as usize;
        let mnc = r.digits(n);
        Plmn::new([r.below(10) as u8, r.below(10) as u8, r.below(10) as u8], &mnc).unwrap()
    }

    fn snssai(r: &mut Rng) -> Snssai {
        let mut s = Snssai::new(1 + r.below(4) as u8, if r.below(2) == 0 { None } else { Some(r.below(0xff_ffff) as u32) });
        if r.below(3) == 0 {
            s.mapped_sst = Some(1 + r.below(4) as u8);
            if s.sd.is_some() && r.below(2) == 0 {
                s.mapped_sd = Some([r.byte(), r.byte(), r.byte()]);
            }
        }
        s
    }

    fn guti(r: &mut Rng) -> MobileIdentity {
        MobileIdentity::Guti5g { plmn: plmn(r), amf_region: r.byte(), amf_set: r.below(1024) as u16, amf_pointer: r.below(64) as u8, tmsi: r.next() as u32 }
    }

    fn mobile_identity(r: &mut Rng) -> MobileIdentity {
        match r.below(6) {
            0 => {
                let (p, ri, ms) = (plmn(r), r.digits(4), r.digits(10));
                MobileIdentity::suci_null(p, &ri, &ms)
            }
            1 => MobileIdentity::SuciImsi { plmn: plmn(r), routing_indicator: r.digits(4), scheme: 1 + r.below(2) as u8, hn_key_id: r.byte(), output: r.rb(8, 40) },
            2 => guti(r),
            3 => MobileIdentity::Imei(r.digits(15)),
            4 => MobileIdentity::Imeisv(r.digits(16)),
            _ => MobileIdentity::STmsi { amf_set: r.below(1024) as u16, amf_pointer: r.below(64) as u8, tmsi: r.next() as u32 },
        }
    }

    fn nssai_list(r: &mut Rng) -> Vec<u8> {
        let n = 1 + r.below(4) as usize;
        let l: Vec<Snssai> = (0..n)
            .map(|_| {
                let mut s = snssai(r);
                s.mapped_sst = None;
                s.mapped_sd = None;
                s
            })
            .collect();
        encode_nssai(&l).unwrap()
    }

    fn tai_list(r: &mut Rng) -> Vec<u8> {
        let tacs: Vec<u32> = (0..1 + r.below(4)).map(|_| r.below(0xff_ffff) as u32).collect();
        encode_tai_list(&[
            PartialTaiList::NonConsecutive { plmn: plmn(r), tacs },
            PartialTaiList::Consecutive { plmn: plmn(r), first_tac: r.below(0xff_ffff) as u32, count: 1 + r.below(16) as u8 },
            PartialTaiList::DifferentPlmns((0..1 + r.below(3)).map(|_| (plmn(r), r.below(0xff_ffff) as u32)).collect()),
        ])
        .unwrap()
    }

    fn eap(r: &mut Rng) -> Vec<u8> {
        let k = r.below(10) as usize;
        let mut v = vec![1 + r.below(2) as u8, r.byte(), 0, (5 + k) as u8, 1];
        v.extend(r.ascii(k));
        v
    }

    fn qos_rules(r: &mut Rng) -> Vec<u8> {
        let mut rules = Vec::new();
        for id in 1..=1 + r.below(3) as u8 {
            let op = 1 + r.below(6) as u8;
            let mk = |r: &mut Rng, i: u8| {
                let comps = match r.below(4) {
                    0 => vec![PfComponent { ty: 1, value: vec![] }],
                    1 => vec![PfComponent { ty: 0x10, value: r.bytes(8) }, PfComponent { ty: 0x30, value: vec![17] }],
                    2 => vec![PfComponent { ty: 0x21, value: r.bytes(17) }, PfComponent { ty: 0x41, value: r.bytes(4) }],
                    _ => vec![PfComponent { ty: 0x50, value: r.bytes(2) }, PfComponent { ty: 0x70, value: r.bytes(2) }],
                };
                PacketFilter { id: i, direction: 1 + r.below(3) as u8, components: comps }
            };
            let filters = match op {
                QR_CREATE | QR_MODIFY_ADD | QR_MODIFY_REPLACE => (0..1 + r.below(3) as u8).map(|i| mk(r, i + 1)).collect(),
                QR_MODIFY_DELETE_FILTERS => (0..1 + r.below(3) as u8).map(|i| PacketFilter { id: i + 1, direction: 0, components: vec![] }).collect(),
                _ => vec![],
            };
            rules.push(QosRule { id, op, default_rule: r.below(2) == 0, filters, precedence: r.byte(), qfi: r.below(64) as u8, segregation: r.below(2) == 0 });
        }
        encode_qos_rules(&rules).unwrap()
    }

    fn qos_flow_descs(r: &mut Rng) -> Vec<u8> {
        let l: Vec<QosFlowDesc> = (0..1 + r.below(3))
            .map(|i| QosFlowDesc {
                qfi: 1 + i as u8,
                op: 1 + r.below(3) as u8,
                params: vec![(1, vec![r.byte()]), (2, r.bytes(3)), (3, r.bytes(3)), (4, r.bytes(3)), (5, r.bytes(3)), (6, r.bytes(2))][..r.below(7) as usize].to_vec(),
            })
            .collect();
        encode_qos_flow_descs(&l).unwrap()
    }

    fn lv(v: &[u8]) -> Vec<u8> {
        let mut o = vec![v.len() as u8];
        o.extend_from_slice(v);
        o
    }

    /// IE contents accepted without any expert/malformed finding by Wireshark
    /// 4.6.9, found by a randomized search per IE (shortest non-empty candidate kept) (the IE content structure of
    /// these Rel-16..19 IEs is not typed in this module). Typed IEs use the
    /// generators in `sample`.
    const WS_SAMPLES: &[(&str, &[&str])] = &[
    // IEs of TS 24.501 V19.8.0 that Wireshark 4.6.9 does not dissect yet (added from the spec text, lengths from clause 8).
    ("Requested LP-WUSPS assistance information", &["00"]),
    ("Negotiated LP-WUSPS assistance information", &["00"]),
    ("Updated LP-WUSPS assistance information", &["00"]),
    ("LP-WUS status", &["00"]),
    ("AUN3 device security key", &["000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021"]),
    ("DS-TT Ethernet port MAC address", &["001122334455"]),
    ("ECN marking for L4S indication", &["00"]),
    ("ATSSS container", &["00"]),
    ("Non-3GPP device information", &["00010203"]),
    ("5G-GUTI", &["00"]),
    ("5GMM capability", &["00"]),
    ("5GMM cause", &["a0"]),
    ("5GS additional request result", &["00"]),
    ("5GS network feature support", &["00"]),
    ("5GS registration result", &["00"]),
    ("5GS update type", &["00"]),
    ("5GSM capability", &["00"]),
    ("5GSM cause", &["59"]),
    ("5GSM congestion re-attempt indicator", &["00"]),
    ("5GSM network feature support", &["00"]),
    ("ABBA", &["00"]),
    ("ATSSS container", &["00"]),
    ("AUN3 device security key", &["0000"]),
    ("AUN3 indication", &["00"]),
    ("Access type", &["01"]),
    ("Additional 5G security information", &["00"]),
    ("Additional GUTI", &["00"]),
    ("Additional configuration indication", &["01"]),
    ("Additional information", &["00"]),
    ("Additional information requested", &["00"]),
    ("Allowed NSSAI", &["0105"]),
    ("Allowed PDU session status", &["0203"]),
    ("Allowed SSC mode", &["01"]),
    ("Alternative NSSAI", &["000403020406"]),
    ("Alternative S-NSSAI", &["00"]),
    ("Always-on PDU session indication", &["01"]),
    ("Always-on PDU session requested", &["01"]),
    ("Authentication failure parameter", &["0202210280031000010301000210"]),
    ("Authentication parameter AUTN", &["00210410010400211080102102040301"]),
    ("Authentication parameter RAND", &["8cad6c93a0fc1951ab461e8456698ffc"]),
    ("Authentication response parameter", &["00"]),
    ("Authorized QoS flow descriptions", &["020000"]),
    ("Authorized QoS rules", &["9fc93480fc41"]),
    ("Back-off timer value", &["00"]),
    ("CAG information list", &["0102000203"]),
    ("CIoT small data container", &["000210041010"]),
    ("Ciphering key data", &[""]),
    ("Configuration update indication", &["01"]),
    ("Configured NSSAI", &["0101"]),
    ("Control plane only indication", &["01"]),
    ("DNN", &["00"]),
    ("Disaster return registration wait range", &["0702"]),
    ("EAP message", &["03000004"]),
    ("EPS NAS message container", &["bf"]),
    ("EPS bearer context status", &["0302"]),
    ("Emergency number list", &["0102"]),
    ("Equivalent PLMNs", &["020404"]),
    ("Equivalent SNPNs", &["000021101002800180"]),
    ("Ethernet header compression configuration", &["00"]),
    ("Extended 5GMM cause", &["00"]),
    ("Extended CAG information list", &["000103048003"]),
    ("Extended LADN information", &[""]),
    ("Extended emergency number list", &["00"]),
    ("Extended protocol configuration options", &["00"]),
    ("Extended rejected NSSAI", &["001001"]),
    ("Feature authorization indication", &["00"]),
    ("Forbidden TAIs for regional provision of service", &["80010410002104"]),
    ("Forbidden TAIs for roaming", &["ef442272"]),
    ("Full name for network", &["00"]),
    ("IMEISV", &["00"]),
    ("IMEISV request", &["01"]),
    ("IP header compression configuration", &["020100"]),
    ("Integrity protection maximum data rate", &["7c5d"]),
    ("LADN indication", &["00"]),
    ("LADN information", &["02042100"]),
    ("Last visited registered TAI", &["962417be50ca"]),
    ("List of PLMNs to be used in disaster condition", &["020104"]),
    ("Local time zone", &["9b"]),
    ("Lower bound timer value", &["00"]),
    ("MA PDU session information", &["01"]),
    ("MICO indication", &["01"]),
    ("MS determined PLMN with disaster condition", &["048001"]),
    ("Mapped EPS bearer contexts", &["03030300"]),
    ("Maximum number of supported packet filters", &["b88c"]),
    ("Maximum time offset", &["00"]),
    ("Mobile station classmark 2", &["00"]),
    ("N3IWF identifier", &["00"]),
    ("N3QAI", &["00"]),
    ("N5GC indication", &["01"]),
    ("NAS message container", &["0202008021000280"]),
    ("NID", &["808000018001"]),
    ("NSAG information", &["03010004"]),
    ("NSSAI inclusion mode", &["01"]),
    ("NSSRG information", &["000101"]),
    ("Negotiated DRX parameters", &["00"]),
    ("Negotiated NB-N1 mode DRX parameters", &["00"]),
    ("Negotiated PEIPS assistance information", &["00"]),
    ("Negotiated WUS assistance information", &["00"]),
    ("Negotiated extended DRX parameters", &["00"]),
    ("Network daylight saving time", &["00"]),
    ("Network slicing indication", &["01"]),
    ("Non-3GPP NW provided policies", &["01"]),
    ("Non-3GPP access path switching indication", &["00"]),
    ("Non-3GPP de-registration timer value", &["00"]),
    ("Non-3GPP delay budget", &["00"]),
    ("Non-3GPP path switching information", &["00"]),
    ("Non-IMEISV PEI", &["00"]),
    ("Non-current native NAS KSI", &["01"]),
    ("Old PDU session ID", &["9e"]),
    ("On-demand NSSAI", &["03020301"]),
    ("Operator-defined access category definitions", &["03000200"]),
    ("PDU address", &["0104010102"]),
    ("PDU session ID", &["6f"]),
    ("PDU session pair ID", &["00"]),
    ("PDU session reactivation result", &["0104"]),
    ("PDU session reactivation result error cause", &["0506"]),
    ("PDU session status", &["52e4"]),
    ("PDU session type", &["01"]),
    ("Paging restriction", &["00"]),
    ("Partially allowed NSSAI", &[""]),
    ("Partially rejected NSSAI", &["0000"]),
    ("Payload container", &["00"]),
    ("Payload container information", &["01"]),
    ("Payload container type", &["01"]),
    ("Pending NSSAI", &["0101"]),
    ("Port management information container", &["00"]),
    ("Priority indicator", &["01"]),
    ("Protocol description", &["00"]),
    ("RAN timing synchronization", &["00"]),
    ("Access technology utilization control", &["8010"]),
    ("RQ timer value", &["da"]),
    ("RSN", &["00"]),
    ("Re-attempt indicator", &["00"]),
    ("Received MBS container", &["00"]),
    ("Registration wait range", &["0406"]),
    ("Rejected NSSAI", &["1ed4"]),
    ("Relay key request parameters", &["0202000605000501060007060704050004060007"]),
    ("Relay key response parameters", &["4bfe8e32f98cdf490251ba38cc55b5b38401395e"]),
    ("Release assistance indication", &["01"]),
    ("Remote UE context connected", &["00"]),
    ("Remote UE context disconnected", &["00"]),
    ("Replayed S1 UE security capabilities", &["0101"]),
    ("Request type", &["01"]),
    ("Requested DRX parameters", &["00"]),
    ("Requested MBS container", &["00"]),
    ("Requested NB-N1 mode DRX parameters", &["00"]),
    ("Requested NSSAI", &["0105"]),
    ("Requested PEIPS assistance information", &["00"]),
    ("Requested QoS flow descriptions", &["028080"]),
    ("Requested QoS rules", &[""]),
    ("Requested T3512 value", &["00"]),
    ("Requested WUS assistance information", &["00"]),
    ("Requested extended DRX parameters", &["00"]),
    ("Requested mapped NSSAI", &["0021"]),
    ("S-NSSAI", &["00"]),
    ("S-NSSAI location validity information", &[""]),
    ("S-NSSAI time validity information", &["0202040600"]),
    ("S1 UE network capability", &["0105"]),
    ("SM PDU DN request container", &["00"]),
    ("SMS indication", &["01"]),
    ("SOR transparent container", &["0000060306030003050400020407010000030505"]),
    ("SSC mode", &["01"]),
    ("Selected EPS NAS security algorithms", &["d3"]),
    ("Service area list", &["e4810490"]),
    ("Service-level-AA container", &["80"]),
    ("Serving PLMN rate control", &["0505"]),
    ("Session AMBR", &["a11da3fb259f"]),
    ("Short name for network", &["00"]),
    ("Suggested interface identifier", &["0121031021"]),
    ("Supported codecs", &["1000"]),
    ("T3324 value", &["00"]),
    ("T3346 value", &["00"]),
    ("T3447 value", &["00"]),
    ("T3448 value", &["00"]),
    ("T3502 value", &["00"]),
    ("T3512 value", &["00"]),
    ("TAI list", &["00020606010305"]),
    ("TNAN information", &["00"]),
    ("Truncated 5G-S-TMSI configuration", &["00"]),
    ("Type 6 IE container", &[""]),
    ("UE radio capability ID", &["b7"]),
    ("UE radio capability ID deletion indication", &["01"]),
    ("UE request type", &["00"]),
    ("UE security capability", &["f2f0"]),
    ("UE status", &["00"]),
    ("UE's usage setting", &["00"]),
    ("UE-DS-TT residence time", &["0703050000050001"]),
    ("URSP rule enforcement reports", &["00"]),
    ("Unavailability configuration", &["00"]),
    ("Unavailability information", &["00"]),
    ("Universal time and local time zone", &["7f88bbbd6135aa"]),
    ("Updated PEIPS assistance information", &["00"]),
    ("Uplink data status", &["8004"]),
    ];

    fn unhex(h: &str) -> Vec<u8> {
        (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    /// Valid content for an IE of the given table name.
    pub(super) fn sample(name: &str, r: &mut Rng) -> Vec<u8> {
        match name {
            "5GS registration type" => vec![(1 + r.below(4) as u8) | (r.below(2) as u8) << 3],
            "ngKSI" => vec![ngksi(r.below(2) == 0, r.below(8) as u8)],
            "Non-current native NAS KSI" => vec![ngksi(false, r.below(7) as u8)],
            "Spare half octet" => vec![0],
            "De-registration type" => vec![(r.below(2) as u8) << 3 | (r.below(2) as u8) << 2 | (1 + r.below(3) as u8)],
            "Service type" => vec![r.below(4) as u8],
            "Control plane service type" => vec![r.below(3) as u8],
            "Identity type" => vec![1 + r.below(5) as u8],
            "Access type" => vec![1 + r.below(2) as u8],
            "Payload container type" => vec![8],
            "Payload container" => r.rb(1, 30),
            "5GS mobile identity" | "Mobile identity" => mobile_identity(r).encode().unwrap(),
            "Additional GUTI" | "5G-GUTI" => guti(r).encode().unwrap(),
            "5G-S-TMSI" => MobileIdentity::STmsi { amf_set: r.below(1024) as u16, amf_pointer: r.below(64) as u8, tmsi: r.next() as u32 }.encode().unwrap(),
            "IMEISV" => MobileIdentity::Imeisv(r.digits(16)).encode().unwrap(),
            "Non-IMEISV PEI" => MobileIdentity::Imei(r.digits(15)).encode().unwrap(),
            "Requested NSSAI" | "Allowed NSSAI" | "Configured NSSAI" | "Pending NSSAI" => nssai_list(r),
            "S-NSSAI" | "Alternative S-NSSAI" => snssai(r).encode().unwrap(),
            "Rejected NSSAI" => {
                let s = snssai(r);
                let mut e = s.encode().unwrap();
                e.truncate(if s.sd.is_some() { 4 } else { 1 });
                let mut v = vec![(e.len() as u8) << 4 | r.below(2) as u8];
                v.extend(e);
                v
            }
            "TAI list" | "Forbidden TAIs for roaming" | "Forbidden TAIs for regional provision of service" | "Service area list" => tai_list(r),
            "Last visited registered TAI" => {
                let mut v = plmn(r).encode().to_vec();
                v.extend_from_slice(&r.bytes(3));
                v
            }
            "Equivalent PLMNs" | "List of PLMNs to be used in disaster condition" => (0..1 + r.below(10)).flat_map(|_| plmn(r).encode()).collect(),
            "MS determined PLMN with disaster condition" => plmn(r).encode().to_vec(),
            "DNN" => encode_dnn(["internet", "ims", "iot.mnc001.mcc001.gprs"][r.below(3) as usize]).unwrap(),
            "LADN information" => {
                let mut v = lv(&encode_dnn("ladn.example").unwrap());
                v.extend(lv(&tai_list(r)));
                v
            }
            "LADN indication" => lv(&encode_dnn("ladn.example").unwrap()),
            "Session AMBR" => SessionAmbr { dl_unit: 1 + r.below(16) as u8, dl_value: r.next() as u16, ul_unit: 1 + r.below(16) as u8, ul_value: r.next() as u16 }.encode().to_vec(),
            "Authorized QoS rules" | "Requested QoS rules" => qos_rules(r),
            "Authorized QoS flow descriptions" | "Requested QoS flow descriptions" => qos_flow_descs(r),
            "EAP message" => eap(r),
            "NAS message container" => vec![0x7e, 0x00, 0x64, 0x6f],
            "EPS NAS message container" => vec![0x07, 0x60, 0x6f],
            "Extended protocol configuration options" => vec![0x80, 0x00, 0x10, 0x00],
            "Service-level-AA container" => vec![0x10, 0x02, 0x41, 0x42],
            "Full name for network" | "Short name for network" => vec![0x90, 0x00, 0x41, 0x00, 0x42],
            "Emergency number list" => vec![3, 1, 0x11, 0xf2],
            "SOR transparent container" => [vec![0x01], r.bytes(16)].concat(),
            "ABBA" => vec![0, 0],
            "ProSe relay transaction identity" => vec![r.byte()],
            "Authentication parameter RAND" | "Authentication parameter AUTN" | "Authentication response parameter" => r.bytes(16),
            "Authentication failure parameter" => r.bytes(14),
            "5GMM cause" => vec![MM_CAUSES[r.below(MM_CAUSES.len() as u64) as usize].0],
            "5GSM cause" => vec![SM_CAUSES[r.below(SM_CAUSES.len() as u64) as usize].0],
            "Selected NAS security algorithms" | "Selected EPS NAS security algorithms" => vec![r.byte() & 0x77],
            "UE security capability" | "Replayed UE security capabilities" => {
                let n = 2 + 2 * r.below(2) as usize;
                r.bytes(n)
            }
            "Replayed S1 UE security capabilities" => r.bytes(2),
            "IMEISV request" => vec![1],
            "PDU session ID" | "Old PDU session ID" => vec![1 + r.below(15) as u8],
            "PDU session type" | "Selected PDU session type" => vec![1 + r.below(5) as u8],
            "SSC mode" | "Selected SSC mode" | "Allowed SSC mode" => vec![1 + r.below(3) as u8],
            "Integrity protection maximum data rate" | "Maximum number of supported packet filters" => r.bytes(2),
            "PDU address" => match r.below(3) {
                0 => [vec![1], r.bytes(4)].concat(),
                1 => [vec![2], r.bytes(8)].concat(),
                _ => [vec![3], r.bytes(12)].concat(),
            },
            "PDU session status" | "Uplink data status" | "Allowed PDU session status" | "PDU session reactivation result" => r.bytes(2),
            "5GS registration result" => vec![1 + r.below(3) as u8],
            "5GS network feature support" => r.rb(1, 2),
            "MICO indication" | "Network slicing indication" => vec![r.below(2) as u8],
            "NSSAI inclusion mode" => vec![r.below(4) as u8],
            n if n.ends_with(" value") || n == "Non-3GPP de-registration timer value" => vec![r.byte() & 0x1f | (r.below(3) as u8) << 5],
            n => {
                let (_, s) = WS_SAMPLES.iter().find(|(k, _)| *k == n).unwrap_or_else(|| panic!("no sample for IE {n}"));
                unhex(s[r.below(s.len() as u64) as usize])
            }
        }
    }

    /// (largest minimum, smallest maximum) content length over every row named `name` in the message tables.
    #[allow(dead_code)]
    fn spec_len_bounds(name: &str) -> (u32, u32) {
        let (mut lo, mut hi) = (0u32, u32::MAX);
        for (epd, def) in all_defs() {
            let Some(l) = crate::nas_len::lengths(epd, def.msg_type) else { continue };
            for (i, d) in def.ies.iter().enumerate() {
                if d.name == name && !matches!(d.fmt, Fmt::Half | Fmt::TvHalf) {
                    lo = lo.max(l[i].0);
                    hi = hi.min(l[i].1);
                }
            }
        }
        (lo, hi)
    }

    fn gen_message(def: &MsgDef, epd: u8, only: Option<&str>, variant: u32, r: &mut Rng) -> NasMessage {
        let mut m = if epd == EPD_5GMM { NasMessage::mm(def.msg_type) } else { NasMessage::sm(def.msg_type, 1 + r.below(15) as u8, r.byte()) };
        for d in def.ies {
            let present = d.mandatory
                || match only {
                    Some(n) => n == d.name,
                    None => match variant {
                        0 => true,
                        1 => false,
                        _ => r.below(2) == 0,
                    },
                };
            if !present {
                continue;
            }
            m.set(d.name, &sample_fixed(d, r));
        }
        m
    }

    pub(super) fn sample_fixed(d: &IeDef, r: &mut Rng) -> Vec<u8> {
        let mut v = sample(d.name, r);
        match d.fmt {
            Fmt::Half | Fmt::TvHalf => {
                v.truncate(1);
                v[0] &= 0x0f;
            }
            Fmt::V(n) | Fmt::Tv(n) => v.resize(n as usize, 0xa5),
            _ => {}
        }
        v
    }

    /// Wireshark label keywords per IE name where the label differs from the
    /// 24.501 title we use (any one must appear in the decode).
    fn keywords(name: &str) -> Vec<String> {
        let k: &[&str] = match name {
            "ngKSI" | "Non-current native NAS KSI" => &["NAS key set identifier"],
            "Spare half octet" => &[],
            "Disaster return registration wait range" => &["disaster return"],
            "Local time zone" => &["time zone"],
            "Network daylight saving time" => &["daylight saving time"],
            "Short name for network" => &["short name"],
            "T3447 value" => &["t3447"],
            "TAI list" => &["5gs tracking area identity list"],
            "Updated PEIPS assistance information" | "Negotiated PEIPS assistance information" | "Requested PEIPS assistance information" => &["peips assistance information"],
            "Forbidden TAIs for roaming" => &["forbidden tracking areas for roaming"],
            "Forbidden TAIs for regional provision of service" => &["regional provision of service"],
            "Session AMBR" => &["session-ambr"],
            "Authorized QoS flow descriptions" | "Requested QoS flow descriptions" => &["qos flow descriptions"],
            "RQ timer value" => &["rq timer value", "pdu session release time"],
            "MS determined PLMN with disaster condition" => &["determined plmn with disaster condition"],
            "Negotiated NB-N1 mode DRX parameters" | "Requested NB-N1 mode DRX parameters" => &["nb-n1 mode drx parameters"],
            "Negotiated WUS assistance information" | "Requested WUS assistance information" => &["wus assistance information"],
            "Negotiated extended DRX parameters" | "Requested extended DRX parameters" => &["extended drx parameters"],
            "Requested mapped NSSAI" => &["mapped nssai"],
            "S1 UE network capability" => &["ue network capability"],
            "Relay key response parameters" => &["relay key request parameters"],
            "Access technology utilization control" => &["rat utilization control"],
            "Remote UE context connected" | "Remote UE context disconnected" => &["remote ue context list"],
            "Selected NAS security algorithms" => &["nas security algorithms"],
            n => return vec![n.to_lowercase()],
        };
        k.iter().map(|s| s.to_lowercase()).collect()
    }

    fn norm(s: &str) -> String {
        s.to_lowercase().replace("de-registration", "deregistration")
    }

    /// Problems tshark reports for `m` (empty = clean).
    fn judge(m: &NasMessage, f: &str) -> Vec<String> {
        let def = m.def().unwrap();
        let mut probs = Vec::new();
        if m.ies.iter().any(|i| NOT_IN_WIRESHARK.contains(&i.name) || NOT_IN_WIRESHARK_ROWS.contains(&(m.msg_type, i.name))) {
            return probs; // Wireshark 4.6.9 has no dissector: only the spec-text check (tools/ref/check_nas_tables.py) covers these
        }
        let opaque = m.ies.iter().any(|i| ORACLE_OPAQUE.contains(&i.name));
        if let Some(b) = bad_text(f, opaque) {
            probs.push(format!("tshark: {b}"));
        }
        let fl = norm(f);
        if !fl.contains(&format!("message type: {} (0x{:02x})", norm(def.name), def.msg_type)) {
            probs.push("message type name/value not decoded".to_string());
        }
        if probs.is_empty() {
            for ie in &m.ies {
                let k = keywords(ie.name);
                if !k.is_empty() && !k.iter().any(|k| fl.contains(&norm(k))) {
                    probs.push(format!("IE '{}' not shown by tshark", ie.name));
                }
            }
        }
        probs
    }

    fn all_defs() -> Vec<(u8, &'static MsgDef)> {
        MM_MESSAGES.iter().map(|d| (EPD_5GMM, d)).chain(SM_MESSAGES.iter().map(|d| (EPD_5GSM, d))).collect()
    }

    fn report(failures: BTreeMap<String, String>, what: &str) {
        if !failures.is_empty() {
            let mut s = String::new();
            for (k, v) in &failures {
                s.push_str(&format!("{k}: {v}\n"));
            }
            panic!("{what}: tshark oracle failures:\n{s}");
        }
    }

    #[test]
    fn counts_are_complete() {
        assert_eq!(MM_MESSAGES.len(), 37);
        assert_eq!(SM_MESSAGES.len(), 20);
        for (_, d) in all_defs() {
            // Unique IE names and an even number of mandatory half octets.
            let mut names: Vec<&str> = d.ies.iter().map(|i| i.name).collect();
            names.sort();
            let n = names.len();
            names.dedup();
            assert_eq!(n, names.len(), "{}: duplicate IE name", d.name);
            let halves = d.ies.iter().filter(|i| i.fmt == Fmt::Half).count();
            assert_eq!(halves % 2, 0, "{}: odd half-octet count", d.name);
            let mut ieis: Vec<(u8, bool)> = d.ies.iter().filter(|i| !i.mandatory).map(|i| (i.iei, i.fmt == Fmt::TvHalf)).collect();
            ieis.sort();
            let n = ieis.len();
            ieis.dedup();
            assert_eq!(n, ieis.len(), "{}: duplicate IEI", d.name);
        }
    }

    /// Every IE on its own (mandatory IEs plus that one) decodes clean.
    #[test]
    fn each_ie_decodes_clean_in_tshark() {
        if !tools_present() {
            eprintln!("SKIP: tshark/text2pcap not installed; oracle not run");
            return;
        }
        let mut r = Rng(0x1234_5678_9abc_def1);
        let mut cases = Vec::new();
        for (epd, def) in all_defs() {
            cases.push((gen_message(def, epd, None, 1, &mut r), def.name.to_string()));
            for d in def.ies.iter().filter(|d| !d.mandatory) {
                for _ in 0..3 {
                    cases.push((gen_message(def, epd, Some(d.name), 0, &mut r), format!("{} / {}", def.name, d.name)));
                }
            }
        }
        let hexes: Vec<String> = cases.iter().map(|(m, _)| hex(&m.encode().unwrap())).collect();
        let frames = tshark_frames(&hexes);
        let mut failures = BTreeMap::new();
        for (i, (m, name)) in cases.iter().enumerate() {
            let p = judge(m, &frames[i]);
            if !p.is_empty() {
                let e: &mut String = failures.entry(name.clone()).or_default();
                if e.len() < 500 {
                    e.push_str(&format!("\n   {} :: {}", hexes[i], p.join("; ")));
                }
            }
        }
        report(failures, "single IE");
    }

    /// Optional IEs are emitted in table order; Wireshark parses them in the
    /// order of the TS 24.501 tables, so every pair (i before j in our table)
    /// must decode clean. A failure means our table order differs from the spec.
    #[test]
    fn ie_table_order_matches_spec_order_per_tshark() {
        if !tools_present() {
            eprintln!("SKIP: tshark/text2pcap not installed; oracle not run");
            return;
        }
        let mut r = Rng(0xfeed_beef_0001_0203);
        let mut cases: Vec<(NasMessage, String)> = Vec::new();
        for (epd, def) in all_defs() {
            let opts: Vec<&IeDef> = def.ies.iter().filter(|d| !d.mandatory).collect();
            for a in 0..opts.len() {
                for b in a + 1..opts.len() {
                    let mut m = gen_message(def, epd, Some(opts[a].name), 0, &mut r);
                    m.set(opts[b].name, &sample_fixed(opts[b], &mut r));
                    cases.push((m, format!("{}: {} < {}", def.name, opts[a].name, opts[b].name)));
                }
            }
        }
        let hexes: Vec<String> = cases.iter().map(|(m, _)| hex(&m.encode().unwrap())).collect();
        let frames = tshark_frames(&hexes);
        let mut failures: BTreeMap<String, String> = BTreeMap::new();
        for (i, (m, name)) in cases.iter().enumerate() {
            if !judge(m, &frames[i]).is_empty() {
                let (msg, pair) = name.split_once(": ").unwrap();
                failures.entry(msg.to_string()).or_default().push_str(&format!("\n   {pair}"));
            }
        }
        report(failures, "pairwise order");
    }

    /// Every optional IE row of every message: content at the Length-column minimum and maximum decodes, content one
    /// octet below the minimum or above the maximum is dropped as "not present" (TS 24.501 7.7.1).
    #[test]
    fn length_limits_enforced_on_every_optional_ie_row() {
        let mut r = Rng(0x0123_4567_89ab_cdef);
        let mut bad = Vec::new();
        let mut rows = 0;
        for (epd, def) in all_defs() {
            let lens = crate::nas_len::lengths(epd, def.msg_type).expect("limits for every message");
            assert_eq!(lens.len(), def.ies.len(), "{}: nas_len.rs row count (regenerate with tools/ref/check_nas_tables.py --write)", def.name);
            for (i, d) in def.ies.iter().enumerate().filter(|(_, d)| !d.mandatory) {
                if matches!(d.fmt, Fmt::TvHalf | Fmt::Tv(_)) {
                    continue; // fixed content size: the encoder refuses other lengths
                }
                let (lo, hi) = lens[i];
                let cap = if d.fmt == Fmt::Tlv { 255 } else { lo + 300 };
                let max = hi.min(cap) as usize; // `n` upper bounds: probe up to the length field's limit
                let probe = |len: usize, r: &mut Rng| -> Result<usize, NasError> {
                    let mut m = gen_message(def, epd, None, 1, r);
                    for (j, md) in def.ies.iter().enumerate().filter(|(_, md)| md.mandatory && matches!(md.fmt, Fmt::Lv | Fmt::LvE)) {
                        let mut v = m.get(md.name).unwrap_or(&[]).to_vec();
                        v.resize(lens[j].0.max(v.len() as u32) as usize, 0x11); // Wireshark-minimal samples may be below the spec minimum
                        m.set(md.name, &v);
                    }
                    m.set(d.name, &vec![0x5a; len]);
                    let back = decode_message(&m.encode().map_err(|_| NasError::Truncated)?)?;
                    Ok(back.ignored.len() + usize::from(back.get(d.name).is_none()))
                };
                rows += 1;
                for (len, want_kept) in [(lo as usize, true), (max, true)] {
                    match probe(len, &mut r) {
                        Ok(0) => {}
                        other => bad.push(format!("{} / {} len {len}: expected kept, got {other:?} (limits {lo}..{hi})", def.name, d.name)),
                    }
                    let _ = want_kept;
                }
                if lo > 0 {
                    if !matches!(probe(lo as usize - 1, &mut r), Ok(n) if n > 0) {
                        bad.push(format!("{} / {} len {} should be dropped (limits {lo}..{hi})", def.name, d.name, lo - 1));
                    }
                }
                if hi < cap && !matches!(probe(hi as usize + 1, &mut r), Ok(n) if n > 0) {
                    bad.push(format!("{} / {} len {} should be dropped (limits {lo}..{hi})", def.name, d.name, hi + 1));
                }
            }
        }
        assert!(bad.is_empty() && rows > 250, "{} rows; problems: {bad:#?}", rows);
    }

    /// Random presence and content over all 57 message types: round trip
    /// through our decoder, then tshark.
    #[test]
    fn all_messages_roundtrip_and_tshark_clean() {
        let mut r = Rng(0x5eed_1234_abcd_ef01);
        let mut cases: Vec<(NasMessage, Vec<u8>)> = Vec::new();
        for (epd, def) in all_defs() {
            for variant in 0..8 {
                let m = gen_message(def, epd, None, variant, &mut r);
                let wire = m.encode().unwrap_or_else(|e| panic!("encode {} variant {variant}: {e:?}", def.name));
                let back = decode_message_opts(&wire, false).unwrap_or_else(|e| panic!("decode {} variant {variant}: {e:?}", def.name));
                assert_eq!(back.msg_type, m.msg_type);
                assert_eq!((back.pdu_session_id, back.pti), (m.pdu_session_id, m.pti));
                assert!(back.unknown.is_empty() && back.ignored.is_empty(), "{}: unknown/dropped IEs on round trip {:?}", def.name, back.ignored);
                let mut a = m.ies.clone();
                a.sort_by_key(|i| i.name);
                let mut b = back.ies.clone();
                b.sort_by_key(|i| i.name);
                assert_eq!(a, b, "{} variant {variant}", def.name);
                assert_eq!(back.encode().unwrap(), wire, "{} re-encode", def.name);
                cases.push((m, wire));
            }
        }
        assert_eq!(cases.len(), 57 * 8);
        if !tools_present() {
            eprintln!("SKIP: tshark/text2pcap not installed; oracle not run");
            return;
        }
        let hexes: Vec<String> = cases.iter().map(|c| hex(&c.1)).collect();
        let frames = tshark_frames(&hexes);
        let mut failures = BTreeMap::new();
        for (i, (m, _)) in cases.iter().enumerate() {
            let p = judge(m, &frames[i]);
            if !p.is_empty() {
                let e: &mut String = failures.entry(m.def().unwrap().name.to_string()).or_default();
                if e.len() < 700 {
                    e.push_str(&format!("\n   {} :: {}", hexes[i], p.join("; ")));
                }
            }
        }
        report(failures, "random messages");
    }

    fn plmn_208_93() -> Plmn {
        Plmn::new([2, 0, 8], &[9, 3]).unwrap()
    }

    /// Decoded values checked field by field in the tshark text.
    #[test]
    fn typed_ie_values_decoded_by_tshark() {
        if !tools_present() {
            eprintln!("SKIP: tshark/text2pcap not installed; oracle not run");
            return;
        }
        let p = plmn_208_93();
        let mut cases: Vec<(String, Vec<u8>, Vec<String>)> = Vec::new();
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        // Registration request: SUCI (null scheme), requested NSSAI, last visited TAI, UE security capability.
        let suci = MobileIdentity::suci_null(p, &[1, 2, 3, 4], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 0]);
        let nssai = encode_nssai(&[Snssai::new(1, None), Snssai::new(2, Some(0x123456))]).unwrap();
        let mut tai = p.encode().to_vec();
        tai.extend_from_slice(&[0x00, 0x00, 0x64]);
        let m = NasMessage::mm(crate::nas_mm::MT_REGISTRATION_REQUEST)
            .with("5GS registration type", &[1 | 8])
            .with("ngKSI", &[ngksi(false, 3)])
            .with("5GS mobile identity", &suci.encode().unwrap())
            .with("Requested NSSAI", &nssai)
            .with("Last visited registered TAI", &tai)
            .with("UE security capability", &[0x80, 0x20]);
        cases.push((
            "Registration request / SUCI".into(),
            m.encode().unwrap(),
            s(&[
                "initial registration (1)",
                "Follow-On Request bit (FOR): Follow-on request pending",
                "NAS key set identifier: 3",
                "SUPI format: IMSI (0)",
                "Type of identity: SUCI (1)",
                "(208)",
                "(93)",
                "Routing indicator: 1234",
                "Protection scheme Id: NULL scheme (0)",
                "MSIN: 1234567890",
                "Slice/service type (SST): eMBB (1)",
                "Slice differentiator (SD): 1193046",
                "TAC: 100",
            ]),
        ));
        // ECIES profile A SUCI with 40 octets of scheme output.
        let suci_a = MobileIdentity::SuciImsi { plmn: p, routing_indicator: vec![0, 0, 0, 0], scheme: 1, hn_key_id: 9, output: vec![0xab; 40] };
        let m = NasMessage::mm(crate::nas_mm::MT_IDENTITY_RESPONSE).with("Mobile identity", &suci_a.encode().unwrap());
        cases.push(("Identity response / SUCI profile A".into(), m.encode().unwrap(), s(&["Protection scheme Id: ECIES scheme profile A (1)", "Home network public key identifier: 9"])));
        // 5G-GUTI in Registration accept with TAI list, allowed NSSAI, T3512.
        let guti = MobileIdentity::Guti5g { plmn: p, amf_region: 2, amf_set: 683, amf_pointer: 21, tmsi: 0xdead_beef };
        let tl = encode_tai_list(&[
            PartialTaiList::NonConsecutive { plmn: p, tacs: vec![1, 5, 0xabcdef] },
            PartialTaiList::Consecutive { plmn: p, first_tac: 100, count: 4 },
            PartialTaiList::DifferentPlmns(vec![(p, 7), (Plmn::new([3, 1, 0], &[4, 1, 0]).unwrap(), 9)]),
        ])
        .unwrap();
        let m = NasMessage::mm(crate::nas_mm::MT_REGISTRATION_ACCEPT)
            .with("5GS registration result", &[0x09])
            .with("5G-GUTI", &guti.encode().unwrap())
            .with("TAI list", &tl)
            .with("Allowed NSSAI", &nssai)
            .with("5GS network feature support", &NetworkFeatureSupport { ims_vops_3gpp: true, emc: 3, emcn3: true, ..Default::default() }.encode().unwrap())
            .with("T3512 value", &[0b010_00011]);
        cases.push((
            "Registration accept / GUTI+TAI list".into(),
            m.encode().unwrap(),
            s(&[
                "Type of identity: 5G-GUTI (2)",
                "AMF Region ID: 2",
                "AMF Set ID: 683",
                "AMF Pointer: 21",
                "5G-TMSI: 3735928559",
                "SMS over NAS: Allowed",
                "Number of elements: 3",
                "Number of elements: 4",
                "TAC: 11259375",
                "Slice differentiator (SD): 1193046",
                "Timer value: 3",
                ".... ...1 = IMS voice over PS session indicator (IMS VoPS): Supported",
                ".... ..0. = IMS voice over PS session over non-3GPP access indicator (IMS-VoPS-N3GPP): Not supported",
                ".... 11.. = Emergency service support indicator (EMC): Emergency services supported in NR connected to 5GCN and E-UTRA connected to 5GCN (3)",
                "..00 .... = Emergency service fallback indicator (EMF): Emergency services fallback not supported (0)",
                ".... ...1 = Emergency services over non-3GPP access (EMCN3): Supported",
            ]),
        ));
        // IMEISV and IMEI.
        let m = NasMessage::mm(crate::nas_mm::MT_SECURITY_MODE_COMPLETE).with("IMEISV", &MobileIdentity::Imeisv(vec![3, 5, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]).encode().unwrap());
        cases.push(("Security mode complete / IMEISV".into(), m.encode().unwrap(), s(&["Type of identity: IMEISV (5)", "IMEISV: 3540000000000012"])));
        let m = NasMessage::mm(crate::nas_mm::MT_IDENTITY_RESPONSE).with("Mobile identity", &MobileIdentity::Imei(vec![3, 5, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).encode().unwrap());
        cases.push(("Identity response / IMEI".into(), m.encode().unwrap(), s(&["Type of identity: IMEI (3)", "IMEI: 354000000000001"])));
        // Service request with 5G-S-TMSI.
        let m = NasMessage::mm(crate::nas_mm::MT_SERVICE_REQUEST)
            .with("Service type", &[1])
            .with("ngKSI", &[ngksi(true, 2)])
            .with("5G-S-TMSI", &MobileIdentity::STmsi { amf_set: 1023, amf_pointer: 63, tmsi: 77 }.encode().unwrap());
        cases.push(("Service request / 5G-S-TMSI".into(), m.encode().unwrap(), s(&["Type of identity: 5G-S-TMSI (4)", "AMF Set ID: 1023", "AMF Pointer: 63", "5G-TMSI: 77", "Type of security context flag (TSC): Mapped security context", "NAS key set identifier: 2"])));
        // UL NAS transport with DNN and S-NSSAI.
        let m = NasMessage::mm(crate::nas_mm::MT_UL_NAS_TRANSPORT)
            .with("Payload container type", &[8])
            .with("Payload container", &[1, 2, 3])
            .with("PDU session ID", &[5])
            .with("Request type", &[1])
            .with("S-NSSAI", &Snssai::new(2, Some(0xabcdef)).encode().unwrap())
            .with("DNN", &encode_dnn("internet.mnc093.mcc208.gprs").unwrap());
        cases.push(("UL NAS transport / DNN".into(), m.encode().unwrap(), s(&["DNN: internet.mnc093.mcc208.gprs", "Slice differentiator (SD): 11259375", "PDU session identity: PDU session identity value 5 (5)"])));
        // PDU session establishment accept: QoS rules, QoS flow descriptions, Session-AMBR, PDU address, DNN.
        let rules = encode_qos_rules(&[
            QosRule { id: 1, op: QR_CREATE, default_rule: true, filters: vec![PacketFilter { id: 1, direction: 3, components: vec![PfComponent { ty: 1, value: vec![] }] }], precedence: 255, qfi: 1, segregation: false },
            QosRule {
                id: 2,
                op: QR_CREATE,
                default_rule: false,
                filters: vec![PacketFilter { id: 2, direction: 2, components: vec![PfComponent { ty: 0x30, value: vec![17] }, PfComponent { ty: 0x41, value: vec![0, 80, 0, 90] }] }],
                precedence: 10,
                qfi: 5,
                segregation: false,
            },
        ])
        .unwrap();
        let qfd = encode_qos_flow_descs(&[QosFlowDesc { qfi: 5, op: 1, params: vec![(1, vec![9]), (2, vec![0x03, 0x00, 0x64])] }]).unwrap();
        let ambr = SessionAmbr::from_kbps(1_000_000, 50_000);
        let m = NasMessage::sm(crate::nas_sm::MT_PDU_SESSION_ESTABLISHMENT_ACCEPT, 5, 1)
            .with("Selected PDU session type", &[3])
            .with("Selected SSC mode", &[1])
            .with("Authorized QoS rules", &rules)
            .with("Session AMBR", &ambr.encode())
            .with("PDU address", &[3, 1, 2, 3, 4, 5, 6, 7, 8, 10, 0, 0, 1])
            .with("Authorized QoS flow descriptions", &qfd)
            .with("DNN", &encode_dnn("internet").unwrap())
            .with("S-NSSAI", &Snssai::new(1, None).encode().unwrap());
        cases.push((
            "PDU session establishment accept".into(),
            m.encode().unwrap(),
            s(&[
                "PDU session identity: PDU session identity value 5 (5)",
                "PDU session type: IPv4v6 (3)",
                "SSC mode 1 (1)",
                "QoS rule identifier: 1",
                "QoS rule identifier: 2",
                "QoS rule precedence: 255",
                "QoS rule precedence: 10",
                "Match-all type (1)",
                "Packet filter direction: Uplink only (2)",
                "Qos flow identifier: 5",
                "DQR: The QoS rule is the default QoS rule",
                "Create new QoS rule (1)",
                "5QI: 9",
                "DNN: internet",
                "10.0.0.1",
            ]),
        ));
        let want_dl = format!("Session-AMBR for downlink: {} Kbps", ambr.dl_value as u64 * ambr_unit_kbps(ambr.dl_unit).unwrap());
        let _ = want_dl;
        // Security protected formats 1-4.
        let inner = NasMessage::mm(crate::nas_mm::MT_STATUS_5GMM).with("5GMM cause", &[96]).encode().unwrap();
        for (sec, label) in [(SEC_INTEGRITY, "Integrity protected (1)"), (SEC_INTEGRITY_CIPHERED, "Integrity protected and ciphered (2)"), (SEC_INTEGRITY_NEW_CTX, "Integrity protected with new 5GS security context (3)"), (SEC_INTEGRITY_CIPHERED_NEW_CTX, "Integrity protected and ciphered with new 5GS security context (4)")] {
            let sp = SecurityProtected { sec_hdr: sec, mac: [0xde, 0xad, 0xbe, 0xef], seq: 0x42, payload: inner.clone() };
            let w = sp.encode().unwrap();
            let mut e = vec![format!("Security header type: {label}"), "Message authentication code: 0xdeadbeef".to_string(), "Sequence number: 66".to_string()];
            if !sp.is_ciphered() {
                e.push("Message type: 5GMM status (0x64)".into());
                e.push("5GMM cause: Invalid mandatory information (96)".into());
            }
            cases.push((format!("Security protected type {sec}"), w, e));
        }
        let hexes: Vec<String> = cases.iter().map(|c| hex(&c.1)).collect();
        let frames = tshark_frames(&hexes);
        let mut missing = String::new();
        for ((name, _, exp), f) in cases.iter().zip(&frames) {
            for e in exp {
                if !f.contains(e.as_str()) {
                    missing.push_str(&format!("{name}: missing '{e}'\n"));
                }
            }
        }
        assert!(missing.is_empty(), "tshark value mismatches:\n{missing}\n{}", frames.iter().map(|f| f.lines().filter(|l| l.starts_with("        ")).collect::<Vec<_>>().join("\n")).collect::<Vec<_>>().join("\n----\n"));
    }

    /// Cause tables: every value 0..=255 is named by Wireshark exactly as in
    /// our table, and Wireshark knows no value we lack (except #28 5GSM).
    #[test]
    fn cause_tables_match_tshark() {
        if !tools_present() {
            eprintln!("SKIP: tshark/text2pcap not installed; oracle not run");
            return;
        }
        let mut hexes = Vec::new();
        for c in 0..=255u8 {
            hexes.push(hex(&NasMessage::mm(crate::nas_mm::MT_AUTHENTICATION_FAILURE).with("5GMM cause", &[c]).encode().unwrap()));
        }
        for c in 0..=255u8 {
            hexes.push(hex(&NasMessage::sm(crate::nas_sm::MT_STATUS_5GSM, 1, 1).with("5GSM cause", &[c]).encode().unwrap()));
        }
        let frames = tshark_frames(&hexes);
        let mut errs = String::new();
        for (i, f) in frames.iter().enumerate() {
            let (c, label, ours) = if i < 256 { (i as u8, "5GMM cause: ", mm_cause_name(i as u8)) } else { ((i - 256) as u8, "5GSM cause: ", sm_cause_name((i - 256) as u8)) };
            let line = f.lines().find(|l| l.trim_start().starts_with(label)).unwrap_or("").trim();
            let ws = line.trim_start_matches(label).rsplit_once(" (").map(|x| x.0).unwrap_or("");
            let ws_unknown = ws == "Unknown" || ws.is_empty();
            match ours {
                Some(n) if n == ws => {}
                None if ws_unknown => {}
                Some(_) if i >= 256 && c == 28 && ws_unknown => {} // not in Wireshark's table
                _ => errs.push_str(&format!("{label}{c}: ours={ours:?} wireshark={ws:?}\n")),
            }
        }
        assert!(errs.is_empty(), "{errs}");
    }

    #[test]
    fn ue_security_capability_and_pdu_session_bitmap_round_trip() {
        let cap = UeSecurityCapability { ea_bits: 0xf0, ia_bits: 0xf0, eps_eea_eia: Some((0xe0, 0xe0)) };
        assert_eq!(UeSecurityCapability::decode(&cap.encode()).unwrap(), cap);
        let mut bm = PduSessionBitmap::default();
        bm.set(1);
        bm.set(5);
        bm.set(15);
        let dec = PduSessionBitmap::decode(&bm.encode()).unwrap();
        assert!(dec.contains(1) && dec.contains(5) && dec.contains(15) && !dec.contains(2));
    }
}
