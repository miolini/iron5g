//! Table-driven aligned-PER engine for NGAP (ITU-T X.691 clause 11-23 subset
//! used by TS 38.413 V19.4.0 clause 9.4).
//!
//! A message is described once as static [`Ty`] tables (types) and
//! [`MsgDef`] tables (procedures). One generic encoder and one generic
//! decoder walk those tables over the [`V`] value tree, so adding a
//! procedure means adding data, not code. Covered ASN.1 constructs:
//! INTEGER (constrained, extensible), ENUMERATED, OCTET STRING, BIT STRING,
//! PrintableString, SEQUENCE (extension marker, OPTIONAL, extension
//! additions skipped on decode), CHOICE, SEQUENCE OF, and the NGAP
//! ProtocolIE-Container / ProtocolExtensionContainer open-type containers.

use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum AperError {
    Truncated,
    /// A value violates its constraint or the table (message names the field).
    Value(&'static str),
    /// A mandatory SEQUENCE field is absent from the value tree.
    Missing(&'static str),
    /// Construct the engine does not model (named CHOICE alternative etc.).
    Unsupported(&'static str),
    UnknownMessage(u8, u8),
    Trailing,
}

impl fmt::Display for AperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// ASN.1 `Criticality ::= ENUMERATED { reject, ignore, notify }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Crit {
    Reject = 0,
    Ignore = 1,
    Notify = 2,
}

impl Crit {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Crit::Reject),
            1 => Some(Crit::Ignore),
            2 => Some(Crit::Notify),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pres {
    Mandatory,
    Optional,
    /// Conditional presence (clause 9.2): never reported missing by the engine.
    Conditional,
}

pub struct Fld {
    pub name: &'static str,
    pub ty: &'static Ty,
    pub opt: bool,
}

impl Fld {
    pub const fn req(name: &'static str, ty: &'static Ty) -> Fld {
        Fld { name, ty, opt: false }
    }
    pub const fn opt(name: &'static str, ty: &'static Ty) -> Fld {
        Fld { name, ty, opt: true }
    }
}

pub struct Alt {
    pub name: &'static str,
    pub ty: &'static Ty,
}

pub struct IeDef {
    pub id: u16,
    pub name: &'static str,
    pub crit: Crit,
    pub pres: Pres,
    pub ty: &'static Ty,
}

pub enum Ty {
    Null,
    Int { lo: i64, hi: i64, ext: bool },
    Enum { root: u16, ext: bool },
    Octets { lo: u32, hi: u32, ext: bool },
    Bits { lo: u32, hi: u32, ext: bool },
    Str { lo: u32, hi: u32, ext: bool },
    Seq { ext: bool, fields: &'static [Fld] },
    Choice { ext: bool, alts: &'static [Alt] },
    List { lo: u32, hi: u32, elem: &'static Ty },
    /// ProtocolIE-Container: SEQUENCE (SIZE (0..65535)) OF ProtocolIE-Field.
    Ies(&'static [IeDef]),
    /// ProtocolExtensionContainer (iE-Extensions): kept as raw open types.
    ExtIes,
    /// CHOICE alternative or type the engine deliberately does not model.
    Unmodelled,
}

pub const UNBOUNDED: u32 = u32::MAX;

pub const fn int(lo: i64, hi: i64) -> Ty {
    Ty::Int { lo, hi, ext: false }
}
pub const fn int_ext(lo: i64, hi: i64) -> Ty {
    Ty::Int { lo, hi, ext: true }
}
pub const fn en(root: u16, ext: bool) -> Ty {
    Ty::Enum { root, ext }
}
pub const fn octets(lo: u32, hi: u32) -> Ty {
    Ty::Octets { lo, hi, ext: false }
}
pub const fn bits(lo: u32, hi: u32) -> Ty {
    Ty::Bits { lo, hi, ext: false }
}
pub const fn list(lo: u32, hi: u32, elem: &'static Ty) -> Ty {
    Ty::List { lo, hi, elem }
}

// ---------------------------------------------------------------- values

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V {
    Null,
    Int(i64),
    Enum(u16),
    Octets(Vec<u8>),
    Bits(Vec<u8>, u32),
    Str(String),
    Seq(Vec<(&'static str, V)>),
    Choice(&'static str, Box<V>),
    List(Vec<V>),
    Ies(Vec<Ie>),
    /// iE-Extensions content: (id, criticality, raw extensionValue).
    Ext(Vec<(u16, Crit, Vec<u8>)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IeVal {
    V(V),
    /// Unknown IE id, or a known id the caller wants to inject verbatim.
    Raw(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ie {
    pub id: u16,
    pub crit: Crit,
    pub val: IeVal,
}

impl V {
    pub fn seq(fields: Vec<(&'static str, V)>) -> V {
        V::Seq(fields)
    }
    pub fn choice(name: &'static str, v: V) -> V {
        V::Choice(name, Box::new(v))
    }
    pub fn get(&self, name: &str) -> Option<&V> {
        match self {
            V::Seq(f) => f.iter().find(|(n, _)| *n == name).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn int(&self) -> Option<i64> {
        if let V::Int(i) = self { Some(*i) } else { None }
    }
    pub fn en(&self) -> Option<u16> {
        if let V::Enum(i) = self { Some(*i) } else { None }
    }
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            V::Octets(b) | V::Bits(b, _) => Some(b),
            _ => None,
        }
    }
    pub fn items(&self) -> &[V] {
        if let V::List(l) = self { l } else { &[] }
    }
}

// ---------------------------------------------------------------- writer

#[derive(Default)]
pub struct Writer {
    b: Vec<u8>,
    n: usize,
}

impl Writer {
    pub fn bit(&mut self, v: bool) {
        if self.n % 8 == 0 {
            self.b.push(0);
        }
        if v {
            *self.b.last_mut().unwrap() |= 0x80 >> (self.n % 8);
        }
        self.n += 1;
    }
    pub fn bits(&mut self, v: u64, n: usize) {
        for s in (0..n).rev() {
            self.bit((v >> s) & 1 != 0);
        }
    }
    pub fn align(&mut self) {
        while self.n % 8 != 0 {
            self.bit(false);
        }
    }
    pub fn raw_octets(&mut self, o: &[u8]) {
        self.align();
        self.b.extend_from_slice(o);
        self.n = self.b.len() * 8;
    }
    pub fn finish(mut self) -> Vec<u8> {
        self.align();
        if self.b.is_empty() {
            self.b.push(0); // open type with no content is one zero octet
        }
        self.b
    }
    /// X.691 11.5.7: whole number `v` in a range of `range` values.
    pub fn constrained(&mut self, v: u64, range: u64) -> Result<(), AperError> {
        if v >= range {
            return Err(AperError::Value("constrained value out of range"));
        }
        if range == 1 {
            return Ok(());
        }
        let width = (64 - (range - 1).leading_zeros()) as usize;
        if range <= 255 {
            self.bits(v, width);
        } else if range == 256 {
            self.align();
            self.bits(v, 8);
        } else if range <= 65_536 {
            self.align();
            self.bits(v, 16);
        } else {
            let max_octets = width.div_ceil(8);
            let octs = ((64 - v.leading_zeros()) as usize).div_ceil(8).max(1);
            let lw = (usize::BITS - (max_octets - 1).leading_zeros()) as usize;
            self.bits((octs - 1) as u64, lw);
            self.align();
            self.bits(v, octs * 8);
        }
        Ok(())
    }
    /// X.691 11.9 unconstrained length determinant (no fragmentation).
    pub fn length(&mut self, n: usize) -> Result<(), AperError> {
        self.align();
        if n < 128 {
            self.bits(n as u64, 8);
        } else if n < 16_384 {
            self.bits(0x8000 | n as u64, 16);
        } else {
            return Err(AperError::Value("length >= 16384 needs fragmentation"));
        }
        Ok(())
    }
    pub fn open_type(&mut self, inner: &[u8]) -> Result<(), AperError> {
        self.length(inner.len())?;
        self.raw_octets(inner);
        Ok(())
    }
}

fn bit_len_of(lo: u32, hi: u32, n: usize, what: &'static str) -> Result<(), AperError> {
    if (n as u64) < u64::from(lo) || (hi != UNBOUNDED && n as u64 > u64::from(hi)) {
        return Err(AperError::Value(what));
    }
    Ok(())
}

fn put_size(w: &mut Writer, lo: u32, hi: u32, n: usize) -> Result<(), AperError> {
    if hi == UNBOUNDED || hi >= 65_536 {
        w.length(n)
    } else if lo == hi {
        Ok(())
    } else {
        w.constrained((n as u64) - u64::from(lo), u64::from(hi - lo) + 1)
    }
}

/// Encode `v` as type `ty`.
pub fn encode_value(w: &mut Writer, ty: &Ty, v: &V) -> Result<(), AperError> {
    match (ty, v) {
        (Ty::Null, V::Null) => Ok(()),
        (Ty::Int { lo, hi, ext }, V::Int(i)) => {
            if *ext {
                w.bit(false);
            }
            if i < lo || i > hi {
                return Err(AperError::Value("INTEGER out of range"));
            }
            w.constrained((*i - *lo) as u64, (*hi - *lo) as u64 + 1)
        }
        (Ty::Enum { root, ext }, V::Enum(e)) => {
            if *ext && e >= root {
                // extension addition (WP-NTN08: RAT-Information nR-GEO etc.): extension bit, normally small number
                let n = u64::from(*e - *root);
                if n >= 64 {
                    return Err(AperError::Unsupported("large normally-small number"));
                }
                w.bit(true);
                w.bit(false);
                w.bits(n, 6);
                return Ok(());
            }
            if *ext {
                w.bit(false);
            }
            if e >= root {
                return Err(AperError::Value("ENUMERATED index outside root"));
            }
            w.constrained(u64::from(*e), u64::from(*root))
        }
        (Ty::Octets { lo, hi, ext }, V::Octets(o)) => {
            if *ext {
                w.bit(false);
            }
            bit_len_of(*lo, *hi, o.len(), "OCTET STRING size")?;
            if lo == hi && *hi != UNBOUNDED && *hi <= 2 {
                for &b in o {
                    w.bits(u64::from(b), 8);
                }
                return Ok(());
            }
            put_size(w, *lo, *hi, o.len())?;
            if !o.is_empty() {
                w.raw_octets(o);
            }
            Ok(())
        }
        (Ty::Bits { lo, hi, ext }, V::Bits(o, n)) => {
            if *ext {
                w.bit(false);
            }
            let n = *n as usize;
            bit_len_of(*lo, *hi, n, "BIT STRING size")?;
            if o.len() != n.div_ceil(8) {
                return Err(AperError::Value("BIT STRING byte length"));
            }
            let fixed = lo == hi && *hi != UNBOUNDED;
            if !fixed || n > 16 {
                put_size(w, *lo, *hi, n)?;
            }
            if n > 16 || !fixed {
                w.align();
            }
            for i in 0..n {
                w.bit(o[i / 8] & (0x80 >> (i % 8)) != 0);
            }
            Ok(())
        }
        (Ty::Str { lo, hi, ext }, V::Str(s)) => {
            if *ext {
                w.bit(false);
            }
            bit_len_of(*lo, *hi, s.len(), "string size")?;
            if !s.bytes().all(|c| c.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&c)) {
                return Err(AperError::Value("PrintableString alphabet"));
            }
            put_size(w, *lo, *hi, s.len())?;
            w.raw_octets(s.as_bytes());
            Ok(())
        }
        (Ty::Seq { ext, fields }, V::Seq(vals)) => {
            for (n, _) in vals {
                if !fields.iter().any(|f| f.name == *n) {
                    return Err(AperError::Value("unknown SEQUENCE field in value"));
                }
            }
            if *ext {
                w.bit(false);
            }
            for f in fields.iter().filter(|f| f.opt) {
                w.bit(vals.iter().any(|(n, _)| *n == f.name));
            }
            for f in fields.iter() {
                match vals.iter().find(|(n, _)| *n == f.name) {
                    Some((_, fv)) => encode_value(w, f.ty, fv)?,
                    None if f.opt => {}
                    None => return Err(AperError::Missing(f.name)),
                }
            }
            Ok(())
        }
        (Ty::Choice { ext, alts }, V::Choice(name, inner)) => {
            let idx = alts.iter().position(|a| a.name == *name).ok_or(AperError::Value("CHOICE alternative"))?;
            if *ext {
                w.bit(false);
            }
            w.constrained(idx as u64, alts.len() as u64)?;
            encode_value(w, alts[idx].ty, inner)
        }
        (Ty::List { lo, hi, elem }, V::List(items)) => {
            bit_len_of(*lo, *hi, items.len(), "SEQUENCE OF size")?;
            put_size(w, *lo, *hi, items.len())?;
            for i in items {
                encode_value(w, elem, i)?;
            }
            Ok(())
        }
        (Ty::Ies(defs), V::Ies(ies)) => encode_ies(w, defs, ies),
        (Ty::ExtIes, V::Ext(items)) => {
            if items.is_empty() {
                return Err(AperError::Value("empty iE-Extensions"));
            }
            w.constrained(items.len() as u64 - 1, 65_535)?;
            for (id, c, raw) in items {
                w.constrained(u64::from(*id), 65_536)?;
                w.bits(*c as u64, 2);
                w.open_type(raw)?;
            }
            Ok(())
        }
        (Ty::Unmodelled, _) => Err(AperError::Unsupported("unmodelled type")),
        _ => Err(AperError::Value("value does not match type")),
    }
}

fn encode_ies(w: &mut Writer, defs: &[IeDef], ies: &[Ie]) -> Result<(), AperError> {
    w.constrained(ies.len() as u64, 65_536)?;
    for ie in ies {
        w.constrained(u64::from(ie.id), 65_536)?;
        w.bits(ie.crit as u64, 2);
        match &ie.val {
            IeVal::Raw(r) => w.open_type(r)?,
            IeVal::V(v) => {
                let d = defs.iter().find(|d| d.id == ie.id).ok_or(AperError::Value("IE id not in message table"))?;
                let mut iw = Writer::default();
                encode_value(&mut iw, d.ty, v)?;
                w.open_type(&iw.finish())?;
            }
        }
    }
    Ok(())
}

/// Encode a standalone value (used for OCTET STRING (CONTAINING ...) transfers).
pub fn encode_standalone(ty: &Ty, v: &V) -> Result<Vec<u8>, AperError> {
    let mut w = Writer::default();
    encode_value(&mut w, ty, v)?;
    Ok(w.finish())
}

// ---------------------------------------------------------------- reader

pub struct Reader<'a> {
    b: &'a [u8],
    n: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, n: 0 }
    }
    pub fn bit(&mut self) -> Result<bool, AperError> {
        Ok(self.bits(1)? == 1)
    }
    pub fn bits(&mut self, k: usize) -> Result<u64, AperError> {
        if self.n + k > self.b.len() * 8 {
            return Err(AperError::Truncated);
        }
        let mut v = 0u64;
        for _ in 0..k {
            v = (v << 1) | u64::from((self.b[self.n / 8] >> (7 - self.n % 8)) & 1);
            self.n += 1;
        }
        Ok(v)
    }
    pub fn align(&mut self) {
        self.n = self.n.div_ceil(8) * 8;
    }
    pub fn octets(&mut self, k: usize) -> Result<&'a [u8], AperError> {
        self.align();
        let s = self.n / 8;
        if s + k > self.b.len() {
            return Err(AperError::Truncated);
        }
        self.n += k * 8;
        Ok(&self.b[s..s + k])
    }
    pub fn remaining_octets(&self) -> usize {
        self.b.len().saturating_sub(self.n.div_ceil(8))
    }
    pub fn constrained(&mut self, range: u64) -> Result<u64, AperError> {
        if range == 1 {
            return Ok(0);
        }
        let width = (64 - (range - 1).leading_zeros()) as usize;
        let v = if range <= 255 {
            self.bits(width)?
        } else if range == 256 {
            self.align();
            self.bits(8)?
        } else if range <= 65_536 {
            self.align();
            self.bits(16)?
        } else {
            let max_octets = width.div_ceil(8);
            let lw = (usize::BITS - (max_octets - 1).leading_zeros()) as usize;
            let octs = self.bits(lw)? as usize + 1;
            self.align();
            self.bits(octs * 8)?
        };
        if v >= range {
            return Err(AperError::Value("constrained value out of range"));
        }
        Ok(v)
    }
    pub fn length(&mut self) -> Result<usize, AperError> {
        self.align();
        let f = self.bits(8)? as usize;
        if f & 0x80 == 0 {
            Ok(f)
        } else if f & 0x40 == 0 {
            Ok(((f & 0x3f) << 8) | self.bits(8)? as usize)
        } else {
            Err(AperError::Unsupported("fragmented length"))
        }
    }
    pub fn open_type(&mut self) -> Result<&'a [u8], AperError> {
        let n = self.length()?;
        self.octets(n)
    }
    /// Normally small non-negative whole number (X.691 11.6).
    fn small(&mut self) -> Result<usize, AperError> {
        if !self.bit()? {
            Ok(self.bits(6)? as usize)
        } else {
            Err(AperError::Unsupported("large normally-small number"))
        }
    }
}

fn get_size(r: &mut Reader, lo: u32, hi: u32) -> Result<usize, AperError> {
    if hi == UNBOUNDED || hi >= 65_536 {
        r.length()
    } else if lo == hi {
        Ok(lo as usize)
    } else {
        Ok(r.constrained(u64::from(hi - lo) + 1)? as usize + lo as usize)
    }
}

pub fn decode_value(r: &mut Reader, ty: &'static Ty) -> Result<V, AperError> {
    match ty {
        Ty::Null => Ok(V::Null),
        Ty::Int { lo, hi, ext } => {
            if *ext && r.bit()? {
                let n = r.length()?;
                if n == 0 || n > 8 {
                    return Err(AperError::Value("extended INTEGER"));
                }
                let raw = r.octets(n)?;
                let mut v = if raw[0] & 0x80 != 0 { -1i64 } else { 0 };
                for &b in raw {
                    v = (v << 8) | i64::from(b);
                }
                return Ok(V::Int(v));
            }
            Ok(V::Int(*lo + r.constrained((*hi - *lo) as u64 + 1)? as i64))
        }
        Ty::Enum { root, ext } => {
            if *ext && r.bit()? {
                return Ok(V::Enum(*root + r.small()? as u16));
            }
            Ok(V::Enum(r.constrained(u64::from(*root))? as u16))
        }
        Ty::Octets { lo, hi, ext } => {
            let (lo, hi) = if *ext && r.bit()? { (0, UNBOUNDED) } else { (*lo, *hi) };
            if lo == hi && hi != UNBOUNDED && hi <= 2 {
                let mut o = Vec::new();
                for _ in 0..hi {
                    o.push(r.bits(8)? as u8);
                }
                return Ok(V::Octets(o));
            }
            let n = get_size(r, lo, hi)?;
            Ok(V::Octets(if n == 0 { Vec::new() } else { r.octets(n)?.to_vec() }))
        }
        Ty::Bits { lo, hi, ext } => {
            let (lo, hi) = if *ext && r.bit()? { (0, UNBOUNDED) } else { (*lo, *hi) };
            let fixed = lo == hi && hi != UNBOUNDED;
            let n = get_size(r, lo, hi)?;
            if n > 16 || !fixed {
                r.align();
            }
            let mut o = vec![0u8; n.div_ceil(8)];
            for i in 0..n {
                if r.bit()? {
                    o[i / 8] |= 0x80 >> (i % 8);
                }
            }
            Ok(V::Bits(o, n as u32))
        }
        Ty::Str { lo, hi, ext } => {
            let (lo, hi) = if *ext && r.bit()? { (0, UNBOUNDED) } else { (*lo, *hi) };
            let n = get_size(r, lo, hi)?;
            let raw = r.octets(n)?;
            String::from_utf8(raw.to_vec()).map(V::Str).map_err(|_| AperError::Value("string"))
        }
        Ty::Seq { ext, fields } => {
            let has_ext = *ext && r.bit()?;
            let mut present = Vec::new();
            for f in fields.iter() {
                present.push(if f.opt { r.bit()? } else { true });
            }
            let mut out = Vec::new();
            for (f, p) in fields.iter().zip(present) {
                if p {
                    out.push((f.name, decode_value(r, f.ty)?));
                }
            }
            if has_ext {
                let n = r.small()? + 1;
                let mut map = Vec::new();
                for _ in 0..n {
                    map.push(r.bit()?);
                }
                for p in map {
                    if p {
                        r.open_type()?; // unknown extension addition: skipped
                    }
                }
            }
            Ok(V::Seq(out))
        }
        Ty::Choice { ext, alts } => {
            if *ext && r.bit()? {
                return Err(AperError::Unsupported("CHOICE extension alternative"));
            }
            let i = r.constrained(alts.len() as u64)? as usize;
            Ok(V::Choice(alts[i].name, Box::new(decode_value(r, alts[i].ty)?)))
        }
        Ty::List { lo, hi, elem } => {
            let n = get_size(r, *lo, *hi)?;
            if n > r.remaining_octets() * 8 + 8 {
                return Err(AperError::Truncated);
            }
            let mut v = Vec::new();
            for _ in 0..n {
                v.push(decode_value(r, elem)?);
            }
            Ok(V::List(v))
        }
        Ty::Ies(defs) => Ok(V::Ies(decode_ies(r, defs)?.0)),
        Ty::ExtIes => {
            let n = r.constrained(65_535)? as usize + 1;
            let mut v = Vec::new();
            for _ in 0..n {
                let id = r.constrained(65_536)? as u16;
                let c = Crit::from_u8(r.bits(2)? as u8).ok_or(AperError::Value("criticality"))?;
                v.push((id, c, r.open_type()?.to_vec()));
            }
            Ok(V::Ext(v))
        }
        Ty::Unmodelled => Err(AperError::Unsupported("unmodelled type")),
    }
}

/// Decode a ProtocolIE-Container. Unknown ids are kept as `IeVal::Raw`.
pub fn decode_ies(r: &mut Reader, defs: &'static [IeDef]) -> Result<(Vec<Ie>, ()), AperError> {
    let n = r.constrained(65_536)? as usize;
    let mut out = Vec::new();
    for _ in 0..n {
        let id = r.constrained(65_536)? as u16;
        let crit = Crit::from_u8(r.bits(2)? as u8).ok_or(AperError::Value("criticality"))?;
        let raw = r.open_type()?;
        let val = match defs.iter().find(|d| d.id == id) {
            Some(d) => {
                let mut ir = Reader::new(raw);
                IeVal::V(decode_value(&mut ir, d.ty)?)
            }
            None => IeVal::Raw(raw.to_vec()),
        };
        out.push(Ie { id, crit, val });
    }
    Ok((out, ()))
}

pub fn decode_standalone(ty: &'static Ty, b: &[u8]) -> Result<V, AperError> {
    decode_value(&mut Reader::new(b), ty)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
