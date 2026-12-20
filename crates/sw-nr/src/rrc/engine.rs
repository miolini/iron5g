//! Generic table-driven ASN.1 UNALIGNED PER engine (ITU-T X.691 UPER) for the
//! RRC IE library (TS 38.331 Annex A).
//!
//! A message or IE type is a `static` [`Ty`] table; values are a dynamic
//! [`V`] tree. One encoder, one decoder and one random-value generator serve
//! every type. Supported: BOOLEAN, NULL, INTEGER (constrained, extensible
//! constrained, semi-constrained, unconstrained), ENUMERATED (extensible),
//! BIT STRING / OCTET STRING (fixed, constrained, extensible, unbounded,
//! with fragmentation > 16K), `OCTET STRING (CONTAINING T)`, SEQUENCE
//! (OPTIONAL/DEFAULT bitmap, extension marker, extension additions and
//! `[[ ]]` groups as open types), CHOICE (extensible), SEQUENCE OF.
//!
//! Decoding skips unknown extension additions (open types carry their
//! length), so a schema may omit trailing additions of newer releases.
//! `nonCriticalExtension` chains whose deeper content is not in the schema
//! are modelled with [`Ty::Unsupported`], which fails explicitly.

#[allow(unused_imports)]
use crate::prelude::*;

/// Unbounded size/range marker.
pub const UNB: u32 = u32::MAX;

#[derive(Debug, Clone, Copy)]
pub struct Sz {
    pub lo: u32,
    pub hi: u32,
    pub ext: bool,
}

#[derive(Debug)]
pub struct EnumDef {
    /// All names: root values first, then extension additions.
    pub names: &'static [&'static str],
    pub root: u32,
    pub ext: bool,
}

#[derive(Debug)]
pub struct Field {
    pub name: &'static str,
    pub ty: &'static Ty,
    pub optional: bool,
}

#[derive(Debug)]
pub struct Add {
    /// A `[[ ... ]]` group when more than one field or `group`; else one field.
    pub fields: &'static [Field],
    pub group: bool,
}

#[derive(Debug)]
pub struct SeqDef {
    pub ext: bool,
    pub root: &'static [Field],
    pub adds: &'static [Add],
}

#[derive(Debug)]
pub struct ChoiceDef {
    pub ext: bool,
    pub root: u32,
    /// Root alternatives first, then extension additions.
    pub alts: &'static [(&'static str, &'static Ty)],
}

#[derive(Debug)]
pub enum Ty {
    Bool,
    Null,
    Int { lo: i64, hi: i64, ext: bool },
    IntSemi { lo: i64 },
    IntUnc,
    Enum(&'static EnumDef),
    Bits(Sz),
    Octets(Sz),
    /// `OCTET STRING (CONTAINING T)` (also `ENCODED BY`): transparent in `V`.
    Contain(&'static Ty),
    Seq(&'static SeqDef),
    Choice(&'static ChoiceDef),
    SeqOf { sz: Sz, elem: &'static Ty },
    /// Content outside the schema (deep critical/non-critical extension).
    Unsupported,
}

// ---- const constructors used by the schema tables ----------------------

pub const fn r(name: &'static str, ty: &'static Ty) -> Field {
    Field { name, ty, optional: false }
}
pub const fn o(name: &'static str, ty: &'static Ty) -> Field {
    Field { name, ty, optional: true }
}
pub const fn one(f: &'static [Field]) -> Add {
    Add { fields: f, group: false }
}
pub const fn grp(f: &'static [Field]) -> Add {
    Add { fields: f, group: true }
}
pub const fn sz(lo: u32, hi: u32) -> Sz {
    Sz { lo, hi, ext: false }
}
pub const fn fixed(n: u32) -> Sz {
    Sz { lo: n, hi: n, ext: false }
}
pub const UNBOUNDED: Sz = Sz { lo: 0, hi: UNB, ext: false };

/// A dynamic value of a [`Ty`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V {
    Null,
    Bool(bool),
    Int(i64),
    /// Index into [`EnumDef::names`].
    Enum(u32),
    /// Bit string: bytes (MSB first) and bit length.
    Bits(Vec<u8>, usize),
    Octets(Vec<u8>),
    /// Present fields only, in schema order.
    Seq(Vec<(&'static str, V)>),
    Choice(&'static str, Box<V>),
    List(Vec<V>),
}

impl V {
    pub fn seq(f: Vec<(&'static str, V)>) -> V {
        V::Seq(f)
    }
    pub fn choice(n: &'static str, v: V) -> V {
        V::Choice(n, Box::new(v))
    }
    pub fn get(&self, name: &str) -> Option<&V> {
        match self {
            V::Seq(f) => f.iter().find(|(n, _)| *n == name).map(|(_, v)| v),
            _ => None,
        }
    }
    /// Path lookup `a.b.c` through SEQUENCE fields and CHOICE alternatives.
    pub fn path(&self, p: &str) -> Option<&V> {
        let mut cur = self;
        for seg in p.split('.') {
            cur = match cur {
                V::Seq(_) => cur.get(seg)?,
                V::Choice(n, v) if *n == seg => v,
                _ => return None,
            };
        }
        Some(cur)
    }
    pub fn int(&self) -> Option<i64> {
        match self {
            V::Int(i) => Some(*i),
            V::Enum(i) => Some(i64::from(*i)),
            _ => None,
        }
    }
    pub fn octets(&self) -> Option<&[u8]> {
        match self {
            V::Octets(b) | V::Bits(b, _) => Some(b),
            _ => None,
        }
    }
    pub fn list(&self) -> Option<&[V]> {
        match self {
            V::List(l) => Some(l),
            _ => None,
        }
    }
    pub fn alt(&self) -> Option<(&'static str, &V)> {
        match self {
            V::Choice(n, v) => Some((n, v)),
            _ => None,
        }
    }
}

impl EnumDef {
    pub fn index(&self, name: &str) -> Option<u32> {
        self.names.iter().position(|n| *n == name).map(|i| i as u32)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UperError {
    /// A mandatory field is absent in the value.
    Missing(&'static str),
    /// Value does not fit the type's constraints or shape.
    Constraint(&'static str),
    /// Value shape does not match the schema type.
    Shape,
    Unsupported,
    Truncated,
    /// Decoded bits are invalid for the type.
    Invalid(&'static str),
}

// ---- bit I/O ------------------------------------------------------------

#[derive(Default)]
struct W {
    b: Vec<u8>,
    n: usize,
}

impl W {
    fn bit(&mut self, v: bool) {
        if self.n % 8 == 0 {
            self.b.push(0);
        }
        if v {
            let i = self.b.len() - 1;
            self.b[i] |= 0x80 >> (self.n % 8);
        }
        self.n += 1;
    }
    fn bits(&mut self, v: u64, n: usize) {
        for k in (0..n).rev() {
            self.bit((v >> k) & 1 == 1);
        }
    }
    fn bitstr(&mut self, d: &[u8], from: usize, n: usize) {
        for k in from..from + n {
            self.bit((d[k / 8] >> (7 - k % 8)) & 1 == 1);
        }
    }
}

struct R<'a> {
    b: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> R<'a> {
    fn new(b: &'a [u8]) -> Self {
        R { b, pos: 0, end: b.len() * 8 }
    }
    fn left(&self) -> usize {
        self.end - self.pos
    }
    fn bit(&mut self) -> Result<bool, UperError> {
        if self.pos >= self.end {
            return Err(UperError::Truncated);
        }
        let v = (self.b[self.pos / 8] >> (7 - self.pos % 8)) & 1 == 1;
        self.pos += 1;
        Ok(v)
    }
    fn bits(&mut self, n: usize) -> Result<u64, UperError> {
        if n > self.left() {
            return Err(UperError::Truncated);
        }
        let mut v = 0u64;
        for _ in 0..n {
            v = (v << 1) | u64::from(self.bit()?);
        }
        Ok(v)
    }
    fn bitstr(&mut self, n: usize) -> Result<Vec<u8>, UperError> {
        if n > self.left() {
            return Err(UperError::Truncated);
        }
        let mut out = vec![0u8; n.div_ceil(8)];
        for k in 0..n {
            if self.bit()? {
                out[k / 8] |= 0x80 >> (k % 8);
            }
        }
        Ok(out)
    }
}

const K16: usize = 16384;

fn put_constrained(w: &mut W, v: i64, lo: i64, hi: i64, what: &'static str) -> Result<(), UperError> {
    if v < lo || v > hi {
        return Err(UperError::Constraint(what));
    }
    let range = (hi as i128 - lo as i128 + 1) as u128;
    let n = if range <= 1 { 0 } else { 128 - (range - 1).leading_zeros() as usize };
    w.bits((v as i128 - lo as i128) as u64, n);
    Ok(())
}

fn get_constrained(r: &mut R, lo: i64, hi: i64) -> Result<i64, UperError> {
    let range = (hi as i128 - lo as i128 + 1) as u128;
    let n = if range <= 1 { 0 } else { 128 - (range - 1).leading_zeros() as usize };
    let v = r.bits(n)? as i128;
    if v >= range as i128 {
        return Err(UperError::Invalid("constrained value out of range"));
    }
    Ok((lo as i128 + v) as i64)
}

/// X.691 11.9 length determinant for one (non-fragmented) length < 16K.
fn put_len(w: &mut W, len: usize) {
    if len < 128 {
        w.bits(len as u64, 8);
    } else {
        w.bits(0x8000 | len as u64, 16);
    }
}

fn put_normally_small(w: &mut W, n: u64) {
    if n < 64 {
        w.bit(false);
        w.bits(n, 6);
    } else {
        w.bit(true);
        put_semi(w, n as i64, 0);
    }
}

fn get_normally_small(r: &mut R) -> Result<u64, UperError> {
    if !r.bit()? {
        r.bits(6)
    } else {
        Ok(get_semi(r, 0)? as u64)
    }
}

fn put_semi(w: &mut W, v: i64, lo: i64) {
    let u = (v as i128 - lo as i128) as u64;
    let n = if u == 0 { 1 } else { (64 - u.leading_zeros() as usize).div_ceil(8) };
    put_len(w, n);
    w.bits(u, n * 8);
}

fn get_semi(r: &mut R, lo: i64) -> Result<i64, UperError> {
    let n = get_len_single(r)?;
    if n == 0 || n > 8 {
        return Err(UperError::Invalid("integer length"));
    }
    let u = r.bits(n * 8)?;
    let v = lo as i128 + u as i128;
    i64::try_from(v).map_err(|_| UperError::Invalid("integer overflow"))
}

fn put_unc(w: &mut W, v: i64) {
    let mut n = 1usize;
    while n < 8 {
        let lim = 1i64 << (n * 8 - 1);
        if v >= -lim && v < lim {
            break;
        }
        n += 1;
    }
    put_len(w, n);
    let mask = if n == 8 { u64::MAX } else { (1u64 << (n * 8)) - 1 };
    w.bits(v as u64 & mask, n * 8);
}

fn get_unc(r: &mut R) -> Result<i64, UperError> {
    let n = get_len_single(r)?;
    if n == 0 || n > 8 {
        return Err(UperError::Invalid("integer length"));
    }
    let u = r.bits(n * 8)?;
    let shift = 64 - n * 8;
    Ok(((u << shift) as i64) >> shift)
}

fn get_len_single(r: &mut R) -> Result<usize, UperError> {
    if !r.bit()? {
        Ok(r.bits(7)? as usize)
    } else if !r.bit()? {
        Ok(r.bits(14)? as usize)
    } else {
        Err(UperError::Unsupported)
    }
}

/// Encode a counted item sequence (octets, bits, or SEQUENCE OF elements)
/// honouring size constraints and fragmentation. `put(w, start, count)`
/// writes `count` items starting at item `start`.
fn put_counted(
    w: &mut W,
    total: usize,
    size: &Sz,
    what: &'static str,
    mut put: impl FnMut(&mut W, usize, usize) -> Result<(), UperError>,
) -> Result<(), UperError> {
    let mut in_root = true;
    if size.ext {
        in_root = total as u64 >= u64::from(size.lo) && (size.hi == UNB || total as u64 <= u64::from(size.hi));
        w.bit(!in_root);
    }
    let (lo, hi) = if in_root { (size.lo, size.hi) } else { (0, UNB) };
    if in_root && (total as u64) < u64::from(lo) || in_root && hi != UNB && total as u64 > u64::from(hi) {
        return Err(UperError::Constraint(what));
    }
    if hi != UNB && hi < 65536 {
        if lo != hi {
            put_constrained(w, total as i64, i64::from(lo), i64::from(hi), what)?;
        }
        return put(w, 0, total);
    }
    // unconstrained / large: general length determinant with fragmentation
    let mut done = 0usize;
    loop {
        let rest = total - done;
        if rest >= K16 {
            let m = (rest / K16).min(4);
            w.bits(0xC0 | m as u64, 8);
            put(w, done, m * K16)?;
            done += m * K16;
        } else {
            put_len(w, rest);
            put(w, done, rest)?;
            return Ok(());
        }
    }
}

fn get_counted(
    r: &mut R,
    size: &Sz,
    mut get: impl FnMut(&mut R, usize) -> Result<(), UperError>,
) -> Result<usize, UperError> {
    let mut in_root = true;
    if size.ext {
        in_root = !r.bit()?;
    }
    let (lo, hi) = if in_root { (size.lo, size.hi) } else { (0, UNB) };
    if hi != UNB && hi < 65536 {
        let n = if lo == hi { lo as usize } else { get_constrained(r, i64::from(lo), i64::from(hi))? as usize };
        get(r, n)?;
        return Ok(n);
    }
    let mut total = 0usize;
    loop {
        if r.left() < 8 {
            return Err(UperError::Truncated);
        }
        // peek top two bits
        let first = (r.b[r.pos / 8] >> (7 - r.pos % 8)) & 1;
        let second = if r.pos + 1 < r.end { (r.b[(r.pos + 1) / 8] >> (7 - (r.pos + 1) % 8)) & 1 } else { 0 };
        if first == 1 && second == 1 {
            let m = r.bits(8)? as usize & 0x3f;
            if m == 0 || m > 4 {
                return Err(UperError::Invalid("fragment multiplier"));
            }
            get(r, m * K16)?;
            total += m * K16;
        } else {
            let n = get_len_single(r)?;
            get(r, n)?;
            total += n;
            break;
        }
        if total > (1 << 26) {
            return Err(UperError::Invalid("too large"));
        }
    }
    if (total as u64) < u64::from(lo) || (hi != UNB && total as u64 > u64::from(hi)) {
        return Err(UperError::Invalid("size"));
    }
    Ok(total)
}

// ---- encoder ------------------------------------------------------------

/// Encode `v` as type `ty`; returns (bytes, bit length).
pub fn encode(ty: &Ty, v: &V) -> Result<(Vec<u8>, usize), UperError> {
    let mut w = W::default();
    enc(&mut w, ty, v)?;
    Ok((w.b, w.n))
}

/// Complete encoding as an open type payload: padded to octets, at least one.
fn encode_open(ty: &Ty, v: &V) -> Result<Vec<u8>, UperError> {
    let mut w = W::default();
    enc(&mut w, ty, v)?;
    if w.n == 0 {
        w.bits(0, 8);
    }
    Ok(w.b)
}

fn put_octets_with_len(w: &mut W, b: &[u8]) -> Result<(), UperError> {
    put_counted(w, b.len(), &UNBOUNDED, "open type", |w, s, c| {
        for x in &b[s..s + c] {
            w.bits(u64::from(*x), 8);
        }
        Ok(())
    })
}

fn enc_fields(w: &mut W, fields: &[Field], v: &[(&'static str, V)]) -> Result<(), UperError> {
    for f in fields {
        match v.iter().find(|(n, _)| *n == f.name) {
            Some((_, fv)) => enc(w, f.ty, fv)?,
            None => {
                if !f.optional {
                    return Err(UperError::Missing(f.name));
                }
            }
        }
    }
    Ok(())
}

fn has(v: &[(&'static str, V)], name: &str) -> bool {
    v.iter().any(|(n, _)| *n == name)
}

fn enc(w: &mut W, ty: &Ty, v: &V) -> Result<(), UperError> {
    match (ty, v) {
        (Ty::Bool, V::Bool(b)) => w.bit(*b),
        (Ty::Null, V::Null) => {}
        (Ty::Int { lo, hi, ext }, V::Int(i)) => {
            let inr = *i >= *lo && *i <= *hi;
            if *ext {
                w.bit(!inr);
            }
            if inr {
                put_constrained(w, *i, *lo, *hi, "integer")?;
            } else if *ext {
                put_unc(w, *i);
            } else {
                return Err(UperError::Constraint("integer"));
            }
        }
        (Ty::IntSemi { lo }, V::Int(i)) => {
            if *i < *lo {
                return Err(UperError::Constraint("integer"));
            }
            put_semi(w, *i, *lo);
        }
        (Ty::IntUnc, V::Int(i)) => put_unc(w, *i),
        (Ty::Enum(d), V::Enum(i)) => {
            if *i as usize >= d.names.len() {
                return Err(UperError::Constraint("enum"));
            }
            if *i < d.root {
                if d.ext {
                    w.bit(false);
                }
                put_constrained(w, i64::from(*i), 0, i64::from(d.root) - 1, "enum")?;
            } else if d.ext {
                w.bit(true);
                put_normally_small(w, u64::from(*i - d.root));
            } else {
                return Err(UperError::Constraint("enum"));
            }
        }
        (Ty::Bits(s), V::Bits(b, n)) => {
            if *n > b.len() * 8 {
                return Err(UperError::Shape);
            }
            put_counted(w, *n, s, "bit string", |w, st, c| {
                w.bitstr(b, st, c);
                Ok(())
            })?;
        }
        (Ty::Octets(s), V::Octets(b)) => {
            put_counted(w, b.len(), s, "octet string", |w, st, c| {
                for x in &b[st..st + c] {
                    w.bits(u64::from(*x), 8);
                }
                Ok(())
            })?;
        }
        (Ty::Contain(inner), v) => {
            let (bytes, _) = {
                let mut iw = W::default();
                enc(&mut iw, inner, v)?;
                (iw.b, iw.n)
            };
            put_octets_with_len(w, &bytes)?;
        }
        (Ty::Seq(d), V::Seq(fv)) => {
            for (n, _) in fv {
                if !d.root.iter().any(|f| f.name == *n) && !d.adds.iter().any(|a| a.fields.iter().any(|f| f.name == *n)) {
                    return Err(UperError::Constraint("unknown field"));
                }
            }
            let add_present: Vec<bool> = d.adds.iter().map(|a| a.fields.iter().any(|f| has(fv, f.name))).collect();
            let ext_used = add_present.iter().any(|p| *p);
            if d.ext {
                w.bit(ext_used);
            } else if ext_used {
                return Err(UperError::Constraint("extension in non-extensible"));
            }
            for f in d.root.iter().filter(|f| f.optional) {
                w.bit(has(fv, f.name));
            }
            enc_fields(w, d.root, fv)?;
            if ext_used {
                let n = add_present.iter().rposition(|p| *p).unwrap() + 1;
                put_normally_small(w, n as u64 - 1);
                for p in &add_present[..n] {
                    w.bit(*p);
                }
                for (i, a) in d.adds[..n].iter().enumerate() {
                    if !add_present[i] {
                        continue;
                    }
                    let mut iw = W::default();
                    if a.group {
                        for f in a.fields.iter().filter(|f| f.optional) {
                            iw.bit(has(fv, f.name));
                        }
                    }
                    enc_fields(&mut iw, a.fields, fv)?;
                    if iw.n == 0 {
                        iw.bits(0, 8);
                    }
                    put_octets_with_len(w, &iw.b)?;
                }
            }
        }
        (Ty::Choice(d), V::Choice(name, inner)) => {
            let idx = d.alts.iter().position(|(n, _)| n == name).ok_or(UperError::Constraint("choice alternative"))?;
            let root = d.root as usize;
            if idx < root {
                if d.ext {
                    w.bit(false);
                }
                put_constrained(w, idx as i64, 0, root as i64 - 1, "choice")?;
                enc(w, d.alts[idx].1, inner)?;
            } else {
                if !d.ext {
                    return Err(UperError::Constraint("choice"));
                }
                w.bit(true);
                put_normally_small(w, (idx - root) as u64);
                let bytes = encode_open(d.alts[idx].1, inner)?;
                put_octets_with_len(w, &bytes)?;
            }
        }
        (Ty::SeqOf { sz, elem }, V::List(l)) => {
            put_counted(w, l.len(), sz, "sequence of", |w, st, c| {
                for e in &l[st..st + c] {
                    enc(w, elem, e)?;
                }
                Ok(())
            })?;
        }
        (Ty::Unsupported, _) => return Err(UperError::Unsupported),
        _ => return Err(UperError::Shape),
    }
    Ok(())
}

// ---- decoder ------------------------------------------------------------

/// Decode a value of `ty`. Trailing bits (padding) are not checked.
pub fn decode(ty: &Ty, bytes: &[u8]) -> Result<V, UperError> {
    let mut r = R::new(bytes);
    dec(&mut r, ty, 0)
}

fn get_open<'a>(r: &mut R<'a>) -> Result<Vec<u8>, UperError> {
    let mut out: Vec<u8> = Vec::new();
    get_counted(r, &UNBOUNDED, |r, n| {
        for _ in 0..n {
            out.push(r.bits(8)? as u8);
        }
        Ok(())
    })?;
    Ok(out)
}

fn dec_fields(r: &mut R, fields: &[Field], present: &[bool], depth: usize) -> Result<Vec<(&'static str, V)>, UperError> {
    let mut out = Vec::new();
    let mut oi = 0;
    for f in fields {
        let p = if f.optional {
            oi += 1;
            present[oi - 1]
        } else {
            true
        };
        if p {
            out.push((f.name, dec(r, f.ty, depth + 1)?));
        }
    }
    Ok(out)
}

fn dec(r: &mut R, ty: &Ty, depth: usize) -> Result<V, UperError> {
    if depth > 64 {
        return Err(UperError::Invalid("nesting"));
    }
    Ok(match ty {
        Ty::Bool => V::Bool(r.bit()?),
        Ty::Null => V::Null,
        Ty::Int { lo, hi, ext } => {
            if *ext && r.bit()? {
                V::Int(get_unc(r)?)
            } else {
                V::Int(get_constrained(r, *lo, *hi)?)
            }
        }
        Ty::IntSemi { lo } => V::Int(get_semi(r, *lo)?),
        Ty::IntUnc => V::Int(get_unc(r)?),
        Ty::Enum(d) => {
            if d.ext && r.bit()? {
                let n = get_normally_small(r)?;
                V::Enum(d.root + u32::try_from(n).map_err(|_| UperError::Invalid("enum"))?)
            } else {
                V::Enum(get_constrained(r, 0, i64::from(d.root) - 1)? as u32)
            }
        }
        Ty::Bits(s) => {
            let mut out: Vec<u8> = Vec::new();
            let mut nbits = 0usize;
            get_counted(r, s, |r, n| {
                let b = r.bitstr(n)?;
                // append n bits
                for k in 0..n {
                    if nbits % 8 == 0 {
                        out.push(0);
                    }
                    if (b[k / 8] >> (7 - k % 8)) & 1 == 1 {
                        let i = out.len() - 1;
                        out[i] |= 0x80 >> (nbits % 8);
                    }
                    nbits += 1;
                }
                Ok(())
            })?;
            V::Bits(out, nbits)
        }
        Ty::Octets(s) => {
            let mut out: Vec<u8> = Vec::new();
            get_counted(r, s, |r, n| {
                if n * 8 > r.left() {
                    return Err(UperError::Truncated);
                }
                for _ in 0..n {
                    out.push(r.bits(8)? as u8);
                }
                Ok(())
            })?;
            V::Octets(out)
        }
        Ty::Contain(inner) => {
            let bytes = get_open(r)?;
            let mut ir = R::new(&bytes);
            dec(&mut ir, inner, depth + 1)?
        }
        Ty::Seq(d) => {
            let ext = d.ext && r.bit()?;
            let nopt = d.root.iter().filter(|f| f.optional).count();
            let mut present = Vec::with_capacity(nopt);
            for _ in 0..nopt {
                present.push(r.bit()?);
            }
            let mut out = dec_fields(r, d.root, &present, depth)?;
            if ext {
                let n = get_normally_small(r)? as usize + 1;
                let mut flags = Vec::with_capacity(n);
                for _ in 0..n {
                    flags.push(r.bit()?);
                }
                for (i, f) in flags.iter().enumerate() {
                    if !*f {
                        continue;
                    }
                    let bytes = get_open(r)?;
                    if let Some(a) = d.adds.get(i) {
                        let mut ir = R::new(&bytes);
                        let mut pres = Vec::new();
                        if a.group {
                            for fl in a.fields.iter().filter(|f| f.optional) {
                                let _ = fl;
                                pres.push(ir.bit()?);
                            }
                        } else {
                            // single addition: field present by construction
                            pres = a.fields.iter().filter(|f| f.optional).map(|_| true).collect();
                        }
                        out.extend(dec_fields(&mut ir, a.fields, &pres, depth)?);
                    }
                }
            }
            V::Seq(out)
        }
        Ty::Choice(d) => {
            let root = d.root as usize;
            if d.ext && r.bit()? {
                let idx = get_normally_small(r)? as usize + root;
                let bytes = get_open(r)?;
                match d.alts.get(idx) {
                    Some((name, t)) => {
                        let mut ir = R::new(&bytes);
                        V::Choice(name, Box::new(dec(&mut ir, t, depth + 1)?))
                    }
                    None => V::Choice("?ext", Box::new(V::Octets(bytes))),
                }
            } else {
                let idx = get_constrained(r, 0, root as i64 - 1)? as usize;
                let (name, t) = d.alts.get(idx).ok_or(UperError::Invalid("choice"))?;
                V::Choice(name, Box::new(dec(r, t, depth + 1)?))
            }
        }
        Ty::SeqOf { sz, elem } => {
            let mut out = Vec::new();
            get_counted(r, sz, |r, n| {
                // each element consumes at least 0 bits; bound by remaining bits to avoid DoS
                if n > 1 << 20 {
                    return Err(UperError::Invalid("too many elements"));
                }
                for _ in 0..n {
                    out.push(dec(r, elem, depth + 1)?);
                }
                Ok(())
            })?;
            V::List(out)
        }
        Ty::Unsupported => return Err(UperError::Unsupported),
    })
}

// ---- random generation (fuzz) -------------------------------------------

/// Deterministic xorshift generator for fuzz tests.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
    pub fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

fn rand_len(rng: &mut Rng, s: &Sz, cap: u32) -> usize {
    let hi = if s.hi == UNB { s.lo.saturating_add(cap) } else { s.hi.min(s.lo.saturating_add(cap.max(3))) };
    (u64::from(s.lo) + rng.below(u64::from(hi - s.lo) + 1)) as usize
}

fn rand_fields(rng: &mut Rng, fields: &[Field], depth: usize, out: &mut Vec<(&'static str, V)>, force_any: bool) {
    for f in fields {
        let p = if f.optional && !force_any { depth < 7 && rng.chance(60) } else { true };
        if p {
            out.push((f.name, random_value(rng, f.ty, depth + 1)));
        }
    }
}

/// A random value valid for `ty`. `Ty::Unsupported` is skipped by omitting
/// optional fields of that type; a mandatory Unsupported yields `Null`.
pub fn random_value(rng: &mut Rng, ty: &Ty, depth: usize) -> V {
    match ty {
        Ty::Bool => V::Bool(rng.chance(50)),
        Ty::Null => V::Null,
        Ty::Int { lo, hi, ext } => {
            if *ext && rng.chance(10) {
                V::Int(*hi + 1 + rng.below(1000) as i64)
            } else {
                let range = (*hi as i128 - *lo as i128 + 1) as u128;
                let off = if rng.chance(20) { 0 } else if rng.chance(20) { range - 1 } else { u128::from(rng.next()) % range };
                V::Int((*lo as i128 + off as i128) as i64)
            }
        }
        Ty::IntSemi { lo } => V::Int(*lo + rng.below(100_000) as i64),
        Ty::IntUnc => V::Int((rng.next() as i64) >> rng.below(63)),
        Ty::Enum(d) => {
            if d.ext && d.names.len() as u32 > d.root && rng.chance(15) {
                V::Enum(d.root + rng.below(u64::from(d.names.len() as u32 - d.root)) as u32)
            } else {
                V::Enum(rng.below(u64::from(d.root)) as u32)
            }
        }
        Ty::Bits(s) => {
            let n = if s.ext && rng.chance(10) { s.hi as usize + 1 + rng.below(8) as usize } else { rand_len(rng, s, 40) };
            let mut b: Vec<u8> = (0..n.div_ceil(8)).map(|_| rng.next() as u8).collect();
            if n % 8 != 0 {
                let l = b.len() - 1;
                b[l] &= 0xffu8 << (8 - n % 8);
            }
            V::Bits(b, n)
        }
        Ty::Octets(s) => {
            let n = if s.ext && rng.chance(10) { s.hi as usize + 1 + rng.below(8) as usize } else { rand_len(rng, s, 24) };
            V::Octets((0..n).map(|_| rng.next() as u8).collect())
        }
        Ty::Contain(inner) => random_value(rng, inner, depth + 1),
        Ty::Seq(d) => {
            let mut out = Vec::new();
            rand_fields(rng, d.root, depth, &mut out, false);
            if d.ext && depth < 6 {
                for a in d.adds {
                    if rng.chance(25) {
                        let mut tmp = Vec::new();
                        rand_fields(rng, a.fields, depth, &mut tmp, !a.group);
                        if a.group && !a.fields.iter().any(|f| !f.optional) && tmp.is_empty() {
                            continue;
                        }
                        if !a.fields.is_empty() && !a.fields.iter().any(|f| !f.optional) && tmp.is_empty() {
                            continue;
                        }
                        out.extend(tmp);
                    }
                }
            }
            // drop fields whose type is Unsupported
            V::Seq(out)
        }
        Ty::Choice(d) => {
            let n = if d.ext && d.alts.len() as u32 > d.root && rng.chance(10) { d.alts.len() } else { d.root as usize };
            let lo = if n == d.alts.len() && n > d.root as usize { d.root as usize } else { 0 };
            let mut idx = lo + rng.below((n - lo) as u64) as usize;
            // avoid Unsupported alternatives
            for _ in 0..d.alts.len() {
                if !matches!(d.alts[idx].1, Ty::Unsupported) {
                    break;
                }
                idx = (idx + 1) % d.root as usize;
            }
            let (name, t) = d.alts[idx];
            V::Choice(name, Box::new(random_value(rng, t, depth + 1)))
        }
        Ty::SeqOf { sz, elem } => {
            let cap = if depth > 5 { 1 } else { 3 };
            let n = if sz.ext && rng.chance(10) { sz.hi as usize + 1 } else { rand_len(rng, sz, cap) };
            V::List((0..n).map(|_| random_value(rng, elem, depth + 1)).collect())
        }
        Ty::Unsupported => V::Null,
    }
}

/// Remove optional fields whose type is `Unsupported` from a random value
/// (so generated values stay encodable). Used by the fuzz helper.
pub fn prune_unsupported(ty: &Ty, v: &mut V) {
    match (ty, v) {
        (Ty::Seq(d), V::Seq(fs)) => {
            let all: Vec<&Field> = d.root.iter().chain(d.adds.iter().flat_map(|a| a.fields.iter())).collect();
            fs.retain(|(n, _)| !all.iter().any(|f| f.name == *n && matches!(f.ty, Ty::Unsupported)));
            for (n, fv) in fs.iter_mut() {
                if let Some(f) = all.iter().find(|f| f.name == *n) {
                    prune_unsupported(f.ty, fv);
                }
            }
        }
        (Ty::Choice(d), V::Choice(n, inner)) => {
            if let Some((_, t)) = d.alts.iter().find(|(an, _)| an == n) {
                prune_unsupported(t, inner);
            }
        }
        (Ty::SeqOf { elem, .. }, V::List(l)) => {
            for e in l {
                prune_unsupported(elem, e);
            }
        }
        (Ty::Contain(t), v) => prune_unsupported(t, v),
        _ => {}
    }
}

/// Round-trip fuzz: `n` random values of `ty` must encode, decode to an
/// identical value, and re-encode to identical bytes. Returns the encodings.
pub fn fuzz_round_trip(ty: &Ty, n: usize, seed: u64) -> Result<Vec<Vec<u8>>, String> {
    let mut rng = Rng(seed | 1);
    let mut out = Vec::new();
    for i in 0..n {
        let mut v = random_value(&mut rng, ty, 0);
        prune_unsupported(ty, &mut v);
        let (bytes, bits) = match encode(ty, &v) {
            Ok(x) => x,
            Err(e) => return Err(format!("value {i}: encode {e:?}: {v:?}")),
        };
        let back = decode(ty, &bytes).map_err(|e| format!("value {i}: decode {e:?}: {v:?}"))?;
        if back != v {
            return Err(format!("value {i}: mismatch\n in:  {v:?}\n out: {back:?}"));
        }
        let (again, bits2) = encode(ty, &back).map_err(|e| format!("value {i}: re-encode {e:?}"))?;
        if again != bytes || bits != bits2 {
            return Err(format!("value {i}: re-encode differs"));
        }
        out.push(bytes);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    static B6: Ty = Ty::Bits(Sz { lo: 6, hi: 6, ext: false });
    static I0_3: Ty = Ty::Int { lo: 0, hi: 3, ext: false };
    static E: EnumDef = EnumDef { names: &["a", "b", "c", "x", "y"], root: 3, ext: true };
    static OCT: Ty = Ty::Octets(UNBOUNDED);
    static LST: Ty = Ty::SeqOf { sz: Sz { lo: 1, hi: 5, ext: false }, elem: &I0_3 };
    static INNER: Ty = Ty::Seq(&SeqDef { ext: false, root: &[r("p", &I0_3)], adds: &[] });
    static CH: Ty = Ty::Choice(&ChoiceDef { ext: true, root: 2, alts: &[("i", &I0_3), ("o", &OCT), ("late", &INNER)] });
    static S: Ty = Ty::Seq(&SeqDef {
        ext: true,
        root: &[r("sfn", &B6), o("t", &I0_3), r("e", &Ty::Enum(&E))],
        adds: &[one(&[o("z", &OCT)]), grp(&[r("g1", &I0_3), o("g2", &LST)])],
    });

    #[test]
    fn x691_primitives() {
        // constrained int 0..3 = 2 bits
        assert_eq!(encode(&I0_3, &V::Int(2)).unwrap(), (vec![0x80], 2));
        // unbounded octets: length 1 byte + data
        assert_eq!(encode(&OCT, &V::Octets(vec![0xab, 0xcd])).unwrap(), (vec![0x02, 0xab, 0xcd], 24));
        // length >= 128 uses two octets (10xxxxxx xxxxxxxx)
        let (b, _) = encode(&OCT, &V::Octets(vec![0; 200])).unwrap();
        assert_eq!(&b[..2], &[0x80, 200]);
        // extensible enum: root values bit0 + 2 bits; ext value bit1 + normally-small
        assert_eq!(encode(&Ty::Enum(&E), &V::Enum(2)).unwrap(), (vec![0x40], 3));
        assert_eq!(encode(&Ty::Enum(&E), &V::Enum(4)).unwrap(), (vec![0x81], 8));
        // unconstrained integers: -1 -> 01 ff ; 128 -> 02 00 80 ; 0 -> 01 00
        assert_eq!(encode(&Ty::IntUnc, &V::Int(-1)).unwrap().0, vec![1, 0xff]);
        assert_eq!(encode(&Ty::IntUnc, &V::Int(128)).unwrap().0, vec![2, 0, 0x80]);
        assert_eq!(encode(&Ty::IntUnc, &V::Int(0)).unwrap().0, vec![1, 0]);
        assert_eq!(decode(&Ty::IntUnc, &[2, 0, 0x80]).unwrap(), V::Int(128));
        assert_eq!(decode(&Ty::IntUnc, &[1, 0xff]).unwrap(), V::Int(-1));
        assert_eq!(decode(&Ty::IntUnc, &[2, 0xff, 0x7f]).unwrap(), V::Int(-129));
    }

    #[test]
    fn fragmentation_round_trip() {
        for n in [16383usize, 16384, 16385, 32768, 70000] {
            let v = V::Octets((0..n).map(|i| (i * 7) as u8).collect());
            let (b, _) = encode(&OCT, &v).unwrap();
            assert_eq!(decode(&OCT, &b).unwrap(), v, "n={n}");
        }
        // 16384 is encoded as 0xC1 + 16384 octets + 0x00
        let (b, _) = encode(&OCT, &V::Octets(vec![1; 16384])).unwrap();
        assert_eq!((b[0], b[b.len() - 1], b.len()), (0xC1, 0, 16384 + 2));
    }

    #[test]
    fn extension_additions_and_unknown_skip() {
        let v = V::seq(vec![
            ("sfn", V::Bits(vec![0xfc], 6)),
            ("e", V::Enum(4)),
            ("z", V::Octets(vec![9])),
            ("g1", V::Int(3)),
            ("g2", V::List(vec![V::Int(1), V::Int(2)])),
        ]);
        let (b, _) = encode(&S, &v).unwrap();
        assert_eq!(decode(&S, &b).unwrap(), v);
        // an older schema that knows only the first addition skips the group
        static S_OLD: Ty = Ty::Seq(&SeqDef {
            ext: true,
            root: &[r("sfn", &B6), o("t", &I0_3), r("e", &Ty::Enum(&E))],
            adds: &[one(&[o("z", &OCT)])],
        });
        let d = decode(&S_OLD, &b).unwrap();
        assert_eq!(d.get("z"), Some(&V::Octets(vec![9])));
        assert!(d.get("g1").is_none());
        // missing mandatory
        assert_eq!(encode(&S, &V::seq(vec![("sfn", V::Bits(vec![0], 6))])), Err(UperError::Missing("e")));
        // out of range
        assert!(encode(&I0_3, &V::Int(4)).is_err());
    }

    #[test]
    fn choice_extension() {
        for v in [V::choice("i", V::Int(1)), V::choice("o", V::Octets(vec![1, 2, 3])), V::choice("late", V::seq(vec![("p", V::Int(2))]))] {
            let (b, _) = encode(&CH, &v).unwrap();
            assert_eq!(decode(&CH, &b).unwrap(), v);
        }
    }

    #[test]
    fn fuzz_and_malformed() {
        for ty in [&S, &CH, &LST] {
            fuzz_round_trip(ty, 1000, 7).unwrap();
        }
        // truncation never panics
        let (b, _) = encode(&S, &V::seq(vec![("sfn", V::Bits(vec![0], 6)), ("e", V::Enum(0)), ("z", V::Octets(vec![1; 40]))])).unwrap();
        for n in 0..b.len() {
            let _ = decode(&S, &b[..n]);
        }
        let mut rng = Rng(99);
        for _ in 0..2000 {
            let junk: Vec<u8> = (0..(rng.below(40) as usize)).map(|_| rng.next() as u8).collect();
            let _ = decode(&S, &junk);
            let _ = decode(&CH, &junk);
        }
    }
}
