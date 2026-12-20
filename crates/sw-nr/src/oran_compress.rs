//! O-RAN fronthaul IQ compression (ETSI TS 103 859 V17.1.0, Annex A and clause 8.3.3).
//!
//! Implemented methods (`udCompMeth`): 0000b none, 0001b block floating point (BFP),
//! 0010b block scaling, 0011b mu-law, 0100b modulation compression. The four
//! selective-RE-sending variants (0101b..1000b, Annex A.6) are recognised by
//! [`CompMethod`] but not implemented: encode/decode return
//! [`CompError::UnsupportedMethod`] (PROGRESS.md open question).
//!
//! The "block" is one PRB (12 complex samples) for U-plane data, or the whole
//! weight vector for beamforming weights (SE 1, clause 7.7.1.2). All algorithms
//! follow the Annex A pseudo code; rounding that the annex leaves to the
//! implementation ("Quantize may be or-round") is round-half-up for BFP and
//! half-away-from-zero for block scaling; decompression of mu-law truncates the
//! final `/2^compShift`.

use crate::oran_fronthaul::{Direction, SymbolTime};

pub const RE_PER_PRB: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompMethod {
    None,
    Bfp,
    BlockScaling,
    MuLaw,
    ModCompr,
    BfpSre,
    ModComprSre,
    BfpSreHdr,
    ModComprSreHdr,
}

impl CompMethod {
    pub fn from_bits(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::None,
            1 => Self::Bfp,
            2 => Self::BlockScaling,
            3 => Self::MuLaw,
            4 => Self::ModCompr,
            5 => Self::BfpSre,
            6 => Self::ModComprSre,
            7 => Self::BfpSreHdr,
            8 => Self::ModComprSreHdr,
            _ => return None,
        })
    }
    pub fn bits(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Bfp => 1,
            Self::BlockScaling => 2,
            Self::MuLaw => 3,
            Self::ModCompr => 4,
            Self::BfpSre => 5,
            Self::ModComprSre => 6,
            Self::BfpSreHdr => 7,
            Self::ModComprSreHdr => 8,
        }
    }
    /// Size of `udCompParam` in bytes (Table 8.3.3.15-1).
    pub fn param_len(self) -> usize {
        match self {
            Self::None | Self::ModCompr | Self::ModComprSreHdr => 0,
            Self::Bfp | Self::BlockScaling | Self::MuLaw | Self::BfpSreHdr => 1,
            Self::BfpSre | Self::ModComprSre => 2,
        }
    }
}

/// `udCompHdr` / `bfwCompHdr` / `ciCompHdr`: IQ width in the high nibble
/// (0 means 16 bits), method in the low nibble.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompHdr {
    pub iq_width: u8,
    pub method: CompMethod,
}

impl CompHdr {
    pub fn new(iq_width: u8, method: CompMethod) -> Self {
        Self { iq_width, method }
    }
    pub fn to_byte(self) -> u8 {
        ((self.iq_width & 0x0f) << 4) | self.method.bits()
    }
    pub fn from_byte(b: u8) -> Result<Self, CompError> {
        let w = b >> 4;
        let method = CompMethod::from_bits(b & 0x0f).ok_or(CompError::ReservedMethod(b & 0x0f))?;
        Ok(Self { iq_width: if w == 0 { 16 } else { w }, method })
    }
    /// Width as transmitted in the 4-bit field (16 -> 0).
    pub fn to_byte_checked(self) -> Result<u8, CompError> {
        if !(1..=16).contains(&self.iq_width) {
            return Err(CompError::BadWidth(self.iq_width));
        }
        Ok(((self.iq_width & 0x0f) << 4) | self.method.bits())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompError {
    BadWidth(u8),
    ReservedMethod(u8),
    UnsupportedMethod(CompMethod),
    /// Method needs 16-bit input samples (block scaling, mu-law).
    InputOutOfRange,
    Truncated,
    /// `udCompParam` content inconsistent with `udCompHdr`.
    BadParam,
}

// ---------------------------------------------------------------- bit I/O

#[derive(Default)]
pub struct BitWriter {
    pub bytes: Vec<u8>,
    nbits: usize,
}

impl BitWriter {
    pub fn new() -> Self {
        Self::default()
    }
    /// Append the low `n` bits of `v`, MSB first (network bit order).
    pub fn put(&mut self, v: u32, n: u8) {
        for k in (0..n).rev() {
            let bit = (v >> k) & 1;
            if self.nbits % 8 == 0 {
                self.bytes.push(0);
            }
            if bit != 0 {
                let last = self.bytes.len() - 1;
                self.bytes[last] |= 0x80 >> (self.nbits % 8);
            }
            self.nbits += 1;
        }
    }
    pub fn put_signed(&mut self, v: i32, n: u8) {
        let mask = if n >= 32 { u32::MAX } else { (1u32 << n) - 1 };
        self.put((v as u32) & mask, n);
    }
    pub fn bit_len(&self) -> usize {
        self.nbits
    }
    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

pub struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    pub fn get(&mut self, n: u8) -> Result<u32, CompError> {
        if self.pos + usize::from(n) > self.data.len() * 8 {
            return Err(CompError::Truncated);
        }
        let mut v = 0u32;
        for _ in 0..n {
            let bit = (self.data[self.pos / 8] >> (7 - self.pos % 8)) & 1;
            v = (v << 1) | u32::from(bit);
            self.pos += 1;
        }
        Ok(v)
    }
    pub fn get_signed(&mut self, n: u8) -> Result<i32, CompError> {
        let v = self.get(n)?;
        if n == 0 {
            return Ok(0);
        }
        let shift = 32 - u32::from(n);
        Ok(((v << shift) as i32) >> shift)
    }
    pub fn byte_pos_rounded_up(&self) -> usize {
        self.pos.div_ceil(8)
    }
}

// ---------------------------------------------------------------- BFP (A.1)

/// Block floating point compression (A.1.2). Returns `(exponent, codes)`.
/// `exponent` is the 4-bit shared exponent (saturated to 15).
pub fn bfp_compress(iq: &[(i32, i32)], width: u8) -> (u8, Vec<(i32, i32)>) {
    let mut max_v = i32::MIN;
    let mut min_v = i32::MAX;
    for &(i, q) in iq {
        max_v = max_v.max(i).max(q);
        min_v = min_v.min(i).min(q);
    }
    if iq.is_empty() {
        return (0, Vec::new());
    }
    // msb of a negative value can be one higher
    let max_value = i64::from(max_v).max(i64::from(min_v).abs() - 1).max(0);
    let raw_exp = if max_value == 0 { 0 } else { 64 - (max_value as u64).leading_zeros() as i32 };
    let exponent = (raw_exp - i32::from(width) + 1).clamp(0, 15) as u8;
    let lo = -(1i64 << (width - 1));
    let hi = (1i64 << (width - 1)) - 1;
    let q = |x: i32| -> i32 {
        let x = i64::from(x);
        let r = if exponent == 0 { x } else { (x + (1i64 << (exponent - 1))) >> exponent };
        r.clamp(lo, hi) as i32
    };
    (exponent, iq.iter().map(|&(i, qq)| (q(i), q(qq))).collect())
}

pub fn bfp_decompress(codes: &[(i32, i32)], exponent: u8) -> Vec<(i32, i32)> {
    codes.iter().map(|&(i, q)| (i << exponent, q << exponent)).collect()
}

// ------------------------------------------------------ block scaling (A.2)

fn round_half_away(x: f64) -> i64 {
    if x >= 0.0 {
        (x + 0.5).floor() as i64
    } else {
        -((-x + 0.5).floor() as i64)
    }
}

fn check16(iq: &[(i32, i32)]) -> Result<(), CompError> {
    if iq.iter().any(|&(i, q)| !(-32768..=32767).contains(&i) || !(-32768..=32767).contains(&q)) {
        return Err(CompError::InputOutOfRange);
    }
    Ok(())
}

/// Block scaling compression (A.2.2). Returns `(sblockScaler, codes)`;
/// `sblockScaler` is unsigned Q1.7 (128 == 1.0).
pub fn block_scaling_compress(iq: &[(i32, i32)], width: u8) -> Result<(u8, Vec<(i32, i32)>), CompError> {
    check16(iq)?;
    let mut max_v = i32::MIN;
    let mut min_v = i32::MAX;
    for &(i, q) in iq {
        max_v = max_v.max(i).max(q);
        min_v = min_v.min(i).min(q);
    }
    if iq.is_empty() {
        return Ok((1, Vec::new()));
    }
    let max_value = max_v.max(min_v.abs() - 1).max(0);
    let mut s = ((max_value + 255) / 256) as u32; // ceil(maxValue / 2^8)
    if s == 0 {
        s = 1;
    }
    let inv = 128.0 / f64::from(s);
    let qs = 1i64 << (width - 1);
    let sc = |x: i32| -> i32 {
        let v = round_half_away(inv * f64::from(x) / f64::powi(2.0, 16 - i32::from(width)));
        v.clamp(-qs, qs - 1) as i32
    };
    Ok((s as u8, iq.iter().map(|&(i, q)| (sc(i), sc(q))).collect()))
}

pub fn block_scaling_decompress(codes: &[(i32, i32)], scaler: u8, width: u8) -> Vec<(i32, i32)> {
    let f = |c: i32| -> i32 {
        round_half_away(f64::from(scaler) * f64::from(c) / f64::powi(2.0, i32::from(width) - 9)) as i32
    };
    codes.iter().map(|&(i, q)| (f(i), f(q))).collect()
}

// ------------------------------------------------------------ mu-law (A.3)

const ABS_BITS: u32 = 15;

pub fn mulaw_comp_shift(max_val: u32) -> u8 {
    let mut s = 0u8;
    for k in 0..7u8 {
        // compShift = k+1 when maxVal < 2^(14-k)
        if max_val < (1u32 << (14 - k)) {
            s = k + 1;
        }
    }
    s
}

/// mu-law compression (A.3.1): `compBitWidth` in 3..=15. Returns `(compShift, codes)`.
pub fn mulaw_compress(iq: &[(i32, i32)], comp_bit_width: u8) -> Result<(u8, Vec<(i32, i32)>), CompError> {
    if !(3..=15).contains(&comp_bit_width) {
        return Err(CompError::BadWidth(comp_bit_width));
    }
    check16(iq)?;
    let cbw = u32::from(comp_bit_width);
    let max_val = iq.iter().map(|&(i, q)| i.unsigned_abs().max(q.unsigned_abs())).max().unwrap_or(0);
    let shift = mulaw_comp_shift(max_val);
    let comp = |x: i32| -> i32 {
        let sign = if x < 0 { -1 } else { 1 };
        let mut a = x.unsigned_abs() << shift;
        a = a.min((1 << ABS_BITS) - 1);
        let c = if a <= (1 << (ABS_BITS - 2)) {
            a >> (ABS_BITS - cbw)
        } else if a <= (1 << (ABS_BITS - 1)) {
            (a >> (ABS_BITS - cbw + 1)) + (1 << (cbw - 3))
        } else {
            (a >> (ABS_BITS - cbw + 2)) + (1 << (cbw - 2))
        };
        sign * c as i32
    };
    Ok((shift, iq.iter().map(|&(i, q)| (comp(i), comp(q))).collect()))
}

pub fn mulaw_decompress(codes: &[(i32, i32)], comp_bit_width: u8, comp_shift: u8) -> Vec<(i32, i32)> {
    let cbw = u32::from(comp_bit_width);
    let de = |c: i32| -> i32 {
        let sign = if c < 0 { -1 } else { 1 };
        let a = c.unsigned_abs().min((1 << (cbw - 1)) - 1);
        let d: i64 = if a <= (1 << (cbw - 2)) {
            i64::from(a) << (ABS_BITS - cbw)
        } else if a <= (1 << (cbw - 2)) + (1 << (cbw - 3)) {
            (i64::from(a) << (ABS_BITS - cbw + 1)) - (1 << 13)
        } else {
            (i64::from(a) << (ABS_BITS - cbw + 2)) - (1 << 15)
        };
        sign * (d >> comp_shift) as i32
    };
    codes.iter().map(|&(i, q)| (de(i), de(q))).collect()
}

// ------------------------------------------------- modulation compression (A.5)

/// `modCompScaler` / `mcScaleOffset`: 15-bit unsigned float, 4-bit exponent
/// (MSBs) and 11-bit fractional mantissa; value = mantissa * 2^-exponent
/// (clauses 7.7.4.3 and 7.7.5.4), range 0 ..= 1 - 2^-11.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModScaler(pub u16);

impl ModScaler {
    pub fn value(self) -> f64 {
        let exponent = i32::from((self.0 >> 11) & 0x0f);
        let mantissa = f64::from(self.0 & 0x07ff) / 2048.0;
        mantissa * f64::powi(2.0, -exponent)
    }
    /// Nearest representable value (values >= 1 saturate at 1 - 2^-11).
    pub fn from_value(v: f64) -> Self {
        if !(v > 0.0) {
            return Self(0);
        }
        let v = v.min(2047.0 / 2048.0);
        // smallest exponent with v * 2^e <= 1 - 2^-11 keeps the most mantissa bits
        let mut best = Self(0);
        let mut best_err = f64::MAX;
        for e in 0..16u16 {
            let m = (v * f64::powi(2.0, i32::from(e)) * 2048.0).round();
            if !(0.0..=2047.0).contains(&m) {
                continue;
            }
            let cand = Self((e << 11) | m as u16);
            let err = (cand.value() - v).abs();
            if err < best_err {
                best_err = err;
                best = cand;
            }
        }
        best
    }
}

/// One `(reMask, csf, scaler)` set (SE 4 carries one set for the whole PRB, SE 5 several).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModCompSet {
    /// 12-bit RE mask; the MSB is the lowest-frequency RE (7.7.5.2).
    pub re_mask: u16,
    pub csf: bool,
    pub scaler: ModScaler,
}

fn set_for_re<'a>(sets: &'a [ModCompSet], re: usize) -> Option<&'a ModCompSet> {
    sets.iter().find(|s| s.re_mask & (0x800 >> re) != 0)
}

/// Modulation compression of one PRB of scaled constellation points
/// (A.5): `x = scaler * (code/2^(w-1) [+ 2^-w if csf]) * sqrt(2)` inverted.
/// REs that no set addresses are sent as code 0.
pub fn mod_compress_prb(x: &[(f64, f64)], width: u8, sets: &[ModCompSet]) -> Vec<(i32, i32)> {
    let half = f64::powi(2.0, i32::from(width) - 1);
    let lo = -(1i64 << (width - 1));
    let hi = (1i64 << (width - 1)) - 1;
    x.iter()
        .enumerate()
        .map(|(re, &(i, q))| {
            let Some(s) = set_for_re(sets, re) else { return (0, 0) };
            let k = s.scaler.value() * core::f64::consts::SQRT_2;
            let sh = if s.csf { f64::powi(2.0, -i32::from(width)) } else { 0.0 };
            let enc = |v: f64| -> i32 {
                if k == 0.0 {
                    return 0;
                }
                ((v / k - sh) * half).round().clamp(lo as f64, hi as f64) as i32
            };
            (enc(i), enc(q))
        })
        .collect()
}

pub fn mod_decompress_prb(codes: &[(i32, i32)], width: u8, sets: &[ModCompSet]) -> Vec<(f64, f64)> {
    let half = f64::powi(2.0, i32::from(width) - 1);
    codes
        .iter()
        .enumerate()
        .map(|(re, &(i, q))| {
            let Some(s) = set_for_re(sets, re) else { return (0.0, 0.0) };
            let k = s.scaler.value() * core::f64::consts::SQRT_2;
            let sh = if s.csf { f64::powi(2.0, -i32::from(width)) } else { 0.0 };
            let dec = |c: i32| (f64::from(c) / half + sh) * k;
            (dec(i), dec(q))
        })
        .collect()
}

// ------------------------------------------------------------- wire packing

/// Compress one block with `hdr` and append `udCompParam` + bit-packed samples
/// (I then Q per sample, padded with zeros to a byte boundary) to `out`.
/// For modulation compression pass the already-quantised codes through
/// [`pack_codes`] instead (it has no input samples in integer form).
pub fn compress_block(hdr: CompHdr, iq: &[(i32, i32)], out: &mut Vec<u8>) -> Result<(), CompError> {
    hdr.to_byte_checked()?;
    let w = hdr.iq_width;
    match hdr.method {
        CompMethod::None => {
            let lo = -(1i64 << (w - 1));
            let hi = (1i64 << (w - 1)) - 1;
            if iq.iter().any(|&(i, q)| i64::from(i) < lo || i64::from(i) > hi || i64::from(q) < lo || i64::from(q) > hi) {
                return Err(CompError::InputOutOfRange);
            }
            out.extend_from_slice(&pack_codes(iq, w));
        }
        CompMethod::Bfp => {
            let (e, codes) = bfp_compress(iq, w);
            out.push(e);
            out.extend_from_slice(&pack_codes(&codes, w));
        }
        CompMethod::BlockScaling => {
            let (s, codes) = block_scaling_compress(iq, w)?;
            out.push(s);
            out.extend_from_slice(&pack_codes(&codes, w));
        }
        CompMethod::MuLaw => {
            let (shift, codes) = mulaw_compress(iq, w)?;
            out.push((w << 4) | shift);
            out.extend_from_slice(&pack_codes(&codes, w));
        }
        m => return Err(CompError::UnsupportedMethod(m)),
    }
    Ok(())
}

/// Decompress `n` samples; returns the samples and the number of bytes consumed.
pub fn decompress_block(hdr: CompHdr, data: &[u8], n: usize) -> Result<(Vec<(i32, i32)>, usize), CompError> {
    hdr.to_byte_checked()?;
    let w = hdr.iq_width;
    let plen = match hdr.method {
        CompMethod::None | CompMethod::Bfp | CompMethod::BlockScaling | CompMethod::MuLaw => hdr.method.param_len(),
        m => return Err(CompError::UnsupportedMethod(m)),
    };
    let nbytes = (2 * n * usize::from(w)).div_ceil(8);
    if data.len() < plen + nbytes {
        return Err(CompError::Truncated);
    }
    let codes = unpack_codes(&data[plen..plen + nbytes], n, w)?;
    let out = match hdr.method {
        CompMethod::None => codes,
        CompMethod::Bfp => {
            let e = data[0];
            if e > 15 {
                return Err(CompError::BadParam);
            }
            bfp_decompress(&codes, e)
        }
        CompMethod::BlockScaling => block_scaling_decompress(&codes, data[0], w),
        CompMethod::MuLaw => {
            if data[0] >> 4 != (w & 0x0f) || !(3..=15).contains(&w) {
                return Err(CompError::BadParam);
            }
            mulaw_decompress(&codes, w, data[0] & 0x0f)
        }
        _ => unreachable!(),
    };
    Ok((out, plen + nbytes))
}

pub fn pack_codes(codes: &[(i32, i32)], width: u8) -> Vec<u8> {
    let mut bw = BitWriter::new();
    for &(i, q) in codes {
        bw.put_signed(i, width);
        bw.put_signed(q, width);
    }
    bw.finish()
}

pub fn unpack_codes(data: &[u8], n: usize, width: u8) -> Result<Vec<(i32, i32)>, CompError> {
    let mut br = BitReader::new(data);
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let i = br.get_signed(width)?;
        let q = br.get_signed(width)?;
        v.push((i, q));
    }
    Ok(v)
}

/// Bytes of one U-plane PRB field (12 REs, methods without selective RE sending).
pub fn prb_bytes(hdr: CompHdr) -> Result<usize, CompError> {
    hdr.to_byte_checked()?;
    match hdr.method {
        CompMethod::None | CompMethod::Bfp | CompMethod::BlockScaling | CompMethod::MuLaw | CompMethod::ModCompr => {
            Ok(hdr.method.param_len() + 3 * usize::from(hdr.iq_width))
        }
        m => Err(CompError::UnsupportedMethod(m)),
    }
}

// ----------------------------------------------------------------- EVM

/// RMS error vector magnitude relative to the RMS reference power, as defined
/// for BS/UE transmit quality in TS 38.104 Annex B / 38.101-1 Annex F:
/// `sqrt(sum|z - r|^2 / sum|r|^2)` (no equalisation: both vectors are already
/// time/frequency aligned here). Returns 0 for an all-zero reference with all-zero test.
pub fn evm_rms(reference: &[(f64, f64)], test: &[(f64, f64)]) -> f64 {
    assert_eq!(reference.len(), test.len());
    let mut e = 0.0;
    let mut p = 0.0;
    for (r, t) in reference.iter().zip(test) {
        e += (t.0 - r.0).powi(2) + (t.1 - r.1).powi(2);
        p += r.0 * r.0 + r.1 * r.1;
    }
    if p == 0.0 {
        return if e == 0.0 { 0.0 } else { f64::INFINITY };
    }
    (e / p).sqrt()
}

// ------------------------------------------------------- generic U-plane codec

/// One U-plane data section (Table 8.3.2-1) with raw PRB fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UPlaneSection {
    pub section_id: u16,
    pub rb: bool,
    pub sym_inc: bool,
    pub start_prbu: u16,
    /// 0 = all PRBs of the carrier (8.3.3.12).
    pub num_prbu: u16,
    /// `None` when static compression is configured over the M-plane.
    pub ud_comp_hdr: Option<CompHdr>,
    /// Concatenated PRB fields (`udCompParam` + samples per PRB).
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UPlaneMessage {
    pub direction: Direction,
    pub filter_index: u8,
    pub time: SymbolTime,
    pub sections: Vec<UPlaneSection>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum UPlaneError {
    Ecpri(crate::ecpri::ParseError),
    NotIqData,
    Truncated,
    BadVersion,
    Comp(CompError),
    BadField,
    TooLong,
}

impl From<CompError> for UPlaneError {
    fn from(e: CompError) -> Self {
        UPlaneError::Comp(e)
    }
}

/// Compress `samples` (whole PRBs, 12 per PRB) into a section with `hdr`.
/// Modulation compression is produced through [`mod_compress_prb`] + [`pack_codes`]
/// by the caller and wrapped with [`UPlaneSection::from_mod_codes`].
pub fn build_section(
    section_id: u16,
    start_prbu: u16,
    hdr: Option<CompHdr>,
    static_hdr: CompHdr,
    samples: &[(i32, i32)],
) -> Result<UPlaneSection, CompError> {
    if samples.is_empty() || samples.len() % RE_PER_PRB != 0 {
        return Err(CompError::Truncated);
    }
    let eff = hdr.unwrap_or(static_hdr);
    let mut data = Vec::new();
    for prb in samples.chunks(RE_PER_PRB) {
        compress_block(eff, prb, &mut data)?;
    }
    Ok(UPlaneSection {
        section_id,
        rb: false,
        sym_inc: false,
        start_prbu,
        num_prbu: (samples.len() / RE_PER_PRB) as u16,
        ud_comp_hdr: hdr,
        data,
    })
}

impl UPlaneSection {
    pub fn from_mod_codes(section_id: u16, start_prbu: u16, hdr: Option<CompHdr>, width: u8, codes: &[(i32, i32)]) -> Self {
        let mut data = Vec::new();
        for prb in codes.chunks(RE_PER_PRB) {
            data.extend_from_slice(&pack_codes(prb, width));
        }
        Self {
            section_id,
            rb: false,
            sym_inc: false,
            start_prbu,
            num_prbu: (codes.len() / RE_PER_PRB) as u16,
            ud_comp_hdr: hdr,
            data,
        }
    }

    /// Decompress all PRBs with the effective header (methods 0..=3).
    pub fn decompress(&self, static_hdr: CompHdr) -> Result<Vec<(i32, i32)>, CompError> {
        let hdr = self.ud_comp_hdr.unwrap_or(static_hdr);
        let mut out = Vec::new();
        let mut off = 0usize;
        while off < self.data.len() {
            let (s, used) = decompress_block(hdr, &self.data[off..], RE_PER_PRB)?;
            out.extend(s);
            off += used;
        }
        Ok(out)
    }

    /// Decode modulation-compressed PRBs back to scaled constellation points.
    pub fn mod_decompress(&self, static_hdr: CompHdr, sets: &[ModCompSet]) -> Result<Vec<(f64, f64)>, CompError> {
        let hdr = self.ud_comp_hdr.unwrap_or(static_hdr);
        if hdr.method != CompMethod::ModCompr {
            return Err(CompError::BadParam);
        }
        let per = 3 * usize::from(hdr.iq_width);
        if self.data.len() % per != 0 {
            return Err(CompError::Truncated);
        }
        let mut out = Vec::new();
        for prb in self.data.chunks(per) {
            let codes = unpack_codes(prb, RE_PER_PRB, hdr.iq_width)?;
            out.extend(mod_decompress_prb(&codes, hdr.iq_width, sets));
        }
        Ok(out)
    }
}

/// Encode an eCPRI type 0 PDU carrying `msg` for the given eAxC and sequence id.
pub fn encode_uplane(eaxc_id: u16, seq_id: u8, msg: &UPlaneMessage) -> Result<Vec<u8>, UPlaneError> {
    let mut app = Vec::new();
    app.push((u8::from(msg.direction == Direction::Downlink) << 7) | (1 << 4) | (msg.filter_index & 0x0f));
    app.push(msg.time.frame_id);
    app.push((msg.time.subframe_id << 4) | (msg.time.slot_id >> 2));
    app.push(((msg.time.slot_id & 0x03) << 6) | (msg.time.symbol_id & 0x3f));
    for s in &msg.sections {
        if s.section_id > 0x0fff || s.start_prbu > 0x03ff || s.num_prbu > 255 {
            return Err(UPlaneError::BadField);
        }
        app.push((s.section_id >> 4) as u8);
        app.push((((s.section_id & 0x0f) as u8) << 4) | (u8::from(s.rb) << 3) | (u8::from(s.sym_inc) << 2) | (s.start_prbu >> 8) as u8);
        app.push(s.start_prbu as u8);
        app.push(s.num_prbu as u8);
        if let Some(h) = s.ud_comp_hdr {
            app.push(h.to_byte_checked()?);
            app.push(0); // reserved
        }
        app.extend_from_slice(&s.data);
    }
    let mut payload = Vec::with_capacity(4 + app.len());
    payload.extend_from_slice(&eaxc_id.to_be_bytes());
    payload.extend_from_slice(&((u16::from(seq_id) << 8) | 0x80).to_be_bytes());
    payload.extend_from_slice(&app);
    if payload.len() > usize::from(u16::MAX) {
        return Err(UPlaneError::TooLong);
    }
    crate::ecpri::encode_pdu(&[crate::ecpri::Message { message_type: 0, payload: &payload }]).map_err(|_| UPlaneError::TooLong)
}

/// Decode an eCPRI type 0 PDU. `static_hdr` is `Some` when static compression is
/// configured (no `udCompHdr` on the wire); `carrier_prbs` resolves `numPrbu == 0`.
pub fn decode_uplane(pdu: &[u8], static_hdr: Option<CompHdr>, carrier_prbs: u16) -> Result<(u16, u8, UPlaneMessage), UPlaneError> {
    let msgs = crate::ecpri::parse_pdu(pdu).map_err(UPlaneError::Ecpri)?;
    let m = msgs.first().ok_or(UPlaneError::NotIqData)?;
    if m.message_type != 0 || m.payload.len() < 8 {
        return Err(UPlaneError::NotIqData);
    }
    let eaxc = u16::from_be_bytes([m.payload[0], m.payload[1]]);
    let seq = m.payload[2];
    let app = &m.payload[4..];
    if app[0] >> 4 & 0x07 != 1 {
        return Err(UPlaneError::BadVersion);
    }
    let direction = if app[0] >> 7 == 1 { Direction::Downlink } else { Direction::Uplink };
    let time = SymbolTime {
        frame_id: app[1],
        subframe_id: app[2] >> 4,
        slot_id: ((app[2] & 0x0f) << 2) | (app[3] >> 6),
        symbol_id: app[3] & 0x3f,
    };
    let mut off = 4usize;
    let mut sections = Vec::new();
    while off < app.len() {
        let h = app.get(off..off + 4).ok_or(UPlaneError::Truncated)?;
        let section_id = (u16::from(h[0]) << 4) | u16::from(h[1] >> 4);
        let rb = h[1] & 0x08 != 0;
        let sym_inc = h[1] & 0x04 != 0;
        let start = (u16::from(h[1] & 0x03) << 8) | u16::from(h[2]);
        let mut num = u16::from(h[3]);
        off += 4;
        let ud = if static_hdr.is_none() {
            let b = app.get(off..off + 2).ok_or(UPlaneError::Truncated)?;
            off += 2;
            Some(CompHdr::from_byte(b[0])?)
        } else {
            None
        };
        let eff = ud.or(static_hdr).expect("one of the two");
        let (start_prbu, n_prbs) = if num == 0 {
            num = carrier_prbs;
            (0, carrier_prbs)
        } else {
            (start, num)
        };
        let len = prb_bytes(eff)? * usize::from(n_prbs);
        let data = app.get(off..off + len).ok_or(UPlaneError::Truncated)?.to_vec();
        off += len;
        sections.push(UPlaneSection {
            section_id,
            rb,
            sym_inc,
            start_prbu,
            num_prbu: if h[3] == 0 { 0 } else { num },
            ud_comp_hdr: ud,
            data,
        });
    }
    Ok((eaxc, seq, UPlaneMessage { direction, filter_index: app[0] & 0x0f, time, sections }))
}

/// O-RAN WG4 Annex A.6 Selective-RE-Sending BFP (`CompMethod::BfpSre`, `RF-014`):
/// 2-byte `udCompParam` = `[sReSMask[11:4], (sReSMask[3:0] << 4) | exponent[3:0]]`,
/// followed by bit-packed `iq_width`-bit signed mantissas for active REs only.
pub fn compress_bfp_sre(iq: &[(i16, i16); RE_PER_PRB], re_mask: u16, iq_width: u8) -> Vec<u8> {
    let mask = re_mask & 0x0fff;
    let w = iq_width.clamp(1, 16);
    let mut max_abs = 0u16;
    for (idx, &(i, q)) in iq.iter().enumerate() {
        if ((mask >> idx) & 1) != 0 {
            max_abs = max_abs.max(i.unsigned_abs()).max(q.unsigned_abs());
        }
    }
    let raw_bits = if max_abs == 0 { 1 } else { 16 - max_abs.leading_zeros() as u8 + 1 };
    let exp = raw_bits.saturating_sub(w).min(15);
    let mut out = vec![(mask >> 4) as u8, (((mask & 0x0f) as u8) << 4) | (exp & 0x0f)];
    let mut acc: u64 = 0;
    let mut bits: u8 = 0;
    let push_val = |v: i16, out: &mut Vec<u8>, acc: &mut u64, bits: &mut u8| {
        let q = (i32::from(v) >> exp) as u64 & ((1u64 << w) - 1);
        *acc = (*acc << w) | q;
        *bits += w;
        while *bits >= 8 {
            *bits -= 8;
            out.push((*acc >> *bits) as u8);
        }
    };
    for (idx, &(i, q)) in iq.iter().enumerate() {
        if ((mask >> idx) & 1) != 0 {
            push_val(i, &mut out, &mut acc, &mut bits);
            push_val(q, &mut out, &mut acc, &mut bits);
        }
    }
    if bits > 0 {
        out.push((acc << (8 - bits)) as u8);
    }
    out
}

/// Inverse of [`compress_bfp_sre`]: returns `(prb_iq, re_mask)`.
pub fn decompress_bfp_sre(buf: &[u8], iq_width: u8) -> Option<([(i16, i16); RE_PER_PRB], u16)> {
    if buf.len() < 2 {
        return None;
    }
    let mask = (u16::from(buf[0]) << 4) | u16::from(buf[1] >> 4);
    let exp = buf[1] & 0x0f;
    let w = iq_width.clamp(1, 16);
    let mut bit_pos = 16usize;
    let read_val = |bit_pos: &mut usize| -> Option<i16> {
        let mut v: u32 = 0;
        for _ in 0..w {
            let byte = *buf.get(*bit_pos / 8)?;
            let b = (byte >> (7 - (*bit_pos % 8))) & 1;
            v = (v << 1) | u32::from(b);
            *bit_pos += 1;
        }
        let sign_bit = 1u32 << (w - 1);
        let signed = if (v & sign_bit) != 0 {
            (v | (!0u32 << w)) as i32
        } else {
            v as i32
        };
        Some((signed << exp).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16)
    };
    let mut iq = [(0i16, 0i16); RE_PER_PRB];
    for (idx, slot) in iq.iter_mut().enumerate() {
        if ((mask >> idx) & 1) != 0 {
            let i = read_val(&mut bit_pos)?;
            let q = read_val(&mut bit_pos)?;
            *slot = (i, q);
        }
    }
    Some((iq, mask))
}

#[cfg(test)]
mod bfp_sre_tests {
    use super::*;

    #[test]
    fn selective_re_sending_bfp_round_trip() {
        let mut prb = [(0i16, 0i16); RE_PER_PRB];
        prb[0] = (1024, -512);
        prb[5] = (2048, 256);
        prb[11] = (-1536, 768);
        let mask = (1 << 0) | (1 << 5) | (1 << 11);
        let enc = compress_bfp_sre(&prb, mask, 9);
        assert_eq!(enc.len(), 2 + (3 * 2 * 9 + 7) / 8);
        let (dec, dec_mask) = decompress_bfp_sre(&enc, 9).unwrap();
        assert_eq!(dec_mask, mask);
        for k in 0..RE_PER_PRB {
            assert!((i32::from(dec[k].0) - i32::from(prb[k].0)).abs() <= 16);
            assert!((i32::from(dec[k].1) - i32::from(prb[k].1)).abs() <= 16);
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
