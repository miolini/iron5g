//! PRACH preamble sequences of TS 38.211 V19.5.0 clause 6.3.3.1 for every preamble format.
//!
//! Zadoff-Chu roots (Tables 6.3.3.1-3..-4B, in `prach_tables.rs`), the cyclic shifts `C_v` for
//! unrestricted sets and restricted sets type A/B (the `d_u`, `n_shift`, `d_start`, `n_group`
//! equations of the clause), the 64-preamble enumeration over consecutive logical roots, and the
//! formats of Tables 6.3.3.1-1/-2 (`N_u`, `N_CP` in units of `kappa*Ts` = 1/30.72 MHz).
//!
//! Evidence: `tools/ref/prach_ref.py` reimplements the clause from the rendered equations and
//! writes `tools/ref/phy_vectors/prach.txt` (compared in the tests); its `props` mode checks the
//! restricted-set shifts with a property that does not use the equations (a frequency offset of
//! `k` subcarriers is a cyclic delay of `-k*q` samples for a prime `L_RA`).

use super::prach_tables as t;
use super::Complex64;
use core::f64::consts::PI;

/// Preamble formats of Tables 6.3.3.1-1 and 6.3.3.1-2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PrachFormat {
    F0,
    F1,
    F2,
    F3,
    A1,
    A2,
    A3,
    B1,
    B2,
    B3,
    B4,
    C0,
    C2,
}

/// Restricted-set type (`restrictedSetConfig` / `msgA-RestrictedSetConfig`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RestrictedSet {
    Unrestricted,
    TypeA,
    TypeB,
}

/// Duration of one `kappa*Ts` in samples at the 30.72 MHz reference rate used throughout.
pub const KAPPA_TS_HZ: u32 = 30_720_000;

/// `N_u` and `N_CP^RA` (Table 6.3.3.1-1/-2) in units of `kappa*Ts`, `Delta f_RA` and `L_RA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatParams {
    pub l_ra: u16,
    pub delta_f_ra_hz: u32,
    /// `N_u` in `kappa*Ts` units (the whole preamble, all repetitions).
    pub n_u: u32,
    /// `N_CP^RA` in `kappa*Ts` units.
    pub n_cp: u32,
    /// Number of repetitions of the `L_RA`-point sequence inside `N_u`.
    pub repetitions: u8,
}

impl PrachFormat {
    pub fn is_long(self) -> bool {
        matches!(self, PrachFormat::F0 | PrachFormat::F1 | PrachFormat::F2 | PrachFormat::F3)
    }

    /// Parameters of the format. For short formats `mu` is the numerology of `Delta f_RA = 15*2^mu`
    /// (`mu` in 0..=3 here, 5/6 for FR2-2 need `l_ra` 571/1151 which this does not select) and `l_ra`
    /// is 139; long formats ignore `mu`.
    pub fn params(self, mu: u8) -> FormatParams {
        use PrachFormat::*;
        let (l_ra, df, nu_units, cp_units, reps): (u16, u32, u32, u32, u8) = match self {
            F0 => (839, 1250, 24576, 3168, 1),
            F1 => (839, 1250, 2 * 24576, 21024, 2),
            F2 => (839, 1250, 4 * 24576, 4688, 4),
            F3 => (839, 5000, 4 * 6144, 3168, 4),
            // short: N_u = a * 2048 * 2^-mu, N_CP = b * 2^-mu (kappa*Ts)
            A1 => (139, 0, 2 * 2048, 288, 2),
            A2 => (139, 0, 4 * 2048, 576, 4),
            A3 => (139, 0, 6 * 2048, 864, 6),
            B1 => (139, 0, 2 * 2048, 216, 2),
            B2 => (139, 0, 4 * 2048, 360, 4),
            B3 => (139, 0, 6 * 2048, 504, 6),
            B4 => (139, 0, 12 * 2048, 936, 12),
            C0 => (139, 0, 2048, 1240, 1),
            C2 => (139, 0, 4 * 2048, 2048, 4),
        };
        if self.is_long() {
            FormatParams { l_ra, delta_f_ra_hz: df, n_u: nu_units, n_cp: cp_units, repetitions: reps }
        } else {
            FormatParams {
                l_ra,
                delta_f_ra_hz: 15_000 << mu,
                n_u: nu_units >> mu,
                n_cp: cp_units >> mu,
                repetitions: reps,
            }
        }
    }

    /// Restricted sets are supported for the long formats only (Tables 6.3.3.1-1/-2).
    pub fn supports_restricted(self) -> bool {
        self.is_long()
    }

    /// `DELTA_PREAMBLE` in dB (TS 38.321 Tables 7.3-1, 7.3-2) for numerology `mu`.
    pub fn delta_preamble_db(self, mu: u8) -> i16 {
        use PrachFormat::*;
        let m = i16::from(mu);
        match self {
            F0 | F3 => 0,
            F1 => -3,
            F2 => -6,
            A1 | B1 => 8 + 3 * m,
            A2 | B2 => 5 + 3 * m,
            A3 | B3 => 3 + 3 * m,
            B4 => 3 * m,
            C0 => 11 + 3 * m,
            C2 => 5 + 3 * m,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrachSeqError {
    UnsupportedLength(u16),
    LogicalRootOutOfRange(u16),
    ZeroCorrelationZoneConfigOutOfRange(u8),
    /// The table cell is `-` for this restricted-set type.
    NcsNotDefined { zczc: u8 },
    RestrictedSetNotSupported,
    /// Fewer than 64 preambles exist for the configuration.
    NotEnoughPreambles,
    InvalidPreambleIndex(u8),
    InvalidNcs(u16),
}

/// Number of logical root sequences, `L_RA - 1` (the order is cyclic, index 0 follows `L_RA - 2`).
pub fn logical_root_count(l_ra: u16) -> Result<u16, PrachSeqError> {
    match l_ra {
        839 | 139 | 571 | 1151 => Ok(l_ra - 1),
        other => Err(PrachSeqError::UnsupportedLength(other)),
    }
}

/// Sequence number `u` of logical root `i` (Tables 6.3.3.1-3, -4, -4A, -4B).
pub fn root_u(l_ra: u16, logical: u16) -> Result<u16, PrachSeqError> {
    if logical >= logical_root_count(l_ra)? {
        return Err(PrachSeqError::LogicalRootOutOfRange(logical));
    }
    let i = usize::from(logical);
    Ok(match l_ra {
        839 => t::U839[i],
        139 => u16::from(t::U139[i]),
        571 => t::U571[i],
        _ => t::U1151[i],
    })
}

/// `d_u` of the clause: with `q` the smallest non-negative integer such that `(q*u) mod L = 1`,
/// `d_u = q` for `q < L/2`, `L - q` otherwise.
pub fn d_u(u: u16, l_ra: u16) -> u16 {
    let l = u32::from(l_ra);
    let u = u32::from(u);
    let mut q = 1u32;
    while (q * u) % l != 1 {
        q += 1;
    }
    (if 2 * q < l { q } else { l - q }) as u16
}

/// `N_CS` from Tables 6.3.3.1-5..-7. `delta_f_ra_hz` selects the table for `L_RA = 839`.
pub fn ncs(l_ra: u16, delta_f_ra_hz: u32, zczc: u8, restricted: RestrictedSet) -> Result<u16, PrachSeqError> {
    if zczc > 15 {
        return Err(PrachSeqError::ZeroCorrelationZoneConfigOutOfRange(zczc));
    }
    let row = usize::from(zczc);
    let v = match l_ra {
        839 => {
            let tab = if delta_f_ra_hz == 1250 { &t::NCS_839_1250 } else { &t::NCS_839_5000 };
            let col = match restricted {
                RestrictedSet::Unrestricted => 0,
                RestrictedSet::TypeA => 1,
                RestrictedSet::TypeB => 2,
            };
            tab[row][col]
        }
        139 => t::NCS_SHORT[row][0],
        571 => t::NCS_SHORT[row][1],
        1151 => t::NCS_SHORT[row][2],
        other => return Err(PrachSeqError::UnsupportedLength(other)),
    };
    if v == t::NCS_NONE {
        return Err(PrachSeqError::NcsNotDefined { zczc });
    }
    Ok(v)
}

/// The cyclic shifts `C_v` of one root with the given `d_u`: all of `v = 0..` for the set type.
pub fn cyclic_shifts(l_ra: u16, n_cs: u16, restricted: RestrictedSet, du: u16) -> Vec<u16> {
    let l = i64::from(l_ra);
    let n = i64::from(n_cs);
    let du = i64::from(du);
    if restricted == RestrictedSet::Unrestricted {
        if n == 0 {
            return vec![0];
        }
        return (0..l / n).map(|v| (v * n) as u16).collect();
    }
    if n == 0 {
        return Vec::new();
    }
    // (n_shift, d_start, n_group, nbar, d2, n2, d3, n3)
    let (mut d2, mut n2, mut d3, mut n3) = (0i64, 0i64, 0i64, 0i64);
    let (ns, ds, ng, nb);
    match restricted {
        RestrictedSet::TypeA => {
            if n <= du && 3 * du < l {
                ns = du / n;
                ds = 2 * du + ns * n;
                ng = l / ds;
                nb = floor_div(l - 2 * du - ng * ds, n).max(0);
            } else if 3 * du >= l && 2 * du <= l - n {
                ns = (l - 2 * du) / n;
                ds = l - 2 * du + ns * n;
                ng = du / ds;
                nb = floor_div(du - ng * ds, n).max(0).min(ns);
            } else {
                return Vec::new();
            }
            return expand(ns, ds, ng, nb, n, 0, 0, 0, 0, restricted);
        }
        RestrictedSet::TypeB => {
            if n <= du && 5 * du < l {
                ns = du / n;
                ds = 4 * du + ns * n;
                ng = l / ds;
                nb = floor_div(l - 4 * du - ng * ds, n).max(0);
            } else if 5 * du >= l && 4 * du <= l - n {
                ns = (l - 4 * du) / n;
                ds = l - 4 * du + ns * n;
                ng = du / ds;
                nb = floor_div(du - ng * ds, n).max(0).min(ns);
            } else if 4 * du >= l + n && 7 * du < 2 * l {
                ns = (4 * du - l) / n;
                ds = 4 * du - l + ns * n;
                ng = du / ds;
                nb = floor_div(l - 3 * du - ng * ds, n).max(0);
                d2 = l - 3 * du + ng * ds + nb * n;
                n2 = floor_div((du - ng * ds).min(4 * du - l - nb * n), n);
                d3 = l - 2 * du + ng * ds + n2 * n;
                n3 = floor_div((1 - 1.min(nb)) * (du - ng * ds) + 1.min(nb) * (4 * du - l - nb * n), n) - n2;
            } else if 7 * du >= 2 * l && 3 * du <= l - n {
                ns = (l - 3 * du) / n;
                ds = l - 3 * du + ns * n;
                ng = du / ds;
                nb = floor_div(4 * du - l - ng * ds, n).max(0);
                d2 = du + ng * ds + nb * n;
                n2 = floor_div((du - ng * ds).min(l - 3 * du - nb * n), n);
            } else if 3 * du >= l + n && 5 * du < 2 * l {
                ns = (3 * du - l) / n;
                ds = 3 * du - l + ns * n;
                ng = du / ds;
                nb = floor_div(l - 2 * du - ng * ds, n).max(0);
            } else if 5 * du >= 2 * l && 2 * du <= l - n {
                ns = (l - 2 * du) / n;
                ds = 2 * (l - 2 * du) + ns * n;
                ng = (l - du) / ds;
                nb = floor_div(3 * du - l - ng * ds, n).max(0);
            } else {
                return Vec::new();
            }
            return expand(ns, ds, ng, nb, n, d2, n2, d3, n3, restricted);
        }
        RestrictedSet::Unrestricted => unreachable!(),
    }
}

fn floor_div(a: i64, b: i64) -> i64 {
    a.div_euclid(b)
}

#[allow(clippy::too_many_arguments)]
fn expand(ns: i64, ds: i64, ng: i64, nb: i64, n: i64, d2: i64, n2: i64, d3: i64, n3: i64, rs: RestrictedSet) -> Vec<u16> {
    if ns == 0 {
        return Vec::new();
    }
    let w = ns * ng + nb;
    let mut out: Vec<u16> = (0..w).map(|v| (ds * (v / ns) + (v % ns) * n) as u16).collect();
    if rs == RestrictedSet::TypeB {
        out.extend((w..w + n2).map(|v| (d2 + (v - w) * n) as u16));
        out.extend((w + n2..w + n2 + n3).map(|v| (d3 + (v - w - n2) * n) as u16));
    }
    out
}

/// One of the 64 preambles of a PRACH occasion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PreambleId {
    pub preamble_index: u8,
    pub logical_root: u16,
    pub u: u16,
    pub cyclic_shift: u16,
}

/// Enumerate the 64 preambles: first by increasing cyclic shift of a logical root, then by increasing
/// logical root starting at `start_root` (cyclic over `L_RA - 1` roots). A root without shifts in a
/// restricted set is skipped.
pub fn preamble_set(l_ra: u16, start_root: u16, n_cs: u16, restricted: RestrictedSet) -> Result<Vec<PreambleId>, PrachSeqError> {
    let roots = logical_root_count(l_ra)?;
    if start_root >= roots {
        return Err(PrachSeqError::LogicalRootOutOfRange(start_root));
    }
    if n_cs != 0 && u32::from(n_cs) >= u32::from(l_ra) {
        return Err(PrachSeqError::InvalidNcs(n_cs));
    }
    let mut out: Vec<PreambleId> = Vec::with_capacity(64);
    let mut i = start_root;
    for _ in 0..roots {
        let u = root_u(l_ra, i)?;
        for c in cyclic_shifts(l_ra, n_cs, restricted, d_u(u, l_ra)) {
            out.push(PreambleId { preamble_index: out.len() as u8, logical_root: i, u, cyclic_shift: c });
            if out.len() == 64 {
                return Ok(out);
            }
        }
        i = (i + 1) % roots;
    }
    Err(PrachSeqError::NotEnoughPreambles)
}

/// `x_{u,v}(n) = x_u((n + C_v) mod L_RA)`, `x_u(i) = exp(-j*pi*u*i*(i+1)/L_RA)`.
pub fn zc_sequence(l_ra: u16, u: u16, cyclic_shift: u16) -> Vec<Complex64> {
    let l = u64::from(l_ra);
    (0..l)
        .map(|n| {
            let i = (n + u64::from(cyclic_shift)) % l;
            // exp(-j*pi*u*i*(i+1)/L): reduce the exponent modulo 2L exactly first
            let e = (u64::from(u) * i * (i + 1)) % (2 * l);
            let ph = -PI * e as f64 / l as f64;
            Complex64::new(ph.cos(), ph.sin())
        })
        .collect()
}

// ---------------------------------------------------------------- arbitrary-length DFT

pub(super) fn cmul(a: Complex64, b: Complex64) -> Complex64 {
    Complex64::new(a.re * b.re - a.im * b.im, a.re * b.im + a.im * b.re)
}

pub(super) fn cadd(a: Complex64, b: Complex64) -> Complex64 {
    Complex64::new(a.re + b.re, a.im + b.im)
}

pub(super) fn conj(a: Complex64) -> Complex64 {
    Complex64::new(a.re, -a.im)
}

pub(super) fn norm_sqr(a: Complex64) -> f64 {
    a.re * a.re + a.im * a.im
}

#[cfg(feature = "std")]
use std::cell::RefCell;
#[cfg(feature = "std")]
use std::collections::HashMap;
use alloc::rc::Rc;

/// Per-size tables: radix-2 twiddles `exp(sign*j*2*pi*k/n)` and, for non powers of two, the Bluestein
/// chirp and the FFT of its conjugate filter. Cached per thread (the PRACH detector calls the same
/// few sizes for every occasion).
struct Plan {
    tw: Vec<Complex64>,
    chirp: Vec<Complex64>,
    filter_fft: Vec<Complex64>,
    m: usize,
}

#[cfg(feature = "std")]
thread_local! {
    static PLANS: RefCell<HashMap<(usize, bool), Rc<Plan>>> = RefCell::new(HashMap::new());
}

fn twiddles(n: usize, inverse: bool) -> Vec<Complex64> {
    let sign = if inverse { 1.0 } else { -1.0 };
    (0..n / 2)
        .map(|k| {
            let a = sign * 2.0 * PI * k as f64 / n as f64;
            Complex64::new(a.cos(), a.sin())
        })
        .collect()
}

fn fft_with(x: &mut [Complex64], tw: &[Complex64], inverse: bool) {
    let n = x.len();
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            x.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= n {
        let half = len / 2;
        let stride = n / len;
        for chunk in x.chunks_exact_mut(len) {
            let (lo, hi) = chunk.split_at_mut(half);
            for (k, (a, b)) in lo.iter_mut().zip(hi.iter_mut()).enumerate() {
                let tb = cmul(*b, tw[k * stride]);
                let ta = *a;
                *a = Complex64::new(ta.re + tb.re, ta.im + tb.im);
                *b = Complex64::new(ta.re - tb.re, ta.im - tb.im);
            }
        }
        len <<= 1;
    }
    if inverse {
        let s = 1.0 / n as f64;
        for v in x.iter_mut() {
            *v = Complex64::new(v.re * s, v.im * s);
        }
    }
}

fn plan(n: usize, inverse: bool) -> Rc<Plan> {
    #[cfg(feature = "std")]
    if let Some(plan) = PLANS.with(|c| c.borrow().get(&(n, inverse)).cloned()) {
        return plan;
    }
    let p = if n.is_power_of_two() {
        Plan { tw: twiddles(n, inverse), chirp: Vec::new(), filter_fft: Vec::new(), m: n }
    } else {
        let sign = if inverse { 1.0 } else { -1.0 };
        let m = (2 * n - 1).next_power_of_two();
        let chirp: Vec<Complex64> = (0..n)
            .map(|k| {
                // exp(sign*j*pi*k^2/N), k^2 reduced mod 2N to keep the argument small
                let e = ((k as u64) * (k as u64)) % (2 * n as u64);
                let a = sign * PI * e as f64 / n as f64;
                Complex64::new(a.cos(), a.sin())
            })
            .collect();
        let mut b = vec![Complex64::ZERO; m];
        b[0] = conj(chirp[0]);
        for k in 1..n {
            b[k] = conj(chirp[k]);
            b[m - k] = conj(chirp[k]);
        }
        let tw = twiddles(m, false);
        fft_with(&mut b, &tw, false);
        Plan { tw, chirp, filter_fft: b, m }
    };
    let rc = Rc::new(p);
    #[cfg(feature = "std")]
    PLANS.with(|c| c.borrow_mut().insert((n, inverse), rc.clone()));
    rc
}

/// DFT of any length (`X[k] = sum x[m] exp(-j 2 pi m k / N)`; the inverse divides by `N`):
/// radix-2 for powers of two, Bluestein's chirp-z otherwise.
pub fn dft(input: &[Complex64], inverse: bool) -> Vec<Complex64> {
    let n = input.len();
    if n <= 1 {
        return input.to_vec();
    }
    let p = plan(n, inverse);
    if n.is_power_of_two() {
        let mut v = input.to_vec();
        fft_with(&mut v, &p.tw, inverse);
        return v;
    }
    let m = p.m;
    let mut a = vec![Complex64::ZERO; m];
    for k in 0..n {
        a[k] = cmul(input[k], p.chirp[k]);
    }
    fft_with(&mut a, &p.tw, false);
    for k in 0..m {
        a[k] = cmul(a[k], p.filter_fft[k]);
    }
    // inverse transform of size m with the forward-table conjugate: use the inverse plan of size m
    let pi = plan(m, true);
    fft_with(&mut a, &pi.tw, true);
    let s = if inverse { 1.0 / n as f64 } else { 1.0 };
    (0..n)
        .map(|k| {
            let v = cmul(a[k], p.chirp[k]);
            Complex64::new(v.re * s, v.im * s)
        })
        .collect()
}

/// `y_{u,v}(n) = sum_m x_{u,v}(m) exp(-j 2 pi m n / L_RA)`.
pub fn zc_frequency(l_ra: u16, u: u16, cyclic_shift: u16) -> Vec<Complex64> {
    dft(&zc_sequence(l_ra, u, cyclic_shift), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn vectors() -> Vec<Vec<String>> {
        include_str!("../../../../tools/ref/phy_vectors/prach.txt")
            .lines()
            .map(|l| l.split_whitespace().map(String::from).collect())
            .collect()
    }

    fn rs(tag: &str) -> RestrictedSet {
        match tag {
            "A" => RestrictedSet::TypeA,
            "B" => RestrictedSet::TypeB,
            _ => RestrictedSet::Unrestricted,
        }
    }

    /// Preamble enumeration and sequence digests against `tools/ref/prach_ref.py` (spec equations).
    #[test]
    fn sequences_match_python_reference() {
        let mut sets: HashMap<String, Vec<PreambleId>> = HashMap::new();
        let mut nseq = 0;
        for f in vectors() {
            let (l, start, n, tag): (u16, u16, u16, &str) = (f[1].parse().unwrap(), f[2].parse().unwrap(), f[3].parse().unwrap(), &f[4]);
            let key = format!("{l} {start} {n} {tag}");
            if f[0] == "set" {
                let got = preamble_set(l, start, n, rs(tag)).unwrap();
                let want: Vec<(u16, u16, u16)> = f[5..]
                    .iter()
                    .map(|s| {
                        let v: Vec<u16> = s.split(':').map(|x| x.parse().unwrap()).collect();
                        (v[0], v[1], v[2])
                    })
                    .collect();
                let got_t: Vec<_> = got.iter().map(|p| (p.logical_root, p.u, p.cyclic_shift)).collect();
                assert_eq!(got_t, want, "preamble set {key}");
                sets.insert(key, got);
            } else {
                let idx: usize = f[5].parse().unwrap();
                let p = sets[&key][idx];
                let x = zc_sequence(l, p.u, p.cyclic_shift);
                let (mut dr, mut di) = (0.0, 0.0);
                for (i, v) in x.iter().enumerate() {
                    dr += v.re * (i + 1) as f64;
                    di += v.im * (i + 1) as f64;
                }
                let want: Vec<f64> = f[6..].iter().map(|s| s.parse().unwrap()).collect();
                let y = zc_frequency(l, p.u, p.cyclic_shift);
                let got = [dr, di, y[0].re, y[0].im, y[1].re, y[1].im];
                for (g, w) in got.iter().zip(&want) {
                    assert!((g - w).abs() < 1e-5 * (1.0 + w.abs()), "{key} preamble {idx}: {got:?} vs {want:?}");
                }
                nseq += 1;
            }
        }
        assert!(nseq >= 60 && sets.len() >= 15);
    }

    #[test]
    fn root_tables_are_permutations_and_alternate_for_short_lengths() {
        for l in [839u16, 139, 571, 1151] {
            let n = logical_root_count(l).unwrap();
            let mut seen = vec![false; usize::from(l)];
            for i in 0..n {
                let u = root_u(l, i).unwrap();
                assert!(u >= 1 && u < l && !seen[usize::from(u)], "L={l} i={i} u={u}");
                seen[usize::from(u)] = true;
            }
        }
        // 139: u = 1, 138, 2, 137, ...
        assert_eq!((root_u(139, 0), root_u(139, 1), root_u(139, 2), root_u(139, 137)), (Ok(1), Ok(138), Ok(2), Ok(70)));
        assert_eq!(root_u(839, 0), Ok(129));
        assert_eq!(root_u(839, 837), Ok(610));
        assert_eq!(root_u(139, 138), Err(PrachSeqError::LogicalRootOutOfRange(138)));
    }

    #[test]
    fn unrestricted_counts_and_rollover() {
        // N_CS = 13: floor(839/13) = 64 shifts per root: one root gives all 64 preambles.
        let p = preamble_set(839, 22, 13, RestrictedSet::Unrestricted).unwrap();
        assert_eq!(p.len(), 64);
        assert!(p.iter().all(|x| x.logical_root == 22));
        assert_eq!(p[1].cyclic_shift, 13);
        // N_CS = 0: 64 consecutive roots, wrapping from the last logical root (837) to 0.
        let p = preamble_set(839, 835, 0, RestrictedSet::Unrestricted).unwrap();
        assert_eq!(p[0].logical_root, 835);
        assert_eq!(p[3].logical_root, 0);
        assert_eq!(p[63].logical_root, 60);
        // L=139, N_CS=46: 3 shifts per root, 22 roots.
        let p = preamble_set(139, 0, 46, RestrictedSet::Unrestricted).unwrap();
        assert_eq!(p[2].cyclic_shift, 92);
        assert_eq!(p[3].logical_root, 1);
    }

    #[test]
    fn du_definition() {
        // u = 1 gives q = 1, d_u = 1; u = L-1 gives q = L-1, d_u = 1.
        assert_eq!(d_u(1, 839), 1);
        assert_eq!(d_u(838, 839), 1);
        assert_eq!(d_u(2, 839), 419); // q = 420 (2*420 = 840 = 1 mod 839) >= L/2, so d_u = L - q
    }

    #[test]
    fn ncs_tables_spot_values_and_holes() {
        use RestrictedSet::*;
        assert_eq!(ncs(839, 1250, 0, Unrestricted), Ok(0));
        assert_eq!(ncs(839, 1250, 15, Unrestricted), Ok(419));
        assert_eq!(ncs(839, 1250, 12, TypeB), Ok(137));
        assert_eq!(ncs(839, 1250, 13, TypeB), Err(PrachSeqError::NcsNotDefined { zczc: 13 }));
        assert_eq!(ncs(839, 1250, 15, TypeA), Err(PrachSeqError::NcsNotDefined { zczc: 15 }));
        assert_eq!(ncs(839, 5000, 15, TypeA), Ok(237));
        assert_eq!(ncs(139, 30_000, 15, Unrestricted), Ok(69));
        assert_eq!(ncs(571, 30_000, 14, Unrestricted), Ok(190));
        assert_eq!(ncs(1151, 15_000, 15, Unrestricted), Ok(575));
        assert_eq!(ncs(139, 15_000, 16, Unrestricted), Err(PrachSeqError::ZeroCorrelationZoneConfigOutOfRange(16)));
    }

    /// Frequency offset of k subcarriers equals a cyclic delay of -k*q (prime L): restricted shifts must
    /// keep the Doppler images (+-1 type A, +-2 type B) out of every other preamble's window. This does
    /// not use the clause's equations, so it independently validates `cyclic_shifts`.
    #[test]
    fn restricted_set_images_do_not_collide() {
        for (rs, ks) in [(RestrictedSet::TypeA, 1i64), (RestrictedSet::TypeB, 2)] {
            for df in [1250u32, 5000] {
                for z in 0..16u8 {
                    let Ok(n) = ncs(839, df, z, rs) else { continue };
                    for i in (0..838u16).step_by(11) {
                        let u = root_u(839, i).unwrap();
                        let cs = cyclic_shifts(839, n, rs, d_u(u, 839));
                        let q = {
                            let mut q = 1i64;
                            while (q * i64::from(u)) % 839 != 1 {
                                q += 1;
                            }
                            q
                        };
                        let mut pos: Vec<(i64, u16)> = Vec::new();
                        for &c in &cs {
                            for k in -ks..=ks {
                                pos.push(((i64::from(c) - k * q).rem_euclid(839), c));
                            }
                        }
                        for (a, &(pa, ca)) in pos.iter().enumerate() {
                            for &(pb, cb) in &pos[a + 1..] {
                                if ca != cb {
                                    let d = (pa - pb).rem_euclid(839).min((pb - pa).rem_euclid(839));
                                    assert!(d >= i64::from(n), "{rs:?} N={n} u={u} C={ca}/{cb}");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn bluestein_dft_matches_direct_sum() {
        let x: Vec<Complex64> = (0..139).map(|i| Complex64::new((i as f64 * 0.7).sin(), (i as f64 * 1.3).cos())).collect();
        let y = dft(&x, false);
        for k in [0usize, 1, 50, 138] {
            let mut s = Complex64::ZERO;
            for (m, v) in x.iter().enumerate() {
                let a = -2.0 * PI * (m * k) as f64 / 139.0;
                s = cadd(s, cmul(*v, Complex64::new(a.cos(), a.sin())));
            }
            assert!((s.re - y[k].re).abs() < 1e-9 && (s.im - y[k].im).abs() < 1e-9);
        }
        let back = dft(&y, true);
        assert!(back.iter().zip(&x).all(|(a, b)| (a.re - b.re).abs() < 1e-9 && (a.im - b.im).abs() < 1e-9));
    }

    /// DELTA_PREAMBLE of TS 38.321 Tables 7.3-1/7.3-2 against the text extract of `check_ra_tables.py`.
    #[test]
    fn delta_preamble_matches_the_specification_text_extract() {
        let txt = include_str!("../../../../tools/ref/phy_vectors/ra_tables.txt");
        let fmt = |s: &str| match s {
            "0" => PrachFormat::F0,
            "1" => PrachFormat::F1,
            "2" => PrachFormat::F2,
            "3" => PrachFormat::F3,
            "A1" => PrachFormat::A1,
            "A2" => PrachFormat::A2,
            "A3" => PrachFormat::A3,
            "B1" => PrachFormat::B1,
            "B2" => PrachFormat::B2,
            "B3" => PrachFormat::B3,
            "B4" => PrachFormat::B4,
            "C0" => PrachFormat::C0,
            "C2" => PrachFormat::C2,
            other => panic!("{other}"),
        };
        let mut n = 0;
        for l in txt.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            match f[0] {
                "delta_long" => {
                    assert_eq!(fmt(f[1]).delta_preamble_db(0), f[2].parse::<i16>().unwrap());
                    n += 1;
                }
                "delta_short" => {
                    let (a, b): (i16, i16) = (f[2].parse().unwrap(), f[3].parse().unwrap());
                    for mu in 0..4u8 {
                        assert_eq!(fmt(f[1]).delta_preamble_db(mu), a + b * i16::from(mu), "{} mu {mu}", f[1]);
                    }
                    n += 1;
                }
                _ => {}
            }
        }
        assert_eq!(n, 13);
    }

    #[test]
    fn format_parameters_follow_tables() {
        let f0 = PrachFormat::F0.params(0);
        assert_eq!((f0.l_ra, f0.delta_f_ra_hz, f0.n_u, f0.n_cp), (839, 1250, 24576, 3168));
        let f2 = PrachFormat::F2.params(0);
        assert_eq!((f2.n_u, f2.n_cp, f2.repetitions), (98304, 4688, 4));
        let f3 = PrachFormat::F3.params(0);
        assert_eq!((f3.delta_f_ra_hz, f3.n_u, f3.n_cp), (5000, 24576, 3168));
        let a1 = PrachFormat::A1.params(1);
        assert_eq!((a1.delta_f_ra_hz, a1.n_u, a1.n_cp), (30_000, 2048, 144));
        let c2 = PrachFormat::C2.params(0);
        assert_eq!((c2.n_u, c2.n_cp), (8192, 2048));
        // N_u * Delta f_RA = fs: 24576 samples * 1.25 kHz = 30.72 MHz
        assert_eq!(f0.n_u * f0.delta_f_ra_hz, KAPPA_TS_HZ);
        assert_eq!(PrachFormat::B4.delta_preamble_db(1), 3);
        assert_eq!(PrachFormat::C0.delta_preamble_db(2), 17);
        assert_eq!(PrachFormat::F2.delta_preamble_db(0), -6);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
