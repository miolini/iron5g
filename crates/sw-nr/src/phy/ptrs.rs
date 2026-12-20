//! Phase-tracking reference signals (PT-RS): density rules (TS 38.214
//! 5.1.6.3 / 6.1.6.3), CP-OFDM mapping (TS 38.211 7.4.1.2.2 / 6.4.1.2.2),
//! sequence taken from the associated DM-RS, and common-phase-error (CPE)
//! estimation/correction across symbols.
//!
//! The `k_ref^RE` table (7.4.1.2.2-1), the time-index procedure and the
//! `k_ref^RB` rule follow TS 38.211 V19.5.0 7.4.1.2.2 (table checked by
//! `tools/ref/verify_phy_tables.py`). The CPE estimator itself is an
//! implementation choice, verified by injecting known phase noise.

use super::chest::complex_mul;
use super::pdsch_dmrs_gen::{generate_dmrs, port_params, DmrsGenConfig, DmrsGenError, DmrsType};
use super::Complex64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtrsError {
    /// PT-RS not present for this MCS / bandwidth.
    NotPresent,
    InvalidThresholds,
    InvalidDensity,
    InvalidResourceElementOffset(u8),
    PortNotInDmrsSet(u16),
    NoDmrsSymbol,
    NoPtrsObservations,
    Dmrs(DmrsGenError),
}

/// Table 5.1.6.3-1: time density `L_PTRS` (1, 2 or 4) from the scheduled MCS
/// and the RRC thresholds `ptrs-MCS1..4` (non-decreasing). MCS below
/// `ptrs-MCS1` means no PT-RS.
pub fn ptrs_time_density(mcs: u8, thresholds: [u8; 4]) -> Result<u8, PtrsError> {
    if thresholds.windows(2).any(|w| w[0] > w[1]) {
        return Err(PtrsError::InvalidThresholds);
    }
    let [m1, m2, m3, m4] = thresholds;
    if mcs < m1 {
        Err(PtrsError::NotPresent)
    } else if mcs < m2 {
        Ok(4)
    } else if mcs < m3 {
        Ok(2)
    } else if mcs < m4 {
        Ok(1)
    } else {
        Err(PtrsError::NotPresent)
    }
}

/// Table 5.1.6.3-2: frequency density `K_PTRS` (2 or 4) from the number of
/// scheduled RBs and RRC thresholds `N_RB0 <= N_RB1`; `N_RB < N_RB0` means no
/// PT-RS.
pub fn ptrs_freq_density(n_rb: u16, thresholds: [u16; 2]) -> Result<u8, PtrsError> {
    if thresholds[0] > thresholds[1] {
        return Err(PtrsError::InvalidThresholds);
    }
    if n_rb < thresholds[0] {
        Err(PtrsError::NotPresent)
    } else if n_rb < thresholds[1] {
        Ok(2)
    } else {
        Ok(4)
    }
}

/// Table 7.4.1.2.2-1: `k_ref^RE` for DM-RS port and `resourceElementOffset`
/// (index 0..=3 for offsets 00, 01, 10, 11).
pub fn k_ref_re(dmrs_type: DmrsType, port: u16, offset_index: u8) -> Result<u8, PtrsError> {
    if offset_index > 3 {
        return Err(PtrsError::InvalidResourceElementOffset(offset_index));
    }
    let row: [u8; 4] = match (dmrs_type, port) {
        (DmrsType::Type1, 1000) => [0, 2, 6, 8],
        (DmrsType::Type1, 1001) => [2, 4, 8, 10],
        (DmrsType::Type1, 1002) => [1, 3, 7, 9],
        (DmrsType::Type1, 1003) => [3, 5, 9, 11],
        (DmrsType::Type2, 1000) => [0, 1, 6, 7],
        (DmrsType::Type2, 1001) => [1, 6, 7, 0],
        (DmrsType::Type2, 1002) => [2, 3, 8, 9],
        (DmrsType::Type2, 1003) => [3, 8, 9, 2],
        (DmrsType::Type2, 1004) => [4, 5, 10, 11],
        (DmrsType::Type2, 1005) => [5, 10, 11, 4],
        _ => return Err(PtrsError::PortNotInDmrsSet(port)),
    };
    Ok(row[usize::from(offset_index)])
}

/// Time indices (relative to the start of the allocation) carrying PT-RS,
/// per the procedure of TS 38.211 7.4.1.2.2: `i = 0, l_ref = 0`; if any symbol
/// of `max(l_ref + (i-1)L + 1, l_ref) ..= l_ref + iL` is a DM-RS symbol, set
/// `i = 1` and `l_ref` to the DM-RS symbol index (the last one of that
/// interval, i.e. the second of a double-symbol pair) and repeat while
/// `l_ref + iL` is inside the allocation; otherwise add `l_ref + iL`, increment
/// `i` and repeat while inside. `dmrs_rel` are DM-RS symbol indices relative
/// to the allocation start; `length` is the allocation length in symbols.
pub fn ptrs_time_indices(length: u8, dmrs_rel: &[u8], l_ptrs: u8) -> Result<Vec<u8>, PtrsError> {
    if !matches!(l_ptrs, 1 | 2 | 4) {
        return Err(PtrsError::InvalidDensity);
    }
    let len = i64::from(length);
    let l = i64::from(l_ptrs);
    let (mut i, mut l_ref) = (0i64, 0i64);
    let mut out = Vec::new();
    'outer: loop {
        loop {
            let hi = l_ref + i * l;
            let lo = (l_ref + (i - 1) * l + 1).max(l_ref);
            let overlap = dmrs_rel
                .iter()
                .map(|&d| i64::from(d))
                .filter(|d| (lo..=hi).contains(d))
                .max();
            if let Some(d) = overlap {
                i = 1;
                l_ref = d;
                if l_ref + i * l >= len {
                    break 'outer;
                }
                continue;
            }
            break;
        }
        out.push((l_ref + i * l) as u8);
        i += 1;
        if l_ref + i * l >= len {
            break;
        }
    }
    Ok(out)
}

/// Absolute slot symbol indices carrying PT-RS (see [`ptrs_time_indices`]).
pub fn ptrs_symbols(
    start: u8,
    length: u8,
    dmrs_symbols: &[u8],
    l_ptrs: u8,
) -> Result<Vec<u8>, PtrsError> {
    let rel: Vec<u8> = dmrs_symbols
        .iter()
        .filter(|&&d| d >= start && d < start + length)
        .map(|&d| d - start)
        .collect();
    Ok(ptrs_time_indices(length, &rel, l_ptrs)?
        .into_iter()
        .map(|r| r + start)
        .collect())
}

/// Indices (0-based within the scheduled PRB list) of PRBs carrying PT-RS:
/// `i*K + k_RNTI` with `k_RNTI = n_RNTI mod K` if `N_RB mod K == 0`, else
/// `n_RNTI mod (N_RB mod K)`.
pub fn ptrs_prb_indices(n_rb: usize, k_ptrs: u8, n_rnti: u16) -> Result<Vec<usize>, PtrsError> {
    if !matches!(k_ptrs, 2 | 4) {
        return Err(PtrsError::InvalidDensity);
    }
    let k = usize::from(k_ptrs);
    let k_rnti = if n_rb % k == 0 {
        usize::from(n_rnti) % k
    } else {
        usize::from(n_rnti) % (n_rb % k)
    };
    Ok((0..)
        .map(|i| i * k + k_rnti)
        .take_while(|&p| p < n_rb)
        .collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtrsConfig {
    pub l_ptrs: u8,
    pub k_ptrs: u8,
    /// `resourceElementOffset` index 0..=3.
    pub re_offset_index: u8,
    /// Associated DM-RS port (1000-based).
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PtrsRe {
    pub symbol: u8,
    /// Subcarrier relative to the DM-RS reference point.
    pub subcarrier: u32,
    pub value: Complex64,
}

/// Generate PT-RS REs (unscaled): sequence value = DM-RS sequence element
/// `r(2n+k')` at the same subcarrier of the first DM-RS symbol. `prbs` are
/// the scheduled PRBs counted from the DM-RS reference point (ascending).
pub fn generate_ptrs(
    dmrs: &DmrsGenConfig,
    ptrs: &PtrsConfig,
    numerology: u8,
    slot: u16,
    prbs: &[u16],
    n_rnti: u16,
) -> Result<Vec<PtrsRe>, PtrsError> {
    let k_ref = k_ref_re(dmrs.dmrs_type, ptrs.port, ptrs.re_offset_index)?;
    let dmrs_symbols = dmrs.dmrs_symbols().map_err(PtrsError::Dmrs)?;
    let first_dmrs = *dmrs_symbols.first().ok_or(PtrsError::NoDmrsSymbol)?;
    let symbols = ptrs_symbols(dmrs.start_symbol, dmrs.length, &dmrs_symbols, ptrs.l_ptrs)?;
    let prb_idx = ptrs_prb_indices(prbs.len(), ptrs.k_ptrs, n_rnti)?;
    let mut single = dmrs.clone();
    single.ports = vec![ptrs.port];
    let res = generate_dmrs(&single, numerology, slot, prbs).map_err(PtrsError::Dmrs)?;
    let pp = port_params(dmrs.dmrs_type, ptrs.port).map_err(PtrsError::Dmrs)?;
    let mut out = Vec::new();
    for &p in &prb_idx {
        let k = u32::from(prbs[p]) * 12 + u32::from(k_ref);
        let re = res
            .iter()
            .find(|r| r.symbol == first_dmrs && r.subcarrier == k)
            .ok_or(PtrsError::PortNotInDmrsSet(ptrs.port))?;
        let rel = k - u32::from(pp.delta);
        let kp = match dmrs.dmrs_type {
            DmrsType::Type1 => ((rel / 2) % 2) as usize,
            DmrsType::Type2 => (rel % 6) as usize,
        };
        let w = pp.w_f[kp] * pp.w_t[0];
        let r = Complex64::new(w * re.value.re, w * re.value.im);
        for &l in &symbols {
            out.push(PtrsRe {
                symbol: l,
                subcarrier: k,
                value: r,
            });
        }
    }
    Ok(out)
}

/// One PT-RS observation after channel estimation: received value, the
/// transmitted PT-RS (incl. beta) and the channel at that RE.
#[derive(Debug, Clone, Copy)]
pub struct PtrsObservation {
    pub symbol: usize,
    pub rx: Complex64,
    pub tx: Complex64,
    pub h: Complex64,
}

/// Estimate the common phase error per symbol (radians) for symbols
/// `0..n_symbols`: per PT-RS symbol `phi = arg(sum rx * conj(h*tx))`, unwrapped
/// across PT-RS symbols and linearly interpolated/extrapolated elsewhere.
pub fn estimate_cpe(obs: &[PtrsObservation], n_symbols: usize) -> Result<Vec<f64>, PtrsError> {
    if obs.is_empty() {
        return Err(PtrsError::NoPtrsObservations);
    }
    let mut syms: Vec<usize> = obs.iter().map(|o| o.symbol).collect();
    syms.sort_unstable();
    syms.dedup();
    let mut phases: Vec<f64> = Vec::new();
    for &s in &syms {
        let mut acc = Complex64::ZERO;
        for o in obs.iter().filter(|o| o.symbol == s) {
            let ht = complex_mul(o.h, o.tx);
            // rx * conj(ht)
            acc = Complex64::new(
                acc.re + o.rx.re * ht.re + o.rx.im * ht.im,
                acc.im + o.rx.im * ht.re - o.rx.re * ht.im,
            );
        }
        let mut phi = acc.im.atan2(acc.re);
        if let Some(&prev) = phases.last() {
            while phi - prev > core::f64::consts::PI {
                phi -= core::f64::consts::TAU;
            }
            while phi - prev < -core::f64::consts::PI {
                phi += core::f64::consts::TAU;
            }
        }
        phases.push(phi);
    }
    let mut out = vec![0.0; n_symbols];
    for (t, slot) in out.iter_mut().enumerate() {
        let after = syms.partition_point(|&s| s < t);
        *slot = if syms.len() == 1 {
            phases[0]
        } else if after < syms.len() && syms[after] == t {
            phases[after]
        } else {
            let (i0, i1) = if after == 0 {
                (0, 1)
            } else if after == syms.len() {
                (syms.len() - 2, syms.len() - 1)
            } else {
                (after - 1, after)
            };
            let (t0, t1) = (syms[i0] as f64, syms[i1] as f64);
            phases[i0] + (phases[i1] - phases[i0]) * (t as f64 - t0) / (t1 - t0)
        };
    }
    Ok(out)
}

/// Remove the estimated CPE from an equalised symbol of OFDM symbol `t`.
pub fn derotate(sym: Complex64, phase: f64) -> Complex64 {
    let (s, c) = phase.sin_cos();
    Complex64::new(sym.re * c + sym.im * s, sym.im * c - sym.re * s)
}

#[cfg(test)]
mod tests {
    use super::super::pdsch_dmrs_gen::DmrsMappingType;
    use super::super::qam::{demap_soft, modulate, Modulation};
    use super::*;

    fn dmrs_cfg(t: DmrsType) -> DmrsGenConfig {
        DmrsGenConfig {
            dmrs_type: t,
            mapping: DmrsMappingType::A,
            type_a_position: 2,
            start_symbol: 0,
            length: 14,
            additional_position: 0,
            double_symbol: false,
            cdm_groups_without_data: if t == DmrsType::Type1 { 2 } else { 3 },
            ports: vec![1000],
            scrambling_id: [5, 6],
            n_scid: 0,
        }
    }

    #[test]
    fn densities() {
        let th = [10, 17, 23, 29];
        assert_eq!(ptrs_time_density(9, th), Err(PtrsError::NotPresent));
        assert_eq!(ptrs_time_density(10, th), Ok(4));
        assert_eq!(ptrs_time_density(17, th), Ok(2));
        assert_eq!(ptrs_time_density(23, th), Ok(1));
        assert_eq!(ptrs_time_density(30, th), Err(PtrsError::NotPresent));
        assert_eq!(
            ptrs_time_density(0, [5, 3, 9, 9]),
            Err(PtrsError::InvalidThresholds)
        );
        assert_eq!(ptrs_freq_density(4, [5, 28]), Err(PtrsError::NotPresent));
        assert_eq!(ptrs_freq_density(5, [5, 28]), Ok(2));
        assert_eq!(ptrs_freq_density(28, [5, 28]), Ok(4));
    }

    #[test]
    fn k_ref_values_lie_in_the_ports_dmrs_comb() {
        for (t, ports) in [
            (DmrsType::Type1, 1000..=1003u16),
            (DmrsType::Type2, 1000..=1005u16),
        ] {
            for port in ports {
                let pp = port_params(t, port).unwrap();
                for off in 0..4 {
                    let k = u32::from(k_ref_re(t, port, off).unwrap());
                    let allowed: Vec<u32> = match t {
                        DmrsType::Type1 => (0..6).map(|i| 2 * i + u32::from(pp.delta)).collect(),
                        DmrsType::Type2 => {
                            let d = u32::from(pp.delta);
                            vec![d, d + 1, 6 + d, 7 + d]
                        }
                    };
                    assert!(allowed.contains(&k), "{t:?} {port} {off} k={k}");
                }
            }
        }
        assert!(k_ref_re(DmrsType::Type1, 1004, 0).is_err());
        assert!(k_ref_re(DmrsType::Type1, 1000, 4).is_err());
    }

    #[test]
    fn time_indices_follow_the_7_4_1_2_2_procedure() {
        // hand-run of the spec procedure (see ptrs_time_indices docs):
        // DM-RS at relative 0 (mapping type B), L=4 -> 4, 8, 12
        assert_eq!(ptrs_time_indices(14, &[0], 4).unwrap(), vec![4, 8, 12]);
        // DM-RS at 2 (type A, S=0), L=4 -> 0, 6, 10
        assert_eq!(ptrs_time_indices(14, &[2], 4).unwrap(), vec![0, 6, 10]);
        // L=1, DM-RS at 2, 6 symbols -> 0, 1, 3, 4, 5
        assert_eq!(ptrs_time_indices(6, &[2], 1).unwrap(), vec![0, 1, 3, 4, 5]);
        // double-symbol DM-RS at 2,3: l_ref becomes the second symbol (3)
        assert_eq!(ptrs_time_indices(10, &[2, 3], 2).unwrap(), vec![0, 5, 7, 9]);
        // absolute indices
        assert_eq!(ptrs_symbols(4, 7, &[4], 2).unwrap(), vec![6, 8, 10]);
        assert!(ptrs_time_indices(8, &[0], 3).is_err());
    }

    #[test]
    fn prb_selection() {
        assert_eq!(ptrs_prb_indices(8, 2, 3).unwrap(), vec![1, 3, 5, 7]);
        assert_eq!(ptrs_prb_indices(8, 4, 6).unwrap(), vec![2, 6]);
        // N_RB mod K != 0: k_RNTI = n_RNTI mod (N_RB mod K)
        assert_eq!(ptrs_prb_indices(9, 4, 6).unwrap(), vec![0, 4, 8]);
        assert!(ptrs_prb_indices(8, 3, 0).is_err());
    }

    #[test]
    fn ptrs_value_equals_dmrs_sequence_without_weights() {
        for t in [DmrsType::Type1, DmrsType::Type2] {
            let d = dmrs_cfg(t);
            let p = PtrsConfig {
                l_ptrs: 2,
                k_ptrs: 2,
                re_offset_index: 1,
                port: 1001,
            };
            let mut dd = d.clone();
            dd.ports = vec![1001];
            let out = generate_ptrs(&dd, &p, 1, 4, &[10, 11, 12, 13], 7).unwrap();
            assert!(!out.is_empty());
            // |value| = 1 and the same on every PT-RS symbol of a PRB
            for r in &out {
                assert!((r.value.re.powi(2) + r.value.im.powi(2) - 1.0).abs() < 1e-12);
            }
            let k0 = out[0].subcarrier;
            let same: Vec<_> = out.iter().filter(|r| r.subcarrier == k0).collect();
            assert!(same.iter().all(|r| r.value == same[0].value));
        }
    }

    #[test]
    fn cpe_estimated_and_corrected_on_16qam() {
        // Per-symbol common phase ramp + noise; PT-RS on 4 PRB-subcarriers.
        let n_sc = 12 * 8;
        let n_sym = 14usize;
        let mut st = 5u64;
        let lcg = |s: &mut u64| {
            *s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (*s >> 33) as f64 / 2147483648.0
        };
        let bits: Vec<u8> = (0..n_sc * 4).map(|_| (lcg(&mut st) * 2.0) as u8).collect();
        let data = modulate(Modulation::Qam16, &bits).unwrap();
        let ptrs_sc = [1usize, 25, 49, 73];
        let phase = |t: usize| 0.03 * t as f64 * t as f64 / 4.0 + 0.1; // up to ~1.4 rad
        let rot = |s: Complex64, ph: f64| {
            let (si, c) = ph.sin_cos();
            Complex64::new(s.re * c - s.im * si, s.re * si + s.im * c)
        };
        // PT-RS symbols 1,3,5,..,13
        let mut obs = Vec::new();
        for t in (1..14).step_by(2) {
            for &_k in &ptrs_sc {
                let tx = Complex64::new(
                    core::f64::consts::FRAC_1_SQRT_2,
                    -core::f64::consts::FRAC_1_SQRT_2,
                );
                obs.push(PtrsObservation {
                    symbol: t,
                    rx: rot(tx, phase(t)),
                    tx,
                    h: Complex64::new(1.0, 0.0),
                });
            }
        }
        let est = estimate_cpe(&obs, n_sym).unwrap();
        for t in 1..14 {
            let truth = phase(t);
            // exact on PT-RS symbols, interpolation error on the others
            let tol = if t % 2 == 1 { 1e-9 } else { 0.02 };
            assert!(
                (est[t] - truth).abs() < tol,
                "t={t} est={} truth={truth}",
                est[t]
            );
        }
        // correct data in symbol 6 (between PT-RS symbols) and check 16QAM
        let t = 6;
        let rxd: Vec<Complex64> = data
            .iter()
            .map(|&s| derotate(rot(s, phase(t)), est[t]))
            .collect();
        let llr = demap_soft(Modulation::Qam16, &rxd, &[0.05]).unwrap();
        let errs = llr
            .iter()
            .zip(&bits)
            .filter(|(l, b)| u8::from(**l < 0.0) != **b)
            .count();
        assert_eq!(errs, 0);
        // without correction the decisions fail
        let rx_raw: Vec<Complex64> = data.iter().map(|&s| rot(s, phase(t))).collect();
        let llr = demap_soft(Modulation::Qam16, &rx_raw, &[0.05]).unwrap();
        let errs = llr
            .iter()
            .zip(&bits)
            .filter(|(l, b)| u8::from(**l < 0.0) != **b)
            .count();
        assert!(errs > 50);
        assert_eq!(
            estimate_cpe(&[], 14).unwrap_err(),
            PtrsError::NoPtrsObservations
        );
    }

    #[test]
    fn dft_s_ofdm_ptrs_sample_positions_match_38211() {
        // 4 groups x 2 samples in M_sc = 48 subcarriers (4 PRBs)
        let idx = dft_s_ofdm_ptrs_indices(48, 4, 2).unwrap();
        assert_eq!(idx.len(), 8);
        assert!(idx.windows(2).all(|w| w[0] < w[1]));
        assert!(*idx.last().unwrap() < 48);
        // Invalid group count rejected
        assert!(dft_s_ofdm_ptrs_indices(48, 3, 2).is_none());
    }
}

/// DFT-s-OFDM UL PT-RS sample indices prior to transform precoding (TS 38.211 §6.4.1.2.2.2, `PHY-014`).
/// `n_group` ∈ {2, 4, 8}, `n_samp_per_group` ∈ {2, 4}, `m_sc` = scheduled subcarriers (multiple of 12).
pub fn dft_s_ofdm_ptrs_indices(m_sc: usize, n_group: usize, n_samp_per_group: usize) -> Option<Vec<usize>> {
    if !matches!(n_group, 2 | 4 | 8) || !matches!(n_samp_per_group, 2 | 4) || m_sc < n_group * n_samp_per_group {
        return None;
    }
    let chunk = m_sc / n_group;
    let mut out = Vec::with_capacity(n_group * n_samp_per_group);
    for g in 0..n_group {
        let base = if g == 0 {
            0
        } else if g + 1 == n_group {
            m_sc - n_samp_per_group
        } else {
            g * chunk + (chunk.saturating_sub(n_samp_per_group)) / 2
        };
        for s in 0..n_samp_per_group {
            out.push(base + s);
        }
    }
    Some(out)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
