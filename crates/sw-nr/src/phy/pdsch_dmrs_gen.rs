//! General DM-RS generator for PDSCH (TS 38.211 7.4.1.1) and PUSCH with
//! transform precoding disabled (6.4.1.1): configuration types 1 and 2,
//! mapping types A and B, `dmrs-AdditionalPosition` 0-3, single and double
//! symbol DM-RS, antenna ports 1000..1007 (type 1) / 1000..1011 (type 2)
//! (PUSCH ports 0..3 / 0..5 are the same table; callers pass `port - 1000`
//! offset free via [`DmrsPortTable`]).
//!
//! Sequence: `r(n) = (1-2c(2n))/sqrt2 + j(1-2c(2n+1))/sqrt2` with
//! `c_init = (2^17 (14*n_s + l + 1)(2 N_ID + 1) + 2 N_ID + n_SCID) mod 2^31`
//! (TS 38.211 7.4.1.1.1; `N_symb^slot` is 14 for normal CP). The RE value is
//! `w_f(k') w_t(l') r(2n+k')` at `k = 4n + 2k' + Delta` (type 1) or
//! `k = 6n + k' + Delta` (type 2); `k` and `n` are counted from the DM-RS
//! reference point (CRB 0, or the lowest RB of CORESET#0 for SI-RNTI Type0),
//! hence the sequence element used by a PRB depends on its offset from that
//! point and not on where the allocation starts.
//!
//! Provenance: the port tables (7.4.1.1.2-1/-2) and the position tables
//! (7.4.1.1.2-3/-4) were checked against the text of TS 38.211 V19.5.0 by
//! `tools/ref/verify_phy_tables.py` (spec-text extraction, fails on any
//! difference), and the sequence/mapping against `tools/ref/nr_phy_ref.py`,
//! an independent implementation of the equations. The enhanced DM-RS
//! multiplexing ports (type 1 ports 1008-1015, type 2 ports 1012-1023,
//! `dmrs-TypeEnh`), the Rel-18 per-CDM-group scrambling of `dmrs-Downlink`
//! (`c_init` terms `2^17 floor(lambda/2)` and `1 - n_SCID`; the classic
//! lambda-bar = 0 form is implemented) and the LTE-CRS `l1 = 12` special case
//! are not implemented.

use super::gold::{gold_sequence, GoldSequenceError};
use super::Complex64;

const INV_SQRT_2: f64 = core::f64::consts::FRAC_1_SQRT_2;
const SYMBOLS_PER_SLOT: u8 = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmrsType {
    Type1,
    Type2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmrsMappingType {
    A,
    B,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmrsGenError {
    InvalidPort(u16),
    InvalidAdditionalPosition(u8),
    InvalidTypeAPosition(u8),
    /// Allocation shape (S, L) not valid for the mapping type.
    InvalidAllocation {
        start: u8,
        length: u8,
    },
    /// Double-symbol DM-RS needs ld >= 4.
    DoubleSymbolNotSupportedForDuration(u8),
    /// pos3 requires dmrs-TypeA-Position = 2 (type A).
    Pos3RequiresTypeAPosition2,
    InvalidCdmGroupsWithoutData(u8),
    InvalidScramblingIdentity(u32),
    InvalidNScid(u8),
    SlotOutOfRange {
        numerology: u8,
        slot: u16,
    },
    Gold(GoldSequenceError),
}

/// DM-RS configuration for one allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmrsGenConfig {
    pub dmrs_type: DmrsType,
    pub mapping: DmrsMappingType,
    /// Type A: dmrs-TypeA-Position l0 in {2,3}; ignored for type B.
    pub type_a_position: u8,
    /// First PDSCH/PUSCH symbol S in the slot.
    pub start_symbol: u8,
    /// Number of PDSCH/PUSCH symbols L.
    pub length: u8,
    /// dmrs-AdditionalPosition 0..=3.
    pub additional_position: u8,
    /// Double-symbol DM-RS (DCI selected when maxLength = len2).
    pub double_symbol: bool,
    /// Number of DM-RS CDM groups without data (1, 2, 3; type 2 only 3).
    pub cdm_groups_without_data: u8,
    /// Antenna ports, 1000-based for PDSCH (UL ports are 0-based: add 1000).
    pub ports: Vec<u16>,
    /// N_ID^{n_SCID=0,1}: scramblingID0 / scramblingID1 (or N_ID^cell).
    pub scrambling_id: [u16; 2],
    pub n_scid: u8,
}

/// Per-port parameters of Tables 7.4.1.1.2-1 / -2.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DmrsPortParams {
    /// CDM group lambda.
    pub cdm_group: u8,
    /// Frequency offset Delta.
    pub delta: u8,
    pub w_f: [f64; 2],
    pub w_t: [f64; 2],
}

/// One generated DM-RS resource element (unscaled by beta).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DmrsRe {
    pub port: u16,
    pub symbol: u8,
    /// Subcarrier `k` relative to the DM-RS reference point.
    pub subcarrier: u32,
    pub value: Complex64,
}

/// Port table lookup (7.4.1.1.2-1 type 1, -2 type 2); `port` is 1000-based.
pub fn port_params(dmrs_type: DmrsType, port: u16) -> Result<DmrsPortParams, DmrsGenError> {
    let p = port
        .checked_sub(1000)
        .ok_or(DmrsGenError::InvalidPort(port))?;
    match dmrs_type {
        DmrsType::Type1 => {
            if p > 7 {
                return Err(DmrsGenError::InvalidPort(port));
            }
            let lambda = ((p >> 1) & 1) as u8;
            Ok(DmrsPortParams {
                cdm_group: lambda,
                delta: lambda,
                w_f: [1.0, if p & 1 == 0 { 1.0 } else { -1.0 }],
                w_t: [1.0, if p < 4 { 1.0 } else { -1.0 }],
            })
        }
        DmrsType::Type2 => {
            if p > 11 {
                return Err(DmrsGenError::InvalidPort(port));
            }
            let lambda = ((p % 6) >> 1) as u8;
            Ok(DmrsPortParams {
                cdm_group: lambda,
                delta: 2 * lambda,
                w_f: [1.0, if p & 1 == 0 { 1.0 } else { -1.0 }],
                w_t: [1.0, if p < 6 { 1.0 } else { -1.0 }],
            })
        }
    }
}

/// `c_init` of 7.4.1.1.1 / 6.4.1.1.1 (normal CP, 14 symbols per slot).
pub fn dmrs_c_init(
    slot: u16,
    symbol: u8,
    scrambling_id: u16,
    n_scid: u8,
) -> Result<u32, DmrsGenError> {
    if n_scid > 1 {
        return Err(DmrsGenError::InvalidNScid(n_scid));
    }
    let n_id = u64::from(scrambling_id);
    let v = ((1u64 << 17)
        * (u64::from(SYMBOLS_PER_SLOT) * u64::from(slot) + u64::from(symbol) + 1)
        * (2 * n_id + 1)
        + 2 * n_id
        + u64::from(n_scid))
        % (1u64 << 31);
    Ok(v as u32)
}

/// Table 7.4.1.1.2-3 (single-symbol DM-RS): the set of `l` (type A:
/// absolute symbol index; type B: offset from `S`) for duration `d`, in
/// ascending order, with `l0` first. Transcribed from TS 38.211 V19.5.0 and
/// checked row by row by `tools/ref/verify_phy_tables.py` (spec text extract).
fn single_symbol_l_bar(
    mapping: DmrsMappingType,
    l0: u8,
    ld: u8,
    add: u8,
) -> Result<Vec<u8>, DmrsGenError> {
    let invalid = DmrsGenError::InvalidAllocation {
        start: 0,
        length: ld,
    };
    match mapping {
        DmrsMappingType::A => {
            // d = 3 only with dmrs-TypeA-Position pos2; pos3 only with pos2.
            if (add == 3 || ld == 3) && l0 != 2 {
                return Err(if add == 3 {
                    DmrsGenError::Pos3RequiresTypeAPosition2
                } else {
                    invalid
                });
            }
            let extra: &[u8] = match (ld, add) {
                (3..=7, _) | (_, 0) => &[],
                (8 | 9, 1..=3) => &[7],
                (10, 1) | (11, 1) | (12, 1) => &[9],
                (10, 2) | (11, 2) | (12, 2) => &[6, 9],
                (10, 3) | (11, 3) => &[6, 9],
                (12, 3) => &[5, 8, 11],
                (13 | 14, 1) => &[11], // l1 = 11 (12 only with LTE-CRS pattern, unsupported)
                (13 | 14, 2) => &[7, 11],
                (13 | 14, 3) => &[5, 8, 11],
                _ => return Err(invalid),
            };
            let mut out = vec![l0];
            out.extend(extra.iter().copied().filter(|&x| x != l0));
            Ok(out)
        }
        DmrsMappingType::B => {
            let extra: &[u8] = match (ld, add) {
                (2..=13, 0) => &[],
                (2..=4, 1..=3) => &[],
                (5..=7, 1..=3) => &[4],
                (8, 1) => &[6],
                (8, 2 | 3) => &[3, 6],
                (9, 1) => &[7],
                (9, 2 | 3) => &[4, 7],
                (10, 1) => &[7],
                (10, 2 | 3) => &[4, 7],
                (11, 1) => &[8],
                (11, 2) => &[4, 8],
                (11, 3) => &[3, 6, 9],
                (12 | 13, 1) => &[9],
                (12 | 13, 2) => &[5, 9],
                (12 | 13, 3) => &[3, 6, 9],
                _ => return Err(invalid),
            };
            let mut out = vec![0];
            out.extend_from_slice(extra);
            Ok(out)
        }
    }
}

/// Table 7.4.1.1.2-4 (double-symbol DM-RS): only pos0 and pos1 exist.
fn double_symbol_l_bar(
    mapping: DmrsMappingType,
    l0: u8,
    ld: u8,
    add: u8,
) -> Result<Vec<u8>, DmrsGenError> {
    if add > 1 {
        return Err(DmrsGenError::InvalidAdditionalPosition(add));
    }
    let invalid = DmrsGenError::InvalidAllocation {
        start: 0,
        length: ld,
    };
    if ld < 4 {
        return Err(DmrsGenError::DoubleSymbolNotSupportedForDuration(ld));
    }
    match mapping {
        DmrsMappingType::A => {
            if ld == 4 && l0 != 2 {
                return Err(invalid);
            }
            let extra: &[u8] = match (ld, add) {
                (_, 0) | (4..=9, 1) => &[],
                (10..=12, 1) => &[8],
                (13 | 14, 1) => &[10],
                _ => return Err(invalid),
            };
            let mut out = vec![l0];
            out.extend_from_slice(extra);
            Ok(out)
        }
        DmrsMappingType::B => {
            // d = 4 and d = 14 are '-' (not defined) for type B.
            let extra: &[u8] = match (ld, add) {
                (5..=13, 0) => &[],
                (5..=7, 1) => &[],
                (8 | 9, 1) => &[5],
                (10 | 11, 1) => &[7],
                (12 | 13, 1) => &[8],
                _ => return Err(invalid),
            };
            let mut out = vec![0];
            out.extend_from_slice(extra);
            Ok(out)
        }
    }
}

impl DmrsGenConfig {
    fn validate(&self) -> Result<(), DmrsGenError> {
        if self.additional_position > 3 {
            return Err(DmrsGenError::InvalidAdditionalPosition(
                self.additional_position,
            ));
        }
        if self.mapping == DmrsMappingType::A && !(2..=3).contains(&self.type_a_position) {
            return Err(DmrsGenError::InvalidTypeAPosition(self.type_a_position));
        }
        let end = u16::from(self.start_symbol) + u16::from(self.length);
        if self.length == 0 || end > u16::from(SYMBOLS_PER_SLOT) {
            return Err(DmrsGenError::InvalidAllocation {
                start: self.start_symbol,
                length: self.length,
            });
        }
        if self.mapping == DmrsMappingType::A && self.start_symbol > 3 {
            return Err(DmrsGenError::InvalidAllocation {
                start: self.start_symbol,
                length: self.length,
            });
        }
        let max_groups = match self.dmrs_type {
            DmrsType::Type1 => 2,
            DmrsType::Type2 => 3,
        };
        if !(1..=max_groups).contains(&self.cdm_groups_without_data) {
            return Err(DmrsGenError::InvalidCdmGroupsWithoutData(
                self.cdm_groups_without_data,
            ));
        }
        if self.n_scid > 1 {
            return Err(DmrsGenError::InvalidNScid(self.n_scid));
        }
        for &p in &self.ports {
            port_params(self.dmrs_type, p)?;
        }
        Ok(())
    }

    /// First symbols (`l-bar` + start offset) of each DM-RS occasion; for
    /// double-symbol DM-RS each entry is the first of a symbol pair.
    pub fn occasion_symbols(&self) -> Result<Vec<u8>, DmrsGenError> {
        self.validate()?;
        // ld: type A counts from the slot start to the last PDSCH symbol,
        // type B is the scheduled length.
        let (ld, l0) = match self.mapping {
            DmrsMappingType::A => (self.start_symbol + self.length, self.type_a_position),
            DmrsMappingType::B => (self.length, 0),
        };
        let l_bar = if self.double_symbol {
            double_symbol_l_bar(self.mapping, l0, ld, self.additional_position)?
        } else {
            single_symbol_l_bar(self.mapping, l0, ld, self.additional_position)?
        };
        let offset = match self.mapping {
            DmrsMappingType::A => 0,
            DmrsMappingType::B => self.start_symbol,
        };
        let out: Vec<u8> = l_bar.iter().map(|&l| l + offset).collect();
        let step = if self.double_symbol { 2 } else { 1 };
        let last = u16::from(self.start_symbol) + u16::from(self.length);
        if out.iter().any(|&l| u16::from(l) + step > last)
            || out.iter().any(|&l| l < self.start_symbol)
        {
            return Err(DmrsGenError::InvalidAllocation {
                start: self.start_symbol,
                length: self.length,
            });
        }
        Ok(out)
    }

    /// All DM-RS symbol indices (both symbols of every pair for double).
    pub fn dmrs_symbols(&self) -> Result<Vec<u8>, DmrsGenError> {
        let occ = self.occasion_symbols()?;
        let mut out = Vec::new();
        for l in occ {
            out.push(l);
            if self.double_symbol {
                out.push(l + 1);
            }
        }
        Ok(out)
    }

    /// REs per PRB per DM-RS symbol that are unavailable to data
    /// (`cdm_groups_without_data` x REs per CDM group).
    pub fn reserved_re_per_prb_per_symbol(&self) -> usize {
        let per_group = match self.dmrs_type {
            DmrsType::Type1 => 6,
            DmrsType::Type2 => 4,
        };
        per_group * usize::from(self.cdm_groups_without_data)
    }

    /// `N_DMRS^PRB` used by the TBS procedure (38.214 5.1.3.2).
    pub fn n_dmrs_per_prb(&self) -> Result<usize, DmrsGenError> {
        Ok(self.dmrs_symbols()?.len() * self.reserved_re_per_prb_per_symbol())
    }

    /// Subcarriers (0..12 within a PRB) occupied by the CDM groups that do
    /// not carry data, for DM-RS symbols (data must not map to these REs).
    pub fn reserved_subcarriers_in_prb(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for lambda in 0..self.cdm_groups_without_data {
            match self.dmrs_type {
                DmrsType::Type1 => {
                    // k = 4n + 2k' + lambda
                    for n in 0..3u8 {
                        for kp in 0..2u8 {
                            out.push(4 * n + 2 * kp + lambda);
                        }
                    }
                }
                DmrsType::Type2 => {
                    // k = 6n + k' + 2*lambda
                    for n in 0..2u8 {
                        for kp in 0..2u8 {
                            out.push(6 * n + kp + 2 * lambda);
                        }
                    }
                }
            }
        }
        out.sort_unstable();
        out
    }
}

/// Generate DM-RS REs for all configured ports on the PRBs in `prbs` (PRB
/// indices counted from the DM-RS reference point, ascending). `slot` is
/// the slot number in the frame `n_{s,f}^mu`.
pub fn generate_dmrs(
    cfg: &DmrsGenConfig,
    numerology: u8,
    slot: u16,
    prbs: &[u16],
) -> Result<Vec<DmrsRe>, DmrsGenError> {
    let slots = 10u16 << numerology.min(4);
    if numerology > 4 || slot >= slots {
        return Err(DmrsGenError::SlotOutOfRange { numerology, slot });
    }
    let symbols = cfg.dmrs_symbols()?;
    let first_of_pair: Vec<u8> = if cfg.double_symbol {
        cfg.occasion_symbols()?
    } else {
        symbols.clone()
    };
    let n_id = u32::from(cfg.scrambling_id[usize::from(cfg.n_scid)]);
    if n_id > 65535 {
        return Err(DmrsGenError::InvalidScramblingIdentity(n_id));
    }
    let re_per_prb_seq: u16 = match cfg.dmrs_type {
        DmrsType::Type1 => 6,
        DmrsType::Type2 => 4,
    };
    let max_prb = prbs.iter().copied().max().unwrap_or(0);
    let m_len = usize::from(max_prb + 1) * usize::from(re_per_prb_seq);
    let mut out = Vec::new();
    for &l in &symbols {
        let c_init = dmrs_c_init(
            slot,
            l,
            cfg.scrambling_id[usize::from(cfg.n_scid)],
            cfg.n_scid,
        )?;
        let c = gold_sequence(c_init, 2 * m_len).map_err(DmrsGenError::Gold)?;
        let l_prime = usize::from(cfg.double_symbol && !first_of_pair.contains(&l));
        for &port in &cfg.ports {
            let pp = port_params(cfg.dmrs_type, port)?;
            for &prb in prbs {
                for local in 0..re_per_prb_seq {
                    // local = 2*n_local + k' (n_local counts within the PRB)
                    let kp = usize::from(local & 1);
                    let n_local = local >> 1;
                    let (n_abs, k) = match cfg.dmrs_type {
                        DmrsType::Type1 => {
                            let n = u32::from(prb) * 3 + u32::from(n_local);
                            (n, 4 * n + 2 * kp as u32 + u32::from(pp.delta))
                        }
                        DmrsType::Type2 => {
                            let n = u32::from(prb) * 2 + u32::from(n_local);
                            (n, 6 * n + kp as u32 + u32::from(pp.delta))
                        }
                    };
                    let m = 2 * n_abs as usize + kp;
                    let r = Complex64::new(
                        INV_SQRT_2 * (1.0 - 2.0 * f64::from(c[2 * m])),
                        INV_SQRT_2 * (1.0 - 2.0 * f64::from(c[2 * m + 1])),
                    );
                    let w = pp.w_f[kp] * pp.w_t[l_prime];
                    out.push(DmrsRe {
                        port,
                        symbol: l,
                        subcarrier: k,
                        value: Complex64::new(w * r.re, w * r.im),
                    });
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> DmrsGenConfig {
        DmrsGenConfig {
            dmrs_type: DmrsType::Type1,
            mapping: DmrsMappingType::A,
            type_a_position: 2,
            start_symbol: 0,
            length: 14,
            additional_position: 1,
            double_symbol: false,
            cdm_groups_without_data: 2,
            ports: vec![1000],
            scrambling_id: [17, 400],
            n_scid: 0,
        }
    }

    #[test]
    fn type1_port1000_matches_legacy_single_symbol_generator_at_slot0() {
        // Cross-check with the pre-existing generator (valid at slot 0 and
        // allocation starting at the reference point).
        let mut c = cfg();
        c.additional_position = 0;
        let new = generate_dmrs(&c, 1, 0, &[0, 1, 2]).unwrap();
        let old = crate::phy::map_pdsch_dmrs_type1_port1000(1, 0, 2, 17, 0, 0, 0, 3).unwrap();
        assert_eq!(new.len(), old.len());
        for (a, b) in new.iter().zip(&old) {
            assert_eq!(a.symbol, b.symbol);
            assert_eq!(
                a.subcarrier,
                u32::from(b.prb) * 12 + u32::from(b.subcarrier)
            );
            assert!((a.value.re - b.value.re).abs() < 1e-15);
            assert!((a.value.im - b.value.im).abs() < 1e-15);
        }
    }

    #[test]
    fn type1_port1000_matches_on_air_generators_at_nonzero_prbs_and_slots() {
        // Both generators count the sequence from the reference point (7.4.1.1.2 / 6.4.1.1.3): generate_dmrs takes PRBs
        // relative to it, the on-air generators take grid PRBs plus the reference PRB.
        let mut c = cfg();
        c.additional_position = 0;
        for (slot, reference, first, count) in [(0u16, 0u16, 5u16, 4u16), (7, 0, 20, 3), (13, 3, 11, 6), (19, 24, 30, 2)] {
            c.scrambling_id = [321, 400];
            let rel: Vec<u16> = (first - reference..first - reference + count).collect();
            let new = generate_dmrs(&c, 1, slot, &rel).unwrap();
            let pd = crate::phy::map_pdsch_dmrs_type1_port1000(1, slot, 2, 321, 0, reference, first, count).unwrap();
            let pu = crate::phy::map_pusch_msg3_dmrs_type1_port0(1, slot, 2, 321, reference, first, count).unwrap();
            assert_eq!(new.len(), pd.len());
            for ((a, b), u) in new.iter().zip(&pd).zip(&pu) {
                assert_eq!(a.subcarrier, u32::from(b.prb - reference) * 12 + u32::from(b.subcarrier), "slot {slot}");
                assert_eq!((b.prb, b.subcarrier, b.value), (u.prb, u.subcarrier, u.value), "PUSCH slot {slot}");
                assert!((a.value.re - b.value.re).abs() < 1e-15 && (a.value.im - b.value.im).abs() < 1e-15, "slot {slot}");
            }
        }
    }

    #[test]
    fn cdm_orthogonality_within_group_and_disjoint_between_groups() {
        // Type 1: ports 1000/1001 share RE set (CDM in frequency via w_f),
        // 1002/1003 use the other comb. Sum over a k' pair of w_f products
        // is zero between 1000 and 1001.
        for t in [DmrsType::Type1, DmrsType::Type2] {
            let p0 = port_params(t, 1000).unwrap();
            let p1 = port_params(t, 1001).unwrap();
            assert_eq!(p0.cdm_group, p1.cdm_group);
            assert_eq!(p0.w_f[0] * p1.w_f[0] + p0.w_f[1] * p1.w_f[1], 0.0);
            let p2 = port_params(t, 1002).unwrap();
            assert_ne!(p0.cdm_group, p2.cdm_group);
        }
        // time-domain OCC for ports 1004/1000 (type 1)
        let a = port_params(DmrsType::Type1, 1000).unwrap();
        let b = port_params(DmrsType::Type1, 1004).unwrap();
        assert_eq!(a.w_t[0] * b.w_t[0] + a.w_t[1] * b.w_t[1], 0.0);
        assert!(port_params(DmrsType::Type1, 1008).is_err());
        assert!(port_params(DmrsType::Type2, 1012).is_err());
        assert!(port_params(DmrsType::Type2, 999).is_err());
    }

    #[test]
    fn re_sets_per_prb_have_the_spec_sizes_and_do_not_collide_across_groups() {
        for (t, groups, re_per_symbol) in [
            (DmrsType::Type1, 1, 6),
            (DmrsType::Type1, 2, 12),
            (DmrsType::Type2, 1, 4),
            (DmrsType::Type2, 2, 8),
            (DmrsType::Type2, 3, 12),
        ] {
            let mut c = cfg();
            c.dmrs_type = t;
            c.cdm_groups_without_data = groups;
            let r = c.reserved_subcarriers_in_prb();
            assert_eq!(r.len(), re_per_symbol);
            let mut s = r.clone();
            s.dedup();
            assert_eq!(s.len(), re_per_symbol);
            assert!(r.iter().all(|&k| k < 12));
        }
    }

    #[test]
    fn symbol_positions_type_a() {
        let mut c = cfg();
        let pos = |c: &DmrsGenConfig| c.occasion_symbols().unwrap();
        c.additional_position = 0;
        assert_eq!(pos(&c), vec![2]);
        c.additional_position = 1;
        assert_eq!(pos(&c), vec![2, 11]);
        c.additional_position = 2;
        assert_eq!(pos(&c), vec![2, 7, 11]);
        c.additional_position = 3;
        assert_eq!(pos(&c), vec![2, 5, 8, 11]);
        c.type_a_position = 3;
        assert!(c.occasion_symbols().is_err()); // pos3 needs l0 = 2
        c.additional_position = 1;
        assert_eq!(pos(&c), vec![3, 11]);
    }

    #[test]
    fn symbol_positions_type_b_and_double() {
        let mut c = cfg();
        c.mapping = DmrsMappingType::B;
        c.start_symbol = 7;
        c.length = 7;
        c.additional_position = 0;
        assert_eq!(c.occasion_symbols().unwrap(), vec![7]);
        c.additional_position = 1;
        assert_eq!(c.occasion_symbols().unwrap(), vec![7, 11]);
        c.additional_position = 2;
        assert_eq!(c.occasion_symbols().unwrap(), vec![7, 11]); // l0,4 at d=7 -> 7, 11
        c.length = 12;
        c.start_symbol = 2;
        c.additional_position = 3;
        assert_eq!(c.occasion_symbols().unwrap(), vec![2, 5, 8, 11]); // d=12 pos3: l0,3,6,9
        let mut d = cfg();
        d.double_symbol = true;
        d.additional_position = 1;
        assert_eq!(d.occasion_symbols().unwrap(), vec![2, 10]);
        assert_eq!(d.dmrs_symbols().unwrap(), vec![2, 3, 10, 11]);
        d.length = 3; // ld = 3 < 4
        assert!(d.occasion_symbols().is_err());
        let mut d2 = cfg();
        d2.double_symbol = true;
        d2.additional_position = 2;
        assert!(d2.occasion_symbols().is_err());
    }

    #[test]
    fn n_dmrs_per_prb_feeds_tbs() {
        let mut c = cfg();
        c.additional_position = 1;
        c.cdm_groups_without_data = 2;
        assert_eq!(c.n_dmrs_per_prb().unwrap(), 24); // 2 symbols x 12
        c.dmrs_type = DmrsType::Type2;
        c.cdm_groups_without_data = 3;
        assert_eq!(c.n_dmrs_per_prb().unwrap(), 24);
        c.double_symbol = true;
        c.additional_position = 0;
        assert_eq!(c.n_dmrs_per_prb().unwrap(), 24); // 2 symbols x 12
    }

    #[test]
    fn sequence_depends_on_prb_offset_from_reference_point() {
        let c = cfg();
        let a = generate_dmrs(&c, 1, 3, &[0, 1]).unwrap();
        let b = generate_dmrs(&c, 1, 3, &[1]).unwrap();
        let a1: Vec<_> = a
            .iter()
            .filter(|r| r.subcarrier >= 12 && r.symbol == 2)
            .collect();
        let b1: Vec<_> = b.iter().filter(|r| r.symbol == 2).collect();
        assert_eq!(a1.len(), b1.len());
        for (x, y) in a1.iter().zip(&b1) {
            assert_eq!(x.subcarrier, y.subcarrier);
            assert_eq!(x.value, y.value);
        }
    }

    #[test]
    fn c_init_uses_14_symbols_per_slot() {
        // c_init = 2^17 (14*s + l + 1)(2N+1) + 2N + nscid  mod 2^31
        let v = dmrs_c_init(5, 3, 10, 1).unwrap();
        let expect = ((1u64 << 17) * (14 * 5 + 3 + 1) * 21 + 20 + 1) % (1 << 31);
        assert_eq!(u64::from(v), expect);
    }

    const VECTORS: &str = include_str!("../../../../tools/ref/phy_vectors/dmrs.txt");

    #[test]
    fn dmrs_sequences_and_mapping_match_independent_python_reference() {
        let lines: Vec<&str> = VECTORS.lines().collect();
        let (mut cases, mut res_total, mut pos_total) = (0, 0, 0);
        let mut i = 0;
        while i < lines.len() {
            let f: Vec<&str> = lines[i].split_whitespace().collect();
            if f[0] == "dmrs" {
                // fields: dmrs type map l0 start len add double ports mu slot nid nscid prbs n=
                let dmrs_type = if f[1] == "1" {
                    DmrsType::Type1
                } else {
                    DmrsType::Type2
                };
                let mapping = if f[2] == "A" {
                    DmrsMappingType::A
                } else {
                    DmrsMappingType::B
                };
                let nid: Vec<u16> = f[11].split(',').map(|x| x.parse().unwrap()).collect();
                let cfg = DmrsGenConfig {
                    dmrs_type,
                    mapping,
                    type_a_position: f[3].parse().unwrap(),
                    start_symbol: f[4].parse().unwrap(),
                    length: f[5].parse().unwrap(),
                    additional_position: f[6].parse().unwrap(),
                    double_symbol: f[7] == "1",
                    cdm_groups_without_data: 1,
                    ports: f[8].split(',').map(|x| x.parse().unwrap()).collect(),
                    scrambling_id: [nid[0], nid[1]],
                    n_scid: f[12].parse().unwrap(),
                };
                let mu: u8 = f[9].parse().unwrap();
                let slot: u16 = f[10].parse().unwrap();
                let prbs: Vec<u16> = f[13].split(',').map(|x| x.parse().unwrap()).collect();
                let n: usize = f[14].trim_start_matches("n=").parse().unwrap();
                let got = generate_dmrs(&cfg, mu, slot, &prbs).unwrap();
                assert_eq!(got.len(), n, "{}", lines[i]);
                for (j, r) in got.iter().enumerate() {
                    let g: Vec<&str> = lines[i + 1 + j].split_whitespace().collect();
                    assert_eq!(g[0], "re");
                    assert_eq!(r.port, g[1].parse::<u16>().unwrap(), "{}", lines[i]);
                    assert_eq!(r.symbol, g[2].parse::<u8>().unwrap(), "{}", lines[i]);
                    assert_eq!(r.subcarrier, g[3].parse::<u32>().unwrap(), "{}", lines[i]);
                    let (re, im): (f64, f64) = (g[4].parse().unwrap(), g[5].parse().unwrap());
                    assert!(
                        (r.value.re - re).abs() < 1e-14 && (r.value.im - im).abs() < 1e-14,
                        "{}",
                        lines[i + 1 + j]
                    );
                }
                res_total += n;
                cases += 1;
                i += 1 + n;
            } else if f[0] == "dmrspos" {
                // dmrspos map l0 start len add double positions
                let cfg = DmrsGenConfig {
                    dmrs_type: DmrsType::Type1,
                    mapping: if f[1] == "A" {
                        DmrsMappingType::A
                    } else {
                        DmrsMappingType::B
                    },
                    type_a_position: f[2].parse().unwrap(),
                    start_symbol: f[3].parse().unwrap(),
                    length: f[4].parse().unwrap(),
                    additional_position: f[5].parse().unwrap(),
                    double_symbol: f[6] == "1",
                    cdm_groups_without_data: 2,
                    ports: vec![1000],
                    scrambling_id: [0, 0],
                    n_scid: 0,
                };
                let want: Vec<u8> = f[7].split(',').map(|x| x.parse().unwrap()).collect();
                assert_eq!(cfg.occasion_symbols().unwrap(), want, "{}", lines[i]);
                pos_total += 1;
                i += 1;
            } else {
                panic!("{}", lines[i]);
            }
        }
        assert_eq!(cases, 14);
        assert!(res_total > 500);
        assert!(pos_total >= 250, "{pos_total}");
    }

    #[test]
    fn legacy_c_init_functions_agree_with_the_14_symbol_formula_in_every_slot() {
        // Regression: pdsch_dmrs/pusch_dmrs used 10*2^mu instead of 14
        // symbols per slot, which is only right in slot 0.
        for mu in 0..=3u8 {
            for slot in 0..(10u16 << mu) {
                for symbol in [0u8, 2, 7, 13] {
                    assert_eq!(
                        crate::phy::pdsch_dmrs_c_init(mu, slot, symbol, 1234, 1).unwrap(),
                        dmrs_c_init(slot, symbol, 1234, 1).unwrap(),
                        "mu {mu} slot {slot} sym {symbol}"
                    );
                }
            }
        }
        // Msg3 PUSCH: N_ID = cell id, n_SCID = 0
        for slot in [0u16, 1, 9, 19] {
            assert_eq!(
                crate::phy::pusch_msg3_dmrs_c_init(1, slot, 2, 321).unwrap(),
                dmrs_c_init(slot, 2, 321, 0).unwrap(),
                "slot {slot}"
            );
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
