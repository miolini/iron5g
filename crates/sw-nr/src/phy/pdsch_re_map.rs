//! Data resource-element mapping for PDSCH/PUSCH with rate matching around
//! reserved resources (TS 38.211 7.3.1.5 / 6.3.1.6 mapping order; TS 38.214
//! 5.1.4 / 6.1.4 resource reservation).
//!
//! Data symbols map to the allocated PRBs in increasing order of subcarrier
//! `k` first and OFDM symbol `l` second, skipping:
//!   * REs of the DM-RS CDM groups that carry no data (in DM-RS symbols),
//!   * PT-RS REs,
//!   * REs inside caller-supplied reserved rectangles (CORESET, SSB,
//!     ZP-CSI-RS, `rateMatchPattern`, ...), all expressed relative to the
//!     DM-RS reference point like the DM-RS generator.
//!
//! The number of mapped REs times `Qm * layers` is the `G` of the rate
//! matching in TS 38.212 5.4.2.1.

use super::pdsch_dmrs_gen::{DmrsGenConfig, DmrsGenError};

/// A rectangle of reserved REs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservedRect {
    pub first_symbol: u8,
    pub symbol_count: u8,
    /// First subcarrier relative to the DM-RS reference point.
    pub first_subcarrier: u32,
    pub subcarrier_count: u32,
}

impl ReservedRect {
    /// Reserved PRB range over a symbol range (convenience for CORESET/SSB).
    pub fn from_prbs(first_symbol: u8, symbol_count: u8, first_prb: u32, prb_count: u32) -> Self {
        Self {
            first_symbol,
            symbol_count,
            first_subcarrier: first_prb * 12,
            subcarrier_count: prb_count * 12,
        }
    }

    fn contains(&self, symbol: u8, k: u32) -> bool {
        symbol >= self.first_symbol
            && symbol < self.first_symbol + self.symbol_count
            && k >= self.first_subcarrier
            && k < self.first_subcarrier + self.subcarrier_count
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReMapError {
    Dmrs(DmrsGenError),
    NoPrbs,
}

/// Mapped data RE positions `(symbol, k)` in transmission order.
pub fn data_re_positions(
    dmrs: &DmrsGenConfig,
    prbs: &[u16],
    ptrs_res: &[(u8, u32)],
    reserved: &[ReservedRect],
) -> Result<Vec<(u8, u32)>, ReMapError> {
    if prbs.is_empty() {
        return Err(ReMapError::NoPrbs);
    }
    let dmrs_symbols = dmrs.dmrs_symbols().map_err(ReMapError::Dmrs)?;
    let reserved_sc = dmrs.reserved_subcarriers_in_prb();
    let mut out = Vec::new();
    for l in dmrs.start_symbol..dmrs.start_symbol + dmrs.length {
        let is_dmrs = dmrs_symbols.contains(&l);
        for &prb in prbs {
            for q in 0..12u32 {
                let k = u32::from(prb) * 12 + q;
                if is_dmrs && reserved_sc.contains(&(q as u8)) {
                    continue;
                }
                if ptrs_res.contains(&(l, k)) {
                    continue;
                }
                if reserved.iter().any(|r| r.contains(l, k)) {
                    continue;
                }
                out.push((l, k));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::pdsch_dmrs_gen::{DmrsMappingType, DmrsType};
    use super::*;

    fn cfg(add: u8, groups: u8, t: DmrsType) -> DmrsGenConfig {
        DmrsGenConfig {
            dmrs_type: t,
            mapping: DmrsMappingType::A,
            type_a_position: 2,
            start_symbol: 0,
            length: 14,
            additional_position: add,
            double_symbol: false,
            cdm_groups_without_data: groups,
            ports: vec![1000],
            scrambling_id: [0, 0],
            n_scid: 0,
        }
    }

    #[test]
    fn count_equals_tbs_n_re_prime_without_extra_reservations() {
        for (add, groups, t) in [
            (0u8, 2u8, DmrsType::Type1),
            (1, 2, DmrsType::Type1),
            (0, 1, DmrsType::Type1),
            (2, 2, DmrsType::Type1),
            (0, 3, DmrsType::Type2),
            (1, 3, DmrsType::Type2),
            (0, 1, DmrsType::Type2),
        ] {
            let c = cfg(add, groups, t);
            let prbs: Vec<u16> = (4..10).collect();
            let re = data_re_positions(&c, &prbs, &[], &[]).unwrap();
            let per_prb = 12 * 14 - c.n_dmrs_per_prb().unwrap();
            assert_eq!(re.len(), per_prb * prbs.len(), "{add} {groups} {t:?}");
        }
    }

    #[test]
    fn mapping_order_is_k_then_l() {
        let c = cfg(0, 2, DmrsType::Type1);
        let re = data_re_positions(&c, &[0, 1], &[], &[]).unwrap();
        // first mapped RE: symbol 0 (no DM-RS), k = 0
        assert_eq!(re[0], (0, 0));
        assert_eq!(re[23], (0, 23));
        assert_eq!(re[24], (1, 0));
        // symbol 2 is the DM-RS symbol with both groups reserved: no REs
        assert!(re.iter().all(|&(l, _)| l != 2));
    }

    #[test]
    fn reserved_rectangles_and_ptrs_are_excluded() {
        let c = cfg(0, 1, DmrsType::Type1);
        let prbs: Vec<u16> = (0..4).collect();
        let base = data_re_positions(&c, &prbs, &[], &[]).unwrap().len();
        // CORESET: symbols 0-1 over PRBs 0..2 -> 2*24 REs removed
        let cs = ReservedRect::from_prbs(0, 2, 0, 2);
        let n = data_re_positions(&c, &prbs, &[], &[cs]).unwrap().len();
        assert_eq!(base - n, 2 * 24);
        // SSB-like block overlapping a DM-RS symbol removes only data REs
        let ssb = ReservedRect::from_prbs(2, 2, 2, 2);
        let m = data_re_positions(&c, &prbs, &[], &[ssb]).unwrap().len();
        // symbol 2 (DM-RS, group 0 reserved: 6 RE/PRB -> 6 data RE/PRB), symbol 3: 12/PRB
        assert_eq!(base - m, 2 * (6 + 12));
        // PT-RS REs
        let p = data_re_positions(&c, &prbs, &[(5, 7), (5, 19)], &[])
            .unwrap()
            .len();
        assert_eq!(base - p, 2);
        // a PT-RS entry that is not a data RE changes nothing
        let q = data_re_positions(&c, &prbs, &[(2, 0)], &[]).unwrap().len();
        assert_eq!(q, base);
        assert_eq!(
            data_re_positions(&c, &[], &[], &[]),
            Err(ReMapError::NoPrbs)
        );
    }

    #[test]
    fn rate_matches_around_coreset_ssb_and_zp_csi_rs() {
        let c = cfg(0, 1, DmrsType::Type1);
        let prbs: Vec<u16> = (0..6).collect();
        let coreset = ReservedRect::from_prbs(0, 2, 0, 6);
        let ssb = ReservedRect::from_prbs(2, 4, 2, 2);
        let zp_csi = ReservedRect::from_prbs(6, 1, 0, 6);
        let full = data_re_positions(&c, &prbs, &[], &[]).unwrap().len();
        let rm = data_re_positions_with_footprints(&c, &prbs, &[], &[coreset, ssb, zp_csi]).unwrap().len();
        assert!(rm < full);
    }
}

/// Convenience wrapper feeding CORESET, SSB, ZP-CSI-RS and `RateMatchPattern` footprints into PDSCH RE mapping (`PHY-054`).
pub fn data_re_positions_with_footprints(
    cfg: &DmrsGenConfig,
    prbs: &[u16],
    ptrs_res: &[(u8, u32)],
    footprints: &[ReservedRect],
) -> Result<Vec<(u8, u32)>, ReMapError> {
    data_re_positions(cfg, prbs, ptrs_res, footprints)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
