//! PUCCH resource determination (TS 38.213 9.2.1-9.2.5): common resource sets, resource-set choice by
//! UCI size, resource indication (PRI, `Delta_PRI`, first CCE), format choice, SR occasions, and the
//! PRB count of formats 2/3 for multiplexed UCI. Interlaced PUCCH, FR2-2 `nrofPRBs` and SBFD are not
//! implemented.

use super::tables::COMMON_PUCCH;

/// A PUCCH resource before dedicated configuration (Table 9.2.1-1 row resolved for one `r_PUCCH`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommonResource {
    pub format: u8,
    pub first_symbol: u8,
    pub n_symb: u8,
    /// lowest PRB of the first hop / second hop
    pub prb_first: u16,
    pub prb_second: u16,
    /// initial cyclic shift index `m_0`
    pub initial_cs: u8,
    /// orthogonal cover code index (0 for the common set)
    pub occ: u8,
}

/// `r_PUCCH = floor(2 n_CCE,0 / N_CCE) + 2 Delta_PRI` of 9.2.1 (common resource sets).
pub fn r_pucch_common(n_cce0: u16, n_cce: u16, delta_pri: u8) -> u8 {
    (2 * n_cce0 / n_cce + 2 * delta_pri as u16) as u8
}

/// Resolve `pucch-ResourceCommon` index `index` (0..15) and `r_PUCCH` (0..15) for an initial UL BWP of
/// `bwp_size` PRBs (9.2.1, non-interlaced, `N_RB = 1`).
pub fn common_resource(index: usize, r_pucch: usize, bwp_size: u16) -> CommonResource {
    let (format, first, n_symb, off, cs) = COMMON_PUCCH[index];
    let offset = if off == 255 { bwp_size / 4 } else { off as u16 };
    let n_cs = cs.len();
    let (first_hop, second_hop, cs_idx) = if r_pucch / 8 == 0 {
        let q = (r_pucch / n_cs) as u16;
        (offset + q, bwp_size - 1 - offset - q, r_pucch % n_cs)
    } else {
        let q = ((r_pucch - 8) / n_cs) as u16;
        (bwp_size - 1 - offset - q, offset + q, (r_pucch - 8) % n_cs)
    };
    CommonResource { format, first_symbol: first, n_symb, prb_first: first_hop, prb_second: second_hop, initial_cs: cs[cs_idx], occ: 0 }
}

/// Dedicated PUCCH resource set (`PUCCH-ResourceSet`): ids of the resources in `resourceList` order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSet {
    pub id: u8,
    pub resources: Vec<u16>,
    /// `maxPayloadSize` (None: 1706 for the last configured set)
    pub max_payload: Option<usize>,
}

/// Resource set for `o_uci` UCI bits that include HARQ-ACK (9.2.1): set 0 for `<= 2` bits, else the
/// first set whose payload limit is not exceeded. `None` if no set can carry the payload.
pub fn select_resource_set(sets: &[ResourceSet], o_uci: usize) -> Option<usize> {
    if o_uci <= 2 {
        return sets.iter().position(|s| s.id == 0);
    }
    let mut lower = 2usize;
    for (i, s) in sets.iter().enumerate().filter(|(_, s)| s.id >= 1) {
        let upper = s.max_payload.unwrap_or(1706);
        if o_uci > lower && o_uci <= upper {
            return Some(i);
        }
        lower = upper;
    }
    None
}

/// Index into `resourceList` of a set with `r_set` resources for PRI `delta_pri` (9.2.3):
/// for at most 8 resources it is `delta_pri` (Table 9.2.3-2); for the first set with more than 8 it is
/// the `r_PUCCH` formula with `n_cce_p`, `n_cce_total` of the last DCI's CORESET.
pub fn dedicated_resource_index(r_set: usize, n_cce_p: u16, n_cce_total: u16, delta_pri: u8) -> usize {
    if r_set <= 8 {
        return delta_pri as usize;
    }
    let (r, d) = (r_set as u32, delta_pri as u32);
    let base = (n_cce_p as u32 * (r / 8)) / n_cce_total as u32;
    if d < r % 8 {
        (base + d * (r / 8 + 1)) as usize
    } else {
        (base + d * (r / 8) + r % 8) as usize
    }
}

/// PUCCH format for UCI transmission without PUSCH (9.2.2).
pub fn select_format(n_symb: u8, o_uci: usize, has_occ: bool) -> Option<u8> {
    match (n_symb, o_uci) {
        (1..=2, 1..=2) => Some(0),
        (4..=14, 1..=2) => Some(1),
        (1..=2, n) if n > 2 => Some(2),
        (4..=14, n) if n > 2 => Some(if has_occ { 4 } else { 3 }),
        _ => None,
    }
}

/// SR configuration (`SchedulingRequestResourceConfig`): periodicity in slots (> 1 slot or exactly one
/// slot) and offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SrOccasion {
    pub period_slots: u32,
    pub offset: u32,
}

impl SrOccasion {
    /// Is slot `n_s` (slot in frame) of frame `n_f` an SR transmission occasion (9.2.4)?
    pub fn is_occasion(&self, n_f: u32, n_s: u32, slots_per_frame: u32) -> bool {
        (n_f * slots_per_frame + n_s + self.period_slots - self.offset % self.period_slots) % self.period_slots == 0
    }
}

/// HARQ-ACK PUCCH slot: `n_U = n_D + k1` (9.2.3), with `k1` from the PDSCH-to-HARQ_feedback timing field.
pub fn harq_slot(n_d: u32, k1: u32) -> u32 {
    n_d + k1
}

/// DCI format 1_0 `PDSCH-to-HARQ_feedback timing indicator` values for SCS configuration <= 3 (9.2.3).
pub const K1_DCI_1_0: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

/// Number of PRBs of a format 2/3 PUCCH carrying `bits` (UCI + CRC) bits (9.2.3, 9.2.5.2).
pub fn n_prb_for_uci(bits: usize, n_rb_cfg: usize, format: u8, n_symb_uci: usize, max_code_rate_idx: usize, qm: usize) -> usize {
    let n_sc_ctrl = if format == 2 { 8 } else { 12 };
    crate::phy::uci::min_prbs(bits, n_rb_cfg, n_sc_ctrl, n_symb_uci, qm, max_code_rate_idx, format == 3)
}

/// How a positive SR and HARQ-ACK share PUCCH formats (9.2.5.1): returns where the UE transmits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SrHarqAction {
    /// Format 0: single PUCCH on the HARQ-ACK resource, cyclic shift per Tables 9.2.5-1/-2.
    Format0OnHarqResource,
    /// Format 1: HARQ-ACK on the positive-SR resource (negative SR: on the HARQ-ACK resource).
    Format1OnSrResource,
    /// Formats 2/3/4: `ceil(log2(K+1))` SR bits appended to the HARQ-ACK bits.
    AppendSrBits(usize),
    /// SR format 0 and HARQ-ACK format 1: only the HARQ-ACK PUCCH is sent.
    OnlyHarq,
}

pub fn sr_with_harq(sr_format: u8, harq_format: u8, positive_sr: bool, k_sr: usize) -> SrHarqAction {
    match (harq_format, sr_format) {
        (0, _) => SrHarqAction::Format0OnHarqResource,
        (1, 0) => SrHarqAction::OnlyHarq,
        (1, 1) => {
            if positive_sr {
                SrHarqAction::Format1OnSrResource
            } else {
                SrHarqAction::OnlyHarq
            }
        }
        _ => SrHarqAction::AppendSrBits(crate::phy::uci::sr_bits(k_sr)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_resources_follow_table_9_2_1_1() {
        // index 0: format 0, symbols 12..13, offset 0, CS {0,3}; BWP of 106 PRBs
        let r = common_resource(0, 0, 106);
        assert_eq!((r.format, r.first_symbol, r.n_symb, r.prb_first, r.prb_second, r.initial_cs), (0, 12, 2, 0, 105, 0));
        let r = common_resource(0, 1, 106);
        assert_eq!((r.prb_first, r.prb_second, r.initial_cs), (0, 105, 3));
        let r = common_resource(0, 2, 106); // r/N_CS = 1
        assert_eq!((r.prb_first, r.prb_second, r.initial_cs), (1, 104, 0));
        // r >= 8 swaps the hops
        let r = common_resource(1, 8, 106); // offset 0, CS {0,4,8}, (8-8)/3 = 0
        assert_eq!((r.prb_first, r.prb_second, r.initial_cs), (105, 0, 0));
        let r = common_resource(1, 12, 106);
        assert_eq!((r.prb_first, r.prb_second, r.initial_cs), (104, 1, 4 * (4 % 3) as u8 % 12));
        // index 15: offset = floor(N_BWP / 4)
        let r = common_resource(15, 0, 106);
        assert_eq!((r.format, r.first_symbol, r.n_symb, r.prb_first, r.prb_second), (1, 0, 14, 26, 106 - 1 - 26));
        // index 9: format 1, symbols 4..13, offset 2, CS {0,3,6,9}
        let r = common_resource(9, 5, 52);
        assert_eq!((r.format, r.first_symbol, r.n_symb, r.prb_first, r.initial_cs), (1, 4, 10, 2 + 1, 3));
        assert_eq!(r_pucch_common(7, 16, 2), 0 + 4); // floor(14/16) = 0, + 2 * 2
    }

    #[test]
    fn resource_set_and_format_selection() {
        let sets = vec![
            ResourceSet { id: 0, resources: (0..4).collect(), max_payload: None },
            ResourceSet { id: 1, resources: (4..8).collect(), max_payload: Some(20) },
            ResourceSet { id: 2, resources: (8..12).collect(), max_payload: Some(100) },
            ResourceSet { id: 3, resources: (12..16).collect(), max_payload: None },
        ];
        assert_eq!(select_resource_set(&sets, 1), Some(0));
        assert_eq!(select_resource_set(&sets, 2), Some(0));
        assert_eq!(select_resource_set(&sets, 3), Some(1));
        assert_eq!(select_resource_set(&sets, 20), Some(1));
        assert_eq!(select_resource_set(&sets, 21), Some(2));
        assert_eq!(select_resource_set(&sets, 101), Some(3));
        assert_eq!(select_resource_set(&sets, 1707), None);
        assert_eq!(select_format(2, 2, false), Some(0));
        assert_eq!(select_format(14, 1, false), Some(1));
        assert_eq!(select_format(2, 5, false), Some(2));
        assert_eq!(select_format(10, 5, false), Some(3));
        assert_eq!(select_format(10, 5, true), Some(4));
        assert_eq!(select_format(3, 1, false), None);
    }

    #[test]
    fn pri_indexing_and_big_set_formula() {
        for d in 0..8 {
            assert_eq!(dedicated_resource_index(8, 3, 16, d), d as usize);
        }
        // R = 32 resources: R/8 = 4 per PRI; r = floor(n_cce * 4 / N_cce) + 4 * delta
        assert_eq!(dedicated_resource_index(32, 8, 16, 0), 2);
        assert_eq!(dedicated_resource_index(32, 8, 16, 3), 2 + 12);
        // R = 11: R mod 8 = 3; delta < 3 uses ceil step, delta >= 3 adds the remainder
        assert_eq!(dedicated_resource_index(11, 0, 8, 2), 2 * 2);
        assert_eq!(dedicated_resource_index(11, 0, 8, 3), 3 * 1 + 3);
        // every PRI value of every CCE start stays inside the list
        for r in 9..=32usize {
            for n in 0..16u16 {
                for d in 0..8u8 {
                    assert!(dedicated_resource_index(r, n, 16, d) < r.max(8), "r={r} n={n} d={d}");
                }
            }
        }
    }

    #[test]
    fn sr_occasions_and_multiplexing_rules() {
        let sr = SrOccasion { period_slots: 10, offset: 3 };
        let hits: Vec<u32> = (0..40).filter(|&s| sr.is_occasion(s / 20, s % 20, 20)).collect();
        assert_eq!(hits, vec![3, 13, 23, 33]);
        assert_eq!(sr_with_harq(0, 0, true, 1), SrHarqAction::Format0OnHarqResource);
        assert_eq!(sr_with_harq(1, 1, true, 1), SrHarqAction::Format1OnSrResource);
        assert_eq!(sr_with_harq(1, 1, false, 1), SrHarqAction::OnlyHarq);
        assert_eq!(sr_with_harq(0, 1, true, 1), SrHarqAction::OnlyHarq);
        assert_eq!(sr_with_harq(1, 3, true, 3), SrHarqAction::AppendSrBits(2));
    }

    #[test]
    fn prb_count_for_multiplexed_uci() {
        // 30 bits + CRC11 on format 2, 2 symbols, maxCodeRate 0.25 (index 2), QPSK: 8 * 2 * 2 * 0.25 = 8 bits per PRB
        assert_eq!(n_prb_for_uci(41, 16, 2, 2, 2, 2), 6);
        // format 3 rounds up to 2^a 3^b 5^c: 7 PRBs is not allowed -> 8
        assert_eq!(n_prb_for_uci(12 * 12 * 2 / 4 * 7 - 5, 16, 3, 12, 2, 2), 8);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
