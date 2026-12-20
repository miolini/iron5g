//! PDCCH search-space sets, monitoring occasions, candidate placement,
//! blind-decoding budget and blind decoding (TS 38.213 V19.5.0 §10.1, TS 38.211
//! V19.5.0 §7.3.2.3, TS 38.212 V19.4.0 §7.3).
//!
//! The blind decoder works at the soft-bit level: a [`CceLlrSource`] supplies
//! the 108 channel LLRs of each CCE (positive favours bit 0, before
//! descrambling); CCE-to-REG de-mapping and channel estimation belong to the
//! receiver front end (`ControlResourceSet::cce_regs` gives the REG order).
//! Candidates are descrambled with their `(n_RNTI, n_ID)`, polar-decoded with
//! the CRC-aided SCL decoder and accepted only if a monitored RNTI's CRC
//! matches.

use super::dci::{decode_pdcch_dci_multi_rnti, PdcchAggregationLevel, DCI_SCL_LIST_SIZE};
use super::gold::gold_sequence;
use crate::coreset::ControlResourceSet;
use crate::prelude::*;

/// Aggregation levels in the order of the candidate-count array.
pub const AGGREGATION_LEVELS: [PdcchAggregationLevel; 5] = [
    PdcchAggregationLevel::One,
    PdcchAggregationLevel::Two,
    PdcchAggregationLevel::Four,
    PdcchAggregationLevel::Eight,
    PdcchAggregationLevel::Sixteen,
];

/// Common search space types (§10.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CssType {
    Type0,
    Type0A,
    Type1,
    Type2,
    Type3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchSpaceKind {
    Common(CssType),
    UeSpecific,
}

/// One `SearchSpace` (RRC) with the fields §10.1 uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchSpaceSet {
    /// `searchSpaceId` (0..=39).
    pub id: u8,
    pub coreset_id: u8,
    pub kind: SearchSpaceKind,
    /// `monitoringSlotPeriodicityAndOffset`: `k_s` slots and `o_s`.
    pub period_slots: u16,
    pub offset_slots: u16,
    /// `duration` `T_s` (consecutive slots, `< k_s`); 1 if absent.
    pub duration_slots: u16,
    /// `monitoringSymbolsWithinSlot`: bit `n` set = a CORESET instance starts
    /// at OFDM symbol `n` (note: RRC lists symbol 0 as the leftmost bit).
    pub symbol_mask: u16,
    /// `nrofCandidates` for aggregation levels 1, 2, 4, 8, 16.
    pub candidates: [u8; 5],
    /// Distinct DCI payload sizes decoded in this set (after alignment).
    pub dci_sizes: Vec<usize>,
    /// RNTIs whose CRC mask is accepted in this set.
    pub rntis: Vec<u16>,
}

impl SearchSpaceSet {
    pub fn is_common(&self) -> bool {
        matches!(self.kind, SearchSpaceKind::Common(_))
    }

    /// §10.1: monitoring occurs in a slot if
    /// `(n_f N_slot^frame + n_s - o_s) mod k_s < T_s`.
    pub fn monitored_in_slot(&self, frame: u16, slot_in_frame: u16, slots_per_frame: u16) -> bool {
        if self.period_slots == 0 {
            return false;
        }
        let absolute = i64::from(frame) * i64::from(slots_per_frame) + i64::from(slot_in_frame);
        let phase = (absolute - i64::from(self.offset_slots)).rem_euclid(i64::from(self.period_slots));
        phase < i64::from(self.duration_slots.max(1))
    }

    /// First symbols of the monitoring occasions inside a monitored slot.
    pub fn occasion_symbols(&self) -> Vec<u8> {
        (0..14u8).filter(|n| self.symbol_mask >> n & 1 == 1).collect()
    }
}

/// `A_p` for the UE-specific hash (§10.1): 39827, 39829, 39839 for
/// `p mod 3 = 0, 1, 2`.
fn hash_multiplier(coreset_id: u8) -> u32 {
    match coreset_id % 3 {
        0 => 39827,
        1 => 39829,
        _ => 39839,
    }
}

/// `Y_{p,n_s,f}` for a USS (`D = 65537`, `Y_{p,-1} = n_RNTI`); 0 for any CSS.
/// `slot_in_frame` is the slot number within the radio frame.
pub fn uss_hash_y(rnti: u16, coreset_id: u8, slot_in_frame: u16) -> u32 {
    let a = hash_multiplier(coreset_id);
    let mut y = u32::from(rnti);
    for _ in 0..=slot_in_frame {
        y = (u64::from(a) * u64::from(y) % 65537) as u32;
    }
    y
}

/// CCE indices of candidate `m` at aggregation level `l` (§10.1):
/// `L ((Y + floor(m N_CCE / (L M_max)) + n_CI) mod floor(N_CCE / L)) + i`.
/// `m_max` is `M_{s,max}^{(L)}`: the CSS candidate count itself, or the
/// maximum over `n_CI` for a USS.
pub fn candidate_cces(
    n_cce: u16,
    level: PdcchAggregationLevel,
    m_max: u8,
    m: u8,
    y: u32,
    n_ci: u32,
) -> Option<Vec<u16>> {
    let l = u32::from(level.cces());
    if m_max == 0 || m >= m_max || u32::from(n_cce) < l {
        return None;
    }
    let n = u32::from(n_cce);
    let groups = n / l;
    let start = l * ((y + u32::from(m) * n / (l * u32::from(m_max)) + n_ci) % groups);
    Some((0..l).map(|i| (start + i) as u16).collect())
}

/// Maximum monitored PDCCH candidates per slot, `M_PDCCH^{max,slot,mu}`
/// (TS 38.213 Table 10.1-2, single serving cell).
pub fn max_candidates_per_slot(mu: u8) -> Option<usize> {
    [44, 36, 22, 20].get(usize::from(mu)).copied()
}

/// Maximum non-overlapped CCEs per slot, `C_PDCCH^{max,slot,mu}`
/// (TS 38.213 Table 10.1-3, single serving cell).
pub fn max_non_overlapped_cces_per_slot(mu: u8) -> Option<usize> {
    [56, 56, 48, 32].get(usize::from(mu)).copied()
}

/// One monitored PDCCH candidate of a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedCandidate {
    pub search_space_id: u8,
    pub coreset_id: u8,
    pub first_symbol: u8,
    pub aggregation: PdcchAggregationLevel,
    pub candidate_index: u8,
    pub cces: Vec<u16>,
}

/// Slot context for planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotContext {
    pub mu: u8,
    /// Radio frame number `n_f` (only parity-independent arithmetic uses it).
    pub frame: u16,
    pub slot_in_frame: u16,
    pub cell_id: u16,
    /// C-RNTI for the UE-specific hash `Y` (`None`: no USS).
    pub c_rnti: Option<u16>,
}

impl SlotContext {
    pub fn slots_per_frame(&self) -> u16 {
        10 << self.mu
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotPlan {
    pub candidates: Vec<PlannedCandidate>,
    /// Counted candidates (duplicates of earlier ones are not counted).
    pub counted: usize,
    pub non_overlapped_cces: usize,
    /// USS ids that did not fit the budget (and all later USS).
    pub dropped_search_spaces: Vec<u8>,
    pub max_candidates: usize,
    pub max_cces: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    UnsupportedNumerology(u8),
    UnknownCoreset(u8),
    /// CSS alone exceed the per-slot budget (misconfiguration, §10.1).
    CssExceedsBudget { counted: usize, cces: usize },
    /// A USS exists but no C-RNTI is known for `Y`.
    MissingCrnti,
    /// Occasion would run past the end of the slot.
    OccasionOutsideSlot { first_symbol: u8, duration: u8 },
}

/// Scrambling identity of a set: `(n_RNTI, n_ID)` (TS 38.211 §7.3.2.3).
pub fn scrambling_identity(
    set: &SearchSpaceSet,
    coreset: &ControlResourceSet,
    cell_id: u16,
    c_rnti: Option<u16>,
) -> (u16, u16) {
    match (set.kind, coreset.dmrs_scrambling_id) {
        (SearchSpaceKind::UeSpecific, Some(id)) => (c_rnti.unwrap_or(0), id),
        (SearchSpaceKind::UeSpecific, None) => (0, cell_id),
        // Common search spaces use N_ID^cell, n_RNTI = 0 (the scrambling ID
        // applies to CSS only for MBS RNTIs, which are not modelled).
        (SearchSpaceKind::Common(_), _) => (0, cell_id),
    }
}

/// Build the monitored-candidate list for a slot and apply the §10.1 budget:
/// CSS first (all must fit), then USS in ascending set index until the next
/// set would exceed `M_PDCCH^{max,slot}` or `C_PDCCH^{max,slot}`.
pub fn plan_slot(
    sets: &[SearchSpaceSet],
    coresets: &[ControlResourceSet],
    ctx: &SlotContext,
) -> Result<SlotPlan, PlanError> {
    let max_m = max_candidates_per_slot(ctx.mu).ok_or(PlanError::UnsupportedNumerology(ctx.mu))?;
    let max_c = max_non_overlapped_cces_per_slot(ctx.mu).ok_or(PlanError::UnsupportedNumerology(ctx.mu))?;
    let mut order: Vec<&SearchSpaceSet> = sets.iter().collect();
    order.sort_by_key(|s| (!s.is_common() as u8, s.id));

    struct Seen {
        key: (u8, u8, Vec<u16>, u16, u16),
        sizes: Vec<usize>,
    }
    let mut seen: Vec<Seen> = Vec::new();
    let mut candidates: Vec<PlannedCandidate> = Vec::new();
    let mut counted = 0usize;
    let mut cce_set: Vec<(u8, u8, u16)> = Vec::new();
    let mut dropped = Vec::new();
    let mut uss_closed = false;

    for set in order {
        if !set.monitored_in_slot(ctx.frame, ctx.slot_in_frame, ctx.slots_per_frame()) {
            continue;
        }
        if uss_closed && !set.is_common() {
            dropped.push(set.id);
            continue;
        }
        let coreset = coresets
            .iter()
            .find(|c| c.id == set.coreset_id)
            .ok_or(PlanError::UnknownCoreset(set.coreset_id))?;
        let y = if set.is_common() {
            0
        } else {
            let rnti = ctx.c_rnti.ok_or(PlanError::MissingCrnti)?;
            uss_hash_y(rnti, coreset.id, ctx.slot_in_frame)
        };
        let (n_rnti, n_id) = scrambling_identity(set, coreset, ctx.cell_id, ctx.c_rnti);
        // Tentatively build this set's candidates, then test the budget.
        let mut set_candidates: Vec<PlannedCandidate> = Vec::new();
        let mut set_counted = 0usize;
        let mut set_seen: Vec<Seen> = Vec::new();
        let mut set_cces: Vec<(u8, u8, u16)> = cce_set.clone();
        for first_symbol in set.occasion_symbols() {
            if first_symbol + coreset.duration > 14 {
                return Err(PlanError::OccasionOutsideSlot { first_symbol, duration: coreset.duration });
            }
            for (li, &level) in AGGREGATION_LEVELS.iter().enumerate() {
                let m_max = set.candidates[li];
                for m in 0..m_max {
                    let Some(cces) = candidate_cces(coreset.cce_count(), level, m_max, m, y, 0) else {
                        continue;
                    };
                    let key = (coreset.id, first_symbol, cces.clone(), n_rnti, n_id);
                    let duplicate = seen
                        .iter()
                        .chain(set_seen.iter())
                        .any(|s| s.key == key && s.sizes == set.dci_sizes);
                    for &c in &cces {
                        let t = (coreset.id, first_symbol, c);
                        if !set_cces.contains(&t) {
                            set_cces.push(t);
                        }
                    }
                    set_seen.push(Seen { key, sizes: set.dci_sizes.clone() });
                    if !duplicate {
                        set_counted += 1;
                    }
                    set_candidates.push(PlannedCandidate {
                        search_space_id: set.id,
                        coreset_id: coreset.id,
                        first_symbol,
                        aggregation: level,
                        candidate_index: m,
                        cces,
                    });
                }
            }
        }
        let fits = counted + set_counted <= max_m && set_cces.len() <= max_c;
        if fits {
            counted += set_counted;
            cce_set = set_cces;
            seen.extend(set_seen);
            candidates.extend(set_candidates);
        } else if set.is_common() {
            return Err(PlanError::CssExceedsBudget {
                counted: counted + set_counted,
                cces: set_cces.len(),
            });
        } else {
            // while-loop of the §10.1 pseudo-code stops at the first USS that
            // does not fit; later USS are not allocated either.
            dropped.push(set.id);
            uss_closed = true;
        }
    }
    Ok(SlotPlan {
        candidates,
        counted,
        non_overlapped_cces: cce_set.len(),
        dropped_search_spaces: dropped,
        max_candidates: max_m,
        max_cces: max_c,
    })
}

/// Soft channel bits of CCEs (positive LLR favours 0, **not** descrambled).
pub trait CceLlrSource {
    /// 108 LLRs of CCE `cce` of the CORESET instance starting at `first_symbol`.
    fn cce_llrs(&self, coreset_id: u8, first_symbol: u8, cce: u16) -> Option<Vec<f64>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindDecodeHit {
    pub search_space_id: u8,
    pub coreset_id: u8,
    pub first_symbol: u8,
    pub aggregation: PdcchAggregationLevel,
    pub candidate_index: u8,
    pub rnti: u16,
    pub dci_size: usize,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BlindDecodeReport {
    pub hits: Vec<BlindDecodeHit>,
    /// Polar SCL decodes performed (candidates x distinct DCI sizes).
    pub polar_decodes: usize,
}

/// Blind-decode every planned candidate (`list` = SCL list size, `1..=8`).
/// Candidates whose CCE soft bits are unavailable are skipped.
pub fn blind_decode_slot(
    plan: &SlotPlan,
    sets: &[SearchSpaceSet],
    coresets: &[ControlResourceSet],
    ctx: &SlotContext,
    source: &dyn CceLlrSource,
    list: usize,
) -> BlindDecodeReport {
    let mut report = BlindDecodeReport::default();
    for cand in &plan.candidates {
        let (Some(set), Some(coreset)) = (
            sets.iter().find(|s| s.id == cand.search_space_id),
            coresets.iter().find(|c| c.id == cand.coreset_id),
        ) else {
            continue;
        };
        let mut llrs: Vec<f64> = Vec::with_capacity(cand.cces.len() * 108);
        let mut complete = true;
        for &cce in &cand.cces {
            match source.cce_llrs(cand.coreset_id, cand.first_symbol, cce) {
                Some(v) if v.len() == 108 => llrs.extend(v),
                _ => {
                    complete = false;
                    break;
                }
            }
        }
        if !complete {
            continue;
        }
        let (n_rnti, n_id) = scrambling_identity(set, coreset, ctx.cell_id, ctx.c_rnti);
        let c_init = ((u32::from(n_rnti) << 16) + u32::from(n_id)) % (1 << 31);
        let Ok(seq) = gold_sequence(c_init, llrs.len()) else {
            continue;
        };
        for (llr, &c) in llrs.iter_mut().zip(seq.iter()) {
            if c == 1 {
                *llr = -*llr;
            }
        }
        for &size in &set.dci_sizes {
            if size + 24 > llrs.len() * 2 {
                continue; // K > 2E is meaningless; also avoids n > nmax edge cases
            }
            report.polar_decodes += 1;
            if let Ok(Some((rnti, payload))) =
                decode_pdcch_dci_multi_rnti(&llrs, size, &set.rntis, list)
            {
                // The same DCI is also decodable from candidates that share CCEs
                // with the transmitted one (a larger-AL codeword is a repetition
                // of the smaller one). Keep one hit per (RNTI, size, payload,
                // CORESET instance): the largest aggregation level.
                let new_hit = BlindDecodeHit {
                    search_space_id: cand.search_space_id,
                    coreset_id: cand.coreset_id,
                    first_symbol: cand.first_symbol,
                    aggregation: cand.aggregation,
                    candidate_index: cand.candidate_index,
                    rnti,
                    dci_size: size,
                    payload,
                };
                match report.hits.iter_mut().find(|h| {
                    h.rnti == new_hit.rnti
                        && h.dci_size == new_hit.dci_size
                        && h.payload == new_hit.payload
                        && h.coreset_id == new_hit.coreset_id
                        && h.first_symbol == new_hit.first_symbol
                }) {
                    Some(existing) => {
                        if new_hit.aggregation.cces() > existing.aggregation.cces() {
                            *existing = new_hit;
                        }
                    }
                    None => report.hits.push(new_hit),
                }
            }
        }
    }
    report
}

/// Default SCL list size used by [`blind_decode_slot`] callers.
pub const DEFAULT_LIST: usize = DCI_SCL_LIST_SIZE;

// ---------------------------------------------------------------------------
// Paging frame / occasion arithmetic (TS 38.304 V19.3.0 §7.1)
// ---------------------------------------------------------------------------

/// `true` if radio frame `sfn` is a paging frame:
/// `(SFN + PF_offset) mod T = (T div N) (UE_ID mod N)`.
pub fn is_paging_frame(sfn: u32, pf_offset: u32, t_frames: u32, n: u32, ue_id: u32) -> bool {
    if t_frames == 0 || n == 0 {
        return false;
    }
    (sfn + pf_offset) % t_frames == (t_frames / n) * (ue_id % n)
}

/// `i_s = floor(UE_ID / N) mod N_s`.
pub fn paging_occasion_index(ue_id: u32, n: u32, ns: u32) -> u32 {
    if n == 0 || ns == 0 {
        return 0;
    }
    (ue_id / n) % ns
}

/// For `pagingSearchSpace != 0`: the (`i_s + 1`)-th PO is `S * X` consecutive
/// PDCCH monitoring occasions starting at occasion number
/// `firstPDCCH-MonitoringOccasionOfPO[i_s]` if configured, else `i_s * S * X`
/// (occasions counted from the first paging occasion of the PF, skipping those
/// overlapping UL symbols).
pub fn paging_occasion_range(
    i_s: u32,
    ssb_count: u32,
    occasions_per_ssb: u32,
    first_occasion_of_po: Option<&[u32]>,
) -> (u32, u32) {
    let len = ssb_count * occasions_per_ssb.max(1);
    let start = first_occasion_of_po
        .and_then(|v| v.get(i_s as usize).copied())
        .unwrap_or(i_s * len);
    (start, len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coreset::{CceRegMapping, PrecoderGranularity};

    fn coreset(id: u8, groups: usize, duration: u8) -> ControlResourceSet {
        ControlResourceSet {
            id,
            rb_groups: vec![true; groups],
            first_rb: 0,
            duration,
            mapping: CceRegMapping::Interleaved { reg_bundle_size: 6, interleaver_size: 2, shift_index: None },
            precoder_granularity: PrecoderGranularity::SameAsRegBundle,
            dmrs_scrambling_id: None,
        }
    }

    fn set(id: u8, cs: u8, kind: SearchSpaceKind, cand: [u8; 5], sizes: &[usize]) -> SearchSpaceSet {
        SearchSpaceSet {
            id,
            coreset_id: cs,
            kind,
            period_slots: 1,
            offset_slots: 0,
            duration_slots: 1,
            symbol_mask: 1,
            candidates: cand,
            dci_sizes: sizes.to_vec(),
            rntis: vec![],
        }
    }

    #[test]
    fn monitoring_occasion_rule_period_offset_duration() {
        let mut s = set(2, 1, SearchSpaceKind::UeSpecific, [1, 0, 0, 0, 0], &[40]);
        s.period_slots = 10;
        s.offset_slots = 3;
        s.duration_slots = 2;
        // mu = 1: 20 slots per frame. Slots 3,4,13,14 of frame 0; 23,24 -> frame 1 slots 3,4.
        let hits: Vec<u16> = (0..20).filter(|&n| s.monitored_in_slot(0, n, 20)).collect();
        assert_eq!(hits, vec![3, 4, 13, 14]);
        assert!(s.monitored_in_slot(1, 3, 20));
        assert!(!s.monitored_in_slot(1, 5, 20));
        s.symbol_mask = 0b00_0000_1000_0001;
        assert_eq!(s.occasion_symbols(), vec![0, 7]);
    }

    #[test]
    fn uss_hash_follows_the_recurrence() {
        // Y_{p,-1} = RNTI; Y_{p,n} = (A_p Y_{p,n-1}) mod 65537.
        let rnti = 0x4601u16;
        let y0 = (39827u64 * u64::from(rnti) % 65537) as u32;
        assert_eq!(uss_hash_y(rnti, 3, 0), y0); // p mod 3 = 0
        let y1 = (39827u64 * u64::from(y0) % 65537) as u32;
        assert_eq!(uss_hash_y(rnti, 6, 1), y1);
        assert_eq!(uss_hash_y(rnti, 1, 0), (39829u64 * u64::from(rnti) % 65537) as u32);
        assert_eq!(uss_hash_y(rnti, 2, 0), (39839u64 * u64::from(rnti) % 65537) as u32);
    }

    #[test]
    fn candidate_cce_formula() {
        use PdcchAggregationLevel::*;
        // CSS (Y=0), N_CCE=24, L=4, M=4: starts 4*floor(m*24/16) mod 6 -> m=0:0, 1:1->4, 2:3->12, 3:4->16.
        let starts: Vec<u16> = (0..4)
            .map(|m| candidate_cces(24, Four, 4, m, 0, 0).unwrap()[0])
            .collect();
        assert_eq!(starts, vec![0, 4, 12, 16]);
        assert_eq!(candidate_cces(24, Four, 4, 2, 0, 0).unwrap(), vec![12, 13, 14, 15]);
        // Hash shifts the start modulo floor(N/L).
        assert_eq!(candidate_cces(24, Four, 1, 0, 7, 0).unwrap()[0], 4 * (7 % 6));
        assert!(candidate_cces(3, Four, 1, 0, 0, 0).is_none());
        assert!(candidate_cces(24, Four, 4, 4, 0, 0).is_none());
    }

    #[test]
    fn budget_tables_match_table_10_1_2_and_10_1_3() {
        assert_eq!(max_candidates_per_slot(0), Some(44));
        assert_eq!(max_candidates_per_slot(1), Some(36));
        assert_eq!(max_candidates_per_slot(2), Some(22));
        assert_eq!(max_candidates_per_slot(3), Some(20));
        assert_eq!(max_non_overlapped_cces_per_slot(0), Some(56));
        assert_eq!(max_non_overlapped_cces_per_slot(2), Some(48));
        assert_eq!(max_non_overlapped_cces_per_slot(3), Some(32));
        assert_eq!(max_candidates_per_slot(4), None);
    }

    #[test]
    fn identical_candidates_with_same_size_are_counted_once() {
        let cs = [coreset(1, 8, 1)]; // 48 RB, 8 CCEs
        let a = set(1, 1, SearchSpaceKind::Common(CssType::Type3), [0, 0, 2, 0, 0], &[40]);
        let b = set(2, 1, SearchSpaceKind::Common(CssType::Type3), [0, 0, 2, 0, 0], &[40]);
        let c = set(3, 1, SearchSpaceKind::Common(CssType::Type3), [0, 0, 2, 0, 0], &[41]);
        let ctx = SlotContext { mu: 0, frame: 0, slot_in_frame: 0, cell_id: 7, c_rnti: Some(0x1234) };
        let plan = plan_slot(&[a.clone(), b], &cs, &ctx).unwrap();
        assert_eq!(plan.candidates.len(), 4);
        assert_eq!(plan.counted, 2); // set 2 duplicates set 1 (same CCEs, scrambling, size)
        let plan = plan_slot(&[a, c], &cs, &ctx).unwrap();
        assert_eq!(plan.counted, 4); // different DCI size: both counted
        assert_eq!(plan.non_overlapped_cces, 8);
    }

    #[test]
    fn uss_beyond_the_budget_is_dropped_in_index_order() {
        let cs = [coreset(1, 16, 2)]; // 96 RB x 2 = 32 CCEs
        let css = set(1, 1, SearchSpaceKind::Common(CssType::Type3), [0, 0, 0, 2, 2], &[40]);
        // Each USS: 20 candidates at distinct hashes -> two fit (4 + 20 + 20 = 44), third dropped.
        let u = |id| set(id, 1, SearchSpaceKind::UeSpecific, [10, 10, 0, 0, 0], &[41 + id as usize]);
        let ctx = SlotContext { mu: 0, frame: 0, slot_in_frame: 0, cell_id: 7, c_rnti: Some(0x1234) };
        let plan = plan_slot(&[u(5), css, u(3), u(4)], &cs, &ctx).unwrap();
        assert!(plan.counted <= 44);
        assert!(plan.counted >= 24); // CSS 4 + USS 3 (20) at least
        assert!(!plan.dropped_search_spaces.is_empty());
        // Ascending index: the dropped set is the highest-index one(s).
        assert_eq!(*plan.dropped_search_spaces.last().unwrap(), 5);
        // CSS overflow is an error: 3 sets x 20 > 44.
        let big = |id| set(id, 1, SearchSpaceKind::Common(CssType::Type3), [10, 10, 0, 0, 0], &[40 + id as usize]);
        assert!(matches!(
            plan_slot(&[big(1), big(2), big(3)], &cs, &ctx),
            Err(PlanError::CssExceedsBudget { .. })
        ));
        assert_eq!(
            plan_slot(&[u(3)], &cs, &SlotContext { c_rnti: None, ..ctx }),
            Err(PlanError::MissingCrnti)
        );
    }

    #[test]
    fn paging_arithmetic() {
        // T=32 frames, N=8, UE_ID=13: PF where (SFN + off) mod 32 = 4 * 5 = 20.
        assert!(is_paging_frame(20, 0, 32, 8, 13));
        assert!(!is_paging_frame(21, 0, 32, 8, 13));
        assert!(is_paging_frame(19, 1, 32, 8, 13));
        assert_eq!(paging_occasion_index(13, 8, 2), 1); // floor(13/8)=1 mod 2
        assert_eq!(paging_occasion_range(1, 4, 1, None), (4, 4));
        assert_eq!(paging_occasion_range(1, 4, 2, Some(&[0, 9])), (9, 8));
    }

    // ---------------------------------------------------------------------
    // Blind decoding in noise (WP-04 acceptance: 44 candidates, 2 dB SNR)
    // ---------------------------------------------------------------------

    use crate::phy::dci::{encode_pdcch_dci, PdcchAggregationLevel as Al};
    use crate::phy::gold::gold_sequence as gold;

    const CELL_ID: u16 = 417;
    const C_RNTI: u16 = 0x4601;
    const SI_RNTI: u16 = 0xFFFF;

    /// 44-candidate mu = 0 configuration: Table 10.1-2 maximum for 15 kHz.
    /// CORESET 1 (96 RB x 2 = 32 CCEs) carries a Type3 CSS (7 candidates, size
    /// 39) and a USS (30 candidates, size 41); CORESET 2 (72 RB x 2 = 24 CCEs)
    /// carries a USS with 7 AL1 candidates. 44 counted candidates, at most
    /// 56 non-overlapped CCEs.
    fn config_44() -> (Vec<SearchSpaceSet>, Vec<ControlResourceSet>) {
        let cs = vec![coreset(1, 16, 2), coreset(2, 12, 2)];
        let mut css = set(1, 1, SearchSpaceKind::Common(CssType::Type3), [0, 0, 4, 2, 1], &[39]);
        css.rntis = vec![SI_RNTI];
        let mut uss_a = set(2, 1, SearchSpaceKind::UeSpecific, [8, 8, 8, 4, 2], &[41]);
        uss_a.rntis = vec![C_RNTI];
        let mut uss_b = set(3, 2, SearchSpaceKind::UeSpecific, [7, 0, 0, 0, 0], &[41]);
        uss_b.rntis = vec![C_RNTI];
        (vec![css, uss_a, uss_b], cs)
    }

    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn uniform(&mut self) -> f64 {
            ((self.next() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
        }
        fn gaussian(&mut self) -> f64 {
            let (u1, u2) = (self.uniform(), self.uniform());
            (-2.0 * u1.ln()).sqrt() * (core::f64::consts::TAU * u2).cos()
        }
    }

    /// AWGN channel at `Es/N0 = snr_db` per QPSK symbol (unit symbol energy,
    /// amplitude 1/sqrt(2) per dimension, noise variance N0/2 per dimension).
    struct AwgnSource {
        seed: u64,
        sigma2: f64,
        /// (coreset, first_symbol, cce) -> scrambled coded bits of that CCE.
        tx: Vec<(u8, u8, u16, Vec<u8>)>,
    }

    impl CceLlrSource for AwgnSource {
        fn cce_llrs(&self, coreset_id: u8, first_symbol: u8, cce: u16) -> Option<Vec<f64>> {
            let mut rng = XorShift(
                self.seed
                    ^ (u64::from(coreset_id) << 40)
                    ^ (u64::from(first_symbol) << 32)
                    ^ (u64::from(cce) << 8)
                    ^ 0x9E37_79B9_7F4A_7C15,
            );
            for _ in 0..4 {
                rng.next();
            }
            let a = core::f64::consts::FRAC_1_SQRT_2;
            let sent = self
                .tx
                .iter()
                .find(|(c, s, k, _)| (*c, *s, *k) == (coreset_id, first_symbol, cce))
                .map(|t| &t.3);
            Some(
                (0..108)
                    .map(|i| {
                        let x = sent.map_or(0.0, |b| a * (1.0 - 2.0 * f64::from(b[i])));
                        let y = x + self.sigma2.sqrt() * rng.gaussian();
                        2.0 * a * y / self.sigma2
                    })
                    .collect(),
            )
        }
    }

    /// Transmit one DCI on `cand` and run the blind decoder; returns the hits.
    fn run_trial(
        sets: &[SearchSpaceSet],
        coresets: &[ControlResourceSet],
        plan: &SlotPlan,
        cand_index: usize,
        payload: &[u8],
        rnti: u16,
        snr_db: f64,
        seed: u64,
    ) -> BlindDecodeReport {
        let cand = &plan.candidates[cand_index];
        let ctx = SlotContext { mu: 0, frame: 0, slot_in_frame: 0, cell_id: CELL_ID, c_rnti: Some(C_RNTI) };
        let enc = encode_pdcch_dci(payload, rnti, cand.aggregation).unwrap();
        let seq = gold(u32::from(CELL_ID), enc.rate_matched_bits.len()).unwrap();
        let scr: Vec<u8> = enc.rate_matched_bits.iter().zip(&seq).map(|(a, b)| a ^ b).collect();
        let tx = cand
            .cces
            .iter()
            .enumerate()
            .map(|(i, &cce)| (cand.coreset_id, cand.first_symbol, cce, scr[i * 108..(i + 1) * 108].to_vec()))
            .collect();
        let n0 = 10f64.powf(-snr_db / 10.0);
        let source = AwgnSource { seed, sigma2: n0 / 2.0, tx };
        blind_decode_slot(plan, sets, coresets, &ctx, &source, DEFAULT_LIST)
    }

    fn plan_44() -> (Vec<SearchSpaceSet>, Vec<ControlResourceSet>, SlotPlan) {
        let (sets, cs) = config_44();
        let ctx = SlotContext { mu: 0, frame: 0, slot_in_frame: 0, cell_id: CELL_ID, c_rnti: Some(C_RNTI) };
        let plan = plan_slot(&sets, &cs, &ctx).unwrap();
        (sets, cs, plan)
    }

    #[test]
    fn the_44_candidate_configuration_fills_the_mu0_budget_exactly() {
        let (_, _, plan) = plan_44();
        assert_eq!(plan.candidates.len(), 44);
        assert_eq!(plan.counted, 44);
        assert_eq!(plan.max_candidates, 44);
        assert!(plan.non_overlapped_cces <= 56, "{}", plan.non_overlapped_cces);
        assert!(plan.dropped_search_spaces.is_empty());
    }

    #[test]
    fn blind_decode_finds_the_right_candidate_among_44_at_2_db() {
        let (sets, cs, plan) = plan_44();
        // A USS candidate at AL4 and one at AL16 (CSS, SI-RNTI), both at 2 dB.
        let mut rng = XorShift(0xD1CE);
        for (set_id, al, size, rnti) in [(2u8, Al::Four, 41usize, C_RNTI), (1, Al::Sixteen, 39, SI_RNTI)] {
            let idx = plan
                .candidates
                .iter()
                .position(|c| c.search_space_id == set_id && c.aggregation == al && c.candidate_index == 0)
                .unwrap();
            for trial in 0..6u64 {
                let payload: Vec<u8> = (0..size).map(|_| (rng.next() & 1) as u8).collect();
                let report = run_trial(&sets, &cs, &plan, idx, &payload, rnti, 2.0, 1000 + trial);
                assert_eq!(report.hits.len(), 1, "set {set_id} {al:?} trial {trial}: {:?}", report.hits.len());
                let hit = &report.hits[0];
                assert_eq!((hit.search_space_id, hit.aggregation, hit.candidate_index), (set_id, al, 0));
                assert_eq!(hit.rnti, rnti);
                assert_eq!(hit.payload, payload);
                // 44 candidates, one decode per (candidate, size).
                assert_eq!(report.polar_decodes, 44);
            }
        }
    }

    #[test]
    fn noise_only_slot_has_no_false_alarms() {
        let (sets, cs, plan) = plan_44();
        let ctx = SlotContext { mu: 0, frame: 0, slot_in_frame: 0, cell_id: CELL_ID, c_rnti: Some(C_RNTI) };
        for seed in 0..4u64 {
            let source = AwgnSource { seed: 77 + seed, sigma2: 10f64.powf(-0.2) / 2.0, tx: vec![] };
            let report = blind_decode_slot(&plan, &sets, &cs, &ctx, &source, DEFAULT_LIST);
            assert!(report.hits.is_empty(), "false alarm {:?}", report.hits);
        }
    }

    /// Monte-Carlo BLER / false-alarm study behind docs/5g-conformance.md
    /// (release mode: `cargo test -p sw-nr --release --lib bler_study --
    /// --ignored --nocapture`).
    #[test]
    #[ignore]
    fn bler_study_at_2_db() {
        let (sets, cs, plan) = plan_44();
        let trials: u64 = std::env::var("WP04_TRIALS").ok().and_then(|v| v.parse().ok()).unwrap_or(200);
        let mut rng = XorShift(0xB1E4);
        for al in [Al::One, Al::Two, Al::Four, Al::Eight, Al::Sixteen] {
            let idx = plan
                .candidates
                .iter()
                .position(|c| c.search_space_id == 2 && c.aggregation == al && c.candidate_index == 0)
                .unwrap();
            let (mut miss, mut false_alarm) = (0u64, 0u64);
            for t in 0..trials {
                let payload: Vec<u8> = (0..41).map(|_| (rng.next() & 1) as u8).collect();
                let report = run_trial(&sets, &cs, &plan, idx, &payload, C_RNTI, 2.0, 50_000 + t);
                // Correct = the transmitted DCI is reported (possibly at a larger
                // aggregation level that shares its CCEs); anything else with a
                // valid CRC is a false alarm.
                if !report.hits.iter().any(|h| h.payload == payload && h.rnti == C_RNTI) {
                    miss += 1;
                }
                false_alarm += report.hits.iter().filter(|h| h.payload != payload).count() as u64;
            }
            println!(
                "AL{:>2}: trials {trials} BLER {:.4} ({} misses) false alarms {}",
                al.cces(),
                miss as f64 / trials as f64,
                miss,
                false_alarm
            );
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
