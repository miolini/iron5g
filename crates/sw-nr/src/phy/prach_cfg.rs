//! PRACH time/frequency resources and SS/PBCH-block-to-occasion association.
//!
//! * TS 38.211 6.3.3.2 and 5.3.2: `prach-ConfigurationIndex` (Tables 6.3.3.2-2/-3/-4, all rows,
//!   generated from the specification text into `prach_tables.rs`), the occasions of a frame,
//!   `N_RB^RA` and `k_bar` (Table 6.3.3.2-1), the first PRB of each frequency-multiplexed occasion.
//! * TS 38.213 8.1: valid occasions (TDD symbol rules, `N_gap` of Table 8.1-2), the
//!   `ssb-perRACH-OccasionAndCB-PreamblesPerSSB` mapping (N SSBs per occasion or 1/N occasions per
//!   SSB, consecutive preamble blocks), mapping cycles and the association period of Table 8.1-1.
//! * RA-RNTI / MsgB-RNTI of the occasion (TS 38.321 5.1.3, 5.1.3a) via `crate::ra_proc`.

use super::prach_seq::PrachFormat;
use super::prach_tables as t;
use crate::ra_proc::{msgb_rnti, ra_rnti};

/// Which of Tables 6.3.3.2-2/-3/-4 applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PrachBand {
    /// FR1 paired spectrum / supplementary uplink (Table 6.3.3.2-2).
    Fr1Paired,
    /// FR1 unpaired spectrum (Table 6.3.3.2-3).
    Fr1Unpaired,
    /// FR2 unpaired spectrum and FR2-NTN paired spectrum (Table 6.3.3.2-4), 60 kHz slot numbering.
    Fr2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrachCfgError {
    ConfigIndexOutOfRange(u16),
    /// Unsupported (`L_RA`, `Delta f_RA`, `Delta f`) combination of Table 6.3.3.2-1.
    NoResourceBlockEntry,
    InvalidMapping(&'static str),
    /// Not all transmitted SSBs map to occasions within the largest association period.
    AssociationPeriodTooShort,
}

pub fn config_row(band: PrachBand, index: u16) -> Result<&'static t::CfgRow, PrachCfgError> {
    let tab: &'static [t::CfgRow] = match band {
        PrachBand::Fr1Paired => &t::CFG_FR1_PAIRED,
        PrachBand::Fr1Unpaired => &t::CFG_FR1_UNPAIRED,
        PrachBand::Fr2 => &t::CFG_FR2,
    };
    tab.get(usize::from(index)).ok_or(PrachCfgError::ConfigIndexOutOfRange(index))
}

pub use t::CfgRow;

/// `N_RB^RA` and `k_bar` of Table 6.3.3.2-1.
pub fn rb_allocation(l_ra: u16, delta_f_ra_hz: u32, delta_f_pusch_khz: u16) -> Result<(u16, u16), PrachCfgError> {
    t::K_TABLE
        .iter()
        .find(|r| r.0 == l_ra && r.1 == delta_f_ra_hz && r.2 == delta_f_pusch_khz)
        .map(|r| (r.3, r.4))
        .ok_or(PrachCfgError::NoResourceBlockEntry)
}

/// First PRB of frequency occasion `n_ra` (5.3.2: `n_start + n_ra * N_RB^RA`, relative to the BWP).
pub fn first_prb(msg1_frequency_start: u16, n_ra: u8, n_rb_ra: u16) -> u16 {
    msg1_frequency_start + u16::from(n_ra) * n_rb_ra
}

/// One PRACH occasion in time, within one system frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Occasion {
    pub sfn: u16,
    /// Slot of the first symbol in the frame, numerology `mu` of `Delta f_RA` (0 for long formats).
    pub slot: u16,
    /// First OFDM symbol in the slot (`s_id`).
    pub start_symbol: u8,
    /// Time-domain occasion index within the slot (`n_t^RA`).
    pub n_t: u8,
    pub format: PrachFormat,
    pub mu: u8,
}

impl Occasion {
    /// `RA-RNTI` for frequency occasion `f_id` and carrier (TS 38.321 5.1.3).
    pub fn ra_rnti(&self, f_id: u8, ul_carrier: u8) -> Option<u16> {
        ra_rnti(self.start_symbol, self.slot_for_rnti(), f_id, ul_carrier)
    }

    /// `MsgB-RNTI` (TS 38.321 5.1.3a).
    pub fn msgb_rnti(&self, f_id: u8, ul_carrier: u8) -> Option<u16> {
        msgb_rnti(self.start_symbol, self.slot_for_rnti(), f_id, ul_carrier)
    }

    fn slot_for_rnti(&self) -> u8 {
        // t_id < 80 for mu = 0..3 within a 10 ms frame (80 slots at 120 kHz)
        self.slot as u8
    }
}

/// Numerology of `Delta f_RA` for the slot numbering of `Occasion::slot`.
pub fn mu_of_delta_f_ra(delta_f_ra_hz: u32) -> u8 {
    match delta_f_ra_hz {
        15_000 => 0,
        30_000 => 1,
        60_000 => 2,
        120_000 => 3,
        _ => 0, // 1.25 / 5 kHz: mu = 0 is assumed (5.3.2)
    }
}

/// All PRACH occasions in system frame `sfn`, ordered by slot then time index (frequency index is
/// the caller's `n_RA` loop). `delta_f_ra_hz` selects `mu` for short formats. For the A/B formats
/// of a row the last occasion in a slot uses the B format (5.3.2).
pub fn occasions_in_frame(band: PrachBand, index: u16, delta_f_ra_hz: u32, sfn: u16) -> Result<Vec<Occasion>, PrachCfgError> {
    let row = config_row(band, index)?;
    let mut out = Vec::new();
    let y_hit = (0..8u8).any(|k| row.y_mask & (1 << k) != 0 && u16::from(row.x) != 0 && sfn % u16::from(row.x) == u16::from(k));
    if !y_hit {
        return Ok(out);
    }
    let long = row.format.is_long();
    let mu = if long { 0 } else { mu_of_delta_f_ra(delta_f_ra_hz) };
    for n in 0..64u16 {
        if row.subframes & (1 << n) == 0 {
            continue;
        }
        if long {
            out.push(Occasion { sfn, slot: n, start_symbol: row.start_symbol, n_t: 0, format: row.format, mu: 0 });
            continue;
        }
        // PRACH slots inside the table's subframe (FR1) or 60 kHz slot (FR2)
        let slots: Vec<u16> = if band == PrachBand::Fr2 {
            match mu {
                2 => vec![n],
                3 => {
                    if row.slots_per_subframe == 1 {
                        vec![2 * n + 1]
                    } else {
                        vec![2 * n, 2 * n + 1]
                    }
                }
                _ => return Err(PrachCfgError::InvalidMapping("FR2 tables need Delta f_RA of 60 or 120 kHz")),
            }
        } else {
            match mu {
                0 => vec![n],
                1 => {
                    if row.slots_per_subframe == 1 {
                        vec![2 * n + 1]
                    } else {
                        vec![2 * n, 2 * n + 1]
                    }
                }
                _ => return Err(PrachCfgError::InvalidMapping("FR1 tables need Delta f_RA of 15 or 30 kHz")),
            }
        };
        for slot in slots {
            for n_t in 0..row.n_t_slot {
                let sym = row.start_symbol + n_t * row.n_dur;
                let format = match row.format_b {
                    Some(b) if n_t == row.n_t_slot - 1 => b,
                    _ => row.format,
                };
                out.push(Occasion { sfn, slot, start_symbol: sym, n_t, format, mu });
            }
        }
    }
    Ok(out)
}

/// Symbol classes a UE sees from `tdd-UL-DL-ConfigurationCommon`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    Downlink,
    Flexible,
    Uplink,
}

/// `N_gap` of Table 8.1-2 for the preamble subcarrier spacing.
pub fn n_gap(delta_f_ra_hz: u32) -> u8 {
    match delta_f_ra_hz {
        1250 | 5000 => 0,
        480_000 => 8,
        960_000 => 16,
        _ => 2,
    }
}

/// Environment for the validity rules of TS 38.213 8.1 (unpaired spectrum).
pub struct TddEnv<'a> {
    /// `None`: paired spectrum / SUL (all occasions valid), `Some`: classify symbol `sym` of slot `slot`
    /// (numerology of the occasion) in frame `sfn`; `Some` with a function returning `Flexible` everywhere
    /// models "no tdd-UL-DL-ConfigurationCommon".
    pub classify: Option<&'a dyn Fn(u16, u16, u8) -> SymbolKind>,
    /// Bit mask of the symbols of slot `slot` in frame `sfn` that carry a transmitted SS/PBCH block.
    pub ssb_symbols: &'a dyn Fn(u16, u16) -> u16,
    pub tdd_config_provided: bool,
}

/// Is `occ` (spanning `n_dur` symbols, short formats; long formats are treated as one occasion of
/// the whole slot span, `n_dur_symbols` = symbols it occupies) valid per 8.1.
pub fn occasion_valid(env: &TddEnv, occ: &Occasion, n_dur_symbols: u8, delta_f_ra_hz: u32, format: PrachFormat) -> bool {
    let Some(classify) = env.classify else { return true };
    let gap = if format == PrachFormat::B4 { 0 } else { n_gap(delta_f_ra_hz) };
    let s = occ.start_symbol;
    let e = s + n_dur_symbols; // exclusive
    let ssb = (env.ssb_symbols)(occ.sfn, occ.slot);
    // does not precede (or overlap) a SS/PBCH block in the slot
    let ssb_at_or_after = (u32::from(ssb) >> s) != 0;
    // last SS/PBCH symbol before the occasion
    let last_ssb_before = (0..s).rev().find(|j| ssb & (1 << j) != 0);
    let after_ssb_gap = last_ssb_before.map_or(true, |j| s >= j + 1 + gap);
    if env.tdd_config_provided {
        let within_ul = (s..e).all(|j| classify(occ.sfn, occ.slot, j) == SymbolKind::Uplink);
        if within_ul {
            return true;
        }
        let only_ul_or_flex = (s..e).all(|j| classify(occ.sfn, occ.slot, j) != SymbolKind::Downlink);
        let last_dl_before = (0..s).rev().find(|j| classify(occ.sfn, occ.slot, *j) == SymbolKind::Downlink);
        let after_dl_gap = last_dl_before.map_or(true, |j| s >= j + 1 + gap);
        only_ul_or_flex && !ssb_at_or_after && after_ssb_gap && after_dl_gap
    } else {
        !ssb_at_or_after && after_ssb_gap
    }
}

// ---------------------------------------------------------------- SSB -> RO association

pub use crate::ra_proc::SsbPerRo;

/// One PRACH occasion of the association period: (frame offset in the AP, time occasion, frequency index).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RoId {
    /// Frame offset from the start of the association period.
    pub frame: u16,
    pub slot: u16,
    pub start_symbol: u8,
    pub n_t: u8,
    pub n_f: u8,
}

/// Preambles of one RO that belong to one SSB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RoSsb {
    pub ro: RoId,
    pub ssb: u8,
    /// First preamble index of this SSB in this RO.
    pub preamble_start: u8,
    pub preamble_count: u8,
    /// Index of the SSB-to-RO mapping cycle in the association period.
    pub cycle: u16,
}

/// The mapping of the transmitted SSB indices to the valid ROs of one association period.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SsbRoMap {
    pub association_period_frames: u16,
    pub period_multiple: u8,
    pub entries: Vec<RoSsb>,
    /// ROs of the period that are not mapped (partial last cycle) and so not used.
    pub unmapped_ros: usize,
}

impl SsbRoMap {
    /// Entries of SSB `ssb` in time order.
    pub fn for_ssb(&self, ssb: u8) -> Vec<RoSsb> {
        self.entries.iter().copied().filter(|e| e.ssb == ssb).collect()
    }

    /// SSB owning `preamble` in `ro` (None if the preamble is outside every SSB's block).
    pub fn ssb_of(&self, ro: &RoId, preamble: u8) -> Option<u8> {
        self.entries
            .iter()
            .find(|e| e.ro == *ro && preamble >= e.preamble_start && preamble < e.preamble_start + e.preamble_count)
            .map(|e| e.ssb)
    }
}

/// Mapping order of 8.1: within the association period first preamble index, then frequency index,
/// then time index within a slot, then slot. `ros` must already be filtered to valid occasions and
/// sorted that way (`order_ros`).
pub fn order_ros(ros: &mut [RoId]) {
    ros.sort_by_key(|r| (r.frame, r.slot, r.n_t, r.n_f));
}

/// Map `ssbs` (transmitted SSB indices in increasing order, `N_Tx^SSB` of them) to `ros_per_period`
/// ROs per PRACH configuration period. `ro_in_ap(k)` gives the ordered valid ROs of an association
/// period of `k` configuration periods. `config_period_frames` is `x` of the table row; `total_preambles`
/// is `totalNumberOfRA-Preambles` (64 when absent); `cb_per_ssb` the contention-based preambles per SSB
/// per RO (`R`). Table 8.1-1 gives the allowed period multiples.
pub fn map_ssb_to_ro(
    ssbs: &[u8],
    n: SsbPerRo,
    cb_per_ssb: u8,
    total_preambles: u8,
    config_period_frames: u16,
    ro_in_ap: &dyn Fn(u8) -> Vec<RoId>,
) -> Result<SsbRoMap, PrachCfgError> {
    if ssbs.is_empty() {
        return Err(PrachCfgError::InvalidMapping("no SS/PBCH block transmitted"));
    }
    if cb_per_ssb == 0 || n.den == 0 || n.num == 0 {
        return Err(PrachCfgError::InvalidMapping("N or R is zero"));
    }
    if n.num > 1 && n.den > 1 {
        return Err(PrachCfgError::InvalidMapping("N must be 1/k or k"));
    }
    let n_tx = ssbs.len();
    // ROs needed by one mapping cycle
    let ros_per_cycle = if n.den > 1 { n_tx * usize::from(n.den) } else { n_tx.div_ceil(usize::from(n.num)) };
    if n.num > 1 {
        if total_preambles % n.num != 0 {
            return Err(PrachCfgError::InvalidMapping("totalNumberOfRA-Preambles must be a multiple of N"));
        }
        if u16::from(cb_per_ssb) > u16::from(total_preambles / n.num) {
            return Err(PrachCfgError::InvalidMapping("R exceeds the preambles available per SSB"));
        }
    } else if cb_per_ssb > total_preambles {
        return Err(PrachCfgError::InvalidMapping("R exceeds totalNumberOfRA-Preambles"));
    }
    // allowed association period multiples by configuration period (Table 8.1-1)
    let allowed: &[u8] = match config_period_frames {
        1 => &[1, 2, 4, 8, 16],
        2 => &[1, 2, 4, 8],
        4 => &[1, 2, 4],
        8 => &[1, 2],
        16 => &[1],
        _ => return Err(PrachCfgError::InvalidMapping("configuration period must be 1, 2, 4, 8 or 16 frames")),
    };
    for &k in allowed {
        let ros = ro_in_ap(k);
        let cycles = ros.len() / ros_per_cycle;
        if cycles == 0 {
            continue;
        }
        let mut entries = Vec::new();
        for c in 0..cycles {
            let base = c * ros_per_cycle;
            if n.den > 1 {
                for (si, &ssb) in ssbs.iter().enumerate() {
                    for j in 0..usize::from(n.den) {
                        let ro = ros[base + si * usize::from(n.den) + j];
                        entries.push(RoSsb { ro, ssb, preamble_start: 0, preamble_count: cb_per_ssb, cycle: c as u16 });
                    }
                }
            } else {
                let per = usize::from(n.num);
                let stride = total_preambles / n.num;
                for (si, &ssb) in ssbs.iter().enumerate() {
                    let ro = ros[base + si / per];
                    let slot_in_ro = (si % per) as u8;
                    entries.push(RoSsb { ro, ssb, preamble_start: slot_in_ro * stride, preamble_count: cb_per_ssb, cycle: c as u16 });
                }
            }
        }
        entries.sort_by_key(|e| (e.ro.frame, e.ro.slot, e.ro.n_t, e.ro.n_f, e.preamble_start));
        return Ok(SsbRoMap {
            association_period_frames: config_period_frames * u16::from(k),
            period_multiple: k,
            entries,
            unmapped_ros: ros.len() - cycles * ros_per_cycle,
        });
    }
    Err(PrachCfgError::AssociationPeriodTooShort)
}

/// Build the ordered valid ROs of an association period of `k` configuration periods (`k * x` frames
/// from frame 0) for a table row, `msg1_fdm` frequency occasions and a validity predicate.
pub fn ros_of_association_period(
    band: PrachBand,
    index: u16,
    delta_f_ra_hz: u32,
    msg1_fdm: u8,
    k: u8,
    valid: &dyn Fn(&Occasion) -> bool,
) -> Result<Vec<RoId>, PrachCfgError> {
    let row = config_row(band, index)?;
    let frames = u16::from(row.x) * u16::from(k);
    let mut out = Vec::new();
    for f in 0..frames {
        for o in occasions_in_frame(band, index, delta_f_ra_hz, f)? {
            if !valid(&o) {
                continue;
            }
            for n_f in 0..msg1_fdm {
                out.push(RoId { frame: f, slot: o.slot, start_symbol: o.start_symbol, n_t: o.n_t, n_f });
            }
        }
    }
    order_ros(&mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rows_match_known_entries() {
        // Table 6.3.3.2-3 index 67 (A1, x=16, y=1, subframe 9, two slots, six two-symbol occasions)
        let r = config_row(PrachBand::Fr1Unpaired, 67).unwrap();
        assert_eq!((r.format, r.x, r.y_mask, r.subframes, r.start_symbol, r.slots_per_subframe, r.n_t_slot, r.n_dur), (PrachFormat::A1, 16, 2, 1 << 9, 0, 2, 6, 2));
        // Table 6.3.3.2-2 index 27: format 0, every subframe, x=1 y=0
        let r = config_row(PrachBand::Fr1Paired, 27).unwrap();
        assert_eq!((r.format, r.x, r.y_mask, r.subframes), (PrachFormat::F0, 1, 1, 0x3ff));
        // index 19: subframes 1 and 6
        assert_eq!(config_row(PrachBand::Fr1Paired, 19).unwrap().subframes, (1 << 1) | (1 << 6));
        // Table 6.3.3.2-4 index 28: A1, every slot 0..39 (0,1,2,...,39), start symbol 7, one slot, 3 occasions
        let r = config_row(PrachBand::Fr2, 28).unwrap();
        assert_eq!((r.format, r.subframes, r.start_symbol, r.n_t_slot), (PrachFormat::A1, (1u64 << 40) - 1, 7, 3));
        assert_eq!(config_row(PrachBand::Fr1Unpaired, 262).unwrap().format, PrachFormat::F0);
        assert!(config_row(PrachBand::Fr1Unpaired, 263).is_err());
        assert_eq!(t::CFG_FR1_PAIRED.len(), 256);
        assert_eq!(t::CFG_FR2.len(), 256);
        // y list {1,2}: Table 6.3.3.2-4 index 2
        assert_eq!(config_row(PrachBand::Fr2, 2).unwrap().y_mask, 0b110);
    }

    #[test]
    fn every_row_is_internally_consistent() {
        for band in [PrachBand::Fr1Paired, PrachBand::Fr1Unpaired, PrachBand::Fr2] {
            let n = match band {
                PrachBand::Fr1Unpaired => 263,
                _ => 256,
            };
            for i in 0..n {
                let r = config_row(band, i).unwrap();
                assert!(matches!(r.x, 1 | 2 | 4 | 8 | 16), "{band:?} {i}");
                assert!(r.y_mask != 0 && (u16::from(r.y_mask) >> r.x.min(8)) == 0, "{band:?} {i}");
                assert!(r.subframes != 0);
                if r.format.is_long() {
                    assert_eq!((r.n_t_slot, r.n_dur), (0, 0));
                } else {
                    assert!(r.n_t_slot > 0 && r.n_dur > 0, "{band:?} {i}");
                    // all occasions fit into the slot
                    assert!(r.start_symbol + r.n_t_slot * r.n_dur <= 14, "{band:?} {i}: {r:?}");
                }
                let limit = if band == PrachBand::Fr2 { 40 } else { 10 };
                assert!(r.subframes >> limit == 0, "{band:?} {i}");
            }
        }
    }

    #[test]
    fn occasions_of_config_67() {
        // SFN 1 matches x=16,y=1; subframe 9, 30 kHz: slots 18 and 19, 6 occasions each at symbols 0,2,..,10
        let o = occasions_in_frame(PrachBand::Fr1Unpaired, 67, 30_000, 1).unwrap();
        assert_eq!(o.len(), 12);
        assert_eq!((o[0].slot, o[0].start_symbol), (18, 0));
        assert_eq!((o[5].slot, o[5].start_symbol, o[5].format), (18, 10, PrachFormat::A1));
        assert_eq!(o[6].slot, 19);
        assert!(occasions_in_frame(PrachBand::Fr1Unpaired, 67, 30_000, 2).unwrap().is_empty());
        // A1/B1 rows: last occasion in the slot is B1 (find one)
        let idx = (0..256u16).find(|&i| config_row(PrachBand::Fr1Unpaired, i).unwrap().format_b.is_some()).unwrap();
        let r = config_row(PrachBand::Fr1Unpaired, idx).unwrap();
        let sfn = (0..16).find(|s| occasions_in_frame(PrachBand::Fr1Unpaired, idx, 30_000, *s).map_or(false, |v| !v.is_empty())).unwrap();
        let o = occasions_in_frame(PrachBand::Fr1Unpaired, idx, 30_000, sfn).unwrap();
        assert_eq!(o[usize::from(r.n_t_slot) - 1].format, r.format_b.unwrap());
        assert_eq!(o[0].format, r.format);
        // long format, subframes 1 and 6 (paired index 19) at 1.25 kHz: slots (15 kHz units) 1 and 6
        let o = occasions_in_frame(PrachBand::Fr1Paired, 19, 1250, 0).unwrap();
        assert_eq!(o.iter().map(|x| x.slot).collect::<Vec<_>>(), vec![1, 6]);
        // FR2 120 kHz: index 12 (A1, one slot per 60 kHz slot, 19 and 39) -> 120 kHz slot 2*19+1 = 39 and 79
        let o = occasions_in_frame(PrachBand::Fr2, 12, 120_000, 0).unwrap();
        assert_eq!(o.iter().map(|x| x.slot).collect::<Vec<_>>(), vec![39, 39, 39, 79, 79, 79]);
    }

    #[test]
    fn rb_allocation_table() {
        assert_eq!(rb_allocation(839, 1250, 15), Ok((6, 7)));
        assert_eq!(rb_allocation(839, 5000, 30), Ok((12, 10)));
        assert_eq!(rb_allocation(139, 30_000, 30), Ok((12, 2)));
        assert_eq!(rb_allocation(139, 15_000, 15), Ok((12, 2)));
        assert_eq!(rb_allocation(1151, 120_000, 480), Ok((25, 23)));
        assert!(rb_allocation(139, 30_000, 120).is_err());
    }

    fn all_valid(_: &Occasion) -> bool {
        true
    }

    #[test]
    fn ssb_mapping_n_equals_two_shares_ro_and_splits_preambles() {
        // config 67: 12 ROs per frame 1 of every 16 -> with msg1_fdm 1 that is 12 ROs per 160 ms period
        let ssbs: Vec<u8> = (0..8).collect();
        let map = map_ssb_to_ro(&ssbs, SsbPerRo::TWO, 16, 64, 16, &|k| ros_of_association_period(PrachBand::Fr1Unpaired, 67, 30_000, 1, k, &all_valid).unwrap()).unwrap();
        // 8 SSBs, N=2 -> 4 ROs per cycle; 12 ROs in one period -> 3 cycles, nothing unmapped
        assert_eq!((map.period_multiple, map.association_period_frames, map.unmapped_ros), (1, 16, 0));
        assert_eq!(map.entries.len(), 24);
        let e = map.for_ssb(3);
        assert_eq!(e.len(), 3);
        // SSB 3 is the second SSB of its RO: preambles start at 1 * 64/2 = 32, 16 of them
        assert!(e.iter().all(|x| x.preamble_start == 32 && x.preamble_count == 16));
        let e0 = map.for_ssb(0);
        assert!(e0.iter().all(|x| x.preamble_start == 0));
        assert_eq!(map.ssb_of(&e[0].ro, 33), Some(3));
        assert_eq!(map.ssb_of(&e[0].ro, 40), Some(3));
        assert_eq!(map.ssb_of(&e[0].ro, 50), None);
    }

    #[test]
    fn ssb_mapping_fractional_n_uses_consecutive_ros() {
        // N = 1/4: each SSB gets 4 consecutive ROs, all with preamble block starting at 0
        let ssbs: Vec<u8> = vec![0, 1, 2];
        let map = map_ssb_to_ro(&ssbs, SsbPerRo::ONE_QUARTER, 64, 64, 16, &|k| ros_of_association_period(PrachBand::Fr1Unpaired, 67, 30_000, 1, k, &all_valid).unwrap()).unwrap();
        assert_eq!(map.entries.len(), 12);
        let e = map.for_ssb(1);
        assert_eq!(e.len(), 4);
        assert_eq!((e[0].ro.slot, e[0].ro.start_symbol), (18, 8)); // ROs 4..7 of the ordered list: slot 18 symbols 8 and 10, slot 19 symbols 0 and 2
    }

    #[test]
    fn association_period_grows_until_all_ssbs_map() {
        // config 0 (paired, format 0, x=16, y=1, subframe 1): one RO per 160 ms; 4 SSBs with N=1 need
        // 4 ROs but the period 16 frames is the only allowed one for x=16 -> error
        let ssbs: Vec<u8> = (0..4).collect();
        let r = map_ssb_to_ro(&ssbs, SsbPerRo::ONE, 64, 64, 16, &|k| ros_of_association_period(PrachBand::Fr1Paired, 0, 1250, 1, k, &all_valid).unwrap());
        assert_eq!(r, Err(PrachCfgError::AssociationPeriodTooShort));
        // config 16 (x=1, y=0, subframe 1): one RO per 10 ms; 4 SSBs N=1 -> period of 4 frames
        let map = map_ssb_to_ro(&ssbs, SsbPerRo::ONE, 64, 64, 1, &|k| ros_of_association_period(PrachBand::Fr1Paired, 16, 1250, 1, k, &all_valid).unwrap()).unwrap();
        assert_eq!((map.period_multiple, map.association_period_frames, map.entries.len()), (4, 4, 4));
        // 5 SSBs: needs 8 ROs (period 8), 3 unmapped ROs stay unused
        let ssbs: Vec<u8> = (0..5).collect();
        let map = map_ssb_to_ro(&ssbs, SsbPerRo::ONE, 64, 64, 1, &|k| ros_of_association_period(PrachBand::Fr1Paired, 16, 1250, 1, k, &all_valid).unwrap()).unwrap();
        assert_eq!((map.period_multiple, map.unmapped_ros), (8, 3));
        // x=1 allows period 16 as well; 2 cycles of 5 fit in 16 ROs with 6 unmapped
        let map = map_ssb_to_ro(&(0..9u8).collect::<Vec<_>>(), SsbPerRo::ONE, 64, 64, 1, &|k| ros_of_association_period(PrachBand::Fr1Paired, 16, 1250, 1, k, &all_valid).unwrap()).unwrap();
        assert_eq!((map.period_multiple, map.unmapped_ros), (16, 7));
    }

    #[test]
    fn frequency_multiplexing_orders_frequency_before_time() {
        let ssbs: Vec<u8> = (0..2).collect();
        let map = map_ssb_to_ro(&ssbs, SsbPerRo::ONE, 64, 64, 16, &|k| ros_of_association_period(PrachBand::Fr1Unpaired, 67, 30_000, 2, k, &all_valid).unwrap()).unwrap();
        // SSB 0 -> first RO (n_f 0), SSB 1 -> same time, n_f 1
        let a = map.for_ssb(0)[0].ro;
        let b = map.for_ssb(1)[0].ro;
        assert_eq!((a.slot, a.start_symbol, a.n_f), (b.slot, b.start_symbol, 0));
        assert_eq!(b.n_f, 1);
    }

    #[test]
    fn tdd_validity_rules() {
        // Slot pattern: symbols 0..=9 downlink, 10..=11 flexible, 12..=13 uplink; SSB on symbols 2..=5.
        let classify = |_: u16, _: u16, s: u8| match s {
            0..=9 => SymbolKind::Downlink,
            10 | 11 => SymbolKind::Flexible,
            _ => SymbolKind::Uplink,
        };
        let ssb = |_: u16, _: u16| 0b11_1100u16;
        let env = TddEnv { classify: Some(&classify), ssb_symbols: &ssb, tdd_config_provided: true };
        let mk = |s: u8| Occasion { sfn: 0, slot: 0, start_symbol: s, n_t: 0, format: PrachFormat::A1, mu: 1 };
        // UL-only occasion
        assert!(occasion_valid(&env, &mk(12), 2, 30_000, PrachFormat::A1));
        // flexible 10..=11: last DL symbol 9 -> needs start >= 9+1+2 = 12: invalid
        assert!(!occasion_valid(&env, &mk(10), 2, 30_000, PrachFormat::A1));
        // B4 has N_gap = 0: start 10 >= 9+1 ok
        assert!(occasion_valid(&env, &mk(10), 2, 30_000, PrachFormat::B4));
        // overlapping downlink
        assert!(!occasion_valid(&env, &mk(8), 2, 30_000, PrachFormat::A1));
        // paired: all valid
        let paired = TddEnv { classify: None, ssb_symbols: &ssb, tdd_config_provided: false };
        assert!(occasion_valid(&paired, &mk(3), 2, 30_000, PrachFormat::A1));
        // no tdd config: flexible everywhere; SSB at 2..=5 -> RO at 7 needs >= 5+1+2 = 8, at 8 is valid, at 0 precedes SSB
        let none = TddEnv { classify: Some(&|_, _, _| SymbolKind::Flexible), ssb_symbols: &ssb, tdd_config_provided: false };
        assert!(!occasion_valid(&none, &mk(7), 2, 30_000, PrachFormat::A1));
        assert!(occasion_valid(&none, &mk(8), 2, 30_000, PrachFormat::A1));
        assert!(!occasion_valid(&none, &mk(0), 2, 30_000, PrachFormat::A1));
    }

    #[test]
    fn rntis_of_an_occasion() {
        let o = occasions_in_frame(PrachBand::Fr1Unpaired, 67, 30_000, 1).unwrap()[0];
        // s_id=0, t_id=18, f_id=0: 1 + 0 + 14*18
        assert_eq!(o.ra_rnti(0, 0), Some(253));
        assert_eq!(o.msgb_rnti(0, 0), Some(253 + 14 * 80 * 8 * 2));
        assert_eq!(o.ra_rnti(3, 1), Some(1 + 14 * 18 + 14 * 80 * 3 + 14 * 80 * 8));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
