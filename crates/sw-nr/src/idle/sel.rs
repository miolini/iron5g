//! PLMN reporting/selection, cell selection criterion S and cell status (TS 38.304 V19.3.0 5.1.1.2, 5.2.3, 5.3.1),
//! plus extraction of the cell-selection related fields of a decoded SIB1 (TS 38.331 V19.4.0 6.2.2).
//!
//! Units: RSRP in dBm, RSRQ and offsets in dB (`f32`). The ASN.1 scalings are applied here:
//! `q-RxLevMin` x2 dBm, `q-RxLevMinOffset` x2 dB, `q-QualMin` and `q-QualMinOffset` 1 dB (TS 38.331 6.3.2
//! Q-RxLevMin/Q-QualMin and the SIB1 field descriptions).

use super::{Ms, Plmn};
use crate::prelude::*;
use crate::rrc::engine::V;

/// High-quality PLMN criterion: measured RSRP >= -110 dBm (TS 38.304 5.1.1.2).
pub const HIGH_QUALITY_RSRP_DBM: f32 = -110.0;
/// Exclusion time of a barred / unsuitable cell (TS 38.304 5.2.4.4, 5.3.1).
pub const BARRED_EXCLUSION_MS: Ms = 300_000;

/// Parameters of the cell selection criterion S for one cell.
#[derive(Debug, Clone, PartialEq)]
pub struct SelParams {
    /// Qrxlevmin in dBm (field value x 2).
    pub q_rx_lev_min: f32,
    /// Qrxlevminoffset in dB (applied only during a periodic higher-priority PLMN search).
    pub q_rx_lev_min_offset: f32,
    /// Qqualmin in dB; `None` = negative infinity (field absent, TS 38.331 SIB1 descriptions).
    pub q_qual_min: Option<f32>,
    pub q_qual_min_offset: f32,
    /// PEMAX1 in dBm (`p-Max`); `None` = absent (no compensation, the UE uses its own maximum power).
    pub p_emax: Option<f32>,
}

/// Terminal side inputs of the S criterion.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UeRfParams {
    /// PPowerClass in dBm (TS 38.101-1 power class 3 = 23 dBm).
    pub power_class_dbm: f32,
    /// FR2 sets Pcompensation to 0 (TS 38.304 5.2.3.2).
    pub fr2: bool,
}

impl Default for UeRfParams {
    fn default() -> Self {
        UeRfParams { power_class_dbm: 23.0, fr2: false }
    }
}

/// Result of evaluating S.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SValues {
    pub srxlev: f32,
    pub squal: f32,
    pub fulfilled: bool,
}

impl SelParams {
    /// Pcompensation (TS 38.304 5.2.3.2): `max(PEMAX1 - PPowerClass, 0)` for FR1 without additionalPmax
    /// (NR-NS-PmaxList is not evaluated), 0 for FR2 or when p-Max is absent.
    pub fn p_compensation(&self, rf: &UeRfParams) -> f32 {
        if rf.fr2 {
            return 0.0;
        }
        self.p_emax.map_or(0.0, |p| (p - rf.power_class_dbm).max(0.0))
    }

    /// `Srxlev = Qrxlevmeas - (Qrxlevmin + Qrxlevminoffset) - Pcompensation - Qoffsettemp`,
    /// `Squal = Qqualmeas - (Qqualmin + Qqualminoffset) - Qoffsettemp`; S: both > 0. `use_offsets` is true
    /// only for the periodic search for a higher priority PLMN in a VPLMN. Without an RSRQ sample Squal is
    /// only evaluated when Qqualmin is present (absent = -inf: always fulfilled).
    pub fn evaluate(&self, rf: &UeRfParams, rsrp: f32, rsrq: Option<f32>, qoffset_temp: f32, use_offsets: bool) -> SValues {
        let (po, qo) = if use_offsets { (self.q_rx_lev_min_offset, self.q_qual_min_offset) } else { (0.0, 0.0) };
        let srxlev = rsrp - (self.q_rx_lev_min + po) - self.p_compensation(rf) - qoffset_temp;
        let squal = match (self.q_qual_min, rsrq) {
            (Some(qm), Some(q)) => q - (qm + qo) - qoffset_temp,
            (None, _) => f32::INFINITY,
            (Some(_), None) => f32::NEG_INFINITY,
        };
        SValues { srxlev, squal, fulfilled: srxlev > 0.0 && squal > 0.0 }
    }

    /// Read `cellSelectionInfo` and `p-Max` from a decoded SIB1 (`None` when cellSelectionInfo is absent,
    /// i.e. a cell that does not allow standalone camping).
    pub fn from_sib1(sib1: &V) -> Option<SelParams> {
        let c = sib1.get("cellSelectionInfo")?;
        let q = |n: &str| c.get(n).and_then(|x| x.int());
        Some(SelParams {
            q_rx_lev_min: (q("q-RxLevMin")? * 2) as f32,
            q_rx_lev_min_offset: q("q-RxLevMinOffset").map_or(0.0, |x| (x * 2) as f32),
            q_qual_min: q("q-QualMin").map(|x| x as f32),
            q_qual_min_offset: q("q-QualMinOffset").map_or(0.0, |x| x as f32),
            p_emax: sib1.path("servingCellConfigCommon.uplinkConfigCommon.frequencyInfoUL.p-Max").and_then(|x| x.int()).map(|x| x as f32),
        })
    }
}

/// Cell status fields of MIB and SIB1 for a UE that is not RedCap/NTN/ATG/IAB (TS 38.304 5.3.1).
#[derive(Debug, Clone, PartialEq)]
pub struct CellStatus {
    /// MIB `cellBarred`.
    pub barred: bool,
    /// MIB `intraFreqReselection` = allowed.
    pub intra_freq_reselection_allowed: bool,
    /// SIB1 `cellReservedForOtherUse`.
    pub reserved_other_use: bool,
    /// SIB1 `cellReservedForFutureUse-r16`.
    pub reserved_future_use: bool,
    /// PLMNs of the cell with their `cellReservedForOperatorUse` = reserved flag.
    pub plmns: Vec<(Plmn, bool)>,
    pub tac: Option<u32>,
    pub cell_identity: Option<u64>,
}

impl CellStatus {
    /// Cell status from the MIB flags and the decoded SIB1.
    pub fn from_sib1(barred: bool, intra_freq_reselection_allowed: bool, sib1: &V) -> Option<CellStatus> {
        let info = sib1.get("cellAccessRelatedInfo")?;
        let mut plmns = Vec::new();
        let mut prev_mcc = None;
        let mut tac = None;
        let mut cell_identity = None;
        for entry in info.get("plmn-IdentityInfoList")?.list()? {
            let reserved = entry.get("cellReservedForOperatorUse").and_then(|x| x.int()) == Some(0);
            if tac.is_none() {
                tac = entry.get("trackingAreaCode").and_then(bits_u64).map(|x| x as u32);
            }
            if cell_identity.is_none() {
                cell_identity = entry.get("cellIdentity").and_then(bits_u64);
            }
            for p in entry.get("plmn-IdentityList")?.list()? {
                let pl = Plmn::from_rrc(p, prev_mcc)?;
                prev_mcc = Some(pl.mcc);
                plmns.push((pl, reserved));
            }
        }
        Some(CellStatus {
            barred,
            intra_freq_reselection_allowed,
            reserved_other_use: info.get("cellReservedForOtherUse").is_some(),
            reserved_future_use: info.get("cellReservedForFutureUse-r16").is_some(),
            plmns,
            tac,
            cell_identity,
        })
    }
}

fn bits_u64(v: &V) -> Option<u64> {
    match v {
        V::Bits(b, n) => {
            let mut x = 0u64;
            for i in 0..*n {
                x = (x << 1) | u64::from((b[i / 8] >> (7 - i % 8)) & 1);
            }
            Some(x)
        }
        _ => None,
    }
}

/// Access Identity of the UE relevant to operator-reserved cells (TS 24.501 4.5.2; TS 38.304 5.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UeIdentity {
    /// Access Identity 11 or 15 is configured.
    pub ai_11_or_15: bool,
    /// The UE operates in its HPLMN/EHPLMN (only then AI 11/15 are valid).
    pub in_hplmn: bool,
}

/// What a cell's status means for a UE for a given PLMN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellAccess {
    /// Candidate for selection and reselection.
    Candidate,
    /// Treated as barred: exclude it for 300 s; `exclude_frequency` when other cells on the same frequency must
    /// not be considered either (intraFreqReselection not allowed, licensed spectrum).
    Barred { exclude_frequency: bool },
}

/// Cell status evaluation for PLMN `plmn` (TS 38.304 5.3.1, non-RedCap/NTN UE).
pub fn cell_access(st: &CellStatus, plmn: &Plmn, id: UeIdentity) -> CellAccess {
    let barred = CellAccess::Barred { exclude_frequency: !st.intra_freq_reselection_allowed };
    if st.barred || st.reserved_other_use || st.reserved_future_use {
        return barred;
    }
    match st.plmns.iter().find(|(p, _)| p == plmn) {
        None => barred, // the cell does not broadcast this PLMN: not suitable (handled by callers as unsuitable)
        Some((_, true)) if !(id.ai_11_or_15 && id.in_hplmn) => barred,
        Some(_) => CellAccess::Candidate,
    }
}

/// A PLMN found by the scan with its best cell RSRP.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FoundPlmn {
    pub plmn: Plmn,
    pub rsrp: f32,
}

/// PLMNs reported to NAS (TS 38.304 5.1.1.2): high quality ones without RSRP, the others with it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PlmnReport {
    pub high_quality: Vec<Plmn>,
    pub low_quality: Vec<FoundPlmn>,
}

/// Build the report for the PLMNs of the strongest cell of each carrier (one `FoundPlmn` per PLMN of that
/// cell; the quality is the same for every PLMN of one cell). Duplicates keep the best RSRP.
pub fn report_plmns(found: &[FoundPlmn]) -> PlmnReport {
    let mut best: Vec<FoundPlmn> = Vec::new();
    for f in found {
        match best.iter_mut().find(|b| b.plmn == f.plmn) {
            Some(b) if f.rsrp > b.rsrp => b.rsrp = f.rsrp,
            Some(_) => {}
            None => best.push(*f),
        }
    }
    let mut r = PlmnReport::default();
    for f in best {
        if f.rsrp >= HIGH_QUALITY_RSRP_DBM {
            r.high_quality.push(f.plmn);
        } else {
            r.low_quality.push(f);
        }
    }
    r.low_quality.sort_by(|a, b| b.rsrp.partial_cmp(&a.rsrp).unwrap_or(core::cmp::Ordering::Equal));
    r
}

/// NAS-side PLMN preferences for automatic selection.
///
/// The ordering of TS 23.122 (not among the pinned specs) is NOT transcribed; this is the lab policy
/// documented in PROGRESS.md Q-I18: registered PLMN, then equivalent PLMNs, then HPLMN/EHPLMN, then the
/// operator list in order, then any other high-quality PLMN, then low-quality ones by RSRP.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PlmnPrefs {
    pub registered: Option<Plmn>,
    pub equivalent: Vec<Plmn>,
    pub home: Vec<Plmn>,
    pub operator_list: Vec<Plmn>,
    pub forbidden: Vec<Plmn>,
}

/// Automatic mode: the PLMN to try first, honouring forbidden PLMNs.
pub fn select_plmn(report: &PlmnReport, prefs: &PlmnPrefs) -> Option<Plmn> {
    order_plmns(report, prefs).into_iter().next()
}

/// All candidate PLMNs in the order automatic mode tries them.
pub fn order_plmns(report: &PlmnReport, prefs: &PlmnPrefs) -> Vec<Plmn> {
    let avail = |p: &Plmn| !prefs.forbidden.contains(p) && (report.high_quality.contains(p) || report.low_quality.iter().any(|f| f.plmn == *p));
    let mut out: Vec<Plmn> = Vec::new();
    let mut push = |p: &Plmn| {
        if avail(p) && !out.contains(p) {
            out.push(*p);
        }
    };
    if let Some(r) = prefs.registered.as_ref() {
        push(r);
    }
    for p in prefs.equivalent.iter().chain(prefs.home.iter()).chain(prefs.operator_list.iter()) {
        push(p);
    }
    for p in &report.high_quality {
        push(p);
    }
    for f in &report.low_quality {
        push(&f.plmn);
    }
    out
}

/// One cell seen during (initial) cell selection.
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateCell {
    pub arfcn: u32,
    pub pci: u16,
    pub rsrp: f32,
    pub rsrq: Option<f32>,
    pub sel: SelParams,
    pub status: CellStatus,
}

/// Why a cell was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    NotSuitableSCriterion,
    Barred,
    PlmnNotBroadcast,
    ForbiddenTa,
    Excluded,
}

/// Exclusion list with 300 s expiry (TS 38.304 5.2.4.4, 5.3.1); virtual time.
#[derive(Debug, Clone, Default)]
pub struct Exclusions {
    cells: Vec<(u32, u16, Ms)>,
    freqs: Vec<(u32, Ms)>,
}

impl Exclusions {
    pub fn exclude_cell(&mut self, arfcn: u32, pci: u16, now: Ms) {
        self.cells.retain(|(a, p, _)| (*a, *p) != (arfcn, pci));
        self.cells.push((arfcn, pci, now + BARRED_EXCLUSION_MS));
    }
    pub fn exclude_frequency(&mut self, arfcn: u32, now: Ms) {
        self.freqs.retain(|(a, _)| *a != arfcn);
        self.freqs.push((arfcn, now + BARRED_EXCLUSION_MS));
    }
    pub fn is_excluded(&self, arfcn: u32, pci: u16, now: Ms) -> bool {
        self.cells.iter().any(|(a, p, e)| (*a, *p) == (arfcn, pci) && *e > now) || self.freqs.iter().any(|(a, e)| *a == arfcn && *e > now)
    }
    /// "Any cell selection" and a redirection to the frequency remove the limitations (TS 38.304 5.2.4.4).
    pub fn clear(&mut self) {
        self.cells.clear();
        self.freqs.clear();
    }
    pub fn clear_frequency(&mut self, arfcn: u32) {
        self.freqs.retain(|(a, _)| *a != arfcn);
        self.cells.retain(|(a, _, _)| *a != arfcn);
    }
}

/// Cell selection inputs besides the candidates.
pub struct SelectionContext<'a> {
    pub plmn: Plmn,
    pub rf: UeRfParams,
    pub id: UeIdentity,
    /// TACs of "5GS forbidden tracking areas for roaming" for this PLMN.
    pub forbidden_tacs: &'a [u32],
    pub now: Ms,
}

/// Evaluate one cell for camping (suitable cell: S fulfilled, selected PLMN, not barred, TA not forbidden).
pub fn evaluate_cell(c: &CandidateCell, cx: &SelectionContext, ex: &Exclusions) -> Result<SValues, Reject> {
    if ex.is_excluded(c.arfcn, c.pci, cx.now) {
        return Err(Reject::Excluded);
    }
    if !c.status.plmns.iter().any(|(p, _)| *p == cx.plmn) {
        return Err(Reject::PlmnNotBroadcast);
    }
    if matches!(cell_access(&c.status, &cx.plmn, cx.id), CellAccess::Barred { .. }) {
        return Err(Reject::Barred);
    }
    if c.status.tac.is_some_and(|t| cx.forbidden_tacs.contains(&t)) {
        return Err(Reject::ForbiddenTa);
    }
    let s = c.sel.evaluate(&cx.rf, c.rsrp, c.rsrq, 0.0, false);
    if !s.fulfilled {
        return Err(Reject::NotSuitableSCriterion);
    }
    Ok(s)
}

/// Cell selection (TS 38.304 5.2.3.1, initial cell selection): the strongest suitable cell on the scanned
/// carriers. Returns the index into `cells` and the S values, plus the rejection of every other cell. Cells
/// that are barred are excluded for 300 s (and the whole frequency when intraFreqReselection is not allowed).
pub fn select_cell(cells: &[CandidateCell], cx: &SelectionContext, ex: &mut Exclusions) -> (Option<(usize, SValues)>, Vec<(usize, Reject)>) {
    let mut order: Vec<usize> = (0..cells.len()).collect();
    order.sort_by(|a, b| cells[*b].rsrp.partial_cmp(&cells[*a].rsrp).unwrap_or(core::cmp::Ordering::Equal));
    let mut rejected = Vec::new();
    for i in order {
        let c = &cells[i];
        match evaluate_cell(c, cx, ex) {
            Ok(s) => return (Some((i, s)), rejected),
            Err(r) => {
                if r == Reject::Barred {
                    ex.exclude_cell(c.arfcn, c.pci, cx.now);
                    if !c.status.intra_freq_reselection_allowed {
                        ex.exclude_frequency(c.arfcn, cx.now);
                    }
                }
                rejected.push((i, r));
            }
        }
    }
    (None, rejected)
}
