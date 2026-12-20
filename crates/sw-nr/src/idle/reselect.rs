//! Cell reselection evaluation (TS 38.304 V19.3.0 5.2.4): reselection priorities (system information and
//! dedicated, T320), measurement rules (5.2.4.2), absolute-priority reselection of inter-frequency cells
//! (5.2.4.5), ranking of intra-frequency and equal-priority cells (5.2.4.6), Treselection and the 1 s camping
//! rule, and exclusion of unsuitable cells (5.2.4.4). Virtual time in milliseconds.
//!
//! Not modelled (documented in PROGRESS.md Q-I18): speed dependent scaling (mobility state is always
//! "normal"), `rangeToBestCell`/beam consolidation, relaxed measurements, slice-based reselection, RAT
//! change, SIB4 decoding (the inter-frequency parameters arrive as [`InterFreq`], `rrc/sibs.rs` still has
//! SIB4 as Unsupported).

use super::sel::{Exclusions, SelParams, UeRfParams};
use super::Ms;
use crate::prelude::*;
use crate::rrc::engine::V;

/// Q-OffsetRange table (TS 38.331 6.3.x): dB-24 .. dB24.
pub const Q_OFFSET_RANGE_DB: [i8; 31] = [-24, -22, -20, -18, -16, -14, -12, -10, -8, -6, -5, -4, -3, -2, -1, 0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24];
/// q-Hyst table (dB0 .. dB24).
pub const Q_HYST_DB: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24];
/// cellReselectionSubPriority oDot2..oDot8.
pub const SUB_PRIORITY: [f32; 4] = [0.2, 0.4, 0.6, 0.8];

/// A frequency priority: `cellReselectionPriority` (0..7) plus optional sub priority.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Priority {
    pub prio: u8,
    pub sub: Option<f32>,
}

impl Priority {
    pub fn value(&self) -> f32 {
        f32::from(self.prio) + self.sub.unwrap_or(0.0)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct IntraNeighbour {
    pub pci: u16,
    /// Qoffsets,n in dB.
    pub q_offset_cell: f32,
    pub q_rx_lev_min_offset_cell: f32,
    pub q_qual_min_offset_cell: f32,
}

/// Serving-frequency parameters (SIB2 + SIB3).
#[derive(Debug, Clone, PartialEq)]
pub struct ServingFreq {
    pub arfcn: u32,
    pub q_hyst: f32,
    /// SIntraSearchP/Q in dB (field x 2); Q absent = 0 dB.
    pub s_intra_search_p: f32,
    pub s_intra_search_q: f32,
    /// SnonIntraSearchP/Q; absent = infinity (always measure).
    pub s_non_intra_search_p: Option<f32>,
    pub s_non_intra_search_q: Option<f32>,
    pub thresh_serving_low_p: f32,
    pub thresh_serving_low_q: Option<f32>,
    pub priority: Option<Priority>,
    pub t_reselection_s: u8,
    pub sel: SelParams,
    pub neighbours: Vec<IntraNeighbour>,
    /// PCI ranges (start, end inclusive) never considered.
    pub excluded: Vec<(u16, u16)>,
}

/// One inter-frequency carrier (SIB4 `InterFreqCarrierFreqInfo`).
#[derive(Debug, Clone, PartialEq)]
pub struct InterFreq {
    pub arfcn: u32,
    pub sel: SelParams,
    pub t_reselection_s: u8,
    pub thresh_x_high_p: f32,
    pub thresh_x_low_p: f32,
    pub thresh_x_high_q: Option<f32>,
    pub thresh_x_low_q: Option<f32>,
    pub priority: Option<Priority>,
    pub q_offset_freq: f32,
    pub neighbours: Vec<IntraNeighbour>,
    pub excluded: Vec<(u16, u16)>,
}

fn pci_excluded(list: &[(u16, u16)], pci: u16) -> bool {
    list.iter().any(|(a, b)| (*a..=*b).contains(&pci))
}

impl ServingFreq {
    /// Read SIB2 (`cellReselectionInfoCommon`, `cellReselectionServingFreqInfo`, `intraFreqCellReselectionInfo`)
    /// and the optional SIB3 of the serving frequency.
    pub fn from_sibs(arfcn: u32, sib2: &V, sib3: Option<&V>) -> Option<ServingFreq> {
        let common = sib2.get("cellReselectionInfoCommon")?;
        let serving = sib2.get("cellReselectionServingFreqInfo")?;
        let intra = sib2.get("intraFreqCellReselectionInfo")?;
        let i = |v: &V, n: &str| v.get(n).and_then(|x| x.int());
        let priority = i(serving, "cellReselectionPriority").map(|p| Priority { prio: p as u8, sub: i(serving, "cellReselectionSubPriority").and_then(|s| SUB_PRIORITY.get(s as usize).copied()) });
        let sel = SelParams {
            q_rx_lev_min: (i(intra, "q-RxLevMin")? * 2) as f32,
            q_rx_lev_min_offset: 0.0,
            q_qual_min: i(intra, "q-QualMin").map(|x| x as f32),
            q_qual_min_offset: 0.0,
            p_emax: i(intra, "p-Max").map(|x| x as f32),
        };
        let mut neighbours = Vec::new();
        let mut excluded = Vec::new();
        if let Some(s3) = sib3 {
            if let Some(l) = s3.get("intraFreqNeighCellList").and_then(|x| x.list()) {
                for n in l {
                    neighbours.push(IntraNeighbour {
                        pci: i(n, "physCellId")? as u16,
                        q_offset_cell: f32::from(*Q_OFFSET_RANGE_DB.get(i(n, "q-OffsetCell")? as usize)?),
                        q_rx_lev_min_offset_cell: i(n, "q-RxLevMinOffsetCell").map_or(0.0, |x| (x * 2) as f32),
                        q_qual_min_offset_cell: i(n, "q-QualMinOffsetCell").map_or(0.0, |x| x as f32),
                    });
                }
            }
            if let Some(l) = s3.get("intraFreqExcludedCellList").and_then(|x| x.list()) {
                for r in l {
                    excluded.push(pci_range(r)?);
                }
            }
        }
        Some(ServingFreq {
            arfcn,
            q_hyst: f32::from(*Q_HYST_DB.get(i(common, "q-Hyst")? as usize)?),
            s_intra_search_p: (i(intra, "s-IntraSearchP")? * 2) as f32,
            s_intra_search_q: i(intra, "s-IntraSearchQ").map_or(0.0, |x| (x * 2) as f32),
            s_non_intra_search_p: i(serving, "s-NonIntraSearchP").map(|x| (x * 2) as f32),
            s_non_intra_search_q: i(serving, "s-NonIntraSearchQ").map(|x| (x * 2) as f32),
            thresh_serving_low_p: (i(serving, "threshServingLowP")? * 2) as f32,
            thresh_serving_low_q: i(serving, "threshServingLowQ").map(|x| (x * 2) as f32),
            priority,
            t_reselection_s: i(intra, "t-ReselectionNR")? as u8,
            sel,
            neighbours,
            excluded,
        })
    }
}

/// `PCI-Range`: `start` and optional `range` (enumerated n4..n1008, spare); absent range = one PCI.
fn pci_range(r: &V) -> Option<(u16, u16)> {
    const RANGE: [u16; 16] = [4, 8, 12, 16, 24, 32, 48, 64, 84, 96, 128, 168, 252, 504, 1008, 1];
    let start = r.get("start")?.int()? as u16;
    let n = r.get("range").and_then(|x| x.int()).and_then(|x| RANGE.get(x as usize).copied()).unwrap_or(1);
    Some((start, start + n - 1))
}

/// A measured cell. `rsrp` in dBm, `rsrq` in dB.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Measurement {
    pub arfcn: u32,
    pub pci: u16,
    pub rsrp: f32,
    pub rsrq: Option<f32>,
}

/// Dedicated priorities of an RRCRelease `cellReselectionPriorities` (T320 running).
#[derive(Debug, Clone, PartialEq)]
pub struct DedicatedPriorities {
    pub freqs: Vec<(u32, Priority)>,
    pub expires: Ms,
}

/// Which measurements the UE has to perform (TS 38.304 5.2.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasurementNeeds {
    pub intra_freq: bool,
    pub higher_priority_inter_freq: bool,
    pub equal_or_lower_inter_freq: bool,
}

/// `distanceThresh-r17` step (TS 38.331 V19.4.0 SIB19: "Each step represents 50m").
pub const DISTANCE_THRESH_STEP_M: f64 = 50.0;

/// What a UE camping on an NTN cell knows for the measurement rules of TS 38.304 5.2.4.2.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct NtnMeasContext {
    /// SIB19 `distanceThresh-r17` (steps of 50 m).
    pub distance_thresh: Option<u16>,
    /// Distance between the UE location and the serving cell reference location (`referenceLocation`, or the one
    /// determined from `movingReferenceLocation`), when the UE has its location.
    pub distance_to_reference_m: Option<f64>,
    /// `t-Service` of the serving cell converted by the caller to this clock (ms).
    pub t_service_ms: Option<Ms>,
    pub supports_location_based: bool,
    pub supports_time_based: bool,
    /// UE implementation: how long before t-Service the measurements start.
    pub measure_before_t_service_ms: Ms,
}

/// A reselection target after Treselection.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Reselection {
    pub arfcn: u32,
    pub pci: u16,
    /// Higher-priority absolute reselection (`true`) or ranking based.
    pub by_priority: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CandKey {
    arfcn: u32,
    pci: u16,
    prio_based: bool,
}

/// The reselection engine of a UE camping on a serving cell.
#[derive(Debug, Clone)]
pub struct Reselector {
    pub serving: ServingFreq,
    pub inter: Vec<InterFreq>,
    pub rf: UeRfParams,
    pub serving_pci: u16,
    camped_since: Ms,
    dedicated: Option<DedicatedPriorities>,
    /// Qoffsettemp per cell (connection establishment failure, 38.331 5.3.3.7), dB.
    pub qoffset_temp: Vec<(u32, u16, f32, Ms)>,
    pub exclusions: Exclusions,
    /// (key, time the condition started to hold)
    timers: Vec<(CandKey, Ms)>,
}

fn f_cmp(a: f32, b: f32) -> core::cmp::Ordering {
    a.partial_cmp(&b).unwrap_or(core::cmp::Ordering::Equal)
}

impl Reselector {
    pub fn new(serving: ServingFreq, serving_pci: u16, inter: Vec<InterFreq>, rf: UeRfParams, now: Ms) -> Self {
        Reselector { serving, inter, rf, serving_pci, camped_since: now, dedicated: None, qoffset_temp: Vec::new(), exclusions: Exclusions::default(), timers: Vec::new() }
    }

    /// The UE camped on a (new) serving cell: restart the 1 s rule and all Treselection timers.
    pub fn camp(&mut self, serving: ServingFreq, serving_pci: u16, inter: Vec<InterFreq>, now: Ms) {
        self.serving = serving;
        self.serving_pci = serving_pci;
        self.inter = inter;
        self.camped_since = now;
        self.timers.clear();
    }

    pub fn set_dedicated(&mut self, d: Option<DedicatedPriorities>) {
        self.dedicated = d;
    }

    /// Priority of a frequency (5.2.4.1): dedicated priorities (while T320 runs) replace the broadcast ones; a
    /// serving frequency without a dedicated priority is the lowest; a frequency without any priority is
    /// not usable for priority based reselection.
    pub fn priority_of(&self, arfcn: u32, now: Ms) -> Option<f32> {
        if let Some(d) = self.dedicated.as_ref().filter(|d| d.expires > now) {
            if let Some((_, p)) = d.freqs.iter().find(|(f, _)| *f == arfcn) {
                return Some(p.value());
            }
            return if arfcn == self.serving.arfcn { Some(-1.0) } else { None };
        }
        if arfcn == self.serving.arfcn {
            self.serving.priority.map(|p| p.value())
        } else {
            self.inter.iter().find(|f| f.arfcn == arfcn).and_then(|f| f.priority).map(|p| p.value())
        }
    }

    fn qtemp(&self, arfcn: u32, pci: u16, now: Ms) -> f32 {
        self.qoffset_temp.iter().find(|(a, p, _, e)| (*a, *p) == (arfcn, pci) && *e > now).map_or(0.0, |x| x.2)
    }

    /// Serving cell S values from its measurement.
    pub fn serving_s(&self, m: &Measurement, now: Ms) -> super::sel::SValues {
        self.serving.sel.evaluate(&self.rf, m.rsrp, m.rsrq, self.qtemp(m.arfcn, m.pci, now), false)
    }

    /// Measurement rules (5.2.4.2) for the current serving measurement.
    pub fn needs(&self, serving: &Measurement, now: Ms) -> MeasurementNeeds {
        let s = self.serving_s(serving, now);
        let intra = !(s.srxlev > self.serving.s_intra_search_p && s.squal > self.serving.s_intra_search_q);
        let non_intra_ok = match (self.serving.s_non_intra_search_p, self.serving.s_non_intra_search_q) {
            (None, _) => false, // infinity: the serving cell never exceeds it
            (Some(p), q) => s.srxlev > p && s.squal > q.unwrap_or(0.0),
        };
        MeasurementNeeds { intra_freq: intra, higher_priority_inter_freq: true, equal_or_lower_inter_freq: !non_intra_ok }
    }

    /// Measurement rules of 5.2.4.2 for a UE camping on an NTN cell (TS 38.304 V19.3.0): location-based measurement
    /// initiation (`distanceThresh` with `referenceLocation`, or with `movingReferenceLocation` for an Earth-moving cell:
    /// the caller resolves the reference location and passes the distance) and time-based initiation (`t-Service`).
    /// "may not perform" is returned as `false` (this UE then skips the measurement), "shall perform" as `true`.
    pub fn needs_ntn(&self, serving: &Measurement, now: Ms, ntn: &NtnMeasContext) -> MeasurementNeeds {
        let s = self.serving_s(serving, now);
        // location rule: Some(true) = UE farther than distanceThresh (shall measure), Some(false) = closer (may not),
        // None = rule not applicable (no distanceThresh / reference location / UE location / support)
        let far = match (ntn.distance_thresh, ntn.distance_to_reference_m, ntn.supports_location_based) {
            (Some(th), Some(d), true) => Some(d >= f64::from(th) * DISTANCE_THRESH_STEP_M),
            _ => None,
        };
        let intra = if s.srxlev > self.serving.s_intra_search_p && s.squal > self.serving.s_intra_search_q { far.unwrap_or(false) } else { true };
        let non_intra_ok = match (self.serving.s_non_intra_search_p, self.serving.s_non_intra_search_q) {
            (None, _) => false,
            (Some(p), q) => s.srxlev > p && s.squal > q.unwrap_or(0.0),
        };
        let lower = if non_intra_ok { far.unwrap_or(false) } else { true };
        let mut n = MeasurementNeeds { intra_freq: intra, higher_priority_inter_freq: true, equal_or_lower_inter_freq: lower };
        if let (Some(t), true) = (ntn.t_service_ms, ntn.supports_time_based) {
            // before t-Service every measurement is performed regardless of distance and thresholds; the lead time is
            // UE implementation (`measure_before_t_service_ms`)
            if now.saturating_add(ntn.measure_before_t_service_ms) >= t {
                n.intra_freq = true;
                n.equal_or_lower_inter_freq = true;
            }
        }
        n
    }

    /// Process a set of measurements (serving cell first or identified by `serving_pci`) and return a
    /// reselection when a candidate fulfilled its criteria for Treselection and the UE has camped for more
    /// than 1 s. Call it at every measurement occasion; `now` is monotonic.
    pub fn evaluate(&mut self, meas: &[Measurement], now: Ms) -> Option<Reselection> {
        let serving = *meas.iter().find(|m| m.arfcn == self.serving.arfcn && m.pci == self.serving_pci)?;
        let needs = self.needs(&serving, now);
        let ss = self.serving_s(&serving, now);
        let my_prio = self.priority_of(self.serving.arfcn, now);
        let mut ok: Vec<(CandKey, f32, f32)> = Vec::new(); // key, frequency priority (or own), rank R_n
        // ---- equal priority / intra-frequency: ranking
        let r_s = serving.rsrp + self.serving.q_hyst - self.qtemp(serving.arfcn, serving.pci, now);
        for m in meas {
            if (m.arfcn, m.pci) == (serving.arfcn, serving.pci) || self.exclusions.is_excluded(m.arfcn, m.pci, now) {
                continue;
            }
            if m.arfcn == self.serving.arfcn {
                if !needs.intra_freq || pci_excluded(&self.serving.excluded, m.pci) {
                    continue;
                }
                let nb = self.serving.neighbours.iter().find(|n| n.pci == m.pci);
                let mut sel = self.serving.sel.clone();
                if let Some(n) = nb {
                    sel.q_rx_lev_min += n.q_rx_lev_min_offset_cell;
                    if let Some(q) = sel.q_qual_min.as_mut() {
                        *q += n.q_qual_min_offset_cell;
                    }
                }
                let s = sel.evaluate(&self.rf, m.rsrp, m.rsrq, self.qtemp(m.arfcn, m.pci, now), false);
                if !s.fulfilled {
                    continue;
                }
                let r_n = m.rsrp - nb.map_or(0.0, |n| n.q_offset_cell) - self.qtemp(m.arfcn, m.pci, now);
                if r_n > r_s {
                    ok.push((CandKey { arfcn: m.arfcn, pci: m.pci, prio_based: false }, my_prio.unwrap_or(0.0), r_n));
                }
            } else if let Some(f) = self.inter.iter().find(|f| f.arfcn == m.arfcn) {
                if pci_excluded(&f.excluded, m.pci) {
                    continue;
                }
                let fp = self.priority_of(f.arfcn, now);
                let nb = f.neighbours.iter().find(|n| n.pci == m.pci);
                let mut sel = f.sel.clone();
                if let Some(n) = nb {
                    sel.q_rx_lev_min += n.q_rx_lev_min_offset_cell;
                    if let Some(q) = sel.q_qual_min.as_mut() {
                        *q += n.q_qual_min_offset_cell;
                    }
                }
                let sv = sel.evaluate(&self.rf, m.rsrp, m.rsrq, self.qtemp(m.arfcn, m.pci, now), false);
                let (Some(fp), Some(mp)) = (fp, my_prio) else { continue };
                if (fp - mp).abs() < f32::EPSILON {
                    // equal priority: ranked together with the intra-frequency cells (Qoffset incl. Qoffsetfrequency)
                    if !needs.equal_or_lower_inter_freq || !sv.fulfilled {
                        continue;
                    }
                    let r_n = m.rsrp - nb.map_or(0.0, |n| n.q_offset_cell) - f.q_offset_freq - self.qtemp(m.arfcn, m.pci, now);
                    if r_n > r_s {
                        ok.push((CandKey { arfcn: m.arfcn, pci: m.pci, prio_based: false }, fp, r_n));
                    }
                } else if fp > mp {
                    let use_q = self.serving.thresh_serving_low_q.is_some() && f.thresh_x_high_q.is_some();
                    let pass = if use_q { sv.squal > f.thresh_x_high_q.unwrap_or(f32::INFINITY) } else { sv.srxlev > f.thresh_x_high_p };
                    if pass && sv.fulfilled {
                        ok.push((CandKey { arfcn: m.arfcn, pci: m.pci, prio_based: true }, fp, m.rsrp));
                    }
                } else if needs.equal_or_lower_inter_freq {
                    let use_q = self.serving.thresh_serving_low_q.is_some() && f.thresh_x_low_q.is_some();
                    let serving_low = if use_q { ss.squal < self.serving.thresh_serving_low_q.unwrap_or(0.0) } else { ss.srxlev < self.serving.thresh_serving_low_p };
                    let pass = if use_q { sv.squal > f.thresh_x_low_q.unwrap_or(f32::INFINITY) } else { sv.srxlev > f.thresh_x_low_p };
                    if serving_low && pass && sv.fulfilled {
                        ok.push((CandKey { arfcn: m.arfcn, pci: m.pci, prio_based: true }, fp, m.rsrp));
                    }
                }
            }
        }
        // ---- Treselection bookkeeping: keep running timers of still-valid candidates, drop the others
        let started: Vec<(CandKey, Ms)> = ok.iter().map(|(k, _, _)| (*k, self.timers.iter().find(|(t, _)| t == k).map_or(now, |(_, s)| *s))).collect();
        self.timers = started;
        let camped_long = now.saturating_sub(self.camped_since) > 1000;
        // eligible: held for Treselection
        let mut eligible: Vec<(CandKey, f32, f32)> = Vec::new();
        for (k, fp, r) in &ok {
            let t_res = if k.arfcn == self.serving.arfcn { self.serving.t_reselection_s } else { self.inter.iter().find(|f| f.arfcn == k.arfcn).map_or(0, |f| f.t_reselection_s) };
            let since = self.timers.iter().find(|(t, _)| t == k).map_or(now, |(_, s)| *s);
            if camped_long && now.saturating_sub(since) >= Ms::from(t_res) * 1000 {
                eligible.push((*k, *fp, *r));
            }
        }
        // higher priority frequency takes precedence; within a frequency priority, the best rank/level
        eligible.sort_by(|a, b| f_cmp(b.1, a.1).then(f_cmp(b.2, a.2)));
        eligible.first().map(|(k, _, _)| Reselection { arfcn: k.arfcn, pci: k.pci, by_priority: k.prio_based })
    }

    /// The reselected cell turned out to be unsuitable/barred (5.2.4.4): exclude it (and optionally its
    /// frequency) for 300 s.
    pub fn mark_unsuitable(&mut self, arfcn: u32, pci: u16, whole_frequency: bool, now: Ms) {
        self.exclusions.exclude_cell(arfcn, pci, now);
        if whole_frequency {
            self.exclusions.exclude_frequency(arfcn, now);
        }
        self.timers.retain(|(k, _)| (k.arfcn, k.pci) != (arfcn, pci));
    }
}
