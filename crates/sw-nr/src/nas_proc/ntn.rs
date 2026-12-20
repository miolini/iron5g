//! NAS support for satellite NG-RAN access (WP-NTN07; TS 24.501 V19.8.0 clause 4.23, tables 10.2.1/10.2.2/10.3.1/10.3.2,
//! 5.1.1 NOTE on GNSS fix time).
//!
//! * [`AccessInfo`]: what the lower layers (RRC, from SIB19 presence and the cell's RAT type) tell NAS, and which
//!   satellite RAT types select the "access via a satellite NG-RAN cell" timer values (NR(GEO) and NR(MEO) only:
//!   table notes 12; for NR(LEO) "NAS timer extensions specific to satellite NG-RAN access are not applied", 4.23.3).
//! * [`NasTimerSet`]: every UE, AMF and SMF timer the machines use, terrestrial and satellite values side by side.
//!   `tools/ref/check_ntn_timers.py` parses the tables from the spec text and compares them with these constants.
//! * [`UeNtn`]: UE-side NTN state of [`UeMm`](super::ue_mm::UeMm) (timer set calculated at procedure start and not
//!   re-calculated until the procedure ends, 4.23.3; GNSS transmission hold; 5GMM #78 list; TAI selection).
//! * [`PlmnsNotAllowedAtLocation`]: the list of "PLMNs not allowed to operate at the present UE location" (4.23.2).
//! * [`select_tai`]: handling of multiple TACs from the lower layers (4.23.5).
//!
//! `no_std` + alloc; no libm (locations are ECEF metres, distances are Euclidean).

#[allow(unused_imports)]
use crate::prelude::*;

use super::t;

/// Satellite NG-RAN RAT type (TS 23.501 5.4.3 / NGAP RAT Information) as known to NAS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SatRat {
    #[default]
    Geo,
    Meo,
    Leo,
    OtherSat,
}

/// Access information from the lower layers: `satellite` (SIB19 / NTN cell) and the RAT type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct AccessInfo {
    pub satellite: bool,
    pub rat: SatRat,
}

impl AccessInfo {
    /// Non-satellite NG-RAN cell.
    pub const TERRESTRIAL: AccessInfo = AccessInfo { satellite: false, rat: SatRat::Geo };
    /// NR(GEO) satellite cell.
    pub const NR_GEO: AccessInfo = AccessInfo { satellite: true, rat: SatRat::Geo };
    /// The satellite timer values apply only for NR(MEO) and NR(GEO) (table notes 12; 4.23.3 NOTE 1A).
    pub fn uses_satellite_timers(&self) -> bool {
        self.satellite && matches!(self.rat, SatRat::Geo | SatRat::Meo)
    }
}

/// All NAS timers of the machines in milliseconds. Terrestrial: [`NasTimerSet::TERRESTRIAL`] (the `Default`);
/// satellite NR(GEO)/NR(MEO): [`NasTimerSet::SATELLITE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NasTimerSet {
    // UE 5GMM (table 10.2.1)
    pub t3510: u64,
    pub t3516: u64,
    pub t3517: u64,
    pub t3519: u64,
    pub t3520: u64,
    pub t3521: u64,
    // AMF 5GMM (table 10.2.2)
    pub t3522: u64,
    pub t3550: u64,
    pub t3555: u64,
    pub t3560: u64,
    pub t3565: u64,
    pub t3570: u64,
    pub t3575: u64,
    // UE 5GSM (table 10.3.1)
    pub t3580: u64,
    pub t3581: u64,
    pub t3582: u64,
    pub t3586: u64,
    // SMF 5GSM (table 10.3.2)
    pub t3590: u64,
    pub t3591: u64,
    pub t3592: u64,
    pub t3594: u64,
}

impl NasTimerSet {
    /// Non-satellite values (tables 10.2.1, 10.2.2, 10.3.1, 10.3.2 default column).
    pub const TERRESTRIAL: NasTimerSet = NasTimerSet {
        t3510: t::T3510,
        t3516: t::T3516,
        t3517: t::T3517,
        t3519: t::T3519,
        t3520: t::T3520,
        t3521: t::T3521,
        t3522: t::T3522,
        t3550: t::T3550,
        t3555: t::T3555,
        t3560: t::T3560,
        t3565: t::T3565,
        t3570: t::T3570,
        t3575: 15_000,
        t3580: t::T3580,
        t3581: t::T3581,
        t3582: t::T3582,
        t3586: 8_000,
        t3590: 15_000,
        t3591: t::T3591,
        t3592: t::T3592,
        t3594: 15_000,
    };

    /// "For access via a satellite NG-RAN cell" values, TS 24.501 V19.8.0 tables 10.2.1, 10.2.2, 10.3.1, 10.3.2
    /// (NR(GEO)/NR(MEO) only). T3575 belongs to the AMF side (table 10.2.2).
    pub const SATELLITE: NasTimerSet = NasTimerSet {
        t3510: 27_000,
        t3516: 35_000,
        t3517: 27_000,
        t3519: 65_000,
        t3520: 20_000,
        t3521: 27_000,
        t3522: 11_000,
        t3550: 11_000,
        t3555: 11_000,
        t3560: 11_000,
        t3565: 11_000,
        t3570: 11_000,
        t3575: 27_000,
        t3580: 21_000,
        t3581: 21_000,
        t3582: 21_000,
        t3586: 13_000,
        t3590: 21_000,
        t3591: 22_000,
        t3592: 22_000,
        t3594: 21_000,
    };

    /// Timer set for the access reported by the lower layers.
    pub fn for_access(a: AccessInfo) -> NasTimerSet {
        if a.uses_satellite_timers() {
            Self::SATELLITE
        } else {
            Self::TERRESTRIAL
        }
    }
}

impl Default for NasTimerSet {
    fn default() -> Self {
        Self::TERRESTRIAL
    }
}

/// 5GMM cause #78 "PLMN not allowed to operate at the present UE location" (TS 24.501 9.11.3.2, 4.23.2).
pub const CAUSE_PLMN_NOT_ALLOWED_AT_LOCATION: u8 = 78;

// ---- 4.23.2 list of PLMNs not allowed to operate at the present UE location --------------------------------

/// One entry: PLMN, geographical location where #78 was received (ECEF metres, if known), UE distance value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NotAllowedEntry {
    pub plmn: [u8; 3],
    pub location_ecef_m: Option<[f64; 3]>,
    /// "UE implementation specific distance value" (m); used only when `location_ecef_m` is `Some`.
    pub distance_m: f64,
    /// Virtual-time deadline of the timer instance (ms).
    pub deadline_ms: u64,
}

/// The list (4.23.2): "shall accommodate three or more entries"; the oldest entry is deleted when it is full.
#[derive(Debug, Clone, PartialEq)]
pub struct PlmnsNotAllowedAtLocation {
    entries: Vec<NotAllowedEntry>,
    capacity: usize,
    /// UE implementation value of the entry timer when the network gave no Lower bound timer value IE.
    pub default_timer_ms: u64,
    /// UE implementation distance value stored with new entries.
    pub distance_m: f64,
}

impl Default for PlmnsNotAllowedAtLocation {
    fn default() -> Self {
        // TBD(owner): the spec leaves the timer and distance to the UE implementation; lab values (Q-NTN11).
        Self { entries: Vec::new(), capacity: 4, default_timer_ms: 12 * 60_000, distance_m: 100_000.0 }
    }
}

fn dist(a: [f64; 3], b: [f64; 3]) -> f64 {
    let (dx, dy, dz) = (a[0] - b[0], a[1] - b[1], a[2] - b[2]);
    sqrt(dx * dx + dy * dy + dz * dz)
}

/// Square root without libm (Newton iteration; adequate for distance comparisons).
fn sqrt(x: f64) -> f64 {
    if !(x > 0.0) {
        return 0.0;
    }
    let mut g = if x > 1.0 { x / 2.0 } else { 1.0 };
    for _ in 0..64 {
        let n = 0.5 * (g + x / g);
        if (n - g).abs() <= 1e-12 * n {
            return n;
        }
        g = n;
    }
    g
}

impl PlmnsNotAllowedAtLocation {
    pub fn with_capacity(capacity: usize) -> Self {
        Self { capacity: capacity.max(3), ..Default::default() }
    }
    pub fn entries(&self) -> &[NotAllowedEntry] {
        &self.entries
    }
    /// Store #78 for `plmn` received at `location` (existing entry of the same PLMN is deleted first; a full list
    /// drops its oldest entry). The timer is `max(lower_bound_ms, default)` (never below the network's lower bound).
    pub fn add(&mut self, now: u64, plmn: [u8; 3], location_ecef_m: Option<[f64; 3]>, lower_bound_ms: Option<u64>) {
        self.entries.retain(|e| e.plmn != plmn);
        if self.entries.len() >= self.capacity {
            self.entries.remove(0);
        }
        let dur = match lower_bound_ms {
            Some(lb) => self.default_timer_ms.max(lb),
            None => self.default_timer_ms,
        };
        self.entries.push(NotAllowedEntry { plmn, location_ecef_m, distance_m: self.distance_m, deadline_ms: now + dur });
    }
    /// Remove entries whose timer expired.
    pub fn expire(&mut self, now: u64) {
        self.entries.retain(|e| e.deadline_ms > now);
    }
    /// 4.23.2: access to a PLMN of the list is allowed only if the current location is known, a location is stored
    /// for the entry and the distance to it exceeds the entry's distance value, or the access is for emergency services.
    pub fn may_attempt(&self, now: u64, plmn: [u8; 3], current_ecef_m: Option<[f64; 3]>, emergency: bool) -> bool {
        if emergency {
            return true;
        }
        match self.entries.iter().find(|e| e.plmn == plmn && e.deadline_ms > now) {
            None => true,
            Some(e) => match (current_ecef_m, e.location_ecef_m) {
                (Some(cur), Some(at)) => dist(cur, at) > e.distance_m,
                _ => false,
            },
        }
    }
    /// Remove the entry when the UE registered to that PLMN (not for emergency services).
    pub fn on_registered(&mut self, plmn: [u8; 3], emergency: bool) {
        if !emergency {
            self.entries.retain(|e| e.plmn != plmn);
        }
    }
    /// The UE may delete an entry when the current location is known, a location is stored and farther than the distance.
    pub fn prune_by_distance(&mut self, current_ecef_m: [f64; 3]) {
        self.entries.retain(|e| match e.location_ecef_m {
            Some(at) => dist(current_ecef_m, at) <= e.distance_m,
            None => true,
        });
    }
}

// ---- 4.23.5 multiple TACs --------------------------------------------------------------------------------

/// A TAI: PLMN (NAS 3-octet encoding) and TAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tai {
    pub plmn: [u8; 3],
    pub tac: [u8; 3],
}

/// UE lists consulted by the TAI selection (TS 24.501 4.23.5).
#[derive(Debug, Clone, Default)]
pub struct TaiLists<'a> {
    /// Current registration area (None: not available).
    pub registration_area: Option<&'a [Tai]>,
    pub allowed: Option<&'a [Tai]>,
    pub non_allowed: Option<&'a [Tai]>,
    pub forbidden_roaming: &'a [Tai],
    pub forbidden_regional: &'a [Tai],
    /// Previous current TAI: kept when it is among the candidates ("the current TAI can be left unchanged").
    pub previous: Option<Tai>,
}

/// Select the current TAI from the TACs broadcast by a satellite cell (4.23.5). Candidates are `plmn` + each TAC.
/// The spec leaves equal candidates to the implementation: the previous TAI when it is a candidate, else the first.
pub fn select_tai(plmn: [u8; 3], tacs: &[[u8; 3]], l: &TaiLists) -> Option<Tai> {
    let cand: Vec<Tai> = tacs.iter().map(|&tac| Tai { plmn, tac }).collect();
    if cand.is_empty() {
        return None;
    }
    let pick = |set: &[Tai]| -> Option<Tai> {
        if let Some(p) = l.previous {
            if set.contains(&p) {
                return Some(p);
            }
        }
        set.first().copied()
    };
    let in_list = |t: &Tai, list: &[Tai]| list.contains(t);
    // a) at least one candidate belongs to the current registration area
    if let Some(area) = l.registration_area {
        let in_area: Vec<Tai> = cand.iter().copied().filter(|t| in_list(t, area)).collect();
        if !in_area.is_empty() {
            // 1) prefer a TAI in the allowed list (if any) and not in the non-allowed list (if any)
            let good: Vec<Tai> = in_area
                .iter()
                .copied()
                .filter(|t| l.allowed.is_none_or(|a| in_list(t, a)) && !l.non_allowed.is_some_and(|n| in_list(t, n)))
                .collect();
            let good = if l.allowed.is_none() && l.non_allowed.is_none() { Vec::new() } else { good };
            if !good.is_empty() {
                return pick(&good);
            }
            // 2) all equal
            return pick(&in_area);
        }
    }
    // b) no registration area / no candidate in it: prefer TAIs in neither forbidden list
    let ok: Vec<Tai> = cand.iter().copied().filter(|t| !in_list(t, l.forbidden_roaming) && !in_list(t, l.forbidden_regional)).collect();
    if !ok.is_empty() {
        return pick(&ok);
    }
    pick(&cand)
}

// ---- UE side state ---------------------------------------------------------------------------------------

/// A retransmission timer whose start waits for the lower layers to transmit (GNSS fix, 5.1.1 NOTE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldTimer {
    T3510,
    T3517,
    T3521,
}

/// NTN state of the UE 5GMM entity ([`UeMm::ntn`](super::ue_mm::UeMm)).
#[derive(Debug, Clone)]
pub struct UeNtn {
    /// Timer values in force: calculated at the start of a NAS procedure and not re-calculated until it ends (4.23.3).
    pub timers: NasTimerSet,
    /// Access last reported by the lower layers; takes effect at the next procedure start.
    pub access: AccessInfo,
    /// Lower layers are waiting for a GNSS fix: retransmission timers of initial UL NAS messages start only when
    /// [`UeNtn::tx_released`] says the message was actually transmitted (T3510 "transmission of REGISTRATION REQUEST").
    pub tx_hold: bool,
    pub held: Option<HeldTimer>,
    /// PLMN of the serving cell (from the lower layers) used to store 5GMM cause #78.
    pub serving_plmn: Option<[u8; 3]>,
    /// UE location (ECEF metres) when known.
    pub location_ecef_m: Option<[f64; 3]>,
    pub plmns_not_allowed: PlmnsNotAllowedAtLocation,
}

impl Default for UeNtn {
    fn default() -> Self {
        Self {
            timers: NasTimerSet::TERRESTRIAL,
            access: AccessInfo::TERRESTRIAL,
            tx_hold: false,
            held: None,
            serving_plmn: None,
            location_ecef_m: None,
            plmns_not_allowed: PlmnsNotAllowedAtLocation::default(),
        }
    }
}

impl UeNtn {
    /// Latch the timer set of the reported access (called when a NAS procedure starts).
    pub fn latch(&mut self) {
        self.timers = NasTimerSet::for_access(self.access);
    }
}
