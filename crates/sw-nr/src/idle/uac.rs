//! Unified access control in the UE (TS 38.331 V19.4.0 5.3.14, UAC-BarringInfo of SIB1).
//!
//! Timers: T302 is owned by `rrc_proc::ue::RrcUe` (the caller passes `t302_running`); T390 per access
//! category lives here. `uac-BarringFactorForAI3` (Rel-17 extension) and MPS redirection exemptions are not
//! modelled. TS 38.304 5.3.2: UAC restrictions are ignored for cell reselection (this module is only used
//! for NAS-initiated access attempts and RNA updates).

use super::Ms;
use crate::prelude::*;
use crate::rrc::engine::V;

/// `uac-BarringFactor` p00..p95 as probabilities.
pub const BARRING_FACTOR: [f32; 16] = [0.0, 0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.40, 0.50, 0.60, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95];
/// `uac-BarringTime` s4..s512 in seconds.
pub const BARRING_TIME_S: [u32; 8] = [4, 8, 16, 32, 64, 128, 256, 512];

/// One `UAC-BarringInfoSet`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BarringSet {
    pub factor: f32,
    pub time_s: u32,
    /// Bit i set = access identity (i+1) is allowed unconditionally; the ASN.1 BIT STRING (7) lists AI 1,2,11,12,13,14,15 in this order.
    pub for_access_identity: [bool; 7],
}

/// Access identities in the order of `uac-BarringForAccessIdentity` (first bit = AI 1).
pub const AI_ORDER: [u8; 7] = [1, 2, 11, 12, 13, 14, 15];

#[derive(Debug, Clone, PartialEq)]
enum CatList {
    Explicit(Vec<(u8, u8)>),
    Implicit(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct UacInfo {
    sets: Vec<BarringSet>,
    common: Option<Vec<(u8, u8)>>,
    per_plmn: Vec<(u8, Option<CatList>)>,
}

impl UacInfo {
    /// Read `uac-BarringInfo` from a decoded SIB1; `None` when it is absent (no barring).
    pub fn from_sib1(sib1: &V) -> Option<UacInfo> {
        let u = sib1.get("uac-BarringInfo")?;
        let mut sets = Vec::new();
        for s in u.get("uac-BarringInfoSetList")?.list()? {
            let f = s.get("uac-BarringFactor")?.int()? as usize;
            let t = s.get("uac-BarringTime")?.int()? as usize;
            let (b, n) = match s.get("uac-BarringForAccessIdentity")? {
                V::Bits(b, n) => (b.clone(), *n),
                _ => return None,
            };
            let mut ai = [false; 7];
            for (i, a) in ai.iter_mut().enumerate().take(n) {
                *a = (b[i / 8] >> (7 - i % 8)) & 1 == 1;
            }
            sets.push(BarringSet { factor: *BARRING_FACTOR.get(f)?, time_s: *BARRING_TIME_S.get(t)?, for_access_identity: ai });
        }
        let per_cat = |l: &V| -> Option<Vec<(u8, u8)>> { l.list()?.iter().map(|e| Some((e.get("accessCategory")?.int()? as u8, e.get("uac-barringInfoSetIndex")?.int()? as u8))).collect() };
        let common = u.get("uac-BarringForCommon").and_then(per_cat);
        let mut per_plmn = Vec::new();
        if let Some(l) = u.get("uac-BarringPerPLMN-List").and_then(|x| x.list()) {
            for e in l {
                let idx = e.get("plmn-IdentityIndex")?.int()? as u8;
                let list = match e.get("uac-ACBarringListType").and_then(|x| x.alt()) {
                    Some(("uac-ExplicitACBarringList", v)) => per_cat(v).map(CatList::Explicit),
                    Some(("uac-ImplicitACBarringList", v)) => Some(CatList::Implicit(v.list()?.iter().filter_map(|x| x.int().map(|i| i as u8)).collect())),
                    _ => None,
                };
                per_plmn.push((idx, list));
            }
        }
        Some(UacInfo { sets, common, per_plmn })
    }

    fn set(&self, idx: u8) -> Option<BarringSet> {
        self.sets.get(usize::from(idx).checked_sub(1)?).copied()
    }

    /// "UAC barring parameter" for `ac` (5.3.14.2), or `None` = access allowed. `plmn_index` is the 1-based
    /// `plmn-IdentityIndex` of the selected PLMN in `plmn-IdentityInfoList`.
    pub fn parameter_for(&self, ac: u8, plmn_index: u8) -> Option<BarringSet> {
        let explicit = |l: &[(u8, u8)]| l.iter().find(|(c, _)| *c == ac).and_then(|(_, i)| self.set(*i));
        if let Some((_, list)) = self.per_plmn.iter().find(|(i, _)| *i == plmn_index) {
            // the selected entry is used irrespective of uac-BarringForCommon (absent list = allowed)
            return match list {
                Some(CatList::Explicit(l)) => explicit(l),
                Some(CatList::Implicit(l)) => l.get(usize::from(ac).checked_sub(1)?).and_then(|i| self.set(*i)),
                None => None,
            };
        }
        self.common.as_deref().and_then(explicit)
    }
}

/// Outcome of the access barring check for upper layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UacResult {
    Allowed,
    /// Barred for this access category.
    Barred,
    /// T302 running: barred for all categories except 0 and 2 (and also 2 when T390 runs for it).
    BarredAllExcept0And2,
    BarredAllExcept0,
}

/// The UE's UAC state: T390 per access category.
#[derive(Debug, Clone, Default)]
pub struct UacState {
    t390: Vec<(u8, Ms)>,
}

impl UacState {
    #[cfg(test)]
    pub(crate) fn t390_insert_for_test(&mut self, ac: u8, expires: Ms) {
        self.t390.push((ac, expires));
    }

    pub fn t390_running(&self, ac: u8, now: Ms) -> bool {
        self.t390.iter().any(|(a, e)| *a == ac && *e > now)
    }

    /// Access barring check (5.3.14.2 + 5.3.14.5). `access_identities`: AIs indicated by NAS (TS 24.501);
    /// `rand` yields uniform numbers in [0, 1).
    #[allow(clippy::too_many_arguments)]
    pub fn check(&mut self, info: Option<&UacInfo>, ac: u8, access_identities: &[u8], plmn_index: u8, t302_running: bool, now: Ms, rand: &mut dyn FnMut() -> f32) -> UacResult {
        let barred = if self.t390_running(ac, now) {
            true
        } else if t302_running {
            ac != 2 && ac != 0
        } else if ac == 0 {
            false
        } else {
            match info.and_then(|i| i.parameter_for(ac, plmn_index)) {
                None => false,
                Some(p) => self.barring_check(&p, access_identities, ac, now, rand),
            }
        };
        if !barred {
            return UacResult::Allowed;
        }
        if t302_running {
            if self.t390_running(2, now) {
                UacResult::BarredAllExcept0
            } else {
                UacResult::BarredAllExcept0And2
            }
        } else {
            UacResult::Barred
        }
    }

    /// 5.3.14.5.
    fn barring_check(&mut self, p: &BarringSet, ais: &[u8], ac: u8, now: Ms, rand: &mut dyn FnMut() -> f32) -> bool {
        // Access Identities 1, 2, 11-15 with the corresponding bit zero: allowed
        let exempt = ais.iter().filter(|a| AI_ORDER.contains(a)).any(|a| {
            let pos = AI_ORDER.iter().position(|x| x == a).unwrap_or(0);
            !p.for_access_identity[pos]
        });
        if exempt {
            return false;
        }
        let allowed = rand() < p.factor;
        if !allowed {
            let t = (0.7 + 0.6 * rand()) * (p.time_s as f32) * 1000.0;
            self.t390.retain(|(a, _)| *a != ac);
            self.t390.push((ac, now + t as Ms));
        }
        !allowed
    }

    /// Stop T390 for all access categories (5.3.3.4 reception of RRCSetup, 5.3.7.3, 5.3.3.6 cell (re)selection); returns the
    /// categories whose barring is thereby alleviated (5.3.14.4, T302 not running: the caller checks).
    pub fn stop_all(&mut self) -> Vec<u8> {
        self.t390.drain(..).map(|(a, _)| a).collect()
    }

    /// Categories whose barring is alleviated at `now` (5.3.14.4): T390 expired (and T302 not running), or T302
    /// stopped/expired for categories without a running T390. Returns the categories to inform upper layers about.
    pub fn alleviated(&mut self, now: Ms, t302_running: bool) -> Vec<u8> {
        let mut out = Vec::new();
        self.t390.retain(|(a, e)| {
            if *e <= now {
                if *a == 2 || !t302_running {
                    out.push(*a);
                }
                false
            } else {
                true
            }
        });
        out
    }
}

