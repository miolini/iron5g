//! Scheduling Request procedure (TS 38.321 V19.4.0 clause 5.4.4): SR_COUNTER, sr-ProhibitTimer,
//! sr-TransMax, SR transmission occasions and the random-access fallback.
//!
//! One [`SrConfig`] per RRC schedulingRequestId; a triggered SR is pending until cancelled
//! (BSR/data in a MAC PDU, grant accommodating all pending data) or until sr-TransMax SRs went
//! unanswered. Occasions are given as period/offset in slots of the cell numerology (the PUCCH
//! SR resource periodicity of WP-10, converted by the caller).

#[allow(unused_imports)]
use crate::prelude::*;

use super::timer::{ms_to_slots, Timer};
use super::traits::{RaReason, RrcNotify, UciTx};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SrConfig {
    pub id: u8,
    /// sr-ProhibitTimer in ms (0 allowed); `None` = not configured (no prohibit).
    pub prohibit_ms: Option<u32>,
    /// sr-TransMax (RRC enumerates 4..64).
    pub trans_max: u8,
    /// Occasion period and offset in slots; `None` = no valid PUCCH resource configured.
    pub occasion: Option<(u32, u32)>,
}

#[derive(Debug, Clone)]
struct SrState {
    cfg: SrConfig,
    pending: bool,
    counter: u8,
    prohibit: Timer,
}

#[derive(Debug, Clone)]
pub struct SrEntity {
    mu: u8,
    srs: Vec<SrState>,
}

/// Environment of one poll.
#[derive(Debug, Clone, Copy, Default)]
pub struct SrEnv {
    /// The slot overlaps a measurement gap.
    pub in_measurement_gap: bool,
    /// The SR PUCCH resource of this slot overlaps a UL-SCH transmission.
    pub overlaps_ul_sch: bool,
}

impl SrEntity {
    pub fn new(mu: u8, cfgs: Vec<SrConfig>) -> Self {
        Self { mu, srs: cfgs.into_iter().map(|cfg| SrState { cfg, pending: false, counter: 0, prohibit: Timer::new() }).collect() }
    }

    fn state(&mut self, id: u8) -> Option<&mut SrState> {
        self.srs.iter_mut().find(|s| s.cfg.id == id)
    }

    /// Trigger an SR (Regular BSR). SR_COUNTER is reset when no other SR of the same
    /// configuration is pending.
    pub fn trigger(&mut self, id: u8) {
        if let Some(s) = self.state(id) {
            if !s.pending {
                s.counter = 0;
            }
            s.pending = true;
        }
    }

    pub fn is_pending(&self, id: u8) -> bool {
        self.srs.iter().any(|s| s.cfg.id == id && s.pending)
    }

    pub fn any_pending(&self) -> bool {
        self.srs.iter().any(|s| s.pending)
    }

    pub fn counter(&self, id: u8) -> u8 {
        self.srs.iter().find(|s| s.cfg.id == id).map_or(0, |s| s.counter)
    }

    /// Cancel all pending SRs and stop their prohibit timers (BSR sent / grant fits all data).
    pub fn cancel_all(&mut self) {
        for s in &mut self.srs {
            s.pending = false;
            s.prohibit.stop();
        }
    }

    /// Run the procedure for slot `now`.
    pub fn poll(&mut self, now: u64, env: SrEnv, uci: &mut dyn UciTx, rrc: &mut dyn RrcNotify) {
        for i in 0..self.srs.len() {
            self.srs[i].prohibit.fire(now);
            if !self.srs[i].pending {
                continue;
            }
            let cfg = self.srs[i].cfg;
            let Some((period, offset)) = cfg.occasion else {
                // No valid PUCCH resource: random access, cancel the pending SR.
                self.srs[i].pending = false;
                rrc.start_random_access(RaReason::NoSrResource);
                continue;
            };
            let on_occasion = period > 0 && now >= u64::from(offset) && (now - u64::from(offset)) % u64::from(period) == 0;
            if !on_occasion || env.in_measurement_gap || env.overlaps_ul_sch || self.srs[i].prohibit.active(now) {
                continue;
            }
            if self.srs[i].counter < cfg.trans_max {
                self.srs[i].counter += 1;
                uci.send_sr(cfg.id);
                if let Some(ms) = cfg.prohibit_ms {
                    self.srs[i].prohibit.start(now, ms_to_slots(ms, self.mu));
                }
            } else {
                // sr-TransMax reached: release PUCCH/SRS, clear grants, random access, cancel all SRs.
                rrc.release_pucch_srs();
                rrc.clear_configured_grants();
                rrc.start_random_access(RaReason::SchedulingRequestFailure);
                self.cancel_all();
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::mock::{MockRrc, MockUci};

    fn cfg(trans_max: u8) -> SrConfig {
        SrConfig { id: 0, prohibit_ms: Some(2), trans_max, occasion: Some((5, 1)) }
    }

    #[test]
    fn sends_on_occasions_with_prohibit_and_counts() {
        let mut sr = SrEntity::new(0, vec![cfg(4)]);
        let (mut u, mut r) = (MockUci::default(), MockRrc::default());
        sr.trigger(0);
        let mut sent_at = vec![];
        for now in 0..40 {
            let n = u.srs.len();
            sr.poll(now, SrEnv::default(), &mut u, &mut r);
            if u.srs.len() > n {
                sent_at.push(now);
            }
        }
        // occasions at 1, 6, 11, 16, ... with a 2-slot prohibit timer never blocking a 5-slot period; max 4 SRs
        assert_eq!(sent_at, vec![1, 6, 11, 16]);
        // 5th occasion (21): counter == trans_max -> failure
        assert_eq!(r.random_access, vec![RaReason::SchedulingRequestFailure]);
        assert_eq!(r.released_pucch, 1);
        assert!(!sr.any_pending());
    }

    #[test]
    fn prohibit_timer_blocks_back_to_back_occasions() {
        let c = SrConfig { id: 0, prohibit_ms: Some(10), trans_max: 8, occasion: Some((2, 0)) };
        let mut sr = SrEntity::new(0, vec![c]);
        let (mut u, mut r) = (MockUci::default(), MockRrc::default());
        sr.trigger(0);
        let mut sent = vec![];
        for now in 0..30 {
            let n = u.srs.len();
            sr.poll(now, SrEnv::default(), &mut u, &mut r);
            if u.srs.len() > n {
                sent.push(now);
            }
        }
        assert_eq!(sent, vec![0, 10, 20]);
        assert_eq!(sr.counter(0), 3);
    }

    #[test]
    fn cancel_gap_overlap_and_no_resource() {
        let mut sr = SrEntity::new(0, vec![cfg(4)]);
        let (mut u, mut r) = (MockUci::default(), MockRrc::default());
        sr.trigger(0);
        sr.poll(1, SrEnv { in_measurement_gap: true, overlaps_ul_sch: false }, &mut u, &mut r);
        sr.poll(1, SrEnv { in_measurement_gap: false, overlaps_ul_sch: true }, &mut u, &mut r);
        assert!(u.srs.is_empty());
        sr.cancel_all();
        sr.poll(6, SrEnv::default(), &mut u, &mut r);
        assert!(u.srs.is_empty());
        let mut sr = SrEntity::new(0, vec![SrConfig { occasion: None, ..cfg(4) }]);
        sr.trigger(0);
        sr.poll(0, SrEnv::default(), &mut u, &mut r);
        assert_eq!(r.random_access, vec![RaReason::NoSrResource]);
        assert!(!sr.any_pending());
    }

    #[test]
    fn counter_resets_on_new_trigger_only_when_none_pending() {
        let mut sr = SrEntity::new(0, vec![cfg(4)]);
        let (mut u, mut r) = (MockUci::default(), MockRrc::default());
        sr.trigger(0);
        sr.poll(1, SrEnv::default(), &mut u, &mut r);
        assert_eq!(sr.counter(0), 1);
        sr.trigger(0); // already pending: no reset
        assert_eq!(sr.counter(0), 1);
        sr.cancel_all();
        sr.trigger(0);
        assert_eq!(sr.counter(0), 0);
    }
}
