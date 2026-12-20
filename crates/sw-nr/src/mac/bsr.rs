//! Buffer Status Reporting (TS 38.321 V19.4.0 clause 5.4.5): Regular, Periodic and Padding BSR
//! triggers, format selection (Short / Long / Short Truncated / Long Truncated), the
//! "cancel when the grant fits all data but not the BSR" rule, and the periodicBSR-Timer /
//! retxBSR-Timer.
//!
//! The entity is polled with the per-LC pending bytes ([`LcView`]) once per slot; data
//! arrival is detected as an increase of an LC's pending bytes (RLC/PDCP data becoming
//! available). Values of the buffer-size tables are in `ce.rs` ([`bs5_index`]/[`bs8_index`]).

#[allow(unused_imports)]
use crate::prelude::*;

use super::ce::{bs5_index, bs8_index, LongBsr, MacCe};
use super::pdu::sdu_size;
use super::timer::{ms_to_slots, Timer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BsrConfig {
    /// periodicBSR-Timer in ms (None = infinity).
    pub periodic_ms: Option<u32>,
    /// retxBSR-Timer in ms (None = infinity).
    pub retx_ms: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BsrTrigger {
    Regular,
    Periodic,
    Padding,
}

/// Snapshot of one logical channel for BSR purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LcView {
    pub lcid: u8,
    pub lcg: u8,
    pub priority: u8,
    pub pending: u32,
    pub sr_mask: bool,
    pub has_sr_resource: bool,
    pub sr_config: Option<u8>,
    pub sr_delay_slots: Option<u64>,
}

/// Which BSR to put into a MAC PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BsrFormat {
    Short { lcg: u8 },
    Long,
    ShortTruncated { lcg: u8 },
    /// LCGs to report, in decreasing priority order.
    LongTruncated { lcgs: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BsrDecision {
    pub trigger: BsrTrigger,
    pub format: BsrFormat,
}

/// Octets of MAC PDU space a BSR of `format` takes, subheader included.
pub fn bsr_size(format: &BsrFormat, lcgs_with_data: usize) -> usize {
    match format {
        BsrFormat::Short { .. } | BsrFormat::ShortTruncated { .. } => 2,
        BsrFormat::Long => 2 + 1 + lcgs_with_data,
        BsrFormat::LongTruncated { lcgs } => 2 + 1 + lcgs.len(),
    }
}

/// Outputs of a poll: SR triggers raised by Regular BSRs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BsrPoll {
    /// SR configurations to trigger now (SR for the Regular BSR, 5.4.4).
    pub trigger_sr: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct BsrEntity {
    cfg: BsrConfig,
    mu: u8,
    periodic: Timer,
    retx: Timer,
    regular_pending: bool,
    periodic_pending: bool,
    /// LC that triggered the pending Regular BSR (for SR selection).
    trigger_lc: Option<LcView>,
    /// logicalChannelSR-DelayTimer: SR is deferred until it expires.
    delay: Timer,
    delayed_sr: Option<u8>,
    prev: Vec<u32>,
}

impl BsrEntity {
    pub fn new(cfg: BsrConfig, mu: u8, now: u64) -> Self {
        let mut e = Self {
            cfg,
            mu,
            periodic: Timer::new(),
            retx: Timer::new(),
            regular_pending: false,
            periodic_pending: false,
            trigger_lc: None,
            delay: Timer::new(),
            delayed_sr: None,
            prev: Vec::new(),
        };
        e.start_periodic(now);
        e.start_retx(now);
        e
    }

    fn start_periodic(&mut self, now: u64) {
        if let Some(ms) = self.cfg.periodic_ms {
            self.periodic.start(now, ms_to_slots(ms, self.mu));
        }
    }
    fn start_retx(&mut self, now: u64) {
        if let Some(ms) = self.cfg.retx_ms {
            self.retx.start(now, ms_to_slots(ms, self.mu));
        }
    }

    pub fn regular_pending(&self) -> bool {
        self.regular_pending
    }
    pub fn periodic_pending(&self) -> bool {
        self.periodic_pending
    }
    pub fn any_pending(&self) -> bool {
        self.regular_pending || self.periodic_pending
    }
    pub fn periodic_running(&self) -> bool {
        self.periodic.running()
    }
    pub fn retx_running(&self) -> bool {
        self.retx.running()
    }

    /// Per-slot poll: timers and data-arrival detection. `lcs` must have a stable order.
    pub fn poll(&mut self, now: u64, lcs: &[LcView]) -> BsrPoll {
        let mut out = BsrPoll::default();
        if self.periodic.fire(now) {
            self.periodic_pending = true;
        }
        if self.retx.fire(now) && lcs.iter().any(|l| l.pending > 0) {
            self.regular_pending = true;
            self.trigger_lc = lcs.iter().filter(|l| l.pending > 0).min_by_key(|l| l.priority).copied();
            self.queue_sr(now, &mut out);
        }
        if self.prev.len() != lcs.len() {
            self.prev = vec![0; lcs.len()];
        }
        // Data arrival, higher priority first so one arrival does not mask a higher one.
        let mut order: Vec<usize> = (0..lcs.len()).collect();
        order.sort_by_key(|&i| (lcs[i].priority, i));
        let mut snapshot = self.prev.clone();
        for i in order {
            if lcs[i].pending > snapshot[i] {
                // None of the LCs has data available, or this LC is of higher priority than every LC
                // (itself included) that already has data available (5.4.5 Regular BSR).
                let had_none = snapshot.iter().all(|&x| x == 0);
                let higher = lcs.iter().enumerate().all(|(j, l)| snapshot[j] == 0 || lcs[i].priority < l.priority);
                if had_none || higher {
                    self.regular_pending = true;
                    self.trigger_lc = Some(lcs[i]);
                    self.queue_sr(now, &mut out);
                }
                snapshot[i] = lcs[i].pending;
            }
        }
        for (p, l) in self.prev.iter_mut().zip(lcs) {
            *p = l.pending;
        }
        // logicalChannelSR-DelayTimer expiry: trigger the deferred SR if the BSR is still pending.
        if self.delay.fire(now) && self.regular_pending {
            if let Some(id) = self.delayed_sr.take() {
                out.trigger_sr.push(id);
            }
        }
        out
    }

    fn queue_sr(&mut self, now: u64, out: &mut BsrPoll) {
        let Some(lc) = self.trigger_lc else { return };
        if lc.sr_mask {
            return;
        }
        let Some(id) = lc.sr_config.filter(|_| lc.has_sr_resource) else { return };
        match lc.sr_delay_slots {
            Some(d) if !self.delay.running() => {
                self.delay.start(now, d);
                self.delayed_sr = Some(id);
            }
            Some(_) => {}
            None => out.trigger_sr.push(id),
        }
    }

    /// Decide the Regular/Periodic BSR for a new UL transmission of `tb_bytes` octets, applying
    /// the cancel rule of 5.4.5 ("grant fits all data but not additionally the BSR"). Returns the
    /// format to place before running LCP. Cancels triggered BSRs when the rule applies.
    pub fn decide_regular_periodic(&mut self, tb_bytes: usize, lcs: &[LcView]) -> Option<BsrDecision> {
        if !self.any_pending() {
            return None;
        }
        let trigger = if self.regular_pending { BsrTrigger::Regular } else { BsrTrigger::Periodic };
        let with_data = lcgs_with_data(lcs);
        let format = if with_data.len() > 1 {
            BsrFormat::Long
        } else {
            let lcg = with_data.first().copied().unwrap_or_else(|| lcs.iter().min_by_key(|l| l.priority).map_or(0, |l| l.lcg));
            BsrFormat::Short { lcg }
        };
        let size = bsr_size(&format, with_data.len());
        let data_all: usize = lcs.iter().filter(|l| l.pending > 0).map(|l| sdu_size(l.pending as usize)).sum();
        if data_all <= tb_bytes && tb_bytes < data_all + size {
            self.cancel_triggered();
            return None;
        }
        if tb_bytes < size {
            return None;
        }
        Some(BsrDecision { trigger, format })
    }

    /// Padding BSR (5.4.5) given the octets of padding left after multiplexing and the buffer
    /// state after LCP. `None` if padding is too small for even a Short BSR plus subheader.
    pub fn decide_padding(&self, padding_bytes: usize, lcs_after: &[LcView]) -> Option<BsrDecision> {
        let with_data = lcgs_with_data(lcs_after);
        if padding_bytes < 2 {
            return None;
        }
        let long_size = bsr_size(&BsrFormat::Long, with_data.len());
        let format = if with_data.is_empty() {
            // Nothing buffered: a Short BSR reporting 0 is the smallest valid report (LCG 0).
            BsrFormat::Short { lcg: 0 }
        } else if padding_bytes >= long_size {
            BsrFormat::Long
        } else if with_data.len() <= 1 {
            BsrFormat::Short { lcg: with_data.first().copied().unwrap_or(0) }
        } else {
            // Truncated: as many LCGs as fit, in decreasing priority of their highest-priority LC.
            let ranked = lcgs_by_priority(lcs_after, &with_data);
            let fit = padding_bytes.saturating_sub(3).min(ranked.len());
            if fit >= 2 {
                BsrFormat::LongTruncated { lcgs: ranked[..fit].to_vec() }
            } else {
                BsrFormat::ShortTruncated { lcg: ranked[0] }
            }
        };
        Some(BsrDecision { trigger: BsrTrigger::Padding, format })
    }

    /// Build the CE with buffer sizes from the state after LCP (`lcs_after`). The 5-bit table is
    /// used for Short formats, the 8-bit table for Long formats.
    pub fn build_ce(format: &BsrFormat, lcs_after: &[LcView]) -> MacCe {
        let total = |g: u8| -> u32 { lcs_after.iter().filter(|l| l.lcg == g).map(|l| l.pending).sum() };
        match format {
            BsrFormat::Short { lcg } => MacCe::ShortBsr { lcg: *lcg, bs: bs5_index(total(*lcg)) },
            BsrFormat::ShortTruncated { lcg } => MacCe::ShortTruncatedBsr { lcg: *lcg, bs: bs5_index(total(*lcg)) },
            BsrFormat::Long => {
                let g = lcgs_with_data(lcs_after);
                MacCe::LongBsr(long(&g, &total))
            }
            BsrFormat::LongTruncated { lcgs } => {
                let mut sorted = lcgs.clone();
                sorted.sort_unstable();
                MacCe::LongTruncatedBsr(long(&sorted, &total))
            }
        }
    }

    /// A BSR was included in a MAC PDU for transmission: cancel triggered BSRs (not for Long
    /// Truncated BSR, 5.4.5) and (re)start periodicBSR-Timer except for Long Truncated BSR.
    pub fn on_bsr_included(&mut self, now: u64, decision: &BsrDecision) {
        let long_trunc = matches!(decision.format, BsrFormat::LongTruncated { .. });
        if !long_trunc {
            self.cancel_triggered();
            self.start_periodic(now);
        }
        self.start_retx(now);
    }

    /// An UL grant for new data arrived: restart retxBSR-Timer (5.4.5).
    pub fn on_new_data_grant(&mut self, now: u64) {
        self.start_retx(now);
    }

    pub fn cancel_triggered(&mut self) {
        self.regular_pending = false;
        self.periodic_pending = false;
        self.trigger_lc = None;
        self.delay.stop();
        self.delayed_sr = None;
    }
}

fn long(lcgs: &[u8], total: &dyn Fn(u8) -> u32) -> LongBsr {
    let mut bitmap = 0u8;
    let mut bs = Vec::new();
    for &g in lcgs {
        bitmap |= 1 << g;
    }
    for g in 0..8u8 {
        if bitmap & (1 << g) != 0 {
            bs.push(bs8_index(total(g)));
        }
    }
    LongBsr { bitmap, bs }
}

/// Number of distinct LCGs with data available.
pub fn lcg_count_with_data(lcs: &[LcView]) -> usize {
    lcgs_with_data(lcs).len()
}

fn lcgs_with_data(lcs: &[LcView]) -> Vec<u8> {
    let mut g: Vec<u8> = lcs.iter().filter(|l| l.pending > 0).map(|l| l.lcg).collect();
    g.sort_unstable();
    g.dedup();
    g
}

fn lcgs_by_priority(lcs: &[LcView], with_data: &[u8]) -> Vec<u8> {
    let mut v: Vec<(u8, u8)> = with_data
        .iter()
        .map(|&g| (lcs.iter().filter(|l| l.lcg == g).map(|l| l.priority).min().unwrap_or(u8::MAX), g))
        .collect();
    v.sort_unstable();
    v.into_iter().map(|(_, g)| g).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lc(lcid: u8, lcg: u8, prio: u8, pending: u32) -> LcView {
        LcView { lcid, lcg, priority: prio, pending, sr_mask: false, has_sr_resource: true, sr_config: Some(0), sr_delay_slots: None }
    }

    fn cfg() -> BsrConfig {
        BsrConfig { periodic_ms: Some(10), retx_ms: Some(40) }
    }

    #[test]
    fn regular_bsr_on_first_data_and_higher_priority_only() {
        let mut b = BsrEntity::new(cfg(), 0, 0);
        let l = |a: u32, c: u32, d: u32| [lc(1, 0, 1, a), lc(4, 1, 5, c), lc(9, 2, 9, d)];
        assert!(b.poll(1, &l(0, 0, 0)).trigger_sr.is_empty());
        // data on low-priority LC4: first data -> regular BSR + SR
        let r = b.poll(2, &l(0, 100, 0));
        assert!(b.regular_pending());
        assert_eq!(r.trigger_sr, vec![0]);
        b.cancel_triggered();
        // more data on the same LC: no new trigger
        assert!(b.poll(3, &l(0, 200, 0)).trigger_sr.is_empty());
        assert!(!b.regular_pending());
        // data on a LOWER-priority LC while LC4 has data: no trigger
        assert!(b.poll(4, &l(0, 200, 10)).trigger_sr.is_empty());
        assert!(!b.regular_pending());
        // data on the higher-priority LC1: trigger
        let r = b.poll(5, &l(50, 200, 10));
        assert!(b.regular_pending());
        assert_eq!(r.trigger_sr, vec![0]);
    }

    #[test]
    fn sr_mask_and_delay_timer() {
        let mut b = BsrEntity::new(cfg(), 0, 0);
        let mut masked = lc(1, 0, 1, 10);
        masked.sr_mask = true;
        assert!(b.poll(1, &[masked]).trigger_sr.is_empty());
        assert!(b.regular_pending());
        b.cancel_triggered();
        let mut b = BsrEntity::new(cfg(), 0, 0);
        let mut d = lc(1, 0, 1, 10);
        d.sr_delay_slots = Some(5);
        assert!(b.poll(1, &[d]).trigger_sr.is_empty());
        assert!(b.poll(5, &[d]).trigger_sr.is_empty());
        assert_eq!(b.poll(6, &[d]).trigger_sr, vec![0]);
    }

    #[test]
    fn periodic_and_retx_timers() {
        let mut b = BsrEntity::new(cfg(), 0, 0);
        assert!(!b.any_pending());
        b.poll(10, &[]);
        assert!(b.periodic_pending() && !b.regular_pending());
        // retxBSR-Timer at 40 with data -> regular
        let mut b = BsrEntity::new(cfg(), 0, 0);
        let l = [lc(1, 0, 1, 10)];
        b.poll(1, &l);
        b.cancel_triggered();
        b.poll(39, &l);
        assert!(!b.regular_pending());
        b.poll(40, &l);
        assert!(b.regular_pending());
    }

    #[test]
    fn format_selection_and_cancel_rule() {
        let mut b = BsrEntity::new(cfg(), 0, 0);
        let one = [lc(1, 0, 1, 50)];
        b.poll(1, &one);
        let d = b.decide_regular_periodic(100, &one).unwrap();
        assert_eq!(d.format, BsrFormat::Short { lcg: 0 });
        let two = [lc(1, 0, 1, 50), lc(4, 3, 5, 400)];
        let d = b.decide_regular_periodic(1000, &two).unwrap();
        assert_eq!(d.format, BsrFormat::Long);
        // grant exactly fits the data (52 + 403 = 455) but not additionally the BSR (2 + 1 + 2 = 5)
        assert!(b.decide_regular_periodic(455, &two).is_none());
        assert!(!b.any_pending());
    }

    #[test]
    fn padding_bsr_formats() {
        let b = BsrEntity::new(cfg(), 0, 0);
        let three = [lc(1, 0, 1, 50), lc(4, 3, 5, 400), lc(5, 6, 8, 5)];
        assert_eq!(b.decide_padding(1, &three), None);
        assert_eq!(b.decide_padding(2, &three).unwrap().format, BsrFormat::ShortTruncated { lcg: 0 });
        assert_eq!(b.decide_padding(4, &three).unwrap().format, BsrFormat::ShortTruncated { lcg: 0 });
        assert_eq!(b.decide_padding(5, &three).unwrap().format, BsrFormat::LongTruncated { lcgs: vec![0, 3] });
        assert_eq!(b.decide_padding(6, &three).unwrap().format, BsrFormat::Long);
        let single = [lc(1, 2, 1, 5)];
        assert_eq!(b.decide_padding(2, &single).unwrap().format, BsrFormat::Short { lcg: 2 });
    }

    #[test]
    fn ce_values_and_timer_restart() {
        let l = [lc(1, 0, 1, 50), lc(4, 3, 5, 400)];
        match BsrEntity::build_ce(&BsrFormat::Long, &l) {
            MacCe::LongBsr(x) => {
                assert_eq!(x.bitmap, 0b1001);
                assert_eq!(x.bs, vec![bs8_index(50), bs8_index(400)]);
            }
            _ => unreachable!(),
        }
        assert_eq!(BsrEntity::build_ce(&BsrFormat::Short { lcg: 3 }, &l), MacCe::ShortBsr { lcg: 3, bs: bs5_index(400) });
        let mut b = BsrEntity::new(cfg(), 0, 0);
        b.poll(10, &[]);
        assert!(b.periodic_pending());
        let dec = BsrDecision { trigger: BsrTrigger::Periodic, format: BsrFormat::Long };
        b.on_bsr_included(10, &dec);
        assert!(!b.periodic_pending());
        b.poll(19, &[]);
        assert!(!b.periodic_pending());
        b.poll(20, &[]);
        assert!(b.periodic_pending());
        // long truncated: no cancel, no periodic restart
        let mut b = BsrEntity::new(cfg(), 0, 0);
        b.poll(10, &[]);
        b.on_bsr_included(10, &BsrDecision { trigger: BsrTrigger::Padding, format: BsrFormat::LongTruncated { lcgs: vec![0, 1] } });
        assert!(b.periodic_pending());
    }
}
