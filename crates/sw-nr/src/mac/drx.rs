//! DRX (TS 38.321 V19.4.0 clause 5.7): long and short cycles, drx-onDurationTimer,
//! drx-InactivityTimer, per-process drx-HARQ-RTT-TimerDL/UL and drx-RetransmissionTimerDL/UL,
//! drx-ShortCycleTimer, DRX Command and Long DRX Command MAC CEs, and Active Time.
//!
//! Time is the absolute slot counter of the numerology `mu`; a subframe is `2^mu` slots, and the
//! cycle condition uses `[(SFN x 10) + subframe]`, i.e. the subframe count modulo 10240.
//! Timer granularity is the slot: symbol-valued HARQ RTT timers round up to whole slots and
//! `drx-SlotOffset` / sub-millisecond on-durations (1/32 ms units) round up to whole slots; this
//! is an implementation choice recorded in PROGRESS.md (the UE only acts on slot boundaries).
//!
//! The same state machine is used by the gNB as a mirror of the UE (the gNB knows every PDCCH it
//! sends and every HARQ timing it configured), so the scheduler can avoid sleeping UEs.

#[allow(unused_imports)]
use crate::prelude::*;

use super::timer::{ms_to_slots, symbols_to_slots, Timer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortCycle {
    /// drx-ShortCycle in ms.
    pub cycle_ms: u32,
    /// drx-ShortCycleTimer, in multiples of drx-ShortCycle.
    pub timer_multiples: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrxConfig {
    pub mu: u8,
    /// drx-onDurationTimer in units of 1/32 ms (subMilliSeconds value, or milliSeconds x 32).
    pub on_duration_x32: u32,
    /// drx-InactivityTimer in ms.
    pub inactivity_ms: u32,
    /// drx-HARQ-RTT-TimerDL / UL in symbols.
    pub harq_rtt_dl_symbols: u32,
    pub harq_rtt_ul_symbols: u32,
    /// drx-RetransmissionTimerDL / UL in slots.
    pub retx_dl_slots: u32,
    pub retx_ul_slots: u32,
    /// drx-LongCycle in ms and drx-LongCycleStartOffset in ms.
    pub long_cycle_ms: u32,
    pub start_offset_ms: u32,
    /// drx-SlotOffset in units of 1/32 ms.
    pub slot_offset_x32: u32,
    pub short: Option<ShortCycle>,
    pub harq_processes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cycle {
    Short,
    Long,
}

/// Per-slot summary for tests and power accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrxSlot {
    pub active: bool,
    pub short_cycle: bool,
}

#[derive(Debug, Clone)]
pub struct DrxEntity {
    cfg: DrxConfig,
    on_duration: Timer,
    /// Pending start of the on-duration after drx-SlotOffset.
    on_duration_at: Option<u64>,
    inactivity: Timer,
    short_timer: Timer,
    rtt_dl: Vec<Timer>,
    rtt_ul: Vec<Timer>,
    retx_dl: Vec<Timer>,
    retx_ul: Vec<Timer>,
    /// DL TB of the process decoded successfully (set by MAC at feedback time).
    dl_decoded: Vec<bool>,
    cycle: Cycle,
    /// SR pending / contention resolution running / waiting for PDCCH after RAR: keep Active Time.
    extra_active: bool,
    inactivity_started: bool,
    pub active_slots: u64,
    pub total_slots: u64,
}

impl DrxEntity {
    pub fn new(cfg: DrxConfig) -> Self {
        let n = cfg.harq_processes;
        assert!(n >= 1 && cfg.long_cycle_ms > 0);
        Self {
            cfg,
            on_duration: Timer::new(),
            on_duration_at: None,
            inactivity: Timer::new(),
            short_timer: Timer::new(),
            rtt_dl: vec![Timer::new(); n],
            rtt_ul: vec![Timer::new(); n],
            retx_dl: vec![Timer::new(); n],
            retx_ul: vec![Timer::new(); n],
            dl_decoded: vec![true; n],
            cycle: Cycle::Long,
            extra_active: false,
            inactivity_started: false,
            active_slots: 0,
            total_slots: 0,
        }
    }

    fn x32_to_slots(&self, x32: u32) -> u64 {
        (u64::from(x32) << self.cfg.mu).div_ceil(32)
    }

    /// Keep Active Time while an SR is pending, ra-ContentionResolutionTimer runs, or a PDCCH for a
    /// new transmission is awaited after the RAR (5.7: conditions of Active Time).
    pub fn set_extra_active(&mut self, on: bool) {
        self.extra_active = on;
    }

    pub fn using_short_cycle(&self) -> bool {
        self.cycle == Cycle::Short
    }

    /// PDCCH indicating a new DL or UL transmission was received in slot `now`: (re)start
    /// drx-InactivityTimer after the PDCCH, i.e. from the next slot.
    pub fn on_pdcch_new_tx(&mut self, now: u64) {
        self.inactivity.start(now + 1, ms_to_slots(self.cfg.inactivity_ms, self.cfg.mu));
        self.inactivity_started = true;
    }

    /// DL assignment for `pid`: stop drx-RetransmissionTimerDL; start drx-HARQ-RTT-TimerDL at
    /// `rtt_start_slot` (first slot after the PUCCH carrying the HARQ feedback).
    pub fn on_dl_assignment(&mut self, pid: u8, rtt_start_slot: u64) {
        let p = usize::from(pid);
        self.retx_dl[p].stop();
        self.rtt_dl[p].start(rtt_start_slot, symbols_to_slots(self.cfg.harq_rtt_dl_symbols));
    }

    /// Result of decoding the DL TB of `pid` (what the HARQ feedback reports). On HARQ RTT expiry,
    /// drx-RetransmissionTimerDL starts only if the TB was not decoded.
    pub fn set_dl_decoded(&mut self, pid: u8, decoded: bool) {
        self.dl_decoded[usize::from(pid)] = decoded;
    }

    /// UL grant for `pid`: stop drx-RetransmissionTimerUL; start drx-HARQ-RTT-TimerUL at
    /// `rtt_start_slot` (first slot after the PUSCH transmission).
    pub fn on_ul_grant(&mut self, pid: u8, rtt_start_slot: u64) {
        let p = usize::from(pid);
        self.retx_ul[p].stop();
        self.rtt_ul[p].start(rtt_start_slot, symbols_to_slots(self.cfg.harq_rtt_ul_symbols));
    }

    fn enter_short_or_long(&mut self, now: u64) {
        if let Some(s) = self.cfg.short {
            self.cycle = Cycle::Short;
            let dur = ms_to_slots(s.cycle_ms, self.cfg.mu) * u64::from(s.timer_multiples);
            self.short_timer.start(now, dur);
        } else {
            self.cycle = Cycle::Long;
        }
    }

    /// DRX Command MAC CE: stop onDuration and inactivity; use the short cycle if configured.
    pub fn on_drx_command(&mut self, now: u64) {
        self.on_duration.stop();
        self.on_duration_at = None;
        self.inactivity.stop();
        self.enter_short_or_long(now);
    }

    /// Long DRX Command MAC CE: stop onDuration, inactivity and the short cycle timer; use the long cycle.
    pub fn on_long_drx_command(&mut self) {
        self.on_duration.stop();
        self.on_duration_at = None;
        self.inactivity.stop();
        self.short_timer.stop();
        self.cycle = Cycle::Long;
    }

    /// Advance to slot `now` (call once per slot, in order) and return whether the UE is in Active Time.
    pub fn advance(&mut self, now: u64) -> DrxSlot {
        // HARQ RTT expiries start the retransmission timers.
        for p in 0..self.rtt_dl.len() {
            if self.rtt_dl[p].fire(now) && !self.dl_decoded[p] {
                self.retx_dl[p].start(now, u64::from(self.cfg.retx_dl_slots));
            }
            if self.rtt_ul[p].fire(now) {
                self.retx_ul[p].start(now, u64::from(self.cfg.retx_ul_slots));
            }
            self.retx_dl[p].fire(now);
            self.retx_ul[p].fire(now);
        }
        if self.inactivity.fire(now) {
            self.enter_short_or_long(now);
        }
        if self.short_timer.fire(now) {
            self.cycle = Cycle::Long;
        }
        self.on_duration.fire(now);

        // Cycle start: [(SFN x 10) + subframe] modulo cycle == offset (on the first slot of a subframe).
        let mu = self.cfg.mu;
        if now & ((1u64 << mu) - 1) == 0 {
            let sf = (now >> mu) % 10240;
            let start = match self.cycle {
                Cycle::Short => {
                    let sc = self.cfg.short.expect("short cycle state implies config");
                    sf % u64::from(sc.cycle_ms) == u64::from(self.cfg.start_offset_ms) % u64::from(sc.cycle_ms)
                }
                Cycle::Long => sf % u64::from(self.cfg.long_cycle_ms) == u64::from(self.cfg.start_offset_ms),
            };
            if start {
                let at = now + self.x32_to_slots(self.cfg.slot_offset_x32);
                self.on_duration_at = Some(at);
            }
        }
        if let Some(at) = self.on_duration_at {
            if now >= at {
                self.on_duration_at = None;
                self.on_duration.start(now, self.x32_to_slots(self.cfg.on_duration_x32));
            }
        }

        let active = self.extra_active
            || self.on_duration.active(now)
            || self.inactivity.active(now)
            || self.retx_dl.iter().any(|t| t.active(now))
            || self.retx_ul.iter().any(|t| t.active(now));
        self.total_slots += 1;
        if active {
            self.active_slots += 1;
        }
        DrxSlot { active, short_cycle: self.cycle == Cycle::Short }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// mu=0 (1 slot = 1 ms), long cycle 20 ms offset 3, on-duration 4 ms, inactivity 5 ms.
    fn cfg() -> DrxConfig {
        DrxConfig {
            mu: 0,
            on_duration_x32: 4 * 32,
            inactivity_ms: 5,
            harq_rtt_dl_symbols: 28, // 2 slots
            harq_rtt_ul_symbols: 14, // 1 slot
            retx_dl_slots: 3,
            retx_ul_slots: 2,
            long_cycle_ms: 20,
            start_offset_ms: 3,
            slot_offset_x32: 0,
            short: None,
            harq_processes: 16,
        }
    }

    fn run(d: &mut DrxEntity, from: u64, to: u64) -> Vec<u64> {
        (from..to).filter(|&n| d.advance(n).active).collect()
    }

    #[test]
    fn long_cycle_on_duration_only() {
        let mut d = DrxEntity::new(cfg());
        let act = run(&mut d, 0, 45);
        assert_eq!(act, vec![3, 4, 5, 6, 23, 24, 25, 26, 43, 44]);
        assert_eq!(d.total_slots, 45);
        assert_eq!(d.active_slots, 10);
    }

    #[test]
    fn inactivity_extends_active_time_after_pdcch() {
        let mut d = DrxEntity::new(cfg());
        run(&mut d, 0, 4);
        d.on_pdcch_new_tx(4); // PDCCH in slot 4: inactivity 5 ms -> active 5..=9
        let act = run(&mut d, 4, 14);
        assert_eq!(act, vec![4, 5, 6, 7, 8, 9]);
        // a second PDCCH at slot 8 restarts it
        let mut d = DrxEntity::new(cfg());
        run(&mut d, 0, 8);
        d.on_pdcch_new_tx(8);
        assert_eq!(run(&mut d, 8, 16), vec![8, 9, 10, 11, 12, 13]);
    }

    #[test]
    fn drx_command_sleeps_early_and_short_cycle_switching() {
        let mut c = cfg();
        c.short = Some(ShortCycle { cycle_ms: 5, timer_multiples: 2 });
        let mut d = DrxEntity::new(c);
        run(&mut d, 0, 5);
        assert!(!d.using_short_cycle());
        d.on_drx_command(5); // slot 5 is the third on-duration slot; command cuts it
        assert!(d.using_short_cycle());
        let act = run(&mut d, 5, 40);
        // Short cycle 5 ms, offset 3 mod 5: on-durations at 8 and 13 (drx-ShortCycleTimer = 2 x 5 ms
        // from slot 5 ends at 15, which does not cut the on-duration already running); then the
        // long cycle (20 ms, offset 3): 23..=26.
        assert_eq!(act, vec![8, 9, 10, 11, 13, 14, 15, 16, 23, 24, 25, 26]);
        assert!(!d.using_short_cycle());
    }

    #[test]
    fn long_drx_command_leaves_short_cycle() {
        let mut c = cfg();
        c.short = Some(ShortCycle { cycle_ms: 5, timer_multiples: 100 });
        let mut d = DrxEntity::new(c);
        run(&mut d, 0, 4);
        d.on_drx_command(4);
        assert!(d.using_short_cycle());
        d.on_long_drx_command();
        assert!(!d.using_short_cycle());
        let act = run(&mut d, 4, 45);
        assert_eq!(act, vec![23, 24, 25, 26, 43, 44]);
    }

    #[test]
    fn dl_harq_rtt_then_retransmission_timer() {
        let mut d = DrxEntity::new(cfg());
        run(&mut d, 0, 4);
        // DL assignment in slot 4 (PDCCH), HARQ feedback ends in slot 6 -> RTT timer (2 slots) from 7.
        d.on_pdcch_new_tx(4);
        d.on_dl_assignment(2, 7);
        d.set_dl_decoded(2, false);
        // inactivity covers 5..=9, retx DL (3 slots) starts at 9 -> active 9, 10, 11
        let act = run(&mut d, 4, 16);
        assert_eq!(act, vec![4, 5, 6, 7, 8, 9, 10, 11]);
        // decoded OK: no retransmission timer
        let mut d = DrxEntity::new(cfg());
        run(&mut d, 0, 4);
        d.on_dl_assignment(2, 7);
        d.set_dl_decoded(2, true);
        assert_eq!(run(&mut d, 4, 16), vec![4, 5, 6]);
    }

    #[test]
    fn ul_harq_rtt_then_retransmission_timer() {
        let mut d = DrxEntity::new(cfg());
        run(&mut d, 0, 7); // 3..=6 on-duration, 7 asleep
        d.on_ul_grant(1, 8); // PUSCH ended; RTT UL 1 slot from slot 8 -> retx UL (2 slots) at 9, 10
        assert_eq!(run(&mut d, 7, 14), vec![9, 10]);
        // a new UL grant for the process stops a running retx timer
        let mut d = DrxEntity::new(cfg());
        run(&mut d, 0, 9);
        d.on_ul_grant(1, 8);
        run(&mut d, 9, 10);
        d.on_ul_grant(1, 20);
        assert_eq!(run(&mut d, 10, 14), Vec::<u64>::new());
    }

    #[test]
    fn extra_active_conditions_and_slot_offset() {
        let mut c = cfg();
        c.slot_offset_x32 = 64; // 2 ms
        let mut d = DrxEntity::new(c);
        assert_eq!(run(&mut d, 0, 12), vec![5, 6, 7, 8]);
        d.set_extra_active(true);
        assert!(d.advance(12).active);
        d.set_extra_active(false);
        assert!(!d.advance(13).active);
    }

    #[test]
    fn numerology_one_scales_slots_and_wraps_hyperframe() {
        let mut c = cfg();
        c.mu = 1;
        c.long_cycle_ms = 10240;
        c.start_offset_ms = 0;
        let mut d = DrxEntity::new(c);
        // on-duration 4 ms = 8 slots at mu=1, starting at subframe 0
        assert_eq!(run(&mut d, 0, 12), (0..8).collect::<Vec<_>>());
        // next cycle start after 10240 ms = 20480 slots
        let mut d = DrxEntity::new(DrxConfig { mu: 1, long_cycle_ms: 10240, start_offset_ms: 0, ..cfg() });
        d.total_slots = 0;
        let act: Vec<u64> = (20470..20490).filter(|&n| d.advance(n).active).collect();
        assert_eq!(act, (20480..20488).collect::<Vec<_>>());
    }
}
