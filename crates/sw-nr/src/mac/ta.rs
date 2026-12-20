//! Timing advance (TS 38.321 V19.4.0 clause 5.2, TS 38.213 clause 4.2): TA command MAC CE and
//! RAR TA, timeAlignmentTimer per TAG, uplink synchronisation state and the actions on expiry.
//!
//! `N_TA` is kept in units of T_c (TS 38.211 4.3.1): from the RAR `N_TA = T_A * 16 * 64 / 2^mu`
//! (T_A is 0..3846), from the MAC CE `N_TA_new = N_TA_old + (T_A - 31) * 16 * 64 / 2^mu`
//! (T_A is 0..63, TS 38.213 4.2). N_TA,offset (band dependent) is a PHY matter and not added here.

#[allow(unused_imports)]
use crate::prelude::*;

use super::timer::{ms_to_slots, Timer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TagConfig {
    pub tag_id: u8,
    /// timeAlignmentTimer in ms (None = infinity).
    pub timer_ms: Option<u32>,
}

#[derive(Debug, Clone)]
struct Tag {
    cfg: TagConfig,
    timer: Timer,
    /// Has a TA been applied and the timer not expired (UL in sync)?
    synced: bool,
    n_ta: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaEvent {
    /// timeAlignmentTimer of a TAG expired. For the primary TAG (id 0) the caller must flush all
    /// HARQ buffers, have RRC release PUCCH/SRS and clear configured grants; for a secondary TAG
    /// it flushes the HARQ buffers of the SCells of that TAG (5.2).
    Expired { tag_id: u8, primary: bool },
}

#[derive(Debug, Clone)]
pub struct TaEntity {
    mu: u8,
    tags: Vec<Tag>,
}

impl TaEntity {
    pub fn new(mu: u8, tags: Vec<TagConfig>) -> Self {
        Self { mu, tags: tags.into_iter().map(|cfg| Tag { cfg, timer: Timer::new(), synced: false, n_ta: 0 }).collect() }
    }

    fn step(&self) -> i64 {
        (16 * 64) >> self.mu
    }

    fn tag(&mut self, id: u8) -> Option<&mut Tag> {
        self.tags.iter_mut().find(|t| t.cfg.tag_id == id)
    }

    fn start_timer(mu: u8, t: &mut Tag, now: u64) {
        match t.cfg.timer_ms {
            Some(ms) => t.timer.start(now, ms_to_slots(ms, mu)),
            None => t.timer.stop(),
        }
        t.synced = true;
    }

    /// TA command in a Random Access Response (12 bit T_A) for the primary TAG.
    pub fn on_rar(&mut self, now: u64, ta12: u16) {
        let step = self.step();
        let mu = self.mu;
        if let Some(t) = self.tag(0) {
            t.n_ta = i64::from(ta12) * step;
            Self::start_timer(mu, t, now);
        }
    }

    /// Timing Advance Command MAC CE (TAG id, 6 bit T_A).
    pub fn on_ta_command(&mut self, now: u64, tag_id: u8, ta: u8) -> bool {
        let step = self.step();
        let mu = self.mu;
        match self.tag(tag_id) {
            Some(t) => {
                t.n_ta += (i64::from(ta) - 31) * step;
                Self::start_timer(mu, t, now);
                true
            }
            None => false,
        }
    }

    /// Contention resolution of a contention-based RA failed or the TAC was not for us: stop the timer.
    pub fn stop(&mut self, tag_id: u8) {
        if let Some(t) = self.tag(tag_id) {
            t.timer.stop();
            t.synced = false;
        }
    }

    pub fn n_ta(&self, tag_id: u8) -> Option<i64> {
        self.tags.iter().find(|t| t.cfg.tag_id == tag_id).map(|t| t.n_ta)
    }

    pub fn in_sync(&self, tag_id: u8) -> bool {
        self.tags.iter().any(|t| t.cfg.tag_id == tag_id && t.synced)
    }

    /// Slot poll: returns expiry events. N_TA is maintained across expiry (5.2).
    pub fn poll(&mut self, now: u64) -> Vec<TaEvent> {
        let mut ev = Vec::new();
        for t in &mut self.tags {
            if t.timer.fire(now) {
                t.synced = false;
                ev.push(TaEvent::Expired { tag_id: t.cfg.tag_id, primary: t.cfg.tag_id == 0 });
            }
        }
        ev
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rar_and_command_arithmetic() {
        let mut ta = TaEntity::new(1, vec![TagConfig { tag_id: 0, timer_ms: Some(500) }]);
        ta.on_rar(0, 31);
        assert_eq!(ta.n_ta(0), Some(31 * 512));
        // mu=1: 16*64/2 = 512 Tc per step; T_A = 31 means no change, 35 = +4 steps, 27 = -4
        assert!(ta.on_ta_command(1, 0, 31));
        assert_eq!(ta.n_ta(0), Some(31 * 512));
        ta.on_ta_command(2, 0, 35);
        assert_eq!(ta.n_ta(0), Some(35 * 512));
        ta.on_ta_command(3, 0, 27);
        assert_eq!(ta.n_ta(0), Some(31 * 512));
        assert!(!ta.on_ta_command(3, 2, 31)); // unknown TAG
        let mut ta0 = TaEntity::new(0, vec![TagConfig { tag_id: 0, timer_ms: None }]);
        ta0.on_rar(0, 1);
        assert_eq!(ta0.n_ta(0), Some(1024));
    }

    #[test]
    fn timer_restart_expiry_and_resync() {
        // mu=0: 1 slot = 1 ms
        let mut ta = TaEntity::new(0, vec![TagConfig { tag_id: 0, timer_ms: Some(100) }, TagConfig { tag_id: 1, timer_ms: Some(50) }]);
        assert!(!ta.in_sync(0));
        ta.on_rar(0, 10);
        ta.on_ta_command(0, 1, 31);
        assert!(ta.in_sync(0) && ta.in_sync(1));
        assert!(ta.poll(49).is_empty());
        assert_eq!(ta.poll(50), vec![TaEvent::Expired { tag_id: 1, primary: false }]);
        assert!(!ta.in_sync(1) && ta.in_sync(0));
        // a TAC at 90 restarts the PTAG timer: no expiry at 100
        ta.on_ta_command(90, 0, 31);
        assert!(ta.poll(100).is_empty());
        assert_eq!(ta.poll(190), vec![TaEvent::Expired { tag_id: 0, primary: true }]);
        assert_eq!(ta.n_ta(0), Some(10 * 1024)); // maintained after expiry
        assert!(!ta.in_sync(0));
    }
}
