//! Virtual-time MAC timers. Time is the absolute slot counter `now` of the cell numerology
//! (mu): no wall clock, so every timer test is deterministic. Duration in ms maps to
//! `ms * 2^mu` slots (one slot is 1 ms / 2^mu, TS 38.211 4.3.2).

/// One MAC timer: started with a duration in slots, expires when `now >= start + duration`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Timer {
    expiry: Option<u64>,
}

impl Timer {
    pub const fn new() -> Self {
        Self { expiry: None }
    }
    /// Start or restart.
    pub fn start(&mut self, now: u64, duration_slots: u64) {
        self.expiry = Some(now + duration_slots);
    }
    pub fn stop(&mut self) {
        self.expiry = None;
    }
    pub fn running(&self) -> bool {
        self.expiry.is_some()
    }
    /// Slots left (0 when due); `None` if not running.
    pub fn remaining(&self, now: u64) -> Option<u64> {
        self.expiry.map(|e| e.saturating_sub(now))
    }
    /// True once if the timer is running and due; the timer is stopped when it fires.
    pub fn fire(&mut self, now: u64) -> bool {
        match self.expiry {
            Some(e) if now >= e => {
                self.expiry = None;
                true
            }
            _ => false,
        }
    }
    /// Running and not yet expired at `now` (the timer covers slots `start .. start+duration`).
    pub fn active(&self, now: u64) -> bool {
        matches!(self.expiry, Some(e) if now < e)
    }
    /// Running and due, without consuming.
    pub fn due(&self, now: u64) -> bool {
        matches!(self.expiry, Some(e) if now >= e)
    }
}

/// Milliseconds to slots at numerology `mu`.
pub fn ms_to_slots(ms: u32, mu: u8) -> u64 {
    u64::from(ms) << mu
}

/// Symbols to slots (14 symbols per slot, normal CP), rounded up.
pub fn symbols_to_slots(symbols: u32) -> u64 {
    u64::from(symbols).div_ceil(14)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fires_once_at_expiry() {
        let mut t = Timer::new();
        t.start(10, 5);
        assert!(!t.fire(14));
        assert_eq!(t.remaining(12), Some(3));
        assert!(t.fire(15));
        assert!(!t.fire(16));
        assert!(!t.running());
        t.start(0, 0);
        assert!(t.due(0));
    }

    #[test]
    fn conversions() {
        assert_eq!(ms_to_slots(10, 1), 20);
        assert_eq!(symbols_to_slots(14), 1);
        assert_eq!(symbols_to_slots(15), 2);
        assert_eq!(symbols_to_slots(0), 0);
    }
}
