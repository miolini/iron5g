//! 3GPP Rel-18/19 Network Energy Saving (NES):
//! * **Cell DTX / Cell DRX (L23-062, TS 38.331)**: periodic cell-level DL/UL active & sleep windows.
//! * **Rel-19 On-Demand SSB for SCell (L23-063)**: keeps SCell SSB muted until an explicit wakeup trigger.

/// Cell DTX (downlink) or Cell DRX (uplink) periodic pattern in slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellDtxDrxConfig {
    pub periodicity_slots: u64,
    pub on_duration_slots: u64,
    pub start_offset_slots: u64,
}

impl CellDtxDrxConfig {
    pub fn is_active(&self, slot: u64) -> bool {
        if self.periodicity_slots == 0 || self.on_duration_slots >= self.periodicity_slots {
            return true;
        }
        let phase = slot.wrapping_sub(self.start_offset_slots) % self.periodicity_slots;
        phase < self.on_duration_slots
    }

    /// Fraction of slots in low-power sleep (`0.0..1.0`).
    pub fn sleep_ratio(&self) -> f64 {
        if self.periodicity_slots == 0 {
            return 0.0;
        }
        1.0 - (self.on_duration_slots.min(self.periodicity_slots) as f64 / self.periodicity_slots as f64)
    }
}

/// Rel-19 On-Demand SSB SCell controller (L23-063).
#[derive(Debug, Clone, Default)]
pub struct OnDemandSsbScell {
    pub scell_id: u8,
    active_until_slot: Option<u64>,
    pub triggers: u32,
}

impl OnDemandSsbScell {
    pub fn new(scell_id: u8) -> Self {
        Self { scell_id, active_until_slot: None, triggers: 0 }
    }

    /// Wake the SCell SSB transmission for `duration_slots` starting at `now_slot`.
    pub fn trigger_ssb(&mut self, now_slot: u64, duration_slots: u64) {
        self.active_until_slot = Some(now_slot.saturating_add(duration_slots));
        self.triggers += 1;
    }

    /// Returns `true` if the SCell is currently transmitting SSB at `slot`.
    pub fn ssb_transmitting(&self, slot: u64) -> bool {
        self.active_until_slot.is_some_and(|until| slot < until)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cell_dtx_and_on_demand_ssb_scell() {
        let dtx = CellDtxDrxConfig { periodicity_slots: 40, on_duration_slots: 8, start_offset_slots: 0 };
        assert!(dtx.is_active(0) && dtx.is_active(7) && !dtx.is_active(8) && dtx.is_active(40));
        assert!((dtx.sleep_ratio() - 0.8).abs() < 1e-6);

        let mut scell = OnDemandSsbScell::new(1);
        assert!(!scell.ssb_transmitting(100));
        scell.trigger_ssb(100, 20);
        assert!(scell.ssb_transmitting(105));
        assert!(!scell.ssb_transmitting(120));
    }
}
