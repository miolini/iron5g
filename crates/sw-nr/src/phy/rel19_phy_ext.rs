//! Remaining 5G NR PHY features for full 3GPP Release 19 parity:
//! * **PHY-003**: Extended Cyclic Prefix (60 kHz SCS, 12 OFDM symbols/slot, TS 38.211 Table 5.3.1-1)
//! * **PHY-024**: FR2 mmWave frequency-range operation (`n257/n258/n260/n261`, 24.25–43.5 GHz, 60/120 kHz SCS,
//!   NR-ARFCN conversion per TS 38.104 §5.4.2.1, 64-beam SSB burst set)
//! * **PHY-049**: PDCCH skipping & Search Space Set Group (SSSG) switching (TS 38.213 §10.4)

/// Extended CP parameters for 60 kHz SCS (`mu = 2`, TS 38.211 §5.3.1 / Table 4.3.2-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtendedCpConfig {
    pub mu: u8,
    pub scs_khz: u32,
    pub symbols_per_slot: u8,
    pub fft_size: usize,
    pub cp_samples: usize,
}

impl ExtendedCpConfig {
    /// Standard 60 kHz Extended CP configuration (`12` symbols/slot, `N_CP = N_FFT / 4`).
    pub fn scs_60khz(fft_size: usize) -> Self {
        let fft = fft_size.max(64);
        Self { mu: 2, scs_khz: 60, symbols_per_slot: 12, fft_size: fft, cp_samples: fft / 4 }
    }

    pub fn slot_samples(&self) -> usize {
        usize::from(self.symbols_per_slot) * (self.fft_size + self.cp_samples)
    }
}

/// 3GPP TS 38.101-2 FR2 mmWave operating bands (`PHY-024`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fr2Band {
    N257, // 26.50 - 29.50 GHz
    N258, // 24.25 - 27.50 GHz
    N260, // 37.00 - 40.00 GHz
    N261, // 27.50 - 28.35 GHz
}

impl Fr2Band {
    pub fn freq_range_mhz(self) -> (u32, u32) {
        match self {
            Self::N257 => (26_500, 29_500),
            Self::N258 => (24_250, 27_500),
            Self::N260 => (37_000, 40_000),
            Self::N261 => (27_500, 28_350),
        }
    }

    /// Maximum SSB beams in a 5 ms half-frame for FR2 (`L_max = 64`, TS 38.213 §4.1).
    pub const fn max_ssb_beams(self) -> u8 {
        64
    }

    /// Convert NR-ARFCN in FR2 (`N_REF >= 2_016_667`, `Delta_F_Global = 60 kHz`, `F_REF_Offs = 24_250.08 MHz`)
    /// to carrier frequency in MHz (TS 38.104 Table 5.4.2.1-1).
    pub fn arfcn_to_mhz(n_ref: u32) -> Option<f64> {
        if !(2_016_667..=3_279_165).contains(&n_ref) {
            return None;
        }
        Some(24_250.08 + 0.060 * f64::from(n_ref - 2_016_667))
    }

    pub fn mhz_to_arfcn(freq_mhz: f64) -> Option<u32> {
        if !(24_250.08..=100_000.0).contains(&freq_mhz) {
            return None;
        }
        Some(2_016_667 + ((freq_mhz - 24_250.08) / 0.060).round() as u32)
    }
}

/// PDCCH Skipping & Search Space Set Group (SSSG) Switching (`PHY-049`, TS 38.213 §10.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdcchMonitorCtrl {
    /// Active Search Space Set Group (`0` = sparse power-saving, `1` = dense active, `2` = Rel-17/19 extra).
    pub active_sssg: u8,
    /// Slot until which PDCCH blind decoding is skipped (`0` = not skipping).
    pub skip_until_slot: u64,
    /// Slot at which `searchSpaceSwitchTimer` expires and falls back to SSSG 0.
    pub sssg_fallback_slot: u64,
    pub slots_skipped: u64,
}

impl Default for PdcchMonitorCtrl {
    fn default() -> Self {
        Self { active_sssg: 0, skip_until_slot: 0, sssg_fallback_slot: 0, slots_skipped: 0 }
    }
}

impl PdcchMonitorCtrl {
    /// Trigger PDCCH skipping for `duration_slots` starting at `now_slot` (from DCI 0_1/1_1/2_0).
    pub fn start_skipping(&mut self, now_slot: u64, duration_slots: u64) {
        self.skip_until_slot = now_slot.saturating_add(duration_slots);
    }

    /// Switch to Search Space Set Group `sssg` with fallback timer `timer_slots`.
    pub fn switch_sssg(&mut self, now_slot: u64, sssg: u8, timer_slots: u64) {
        self.active_sssg = sssg.min(2);
        self.sssg_fallback_slot = if sssg == 0 { 0 } else { now_slot.saturating_add(timer_slots) };
    }

    /// Returns `true` if the UE should monitor PDCCH in `slot` (updates skip/fallback counters).
    pub fn should_monitor(&mut self, slot: u64) -> bool {
        if self.active_sssg != 0 && self.sssg_fallback_slot > 0 && slot >= self.sssg_fallback_slot {
            self.active_sssg = 0;
            self.sssg_fallback_slot = 0;
        }
        if slot < self.skip_until_slot {
            self.slots_skipped += 1;
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext_cp_fr2_arfcn_and_pdcch_skipping() {
        let ecp = ExtendedCpConfig::scs_60khz(2048);
        assert_eq!((ecp.symbols_per_slot, ecp.cp_samples, ecp.slot_samples()), (12, 512, 12 * 2560));

        let arfcn = Fr2Band::mhz_to_arfcn(28_000.0).unwrap();
        let back = Fr2Band::arfcn_to_mhz(arfcn).unwrap();
        assert!((back - 28_000.0).abs() < 0.1);
        assert_eq!(Fr2Band::N261.max_ssb_beams(), 64);

        let mut ctl = PdcchMonitorCtrl::default();
        ctl.switch_sssg(10, 1, 20);
        assert_eq!(ctl.active_sssg, 1);
        ctl.start_skipping(12, 5);
        assert!(!ctl.should_monitor(14));
        assert!(ctl.should_monitor(17));
        assert!(ctl.should_monitor(30));
        assert_eq!(ctl.active_sssg, 0);
        assert_eq!(ctl.slots_skipped, 1);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
