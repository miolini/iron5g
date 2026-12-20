//! 3GPP Rel-19 Low-Power Wake-Up Signal (LP-WUS / LP-SS, TS 38.211 / TS 38.304, L23-065):
//! * OOK-1 / OOK-4 baseband envelope modulation & energy-detector demodulation
//! * UE subgrouping (`subgroup_id = ue_id % num_subgroups`) & wake-up occasion matching.

#[allow(unused_imports)]
use crate::prelude::*;

/// LP-WUS payload carrying a 16-bit subgroup wake-up bitmap and a 4-bit LP-SS sync preamble.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LpWusFrame {
    pub sync_id: u8,
    /// Bit `i` set => wake UE subgroup `i` (`0..16`).
    pub subgroup_mask: u16,
}

impl LpWusFrame {
    /// Modulate as OOK-1 baseband envelope samples (4 samples per chip: `1.0` for bit 1, `0.0` for bit 0).
    pub fn modulate_ook(&self) -> Vec<f32> {
        let word: u32 = (u32::from(self.sync_id & 0x0f) << 16) | u32::from(self.subgroup_mask);
        let mut samples = Vec::with_capacity(20 * 4);
        for bit in (0..20).rev() {
            let amp = if ((word >> bit) & 1) != 0 { 1.0f32 } else { 0.0f32 };
            samples.extend_from_slice(&[amp, amp, amp, amp]);
        }
        samples
    }

    /// Envelope-detect an OOK-1 LP-WUS waveform (threshold = 0.5).
    pub fn detect_ook(samples: &[f32]) -> Option<Self> {
        if samples.len() < 80 {
            return None;
        }
        let mut word = 0u32;
        for i in 0..20 {
            let avg: f32 = samples[i * 4..(i + 1) * 4].iter().sum::<f32>() / 4.0;
            word = (word << 1) | u32::from(avg >= 0.5);
        }
        Some(Self { sync_id: ((word >> 16) & 0x0f) as u8, subgroup_mask: (word & 0xffff) as u16 })
    }

    /// Check whether a UE with `ue_id` in `num_subgroups` (1..=16) should wake its main NR receiver.
    pub fn should_wake(&self, ue_id: u64, num_subgroups: u8) -> bool {
        let n = u64::from(num_subgroups.clamp(1, 16));
        let sg = (ue_id % n) as u8;
        (self.subgroup_mask & (1u16 << sg)) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lp_wus_ook_waveform_and_subgrouping() {
        let tx = LpWusFrame { sync_id: 0x0a, subgroup_mask: 0b0000_0000_0000_0100 }; // wake subgroup 2 only
        let wf = tx.modulate_ook();
        let rx = LpWusFrame::detect_ook(&wf).unwrap();
        assert_eq!(rx, tx);
        assert!(rx.should_wake(10, 8));  // 10 % 8 == 2 -> wake
        assert!(!rx.should_wake(11, 8)); // 11 % 8 == 3 -> stay asleep
    }
}
