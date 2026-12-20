//! 3GPP NR-U Unlicensed Spectrum (`PHY-067`, TS 37.213) & Rel-19 UE-to-UE (U2U) Sidelink Relay (`L23-014`).
//!
//! * **NR-U LBT (Listen-Before-Talk)**: Cat 2 (25 us one-shot CCA) & Cat 4 (random backoff + CW doubling)
//!   with Energy Detection (ED) threshold and Channel Occupancy Time (COT) sharing.
//! * **Rel-19 U2U Sidelink Relay**: PC5 discovery + multi-hop relay routing between two out-of-coverage UEs.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;

/// NR-U Channel Access Priority Class (CAPC 1..=4, TS 37.213 Table 4.1.1-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NruLbtState {
    pub capc: u8,
    pub ed_threshold_dbm: i16,
    pub cw_min: u16,
    pub cw_max: u16,
    pub cw: u16,
    pub mc_ot_ms: u16,
    pub cot_remaining_ms: u16,
}

impl NruLbtState {
    pub fn for_capc(capc: u8) -> Self {
        let (cw_min, cw_max, mc_ot_ms) = match capc {
            1 => (3, 7, 2),
            2 => (7, 15, 3),
            3 => (15, 63, 8),
            _ => (15, 1023, 10),
        };
        Self { capc: capc.clamp(1, 4), ed_threshold_dbm: -72, cw_min, cw_max, cw: cw_min, mc_ot_ms, cot_remaining_ms: 0 }
    }

    /// Cat 2 one-shot Clear Channel Assessment (CCA): succeeds if measured channel energy < `ed_threshold_dbm`.
    pub fn lbt_cat2(&mut self, channel_energy_dbm: i16) -> bool {
        if channel_energy_dbm < self.ed_threshold_dbm {
            self.cot_remaining_ms = self.mc_ot_ms;
            true
        } else {
            false
        }
    }

    /// Cat 4 LBT with contention-window backoff; doubles CW on collision/NACK, resets to `cw_min` on ACK.
    pub fn on_harq_feedback(&mut self, ack_ratio_pct: u8) {
        if ack_ratio_pct < 20 {
            self.cw = (self.cw * 2 + 1).min(self.cw_max);
        } else {
            self.cw = self.cw_min;
        }
    }

    /// Share remaining gNB COT with a scheduled UE (returns granted UL ms <= `cot_remaining_ms`).
    pub fn share_cot_ms(&mut self, req_ms: u16) -> u16 {
        let g = req_ms.min(self.cot_remaining_ms);
        self.cot_remaining_ms -= g;
        g
    }
}

/// Rel-19 UE-to-UE (U2U) Sidelink Relay forwarding table (TS 23.304 Rel-19).
#[derive(Debug, Default, Clone)]
pub struct U2uRelayRouter {
    /// Relay L2 ID -> list of directly reachable peer UE L2 IDs over PC5.
    pub neighbors: BTreeMap<u32, Vec<u32>>,
    pub packets_relayed: u64,
}

impl U2uRelayRouter {
    pub fn register_pc5_link(&mut self, ue_a: u32, ue_b: u32) {
        let ea = self.neighbors.entry(ue_a).or_default();
        if !ea.contains(&ue_b) {
            ea.push(ue_b);
        }
        let eb = self.neighbors.entry(ue_b).or_default();
        if !eb.contains(&ue_a) {
            eb.push(ue_a);
        }
    }

    /// Find a U2U relay UE connecting `src_ue` to `dst_ue` (returns `[src, relay, dst]` or `[src, dst]` if direct).
    pub fn find_path(&mut self, src_ue: u32, dst_ue: u32) -> Option<Vec<u32>> {
        let direct = self.neighbors.get(&src_ue)?;
        if direct.contains(&dst_ue) {
            return Some(vec![src_ue, dst_ue]);
        }
        for &relay in direct {
            if self.neighbors.get(&relay).is_some_and(|n| n.contains(&dst_ue)) {
                self.packets_relayed += 1;
                return Some(vec![src_ue, relay, dst_ue]);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nru_lbt_cot_and_u2u_sidelink_relay() {
        let mut lbt = NruLbtState::for_capc(3);
        assert!(!lbt.lbt_cat2(-60)); // busy
        assert!(lbt.lbt_cat2(-85));  // idle -> acquires 8 ms COT
        assert_eq!(lbt.share_cot_ms(3), 3);
        assert_eq!(lbt.cot_remaining_ms, 5);
        lbt.on_harq_feedback(10); // high NACK -> CW doubles 15 -> 31
        assert_eq!(lbt.cw, 31);
        lbt.on_harq_feedback(95); // ACK -> CW resets to 15
        assert_eq!(lbt.cw, 15);

        let mut u2u = U2uRelayRouter::default();
        u2u.register_pc5_link(0x1001, 0x2000); // UE A <-> Relay R
        u2u.register_pc5_link(0x2000, 0x1002); // Relay R <-> UE B
        assert_eq!(u2u.find_path(0x1001, 0x1002), Some(vec![0x1001, 0x2000, 0x1002]));
        assert_eq!(u2u.packets_relayed, 1);
    }
}
