//! Multi-UE HARQ-Aware 5QI + Proportional-Fair MAC Scheduler (`L23-013`, 3GPP TS 38.321).
//!
//! Schedules a shared cell PRB budget across multiple connected UEs per slot:
//! 1. **HARQ retransmissions** (highest priority: keeps BLER/latency bounded).
//! 2. **GBR / Delay-Critical 5QI bearers** (5QI 1 voice, 2 video, 65 MCPTT, 82 URLLC) ordered by PDB.
//! 3. **Non-GBR Proportional-Fair (PF)** (`instant_rate_bps / ewma_avg_rate_bps`) for eMBB (5QI 9).
//! Respects each UE's DRX active state and Buffer Status Report (BSR) queue depth.

use alloc::collections::BTreeMap;

/// Per-UE scheduling state tracked by the gNB MAC scheduler.
#[derive(Debug, Clone)]
pub struct UeSchedContext {
    pub rnti: u16,
    /// Standardized 5QI (1 = voice, 2 = video, 65 = MCPTT, 82 = URLLC, 9 = eMBB).
    pub five_qi: u8,
    /// Pending bytes from BSR / DL RLC buffer.
    pub buffer_bytes: usize,
    /// Instantaneous achievable throughput per PRB (bytes/PRB/slot from CQI/MCS).
    pub bytes_per_prb: usize,
    /// Exponentially weighted moving average served throughput (bytes/slot).
    pub avg_rate: f64,
    /// Whether the UE is currently in DRX Active Time.
    pub drx_active: bool,
    /// Pending HARQ retransmission `(harq_pid, prbs_needed)` if any.
    pub pending_harq_retx: Option<(u8, u16)>,
}

/// One PRB grant emitted by [`MultiUeScheduler::schedule_slot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotGrant {
    pub rnti: u16,
    pub start_prb: u16,
    pub num_prbs: u16,
    pub harq_pid: u8,
    pub is_retx: bool,
    pub bytes_granted: usize,
}

pub struct MultiUeScheduler {
    pub total_prbs: u16,
    /// PF averaging window `tc` (slots, typically 50..200).
    pub pf_window: f64,
    pub ues: BTreeMap<u16, UeSchedContext>,
    next_harq_pid: BTreeMap<u16, u8>,
}

impl MultiUeScheduler {
    pub fn new(total_prbs: u16) -> Self {
        Self { total_prbs, pf_window: 100.0, ues: BTreeMap::new(), next_harq_pid: BTreeMap::new() }
    }

    pub fn upsert_ue(&mut self, ctx: UeSchedContext) {
        self.ues.insert(ctx.rnti, ctx);
    }

    fn is_gbr(five_qi: u8) -> bool {
        matches!(five_qi, 1 | 2 | 3 | 4 | 65 | 66 | 67 | 82 | 83 | 84 | 85)
    }

    fn gbr_priority(five_qi: u8) -> u8 {
        match five_qi {
            82 | 83 => 1, // Discrete automation URLLC (10 ms PDB)
            65 | 66 => 2, // Mission-critical PTT/video
            1 => 3,       // Conversational voice
            2 => 4,       // Conversational video
            _ => 5,
        }
    }

    /// Allocate `self.total_prbs` across all DRX-active UEs for the current slot and update PF averages.
    pub fn schedule_slot(&mut self) -> Vec<SlotGrant> {
        let mut grants = Vec::new();
        let mut cursor: u16 = 0;
        let mut rem = self.total_prbs;
        let mut served_bytes: BTreeMap<u16, usize> = BTreeMap::new();

        // Phase 1: HARQ retransmissions (strict highest priority)
        let retx_rntis: Vec<u16> = self
            .ues
            .values()
            .filter(|u| u.drx_active && u.pending_harq_retx.is_some())
            .map(|u| u.rnti)
            .collect();
        for rnti in retx_rntis {
            if rem == 0 {
                break;
            }
            if let Some(u) = self.ues.get_mut(&rnti) {
                if let Some((pid, need)) = u.pending_harq_retx {
                    let alloc = need.min(rem);
                    if alloc == need {
                        u.pending_harq_retx = None;
                        let bytes = usize::from(alloc) * u.bytes_per_prb.max(1);
                        grants.push(SlotGrant { rnti, start_prb: cursor, num_prbs: alloc, harq_pid: pid, is_retx: true, bytes_granted: bytes });
                        cursor += alloc;
                        rem -= alloc;
                        *served_bytes.entry(rnti).or_default() += bytes;
                    }
                }
            }
        }

        // Phase 2: GBR / delay-critical 5QI bearers ordered by priority
        let mut gbr_rntis: Vec<(u8, u16)> = self
            .ues
            .values()
            .filter(|u| u.drx_active && u.buffer_bytes > 0 && Self::is_gbr(u.five_qi) && !served_bytes.contains_key(&u.rnti))
            .map(|u| (Self::gbr_priority(u.five_qi), u.rnti))
            .collect();
        gbr_rntis.sort_unstable();
        for (_, rnti) in gbr_rntis {
            if rem == 0 {
                break;
            }
            if let Some(u) = self.ues.get_mut(&rnti) {
                let bpp = u.bytes_per_prb.max(1);
                let need = u.buffer_bytes.div_ceil(bpp).min(usize::from(rem)) as u16;
                if need > 0 {
                    let bytes = (usize::from(need) * bpp).min(u.buffer_bytes);
                    u.buffer_bytes -= bytes;
                    let pid = self.next_harq_pid.entry(rnti).or_insert(0);
                    let chosen = *pid;
                    *pid = (*pid + 1) % 16;
                    grants.push(SlotGrant { rnti, start_prb: cursor, num_prbs: need, harq_pid: chosen, is_retx: false, bytes_granted: bytes });
                    cursor += need;
                    rem -= need;
                    *served_bytes.entry(rnti).or_default() += bytes;
                }
            }
        }

        // Phase 3: Non-GBR Proportional Fair (PF)
        let mut pf_candidates: Vec<(f64, u16)> = self
            .ues
            .values()
            .filter(|u| u.drx_active && u.buffer_bytes > 0 && !Self::is_gbr(u.five_qi) && !served_bytes.contains_key(&u.rnti))
            .map(|u| {
                let metric = (u.bytes_per_prb.max(1) as f64) / u.avg_rate.max(1.0);
                (metric, u.rnti)
            })
            .collect();
        pf_candidates.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (_, rnti) in pf_candidates {
            if rem == 0 {
                break;
            }
            if let Some(u) = self.ues.get_mut(&rnti) {
                let bpp = u.bytes_per_prb.max(1);
                let need = u.buffer_bytes.div_ceil(bpp).min(usize::from(rem)) as u16;
                if need > 0 {
                    let bytes = (usize::from(need) * bpp).min(u.buffer_bytes);
                    u.buffer_bytes -= bytes;
                    let pid = self.next_harq_pid.entry(rnti).or_insert(0);
                    let chosen = *pid;
                    *pid = (*pid + 1) % 16;
                    grants.push(SlotGrant { rnti, start_prb: cursor, num_prbs: need, harq_pid: chosen, is_retx: false, bytes_granted: bytes });
                    cursor += need;
                    rem -= need;
                    *served_bytes.entry(rnti).or_default() += bytes;
                }
            }
        }

        // Update PF EWMA throughput for all UEs
        let alpha = 1.0 / self.pf_window.max(1.0);
        for u in self.ues.values_mut() {
            let inst = *served_bytes.get(&u.rnti).unwrap_or(&0) as f64;
            u.avg_rate = (1.0 - alpha) * u.avg_rate + alpha * inst;
        }
        grants
    }
}

/// NTN `K_offset` and `K_mac` slot-timing relations (TS 38.213 §4.2, §6.1.2, §9.2.3, `NTN-010`).
/// Converts subframe-unit `k_offset_ms` / `k_mac_ms` into slot offsets at numerology `mu` (`2^mu` slots/ms).
pub fn ntn_pusch_slot(pdcch_slot: u32, k2_slots: u32, k_offset_ms: u32, scs_mu: u8) -> u32 {
    let k_off_slots = k_offset_ms.saturating_mul(1u32 << scs_mu.min(4));
    pdcch_slot.wrapping_add(k2_slots).wrapping_add(k_off_slots)
}

pub fn ntn_harq_ack_slot(pdsch_slot: u32, k1_slots: u32, k_offset_ms: u32, scs_mu: u8) -> u32 {
    let k_off_slots = k_offset_ms.saturating_mul(1u32 << scs_mu.min(4));
    pdsch_slot.wrapping_add(k1_slots).wrapping_add(k_off_slots)
}

pub fn ntn_mac_ce_apply_slot(harq_ack_slot: u32, k_mac_ms: u32, scs_mu: u8) -> u32 {
    let slots_per_ms = 1u32 << scs_mu.min(4);
    // TS 38.213 §4.3: 3 ms + K_mac after the HARQ-ACK slot
    harq_ack_slot.wrapping_add((3 + k_mac_ms).saturating_mul(slots_per_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntn_k_offset_and_k_mac_slot_timing() {
        // GEO K_offset = 508 ms at 15 kHz (mu=0 -> 1 slot/ms), K2 = 4 slots
        assert_eq!(ntn_pusch_slot(100, 4, 508, 0), 612);
        // At 30 kHz (mu=1 -> 2 slots/ms), K1 = 2 slots, K_offset = 250 ms
        assert_eq!(ntn_harq_ack_slot(10, 2, 250, 1), 512);
        // MAC CE activation: 3 ms + K_mac (10 ms) at 15 kHz = +13 slots
        assert_eq!(ntn_mac_ce_apply_slot(500, 10, 0), 513);
    }

    #[test]
    fn harq_retx_then_gbr_then_pf_and_drx_respected() {
        let mut sched = MultiUeScheduler::new(20);
        // UE 1: HARQ retx pending (6 PRBs)
        sched.upsert_ue(UeSchedContext { rnti: 1, five_qi: 9, buffer_bytes: 0, bytes_per_prb: 50, avg_rate: 100.0, drx_active: true, pending_harq_retx: Some((3, 6)) });
        // UE 2: URLLC 5QI 82 GBR (needs 4 PRBs)
        sched.upsert_ue(UeSchedContext { rnti: 2, five_qi: 82, buffer_bytes: 200, bytes_per_prb: 50, avg_rate: 500.0, drx_active: true, pending_harq_retx: None });
        // UE 3: eMBB 5QI 9 low avg_rate (PF winner over UE 4)
        sched.upsert_ue(UeSchedContext { rnti: 3, five_qi: 9, buffer_bytes: 1000, bytes_per_prb: 80, avg_rate: 10.0, drx_active: true, pending_harq_retx: None });
        // UE 4: eMBB 5QI 9 high avg_rate
        sched.upsert_ue(UeSchedContext { rnti: 4, five_qi: 9, buffer_bytes: 1000, bytes_per_prb: 80, avg_rate: 1000.0, drx_active: true, pending_harq_retx: None });
        // UE 5: DRX asleep (must not be scheduled)
        sched.upsert_ue(UeSchedContext { rnti: 5, five_qi: 1, buffer_bytes: 500, bytes_per_prb: 50, avg_rate: 1.0, drx_active: false, pending_harq_retx: None });

        let grants = sched.schedule_slot();
        assert_eq!(grants.len(), 3);
        assert_eq!((grants[0].rnti, grants[0].is_retx, grants[0].num_prbs), (1, true, 6));
        assert_eq!((grants[1].rnti, grants[1].is_retx, grants[1].num_prbs), (2, false, 4));
        assert_eq!((grants[2].rnti, grants[2].is_retx, grants[2].num_prbs), (3, false, 10));
        assert!(!grants.iter().any(|g| g.rnti == 5), "DRX-asleep UE must not be scheduled");
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
