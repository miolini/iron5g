//! 5G NR RRC Connection Lifecycle & Lossless RLC-AM Handover (`L23-033..046`, 3GPP TS 38.331 / TS 38.304).
//!
//! * `RRC_IDLE` / `RRC_INACTIVE` / `RRC_CONNECTED` state machine with `I-RNTI` and `suspendConfig`
//! * P-RNTI Paging Frame (PF) & Paging Occasion (PO) computation (TS 38.304 §7.1)
//! * `RRCResume` / `RRCResumeComplete` fast state transition from `RRC_INACTIVE`
//! * RLC-AM / PDCP `SN STATUS TRANSFER` (`SnStatusTransfer`) for lossless intra-/inter-gNB handover

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::vec::Vec;

/// RRC connection state (3GPP TS 38.331 §4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RrcState {
    Idle,
    Inactive,
    Connected,
}

/// Suspend configuration stored by UE and gNB during `RRC_INACTIVE` (TS 38.331 §6.3.2 `SuspendConfig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspendConfig {
    /// 40-bit Full I-RNTI (TS 38.331 `I-RNTI-Value`).
    pub full_i_rnti: u64,
    /// 24-bit Short I-RNTI.
    pub short_i_rnti: u32,
    /// Next-Hop Chaining Count (0..=7) for K_gNB* refresh on resume.
    pub ncc: u8,
    /// RAN Notification Area (list of cell IDs).
    pub rna_cells: Vec<u32>,
    /// Periodic RNA update timer T380 (minutes).
    pub t380_min: u16,
}

/// 3GPP TS 38.423 / TS 38.413 `SN STATUS TRANSFER` for one DRB during lossless RLC-AM handover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnStatusTransfer {
    pub drb_id: u8,
    /// First missing UL PDCP SDU COUNT (HFN || SN) expected by target gNB.
    pub ul_count: u32,
    /// Next DL PDCP SDU COUNT to assign at target gNB.
    pub dl_count: u32,
    /// Optional bitmap of out-of-order UL PDCP SDUs already received above `ul_count`.
    pub receive_status_bitmap: Vec<u8>,
}

impl SnStatusTransfer {
    /// Mark an out-of-order UL COUNT (> `ul_count`) as already received so the target gNB does not
    /// request redundant RLC-AM retransmissions.
    pub fn mark_ul_received(&mut self, count: u32) {
        if count <= self.ul_count {
            return;
        }
        let offset = (count - self.ul_count - 1) as usize;
        let byte_idx = offset / 8;
        let bit_idx = offset % 8;
        if self.receive_status_bitmap.len() <= byte_idx {
            self.receive_status_bitmap.resize(byte_idx + 1, 0);
        }
        self.receive_status_bitmap[byte_idx] |= 1 << bit_idx;
    }

    pub fn is_ul_received(&self, count: u32) -> bool {
        if count < self.ul_count {
            return true;
        }
        if count == self.ul_count {
            return false;
        }
        let offset = (count - self.ul_count - 1) as usize;
        self.receive_status_bitmap
            .get(offset / 8)
            .is_some_and(|&b| (b & (1 << (offset % 8))) != 0)
    }

    /// Encode into a compact binary IE (`drb_id | ul_count | dl_count | bitmap_len | bitmap`).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(11 + self.receive_status_bitmap.len());
        out.push(self.drb_id);
        out.extend_from_slice(&self.ul_count.to_be_bytes());
        out.extend_from_slice(&self.dl_count.to_be_bytes());
        out.extend_from_slice(&(self.receive_status_bitmap.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.receive_status_bitmap);
        out
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 11 {
            return None;
        }
        let drb_id = b[0];
        let ul_count = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
        let dl_count = u32::from_be_bytes([b[5], b[6], b[7], b[8]]);
        let blen = u16::from_be_bytes([b[9], b[10]]) as usize;
        if b.len() < 11 + blen {
            return None;
        }
        Some(Self {
            drb_id,
            ul_count,
            dl_count,
            receive_status_bitmap: b[11..11 + blen].to_vec(),
        })
    }
}

/// Paging Frame (PF) and Paging Occasion (PO) index per 3GPP TS 38.304 §7.1:
/// `(SFN + PF_offset) mod T = (T div N) * (UE_ID mod N)`, `i_s = floor(UE_ID / N) mod Ns`.
pub fn paging_occasion(ue_id_5g_s_tmsi: u64, drx_t_frames: u32, n_pf_per_t: u32, ns: u32, pf_offset: u32) -> (u32, u32) {
    let ue_id = (ue_id_5g_s_tmsi % 1024) as u32;
    let t = drx_t_frames.max(32);
    let n = n_pf_per_t.clamp(1, t);
    let ns = ns.max(1);
    let pf_mod = ((t / n) * (ue_id % n) + t - (pf_offset % t)) % t;
    let i_s = (ue_id / n) % ns;
    (pf_mod, i_s)
}

/// UE/gNB RRC lifecycle state machine supporting IDLE, INACTIVE, P-RNTI paging wakeup,
/// fast `RRCResume`, and lossless RLC-AM handover via `SnStatusTransfer`.
#[derive(Debug, Clone)]
pub struct RrcLifecycle {
    pub state: RrcState,
    pub ue_id_5g_s_tmsi: u64,
    pub drx_t_frames: u32,
    pub suspend: Option<SuspendConfig>,
    pub drb_sn_status: Vec<SnStatusTransfer>,
    pub resumes_completed: u32,
    pub pagings_matched: u32,
    pub handovers_lossless: u32,
}

impl RrcLifecycle {
    pub fn new(ue_id_5g_s_tmsi: u64) -> Self {
        Self {
            state: RrcState::Idle,
            ue_id_5g_s_tmsi,
            drx_t_frames: 64,
            suspend: None,
            drb_sn_status: Vec::new(),
            resumes_completed: 0,
            pagings_matched: 0,
            handovers_lossless: 0,
        }
    }

    /// `RRCSetupComplete`: transition `RRC_IDLE -> RRC_CONNECTED`.
    pub fn complete_setup(&mut self) -> bool {
        if self.state != RrcState::Idle {
            return false;
        }
        self.state = RrcState::Connected;
        true
    }

    /// `RRCRelease` without `suspendConfig`: transition to `RRC_IDLE`.
    pub fn release_to_idle(&mut self) {
        self.state = RrcState::Idle;
        self.suspend = None;
    }

    /// `RRCRelease` with `suspendConfig`: transition `RRC_CONNECTED -> RRC_INACTIVE`.
    pub fn release_with_suspend(&mut self, cfg: SuspendConfig) -> bool {
        if self.state != RrcState::Connected {
            return false;
        }
        self.state = RrcState::Inactive;
        self.suspend = Some(cfg);
        true
    }

    /// Check if a P-RNTI paging record matches this UE in `RRC_IDLE` or `RRC_INACTIVE`
    /// at frame `sfn`, returning `true` if the UE should initiate setup/resume.
    pub fn on_paging(&mut self, sfn: u32, paged_s_tmsi: Option<u64>, paged_i_rnti: Option<u64>) -> bool {
        let (pf_mod, _) = paging_occasion(self.ue_id_5g_s_tmsi, self.drx_t_frames, 4, 1, 0);
        if sfn % self.drx_t_frames != pf_mod {
            return false;
        }
        let matched = match self.state {
            RrcState::Idle => paged_s_tmsi == Some(self.ue_id_5g_s_tmsi),
            RrcState::Inactive => {
                paged_s_tmsi == Some(self.ue_id_5g_s_tmsi)
                    || self.suspend.as_ref().is_some_and(|s| paged_i_rnti == Some(s.full_i_rnti))
            }
            RrcState::Connected => false,
        };
        if matched {
            self.pagings_matched += 1;
        }
        matched
    }

    /// `RRCResumeRequest` -> `RRCResume` -> `RRCResumeComplete`: fast transition `RRC_INACTIVE -> RRC_CONNECTED`.
    pub fn resume_from_inactive(&mut self, i_rnti: u64, new_ncc: u8) -> bool {
        if self.state != RrcState::Inactive {
            return false;
        }
        let Some(s) = &mut self.suspend else { return false };
        if s.full_i_rnti != i_rnti {
            return false;
        }
        s.ncc = new_ncc & 0x07;
        self.state = RrcState::Connected;
        self.resumes_completed += 1;
        true
    }

    /// Apply `SN STATUS TRANSFER` on target gNB during lossless RLC-AM handover.
    pub fn apply_sn_status_transfer(&mut self, statuses: Vec<SnStatusTransfer>) -> bool {
        if self.state != RrcState::Connected || statuses.is_empty() {
            return false;
        }
        self.drb_sn_status = statuses;
        self.handovers_lossless += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_inactive_paging_resume_and_lossless_ho() {
        let mut rrc = RrcLifecycle::new(0x1234_5678_9a);
        assert_eq!(rrc.state, RrcState::Idle);
        assert!(rrc.complete_setup());
        assert_eq!(rrc.state, RrcState::Connected);

        // Suspend to RRC_INACTIVE
        assert!(rrc.release_with_suspend(SuspendConfig {
            full_i_rnti: 0x00_aa_bb_cc_dd,
            short_i_rnti: 0xbb_cc_dd,
            ncc: 2,
            rna_cells: vec![1, 2, 3],
            t380_min: 30,
        }));
        assert_eq!(rrc.state, RrcState::Inactive);

        // RAN paging wakeup on matching PF
        let (pf, _is) = paging_occasion(rrc.ue_id_5g_s_tmsi, rrc.drx_t_frames, 4, 1, 0);
        assert!(!rrc.on_paging(pf + 1, None, Some(0x00_aa_bb_cc_dd)));
        assert!(rrc.on_paging(pf, None, Some(0x00_aa_bb_cc_dd)));
        assert_eq!(rrc.pagings_matched, 1);

        // Fast RRCResume
        assert!(!rrc.resume_from_inactive(0xdead, 3));
        assert!(rrc.resume_from_inactive(0x00_aa_bb_cc_dd, 3));
        assert_eq!(rrc.state, RrcState::Connected);
        assert_eq!(rrc.resumes_completed, 1);

        // Lossless RLC-AM handover via SN STATUS TRANSFER
        let mut st = SnStatusTransfer { drb_id: 1, ul_count: 100, dl_count: 250, receive_status_bitmap: Vec::new() };
        st.mark_ul_received(102);
        st.mark_ul_received(105);
        assert!(!st.is_ul_received(100));
        assert!(!st.is_ul_received(101));
        assert!(st.is_ul_received(102));
        assert!(st.is_ul_received(105));
        let dec = SnStatusTransfer::decode(&st.encode()).unwrap();
        assert_eq!(dec, st);
        assert!(rrc.apply_sn_status_transfer(vec![dec]));
        assert_eq!(rrc.handovers_lossless, 1);
    }
}
