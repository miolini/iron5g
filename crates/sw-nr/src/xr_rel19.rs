//! 3GPP Release 19 XR & Immersive Media Phase 2 (TS 23.501 / TS 38.300 / TS 38.321 Rel-19).
//!
//! * **Non-Integer DRX** cycles aligned to 60 / 90 / 120 fps XR video (`16.667 / 11.111 / 8.333 ms`)
//!   with rational microsecond accumulation so wakeups never drift from video frame arrivals.
//! * **PDU Set Delay Budget (PSDB)** discard timer in MAC/RLC: drops stale video PDU sets when
//!   sojourn time exceeds `psdb_ms` so fresh keyframes are delivered on time.
//! * **Multi-Modal Synchronization** (`Audio + Video + Haptics`): checks inter-flow arrival skew
//!   against the configured synchronization threshold (`max_skew_ms`).

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::VecDeque;

/// Rel-19 Non-Integer DRX cycle aligned to XR frame rates (60/90/120 fps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonIntegerDrx {
    /// Numerator of cycle period in microseconds (e.g. `1_000_000` for 1 second).
    pub period_num_us: u64,
    /// Denominator (frame rate in fps: 60, 90, 120).
    pub fps: u64,
    /// Active On-Duration per cycle in microseconds.
    pub on_duration_us: u64,
    pub cycle_idx: u64,
}

impl NonIntegerDrx {
    pub fn for_fps(fps: u64, on_duration_us: u64) -> Self {
        Self { period_num_us: 1_000_000, fps: fps.max(1), on_duration_us, cycle_idx: 0 }
    }

    /// Exact start timestamp (us) of cycle `k` using integer rational arithmetic (zero cumulative drift).
    pub fn cycle_start_us(&self, k: u64) -> u64 {
        (k * self.period_num_us) / self.fps
    }

    /// True if `now_us` falls inside an active DRX On-Duration window.
    pub fn is_awake(&self, now_us: u64) -> bool {
        let k = (now_us * self.fps) / self.period_num_us;
        let start = self.cycle_start_us(k);
        now_us >= start && now_us < start.saturating_add(self.on_duration_us)
    }
}

/// MAC/RLC PDU Set Delay Budget (PSDB) queue that discards expired PDU sets atomically.
#[derive(Debug, Clone)]
pub struct PsdbQueue {
    pub psdb_us: u64,
    items: VecDeque<(u16, u64, Vec<u8>)>, // (pdu_set_sn, enqueue_us, payload)
    pub discarded_sets: u64,
}

impl PsdbQueue {
    pub fn new(psdb_us: u64) -> Self {
        Self { psdb_us, items: VecDeque::new(), discarded_sets: 0 }
    }

    pub fn push(&mut self, pdu_set_sn: u16, now_us: u64, payload: Vec<u8>) {
        self.items.push_back((pdu_set_sn, now_us, payload));
    }

    /// Pop the next non-expired PDU; atomically discards any PDU set whose head exceeded `psdb_us`.
    pub fn pop_valid(&mut self, now_us: u64) -> Option<(u16, Vec<u8>)> {
        while let Some(&(sn, enq, _)) = self.items.front() {
            if now_us.saturating_sub(enq) > self.psdb_us {
                // Discard all PDUs belonging to this expired PDU set
                while self.items.front().is_some_and(|x| x.0 == sn) {
                    self.items.pop_front();
                }
                self.discarded_sets += 1;
            } else {
                let (sn, _, data) = self.items.pop_front()?;
                return Some((sn, data));
            }
        }
        None
    }
}

/// Rel-19 Multi-Modal Synchronization tracker (Audio + Video + Haptics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultiModalSync {
    pub max_skew_us: u64,
    pub audio_ts_us: Option<u64>,
    pub video_ts_us: Option<u64>,
    pub haptic_ts_us: Option<u64>,
}

impl MultiModalSync {
    pub fn new(max_skew_us: u64) -> Self {
        Self { max_skew_us, audio_ts_us: None, video_ts_us: None, haptic_ts_us: None }
    }

    /// Returns `Some(skew_us)` and whether all present modalities are within `max_skew_us`.
    pub fn check_sync(&self) -> (u64, bool) {
        let mut min_t = u64::MAX;
        let mut max_t = 0u64;
        for t in [self.audio_ts_us, self.video_ts_us, self.haptic_ts_us].into_iter().flatten() {
            min_t = min_t.min(t);
            max_t = max_t.max(t);
        }
        if min_t == u64::MAX {
            return (0, true);
        }
        let skew = max_t - min_t;
        (skew, skew <= self.max_skew_us)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xr_non_integer_drx_psdb_and_multimodal_sync() {
        // 60 fps = 16666.67 us; after 3 frames exact start is 50_000 us (zero drift!)
        let drx = NonIntegerDrx::for_fps(60, 2_000);
        assert_eq!(drx.cycle_start_us(3), 50_000);
        assert!(drx.is_awake(50_500));
        assert!(!drx.is_awake(53_000));

        // PSDB discards entire stale PDU set 1 (2 PDUs) and delivers fresh PDU set 2
        let mut q = PsdbQueue::new(10_000);
        q.push(1, 0, vec![1, 2]);
        q.push(1, 1_000, vec![3, 4]);
        q.push(2, 12_000, vec![9]);
        assert_eq!(q.pop_valid(15_000), Some((2, vec![9])));
        assert_eq!(q.discarded_sets, 1);

        // Multi-modal sync check
        let mut mm = MultiModalSync::new(15_000);
        mm.audio_ts_us = Some(100_000);
        mm.video_ts_us = Some(108_000);
        mm.haptic_ts_us = Some(112_000);
        assert_eq!(mm.check_sync(), (12_000, true));
        mm.haptic_ts_us = Some(125_000);
        assert_eq!(mm.check_sync(), (25_000, false));
    }
}
