//! Test doubles for the traits of `traits.rs`. They stand in for WP-04/WP-09/WP-10/WP-08 until
//! those packages implement the interfaces; they are part of the crate (not `cfg(test)`) so the
//! integration tests and other packages' tests can reuse them.

#[allow(unused_imports)]
use crate::prelude::*;

use super::traits::{PhType, PowerSource, RaReason, RrcNotify, SoftCombiner, UciTx};

/// Records SR and HARQ-ACK requests.
#[derive(Debug, Default, Clone)]
pub struct MockUci {
    pub srs: Vec<u8>,
    pub acks: Vec<(u8, bool)>,
}

impl UciTx for MockUci {
    fn send_sr(&mut self, sr_config: u8) {
        self.srs.push(sr_config);
    }
    fn send_harq_ack(&mut self, pid: u8, ack: bool) {
        self.acks.push((pid, ack));
    }
}

/// Records RRC notifications.
#[derive(Debug, Default, Clone)]
pub struct MockRrc {
    pub released_pucch: u32,
    pub cleared_grants: u32,
    pub random_access: Vec<RaReason>,
}

impl RrcNotify for MockRrc {
    fn release_pucch_srs(&mut self) {
        self.released_pucch += 1;
    }
    fn clear_configured_grants(&mut self) {
        self.cleared_grants += 1;
    }
    fn start_random_access(&mut self, reason: RaReason) {
        self.random_access.push(reason);
    }
}

/// Power quantities per cell index, settable by tests.
#[derive(Debug, Default, Clone)]
pub struct MockPower {
    cells: Vec<(u8, f32, f32, f32, f32)>,
}

impl MockPower {
    /// `(cell, pathloss dB, power headroom dB, Pcmax dBm, backoff dB)`.
    pub fn set(&mut self, cell: u8, pathloss: f32, ph: f32, pcmax: f32, backoff: f32) {
        self.cells.retain(|c| c.0 != cell);
        self.cells.push((cell, pathloss, ph, pcmax, backoff));
    }
    fn get(&self, cell: u8) -> (u8, f32, f32, f32, f32) {
        self.cells.iter().find(|c| c.0 == cell).copied().unwrap_or((cell, 0.0, 0.0, 0.0, 0.0))
    }
}

impl PowerSource for MockPower {
    fn pathloss_db(&self, cell: u8) -> f32 {
        self.get(cell).1
    }
    fn power_headroom_db(&self, cell: u8, _kind: PhType) -> f32 {
        self.get(cell).2
    }
    fn pcmax_dbm(&self, cell: u8) -> f32 {
        self.get(cell).3
    }
    fn power_backoff_db(&self, cell: u8) -> f32 {
        self.get(cell).4
    }
}

/// Soft buffer model for the PHY of WP-09: a TB decodes once `needed` *received* transmissions
/// (any RV) of the current TB were combined (Chase-style gain, no LLRs). `Rx` says whether the
/// transmission reached the receiver (`false` = injected loss). Records the RV order seen.
#[derive(Debug, Clone)]
pub struct MockSoftCombiner {
    /// Combined receptions needed for a successful decode.
    pub needed: u8,
    got: [u8; 16],
    /// Every `combine_and_decode` call: `(pid, rv, received)`.
    pub calls: Vec<(u8, u8, bool)>,
    pub flushes: Vec<u8>,
    /// TB content returned on success, per process (set by the test harness from the sender).
    pub tb: [Option<Vec<u8>>; 16],
}

impl MockSoftCombiner {
    pub fn new(needed: u8) -> Self {
        Self { needed, got: [0; 16], calls: Vec::new(), flushes: Vec::new(), tb: Default::default() }
    }
    /// RVs seen by process `pid` in order.
    pub fn rvs(&self, pid: u8) -> Vec<u8> {
        self.calls.iter().filter(|c| c.0 == pid).map(|c| c.1).collect()
    }
}

impl SoftCombiner for MockSoftCombiner {
    type Rx = bool;
    fn flush(&mut self, pid: u8) {
        self.got[usize::from(pid)] = 0;
        self.flushes.push(pid);
    }
    fn combine_and_decode(&mut self, pid: u8, rv: u8, rx: &bool) -> Option<Vec<u8>> {
        self.calls.push((pid, rv, *rx));
        if *rx {
            self.got[usize::from(pid)] += 1;
        }
        if self.got[usize::from(pid)] >= self.needed {
            self.tb[usize::from(pid)].clone()
        } else {
            None
        }
    }
}
