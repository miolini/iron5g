//! AMF side of network-triggered paging (TS 24.501 V19.8.0 5.6.2.2, TS 23.502 V19.9.0 4.2.3.3): the 5GMM paging
//! procedure with T3513. The AMF requests the lower layer to page (NGAP Paging, TS 38.413 8.5.1, built by
//! `ngap::proc::AmfNgap::paging`) and starts T3513; an integrity protected response from the UE (service
//! request, registration) stops it; on expiry "the network may reinitiate paging".
//!
//! T3513 has no standard value ("network dependent", TS 24.501 Table 10.2.2) and the number of repetitions is
//! not specified: both are constructor arguments (lab choices recorded in PROGRESS.md Q-I18).

use crate::prelude::*;
use alloc::collections::BTreeMap;

/// Paging identity and area of one UE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageRequest {
    pub supi: String,
    /// 5G-S-TMSI: AMF set id (10 bits), pointer (6 bits), 5G-TMSI.
    pub amf_set: u16,
    pub amf_pointer: u8,
    pub tmsi: u32,
    pub plmn: [u8; 3],
    /// TACs of the registration area (TAI list).
    pub tacs: Vec<[u8; 3]>,
}

/// What the AMF has to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PagingAmfAction {
    /// Send NGAP Paging for this request (first attempt or reattempt `n` >= 1).
    SendPaging { req: PageRequest, attempt: u8 },
    /// All attempts expired without a response: the pending downlink must be failed (SMF notified).
    Failed { supi: String },
}

struct Active {
    req: PageRequest,
    attempt: u8,
    deadline: u64,
}

pub struct PagingAmf {
    t3513_ms: u64,
    max_attempts: u8,
    active: BTreeMap<String, Active>,
    pub log: Vec<String>,
}

impl PagingAmf {
    /// `t3513_ms`: T3513 duration; `max_attempts`: number of pagings in total (1 = never reattempt).
    pub fn new(t3513_ms: u64, max_attempts: u8) -> Self {
        PagingAmf { t3513_ms, max_attempts: max_attempts.max(1), active: BTreeMap::new(), log: Vec::new() }
    }

    pub fn is_paging(&self, supi: &str) -> bool {
        self.active.contains_key(supi)
    }

    pub fn t3513_running(&self, supi: &str, now: u64) -> Option<u64> {
        self.active.get(supi).map(|a| a.deadline.saturating_sub(now))
    }

    /// Start the procedure (downlink data/signalling pending for a 5GMM-IDLE UE). A second trigger while T3513
    /// runs does not page again. Returns the action to execute now.
    pub fn start(&mut self, now: u64, req: PageRequest) -> Option<PagingAmfAction> {
        if self.active.contains_key(&req.supi) {
            return None;
        }
        self.log.push(format!("START T3513 {}", req.supi));
        self.active.insert(req.supi.clone(), Active { req: req.clone(), attempt: 1, deadline: now + self.t3513_ms });
        Some(PagingAmfAction::SendPaging { req, attempt: 1 })
    }

    /// An integrity protected NAS response (service request, registration) arrived: stop T3513.
    pub fn on_response(&mut self, supi: &str) -> bool {
        let r = self.active.remove(supi).is_some();
        if r {
            self.log.push(format!("STOP T3513 {supi}"));
        }
        r
    }

    /// Expire timers at `now`.
    pub fn poll(&mut self, now: u64) -> Vec<PagingAmfAction> {
        let mut out = Vec::new();
        let due: Vec<String> = self.active.iter().filter(|(_, a)| a.deadline <= now).map(|(k, _)| k.clone()).collect();
        for k in due {
            let a = self.active.get_mut(&k).unwrap();
            self.log.push(format!("T3513 expiry {k} (attempt {})", a.attempt));
            if a.attempt >= self.max_attempts {
                self.active.remove(&k);
                out.push(PagingAmfAction::Failed { supi: k });
            } else {
                a.attempt += 1;
                a.deadline = now + self.t3513_ms;
                out.push(PagingAmfAction::SendPaging { req: a.req.clone(), attempt: a.attempt });
            }
        }
        out
    }
}
