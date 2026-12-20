//! Logical channel prioritisation and multiplexing (TS 38.321 V19.4.0 clause 5.4.3).
//!
//! Token-bucket model per logical channel: priority (lower value = higher priority, RRC
//! `priority` 1..16), prioritisedBitRate (kiloBytes/s or infinity), bucketSizeDuration (ms).
//! `Bj` is kept in milli-bytes so that PBR increments per slot stay exact at every numerology
//! (1 kB/s = 1 byte/ms = 1000 mB/ms). Values are inputs from RRC (WP-08/WP-03 IEs); this module
//! contains no tables of them.
//!
//! Step 1: every LC with Bj > 0 in decreasing priority, up to Bj. Step 2: Bj -= bytes served in
//! step 1. Step 3: remaining grant, strict priority regardless of Bj, equal-priority LCs served
//! equally (round robin in `ceil(rest/n)` shares). SDUs are segmented only through the
//! [`LogicalChannel::pull`] contract; whole SDUs are preferred by the RLC (`pull` is given the
//! maximum PDU size and returns the largest it can).

#[allow(unused_imports)]
use crate::prelude::*;

use super::pdu::{sdu_size, SubPdu};
use super::traits::LogicalChannel;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pbr {
    Infinity,
    /// prioritisedBitRate in kiloBytes per second (RRC value, may be 0).
    KBytesPerSec(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LcConfig {
    pub lcid: u8,
    /// RRC `priority` (1..=16); a smaller value is a higher priority.
    pub priority: u8,
    pub pbr: Pbr,
    /// bucketSizeDuration in ms.
    pub bsd_ms: u32,
    /// logicalChannelGroup (0..=7).
    pub lcg: u8,
    /// SR configuration id this LC maps to (schedulingRequestId); `None` = no SR resource.
    pub sr_config: Option<u8>,
    /// logicalChannelSR-Mask: do not trigger SR for this LC's regular BSR.
    pub sr_mask: bool,
    /// logicalChannelSR-DelayTimer applied, in ms (None = not applied).
    pub sr_delay_ms: Option<u32>,
    /// allowedSCS-List as numerology indexes mu (None = any).
    pub allowed_mu: Option<Vec<u8>>,
    /// maxPUSCH-Duration in microseconds (None = any).
    pub max_pusch_duration_us: Option<u32>,
    /// configuredGrantType1Allowed.
    pub cg_type1_allowed: bool,
}

impl LcConfig {
    pub fn new(lcid: u8, priority: u8, lcg: u8) -> Self {
        Self {
            lcid,
            priority,
            pbr: Pbr::Infinity,
            bsd_ms: 0,
            lcg,
            sr_config: Some(0),
            sr_mask: false,
            sr_delay_ms: None,
            allowed_mu: None,
            max_pusch_duration_us: None,
            cg_type1_allowed: true,
        }
    }
}

/// Properties of the UL grant relevant for the LCP mapping restrictions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantRestrictions {
    pub mu: u8,
    pub duration_us: Option<u32>,
    pub configured_grant_type1: bool,
}

impl Default for GrantRestrictions {
    fn default() -> Self {
        Self { mu: 0, duration_us: None, configured_grant_type1: false }
    }
}

#[derive(Debug, Clone)]
struct LcState {
    cfg: LcConfig,
    /// Bj in milli-bytes.
    bj_mb: i64,
}

#[derive(Debug, Clone)]
pub struct Lcp {
    mu: u8,
    lcs: Vec<LcState>,
}

/// Result of one LCP run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LcpOutput {
    /// MAC SDUs in service order.
    pub sdus: Vec<(u8, Vec<u8>)>,
    /// Bytes of grant consumed (subheaders + payloads).
    pub used: usize,
}

impl LcpOutput {
    pub fn into_subpdus(self) -> Vec<SubPdu> {
        self.sdus.into_iter().map(|(lcid, data)| SubPdu::Sdu { lcid, data }).collect()
    }
}

fn max_payload(avail: usize) -> usize {
    // Largest L with sdu_size(L) <= avail (2 octets of subheader below 256, 3 from 256).
    if avail < 3 {
        0
    } else if avail - 2 < 256 {
        avail - 2
    } else {
        avail - 3
    }
}

impl Lcp {
    pub fn new(mu: u8, cfgs: Vec<LcConfig>) -> Self {
        let lcs = cfgs
            .into_iter()
            .map(|cfg| {
                let mut s = LcState { cfg, bj_mb: 0 };
                s.bj_mb = 0; // Bj starts at zero when the LC is set up (5.4.3.1)
                s
            })
            .collect();
        Self { mu, lcs }
    }

    pub fn configs(&self) -> impl Iterator<Item = &LcConfig> {
        self.lcs.iter().map(|l| &l.cfg)
    }

    pub fn len(&self) -> usize {
        self.lcs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lcs.is_empty()
    }

    /// Bj in whole bytes (floor; negative possible) for tests/diagnostics. Infinity reports `i64::MAX`.
    pub fn bj_bytes(&self, idx: usize) -> i64 {
        let l = &self.lcs[idx];
        if l.cfg.pbr == Pbr::Infinity {
            i64::MAX
        } else {
            l.bj_mb.div_euclid(1000)
        }
    }

    /// Increment every Bj by PBR x one slot, capped at PBR x BSD (5.4.3.1). Call once per slot.
    pub fn tick_slot(&mut self) {
        for l in &mut self.lcs {
            if let Pbr::KBytesPerSec(k) = l.cfg.pbr {
                let per_slot_mb = i64::from(k) * 1000 >> self.mu; // 1 kB/s = 1000 mB/ms; slot = 1/2^mu ms
                let cap = i64::from(k) * i64::from(l.cfg.bsd_ms) * 1000;
                l.bj_mb = (l.bj_mb + per_slot_mb).min(cap);
            }
        }
    }

    fn eligible(cfg: &LcConfig, g: &GrantRestrictions) -> bool {
        if let Some(a) = &cfg.allowed_mu {
            if !a.contains(&g.mu) {
                return false;
            }
        }
        if let (Some(max), Some(d)) = (cfg.max_pusch_duration_us, g.duration_us) {
            if d > max {
                return false;
            }
        }
        !(g.configured_grant_type1 && !cfg.cg_type1_allowed)
    }

    /// Run LCP into `avail` octets of the MAC PDU (the PDU size minus CEs already placed).
    /// `sources[i]` is the RLC side of the i-th configured LC.
    pub fn assemble(&mut self, avail: usize, g: &GrantRestrictions, sources: &mut [&mut dyn LogicalChannel]) -> LcpOutput {
        assert_eq!(sources.len(), self.lcs.len());
        let mut out = LcpOutput::default();
        let mut order: Vec<usize> = (0..self.lcs.len()).filter(|&i| Self::eligible(&self.lcs[i].cfg, g)).collect();
        order.sort_by_key(|&i| (self.lcs[i].cfg.priority, i));
        let mut rest = avail;

        // Step 1 (with step 2 bookkeeping): LCs with Bj > 0, decreasing priority.
        for &i in &order {
            let bj_bytes: i64 = match self.lcs[i].cfg.pbr {
                Pbr::Infinity => i64::MAX,
                Pbr::KBytesPerSec(_) => self.lcs[i].bj_mb.div_euclid(1000),
            };
            if bj_bytes <= 0 || sources[i].pending_bytes() == 0 {
                continue;
            }
            let limit = max_payload(rest).min(usize::try_from(bj_bytes).unwrap_or(usize::MAX));
            if limit == 0 {
                continue;
            }
            if let Some(pdu) = sources[i].pull(limit) {
                if pdu.is_empty() {
                    continue;
                }
                let sz = sdu_size(pdu.len());
                rest = rest.saturating_sub(sz);
                if self.lcs[i].cfg.pbr != Pbr::Infinity {
                    self.lcs[i].bj_mb -= pdu.len() as i64 * 1000;
                }
                out.used += sz;
                out.sdus.push((self.lcs[i].cfg.lcid, pdu));
            }
        }

        // Step 3: strict priority regardless of Bj; equal priorities share equally.
        let mut idx = 0;
        while idx < order.len() && max_payload(rest) > 0 {
            let prio = self.lcs[order[idx]].cfg.priority;
            let end = order[idx..].iter().position(|&i| self.lcs[i].cfg.priority != prio).map_or(order.len(), |p| idx + p);
            let group = &order[idx..end];
            loop {
                let mut progressed = false;
                let active: Vec<usize> = group.iter().copied().filter(|&i| sources[i].pending_bytes() > 0).collect();
                if active.is_empty() {
                    break;
                }
                let share = rest.div_ceil(active.len());
                for i in active {
                    let limit = max_payload(share.min(rest));
                    if limit == 0 {
                        continue;
                    }
                    if let Some(pdu) = sources[i].pull(limit) {
                        if pdu.is_empty() {
                            continue;
                        }
                        let sz = sdu_size(pdu.len());
                        rest = rest.saturating_sub(sz);
                        out.used += sz;
                        out.sdus.push((self.lcs[i].cfg.lcid, pdu));
                        progressed = true;
                    }
                }
                if !progressed || max_payload(rest) == 0 {
                    break;
                }
            }
            idx = end;
        }
        out
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;

    /// Source with `n` bytes pending that hands out at most `max_pdu` per pull (header-free RLC).
    pub struct Buf {
        pub pending: usize,
        pub pulls: Vec<usize>,
    }
    impl Buf {
        pub fn new(pending: usize) -> Self {
            Self { pending, pulls: vec![] }
        }
    }
    impl LogicalChannel for Buf {
        fn pending_bytes(&self) -> usize {
            self.pending
        }
        fn pull(&mut self, max_pdu: usize) -> Option<Vec<u8>> {
            let n = self.pending.min(max_pdu);
            if n == 0 {
                return None;
            }
            self.pending -= n;
            self.pulls.push(n);
            Some(vec![0xa5; n])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::Buf;
    use super::*;

    fn lc(lcid: u8, prio: u8, pbr: Pbr, bsd: u32) -> LcConfig {
        LcConfig { pbr, bsd_ms: bsd, ..LcConfig::new(lcid, prio, 0) }
    }

    #[test]
    fn strict_priority_with_infinite_pbr() {
        let mut l = Lcp::new(0, vec![lc(4, 5, Pbr::Infinity, 0), lc(1, 1, Pbr::Infinity, 0)]);
        let (mut a, mut b) = (Buf::new(100), Buf::new(100));
        let o = l.assemble(60, &GrantRestrictions::default(), &mut [&mut a, &mut b]);
        // LC1 (priority 1) takes everything it can first
        assert_eq!(o.sdus.len(), 1);
        assert_eq!(o.sdus[0].0, 1);
        assert_eq!(o.sdus[0].1.len(), 58);
        assert_eq!(o.used, 60);
    }

    #[test]
    fn pbr_bucket_limits_step1_then_step3_fills() {
        // LC1: priority 1, PBR 8 kB/s, BSD 100 ms at mu=0 -> 8 B/slot, cap 800 B.
        // LC4: priority 5, PBR 0.
        let mut l = Lcp::new(0, vec![lc(1, 1, Pbr::KBytesPerSec(8), 100), lc(4, 5, Pbr::KBytesPerSec(0), 100)]);
        for _ in 0..10 {
            l.tick_slot();
        }
        assert_eq!(l.bj_bytes(0), 80);
        assert_eq!(l.bj_bytes(1), 0);
        let (mut a, mut b) = (Buf::new(1000), Buf::new(1000));
        let o = l.assemble(300, &GrantRestrictions::default(), &mut [&mut a, &mut b]);
        // step 1: LC1 limited to Bj=80; step 3: LC1 (higher priority) takes the rest, LC4 starves.
        assert_eq!(a.pulls, vec![80, 300 - 82 - 2]);
        assert!(b.pulls.is_empty());
        assert_eq!(o.used, 300);
        assert_eq!(l.bj_bytes(0), 0); // decremented only by step 1
    }

    #[test]
    fn bucket_cap_and_numerology() {
        let mut l = Lcp::new(1, vec![lc(1, 1, Pbr::KBytesPerSec(16), 10)]);
        for _ in 0..1000 {
            l.tick_slot();
        }
        assert_eq!(l.bj_bytes(0), 160); // PBR x BSD = 16 B/ms x 10 ms
        let mut l = Lcp::new(1, vec![lc(1, 1, Pbr::KBytesPerSec(16), 1000)]);
        for _ in 0..2 {
            l.tick_slot();
        }
        assert_eq!(l.bj_bytes(0), 16); // two 0.5 ms slots = 1 ms = 16 B
    }

    #[test]
    fn equal_priority_served_equally_in_step3() {
        let mut l = Lcp::new(0, vec![lc(1, 3, Pbr::KBytesPerSec(0), 10), lc(2, 3, Pbr::KBytesPerSec(0), 10)]);
        let (mut a, mut b) = (Buf::new(1000), Buf::new(1000));
        let o = l.assemble(202, &GrantRestrictions::default(), &mut [&mut a, &mut b]);
        assert_eq!(a.pulls, vec![99]);
        assert_eq!(b.pulls, vec![99]);
        assert_eq!(o.used, 202);
    }

    #[test]
    fn mapping_restrictions() {
        let mut c = lc(1, 1, Pbr::Infinity, 0);
        c.allowed_mu = Some(vec![1]);
        let mut d = lc(2, 2, Pbr::Infinity, 0);
        d.cg_type1_allowed = false;
        let mut l = Lcp::new(0, vec![c, d]);
        let (mut a, mut b) = (Buf::new(10), Buf::new(10));
        let g = GrantRestrictions { mu: 0, duration_us: None, configured_grant_type1: true };
        let o = l.assemble(100, &g, &mut [&mut a, &mut b]);
        assert!(o.sdus.is_empty());
        let g = GrantRestrictions { mu: 1, duration_us: None, configured_grant_type1: false };
        let o = l.assemble(100, &g, &mut [&mut a, &mut b]);
        assert_eq!(o.sdus.len(), 2);
    }

    #[test]
    fn large_sdu_uses_three_octet_subheader() {
        let mut l = Lcp::new(0, vec![lc(1, 1, Pbr::Infinity, 0)]);
        let mut a = Buf::new(1000);
        let o = l.assemble(400, &GrantRestrictions::default(), &mut [&mut a]);
        assert_eq!(a.pulls, vec![397]);
        assert_eq!(o.used, 400);
    }
}
