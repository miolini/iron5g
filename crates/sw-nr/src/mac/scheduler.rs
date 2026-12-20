//! gNB MAC scheduler (std): dynamic DL and UL scheduling for several UEs per slot with round
//! robin or proportional fair ordering, HARQ awareness (retransmissions first, same PRBs/TBS,
//! RV sequence from [`HarqConfig`]), K0/K1/K2 timing and TDD slot capability.
//!
//! The scheduler is a resource allocator: it does not own RLC buffers or payloads. It is told
//! how many bytes are waiting per UE and direction (`set_dl_buffer`, BSR/SR notifications) and
//! returns [`DlAssign`] / [`UlGrantOut`] decisions that carry everything the DCI needs (HARQ
//! process id, NDI, RV, PRBs, MCS, K0/K1/K2); the caller builds the MAC PDU of `tbs_bytes` and
//! reports feedback / decoding results through `dl_feedback` and `ul_result`.
//!
//! Transport block size and MCS come from [`TbsProvider`] (WP-04/WP-09/WP-10 link adaptation
//! interface, mocked by [`LinearTbs`]). Lab implementation choices (not standardised, listed in
//! PROGRESS.md): `max_ues_per_slot`, `pf_window_slots`, `sr_grant_bytes`.

use alloc::collections::BTreeMap;

use super::ce::MacCe;
use super::harq::{FeedbackOutcome, HarqConfig, HarqTxEntity};

pub type UeId = u16;

/// Slot type of a TDD pattern (TS 38.213 clause 11.1: DL slots, UL slots and one special slot
/// with DL symbols, flexible symbols and UL symbols; 14 symbols per slot, normal CP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotKind {
    Dl,
    Ul,
    Special { dl_symbols: u8, ul_symbols: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Duplex {
    Fdd,
    /// Pattern repeated with its length as period (tdd-UL-DL-ConfigurationCommon of one pattern).
    Tdd(Vec<SlotKind>),
}

impl Duplex {
    /// Pattern of `dl_slots` DL slots, a special slot if `dl_symbols + ul_symbols > 0`, then `ul_slots` UL slots.
    pub fn tdd(dl_slots: usize, dl_symbols: u8, ul_slots: usize, ul_symbols: u8) -> Self {
        let mut v = vec![SlotKind::Dl; dl_slots];
        if dl_symbols > 0 || ul_symbols > 0 {
            v.push(SlotKind::Special { dl_symbols, ul_symbols });
        }
        v.extend(core::iter::repeat(SlotKind::Ul).take(ul_slots));
        Duplex::Tdd(v)
    }
    fn kind(&self, slot: u64) -> Option<SlotKind> {
        match self {
            Duplex::Fdd => None,
            Duplex::Tdd(p) => Some(p[(slot % p.len() as u64) as usize]),
        }
    }
    pub fn dl_capable(&self, slot: u64) -> bool {
        match self.kind(slot) {
            None | Some(SlotKind::Dl) => true,
            Some(SlotKind::Ul) => false,
            Some(SlotKind::Special { dl_symbols, .. }) => dl_symbols > 0,
        }
    }
    pub fn ul_capable(&self, slot: u64) -> bool {
        match self.kind(slot) {
            None | Some(SlotKind::Ul) => true,
            Some(SlotKind::Dl) => false,
            Some(SlotKind::Special { ul_symbols, .. }) => ul_symbols > 0,
        }
    }
}

/// Scheduling timing: K0 (PDCCH to PDSCH), K1 range (PDSCH to HARQ-ACK PUCCH), K2 range (PDCCH to PUSCH).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    pub k0: u8,
    pub k1_min: u8,
    pub k1_max: u8,
    pub k2_min: u8,
    pub k2_max: u8,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Policy {
    RoundRobin,
    /// Proportional fair with exponential average window in slots.
    ProportionalFair { window_slots: u32 },
}

#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    pub n_prb: u16,
    pub duplex: Duplex,
    pub timing: Timing,
    pub policy: Policy,
    /// New transmissions scheduled per slot and direction (retransmissions come first and also count).
    pub max_ues_per_slot: usize,
    /// Initial UL grant for a UE with a pending SR and an unknown buffer.
    pub sr_grant_bytes: u32,
    pub harq: HarqConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Dl,
    Ul,
}

/// Link adaptation interface (WP-04/09/10): MCS and TBS for an allocation.
pub trait TbsProvider {
    fn mcs(&self, ue: UeId, dir: Dir) -> u8;
    fn tbs_bytes(&self, ue: UeId, dir: Dir, n_prb: u16, mcs: u8) -> u32;
}

/// Mock: transport block bytes proportional to PRBs, per-UE and direction rate.
#[derive(Debug, Clone, Default)]
pub struct LinearTbs {
    rates: BTreeMap<(UeId, bool), u32>,
}

impl LinearTbs {
    pub fn set(&mut self, ue: UeId, dir: Dir, bytes_per_prb: u32) {
        self.rates.insert((ue, dir == Dir::Dl), bytes_per_prb);
    }
}

impl TbsProvider for LinearTbs {
    fn mcs(&self, _ue: UeId, _dir: Dir) -> u8 {
        0
    }
    fn tbs_bytes(&self, ue: UeId, dir: Dir, n_prb: u16, _mcs: u8) -> u32 {
        self.rates.get(&(ue, dir == Dir::Dl)).copied().unwrap_or(1) * u32::from(n_prb)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TbMeta {
    pub n_prb: u16,
    pub mcs: u8,
    pub tbs_bytes: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DlAssign {
    pub ue: UeId,
    pub pid: u8,
    pub ndi: bool,
    pub rv: u8,
    pub new_tx: bool,
    pub pdcch_slot: u64,
    pub pdsch_slot: u64,
    pub k0: u8,
    pub ack_slot: u64,
    pub k1: u8,
    pub prb_start: u16,
    pub meta: TbMeta,
    /// MAC CEs the gNB must put first in a new DL TB (TA command, DRX command ...).
    pub ces: Vec<MacCe>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantReason {
    Data,
    SchedulingRequest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UlGrantOut {
    pub ue: UeId,
    pub pid: u8,
    pub ndi: bool,
    pub rv: u8,
    pub new_tx: bool,
    pub pdcch_slot: u64,
    pub pusch_slot: u64,
    pub k2: u8,
    pub prb_start: u16,
    pub meta: TbMeta,
    pub reason: GrantReason,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SlotSchedule {
    pub dl: Vec<DlAssign>,
    pub ul: Vec<UlGrantOut>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct UeStats {
    pub dl_slots: u64,
    pub ul_slots: u64,
    pub dl_prbs: u64,
    pub ul_prbs: u64,
    pub dl_bytes: u64,
    pub ul_bytes: u64,
    pub dl_retx: u64,
    pub ul_retx: u64,
    pub dl_dropped: u64,
    pub ul_dropped: u64,
}

struct Ue {
    id: UeId,
    dl_buffer: u64,
    ul_buffer: u64,
    sr_pending: bool,
    awake: bool,
    dl_harq: HarqTxEntity<TbMeta>,
    ul_harq: HarqTxEntity<TbMeta>,
    ces: Vec<MacCe>,
    avg_dl: f64,
    avg_ul: f64,
    stats: UeStats,
}

pub struct Scheduler<T: TbsProvider> {
    cfg: SchedulerConfig,
    tbs: T,
    ues: Vec<Ue>,
    /// PRBs already used per target slot.
    dl_used: BTreeMap<u64, u16>,
    ul_used: BTreeMap<u64, u16>,
    rr_dl: usize,
    rr_ul: usize,
}

impl<T: TbsProvider> Scheduler<T> {
    pub fn new(cfg: SchedulerConfig, tbs: T) -> Self {
        Self { cfg, tbs, ues: Vec::new(), dl_used: BTreeMap::new(), ul_used: BTreeMap::new(), rr_dl: 0, rr_ul: 0 }
    }

    pub fn tbs_provider_mut(&mut self) -> &mut T {
        &mut self.tbs
    }

    pub fn add_ue(&mut self, id: UeId) {
        assert!(!self.ues.iter().any(|u| u.id == id), "UE {id} exists");
        self.ues.push(Ue {
            id,
            dl_buffer: 0,
            ul_buffer: 0,
            sr_pending: false,
            awake: true,
            dl_harq: HarqTxEntity::new(self.cfg.harq.clone()),
            ul_harq: HarqTxEntity::new(self.cfg.harq.clone()),
            ces: Vec::new(),
            avg_dl: 0.0,
            avg_ul: 0.0,
            stats: UeStats::default(),
        });
        self.ues.sort_by_key(|u| u.id);
    }

    fn ue(&mut self, id: UeId) -> &mut Ue {
        self.ues.iter_mut().find(|u| u.id == id).expect("unknown UE")
    }

    pub fn stats(&self, id: UeId) -> UeStats {
        self.ues.iter().find(|u| u.id == id).expect("unknown UE").stats
    }

    pub fn set_dl_buffer(&mut self, ue: UeId, bytes: u64) {
        self.ue(ue).dl_buffer = bytes;
    }

    /// BSR received: remaining UL data estimate (upper bound of the reported index).
    pub fn report_ul_buffer(&mut self, ue: UeId, bytes: u64) {
        let u = self.ue(ue);
        u.ul_buffer = bytes;
        u.sr_pending = false;
    }

    pub fn on_sr(&mut self, ue: UeId) {
        self.ue(ue).sr_pending = true;
    }

    /// DRX mirror: a sleeping UE is not scheduled (its retransmissions wait).
    pub fn set_awake(&mut self, ue: UeId, awake: bool) {
        self.ue(ue).awake = awake;
    }

    /// Queue a MAC CE (TA command, DRX command...) for the next new DL transmission to `ue`.
    pub fn queue_ce(&mut self, ue: UeId, ce: MacCe) {
        self.ue(ue).ces.push(ce);
    }

    /// HARQ-ACK of a DL process; `None` means DTX (no feedback detected), handled as NACK.
    pub fn dl_feedback(&mut self, ue: UeId, pid: u8, ack: Option<bool>) -> Option<FeedbackOutcome<TbMeta>> {
        let u = self.ue(ue);
        let r = u.dl_harq.on_feedback(pid, ack == Some(true));
        if let Some(FeedbackOutcome::Dropped(_)) = r {
            u.stats.dl_dropped += 1;
        }
        r
    }

    /// PUSCH decoding result of an UL process.
    pub fn ul_result(&mut self, ue: UeId, pid: u8, crc_ok: bool) -> Option<FeedbackOutcome<TbMeta>> {
        let u = self.ue(ue);
        let r = u.ul_harq.on_feedback(pid, crc_ok);
        if let Some(FeedbackOutcome::Dropped(_)) = r {
            u.stats.ul_dropped += 1;
        }
        r
    }

    fn pick_k1(&self, pdsch_slot: u64) -> Option<(u8, u64)> {
        let t = self.cfg.timing;
        (t.k1_min..=t.k1_max).find(|&k1| self.cfg.duplex.ul_capable(pdsch_slot + u64::from(k1))).map(|k1| (k1, pdsch_slot + u64::from(k1)))
    }

    /// Candidate order for new transmissions of `dir` (round robin rotation or PF metric).
    fn order(&mut self, dir: Dir, cands: Vec<usize>, free_prbs: u16) -> Vec<usize> {
        match self.cfg.policy {
            Policy::RoundRobin => {
                let rr = if dir == Dir::Dl { self.rr_dl } else { self.rr_ul };
                let mut c = cands;
                // Start with the first candidate whose id position is >= the rotation pointer.
                c.sort_by_key(|&i| (i + self.ues.len() - rr % self.ues.len().max(1)) % self.ues.len().max(1));
                c
            }
            Policy::ProportionalFair { .. } => {
                let mut scored: Vec<(f64, usize)> = cands
                    .into_iter()
                    .map(|i| {
                        let u = &self.ues[i];
                        let mcs = self.tbs.mcs(u.id, dir);
                        let inst = f64::from(self.tbs.tbs_bytes(u.id, dir, free_prbs.max(1), mcs));
                        let avg = if dir == Dir::Dl { u.avg_dl } else { u.avg_ul };
                        (inst / avg.max(1.0), i)
                    })
                    .collect();
                scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap().then(a.1.cmp(&b.1)));
                scored.into_iter().map(|x| x.1).collect()
            }
        }
    }

    /// Schedule slot `now`: PDCCH for DL assignments (PDSCH at `now + K0`) and UL grants (PUSCH at
    /// `now + K2`). Returns nothing in slots without DL symbols (no PDCCH).
    pub fn schedule(&mut self, now: u64) -> SlotSchedule {
        let mut out = SlotSchedule::default();
        let mut served_dl = vec![0u64; self.ues.len()];
        let mut served_ul = vec![0u64; self.ues.len()];
        if self.cfg.duplex.dl_capable(now) {
            self.schedule_dl(now, &mut out, &mut served_dl);
            self.schedule_ul(now, &mut out, &mut served_ul);
        }
        // Proportional fair averages move every slot.
        if let Policy::ProportionalFair { window_slots } = self.cfg.policy {
            let a = 1.0 / f64::from(window_slots.max(1));
            for (i, u) in self.ues.iter_mut().enumerate() {
                u.avg_dl = (1.0 - a) * u.avg_dl + a * served_dl[i] as f64;
                u.avg_ul = (1.0 - a) * u.avg_ul + a * served_ul[i] as f64;
            }
        }
        // Prune bookkeeping of past slots.
        self.dl_used = self.dl_used.split_off(&now);
        self.ul_used = self.ul_used.split_off(&now);
        out
    }

    fn schedule_dl(&mut self, now: u64, out: &mut SlotSchedule, served: &mut [u64]) {
        let t = self.cfg.timing;
        let pdsch_slot = now + u64::from(t.k0);
        if !self.cfg.duplex.dl_capable(pdsch_slot) {
            return;
        }
        let Some((k1, ack_slot)) = self.pick_k1(pdsch_slot) else { return };
        let used = self.dl_used.get(&pdsch_slot).copied().unwrap_or(0);
        let mut free = self.cfg.n_prb - used;
        let mut next_start = used;
        let mut scheduled = 0usize;
        // 1. Retransmissions (HARQ aware): same PRB count/MCS/TBS as the original transmission.
        for i in 0..self.ues.len() {
            if !self.ues[i].awake {
                continue;
            }
            for pid in self.ues[i].dl_harq.pending_retransmissions() {
                let n_prb = self.ues[i].dl_harq.peek_payload(pid).expect("payload").n_prb;
                if n_prb > free || scheduled >= self.cfg.max_ues_per_slot {
                    continue;
                }
                let tx = self.ues[i].dl_harq.retransmission(pid).unwrap();
                let u = &mut self.ues[i];
                u.stats.dl_retx += 1;
                u.stats.dl_prbs += u64::from(n_prb);
                free -= n_prb;
                out.dl.push(DlAssign {
                    ue: u.id,
                    pid,
                    ndi: tx.ndi,
                    rv: tx.rv,
                    new_tx: false,
                    pdcch_slot: now,
                    pdsch_slot,
                    k0: t.k0,
                    ack_slot,
                    k1,
                    prb_start: next_start,
                    meta: tx.payload,
                    ces: Vec::new(),
                });
                next_start += n_prb;
                scheduled += 1;
            }
        }
        // 2. New data.
        let cands: Vec<usize> = (0..self.ues.len())
            .filter(|&i| {
                let u = &self.ues[i];
                u.awake && (u.dl_buffer > 0 || !u.ces.is_empty()) && u.dl_harq.free_process().is_some()
            })
            .collect();
        let order = self.order(Dir::Dl, cands, free);
        let slots_left = self.cfg.max_ues_per_slot.saturating_sub(scheduled);
        let chosen: Vec<usize> = order.into_iter().take(slots_left).collect();
        let n = chosen.len();
        for (k, &i) in chosen.iter().enumerate() {
            if free == 0 {
                break;
            }
            let (id, buf) = (self.ues[i].id, self.ues[i].dl_buffer);
            let mcs = self.tbs.mcs(id, Dir::Dl);
            let per_prb = self.tbs.tbs_bytes(id, Dir::Dl, 1, mcs).max(1);
            let demand = u16::try_from(buf.div_ceil(u64::from(per_prb)).max(1)).unwrap_or(u16::MAX);
            let share = if k + 1 == n { free } else { (free / (n - k) as u16).max(1) };
            let n_prb = demand.min(share).min(free);
            let tbs_bytes = self.tbs.tbs_bytes(id, Dir::Dl, n_prb, mcs);
            let meta = TbMeta { n_prb, mcs, tbs_bytes };
            let Some(tx) = self.ues[i].dl_harq.new_transmission(meta) else { continue };
            let u = &mut self.ues[i];
            u.dl_buffer = u.dl_buffer.saturating_sub(u64::from(tbs_bytes));
            u.stats.dl_slots += 1;
            u.stats.dl_prbs += u64::from(n_prb);
            u.stats.dl_bytes += u64::from(tbs_bytes);
            served[i] += u64::from(tbs_bytes);
            let ces = core::mem::take(&mut u.ces);
            free -= n_prb;
            out.dl.push(DlAssign {
                ue: id,
                pid: tx.pid,
                ndi: tx.ndi,
                rv: tx.rv,
                new_tx: true,
                pdcch_slot: now,
                pdsch_slot,
                k0: t.k0,
                ack_slot,
                k1,
                prb_start: next_start,
                meta,
                ces,
            });
            next_start += n_prb;
            self.rr_dl = i + 1;
        }
        self.dl_used.insert(pdsch_slot, self.cfg.n_prb - free);
    }

    fn schedule_ul(&mut self, now: u64, out: &mut SlotSchedule, served: &mut [u64]) {
        let t = self.cfg.timing;
        let Some(k2) = (t.k2_min..=t.k2_max).find(|&k| self.cfg.duplex.ul_capable(now + u64::from(k))) else { return };
        let pusch_slot = now + u64::from(k2);
        let used = self.ul_used.get(&pusch_slot).copied().unwrap_or(0);
        let mut free = self.cfg.n_prb - used;
        let mut next_start = used;
        let mut scheduled = 0usize;
        for i in 0..self.ues.len() {
            if !self.ues[i].awake {
                continue;
            }
            for pid in self.ues[i].ul_harq.pending_retransmissions() {
                let n_prb = self.ues[i].ul_harq.peek_payload(pid).expect("payload").n_prb;
                if n_prb > free || scheduled >= self.cfg.max_ues_per_slot {
                    continue;
                }
                let tx = self.ues[i].ul_harq.retransmission(pid).unwrap();
                let u = &mut self.ues[i];
                u.stats.ul_retx += 1;
                u.stats.ul_prbs += u64::from(n_prb);
                free -= n_prb;
                out.ul.push(UlGrantOut {
                    ue: u.id,
                    pid,
                    ndi: tx.ndi,
                    rv: tx.rv,
                    new_tx: false,
                    pdcch_slot: now,
                    pusch_slot,
                    k2,
                    prb_start: next_start,
                    meta: tx.payload,
                    reason: GrantReason::Data,
                });
                next_start += n_prb;
                scheduled += 1;
            }
        }
        let cands: Vec<usize> = (0..self.ues.len())
            .filter(|&i| {
                let u = &self.ues[i];
                u.awake && (u.ul_buffer > 0 || u.sr_pending) && u.ul_harq.free_process().is_some()
            })
            .collect();
        let order = self.order(Dir::Ul, cands, free);
        let chosen: Vec<usize> = order.into_iter().take(self.cfg.max_ues_per_slot.saturating_sub(scheduled)).collect();
        let n = chosen.len();
        for (k, &i) in chosen.iter().enumerate() {
            if free == 0 {
                break;
            }
            let id = self.ues[i].id;
            let mcs = self.tbs.mcs(id, Dir::Ul);
            let per_prb = self.tbs.tbs_bytes(id, Dir::Ul, 1, mcs).max(1);
            let (want, reason) = if self.ues[i].ul_buffer > 0 {
                (self.ues[i].ul_buffer, GrantReason::Data)
            } else {
                (u64::from(self.cfg.sr_grant_bytes), GrantReason::SchedulingRequest)
            };
            let demand = u16::try_from(want.div_ceil(u64::from(per_prb)).max(1)).unwrap_or(u16::MAX);
            let share = if k + 1 == n { free } else { (free / (n - k) as u16).max(1) };
            let n_prb = demand.min(share).min(free);
            let tbs_bytes = self.tbs.tbs_bytes(id, Dir::Ul, n_prb, mcs);
            let meta = TbMeta { n_prb, mcs, tbs_bytes };
            let Some(tx) = self.ues[i].ul_harq.new_transmission(meta) else { continue };
            let u = &mut self.ues[i];
            u.ul_buffer = u.ul_buffer.saturating_sub(u64::from(tbs_bytes));
            u.sr_pending = false;
            u.stats.ul_slots += 1;
            u.stats.ul_prbs += u64::from(n_prb);
            u.stats.ul_bytes += u64::from(tbs_bytes);
            served[i] += u64::from(tbs_bytes);
            free -= n_prb;
            out.ul.push(UlGrantOut { ue: id, pid: tx.pid, ndi: tx.ndi, rv: tx.rv, new_tx: true, pdcch_slot: now, pusch_slot, k2, prb_start: next_start, meta, reason });
            next_start += n_prb;
            self.rr_ul = i + 1;
        }
        self.ul_used.insert(pusch_slot, self.cfg.n_prb - free);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(policy: Policy, max_ues: usize, duplex: Duplex) -> SchedulerConfig {
        SchedulerConfig {
            n_prb: 100,
            duplex,
            timing: Timing { k0: 0, k1_min: 1, k1_max: 8, k2_min: 2, k2_max: 8 },
            policy,
            max_ues_per_slot: max_ues,
            sr_grant_bytes: 100,
            harq: HarqConfig::default(),
        }
    }

    fn two_ues(policy: Policy, max_ues: usize, r0: u32, r1: u32) -> Scheduler<LinearTbs> {
        let mut t = LinearTbs::default();
        t.set(0, Dir::Dl, r0);
        t.set(1, Dir::Dl, r1);
        t.set(0, Dir::Ul, r0);
        t.set(1, Dir::Ul, r1);
        let mut s = Scheduler::new(cfg(policy, max_ues, Duplex::Fdd), t);
        s.add_ue(0);
        s.add_ue(1);
        s
    }

    /// Full-buffer DL for both UEs with instant ACKs.
    fn run_full_buffer(s: &mut Scheduler<LinearTbs>, slots: u64) {
        for now in 0..slots {
            s.set_dl_buffer(0, 1 << 30);
            s.set_dl_buffer(1, 1 << 30);
            let sch = s.schedule(now);
            for a in sch.dl {
                s.dl_feedback(a.ue, a.pid, Some(true));
            }
        }
    }

    #[test]
    fn tdd_pattern_capabilities_and_timing() {
        // DDDSU: slot 3 special with 10 DL / 2 UL symbols, slot 4 UL
        let d = Duplex::tdd(3, 10, 1, 2);
        let caps: Vec<(bool, bool)> = (0..5).map(|s| (d.dl_capable(s), d.ul_capable(s))).collect();
        assert_eq!(caps, vec![(true, false), (true, false), (true, false), (true, true), (false, true)]);
        assert!(d.dl_capable(5) && !d.ul_capable(5));
        let mut t = LinearTbs::default();
        t.set(0, Dir::Dl, 10);
        t.set(0, Dir::Ul, 10);
        let mut s = Scheduler::new(cfg(Policy::RoundRobin, 2, d), t);
        s.add_ue(0);
        s.set_dl_buffer(0, 1000);
        s.on_sr(0);
        let sch = s.schedule(0);
        // DL at slot 0 (k0=0): K1 = smallest >= 1 landing on a UL-capable slot: slot 3 -> k1 = 3
        assert_eq!((sch.dl[0].k1, sch.dl[0].ack_slot), (3, 3));
        // UL grant sent at slot 0: PUSCH at the first UL-capable slot >= 0 + k2_min(2): slot 3 (special with UL symbols)
        assert_eq!((sch.ul[0].k2, sch.ul[0].pusch_slot), (3, 3));
        assert_eq!(sch.ul[0].reason, GrantReason::SchedulingRequest);
        // UL slots carry no PDCCH
        s.set_dl_buffer(0, 1000);
        assert_eq!(s.schedule(4), SlotSchedule::default());
    }

    #[test]
    fn round_robin_alternates_single_ue_slots_equal_share() {
        let mut s = two_ues(Policy::RoundRobin, 1, 10, 10);
        run_full_buffer(&mut s, 200);
        let (a, b) = (s.stats(0), s.stats(1));
        assert_eq!(a.dl_slots + b.dl_slots, 200);
        assert!(a.dl_slots.abs_diff(b.dl_slots) <= 1, "{a:?} {b:?}");
        assert_eq!(a.dl_bytes, b.dl_bytes);
    }

    #[test]
    fn round_robin_two_ues_per_slot_split_prbs_equally() {
        let mut s = two_ues(Policy::RoundRobin, 2, 10, 20);
        run_full_buffer(&mut s, 50);
        let (a, b) = (s.stats(0), s.stats(1));
        assert_eq!((a.dl_prbs, b.dl_prbs), (2500, 2500));
        // equal PRBs, unequal link quality: bytes follow the per-PRB rate
        assert_eq!(b.dl_bytes, 2 * a.dl_bytes);
    }

    #[test]
    fn proportional_fair_equalises_time_share_and_rewards_good_link() {
        let mut s = two_ues(Policy::ProportionalFair { window_slots: 50 }, 1, 10, 20);
        run_full_buffer(&mut s, 2000);
        let (a, b) = (s.stats(0), s.stats(1));
        let share = a.dl_slots as f64 / (a.dl_slots + b.dl_slots) as f64;
        // PF gives each UE about half of the slots; the better link gets about twice the bytes
        assert!((0.45..=0.55).contains(&share), "share {share}");
        let ratio = b.dl_bytes as f64 / a.dl_bytes as f64;
        assert!((1.8..=2.2).contains(&ratio), "ratio {ratio}");
        // and no starvation of the weak UE at any point
        assert!(a.dl_slots > 800);
    }

    #[test]
    fn pf_beats_round_robin_when_rates_alternate() {
        // The links fade faster (20 slots) than the PF window (200 slots): PF serves whoever is
        // momentarily good relative to its average, RR ignores the channel.
        let run = |policy| {
            let mut t = LinearTbs::default();
            let mut s = Scheduler::new(cfg(policy, 1, Duplex::Fdd), LinearTbs::default());
            s.add_ue(0);
            s.add_ue(1);
            for now in 0..4000u64 {
                let even = (now / 20) % 2 == 0;
                t.set(0, Dir::Dl, if even { 20 } else { 5 });
                t.set(1, Dir::Dl, if even { 5 } else { 20 });
                *s.tbs_provider_mut() = t.clone();
                s.set_dl_buffer(0, 1 << 30);
                s.set_dl_buffer(1, 1 << 30);
                for a in s.schedule(now).dl {
                    s.dl_feedback(a.ue, a.pid, Some(true));
                }
            }
            s.stats(0).dl_bytes + s.stats(1).dl_bytes
        };
        let rr = run(Policy::RoundRobin);
        let pf = run(Policy::ProportionalFair { window_slots: 200 });
        assert!(pf as f64 > 1.3 * rr as f64, "pf {pf} rr {rr}");
    }

    #[test]
    fn harq_retransmission_priority_same_prbs_and_rv_order() {
        let mut s = two_ues(Policy::RoundRobin, 2, 10, 10);
        s.set_dl_buffer(0, 500);
        let first = s.schedule(0);
        let a0 = first.dl[0].clone();
        assert!(a0.new_tx && a0.rv == 0);
        // NACK: next slot carries the retransmission first, same PRBs/TBS, RV 2, same NDI and pid
        s.dl_feedback(0, a0.pid, Some(false));
        s.set_dl_buffer(1, 10_000);
        let second = s.schedule(1);
        let r = &second.dl[0];
        assert!(!r.new_tx && r.ue == 0 && r.pid == a0.pid && r.ndi == a0.ndi && r.rv == 2);
        assert_eq!(r.meta, a0.meta);
        assert_eq!(r.prb_start, 0);
        // UE 1's new data goes after it
        assert_eq!(second.dl[1].ue, 1);
        assert_eq!(second.dl[1].prb_start, r.meta.n_prb);
        let mut rvs = vec![a0.rv, r.rv];
        for now in 2..4 {
            s.dl_feedback(0, a0.pid, None); // DTX counts as NACK
            let x = s.schedule(now);
            rvs.push(x.dl.iter().find(|a| a.ue == 0 && !a.new_tx).unwrap().rv);
        }
        assert_eq!(rvs, vec![0, 2, 3, 1]);
        // 4th transmission NACKed: TB dropped (max_tx 4), process freed
        assert!(matches!(s.dl_feedback(0, a0.pid, Some(false)), Some(FeedbackOutcome::Dropped(_))));
        assert_eq!(s.stats(0).dl_dropped, 1);
        assert_eq!(s.stats(0).dl_retx, 3);
    }

    #[test]
    fn sleeping_ue_is_not_scheduled_until_awake() {
        let mut s = two_ues(Policy::RoundRobin, 2, 10, 10);
        s.set_dl_buffer(0, 1000);
        s.set_awake(0, false);
        assert!(s.schedule(0).dl.is_empty());
        s.set_awake(0, true);
        assert_eq!(s.schedule(1).dl.len(), 1);
    }

    #[test]
    fn ul_sr_grant_then_bsr_driven_grants_and_ul_harq() {
        let mut s = two_ues(Policy::RoundRobin, 2, 10, 10);
        s.on_sr(0);
        let g = s.schedule(0).ul;
        assert_eq!(g.len(), 1);
        assert_eq!((g[0].reason, g[0].meta.tbs_bytes, g[0].k2), (GrantReason::SchedulingRequest, 100, 2));
        // BSR says 250 bytes remain
        s.report_ul_buffer(0, 250);
        let g1 = s.schedule(1).ul;
        assert_eq!((g1[0].reason, g1[0].meta.n_prb), (GrantReason::Data, 25));
        // CRC failure -> retransmission grant, same NDI, next RV
        assert!(matches!(s.ul_result(0, g1[0].pid, false), Some(FeedbackOutcome::Retransmit)));
        let g2 = s.schedule(2).ul;
        let r = g2.iter().find(|x| !x.new_tx).unwrap();
        assert_eq!((r.pid, r.ndi, r.rv), (g1[0].pid, g1[0].ndi, 2));
        assert!(matches!(s.ul_result(0, g1[0].pid, true), Some(FeedbackOutcome::Done)));
    }

    #[test]
    fn queued_ce_rides_next_new_dl_tb() {
        let mut s = two_ues(Policy::RoundRobin, 2, 10, 10);
        s.queue_ce(0, MacCe::TimingAdvance { tag: 0, ta: 33 });
        let sch = s.schedule(0);
        assert_eq!(sch.dl[0].ces, vec![MacCe::TimingAdvance { tag: 0, ta: 33 }]);
        assert!(s.schedule(1).dl.is_empty());
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
