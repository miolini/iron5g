//! HARQ on the item-level radio (TS 38.321 V19.4.0 5.3.2 / 5.4.2 / 5.12, TS 38.213 V19.5.0 9, TS 38.214 V19.5.0 5.1 / 6.1).
//!
//! The module host (`swm2d`, docs/m2d.md 7.1) exchanges radio *items* (one MAC PDU each) between the gNB MAC and the modem;
//! its data-plane PHY (`FastPhy`) is lossless, so without this wrapper no TB is ever retransmitted and the HARQ entities of
//! TS 38.321 are never exercised on that path. `HarqItemPhy` wraps any [`RadioPhy`] and puts a HARQ entity per direction on
//! the C-RNTI items (`DlDcch` / `UlDcch`).
//!
//! **Slot batches (MODEL).** The item radio carries any number of MAC PDUs in one slot (capacity is shaped elsewhere:
//! `RanCore::dl_tb_budget`, the NTN cell-rate shapers). The items of one direction sent in one slot form one HARQ
//! transmission in one process, each item standing for one code block group of that TB (`codeBlockGroupTransmission`,
//! TS 38.214 5.1.7 / 6.1.5.2): every item of a transmission is decoded or lost by a seeded decode model, the process is
//! ACKed when all its items are decoded, otherwise retransmitted after the HARQ round-trip time with the same NDI and the
//! next RV of 0, 2, 3, 1 carrying only the lost items; items still lost after `max_tx` transmissions are dropped for RLC ARQ
//! to recover (5.3.2.1 / 5.4.2.1 as seen from the transmitter). The stop-and-wait limit of TS 38.321 5.3.1 applies per
//! slot: with fewer processes than the RTT in slots the slots without a free process stall and their items join the next
//! free transmission. `max_tbs_per_slot` (default unbounded) caps the items of one transmission for capacity tests.
//! Without loss and with `processes >= rtt_slots` the wrapper is transparent: every item is delivered in its own slot.
//!
//! **Release order.** Decoded items are released as they decode (default `in_order = false`): MAC delivers out of order
//! across processes and PDCP reorders (TS 38.323 5.2.2.1: `pdcp::PdcpSrb` reception buffer on SRB1, `PdcpRx` /
//! `PdcpEntity` on the DRBs). `in_order = true` releases in transmission order (a lost item releases its successors when it
//! is dropped).
//!
//! **Cell reset.** [`RadioPhy::reset`] (from `RanCore::reset_radio`) flushes every process, the waiting and held items and
//! the inner PHY's queues (TS 38.321 5.12 MAC reset).
//!
//! NTN (TS 38.321 5.3.2.1 `downlinkHARQ-FeedbackDisabled-r17`, TS 38.331 V19.4.0 PDSCH-ServingCellConfig): with feedback
//! disabled the process is free again right after the transmission, a lost item is not retransmitted by HARQ and the RTT
//! does not limit the throughput; `processes` may be 32 (`nrofHARQ-ProcessesForPDSCH-v1700 n32`,
//! `nrofHARQ-ProcessesForPUSCH-r17 n32`).
//!
//! MODEL, not PHY behaviour: the per-transmission failure probabilities, the RTT in slots, `max_tx` and the slot batching
//! are configuration (`HarqItemConfig`), not 3GPP values. Soft combining is represented only by the configured probability
//! per transmission number. Self-tested; no third-party oracle exists for the closed loop.

use alloc::collections::{BTreeMap, VecDeque};

use crate::mac::harq::{FeedbackOutcome, HarqConfig, HarqTxEntity, DEFAULT_RV_SEQUENCE};
use crate::radio_if::{ItemKind, RadioItem};
use crate::radio_phy::{AirEnv, PhyStats, RadioPhy};
use crate::sim_network::SimNetworkError;

type R<T> = Result<T, SimNetworkError>;

/// One direction of the item-level HARQ.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct HarqDirConfig {
    /// HARQ processes (1..=32).
    pub processes: usize,
    /// Maximum transmissions of one TB (first + retransmissions), gNB implementation choice.
    pub max_tx: u8,
    /// Slots from a transmission to the HARQ feedback that releases or retransmits its process (K1 + processing; MODEL).
    pub rtt_slots: u32,
    /// Probability that transmission number n (index n-1) of an item fails to decode after combining; the last entry
    /// repeats. Empty = never fails.
    pub p_fail: Vec<f64>,
    /// HARQ feedback disabled for every process (NTN, TS 38.321 5.3.2.1 / 5.4.2.1 mode B treated as no retransmission).
    pub feedback_disabled: bool,
    /// Per-process HARQ feedback disable bitmask (bit `pid` = 1 disables feedback for HARQ process `pid`, TS 38.331
    /// `downlinkHARQ-FeedbackDisabled-r17` / `uplinkHARQ-Mode-r17`, 32 processes).
    pub feedback_disabled_mask: u32,
    /// Release decoded items in transmission order (a lost item releases its successors when it is dropped). `false`
    /// needs a reordering PDCP receiver (TS 38.323 5.2.2.2) on every bearer.
    pub in_order: bool,
    /// At most this many items in one new transmission (capacity tests); `None` = every waiting item.
    pub max_tbs_per_slot: Option<usize>,
}

impl Default for HarqDirConfig {
    fn default() -> Self {
        // 16 processes and max_tx 4 are the existing gNB defaults of mac::harq::HarqConfig (implementation values); an RTT
        // of 8 slots is below the process count, so the lossless default never stalls (transparent)
        HarqDirConfig { processes: 16, max_tx: 4, rtt_slots: 8, p_fail: vec![], feedback_disabled: false, feedback_disabled_mask: 0, in_order: false, max_tbs_per_slot: None }
    }
}

impl HarqDirConfig {
    /// NTN cell (docs/ntn.md 16.7.1 item 3, `rrc_proc::config::HarqConfig::NTN_GEO`): 32 processes, feedback disabled.
    pub fn ntn_feedback_disabled() -> HarqDirConfig {
        HarqDirConfig { processes: 32, feedback_disabled: true, feedback_disabled_mask: u32::MAX, ..Default::default() }
    }

    /// True if HARQ feedback is disabled for process `pid` (global flag or per-process bitmask).
    pub fn is_feedback_disabled(&self, pid: u8) -> bool {
        self.feedback_disabled || (pid < 32 && ((self.feedback_disabled_mask >> pid) & 1) != 0)
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct HarqItemConfig {
    pub dl: HarqDirConfig,
    pub ul: HarqDirConfig,
    /// Seed of the decode model (xorshift64*).
    pub seed: u64,
}

impl HarqItemConfig {
    /// Parse the topology form `"on"` (lossless default), `"off"` (None) or space-separated `key=value` items:
    /// `p_fail=0.1,0.01` (both directions), `dl_p_fail=`, `ul_p_fail=`, `rtt=8`, `processes=16`, `max_tx=4`, `seed=N`,
    /// `in_order=true|false`, `feedback=off` (NTN: no HARQ feedback).
    pub fn parse(s: &str) -> Result<Option<HarqItemConfig>, String> {
        let s = s.trim();
        if s == "off" {
            return Ok(None);
        }
        let mut c = HarqItemConfig { seed: 0x5eed_4a51, ..Default::default() };
        if s == "on" || s.is_empty() {
            return Ok(Some(c));
        }
        let probs = |v: &str| -> Result<Vec<f64>, String> {
            v.split(',').map(|x| x.parse::<f64>().ok().filter(|p| (0.0..=1.0).contains(p)).ok_or(format!("harq: bad probability {x:?}"))).collect()
        };
        for kv in s.split_whitespace() {
            let (k, v) = kv.split_once('=').ok_or(format!("harq: expected key=value, got {kv:?}"))?;
            let num = |v: &str| v.parse::<u64>().map_err(|_| format!("harq: bad number {v:?} for {k}"));
            match k {
                "p_fail" => {
                    c.dl.p_fail = probs(v)?;
                    c.ul.p_fail = c.dl.p_fail.clone();
                }
                "dl_p_fail" => c.dl.p_fail = probs(v)?,
                "ul_p_fail" => c.ul.p_fail = probs(v)?,
                "rtt" => {
                    c.dl.rtt_slots = num(v)? as u32;
                    c.ul.rtt_slots = c.dl.rtt_slots;
                }
                "processes" => {
                    let n = num(v)? as usize;
                    if !(1..=crate::mac::harq::MAX_HARQ_PROCESSES).contains(&n) {
                        return Err(format!("harq: processes {n} outside 1..=32"));
                    }
                    c.dl.processes = n;
                    c.ul.processes = n;
                }
                "max_tx" => {
                    let n = num(v)?.clamp(1, 16) as u8;
                    c.dl.max_tx = n;
                    c.ul.max_tx = n;
                }
                "seed" => c.seed = num(v)?,
                "in_order" => {
                    let b = v.parse::<bool>().map_err(|_| format!("harq: in_order {v:?}"))?;
                    c.dl.in_order = b;
                    c.ul.in_order = b;
                }
                "feedback" => {
                    let off = match v {
                        "off" => true,
                        "on" => false,
                        _ => return Err(format!("harq: feedback {v:?}: expected on or off")),
                    };
                    c.dl.feedback_disabled = off;
                    c.ul.feedback_disabled = off;
                }
                _ => return Err(format!("harq: unknown key {k:?}")),
            }
        }
        Ok(Some(c))
    }
}

/// Counters per direction (items, except `stalled` = slots and `max_in_flight` = processes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct HarqDirStats {
    pub new_tx: u64,
    pub retx: u64,
    pub decoded: u64,
    /// Decoded only after at least one retransmission.
    pub recovered: u64,
    /// Lost after max_tx transmissions (or after one transmission with feedback disabled).
    pub dropped: u64,
    /// Slots in which items waited because every process was in flight.
    pub stalled: u64,
    pub max_in_flight: usize,
    /// Items discarded by a cell reset (`RadioPhy::reset`).
    pub flushed: u64,
    /// Items released before an item transmitted earlier (out-of-order release, `in_order = false`).
    pub overtaken: u64,
}

#[derive(Debug)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Dir {
    cfg: HarqDirConfig,
    /// Payload = the slot of the first transmission (the process' items are in `undecoded`).
    ent: HarqTxEntity<u32>,
    /// Per process: (transmission sequence number, item) not decoded yet.
    undecoded: BTreeMap<u8, Vec<(u64, RadioItem)>>,
    /// The process opened by a new transmission in this slot and its item count (later items of the same slot join it).
    open: Option<(u32, u8, usize)>,
    seq_next: u64,
    release_next: u64,
    /// in_order: decoded (Some) or dropped (None) items waiting for their predecessors.
    held: BTreeMap<u64, Option<RadioItem>>,
    /// Items waiting for a free process.
    waiting: VecDeque<RadioItem>,
    /// (feedback slot, pid)
    feedback: Vec<(u32, u8)>,
    /// Delivered to the receiver.
    out: VecDeque<RadioItem>,
    stats: HarqDirStats,
    stalled_at: Option<u32>,
}

impl Dir {
    fn new(cfg: HarqDirConfig) -> Dir {
        assert!(cfg.max_tx >= 1, "max_tx >= 1");
        let ent = HarqTxEntity::new(HarqConfig { processes: cfg.processes, max_tx: cfg.max_tx, rv_sequence: DEFAULT_RV_SEQUENCE });
        Dir {
            cfg,
            ent,
            undecoded: BTreeMap::new(),
            open: None,
            seq_next: 0,
            release_next: 0,
            held: BTreeMap::new(),
            waiting: VecDeque::new(),
            feedback: vec![],
            out: VecDeque::new(),
            stats: HarqDirStats::default(),
            stalled_at: None,
        }
    }

    /// MAC reset (TS 38.321 5.12): flush every process and queue; counters and the release order continue.
    fn reset(&mut self) {
        let n = self.waiting.len() + self.undecoded.values().map(Vec::len).sum::<usize>() + self.held.values().filter(|h| h.is_some()).count();
        self.stats.flushed += n as u64;
        self.ent.flush_all();
        self.undecoded.clear();
        self.open = None;
        self.held.clear();
        self.waiting.clear();
        self.feedback.clear();
        self.out.clear();
        self.release_next = self.seq_next;
    }

    fn p_fail(&self, tx_number: u8) -> f64 {
        let p = &self.cfg.p_fail;
        if p.is_empty() {
            return 0.0;
        }
        p[(usize::from(tx_number) - 1).min(p.len() - 1)]
    }

    /// Transmit what the processes allow in `slot`: due feedback first (ACK frees, NACK retransmits the lost items), then
    /// the waiting items as one new transmission (or joining the transmission opened in this slot).
    fn run(&mut self, slot: u32, rng: &mut Rng) {
        let mut due = vec![];
        self.feedback.retain(|&(s, pid)| {
            if slot.wrapping_sub(s) as i32 >= 0 {
                due.push(pid);
                false
            } else {
                true
            }
        });
        for pid in due {
            let ok = self.undecoded.get(&pid).map_or(true, Vec::is_empty);
            match self.ent.on_feedback(pid, ok) {
                Some(FeedbackOutcome::Retransmit) => {
                    let tx = self.ent.retransmission(pid).expect("process pending retransmission");
                    let n = self.undecoded.get(&pid).map_or(0, Vec::len);
                    self.stats.retx += n as u64;
                    self.transmit(slot, pid, tx.tx_number, rng);
                }
                Some(FeedbackOutcome::Dropped(_)) => {
                    for (seq, _) in self.undecoded.remove(&pid).unwrap_or_default() {
                        self.stats.dropped += 1;
                        self.resolve(seq, None);
                    }
                }
                _ => {
                    self.undecoded.remove(&pid);
                }
            }
        }
        if self.waiting.is_empty() {
            return;
        }
        let cap = self.cfg.max_tbs_per_slot.unwrap_or(usize::MAX);
        // later items of this slot join the transmission opened in it (one TB per process per slot)
        let joined = match self.open {
            Some((s, pid, n)) if s == slot && !self.cfg.is_feedback_disabled(pid) && self.ent.peek_payload(pid) == Some(&slot) => Some((pid, n)),
            _ => None,
        };
        let (pid, room) = match joined {
            Some((pid, n)) => (pid, cap.saturating_sub(n)),
            None => match self.ent.new_transmission(slot) {
                Some(tx) => {
                    self.open = Some((slot, tx.pid, 0));
                    (tx.pid, cap)
                }
                None => {
                    // every process is in flight: the items wait for feedback
                    if self.stalled_at != Some(slot) {
                        self.stalled_at = Some(slot);
                        self.stats.stalled += 1;
                    }
                    return;
                }
            },
        };
        let take = room.min(self.waiting.len());
        if take == 0 {
            return;
        }
        let items: Vec<(u64, RadioItem)> = self
            .waiting
            .drain(..take)
            .map(|it| {
                let seq = self.seq_next;
                self.seq_next += 1;
                (seq, it)
            })
            .collect();
        self.stats.new_tx += items.len() as u64;
        if let Some((_, _, n)) = self.open.as_mut() {
            *n += items.len();
        }
        let first_of_process = !self.undecoded.contains_key(&pid);
        let start = self.undecoded.entry(pid).or_default().len();
        self.undecoded.get_mut(&pid).unwrap().extend(items);
        self.decode(pid, start, 1, rng);
        if self.cfg.is_feedback_disabled(pid) {
            self.feedback_disabled_done(pid);
        } else if first_of_process {
            self.feedback.push((slot.wrapping_add(self.cfg.rtt_slots), pid));
        }
        if !self.waiting.is_empty() && self.stalled_at != Some(slot) && self.cfg.max_tbs_per_slot.is_some() {
            self.stalled_at = Some(slot);
            self.stats.stalled += 1;
        }
        self.stats.max_in_flight = self.stats.max_in_flight.max(self.ent.in_flight());
    }

    /// Retransmission number `tx_number` of the lost items of `pid`.
    fn transmit(&mut self, slot: u32, pid: u8, tx_number: u8, rng: &mut Rng) {
        self.decode(pid, 0, tx_number, rng);
        if self.cfg.is_feedback_disabled(pid) {
            self.feedback_disabled_done(pid);
        } else {
            self.feedback.push((slot.wrapping_add(self.cfg.rtt_slots), pid));
        }
    }

    /// Decode the items of `pid` from index `start` at transmission `tx_number`; decoded ones leave the process.
    fn decode(&mut self, pid: u8, start: usize, tx_number: u8, rng: &mut Rng) {
        let items = self.undecoded.remove(&pid).unwrap_or_default();
        let mut keep = Vec::with_capacity(items.len());
        for (i, (seq, it)) in items.into_iter().enumerate() {
            if i < start {
                keep.push((seq, it));
                continue;
            }
            if rng.unit() >= self.p_fail(tx_number) {
                self.stats.decoded += 1;
                if tx_number > 1 {
                    self.stats.recovered += 1;
                }
                self.resolve(seq, Some(it));
            } else {
                keep.push((seq, it));
            }
        }
        self.undecoded.insert(pid, keep);
    }

    /// No HARQ feedback: the process is free at once, a lost item is left to RLC.
    fn feedback_disabled_done(&mut self, pid: u8) {
        for (seq, _) in self.undecoded.remove(&pid).unwrap_or_default() {
            self.stats.dropped += 1;
            self.resolve(seq, None);
        }
        let _ = self.ent.on_feedback(pid, true);
        self.open = None;
    }

    fn resolve(&mut self, seq: u64, it: Option<RadioItem>) {
        if !self.cfg.in_order {
            // `held` keeps the sequence numbers still outstanding below the newest release (for the overtaken counter)
            if seq > self.release_next {
                self.stats.overtaken += u64::from(it.is_some());
                for s in self.release_next..seq {
                    self.held.insert(s, None);
                }
                self.release_next = seq + 1;
            } else if seq == self.release_next {
                self.release_next += 1;
            } else {
                self.held.remove(&seq);
            }
            self.out.extend(it);
            return;
        }
        self.held.insert(seq, it);
        while let Some(it) = self.held.remove(&self.release_next) {
            self.release_next += 1;
            self.out.extend(it);
        }
    }
}

/// xorshift64* (deterministic decode model).
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Rng(u64);

impl Rng {
    fn unit(&mut self) -> f64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// [`RadioPhy`] wrapper with item-level HARQ on the C-RNTI transport blocks.
pub struct HarqItemPhy {
    pub inner: Box<dyn RadioPhy>,
    cfg: HarqItemConfig,
    dl: Dir,
    ul: Dir,
    rng: Rng,
    slot: u32,
    /// Items that bypass HARQ (broadcast, RAR, CCCH, L1 events), in arrival order per direction.
    dl_pass: VecDeque<RadioItem>,
    ul_pass: VecDeque<RadioItem>,
}

fn harq_item(it: &RadioItem) -> bool {
    matches!(it.kind, ItemKind::DlDcch | ItemKind::UlDcch)
}

impl HarqItemPhy {
    pub fn new(inner: Box<dyn RadioPhy>, cfg: HarqItemConfig) -> HarqItemPhy {
        let rng = Rng(cfg.seed | 1);
        HarqItemPhy { inner, dl: Dir::new(cfg.dl.clone()), ul: Dir::new(cfg.ul.clone()), cfg, rng, slot: 0, dl_pass: VecDeque::new(), ul_pass: VecDeque::new() }
    }

    /// The PHY below the HARQ wrapper, if `phy` is one (snapshot and telemetry downcasts look through it).
    pub fn inner_of(phy: &dyn RadioPhy) -> &dyn RadioPhy {
        match phy.as_any().downcast_ref::<HarqItemPhy>() {
            Some(h) => h.inner.as_ref(),
            None => phy,
        }
    }

    pub fn config(&self) -> &HarqItemConfig {
        &self.cfg
    }
    pub fn dl_stats(&self) -> &HarqDirStats {
        &self.dl.stats
    }
    pub fn ul_stats(&self) -> &HarqDirStats {
        &self.ul.stats
    }
    /// Processes in flight per direction (DL, UL).
    pub fn in_flight(&self) -> (usize, usize) {
        (self.dl.ent.in_flight(), self.ul.ent.in_flight())
    }
    /// Items waiting, in flight or held per direction (DL, UL); 0 after a reset.
    pub fn queued(&self) -> (usize, usize) {
        let q = |d: &Dir| d.waiting.len() + d.undecoded.values().map(Vec::len).sum::<usize>() + d.held.values().filter(|h| h.is_some()).count() + d.out.len();
        (q(&self.dl), q(&self.ul))
    }

    fn pull_dl(&mut self) {
        while let Some(it) = self.inner.dl_recv() {
            if harq_item(&it) {
                self.dl.waiting.push_back(it);
            } else {
                self.dl_pass.push_back(it);
            }
        }
        let slot = self.slot;
        self.dl.run(slot, &mut self.rng);
    }

    fn pull_ul(&mut self) {
        while let Some(it) = self.inner.ul_recv() {
            if harq_item(&it) {
                self.ul.waiting.push_back(it);
            } else {
                self.ul_pass.push_back(it);
            }
        }
        let slot = self.slot;
        self.ul.run(slot, &mut self.rng);
    }
}

/// Snapshot of the wrapper's own state (docs/snapshots.md): the HARQ entities, queues and decode model, without the inner PHY
/// (its owner saves it in the `RanCore`'s PHY slot). The configuration is saved too and must match on restore.
#[cfg(feature = "snap")]
pub mod snap {
    use super::*;
    use sw_core::snap::{Reader, Snap, SnapError, SnapResult, Writer};

    impl HarqItemPhy {
        pub fn save_state(&self, w: &mut Writer) {
            self.cfg.save(w);
            self.dl.save(w);
            self.ul.save(w);
            self.rng.save(w);
            w.u32(self.slot);
            self.dl_pass.save(w);
            self.ul_pass.save(w);
        }

        /// Wrap `inner` with the state read from `r`; the configuration must equal `cfg` (the topology of this run).
        pub fn load_state(inner: Box<dyn RadioPhy>, cfg: &HarqItemConfig, r: &mut Reader) -> SnapResult<HarqItemPhy> {
            let saved = HarqItemConfig::load(r)?;
            if &saved != cfg {
                return Err(SnapError::Mismatch(format!("harq config: snapshot {saved:?}, topology {cfg:?}")));
            }
            let (dl, ul, rng) = (Dir::load(r)?, Dir::load(r)?, Rng::load(r)?);
            let slot = r.u32()?;
            let (dl_pass, ul_pass) = (VecDeque::<RadioItem>::load(r)?, VecDeque::<RadioItem>::load(r)?);
            Ok(HarqItemPhy { inner, cfg: saved, dl, ul, rng, slot, dl_pass, ul_pass })
        }
    }
}

impl RadioPhy for HarqItemPhy {
    fn name(&self) -> &'static str {
        "harq-item"
    }
    fn mib(&self) -> crate::phy::MasterInformationBlock {
        self.inner.mib()
    }
    fn dl_tb_bytes(&self) -> usize {
        self.inner.dl_tb_bytes()
    }
    fn ul_tb_bytes(&self) -> usize {
        self.inner.ul_tb_bytes()
    }
    fn msg3_rar_grant(&self, rar_sfn: u16, rar_slot: u8) -> R<u32> {
        self.inner.msg3_rar_grant(rar_sfn, rar_slot)
    }
    fn is_air_interface(&self) -> bool {
        self.inner.is_air_interface()
    }
    fn dl_send(&mut self, it: RadioItem) -> R<()> {
        if it.slot.wrapping_sub(self.slot) as i32 > 0 {
            self.slot = it.slot;
        }
        self.inner.dl_send(it)
    }
    fn ue_ul_send(&mut self, it: RadioItem) -> R<()> {
        self.inner.ue_ul_send(it)
    }
    fn advance(&mut self, slot: u32, env: &mut dyn AirEnv) -> R<()> {
        self.slot = slot;
        self.inner.advance(slot, env)?;
        self.pull_dl();
        self.pull_ul();
        Ok(())
    }
    fn dl_recv(&mut self) -> Option<RadioItem> {
        self.pull_dl();
        self.dl_pass.pop_front().or_else(|| self.dl.out.pop_front())
    }
    fn ul_recv(&mut self) -> Option<RadioItem> {
        self.pull_ul();
        self.ul_pass.pop_front().or_else(|| self.ul.out.pop_front())
    }
    fn stats(&self) -> PhyStats {
        let mut s = self.inner.stats();
        s.name = "harq-item";
        s
    }
    fn reset(&mut self) {
        // TS 38.321 5.12: the inner PHY's queued blocks belong to the lost contexts too
        self.inner.reset();
        while self.inner.dl_recv().is_some() || self.inner.ul_recv().is_some() {}
        self.dl.reset();
        self.ul.reset();
        self.dl_pass.clear();
        self.ul_pass.clear();
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn core::any::Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::MasterInformationBlock;
    use crate::radio_phy::NoAir;
    use crate::sim_network::SimPhy;

    /// Lossless item loopback (what FastPhy's bypass is for DRB blocks).
    struct Loop {
        mib: MasterInformationBlock,
        dl: VecDeque<RadioItem>,
        ul: VecDeque<RadioItem>,
    }

    impl RadioPhy for Loop {
        fn name(&self) -> &'static str {
            "loop"
        }
        fn mib(&self) -> MasterInformationBlock {
            self.mib
        }
        fn dl_tb_bytes(&self) -> usize {
            64
        }
        fn ul_tb_bytes(&self) -> usize {
            64
        }
        fn msg3_rar_grant(&self, _: u16, _: u8) -> R<u32> {
            Ok(0)
        }
        fn is_air_interface(&self) -> bool {
            false
        }
        fn dl_send(&mut self, it: RadioItem) -> R<()> {
            self.dl.push_back(it);
            Ok(())
        }
        fn ue_ul_send(&mut self, it: RadioItem) -> R<()> {
            self.ul.push_back(it);
            Ok(())
        }
        fn advance(&mut self, _: u32, _: &mut dyn AirEnv) -> R<()> {
            Ok(())
        }
        fn dl_recv(&mut self) -> Option<RadioItem> {
            self.dl.pop_front()
        }
        fn ul_recv(&mut self) -> Option<RadioItem> {
            self.ul.pop_front()
        }
        fn stats(&self) -> PhyStats {
            PhyStats::default()
        }
        fn as_any(&self) -> &dyn core::any::Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn core::any::Any {
            self
        }
    }

    fn phy(dl: HarqDirConfig) -> HarqItemPhy {
        let inner = Loop { mib: SimPhy::new().unwrap().mib(), dl: VecDeque::new(), ul: VecDeque::new() };
        HarqItemPhy::new(Box::new(inner), HarqItemConfig { dl, ul: HarqDirConfig::default(), seed: 0x5eed })
    }

    fn tb(n: u32) -> RadioItem {
        RadioItem::new(ItemKind::DlDcch, n.to_be_bytes().to_vec()).with_rnti(0x4601)
    }

    /// Run `slots` slots from `start`, sending `send(slot)` TBs each slot; returns (slot, tb number) of every delivery.
    fn run(p: &mut HarqItemPhy, start: u32, slots: u32, mut send: impl FnMut(u32) -> Vec<u32>) -> Vec<(u32, u32)> {
        let mut got = vec![];
        for s in start..start + slots {
            for n in send(s) {
                p.dl_send(tb(n).with_slot(s)).unwrap();
            }
            p.advance(s, &mut NoAir).unwrap();
            while let Some(it) = p.dl_recv() {
                got.push((s, u32::from_be_bytes(it.payload[..4].try_into().unwrap())));
            }
        }
        got
    }

    #[test]
    fn lossless_config_passes_every_tb_in_its_slot() {
        let mut p = phy(HarqDirConfig::default());
        let got = run(&mut p, 1, 40, |s| if s <= 10 { vec![s] } else { vec![] });
        assert_eq!(got, (1..=10).map(|s| (s, s)).collect::<Vec<_>>());
        let st = p.dl_stats();
        assert_eq!((st.new_tx, st.retx, st.decoded, st.dropped), (10, 0, 10, 0));
        // broadcast and RAR items bypass HARQ
        p.dl_send(RadioItem::new(ItemKind::DlBcchBch, vec![1, 2, 3])).unwrap();
        assert_eq!(p.dl_recv().map(|i| i.kind), Some(ItemKind::DlBcchBch));
        assert_eq!(p.dl_stats().new_tx, 10);
    }

    /// TS 38.321 5.3.2: a TB that fails is retransmitted in the same process after the feedback (RTT 8 slots), with the
    /// same NDI and the next RV, and the receiver gets it once.
    #[test]
    fn lost_first_transmission_is_recovered_by_one_retransmission_after_the_rtt() {
        let mut p = phy(HarqDirConfig { p_fail: vec![1.0, 0.0], ..Default::default() });
        let got = run(&mut p, 1, 40, |s| if s == 1 { vec![7] } else { vec![] });
        assert_eq!(got, vec![(9, 7)], "delivered once, one RTT after the first transmission");
        let st = p.dl_stats();
        assert_eq!((st.new_tx, st.retx, st.recovered, st.dropped), (1, 1, 1, 0));
        assert_eq!(p.in_flight().0, 0, "the ACK of the retransmission frees the process");
    }

    /// max_tx = 4: after the 4th failed transmission the process is freed and the TB is left to RLC ARQ (5.3.2.1 seen from the
    /// transmitter); nothing is delivered.
    #[test]
    fn tb_lost_on_every_transmission_is_dropped_after_max_tx() {
        let mut p = phy(HarqDirConfig { p_fail: vec![1.0], ..Default::default() });
        let got = run(&mut p, 1, 60, |s| if s == 1 { vec![1] } else { vec![] });
        assert!(got.is_empty());
        let st = p.dl_stats();
        assert_eq!((st.new_tx, st.retx, st.decoded, st.dropped), (1, 3, 0, 1));
        assert_eq!(p.in_flight().0, 0);
    }

    /// Stop-and-wait limit (TS 38.321 5.3.1): with N processes and an RTT of R slots at most N TBs are delivered per R slots.
    #[test]
    fn process_count_over_rtt_bounds_the_delivery_rate() {
        let mut p = phy(HarqDirConfig { processes: 2, rtt_slots: 8, max_tbs_per_slot: Some(1), ..Default::default() });
        let got = run(&mut p, 1, 32, |s| if s == 1 { (0..10).collect() } else { vec![] });
        // one TB per transmission: slots 1, 2 open both processes; feedback at 9 and 10 frees them -> 17, 18 -> 25, 26
        let slots: Vec<u32> = got.iter().map(|g| g.0).collect();
        assert_eq!(slots, vec![1, 2, 9, 10, 17, 18, 25, 26]);
        assert_eq!(got.iter().map(|g| g.1).collect::<Vec<_>>(), (0..8).collect::<Vec<_>>(), "in order without loss");
        assert!(p.dl_stats().stalled > 0);
        assert_eq!(p.dl_stats().max_in_flight, 2);
    }

    /// NTN GEO (docs/ntn.md 16.4: UE-gNB RTT 493 slots): 32 processes with feedback (HARQ RTT >= the propagation RTT) deliver
    /// 32 transmissions per RTT (one TB each here); with downlinkHARQ-FeedbackDisabled-r17 on all 32 processes every TB goes out at once and a lost TB is
    /// left to RLC (no HARQ retransmission).
    #[test]
    fn ntn_feedback_disabled_removes_the_rtt_stall_and_the_retransmissions() {
        let geo = HarqDirConfig { processes: 32, rtt_slots: 493, ..Default::default() };
        let mut with_fb = phy(HarqDirConfig { max_tbs_per_slot: Some(1), ..geo.clone() });
        let got = run(&mut with_fb, 1, 400, |s| if s == 1 { (0..64).collect() } else { vec![] });
        assert_eq!(got.len(), 32, "only the 32 processes' TBs within one RTT");
        let mut no_fb = phy(HarqDirConfig { feedback_disabled: true, ..geo.clone() });
        let got = run(&mut no_fb, 1, 400, |s| if s == 1 { (0..64).collect() } else { vec![] });
        assert_eq!(got.len(), 64);
        assert!(got.iter().all(|g| g.0 == 1));
        let mut lossy = phy(HarqDirConfig { feedback_disabled: true, p_fail: vec![1.0], ..geo });
        let got = run(&mut lossy, 1, 1200, |s| if s == 1 { vec![1, 2] } else { vec![] });
        assert!(got.is_empty());
        let st = lossy.dl_stats();
        assert_eq!((st.retx, st.dropped), (0, 2));
    }

    #[test]
    fn decode_model_is_deterministic_for_a_seed() {
        let cfg = HarqDirConfig { p_fail: vec![0.3, 0.1, 0.0], in_order: true, ..Default::default() };
        let mut a = phy(cfg.clone());
        let mut b = phy(cfg);
        let ga = run(&mut a, 1, 300, |s| if s % 3 == 0 && s < 200 { vec![s] } else { vec![] });
        let gb = run(&mut b, 1, 300, |s| if s % 3 == 0 && s < 200 { vec![s] } else { vec![] });
        assert_eq!(ga, gb);
        let st = a.dl_stats();
        assert!(st.retx > 0 && st.recovered > 0 && st.dropped == 0, "{st:?}");
        assert_eq!(st.decoded, 66, "every TB decoded within 3 transmissions");
        let order: Vec<u32> = ga.iter().map(|g| g.1).collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "in_order releases in transmission order: {order:?}");
        // without the release order the parallel processes deliver out of order (what PDCP reordering must absorb)
        let mut c = phy(HarqDirConfig { p_fail: vec![0.3, 0.1, 0.0], in_order: false, ..Default::default() });
        let gc = run(&mut c, 1, 300, |s| if s % 3 == 0 && s < 200 { vec![s] } else { vec![] });
        assert_eq!(gc.len(), 66);
        assert!(gc.windows(2).any(|w| w[0].1 > w[1].1), "some TB overtaken by a later process");
    }

    /// The lossless default is transparent: any number of items per slot are delivered in their slot (one process per
    /// slot, 16 processes over an 8-slot RTT never stall), in order.
    #[test]
    fn lossless_default_is_transparent_for_many_tbs_per_slot() {
        let mut p = phy(HarqDirConfig::default());
        let got = run(&mut p, 1, 200, |s| if s <= 150 { (s * 10..s * 10 + 7).collect() } else { vec![] });
        let want: Vec<(u32, u32)> = (1..=150).flat_map(|s| (s * 10..s * 10 + 7).map(move |n| (s, n))).collect();
        assert_eq!(got, want);
        let st = p.dl_stats();
        assert_eq!((st.new_tx, st.retx, st.dropped, st.stalled), (1050, 0, 0, 0));
        assert!(st.max_in_flight <= 9, "{st:?}");
    }

    /// Items of one slot share one process; only the lost ones are retransmitted (code block groups, TS 38.214 5.1.7)
    /// and the in-order release holds their successors.
    #[test]
    fn slot_batch_retransmits_only_the_lost_items() {
        let mut p = phy(HarqDirConfig { p_fail: vec![0.5, 0.0], in_order: true, ..Default::default() });
        let got = run(&mut p, 1, 40, |s| if s == 1 { (0..20).collect() } else { vec![] });
        assert_eq!(got.iter().map(|g| g.1).collect::<Vec<_>>(), (0..20).collect::<Vec<_>>());
        let st = p.dl_stats().clone();
        assert!(st.retx > 0 && st.retx < 20, "{st:?}");
        assert_eq!((st.new_tx, st.recovered, st.dropped), (20, st.retx, 0));
        assert!(got.iter().all(|g| g.0 == 1 || g.0 == 9), "first transmission or one RTT later: {got:?}");
        assert_eq!(st.max_in_flight, 1);
    }

    /// TS 38.321 5.12 MAC reset (cell off / UE re-access, `RanCore::reset_radio`): waiting, in-flight and held items and
    /// the inner PHY's queue are gone; nothing of the old context is delivered afterwards.
    #[test]
    fn reset_flushes_waiting_in_flight_and_held_items() {
        let mut p = phy(HarqDirConfig { processes: 1, rtt_slots: 8, p_fail: vec![1.0, 0.0], ..Default::default() });
        for n in 0..5 {
            p.dl_send(tb(n).with_slot(1)).unwrap();
        }
        p.advance(1, &mut NoAir).unwrap();
        assert!(p.dl_recv().is_none(), "all lost on the first transmission");
        p.dl_send(tb(99).with_slot(2)).unwrap();
        p.advance(2, &mut NoAir).unwrap();
        assert!(p.queued().0 >= 5);
        p.inner.dl_send(tb(100)).unwrap();
        p.reset();
        assert_eq!(p.queued(), (0, 0));
        assert_eq!(p.in_flight(), (0, 0));
        let got = run(&mut p, 3, 30, |s| if s == 3 { vec![7] } else { vec![] });
        assert_eq!(got, vec![(11, 7)], "only the new context's TB (its first transmission is lost too)");
        assert!(p.dl_stats().flushed >= 6);
    }

    #[test]
    fn topology_form_parses() {
        assert_eq!(HarqItemConfig::parse("off").unwrap(), None);
        let on = HarqItemConfig::parse("on").unwrap().unwrap();
        assert_eq!((on.dl.clone(), on.ul.clone()), (HarqDirConfig::default(), HarqDirConfig::default()));
        let c = HarqItemConfig::parse("p_fail=0.1,0.01 rtt=4 processes=32 seed=7 ul_p_fail=0.2").unwrap().unwrap();
        assert_eq!((c.dl.p_fail.clone(), c.ul.p_fail.clone(), c.dl.rtt_slots, c.ul.processes, c.seed), (vec![0.1, 0.01], vec![0.2], 4, 32, 7));
        assert!(HarqItemConfig::parse("processes=33").is_err());
        assert!(HarqItemConfig::parse("p_fail=1.5").is_err());
        assert!(HarqItemConfig::parse("bogus=1").is_err());
        assert!(HarqItemConfig::parse("feedback=off").unwrap().unwrap().dl.feedback_disabled);
    }

    /// Snapshot of the wrapper mid-flight: a restored copy continues exactly like the original.
    #[cfg(feature = "snap")]
    #[test]
    fn snapshot_mid_flight_continues_identically() {
        use sw_core::snap::{Reader, Writer};
        let cfg = HarqDirConfig { p_fail: vec![0.4, 0.2, 0.0], ..Default::default() };
        let mut a = phy(cfg.clone());
        let send = |s: u32| if s < 60 { vec![s, s + 1000] } else { vec![] };
        let _ = run(&mut a, 1, 30, send);
        let mut w = Writer::new();
        a.save_state(&mut w);
        let inner = Loop { mib: SimPhy::new().unwrap().mib(), dl: VecDeque::new(), ul: VecDeque::new() };
        let full = HarqItemConfig { dl: cfg, ul: HarqDirConfig::default(), seed: 0x5eed };
        let mut b = HarqItemPhy::load_state(Box::new(inner), &full, &mut Reader::new(w.as_slice(), 1)).unwrap();
        assert_eq!(run(&mut a, 31, 60, send), run(&mut b, 31, 60, send));
        assert_eq!(a.dl_stats(), b.dl_stats());
    }

    /// The firmware's UE stack (UeModem) attaches through RanCore over a lossy item radio: 30 % of first transmissions
    /// and 10 % of second transmissions fail in both directions (MODEL values); HARQ recovers every TB, the attach reaches
    /// SessionActive and an IPv6 echo crosses both ways (TBs released in transmission order, see `in_order`).
    #[test]
    fn ue_modem_attaches_and_carries_ip_over_a_lossy_item_radio_with_harq() {
        attach_and_echo(true);
    }

    /// The same with out-of-order release (MAC delivers across HARQ processes as they decode): the SRB1 PDCP reception
    /// buffer (TS 38.323 5.2.2.1) and the DRB PDCP reordering absorb it (before the SRB buffer: `Pdcp(Duplicate)`).
    #[test]
    fn ue_modem_attaches_with_out_of_order_harq_release() {
        let order = attach_and_echo(false);
        assert!(order > 0, "some TB overtook an earlier one");
    }

    /// Returns how many DL/UL items were released before an earlier one (0 with `in_order`).
    fn attach_and_echo(in_order: bool) -> u64 {
        use crate::aka::{Subscriber, Usim};
        use crate::kdf5g::serving_network_name;
        use crate::milenage::derive_opc;
        use crate::nas::InitialRegistrationIdentity;
        use crate::ran_core::RanCore;
        use crate::ue_modem::{ModemPhase, UeModem};
        let k = [0x46; 16];
        let sub = Subscriber { supi: "001010000000001".into(), k, opc: derive_opc(&k, &[0xcd; 16]) };
        let id = InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0; 4], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
        let lossy = HarqDirConfig { p_fail: vec![0.3, 0.1, 0.0], rtt_slots: 4, in_order, ..Default::default() };
        let cfg = HarqItemConfig { dl: lossy.clone(), ul: lossy, seed: 0x1234_5678 };
        let phy = HarqItemPhy::new(Box::new(SimPhy::new().unwrap()), cfg);
        let mut net = RanCore::with_phy(sub.clone(), &id, 0, Box::new(phy)).unwrap();
        let usim = Usim::new(sub, 0, &serving_network_name("001", "01"));
        let mut ue = UeModem::new(id, usim, net.ul_tb_bytes(), crate::nas_session::PduSessionType::Ipv6);
        let mut x = 0x9e37_79b9u32;
        ue.set_entropy(move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        });
        ue.start().unwrap();
        let mut slot = 0u32;
        let mut step = |ue: &mut UeModem, net: &mut RanCore| {
            slot += 1;
            net.tick_air(slot, &mut NoAir).unwrap();
            ue.tick(slot).unwrap();
            while let Some(it) = ue.poll_ul_item() {
                net.on_ul_item(&it).unwrap();
            }
            while let Some(it) = net.poll_dl_item().unwrap() {
                ue.on_dl_item(&it).unwrap();
            }
        };
        for _ in 0..6000 {
            step(&mut ue, &mut net);
            if ue.phase == ModemPhase::SessionActive {
                break;
            }
        }
        assert_eq!(ue.phase, ModemPhase::SessionActive, "ue log {:#?}", ue.log);
        for _ in 0..50 {
            step(&mut ue, &mut net);
        }
        let guest: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        assert_eq!(net.ue_address(), Some(guest.into()));
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let echo = |src: core::net::Ipv6Addr, dst: core::net::Ipv6Addr, ty: u8| {
            let mut p = vec![0x60, 0, 0, 0, 0, 8, 58, 64];
            p.extend_from_slice(&src.octets());
            p.extend_from_slice(&dst.octets());
            p.extend_from_slice(&[ty, 0, 0, 0, 0, 1, 0, 1]);
            p
        };
        assert!(ue.send_ip(&echo(guest, dst, 128)).unwrap());
        let mut up = None;
        for _ in 0..200 {
            step(&mut ue, &mut net);
            if let Some(p) = net.poll_n6() {
                up = Some(p);
                break;
            }
        }
        assert_eq!(up, Some(echo(guest, dst, 128)));
        net.deliver_downlink(&echo(dst, guest, 129)).unwrap();
        let mut down = None;
        for _ in 0..200 {
            step(&mut ue, &mut net);
            if let Some(p) = ue.recv_ip() {
                down = Some(p);
                break;
            }
        }
        assert_eq!(down, Some(echo(dst, guest, 129)));
        let h = net.phy.as_any().downcast_ref::<HarqItemPhy>().unwrap();
        let (dl, ul) = (h.dl_stats().clone(), h.ul_stats().clone());
        assert!(dl.retx > 0 && ul.retx > 0, "losses were injected: dl {dl:?} ul {ul:?}");
        assert_eq!((dl.dropped, ul.dropped), (0, 0));
        assert!(dl.recovered > 0 && ul.recovered > 0);
        dl.overtaken + ul.overtaken
    }

    #[test]
    fn ntn_per_process_harq_feedback_disabled_bitmask() {
        let dl = HarqDirConfig {
            processes: 32,
            feedback_disabled: false,
            // Keep even HARQ processes enabled (pid 0 stays in-flight for RTT), disable odd processes (pid 1 drops on fail)
            feedback_disabled_mask: 0xaaaa_aaaa,
            p_fail: vec![1.0, 0.0], // first tx always fails, second tx succeeds
            rtt_slots: 4,
            ..Default::default()
        };
        assert!(!dl.is_feedback_disabled(0));
        assert!(dl.is_feedback_disabled(1));
        assert!(!dl.is_feedback_disabled(30));
        assert!(dl.is_feedback_disabled(31));
        let mut p = phy(dl);
        // Slot 1 -> pid 0 (enabled: retx & recovered); Slot 2 -> pid 1 (disabled: dropped immediately)
        let got = run(&mut p, 1, 10, |s| if s <= 2 { vec![s] } else { vec![] });
        assert_eq!(got.len(), 1);
        assert_eq!(p.dl_stats().dropped, 1, "pid 1 had feedback disabled -> dropped on first failure");
        assert_eq!(p.dl_stats().recovered, 1, "pid 0 had feedback enabled -> retransmitted and recovered");
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
