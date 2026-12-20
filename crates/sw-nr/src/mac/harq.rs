//! HARQ entities (TS 38.321 V19.4.0 clauses 5.3.2 DL and 5.4.2 UL; 16 processes per cell).
//!
//! * UE side: [`UeDlHarq`] (NDI toggle detection, soft-combining hook, ACK/NACK) and
//!   [`UeUlHarq`] (new transmission vs retransmission from the stored MAC PDU).
//! * gNB side: [`HarqTxEntity`] tracks processes, NDI toggling, RV order and maximum
//!   transmissions for either DL TBs (payload kept for retransmission) or UL grants
//!   (payload `()`, the PHY owns the soft buffer).
//!
//! The RV sequence default `[0, 2, 3, 1]` is the order of TS 38.214 (repK-RV, Table 6.1.2.1-2 and
//! 5.1.2.1) and is configurable; the maximum number of transmissions is a gNB implementation
//! choice for DL and UL (not standardised), so there is no default in the standard sense: the
//! `Default` below is an implementation default, see PROGRESS.md.

#[allow(unused_imports)]
use crate::prelude::*;

use super::traits::SoftCombiner;

/// Up to 32 processes: `nrofHARQ-ProcessesForPDSCH-v1700 n32` / `nrofHARQ-ProcessesForPUSCH-r17 n32` (TS 38.331 V19.4.0,
/// PDSCH-/PUSCH-ServingCellConfig; NTN, Rel-17). Rel-15/16 caps at 16.
pub const MAX_HARQ_PROCESSES: usize = 32;
/// Redundancy version order used for successive transmissions of one TB.
pub const DEFAULT_RV_SEQUENCE: [u8; 4] = [0, 2, 3, 1];

// ----------------------------------------------------------------- UE DL ---

/// A downlink assignment as far as the HARQ entity is concerned (from DCI 1_x or a configured assignment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DlAssignment {
    pub pid: u8,
    pub ndi: bool,
    pub rv: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlHarqResult {
    /// HARQ-ACK feedback to send (true = ACK).
    pub ack: bool,
    /// Decoded TB handed to disassembly, once per new TB.
    pub deliver: Option<Vec<u8>>,
    /// The assignment started a new transmission (soft buffer flushed).
    pub new_transmission: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct DlProc {
    ndi: Option<bool>,
    decoded: bool,
    rx_count: u8,
}

#[derive(Debug, Clone)]
pub struct UeDlHarq {
    procs: Vec<DlProc>,
}

impl UeDlHarq {
    pub fn new(processes: usize) -> Self {
        assert!((1..=MAX_HARQ_PROCESSES).contains(&processes));
        Self { procs: vec![DlProc::default(); processes] }
    }

    pub fn processes(&self) -> usize {
        self.procs.len()
    }

    /// Receptions of the TB currently in process `pid` (1 after the first).
    pub fn rx_count(&self, pid: u8) -> u8 {
        self.procs[usize::from(pid)].rx_count
    }

    /// Handle one DL-SCH reception (5.3.2.2). Unknown process ids are a caller bug.
    pub fn receive<S: SoftCombiner>(&mut self, soft: &mut S, a: &DlAssignment, rx: &S::Rx) -> DlHarqResult {
        let p = &mut self.procs[usize::from(a.pid)];
        let new_tx = p.ndi != Some(a.ndi);
        if new_tx {
            soft.flush(a.pid);
            p.decoded = false;
            p.rx_count = 0;
        }
        p.ndi = Some(a.ndi);
        p.rx_count = p.rx_count.saturating_add(1);
        if p.decoded {
            // Retransmission of a TB that was already decoded (the ACK was lost): re-ACK, do not deliver twice.
            return DlHarqResult { ack: true, deliver: None, new_transmission: false };
        }
        match soft.combine_and_decode(a.pid, a.rv, rx) {
            Some(tb) => {
                p.decoded = true;
                DlHarqResult { ack: true, deliver: Some(tb), new_transmission: new_tx }
            }
            None => DlHarqResult { ack: false, deliver: None, new_transmission: new_tx },
        }
    }

    /// Flush all processes (timeAlignmentTimer expiry, 5.2).
    pub fn flush_all<S: SoftCombiner>(&mut self, soft: &mut S) {
        for (i, p) in self.procs.iter_mut().enumerate() {
            soft.flush(i as u8);
            *p = DlProc::default();
        }
    }
}

// ----------------------------------------------------------------- UE UL ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UlGrantHarq {
    pub pid: u8,
    pub ndi: bool,
    pub rv: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UlHarqAction {
    /// New transmission: build a MAC PDU (multiplexing and assembly) and call [`UeUlHarq::store`].
    NewTx { pid: u8, rv: u8 },
    /// Retransmission of the stored MAC PDU with the grant's RV.
    Retx { pid: u8, rv: u8, pdu: Vec<u8> },
    /// NDI did not toggle but nothing is stored: grant ignored (error case in the field).
    NoPdu { pid: u8 },
}

#[derive(Debug, Clone, Default)]
struct UlProc {
    ndi: Option<bool>,
    pdu: Option<Vec<u8>>,
    tx_count: u8,
}

#[derive(Debug, Clone)]
pub struct UeUlHarq {
    procs: Vec<UlProc>,
}

impl UeUlHarq {
    pub fn new(processes: usize) -> Self {
        assert!((1..=MAX_HARQ_PROCESSES).contains(&processes));
        Self { procs: vec![UlProc::default(); processes] }
    }

    /// 5.4.2.1: NDI toggled (or first use) means new transmission.
    pub fn on_grant(&mut self, g: &UlGrantHarq) -> UlHarqAction {
        let p = &mut self.procs[usize::from(g.pid)];
        let new_tx = p.ndi != Some(g.ndi);
        p.ndi = Some(g.ndi);
        if new_tx {
            p.pdu = None;
            p.tx_count = 1;
            return UlHarqAction::NewTx { pid: g.pid, rv: g.rv };
        }
        match &p.pdu {
            Some(pdu) => {
                p.tx_count = p.tx_count.saturating_add(1);
                UlHarqAction::Retx { pid: g.pid, rv: g.rv, pdu: pdu.clone() }
            }
            None => UlHarqAction::NoPdu { pid: g.pid },
        }
    }

    pub fn store(&mut self, pid: u8, pdu: Vec<u8>) {
        self.procs[usize::from(pid)].pdu = Some(pdu);
    }

    pub fn tx_count(&self, pid: u8) -> u8 {
        self.procs[usize::from(pid)].tx_count
    }

    pub fn flush_all(&mut self) {
        for p in &mut self.procs {
            *p = UlProc::default();
        }
    }
}

// ------------------------------------------------------------------ gNB ----

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
#[derive(Debug, Clone)]
pub struct HarqConfig {
    pub processes: usize,
    /// Maximum number of transmissions of one TB (first + retransmissions).
    pub max_tx: u8,
    pub rv_sequence: [u8; 4],
}

impl Default for HarqConfig {
    fn default() -> Self {
        // max_tx = 4: implementation default (not standardised for gNB scheduling), see PROGRESS.md.
        // 16 processes: lab implementation value (when nrofHARQ-ProcessesForPDSCH is absent the UE uses 8, TS 38.331 V19.4.0)
        Self { processes: 16, max_tx: 4, rv_sequence: DEFAULT_RV_SEQUENCE }
    }
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxState {
    Idle,
    /// Transmitted, waiting for feedback / decoding result.
    AwaitingFeedback,
    /// NACKed, waiting for a retransmission grant.
    PendingRetx,
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
#[derive(Debug, Clone)]
struct TxProc<T> {
    state: TxState,
    ndi: bool,
    tx_count: u8,
    payload: Option<T>,
}

/// What the scheduler must put in the DCI for one (re)transmission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarqTx<T> {
    pub pid: u8,
    pub ndi: bool,
    pub rv: u8,
    pub new_transmission: bool,
    /// Transmission number (1 = first).
    pub tx_number: u8,
    pub payload: T,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedbackOutcome<T> {
    /// ACK: process freed.
    Done,
    /// NACK with transmissions left: process waits for a retransmission grant.
    Retransmit,
    /// NACK at `max_tx`: process freed, payload returned for upper-layer recovery (RLC ARQ).
    Dropped(T),
}

/// Transmitter-side HARQ entity of the gNB (DL TBs) or the receiver bookkeeping for UL grants.
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
#[derive(Debug, Clone)]
pub struct HarqTxEntity<T: Clone> {
    cfg: HarqConfig,
    procs: Vec<TxProc<T>>,
}

impl<T: Clone> HarqTxEntity<T> {
    pub fn new(cfg: HarqConfig) -> Self {
        assert!((1..=MAX_HARQ_PROCESSES).contains(&cfg.processes) && cfg.max_tx >= 1);
        let procs = (0..cfg.processes).map(|_| TxProc { state: TxState::Idle, ndi: false, tx_count: 0, payload: None }).collect();
        Self { cfg, procs }
    }

    pub fn config(&self) -> &HarqConfig {
        &self.cfg
    }

    pub fn state(&self, pid: u8) -> TxState {
        self.procs[usize::from(pid)].state
    }

    pub fn free_process(&self) -> Option<u8> {
        self.procs.iter().position(|p| p.state == TxState::Idle).map(|i| i as u8)
    }

    /// Processes waiting for a retransmission, oldest process id first.
    pub fn pending_retransmissions(&self) -> Vec<u8> {
        self.procs.iter().enumerate().filter(|(_, p)| p.state == TxState::PendingRetx).map(|(i, _)| i as u8).collect()
    }

    /// Payload of a process that is in flight (awaiting feedback or pending retransmission).
    pub fn peek_payload(&self, pid: u8) -> Option<&T> {
        self.procs[usize::from(pid)].payload.as_ref()
    }

    pub fn in_flight(&self) -> usize {
        self.procs.iter().filter(|p| p.state != TxState::Idle).count()
    }

    /// Start a new transmission in a free process: NDI is toggled relative to the process' previous TB.
    pub fn new_transmission(&mut self, payload: T) -> Option<HarqTx<T>> {
        let pid = self.free_process()?;
        let p = &mut self.procs[usize::from(pid)];
        p.ndi = !p.ndi;
        p.tx_count = 1;
        p.state = TxState::AwaitingFeedback;
        p.payload = Some(payload.clone());
        Some(HarqTx { pid, ndi: p.ndi, rv: self.cfg.rv_sequence[0], new_transmission: true, tx_number: 1, payload })
    }

    /// Retransmit the TB of `pid` (state PendingRetx): same NDI, next RV of the sequence.
    pub fn retransmission(&mut self, pid: u8) -> Option<HarqTx<T>> {
        let seq = self.cfg.rv_sequence;
        let p = &mut self.procs[usize::from(pid)];
        if p.state != TxState::PendingRetx {
            return None;
        }
        let rv = seq[usize::from(p.tx_count) % seq.len()];
        p.tx_count += 1;
        p.state = TxState::AwaitingFeedback;
        Some(HarqTx { pid, ndi: p.ndi, rv, new_transmission: false, tx_number: p.tx_count, payload: p.payload.clone().expect("payload kept while in flight") })
    }

    /// Feedback for `pid`: ACK, NACK, or DTX (treat as NACK).
    pub fn on_feedback(&mut self, pid: u8, ack: bool) -> Option<FeedbackOutcome<T>> {
        let max_tx = self.cfg.max_tx;
        let p = &mut self.procs[usize::from(pid)];
        if p.state != TxState::AwaitingFeedback {
            return None;
        }
        if ack {
            p.state = TxState::Idle;
            p.payload = None;
            return Some(FeedbackOutcome::Done);
        }
        if p.tx_count >= max_tx {
            p.state = TxState::Idle;
            return Some(FeedbackOutcome::Dropped(p.payload.take().expect("payload kept while in flight")));
        }
        p.state = TxState::PendingRetx;
        Some(FeedbackOutcome::Retransmit)
    }

    /// Free every process (timeAlignmentTimer expiry, re-establishment).
    pub fn flush_all(&mut self) {
        for p in &mut self.procs {
            p.state = TxState::Idle;
            p.payload = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decodes once `needed` transmissions were combined for the process.
    struct Mock {
        needed: u8,
        got: [u8; 16],
        rvs: Vec<(u8, u8)>,
        flushes: Vec<u8>,
        tb: Vec<u8>,
    }
    impl SoftCombiner for Mock {
        type Rx = bool; // true = the transmission reached the PHY (false = lost)
        fn flush(&mut self, pid: u8) {
            self.got[usize::from(pid)] = 0;
            self.flushes.push(pid);
        }
        fn combine_and_decode(&mut self, pid: u8, rv: u8, rx: &bool) -> Option<Vec<u8>> {
            self.rvs.push((pid, rv));
            if *rx {
                self.got[usize::from(pid)] += 1;
            }
            (self.got[usize::from(pid)] >= self.needed).then(|| self.tb.clone())
        }
    }

    fn mock(needed: u8) -> Mock {
        Mock { needed, got: [0; 16], rvs: vec![], flushes: vec![], tb: vec![1, 2, 3] }
    }

    #[test]
    fn ue_dl_ndi_toggle_flush_and_combining() {
        let mut h = UeDlHarq::new(16);
        let mut m = mock(2);
        let r = h.receive(&mut m, &DlAssignment { pid: 3, ndi: true, rv: 0 }, &true);
        assert!(!r.ack && r.new_transmission && r.deliver.is_none());
        let r = h.receive(&mut m, &DlAssignment { pid: 3, ndi: true, rv: 2 }, &true);
        assert!(r.ack && !r.new_transmission);
        assert_eq!(r.deliver, Some(vec![1, 2, 3]));
        // lost ACK: gNB retransmits with same NDI -> re-ACK, no second delivery, no flush
        let flushes = m.flushes.len();
        let r = h.receive(&mut m, &DlAssignment { pid: 3, ndi: true, rv: 3 }, &true);
        assert!(r.ack && r.deliver.is_none());
        assert_eq!(m.flushes.len(), flushes);
        // toggled NDI: new TB, buffer flushed
        let r = h.receive(&mut m, &DlAssignment { pid: 3, ndi: false, rv: 0 }, &true);
        assert!(!r.ack && r.new_transmission);
        assert_eq!(m.flushes.len(), flushes + 1);
        assert_eq!(m.rvs.iter().map(|x| x.1).collect::<Vec<_>>(), vec![0, 2, 0]);
    }

    #[test]
    fn ue_ul_new_vs_retx() {
        let mut h = UeUlHarq::new(16);
        assert_eq!(h.on_grant(&UlGrantHarq { pid: 1, ndi: false, rv: 0 }), UlHarqAction::NewTx { pid: 1, rv: 0 });
        h.store(1, vec![9; 4]);
        assert_eq!(h.on_grant(&UlGrantHarq { pid: 1, ndi: false, rv: 2 }), UlHarqAction::Retx { pid: 1, rv: 2, pdu: vec![9; 4] });
        assert_eq!(h.tx_count(1), 2);
        assert_eq!(h.on_grant(&UlGrantHarq { pid: 1, ndi: true, rv: 0 }), UlHarqAction::NewTx { pid: 1, rv: 0 });
        assert_eq!(h.on_grant(&UlGrantHarq { pid: 1, ndi: true, rv: 2 }), UlHarqAction::NoPdu { pid: 1 });
    }

    #[test]
    fn gnb_tx_entity_rv_order_ndi_and_max_tx() {
        let mut g: HarqTxEntity<Vec<u8>> = HarqTxEntity::new(HarqConfig::default());
        let t = g.new_transmission(vec![7]).unwrap();
        assert_eq!((t.pid, t.ndi, t.rv, t.tx_number), (0, true, 0, 1));
        let mut rvs = vec![t.rv];
        for _ in 0..3 {
            assert_eq!(g.on_feedback(0, false), Some(FeedbackOutcome::Retransmit));
            assert_eq!(g.pending_retransmissions(), vec![0]);
            let r = g.retransmission(0).unwrap();
            assert!(r.ndi && !r.new_transmission);
            rvs.push(r.rv);
        }
        assert_eq!(rvs, vec![0, 2, 3, 1]);
        assert_eq!(g.on_feedback(0, false), Some(FeedbackOutcome::Dropped(vec![7])));
        assert_eq!(g.state(0), TxState::Idle);
        // next TB in process 0 toggles NDI again
        let n = g.new_transmission(vec![8]).unwrap();
        assert_eq!((n.pid, n.ndi), (0, false));
        assert_eq!(g.on_feedback(0, true), Some(FeedbackOutcome::Done));
        // 16 processes then exhaustion
        for _ in 0..16 {
            assert!(g.new_transmission(vec![0]).is_some());
        }
        assert!(g.new_transmission(vec![0]).is_none());
        assert_eq!(g.in_flight(), 16);
        assert_eq!(g.on_feedback(5, true), Some(FeedbackOutcome::Done));
        assert_eq!(g.on_feedback(5, true), None);
    }
}
