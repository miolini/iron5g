//! RLC Acknowledged Mode: AMD PDUs, STATUS PDUs, and ARQ retransmission.
//!
//! Follows TS 38.322 §6.2.2.4 (AMD PDU), §6.2.2.5 (STATUS PDU), §5.2.3.2
//! (AM transmit/receive), and §5.3 (ARQ). AMD header: D/C=1, P, SI(2), SN
//! (12 or 18 bits), then a 16-bit SO for last/middle segments. STATUS: D/C=0,
//! CPT=000, ACK_SN, E1, then NACK_SN entries with E1/E2/E3 and the optional
//! SOstart/SOend and NACK range fields.
//!
//! Two layers live here. `AmTx`/`AmRx` are the original untimed pair (whole-SDU
//! retransmission, poll on every last segment) still used by `srb1_bearer`.
//! `AmEntity` is the complete TS 38.322 entity: poll triggers (pollPDU,
//! pollByte, empty buffer, window stall), t-PollRetransmit, t-Reassembly,
//! t-StatusProhibit, segment-level NACKs with re-segmentation,
//! NACK_range, STATUS truncation, maxRetxThreshold (reported to RRC as an
//! event) and 12/18-bit SN, all under caller-supplied virtual time.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RlcAmError {
    EmptySdu,
    PduTooSmall,
    InvalidPdu,
    WindowStalled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum AmSnLen {
    Twelve,
    Eighteen,
}

impl AmSnLen {
    fn bits(self) -> usize {
        match self {
            AmSnLen::Twelve => 12,
            AmSnLen::Eighteen => 18,
        }
    }
    fn modulus(self) -> u32 {
        1 << self.bits()
    }
    fn window(self) -> u32 {
        self.modulus() / 2
    }
}

#[derive(Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct BitWriter {
    bytes: Vec<u8>,
    len: usize,
}

impl BitWriter {
    fn put(&mut self, value: u32, count: usize) {
        for shift in (0..count).rev() {
            if self.len % 8 == 0 {
                self.bytes.push(0);
            }
            if (value >> shift) & 1 != 0 {
                let last = self.bytes.len() - 1;
                self.bytes[last] |= 1 << (7 - self.len % 8);
            }
            self.len += 1;
        }
    }
}

struct BitReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl BitReader<'_> {
    fn get(&mut self, count: usize) -> Result<u32, RlcAmError> {
        if self.pos + count > self.bytes.len() * 8 {
            return Err(RlcAmError::InvalidPdu);
        }
        let mut v = 0u32;
        for _ in 0..count {
            let bit = (self.bytes[self.pos / 8] >> (7 - self.pos % 8)) & 1;
            v = (v << 1) | u32::from(bit);
            self.pos += 1;
        }
        Ok(v)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct AmdPdu {
    pub poll: bool,
    pub si: u8,
    pub sn: u32,
    pub so: u16,
    pub data: Vec<u8>,
}

fn amd_header_len(sn_len: AmSnLen, si: u8) -> usize {
    let base = match sn_len {
        AmSnLen::Twelve => 2,
        AmSnLen::Eighteen => 3,
    };
    if si >= 2 { base + 2 } else { base }
}

pub fn encode_amd(sn_len: AmSnLen, pdu: &AmdPdu) -> Vec<u8> {
    let mut w = BitWriter::default();
    w.put(1, 1);
    w.put(u32::from(pdu.poll), 1);
    w.put(u32::from(pdu.si), 2);
    if sn_len == AmSnLen::Eighteen {
        w.put(0, 2);
    }
    w.put(pdu.sn, sn_len.bits());
    if pdu.si >= 2 {
        w.put(u32::from(pdu.so), 16);
    }
    let mut out = w.bytes;
    out.extend_from_slice(&pdu.data);
    out
}

pub fn parse_amd(sn_len: AmSnLen, bytes: &[u8]) -> Result<AmdPdu, RlcAmError> {
    let mut r = BitReader { bytes, pos: 0 };
    if r.get(1)? != 1 {
        return Err(RlcAmError::InvalidPdu);
    }
    let poll = r.get(1)? == 1;
    let si = r.get(2)? as u8;
    if sn_len == AmSnLen::Eighteen && r.get(2)? != 0 {
        return Err(RlcAmError::InvalidPdu);
    }
    let sn = r.get(sn_len.bits())?;
    let so = if si >= 2 { r.get(16)? as u16 } else { 0 };
    let hl = amd_header_len(sn_len, si);
    if bytes.len() <= hl {
        return Err(RlcAmError::InvalidPdu);
    }
    Ok(AmdPdu { poll, si, sn, so, data: bytes[hl..].to_vec() })
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Nack {
    pub sn: u32,
    pub so: Option<(u16, u16)>,
    pub range: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct StatusPdu {
    pub ack_sn: u32,
    pub nacks: Vec<Nack>,
}

pub fn encode_status(sn_len: AmSnLen, status: &StatusPdu) -> Vec<u8> {
    let mut w = BitWriter::default();
    w.put(0, 1); // D/C = control
    w.put(0, 3); // CPT = STATUS
    w.put(status.ack_sn, sn_len.bits());
    w.put(u32::from(!status.nacks.is_empty()), 1);
    let reserved = match sn_len {
        AmSnLen::Twelve => 7,
        AmSnLen::Eighteen => 1,
    };
    w.put(0, reserved);
    for (i, n) in status.nacks.iter().enumerate() {
        w.put(n.sn, sn_len.bits());
        w.put(u32::from(i + 1 < status.nacks.len()), 1);
        w.put(u32::from(n.so.is_some()), 1);
        w.put(u32::from(n.range.is_some()), 1);
        w.put(0, if sn_len == AmSnLen::Twelve { 1 } else { 3 });
        if let Some((start, end)) = n.so {
            w.put(u32::from(start), 16);
            w.put(u32::from(end), 16);
        }
        if let Some(range) = n.range {
            w.put(u32::from(range), 8);
        }
    }
    w.bytes
}

pub fn parse_status(sn_len: AmSnLen, bytes: &[u8]) -> Result<StatusPdu, RlcAmError> {
    let mut r = BitReader { bytes, pos: 0 };
    if r.get(1)? != 0 || r.get(3)? != 0 {
        return Err(RlcAmError::InvalidPdu);
    }
    let ack_sn = r.get(sn_len.bits())?;
    let mut more = r.get(1)? == 1;
    r.get(if sn_len == AmSnLen::Twelve { 7 } else { 1 })?;
    let mut nacks = Vec::new();
    while more {
        let sn = r.get(sn_len.bits())?;
        more = r.get(1)? == 1;
        let has_so = r.get(1)? == 1;
        let has_range = r.get(1)? == 1;
        r.get(if sn_len == AmSnLen::Twelve { 1 } else { 3 })?;
        let so = if has_so { Some((r.get(16)? as u16, r.get(16)? as u16)) } else { None };
        let range = if has_range { Some(r.get(8)? as u8) } else { None };
        nacks.push(Nack { sn, so, range });
    }
    Ok(StatusPdu { ack_sn, nacks })
}

fn segment_sdu(sn_len: AmSnLen, sn: u32, sdu: &[u8], max_pdu: usize) -> Result<Vec<Vec<u8>>, RlcAmError> {
    if max_pdu <= amd_header_len(sn_len, 3) {
        return Err(RlcAmError::PduTooSmall);
    }
    if sdu.len() + amd_header_len(sn_len, 0) <= max_pdu {
        return Ok(vec![encode_amd(sn_len, &AmdPdu { poll: true, si: 0, sn, so: 0, data: sdu.to_vec() })]);
    }
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < sdu.len() {
        let first = off == 0;
        let rem = sdu.len() - off;
        let (si, take) = if !first && rem + amd_header_len(sn_len, 2) <= max_pdu {
            (2u8, rem)
        } else {
            let si = if first { 1 } else { 3 };
            (si, (max_pdu - amd_header_len(sn_len, si)).min(rem))
        };
        out.push(encode_amd(
            sn_len,
            &AmdPdu { poll: si == 2, si, sn, so: off as u16, data: sdu[off..off + take].to_vec() },
        ));
        off += take;
    }
    Ok(out)
}

/// Transmitting AM entity with a retransmission buffer (TX_Next_Ack/TX_Next).
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct AmTx {
    sn_len: AmSnLen,
    tx_next_ack: u32,
    tx_next: u32,
    unacked: BTreeMap<u32, Vec<u8>>,
}

impl AmTx {
    pub fn new(sn_len: AmSnLen) -> Self {
        Self { sn_len, tx_next_ack: 0, tx_next: 0, unacked: BTreeMap::new() }
    }

    fn offset(&self, sn: u32) -> u32 {
        (sn + self.sn_len.modulus() - self.tx_next_ack) % self.sn_len.modulus()
    }

    pub fn outstanding(&self) -> usize {
        self.unacked.len()
    }

    pub fn send(&mut self, sdu: &[u8], max_pdu: usize) -> Result<Vec<Vec<u8>>, RlcAmError> {
        if sdu.is_empty() {
            return Err(RlcAmError::EmptySdu);
        }
        if self.offset(self.tx_next) >= self.sn_len.window() {
            return Err(RlcAmError::WindowStalled);
        }
        let sn = self.tx_next;
        let pdus = segment_sdu(self.sn_len, sn, sdu, max_pdu)?;
        self.unacked.insert(sn, sdu.to_vec());
        self.tx_next = (sn + 1) % self.sn_len.modulus();
        Ok(pdus)
    }

    /// Apply a STATUS PDU; returns retransmission PDUs for NACKed SNs.
    pub fn on_status(&mut self, status_bytes: &[u8], max_pdu: usize) -> Result<Vec<Vec<u8>>, RlcAmError> {
        let status = parse_status(self.sn_len, status_bytes)?;
        let m = self.sn_len.modulus();
        let mut nacked = BTreeSet::new();
        for n in &status.nacks {
            let count = u32::from(n.range.unwrap_or(1)).max(1);
            for k in 0..count {
                nacked.insert((n.sn + k) % m);
            }
        }
        let ack_off = self.offset(status.ack_sn);
        let acked: Vec<u32> = self
            .unacked
            .keys()
            .copied()
            .filter(|&sn| self.offset(sn) < ack_off && !nacked.contains(&sn))
            .collect();
        for sn in acked {
            self.unacked.remove(&sn);
        }
        // TX_Next_Ack: the lowest SN still awaiting acknowledgement.
        self.tx_next_ack = self
            .unacked
            .keys()
            .copied()
            .min_by_key(|&sn| self.offset(sn))
            .unwrap_or(self.tx_next);
        let mut retx = Vec::new();
        let mut order: Vec<u32> = nacked.into_iter().filter(|sn| self.unacked.contains_key(sn)).collect();
        order.sort_by_key(|&sn| self.offset(sn));
        for sn in order {
            retx.extend(segment_sdu(self.sn_len, sn, &self.unacked[&sn], max_pdu)?);
        }
        Ok(retx)
    }
}

/// Receiving AM entity: reassembles SDUs and builds STATUS reports.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct AmRx {
    sn_len: AmSnLen,
    rx_next: u32,
    rx_next_highest: u32,
    received: BTreeSet<u32>,
    partial: BTreeMap<u32, (BTreeMap<u16, Vec<u8>>, Option<usize>)>,
    poll_pending: bool,
}

impl AmRx {
    pub fn new(sn_len: AmSnLen) -> Self {
        Self {
            sn_len,
            rx_next: 0,
            rx_next_highest: 0,
            received: BTreeSet::new(),
            partial: BTreeMap::new(),
            poll_pending: false,
        }
    }

    fn offset(&self, sn: u32) -> u32 {
        (sn + self.sn_len.modulus() - self.rx_next) % self.sn_len.modulus()
    }

    /// Whether the peer polled and a STATUS PDU should now be sent.
    pub fn status_requested(&self) -> bool {
        self.poll_pending
    }

    /// Process one AMD PDU; returns a complete SDU when one is available.
    /// SDUs are delivered as soon as complete, per §5.2.3.2.3.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Option<Vec<u8>>, RlcAmError> {
        let pdu = parse_amd(self.sn_len, bytes)?;
        self.poll_pending |= pdu.poll;
        let m = self.sn_len.modulus();
        if self.offset(pdu.sn) >= self.sn_len.window() || self.received.contains(&pdu.sn) {
            return Ok(None); // outside window or duplicate
        }
        if self.offset(pdu.sn) >= self.offset(self.rx_next_highest) {
            self.rx_next_highest = (pdu.sn + 1) % m;
        }
        let sdu = if pdu.si == 0 {
            Some(pdu.data)
        } else {
            let entry = self.partial.entry(pdu.sn).or_default();
            if pdu.si == 2 {
                entry.1 = Some(usize::from(pdu.so) + pdu.data.len());
            }
            entry.0.insert(pdu.so, pdu.data);
            let mut next = 0usize;
            let mut contiguous = true;
            for (&off, d) in &entry.0 {
                if usize::from(off) != next {
                    contiguous = false;
                    break;
                }
                next += d.len();
            }
            if contiguous && entry.1 == Some(next) {
                let (segs, _) = self.partial.remove(&pdu.sn).unwrap();
                Some(segs.into_values().flatten().collect())
            } else {
                None
            }
        };
        if sdu.is_some() {
            self.received.insert(pdu.sn);
            while self.received.remove(&self.rx_next) {
                self.rx_next = (self.rx_next + 1) % m;
            }
        }
        Ok(sdu)
    }

    /// Build a STATUS PDU: ACK_SN = RX_Next_Highest; NACK every SN between
    /// RX_Next and it that has not been fully received.
    pub fn build_status(&mut self) -> Vec<u8> {
        self.poll_pending = false;
        let m = self.sn_len.modulus();
        let mut nacks = Vec::new();
        let mut sn = self.rx_next;
        while sn != self.rx_next_highest {
            if !self.received.contains(&sn) {
                nacks.push(Nack { sn, so: None, range: None });
            }
            sn = (sn + 1) % m;
        }
        encode_status(self.sn_len, &StatusPdu { ack_sn: self.rx_next_highest, nacks })
    }
}

// ---------------------------------------------------------------------------
// Full AM entity with timers (TS 38.322 §5.2.3, §5.3, §7)
// ---------------------------------------------------------------------------

/// Largest SDU an AMD segment offset (16 bits) can address.
const MAX_AM_SDU: usize = 65_535;

/// RLC-Config AM parameters (TS 38.331 `UL-AM-RLC`/`DL-AM-RLC`). Values are
/// whatever RRC configured (ms for timers); there is deliberately no
/// `Default`: the numbers come from the network, not from this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct AmConfig {
    pub sn_len: AmSnLen,
    /// t-PollRetransmit (ms).
    pub t_poll_retransmit: u64,
    /// pollPDU; `None` = infinity.
    pub poll_pdu: Option<u32>,
    /// pollByte; `None` = infinity.
    pub poll_byte: Option<usize>,
    /// maxRetxThreshold (t1..t32 as an integer).
    pub max_retx_threshold: u32,
    /// t-Reassembly (ms).
    pub t_reassembly: u64,
    /// t-StatusProhibit (ms).
    pub t_status_prohibit: u64,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct TxSdu {
    data: Vec<u8>,
    /// Some(n) once the SDU has been scheduled for retransmission at least once.
    retx_count: Option<u32>,
}

#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct RxSdu {
    data: Vec<u8>,
    /// Sorted, merged, half-open byte ranges received so far.
    ranges: Vec<(usize, usize)>,
    total: Option<usize>,
}

impl RxSdu {
    fn insert(&mut self, so: usize, bytes: &[u8], last: bool) {
        let end = so + bytes.len();
        if self.data.len() < end {
            self.data.resize(end, 0);
        }
        self.data[so..end].copy_from_slice(bytes);
        if last {
            self.total = Some(end);
        }
        self.ranges.push((so, end));
        self.ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for &(s, e) in &self.ranges {
            match merged.last_mut() {
                Some(l) if s <= l.1 => l.1 = l.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        self.ranges = merged;
    }

    fn complete(&self) -> bool {
        self.total.is_some_and(|t| self.ranges.len() == 1 && self.ranges[0] == (0, t))
    }

    /// Missing byte ranges as inclusive (SOstart, SOend); SOend 0xFFFF means "to the end".
    fn missing(&self) -> Vec<(u16, u16)> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        for &(s, e) in &self.ranges {
            if s > pos {
                out.push((pos as u16, (s - 1) as u16));
            }
            pos = e;
        }
        match self.total {
            Some(t) if pos < t => out.push((pos as u16, (t - 1) as u16)),
            None => out.push((pos as u16, 0xffff)),
            _ => {}
        }
        out
    }
}

/// Events an AM entity reports to RRC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum AmEvent {
    /// RETX_COUNT reached maxRetxThreshold (§5.3.2): RRC handles it as
    /// radio link failure (TS 38.331 §5.3.10.3).
    MaxRetxReached { sn: u32 },
}

/// One AM RLC entity (TX and RX halves) driven by virtual time.
///
/// Call `submit` for SDUs from PDCP, `pull_pdu` when MAC grants `max_pdu`
/// bytes, `receive` for PDUs from MAC, and `tick`/`next_deadline` to run
/// t-PollRetransmit, t-Reassembly and t-StatusProhibit. Sequence numbers
/// are tracked as unwrapped 64-bit counters internally.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct AmEntity {
    cfg: AmConfig,
    // transmit side
    tx_next_ack: u64,
    tx_next: u64,
    sdu_queue: alloc::collections::VecDeque<Vec<u8>>,
    /// Submission ordinal of each queued SDU (same order as `sdu_queue`), so an upper layer can discard one (TS 38.322 5.4).
    sdu_ids: alloc::collections::VecDeque<u64>,
    next_sdu_id: u64,
    cur: Option<(u64, usize)>,
    buf: BTreeMap<u64, TxSdu>,
    retx_q: alloc::collections::VecDeque<(u64, usize, usize)>,
    pdu_without_poll: u32,
    byte_without_poll: usize,
    poll_sn: u64,
    t_poll_expiry: Option<u64>,
    force_poll: bool,
    events: Vec<AmEvent>,
    acked: Vec<u64>,
    // receive side
    rx_next: u64,
    rx_next_highest: u64,
    rx_highest_status: u64,
    rx_next_status_trigger: u64,
    rx: BTreeMap<u64, RxSdu>,
    done: BTreeSet<u64>,
    t_reassembly_expiry: Option<u64>,
    t_prohibit_expiry: Option<u64>,
    status_pending: bool,
    poll_pending: Option<u64>,
}

impl AmEntity {
    pub fn new(cfg: AmConfig) -> Self {
        Self {
            cfg,
            tx_next_ack: 0,
            tx_next: 0,
            sdu_queue: Default::default(),
            sdu_ids: Default::default(),
            next_sdu_id: 0,
            cur: None,
            buf: BTreeMap::new(),
            retx_q: Default::default(),
            pdu_without_poll: 0,
            byte_without_poll: 0,
            poll_sn: 0,
            t_poll_expiry: None,
            force_poll: false,
            events: Vec::new(),
            acked: Vec::new(),
            rx_next: 0,
            rx_next_highest: 0,
            rx_highest_status: 0,
            rx_next_status_trigger: 0,
            rx: BTreeMap::new(),
            done: BTreeSet::new(),
            t_reassembly_expiry: None,
            t_prohibit_expiry: None,
            status_pending: false,
            poll_pending: None,
        }
    }

    pub fn config(&self) -> &AmConfig {
        &self.cfg
    }

    fn m(&self) -> u64 {
        u64::from(self.cfg.sn_len.modulus())
    }

    fn w(&self) -> u64 {
        u64::from(self.cfg.sn_len.window())
    }

    /// SDUs submitted but not yet acknowledged (retransmission buffer size).
    pub fn unacked(&self) -> usize {
        self.buf.len()
    }

    /// Drain RRC-visible events (radio link failure indication).
    pub fn take_events(&mut self) -> Vec<AmEvent> {
        core::mem::take(&mut self.events)
    }

    /// SDUs positively acknowledged since the last call, identified by their
    /// submission index (0 = first SDU ever submitted). Lets PDCP confirm delivery.
    pub fn take_acked(&mut self) -> Vec<u64> {
        core::mem::take(&mut self.acked)
    }

    /// Earliest virtual time at which a timer expires.
    pub fn next_deadline(&self) -> Option<u64> {
        [self.t_poll_expiry, self.t_reassembly_expiry, self.t_prohibit_expiry].into_iter().flatten().min()
    }

    /// True when `pull_pdu` could produce a PDU right now (ignoring grant size).
    pub fn has_data(&self, now: u64) -> bool {
        let status_ok = self.status_pending && self.t_prohibit_expiry.map_or(true, |e| now >= e);
        status_ok
            || !self.retx_q.is_empty()
            || self.cur.is_some()
            || (!self.sdu_queue.is_empty() && self.tx_next < self.tx_next_ack + self.w())
            || self.force_poll && !self.buf.is_empty()
    }

    // ------------------------------------------------------------ transmit

    /// Queue one SDU from PDCP (§5.2.3.1.1).
    pub fn submit(&mut self, sdu: &[u8]) -> Result<(), RlcAmError> {
        if sdu.is_empty() {
            return Err(RlcAmError::EmptySdu);
        }
        if sdu.len() > MAX_AM_SDU {
            return Err(RlcAmError::InvalidPdu);
        }
        self.sdu_queue.push_back(sdu.to_vec());
        self.sdu_ids.push_back(self.next_sdu_id);
        self.next_sdu_id += 1;
        Ok(())
    }

    /// Upper-layer discard (TS 38.322 5.4, PDCP discardTimer 38.323 5.3): drop the SDU with submission ordinal `id` if no part of it
    /// has been transmitted yet (it is still in the SDU queue). Returns whether it was dropped; an SDU already segmented or sent is kept.
    pub fn discard_queued(&mut self, id: u64) -> bool {
        match self.sdu_ids.iter().position(|&i| i == id) {
            Some(pos) => { self.sdu_ids.remove(pos); self.sdu_queue.remove(pos); true }
            None => false,
        }
    }

    /// SDUs that left the SDU queue and are held for ARQ (test/diagnostic).
    pub fn tx_buffered(&self) -> usize { self.buf.len() }

    fn tx_empty(&self) -> bool {
        self.sdu_queue.is_empty() && self.cur.is_none() && self.retx_q.is_empty()
    }

    fn window_stalled(&self) -> bool {
        self.tx_next >= self.tx_next_ack + self.w()
    }

    /// §5.3.2: consider ranges of one SN for retransmission. RETX_COUNT is set to 0 the first time, and
    /// incremented at most once per call (= once per STATUS PDU, which aggregates all its NACKs of an SN)
    /// when the SDU segment is not already pending for retransmission (TS 38.322 V19.3.0 5.3.2: pending is a
    /// property of the segment, so a SN that has only other byte ranges queued still counts).
    fn schedule_retx(&mut self, sn: u64, ranges: &[(usize, usize)]) {
        let Some(len) = self.buf.get(&sn).map(|e| e.data.len()) else { return };
        let pending = ranges.iter().all(|&(s, en)| {
            let en = en.min(len);
            s >= en || self.retx_q.iter().any(|&(qs, a, b)| qs == sn && a <= s && en <= b)
        });
        let Some(e) = self.buf.get_mut(&sn) else { return };
        if !pending {
            match &mut e.retx_count {
                None => e.retx_count = Some(0),
                Some(c) => {
                    *c += 1;
                    if *c == self.cfg.max_retx_threshold {
                        self.events.push(AmEvent::MaxRetxReached { sn: (sn % self.m()) as u32 });
                    }
                }
            }
        }
        for &(s, en) in ranges {
            let en = en.min(len);
            if s < en && !self.retx_q.iter().any(|&(qs, a, b)| qs == sn && a <= s && en <= b) {
                self.retx_q.push_back((sn, s, en));
            }
        }
    }

    fn hdr(&self, si: u8) -> usize {
        amd_header_len(self.cfg.sn_len, si)
    }

    /// Produce the next PDU for a grant of `max_pdu` bytes, if any:
    /// STATUS (unless prohibited), then retransmissions, then new data.
    pub fn pull_pdu(&mut self, now: u64, max_pdu: usize) -> Result<Option<Vec<u8>>, RlcAmError> {
        self.tick(now);
        if max_pdu <= self.hdr(3) {
            return Err(RlcAmError::PduTooSmall);
        }
        if self.status_pending && self.t_prohibit_expiry.map_or(true, |e| now >= e) {
            self.status_pending = false;
            self.t_prohibit_expiry = Some(now + self.cfg.t_status_prohibit);
            return Ok(Some(self.build_status(max_pdu)));
        }
        let (sn, start, end) = if let Some(x) = self.pop_retx(max_pdu) {
            x
        } else if let Some(x) = self.next_new_segment(max_pdu)? {
            x
        } else if self.force_poll && !self.buf.is_empty() {
            // t-PollRetransmit fired with nothing to send: retransmit the highest-SN unacked SDU with a poll.
            let (&sn, e) = self.buf.iter().next_back().unwrap();
            let len = e.data.len();
            self.schedule_retx(sn, &[(0, len)]);
            match self.pop_retx(max_pdu) {
                Some(x) => x,
                None => return Ok(None),
            }
        } else {
            return Ok(None);
        };
        let data = self.buf[&sn].data.clone();
        let len = data.len();
        let si = match (start == 0, end == len) {
            (true, true) => 0u8,
            (true, false) => 1,
            (false, true) => 2,
            (false, false) => 3,
        };
        self.pdu_without_poll += 1;
        self.byte_without_poll += end - start;
        let poll = self.force_poll
            || self.cfg.poll_pdu.is_some_and(|n| self.pdu_without_poll >= n)
            || self.cfg.poll_byte.is_some_and(|n| self.byte_without_poll >= n)
            || (self.tx_empty())
            || self.window_stalled();
        if poll {
            self.force_poll = false;
            self.pdu_without_poll = 0;
            self.byte_without_poll = 0;
            self.poll_sn = self.tx_next.saturating_sub(1);
            self.t_poll_expiry = Some(now + self.cfg.t_poll_retransmit);
        }
        let pdu = AmdPdu {
            poll,
            si,
            sn: (sn % self.m()) as u32,
            so: start as u16,
            data: data[start..end].to_vec(),
        };
        Ok(Some(encode_amd(self.cfg.sn_len, &pdu)))
    }

    /// Next retransmission range, cut to fit `max_pdu` (re-segmentation, §5.3.2).
    fn pop_retx(&mut self, max_pdu: usize) -> Option<(u64, usize, usize)> {
        while let Some((sn, start, end)) = self.retx_q.pop_front() {
            let Some(e) = self.buf.get(&sn) else { continue };
            let len = e.data.len();
            let end = end.min(len);
            if start >= end {
                continue;
            }
            let si_full = match (start == 0, end == len) {
                (true, true) => 0u8,
                (true, false) => 1,
                (false, true) => 2,
                (false, false) => 3,
            };
            if end - start + self.hdr(si_full) <= max_pdu {
                return Some((sn, start, end));
            }
            let si_part = if start == 0 { 1 } else { 3 };
            let take = max_pdu - self.hdr(si_part);
            self.retx_q.push_front((sn, start + take, end));
            return Some((sn, start, start + take));
        }
        None
    }

    /// Next segment of new data (§5.2.3.1.2/3), allocating an SN when a new SDU starts.
    fn next_new_segment(&mut self, max_pdu: usize) -> Result<Option<(u64, usize, usize)>, RlcAmError> {
        if self.cur.is_none() {
            if self.sdu_queue.is_empty() || self.window_stalled() {
                return Ok(None);
            }
            let data = self.sdu_queue.pop_front().unwrap();
            self.sdu_ids.pop_front();
            let sn = self.tx_next;
            self.tx_next += 1;
            self.buf.insert(sn, TxSdu { data, retx_count: None });
            self.cur = Some((sn, 0));
        }
        let (sn, off) = self.cur.unwrap();
        let len = self.buf[&sn].data.len();
        let rem = len - off;
        let last_si = if off == 0 { 0 } else { 2 };
        let take = if rem + self.hdr(last_si) <= max_pdu {
            self.cur = None;
            rem
        } else {
            let si = if off == 0 { 1 } else { 3 };
            let t = max_pdu - self.hdr(si);
            self.cur = Some((sn, off + t));
            t
        };
        Ok(Some((sn, off, off + take)))
    }

    fn handle_status(&mut self, now: u64, bytes: &[u8]) -> Result<(), RlcAmError> {
        let _ = now;
        let st = parse_status(self.cfg.sn_len, bytes)?;
        let m = self.m();
        let base = self.tx_next_ack;
        let unwrap = |sn: u32| base + ((u64::from(sn) + m - base % m) % m);
        let ack = unwrap(st.ack_sn);
        if ack > self.tx_next {
            return Ok(()); // acknowledges something never sent
        }
        // Collect NACKed (sn, ranges); ignore entries outside [TX_Next_Ack, ACK_SN).
        let mut nacked: BTreeMap<u64, Vec<(usize, usize)>> = BTreeMap::new();
        for n in &st.nacks {
            let first = unwrap(n.sn);
            let count = u64::from(n.range.unwrap_or(1)).max(1);
            for k in 0..count {
                let sn = first + k;
                if sn >= ack {
                    break;
                }
                let (s, e) = match n.so {
                    Some((a, b)) => {
                        let s = if k == 0 { usize::from(a) } else { 0 };
                        let e = if k == count - 1 && b != 0xffff { usize::from(b) + 1 } else { usize::MAX };
                        (s, e)
                    }
                    None => (0, usize::MAX),
                };
                nacked.entry(sn).or_default().push((s, e));
            }
        }
        if self.t_poll_expiry.is_some() && ack > self.poll_sn {
            self.t_poll_expiry = None; // §5.3.3.3: (N)ACK for POLL_SN received
        }
        let acked: Vec<u64> = self.buf.range(self.tx_next_ack..ack).map(|(&k, _)| k).filter(|k| !nacked.contains_key(k)).collect();
        for sn in &acked {
            self.buf.remove(sn);
        }
        self.acked.extend(acked.iter().copied());
        self.retx_q.retain(|&(s, _, _)| !acked.contains(&s));
        for (sn, ranges) in nacked {
            self.schedule_retx(sn, &ranges);
        }
        self.tx_next_ack = self.buf.keys().next().copied().unwrap_or(self.tx_next);
        Ok(())
    }

    // ------------------------------------------------------------- receive

    /// Process a PDU from MAC (AMD or STATUS) at virtual time `now`; returns
    /// SDUs completed by it. SDUs are delivered as soon as complete (§5.2.3.2.3).
    pub fn receive(&mut self, now: u64, bytes: &[u8]) -> Result<Vec<Vec<u8>>, RlcAmError> {
        self.tick(now);
        let first = *bytes.first().ok_or(RlcAmError::InvalidPdu)?;
        if first & 0x80 == 0 {
            self.handle_status(now, bytes)?;
            return Ok(Vec::new());
        }
        let pdu = parse_amd(self.cfg.sn_len, bytes)?;
        let (m, w) = (self.m(), self.w());
        let base = self.rx_next.saturating_sub(w);
        let mut x = base - base % m + u64::from(pdu.sn);
        if x < base {
            x += m;
        }
        let mut out = Vec::new();
        let outside = x < self.rx_next || x >= self.rx_next + w || self.done.contains(&x);
        if outside {
            // §5.2.3.2.2: discard; a poll still elicits STATUS.
            if pdu.poll {
                self.status_pending = true;
            }
            return Ok(out);
        }
        let last = pdu.si == 0 || pdu.si == 2;
        let so = if pdu.si >= 2 { usize::from(pdu.so) } else { 0 };
        if so + pdu.data.len() > MAX_AM_SDU {
            return Err(RlcAmError::InvalidPdu);
        }
        // §5.2.3.2.2: byte segments received before -> discard the PDU (a poll still elicits a STATUS, 5.3.4).
        let end = so + pdu.data.len();
        if self.rx.get(&x).is_some_and(|e| e.ranges.iter().any(|&(s, en)| s <= so && end <= en)) {
            if pdu.poll {
                self.status_pending = true;
            }
            return Ok(out);
        }
        let entry = self.rx.entry(x).or_default();
        entry.insert(so, &pdu.data, last);
        if entry.complete() {
            let e = self.rx.remove(&x).unwrap();
            out.push(e.data);
            self.done.insert(x);
        }
        if x >= self.rx_next_highest {
            self.rx_next_highest = x + 1;
        }
        self.advance_after_rx(x);
        if pdu.poll {
            self.poll_pending = Some(x);
        }
        self.update_reassembly_timer(now);
        self.check_poll();
        Ok(out)
    }

    /// "at least one missing byte segment of the SDU associated with SN before the last byte of all
    /// received segments of this SDU" (TS 38.322 5.2.3.2.3): a hole, or a received range not starting at 0.
    /// Bytes missing only AFTER the last received byte do not count.
    fn missing_segments(&self, sn: u64) -> bool {
        self.rx.get(&sn).is_some_and(|e| e.ranges.len() > 1 || e.ranges.first().is_some_and(|r| r.0 > 0))
    }

    fn advance_after_rx(&mut self, _x: u64) {
        while self.done.remove(&self.rx_next) {
            self.rx_next += 1;
        }
        if self.rx_highest_status < self.rx_next {
            self.rx_highest_status = self.rx_next;
        }
        while self.done.contains(&self.rx_highest_status) {
            self.rx_highest_status += 1;
        }
        // `done` entries below RX_Next were removed above; entries between
        // RX_Next and RX_Highest_Status are kept for STATUS construction.
    }

    fn update_reassembly_timer(&mut self, now: u64) {
        let w = self.w();
        if self.t_reassembly_expiry.is_some() {
            let trig = self.rx_next_status_trigger;
            let outside = trig < self.rx_next || trig > self.rx_next + w;
            if trig <= self.rx_next
                || (trig == self.rx_next + 1 && !self.missing_segments(self.rx_next))
                || (outside && trig != self.rx_next + w)
            {
                self.t_reassembly_expiry = None;
            }
        }
        if self.t_reassembly_expiry.is_none()
            && (self.rx_next_highest > self.rx_next + 1
                || (self.rx_next_highest == self.rx_next + 1 && self.missing_segments(self.rx_next)))
        {
            self.t_reassembly_expiry = Some(now + self.cfg.t_reassembly);
            self.rx_next_status_trigger = self.rx_next_highest;
        }
    }

    /// §5.2.3.2.2: a polled STATUS is sent once SN(poll) < RX_Highest_Status
    /// (or the SN left the window); otherwise it waits for that condition.
    fn check_poll(&mut self) {
        if let Some(x) = self.poll_pending {
            if x < self.rx_highest_status || x >= self.rx_next + self.w() {
                self.status_pending = true;
                self.poll_pending = None;
            }
        }
    }

    fn build_status(&mut self, max_pdu: usize) -> Vec<u8> {
        let m = self.m();
        let mut nacks: Vec<(u64, Nack)> = Vec::new();
        let mut sn = self.rx_next;
        while sn < self.rx_highest_status {
            if let Some(e) = self.rx.get(&sn) {
                for (a, b) in e.missing() {
                    nacks.push((sn, Nack { sn: (sn % m) as u32, so: Some((a, b)), range: None }));
                }
            } else if !self.done.contains(&sn) {
                // whole SN missing: extend a run of consecutive whole-SN NACKs (NACK_range, §6.2.2.5)
                let mut run = 1u64;
                while run < 255
                    && sn + run < self.rx_highest_status
                    && !self.rx.contains_key(&(sn + run))
                    && !self.done.contains(&(sn + run))
                {
                    run += 1;
                }
                nacks.push((sn, Nack { sn: (sn % m) as u32, so: None, range: if run > 1 { Some(run as u8) } else { None } }));
                sn += run - 1;
            }
            sn += 1;
        }
        let mut ack = self.rx_highest_status;
        loop {
            let st = StatusPdu { ack_sn: (ack % m) as u32, nacks: nacks.iter().map(|(_, n)| n.clone()).collect() };
            let bytes = encode_status(self.cfg.sn_len, &st);
            if bytes.len() <= max_pdu || nacks.is_empty() {
                return bytes;
            }
            // §5.3.4: drop trailing NACKs that do not fit; ACK_SN becomes the first omitted SN.
            let (dropped_sn, _) = nacks.pop().unwrap();
            ack = dropped_sn;
        }
    }

    // --------------------------------------------------------------- timers

    /// Run all timers up to virtual time `now`.
    pub fn tick(&mut self, now: u64) {
        if self.t_prohibit_expiry.is_some_and(|e| now >= e) {
            self.t_prohibit_expiry = None;
        }
        if self.t_poll_expiry.is_some_and(|e| now >= e) {
            // §5.3.3.4: retransmit (highest-SN unacked SDU) and poll again.
            self.t_poll_expiry = None;
            if !self.buf.is_empty() && (self.tx_empty() || self.window_stalled()) {
                let (&sn, e) = self.buf.iter().next_back().unwrap();
                let len = e.data.len();
                self.schedule_retx(sn, &[(0, len)]);
            }
            self.force_poll = !self.buf.is_empty();
        }
        if self.t_reassembly_expiry.is_some_and(|e| now >= e) {
            // §5.2.3.2.4
            self.t_reassembly_expiry = None;
            let mut sn = self.rx_next_status_trigger.max(self.rx_next);
            while self.done.contains(&sn) {
                sn += 1;
            }
            self.rx_highest_status = sn.max(self.rx_highest_status);
            if self.rx_next_highest > self.rx_highest_status + 1
                || (self.rx_next_highest == self.rx_highest_status + 1 && self.missing_segments(self.rx_highest_status))
            {
                self.t_reassembly_expiry = Some(now + self.cfg.t_reassembly);
                self.rx_next_status_trigger = self.rx_next_highest;
            }
            self.status_pending = true;
            self.check_poll();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amd_header_layout_matches_38_322() {
        let p = AmdPdu { poll: true, si: 3, sn: 0x123, so: 0x0456, data: vec![7] };
        assert_eq!(encode_amd(AmSnLen::Twelve, &p), vec![0xf1, 0x23, 0x04, 0x56, 7]);
        assert_eq!(parse_amd(AmSnLen::Twelve, &[0xf1, 0x23, 0x04, 0x56, 7]).unwrap(), p);
        let q = AmdPdu { poll: false, si: 0, sn: 0x3_0001, so: 0, data: vec![1] };
        assert_eq!(encode_amd(AmSnLen::Eighteen, &q), vec![0x83, 0x00, 0x01, 1]);
    }

    #[test]
    fn status_layout_matches_38_322() {
        // ACK_SN=5, no NACK: D/C=0 CPT=000 ACK_SN(12) E1=0 R(7).
        let s = StatusPdu { ack_sn: 5, nacks: vec![] };
        assert_eq!(encode_status(AmSnLen::Twelve, &s), vec![0x00, 0x05, 0x00]);
        let s = StatusPdu {
            ack_sn: 10,
            nacks: vec![
                Nack { sn: 3, so: Some((2, 0xffff)), range: None },
                Nack { sn: 6, so: None, range: Some(2) },
            ],
        };
        for len in [AmSnLen::Twelve, AmSnLen::Eighteen] {
            assert_eq!(parse_status(len, &encode_status(len, &s)).unwrap(), s);
        }
    }

    #[test]
    fn arq_recovers_lost_pdus() {
        for len in [AmSnLen::Twelve, AmSnLen::Eighteen] {
            let mut tx = AmTx::new(len);
            let mut rx = AmRx::new(len);
            let mut got = BTreeMap::new();
            let mut n = 0u32;
            for round in 0..300u32 {
                let sdu: Vec<u8> = (0..(round % 40 + 1)).map(|i| (i + round) as u8).collect();
                for (k, pdu) in tx.send(&sdu, 16).unwrap().into_iter().enumerate() {
                    n += 1;
                    if n % 7 == 3 && k == 0 {
                        continue; // drop
                    }
                    if let Some(s) = rx.receive(&pdu).unwrap() {
                        got.insert(round, s);
                    }
                }
                if round % 10 == 9 {
                    let mut status = rx.build_status();
                    loop {
                        let retx = tx.on_status(&status, 16).unwrap();
                        if retx.is_empty() {
                            break;
                        }
                        for pdu in retx {
                            if let Some(s) = rx.receive(&pdu).unwrap() {
                                let p = parse_amd(len, &pdu).unwrap();
                                got.insert(p.sn, s);
                            }
                        }
                        status = rx.build_status();
                    }
                }
            }
            assert_eq!(tx.outstanding(), 0);
            assert_eq!(got.len(), 300);
        }
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(parse_amd(AmSnLen::Twelve, &[0x00, 0x01, 1]), Err(RlcAmError::InvalidPdu));
        assert_eq!(parse_status(AmSnLen::Twelve, &[0x80, 0, 0]), Err(RlcAmError::InvalidPdu));
        assert_eq!(parse_status(AmSnLen::Twelve, &[0x00, 0x05, 0x80]), Err(RlcAmError::InvalidPdu));
    }

    // ---- AmEntity (timers, virtual time) ---------------------------------

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 16) as u32
        }
        fn lose(&mut self, percent: u32) -> bool {
            self.next() % 100 < percent
        }
    }

    fn cfg(sn_len: AmSnLen) -> AmConfig {
        AmConfig {
            sn_len,
            t_poll_retransmit: 45,
            poll_pdu: Some(8),
            poll_byte: Some(1000),
            max_retx_threshold: 32,
            t_reassembly: 35,
            t_status_prohibit: 10,
        }
    }

    /// Two entities over a lossy, delayed channel stepped in 1 ms of virtual
    /// time. Returns (SDUs in delivery order at B, ms elapsed, STATUS PDUs seen by A).
    fn run_lossy(sn_len: AmSnLen, n_sdu: usize, loss: u32, seed: u64) -> (Vec<Vec<u8>>, u64, usize) {
        let mut a = AmEntity::new(cfg(sn_len));
        let mut b = AmEntity::new(cfg(sn_len));
        let mut rng = Rng(seed);
        let mut to_b: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut to_a: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut got = Vec::new();
        let mut statuses = 0;
        let mut sent = 0usize;
        let mut now = 0u64;
        while now < 600_000 {
            // application feeds SDUs of varying size
            while sent < n_sdu && a.unacked() < 1500 && sent < (now as usize / 2 + 8) {
                let len = 1 + (sent * 37) % 90;
                let sdu: Vec<u8> = (0..len).map(|i| (i + sent) as u8).chain((0..4).map(|k| (sent >> (8 * k)) as u8)).collect();
                a.submit(&sdu).unwrap();
                sent += 1;
            }
            for side in 0..2 {
                let (ent, q_out, q_in) = if side == 0 { (&mut a, &mut to_b, &mut to_a) } else { (&mut b, &mut to_a, &mut to_b) };
                let mut i = 0;
                while i < q_in.len() {
                    if q_in[i].0 <= now {
                        let (_, p) = q_in.remove(i);
                        if side == 0 && p[0] & 0x80 == 0 {
                            statuses += 1;
                        }
                        got.extend(ent.receive(now, &p).unwrap().into_iter().map(|s| (side, s)));
                    } else {
                        i += 1;
                    }
                }
                // one grant of 48 bytes per ms per direction
                if let Some(p) = ent.pull_pdu(now, 48).unwrap() {
                    if !rng.lose(loss) {
                        q_out.push((now + 5, p));
                    }
                }
            }
            now += 1;
            if sent == n_sdu && a.unacked() == 0 && to_b.is_empty() && to_a.is_empty() && a.next_deadline().is_none() {
                break;
            }
        }
        assert!(a.take_events().is_empty(), "no RLF expected at this loss rate");
        (got.into_iter().filter(|(s, _)| *s == 1).map(|(_, d)| d).collect(), now, statuses)
    }

    #[test]
    fn lossy_channel_am_arq_with_timers_both_sn_lengths() {
        for (sn_len, n) in [(AmSnLen::Twelve, 5000usize), (AmSnLen::Eighteen, 5000)] {
            let (got, elapsed, statuses) = run_lossy(sn_len, n, 15, 0x1234_5678_9abc_def1);
            // exactly-once delivery of every SDU (order is not guaranteed by RLC AM)
            let mut ids: Vec<usize> = got
                .iter()
                .map(|d| {
                    let l = d.len();
                    (0..4).map(|k| usize::from(d[l - 4 + k]) << (8 * k)).sum::<usize>()
                })
                .collect();
            ids.sort_unstable();
            assert_eq!(ids, (0..n).collect::<Vec<_>>(), "{sn_len:?}: every SDU exactly once");
            for d in &got {
                let id = (0..4).map(|k| usize::from(d[d.len() - 4 + k]) << (8 * k)).sum::<usize>();
                let len = 1 + (id * 37) % 90;
                assert_eq!(d.len(), len + 4);
                assert!(d[..len].iter().enumerate().all(|(i, &b)| b == (i + id) as u8), "payload intact");
            }
            assert!(statuses > 10, "STATUS reports flowed ({statuses})");
            assert!(elapsed < 600_000, "completed under virtual time");
        }
    }

    #[test]
    fn t_poll_retransmit_recovers_lost_tail_without_further_data() {
        // One SDU, its only PDU (with poll) is lost: nothing but t-PollRetransmit can recover it.
        let mut a = AmEntity::new(cfg(AmSnLen::Twelve));
        let mut b = AmEntity::new(cfg(AmSnLen::Twelve));
        a.submit(&[7; 20]).unwrap();
        let lost = a.pull_pdu(0, 64).unwrap().unwrap();
        assert!(parse_amd(AmSnLen::Twelve, &lost).unwrap().poll, "empty buffer => poll");
        assert_eq!(a.next_deadline(), Some(45));
        assert!(a.pull_pdu(44, 64).unwrap().is_none());
        let again = a.pull_pdu(45, 64).unwrap().expect("t-PollRetransmit retransmits");
        let p = parse_amd(AmSnLen::Twelve, &again).unwrap();
        assert!(p.poll && p.sn == 0 && p.data == vec![7; 20]);
        assert_eq!(b.receive(46, &again).unwrap(), vec![vec![7; 20]]);
        // B answers the poll; STATUS stops t-PollRetransmit and frees the buffer.
        let st = b.pull_pdu(46, 64).unwrap().unwrap();
        assert_eq!(parse_status(AmSnLen::Twelve, &st).unwrap(), StatusPdu { ack_sn: 1, nacks: vec![] });
        a.receive(47, &st).unwrap();
        assert_eq!(a.unacked(), 0);
        assert_eq!(a.next_deadline(), None);
    }

    #[test]
    fn t_reassembly_triggers_status_with_nack_and_status_prohibit_spaces_reports() {
        let c = AmConfig { poll_pdu: None, poll_byte: None, ..cfg(AmSnLen::Twelve) };
        let mut a = AmEntity::new(c);
        let mut b = AmEntity::new(c);
        for i in 0..4u8 {
            a.submit(&[i; 10]).unwrap();
        }
        let p: Vec<Vec<u8>> = (0..4).map(|i| a.pull_pdu(i, 64).unwrap().unwrap()).collect();
        // SN1 lost; SN0, SN2, SN3 arrive at t=0..3.
        for (t, i) in [(0, 0), (1, 2), (2, 3)] {
            assert_eq!(b.receive(t, &p[i]).unwrap().len(), 1);
        }
        assert_eq!(b.next_deadline(), Some(1 + 35), "gap started t-Reassembly at t=1");
        assert!(b.pull_pdu(30, 64).unwrap().is_none(), "no STATUS before expiry (no poll)");
        let st = b.pull_pdu(36, 64).unwrap().expect("t-Reassembly expiry => STATUS");
        assert_eq!(
            parse_status(AmSnLen::Twelve, &st).unwrap(),
            StatusPdu { ack_sn: 4, nacks: vec![Nack { sn: 1, so: None, range: None }] }
        );
        // t-StatusProhibit (10 ms): a second trigger inside the window is held back.
        let polled = {
            let mut a2 = AmEntity::new(cfg(AmSnLen::Twelve));
            a2.submit(&[9; 5]).unwrap();
            a2.pull_pdu(0, 64).unwrap().unwrap()
        };
        let mut b2 = AmEntity::new(cfg(AmSnLen::Twelve));
        b2.receive(0, &polled).unwrap();
        assert!(b2.pull_pdu(0, 64).unwrap().is_some());
        b2.receive(1, &polled).unwrap(); // duplicate with poll => status requested again
        assert!(b2.pull_pdu(5, 64).unwrap().is_none(), "prohibited");
        assert_eq!(b2.next_deadline(), Some(10));
        assert!(b2.pull_pdu(10, 64).unwrap().is_some(), "released when t-StatusProhibit expires");
        // retransmission of SN1 as requested
        a.receive(37, &st).unwrap();
        let r = a.pull_pdu(37, 64).unwrap().unwrap();
        assert_eq!(parse_amd(AmSnLen::Twelve, &r).unwrap().sn, 1);
    }

    #[test]
    fn max_retx_threshold_raises_rlf_event_after_threshold_retransmissions() {
        let c = AmConfig { max_retx_threshold: 4, ..cfg(AmSnLen::Twelve) };
        let mut a = AmEntity::new(c);
        a.submit(&[1; 10]).unwrap();
        let mut now = 0;
        let mut tx_count = 0;
        let mut rlf_at = None;
        // peer never answers
        while now < 10_000 && rlf_at.is_none() {
            if a.pull_pdu(now, 64).unwrap().is_some() {
                tx_count += 1;
            }
            if let Some(AmEvent::MaxRetxReached { sn }) = a.take_events().first().copied() {
                assert_eq!(sn, 0);
                rlf_at = Some(now);
            }
            now += 1;
        }
        // first transmission + RETX_COUNT 0 (first retx) .. 4 (= maxRetxThreshold): 1 + 5 PDUs.
        assert_eq!(tx_count, 6);
        assert_eq!(rlf_at, Some(5 * 45));
    }

    /// TS 38.322 V19.3.0 5.3.2: RETX_COUNT is incremented unless THE SEGMENT is already pending; a second
    /// STATUS NACKing a different byte range of the same SN before the first retransmission was sent counts.
    #[test]
    fn retx_count_increments_for_a_different_segment_but_not_for_a_pending_one() {
        let c = AmConfig { max_retx_threshold: 1, poll_pdu: None, poll_byte: None, ..cfg(AmSnLen::Twelve) };
        let mut a = AmEntity::new(c);
        a.submit(&[7; 40]).unwrap();
        a.pull_pdu(0, 64).unwrap().unwrap();
        let nack = |lo: u16, hi: u16| encode_status(AmSnLen::Twelve, &StatusPdu { ack_sn: 1, nacks: vec![Nack { sn: 0, so: Some((lo, hi)), range: None }] });
        a.receive(1, &nack(0, 9)).unwrap();
        assert!(a.take_events().is_empty(), "first consideration sets RETX_COUNT = 0");
        a.receive(2, &nack(0, 9)).unwrap();
        assert!(a.take_events().is_empty(), "same segment still pending: no increment");
        a.receive(3, &nack(20, 29)).unwrap();
        assert_eq!(a.take_events(), vec![AmEvent::MaxRetxReached { sn: 0 }], "other segment not pending: RETX_COUNT 1 = maxRetxThreshold");
    }

    /// 5.2.3.2.3: t-Reassembly is only started when a byte segment is missing BEFORE the last received byte.
    #[test]
    fn t_reassembly_ignores_missing_tail_but_not_missing_head_or_hole() {
        let c = AmConfig { poll_pdu: None, poll_byte: None, ..cfg(AmSnLen::Twelve) };
        let mut a = AmEntity::new(c);
        a.submit(&[5; 60]).unwrap();
        let mut segs = Vec::new();
        while let Some(p) = a.pull_pdu(0, 24).unwrap() {
            segs.push(p);
        }
        assert!(segs.len() >= 3, "SDU split into several segments");
        let mut head_only = AmEntity::new(c);
        head_only.receive(0, &segs[0]).unwrap();
        assert_eq!(head_only.next_deadline(), None, "only the head received: nothing missing before the last received byte");
        let mut tail_only = AmEntity::new(c);
        tail_only.receive(0, &segs[2]).unwrap();
        assert_eq!(tail_only.next_deadline(), Some(35), "head missing before the last received byte");
        let mut hole = AmEntity::new(c);
        hole.receive(0, &segs[0]).unwrap();
        hole.receive(1, &segs[2]).unwrap();
        assert_eq!(hole.next_deadline(), Some(1 + 35), "hole in the middle");
        // a duplicate segment is discarded, and a poll on it still elicits a STATUS (5.2.3.2.2, 5.3.4)
        let mut dup = AmEntity::new(c);
        dup.receive(0, &segs[0]).unwrap();
        let mut polled = segs[0].clone();
        polled[0] |= 0x40;
        dup.receive(1, &polled).unwrap();
        assert!(dup.pull_pdu(2, 64).unwrap().is_some(), "poll on a discarded duplicate triggers a STATUS");
    }

    #[test]
    fn nack_segments_resegment_and_nack_range() {
        let mut a = AmEntity::new(cfg(AmSnLen::Eighteen));
        a.submit(&[0xaa; 40]).unwrap();
        for i in 1..6u8 {
            a.submit(&[i; 5]).unwrap();
        }
        // grant of 14 bytes: SN0 goes out as 4 segments (hdr 3/5).
        let mut pdus = Vec::new();
        while let Some(p) = a.pull_pdu(0, 14).unwrap() {
            pdus.push(p);
        }
        assert_eq!(a.unacked(), 6);
        // STATUS: ACK_SN=6, NACK SN0 bytes 10..=19 and 20..=0xFFFF, NACK SN2 range 3 (SN2-4).
        let st = StatusPdu {
            ack_sn: 6,
            nacks: vec![
                Nack { sn: 0, so: Some((10, 19)), range: None },
                Nack { sn: 0, so: Some((30, 0xffff)), range: None },
                Nack { sn: 2, so: None, range: Some(3) },
            ],
        };
        a.receive(100, &encode_status(AmSnLen::Eighteen, &st)).unwrap();
        assert_eq!(a.unacked(), 4, "SN1 and SN5 acknowledged");
        let mut b = AmEntity::new(cfg(AmSnLen::Eighteen));
        let mut covered = Vec::new();
        while let Some(p) = a.pull_pdu(100, 12).unwrap() {
            let d = parse_amd(AmSnLen::Eighteen, &p).unwrap();
            covered.push((d.sn, d.so, d.data.len()));
            let _ = b.receive(100, &p);
        }
        // SN0: 10..20 (10 bytes, re-segmented to fit 12-byte grants) and 30..40; SN2,3,4 whole.
        let sn0: usize = covered.iter().filter(|c| c.0 == 0).map(|c| c.2).sum();
        assert_eq!(sn0, 20);
        assert!(covered.iter().filter(|c| c.0 == 0).all(|c| (10..20).contains(&c.1) || (30..40).contains(&c.1)));
        for sn in 2..5 {
            assert!(covered.iter().any(|c| c.0 == sn && c.1 == 0 && c.2 == 5));
        }
    }

    #[test]
    fn status_truncation_sets_ack_to_first_omitted_sn() {
        let c = AmConfig { poll_pdu: None, poll_byte: None, ..cfg(AmSnLen::Twelve) };
        let mut a = AmEntity::new(c);
        let mut b = AmEntity::new(c);
        for i in 0..40u8 {
            a.submit(&[i; 4]).unwrap();
        }
        let pdus: Vec<Vec<u8>> = (0..40).map(|_| a.pull_pdu(0, 32).unwrap().unwrap()).collect();
        for i in (0..40).step_by(2) {
            b.receive(1, &pdus[i]).unwrap(); // odd SNs missing -> 20 separate NACKs
        }
        b.tick(1 + 35);
        let st = b.pull_pdu(36, 8).unwrap().unwrap();
        assert!(st.len() <= 8);
        let s = parse_status(AmSnLen::Twelve, &st).unwrap();
        let last = s.nacks.last().unwrap().sn;
        assert!(s.ack_sn > last, "ACK_SN beyond reported NACKs");
        assert!(s.ack_sn < 39, "truncated: {s:?}");
    }

    #[test]
    fn sn_wrap_and_window_stall() {
        for len in [AmSnLen::Twelve, AmSnLen::Eighteen] {
            let mut a = AmEntity::new(cfg(len));
            let w = len.window() as usize;
            for _ in 0..w + 5 {
                a.submit(&[1]).unwrap();
            }
            let mut n = 0;
            while a.pull_pdu(0, 16).unwrap().is_some() {
                n += 1;
            }
            assert_eq!(n, w, "{len:?}: window stalls after AM_Window_Size SDUs");
        }
    }

    #[test]
    fn entity_rejects_malformed() {
        let mut a = AmEntity::new(cfg(AmSnLen::Twelve));
        assert_eq!(a.receive(0, &[]), Err(RlcAmError::InvalidPdu));
        assert_eq!(a.receive(0, &[0x80]), Err(RlcAmError::InvalidPdu));
        assert_eq!(a.receive(0, &[0x08, 0x00]), Err(RlcAmError::InvalidPdu)); // control, CPT != 0
        assert_eq!(a.submit(&[]), Err(RlcAmError::EmptySdu));
        assert_eq!(a.pull_pdu(0, 2), Err(RlcAmError::PduTooSmall));
        // STATUS acknowledging unsent SNs is ignored, not applied.
        a.submit(&[1; 4]).unwrap();
        let _ = a.pull_pdu(0, 64).unwrap();
        a.receive(1, &encode_status(AmSnLen::Twelve, &StatusPdu { ack_sn: 100, nacks: vec![] })).unwrap();
        assert_eq!(a.unacked(), 1);
    }
}
