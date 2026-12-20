//! RLC Unacknowledged Mode data PDUs and SDU segmentation/reassembly.
//!
//! Follows TS 38.322 §5.2.3 (UM) and §6.2.2.3 (UMD PDU). Header layout: SI
//! (2 bits: 00 complete, 01 first, 10 last, 11 middle), then, unless SI is 00,
//! a 6- or 12-bit SN and, for last/middle segments, a 16-bit segment offset.
//! The receiver implements the reassembly window and t-Reassembly (§5.2.2.2) under
//! caller-supplied virtual time; the TM entity (§5.2.1) is `RlcTm` at the end of this file and AM lives in `rlc_am`.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RlcUmError {
    EmptySdu,
    PduTooSmall,
    InvalidPdu,
    SnOutOfRange(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SnLen {
    Six,
    Twelve,
}

impl SnLen {
    fn modulus(self) -> u16 {
        match self {
            SnLen::Six => 64,
            SnLen::Twelve => 4096,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
enum Si {
    Complete = 0,
    First = 1,
    Last = 2,
    Middle = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UmdPdu {
    pub sn: Option<u16>,
    pub segment_offset: u16,
    pub complete: bool,
    pub first: bool,
    pub last: bool,
    pub data: Vec<u8>,
}

fn header_len(si: Si, sn_len: SnLen) -> usize {
    match (si, sn_len) {
        (Si::Complete, _) => 1,
        (Si::First, SnLen::Six) => 1,
        (Si::First, SnLen::Twelve) => 2,
        (_, SnLen::Six) => 3,
        (_, SnLen::Twelve) => 4,
    }
}

fn encode_pdu(si: Si, sn_len: SnLen, sn: u16, so: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(header_len(si, sn_len) + data.len());
    let si_bits = (si as u8) << 6;
    match (si, sn_len) {
        (Si::Complete, _) => out.push(si_bits),
        (_, SnLen::Six) => out.push(si_bits | (sn as u8 & 0x3f)),
        (_, SnLen::Twelve) => {
            out.push(si_bits | ((sn >> 8) as u8 & 0x0f));
            out.push(sn as u8);
        }
    }
    if matches!(si, Si::Last | Si::Middle) {
        out.extend_from_slice(&so.to_be_bytes());
    }
    out.extend_from_slice(data);
    out
}

/// Transmitting UM entity: segments each SDU to fit the granted PDU size.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UmTx {
    sn_len: SnLen,
    next_sn: u16,
}

impl UmTx {
    pub fn new(sn_len: SnLen) -> Self {
        Self { sn_len, next_sn: 0 }
    }

    /// Build the PDUs for one SDU; each is at most `max_pdu` bytes. An SDU
    /// that fits whole is sent with SI=00 and consumes no SN (§5.2.3.1.1).
    pub fn segment(&mut self, sdu: &[u8], max_pdu: usize) -> Result<Vec<Vec<u8>>, RlcUmError> {
        if sdu.is_empty() {
            return Err(RlcUmError::EmptySdu);
        }
        if sdu.len() + 1 <= max_pdu {
            return Ok(vec![encode_pdu(Si::Complete, self.sn_len, 0, 0, sdu)]);
        }
        let sn = self.next_sn;
        self.next_sn = (self.next_sn + 1) % self.sn_len.modulus();
        let mut pdus = Vec::new();
        let mut offset = 0usize;
        while offset < sdu.len() {
            let remaining = sdu.len() - offset;
            let first = offset == 0;
            // Try as the final segment first.
            let last_hdr = header_len(Si::Last, self.sn_len);
            let (si, take) = if !first && remaining + last_hdr <= max_pdu {
                (Si::Last, remaining)
            } else {
                let si = if first { Si::First } else { Si::Middle };
                let hdr = header_len(si, self.sn_len);
                if max_pdu <= hdr {
                    return Err(RlcUmError::PduTooSmall);
                }
                (si, (max_pdu - hdr).min(remaining))
            };
            pdus.push(encode_pdu(si, self.sn_len, sn, offset as u16, &sdu[offset..offset + take]));
            offset += take;
        }
        Ok(pdus)
    }
}

pub fn parse_umd(pdu: &[u8], sn_len: SnLen) -> Result<UmdPdu, RlcUmError> {
    let b0 = *pdu.first().ok_or(RlcUmError::InvalidPdu)?;
    let si = match b0 >> 6 {
        0 => Si::Complete,
        1 => Si::First,
        2 => Si::Last,
        _ => Si::Middle,
    };
    let hl = header_len(si, sn_len);
    if pdu.len() <= hl {
        return Err(RlcUmError::InvalidPdu);
    }
    let sn = match (si, sn_len) {
        (Si::Complete, _) => {
            if b0 & 0x3f != 0 {
                return Err(RlcUmError::InvalidPdu); // reserved bits
            }
            None
        }
        (_, SnLen::Six) => Some(u16::from(b0 & 0x3f)),
        (_, SnLen::Twelve) => {
            if b0 & 0x30 != 0 {
                return Err(RlcUmError::InvalidPdu);
            }
            Some((u16::from(b0 & 0x0f) << 8) | u16::from(pdu[1]))
        }
    };
    let segment_offset = if matches!(si, Si::Last | Si::Middle) {
        u16::from_be_bytes([pdu[hl - 2], pdu[hl - 1]])
    } else {
        0
    };
    Ok(UmdPdu {
        sn,
        segment_offset,
        complete: si == Si::Complete,
        first: si == Si::First,
        last: si == Si::Last,
        data: pdu[hl..].to_vec(),
    })
}

/// Receiving UM entity (TS 38.322 §5.2.2.2): reassembles segments by SN
/// inside the reassembly window and, when `t-Reassembly` is configured,
/// discards SDUs whose missing segments do not arrive in time.
///
/// SNs are tracked as unwrapped 64-bit counters internally, so the window
/// comparisons of the spec (RX_Next_Reassembly, RX_Timer_Trigger,
/// RX_Next_Highest) are plain integer comparisons. Time is virtual: callers
/// pass a monotonic `now` in milliseconds to `receive_at`/`tick`.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UmRx {
    sn_len: SnLen,
    partial: BTreeMap<u64, Partial>,
    done: BTreeSet<u64>,
    next_reassembly: u64,
    timer_trigger: u64,
    next_highest: u64,
    t_reassembly_ms: Option<u64>,
    timer_expiry: Option<u64>,
    discarded: u32,
}

#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Partial {
    segments: BTreeMap<u16, Vec<u8>>,
    total_len: Option<usize>,
}

impl UmRx {
    /// No t-Reassembly (infinity): partial SDUs leave only when the
    /// reassembly window slides past them.
    pub fn new(sn_len: SnLen) -> Self {
        Self {
            sn_len,
            partial: BTreeMap::new(),
            done: BTreeSet::new(),
            next_reassembly: 0,
            timer_trigger: 0,
            next_highest: 0,
            t_reassembly_ms: None,
            timer_expiry: None,
            discarded: 0,
        }
    }

    /// Configure t-Reassembly (TS 38.331 `t-Reassembly` ms value).
    pub fn with_t_reassembly(mut self, ms: u64) -> Self {
        self.t_reassembly_ms = Some(ms);
        self
    }

    fn window(&self) -> u64 {
        u64::from(self.sn_len.modulus()) / 2
    }

    /// Unwrap `sn` to the counter value in [RX_Next_Highest - W, RX_Next_Highest + W).
    fn unwrap_sn(&self, sn: u16) -> u64 {
        let m = u64::from(self.sn_len.modulus());
        let base = self.next_highest.saturating_sub(self.window());
        let mut a = base - base % m + u64::from(sn);
        if a < base {
            a += m;
        }
        a
    }

    /// Number of SDUs given up on (window slide or t-Reassembly expiry).
    pub fn discarded(&self) -> u32 {
        self.discarded
    }

    /// Virtual time at which t-Reassembly expires, if running.
    pub fn next_deadline(&self) -> Option<u64> {
        self.timer_expiry
    }

    fn purge_below(&mut self, lower: u64) {
        let stale: Vec<u64> = self.partial.range(..lower).map(|(&k, _)| k).collect();
        for k in stale {
            self.partial.remove(&k);
            self.discarded += 1;
        }
        self.done = self.done.split_off(&lower);
    }

    fn missing_segments(&self, sn: u64) -> bool {
        self.partial.contains_key(&sn)
    }

    fn maybe_start_timer(&mut self, now: u64) {
        let Some(ms) = self.t_reassembly_ms else { return };
        if self.timer_expiry.is_none()
            && (self.next_highest > self.next_reassembly + 1
                || (self.next_highest == self.next_reassembly + 1 && self.missing_segments(self.next_reassembly)))
        {
            self.timer_expiry = Some(now + ms);
            self.timer_trigger = self.next_highest;
        }
    }

    fn update_timer(&mut self, now: u64) {
        if self.timer_expiry.is_some() {
            let lower = self.next_highest.saturating_sub(self.window());
            let outside = self.timer_trigger < lower || self.timer_trigger > self.next_highest;
            if self.timer_trigger <= self.next_reassembly
                || (outside && self.timer_trigger != self.next_highest)
                || (self.next_highest == self.next_reassembly + 1 && !self.missing_segments(self.next_reassembly))
            {
                self.timer_expiry = None;
            }
        }
        self.maybe_start_timer(now);
    }

    /// Advance virtual time: handle t-Reassembly expiry (§5.2.2.2.4).
    pub fn tick(&mut self, now: u64) {
        if self.timer_expiry.is_some_and(|e| now >= e) {
            self.timer_expiry = None;
            let mut sn = self.timer_trigger.max(self.next_reassembly);
            while self.done.contains(&sn) {
                sn += 1;
            }
            self.next_reassembly = sn;
            self.purge_below(sn);
            self.maybe_start_timer(now);
        }
    }

    /// Legacy untimed entry point (virtual time 0).
    pub fn receive(&mut self, pdu: &[u8]) -> Result<Option<Vec<u8>>, RlcUmError> {
        self.receive_at(0, pdu)
    }

    /// Process one PDU at virtual time `now`; returns a complete SDU when
    /// one becomes available.
    pub fn receive_at(&mut self, now: u64, pdu: &[u8]) -> Result<Option<Vec<u8>>, RlcUmError> {
        self.tick(now);
        let p = parse_umd(pdu, self.sn_len)?;
        if p.complete {
            return Ok(Some(p.data));
        }
        let sn = p.sn.ok_or(RlcUmError::InvalidPdu)?;
        let x = self.unwrap_sn(sn);
        // §5.2.2.2.2: already passed (or reassembled) -> discard.
        if x < self.next_reassembly || self.done.contains(&x) {
            return Ok(None);
        }
        let entry = self.partial.entry(x).or_default();
        if p.last {
            entry.total_len = Some(usize::from(p.segment_offset) + p.data.len());
        }
        entry.segments.insert(p.segment_offset, p.data);
        let mut sdu = None;
        if let Some(total) = entry.total_len {
            let mut next = 0usize;
            let mut contiguous = true;
            for (&off, d) in &entry.segments {
                if usize::from(off) != next {
                    contiguous = false;
                    break;
                }
                next += d.len();
            }
            if contiguous && next == total {
                let done = self.partial.remove(&x).unwrap();
                let mut out = Vec::with_capacity(total);
                for d in done.segments.into_values() {
                    out.extend(d);
                }
                self.done.insert(x);
                sdu = Some(out);
            }
        }
        if x >= self.next_highest {
            self.next_highest = x + 1;
            let lower = self.next_highest.saturating_sub(self.window());
            if self.next_reassembly < lower {
                self.next_reassembly = lower;
            }
            self.purge_below(lower);
        }
        while self.done.remove(&self.next_reassembly) {
            self.next_reassembly += 1;
        }
        self.update_timer(now);
        Ok(sdu)
    }
}

/// Transparent Mode entity (TS 38.322 §5.2.1, §6.2.2.1): no header, no
/// segmentation, no state. Used for BCCH/PCCH/CCCH; a TMD PDU is the SDU.
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RlcTm;

impl RlcTm {
    /// TM never segments: an SDU larger than the grant is an error (the
    /// upper layer must have sized it, e.g. SIB1/RRCSetup).
    pub fn transmit(&self, sdu: &[u8], max_pdu: usize) -> Result<Vec<u8>, RlcUmError> {
        if sdu.is_empty() {
            return Err(RlcUmError::EmptySdu);
        }
        if sdu.len() > max_pdu {
            return Err(RlcUmError::PduTooSmall);
        }
        Ok(sdu.to_vec())
    }

    pub fn receive(&self, pdu: &[u8]) -> Result<Vec<u8>, RlcUmError> {
        if pdu.is_empty() {
            return Err(RlcUmError::InvalidPdu);
        }
        Ok(pdu.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_sdu_has_one_byte_header_and_no_sn() {
        let mut tx = UmTx::new(SnLen::Twelve);
        let pdus = tx.segment(&[1, 2, 3], 10).unwrap();
        assert_eq!(pdus, vec![vec![0x00, 1, 2, 3]]);
        let mut rx = UmRx::new(SnLen::Twelve);
        assert_eq!(rx.receive(&pdus[0]).unwrap(), Some(vec![1, 2, 3]));
    }

    #[test]
    fn segmented_sdu_headers_match_38_322_layout() {
        let mut tx = UmTx::new(SnLen::Twelve);
        let sdu: Vec<u8> = (0..10).collect();
        let pdus = tx.segment(&sdu, 6).unwrap();
        // First: SI=01, SN=0 (2-byte header) + 4 bytes.
        assert_eq!(pdus[0], vec![0x40, 0x00, 0, 1, 2, 3]);
        // Middle: SI=11, SN=0, SO=4 (4-byte header) + 2 bytes.
        assert_eq!(pdus[1], vec![0xc0, 0x00, 0x00, 0x04, 4, 5]);
        // Another middle (SO=6), then Last: SI=10, SN=0, SO=8.
        assert_eq!(pdus[2], vec![0xc0, 0x00, 0x00, 0x06, 6, 7]);
        assert_eq!(pdus[3], vec![0x80, 0x00, 0x00, 0x08, 8, 9]);
        assert!(pdus.iter().all(|p| p.len() <= 6));
    }

    #[test]
    fn reassembles_out_of_order_segments_and_wraps_sn() {
        for sn_len in [SnLen::Six, SnLen::Twelve] {
            let mut tx = UmTx::new(sn_len);
            let mut rx = UmRx::new(sn_len);
            for round in 0..70u16 {
                let sdu: Vec<u8> = (0..37).map(|i| (i as u16 + round) as u8).collect();
                let mut pdus = tx.segment(&sdu, 9).unwrap();
                pdus.reverse();
                let mut out = None;
                for p in &pdus {
                    if let Some(s) = rx.receive(p).unwrap() {
                        out = Some(s);
                    }
                }
                assert_eq!(out, Some(sdu));
            }
        }
    }

    #[test]
    fn rejects_bad_pdus() {
        assert_eq!(parse_umd(&[], SnLen::Six), Err(RlcUmError::InvalidPdu));
        assert_eq!(parse_umd(&[0x01, 9], SnLen::Six), Err(RlcUmError::InvalidPdu));
        assert_eq!(parse_umd(&[0x40, 0x00], SnLen::Twelve), Err(RlcUmError::InvalidPdu));
        assert_eq!(UmTx::new(SnLen::Six).segment(&[], 8), Err(RlcUmError::EmptySdu));
        assert_eq!(UmTx::new(SnLen::Six).segment(&[1; 9], 1), Err(RlcUmError::PduTooSmall));
    }

    #[test]
    fn tm_is_transparent() {
        let tm = RlcTm;
        assert_eq!(tm.transmit(&[1, 2, 3], 3).unwrap(), vec![1, 2, 3]);
        assert_eq!(tm.transmit(&[1, 2, 3], 2), Err(RlcUmError::PduTooSmall));
        assert_eq!(tm.transmit(&[], 2), Err(RlcUmError::EmptySdu));
        assert_eq!(tm.receive(&[9, 8]).unwrap(), vec![9, 8]);
        assert_eq!(tm.receive(&[]), Err(RlcUmError::InvalidPdu));
    }

    /// Virtual-time loss test: one segment of every 5th SDU is lost; t-Reassembly
    /// must discard the stub, deliver every intact SDU, and never deliver a
    /// corrupted one. Runs for both SN lengths across several SN wraps.
    #[test]
    fn t_reassembly_discards_incomplete_sdus_under_loss() {
        for sn_len in [SnLen::Six, SnLen::Twelve] {
            let mut tx = UmTx::new(sn_len);
            let mut rx = UmRx::new(sn_len).with_t_reassembly(50);
            let mut now = 0u64;
            let mut delivered = Vec::new();
            let mut expect = Vec::new();
            for round in 0..600u32 {
                now += 10;
                let sdu: Vec<u8> = (0..30).map(|i| (i as u32 + round) as u8).collect();
                let pdus = tx.segment(&sdu, 9).unwrap();
                let lose = if round % 5 == 2 { Some(1 + (round as usize / 5) % (pdus.len() - 2)) } else { None };
                if lose.is_none() {
                    expect.push(sdu.clone());
                }
                for (k, p) in pdus.iter().enumerate() {
                    if Some(k) == lose {
                        continue;
                    }
                    if let Some(s) = rx.receive_at(now, p).unwrap() {
                        delivered.push(s);
                    }
                }
            }
            rx.tick(now + 1000);
            assert_eq!(delivered, expect, "{sn_len:?}");
            assert_eq!(rx.discarded(), 120, "{sn_len:?}: every lossy SDU discarded exactly once");
            assert!(rx.next_deadline().is_none());
        }
    }

    #[test]
    fn t_reassembly_expiry_is_time_driven() {
        let mut tx = UmTx::new(SnLen::Twelve);
        let mut rx = UmRx::new(SnLen::Twelve).with_t_reassembly(30);
        let a = tx.segment(&[1; 20], 8).unwrap(); // SN0
        let b = tx.segment(&[2; 20], 8).unwrap(); // SN1
        rx.receive_at(0, &a[0]).unwrap();
        // RX_Next_Highest == RX_Next_Reassembly+1 with SN0 incomplete starts t-Reassembly.
        assert_eq!(rx.next_deadline(), Some(30));
        // SN1 completes meanwhile (delivered out of order), SN0's tail never arrives.
        let mut got = 0;
        for p in &b {
            got += usize::from(rx.receive_at(20, p).unwrap().is_some());
        }
        assert_eq!(got, 1);
        rx.tick(29);
        assert_eq!(rx.discarded(), 0);
        rx.tick(30);
        assert_eq!(rx.discarded(), 1);
        // A late segment of SN0 is now behind RX_Next_Reassembly: ignored.
        assert_eq!(rx.receive_at(40, a.last().unwrap()).unwrap(), None);
    }
}
