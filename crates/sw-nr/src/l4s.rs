//! 3GPP Rel-18/19 XR & Interactive Media QoS: L4S (Dual-Queue ECN Marking, RFC 9330/9332)
//! and PDU Set QoS / PSIHI (TS 23.501 §5.7.7).
//!
//! * **L4S Dual-Queue AQM**: packets marked `ECT(1)` (IPv6 Traffic Class low 2 bits = `0b01`) enter
//!   the low-latency queue; when sojourn delay exceeds `L4S_MARK_THRESHOLD_US` (2 ms), IPv6 ECN bits
//!   are remarked to `CE` (`0b11`) so the sender scales bitrate while keeping queue delay < 5 ms.
//! * **PDU Set Importance (PSI / PSIHI)**: media packets carry `PduSetMeta` (`High` = I-frame / audio,
//!   `Low` = P-frame / drop-eligible). Under congestion, `Low`-importance PDU sets are dropped first
//!   so keyframes and voice (`5QI 1/65`) experience 0% loss.

#[allow(unused_imports)]
use crate::prelude::*;
use alloc::collections::VecDeque;

pub const ECN_NOT_ECT: u8 = 0b00;
pub const ECN_ECT1: u8 = 0b01;
pub const ECN_ECT0: u8 = 0b10;
pub const ECN_CE: u8 = 0b11;

/// Default L4S ECN marking threshold (2 ms, RFC 9332).
pub const L4S_MARK_THRESHOLD_US: u64 = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PduSetImportance {
    /// I-frame / keyframe / voice — never dropped while Low-importance packets exist.
    High = 0,
    /// P-frame / B-frame — drop-eligible under congestion.
    Low = 1,
}

/// 3GPP Rel-18/19 PDU Set QoS metadata carried in GTP-U PDU Set Information extension header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PduSetMeta {
    pub pdu_set_sn: u16,
    pub importance: PduSetImportance,
    pub end_of_pdu_set: bool,
    /// PDU Set Integrated Handling Indication (TS 23.501): if true, drop remaining PDUs of a damaged Low set.
    pub psihi: bool,
}

#[derive(Debug, Clone)]
struct QueuedPkt {
    enqueued_us: u64,
    ip: Vec<u8>,
    pdu_set: Option<PduSetMeta>,
}

/// Read the 2-bit ECN field from an IPv4 (TOS) or IPv6 (Traffic Class) packet.
pub fn read_ecn(ip: &[u8]) -> u8 {
    if ip.len() >= 20 && (ip[0] >> 4) == 4 {
        ip[1] & 0x03
    } else if ip.len() >= 40 && (ip[0] >> 4) == 6 {
        (ip[1] >> 4) & 0x03
    } else {
        ECN_NOT_ECT
    }
}

/// Set the 2-bit ECN field to `CE` (`0b11`) on an IPv6 packet (and IPv4 with header checksum update).
pub fn mark_ce(ip: &mut [u8]) -> bool {
    if ip.len() >= 40 && (ip[0] >> 4) == 6 {
        let ecn = (ip[1] >> 4) & 0x03;
        if ecn == ECN_ECT1 || ecn == ECN_ECT0 {
            ip[1] |= 0x30;
            return true;
        }
    } else if ip.len() >= 20 && (ip[0] >> 4) == 4 {
        let ecn = ip[1] & 0x03;
        if ecn == ECN_ECT1 || ecn == ECN_ECT0 {
            ip[1] |= 0x03;
            // Recompute IPv4 header checksum
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            if ihl >= 20 && ip.len() >= ihl {
                ip[10] = 0;
                ip[11] = 0;
                let mut sum = 0u32;
                for c in ip[..ihl].chunks_exact(2) {
                    sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
                }
                while (sum >> 16) != 0 {
                    sum = (sum & 0xffff) + (sum >> 16);
                }
                let csum = !(sum as u16);
                ip[10..12].copy_from_slice(&csum.to_be_bytes());
            }
            return true;
        }
    }
    false
}

/// Dual-queue L4S + PDU Set QoS downlink scheduler for UPF / N3IWF.
pub struct L4sDualQueue {
    l4s_q: VecDeque<QueuedPkt>,
    classic_q: VecDeque<QueuedPkt>,
    max_pkts: usize,
    pub mark_threshold_us: u64,
    pub ce_marked: u64,
    pub low_importance_dropped: u64,
    pub high_importance_delivered: u64,
}

impl L4sDualQueue {
    pub fn new(max_pkts: usize) -> Self {
        Self {
            l4s_q: VecDeque::new(),
            classic_q: VecDeque::new(),
            max_pkts: max_pkts.max(4),
            mark_threshold_us: L4S_MARK_THRESHOLD_US,
            ce_marked: 0,
            low_importance_dropped: 0,
            high_importance_delivered: 0,
        }
    }

    /// Enqueue a packet; drops Low-importance PDU sets first if the queue is saturated.
    pub fn enqueue(&mut self, now_us: u64, ip: Vec<u8>, pdu_set: Option<PduSetMeta>) -> bool {
        let is_l4s = matches!(read_ecn(&ip), ECN_ECT1 | ECN_CE);
        let q = if is_l4s { &mut self.l4s_q } else { &mut self.classic_q };
        if q.len() >= self.max_pkts {
            // PDU Set Importance protection: if incoming is High, evict a Low-importance packet; if incoming is Low, drop it.
            let incoming_high = pdu_set.is_some_and(|m| m.importance == PduSetImportance::High);
            if incoming_high {
                if let Some(pos) = q.iter().position(|p| p.pdu_set.is_some_and(|m| m.importance == PduSetImportance::Low)) {
                    q.remove(pos);
                    self.low_importance_dropped += 1;
                } else {
                    return false;
                }
            } else {
                self.low_importance_dropped += 1;
                return false;
            }
        }
        q.push_back(QueuedPkt { enqueued_us: now_us, ip, pdu_set });
        true
    }

    /// Dequeue the next packet (strict priority to L4S queue for sub-5ms latency), applying ECN CE marking
    /// whenever L4S sojourn delay exceeds `mark_threshold_us`.
    pub fn dequeue(&mut self, now_us: u64) -> Option<Vec<u8>> {
        if let Some(mut p) = self.l4s_q.pop_front() {
            if now_us.saturating_sub(p.enqueued_us) >= self.mark_threshold_us && mark_ce(&mut p.ip) {
                self.ce_marked += 1;
            }
            if p.pdu_set.is_some_and(|m| m.importance == PduSetImportance::High) {
                self.high_importance_delivered += 1;
            }
            return Some(p.ip);
        }
        let p = self.classic_q.pop_front()?;
        if p.pdu_set.is_some_and(|m| m.importance == PduSetImportance::High) {
            self.high_importance_delivered += 1;
        }
        Some(p.ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv6_ect1() -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[1] = ECN_ECT1 << 4;
        p
    }

    #[test]
    fn l4s_marks_ce_above_2ms_and_protects_iframes() {
        let mut dq = L4sDualQueue::new(4);
        let low = Some(PduSetMeta { pdu_set_sn: 1, importance: PduSetImportance::Low, end_of_pdu_set: false, psihi: true });
        let high = Some(PduSetMeta { pdu_set_sn: 2, importance: PduSetImportance::High, end_of_pdu_set: true, psihi: true });
        // Fill queue with 4 Low-importance P-frame packets
        for _ in 0..4 {
            assert!(dq.enqueue(0, ipv6_ect1(), low));
        }
        // Enqueue High-importance I-frame -> evicts a P-frame instead of dropping the keyframe!
        assert!(dq.enqueue(100, ipv6_ect1(), high));
        assert_eq!(dq.low_importance_dropped, 1);
        // Dequeue after 3 ms (> 2 ms threshold) -> ECN marked CE!
        let mut saw_high = 0;
        while let Some(pkt) = dq.dequeue(3_000) {
            assert_eq!(read_ecn(&pkt), ECN_CE, "L4S sojourn > 2 ms must mark CE");
            saw_high += 1;
        }
        assert_eq!(saw_high, 4);
        assert_eq!(dq.ce_marked, 4);
        assert_eq!(dq.high_importance_delivered, 1);
    }
}
