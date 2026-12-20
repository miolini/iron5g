//! 3GPP 5GS as a TSN Bridge (TS 23.501 §5.28, CORE-013):
//! * **DS-TT** (Device-Side TSN Translator) & **NW-TT** (Network-Side TSN Translator)
//! * IEEE 802.1AS **gPTP** residence-time correction (`correctionField += egress_ns - ingress_ns`)
//! * TSN Bridge Management Information (port IDs, MACs, 802.1Qbv time-aware shaper gate schedule).

#[allow(unused_imports)]
use crate::prelude::*;

/// Simplified IEEE 802.1AS gPTP Sync/Follow_Up message crossing the 5GS TSN bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptpMessage {
    pub msg_type: u8,
    pub sequence_id: u16,
    /// Scaled nanoseconds (`ns << 16`, IEEE 802.1AS §11.4.2.7).
    pub correction_field_scaled: u64,
    pub origin_timestamp_ns: u64,
}

impl GptpMessage {
    pub fn sync(sequence_id: u16, origin_timestamp_ns: u64) -> Self {
        Self { msg_type: 0x00, sequence_id, correction_field_scaled: 0, origin_timestamp_ns }
    }

    pub fn correction_ns(&self) -> u64 {
        self.correction_field_scaled >> 16
    }
}

/// 802.1Qbv Time-Aware Shaper gate entry for deterministic URLLC / TSN scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateEntry {
    /// Bitmask of open traffic classes (bits 0..7).
    pub gate_states: u8,
    /// Interval duration in nanoseconds.
    pub interval_ns: u32,
}

/// 5GS Virtual TSN Bridge combining DS-TT (UE side) and NW-TT (UPF side).
#[derive(Debug, Clone)]
pub struct TsnBridge {
    pub bridge_id: u64,
    pub ds_tt_mac: [u8; 6],
    pub nw_tt_mac: [u8; 6],
    pub gate_schedule: Vec<GateEntry>,
    pub gptp_forwarded: u64,
    pub last_residence_ns: u64,
}

impl TsnBridge {
    pub fn new(bridge_id: u64, ds_tt_mac: [u8; 6], nw_tt_mac: [u8; 6]) -> Self {
        Self { bridge_id, ds_tt_mac, nw_tt_mac, gate_schedule: Vec::new(), gptp_forwarded: 0, last_residence_ns: 0 }
    }

    /// Forward an IEEE 802.1AS gPTP message across the 5GS bridge from ingress translator (NW-TT or DS-TT)
    /// to egress translator, adding the exact 5GS residence time (`egress_ns - ingress_ns`) to `correctionField`.
    pub fn forward_gptp(&mut self, mut msg: GptpMessage, ingress_5gs_ns: u64, egress_5gs_ns: u64) -> GptpMessage {
        let residence_ns = egress_5gs_ns.saturating_sub(ingress_5gs_ns);
        msg.correction_field_scaled = msg.correction_field_scaled.saturating_add(residence_ns << 16);
        self.last_residence_ns = residence_ns;
        self.gptp_forwarded += 1;
        msg
    }

    /// Check whether traffic class `tc` (0..=7) has an open gate at cycle offset `offset_ns`.
    pub fn gate_open(&self, tc: u8, offset_ns: u64) -> bool {
        if self.gate_schedule.is_empty() {
            return true;
        }
        let cycle: u64 = self.gate_schedule.iter().map(|g| u64::from(g.interval_ns)).sum();
        if cycle == 0 {
            return true;
        }
        let mut pos = offset_ns % cycle;
        for g in &self.gate_schedule {
            let dur = u64::from(g.interval_ns);
            if pos < dur {
                return (g.gate_states & (1u8 << (tc & 7))) != 0;
            }
            pos -= dur;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsn_bridge_gptp_residence_time_and_qbv_gates() {
        let mut br = TsnBridge::new(0x5357_0001, [2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        br.gate_schedule = vec![
            GateEntry { gate_states: 0b1000_0000, interval_ns: 200_000 }, // TC 7 (TSN/URLLC) exclusive 200 us
            GateEntry { gate_states: 0b0111_1111, interval_ns: 800_000 }, // best-effort 800 us
        ];
        assert!(br.gate_open(7, 50_000));
        assert!(!br.gate_open(0, 50_000));
        assert!(br.gate_open(0, 300_000));

        let sync = GptpMessage::sync(42, 1_000_000_000);
        let out = br.forward_gptp(sync, 1_000_000_500, 1_001_250_500); // 1.25 ms 5GS residence
        assert_eq!(out.correction_ns(), 1_250_000);
        assert_eq!(br.gptp_forwarded, 1);
    }
}
