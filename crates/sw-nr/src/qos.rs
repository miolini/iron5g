//! QoS model of the 5G System (TS 23.501 clause 5.7): standardized 5QI table (Table 5.7.4-1 of V19.9.0),
//! ARP, QoS flow description, bit-rate strings (TS 29.571 `BitRate`) and a token-bucket policer used by
//! the UPF for MBR / session-AMBR enforcement.
//!
//! Everything here is `std`-free except the formatting helpers, but the network side only (the UE
//! firmware does not use it), so plain `std` is used.

/// Resource type of a 5QI (TS 23.501 5.7.3.1, Table 5.7.4-1 column "Resource Type").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ResourceType {
    NonGbr,
    Gbr,
    DelayCriticalGbr,
}

impl ResourceType {
    pub fn is_gbr(self) -> bool {
        !matches!(self, ResourceType::NonGbr)
    }
}

/// One row of Table 5.7.4-1. `per_exp` is the exponent of the Packet Error Rate (10^-per_exp).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FiveQiChar {
    pub five_qi: u8,
    pub rt: ResourceType,
    pub priority: u8,
    /// Packet Delay Budget in milliseconds.
    pub pdb_ms: u16,
    pub per_exp: u8,
    /// Default Maximum Data Burst Volume in bytes (delay-critical GBR only).
    pub mdbv: Option<u32>,
    /// Default averaging window in ms (GBR 5QIs).
    pub avg_window_ms: Option<u16>,
    pub example: &'static str,
}

const fn row(five_qi: u8, rt: ResourceType, priority: u8, pdb_ms: u16, per_exp: u8, mdbv: Option<u32>, avg: Option<u16>, example: &'static str) -> FiveQiChar {
    FiveQiChar { five_qi, rt, priority, pdb_ms, per_exp, mdbv, avg_window_ms: avg, example }
}

use ResourceType::{DelayCriticalGbr as DC, Gbr, NonGbr};

/// TS 23.501 V19.9.0 Table 5.7.4-1 (extracted from the ETSI text, not typed from memory).
pub const FIVE_QI_TABLE: &[FiveQiChar] = &[
    row(1, Gbr, 20, 100, 2, None, Some(2000), "Conversational Voice"),
    row(2, Gbr, 40, 150, 3, None, Some(2000), "Conversational Video (Live Streaming)"),
    row(3, Gbr, 30, 50, 3, None, Some(2000), "Real Time Gaming, V2X messages"),
    row(4, Gbr, 50, 300, 6, None, Some(2000), "Non-Conversational Video (Buffered Streaming)"),
    row(65, Gbr, 7, 75, 2, None, Some(2000), "Mission Critical user plane Push To Talk voice"),
    row(66, Gbr, 20, 100, 2, None, Some(2000), "Non-Mission-Critical user plane Push To Talk voice"),
    row(67, Gbr, 15, 100, 3, None, Some(2000), "Mission Critical Video user plane"),
    row(75, Gbr, 25, 50, 2, None, Some(2000), "V2X messages"),
    row(71, Gbr, 56, 150, 6, None, Some(2000), "Live Uplink Streaming"),
    row(72, Gbr, 56, 300, 4, None, Some(2000), "Live Uplink Streaming"),
    row(73, Gbr, 56, 300, 8, None, Some(2000), "Live Uplink Streaming"),
    row(74, Gbr, 56, 500, 8, None, Some(2000), "Live Uplink Streaming"),
    row(76, Gbr, 56, 500, 4, None, Some(2000), "Live Uplink Streaming"),
    row(5, NonGbr, 10, 100, 6, None, None, "IMS Signalling"),
    row(6, NonGbr, 60, 300, 6, None, None, "Video (Buffered Streaming), TCP-based"),
    row(7, NonGbr, 70, 100, 3, None, None, "Voice, Video (Live Streaming), Interactive Gaming"),
    row(8, NonGbr, 80, 300, 6, None, None, "Video (Buffered Streaming), TCP-based"),
    row(9, NonGbr, 90, 300, 6, None, None, "Video (Buffered Streaming), TCP-based"),
    row(10, NonGbr, 90, 1100, 6, None, None, "TCP-based, satellite access"),
    row(69, NonGbr, 5, 60, 6, None, None, "Mission Critical delay sensitive signalling"),
    row(70, NonGbr, 55, 200, 6, None, None, "Mission Critical Data"),
    row(79, NonGbr, 65, 50, 2, None, None, "V2X messages"),
    row(80, NonGbr, 68, 10, 6, None, None, "Low Latency eMBB, Augmented Reality"),
    row(82, DC, 19, 10, 4, Some(255), Some(2000), "Discrete Automation"),
    row(83, DC, 22, 10, 4, Some(1354), Some(2000), "Discrete Automation, V2X"),
    row(84, DC, 24, 30, 5, Some(1354), Some(2000), "Intelligent transport systems"),
    row(85, DC, 21, 5, 5, Some(255), Some(2000), "Electricity Distribution - high voltage"),
    row(86, DC, 18, 5, 4, Some(1354), Some(2000), "V2X messages (Advanced Driving)"),
    row(87, DC, 25, 5, 3, Some(500), Some(2000), "Interactive Service - Motion tracking data"),
    row(88, DC, 25, 10, 3, Some(1125), Some(2000), "Interactive Service - Motion tracking data"),
    row(89, DC, 25, 15, 4, Some(17000), Some(2000), "Visual content for cloud/edge/split rendering"),
    row(90, DC, 25, 20, 4, Some(63000), Some(2000), "Visual content for cloud/edge/split rendering"),
];

/// Characteristics of a standardized 5QI; `None` for unassigned values (operator-specific 128..=254
/// are never standardized, so they are not in the table).
pub fn five_qi(v: u8) -> Option<&'static FiveQiChar> {
    FIVE_QI_TABLE.iter().find(|r| r.five_qi == v)
}

/// 5QIs that may only be assigned from the network side (Table 5.7.4-1 NOTE 12).
pub fn network_only_five_qi(v: u8) -> bool {
    matches!(v, 65 | 66 | 67 | 69 | 70)
}

/// Allocation and Retention Priority (TS 23.501 5.7.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Arp {
    /// 1..=15, 1 highest.
    pub priority_level: u8,
    pub preempt_cap: bool,
    pub preempt_vuln: bool,
}

impl Default for Arp {
    fn default() -> Self {
        Self { priority_level: 8, preempt_cap: false, preempt_vuln: true }
    }
}

/// QoS parameters of one QoS flow (TS 23.501 5.7.2, 5.7.3). Rates are bits per second.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct QosFlow {
    pub qfi: u8,
    pub five_qi: u8,
    pub arp: Arp,
    pub gbr_ul: u64,
    pub gbr_dl: u64,
    pub mbr_ul: u64,
    pub mbr_dl: u64,
    pub reflective: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QosError {
    Qfi(u8),
    UnknownFiveQi(u8),
    GbrRequired(u8),
    GbrNotAllowed(u8),
    MbrBelowGbr,
    Arp(u8),
    DefaultFlowMustBeNonGbr,
    BitRate(String),
}

impl QosFlow {
    pub fn non_gbr(qfi: u8, five_qi: u8) -> Self {
        Self { qfi, five_qi, arp: Arp::default(), gbr_ul: 0, gbr_dl: 0, mbr_ul: 0, mbr_dl: 0, reflective: false }
    }

    pub fn gbr(qfi: u8, five_qi: u8, gbr_ul: u64, gbr_dl: u64, mbr_ul: u64, mbr_dl: u64) -> Self {
        Self { qfi, five_qi, arp: Arp::default(), gbr_ul, gbr_dl, mbr_ul, mbr_dl, reflective: false }
    }

    pub fn is_gbr(&self) -> bool {
        five_qi(self.five_qi).is_some_and(|c| c.rt.is_gbr())
    }

    /// Consistency rules of TS 23.501 5.7.2.5/5.7.3.4: GBR flows carry GFBR and MFBR with MFBR >= GFBR,
    /// non-GBR flows carry neither; QFI 1..=63; ARP priority 1..=15.
    pub fn validate(&self) -> Result<(), QosError> {
        if self.qfi == 0 || self.qfi > 63 {
            return Err(QosError::Qfi(self.qfi));
        }
        let c = five_qi(self.five_qi).ok_or(QosError::UnknownFiveQi(self.five_qi))?;
        if !(1..=15).contains(&self.arp.priority_level) {
            return Err(QosError::Arp(self.arp.priority_level));
        }
        if c.rt.is_gbr() {
            if self.gbr_ul == 0 && self.gbr_dl == 0 {
                return Err(QosError::GbrRequired(self.five_qi));
            }
            if self.mbr_ul != 0 && self.mbr_ul < self.gbr_ul || self.mbr_dl != 0 && self.mbr_dl < self.gbr_dl {
                return Err(QosError::MbrBelowGbr);
            }
        } else if self.gbr_ul != 0 || self.gbr_dl != 0 {
            return Err(QosError::GbrNotAllowed(self.five_qi));
        }
        Ok(())
    }
}

// ---- bit rate strings (TS 29.571 BitRate: "^\d+(\.\d+)? (bps|Kbps|Mbps|Gbps|Tbps)$") ----------------------

pub fn parse_bitrate(s: &str) -> Option<u64> {
    let (num, unit) = s.split_once(' ')?;
    let mul: f64 = match unit {
        "bps" => 1.0,
        "Kbps" => 1e3,
        "Mbps" => 1e6,
        "Gbps" => 1e9,
        "Tbps" => 1e12,
        _ => return None,
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit() || b == b'.') || num.matches('.').count() > 1 || num.starts_with('.') || num.ends_with('.') {
        return None;
    }
    let v: f64 = num.parse().ok()?;
    Some((v * mul).round() as u64)
}

/// Shortest exact `BitRate` rendering ("100 Mbps", "1500 Kbps", "12 bps").
pub fn format_bitrate(bps: u64) -> String {
    for (unit, m) in [("Tbps", 1_000_000_000_000u64), ("Gbps", 1_000_000_000), ("Mbps", 1_000_000), ("Kbps", 1000)] {
        if bps >= m && bps % m == 0 {
            return format!("{} {unit}", bps / m);
        }
    }
    format!("{bps} bps")
}

/// PFCP MBR/GBR fields are kilobits per second, rounded up (TS 29.244 8.2.8).
pub fn bps_to_kbps_ceil(bps: u64) -> u64 {
    bps.div_ceil(1000)
}

// ---- policer ---------------------------------------------------------------------------------------------

/// Single-rate token bucket, virtual time in microseconds. A rate of 0 means "unlimited".
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Policer {
    rate_bps: u64,
    burst_bytes: u64,
    /// Tokens in bit-microseconds scaled bytes: stored as bytes * 1_000_000 to stay integral.
    tokens_ubytes: u128,
    last_us: u64,
    pub passed_bytes: u64,
    pub dropped_bytes: u64,
    pub passed_pkts: u64,
    pub dropped_pkts: u64,
}

/// Lab default burst: 25 ms of the rate, at least two 1500-byte packets. Not a standard value
/// (TS 23.501 does not fix the policer burst), listed in PROGRESS open questions.
pub fn default_burst_bytes(rate_bps: u64) -> u64 {
    (rate_bps / 8 * 25 / 1000).max(3000)
}

impl Policer {
    pub fn new(rate_bps: u64) -> Self {
        let burst = default_burst_bytes(rate_bps);
        Self { rate_bps, burst_bytes: burst, tokens_ubytes: u128::from(burst) * 1_000_000, last_us: 0, passed_bytes: 0, dropped_bytes: 0, passed_pkts: 0, dropped_pkts: 0 }
    }

    pub fn unlimited() -> Self {
        Self::new(0)
    }

    pub fn rate_bps(&self) -> u64 {
        self.rate_bps
    }

    pub fn set_rate(&mut self, rate_bps: u64) {
        self.rate_bps = rate_bps;
        self.burst_bytes = default_burst_bytes(rate_bps);
        self.tokens_ubytes = self.tokens_ubytes.min(u128::from(self.burst_bytes) * 1_000_000);
    }

    /// Account one packet at `now_us`; true when it conforms.
    pub fn admit(&mut self, now_us: u64, bytes: usize) -> bool {
        if self.rate_bps == 0 {
            self.passed_bytes += bytes as u64;
            self.passed_pkts += 1;
            return true;
        }
        let dt = u128::from(now_us.saturating_sub(self.last_us));
        self.last_us = self.last_us.max(now_us);
        // rate_bps bits/s = rate_bps/8 bytes/s = rate_bps/8 * 1e-6 bytes/us; scaled by 1e6: rate_bps/8 per us.
        let add = dt * u128::from(self.rate_bps) / 8;
        self.tokens_ubytes = (self.tokens_ubytes + add).min(u128::from(self.burst_bytes) * 1_000_000);
        let need = bytes as u128 * 1_000_000;
        if self.tokens_ubytes >= need {
            self.tokens_ubytes -= need;
            self.passed_bytes += bytes as u64;
            self.passed_pkts += 1;
            true
        } else {
            self.dropped_bytes += bytes as u64;
            self.dropped_pkts += 1;
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_has_unique_5qis_and_spec_spot_values() {
        let mut seen = alloc::collections::BTreeSet::new();
        for r in FIVE_QI_TABLE {
            assert!(seen.insert(r.five_qi), "duplicate {}", r.five_qi);
            assert_eq!(r.rt == ResourceType::DelayCriticalGbr, r.mdbv.is_some(), "MDBV only for delay-critical {}", r.five_qi);
            assert_eq!(r.rt.is_gbr(), r.avg_window_ms.is_some());
        }
        assert_eq!(FIVE_QI_TABLE.len(), 32);
        let c = five_qi(1).unwrap();
        assert_eq!((c.rt, c.priority, c.pdb_ms, c.per_exp), (ResourceType::Gbr, 20, 100, 2));
        let c = five_qi(9).unwrap();
        assert_eq!((c.rt, c.priority, c.pdb_ms, c.per_exp), (ResourceType::NonGbr, 90, 300, 6));
        let c = five_qi(82).unwrap();
        assert_eq!((c.rt, c.priority, c.pdb_ms, c.mdbv), (ResourceType::DelayCriticalGbr, 19, 10, Some(255)));
        assert_eq!(five_qi(90).unwrap().mdbv, Some(63000));
        assert_eq!(five_qi(10).unwrap().pdb_ms, 1100);
        assert!(five_qi(11).is_none() && five_qi(128).is_none());
        assert!(network_only_five_qi(65) && !network_only_five_qi(1));
    }

    #[test]
    fn flow_validation() {
        assert!(QosFlow::non_gbr(1, 9).validate().is_ok());
        assert!(QosFlow::gbr(2, 1, 64_000, 64_000, 128_000, 128_000).validate().is_ok());
        assert_eq!(QosFlow::non_gbr(0, 9).validate(), Err(QosError::Qfi(0)));
        assert_eq!(QosFlow::non_gbr(64, 9).validate(), Err(QosError::Qfi(64)));
        assert_eq!(QosFlow::non_gbr(1, 11).validate(), Err(QosError::UnknownFiveQi(11)));
        assert_eq!(QosFlow::non_gbr(1, 1).validate(), Err(QosError::GbrRequired(1)));
        assert_eq!(QosFlow::gbr(1, 9, 1, 1, 1, 1).validate(), Err(QosError::GbrNotAllowed(9)));
        assert_eq!(QosFlow::gbr(1, 1, 200, 200, 100, 100).validate(), Err(QosError::MbrBelowGbr));
        let mut f = QosFlow::non_gbr(1, 9);
        f.arp.priority_level = 16;
        assert_eq!(f.validate(), Err(QosError::Arp(16)));
    }

    #[test]
    fn bitrate_strings() {
        assert_eq!(parse_bitrate("100 Mbps"), Some(100_000_000));
        assert_eq!(parse_bitrate("1.5 Gbps"), Some(1_500_000_000));
        assert_eq!(parse_bitrate("12 bps"), Some(12));
        assert_eq!(parse_bitrate("12Mbps"), None);
        assert_eq!(parse_bitrate("1.2.3 Mbps"), None);
        assert_eq!(parse_bitrate("5 Pbps"), None);
        assert_eq!(format_bitrate(100_000_000), "100 Mbps");
        assert_eq!(format_bitrate(1_500_000), "1500 Kbps");
        assert_eq!(format_bitrate(12), "12 bps");
        for v in [1u64, 999, 1000, 64_000, 2_000_000_000] {
            assert_eq!(parse_bitrate(&format_bitrate(v)), Some(v));
        }
        assert_eq!(bps_to_kbps_ceil(1001), 2);
    }

    #[test]
    fn policer_enforces_rate_within_tolerance() {
        // 1 Mbps, offer 4 Mbps of 1000-byte packets for 2 s: expect ~250 kB through.
        let mut p = Policer::new(1_000_000);
        let mut passed = 0u64;
        let mut t = 0u64;
        while t < 2_000_000 {
            if p.admit(t, 1000) {
                passed += 1000;
            }
            t += 2000; // 1000 B / 2 ms = 4 Mbps
        }
        let expect = 250_000u64;
        assert!(passed + 5_000 >= expect && passed <= expect + default_burst_bytes(1_000_000) + 1000, "passed {passed}");
        assert_eq!(p.passed_bytes, passed);
        assert!(p.dropped_pkts > 0);
        // conforming traffic below the rate is never dropped
        let mut q = Policer::new(1_000_000);
        for k in 0..500u64 {
            assert!(q.admit(k * 10_000, 1000), "packet {k}"); // 800 kbps
        }
        assert!(Policer::unlimited().admit(0, 1 << 20));
    }

    #[test]
    fn dynamic_5qi_and_slice_ue_ambr_enforcement() {
        let d = DynamicFiveQi {
            five_qi: 128,
            is_gbr: true,
            pdb_ms: 5,
            per_exp: 6,
            averaging_window_ms: 2000,
            mdbv_bytes: 255,
            priority: 18,
        };
        assert!(d.validate().is_ok());
        let bad = DynamicFiveQi { five_qi: 9, ..d };
        assert!(bad.validate().is_err());

        let mut enf = SliceAmbrEnforcer::new(1_000_000, 500_000);
        let mut admitted = 0usize;
        for i in 0..200u64 {
            if enf.admit(i * 10_000, 1000) {
                admitted += 1;
            }
        }
        // 500 kbps slice cap over 2 s ~= 125 packets (+ small burst)
        assert!(admitted > 100 && admitted < 160, "admitted={admitted}");
    }
}

/// 3GPP TS 23.501 §5.7.2.1 Dynamic 5QI Descriptor (5QI 128..=254 with explicit PDB, PER, averaging window, MDBV).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynamicFiveQi {
    pub five_qi: u8,
    pub is_gbr: bool,
    pub pdb_ms: u16,
    /// Packet Error Rate exponent `e` representing `10^-e` (1..=9).
    pub per_exp: u8,
    pub averaging_window_ms: u16,
    pub mdbv_bytes: u32,
    pub priority: u8,
}

impl DynamicFiveQi {
    pub fn validate(&self) -> Result<(), QosError> {
        if !(128..=254).contains(&self.five_qi) || self.pdb_ms == 0 || !(1..=9).contains(&self.per_exp) {
            return Err(QosError::UnknownFiveQi(self.five_qi));
        }
        Ok(())
    }
}

/// Combined UE-AMBR + Per-Slice MBR token-bucket enforcer (TS 23.501 §5.7.1.8, CORE-009).
#[derive(Debug, Clone)]
pub struct SliceAmbrEnforcer {
    pub ue_ambr: Policer,
    pub slice_mbr: Policer,
}

impl SliceAmbrEnforcer {
    pub fn new(ue_ambr_bps: u64, slice_mbr_bps: u64) -> Self {
        Self { ue_ambr: Policer::new(ue_ambr_bps), slice_mbr: Policer::new(slice_mbr_bps) }
    }

    pub fn admit(&mut self, now_us: u64, bytes: usize) -> bool {
        self.ue_ambr.admit(now_us, bytes) && self.slice_mbr.admit(now_us, bytes)
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
