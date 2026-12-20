//! 3GPP Release 17 RedCap & Release 18 enhanced RedCap (eRedCap) support
//! (TS 38.306, TS 38.331, TS 38.321, TS 38.304, TS 38.413, TS 23.501, TS 29.571).
//!
//! eRedCap (Release 18) further reduces UE complexity for industrial sensors,
//! wearables, and IoT:
//! - Baseband bandwidth reduced to **5 MHz** for PDSCH/PUSCH unicast data (while RF
//!   may remain up to 20 MHz for SSB/SIB1/CORESET#0 compatibility).
//! - 1 Rx (or 2 Rx) antenna branch in FR1, single DL/UL layer, max 64QAM (or 256QAM opt).
//! - Peak data rate capped at **10 Mbps DL / 5 Mbps UL** (TS 38.306 Rel-18).
//! - Early UE identification in RACH Msg1 (separate preamble partition) and/or Msg3
//!   MAC subheader **LCID 35** (`CCCH1` / RedCap-eRedCap early indication, TS 38.321 Table 6.2.1-1).
//! - SIB1 cell barring (`cellBarredRedCap1Rx-r17`, `cellBarredRedCap2Rx-r17`,
//!   `cellBarredERedCap1Rx-r18`, `cellBarredERedCap2Rx-r18`).
//! - Extended DRX (eDRX) up to 10.24 s in RRC_INACTIVE and 10485.76 s (~2.91 h) in RRC_IDLE
//!   via 10-bit Hyper-SFN (TS 38.304 / TS 23.501 5.31.7.2).
//!
//! Default mode for all standard UEs / subscriber lines is [`RedCapMode::Standard`]
//! (disabled / full 5G NR capability).

#![allow(dead_code)]

/// UE Reduced Capability operating class (default: `Standard`, i.e., RedCap/eRedCap inactive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RedCapMode {
    /// Standard full-capability 5G NR UE (eRedCap/RedCap NOT active).
    #[default]
    Standard,
    /// 3GPP Rel-17 RedCap with 1 Rx branch (max 20 MHz FR1, 150 Mbps DL / 50 Mbps UL).
    RedCap1Rx,
    /// 3GPP Rel-17 RedCap with 2 Rx branches (max 20 MHz FR1, 150 Mbps DL / 50 Mbps UL).
    RedCap2Rx,
    /// 3GPP Rel-18 eRedCap with 1 Rx branch (5 MHz PDSCH/PUSCH baseband, 10 Mbps DL / 5 Mbps UL).
    ERedCap1Rx,
    /// 3GPP Rel-18 eRedCap with 2 Rx branches (5 MHz PDSCH/PUSCH baseband, 10 Mbps DL / 5 Mbps UL).
    ERedCap2Rx,
}

impl RedCapMode {
    /// Parse from BSS / SBI string (`"redcap"`, `"redcap_1rx"`, `"redcap_2rx"`, `"eredcap"`, `"eredcap_1rx"`, `"eredcap_2rx"`).
    /// Any unknown/empty string or `"standard"` returns [`RedCapMode::Standard`].
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "redcap" | "redcap_1rx" | "redcap1rx" => Self::RedCap1Rx,
            "redcap_2rx" | "redcap2rx" => Self::RedCap2Rx,
            "eredcap" | "eredcap_1rx" | "eredcap1rx" | "e_redcap" => Self::ERedCap1Rx,
            "eredcap_2rx" | "eredcap2rx" => Self::ERedCap2Rx,
            _ => Self::Standard,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::RedCap1Rx => "redcap_1rx",
            Self::RedCap2Rx => "redcap_2rx",
            Self::ERedCap1Rx => "eredcap_1rx",
            Self::ERedCap2Rx => "eredcap_2rx",
        }
    }

    pub fn is_redcap_any(self) -> bool {
        self != Self::Standard
    }

    pub fn is_eredcap(self) -> bool {
        matches!(self, Self::ERedCap1Rx | Self::ERedCap2Rx)
    }

    pub fn rx_branches(self) -> u8 {
        match self {
            Self::Standard => 4,
            Self::RedCap1Rx | Self::ERedCap1Rx => 1,
            Self::RedCap2Rx | Self::ERedCap2Rx => 2,
        }
    }

    /// Maximum PDSCH/PUSCH baseband channel bandwidth in MHz (FR1, TS 38.306).
    /// `None` means no RedCap baseband cap (standard NR up to 100 MHz FR1).
    pub fn max_baseband_mhz(self) -> Option<u16> {
        match self {
            Self::Standard => None,
            Self::RedCap1Rx | Self::RedCap2Rx => Some(20),
            Self::ERedCap1Rx | Self::ERedCap2Rx => Some(5),
        }
    }

    /// Maximum scheduled PRBs for unicast PDSCH/PUSCH at a given subcarrier spacing (kHz)
    /// per TS 38.101-1 Table 5.3.2-1 & TS 38.306 Rel-18 eRedCap 5 MHz baseband limit.
    /// Returns `None` for standard NR (unrestricted).
    pub fn max_prbs_for_scs(self, scs_khz: u16) -> Option<u16> {
        match (self, scs_khz) {
            (Self::Standard, _) => None,
            (Self::RedCap1Rx | Self::RedCap2Rx, 15) => Some(106),
            (Self::RedCap1Rx | Self::RedCap2Rx, 30) => Some(51),
            (Self::RedCap1Rx | Self::RedCap2Rx, 60) => Some(24),
            // eRedCap 5 MHz baseband: 25 PRBs @ 15 kHz SCS, 11 PRBs @ 30 kHz SCS
            (Self::ERedCap1Rx | Self::ERedCap2Rx, 15) => Some(25),
            (Self::ERedCap1Rx | Self::ERedCap2Rx, 30) => Some(11),
            (Self::ERedCap1Rx | Self::ERedCap2Rx, _) => Some(11),
            (_, _) => Some(51),
        }
    }

    /// Session AMBR ceiling `(uplink_bps, downlink_bps)` enforced by PCF/SMF when RedCap/eRedCap is active.
    /// `None` for standard NR.
    pub fn max_session_ambr_bps(self) -> Option<(u64, u64)> {
        match self {
            Self::Standard => None,
            Self::RedCap1Rx | Self::RedCap2Rx => Some((50_000_000, 150_000_000)),
            // TS 38.306 Rel-18 eRedCap target peak rate: 10 Mbps DL / 5 Mbps UL
            Self::ERedCap1Rx | Self::ERedCap2Rx => Some((5_000_000, 10_000_000)),
        }
    }

    /// Clamp a requested `(ul_bps, dl_bps)` AMBR to this mode's ceiling.
    pub fn clamp_ambr(self, ul_bps: u64, dl_bps: u64) -> (u64, u64) {
        match self.max_session_ambr_bps() {
            Some((max_ul, max_dl)) => (ul_bps.min(max_ul), dl_bps.min(max_dl)),
            None => (ul_bps, dl_bps),
        }
    }

    /// TS 29.571 SBI `RatType` string.
    pub fn sbi_rat_type(self) -> &'static str {
        match self {
            Self::Standard => "NR",
            Self::RedCap1Rx | Self::RedCap2Rx => "NR_REDCAP",
            Self::ERedCap1Rx | Self::ERedCap2Rx => "NR_EREDCAP",
        }
    }
}

/// TS 38.321 Table 6.2.1-1: UL-SCH MAC LCID 35 (`CCCH1` / RedCap & eRedCap early Msg3 indication).
pub const LCID_REDCAP_MSG3_INDICATION: u8 = 35;

/// RACH Msg1 preamble partition for RedCap / eRedCap early identification (TS 38.331 `FeatureCombinationPreambles-r17/r18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedCapRachPartition {
    /// Preamble index range `[start, end)` for Rel-17 RedCap UEs.
    pub redcap_start: u8,
    pub redcap_count: u8,
    /// Preamble index range `[start, end)` for Rel-18 eRedCap UEs.
    pub eredcap_start: u8,
    pub eredcap_count: u8,
}

impl Default for RedCapRachPartition {
    fn default() -> Self {
        // Preambles 0..47: standard NR; 48..55: Rel-17 RedCap; 56..63: Rel-18 eRedCap
        Self {
            redcap_start: 48,
            redcap_count: 8,
            eredcap_start: 56,
            eredcap_count: 8,
        }
    }
}

impl RedCapRachPartition {
    /// Classify a received RACH Msg1 preamble index at the gNB.
    pub fn classify_preamble(&self, preamble_id: u8) -> RedCapMode {
        if preamble_id >= self.eredcap_start && preamble_id < self.eredcap_start.saturating_add(self.eredcap_count) {
            RedCapMode::ERedCap1Rx
        } else if preamble_id >= self.redcap_start && preamble_id < self.redcap_start.saturating_add(self.redcap_count) {
            RedCapMode::RedCap1Rx
        } else {
            RedCapMode::Standard
        }
    }

    /// Select the first preamble index for a UE operating in `mode`.
    pub fn select_preamble(&self, mode: RedCapMode, offset: u8) -> u8 {
        match mode {
            RedCapMode::Standard => offset % self.redcap_start.max(1),
            RedCapMode::RedCap1Rx | RedCapMode::RedCap2Rx => {
                self.redcap_start + (offset % self.redcap_count.max(1))
            }
            RedCapMode::ERedCap1Rx | RedCapMode::ERedCap2Rx => {
                self.eredcap_start + (offset % self.eredcap_count.max(1))
            }
        }
    }
}

/// SIB1 RedCap & eRedCap cell access configuration (TS 38.331 `RedCap-ConfigCommonSIB-r17` + Rel-18 eRedCap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sib1RedCapConfig {
    pub half_duplex_allowed: bool,
    pub barred_redcap_1rx: bool,
    pub barred_redcap_2rx: bool,
    pub barred_eredcap_1rx: bool,
    pub barred_eredcap_2rx: bool,
    pub intra_freq_reselection_allowed: bool,
    pub edrx_idle_allowed: bool,
    pub edrx_inactive_allowed: bool,
    /// Initial DL BWP PRB count advertised in SIB1 (must fit in UE's RF/BB capability).
    pub initial_dl_bwp_prbs: u16,
    pub scs_khz: u16,
}

impl Default for Sib1RedCapConfig {
    fn default() -> Self {
        Self {
            half_duplex_allowed: true,
            barred_redcap_1rx: false,
            barred_redcap_2rx: false,
            barred_eredcap_1rx: false,
            barred_eredcap_2rx: false,
            intra_freq_reselection_allowed: true,
            edrx_idle_allowed: true,
            edrx_inactive_allowed: true,
            initial_dl_bwp_prbs: 24, // 24 PRBs fits CORESET#0 and 5 MHz @ 15 kHz / 10 MHz @ 30 kHz RF
            scs_khz: 15,
        }
    }
}

/// Result of TS 38.304 5.3.1 cell access barring check for RedCap / eRedCap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellAccessDecision {
    Allowed,
    BarredRedCap1Rx,
    BarredRedCap2Rx,
    BarredERedCap1Rx,
    BarredERedCap2Rx,
    InitialBwpTooWide { bwp_prbs: u16, max_prbs: u16 },
}

/// Evaluate whether a UE with `mode` may camp on a cell advertising `cfg`.
pub fn check_cell_access(mode: RedCapMode, cfg: &Sib1RedCapConfig) -> CellAccessDecision {
    match mode {
        RedCapMode::Standard => CellAccessDecision::Allowed,
        RedCapMode::RedCap1Rx if cfg.barred_redcap_1rx => CellAccessDecision::BarredRedCap1Rx,
        RedCapMode::RedCap2Rx if cfg.barred_redcap_2rx => CellAccessDecision::BarredRedCap2Rx,
        RedCapMode::ERedCap1Rx if cfg.barred_eredcap_1rx => CellAccessDecision::BarredERedCap1Rx,
        RedCapMode::ERedCap2Rx if cfg.barred_eredcap_2rx => CellAccessDecision::BarredERedCap2Rx,
        _ => {
            // Rel-18 eRedCap allows up to 20 MHz RF (initial DL BWP) while capping unicast PDSCH/PUSCH BB to 5 MHz;
            // Rel-17 RedCap requires initial DL BWP <= 20 MHz (106 PRBs @ 15 kHz, 51 PRBs @ 30 kHz).
            let max_rf_prbs = match cfg.scs_khz {
                15 => 106,
                30 => 51,
                60 => 24,
                _ => 51,
            };
            if cfg.initial_dl_bwp_prbs > max_rf_prbs {
                CellAccessDecision::InitialBwpTooWide {
                    bwp_prbs: cfg.initial_dl_bwp_prbs,
                    max_prbs: max_rf_prbs,
                }
            } else {
                CellAccessDecision::Allowed
            }
        }
    }
}

/// Rel-18 eRedCap extended DRX (eDRX) cycle parameters (TS 23.501 5.31.7.2 / TS 38.304).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdrxConfig {
    /// Hyper-SFN cycle length in seconds (each H-SFN = 10.24 s; max 1024 H-SFNs = 10485.76 s).
    pub idle_edrx_ms: u32,
    /// RRC_INACTIVE eDRX cycle in milliseconds (up to 10_240 ms for Rel-17/18 RedCap/eRedCap).
    pub inactive_edrx_ms: u32,
    /// Paging Time Window (PTW) length in milliseconds.
    pub ptw_ms: u16,
}

impl EdrxConfig {
    /// Default power-saving eDRX profile for an eRedCap sensor/wearable.
    pub fn default_eredcap() -> Self {
        Self {
            idle_edrx_ms: 81_920,     // 8 H-SFNs = 81.92 s
            inactive_edrx_ms: 10_240, // 10.24 s
            ptw_ms: 1_280,            // 1.28 s PTW
        }
    }

    /// Number of 10.24 s Hyper-SFNs per idle eDRX cycle (1..=1024).
    pub fn idle_hyper_sfns(&self) -> u16 {
        ((self.idle_edrx_ms / 10_240).clamp(1, 1024)) as u16
    }

    /// Check whether a given 10-bit Hyper-SFN (`0..1024`) is a Paging Hyperframe (PH)
    /// for a UE with 5G-S-TMSI `ue_id` (TS 38.304 7.4).
    pub fn is_paging_hyperframe(&self, h_sfn: u16, ue_id: u32) -> bool {
        let t_edrx_h = u32::from(self.idle_hyper_sfns());
        (u32::from(h_sfn) % t_edrx_h) == (ue_id % t_edrx_h)
    }
}

/// NGAP RedCap / eRedCap indication sent from gNB to AMF in Initial UE Message / UE Context Setup
/// (TS 38.413 Rel-17/18 `RedCapIndication`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NgapRedCapIndication {
    RedCap,
    ERedCap,
}

impl NgapRedCapIndication {
    pub fn from_mode(mode: RedCapMode) -> Option<Self> {
        match mode {
            RedCapMode::Standard => None,
            RedCapMode::RedCap1Rx | RedCapMode::RedCap2Rx => Some(Self::RedCap),
            RedCapMode::ERedCap1Rx | RedCapMode::ERedCap2Rx => Some(Self::ERedCap),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mode_is_standard_and_unrestricted() {
        let m = RedCapMode::default();
        assert_eq!(m, RedCapMode::Standard);
        assert!(!m.is_redcap_any());
        assert!(!m.is_eredcap());
        assert_eq!(m.max_baseband_mhz(), None);
        assert_eq!(m.max_prbs_for_scs(15), None);
        assert_eq!(m.clamp_ambr(200_000_000, 1_000_000_000), (200_000_000, 1_000_000_000));
        assert_eq!(NgapRedCapIndication::from_mode(m), None);
    }

    #[test]
    fn eredcap_enforces_5mhz_baseband_and_10m_5m_ambr() {
        let m = RedCapMode::parse("eredcap");
        assert_eq!(m, RedCapMode::ERedCap1Rx);
        assert!(m.is_redcap_any());
        assert!(m.is_eredcap());
        assert_eq!(m.rx_branches(), 1);
        assert_eq!(m.max_baseband_mhz(), Some(5));
        assert_eq!(m.max_prbs_for_scs(15), Some(25));
        assert_eq!(m.max_prbs_for_scs(30), Some(11));
        assert_eq!(m.clamp_ambr(50_000_000, 200_000_000), (5_000_000, 10_000_000));
        assert_eq!(m.sbi_rat_type(), "NR_EREDCAP");
        assert_eq!(NgapRedCapIndication::from_mode(m), Some(NgapRedCapIndication::ERedCap));
    }

    #[test]
    fn rach_preamble_partition_classifies_standard_redcap_and_eredcap() {
        let p = RedCapRachPartition::default();
        let std_id = p.select_preamble(RedCapMode::Standard, 3);
        let rc_id = p.select_preamble(RedCapMode::RedCap1Rx, 2);
        let erc_id = p.select_preamble(RedCapMode::ERedCap1Rx, 5);
        assert_eq!(p.classify_preamble(std_id), RedCapMode::Standard);
        assert_eq!(p.classify_preamble(rc_id), RedCapMode::RedCap1Rx);
        assert_eq!(p.classify_preamble(erc_id), RedCapMode::ERedCap1Rx);
        assert_eq!(LCID_REDCAP_MSG3_INDICATION, 35);
    }

    #[test]
    fn sib1_cell_barring_and_edrx_paging_hyperframe() {
        let mut cfg = Sib1RedCapConfig::default();
        assert_eq!(check_cell_access(RedCapMode::ERedCap1Rx, &cfg), CellAccessDecision::Allowed);
        cfg.barred_eredcap_1rx = true;
        assert_eq!(check_cell_access(RedCapMode::ERedCap1Rx, &cfg), CellAccessDecision::BarredERedCap1Rx);
        assert_eq!(check_cell_access(RedCapMode::ERedCap2Rx, &cfg), CellAccessDecision::Allowed);
        assert_eq!(check_cell_access(RedCapMode::Standard, &cfg), CellAccessDecision::Allowed);

        let edrx = EdrxConfig::default_eredcap();
        assert_eq!(edrx.idle_hyper_sfns(), 8);
        assert!(edrx.is_paging_hyperframe(5, 13)); // 13 % 8 == 5
        assert!(!edrx.is_paging_hyperframe(4, 13));
    }
}
