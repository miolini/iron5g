//! Paging in the UE (TS 38.304 V19.3.0 7.1; TS 38.331 V19.4.0 5.3.2, 6.5): paging frame / paging occasion
//! arithmetic (the formulas of `phy::search_space::{is_paging_frame, paging_occasion_index,
//! paging_occasion_range}`, repeated here because `phy` is std-only and this code is linked into the
//! firmware; `idle::tests` asserts both implementations agree), PCCH Paging message handling in RRC_IDLE and
//! RRC_INACTIVE, and Short Messages carried by DCI format 1_0 with P-RNTI.
//!
//! Not modelled: eDRX (7.4), PEI and subgrouping (7.2/7.3), LP-WUS, paging adaptation, MBS group paging,
//! MUSIM, `stopPagingMonitoring`, NTN.

use crate::prelude::*;
use crate::rrc::engine::{decode, V};
use crate::rrc::messages::PCCH_MESSAGE;

/// `UE_ID = 5G-S-TMSI mod 1024` (TS 38.304 7.1).
pub fn ue_id(s_tmsi: u64) -> u32 {
    (s_tmsi % 1024) as u32
}

/// `resumeCause` mt-Access (index in `ResumeCause`).
pub const RESUME_CAUSE_MT_ACCESS: u32 = 2;

/// Paging configuration of the serving cell (`PCCH-Config`, SIB1 DownlinkConfigCommonSIB).
#[derive(Debug, Clone, PartialEq)]
pub struct PagingParams {
    /// `defaultPagingCycle` in radio frames.
    pub default_cycle: u32,
    /// `N` as a divisor of T: N = T / `n_div` (oneT = 1, halfT = 2, ...).
    pub n_div: u32,
    pub pf_offset: u32,
    /// Paging occasions per paging frame.
    pub ns: u32,
    /// `firstPDCCH-MonitoringOccasionOfPO` (one entry per PO of the PF).
    pub first_pdcch_occasion: Option<Vec<u32>>,
    /// `pagingSearchSpace` is 0 (PDCCH occasions as for RMSI).
    pub search_space_zero: bool,
    /// S: actually transmitted SSBs.
    pub ssb_count: u32,
    /// X: `nrofPDCCH-MonitoringOccasionPerSSB-InPO` (default 1).
    pub occasions_per_ssb: u32,
}

impl PagingParams {
    /// Read `pcch-Config` from a decoded SIB1. `ssb_count` and `search_space_zero` come from SIB1/MIB elsewhere.
    pub fn from_sib1(sib1: &V, ssb_count: u32, search_space_zero: bool) -> Option<PagingParams> {
        let p = sib1.path("servingCellConfigCommon.downlinkConfigCommon.pcch-Config")?;
        let default_cycle = *[32u32, 64, 128, 256].get(p.get("defaultPagingCycle")?.int()? as usize)?;
        let (alt, v) = p.get("nAndPagingFrameOffset")?.alt()?;
        let (n_div, pf_offset) = match alt {
            "oneT" => (1, 0),
            "halfT" => (2, v.int()? as u32),
            "quarterT" => (4, v.int()? as u32),
            "oneEighthT" => (8, v.int()? as u32),
            "oneSixteenthT" => (16, v.int()? as u32),
            _ => return None,
        };
        let ns = [4u32, 2, 1][p.get("ns")?.int()? as usize];
        let first = p.get("firstPDCCH-MonitoringOccasionOfPO").and_then(|c| c.alt()).and_then(|(_, l)| l.list()).map(|l| l.iter().filter_map(|x| x.int().map(|i| i as u32)).collect());
        Some(PagingParams { default_cycle, n_div, pf_offset, ns, first_pdcch_occasion: first, search_space_zero, ssb_count, occasions_per_ssb: 1 })
    }

    /// DRX cycle T: the shortest of the UE specific RRC value, the UE specific upper-layer value and the default
    /// (TS 38.304 7.1, no eDRX).
    pub fn t(&self, ue_specific: &[u32]) -> u32 {
        ue_specific.iter().copied().chain(core::iter::once(self.default_cycle)).min().unwrap_or(self.default_cycle)
    }

    /// N for cycle `t`.
    pub fn n(&self, t: u32) -> u32 {
        (t / self.n_div).max(1)
    }

    /// `(SFN + PF_offset) mod T = (T div N) * (UE_ID mod N)`.
    pub fn is_paging_frame(&self, sfn: u32, t: u32, ue_id: u32) -> bool {
        let n = self.n(t);
        (sfn + self.pf_offset) % t == (t / n) * (ue_id % n)
    }

    /// `i_s = floor(UE_ID / N) mod Ns`.
    pub fn i_s(&self, t: u32, ue_id: u32) -> u32 {
        (ue_id / self.n(t)) % self.ns
    }

    /// PDCCH monitoring occasion numbers of the PO `i_s` in the PF: start and count (`S * X`). With
    /// `pagingSearchSpace = 0` and Ns = 1 the single PO starts at the first occasion (the half frame rule for
    /// Ns = 2 is the host's, it knows the occasion timing).
    pub fn occasions(&self, i_s: u32) -> (u32, u32) {
        let len = self.ssb_count * self.occasions_per_ssb.max(1);
        let start = self.first_pdcch_occasion.as_ref().and_then(|v| v.get(i_s as usize).copied()).unwrap_or(i_s * len);
        (start, len)
    }

    /// The first paging frame at or after frame `from` (a monotonically increasing frame count, whose value
    /// modulo 1024 is the SFN) for this UE, with its `i_s`.
    pub fn next_po(&self, from: u32, t: u32, ue_id: u32) -> (u32, u32) {
        let mut f = from;
        loop {
            if self.is_paging_frame(f % 1024, t, ue_id) {
                return (f, self.i_s(t, ue_id));
            }
            f += 1;
        }
    }
}

/// RRC state the paging handler runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingState {
    Idle,
    Inactive,
}

/// Outcome of a Paging message or Short Message for the UE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PagingEvent {
    /// The record matched the 5G-S-TMSI: forward to NAS (5.3.2.3); `access_type` non3GPP when present. In
    /// RRC_INACTIVE the UE then goes to RRC_IDLE with release cause `other`.
    CnPaging { s_tmsi: u64, access_type: Option<u8>, from_inactive: bool },
    /// RAN paging (record matched the stored fullI-RNTI in RRC_INACTIVE): initiate RRCResume with this cause.
    RanPaging { resume_cause: u32 },
    /// Short Message bit 1: re-acquire SI at the next modification period.
    SystemInfoModification,
    /// Short Message bit 2: ETWS/CMAS notification.
    EtwsCmas,
    /// Short Message bit 5: adaptive RA resources activated.
    AdaptiveRaResources,
}

/// UE paging state.
#[derive(Debug, Clone)]
pub struct PagingUe {
    pub state: PagingState,
    /// 48-bit 5G-S-TMSI allocated by NAS.
    pub s_tmsi: Option<u64>,
    /// Stored `fullI-RNTI` (INACTIVE).
    pub full_i_rnti: Option<[u8; 5]>,
    /// Access Identities configured by upper layers (affects resumeCause).
    pub access_identities: Vec<u8>,
    /// Set after a RAN paging for the resume cause.
    pub log: Vec<String>,
}

impl PagingUe {
    pub fn new() -> Self {
        PagingUe { state: PagingState::Idle, s_tmsi: None, full_i_rnti: None, access_identities: Vec::new(), log: Vec::new() }
    }

    /// `resumeCause` after RAN paging (5.3.2.3): AI 1 mps-PriorityAccess, AI 2 mcs-PriorityAccess, AI 11-15
    /// highPriorityAccess, else mt-Access.
    pub fn resume_cause(&self) -> u32 {
        let has = |a: u8| self.access_identities.contains(&a);
        if has(1) {
            9
        } else if has(2) {
            10
        } else if (11..=15).any(has) {
            1
        } else {
            RESUME_CAUSE_MT_ACCESS
        }
    }

    /// A decoded or raw PCCH message. Records are processed in order (5.3.2.3).
    pub fn on_pcch(&mut self, bytes: &[u8]) -> Result<Vec<PagingEvent>, crate::rrc::engine::UperError> {
        let v = decode(&PCCH_MESSAGE, bytes)?;
        let mut ev = Vec::new();
        let Some(list) = v.path("message.c1.paging.pagingRecordList").and_then(|l| l.list()) else { return Ok(ev) };
        for r in list {
            let Some(id) = r.get("ue-Identity").and_then(|i| i.alt()) else { continue };
            let access_type = r.get("accessType").and_then(|x| x.int()).map(|x| x as u8);
            match (id.0, id.1) {
                ("fullI-RNTI", V::Bits(b, 40)) => {
                    if self.state == PagingState::Inactive && self.full_i_rnti.as_ref().is_some_and(|f| f[..] == b[..5]) {
                        ev.push(PagingEvent::RanPaging { resume_cause: self.resume_cause() });
                    }
                }
                ("ng-5G-S-TMSI", V::Bits(b, 48)) => {
                    let mut x = 0u64;
                    for byte in b.iter().take(6) {
                        x = (x << 8) | u64::from(*byte);
                    }
                    if self.s_tmsi == Some(x) {
                        ev.push(PagingEvent::CnPaging { s_tmsi: x, access_type, from_inactive: self.state == PagingState::Inactive });
                    }
                }
                _ => {}
            }
        }
        Ok(ev)
    }

    /// Short Message (Table 6.5-1, bit 1 = MSB): bits 6-8 are ignored.
    pub fn on_short_message(&mut self, sm: u8) -> Vec<PagingEvent> {
        let mut ev = Vec::new();
        if sm & 0x80 != 0 {
            ev.push(PagingEvent::SystemInfoModification);
        }
        if sm & 0x40 != 0 {
            ev.push(PagingEvent::EtwsCmas);
        }
        if sm & 0x08 != 0 {
            ev.push(PagingEvent::AdaptiveRaResources);
        }
        ev
    }
}

impl Default for PagingUe {
    fn default() -> Self {
        Self::new()
    }
}

/// DCI 1_0 P-RNTI "Short Messages Indicator" (TS 38.212 Table 7.3.1.2.1-1): bit 0 = scheduling info for paging
/// present (value 01 and 11), bit 1 = short message present (10 and 11). Returns `(has_scheduling, has_short_message)`.
pub fn short_message_indicator(bits: u8) -> (bool, bool) {
    (bits & 0b01 != 0, bits & 0b10 != 0)
}

/// `flags` of a P-RNTI `DlBcchDlSch` item that carries only the DCI format 1_0 with P-RNTI, without a PDSCH: Short Messages
/// Indicator 10 (TS 38.212 V19.4.0 7.3.1.2.1, Table 7.3.1.2.1-1). The payload is the packed DCI (`encode_short_message_dci`).
pub const SHORT_MESSAGE_ITEM_FLAG: u8 = 0x01;

/// Short Messages bit 1 (MSB, TS 38.331 V19.4.0 Table 6.5-1): systemInfoModification.
pub const SM_SYSTEM_INFO_MODIFICATION: u8 = 0x80;
/// Short Messages bit 2: etwsAndCmasIndication.
pub const SM_ETWS_CMAS: u8 = 0x40;

/// Size of CORESET#0 in RBs from `controlResourceSetZero` of the MIB (the DCI 1_0 P-RNTI frequency field is sized by it, TS
/// 38.212 7.3.1.2.1; Table 13-6 of the lab's n48 30/30 kHz cells, 24 RBs when the index is outside it).
pub fn coreset0_rbs(control_resource_set_zero: u8) -> u16 {
    // TS 38.213 Table 13-6 N_RB^CORESET column, indices 0-9 (no_std copy of `coreset::n48_coreset_zero`, tested equal)
    const RBS: [u16; 10] = [24, 24, 24, 24, 48, 48, 48, 48, 48, 48];
    RBS.get(usize::from(control_resource_set_zero)).copied().unwrap_or(24)
}

#[cfg(all(test, feature = "std"))]
mod short_message_tests {
    #[test]
    fn coreset0_rbs_matches_table_13_6_and_the_dci_round_trips() {
        for i in 0..10u8 {
            assert_eq!(super::coreset0_rbs(i), u16::from(crate::coreset::n48_coreset_zero(i).unwrap().resource_blocks));
        }
        for (sm, rb) in [(0x80u8, 24u16), (0x40, 48), (0xc0, 24)] {
            let b = super::encode_short_message_dci(sm, rb).unwrap();
            assert_eq!(super::decode_short_message_dci(&b, rb), Some((0b10, sm)));
        }
    }
}

/// DCI format 1_0 with P-RNTI carrying only Short Messages (indicator 10; the scheduling fields reserved = 0), packed MSB first.
pub fn encode_short_message_dci(short_messages: u8, n_rb: u16) -> Result<Vec<u8>, String> {
    use crate::phy::dci_formats::sched::{layout_dci_1_0, Dci10Rnti, FallbackConfig};
    let l = layout_dci_1_0(FallbackConfig { n_rb, channel_access_bits: 0 }, Dci10Rnti::PRnti { trs_bits: 0 }, None).map_err(|e| format!("{e:?}"))?;
    let bits = l.pack(&[("short_message_indicator", u32::from(encode_short_message_indicator(false, true))), ("short_messages", u32::from(short_messages))]).map_err(|e| format!("{e:?}"))?;
    Ok(bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, b)| a | (u8::from(*b != 0) << (7 - i)))).collect())
}

/// Inverse of [`encode_short_message_dci`]: `(Short Messages Indicator, Short Messages)`.
pub fn decode_short_message_dci(bytes: &[u8], n_rb: u16) -> Option<(u8, u8)> {
    use crate::phy::dci_formats::sched::{layout_dci_1_0, Dci10Rnti, FallbackConfig};
    let l = layout_dci_1_0(FallbackConfig { n_rb, channel_access_bits: 0 }, Dci10Rnti::PRnti { trs_bits: 0 }, None).ok()?;
    let n = l.bits();
    let bits: Vec<u8> = (0..n).map(|i| bytes.get(i / 8).map(|b| (b >> (7 - i % 8)) & 1)).collect::<Option<Vec<u8>>>()?;
    let v = l.unpack(&bits).ok()?;
    Some((v.get("short_message_indicator")? as u8, v.get("short_messages")? as u8))
}

/// Inverse of [`short_message_indicator`].
pub fn encode_short_message_indicator(scheduling: bool, short_message: bool) -> u8 {
    u8::from(scheduling) | (u8::from(short_message) << 1)
}

/// Extended DRX (eDRX) Paging Hyperframe (PH) and Paging Time Window (PTW) check (TS 38.304 §7.4, `L23-037`).
/// `t_edrx_hframes` is the eDRX cycle in hyper-frames (1 hyper-frame = 1024 SFN = 10.24 s).
/// Returns `Some((ptw_start_sfn, ptw_end_sfn))` if `h_sfn` is a Paging Hyperframe for `ue_id_h`.
pub fn edrx_ptw_for_hsfn(h_sfn: u16, ue_id_h: u16, t_edrx_hframes: u16, ptw_frames: u16) -> Option<(u16, u16)> {
    let t = t_edrx_hframes.max(1);
    if (h_sfn % t) != (ue_id_h % t) {
        return None;
    }
    let i_e = (ue_id_h / t) % 4;
    let start = (256 * i_e) % 1024;
    let end = (start + ptw_frames.saturating_sub(1)) % 1024;
    Some((start, end))
}

/// Rel-17 Paging Early Indication (PEI) subgroup index (TS 38.304 §7.3, `L23-037`).
/// `ue_id`: `5G-S-TMSI mod 1024`, `n_subgroups`: configured subgroups per PO (1..=8).
pub fn pei_subgroup_id(ue_id: u16, n_subgroups: u8) -> u8 {
    let n = u16::from(n_subgroups.clamp(1, 8));
    (ue_id % n) as u8
}

#[cfg(test)]
mod edrx_pei_tests {
    use super::*;

    #[test]
    fn edrx_paging_hyperframe_and_pei_subgroup() {
        assert_eq!(edrx_ptw_for_hsfn(4, 4, 4, 128), Some((256, 383)));
        assert_eq!(edrx_ptw_for_hsfn(5, 4, 4, 128), None);
        assert_eq!(pei_subgroup_id(13, 4), 1);
        assert_eq!(pei_subgroup_id(13, 8), 5);
    }
}
