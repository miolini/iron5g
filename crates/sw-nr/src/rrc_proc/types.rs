//! Shared RRC procedure types: states, causes, timers (TS 38.331 7.1.1,
//! 7.3), and the actions the UE RRC entity asks its host to perform.

#[allow(unused_imports)]
use crate::prelude::*;

use super::config::BearerChange;

/// Time in milliseconds (virtual or real; the caller owns the clock).
pub type Ms = u64;

/// RRC state (TS 38.331 clause 4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RrcState {
    Idle,
    Inactive,
    Connected,
}

/// Release cause of 5.3.11 ("UE actions upon going to RRC_IDLE").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseCause {
    Other,
    RrcConnectionFailure,
    RrcResumeFailure,
}

/// `reestablishmentCause` (5.3.7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReestablishmentCause {
    ReconfigurationFailure,
    HandoverFailure,
    OtherFailure,
}

impl ReestablishmentCause {
    pub fn enum_index(self) -> u32 {
        match self {
            ReestablishmentCause::ReconfigurationFailure => 0,
            ReestablishmentCause::HandoverFailure => 1,
            ReestablishmentCause::OtherFailure => 2,
        }
    }
}

/// Cause of a detected radio link failure (5.3.10.4, subset).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RlfCause {
    T310Expiry,
    RandomAccessProblem,
    RlcMaxRetransmissions,
    /// Reconfiguration with sync failure: T304 expiry (VarRLF-Report `connectionFailureType` hof, 5.3.10.5).
    HandoverFailure,
}

/// Timers of the procedures in scope (TS 38.331 7.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerId {
    T300,
    T301,
    T302,
    /// Reconfiguration with sync (5.3.5.5.2): value `t304` of ReconfigurationWithSync.
    T304,
    T310,
    T311,
    T319,
    T320,
    T325,
    T380,
}

/// A set of one-shot timers in virtual milliseconds.
#[derive(Debug, Clone, Default)]
pub struct Timers {
    /// (id, expiry time, start time)
    running: Vec<(TimerId, Ms, Ms)>,
}

impl Timers {
    pub fn new() -> Self {
        Timers { running: Vec::new() }
    }

    /// Start (or restart) `id` for `dur` ms from `now`.
    pub fn start(&mut self, id: TimerId, now: Ms, dur: Ms) {
        self.stop(id);
        self.running.push((id, now + dur, now));
    }

    /// Stop `id`; true when it was running.
    pub fn stop(&mut self, id: TimerId) -> bool {
        let n = self.running.len();
        self.running.retain(|(t, _, _)| *t != id);
        self.running.len() != n
    }

    pub fn is_running(&self, id: TimerId) -> bool {
        self.running.iter().any(|(t, _, _)| *t == id)
    }

    /// Milliseconds left on `id` at `now`.
    pub fn remaining(&self, id: TimerId, now: Ms) -> Option<Ms> {
        self.running.iter().find(|(t, _, _)| *t == id).map(|(_, e, _)| e.saturating_sub(now))
    }

    /// Milliseconds `id` has been running at `now`.
    pub fn elapsed(&self, id: TimerId, now: Ms) -> Option<Ms> {
        self.running.iter().find(|(t, _, _)| *t == id).map(|(_, _, s)| now.saturating_sub(*s))
    }

    /// Stop every timer except those in `keep`.
    pub fn stop_all_except(&mut self, keep: &[TimerId]) {
        self.running.retain(|(t, _, _)| keep.contains(t));
    }

    /// Remove and return the timers that expired at or before `now`, earliest
    /// expiry first.
    pub fn expire(&mut self, now: Ms) -> Vec<TimerId> {
        let mut due: Vec<(TimerId, Ms)> = self.running.iter().filter(|(_, e, _)| *e <= now).map(|(t, e, _)| (*t, *e)).collect();
        due.sort_by_key(|(_, e)| *e);
        self.running.retain(|(_, e, _)| *e > now);
        due.into_iter().map(|(t, _)| t).collect()
    }
}

/// T300/T301/T319 (`ENUMERATED {ms100, ms200, ms300, ms400, ms600, ms1000, ms1500, ms2000}`, UE-TimersAndConstants).
pub const T300_FAMILY_MS: [u32; 8] = [100, 200, 300, 400, 600, 1000, 1500, 2000];
/// UE-TimersAndConstants t310 (`ms0..ms2000`).
pub const T310_UE_MS: [u32; 7] = [0, 50, 100, 200, 500, 1000, 2000];
/// RLF-TimersAndConstants t310 (`ms0..ms6000`).
pub const T310_RLF_MS: [u32; 9] = [0, 50, 100, 200, 500, 1000, 2000, 4000, 6000];
/// n310 (`n1, n2, n3, n4, n6, n8, n10, n20`).
pub const N310_VALUES: [u8; 8] = [1, 2, 3, 4, 6, 8, 10, 20];
/// n311 (`n1, n2, n3, n4, n5, n6, n8, n10`).
pub const N311_VALUES: [u8; 8] = [1, 2, 3, 4, 5, 6, 8, 10];
/// t311 (`ms1000..ms30000`).
pub const T311_MS: [u32; 7] = [1000, 3000, 5000, 10000, 15000, 20000, 30000];

/// Timer values and counters of UE-TimersAndConstants / RLF-TimersAndConstants.
///
/// There is no specification default: they are broadcast in SIB1
/// (`ue-TimersAndConstants`) and may be overridden per UE by
/// `RLF-TimersAndConstants` in the SpCellConfig. [`UeTimerConfig::lab`] is the
/// lab network's choice, not a spec constant (docs: PROGRESS.md Q-W8a).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UeTimerConfig {
    pub t300: u32,
    pub t301: u32,
    pub t310: u32,
    pub n310: u8,
    pub t311: u32,
    pub n311: u8,
    pub t319: u32,
}

impl UeTimerConfig {
    /// The lab network's choice (t300 ms2000, t301 ms1000, t310 ms1000, n310 n4,
    /// t311 ms3000, n311 n2, t319 ms1000), all allowed enumerators; replaced
    /// by SIB1 `ue-TimersAndConstants` when the cell broadcasts it.
    pub fn lab() -> Self {
        UeTimerConfig { t300: 2000, t301: 1000, t310: 1000, n310: 4, t311: 3000, n311: 2, t319: 1000 }
    }

    /// Read `ue-TimersAndConstants` from a decoded SIB1 value (the SEQUENCE).
    pub fn from_sib1_ue_timers(v: &crate::rrc::engine::V) -> Option<Self> {
        let idx = |n: &str| v.get(n).and_then(|x| x.int()).map(|i| i as usize);
        Some(UeTimerConfig {
            t300: *T300_FAMILY_MS.get(idx("t300")?)?,
            t301: *T300_FAMILY_MS.get(idx("t301")?)?,
            t310: *T310_UE_MS.get(idx("t310")?)?,
            n310: *N310_VALUES.get(idx("n310")?)?,
            t311: *T311_MS.get(idx("t311")?)?,
            n311: *N311_VALUES.get(idx("n311")?)?,
            t319: *T300_FAMILY_MS.get(idx("t319")?)?,
        })
    }
}

/// Indications to upper layers (NAS / the host application).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpperIndication {
    /// Failure to establish the RRC connection (T300 expiry, RRCReject).
    ConnectionEstablishmentFailure,
    /// Access barring applicable for all access categories except 0 and 2.
    AccessBarringApplicable { wait_time_s: Option<u8> },
    /// T302 expired or was stopped.
    BarringAlleviated,
    /// UE went to RRC_IDLE.
    ConnectionReleased(ReleaseCause),
    /// UE entered RRC_INACTIVE (suspend).
    ConnectionSuspended,
    /// The suspended connection was resumed.
    ConnectionResumed,
    /// Failure to resume (T319 expiry, integrity failure).
    ResumeFailure,
    /// Radio link failure detected and re-establishment failed or was not allowed.
    RadioLinkFailure(RlfCause),
}

/// Redirection target of an RRCRelease (`redirectedCarrierInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Redirect {
    Nr { arfcn: u32, ssb_scs_index: u32 },
    Eutra { earfcn: u32, cn_type_5gc: Option<bool> },
}

/// Why the host should run cell selection (TS 38.304 is outside this package).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellSelectionPurpose {
    /// T311 is running: select a suitable cell, then call `on_cell_selected`.
    Reestablishment,
    /// Entered RRC_IDLE.
    Idle,
    /// Entered RRC_IDLE with a redirection.
    Redirect(Redirect),
    /// Entered RRC_INACTIVE.
    Inactive,
}

/// What the UE RRC entity asks the host to do. Order within one returned
/// `Vec` is the order the spec lists the actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UeAction {
    /// UL-CCCH message (RRCReestablishmentRequest, RRCResumeRequest).
    SendCcch(Vec<u8>),
    /// UL-CCCH1 message (RRCResumeRequest1).
    SendCcch1(Vec<u8>),
    /// UL-DCCH message on SRB1.
    SendDcch(Vec<u8>),
    /// A radio bearer / cell group change decided by a configuration message.
    Bearer(BearerChange),
    /// A dedicated NAS message for the upper layers.
    DeliverNas(Vec<u8>),
    ResetMac,
    /// Re-establish RLC for all established RBs (5.3.3.7).
    ReestablishRlcAll,
    /// Suspend all RBs except SRB0 (5.3.7.2, 5.3.8.3).
    SuspendRbs,
    ResumeRbs,
    /// Resume SRB1 only (5.3.7.4, 5.3.13.3).
    ResumeSrb1,
    ReestablishPdcpSrb1,
    ReestablishRlcSrb1,
    /// Suspend integrity protection and ciphering for SRB1 (5.3.7.4).
    SuspendSrb1Security,
    /// Resume integrity protection and ciphering for SRB1 with the keys of `SetSecurity`.
    ResumeSrb1Security,
    /// New K_gNB (and algorithms); the host derives K_RRCenc/int, K_UPenc/int.
    SetSecurity { k_gnb: [u8; 32], ciphering: u8, integrity: u8 },
    /// masterKeyUpdate with keySetChangeIndicator: derive K_gNB from K_AMF (5.3.5.7); the host owns K_AMF.
    RekeyFromKamf { next_hop_chaining_count: u8 },
    /// T380 expired in RRC_INACTIVE: a periodic RNA update (resume with cause rna-Update) is due.
    RnaUpdateDue,
    /// Release all radio resources (RLC, PDCP, SDAP, MAC configuration), 5.3.11.
    ReleaseAllBearers,
    /// Abort a running random access procedure (T300 expiry).
    AbortRandomAccess,
    /// 5.3.5.5.2 executed: synchronise to the target SpCell, apply `new_c_rnti`, and start random access on it
    /// (contention-free with `cfra` = (SSB index, ra-PreambleIndex) when rach-ConfigDedicated provides it).
    ExecuteReconfigurationWithSync { target_pci: u16, new_c_rnti: u16, cfra: Option<(u8, u8)> },
    /// 5.3.5.8.3 (T304 expiry): release the dedicated preambles and the target configuration (and the pending
    /// RRCReconfigurationComplete), revert to the source PCell configuration (`pci`, `c_rnti`).
    RevertToSourceConfig { pci: u16, c_rnti: u16 },
    CellSelection(CellSelectionPurpose),
    Indicate(UpperIndication),
    StateChanged { from: RrcState, to: RrcState },
}

/// The `reconfigurationWithSync` (and `masterKeyUpdate`) of an RRCReconfiguration as the UE applies it (5.3.5.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconfigWithSync {
    /// spCellConfigCommon.physCellId of the target SpCell.
    pub target_pci: u16,
    /// SSB ARFCN of the target (frequencyInfoDL; the source's when absent).
    pub target_arfcn_dl: u32,
    pub new_c_rnti: u16,
    /// `t304` in ms (one of ms50 .. ms10000 of the enumeration).
    pub t304_ms: u32,
    /// masterKeyUpdate.nextHopChainingCount (5.3.5.7); `None` without masterKeyUpdate.
    pub ncc: Option<u8>,
    /// rach-ConfigDedicated CFRA resource (SSB index, ra-PreambleIndex).
    pub cfra: Option<(u8, u8)>,
}

/// Errors of the RRC procedures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RrcProcError {
    /// UPER encode/decode failure.
    Uper(String),
    /// A message that is not valid in this state / not expected here.
    Unexpected(&'static str),
    /// Access attempt barred (T302 running).
    Barred,
    /// The procedure needs UE context that is absent.
    NoContext(&'static str),
    /// Malformed field value.
    Invalid(String),
}

impl From<crate::rrc::engine::UperError> for RrcProcError {
    fn from(e: crate::rrc::engine::UperError) -> Self {
        RrcProcError::Uper(format!("{e:?}"))
    }
}

/// SCG failure cause (TS 38.331 §5.7.3 `FailureReportSCG`, `L23-041`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScgFailureCause {
    T310Expiry,
    RandomAccessProblem,
    RlcMaxNumRetx,
    SynchReconfigFailureScg,
    ScgReconfigFailure,
    Srb3IntegrityFailure,
}

/// MCG failure cause (TS 38.331 §5.7.3b `FailureReportMCG`, `L23-041`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McgFailureCause {
    T310Expiry,
    RandomAccessProblem,
    RlcMaxNumRetx,
    T312Expiry,
}

/// Structured MCG/SCG failure report carried in `SCGFailureInformation` / `MCGFailureInformation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellGroupFailureReport {
    Scg { cause: ScgFailureCause, meas_result_freq_list: Vec<(u32, i16)> },
    Mcg { cause: McgFailureCause, meas_result_freq_list: Vec<(u32, i16)> },
}

#[cfg(test)]
mod failure_report_tests {
    use super::*;

    #[test]
    fn mcg_and_scg_failure_reports_construct_cleanly() {
        let scg = CellGroupFailureReport::Scg { cause: ScgFailureCause::T310Expiry, meas_result_freq_list: vec![(640_000, -105)] };
        let mcg = CellGroupFailureReport::Mcg { cause: McgFailureCause::RlcMaxNumRetx, meas_result_freq_list: vec![(633_334, -112)] };
        assert_ne!(scg, mcg);
        let uai = UeAssistancePreference { delay_budget_ms: Some(20), max_bw_mhz: Some(40), max_mimo_layers: Some(2), overheating: true };
        assert!(uai.overheating);
        let mdt = LoggedMdtReport { cell_id: 0x1001, rsrp_dbm: -96, rsrq_db: -11, timestamp_ms: 12_000 };
        assert_eq!(mdt.cell_id, 0x1001);
        for sib in [
            ExtendedSib::Sib4 { inter_freq_arfcns: vec![633_334, 653_334] },
            ExtendedSib::Sib5 { eutra_arfcns: vec![1850] },
            ExtendedSib::Sib10 { hrnn: "Iron5G-SNPN".into() },
            ExtendedSib::Sib11 { idle_meas_enabled: true },
            ExtendedSib::Sib12 { sl_freq_arfcn: 640_000 },
            ExtendedSib::Sib15 { disaster_roaming: true },
            ExtendedSib::Sib16 { slice_priorities: vec![(1, 5), (2, 7)] },
            ExtendedSib::Sib17 { trs_idle_present: true },
            ExtendedSib::Sib18 { gin_count: 2 },
            ExtendedSib::Sib20 { mcch_rep_period_rf: 32 },
            ExtendedSib::Sib21 { mbs_freq_arfcn: 640_000 },
        ] {
            assert!(sib.sib_number() >= 4 && sib.sib_number() <= 21);
        }
    }
}

/// Extended SIB4–SIB21 information blocks (TS 38.331 §6.3.1, `L23-029`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedSib {
    Sib4 { inter_freq_arfcns: Vec<u32> },
    Sib5 { eutra_arfcns: Vec<u32> },
    Sib10 { hrnn: String },
    Sib11 { idle_meas_enabled: bool },
    Sib12 { sl_freq_arfcn: u32 },
    Sib15 { disaster_roaming: bool },
    Sib16 { slice_priorities: Vec<(u8, u8)> },
    Sib17 { trs_idle_present: bool },
    Sib18 { gin_count: u8 },
    Sib20 { mcch_rep_period_rf: u16 },
    Sib21 { mbs_freq_arfcn: u32 },
}

impl ExtendedSib {
    pub fn sib_number(&self) -> u8 {
        match self {
            Self::Sib4 { .. } => 4,
            Self::Sib5 { .. } => 5,
            Self::Sib10 { .. } => 10,
            Self::Sib11 { .. } => 11,
            Self::Sib12 { .. } => 12,
            Self::Sib15 { .. } => 15,
            Self::Sib16 { .. } => 16,
            Self::Sib17 { .. } => 17,
            Self::Sib18 { .. } => 18,
            Self::Sib20 { .. } => 20,
            Self::Sib21 { .. } => 21,
        }
    }
}

/// UE Assistance Information preferences (TS 38.331 §5.7.4, `L23-042`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UeAssistancePreference {
    pub delay_budget_ms: Option<i16>,
    pub max_bw_mhz: Option<u16>,
    pub max_mimo_layers: Option<u8>,
    pub overheating: bool,
}

/// Logged MDT measurement entry returned in `UEInformationResponse` (TS 38.331 §5.7.10, `L23-042`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedMdtReport {
    pub cell_id: u64,
    pub rsrp_dbm: i16,
    pub rsrq_db: i16,
    pub timestamp_ms: u64,
}
