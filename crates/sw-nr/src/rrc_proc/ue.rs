//! UE RRC entity (TS 38.331 V19.4.0 clause 5): state machine and procedures.
//!
//! RRC_IDLE / RRC_INACTIVE / RRC_CONNECTED with connection establishment
//! (5.3.3: T300, T302), RRCReconfiguration (5.3.5), re-establishment
//! (5.3.7: T301, T311), release (5.3.8: idle, suspend, redirect, T320, T325,
//! T380), RLF (5.3.10: N310, N311, T310), resume (5.3.13: T319), capability
//! transfer (5.6.1) and counter check (5.3.6). `no_std` + `alloc`.
//!
//! The entity owns no radio. The host (the modem) feeds it received RRC
//! PDUs, L1/L2 indications and the clock, and performs the returned
//! [`UeAction`]s. Procedure text is cited per function.

#[allow(unused_imports)]
use crate::prelude::*;

use super::cap::UeCapability;
use super::config::{Applied, BearerChange, BearerProfile, RadioConfig};
use super::msg::{self, bits, int};
use super::types::*;
use crate::kdf5g::{k_as, k_gnb_star_horizontal, k_gnb_star_vertical, AsKeyType, NhChain};
use crate::nas_security::nia;
use crate::rrc::engine::V;

/// Identity and place of the current PCell as the UE knows them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ConnContext {
    pub c_rnti: u16,
    pub pci: u16,
    /// 36-bit NR cell identity (SIB1 cellIdentity).
    pub cell_identity: u64,
    pub arfcn_dl: u32,
}

/// A candidate cell found by cell selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellInfo {
    pub pci: u16,
    pub cell_identity: u64,
    pub arfcn_dl: u32,
    pub suitable: bool,
}

/// AS security state (TS 33.501 6.2, 6.8).
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct AsSecurity {
    pub k_gnb: [u8; 32],
    pub ciphering: u8,
    pub integrity: u8,
    /// NCC of the NH/K_gNB the key was derived from (0 for the initial K_gNB).
    pub ncc: u8,
    pub nh: Option<NhChain>,
}

impl AsSecurity {
    fn k_rrc_int(&self) -> [u8; 16] {
        k_as(&self.k_gnb, AsKeyType::RrcIntegrity, self.integrity)
    }
}

/// Stored UE Inactive AS context (5.3.8.3 suspend, 5.3.13.3 restore).
#[derive(Debug, Clone)]
pub struct InactiveContext {
    pub full_i_rnti: Vec<u8>,
    pub short_i_rnti: Vec<u8>,
    pub ran_paging_cycle: u32,
    /// `nextHopChainingCount` of the RRCRelease.
    pub next_hop_chaining_count: u8,
    pub t380_minutes: Option<u32>,
    pub rna_info: Option<V>,
    pub config: RadioConfig,
    pub sec: AsSecurity,
    pub ctx: ConnContext,
}

/// `VarConnEstFailReport` (5.3.3.7), reduced to what is observable here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnEstFailReport {
    pub number_of_conn_fail: u8,
    pub failed_cell_identity: Option<u64>,
    pub resume_failure: bool,
}

/// `VarRLF-Report` (5.3.10.5), reduced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RlfReport {
    pub cause: RlfCause,
    pub pci: u16,
    pub no_suitable_cell_found: bool,
}

#[derive(Debug, Clone, Default)]
pub struct UeVars {
    pub conn_est_fail_report: Option<ConnEstFailReport>,
    pub rlf_report: Option<RlfReport>,
    pub pending_rna_update: bool,
    /// Stored `cellReselectionPriorities` of the last RRCRelease (T320).
    pub stored_reselection_priorities: Option<V>,
    /// Stored `deprioritisationReq` (T325): (type index, timer index).
    pub deprioritisation: Option<(u32, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Procedure {
    None,
    Setup,
    Reestablishment { cause: ReestablishmentCause, cell: Option<CellInfo> },
    Resume,
}

/// A deferred RRCRelease (5.3.8.3: act 60 ms after reception or when the
/// acknowledgement arrives, whichever is earlier).
#[derive(Debug, Clone)]
struct PendingRelease {
    ies: V,
    due: Ms,
}

/// Delay of RRCRelease processing (5.3.8.3).
pub const RELEASE_DELAY_MS: Ms = 60;

/// K_gNB* for a re-establishment, resume or key update (TS 33.501 6.9.2.3,
/// A.11): horizontal derivation from the current K_gNB when `ncc` equals the
/// stored NCC, otherwise vertical derivation from the NH of that NCC (needs
/// the NH chain, i.e. K_AMF).
pub fn derive_security(base: &AsSecurity, ncc: u8, pci: u16, arfcn_dl: u32) -> Result<AsSecurity, RrcProcError> {
    let mut nh = base.nh.clone();
    let k = if ncc == base.ncc {
        k_gnb_star_horizontal(&base.k_gnb, pci, arfcn_dl)
    } else {
        let chain = nh.as_mut().ok_or(RrcProcError::NoContext("K_AMF for vertical key derivation"))?;
        let mut found = None;
        for _ in 0..8 {
            let (c, key) = chain.next_hop();
            if c == ncc {
                found = Some(key);
                break;
            }
        }
        k_gnb_star_vertical(&found.ok_or(RrcProcError::Invalid("nextHopChainingCount".into()))?, pci, arfcn_dl)
    };
    Ok(AsSecurity { k_gnb: k, ciphering: base.ciphering, integrity: base.integrity, ncc, nh })
}

/// shortMAC-I / resumeMAC-I: the 16 least significant bits of the NIA MAC-I
/// over the ASN.1 encoded MAC input variable, COUNT, BEARER and DIRECTION all
/// ones (5.3.7.4, 5.3.13.3).
pub fn mac_i_16(sec: &AsSecurity, source_pci: u16, target_cell_identity: u64, source_c_rnti: u16) -> Result<[u8; 2], RrcProcError> {
    let input = msg::mac_input(source_pci, target_cell_identity, source_c_rnti)?;
    let mac = nia(sec.integrity, &sec.k_rrc_int(), 0xffff_ffff, 0x1f, 1, &input, input.len() * 8).map_err(|_| RrcProcError::Invalid("integrity algorithm".into()))?;
    Ok([mac[2], mac[3]])
}

pub struct RrcUe {
    state: RrcState,
    timers: Timers,
    tc: UeTimerConfig,
    pub config: RadioConfig,
    profile: BearerProfile,
    caps: UeCapability,
    sec: Option<AsSecurity>,
    pub vars: UeVars,
    n310: u8,
    n311: u8,
    pub ctx: ConnContext,
    proc: Procedure,
    inactive: Option<InactiveContext>,
    /// Keys derived for a resume attempt (applied to lower layers at once but
    /// discarded when the attempt fails, 5.3.15.2).
    resume_sec: Option<AsSecurity>,
    pending_release: Option<PendingRelease>,
    /// Source PCell context and keys kept while T304 runs (5.3.5.8.3 reverts to them).
    ho_source: Option<(ConnContext, AsSecurity)>,
    /// PDCP COUNTs of the DRBs (UL, DL) for the counter check.
    drb_counts: Vec<(u8, u32, u32)>,
    /// An RRC re-establishment completed (5.3.7.5 resumes SRB1 only): the first RRCReconfiguration after it resumes the
    /// suspended SRB2 and DRBs once its RRCReconfigurationComplete is submitted (5.3.5.3).
    resume_after_reconfiguration: bool,
    pub log: Vec<String>,
}

fn period_minutes(idx: u32, table: &[u32]) -> Option<u32> {
    table.get(idx as usize).copied()
}

impl RrcUe {
    pub fn new(caps: UeCapability, profile: BearerProfile, tc: UeTimerConfig) -> Self {
        RrcUe {
            state: RrcState::Idle,
            timers: Timers::new(),
            tc,
            config: RadioConfig::default(),
            profile,
            caps,
            sec: None,
            vars: UeVars::default(),
            n310: 0,
            n311: 0,
            ctx: ConnContext::default(),
            proc: Procedure::None,
            inactive: None,
            resume_sec: None,
            pending_release: None,
            ho_source: None,
            drb_counts: Vec::new(),
            resume_after_reconfiguration: false,
            log: Vec::new(),
        }
    }

    pub fn state(&self) -> RrcState {
        self.state
    }

    pub fn timers(&self) -> &Timers {
        &self.timers
    }

    pub fn timer_config(&self) -> UeTimerConfig {
        self.tc
    }

    /// Replace the SIB1 timers and constants (5.2.2.4.2: new SIB1).
    pub fn set_timer_config(&mut self, tc: UeTimerConfig) {
        self.tc = tc;
    }

    pub fn inactive_context(&self) -> Option<&InactiveContext> {
        self.inactive.as_ref()
    }

    pub fn as_security_active(&self) -> bool {
        self.sec.is_some()
    }

    pub fn security(&self) -> Option<&AsSecurity> {
        self.sec.as_ref()
    }

    /// Identity of the serving cell (C-RNTI, PCI, cell identity, DL ARFCN).
    pub fn set_cell_context(&mut self, ctx: ConnContext) {
        self.ctx = ctx;
    }

    /// AS security was activated (SecurityModeCommand accepted): K_gNB, the
    /// selected algorithms, and optionally K_AMF for vertical key derivation.
    pub fn set_as_security(&mut self, k_gnb: [u8; 32], ciphering: u8, integrity: u8, k_amf: Option<[u8; 32]>) {
        let nh = k_amf.map(|k| NhChain::new(k, k_gnb));
        self.sec = Some(AsSecurity { k_gnb, ciphering, integrity, ncc: 0, nh });
    }

    /// PDCP COUNT (UL, DL) of a DRB, updated by the host for the counter check.
    pub fn set_drb_count(&mut self, drb_id: u8, ul: u32, dl: u32) {
        match self.drb_counts.iter_mut().find(|c| c.0 == drb_id) {
            Some(c) => *c = (drb_id, ul, dl),
            None => self.drb_counts.push((drb_id, ul, dl)),
        }
    }

    fn change(&mut self, to: RrcState, a: &mut Vec<UeAction>) {
        if self.state != to {
            a.push(UeAction::StateChanged { from: self.state, to });
            self.log.push(format!("rrc: state {:?} -> {:?}", self.state, to));
            self.state = to;
        }
    }

    // ---------------------------------------------------------------- 5.3.3

    /// 5.3.3.2: upper layers request an RRC connection while in RRC_IDLE. The
    /// host sends the RRCSetupRequest (5.3.3.3, built by random access) and
    /// has T300 started here. `Err(Barred)` while T302 runs.
    pub fn connection_request(&mut self, now: Ms) -> Result<(), RrcProcError> {
        if self.state != RrcState::Idle {
            return Err(RrcProcError::Unexpected("connection request outside RRC_IDLE"));
        }
        if self.timers.is_running(TimerId::T302) {
            return Err(RrcProcError::Barred);
        }
        self.timers.start(TimerId::T300, now, u64::from(self.tc.t300));
        self.proc = Procedure::Setup;
        Ok(())
    }

    /// 5.3.3.4: RRCSetup received (also the answer to a re-establishment or
    /// resume request). SRB1 gets the default configuration.
    pub fn on_rrc_setup(&mut self, now: Ms) -> Vec<UeAction> {
        let _ = now;
        let mut a = Vec::new();
        let was_reest_or_resume = matches!(self.proc, Procedure::Reestablishment { .. } | Procedure::Resume);
        if was_reest_or_resume {
            // release the old configuration and security context (5.3.3.4, first branch)
            a.push(UeAction::ResetMac);
            a.push(UeAction::ReleaseAllBearers);
            self.config = RadioConfig::default();
            self.sec = None;
            self.inactive = None;
            self.resume_sec = None;
            self.timers.stop(TimerId::T301);
            self.timers.stop(TimerId::T319);
            self.timers.stop(TimerId::T380);
            self.timers.stop(TimerId::T311);
        }
        self.timers.stop(TimerId::T300);
        if self.timers.stop(TimerId::T302) {
            a.push(UeAction::Indicate(UpperIndication::BarringAlleviated));
        }
        self.config = RadioConfig::after_setup();
        self.proc = Procedure::None;
        self.n310 = 0;
        self.n311 = 0;
        self.change(RrcState::Connected, &mut a);
        a
    }

    /// 5.3.15.2: RRCReject received.
    pub fn on_rrc_reject(&mut self, now: Ms, wait_time_s: Option<u8>) -> Vec<UeAction> {
        let mut a = Vec::new();
        let was_resume = self.proc == Procedure::Resume;
        self.timers.stop(TimerId::T300);
        self.timers.stop(TimerId::T319);
        self.timers.stop(TimerId::T302);
        a.push(UeAction::ResetMac);
        if let Some(w) = wait_time_s {
            self.timers.start(TimerId::T302, now, u64::from(w) * 1000);
        }
        a.push(UeAction::Indicate(UpperIndication::AccessBarringApplicable { wait_time_s }));
        if was_resume {
            // stay in RRC_INACTIVE; the keys derived for the attempt are discarded
            self.resume_sec = None;
            a.push(UeAction::Indicate(UpperIndication::ResumeFailure));
        } else {
            a.push(UeAction::Indicate(UpperIndication::ConnectionEstablishmentFailure));
        }
        self.proc = Procedure::None;
        a
    }

    /// 5.3.3.8: upper layers abort connection establishment.
    pub fn abort_connection_establishment(&mut self) -> Vec<UeAction> {
        let mut a = Vec::new();
        if self.timers.stop(TimerId::T300) {
            a.push(UeAction::ResetMac);
            a.push(UeAction::ReestablishRlcAll);
        }
        self.proc = Procedure::None;
        a
    }

    // --------------------------------------------------------------- timers

    /// Run expired timers at `now`.
    pub fn tick(&mut self, now: Ms) -> Vec<UeAction> {
        let mut a = Vec::new();
        if let Some(p) = &self.pending_release {
            if now >= p.due {
                let p = self.pending_release.take().unwrap();
                a.extend(self.execute_release(now, &p.ies));
            }
        }
        for t in self.timers.expire(now) {
            match t {
                TimerId::T300 => a.extend(self.t300_expiry(now)),
                TimerId::T301 => {
                    // 5.3.7.7
                    a.extend(self.go_idle(now, ReleaseCause::RrcConnectionFailure, None, None, true));
                }
                TimerId::T302 => a.push(UeAction::Indicate(UpperIndication::BarringAlleviated)),
                TimerId::T304 => a.extend(self.t304_expiry(now)),
                TimerId::T310 => a.extend(self.detect_rlf(now, RlfCause::T310Expiry)),
                TimerId::T311 => {
                    // 5.3.7.6
                    if let Some(r) = self.vars.rlf_report.as_mut() {
                        r.no_suitable_cell_found = true;
                    }
                    a.extend(self.go_idle(now, ReleaseCause::RrcConnectionFailure, None, None, true));
                }
                TimerId::T319 => a.extend(self.t319_expiry(now)),
                TimerId::T320 => {
                    // 5.3.8.4: discard the dedicated reselection priorities
                    self.vars.stored_reselection_priorities = None;
                }
                TimerId::T325 => self.vars.deprioritisation = None,
                TimerId::T380 => {
                    // 5.3.13.8: periodic RNA update is due
                    self.vars.pending_rna_update = true;
                    a.push(UeAction::RnaUpdateDue);
                }
            }
        }
        a
    }

    /// 5.3.3.7: T300 expiry.
    fn t300_expiry(&mut self, _now: Ms) -> Vec<UeAction> {
        let mut a = vec![UeAction::ResetMac, UeAction::ReestablishRlcAll, UeAction::AbortRandomAccess];
        let rep = self.vars.conn_est_fail_report.get_or_insert_with(Default::default);
        rep.failed_cell_identity = Some(self.ctx.cell_identity);
        rep.resume_failure = false;
        if rep.number_of_conn_fail < 8 {
            rep.number_of_conn_fail += 1;
        }
        a.push(UeAction::Indicate(UpperIndication::ConnectionEstablishmentFailure));
        self.proc = Procedure::None;
        a
    }

    // --------------------------------------------------------------- 5.3.10

    /// T310 is running (L1 then monitors with the no-DRX periods, TS 38.133 8.1.6).
    pub fn t310_running(&self) -> bool {
        self.timers.is_running(TimerId::T310)
    }

    /// A new out-of-sync indication from L1 (radio link monitoring).
    pub fn on_out_of_sync(&mut self, now: Ms) -> Vec<UeAction> {
        if self.state != RrcState::Connected {
            return Vec::new();
        }
        self.n311 = 0;
        self.n310 = self.n310.saturating_add(1);
        let (_, n310, _) = self.rlf_params();
        // 5.3.10.1: N310 out-of-sync "while neither T300, T301, T304, T311, T316 nor T319 are running" (T316 not modelled)
        let blocked = [TimerId::T300, TimerId::T301, TimerId::T304, TimerId::T311, TimerId::T319].iter().any(|t| self.timers.is_running(*t));
        if self.n310 >= n310 && !blocked && !self.timers.is_running(TimerId::T310) {
            let (t310, _, _) = self.rlf_params();
            self.timers.start(TimerId::T310, now, u64::from(t310));
            self.log.push("rrc: T310 started (N310 out-of-sync indications)".into());
        }
        Vec::new()
    }

    /// A new in-sync indication from L1 (5.3.10.2).
    pub fn on_in_sync(&mut self, _now: Ms) -> Vec<UeAction> {
        self.n310 = 0;
        self.n311 = self.n311.saturating_add(1);
        let (_, _, n311) = self.rlf_params();
        if self.timers.is_running(TimerId::T310) && self.n311 >= n311 {
            self.timers.stop(TimerId::T310);
            self.n311 = 0;
            self.log.push("rrc: T310 stopped (N311 in-sync indications)".into());
        }
        Vec::new()
    }

    /// (T310 ms, N310, N311): RLF-TimersAndConstants of the cell group when
    /// configured, otherwise SIB1 UE-TimersAndConstants.
    fn rlf_params(&self) -> (u32, u8, u8) {
        match self.config.rlf {
            Some(r) => (r.t310_ms, r.n310, r.n311),
            None => (self.tc.t310, self.tc.n310, self.tc.n311),
        }
    }

    fn t311_ms(&self) -> u32 {
        self.config.rlf.and_then(|r| r.t311_ms).unwrap_or(self.tc.t311)
    }

    /// Random access problem indication from the MCG MAC (5.3.10.3).
    pub fn on_random_access_problem(&mut self, now: Ms) -> Vec<UeAction> {
        // 5.3.10.3: "upon random access problem indication from MCG MAC while neither T300, T301, T304, T311 nor T319 are running"
        let blocked = [TimerId::T300, TimerId::T301, TimerId::T304, TimerId::T311, TimerId::T319].iter().any(|t| self.timers.is_running(*t));
        if self.state == RrcState::Connected && !blocked {
            self.detect_rlf(now, RlfCause::RandomAccessProblem)
        } else {
            Vec::new()
        }
    }

    /// RLC reached the maximum number of retransmissions (5.3.10.3).
    pub fn on_rlc_max_retransmissions(&mut self, now: Ms) -> Vec<UeAction> {
        if self.state == RrcState::Connected {
            self.detect_rlf(now, RlfCause::RlcMaxRetransmissions)
        } else {
            Vec::new()
        }
    }

    /// 5.3.10.3: radio link failure of the MCG.
    fn detect_rlf(&mut self, now: Ms, cause: RlfCause) -> Vec<UeAction> {
        if self.state != RrcState::Connected {
            return Vec::new();
        }
        self.timers.stop(TimerId::T310);
        self.log.push(format!("rrc: radio link failure ({cause:?})"));
        if self.sec.is_none() {
            // AS security not activated
            let mut a = vec![UeAction::Indicate(UpperIndication::RadioLinkFailure(cause))];
            a.extend(self.go_idle(now, ReleaseCause::Other, None, None, true));
            return a;
        }
        self.vars.rlf_report = Some(RlfReport { cause, pci: self.ctx.pci, no_suitable_cell_found: false });
        if !self.config.srb2_and_drb() {
            // security active but SRB2 and at least one DRB not set up
            let mut a = vec![UeAction::Indicate(UpperIndication::RadioLinkFailure(cause))];
            a.extend(self.go_idle(now, ReleaseCause::RrcConnectionFailure, None, None, true));
            return a;
        }
        self.start_reestablishment(now, ReestablishmentCause::OtherFailure)
    }

    // ---------------------------------------------------------------- 5.3.7

    /// 5.3.7.2: initiation of the re-establishment procedure.
    pub fn start_reestablishment(&mut self, now: Ms, cause: ReestablishmentCause) -> Vec<UeAction> {
        let mut a = Vec::new();
        self.timers.stop(TimerId::T310);
        let t311 = self.t311_ms();
        self.timers.start(TimerId::T311, now, u64::from(t311));
        a.push(UeAction::ResetMac);
        a.push(UeAction::SuspendRbs);
        self.proc = Procedure::Reestablishment { cause, cell: None };
        a.push(UeAction::CellSelection(CellSelectionPurpose::Reestablishment));
        a
    }

    /// Integrity check failure on SRB1/SRB2 (5.3.7.2), not on RRCReestablishment.
    pub fn on_integrity_failure(&mut self, now: Ms) -> Vec<UeAction> {
        if self.state == RrcState::Connected && self.proc == Procedure::None && self.sec.is_some() {
            self.start_reestablishment(now, ReestablishmentCause::OtherFailure)
        } else if self.timers.is_running(TimerId::T319) {
            // 5.3.13.5: integrity check failure while T319 is running
            self.go_idle(now, ReleaseCause::RrcResumeFailure, None, None, true)
        } else {
            Vec::new()
        }
    }

    /// Cell selection while T311 runs found `cell` (5.3.7.3, 5.3.7.4).
    pub fn on_cell_selected(&mut self, now: Ms, cell: CellInfo) -> Result<Vec<UeAction>, RrcProcError> {
        let Procedure::Reestablishment { cause, .. } = self.proc.clone() else {
            return Err(RrcProcError::Unexpected("cell selection outside re-establishment"));
        };
        if !self.timers.is_running(TimerId::T311) || !cell.suitable {
            return Ok(Vec::new());
        }
        self.timers.stop(TimerId::T311);
        let sec = self.sec.clone().ok_or(RrcProcError::NoContext("AS security"))?;
        let mac = mac_i_16(&sec, self.ctx.pci, cell.cell_identity, self.ctx.c_rnti)?;
        let ies = V::seq(vec![
            ("ue-Identity", V::seq(vec![("c-RNTI", int(i64::from(self.ctx.c_rnti))), ("physCellId", int(i64::from(self.ctx.pci))), ("shortMAC-I", bits(&mac, 16))])),
            ("reestablishmentCause", V::Enum(cause.enum_index())),
            ("spare", bits(&[0], 1)),
        ]);
        let pdu = msg::enc_ul_ccch("rrcReestablishmentRequest", ies)?;
        self.proc = Procedure::Reestablishment { cause, cell: Some(cell) };
        self.timers.start(TimerId::T301, now, u64::from(self.tc.t301));
        Ok(vec![
            UeAction::ReestablishPdcpSrb1,
            UeAction::ReestablishRlcSrb1,
            UeAction::SuspendSrb1Security,
            UeAction::ResumeSrb1,
            UeAction::SendCcch(pdu),
        ])
    }

    /// T301 running and the selected cell is no longer suitable (5.3.7.7).
    pub fn on_selected_cell_unsuitable(&mut self, now: Ms) -> Vec<UeAction> {
        if self.timers.is_running(TimerId::T301) {
            self.go_idle(now, ReleaseCause::RrcConnectionFailure, None, None, true)
        } else {
            Vec::new()
        }
    }

    fn derive_k_gnb_for(&mut self, base: &AsSecurity, ncc: u8, cell: &CellInfo) -> Result<AsSecurity, RrcProcError> {
        derive_security(base, ncc, cell.pci, cell.arfcn_dl)
    }

    /// 5.3.7.5: RRCReestablishment received; `integrity_ok` is the result of
    /// the lower layers' check with the keys derived from the new K_gNB.
    pub fn on_rrc_reestablishment(&mut self, now: Ms, tx: u8, next_hop_chaining_count: u8, integrity_ok: bool) -> Result<Vec<UeAction>, RrcProcError> {
        let Procedure::Reestablishment { cell: Some(cell), .. } = self.proc.clone() else {
            return Err(RrcProcError::Unexpected("RRCReestablishment without a request"));
        };
        self.timers.stop(TimerId::T301);
        let base = self.sec.clone().ok_or(RrcProcError::NoContext("AS security"))?;
        let new = self.derive_k_gnb_for(&base, next_hop_chaining_count, &cell);
        let new = match (new, integrity_ok) {
            (Ok(n), true) => n,
            _ => return Ok(self.go_idle(now, ReleaseCause::RrcConnectionFailure, None, None, true)),
        };
        let mut a = vec![UeAction::SetSecurity { k_gnb: new.k_gnb, ciphering: new.ciphering, integrity: new.integrity }, UeAction::ResumeSrb1Security];
        self.sec = Some(new);
        self.ctx.pci = cell.pci;
        self.ctx.cell_identity = cell.cell_identity;
        self.ctx.arfcn_dl = cell.arfcn_dl;
        self.proc = Procedure::None;
        self.n310 = 0;
        self.n311 = 0;
        // 5.3.7.5: report availability flags (Rel-16 ue-MeasurementsAvailable-r16)
        let mut avail = Vec::new();
        if self.vars.conn_est_fail_report.is_some() {
            avail.push(("connEstFailInfoAvailable-r16", V::Enum(0)));
        }
        if self.vars.rlf_report.is_some() {
            avail.push(("rlf-InfoAvailable-r16", V::Enum(0)));
        }
        let rc = if avail.is_empty() {
            V::seq(vec![])
        } else {
            V::seq(vec![("nonCriticalExtension", V::seq(vec![("ue-MeasurementsAvailable-r16", V::seq(avail))]))])
        };
        a.push(UeAction::SendDcch(msg::enc_ul_dcch("rrcReestablishmentComplete", Some(tx), rc)?));
        // SRB2 and the DRBs stay suspended until the first RRCReconfiguration (5.3.5.3), which re-establishes their PDCP
        // and RLC (reestablishPDCP / reestablishRLC)
        self.resume_after_reconfiguration = true;
        Ok(a)
    }

    // ----------------------------------------------------------------- 5.3.11

    /// 5.3.11: actions upon going to RRC_IDLE. `wait_time_s` is the waitTime
    /// of the RRCRelease that triggered it; `from_release` is true unless the
    /// trigger was an RRCRelease (affects stored reselection priorities).
    pub fn go_idle(&mut self, now: Ms, cause: ReleaseCause, wait_time_s: Option<u8>, redirect: Option<Redirect>, not_from_release_message: bool) -> Vec<UeAction> {
        let mut a = vec![UeAction::ResetMac];
        self.resume_after_reconfiguration = false;
        let leaving_inactive = self.state == RrcState::Inactive;
        if let Some(w) = wait_time_s {
            self.timers.stop(TimerId::T302);
            self.timers.start(TimerId::T302, now, u64::from(w) * 1000);
            a.push(UeAction::Indicate(UpperIndication::AccessBarringApplicable { wait_time_s: Some(w) }));
        } else if self.timers.stop(TimerId::T302) {
            a.push(UeAction::Indicate(UpperIndication::BarringAlleviated));
        }
        if leaving_inactive && not_from_release_message {
            self.vars.stored_reselection_priorities = None;
            self.timers.stop(TimerId::T320);
        }
        self.timers.stop_all_except(&[TimerId::T302, TimerId::T320, TimerId::T325]);
        self.inactive = None;
        self.resume_sec = None;
        self.pending_release = None;
        self.vars.pending_rna_update = false;
        self.config = RadioConfig::default();
        self.sec = None;
        self.proc = Procedure::None;
        self.n310 = 0;
        self.n311 = 0;
        a.push(UeAction::ReleaseAllBearers);
        self.change(RrcState::Idle, &mut a);
        a.push(UeAction::Indicate(UpperIndication::ConnectionReleased(cause)));
        a.push(UeAction::CellSelection(match redirect {
            Some(r) => CellSelectionPurpose::Redirect(r),
            None => CellSelectionPurpose::Idle,
        }));
        a
    }

    // ----------------------------------------------------------------- 5.3.8

    /// 5.3.8.3: RRCRelease received. The actions run 60 ms later or on
    /// `on_release_acknowledged`, whichever comes first.
    pub fn on_rrc_release(&mut self, now: Ms, ies: &V) -> Vec<UeAction> {
        self.pending_release = Some(PendingRelease { ies: ies.clone(), due: now + RELEASE_DELAY_MS });
        Vec::new()
    }

    /// Lower layers report that the RRCRelease was acknowledged.
    pub fn on_release_acknowledged(&mut self, now: Ms) -> Vec<UeAction> {
        match self.pending_release.take() {
            Some(p) => self.execute_release(now, &p.ies),
            None => Vec::new(),
        }
    }

    fn execute_release(&mut self, now: Ms, ies: &V) -> Vec<UeAction> {
        self.timers.stop(TimerId::T380);
        self.timers.stop(TimerId::T320);
        self.timers.stop(TimerId::T319);
        let wait = ies.get("nonCriticalExtension").and_then(|x| x.get("waitTime")).and_then(|w| w.int()).map(|w| w as u8);
        if self.sec.is_none() && self.state == RrcState::Connected {
            // AS security not activated: ignore everything except waitTime
            return self.go_idle(now, ReleaseCause::Other, wait, None, false);
        }
        let mut redirect = None;
        if let Some((alt, c)) = ies.get("redirectedCarrierInfo").and_then(|r| r.alt()) {
            redirect = match alt {
                "nr" => Some(Redirect::Nr { arfcn: c.get("carrierFreq").and_then(|x| x.int()).unwrap_or(0) as u32, ssb_scs_index: c.get("ssbSubcarrierSpacing").and_then(|x| x.int()).unwrap_or(0) as u32 }),
                "eutra" => Some(Redirect::Eutra { earfcn: c.get("eutraFrequency").and_then(|x| x.int()).unwrap_or(0) as u32, cn_type_5gc: c.get("cnType").and_then(|x| x.int()).map(|i| i == 1) }),
                _ => None,
            };
        }
        if let Some(p) = ies.get("cellReselectionPriorities") {
            self.vars.stored_reselection_priorities = Some(p.clone());
            if let Some(t) = p.get("t320").and_then(|x| x.int()).and_then(|i| period_minutes(i as u32, &[5, 10, 20, 30, 60, 120, 180])) {
                self.timers.start(TimerId::T320, now, u64::from(t) * 60_000);
            }
        } else {
            self.vars.stored_reselection_priorities = None;
        }
        if let Some(d) = ies.get("deprioritisationReq") {
            let ty = d.get("deprioritisationType").and_then(|x| x.int()).unwrap_or(0) as u32;
            let ti = d.get("deprioritisationTimer").and_then(|x| x.int()).unwrap_or(0) as u32;
            if let Some(m) = period_minutes(ti, &[5, 10, 15, 30]) {
                self.timers.start(TimerId::T325, now, u64::from(m) * 60_000);
                self.vars.deprioritisation = Some((ty, ti));
            }
        }
        match ies.get("suspendConfig") {
            Some(s) => self.enter_inactive(now, s, wait),
            None => self.go_idle(now, ReleaseCause::Other, wait, redirect, false),
        }
    }

    /// RRCRelease with suspendConfig: RRC_CONNECTED -> RRC_INACTIVE.
    fn enter_inactive(&mut self, now: Ms, s: &V, wait: Option<u8>) -> Vec<UeAction> {
        let mut a = vec![UeAction::ResetMac];
        let ncc = s.get("nextHopChainingCount").and_then(|x| x.int()).unwrap_or(0) as u8;
        let t380 = s.get("t380").and_then(|x| x.int()).and_then(|i| period_minutes(i as u32, &[5, 10, 20, 30, 60, 120, 360, 720]));
        let ctx = InactiveContext {
            full_i_rnti: s.get("fullI-RNTI").and_then(|x| x.octets()).map(|b| b.to_vec()).unwrap_or_default(),
            short_i_rnti: s.get("shortI-RNTI").and_then(|x| x.octets()).map(|b| b.to_vec()).unwrap_or_default(),
            ran_paging_cycle: s.get("ran-PagingCycle").and_then(|x| x.int()).unwrap_or(0) as u32,
            next_hop_chaining_count: ncc,
            t380_minutes: t380,
            rna_info: s.get("ran-NotificationAreaInfo").cloned(),
            config: self.config.clone(),
            sec: self.sec.clone().unwrap_or(AsSecurity { k_gnb: [0; 32], ciphering: 0, integrity: 0, ncc: 0, nh: None }),
            ctx: self.ctx,
        };
        self.inactive = Some(ctx);
        a.push(UeAction::SuspendRbs);
        if let Some(m) = t380 {
            self.timers.start(TimerId::T380, now, u64::from(m) * 60_000);
        }
        if let Some(w) = wait {
            self.timers.stop(TimerId::T302);
            self.timers.start(TimerId::T302, now, u64::from(w) * 1000);
            a.push(UeAction::Indicate(UpperIndication::AccessBarringApplicable { wait_time_s: Some(w) }));
        }
        a.push(UeAction::Indicate(UpperIndication::ConnectionSuspended));
        self.proc = Procedure::None;
        self.change(RrcState::Inactive, &mut a);
        a.push(UeAction::CellSelection(CellSelectionPurpose::Inactive));
        a
    }

    // ---------------------------------------------------------------- 5.3.13

    /// 5.3.13.2/5.3.13.3: initiate the resume of the suspended connection in
    /// `cell`. `use_full_resume_id` is SIB1 `useFullResumeID`. `cause` is the
    /// `ResumeCause` enumerator index. Needs the stored Inactive AS context.
    pub fn request_resume(&mut self, now: Ms, cause: u32, use_full_resume_id: bool, cell: CellInfo) -> Result<Vec<UeAction>, RrcProcError> {
        if self.state != RrcState::Inactive {
            return Err(RrcProcError::Unexpected("resume outside RRC_INACTIVE"));
        }
        if self.timers.is_running(TimerId::T302) && cause != 0 {
            return Err(RrcProcError::Barred);
        }
        let ictx = self.inactive.clone().ok_or(RrcProcError::NoContext("UE Inactive AS context"))?;
        // resumeMAC-I over VarResumeMAC-Input with the stored K_RRCint
        let mac16 = mac_i_16(&ictx.sec, ictx.ctx.pci, cell.cell_identity, ictx.ctx.c_rnti)?;
        // new K_gNB from the stored NCC of the RRCRelease
        let new = self.derive_k_gnb_for(&ictx.sec, ictx.next_hop_chaining_count, &cell)?;
        let mut a = vec![UeAction::ResetMac];
        let pdu_action = if use_full_resume_id {
            let ies = V::seq(vec![("resumeIdentity", bits(&ictx.full_i_rnti, 40)), ("resumeMAC-I", bits(&mac16, 16)), ("resumeCause", V::Enum(cause)), ("spare", bits(&[0], 1))]);
            UeAction::SendCcch1(msg::enc_ul_ccch1(ies)?)
        } else {
            let ies = V::seq(vec![("resumeIdentity", bits(&ictx.short_i_rnti, 24)), ("resumeMAC-I", bits(&mac16, 16)), ("resumeCause", V::Enum(cause)), ("spare", bits(&[0], 1))]);
            UeAction::SendCcch(msg::enc_ul_ccch("rrcResumeRequest", ies)?)
        };
        a.push(UeAction::SetSecurity { k_gnb: new.k_gnb, ciphering: new.ciphering, integrity: new.integrity });
        a.push(UeAction::ReestablishPdcpSrb1);
        a.push(UeAction::ResumeSrb1);
        a.push(pdu_action);
        self.resume_sec = Some(new);
        self.timers.start(TimerId::T319, now, u64::from(self.tc.t319));
        self.proc = Procedure::Resume;
        Ok(a)
    }

    /// 5.3.13.4: RRCResume received (IEs of the message).
    pub fn on_rrc_resume(&mut self, now: Ms, tx: u8, ies: &V) -> Result<Vec<UeAction>, RrcProcError> {
        let _ = now;
        if self.proc != Procedure::Resume {
            return Err(RrcProcError::Unexpected("RRCResume without a request"));
        }
        let ictx = self.inactive.clone().ok_or(RrcProcError::NoContext("UE Inactive AS context"))?;
        if ies.get("fullConfig").is_some() {
            return Err(RrcProcError::Invalid("fullConfig in RRCResume is not supported".into()));
        }
        self.timers.stop(TimerId::T319);
        self.timers.stop(TimerId::T380);
        // restore, then apply the delta (masterCellGroup, radioBearerConfig, radioBearerConfig2)
        let mut recon = Vec::new();
        if let Some(r) = ies.get("radioBearerConfig") {
            recon.push(("radioBearerConfig", r.clone()));
        }
        let mut ext = Vec::new();
        if let Some(m) = ies.get("masterCellGroup") {
            ext.push(("masterCellGroup", m.clone()));
        }
        if !ext.is_empty() {
            recon.push(("nonCriticalExtension", V::seq(ext)));
        }
        let applied = ictx.config.apply_reconfiguration(&V::seq(recon), &self.profile);
        let applied = match applied {
            Ok(x) => x,
            Err(e) => {
                self.log.push(format!("rrc: RRCResume configuration failed: {e:?}"));
                return Ok(self.go_idle(now, ReleaseCause::RrcResumeFailure, None, None, true));
            }
        };
        self.config = applied.config.clone();
        self.sec = self.resume_sec.take().or(Some(ictx.sec));
        self.ctx = ictx.ctx;
        self.inactive = None;
        self.proc = Procedure::None;
        self.n310 = 0;
        self.n311 = 0;
        let mut a = Vec::new();
        self.emit_changes(&applied, &mut a);
        a.push(UeAction::ResumeRbs);
        self.change(RrcState::Connected, &mut a);
        a.push(UeAction::Indicate(UpperIndication::ConnectionResumed));
        a.push(UeAction::SendDcch(msg::enc_ul_dcch("rrcResumeComplete", Some(tx), V::seq(vec![]))?));
        Ok(a)
    }

    /// 5.3.13.5: T319 expiry.
    fn t319_expiry(&mut self, now: Ms) -> Vec<UeAction> {
        let rep = self.vars.conn_est_fail_report.get_or_insert_with(Default::default);
        rep.resume_failure = true;
        if rep.number_of_conn_fail < 8 {
            rep.number_of_conn_fail += 1;
        }
        let mut a = vec![UeAction::Indicate(UpperIndication::ResumeFailure)];
        a.extend(self.go_idle(now, ReleaseCause::RrcResumeFailure, None, None, true));
        a
    }

    // ---------------------------------------------------------------- 5.3.5

    fn emit_changes(&mut self, applied: &Applied, a: &mut Vec<UeAction>) {
        for ch in &applied.changes {
            match ch {
                BearerChange::MasterKeyUpdate { key_set_change, next_hop_chaining_count, nas_container } => {
                    if let Some(n) = nas_container {
                        a.push(UeAction::DeliverNas(n.clone()));
                    }
                    if *key_set_change {
                        a.push(UeAction::RekeyFromKamf { next_hop_chaining_count: *next_hop_chaining_count });
                    } else if let Some(base) = self.sec.clone() {
                        let cell = CellInfo { pci: self.ctx.pci, cell_identity: self.ctx.cell_identity, arfcn_dl: self.ctx.arfcn_dl, suitable: true };
                        if let Ok(new) = self.derive_k_gnb_for(&base, *next_hop_chaining_count, &cell) {
                            a.push(UeAction::SetSecurity { k_gnb: new.k_gnb, ciphering: new.ciphering, integrity: new.integrity });
                            self.sec = Some(new);
                        }
                    }
                }
                BearerChange::SecurityAlgorithms { ciphering, integrity } => {
                    if let Some(s) = self.sec.as_mut() {
                        s.ciphering = *ciphering;
                        if let Some(i) = integrity {
                            s.integrity = *i;
                        }
                    }
                    a.push(UeAction::Bearer(ch.clone()));
                }
                other => a.push(UeAction::Bearer(other.clone())),
            }
        }
    }

    /// 5.3.5.3: RRCReconfiguration received (IEs of the message).
    pub fn on_rrc_reconfiguration(&mut self, now: Ms, tx: u8, ies: &V) -> Vec<UeAction> {
        if self.state != RrcState::Connected {
            return Vec::new();
        }
        match self.config.apply_reconfiguration(ies, &self.profile) {
            Ok(applied) => {
                let mut a = Vec::new();
                self.config = applied.config.clone();
                self.emit_changes(&applied, &mut a);
                for n in &applied.nas {
                    a.push(UeAction::DeliverNas(n.clone()));
                }
                match msg::enc_ul_dcch("rrcReconfigurationComplete", Some(tx), V::seq(vec![])) {
                    Ok(p) => a.push(UeAction::SendDcch(p)),
                    Err(e) => self.log.push(format!("rrc: RRCReconfigurationComplete encode failed: {e:?}")),
                }
                if core::mem::take(&mut self.resume_after_reconfiguration) {
                    // 5.3.5.3: the first RRCReconfiguration after the re-establishment resumes SRB2 and the DRBs
                    a.push(UeAction::ResumeRbs);
                }
                a
            }
            Err(e) => {
                // 5.3.5.8.2: continue with the previous configuration
                self.log.push(format!("rrc: inability to comply with RRCReconfiguration: {e:?}"));
                if self.sec.is_none() {
                    self.go_idle(now, ReleaseCause::Other, None, None, true)
                } else {
                    self.start_reestablishment(now, ReestablishmentCause::ReconfigurationFailure)
                }
            }
        }
    }

    // ------------------------------------------------------------ 5.3.5.5.2

    /// 5.3.5.5.2: RRCReconfiguration with `reconfigurationWithSync` for the MCG (handover). Starts T304 with the
    /// signalled `t304`, keeps the source context for 5.3.5.8.3, applies masterKeyUpdate (5.3.5.7: K_gNB* for the
    /// target PCI by horizontal or vertical derivation), and asks the host to reset MAC, apply the new C-RNTI and run
    /// random access on the target; the RRCReconfigurationComplete is submitted to lower layers (5.3.5.3).
    pub fn on_reconfiguration_with_sync(&mut self, now: Ms, tx: u8, sync: &ReconfigWithSync) -> Result<Vec<UeAction>, RrcProcError> {
        if self.state != RrcState::Connected {
            return Err(RrcProcError::Unexpected("reconfigurationWithSync outside RRC_CONNECTED"));
        }
        let Some(source_sec) = self.sec.clone() else {
            // 1> AS security not activated: go to RRC_IDLE with release cause 'other'
            return Ok(self.go_idle(now, ReleaseCause::Other, None, None, true));
        };
        let target_sec = match sync.ncc {
            Some(ncc) => derive_security(&source_sec, ncc, sync.target_pci, sync.target_arfcn_dl)?,
            None => source_sec.clone(),
        };
        self.timers.stop(TimerId::T310);
        self.timers.start(TimerId::T304, now, u64::from(sync.t304_ms));
        self.ho_source = Some((self.ctx, source_sec));
        self.ctx.pci = sync.target_pci;
        self.ctx.c_rnti = sync.new_c_rnti;
        self.ctx.arfcn_dl = sync.target_arfcn_dl;
        let (k_gnb, ciphering, integrity) = (target_sec.k_gnb, target_sec.ciphering, target_sec.integrity);
        self.sec = Some(target_sec);
        self.log.push(format!("rrc: reconfiguration with sync to PCI {} (C-RNTI {:#x}), T304 {} ms started", sync.target_pci, sync.new_c_rnti, sync.t304_ms));
        Ok(vec![
            UeAction::ResetMac,
            UeAction::SetSecurity { k_gnb, ciphering, integrity },
            UeAction::ExecuteReconfigurationWithSync { target_pci: sync.target_pci, new_c_rnti: sync.new_c_rnti, cfra: sync.cfra },
            UeAction::SendDcch(msg::enc_ul_dcch("rrcReconfigurationComplete", Some(tx), V::seq(vec![]))?),
        ])
    }

    /// MAC indicates successful completion of random access on the target SpCell: T304 stops (7.1.1), the handover is
    /// complete and the source context is discarded. Returns true when T304 was running.
    pub fn on_random_access_success(&mut self, now: Ms) -> bool {
        let stopped = self.timers.stop(TimerId::T304);
        if stopped {
            self.ho_source = None;
            self.log.push(format!("rrc: random access on PCI {} completed at {now} ms, T304 stopped", self.ctx.pci));
        }
        stopped
    }

    /// 5.3.5.8.3: T304 of the MCG expired (reconfiguration with sync failure).
    fn t304_expiry(&mut self, now: Ms) -> Vec<UeAction> {
        let Some((ctx, sec)) = self.ho_source.take() else { return Vec::new() };
        let failed_pci = self.ctx.pci;
        self.log.push(format!("rrc: T304 expired at {now} ms: reconfiguration with sync to PCI {failed_pci} failed, reverting to PCI {}", ctx.pci));
        // 2> release dedicated preambles; 3> revert back to the UE configuration used in the source PCell
        self.ctx = ctx;
        let (k_gnb, ciphering, integrity) = (sec.k_gnb, sec.ciphering, sec.integrity);
        self.sec = Some(sec);
        let mut a = vec![UeAction::RevertToSourceConfig { pci: ctx.pci, c_rnti: ctx.c_rnti }, UeAction::SetSecurity { k_gnb, ciphering, integrity }];
        // 3> store the handover failure information in VarRLF-Report (5.3.10.5, reduced: cause and failed PCell)
        self.vars.rlf_report = Some(RlfReport { cause: RlfCause::HandoverFailure, pci: failed_pci, no_suitable_cell_found: false });
        // 3> initiate the connection re-establishment procedure (5.3.7); 5.3.7.4: reestablishmentCause handoverFailure
        a.extend(self.start_reestablishment(now, ReestablishmentCause::HandoverFailure));
        a
    }

    // ---------------------------------------------------------------- 5.6.1

    /// 5.6.1.3: UECapabilityEnquiry received.
    pub fn on_ue_capability_enquiry(&mut self, tx: u8, ies: &V) -> Result<Vec<UeAction>, RrcProcError> {
        Ok(vec![UeAction::SendDcch(self.caps.capability_information(tx, ies)?)])
    }

    // ---------------------------------------------------------------- 5.3.6

    /// 5.3.6.3: CounterCheck received; answers with the DRBs whose COUNT MSBs
    /// differ or that the message does not list.
    pub fn on_counter_check(&mut self, tx: u8, ies: &V) -> Result<Vec<UeAction>, RrcProcError> {
        let list = ies.get("drb-CountMSB-InfoList").and_then(|l| l.list()).unwrap_or(&[]);
        let mut out = Vec::new();
        let drbs: Vec<u8> = self.config.complete_drbs().iter().map(|d| d.drb_id).collect();
        for id in drbs {
            let (ul, dl) = self.drb_counts.iter().find(|c| c.0 == id).map(|c| (c.1, c.2)).unwrap_or((0, 0));
            let item = list.iter().find(|i| i.get("drb-Identity").and_then(|x| x.int()) == Some(i64::from(id)));
            let differs = match item {
                Some(i) => i.get("countMSB-Uplink").and_then(|x| x.int()) != Some(i64::from(ul >> 7)) || i.get("countMSB-Downlink").and_then(|x| x.int()) != Some(i64::from(dl >> 7)),
                None => true,
            };
            if differs {
                out.push(V::seq(vec![("drb-Identity", int(i64::from(id))), ("count-Uplink", int(i64::from(ul))), ("count-Downlink", int(i64::from(dl)))]));
            }
        }
        let rsp = V::seq(vec![("drb-CountInfoList", V::List(out))]);
        Ok(vec![UeAction::SendDcch(msg::enc_ul_dcch("counterCheckResponse", Some(tx), rsp)?)])
    }

    // ----------------------------------------------------------- DL dispatch

    /// Process one DL-DCCH message of the procedures in this module.
    /// `integrity_ok` is the SRB1 integrity verdict of the lower layers.
    /// Returns `Ok(None)` for message types handled elsewhere (security mode,
    /// DL information transfer).
    pub fn on_dl_dcch(&mut self, now: Ms, bytes: &[u8], integrity_ok: bool) -> Result<Option<Vec<UeAction>>, RrcProcError> {
        let (alt, body) = msg::peek_dl_dcch(bytes)?;
        let tx = msg::tx_id(&body);
        let a = match alt {
            "rrcReconfiguration" => self.on_rrc_reconfiguration(now, tx, msg::crit_ies(&body, alt)?),
            "rrcRelease" => self.on_rrc_release(now, msg::crit_ies(&body, alt)?),
            "rrcReestablishment" => {
                let ncc = msg::crit_ies(&body, alt)?.get("nextHopChainingCount").and_then(|x| x.int()).ok_or(RrcProcError::Invalid("nextHopChainingCount".into()))? as u8;
                self.on_rrc_reestablishment(now, tx, ncc, integrity_ok)?
            }
            "rrcResume" => self.on_rrc_resume(now, tx, msg::crit_ies(&body, alt)?)?,
            "ueCapabilityEnquiry" => self.on_ue_capability_enquiry(tx, msg::crit_ies(&body, alt)?)?,
            "counterCheck" => self.on_counter_check(tx, msg::crit_ies(&body, alt)?)?,
            _ => return Ok(None),
        };
        Ok(Some(a))
    }

    /// Process one DL-CCCH message (RRCReject; RRCSetup carries no IEs this
    /// entity needs beyond `on_rrc_setup`).
    pub fn on_dl_ccch(&mut self, now: Ms, bytes: &[u8]) -> Result<Vec<UeAction>, RrcProcError> {
        let (alt, body) = msg::peek_dl_ccch(bytes)?;
        match alt {
            "rrcReject" => {
                let ies = msg::crit_ies(&body, alt)?;
                Ok(self.on_rrc_reject(now, ies.get("waitTime").and_then(|w| w.int()).map(|w| w as u8)))
            }
            "rrcSetup" => Ok(self.on_rrc_setup(now)),
            _ => Err(RrcProcError::Unexpected("DL-CCCH message")),
        }
    }

    /// 5.7.5: failure information for an RLC failure in a duplicated bearer.
    pub fn failure_information_rlc(&self, cell_group_id: u8, lcid: u8) -> Result<Vec<u8>, RrcProcError> {
        let ies = V::seq(vec![("failureInfoRLC-Bearer", V::seq(vec![("cellGroupId", int(i64::from(cell_group_id))), ("logicalChannelIdentity", int(i64::from(lcid))), ("failureType", V::Enum(0))]))]);
        msg::enc_ul_dcch("failureInformation", None, ies)
    }
}
