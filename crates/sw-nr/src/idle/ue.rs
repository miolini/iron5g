//! The idle/inactive UE (WP-18): glue over [`sel`](super::sel), [`reselect`](super::reselect),
//! [`si`](super::si), [`uac`](super::uac) and [`paging`](super::paging), plus the small host trait
//! (`IdleHost`) the modem (`ue_modem.rs`) and the NAS entity attach to. All time is virtual
//! milliseconds; the frame counter is a monotonically increasing radio frame count (SFN = count mod 1024).

use super::paging::{PagingEvent, PagingParams, PagingState, PagingUe};
use super::reselect::{Measurement, Reselection, Reselector};
use super::si::{SiAcquirer, SiAction};
use super::uac::{UacInfo, UacResult, UacState};
use super::Ms;
use crate::prelude::*;
use crate::rrc::engine::{decode, V};
use crate::rrc::sibs::BCCH_DL_SCH_MESSAGE;

/// What the UE asks its host to do after paging or SI events.
pub trait IdleHost {
    /// CN paging matched the 5G-S-TMSI: NAS must start a service request (24.501 5.6.1.2.x, service type
    /// "mobile terminated services" = 2 or signalling when paged without data).
    fn paged_by_cn(&mut self, s_tmsi: u64, access_type: Option<u8>, from_inactive: bool);
    /// RAN paging: RRC must `request_resume(now, resume_cause, ..)`.
    fn paged_by_ran(&mut self, resume_cause: u32);
    /// The BCCH changed: re-read SIB1 at the given (absolute) frame and acquire the changed SI.
    fn si_modification(&mut self, at_frame: u32);
    fn etws_cmas(&mut self) {}
}

/// Decode the SIB1 out of a BCCH-DL-SCH message.
pub fn decode_sib1(bytes: &[u8]) -> Option<V> {
    let v = decode(&BCCH_DL_SCH_MESSAGE, bytes).ok()?;
    v.path("message.c1.systemInformationBlockType1").cloned()
}

/// The UE's idle-mode state for the serving cell.
pub struct IdleUe {
    pub paging: PagingUe,
    pub params: Option<PagingParams>,
    pub si: Option<SiAcquirer>,
    pub uac: UacState,
    pub uac_info: Option<UacInfo>,
    pub resel: Option<Reselector>,
    /// UE specific DRX values (NAS-assigned, RRC `ran-PagingCycle`) in radio frames.
    pub ue_drx: Vec<u32>,
    /// `plmn-IdentityIndex` (1-based) of the selected PLMN in SIB1.
    pub plmn_index: u8,
    /// Absolute frame of the modification period boundary after a change indication.
    pub bcch_modification_period: Option<u32>,
    pub log: Vec<String>,
}

impl IdleUe {
    pub fn new() -> Self {
        IdleUe { paging: PagingUe::new(), params: None, si: None, uac: UacState::default(), uac_info: None, resel: None, ue_drx: Vec::new(), plmn_index: 1, bcch_modification_period: None, log: Vec::new() }
    }

    /// Camp on a cell whose SIB1 is `sib1` (decoded): paging configuration, UAC and SI scheduling are taken
    /// from it. `ssb_count` = actually transmitted SSBs (S).
    pub fn camp_on(&mut self, sib1: &V, ssb_count: u32, search_space_zero: bool, cell_identity: u64, required_sibs: Vec<u8>, now: Ms) {
        self.params = PagingParams::from_sib1(sib1, ssb_count, search_space_zero);
        self.uac_info = UacInfo::from_sib1(sib1);
        if let Some(sched) = super::si::SiScheduling::from_sib1(sib1) {
            match self.si.as_mut() {
                Some(a) => {
                    a.required = required_sibs;
                    a.on_sib1(sched, cell_identity, now);
                }
                None => self.si = Some(SiAcquirer::new(sched, cell_identity, required_sibs)),
            }
        }
        let pcch = sib1.path("servingCellConfigCommon.downlinkConfigCommon");
        self.bcch_modification_period = pcch.and_then(|d| {
            let c = d.path("bcch-Config.modificationPeriodCoeff")?.int()? as usize;
            let t = d.path("pcch-Config.defaultPagingCycle")?.int()? as usize;
            super::si::modification_period_frames(c, t)
        });
    }

    /// Enter RRC_INACTIVE (suspend) with the stored identity and the `ran-PagingCycle`, or RRC_IDLE.
    pub fn set_state(&mut self, state: PagingState, full_i_rnti: Option<[u8; 5]>, ran_paging_cycle: Option<u32>) {
        self.paging.state = state;
        self.paging.full_i_rnti = if state == PagingState::Inactive { full_i_rnti } else { None };
        self.ue_drx.retain(|_| false);
        if let (PagingState::Inactive, Some(c)) = (state, ran_paging_cycle) {
            self.ue_drx.push(c);
        }
    }

    /// NAS gave (or removed) the 5G-S-TMSI and a UE specific DRX cycle in frames.
    pub fn set_nas_identity(&mut self, s_tmsi: Option<u64>, nas_drx_frames: Option<u32>) {
        self.paging.s_tmsi = s_tmsi;
        if let Some(d) = nas_drx_frames {
            self.ue_drx.push(d);
        }
    }

    /// The next (absolute frame, i_s) at which this UE monitors paging, from `from_frame` on.
    pub fn next_paging_occasion(&self, from_frame: u32) -> Option<(u32, u32)> {
        let p = self.params.as_ref()?;
        // no 5G-S-TMSI: default identity UE_ID = 0 (TS 38.304 7.1)
        let id = self.paging.s_tmsi.map_or(0, super::paging::ue_id);
        let t = p.t(&self.ue_drx);
        Some(p.next_po(from_frame, t, id))
    }

    /// A PCCH message arrived in the UE's paging occasion.
    pub fn on_pcch(&mut self, bytes: &[u8], frame: u32, host: &mut dyn IdleHost) {
        match self.paging.on_pcch(bytes) {
            Ok(ev) => self.dispatch(ev, frame, host),
            Err(e) => self.log.push(format!("PCCH undecodable: {e:?}")),
        }
    }

    /// DCI 1_0 with P-RNTI: Short Messages Indicator and Short Messages fields. Returns whether a PDSCH with
    /// a Paging message follows.
    pub fn on_paging_dci(&mut self, indicator: u8, short_messages: u8, frame: u32, host: &mut dyn IdleHost) -> bool {
        let (sched, sm) = super::paging::short_message_indicator(indicator);
        if sm {
            let ev = self.paging.on_short_message(short_messages);
            self.dispatch(ev, frame, host);
        }
        sched
    }

    fn dispatch(&mut self, ev: Vec<PagingEvent>, frame: u32, host: &mut dyn IdleHost) {
        for e in ev {
            match e {
                PagingEvent::CnPaging { s_tmsi, access_type, from_inactive } => host.paged_by_cn(s_tmsi, access_type, from_inactive),
                PagingEvent::RanPaging { resume_cause } => host.paged_by_ran(resume_cause),
                PagingEvent::SystemInfoModification => {
                    let m = self.bcch_modification_period.unwrap_or(1);
                    let at = match self.si.as_mut() {
                        Some(a) => a.on_si_modification_indication(frame, m),
                        None => super::si::next_modification_boundary(frame, m),
                    };
                    host.si_modification(at);
                }
                PagingEvent::EtwsCmas => host.etws_cmas(),
                PagingEvent::AdaptiveRaResources => {}
            }
        }
    }

    /// Frame tick: at a modification boundary the SIB1 has to be re-read.
    pub fn tick_frame(&mut self, frame: u32) -> Option<SiAction> {
        self.si.as_mut().and_then(|a| a.tick(frame))
    }

    /// UAC check for a NAS-initiated access attempt.
    pub fn access_check(&mut self, ac: u8, access_identities: &[u8], t302_running: bool, now: Ms, rand: &mut dyn FnMut() -> f32) -> UacResult {
        self.uac.check(self.uac_info.as_ref(), ac, access_identities, self.plmn_index, t302_running, now, rand)
    }

    /// Feed measurements to the reselection engine.
    pub fn measure(&mut self, meas: &[Measurement], now: Ms) -> Option<Reselection> {
        self.resel.as_mut().and_then(|r| r.evaluate(meas, now))
    }
}

impl Default for IdleUe {
    fn default() -> Self {
        Self::new()
    }
}
