//! WP-18 on the live `SimNetwork` path: RRC_IDLE / 5GMM-IDLE UE, NGAP Paging, PCCH on the UE's paging occasion and the
//! service request that brings the UE back (TS 23.502 4.2.3.3, TS 24.501 5.6.1.2.x and 5.6.2.2, TS 38.413 8.5.1,
//! TS 38.304 7.1, TS 38.331 5.3.2).
//!
//! Included as a child module of `sim_network` (private fields of [`SimNetwork`]).
//!
//! Network-triggered (a downlink packet for the idle UE, `SimNetwork::deliver_downlink`):
//!  1. the packet waits at the gNB/UPF (`pending_dl`); the AMF paging procedure starts T3513 (`idle::amf_paging::PagingAmf`);
//!  2. `AmfNgap::paging` builds the NGAP Paging PDU (5G-S-TMSI from the UE's real 5G-GUTI, TAI list), `PagingGnb` schedules it;
//!  3. in the UE's paging frame/occasion (`IdleUe::next_paging_occasion`, PF/PO arithmetic of TS 38.304 7.1 over the lab SIB1
//!     `pcch-Config`) the gNB sends DCI 1_0 with P-RNTI on PDCCH (polar coded, blind-decoded by the UE in a Type2 common search
//!     space, `DynSched::paging_dci`) and the PCCH-Message on PDSCH (`SimPhy::downlink_fixed`);
//!  4. `IdleUe::on_pcch` matches the 5G-S-TMSI, the UE NAS sends a SERVICE REQUEST (service type 2) in a new RRC connection, the AMF
//!     stops T3513 and answers SERVICE ACCEPT, the buffered packet is delivered. If the UE misses the paging, T3513 expires and the
//!     AMF pages again (up to `MAX_PAGING_ATTEMPTS`).
//!
//! UE-triggered: `send_uplink` of an idle UE does the same service request (service type 1, data) without paging.
//!
//! Simplifications (PROGRESS.md Q-W18): the AS security context is not re-established after the service request (SimNetwork keeps
//! the DRB1 keys of the first connection and runs SRB1 unprotected, as in the T3512 path); PDU session user plane is not
//! deactivated at the UPF (no N4 buffering/DLDR report: the packet is held by the host); the paging DCI occupies the CORESET like the
//! USS and its time/frequency placement is not mapped to the lab SIB1 pagingSearchSpace; RRC_INACTIVE/RAN paging is not
//! wired into the live path (only the idle machine of `idle::ue` and `idle::gnb` is exercised); only one cell.

use super::*;

use crate::idle::amf_paging::{PageRequest, PagingAmf, PagingAmfAction};
use crate::idle::gnb::PagingGnb;
use crate::idle::paging::{PagingParams, PagingState};
use crate::idle::ue::{decode_sib1, IdleHost, IdleUe};
use crate::ngap::proc::AmfNgap;

/// T3513 (lab value; "network dependent" in TS 24.501 Table 10.2.2).
pub const T3513_LAB_MS: u64 = 1_000;
/// Pagings in total before the AMF gives up (the procedure does not specify the number of repetitions).
pub const MAX_PAGING_ATTEMPTS: u8 = 3;
const TAC: [u8; 3] = [0, 0, 1];
/// Radio frame = 10 ms.
const FRAME_MS: u64 = 10;

#[derive(Default)]
struct Host {
    paged: Option<u64>,
}

impl IdleHost for Host {
    fn paged_by_cn(&mut self, s_tmsi: u64, _access_type: Option<u8>, _from_inactive: bool) {
        self.paged = Some(s_tmsi);
    }
    fn paged_by_ran(&mut self, _resume_cause: u32) {}
    fn si_modification(&mut self, _at_frame: u32) {}
}

/// Idle-mode plane of the live network: the UE's idle machine, the gNB paging scheduler, the AMF's paging procedure and N2 side.
pub struct IdlePlane {
    pub ue: IdleUe,
    gnb: PagingGnb,
    amf_n2: AmfNgap,
    paging: PagingAmf,
    s_tmsi: u64,
    guti: crate::nas_proc::Guti5g,
    /// Downlink packets waiting for the UE to come back.
    pub pending_dl: Vec<Vec<u8>>,
    /// Test hook: the UE misses this many paging transmissions (PDCCH not decoded).
    pub miss_pcch: u32,
    pub wakes: u32,
    /// Every NGAP Paging PDU the AMF sent and every PCCH-Message the gNB transmitted (for oracle checks).
    pub ngap_paging: Vec<Vec<u8>>,
    pub pcch: Vec<Vec<u8>>,
    /// Virtual ms from the first downlink packet to the UE's SERVICE REQUEST, per wake.
    pub wake_latency_ms: Vec<u64>,
    pub log: Vec<String>,
}

impl IdlePlane {
    pub fn s_tmsi(&self) -> u64 {
        self.s_tmsi
    }
    pub fn paging_log(&self) -> &[String] {
        &self.paging.log
    }
}

impl SimNetwork {
    /// Create the idle-mode plane for the registered UE (needs the 5G-GUTI the AMF assigned).
    pub fn enable_idle_mode(&mut self) -> R<()> {
        let guti = self.core.mm.guti(RAN_UE).ok_or_else(|| SimNetworkError("UE has no 5G-GUTI".into()))?;
        let s_tmsi = (u64::from(guti.amf_set) << 38) | (u64::from(guti.amf_pointer) << 32) | u64::from(guti.tmsi);
        let sib1_bits = crate::gnb_sib1::build_lab_sib1_bcch(self.mcc, &self.mnc, 1, 1).map_err(SimNetworkError)?;
        let sib1 = decode_sib1(&sib1_bits.bytes).ok_or_else(|| SimNetworkError("lab SIB1 undecodable".into()))?;
        let params = PagingParams::from_sib1(&sib1, 1, true).ok_or_else(|| SimNetworkError("lab SIB1 has no pcch-Config".into()))?;
        let mut ue = IdleUe::new();
        ue.camp_on(&sib1, 1, true, 1, vec![], self.now_ms);
        ue.set_nas_identity(Some(s_tmsi), None);
        ue.set_state(PagingState::Idle, None, None);
        let mut amf_n2 = AmfNgap::new();
        amf_n2.add_gnb(1, 1, vec![TAC]);
        amf_n2.amf_set_id = guti.amf_set;
        self.idle = Some(IdlePlane {
            ue,
            gnb: PagingGnb::new(params, (self.plmn, TAC)),
            amf_n2,
            paging: PagingAmf::new(T3513_LAB_MS, MAX_PAGING_ATTEMPTS),
            s_tmsi,
            guti,
            pending_dl: Vec::new(),
            miss_pcch: 0,
            wakes: 0,
            ngap_paging: Vec::new(),
            pcch: Vec::new(),
            wake_latency_ms: Vec::new(),
            log: Vec::new(),
        });
        Ok(())
    }

    /// The UE is in RRC_IDLE with the idle plane active.
    pub(crate) fn is_idle(&self) -> bool {
        self.idle.is_some() && !self.rrc_connected
    }

    /// Bring the idle UE back: `paged` = network-triggered (NGAP Paging, PCCH), otherwise the UE starts a service request itself.
    /// On return the UE is RRC_CONNECTED / 5GMM-CONNECTED again.
    pub(crate) fn resume_from_idle(&mut self, paged: bool) -> R<()> {
        let started = self.now_ms;
        let supi = self.core.registered_supi(RAN_UE).map(str::to_string).unwrap_or_default();
        let guti = self.idle.as_ref().unwrap().guti;
        if paged {
            let mut action = {
                let p = self.idle.as_mut().unwrap();
                p.paging.start(started, PageRequest { supi: supi.clone(), amf_set: guti.amf_set, amf_pointer: guti.amf_pointer, tmsi: guti.tmsi, plmn: self.plmn, tacs: vec![TAC] })
            };
            let mut woke = false;
            while let Some(a) = action.take() {
                let PagingAmfAction::SendPaging { req, attempt } = a else {
                    return Err(SimNetworkError("paging failed: T3513 expired on every attempt".into()));
                };
                woke = self.page_once(&req, attempt)?;
                if woke {
                    break;
                }
                // T3513 ran for T3513_LAB_MS of virtual time without a response: expiry, the AMF may page again.
                let now = self.now_ms;
                action = self.idle.as_mut().unwrap().paging.poll(now).into_iter().next();
            }
            if !woke {
                return Err(SimNetworkError("UE did not answer the paging".into()));
            }
        }
        // The UE's NAS starts the service request (5.6.1.2.1): new RRC connection, SERVICE REQUEST in RRCSetupComplete.
        let now = self.now_ms;
        self.ue.set_time(now);
        let nas = self.ue.mm().service_request(now, if paged { 2 } else { 1 });
        if nas.is_empty() {
            return Err(SimNetworkError("UE NAS refused to start a service request".into()));
        }
        for n in nas {
            self.ue_send_nas(n)?;
        }
        if !self.rrc_connected {
            return Err(SimNetworkError("service request did not connect the UE".into()));
        }
        let p = self.idle.as_mut().unwrap();
        p.paging.on_response(&supi);
        p.wakes += 1;
        p.wake_latency_ms.push(self.now_ms - started);
        p.log.push(format!("UE: SERVICE REQUEST ({}) after {} ms, service accepted, RRC_CONNECTED", if paged { "paged, mobile terminated" } else { "data" }, self.now_ms - started));
        self.log.push(format!("idle: UE back in CONNECTED after {} ms ({})", self.now_ms - started, if paged { "paging" } else { "UE initiated" }));
        Ok(())
    }

    /// One NGAP Paging + radio paging round: returns whether the UE received the PCCH with its 5G-S-TMSI.
    fn page_once(&mut self, req: &PageRequest, attempt: u8) -> R<bool> {
        let n2 = {
            let p = self.idle.as_mut().unwrap();
            p.amf_n2.paging(req.tmsi, req.plmn, &req.tacs).map_err(|e| SimNetworkError(format!("NGAP Paging: {e:?}")))?
        };
        {
            let p = self.idle.as_mut().unwrap();
            for (_, pdu) in &n2 {
                p.ngap_paging.push(pdu.clone());
                p.gnb.on_ngap_paging(pdu).map_err(SimNetworkError)?;
            }
            p.log.push(format!("AMF: NGAP Paging (attempt {attempt}) for 5G-S-TMSI {:#x}, T3513 started", p.s_tmsi));
        }
        let first_frame = (self.now_ms / FRAME_MS) as u32;
        let last_frame = first_frame + (T3513_LAB_MS / FRAME_MS) as u32;
        let mut host = Host::default();
        for frame in first_frame..last_frame {
            let txs = self.idle.as_mut().unwrap().gnb.tick(frame);
            for tx in txs {
                let my_po = self.idle.as_ref().unwrap().ue.next_paging_occasion(frame);
                if my_po != Some((frame, tx.i_s)) {
                    continue;
                }
                self.now_ms = u64::from(frame) * FRAME_MS;
                // PDCCH: DCI 1_0 with P-RNTI in the Type2 common search space, blind-decoded by the UE.
                let dci = {
                    let d = self.phy.dynamic.as_mut().ok_or_else(|| SimNetworkError("paging needs the dynamic PHY".into()))?;
                    d.paging_dci(tx.indicator, tx.short_message, 0, 8, 0)?
                };
                self.phy.slots += 1;
                let missed = {
                    let p = self.idle.as_mut().unwrap();
                    if p.miss_pcch > 0 {
                        p.miss_pcch -= 1;
                        p.log.push(format!("air: paging DCI at frame {frame} not decoded by the UE (fault injection)"));
                        true
                    } else {
                        false
                    }
                };
                let Some((indicator, short)) = dci.filter(|_| !missed) else { continue };
                let sched = self.idle.as_mut().unwrap().ue.on_paging_dci(indicator, short, frame, &mut host);
                if let (true, Some(pcch)) = (sched, tx.pcch.as_ref()) {
                    // PCCH-Message on PDSCH.
                    let mut tb = pcch.clone();
                    if tb.len() > self.phy.dl_bytes {
                        return Err(SimNetworkError("PCCH-Message exceeds the paging transport block".into()));
                    }
                    tb.resize(self.phy.dl_bytes, 0);
                    let rx = self.phy.downlink_fixed(&tb)?;
                    let p = self.idle.as_mut().unwrap();
                    p.pcch.push(pcch.clone());
                    p.ue.on_pcch(&rx[..pcch.len()], frame, &mut host);
                }
                if host.paged.is_some() {
                    return Ok(true);
                }
            }
        }
        self.now_ms = u64::from(last_frame) * FRAME_MS;
        Ok(false)
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
