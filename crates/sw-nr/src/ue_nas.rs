//! UE NAS facade (5GMM + 5GSM) with its USIM, `no_std` + `alloc`.
//!
//! Since WP-14 the procedures live in [`crate::nas_proc::ue_mm`] (registration, authentication, security mode,
//! de-registration, service request, identification, configuration update, timers T3510..T3525) and
//! [`crate::nas_proc::sm`] (PDU session procedures); this type keeps the single-PDU request/reply API the
//! simulator, the modem and the firmware were written against and exposes the machine for everything else
//! ([`UeNas::mm`]). The network side is `core5g::Core` (AMF) or the fabric core boxes.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::aka::UsimPort;
use crate::nas::InitialRegistrationIdentity;
use crate::nas_proc::sm::{PduState, SmEvent};
use crate::nas_proc::ue_mm::{MmState, UeConfig, UeEvent, UeMm};
use crate::nas_proc::{Guti5g, RegType};
use crate::nas_session::{Guti, PduSessionType};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    Nas(String),
    UnknownSubscriber(String),
    AuthenticationFailed,
    UnexpectedMessage(&'static str),
    PoolExhausted,
    Upf(String),
}

#[allow(dead_code)]
pub(crate) fn nas<E: core::fmt::Debug>(e: E) -> CoreError {
    CoreError::Nas(format!("{e:?}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum UeState {
    Deregistered,
    Authenticating,
    SecurityMode,
    Registered,
    SessionActive,
}

/// UE NAS (5GMM + 5GSM) with its USIM.
pub struct UeNas {
    mm: UeMm,
    /// Coarse progress for callers that only need to know how far registration and session setup got.
    pub state: UeState,
    pub guti: Option<Guti>,
    /// IPv4 address, or for IPv6 sessions the address formed from the
    /// prefix (normally learned by Router Advertisement) and the NAS IID.
    pub address: Option<IpAddr>,
    /// IPv6 interface identifier from the PDU address IE.
    pub ipv6_iid: Option<[u8; 8]>,
    /// Virtual time (ms) handed to the machine; advanced by [`UeNas::set_time`].
    now: u64,
    /// Uplink PDUs beyond the first one produced by a call.
    pending: VecDeque<Vec<u8>>,
    /// Multicast MBS outcomes (`SmEvent::Mbs`: PDU session, MBS decision, cause, MBS Service ID), drained by the modem.
    pub mbs_events: VecDeque<(u8, u8, u8, u32)>,
}

fn legacy_guti(g: &Guti5g) -> Guti {
    Guti { plmn: g.plmn, amf_region_id: g.amf_region, amf_set_id: g.amf_set, amf_pointer: g.amf_pointer, tmsi: g.tmsi }
}

impl UeNas {
    pub fn new(identity: InitialRegistrationIdentity, usim: impl UsimPort + 'static) -> Self {
        Self::with_config(UeConfig::new(identity), usim)
    }

    /// With an explicit configuration (SUCI protection scheme, security capabilities, requested NSSAI ...).
    pub fn with_config(cfg: UeConfig, usim: impl UsimPort + 'static) -> Self {
        Self { mm: UeMm::new(cfg, Box::new(usim)), state: UeState::Deregistered, guti: None, address: None, ipv6_iid: None, now: 0, pending: VecDeque::new(), mbs_events: VecDeque::new() }
    }

    /// The 5GMM/5GSM machines (timers, traces, procedures beyond registration and one PDU session).
    pub fn mm(&mut self) -> &mut UeMm {
        &mut self.mm
    }

    pub fn mm_ref(&self) -> &UeMm {
        &self.mm
    }

    pub fn set_time(&mut self, now_ms: u64) {
        self.now = now_ms;
    }

    /// K_gNB matching `Core::k_gnb`, derived from the NAS security context (TS 33.501 A.9).
    pub fn k_gnb(&self) -> Option<[u8; 32]> {
        self.mm.k_gnb()
    }

    /// K_AMF of the NAS security context (NH chain root for vertical key derivation, TS 33.501 6.9.2.1.1).
    pub fn k_amf(&self) -> Option<[u8; 32]> {
        self.mm.k_amf()
    }

    fn refresh(&mut self) {
        self.guti = self.mm.guti.as_ref().map(legacy_guti);
        let events = self.mm.take_events();
        for e in events {
            if let UeEvent::Sm(SmEvent::Mbs(psi, d, c, sid)) = e {
                self.mbs_events.push_back((psi, d, c, sid));
                continue;
            }
            // `address` / `ipv6_iid` describe PDU session 1 (further sessions: `UeMm::sm` / `UeModem::sessions`)
            if let UeEvent::Sm(SmEvent::Established(1)) = e {
                if let Some(s) = self.mm.sm.session(1) {
                    let a = &s.address;
                    match (a.first(), a.len()) {
                        (Some(1), 5) => self.address = Some(IpAddr::V4([a[1], a[2], a[3], a[4]].into())),
                        (Some(2 | 3), n) if n >= 9 => {
                            let mut iid = [0u8; 8];
                            iid.copy_from_slice(&a[1..9]);
                            self.ipv6_iid = Some(iid);
                            // IPv4v6 (9.11.4.10): interface identifier, then the IPv4 address
                            if a[0] == 3 && n >= 13 {
                                self.address = Some(IpAddr::V4([a[9], a[10], a[11], a[12]].into()));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        let sm_active = self.mm.sm.state(1) == PduState::Active;
        self.state = match self.mm.state {
            MmState::Registered(_) if sm_active => UeState::SessionActive,
            MmState::Registered(_) | MmState::ServiceRequestInitiated => UeState::Registered,
            // Security context active but the Registration Accept has not arrived yet.
            MmState::RegisteredInitiated if self.mm.sec.is_some() => UeState::Registered,
            MmState::RegisteredInitiated => {
                if self.mm.reg_attempts == 0 && self.state != UeState::SecurityMode {
                    UeState::Authenticating
                } else {
                    self.state
                }
            }
            _ => UeState::Deregistered,
        };
    }

    fn first(&mut self, mut v: Vec<Vec<u8>>) -> Option<Vec<u8>> {
        if v.is_empty() {
            return None;
        }
        let first = v.remove(0);
        self.pending.extend(v);
        Some(first)
    }

    /// Initial registration: the Registration Request to send.
    pub fn register(&mut self) -> Result<Vec<u8>, CoreError> {
        let v = self.mm.start_registration(self.now, RegType::Initial);
        self.refresh();
        self.state = UeState::Authenticating;
        self.first(v).ok_or(CoreError::UnexpectedMessage("registration not started"))
    }

    /// Mobility registration update (TS 24.501 5.5.1.3.2) keeping the registration, the NAS security context and the PDU
    /// sessions, with the Uplink data status IE for `ul_data`: the Registration Request to send. `None` when the UE is not
    /// registered with a NAS security context and a 5G-GUTI (the caller registers afresh with [`UeNas::register`]).
    pub fn register_mobility(&mut self, ul_data: &[u8]) -> Option<Vec<u8>> {
        if !self.mm.is_registered() || self.mm.sec.is_none() || self.mm.guti.is_none() {
            return None;
        }
        let v = self.mm.start_mobility_registration(self.now, ul_data);
        self.refresh();
        self.first(v)
    }

    /// Service request from 5GMM-IDLE (TS 24.501 5.6.1.2.1) with service type "data" (9.11.3.50) and the Uplink data status IE
    /// for `ul_data` (the PDU sessions with pending uplink user data: 5.6.1.1 "the UE has user data pending ... in 5GMM-IDLE", 5.6.1.2.1 "cases d and e"): the SERVICE REQUEST to send. `None` when
    /// the UE is not 5GMM-REGISTERED.NORMAL-SERVICE in 5GMM-IDLE with a NAS security context and a 5G-GUTI (or T3525 runs).
    pub fn service_request(&mut self, ul_data: &[u8]) -> Option<Vec<u8>> {
        /// Service type "data" (TS 24.501 Table 9.11.3.50.1).
        const SERVICE_TYPE_DATA: u8 = 1;
        let v = self.mm.service_request_with(self.now, SERVICE_TYPE_DATA, ul_data);
        self.refresh();
        self.first(v)
    }

    /// SERVICE REQUEST in 5GMM-CONNECTED mode for user data of active PDU sessions without user-plane resources (TS 24.501
    /// V19.8.0 5.6.1.1: purpose b), initiation case e)), sent in an UL NAS transfer on the existing connection.
    pub fn service_request_connected(&mut self, ul_data: &[u8]) -> Option<Vec<u8>> {
        let v = self.mm.service_request_connected(self.now, ul_data);
        self.refresh();
        self.first(v)
    }

    /// SERVICE REQUEST answering a paging (TS 24.501 V19.8.0 5.6.2.2.1 a1, 5.6.1.2.1): service type "mobile terminated services"
    /// (Table 9.11.3.50.1), with the Uplink data status IE for `ul_data` when uplink user data is pending too.
    pub fn service_request_mt(&mut self, ul_data: &[u8]) -> Option<Vec<u8>> {
        const SERVICE_TYPE_MOBILE_TERMINATED: u8 = 2;
        let v = self.mm.service_request_with(self.now, SERVICE_TYPE_MOBILE_TERMINATED, ul_data);
        self.refresh();
        self.first(v)
    }

    /// Process one downlink NAS PDU; returns the uplink reply, if any. Further uplink PDUs a message caused
    /// (rare) are queued for [`UeNas::take_pending`].
    pub fn downlink(&mut self, pdu: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        let v = self.mm.on_downlink(self.now, pdu);
        if self.mm.sec.is_none() && !v.is_empty() && self.state == UeState::Authenticating {
            self.state = UeState::SecurityMode;
        }
        self.refresh();
        Ok(self.first(v))
    }

    /// Uplink PDUs queued behind the one a call returned.
    pub fn take_pending(&mut self) -> Vec<Vec<u8>> {
        self.pending.drain(..).collect()
    }

    /// Run the timers; returns uplink PDUs.
    pub fn poll(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        self.now = now_ms;
        let v = self.mm.poll(now_ms);
        self.refresh();
        v
    }

    /// Request an IPv4 PDU session 1 on DNN "internet".
    pub fn request_pdu_session(&mut self) -> Result<Vec<u8>, CoreError> {
        self.request_pdu_session_of_type(PduSessionType::Ipv4)
    }

    /// Request PDU session 1 of `session_type` on the configured DNN (`UeConfig::dnn`, default "internet") after Registration Complete.
    pub fn request_pdu_session_of_type(&mut self, session_type: PduSessionType) -> Result<Vec<u8>, CoreError> {
        let dnn = self.mm.config().dnn.clone();
        let v = self.mm.establish_pdu_session(self.now, 1, session_type, &dnn);
        self.refresh();
        self.first(v).ok_or(CoreError::UnexpectedMessage("no security context"))
    }

    /// UE-requested establishment of PDU session `id` (TS 24.501 6.4.1.2) on `dnn` / `snssai`; returns the NAS PDU.
    pub fn request_pdu_session_on(&mut self, id: u8, session_type: PduSessionType, dnn: &str, snssai: Option<crate::nas_ie::Snssai>) -> Result<Vec<u8>, CoreError> {
        let v = self.mm.establish_pdu_session_on(self.now, id, session_type, dnn, snssai);
        self.refresh();
        self.first(v).ok_or(CoreError::UnexpectedMessage("PDU session not requested (state or id)"))
    }

    /// UE-requested release of PDU session `id` (TS 24.501 6.4.3.2); returns the NAS PDU.
    /// Multicast MBS join (`nas_mbs::OP_JOIN`) / leave on PDU session `id` (docs/mcptt.md 7).
    pub fn mbs(&mut self, id: u8, op: u8, tmgi: crate::nas_mbs::Tmgi) -> Result<Vec<u8>, CoreError> {
        let v = self.mm.mbs(self.now, id, op, tmgi);
        self.refresh();
        self.first(v).ok_or(CoreError::UnexpectedMessage("PDU session not active"))
    }

    pub fn release_pdu_session(&mut self, id: u8) -> Result<Vec<u8>, CoreError> {
        let v = self.mm.release_pdu_session(self.now, id);
        self.refresh();
        self.first(v).ok_or(CoreError::UnexpectedMessage("PDU session not active"))
    }
}
