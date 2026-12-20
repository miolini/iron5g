//! NAS procedures and state machines (WP-14): TS 24.501 clause 5 (5GMM), clause 6 (5GSM), TS 23.502 4.2.
//!
//! * [`ue_mm`]: the UE 5GMM machine (registration, deregistration, service request, identification,
//!   authentication, security mode, configuration update, 5GMM status) with its timers (TS 24.501 table 10.2.1).
//! * [`amf_mm`]: the AMF 5GMM machine (table 10.2.2) as a consumer of AUSF/UDM through [`auth::AuthBackend`]
//!   and of the SMF through [`sm::SmfBackend`].
//! * [`sm`]: 5GSM at UE and SMF side (PDU session establishment/modification/release, tables 10.3.1/10.3.2).
//! * [`sec`]: the 5G NAS security context (integrity, ciphering, partially ciphered initial messages, TS 24.501 4.4).
//!
//! The machines are poll-driven with a caller supplied virtual clock in milliseconds (`now`), never read from a
//! system clock, so every timer test is deterministic. Messages are built and parsed with the generic engine in
//! `nas_ie`/`nas_mm`/`nas_sm`. `no_std` + `alloc` (the UE side runs in the modem firmware); [`Snap`](sw_core::snap)
//! derives are enabled with the `snap` feature for the AMF side that lives in the core snapshot.

#[allow(unused_imports)]
use crate::prelude::*;

pub mod amf_mm;
pub mod auth;
pub mod ntn;
pub mod sec;
pub mod sm;
pub mod ue_mm;

use crate::nas_ie::*;

/// Timer values in milliseconds. 5GMM: TS 24.501 V19.8.0 tables 10.2.1 (UE) and 10.2.2 (AMF); 5GSM: tables 10.3.1
/// (UE) and 10.3.2 (SMF). Defaults for N1 mode over NG-RAN (non-satellite, non-NB-N1/CE).
pub mod t {
    pub const T3502_DEFAULT: u64 = 12 * 60_000;
    pub const T3510: u64 = 15_000;
    pub const T3511: u64 = 10_000;
    pub const T3512_DEFAULT: u64 = 54 * 60_000;
    pub const T3516: u64 = 30_000;
    pub const T3517: u64 = 15_000;
    pub const T3519: u64 = 60_000;
    pub const T3520: u64 = 15_000;
    pub const T3521: u64 = 15_000;
    pub const T3525_DEFAULT: u64 = 60_000;
    /// AMF side 5GMM retransmission timers (T3522 dereg, T3550 registration accept, T3555 config update,
    /// T3560 auth/SMC, T3565 notification, T3570 identity): all 6 s.
    pub const T3522: u64 = 6_000;
    pub const T3550: u64 = 6_000;
    pub const T3555: u64 = 6_000;
    pub const T3560: u64 = 6_000;
    pub const T3565: u64 = 6_000;
    pub const T3570: u64 = 6_000;
    /// 5GSM: UE T3580/T3581/T3582 and SMF T3591/T3592: 16 s.
    pub const T3580: u64 = 16_000;
    pub const T3581: u64 = 16_000;
    pub const T3582: u64 = 16_000;
    pub const T3591: u64 = 16_000;
    pub const T3592: u64 = 16_000;
}

/// Retransmissions of a message after its timer expires: "repeated four times, i.e. on the fifth expiry of
/// timer ... the procedure shall be aborted" (24.501 5.4.1.3.7 b, 5.4.2.7 b, 5.4.3.6 b, 5.5.1.2.8 c, 5.5.2.3.5 a,
/// 6.4.1.6 a, 6.3.2.5 a, 6.3.3.5 a).
pub const MAX_EXPIRIES: u8 = 5;
/// Registration / service request attempt counter limit (5.5.1.2.7, 5.6.1.7).
pub const ATTEMPT_LIMIT: u8 = 5;

/// A virtual-time timer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Timer {
    deadline: Option<u64>,
    /// Number of expiries since the owning procedure started (reset by the procedure).
    pub expiries: u8,
}

impl Timer {
    pub fn start(&mut self, now: u64, dur_ms: u64) {
        self.deadline = Some(now + dur_ms);
    }
    pub fn stop(&mut self) {
        self.deadline = None;
    }
    pub fn running(&self) -> bool {
        self.deadline.is_some()
    }
    pub fn remaining(&self, now: u64) -> Option<u64> {
        self.deadline.map(|d| d.saturating_sub(now))
    }
    /// True once when `now` reached the deadline; the timer is then stopped and `expiries` incremented.
    pub fn poll(&mut self, now: u64) -> bool {
        match self.deadline {
            Some(d) if now >= d => {
                self.deadline = None;
                self.expiries = self.expiries.saturating_add(1);
                true
            }
            _ => false,
        }
    }
    pub fn reset_count(&mut self) {
        self.expiries = 0;
    }
}

/// Ordered trace of what a machine did, for sequence assertions against spec figures. Disabled by default
/// (firmware); tests switch it on. Entries are `"TX <name>"`, `"RX <name>"`, `"START <timer>"`, `"STOP <timer>"`,
/// `"EXPIRY <timer> #<n>"`, `"STATE <state>"`.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Trace {
    pub enabled: bool,
    pub entries: Vec<String>,
    /// Plain (pre-protection) NAS messages in emission order, for the tshark oracle (the ciphered wire form is
    /// opaque to Wireshark without keys).
    pub plain: Vec<Vec<u8>>,
}

impl Trace {
    pub fn push(&mut self, s: impl FnOnce() -> String) {
        if self.enabled {
            self.entries.push(s());
        }
    }
    pub fn take(&mut self) -> Vec<String> {
        core::mem::take(&mut self.entries)
    }

    pub fn push_plain(&mut self, m: &[u8]) {
        if self.enabled {
            self.plain.push(m.to_vec());
        }
    }
}

/// Name of a 5GMM message type for traces.
pub fn mm_name(msg_type: u8) -> &'static str {
    crate::nas_mm::MM_MESSAGES.iter().find(|d| d.msg_type == msg_type).map(|d| d.name).unwrap_or("?")
}

/// Name of a 5GSM message type for traces.
pub fn sm_name(msg_type: u8) -> &'static str {
    crate::nas_sm::SM_MESSAGES.iter().find(|d| d.msg_type == msg_type).map(|d| d.name).unwrap_or("?")
}

// ---- IE value helpers (TS 24.501 clause 9.11) -------------------------------------------------------------

/// 5GS registration type value (9.11.3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RegType {
    Initial = 1,
    Mobility = 2,
    Periodic = 3,
    Emergency = 4,
}

impl RegType {
    /// Values other than 1-4 are "unused and shall be interpreted as initial registration" (9.11.3.7).
    pub fn from_value(v: u8) -> RegType {
        match v & 7 {
            2 | 6 => RegType::Mobility,
            3 => RegType::Periodic,
            4 => RegType::Emergency,
            _ => RegType::Initial,
        }
    }
}

/// "Registration request" Half octet with the follow-on request bit (bit 4).
pub fn reg_type_ie(t: RegType, follow_on: bool) -> u8 {
    (t as u8) | (u8::from(follow_on) << 3)
}

/// De-registration type half octet (9.11.3.20): bit 4 switch off, bit 3 re-registration required, bits 2-1 access type.
pub fn dereg_type_ie(switch_off: bool, reregistration: bool, access: u8) -> u8 {
    (u8::from(switch_off) << 3) | (u8::from(reregistration) << 2) | (access & 3)
}

/// 5GMM cause values used by the procedures (table 9.11.3.2.1).
pub mod cause {
    pub const ILLEGAL_UE: u8 = 3;
    pub const PEI_NOT_ACCEPTED: u8 = 5;
    pub const ILLEGAL_ME: u8 = 6;
    pub const SERVICES_NOT_ALLOWED: u8 = 7;
    pub const UE_IDENTITY_NOT_DERIVED: u8 = 9;
    pub const IMPLICITLY_DEREGISTERED: u8 = 10;
    pub const PLMN_NOT_ALLOWED: u8 = 11;
    pub const TA_NOT_ALLOWED: u8 = 12;
    pub const ROAMING_NOT_ALLOWED_IN_TA: u8 = 13;
    pub const NO_SUITABLE_CELLS: u8 = 15;
    pub const MAC_FAILURE: u8 = 20;
    pub const SYNCH_FAILURE: u8 = 21;
    pub const CONGESTION: u8 = 22;
    pub const UE_SEC_CAPS_MISMATCH: u8 = 23;
    pub const SEC_MODE_REJECTED_UNSPECIFIED: u8 = 24;
    pub const NON_5G_AUTH_UNACCEPTABLE: u8 = 26;
    pub const N1_MODE_NOT_ALLOWED: u8 = 27;
    /// #90 "payload was not forwarded" (TS 24.501 V19.8.0 9.11.3.2).
    pub const PAYLOAD_NOT_FORWARDED: u8 = 90;
    /// #91 "DNN not supported or not subscribed in the slice" (TS 24.501 V19.8.0 9.11.3.2, 5.4.5.2.5 case e).
    pub const DNN_NOT_IN_SLICE: u8 = 91;
    pub const NGKSI_IN_USE: u8 = 71;
    pub const REACTIVATION_REQUESTED_NO_CTX: u8 = 0;
}

/// UE security capability IE content: 5G-EA octet, 5G-IA octet (and optionally the EPS octets, omitted here).
pub fn ue_sec_cap_ie(ea: u8, ia: u8) -> [u8; 2] {
    [ea, ia]
}

/// Parse the 5GS mobile identity of a message IE.
pub fn parse_identity(b: &[u8]) -> Result<MobileIdentity, NasError> {
    MobileIdentity::decode(b)
}

/// 5G-GUTI as kept by the machines (PLMN, AMF identifiers, 5G-TMSI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Guti5g {
    pub plmn: [u8; 3],
    pub amf_region: u8,
    pub amf_set: u16,
    pub amf_pointer: u8,
    pub tmsi: u32,
}

impl Guti5g {
    pub fn identity(&self) -> Result<MobileIdentity, NasError> {
        Ok(MobileIdentity::Guti5g {
            plmn: Plmn::decode(&self.plmn)?,
            amf_region: self.amf_region,
            amf_set: self.amf_set,
            amf_pointer: self.amf_pointer,
            tmsi: self.tmsi,
        })
    }

    pub fn from_identity(i: &MobileIdentity) -> Option<Guti5g> {
        match i {
            MobileIdentity::Guti5g { plmn, amf_region, amf_set, amf_pointer, tmsi } => {
                Some(Guti5g { plmn: plmn.encode(), amf_region: *amf_region, amf_set: *amf_set, amf_pointer: *amf_pointer, tmsi: *tmsi })
            }
            _ => None,
        }
    }

    /// The 5G-S-TMSI identity (AMF set, pointer, TMSI) of this GUTI.
    pub fn s_tmsi(&self) -> MobileIdentity {
        MobileIdentity::STmsi { amf_set: self.amf_set, amf_pointer: self.amf_pointer, tmsi: self.tmsi }
    }
}

/// Build the cleartext 5GMM STATUS (TS 24.501 5.3.3, 7.x) with `cause`.
pub fn status_5gmm(cause: u8) -> Vec<u8> {
    NasMessage::mm(crate::nas_mm::MT_STATUS_5GMM).with("5GMM cause", &[cause]).encode().unwrap_or_default()
}

/// Build the 5GSM STATUS (6.5) for PDU session `id`, transaction `pti`.
pub fn status_5gsm(id: u8, pti: u8, cause: u8) -> Vec<u8> {
    NasMessage::sm(crate::nas_sm::MT_STATUS_5GSM, id, pti).with("5GSM cause", &[cause]).encode().unwrap_or_default()
}

/// Message type and EPD of a plain NAS message without a full decode (None when too short).
pub fn peek(plain: &[u8]) -> Option<(u8, u8)> {
    if plain.len() < 3 {
        return None;
    }
    match plain[0] {
        EPD_5GMM => Some((EPD_5GMM, plain[2])),
        EPD_5GSM if plain.len() >= 4 => Some((EPD_5GSM, plain[3])),
        _ => None,
    }
}
