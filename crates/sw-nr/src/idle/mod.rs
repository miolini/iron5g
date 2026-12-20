//! Idle and inactive UE procedures and paging (WP-18): PLMN/cell selection (TS 38.304 V19.3.0 5.1, 5.2.3),
//! cell reselection (5.2.4), cell status and unified access control (TS 38.304 5.3, TS 38.331 V19.4.0 5.3.14),
//! system information acquisition and on-demand SI (TS 38.331 5.2.2), paging (TS 38.304 7.1, TS 38.331 5.3.2,
//! 6.5) and the network side (gNB paging and RAN paging).
//!
//! The UE half is `no_std` + `alloc` (it is linked into the modem firmware). Everything is a pure state machine
//! over a caller-supplied clock in milliseconds ([`Ms`]) and, for paging, the radio frame number, so every
//! timer test runs in virtual time.
//!
//! * [`sel`]: S-criterion, cell status (barred/reserved), PLMN reporting and selection, cell selection.
//! * [`reselect`]: measurement rules, priorities, ranking and Treselection (intra/inter-frequency).
//! * [`uac`]: unified access control (T390 per access category, barring check).
//! * [`si`]: SI scheduling, SI-window arithmetic, stored SIB validity, on-demand SI request, change indication.
//! * [`paging`]: PF/PO arithmetic, PCCH/short message handling in IDLE and INACTIVE.
//! * [`ue`]: [`ue::IdleUe`] ties the above together for a UE in RRC_IDLE/RRC_INACTIVE.
//! * [`amf_paging`] (std): AMF paging procedure with T3513 (TS 24.501 5.6.2.2).
//! * [`gnb`] (std): gNB-side paging scheduler (NGAP Paging, RAN paging, short messages, P-RNTI DCI).

pub use crate::rrc_proc::types::Ms;
#[allow(unused_imports)]
use crate::prelude::*;

pub mod paging;
pub mod reselect;
pub mod sel;
pub mod si;
pub mod uac;
pub mod ue;

pub mod amf_paging;
pub mod gnb;

/// A PLMN identity (3 digits MCC, 2 or 3 digits MNC) in the form used across the crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Plmn {
    pub mcc: [u8; 3],
    pub mnc: [u8; 3],
    /// 2 or 3.
    pub mnc_len: u8,
}

impl Plmn {
    pub fn new(mcc: [u8; 3], mnc: &[u8]) -> Self {
        let mut m = [0u8; 3];
        for (i, d) in mnc.iter().take(3).enumerate() {
            m[i] = *d;
        }
        Plmn { mcc, mnc: m, mnc_len: mnc.len().min(3) as u8 }
    }

    /// Decode a `PLMN-Identity` value. `mcc` is OPTIONAL in the ASN.1 (absent = the MCC of the previous list
    /// entry, TS 38.331 PLMN-IdentityInfoList), so the caller passes the running `prev_mcc`.
    pub fn from_rrc(v: &crate::rrc::engine::V, prev_mcc: Option<[u8; 3]>) -> Option<Plmn> {
        let digits = |x: &crate::rrc::engine::V| -> Option<Vec<u8>> { Some(x.list()?.iter().filter_map(|d| d.int().map(|i| i as u8)).collect()) };
        let mnc = digits(v.get("mnc")?)?;
        let mcc = match v.get("mcc") {
            Some(m) => {
                let d = digits(m)?;
                if d.len() != 3 {
                    return None;
                }
                [d[0], d[1], d[2]]
            }
            None => prev_mcc?,
        };
        if !(2..=3).contains(&mnc.len()) {
            return None;
        }
        Some(Plmn::new(mcc, &mnc))
    }
}

#[cfg(test)]
mod tests;
