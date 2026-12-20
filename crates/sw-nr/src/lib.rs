//! From-scratch userspace 3GPP NR implementation for the handheld simulator.
//!
//! Modules are added only when their wire behavior is tied to a pinned 3GPP
//! specification and covered by standards-derived evidence. This crate has no
//! third-party NR stack or DSP dependency.
//!
//! All roles support no_std + alloc. Host sockets and profiling require std.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

/// `alloc` items the `no_std` modules use (the std prelude provides them
/// otherwise; importing both is harmless).
#[allow(unused_imports)]
pub(crate) mod prelude {
    pub use alloc::borrow::ToOwned;
    pub use alloc::boxed::Box;
    pub use alloc::format;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

pub mod aka;
/// 3GPP ATSSS (TS 23.501 §5.32, TS 24.193, TS 29.244): 5GSM container, PFCP MAR, PMF, multi-access steerer.
pub mod atsss;
pub mod crypto;
/// 3GPP Rel-18/19 XR & Interactive Media QoS: L4S dual-queue ECN marking and PDU Set Importance (PSIHI).
pub mod l4s;
/// 3GPP Rel-19 Low-Power Wake-Up Signal (LP-WUS / LP-SS, L23-065).
pub mod lp_wus;
/// 3GPP Rel-18/19 L1/L2-Triggered Mobility (LTM), Conditional LTM (C-LTM), and RACH-less handover.
pub mod ltm;
/// 3GPP Rel-18/19 Network Energy Saving: Cell DTX/DRX and On-Demand SSB SCell.
pub mod nes;
/// 3GPP 5GS as a TSN Bridge (TS 23.501 §5.28): DS-TT / NW-TT, IEEE 802.1AS gPTP residence time, 802.1Qbv gates.
pub mod tsn;
/// EAP-AKA' codec (RFC 9048) of the AUSF and the UE's EAP-AKA' primary authentication (TS 33.501 6.1.3.1).
pub mod eap_aka;
pub mod drb_bearer;
pub mod gtpu;
pub mod gtpu_msg;
pub mod kdf5g;
pub mod milenage;
/// Pure-Rust `no_std` ML-KEM-768 (FIPS 203 / SA3 TR 33.841 hybrid Post-Quantum SUCI Profile C).
pub mod mlkem768;
pub mod nas;
pub mod nas_auth;
pub mod nas_ie;
/// MBS containers of 5GSM (TS 24.501 9.11.4.30 / 9.11.4.31): multicast MBS session join / leave (docs/mcptt.md 7).
pub mod nas_mbs;
pub mod nas_len;
pub mod nas_mm;
pub mod nas_security;
pub mod nas_session;
pub mod nas_sm;
/// WP-14: NAS procedures and state machines (UE/AMF 5GMM, UE/SMF 5GSM).
pub mod nas_proc;
pub mod p256;
pub mod pdcp;
/// 5G ProSe Sidelink (PC5) & Layer-3 U2N Relay (TS 23.304, TS 24.554, TS 33.503).
pub mod prose;
/// CU/DU F1AP, CU-CP/CU-UP E1AP, 5G MBS NGAP EPs 66–75/80, and PWS/Trace/NRPPa.
pub mod ran_split;
/// ROHC IPv6/UDP header compression (L23-022) and PDCP duplication (L23-023).
pub mod rohc;
pub mod snow3g;
pub mod suci;
pub mod tuak;
pub mod x25519;
pub mod zuc;
pub mod radio_if;
/// 3GPP Rel-17 RedCap & Rel-18 eRedCap (5 MHz baseband, Msg1/Msg3 early indication, SIB1 barring, eDRX, AMBR).
pub mod redcap;
pub mod rlc_am;
pub mod rlc_um;
pub mod sdap;
pub mod rrc;
pub mod rrc_dcch;
pub mod rrc_lifecycle;
pub mod rrc_proc;
pub mod xr_rel19;
pub mod nru_u2u;
pub mod aiot;
pub mod aiml_lcm;
pub mod uas;
pub mod plmn_racs;
pub mod srb1_bearer;
/// WP-18: idle/inactive UE procedures, SI acquisition, paging.
pub mod idle;
pub mod ue_modem;
/// fw.shm framing of several PDU sessions (docs/m2d.md 11.4).
pub mod fw_session;
pub mod ue_rach;
/// WP-22: random-access logic shared by UE MAC and PHY (RNTIs, preamble groups, resource selection, RAR/MSGB PDUs).
pub mod ra_proc;
pub mod ue_nas;

pub mod amf;
pub mod core5g;
pub mod core_plane;
pub mod coreset;
pub mod ecpri;
pub mod ecpri_msgs;
pub mod gnb_sib1;
pub mod gnb_ssb;
#[cfg(feature = "std")]
pub mod gtpu_udp;
pub mod mac;
pub mod ng_link;
pub mod ngap;
pub mod ngap_context;
pub mod ngap_nas;
pub mod ngap_pdu_session;
pub mod ngap_setup;
pub mod oran_compress;
pub mod oran_cplane;
pub mod oran_fronthaul;
pub mod oran_phy;
pub mod pfcp;
pub mod phy;
pub mod radio_phy;
#[cfg(feature = "snap")]
pub mod snapshot;
pub mod radio;
pub mod ran_core;
pub mod sctp;
pub mod sctp_ctl;
pub mod sctp_data;
pub mod dyn_sched;
/// HARQ on the item-level radio of the module host (TS 38.321 5.3.2 / 5.4.2), a RadioPhy wrapper.
pub mod harq_link;
pub mod mobility;
/// WP-17: XnAP (TS 38.423) handover preparation and UE context release.
pub mod xnap;
pub mod sim_network;
pub mod srb1;
pub mod timing;
pub mod upf;
pub mod upf_n4;
/// DHCPv6 delegating router for IPv6 prefix delegation over a PDU session (TS 23.501 5.8.2.2.4, docs/core-network.md 15).
pub mod dhcp6;
pub mod ra;
pub mod pfcp_rules;
pub mod qos;

/// WP-NTN02: gateway/gNB-side SIB19 generation (no_std + alloc, arithmetic only).
pub mod ntn_sib19;


mod maps {
    #[cfg(not(feature = "std"))]
    pub use hashbrown::{HashMap, HashSet};
    #[cfg(feature = "std")]
    pub use std::collections::{HashMap, HashSet};
}
