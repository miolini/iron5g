//! 5GSM message definitions (TS 24.501 V20.1.0 clause 8.3, message types
//! from clause 9.7.2). The 5GSM header (EPD 0x2e, PDU session identity,
//! procedure transaction identity, message type) is handled by the engine in
//! `nas_ie`; the tables list the IEs after the header.
//!
//! IEI assignment cross-checked against the Wireshark 4.6.9 `nas-5gs`
//! dissector in the `oracle` test of `nas_ie`.

use crate::nas_ie::{m, o, Fmt, MsgDef};

pub const MT_PDU_SESSION_ESTABLISHMENT_REQUEST: u8 = 0xC1;
pub const MT_PDU_SESSION_ESTABLISHMENT_ACCEPT: u8 = 0xC2;
pub const MT_PDU_SESSION_ESTABLISHMENT_REJECT: u8 = 0xC3;
pub const MT_PDU_SESSION_AUTHENTICATION_COMMAND: u8 = 0xC5;
pub const MT_PDU_SESSION_AUTHENTICATION_COMPLETE: u8 = 0xC6;
pub const MT_PDU_SESSION_AUTHENTICATION_RESULT: u8 = 0xC7;
pub const MT_PDU_SESSION_MODIFICATION_REQUEST: u8 = 0xC9;
pub const MT_PDU_SESSION_MODIFICATION_REJECT: u8 = 0xCA;
pub const MT_PDU_SESSION_MODIFICATION_COMMAND: u8 = 0xCB;
pub const MT_PDU_SESSION_MODIFICATION_COMPLETE: u8 = 0xCC;
pub const MT_PDU_SESSION_MODIFICATION_COMMAND_REJECT: u8 = 0xCD;
pub const MT_PDU_SESSION_RELEASE_REQUEST: u8 = 0xD1;
pub const MT_PDU_SESSION_RELEASE_REJECT: u8 = 0xD2;
pub const MT_PDU_SESSION_RELEASE_COMMAND: u8 = 0xD3;
pub const MT_PDU_SESSION_RELEASE_COMPLETE: u8 = 0xD4;
pub const MT_STATUS_5GSM: u8 = 0xD6;
pub const MT_SERVICE_LEVEL_AUTHENTICATION_COMMAND: u8 = 0xD8;
pub const MT_SERVICE_LEVEL_AUTHENTICATION_COMPLETE: u8 = 0xD9;
pub const MT_REMOTE_UE_REPORT: u8 = 0xDA;
pub const MT_REMOTE_UE_REPORT_RESPONSE: u8 = 0xDB;

const IES_PDU_SESSION_ESTABLISHMENT_REQUEST: &[crate::nas_ie::IeDef] = &[
    m("Integrity protection maximum data rate", Fmt::V(2)),
    o(0x90, "PDU session type", Fmt::TvHalf),
    o(0xA0, "SSC mode", Fmt::TvHalf),
    o(0x28, "5GSM capability", Fmt::Tlv),
    o(0x55, "Maximum number of supported packet filters", Fmt::Tv(2)),
    o(0xB0, "Always-on PDU session requested", Fmt::TvHalf),
    o(0x39, "SM PDU DN request container", Fmt::Tlv),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
    o(0x66, "IP header compression configuration", Fmt::Tlv),
    o(0x6E, "DS-TT Ethernet port MAC address", Fmt::Tlv),
    o(0x6F, "UE-DS-TT residence time", Fmt::Tlv),
    o(0x74, "Port management information container", Fmt::TlvE),
    o(0x1F, "Ethernet header compression configuration", Fmt::Tlv),
    o(0x29, "Suggested interface identifier", Fmt::Tlv),
    o(0x72, "Service-level-AA container", Fmt::TlvE),
    o(0x70, "Requested MBS container", Fmt::TlvE),
    o(0x34, "PDU session pair ID", Fmt::Tlv),
    o(0x35, "RSN", Fmt::Tlv),
    o(0x36, "URSP rule enforcement reports", Fmt::Tlv),
];
const IES_PDU_SESSION_ESTABLISHMENT_ACCEPT: &[crate::nas_ie::IeDef] = &[
    m("Selected PDU session type", Fmt::Half),
    m("Selected SSC mode", Fmt::Half),
    m("Authorized QoS rules", Fmt::LvE),
    m("Session AMBR", Fmt::Lv),
    o(0x59, "5GSM cause", Fmt::Tv(1)),
    o(0x29, "PDU address", Fmt::Tlv),
    o(0x56, "RQ timer value", Fmt::Tv(1)),
    o(0x22, "S-NSSAI", Fmt::Tlv),
    o(0x80, "Always-on PDU session indication", Fmt::TvHalf),
    o(0x75, "Mapped EPS bearer contexts", Fmt::TlvE),
    o(0x78, "EAP message", Fmt::TlvE),
    o(0x79, "Authorized QoS flow descriptions", Fmt::TlvE),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
    o(0x25, "DNN", Fmt::Tlv),
    o(0x17, "5GSM network feature support", Fmt::Tlv),
    o(0x18, "Serving PLMN rate control", Fmt::Tlv),
    o(0x77, "ATSSS container", Fmt::TlvE),
    o(0xC0, "Control plane only indication", Fmt::TvHalf),
    o(0x66, "IP header compression configuration", Fmt::Tlv),
    o(0x1F, "Ethernet header compression configuration", Fmt::Tlv),
    o(0x72, "Service-level-AA container", Fmt::TlvE),
    o(0x71, "Received MBS container", Fmt::TlvE),
    o(0x70, "N3QAI", Fmt::TlvE),
    o(0x73, "Protocol description", Fmt::TlvE),
    o(0x38, "ECN marking for L4S indication", Fmt::Tlv),
];
const IES_PDU_SESSION_ESTABLISHMENT_REJECT: &[crate::nas_ie::IeDef] = &[
    m("5GSM cause", Fmt::V(1)),
    o(0x37, "Back-off timer value", Fmt::Tlv),
    o(0xF0, "Allowed SSC mode", Fmt::TvHalf),
    o(0x78, "EAP message", Fmt::TlvE),
    o(0x61, "5GSM congestion re-attempt indicator", Fmt::Tlv),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
    o(0x1D, "Re-attempt indicator", Fmt::Tlv),
    o(0x72, "Service-level-AA container", Fmt::TlvE),
    o(0x77, "ATSSS container", Fmt::TlvE),
];
const IES_PDU_SESSION_AUTHENTICATION_COMMAND: &[crate::nas_ie::IeDef] = &[
    m("EAP message", Fmt::LvE),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
];
const IES_PDU_SESSION_AUTHENTICATION_COMPLETE: &[crate::nas_ie::IeDef] = &[
    m("EAP message", Fmt::LvE),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
];
const IES_PDU_SESSION_AUTHENTICATION_RESULT: &[crate::nas_ie::IeDef] = &[
    o(0x78, "EAP message", Fmt::TlvE),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
];
const IES_PDU_SESSION_MODIFICATION_REQUEST: &[crate::nas_ie::IeDef] = &[
    o(0x28, "5GSM capability", Fmt::Tlv),
    o(0x59, "5GSM cause", Fmt::Tv(1)),
    o(0x55, "Maximum number of supported packet filters", Fmt::Tv(2)),
    o(0xB0, "Always-on PDU session requested", Fmt::TvHalf),
    o(0x13, "Integrity protection maximum data rate", Fmt::Tv(2)),
    o(0x7A, "Requested QoS rules", Fmt::TlvE),
    o(0x79, "Requested QoS flow descriptions", Fmt::TlvE),
    o(0x75, "Mapped EPS bearer contexts", Fmt::TlvE),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
    o(0x74, "Port management information container", Fmt::TlvE),
    o(0x66, "IP header compression configuration", Fmt::Tlv),
    o(0x1F, "Ethernet header compression configuration", Fmt::Tlv),
    o(0x70, "Requested MBS container", Fmt::TlvE),
    o(0x72, "Service-level-AA container", Fmt::TlvE),
    o(0x73, "Non-3GPP delay budget", Fmt::TlvE),
    o(0x36, "URSP rule enforcement reports", Fmt::Tlv),
    o(0x7C, "Non-3GPP device information", Fmt::TlvE),
];
const IES_PDU_SESSION_MODIFICATION_REJECT: &[crate::nas_ie::IeDef] = &[
    m("5GSM cause", Fmt::V(1)),
    o(0x37, "Back-off timer value", Fmt::Tlv),
    o(0x61, "5GSM congestion re-attempt indicator", Fmt::Tlv),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
    o(0x1D, "Re-attempt indicator", Fmt::Tlv),
];
const IES_PDU_SESSION_MODIFICATION_COMMAND: &[crate::nas_ie::IeDef] = &[
    o(0x59, "5GSM cause", Fmt::Tv(1)),
    o(0x2A, "Session AMBR", Fmt::Tlv),
    o(0x56, "RQ timer value", Fmt::Tv(1)),
    o(0x80, "Always-on PDU session indication", Fmt::TvHalf),
    o(0x7A, "Authorized QoS rules", Fmt::TlvE),
    o(0x75, "Mapped EPS bearer contexts", Fmt::TlvE),
    o(0x79, "Authorized QoS flow descriptions", Fmt::TlvE),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
    o(0x77, "ATSSS container", Fmt::TlvE),
    o(0x66, "IP header compression configuration", Fmt::Tlv),
    o(0x74, "Port management information container", Fmt::TlvE),
    o(0x1E, "Serving PLMN rate control", Fmt::Tlv),
    o(0x1F, "Ethernet header compression configuration", Fmt::Tlv),
    o(0x71, "Received MBS container", Fmt::TlvE),
    o(0x72, "Service-level-AA container", Fmt::TlvE),
    o(0x5A, "Alternative S-NSSAI", Fmt::Tlv),
    o(0x70, "N3QAI", Fmt::TlvE),
    o(0x73, "Protocol description", Fmt::TlvE),
    o(0x38, "ECN marking for L4S indication", Fmt::Tlv),
];
const IES_PDU_SESSION_MODIFICATION_COMPLETE: &[crate::nas_ie::IeDef] = &[
    o(0x59, "5GSM cause", Fmt::Tv(1)),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
    o(0x74, "Port management information container", Fmt::TlvE),
];
const IES_PDU_SESSION_MODIFICATION_COMMAND_REJECT: &[crate::nas_ie::IeDef] = &[
    m("5GSM cause", Fmt::V(1)),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
];
const IES_PDU_SESSION_RELEASE_REQUEST: &[crate::nas_ie::IeDef] = &[
    o(0x59, "5GSM cause", Fmt::Tv(1)),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
];
const IES_PDU_SESSION_RELEASE_REJECT: &[crate::nas_ie::IeDef] = &[
    m("5GSM cause", Fmt::V(1)),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
];
const IES_PDU_SESSION_RELEASE_COMMAND: &[crate::nas_ie::IeDef] = &[
    m("5GSM cause", Fmt::V(1)),
    o(0x37, "Back-off timer value", Fmt::Tlv),
    o(0x78, "EAP message", Fmt::TlvE),
    o(0x61, "5GSM congestion re-attempt indicator", Fmt::Tlv),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
    o(0xD0, "Access type", Fmt::TvHalf),
    o(0x72, "Service-level-AA container", Fmt::TlvE),
    o(0x5A, "Alternative S-NSSAI", Fmt::Tlv),
];
const IES_PDU_SESSION_RELEASE_COMPLETE: &[crate::nas_ie::IeDef] = &[
    o(0x59, "5GSM cause", Fmt::Tv(1)),
    o(0x7B, "Extended protocol configuration options", Fmt::TlvE),
];
const IES_STATUS_5GSM: &[crate::nas_ie::IeDef] = &[
    m("5GSM cause", Fmt::V(1)),
];
const IES_SERVICE_LEVEL_AUTHENTICATION_COMMAND: &[crate::nas_ie::IeDef] = &[
    m("Service-level-AA container", Fmt::LvE),
];
const IES_SERVICE_LEVEL_AUTHENTICATION_COMPLETE: &[crate::nas_ie::IeDef] = &[
    m("Service-level-AA container", Fmt::LvE),
];
const IES_REMOTE_UE_REPORT: &[crate::nas_ie::IeDef] = &[
    o(0x76, "Remote UE context connected", Fmt::TlvE),
    o(0x70, "Remote UE context disconnected", Fmt::TlvE),
];
const IES_REMOTE_UE_REPORT_RESPONSE: &[crate::nas_ie::IeDef] = &[
];

/// All 20 5GSM messages (TS 24.501 clause 8.3).
pub static SM_MESSAGES: [MsgDef; 20] = [
    MsgDef { msg_type: MT_PDU_SESSION_ESTABLISHMENT_REQUEST, name: "PDU session establishment request", ies: IES_PDU_SESSION_ESTABLISHMENT_REQUEST },
    MsgDef { msg_type: MT_PDU_SESSION_ESTABLISHMENT_ACCEPT, name: "PDU session establishment accept", ies: IES_PDU_SESSION_ESTABLISHMENT_ACCEPT },
    MsgDef { msg_type: MT_PDU_SESSION_ESTABLISHMENT_REJECT, name: "PDU session establishment reject", ies: IES_PDU_SESSION_ESTABLISHMENT_REJECT },
    MsgDef { msg_type: MT_PDU_SESSION_AUTHENTICATION_COMMAND, name: "PDU session authentication command", ies: IES_PDU_SESSION_AUTHENTICATION_COMMAND },
    MsgDef { msg_type: MT_PDU_SESSION_AUTHENTICATION_COMPLETE, name: "PDU session authentication complete", ies: IES_PDU_SESSION_AUTHENTICATION_COMPLETE },
    MsgDef { msg_type: MT_PDU_SESSION_AUTHENTICATION_RESULT, name: "PDU session authentication result", ies: IES_PDU_SESSION_AUTHENTICATION_RESULT },
    MsgDef { msg_type: MT_PDU_SESSION_MODIFICATION_REQUEST, name: "PDU session modification request", ies: IES_PDU_SESSION_MODIFICATION_REQUEST },
    MsgDef { msg_type: MT_PDU_SESSION_MODIFICATION_REJECT, name: "PDU session modification reject", ies: IES_PDU_SESSION_MODIFICATION_REJECT },
    MsgDef { msg_type: MT_PDU_SESSION_MODIFICATION_COMMAND, name: "PDU session modification command", ies: IES_PDU_SESSION_MODIFICATION_COMMAND },
    MsgDef { msg_type: MT_PDU_SESSION_MODIFICATION_COMPLETE, name: "PDU session modification complete", ies: IES_PDU_SESSION_MODIFICATION_COMPLETE },
    MsgDef { msg_type: MT_PDU_SESSION_MODIFICATION_COMMAND_REJECT, name: "PDU session modification command reject", ies: IES_PDU_SESSION_MODIFICATION_COMMAND_REJECT },
    MsgDef { msg_type: MT_PDU_SESSION_RELEASE_REQUEST, name: "PDU session release request", ies: IES_PDU_SESSION_RELEASE_REQUEST },
    MsgDef { msg_type: MT_PDU_SESSION_RELEASE_REJECT, name: "PDU session release reject", ies: IES_PDU_SESSION_RELEASE_REJECT },
    MsgDef { msg_type: MT_PDU_SESSION_RELEASE_COMMAND, name: "PDU session release command", ies: IES_PDU_SESSION_RELEASE_COMMAND },
    MsgDef { msg_type: MT_PDU_SESSION_RELEASE_COMPLETE, name: "PDU session release complete", ies: IES_PDU_SESSION_RELEASE_COMPLETE },
    MsgDef { msg_type: MT_STATUS_5GSM, name: "5GSM status", ies: IES_STATUS_5GSM },
    MsgDef { msg_type: MT_SERVICE_LEVEL_AUTHENTICATION_COMMAND, name: "Service-level authentication command", ies: IES_SERVICE_LEVEL_AUTHENTICATION_COMMAND },
    MsgDef { msg_type: MT_SERVICE_LEVEL_AUTHENTICATION_COMPLETE, name: "Service-level authentication complete", ies: IES_SERVICE_LEVEL_AUTHENTICATION_COMPLETE },
    MsgDef { msg_type: MT_REMOTE_UE_REPORT, name: "Remote UE report", ies: IES_REMOTE_UE_REPORT },
    MsgDef { msg_type: MT_REMOTE_UE_REPORT_RESPONSE, name: "Remote UE report response", ies: IES_REMOTE_UE_REPORT_RESPONSE },
];
