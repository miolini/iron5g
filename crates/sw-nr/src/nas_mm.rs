//! 5GMM message definitions (TS 24.501 V20.1.0 clause 8.2, message types
//! from clause 9.7.1). One [`MsgDef`] table per message; encoding/decoding is
//! done by the generic engine in `nas_ie`.
//!
//! The IEI assignment and optional-IE set of every table were cross-checked
//! against the Wireshark 4.6.9 `nas-5gs` dissector (see the `oracle` test in
//! `nas_ie`); IE names follow the 24.501 clause 9.11 titles.

use crate::nas_ie::{m, o, Fmt, MsgDef};

pub const MT_REGISTRATION_REQUEST: u8 = 0x41;
pub const MT_REGISTRATION_ACCEPT: u8 = 0x42;
pub const MT_REGISTRATION_COMPLETE: u8 = 0x43;
pub const MT_REGISTRATION_REJECT: u8 = 0x44;
pub const MT_DEREGISTRATION_REQUEST_UE_ORIG: u8 = 0x45;
pub const MT_DEREGISTRATION_ACCEPT_UE_ORIG: u8 = 0x46;
pub const MT_DEREGISTRATION_REQUEST_UE_TERM: u8 = 0x47;
pub const MT_DEREGISTRATION_ACCEPT_UE_TERM: u8 = 0x48;
pub const MT_SERVICE_REQUEST: u8 = 0x4C;
pub const MT_SERVICE_REJECT: u8 = 0x4D;
pub const MT_SERVICE_ACCEPT: u8 = 0x4E;
pub const MT_CONTROL_PLANE_SERVICE_REQUEST: u8 = 0x4F;
pub const MT_NSSAA_COMMAND: u8 = 0x50;
pub const MT_NSSAA_COMPLETE: u8 = 0x51;
pub const MT_NSSAA_RESULT: u8 = 0x52;
pub const MT_CONFIGURATION_UPDATE_COMMAND: u8 = 0x54;
pub const MT_CONFIGURATION_UPDATE_COMPLETE: u8 = 0x55;
pub const MT_AUTHENTICATION_REQUEST: u8 = 0x56;
pub const MT_AUTHENTICATION_RESPONSE: u8 = 0x57;
pub const MT_AUTHENTICATION_REJECT: u8 = 0x58;
pub const MT_AUTHENTICATION_FAILURE: u8 = 0x59;
pub const MT_AUTHENTICATION_RESULT: u8 = 0x5A;
pub const MT_IDENTITY_REQUEST: u8 = 0x5B;
pub const MT_IDENTITY_RESPONSE: u8 = 0x5C;
pub const MT_SECURITY_MODE_COMMAND: u8 = 0x5D;
pub const MT_SECURITY_MODE_COMPLETE: u8 = 0x5E;
pub const MT_SECURITY_MODE_REJECT: u8 = 0x5F;
pub const MT_STATUS_5GMM: u8 = 0x64;
pub const MT_NOTIFICATION: u8 = 0x65;
pub const MT_NOTIFICATION_RESPONSE: u8 = 0x66;
pub const MT_UL_NAS_TRANSPORT: u8 = 0x67;
pub const MT_DL_NAS_TRANSPORT: u8 = 0x68;
pub const MT_RELAY_KEY_REQUEST: u8 = 0x69;
pub const MT_RELAY_KEY_ACCEPT: u8 = 0x6A;
pub const MT_RELAY_KEY_REJECT: u8 = 0x6B;
pub const MT_RELAY_AUTHENTICATION_REQUEST: u8 = 0x6C;
pub const MT_RELAY_AUTHENTICATION_RESPONSE: u8 = 0x6D;

const IES_REGISTRATION_REQUEST: &[crate::nas_ie::IeDef] = &[
    m("5GS registration type", Fmt::Half),
    m("ngKSI", Fmt::Half),
    m("5GS mobile identity", Fmt::LvE),
    o(0xC0, "Non-current native NAS KSI", Fmt::TvHalf),
    o(0x10, "5GMM capability", Fmt::Tlv),
    o(0x2E, "UE security capability", Fmt::Tlv),
    o(0x2F, "Requested NSSAI", Fmt::Tlv),
    o(0x52, "Last visited registered TAI", Fmt::Tv(6)),
    o(0x17, "S1 UE network capability", Fmt::Tlv),
    o(0x40, "Uplink data status", Fmt::Tlv),
    o(0x50, "PDU session status", Fmt::Tlv),
    o(0xB0, "MICO indication", Fmt::TvHalf),
    o(0x2B, "UE status", Fmt::Tlv),
    o(0x77, "Additional GUTI", Fmt::TlvE),
    o(0x25, "Allowed PDU session status", Fmt::Tlv),
    o(0x18, "UE's usage setting", Fmt::Tlv),
    o(0x51, "Requested DRX parameters", Fmt::Tlv),
    o(0x70, "EPS NAS message container", Fmt::TlvE),
    o(0x74, "LADN indication", Fmt::TlvE),
    o(0x80, "Payload container type", Fmt::TvHalf),
    o(0x7B, "Payload container", Fmt::TlvE),
    o(0x90, "Network slicing indication", Fmt::TvHalf),
    o(0x53, "5GS update type", Fmt::Tlv),
    o(0x41, "Mobile station classmark 2", Fmt::Tlv),
    o(0x42, "Supported codecs", Fmt::Tlv),
    o(0x71, "NAS message container", Fmt::TlvE),
    o(0x60, "EPS bearer context status", Fmt::Tlv),
    o(0x6E, "Requested extended DRX parameters", Fmt::Tlv),
    o(0x6A, "T3324 value", Fmt::Tlv),
    o(0x67, "UE radio capability ID", Fmt::Tlv),
    o(0x35, "Requested mapped NSSAI", Fmt::Tlv),
    o(0x48, "Additional information requested", Fmt::Tlv),
    o(0x1A, "Requested WUS assistance information", Fmt::Tlv),
    o(0xA0, "N5GC indication", Fmt::TvHalf),
    o(0x30, "Requested NB-N1 mode DRX parameters", Fmt::Tlv),
    o(0x29, "UE request type", Fmt::Tlv),
    o(0x28, "Paging restriction", Fmt::Tlv),
    o(0x72, "Service-level-AA container", Fmt::TlvE),
    o(0x32, "NID", Fmt::Tlv),
    o(0x16, "MS determined PLMN with disaster condition", Fmt::Tlv),
    o(0x2A, "Requested PEIPS assistance information", Fmt::Tlv),
    o(0x3B, "Requested T3512 value", Fmt::Tlv),
    o(0x3C, "Unavailability information", Fmt::Tlv),
    o(0x3F, "Non-3GPP path switching information", Fmt::Tlv),
    o(0x56, "AUN3 indication", Fmt::Tlv),
    o(0x64, "Requested LP-WUSPS assistance information", Fmt::Tlv),
];
const IES_REGISTRATION_ACCEPT: &[crate::nas_ie::IeDef] = &[
    m("5GS registration result", Fmt::Lv),
    o(0x77, "5G-GUTI", Fmt::TlvE),
    o(0x4A, "Equivalent PLMNs", Fmt::Tlv),
    o(0x54, "TAI list", Fmt::Tlv),
    o(0x15, "Allowed NSSAI", Fmt::Tlv),
    o(0x11, "Rejected NSSAI", Fmt::Tlv),
    o(0x31, "Configured NSSAI", Fmt::Tlv),
    o(0x21, "5GS network feature support", Fmt::Tlv),
    o(0x50, "PDU session status", Fmt::Tlv),
    o(0x26, "PDU session reactivation result", Fmt::Tlv),
    o(0x72, "PDU session reactivation result error cause", Fmt::TlvE),
    o(0x79, "LADN information", Fmt::TlvE),
    o(0xB0, "MICO indication", Fmt::TvHalf),
    o(0x90, "Network slicing indication", Fmt::TvHalf),
    o(0x27, "Service area list", Fmt::Tlv),
    o(0x5E, "T3512 value", Fmt::Tlv),
    o(0x5D, "Non-3GPP de-registration timer value", Fmt::Tlv),
    o(0x16, "T3502 value", Fmt::Tlv),
    o(0x34, "Emergency number list", Fmt::Tlv),
    o(0x7A, "Extended emergency number list", Fmt::TlvE),
    o(0x73, "SOR transparent container", Fmt::TlvE),
    o(0x78, "EAP message", Fmt::TlvE),
    o(0xA0, "NSSAI inclusion mode", Fmt::TvHalf),
    o(0x76, "Operator-defined access category definitions", Fmt::TlvE),
    o(0x51, "Negotiated DRX parameters", Fmt::Tlv),
    o(0xD0, "Non-3GPP NW provided policies", Fmt::TvHalf),
    o(0x60, "EPS bearer context status", Fmt::Tlv),
    o(0x6E, "Negotiated extended DRX parameters", Fmt::Tlv),
    o(0x6C, "T3447 value", Fmt::Tlv),
    o(0x6B, "T3448 value", Fmt::Tlv),
    o(0x6A, "T3324 value", Fmt::Tlv),
    o(0x67, "UE radio capability ID", Fmt::Tlv),
    o(0xE0, "UE radio capability ID deletion indication", Fmt::TvHalf),
    o(0x39, "Pending NSSAI", Fmt::Tlv),
    o(0x74, "Ciphering key data", Fmt::TlvE),
    o(0x75, "CAG information list", Fmt::TlvE),
    o(0x1B, "Truncated 5G-S-TMSI configuration", Fmt::Tlv),
    o(0x1C, "Negotiated WUS assistance information", Fmt::Tlv),
    o(0x29, "Negotiated NB-N1 mode DRX parameters", Fmt::Tlv),
    o(0x68, "Extended rejected NSSAI", Fmt::Tlv),
    o(0x7B, "Service-level-AA container", Fmt::TlvE),
    o(0x33, "Negotiated PEIPS assistance information", Fmt::Tlv),
    o(0x35, "5GS additional request result", Fmt::Tlv),
    o(0x70, "NSSRG information", Fmt::TlvE),
    o(0x14, "Registration wait range", Fmt::Tlv),
    o(0x2C, "Disaster return registration wait range", Fmt::Tlv),
    o(0x13, "List of PLMNs to be used in disaster condition", Fmt::Tlv),
    o(0x1D, "Forbidden TAIs for roaming", Fmt::Tlv),
    o(0x1E, "Forbidden TAIs for regional provision of service", Fmt::Tlv),
    o(0x71, "Extended CAG information list", Fmt::TlvE),
    o(0x7C, "NSAG information", Fmt::TlvE),
    o(0x3D, "Equivalent SNPNs", Fmt::Tlv),
    o(0x32, "NID", Fmt::Tlv),
    o(0x7D, "Type 6 IE container", Fmt::TlvE),
    o(0x4B, "RAN timing synchronization", Fmt::Tlv),
    o(0x4C, "Alternative NSSAI", Fmt::Tlv),
    o(0x4F, "Maximum time offset", Fmt::Tlv),
    o(0x5B, "S-NSSAI time validity information", Fmt::Tlv),
    o(0x3C, "Unavailability configuration", Fmt::Tlv),
    o(0x5C, "Feature authorization indication", Fmt::Tlv),
    o(0x61, "On-demand NSSAI", Fmt::Tlv),
    o(0x63, "Access technology utilization control", Fmt::Tlv),
    o(0x64, "Negotiated LP-WUSPS assistance information", Fmt::Tlv),
    o(0x80, "LP-WUS status", Fmt::TvHalf),
];
const IES_REGISTRATION_COMPLETE: &[crate::nas_ie::IeDef] = &[
    o(0x73, "SOR transparent container", Fmt::TlvE),
];
const IES_REGISTRATION_REJECT: &[crate::nas_ie::IeDef] = &[
    m("5GMM cause", Fmt::V(1)),
    o(0x5F, "T3346 value", Fmt::Tlv),
    o(0x16, "T3502 value", Fmt::Tlv),
    o(0x78, "EAP message", Fmt::TlvE),
    o(0x69, "Rejected NSSAI", Fmt::Tlv),
    o(0x75, "CAG information list", Fmt::TlvE),
    o(0x68, "Extended rejected NSSAI", Fmt::Tlv),
    o(0x2C, "Disaster return registration wait range", Fmt::Tlv),
    o(0x71, "Extended CAG information list", Fmt::TlvE),
    o(0x3A, "Lower bound timer value", Fmt::Tlv),
    o(0x1D, "Forbidden TAIs for roaming", Fmt::Tlv),
    o(0x1E, "Forbidden TAIs for regional provision of service", Fmt::Tlv),
    o(0x3E, "N3IWF identifier", Fmt::Tlv),
    o(0x4D, "TNAN information", Fmt::Tlv),
    o(0x62, "Extended 5GMM cause", Fmt::Tlv),
    o(0x63, "Access technology utilization control", Fmt::Tlv),
];
const IES_DEREGISTRATION_REQUEST_UE_ORIG: &[crate::nas_ie::IeDef] = &[
    m("De-registration type", Fmt::Half),
    m("ngKSI", Fmt::Half),
    m("5GS mobile identity", Fmt::LvE),
    o(0x3C, "Unavailability information", Fmt::Tlv),
    o(0x71, "NAS message container", Fmt::TlvE),
];
const IES_DEREGISTRATION_ACCEPT_UE_ORIG: &[crate::nas_ie::IeDef] = &[
];
const IES_DEREGISTRATION_REQUEST_UE_TERM: &[crate::nas_ie::IeDef] = &[
    m("De-registration type", Fmt::Half),
    m("Spare half octet", Fmt::Half),
    o(0x58, "5GMM cause", Fmt::Tv(1)),
    o(0x5F, "T3346 value", Fmt::Tlv),
    o(0x6D, "Rejected NSSAI", Fmt::Tlv),
    o(0x75, "CAG information list", Fmt::TlvE),
    o(0x68, "Extended rejected NSSAI", Fmt::Tlv),
    o(0x2C, "Disaster return registration wait range", Fmt::Tlv),
    o(0x71, "Extended CAG information list", Fmt::TlvE),
    o(0x3A, "Lower bound timer value", Fmt::Tlv),
    o(0x1D, "Forbidden TAIs for roaming", Fmt::Tlv),
    o(0x1E, "Forbidden TAIs for regional provision of service", Fmt::Tlv),
    o(0x63, "Access technology utilization control", Fmt::Tlv),
];
const IES_DEREGISTRATION_ACCEPT_UE_TERM: &[crate::nas_ie::IeDef] = &[
];
const IES_SERVICE_REQUEST: &[crate::nas_ie::IeDef] = &[
    m("ngKSI", Fmt::Half),
    m("Service type", Fmt::Half),
    m("5G-S-TMSI", Fmt::LvE),
    o(0x40, "Uplink data status", Fmt::Tlv),
    o(0x50, "PDU session status", Fmt::Tlv),
    o(0x25, "Allowed PDU session status", Fmt::Tlv),
    o(0x71, "NAS message container", Fmt::TlvE),
    o(0x29, "UE request type", Fmt::Tlv),
    o(0x28, "Paging restriction", Fmt::Tlv),
];
const IES_SERVICE_REJECT: &[crate::nas_ie::IeDef] = &[
    m("5GMM cause", Fmt::V(1)),
    o(0x50, "PDU session status", Fmt::Tlv),
    o(0x5F, "T3346 value", Fmt::Tlv),
    o(0x78, "EAP message", Fmt::TlvE),
    o(0x6B, "T3448 value", Fmt::Tlv),
    o(0x75, "CAG information list", Fmt::TlvE),
    o(0x2C, "Disaster return registration wait range", Fmt::Tlv),
    o(0x71, "Extended CAG information list", Fmt::TlvE),
    o(0x3A, "Lower bound timer value", Fmt::Tlv),
    o(0x1D, "Forbidden TAIs for roaming", Fmt::Tlv),
    o(0x1E, "Forbidden TAIs for regional provision of service", Fmt::Tlv),
    o(0x63, "Access technology utilization control", Fmt::Tlv),
];
const IES_SERVICE_ACCEPT: &[crate::nas_ie::IeDef] = &[
    o(0x50, "PDU session status", Fmt::Tlv),
    o(0x26, "PDU session reactivation result", Fmt::Tlv),
    o(0x72, "PDU session reactivation result error cause", Fmt::TlvE),
    o(0x78, "EAP message", Fmt::TlvE),
    o(0x6B, "T3448 value", Fmt::Tlv),
    o(0x34, "5GS additional request result", Fmt::Tlv),
    o(0x1D, "Forbidden TAIs for roaming", Fmt::Tlv),
    o(0x1E, "Forbidden TAIs for regional provision of service", Fmt::Tlv),
];
const IES_CONTROL_PLANE_SERVICE_REQUEST: &[crate::nas_ie::IeDef] = &[
    m("Control plane service type", Fmt::Half),
    m("ngKSI", Fmt::Half),
    o(0x6F, "CIoT small data container", Fmt::Tlv),
    o(0x80, "Payload container type", Fmt::TvHalf),
    o(0x7B, "Payload container", Fmt::TlvE),
    o(0x12, "PDU session ID", Fmt::Tv(1)),
    o(0x50, "PDU session status", Fmt::Tlv),
    o(0xF0, "Release assistance indication", Fmt::TvHalf),
    o(0x40, "Uplink data status", Fmt::Tlv),
    o(0x71, "NAS message container", Fmt::TlvE),
    o(0x24, "Additional information", Fmt::Tlv),
    o(0x25, "Allowed PDU session status", Fmt::Tlv),
    o(0x29, "UE request type", Fmt::Tlv),
    o(0x28, "Paging restriction", Fmt::Tlv),
];
const IES_NSSAA_COMMAND: &[crate::nas_ie::IeDef] = &[
    m("S-NSSAI", Fmt::Lv),
    m("EAP message", Fmt::LvE),
];
const IES_NSSAA_COMPLETE: &[crate::nas_ie::IeDef] = &[
    m("S-NSSAI", Fmt::Lv),
    m("EAP message", Fmt::LvE),
];
const IES_NSSAA_RESULT: &[crate::nas_ie::IeDef] = &[
    m("S-NSSAI", Fmt::Lv),
    m("EAP message", Fmt::LvE),
];
const IES_CONFIGURATION_UPDATE_COMMAND: &[crate::nas_ie::IeDef] = &[
    o(0xD0, "Configuration update indication", Fmt::TvHalf),
    o(0x77, "5G-GUTI", Fmt::TlvE),
    o(0x54, "TAI list", Fmt::Tlv),
    o(0x15, "Allowed NSSAI", Fmt::Tlv),
    o(0x27, "Service area list", Fmt::Tlv),
    o(0x43, "Full name for network", Fmt::Tlv),
    o(0x45, "Short name for network", Fmt::Tlv),
    o(0x46, "Local time zone", Fmt::Tv(1)),
    o(0x47, "Universal time and local time zone", Fmt::Tv(7)),
    o(0x49, "Network daylight saving time", Fmt::Tlv),
    o(0x79, "LADN information", Fmt::TlvE),
    o(0xB0, "MICO indication", Fmt::TvHalf),
    o(0x90, "Network slicing indication", Fmt::TvHalf),
    o(0x31, "Configured NSSAI", Fmt::Tlv),
    o(0x11, "Rejected NSSAI", Fmt::Tlv),
    o(0x76, "Operator-defined access category definitions", Fmt::TlvE),
    o(0xF0, "SMS indication", Fmt::TvHalf),
    o(0x6C, "T3447 value", Fmt::Tlv),
    o(0x75, "CAG information list", Fmt::TlvE),
    o(0x67, "UE radio capability ID", Fmt::Tlv),
    o(0xA0, "UE radio capability ID deletion indication", Fmt::TvHalf),
    o(0x44, "5GS registration result", Fmt::Tlv),
    o(0x1B, "Truncated 5G-S-TMSI configuration", Fmt::Tlv),
    o(0xC0, "Additional configuration indication", Fmt::TvHalf),
    o(0x68, "Extended rejected NSSAI", Fmt::Tlv),
    o(0x72, "Service-level-AA container", Fmt::TlvE),
    o(0x70, "NSSRG information", Fmt::TlvE),
    o(0x14, "Registration wait range", Fmt::Tlv),
    o(0x2C, "Disaster return registration wait range", Fmt::Tlv),
    o(0x13, "List of PLMNs to be used in disaster condition", Fmt::Tlv),
    o(0x71, "Extended CAG information list", Fmt::TlvE),
    o(0x1F, "Updated PEIPS assistance information", Fmt::Tlv),
    o(0x73, "NSAG information", Fmt::TlvE),
    o(0xE0, "Priority indicator", Fmt::TvHalf),
    o(0x4B, "RAN timing synchronization", Fmt::Tlv),
    o(0x78, "Extended LADN information", Fmt::TlvE),
    o(0x4C, "Alternative NSSAI", Fmt::Tlv),
    o(0x7B, "S-NSSAI location validity information", Fmt::TlvE),
    o(0x5B, "S-NSSAI time validity information", Fmt::Tlv),
    o(0x4F, "Maximum time offset", Fmt::Tlv),
    o(0x74, "Partially allowed NSSAI", Fmt::TlvE),
    o(0x7A, "Partially rejected NSSAI", Fmt::TlvE),
    o(0x5C, "Feature authorization indication", Fmt::Tlv),
    o(0x61, "On-demand NSSAI", Fmt::Tlv),
    o(0x63, "Access technology utilization control", Fmt::Tlv),
    o(0x64, "Updated LP-WUSPS assistance information", Fmt::Tlv),
    o(0x80, "LP-WUS status", Fmt::TvHalf),
];
const IES_CONFIGURATION_UPDATE_COMPLETE: &[crate::nas_ie::IeDef] = &[
];
const IES_AUTHENTICATION_REQUEST: &[crate::nas_ie::IeDef] = &[
    m("ngKSI", Fmt::Half),
    m("Spare half octet", Fmt::Half),
    m("ABBA", Fmt::Lv),
    o(0x21, "Authentication parameter RAND", Fmt::Tv(16)),
    o(0x20, "Authentication parameter AUTN", Fmt::Tlv),
    o(0x78, "EAP message", Fmt::TlvE),
];
const IES_AUTHENTICATION_RESPONSE: &[crate::nas_ie::IeDef] = &[
    o(0x2D, "Authentication response parameter", Fmt::Tlv),
    o(0x78, "EAP message", Fmt::TlvE),
];
const IES_AUTHENTICATION_REJECT: &[crate::nas_ie::IeDef] = &[
    o(0x78, "EAP message", Fmt::TlvE),
];
const IES_AUTHENTICATION_FAILURE: &[crate::nas_ie::IeDef] = &[
    m("5GMM cause", Fmt::V(1)),
    o(0x30, "Authentication failure parameter", Fmt::Tlv),
];
const IES_AUTHENTICATION_RESULT: &[crate::nas_ie::IeDef] = &[
    m("ngKSI", Fmt::Half),
    m("Spare half octet", Fmt::Half),
    m("EAP message", Fmt::LvE),
    o(0x38, "ABBA", Fmt::Tlv),
    o(0x55, "AUN3 device security key", Fmt::Tlv),
];
const IES_IDENTITY_REQUEST: &[crate::nas_ie::IeDef] = &[
    m("Identity type", Fmt::Half),
    m("Spare half octet", Fmt::Half),
];
const IES_IDENTITY_RESPONSE: &[crate::nas_ie::IeDef] = &[
    m("Mobile identity", Fmt::LvE),
];
const IES_SECURITY_MODE_COMMAND: &[crate::nas_ie::IeDef] = &[
    m("Selected NAS security algorithms", Fmt::V(1)),
    m("ngKSI", Fmt::Half),
    m("Spare half octet", Fmt::Half),
    m("Replayed UE security capabilities", Fmt::Lv),
    o(0xE0, "IMEISV request", Fmt::TvHalf),
    o(0x57, "Selected EPS NAS security algorithms", Fmt::Tv(1)),
    o(0x36, "Additional 5G security information", Fmt::Tlv),
    o(0x78, "EAP message", Fmt::TlvE),
    o(0x38, "ABBA", Fmt::Tlv),
    o(0x19, "Replayed S1 UE security capabilities", Fmt::Tlv),
    o(0x55, "AUN3 device security key", Fmt::Tlv),
];
const IES_SECURITY_MODE_COMPLETE: &[crate::nas_ie::IeDef] = &[
    o(0x77, "IMEISV", Fmt::TlvE),
    o(0x71, "NAS message container", Fmt::TlvE),
    o(0x78, "Non-IMEISV PEI", Fmt::TlvE),
];
const IES_SECURITY_MODE_REJECT: &[crate::nas_ie::IeDef] = &[
    m("5GMM cause", Fmt::V(1)),
];
const IES_STATUS_5GMM: &[crate::nas_ie::IeDef] = &[
    m("5GMM cause", Fmt::V(1)),
];
const IES_NOTIFICATION: &[crate::nas_ie::IeDef] = &[
    m("Access type", Fmt::Half),
    m("Spare half octet", Fmt::Half),
];
const IES_NOTIFICATION_RESPONSE: &[crate::nas_ie::IeDef] = &[
    o(0x50, "PDU session status", Fmt::Tlv),
];
const IES_UL_NAS_TRANSPORT: &[crate::nas_ie::IeDef] = &[
    m("Payload container type", Fmt::Half),
    m("Spare half octet", Fmt::Half),
    m("Payload container", Fmt::LvE),
    o(0x12, "PDU session ID", Fmt::Tv(1)),
    o(0x59, "Old PDU session ID", Fmt::Tv(1)),
    o(0x80, "Request type", Fmt::TvHalf),
    o(0x22, "S-NSSAI", Fmt::Tlv),
    o(0x25, "DNN", Fmt::Tlv),
    o(0x24, "Additional information", Fmt::Tlv),
    o(0xA0, "MA PDU session information", Fmt::TvHalf),
    o(0xF0, "Release assistance indication", Fmt::TvHalf),
    o(0x4E, "Non-3GPP access path switching indication", Fmt::Tlv),
    o(0x5A, "Alternative S-NSSAI", Fmt::Tlv),
    o(0x90, "Payload container information", Fmt::TvHalf),
];
const IES_DL_NAS_TRANSPORT: &[crate::nas_ie::IeDef] = &[
    m("Payload container type", Fmt::Half),
    m("Spare half octet", Fmt::Half),
    m("Payload container", Fmt::LvE),
    o(0x12, "PDU session ID", Fmt::Tv(1)),
    o(0x24, "Additional information", Fmt::Tlv),
    o(0x58, "5GMM cause", Fmt::Tv(1)),
    o(0x37, "Back-off timer value", Fmt::Tlv),
    o(0x3A, "Lower bound timer value", Fmt::Tlv),
];
const IES_RELAY_KEY_REQUEST: &[crate::nas_ie::IeDef] = &[
    m("ProSe relay transaction identity", Fmt::V(1)),
    m("Relay key request parameters", Fmt::LvE),
];
const IES_RELAY_KEY_ACCEPT: &[crate::nas_ie::IeDef] = &[
    m("ProSe relay transaction identity", Fmt::V(1)),
    m("Relay key response parameters", Fmt::LvE),
    o(0x78, "EAP message", Fmt::TlvE),
];
const IES_RELAY_KEY_REJECT: &[crate::nas_ie::IeDef] = &[
    m("ProSe relay transaction identity", Fmt::V(1)),
    o(0x78, "EAP message", Fmt::TlvE),
];
const IES_RELAY_AUTHENTICATION_REQUEST: &[crate::nas_ie::IeDef] = &[
    m("ProSe relay transaction identity", Fmt::V(1)),
    m("EAP message", Fmt::LvE),
];
const IES_RELAY_AUTHENTICATION_RESPONSE: &[crate::nas_ie::IeDef] = &[
    m("ProSe relay transaction identity", Fmt::V(1)),
    m("EAP message", Fmt::LvE),
];

/// All 37 5GMM messages (TS 24.501 clause 8.2).
pub static MM_MESSAGES: [MsgDef; 37] = [
    MsgDef { msg_type: MT_REGISTRATION_REQUEST, name: "Registration request", ies: IES_REGISTRATION_REQUEST },
    MsgDef { msg_type: MT_REGISTRATION_ACCEPT, name: "Registration accept", ies: IES_REGISTRATION_ACCEPT },
    MsgDef { msg_type: MT_REGISTRATION_COMPLETE, name: "Registration complete", ies: IES_REGISTRATION_COMPLETE },
    MsgDef { msg_type: MT_REGISTRATION_REJECT, name: "Registration reject", ies: IES_REGISTRATION_REJECT },
    MsgDef { msg_type: MT_DEREGISTRATION_REQUEST_UE_ORIG, name: "De-registration request (UE originating)", ies: IES_DEREGISTRATION_REQUEST_UE_ORIG },
    MsgDef { msg_type: MT_DEREGISTRATION_ACCEPT_UE_ORIG, name: "De-registration accept (UE originating)", ies: IES_DEREGISTRATION_ACCEPT_UE_ORIG },
    MsgDef { msg_type: MT_DEREGISTRATION_REQUEST_UE_TERM, name: "De-registration request (UE terminated)", ies: IES_DEREGISTRATION_REQUEST_UE_TERM },
    MsgDef { msg_type: MT_DEREGISTRATION_ACCEPT_UE_TERM, name: "De-registration accept (UE terminated)", ies: IES_DEREGISTRATION_ACCEPT_UE_TERM },
    MsgDef { msg_type: MT_SERVICE_REQUEST, name: "Service request", ies: IES_SERVICE_REQUEST },
    MsgDef { msg_type: MT_SERVICE_REJECT, name: "Service reject", ies: IES_SERVICE_REJECT },
    MsgDef { msg_type: MT_SERVICE_ACCEPT, name: "Service accept", ies: IES_SERVICE_ACCEPT },
    MsgDef { msg_type: MT_CONTROL_PLANE_SERVICE_REQUEST, name: "Control plane service request", ies: IES_CONTROL_PLANE_SERVICE_REQUEST },
    MsgDef { msg_type: MT_NSSAA_COMMAND, name: "Network slice-specific authentication command", ies: IES_NSSAA_COMMAND },
    MsgDef { msg_type: MT_NSSAA_COMPLETE, name: "Network slice-specific authentication complete", ies: IES_NSSAA_COMPLETE },
    MsgDef { msg_type: MT_NSSAA_RESULT, name: "Network slice-specific authentication result", ies: IES_NSSAA_RESULT },
    MsgDef { msg_type: MT_CONFIGURATION_UPDATE_COMMAND, name: "Configuration update command", ies: IES_CONFIGURATION_UPDATE_COMMAND },
    MsgDef { msg_type: MT_CONFIGURATION_UPDATE_COMPLETE, name: "Configuration update complete", ies: IES_CONFIGURATION_UPDATE_COMPLETE },
    MsgDef { msg_type: MT_AUTHENTICATION_REQUEST, name: "Authentication request", ies: IES_AUTHENTICATION_REQUEST },
    MsgDef { msg_type: MT_AUTHENTICATION_RESPONSE, name: "Authentication response", ies: IES_AUTHENTICATION_RESPONSE },
    MsgDef { msg_type: MT_AUTHENTICATION_REJECT, name: "Authentication reject", ies: IES_AUTHENTICATION_REJECT },
    MsgDef { msg_type: MT_AUTHENTICATION_FAILURE, name: "Authentication failure", ies: IES_AUTHENTICATION_FAILURE },
    MsgDef { msg_type: MT_AUTHENTICATION_RESULT, name: "Authentication result", ies: IES_AUTHENTICATION_RESULT },
    MsgDef { msg_type: MT_IDENTITY_REQUEST, name: "Identity request", ies: IES_IDENTITY_REQUEST },
    MsgDef { msg_type: MT_IDENTITY_RESPONSE, name: "Identity response", ies: IES_IDENTITY_RESPONSE },
    MsgDef { msg_type: MT_SECURITY_MODE_COMMAND, name: "Security mode command", ies: IES_SECURITY_MODE_COMMAND },
    MsgDef { msg_type: MT_SECURITY_MODE_COMPLETE, name: "Security mode complete", ies: IES_SECURITY_MODE_COMPLETE },
    MsgDef { msg_type: MT_SECURITY_MODE_REJECT, name: "Security mode reject", ies: IES_SECURITY_MODE_REJECT },
    MsgDef { msg_type: MT_STATUS_5GMM, name: "5GMM status", ies: IES_STATUS_5GMM },
    MsgDef { msg_type: MT_NOTIFICATION, name: "Notification", ies: IES_NOTIFICATION },
    MsgDef { msg_type: MT_NOTIFICATION_RESPONSE, name: "Notification response", ies: IES_NOTIFICATION_RESPONSE },
    MsgDef { msg_type: MT_UL_NAS_TRANSPORT, name: "UL NAS transport", ies: IES_UL_NAS_TRANSPORT },
    MsgDef { msg_type: MT_DL_NAS_TRANSPORT, name: "DL NAS transport", ies: IES_DL_NAS_TRANSPORT },
    MsgDef { msg_type: MT_RELAY_KEY_REQUEST, name: "Relay key request", ies: IES_RELAY_KEY_REQUEST },
    MsgDef { msg_type: MT_RELAY_KEY_ACCEPT, name: "Relay key accept", ies: IES_RELAY_KEY_ACCEPT },
    MsgDef { msg_type: MT_RELAY_KEY_REJECT, name: "Relay key reject", ies: IES_RELAY_KEY_REJECT },
    MsgDef { msg_type: MT_RELAY_AUTHENTICATION_REQUEST, name: "Relay authentication request", ies: IES_RELAY_AUTHENTICATION_REQUEST },
    MsgDef { msg_type: MT_RELAY_AUTHENTICATION_RESPONSE, name: "Relay authentication response", ies: IES_RELAY_AUTHENTICATION_RESPONSE },
];
