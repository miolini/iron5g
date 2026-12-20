//! XnAP (TS 38.423 V19.4.0) for the Xn-based inter-gNB handover: the Handover Preparation procedure (8.2.1:
//! HANDOVER REQUEST / HANDOVER REQUEST ACKNOWLEDGE / HANDOVER PREPARATION FAILURE) and UE Context Release (8.2.7).
//!
//! The ALIGNED PER engine and IE-container framing are the NGAP ones (`ngap::aper`): XnAP-PDU has the same
//! structure (CHOICE of initiating/successful/unsuccessful outcome, procedureCode 0..255, criticality, open type,
//! ProtocolIE-Container of (id 0..65535, criticality, open type)). Every procedure code, IE id, criticality, presence
//! and type below is transcribed from the clause 9.3 ASN.1 of the 38.423 V19.4.0 text (3GPP 38423-j40.docx):
//! `id-handoverPreparation` 0, `id-uEContextRelease` 6; IE ids 7 Cause, 15 GUAMI, 42 PDUSessionResourcesAdmitted-List,
//! 73 sourceNG-RANnodeUEXnAPID, 77 Target2SourceNG-RANnodeTranspContainer, 78 targetCellGlobalID, 79
//! targetNG-RANnodeUEXnAPID, 83 UEContextInfoHORequest, 88 UEHistoryInformation, 161 requestedTargetCellGlobalID.
//! Independent check: Wireshark's `xnap` dissector (tests below, field values asserted).
//!
//! Scope: mandatory IEs of the four messages, plus the optional fields the lab uses (S-NSSAI sd). Optional IEs that
//! are not modelled arrive as raw (unknown) IEs and are not emitted. Choice-extension alternatives are `Unmodelled`.

use crate::ngap::aper::*;
use crate::ngap::schema::Kind;

macro_rules! seq {
    ($ext:expr, [$($f:expr),* $(,)?]) => { Ty::Seq { ext: $ext, fields: &[$($f),*] } };
}
macro_rules! ie {
    ($id:expr, $name:expr, $crit:ident, $pres:ident, $ty:expr) => {
        IeDef { id: $id, name: $name, crit: Crit::$crit, pres: Pres::$pres, ty: &$ty }
    };
}

// ------------------------------------------------------------------ ids (9.3.7)
pub const PROC_HANDOVER_PREPARATION: u8 = 0;
/// id-sNStatusTransfer (ASN.1 9.3.7)
pub const PROC_SN_STATUS_TRANSFER: u8 = 1;
/// id-handoverCancel (ASN.1 9.3.7)
pub const PROC_HANDOVER_CANCEL: u8 = 2;
/// id-retrieveUEContext (ASN.1 9.3.7)
pub const PROC_RETRIEVE_UE_CONTEXT: u8 = 3;
pub const PROC_UE_CONTEXT_RELEASE: u8 = 6;
/// id-xnSetup (ASN.1 9.3.7)
pub const PROC_XN_SETUP: u8 = 27;
pub const ID_CAUSE: u16 = 7;
pub const ID_DRBS_SUBJECT_TO_STATUS_TRANSFER_LIST: u16 = 14;
pub const ID_GUAMI: u16 = 15;
pub const ID_GLOBAL_NG_RAN_NODE_ID: u16 = 16;
pub const ID_NEW_NG_RAN_NODE_UE_XNAP_ID: u16 = 39;
pub const ID_PDU_SESSION_RESOURCES_ADMITTED_LIST: u16 = 42;
pub const ID_SOURCE_UE_XNAP_ID: u16 = 73;
pub const ID_TA_SUPPORT_LIST: u16 = 76;
pub const ID_TARGET2SOURCE_CONTAINER: u16 = 77;
pub const ID_TARGET_CELL_GLOBAL_ID: u16 = 78;
pub const ID_TARGET_UE_XNAP_ID: u16 = 79;
pub const ID_UE_CONTEXT_ID: u16 = 82;
pub const ID_UE_CONTEXT_INFO_HO_REQUEST: u16 = 83;
pub const ID_UE_HISTORY_INFORMATION: u16 = 88;
pub const ID_REQUESTED_TARGET_CELL_GLOBAL_ID: u16 = 161;

// ------------------------------------------------------------------ types (9.3.5)
static EXT: Ty = Ty::ExtIes;
const IEX: Fld = Fld::opt("iE-Extensions", &EXT);
static UNMOD: Ty = Ty::Unmodelled;

/// NG-RANnodeUEXnAPID ::= INTEGER (0..4294967295)
pub static UE_XNAP_ID: Ty = int(0, 0xFFFF_FFFF);
/// AMF-UE-NGAP-ID ::= INTEGER (0..1099511627775)
pub static AMF_UE_NGAP_ID: Ty = int(0, (1 << 40) - 1);
static PLMN_IDENTITY: Ty = octets(3, 3);
static NR_CELL_IDENTITY: Ty = bits(36, 36);
static BIT8: Ty = bits(8, 8);
static BIT10: Ty = bits(10, 10);
static BIT6: Ty = bits(6, 6);
static BIT256: Ty = bits(256, 256);
/// BIT STRING (SIZE(16, ...)) of UESecurityCapabilities.
static ALG16: Ty = Ty::Bits { lo: 16, hi: 16, ext: true };
/// TransportLayerAddress ::= BIT STRING (SIZE(1..160, ...))
static TRANSPORT_LAYER_ADDRESS: Ty = Ty::Bits { lo: 1, hi: 160, ext: true };
static GTP_TEID: Ty = octets(4, 4);
/// BitRate ::= INTEGER (0..4000000000000,...)
static BIT_RATE: Ty = int_ext(0, 4_000_000_000_000);
static PDU_SESSION_ID: Ty = int(0, 255);
/// QoSFlowIdentifier ::= INTEGER (0..63, ...)
static QFI: Ty = int_ext(0, 63);
/// FiveQI ::= INTEGER (0..255, ...)
static FIVE_QI: Ty = int_ext(0, 255);
static NCC: Ty = int(0, 7);
static OCT: Ty = octets(0, UNBOUNDED);
static SST: Ty = octets(1, 1);
static SD: Ty = octets(3, 3);
/// PDUSessionType ::= ENUMERATED {ipv4, ipv6, ipv4v6, ethernet, unstructured, ...}
static PDU_SESSION_TYPE: Ty = en(5, true);
/// ENUMERATED {required, preferred, not-needed, ...} of the Security Indication (TS 38.423 V19.4.0 9.2.3.52).
static PROTECTION_INDICATION: Ty = en(3, true);
/// SecurityIndication ::= SEQUENCE { integrityProtectionIndication, confidentialityProtectionIndication, maximumIPdatarate
/// OPTIONAL, iE-Extensions OPTIONAL, ... }
static SECURITY_INDICATION: Ty = seq!(true, [
    Fld::req("integrityProtectionIndication", &PROTECTION_INDICATION),
    Fld::req("confidentialityProtectionIndication", &PROTECTION_INDICATION),
    Fld::opt("maximumIPdatarate", &UNMOD),
    IEX
]);
static PRIORITY_LEVEL: Ty = int_ext(0, 15);
static PRE_EMPTION_CAPABILITY: Ty = en(2, true);
static PRE_EMPTION_VULNERABILITY: Ty = en(2, true);

/// CauseRadioNetworkLayer: 53 root values (cell-not-available .. unspecified), extensible.
pub static CAUSE_RADIO_NETWORK: Ty = en(53, true);
static CAUSE_TRANSPORT: Ty = en(2, true);
static CAUSE_PROTOCOL: Ty = en(7, true);
static CAUSE_MISC: Ty = en(5, true);
pub static CAUSE: Ty = Ty::Choice {
    ext: false,
    alts: &[
        Alt { name: "radioNetwork", ty: &CAUSE_RADIO_NETWORK },
        Alt { name: "transport", ty: &CAUSE_TRANSPORT },
        Alt { name: "protocol", ty: &CAUSE_PROTOCOL },
        Alt { name: "misc", ty: &CAUSE_MISC },
        Alt { name: "choice-extension", ty: &UNMOD },
    ],
};
/// CauseRadioNetworkLayer values used here (index in the root list).
pub mod radio {
    pub const HANDOVER_DESIRABLE_FOR_RADIO_REASONS: u16 = 1;
    pub const NO_RADIO_RESOURCES_AVAILABLE_IN_TARGET_CELL: u16 = 4;
    /// procedure-cancelled (CauseRadioNetworkLayer index 32)
    pub const PROCEDURE_CANCELLED: u16 = 32;
    pub const UNSPECIFIED: u16 = 52;
}

pub static NR_CGI: Ty = seq!(true, [Fld::req("plmn-id", &PLMN_IDENTITY), Fld::req("nr-CI", &NR_CELL_IDENTITY), IEX]);
/// Target-CGI ::= CHOICE { nr NR-CGI, e-utra E-UTRA-CGI, choice-extension }
pub static TARGET_CGI: Ty = Ty::Choice {
    ext: false,
    alts: &[Alt { name: "nr", ty: &NR_CGI }, Alt { name: "e-utra", ty: &UNMOD }, Alt { name: "choice-extension", ty: &UNMOD }],
};
pub static GUAMI: Ty = seq!(true, [
    Fld::req("plmn-ID", &PLMN_IDENTITY),
    Fld::req("amf-region-id", &BIT8),
    Fld::req("amf-set-id", &BIT10),
    Fld::req("amf-pointer", &BIT6),
    IEX
]);
static CP_TRANSPORT_LAYER_INFORMATION: Ty = Ty::Choice {
    ext: false,
    alts: &[Alt { name: "endpointIPAddress", ty: &TRANSPORT_LAYER_ADDRESS }, Alt { name: "choice-extension", ty: &UNMOD }],
};
static UE_SECURITY_CAPABILITIES: Ty = seq!(true, [
    Fld::req("nr-EncyptionAlgorithms", &ALG16),
    Fld::req("nr-IntegrityProtectionAlgorithms", &ALG16),
    Fld::req("e-utra-EncyptionAlgorithms", &ALG16),
    Fld::req("e-utra-IntegrityProtectionAlgorithms", &ALG16),
    IEX
]);
static AS_SECURITY_INFORMATION: Ty = seq!(true, [Fld::req("key-NG-RAN-Star", &BIT256), Fld::req("ncc", &NCC), IEX]);
static UE_AMBR: Ty = seq!(true, [Fld::req("dl-UE-AMBR", &BIT_RATE), Fld::req("ul-UE-AMBR", &BIT_RATE), IEX]);
static S_NSSAI: Ty = seq!(true, [Fld::req("sst", &SST), Fld::opt("sd", &SD), IEX]);
static GTP_TUNNEL: Ty = seq!(true, [Fld::req("tnl-address", &TRANSPORT_LAYER_ADDRESS), Fld::req("gtp-teid", &GTP_TEID), IEX]);
static UP_TRANSPORT_LAYER_INFORMATION: Ty =
    Ty::Choice { ext: false, alts: &[Alt { name: "gtpTunnel", ty: &GTP_TUNNEL }, Alt { name: "choice-extension", ty: &UNMOD }] };
static NON_DYNAMIC_5QI: Ty = seq!(true, [
    Fld::req("fiveQI", &FIVE_QI),
    Fld::opt("priorityLevelQoS", &UNMOD),
    Fld::opt("averagingWindow", &UNMOD),
    Fld::opt("maximumDataBurstVolume", &UNMOD),
    IEX
]);
static QOS_CHARACTERISTICS: Ty = Ty::Choice {
    ext: false,
    alts: &[Alt { name: "non-dynamic", ty: &NON_DYNAMIC_5QI }, Alt { name: "dynamic", ty: &UNMOD }, Alt { name: "choice-extension", ty: &UNMOD }],
};
static ARP: Ty = seq!(true, [
    Fld::req("priorityLevel", &PRIORITY_LEVEL),
    Fld::req("pre-emption-capability", &PRE_EMPTION_CAPABILITY),
    Fld::req("pre-emption-vulnerability", &PRE_EMPTION_VULNERABILITY),
    IEX
]);
static QOS_FLOW_LEVEL_QOS_PARAMETERS: Ty = seq!(true, [
    Fld::req("qos-characteristics", &QOS_CHARACTERISTICS),
    Fld::req("allocationAndRetentionPrio", &ARP),
    Fld::opt("gBRQoSFlowInfo", &UNMOD),
    Fld::opt("reflectiveQoS", &UNMOD),
    Fld::opt("additionalQoSflowInfo", &UNMOD),
    IEX
]);
static QOS_FLOWS_TO_BE_SETUP_ITEM: Ty = seq!(true, [
    Fld::req("qfi", &QFI),
    Fld::req("qosFlowLevelQoSParameters", &QOS_FLOW_LEVEL_QOS_PARAMETERS),
    Fld::opt("e-RAB-ID", &UNMOD),
    IEX
]);
/// maxnoofQoSFlows = 64
static QOS_FLOWS_TO_BE_SETUP_LIST: Ty = list(1, 64, &QOS_FLOWS_TO_BE_SETUP_ITEM);
/// DLForwarding ::= ENUMERATED {dl-forwarding-proposed, ...}; ULForwarding ::= ENUMERATED {ul-forwarding-proposed, ...}
static DL_FORWARDING: Ty = en(1, true);
static UL_FORWARDING: Ty = en(1, true);
/// QoSFLowsToBeForwarded-Item ::= SEQUENCE { qosFlowIdentifier, dl-dataforwarding, ul-dataforwarding, iE-Extension, ... }
static QOS_FLOWS_TO_BE_FORWARDED_ITEM: Ty = seq!(true, [Fld::req("qosFlowIdentifier", &QFI), Fld::req("dl-dataforwarding", &DL_FORWARDING), Fld::req("ul-dataforwarding", &UL_FORWARDING), IEX]);
/// DataforwardingandOffloadingInfofromSource ::= SEQUENCE { qosFlowsToBeForwarded, sourceDRBtoQoSFlowMapping OPTIONAL, ... }
static QOS_FLOWS_TO_BE_FORWARDED_LIST: Ty = list(1, 64, &QOS_FLOWS_TO_BE_FORWARDED_ITEM);
static QOS_FLOWS_ACCEPTED_TO_BE_FORWARDED_LIST: Ty = list(1, 64, &QOS_FLOWS_ACCEPTED_TO_BE_FORWARDED_ITEM);
static DATA_FORWARDING_INFO_FROM_SOURCE: Ty = seq!(true, [Fld::req("qosFlowsToBeForwarded", &QOS_FLOWS_TO_BE_FORWARDED_LIST), Fld::opt("sourceDRBtoQoSFlowMapping", &UNMOD), IEX]);
/// QoSFLowsAcceptedToBeForwarded-Item ::= SEQUENCE { qosFlowIdentifier, iE-Extension, ... }
static QOS_FLOWS_ACCEPTED_TO_BE_FORWARDED_ITEM: Ty = seq!(true, [Fld::req("qosFlowIdentifier", &QFI), IEX]);
/// DataForwardingInfoFromTargetNGRANnode ::= SEQUENCE { qosFlowsAcceptedForDataForwarding-List, pduSessionLevelDLDataForwardingInfo
/// OPTIONAL, pduSessionLevelULDataForwardingInfo OPTIONAL, dataForwardingResponseDRBItemList OPTIONAL, iE-Extension, ... }
static DATA_FORWARDING_INFO_FROM_TARGET: Ty = seq!(true, [
    Fld::req("qosFlowsAcceptedForDataForwarding-List", &QOS_FLOWS_ACCEPTED_TO_BE_FORWARDED_LIST),
    Fld::opt("pduSessionLevelDLDataForwardingInfo", &UP_TRANSPORT_LAYER_INFORMATION),
    Fld::opt("pduSessionLevelULDataForwardingInfo", &UP_TRANSPORT_LAYER_INFORMATION),
    Fld::opt("dataForwardingResponseDRBItemList", &UNMOD),
    IEX
]);
static PDU_SESSION_RESOURCES_TO_BE_SETUP_ITEM: Ty = seq!(true, [
    Fld::req("pduSessionId", &PDU_SESSION_ID),
    Fld::req("s-NSSAI", &S_NSSAI),
    Fld::opt("pduSessionAMBR", &UNMOD),
    Fld::req("uL-NG-U-TNLatUPF", &UP_TRANSPORT_LAYER_INFORMATION),
    Fld::opt("source-DL-NG-U-TNL-Information", &UNMOD),
    Fld::opt("securityIndication", &SECURITY_INDICATION),
    Fld::req("pduSessionType", &PDU_SESSION_TYPE),
    Fld::opt("pduSessionNetworkInstance", &UNMOD),
    Fld::req("qosFlowsToBeSetup-List", &QOS_FLOWS_TO_BE_SETUP_LIST),
    Fld::opt("dataforwardinginfofromSource", &DATA_FORWARDING_INFO_FROM_SOURCE),
    IEX
]);
/// maxnoofPDUSessions = 256
static PDU_SESSION_RESOURCES_TO_BE_SETUP_LIST: Ty = list(1, 256, &PDU_SESSION_RESOURCES_TO_BE_SETUP_ITEM);
pub static UE_CONTEXT_INFO_HO_REQUEST: Ty = seq!(true, [
    Fld::req("ng-c-UE-reference", &AMF_UE_NGAP_ID),
    Fld::req("cp-TNL-info-source", &CP_TRANSPORT_LAYER_INFORMATION),
    Fld::req("ueSecurityCapabilities", &UE_SECURITY_CAPABILITIES),
    Fld::req("securityInformation", &AS_SECURITY_INFORMATION),
    Fld::opt("indexToRatFrequencySelectionPriority", &UNMOD),
    Fld::req("ue-AMBR", &UE_AMBR),
    Fld::req("pduSessionResourcesToBeSetup-List", &PDU_SESSION_RESOURCES_TO_BE_SETUP_LIST),
    Fld::req("rrc-Context", &OCT),
    Fld::opt("locationReportingInformation", &UNMOD),
    Fld::opt("mrl", &UNMOD),
    IEX
]);
/// LastVisitedCell-Item ::= CHOICE { nG-RAN-Cell OCTET STRING, e-UTRAN-Cell, uTRAN-Cell, gERAN-Cell, choice-extension }
static LAST_VISITED_CELL_ITEM: Ty = Ty::Choice {
    ext: false,
    alts: &[
        Alt { name: "nG-RAN-Cell", ty: &OCT },
        Alt { name: "e-UTRAN-Cell", ty: &UNMOD },
        Alt { name: "uTRAN-Cell", ty: &UNMOD },
        Alt { name: "gERAN-Cell", ty: &UNMOD },
        Alt { name: "choice-extension", ty: &UNMOD },
    ],
};
/// maxnoofCellsinUEHistoryInfo = 16
pub static UE_HISTORY_INFORMATION: Ty = list(1, 16, &LAST_VISITED_CELL_ITEM);
static QOS_FLOWS_ADMITTED_ITEM: Ty = seq!(true, [Fld::req("qfi", &QFI), IEX]);
static QOS_FLOWS_ADMITTED_LIST: Ty = list(1, 64, &QOS_FLOWS_ADMITTED_ITEM);
static PDU_SESSION_RESOURCE_ADMITTED_INFO: Ty = seq!(true, [
    Fld::opt("dL-NG-U-TNL-Information-Unchanged", &UNMOD),
    Fld::req("qosFlowsAdmitted-List", &QOS_FLOWS_ADMITTED_LIST),
    Fld::opt("qosFlowsNotAdmitted-List", &UNMOD),
    Fld::opt("dataForwardingInfoFromTarget", &DATA_FORWARDING_INFO_FROM_TARGET),
    IEX
]);
static PDU_SESSION_RESOURCES_ADMITTED_ITEM: Ty =
    seq!(true, [Fld::req("pduSessionId", &PDU_SESSION_ID), Fld::req("pduSessionResourceAdmittedInfo", &PDU_SESSION_RESOURCE_ADMITTED_INFO), IEX]);
pub static PDU_SESSION_RESOURCES_ADMITTED_LIST: Ty = list(1, 256, &PDU_SESSION_RESOURCES_ADMITTED_ITEM);

// ------------------------------------------------------------------ messages (9.3.4)
pub struct XnMsgDef {
    pub proc: u8,
    pub kind: Kind,
    pub name: &'static str,
    /// Criticality of the elementary procedure (both EPs here: reject).
    pub crit: Crit,
    pub ies: &'static [IeDef],
}

impl core::fmt::Debug for XnMsgDef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name)
    }
}

impl PartialEq for XnMsgDef {
    fn eq(&self, o: &Self) -> bool {
        self.proc == o.proc && self.kind == o.kind
    }
}
impl Eq for XnMsgDef {}

pub static HANDOVER_REQUEST: XnMsgDef = XnMsgDef {
    proc: PROC_HANDOVER_PREPARATION,
    kind: Kind::Initiating,
    name: "HandoverRequest",
    crit: Crit::Reject,
    ies: &[
        ie!(ID_SOURCE_UE_XNAP_ID, "sourceNG-RANnodeUEXnAPID", Reject, Mandatory, UE_XNAP_ID),
        ie!(ID_CAUSE, "Cause", Reject, Mandatory, CAUSE),
        ie!(ID_TARGET_CELL_GLOBAL_ID, "targetCellGlobalID", Reject, Mandatory, TARGET_CGI),
        ie!(ID_GUAMI, "GUAMI", Reject, Mandatory, GUAMI),
        ie!(ID_UE_CONTEXT_INFO_HO_REQUEST, "UEContextInfoHORequest", Reject, Mandatory, UE_CONTEXT_INFO_HO_REQUEST),
        ie!(ID_UE_HISTORY_INFORMATION, "UEHistoryInformation", Ignore, Mandatory, UE_HISTORY_INFORMATION),
    ],
};
pub static HANDOVER_REQUEST_ACKNOWLEDGE: XnMsgDef = XnMsgDef {
    proc: PROC_HANDOVER_PREPARATION,
    kind: Kind::Successful,
    name: "HandoverRequestAcknowledge",
    crit: Crit::Reject,
    ies: &[
        ie!(ID_SOURCE_UE_XNAP_ID, "sourceNG-RANnodeUEXnAPID", Ignore, Mandatory, UE_XNAP_ID),
        ie!(ID_TARGET_UE_XNAP_ID, "targetNG-RANnodeUEXnAPID", Ignore, Mandatory, UE_XNAP_ID),
        ie!(ID_PDU_SESSION_RESOURCES_ADMITTED_LIST, "PDUSessionResourcesAdmitted-List", Ignore, Mandatory, PDU_SESSION_RESOURCES_ADMITTED_LIST),
        ie!(ID_TARGET2SOURCE_CONTAINER, "Target2SourceNG-RANnodeTranspContainer", Ignore, Mandatory, OCT),
    ],
};
pub static HANDOVER_PREPARATION_FAILURE: XnMsgDef = XnMsgDef {
    proc: PROC_HANDOVER_PREPARATION,
    kind: Kind::Unsuccessful,
    name: "HandoverPreparationFailure",
    crit: Crit::Reject,
    ies: &[
        ie!(ID_SOURCE_UE_XNAP_ID, "sourceNG-RANnodeUEXnAPID", Ignore, Mandatory, UE_XNAP_ID),
        ie!(ID_CAUSE, "Cause", Ignore, Mandatory, CAUSE),
        ie!(ID_REQUESTED_TARGET_CELL_GLOBAL_ID, "requestedTargetCellGlobalID", Reject, Optional, TARGET_CGI),
    ],
};
pub static UE_CONTEXT_RELEASE: XnMsgDef = XnMsgDef {
    proc: PROC_UE_CONTEXT_RELEASE,
    kind: Kind::Initiating,
    name: "UEContextRelease",
    crit: Crit::Reject,
    ies: &[
        ie!(ID_SOURCE_UE_XNAP_ID, "sourceNG-RANnodeUEXnAPID", Reject, Mandatory, UE_XNAP_ID),
        ie!(ID_TARGET_UE_XNAP_ID, "targetNG-RANnodeUEXnAPID", Reject, Mandatory, UE_XNAP_ID),
    ],
};

/// HANDOVER CANCEL (9.1.1.6; ASN.1 HandoverCancel-IEs: targetCellsToCancel and LTMCandidateCellsToBeCancelled-List not
/// modelled).
pub static HANDOVER_CANCEL: XnMsgDef = XnMsgDef {
    proc: PROC_HANDOVER_CANCEL,
    kind: Kind::Initiating,
    name: "HandoverCancel",
    crit: Crit::Ignore,
    ies: &[
        ie!(ID_SOURCE_UE_XNAP_ID, "sourceNG-RANnodeUEXnAPID", Reject, Mandatory, UE_XNAP_ID),
        ie!(ID_TARGET_UE_XNAP_ID, "targetNG-RANnodeUEXnAPID", Ignore, Optional, UE_XNAP_ID),
        ie!(ID_CAUSE, "Cause", Ignore, Mandatory, CAUSE),
    ],
};

/// SN STATUS TRANSFER (TS 38.423 9.1.1.4, 8.2.2): lossless PDCP SN/HFN transfer during Xn handover.
static COUNT_VALUE_12: Ty = seq!(true, [
    Fld::req("pdcp-SN12", &int(0, 4095)),
    Fld::req("hfn-PDCP-SN12", &int(0, 1_048_575)),
    IEX
]);
static DRB_STATUS_TRANSFER_ITEM: Ty = seq!(true, [
    Fld::req("drbID", &int(1, 32)),
    Fld::req("ulCountValue", &COUNT_VALUE_12),
    Fld::req("dlCountValue", &COUNT_VALUE_12),
    IEX
]);
static DRBS_STATUS_TRANSFER_LIST: Ty = list(1, 32, &DRB_STATUS_TRANSFER_ITEM);
pub static SN_STATUS_TRANSFER: XnMsgDef = XnMsgDef {
    proc: PROC_SN_STATUS_TRANSFER,
    kind: Kind::Initiating,
    name: "SNStatusTransfer",
    crit: Crit::Ignore,
    ies: &[
        ie!(ID_SOURCE_UE_XNAP_ID, "sourceNG-RANnodeUEXnAPID", Reject, Mandatory, UE_XNAP_ID),
        ie!(ID_TARGET_UE_XNAP_ID, "targetNG-RANnodeUEXnAPID", Reject, Mandatory, UE_XNAP_ID),
        ie!(ID_DRBS_SUBJECT_TO_STATUS_TRANSFER_LIST, "DRBsSubjectToStatusTransfer-List", Ignore, Mandatory, DRBS_STATUS_TRANSFER_LIST),
    ],
};

/// XN SETUP REQUEST / RESPONSE / FAILURE (TS 38.423 9.1.3.1-9.1.3.3, 8.4.1).
static GNB_ID_CHOICE: Ty = Ty::Choice { ext: true, alts: &[Alt { name: "gnb-ID", ty: &Ty::Bits { lo: 22, hi: 32, ext: false } }] };
static GLOBAL_GNB_ID: Ty = seq!(true, [Fld::req("plmn-id", &PLMN_IDENTITY), Fld::req("gnb-id", &GNB_ID_CHOICE), IEX]);
static GLOBAL_NG_RAN_NODE_ID: Ty = Ty::Choice { ext: true, alts: &[Alt { name: "gNB", ty: &GLOBAL_GNB_ID }] };
pub static XN_SETUP_REQUEST: XnMsgDef = XnMsgDef {
    proc: PROC_XN_SETUP,
    kind: Kind::Initiating,
    name: "XnSetupRequest",
    crit: Crit::Reject,
    ies: &[ie!(ID_GLOBAL_NG_RAN_NODE_ID, "GlobalNG-RANNode-ID", Reject, Mandatory, GLOBAL_NG_RAN_NODE_ID)],
};
pub static XN_SETUP_RESPONSE: XnMsgDef = XnMsgDef {
    proc: PROC_XN_SETUP,
    kind: Kind::Successful,
    name: "XnSetupResponse",
    crit: Crit::Reject,
    ies: &[ie!(ID_GLOBAL_NG_RAN_NODE_ID, "GlobalNG-RANNode-ID", Reject, Mandatory, GLOBAL_NG_RAN_NODE_ID)],
};
pub static XN_SETUP_FAILURE: XnMsgDef = XnMsgDef {
    proc: PROC_XN_SETUP,
    kind: Kind::Unsuccessful,
    name: "XnSetupFailure",
    crit: Crit::Reject,
    ies: &[ie!(ID_CAUSE, "Cause", Ignore, Mandatory, CAUSE)],
};

/// RETRIEVE UE CONTEXT REQUEST / FAILURE (TS 38.423 9.1.1.7, 9.1.1.9, 8.2.4: RRC_INACTIVE resume at another gNB).
pub static RETRIEVE_UE_CONTEXT_REQUEST: XnMsgDef = XnMsgDef {
    proc: PROC_RETRIEVE_UE_CONTEXT,
    kind: Kind::Initiating,
    name: "RetrieveUEContextRequest",
    crit: Crit::Reject,
    ies: &[
        ie!(ID_NEW_NG_RAN_NODE_UE_XNAP_ID, "newNG-RANnodeUEXnAPID", Reject, Mandatory, UE_XNAP_ID),
        ie!(ID_UE_CONTEXT_ID, "UEContextID", Reject, Mandatory, OCT),
    ],
};
pub static RETRIEVE_UE_CONTEXT_FAILURE: XnMsgDef = XnMsgDef {
    proc: PROC_RETRIEVE_UE_CONTEXT,
    kind: Kind::Unsuccessful,
    name: "RetrieveUEContextFailure",
    crit: Crit::Reject,
    ies: &[
        ie!(ID_NEW_NG_RAN_NODE_UE_XNAP_ID, "newNG-RANnodeUEXnAPID", Ignore, Mandatory, UE_XNAP_ID),
        ie!(ID_CAUSE, "Cause", Ignore, Mandatory, CAUSE),
    ],
};

static MSGS: [&XnMsgDef; 11] = [
    &HANDOVER_REQUEST,
    &HANDOVER_REQUEST_ACKNOWLEDGE,
    &HANDOVER_PREPARATION_FAILURE,
    &UE_CONTEXT_RELEASE,
    &HANDOVER_CANCEL,
    &SN_STATUS_TRANSFER,
    &XN_SETUP_REQUEST,
    &XN_SETUP_RESPONSE,
    &XN_SETUP_FAILURE,
    &RETRIEVE_UE_CONTEXT_REQUEST,
    &RETRIEVE_UE_CONTEXT_FAILURE,
];

pub fn lookup(proc: u8, kind: Kind) -> Option<&'static XnMsgDef> {
    MSGS.iter().copied().find(|m| m.proc == proc && m.kind == kind)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XnError {
    Aper(AperError),
    UnknownMessage(u8, Kind),
    /// A mandatory IE is absent (clause 10: abstract syntax error).
    Missing(&'static str),
    /// A field has an unexpected shape.
    Field(&'static str),
}

impl From<AperError> for XnError {
    fn from(e: AperError) -> Self {
        XnError::Aper(e)
    }
}

/// A decoded or to-be-encoded XnAP PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XnPdu {
    pub def: &'static XnMsgDef,
    pub ies: Vec<Ie>,
}

impl XnPdu {
    pub fn new(def: &'static XnMsgDef) -> Self {
        XnPdu { def, ies: Vec::new() }
    }
    /// Append an IE with the criticality of the message table.
    pub fn with(mut self, id: u16, v: V) -> Self {
        let crit = self.def.ies.iter().find(|d| d.id == id).map_or(Crit::Ignore, |d| d.crit);
        self.ies.push(Ie { id, crit, val: IeVal::V(v) });
        self
    }
    pub fn get(&self, id: u16) -> Option<&V> {
        self.ies.iter().find(|i| i.id == id).and_then(|i| match &i.val {
            IeVal::V(v) => Some(v),
            IeVal::Raw(_) => None,
        })
    }
    pub fn name(&self) -> &'static str {
        self.def.name
    }
}

/// XnAP-PDU (9.3.3): extension bit, alternative, procedureCode, criticality, open type of the message SEQUENCE.
pub fn encode(pdu: &XnPdu) -> Result<Vec<u8>, XnError> {
    for d in pdu.def.ies.iter().filter(|d| d.pres == Pres::Mandatory) {
        if !pdu.ies.iter().any(|i| i.id == d.id) {
            return Err(XnError::Missing(d.name));
        }
    }
    let mut body = Writer::default();
    body.bit(false); // message SEQUENCE extension marker
    encode_value(&mut body, &Ty::Ies(pdu.def.ies), &V::Ies(pdu.ies.clone()))?;
    let body = body.finish();
    let mut w = Writer::default();
    w.bit(false);
    w.bits(pdu.def.kind as u64, 2);
    w.constrained(u64::from(pdu.def.proc), 256)?;
    w.bits(pdu.def.crit as u64, 2);
    w.open_type(&body)?;
    Ok(w.finish())
}

/// Decode an XnAP PDU of the modelled messages; a missing mandatory IE is an error.
pub fn decode(bytes: &[u8]) -> Result<XnPdu, XnError> {
    let mut r = Reader::new(bytes);
    if r.bit()? {
        return Err(XnError::Aper(AperError::Unsupported("XnAP-PDU extension alternative")));
    }
    let kind = Kind::from_u8(r.bits(2)? as u8).ok_or(XnError::Field("XnAP-PDU alternative"))?;
    let proc = r.constrained(256)? as u8;
    let _crit = r.bits(2)?;
    let inner = r.open_type()?;
    let def = lookup(proc, kind).ok_or(XnError::UnknownMessage(proc, kind))?;
    let mut ir = Reader::new(inner);
    let _ext = ir.bit()?;
    let (ies, ()) = decode_ies(&mut ir, def.ies)?;
    for d in def.ies.iter().filter(|d| d.pres == Pres::Mandatory) {
        if !ies.iter().any(|i| i.id == d.id) {
            return Err(XnError::Missing(d.name));
        }
    }
    Ok(XnPdu { def, ies })
}

// ------------------------------------------------------------------ typed messages

fn bits_of(b: &[u8], n: u32) -> V {
    V::Bits(b.to_vec(), n)
}

fn nr_cgi(plmn: [u8; 3], nci: u64) -> V {
    let b = (nci << 4).to_be_bytes();
    V::Choice("nr", Box::new(V::seq(vec![("plmn-id", V::Octets(plmn.to_vec())), ("nr-CI", bits_of(&b[3..8], 36))])))
}

fn parse_nr_cgi(v: &V) -> Option<([u8; 3], u64)> {
    let V::Choice("nr", c) = v else { return None };
    let plmn: [u8; 3] = c.get("plmn-id")?.bytes()?.try_into().ok()?;
    let V::Bits(b, 36) = c.get("nr-CI")? else { return None };
    let mut x = [0u8; 8];
    x[3..8].copy_from_slice(b);
    Some((plmn, u64::from_be_bytes(x) >> 4))
}

fn ip_bits(ip: &[u8]) -> V {
    bits_of(ip, (ip.len() * 8) as u32)
}

fn bits_bytes(v: &V) -> Option<Vec<u8>> {
    match v {
        V::Bits(b, _) => Some(b.clone()),
        _ => None,
    }
}

/// One PDU session of the UE context (9.3.1.X PDUSessionResourcesToBeSetup-Item, one QoS flow per entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XnSession {
    pub id: u8,
    pub sst: u8,
    pub sd: Option<[u8; 3]>,
    /// UL NG-U tunnel at the UPF: (transport address bytes (4 or 16), TEID).
    pub ul_upf: (Vec<u8>, u32),
    /// PDUSessionType root index (0 ipv4, 1 ipv6, 2 ipv4v6, 3 ethernet, 4 unstructured).
    pub session_type: u16,
    /// (QFI, 5QI, ARP priority level)
    pub flows: Vec<(u8, u8, u8)>,
    /// QFIs the source proposes for data forwarding (dataforwardinginfofromSource: dl-dataforwarding dl-forwarding-proposed;
    /// the mandatory ul-dataforwarding is ul-forwarding-proposed, its only value). Empty = the IE is absent.
    pub dl_forwarding: Vec<u8>,
    /// Security Indication: the UE's UP security policy for the session (integrity, confidentiality protection indication,
    /// 0 required / 1 preferred / 2 not-needed), which the target passes to the SMF in the Path Switch Request (TS 33.501
    /// V19.7.0 6.6.1). `None` = the IE is absent.
    pub security: Option<(u8, u8)>,
}

/// HANDOVER REQUEST (9.1.1.1), source NG-RAN node -> target NG-RAN node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoverRequest {
    pub source_ue_id: u32,
    /// CauseRadioNetworkLayer root index.
    pub cause_radio: u16,
    pub target_plmn: [u8; 3],
    pub target_nci: u64,
    /// GUAMI: PLMN, AMF region id, AMF set id (10 bits), AMF pointer (6 bits).
    pub guami: ([u8; 3], u8, u16, u8),
    pub amf_ue_ngap_id: u64,
    /// cp-TNL-info-source: the source's Xn-C transport address.
    pub source_cp_address: Vec<u8>,
    /// UE security capabilities: 16-bit NR EA, NR IA, E-UTRA EA, E-UTRA IA bitmaps in the XnAP layout (9.2.3.49 text:
    /// "second bit" 128-NEA1, "third bit" 128-NEA2, ...; NGAP's layout starts at the first bit, see [`from_ngap_sec_cap`]).
    pub sec_cap: [u16; 4],
    /// {K_NG-RAN*, NCC} (TS 33.501 6.9.2.3.2).
    pub k_ng_ran_star: [u8; 32],
    pub ncc: u8,
    /// UE-AMBR (bit/s): DL, UL.
    pub ue_ambr: (u64, u64),
    pub sessions: Vec<XnSession>,
    /// HandoverPreparationInformation (TS 38.331) as an OCTET STRING.
    pub rrc_context: Vec<u8>,
    /// UE history: LastVisitedNGRANCellInformation octets per visited cell (most recent first).
    pub history: Vec<Vec<u8>>,
}

impl HandoverRequest {
    pub fn to_pdu(&self) -> XnPdu {
        let sessions = self
            .sessions
            .iter()
            .map(|s| {
                let mut snssai = vec![("sst", V::Octets(vec![s.sst]))];
                if let Some(sd) = s.sd {
                    snssai.push(("sd", V::Octets(sd.to_vec())));
                }
                let flows = s
                    .flows
                    .iter()
                    .map(|(qfi, five_qi, prio)| {
                        V::seq(vec![
                            ("qfi", V::Int(i64::from(*qfi))),
                            (
                                "qosFlowLevelQoSParameters",
                                V::seq(vec![
                                    ("qos-characteristics", V::Choice("non-dynamic", Box::new(V::seq(vec![("fiveQI", V::Int(i64::from(*five_qi)))])))),
                                    (
                                        "allocationAndRetentionPrio",
                                        V::seq(vec![("priorityLevel", V::Int(i64::from(*prio))), ("pre-emption-capability", V::Enum(0)), ("pre-emption-vulnerability", V::Enum(0))]),
                                    ),
                                ]),
                            ),
                        ])
                    })
                    .collect();
                let mut f = vec![
                    ("pduSessionId", V::Int(i64::from(s.id))),
                    ("s-NSSAI", V::Seq(snssai)),
                    (
                        "uL-NG-U-TNLatUPF",
                        V::Choice("gtpTunnel", Box::new(V::seq(vec![("tnl-address", ip_bits(&s.ul_upf.0)), ("gtp-teid", V::Octets(s.ul_upf.1.to_be_bytes().to_vec()))]))),
                    ),
                ];
                if let Some((ip, cp)) = s.security {
                    f.push((
                        "securityIndication",
                        V::seq(vec![("integrityProtectionIndication", V::Enum(u16::from(ip))), ("confidentialityProtectionIndication", V::Enum(u16::from(cp)))]),
                    ));
                }
                f.push(("pduSessionType", V::Enum(s.session_type)));
                f.push(("qosFlowsToBeSetup-List", V::List(flows)));
                if !s.dl_forwarding.is_empty() {
                    let q = s.dl_forwarding.iter().map(|q| V::seq(vec![("qosFlowIdentifier", V::Int(i64::from(*q))), ("dl-dataforwarding", V::Enum(0)), ("ul-dataforwarding", V::Enum(0))])).collect();
                    f.push(("dataforwardinginfofromSource", V::seq(vec![("qosFlowsToBeForwarded", V::List(q))])));
                }
                V::Seq(f)
            })
            .collect();
        let alg = |x: u16| bits_of(&x.to_be_bytes(), 16);
        let ctx = V::seq(vec![
            ("ng-c-UE-reference", V::Int(self.amf_ue_ngap_id as i64)),
            ("cp-TNL-info-source", V::Choice("endpointIPAddress", Box::new(ip_bits(&self.source_cp_address)))),
            (
                "ueSecurityCapabilities",
                V::seq(vec![
                    ("nr-EncyptionAlgorithms", alg(self.sec_cap[0])),
                    ("nr-IntegrityProtectionAlgorithms", alg(self.sec_cap[1])),
                    ("e-utra-EncyptionAlgorithms", alg(self.sec_cap[2])),
                    ("e-utra-IntegrityProtectionAlgorithms", alg(self.sec_cap[3])),
                ]),
            ),
            ("securityInformation", V::seq(vec![("key-NG-RAN-Star", bits_of(&self.k_ng_ran_star, 256)), ("ncc", V::Int(i64::from(self.ncc)))])),
            ("ue-AMBR", V::seq(vec![("dl-UE-AMBR", V::Int(self.ue_ambr.0 as i64)), ("ul-UE-AMBR", V::Int(self.ue_ambr.1 as i64))])),
            ("pduSessionResourcesToBeSetup-List", V::List(sessions)),
            ("rrc-Context", V::Octets(self.rrc_context.clone())),
        ]);
        let (gp, region, set, ptr) = self.guami;
        XnPdu::new(&HANDOVER_REQUEST)
            .with(ID_SOURCE_UE_XNAP_ID, V::Int(i64::from(self.source_ue_id)))
            .with(ID_CAUSE, V::Choice("radioNetwork", Box::new(V::Enum(self.cause_radio))))
            .with(ID_TARGET_CELL_GLOBAL_ID, nr_cgi(self.target_plmn, self.target_nci))
            .with(
                ID_GUAMI,
                V::seq(vec![
                    ("plmn-ID", V::Octets(gp.to_vec())),
                    ("amf-region-id", bits_of(&[region], 8)),
                    ("amf-set-id", bits_of(&(set << 6).to_be_bytes(), 10)),
                    ("amf-pointer", bits_of(&[ptr << 2], 6)),
                ]),
            )
            .with(ID_UE_CONTEXT_INFO_HO_REQUEST, ctx)
            .with(ID_UE_HISTORY_INFORMATION, V::List(self.history.iter().map(|h| V::Choice("nG-RAN-Cell", Box::new(V::Octets(h.clone())))).collect()))
    }

    pub fn encode(&self) -> Result<Vec<u8>, XnError> {
        encode(&self.to_pdu())
    }

    pub fn from_pdu(p: &XnPdu) -> Result<Self, XnError> {
        if !core::ptr::eq(p.def, &HANDOVER_REQUEST) {
            return Err(XnError::Field("not a HandoverRequest"));
        }
        let f = |id, what| p.get(id).ok_or(XnError::Field(what));
        let ctx = f(ID_UE_CONTEXT_INFO_HO_REQUEST, "UEContextInfoHORequest")?;
        let g = f(ID_GUAMI, "GUAMI")?;
        let b16 = |v: Option<&V>| -> Result<u16, XnError> {
            let b = v.and_then(bits_bytes).ok_or(XnError::Field("security capability"))?;
            Ok(u16::from_be_bytes([b[0], b[1]]))
        };
        let sc = ctx.get("ueSecurityCapabilities").ok_or(XnError::Field("ueSecurityCapabilities"))?;
        let si = ctx.get("securityInformation").ok_or(XnError::Field("securityInformation"))?;
        let key: [u8; 32] = si.get("key-NG-RAN-Star").and_then(bits_bytes).and_then(|b| b.try_into().ok()).ok_or(XnError::Field("key-NG-RAN-Star"))?;
        let ambr = ctx.get("ue-AMBR").ok_or(XnError::Field("ue-AMBR"))?;
        let mut sessions = Vec::new();
        for s in ctx.get("pduSessionResourcesToBeSetup-List").map(V::items).unwrap_or_default() {
            let nssai = s.get("s-NSSAI").ok_or(XnError::Field("s-NSSAI"))?;
            let V::Choice("gtpTunnel", gt) = s.get("uL-NG-U-TNLatUPF").ok_or(XnError::Field("uL-NG-U-TNLatUPF"))? else {
                return Err(XnError::Field("uL-NG-U-TNLatUPF"));
            };
            let teid: [u8; 4] = gt.get("gtp-teid").and_then(V::bytes).and_then(|b| b.try_into().ok()).ok_or(XnError::Field("gtp-teid"))?;
            let mut flows = Vec::new();
            for q in s.get("qosFlowsToBeSetup-List").map(V::items).unwrap_or_default() {
                let p = q.get("qosFlowLevelQoSParameters").ok_or(XnError::Field("qosFlowLevelQoSParameters"))?;
                let V::Choice("non-dynamic", nd) = p.get("qos-characteristics").ok_or(XnError::Field("qos-characteristics"))? else {
                    return Err(XnError::Field("qos-characteristics"));
                };
                let prio = p.get("allocationAndRetentionPrio").and_then(|a| a.get("priorityLevel")).and_then(V::int).ok_or(XnError::Field("priorityLevel"))?;
                flows.push((q.get("qfi").and_then(V::int).ok_or(XnError::Field("qfi"))? as u8, nd.get("fiveQI").and_then(V::int).ok_or(XnError::Field("fiveQI"))? as u8, prio as u8));
            }
            sessions.push(XnSession {
                id: s.get("pduSessionId").and_then(V::int).ok_or(XnError::Field("pduSessionId"))? as u8,
                sst: nssai.get("sst").and_then(V::bytes).and_then(|b| b.first().copied()).ok_or(XnError::Field("sst"))?,
                sd: nssai.get("sd").and_then(V::bytes).and_then(|b| b.try_into().ok()),
                ul_upf: (gt.get("tnl-address").and_then(bits_bytes).ok_or(XnError::Field("tnl-address"))?, u32::from_be_bytes(teid)),
                session_type: s.get("pduSessionType").and_then(V::en).ok_or(XnError::Field("pduSessionType"))?,
                flows,
                dl_forwarding: s
                    .get("dataforwardinginfofromSource")
                    .and_then(|d| d.get("qosFlowsToBeForwarded"))
                    .map(V::items)
                    .unwrap_or_default()
                    .iter()
                    .filter(|q| q.get("dl-dataforwarding").and_then(V::en) == Some(0))
                    .filter_map(|q| q.get("qosFlowIdentifier").and_then(V::int).map(|x| x as u8))
                    .collect(),
                security: s
                    .get("securityIndication")
                    .and_then(|x| Some((x.get("integrityProtectionIndication").and_then(V::en)? as u8, x.get("confidentialityProtectionIndication").and_then(V::en)? as u8))),
            });
        }
        let V::Choice("endpointIPAddress", cp) = ctx.get("cp-TNL-info-source").ok_or(XnError::Field("cp-TNL-info-source"))? else {
            return Err(XnError::Field("cp-TNL-info-source"));
        };
        let (tp, tn) = parse_nr_cgi(f(ID_TARGET_CELL_GLOBAL_ID, "targetCellGlobalID")?).ok_or(XnError::Field("targetCellGlobalID"))?;
        let V::Choice("radioNetwork", cause) = f(ID_CAUSE, "Cause")? else { return Err(XnError::Field("Cause")) };
        let gb = |n: &str| g.get(n).and_then(bits_bytes).ok_or(XnError::Field("GUAMI"));
        let set = gb("amf-set-id")?;
        Ok(HandoverRequest {
            source_ue_id: f(ID_SOURCE_UE_XNAP_ID, "source id")?.int().ok_or(XnError::Field("source id"))? as u32,
            cause_radio: cause.en().ok_or(XnError::Field("Cause"))?,
            target_plmn: tp,
            target_nci: tn,
            guami: (
                g.get("plmn-ID").and_then(V::bytes).and_then(|b| b.try_into().ok()).ok_or(XnError::Field("GUAMI"))?,
                gb("amf-region-id")?[0],
                u16::from_be_bytes([set[0], set[1]]) >> 6,
                gb("amf-pointer")?[0] >> 2,
            ),
            amf_ue_ngap_id: ctx.get("ng-c-UE-reference").and_then(V::int).ok_or(XnError::Field("ng-c-UE-reference"))? as u64,
            source_cp_address: bits_bytes(cp).ok_or(XnError::Field("cp-TNL-info-source"))?,
            sec_cap: [b16(sc.get("nr-EncyptionAlgorithms"))?, b16(sc.get("nr-IntegrityProtectionAlgorithms"))?, b16(sc.get("e-utra-EncyptionAlgorithms"))?, b16(sc.get("e-utra-IntegrityProtectionAlgorithms"))?],
            k_ng_ran_star: key,
            ncc: si.get("ncc").and_then(V::int).ok_or(XnError::Field("ncc"))? as u8,
            ue_ambr: (ambr.get("dl-UE-AMBR").and_then(V::int).ok_or(XnError::Field("dl-UE-AMBR"))? as u64, ambr.get("ul-UE-AMBR").and_then(V::int).ok_or(XnError::Field("ul-UE-AMBR"))? as u64),
            sessions,
            rrc_context: ctx.get("rrc-Context").and_then(V::bytes).ok_or(XnError::Field("rrc-Context"))?.to_vec(),
            history: f(ID_UE_HISTORY_INFORMATION, "UEHistoryInformation")?
                .items()
                .iter()
                .filter_map(|c| match c {
                    V::Choice("nG-RAN-Cell", o) => o.bytes().map(<[u8]>::to_vec),
                    _ => None,
                })
                .collect(),
        })
    }
}

/// NGAP UE security capability bitmap ("first bit" 128-NEA1, TS 38.413) to the XnAP one ("second bit" 128-NEA1, TS 38.423).
pub fn from_ngap_sec_cap(ngap: u16) -> u16 {
    ngap >> 1
}

/// HANDOVER REQUEST ACKNOWLEDGE (9.1.1.2), target -> source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoverRequestAck {
    pub source_ue_id: u32,
    pub target_ue_id: u32,
    /// Admitted PDU sessions with their admitted QFIs.
    pub admitted: Vec<(u8, Vec<u8>)>,
    /// Target2SourceNG-RANnodeTranspContainer: the HandoverCommand (here: the target's RRCReconfiguration).
    pub container: Vec<u8>,
    /// dataForwardingInfoFromTarget per admitted session (9.2.1.16 / ASN.1 DataForwardingInfoFromTargetNGRANnode): (PSI, QFIs
    /// accepted for data forwarding, PDU-session-level DL forwarding GTP tunnel (IPv4 address, TEID)).
    pub forwarding: Vec<(u8, Vec<u8>, ([u8; 4], u32))>,
}

impl HandoverRequestAck {
    pub fn encode(&self) -> Result<Vec<u8>, XnError> {
        let adm = self
            .admitted
            .iter()
            .map(|(s, qfis)| {
                let mut info = vec![("qosFlowsAdmitted-List", V::List(qfis.iter().map(|q| V::seq(vec![("qfi", V::Int(i64::from(*q)))])).collect()))];
                if let Some((_, acc, (a, t))) = self.forwarding.iter().find(|f| f.0 == *s) {
                    let tun = V::Choice("gtpTunnel", Box::new(V::seq(vec![("tnl-address", ip_bits(a)), ("gtp-teid", V::Octets(t.to_be_bytes().to_vec()))])));
                    info.push((
                        "dataForwardingInfoFromTarget",
                        V::seq(vec![("qosFlowsAcceptedForDataForwarding-List", V::List(acc.iter().map(|q| V::seq(vec![("qosFlowIdentifier", V::Int(i64::from(*q)))])).collect())), ("pduSessionLevelDLDataForwardingInfo", tun)]),
                    ));
                }
                V::seq(vec![("pduSessionId", V::Int(i64::from(*s))), ("pduSessionResourceAdmittedInfo", V::Seq(info))])
            })
            .collect();
        encode(
            &XnPdu::new(&HANDOVER_REQUEST_ACKNOWLEDGE)
                .with(ID_SOURCE_UE_XNAP_ID, V::Int(i64::from(self.source_ue_id)))
                .with(ID_TARGET_UE_XNAP_ID, V::Int(i64::from(self.target_ue_id)))
                .with(ID_PDU_SESSION_RESOURCES_ADMITTED_LIST, V::List(adm))
                .with(ID_TARGET2SOURCE_CONTAINER, V::Octets(self.container.clone())),
        )
    }

    pub fn from_pdu(p: &XnPdu) -> Result<Self, XnError> {
        if !core::ptr::eq(p.def, &HANDOVER_REQUEST_ACKNOWLEDGE) {
            return Err(XnError::Field("not a HandoverRequestAcknowledge"));
        }
        let id = |i| p.get(i).and_then(V::int).map(|x| x as u32).ok_or(XnError::Field("UE XnAP id"));
        let admitted = p
            .get(ID_PDU_SESSION_RESOURCES_ADMITTED_LIST)
            .map(V::items)
            .unwrap_or_default()
            .iter()
            .map(|it| {
                let s = it.get("pduSessionId").and_then(V::int).unwrap_or(-1) as u8;
                let q = it
                    .get("pduSessionResourceAdmittedInfo")
                    .and_then(|i| i.get("qosFlowsAdmitted-List"))
                    .map(V::items)
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|f| f.get("qfi").and_then(V::int).map(|x| x as u8))
                    .collect();
                (s, q)
            })
            .collect();
        let forwarding = p
            .get(ID_PDU_SESSION_RESOURCES_ADMITTED_LIST)
            .map(V::items)
            .unwrap_or_default()
            .iter()
            .filter_map(|it| {
                let s = it.get("pduSessionId").and_then(V::int)? as u8;
                let d = it.get("pduSessionResourceAdmittedInfo")?.get("dataForwardingInfoFromTarget")?;
                let acc = d.get("qosFlowsAcceptedForDataForwarding-List").map(V::items).unwrap_or_default().iter().filter_map(|q| q.get("qosFlowIdentifier").and_then(V::int).map(|x| x as u8)).collect();
                let V::Choice("gtpTunnel", g) = d.get("pduSessionLevelDLDataForwardingInfo")? else { return None };
                let a: [u8; 4] = bits_bytes(g.get("tnl-address")?)?.get(..4)?.try_into().ok()?;
                let t = u32::from_be_bytes(g.get("gtp-teid").and_then(V::bytes)?.try_into().ok()?);
                Some((s, acc, (a, t)))
            })
            .collect();
        Ok(HandoverRequestAck {
            source_ue_id: id(ID_SOURCE_UE_XNAP_ID)?,
            target_ue_id: id(ID_TARGET_UE_XNAP_ID)?,
            admitted,
            forwarding,
            container: p.get(ID_TARGET2SOURCE_CONTAINER).and_then(V::bytes).ok_or(XnError::Field("Target2Source container"))?.to_vec(),
        })
    }
}

/// HANDOVER PREPARATION FAILURE (9.1.1.3), target -> source.
pub fn handover_preparation_failure(source_ue_id: u32, cause_radio: u16) -> Result<Vec<u8>, XnError> {
    encode(&XnPdu::new(&HANDOVER_PREPARATION_FAILURE).with(ID_SOURCE_UE_XNAP_ID, V::Int(i64::from(source_ue_id))).with(ID_CAUSE, V::Choice("radioNetwork", Box::new(V::Enum(cause_radio)))))
}

/// HANDOVER CANCEL (9.1.1.6), source -> target (8.2.3): the target's UE XnAP ID when known, cause radioNetwork `cause_radio`.
pub fn handover_cancel(source_ue_id: u32, target_ue_id: Option<u32>, cause_radio: u16) -> Result<Vec<u8>, XnError> {
    let mut p = XnPdu::new(&HANDOVER_CANCEL).with(ID_SOURCE_UE_XNAP_ID, V::Int(i64::from(source_ue_id)));
    if let Some(t) = target_ue_id {
        p = p.with(ID_TARGET_UE_XNAP_ID, V::Int(i64::from(t)));
    }
    encode(&p.with(ID_CAUSE, V::Choice("radioNetwork", Box::new(V::Enum(cause_radio)))))
}

/// UE CONTEXT RELEASE (9.1.1.5), target -> source after the path switch (8.2.7).
pub fn ue_context_release(source_ue_id: u32, target_ue_id: u32) -> Result<Vec<u8>, XnError> {
    encode(&XnPdu::new(&UE_CONTEXT_RELEASE).with(ID_SOURCE_UE_XNAP_ID, V::Int(i64::from(source_ue_id))).with(ID_TARGET_UE_XNAP_ID, V::Int(i64::from(target_ue_id))))
}

/// SN STATUS TRANSFER (9.1.1.4, 8.2.2): transfers `(drb_id, ul_count, dl_count)` across Xn for lossless handover.
pub fn sn_status_transfer(source_ue_id: u32, target_ue_id: u32, drb_counts: &[(u8, u32, u32)]) -> Result<Vec<u8>, XnError> {
    let items: Vec<V> = drb_counts
        .iter()
        .map(|&(drb, ul, dl)| {
            V::seq(vec![
                ("drbID", V::Int(i64::from(drb.clamp(1, 32)))),
                ("ulCountValue", V::seq(vec![("pdcp-SN12", V::Int(i64::from(ul & 0xfff))), ("hfn-PDCP-SN12", V::Int(i64::from((ul >> 12) & 0xf_ffff)))])),
                ("dlCountValue", V::seq(vec![("pdcp-SN12", V::Int(i64::from(dl & 0xfff))), ("hfn-PDCP-SN12", V::Int(i64::from((dl >> 12) & 0xf_ffff)))])),
            ])
        })
        .collect();
    encode(
        &XnPdu::new(&SN_STATUS_TRANSFER)
            .with(ID_SOURCE_UE_XNAP_ID, V::Int(i64::from(source_ue_id)))
            .with(ID_TARGET_UE_XNAP_ID, V::Int(i64::from(target_ue_id)))
            .with(ID_DRBS_SUBJECT_TO_STATUS_TRANSFER_LIST, V::List(items)),
    )
}

/// XN SETUP REQUEST (9.1.3.1, 8.4.1).
pub fn xn_setup_request(plmn: [u8; 3], gnb_id_24: u32) -> Result<Vec<u8>, XnError> {
    let gnb_bytes = [(gnb_id_24 >> 16) as u8, (gnb_id_24 >> 8) as u8, gnb_id_24 as u8];
    let node = V::Choice(
        "gNB",
        Box::new(V::seq(vec![
            ("plmn-id", V::Octets(plmn.to_vec())),
            ("gnb-id", V::Choice("gnb-ID", Box::new(V::Bits(gnb_bytes.to_vec(), 24)))),
        ])),
    );
    encode(&XnPdu::new(&XN_SETUP_REQUEST).with(ID_GLOBAL_NG_RAN_NODE_ID, node))
}

/// XN SETUP RESPONSE (9.1.3.2, 8.4.1).
pub fn xn_setup_response(plmn: [u8; 3], gnb_id_24: u32) -> Result<Vec<u8>, XnError> {
    let gnb_bytes = [(gnb_id_24 >> 16) as u8, (gnb_id_24 >> 8) as u8, gnb_id_24 as u8];
    let node = V::Choice(
        "gNB",
        Box::new(V::seq(vec![
            ("plmn-id", V::Octets(plmn.to_vec())),
            ("gnb-id", V::Choice("gnb-ID", Box::new(V::Bits(gnb_bytes.to_vec(), 24)))),
        ])),
    );
    encode(&XnPdu::new(&XN_SETUP_RESPONSE).with(ID_GLOBAL_NG_RAN_NODE_ID, node))
}

/// RETRIEVE UE CONTEXT REQUEST (9.1.1.7, 8.2.4: RRC_INACTIVE resume at a new gNB).
pub fn retrieve_ue_context_request(new_ue_id: u32, i_rnti: &[u8]) -> Result<Vec<u8>, XnError> {
    encode(
        &XnPdu::new(&RETRIEVE_UE_CONTEXT_REQUEST)
            .with(ID_NEW_NG_RAN_NODE_UE_XNAP_ID, V::Int(i64::from(new_ue_id)))
            .with(ID_UE_CONTEXT_ID, V::Octets(i_rnti.to_vec())),
    )
}

/// Cause (radio network layer index) of a HandoverPreparationFailure.
pub fn failure_cause(p: &XnPdu) -> Option<u16> {
    match p.get(ID_CAUSE)? {
        V::Choice("radioNetwork", c) => c.en(),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
