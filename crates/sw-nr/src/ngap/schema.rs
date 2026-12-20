//! NGAP type and message tables (TS 38.413 V19.4.0 clause 9.2 / 9.3).
//!
//! Data only: the engine in `aper.rs` interprets these. Numeric ids come
//! from `ids.rs` (Wireshark value tables). Structure and criticality are
//! transcribed from the clause 9.2/9.3 IE tables; the structure of every
//! type that appears in a test PDU is checked by Wireshark's NGAP dissector
//! (see `tools/ngap_tshark.sh`), the criticality column is not observable
//! there and is reviewed by hand (TBD: independent reference).
//!
//! Scope: mandatory IEs plus the common optional IEs of each Phase A
//! message. Optional IEs not listed here are treated as unknown IEs on
//! receive (clause 10 rules apply to them) and are not emitted.

use super::aper::*;
use super::ids::*;

pub static EXT: Ty = Ty::ExtIes;
const IEX: Fld = Fld::opt("iE-Extensions", &EXT);

macro_rules! seq {
    ($ext:expr, [$($f:expr),* $(,)?]) => { Ty::Seq { ext: $ext, fields: &[$($f),*] } };
}
macro_rules! choice {
    ([$(($n:expr, $t:expr)),* $(,)?]) => { Ty::Choice { ext: false, alts: &[$(Alt { name: $n, ty: &$t }),*] } };
}
macro_rules! ie {
    ($id:expr, $name:expr, $crit:ident, $pres:ident, $ty:expr) => {
        IeDef { id: $id, name: $name, crit: Crit::$crit, pres: Pres::$pres, ty: &$ty }
    };
}

// ------------------------------------------------------------- basic types
pub static AMF_UE_NGAP_ID: Ty = int(0, (1 << 40) - 1);
pub static RAN_UE_NGAP_ID: Ty = int(0, 0xFFFF_FFFF);
pub static PDU_SESSION_ID: Ty = int(0, 255);
pub static OCT: Ty = octets(0, UNBOUNDED);
pub static NAS_PDU: Ty = octets(0, UNBOUNDED);
pub static PLMN_ID: Ty = octets(3, 3);
pub static TAC: Ty = octets(3, 3);
pub static AMF_NAME: Ty = Ty::Str { lo: 1, hi: 150, ext: true };
pub static RAN_NODE_NAME: Ty = Ty::Str { lo: 1, hi: 150, ext: true };
pub static REL_AMF_CAP: Ty = int(0, 255);
pub static PAGING_DRX: Ty = en(4, true);
pub static RRC_STATE: Ty = en(2, true);
pub static TIME_TO_WAIT: Ty = en(6, true);
pub static HANDOVER_TYPE: Ty = en(3, true);
pub static DIRECT_FWD: Ty = en(1, true);
pub static IMS_VOICE: Ty = en(2, true);
pub static NEW_SEC_CTX_IND: Ty = en(1, true);
pub static UE_CTX_REQUEST: Ty = en(1, true);
pub static UE_RETENTION: Ty = en(1, true);
pub static RAN_PAGING_PRIO: Ty = int(1, 256);
pub static INDEX_TO_RFSP: Ty = int_ext(1, 256);
pub static AMF_SET_ID: Ty = bits(10, 10);
pub static SECURITY_KEY: Ty = bits(256, 256);
pub static RRC_INACTIVE_REPORT_REQ: Ty = en(1, true);
pub static TRAFFIC_LOAD_REDUCTION: Ty = int(1, 99);
pub static RRC_ESTABLISHMENT_CAUSE: Ty = en(10, true);
pub static PAGING_PRIORITY: Ty = en(8, true);
pub static PAGING_ORIGIN: Ty = en(1, true);
pub static CRIT_ENUM: Ty = en(3, false);
pub static UE_RADIO_CAP_ID: Ty = octets(0, UNBOUNDED);
pub static BIT_RATE: Ty = int_ext(0, 4_000_000_000_000);

pub static CAUSE_RADIO: Ty = en(45, true);
pub static CAUSE_TRANSPORT: Ty = en(2, true);
pub static CAUSE_NAS: Ty = en(4, true);
pub static CAUSE_PROTOCOL: Ty = en(7, true);
pub static CAUSE_MISC: Ty = en(6, true);
pub static CAUSE: Ty = choice!([
    ("radioNetwork", CAUSE_RADIO),
    ("transport", CAUSE_TRANSPORT),
    ("nas", CAUSE_NAS),
    ("protocol", CAUSE_PROTOCOL),
    ("misc", CAUSE_MISC),
    ("choice-Extensions", Ty::Unmodelled)
]);

pub static CRIT_DIAG_ITEM: Ty = seq!(true, [
    Fld::req("iECriticality", &CRIT_ENUM),
    Fld::req("iE-ID", &int(0, 65_535)),
    Fld::req("typeOfError", &en(2, true)),
    IEX
]);
pub static CRIT_DIAG: Ty = seq!(true, [
    Fld::opt("procedureCode", &int(0, 255)),
    Fld::opt("triggeringMessage", &en(3, false)),
    Fld::opt("procedureCriticality", &CRIT_ENUM),
    Fld::opt("iEsCriticalityDiagnostics", &list(1, 256, &CRIT_DIAG_ITEM)),
    IEX
]);

pub static TAI: Ty = seq!(true, [Fld::req("pLMNIdentity", &PLMN_ID), Fld::req("tAC", &TAC), IEX]);
pub static NR_CGI: Ty = seq!(true, [Fld::req("pLMNIdentity", &PLMN_ID), Fld::req("nRCellIdentity", &bits(36, 36)), IEX]);
pub static EUTRA_CGI: Ty = seq!(true, [Fld::req("pLMNIdentity", &PLMN_ID), Fld::req("eUTRACellIdentity", &bits(28, 28)), IEX]);
pub static ULI_NR: Ty = seq!(true, [
    Fld::req("nR-CGI", &NR_CGI),
    Fld::req("tAI", &TAI),
    Fld::opt("timeStamp", &octets(4, 4)),
    IEX
]);
pub static ULI_EUTRA: Ty = seq!(true, [
    Fld::req("eUTRA-CGI", &EUTRA_CGI),
    Fld::req("tAI", &TAI),
    Fld::opt("timeStamp", &octets(4, 4)),
    IEX
]);
/// UserLocationInformationN3IWF (TS 38.413 V19.4.0 9.3.1.16): IP Address (TransportLayerAddress) and Port Number OCTET STRING
/// (SIZE (2)) of the UE's outer (NWu) address as the N3IWF sees it (TS 23.502 4.12.2.2 step 7a).
pub static ULI_N3IWF: Ty = seq!(true, [
    Fld::req("iPAddress", &Ty::Bits { lo: 1, hi: 160, ext: true }),
    Fld::req("portNumber", &octets(2, 2)),
    IEX
]);
pub static USER_LOCATION: Ty = choice!([
    ("userLocationInformationEUTRA", ULI_EUTRA),
    ("userLocationInformationNR", ULI_NR),
    ("userLocationInformationN3IWF", ULI_N3IWF),
    ("choice-Extensions", Ty::Unmodelled)
]);

pub static SNSSAI: Ty = seq!(true, [Fld::req("sST", &octets(1, 1)), Fld::opt("sD", &octets(3, 3)), IEX]);
pub static SLICE_SUPPORT_ITEM: Ty = seq!(true, [Fld::req("s-NSSAI", &SNSSAI), IEX]);
pub static SLICE_SUPPORT_LIST: Ty = list(1, 1024, &SLICE_SUPPORT_ITEM);
pub static BROADCAST_PLMN_ITEM: Ty = seq!(true, [
    Fld::req("pLMNIdentity", &PLMN_ID),
    Fld::req("tAISliceSupportList", &SLICE_SUPPORT_LIST),
    IEX
]);
pub static SUPPORTED_TA_ITEM: Ty = seq!(true, [
    Fld::req("tAC", &TAC),
    Fld::req("broadcastPLMNList", &list(1, 12, &BROADCAST_PLMN_ITEM)),
    IEX
]);
pub static SUPPORTED_TA_LIST: Ty = list(1, 256, &SUPPORTED_TA_ITEM);
pub static PLMN_SUPPORT_ITEM: Ty = seq!(true, [
    Fld::req("pLMNIdentity", &PLMN_ID),
    Fld::req("sliceSupportList", &SLICE_SUPPORT_LIST),
    IEX
]);
pub static PLMN_SUPPORT_LIST: Ty = list(1, 12, &PLMN_SUPPORT_ITEM);
pub static ALLOWED_NSSAI_ITEM: Ty = seq!(true, [Fld::req("s-NSSAI", &SNSSAI), IEX]);
pub static ALLOWED_NSSAI: Ty = list(1, 8, &ALLOWED_NSSAI_ITEM);
pub static GUAMI: Ty = seq!(true, [
    Fld::req("pLMNIdentity", &PLMN_ID),
    Fld::req("aMFRegionID", &bits(8, 8)),
    Fld::req("aMFSetID", &AMF_SET_ID),
    Fld::req("aMFPointer", &bits(6, 6)),
    IEX
]);
pub static SERVED_GUAMI_ITEM: Ty = seq!(true, [
    Fld::req("gUAMI", &GUAMI),
    Fld::opt("backupAMFName", &AMF_NAME),
    IEX
]);
pub static SERVED_GUAMI_LIST: Ty = list(1, 256, &SERVED_GUAMI_ITEM);
/// Unavailable GUAMI List (TS 38.413 V19.4.0 9.2.6.11 AMF STATUS INDICATION): GUAMI, Timer Approach for GUAMI Removal
/// ENUMERATED { apply-timer, ... } OPTIONAL, Backup AMF Name OPTIONAL; 1..maxnoofServedGUAMIs (256) items.
pub static UNAVAILABLE_GUAMI_ITEM: Ty = seq!(true, [
    Fld::req("gUAMI", &GUAMI),
    Fld::opt("timerApproachForGUAMIRemoval", &en(1, true)),
    Fld::opt("backupAMFName", &AMF_NAME),
    IEX
]);
pub static UNAVAILABLE_GUAMI_LIST: Ty = list(1, 256, &UNAVAILABLE_GUAMI_ITEM);
pub static FIVEG_S_TMSI: Ty = seq!(true, [
    Fld::req("aMFSetID", &AMF_SET_ID),
    Fld::req("aMFPointer", &bits(6, 6)),
    Fld::req("fiveG-TMSI", &octets(4, 4)),
    IEX
]);
pub static GNB_ID: Ty = choice!([("gNB-ID", bits(22, 32)), ("choice-Extensions", Ty::Unmodelled)]);
pub static GLOBAL_GNB_ID: Ty = seq!(true, [Fld::req("pLMNIdentity", &PLMN_ID), Fld::req("gNB-ID", &GNB_ID), IEX]);
pub static GLOBAL_RAN_NODE_ID: Ty = choice!([
    ("globalGNB-ID", GLOBAL_GNB_ID),
    ("globalNgENB-ID", Ty::Unmodelled),
    ("globalN3IWF-ID", GLOBAL_N3IWF_ID),
    ("choice-Extensions", Ty::Unmodelled)
]);
/// GlobalN3IWF-ID (9.3.1.57): PLMN Identity and N3IWF-ID CHOICE { n3IWF-ID BIT STRING (SIZE (16)), choice-Extensions }.
pub static N3IWF_ID: Ty = choice!([("n3IWF-ID", bits(16, 16)), ("choice-Extensions", Ty::Unmodelled)]);
pub static GLOBAL_N3IWF_ID: Ty = seq!(true, [Fld::req("pLMNIdentity", &PLMN_ID), Fld::req("n3IWF-ID", &N3IWF_ID), IEX]);
pub static TARGET_RAN_NODE_ID: Ty = seq!(true, [
    Fld::req("globalRANNodeID", &GLOBAL_RAN_NODE_ID),
    Fld::req("selectedTAI", &TAI),
    IEX
]);
pub static TARGET_ID: Ty = choice!([
    ("targetRANNodeID", TARGET_RAN_NODE_ID),
    ("targetENB-ID", Ty::Unmodelled),
    ("choice-Extensions", Ty::Unmodelled)
]);
pub static UE_SEC_CAP: Ty = seq!(true, [
    Fld::req("nRencryptionAlgorithms", &Ty::Bits { lo: 16, hi: 16, ext: true }),
    Fld::req("nRintegrityProtectionAlgorithms", &Ty::Bits { lo: 16, hi: 16, ext: true }),
    Fld::req("eUTRAencryptionAlgorithms", &Ty::Bits { lo: 16, hi: 16, ext: true }),
    Fld::req("eUTRAintegrityProtectionAlgorithms", &Ty::Bits { lo: 16, hi: 16, ext: true }),
    IEX
]);
pub static SECURITY_CONTEXT: Ty = seq!(true, [
    Fld::req("nextHopChainingCount", &int(0, 7)),
    Fld::req("nextHopNH", &SECURITY_KEY),
    IEX
]);
pub static UE_AMBR: Ty = seq!(true, [
    Fld::req("uEAggregateMaximumBitRateDL", &BIT_RATE),
    Fld::req("uEAggregateMaximumBitRateUL", &BIT_RATE),
    IEX
]);
pub static UE_NGAP_ID_PAIR: Ty = seq!(true, [
    Fld::req("aMF-UE-NGAP-ID", &AMF_UE_NGAP_ID),
    Fld::req("rAN-UE-NGAP-ID", &RAN_UE_NGAP_ID),
    IEX
]);
pub static UE_NGAP_IDS: Ty = choice!([
    ("uE-NGAP-ID-pair", UE_NGAP_ID_PAIR),
    ("aMF-UE-NGAP-ID", AMF_UE_NGAP_ID),
    ("choice-Extensions", Ty::Unmodelled)
]);

pub static UE_PAGING_IDENTITY: Ty = choice!([("fiveG-S-TMSI", FIVEG_S_TMSI), ("choice-Extensions", Ty::Unmodelled)]);
pub static TAI_PAGING_ITEM: Ty = seq!(true, [Fld::req("tAI", &TAI), IEX]);
pub static TAI_LIST_FOR_PAGING: Ty = list(1, 16, &TAI_PAGING_ITEM);
/// UE Identity Index Value (TS 38.413 V19.4.0 9.3.3.23): CHOICE { indexLength10 BIT STRING (SIZE(10)), choice-Extensions }.
pub static INDEX_LENGTH_10: Ty = bits(10, 10);
pub static UE_IDENTITY_INDEX_VALUE: Ty = choice!([("indexLength10", INDEX_LENGTH_10), ("choice-Extensions", Ty::Unmodelled)]);
/// Periodic Registration Update Timer (9.3.3.24): BIT STRING (SIZE(8)), unit in bits 8-6, value in bits 5-1.
pub static PERIODIC_REGISTRATION_UPDATE_TIMER: Ty = bits(8, 8);
pub static MICO_MODE_INDICATION: Ty = en(1, true);
/// TAIListForInactive ::= SEQUENCE (SIZE(1..maxnoofTAIforInactive = 16)) OF TAIListForInactiveItem { tAI, iE-Extensions, ... }.
pub static TAI_LIST_FOR_INACTIVE: Ty = list(1, 16, &TAI_PAGING_ITEM);
/// Core Network Assistance Information for RRC INACTIVE (9.3.1.15; ASN.1 CoreNetworkAssistanceInformationForInactive): the
/// mandatory fields, UE Specific DRX and MICO Mode Indication; Expected UE Behaviour is not modelled (not emitted).
pub static CN_ASSIST_INACTIVE: Ty = seq!(true, [
    Fld::req("uEIdentityIndexValue", &UE_IDENTITY_INDEX_VALUE),
    Fld::opt("uESpecificDRX", &PAGING_DRX),
    Fld::req("periodicRegistrationUpdateTimer", &PERIODIC_REGISTRATION_UPDATE_TIMER),
    Fld::opt("mICOModeIndication", &MICO_MODE_INDICATION),
    Fld::req("tAIListForInactive", &TAI_LIST_FOR_INACTIVE),
    Fld::opt("expectedUEBehaviour", &Ty::Unmodelled),
    IEX
]);
/// Emergency Fallback Indicator (9.3.1.26): emergencyFallbackRequestIndicator ENUMERATED { emergency-fallback-requested, ... },
/// emergencyServiceTargetCN ENUMERATED { fiveGC, epc, ... } OPTIONAL.
pub static EMERGENCY_FALLBACK_INDICATOR: Ty = seq!(true, [
    Fld::req("emergencyFallbackRequestIndicator", &en(1, true)),
    Fld::opt("emergencyServiceTargetCN", &en(2, true)),
    IEX
]);
/// Extended RAN Node Name (9.3.1.193) / Extended AMF Name (9.3.3.51): VisibleString (SIZE(1..150, ...)) and UTF8String
/// (SIZE(1..150, ...)). The SIZE constraint of a UTF8String is not PER-visible (X.691 V15 clause 30: UTF8String is not a
/// known-multiplier character string), so its APER encoding is an unconstrained length + octets, as for OCTET STRING.
pub static EXTENDED_RAN_NODE_NAME: Ty = seq!(true, [
    Fld::opt("rANNodeNameVisibleString", &Ty::Str { lo: 1, hi: 150, ext: true }),
    Fld::opt("rANNodeNameUTF8String", &OCT),
    IEX
]);
pub static EXTENDED_AMF_NAME: Ty = seq!(true, [
    Fld::opt("aMFNameVisibleString", &Ty::Str { lo: 1, hi: 150, ext: true }),
    Fld::opt("aMFNameUTF8String", &OCT),
    IEX
]);
pub static IAB_SUPPORTED: Ty = en(1, true);
/// CPTransportLayerInformation (9.3.2.6) CHOICE { endpointIPAddress TransportLayerAddress, choice-Extensions }.
pub static CP_TRANSPORT_LAYER_INFORMATION: Ty = choice!([
    ("endpointIPAddress", Ty::Bits { lo: 1, hi: 160, ext: true }),
    ("choice-Extensions", Ty::Unmodelled)
]);
pub static TNL_ASSOCIATION_USAGE: Ty = en(3, true);
pub static TNL_ADDRESS_WEIGHT_FACTOR: Ty = int(0, 255);
/// maxnoofTNLAssociations = 32.
pub static NGRAN_TNL_ASSOCIATION_TO_REMOVE_ITEM: Ty = seq!(false, [
    Fld::req("tNLAssociationTransportLayerAddress", &CP_TRANSPORT_LAYER_INFORMATION),
    Fld::opt("tNLAssociationTransportLayerAddressAMF", &CP_TRANSPORT_LAYER_INFORMATION),
    IEX
]);
pub static NGRAN_TNL_ASSOCIATION_TO_REMOVE_LIST: Ty = list(1, 32, &NGRAN_TNL_ASSOCIATION_TO_REMOVE_ITEM);
pub static AMF_TNL_ASSOCIATION_TO_ADD_ITEM: Ty = seq!(true, [
    Fld::req("aMF-TNLAssociationAddress", &CP_TRANSPORT_LAYER_INFORMATION),
    Fld::opt("tNLAssociationUsage", &TNL_ASSOCIATION_USAGE),
    Fld::req("tNLAddressWeightFactor", &TNL_ADDRESS_WEIGHT_FACTOR),
    IEX
]);
pub static AMF_TNL_ASSOCIATION_TO_ADD_LIST: Ty = list(1, 32, &AMF_TNL_ASSOCIATION_TO_ADD_ITEM);
pub static AMF_TNL_ASSOCIATION_TO_REMOVE_ITEM: Ty = seq!(true, [
    Fld::req("aMF-TNLAssociationAddress", &CP_TRANSPORT_LAYER_INFORMATION),
    IEX
]);
pub static AMF_TNL_ASSOCIATION_TO_REMOVE_LIST: Ty = list(1, 32, &AMF_TNL_ASSOCIATION_TO_REMOVE_ITEM);
pub static AMF_TNL_ASSOCIATION_TO_UPDATE_ITEM: Ty = seq!(true, [
    Fld::req("aMF-TNLAssociationAddress", &CP_TRANSPORT_LAYER_INFORMATION),
    Fld::opt("tNLAssociationUsage", &TNL_ASSOCIATION_USAGE),
    Fld::opt("tNLAddressWeightFactor", &TNL_ADDRESS_WEIGHT_FACTOR),
    IEX
]);
pub static AMF_TNL_ASSOCIATION_TO_UPDATE_LIST: Ty = list(1, 32, &AMF_TNL_ASSOCIATION_TO_UPDATE_ITEM);
pub static AMF_TNL_ASSOCIATION_SETUP_ITEM: Ty = seq!(true, [
    Fld::req("aMF-TNLAssociationAddress", &CP_TRANSPORT_LAYER_INFORMATION),
    IEX
]);
pub static AMF_TNL_ASSOCIATION_SETUP_LIST: Ty = list(1, 32, &AMF_TNL_ASSOCIATION_SETUP_ITEM);
/// TNLAssociationList (AMF-TNLAssociationFailedToSetupList): tNLAssociationAddress + cause.
pub static TNL_ASSOCIATION_ITEM: Ty = seq!(true, [
    Fld::req("tNLAssociationAddress", &CP_TRANSPORT_LAYER_INFORMATION),
    Fld::req("cause", &CAUSE),
    IEX
]);
pub static TNL_ASSOCIATION_LIST: Ty = list(1, 32, &TNL_ASSOCIATION_ITEM);
pub static UE_RADIO_CAP_FOR_PAGING: Ty = seq!(true, [
    Fld::opt("uERadioCapabilityForPagingOfNR", &OCT),
    Fld::opt("uERadioCapabilityForPagingOfEUTRA", &OCT),
    IEX
]);

pub static AMF_OVERLOAD_RESPONSE: Ty = choice!([("overloadAction", en(4, true)), ("choice-Extensions", Ty::Unmodelled)]);
/// Overload Start NSSAI List (group of the OVERLOAD START table 9.2.6.14, Slice Overload List 9.3.1.107; ASN.1 OverloadStartNSSAIList, maxnoofSliceItems = 1024): per item the overloaded
/// slices, an optional Slice Overload Response (OverloadResponse) and Slice Traffic Load Reduction Indication.
pub static SLICE_OVERLOAD_ITEM: Ty = seq!(true, [Fld::req("s-NSSAI", &SNSSAI), IEX]);
pub static OVERLOAD_START_NSSAI_ITEM: Ty = seq!(true, [
    Fld::req("sliceOverloadList", &list(1, 1024, &SLICE_OVERLOAD_ITEM)),
    Fld::opt("sliceOverloadResponse", &AMF_OVERLOAD_RESPONSE),
    Fld::opt("sliceTrafficLoadReductionIndication", &TRAFFIC_LOAD_REDUCTION),
    IEX
]);
pub static OVERLOAD_START_NSSAI_LIST: Ty = list(1, 1024, &OVERLOAD_START_NSSAI_ITEM);

pub static CONN_ITEM: Ty = seq!(true, [
    Fld::opt("aMF-UE-NGAP-ID", &AMF_UE_NGAP_ID),
    Fld::opt("rAN-UE-NGAP-ID", &RAN_UE_NGAP_ID),
    IEX
]);
pub static CONN_LIST: Ty = list(1, 65_536, &CONN_ITEM);
pub static RESET_TYPE: Ty = choice!([
    ("nG-Interface", en(1, true)),
    ("partOfNG-Interface", CONN_LIST),
    ("choice-Extensions", Ty::Unmodelled)
]);

// RAN status transfer (clause 9.3.1.1x)
pub static COUNT12: Ty = seq!(true, [Fld::req("pDCP-SN12", &int(0, 4095)), Fld::req("hFN-PDCP-SN12", &int(0, 1_048_575)), IEX]);
pub static COUNT18: Ty = seq!(true, [Fld::req("pDCP-SN18", &int(0, 262_143)), Fld::req("hFN-PDCP-SN18", &int(0, 16_383)), IEX]);
pub static DRB_UL12: Ty = seq!(true, [
    Fld::req("uL-COUNTValue", &COUNT12),
    Fld::opt("receiveStatusOfUL-PDCP-SDUs", &bits(1, 2048)),
    IEX
]);
pub static DRB_UL18: Ty = seq!(true, [
    Fld::req("uL-COUNTValue", &COUNT18),
    Fld::opt("receiveStatusOfUL-PDCP-SDUs", &bits(1, 131_072)),
    IEX
]);
pub static DRB_DL12: Ty = seq!(true, [Fld::req("dL-COUNTValue", &COUNT12), IEX]);
pub static DRB_DL18: Ty = seq!(true, [Fld::req("dL-COUNTValue", &COUNT18), IEX]);
pub static DRB_STATUS_UL: Ty = choice!([("dRBStatusUL12", DRB_UL12), ("dRBStatusUL18", DRB_UL18), ("choice-Extensions", Ty::Unmodelled)]);
pub static DRB_STATUS_DL: Ty = choice!([("dRBStatusDL12", DRB_DL12), ("dRBStatusDL18", DRB_DL18), ("choice-Extensions", Ty::Unmodelled)]);
pub static DRB_STATUS_ITEM: Ty = seq!(true, [
    Fld::req("dRB-ID", &int_ext(1, 32)),
    Fld::req("dRBStatusUL", &DRB_STATUS_UL),
    Fld::req("dRBStatusDL", &DRB_STATUS_DL),
    IEX
]);
pub static RAN_STATUS_TRANSFER: Ty = seq!(true, [
    Fld::req("dRBsSubjectToStatusTransferList", &list(1, 32, &DRB_STATUS_ITEM)),
    IEX
]);

// ------------------------------------------------- PDU session list items
macro_rules! item {
    ($name:ident, $tname:expr) => {
        pub static $name: Ty = seq!(true, [Fld::req("pDUSessionID", &PDU_SESSION_ID), Fld::req($tname, &OCT), IEX]);
    };
}
pub static PDU_SESSION_ITEM_ONLY: Ty = seq!(true, [Fld::req("pDUSessionID", &PDU_SESSION_ID), IEX]);
pub static PDU_SESSION_CAUSE_ITEM: Ty = seq!(true, [Fld::req("pDUSessionID", &PDU_SESSION_ID), Fld::req("cause", &CAUSE), IEX]);
item!(REL_CMD_ITEM, "pDUSessionResourceReleaseCommandTransfer");
item!(MOD_RES_ITEM, "pDUSessionResourceModifyResponseTransfer");
item!(MOD_FAILED_ITEM, "pDUSessionResourceModifyUnsuccessfulTransfer");
item!(REL_RES_ITEM, "pDUSessionResourceReleaseResponseTransfer");
item!(NOTIFY_ITEM, "pDUSessionResourceNotifyTransfer");
item!(NOTIFY_REL_ITEM, "pDUSessionResourceNotifyReleasedTransfer");
item!(HO_REQD_ITEM, "handoverRequiredTransfer");
item!(HO_CMD_ITEM, "handoverCommandTransfer");
item!(HO_PREP_FAIL_ITEM, "handoverPreparationUnsuccessfulTransfer");
item!(HO_ADMITTED_ITEM, "handoverRequestAcknowledgeTransfer");
item!(HO_ALLOC_FAIL_ITEM, "handoverResourceAllocationUnsuccessfulTransfer");
item!(PS_REQ_ITEM, "pathSwitchRequestTransfer");
item!(PS_SETUP_FAIL_ITEM, "pathSwitchRequestSetupFailedTransfer");
item!(PS_ACK_ITEM, "pathSwitchRequestAcknowledgeTransfer");
item!(PS_UNSUCC_ITEM, "pathSwitchRequestUnsuccessfulTransfer");
item!(SUSPEND_ITEM, "uEContextSuspendRequestTransfer");
item!(RESUME_REQ_ITEM, "uEContextResumeRequestTransfer");
item!(RESUME_RES_ITEM, "uEContextResumeResponseTransfer");
pub static MOD_REQ_ITEM: Ty = seq!(true, [
    Fld::req("pDUSessionID", &PDU_SESSION_ID),
    Fld::opt("nAS-PDU", &NAS_PDU),
    Fld::req("pDUSessionResourceModifyRequestTransfer", &OCT),
    IEX
]);
pub static HO_REQ_ITEM: Ty = seq!(true, [
    Fld::req("pDUSessionID", &PDU_SESSION_ID),
    Fld::req("s-NSSAI", &SNSSAI),
    Fld::req("handoverRequestTransfer", &OCT),
    IEX
]);

const fn pdu_list(item: &'static Ty) -> Ty {
    list(1, 256, item)
}
pub static L_MOD_REQ: Ty = pdu_list(&MOD_REQ_ITEM);
pub static L_MOD_RES: Ty = pdu_list(&MOD_RES_ITEM);
pub static L_MOD_FAILED: Ty = pdu_list(&MOD_FAILED_ITEM);
pub static L_REL_CMD: Ty = pdu_list(&REL_CMD_ITEM);
pub static L_REL_RES: Ty = pdu_list(&REL_RES_ITEM);
pub static L_NOTIFY: Ty = pdu_list(&NOTIFY_ITEM);
pub static L_NOTIFY_REL: Ty = pdu_list(&NOTIFY_REL_ITEM);
pub static L_CXT_REL_REQ: Ty = pdu_list(&PDU_SESSION_ITEM_ONLY);
pub static L_CXT_REL_CPL: Ty = pdu_list(&PDU_SESSION_ITEM_ONLY);
pub static L_HO_REQD: Ty = pdu_list(&HO_REQD_ITEM);
pub static L_HO_CMD: Ty = pdu_list(&HO_CMD_ITEM);
pub static L_HO_PREP_FAIL: Ty = pdu_list(&HO_PREP_FAIL_ITEM);
pub static L_HO_REQ: Ty = pdu_list(&HO_REQ_ITEM);
pub static L_HO_ADMITTED: Ty = pdu_list(&HO_ADMITTED_ITEM);
pub static L_HO_ALLOC_FAIL: Ty = pdu_list(&HO_ALLOC_FAIL_ITEM);
pub static L_PS_REQ: Ty = pdu_list(&PS_REQ_ITEM);
pub static L_PS_SETUP_FAIL: Ty = pdu_list(&PS_SETUP_FAIL_ITEM);
pub static L_PS_ACK: Ty = pdu_list(&PS_ACK_ITEM);
pub static L_PS_UNSUCC: Ty = pdu_list(&PS_UNSUCC_ITEM);
pub static L_SUSPEND: Ty = pdu_list(&SUSPEND_ITEM);
pub static L_RESUME_REQ: Ty = pdu_list(&RESUME_REQ_ITEM);
pub static L_RESUME_RES: Ty = pdu_list(&RESUME_RES_ITEM);
pub static L_RESUME_FAILED: Ty = pdu_list(&PDU_SESSION_CAUSE_ITEM);

// -------------------------------------------- transfer IEs (OCTET STRING
// (CONTAINING ...)) that the engine can build and read
pub static GTP_TUNNEL: Ty = seq!(true, [
    Fld::req("transportLayerAddress", &Ty::Bits { lo: 1, hi: 160, ext: true }),
    Fld::req("gTP-TEID", &octets(4, 4)),
    IEX
]);
pub static UP_TL_INFO: Ty = choice!([("gTPTunnel", GTP_TUNNEL), ("choice-Extensions", Ty::Unmodelled)]);
pub static QOS_FLOW_ID: Ty = int_ext(0, 63);
pub static QOS_FLOW_ACCEPTED_ITEM: Ty = seq!(true, [Fld::req("qosFlowIdentifier", &QOS_FLOW_ID), IEX]);
pub static TR_RELEASE_CMD: Ty = seq!(true, [Fld::req("cause", &CAUSE), IEX]);
pub static TR_EMPTY: Ty = seq!(true, [IEX]);
/// PDUSessionResourceNotifyTransfer (9.3.4.5): QoS Flow Notify List (QFI + Notification Cause fulfilled / not-fulfilled,
/// extension values not-fulfilled-DL / -UL) and QoS Flow Released List (QFI + Cause); maxnoofQosFlows = 64.
pub static QOS_FLOW_NOTIFY_ITEM: Ty = seq!(true, [
    Fld::req("qosFlowIdentifier", &QOS_FLOW_ID),
    Fld::req("notificationCause", &en(2, true)),
    IEX
]);
pub static QOS_FLOW_WITH_CAUSE_ITEM: Ty = seq!(true, [
    Fld::req("qosFlowIdentifier", &QOS_FLOW_ID),
    Fld::req("cause", &CAUSE),
    IEX
]);
pub static TR_NOTIFY: Ty = seq!(true, [
    Fld::opt("qosFlowNotifyList", &list(1, 64, &QOS_FLOW_NOTIFY_ITEM)),
    Fld::opt("qosFlowReleasedList", &list(1, 64, &QOS_FLOW_WITH_CAUSE_ITEM)),
    IEX
]);
/// Transfers defined as `SEQUENCE { protocolIEs ProtocolIE-Container, ... }`.
pub static TR_IE_CONTAINER: Ty = seq!(true, [Fld::req("protocolIEs", &Ty::Ies(&[]))]);
pub static TR_MOD_UNSUCC: Ty = seq!(true, [
    Fld::req("cause", &CAUSE),
    Fld::opt("criticalityDiagnostics", &CRIT_DIAG),
    IEX
]);
/// Security Result (9.3.1.59): integrity / confidentiality protection result, each ENUMERATED { performed, not-performed, ... }.
pub static SECURITY_RESULT: Ty = seq!(true, [
    Fld::req("integrityProtectionResult", &en(2, true)),
    Fld::req("confidentialityProtectionResult", &en(2, true)),
    IEX
]);
/// Security Indication (9.3.1.27): the UP security policy, integrity / confidentiality protection indication ENUMERATED
/// { required, preferred, not-needed, ... } and the Maximum Integrity Protected Data Rate UL { bitrate64kbs, maximum-UE-rate, ... }.
pub static SECURITY_INDICATION: Ty = seq!(true, [
    Fld::req("integrityProtectionIndication", &en(3, true)),
    Fld::req("confidentialityProtectionIndication", &en(3, true)),
    Fld::opt("maximumIntegrityProtectedDataRate-UL", &en(2, true)),
    IEX
]);
/// User Plane Security Information (9.3.1.60).
pub static USER_PLANE_SECURITY_INFORMATION: Ty = seq!(true, [
    Fld::req("securityResult", &SECURITY_RESULT),
    Fld::req("securityIndication", &SECURITY_INDICATION),
    IEX
]);
pub static TR_PS_REQ: Ty = seq!(true, [
    Fld::req("dL-NGU-UP-TNLInformation", &UP_TL_INFO),
    Fld::opt("dL-NGU-TNLInformationReused", &en(1, true)),
    Fld::opt("userPlaneSecurityInformation", &USER_PLANE_SECURITY_INFORMATION),
    Fld::req("qosFlowAcceptedList", &list(1, 64, &QOS_FLOW_ACCEPTED_ITEM)),
    IEX
]);
pub static TR_PS_ACK: Ty = seq!(true, [
    Fld::opt("uL-NGU-UP-TNLInformation", &UP_TL_INFO),
    Fld::opt("securityIndication", &SECURITY_INDICATION),
    IEX
]);
pub static TR_HO_REQUIRED: Ty = seq!(true, [Fld::opt("directForwardingPathAvailability", &DIRECT_FWD), IEX]);
/// DRB-ID ::= INTEGER (1..32, ...); maxnoofDRBs = 32.
pub static DRB_ID: Ty = int_ext(1, 32);
/// DataForwardingResponseDRBItem (TS 38.413 V19.4.0 9.3.1.77 Data Forwarding Response DRB List; ASN.1 DataForwardingResponseDRBItem):
/// per DRB the DL and UL forwarding tunnels the target assigned.
pub static DATA_FWD_RESPONSE_DRB_ITEM: Ty = seq!(true, [
    Fld::req("dRB-ID", &DRB_ID),
    Fld::opt("dLForwardingUP-TNLInformation", &UP_TL_INFO),
    Fld::opt("uLForwardingUP-TNLInformation", &UP_TL_INFO),
    IEX
]);
pub static DATA_FWD_RESPONSE_DRB_LIST: Ty = list(1, 32, &DATA_FWD_RESPONSE_DRB_ITEM);
pub static QOS_FLOW_TO_BE_FORWARDED_ITEM: Ty = seq!(true, [Fld::req("qosFlowIdentifier", &QOS_FLOW_ID), IEX]);
pub static TR_HO_CMD: Ty = seq!(true, [
    Fld::opt("dLForwardingUP-TNLInformation", &UP_TL_INFO),
    Fld::opt("qosFlowToBeForwardedList", &list(1, 64, &QOS_FLOW_TO_BE_FORWARDED_ITEM)),
    Fld::opt("dataForwardingResponseDRBList", &DATA_FWD_RESPONSE_DRB_LIST),
    IEX
]);
pub static TR_HO_ACK: Ty = seq!(true, [
    Fld::req("dL-NGU-UP-TNLInformation", &UP_TL_INFO),
    Fld::opt("dLForwardingUP-TNLInformation", &UP_TL_INFO),
    Fld::opt("securityResult", &SECURITY_RESULT),
    Fld::req("qosFlowSetupResponseList", &list(1, 64, &QOS_FLOW_FWD_ITEM)),
    Fld::opt("qosFlowFailedToSetupList", &list(1, 64, &QOS_FLOW_WITH_CAUSE_ITEM)),
    Fld::opt("dataForwardingResponseDRBList", &DATA_FWD_RESPONSE_DRB_LIST),
    IEX
]);
pub static QOS_FLOW_FWD_ITEM: Ty = seq!(true, [
    Fld::req("qosFlowIdentifier", &QOS_FLOW_ID),
    Fld::opt("dataForwardingAccepted", &en(1, true)),
    IEX
]);
pub static TR_SUSPEND: Ty = seq!(true, [Fld::opt("suspendIndicator", &en(1, true)), IEX]);

// -------------------------------------------------------------- messages
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Kind {
    Initiating = 0,
    Successful = 1,
    Unsuccessful = 2,
}

impl Kind {
    pub fn from_u8(v: u8) -> Option<Kind> {
        match v {
            0 => Some(Kind::Initiating),
            1 => Some(Kind::Successful),
            2 => Some(Kind::Unsuccessful),
            _ => None,
        }
    }
}

pub struct MsgDef {
    pub proc: u8,
    pub kind: Kind,
    pub name: &'static str,
    /// Procedure criticality (the criticality of the EP, clause 9.4).
    pub crit: Crit,
    pub ies: &'static [IeDef],
    /// Message is known but its IEs are handled by a dedicated legacy codec;
    /// the engine neither validates nor reports missing/unknown IEs.
    pub opaque: bool,
}

macro_rules! msg {
    ($n:ident, $proc:expr, $kind:ident, $name:expr, $crit:ident, [$($ie:expr),* $(,)?]) => {
        pub static $n: MsgDef = MsgDef { proc: $proc, kind: Kind::$kind, name: $name, crit: Crit::$crit, opaque: false,
            ies: &[$($ie),*] };
    };
}
macro_rules! opaque {
    ($n:ident, $proc:expr, $kind:ident, $name:expr, $crit:ident) => {
        pub static $n: MsgDef = MsgDef { proc: $proc, kind: Kind::$kind, name: $name, crit: Crit::$crit, opaque: true, ies: &[] };
    };
}

// Shorthands for IEs reused by many messages.
macro_rules! amf_ue { ($c:ident, $p:ident) => { ie!(ID_AMF_UE_NGAP_ID, "AMF-UE-NGAP-ID", $c, $p, AMF_UE_NGAP_ID) }; }
macro_rules! ran_ue { ($c:ident, $p:ident) => { ie!(ID_RAN_UE_NGAP_ID, "RAN-UE-NGAP-ID", $c, $p, RAN_UE_NGAP_ID) }; }
macro_rules! cause { ($c:ident, $p:ident) => { ie!(ID_CAUSE, "Cause", $c, $p, CAUSE) }; }
macro_rules! diag { () => { ie!(ID_CRITICALITY_DIAGNOSTICS, "CriticalityDiagnostics", Ignore, Optional, CRIT_DIAG) }; }
macro_rules! uli { ($c:ident, $p:ident) => { ie!(ID_USER_LOCATION_INFORMATION, "UserLocationInformation", $c, $p, USER_LOCATION) }; }

// Non-UE-associated: NG Setup (21), RAN/AMF Configuration Update (35 / 0)
msg!(NG_SETUP_REQUEST, PROC_NG_SETUP, Initiating, "NGSetupRequest", Reject, [
    ie!(ID_GLOBAL_RAN_NODE_ID, "GlobalRANNodeID", Reject, Mandatory, GLOBAL_RAN_NODE_ID),
    ie!(ID_RAN_NODE_NAME, "RANNodeName", Ignore, Optional, RAN_NODE_NAME),
    ie!(ID_SUPPORTED_TA_LIST, "SupportedTAList", Reject, Mandatory, SUPPORTED_TA_LIST),
    ie!(ID_DEFAULT_PAGING_DRX, "DefaultPagingDRX", Ignore, Mandatory, PAGING_DRX),
    ie!(ID_UE_RETENTION_INFORMATION, "UERetentionInformation", Ignore, Optional, UE_RETENTION),
    ie!(ID_EXTENDED_RAN_NODE_NAME, "Extended-RANNodeName", Ignore, Optional, EXTENDED_RAN_NODE_NAME),
]);
msg!(NG_SETUP_RESPONSE, PROC_NG_SETUP, Successful, "NGSetupResponse", Reject, [
    ie!(ID_AMF_NAME, "AMFName", Reject, Mandatory, AMF_NAME),
    ie!(ID_SERVED_GUAMI_LIST, "ServedGUAMIList", Reject, Mandatory, SERVED_GUAMI_LIST),
    ie!(ID_RELATIVE_AMF_CAPACITY, "RelativeAMFCapacity", Ignore, Mandatory, REL_AMF_CAP),
    ie!(ID_PLMN_SUPPORT_LIST, "PLMNSupportList", Reject, Mandatory, PLMN_SUPPORT_LIST),
    diag!(),
    ie!(ID_UE_RETENTION_INFORMATION, "UERetentionInformation", Ignore, Optional, UE_RETENTION),
    ie!(ID_IAB_SUPPORTED, "IAB-Supported", Ignore, Optional, IAB_SUPPORTED),
    ie!(ID_EXTENDED_AMF_NAME, "Extended-AMFName", Ignore, Optional, EXTENDED_AMF_NAME),
]);
msg!(NG_SETUP_FAILURE, PROC_NG_SETUP, Unsuccessful, "NGSetupFailure", Reject, [
    cause!(Ignore, Mandatory),
    ie!(ID_TIME_TO_WAIT, "TimeToWait", Ignore, Optional, TIME_TO_WAIT),
    diag!(),
]);
// NG Removal (TS 38.413 V19.4.0 8.7.9, 9.2.6.x; elementary procedure nGRemoval, CRITICALITY reject, procedure code 81)
msg!(NG_REMOVAL_REQUEST, PROC_NG_REMOVAL, Initiating, "NGRemovalRequest", Reject, [
    ie!(ID_GLOBAL_RAN_NODE_ID, "GlobalRANNodeID", Reject, Mandatory, GLOBAL_RAN_NODE_ID),
]);
msg!(NG_REMOVAL_RESPONSE, PROC_NG_REMOVAL, Successful, "NGRemovalResponse", Reject, [
    ie!(ID_AMF_NAME, "AMFName", Reject, Mandatory, AMF_NAME),
    diag!(),
    ie!(ID_EXTENDED_AMF_NAME, "Extended-AMFName", Ignore, Optional, EXTENDED_AMF_NAME),
]);
msg!(NG_REMOVAL_FAILURE, PROC_NG_REMOVAL, Unsuccessful, "NGRemovalFailure", Reject, [
    cause!(Ignore, Mandatory),
    diag!(),
]);
msg!(RAN_CONFIG_UPDATE, PROC_RAN_CONFIGURATION_UPDATE, Initiating, "RANConfigurationUpdate", Reject, [
    ie!(ID_RAN_NODE_NAME, "RANNodeName", Ignore, Optional, RAN_NODE_NAME),
    ie!(ID_SUPPORTED_TA_LIST, "SupportedTAList", Reject, Optional, SUPPORTED_TA_LIST),
    ie!(ID_DEFAULT_PAGING_DRX, "DefaultPagingDRX", Ignore, Optional, PAGING_DRX),
    ie!(ID_GLOBAL_RAN_NODE_ID, "GlobalRANNodeID", Ignore, Optional, GLOBAL_RAN_NODE_ID),
    ie!(ID_NGRAN_TNL_ASSOCIATION_TO_REMOVE_LIST, "NGRAN-TNLAssociationToRemoveList", Reject, Optional, NGRAN_TNL_ASSOCIATION_TO_REMOVE_LIST),
    ie!(ID_EXTENDED_RAN_NODE_NAME, "Extended-RANNodeName", Ignore, Optional, EXTENDED_RAN_NODE_NAME),
]);
msg!(RAN_CONFIG_UPDATE_ACK, PROC_RAN_CONFIGURATION_UPDATE, Successful, "RANConfigurationUpdateAcknowledge", Reject, [diag!()]);
msg!(RAN_CONFIG_UPDATE_FAIL, PROC_RAN_CONFIGURATION_UPDATE, Unsuccessful, "RANConfigurationUpdateFailure", Reject, [
    cause!(Ignore, Mandatory),
    ie!(ID_TIME_TO_WAIT, "TimeToWait", Ignore, Optional, TIME_TO_WAIT),
    diag!(),
]);
msg!(AMF_CONFIG_UPDATE, PROC_AMF_CONFIGURATION_UPDATE, Initiating, "AMFConfigurationUpdate", Reject, [
    ie!(ID_AMF_NAME, "AMFName", Reject, Optional, AMF_NAME),
    ie!(ID_SERVED_GUAMI_LIST, "ServedGUAMIList", Reject, Optional, SERVED_GUAMI_LIST),
    ie!(ID_RELATIVE_AMF_CAPACITY, "RelativeAMFCapacity", Ignore, Optional, REL_AMF_CAP),
    ie!(ID_PLMN_SUPPORT_LIST, "PLMNSupportList", Reject, Optional, PLMN_SUPPORT_LIST),
    ie!(ID_AMF_TNL_ASSOCIATION_TO_ADD_LIST, "AMF-TNLAssociationToAddList", Ignore, Optional, AMF_TNL_ASSOCIATION_TO_ADD_LIST),
    ie!(ID_AMF_TNL_ASSOCIATION_TO_REMOVE_LIST, "AMF-TNLAssociationToRemoveList", Ignore, Optional, AMF_TNL_ASSOCIATION_TO_REMOVE_LIST),
    ie!(ID_AMF_TNL_ASSOCIATION_TO_UPDATE_LIST, "AMF-TNLAssociationToUpdateList", Ignore, Optional, AMF_TNL_ASSOCIATION_TO_UPDATE_LIST),
    ie!(ID_EXTENDED_AMF_NAME, "Extended-AMFName", Ignore, Optional, EXTENDED_AMF_NAME),
]);
msg!(AMF_CONFIG_UPDATE_ACK, PROC_AMF_CONFIGURATION_UPDATE, Successful, "AMFConfigurationUpdateAcknowledge", Reject, [
    ie!(ID_AMF_TNL_ASSOCIATION_SETUP_LIST, "AMF-TNLAssociationSetupList", Ignore, Optional, AMF_TNL_ASSOCIATION_SETUP_LIST),
    ie!(ID_AMF_TNL_ASSOCIATION_FAILED_TO_SETUP_LIST, "AMF-TNLAssociationFailedToSetupList", Ignore, Optional, TNL_ASSOCIATION_LIST),
    diag!(),
]);
msg!(AMF_CONFIG_UPDATE_FAIL, PROC_AMF_CONFIGURATION_UPDATE, Unsuccessful, "AMFConfigurationUpdateFailure", Reject, [
    cause!(Ignore, Mandatory),
    ie!(ID_TIME_TO_WAIT, "TimeToWait", Ignore, Optional, TIME_TO_WAIT),
    diag!(),
]);
msg!(NG_RESET, PROC_NG_RESET, Initiating, "NGReset", Reject, [
    cause!(Ignore, Mandatory),
    ie!(ID_RESET_TYPE, "ResetType", Reject, Mandatory, RESET_TYPE),
]);
msg!(NG_RESET_ACK, PROC_NG_RESET, Successful, "NGResetAcknowledge", Reject, [
    ie!(ID_UE_ASSOCIATED_LOGICAL_NG_CONNECTION_LIST, "UE-associatedLogicalNG-connectionList", Ignore, Optional, CONN_LIST),
    diag!(),
]);
msg!(ERROR_INDICATION, PROC_ERROR_INDICATION, Initiating, "ErrorIndication", Ignore, [
    amf_ue!(Ignore, Optional),
    ran_ue!(Ignore, Optional),
    cause!(Ignore, Optional),
    diag!(),
    ie!(ID_FIVE_G_S_TMSI, "FiveG-S-TMSI", Ignore, Optional, FIVEG_S_TMSI),
]);
msg!(OVERLOAD_START, PROC_OVERLOAD_START, Initiating, "OverloadStart", Ignore, [
    ie!(ID_AMF_OVERLOAD_RESPONSE, "AMFOverloadResponse", Reject, Optional, AMF_OVERLOAD_RESPONSE),
    ie!(ID_AMF_TRAFFIC_LOAD_REDUCTION_INDICATION, "AMFTrafficLoadReductionIndication", Ignore, Optional, TRAFFIC_LOAD_REDUCTION),
    ie!(ID_OVERLOAD_START_NSSAI_LIST, "OverloadStartNSSAIList", Ignore, Optional, OVERLOAD_START_NSSAI_LIST),
]);
msg!(OVERLOAD_STOP, PROC_OVERLOAD_STOP, Initiating, "OverloadStop", Reject, []);
msg!(AMF_STATUS_INDICATION, PROC_AMF_STATUS_INDICATION, Initiating, "AMFStatusIndication", Ignore, [
    ie!(ID_UNAVAILABLE_GUAMI_LIST, "UnavailableGUAMIList", Reject, Mandatory, UNAVAILABLE_GUAMI_LIST),
]);
msg!(PAGING, PROC_PAGING, Initiating, "Paging", Ignore, [
    ie!(ID_UE_PAGING_IDENTITY, "UEPagingIdentity", Ignore, Mandatory, UE_PAGING_IDENTITY),
    ie!(ID_PAGING_DRX, "PagingDRX", Ignore, Optional, PAGING_DRX),
    ie!(ID_TAI_LIST_FOR_PAGING, "TAIListForPaging", Ignore, Mandatory, TAI_LIST_FOR_PAGING),
    ie!(ID_PAGING_PRIORITY, "PagingPriority", Ignore, Optional, PAGING_PRIORITY),
    ie!(ID_UE_RADIO_CAPABILITY_FOR_PAGING, "UERadioCapabilityForPaging", Ignore, Optional, UE_RADIO_CAP_FOR_PAGING),
    ie!(ID_PAGING_ORIGIN, "PagingOrigin", Ignore, Optional, PAGING_ORIGIN),
]);

// UE-associated: NAS transport
msg!(INITIAL_UE_MESSAGE, PROC_INITIAL_UE_MESSAGE, Initiating, "InitialUEMessage", Ignore, [
    ran_ue!(Reject, Mandatory),
    ie!(ID_NAS_PDU, "NAS-PDU", Reject, Mandatory, NAS_PDU),
    uli!(Reject, Mandatory),
    ie!(ID_RRC_ESTABLISHMENT_CAUSE, "RRCEstablishmentCause", Ignore, Mandatory, RRC_ESTABLISHMENT_CAUSE),
    ie!(ID_FIVE_G_S_TMSI, "FiveG-S-TMSI", Reject, Optional, FIVEG_S_TMSI),
    ie!(ID_AMF_SET_ID, "AMFSetID", Ignore, Optional, AMF_SET_ID),
    ie!(ID_UE_CONTEXT_REQUEST, "UEContextRequest", Ignore, Optional, UE_CTX_REQUEST),
    ie!(ID_ALLOWED_NSSAI, "AllowedNSSAI", Reject, Optional, ALLOWED_NSSAI),
]);
msg!(DL_NAS_TRANSPORT, PROC_DOWNLINK_NAS_TRANSPORT, Initiating, "DownlinkNASTransport", Ignore, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_OLD_AMF, "OldAMF", Reject, Optional, AMF_NAME),
    ie!(ID_RAN_PAGING_PRIORITY, "RANPagingPriority", Ignore, Optional, RAN_PAGING_PRIO),
    ie!(ID_NAS_PDU, "NAS-PDU", Reject, Mandatory, NAS_PDU),
    ie!(ID_INDEX_TO_RFSP, "IndexToRFSP", Ignore, Optional, INDEX_TO_RFSP),
    ie!(ID_UE_AGGREGATE_MAXIMUM_BIT_RATE, "UEAggregateMaximumBitRate", Ignore, Optional, UE_AMBR),
    ie!(ID_ALLOWED_NSSAI, "AllowedNSSAI", Reject, Optional, ALLOWED_NSSAI),
]);
msg!(UL_NAS_TRANSPORT, PROC_UPLINK_NAS_TRANSPORT, Initiating, "UplinkNASTransport", Ignore, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_NAS_PDU, "NAS-PDU", Reject, Mandatory, NAS_PDU),
    uli!(Ignore, Mandatory),
]);
msg!(NAS_NON_DELIVERY, PROC_NAS_NON_DELIVERY_INDICATION, Initiating, "NASNonDeliveryIndication", Ignore, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_NAS_PDU, "NAS-PDU", Ignore, Mandatory, NAS_PDU),
    cause!(Ignore, Mandatory),
]);
msg!(REROUTE_NAS_REQUEST, PROC_REROUTE_NAS_REQUEST, Initiating, "RerouteNASRequest", Reject, [
    ran_ue!(Reject, Mandatory),
    amf_ue!(Ignore, Optional),
    ie!(ID_NGAP_MESSAGE, "NGAP-Message", Reject, Mandatory, OCT),
    ie!(ID_AMF_SET_ID, "AMFSetID", Reject, Mandatory, AMF_SET_ID),
    ie!(ID_ALLOWED_NSSAI, "AllowedNSSAI", Reject, Optional, ALLOWED_NSSAI),
]);

// UE context release / modification
msg!(UE_CTX_RELEASE_REQUEST, PROC_UE_CONTEXT_RELEASE_REQUEST, Initiating, "UEContextReleaseRequest", Ignore, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_PDU_SESSION_RESOURCE_LIST_CXT_REL_REQ, "PDUSessionResourceListCxtRelReq", Reject, Optional, L_CXT_REL_REQ),
    cause!(Ignore, Mandatory),
]);
msg!(UE_CTX_RELEASE_COMMAND, PROC_UE_CONTEXT_RELEASE, Initiating, "UEContextReleaseCommand", Reject, [
    ie!(ID_UE_NGAP_IDS, "UE-NGAP-IDs", Reject, Mandatory, UE_NGAP_IDS),
    cause!(Ignore, Mandatory),
]);
msg!(UE_CTX_RELEASE_COMPLETE, PROC_UE_CONTEXT_RELEASE, Successful, "UEContextReleaseComplete", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    uli!(Ignore, Optional),
    ie!(ID_PDU_SESSION_RESOURCE_LIST_CXT_REL_CPL, "PDUSessionResourceListCxtRelCpl", Reject, Optional, L_CXT_REL_CPL),
    diag!(),
]);
msg!(UE_CTX_MOD_REQUEST, PROC_UE_CONTEXT_MODIFICATION, Initiating, "UEContextModificationRequest", Reject, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_RAN_PAGING_PRIORITY, "RANPagingPriority", Ignore, Optional, RAN_PAGING_PRIO),
    ie!(ID_SECURITY_KEY, "SecurityKey", Reject, Optional, SECURITY_KEY),
    ie!(ID_INDEX_TO_RFSP, "IndexToRFSP", Ignore, Optional, INDEX_TO_RFSP),
    ie!(ID_UE_AGGREGATE_MAXIMUM_BIT_RATE, "UEAggregateMaximumBitRate", Ignore, Optional, UE_AMBR),
    ie!(ID_UE_SECURITY_CAPABILITIES, "UESecurityCapabilities", Reject, Optional, UE_SEC_CAP),
    ie!(ID_CORE_NETWORK_ASSISTANCE_INFORMATION_FOR_INACTIVE, "CoreNetworkAssistanceInformationForInactive", Ignore, Optional, CN_ASSIST_INACTIVE),
    ie!(ID_EMERGENCY_FALLBACK_INDICATOR, "EmergencyFallbackIndicator", Reject, Optional, EMERGENCY_FALLBACK_INDICATOR),
    ie!(ID_NEW_AMF_UE_NGAP_ID, "NewAMF-UE-NGAP-ID", Reject, Optional, AMF_UE_NGAP_ID),
    ie!(ID_RRC_INACTIVE_TRANSITION_REPORT_REQUEST, "RRCInactiveTransitionReportRequest", Ignore, Optional, RRC_INACTIVE_REPORT_REQ),
    ie!(ID_NEW_GUAMI, "NewGUAMI", Reject, Optional, GUAMI),
]);
msg!(UE_CTX_MOD_RESPONSE, PROC_UE_CONTEXT_MODIFICATION, Successful, "UEContextModificationResponse", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    ie!(ID_RRC_STATE, "RRCState", Ignore, Optional, RRC_STATE),
    uli!(Ignore, Optional),
    diag!(),
]);
msg!(UE_CTX_MOD_FAILURE, PROC_UE_CONTEXT_MODIFICATION, Unsuccessful, "UEContextModificationFailure", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    cause!(Ignore, Mandatory),
    diag!(),
]);

// PDU session resource modify / release / notify
msg!(PDU_RES_MODIFY_REQUEST, PROC_PDU_SESSION_RESOURCE_MODIFY, Initiating, "PDUSessionResourceModifyRequest", Reject, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_RAN_PAGING_PRIORITY, "RANPagingPriority", Ignore, Optional, RAN_PAGING_PRIO),
    ie!(ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_REQ, "PDUSessionResourceModifyListModReq", Reject, Mandatory, L_MOD_REQ),
]);
msg!(PDU_RES_MODIFY_RESPONSE, PROC_PDU_SESSION_RESOURCE_MODIFY, Successful, "PDUSessionResourceModifyResponse", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    ie!(ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_RES, "PDUSessionResourceModifyListModRes", Ignore, Optional, L_MOD_RES),
    ie!(ID_PDU_SESSION_RESOURCE_FAILED_TO_MODIFY_LIST_MOD_RES, "PDUSessionResourceFailedToModifyListModRes", Ignore, Optional, L_MOD_FAILED),
    uli!(Ignore, Optional),
    diag!(),
]);
msg!(PDU_RES_RELEASE_COMMAND, PROC_PDU_SESSION_RESOURCE_RELEASE, Initiating, "PDUSessionResourceReleaseCommand", Reject, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_RAN_PAGING_PRIORITY, "RANPagingPriority", Ignore, Optional, RAN_PAGING_PRIO),
    ie!(ID_NAS_PDU, "NAS-PDU", Ignore, Optional, NAS_PDU),
    ie!(ID_PDU_SESSION_RESOURCE_TO_RELEASE_LIST_REL_CMD, "PDUSessionResourceToReleaseListRelCmd", Reject, Mandatory, L_REL_CMD),
]);
msg!(PDU_RES_RELEASE_RESPONSE, PROC_PDU_SESSION_RESOURCE_RELEASE, Successful, "PDUSessionResourceReleaseResponse", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    ie!(ID_PDU_SESSION_RESOURCE_RELEASED_LIST_REL_RES, "PDUSessionResourceReleasedListRelRes", Ignore, Mandatory, L_REL_RES),
    uli!(Ignore, Optional),
    diag!(),
]);
msg!(PDU_RES_NOTIFY, PROC_PDU_SESSION_RESOURCE_NOTIFY, Initiating, "PDUSessionResourceNotify", Ignore, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_PDU_SESSION_RESOURCE_NOTIFY_LIST, "PDUSessionResourceNotifyList", Reject, Optional, L_NOTIFY),
    ie!(ID_PDU_SESSION_RESOURCE_RELEASED_LIST_NOT, "PDUSessionResourceReleasedListNot", Ignore, Optional, L_NOTIFY_REL),
    uli!(Ignore, Optional),
]);

// Handover
msg!(HANDOVER_REQUIRED, PROC_HANDOVER_PREPARATION, Initiating, "HandoverRequired", Reject, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_HANDOVER_TYPE, "HandoverType", Reject, Mandatory, HANDOVER_TYPE),
    cause!(Ignore, Mandatory),
    ie!(ID_TARGET_ID, "TargetID", Reject, Mandatory, TARGET_ID),
    ie!(ID_DIRECT_FORWARDING_PATH_AVAILABILITY, "DirectForwardingPathAvailability", Ignore, Optional, DIRECT_FWD),
    ie!(ID_PDU_SESSION_RESOURCE_LIST_HO_RQD, "PDUSessionResourceListHORqd", Reject, Mandatory, L_HO_REQD),
    ie!(ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER, "SourceToTarget-TransparentContainer", Reject, Mandatory, OCT),
]);
msg!(HANDOVER_COMMAND, PROC_HANDOVER_PREPARATION, Successful, "HandoverCommand", Reject, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_HANDOVER_TYPE, "HandoverType", Reject, Mandatory, HANDOVER_TYPE),
    ie!(ID_PDU_SESSION_RESOURCE_HANDOVER_LIST, "PDUSessionResourceHandoverList", Ignore, Optional, L_HO_CMD),
    ie!(ID_PDU_SESSION_RESOURCE_TO_RELEASE_LIST_HO_CMD, "PDUSessionResourceToReleaseListHOCmd", Ignore, Optional, L_HO_PREP_FAIL),
    ie!(ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER, "TargetToSource-TransparentContainer", Reject, Mandatory, OCT),
    diag!(),
]);
msg!(HANDOVER_PREP_FAILURE, PROC_HANDOVER_PREPARATION, Unsuccessful, "HandoverPreparationFailure", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    cause!(Ignore, Mandatory),
    diag!(),
    ie!(ID_TARGETTO_SOURCE_FAILURE_TRANSPARENT_CONTAINER, "TargettoSource-Failure-TransparentContainer", Ignore, Optional, OCT),
]);
msg!(HANDOVER_REQUEST, PROC_HANDOVER_RESOURCE_ALLOCATION, Initiating, "HandoverRequest", Reject, [
    amf_ue!(Reject, Mandatory),
    ie!(ID_HANDOVER_TYPE, "HandoverType", Reject, Mandatory, HANDOVER_TYPE),
    cause!(Ignore, Mandatory),
    ie!(ID_UE_AGGREGATE_MAXIMUM_BIT_RATE, "UEAggregateMaximumBitRate", Reject, Mandatory, UE_AMBR),
    ie!(ID_CORE_NETWORK_ASSISTANCE_INFORMATION_FOR_INACTIVE, "CoreNetworkAssistanceInformationForInactive", Ignore, Optional, CN_ASSIST_INACTIVE),
    ie!(ID_UE_SECURITY_CAPABILITIES, "UESecurityCapabilities", Reject, Mandatory, UE_SEC_CAP),
    ie!(ID_SECURITY_CONTEXT, "SecurityContext", Reject, Mandatory, SECURITY_CONTEXT),
    ie!(ID_NEW_SECURITY_CONTEXT_IND, "NewSecurityContextInd", Reject, Optional, NEW_SEC_CTX_IND),
    ie!(ID_NASC, "NASC", Reject, Optional, NAS_PDU),
    ie!(ID_PDU_SESSION_RESOURCE_SETUP_LIST_HO_REQ, "PDUSessionResourceSetupListHOReq", Reject, Mandatory, L_HO_REQ),
    ie!(ID_ALLOWED_NSSAI, "AllowedNSSAI", Reject, Mandatory, ALLOWED_NSSAI),
    ie!(ID_TRACE_ACTIVATION, "TraceActivation", Ignore, Optional, TRACE_ACTIVATION),
    ie!(ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER, "SourceToTarget-TransparentContainer", Reject, Mandatory, OCT),
    ie!(ID_MOBILITY_RESTRICTION_LIST, "MobilityRestrictionList", Ignore, Optional, MOBILITY_RESTRICTION_LIST),
    ie!(ID_LOCATION_REPORTING_REQUEST_TYPE, "LocationReportingRequestType", Ignore, Optional, LOCATION_REPORTING_REQUEST_TYPE),
    ie!(ID_GUAMI, "GUAMI", Reject, Mandatory, GUAMI),
]);
msg!(HANDOVER_REQUEST_ACK, PROC_HANDOVER_RESOURCE_ALLOCATION, Successful, "HandoverRequestAcknowledge", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    ie!(ID_PDU_SESSION_RESOURCE_ADMITTED_LIST, "PDUSessionResourceAdmittedList", Ignore, Mandatory, L_HO_ADMITTED),
    ie!(ID_PDU_SESSION_RESOURCE_FAILED_TO_SETUP_LIST_HO_ACK, "PDUSessionResourceFailedToSetupListHOAck", Ignore, Optional, L_HO_ALLOC_FAIL),
    ie!(ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER, "TargetToSource-TransparentContainer", Reject, Mandatory, OCT),
    diag!(),
]);
msg!(HANDOVER_FAILURE, PROC_HANDOVER_RESOURCE_ALLOCATION, Unsuccessful, "HandoverFailure", Reject, [
    amf_ue!(Ignore, Mandatory),
    cause!(Ignore, Mandatory),
    diag!(),
]);
msg!(HANDOVER_NOTIFY, PROC_HANDOVER_NOTIFICATION, Initiating, "HandoverNotify", Ignore, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    uli!(Ignore, Mandatory),
]);
msg!(HANDOVER_CANCEL, PROC_HANDOVER_CANCEL, Initiating, "HandoverCancel", Reject, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    cause!(Ignore, Mandatory),
]);
msg!(HANDOVER_CANCEL_ACK, PROC_HANDOVER_CANCEL, Successful, "HandoverCancelAcknowledge", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    diag!(),
]);
msg!(PATH_SWITCH_REQUEST, PROC_PATH_SWITCH_REQUEST, Initiating, "PathSwitchRequest", Reject, [
    ran_ue!(Reject, Mandatory),
    ie!(ID_SOURCE_AMF_UE_NGAP_ID, "SourceAMF-UE-NGAP-ID", Reject, Mandatory, AMF_UE_NGAP_ID),
    uli!(Ignore, Mandatory),
    ie!(ID_UE_SECURITY_CAPABILITIES, "UESecurityCapabilities", Ignore, Mandatory, UE_SEC_CAP),
    ie!(ID_PDU_SESSION_RESOURCE_TO_BE_SWITCHED_DL_LIST, "PDUSessionResourceToBeSwitchedDLList", Reject, Mandatory, L_PS_REQ),
    ie!(ID_PDU_SESSION_RESOURCE_FAILED_TO_SETUP_LIST_PS_REQ, "PDUSessionResourceFailedToSetupListPSReq", Ignore, Optional, L_PS_SETUP_FAIL),
]);
msg!(PATH_SWITCH_REQUEST_ACK, PROC_PATH_SWITCH_REQUEST, Successful, "PathSwitchRequestAcknowledge", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    ie!(ID_UE_SECURITY_CAPABILITIES, "UESecurityCapabilities", Reject, Optional, UE_SEC_CAP),
    ie!(ID_SECURITY_CONTEXT, "SecurityContext", Reject, Mandatory, SECURITY_CONTEXT),
    ie!(ID_NEW_SECURITY_CONTEXT_IND, "NewSecurityContextInd", Reject, Optional, NEW_SEC_CTX_IND),
    ie!(ID_PDU_SESSION_RESOURCE_SWITCHED_LIST, "PDUSessionResourceSwitchedList", Ignore, Mandatory, L_PS_ACK),
    ie!(ID_PDU_SESSION_RESOURCE_RELEASED_LIST_PS_ACK, "PDUSessionResourceReleasedListPSAck", Ignore, Optional, L_PS_UNSUCC),
    ie!(ID_ALLOWED_NSSAI, "AllowedNSSAI", Reject, Mandatory, ALLOWED_NSSAI),
    diag!(),
]);
msg!(PATH_SWITCH_REQUEST_FAILURE, PROC_PATH_SWITCH_REQUEST, Unsuccessful, "PathSwitchRequestFailure", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    ie!(ID_PDU_SESSION_RESOURCE_RELEASED_LIST_PS_FAIL, "PDUSessionResourceReleasedListPSFail", Ignore, Mandatory, L_PS_UNSUCC),
    diag!(),
]);
msg!(UL_RAN_STATUS_TRANSFER, PROC_UPLINK_RAN_STATUS_TRANSFER, Initiating, "UplinkRANStatusTransfer", Ignore, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_RAN_STATUS_TRANSFER_TRANSPARENT_CONTAINER, "RANStatusTransfer-TransparentContainer", Reject, Mandatory, RAN_STATUS_TRANSFER),
]);
msg!(DL_RAN_STATUS_TRANSFER, PROC_DOWNLINK_RAN_STATUS_TRANSFER, Initiating, "DownlinkRANStatusTransfer", Ignore, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_RAN_STATUS_TRANSFER_TRANSPARENT_CONTAINER, "RANStatusTransfer-TransparentContainer", Reject, Mandatory, RAN_STATUS_TRANSFER),
]);

// Radio capability, RRC inactive, suspend / resume
msg!(UE_RADIO_CAP_INFO_INDICATION, PROC_UE_RADIO_CAPABILITY_INFO_INDICATION, Initiating, "UERadioCapabilityInfoIndication", Ignore, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_UE_RADIO_CAPABILITY, "UERadioCapability", Ignore, Mandatory, OCT),
    ie!(ID_UE_RADIO_CAPABILITY_FOR_PAGING, "UERadioCapabilityForPaging", Ignore, Optional, UE_RADIO_CAP_FOR_PAGING),
    ie!(ID_UE_RADIO_CAPABILITY_EUTRA_FORMAT, "UERadioCapability-EUTRA-Format", Ignore, Optional, OCT),
]);
msg!(UE_RADIO_CAP_CHECK_REQUEST, PROC_UE_RADIO_CAPABILITY_CHECK, Initiating, "UERadioCapabilityCheckRequest", Reject, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_UE_RADIO_CAPABILITY, "UERadioCapability", Ignore, Optional, OCT),
    ie!(ID_UE_RADIO_CAPABILITY_ID, "UERadioCapabilityID", Reject, Optional, UE_RADIO_CAP_ID),
]);
msg!(UE_RADIO_CAP_CHECK_RESPONSE, PROC_UE_RADIO_CAPABILITY_CHECK, Successful, "UERadioCapabilityCheckResponse", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    ie!(ID_IMS_VOICE_SUPPORT_INDICATOR, "IMSVoiceSupportIndicator", Reject, Mandatory, IMS_VOICE),
    diag!(),
]);
msg!(UE_RADIO_CAP_ID_MAPPING_REQUEST, PROC_UE_RADIO_CAPABILITY_ID_MAPPING, Initiating, "UERadioCapabilityIDMappingRequest", Reject, [
    ie!(ID_UE_RADIO_CAPABILITY_ID, "UERadioCapabilityID", Reject, Mandatory, UE_RADIO_CAP_ID),
]);
msg!(UE_RADIO_CAP_ID_MAPPING_RESPONSE, PROC_UE_RADIO_CAPABILITY_ID_MAPPING, Successful, "UERadioCapabilityIDMappingResponse", Reject, [
    ie!(ID_UE_RADIO_CAPABILITY_ID, "UERadioCapabilityID", Reject, Mandatory, UE_RADIO_CAP_ID),
    ie!(ID_UE_RADIO_CAPABILITY, "UERadioCapability", Ignore, Mandatory, OCT),
    diag!(),
]);
msg!(RRC_INACTIVE_TRANSITION_REPORT, PROC_RRC_INACTIVE_TRANSITION_REPORT, Initiating, "RRCInactiveTransitionReport", Ignore, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_RRC_STATE, "RRCState", Ignore, Mandatory, RRC_STATE),
    uli!(Ignore, Mandatory),
]);
msg!(UE_CTX_SUSPEND_REQUEST, PROC_UE_CONTEXT_SUSPEND, Initiating, "UEContextSuspendRequest", Reject, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_PDU_SESSION_RESOURCE_SUSPEND_LIST_SUS_REQ, "PDUSessionResourceSuspendListSUSReq", Reject, Optional, L_SUSPEND),
]);
msg!(UE_CTX_SUSPEND_RESPONSE, PROC_UE_CONTEXT_SUSPEND, Successful, "UEContextSuspendResponse", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    ie!(ID_SECURITY_CONTEXT, "SecurityContext", Reject, Optional, SECURITY_CONTEXT),
    diag!(),
]);
msg!(UE_CTX_SUSPEND_FAILURE, PROC_UE_CONTEXT_SUSPEND, Unsuccessful, "UEContextSuspendFailure", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    cause!(Ignore, Mandatory),
    diag!(),
]);
msg!(UE_CTX_RESUME_REQUEST, PROC_UE_CONTEXT_RESUME, Initiating, "UEContextResumeRequest", Reject, [
    amf_ue!(Reject, Mandatory),
    ran_ue!(Reject, Mandatory),
    ie!(ID_RRC_RESUME_CAUSE, "RRC-Resume-Cause", Ignore, Mandatory, RRC_ESTABLISHMENT_CAUSE),
    ie!(ID_PDU_SESSION_RESOURCE_RESUME_LIST_RES_REQ, "PDUSessionResourceResumeListRESReq", Reject, Optional, L_RESUME_REQ),
    ie!(ID_PDU_SESSION_RESOURCE_FAILED_TO_RESUME_LIST_RES_REQ, "PDUSessionResourceFailedToResumeListRESReq", Reject, Optional, L_RESUME_FAILED),
]);
msg!(UE_CTX_RESUME_RESPONSE, PROC_UE_CONTEXT_RESUME, Successful, "UEContextResumeResponse", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    ie!(ID_PDU_SESSION_RESOURCE_RESUME_LIST_RES_RES, "PDUSessionResourceResumeListRESRes", Reject, Optional, L_RESUME_RES),
    ie!(ID_PDU_SESSION_RESOURCE_FAILED_TO_RESUME_LIST_RES_RES, "PDUSessionResourceFailedToResumeListRESRes", Reject, Optional, L_RESUME_FAILED),
    ie!(ID_SECURITY_CONTEXT, "SecurityContext", Reject, Optional, SECURITY_CONTEXT),
    diag!(),
]);
msg!(UE_CTX_RESUME_FAILURE, PROC_UE_CONTEXT_RESUME, Unsuccessful, "UEContextResumeFailure", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    cause!(Ignore, Mandatory),
    diag!(),
]);

// Known to the registry, encoded by the dedicated legacy modules.
opaque!(ICS_REQUEST, PROC_INITIAL_CONTEXT_SETUP, Initiating, "InitialContextSetupRequest", Reject);
opaque!(ICS_RESPONSE, PROC_INITIAL_CONTEXT_SETUP, Successful, "InitialContextSetupResponse", Reject);
// TS 38.413 V19.4.0 9.2.2.3 (PDU Session Resource Failed to Setup List Cxt Fail not modelled)
msg!(ICS_FAILURE, PROC_INITIAL_CONTEXT_SETUP, Unsuccessful, "InitialContextSetupFailure", Reject, [
    amf_ue!(Ignore, Mandatory),
    ran_ue!(Ignore, Mandatory),
    cause!(Ignore, Mandatory),
    diag!(),
]);
opaque!(PDU_RES_SETUP_REQUEST, PROC_PDU_SESSION_RESOURCE_SETUP, Initiating, "PDUSessionResourceSetupRequest", Reject);
opaque!(PDU_RES_SETUP_RESPONSE, PROC_PDU_SESSION_RESOURCE_SETUP, Successful, "PDUSessionResourceSetupResponse", Reject);
opaque!(PDU_RES_MODIFY_INDICATION, PROC_PDU_SESSION_RESOURCE_MODIFY_INDICATION, Initiating, "PDUSessionResourceModifyIndication", Reject);
opaque!(PDU_RES_MODIFY_CONFIRM, PROC_PDU_SESSION_RESOURCE_MODIFY_INDICATION, Successful, "PDUSessionResourceModifyConfirm", Reject);

pub static MSGS: &[&MsgDef] = &[
    &NG_SETUP_REQUEST, &NG_SETUP_RESPONSE, &NG_SETUP_FAILURE,
    &NG_REMOVAL_REQUEST, &NG_REMOVAL_RESPONSE, &NG_REMOVAL_FAILURE,
    &RAN_CONFIG_UPDATE, &RAN_CONFIG_UPDATE_ACK, &RAN_CONFIG_UPDATE_FAIL,
    &AMF_CONFIG_UPDATE, &AMF_CONFIG_UPDATE_ACK, &AMF_CONFIG_UPDATE_FAIL,
    &NG_RESET, &NG_RESET_ACK, &ERROR_INDICATION, &OVERLOAD_START, &OVERLOAD_STOP, &AMF_STATUS_INDICATION, &PAGING,
    &INITIAL_UE_MESSAGE, &DL_NAS_TRANSPORT, &UL_NAS_TRANSPORT, &NAS_NON_DELIVERY, &REROUTE_NAS_REQUEST,
    &UE_CTX_RELEASE_REQUEST, &UE_CTX_RELEASE_COMMAND, &UE_CTX_RELEASE_COMPLETE,
    &UE_CTX_MOD_REQUEST, &UE_CTX_MOD_RESPONSE, &UE_CTX_MOD_FAILURE,
    &PDU_RES_MODIFY_REQUEST, &PDU_RES_MODIFY_RESPONSE, &PDU_RES_RELEASE_COMMAND, &PDU_RES_RELEASE_RESPONSE,
    &PDU_RES_NOTIFY,
    &HANDOVER_REQUIRED, &HANDOVER_COMMAND, &HANDOVER_PREP_FAILURE,
    &HANDOVER_REQUEST, &HANDOVER_REQUEST_ACK, &HANDOVER_FAILURE,
    &HANDOVER_NOTIFY, &HANDOVER_CANCEL, &HANDOVER_CANCEL_ACK,
    &PATH_SWITCH_REQUEST, &PATH_SWITCH_REQUEST_ACK, &PATH_SWITCH_REQUEST_FAILURE,
    &UL_RAN_STATUS_TRANSFER, &DL_RAN_STATUS_TRANSFER,
    &UE_RADIO_CAP_INFO_INDICATION, &UE_RADIO_CAP_CHECK_REQUEST, &UE_RADIO_CAP_CHECK_RESPONSE,
    &UE_RADIO_CAP_ID_MAPPING_REQUEST, &UE_RADIO_CAP_ID_MAPPING_RESPONSE,
    &RRC_INACTIVE_TRANSITION_REPORT,
    &UE_CTX_SUSPEND_REQUEST, &UE_CTX_SUSPEND_RESPONSE, &UE_CTX_SUSPEND_FAILURE,
    &UE_CTX_RESUME_REQUEST, &UE_CTX_RESUME_RESPONSE, &UE_CTX_RESUME_FAILURE,
    &ICS_REQUEST, &ICS_RESPONSE, &ICS_FAILURE,
    &PDU_RES_SETUP_REQUEST, &PDU_RES_SETUP_RESPONSE, &PDU_RES_MODIFY_INDICATION, &PDU_RES_MODIFY_CONFIRM,
];

pub fn lookup(proc: u8, kind: Kind) -> Option<&'static MsgDef> {
    MSGS.iter().copied().find(|m| m.proc == proc && m.kind == kind)
}

/// True if any message of the procedure is in the registry.
pub fn procedure_known(proc: u8) -> bool {
    MSGS.iter().any(|m| m.proc == proc)
}

pub fn ie_def(def: &'static MsgDef, id: u16) -> Option<&'static IeDef> {
    def.ies.iter().find(|d| d.id == id)
}

// ---- transparent containers (clause 9.3.1.29 / 9.3.1.30), the parts a
// gNB fills in an NG handover
pub static NGRAN_CGI: Ty = choice!([
    ("nR-CGI", NR_CGI),
    ("eUTRA-CGI", EUTRA_CGI),
    ("choice-Extensions", Ty::Unmodelled)
]);
pub static CELL_TYPE: Ty = seq!(true, [Fld::req("cellSize", &en(4, true)), IEX]);
pub static LAST_VISITED_NGRAN_CELL: Ty = seq!(true, [
    Fld::req("globalCellID", &NGRAN_CGI),
    Fld::req("cellType", &CELL_TYPE),
    Fld::req("timeUEStayedInCell", &int(0, 4095)),
    Fld::opt("timeUEStayedInCellEnhancedGranularity", &int(0, 40_950)),
    Fld::opt("hOCauseValue", &CAUSE),
    IEX
]);
pub static LAST_VISITED_CELL_INFO: Ty = choice!([
    ("nGRANCell", LAST_VISITED_NGRAN_CELL),
    ("eUTRANCell", OCT),
    ("uTRANCell", OCT),
    ("gERANCell", OCT),
    ("choice-Extensions", Ty::Unmodelled)
]);
pub static LAST_VISITED_CELL_ITEM: Ty = seq!(true, [Fld::req("lastVisitedCellInformation", &LAST_VISITED_CELL_INFO), IEX]);
/// PDU Session Resource Information List of the Source to Target container (9.3.1.29; ASN.1 PDUSessionResourceInformationItem,
/// QosFlowInformationItem with DL Forwarding ENUMERATED { dl-forwarding-proposed, ... }, DRBsToQosFlowsMappingItem,
/// AssociatedQosFlowItem with qosFlowMappingIndication ENUMERATED { ul, dl, ... }).
pub static QOS_FLOW_INFORMATION_ITEM: Ty = seq!(true, [
    Fld::req("qosFlowIdentifier", &QOS_FLOW_ID),
    Fld::opt("dLForwarding", &en(1, true)),
    IEX
]);
pub static ASSOCIATED_QOS_FLOW_ITEM: Ty = seq!(true, [
    Fld::req("qosFlowIdentifier", &QOS_FLOW_ID),
    Fld::opt("qosFlowMappingIndication", &en(2, true)),
    IEX
]);
pub static DRBS_TO_QOS_FLOWS_MAPPING_ITEM: Ty = seq!(true, [
    Fld::req("dRB-ID", &DRB_ID),
    Fld::req("associatedQosFlowList", &list(1, 64, &ASSOCIATED_QOS_FLOW_ITEM)),
    IEX
]);
pub static PDU_SESSION_RESOURCE_INFORMATION_ITEM: Ty = seq!(true, [
    Fld::req("pDUSessionID", &PDU_SESSION_ID),
    Fld::req("qosFlowInformationList", &list(1, 64, &QOS_FLOW_INFORMATION_ITEM)),
    Fld::opt("dRBsToQosFlowsMappingList", &list(1, 32, &DRBS_TO_QOS_FLOWS_MAPPING_ITEM)),
    IEX
]);
pub static SRC_TO_TGT_CONTAINER: Ty = seq!(true, [
    Fld::req("rRCContainer", &OCT),
    Fld::opt("pDUSessionResourceInformationList", &list(1, 256, &PDU_SESSION_RESOURCE_INFORMATION_ITEM)),
    Fld::opt("e-RAB-InformationList", &Ty::Unmodelled),
    Fld::req("targetCell-ID", &NGRAN_CGI),
    Fld::opt("indexToRFSP", &INDEX_TO_RFSP),
    Fld::req("uEHistoryInformation", &list(1, 16, &LAST_VISITED_CELL_ITEM)),
    IEX
]);
pub static TGT_TO_SRC_CONTAINER: Ty = seq!(true, [Fld::req("rRCContainer", &OCT), IEX]);

// ---- PDUSessionResourceSetupRequestTransfer (clause 9.3.4.1), the subset a
// handover or PDU session carries; also the content of handoverRequestTransfer.
pub static NON_DYNAMIC_5QI: Ty = seq!(true, [
    Fld::req("fiveQI", &int_ext(0, 255)),
    Fld::opt("priorityLevelQos", &int_ext(1, 127)),
    Fld::opt("averagingWindow", &int_ext(0, 4095)),
    Fld::opt("maximumDataBurstVolume", &int_ext(0, 4095)),
    IEX
]);
pub static QOS_CHARACTERISTICS: Ty = choice!([
    ("nonDynamic5QI", NON_DYNAMIC_5QI),
    ("dynamic5QI", Ty::Unmodelled),
    ("choice-Extensions", Ty::Unmodelled)
]);
pub static ARP: Ty = seq!(true, [
    Fld::req("priorityLevelARP", &int(1, 15)),
    Fld::req("pre-emptionCapability", &en(2, true)),
    Fld::req("pre-emptionVulnerability", &en(2, true)),
    IEX
]);
pub static QOS_FLOW_PARAMS: Ty = seq!(true, [
    Fld::req("qosCharacteristics", &QOS_CHARACTERISTICS),
    Fld::req("allocationAndRetentionPriority", &ARP),
    Fld::opt("gBR-QosInformation", &Ty::Unmodelled),
    Fld::opt("reflectiveQosAttribute", &en(1, true)),
    Fld::opt("additionalQosFlowInformation", &en(1, true)),
    IEX
]);
pub static QOS_FLOW_SETUP_ITEM: Ty = seq!(true, [
    Fld::req("qosFlowIdentifier", &QOS_FLOW_ID),
    Fld::req("qosFlowLevelQosParameters", &QOS_FLOW_PARAMS),
    Fld::opt("e-RAB-ID", &int_ext(0, 15)),
    IEX
]);
pub static PDU_SESSION_TYPE: Ty = en(5, true);
/// Data Forwarding Not Possible (9.3.1.63): ENUMERATED { data-forwarding-not-possible, ... }.
pub static DATA_FORWARDING_NOT_POSSIBLE: Ty = en(1, true);
pub static SETUP_REQ_TRANSFER_IES: &[IeDef] = &[
    ie!(ID_UL_NGU_UP_TNL_INFORMATION, "UL-NGU-UP-TNLInformation", Reject, Mandatory, UP_TL_INFO),
    ie!(ID_DATA_FORWARDING_NOT_POSSIBLE, "DataForwardingNotPossible", Reject, Optional, DATA_FORWARDING_NOT_POSSIBLE),
    ie!(ID_PDU_SESSION_TYPE, "PDUSessionType", Reject, Mandatory, PDU_SESSION_TYPE),
    ie!(ID_SECURITY_INDICATION, "SecurityIndication", Reject, Optional, SECURITY_INDICATION),
    ie!(ID_QOS_FLOW_SETUP_REQUEST_LIST, "QosFlowSetupRequestList", Reject, Mandatory, list(1, 64, &QOS_FLOW_SETUP_ITEM)),
];
pub static TR_SETUP_REQUEST: Ty = seq!(true, [Fld::req("protocolIEs", &Ty::Ies(SETUP_REQ_TRANSFER_IES))]);

// ---- PDU Session Resource Modify Request / Response Transfer (9.3.4.3 / 9.3.4.4): PDU Session Aggregate Maximum Bit Rate,
// QoS Flow Add or Modify Request List, QoS Flow to Release List; QoS Flow Add or Modify Response List, QoS Flow Failed to Add
// or Modify List. UL NG-U UP TNL Modify List, Network Instance and the redundancy / MBS IEs are not modelled.
pub static PDU_SESSION_AMBR: Ty = seq!(true, [
    Fld::req("pDUSessionAggregateMaximumBitRateDL", &BIT_RATE),
    Fld::req("pDUSessionAggregateMaximumBitRateUL", &BIT_RATE),
    IEX
]);
pub static QOS_FLOW_ADD_OR_MODIFY_REQUEST_ITEM: Ty = seq!(true, [
    Fld::req("qosFlowIdentifier", &QOS_FLOW_ID),
    Fld::opt("qosFlowLevelQosParameters", &QOS_FLOW_PARAMS),
    Fld::opt("e-RAB-ID", &int_ext(0, 15)),
    IEX
]);
pub static MOD_REQ_TRANSFER_IES: &[IeDef] = &[
    ie!(ID_PDU_SESSION_AGGREGATE_MAXIMUM_BIT_RATE, "PDUSessionAggregateMaximumBitRate", Reject, Optional, PDU_SESSION_AMBR),
    ie!(ID_QOS_FLOW_ADD_OR_MODIFY_REQUEST_LIST, "QosFlowAddOrModifyRequestList", Reject, Optional, list(1, 64, &QOS_FLOW_ADD_OR_MODIFY_REQUEST_ITEM)),
    ie!(ID_QOS_FLOW_TO_RELEASE_LIST, "QosFlowToReleaseList", Reject, Optional, list(1, 64, &QOS_FLOW_WITH_CAUSE_ITEM)),
];
pub static TR_MOD_REQUEST: Ty = seq!(true, [Fld::req("protocolIEs", &Ty::Ies(MOD_REQ_TRANSFER_IES))]);
pub static TR_MOD_RESPONSE: Ty = seq!(true, [
    Fld::opt("dL-NGU-UP-TNLInformation", &UP_TL_INFO),
    Fld::opt("uL-NGU-UP-TNLInformation", &UP_TL_INFO),
    Fld::opt("qosFlowAddOrModifyResponseList", &list(1, 64, &QOS_FLOW_ACCEPTED_ITEM)),
    Fld::opt("additionalDLQosFlowPerTNLInformation", &Ty::Unmodelled),
    Fld::opt("qosFlowFailedToAddOrModifyList", &list(1, 64, &QOS_FLOW_WITH_CAUSE_ITEM)),
    IEX
]);

// ------------------------------------------------------------- WP-NTN08: NTN information elements
// TS 38.413 V19.4.0 9.3.1.125 RAT Information, 9.3.1.126 Extended RAT Restriction Information, 9.3.3.53 NR NTN TAI Information.
// `unlicensed`, `nb-IoT` are root values; `nR-LEO`, `nR-MEO`, `nR-GEO`, `nR-OTHERSAT` are extension additions (indices 2..5).
pub static RAT_INFORMATION: Ty = en(2, true);
pub static TAC_LIST_IN_NR_NTN: Ty = list(1, 12, &TAC);
pub static NR_NTN_TAI_INFORMATION: Ty = seq!(true, [
    Fld::req("servingPLMN", &PLMN_ID),
    Fld::req("tACListInNRNTN", &TAC_LIST_IN_NR_NTN),
    Fld::opt("uELocationDerivedTACInNRNTN", &TAC),
    IEX
]);
/// `BIT STRING (SIZE(8, ...))`: the root size only (the extended 16-bit primary restriction is not modelled: TBD).
pub static RAT_RESTRICTION_INFORMATION: Ty = Ty::Bits { lo: 8, hi: 8, ext: true };
pub static EXTENDED_RAT_RESTRICTION_INFORMATION: Ty = seq!(true, [
    Fld::req("primaryRATRestriction", &Ty::Bits { lo: 8, hi: 8, ext: true }),
    Fld::req("secondaryRATRestriction", &Ty::Bits { lo: 8, hi: 8, ext: true }),
    IEX
]);

/// One row of an `...-ExtIEs NGAP-PROTOCOL-EXTENSION` set that this crate encodes (checked against the ASN.1 by
/// `tools/ref/check_ngap_schema.py`): container type name, `id`, criticality and the extension value type.
pub struct ExtIeDef {
    pub container: &'static str,
    pub id: u16,
    pub name: &'static str,
    pub crit: Crit,
    pub ty: &'static Ty,
}

pub static NTN_EXT_IES: &[ExtIeDef] = &[
    ExtIeDef { container: "SupportedTAItem", id: ID_RAT_INFORMATION, name: "RAT-Information", crit: Crit::Reject, ty: &RAT_INFORMATION },
    ExtIeDef { container: "UserLocationInformationNR", id: ID_NRNTNTAI_INFORMATION, name: "NRNTNTAIInformation", crit: Crit::Ignore, ty: &NR_NTN_TAI_INFORMATION },
    ExtIeDef {
        container: "RATRestrictions-Item",
        id: ID_EXTENDED_RAT_RESTRICTION_INFORMATION,
        name: "ExtendedRATRestrictionInformation",
        crit: Crit::Ignore,
        ty: &EXTENDED_RAT_RESTRICTION_INFORMATION,
    },
];

// Mobility Restriction List (9.3.1.85) with the RAT restrictions of the serving PLMN; forbidden/service area information
// is not modelled (Unmodelled, never encoded when absent).
pub static RAT_RESTRICTIONS_ITEM: Ty = seq!(true, [
    Fld::req("pLMNIdentity", &PLMN_ID),
    Fld::req("rATRestrictionInformation", &RAT_RESTRICTION_INFORMATION),
    IEX
]);
pub static RAT_RESTRICTIONS: Ty = list(1, 16, &RAT_RESTRICTIONS_ITEM);
pub static EQUIVALENT_PLMNS: Ty = list(1, 15, &PLMN_ID);
pub static MOBILITY_RESTRICTION_LIST: Ty = seq!(true, [
    Fld::req("servingPLMN", &PLMN_ID),
    Fld::opt("equivalentPLMNs", &EQUIVALENT_PLMNS),
    Fld::opt("rATRestrictions", &RAT_RESTRICTIONS),
    Fld::opt("forbiddenAreaInformation", &Ty::Unmodelled),
    Fld::opt("serviceAreaInformation", &Ty::Unmodelled),
    IEX
]);

/// Trace Activation (TS 38.413 V19.4.0 ASN.1 TraceActivation): NG-RAN Trace ID OCTET STRING (SIZE(8)), Interfaces To Trace
/// BIT STRING (SIZE(8)), Trace Depth ENUMERATED (6 root values, extensible), Trace Collection Entity IP Address
/// (TransportLayerAddress). MDT Configuration / TCE URI extensions are not modelled.
pub static TRACE_ACTIVATION: Ty = seq!(true, [
    Fld::req("nGRANTraceID", &octets(8, 8)),
    Fld::req("interfacesToTrace", &bits(8, 8)),
    Fld::req("traceDepth", &en(6, true)),
    Fld::req("traceCollectionEntityIPAddress", &Ty::Bits { lo: 1, hi: 160, ext: true }),
    IEX
]);
/// Location Reporting Request Type (9.3.1.65): Event Type ENUMERATED (6 root values, extensible), Report Area ENUMERATED
/// { cell, ... }, Area Of Interest List (not modelled), Location Reporting Reference ID to be Cancelled INTEGER (1..64, ...).
pub static LOCATION_REPORTING_REQUEST_TYPE: Ty = seq!(true, [
    Fld::req("eventType", &en(6, true)),
    Fld::req("reportArea", &en(1, true)),
    Fld::opt("areaOfInterestList", &Ty::Unmodelled),
    Fld::opt("locationReportingReferenceIDToBeCancelled", &int_ext(1, 64)),
    IEX
]);
