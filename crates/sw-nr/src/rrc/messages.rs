//! RRC messages (TS 38.331 6.2.1/6.2.2): CCCH, DCCH, PCCH, BCCH-BCH
//! wrappers and the message/IE sequences they carry.
//!
//! `nonCriticalExtension` chains are transcribed through the release that
//! the supported procedures need; deeper content is `Ty::Unsupported`
//! (explicit error, never silently dropped).

use super::engine::*;
use super::ies_cell::*;
use super::ies_common::*;
use super::ies_meas::*;
#[allow(unused_imports)]
use crate::prelude::*;

pub static EMPTY: Ty = Ty::Seq(&SeqDef { ext: false, root: &[], adds: &[] });
pub static UNSUP: Ty = Ty::Unsupported;

macro_rules! crit_ext {
    ($n:ident, $alt:literal, $ies:expr) => {
        choice!($n { ($alt, $ies), ("criticalExtensionsFuture", &EMPTY) });
    };
}

// ---- shared IEs ----
seq!(UE_MEASUREMENTS_AVAILABLE_R16 ext {
    o("logMeasAvailable-r16", &ENUM_TRUE), o("logMeasAvailableBT-r16", &ENUM_TRUE),
    o("logMeasAvailableWLAN-r16", &ENUM_TRUE), o("connEstFailInfoAvailable-r16", &ENUM_TRUE), o("rlf-InfoAvailable-r16", &ENUM_TRUE)
});

int!(UPLINK_DC_LOCATION, 0, 3301);
seq!(UL_TX_DC_BWP { r("bwp-Id", &BWP_ID), r("shift7dot5kHz", &BOOL), r("txDirectCurrentLocation", &UPLINK_DC_LOCATION) });
list!(UL_TX_DC_BWP_LIST, 1, 4, &UL_TX_DC_BWP);
seq!(UL_TX_DC_CELL ext { r("servCellIndex", &SERV_CELL_INDEX), r("uplinkDirectCurrentBWP", &UL_TX_DC_BWP_LIST) });
list!(UL_TX_DC_LIST, 1, 32, &UL_TX_DC_CELL);

// ---- CCCH ----
seq!(RRC_SETUP_REQUEST_IES { r("ue-Identity", &INITIAL_UE_IDENTITY), r("establishmentCause", &ESTABLISHMENT_CAUSE), r("spare", &SPARE1) });
seq!(RRC_SETUP_REQUEST { r("rrcSetupRequest", &RRC_SETUP_REQUEST_IES) });
seq!(RRC_RESUME_REQUEST_IES { r("resumeIdentity", &SHORT_I_RNTI), r("resumeMAC-I", &SHORT_MAC_I), r("resumeCause", &RESUME_CAUSE), r("spare", &SPARE1) });
seq!(RRC_RESUME_REQUEST { r("rrcResumeRequest", &RRC_RESUME_REQUEST_IES) });
seq!(RRC_RESUME_REQUEST1_IES { r("resumeIdentity", &I_RNTI), r("resumeMAC-I", &SHORT_MAC_I), r("resumeCause", &RESUME_CAUSE), r("spare", &SPARE1) });
seq!(RRC_RESUME_REQUEST1 { r("rrcResumeRequest1", &RRC_RESUME_REQUEST1_IES) });
seq!(RRC_REESTABLISHMENT_REQUEST_IES { r("ue-Identity", &REESTAB_UE_IDENTITY), r("reestablishmentCause", &REESTABLISHMENT_CAUSE), r("spare", &SPARE1) });
seq!(RRC_REESTABLISHMENT_REQUEST { r("rrcReestablishmentRequest", &RRC_REESTABLISHMENT_REQUEST_IES) });
bits!(REQUESTED_SI_LIST, 32);
bits!(SPARE12, 12);
seq!(RRC_SYSTEM_INFO_REQUEST_IES { r("requested-SI-List", &REQUESTED_SI_LIST), r("spare", &SPARE12) });
choice!(CRIT_EXT_FUTURE_R16 { ("rrcPosSystemInfoRequest-r16", &UNSUP), ("criticalExtensionsFuture", &EMPTY) });
choice!(RRC_SYSTEM_INFO_REQUEST_CE { ("rrcSystemInfoRequest", &RRC_SYSTEM_INFO_REQUEST_IES), ("criticalExtensionsFuture-r16", &CRIT_EXT_FUTURE_R16) });
seq!(RRC_SYSTEM_INFO_REQUEST { r("criticalExtensions", &RRC_SYSTEM_INFO_REQUEST_CE) });

choice!(UL_CCCH_C1 {
    ("rrcSetupRequest", &RRC_SETUP_REQUEST), ("rrcResumeRequest", &RRC_RESUME_REQUEST),
    ("rrcReestablishmentRequest", &RRC_REESTABLISHMENT_REQUEST), ("rrcSystemInfoRequest", &RRC_SYSTEM_INFO_REQUEST)
});
choice!(UL_CCCH_MESSAGE_TYPE { ("c1", &UL_CCCH_C1), ("messageClassExtension", &UNSUP) });
seq!(UL_CCCH_MESSAGE { r("message", &UL_CCCH_MESSAGE_TYPE) });
choice!(UL_CCCH1_C1 { ("rrcResumeRequest1", &RRC_RESUME_REQUEST1), ("spare3", &NULL), ("spare2", &NULL), ("spare1", &NULL) });
choice!(UL_CCCH1_MESSAGE_TYPE { ("c1", &UL_CCCH1_C1), ("messageClassExtension", &UNSUP) });
seq!(UL_CCCH1_MESSAGE { r("message", &UL_CCCH1_MESSAGE_TYPE) });

seq!(RRC_REJECT_IES { o("waitTime", &REJECT_WAIT_TIME), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &EMPTY) });
crit_ext!(RRC_REJECT_CE, "rrcReject", &RRC_REJECT_IES);
seq!(RRC_REJECT { r("criticalExtensions", &RRC_REJECT_CE) });
seq!(RRC_SETUP_IES {
    r("radioBearerConfig", &RADIO_BEARER_CONFIG), r("masterCellGroup", &CELL_GROUP_CONFIG_CONTAINER),
    o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &EMPTY)
});
pub static CELL_GROUP_CONFIG_CONTAINER: Ty = Ty::Contain(&CELL_GROUP_CONFIG);
crit_ext!(RRC_SETUP_CE, "rrcSetup", &RRC_SETUP_IES);
seq!(RRC_SETUP { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &RRC_SETUP_CE) });
choice!(DL_CCCH_C1 { ("rrcReject", &RRC_REJECT), ("rrcSetup", &RRC_SETUP), ("spare2", &NULL), ("spare1", &NULL) });
choice!(DL_CCCH_MESSAGE_TYPE { ("c1", &DL_CCCH_C1), ("messageClassExtension", &UNSUP) });
seq!(DL_CCCH_MESSAGE { r("message", &DL_CCCH_MESSAGE_TYPE) });

// ---- RRCReconfiguration (+ non-critical chain) ----
en!(MASTER_KEY_UPDATE_KSET_CHANGE, ["true"]);
seq!(MASTER_KEY_UPDATE ext {
    r("keySetChangeIndicator", &BOOL), r("nextHopChainingCount", &NEXT_HOP_CHAINING_COUNT), o("nas-Container", &OCTETS)
});
list!(DEDICATED_NAS_LIST, 1, 29, &DEDICATED_NAS);
pub static CONTAIN_SIB1: Ty = Ty::Octets(UNBOUNDED);
seq!(RRC_RECONF_V1560 {
    o("mrdc-SecondaryCellGroupConfig", &UNSUP), o("radioBearerConfig2", &RADIO_BEARER_CONFIG_CONTAINER),
    o("sk-Counter", &SK_COUNTER), o("nonCriticalExtension", &UNSUP)
});
seq!(RRC_RECONF_V1540 { o("otherConfig-v1540", &UNSUP), o("nonCriticalExtension", &RRC_RECONF_V1560) });
seq!(RRC_RECONF_V1530 {
    o("masterCellGroup", &CELL_GROUP_CONFIG_CONTAINER), o("fullConfig", &ENUM_TRUE), o("dedicatedNAS-MessageList", &DEDICATED_NAS_LIST),
    o("masterKeyUpdate", &MASTER_KEY_UPDATE), o("dedicatedSIB1-Delivery", &super::sibs::SIB1_CONTAINER), o("dedicatedSystemInformationDelivery", &OCTETS),
    o("otherConfig", &UNSUP), o("nonCriticalExtension", &RRC_RECONF_V1540)
});
seq!(RRC_RECONF_IES {
    o("radioBearerConfig", &RADIO_BEARER_CONFIG), o("secondaryCellGroup", &CELL_GROUP_CONFIG_CONTAINER), o("measConfig", &MEAS_CONFIG),
    o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &RRC_RECONF_V1530)
});
crit_ext!(RRC_RECONF_CE, "rrcReconfiguration", &RRC_RECONF_IES);
seq!(RRC_RECONFIGURATION { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &RRC_RECONF_CE) });

// ---- RRCRelease ----
en!(DEPRIORITISATION_TYPE, ["frequency", "nr"]);
en!(DEPRIORITISATION_TIMER, ["min5", "min10", "min15", "min30"]);
seq!(DEPRIORITISATION_REQ { r("deprioritisationType", &DEPRIORITISATION_TYPE), r("deprioritisationTimer", &DEPRIORITISATION_TIMER) });
en!(CN_TYPE, ["epc", "fiveGC"]);
seq!(REDIRECTED_CARRIER_EUTRA { r("eutraFrequency", &ARFCN_EUTRA), o("cnType", &CN_TYPE) });
seq!(CARRIER_INFO_NR ext { r("carrierFreq", &ARFCN_NR), r("ssbSubcarrierSpacing", &SUBCARRIER_SPACING), o("smtc", &SSB_MTC) });
choice!(REDIRECTED_CARRIER_INFO ext { ("nr", &CARRIER_INFO_NR), ("eutra", &REDIRECTED_CARRIER_EUTRA) } adds { });
int!(CELL_RESELECTION_PRIORITY, 0, 7);
en!(CELL_RESELECTION_SUB_PRIORITY, ["oDot2", "oDot4", "oDot6", "oDot8"]);
seq!(FREQ_PRIORITY_EUTRA { r("carrierFreq", &ARFCN_EUTRA), r("cellReselectionPriority", &CELL_RESELECTION_PRIORITY), o("cellReselectionSubPriority", &CELL_RESELECTION_SUB_PRIORITY) });
seq!(FREQ_PRIORITY_NR { r("carrierFreq", &ARFCN_NR), r("cellReselectionPriority", &CELL_RESELECTION_PRIORITY), o("cellReselectionSubPriority", &CELL_RESELECTION_SUB_PRIORITY) });
list!(FREQ_PRIORITY_LIST_EUTRA, 1, 8, &FREQ_PRIORITY_EUTRA);
list!(FREQ_PRIORITY_LIST_NR, 1, 8, &FREQ_PRIORITY_NR);
en!(T320, ["min5", "min10", "min20", "min30", "min60", "min120", "min180", "spare1"]);
seq!(CELL_RESELECTION_PRIORITIES ext {
    o("freqPriorityListEUTRA", &FREQ_PRIORITY_LIST_EUTRA), o("freqPriorityListNR", &FREQ_PRIORITY_LIST_NR), o("t320", &T320)
});
en!(PAGING_CYCLE, ["rf32", "rf64", "rf128", "rf256"]);
en!(PERIODIC_RNAU_TIMER, ["min5", "min10", "min20", "min30", "min60", "min120", "min360", "min720"]);
list!(RAN_AREA_CELLS, 1, 32, &CELL_IDENTITY);
list!(PLMN_IDENTITY_LIST_RAN, 1, 8, &PLMN_RAN_AREA_CELL);
seq!(PLMN_RAN_AREA_CELL { o("plmn-Identity", &PLMN_IDENTITY), r("ran-AreaCells", &RAN_AREA_CELLS) });
int!(RAN_AREA_CODE, 0, 255);
list!(RAN_AREA_CODE_LIST, 1, 32, &RAN_AREA_CODE);
seq!(RAN_AREA_CONFIG { r("trackingAreaCode", &TRACKING_AREA_CODE), o("ran-AreaCodeList", &RAN_AREA_CODE_LIST) });
list!(RAN_AREA_CONFIG_LIST, 1, 16, &RAN_AREA_CONFIG);
seq!(PLMN_RAN_AREA_CONFIG { o("plmn-Identity", &PLMN_IDENTITY), r("ran-Area", &RAN_AREA_CONFIG_LIST) });
list!(PLMN_RAN_AREA_CONFIG_LIST, 1, 8, &PLMN_RAN_AREA_CONFIG);
choice!(RAN_NOTIFICATION_AREA_INFO ext { ("cellList", &PLMN_IDENTITY_LIST_RAN), ("ran-AreaConfigList", &PLMN_RAN_AREA_CONFIG_LIST) } adds { });
seq!(SUSPEND_CONFIG ext {
    r("fullI-RNTI", &I_RNTI), r("shortI-RNTI", &SHORT_I_RNTI), r("ran-PagingCycle", &PAGING_CYCLE),
    o("ran-NotificationAreaInfo", &RAN_NOTIFICATION_AREA_INFO), o("t380", &PERIODIC_RNAU_TIMER),
    r("nextHopChainingCount", &NEXT_HOP_CHAINING_COUNT)
} adds {
    grp(&[o("sl-UEIdentityRemote-r17", &RNTI_VALUE), o("sdt-Config-r17", &UNSUP), o("srs-PosRRC-Inactive-r17", &UNSUP), o("ran-ExtendedPagingCycle-r17", &UNSUP)])
});
seq!(RRC_RELEASE_V1540 { o("waitTime", &REJECT_WAIT_TIME), o("nonCriticalExtension", &UNSUP) });
seq!(RRC_RELEASE_IES {
    o("redirectedCarrierInfo", &REDIRECTED_CARRIER_INFO), o("cellReselectionPriorities", &CELL_RESELECTION_PRIORITIES),
    o("suspendConfig", &SUSPEND_CONFIG), o("deprioritisationReq", &DEPRIORITISATION_REQ), o("lateNonCriticalExtension", &OCTETS),
    o("nonCriticalExtension", &RRC_RELEASE_V1540)
});
crit_ext!(RRC_RELEASE_CE, "rrcRelease", &RRC_RELEASE_IES);
seq!(RRC_RELEASE { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &RRC_RELEASE_CE) });

// ---- Reestablishment / Resume ----
seq!(RRC_REESTABLISHMENT_IES { r("nextHopChainingCount", &NEXT_HOP_CHAINING_COUNT), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &EMPTY) });
crit_ext!(RRC_REESTABLISHMENT_CE, "rrcReestablishment", &RRC_REESTABLISHMENT_IES);
seq!(RRC_REESTABLISHMENT { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &RRC_REESTABLISHMENT_CE) });
seq!(RRC_REESTABLISHMENT_COMPLETE_V1610 { o("ue-MeasurementsAvailable-r16", &UE_MEASUREMENTS_AVAILABLE_R16), o("nonCriticalExtension", &EMPTY) });
seq!(RRC_REESTABLISHMENT_COMPLETE_IES { o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &RRC_REESTABLISHMENT_COMPLETE_V1610) });
crit_ext!(RRC_REESTABLISHMENT_COMPLETE_CE, "rrcReestablishmentComplete", &RRC_REESTABLISHMENT_COMPLETE_IES);
seq!(RRC_REESTABLISHMENT_COMPLETE { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &RRC_REESTABLISHMENT_COMPLETE_CE) });
seq!(RRC_RESUME_V1560 { o("radioBearerConfig2", &RADIO_BEARER_CONFIG_CONTAINER), o("sk-Counter", &SK_COUNTER), o("nonCriticalExtension", &UNSUP) });
seq!(RRC_RESUME_IES {
    o("radioBearerConfig", &RADIO_BEARER_CONFIG), o("masterCellGroup", &CELL_GROUP_CONFIG_CONTAINER), o("measConfig", &MEAS_CONFIG),
    o("fullConfig", &ENUM_TRUE), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &RRC_RESUME_V1560)
});
crit_ext!(RRC_RESUME_CE, "rrcResume", &RRC_RESUME_IES);
seq!(RRC_RESUME { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &RRC_RESUME_CE) });
seq!(RRC_RESUME_COMPLETE_V1610 { o("idleMeasAvailable-r16", &ENUM_TRUE), o("measResultIdleEUTRA-r16", &UNSUP), o("measResultIdleNR-r16", &UNSUP), o("scg-Response-r16", &UNSUP),
    o("ue-MeasurementsAvailable-r16", &UE_MEASUREMENTS_AVAILABLE_R16), o("mobilityHistoryAvail-r16", &ENUM_TRUE), o("mobilityState-r16", &UNSUP),
    o("needForGapsInfoNR-r16", &UNSUP), o("nonCriticalExtension", &UNSUP) });
seq!(RRC_RESUME_COMPLETE_IES {
    o("dedicatedNAS-Message", &DEDICATED_NAS), o("selectedPLMN-Identity", &SELECTED_PLMN), o("uplinkTxDirectCurrentList", &UL_TX_DC_LIST),
    o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &UNSUP)
});
crit_ext!(RRC_RESUME_COMPLETE_CE, "rrcResumeComplete", &RRC_RESUME_COMPLETE_IES);
seq!(RRC_RESUME_COMPLETE { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &RRC_RESUME_COMPLETE_CE) });

// ---- RRCReconfigurationComplete ----
choice!(SCG_RESPONSE { ("nr-SCG-Response", &OCTETS), ("eutra-SCG-Response", &OCTETS) });
seq!(RRC_RECONF_COMPLETE_V1610 { o("ue-MeasurementsAvailable-r16", &UE_MEASUREMENTS_AVAILABLE_R16), o("nonCriticalExtension", &UNSUP) });
seq!(RRC_RECONF_COMPLETE_V1560 { o("scg-Response", &SCG_RESPONSE), o("nonCriticalExtension", &RRC_RECONF_COMPLETE_V1610) });
seq!(RRC_RECONF_COMPLETE_V1530 { o("uplinkTxDirectCurrentList", &UL_TX_DC_LIST), o("nonCriticalExtension", &RRC_RECONF_COMPLETE_V1560) });
seq!(RRC_RECONF_COMPLETE_IES { o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &RRC_RECONF_COMPLETE_V1530) });
crit_ext!(RRC_RECONF_COMPLETE_CE, "rrcReconfigurationComplete", &RRC_RECONF_COMPLETE_IES);
seq!(RRC_RECONFIGURATION_COMPLETE { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &RRC_RECONF_COMPLETE_CE) });

// ---- RRCSetupComplete ----
seq!(AMF_IDENTIFIER_WRAP { o("plmn-Identity", &PLMN_IDENTITY), r("amf-Identifier", &AMF_IDENTIFIER) });
bits!(AMF_IDENTIFIER, 24);
en!(GUAMI_TYPE, ["native", "mapped"]);
choice!(S_NSSAI { ("sst", &BITS8), ("sst-SD", &BITS32) });
bits!(BITS8, 8);
bits!(BITS32, 32);
list!(S_NSSAI_LIST, 1, 8, &S_NSSAI);
bits!(NG_5G_S_TMSI_PART2, 9);
choice!(NG_5G_S_TMSI_VALUE { ("ng-5G-S-TMSI", &NG_5G_S_TMSI), ("ng-5G-S-TMSI-Part2", &NG_5G_S_TMSI_PART2) });
en!(MOBILITY_STATE_R16, ["normal", "medium", "high", "spare"]);
seq!(RRC_SETUP_COMPLETE_V1610 {
    o("iab-NodeIndication-r16", &ENUM_TRUE), o("idleMeasAvailable-r16", &ENUM_TRUE), o("ue-MeasurementsAvailable-r16", &UE_MEASUREMENTS_AVAILABLE_R16),
    o("mobilityHistoryAvail-r16", &ENUM_TRUE), o("mobilityState-r16", &MOBILITY_STATE_R16), o("nonCriticalExtension", &UNSUP)
});
seq!(RRC_SETUP_COMPLETE_IES {
    r("selectedPLMN-Identity", &SELECTED_PLMN), o("registeredAMF", &AMF_IDENTIFIER_WRAP), o("guami-Type", &GUAMI_TYPE),
    o("s-NSSAI-List", &S_NSSAI_LIST), r("dedicatedNAS-Message", &DEDICATED_NAS), o("ng-5G-S-TMSI-Value", &NG_5G_S_TMSI_VALUE),
    o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &RRC_SETUP_COMPLETE_V1610)
});
crit_ext!(RRC_SETUP_COMPLETE_CE, "rrcSetupComplete", &RRC_SETUP_COMPLETE_IES);
seq!(RRC_SETUP_COMPLETE { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &RRC_SETUP_COMPLETE_CE) });

// ---- Security mode ----
seq!(SECURITY_CONFIG_SMC ext { r("securityAlgorithmConfig", &SECURITY_ALGORITHM_CONFIG) });
seq!(SECURITY_MODE_COMMAND_IES { r("securityConfigSMC", &SECURITY_CONFIG_SMC), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &EMPTY) });
crit_ext!(SECURITY_MODE_COMMAND_CE, "securityModeCommand", &SECURITY_MODE_COMMAND_IES);
seq!(SECURITY_MODE_COMMAND { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &SECURITY_MODE_COMMAND_CE) });
seq!(SECURITY_MODE_COMPLETE_IES { o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &EMPTY) });
crit_ext!(SECURITY_MODE_COMPLETE_CE, "securityModeComplete", &SECURITY_MODE_COMPLETE_IES);
seq!(SECURITY_MODE_COMPLETE { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &SECURITY_MODE_COMPLETE_CE) });
crit_ext!(SECURITY_MODE_FAILURE_CE, "securityModeFailure", &SECURITY_MODE_COMPLETE_IES);
seq!(SECURITY_MODE_FAILURE { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &SECURITY_MODE_FAILURE_CE) });

// ---- Information transfer ----
seq!(REFERENCE_TIME_R16 { r("refDays-r16", &REF_DAYS), r("refSeconds-r16", &REF_SECONDS), r("refMilliSeconds-r16", &REF_MS), r("refTenNanoSeconds-r16", &REF_TEN_NS) });
int!(REF_DAYS, 0, 72999);
int!(REF_SECONDS, 0, 86399);
int!(REF_MS, 0, 999);
int!(REF_TEN_NS, 0, 99);
int!(TIME_UNCERTAINTY, 0, 32767);
int!(REFERENCE_SFN, 0, 1023);
en!(TIME_INFO_TYPE, ["localClock"]);
seq!(REFERENCE_TIME_INFO_R16 ext {
    r("time", &REFERENCE_TIME_R16), o("uncertainty", &TIME_UNCERTAINTY), o("timeInfoType", &TIME_INFO_TYPE), o("referenceSFN", &REFERENCE_SFN)
});
seq!(DL_INFO_TRANSFER_V1610 { o("referenceTimeInfo-r16", &REFERENCE_TIME_INFO_R16), o("nonCriticalExtension", &UNSUP) });
seq!(DL_INFO_TRANSFER_IES { o("dedicatedNAS-Message", &DEDICATED_NAS), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &DL_INFO_TRANSFER_V1610) });
crit_ext!(DL_INFO_TRANSFER_CE, "dlInformationTransfer", &DL_INFO_TRANSFER_IES);
seq!(DL_INFORMATION_TRANSFER { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &DL_INFO_TRANSFER_CE) });
seq!(UL_INFO_TRANSFER_V1700 { o("dedicatedInfoF1c-r17", &OCTETS), o("nonCriticalExtension", &EMPTY) });
seq!(UL_INFO_TRANSFER_IES { o("dedicatedNAS-Message", &DEDICATED_NAS), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &UL_INFO_TRANSFER_V1700) });
crit_ext!(UL_INFO_TRANSFER_CE, "ulInformationTransfer", &UL_INFO_TRANSFER_IES);
seq!(UL_INFORMATION_TRANSFER { r("criticalExtensions", &UL_INFO_TRANSFER_CE) });

// ---- UE capability transfer ----
en!(RAT_TYPE, ["nr", "eutra-nr", "eutra", "spare1"], ext []);
int!(FREQ_BAND_INDICATOR_NR, 1, 1024);
int!(FREQ_BAND_INDICATOR_EUTRA, 1, 256);
en!(CA_BANDWIDTH_CLASS_EUTRA, ["a", "b", "c", "d", "e", "f"], ext []);
en!(AGGREGATED_BANDWIDTH, ["mhz50", "mhz100", "mhz150", "mhz200", "mhz250", "mhz300", "mhz350", "mhz400", "mhz450", "mhz500", "mhz550", "mhz600", "mhz650", "mhz700", "mhz750", "mhz800"]);
int!(MAX_CARRIERS_REQUESTED, 1, 32);
seq!(FREQ_BAND_INFORMATION_EUTRA {
    r("bandEUTRA", &FREQ_BAND_INDICATOR_EUTRA), o("ca-BandwidthClassDL-EUTRA", &CA_BANDWIDTH_CLASS_EUTRA), o("ca-BandwidthClassUL-EUTRA", &CA_BANDWIDTH_CLASS_EUTRA)
});
seq!(FREQ_BAND_INFORMATION_NR {
    r("bandNR", &FREQ_BAND_INDICATOR_NR), o("maxBandwidthRequestedDL", &AGGREGATED_BANDWIDTH), o("maxBandwidthRequestedUL", &AGGREGATED_BANDWIDTH),
    o("maxCarriersRequestedDL", &MAX_CARRIERS_REQUESTED), o("maxCarriersRequestedUL", &MAX_CARRIERS_REQUESTED)
});
choice!(FREQ_BAND_INFORMATION { ("bandInformationEUTRA", &FREQ_BAND_INFORMATION_EUTRA), ("bandInformationNR", &FREQ_BAND_INFORMATION_NR) });
list!(FREQ_BAND_LIST, 1, 1280, &FREQ_BAND_INFORMATION); // maxBandsMRDC = 1280 (TS 38.331 V19.4.0 Annex A); WP-03 had 1024
seq!(UE_CAPABILITY_REQUEST_FILTER_NR_V1540 { o("srs-SwitchingTimeRequest", &ENUM_TRUE), o("nonCriticalExtension", &EMPTY) });
seq!(UE_CAPABILITY_REQUEST_FILTER_NR { o("frequencyBandListFilter", &FREQ_BAND_LIST), o("nonCriticalExtension", &UE_CAPABILITY_REQUEST_FILTER_NR_V1540) });
pub static UE_CAPABILITY_REQUEST_FILTER_NR_CONTAINER: Ty = Ty::Contain(&UE_CAPABILITY_REQUEST_FILTER_NR);
seq!(UE_CAPABILITY_RAT_REQUEST ext { r("rat-Type", &RAT_TYPE), o("capabilityRequestFilter", &UE_CAPABILITY_REQUEST_FILTER_NR_CONTAINER) });
list!(UE_CAPABILITY_RAT_REQUEST_LIST, 1, 8, &UE_CAPABILITY_RAT_REQUEST);
seq!(MRDC_REQUEST { o("omitEN-DC", &BOOL), o("includeNR-DC", &BOOL), o("includeNE-DC", &BOOL) });
seq!(UE_CAPABILITY_REQUEST_FILTER_COMMON ext { o("mrdc-Request", &MRDC_REQUEST) });
seq!(UE_CAPABILITY_ENQUIRY_V1560 { o("capabilityRequestFilterCommon", &UE_CAPABILITY_REQUEST_FILTER_COMMON), o("nonCriticalExtension", &UNSUP) });
pub static UE_CAPABILITY_ENQUIRY_V1560_CONTAINER: Ty = Ty::Contain(&UE_CAPABILITY_ENQUIRY_V1560);
seq!(UE_CAPABILITY_ENQUIRY_IES { r("ue-CapabilityRAT-RequestList", &UE_CAPABILITY_RAT_REQUEST_LIST), o("lateNonCriticalExtension", &OCTETS), o("ue-CapabilityEnquiryExt", &UE_CAPABILITY_ENQUIRY_V1560_CONTAINER) });
crit_ext!(UE_CAPABILITY_ENQUIRY_CE, "ueCapabilityEnquiry", &UE_CAPABILITY_ENQUIRY_IES);
seq!(UE_CAPABILITY_ENQUIRY { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &UE_CAPABILITY_ENQUIRY_CE) });
seq!(UE_CAPABILITY_RAT_CONTAINER { r("rat-Type", &RAT_TYPE), r("ue-CapabilityRAT-Container", &OCTETS) });
list!(UE_CAPABILITY_RAT_CONTAINER_LIST, 0, 8, &UE_CAPABILITY_RAT_CONTAINER);
seq!(UE_CAPABILITY_INFORMATION_IES { o("ue-CapabilityRAT-ContainerList", &UE_CAPABILITY_RAT_CONTAINER_LIST), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &EMPTY) });
crit_ext!(UE_CAPABILITY_INFORMATION_CE, "ueCapabilityInformation", &UE_CAPABILITY_INFORMATION_IES);
seq!(UE_CAPABILITY_INFORMATION { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &UE_CAPABILITY_INFORMATION_CE) });

// ---- Counter check ----
int!(COUNT_MSB, 0, 33554431);
int!(COUNT_32, 0, 4294967295);
seq!(DRB_COUNT_MSB_INFO { r("drb-Identity", &DRB_ID), r("countMSB-Uplink", &COUNT_MSB), r("countMSB-Downlink", &COUNT_MSB) });
list!(DRB_COUNT_MSB_INFO_LIST, 1, 29, &DRB_COUNT_MSB_INFO);
seq!(COUNTER_CHECK_IES { r("drb-CountMSB-InfoList", &DRB_COUNT_MSB_INFO_LIST), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &EMPTY) });
crit_ext!(COUNTER_CHECK_CE, "counterCheck", &COUNTER_CHECK_IES);
seq!(COUNTER_CHECK { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &COUNTER_CHECK_CE) });
seq!(DRB_COUNT_INFO { r("drb-Identity", &DRB_ID), r("count-Uplink", &COUNT_32), r("count-Downlink", &COUNT_32) });
list!(DRB_COUNT_INFO_LIST, 0, 29, &DRB_COUNT_INFO);
seq!(COUNTER_CHECK_RESPONSE_IES { r("drb-CountInfoList", &DRB_COUNT_INFO_LIST), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &EMPTY) });
crit_ext!(COUNTER_CHECK_RESPONSE_CE, "counterCheckResponse", &COUNTER_CHECK_RESPONSE_IES);
seq!(COUNTER_CHECK_RESPONSE { r("rrc-TransactionIdentifier", &TRANSACTION_ID), r("criticalExtensions", &COUNTER_CHECK_RESPONSE_CE) });

// ---- Failure information, measurement report ----
en!(FAILURE_TYPE_RLC, ["rlc-failure", "spare3", "spare2", "spare1"]);
seq!(FAILURE_INFO_RLC_BEARER { r("cellGroupId", &CELL_GROUP_ID), r("logicalChannelIdentity", &LCID), r("failureType", &FAILURE_TYPE_RLC) });
seq!(FAILURE_INFORMATION_IES { o("failureInfoRLC-Bearer", &FAILURE_INFO_RLC_BEARER), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &EMPTY) });
crit_ext!(FAILURE_INFORMATION_CE, "failureInformation", &FAILURE_INFORMATION_IES);
seq!(FAILURE_INFORMATION { r("criticalExtensions", &FAILURE_INFORMATION_CE) });
seq!(MEASUREMENT_REPORT_IES { r("measResults", &MEAS_RESULTS), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &EMPTY) });
crit_ext!(MEASUREMENT_REPORT_CE, "measurementReport", &MEASUREMENT_REPORT_IES);
seq!(MEASUREMENT_REPORT { r("criticalExtensions", &MEASUREMENT_REPORT_CE) });

// ---- DCCH wrappers ----
choice!(DL_DCCH_C1 {
    ("rrcReconfiguration", &RRC_RECONFIGURATION), ("rrcResume", &RRC_RESUME), ("rrcRelease", &RRC_RELEASE),
    ("rrcReestablishment", &RRC_REESTABLISHMENT), ("securityModeCommand", &SECURITY_MODE_COMMAND),
    ("dlInformationTransfer", &DL_INFORMATION_TRANSFER), ("ueCapabilityEnquiry", &UE_CAPABILITY_ENQUIRY),
    ("counterCheck", &COUNTER_CHECK), ("mobilityFromNRCommand", &UNSUP), ("dlDedicatedMessageSegment-r16", &UNSUP),
    ("ueInformationRequest-r16", &UNSUP), ("dlInformationTransferMRDC-r16", &UNSUP),
    ("loggedMeasurementConfiguration-r16", &UNSUP), ("spare3", &NULL), ("spare2", &NULL), ("spare1", &NULL)
});
choice!(DL_DCCH_MESSAGE_TYPE { ("c1", &DL_DCCH_C1), ("messageClassExtension", &UNSUP) });
seq!(DL_DCCH_MESSAGE { r("message", &DL_DCCH_MESSAGE_TYPE) });
choice!(UL_DCCH_C1 {
    ("measurementReport", &MEASUREMENT_REPORT), ("rrcReconfigurationComplete", &RRC_RECONFIGURATION_COMPLETE),
    ("rrcSetupComplete", &RRC_SETUP_COMPLETE), ("rrcReestablishmentComplete", &RRC_REESTABLISHMENT_COMPLETE),
    ("rrcResumeComplete", &RRC_RESUME_COMPLETE), ("securityModeComplete", &SECURITY_MODE_COMPLETE),
    ("securityModeFailure", &SECURITY_MODE_FAILURE), ("ulInformationTransfer", &UL_INFORMATION_TRANSFER),
    ("locationMeasurementIndication", &UNSUP), ("ueCapabilityInformation", &UE_CAPABILITY_INFORMATION),
    ("counterCheckResponse", &COUNTER_CHECK_RESPONSE), ("ueAssistanceInformation", &UNSUP),
    ("failureInformation", &FAILURE_INFORMATION), ("ulInformationTransferMRDC", &UNSUP),
    ("scgFailureInformation", &UNSUP), ("scgFailureInformationEUTRA", &UNSUP)
});
choice!(UL_DCCH_MESSAGE_TYPE { ("c1", &UL_DCCH_C1), ("messageClassExtension", &UNSUP) });
seq!(UL_DCCH_MESSAGE { r("message", &UL_DCCH_MESSAGE_TYPE) });

// ---- PCCH ----
choice!(PAGING_UE_IDENTITY ext { ("ng-5G-S-TMSI", &NG_5G_S_TMSI), ("fullI-RNTI", &I_RNTI) } adds { });
en!(ACCESS_TYPE, ["non3GPP"]);
seq!(PAGING_RECORD ext { r("ue-Identity", &PAGING_UE_IDENTITY), o("accessType", &ACCESS_TYPE) });
list!(PAGING_RECORD_LIST, 1, 32, &PAGING_RECORD);
seq!(PAGING { o("pagingRecordList", &PAGING_RECORD_LIST), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &EMPTY) });
choice!(PCCH_C1 { ("paging", &PAGING), ("spare1", &NULL) });
choice!(PCCH_MESSAGE_TYPE { ("c1", &PCCH_C1), ("messageClassExtension", &UNSUP) });
seq!(PCCH_MESSAGE { r("message", &PCCH_MESSAGE_TYPE) });

// ---- BCCH-BCH ----
en!(SUBCARRIER_SPACING_COMMON, ["scs15or60", "scs30or120"]);
en!(DMRS_TYPE_A_POSITION, ["pos2", "pos3"]);
seq!(PDCCH_CONFIG_SIB1 { r("controlResourceSetZero", &CORESET_ZERO), r("searchSpaceZero", &SEARCH_SPACE_ZERO) });
bits!(SFN6, 6);
int!(SSB_SUBCARRIER_OFFSET, 0, 15);
en!(CELL_BARRED, ["barred", "notBarred"]);
en!(INTRA_FREQ_RESELECTION, ["allowed", "notAllowed"]);
seq!(MIB {
    r("systemFrameNumber", &SFN6), r("subCarrierSpacingCommon", &SUBCARRIER_SPACING_COMMON), r("ssb-SubcarrierOffset", &SSB_SUBCARRIER_OFFSET),
    r("dmrs-TypeA-Position", &DMRS_TYPE_A_POSITION), r("pdcch-ConfigSIB1", &PDCCH_CONFIG_SIB1), r("cellBarred", &CELL_BARRED),
    r("intraFreqReselection", &INTRA_FREQ_RESELECTION), r("spare", &SPARE1)
});
choice!(BCCH_BCH_MESSAGE_TYPE { ("mib", &MIB), ("messageClassExtension", &UNSUP) });
seq!(BCCH_BCH_MESSAGE { r("message", &BCCH_BCH_MESSAGE_TYPE) });

// ---- Inter-node RRC messages of a handover (TS 38.331 11.2.2) ----
pub static RRC_RECONFIGURATION_CONTAINER: Ty = Ty::Contain(&RRC_RECONFIGURATION);
seq!(HANDOVER_COMMAND_IES { r("handoverCommandMessage", &RRC_RECONFIGURATION_CONTAINER), o("nonCriticalExtension", &UNSUP) });
choice!(HANDOVER_COMMAND_C1 { ("handoverCommand", &HANDOVER_COMMAND_IES), ("spare3", &NULL), ("spare2", &NULL), ("spare1", &NULL) });
choice!(HANDOVER_COMMAND_CE { ("c1", &HANDOVER_COMMAND_C1), ("criticalExtensionsFuture", &EMPTY) });
seq!(HANDOVER_COMMAND { r("criticalExtensions", &HANDOVER_COMMAND_CE) });
// AS-Config (TS 38.331 V19.4.0 11.2.2): the root `rrcReconfiguration` (OCTET STRING CONTAINING RRCReconfiguration); the extension
// groups (sourceRB-SN-Config, sourceSCG-*, sdt-Config-r17, ...) are not modelled (none sent; a received one is refused).
seq!(AS_CONFIG ext { r("rrcReconfiguration", &RRC_RECONFIGURATION_CONTAINER) });
seq!(HANDOVER_PREPARATION_INFORMATION_IES {
    r("ue-CapabilityRAT-List", &UE_CAPABILITY_RAT_CONTAINER_LIST), o("sourceConfig", &AS_CONFIG), o("rrm-Config", &UNSUP),
    o("as-Context", &UNSUP), o("nonCriticalExtension", &EMPTY)
});
choice!(HANDOVER_PREPARATION_INFORMATION_C1 {
    ("handoverPreparationInformation", &HANDOVER_PREPARATION_INFORMATION_IES), ("spare3", &NULL), ("spare2", &NULL), ("spare1", &NULL)
});
choice!(HANDOVER_PREPARATION_INFORMATION_CE { ("c1", &HANDOVER_PREPARATION_INFORMATION_C1), ("criticalExtensionsFuture", &EMPTY) });
seq!(HANDOVER_PREPARATION_INFORMATION { r("criticalExtensions", &HANDOVER_PREPARATION_INFORMATION_CE) });

// ---- UE radio capability containers the gNB hands to the AMF (TS 38.331 V19.4.0 11.2.2; NGAP UE Radio Capability and UE
// Radio Capability for Paging, TS 38.413 V19.4.0 9.3.1.74 / 9.3.1.68) ----
pub static UE_CAPABILITY_RAT_CONTAINER_LIST_CONTAINER: Ty = Ty::Contain(&UE_CAPABILITY_RAT_CONTAINER_LIST);
seq!(UE_RADIO_ACCESS_CAPABILITY_INFORMATION_IES {
    r("ue-RadioAccessCapabilityInfo", &UE_CAPABILITY_RAT_CONTAINER_LIST_CONTAINER), o("nonCriticalExtension", &EMPTY)
});
choice!(UE_RADIO_ACCESS_CAPABILITY_INFORMATION_C1 {
    ("ueRadioAccessCapabilityInformation", &UE_RADIO_ACCESS_CAPABILITY_INFORMATION_IES), ("spare7", &NULL), ("spare6", &NULL),
    ("spare5", &NULL), ("spare4", &NULL), ("spare3", &NULL), ("spare2", &NULL), ("spare1", &NULL)
});
choice!(UE_RADIO_ACCESS_CAPABILITY_INFORMATION_CE { ("c1", &UE_RADIO_ACCESS_CAPABILITY_INFORMATION_C1), ("criticalExtensionsFuture", &EMPTY) });
seq!(UE_RADIO_ACCESS_CAPABILITY_INFORMATION { r("criticalExtensions", &UE_RADIO_ACCESS_CAPABILITY_INFORMATION_CE) });
int!(FREQ_BAND_INDICATOR_NR_PAGING, 1, 1024);
list!(SUPPORTED_BAND_LIST_NR_FOR_PAGING, 1, 1024, &FREQ_BAND_INDICATOR_NR_PAGING); // maxBands = 1024
seq!(UE_RADIO_PAGING_INFORMATION_V15E0_IES {
    o("dl-SchedulingOffset-PDSCH-TypeA-FDD-FR1", &ENUM_TRUE), o("dl-SchedulingOffset-PDSCH-TypeA-TDD-FR1", &ENUM_TRUE),
    o("dl-SchedulingOffset-PDSCH-TypeA-TDD-FR2", &ENUM_TRUE), o("dl-SchedulingOffset-PDSCH-TypeB-FDD-FR1", &ENUM_TRUE),
    o("dl-SchedulingOffset-PDSCH-TypeB-TDD-FR1", &ENUM_TRUE), o("dl-SchedulingOffset-PDSCH-TypeB-TDD-FR2", &ENUM_TRUE),
    o("nonCriticalExtension", &UNSUP)
});
seq!(UE_RADIO_PAGING_INFORMATION_IES {
    o("supportedBandListNRForPaging", &SUPPORTED_BAND_LIST_NR_FOR_PAGING), o("nonCriticalExtension", &UE_RADIO_PAGING_INFORMATION_V15E0_IES)
});
choice!(UE_RADIO_PAGING_INFORMATION_C1 {
    ("ueRadioPagingInformation", &UE_RADIO_PAGING_INFORMATION_IES), ("spare7", &NULL), ("spare6", &NULL), ("spare5", &NULL),
    ("spare4", &NULL), ("spare3", &NULL), ("spare2", &NULL), ("spare1", &NULL)
});
choice!(UE_RADIO_PAGING_INFORMATION_CE { ("c1", &UE_RADIO_PAGING_INFORMATION_C1), ("criticalExtensionsFuture", &EMPTY) });
seq!(UE_RADIO_PAGING_INFORMATION { r("criticalExtensions", &UE_RADIO_PAGING_INFORMATION_CE) });

/// UERadioAccessCapabilityInformation carrying one UE-CapabilityRAT-Container per (rat-Type index, container) pair (rat-Type
/// 0 = nr: an encoded UE-NR-Capability), the NGAP UE Radio Capability value (TS 38.413 V19.4.0 9.3.1.74).
pub fn encode_ue_radio_access_capability_information(containers: &[(u16, Vec<u8>)]) -> Result<Vec<u8>, UperError> {
    let list = V::List(containers.iter().map(|(t, c)| V::seq(vec![("rat-Type", V::Enum(u32::from(*t))), ("ue-CapabilityRAT-Container", V::Octets(c.clone()))])).collect());
    let ies = V::seq(vec![("ue-RadioAccessCapabilityInfo", list)]);
    let v = V::seq(vec![("criticalExtensions", V::choice("c1", V::choice("ueRadioAccessCapabilityInformation", ies)))]);
    encode(&UE_RADIO_ACCESS_CAPABILITY_INFORMATION, &v).map(|(b, _)| b)
}

/// UERadioPagingInformation with the NR bands the UE supports for paging, the NGAP UE Radio Capability for Paging of NR value
/// (TS 38.413 V19.4.0 9.3.1.68: uERadioCapabilityForPagingOfNR).
pub fn encode_ue_radio_paging_information(bands: &[u16]) -> Result<Vec<u8>, UperError> {
    let mut f = Vec::new();
    if !bands.is_empty() {
        f.push(("supportedBandListNRForPaging", V::List(bands.iter().map(|b| V::Int(i64::from(*b))).collect())));
    }
    let v = V::seq(vec![("criticalExtensions", V::choice("c1", V::choice("ueRadioPagingInformation", V::Seq(f))))]);
    encode(&UE_RADIO_PAGING_INFORMATION, &v).map(|(b, _)| b)
}
