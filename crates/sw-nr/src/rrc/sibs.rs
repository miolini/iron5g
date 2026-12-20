//! SIB1 and SystemInformation (TS 38.331 6.2.2, 6.3.1).

use super::engine::*;
use super::ies_bwp::*;
use super::ies_common::*;
use super::messages::{EMPTY, UNSUP};

int!(Q_RX_LEV_MIN, -70, -22);
int!(Q_RX_LEV_MIN_OFFSET, 1, 8);
int!(Q_QUAL_MIN, -43, -12);
seq!(CELL_SELECTION_INFO {
    r("q-RxLevMin", &Q_RX_LEV_MIN), o("q-RxLevMinOffset", &Q_RX_LEV_MIN_OFFSET), o("q-RxLevMinSUL", &Q_RX_LEV_MIN),
    o("q-QualMin", &Q_QUAL_MIN), o("q-QualMinOffset", &Q_RX_LEV_MIN_OFFSET)
});

en!(CELL_RESERVED_FOR_OPERATOR_USE, ["reserved", "notReserved"]);
list!(PLMN_IDENTITY_LIST, 1, 12, &PLMN_IDENTITY);
int!(RAN_AREA_CODE_SIB, 0, 255);
seq!(PLMN_IDENTITY_INFO ext {
    r("plmn-IdentityList", &PLMN_IDENTITY_LIST), o("trackingAreaCode", &TRACKING_AREA_CODE), o("ranac", &RAN_AREA_CODE_SIB),
    r("cellIdentity", &CELL_IDENTITY), r("cellReservedForOperatorUse", &CELL_RESERVED_FOR_OPERATOR_USE)
} adds {
    grp(&[o("iab-Support-r16", &ENUM_TRUE)]),
    grp(&[o("trackingAreaList-r17", &TRACKING_AREA_LIST_R17), o("gNB-ID-Length-r17", &GNB_ID_LENGTH_R17)])
});
list!(TRACKING_AREA_LIST_R17, 1, 12, &TRACKING_AREA_CODE);
int!(GNB_ID_LENGTH_R17, 22, 32);
list!(PLMN_IDENTITY_INFO_LIST, 1, 12, &PLMN_IDENTITY_INFO);
seq!(CELL_ACCESS_RELATED_INFO ext {
    r("plmn-IdentityInfoList", &PLMN_IDENTITY_INFO_LIST), o("cellReservedForOtherUse", &ENUM_TRUE)
} adds { grp(&[o("cellReservedForFutureUse-r16", &ENUM_TRUE), o("npn-IdentityInfoList-r16", &UNSUP)]) });

en!(CONN_EST_FAIL_COUNT, ["n1", "n2", "n3", "n4"]);
en!(CONN_EST_FAIL_OFFSET_VALIDITY, ["s30", "s60", "s120", "s240", "s300", "s420", "s600", "s900"]);
int!(CONN_EST_FAIL_OFFSET, 0, 15);
seq!(CONN_EST_FAILURE_CONTROL {
    r("connEstFailCount", &CONN_EST_FAIL_COUNT), r("connEstFailOffsetValidity", &CONN_EST_FAIL_OFFSET_VALIDITY), o("connEstFailOffset", &CONN_EST_FAIL_OFFSET)
});

// SI scheduling
en!(SI_BROADCAST_STATUS, ["broadcasting", "notBroadcasting"]);
en!(SI_PERIODICITY, ["rf8", "rf16", "rf32", "rf64", "rf128", "rf256", "rf512"]);
en!(SIB_TYPE, ["sibType2", "sibType3", "sibType4", "sibType5", "sibType6", "sibType7", "sibType8", "sibType9", "sibType10-v1610", "sibType11-v1610", "sibType12-v1610", "sibType13-v1610", "sibType14-v1610", "spare3", "spare2", "spare1"], ext []);
int!(VALUE_TAG, 0, 31);
seq!(SIB_TYPE_INFO { r("type", &SIB_TYPE), o("valueTag", &VALUE_TAG), o("areaScope", &ENUM_TRUE) });
list!(SIB_MAPPING, 1, 32, &SIB_TYPE_INFO);
seq!(SCHEDULING_INFO { r("si-BroadcastStatus", &SI_BROADCAST_STATUS), r("si-Periodicity", &SI_PERIODICITY), r("sib-MappingInfo", &SIB_MAPPING) });
list!(SCHEDULING_INFO_LIST, 1, 32, &SCHEDULING_INFO);
en!(SI_WINDOW_LENGTH, ["s5", "s10", "s20", "s40", "s80", "s160", "s320", "s640", "s1280", "s2560", "s5120"]);
en!(SSB_PER_RACH_OCCASION_SI, ["oneEighth", "oneFourth", "oneHalf", "one", "two", "four", "eight", "sixteen"]);
seq!(RACH_OCCASIONS_SI { r("rach-ConfigSI", &RACH_CONFIG_GENERIC), r("ssb-perRACH-Occasion", &SSB_PER_RACH_OCCASION_SI) });
en!(SI_REQUEST_PERIOD, ["one", "two", "four", "six", "eight", "ten", "twelve", "sixteen"]);
int!(RA_PREAMBLE_START_INDEX, 0, 63);
int!(RA_ASSOCIATION_PERIOD_INDEX, 0, 15);
int!(RA_SSB_OCCASION_MASK_INDEX, 0, 15);
seq!(SI_REQUEST_RESOURCES {
    r("ra-PreambleStartIndex", &RA_PREAMBLE_START_INDEX), o("ra-AssociationPeriodIndex", &RA_ASSOCIATION_PERIOD_INDEX), o("ra-ssb-OccasionMaskIndex", &RA_SSB_OCCASION_MASK_INDEX)
});
list!(SI_REQUEST_RESOURCES_LIST, 1, 32, &SI_REQUEST_RESOURCES);
seq!(SI_REQUEST_CONFIG {
    o("rach-OccasionsSI", &RACH_OCCASIONS_SI), o("si-RequestPeriod", &SI_REQUEST_PERIOD), r("si-RequestResources", &SI_REQUEST_RESOURCES_LIST)
});
bits!(SYSTEM_INFORMATION_AREA_ID, 24);
seq!(SI_SCHEDULING_INFO ext {
    r("schedulingInfoList", &SCHEDULING_INFO_LIST), r("si-WindowLength", &SI_WINDOW_LENGTH), o("si-RequestConfig", &SI_REQUEST_CONFIG),
    o("si-RequestConfigSUL", &SI_REQUEST_CONFIG), o("systemInformationAreaID", &SYSTEM_INFORMATION_AREA_ID)
});

// UE timers
en!(T300_ETC, ["ms100", "ms200", "ms300", "ms400", "ms600", "ms1000", "ms1500", "ms2000"]);
seq!(UE_TIMERS_AND_CONSTANTS ext {
    r("t300", &T300_ETC), r("t301", &T300_ETC), r("t310", &super::ies_cell::T310), r("n310", &super::ies_cell::N310),
    r("t311", &super::ies_cell::T311), r("n311", &super::ies_cell::N311), r("t319", &T300_ETC)
});

// UAC
en!(UAC_BARRING_FACTOR, ["p00", "p05", "p10", "p15", "p20", "p25", "p30", "p40", "p50", "p60", "p70", "p75", "p80", "p85", "p90", "p95"]);
en!(UAC_BARRING_TIME, ["s4", "s8", "s16", "s32", "s64", "s128", "s256", "s512"]);
bits!(UAC_BARRING_FOR_ACCESS_IDENTITY, 7);
seq!(UAC_BARRING_INFO_SET {
    r("uac-BarringFactor", &UAC_BARRING_FACTOR), r("uac-BarringTime", &UAC_BARRING_TIME), r("uac-BarringForAccessIdentity", &UAC_BARRING_FOR_ACCESS_IDENTITY)
});
list!(UAC_BARRING_INFO_SET_LIST, 1, 8, &UAC_BARRING_INFO_SET);
int!(ACCESS_CATEGORY, 1, 63);
int!(UAC_BARRING_INFO_SET_INDEX, 1, 8);
seq!(UAC_BARRING_PER_CAT { r("accessCategory", &ACCESS_CATEGORY), r("uac-barringInfoSetIndex", &UAC_BARRING_INFO_SET_INDEX) });
list!(UAC_BARRING_PER_CAT_LIST, 1, 63, &UAC_BARRING_PER_CAT);
list!(UAC_IMPLICIT_AC_BARRING_LIST, 63, 63, &UAC_BARRING_INFO_SET_INDEX);
choice!(UAC_AC_BARRING_LIST_TYPE { ("uac-ImplicitACBarringList", &UAC_IMPLICIT_AC_BARRING_LIST), ("uac-ExplicitACBarringList", &UAC_BARRING_PER_CAT_LIST) });
int!(PLMN_IDENTITY_INDEX, 1, 12);
seq!(UAC_BARRING_PER_PLMN { r("plmn-IdentityIndex", &PLMN_IDENTITY_INDEX), o("uac-ACBarringListType", &UAC_AC_BARRING_LIST_TYPE) });
list!(UAC_BARRING_PER_PLMN_LIST, 1, 12, &UAC_BARRING_PER_PLMN);
en!(UAC_ACCESS_CATEGORY1_SELECTION_ASSISTANCE_INFO, ["a", "b", "c"]);
list!(UAC_AC1_INDIVIDUAL_PLMN_LIST, 2, 12, &UAC_ACCESS_CATEGORY1_SELECTION_ASSISTANCE_INFO);
choice!(UAC_ACCESS_CATEGORY1_SELECTION_ASSISTANCE {
    ("plmnCommon", &UAC_ACCESS_CATEGORY1_SELECTION_ASSISTANCE_INFO), ("individualPLMNList", &UAC_AC1_INDIVIDUAL_PLMN_LIST)
});
seq!(UAC_BARRING_INFO {
    o("uac-BarringForCommon", &UAC_BARRING_PER_CAT_LIST), o("uac-BarringPerPLMN-List", &UAC_BARRING_PER_PLMN_LIST),
    r("uac-BarringInfoSetList", &UAC_BARRING_INFO_SET_LIST), o("uac-AccessCategory1-SelectionAssistanceInfo", &UAC_ACCESS_CATEGORY1_SELECTION_ASSISTANCE)
});

// WP-NTN02: the v1610 -> v1630 -> v1700 chain (cellBarredNTN, SIB19 scheduling) is in ies_ntn.rs.
pub use super::ies_ntn::SIB1_V1610_CHAIN as SIB1_V1610;
seq!(SIB1 {
    o("cellSelectionInfo", &CELL_SELECTION_INFO), r("cellAccessRelatedInfo", &CELL_ACCESS_RELATED_INFO),
    o("connEstFailureControl", &CONN_EST_FAILURE_CONTROL), o("si-SchedulingInfo", &SI_SCHEDULING_INFO),
    o("servingCellConfigCommon", &SERVING_CELL_CONFIG_COMMON_SIB), o("ims-EmergencySupport", &ENUM_TRUE), o("eCallOverIMS-Support", &ENUM_TRUE),
    o("ue-TimersAndConstants", &UE_TIMERS_AND_CONSTANTS), o("uac-BarringInfo", &UAC_BARRING_INFO), o("useFullResumeID", &ENUM_TRUE),
    o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &SIB1_V1610)
});
pub static SIB1_CONTAINER: Ty = Ty::Contain(&SIB1);
choice!(SYSTEM_INFORMATION_C1 { ("systemInformation", &SYSTEM_INFORMATION), ("systemInformationBlockType1", &SIB1) });
choice!(BCCH_DL_SCH_MESSAGE_TYPE { ("c1", &SYSTEM_INFORMATION_C1), ("messageClassExtension", &UNSUP) });
seq!(BCCH_DL_SCH_MESSAGE { r("message", &BCCH_DL_SCH_MESSAGE_TYPE) });
#[allow(dead_code)]
static _KEEP: &Ty = &EMPTY;

// ---- SIB2 .. SIB9 (6.3.1) ----
use super::ies_cell::SSB_MTC;
use super::ies_meas::{PCI_RANGE, Q_OFFSET_RANGE, SS_RSSI_MEASUREMENT, THRESHOLD_NR};

en!(Q_HYST, ["dB0", "dB1", "dB2", "dB3", "dB4", "dB5", "dB6", "dB8", "dB10", "dB12", "dB14", "dB16", "dB18", "dB20", "dB22", "dB24"]);
en!(MOBILITY_T_EVAL, ["s30", "s60", "s120", "s180", "s240", "spare3", "spare2", "spare1"]);
int!(N_CELL_CHANGE, 1, 16);
seq!(MOBILITY_STATE_PARAMETERS {
    r("t-Evaluation", &MOBILITY_T_EVAL), r("t-HystNormal", &MOBILITY_T_EVAL), r("n-CellChangeMedium", &N_CELL_CHANGE), r("n-CellChangeHigh", &N_CELL_CHANGE)
});
en!(SF_HYST, ["dB-6", "dB-4", "dB-2", "dB0"]);
seq!(Q_HYST_SF { r("sf-Medium", &SF_HYST), r("sf-High", &SF_HYST) });
seq!(SPEED_STATE_RESELECTION_PARS { r("mobilityStateParameters", &MOBILITY_STATE_PARAMETERS), r("q-HystSF", &Q_HYST_SF) });
int!(NROF_SS_BLOCKS_AVG_SIB, 2, 16);
seq!(CELL_RESELECTION_INFO_COMMON ext {
    o("nrofSS-BlocksToAverage", &NROF_SS_BLOCKS_AVG_SIB), o("absThreshSS-BlocksConsolidation", &THRESHOLD_NR), o("rangeToBestCell", &Q_OFFSET_RANGE),
    r("q-Hyst", &Q_HYST), o("speedStateReselectionPars", &SPEED_STATE_RESELECTION_PARS)
});
int!(RESELECTION_THRESHOLD, 0, 31);
int!(CELL_RESELECTION_PRIORITY_SIB, 0, 7);
en!(CELL_RESELECTION_SUB_PRIORITY_SIB, ["oDot2", "oDot4", "oDot6", "oDot8"]);
seq!(CELL_RESELECTION_SERVING_FREQ_INFO ext {
    o("s-NonIntraSearchP", &RESELECTION_THRESHOLD), o("s-NonIntraSearchQ", &RESELECTION_THRESHOLD), r("threshServingLowP", &RESELECTION_THRESHOLD),
    o("threshServingLowQ", &RESELECTION_THRESHOLD), r("cellReselectionPriority", &CELL_RESELECTION_PRIORITY_SIB),
    o("cellReselectionSubPriority", &CELL_RESELECTION_SUB_PRIORITY_SIB)
});
int!(T_RESELECTION, 0, 7);
int!(P_MAX_SIB, -30, 33);
seq!(INTRA_FREQ_CELL_RESELECTION_INFO ext {
    r("q-RxLevMin", &Q_RX_LEV_MIN), o("q-RxLevMinSUL", &Q_RX_LEV_MIN), o("q-QualMin", &Q_QUAL_MIN), r("s-IntraSearchP", &RESELECTION_THRESHOLD),
    o("s-IntraSearchQ", &RESELECTION_THRESHOLD), r("t-ReselectionNR", &T_RESELECTION), o("frequencyBandList", &MULTI_FREQUENCY_BAND_LIST_NR_SIB),
    o("frequencyBandListSUL", &MULTI_FREQUENCY_BAND_LIST_NR_SIB), o("p-Max", &P_MAX_SIB), o("smtc", &SSB_MTC),
    o("ss-RSSI-Measurement", &SS_RSSI_MEASUREMENT), o("ssb-ToMeasure", &SSB_TO_MEASURE_SIB), r("deriveSSB-IndexFromCell", &BOOL)
});
pub static SSB_TO_MEASURE_SIB: Ty = Ty::Choice(&ChoiceDef { ext: false, root: 3, alts: SSB_TO_MEASURE_ALTS });
static SSB_TO_MEASURE_ALTS: &[(&str, &Ty)] = &[("shortBitmap", &SSB4), ("mediumBitmap", &SSB8), ("longBitmap", &SSB64)];
bits!(SSB4, 4);
bits!(SSB8, 8);
bits!(SSB64, 64);
seq!(SIB2 ext {
    r("cellReselectionInfoCommon", &CELL_RESELECTION_INFO_COMMON), r("cellReselectionServingFreqInfo", &CELL_RESELECTION_SERVING_FREQ_INFO),
    r("intraFreqCellReselectionInfo", &INTRA_FREQ_CELL_RESELECTION_INFO)
});

int!(Q_RX_LEV_MIN_OFFSET_CELL, 1, 8);
seq!(INTRA_FREQ_NEIGH_CELL_INFO ext {
    r("physCellId", &PHYS_CELL_ID), r("q-OffsetCell", &Q_OFFSET_RANGE), o("q-RxLevMinOffsetCell", &Q_RX_LEV_MIN_OFFSET_CELL),
    o("q-RxLevMinOffsetCellSUL", &Q_RX_LEV_MIN_OFFSET_CELL), o("q-QualMinOffsetCell", &Q_RX_LEV_MIN_OFFSET_CELL)
});
list!(INTRA_FREQ_NEIGH_CELL_LIST, 1, 16, &INTRA_FREQ_NEIGH_CELL_INFO);
list!(INTRA_FREQ_EXCLUDED_CELL_LIST, 1, 16, &PCI_RANGE);
seq!(SIB3 ext {
    o("intraFreqNeighCellList", &INTRA_FREQ_NEIGH_CELL_LIST), o("intraFreqExcludedCellList", &INTRA_FREQ_EXCLUDED_CELL_LIST),
    o("lateNonCriticalExtension", &OCTETS)
});

bits!(MESSAGE_IDENTIFIER, 16);
bits!(SERIAL_NUMBER, 16);
pub static WARNING_TYPE: Ty = Ty::Octets(fixed(2));
pub static DATA_CODING_SCHEME: Ty = Ty::Octets(fixed(1));
en!(WARNING_MESSAGE_SEGMENT_TYPE, ["notLastSegment", "lastSegment"]);
int!(WARNING_MESSAGE_SEGMENT_NUMBER, 0, 63);
seq!(SIB6 ext {
    r("messageIdentifier", &MESSAGE_IDENTIFIER), r("serialNumber", &SERIAL_NUMBER), r("warningType", &WARNING_TYPE), o("lateNonCriticalExtension", &OCTETS)
});
seq!(SIB7 ext {
    r("messageIdentifier", &MESSAGE_IDENTIFIER), r("serialNumber", &SERIAL_NUMBER), r("warningMessageSegmentType", &WARNING_MESSAGE_SEGMENT_TYPE),
    r("warningMessageSegmentNumber", &WARNING_MESSAGE_SEGMENT_NUMBER), r("warningMessageSegment", &OCTETS), o("dataCodingScheme", &DATA_CODING_SCHEME),
    o("lateNonCriticalExtension", &OCTETS)
});
seq!(SIB8 ext {
    r("messageIdentifier", &MESSAGE_IDENTIFIER), r("serialNumber", &SERIAL_NUMBER), r("warningMessageSegmentType", &WARNING_MESSAGE_SEGMENT_TYPE),
    r("warningMessageSegmentNumber", &WARNING_MESSAGE_SEGMENT_NUMBER), r("warningMessageSegment", &OCTETS), o("dataCodingScheme", &DATA_CODING_SCHEME),
    o("warningAreaCoordinatesSegment", &OCTETS), o("lateNonCriticalExtension", &OCTETS)
});
int!(TIME_INFO_UTC, 0, 549755813887);
bits!(DAY_LIGHT_SAVING_TIME, 2);
int!(LEAP_SECONDS, -127, 128);
int!(LOCAL_TIME_OFFSET, -63, 64);
seq!(TIME_INFO {
    r("timeInfoUTC", &TIME_INFO_UTC), o("dayLightSavingTime", &DAY_LIGHT_SAVING_TIME), o("leapSeconds", &LEAP_SECONDS), o("localTimeOffset", &LOCAL_TIME_OFFSET)
});
seq!(SIB9 ext { o("timeInfo", &TIME_INFO), o("lateNonCriticalExtension", &OCTETS) });

// ---- SystemInformation message ----
choice!(SIB_TYPE_AND_INFO ext {
    ("sib2", &SIB2), ("sib3", &SIB3), ("sib4", &UNSUP), ("sib5", &UNSUP), ("sib6", &SIB6), ("sib7", &SIB7), ("sib8", &SIB8), ("sib9", &SIB9)
} adds {
    ("sib10-v1610", &UNSUP), ("sib11-v1610", &UNSUP), ("sib12-v1610", &UNSUP), ("sib13-v1610", &UNSUP), ("sib14-v1610", &UNSUP),
    ("sib15-v1700", &UNSUP), ("sib16-v1700", &UNSUP), ("sib17-v1700", &UNSUP), ("sib18-v1700", &UNSUP), ("sib19-v1700", &super::ies_ntn::SIB19)
});
list!(SIB_TYPE_AND_INFO_LIST, 1, 32, &SIB_TYPE_AND_INFO);
seq!(SYSTEM_INFORMATION_IES {
    r("sib-TypeAndInfo", &SIB_TYPE_AND_INFO_LIST), o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &EMPTY)
});
choice!(SYSTEM_INFORMATION_FUTURE_R16 { ("posSystemInformation-r16", &UNSUP), ("criticalExtensionsFuture", &EMPTY) });
choice!(SYSTEM_INFORMATION_CE { ("systemInformation", &SYSTEM_INFORMATION_IES), ("criticalExtensionsFuture-r16", &SYSTEM_INFORMATION_FUTURE_R16) });
seq!(SYSTEM_INFORMATION { r("criticalExtensions", &SYSTEM_INFORMATION_CE) });
