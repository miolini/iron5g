//! NTN information elements (TS 38.331 V19.4.0 6.3.1 SIB19, 6.3.2 NTN-Config, EphemerisInfo,
//! EpochTime, TA-Info, ReferenceLocation) and the SIB1 NonCriticalExtension chain that carries
//! `cellBarredNTN-r17` and the SIB19 scheduling (`si-SchedulingInfo-v1700`, SIB-TypeInfo-v1700).
//!
//! Static schema tables only (WP-NTN02); the typed codec and unit conversions live in
//! [`super::ntn`]. Transcribed from the ASN.1 module of the pinned spec text and compared with it by
//! `tools/ref/check_rrc_asn1.py` (which also covers this file). Rel-18/19 additions of SIB19 are
//! part of the schema so they decode and re-encode; they are not interpreted.

use super::engine::*;
use super::ies_common::*;
use super::messages::UNSUP;
use super::sibs::{SI_PERIODICITY, SI_REQUEST_CONFIG, VALUE_TAG};

// ---- EpochTime (6.3.2) ----
int!(EPOCH_SFN, 0, 1023);
int!(EPOCH_SUB_FRAME_NR, 0, 9);
seq!(EPOCH_TIME { r("sfn-r17", &EPOCH_SFN), r("subFrameNR-r17", &EPOCH_SUB_FRAME_NR) });

// ---- EphemerisInfo (6.3.2) ----
int!(POSITION_STATE_VECTOR, -33554432, 33554431);
int!(VELOCITY_STATE_VECTOR, -131072, 131071);
seq!(POSITION_VELOCITY {
    r("positionX-r17", &POSITION_STATE_VECTOR), r("positionY-r17", &POSITION_STATE_VECTOR), r("positionZ-r17", &POSITION_STATE_VECTOR),
    r("velocityVX-r17", &VELOCITY_STATE_VECTOR), r("velocityVY-r17", &VELOCITY_STATE_VECTOR), r("velocityVZ-r17", &VELOCITY_STATE_VECTOR)
});
int!(ORBITAL_SEMI_MAJOR_AXIS, 0, 8589934591);
int!(ORBITAL_ECCENTRICITY, 0, 1048575);
int!(ORBITAL_ANGLE, 0, 268435455);
int!(ORBITAL_INCLINATION, -67108864, 67108863);
seq!(ORBITAL {
    r("semiMajorAxis-r17", &ORBITAL_SEMI_MAJOR_AXIS), r("eccentricity-r17", &ORBITAL_ECCENTRICITY), r("periapsis-r17", &ORBITAL_ANGLE),
    r("longitude-r17", &ORBITAL_ANGLE), r("inclination-r17", &ORBITAL_INCLINATION), r("meanAnomaly-r17", &ORBITAL_ANGLE)
});
choice!(EPHEMERIS_INFO { ("positionVelocity-r17", &POSITION_VELOCITY), ("orbital-r17", &ORBITAL) });

// ---- NTN-Config (6.3.2) ----
en!(NTN_UL_SYNC_VALIDITY_DURATION, ["s5", "s10", "s15", "s20", "s25", "s30", "s35", "s40", "s45", "s50", "s55", "s60", "s120", "s180", "s240", "s900"]);
int!(CELL_SPECIFIC_KOFFSET, 1, 1023);
int!(KMAC, 1, 512);
int!(TA_COMMON, 0, 66485757);
int!(TA_COMMON_DRIFT, -257303, 257303);
int!(TA_COMMON_DRIFT_VARIANT, 0, 28949);
seq!(TA_INFO {
    r("ta-Common-r17", &TA_COMMON), o("ta-CommonDrift-r17", &TA_COMMON_DRIFT), o("ta-CommonDriftVariant-r17", &TA_COMMON_DRIFT_VARIANT)
});
en!(NTN_POLARIZATION, ["rhcp", "lhcp", "linear"]);
en!(NTN_LINEAR_POLARIZATION, ["xlp", "ylp"]);
en!(TA_REPORT_ENABLED, ["enabled"]);
seq!(NTN_CONFIG ext {
    o("epochTime-r17", &EPOCH_TIME), o("ntn-UlSyncValidityDuration-r17", &NTN_UL_SYNC_VALIDITY_DURATION),
    o("cellSpecificKoffset-r17", &CELL_SPECIFIC_KOFFSET), o("kmac-r17", &KMAC), o("ta-Info-r17", &TA_INFO),
    o("ntn-PolarizationDL-r17", &NTN_POLARIZATION), o("ntn-PolarizationUL-r17", &NTN_POLARIZATION),
    o("ephemerisInfo-r17", &EPHEMERIS_INFO), o("ta-Report-r17", &TA_REPORT_ENABLED)
} adds {
    grp(&[o("ntn-LinearPolarizationDL-r19", &NTN_LINEAR_POLARIZATION), o("ntn-LinearPolarizationUL-r19", &NTN_LINEAR_POLARIZATION)])
});

// ---- SIB19 (6.3.1) ----
int!(T_SERVICE, 0, 549755813887);
/// `ReferenceLocation-r17 ::= OCTET STRING` (an Ellipsoid-Point of TS 37.355 / 23.032).
pub static REFERENCE_LOCATION: Ty = Ty::Octets(UNBOUNDED);
int!(DISTANCE_THRESH, 0, 65525);
seq!(NTN_NEIGH_CELL_CONFIG {
    o("ntn-Config-r17", &NTN_CONFIG), o("carrierFreq-r17", &ARFCN_NR), o("physCellId-r17", &PHYS_CELL_ID)
});
// maxCellNTN-r17 = 4
list!(NTN_NEIGH_CELL_CONFIG_LIST, 1, 4, &NTN_NEIGH_CELL_CONFIG);
bits!(NUMBER_OF_MSG4_HARQ_ACK_REPETITIONS, 4);
int!(RSRP_RANGE_NTN, 0, 127);
seq!(NTN_COV_ENH {
    r("numberOfMsg4HARQ-ACK-Repetitions-r18", &NUMBER_OF_MSG4_HARQ_ACK_REPETITIONS), o("rsrp-ThresholdMsg4HARQ-ACK-r18", &RSRP_RANGE_NTN)
});
int!(SSB_TIME_OFFSET, 0, 159);
seq!(SAT_SWITCH_WITH_RESYNC {
    r("ntn-Config-r18", &NTN_CONFIG), o("t-ServiceStart-r18", &T_SERVICE), o("ssb-TimeOffset-r18", &SSB_TIME_OFFSET)
});
seq!(ASSISTED_SSB_MTC_MG_REF_LOC { o("refLoc-r19", &REFERENCE_LOCATION) });
list!(REF_LOC_LIST, 1, 7, &ASSISTED_SSB_MTC_MG_REF_LOC);
seq!(SIB19 ext {
    o("ntn-Config-r17", &NTN_CONFIG), o("t-Service-r17", &T_SERVICE), o("referenceLocation-r17", &REFERENCE_LOCATION),
    o("distanceThresh-r17", &DISTANCE_THRESH), o("ntn-NeighCellConfigList-r17", &NTN_NEIGH_CELL_CONFIG_LIST),
    o("lateNonCriticalExtension", &OCTETS)
} adds {
    grp(&[o("ntn-NeighCellConfigListExt-v1720", &NTN_NEIGH_CELL_CONFIG_LIST)]),
    grp(&[o("movingReferenceLocation-r18", &REFERENCE_LOCATION), o("ntn-CovEnh-r18", &NTN_COV_ENH), o("satSwitchWithReSync-r18", &SAT_SWITCH_WITH_RESYNC)]),
    grp(&[o("refLocList-r19", &REF_LOC_LIST)])
});

// ---- SIB1 NonCriticalExtension chain: v1610 -> v1630 -> v1700 (cellBarredNTN, SIB19 mapping) -> v1740 ----
// (6.2.2 SIB1-v1610-IEs ... SIB1-v1740-IEs; fields outside NTN scope stay `Unsupported` and fail only if present.)
int!(SCHEDULING_INFO2_WINDOW_POSITION, 1, 256);
en!(SIB_TYPE_R17_TYPE1, [
    "sibType15", "sibType16", "sibType17", "sibType18", "sibType19", "sibType20", "sibType21", "sibType22-v1800", "sibType23-v1800",
    "sibType24-v1800", "sibType25-v1800", "sibType17bis-v1820", "sibType26-v1900", "sibType27-v1900", "sibType28-v1910", "spare1"
], ext []);
choice!(SIB_TYPE_R17 { ("type1-r17", &SIB_TYPE_R17_TYPE1), ("type2-r17", &UNSUP) });
seq!(SIB_TYPE_INFO_V1700 { r("sibType-r17", &SIB_TYPE_R17), o("valueTag-r17", &VALUE_TAG), o("areaScope-r17", &ENUM_TRUE) });
// maxSIB = 32
list!(SIB_MAPPING_V1700, 1, 32, &SIB_TYPE_INFO_V1700);
seq!(SCHEDULING_INFO2_R17 {
    r("si-BroadcastStatus-r17", &super::sibs::SI_BROADCAST_STATUS), r("si-WindowPosition-r17", &SCHEDULING_INFO2_WINDOW_POSITION),
    r("si-Periodicity-r17", &SI_PERIODICITY), r("sib-MappingInfo-r17", &SIB_MAPPING_V1700)
});
// maxSI-Message = 32
list!(SCHEDULING_INFO_LIST2, 1, 32, &SCHEDULING_INFO2_R17);
seq!(SI_SCHEDULING_INFO_V1700 { r("schedulingInfoList2-r17", &SCHEDULING_INFO_LIST2), o("dummy", &SI_REQUEST_CONFIG) });
seq!(SI_SCHEDULING_INFO_V1740 { o("si-RequestConfigRedCap-r17", &SI_REQUEST_CONFIG) });
int!(FEATURE_PRIORITY, 0, 7);
seq!(FEATURE_PRIORITIES_R17 {
    o("redCapPriority-r17", &FEATURE_PRIORITY), o("slicingPriority-r17", &FEATURE_PRIORITY),
    o("msg3-Repetitions-Priority-r17", &FEATURE_PRIORITY), o("sdt-Priority-r17", &FEATURE_PRIORITY)
});
bits!(HYPER_SFN, 10);
en!(INTRA_FREQ_RESELECTION_REDCAP, ["allowed", "notAllowed"]);
en!(CELL_BARRED_NTN, ["barred", "notBarred"]);
en!(CELL_BARRED_REDCAP_1RX, ["barred", "notBarred"]);
en!(CELL_BARRED_REDCAP_2RX, ["barred", "notBarred"]);
seq!(CELL_BARRED_REDCAP_R17 {
    r("cellBarredRedCap1Rx-r17", &CELL_BARRED_REDCAP_1RX),
    r("cellBarredRedCap2Rx-r17", &CELL_BARRED_REDCAP_2RX)
});
seq!(REDCAP_CONFIG_COMMON_SIB_R17 ext {
    o("halfDuplexRedCapAllowed-r17", &ENUM_TRUE),
    o("cellBarredRedCap-r17", &CELL_BARRED_REDCAP_R17)
});
seq!(CELL_BARRED_EREDCAP_R18 {
    r("cellBarredRedCap1Rx-r18", &CELL_BARRED_REDCAP_1RX),
    r("cellBarredRedCap2Rx-r18", &CELL_BARRED_REDCAP_2RX)
});
seq!(REDCAP_CONFIG_COMMON_SIB_R18 ext {
    o("cellBarredERedCap-r18", &CELL_BARRED_EREDCAP_R18),
    o("eRedCap-5MHz-Support-r18", &ENUM_TRUE)
});
seq!(SIB1_V1800 {
    o("redCap-ConfigCommon-r18", &REDCAP_CONFIG_COMMON_SIB_R18),
    o("nonCriticalExtension", &UNSUP)
});
seq!(SIB1_V1740 { o("si-SchedulingInfo-v1740", &SI_SCHEDULING_INFO_V1740), o("nonCriticalExtension", &SIB1_V1800) });
seq!(SIB1_V1700 {
    o("hsdn-Cell-r17", &ENUM_TRUE), o("uac-BarringInfo-v1700", &UNSUP), o("sdt-ConfigCommon-r17", &UNSUP), o("redCap-ConfigCommon-r17", &REDCAP_CONFIG_COMMON_SIB_R17),
    o("featurePriorities-r17", &FEATURE_PRIORITIES_R17), o("si-SchedulingInfo-v1700", &SI_SCHEDULING_INFO_V1700), o("hyperSFN-r17", &HYPER_SFN),
    o("eDRX-AllowedIdle-r17", &ENUM_TRUE), o("eDRX-AllowedInactive-r17", &ENUM_TRUE), o("intraFreqReselectionRedCap-r17", &INTRA_FREQ_RESELECTION_REDCAP),
    o("cellBarredNTN-r17", &CELL_BARRED_NTN), o("nonCriticalExtension", &SIB1_V1740)
});
seq!(SIB1_V1630 { o("uac-BarringInfo-v1630", &UNSUP), o("nonCriticalExtension", &SIB1_V1700) });
seq!(SIB1_V1610_CHAIN {
    o("idleModeMeasurementsEUTRA-r16", &ENUM_TRUE), o("idleModeMeasurementsNR-r16", &ENUM_TRUE), o("posSI-SchedulingInfo-r16", &UNSUP),
    o("nonCriticalExtension", &SIB1_V1630)
});
