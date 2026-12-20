//! Serving-cell common configuration IEs shared by SIB1 and
//! ServingCellConfigCommon (TS 38.331 6.3.2): BWP, PDCCH/PDSCH/RACH/PUSCH/
//! PUCCH common, frequency info, TDD pattern, search spaces and CORESETs.
//! Dedicated (per-UE) serving-cell configuration lives in `ies_dedicated`.

use super::engine::*;
use super::ies_common::*;

pub use super::ies_dedicated::{RACH_CONFIG_DEDICATED, SERVING_CELL_CONFIG};

// ---- BWP generic ----
int!(LOCATION_AND_BANDWIDTH, 0, 37949);
en!(CYCLIC_PREFIX, ["extended"]);
seq!(BWP { r("locationAndBandwidth", &LOCATION_AND_BANDWIDTH), r("subcarrierSpacing", &SUBCARRIER_SPACING), o("cyclicPrefix", &CYCLIC_PREFIX) });

// ---- CORESET / SearchSpace ----
int!(CORESET_ID, 0, 11);
int!(TCI_STATE_ID, 0, 127);
bits!(FREQ_DOMAIN_RESOURCES_45, 45);
int!(CORESET_DURATION, 1, 3);
en!(REG_BUNDLE_SIZE, ["n2", "n3", "n6"]);
en!(INTERLEAVER_SIZE, ["n2", "n3", "n6"]);
int!(SHIFT_INDEX, 0, 274);
seq!(CCE_REG_INTERLEAVED { r("reg-BundleSize", &REG_BUNDLE_SIZE), r("interleaverSize", &INTERLEAVER_SIZE), o("shiftIndex", &SHIFT_INDEX) });
choice!(CCE_REG_MAPPING_TYPE { ("interleaved", &CCE_REG_INTERLEAVED), ("nonInterleaved", &NULL) });
en!(PRECODER_GRANULARITY, ["sameAsREG-bundle", "allContiguousRBs"]);
list!(TCI_STATES_PDCCH_LIST, 1, 64, &TCI_STATE_ID);
int!(PDCCH_DMRS_SCRAMBLING_ID, 0, 65535);
int!(RB_OFFSET_R16, 0, 5);
int!(TCI_PRESENT_DCI_1_2_R16, 1, 3);
int!(CORESET_POOL_INDEX_R16, 0, 1);
int!(CORESET_ID_V1610, 12, 15);
int!(CORESET_ID_R16, 0, 15);
seq!(CONTROL_RESOURCE_SET ext {
    r("controlResourceSetId", &CORESET_ID), r("frequencyDomainResources", &FREQ_DOMAIN_RESOURCES_45), r("duration", &CORESET_DURATION),
    r("cce-REG-MappingType", &CCE_REG_MAPPING_TYPE), r("precoderGranularity", &PRECODER_GRANULARITY),
    o("tci-StatesPDCCH-ToAddList", &TCI_STATES_PDCCH_LIST), o("tci-StatesPDCCH-ToReleaseList", &TCI_STATES_PDCCH_LIST),
    o("tci-PresentInDCI", &ENUM_ENABLED), o("pdcch-DMRS-ScramblingID", &PDCCH_DMRS_SCRAMBLING_ID)
} adds {
    grp(&[o("rb-Offset-r16", &RB_OFFSET_R16), o("tci-PresentDCI-1-2-r16", &TCI_PRESENT_DCI_1_2_R16), o("coresetPoolIndex-r16", &CORESET_POOL_INDEX_R16), o("controlResourceSetId-v1610", &CORESET_ID_V1610)])
});

int!(SEARCH_SPACE_ID, 0, 39);
int!(SS_OFF_2, 0, 1);
int!(SS_OFF_4, 0, 3);
int!(SS_OFF_5, 0, 4);
int!(SS_OFF_8, 0, 7);
int!(SS_OFF_10, 0, 9);
int!(SS_OFF_16, 0, 15);
int!(SS_OFF_20, 0, 19);
int!(SS_OFF_40, 0, 39);
int!(SS_OFF_80, 0, 79);
int!(SS_OFF_160, 0, 159);
int!(SS_OFF_320, 0, 319);
int!(SS_OFF_640, 0, 639);
int!(SS_OFF_1280, 0, 1279);
int!(SS_OFF_2560, 0, 2559);
choice!(MONITORING_SLOT_PERIODICITY_AND_OFFSET {
    ("sl1", &NULL), ("sl2", &SS_OFF_2), ("sl4", &SS_OFF_4), ("sl5", &SS_OFF_5), ("sl8", &SS_OFF_8), ("sl10", &SS_OFF_10),
    ("sl16", &SS_OFF_16), ("sl20", &SS_OFF_20), ("sl40", &SS_OFF_40), ("sl80", &SS_OFF_80), ("sl160", &SS_OFF_160),
    ("sl320", &SS_OFF_320), ("sl640", &SS_OFF_640), ("sl1280", &SS_OFF_1280), ("sl2560", &SS_OFF_2560)
});
int!(SS_DURATION, 2, 2559);
bits!(MONITORING_SYMBOLS_14, 14);
en!(AGG_LEVEL_CAND, ["n0", "n1", "n2", "n3", "n4", "n5", "n6", "n8"]);
seq!(NROF_CANDIDATES {
    r("aggregationLevel1", &AGG_LEVEL_CAND), r("aggregationLevel2", &AGG_LEVEL_CAND), r("aggregationLevel4", &AGG_LEVEL_CAND),
    r("aggregationLevel8", &AGG_LEVEL_CAND), r("aggregationLevel16", &AGG_LEVEL_CAND)
});
seq!(DCI_FORMAT_0_0_AND_1_0 ext { });
en!(SFI_CAND, ["n1", "n2"]);
seq!(NROF_CANDIDATES_SFI {
    o("aggregationLevel1", &SFI_CAND), o("aggregationLevel2", &SFI_CAND), o("aggregationLevel4", &SFI_CAND),
    o("aggregationLevel8", &SFI_CAND), o("aggregationLevel16", &SFI_CAND)
});
seq!(DCI_FORMAT_2_0 ext { r("nrofCandidates-SFI", &NROF_CANDIDATES_SFI) });
seq!(DCI_FORMAT_2_1 ext { });
seq!(DCI_FORMAT_2_2 ext { });
en!(DCI_2_3_DUMMY1, ["sl1", "sl2", "sl4", "sl5", "sl8", "sl10", "sl16", "sl20"]);
en!(DCI_2_3_DUMMY2, ["n1", "n2"]);
seq!(DCI_FORMAT_2_3 ext { o("dummy1", &DCI_2_3_DUMMY1), r("dummy2", &DCI_2_3_DUMMY2) });
seq!(SEARCH_SPACE_COMMON {
    o("dci-Format0-0-AndFormat1-0", &DCI_FORMAT_0_0_AND_1_0), o("dci-Format2-0", &DCI_FORMAT_2_0), o("dci-Format2-1", &DCI_FORMAT_2_1),
    o("dci-Format2-2", &DCI_FORMAT_2_2), o("dci-Format2-3", &DCI_FORMAT_2_3)
});
en!(DCI_FORMATS_UE_SPECIFIC, ["formats0-0-And-1-0", "formats0-1-And-1-1"]);
seq!(SEARCH_SPACE_UE_SPECIFIC ext { r("dci-Formats", &DCI_FORMATS_UE_SPECIFIC) });
choice!(SEARCH_SPACE_TYPE { ("common", &SEARCH_SPACE_COMMON), ("ue-Specific", &SEARCH_SPACE_UE_SPECIFIC) });
seq!(SEARCH_SPACE {
    r("searchSpaceId", &SEARCH_SPACE_ID), o("controlResourceSetId", &CORESET_ID),
    o("monitoringSlotPeriodicityAndOffset", &MONITORING_SLOT_PERIODICITY_AND_OFFSET), o("duration", &SS_DURATION),
    o("monitoringSymbolsWithinSlot", &MONITORING_SYMBOLS_14), o("nrofCandidates", &NROF_CANDIDATES), o("searchSpaceType", &SEARCH_SPACE_TYPE)
});
list!(SEARCH_SPACE_LIST_4, 1, 4, &SEARCH_SPACE);

// ---- PDCCH-ConfigCommon ----
int!(PO_OCC_15, 0, 139);
int!(PO_OCC_30, 0, 279);
int!(PO_OCC_60, 0, 559);
int!(PO_OCC_120, 0, 1119);
int!(PO_OCC_120H, 0, 2239);
int!(PO_OCC_480, 0, 4479);
int!(PO_OCC_480H, 0, 8959);
list!(PO_LIST_15, 1, 4, &PO_OCC_15);
list!(PO_LIST_30, 1, 4, &PO_OCC_30);
list!(PO_LIST_60, 1, 4, &PO_OCC_60);
list!(PO_LIST_120, 1, 4, &PO_OCC_120);
list!(PO_LIST_120H, 1, 4, &PO_OCC_120H);
list!(PO_LIST_480, 1, 4, &PO_OCC_480);
list!(PO_LIST_480H, 1, 4, &PO_OCC_480H);
choice!(FIRST_PDCCH_MONITORING_OCCASION_OF_PO {
    ("sCS15KHZoneT", &PO_LIST_15), ("sCS30KHZoneT-SCS15KHZhalfT", &PO_LIST_30),
    ("sCS60KHZoneT-SCS30KHZhalfT-SCS15KHZquarterT", &PO_LIST_60),
    ("sCS120KHZoneT-SCS60KHZhalfT-SCS30KHZquarterT-SCS15KHZoneEighthT", &PO_LIST_120),
    ("sCS120KHZhalfT-SCS60KHZquarterT-SCS30KHZoneEighthT-SCS15KHZoneSixteenthT", &PO_LIST_120H),
    ("sCS480KHZoneT-SCS120KHZquarterT-SCS60KHZoneEighthT-SCS30KHZoneSixteenthT", &PO_LIST_480),
    ("sCS480KHZhalfT-SCS120KHZoneEighthT-SCS60KHZoneSixteenthT", &PO_LIST_480H)
});
seq!(PDCCH_CONFIG_COMMON ext {
    o("controlResourceSetZero", &CORESET_ZERO), o("commonControlResourceSet", &CONTROL_RESOURCE_SET), o("searchSpaceZero", &SEARCH_SPACE_ZERO),
    o("commonSearchSpaceList", &SEARCH_SPACE_LIST_4), o("searchSpaceSIB1", &SEARCH_SPACE_ID),
    o("searchSpaceOtherSystemInformation", &SEARCH_SPACE_ID), o("pagingSearchSpace", &SEARCH_SPACE_ID), o("ra-SearchSpace", &SEARCH_SPACE_ID)
});
// PDCCH-ConfigCommon.firstPDCCH-MonitoringOccasionOfPO (extension addition) has a different alternative list
// than PCCH-Config in tshark; it is not transcribed: decoders skip it (open type), encoders never emit it.
setuprel!(PDCCH_CONFIG_COMMON_SETUP, &PDCCH_CONFIG_COMMON);

// ---- PDSCH-ConfigCommon ----
int!(K0, 0, 32);
en!(MAPPING_TYPE, ["typeA", "typeB"]);
int!(START_SYMBOL_AND_LENGTH, 0, 127);
seq!(PDSCH_TIME_DOMAIN_RESOURCE_ALLOCATION { o("k0", &K0), r("mappingType", &MAPPING_TYPE), r("startSymbolAndLength", &START_SYMBOL_AND_LENGTH) });
list!(PDSCH_TIME_DOMAIN_ALLOCATION_LIST, 1, 16, &PDSCH_TIME_DOMAIN_RESOURCE_ALLOCATION);
seq!(PDSCH_CONFIG_COMMON ext { o("pdsch-TimeDomainAllocationList", &PDSCH_TIME_DOMAIN_ALLOCATION_LIST) });
setuprel!(PDSCH_CONFIG_COMMON_SETUP, &PDSCH_CONFIG_COMMON);
seq!(BWP_DOWNLINK_COMMON ext {
    r("genericParameters", &BWP), o("pdcch-ConfigCommon", &PDCCH_CONFIG_COMMON_SETUP), o("pdsch-ConfigCommon", &PDSCH_CONFIG_COMMON_SETUP)
});

// ---- RACH ----
int!(PRACH_CONFIG_INDEX, 0, 255);
en!(MSG1_FDM, ["one", "two", "four", "eight"]);
int!(MSG1_FREQUENCY_START, 0, 274);
int!(ZERO_CORRELATION_ZONE_CONFIG, 0, 15);
int!(PREAMBLE_RECEIVED_TARGET_POWER, -202, -60);
en!(PREAMBLE_TRANS_MAX, ["n3", "n4", "n5", "n6", "n7", "n8", "n10", "n20", "n50", "n100", "n200"]);
en!(POWER_RAMPING_STEP, ["dB0", "dB2", "dB4", "dB6"]);
en!(RA_RESPONSE_WINDOW, ["sl1", "sl2", "sl4", "sl8", "sl10", "sl20", "sl40", "sl80"]);
seq!(RACH_CONFIG_GENERIC ext {
    r("prach-ConfigurationIndex", &PRACH_CONFIG_INDEX), r("msg1-FDM", &MSG1_FDM), r("msg1-FrequencyStart", &MSG1_FREQUENCY_START),
    r("zeroCorrelationZoneConfig", &ZERO_CORRELATION_ZONE_CONFIG), r("preambleReceivedTargetPower", &PREAMBLE_RECEIVED_TARGET_POWER),
    r("preambleTransMax", &PREAMBLE_TRANS_MAX), r("powerRampingStep", &POWER_RAMPING_STEP), r("ra-ResponseWindow", &RA_RESPONSE_WINDOW)
});
int!(TOTAL_NUMBER_OF_RA_PREAMBLES, 1, 63);
en!(CB_PREAMBLES_16, ["n4", "n8", "n12", "n16", "n20", "n24", "n28", "n32", "n36", "n40", "n44", "n48", "n52", "n56", "n60", "n64"]);
en!(CB_PREAMBLES_8, ["n4", "n8", "n12", "n16", "n20", "n24", "n28", "n32"]);
int!(SSB_PER_RO_4, 1, 16);
int!(SSB_PER_RO_8, 1, 8);
int!(SSB_PER_RO_16, 1, 4);
choice!(SSB_PER_RACH_OCCASION_AND_CB {
    ("oneEighth", &CB_PREAMBLES_16), ("oneFourth", &CB_PREAMBLES_16), ("oneHalf", &CB_PREAMBLES_16), ("one", &CB_PREAMBLES_16),
    ("two", &CB_PREAMBLES_8), ("four", &SSB_PER_RO_4), ("eight", &SSB_PER_RO_8), ("sixteen", &SSB_PER_RO_16)
});
en!(RA_MSG3_SIZE_GROUP_A, ["b56", "b144", "b208", "b256", "b282", "b480", "b640", "b800", "b1000", "b72", "spare6", "spare5", "spare4", "spare3", "spare2", "spare1"]);
en!(MESSAGE_POWER_OFFSET_GROUP_B, ["minusinfinity", "dB0", "dB5", "dB8", "dB10", "dB12", "dB15", "dB18"]);
int!(NUMBER_OF_RA_PREAMBLES_GROUP_A, 1, 64);
seq!(GROUP_B_CONFIGURED { r("ra-Msg3SizeGroupA", &RA_MSG3_SIZE_GROUP_A), r("messagePowerOffsetGroupB", &MESSAGE_POWER_OFFSET_GROUP_B), r("numberOfRA-PreamblesGroupA", &NUMBER_OF_RA_PREAMBLES_GROUP_A) });
en!(RA_CONTENTION_RESOLUTION_TIMER, ["sf8", "sf16", "sf24", "sf32", "sf40", "sf48", "sf56", "sf64"]);
int!(PRACH_ROOT_L839, 0, 837);
int!(PRACH_ROOT_L139, 0, 137);
choice!(PRACH_ROOT_SEQUENCE_INDEX { ("l839", &PRACH_ROOT_L839), ("l139", &PRACH_ROOT_L139) });
en!(RESTRICTED_SET_CONFIG, ["unrestrictedSet", "restrictedSetTypeA", "restrictedSetTypeB"]);
int!(RSRP_RANGE_COMMON, 0, 127);
seq!(RACH_CONFIG_COMMON ext {
    r("rach-ConfigGeneric", &RACH_CONFIG_GENERIC), o("totalNumberOfRA-Preambles", &TOTAL_NUMBER_OF_RA_PREAMBLES),
    o("ssb-perRACH-OccasionAndCB-PreamblesPerSSB", &SSB_PER_RACH_OCCASION_AND_CB), o("groupBconfigured", &GROUP_B_CONFIGURED),
    r("ra-ContentionResolutionTimer", &RA_CONTENTION_RESOLUTION_TIMER), o("rsrp-ThresholdSSB", &RSRP_RANGE_COMMON),
    o("rsrp-ThresholdSSB-SUL", &RSRP_RANGE_COMMON), r("prach-RootSequenceIndex", &PRACH_ROOT_SEQUENCE_INDEX),
    o("msg1-SubcarrierSpacing", &SUBCARRIER_SPACING), r("restrictedSetConfig", &RESTRICTED_SET_CONFIG), o("msg3-transformPrecoder", &ENUM_ENABLED)
});
setuprel!(RACH_CONFIG_COMMON_SETUP, &RACH_CONFIG_COMMON);

// ---- PUSCH / PUCCH common ----
int!(K2, 0, 32);
seq!(PUSCH_TIME_DOMAIN_RESOURCE_ALLOCATION { o("k2", &K2), r("mappingType", &MAPPING_TYPE), r("startSymbolAndLength", &START_SYMBOL_AND_LENGTH) });
list!(PUSCH_TIME_DOMAIN_ALLOCATION_LIST, 1, 16, &PUSCH_TIME_DOMAIN_RESOURCE_ALLOCATION);
int!(MSG3_DELTA_PREAMBLE, -1, 6);
int!(P0_NOMINAL, -202, 24);
seq!(PUSCH_CONFIG_COMMON ext {
    o("groupHoppingEnabledTransformPrecoding", &ENUM_ENABLED), o("pusch-TimeDomainAllocationList", &PUSCH_TIME_DOMAIN_ALLOCATION_LIST),
    o("msg3-DeltaPreamble", &MSG3_DELTA_PREAMBLE), o("p0-NominalWithGrant", &P0_NOMINAL)
});
setuprel!(PUSCH_CONFIG_COMMON_SETUP, &PUSCH_CONFIG_COMMON);
int!(PUCCH_RESOURCE_COMMON, 0, 15);
en!(PUCCH_GROUP_HOPPING, ["neither", "enable", "disable"]);
int!(HOPPING_ID, 0, 1023);
seq!(PUCCH_CONFIG_COMMON ext {
    o("pucch-ResourceCommon", &PUCCH_RESOURCE_COMMON), r("pucch-GroupHopping", &PUCCH_GROUP_HOPPING), o("hoppingId", &HOPPING_ID), o("p0-nominal", &P0_NOMINAL)
});
setuprel!(PUCCH_CONFIG_COMMON_SETUP, &PUCCH_CONFIG_COMMON);
seq!(BWP_UPLINK_COMMON ext {
    r("genericParameters", &BWP), o("rach-ConfigCommon", &RACH_CONFIG_COMMON_SETUP), o("pusch-ConfigCommon", &PUSCH_CONFIG_COMMON_SETUP),
    o("pucch-ConfigCommon", &PUCCH_CONFIG_COMMON_SETUP)
});

// ---- TDD pattern ----
en!(TDD_PERIODICITY, ["ms0p5", "ms0p625", "ms1", "ms1p25", "ms2", "ms2p5", "ms5", "ms10"]);
en!(TDD_PERIODICITY_V1530, ["ms3", "ms4"]);
int!(NROF_SLOTS, 0, 320);
int!(NROF_SYMBOLS, 0, 13);
seq!(TDD_UL_DL_PATTERN ext {
    r("dl-UL-TransmissionPeriodicity", &TDD_PERIODICITY), r("nrofDownlinkSlots", &NROF_SLOTS), r("nrofDownlinkSymbols", &NROF_SYMBOLS),
    r("nrofUplinkSlots", &NROF_SLOTS), r("nrofUplinkSymbols", &NROF_SYMBOLS)
} adds { grp(&[o("dl-UL-TransmissionPeriodicity-v1530", &TDD_PERIODICITY_V1530)]) });
seq!(TDD_UL_DL_CONFIG_COMMON ext { r("referenceSubcarrierSpacing", &SUBCARRIER_SPACING), r("pattern1", &TDD_UL_DL_PATTERN), o("pattern2", &TDD_UL_DL_PATTERN) });

// ---- Frequency info ----
int!(FREQ_BAND_INDICATOR_NR_BWP, 1, 1024);
int!(ADDITIONAL_SPECTRUM_EMISSION, 0, 7);
seq!(NR_NS_PMAX_VALUE { o("additionalPmax", &P_MAX), r("additionalSpectrumEmission", &ADDITIONAL_SPECTRUM_EMISSION) });
list!(NR_NS_PMAX_LIST, 1, 8, &NR_NS_PMAX_VALUE);
seq!(NR_MULTI_BAND_INFO { o("freqBandIndicatorNR", &FREQ_BAND_INDICATOR_NR_BWP), o("nr-NS-PmaxList", &NR_NS_PMAX_LIST) });
list!(MULTI_FREQUENCY_BAND_LIST_NR_SIB, 1, 8, &NR_MULTI_BAND_INFO);
int!(OFFSET_TO_CARRIER, 0, 2199);
int!(CARRIER_BANDWIDTH, 1, 275);
int!(TX_DIRECT_CURRENT_LOCATION, 0, 4095);
seq!(SCS_SPECIFIC_CARRIER ext {
    r("offsetToCarrier", &OFFSET_TO_CARRIER), r("subcarrierSpacing", &SUBCARRIER_SPACING), r("carrierBandwidth", &CARRIER_BANDWIDTH)
} adds { grp(&[o("txDirectCurrentLocation", &TX_DIRECT_CURRENT_LOCATION)]) });
list!(SCS_SPECIFIC_CARRIER_LIST, 1, 5, &SCS_SPECIFIC_CARRIER);
int!(OFFSET_TO_POINT_A, 0, 2199);
seq!(FREQUENCY_INFO_DL_SIB {
    r("frequencyBandList", &MULTI_FREQUENCY_BAND_LIST_NR_SIB), r("offsetToPointA", &OFFSET_TO_POINT_A), r("scs-SpecificCarrierList", &SCS_SPECIFIC_CARRIER_LIST)
});
seq!(FREQUENCY_INFO_UL_SIB ext {
    o("frequencyBandList", &MULTI_FREQUENCY_BAND_LIST_NR_SIB), o("absoluteFrequencyPointA", &ARFCN_NR), r("scs-SpecificCarrierList", &SCS_SPECIFIC_CARRIER_LIST),
    o("p-Max", &P_MAX), o("frequencyShift7p5khz", &ENUM_TRUE)
});

// ---- BCCH / PCCH config ----
en!(MODIFICATION_PERIOD_COEFF, ["n2", "n4", "n8", "n16"]);
seq!(BCCH_CONFIG ext { r("modificationPeriodCoeff", &MODIFICATION_PERIOD_COEFF) });
int!(PF_OFFSET_HALF, 0, 1);
int!(PF_OFFSET_QUARTER, 0, 3);
int!(PF_OFFSET_EIGHTH, 0, 7);
int!(PF_OFFSET_SIXTEENTH, 0, 15);
choice!(N_AND_PAGING_FRAME_OFFSET {
    ("oneT", &NULL), ("halfT", &PF_OFFSET_HALF), ("quarterT", &PF_OFFSET_QUARTER), ("oneEighthT", &PF_OFFSET_EIGHTH), ("oneSixteenthT", &PF_OFFSET_SIXTEENTH)
});
en!(PAGING_NS, ["four", "two", "one"]);
seq!(PCCH_CONFIG ext {
    r("defaultPagingCycle", &PAGING_CYCLE_COMMON), r("nAndPagingFrameOffset", &N_AND_PAGING_FRAME_OFFSET), r("ns", &PAGING_NS),
    o("firstPDCCH-MonitoringOccasionOfPO", &FIRST_PDCCH_MONITORING_OCCASION_OF_PO)
});
en!(PAGING_CYCLE_COMMON, ["rf32", "rf64", "rf128", "rf256"]);

// ---- Downlink/Uplink config common ----
seq!(DOWNLINK_CONFIG_COMMON_SIB ext {
    r("frequencyInfoDL", &FREQUENCY_INFO_DL_SIB), r("initialDownlinkBWP", &BWP_DOWNLINK_COMMON), r("bcch-Config", &BCCH_CONFIG), r("pcch-Config", &PCCH_CONFIG)
});
seq!(UPLINK_CONFIG_COMMON_SIB {
    r("frequencyInfoUL", &FREQUENCY_INFO_UL_SIB), r("initialUplinkBWP", &BWP_UPLINK_COMMON), r("timeAlignmentTimerCommon", &TIME_ALIGNMENT_TIMER_COMMON)
});
en!(TIME_ALIGNMENT_TIMER_COMMON, ["ms500", "ms750", "ms1280", "ms1920", "ms2560", "ms5120", "ms10240", "infinity"]);
en!(N_TIMING_ADVANCE_OFFSET, ["n0", "n25600", "n39936"]);
en!(SSB_PERIODICITY_SERVING_CELL, ["ms5", "ms10", "ms20", "ms40", "ms80", "ms160", "spare2", "spare1"]);
bits!(BITS8_SSB, 8);
seq!(SSB_POSITIONS_IN_BURST_SIB { r("inOneGroup", &BITS8_SSB), o("groupPresence", &BITS8_SSB) });
int!(SS_PBCH_BLOCK_POWER, -60, 50);
seq!(SERVING_CELL_CONFIG_COMMON_SIB ext {
    r("downlinkConfigCommon", &DOWNLINK_CONFIG_COMMON_SIB), o("uplinkConfigCommon", &UPLINK_CONFIG_COMMON_SIB),
    o("supplementaryUplink", &UPLINK_CONFIG_COMMON_SIB), o("n-TimingAdvanceOffset", &N_TIMING_ADVANCE_OFFSET),
    r("ssb-PositionsInBurst", &SSB_POSITIONS_IN_BURST_SIB), r("ssb-PeriodicityServingCell", &SSB_PERIODICITY_SERVING_CELL),
    o("tdd-UL-DL-ConfigurationCommon", &TDD_UL_DL_CONFIG_COMMON), r("ss-PBCH-BlockPower", &SS_PBCH_BLOCK_POWER)
});

// ---- ServingCellConfigCommon (dedicated signalling version) ----
bits!(BITS4_SSB, 4);
bits!(BITS64_SSB, 64);
choice!(SSB_POSITIONS_IN_BURST { ("shortBitmap", &BITS4_SSB), ("mediumBitmap", &BITS8_SSB), ("longBitmap", &BITS64_SSB) });
en!(DMRS_TYPE_A_POSITION_SCC, ["pos2", "pos3"]);
seq!(FREQUENCY_INFO_DL ext {
    o("absoluteFrequencySSB", &ARFCN_NR), r("frequencyBandList", &MULTI_FREQUENCY_BAND_LIST_NR), r("absoluteFrequencyPointA", &ARFCN_NR),
    r("scs-SpecificCarrierList", &SCS_SPECIFIC_CARRIER_LIST)
});
int!(FREQ_BAND_INDICATOR_NR_L, 1, 1024);
list!(MULTI_FREQUENCY_BAND_LIST_NR, 1, 8, &FREQ_BAND_INDICATOR_NR_L);
seq!(DOWNLINK_CONFIG_COMMON ext {
    o("frequencyInfoDL", &FREQUENCY_INFO_DL), o("initialDownlinkBWP", &BWP_DOWNLINK_COMMON)
});
seq!(FREQUENCY_INFO_UL ext {
    o("frequencyBandList", &MULTI_FREQUENCY_BAND_LIST_NR), o("absoluteFrequencyPointA", &ARFCN_NR), r("scs-SpecificCarrierList", &SCS_SPECIFIC_CARRIER_LIST),
    o("additionalSpectrumEmission", &ADDITIONAL_SPECTRUM_EMISSION), o("p-Max", &P_MAX), o("frequencyShift7p5khz", &ENUM_TRUE)
});
seq!(UPLINK_CONFIG_COMMON {
    o("frequencyInfoUL", &FREQUENCY_INFO_UL), o("initialUplinkBWP", &BWP_UPLINK_COMMON), r("dummy", &TIME_ALIGNMENT_TIMER_COMMON)
});
int!(RATE_MATCH_PATTERN_ID, 0, 3);
bits!(RB_BITMAP_275, 275);
bits!(SYMBOLS_ONE_SLOT, 14);
bits!(SYMBOLS_TWO_SLOTS, 28);
choice!(SYMBOLS_IN_RESOURCE_BLOCK { ("oneSlot", &SYMBOLS_ONE_SLOT), ("twoSlots", &SYMBOLS_TWO_SLOTS) });
bits!(PERIOD_BITS_2, 2);
bits!(PERIOD_BITS_4, 4);
bits!(PERIOD_BITS_5, 5);
bits!(PERIOD_BITS_8, 8);
bits!(PERIOD_BITS_10, 10);
bits!(PERIOD_BITS_20, 20);
bits!(PERIOD_BITS_40, 40);
choice!(PERIODICITY_AND_PATTERN ext {
    ("n2", &PERIOD_BITS_2), ("n4", &PERIOD_BITS_4), ("n5", &PERIOD_BITS_5), ("n8", &PERIOD_BITS_8), ("n10", &PERIOD_BITS_10),
    ("n20", &PERIOD_BITS_20), ("n40", &PERIOD_BITS_40)
} adds { });
seq!(RATE_MATCH_BITMAPS ext {
    r("resourceBlocks", &RB_BITMAP_275), r("symbolsInResourceBlock", &SYMBOLS_IN_RESOURCE_BLOCK), o("periodicityAndPattern", &PERIODICITY_AND_PATTERN)
});
choice!(RATE_MATCH_PATTERN_TYPE { ("bitmaps", &RATE_MATCH_BITMAPS), ("controlResourceSet", &CORESET_ID) });
en!(RATE_MATCH_DUMMY, ["dynamic", "semiStatic"]);
seq!(RATE_MATCH_PATTERN ext {
    r("rateMatchPatternId", &RATE_MATCH_PATTERN_ID), r("patternType", &RATE_MATCH_PATTERN_TYPE),
    o("subcarrierSpacing", &SUBCARRIER_SPACING), r("dummy", &RATE_MATCH_DUMMY)
} adds { grp(&[o("controlResourceSet-r16", &CORESET_ID_R16)]) });
list!(RATE_MATCH_PATTERN_LIST, 1, 4, &RATE_MATCH_PATTERN);
list!(RATE_MATCH_PATTERN_ID_LIST, 1, 4, &RATE_MATCH_PATTERN_ID);
seq!(SERVING_CELL_CONFIG_COMMON ext {
    o("physCellId", &PHYS_CELL_ID), o("downlinkConfigCommon", &DOWNLINK_CONFIG_COMMON), o("uplinkConfigCommon", &UPLINK_CONFIG_COMMON),
    o("supplementaryUplinkConfig", &UPLINK_CONFIG_COMMON), o("n-TimingAdvanceOffset", &N_TIMING_ADVANCE_OFFSET),
    o("ssb-PositionsInBurst", &SSB_POSITIONS_IN_BURST), o("ssb-periodicityServingCell", &SSB_PERIODICITY_SERVING_CELL),
    r("dmrs-TypeA-Position", &DMRS_TYPE_A_POSITION_SCC), o("lte-CRS-ToMatchAround", &UNSUP_SCC),
    o("rateMatchPatternToAddModList", &RATE_MATCH_PATTERN_LIST), o("rateMatchPatternToReleaseList", &RATE_MATCH_PATTERN_ID_LIST),
    o("ssbSubcarrierSpacing", &SUBCARRIER_SPACING), o("tdd-UL-DL-ConfigurationCommon", &TDD_UL_DL_CONFIG_COMMON),
    r("ss-PBCH-BlockPower", &SS_PBCH_BLOCK_POWER)
} adds {
    // WP-NTN02: only `ntn-Config-r17` (3rd addition group) is modelled; the other additions stay opaque.
    grp(&[o("channelAccessMode-r16", &UNSUP_SCC), o("discoveryBurstWindowLength-r16", &UNSUP_SCC), o("ssb-PositionQCL-r16", &UNSUP_SCC), o("highSpeedConfig-r16", &UNSUP_SCC)]),
    grp(&[
        o("highSpeedConfig-v1700", &UNSUP_SCC), o("channelAccessMode2-r17", &UNSUP_SCC), o("discoveryBurstWindowLength-r17", &UNSUP_SCC),
        o("ssb-PositionQCL-r17", &UNSUP_SCC), o("highSpeedConfigFR2-r17", &UNSUP_SCC), o("uplinkConfigCommon-v1700", &UNSUP_SCC),
        o("ntn-Config-r17", &super::ies_ntn::NTN_CONFIG)
    ])
});
static UNSUP_SCC: Ty = Ty::Unsupported;
