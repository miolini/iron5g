//! Measurement configuration and results (TS 38.331 6.3.2). Staged.

use super::engine::*;
use super::ies_common::*;


int!(RSRP_RANGE, 0, 127);
int!(RSRQ_RANGE, 0, 127);
int!(SINR_RANGE, 0, 127);
seq!(MEAS_QUANTITY_RESULTS { o("rsrp", &RSRP_RANGE), o("rsrq", &RSRQ_RANGE), o("sinr", &SINR_RANGE) });
int!(SSB_INDEX, 0, 63);
int!(CSI_RS_INDEX, 0, 95);
seq!(RESULTS_PER_SSB_INDEX { r("ssb-Index", &SSB_INDEX), o("ssb-Results", &MEAS_QUANTITY_RESULTS) });
seq!(RESULTS_PER_CSI_RS_INDEX { r("csi-RS-Index", &CSI_RS_INDEX), o("csi-RS-Results", &MEAS_QUANTITY_RESULTS) });
list!(RESULTS_PER_SSB_INDEX_LIST, 1, 32, &RESULTS_PER_SSB_INDEX);
list!(RESULTS_PER_CSI_RS_INDEX_LIST, 1, 32, &RESULTS_PER_CSI_RS_INDEX);
seq!(MEAS_RESULT_CELL_RESULTS { o("resultsSSB-Cell", &MEAS_QUANTITY_RESULTS), o("resultsCSI-RS-Cell", &MEAS_QUANTITY_RESULTS) });
seq!(MEAS_RESULT_RS_INDEX_RESULTS { o("resultsSSB-Indexes", &RESULTS_PER_SSB_INDEX_LIST), o("resultsCSI-RS-Indexes", &RESULTS_PER_CSI_RS_INDEX_LIST) });
seq!(MEAS_RESULT_NR_INNER { r("cellResults", &MEAS_RESULT_CELL_RESULTS), o("rsIndexResults", &MEAS_RESULT_RS_INDEX_RESULTS) });
seq!(MEAS_RESULT_NR ext { o("physCellId", &PHYS_CELL_ID), r("measResult", &MEAS_RESULT_NR_INNER) } adds { grp(&[o("cgi-Info", &Ty::Unsupported)]) });
seq!(MEAS_RESULT_SERV_MO ext { r("servCellId", &SERV_CELL_INDEX), r("measResultServingCell", &MEAS_RESULT_NR), o("measResultBestNeighCell", &MEAS_RESULT_NR) });
list!(MEAS_RESULT_SERV_MO_LIST, 1, 32, &MEAS_RESULT_SERV_MO);
list!(MEAS_RESULT_LIST_NR, 1, 8, &MEAS_RESULT_NR);
choice!(MEAS_RESULT_NEIGH_CELLS ext { ("measResultListNR", &MEAS_RESULT_LIST_NR) } adds { ("measResultListEUTRA", &Ty::Unsupported) });
seq!(MEAS_RESULTS ext {
    r("measId", &MEAS_ID), r("measResultServingMOList", &MEAS_RESULT_SERV_MO_LIST), o("measResultNeighCells", &MEAS_RESULT_NEIGH_CELLS)
});

// ---- MeasConfig (6.3.2) ----
int!(MEAS_QUANTITY_CONFIG_INDEX, 1, 2);
en!(Q_OFFSET_RANGE, ["dB-24", "dB-22", "dB-20", "dB-18", "dB-16", "dB-14", "dB-12", "dB-10", "dB-8", "dB-6", "dB-5", "dB-4", "dB-3", "dB-2", "dB-1", "dB0", "dB1", "dB2", "dB3", "dB4", "dB5", "dB6", "dB8", "dB10", "dB12", "dB14", "dB16", "dB18", "dB20", "dB22", "dB24"]);
seq!(Q_OFFSET_RANGE_LIST {
    o("rsrpOffsetSSB", &Q_OFFSET_RANGE), o("rsrqOffsetSSB", &Q_OFFSET_RANGE), o("sinrOffsetSSB", &Q_OFFSET_RANGE),
    o("rsrpOffsetCSI-RS", &Q_OFFSET_RANGE), o("rsrqOffsetCSI-RS", &Q_OFFSET_RANGE), o("sinrOffsetCSI-RS", &Q_OFFSET_RANGE)
});
list!(PCI_LIST, 1, 32, &PHYS_CELL_ID);
seq!(CELLS_TO_ADD_MOD { r("physCellId", &PHYS_CELL_ID), r("cellIndividualOffset", &Q_OFFSET_RANGE_LIST) });
list!(CELLS_TO_ADD_MOD_LIST, 1, 32, &CELLS_TO_ADD_MOD);
int!(PCI_RANGE_INDEX, 1, 8);
list!(PCI_RANGE_INDEX_LIST, 1, 8, &PCI_RANGE_INDEX);
en!(PCI_RANGE_N, ["n4", "n8", "n12", "n16", "n24", "n32", "n48", "n64", "n84", "n96", "n128", "n168", "n252", "n504", "n1008", "spare1"]);
seq!(PCI_RANGE { r("start", &PHYS_CELL_ID), o("range", &PCI_RANGE_N) });
seq!(PCI_RANGE_ELEMENT { r("pci-RangeIndex", &PCI_RANGE_INDEX), r("pci-Range", &PCI_RANGE) });
list!(PCI_RANGE_ELEMENT_LIST, 1, 8, &PCI_RANGE_ELEMENT);
seq!(THRESHOLD_NR { o("thresholdRSRP", &RSRP_RANGE), o("thresholdRSRQ", &RSRQ_RANGE), o("thresholdSINR", &SINR_RANGE) });
bits!(SSB_TO_MEASURE_4, 4);
bits!(SSB_TO_MEASURE_8, 8);
bits!(SSB_TO_MEASURE_64, 64);
choice!(SSB_TO_MEASURE { ("shortBitmap", &SSB_TO_MEASURE_4), ("mediumBitmap", &SSB_TO_MEASURE_8), ("longBitmap", &SSB_TO_MEASURE_64) });
setuprel!(SSB_TO_MEASURE_SETUP, &SSB_TO_MEASURE);
bits!(MEASUREMENT_SLOTS, 1, 80);
int!(END_SYMBOL, 0, 3);
seq!(SS_RSSI_MEASUREMENT { r("measurementSlots", &MEASUREMENT_SLOTS), r("endSymbol", &END_SYMBOL) });
seq!(SSB_CONFIG_MOBILITY ext {
    o("ssb-ToMeasure", &SSB_TO_MEASURE_SETUP), r("deriveSSB-IndexFromCell", &BOOL), o("ss-RSSI-Measurement", &SS_RSSI_MEASUREMENT)
});
seq!(REFERENCE_SIGNAL_CONFIG { o("ssb-ConfigMobility", &SSB_CONFIG_MOBILITY), o("csi-rs-ResourceConfigMobility", &UNSUP_MEAS) });
static UNSUP_MEAS: Ty = Ty::Unsupported;
en!(SSB_MTC2_PERIODICITY, ["sf5", "sf10", "sf20", "sf40", "sf80", "spare3", "spare2", "spare1"]);
list!(PCI_LIST_SMTC2, 1, 64, &PHYS_CELL_ID);
seq!(SSB_MTC2 { o("pci-List", &PCI_LIST_SMTC2), r("periodicity", &SSB_MTC2_PERIODICITY) });
int!(NROF_SS_BLOCKS_TO_AVERAGE, 2, 16);
en!(MEAS_CYCLE_SCELL, ["sf160", "sf256", "sf320", "sf512", "sf640", "sf1024", "sf1280"]);
int!(FREQ_BAND_INDICATOR_NR_MEAS, 1, 1024);
pub static MEAS_OBJECT_NR: Ty = Ty::Seq(&SeqDef { ext: false, adds: &[], root: &[
    o("ssbFrequency", &ARFCN_NR), o("ssbSubcarrierSpacing", &SUBCARRIER_SPACING), o("smtc1", &super::ies_cell::SSB_MTC), o("smtc2", &SSB_MTC2),
    o("refFreqCSI-RS", &ARFCN_NR), r("referenceSignalConfig", &REFERENCE_SIGNAL_CONFIG),
    o("absThreshSS-BlocksConsolidation", &THRESHOLD_NR), o("absThreshCSI-RS-Consolidation", &THRESHOLD_NR),
    o("nrofSS-BlocksToAverage", &NROF_SS_BLOCKS_TO_AVERAGE), o("nrofCSI-RS-ResourcesToAverage", &NROF_SS_BLOCKS_TO_AVERAGE),
    r("quantityConfigIndex", &MEAS_QUANTITY_CONFIG_INDEX), r("offsetMO", &Q_OFFSET_RANGE_LIST),
    o("cellsToRemoveList", &PCI_LIST), o("cellsToAddModList", &CELLS_TO_ADD_MOD_LIST),
    o("excludedCellsToRemoveList", &PCI_RANGE_INDEX_LIST), o("excludedCellsToAddModList", &PCI_RANGE_ELEMENT_LIST),
    o("allowedCellsToRemoveList", &PCI_RANGE_INDEX_LIST), o("allowedCellsToAddModList", &PCI_RANGE_ELEMENT_LIST)
] });
choice!(MEAS_OBJECT ext { ("measObjectNR", &MEAS_OBJECT_NR), ("measObjectEUTRA", &UNSUP_MEAS) } adds { });
seq!(MEAS_OBJECT_TO_ADD_MOD { r("measObjectId", &MEAS_OBJECT_ID), r("measObject", &MEAS_OBJECT) });
list!(MEAS_OBJECT_TO_REMOVE_LIST, 1, 64, &MEAS_OBJECT_ID);
list!(MEAS_OBJECT_TO_ADD_MOD_LIST, 1, 64, &MEAS_OBJECT_TO_ADD_MOD);

en!(NR_RS_TYPE, ["ssb", "csi-rs"]);
en!(REPORT_INTERVAL, ["ms120", "ms240", "ms480", "ms640", "ms1024", "ms2048", "ms5120", "ms10240", "ms20480", "ms40960", "min1", "min6", "min12", "min30"]);
en!(REPORT_AMOUNT, ["r1", "r2", "r4", "r8", "r16", "r32", "r64", "infinity"]);
seq!(MEAS_REPORT_QUANTITY { r("rsrp", &BOOL), r("rsrq", &BOOL), r("sinr", &BOOL) });
int!(MAX_REPORT_CELLS, 1, 8);
int!(MAX_NROF_RS_INDEXES_TO_REPORT, 1, 32);
seq!(PERIODICAL_REPORT_CONFIG ext {
    r("rsType", &NR_RS_TYPE), r("reportInterval", &REPORT_INTERVAL), r("reportAmount", &REPORT_AMOUNT),
    r("reportQuantityCell", &MEAS_REPORT_QUANTITY), r("maxReportCells", &MAX_REPORT_CELLS),
    o("reportQuantityRS-Indexes", &MEAS_REPORT_QUANTITY), o("maxNrofRS-IndexesToReport", &MAX_NROF_RS_INDEXES_TO_REPORT),
    r("includeBeamMeasurements", &BOOL), r("useAllowedCellList", &BOOL)
});
choice!(MEAS_TRIGGER_QUANTITY { ("rsrp", &RSRP_RANGE), ("rsrq", &RSRQ_RANGE), ("sinr", &SINR_RANGE) });
int!(OFFSET_30, -30, 30);
choice!(MEAS_TRIGGER_QUANTITY_OFFSET { ("rsrp", &OFFSET_30), ("rsrq", &OFFSET_30), ("sinr", &OFFSET_30) });
int!(HYSTERESIS, 0, 30);
en!(TIME_TO_TRIGGER, ["ms0", "ms40", "ms64", "ms80", "ms100", "ms128", "ms160", "ms256", "ms320", "ms480", "ms512", "ms640", "ms1024", "ms1280", "ms2560", "ms5120"]);
seq!(EVENT_A1 { r("a1-Threshold", &MEAS_TRIGGER_QUANTITY), r("reportOnLeave", &BOOL), r("hysteresis", &HYSTERESIS), r("timeToTrigger", &TIME_TO_TRIGGER) });
seq!(EVENT_A2 { r("a2-Threshold", &MEAS_TRIGGER_QUANTITY), r("reportOnLeave", &BOOL), r("hysteresis", &HYSTERESIS), r("timeToTrigger", &TIME_TO_TRIGGER) });
seq!(EVENT_A3 { r("a3-Offset", &MEAS_TRIGGER_QUANTITY_OFFSET), r("reportOnLeave", &BOOL), r("hysteresis", &HYSTERESIS), r("timeToTrigger", &TIME_TO_TRIGGER), r("useAllowedCellList", &BOOL) });
seq!(EVENT_A4 { r("a4-Threshold", &MEAS_TRIGGER_QUANTITY), r("reportOnLeave", &BOOL), r("hysteresis", &HYSTERESIS), r("timeToTrigger", &TIME_TO_TRIGGER), r("useAllowedCellList", &BOOL) });
seq!(EVENT_A5 { r("a5-Threshold1", &MEAS_TRIGGER_QUANTITY), r("a5-Threshold2", &MEAS_TRIGGER_QUANTITY), r("reportOnLeave", &BOOL), r("hysteresis", &HYSTERESIS), r("timeToTrigger", &TIME_TO_TRIGGER), r("useAllowedCellList", &BOOL) });
seq!(EVENT_A6 { r("a6-Offset", &MEAS_TRIGGER_QUANTITY_OFFSET), r("reportOnLeave", &BOOL), r("hysteresis", &HYSTERESIS), r("timeToTrigger", &TIME_TO_TRIGGER), r("useAllowedCellList", &BOOL) });
choice!(EVENT_ID ext { ("eventA1", &EVENT_A1), ("eventA2", &EVENT_A2), ("eventA3", &EVENT_A3), ("eventA4", &EVENT_A4), ("eventA5", &EVENT_A5), ("eventA6", &EVENT_A6) } adds { });
en!(REPORT_ADD_NEIGH_MEAS, ["setup"]);
seq!(EVENT_TRIGGER_CONFIG ext {
    r("eventId", &EVENT_ID), r("rsType", &NR_RS_TYPE), r("reportInterval", &REPORT_INTERVAL), r("reportAmount", &REPORT_AMOUNT),
    r("reportQuantityCell", &MEAS_REPORT_QUANTITY), r("maxReportCells", &MAX_REPORT_CELLS),
    o("reportQuantityRS-Indexes", &MEAS_REPORT_QUANTITY), o("maxNrofRS-IndexesToReport", &MAX_NROF_RS_INDEXES_TO_REPORT),
    r("includeBeamMeasurements", &BOOL), o("reportAddNeighMeas", &REPORT_ADD_NEIGH_MEAS)
});
en!(USE_AUTONOMOUS_GAPS_R16, ["setup"]);
seq!(REPORT_CGI ext { r("cellForWhichToReportCGI", &PHYS_CELL_ID) } adds { grp(&[o("useAutonomousGaps-r16", &USE_AUTONOMOUS_GAPS_R16)]) });
choice!(REPORT_CONFIG_NR_TYPE ext {
    ("periodical", &PERIODICAL_REPORT_CONFIG), ("eventTriggered", &EVENT_TRIGGER_CONFIG)
} adds { ("reportCGI", &REPORT_CGI), ("reportSFTD", &UNSUP_MEAS) });
seq!(REPORT_CONFIG_NR { r("reportType", &REPORT_CONFIG_NR_TYPE) });
choice!(REPORT_CONFIG ext { ("reportConfigNR", &REPORT_CONFIG_NR) } adds { ("reportConfigInterRAT", &UNSUP_MEAS) });
seq!(REPORT_CONFIG_TO_ADD_MOD { r("reportConfigId", &REPORT_CONFIG_ID), r("reportConfig", &REPORT_CONFIG) });
list!(REPORT_CONFIG_TO_REMOVE_LIST, 1, 64, &REPORT_CONFIG_ID);
list!(REPORT_CONFIG_TO_ADD_MOD_LIST, 1, 64, &REPORT_CONFIG_TO_ADD_MOD);
seq!(MEAS_ID_TO_ADD_MOD { r("measId", &MEAS_ID), r("measObjectId", &MEAS_OBJECT_ID), r("reportConfigId", &REPORT_CONFIG_ID) });
list!(MEAS_ID_TO_REMOVE_LIST, 1, 64, &MEAS_ID);
list!(MEAS_ID_TO_ADD_MOD_LIST, 1, 64, &MEAS_ID_TO_ADD_MOD);
choice!(S_MEASURE_CONFIG { ("ssb-RSRP", &RSRP_RANGE), ("csi-RSRP", &RSRP_RANGE) });
en!(FILTER_COEFFICIENT, ["fc0", "fc1", "fc2", "fc3", "fc4", "fc5", "fc6", "fc7", "fc8", "fc9", "fc11", "fc13", "fc15", "fc17", "fc19", "spare1"], ext []);
seq!(FILTER_CONFIG { o("filterCoefficientRSRP", &FILTER_COEFFICIENT), o("filterCoefficientRSRQ", &FILTER_COEFFICIENT), o("filterCoefficientRS-SINR", &FILTER_COEFFICIENT) });
seq!(QUANTITY_CONFIG_RS { r("ssb-FilterConfig", &FILTER_CONFIG), r("csi-RS-FilterConfig", &FILTER_CONFIG) });
seq!(QUANTITY_CONFIG_NR { r("quantityConfigCell", &QUANTITY_CONFIG_RS), o("quantityConfigRS-Index", &QUANTITY_CONFIG_RS) });
list!(QUANTITY_CONFIG_NR_LIST, 1, 2, &QUANTITY_CONFIG_NR);
seq!(QUANTITY_CONFIG ext { o("quantityConfigNR-List", &QUANTITY_CONFIG_NR_LIST) } adds { grp(&[o("quantityConfigEUTRA", &FILTER_CONFIG)]) });
en!(GAP_MGL, ["ms1dot5", "ms3", "ms3dot5", "ms4", "ms5dot5", "ms6"]);
en!(GAP_MGL_R16, ["ms10", "ms20"]);
en!(GAP_MGRP, ["ms20", "ms40", "ms80", "ms160"]);
en!(GAP_MGTA, ["ms0", "ms0dot25", "ms0dot5"]);
en!(REF_SERV_CELL_INDICATOR, ["pCell", "pSCell", "mcg-sCell", "scg-sCell"]);
int!(GAP_OFFSET, 0, 159);
seq!(GAP_CONFIG ext { r("gapOffset", &GAP_OFFSET), r("mgl", &GAP_MGL), r("mgrp", &GAP_MGRP), r("mgta", &GAP_MGTA) } adds {
    grp(&[o("refServCellIndicator", &REF_SERV_CELL_INDICATOR)]), grp(&[o("refFR2ServCellAsyncCA-r16", &SERV_CELL_INDEX), o("mgl-r16", &GAP_MGL_R16)])
});
setuprel!(GAP_CONFIG_SETUP, &GAP_CONFIG);
seq!(MEAS_GAP_CONFIG ext { o("gapFR2", &GAP_CONFIG_SETUP) } adds { grp(&[o("gapFR1", &GAP_CONFIG_SETUP), o("gapUE", &GAP_CONFIG_SETUP)]) });
seq!(MEAS_CONFIG ext {
    o("measObjectToRemoveList", &MEAS_OBJECT_TO_REMOVE_LIST), o("measObjectToAddModList", &MEAS_OBJECT_TO_ADD_MOD_LIST),
    o("reportConfigToRemoveList", &REPORT_CONFIG_TO_REMOVE_LIST), o("reportConfigToAddModList", &REPORT_CONFIG_TO_ADD_MOD_LIST),
    o("measIdToRemoveList", &MEAS_ID_TO_REMOVE_LIST), o("measIdToAddModList", &MEAS_ID_TO_ADD_MOD_LIST),
    o("s-MeasureConfig", &S_MEASURE_CONFIG), o("quantityConfig", &QUANTITY_CONFIG), o("measGapConfig", &MEAS_GAP_CONFIG),
    o("measGapSharingConfig", &UNSUP_MEAS)
} adds { grp(&[o("interFrequencyConfig-NoGap-r16", &super::ies_common::ENUM_TRUE)]) });
