//! Dedicated (per-UE) serving-cell configuration (TS 38.331 6.3.2).
//!
//! STAGED: the serving-cell skeleton, TDD dedicated pattern, BWP-Downlink and
//! PDCCH-Config (CORESET / search spaces) are transcribed and tshark-checked.
//! The large per-UE IEs (PDSCH-Config, PUSCH-Config, PUCCH-Config, SRS-Config,
//! CSI-MeasConfig, SPS, RLM, UplinkConfig, PDSCH-ServingCellConfig,
//! CrossCarrierScheduling) are OPTIONAL fields typed
//! `Ty::Unsupported`: their presence bit keeps every position correct, but a
//! message that sets one fails explicitly instead of being mis-coded.

use super::engine::*;
use super::ies_bwp::*;
use super::ies_common::*;

static UNSUP_D: Ty = Ty::Unsupported;

pub static SERVING_CELL_CONFIG_UNSUPPORTED: Ty = Ty::Unsupported;

// ---- RACH-ConfigDedicated (6.3.2): CFRA on SSB or CSI-RS resources; 2-step CFRA and RA-Prioritization staged ----
use super::ies_meas::{CSI_RS_INDEX, RSRP_RANGE, SSB_INDEX};
en!(CFRA_SSB_PER_RACH_OCCASION, ["oneEighth", "oneFourth", "oneHalf", "one", "two", "four", "eight", "sixteen"]);
seq!(CFRA_OCCASIONS { r("rach-ConfigGeneric", &RACH_CONFIG_GENERIC), o("ssb-perRACH-Occasion", &CFRA_SSB_PER_RACH_OCCASION) });
int!(RA_PREAMBLE_INDEX, 0, 63);
int!(MSGA_PUSCH_RESOURCE_INDEX_R16, 0, 3071);
seq!(CFRA_SSB_RESOURCE ext { r("ssb", &SSB_INDEX), r("ra-PreambleIndex", &RA_PREAMBLE_INDEX) } adds {
    grp(&[o("msgA-PUSCH-Resource-Index-r16", &MSGA_PUSCH_RESOURCE_INDEX_R16)])
});
// maxRA-SSB-Resources = 64
list!(CFRA_SSB_RESOURCE_LIST, 1, 64, &CFRA_SSB_RESOURCE);
int!(RA_SSB_OCCASION_MASK_INDEX, 0, 15);
seq!(CFRA_RESOURCES_SSB { r("ssb-ResourceList", &CFRA_SSB_RESOURCE_LIST), r("ra-ssb-OccasionMaskIndex", &RA_SSB_OCCASION_MASK_INDEX) });
// INTEGER (0..maxRA-Occasions-1 = 511), maxRA-OccasionsPerCSIRS = 64
int!(RA_OCCASION_INDEX, 0, 511);
list!(RA_OCCASION_LIST, 1, 64, &RA_OCCASION_INDEX);
seq!(CFRA_CSIRS_RESOURCE ext { r("csi-RS", &CSI_RS_INDEX), r("ra-OccasionList", &RA_OCCASION_LIST), r("ra-PreambleIndex", &RA_PREAMBLE_INDEX) });
// maxRA-CSIRS-Resources = 96
list!(CFRA_CSIRS_RESOURCE_LIST, 1, 96, &CFRA_CSIRS_RESOURCE);
seq!(CFRA_RESOURCES_CSIRS { r("csirs-ResourceList", &CFRA_CSIRS_RESOURCE_LIST), r("rsrp-ThresholdCSI-RS", &RSRP_RANGE) });
choice!(CFRA_RESOURCES { ("ssb", &CFRA_RESOURCES_SSB), ("csirs", &CFRA_RESOURCES_CSIRS) });
int!(CFRA_TOTAL_NUMBER_OF_RA_PREAMBLES, 1, 63);
en!(MSG1_REPETITION_NUM_R18, ["n2", "n4", "n8", "spare1"]);
en!(RA_OCCASION_TYPE_R19, ["sbfd"]);
seq!(CFRA ext { o("occasions", &CFRA_OCCASIONS), r("resources", &CFRA_RESOURCES) } adds {
    grp(&[o("totalNumberOfRA-Preambles", &CFRA_TOTAL_NUMBER_OF_RA_PREAMBLES)]),
    grp(&[o("msg1-RepetitionNum-r18", &MSG1_REPETITION_NUM_R18)]),
    grp(&[o("ra-OccasionType-r19", &RA_OCCASION_TYPE_R19)])
});
seq!(RACH_CONFIG_DEDICATED ext { o("cfra", &CFRA), o("ra-Prioritization", &UNSUP_D) } adds {
    grp(&[o("ra-PrioritizationTwoStep-r16", &UNSUP_D), o("cfra-TwoStep-r16", &UNSUP_D)])
});

// ---- TDD-UL-DL-ConfigDedicated ----
int!(TDD_SLOT_INDEX, 0, 319);
int!(TDD_SYMBOLS_1_13, 1, 13);
seq!(TDD_EXPLICIT_SYMBOLS { o("nrofDownlinkSymbols", &TDD_SYMBOLS_1_13), o("nrofUplinkSymbols", &TDD_SYMBOLS_1_13) });
choice!(TDD_SLOT_SYMBOLS { ("allDownlink", &NULL), ("allUplink", &NULL), ("explicit", &TDD_EXPLICIT_SYMBOLS) });
seq!(TDD_UL_DL_SLOT_CONFIG { r("slotIndex", &TDD_SLOT_INDEX), r("symbols", &TDD_SLOT_SYMBOLS) });
list!(TDD_SLOT_CONFIG_LIST, 1, 320, &TDD_UL_DL_SLOT_CONFIG);
list!(TDD_SLOT_INDEX_LIST, 1, 320, &TDD_SLOT_INDEX);
seq!(TDD_UL_DL_CONFIG_DEDICATED ext {
    o("slotSpecificConfigurationsToAddModList", &TDD_SLOT_CONFIG_LIST), o("slotSpecificConfigurationsToReleaseList", &TDD_SLOT_INDEX_LIST)
});

// ---- PDCCH-Config / BWP-Downlink ----
list!(CORESET_ADD_LIST, 1, 3, &CONTROL_RESOURCE_SET);
list!(CORESET_RELEASE_LIST, 1, 3, &CORESET_ID);
list!(SEARCH_SPACE_ADD_LIST, 1, 10, &SEARCH_SPACE);
list!(SEARCH_SPACE_RELEASE_LIST, 1, 10, &SEARCH_SPACE_ID);
seq!(PDCCH_CONFIG ext {
    o("controlResourceSetToAddModList", &CORESET_ADD_LIST), o("controlResourceSetToReleaseList", &CORESET_RELEASE_LIST),
    o("searchSpacesToAddModList", &SEARCH_SPACE_ADD_LIST), o("searchSpacesToReleaseList", &SEARCH_SPACE_RELEASE_LIST),
    o("downlinkPreemption", &UNSUP_D), o("tpc-PUSCH", &UNSUP_D), o("tpc-PUCCH", &UNSUP_D), o("tpc-SRS", &UNSUP_D)
});
setuprel!(PDCCH_CONFIG_SETUP, &PDCCH_CONFIG);
seq!(BWP_DOWNLINK_DEDICATED ext {
    o("pdcch-Config", &PDCCH_CONFIG_SETUP), o("pdsch-Config", &UNSUP_D), o("sps-Config", &UNSUP_D), o("radioLinkMonitoringConfig", &UNSUP_D)
});
seq!(BWP_DOWNLINK ext { r("bwp-Id", &BWP_ID), o("bwp-Common", &BWP_DOWNLINK_COMMON), o("bwp-Dedicated", &BWP_DOWNLINK_DEDICATED) });
list!(BWP_ID_LIST, 1, 4, &BWP_ID);
list!(BWP_DOWNLINK_LIST, 1, 4, &BWP_DOWNLINK);
en!(
    BWP_INACTIVITY_TIMER,
    [
        "ms2", "ms3", "ms4", "ms5", "ms6", "ms8", "ms10", "ms20", "ms30", "ms40", "ms50", "ms60", "ms80", "ms100", "ms200", "ms300",
        "ms500", "ms750", "ms1280", "ms1920", "ms2560", "spare10", "spare9", "spare8", "spare7", "spare6", "spare5", "spare4", "spare3",
        "spare2", "spare1"
    ]
);
en!(S_CELL_DEACTIVATION_TIMER, ["ms20", "ms40", "ms80", "ms160", "ms200", "ms240", "ms320", "ms400", "ms480", "ms520", "ms640", "ms720", "ms840", "ms1280", "spare2", "spare1"]);
en!(DUMMY_ENABLED, ["enabled"]);
en!(PATHLOSS_REFERENCE_LINKING, ["spCell", "sCell"]);

// ---- PDSCH-ServingCellConfig / UplinkConfig + PUSCH-ServingCellConfig (6.3.2): the NR NTN HARQ fields of Rel-17
// (32 HARQ processes, DL HARQ feedback disabled and UL HARQ mode per process, docs/ntn.md 16.4); the other fields of
// these IEs stay unsupported (presence bits only) ----
en!(X_OVERHEAD_PDSCH, ["xOh6", "xOh12", "xOh18"]);
en!(NROF_HARQ_PROCESSES_PDSCH, ["n2", "n4", "n6", "n10", "n12", "n16"]);
int!(MAX_MIMO_LAYERS_PDSCH, 1, 8);
en!(HARQ_N32, ["n32"]);
bits!(HARQ_PROCESS_BITMAP_32, 32);
setuprel!(DOWNLINK_HARQ_FEEDBACK_DISABLED_R17, &HARQ_PROCESS_BITMAP_32);
seq!(PDSCH_SERVING_CELL_CONFIG_IE ext {
    o("codeBlockGroupTransmission", &UNSUP_D), o("xOverhead", &X_OVERHEAD_PDSCH), o("nrofHARQ-ProcessesForPDSCH", &NROF_HARQ_PROCESSES_PDSCH),
    o("pucch-Cell", &SERV_CELL_INDEX)
} adds {
    grp(&[o("maxMIMO-Layers", &MAX_MIMO_LAYERS_PDSCH), o("processingType2Enabled", &BOOL)]),
    grp(&[o("pdsch-CodeBlockGroupTransmissionList-r16", &UNSUP_D)]),
    grp(&[o("downlinkHARQ-FeedbackDisabled-r17", &DOWNLINK_HARQ_FEEDBACK_DISABLED_R17), o("nrofHARQ-ProcessesForPDSCH-v1700", &HARQ_N32)])
});
setuprel!(PDSCH_SERVING_CELL_CONFIG, &PDSCH_SERVING_CELL_CONFIG_IE);
en!(RATE_MATCHING_PUSCH, ["limitedBufferRM"]);
en!(X_OVERHEAD_PUSCH, ["xoh6", "xoh12", "xoh18"]);
int!(MAX_MIMO_LAYERS_PUSCH, 1, 4);
setuprel!(UPLINK_HARQ_MODE_R17, &HARQ_PROCESS_BITMAP_32);
seq!(PUSCH_SERVING_CELL_CONFIG_IE ext {
    o("codeBlockGroupTransmission", &UNSUP_D), o("rateMatching", &RATE_MATCHING_PUSCH), o("xOverhead", &X_OVERHEAD_PUSCH)
} adds {
    grp(&[o("maxMIMO-Layers", &MAX_MIMO_LAYERS_PUSCH), o("processingType2Enabled", &BOOL)]),
    grp(&[o("maxMIMO-LayersDCI-0-2-r16", &UNSUP_D)]),
    grp(&[o("nrofHARQ-ProcessesForPUSCH-r17", &HARQ_N32), o("uplinkHARQ-mode-r17", &UPLINK_HARQ_MODE_R17)])
});
setuprel!(PUSCH_SERVING_CELL_CONFIG, &PUSCH_SERVING_CELL_CONFIG_IE);
// BWP-Uplink (TS 38.331 V19.4.0): bwp-Common carries the rach-ConfigCommon whose presence tells whether the BWP has PRACH
// occasions (TS 38.321 5.15.1); bwp-Dedicated stays unsupported.
seq!(BWP_UPLINK ext { r("bwp-Id", &BWP_ID), o("bwp-Common", &BWP_UPLINK_COMMON), o("bwp-Dedicated", &UNSUP_D) });
list!(BWP_UPLINK_LIST, 1, 4, &BWP_UPLINK);
seq!(UPLINK_CONFIG ext {
    o("initialUplinkBWP", &UNSUP_D), o("uplinkBWP-ToReleaseList", &BWP_ID_LIST), o("uplinkBWP-ToAddModList", &BWP_UPLINK_LIST),
    o("firstActiveUplinkBWP-Id", &BWP_ID), o("pusch-ServingCellConfig", &PUSCH_SERVING_CELL_CONFIG), o("carrierSwitching", &UNSUP_D)
});

seq!(SERVING_CELL_CONFIG_IE ext {
    o("tdd-UL-DL-ConfigurationDedicated", &TDD_UL_DL_CONFIG_DEDICATED), o("initialDownlinkBWP", &BWP_DOWNLINK_DEDICATED),
    o("downlinkBWP-ToReleaseList", &BWP_ID_LIST), o("downlinkBWP-ToAddModList", &BWP_DOWNLINK_LIST), o("firstActiveDownlinkBWP-Id", &BWP_ID),
    o("bwp-InactivityTimer", &BWP_INACTIVITY_TIMER), o("defaultDownlinkBWP-Id", &BWP_ID), o("uplinkConfig", &UPLINK_CONFIG),
    o("supplementaryUplink", &UNSUP_D), o("pdcch-ServingCellConfig", &UNSUP_D), o("pdsch-ServingCellConfig", &PDSCH_SERVING_CELL_CONFIG), o("csi-MeasConfig", &UNSUP_D),
    o("sCellDeactivationTimer", &S_CELL_DEACTIVATION_TIMER), o("crossCarrierSchedulingConfig", &UNSUP_D), r("tag-Id", &TAG_ID),
    o("dummy1", &DUMMY_ENABLED), o("pathlossReferenceLinking", &PATHLOSS_REFERENCE_LINKING), o("servingCellMO", &MEAS_OBJECT_ID)
});
pub use SERVING_CELL_CONFIG_IE as SERVING_CELL_CONFIG;
