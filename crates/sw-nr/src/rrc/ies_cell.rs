//! CellGroupConfig and its MAC/RLC/PHY parts (TS 38.331 6.3.2).

use super::engine::*;
use super::ies_common::*;

// ---- RLC (RLC-Config, 6.3.2) ----
en!(SN_FIELD_LENGTH_UM, ["size6", "size12"]);
en!(SN_FIELD_LENGTH_AM, ["size12", "size18"]);
en!(
    T_POLL_RETRANSMIT,
    [
        "ms5", "ms10", "ms15", "ms20", "ms25", "ms30", "ms35", "ms40", "ms45", "ms50", "ms55", "ms60", "ms65", "ms70", "ms75",
        "ms80", "ms85", "ms90", "ms95", "ms100", "ms105", "ms110", "ms115", "ms120", "ms125", "ms130", "ms135", "ms140",
        "ms145", "ms150", "ms155", "ms160", "ms165", "ms170", "ms175", "ms180", "ms185", "ms190", "ms195", "ms200", "ms205",
        "ms210", "ms215", "ms220", "ms225", "ms230", "ms235", "ms240", "ms245", "ms250", "ms300", "ms350", "ms400", "ms450",
        "ms500", "ms800", "ms1000", "ms2000", "ms4000", "spare5", "spare4", "spare3", "spare2", "spare1"
    ]
);
en!(
    POLL_PDU,
    [
        "p4", "p8", "p16", "p32", "p64", "p128", "p256", "p512", "p1024", "p2048", "p4096", "p6144", "p8192", "p12288",
        "p16384", "p20480", "p24576", "p28672", "p32768", "p40960", "p49152", "p57344", "p65536", "infinity", "spare8",
        "spare7", "spare6", "spare5", "spare4", "spare3", "spare2", "spare1"
    ]
);
en!(
    POLL_BYTE,
    [
        "kB1", "kB2", "kB5", "kB8", "kB10", "kB15", "kB25", "kB50", "kB75", "kB100", "kB125", "kB250", "kB375", "kB500",
        "kB750", "kB1000", "kB1250", "kB1500", "kB2000", "kB3000", "kB4000", "kB4500", "kB5000", "kB5500", "kB6000",
        "kB6500", "kB7000", "kB7500", "mB8", "mB9", "mB10", "mB11", "mB12", "mB13", "mB14", "mB15", "mB16", "mB17", "mB18",
        "mB20", "mB25", "mB30", "mB40", "infinity", "spare20", "spare19", "spare18", "spare17", "spare16", "spare15",
        "spare14", "spare13", "spare12", "spare11", "spare10", "spare9", "spare8", "spare7", "spare6", "spare5", "spare4",
        "spare3", "spare2", "spare1"
    ]
);
en!(MAX_RETX_THRESHOLD, ["t1", "t2", "t3", "t4", "t6", "t8", "t16", "t32"]);
en!(
    T_REASSEMBLY,
    [
        "ms0", "ms5", "ms10", "ms15", "ms20", "ms25", "ms30", "ms35", "ms40", "ms45", "ms50", "ms55", "ms60", "ms65", "ms70",
        "ms75", "ms80", "ms85", "ms90", "ms95", "ms100", "ms110", "ms120", "ms130", "ms140", "ms150", "ms160", "ms170",
        "ms180", "ms190", "ms200", "spare1"
    ]
);
en!(
    T_STATUS_PROHIBIT,
    [
        "ms0", "ms5", "ms10", "ms15", "ms20", "ms25", "ms30", "ms35", "ms40", "ms45", "ms50", "ms55", "ms60", "ms65", "ms70",
        "ms75", "ms80", "ms85", "ms90", "ms95", "ms100", "ms105", "ms110", "ms115", "ms120", "ms125", "ms130", "ms135",
        "ms140", "ms145", "ms150", "ms155", "ms160", "ms165", "ms170", "ms175", "ms180", "ms185", "ms190", "ms195", "ms200",
        "ms205", "ms210", "ms215", "ms220", "ms225", "ms230", "ms235", "ms240", "ms245", "ms250", "ms300", "ms350", "ms400",
        "ms450", "ms500", "ms800", "ms1000", "ms1200", "ms1600", "ms2000", "ms2400", "spare2", "spare1"
    ]
);
seq!(UL_AM_RLC {
    o("sn-FieldLength", &SN_FIELD_LENGTH_AM), r("t-PollRetransmit", &T_POLL_RETRANSMIT), r("pollPDU", &POLL_PDU),
    r("pollByte", &POLL_BYTE), r("maxRetxThreshold", &MAX_RETX_THRESHOLD)
});
seq!(DL_AM_RLC { o("sn-FieldLength", &SN_FIELD_LENGTH_AM), r("t-Reassembly", &T_REASSEMBLY), r("t-StatusProhibit", &T_STATUS_PROHIBIT) });
seq!(UL_UM_RLC { o("sn-FieldLength", &SN_FIELD_LENGTH_UM) });
seq!(DL_UM_RLC { o("sn-FieldLength", &SN_FIELD_LENGTH_UM), r("t-Reassembly", &T_REASSEMBLY) });
seq!(RLC_AM { r("ul-AM-RLC", &UL_AM_RLC), r("dl-AM-RLC", &DL_AM_RLC) });
seq!(RLC_UM_BI { r("ul-UM-RLC", &UL_UM_RLC), r("dl-UM-RLC", &DL_UM_RLC) });
seq!(RLC_UM_UL { r("ul-UM-RLC", &UL_UM_RLC) });
seq!(RLC_UM_DL { r("dl-UM-RLC", &DL_UM_RLC) });
choice!(RLC_CONFIG ext {
    ("am", &RLC_AM), ("um-Bi-Directional", &RLC_UM_BI), ("um-Uni-Directional-UL", &RLC_UM_UL), ("um-Uni-Directional-DL", &RLC_UM_DL)
} adds { });

// ---- LogicalChannelConfig ----
en!(
    PRIORITISED_BIT_RATE,
    ["kBps0", "kBps8", "kBps16", "kBps32", "kBps64", "kBps128", "kBps256", "kBps512", "kBps1024", "kBps2048", "kBps4096", "kBps8192", "kBps16384", "kBps32768", "kBps65536", "infinity"]
);
en!(BUCKET_SIZE_DURATION, ["ms5", "ms10", "ms20", "ms50", "ms100", "ms150", "ms300", "ms500", "ms1000", "spare7", "spare6", "spare5", "spare4", "spare3", "spare2", "spare1"]);
int!(LC_PRIORITY, 1, 16);
int!(LCG_ID, 0, 7);
list!(ALLOWED_SERVING_CELLS, 1, 31, &SERV_CELL_INDEX);
list!(ALLOWED_SCS_LIST, 1, 5, &SUBCARRIER_SPACING);
en!(MAX_PUSCH_DURATION, ["ms0p02", "ms0p04", "ms0p0625", "ms0p125", "ms0p25", "ms0p5", "spare2", "spare1"]);
en!(BIT_RATE_QUERY_PROHIBIT_TIMER, ["s0", "s0dot4", "s0dot8", "s1dot6", "s3", "s6", "s12", "s30"]);
seq!(LC_UL_SPECIFIC ext {
    r("priority", &LC_PRIORITY), r("prioritisedBitRate", &PRIORITISED_BIT_RATE), r("bucketSizeDuration", &BUCKET_SIZE_DURATION),
    o("allowedServingCells", &ALLOWED_SERVING_CELLS), o("allowedSCS-List", &ALLOWED_SCS_LIST), o("maxPUSCH-Duration", &MAX_PUSCH_DURATION),
    o("configuredGrantType1Allowed", &ENUM_TRUE), o("logicalChannelGroup", &LCG_ID), o("schedulingRequestID", &SCHEDULING_REQUEST_ID),
    r("logicalChannelSR-Mask", &BOOL), r("logicalChannelSR-DelayTimerApplied", &BOOL)
} adds { one(&[o("bitRateQueryProhibitTimer", &BIT_RATE_QUERY_PROHIBIT_TIMER)]) });
seq!(LOGICAL_CHANNEL_CONFIG ext { o("ul-SpecificParameters", &LC_UL_SPECIFIC) });

choice!(SERVED_RADIO_BEARER { ("srb-Identity", &SRB_ID), ("drb-Identity", &DRB_ID) });
seq!(RLC_BEARER_CONFIG ext {
    r("logicalChannelIdentity", &LCID), o("servedRadioBearer", &SERVED_RADIO_BEARER), o("reestablishRLC", &ENUM_TRUE),
    o("rlc-Config", &RLC_CONFIG), o("mac-LogicalChannelConfig", &LOGICAL_CHANNEL_CONFIG)
});

// ---- MAC-CellGroupConfig ----
int!(DRX_SUBMS, 1, 31);
en!(
    DRX_ON_DURATION_MS,
    ["ms1", "ms2", "ms3", "ms4", "ms5", "ms6", "ms8", "ms10", "ms20", "ms30", "ms40", "ms50", "ms60", "ms80", "ms100", "ms200", "ms300", "ms400", "ms500", "ms600", "ms800", "ms1000", "ms1200", "ms1600", "spare8", "spare7", "spare6", "spare5", "spare4", "spare3", "spare2", "spare1"]
);
choice!(DRX_ON_DURATION_TIMER { ("subMilliSeconds", &DRX_SUBMS), ("milliSeconds", &DRX_ON_DURATION_MS) });
en!(
    DRX_INACTIVITY_TIMER,
    ["ms0", "ms1", "ms2", "ms3", "ms4", "ms5", "ms6", "ms8", "ms10", "ms20", "ms30", "ms40", "ms50", "ms60", "ms80", "ms100", "ms200", "ms300", "ms500", "ms750", "ms1280", "ms1920", "ms2560", "spare9", "spare8", "spare7", "spare6", "spare5", "spare4", "spare3", "spare2", "spare1"]
);
int!(DRX_HARQ_RTT, 0, 56);
en!(
    DRX_RETX_TIMER,
    ["sl0", "sl1", "sl2", "sl4", "sl6", "sl8", "sl16", "sl24", "sl33", "sl40", "sl64", "sl80", "sl96", "sl112", "sl128", "sl160", "sl320", "spare15", "spare14", "spare13", "spare12", "spare11", "spare10", "spare9", "spare8", "spare7", "spare6", "spare5", "spare4", "spare3", "spare2", "spare1"]
);
int!(DRX_OFF_10, 0, 9);
int!(DRX_OFF_20, 0, 19);
int!(DRX_OFF_32, 0, 31);
int!(DRX_OFF_40, 0, 39);
int!(DRX_OFF_60, 0, 59);
int!(DRX_OFF_64, 0, 63);
int!(DRX_OFF_70, 0, 69);
int!(DRX_OFF_80, 0, 79);
int!(DRX_OFF_128, 0, 127);
int!(DRX_OFF_160, 0, 159);
int!(DRX_OFF_256, 0, 255);
int!(DRX_OFF_320, 0, 319);
int!(DRX_OFF_512, 0, 511);
int!(DRX_OFF_640, 0, 639);
int!(DRX_OFF_1024, 0, 1023);
int!(DRX_OFF_1280, 0, 1279);
int!(DRX_OFF_2048, 0, 2047);
int!(DRX_OFF_2560, 0, 2559);
int!(DRX_OFF_5120, 0, 5119);
int!(DRX_OFF_10240, 0, 10239);
choice!(DRX_LONG_CYCLE_START_OFFSET {
    ("ms10", &DRX_OFF_10), ("ms20", &DRX_OFF_20), ("ms32", &DRX_OFF_32), ("ms40", &DRX_OFF_40), ("ms60", &DRX_OFF_60),
    ("ms64", &DRX_OFF_64), ("ms70", &DRX_OFF_70), ("ms80", &DRX_OFF_80), ("ms128", &DRX_OFF_128), ("ms160", &DRX_OFF_160),
    ("ms256", &DRX_OFF_256), ("ms320", &DRX_OFF_320), ("ms512", &DRX_OFF_512), ("ms640", &DRX_OFF_640),
    ("ms1024", &DRX_OFF_1024), ("ms1280", &DRX_OFF_1280), ("ms2048", &DRX_OFF_2048), ("ms2560", &DRX_OFF_2560),
    ("ms5120", &DRX_OFF_5120), ("ms10240", &DRX_OFF_10240)
});
en!(
    DRX_SHORT_CYCLE,
    ["ms2", "ms3", "ms4", "ms5", "ms6", "ms7", "ms8", "ms10", "ms14", "ms16", "ms20", "ms30", "ms35", "ms40", "ms64", "ms80", "ms128", "ms160", "ms256", "ms320", "ms512", "ms640", "spare9", "spare8", "spare7", "spare6", "spare5", "spare4", "spare3", "spare2", "spare1"]
);
int!(DRX_SHORT_CYCLE_TIMER, 1, 16);
seq!(SHORT_DRX { r("drx-ShortCycle", &DRX_SHORT_CYCLE), r("drx-ShortCycleTimer", &DRX_SHORT_CYCLE_TIMER) });
int!(DRX_SLOT_OFFSET, 0, 31);
seq!(DRX_CONFIG_IE {
    r("drx-onDurationTimer", &DRX_ON_DURATION_TIMER), r("drx-InactivityTimer", &DRX_INACTIVITY_TIMER),
    r("drx-HARQ-RTT-TimerDL", &DRX_HARQ_RTT), r("drx-HARQ-RTT-TimerUL", &DRX_HARQ_RTT),
    r("drx-RetransmissionTimerDL", &DRX_RETX_TIMER), r("drx-RetransmissionTimerUL", &DRX_RETX_TIMER),
    r("drx-LongCycleStartOffset", &DRX_LONG_CYCLE_START_OFFSET), o("shortDRX", &SHORT_DRX), r("drx-SlotOffset", &DRX_SLOT_OFFSET)
});
setuprel!(DRX_CONFIG, &DRX_CONFIG_IE);

en!(SR_PROHIBIT_TIMER, ["ms1", "ms2", "ms4", "ms8", "ms16", "ms32", "ms64", "ms128"]);
en!(SR_TRANS_MAX, ["n4", "n8", "n16", "n32", "n64", "spare3", "spare2", "spare1"]);
seq!(SR_TO_ADD_MOD {
    r("schedulingRequestId", &SCHEDULING_REQUEST_ID), o("sr-ProhibitTimer", &SR_PROHIBIT_TIMER), r("sr-TransMax", &SR_TRANS_MAX)
});
list!(SR_TO_ADD_MOD_LIST, 1, 8, &SR_TO_ADD_MOD);
list!(SR_TO_RELEASE_LIST, 1, 8, &SCHEDULING_REQUEST_ID);
seq!(SCHEDULING_REQUEST_CONFIG { o("schedulingRequestToAddModList", &SR_TO_ADD_MOD_LIST), o("schedulingRequestToReleaseList", &SR_TO_RELEASE_LIST) });

en!(PERIODIC_BSR_TIMER, ["sf1", "sf5", "sf10", "sf16", "sf20", "sf32", "sf40", "sf64", "sf80", "sf128", "sf160", "sf320", "sf640", "sf1280", "sf2560", "infinity"]);
en!(RETX_BSR_TIMER, ["sf10", "sf20", "sf40", "sf80", "sf160", "sf320", "sf640", "sf1280", "sf2560", "sf5120", "sf10240", "spare5", "spare4", "spare3", "spare2", "spare1"]);
en!(LC_SR_DELAY_TIMER, ["sf20", "sf40", "sf64", "sf128", "sf512", "sf1024", "sf2560", "spare1"]);
seq!(BSR_CONFIG ext { r("periodicBSR-Timer", &PERIODIC_BSR_TIMER), r("retxBSR-Timer", &RETX_BSR_TIMER), o("logicalChannelSR-DelayTimer", &LC_SR_DELAY_TIMER) });

en!(TIME_ALIGNMENT_TIMER, ["ms500", "ms750", "ms1280", "ms1920", "ms2560", "ms5120", "ms10240", "infinity"]);
seq!(TAG ext { r("tag-Id", &TAG_ID), r("timeAlignmentTimer", &TIME_ALIGNMENT_TIMER) });
list!(TAG_TO_RELEASE_LIST, 1, 4, &TAG_ID);
list!(TAG_TO_ADD_MOD_LIST, 1, 4, &TAG);
seq!(TAG_CONFIG { o("tag-ToReleaseList", &TAG_TO_RELEASE_LIST), o("tag-ToAddModList", &TAG_TO_ADD_MOD_LIST) });

en!(PHR_PERIODIC_TIMER, ["sf10", "sf20", "sf50", "sf100", "sf200", "sf500", "sf1000", "infinity"]);
en!(PHR_PROHIBIT_TIMER, ["sf0", "sf10", "sf20", "sf50", "sf100", "sf200", "sf500", "sf1000"]);
en!(PHR_TX_POWER_FACTOR_CHANGE, ["dB1", "dB3", "dB6", "infinity"]);
en!(PHR_MODE_OTHER_CG, ["real", "virtual"]);
seq!(PHR_CONFIG_IE ext {
    r("phr-PeriodicTimer", &PHR_PERIODIC_TIMER), r("phr-ProhibitTimer", &PHR_PROHIBIT_TIMER),
    r("phr-Tx-PowerFactorChange", &PHR_TX_POWER_FACTOR_CHANGE), r("multiplePHR", &BOOL), r("dummy", &BOOL),
    r("phr-Type2OtherCell", &BOOL), r("phr-ModeOtherCG", &PHR_MODE_OTHER_CG)
});
setuprel!(PHR_CONFIG, &PHR_CONFIG_IE);
en!(DATA_INACTIVITY_TIMER_IE, ["s1", "s2", "s3", "s5", "s7", "s10", "s15", "s20", "s40", "s50", "s60", "s80", "s100", "s120", "s150", "s180"]);
setuprel!(DATA_INACTIVITY_TIMER, &DATA_INACTIVITY_TIMER_IE);

seq!(MAC_CELL_GROUP_CONFIG ext {
    o("drx-Config", &DRX_CONFIG), o("schedulingRequestConfig", &SCHEDULING_REQUEST_CONFIG), o("bsr-Config", &BSR_CONFIG),
    o("tag-Config", &TAG_CONFIG), o("phr-Config", &PHR_CONFIG), r("skipUplinkTxDynamic", &BOOL)
} adds {
    grp(&[o("csi-Mask", &BOOL), o("dataInactivityTimer", &DATA_INACTIVITY_TIMER)])
});

// ---- PhysicalCellGroupConfig ----
en!(PDSCH_HARQ_ACK_CODEBOOK, ["semiStatic", "dynamic"]);
setuprel!(CS_RNTI_SETUP, &RNTI_VALUE);
en!(X_SCALE, ["dB0", "dB6", "spare2", "spare1"]);
seq!(PHYSICAL_CELL_GROUP_CONFIG ext {
    o("harq-ACK-SpatialBundlingPUCCH", &ENUM_TRUE), o("harq-ACK-SpatialBundlingPUSCH", &ENUM_TRUE), o("p-NR-FR1", &P_MAX),
    r("pdsch-HARQ-ACK-Codebook", &PDSCH_HARQ_ACK_CODEBOOK), o("tpc-SRS-RNTI", &RNTI_VALUE), o("tpc-PUCCH-RNTI", &RNTI_VALUE),
    o("tpc-PUSCH-RNTI", &RNTI_VALUE), o("sp-CSI-RNTI", &RNTI_VALUE), o("cs-RNTI", &CS_RNTI_SETUP)
} adds {
    grp(&[o("mcs-C-RNTI", &RNTI_VALUE), o("p-UE-FR1", &P_MAX)]),
    grp(&[o("xScale", &X_SCALE)])
});

// ---- SpCellConfig (dedicated serving-cell parts are in ies_bwp) ----
en!(T304, ["ms50", "ms100", "ms150", "ms200", "ms500", "ms1000", "ms2000", "ms10000"]);
en!(T310, ["ms0", "ms50", "ms100", "ms200", "ms500", "ms1000", "ms2000"]);
en!(N310, ["n1", "n2", "n3", "n4", "n6", "n8", "n10", "n20"]);
en!(N311, ["n1", "n2", "n3", "n4", "n5", "n6", "n8", "n10"]);
en!(T311, ["ms1000", "ms3000", "ms5000", "ms10000", "ms15000", "ms20000", "ms30000"]);
// RLF-TimersAndConstants.t310: nine root values, no extension marker (TS 38.331 V19.4.0 RLF-TimersAndConstants); WP-03 had 7 values + ext.
en!(T310_RLF, ["ms0", "ms50", "ms100", "ms200", "ms500", "ms1000", "ms2000", "ms4000", "ms6000"]);
seq!(RLF_TIMERS_AND_CONSTANTS ext { r("t310", &T310_RLF), r("n310", &N310), r("n311", &N311) } adds { grp(&[r("t311", &T311)]) });
setuprel!(RLF_TIMERS_AND_CONSTANTS_SETUP, &RLF_TIMERS_AND_CONSTANTS);
en!(RLM_IN_SYNC_OUT_OF_SYNC_THRESHOLD, ["n1"]);

int!(SSB_MTC_OFFSET_5, 0, 4);
int!(SSB_MTC_OFFSET_10, 0, 9);
int!(SSB_MTC_OFFSET_20, 0, 19);
int!(SSB_MTC_OFFSET_40, 0, 39);
int!(SSB_MTC_OFFSET_80, 0, 79);
int!(SSB_MTC_OFFSET_160, 0, 159);
choice!(SSB_MTC_PERIODICITY {
    ("sf5", &SSB_MTC_OFFSET_5), ("sf10", &SSB_MTC_OFFSET_10), ("sf20", &SSB_MTC_OFFSET_20), ("sf40", &SSB_MTC_OFFSET_40),
    ("sf80", &SSB_MTC_OFFSET_80), ("sf160", &SSB_MTC_OFFSET_160)
});
en!(SSB_MTC_DURATION, ["sf1", "sf2", "sf3", "sf4", "sf5"]);
seq!(SSB_MTC { r("periodicityAndOffset", &SSB_MTC_PERIODICITY), r("duration", &SSB_MTC_DURATION) });

// Placeholders for dedicated/common serving cell configuration (ies_bwp).
pub use super::ies_bwp::{RACH_CONFIG_DEDICATED, SERVING_CELL_CONFIG, SERVING_CELL_CONFIG_COMMON};
choice!(RACH_CONFIG_DEDICATED_CHOICE { ("uplink", &RACH_CONFIG_DEDICATED), ("supplementaryUplink", &RACH_CONFIG_DEDICATED) });
seq!(RECONFIGURATION_WITH_SYNC ext {
    o("spCellConfigCommon", &SERVING_CELL_CONFIG_COMMON), r("newUE-Identity", &RNTI_VALUE), r("t304", &T304),
    o("rach-ConfigDedicated", &RACH_CONFIG_DEDICATED_CHOICE)
} adds { grp(&[o("smtc", &SSB_MTC)]) });
seq!(SP_CELL_CONFIG ext {
    o("servCellIndex", &SERV_CELL_INDEX), o("reconfigurationWithSync", &RECONFIGURATION_WITH_SYNC),
    o("rlf-TimersAndConstants", &RLF_TIMERS_AND_CONSTANTS_SETUP),
    o("rlmInSyncOutOfSyncThreshold", &RLM_IN_SYNC_OUT_OF_SYNC_THRESHOLD), o("spCellConfigDedicated", &SERVING_CELL_CONFIG)
});
seq!(SCELL_CONFIG ext {
    r("sCellIndex", &SCELL_INDEX), o("sCellConfigCommon", &SERVING_CELL_CONFIG_COMMON),
    o("sCellConfigDedicated", &SERVING_CELL_CONFIG)
} adds { grp(&[o("smtc", &SSB_MTC)]) });

list!(RLC_BEARER_TO_ADD_MOD_LIST, 1, 32, &RLC_BEARER_CONFIG);
list!(RLC_BEARER_TO_RELEASE_LIST, 1, 32, &LCID);
list!(SCELL_TO_ADD_MOD_LIST, 1, 31, &SCELL_CONFIG);
list!(SCELL_TO_RELEASE_LIST, 1, 31, &SCELL_INDEX);
seq!(CELL_GROUP_CONFIG ext {
    r("cellGroupId", &CELL_GROUP_ID), o("rlc-BearerToAddModList", &RLC_BEARER_TO_ADD_MOD_LIST),
    o("rlc-BearerToReleaseList", &RLC_BEARER_TO_RELEASE_LIST), o("mac-CellGroupConfig", &MAC_CELL_GROUP_CONFIG),
    o("physicalCellGroupConfig", &PHYSICAL_CELL_GROUP_CONFIG), o("spCellConfig", &SP_CELL_CONFIG),
    o("sCellToAddModList", &SCELL_TO_ADD_MOD_LIST), o("sCellToReleaseList", &SCELL_TO_RELEASE_LIST)
} adds { grp(&[o("reportUplinkTxDirectCurrent", &ENUM_TRUE)]) });
