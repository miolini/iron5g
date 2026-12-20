//! Common RRC IEs (TS 38.331 clause 6.3.x, 6.4): identities, bearer
//! configuration, RLC/MAC/PHY cell-group basics. Transcribed from the
//! V19.4.0 ASN.1; every table is cross-checked against tshark in tests.

use super::engine::*;

pub static NULL: Ty = Ty::Null;
pub static BOOL: Ty = Ty::Bool;
pub static OCTETS: Ty = Ty::Octets(UNBOUNDED);
// `ENUMERATED { true }` (extensible-free single value).
en!(ENUM_TRUE, ["true"]);

int!(TRANSACTION_ID, 0, 3);
int!(RNTI_VALUE, 0, 65535);
int!(PHYS_CELL_ID, 0, 1007);
bits!(SHORT_MAC_I, 16);
bits!(SHORT_I_RNTI, 24);
bits!(I_RNTI, 40);
bits!(SPARE1, 1);
bits!(CELL_IDENTITY, 36);
bits!(TRACKING_AREA_CODE, 24);
bits!(NG_5G_S_TMSI, 48);
pub static DEDICATED_NAS: Ty = Ty::Octets(UNBOUNDED);

int!(ARFCN_NR, 0, 3279165);
int!(ARFCN_EUTRA, 0, 262143);
int!(SERV_CELL_INDEX, 0, 31);
int!(SCELL_INDEX, 1, 31);
int!(BWP_ID, 0, 4);
int!(CELL_GROUP_ID, 0, 3);
int!(LCID, 1, 32);
int!(SRB_ID, 1, 3);
int!(DRB_ID, 1, 32);
int!(PDU_SESSION_ID, 0, 255);
int!(QFI, 0, 63);
int!(MCC_MNC_DIGIT, 0, 9);
int!(TAG_ID, 0, 3);
int!(P_MAX, -30, 33);
int!(MEAS_ID, 1, 64);
int!(MEAS_OBJECT_ID, 1, 64);
int!(REPORT_CONFIG_ID, 1, 64);
int!(SCHEDULING_REQUEST_ID, 0, 7);
int!(SELECTED_PLMN, 1, 12);
int!(CORESET_ZERO, 0, 15);
int!(SEARCH_SPACE_ZERO, 0, 15);

en!(SUBCARRIER_SPACING, ["kHz15", "kHz30", "kHz60", "kHz120", "kHz240", "kHz480-v1700", "kHz960-v1700", "spare1"]);

list!(MCC, 3, 3, &MCC_MNC_DIGIT);
list!(MNC, 2, 3, &MCC_MNC_DIGIT);
seq!(PLMN_IDENTITY { o("mcc", &MCC), r("mnc", &MNC) });

// ---- CCCH message building blocks ----
en!(
    ESTABLISHMENT_CAUSE,
    [
        "emergency", "highPriorityAccess", "mt-Access", "mo-Signalling", "mo-Data", "mo-VoiceCall", "mo-VideoCall",
        "mo-SMS", "mps-PriorityAccess", "mcs-PriorityAccess", "spare6", "spare5", "spare4", "spare3", "spare2", "spare1"
    ]
);
en!(
    RESUME_CAUSE,
    [
        "emergency", "highPriorityAccess", "mt-Access", "mo-Signalling", "mo-Data", "mo-VoiceCall", "mo-VideoCall",
        "mo-SMS", "rna-Update", "mps-PriorityAccess", "mcs-PriorityAccess", "spare1", "spare2", "spare3", "spare4", "spare5"
    ]
);
en!(REESTABLISHMENT_CAUSE, ["reconfigurationFailure", "handoverFailure", "otherFailure", "spare1"]);
bits!(RANDOM_VALUE_39, 39);
choice!(INITIAL_UE_IDENTITY { ("ng-5G-S-TMSI-Part1", &RANDOM_VALUE_39), ("randomValue", &RANDOM_VALUE_39) });
seq!(REESTAB_UE_IDENTITY { r("c-RNTI", &RNTI_VALUE), r("physCellId", &PHYS_CELL_ID), r("shortMAC-I", &SHORT_MAC_I) });
int!(REJECT_WAIT_TIME, 1, 16);
int!(NEXT_HOP_CHAINING_COUNT, 0, 7);
int!(SK_COUNTER, 0, 65535);

// ---- security / bearer configuration (6.3.2) ----
en!(CIPHERING_ALGORITHM, ["nea0", "nea1", "nea2", "nea3", "spare4", "spare3", "spare2", "spare1"], ext []);
en!(INTEGRITY_PROT_ALGORITHM, ["nia0", "nia1", "nia2", "nia3", "spare4", "spare3", "spare2", "spare1"], ext []);
seq!(SECURITY_ALGORITHM_CONFIG ext { r("cipheringAlgorithm", &CIPHERING_ALGORITHM), o("integrityProtAlgorithm", &INTEGRITY_PROT_ALGORITHM) });
en!(KEY_TO_USE, ["master", "secondary"]);
seq!(SECURITY_CONFIG ext { o("securityAlgorithmConfig", &SECURITY_ALGORITHM_CONFIG), o("keyToUse", &KEY_TO_USE) });

en!(PRESENT_ABSENT, ["present", "absent"]);
list!(QFI_LIST, 1, 64, &QFI);
seq!(SDAP_CONFIG ext {
    r("pdu-Session", &PDU_SESSION_ID), r("sdap-HeaderDL", &PRESENT_ABSENT), r("sdap-HeaderUL", &PRESENT_ABSENT),
    r("defaultDRB", &BOOL), o("mappedQoS-FlowsToAdd", &QFI_LIST), o("mappedQoS-FlowsToRelease", &QFI_LIST)
});

en!(
    DISCARD_TIMER,
    ["ms10", "ms20", "ms30", "ms40", "ms50", "ms60", "ms75", "ms100", "ms150", "ms200", "ms250", "ms300", "ms500", "ms750", "ms1500", "infinity"]
);
en!(PDCP_SN_SIZE, ["len12bits", "len18bits"]);
int!(ROHC_MAX_CID, 1, 16383);
seq!(ROHC_PROFILES {
    r("profile0x0001", &BOOL), r("profile0x0002", &BOOL), r("profile0x0003", &BOOL), r("profile0x0004", &BOOL),
    r("profile0x0006", &BOOL), r("profile0x0101", &BOOL), r("profile0x0102", &BOOL), r("profile0x0103", &BOOL),
    r("profile0x0104", &BOOL)
});
seq!(ROHC_CFG { o("maxCID", &ROHC_MAX_CID), r("profiles", &ROHC_PROFILES), o("drb-ContinueROHC", &ENUM_TRUE) });
seq!(UL_ONLY_ROHC_PROFILES { r("profile0x0006", &BOOL) });
seq!(UL_ONLY_ROHC_CFG { o("maxCID", &ROHC_MAX_CID), r("profiles", &UL_ONLY_ROHC_PROFILES), o("drb-ContinueROHC", &ENUM_TRUE) });
choice!(HEADER_COMPRESSION ext { ("notUsed", &NULL), ("rohc", &ROHC_CFG), ("uplinkOnlyROHC", &UL_ONLY_ROHC_CFG) } adds { });
en!(ENUM_ENABLED, ["enabled"]);
seq!(PDCP_DRB {
    o("discardTimer", &DISCARD_TIMER), o("pdcp-SN-SizeUL", &PDCP_SN_SIZE), o("pdcp-SN-SizeDL", &PDCP_SN_SIZE),
    r("headerCompression", &HEADER_COMPRESSION), o("integrityProtection", &ENUM_ENABLED),
    o("statusReportRequired", &ENUM_TRUE), o("outOfOrderDelivery", &ENUM_TRUE)
});
en!(
    UL_DATA_SPLIT_THRESHOLD,
    [
        "b0", "b100", "b200", "b400", "b800", "b1600", "b3200", "b6400", "b12800", "b25600", "b51200", "b102400", "b204800",
        "b409600", "b819200", "b1228800", "b1638400", "b2457600", "b3276800", "b4096000", "b4915200", "b5734400", "b6553600",
        "infinity", "spare8", "spare7", "spare6", "spare5", "spare4", "spare3", "spare2", "spare1"
    ]
);
seq!(PRIMARY_PATH { o("cellGroup", &CELL_GROUP_ID), o("logicalChannel", &LCID) });
seq!(MORE_THAN_ONE_RLC { r("primaryPath", &PRIMARY_PATH), o("ul-DataSplitThreshold", &UL_DATA_SPLIT_THRESHOLD), o("pdcp-Duplication", &BOOL) });
en!(
    T_REORDERING,
    [
        "ms0", "ms1", "ms2", "ms4", "ms5", "ms8", "ms10", "ms15", "ms20", "ms30", "ms40", "ms50", "ms60", "ms80", "ms100",
        "ms120", "ms140", "ms160", "ms180", "ms200", "ms220", "ms240", "ms260", "ms280", "ms300", "ms500", "ms750", "ms1000",
        "ms1250", "ms1500", "ms1750", "ms2000", "ms2250", "ms2500", "ms2750", "ms3000", "spare28", "spare27", "spare26",
        "spare25", "spare24", "spare23", "spare22", "spare21", "spare20", "spare19", "spare18", "spare17", "spare16",
        "spare15", "spare14", "spare13", "spare12", "spare11", "spare10", "spare9", "spare8", "spare7", "spare6", "spare5",
        "spare4", "spare3", "spare2", "spare1"
    ]
);
seq!(PDCP_CONFIG ext {
    o("drb", &PDCP_DRB), o("moreThanOneRLC", &MORE_THAN_ONE_RLC), o("t-Reordering", &T_REORDERING)
} adds { grp(&[o("cipheringDisabled", &ENUM_TRUE)]) });

choice!(CN_ASSOCIATION { ("eps-BearerIdentity", &EPS_BEARER_ID), ("sdap-Config", &SDAP_CONFIG) });
int!(EPS_BEARER_ID, 0, 15);
seq!(SRB_TO_ADD_MOD ext {
    r("srb-Identity", &SRB_ID), o("reestablishPDCP", &ENUM_TRUE), o("discardOnPDCP", &ENUM_TRUE), o("pdcp-Config", &PDCP_CONFIG)
});
seq!(DRB_TO_ADD_MOD ext {
    o("cnAssociation", &CN_ASSOCIATION), r("drb-Identity", &DRB_ID), o("reestablishPDCP", &ENUM_TRUE),
    o("recoverPDCP", &ENUM_TRUE), o("pdcp-Config", &PDCP_CONFIG)
} adds { grp(&[o("daps-Config-r16", &ENUM_TRUE)]) });
list!(SRB_TO_ADD_MOD_LIST, 1, 2, &SRB_TO_ADD_MOD);
list!(DRB_TO_ADD_MOD_LIST, 1, 29, &DRB_TO_ADD_MOD);
list!(DRB_TO_RELEASE_LIST, 1, 29, &DRB_ID);
seq!(RADIO_BEARER_CONFIG ext {
    o("srb-ToAddModList", &SRB_TO_ADD_MOD_LIST), o("srb3-ToRelease", &ENUM_TRUE), o("drb-ToAddModList", &DRB_TO_ADD_MOD_LIST),
    o("drb-ToReleaseList", &DRB_TO_RELEASE_LIST), o("securityConfig", &SECURITY_CONFIG)
});
pub static RADIO_BEARER_CONFIG_CONTAINER: Ty = Ty::Contain(&RADIO_BEARER_CONFIG);
