//! UE-NR-Capability (TS 38.331 V19.4.0 clause 6.3.3, "UE-NR-Capability
//! information element", the UE-CapabilityRAT-Container for rat-Type nr).
//!
//! Transcribed (WP-08) from the V19.4.0 ASN.1 text: every mandatory field
//! (`accessStratumRelease`, `pdcp-Parameters`, `phy-Parameters`,
//! `rf-Parameters` with a non-empty `supportedBandListNR`) plus the optional
//! `rlc-Parameters`, `mac-Parameters`, `measAndMobParameters`, `inactiveState`,
//! `delayBudgetReporting` and `sdap-Parameters`.
//!
//! Staged (`Ty::Unsupported`, an explicit error, never silently dropped):
//! `supportedBandCombinationList`, `featureSets`, `featureSetCombinations`,
//! `mimo-ParametersPerBand`, the FRX-diff and `fr1/fr2-Add` structures,
//! `interRAT-Parameters` and `ims-Parameters`. SEQUENCE extension additions
//! are transcribed through the groups listed per IE; later groups are
//! skipped on decode (open types carry their length) and never emitted.

use super::engine::*;
use super::ies_common::*;
use super::messages::{FREQ_BAND_INDICATOR_NR, FREQ_BAND_LIST};

// `ENUMERATED { supported }`.
en!(SUPPORTED, ["supported"]);
static UNSUP: Ty = Ty::Unsupported;

en!(ACCESS_STRATUM_RELEASE, ["rel15", "rel16", "rel17", "rel18", "rel19", "spare3", "spare2", "spare1"], ext []);

// ---- PDCP-Parameters ----
seq!(SUPPORTED_ROHC_PROFILES {
    r("profile0x0000", &BOOL), r("profile0x0001", &BOOL), r("profile0x0002", &BOOL), r("profile0x0003", &BOOL),
    r("profile0x0004", &BOOL), r("profile0x0006", &BOOL), r("profile0x0101", &BOOL), r("profile0x0102", &BOOL),
    r("profile0x0103", &BOOL), r("profile0x0104", &BOOL)
});
en!(MAX_NUMBER_ROHC_CONTEXT_SESSIONS, ["cs2", "cs4", "cs8", "cs12", "cs16", "cs24", "cs32", "cs48", "cs64", "cs128", "cs256", "cs512", "cs1024", "cs16384", "spare2", "spare1"]);
en!(MAX_NUMBER_EHC_CONTEXTS, ["cs2", "cs4", "cs8", "cs16", "cs32", "cs64", "cs128", "cs256", "cs512", "cs1024", "cs2048", "cs4096", "cs8192", "cs16384", "cs32768", "cs65536"]);
int!(VERSION_OF_DICTIONARY, 0, 15);
seq!(OPERATOR_DICTIONARY { r("versionOfDictionary-r17", &VERSION_OF_DICTIONARY), r("associatedPLMN-ID-r17", &PLMN_IDENTITY) });
en!(SUPPORT_OF_BUFFER_SIZE, ["kbyte4", "kbyte8"]);
seq!(UDC_R17 {
    o("standardDictionary-r17", &SUPPORTED), o("operatorDictionary-r17", &OPERATOR_DICTIONARY), o("continueUDC-r17", &SUPPORTED),
    o("supportOfBufferSize-r17", &SUPPORT_OF_BUFFER_SIZE)
});
seq!(PDCP_PARAMETERS ext {
    r("supportedROHC-Profiles", &SUPPORTED_ROHC_PROFILES), r("maxNumberROHC-ContextSessions", &MAX_NUMBER_ROHC_CONTEXT_SESSIONS),
    o("uplinkOnlyROHC-Profiles", &SUPPORTED), o("continueROHC-Context", &SUPPORTED), o("outOfOrderDelivery", &SUPPORTED),
    o("shortSN", &SUPPORTED), o("pdcp-DuplicationSRB", &SUPPORTED), o("pdcp-DuplicationMCG-OrSCG-DRB", &SUPPORTED)
} adds {
    grp(&[
        o("drb-IAB-r16", &SUPPORTED), o("non-DRB-IAB-r16", &SUPPORTED), o("extendedDiscardTimer-r16", &SUPPORTED),
        o("continueEHC-Context-r16", &SUPPORTED), o("ehc-r16", &SUPPORTED), o("maxNumberEHC-Contexts-r16", &MAX_NUMBER_EHC_CONTEXTS),
        o("jointEHC-ROHC-Config-r16", &SUPPORTED), o("pdcp-DuplicationMoreThanTwoRLC-r16", &SUPPORTED)
    ]),
    grp(&[o("longSN-RedCap-r17", &SUPPORTED), o("udc-r17", &UDC_R17)]),
    grp(&[
        o("longSN-NCR-r18", &SUPPORTED), o("supportOfPDU-SetDiscard-r18", &SUPPORTED), o("psi-BasedDiscard-r18", &SUPPORTED),
        o("supportOfSN-GapReport-r18", &SUPPORTED)
    ])
});

// ---- RLC-Parameters ----
seq!(RLC_PARAMETERS ext {
    o("am-WithShortSN", &SUPPORTED), o("um-WithShortSN", &SUPPORTED), o("um-WithLongSN", &SUPPORTED)
} adds {
    grp(&[o("extendedT-PollRetransmit-r16", &SUPPORTED), o("extendedT-StatusProhibit-r16", &SUPPORTED)]),
    grp(&[o("am-WithLongSN-RedCap-r17", &SUPPORTED)]),
    grp(&[o("am-WithLongSN-NCR-r18", &SUPPORTED)]),
    grp(&[
        o("remainingTimeBasedRetransmission-r19", &SUPPORTED), o("remainingTimeBasedPolling-r19", &SUPPORTED),
        o("rxRLC-Discard-r19", &SUPPORTED), o("txRLC-StopReTxDiscardedSDU-r19", &SUPPORTED)
    ])
});

// ---- MAC-Parameters ----
seq!(MAC_PARAMETERS_COMMON ext {
    o("lcp-Restriction", &SUPPORTED), o("dummy", &SUPPORTED), o("lch-ToSCellRestriction", &SUPPORTED)
} adds {
    grp(&[o("recommendedBitRate", &SUPPORTED), o("recommendedBitRateQuery", &SUPPORTED)]),
    grp(&[
        o("recommendedBitRateMultiplier-r16", &SUPPORTED), o("preEmptiveBSR-r16", &SUPPORTED), o("autonomousTransmission-r16", &SUPPORTED),
        o("lch-PriorityBasedPrioritization-r16", &SUPPORTED), o("lch-ToConfiguredGrantMapping-r16", &SUPPORTED),
        o("lch-ToGrantPriorityRestriction-r16", &SUPPORTED), o("singlePHR-P-r16", &SUPPORTED),
        o("ul-LBT-FailureDetectionRecovery-r16", &SUPPORTED), o("tdd-MPE-P-MPR-Reporting-r16", &SUPPORTED), o("lcid-ExtensionIAB-r16", &SUPPORTED)
    ]),
    grp(&[o("spCell-BFR-CBRA-r16", &SUPPORTED)]),
    grp(&[o("srs-ResourceId-Ext-r16", &SUPPORTED)])
});
seq!(MAC_PARAMETERS_XDD_DIFF ext {
    o("skipUplinkTxDynamic", &SUPPORTED), o("logicalChannelSR-DelayTimer", &SUPPORTED), o("longDRX-Cycle", &SUPPORTED),
    o("shortDRX-Cycle", &SUPPORTED), o("multipleSR-Configurations", &SUPPORTED), o("multipleConfiguredGrants", &SUPPORTED)
} adds {
    grp(&[o("secondaryDRX-Group-r16", &SUPPORTED)]),
    grp(&[o("enhancedSkipUplinkTxDynamic-r16", &SUPPORTED), o("enhancedSkipUplinkTxConfigured-r16", &SUPPORTED)]),
    grp(&[o("dummy1", &SUPPORTED), o("dummy2", &SUPPORTED)])
});
seq!(MAC_PARAMETERS { o("mac-ParametersCommon", &MAC_PARAMETERS_COMMON), o("mac-ParametersXDD-Diff", &MAC_PARAMETERS_XDD_DIFF) });

// ---- Phy-Parameters ----
en!(BWP_SWITCHING_DELAY, ["type1", "type2"]);
seq!(PHY_PARAMETERS_COMMON ext {
    o("csi-RS-CFRA-ForHO", &SUPPORTED), o("dynamicPRB-BundlingDL", &SUPPORTED), o("sp-CSI-ReportPUCCH", &SUPPORTED),
    o("sp-CSI-ReportPUSCH", &SUPPORTED), o("nzp-CSI-RS-IntefMgmt", &SUPPORTED), o("type2-SP-CSI-Feedback-LongPUCCH", &SUPPORTED),
    o("precoderGranularityCORESET", &SUPPORTED), o("dynamicHARQ-ACK-Codebook", &SUPPORTED), o("semiStaticHARQ-ACK-Codebook", &SUPPORTED),
    o("spatialBundlingHARQ-ACK", &SUPPORTED), o("dynamicBetaOffsetInd-HARQ-ACK-CSI", &SUPPORTED), o("pucch-Repetition-F1-3-4", &SUPPORTED),
    o("ra-Type0-PUSCH", &SUPPORTED), o("dynamicSwitchRA-Type0-1-PDSCH", &SUPPORTED), o("dynamicSwitchRA-Type0-1-PUSCH", &SUPPORTED),
    o("pdsch-MappingTypeA", &SUPPORTED), o("pdsch-MappingTypeB", &SUPPORTED), o("interleavingVRB-ToPRB-PDSCH", &SUPPORTED),
    o("interSlotFreqHopping-PUSCH", &SUPPORTED), o("type1-PUSCH-RepetitionMultiSlots", &SUPPORTED),
    o("type2-PUSCH-RepetitionMultiSlots", &SUPPORTED), o("pusch-RepetitionMultiSlots", &SUPPORTED),
    o("pdsch-RepetitionMultiSlots", &SUPPORTED), o("downlinkSPS", &SUPPORTED), o("configuredUL-GrantType1", &SUPPORTED),
    o("configuredUL-GrantType2", &SUPPORTED), o("pre-EmptIndication-DL", &SUPPORTED), o("cbg-TransIndication-DL", &SUPPORTED),
    o("cbg-TransIndication-UL", &SUPPORTED), o("cbg-FlushIndication-DL", &SUPPORTED), o("dynamicHARQ-ACK-CodeB-CBG-Retx-DL", &SUPPORTED),
    o("rateMatchingResrcSetSemi-Static", &SUPPORTED), o("rateMatchingResrcSetDynamic", &SUPPORTED), o("bwp-SwitchingDelay", &BWP_SWITCHING_DELAY)
});
seq!(PHY_PARAMETERS_XDD_DIFF ext {
    o("dynamicSFI", &SUPPORTED), o("twoPUCCH-F0-2-ConsecSymbols", &SUPPORTED), o("twoDifferentTPC-Loop-PUSCH", &SUPPORTED),
    o("twoDifferentTPC-Loop-PUCCH", &SUPPORTED)
} adds {
    grp(&[o("dl-SchedulingOffset-PDSCH-TypeA", &SUPPORTED), o("dl-SchedulingOffset-PDSCH-TypeB", &SUPPORTED), o("ul-SchedulingOffset", &SUPPORTED)])
});
en!(PDSCH_RE_MAPPING_FR1_PER_SYMBOL, ["n10", "n20"]);
en!(PDSCH_RE_MAPPING_PER_SLOT, ["n16", "n32", "n48", "n64", "n80", "n96", "n112", "n128", "n144", "n160", "n176", "n192", "n208", "n224", "n240", "n256"]);
seq!(PHY_PARAMETERS_FR1 ext {
    o("pdcch-MonitoringSingleOccasion", &SUPPORTED), o("scs-60kHz", &SUPPORTED), o("pdsch-256QAM-FR1", &SUPPORTED),
    o("pdsch-RE-MappingFR1-PerSymbol", &PDSCH_RE_MAPPING_FR1_PER_SYMBOL)
} adds {
    grp(&[o("pdsch-RE-MappingFR1-PerSlot", &PDSCH_RE_MAPPING_PER_SLOT)]),
    grp(&[o("pdcch-MonitoringSingleSpanFirst4Sym-r16", &SUPPORTED)])
});
en!(PDSCH_RE_MAPPING_FR2_PER_SYMBOL, ["n6", "n20"]);
seq!(PHY_PARAMETERS_FR2 ext {
    o("dummy", &SUPPORTED), o("pdsch-RE-MappingFR2-PerSymbol", &PDSCH_RE_MAPPING_FR2_PER_SYMBOL)
} adds {
    grp(&[o("pCell-FR2", &SUPPORTED), o("pdsch-RE-MappingFR2-PerSlot", &PDSCH_RE_MAPPING_PER_SLOT)])
});
seq!(PHY_PARAMETERS {
    o("phy-ParametersCommon", &PHY_PARAMETERS_COMMON), o("phy-ParametersXDD-Diff", &PHY_PARAMETERS_XDD_DIFF),
    o("phy-ParametersFRX-Diff", &UNSUP), o("phy-ParametersFR1", &PHY_PARAMETERS_FR1), o("phy-ParametersFR2", &PHY_PARAMETERS_FR2)
});

// ---- RF-Parameters ----
bits!(BITS8_CAP, 8);
bits!(BITS10_CAP, 10);
bits!(BITS3_CAP, 3);
en!(BWP_SAME_NUMEROLOGY, ["upto2", "upto4"]);
en!(BWP_DIFF_NUMEROLOGY, ["upto4"]);
en!(UE_POWER_CLASS, ["pc1", "pc2", "pc3", "pc4"]);
seq!(CHANNEL_BWS_FR1 { o("scs-15kHz", &BITS10_CAP), o("scs-30kHz", &BITS10_CAP), o("scs-60kHz", &BITS10_CAP) });
seq!(CHANNEL_BWS_FR2 { o("scs-60kHz", &BITS3_CAP), o("scs-120kHz", &BITS3_CAP) });
choice!(CHANNEL_BWS { ("fr1", &CHANNEL_BWS_FR1), ("fr2", &CHANNEL_BWS_FR2) });
seq!(BAND_NR ext {
    r("bandNR", &FREQ_BAND_INDICATOR_NR), o("modifiedMPR-Behaviour", &BITS8_CAP), o("mimo-ParametersPerBand", &UNSUP),
    o("extendedCP", &SUPPORTED), o("multipleTCI", &SUPPORTED), o("bwp-WithoutRestriction", &SUPPORTED),
    o("bwp-SameNumerology", &BWP_SAME_NUMEROLOGY), o("bwp-DiffNumerology", &BWP_DIFF_NUMEROLOGY),
    o("crossCarrierScheduling-SameSCS", &SUPPORTED), o("pdsch-256QAM-FR2", &SUPPORTED), o("pusch-256QAM", &SUPPORTED),
    o("ue-PowerClass", &UE_POWER_CLASS), o("rateMatchingLTE-CRS", &SUPPORTED), o("channelBWs-DL", &CHANNEL_BWS),
    o("channelBWs-UL", &CHANNEL_BWS)
});
list!(SUPPORTED_BAND_LIST_NR, 1, 1024, &BAND_NR);
seq!(RF_PARAMETERS ext {
    r("supportedBandListNR", &SUPPORTED_BAND_LIST_NR), o("supportedBandCombinationList", &UNSUP),
    o("appliedFreqBandListFilter", &FREQ_BAND_LIST)
});

// ---- MeasAndMobParameters ----
bits!(SUPPORTED_GAP_PATTERN, 22);
seq!(MEAS_AND_MOB_PARAMETERS_COMMON ext {
    o("supportedGapPattern", &SUPPORTED_GAP_PATTERN), o("ssb-RLM", &SUPPORTED), o("ssb-AndCSI-RS-RLM", &SUPPORTED)
});
seq!(MEAS_AND_MOB_PARAMETERS {
    o("measAndMobParametersCommon", &MEAS_AND_MOB_PARAMETERS_COMMON), o("measAndMobParametersXDD-Diff", &UNSUP),
    o("measAndMobParametersFRX-Diff", &UNSUP)
});

// ---- UE-NR-Capability (+ non-critical chain) ----
seq!(SDAP_PARAMETERS ext { o("as-ReflectiveQoS", &ENUM_TRUE) } adds {
    grp(&[o("sdap-QOS-IAB-r16", &SUPPORTED), o("sdapHeaderIAB-r16", &SUPPORTED)]),
    grp(&[o("sdap-QOS-NCR-r18", &SUPPORTED), o("sdap-HeaderNCR-r18", &SUPPORTED)])
});
seq!(UE_NR_CAPABILITY_V1540 {
    o("sdap-Parameters", &SDAP_PARAMETERS), o("overheatingInd", &SUPPORTED), o("ims-Parameters", &UNSUP),
    o("fr1-Add-UE-NR-Capabilities-v1540", &UNSUP), o("fr2-Add-UE-NR-Capabilities-v1540", &UNSUP),
    o("fr1-fr2-Add-UE-NR-Capabilities", &UNSUP), o("nonCriticalExtension", &UNSUP)
});
seq!(UE_NR_CAPABILITY_V1530 {
    o("fdd-Add-UE-NR-Capabilities-v1530", &UNSUP), o("tdd-Add-UE-NR-Capabilities-v1530", &UNSUP), o("dummy", &SUPPORTED),
    o("interRAT-Parameters", &UNSUP), o("inactiveState", &SUPPORTED), o("delayBudgetReporting", &SUPPORTED),
    o("nonCriticalExtension", &UE_NR_CAPABILITY_V1540)
});
seq!(UE_NR_CAPABILITY_ADD_XDD_MODE {
    o("phy-ParametersXDD-Diff", &PHY_PARAMETERS_XDD_DIFF), o("mac-ParametersXDD-Diff", &MAC_PARAMETERS_XDD_DIFF),
    o("measAndMobParametersXDD-Diff", &UNSUP)
});
seq!(UE_NR_CAPABILITY {
    r("accessStratumRelease", &ACCESS_STRATUM_RELEASE), r("pdcp-Parameters", &PDCP_PARAMETERS), o("rlc-Parameters", &RLC_PARAMETERS),
    o("mac-Parameters", &MAC_PARAMETERS), r("phy-Parameters", &PHY_PARAMETERS), r("rf-Parameters", &RF_PARAMETERS),
    o("measAndMobParameters", &MEAS_AND_MOB_PARAMETERS), o("fdd-Add-UE-NR-Capabilities", &UE_NR_CAPABILITY_ADD_XDD_MODE),
    o("tdd-Add-UE-NR-Capabilities", &UE_NR_CAPABILITY_ADD_XDD_MODE), o("fr1-Add-UE-NR-Capabilities", &UNSUP),
    o("fr2-Add-UE-NR-Capabilities", &UNSUP), o("featureSets", &UNSUP), o("featureSetCombinations", &UNSUP),
    o("lateNonCriticalExtension", &OCTETS), o("nonCriticalExtension", &UE_NR_CAPABILITY_V1530)
});
