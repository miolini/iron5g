//! NR physical-layer building blocks.

mod acquisition;
mod carrier_grid;
mod crc;
pub mod dci;
pub mod dci_formats;
mod dl_sch;
mod dl_sch_scramble;
mod gold;
mod lbrm;
mod ldpc;
mod ldpc_bg1_table;
mod ldpc_bg2_table;
mod ldpc_decode;
mod ldpc_rate_match;
mod mib;
mod ofdm;
mod pbch;
mod pbch_code;
pub mod pdcch;
mod pdcch_receive;
mod pdcch_waveform;
mod pdsch_dmrs;
mod pdsch_mapping;
mod pdsch_modulation;
mod pdsch_receive;
mod pdsch_schedule;
mod pdsch_tbs;
mod pdsch_waveform;
mod polar;
pub mod prach;
pub mod prach_cfg;
pub mod prach_seq;
pub mod prach_wave;
mod prach_tables;
pub mod pucch;
mod pusch_dmrs;
mod pusch_mapping;
mod pusch_modulation;
mod pusch_receive;
mod pusch_scramble;
mod pusch_tbs;
mod pusch_waveform;
mod ra_response_window;
mod ra_rnti_receive;
mod rar_grant;
mod rrc;
mod rrc_setup;
pub mod search_space;
mod sib1_receive;
mod ssb;
mod ssb_grid;
mod ssb_waveform;
mod sync;
mod tx;

pub use acquisition::{
    acquire_ssb_block_from_iq, search_n48_ssb_occasions, SsbAcquisitionError, SsbIqAcquisition,
    SsbMib, SsbMibError,
};
pub use carrier_grid::{
    map_ssb_to_carrier, CarrierGridError, CarrierSsbGrid, N48_40MHZ_CARRIER_SUBCARRIERS,
    N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER, N48_CARRIER_SUBCARRIERS,
};
pub use crc::{crc16_parity, crc24a_parity, crc24b_parity, crc24c_attach, crc24c_parity, CrcError};
pub use dl_sch::{
    derive_dl_sch_segmentation_profile, prepare_dl_sch_codeblock, prepare_dl_sch_codeblocks,
    DlSchCodeBlock, DlSchCodeBlockSet, DlSchError, DlSchSegmentationProfile, LdpcBaseGraph,
};
pub use dl_sch_scramble::{
    dl_sch_scrambling_c_init, scramble_dl_sch_codeword, DlSchScramblingError,
};
pub use gold::{gold_sequence, GoldSequenceError};
pub use lbrm::{derive_dl_sch_tbs_lbrm, DlSchLbrmError, DlSchLbrmProfile};
pub use ldpc::{encode_dl_sch_codeblock, EncodedLdpcCodeBlock, LdpcEncodeError};
pub use ldpc_decode::{
    decode_dl_sch_codeblock_min_sum, decode_dl_sch_transport_block_min_sum,
    DecodedDlSchTransportBlock, DecodedLdpcCodeBlock, DlSchDecodeError, LdpcDecodeError,
    NormalizedMinSumConfig,
};
pub use ldpc_rate_match::{
    allocate_dl_sch_codeblock_lengths, derive_dl_sch_n_cb, derive_dl_sch_n_cb_for_geometry,
    rate_match_dl_sch_codeblock, rate_match_dl_sch_codeblocks, recover_dl_sch_codeblock_llr,
    LdpcRateMatchError, RateMatchedDlSchCodeword, RateRecoveredDlSchCodeBlock,
};
pub use mib::{
    decode_mib_source, CommonSubcarrierSpacing, DmrsTypeAPosition, MasterInformationBlock,
    MibDecodeError, MibEncodeError, PdcchConfigSib1,
};
pub use ofdm::{
    parallel_inverse_dft, set_fft_threads,
    demodulate_symbol, modulate_symbol, Complex64, OfdmConfig, OfdmError, OfdmSlotGrid,
    SYMBOLS_PER_SLOT,
};
pub use pbch::{
    build_pbch_payload, decode_pbch_grid, detect_pbch_dmrs, encode_pbch_timing_bits,
    equalize_pbch_symbols, map_pbch_dmrs, pbch_dmrs_c_init, pbch_dmrs_sequence,
    pbch_payload_interleave, pbch_payload_scramble, pbch_payload_scramble_for_frame,
    pbch_scrambling_index_from_sfn, prepare_pbch_payload, recover_pbch_source_bits,
    PbchDecodeError, PbchDmrsDetection, PbchDmrsError, PbchDmrsGrid, PbchPayload,
    PbchPayloadBuildError, PbchReceiveError, PbchTimingInput, SsbCandidateSet, PBCH_DMRS_SYMBOLS,
    PBCH_HIGHER_LAYER_BITS, PBCH_PAYLOAD_BITS, PBCH_TIMING_BITS,
};
pub use pbch_code::{
    demap_pbch_soft, encode_pbch, pbch_codeword_scramble, PbchCodeError, PbchCodedSymbols,
    PBCH_MODULATED_SYMBOLS,
};
pub use pdcch::{
    common_search_space_candidate_cces, encode_common_search_space_pdcch, encode_si_rnti_pdcch,
    map_n48_common_search_space_pdcch_candidate, map_n48_type0_pdcch_candidate,
    map_pdcch_dmrs_resource_blocks, modulate_pdcch_qpsk, n48_type0_pdcch_candidate_count,
    pdcch_common_search_space_scramble, pdcch_dmrs_sequence, pdcch_si_rnti_scramble,
    PdcchCodeError, PdcchCoresetGrid, PdcchDmrsError, PdcchDmrsRe, PdcchMappingError,
};
pub use pdcch_receive::{
    receive_n48_ra_rnti_css_candidate, receive_n48_ra_rnti_css_candidates,
    receive_n48_tc_rnti_css_candidate, receive_n48_type0_si_rnti_candidate,
    receive_n48_type0_si_rnti_candidates, DecodedPdcchCandidate, PdcchReceiveError,
};
pub use pdcch_waveform::{
    overlay_pdcch_coreset, transmit_n48_ra_rnti_css_candidate, transmit_n48_tc_rnti_css_candidate,
    transmit_n48_type0_si_rnti_candidate, transmit_n48_type0_si_rnti_candidate_with_epre,
    transmit_n48_type0_si_rnti_frame, N48RaRntiPdcchTransmission, N48ScheduledType0Pdcch,
    N48TcRntiPdcchTransmission, N48Type0FrameTransmitError, N48Type0PdcchTransmission,
    PdcchWaveformError,
};
pub use pdsch_dmrs::{
    map_pdsch_dmrs_type1_port1000, pdsch_dmrs_c_init, PdschDmrsError, PdschDmrsRe,
    N48_CRB0_CARRIER_PRB,
};
pub use pdsch_mapping::{
    map_pdsch_data_re, map_pdsch_data_re_with_cdm_groups, PdschDataRe, PdschMappingError,
};
pub use pdsch_modulation::{modulate_pdsch_qpsk, PdschModulationError};
pub use pdsch_receive::{receive_pdsch_qpsk_single_layer, PdschQpskReception, PdschReceiveError};
pub use pdsch_schedule::{
    resolve_n48_ra_rnti_pdsch_allocation, resolve_n48_sib1_pdsch_allocation, PdschAllocation,
    PdschScheduleError, Sib1PdschAllocation, Sib1ScheduleError,
};
pub use pdsch_tbs::{
    derive_n48_ra_rnti_pdsch_coding_profile, derive_n48_sib1_pdsch_coding_profile,
    prepare_n48_ra_rnti_pdsch_codeword, prepare_n48_sib1_pdsch_codeword,
    PreparedRaRntiPdschCodeword, PreparedSib1PdschCodeword, RaRntiPdschCodingProfile,
    Sib1PdschCodingProfile, Sib1TbsError,
};
pub use pdsch_waveform::{
    sib1_coreset0_first_prb, transmit_n48_ra_rnti_pdsch_single_layer, transmit_n48_sib1_pdsch_single_layer,
    transmit_pdsch_qpsk_single_layer, transmit_prepared_n48_sib1_pdsch_single_layer,
    PdschQpskTransmission, PdschWaveformError, RaRntiPdschTransmission, Sib1PdschTransmission,
};
pub use polar::{
    pbch_polar_decode_sc, pbch_polar_encode, pbch_rate_recover, PolarError, PBCH_POLAR_CODE_BITS,
    PBCH_POLAR_INPUT_BITS, PBCH_RATE_MATCHED_BITS,
};
pub use pucch::format0::{
    detect_common_resource0_harq_ack, map_common_resource0_harq_ack, Pucch0Error,
};
pub use pusch_dmrs::{
    map_pusch_msg3_dmrs_type1_port0, pusch_msg3_dmrs_c_init, PuschDmrsError, PuschDmrsRe,
};
pub use pusch_mapping::{map_msg3_pusch_data_re_type1, PuschDataRe, PuschMappingError};
pub use pusch_modulation::modulate_msg3_pusch_qpsk;
pub use pusch_receive::{
    receive_n48_msg3_pusch_single_layer, Msg3PuschReceiveError, N48Msg3PuschReception,
};
pub use pusch_scramble::scramble_msg3_pusch_codeword;
pub use pusch_tbs::{
    derive_n48_msg3_pusch_coding_profile, derive_n48_msg3_pusch_coding_profile_for_grant,
    prepare_n48_msg3_pusch_codeword, Msg3PuschCodingError, Msg3PuschCodingProfile,
    PreparedMsg3PuschCodeword,
};
pub use pusch_waveform::{
    transmit_n48_msg3_pusch_single_layer, Msg3PuschWaveformError, N48Msg3PuschTransmission,
};
pub use ra_response_window::{
    resolve_n48_ra_response_monitoring_window, N48RaResponseMonitoringWindow,
    N48RaResponsePdcchOccasion, N48RaResponseWindowError,
};
pub use ra_rnti_receive::{
    receive_n48_ra_rnti_pdsch_transport_block, receive_n48_random_access_response,
    RaRntiPdschReceiveError, RaRntiPdschTransportBlockReception, RaRntiRandomAccessReceiveError,
    RaRntiRandomAccessReception,
};
pub use rar_grant::{
    decode_riv, pack_rar_uplink_grant, resolve_n48_msg3_rar_grant,
    resolve_n48_msg3_schedule_from_rar_grant, unpack_rar_uplink_grant, N48Msg3GrantSchedule,
    RarUplinkGrantError, RarUplinkGrantFields,
};
pub use rrc::{
    decode_bcch_dl_sch_sib1, decode_sib1_bwp_downlink_common, decode_sib1_bwp_uplink_common,
    decode_sib1_downlink_config_common, decode_sib1_frequency_info_dl,
    decode_sib1_frequency_info_ul, decode_sib1_pdcch_config_common,
    decode_sib1_pucch_config_common, decode_sib1_pusch_config_common,
    decode_sib1_rach_config_common, decode_sib1_rach_config_generic, decode_sib1_root_prefix,
    decode_sib1_serving_cell_config_common, decode_sib1_tdd_ul_dl_config_common,
    decode_sib1_uplink_config_common, encode_bcch_dl_sch_sib1, encode_sib1,
    encode_sib1_bwp_downlink_common, encode_sib1_bwp_uplink_common,
    encode_sib1_cell_access_related_info, encode_sib1_cell_selection_info,
    encode_sib1_conn_est_failure_control, encode_sib1_downlink_config_common,
    encode_sib1_frequency_info_dl, encode_sib1_frequency_info_ul, encode_sib1_generic_bwp,
    encode_sib1_pdcch_config_common, encode_sib1_pdsch_config_common,
    encode_sib1_pucch_config_common, encode_sib1_pusch_config_common,
    encode_sib1_rach_config_common, encode_sib1_rach_config_generic,
    encode_sib1_serving_cell_config_common, encode_sib1_si_request_config,
    encode_sib1_si_scheduling_info, encode_sib1_tdd_ul_dl_config_common,
    encode_sib1_uac_barring_info, encode_sib1_ue_timers_and_constants,
    encode_sib1_uplink_config_common, BroadcastRrcError, ConnEstFailCount,
    ConnEstFailOffsetValidity, Sib1BcchModificationPeriodCoeff, Sib1BwpDownlinkCommon,
    Sib1BwpUplinkCommon, Sib1CellAccess, Sib1CellSelectionInfo, Sib1ConnEstFailureControl,
    Sib1DownlinkConfigCommon, Sib1FrequencyInfoDl, Sib1FrequencyInfoUl, Sib1GenericBwp,
    Sib1GroupBConfigured, Sib1MappedSib, Sib1MappedSibType, Sib1Message,
    Sib1MessagePowerOffsetGroupB, Sib1PagingCycle, Sib1PagingFrameOffset, Sib1PagingNs,
    Sib1PcchConfig, Sib1PdcchConfigCommon, Sib1PdschConfigCommon, Sib1PdschMappingType,
    Sib1PdschTimeDomainAllocation, Sib1PrachRootSequenceIndex, Sib1PucchConfigCommon,
    Sib1PucchGroupHopping, Sib1PuschConfigCommon, Sib1PuschTimeDomainAllocation,
    Sib1RaContentionResolutionTimer, Sib1RaMsg3SizeGroupA, Sib1RaSearchSpace, Sib1RachConfigCommon,
    Sib1RachConfigGeneric, Sib1RachMsg1Fdm, Sib1RachPowerRampingStep, Sib1RachPreambleTransMax,
    Sib1RachResponseWindow, Sib1RestrictedSetConfig, Sib1RootOptionalFields, Sib1RootPrefix,
    Sib1SchedulingInfo, Sib1ScsSpecificCarrier, Sib1ServingCellConfigCommon, Sib1SetupReleaseIe,
    Sib1SiPeriodicity, Sib1SiRachOccasionRatio, Sib1SiRachOccasions, Sib1SiRequestConfig,
    Sib1SiRequestPeriod, Sib1SiRequestResource, Sib1SiSchedulingInfo, Sib1SiWindowLength,
    Sib1SsbPerRachOccasion, Sib1SsbPeriodicity, Sib1SubcarrierSpacing, Sib1TddPatternPeriodicity,
    Sib1TddUlDlConfigCommon, Sib1TddUlDlPattern, Sib1TimeAlignmentTimer, Sib1TimingAdvanceOffset,
    Sib1UacAccessCategory1Selection, Sib1UacAccessCategory1SelectionInfo, Sib1UacBarringFactor,
    Sib1UacBarringInfo, Sib1UacBarringInfoSet, Sib1UacBarringListType, Sib1UacBarringPerCategory,
    Sib1UacBarringPerPlmn, Sib1UacBarringTime, Sib1UeTimersAndConstants, Sib1UplinkConfigCommon,
    UperBitString, UperBitWriter, UperDecodeError,
};
pub use rrc_setup::{
    decode_initial_rrc_setup, decode_rrc_setup_complete, decode_rrc_setup_request,
    encode_initial_rrc_setup, encode_rrc_setup_complete, encode_rrc_setup_request, DecodedRrcSetup,
    DecodedRrcSetupComplete, DecodedRrcSetupRequest, InitialRrcUeContext, InitialUeIdentity,
    RrcEstablishmentCause, RrcSetupCompleteError, RrcSetupDecodeError, RrcSetupEncodeError,
    RrcSetupRequestDecodeError, RrcSetupRequestError, RrcSetupStateError, RrcUeState,
};
pub use sib1_receive::{
    receive_n48_sib1_from_type0_candidate, receive_n48_sib1_from_type0_occasion,
    receive_n48_sib1_pdsch_transport_block, receive_n48_sib1_rrc_from_type0_occasion,
    Sib1PdcchToPdschReceiveError, Sib1PdcchToPdschReception, Sib1PdschReceiveError,
    Sib1PdschTransportBlockReception, Sib1RrcReception,
};
pub use ssb::{map_ssb_sync_signals, SsbSyncGrid, SSB_SUBCARRIERS, SSB_SYMBOLS};
pub use ssb_grid::{map_ssb_grid, SsbGrid, SsbGridError, SsbPowerFactors, N48_SSB_POWER_FACTORS};
pub use ssb_waveform::{
    map_carrier_ssb_to_ofdm_slot, OfdmSsbSlot, SsbWaveformError,
    N48_CARRIER_ZERO_FREQUENCY_SUBCARRIER,
};
pub use sync::{
    detect_pss, detect_sss, pss_sequence, sss_sequence, CellIdDetection, PssDetection,
    SyncSequenceError, SYNC_SEQUENCE_LEN,
};
pub use tx::{
    build_n48_40mhz_ssb_iq, build_n48_40mhz_ssb_period_iq, build_n48_ssb_iq,
    build_n48_ssb_period_iq, N48SsbPeriodGenerator, N48SsbPeriodWaveform, N48SsbTransmission,
    N48SsbTxConfig, N48SsbTxError,
};
pub mod qam;
pub mod pdsch_mcs;
pub mod pdsch_dmrs_gen;
pub mod pdsch_alloc;
pub mod chest;
pub mod ptrs;
pub mod pdsch_link;
pub mod pdsch_re_map;
pub mod pusch_transform_precode;
pub mod uci;
pub mod csi_rs;
pub mod srs;
pub mod csi_report;
pub mod power;
pub mod meas_l1;
pub mod link_harq;
pub mod ta;
pub mod tci;
pub mod rlm;
pub mod mimo;
pub mod ca_beam;
pub mod channel_38901;
pub mod sbfd;
pub mod mtrp_mimo;
pub mod isac;
pub use acquisition::{select_best_ssb_candidate, SsbRasterCandidate};
pub use pdsch_schedule::{resolve_rrc_pdsch_tdra, vrb_to_prb_interleaved, PdschTdraEntry};
pub use pusch_tbs::PuschDci0xGrant;
pub use ssb::{ssb_first_symbols, SsbCase};
pub mod rel19_phy_ext;
pub mod rf_conformance;
