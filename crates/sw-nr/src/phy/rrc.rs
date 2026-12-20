//! Small UPER composition primitives for NR broadcast RRC messages.

#[allow(unused_imports)]
use crate::prelude::*;

use super::dci::PdcchAggregationLevel;


/// A byte-packed UPER message and its meaningful bit length. Bits are stored
/// most-significant first; unused low bits in the final octet are zero.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UperBitString {
    pub bytes: Vec<u8>,
    pub bit_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastRrcError {
    EmptySib1,
    EmptyNestedField(&'static str),
    InvalidMccDigit(u8),
    InvalidMncLength(usize),
    InvalidMncDigit(u8),
    BitLengthExceedsInput {
        bit_len: usize,
        available_bits: usize,
    },
    InvalidConstraint {
        lower: i64,
        upper: i64,
    },
    ValueOutsideConstraint {
        value: i64,
        lower: i64,
        upper: i64,
    },
    InvalidTimerOrConstant {
        field: &'static str,
        value: u16,
    },
    InvalidRachConfiguration(&'static str),
    InvalidConfigurationValue(&'static str),
    LengthRequiresFragmentation(usize),
    ArithmeticOverflow,
}

/// Root Release 19 `CellAccessRelatedInfo` values for one PLMN identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1CellAccess {
    pub mcc: [u8; 3],
    pub mnc: Vec<u8>,
    pub tracking_area_code: u32,
    pub cell_identity: u64,
    /// `true` encodes `cellReservedForOperatorUse = notReserved`.
    pub not_reserved_for_operator_use: bool,
}

/// `cellSelectionInfo` fields from the SIB1 ASN.1 definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1CellSelectionInfo {
    pub q_rx_lev_min: i8,
    pub q_rx_lev_min_offset: Option<u8>,
    pub q_rx_lev_min_sul: Option<i8>,
    pub q_qual_min: Option<i8>,
    pub q_qual_min_offset: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1TimingAdvanceOffset {
    N0,
    N25600,
    N39936,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1SsbPeriodicity {
    Ms5,
    Ms10,
    Ms20,
    Ms40,
    Ms80,
    Ms160,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1PagingCycle {
    Rf32,
    Rf64,
    Rf128,
    Rf256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1PagingFrameOffset {
    OneT,
    HalfT(u8),
    QuarterT(u8),
    OneEighthT(u8),
    OneSixteenthT(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1PagingNs {
    Four,
    Two,
    One,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1PcchConfig {
    pub default_paging_cycle: Sib1PagingCycle,
    pub n_and_paging_frame_offset: Sib1PagingFrameOffset,
    pub ns: Sib1PagingNs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1BcchModificationPeriodCoeff {
    N2,
    N4,
    N8,
    N16,
}

/// Root `DownlinkConfigCommonSIB` values. Frequency and initial BWP subtrees
/// must be encoded from the selected cell profile before composition.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1DownlinkConfigCommon {
    pub frequency_info_dl: UperBitString,
    pub initial_downlink_bwp: UperBitString,
    pub bcch_modification_period_coeff: Sib1BcchModificationPeriodCoeff,
    pub pcch_config: Sib1PcchConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1SubcarrierSpacing {
    Khz15,
    Khz30,
    Khz60,
    Khz120,
    Khz240,
    Khz480,
    Khz960,
    Spare1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1ScsSpecificCarrier {
    pub offset_to_carrier: u16,
    pub subcarrier_spacing: Sib1SubcarrierSpacing,
    pub carrier_bandwidth_prbs: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1GenericBwp {
    pub location_and_bandwidth: u16,
    pub subcarrier_spacing: Sib1SubcarrierSpacing,
    pub cyclic_prefix_extended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1SetupReleaseIe {
    Release,
    Setup(UperBitString),
}

/// `BWP-DownlinkCommon` root. Setup payloads are the encoded content of the
/// corresponding PDCCH/PDSCH-ConfigCommon IE, before its SetupRelease choice.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1BwpDownlinkCommon {
    pub generic_parameters: Sib1GenericBwp,
    pub pdcch_config_common: Option<Sib1SetupReleaseIe>,
    pub pdsch_config_common: Option<Sib1SetupReleaseIe>,
}

/// Initial-BWP PDCCH common parameters signalled in the MIB and SIB1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1PdcchConfigCommon {
    pub control_resource_set_zero: u8,
    pub search_space_zero: u8,
    /// Optional Type 1 common search space for random-access response. When
    /// present, it is emitted in `commonSearchSpaceList` and referenced by
    /// `ra-SearchSpace`.
    pub ra_search_space: Option<Sib1RaSearchSpace>,
}

/// The bounded SIB1 SearchSpace profile used for a Type 1 RA-RNTI CSS.
/// `period_slots` must be one of the TS 38.331 monitoring periodicities and
/// `candidate_counts` are ordered for aggregation levels [1, 2, 4, 8, 16],
/// each taking one of {0, 1, 2, 3, 4, 5, 6, 8}.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1RaSearchSpace {
    pub search_space_id: u8,
    pub period_slots: u16,
    pub offset_slots: u16,
    pub monitoring_symbols: [bool; 14],
    pub candidate_counts: [u8; 5],
}

impl Sib1RaSearchSpace {
    /// Return the configured monitoring-symbol bitmap when this radio slot is
    /// an occasion for the search space. `numerology` is the initial-BWP
    /// numerology used to convert SFN/slot into the SearchSpace slot timeline.
    pub fn monitoring_symbols_at(
        self,
        system_frame_number: u16,
        slot_in_frame: u16,
        numerology: u8,
    ) -> Result<Option<[bool; 14]>, BroadcastRrcError> {
        if system_frame_number > 1023 || numerology > 4 {
            return Err(BroadcastRrcError::InvalidConfigurationValue(
                "SearchSpace.radio_time",
            ));
        }
        let slots_per_frame = 10_u16 << numerology;
        if slot_in_frame >= slots_per_frame {
            return Err(BroadcastRrcError::InvalidConfigurationValue(
                "SearchSpace.slot_in_frame",
            ));
        }
        if !matches!(
            self.period_slots,
            1 | 2 | 4 | 5 | 8 | 10 | 16 | 20 | 40 | 80 | 160 | 320 | 640 | 1280 | 2560
        ) || self.offset_slots >= self.period_slots
        {
            return Err(BroadcastRrcError::InvalidConfigurationValue(
                "SearchSpace.monitoringSlotPeriodicityAndOffset",
            ));
        }
        let absolute_slot =
            u64::from(system_frame_number) * u64::from(slots_per_frame) + u64::from(slot_in_frame);
        if absolute_slot % u64::from(self.period_slots) != u64::from(self.offset_slots) {
            return Ok(None);
        }
        Ok(Some(self.monitoring_symbols))
    }

    /// Number of candidates configured for the requested aggregation level.
    pub const fn candidate_count(self, aggregation_level: PdcchAggregationLevel) -> u8 {
        let index = match aggregation_level {
            PdcchAggregationLevel::One => 0,
            PdcchAggregationLevel::Two => 1,
            PdcchAggregationLevel::Four => 2,
            PdcchAggregationLevel::Eight => 3,
            PdcchAggregationLevel::Sixteen => 4,
        };
        self.candidate_counts[index]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1PdschMappingType {
    TypeA,
    TypeB,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1PdschTimeDomainAllocation {
    pub k0: Option<u8>,
    pub mapping_type: Sib1PdschMappingType,
    pub start_symbol_and_length: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1PdschConfigCommon {
    /// None leaves the IE's optional time-domain list absent, invoking the
    /// applicable standard default table. Present lists contain 1..=16 rows.
    pub time_domain_allocations: Option<Vec<Sib1PdschTimeDomainAllocation>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1TddPatternPeriodicity {
    Ms0p5,
    Ms0p625,
    Ms1,
    Ms1p25,
    Ms2,
    Ms2p5,
    Ms5,
    Ms10,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1TddUlDlPattern {
    pub periodicity: Sib1TddPatternPeriodicity,
    pub downlink_slots: u16,
    pub downlink_symbols: u8,
    pub uplink_slots: u16,
    pub uplink_symbols: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1TddUlDlConfigCommon {
    pub reference_subcarrier_spacing: Sib1SubcarrierSpacing,
    pub pattern1: Sib1TddUlDlPattern,
    pub pattern2: Option<Sib1TddUlDlPattern>,
}

/// Profile-derived root values for `FrequencyInfoDL-SIB`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1FrequencyInfoDl {
    pub frequency_bands: Vec<u16>,
    pub offset_to_point_a: u16,
    pub scs_specific_carriers: Vec<Sib1ScsSpecificCarrier>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1FrequencyInfoUl {
    pub frequency_bands: Option<Vec<u16>>,
    pub absolute_frequency_point_a: Option<u32>,
    pub scs_specific_carriers: Vec<Sib1ScsSpecificCarrier>,
    pub p_max_dbm: Option<i8>,
    pub frequency_shift_7p5khz: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1BwpUplinkCommon {
    pub generic_parameters: Sib1GenericBwp,
    pub rach_config_common: Option<Sib1SetupReleaseIe>,
    pub pusch_config_common: Option<Sib1SetupReleaseIe>,
    pub pucch_config_common: Option<Sib1SetupReleaseIe>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1TimeAlignmentTimer {
    Ms500,
    Ms750,
    Ms1280,
    Ms1920,
    Ms2560,
    Ms5120,
    Ms10240,
    Infinity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1UplinkConfigCommon {
    pub frequency_info_ul: UperBitString,
    pub initial_uplink_bwp: UperBitString,
    pub time_alignment_timer: Sib1TimeAlignmentTimer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1RachMsg1Fdm {
    One,
    Two,
    Four,
    Eight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1RachPreambleTransMax {
    N3,
    N4,
    N5,
    N6,
    N7,
    N8,
    N10,
    N20,
    N50,
    N100,
    N200,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1RachPowerRampingStep {
    Db0,
    Db2,
    Db4,
    Db6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1RachResponseWindow {
    Sl1,
    Sl2,
    Sl4,
    Sl8,
    Sl10,
    Sl20,
    Sl40,
    Sl80,
}

/// Release 19 root values of `RACH-ConfigGeneric`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1RachConfigGeneric {
    pub prach_configuration_index: u8,
    pub msg1_fdm: Sib1RachMsg1Fdm,
    pub msg1_frequency_start: u16,
    pub zero_correlation_zone_config: u8,
    pub preamble_received_target_power_dbm: i16,
    pub preamble_trans_max: Sib1RachPreambleTransMax,
    pub power_ramping_step: Sib1RachPowerRampingStep,
    pub response_window: Sib1RachResponseWindow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1SsbPerRachOccasion {
    OneEighth(u8),
    OneFourth(u8),
    OneHalf(u8),
    One(u8),
    Two(u8),
    Four(u8),
    Eight(u8),
    Sixteen(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1RaMsg3SizeGroupA {
    B56,
    B144,
    B208,
    B256,
    B282,
    B480,
    B640,
    B800,
    B1000,
    B72,
    Spare6,
    Spare5,
    Spare4,
    Spare3,
    Spare2,
    Spare1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1MessagePowerOffsetGroupB {
    MinusInfinity,
    Db0,
    Db5,
    Db8,
    Db10,
    Db12,
    Db15,
    Db18,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1GroupBConfigured {
    pub msg3_size_group_a: Sib1RaMsg3SizeGroupA,
    pub message_power_offset: Sib1MessagePowerOffsetGroupB,
    pub number_of_preambles_group_a: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1RaContentionResolutionTimer {
    Sf8,
    Sf16,
    Sf24,
    Sf32,
    Sf40,
    Sf48,
    Sf56,
    Sf64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1PrachRootSequenceIndex {
    L839(u16),
    L139(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1RestrictedSetConfig {
    Unrestricted,
    RestrictedTypeA,
    RestrictedTypeB,
}

/// Release 19 root fields of `RACH-ConfigCommon`; extension groups are absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1RachConfigCommon {
    pub generic: Sib1RachConfigGeneric,
    pub total_number_of_ra_preambles: Option<u8>,
    pub ssb_per_rach_occasion: Option<Sib1SsbPerRachOccasion>,
    pub group_b_configured: Option<Sib1GroupBConfigured>,
    pub contention_resolution_timer: Sib1RaContentionResolutionTimer,
    pub rsrp_threshold_ssb: Option<u8>,
    pub rsrp_threshold_ssb_sul: Option<u8>,
    pub prach_root_sequence_index: Sib1PrachRootSequenceIndex,
    pub msg1_subcarrier_spacing: Option<Sib1SubcarrierSpacing>,
    pub restricted_set_config: Sib1RestrictedSetConfig,
    pub msg3_transform_precoder_enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1PuschTimeDomainAllocation {
    pub k2: Option<u8>,
    pub mapping_type: Sib1PdschMappingType,
    pub start_symbol_and_length: u8,
}

/// Release 19 root values of `PUSCH-ConfigCommon`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1PuschConfigCommon {
    pub group_hopping_enabled_transform_precoding: bool,
    pub time_domain_allocations: Option<Vec<Sib1PuschTimeDomainAllocation>>,
    pub msg3_delta_preamble: Option<i8>,
    pub p0_nominal_with_grant_dbm: Option<i16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1PucchGroupHopping {
    Neither,
    Enable,
    Disable,
}

/// Release 19 root values of `PUCCH-ConfigCommon`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1PucchConfigCommon {
    pub resource_common: Option<u8>,
    pub group_hopping: Sib1PucchGroupHopping,
    pub hopping_id: Option<u16>,
    pub p0_nominal_dbm: Option<i16>,
}

/// Root SIB1 fields. Complex subtrees are supplied as UPER bit strings so
/// this composer preserves their bit lengths without byte padding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1Message {
    pub cell_selection_info: UperBitString,
    pub cell_access_related_info: UperBitString,
    pub conn_est_failure_control: Option<UperBitString>,
    pub si_scheduling_info: Option<UperBitString>,
    pub serving_cell_config_common: Option<UperBitString>,
    pub ims_emergency_support: bool,
    pub e_call_over_ims_support: bool,
    pub ue_timers_and_constants: Option<UperBitString>,
    pub uac_barring_info: Option<Sib1UacBarringInfo>,
    pub use_full_resume_id: bool,
    pub late_non_critical_extension: Option<Vec<u8>>,
    pub non_critical_extension: Option<UperBitString>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1UacBarringFactor {
    P00,
    P05,
    P10,
    P15,
    P20,
    P25,
    P30,
    P40,
    P50,
    P60,
    P70,
    P75,
    P80,
    P85,
    P90,
    P95,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1UacBarringTime {
    S4,
    S8,
    S16,
    S32,
    S64,
    S128,
    S256,
    S512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1UacBarringInfoSet {
    pub barring_factor: Sib1UacBarringFactor,
    pub barring_time: Sib1UacBarringTime,
    pub barring_for_access_identity: [bool; 7],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1UacBarringPerCategory {
    pub access_category: u8,
    pub barring_info_set_index: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1UacBarringListType {
    Implicit(Vec<u8>),
    Explicit(Vec<Sib1UacBarringPerCategory>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1UacBarringPerPlmn {
    pub plmn_identity_index: u8,
    pub barring_list: Option<Sib1UacBarringListType>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1UacAccessCategory1Selection {
    A,
    B,
    C,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1UacAccessCategory1SelectionInfo {
    PlmnCommon(Sib1UacAccessCategory1Selection),
    IndividualPlmnList(Vec<Sib1UacAccessCategory1Selection>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1UacBarringInfo {
    pub barring_for_common: Option<Vec<Sib1UacBarringPerCategory>>,
    pub barring_per_plmn: Option<Vec<Sib1UacBarringPerPlmn>>,
    pub barring_info_set_list: Vec<Sib1UacBarringInfoSet>,
    pub access_category1_selection_assistance: Option<Sib1UacAccessCategory1SelectionInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1SiWindowLength {
    S5,
    S10,
    S20,
    S40,
    S80,
    S160,
    S320,
    S640,
    S1280,
    S2560,
    S5120,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1SiPeriodicity {
    Rf8,
    Rf16,
    Rf32,
    Rf64,
    Rf128,
    Rf256,
    Rf512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1MappedSibType {
    Sib2,
    Sib3,
    Sib4,
    Sib5,
    Sib6,
    Sib7,
    Sib8,
    Sib9,
    Sib10,
    Sib11,
    Sib12,
    Sib13,
    Sib14,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1MappedSib {
    pub sib_type: Sib1MappedSibType,
    pub value_tag: Option<u8>,
    pub area_scope: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1SchedulingInfo {
    pub broadcasting: bool,
    pub periodicity: Sib1SiPeriodicity,
    pub sib_mapping: Vec<Sib1MappedSib>,
}

/// Root fields of Release 19 `SI-SchedulingInfo`. SI request subtrees remain
/// caller encoded; the Release 19 extension groups are absent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1SiSchedulingInfo {
    pub scheduling_info_list: Vec<Sib1SchedulingInfo>,
    pub si_window_length: Sib1SiWindowLength,
    pub si_request_config: Option<Sib1SiRequestConfig>,
    pub si_request_config_sul: Option<Sib1SiRequestConfig>,
    pub system_information_area_id: Option<[u8; 3]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1SiRachOccasionRatio {
    OneEighth,
    OneFourth,
    OneHalf,
    One,
    Two,
    Four,
    Eight,
    Sixteen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1SiRachOccasions {
    pub rach_config_generic: Sib1RachConfigGeneric,
    pub ssb_per_rach_occasion: Sib1SiRachOccasionRatio,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1SiRequestPeriod {
    One,
    Two,
    Four,
    Six,
    Eight,
    Ten,
    Twelve,
    Sixteen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1SiRequestResource {
    pub ra_preamble_start_index: u8,
    pub ra_association_period_index: Option<u8>,
    pub ra_ssb_occasion_mask_index: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1SiRequestConfig {
    pub rach_occasions: Option<Sib1SiRachOccasions>,
    pub si_request_period: Option<Sib1SiRequestPeriod>,
    pub si_request_resources: Vec<Sib1SiRequestResource>,
}

/// Root fields of `ServingCellConfigCommonSIB` (TS 38.331 V19.4.0).
/// Nested Downlink/Uplink/TDD IEs are supplied as already encoded bit strings;
/// they are copied at their exact meaningful bit lengths without byte padding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1ServingCellConfigCommon {
    pub downlink_config_common: UperBitString,
    pub uplink_config_common: Option<UperBitString>,
    pub supplementary_uplink: Option<UperBitString>,
    pub timing_advance_offset: Option<Sib1TimingAdvanceOffset>,
    pub ssb_positions_in_one_group: [bool; 8],
    /// Present only where the ASN.1 FR2-only condition applies.
    pub ssb_group_presence: Option<[bool; 8]>,
    pub ssb_periodicity: Sib1SsbPeriodicity,
    pub tdd_ul_dl_configuration_common: Option<UperBitString>,
    pub ss_pbch_block_power_dbm: i8,
}

/// ASN.1 alternatives for `ConnEstFailureControl.connEstFailCount`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ConnEstFailCount {
    N1,
    N2,
    N3,
    N4,
}

/// ASN.1 alternatives for `ConnEstFailureControl.connEstFailOffsetValidity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ConnEstFailOffsetValidity {
    S30,
    S60,
    S120,
    S240,
    S300,
    S420,
    S600,
    S900,
}

/// Root Release 19 values of the SIB1 connection-establishment failure IE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1ConnEstFailureControl {
    pub fail_count: ConnEstFailCount,
    pub offset_validity: ConnEstFailOffsetValidity,
    pub offset: Option<u8>,
}

/// `UE-TimersAndConstants` root values expressed in their ASN.1 units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1UeTimersAndConstants {
    pub t300_ms: u16,
    pub t301_ms: u16,
    pub t310_ms: u16,
    pub n310: u8,
    pub t311_ms: u16,
    pub n311: u8,
    pub t319_ms: u16,
}

/// MSB-first unaligned-PER bit writer for bounded RRC values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UperBitWriter {
    bytes: Vec<u8>,
    bit_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UperDecodeError {
    InvalidBitLength {
        bit_len: usize,
        available_bits: usize,
    },
    TruncatedInput {
        bit_offset: usize,
        requested_bits: usize,
        bit_len: usize,
    },
    TrailingInput {
        bit_offset: usize,
        bit_len: usize,
    },
    InvalidConstrainedWholeNumber {
        offset: u64,
        lower: i64,
        upper: i64,
    },
    UnsupportedProfile(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1RootOptionalFields {
    pub conn_est_failure_control: bool,
    pub si_scheduling_info: bool,
    pub serving_cell_config_common: bool,
    pub ims_emergency_support: bool,
    pub e_call_over_ims_support: bool,
    pub ue_timers_and_constants: bool,
    pub uac_barring_info: bool,
    pub use_full_resume_id: bool,
    pub late_non_critical_extension: bool,
    pub non_critical_extension: bool,
}

/// Decoded SIB1 root fields supported by this profile. `remaining_fields`
/// begins after the decoded optional connection-failure and SI-scheduling
/// fields and includes later root fields and any trailing TB fill.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1RootPrefix {
    pub optional_fields: Sib1RootOptionalFields,
    pub cell_selection_info: Sib1CellSelectionInfo,
    pub cell_access_related_info: Sib1CellAccess,
    pub conn_est_failure_control: Option<Sib1ConnEstFailureControl>,
    pub si_scheduling_info: Option<Sib1SiSchedulingInfo>,
    pub serving_cell_config_common: Option<Sib1ServingCellConfigCommon>,
    pub ue_timers_and_constants: Option<Sib1UeTimersAndConstants>,
    /// uac-BarringInfo (TS 38.331 V19.4.0 5.3.14).
    pub uac_barring_info: Option<Sib1UacBarringInfo>,
    pub late_non_critical_extension: Option<Vec<u8>>,
    pub remaining_fields: UperBitString,
}

struct UperBitReader<'a> {
    bytes: &'a [u8],
    bit_len: usize,
    bit_offset: usize,
}

impl<'a> UperBitReader<'a> {
    fn new(bits: &'a UperBitString) -> Result<Self, UperDecodeError> {
        let available_bits =
            bits.bytes
                .len()
                .checked_mul(8)
                .ok_or(UperDecodeError::InvalidBitLength {
                    bit_len: bits.bit_len,
                    available_bits: usize::MAX,
                })?;
        if bits.bit_len > available_bits {
            return Err(UperDecodeError::InvalidBitLength {
                bit_len: bits.bit_len,
                available_bits,
            });
        }
        Ok(Self {
            bytes: &bits.bytes,
            bit_len: bits.bit_len,
            bit_offset: 0,
        })
    }

    fn read_bit(&mut self) -> Result<bool, UperDecodeError> {
        if self.bit_offset >= self.bit_len {
            return Err(UperDecodeError::TruncatedInput {
                bit_offset: self.bit_offset,
                requested_bits: 1,
                bit_len: self.bit_len,
            });
        }
        let bit = (self.bytes[self.bit_offset / 8] >> (7 - self.bit_offset % 8)) & 1;
        self.bit_offset += 1;
        Ok(bit != 0)
    }

    fn read_unsigned_bits(&mut self, width: usize) -> Result<u64, UperDecodeError> {
        if width > 64 {
            return Err(UperDecodeError::UnsupportedProfile(
                "constrained whole number wider than 64 bits",
            ));
        }
        if self.bit_len.saturating_sub(self.bit_offset) < width {
            return Err(UperDecodeError::TruncatedInput {
                bit_offset: self.bit_offset,
                requested_bits: width,
                bit_len: self.bit_len,
            });
        }
        let mut value = 0_u64;
        for _ in 0..width {
            value = (value << 1) | u64::from(self.read_bit()?);
        }
        Ok(value)
    }

    fn read_length_determinant(&mut self) -> Result<usize, UperDecodeError> {
        if !self.read_bit()? {
            return Ok(self.read_unsigned_bits(7)? as usize);
        }
        if self.read_bit()? {
            return Err(UperDecodeError::UnsupportedProfile(
                "fragmented unconstrained length determinant",
            ));
        }
        Ok(self.read_unsigned_bits(14)? as usize)
    }

    fn read_constrained_i64(&mut self, lower: i64, upper: i64) -> Result<i64, UperDecodeError> {
        if lower > upper {
            return Err(UperDecodeError::UnsupportedProfile(
                "invalid constrained whole number bounds",
            ));
        }
        let range = (i128::from(upper) - i128::from(lower) + 1) as u128;
        if range == 1 {
            return Ok(lower);
        }
        let width = (128 - (range - 1).leading_zeros()) as usize;
        let offset = self.read_unsigned_bits(width)?;
        if u128::from(offset) >= range {
            return Err(UperDecodeError::InvalidConstrainedWholeNumber {
                offset,
                lower,
                upper,
            });
        }
        Ok((i128::from(lower) + i128::from(offset)) as i64)
    }

    fn read_optional_bitmap<const N: usize>(&mut self) -> Result<[bool; N], UperDecodeError> {
        let mut present = [false; N];
        for bit in &mut present {
            *bit = self.read_bit()?;
        }
        Ok(present)
    }

    fn read_remaining(&mut self) -> UperBitString {
        let mut writer = UperBitWriter::new();
        for bit_offset in self.bit_offset..self.bit_len {
            let bit = (self.bytes[bit_offset / 8] >> (7 - bit_offset % 8)) & 1;
            writer.write_bit(bit != 0);
        }
        writer.finish()
    }

    fn copy_bits(&self, start: usize, end: usize) -> UperBitString {
        let mut writer = UperBitWriter::new();
        for bit_offset in start..end {
            let bit = (self.bytes[bit_offset / 8] >> (7 - bit_offset % 8)) & 1;
            writer.write_bit(bit != 0);
        }
        writer.finish()
    }

    fn is_empty(&self) -> bool {
        self.bit_offset == self.bit_len
    }
}

impl UperBitWriter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bit_len(&self) -> usize {
        self.bit_len
    }

    pub fn write_bit(&mut self, value: bool) {
        let byte_index = self.bit_len / 8;
        if byte_index == self.bytes.len() {
            self.bytes.push(0);
        }
        if value {
            self.bytes[byte_index] |= 1 << (7 - self.bit_len % 8);
        }
        self.bit_len += 1;
    }

    /// Append a SEQUENCE's optional-field presence bits in declaration order.
    pub fn write_optional_bitmap(&mut self, present: &[bool]) {
        for &field_present in present {
            self.write_bit(field_present);
        }
    }

    /// Append an unaligned-PER length determinant for an unconstrained length
    /// below 16K. Fragmented values are rejected until the caller can emit the
    /// X.691 fragmentation sequence together with its value fragments.
    pub fn write_length_determinant(&mut self, length: usize) -> Result<(), BroadcastRrcError> {
        if length < 128 {
            self.write_bit(false);
            self.write_unsigned_bits(length as u64, 7);
            return Ok(());
        }
        if length < 16_384 {
            self.write_bit(true);
            self.write_bit(false);
            self.write_unsigned_bits(length as u64, 14);
            return Ok(());
        }
        Err(BroadcastRrcError::LengthRequiresFragmentation(length))
    }

    /// Append an unaligned-PER constrained whole number (X.691 §11.5.6).
    pub fn write_constrained_i64(
        &mut self,
        value: i64,
        lower: i64,
        upper: i64,
    ) -> Result<(), BroadcastRrcError> {
        if lower > upper {
            return Err(BroadcastRrcError::InvalidConstraint { lower, upper });
        }
        if value < lower || value > upper {
            return Err(BroadcastRrcError::ValueOutsideConstraint {
                value,
                lower,
                upper,
            });
        }
        let range = (i128::from(upper) - i128::from(lower) + 1) as u128;
        if range == 1 {
            return Ok(());
        }
        let width = (128 - (range - 1).leading_zeros()) as usize;
        let offset = (i128::from(value) - i128::from(lower)) as u64;
        for shift in (0..width).rev() {
            self.write_bit(((offset >> shift) & 1) != 0);
        }
        Ok(())
    }

    /// Append the first `bit_len` bits from an MSB-first packed bit string.
    pub fn write_bit_string(
        &mut self,
        bits: &[u8],
        bit_len: usize,
    ) -> Result<(), BroadcastRrcError> {
        let available_bits = bits
            .len()
            .checked_mul(8)
            .ok_or(BroadcastRrcError::ArithmeticOverflow)?;
        if bit_len > available_bits {
            return Err(BroadcastRrcError::BitLengthExceedsInput {
                bit_len,
                available_bits,
            });
        }
        for bit_index in 0..bit_len {
            let bit = (bits[bit_index / 8] >> (7 - bit_index % 8)) & 1;
            self.write_bit(bit != 0);
        }
        Ok(())
    }

    fn write_unsigned_bits(&mut self, value: u64, width: usize) {
        for shift in (0..width).rev() {
            self.write_bit(((value >> shift) & 1) != 0);
        }
    }

    pub fn finish(self) -> UperBitString {
        UperBitString {
            bytes: self.bytes,
            bit_len: self.bit_len,
        }
    }
}

/// Encode the root fields of `CellAccessRelatedInfo` for a single PLMN.
///
/// This follows the Release 19 TS 38.331 ASN.1 types: a one-entry
/// `PLMN-IdentityInfoList`, one `PLMN-Identity`, an included 24-bit TAC, the
/// 36-bit NR cell identity, and the per-operator reservation enumeration.
/// Extension additions are absent and the cell-wide `cellReservedForOtherUse`
/// optional field is absent. MCC/MNC inputs are decimal digit arrays, not BCD.
pub fn encode_sib1_cell_access_related_info(
    value: &Sib1CellAccess,
) -> Result<UperBitString, BroadcastRrcError> {
    for &digit in &value.mcc {
        if digit > 9 {
            return Err(BroadcastRrcError::InvalidMccDigit(digit));
        }
    }
    if !(2..=3).contains(&value.mnc.len()) {
        return Err(BroadcastRrcError::InvalidMncLength(value.mnc.len()));
    }
    for &digit in &value.mnc {
        if digit > 9 {
            return Err(BroadcastRrcError::InvalidMncDigit(digit));
        }
    }

    let mut writer = UperBitWriter::new();

    // CellAccessRelatedInfo ::= SEQUENCE { ..., cellReservedForOtherUse OPTIONAL, ... }
    writer.write_bit(false); // no extension additions
    writer.write_optional_bitmap(&[false]);
    writer.write_constrained_i64(1, 1, 12)?; // PLMN-IdentityInfoList SIZE (1..maxPLMN)

    // PLMN-IdentityInfo has two root optional fields and later-version
    // extension additions. The extension bit is clear because none are sent.
    writer.write_bit(false);
    writer.write_optional_bitmap(&[true, false]); // TAC present; RANAC absent
    writer.write_constrained_i64(1, 1, 12)?; // plmn-IdentityList SIZE (1..maxPLMN)

    // PLMN-Identity ::= SEQUENCE { mcc OPTIONAL, mnc }
    writer.write_optional_bitmap(&[true]);
    for digit in value.mcc {
        writer.write_constrained_i64(i64::from(digit), 0, 9)?;
    }
    writer.write_constrained_i64(value.mnc.len() as i64, 2, 3)?;
    for &digit in &value.mnc {
        writer.write_constrained_i64(i64::from(digit), 0, 9)?;
    }

    writer.write_constrained_i64(i64::from(value.tracking_area_code), 0, (1_i64 << 24) - 1)?;
    writer.write_constrained_i64(value.cell_identity as i64, 0, (1_i64 << 36) - 1)?;
    writer.write_constrained_i64(i64::from(value.not_reserved_for_operator_use), 0, 1)?;

    Ok(writer.finish())
}

/// Encode the `cellSelectionInfo` SEQUENCE inside SIB1.
///
/// The value constraints follow TS 38.331: Q-RxLevMin is -70..=-22,
/// Q-QualMin is -43..=-12, and both optional offsets are 1..=8. SUL and
/// quality fields are omitted when their options are `None`.
pub fn encode_sib1_cell_selection_info(
    value: Sib1CellSelectionInfo,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_optional_bitmap(&[
        value.q_rx_lev_min_offset.is_some(),
        value.q_rx_lev_min_sul.is_some(),
        value.q_qual_min.is_some(),
        value.q_qual_min_offset.is_some(),
    ]);
    writer.write_constrained_i64(i64::from(value.q_rx_lev_min), -70, -22)?;
    if let Some(offset) = value.q_rx_lev_min_offset {
        writer.write_constrained_i64(i64::from(offset), 1, 8)?;
    }
    if let Some(q_rx_lev_min_sul) = value.q_rx_lev_min_sul {
        writer.write_constrained_i64(i64::from(q_rx_lev_min_sul), -70, -22)?;
    }
    if let Some(q_qual_min) = value.q_qual_min {
        writer.write_constrained_i64(i64::from(q_qual_min), -43, -12)?;
    }
    if let Some(offset) = value.q_qual_min_offset {
        writer.write_constrained_i64(i64::from(offset), 1, 8)?;
    }
    Ok(writer.finish())
}

fn decode_sib1_cell_selection_info_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1CellSelectionInfo, UperDecodeError> {
    let optional = reader.read_optional_bitmap::<4>()?;
    let q_rx_lev_min = reader.read_constrained_i64(-70, -22)? as i8;
    let q_rx_lev_min_offset = if optional[0] {
        Some(reader.read_constrained_i64(1, 8)? as u8)
    } else {
        None
    };
    let q_rx_lev_min_sul = if optional[1] {
        Some(reader.read_constrained_i64(-70, -22)? as i8)
    } else {
        None
    };
    let q_qual_min = if optional[2] {
        Some(reader.read_constrained_i64(-43, -12)? as i8)
    } else {
        None
    };
    let q_qual_min_offset = if optional[3] {
        Some(reader.read_constrained_i64(1, 8)? as u8)
    } else {
        None
    };
    Ok(Sib1CellSelectionInfo {
        q_rx_lev_min,
        q_rx_lev_min_offset,
        q_rx_lev_min_sul,
        q_qual_min,
        q_qual_min_offset,
    })
}

fn decode_sib1_cell_access_related_info_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1CellAccess, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "CellAccessRelatedInfo extension additions",
        ));
    }
    let access_optional = reader.read_optional_bitmap::<1>()?;
    if access_optional[0] {
        return Err(UperDecodeError::UnsupportedProfile(
            "cellReservedForOtherUse is present",
        ));
    }
    if reader.read_constrained_i64(1, 12)? != 1 {
        return Err(UperDecodeError::UnsupportedProfile(
            "CellAccessRelatedInfo with multiple PLMN-IdentityInfo entries",
        ));
    }

    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "PLMN-IdentityInfo extension additions",
        ));
    }
    let info_optional = reader.read_optional_bitmap::<2>()?;
    if !info_optional[0] || info_optional[1] {
        return Err(UperDecodeError::UnsupportedProfile(
            "PLMN-IdentityInfo requires TAC and omits RANAC in this profile",
        ));
    }
    if reader.read_constrained_i64(1, 12)? != 1 {
        return Err(UperDecodeError::UnsupportedProfile(
            "PLMN-IdentityInfo with multiple PLMN identities",
        ));
    }

    let plmn_optional = reader.read_optional_bitmap::<1>()?;
    if !plmn_optional[0] {
        return Err(UperDecodeError::UnsupportedProfile(
            "PLMN identity without MCC",
        ));
    }
    let mut mcc = [0_u8; 3];
    for digit in &mut mcc {
        *digit = reader.read_constrained_i64(0, 9)? as u8;
    }
    let mnc_len = reader.read_constrained_i64(2, 3)? as usize;
    let mut mnc = Vec::with_capacity(mnc_len);
    for _ in 0..mnc_len {
        mnc.push(reader.read_constrained_i64(0, 9)? as u8);
    }
    let tracking_area_code = reader.read_constrained_i64(0, (1_i64 << 24) - 1)? as u32;
    let cell_identity = reader.read_constrained_i64(0, (1_i64 << 36) - 1)? as u64;
    let reserved = reader.read_constrained_i64(0, 1)?;
    Ok(Sib1CellAccess {
        mcc,
        mnc,
        tracking_area_code,
        cell_identity,
        not_reserved_for_operator_use: reserved == 1,
    })
}

fn decode_sib1_conn_est_failure_control_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1ConnEstFailureControl, UperDecodeError> {
    let optional = reader.read_optional_bitmap::<1>()?;
    let fail_count = match reader.read_constrained_i64(0, 3)? {
        0 => ConnEstFailCount::N1,
        1 => ConnEstFailCount::N2,
        2 => ConnEstFailCount::N3,
        3 => ConnEstFailCount::N4,
        _ => unreachable!("constrained decoder validates the range"),
    };
    let offset_validity = match reader.read_constrained_i64(0, 7)? {
        0 => ConnEstFailOffsetValidity::S30,
        1 => ConnEstFailOffsetValidity::S60,
        2 => ConnEstFailOffsetValidity::S120,
        3 => ConnEstFailOffsetValidity::S240,
        4 => ConnEstFailOffsetValidity::S300,
        5 => ConnEstFailOffsetValidity::S420,
        6 => ConnEstFailOffsetValidity::S600,
        7 => ConnEstFailOffsetValidity::S900,
        _ => unreachable!("constrained decoder validates the range"),
    };
    let offset = if optional[0] {
        Some(reader.read_constrained_i64(0, 15)? as u8)
    } else {
        None
    };
    Ok(Sib1ConnEstFailureControl {
        fail_count,
        offset_validity,
        offset,
    })
}

fn decode_sib1_si_scheduling_info_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1SiSchedulingInfo, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "SI-SchedulingInfo extension additions",
        ));
    }
    let optional = reader.read_optional_bitmap::<3>()?;
    if optional[0] || optional[1] {
        return Err(UperDecodeError::UnsupportedProfile(
            "SI-RequestConfig in SI-SchedulingInfo",
        ));
    }
    let scheduling_count = reader.read_constrained_i64(1, 32)? as usize;
    let mut scheduling_info_list = Vec::with_capacity(scheduling_count);
    for _ in 0..scheduling_count {
        let broadcasting = reader.read_constrained_i64(0, 1)? == 0;
        let periodicity = match reader.read_constrained_i64(0, 6)? {
            0 => Sib1SiPeriodicity::Rf8,
            1 => Sib1SiPeriodicity::Rf16,
            2 => Sib1SiPeriodicity::Rf32,
            3 => Sib1SiPeriodicity::Rf64,
            4 => Sib1SiPeriodicity::Rf128,
            5 => Sib1SiPeriodicity::Rf256,
            6 => Sib1SiPeriodicity::Rf512,
            _ => unreachable!("constrained decoder validates the range"),
        };
        let sib_count = reader.read_constrained_i64(1, 32)? as usize;
        let mut sib_mapping = Vec::with_capacity(sib_count);
        for _ in 0..sib_count {
            let sib_optional = reader.read_optional_bitmap::<2>()?;
            if reader.read_bit()? {
                return Err(UperDecodeError::UnsupportedProfile(
                    "SIB-TypeInfo extension alternative",
                ));
            }
            let sib_type = match reader.read_constrained_i64(0, 15)? {
                0 => Sib1MappedSibType::Sib2,
                1 => Sib1MappedSibType::Sib3,
                2 => Sib1MappedSibType::Sib4,
                3 => Sib1MappedSibType::Sib5,
                4 => Sib1MappedSibType::Sib6,
                5 => Sib1MappedSibType::Sib7,
                6 => Sib1MappedSibType::Sib8,
                7 => Sib1MappedSibType::Sib9,
                8 => Sib1MappedSibType::Sib10,
                9 => Sib1MappedSibType::Sib11,
                10 => Sib1MappedSibType::Sib12,
                11 => Sib1MappedSibType::Sib13,
                12 => Sib1MappedSibType::Sib14,
                _ => {
                    return Err(UperDecodeError::UnsupportedProfile(
                        "spare SIB-TypeInfo root alternative",
                    ));
                }
            };
            let value_tag = if sib_optional[0] {
                Some(reader.read_constrained_i64(0, 31)? as u8)
            } else {
                None
            };
            if sib_optional[1] {
                let _ = reader.read_constrained_i64(0, 0)?;
            }
            sib_mapping.push(Sib1MappedSib {
                sib_type,
                value_tag,
                area_scope: sib_optional[1],
            });
        }
        scheduling_info_list.push(Sib1SchedulingInfo {
            broadcasting,
            periodicity,
            sib_mapping,
        });
    }
    let si_window_length = match reader.read_constrained_i64(0, 10)? {
        0 => Sib1SiWindowLength::S5,
        1 => Sib1SiWindowLength::S10,
        2 => Sib1SiWindowLength::S20,
        3 => Sib1SiWindowLength::S40,
        4 => Sib1SiWindowLength::S80,
        5 => Sib1SiWindowLength::S160,
        6 => Sib1SiWindowLength::S320,
        7 => Sib1SiWindowLength::S640,
        8 => Sib1SiWindowLength::S1280,
        9 => Sib1SiWindowLength::S2560,
        10 => Sib1SiWindowLength::S5120,
        _ => unreachable!("constrained decoder validates the range"),
    };
    let system_information_area_id = if optional[2] {
        let mut area_id = [0_u8; 3];
        for byte in &mut area_id {
            *byte = reader.read_unsigned_bits(8)? as u8;
        }
        Some(area_id)
    } else {
        None
    };
    Ok(Sib1SiSchedulingInfo {
        scheduling_info_list,
        si_window_length,
        si_request_config: None,
        si_request_config_sul: None,
        system_information_area_id,
    })
}

/// Decode mandatory cell-selection/access fields and supported optional
/// connection-failure/SI-scheduling root fields from an SIB1 UPER sequence.
/// Later root values are returned as uninterpreted bits.
pub fn decode_sib1_root_prefix(encoded: &UperBitString) -> Result<Sib1RootPrefix, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    decode_sib1_root_from_reader(&mut reader)
}

fn decode_sib1_root_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1RootPrefix, UperDecodeError> {
    // SIB1 has eleven OPTIONAL root fields; cellSelectionInfo is the first.
    let all = reader.read_optional_bitmap::<11>()?;
    if !all[0] {
        return Err(UperDecodeError::UnsupportedProfile("SIB1 without cellSelectionInfo"));
    }
    let mut optional = [false; 10];
    optional.copy_from_slice(&all[1..]);
    let cell_selection_info = decode_sib1_cell_selection_info_from_reader(reader)?;
    let cell_access_related_info = decode_sib1_cell_access_related_info_from_reader(reader)?;
    let conn_est_failure_control = if optional[0] {
        Some(decode_sib1_conn_est_failure_control_from_reader(reader)?)
    } else {
        None
    };
    let si_scheduling_info = if optional[1] {
        Some(decode_sib1_si_scheduling_info_from_reader(reader)?)
    } else {
        None
    };
    let serving_cell_config_common = if optional[2] {
        Some(decode_sib1_serving_cell_config_common_from_reader(reader)?)
    } else {
        None
    };
    if optional[3] {
        let _ = reader.read_constrained_i64(0, 0)?;
    }
    if optional[4] {
        let _ = reader.read_constrained_i64(0, 0)?;
    }
    let ue_timers_and_constants = if optional[5] {
        Some(decode_sib1_ue_timers_and_constants_from_reader(reader)?)
    } else {
        None
    };
    let uac_barring_info = if optional[6] {
        Some(decode_sib1_uac_barring_info_from_reader(reader)?)
    } else {
        None
    };
    if optional[7] {
        let _ = reader.read_constrained_i64(0, 0)?;
    }
    let late_non_critical_extension = if optional[8] {
        let length = reader.read_length_determinant()?;
        let mut value = Vec::with_capacity(length);
        for _ in 0..length {
            value.push(reader.read_unsigned_bits(8)? as u8);
        }
        Some(value)
    } else {
        None
    };
    // optional[9] = nonCriticalExtension (v1610 -> v1630 -> v1700 ...): the last component of SIB1, after everything this
    // prefix decodes; an NTN cell always sends it (cellBarredNTN, TS 38.331 5.2.2.4.2). Its content is read through the
    // generic UPER engine (`rrc::ntn::sib1_pdu_cell_barred_ntn`), so the prefix decoder accepts and skips it.
    Ok(Sib1RootPrefix {
        optional_fields: Sib1RootOptionalFields {
            conn_est_failure_control: optional[0],
            si_scheduling_info: optional[1],
            serving_cell_config_common: optional[2],
            ims_emergency_support: optional[3],
            e_call_over_ims_support: optional[4],
            ue_timers_and_constants: optional[5],
            uac_barring_info: optional[6],
            use_full_resume_id: optional[7],
            late_non_critical_extension: optional[8],
            non_critical_extension: optional[9],
        },
        cell_selection_info,
        cell_access_related_info,
        conn_est_failure_control,
        si_scheduling_info,
        serving_cell_config_common,
        ue_timers_and_constants,
        uac_barring_info,
        late_non_critical_extension,
        remaining_fields: reader.read_remaining(),
    })
}

/// `UAC-BarringInfo` of SIB1 (TS 38.331 V19.4.0 6.2.2 SIB1, 6.3.2 UAC-BarringInfoSetList / UAC-BarringPerCatList /
/// UAC-BarringPerPLMN-List): the inverse of [`encode_sib1_uac_barring_info`].
fn decode_sib1_uac_barring_info_from_reader(reader: &mut UperBitReader<'_>) -> Result<Sib1UacBarringInfo, UperDecodeError> {
    fn per_category(reader: &mut UperBitReader<'_>) -> Result<Vec<Sib1UacBarringPerCategory>, UperDecodeError> {
        let n = reader.read_constrained_i64(1, 63)?;
        (0..n)
            .map(|_| Ok(Sib1UacBarringPerCategory { access_category: reader.read_constrained_i64(1, 63)? as u8, barring_info_set_index: reader.read_constrained_i64(1, 8)? as u8 }))
            .collect()
    }
    fn selection(reader: &mut UperBitReader<'_>) -> Result<Sib1UacAccessCategory1Selection, UperDecodeError> {
        Ok(match reader.read_constrained_i64(0, 2)? {
            0 => Sib1UacAccessCategory1Selection::A,
            1 => Sib1UacAccessCategory1Selection::B,
            _ => Sib1UacAccessCategory1Selection::C,
        })
    }
    let (has_common, has_per_plmn, has_ac1) = (reader.read_bit()?, reader.read_bit()?, reader.read_bit()?);
    let barring_for_common = if has_common { Some(per_category(reader)?) } else { None };
    let barring_per_plmn = if has_per_plmn {
        let n = reader.read_constrained_i64(1, 12)?;
        let mut v = Vec::new();
        for _ in 0..n {
            let has_list = reader.read_bit()?;
            let plmn_identity_index = reader.read_constrained_i64(1, 12)? as u8;
            let barring_list = if has_list {
                Some(if reader.read_constrained_i64(0, 1)? == 0 {
                    Sib1UacBarringListType::Implicit((0..63).map(|_| reader.read_constrained_i64(1, 8).map(|x| x as u8)).collect::<Result<_, _>>()?)
                } else {
                    Sib1UacBarringListType::Explicit(per_category(reader)?)
                })
            } else {
                None
            };
            v.push(Sib1UacBarringPerPlmn { plmn_identity_index, barring_list });
        }
        Some(v)
    } else {
        None
    };
    use Sib1UacBarringFactor as F;
    use Sib1UacBarringTime as T;
    const FACTORS: [F; 16] = [F::P00, F::P05, F::P10, F::P15, F::P20, F::P25, F::P30, F::P40, F::P50, F::P60, F::P70, F::P75, F::P80, F::P85, F::P90, F::P95];
    const TIMES: [T; 8] = [T::S4, T::S8, T::S16, T::S32, T::S64, T::S128, T::S256, T::S512];
    let n = reader.read_constrained_i64(1, 8)?;
    let mut barring_info_set_list = Vec::new();
    for _ in 0..n {
        let barring_factor = FACTORS[reader.read_constrained_i64(0, 15)? as usize];
        let barring_time = TIMES[reader.read_constrained_i64(0, 7)? as usize];
        let mut barring_for_access_identity = [false; 7];
        for b in barring_for_access_identity.iter_mut() {
            *b = reader.read_bit()?;
        }
        barring_info_set_list.push(Sib1UacBarringInfoSet { barring_factor, barring_time, barring_for_access_identity });
    }
    let access_category1_selection_assistance = if has_ac1 {
        Some(if reader.read_constrained_i64(0, 1)? == 0 {
            Sib1UacAccessCategory1SelectionInfo::PlmnCommon(selection(reader)?)
        } else {
            let n = reader.read_constrained_i64(2, 12)?;
            Sib1UacAccessCategory1SelectionInfo::IndividualPlmnList((0..n).map(|_| selection(reader)).collect::<Result<_, _>>()?)
        })
    } else {
        None
    };
    Ok(Sib1UacBarringInfo { barring_for_common, barring_per_plmn, barring_info_set_list, access_category1_selection_assistance })
}

fn decode_sib1_ue_timers_and_constants_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1UeTimersAndConstants, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "UE-TimersAndConstants extension additions",
        ));
    }
    fn select(values: &[u16], ordinal: i64) -> u16 {
        values[ordinal as usize]
    }
    let t300 = select(
        &[100, 200, 300, 400, 600, 1000, 1500, 2000],
        reader.read_constrained_i64(0, 7)?,
    );
    let t301 = select(
        &[100, 200, 300, 400, 600, 1000, 1500, 2000],
        reader.read_constrained_i64(0, 7)?,
    );
    let t310 = select(
        &[0, 50, 100, 200, 500, 1000, 2000],
        reader.read_constrained_i64(0, 6)?,
    );
    let n310 = select(
        &[1, 2, 3, 4, 6, 8, 10, 20],
        reader.read_constrained_i64(0, 7)?,
    );
    let t311 = select(
        &[1000, 3000, 5000, 10000, 15000, 20000, 30000],
        reader.read_constrained_i64(0, 6)?,
    );
    let n311 = select(
        &[1, 2, 3, 4, 5, 6, 8, 10],
        reader.read_constrained_i64(0, 7)?,
    );
    let t319 = select(
        &[100, 200, 300, 400, 600, 1000, 1500, 2000],
        reader.read_constrained_i64(0, 7)?,
    );
    Ok(Sib1UeTimersAndConstants {
        t300_ms: t300,
        t301_ms: t301,
        t310_ms: t310,
        n310: n310 as u8,
        t311_ms: t311,
        n311: n311 as u8,
        t319_ms: t319,
    })
}

/// Encode the complete root sequence of `ServingCellConfigCommonSIB`.
///
/// Nested configuration IEs remain caller-encoded because their subtrees are
/// profile-dependent. All root SEQUENCE presence bits and field ordering are
/// composed here. The extension marker and extension-group presence bits are
/// clear; Release 19 extension additions are not emitted.
pub fn encode_sib1_serving_cell_config_common(
    value: &Sib1ServingCellConfigCommon,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    writer.write_optional_bitmap(&[
        value.uplink_config_common.is_some(),
        value.supplementary_uplink.is_some(),
        value.timing_advance_offset.is_some(),
        value.tdd_ul_dl_configuration_common.is_some(),
    ]);
    if value.downlink_config_common.bit_len == 0 {
        return Err(BroadcastRrcError::EmptyNestedField("downlinkConfigCommon"));
    }
    writer.write_bit_string(
        &value.downlink_config_common.bytes,
        value.downlink_config_common.bit_len,
    )?;
    if let Some(uplink) = &value.uplink_config_common {
        if uplink.bit_len == 0 {
            return Err(BroadcastRrcError::EmptyNestedField("uplinkConfigCommon"));
        }
        writer.write_bit_string(&uplink.bytes, uplink.bit_len)?;
    }
    if let Some(supplementary_uplink) = &value.supplementary_uplink {
        if supplementary_uplink.bit_len == 0 {
            return Err(BroadcastRrcError::EmptyNestedField("supplementaryUplink"));
        }
        writer.write_bit_string(&supplementary_uplink.bytes, supplementary_uplink.bit_len)?;
    }
    if let Some(offset) = value.timing_advance_offset {
        let ordinal = match offset {
            Sib1TimingAdvanceOffset::N0 => 0,
            Sib1TimingAdvanceOffset::N25600 => 1,
            Sib1TimingAdvanceOffset::N39936 => 2,
        };
        writer.write_constrained_i64(ordinal, 0, 2)?;
    }

    // SsbPositionsInBurst is a non-extensible SEQUENCE with one optional
    // field. Preserve ASN.1 declaration order and fixed eight-bit strings.
    writer.write_optional_bitmap(&[value.ssb_group_presence.is_some()]);
    for bit in value.ssb_positions_in_one_group {
        writer.write_bit(bit);
    }
    if let Some(group_presence) = value.ssb_group_presence {
        for bit in group_presence {
            writer.write_bit(bit);
        }
    }
    let periodicity = match value.ssb_periodicity {
        Sib1SsbPeriodicity::Ms5 => 0,
        Sib1SsbPeriodicity::Ms10 => 1,
        Sib1SsbPeriodicity::Ms20 => 2,
        Sib1SsbPeriodicity::Ms40 => 3,
        Sib1SsbPeriodicity::Ms80 => 4,
        Sib1SsbPeriodicity::Ms160 => 5,
    };
    writer.write_constrained_i64(periodicity, 0, 5)?;
    if let Some(tdd) = &value.tdd_ul_dl_configuration_common {
        if tdd.bit_len == 0 {
            return Err(BroadcastRrcError::EmptyNestedField(
                "tdd-UL-DL-ConfigurationCommon",
            ));
        }
        writer.write_bit_string(&tdd.bytes, tdd.bit_len)?;
    }
    writer.write_constrained_i64(i64::from(value.ss_pbch_block_power_dbm), -60, 50)?;
    Ok(writer.finish())
}

/// Decode the represented root of `ServingCellConfigCommonSIB`, including the
/// mandatory downlink configuration and configured uplink/TDD subtrees.
pub fn decode_sib1_serving_cell_config_common(
    encoded: &UperBitString,
) -> Result<Sib1ServingCellConfigCommon, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let value = decode_sib1_serving_cell_config_common_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(value)
}

fn decode_sib1_serving_cell_config_common_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1ServingCellConfigCommon, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "ServingCellConfigCommonSIB extension additions",
        ));
    }
    let optional = reader.read_optional_bitmap::<4>()?;
    let downlink_start = reader.bit_offset;
    decode_sib1_downlink_config_common_from_reader(reader)?;
    let downlink_config_common = reader.copy_bits(downlink_start, reader.bit_offset);
    let uplink_config_common = if optional[0] {
        let start = reader.bit_offset;
        decode_sib1_uplink_config_common_from_reader(reader)?;
        Some(reader.copy_bits(start, reader.bit_offset))
    } else {
        None
    };
    let supplementary_uplink = if optional[1] {
        let start = reader.bit_offset;
        decode_sib1_uplink_config_common_from_reader(reader)?;
        Some(reader.copy_bits(start, reader.bit_offset))
    } else {
        None
    };
    let timing_advance_offset = if optional[2] {
        Some(match reader.read_constrained_i64(0, 2)? {
            0 => Sib1TimingAdvanceOffset::N0,
            1 => Sib1TimingAdvanceOffset::N25600,
            2 => Sib1TimingAdvanceOffset::N39936,
            _ => unreachable!("constrained decoder validates the range"),
        })
    } else {
        None
    };
    let ssb_optional = reader.read_optional_bitmap::<1>()?;
    let mut ssb_positions_in_one_group = [false; 8];
    for bit in &mut ssb_positions_in_one_group {
        *bit = reader.read_bit()?;
    }
    let ssb_group_presence = if ssb_optional[0] {
        let mut group = [false; 8];
        for bit in &mut group {
            *bit = reader.read_bit()?;
        }
        Some(group)
    } else {
        None
    };
    let ssb_periodicity = match reader.read_constrained_i64(0, 5)? {
        0 => Sib1SsbPeriodicity::Ms5,
        1 => Sib1SsbPeriodicity::Ms10,
        2 => Sib1SsbPeriodicity::Ms20,
        3 => Sib1SsbPeriodicity::Ms40,
        4 => Sib1SsbPeriodicity::Ms80,
        5 => Sib1SsbPeriodicity::Ms160,
        _ => unreachable!("constrained decoder validates the range"),
    };
    let tdd_ul_dl_configuration_common = if optional[3] {
        let start = reader.bit_offset;
        decode_sib1_tdd_ul_dl_config_common_from_reader(reader)?;
        Some(reader.copy_bits(start, reader.bit_offset))
    } else {
        None
    };
    let ss_pbch_block_power_dbm = reader.read_constrained_i64(-60, 50)? as i8;
    Ok(Sib1ServingCellConfigCommon {
        downlink_config_common,
        uplink_config_common,
        supplementary_uplink,
        timing_advance_offset,
        ssb_positions_in_one_group,
        ssb_group_presence,
        ssb_periodicity,
        tdd_ul_dl_configuration_common,
        ss_pbch_block_power_dbm,
    })
}

/// Encode the Release 19.4 root sequence of `DownlinkConfigCommonSIB`.
/// FrequencyInfoDL-SIB and BWP-DownlinkCommon remain explicit pre-encoded
/// subtrees; BCCH-Config and the no-monitoring-occasion PCCH-Config are encoded
/// from typed root values here. Extension additions are absent.
pub fn encode_sib1_downlink_config_common(
    value: &Sib1DownlinkConfigCommon,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    write_nonempty_nested(&mut writer, &value.frequency_info_dl, "frequencyInfoDL")?;
    write_nonempty_nested(
        &mut writer,
        &value.initial_downlink_bwp,
        "initialDownlinkBWP",
    )?;

    // BCCH-Config ::= SEQUENCE { modificationPeriodCoeff ENUMERATED, ... }
    writer.write_bit(false);
    let modification_period = match value.bcch_modification_period_coeff {
        Sib1BcchModificationPeriodCoeff::N2 => 0,
        Sib1BcchModificationPeriodCoeff::N4 => 1,
        Sib1BcchModificationPeriodCoeff::N8 => 2,
        Sib1BcchModificationPeriodCoeff::N16 => 3,
    };
    writer.write_constrained_i64(modification_period, 0, 3)?;

    // PCCH-Config root has one optional field (first PDCCH monitoring
    // occasion), intentionally absent here; extension groups are absent.
    writer.write_bit(false);
    writer.write_optional_bitmap(&[false]);
    let paging_cycle = match value.pcch_config.default_paging_cycle {
        Sib1PagingCycle::Rf32 => 0,
        Sib1PagingCycle::Rf64 => 1,
        Sib1PagingCycle::Rf128 => 2,
        Sib1PagingCycle::Rf256 => 3,
    };
    writer.write_constrained_i64(paging_cycle, 0, 3)?;
    match value.pcch_config.n_and_paging_frame_offset {
        Sib1PagingFrameOffset::OneT => writer.write_constrained_i64(0, 0, 4)?,
        Sib1PagingFrameOffset::HalfT(offset) => {
            writer.write_constrained_i64(1, 0, 4)?;
            writer.write_constrained_i64(i64::from(offset), 0, 1)?;
        }
        Sib1PagingFrameOffset::QuarterT(offset) => {
            writer.write_constrained_i64(2, 0, 4)?;
            writer.write_constrained_i64(i64::from(offset), 0, 3)?;
        }
        Sib1PagingFrameOffset::OneEighthT(offset) => {
            writer.write_constrained_i64(3, 0, 4)?;
            writer.write_constrained_i64(i64::from(offset), 0, 7)?;
        }
        Sib1PagingFrameOffset::OneSixteenthT(offset) => {
            writer.write_constrained_i64(4, 0, 4)?;
            writer.write_constrained_i64(i64::from(offset), 0, 15)?;
        }
    }
    let ns = match value.pcch_config.ns {
        Sib1PagingNs::Four => 0,
        Sib1PagingNs::Two => 1,
        Sib1PagingNs::One => 2,
    };
    writer.write_constrained_i64(ns, 0, 2)?;
    Ok(writer.finish())
}

/// Decode the supported `DownlinkConfigCommonSIB` root profile, including its
/// mandatory frequency and initial-BWP subtrees and the encoded BCCH/PCCH
/// paging configuration.
pub fn decode_sib1_downlink_config_common(
    encoded: &UperBitString,
) -> Result<Sib1DownlinkConfigCommon, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let value = decode_sib1_downlink_config_common_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(value)
}

fn decode_sib1_downlink_config_common_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1DownlinkConfigCommon, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "DownlinkConfigCommonSIB extension additions",
        ));
    }
    let frequency_start = reader.bit_offset;
    decode_sib1_frequency_info_dl_from_reader(reader)?;
    let frequency_info_dl = reader.copy_bits(frequency_start, reader.bit_offset);
    let bwp_start = reader.bit_offset;
    decode_sib1_bwp_downlink_common_from_reader(reader)?;
    let initial_downlink_bwp = reader.copy_bits(bwp_start, reader.bit_offset);

    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "BCCH-Config extension additions",
        ));
    }
    let bcch_modification_period_coeff = match reader.read_constrained_i64(0, 3)? {
        0 => Sib1BcchModificationPeriodCoeff::N2,
        1 => Sib1BcchModificationPeriodCoeff::N4,
        2 => Sib1BcchModificationPeriodCoeff::N8,
        3 => Sib1BcchModificationPeriodCoeff::N16,
        _ => unreachable!("constrained decoder validates the range"),
    };
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "PCCH-Config extension additions",
        ));
    }
    let pcch_optional = reader.read_optional_bitmap::<1>()?;
    if pcch_optional[0] {
        return Err(UperDecodeError::UnsupportedProfile(
            "PCCH firstPDCCH-MonitoringOccasionOfPO",
        ));
    }
    let default_paging_cycle = match reader.read_constrained_i64(0, 3)? {
        0 => Sib1PagingCycle::Rf32,
        1 => Sib1PagingCycle::Rf64,
        2 => Sib1PagingCycle::Rf128,
        3 => Sib1PagingCycle::Rf256,
        _ => unreachable!("constrained decoder validates the range"),
    };
    let n_and_paging_frame_offset = match reader.read_constrained_i64(0, 4)? {
        0 => Sib1PagingFrameOffset::OneT,
        1 => Sib1PagingFrameOffset::HalfT(reader.read_constrained_i64(0, 1)? as u8),
        2 => Sib1PagingFrameOffset::QuarterT(reader.read_constrained_i64(0, 3)? as u8),
        3 => Sib1PagingFrameOffset::OneEighthT(reader.read_constrained_i64(0, 7)? as u8),
        4 => Sib1PagingFrameOffset::OneSixteenthT(reader.read_constrained_i64(0, 15)? as u8),
        _ => unreachable!("constrained decoder validates the range"),
    };
    let ns = match reader.read_constrained_i64(0, 2)? {
        0 => Sib1PagingNs::Four,
        1 => Sib1PagingNs::Two,
        2 => Sib1PagingNs::One,
        _ => unreachable!("constrained decoder validates the range"),
    };
    Ok(Sib1DownlinkConfigCommon {
        frequency_info_dl,
        initial_downlink_bwp,
        bcch_modification_period_coeff,
        pcch_config: Sib1PcchConfig {
            default_paging_cycle,
            n_and_paging_frame_offset,
            ns,
        },
    })
}

/// Encode one `FrequencyInfoDL-SIB` using TS 38.331 V19.4.0 root fields.
/// The SIB frequency-band list omits `nr-NS-PmaxList`; power-class entries are
/// a separate conditional IE and are never synthesized by this encoder.
pub fn encode_sib1_frequency_info_dl(
    value: &Sib1FrequencyInfoDl,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_constrained_i64(value.frequency_bands.len() as i64, 1, 8)?;
    for &band in &value.frequency_bands {
        // NR-MultiBandInfo has optional freqBandIndicatorNR and
        // nr-NS-PmaxList; encode the supplied band and omit Pmax list.
        writer.write_optional_bitmap(&[true, false]);
        writer.write_constrained_i64(i64::from(band), 1, 1024)?;
    }
    writer.write_constrained_i64(i64::from(value.offset_to_point_a), 0, 2199)?;
    writer.write_constrained_i64(value.scs_specific_carriers.len() as i64, 1, 5)?;
    for carrier in &value.scs_specific_carriers {
        // SCS-SpecificCarrier is extensible; no extension additions supplied.
        writer.write_bit(false);
        writer.write_constrained_i64(i64::from(carrier.offset_to_carrier), 0, 2199)?;
        let spacing = match carrier.subcarrier_spacing {
            Sib1SubcarrierSpacing::Khz15 => 0,
            Sib1SubcarrierSpacing::Khz30 => 1,
            Sib1SubcarrierSpacing::Khz60 => 2,
            Sib1SubcarrierSpacing::Khz120 => 3,
            Sib1SubcarrierSpacing::Khz240 => 4,
            Sib1SubcarrierSpacing::Khz480 => 5,
            Sib1SubcarrierSpacing::Khz960 => 6,
            Sib1SubcarrierSpacing::Spare1 => 7,
        };
        writer.write_constrained_i64(spacing, 0, 7)?;
        writer.write_constrained_i64(i64::from(carrier.carrier_bandwidth_prbs), 1, 275)?;
    }
    Ok(writer.finish())
}

/// Decode a complete root-profile `FrequencyInfoDL-SIB` UPER value.
/// `nr-NS-PmaxList` and extension additions are rejected because the current
/// typed serving-cell model does not represent them.
pub fn decode_sib1_frequency_info_dl(
    encoded: &UperBitString,
) -> Result<Sib1FrequencyInfoDl, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let decoded = decode_sib1_frequency_info_dl_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(decoded)
}

fn decode_sib1_frequency_info_dl_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1FrequencyInfoDl, UperDecodeError> {
    let band_count = reader.read_constrained_i64(1, 8)? as usize;
    let mut frequency_bands = Vec::with_capacity(band_count);
    for _ in 0..band_count {
        let optional = reader.read_optional_bitmap::<2>()?;
        if !optional[0] || optional[1] {
            return Err(UperDecodeError::UnsupportedProfile(
                "FrequencyInfoDL band without NR indicator or with Pmax list",
            ));
        }
        frequency_bands.push(reader.read_constrained_i64(1, 1024)? as u16);
    }
    let offset_to_point_a = reader.read_constrained_i64(0, 2199)? as u16;
    let carrier_count = reader.read_constrained_i64(1, 5)? as usize;
    let mut scs_specific_carriers = Vec::with_capacity(carrier_count);
    for _ in 0..carrier_count {
        if reader.read_bit()? {
            return Err(UperDecodeError::UnsupportedProfile(
                "SCS-SpecificCarrier extension additions",
            ));
        }
        let offset_to_carrier = reader.read_constrained_i64(0, 2199)? as u16;
        let subcarrier_spacing = match reader.read_constrained_i64(0, 7)? {
            0 => Sib1SubcarrierSpacing::Khz15,
            1 => Sib1SubcarrierSpacing::Khz30,
            2 => Sib1SubcarrierSpacing::Khz60,
            3 => Sib1SubcarrierSpacing::Khz120,
            4 => Sib1SubcarrierSpacing::Khz240,
            5 => Sib1SubcarrierSpacing::Khz480,
            6 => Sib1SubcarrierSpacing::Khz960,
            7 => Sib1SubcarrierSpacing::Spare1,
            _ => unreachable!("constrained decoder validates the range"),
        };
        let carrier_bandwidth_prbs = reader.read_constrained_i64(1, 275)? as u16;
        scs_specific_carriers.push(Sib1ScsSpecificCarrier {
            offset_to_carrier,
            subcarrier_spacing,
            carrier_bandwidth_prbs,
        });
    }
    Ok(Sib1FrequencyInfoDl {
        frequency_bands,
        offset_to_point_a,
        scs_specific_carriers,
    })
}

/// Encode the Release 19 root fields of `FrequencyInfoUL-SIB`.
/// Later-version aerial-band additions are absent.
pub fn encode_sib1_frequency_info_ul(
    value: &Sib1FrequencyInfoUl,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    // FrequencyInfoUL-SIB has no extension marker on the wire (tshark nr-rrc);
    // later-release additions are not representable here.
    writer.write_optional_bitmap(&[
        value.frequency_bands.is_some(),
        value.absolute_frequency_point_a.is_some(),
        value.p_max_dbm.is_some(),
        value.frequency_shift_7p5khz,
    ]);
    if let Some(bands) = &value.frequency_bands {
        writer.write_constrained_i64(bands.len() as i64, 1, 8)?;
        for &band in bands {
            writer.write_optional_bitmap(&[true, false]);
            writer.write_constrained_i64(i64::from(band), 1, 1024)?;
        }
    }
    if let Some(arfcn) = value.absolute_frequency_point_a {
        writer.write_constrained_i64(i64::from(arfcn), 0, 3_279_165)?;
    }
    writer.write_constrained_i64(value.scs_specific_carriers.len() as i64, 1, 5)?;
    for carrier in &value.scs_specific_carriers {
        writer.write_bit(false); // no SCS-SpecificCarrier extensions
        writer.write_constrained_i64(i64::from(carrier.offset_to_carrier), 0, 2199)?;
        write_subcarrier_spacing(&mut writer, carrier.subcarrier_spacing)?;
        writer.write_constrained_i64(i64::from(carrier.carrier_bandwidth_prbs), 1, 275)?;
    }
    if let Some(p_max) = value.p_max_dbm {
        writer.write_constrained_i64(i64::from(p_max), -30, 33)?;
    }
    if value.frequency_shift_7p5khz {
        // The ENUMERATED has the single root value `true` and consumes no bits.
        writer.write_constrained_i64(0, 0, 0)?;
    }
    Ok(writer.finish())
}

/// Decode the represented root of `FrequencyInfoUL-SIB`.
pub fn decode_sib1_frequency_info_ul(
    encoded: &UperBitString,
) -> Result<Sib1FrequencyInfoUl, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let value = decode_sib1_frequency_info_ul_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(value)
}

fn decode_sib1_frequency_info_ul_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1FrequencyInfoUl, UperDecodeError> {
    let optional = reader.read_optional_bitmap::<4>()?;
    let frequency_bands = if optional[0] {
        let count = reader.read_constrained_i64(1, 8)? as usize;
        let mut bands = Vec::with_capacity(count);
        for _ in 0..count {
            let band_optional = reader.read_optional_bitmap::<2>()?;
            if !band_optional[0] || band_optional[1] {
                return Err(UperDecodeError::UnsupportedProfile(
                    "FrequencyInfoUL band without NR indicator or with Pmax list",
                ));
            }
            bands.push(reader.read_constrained_i64(1, 1024)? as u16);
        }
        Some(bands)
    } else {
        None
    };
    let absolute_frequency_point_a = if optional[1] {
        Some(reader.read_constrained_i64(0, 3_279_165)? as u32)
    } else {
        None
    };
    let carrier_count = reader.read_constrained_i64(1, 5)? as usize;
    let mut scs_specific_carriers = Vec::with_capacity(carrier_count);
    for _ in 0..carrier_count {
        if reader.read_bit()? {
            return Err(UperDecodeError::UnsupportedProfile(
                "FrequencyInfoUL SCS-SpecificCarrier extension additions",
            ));
        }
        scs_specific_carriers.push(Sib1ScsSpecificCarrier {
            offset_to_carrier: reader.read_constrained_i64(0, 2199)? as u16,
            subcarrier_spacing: decode_sib1_subcarrier_spacing(reader)?,
            carrier_bandwidth_prbs: reader.read_constrained_i64(1, 275)? as u16,
        });
    }
    let p_max_dbm = if optional[2] {
        Some(reader.read_constrained_i64(-30, 33)? as i8)
    } else {
        None
    };
    if optional[3] {
        let _ = reader.read_constrained_i64(0, 0)?;
    }
    Ok(Sib1FrequencyInfoUl {
        frequency_bands,
        absolute_frequency_point_a,
        scs_specific_carriers,
        p_max_dbm,
        frequency_shift_7p5khz: optional[3],
    })
}

/// Encode the Release 19 root fields of `RACH-ConfigGeneric`. IAB and later
/// Release 17/19 extension additions are absent.
pub fn encode_sib1_rach_config_generic(
    value: Sib1RachConfigGeneric,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    writer.write_constrained_i64(i64::from(value.prach_configuration_index), 0, 255)?;
    let msg1_fdm = match value.msg1_fdm {
        Sib1RachMsg1Fdm::One => 0,
        Sib1RachMsg1Fdm::Two => 1,
        Sib1RachMsg1Fdm::Four => 2,
        Sib1RachMsg1Fdm::Eight => 3,
    };
    writer.write_constrained_i64(msg1_fdm, 0, 3)?;
    writer.write_constrained_i64(i64::from(value.msg1_frequency_start), 0, 274)?;
    writer.write_constrained_i64(i64::from(value.zero_correlation_zone_config), 0, 15)?;
    writer.write_constrained_i64(
        i64::from(value.preamble_received_target_power_dbm),
        -202,
        -60,
    )?;
    let preamble_trans_max = match value.preamble_trans_max {
        Sib1RachPreambleTransMax::N3 => 0,
        Sib1RachPreambleTransMax::N4 => 1,
        Sib1RachPreambleTransMax::N5 => 2,
        Sib1RachPreambleTransMax::N6 => 3,
        Sib1RachPreambleTransMax::N7 => 4,
        Sib1RachPreambleTransMax::N8 => 5,
        Sib1RachPreambleTransMax::N10 => 6,
        Sib1RachPreambleTransMax::N20 => 7,
        Sib1RachPreambleTransMax::N50 => 8,
        Sib1RachPreambleTransMax::N100 => 9,
        Sib1RachPreambleTransMax::N200 => 10,
    };
    writer.write_constrained_i64(preamble_trans_max, 0, 10)?;
    let ramping_step = match value.power_ramping_step {
        Sib1RachPowerRampingStep::Db0 => 0,
        Sib1RachPowerRampingStep::Db2 => 1,
        Sib1RachPowerRampingStep::Db4 => 2,
        Sib1RachPowerRampingStep::Db6 => 3,
    };
    writer.write_constrained_i64(ramping_step, 0, 3)?;
    let response_window = match value.response_window {
        Sib1RachResponseWindow::Sl1 => 0,
        Sib1RachResponseWindow::Sl2 => 1,
        Sib1RachResponseWindow::Sl4 => 2,
        Sib1RachResponseWindow::Sl8 => 3,
        Sib1RachResponseWindow::Sl10 => 4,
        Sib1RachResponseWindow::Sl20 => 5,
        Sib1RachResponseWindow::Sl40 => 6,
        Sib1RachResponseWindow::Sl80 => 7,
    };
    writer.write_constrained_i64(response_window, 0, 7)?;
    Ok(writer.finish())
}

/// Decode the root profile emitted by `encode_sib1_rach_config_generic`.
pub fn decode_sib1_rach_config_generic(
    encoded: &UperBitString,
) -> Result<Sib1RachConfigGeneric, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let value = decode_sib1_rach_config_generic_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(value)
}

fn decode_sib1_rach_config_generic_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1RachConfigGeneric, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "RACH-ConfigGeneric extension additions",
        ));
    }
    let prach_configuration_index = reader.read_constrained_i64(0, 255)? as u8;
    let msg1_fdm = match reader.read_constrained_i64(0, 3)? {
        0 => Sib1RachMsg1Fdm::One,
        1 => Sib1RachMsg1Fdm::Two,
        2 => Sib1RachMsg1Fdm::Four,
        3 => Sib1RachMsg1Fdm::Eight,
        _ => unreachable!("constrained decoder validates the range"),
    };
    let msg1_frequency_start = reader.read_constrained_i64(0, 274)? as u16;
    let zero_correlation_zone_config = reader.read_constrained_i64(0, 15)? as u8;
    let preamble_received_target_power_dbm = reader.read_constrained_i64(-202, -60)? as i16;
    let preamble_trans_max = match reader.read_constrained_i64(0, 10)? {
        0 => Sib1RachPreambleTransMax::N3,
        1 => Sib1RachPreambleTransMax::N4,
        2 => Sib1RachPreambleTransMax::N5,
        3 => Sib1RachPreambleTransMax::N6,
        4 => Sib1RachPreambleTransMax::N7,
        5 => Sib1RachPreambleTransMax::N8,
        6 => Sib1RachPreambleTransMax::N10,
        7 => Sib1RachPreambleTransMax::N20,
        8 => Sib1RachPreambleTransMax::N50,
        9 => Sib1RachPreambleTransMax::N100,
        10 => Sib1RachPreambleTransMax::N200,
        _ => unreachable!("constrained decoder validates the range"),
    };
    let power_ramping_step = match reader.read_constrained_i64(0, 3)? {
        0 => Sib1RachPowerRampingStep::Db0,
        1 => Sib1RachPowerRampingStep::Db2,
        2 => Sib1RachPowerRampingStep::Db4,
        3 => Sib1RachPowerRampingStep::Db6,
        _ => unreachable!("constrained decoder validates the range"),
    };
    let response_window = match reader.read_constrained_i64(0, 7)? {
        0 => Sib1RachResponseWindow::Sl1,
        1 => Sib1RachResponseWindow::Sl2,
        2 => Sib1RachResponseWindow::Sl4,
        3 => Sib1RachResponseWindow::Sl8,
        4 => Sib1RachResponseWindow::Sl10,
        5 => Sib1RachResponseWindow::Sl20,
        6 => Sib1RachResponseWindow::Sl40,
        7 => Sib1RachResponseWindow::Sl80,
        _ => unreachable!("constrained decoder validates the range"),
    };
    Ok(Sib1RachConfigGeneric {
        prach_configuration_index,
        msg1_fdm,
        msg1_frequency_start,
        zero_correlation_zone_config,
        preamble_received_target_power_dbm,
        preamble_trans_max,
        power_ramping_step,
        response_window,
    })
}

/// Encode the Release 19 root fields of `RACH-ConfigCommon`.
/// Release 16/17/19 extension groups are not present in this value.
pub fn encode_sib1_rach_config_common(
    value: Sib1RachConfigCommon,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    writer.write_optional_bitmap(&[
        value.total_number_of_ra_preambles.is_some(),
        value.ssb_per_rach_occasion.is_some(),
        value.group_b_configured.is_some(),
        value.rsrp_threshold_ssb.is_some(),
        value.rsrp_threshold_ssb_sul.is_some(),
        value.msg1_subcarrier_spacing.is_some(),
        value.msg3_transform_precoder_enabled,
    ]);
    let generic = encode_sib1_rach_config_generic(value.generic)?;
    writer.write_bit_string(&generic.bytes, generic.bit_len)?;
    if let Some(total) = value.total_number_of_ra_preambles {
        writer.write_constrained_i64(i64::from(total), 1, 63)?;
    }
    if let Some(preamble_partition) = value.ssb_per_rach_occasion {
        let (choice, count, count_range): (i64, u8, i64) = match preamble_partition {
            Sib1SsbPerRachOccasion::OneEighth(count) => (0, count, 16),
            Sib1SsbPerRachOccasion::OneFourth(count) => (1, count, 16),
            Sib1SsbPerRachOccasion::OneHalf(count) => (2, count, 16),
            Sib1SsbPerRachOccasion::One(count) => (3, count, 16),
            Sib1SsbPerRachOccasion::Two(count) => (4, count, 8),
            Sib1SsbPerRachOccasion::Four(count) => (5, count, 16),
            Sib1SsbPerRachOccasion::Eight(count) => (6, count, 8),
            Sib1SsbPerRachOccasion::Sixteen(count) => (7, count, 4),
        };
        writer.write_constrained_i64(choice, 0, 7)?;
        match preamble_partition {
            Sib1SsbPerRachOccasion::OneEighth(_)
            | Sib1SsbPerRachOccasion::OneFourth(_)
            | Sib1SsbPerRachOccasion::OneHalf(_)
            | Sib1SsbPerRachOccasion::One(_)
            | Sib1SsbPerRachOccasion::Two(_) => {
                let count_value = i64::from(count);
                if !(4..=count_range * 4).contains(&count_value) || count % 4 != 0 {
                    return Err(BroadcastRrcError::InvalidRachConfiguration(
                        "CB preamble count must be a permitted multiple of four",
                    ));
                }
                writer.write_constrained_i64(i64::from(count / 4 - 1), 0, count_range - 1)?;
            }
            Sib1SsbPerRachOccasion::Four(_) => {
                writer.write_constrained_i64(i64::from(count), 1, 16)?;
            }
            Sib1SsbPerRachOccasion::Eight(_) => {
                writer.write_constrained_i64(i64::from(count), 1, 8)?;
            }
            Sib1SsbPerRachOccasion::Sixteen(_) => {
                writer.write_constrained_i64(i64::from(count), 1, 4)?;
            }
        }
    }
    if let Some(group_b) = value.group_b_configured {
        let msg3_size = match group_b.msg3_size_group_a {
            Sib1RaMsg3SizeGroupA::B56 => 0,
            Sib1RaMsg3SizeGroupA::B144 => 1,
            Sib1RaMsg3SizeGroupA::B208 => 2,
            Sib1RaMsg3SizeGroupA::B256 => 3,
            Sib1RaMsg3SizeGroupA::B282 => 4,
            Sib1RaMsg3SizeGroupA::B480 => 5,
            Sib1RaMsg3SizeGroupA::B640 => 6,
            Sib1RaMsg3SizeGroupA::B800 => 7,
            Sib1RaMsg3SizeGroupA::B1000 => 8,
            Sib1RaMsg3SizeGroupA::B72 => 9,
            Sib1RaMsg3SizeGroupA::Spare6 => 10,
            Sib1RaMsg3SizeGroupA::Spare5 => 11,
            Sib1RaMsg3SizeGroupA::Spare4 => 12,
            Sib1RaMsg3SizeGroupA::Spare3 => 13,
            Sib1RaMsg3SizeGroupA::Spare2 => 14,
            Sib1RaMsg3SizeGroupA::Spare1 => 15,
        };
        writer.write_constrained_i64(msg3_size, 0, 15)?;
        let power_offset = match group_b.message_power_offset {
            Sib1MessagePowerOffsetGroupB::MinusInfinity => 0,
            Sib1MessagePowerOffsetGroupB::Db0 => 1,
            Sib1MessagePowerOffsetGroupB::Db5 => 2,
            Sib1MessagePowerOffsetGroupB::Db8 => 3,
            Sib1MessagePowerOffsetGroupB::Db10 => 4,
            Sib1MessagePowerOffsetGroupB::Db12 => 5,
            Sib1MessagePowerOffsetGroupB::Db15 => 6,
            Sib1MessagePowerOffsetGroupB::Db18 => 7,
        };
        writer.write_constrained_i64(power_offset, 0, 7)?;
        writer.write_constrained_i64(i64::from(group_b.number_of_preambles_group_a), 1, 64)?;
    }
    let contention_timer = match value.contention_resolution_timer {
        Sib1RaContentionResolutionTimer::Sf8 => 0,
        Sib1RaContentionResolutionTimer::Sf16 => 1,
        Sib1RaContentionResolutionTimer::Sf24 => 2,
        Sib1RaContentionResolutionTimer::Sf32 => 3,
        Sib1RaContentionResolutionTimer::Sf40 => 4,
        Sib1RaContentionResolutionTimer::Sf48 => 5,
        Sib1RaContentionResolutionTimer::Sf56 => 6,
        Sib1RaContentionResolutionTimer::Sf64 => 7,
    };
    writer.write_constrained_i64(contention_timer, 0, 7)?;
    if let Some(rsrp) = value.rsrp_threshold_ssb {
        writer.write_constrained_i64(i64::from(rsrp), 0, 127)?;
    }
    if let Some(rsrp) = value.rsrp_threshold_ssb_sul {
        writer.write_constrained_i64(i64::from(rsrp), 0, 127)?;
    }
    match value.prach_root_sequence_index {
        Sib1PrachRootSequenceIndex::L839(index) => {
            writer.write_constrained_i64(0, 0, 1)?;
            writer.write_constrained_i64(i64::from(index), 0, 837)?;
        }
        Sib1PrachRootSequenceIndex::L139(index) => {
            writer.write_constrained_i64(1, 0, 1)?;
            writer.write_constrained_i64(i64::from(index), 0, 137)?;
        }
    }
    if let Some(spacing) = value.msg1_subcarrier_spacing {
        write_subcarrier_spacing(&mut writer, spacing)?;
    }
    let restricted_set = match value.restricted_set_config {
        Sib1RestrictedSetConfig::Unrestricted => 0,
        Sib1RestrictedSetConfig::RestrictedTypeA => 1,
        Sib1RestrictedSetConfig::RestrictedTypeB => 2,
    };
    writer.write_constrained_i64(restricted_set, 0, 2)?;
    if value.msg3_transform_precoder_enabled {
        // `enabled` is the only root alternative, so it uses zero bits.
        writer.write_constrained_i64(0, 0, 0)?;
    }
    Ok(writer.finish())
}

/// Decode the represented Release 19 root of `RACH-ConfigCommon`.
/// Extensions are rejected; all root presence fields and enumeration bounds
/// are validated before a configuration is returned.
pub fn decode_sib1_rach_config_common(
    encoded: &UperBitString,
) -> Result<Sib1RachConfigCommon, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let value = decode_sib1_rach_config_common_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(value)
}

fn decode_sib1_rach_config_common_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1RachConfigCommon, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "RACH-ConfigCommon extension additions",
        ));
    }
    let optional = reader.read_optional_bitmap::<7>()?;
    let generic = decode_sib1_rach_config_generic_from_reader(reader)?;
    let total_number_of_ra_preambles = if optional[0] {
        Some(reader.read_constrained_i64(1, 63)? as u8)
    } else {
        None
    };
    let ssb_per_rach_occasion = if optional[1] {
        let choice = reader.read_constrained_i64(0, 7)?;
        let count = match choice {
            0..=3 => ((reader.read_constrained_i64(0, 15)? + 1) * 4) as u8,
            4 => ((reader.read_constrained_i64(0, 7)? + 1) * 4) as u8,
            5 => reader.read_constrained_i64(1, 16)? as u8,
            6 => reader.read_constrained_i64(1, 8)? as u8,
            7 => reader.read_constrained_i64(1, 4)? as u8,
            _ => unreachable!("constrained decoder validates the range"),
        };
        Some(match choice {
            0 => Sib1SsbPerRachOccasion::OneEighth(count),
            1 => Sib1SsbPerRachOccasion::OneFourth(count),
            2 => Sib1SsbPerRachOccasion::OneHalf(count),
            3 => Sib1SsbPerRachOccasion::One(count),
            4 => Sib1SsbPerRachOccasion::Two(count),
            5 => Sib1SsbPerRachOccasion::Four(count),
            6 => Sib1SsbPerRachOccasion::Eight(count),
            7 => Sib1SsbPerRachOccasion::Sixteen(count),
            _ => unreachable!("constrained decoder validates the range"),
        })
    } else {
        None
    };
    let group_b_configured = if optional[2] {
        let msg3_size_group_a = match reader.read_constrained_i64(0, 15)? {
            0 => Sib1RaMsg3SizeGroupA::B56,
            1 => Sib1RaMsg3SizeGroupA::B144,
            2 => Sib1RaMsg3SizeGroupA::B208,
            3 => Sib1RaMsg3SizeGroupA::B256,
            4 => Sib1RaMsg3SizeGroupA::B282,
            5 => Sib1RaMsg3SizeGroupA::B480,
            6 => Sib1RaMsg3SizeGroupA::B640,
            7 => Sib1RaMsg3SizeGroupA::B800,
            8 => Sib1RaMsg3SizeGroupA::B1000,
            9 => Sib1RaMsg3SizeGroupA::B72,
            10 => Sib1RaMsg3SizeGroupA::Spare6,
            11 => Sib1RaMsg3SizeGroupA::Spare5,
            12 => Sib1RaMsg3SizeGroupA::Spare4,
            13 => Sib1RaMsg3SizeGroupA::Spare3,
            14 => Sib1RaMsg3SizeGroupA::Spare2,
            15 => Sib1RaMsg3SizeGroupA::Spare1,
            _ => unreachable!("constrained decoder validates the range"),
        };
        let message_power_offset = match reader.read_constrained_i64(0, 7)? {
            0 => Sib1MessagePowerOffsetGroupB::MinusInfinity,
            1 => Sib1MessagePowerOffsetGroupB::Db0,
            2 => Sib1MessagePowerOffsetGroupB::Db5,
            3 => Sib1MessagePowerOffsetGroupB::Db8,
            4 => Sib1MessagePowerOffsetGroupB::Db10,
            5 => Sib1MessagePowerOffsetGroupB::Db12,
            6 => Sib1MessagePowerOffsetGroupB::Db15,
            7 => Sib1MessagePowerOffsetGroupB::Db18,
            _ => unreachable!("constrained decoder validates the range"),
        };
        Some(Sib1GroupBConfigured {
            msg3_size_group_a,
            message_power_offset,
            number_of_preambles_group_a: reader.read_constrained_i64(1, 64)? as u8,
        })
    } else {
        None
    };
    let contention_resolution_timer = match reader.read_constrained_i64(0, 7)? {
        0 => Sib1RaContentionResolutionTimer::Sf8,
        1 => Sib1RaContentionResolutionTimer::Sf16,
        2 => Sib1RaContentionResolutionTimer::Sf24,
        3 => Sib1RaContentionResolutionTimer::Sf32,
        4 => Sib1RaContentionResolutionTimer::Sf40,
        5 => Sib1RaContentionResolutionTimer::Sf48,
        6 => Sib1RaContentionResolutionTimer::Sf56,
        7 => Sib1RaContentionResolutionTimer::Sf64,
        _ => unreachable!("constrained decoder validates the range"),
    };
    let rsrp_threshold_ssb = if optional[3] {
        Some(reader.read_constrained_i64(0, 127)? as u8)
    } else {
        None
    };
    let rsrp_threshold_ssb_sul = if optional[4] {
        Some(reader.read_constrained_i64(0, 127)? as u8)
    } else {
        None
    };
    let prach_root_sequence_index = match reader.read_constrained_i64(0, 1)? {
        0 => Sib1PrachRootSequenceIndex::L839(reader.read_constrained_i64(0, 837)? as u16),
        1 => Sib1PrachRootSequenceIndex::L139(reader.read_constrained_i64(0, 137)? as u8),
        _ => unreachable!("constrained decoder validates the range"),
    };
    let msg1_subcarrier_spacing = if optional[5] {
        Some(decode_sib1_subcarrier_spacing(reader)?)
    } else {
        None
    };
    let restricted_set_config = match reader.read_constrained_i64(0, 2)? {
        0 => Sib1RestrictedSetConfig::Unrestricted,
        1 => Sib1RestrictedSetConfig::RestrictedTypeA,
        2 => Sib1RestrictedSetConfig::RestrictedTypeB,
        _ => unreachable!("constrained decoder validates the range"),
    };
    if optional[6] {
        let _ = reader.read_constrained_i64(0, 0)?;
    }
    Ok(Sib1RachConfigCommon {
        generic,
        total_number_of_ra_preambles,
        ssb_per_rach_occasion,
        group_b_configured,
        contention_resolution_timer,
        rsrp_threshold_ssb,
        rsrp_threshold_ssb_sul,
        prach_root_sequence_index,
        msg1_subcarrier_spacing,
        restricted_set_config,
        msg3_transform_precoder_enabled: optional[6],
    })
}

/// Encode the Release 19 root fields of `PUSCH-ConfigCommon`.
/// Extension additions are absent.
pub fn encode_sib1_pusch_config_common(
    value: &Sib1PuschConfigCommon,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    writer.write_optional_bitmap(&[
        value.group_hopping_enabled_transform_precoding,
        value.time_domain_allocations.is_some(),
        value.msg3_delta_preamble.is_some(),
        value.p0_nominal_with_grant_dbm.is_some(),
    ]);
    if value.group_hopping_enabled_transform_precoding {
        // The optional ENUMERATED has the single root value `enabled`.
        writer.write_constrained_i64(0, 0, 0)?;
    }
    if let Some(allocations) = &value.time_domain_allocations {
        writer.write_constrained_i64(allocations.len() as i64, 1, 16)?;
        for allocation in allocations {
            writer.write_optional_bitmap(&[allocation.k2.is_some()]);
            if let Some(k2) = allocation.k2 {
                writer.write_constrained_i64(i64::from(k2), 0, 32)?;
            }
            let mapping_type = match allocation.mapping_type {
                Sib1PdschMappingType::TypeA => 0,
                Sib1PdschMappingType::TypeB => 1,
            };
            writer.write_constrained_i64(mapping_type, 0, 1)?;
            writer.write_constrained_i64(i64::from(allocation.start_symbol_and_length), 0, 127)?;
        }
    }
    if let Some(delta) = value.msg3_delta_preamble {
        writer.write_constrained_i64(i64::from(delta), -1, 6)?;
    }
    if let Some(p0) = value.p0_nominal_with_grant_dbm {
        if p0 % 2 != 0 {
            return Err(BroadcastRrcError::InvalidConfigurationValue(
                "P0-NominalWithGrant must use 2 dB steps",
            ));
        }
        writer.write_constrained_i64(i64::from(p0), -202, 24)?;
    }
    Ok(writer.finish())
}

/// Decode the represented root of `PUSCH-ConfigCommon`.
pub fn decode_sib1_pusch_config_common(
    encoded: &UperBitString,
) -> Result<Sib1PuschConfigCommon, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let value = decode_sib1_pusch_config_common_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(value)
}

fn decode_sib1_pusch_config_common_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1PuschConfigCommon, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "PUSCH-ConfigCommon extension additions",
        ));
    }
    let optional = reader.read_optional_bitmap::<4>()?;
    if optional[0] {
        let _ = reader.read_constrained_i64(0, 0)?;
    }
    let time_domain_allocations = if optional[1] {
        let count = reader.read_constrained_i64(1, 16)? as usize;
        let mut allocations = Vec::with_capacity(count);
        for _ in 0..count {
            let allocation_optional = reader.read_optional_bitmap::<1>()?;
            let k2 = if allocation_optional[0] {
                Some(reader.read_constrained_i64(0, 32)? as u8)
            } else {
                None
            };
            let mapping_type = match reader.read_constrained_i64(0, 1)? {
                0 => Sib1PdschMappingType::TypeA,
                1 => Sib1PdschMappingType::TypeB,
                _ => unreachable!("constrained decoder validates the range"),
            };
            allocations.push(Sib1PuschTimeDomainAllocation {
                k2,
                mapping_type,
                start_symbol_and_length: reader.read_constrained_i64(0, 127)? as u8,
            });
        }
        Some(allocations)
    } else {
        None
    };
    let msg3_delta_preamble = if optional[2] {
        Some(reader.read_constrained_i64(-1, 6)? as i8)
    } else {
        None
    };
    let p0_nominal_with_grant_dbm = if optional[3] {
        let p0 = reader.read_constrained_i64(-202, 24)? as i16;
        if p0 % 2 != 0 {
            return Err(UperDecodeError::UnsupportedProfile(
                "PUSCH P0-NominalWithGrant is not on a 2 dB step",
            ));
        }
        Some(p0)
    } else {
        None
    };
    Ok(Sib1PuschConfigCommon {
        group_hopping_enabled_transform_precoding: optional[0],
        time_domain_allocations,
        msg3_delta_preamble,
        p0_nominal_with_grant_dbm,
    })
}

/// Encode the Release 19 root fields of `PUCCH-ConfigCommon`.
/// Release 17/19 extension groups are absent.
pub fn encode_sib1_pucch_config_common(
    value: Sib1PucchConfigCommon,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    writer.write_optional_bitmap(&[
        value.resource_common.is_some(),
        value.hopping_id.is_some(),
        value.p0_nominal_dbm.is_some(),
    ]);
    if let Some(resource) = value.resource_common {
        writer.write_constrained_i64(i64::from(resource), 0, 15)?;
    }
    let group_hopping = match value.group_hopping {
        Sib1PucchGroupHopping::Neither => 0,
        Sib1PucchGroupHopping::Enable => 1,
        Sib1PucchGroupHopping::Disable => 2,
    };
    writer.write_constrained_i64(group_hopping, 0, 2)?;
    if let Some(hopping_id) = value.hopping_id {
        writer.write_constrained_i64(i64::from(hopping_id), 0, 1023)?;
    }
    if let Some(p0) = value.p0_nominal_dbm {
        writer.write_constrained_i64(i64::from(p0), -202, 24)?;
    }
    Ok(writer.finish())
}

/// Decode the Release 19 root profile of `PUCCH-ConfigCommon`.
pub fn decode_sib1_pucch_config_common(
    encoded: &UperBitString,
) -> Result<Sib1PucchConfigCommon, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let value = decode_sib1_pucch_config_common_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(value)
}

fn decode_sib1_pucch_config_common_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1PucchConfigCommon, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "PUCCH-ConfigCommon extension additions",
        ));
    }
    let optional = reader.read_optional_bitmap::<3>()?;
    let resource_common = if optional[0] {
        Some(reader.read_constrained_i64(0, 15)? as u8)
    } else {
        None
    };
    let group_hopping = match reader.read_constrained_i64(0, 2)? {
        0 => Sib1PucchGroupHopping::Neither,
        1 => Sib1PucchGroupHopping::Enable,
        2 => Sib1PucchGroupHopping::Disable,
        _ => unreachable!("constrained decoder validates the range"),
    };
    let hopping_id = if optional[1] {
        Some(reader.read_constrained_i64(0, 1023)? as u16)
    } else {
        None
    };
    let p0_nominal_dbm = if optional[2] {
        Some(reader.read_constrained_i64(-202, 24)? as i16)
    } else {
        None
    };
    Ok(Sib1PucchConfigCommon {
        resource_common,
        group_hopping,
        hopping_id,
        p0_nominal_dbm,
    })
}

/// Encode `BWP` generic parameters used by an initial downlink BWP.
pub fn encode_sib1_generic_bwp(value: Sib1GenericBwp) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_optional_bitmap(&[value.cyclic_prefix_extended]);
    writer.write_constrained_i64(i64::from(value.location_and_bandwidth), 0, 37_949)?;
    write_subcarrier_spacing(&mut writer, value.subcarrier_spacing)?;
    if value.cyclic_prefix_extended {
        // The root ENUMERATED has one alternative, so its constrained range
        // contains a single value and consumes zero bits in unaligned PER.
        writer.write_constrained_i64(0, 0, 0)?;
    }
    Ok(writer.finish())
}

/// Encode the root `BWP-DownlinkCommon` sequence and SetupRelease choices.
/// Extension additions are absent.
pub fn encode_sib1_bwp_downlink_common(
    value: &Sib1BwpDownlinkCommon,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    writer.write_optional_bitmap(&[
        value.pdcch_config_common.is_some(),
        value.pdsch_config_common.is_some(),
    ]);
    let generic = encode_sib1_generic_bwp(value.generic_parameters)?;
    write_nonempty_nested(&mut writer, &generic, "genericParameters")?;
    if let Some(config) = &value.pdcch_config_common {
        write_setup_release(&mut writer, config)?;
    }
    if let Some(config) = &value.pdsch_config_common {
        write_setup_release(&mut writer, config)?;
    }
    Ok(writer.finish())
}

/// Decode the root and represented SetupRelease children of
/// `BWP-DownlinkCommon`. PDCCH/PDSCH Setup payloads are parsed to establish
/// their exact UPER boundaries, then retained bit-for-bit in the typed value.
pub fn decode_sib1_bwp_downlink_common(
    encoded: &UperBitString,
) -> Result<Sib1BwpDownlinkCommon, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let decoded = decode_sib1_bwp_downlink_common_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(decoded)
}

fn decode_sib1_bwp_downlink_common_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1BwpDownlinkCommon, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "BWP-DownlinkCommon extension additions",
        ));
    }
    let optional = reader.read_optional_bitmap::<2>()?;
    let generic_parameters = decode_sib1_generic_bwp_from_reader(reader)?;
    let pdcch_config_common = if optional[0] {
        if reader.read_bit()? {
            let start = reader.bit_offset;
            decode_sib1_pdcch_config_common_from_reader(reader)?;
            Some(Sib1SetupReleaseIe::Setup(
                reader.copy_bits(start, reader.bit_offset),
            ))
        } else {
            Some(Sib1SetupReleaseIe::Release)
        }
    } else {
        None
    };
    let pdsch_config_common = if optional[1] {
        if reader.read_bit()? {
            let start = reader.bit_offset;
            decode_sib1_pdsch_config_common_from_reader(reader)?;
            Some(Sib1SetupReleaseIe::Setup(
                reader.copy_bits(start, reader.bit_offset),
            ))
        } else {
            Some(Sib1SetupReleaseIe::Release)
        }
    } else {
        None
    };
    Ok(Sib1BwpDownlinkCommon {
        generic_parameters,
        pdcch_config_common,
        pdsch_config_common,
    })
}

fn decode_sib1_generic_bwp_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1GenericBwp, UperDecodeError> {
    let optional = reader.read_optional_bitmap::<1>()?;
    let location_and_bandwidth = reader.read_constrained_i64(0, 37_949)? as u16;
    let subcarrier_spacing = decode_sib1_subcarrier_spacing(reader)?;
    if optional[0] {
        let _ = reader.read_constrained_i64(0, 0)?;
    }
    Ok(Sib1GenericBwp {
        location_and_bandwidth,
        subcarrier_spacing,
        cyclic_prefix_extended: optional[0],
    })
}

fn decode_sib1_subcarrier_spacing(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1SubcarrierSpacing, UperDecodeError> {
    Ok(match reader.read_constrained_i64(0, 7)? {
        0 => Sib1SubcarrierSpacing::Khz15,
        1 => Sib1SubcarrierSpacing::Khz30,
        2 => Sib1SubcarrierSpacing::Khz60,
        3 => Sib1SubcarrierSpacing::Khz120,
        4 => Sib1SubcarrierSpacing::Khz240,
        5 => Sib1SubcarrierSpacing::Khz480,
        6 => Sib1SubcarrierSpacing::Khz960,
        7 => Sib1SubcarrierSpacing::Spare1,
        _ => unreachable!("constrained decoder validates the range"),
    })
}

fn decode_sib1_pdsch_config_common_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1PdschConfigCommon, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "PDSCH-ConfigCommon extension additions",
        ));
    }
    let optional = reader.read_optional_bitmap::<1>()?;
    let time_domain_allocations = if optional[0] {
        let count = reader.read_constrained_i64(1, 16)? as usize;
        let mut allocations = Vec::with_capacity(count);
        for _ in 0..count {
            let allocation_optional = reader.read_optional_bitmap::<1>()?;
            let k0 = if allocation_optional[0] {
                Some(reader.read_constrained_i64(0, 32)? as u8)
            } else {
                None
            };
            let mapping_type = match reader.read_constrained_i64(0, 1)? {
                0 => Sib1PdschMappingType::TypeA,
                1 => Sib1PdschMappingType::TypeB,
                _ => unreachable!("constrained decoder validates the range"),
            };
            let start_symbol_and_length = reader.read_constrained_i64(0, 127)? as u8;
            allocations.push(Sib1PdschTimeDomainAllocation {
                k0,
                mapping_type,
                start_symbol_and_length,
            });
        }
        Some(allocations)
    } else {
        None
    };
    Ok(Sib1PdschConfigCommon {
        time_domain_allocations,
    })
}

/// Encode the root `BWP-UplinkCommon` sequence. Setup payloads are the
/// encoded contents of their named common-configuration IEs.
pub fn encode_sib1_bwp_uplink_common(
    value: &Sib1BwpUplinkCommon,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    writer.write_optional_bitmap(&[
        value.rach_config_common.is_some(),
        value.pusch_config_common.is_some(),
        value.pucch_config_common.is_some(),
    ]);
    let generic = encode_sib1_generic_bwp(value.generic_parameters)?;
    write_nonempty_nested(&mut writer, &generic, "genericParameters")?;
    for config in [
        &value.rach_config_common,
        &value.pusch_config_common,
        &value.pucch_config_common,
    ] {
        if let Some(config) = config {
            write_setup_release(&mut writer, config)?;
        }
    }
    Ok(writer.finish())
}

/// Decode `BWP-UplinkCommon` and its represented RACH/PUSCH/PUCCH
/// SetupRelease roots. Each setup body is parsed to establish and preserve its
/// exact bit length.
pub fn decode_sib1_bwp_uplink_common(
    encoded: &UperBitString,
) -> Result<Sib1BwpUplinkCommon, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let value = decode_sib1_bwp_uplink_common_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(value)
}

fn decode_sib1_bwp_uplink_common_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1BwpUplinkCommon, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "BWP-UplinkCommon extension additions",
        ));
    }
    let optional = reader.read_optional_bitmap::<3>()?;
    let generic_parameters = decode_sib1_generic_bwp_from_reader(reader)?;
    let rach_config_common = if optional[0] {
        if reader.read_bit()? {
            let start = reader.bit_offset;
            decode_sib1_rach_config_common_from_reader(reader)?;
            Some(Sib1SetupReleaseIe::Setup(
                reader.copy_bits(start, reader.bit_offset),
            ))
        } else {
            Some(Sib1SetupReleaseIe::Release)
        }
    } else {
        None
    };
    let pusch_config_common = if optional[1] {
        if reader.read_bit()? {
            let start = reader.bit_offset;
            decode_sib1_pusch_config_common_from_reader(reader)?;
            Some(Sib1SetupReleaseIe::Setup(
                reader.copy_bits(start, reader.bit_offset),
            ))
        } else {
            Some(Sib1SetupReleaseIe::Release)
        }
    } else {
        None
    };
    let pucch_config_common = if optional[2] {
        if reader.read_bit()? {
            let start = reader.bit_offset;
            decode_sib1_pucch_config_common_from_reader(reader)?;
            Some(Sib1SetupReleaseIe::Setup(
                reader.copy_bits(start, reader.bit_offset),
            ))
        } else {
            Some(Sib1SetupReleaseIe::Release)
        }
    } else {
        None
    };
    Ok(Sib1BwpUplinkCommon {
        generic_parameters,
        rach_config_common,
        pusch_config_common,
        pucch_config_common,
    })
}

/// Compose the mandatory fields of `UplinkConfigCommonSIB` from encoded
/// FrequencyInfoUL-SIB and BWP-UplinkCommon root values.
pub fn encode_sib1_uplink_config_common(
    value: &Sib1UplinkConfigCommon,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions (UplinkConfigCommonSIB is extensible)
    write_nonempty_nested(&mut writer, &value.frequency_info_ul, "frequencyInfoUL")?;
    write_nonempty_nested(&mut writer, &value.initial_uplink_bwp, "initialUplinkBWP")?;
    let timer = match value.time_alignment_timer {
        Sib1TimeAlignmentTimer::Ms500 => 0,
        Sib1TimeAlignmentTimer::Ms750 => 1,
        Sib1TimeAlignmentTimer::Ms1280 => 2,
        Sib1TimeAlignmentTimer::Ms1920 => 3,
        Sib1TimeAlignmentTimer::Ms2560 => 4,
        Sib1TimeAlignmentTimer::Ms5120 => 5,
        Sib1TimeAlignmentTimer::Ms10240 => 6,
        Sib1TimeAlignmentTimer::Infinity => 7,
    };
    writer.write_constrained_i64(timer, 0, 7)?;
    Ok(writer.finish())
}

/// Decode `UplinkConfigCommonSIB`, including FrequencyInfoUL, initial UL BWP,
/// and its time-alignment timer.
pub fn decode_sib1_uplink_config_common(
    encoded: &UperBitString,
) -> Result<Sib1UplinkConfigCommon, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let value = decode_sib1_uplink_config_common_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(value)
}

fn decode_sib1_uplink_config_common_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1UplinkConfigCommon, UperDecodeError> {
    // UplinkConfigCommonSIB carries the SEQUENCE extension marker.
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile("UplinkConfigCommonSIB extension additions"));
    }
    let frequency_start = reader.bit_offset;
    decode_sib1_frequency_info_ul_from_reader(reader)?;
    let frequency_info_ul = reader.copy_bits(frequency_start, reader.bit_offset);
    let bwp_start = reader.bit_offset;
    decode_sib1_bwp_uplink_common_from_reader(reader)?;
    let initial_uplink_bwp = reader.copy_bits(bwp_start, reader.bit_offset);
    let time_alignment_timer = match reader.read_constrained_i64(0, 7)? {
        0 => Sib1TimeAlignmentTimer::Ms500,
        1 => Sib1TimeAlignmentTimer::Ms750,
        2 => Sib1TimeAlignmentTimer::Ms1280,
        3 => Sib1TimeAlignmentTimer::Ms1920,
        4 => Sib1TimeAlignmentTimer::Ms2560,
        5 => Sib1TimeAlignmentTimer::Ms5120,
        6 => Sib1TimeAlignmentTimer::Ms10240,
        7 => Sib1TimeAlignmentTimer::Infinity,
        _ => unreachable!("constrained decoder validates the range"),
    };
    Ok(Sib1UplinkConfigCommon {
        frequency_info_ul,
        initial_uplink_bwp,
        time_alignment_timer,
    })
}

/// Encode the bounded initial-BWP `PDCCH-ConfigCommon` root containing the
/// CORESET#0 and SearchSpace#0 indices and, optionally, one Type 1 RA CSS.
/// Other root fields and extension additions are absent.
pub fn encode_sib1_pdcch_config_common(
    value: Sib1PdcchConfigCommon,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    writer.write_optional_bitmap(&[
        true,                            // controlResourceSetZero
        false,                           // commonControlResourceSet
        true,                            // searchSpaceZero
        value.ra_search_space.is_some(), // commonSearchSpaceList
        false,                           // searchSpaceSIB1
        false,                           // searchSpaceOtherSystemInformation
        false,                           // pagingSearchSpace
        value.ra_search_space.is_some(), // ra-SearchSpace
    ]);
    writer.write_constrained_i64(i64::from(value.control_resource_set_zero), 0, 15)?;
    writer.write_constrained_i64(i64::from(value.search_space_zero), 0, 15)?;
    if let Some(search_space) = value.ra_search_space {
        writer.write_constrained_i64(1, 1, 4)?; // commonSearchSpaceList SIZE (1..4)
        encode_sib1_ra_search_space(&mut writer, search_space)?;
        writer.write_constrained_i64(i64::from(search_space.search_space_id), 0, 39)?;
    }
    Ok(writer.finish())
}

/// Decode the bounded `PDCCH-ConfigCommon` root produced by
/// `encode_sib1_pdcch_config_common`. Only CORESET#0/SearchSpace#0 and one
/// Type 1 RA common search-space entry are represented by the current type.
pub fn decode_sib1_pdcch_config_common(
    encoded: &UperBitString,
) -> Result<Sib1PdcchConfigCommon, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let decoded = decode_sib1_pdcch_config_common_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(decoded)
}

fn decode_sib1_pdcch_config_common_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1PdcchConfigCommon, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "PDCCH-ConfigCommon extension additions",
        ));
    }
    let optional = reader.read_optional_bitmap::<8>()?;
    if !optional[0] || optional[1] || !optional[2] || optional[4..7].iter().any(|p| *p) {
        return Err(UperDecodeError::UnsupportedProfile(
            "PDCCH-ConfigCommon fields outside the supported initial-BWP profile",
        ));
    }
    if optional[3] != optional[7] {
        return Err(UperDecodeError::UnsupportedProfile(
            "commonSearchSpaceList without matching ra-SearchSpace reference",
        ));
    }
    let control_resource_set_zero = reader.read_constrained_i64(0, 15)? as u8;
    let search_space_zero = reader.read_constrained_i64(0, 15)? as u8;
    let ra_search_space = if optional[3] {
        let list_count = reader.read_constrained_i64(1, 4)? as usize;
        if list_count != 1 {
            return Err(UperDecodeError::UnsupportedProfile(
                "PDCCH-ConfigCommon with multiple common search spaces",
            ));
        }
        let search_space = decode_sib1_ra_search_space_from_reader(reader)?;
        let ra_search_space_id = reader.read_constrained_i64(0, 39)? as u8;
        if ra_search_space_id != search_space.search_space_id {
            return Err(UperDecodeError::UnsupportedProfile(
                "ra-SearchSpace reference does not match the decoded list entry",
            ));
        }
        Some(search_space)
    } else {
        None
    };
    Ok(Sib1PdcchConfigCommon {
        control_resource_set_zero,
        search_space_zero,
        ra_search_space,
    })
}

fn decode_sib1_ra_search_space_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1RaSearchSpace, UperDecodeError> {
    let optional = reader.read_optional_bitmap::<6>()?;
    if optional != [false, true, false, true, true, true] {
        return Err(UperDecodeError::UnsupportedProfile(
            "SearchSpace fields outside the Type 1 RA profile",
        ));
    }
    let search_space_id = reader.read_constrained_i64(0, 39)? as u8;
    const PERIODS: [u16; 15] = [1, 2, 4, 5, 8, 10, 16, 20, 40, 80, 160, 320, 640, 1280, 2560];
    let period_ordinal = reader.read_constrained_i64(0, 14)? as usize;
    let period_slots = PERIODS[period_ordinal];
    let offset_slots = if period_slots == 1 {
        0
    } else {
        reader.read_constrained_i64(0, i64::from(period_slots - 1))? as u16
    };
    let mut monitoring_symbols = [false; 14];
    for bit in &mut monitoring_symbols {
        *bit = reader.read_bit()?;
    }
    const CANDIDATES: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 8];
    let mut candidate_counts = [0_u8; 5];
    for candidate in &mut candidate_counts {
        *candidate = CANDIDATES[reader.read_constrained_i64(0, 7)? as usize];
    }
    if reader.read_constrained_i64(0, 1)? != 0 {
        return Err(UperDecodeError::UnsupportedProfile(
            "UE-specific SearchSpace instead of common SearchSpace",
        ));
    }
    let common_optional = reader.read_optional_bitmap::<5>()?;
    if common_optional != [true, false, false, false, false] || reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "SearchSpaceTypeCommon fields outside the Type 1 RA profile",
        ));
    }
    Ok(Sib1RaSearchSpace {
        search_space_id,
        period_slots,
        offset_slots,
        monitoring_symbols,
        candidate_counts,
    })
}

fn encode_sib1_ra_search_space(
    writer: &mut UperBitWriter,
    value: Sib1RaSearchSpace,
) -> Result<(), BroadcastRrcError> {
    let periods = [
        1_u16, 2, 4, 5, 8, 10, 16, 20, 40, 80, 160, 320, 640, 1280, 2560,
    ];
    let period_index = periods
        .iter()
        .position(|&period| period == value.period_slots)
        .ok_or(BroadcastRrcError::InvalidConfigurationValue(
            "SearchSpace.monitoringSlotPeriodicityAndOffset.period_slots",
        ))?;
    if value.offset_slots >= value.period_slots {
        return Err(BroadcastRrcError::InvalidConfigurationValue(
            "SearchSpace.monitoringSlotPeriodicityAndOffset.offset_slots",
        ));
    }
    let candidate_values = [0_u8, 1, 2, 3, 4, 5, 6, 8];
    if value
        .candidate_counts
        .iter()
        .any(|candidate| !candidate_values.contains(candidate))
    {
        return Err(BroadcastRrcError::InvalidConfigurationValue(
            "SearchSpace.nrofCandidates",
        ));
    }

    // SearchSpace root is non-extensible: no explicit CORESET#0 reference or
    // duration; period, monitoring symbols, candidate counts, and common
    // DCI 0_0/1_0 format selection are present.
    writer.write_optional_bitmap(&[
        false, // controlResourceSetId (implicit CORESET#0)
        true,  // monitoringSlotPeriodicityAndOffset
        false, // duration
        true,  // monitoringSymbolsWithinSlot
        true,  // nrofCandidates
        true,  // searchSpaceType
    ]);
    writer.write_constrained_i64(i64::from(value.search_space_id), 0, 39)?;
    writer.write_constrained_i64(period_index as i64, 0, 14)?;
    if value.period_slots > 1 {
        writer.write_constrained_i64(
            i64::from(value.offset_slots),
            0,
            i64::from(value.period_slots - 1),
        )?;
    }
    for &monitored in &value.monitoring_symbols {
        writer.write_bit(monitored);
    }
    for candidate_count in value.candidate_counts {
        let ordinal = candidate_values
            .iter()
            .position(|&candidate| candidate == candidate_count)
            .expect("candidate count was validated") as i64;
        writer.write_constrained_i64(ordinal, 0, 7)?;
    }
    writer.write_constrained_i64(0, 0, 1)?; // searchSpaceType.common
    writer.write_optional_bitmap(&[
        true,  // dci-Format0-0-AndFormat1-0
        false, // dci-Format2-0
        false, // dci-Format2-1
        false, // dci-Format2-2
        false, // dci-Format2-3
    ]);
    writer.write_bit(false); // dci-Format0-0-AndFormat1-0 has no extensions
    Ok(())
}

/// Encode `PDSCH-ConfigCommon` with an optional explicit time-domain list.
/// Release 19.4 extension additions are absent.
pub fn encode_sib1_pdsch_config_common(
    value: &Sib1PdschConfigCommon,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    writer.write_optional_bitmap(&[value.time_domain_allocations.is_some()]);
    if let Some(allocations) = &value.time_domain_allocations {
        writer.write_constrained_i64(allocations.len() as i64, 1, 16)?;
        for allocation in allocations {
            writer.write_optional_bitmap(&[allocation.k0.is_some()]);
            if let Some(k0) = allocation.k0 {
                writer.write_constrained_i64(i64::from(k0), 0, 32)?;
            }
            let mapping_type = match allocation.mapping_type {
                Sib1PdschMappingType::TypeA => 0,
                Sib1PdschMappingType::TypeB => 1,
            };
            writer.write_constrained_i64(mapping_type, 0, 1)?;
            writer.write_constrained_i64(i64::from(allocation.start_symbol_and_length), 0, 127)?;
        }
    }
    Ok(writer.finish())
}

/// Encode the Release 19.4 root of `TDD-UL-DL-ConfigCommon` and its two root
/// pattern fields. Extension additions, including SBFD configuration, are
/// absent.
pub fn encode_sib1_tdd_ul_dl_config_common(
    value: Sib1TddUlDlConfigCommon,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    writer.write_optional_bitmap(&[value.pattern2.is_some()]);
    write_subcarrier_spacing(&mut writer, value.reference_subcarrier_spacing)?;
    write_tdd_ul_dl_pattern(&mut writer, value.pattern1)?;
    if let Some(pattern2) = value.pattern2 {
        write_tdd_ul_dl_pattern(&mut writer, pattern2)?;
    }
    Ok(writer.finish())
}

/// Decode the represented root of `TDD-UL-DL-ConfigCommon`.
pub fn decode_sib1_tdd_ul_dl_config_common(
    encoded: &UperBitString,
) -> Result<Sib1TddUlDlConfigCommon, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    let value = decode_sib1_tdd_ul_dl_config_common_from_reader(&mut reader)?;
    if !reader.is_empty() {
        return Err(UperDecodeError::TrailingInput {
            bit_offset: reader.bit_offset,
            bit_len: reader.bit_len,
        });
    }
    Ok(value)
}

fn decode_sib1_tdd_ul_dl_config_common_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1TddUlDlConfigCommon, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "TDD-UL-DL-ConfigCommon extension additions",
        ));
    }
    let optional = reader.read_optional_bitmap::<1>()?;
    let reference_subcarrier_spacing = decode_sib1_subcarrier_spacing(reader)?;
    let pattern1 = decode_sib1_tdd_ul_dl_pattern_from_reader(reader)?;
    let pattern2 = if optional[0] {
        Some(decode_sib1_tdd_ul_dl_pattern_from_reader(reader)?)
    } else {
        None
    };
    Ok(Sib1TddUlDlConfigCommon {
        reference_subcarrier_spacing,
        pattern1,
        pattern2,
    })
}

fn decode_sib1_tdd_ul_dl_pattern_from_reader(
    reader: &mut UperBitReader<'_>,
) -> Result<Sib1TddUlDlPattern, UperDecodeError> {
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "TDD-UL-DL-Pattern extension additions",
        ));
    }
    let periodicity = match reader.read_constrained_i64(0, 7)? {
        0 => Sib1TddPatternPeriodicity::Ms0p5,
        1 => Sib1TddPatternPeriodicity::Ms0p625,
        2 => Sib1TddPatternPeriodicity::Ms1,
        3 => Sib1TddPatternPeriodicity::Ms1p25,
        4 => Sib1TddPatternPeriodicity::Ms2,
        5 => Sib1TddPatternPeriodicity::Ms2p5,
        6 => Sib1TddPatternPeriodicity::Ms5,
        7 => Sib1TddPatternPeriodicity::Ms10,
        _ => unreachable!("constrained decoder validates the range"),
    };
    Ok(Sib1TddUlDlPattern {
        periodicity,
        downlink_slots: reader.read_constrained_i64(0, 320)? as u16,
        downlink_symbols: reader.read_constrained_i64(0, 13)? as u8,
        uplink_slots: reader.read_constrained_i64(0, 320)? as u16,
        uplink_symbols: reader.read_constrained_i64(0, 13)? as u8,
    })
}

fn write_tdd_ul_dl_pattern(
    writer: &mut UperBitWriter,
    value: Sib1TddUlDlPattern,
) -> Result<(), BroadcastRrcError> {
    writer.write_bit(false); // no extension additions
    let periodicity = match value.periodicity {
        Sib1TddPatternPeriodicity::Ms0p5 => 0,
        Sib1TddPatternPeriodicity::Ms0p625 => 1,
        Sib1TddPatternPeriodicity::Ms1 => 2,
        Sib1TddPatternPeriodicity::Ms1p25 => 3,
        Sib1TddPatternPeriodicity::Ms2 => 4,
        Sib1TddPatternPeriodicity::Ms2p5 => 5,
        Sib1TddPatternPeriodicity::Ms5 => 6,
        Sib1TddPatternPeriodicity::Ms10 => 7,
    };
    writer.write_constrained_i64(periodicity, 0, 7)?;
    writer.write_constrained_i64(i64::from(value.downlink_slots), 0, 320)?;
    writer.write_constrained_i64(i64::from(value.downlink_symbols), 0, 13)?;
    writer.write_constrained_i64(i64::from(value.uplink_slots), 0, 320)?;
    writer.write_constrained_i64(i64::from(value.uplink_symbols), 0, 13)?;
    Ok(())
}

fn write_subcarrier_spacing(
    writer: &mut UperBitWriter,
    spacing: Sib1SubcarrierSpacing,
) -> Result<(), BroadcastRrcError> {
    let ordinal = match spacing {
        Sib1SubcarrierSpacing::Khz15 => 0,
        Sib1SubcarrierSpacing::Khz30 => 1,
        Sib1SubcarrierSpacing::Khz60 => 2,
        Sib1SubcarrierSpacing::Khz120 => 3,
        Sib1SubcarrierSpacing::Khz240 => 4,
        Sib1SubcarrierSpacing::Khz480 => 5,
        Sib1SubcarrierSpacing::Khz960 => 6,
        Sib1SubcarrierSpacing::Spare1 => 7,
    };
    writer.write_constrained_i64(ordinal, 0, 7)
}

fn write_setup_release(
    writer: &mut UperBitWriter,
    value: &Sib1SetupReleaseIe,
) -> Result<(), BroadcastRrcError> {
    match value {
        Sib1SetupReleaseIe::Release => writer.write_bit(false),
        Sib1SetupReleaseIe::Setup(setup) => {
            writer.write_bit(true);
            writer.write_bit_string(&setup.bytes, setup.bit_len)?;
        }
    }
    Ok(())
}

fn write_nonempty_nested(
    writer: &mut UperBitWriter,
    nested: &UperBitString,
    field: &'static str,
) -> Result<(), BroadcastRrcError> {
    if nested.bit_len == 0 {
        return Err(BroadcastRrcError::EmptyNestedField(field));
    }
    writer.write_bit_string(&nested.bytes, nested.bit_len)
}

/// Encode `ConnEstFailureControl` from TS 38.331 as an unaligned-PER SEQUENCE.
pub fn encode_sib1_conn_est_failure_control(
    value: Sib1ConnEstFailureControl,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_optional_bitmap(&[value.offset.is_some()]);
    let fail_count = match value.fail_count {
        ConnEstFailCount::N1 => 0,
        ConnEstFailCount::N2 => 1,
        ConnEstFailCount::N3 => 2,
        ConnEstFailCount::N4 => 3,
    };
    writer.write_constrained_i64(fail_count, 0, 3)?;
    let offset_validity = match value.offset_validity {
        ConnEstFailOffsetValidity::S30 => 0,
        ConnEstFailOffsetValidity::S60 => 1,
        ConnEstFailOffsetValidity::S120 => 2,
        ConnEstFailOffsetValidity::S240 => 3,
        ConnEstFailOffsetValidity::S300 => 4,
        ConnEstFailOffsetValidity::S420 => 5,
        ConnEstFailOffsetValidity::S600 => 6,
        ConnEstFailOffsetValidity::S900 => 7,
    };
    writer.write_constrained_i64(offset_validity, 0, 7)?;
    if let Some(offset) = value.offset {
        writer.write_constrained_i64(i64::from(offset), 0, 15)?;
    }
    Ok(writer.finish())
}

/// Encode the root of `UE-TimersAndConstants` from TS 38.331.
///
/// The extension marker is clear; extension additions are not encoded. Timer
/// durations and counters must be one of the ASN.1 enumerated alternatives.
pub fn encode_sib1_ue_timers_and_constants(
    value: Sib1UeTimersAndConstants,
) -> Result<UperBitString, BroadcastRrcError> {
    let t300 = enum_ordinal(
        "t300",
        value.t300_ms,
        &[100, 200, 300, 400, 600, 1000, 1500, 2000],
    )?;
    let t301 = enum_ordinal(
        "t301",
        value.t301_ms,
        &[100, 200, 300, 400, 600, 1000, 1500, 2000],
    )?;
    let t310 = enum_ordinal("t310", value.t310_ms, &[0, 50, 100, 200, 500, 1000, 2000])?;
    let n310 = enum_ordinal("n310", u16::from(value.n310), &[1, 2, 3, 4, 6, 8, 10, 20])?;
    let t311 = enum_ordinal(
        "t311",
        value.t311_ms,
        &[1000, 3000, 5000, 10000, 15000, 20000, 30000],
    )?;
    let n311 = enum_ordinal("n311", u16::from(value.n311), &[1, 2, 3, 4, 5, 6, 8, 10])?;
    let t319 = enum_ordinal(
        "t319",
        value.t319_ms,
        &[100, 200, 300, 400, 600, 1000, 1500, 2000],
    )?;

    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    for (ordinal, alternatives) in [
        (t300, 8),
        (t301, 8),
        (t310, 7),
        (n310, 8),
        (t311, 7),
        (n311, 8),
        (t319, 8),
    ] {
        writer.write_constrained_i64(ordinal, 0, alternatives - 1)?;
    }
    Ok(writer.finish())
}

fn enum_ordinal(
    field: &'static str,
    value: u16,
    alternatives: &[u16],
) -> Result<i64, BroadcastRrcError> {
    alternatives
        .iter()
        .position(|&alternative| alternative == value)
        .map(|index| index as i64)
        .ok_or(BroadcastRrcError::InvalidTimerOrConstant { field, value })
}

/// Compose the Release 19 root `SIB1` sequence around encoded child IEs.
/// The ten root optional-presence bits are followed by the mandatory
/// `cellSelectionInfo` and `cellAccessRelatedInfo` in ASN.1 field order. This
/// covers field ordering, singleton support flags, and the late
/// non-critical OCTET STRING. Children with substantial ASN.1 definitions
/// remain explicit encoded inputs.
pub fn encode_sib1(value: &Sib1Message) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_optional_bitmap(&[
        true, // cellSelectionInfo (OPTIONAL, Cond Standalone): always sent by this encoder
        value.conn_est_failure_control.is_some(),
        value.si_scheduling_info.is_some(),
        value.serving_cell_config_common.is_some(),
        value.ims_emergency_support,
        value.e_call_over_ims_support,
        value.ue_timers_and_constants.is_some(),
        value.uac_barring_info.is_some(),
        value.use_full_resume_id,
        value.late_non_critical_extension.is_some(),
        value.non_critical_extension.is_some(),
    ]);
    write_nonempty_nested(&mut writer, &value.cell_selection_info, "cellSelectionInfo")?;
    write_nonempty_nested(
        &mut writer,
        &value.cell_access_related_info,
        "cellAccessRelatedInfo",
    )?;
    if let Some(conn_failure) = &value.conn_est_failure_control {
        write_nonempty_nested(&mut writer, conn_failure, "connEstFailureControl")?;
    }
    if let Some(si_scheduling) = &value.si_scheduling_info {
        write_nonempty_nested(&mut writer, si_scheduling, "si-SchedulingInfo")?;
    }
    if let Some(serving_cell) = &value.serving_cell_config_common {
        write_nonempty_nested(&mut writer, serving_cell, "servingCellConfigCommon")?;
    }
    if value.ims_emergency_support {
        writer.write_constrained_i64(0, 0, 0)?;
    }
    if value.e_call_over_ims_support {
        writer.write_constrained_i64(0, 0, 0)?;
    }
    if let Some(timers) = &value.ue_timers_and_constants {
        write_nonempty_nested(&mut writer, timers, "ue-TimersAndConstants")?;
    }
    if let Some(uac_barring) = &value.uac_barring_info {
        let encoded = encode_sib1_uac_barring_info(uac_barring)?;
        writer.write_bit_string(&encoded.bytes, encoded.bit_len)?;
    }
    if value.use_full_resume_id {
        writer.write_constrained_i64(0, 0, 0)?;
    }
    if let Some(extension) = &value.late_non_critical_extension {
        writer.write_length_determinant(extension.len())?;
        let bit_len = extension
            .len()
            .checked_mul(8)
            .ok_or(BroadcastRrcError::ArithmeticOverflow)?;
        writer.write_bit_string(extension, bit_len)?;
    }
    if let Some(non_critical_extension) = &value.non_critical_extension {
        write_nonempty_nested(&mut writer, non_critical_extension, "nonCriticalExtension")?;
    }
    Ok(writer.finish())
}

/// Encode the Release 19 root `UAC-BarringInfo` tree.
pub fn encode_sib1_uac_barring_info(
    value: &Sib1UacBarringInfo,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_optional_bitmap(&[
        value.barring_for_common.is_some(),
        value.barring_per_plmn.is_some(),
        value.access_category1_selection_assistance.is_some(),
    ]);
    if let Some(per_category) = &value.barring_for_common {
        write_sib1_uac_barring_per_category_list(&mut writer, per_category)?;
    }
    if let Some(per_plmn) = &value.barring_per_plmn {
        writer.write_constrained_i64(per_plmn.len() as i64, 1, 12)?;
        for plmn in per_plmn {
            writer.write_optional_bitmap(&[plmn.barring_list.is_some()]);
            writer.write_constrained_i64(i64::from(plmn.plmn_identity_index), 1, 12)?;
            if let Some(barring_list) = &plmn.barring_list {
                match barring_list {
                    Sib1UacBarringListType::Implicit(set_indexes) => {
                        if set_indexes.len() != 63 {
                            return Err(BroadcastRrcError::InvalidConfigurationValue(
                                "implicit UAC list must contain 63 entries",
                            ));
                        }
                        writer.write_constrained_i64(0, 0, 1)?;
                        for &index in set_indexes {
                            writer.write_constrained_i64(i64::from(index), 1, 8)?;
                        }
                    }
                    Sib1UacBarringListType::Explicit(per_category) => {
                        writer.write_constrained_i64(1, 0, 1)?;
                        write_sib1_uac_barring_per_category_list(&mut writer, per_category)?;
                    }
                }
            }
        }
    }
    writer.write_constrained_i64(value.barring_info_set_list.len() as i64, 1, 8)?;
    for set in &value.barring_info_set_list {
        let factor = match set.barring_factor {
            Sib1UacBarringFactor::P00 => 0,
            Sib1UacBarringFactor::P05 => 1,
            Sib1UacBarringFactor::P10 => 2,
            Sib1UacBarringFactor::P15 => 3,
            Sib1UacBarringFactor::P20 => 4,
            Sib1UacBarringFactor::P25 => 5,
            Sib1UacBarringFactor::P30 => 6,
            Sib1UacBarringFactor::P40 => 7,
            Sib1UacBarringFactor::P50 => 8,
            Sib1UacBarringFactor::P60 => 9,
            Sib1UacBarringFactor::P70 => 10,
            Sib1UacBarringFactor::P75 => 11,
            Sib1UacBarringFactor::P80 => 12,
            Sib1UacBarringFactor::P85 => 13,
            Sib1UacBarringFactor::P90 => 14,
            Sib1UacBarringFactor::P95 => 15,
        };
        writer.write_constrained_i64(factor, 0, 15)?;
        let barring_time = match set.barring_time {
            Sib1UacBarringTime::S4 => 0,
            Sib1UacBarringTime::S8 => 1,
            Sib1UacBarringTime::S16 => 2,
            Sib1UacBarringTime::S32 => 3,
            Sib1UacBarringTime::S64 => 4,
            Sib1UacBarringTime::S128 => 5,
            Sib1UacBarringTime::S256 => 6,
            Sib1UacBarringTime::S512 => 7,
        };
        writer.write_constrained_i64(barring_time, 0, 7)?;
        for &identity_allowed in &set.barring_for_access_identity {
            writer.write_bit(identity_allowed);
        }
    }
    if let Some(assistance) = &value.access_category1_selection_assistance {
        match assistance {
            Sib1UacAccessCategory1SelectionInfo::PlmnCommon(selection) => {
                writer.write_constrained_i64(0, 0, 1)?;
                write_sib1_uac_access_category1_selection(&mut writer, *selection)?;
            }
            Sib1UacAccessCategory1SelectionInfo::IndividualPlmnList(selections) => {
                writer.write_constrained_i64(1, 0, 1)?;
                writer.write_constrained_i64(selections.len() as i64, 2, 12)?;
                for &selection in selections {
                    write_sib1_uac_access_category1_selection(&mut writer, selection)?;
                }
            }
        }
    }
    Ok(writer.finish())
}

fn write_sib1_uac_barring_per_category_list(
    writer: &mut UperBitWriter,
    per_category: &[Sib1UacBarringPerCategory],
) -> Result<(), BroadcastRrcError> {
    writer.write_constrained_i64(per_category.len() as i64, 1, 63)?;
    for entry in per_category {
        writer.write_constrained_i64(i64::from(entry.access_category), 1, 63)?;
        writer.write_constrained_i64(i64::from(entry.barring_info_set_index), 1, 8)?;
    }
    Ok(())
}

fn write_sib1_uac_access_category1_selection(
    writer: &mut UperBitWriter,
    selection: Sib1UacAccessCategory1Selection,
) -> Result<(), BroadcastRrcError> {
    let ordinal = match selection {
        Sib1UacAccessCategory1Selection::A => 0,
        Sib1UacAccessCategory1Selection::B => 1,
        Sib1UacAccessCategory1Selection::C => 2,
    };
    writer.write_constrained_i64(ordinal, 0, 2)
}

/// Encode the Release 19 root `SI-SchedulingInfo` fields and legacy SIB 2..14
/// mapping, including typed SI request configurations.
pub fn encode_sib1_si_request_config(
    value: &Sib1SiRequestConfig,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_optional_bitmap(&[
        value.rach_occasions.is_some(),
        value.si_request_period.is_some(),
    ]);
    if let Some(rach_occasions) = value.rach_occasions {
        let generic = encode_sib1_rach_config_generic(rach_occasions.rach_config_generic)?;
        writer.write_bit_string(&generic.bytes, generic.bit_len)?;
        let ratio = match rach_occasions.ssb_per_rach_occasion {
            Sib1SiRachOccasionRatio::OneEighth => 0,
            Sib1SiRachOccasionRatio::OneFourth => 1,
            Sib1SiRachOccasionRatio::OneHalf => 2,
            Sib1SiRachOccasionRatio::One => 3,
            Sib1SiRachOccasionRatio::Two => 4,
            Sib1SiRachOccasionRatio::Four => 5,
            Sib1SiRachOccasionRatio::Eight => 6,
            Sib1SiRachOccasionRatio::Sixteen => 7,
        };
        writer.write_constrained_i64(ratio, 0, 7)?;
    }
    if let Some(period) = value.si_request_period {
        let ordinal = match period {
            Sib1SiRequestPeriod::One => 0,
            Sib1SiRequestPeriod::Two => 1,
            Sib1SiRequestPeriod::Four => 2,
            Sib1SiRequestPeriod::Six => 3,
            Sib1SiRequestPeriod::Eight => 4,
            Sib1SiRequestPeriod::Ten => 5,
            Sib1SiRequestPeriod::Twelve => 6,
            Sib1SiRequestPeriod::Sixteen => 7,
        };
        writer.write_constrained_i64(ordinal, 0, 7)?;
    }
    writer.write_constrained_i64(value.si_request_resources.len() as i64, 1, 32)?;
    for resource in &value.si_request_resources {
        writer.write_optional_bitmap(&[
            resource.ra_association_period_index.is_some(),
            resource.ra_ssb_occasion_mask_index.is_some(),
        ]);
        writer.write_constrained_i64(i64::from(resource.ra_preamble_start_index), 0, 63)?;
        if let Some(index) = resource.ra_association_period_index {
            writer.write_constrained_i64(i64::from(index), 0, 15)?;
        }
        if let Some(index) = resource.ra_ssb_occasion_mask_index {
            writer.write_constrained_i64(i64::from(index), 0, 15)?;
        }
    }
    Ok(writer.finish())
}

pub fn encode_sib1_si_scheduling_info(
    value: &Sib1SiSchedulingInfo,
) -> Result<UperBitString, BroadcastRrcError> {
    let mut writer = UperBitWriter::new();
    writer.write_bit(false); // no extension additions
    writer.write_optional_bitmap(&[
        value.si_request_config.is_some(),
        value.si_request_config_sul.is_some(),
        value.system_information_area_id.is_some(),
    ]);
    writer.write_constrained_i64(value.scheduling_info_list.len() as i64, 1, 32)?;
    for scheduling in &value.scheduling_info_list {
        writer.write_constrained_i64(i64::from(!scheduling.broadcasting), 0, 1)?;
        let periodicity = match scheduling.periodicity {
            Sib1SiPeriodicity::Rf8 => 0,
            Sib1SiPeriodicity::Rf16 => 1,
            Sib1SiPeriodicity::Rf32 => 2,
            Sib1SiPeriodicity::Rf64 => 3,
            Sib1SiPeriodicity::Rf128 => 4,
            Sib1SiPeriodicity::Rf256 => 5,
            Sib1SiPeriodicity::Rf512 => 6,
        };
        writer.write_constrained_i64(periodicity, 0, 6)?;
        writer.write_constrained_i64(scheduling.sib_mapping.len() as i64, 1, 32)?;
        for sib in &scheduling.sib_mapping {
            writer.write_optional_bitmap(&[sib.value_tag.is_some(), sib.area_scope]);
            // SIB-TypeInfo.type is an extensible ENUMERATED with 16 root
            // alternatives (SIB2..14 and three spares); this profile emits
            // only the assigned SIB2..14 alternatives.
            writer.write_bit(false);
            let sib_type = match sib.sib_type {
                Sib1MappedSibType::Sib2 => 0,
                Sib1MappedSibType::Sib3 => 1,
                Sib1MappedSibType::Sib4 => 2,
                Sib1MappedSibType::Sib5 => 3,
                Sib1MappedSibType::Sib6 => 4,
                Sib1MappedSibType::Sib7 => 5,
                Sib1MappedSibType::Sib8 => 6,
                Sib1MappedSibType::Sib9 => 7,
                Sib1MappedSibType::Sib10 => 8,
                Sib1MappedSibType::Sib11 => 9,
                Sib1MappedSibType::Sib12 => 10,
                Sib1MappedSibType::Sib13 => 11,
                Sib1MappedSibType::Sib14 => 12,
            };
            writer.write_constrained_i64(sib_type, 0, 15)?;
            if let Some(value_tag) = sib.value_tag {
                writer.write_constrained_i64(i64::from(value_tag), 0, 31)?;
            }
            if sib.area_scope {
                writer.write_constrained_i64(0, 0, 0)?;
            }
        }
    }
    let window = match value.si_window_length {
        Sib1SiWindowLength::S5 => 0,
        Sib1SiWindowLength::S10 => 1,
        Sib1SiWindowLength::S20 => 2,
        Sib1SiWindowLength::S40 => 3,
        Sib1SiWindowLength::S80 => 4,
        Sib1SiWindowLength::S160 => 5,
        Sib1SiWindowLength::S320 => 6,
        Sib1SiWindowLength::S640 => 7,
        Sib1SiWindowLength::S1280 => 8,
        Sib1SiWindowLength::S2560 => 9,
        Sib1SiWindowLength::S5120 => 10,
    };
    writer.write_constrained_i64(window, 0, 10)?;
    if let Some(request_config) = &value.si_request_config {
        let encoded = encode_sib1_si_request_config(request_config)?;
        writer.write_bit_string(&encoded.bytes, encoded.bit_len)?;
    }
    if let Some(request_config_sul) = &value.si_request_config_sul {
        let encoded = encode_sib1_si_request_config(request_config_sul)?;
        writer.write_bit_string(&encoded.bytes, encoded.bit_len)?;
    }
    if let Some(area_id) = value.system_information_area_id {
        writer.write_bit_string(&area_id, 24)?;
    }
    Ok(writer.finish())
}

/// Encode `BCCH-DL-SCH-Message { message: c1.systemInformationBlockType1 }`
/// around an already UPER-encoded SIB1 value.
///
/// TS 38.331 defines the outer `BCCH-DL-SCH-MessageType` choice with `c1` as
/// alternative zero, then the `c1` choice with `systemInformationBlockType1`
/// as alternative one. Each choice therefore contributes one UPER bit. The
/// SIB1 value is copied bit-for-bit after those two selector bits; callers
/// must provide its true meaningful bit length so intermediate octet padding
/// is not inserted into the ASN.1 value.
///
/// This does not encode the SIB1 ASN.1 fields or construct the MAC transport
/// block. It is intentionally a composition helper for a conforming SIB1
/// encoder, not a default or synthetic SIB1 payload.
pub fn encode_bcch_dl_sch_sib1(
    sib1_bytes: &[u8],
    sib1_bit_len: usize,
) -> Result<UperBitString, BroadcastRrcError> {
    if sib1_bit_len == 0 {
        return Err(BroadcastRrcError::EmptySib1);
    }
    let mut writer = UperBitWriter::new();
    // c1 = 0, systemInformationBlockType1 = 1.
    writer.write_bit(false);
    writer.write_bit(true);
    writer.write_bit_string(sib1_bytes, sib1_bit_len)?;
    Ok(writer.finish())
}

/// Decode the BCCH-DL-SCH SIB1 choice and supported root profile from a
/// transparent-MAC TB bit string. The undecoded suffix must be all-zero TB
/// padding; supported later root fields are consumed before that check.
pub fn decode_bcch_dl_sch_sib1(encoded: &UperBitString) -> Result<Sib1RootPrefix, UperDecodeError> {
    let mut reader = UperBitReader::new(encoded)?;
    if reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "BCCH-DL-SCH-MessageType alternative outside c1",
        ));
    }
    if !reader.read_bit()? {
        return Err(UperDecodeError::UnsupportedProfile(
            "BCCH-DL-SCH c1 alternative outside SIB1",
        ));
    }
    let decoded = decode_sib1_root_from_reader(&mut reader)?;
    // the nonCriticalExtension (NTN cell: cellBarredNTN) follows the decoded root and is read by the generic engine
    if !decoded.optional_fields.non_critical_extension && decoded.remaining_fields.bytes.iter().any(|byte| *byte != 0) {
        return Err(UperDecodeError::UnsupportedProfile(
            "nonzero bits after decoded SIB1 root",
        ));
    }
    Ok(decoded)
}
