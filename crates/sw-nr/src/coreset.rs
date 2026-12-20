//! Type0-PDCCH CORESET parameters for the selected non-shared n48 profile.

/// One entry of TS 38.213 V19.5.0 Table 13-6. The offset is in 30 kHz RBs
/// from the SSB reference defined by the specification; placement and
/// monitoring occasions are separate procedures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct CoresetZero {
    pub resource_blocks: u8,
    pub duration_symbols: u8,
    pub offset_rb: u8,
    pub multiplexing_pattern: u8,
}

/// The two slots in which a Type0-PDCCH CSS set is monitored for one SSB
/// candidate, including SFN parity for each slot. Slots are numbered within a
/// 10 ms radio frame at 30 kHz SCS (20 slots/frame).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Type0MonitoringOccasions {
    pub first_slot: u8,
    pub first_frame_parity: u8,
    pub second_slot: u8,
    pub second_frame_parity: u8,
    pub first_symbol: u8,
}

/// Monitoring window for one 10 ms radio frame at 30 kHz SCS. Candidate
/// indices share a window when their MIB-derived slot and first symbol match.
/// This describes UE monitoring opportunities; it does not claim that a gNB
/// transmits a DCI or that the scheduled SIB1 resources exist.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Type0FrameOpportunity {
    pub system_frame_number: u16,
    pub slot: u8,
    pub first_symbol: u8,
    pub ssb_candidates: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Type0FrameScheduleError {
    InvalidSystemFrameNumber(u16),
    TimingValidation(Type0TimingValidationError),
    Monitoring(Type0MonitoringError),
}

/// Build the Type0-PDCCH monitoring opportunities for one SFN from the
/// selected cell's MIB and TDD profile. This resolves the SFN-parity wrap in
/// Table 13-11 and groups candidate monitoring windows that share a slot and
/// starting symbol. It schedules no PDCCH transmission.
pub fn n48_40mhz_type0_frame_opportunities(
    mib: &crate::phy::MasterInformationBlock,
    system_frame_number: u16,
    timing: crate::timing::N48CellTimingProfile,
) -> Result<Vec<Type0FrameOpportunity>, Type0FrameScheduleError> {
    if system_frame_number >= 1024 {
        return Err(Type0FrameScheduleError::InvalidSystemFrameNumber(
            system_frame_number,
        ));
    }
    let validated = validate_n48_40mhz_type0_timing(mib, mib.ssb_subcarrier_offset, timing)
        .map_err(Type0FrameScheduleError::TimingValidation)?;
    let coreset = n48_coreset_zero(mib.pdcch_config_sib1.control_resource_set_zero)
        .expect("timing validation checks CORESET#0 index");
    let mut opportunities = Vec::new();
    let frame_parity = (system_frame_number % 2) as u8;

    for (ssb_candidate, occasions) in validated {
        let occasion = type0_monitoring_fr1_30khz(
            mib.pdcch_config_sib1.search_space_zero,
            ssb_candidate,
            coreset.duration_symbols,
        )
        .map_err(Type0FrameScheduleError::Monitoring)?;
        let candidate_symbol = occasion.first_symbol;
        for (slot, occasion_frame_parity) in [
            (occasions.first_slot, occasions.first_frame_parity),
            (occasions.second_slot, occasions.second_frame_parity),
        ] {
            if occasion_frame_parity != frame_parity {
                continue;
            }
            if let Some(window) =
                opportunities
                    .iter_mut()
                    .find(|window: &&mut Type0FrameOpportunity| {
                        window.slot == slot && window.first_symbol == candidate_symbol
                    })
            {
                if !window.ssb_candidates.contains(&ssb_candidate) {
                    window.ssb_candidates.push(ssb_candidate);
                }
            } else {
                opportunities.push(Type0FrameOpportunity {
                    system_frame_number,
                    slot,
                    first_symbol: candidate_symbol,
                    ssb_candidates: vec![ssb_candidate],
                });
            }
        }
    }
    opportunities.sort_by_key(|window| (window.slot, window.first_symbol));
    Ok(opportunities)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Type0MonitoringError {
    InvalidSearchSpaceIndex,
    InvalidSsbCandidate,
    InvalidCoresetDuration,
}

/// Derive Type0-PDCCH monitoring slots for FR1, multiplexing pattern 1, and
/// PDCCH SCS μ=1 (30 kHz), without shared-spectrum channel access.
///
/// Implements TS 38.213 V19.5.0 clause 13 and Table 13-11. `ssb_index` is the
/// SS/PBCH candidate index (0..7 for the selected 20 ms n48 profile). This
/// function derives occasions only: it does not determine whether the slots
/// are downlink in a particular TDD pattern or decode PDCCH candidates.
pub fn type0_monitoring_fr1_30khz(
    search_space_zero: u8,
    ssb_index: u8,
    coreset_duration_symbols: u8,
) -> Result<Type0MonitoringOccasions, Type0MonitoringError> {
    if search_space_zero > 15 {
        return Err(Type0MonitoringError::InvalidSearchSpaceIndex);
    }
    if ssb_index > 7 {
        return Err(Type0MonitoringError::InvalidSsbCandidate);
    }
    if !(1..=3).contains(&coreset_duration_symbols) {
        return Err(Type0MonitoringError::InvalidCoresetDuration);
    }

    // Each row is (O, 2*M, first-symbol selector). `2*M` represents the
    // Table 13-11 values 1/2, 1, or 2 exactly; selector 3 means alternate
    // between symbol 0 (even i) and CORESET duration (odd i).
    const TABLE: [(u8, u8, u8); 16] = [
        (0, 2, 0),
        (0, 1, 3),
        (2, 2, 0),
        (2, 1, 3),
        (5, 2, 0),
        (5, 1, 3),
        (7, 2, 0),
        (7, 1, 3),
        (0, 4, 0),
        (5, 4, 0),
        (0, 2, 1),
        (0, 2, 2),
        (2, 2, 1),
        (2, 2, 2),
        (5, 2, 1),
        (5, 2, 2),
    ];
    let (offset, twice_m, symbol_selector) = TABLE[usize::from(search_space_zero)];
    let absolute_slot_twice = u16::from(offset) * 2 * 2 + u16::from(ssb_index) * u16::from(twice_m);
    let absolute_slot = absolute_slot_twice / 2;
    let first_slot = (absolute_slot % 20) as u8;
    let first_frame_parity = ((absolute_slot / 20) % 2) as u8;
    let next_absolute_slot = absolute_slot + 1;
    let second_slot = (next_absolute_slot % 20) as u8;
    let second_frame_parity = ((next_absolute_slot / 20) % 2) as u8;
    let first_symbol = match symbol_selector {
        0 => 0,
        1 => 1,
        2 => 2,
        _ if ssb_index % 2 == 0 => 0,
        _ => coreset_duration_symbols,
    };

    Ok(Type0MonitoringOccasions {
        first_slot,
        first_frame_parity,
        second_slot,
        second_frame_parity,
        first_symbol,
    })
}

/// Table 13-6: SSB/PDCCH SCS 30/30 kHz, minimum channel bandwidth 40 MHz,
/// excluding the specification's listed exceptional bands and shared spectrum.
/// This table lookup does not establish a valid cell or transmit PDCCH.
pub fn n48_coreset_zero(index: u8) -> Option<CoresetZero> {
    const TABLE: [(u8, u8, u8); 10] = [
        (24, 2, 0),
        (24, 2, 4),
        (24, 3, 0),
        (24, 3, 4),
        (48, 1, 0),
        (48, 1, 28),
        (48, 2, 0),
        (48, 2, 28),
        (48, 3, 0),
        (48, 3, 28),
    ];
    let (resource_blocks, duration_symbols, offset_rb) = *TABLE.get(index as usize)?;
    Some(CoresetZero {
        resource_blocks,
        duration_symbols,
        offset_rb,
        multiplexing_pattern: 1,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum CoresetPlacementError {
    InvalidProfile,
    InvalidIndex,
    OutsideCarrier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Type0TimingValidationError {
    InvalidRadioProfile,
    TimingProfile(crate::timing::TimingProfileError),
    InvalidCoresetIndex,
    Monitoring(Type0MonitoringError),
    OccasionInUplink {
        ssb_index: u8,
        occasion: u8,
        slot_in_tdd_period: u8,
    },
}

/// Validate the selected 40 MHz n48 profile's Type0-PDCCH monitoring slots
/// against its full-slot 5 ms TDD pattern for every enabled SSB candidate.
///
/// TS 38.213 V19.4.0 clause 13 requires the two monitoring-slot occasions for
/// pattern 1; TS 38.213 clause 11.1 says the UE does not expect those CORESET
/// symbols to be configured as uplink. This validator rejects a MIB/TDD
/// combination that violates that condition. It does not generate PDCCH.
pub fn validate_n48_40mhz_type0_timing(
    mib: &crate::phy::MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    timing: crate::timing::N48CellTimingProfile,
) -> Result<Vec<(u8, Type0MonitoringOccasions)>, Type0TimingValidationError> {
    use crate::phy::CommonSubcarrierSpacing;
    use crate::radio::N48_3600_MHZ_40MHZ_PROFILE;

    if mib.common_subcarrier_spacing != CommonSubcarrierSpacing::Khz30 || ssb_subcarrier_offset != 8
    {
        return Err(Type0TimingValidationError::InvalidRadioProfile);
    }
    timing
        .validate(N48_3600_MHZ_40MHZ_PROFILE)
        .map_err(Type0TimingValidationError::TimingProfile)?;
    let coreset = n48_coreset_zero(mib.pdcch_config_sib1.control_resource_set_zero)
        .ok_or(Type0TimingValidationError::InvalidCoresetIndex)?;
    let candidates = timing
        .candidate_times(N48_3600_MHZ_40MHZ_PROFILE)
        .map_err(Type0TimingValidationError::TimingProfile)?;
    let pattern_slots = u16::from(timing.tdd_pattern.periodicity_ms) * 2;
    let mut schedule = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let occasions = type0_monitoring_fr1_30khz(
            mib.pdcch_config_sib1.search_space_zero,
            candidate.candidate_index,
            coreset.duration_symbols,
        )
        .map_err(Type0TimingValidationError::Monitoring)?;
        for (occasion, slot) in [occasions.first_slot, occasions.second_slot]
            .into_iter()
            .enumerate()
        {
            let slot_in_tdd_period = (u16::from(slot) % pattern_slots) as u8;
            if slot_in_tdd_period >= timing.tdd_pattern.downlink_slots {
                return Err(Type0TimingValidationError::OccasionInUplink {
                    ssb_index: candidate.candidate_index,
                    occasion: occasion as u8,
                    slot_in_tdd_period,
                });
            }
        }
        schedule.push((candidate.candidate_index, occasions));
    }
    Ok(schedule)
}

/// Derive CORESET#0 carrier-relative RB placement for the selected 40 MHz
/// n48 profile and a decoded FR1 MIB. This does not compute monitoring slots.
pub fn n48_40mhz_coreset_placement(
    mib: &crate::phy::SsbMib,
) -> Result<(CoresetZero, u16), CoresetPlacementError> {
    n48_40mhz_coreset_placement_for_mib(mib.mib, mib.ssb_subcarrier_offset)
}

/// Derive the same 40 MHz n48 CORESET#0 placement from transmitter MIB
/// configuration before an over-the-air MIB has been decoded.
pub fn n48_40mhz_coreset_placement_for_mib(
    mib: crate::phy::MasterInformationBlock,
    ssb_subcarrier_offset: u8,
) -> Result<(CoresetZero, u16), CoresetPlacementError> {
    use crate::phy::CommonSubcarrierSpacing;
    if mib.common_subcarrier_spacing != CommonSubcarrierSpacing::Khz30 || ssb_subcarrier_offset != 8
    {
        return Err(CoresetPlacementError::InvalidProfile);
    }
    let entry = n48_coreset_zero(mib.pdcch_config_sib1.control_resource_set_zero)
        .ok_or(CoresetPlacementError::InvalidIndex)?;
    // Profile's first SSB subcarrier is carrier index 532, in carrier RB 44.
    let first = 44u16
        .checked_sub(u16::from(entry.offset_rb))
        .ok_or(CoresetPlacementError::OutsideCarrier)?;
    if first + u16::from(entry.resource_blocks) > 106 {
        return Err(CoresetPlacementError::OutsideCarrier);
    }
    Ok((entry, first))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn table_boundaries_and_selected_mib_index() {
        assert_eq!(
            n48_coreset_zero(0),
            Some(CoresetZero {
                resource_blocks: 24,
                duration_symbols: 2,
                offset_rb: 0,
                multiplexing_pattern: 1
            })
        );
        let table_13_6 = [
            (24, 2, 0),
            (24, 2, 4),
            (24, 3, 0),
            (24, 3, 4),
            (48, 1, 0),
            (48, 1, 28),
            (48, 2, 0),
            (48, 2, 28),
            (48, 3, 0),
            (48, 3, 28),
        ];
        for (index, expected) in table_13_6.into_iter().enumerate() {
            let actual = n48_coreset_zero(index as u8).unwrap();
            assert_eq!(
                (
                    actual.resource_blocks,
                    actual.duration_symbols,
                    actual.offset_rb
                ),
                expected
            );
        }
        assert_eq!(n48_coreset_zero(10), None);
        assert_eq!(n48_coreset_zero(16), None);
    }

    #[test]
    fn type0_monitoring_table_13_11_slots_symbols_and_frame_wrap() {
        let expected = [
            (0, 0, 1, 0),
            (0, 0, 1, 0),
            (4, 0, 5, 0),
            (4, 0, 5, 0),
            (10, 0, 11, 0),
            (10, 0, 11, 0),
            (14, 0, 15, 0),
            (14, 0, 15, 0),
            (0, 0, 1, 0),
            (10, 0, 11, 0),
            (0, 0, 1, 1),
            (0, 0, 1, 2),
            (4, 0, 5, 1),
            (4, 0, 5, 2),
            (10, 0, 11, 1),
            (10, 0, 11, 2),
        ];
        for (index, &(first, first_parity, second, symbol)) in expected.iter().enumerate() {
            let occasions = type0_monitoring_fr1_30khz(index as u8, 0, 2).unwrap();
            assert_eq!(occasions.first_slot, first, "searchSpaceZero={index}");
            assert_eq!(occasions.first_frame_parity, first_parity);
            assert_eq!(occasions.second_slot, second);
            assert_eq!(occasions.second_frame_parity, 0);
            assert_eq!(occasions.first_symbol, symbol);
        }
        assert_eq!(type0_monitoring_fr1_30khz(1, 1, 2).unwrap().first_slot, 0);
        assert_eq!(type0_monitoring_fr1_30khz(1, 1, 2).unwrap().first_symbol, 2);
        let wrap = type0_monitoring_fr1_30khz(1, 7, 2).unwrap();
        assert_eq!(wrap.first_slot, 3);
        assert_eq!(wrap.first_frame_parity, 0);
        assert_eq!(wrap.second_slot, 4);
        assert_eq!(wrap.second_frame_parity, 0);
        let frame_wrap = type0_monitoring_fr1_30khz(6, 5, 2).unwrap();
        assert_eq!(frame_wrap.first_slot, 19);
        assert_eq!(frame_wrap.first_frame_parity, 0);
        assert_eq!(frame_wrap.second_slot, 0);
        assert_eq!(frame_wrap.second_frame_parity, 1);
    }

    #[test]
    fn type0_monitoring_rejects_reserved_inputs() {
        assert_eq!(
            type0_monitoring_fr1_30khz(16, 0, 2),
            Err(Type0MonitoringError::InvalidSearchSpaceIndex)
        );
        assert_eq!(
            type0_monitoring_fr1_30khz(0, 8, 2),
            Err(Type0MonitoringError::InvalidSsbCandidate)
        );
        assert_eq!(
            type0_monitoring_fr1_30khz(0, 0, 0),
            Err(Type0MonitoringError::InvalidCoresetDuration)
        );
    }

    #[test]
    fn n48_type0_timing_accepts_only_tdd_compatible_search_spaces() {
        use crate::phy::{
            CommonSubcarrierSpacing, DmrsTypeAPosition, MasterInformationBlock, PdcchConfigSib1,
        };
        use crate::timing::N48_CELL_TIMING_PROFILE;

        let make_mib = |search_space_zero| MasterInformationBlock {
            system_frame_number: 0,
            common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
            ssb_subcarrier_offset: 8,
            dmrs_type_a_position: DmrsTypeAPosition::Symbol2,
            pdcch_config_sib1: PdcchConfigSib1 {
                control_resource_set_zero: 0,
                search_space_zero,
            },
            cell_barred: false,
            intra_frequency_reselection_allowed: true,
            spare: 0,
        };

        let compatible_search_spaces: Vec<u8> = (0..16)
            .filter(|&search_space_zero| {
                validate_n48_40mhz_type0_timing(
                    &make_mib(search_space_zero),
                    8,
                    N48_CELL_TIMING_PROFILE,
                )
                .is_ok()
            })
            .collect();
        assert_eq!(compatible_search_spaces, [1, 5]);
        for search_space_zero in compatible_search_spaces {
            let schedule = validate_n48_40mhz_type0_timing(
                &make_mib(search_space_zero),
                8,
                N48_CELL_TIMING_PROFILE,
            )
            .unwrap();
            assert_eq!(schedule.len(), 8);
        }
        assert_eq!(
            validate_n48_40mhz_type0_timing(&make_mib(0), 8, N48_CELL_TIMING_PROFILE),
            Err(Type0TimingValidationError::OccasionInUplink {
                ssb_index: 6,
                occasion: 1,
                slot_in_tdd_period: 7,
            })
        );
        assert_eq!(
            validate_n48_40mhz_type0_timing(&make_mib(9), 8, N48_CELL_TIMING_PROFILE),
            Err(Type0TimingValidationError::OccasionInUplink {
                ssb_index: 3,
                occasion: 1,
                slot_in_tdd_period: 7,
            })
        );
    }

    #[test]
    fn n48_type0_frame_scheduler_resolves_both_slots_and_sfn_parity() {
        use crate::phy::{
            CommonSubcarrierSpacing, DmrsTypeAPosition, MasterInformationBlock, PdcchConfigSib1,
        };
        use crate::timing::N48_CELL_TIMING_PROFILE;

        let make_mib = |search_space_zero| MasterInformationBlock {
            system_frame_number: 0,
            common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
            ssb_subcarrier_offset: 8,
            dmrs_type_a_position: DmrsTypeAPosition::Symbol2,
            pdcch_config_sib1: PdcchConfigSib1 {
                control_resource_set_zero: 0,
                search_space_zero,
            },
            cell_barred: false,
            intra_frequency_reselection_allowed: true,
            spare: 0,
        };

        let even_frame =
            n48_40mhz_type0_frame_opportunities(&make_mib(1), 0, N48_CELL_TIMING_PROFILE).unwrap();
        assert!(!even_frame.is_empty());
        assert_eq!(even_frame.len(), 10);
        assert!(even_frame
            .iter()
            .all(|window| window.system_frame_number == 0));
        assert!(even_frame.iter().all(|window| window.slot < 7));
        assert!(even_frame
            .iter()
            .any(|window| window.ssb_candidates.len() > 1));

        let odd_frame =
            n48_40mhz_type0_frame_opportunities(&make_mib(1), 1, N48_CELL_TIMING_PROFILE).unwrap();
        assert!(odd_frame.is_empty());

        assert_eq!(
            n48_40mhz_type0_frame_opportunities(&make_mib(1), 1024, N48_CELL_TIMING_PROFILE,),
            Err(Type0FrameScheduleError::InvalidSystemFrameNumber(1024))
        );
    }
}

// ---------------------------------------------------------------------------
// General CORESET (TS 38.211 V19.5.0 §7.3.2.2, TS 38.213 V19.5.0 §10.1)
// ---------------------------------------------------------------------------

/// CCE-to-REG mapping of a CORESET (`cce-REG-MappingType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CceRegMapping {
    /// REG bundle size 6, identity interleaver.
    NonInterleaved,
    /// `reg-BundleSize` L in {2, 6} (duration 1) or {duration, 6} (duration
    /// 2, 3), `interleaverSize` R in {2, 3, 6}, `shiftIndex` (`None` = N_ID^cell).
    Interleaved {
        reg_bundle_size: u8,
        interleaver_size: u8,
        shift_index: Option<u16>,
    },
}

/// `precoderGranularity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrecoderGranularity {
    SameAsRegBundle,
    AllContiguousRbs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlResourceSetError {
    InvalidDuration(u8),
    /// `frequencyDomainResources` has no set bits or more than 45 bits.
    InvalidFrequencyResources,
    /// REG count is not a multiple of 6 (CCE = 6 REGs).
    NotWholeCces,
    InvalidRegBundleSize(u8),
    InvalidInterleaverSize(u8),
    /// `C = N_REG / (L R)` is not an integer.
    InterleaverNotIntegral,
    /// Duration 3 requires `dmrs-TypeA-Position = pos3`.
    DurationThreeNeedsPos3,
    CceOutOfRange(u16),
}

/// RRC `ControlResourceSet` (other than CORESET 0), with enough detail for
/// CCE-to-REG mapping and monitoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlResourceSet {
    /// `controlResourceSetId` (1..=11, or 12..=15 with two coreset pools).
    pub id: u8,
    /// `frequencyDomainResources`: one entry per group of 6 consecutive PRBs,
    /// `true` = in the CORESET, ascending PRB order.
    pub rb_groups: Vec<bool>,
    /// Common-RB index of the first PRB of the first group (`6 * ceil(N_start/6)`
    /// or with `rb-Offset`), used to place the CORESET on the carrier grid.
    pub first_rb: u16,
    /// `duration`: 1, 2 or 3 OFDM symbols.
    pub duration: u8,
    pub mapping: CceRegMapping,
    pub precoder_granularity: PrecoderGranularity,
    /// `pdcch-DMRS-ScramblingID` (0..=65535), if configured.
    pub dmrs_scrambling_id: Option<u16>,
}

impl ControlResourceSet {
    /// Number of resource blocks in the CORESET.
    pub fn rb_count(&self) -> u16 {
        self.rb_groups.iter().filter(|&&g| g).count() as u16 * 6
    }

    /// Common-RB indices of the CORESET, ascending.
    pub fn resource_blocks(&self) -> Vec<u16> {
        let mut rbs = Vec::new();
        for (g, &set) in self.rb_groups.iter().enumerate() {
            if set {
                let base = self.first_rb + 6 * g as u16;
                rbs.extend(base..base + 6);
            }
        }
        rbs
    }

    /// `N_REG^CORESET = N_RB * N_symb`.
    pub fn reg_count(&self) -> u16 {
        self.rb_count() * u16::from(self.duration)
    }

    /// Number of CCEs (`N_CCE,p`).
    pub fn cce_count(&self) -> u16 {
        self.reg_count() / 6
    }

    /// Check the configuration constraints of §7.3.2.2. `pos3` states whether
    /// `dmrs-TypeA-Position = pos3` (needed for 3-symbol CORESETs).
    pub fn validate(&self, pos3: bool) -> Result<(), ControlResourceSetError> {
        if !(1..=3).contains(&self.duration) {
            return Err(ControlResourceSetError::InvalidDuration(self.duration));
        }
        if self.duration == 3 && !pos3 {
            return Err(ControlResourceSetError::DurationThreeNeedsPos3);
        }
        if self.rb_groups.is_empty() || self.rb_groups.len() > 45 || self.rb_count() == 0 {
            return Err(ControlResourceSetError::InvalidFrequencyResources);
        }
        if self.reg_count() % 6 != 0 {
            return Err(ControlResourceSetError::NotWholeCces);
        }
        if let CceRegMapping::Interleaved {
            reg_bundle_size: l,
            interleaver_size: r,
            ..
        } = self.mapping
        {
            let ok_l = if self.duration == 1 {
                matches!(l, 2 | 6)
            } else {
                l == self.duration || l == 6
            };
            if !ok_l {
                return Err(ControlResourceSetError::InvalidRegBundleSize(l));
            }
            if !matches!(r, 2 | 3 | 6) {
                return Err(ControlResourceSetError::InvalidInterleaverSize(r));
            }
            if self.reg_count() % (u16::from(l) * u16::from(r)) != 0 {
                return Err(ControlResourceSetError::InterleaverNotIntegral);
            }
        }
        Ok(())
    }

    /// REG bundle index `f(x)` of the `x`-th bundle position (§7.3.2.2).
    fn bundle_interleaver(&self, x: u16, cell_id: u16) -> u16 {
        match self.mapping {
            CceRegMapping::NonInterleaved => x,
            CceRegMapping::Interleaved {
                reg_bundle_size: l,
                interleaver_size: r,
                shift_index,
            } => {
                let n_bundles = self.reg_count() / u16::from(l);
                let r = u16::from(r);
                let c_count = n_bundles / r;
                let (c, row) = (x / r, x % r); // x = c R + r
                let shift = u32::from(shift_index.unwrap_or(cell_id));
                ((u32::from(row) * u32::from(c_count) + u32::from(c) + shift)
                    % u32::from(n_bundles)) as u16
            }
        }
    }

    /// REG indices of CCE `j` (REG numbering is time-first: REG `r` is symbol
    /// `r % duration` of RB `r / duration`), in transmission order.
    pub fn cce_regs(&self, cce: u16, cell_id: u16) -> Result<Vec<u16>, ControlResourceSetError> {
        if cce >= self.cce_count() {
            return Err(ControlResourceSetError::CceOutOfRange(cce));
        }
        let l = match self.mapping {
            CceRegMapping::NonInterleaved => 6,
            CceRegMapping::Interleaved { reg_bundle_size, .. } => u16::from(reg_bundle_size),
        };
        let per_cce = 6 / l;
        let mut regs = Vec::with_capacity(6);
        for i in 0..per_cce {
            let bundle = self.bundle_interleaver(cce * per_cce + i, cell_id);
            for k in 0..l {
                regs.push(bundle * l + k);
            }
        }
        Ok(regs)
    }

    /// `(symbol offset in CORESET, index in resource_blocks())` of a REG.
    pub fn reg_position(&self, reg: u16) -> (u8, u16) {
        ((reg % u16::from(self.duration)) as u8, reg / u16::from(self.duration))
    }
}

#[cfg(test)]
mod general_coreset_tests {
    use super::*;

    fn cs(mapping: CceRegMapping, duration: u8, groups: &[bool]) -> ControlResourceSet {
        ControlResourceSet {
            id: 1,
            rb_groups: groups.to_vec(),
            first_rb: 12,
            duration,
            mapping,
            precoder_granularity: PrecoderGranularity::SameAsRegBundle,
            dmrs_scrambling_id: None,
        }
    }

    #[test]
    fn non_interleaved_cce_is_six_consecutive_regs() {
        let c = cs(CceRegMapping::NonInterleaved, 1, &[true; 8]); // 48 RB, 1 symbol -> 8 CCEs
        c.validate(false).unwrap();
        assert_eq!(c.cce_count(), 8);
        assert_eq!(c.cce_regs(3, 0).unwrap(), vec![18, 19, 20, 21, 22, 23]);
        assert_eq!(c.resource_blocks()[0], 12);
        // duration 2: REG numbering is time first.
        let c2 = cs(CceRegMapping::NonInterleaved, 2, &[true; 4]);
        assert_eq!(c2.reg_position(0), (0, 0));
        assert_eq!(c2.reg_position(1), (1, 0));
        assert_eq!(c2.reg_position(5), (1, 2));
    }

    #[test]
    fn interleaved_mapping_is_a_permutation_of_all_regs() {
        for (duration, l, r) in [(1u8, 6u8, 2u8), (1, 2, 3), (2, 2, 2), (2, 6, 3), (3, 3, 2)] {
            let groups = [true; 12]; // 72 RB
            let c = cs(
                CceRegMapping::Interleaved { reg_bundle_size: l, interleaver_size: r, shift_index: None },
                duration,
                &groups,
            );
            c.validate(true).unwrap();
            let mut seen = vec![false; usize::from(c.reg_count())];
            for cce in 0..c.cce_count() {
                for reg in c.cce_regs(cce, 321).unwrap() {
                    assert!(!seen[usize::from(reg)], "REG {reg} used twice (L={l},R={r})");
                    seen[usize::from(reg)] = true;
                }
            }
            assert!(seen.iter().all(|&s| s), "L={l} R={r} d={duration}");
        }
    }

    #[test]
    fn interleaver_matches_clause_formula_for_a_known_point() {
        // N_REG = 6*8 = 48, L=6 -> 8 bundles, R=2 -> C=4. x = 1 -> c=0, r=1 -> f = 1*4+0+shift.
        let c = cs(
            CceRegMapping::Interleaved { reg_bundle_size: 6, interleaver_size: 2, shift_index: Some(3) },
            1,
            &[true; 8],
        );
        assert_eq!(c.cce_regs(1, 0).unwrap()[0], ((4 + 3) % 8) * 6);
        assert_eq!(c.cce_regs(0, 0).unwrap()[0], 3 * 6);
        // shift defaults to the cell id.
        let d = cs(
            CceRegMapping::Interleaved { reg_bundle_size: 6, interleaver_size: 2, shift_index: None },
            1,
            &[true; 8],
        );
        assert_eq!(d.cce_regs(0, 5).unwrap()[0], 5 * 6);
    }

    #[test]
    fn invalid_configurations_are_rejected() {
        let c = cs(CceRegMapping::Interleaved { reg_bundle_size: 3, interleaver_size: 2, shift_index: None }, 1, &[true; 4]);
        assert!(matches!(c.validate(false), Err(ControlResourceSetError::InvalidRegBundleSize(3))));
        let c = cs(CceRegMapping::NonInterleaved, 3, &[true; 4]);
        assert_eq!(c.validate(false), Err(ControlResourceSetError::DurationThreeNeedsPos3));
        let c = cs(CceRegMapping::Interleaved { reg_bundle_size: 6, interleaver_size: 6, shift_index: None }, 1, &[true; 5]);
        assert_eq!(c.validate(false), Err(ControlResourceSetError::InterleaverNotIntegral));
        assert_eq!(cs(CceRegMapping::NonInterleaved, 1, &[false; 3]).validate(false), Err(ControlResourceSetError::InvalidFrequencyResources));
    }

    #[test]
    fn wideband_precoder_bundles_group_contiguous_rbs() {
        let mut mask = [false; 8];
        mask[0] = true;
        mask[1] = true;
        mask[4] = true;
        let c = cs(CceRegMapping::NonInterleaved, 1, &mask);
        let groups = c.wideband_precoder_rb_groups();
        assert_eq!(groups, vec![(0, 12), (24, 30)]);
    }
}

impl ControlResourceSet {
    /// Contiguous RB groups `(start_rb, end_rb_excl)` for `precoderGranularity = allContiguousRBs`
    /// (TS 38.211 §7.3.2.2, `PHY-087`). Each `frequency_domain_resources` bit covers 6 contiguous RBs.
    pub fn wideband_precoder_rb_groups(&self) -> Vec<(usize, usize)> {
        let mut groups = Vec::new();
        let mut cur: Option<(usize, usize)> = None;
        for (i, &on) in self.rb_groups.iter().enumerate() {
            let (s, e) = (i * 6, (i + 1) * 6);
            if on {
                cur = match cur {
                    Some((cs, _)) => Some((cs, e)),
                    None => Some((s, e)),
                };
            } else if let Some(g) = cur.take() {
                groups.push(g);
            }
        }
        if let Some(g) = cur {
            groups.push(g);
        }
        groups
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
