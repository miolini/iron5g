//! Place mapped Type0 PDCCH REGs onto the carrier-wide OFDM slot grid.

use super::dci::{
    encode_pdcch_dci, pack_ra_rnti_dci_1_0, pack_si_rnti_dci_1_0, pack_tc_rnti_dci_1_0,
    DciPolarError, EncodedPdcchDci, PdcchAggregationLevel, RaDciError, RaRntiDciFields, SiDciError,
    SiDciFields, TcDciError, TcRntiDciFields,
};
use super::{
    encode_common_search_space_pdcch, encode_si_rnti_pdcch,
    map_n48_common_search_space_pdcch_candidate, map_n48_type0_pdcch_candidate, Complex64,
    OfdmError, OfdmSlotGrid, PdcchCodeError, PdcchCoresetGrid, PdcchMappingError,
    Sib1RaSearchSpace, SYMBOLS_PER_SLOT,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdcchWaveformError {
    Ofdm(OfdmError),
    DciFields(SiDciError),
    RaDciFields(RaDciError),
    TcDciFields(TcDciError),
    DciCoding(DciPolarError),
    MibEncoding(super::MibEncodeError),
    PdcchCoding(PdcchCodeError),
    Mapping(PdcchMappingError),
    CoresetPlacement(crate::coreset::CoresetPlacementError),
    Timing(crate::coreset::Type0MonitoringError),
    TddTiming(crate::coreset::Type0TimingValidationError),
    Type0OccasionMismatch,
    RaMonitoringOccasionMismatch,
    RaSlotNotDownlink(u16),
    MibDciCoresetMismatch,
    UnsupportedN48Profile,
    PdcchDmrsEpreOffsetOutOfRange(i8),
    InvalidSlot(u16),
    SlotMismatch {
        pdcch_slot: u16,
        ofdm_slot: usize,
    },
    InvalidCarrier {
        resource_blocks: usize,
        fft_size: usize,
    },
    InvalidCoresetGrid,
    ResourceBlockOutsideCarrier {
        resource_block: usize,
        carrier_resource_blocks: usize,
    },
    SymbolOutsideSlot {
        symbol: usize,
    },
    FrequencyBinOutsideFft {
        bin: usize,
        fft_size: usize,
    },
    ResourceElementCollision {
        symbol: usize,
        bin: usize,
    },
}

/// SI-RNTI Type0 PDCCH candidate after coding, resource mapping, carrier
/// placement, and OFDM modulation of the supplied slot grid.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48Type0PdcchTransmission {
    pub dci_payload: Vec<u8>,
    pub coded_dci: EncodedPdcchDci,
    pub coreset_grid: PdcchCoresetGrid,
    pub iq_samples: Vec<Complex64>,
    /// Selected PDCCH DM-RS and data EPRE relative to SSS, in dB.
    /// This does not establish absolute `ss-PBCH-BlockPower` or conducted power.
    pub pdcch_dmrs_epre_to_sss_db: i8,
}

/// Caller-timed RA-RNTI CSS PDCCH candidate after DCI coding, CORESET#0
/// mapping, carrier placement, and OFDM modulation. Absolute PDCCH EPRE and
/// RF power are intentionally not inferred by this profile primitive.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48RaRntiPdcchTransmission {
    pub dci_payload: Vec<u8>,
    pub coded_dci: EncodedPdcchDci,
    pub coreset_grid: PdcchCoresetGrid,
    pub iq_samples: Vec<Complex64>,
}

/// Caller-timed TC-RNTI Type 1 CSS PDCCH candidate after DCI coding,
/// CORESET#0 mapping, and OFDM composition.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48TcRntiPdcchTransmission {
    pub dci_payload: Vec<u8>,
    pub coded_dci: EncodedPdcchDci,
    pub coreset_grid: PdcchCoresetGrid,
    pub iq_samples: Vec<Complex64>,
}

/// One PDCCH emitted by the frame scheduler, with the MIB-derived occasion
/// that caused it. `ssb_candidates` records candidates sharing that occasion;
/// the encoded control candidate is transmitted once for the shared window.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48ScheduledType0Pdcch {
    pub system_frame_number: u16,
    pub slot: u8,
    pub first_symbol: u8,
    pub ssb_candidates: Vec<u8>,
    pub transmission: N48Type0PdcchTransmission,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum N48Type0FrameTransmitError {
    Schedule(crate::coreset::Type0FrameScheduleError),
    Waveform(PdcchWaveformError),
}

/// Compose every MIB-derived Type0 monitoring window in one radio frame into
/// carrier-wide OFDM PDCCH transmissions. Windows sharing a slot and symbol
/// are emitted once, as required by the frame opportunity grouping. This
/// schedules SI-RNTI DCI only; it does not claim that the indicated SIB1
/// PDSCH allocation has been built or transmitted.
#[allow(clippy::too_many_arguments)]
pub fn transmit_n48_type0_si_rnti_frame(
    system_frame_number: u16,
    physical_cell_id: u16,
    mut mib: super::MasterInformationBlock,
    dci_fields: SiDciFields,
    aggregation_level: PdcchAggregationLevel,
    candidate_index: u8,
    pdcch_dmrs_epre_to_sss_db: i8,
) -> Result<Vec<N48ScheduledType0Pdcch>, N48Type0FrameTransmitError> {
    mib.system_frame_number = system_frame_number;
    let opportunities = crate::coreset::n48_40mhz_type0_frame_opportunities(
        &mib,
        system_frame_number,
        crate::timing::N48_CELL_TIMING_PROFILE,
    )
    .map_err(N48Type0FrameTransmitError::Schedule)?;
    let config = super::OfdmConfig {
        numerology: 1,
        fft_size: 4096,
    };
    opportunities
        .into_iter()
        .map(|opportunity| {
            let ssb_index =
                *opportunity
                    .ssb_candidates
                    .first()
                    .ok_or(N48Type0FrameTransmitError::Schedule(
                        crate::coreset::Type0FrameScheduleError::Monitoring(
                            crate::coreset::Type0MonitoringError::InvalidSsbCandidate,
                        ),
                    ))?;
            let mut grid = super::OfdmSlotGrid {
                config,
                slot_in_subframe: usize::from(opportunity.slot % 2),
                symbols: vec![
                    vec![super::Complex64::ZERO; config.fft_size];
                    super::SYMBOLS_PER_SLOT
                ],
            };
            let transmission = transmit_n48_type0_si_rnti_candidate_with_epre(
                &mut grid,
                u16::from(opportunity.slot),
                opportunity.first_symbol,
                ssb_index,
                physical_cell_id,
                mib,
                mib.ssb_subcarrier_offset,
                dci_fields,
                aggregation_level,
                candidate_index,
                pdcch_dmrs_epre_to_sss_db,
            )
            .map_err(N48Type0FrameTransmitError::Waveform)?;
            Ok(N48ScheduledType0Pdcch {
                system_frame_number,
                slot: opportunity.slot,
                first_symbol: opportunity.first_symbol,
                ssb_candidates: opportunity.ssb_candidates,
                transmission,
            })
        })
        .collect()
}

/// Build one standards-derived SI-RNTI PDCCH candidate for the selected 40 MHz
/// n48 profile. The slot and symbol must match one of the two MIB-configured
/// Type0 monitoring occasions for `ssb_index` in the current frame. The
/// default PDCCH DM-RS to SSS EPRE offset is 0 dB; absolute transmit power is
/// not applied.
///
/// `slot_grid` may already contain other channels; the overlay rejects RE
/// collisions. `first_carrier_rb` is derived internally from the configured
/// MIB's CORESET#0 index and FR1 `kSSB` value.
pub fn transmit_n48_type0_si_rnti_candidate(
    slot_grid: &mut OfdmSlotGrid,
    pdcch_slot: u16,
    first_symbol: u8,
    ssb_index: u8,
    physical_cell_id: u16,
    mib: super::MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    dci_fields: SiDciFields,
    aggregation_level: PdcchAggregationLevel,
    candidate_index: u8,
) -> Result<N48Type0PdcchTransmission, PdcchWaveformError> {
    transmit_n48_type0_si_rnti_candidate_with_epre(
        slot_grid,
        pdcch_slot,
        first_symbol,
        ssb_index,
        physical_cell_id,
        mib,
        ssb_subcarrier_offset,
        dci_fields,
        aggregation_level,
        candidate_index,
        0,
    )
}

/// Build a Type0 SI-RNTI candidate with an explicit PDCCH DM-RS to SSS EPRE
/// offset. With no dedicated parameters, TS 38.213 §4.1 permits the UE to
/// assume this ratio is within -8 dB to +8 dB for SI-RNTI DCI format 1_0.
/// This profile applies the same offset to PDCCH data and DM-RS, and defaults
/// to 0 dB; it does not set an absolute transmit power.
#[allow(clippy::too_many_arguments)]
pub fn transmit_n48_type0_si_rnti_candidate_with_epre(
    slot_grid: &mut OfdmSlotGrid,
    pdcch_slot: u16,
    first_symbol: u8,
    ssb_index: u8,
    physical_cell_id: u16,
    mib: super::MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    dci_fields: SiDciFields,
    aggregation_level: PdcchAggregationLevel,
    candidate_index: u8,
    pdcch_dmrs_epre_to_sss_db: i8,
) -> Result<N48Type0PdcchTransmission, PdcchWaveformError> {
    if !(-8..=8).contains(&pdcch_dmrs_epre_to_sss_db) {
        return Err(PdcchWaveformError::PdcchDmrsEpreOffsetOutOfRange(
            pdcch_dmrs_epre_to_sss_db,
        ));
    }
    if slot_grid.config.numerology != 1
        || mib.common_subcarrier_spacing != super::CommonSubcarrierSpacing::Khz30
        || ssb_subcarrier_offset != 8
    {
        return Err(PdcchWaveformError::UnsupportedN48Profile);
    }
    if dci_fields.coreset_zero_index != mib.pdcch_config_sib1.control_resource_set_zero {
        return Err(PdcchWaveformError::MibDciCoresetMismatch);
    }
    mib.encode_bcch_bch()
        .map_err(PdcchWaveformError::MibEncoding)?;
    let (coreset, first_carrier_rb) =
        crate::coreset::n48_40mhz_coreset_placement_for_mib(mib, ssb_subcarrier_offset)
            .map_err(PdcchWaveformError::CoresetPlacement)?;
    crate::coreset::validate_n48_40mhz_type0_timing(
        &mib,
        ssb_subcarrier_offset,
        crate::timing::N48_CELL_TIMING_PROFILE,
    )
    .map_err(PdcchWaveformError::TddTiming)?;
    let occasions = crate::coreset::type0_monitoring_fr1_30khz(
        mib.pdcch_config_sib1.search_space_zero,
        ssb_index,
        coreset.duration_symbols,
    )
    .map_err(PdcchWaveformError::Timing)?;
    let frame_parity = (mib.system_frame_number % 2) as u8;
    let is_occasion = (pdcch_slot == u16::from(occasions.first_slot)
        && frame_parity == occasions.first_frame_parity)
        || (pdcch_slot == u16::from(occasions.second_slot)
            && frame_parity == occasions.second_frame_parity);
    if !is_occasion || first_symbol != occasions.first_symbol {
        return Err(PdcchWaveformError::Type0OccasionMismatch);
    }
    let dci_payload = pack_si_rnti_dci_1_0(dci_fields).map_err(PdcchWaveformError::DciFields)?;
    let coded_dci = encode_pdcch_dci(&dci_payload, 0xffff, aggregation_level)
        .map_err(PdcchWaveformError::DciCoding)?;
    let pdcch_symbols = encode_si_rnti_pdcch(&coded_dci.rate_matched_bits, physical_cell_id)
        .map_err(PdcchWaveformError::PdcchCoding)?;
    let mut coreset_grid = map_n48_type0_pdcch_candidate(
        dci_fields.coreset_zero_index,
        physical_cell_id,
        pdcch_slot,
        first_symbol,
        aggregation_level,
        candidate_index,
        &pdcch_symbols,
    )
    .map_err(PdcchWaveformError::Mapping)?;
    let epre_amplitude = 10.0_f64.powf(f64::from(pdcch_dmrs_epre_to_sss_db) / 20.0);
    for symbol in &mut coreset_grid.subcarriers {
        *symbol = Complex64::new(symbol.re * epre_amplitude, symbol.im * epre_amplitude);
    }
    overlay_pdcch_coreset(
        slot_grid,
        106,
        usize::from(first_carrier_rb),
        pdcch_slot,
        &coreset_grid,
    )?;
    let iq_samples = slot_grid.modulate().map_err(PdcchWaveformError::Ofdm)?;
    Ok(N48Type0PdcchTransmission {
        dci_payload,
        coded_dci,
        coreset_grid,
        iq_samples,
        pdcch_dmrs_epre_to_sss_db,
    })
}

/// Transmit one caller-scheduled RA-RNTI/MsgB-RNTI DCI 1_0 candidate in the
/// configured Type 1 common search space on the selected n48 CORESET#0.
/// `search_space` must be the same Type 1 CSS encoded in SIB1; its slot
/// periodicity, monitoring-symbol bitmap, and candidate count are enforced.
/// The selected cell profile has 7 full downlink slots followed by 3 full
/// uplink slots in each 10-slot TDD period. This emits PDCCH only; the DCI's
/// RAR PDSCH assignment is not built or transmitted here.
#[allow(clippy::too_many_arguments)]
pub fn transmit_n48_ra_rnti_css_candidate(
    slot_grid: &mut OfdmSlotGrid,
    pdcch_slot: u16,
    first_symbol: u8,
    physical_cell_id: u16,
    mib: super::MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    search_space: Sib1RaSearchSpace,
    dci_fields: RaRntiDciFields,
    ra_rnti: u16,
    aggregation_level: PdcchAggregationLevel,
    candidate_index: u8,
) -> Result<N48RaRntiPdcchTransmission, PdcchWaveformError> {
    if slot_grid.config.numerology != 1
        || mib.common_subcarrier_spacing != super::CommonSubcarrierSpacing::Khz30
        || ssb_subcarrier_offset != 8
    {
        return Err(PdcchWaveformError::UnsupportedN48Profile);
    }
    if pdcch_slot >= 20 {
        return Err(PdcchWaveformError::InvalidSlot(pdcch_slot));
    }
    if pdcch_slot % 10 >= u16::from(crate::timing::N48_TDD_DOWNLINK_SLOTS) {
        return Err(PdcchWaveformError::RaSlotNotDownlink(pdcch_slot));
    }
    if dci_fields.coreset_zero_index != mib.pdcch_config_sib1.control_resource_set_zero {
        return Err(PdcchWaveformError::MibDciCoresetMismatch);
    }
    let symbols = search_space
        .monitoring_symbols_at(mib.system_frame_number, pdcch_slot, 1)
        .map_err(|_| PdcchWaveformError::RaMonitoringOccasionMismatch)?
        .ok_or(PdcchWaveformError::RaMonitoringOccasionMismatch)?;
    if usize::from(first_symbol) >= symbols.len() || !symbols[usize::from(first_symbol)] {
        return Err(PdcchWaveformError::RaMonitoringOccasionMismatch);
    }
    mib.encode_bcch_bch()
        .map_err(PdcchWaveformError::MibEncoding)?;
    let (_coreset, first_carrier_rb) =
        crate::coreset::n48_40mhz_coreset_placement_for_mib(mib, ssb_subcarrier_offset)
            .map_err(PdcchWaveformError::CoresetPlacement)?;
    let dci_payload = pack_ra_rnti_dci_1_0(dci_fields).map_err(PdcchWaveformError::RaDciFields)?;
    let coded_dci = encode_pdcch_dci(&dci_payload, ra_rnti, aggregation_level)
        .map_err(PdcchWaveformError::DciCoding)?;
    let pdcch_symbols =
        encode_common_search_space_pdcch(&coded_dci.rate_matched_bits, physical_cell_id)
            .map_err(PdcchWaveformError::PdcchCoding)?;
    let candidate_count = search_space.candidate_count(aggregation_level);
    let coreset_grid = map_n48_common_search_space_pdcch_candidate(
        dci_fields.coreset_zero_index,
        physical_cell_id,
        pdcch_slot,
        first_symbol,
        aggregation_level,
        candidate_count,
        candidate_index,
        &pdcch_symbols,
    )
    .map_err(PdcchWaveformError::Mapping)?;
    overlay_pdcch_coreset(
        slot_grid,
        106,
        usize::from(first_carrier_rb),
        pdcch_slot,
        &coreset_grid,
    )?;
    let iq_samples = slot_grid.modulate().map_err(PdcchWaveformError::Ofdm)?;
    Ok(N48RaRntiPdcchTransmission {
        dci_payload,
        coded_dci,
        coreset_grid,
        iq_samples,
    })
}

/// Transmit TC-RNTI DCI 1_0 in the configured Type 1 common search space for
/// the post-RAR Msg4 assignment. The selected profile is FR1 n48 without
/// shared-spectrum access and with no configured Msg4 ACK repetition factor.
/// Timing, candidate, DCI allocation, and RNTI remain explicit inputs.
#[allow(clippy::too_many_arguments)]
pub fn transmit_n48_tc_rnti_css_candidate(
    slot_grid: &mut OfdmSlotGrid,
    pdcch_slot: u16,
    first_symbol: u8,
    physical_cell_id: u16,
    mib: super::MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    search_space: Sib1RaSearchSpace,
    dci_fields: TcRntiDciFields,
    tc_rnti: u16,
    aggregation_level: PdcchAggregationLevel,
    candidate_index: u8,
) -> Result<N48TcRntiPdcchTransmission, PdcchWaveformError> {
    if slot_grid.config.numerology != 1
        || mib.common_subcarrier_spacing != super::CommonSubcarrierSpacing::Khz30
        || ssb_subcarrier_offset != 8
    {
        return Err(PdcchWaveformError::UnsupportedN48Profile);
    }
    if pdcch_slot >= 20 {
        return Err(PdcchWaveformError::InvalidSlot(pdcch_slot));
    }
    if pdcch_slot % 10 >= u16::from(crate::timing::N48_TDD_DOWNLINK_SLOTS) {
        return Err(PdcchWaveformError::RaSlotNotDownlink(pdcch_slot));
    }
    if tc_rnti == 0 {
        return Err(PdcchWaveformError::TcDciFields(TcDciError::FieldOutOfRange));
    }
    if dci_fields.coreset_zero_index != mib.pdcch_config_sib1.control_resource_set_zero {
        return Err(PdcchWaveformError::MibDciCoresetMismatch);
    }
    let symbols = search_space
        .monitoring_symbols_at(mib.system_frame_number, pdcch_slot, 1)
        .map_err(|_| PdcchWaveformError::RaMonitoringOccasionMismatch)?
        .ok_or(PdcchWaveformError::RaMonitoringOccasionMismatch)?;
    if usize::from(first_symbol) >= symbols.len() || !symbols[usize::from(first_symbol)] {
        return Err(PdcchWaveformError::RaMonitoringOccasionMismatch);
    }
    mib.encode_bcch_bch()
        .map_err(PdcchWaveformError::MibEncoding)?;
    let (_coreset, first_carrier_rb) =
        crate::coreset::n48_40mhz_coreset_placement_for_mib(mib, ssb_subcarrier_offset)
            .map_err(PdcchWaveformError::CoresetPlacement)?;
    let dci_payload = pack_tc_rnti_dci_1_0(dci_fields).map_err(PdcchWaveformError::TcDciFields)?;
    let coded_dci = encode_pdcch_dci(&dci_payload, tc_rnti, aggregation_level)
        .map_err(PdcchWaveformError::DciCoding)?;
    let pdcch_symbols =
        encode_common_search_space_pdcch(&coded_dci.rate_matched_bits, physical_cell_id)
            .map_err(PdcchWaveformError::PdcchCoding)?;
    let candidate_count = search_space.candidate_count(aggregation_level);
    let coreset_grid = map_n48_common_search_space_pdcch_candidate(
        dci_fields.coreset_zero_index,
        physical_cell_id,
        pdcch_slot,
        first_symbol,
        aggregation_level,
        candidate_count,
        candidate_index,
        &pdcch_symbols,
    )
    .map_err(PdcchWaveformError::Mapping)?;
    overlay_pdcch_coreset(
        slot_grid,
        106,
        usize::from(first_carrier_rb),
        pdcch_slot,
        &coreset_grid,
    )?;
    let iq_samples = slot_grid.modulate().map_err(PdcchWaveformError::Ofdm)?;
    Ok(N48TcRntiPdcchTransmission {
        dci_payload,
        coded_dci,
        coreset_grid,
        iq_samples,
    })
}

/// Overlay the selected PDCCH candidate's REGs into a carrier OFDM grid.
///
/// `first_carrier_rb` is the CORESET's first RB relative to carrier RB 0.
/// `pdcch_slot` is the absolute slot number within the 10 ms radio frame; the
/// provided OFDM grid must be for that slot's subframe half. Carrier subcarrier
/// zero-frequency placement follows the symmetric, DC-centered carrier grid.
/// Existing non-zero REs are treated as occupied and cause an error rather than
/// being silently overwritten.
pub fn overlay_pdcch_coreset(
    slot_grid: &mut OfdmSlotGrid,
    carrier_resource_blocks: usize,
    first_carrier_rb: usize,
    pdcch_slot: u16,
    coreset: &PdcchCoresetGrid,
) -> Result<(), PdcchWaveformError> {
    slot_grid
        .config
        .validate()
        .map_err(PdcchWaveformError::Ofdm)?;
    if pdcch_slot >= (10_u16 << slot_grid.config.numerology) {
        return Err(PdcchWaveformError::InvalidSlot(pdcch_slot));
    }
    if usize::from(pdcch_slot % (1_u16 << slot_grid.config.numerology))
        != slot_grid.slot_in_subframe
    {
        return Err(PdcchWaveformError::SlotMismatch {
            pdcch_slot,
            ofdm_slot: slot_grid.slot_in_subframe,
        });
    }
    let Some(carrier_subcarriers) = carrier_resource_blocks.checked_mul(12) else {
        return Err(PdcchWaveformError::InvalidCarrier {
            resource_blocks: carrier_resource_blocks,
            fft_size: slot_grid.config.fft_size,
        });
    };
    if carrier_resource_blocks == 0
        || carrier_subcarriers > slot_grid.config.fft_size
        || slot_grid.symbols.len() != SYMBOLS_PER_SLOT
        || slot_grid
            .symbols
            .iter()
            .any(|symbol| symbol.len() != slot_grid.config.fft_size)
    {
        return Err(PdcchWaveformError::InvalidCarrier {
            resource_blocks: carrier_resource_blocks,
            fft_size: slot_grid.config.fft_size,
        });
    }
    let coreset_rb = usize::from(coreset.resource_blocks);
    let duration = usize::from(coreset.duration_symbols);
    if coreset_rb == 0
        || duration == 0
        || coreset.first_symbol as usize + duration > SYMBOLS_PER_SLOT
        || coreset.subcarriers.len() != coreset_rb * duration * 12
        || coreset.regs.is_empty()
        || coreset
            .regs
            .iter()
            .any(|&reg| usize::from(reg) >= coreset_rb * duration)
        || coreset
            .regs
            .iter()
            .enumerate()
            .any(|(index, reg)| coreset.regs[..index].contains(reg))
    {
        return Err(PdcchWaveformError::InvalidCoresetGrid);
    }
    let Some(coreset_end_rb) = first_carrier_rb.checked_add(coreset_rb) else {
        return Err(PdcchWaveformError::ResourceBlockOutsideCarrier {
            resource_block: usize::MAX,
            carrier_resource_blocks,
        });
    };
    if coreset_end_rb > carrier_resource_blocks {
        return Err(PdcchWaveformError::ResourceBlockOutsideCarrier {
            resource_block: coreset_end_rb,
            carrier_resource_blocks,
        });
    }

    let fft_size = slot_grid.config.fft_size as isize;
    let carrier_dc = (carrier_subcarriers / 2) as isize;
    let mut placements = Vec::with_capacity(coreset.regs.len() * 12);
    for &reg in &coreset.regs {
        let reg = usize::from(reg);
        // TS 38.211 §7.3.2.2: REGs are numbered time-first.
        let duration = usize::from(coreset.duration_symbols);
        let symbol_offset = reg % duration;
        let coreset_rb_offset = reg / duration;
        let symbol = usize::from(coreset.first_symbol) + symbol_offset;
        if symbol >= SYMBOLS_PER_SLOT {
            return Err(PdcchWaveformError::SymbolOutsideSlot { symbol });
        }
        let carrier_rb = first_carrier_rb + coreset_rb_offset;
        for sc in 0..12 {
            let carrier_sc = carrier_rb * 12 + sc;
            let signed_bin = carrier_sc as isize - carrier_dc;
            let bin = signed_bin.rem_euclid(fft_size) as usize;
            if bin >= slot_grid.config.fft_size {
                return Err(PdcchWaveformError::FrequencyBinOutsideFft {
                    bin,
                    fft_size: slot_grid.config.fft_size,
                });
            }
            let local_index = (symbol_offset * coreset_rb + coreset_rb_offset) * 12 + sc;
            placements.push((symbol, bin, local_index));
        }
    }
    for &(symbol, bin, _) in &placements {
        if slot_grid.symbols[symbol][bin] != Complex64::ZERO {
            return Err(PdcchWaveformError::ResourceElementCollision { symbol, bin });
        }
    }
    for (symbol, bin, local_index) in placements {
        slot_grid.symbols[symbol][bin] = coreset.subcarriers[local_index];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::dci::SiIndicator;
    use crate::phy::{CommonSubcarrierSpacing, DmrsTypeAPosition, OfdmConfig, PdcchConfigSib1};

    fn empty_slot(slot: usize) -> OfdmSlotGrid {
        let config = OfdmConfig {
            numerology: 1,
            fft_size: 4096,
        };
        OfdmSlotGrid {
            config,
            slot_in_subframe: slot,
            symbols: vec![vec![Complex64::ZERO; config.fft_size]; SYMBOLS_PER_SLOT],
        }
    }

    fn one_reg_grid() -> PdcchCoresetGrid {
        let mut subcarriers = vec![Complex64::ZERO; 12];
        for (i, value) in subcarriers.iter_mut().enumerate() {
            *value = Complex64::new(i as f64 + 1.0, -(i as f64));
        }
        PdcchCoresetGrid {
            resource_blocks: 1,
            first_symbol: 3,
            duration_symbols: 1,
            cces: vec![0],
            regs: vec![0],
            subcarriers,
        }
    }

    #[test]
    fn overlays_selected_reg_at_carrier_relative_frequency_and_symbol() {
        let mut slot = empty_slot(1);
        let pdcch = one_reg_grid();
        overlay_pdcch_coreset(&mut slot, 106, 44, 1, &pdcch).unwrap();
        let first_bin = (44 * 12) as isize - (106 * 6) as isize;
        for sc in 0..12 {
            let bin = (first_bin + sc as isize).rem_euclid(4096) as usize;
            assert_eq!(slot.symbols[3][bin], pdcch.subcarriers[sc]);
        }
        assert_eq!(slot.symbols[2][3988], Complex64::ZERO);
        assert_eq!(
            slot.modulate().unwrap().len(),
            slot.slot_sample_count().unwrap()
        );
    }

    #[test]
    fn rejects_wrong_slot_and_existing_resource_element() {
        let pdcch = one_reg_grid();
        let mut wrong_slot = empty_slot(0);
        assert!(matches!(
            overlay_pdcch_coreset(&mut wrong_slot, 106, 44, 1, &pdcch),
            Err(PdcchWaveformError::SlotMismatch { .. })
        ));

        let mut occupied = empty_slot(1);
        occupied.symbols[3][3988] = Complex64::new(1.0, 0.0);
        assert!(matches!(
            overlay_pdcch_coreset(&mut occupied, 106, 44, 1, &pdcch),
            Err(PdcchWaveformError::ResourceElementCollision { .. })
        ));
    }

    #[test]
    fn collision_preflight_leaves_the_whole_slot_unchanged() {
        let mut slot = empty_slot(1);
        let first_bin = (44 * 12) as isize - (106 * 6) as isize;
        let second_reg_bin = (first_bin + 12).rem_euclid(4096) as usize;
        slot.symbols[3][second_reg_bin] = Complex64::new(1.0, 0.0);
        let before = slot.clone();
        let grid = PdcchCoresetGrid {
            resource_blocks: 2,
            first_symbol: 3,
            duration_symbols: 1,
            cces: vec![0],
            regs: vec![0, 1],
            subcarriers: vec![Complex64::new(1.0, 1.0); 24],
        };
        assert!(matches!(
            overlay_pdcch_coreset(&mut slot, 106, 44, 1, &grid),
            Err(PdcchWaveformError::ResourceElementCollision { .. })
        ));
        assert_eq!(slot, before);
    }

    #[test]
    fn rejects_coreset_outside_carrier() {
        let mut slot = empty_slot(1);
        assert!(matches!(
            overlay_pdcch_coreset(&mut slot, 106, 106, 1, &one_reg_grid()),
            Err(PdcchWaveformError::ResourceBlockOutsideCarrier { .. })
        ));
    }

    #[test]
    fn composes_si_rnti_dci_through_modulated_type0_candidate() {
        let mut slot = empty_slot(0);
        let mib = super::super::MasterInformationBlock {
            system_frame_number: 0,
            common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
            ssb_subcarrier_offset: 8,
            dmrs_type_a_position: DmrsTypeAPosition::Symbol2,
            pdcch_config_sib1: PdcchConfigSib1 {
                control_resource_set_zero: 0,
                search_space_zero: 1,
            },
            cell_barred: false,
            intra_frequency_reselection_allowed: true,
            spare: 0,
        };
        let tx = transmit_n48_type0_si_rnti_candidate_with_epre(
            &mut slot,
            0,
            0,
            0,
            321,
            mib,
            8,
            SiDciFields {
                coreset_zero_index: 0,
                start_rb: 0,
                length_rbs: 24,
                time_domain_assignment: 0,
                vrb_to_prb_mapping: 0,
                mcs: 0,
                redundancy_version: 0,
                si_indicator: SiIndicator::Sib1,
            },
            PdcchAggregationLevel::Four,
            0,
            6,
        )
        .unwrap();

        assert_eq!(tx.coded_dci.rate_matched_bits.len(), 432);
        assert_eq!(tx.coreset_grid.cces, vec![0, 1, 2, 3]);
        assert_eq!(tx.iq_samples.len(), slot.slot_sample_count().unwrap());
        assert_eq!(tx.pdcch_dmrs_epre_to_sss_db, 6);
        let expected_amplitude = 10.0_f64.powf(6.0 / 20.0);
        assert!(tx
            .coreset_grid
            .subcarriers
            .iter()
            .filter(|symbol| **symbol != Complex64::ZERO)
            .all(|symbol| (symbol.re.hypot(symbol.im) - expected_amplitude).abs() < 1e-12));
        // A flat complex channel gain checks that the receiver estimates and
        // removes amplitude/phase from PDCCH DM-RS before decoding.
        let channel = Complex64::new(0.73, -0.41);
        let received_iq = tx
            .iq_samples
            .iter()
            .map(|sample| sample.mul(channel))
            .collect::<Vec<_>>();
        let demodulated =
            OfdmSlotGrid::demodulate(slot.config, slot.slot_in_subframe, &received_iq).unwrap();
        for (actual_symbol, expected_symbol) in demodulated.symbols.iter().zip(&slot.symbols) {
            for (actual, expected) in actual_symbol.iter().zip(expected_symbol) {
                let expected = expected.mul(channel);
                assert!((actual.re - expected.re).abs() < 1e-9);
                assert!((actual.im - expected.im).abs() < 1e-9);
            }
        }
        let received = crate::phy::receive_n48_type0_si_rnti_candidate(
            &demodulated,
            0,
            0,
            0,
            321,
            mib,
            8,
            0,
            PdcchAggregationLevel::Four,
            0,
        )
        .unwrap();
        assert_eq!(received.payload, tx.dci_payload);
        assert_eq!(received.cces, tx.coreset_grid.cces);
        assert_eq!(received.channel_estimates.len(), tx.coreset_grid.regs.len());
    }

    #[test]
    fn frame_scheduler_emits_and_receives_only_derived_windows() {
        let mib = super::super::MasterInformationBlock {
            system_frame_number: 0,
            common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
            ssb_subcarrier_offset: 8,
            dmrs_type_a_position: DmrsTypeAPosition::Symbol2,
            pdcch_config_sib1: PdcchConfigSib1 {
                control_resource_set_zero: 0,
                search_space_zero: 1,
            },
            cell_barred: false,
            intra_frequency_reselection_allowed: true,
            spare: 0,
        };
        let fields = SiDciFields {
            coreset_zero_index: 0,
            start_rb: 0,
            length_rbs: 24,
            time_domain_assignment: 0,
            vrb_to_prb_mapping: 0,
            mcs: 0,
            redundancy_version: 0,
            si_indicator: SiIndicator::Sib1,
        };
        let expected = crate::coreset::n48_40mhz_type0_frame_opportunities(
            &mib,
            0,
            crate::timing::N48_CELL_TIMING_PROFILE,
        )
        .unwrap();
        let scheduled = transmit_n48_type0_si_rnti_frame(
            0,
            321,
            mib,
            fields,
            PdcchAggregationLevel::Four,
            0,
            0,
        )
        .unwrap();
        assert_eq!(scheduled.len(), expected.len());
        for (entry, opportunity) in scheduled.iter().zip(expected) {
            assert_eq!(entry.system_frame_number, 0);
            assert_eq!(entry.slot, opportunity.slot);
            assert_eq!(entry.first_symbol, opportunity.first_symbol);
            assert_eq!(entry.ssb_candidates, opportunity.ssb_candidates);
            assert!(!entry.transmission.dci_payload.is_empty());
            assert_eq!(
                entry.transmission.iq_samples.len(),
                empty_slot(usize::from(entry.slot % 2))
                    .slot_sample_count()
                    .unwrap()
            );
            let grid = OfdmSlotGrid::demodulate(
                OfdmConfig {
                    numerology: 1,
                    fft_size: 4096,
                },
                usize::from(entry.slot % 2),
                &entry.transmission.iq_samples,
            )
            .unwrap();
            let received = crate::phy::receive_n48_type0_si_rnti_candidate(
                &grid,
                u16::from(entry.slot),
                entry.first_symbol,
                entry.ssb_candidates[0],
                321,
                super::super::MasterInformationBlock {
                    system_frame_number: 0,
                    ..mib
                },
                8,
                fields.coreset_zero_index,
                PdcchAggregationLevel::Four,
                0,
            )
            .unwrap();
            assert_eq!(received.payload, entry.transmission.dci_payload);
        }
    }

    #[test]
    fn rejects_pdcch_epre_outside_the_ue_assumption_range() {
        let mut slot = empty_slot(0);
        let mib = super::super::MasterInformationBlock {
            system_frame_number: 0,
            common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
            ssb_subcarrier_offset: 8,
            dmrs_type_a_position: DmrsTypeAPosition::Symbol2,
            pdcch_config_sib1: PdcchConfigSib1 {
                control_resource_set_zero: 0,
                search_space_zero: 1,
            },
            cell_barred: false,
            intra_frequency_reselection_allowed: true,
            spare: 0,
        };
        let fields = SiDciFields {
            coreset_zero_index: 0,
            start_rb: 0,
            length_rbs: 24,
            time_domain_assignment: 0,
            vrb_to_prb_mapping: 0,
            mcs: 0,
            redundancy_version: 0,
            si_indicator: SiIndicator::Sib1,
        };
        assert_eq!(
            transmit_n48_type0_si_rnti_candidate_with_epre(
                &mut slot,
                0,
                0,
                0,
                321,
                mib,
                8,
                fields,
                PdcchAggregationLevel::Four,
                0,
                9,
            ),
            Err(PdcchWaveformError::PdcchDmrsEpreOffsetOutOfRange(9))
        );
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
