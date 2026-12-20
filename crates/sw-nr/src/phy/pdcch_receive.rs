//! UE-side Type0 SI-RNTI PDCCH candidate extraction and decoding.

use super::dci::{
    decode_pdcch_dci, si_rnti_dci_1_0_payload_bits, tc_rnti_dci_1_0_payload_bits,
    unpack_ra_rnti_dci_1_0, unpack_tc_rnti_dci_1_0, DciDecodeError, PdcchAggregationLevel,
    RaDciError, SiDciError, TcDciError, TcRntiDciFields,
};
use super::gold::{gold_sequence, GoldSequenceError};
use super::{
    map_n48_common_search_space_pdcch_candidate, map_n48_type0_pdcch_candidate,
    n48_type0_pdcch_candidate_count, Complex64, OfdmSlotGrid, PdcchMappingError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdcchReceiveError {
    InvalidProfile,
    InvalidCellId,
    InvalidGrid,
    WrongSlot,
    WrongOccasion,
    Placement(crate::coreset::CoresetPlacementError),
    Timing(crate::coreset::Type0MonitoringError),
    Tdd(crate::coreset::Type0TimingValidationError),
    Mapping(PdcchMappingError),
    Gold(GoldSequenceError),
    MissingDmrs { symbol: u8, resource_block: u8 },
    InvalidChannelEstimate { symbol: u8, resource_block: u8 },
    DciFields(SiDciError),
    RaDciFields(RaDciError),
    TcDciFields(TcDciError),
    Dci(DciDecodeError),
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedPdcchCandidate {
    pub payload: Vec<u8>,
    pub cces: Vec<u8>,
    pub aggregation_level: PdcchAggregationLevel,
    pub candidate_index: u8,
    /// Least-squares complex channel estimates, one per selected (symbol, RB).
    pub channel_estimates: Vec<(u8, u8, Complex64)>,
}

/// Extract and decode one configured SI-RNTI Type0 candidate from a
/// demodulated carrier grid. Timing/CFO acquisition must already have aligned
/// the slot. Uses per-REG DM-RS least-squares channel estimation and SC polar
/// decoding; CRC24C with SI-RNTI is mandatory for acceptance.
pub fn receive_n48_type0_si_rnti_candidate(
    grid: &OfdmSlotGrid,
    pdcch_slot: u16,
    first_symbol: u8,
    ssb_index: u8,
    physical_cell_id: u16,
    mib: super::MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    coreset_zero_index: u8,
    aggregation: PdcchAggregationLevel,
    candidate_index: u8,
) -> Result<DecodedPdcchCandidate, PdcchReceiveError> {
    if grid.config.numerology != 1
        || ssb_subcarrier_offset != 8
        || mib.common_subcarrier_spacing != super::CommonSubcarrierSpacing::Khz30
        || coreset_zero_index != mib.pdcch_config_sib1.control_resource_set_zero
    {
        return Err(PdcchReceiveError::InvalidProfile);
    }
    if physical_cell_id > 1007 {
        return Err(PdcchReceiveError::InvalidCellId);
    }
    if grid.config.validate().is_err()
        || grid.symbols.len() != super::SYMBOLS_PER_SLOT
        || grid
            .symbols
            .iter()
            .any(|symbol| symbol.len() != grid.config.fft_size)
    {
        return Err(PdcchReceiveError::InvalidGrid);
    }
    if pdcch_slot >= 20 || pdcch_slot as usize % 2 != grid.slot_in_subframe {
        return Err(PdcchReceiveError::WrongSlot);
    }
    let (coreset, first_carrier_rb) =
        crate::coreset::n48_40mhz_coreset_placement_for_mib(mib, ssb_subcarrier_offset)
            .map_err(PdcchReceiveError::Placement)?;
    crate::coreset::validate_n48_40mhz_type0_timing(
        &mib,
        ssb_subcarrier_offset,
        crate::timing::N48_CELL_TIMING_PROFILE,
    )
    .map_err(PdcchReceiveError::Tdd)?;
    let occasions = crate::coreset::type0_monitoring_fr1_30khz(
        mib.pdcch_config_sib1.search_space_zero,
        ssb_index,
        coreset.duration_symbols,
    )
    .map_err(PdcchReceiveError::Timing)?;
    let parity = (mib.system_frame_number % 2) as u8;
    if !((pdcch_slot == u16::from(occasions.first_slot) && parity == occasions.first_frame_parity)
        || (pdcch_slot == u16::from(occasions.second_slot)
            && parity == occasions.second_frame_parity))
        || first_symbol != occasions.first_symbol
    {
        return Err(PdcchReceiveError::WrongOccasion);
    }

    // The mapper supplies exact candidate REG ordering and locally generated
    // reference symbols; zero data symbols are only a mapping template.
    let template = map_n48_type0_pdcch_candidate(
        coreset_zero_index,
        physical_cell_id,
        pdcch_slot,
        first_symbol,
        aggregation,
        candidate_index,
        &vec![Complex64::ZERO; aggregation.coded_bits() / 2],
    )
    .map_err(PdcchReceiveError::Mapping)?;
    let carrier_subcarriers = 106 * 12;
    let carrier_dc = (carrier_subcarriers / 2) as isize;
    let fft_size = grid.config.fft_size as isize;
    let sample = |symbol_offset: usize, rb: usize, sc: usize| -> Complex64 {
        let carrier_sc = (usize::from(first_carrier_rb) + rb) * 12 + sc;
        let bin = ((carrier_sc as isize - carrier_dc).rem_euclid(fft_size)) as usize;
        grid.symbols[usize::from(first_symbol) + symbol_offset][bin]
    };
    let mut estimates = Vec::new();
    let mut llrs = Vec::<(u16, u8, f64, f64)>::with_capacity(aggregation.coded_bits() / 2);
    for &reg in &template.regs {
        let reg = usize::from(reg);
        // TS 38.211 §7.3.2.2: REGs are numbered time-first.
        let duration = usize::from(template.duration_symbols);
        let symbol_offset = reg % duration;
        let rb = reg / duration;
        let mut numerator = Complex64::ZERO;
        let mut denominator = 0.0;
        for sc in [1usize, 5, 9] {
            let expected = template.at(symbol_offset as u8, rb as u8, sc as u8).ok_or(
                PdcchReceiveError::MissingDmrs {
                    symbol: symbol_offset as u8,
                    resource_block: rb as u8,
                },
            )?;
            let received = sample(symbol_offset, rb, sc);
            numerator.re += received.re * expected.re + received.im * expected.im;
            numerator.im += received.im * expected.re - received.re * expected.im;
            denominator += expected.re * expected.re + expected.im * expected.im;
        }
        if denominator <= 0.0 {
            return Err(PdcchReceiveError::MissingDmrs {
                symbol: symbol_offset as u8,
                resource_block: rb as u8,
            });
        }
        let h = Complex64::new(numerator.re / denominator, numerator.im / denominator);
        let h2 = h.re * h.re + h.im * h.im;
        if !h2.is_finite() || h2 < 1e-18 {
            return Err(PdcchReceiveError::InvalidChannelEstimate {
                symbol: symbol_offset as u8,
                resource_block: rb as u8,
            });
        }
        estimates.push((symbol_offset as u8, rb as u8, h));
        for sc in 0..12usize {
            if matches!(sc, 1 | 5 | 9) {
                continue;
            }
            let rx = sample(symbol_offset, rb, sc);
            let equalized_re = (rx.re * h.re + rx.im * h.im) / h2;
            let equalized_im = (rx.im * h.re - rx.re * h.im) / h2;
            llrs.push((
                (rb * 12 + sc) as u16,
                symbol_offset as u8,
                equalized_re,
                equalized_im,
            ));
        }
    }
    // TS 38.211 7.3.2.5 order: first k, then l (same as phy::pdcch).
    llrs.sort_unstable_by_key(|&(subcarrier, symbol, _, _)| (symbol, subcarrier));
    let mut soft: Vec<f64> = llrs
        .into_iter()
        .flat_map(|(_, _, re, im)| [re, im])
        .collect();
    let scramble =
        gold_sequence(u32::from(physical_cell_id), soft.len()).map_err(PdcchReceiveError::Gold)?;
    for (llr, bit) in soft.iter_mut().zip(scramble) {
        if bit != 0 {
            *llr = -*llr;
        }
    }

    let payload_bits =
        si_rnti_dci_1_0_payload_bits(coreset_zero_index).map_err(PdcchReceiveError::DciFields)?;
    let payload = decode_pdcch_dci(&soft, payload_bits, 0xffff).map_err(PdcchReceiveError::Dci)?;
    Ok(DecodedPdcchCandidate {
        payload,
        cces: template.cces,
        aggregation_level: aggregation,
        candidate_index,
        channel_estimates: estimates,
    })
}

/// Blindly examine every configured Type0 SI-RNTI candidate supported by the
/// selected profile and return only candidates that pass the SI-RNTI CRC24C.
/// This scans one already-aligned monitoring occasion; it does not search
/// slots, SSB candidates, or timing/frequency offsets.
pub fn receive_n48_type0_si_rnti_candidates(
    grid: &OfdmSlotGrid,
    pdcch_slot: u16,
    first_symbol: u8,
    ssb_index: u8,
    physical_cell_id: u16,
    mib: super::MasterInformationBlock,
    ssb_subcarrier_offset: u8,
) -> Result<Vec<DecodedPdcchCandidate>, PdcchReceiveError> {
    let coreset_zero_index = mib.pdcch_config_sib1.control_resource_set_zero;
    let mut decoded_candidates = Vec::new();
    for aggregation in [
        PdcchAggregationLevel::Four,
        PdcchAggregationLevel::Eight,
        PdcchAggregationLevel::Sixteen,
    ] {
        let count = n48_type0_pdcch_candidate_count(coreset_zero_index, aggregation)
            .map_err(PdcchReceiveError::Mapping)?;
        for candidate_index in 0..count {
            match receive_n48_type0_si_rnti_candidate(
                grid,
                pdcch_slot,
                first_symbol,
                ssb_index,
                physical_cell_id,
                mib,
                ssb_subcarrier_offset,
                coreset_zero_index,
                aggregation,
                candidate_index,
            ) {
                Ok(candidate) => decoded_candidates.push(candidate),
                // An empty candidate has no usable DM-RS estimate. Treat it
                // as a blind-decode miss and continue to the next candidate.
                Err(
                    PdcchReceiveError::Dci(_) | PdcchReceiveError::InvalidChannelEstimate { .. },
                ) => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(decoded_candidates)
}

/// Receive one configured Type 1 common-search-space RA-RNTI/MsgB-RNTI DCI
/// candidate from an already aligned CORESET#0 slot grid. The caller supplies
/// the SIB1-advertised candidate count and monitoring symbol; CRC validation
/// against the supplied RNTI gates acceptance.
pub fn receive_n48_ra_rnti_css_candidate(
    grid: &OfdmSlotGrid,
    pdcch_slot: u16,
    first_symbol: u8,
    physical_cell_id: u16,
    mib: super::MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    search_space: super::Sib1RaSearchSpace,
    aggregation_level: PdcchAggregationLevel,
    candidate_index: u8,
    ra_rnti: u16,
) -> Result<DecodedPdcchCandidate, PdcchReceiveError> {
    if grid.config.numerology != 1
        || ssb_subcarrier_offset != 8
        || mib.common_subcarrier_spacing != super::CommonSubcarrierSpacing::Khz30
    {
        return Err(PdcchReceiveError::InvalidProfile);
    }
    if physical_cell_id > 1007 {
        return Err(PdcchReceiveError::InvalidCellId);
    }
    if grid.config.validate().is_err()
        || grid.symbols.len() != super::SYMBOLS_PER_SLOT
        || grid
            .symbols
            .iter()
            .any(|symbol| symbol.len() != grid.config.fft_size)
    {
        return Err(PdcchReceiveError::InvalidGrid);
    }
    if pdcch_slot >= 20 || usize::from(pdcch_slot) % 2 != grid.slot_in_subframe {
        return Err(PdcchReceiveError::WrongSlot);
    }
    if pdcch_slot % 10 >= u16::from(crate::timing::N48_TDD_DOWNLINK_SLOTS) {
        return Err(PdcchReceiveError::WrongOccasion);
    }
    let symbols = search_space
        .monitoring_symbols_at(mib.system_frame_number, pdcch_slot, 1)
        .map_err(|_| PdcchReceiveError::WrongOccasion)?
        .ok_or(PdcchReceiveError::WrongOccasion)?;
    if first_symbol >= 14 || !symbols[usize::from(first_symbol)] {
        return Err(PdcchReceiveError::WrongOccasion);
    }
    let coreset_zero_index = mib.pdcch_config_sib1.control_resource_set_zero;
    let (_coreset, first_carrier_rb) =
        crate::coreset::n48_40mhz_coreset_placement_for_mib(mib, ssb_subcarrier_offset)
            .map_err(PdcchReceiveError::Placement)?;
    let candidate_count = search_space.candidate_count(aggregation_level);
    let template = map_n48_common_search_space_pdcch_candidate(
        coreset_zero_index,
        physical_cell_id,
        pdcch_slot,
        first_symbol,
        aggregation_level,
        candidate_count,
        candidate_index,
        &vec![Complex64::ZERO; aggregation_level.coded_bits() / 2],
    )
    .map_err(PdcchReceiveError::Mapping)?;
    let carrier_subcarriers = 106 * 12;
    let carrier_dc = (carrier_subcarriers / 2) as isize;
    let fft_size = grid.config.fft_size as isize;
    let sample = |symbol_offset: usize, rb: usize, sc: usize| -> Complex64 {
        let carrier_sc = (usize::from(first_carrier_rb) + rb) * 12 + sc;
        let bin = ((carrier_sc as isize - carrier_dc).rem_euclid(fft_size)) as usize;
        grid.symbols[usize::from(first_symbol) + symbol_offset][bin]
    };
    let mut estimates = Vec::new();
    let mut llrs = Vec::<(u16, u8, f64, f64)>::with_capacity(aggregation_level.coded_bits() / 2);
    for &reg in &template.regs {
        let reg = usize::from(reg);
        // TS 38.211 §7.3.2.2: REGs are numbered time-first.
        let duration = usize::from(template.duration_symbols);
        let symbol_offset = reg % duration;
        let rb = reg / duration;
        let mut numerator = Complex64::ZERO;
        let mut denominator = 0.0;
        for sc in [1usize, 5, 9] {
            let expected = template.at(symbol_offset as u8, rb as u8, sc as u8).ok_or(
                PdcchReceiveError::MissingDmrs {
                    symbol: symbol_offset as u8,
                    resource_block: rb as u8,
                },
            )?;
            let received = sample(symbol_offset, rb, sc);
            numerator.re += received.re * expected.re + received.im * expected.im;
            numerator.im += received.im * expected.re - received.re * expected.im;
            denominator += expected.re * expected.re + expected.im * expected.im;
        }
        if denominator <= 0.0 {
            return Err(PdcchReceiveError::MissingDmrs {
                symbol: symbol_offset as u8,
                resource_block: rb as u8,
            });
        }
        let h = Complex64::new(numerator.re / denominator, numerator.im / denominator);
        let h2 = h.re * h.re + h.im * h.im;
        if !h2.is_finite() || h2 < 1e-18 {
            return Err(PdcchReceiveError::InvalidChannelEstimate {
                symbol: symbol_offset as u8,
                resource_block: rb as u8,
            });
        }
        estimates.push((symbol_offset as u8, rb as u8, h));
        for sc in 0..12usize {
            if matches!(sc, 1 | 5 | 9) {
                continue;
            }
            let rx = sample(symbol_offset, rb, sc);
            let equalized_re = (rx.re * h.re + rx.im * h.im) / h2;
            let equalized_im = (rx.im * h.re - rx.re * h.im) / h2;
            llrs.push((
                (rb * 12 + sc) as u16,
                symbol_offset as u8,
                equalized_re,
                equalized_im,
            ));
        }
    }
    // TS 38.211 7.3.2.5 order: first k, then l (same as phy::pdcch).
    llrs.sort_unstable_by_key(|&(subcarrier, symbol, _, _)| (symbol, subcarrier));
    let mut soft: Vec<f64> = llrs
        .into_iter()
        .flat_map(|(_, _, re, im)| [re, im])
        .collect();
    let scramble =
        gold_sequence(u32::from(physical_cell_id), soft.len()).map_err(PdcchReceiveError::Gold)?;
    for (llr, bit) in soft.iter_mut().zip(scramble) {
        if bit != 0 {
            *llr = -*llr;
        }
    }
    let payload_bits =
        si_rnti_dci_1_0_payload_bits(coreset_zero_index).map_err(PdcchReceiveError::DciFields)?;
    let payload = decode_pdcch_dci(&soft, payload_bits, ra_rnti).map_err(PdcchReceiveError::Dci)?;
    // Validate the RIV, reserved tail, and field widths before accepting this
    // candidate as a usable RA-RNTI DCI.
    unpack_ra_rnti_dci_1_0(&payload, coreset_zero_index).map_err(PdcchReceiveError::RaDciFields)?;
    Ok(DecodedPdcchCandidate {
        payload,
        cces: template.cces,
        aggregation_level,
        candidate_index,
        channel_estimates: estimates,
    })
}

/// Receive one configured TC-RNTI Type 1 CSS DCI 1_0 candidate from an
/// aligned n48 slot. CRC24C masked with TC-RNTI gates acceptance; the returned
/// payload is parsed using the selected no-shared-spectrum Release 19 fields.
#[allow(clippy::too_many_arguments)]
pub fn receive_n48_tc_rnti_css_candidate(
    grid: &OfdmSlotGrid,
    pdcch_slot: u16,
    first_symbol: u8,
    physical_cell_id: u16,
    mib: super::MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    search_space: super::Sib1RaSearchSpace,
    aggregation_level: PdcchAggregationLevel,
    candidate_index: u8,
    tc_rnti: u16,
) -> Result<(DecodedPdcchCandidate, TcRntiDciFields), PdcchReceiveError> {
    if grid.config.numerology != 1
        || ssb_subcarrier_offset != 8
        || mib.common_subcarrier_spacing != super::CommonSubcarrierSpacing::Khz30
    {
        return Err(PdcchReceiveError::InvalidProfile);
    }
    if physical_cell_id > 1007 {
        return Err(PdcchReceiveError::InvalidCellId);
    }
    if tc_rnti == 0 {
        return Err(PdcchReceiveError::TcDciFields(TcDciError::FieldOutOfRange));
    }
    if grid.config.validate().is_err()
        || grid.symbols.len() != super::SYMBOLS_PER_SLOT
        || grid
            .symbols
            .iter()
            .any(|symbol| symbol.len() != grid.config.fft_size)
    {
        return Err(PdcchReceiveError::InvalidGrid);
    }
    if pdcch_slot >= 20 || usize::from(pdcch_slot) % 2 != grid.slot_in_subframe {
        return Err(PdcchReceiveError::WrongSlot);
    }
    if pdcch_slot % 10 >= u16::from(crate::timing::N48_TDD_DOWNLINK_SLOTS) {
        return Err(PdcchReceiveError::WrongOccasion);
    }
    let symbols = search_space
        .monitoring_symbols_at(mib.system_frame_number, pdcch_slot, 1)
        .map_err(|_| PdcchReceiveError::WrongOccasion)?
        .ok_or(PdcchReceiveError::WrongOccasion)?;
    if first_symbol >= 14 || !symbols[usize::from(first_symbol)] {
        return Err(PdcchReceiveError::WrongOccasion);
    }
    let coreset_zero_index = mib.pdcch_config_sib1.control_resource_set_zero;
    let (_coreset, first_carrier_rb) =
        crate::coreset::n48_40mhz_coreset_placement_for_mib(mib, ssb_subcarrier_offset)
            .map_err(PdcchReceiveError::Placement)?;
    let candidate_count = search_space.candidate_count(aggregation_level);
    let template = map_n48_common_search_space_pdcch_candidate(
        coreset_zero_index,
        physical_cell_id,
        pdcch_slot,
        first_symbol,
        aggregation_level,
        candidate_count,
        candidate_index,
        &vec![Complex64::ZERO; aggregation_level.coded_bits() / 2],
    )
    .map_err(PdcchReceiveError::Mapping)?;
    let carrier_subcarriers = 106 * 12;
    let carrier_dc = (carrier_subcarriers / 2) as isize;
    let fft_size = grid.config.fft_size as isize;
    let sample = |symbol_offset: usize, rb: usize, sc: usize| -> Complex64 {
        let carrier_sc = (usize::from(first_carrier_rb) + rb) * 12 + sc;
        let bin = ((carrier_sc as isize - carrier_dc).rem_euclid(fft_size)) as usize;
        grid.symbols[usize::from(first_symbol) + symbol_offset][bin]
    };
    let mut estimates = Vec::new();
    let mut llrs = Vec::<(u16, u8, f64, f64)>::with_capacity(aggregation_level.coded_bits() / 2);
    for &reg in &template.regs {
        let reg = usize::from(reg);
        // TS 38.211 §7.3.2.2: REGs are numbered time-first.
        let duration = usize::from(template.duration_symbols);
        let symbol_offset = reg % duration;
        let rb = reg / duration;
        let mut numerator = Complex64::ZERO;
        let mut denominator = 0.0;
        for sc in [1usize, 5, 9] {
            let expected = template.at(symbol_offset as u8, rb as u8, sc as u8).ok_or(
                PdcchReceiveError::MissingDmrs {
                    symbol: symbol_offset as u8,
                    resource_block: rb as u8,
                },
            )?;
            let received = sample(symbol_offset, rb, sc);
            numerator.re += received.re * expected.re + received.im * expected.im;
            numerator.im += received.im * expected.re - received.re * expected.im;
            denominator += expected.re * expected.re + expected.im * expected.im;
        }
        if denominator <= 0.0 {
            return Err(PdcchReceiveError::MissingDmrs {
                symbol: symbol_offset as u8,
                resource_block: rb as u8,
            });
        }
        let h = Complex64::new(numerator.re / denominator, numerator.im / denominator);
        let h2 = h.re * h.re + h.im * h.im;
        if !h2.is_finite() || h2 < 1e-18 {
            return Err(PdcchReceiveError::InvalidChannelEstimate {
                symbol: symbol_offset as u8,
                resource_block: rb as u8,
            });
        }
        estimates.push((symbol_offset as u8, rb as u8, h));
        for sc in 0..12usize {
            if matches!(sc, 1 | 5 | 9) {
                continue;
            }
            let rx = sample(symbol_offset, rb, sc);
            let equalized_re = (rx.re * h.re + rx.im * h.im) / h2;
            let equalized_im = (rx.im * h.re - rx.re * h.im) / h2;
            llrs.push((
                (rb * 12 + sc) as u16,
                symbol_offset as u8,
                equalized_re,
                equalized_im,
            ));
        }
    }
    // TS 38.211 7.3.2.5 order: first k, then l (same as phy::pdcch).
    llrs.sort_unstable_by_key(|&(subcarrier, symbol, _, _)| (symbol, subcarrier));
    let mut soft: Vec<f64> = llrs
        .into_iter()
        .flat_map(|(_, _, re, im)| [re, im])
        .collect();
    let scramble =
        gold_sequence(u32::from(physical_cell_id), soft.len()).map_err(PdcchReceiveError::Gold)?;
    for (llr, bit) in soft.iter_mut().zip(scramble) {
        if bit != 0 {
            *llr = -*llr;
        }
    }
    let payload_bits =
        tc_rnti_dci_1_0_payload_bits(coreset_zero_index).map_err(PdcchReceiveError::TcDciFields)?;
    let payload = decode_pdcch_dci(&soft, payload_bits, tc_rnti).map_err(PdcchReceiveError::Dci)?;
    let fields = unpack_tc_rnti_dci_1_0(&payload, coreset_zero_index)
        .map_err(PdcchReceiveError::TcDciFields)?;
    Ok((
        DecodedPdcchCandidate {
            payload,
            cces: template.cces,
            aggregation_level,
            candidate_index,
            channel_estimates: estimates,
        },
        fields,
    ))
}

/// Blindly scan the configured Type 1 common-search-space candidates in one
/// aligned RA response monitoring occasion. This does not acquire SFN, slot,
/// CFO, or the PRACH response window.
pub fn receive_n48_ra_rnti_css_candidates(
    grid: &OfdmSlotGrid,
    pdcch_slot: u16,
    first_symbol: u8,
    physical_cell_id: u16,
    mib: super::MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    search_space: super::Sib1RaSearchSpace,
    ra_rnti: u16,
) -> Result<Vec<DecodedPdcchCandidate>, PdcchReceiveError> {
    let mut decoded = Vec::new();
    for aggregation in [
        PdcchAggregationLevel::One,
        PdcchAggregationLevel::Two,
        PdcchAggregationLevel::Four,
        PdcchAggregationLevel::Eight,
        PdcchAggregationLevel::Sixteen,
    ] {
        let count = search_space.candidate_count(aggregation);
        for candidate_index in 0..count {
            match receive_n48_ra_rnti_css_candidate(
                grid,
                pdcch_slot,
                first_symbol,
                physical_cell_id,
                mib,
                ssb_subcarrier_offset,
                search_space,
                aggregation,
                candidate_index,
                ra_rnti,
            ) {
                Ok(candidate) => decoded.push(candidate),
                Err(PdcchReceiveError::Dci(_)) | Err(PdcchReceiveError::RaDciFields(_)) => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(decoded)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
