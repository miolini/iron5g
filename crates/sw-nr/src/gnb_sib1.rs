//! SI-RNTI PDCCH and SIB1 PDSCH composition at the gNB fronthaul boundary.

use crate::coreset::{n48_40mhz_coreset_placement_for_mib, n48_40mhz_type0_frame_opportunities};
use crate::gnb_ssb::{N48SsbBandwidthProfile, N48SsbFronthaulConfig, N48SsbSlotTime};
use crate::mac::{transmit_sib1_pdsch, Sib1PdschTransmitConfig, TransparentMacError};
use crate::oran_fronthaul::{
    encode_ethernet_section_pair, encode_n48_grid_symbol_pair_for_carrier, EncodeError,
    EthernetSectionPair, SymbolTime,
};
use crate::phy::dci::{PdcchAggregationLevel, SiDciFields};
use crate::phy::{
    build_n48_40mhz_ssb_iq, resolve_n48_sib1_pdsch_allocation,
    transmit_n48_type0_si_rnti_candidate_with_epre, Complex64, MasterInformationBlock,
    N48SsbTxConfig, N48SsbTxError, OfdmConfig, OfdmSlotGrid, PdcchWaveformError, Sib1Message,
    Sib1PdschAllocation, Sib1PdschTransmission, Sib1ScheduleError, SYMBOLS_PER_SLOT,
};
use crate::radio::{ProfileError, N48_3600_MHZ_40MHZ_PROFILE};
use crate::timing::{TimingProfileError, N48_CELL_TIMING_PROFILE};

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48Sib1FronthaulConfig {
    pub cell: N48SsbFronthaulConfig,
    pub sib1: Sib1Message,
    pub ssb_index: u8,
    pub dci: SiDciFields,
    pub aggregation_level: PdcchAggregationLevel,
    pub pdcch_candidate_index: u8,
    pub pdcch_dmrs_epre_to_sss_db: i8,
    pub data_scrambling_id: u16,
    pub dmrs_scrambling_id: u16,
    pub dmrs_n_scid: u8,
    pub data_amplitude_scale: f64,
    pub dmrs_amplitude_scale: f64,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48Sib1SlotTransmission {
    pub opportunity_slot: u8,
    pub opportunity_first_symbol: u8,
    pub dci_payload: Vec<u8>,
    pub allocation: Sib1PdschAllocation,
    pub pdsch: Sib1PdschTransmission,
    /// C-plane must precede its matching U-plane frame for every entry.
    pub ethernet_sections: Vec<EthernetSectionPair>,
}

#[derive(Debug, PartialEq)]
pub enum N48Sib1FronthaulError {
    UnsupportedBandwidth,
    InvalidTime,
    Profile(ProfileError),
    Timing(TimingProfileError),
    SsbTransmit(N48SsbTxError),
    NoType0Opportunity {
        frame_sfn: u16,
        slot: u8,
        ssb_index: u8,
    },
    MultipleType0Opportunities,
    Coreset(crate::coreset::CoresetPlacementError),
    Schedule(Sib1ScheduleError),
    Type0Schedule(crate::coreset::Type0FrameScheduleError),
    Pdcch(PdcchWaveformError),
    Mac(TransparentMacError),
    Encode(EncodeError),
    Ethernet(crate::oran_fronthaul::EthernetError),
    InvalidSectionId,
}

/// Compose one MIB-selected Type0 monitoring occasion and its scheduled SIB1
/// transport block into O-RAN Section Type 1 C/U Ethernet frames.
///
/// The caller provides RRC SIB1, DCI, scrambling identities, relative PDCCH
/// EPRE, PDSCH amplitudes, eAxC, Ethernet, IQ scale, and the SFN/slot. This
/// function implements only the configured 40 MHz, 106-PRB profile and the
/// already-supported single-layer/QPSK PDSCH subset. It does not provide a
/// continuous SI scheduler, generic RRC defaults, or Release 20 conformance.
pub fn encode_n48_sib1_type0_slot(
    config: N48Sib1FronthaulConfig,
    time: N48SsbSlotTime,
) -> Result<N48Sib1SlotTransmission, N48Sib1FronthaulError> {
    if config.cell.bandwidth != N48SsbBandwidthProfile::Mhz40 {
        return Err(N48Sib1FronthaulError::UnsupportedBandwidth);
    }
    if time.system_frame_number > 1023
        || time.frame_id != time.system_frame_number as u8
        || time.subframe_id > 9
        || time.slot_id > 1
        || config.ssb_index > 7
    {
        return Err(N48Sib1FronthaulError::InvalidTime);
    }
    let profile = N48_3600_MHZ_40MHZ_PROFILE;
    profile.validate().map_err(N48Sib1FronthaulError::Profile)?;
    let mib = MasterInformationBlock {
        system_frame_number: time.system_frame_number,
        ..config.cell.mib
    };
    let ofdm = config.cell.ofdm;
    let slot_in_frame = u16::from(time.subframe_id) * 2 + u16::from(time.slot_id);
    let opportunities = n48_40mhz_type0_frame_opportunities(
        &mib,
        time.system_frame_number,
        N48_CELL_TIMING_PROFILE,
    )
    .map_err(N48Sib1FronthaulError::Type0Schedule)?;
    let mut matching = opportunities.into_iter().filter(|opportunity| {
        u16::from(opportunity.slot) == slot_in_frame
            && opportunity.ssb_candidates.contains(&config.ssb_index)
    });
    let opportunity = matching
        .next()
        .ok_or(N48Sib1FronthaulError::NoType0Opportunity {
            frame_sfn: time.system_frame_number,
            slot: slot_in_frame as u8,
            ssb_index: config.ssb_index,
        })?;
    if matching.next().is_some() {
        return Err(N48Sib1FronthaulError::MultipleType0Opportunities);
    }
    let mut grid = empty_40mhz_grid(ofdm, usize::from(time.slot_id));

    // Include every SSB candidate scheduled in this 20 ms window and slot.
    // Odd SFNs carry no SSB burst for the selected periodicity.
    if time.system_frame_number % 2 == 0 {
        let schedules = N48_CELL_TIMING_PROFILE
            .candidate_times(profile)
            .map_err(N48Sib1FronthaulError::Timing)?;
        for schedule in schedules
            .into_iter()
            .filter(|candidate| usize::from(candidate.slot_in_period) == usize::from(slot_in_frame))
        {
            let mut ssb_mib = mib;
            ssb_mib.system_frame_number = time.system_frame_number;
            let ssb = build_n48_40mhz_ssb_iq(N48SsbTxConfig {
                physical_cell_id: config.cell.physical_cell_id,
                mib: ssb_mib,
                candidate_index: schedule.candidate_index,
                type0_pdcch_repetition_enabled: config.cell.type0_pdcch_repetition_enabled,
                ofdm,
            })
            .map_err(N48Sib1FronthaulError::SsbTransmit)?;
            overlay_grid(&mut grid, &ssb.ofdm_slot.grid);
        }
    }

    let pdcch = transmit_n48_type0_si_rnti_candidate_with_epre(
        &mut grid,
        slot_in_frame,
        opportunity.first_symbol,
        config.ssb_index,
        config.cell.physical_cell_id,
        mib,
        mib.ssb_subcarrier_offset | (profile.pbch_ssb_subcarrier_offset_msb() << 4),
        config.dci,
        config.aggregation_level,
        config.pdcch_candidate_index,
        config.pdcch_dmrs_epre_to_sss_db,
    )
    .map_err(N48Sib1FronthaulError::Pdcch)?;
    let allocation = resolve_n48_sib1_pdsch_allocation(
        mib,
        mib.ssb_subcarrier_offset | (profile.pbch_ssb_subcarrier_offset_msb() << 4),
        config.dci,
    )
    .map_err(N48Sib1FronthaulError::Schedule)?;
    let pdsch = transmit_sib1_pdsch(
        &mut grid,
        &config.sib1,
        Sib1PdschTransmitConfig {
            carrier_subcarriers: usize::from(profile.transmission_bandwidth_prbs) * 12,
            zero_frequency_subcarrier: usize::from(profile.transmission_bandwidth_prbs) * 12 / 2,
            slot_within_frame: slot_in_frame,
            dci: config.dci,
            allocation,
            data_scrambling_id: config.data_scrambling_id,
            dmrs_scrambling_id: config.dmrs_scrambling_id,
            dmrs_n_scid: config.dmrs_n_scid,
            data_amplitude_scale: config.data_amplitude_scale,
            dmrs_amplitude_scale: config.dmrs_amplitude_scale,
        },
    )
    .map_err(N48Sib1FronthaulError::Mac)?;
    let (coreset, coreset_first_prb) = n48_40mhz_coreset_placement_for_mib(
        mib,
        mib.ssb_subcarrier_offset | (profile.pbch_ssb_subcarrier_offset_msb() << 4),
    )
    .map_err(N48Sib1FronthaulError::Coreset)?;
    let ranges = active_prb_ranges(
        &grid,
        &allocation,
        u16::from(coreset_first_prb),
        u16::from(coreset.resource_blocks),
        opportunity.first_symbol,
        coreset.duration_symbols,
        slot_in_frame as usize,
        if time.system_frame_number % 2 == 0 {
            Some((
                profile,
                config.cell.physical_cell_id,
                config.cell.type0_pdcch_repetition_enabled,
            ))
        } else {
            None
        },
        mib,
    )?;
    let mut sections = Vec::new();
    let mut c_sequence = config.cell.cplane_sequence_id;
    let mut u_sequence = config.cell.uplane_sequence_id;
    let mut section_id = 0u16;
    for symbol in 0..SYMBOLS_PER_SLOT {
        for (start_prb, num_prbs) in &ranges[symbol] {
            if section_id > 0x0fff {
                return Err(N48Sib1FronthaulError::InvalidSectionId);
            }
            let pair = encode_n48_grid_symbol_pair_for_carrier(
                config.cell.eaxc_id,
                c_sequence,
                u_sequence,
                section_id,
                *start_prb,
                *num_prbs,
                profile.transmission_bandwidth_prbs,
                SymbolTime {
                    frame_id: time.frame_id,
                    subframe_id: time.subframe_id,
                    slot_id: time.slot_id,
                    symbol_id: symbol as u8,
                },
                &grid,
                config.cell.iq_scale,
            )
            .map_err(N48Sib1FronthaulError::Encode)?;
            sections.push(
                encode_ethernet_section_pair(
                    config.cell.control_ethernet,
                    config.cell.user_ethernet,
                    &pair,
                )
                .map_err(N48Sib1FronthaulError::Ethernet)?,
            );
            c_sequence = c_sequence.wrapping_add(1);
            u_sequence = u_sequence.wrapping_add(1);
            section_id += 1;
        }
    }
    Ok(N48Sib1SlotTransmission {
        opportunity_slot: opportunity.slot,
        opportunity_first_symbol: opportunity.first_symbol,
        dci_payload: pdcch.dci_payload,
        allocation,
        pdsch,
        ethernet_sections: sections,
    })
}

fn empty_40mhz_grid(config: OfdmConfig, slot_in_subframe: usize) -> OfdmSlotGrid {
    OfdmSlotGrid {
        config,
        slot_in_subframe,
        symbols: vec![vec![Complex64::ZERO; config.fft_size]; SYMBOLS_PER_SLOT],
    }
}

fn overlay_grid(destination: &mut OfdmSlotGrid, source: &OfdmSlotGrid) {
    for (dest_symbol, source_symbol) in destination.symbols.iter_mut().zip(&source.symbols) {
        for (dest, source) in dest_symbol.iter_mut().zip(source_symbol) {
            *dest = Complex64::new(dest.re + source.re, dest.im + source.im);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn active_prb_ranges(
    grid: &OfdmSlotGrid,
    allocation: &Sib1PdschAllocation,
    coreset_start_prb: u16,
    coreset_prb_count: u16,
    pdcch_start_symbol: u8,
    pdcch_symbol_count: u8,
    slot_in_frame: usize,
    ssb: Option<(crate::radio::Fr1Profile, u16, bool)>,
    mib: MasterInformationBlock,
) -> Result<[Vec<(u16, u16)>; SYMBOLS_PER_SLOT], N48Sib1FronthaulError> {
    let mut ranges: [Vec<(u16, u16)>; SYMBOLS_PER_SLOT] = core::array::from_fn(|_| Vec::new());
    let pdcch_end = pdcch_start_symbol + pdcch_symbol_count;
    let pdsch_end = allocation.start_symbol + allocation.symbol_count;
    for symbol in 0..SYMBOLS_PER_SLOT {
        if (pdcch_start_symbol..pdcch_end).contains(&(symbol as u8)) {
            ranges[symbol].push((coreset_start_prb, coreset_prb_count));
        }
        if (allocation.start_symbol..pdsch_end).contains(&(symbol as u8)) {
            ranges[symbol].push((allocation.first_prb, allocation.prb_count));
        }
    }
    if let Some((profile, physical_cell_id, type0_repeat)) = ssb {
        let schedules = N48_CELL_TIMING_PROFILE
            .candidate_times(profile)
            .map_err(N48Sib1FronthaulError::Timing)?;
        for schedule in schedules
            .into_iter()
            .filter(|candidate| usize::from(candidate.slot_in_period) == slot_in_frame)
        {
            let ssb = build_n48_40mhz_ssb_iq(N48SsbTxConfig {
                physical_cell_id,
                mib,
                candidate_index: schedule.candidate_index,
                type0_pdcch_repetition_enabled: type0_repeat,
                ofdm: grid.config,
            })
            .map_err(N48Sib1FronthaulError::SsbTransmit)?;
            let start = ssb.carrier_grid.first_subcarrier / 12;
            let end = (ssb.carrier_grid.first_subcarrier + 240).div_ceil(12);
            for ssb_symbol in 0..4 {
                let symbol = usize::from(schedule.first_symbol_in_slot) + ssb_symbol;
                ranges[symbol].push((start as u16, (end - start) as u16));
            }
        }
    }
    for symbol_ranges in &mut ranges {
        symbol_ranges.sort_unstable_by_key(|range| range.0);
        let mut merged: Vec<(u16, u16)> = Vec::new();
        for (start, count) in symbol_ranges.drain(..) {
            let end = start + count;
            if let Some((last_start, last_count)) = merged.last_mut() {
                let last_end = *last_start + *last_count;
                if start <= last_end {
                    *last_count = last_end.max(end) - *last_start;
                    continue;
                }
            }
            merged.push((start, count));
        }
        *symbol_ranges = merged;
    }
    Ok(ranges)
}

/// PRACH configuration index of the lab cells on paired (FDD) FR1 spectrum: TS 38.211 V19.5.0 Table 6.3.3.2-2 index 98, format
/// A1 like the TDD lab index 67 (x = 1, y = 0: every frame, subframe 4, one PRACH slot, six two-symbol occasions). Index 67
/// of the unpaired table is a different configuration in the paired table, so an FDD cell needs its own index.
pub const LAB_PRACH_INDEX_PAIRED: u8 = 98;

/// The lab RACH-ConfigCommon for a carrier: [`lab_rach_config_common`] (index 67 of the unpaired table) on TDD and on FR2-NTN
/// (MODEL: the FR2 table entry is not chosen yet, its Delta f_RA would be 60 / 120 kHz), index [`LAB_PRACH_INDEX_PAIRED`] on
/// FR1 paired spectrum (the NTN carriers).
pub fn lab_rach_config_common_for(tdd: bool, fr2: bool) -> crate::phy::Sib1RachConfigCommon {
    let mut r = lab_rach_config_common();
    if !tdd && !fr2 {
        r.generic.prach_configuration_index = LAB_PRACH_INDEX_PAIRED;
    }
    r
}

/// The PRACH occasion `(s_id, t_id)` of TS 38.321 5.1.3 (first OFDM symbol, first slot in the frame at the numerology of
/// Delta f_RA) of a RACH-ConfigCommon: an occasion the configuration index gives (TS 38.211 6.3.3.2, Table 6.3.3.2-2
/// for FR1 paired spectrum, 6.3.3.2-3 for FR1 unpaired), searched over the 16 frames of the longest PRACH period.
pub fn prach_occasion_ids(rach: &crate::phy::Sib1RachConfigCommon, paired: bool) -> Option<(u8, u8)> {
    use crate::phy::prach_cfg::{occasions_in_frame, PrachBand};
    let band = if paired { PrachBand::Fr1Paired } else { PrachBand::Fr1Unpaired };
    let df = match rach.msg1_subcarrier_spacing {
        Some(crate::phy::Sib1SubcarrierSpacing::Khz15) => 15_000,
        _ => 30_000,
    };
    // the first occasion of the last PRACH slot of the first frame with occasions (index 67: slot 19 of the two slots 18 / 19,
    // the slot the lab PHYs have always used)
    (0..16u16)
        .find_map(|sfn| {
            let occ = occasions_in_frame(band, u16::from(rach.generic.prach_configuration_index), df, sfn).ok()?;
            let last = occ.iter().map(|o| o.slot).max()?;
            occ.into_iter().find(|o| o.slot == last)
        })
        .map(|o| (o.start_symbol, o.slot as u8))
}

/// RACH-ConfigCommon the lab gNB broadcasts: PRACH configuration index 67
/// (TS 38.211 Table 6.3.3.2-3, FR1 unpaired), L_RA = 139 at 30 kHz, 64
/// contention-based preambles (totalNumberOfRA-Preambles absent), response
/// window sl8, preambleTransMax n3, ra-ContentionResolutionTimer sf64.
/// `preamble_received_target_power_dbm` is -100 as in the verified PHY
/// round-trip examples; TBD against the link budget.
pub fn lab_rach_config_common() -> crate::phy::Sib1RachConfigCommon {
    use crate::phy::*;
    Sib1RachConfigCommon {
        generic: Sib1RachConfigGeneric {
            prach_configuration_index: 67,
            msg1_fdm: Sib1RachMsg1Fdm::One,
            msg1_frequency_start: 0,
            zero_correlation_zone_config: 0,
            preamble_received_target_power_dbm: -100,
            preamble_trans_max: Sib1RachPreambleTransMax::N3,
            power_ramping_step: Sib1RachPowerRampingStep::Db2,
            response_window: Sib1RachResponseWindow::Sl8,
        },
        total_number_of_ra_preambles: None,
        ssb_per_rach_occasion: None,
        group_b_configured: None,
        contention_resolution_timer: Sib1RaContentionResolutionTimer::Sf64,
        rsrp_threshold_ssb: None,
        rsrp_threshold_ssb_sul: None,
        prach_root_sequence_index: Sib1PrachRootSequenceIndex::L139(0),
        msg1_subcarrier_spacing: Some(Sib1SubcarrierSpacing::Khz30),
        restricted_set_config: Sib1RestrictedSetConfig::Unrestricted,
        msg3_transform_precoder_enabled: false,
    }
}

/// PUSCH-ConfigCommon of the lab cell: one common time-domain allocation,
/// K2 = 4, mapping type A, SLIV 13 (as in the verified PHY examples).
pub fn lab_pusch_config_common() -> crate::phy::Sib1PuschConfigCommon {
    use crate::phy::*;
    Sib1PuschConfigCommon {
        group_hopping_enabled_transform_precoding: false,
        time_domain_allocations: Some(vec![Sib1PuschTimeDomainAllocation { k2: Some(4), mapping_type: Sib1PdschMappingType::TypeA, start_symbol_and_length: 13 }]),
        msg3_delta_preamble: None,
        p0_nominal_with_grant_dbm: None,
    }
}

/// Common Type-1 RA search space of the lab cell (as in the PHY examples).
pub fn lab_ra_search_space() -> crate::phy::Sib1RaSearchSpace {
    crate::phy::Sib1RaSearchSpace {
        search_space_id: 1,
        period_slots: 1,
        offset_slots: 0,
        monitoring_symbols: [true; 14],
        candidate_counts: [0, 0, 1, 0, 0],
    }
}

/// Lab-cell SIB1 for the n48 40 MHz profile (composition follows
/// `sw-machine/examples/common/n48_sib1.rs`, which is verified over the RF
/// path): cell access info for `mcc`/`mnc`, cell selection info, serving cell
/// common config with the initial BWPs, RACH and PUSCH common configuration,
/// TDD pattern. Returns the BCCH-DL-SCH message bytes with the meaningful bit
/// length (transparent MAC: no MAC header).
pub fn build_lab_sib1_bcch(mcc: [u8; 3], mnc: &[u8], tac: u32, cell_identity: u64) -> Result<crate::phy::UperBitString, String> {
    use crate::phy::*;
    let msg = build_lab_sib1_message(mcc, mnc, tac, cell_identity, 0)?;
    let e = |what: &str, x: &dyn core::fmt::Debug| format!("{what}: {x:?}");
    let sib1 = encode_sib1(&msg).map_err(|x| e("SIB1", &x))?;
    encode_bcch_dl_sch_sib1(&sib1.bytes, sib1.bit_len).map_err(|x| e("BCCH-DL-SCH", &x))
}

/// SIB1 of an NR NTN cell (docs/ntn.md 16.4, TS 38.331 6.2.2 / 5.2.2.4.2): the lab SIB1 with the `nonCriticalExtension`
/// chain v1610 -> v1630 -> v1700 carrying `cellBarredNTN-r17 = notBarred` and the SIB19 entry of `si-SchedulingInfo-v1700`
/// (the network always includes `cellBarredNTN` in an NTN cell; the MIB of that cell says `cellBarred = barred`, which keeps
/// UEs without NTN support off). The typed lab encoder writes the release-15 part, the generic UPER engine
/// (`rrc::engine`, schema `rrc::sibs::SIB1`) re-encodes it with the extension.
/// The frequency information is the NTN carrier's (docs/ntn.md 4.1): `frequencyBandList` = the NTN band in DL and UL,
/// `offsetToPointA`, UL `absoluteFrequencyPointA`, the carrier SCS and N_RB, FDD (no TDD pattern). The PDCCH/RACH/PUSCH
/// common configuration stays the lab cell's (item-level radio, MODEL; TBD with the FDD PHY profile, docs/ntn.md 16.8).
pub fn build_ntn_sib1_bcch(mcc: [u8; 3], mnc: &[u8], tac: u32, cell_identity: u64, sib19: crate::rrc::ntn::Sib19Scheduling, carrier: &sw_ntn_geo::band::Carrier) -> Result<crate::phy::UperBitString, String> {
    build_ntn_sib1_bcch_idle(mcc, mnc, tac, cell_identity, sib19, carrier, &LabIdleSib1::default())
}

/// [`build_ntn_sib1_bcch`] with the idle-mode fields of `idle` (e.g. ssb-PeriodicityServingCell ms160).
pub fn build_ntn_sib1_bcch_idle(mcc: [u8; 3], mnc: &[u8], tac: u32, cell_identity: u64, sib19: crate::rrc::ntn::Sib19Scheduling, carrier: &sw_ntn_geo::band::Carrier, idle: &LabIdleSib1) -> Result<crate::phy::UperBitString, String> {
    use crate::phy::*;
    use crate::rrc::engine::{decode, encode};
    let msg = sib1_message_on(mcc, mnc, tac, cell_identity, 0, idle, &Sib1Carrier::ntn(carrier)?)?;
    let e = |what: &str, x: &dyn core::fmt::Debug| format!("{what}: {x:?}");
    let sib1 = encode_sib1(&msg).map_err(|x| e("SIB1", &x))?;
    let mut v = decode(&crate::rrc::sibs::SIB1, &sib1.bytes).map_err(|x| e("SIB1 (generic decode)", &x))?;
    let ext = crate::rrc::ntn::sib1_ntn_extension_v(crate::rrc::ntn::CellBarredNtn::NotBarred, Some(sib19));
    match &mut v {
        crate::rrc::engine::V::Seq(f) => {
            f.retain(|(k, _)| *k != "nonCriticalExtension");
            f.push(("nonCriticalExtension", ext));
        }
        other => return Err(format!("SIB1 (generic decode): not a SEQUENCE: {other:?}")),
    }
    let (bytes, bit_len) = encode(&crate::rrc::sibs::SIB1, &v).map_err(|x| e("SIB1 (generic encode)", &x))?;
    encode_bcch_dl_sch_sib1(&bytes, bit_len).map_err(|x| e("BCCH-DL-SCH", &x))
}

/// The lab-cell SIB1 as a message structure (what `encode_n48_sib1_type0_slot`
/// transmits). `search_space_zero` is the pdcch-ConfigCommon searchSpaceZero,
/// which must equal the MIB's for a consistent cell (0 for the legacy sim
/// MIB, 5 for the O-RAN cell: Table 13-11 index 0 puts occasions in UL slots
/// of this TDD pattern).
pub fn build_lab_sib1_message(mcc: [u8; 3], mnc: &[u8], tac: u32, cell_identity: u64, search_space_zero: u8) -> Result<crate::phy::Sib1Message, String> {
    build_lab_sib1_message_idle(mcc, mnc, tac, cell_identity, search_space_zero, &LabIdleSib1::default())
}

/// Idle-mode related SIB1 content (WP-18): paging configuration, cell selection thresholds, SI scheduling
/// (with on-demand SI request resources), unified access control and UE timers. `Default` is the legacy lab
/// SIB1 (Rf64 / N = T / Ns 1, q-RxLevMin -70 (-140 dBm), nothing else).
#[derive(Debug, Clone)]
pub struct LabIdleSib1 {
    pub pcch: crate::phy::Sib1PcchConfig,
    pub bcch_modification_period_coeff: crate::phy::Sib1BcchModificationPeriodCoeff,
    pub cell_selection: crate::phy::Sib1CellSelectionInfo,
    pub si_scheduling: Option<crate::phy::Sib1SiSchedulingInfo>,
    pub uac_barring: Option<crate::phy::Sib1UacBarringInfo>,
    pub ue_timers: Option<crate::phy::Sib1UeTimersAndConstants>,
    /// RACH-ConfigCommon of the initial UL BWP; `None` = [`lab_rach_config_common`].
    pub rach: Option<crate::phy::Sib1RachConfigCommon>,
    /// n-TimingAdvanceOffset of ServingCellConfigCommonSIB; `None` = absent (the UE uses the TS 38.133 Table 7.1.2-2 default).
    pub timing_advance_offset: Option<crate::phy::Sib1TimingAdvanceOffset>,
    /// ssb-PeriodicityServingCell; `None` = ms20 (the lab default).
    pub ssb_periodicity: Option<crate::phy::Sib1SsbPeriodicity>,
    /// `cellReservedForOperatorUse = reserved` for the lab PLMN (TS 38.304 V19.3.0 5.3.1: only UEs with Access Identity 11 or 15
    /// in their HPLMN may select it; others treat it as barred). `false` = notReserved (the lab default).
    pub reserved_for_operator_use: bool,
}

impl Default for LabIdleSib1 {
    fn default() -> Self {
        use crate::phy::*;
        LabIdleSib1 {
            pcch: Sib1PcchConfig { default_paging_cycle: Sib1PagingCycle::Rf64, n_and_paging_frame_offset: Sib1PagingFrameOffset::OneT, ns: Sib1PagingNs::One },
            bcch_modification_period_coeff: Sib1BcchModificationPeriodCoeff::N2,
            cell_selection: Sib1CellSelectionInfo { q_rx_lev_min: -70, q_rx_lev_min_offset: None, q_rx_lev_min_sul: None, q_qual_min: None, q_qual_min_offset: None },
            si_scheduling: None,
            uac_barring: None,
            ue_timers: None,
            rach: None,
            timing_advance_offset: None,
            ssb_periodicity: None,
            reserved_for_operator_use: false,
        }
    }
}

/// RACH-ConfigCommon of the lab's second terrestrial gNB (the inter-gNB handover target, docs/m2d.md 7.1.10): the lab cell's
/// configuration with ssb-perRACH-OccasionAndCB-PreamblesPerSSB one / n60, so that preambles 60..63 of the SSB are not
/// contention-based and can be given as contention-free handover resources (TS 38.321 V19.4.0 5.1.1). MODEL lab value
/// (PROGRESS Q-R19-7: the CB / CFRA split of the lab cells).
pub fn lab_rach_config_common_cfra() -> crate::phy::Sib1RachConfigCommon {
    crate::phy::Sib1RachConfigCommon { ssb_per_rach_occasion: Some(crate::phy::Sib1SsbPerRachOccasion::One(60)), ..lab_rach_config_common() }
}

/// [`build_lab_sib1_message`] with the idle-mode fields of `idle`.
pub fn build_lab_sib1_message_idle(mcc: [u8; 3], mnc: &[u8], tac: u32, cell_identity: u64, search_space_zero: u8, idle: &LabIdleSib1) -> Result<crate::phy::Sib1Message, String> {
    let profile = N48_3600_MHZ_40MHZ_PROFILE;
    let lab = Sib1Carrier {
        band: profile.band,
        fr2: false,
        scs: crate::phy::Sib1SubcarrierSpacing::Khz30,
        n_rb: profile.transmission_bandwidth_prbs,
        offset_to_carrier: profile.offset_to_carrier_prbs,
        offset_to_point_a: profile.offset_to_point_a_15khz_prbs,
        ul_point_a_arfcn: profile.absolute_frequency_point_a_arfcn,
        tdd: true,
    };
    sib1_message_on(mcc, mnc, tac, cell_identity, search_space_zero, idle, &lab)
}

/// Frequency-domain content of a SIB1 (FrequencyInfoDL-SIB / FrequencyInfoUL-SIB, BWPs, TDD pattern or FDD).
struct Sib1Carrier {
    band: u16,
    /// FR2-NTN carrier (PRACH Table 6.3.3.2-4 applies to its paired spectrum).
    fr2: bool,
    scs: crate::phy::Sib1SubcarrierSpacing,
    n_rb: u16,
    offset_to_carrier: u16,
    offset_to_point_a: u16,
    ul_point_a_arfcn: u32,
    tdd: bool,
}

impl Sib1Carrier {
    /// An FDD NR NTN carrier of the band table (docs/ntn.md 4.1): band, SCS, N_RB, `offsetToPointA` and UL Point A from
    /// `sw_ntn_geo::band::Carrier`, no TDD pattern.
    fn ntn(c: &sw_ntn_geo::band::Carrier) -> Result<Sib1Carrier, String> {
        use crate::phy::Sib1SubcarrierSpacing as S;
        let scs = match c.scs_khz {
            15 => S::Khz15,
            30 => S::Khz30,
            60 => S::Khz60,
            120 => S::Khz120,
            x => return Err(format!("NTN carrier SCS {x} kHz")),
        };
        Ok(Sib1Carrier { band: c.band, fr2: c.fr == sw_ntn_geo::band::FreqRange::Fr2Ntn, scs, n_rb: c.n_rb, offset_to_carrier: 0, offset_to_point_a: c.offset_to_point_a, ul_point_a_arfcn: c.point_a_ul_arfcn, tdd: false })
    }
}

fn sib1_message_on(mcc: [u8; 3], mnc: &[u8], tac: u32, cell_identity: u64, search_space_zero: u8, idle: &LabIdleSib1, fc: &Sib1Carrier) -> Result<crate::phy::Sib1Message, String> {
    use crate::phy::*;
    let e = |what: &str, x: &dyn core::fmt::Debug| format!("{what}: {x:?}");
    let carrier = Sib1ScsSpecificCarrier { offset_to_carrier: fc.offset_to_carrier, subcarrier_spacing: fc.scs, carrier_bandwidth_prbs: fc.n_rb };
    let generic_bwp = Sib1GenericBwp { location_and_bandwidth: 275 * (fc.n_rb - 1), subcarrier_spacing: fc.scs, cyclic_prefix_extended: false };
    let pdcch = encode_sib1_pdcch_config_common(Sib1PdcchConfigCommon { control_resource_set_zero: 0, search_space_zero, ra_search_space: Some(lab_ra_search_space()) })
        .map_err(|x| e("PDCCH common", &x))?;
    let downlink_bwp = encode_sib1_bwp_downlink_common(&Sib1BwpDownlinkCommon {
        generic_parameters: generic_bwp,
        pdcch_config_common: Some(Sib1SetupReleaseIe::Setup(pdcch)),
        pdsch_config_common: None,
    })
    .map_err(|x| e("DL BWP", &x))?;
    let frequency_dl = encode_sib1_frequency_info_dl(&Sib1FrequencyInfoDl {
        frequency_bands: vec![fc.band],
        offset_to_point_a: fc.offset_to_point_a,
        scs_specific_carriers: vec![carrier],
    })
    .map_err(|x| e("FrequencyInfoDL", &x))?;
    let downlink = encode_sib1_downlink_config_common(&Sib1DownlinkConfigCommon {
        frequency_info_dl: frequency_dl,
        initial_downlink_bwp: downlink_bwp,
        bcch_modification_period_coeff: idle.bcch_modification_period_coeff,
        pcch_config: idle.pcch,
    })
    .map_err(|x| e("DownlinkConfigCommon", &x))?;
    let rach_bits = encode_sib1_rach_config_common(idle.rach.unwrap_or_else(|| lab_rach_config_common_for(fc.tdd, fc.fr2))).map_err(|x| e("RACH", &x))?;
    let pusch_bits = encode_sib1_pusch_config_common(&lab_pusch_config_common()).map_err(|x| e("PUSCH common", &x))?;
    let uplink_bwp = encode_sib1_bwp_uplink_common(&Sib1BwpUplinkCommon {
        generic_parameters: generic_bwp,
        rach_config_common: Some(Sib1SetupReleaseIe::Setup(rach_bits)),
        pusch_config_common: Some(Sib1SetupReleaseIe::Setup(pusch_bits)),
        pucch_config_common: None,
    })
    .map_err(|x| e("UL BWP", &x))?;
    let frequency_ul = encode_sib1_frequency_info_ul(&Sib1FrequencyInfoUl {
        frequency_bands: Some(vec![fc.band]),
        absolute_frequency_point_a: Some(fc.ul_point_a_arfcn),
        scs_specific_carriers: vec![carrier],
        p_max_dbm: None,
        frequency_shift_7p5khz: false,
    })
    .map_err(|x| e("FrequencyInfoUL", &x))?;
    let uplink = encode_sib1_uplink_config_common(&Sib1UplinkConfigCommon {
        frequency_info_ul: frequency_ul,
        initial_uplink_bwp: uplink_bwp,
        time_alignment_timer: Sib1TimeAlignmentTimer::Infinity,
    })
    .map_err(|x| e("UplinkConfigCommon", &x))?;
    // FDD carriers (the NTN bands, docs/ntn.md 4.1) carry no tdd-UL-DL-ConfigurationCommon
    let tdd = fc
        .tdd
        .then(|| {
            encode_sib1_tdd_ul_dl_config_common(Sib1TddUlDlConfigCommon {
                reference_subcarrier_spacing: Sib1SubcarrierSpacing::Khz30,
                pattern1: Sib1TddUlDlPattern { periodicity: Sib1TddPatternPeriodicity::Ms5, downlink_slots: 7, downlink_symbols: 0, uplink_slots: 3, uplink_symbols: 0 },
                pattern2: None,
            })
            .map_err(|x| e("TDD", &x))
        })
        .transpose()?;
    let serving = encode_sib1_serving_cell_config_common(&Sib1ServingCellConfigCommon {
        downlink_config_common: downlink,
        uplink_config_common: Some(uplink),
        supplementary_uplink: None,
        timing_advance_offset: idle.timing_advance_offset,
        ssb_positions_in_one_group: [true; 8],
        ssb_group_presence: None,
        ssb_periodicity: idle.ssb_periodicity.unwrap_or(Sib1SsbPeriodicity::Ms20),
        tdd_ul_dl_configuration_common: tdd,
        ss_pbch_block_power_dbm: -30,
    })
    .map_err(|x| e("ServingCellConfigCommon", &x))?;
    let msg = Sib1Message {
        cell_selection_info: encode_sib1_cell_selection_info(idle.cell_selection)
            .map_err(|x| e("cellSelectionInfo", &x))?,
        cell_access_related_info: encode_sib1_cell_access_related_info(&Sib1CellAccess {
            mcc,
            mnc: mnc.to_vec(),
            tracking_area_code: tac,
            cell_identity,
            not_reserved_for_operator_use: !idle.reserved_for_operator_use,
        })
        .map_err(|x| e("cellAccessRelatedInfo", &x))?,
        conn_est_failure_control: None,
        si_scheduling_info: idle.si_scheduling.as_ref().map(|x| encode_sib1_si_scheduling_info(x).map_err(|e| format!("SI scheduling: {e:?}"))).transpose()?,
        serving_cell_config_common: Some(serving),
        ims_emergency_support: false,
        e_call_over_ims_support: false,
        ue_timers_and_constants: idle.ue_timers.map(|x| encode_sib1_ue_timers_and_constants(x).map_err(|e| format!("UE timers: {e:?}"))).transpose()?,
        uac_barring_info: idle.uac_barring.clone(),
        use_full_resume_id: false,
        late_non_critical_extension: None,
        non_critical_extension: None,
    };
    Ok(msg)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
