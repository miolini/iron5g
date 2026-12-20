//! Composed Release 19 n48 SS/PBCH candidate transmitter.

use super::{
    build_pbch_payload, encode_pbch, map_carrier_ssb_to_ofdm_slot, map_pbch_dmrs, map_ssb_grid,
    map_ssb_to_carrier, CarrierGridError, CommonSubcarrierSpacing, Complex64, OfdmConfig,
    OfdmSlotGrid, OfdmSsbSlot, PbchCodeError, PbchPayloadBuildError, PbchTimingInput,
    SsbCandidateSet, SsbGridError, SsbPowerFactors, SsbWaveformError, N48_SSB_POWER_FACTORS,
    SYMBOLS_PER_SLOT,
};
use crate::radio::{Fr1Profile, ProfileError, N48_3600_MHZ_PROFILE};
use crate::timing::{N48CellTimingProfile, TimingProfileError, N48_CELL_TIMING_PROFILE};

/// Inputs that are specific to one scheduled candidate in the selected n48 cell.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48SsbTxConfig {
    pub physical_cell_id: u16,
    pub mib: super::MasterInformationBlock,
    pub candidate_index: u8,
    pub type0_pdcch_repetition_enabled: bool,
    pub ofdm: OfdmConfig,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48SsbTransmission {
    pub schedule: crate::timing::SsbCandidateTime,
    pub carrier_grid: super::CarrierSsbGrid,
    pub ofdm_slot: OfdmSsbSlot,
    /// Complex baseband samples after normal-CP OFDM modulation.
    pub iq_samples: Vec<super::Complex64>,
}

/// One configured 20 ms SS/PBCH periodicity window. The synthesizer emits
/// the eight configured SSB candidates and zero-valued resource grids for
/// remaining symbols; this is not a complete cell frame with SIB1/control/data.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48SsbPeriodWaveform {
    pub sample_rate_hz: u64,
    pub slot_count: usize,
    pub candidate_count: usize,
    pub iq_samples: Vec<Complex64>,
}

/// Stateful generator for consecutive 20 ms SSB windows. The caller supplies
/// the starting frame number; subsequent windows advance two 10 ms frames.
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48SsbPeriodGenerator {
    config: N48SsbTxConfig,
    frequency: Fr1Profile,
}

impl N48SsbPeriodGenerator {
    pub fn new(config: N48SsbTxConfig) -> Self {
        Self {
            config,
            frequency: N48_3600_MHZ_PROFILE,
        }
    }

    pub fn new_40mhz(config: N48SsbTxConfig) -> Self {
        Self {
            config,
            frequency: crate::radio::N48_3600_MHZ_40MHZ_PROFILE,
        }
    }

    pub fn next_window(&mut self) -> Result<N48SsbPeriodWaveform, N48SsbTxError> {
        let waveform = build_n48_ssb_period_with_profile(self.config, self.frequency)?;
        self.config.mib.system_frame_number = (self.config.mib.system_frame_number + 2) % 1024;
        Ok(waveform)
    }

    pub fn next_system_frame_number(&self) -> u16 {
        self.config.mib.system_frame_number
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum N48SsbTxError {
    Profile(ProfileError),
    Timing(TimingProfileError),
    MibDoesNotMatchN48Profile,
    CandidateNotEnabled(u8),
    PbchPayload(PbchPayloadBuildError),
    PbchCode(PbchCodeError),
    Dmrs(super::PbchDmrsError),
    SsbGrid(SsbGridError),
    CarrierGrid(CarrierGridError),
    Waveform(SsbWaveformError),
}

/// Build one standards-derived n48 SS/PBCH candidate through complex IQ.
/// This composes specified channel coding, resource mapping, profile timing,
/// and OFDM; it does not build SIB1, a periodic radio frame, or a full gNB.
pub fn build_n48_ssb_iq(config: N48SsbTxConfig) -> Result<N48SsbTransmission, N48SsbTxError> {
    build_n48_ssb_iq_with_profiles(
        config,
        N48_3600_MHZ_PROFILE,
        N48_CELL_TIMING_PROFILE,
        N48_SSB_POWER_FACTORS,
    )
}

/// Generate one SSB for the candidate 40 MHz n48 frequency profile.
pub fn build_n48_40mhz_ssb_iq(config: N48SsbTxConfig) -> Result<N48SsbTransmission, N48SsbTxError> {
    build_n48_ssb_iq_with_profiles(
        config,
        crate::radio::N48_3600_MHZ_40MHZ_PROFILE,
        N48_CELL_TIMING_PROFILE,
        N48_SSB_POWER_FACTORS,
    )
}

fn build_n48_ssb_iq_with_profiles(
    config: N48SsbTxConfig,
    frequency: Fr1Profile,
    timing_profile: N48CellTimingProfile,
    power: SsbPowerFactors,
) -> Result<N48SsbTransmission, N48SsbTxError> {
    let (schedule, carrier_grid) =
        build_n48_ssb_carrier_grid(config, frequency, timing_profile, power)?;
    let ofdm_slot = map_carrier_ssb_to_ofdm_slot(config.ofdm, schedule, &carrier_grid)
        .map_err(N48SsbTxError::Waveform)?;
    let iq_samples = ofdm_slot
        .grid
        .modulate()
        .map_err(|error| N48SsbTxError::Waveform(SsbWaveformError::Ofdm(error)))?;

    Ok(N48SsbTransmission {
        schedule,
        carrier_grid,
        ofdm_slot,
        iq_samples,
    })
}

/// Synthesize the selected n48 eight-candidate SSB burst in one 20 ms window.
/// All non-SSB REs are silent, so this does not advertise SIB1 or a service.
pub fn build_n48_ssb_period_iq(
    config: N48SsbTxConfig,
) -> Result<N48SsbPeriodWaveform, N48SsbTxError> {
    build_n48_ssb_period_with_profile(config, N48_3600_MHZ_PROFILE)
}

/// Generate the configured eight-candidate 20 ms burst for the 40 MHz grid.
pub fn build_n48_40mhz_ssb_period_iq(
    config: N48SsbTxConfig,
) -> Result<N48SsbPeriodWaveform, N48SsbTxError> {
    build_n48_ssb_period_with_profile(config, crate::radio::N48_3600_MHZ_40MHZ_PROFILE)
}

fn build_n48_ssb_period_with_profile(
    config: N48SsbTxConfig,
    frequency: Fr1Profile,
) -> Result<N48SsbPeriodWaveform, N48SsbTxError> {
    let timing_profile = N48_CELL_TIMING_PROFILE;
    let power = N48_SSB_POWER_FACTORS;
    frequency.validate().map_err(N48SsbTxError::Profile)?;
    timing_profile
        .validate(frequency)
        .map_err(N48SsbTxError::Timing)?;
    validate_mib_profile(config.mib, frequency)?;
    let schedules = timing_profile
        .candidate_times(frequency)
        .map_err(N48SsbTxError::Timing)?;
    let slot_count = usize::from(timing_profile.ssb_periodicity_ms) * 2;
    let slots_per_subframe = config
        .ofdm
        .slots_per_subframe()
        .map_err(|error| N48SsbTxError::Waveform(SsbWaveformError::Ofdm(error)))?;
    if config.ofdm.numerology != 1 || slot_count != 40 {
        return Err(N48SsbTxError::Waveform(SsbWaveformError::WrongNumerology(
            config.ofdm.numerology,
        )));
    }
    let mut slot_grids: Vec<Option<OfdmSlotGrid>> =
        core::iter::repeat_with(|| None).take(slot_count).collect();

    for schedule in schedules.iter().copied() {
        let candidate_config = N48SsbTxConfig {
            candidate_index: schedule.candidate_index,
            ..config
        };
        let (actual_schedule, carrier_grid) =
            build_n48_ssb_carrier_grid(candidate_config, frequency, timing_profile, power)?;
        debug_assert_eq!(actual_schedule, schedule);
        let mapped = map_carrier_ssb_to_ofdm_slot(config.ofdm, schedule, &carrier_grid)
            .map_err(N48SsbTxError::Waveform)?;
        let slot_index = usize::from(schedule.slot_in_period);
        let destination = slot_grids[slot_index].get_or_insert_with(|| OfdmSlotGrid {
            config: config.ofdm,
            slot_in_subframe: slot_index % slots_per_subframe,
            symbols: vec![vec![Complex64::ZERO; config.ofdm.fft_size]; SYMBOLS_PER_SLOT],
        });
        for (dest_symbol, source_symbol) in destination.symbols.iter_mut().zip(mapped.grid.symbols)
        {
            for (dest, source) in dest_symbol.iter_mut().zip(source_symbol) {
                if source != Complex64::ZERO {
                    // Candidate symbols in one slot are disjoint by the Case C
                    // time-domain allocation; this assignment composes them.
                    *dest = source;
                }
            }
        }
    }

    let sample_rate_hz = config
        .ofdm
        .sample_rate_hz()
        .map_err(|error| N48SsbTxError::Waveform(SsbWaveformError::Ofdm(error)))?;
    let expected_samples = usize::try_from(sample_rate_hz / 50)
        .expect("20 ms sample count fits address space for supported FFT sizes");
    let mut iq_samples = Vec::with_capacity(expected_samples);
    for slot_index in 0..slot_count {
        let blank;
        let grid = match slot_grids[slot_index].as_ref() {
            Some(grid) => grid,
            None => {
                blank = OfdmSlotGrid {
                    config: config.ofdm,
                    slot_in_subframe: slot_index % slots_per_subframe,
                    symbols: vec![vec![Complex64::ZERO; config.ofdm.fft_size]; SYMBOLS_PER_SLOT],
                };
                &blank
            }
        };
        iq_samples.extend(
            grid.modulate()
                .map_err(|error| N48SsbTxError::Waveform(SsbWaveformError::Ofdm(error)))?,
        );
    }
    if iq_samples.len() != expected_samples {
        return Err(N48SsbTxError::Waveform(SsbWaveformError::Ofdm(
            super::OfdmError::WrongSampleCount {
                expected: expected_samples,
                actual: iq_samples.len(),
            },
        )));
    }
    Ok(N48SsbPeriodWaveform {
        sample_rate_hz,
        slot_count,
        candidate_count: schedules.len(),
        iq_samples,
    })
}

fn build_n48_ssb_carrier_grid(
    config: N48SsbTxConfig,
    frequency: Fr1Profile,
    timing_profile: N48CellTimingProfile,
    power: SsbPowerFactors,
) -> Result<(crate::timing::SsbCandidateTime, super::CarrierSsbGrid), N48SsbTxError> {
    frequency.validate().map_err(N48SsbTxError::Profile)?;
    timing_profile
        .validate(frequency)
        .map_err(N48SsbTxError::Timing)?;
    validate_mib_profile(config.mib, frequency)?;

    const CANDIDATE_SET: SsbCandidateSet = SsbCandidateSet::Eight;
    let schedule = timing_profile
        .candidate_times(frequency)
        .map_err(N48SsbTxError::Timing)?
        .into_iter()
        .find(|candidate| candidate.candidate_index == config.candidate_index)
        .ok_or(N48SsbTxError::CandidateNotEnabled(config.candidate_index))?;
    let timing = PbchTimingInput {
        system_frame_number: config.mib.system_frame_number,
        half_frame: 0,
        candidate_index: config.candidate_index,
        candidate_set: CANDIDATE_SET,
        ssb_subcarrier_offset_msb: frequency.pbch_ssb_subcarrier_offset_msb(),
        type0_pdcch_repetition_enabled: config.type0_pdcch_repetition_enabled,
    };
    let payload = build_pbch_payload(config.mib, timing).map_err(N48SsbTxError::PbchPayload)?;
    let coded = encode_pbch(
        &payload,
        config.physical_cell_id,
        config.mib.system_frame_number,
        config.candidate_index,
        CANDIDATE_SET,
    )
    .map_err(N48SsbTxError::PbchCode)?;
    let dmrs = map_pbch_dmrs(
        config.physical_cell_id,
        config.candidate_index,
        0,
        CANDIDATE_SET,
    )
    .map_err(N48SsbTxError::Dmrs)?;
    let ssb = map_ssb_grid(config.physical_cell_id, &coded, &dmrs, power)
        .map_err(N48SsbTxError::SsbGrid)?;
    let carrier_grid = map_ssb_to_carrier(frequency, &ssb).map_err(N48SsbTxError::CarrierGrid)?;
    Ok((schedule, carrier_grid))
}

fn validate_mib_profile(
    mib: super::MasterInformationBlock,
    frequency: Fr1Profile,
) -> Result<(), N48SsbTxError> {
    if mib.common_subcarrier_spacing != CommonSubcarrierSpacing::Khz30
        || mib.ssb_subcarrier_offset != frequency.mib_ssb_subcarrier_offset()
    {
        return Err(N48SsbTxError::MibDoesNotMatchN48Profile);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_40mhz_ssb_reaches_iq() {
        let mut cfg = config(0);
        cfg.ofdm.fft_size = 2048;
        cfg.mib.ssb_subcarrier_offset = 8;
        let tx = build_n48_40mhz_ssb_iq(cfg).unwrap();
        assert_eq!(tx.carrier_grid.carrier_subcarriers, 1272);
        assert_eq!(tx.carrier_grid.first_subcarrier, 532);
        assert!(tx.iq_samples.iter().any(|s| *s != Complex64::ZERO));
        let prefix = (0..2)
            .map(|symbol| cfg.ofdm.fft_size + cfg.ofdm.cyclic_prefix_samples(0, symbol).unwrap())
            .sum::<usize>();
        let length = (2..6)
            .map(|symbol| cfg.ofdm.fft_size + cfg.ofdm.cyclic_prefix_samples(0, symbol).unwrap())
            .sum::<usize>();
        let acquired = super::super::acquire_ssb_block_from_iq(
            &tx.iq_samples[prefix..prefix + length],
            cfg.ofdm,
            0,
            2,
            16,
            0,
            0,
        )
        .unwrap();
        let decoded = acquired.decode_mib(SsbCandidateSet::Eight).unwrap();
        assert_eq!(acquired.cell_id.physical_cell_id, 321);
        assert_eq!(decoded.mib.system_frame_number, cfg.mib.system_frame_number);
        assert_eq!(decoded.ssb_subcarrier_offset, 8);
    }

    #[test]
    fn candidate_40mhz_period_is_searchable() {
        let mut cfg = config(0);
        cfg.ofdm.fft_size = 2048;
        cfg.mib.ssb_subcarrier_offset = 8;
        let period = build_n48_40mhz_ssb_period_iq(cfg).unwrap();
        assert_eq!(period.iq_samples.len(), 1_228_800);
        let (_, mib) = super::super::search_n48_ssb_occasions(&period.iq_samples, cfg.ofdm, 16, 0)
            .unwrap()
            .unwrap();
        assert_eq!(mib.ssb_subcarrier_offset, 8);
        assert_eq!(mib.reference.candidate_index, 0);
        let (coreset, first_rb) = crate::coreset::n48_40mhz_coreset_placement(&mib).unwrap();
        assert_eq!(
            (first_rb, coreset.resource_blocks, coreset.duration_symbols),
            (44, 24, 2)
        );
        cfg.mib.system_frame_number = 1022;
        let mut generator = N48SsbPeriodGenerator::new_40mhz(cfg);
        for expected in [1022, 0] {
            let window = generator.next_window().unwrap();
            let (_, decoded) =
                super::super::search_n48_ssb_occasions(&window.iq_samples, cfg.ofdm, 16, 0)
                    .unwrap()
                    .unwrap();
            assert_eq!(decoded.mib.system_frame_number, expected);
        }
    }

    #[test]
    fn period_generator_advances_sfn_only_after_success_and_wraps() {
        let mut initial = config(0);
        initial.mib.system_frame_number = 1022;
        let mut generator = N48SsbPeriodGenerator::new(initial);
        let first = generator.next_window().unwrap();
        let (_, found) =
            super::super::search_n48_ssb_occasions(&first.iq_samples, initial.ofdm, -1424, 0)
                .unwrap()
                .unwrap();
        assert_eq!(found.mib.system_frame_number, 1022);
        let mut later_only = first.iq_samples.clone();
        let candidate_one_start = (0..8)
            .map(|symbol| {
                initial.ofdm.fft_size + initial.ofdm.cyclic_prefix_samples(0, symbol).unwrap()
            })
            .sum::<usize>();
        later_only[..candidate_one_start].fill(Complex64::ZERO);
        let (later, mib) =
            super::super::search_n48_ssb_occasions(&later_only, initial.ofdm, -1424, 0)
                .unwrap()
                .unwrap();
        assert_eq!(later.sample_offset, candidate_one_start);
        assert_eq!(mib.reference.candidate_index, 1);
        assert_eq!(generator.next_system_frame_number(), 0);
        let second = generator.next_window().unwrap();
        assert_eq!(generator.next_system_frame_number(), 2);
        let ofdm = initial.ofdm;
        let prefix = (0..2)
            .map(|symbol| ofdm.fft_size + ofdm.cyclic_prefix_samples(0, symbol).unwrap())
            .sum::<usize>();
        let block_len = (2..6)
            .map(|symbol| ofdm.fft_size + ofdm.cyclic_prefix_samples(0, symbol).unwrap())
            .sum::<usize>();
        for (waveform, expected_sfn) in [(&first, 1022), (&second, 0)] {
            let acquired = super::super::acquire_ssb_block_from_iq(
                &waveform.iq_samples[prefix..prefix + block_len],
                ofdm,
                0,
                2,
                -1424,
                0,
                0,
            )
            .unwrap();
            let decoded = acquired.decode_mib(SsbCandidateSet::Eight).unwrap();
            assert_eq!(decoded.mib.system_frame_number, expected_sfn);
        }
        initial.mib.system_frame_number = 1024;
        let mut invalid = N48SsbPeriodGenerator::new(initial);
        assert!(invalid.next_window().is_err());
        assert_eq!(invalid.next_system_frame_number(), 1024);
    }
    use crate::phy::DmrsTypeAPosition;
    use crate::timing::N48_SSB_CANDIDATE_START_SYMBOLS;

    fn config(candidate_index: u8) -> N48SsbTxConfig {
        N48SsbTxConfig {
            physical_cell_id: 321,
            mib: super::super::MasterInformationBlock {
                system_frame_number: 0,
                common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
                ssb_subcarrier_offset: N48_3600_MHZ_PROFILE.mib_ssb_subcarrier_offset(),
                dmrs_type_a_position: DmrsTypeAPosition::Symbol2,
                pdcch_config_sib1: super::super::PdcchConfigSib1 {
                    control_resource_set_zero: 0,
                    search_space_zero: 0,
                },
                cell_barred: false,
                intra_frequency_reselection_allowed: true,
                spare: 0,
            },
            candidate_index,
            type0_pdcch_repetition_enabled: false,
            ofdm: OfdmConfig {
                numerology: 1,
                fft_size: 4096,
            },
        }
    }

    #[test]
    fn builds_scheduled_pbch_ssb_candidate_through_iq_samples() {
        let transmission = build_n48_ssb_iq(config(5)).unwrap();
        assert_eq!(transmission.schedule.first_symbol_in_slot, 8);
        assert_eq!(
            transmission.schedule.first_symbol_in_slot,
            N48_SSB_CANDIDATE_START_SYMBOLS[5] % 14
        );
        assert_eq!(transmission.carrier_grid.first_subcarrier, 94);
        assert_eq!(transmission.ofdm_slot.grid.slot_in_subframe, 0);
        assert_eq!(
            transmission.iq_samples.len(),
            transmission.ofdm_slot.grid.slot_sample_count().unwrap()
        );
        assert!(transmission
            .iq_samples
            .iter()
            .any(|sample| sample.re != 0.0 || sample.im != 0.0));
        let demodulated = super::super::OfdmSlotGrid::demodulate(
            transmission.ofdm_slot.grid.config,
            transmission.ofdm_slot.grid.slot_in_subframe,
            &transmission.iq_samples,
        )
        .unwrap();
        let extract_sync = |symbol: usize| {
            (56..=182)
                .map(|ssb_k| {
                    let carrier_k = transmission.carrier_grid.first_subcarrier + ssb_k;
                    let fft_bin = (carrier_k + transmission.ofdm_slot.grid.config.fft_size
                        - super::super::N48_CARRIER_ZERO_FREQUENCY_SUBCARRIER)
                        % transmission.ofdm_slot.grid.config.fft_size;
                    demodulated.symbols
                        [usize::from(transmission.schedule.first_symbol_in_slot) + symbol][fft_bin]
                })
                .collect::<Vec<_>>()
        };
        let pss = super::super::detect_pss(&extract_sync(0)).unwrap();
        assert_eq!(pss.n_id_2, 0);
        let sss = super::super::detect_sss(&extract_sync(2), pss.n_id_2).unwrap();
        assert_eq!(sss.physical_cell_id, 321);
    }

    #[test]
    fn synthesizes_the_selected_20ms_eight_candidate_burst_window() {
        let period = build_n48_ssb_period_iq(config(0)).unwrap();
        assert_eq!(period.sample_rate_hz, 122_880_000);
        assert_eq!(period.slot_count, 40);
        assert_eq!(period.candidate_count, 8);
        assert_eq!(period.iq_samples.len(), 2_457_600);
        let slot_samples = period.iq_samples.len() / period.slot_count;
        assert!(period.iq_samples[..slot_samples]
            .iter()
            .any(|sample| sample.re != 0.0 || sample.im != 0.0));
        assert!(period.iq_samples[4 * slot_samples..]
            .iter()
            .all(|sample| *sample == Complex64::ZERO));
    }

    #[test]
    fn rejects_candidates_outside_the_configured_bitmap_and_mib_profile_mismatch() {
        assert_eq!(
            build_n48_ssb_iq(config(8)),
            Err(N48SsbTxError::CandidateNotEnabled(8))
        );
        let mut invalid = config(0);
        invalid.mib.ssb_subcarrier_offset = 3;
        assert_eq!(
            build_n48_ssb_iq(invalid),
            Err(N48SsbTxError::MibDoesNotMatchN48Profile)
        );
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
