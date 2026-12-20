//! NR short PRACH preamble sequence generation.
//!
//! This implements selected L_RA=139 unrestricted-set PRACH building blocks
//! from TS 38.211 §§6.3.3.1–6.3.3.2. Profile-specific occasion/resource
//! selection and waveform generation are not yet connected to radio runtime.

use super::Complex64;
use super::OfdmConfig;
use super::{
    decode_sib1_bwp_downlink_common, decode_sib1_bwp_uplink_common,
    decode_sib1_downlink_config_common, decode_sib1_pdcch_config_common,
    decode_sib1_pusch_config_common, decode_sib1_rach_config_common,
    decode_sib1_uplink_config_common, Sib1PrachRootSequenceIndex, Sib1PuschConfigCommon,
    Sib1RaSearchSpace, Sib1RachConfigCommon, Sib1RestrictedSetConfig, Sib1RootPrefix,
    Sib1SetupReleaseIe, UperDecodeError,
};
use core::f64::consts::PI;
use core::f64::consts::TAU;

pub const SHORT_PRACH_SEQUENCE_LENGTH: usize = 139;
pub const SHORT_PRACH_LOGICAL_ROOT_COUNT: u16 = 138;
pub const NR_PRACH_PREAMBLE_COUNT: u8 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sib1RachConfigError {
    MissingServingCellConfig,
    MissingUplinkConfig,
    MissingInitialUplinkBwpRachConfig,
    RachConfigReleased,
    InvalidInitialUplinkBwpRiv(u16),
    UnsupportedInitialUplinkBwpSpacing(super::Sib1SubcarrierSpacing),
    Decode(UperDecodeError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1InitialUlBwp {
    pub start_prb: u16,
    pub size_prbs: u16,
    pub subcarrier_spacing: super::Sib1SubcarrierSpacing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1RandomAccessConfig {
    pub rach: Sib1RachConfigCommon,
    pub initial_ul_bwp: Sib1InitialUlBwp,
    pub pusch_config_common: Option<Sib1PuschConfigCommon>,
    pub ra_search_space: Option<Sib1RaSearchSpace>,
}

/// Resolve the UE's random-access configuration from its decoded SIB1.
/// This deliberately rejects missing or released RACH configuration rather
/// than silently substituting a simulator profile.
pub fn sib1_rach_config_from_root(
    sib1: &Sib1RootPrefix,
) -> Result<Sib1RachConfigCommon, Sib1RachConfigError> {
    Ok(sib1_random_access_config_from_root(sib1)?.rach)
}

/// Resolve RACH and initial UL BWP frequency placement from the decoded SIB1.
/// The RIV is decoded with N_BWP^size=275 as specified for the RRC BWP IE.
pub fn sib1_random_access_config_from_root(
    sib1: &Sib1RootPrefix,
) -> Result<Sib1RandomAccessConfig, Sib1RachConfigError> {
    let serving = sib1
        .serving_cell_config_common
        .as_ref()
        .ok_or(Sib1RachConfigError::MissingServingCellConfig)?;
    let uplink_bits = serving
        .uplink_config_common
        .as_ref()
        .ok_or(Sib1RachConfigError::MissingUplinkConfig)?;
    let uplink =
        decode_sib1_uplink_config_common(uplink_bits).map_err(Sib1RachConfigError::Decode)?;
    let downlink = decode_sib1_downlink_config_common(&serving.downlink_config_common)
        .map_err(Sib1RachConfigError::Decode)?;
    let downlink_bwp = decode_sib1_bwp_downlink_common(&downlink.initial_downlink_bwp)
        .map_err(Sib1RachConfigError::Decode)?;
    let bwp = decode_sib1_bwp_uplink_common(&uplink.initial_uplink_bwp)
        .map_err(Sib1RachConfigError::Decode)?;
    let rach = match bwp.rach_config_common {
        None => return Err(Sib1RachConfigError::MissingInitialUplinkBwpRachConfig),
        Some(Sib1SetupReleaseIe::Release) => return Err(Sib1RachConfigError::RachConfigReleased),
        Some(Sib1SetupReleaseIe::Setup(bits)) => {
            decode_sib1_rach_config_common(&bits).map_err(Sib1RachConfigError::Decode)?
        }
    };
    let pusch_config_common = match bwp.pusch_config_common {
        Some(Sib1SetupReleaseIe::Setup(bits)) => {
            Some(decode_sib1_pusch_config_common(&bits).map_err(Sib1RachConfigError::Decode)?)
        }
        None | Some(Sib1SetupReleaseIe::Release) => None,
    };
    let ra_search_space = match downlink_bwp.pdcch_config_common {
        Some(Sib1SetupReleaseIe::Setup(bits)) => {
            decode_sib1_pdcch_config_common(&bits)
                .map_err(Sib1RachConfigError::Decode)?
                .ra_search_space
        }
        None | Some(Sib1SetupReleaseIe::Release) => None,
    };
    let (start_prb, size_prbs) =
        decode_bwp_location_and_bandwidth(bwp.generic_parameters.location_and_bandwidth, 275)
            .ok_or(Sib1RachConfigError::InvalidInitialUplinkBwpRiv(
                bwp.generic_parameters.location_and_bandwidth,
            ))?;
    Ok(Sib1RandomAccessConfig {
        rach,
        initial_ul_bwp: Sib1InitialUlBwp {
            start_prb,
            size_prbs,
            subcarrier_spacing: bwp.generic_parameters.subcarrier_spacing,
        },
        pusch_config_common,
        ra_search_space,
    })
}

fn decode_bwp_location_and_bandwidth(riv: u16, n_bwp: u16) -> Option<(u16, u16)> {
    if n_bwp == 0 || u32::from(riv) >= u32::from(n_bwp) * (u32::from(n_bwp) + 1) / 2 {
        return None;
    }
    let n = u32::from(n_bwp);
    let riv = u32::from(riv);
    let length = riv / n + 1;
    let start = riv % n;
    if length <= n && start + length <= n && length - 1 <= n / 2 {
        return Some((start as u16, length as u16));
    }
    let encoded = n * (n + 2) - 1 - riv;
    let length = encoded / n;
    let start = encoded % n;
    (length <= n && start + length <= n && length - 1 > n / 2)
        .then_some((start as u16, length as u16))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ShortPrachError {
    InvalidLogicalRootIndex(u16),
    InvalidPreambleIndex(u8),
    InvalidZeroCorrelationZone(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Sib1ShortPrachError {
    UnsupportedRootSequenceLength,
    UnsupportedRestrictedSet(Sib1RestrictedSetConfig),
    InvalidZeroCorrelationZoneConfig(u8),
    PreambleIndexOutsideConfiguredCount { index: u8, configured_count: u8 },
    Sequence(ShortPrachError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PrachDetectionError {
    WrongObservedSequenceLength { expected: usize, actual: usize },
    InvalidThreshold,
    NonFiniteObservation,
    InvalidSib1Configuration(Sib1ShortPrachError),
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PrachPreambleDetection {
    pub preamble_index: u8,
    pub logical_root_index: u16,
    pub cyclic_shift: u16,
    /// Normalized squared matched-filter magnitude, in [0, 1].
    pub metric: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PrachA1WaveformError {
    InvalidPreambleLength(usize),
    UnsupportedNumerology(u8),
    InvalidStartBin(usize),
    InvalidAmplitudeScale,
    Ofdm(super::OfdmError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PrachA1DemodulationError {
    UnsupportedNumerology(u8),
    InvalidStartBin(usize),
    WrongCaptureLength { expected: usize, actual: usize },
    NonFiniteCapture,
    Ofdm(super::OfdmError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PrachA1CaptureDetectionError {
    Demodulation(PrachA1DemodulationError),
    Detection(PrachDetectionError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PrachA1OccasionError {
    UnsupportedConfigurationIndex(u8),
    InvalidRadioTime,
    NoOccasionInFrame(u16),
    NoOccasionInSubframe(u8),
    SlotOutOfRange(u8),
    NotUplinkSlot { subframe: u8, slot: u8 },
    NoOccasionAtSymbol(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PrachA1Occasion {
    pub system_frame_number: u16,
    pub subframe: u8,
    pub slot: u8,
    pub first_symbol: u8,
    pub duration_symbols: u8,
    pub time_occasion_index: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PrachA1FrequencyError {
    UnsupportedConfigurationIndex(u8),
    MissingMsg1SubcarrierSpacing,
    UnsupportedMsg1SubcarrierSpacing,
    InvalidFdmIndex { index: u8, count: u8 },
    InvalidCarrierGeometry,
    FrequencyResourceOutsideCarrier { start_prb: u16, prb_count: u16 },
    Ofdm(super::OfdmError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PrachA1FrequencyResource {
    pub fdm_index: u8,
    pub first_prb_in_carrier: u16,
    pub resource_prbs: u16,
    pub k_bar_subcarriers: u8,
    pub first_subcarrier_in_carrier: u16,
    pub first_fft_bin: usize,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PrachA1Waveform {
    pub cp_samples: usize,
    pub useful_samples_per_repetition: usize,
    pub frequency_domain_sequence: Vec<Complex64>,
    pub samples: Vec<Complex64>,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct ShortPrachPreamble {
    pub logical_root_index: u16,
    pub root_sequence_number: u16,
    pub cyclic_shift: u16,
    pub samples: Vec<Complex64>,
}

/// Map the L_RA=139 logical root index to sequence number u using the
/// alternating low/high ordering in TS 38.211 Table 6.3.3.1-4.
pub fn short_prach_root_sequence_number(logical_root_index: u16) -> Result<u16, ShortPrachError> {
    if logical_root_index >= SHORT_PRACH_LOGICAL_ROOT_COUNT {
        return Err(ShortPrachError::InvalidLogicalRootIndex(logical_root_index));
    }
    let i = u32::from(logical_root_index);
    Ok(if i % 2 == 0 {
        (i / 2 + 1) as u16
    } else {
        (139 - (i + 1) / 2) as u16
    })
}

/// Generate one unrestricted-set L_RA=139 preamble.
///
/// `zero_correlation_zone` is N_CS from the applicable TS 38.211 table. The
/// caller must provide it from the configured PRACH SCS and
/// `zeroCorrelationZoneConfig`; it is not inferred from the cell profile here.
pub fn generate_short_prach_preamble(
    starting_logical_root_index: u16,
    preamble_index: u8,
    zero_correlation_zone: u16,
) -> Result<ShortPrachPreamble, ShortPrachError> {
    if starting_logical_root_index >= SHORT_PRACH_LOGICAL_ROOT_COUNT {
        return Err(ShortPrachError::InvalidLogicalRootIndex(
            starting_logical_root_index,
        ));
    }
    if preamble_index >= NR_PRACH_PREAMBLE_COUNT {
        return Err(ShortPrachError::InvalidPreambleIndex(preamble_index));
    }
    if zero_correlation_zone >= SHORT_PRACH_SEQUENCE_LENGTH as u16 {
        return Err(ShortPrachError::InvalidZeroCorrelationZone(
            zero_correlation_zone,
        ));
    }

    let shifts_per_root = if zero_correlation_zone == 0 {
        1
    } else {
        SHORT_PRACH_SEQUENCE_LENGTH as u16 / zero_correlation_zone
    };
    let root_offset = u16::from(preamble_index) / shifts_per_root;
    let logical_root_index =
        (starting_logical_root_index + root_offset) % SHORT_PRACH_LOGICAL_ROOT_COUNT;
    let cyclic_shift = (u16::from(preamble_index) % shifts_per_root) * zero_correlation_zone;
    let root_sequence_number = short_prach_root_sequence_number(logical_root_index)?;
    let root = u32::from(root_sequence_number);
    let shift = u32::from(cyclic_shift);
    let length = SHORT_PRACH_SEQUENCE_LENGTH as u32;
    let samples = (0..length)
        .map(|n| {
            let index = (n + shift) % length;
            let phase = -PI * f64::from(root * index * (index + 1)) / f64::from(length);
            Complex64::new(phase.cos(), phase.sin())
        })
        .collect();

    Ok(ShortPrachPreamble {
        logical_root_index,
        root_sequence_number,
        cyclic_shift,
        samples,
    })
}

/// Resolve the SIB1 RACH-ConfigCommon fields used by the supported L_RA=139
/// unrestricted preamble path and generate its configured preamble.
pub fn generate_sib1_short_prach_preamble(
    rach: Sib1RachConfigCommon,
    preamble_index: u8,
) -> Result<ShortPrachPreamble, Sib1ShortPrachError> {
    let configured_count = rach.total_number_of_ra_preambles.unwrap_or(64);
    if preamble_index >= configured_count {
        return Err(Sib1ShortPrachError::PreambleIndexOutsideConfiguredCount {
            index: preamble_index,
            configured_count,
        });
    }
    let starting_root = match rach.prach_root_sequence_index {
        Sib1PrachRootSequenceIndex::L139(index) => u16::from(index),
        Sib1PrachRootSequenceIndex::L839(_) => {
            return Err(Sib1ShortPrachError::UnsupportedRootSequenceLength)
        }
    };
    if rach.restricted_set_config != Sib1RestrictedSetConfig::Unrestricted {
        return Err(Sib1ShortPrachError::UnsupportedRestrictedSet(
            rach.restricted_set_config,
        ));
    }
    let n_cs = short_prach_ncs_from_zero_correlation_zone_config(
        rach.generic.zero_correlation_zone_config,
    )?;
    generate_short_prach_preamble(starting_root, preamble_index, n_cs)
        .map_err(Sib1ShortPrachError::Sequence)
}

/// Detect configured unrestricted L_RA=139 preambles from one aligned
/// 139-bin PRACH frequency-domain observation. The returned metric is
/// `|<Y,X>|^2/(|Y|^2|X|^2)` and the caller supplies its calibrated threshold.
/// This function does not acquire timing/CFO, combine repetitions, model
/// multipath, or choose a detection threshold.
pub fn detect_sib1_short_prach_preambles(
    rach: Sib1RachConfigCommon,
    observed_frequency_sequence: &[Complex64],
    detection_threshold: f64,
) -> Result<Vec<PrachPreambleDetection>, PrachDetectionError> {
    if observed_frequency_sequence.len() != SHORT_PRACH_SEQUENCE_LENGTH {
        return Err(PrachDetectionError::WrongObservedSequenceLength {
            expected: SHORT_PRACH_SEQUENCE_LENGTH,
            actual: observed_frequency_sequence.len(),
        });
    }
    if !detection_threshold.is_finite() || !(0.0..=1.0).contains(&detection_threshold) {
        return Err(PrachDetectionError::InvalidThreshold);
    }
    if observed_frequency_sequence
        .iter()
        .any(|sample| !sample.re.is_finite() || !sample.im.is_finite())
    {
        return Err(PrachDetectionError::NonFiniteObservation);
    }
    let observed_energy: f64 = observed_frequency_sequence
        .iter()
        .map(|sample| sample.re * sample.re + sample.im * sample.im)
        .sum();
    if !observed_energy.is_finite() {
        return Err(PrachDetectionError::NonFiniteObservation);
    }
    if observed_energy == 0.0 {
        return Ok(Vec::new());
    }

    let configured_count = rach.total_number_of_ra_preambles.unwrap_or(64);
    let mut detections = Vec::new();
    let observed_norm = observed_energy.sqrt();
    for preamble_index in 0..configured_count {
        let preamble = generate_sib1_short_prach_preamble(rach, preamble_index)
            .map_err(PrachDetectionError::InvalidSib1Configuration)?;
        let mut reference_energy = 0.0;
        let mut reference_bins = Vec::with_capacity(SHORT_PRACH_SEQUENCE_LENGTH);
        for bin in 0..SHORT_PRACH_SEQUENCE_LENGTH {
            let mut reference = Complex64::ZERO;
            for (n, input) in preamble.samples.iter().enumerate() {
                let phase = -TAU * (bin * n) as f64 / SHORT_PRACH_SEQUENCE_LENGTH as f64;
                let rotation = Complex64::new(phase.cos(), phase.sin());
                let product = input.mul(rotation);
                reference.re += product.re;
                reference.im += product.im;
            }
            reference_energy += reference.re * reference.re + reference.im * reference.im;
            reference_bins.push(reference);
        }
        let reference_norm = reference_energy.sqrt();
        let mut correlation = Complex64::ZERO;
        for (observed, reference) in observed_frequency_sequence.iter().zip(reference_bins) {
            let observed_re = observed.re / observed_norm;
            let observed_im = observed.im / observed_norm;
            let reference_re = reference.re / reference_norm;
            let reference_im = reference.im / reference_norm;
            correlation.re += observed_re * reference_re + observed_im * reference_im;
            correlation.im += observed_im * reference_re - observed_re * reference_im;
        }
        let metric = (correlation.re * correlation.re + correlation.im * correlation.im).min(1.0);
        if metric >= detection_threshold {
            detections.push(PrachPreambleDetection {
                preamble_index,
                logical_root_index: preamble.logical_root_index,
                cyclic_shift: preamble.cyclic_shift,
                metric,
            });
        }
    }
    detections.sort_by(|left, right| right.metric.total_cmp(&left.metric));
    Ok(detections)
}

/// Table 6.3.3.1-7 N_CS values for L_RA=139.
pub fn short_prach_ncs_from_zero_correlation_zone_config(
    zero_correlation_zone_config: u8,
) -> Result<u16, Sib1ShortPrachError> {
    const N_CS_L139: [u16; 16] = [0, 2, 4, 6, 8, 10, 12, 13, 15, 17, 19, 23, 27, 34, 46, 69];
    N_CS_L139
        .get(usize::from(zero_correlation_zone_config))
        .copied()
        .ok_or(Sib1ShortPrachError::InvalidZeroCorrelationZoneConfig(
            zero_correlation_zone_config,
        ))
}

/// Resolve one A1 PRACH occasion for the selected n48 40 MHz TDD profile and
/// FR1-unpaired configuration index 67 (TS 38.211 Table 6.3.3.2-3).
pub fn resolve_n48_prach_a1_occasion(
    rach: Sib1RachConfigCommon,
    system_frame_number: u16,
    subframe: u8,
    slot: u8,
    first_symbol: u8,
) -> Result<PrachA1Occasion, PrachA1OccasionError> {
    if system_frame_number > 1023 || subframe > 9 {
        return Err(PrachA1OccasionError::InvalidRadioTime);
    }
    if rach.generic.prach_configuration_index != 67 {
        return Err(PrachA1OccasionError::UnsupportedConfigurationIndex(
            rach.generic.prach_configuration_index,
        ));
    }
    if slot > 1 {
        return Err(PrachA1OccasionError::SlotOutOfRange(slot));
    }
    if system_frame_number % 16 != 1 {
        return Err(PrachA1OccasionError::NoOccasionInFrame(system_frame_number));
    }
    if subframe != 9 {
        return Err(PrachA1OccasionError::NoOccasionInSubframe(subframe));
    }

    // Configuration index 67 has two PRACH slots in subframe 9, six
    // two-symbol occasions per slot, starting at symbols 0,2,...,10.
    if first_symbol > 10 || first_symbol % 2 != 0 {
        return Err(PrachA1OccasionError::NoOccasionAtSymbol(first_symbol));
    }
    let slots_per_pattern = usize::from(crate::timing::N48_TDD_PERIOD_MS) * 2;
    let absolute_slot = usize::from(subframe) * 2 + usize::from(slot);
    let slot_in_pattern = absolute_slot % slots_per_pattern;
    let uplink_start = slots_per_pattern - usize::from(crate::timing::N48_TDD_PATTERN.uplink_slots);
    if slot_in_pattern < uplink_start {
        return Err(PrachA1OccasionError::NotUplinkSlot { subframe, slot });
    }

    Ok(PrachA1Occasion {
        system_frame_number,
        subframe,
        slot,
        first_symbol,
        duration_symbols: 2,
        time_occasion_index: first_symbol / 2,
    })
}

/// Resolve A1's frequency resource for an n48 initial UL BWP at 30 kHz.
/// Table 6.3.3.2-1 gives 12 RB per occasion and k_bar=2 subcarriers for
/// L_RA=139, Δf_RA=30 kHz, and Δf=30 kHz.
pub fn resolve_n48_prach_a1_frequency_resource(
    rach: Sib1RachConfigCommon,
    ofdm: OfdmConfig,
    carrier_prbs: u16,
    initial_ul_bwp_start_prb: u16,
    fdm_index: u8,
) -> Result<PrachA1FrequencyResource, PrachA1FrequencyError> {
    ofdm.validate().map_err(PrachA1FrequencyError::Ofdm)?;
    if rach.generic.prach_configuration_index != 67 {
        return Err(PrachA1FrequencyError::UnsupportedConfigurationIndex(
            rach.generic.prach_configuration_index,
        ));
    }
    match rach.msg1_subcarrier_spacing {
        Some(super::Sib1SubcarrierSpacing::Khz30) if ofdm.numerology == 1 => {}
        Some(_) => return Err(PrachA1FrequencyError::UnsupportedMsg1SubcarrierSpacing),
        None => return Err(PrachA1FrequencyError::MissingMsg1SubcarrierSpacing),
    }
    let fdm_count = match rach.generic.msg1_fdm {
        super::Sib1RachMsg1Fdm::One => 1,
        super::Sib1RachMsg1Fdm::Two => 2,
        super::Sib1RachMsg1Fdm::Four => 4,
        super::Sib1RachMsg1Fdm::Eight => 8,
    };
    if fdm_index >= fdm_count {
        return Err(PrachA1FrequencyError::InvalidFdmIndex {
            index: fdm_index,
            count: fdm_count,
        });
    }
    let carrier_subcarriers = usize::from(carrier_prbs) * 12;
    if ofdm.fft_size < carrier_subcarriers || carrier_prbs == 0 {
        return Err(PrachA1FrequencyError::InvalidCarrierGeometry);
    }
    const RESOURCE_PRBS: u16 = 12;
    const K_BAR_SUBCARRIERS: u8 = 2;
    let start_prb = initial_ul_bwp_start_prb
        .checked_add(rach.generic.msg1_frequency_start)
        .and_then(|start| start.checked_add(u16::from(fdm_index) * RESOURCE_PRBS))
        .ok_or(PrachA1FrequencyError::InvalidCarrierGeometry)?;
    if start_prb
        .checked_add(RESOURCE_PRBS)
        .map_or(true, |end| end > carrier_prbs)
    {
        return Err(PrachA1FrequencyError::FrequencyResourceOutsideCarrier {
            start_prb,
            prb_count: RESOURCE_PRBS,
        });
    }
    let first_subcarrier_in_carrier =
        u16::try_from(usize::from(start_prb) * 12 + usize::from(K_BAR_SUBCARRIERS))
            .map_err(|_| PrachA1FrequencyError::InvalidCarrierGeometry)?;
    let carrier_low_bin = (ofdm.fft_size - carrier_subcarriers / 2) % ofdm.fft_size;
    let first_fft_bin =
        (carrier_low_bin + usize::from(first_subcarrier_in_carrier)) % ofdm.fft_size;
    Ok(PrachA1FrequencyResource {
        fdm_index,
        first_prb_in_carrier: start_prb,
        resource_prbs: RESOURCE_PRBS,
        k_bar_subcarriers: K_BAR_SUBCARRIERS,
        first_subcarrier_in_carrier,
        first_fft_bin,
    })
}

/// Map the 139-point PRACH DFT sequence to an n48 μ=0..3 FFT grid and create
/// the two-repetition A1 waveform, including its format-specific CP.
///
/// `start_fft_bin` identifies the first of the 139 mapped FFT bins after the
/// caller has applied the configured PRACH frequency-resource placement.
/// `amplitude_scale` is the caller's PRACH power-control scale; this function
/// does not derive power control or select a PRACH occasion.
pub fn generate_prach_a1_waveform(
    preamble: &ShortPrachPreamble,
    ofdm: OfdmConfig,
    start_fft_bin: usize,
    amplitude_scale: f64,
) -> Result<PrachA1Waveform, PrachA1WaveformError> {
    ofdm.validate().map_err(PrachA1WaveformError::Ofdm)?;
    if !(0..=3).contains(&ofdm.numerology) {
        return Err(PrachA1WaveformError::UnsupportedNumerology(ofdm.numerology));
    }
    if preamble.samples.len() != SHORT_PRACH_SEQUENCE_LENGTH {
        return Err(PrachA1WaveformError::InvalidPreambleLength(
            preamble.samples.len(),
        ));
    }
    if start_fft_bin >= ofdm.fft_size {
        return Err(PrachA1WaveformError::InvalidStartBin(start_fft_bin));
    }
    if !amplitude_scale.is_finite() || amplitude_scale <= 0.0 {
        return Err(PrachA1WaveformError::InvalidAmplitudeScale);
    }

    // TS 38.211 §6.3.3.1 defines y(n) as the 139-point DFT of x(n).
    let mut frequency_domain_sequence = vec![Complex64::ZERO; ofdm.fft_size];
    for n in 0..SHORT_PRACH_SEQUENCE_LENGTH {
        let mut dft = Complex64::ZERO;
        for (m, sample) in preamble.samples.iter().enumerate() {
            let phase = -TAU * (m * n) as f64 / SHORT_PRACH_SEQUENCE_LENGTH as f64;
            let rotation = Complex64::new(phase.cos(), phase.sin());
            let product = sample.mul(rotation);
            dft.re += product.re;
            dft.im += product.im;
        }
        let bin = (start_fft_bin + n) % ofdm.fft_size;
        frequency_domain_sequence[bin] =
            Complex64::new(dft.re * amplitude_scale, dft.im * amplitude_scale);
    }

    // For A1, N_u is two useful PRACH symbols and N_CP^RA=288κ·2^-μ.
    // At the chosen OFDM sample rate (FFT multiple of 2048), the latter is
    // exactly 288 * FFT/2048 samples for every supported μ.
    let useful = super::ofdm::inverse_fft(&frequency_domain_sequence);
    let useful_samples_per_repetition = ofdm.fft_size;
    let cp_samples = 288 * (ofdm.fft_size / 2048);
    let mut samples = Vec::with_capacity(cp_samples + 2 * useful_samples_per_repetition);
    samples.extend_from_slice(&useful);
    samples.extend_from_slice(&useful);
    let cp_start = samples.len() - cp_samples;
    let cyclic_prefix = samples[cp_start..].to_vec();
    samples.splice(0..0, cyclic_prefix);

    Ok(PrachA1Waveform {
        cp_samples,
        useful_samples_per_repetition,
        frequency_domain_sequence,
        samples,
    })
}

/// Remove the A1 PRACH cyclic prefix, FFT its two repeated useful intervals,
/// and extract the 139 consecutive bins occupied by the configured preamble.
/// `capture` must already be aligned to the first PRACH CP sample and corrected
/// for carrier-frequency offset. The returned repetitions remain separate so
/// callers can combine detection metrics without assuming a phase relationship.
pub fn demodulate_prach_a1_capture(
    capture: &[Complex64],
    ofdm: OfdmConfig,
    start_fft_bin: usize,
) -> Result<[Vec<Complex64>; 2], PrachA1DemodulationError> {
    ofdm.validate().map_err(PrachA1DemodulationError::Ofdm)?;
    if ofdm.numerology != 1 {
        return Err(PrachA1DemodulationError::UnsupportedNumerology(
            ofdm.numerology,
        ));
    }
    if start_fft_bin >= ofdm.fft_size {
        return Err(PrachA1DemodulationError::InvalidStartBin(start_fft_bin));
    }
    let cp_samples = 288 * (ofdm.fft_size / 2048);
    let expected = cp_samples + 2 * ofdm.fft_size;
    if capture.len() != expected {
        return Err(PrachA1DemodulationError::WrongCaptureLength {
            expected,
            actual: capture.len(),
        });
    }
    if capture
        .iter()
        .any(|sample| !sample.re.is_finite() || !sample.im.is_finite())
    {
        return Err(PrachA1DemodulationError::NonFiniteCapture);
    }

    let mut repetitions = [Vec::new(), Vec::new()];
    for (repetition, output) in repetitions.iter_mut().enumerate() {
        let start = cp_samples + repetition * ofdm.fft_size;
        let end = start + ofdm.fft_size;
        let bins = super::ofdm::forward_fft(&capture[start..end]);
        output.reserve(SHORT_PRACH_SEQUENCE_LENGTH);
        for offset in 0..SHORT_PRACH_SEQUENCE_LENGTH {
            output.push(bins[(start_fft_bin + offset) % ofdm.fft_size]);
        }
    }
    Ok(repetitions)
}

/// Demodulate one CP-aligned, CFO-corrected A1 capture and average the two
/// repetitions' normalized matched-filter metrics for each configured
/// preamble. The threshold remains an explicit caller-calibrated input.
pub fn detect_sib1_prach_a1_capture(
    rach: Sib1RachConfigCommon,
    capture: &[Complex64],
    ofdm: OfdmConfig,
    start_fft_bin: usize,
    detection_threshold: f64,
) -> Result<Vec<PrachPreambleDetection>, PrachA1CaptureDetectionError> {
    let repetitions = demodulate_prach_a1_capture(capture, ofdm, start_fft_bin)
        .map_err(PrachA1CaptureDetectionError::Demodulation)?;
    let first = detect_sib1_short_prach_preambles(rach, &repetitions[0], 0.0)
        .map_err(PrachA1CaptureDetectionError::Detection)?;
    let second = detect_sib1_short_prach_preambles(rach, &repetitions[1], 0.0)
        .map_err(PrachA1CaptureDetectionError::Detection)?;
    if !detection_threshold.is_finite() || !(0.0..=1.0).contains(&detection_threshold) {
        return Err(PrachA1CaptureDetectionError::Detection(
            PrachDetectionError::InvalidThreshold,
        ));
    }

    let configured_count = rach.total_number_of_ra_preambles.unwrap_or(64);
    let mut first_metric = vec![0.0; usize::from(configured_count)];
    let mut second_metric = vec![0.0; usize::from(configured_count)];
    let mut preambles = vec![None; usize::from(configured_count)];
    for detection in first {
        let index = usize::from(detection.preamble_index);
        first_metric[index] = detection.metric;
        preambles[index] = Some(detection);
    }
    for detection in second {
        let index = usize::from(detection.preamble_index);
        second_metric[index] = detection.metric;
        preambles[index] = Some(detection);
    }
    let mut combined = Vec::new();
    for (index, preamble) in preambles.into_iter().enumerate() {
        let metric = (first_metric[index] + second_metric[index]) * 0.5;
        if metric >= detection_threshold {
            if let Some(mut detection) = preamble {
                detection.metric = metric;
                combined.push(detection);
            }
        }
    }
    combined.sort_by(|left, right| right.metric.total_cmp(&left.metric));
    Ok(combined)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
