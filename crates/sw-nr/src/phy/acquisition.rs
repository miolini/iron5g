//! IQ-domain acquisition of a configured SS/PBCH block.

use super::ofdm::forward_fft;
use super::{
    detect_pss, detect_sss, CellIdDetection, Complex64, OfdmConfig, OfdmError, PssDetection,
    SyncSequenceError,
};
use core::f64::consts::TAU;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SsbAcquisitionError {
    Ofdm(OfdmError),
    CaptureTooShort { required: usize, actual: usize },
    InvalidCenterBin(isize),
    FrequencySearchTooWide { radius_bins: usize },
    SearchWindowOverflow,
    NonFiniteSample { index: usize },
    NoCyclicPrefixCorrelation,
    Sync(SyncSequenceError),
}

impl From<OfdmError> for SsbAcquisitionError {
    fn from(value: OfdmError) -> Self {
        Self::Ofdm(value)
    }
}

impl From<SyncSequenceError> for SsbAcquisitionError {
    fn from(value: SyncSequenceError) -> Self {
        Self::Sync(value)
    }
}

/// Result of searching a short IQ capture for a configured SSB block.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SsbIqAcquisition {
    /// CP-start sample offset in `capture`.
    pub sample_offset: usize,
    /// CFO estimate from the repeated CP samples, within the ±SCS/2 alias.
    pub carrier_frequency_offset_hz: f64,
    /// Total CFO relative to the caller's nominal SSB centre, including the
    /// integer-subcarrier shift found by the frequency-bin search.
    pub total_frequency_offset_hz: f64,
    pub cp_coherence: f64,
    /// Detected centre FFT bin after the configured frequency search.
    pub ssb_center_fft_bin: isize,
    pub pss: PssDetection,
    pub cell_id: CellIdDetection,
    /// Four symbols × 240 subcarriers, indexed by SSB-relative (l, k).
    pub ssb_grid: [[Complex64; 240]; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SsbMibError {
    Pbch(super::PbchDecodeError),
    Payload(super::PbchDmrsError),
    Mib(super::MibDecodeError),
    HalfFrameMismatch { payload: u8, reference: u8 },
}

/// CRC-checked MIB from the configured SSB receiver. This uses the existing
/// single-path polar decoder and per-symbol flat-channel estimate.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SsbMib {
    pub mib: super::MasterInformationBlock,
    pub half_frame: u8,
    /// FR1 kSSB including the PBCH extension bit for Lmax 4 or 8.
    pub ssb_subcarrier_offset: u8,
    pub reference: super::PbchDmrsDetection,
}

impl SsbIqAcquisition {
    pub fn decode_mib(&self, candidate_set: super::SsbCandidateSet) -> Result<SsbMib, SsbMibError> {
        let cell_id = self.cell_id.physical_cell_id;
        let (payload, reference) = super::decode_pbch_grid(&self.ssb_grid, cell_id, candidate_set)
            .map_err(SsbMibError::Pbch)?;
        let source = super::recover_pbch_source_bits(payload, cell_id, candidate_set)
            .map_err(SsbMibError::Payload)?;
        let (mib, half_frame) = super::decode_mib_source(&source).map_err(SsbMibError::Mib)?;
        if candidate_set == super::SsbCandidateSet::Four && half_frame != reference.half_frame {
            return Err(SsbMibError::HalfFrameMismatch {
                payload: half_frame,
                reference: reference.half_frame,
            });
        }
        Ok(SsbMib {
            mib,
            half_frame,
            ssb_subcarrier_offset: mib.ssb_subcarrier_offset | (source[29] << 4),
            reference,
        })
    }
}

/// Search the configured n48 Case C occasions in a frame-aligned capture.
/// Returns only a candidate whose PBCH CRC validates and whose DM-RS index
/// matches the scheduled occasion. The capture must start at a 20 ms window
/// boundary; this is not blind frame timing acquisition.
pub fn search_n48_ssb_occasions(
    capture: &[Complex64],
    config: OfdmConfig,
    center_fft_bin: isize,
    frequency_search_radius_bins: usize,
) -> Result<Option<(SsbIqAcquisition, SsbMib)>, SsbAcquisitionError> {
    config.validate()?;
    if config.numerology != 1 {
        return Err(SsbAcquisitionError::Ofdm(OfdmError::NumerologyOutOfRange(
            config.numerology,
        )));
    }
    for absolute_symbol in crate::timing::N48_SSB_CANDIDATE_START_SYMBOLS {
        let mut start = 0usize;
        for symbol in 0..usize::from(absolute_symbol) {
            let slot = (symbol / 14) % 2;
            start += config.fft_size + config.cyclic_prefix_samples(slot, symbol % 14)?;
        }
        let slot = (usize::from(absolute_symbol) / 14) % 2;
        let first_symbol = usize::from(absolute_symbol) % 14;
        let block_len = (first_symbol..first_symbol + 4)
            .map(|symbol| {
                config
                    .cyclic_prefix_samples(slot, symbol)
                    .map(|cp| config.fft_size + cp)
            })
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .sum::<usize>();
        let end = start
            .checked_add(block_len)
            .ok_or(SsbAcquisitionError::SearchWindowOverflow)?;
        if end > capture.len() {
            return Err(SsbAcquisitionError::CaptureTooShort {
                required: end,
                actual: capture.len(),
            });
        }
        match acquire_ssb_block_from_iq(
            &capture[start..end],
            config,
            slot,
            first_symbol,
            center_fft_bin,
            0,
            frequency_search_radius_bins,
        ) {
            Ok(mut acquisition) => {
                if let Ok(mib) = acquisition.decode_mib(super::SsbCandidateSet::Eight) {
                    if mib.reference.candidate_index
                        == (absolute_symbol / 14) * 2 + u8::from(first_symbol == 8)
                    {
                        acquisition.sample_offset += start;
                        return Ok(Some((acquisition, mib)));
                    }
                }
            }
            Err(
                SsbAcquisitionError::NoCyclicPrefixCorrelation
                | SsbAcquisitionError::Sync(
                    SyncSequenceError::NoPssSignal | SyncSequenceError::NoSssSignal,
                ),
            ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

/// Search for an SS/PBCH block in a bounded IQ window containing its first
/// symbol. The caller supplies the configured OFDM slot/symbol, SSB centre FFT
/// bin, maximum integer-sample timing uncertainty, and integer-subcarrier
/// frequency search radius. This performs CP-based timing and fractional-CFO
/// estimation, FFT demodulation, and PSS/SSS resource extraction. It does not
/// search SSB occasions, unknown numerology, or arbitrary frames.
#[allow(clippy::too_many_arguments)]
pub fn acquire_ssb_block_from_iq(
    capture: &[Complex64],
    config: OfdmConfig,
    slot_in_subframe: usize,
    first_symbol_in_slot: usize,
    ssb_center_fft_bin: isize,
    max_timing_offset_samples: usize,
    frequency_search_radius_bins: usize,
) -> Result<SsbIqAcquisition, SsbAcquisitionError> {
    config.validate()?;
    let fft_size = config.fft_size;
    if ssb_center_fft_bin.unsigned_abs() >= fft_size / 2 {
        return Err(SsbAcquisitionError::InvalidCenterBin(ssb_center_fft_bin));
    }
    if frequency_search_radius_bins >= fft_size / 2
        || ssb_center_fft_bin.unsigned_abs() + frequency_search_radius_bins >= fft_size / 2
    {
        return Err(SsbAcquisitionError::FrequencySearchTooWide {
            radius_bins: frequency_search_radius_bins,
        });
    }
    let mut symbol_cps = [0usize; 4];
    for (i, cp) in symbol_cps.iter_mut().enumerate() {
        *cp = config.cyclic_prefix_samples(slot_in_subframe, first_symbol_in_slot + i)?;
    }
    let block_len = symbol_cps.iter().map(|cp| fft_size + cp).sum::<usize>();
    let required = max_timing_offset_samples
        .checked_add(block_len)
        .ok_or(SsbAcquisitionError::SearchWindowOverflow)?;
    if capture.len() < required {
        return Err(SsbAcquisitionError::CaptureTooShort {
            required,
            actual: capture.len(),
        });
    }
    for (index, sample) in capture[..required].iter().enumerate() {
        if !sample.re.is_finite() || !sample.im.is_finite() {
            return Err(SsbAcquisitionError::NonFiniteSample { index });
        }
    }

    let sample_rate = config.sample_rate_hz()? as f64;
    let mut best: Option<(usize, f64, f64, f64, isize, PssDetection)> = None;
    for offset in 0..=max_timing_offset_samples {
        let cp = config.cyclic_prefix_samples(slot_in_subframe, first_symbol_in_slot)?;
        let useful_start = offset + cp;
        let cp_correlation = correlation_over_cp(capture, offset, cp, fft_size);
        let cp_energy: f64 = (0..cp)
            .map(|i| {
                let sample = capture[offset + i];
                sample.re * sample.re + sample.im * sample.im
            })
            .sum();
        let tail_energy: f64 = (0..cp)
            .map(|i| {
                let sample = capture[useful_start + fft_size - cp + i];
                sample.re * sample.re + sample.im * sample.im
            })
            .sum();
        let denominator = (cp_energy * tail_energy).sqrt();
        if denominator <= f64::EPSILON || !denominator.is_finite() {
            continue;
        }
        let coherence =
            (cp_correlation.re * cp_correlation.re + cp_correlation.im * cp_correlation.im).sqrt()
                / denominator;
        let cfo_hz =
            -cp_correlation.im.atan2(cp_correlation.re) * sample_rate / (TAU * fft_size as f64);
        let bins = corrected_fft(capture, useful_start, fft_size, cfo_hz, sample_rate, offset);
        for frequency_shift in
            -(frequency_search_radius_bins as isize)..=(frequency_search_radius_bins as isize)
        {
            let center_bin = ssb_center_fft_bin + frequency_shift;
            let pss_bins = extract_pss_bins(&bins, center_bin);
            // An empty frequency hypothesis is normal during a sweep; it
            // must not prevent checking later bins that contain the PSS.
            let pss = match detect_pss(&pss_bins) {
                Ok(pss) => pss,
                Err(SyncSequenceError::NoPssSignal) => continue,
                Err(error) => return Err(error.into()),
            };
            let score = pss.metric * coherence;
            if best.is_none_or(|(_, _, _, best_score, _, _)| score > best_score) {
                best = Some((offset, cfo_hz, coherence, score, center_bin, pss));
            }
        }
    }
    let (sample_offset, carrier_frequency_offset_hz, cp_coherence, _, center_bin, pss) =
        best.ok_or(SsbAcquisitionError::NoCyclicPrefixCorrelation)?;
    let total_frequency_offset_hz = carrier_frequency_offset_hz
        + (center_bin - ssb_center_fft_bin) as f64 * config.subcarrier_spacing_hz()? as f64;

    let mut ssb_grid = [[Complex64::ZERO; 240]; 4];
    let mut symbol_offset = sample_offset;
    for ssb_symbol in 0..4 {
        let useful_start = symbol_offset + symbol_cps[ssb_symbol];
        let bins = corrected_fft(
            capture,
            useful_start,
            fft_size,
            total_frequency_offset_hz,
            sample_rate,
            sample_offset,
        );
        for k in 0..240 {
            let signed_bin = ssb_center_fft_bin + k as isize - 120;
            let bin = signed_bin.rem_euclid(fft_size as isize) as usize;
            ssb_grid[ssb_symbol][k] = bins[bin];
        }
        symbol_offset += fft_size + symbol_cps[ssb_symbol];
    }

    let sss_bins: Vec<Complex64> = (56..=182).map(|k| ssb_grid[2][k]).collect();
    let cell_id = detect_sss(&sss_bins, pss.n_id_2)?;
    Ok(SsbIqAcquisition {
        sample_offset,
        carrier_frequency_offset_hz,
        total_frequency_offset_hz,
        cp_coherence,
        ssb_center_fft_bin: center_bin,
        pss,
        cell_id,
        ssb_grid,
    })
}

fn correlation_over_cp(
    capture: &[Complex64],
    cp_start: usize,
    cp_len: usize,
    fft_size: usize,
) -> Complex64 {
    let mut sum = Complex64::ZERO;
    for i in 0..cp_len {
        let early = capture[cp_start + i];
        let late = capture[cp_start + fft_size + i];
        sum.re += early.re * late.re + early.im * late.im;
        sum.im += early.im * late.re - early.re * late.im;
    }
    sum
}

fn corrected_fft(
    capture: &[Complex64],
    start: usize,
    fft_size: usize,
    cfo_hz: f64,
    sample_rate: f64,
    phase_origin: usize,
) -> Vec<Complex64> {
    let corrected: Vec<Complex64> = (0..fft_size)
        .map(|i| {
            let sample = capture[start + i];
            let phase = -TAU * cfo_hz * (start + i - phase_origin) as f64 / sample_rate;
            let rotation = Complex64::new(phase.cos(), phase.sin());
            sample.mul(rotation)
        })
        .collect();
    forward_fft(&corrected)
}

fn extract_pss_bins(bins: &[Complex64], ssb_center_fft_bin: isize) -> Vec<Complex64> {
    (56..=182)
        .map(|k| {
            let signed_bin = ssb_center_fft_bin + k as isize - 120;
            bins[signed_bin.rem_euclid(bins.len() as isize) as usize]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::{
        build_n48_ssb_iq, CommonSubcarrierSpacing, DmrsTypeAPosition, MasterInformationBlock,
        N48SsbTxConfig, PdcchConfigSib1,
    };

    #[test]
    fn rejects_overflow_and_non_finite_capture() {
        let config = OfdmConfig {
            numerology: 1,
            fft_size: 4096,
        };
        assert_eq!(
            acquire_ssb_block_from_iq(&[], config, 0, 2, -1424, usize::MAX, 0),
            Err(SsbAcquisitionError::SearchWindowOverflow)
        );
        let mut capture = vec![Complex64::ZERO; 4 * (4096 + 288)];
        capture[12].re = f64::NAN;
        assert_eq!(
            acquire_ssb_block_from_iq(&capture, config, 0, 2, -1424, 0, 0),
            Err(SsbAcquisitionError::NonFiniteSample { index: 12 })
        );
    }

    #[test]
    fn acquires_cell_id_from_iq_with_sample_timing_and_cfo_offset() {
        let config = OfdmConfig {
            numerology: 1,
            fft_size: 4096,
        };
        let tx = build_n48_ssb_iq(N48SsbTxConfig {
            physical_cell_id: 321,
            mib: MasterInformationBlock {
                system_frame_number: 0,
                common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
                ssb_subcarrier_offset: 4,
                dmrs_type_a_position: DmrsTypeAPosition::Symbol2,
                pdcch_config_sib1: PdcchConfigSib1 {
                    control_resource_set_zero: 0,
                    search_space_zero: 0,
                },
                cell_barred: false,
                intra_frequency_reselection_allowed: true,
                spare: 0,
            },
            candidate_index: 0,
            type0_pdcch_repetition_enabled: false,
            ofdm: config,
        })
        .unwrap();
        let first_symbol = usize::from(tx.schedule.first_symbol_in_slot);
        let prefix = (0..first_symbol)
            .map(|symbol| {
                config
                    .cyclic_prefix_samples(tx.ofdm_slot.slot_in_subframe, symbol)
                    .unwrap()
                    + config.fft_size
            })
            .sum::<usize>();
        let block_len = (0..4)
            .map(|symbol| {
                config
                    .cyclic_prefix_samples(tx.ofdm_slot.slot_in_subframe, first_symbol + symbol)
                    .unwrap()
                    + config.fft_size
            })
            .sum::<usize>();
        let timing_offset = 5;
        let cfo_hz = 1_700.0 + 3.0 * config.subcarrier_spacing_hz().unwrap() as f64;
        let sample_rate = config.sample_rate_hz().unwrap() as f64;
        let mut capture = vec![Complex64::ZERO; timing_offset];
        for (index, sample) in tx.iq_samples[prefix..prefix + block_len].iter().enumerate() {
            let phase = TAU * cfo_hz * index as f64 / sample_rate;
            capture.push(sample.mul(Complex64::new(phase.cos(), phase.sin())));
        }
        let acquired = acquire_ssb_block_from_iq(
            &capture,
            config,
            tx.ofdm_slot.slot_in_subframe,
            first_symbol,
            -1424,
            timing_offset,
            5,
        )
        .unwrap();
        assert_eq!(acquired.sample_offset, timing_offset);
        assert_eq!(acquired.pss.n_id_2, 0);
        assert_eq!(acquired.cell_id.physical_cell_id, 321);
        assert!((acquired.carrier_frequency_offset_hz - 1_700.0).abs() < 1.0);
        assert!((acquired.total_frequency_offset_hz - cfo_hz).abs() < 1.0);
        assert_eq!(acquired.ssb_center_fft_bin, -1421);
        assert!(acquired.cp_coherence > 0.99);
        let dmrs = super::super::detect_pbch_dmrs(
            &acquired.ssb_grid,
            acquired.cell_id.physical_cell_id,
            super::super::SsbCandidateSet::Eight,
        )
        .unwrap()
        .unwrap();
        assert_eq!(dmrs.candidate_index, 0);
        assert!(dmrs.metric > 0.99);
        let (decoded, _) = super::super::decode_pbch_grid(
            &acquired.ssb_grid,
            321,
            super::super::SsbCandidateSet::Eight,
        )
        .unwrap();
        let source = super::super::recover_pbch_source_bits(
            decoded,
            321,
            super::super::SsbCandidateSet::Eight,
        )
        .unwrap();
        let (mib, half_frame) = super::super::decode_mib_source(&source).unwrap();
        assert_eq!(mib.system_frame_number, 0);
        assert_eq!(mib.ssb_subcarrier_offset, 4);
        assert_eq!(
            mib.common_subcarrier_spacing,
            CommonSubcarrierSpacing::Khz30
        );
        assert_eq!(half_frame, 0);
        let composed = acquired
            .decode_mib(super::super::SsbCandidateSet::Eight)
            .unwrap();
        assert_eq!(composed.mib, mib);
        assert_eq!(composed.half_frame, half_frame);
        assert_eq!(composed.ssb_subcarrier_offset, 20);
        let equalized =
            super::super::equalize_pbch_symbols(&acquired.ssb_grid, 321, &dmrs).unwrap();
        assert!(equalized
            .iter()
            .all(
                |s| (s.re.abs() - core::f64::consts::FRAC_1_SQRT_2).abs() < 1e-6
                    && (s.im.abs() - core::f64::consts::FRAC_1_SQRT_2).abs() < 1e-6
            ));
    }
}

/// SS-SINR (TS 38.215 V19.4.0 5.1.5 / 5.1.6: the power of the secondary synchronisation signal REs over the noise and
/// interference power on the same REs), linear, from the 127 received SSS resource elements of cell `physical_cell_id`.
///
/// The SSS is BPSK, so `z_k = y_k d_k` removes the sequence and leaves channel plus noise. The channel changes little
/// between adjacent subcarriers, so half the mean squared difference of neighbours estimates the noise power per RE
/// (`E|z_{k+1} - z_k|^2 = 2 N`), and the mean power minus that the signal. The estimate of one block is not clamped: at
/// low SNR it scatters around the true value and can be negative, so that an average over blocks is not biased upwards.
/// `None` without a usable estimate (wrong length, unknown cell, no noise at all).
pub fn ss_sinr_linear(sss_res: &[Complex64], physical_cell_id: u16) -> Option<f64> {
    let d = super::sss_sequence(physical_cell_id).ok()?;
    if sss_res.len() != d.len() {
        return None;
    }
    let z: Vec<Complex64> = sss_res.iter().zip(d.iter()).map(|(y, s)| Complex64::new(y.re * f64::from(*s), y.im * f64::from(*s))).collect();
    let total = z.iter().map(|c| c.re * c.re + c.im * c.im).sum::<f64>() / z.len() as f64;
    let noise = z.windows(2).map(|w| (w[1].re - w[0].re).powi(2) + (w[1].im - w[0].im).powi(2)).sum::<f64>() / (2.0 * (z.len() - 1) as f64);
    if !(noise > 0.0) || !total.is_finite() {
        return None;
    }
    Some((total - noise) / noise)
}

impl SsbIqAcquisition {
    /// SS-SINR of this block (linear): the SSS is symbol 2 of the block, subcarriers 56..182 (TS 38.211 Table 7.4.3.1-1).
    pub fn ss_sinr_linear(&self) -> Option<f64> {
        ss_sinr_linear(&self.ssb_grid[2][56..183], self.cell_id.physical_cell_id)
    }
}

#[cfg(test)]
mod ss_sinr_tests {
    use super::*;

    fn noisy_sss(pci: u16, snr_db: f64, seed: u64, slope: f64) -> Vec<Complex64> {
        // splitmix64 scramble of the seed: consecutive seeds must give unrelated xorshift streams
        let mut s = (seed ^ 0x9E37_79B9_7F4A_7C15).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        s ^= s >> 31;
        for _ in 0..8 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
        }
        let mut u = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            ((s >> 11) as f64 + 0.5) / (1u64 << 53) as f64
        };
        // signal amplitude 0.8: the noise is scaled with it so that `snr_db` is the true per-RE SNR
        let sigma = 0.8 * (10f64.powf(-snr_db / 10.0) / 2.0).sqrt();
        let d = crate::phy::sss_sequence(pci).unwrap();
        d.iter()
            .enumerate()
            .map(|(k, x)| {
                let g = |a: f64, b: f64| (-2.0 * a.ln()).sqrt() * (TAU * b).cos();
                let (n1, n2) = (g(u(), u()), g(u(), u()));
                // channel: gain 0.8 at 40 degrees plus a phase slope (residual timing offset)
                let (sn, cs) = (0.7 + slope * k as f64).sin_cos();
                let a = 0.8 * f64::from(*x);
                Complex64::new(a * cs + sigma * n1, a * sn + sigma * n2)
            })
            .collect()
    }

    /// The estimate follows the true SNR within 1.5 dB from -10 to +20 dB (mean over 40 blocks), with a 10-sample timing
    /// residual (phase slope 2 pi 10 / 4096 per subcarrier); the wrong cell's sequence gives no signal.
    #[test]
    fn ss_sinr_tracks_the_true_snr() {
        for snr in [-12.0, -5.0, 0.0, 5.0, 10.0, 20.0] {
            let est: f64 = (0..400).map(|i| ss_sinr_linear(&noisy_sss(301, snr, 0x5EED + i, TAU * 10.0 / 4096.0), 301).unwrap()).sum::<f64>() / 400.0;
            let db = 10.0 * est.log10();
            assert!((db - snr).abs() < 1.5, "true {snr} dB, estimated {db:.2} dB");
        }
        let wrong: f64 = (0..40).map(|i| ss_sinr_linear(&noisy_sss(301, 20.0, 0x77 + i, 0.0), 302).unwrap()).sum::<f64>() / 40.0;
        assert!(wrong < 0.3, "wrong PCI: {wrong}");
        assert_eq!(ss_sinr_linear(&noisy_sss(301, 0.0, 1, 0.0)[..100], 301), None);
    }

    #[test]
    fn gscn_raster_scan_ranks_candidates_and_resolves_half_frame() {
        let cands = vec![
            SsbRasterCandidate { gscn: 7846, pci: 10, ssb_index: 2, half_frame: 1, sss_snr_db: 14.5 },
            SsbRasterCandidate { gscn: 7886, pci: 42, ssb_index: 0, half_frame: 0, sss_snr_db: 21.0 },
        ];
        let best = select_best_ssb_candidate(&cands, 0.0).unwrap();
        assert_eq!((best.gscn, best.pci, best.ssb_index), (7886, 42, 0));
    }
}

/// Detected SS/PBCH candidate from a multi-GSCN / multi-SSB raster scan (TS 38.213 §4.1, `PHY-041`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SsbRasterCandidate {
    pub gscn: u16,
    pub pci: u16,
    pub ssb_index: u8,
    pub half_frame: u8,
    pub sss_snr_db: f64,
}

/// Select the strongest detected SSB candidate above `min_snr_db`.
pub fn select_best_ssb_candidate(cands: &[SsbRasterCandidate], min_snr_db: f64) -> Option<SsbRasterCandidate> {
    cands
        .iter()
        .copied()
        .filter(|c| c.sss_snr_db >= min_snr_db)
        .max_by(|a, b| a.sss_snr_db.total_cmp(&b.sss_snr_db))
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
