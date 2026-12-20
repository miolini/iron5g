//! PBCH demodulation-reference sequence generation and SSB placement.

use super::gold::{gold_sequence, GoldSequenceError};
use super::mib::{MasterInformationBlock, MibEncodeError};
use super::{Complex64, SSB_SUBCARRIERS, SSB_SYMBOLS};

pub const PBCH_DMRS_SYMBOLS: usize = 144;
pub const PBCH_PAYLOAD_BITS: usize = 32;
pub const PBCH_HIGHER_LAYER_BITS: usize = 24;
pub const PBCH_TIMING_BITS: usize = 8;

/// TS 38.212 V19.4.0 Table 7.1.1-1: G(category index).
const PBCH_PAYLOAD_INTERLEAVER: [usize; PBCH_PAYLOAD_BITS] = [
    16, 23, 18, 17, 8, 30, 10, 6, 24, 7, 0, 5, 3, 2, 1, 4, 9, 11, 12, 13, 14, 15, 19, 20, 21, 22,
    25, 26, 27, 28, 29, 31,
];

/// Apply the 32-bit PBCH payload interleaver pattern from TS 38.212 V19.4.0
/// Table 7.1.1-1. The caller must first construct the intermediate `G` bits
/// with the SFN/HRF/SSB/other category ordering from clause 7.1.1.
pub fn pbch_payload_interleave(intermediate: [u8; PBCH_PAYLOAD_BITS]) -> [u8; PBCH_PAYLOAD_BITS] {
    let mut output = [0; PBCH_PAYLOAD_BITS];
    for i in 0..PBCH_PAYLOAD_BITS {
        output[PBCH_PAYLOAD_INTERLEAVER[i]] = intermediate[i];
    }
    output
}

/// BCH payload after the TS 38.212 category interleaver, with its exact
/// scrambling exemption positions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PbchPayload {
    pub bits: [u8; PBCH_PAYLOAD_BITS],
    pub scramble_exempt: [bool; PBCH_PAYLOAD_BITS],
}

/// Apply the PBCH field-category ordering and Table 7.1.1-1 to the 24
/// higher-layer BCH bits followed by the eight timing bits in TS 38.212
/// §7.1.1 order. The higher-layer bits must already be the encoded BCCH-BCH
/// MIB (including its CHOICE bit); the eight timing bits are SFN[3:0] MSB
/// first, HRF, and the three §7.1.1 SS/PBCH-index/reserved/configuration bits.
///
/// The scrambling exemptions are derived for the configured number of
/// candidates: SFN's 3rd/2nd LSBs and HRF are always exempt, with the
/// candidate-index MSBs at the end of the timing field exempted for Lmax 10,
/// 20, and 64. This function does not encode the MIB or synthesize the eight
/// timing bits; callers must supply those standard-defined source bits.
pub fn prepare_pbch_payload(
    source: [u8; PBCH_PAYLOAD_BITS],
    candidate_set: SsbCandidateSet,
) -> Result<PbchPayload, PbchDmrsError> {
    for (index, &bit) in source.iter().enumerate() {
        if bit > 1 {
            return Err(PbchDmrsError::NonBinaryPayloadBit { index, value: bit });
        }
    }

    let mut category_ordered = [0; PBCH_PAYLOAD_BITS];
    let mut source_exempt = [false; PBCH_PAYLOAD_BITS];
    source_exempt[25] = true;
    source_exempt[26] = true;
    source_exempt[28] = true;
    match candidate_set {
        SsbCandidateSet::Four | SsbCandidateSet::Eight => {}
        SsbCandidateSet::Ten => source_exempt[31] = true,
        SsbCandidateSet::Twenty => {
            source_exempt[30] = true;
            source_exempt[31] = true;
        }
        SsbCandidateSet::SixtyFour => {
            source_exempt[29] = true;
            source_exempt[30] = true;
            source_exempt[31] = true;
        }
    }
    let mut exempt_before_interleaving = [false; PBCH_PAYLOAD_BITS];
    let (mut sfn, mut hrf, mut ssb, mut other) = (0, 10, 11, 14);
    for (i, &bit) in source.iter().enumerate() {
        let position = if (1..=6).contains(&i) || (24..=27).contains(&i) {
            let position = sfn;
            sfn += 1;
            position
        } else if i == 28 {
            let position = hrf;
            hrf += 1;
            position
        } else if (29..=31).contains(&i) {
            let position = ssb;
            ssb += 1;
            position
        } else {
            let position = other;
            other += 1;
            position
        };
        category_ordered[position] = bit;
        exempt_before_interleaving[position] = source_exempt[i];
    }
    debug_assert_eq!((sfn, hrf, ssb, other), (10, 11, 14, 32));

    let bits = pbch_payload_interleave(category_ordered);
    let mut scramble_exempt = [false; PBCH_PAYLOAD_BITS];
    for i in 0..PBCH_PAYLOAD_BITS {
        scramble_exempt[PBCH_PAYLOAD_INTERLEAVER[i]] = exempt_before_interleaving[i];
    }
    Ok(PbchPayload {
        bits,
        scramble_exempt,
    })
}

/// Recover the 24 higher-layer BCH bits and eight timing bits from a
/// CRC-checked scrambled payload. The SFN bits that select the scrambling
/// sequence are exempt from scrambling, so no external SFN is required.
pub fn recover_pbch_source_bits(
    scrambled: [u8; PBCH_PAYLOAD_BITS],
    physical_cell_id: u16,
    candidate_set: SsbCandidateSet,
) -> Result<[u8; PBCH_PAYLOAD_BITS], PbchDmrsError> {
    let mask = prepare_pbch_payload([0; PBCH_PAYLOAD_BITS], candidate_set)?.scramble_exempt;
    // Category indices 7 and 8 contain SFN's third and second LSBs.
    let position = |category: usize| PBCH_PAYLOAD_INTERLEAVER[category];
    let v = 2 * scrambled[position(7)] + scrambled[position(8)];
    let interleaved = pbch_payload_scramble(scrambled, mask, physical_cell_id, v, candidate_set)?;
    let mut categories = [0; PBCH_PAYLOAD_BITS];
    for i in 0..PBCH_PAYLOAD_BITS {
        categories[i] = interleaved[PBCH_PAYLOAD_INTERLEAVER[i]];
    }
    let (mut sfn, mut hrf, mut ssb, mut other) = (0, 10, 11, 14);
    let mut source = [0; PBCH_PAYLOAD_BITS];
    for (i, bit) in source.iter_mut().enumerate() {
        let position = if (1..=6).contains(&i) || (24..=27).contains(&i) {
            let p = sfn;
            sfn += 1;
            p
        } else if i == 28 {
            let p = hrf;
            hrf += 1;
            p
        } else if (29..=31).contains(&i) {
            let p = ssb;
            ssb += 1;
            p
        } else {
            let p = other;
            other += 1;
            p
        };
        *bit = categories[position];
    }
    Ok(source)
}

/// Values needed for the eight additional timing-related BCH bits in TS
/// 38.212 §7.1.1, sourced from radio-frame and SSB configuration state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PbchTimingInput {
    pub system_frame_number: u16,
    pub half_frame: u8,
    pub candidate_index: u8,
    pub candidate_set: SsbCandidateSet,
    /// The MSB that extends the MIB's four-bit `ssb-SubcarrierOffset` in FR1.
    pub ssb_subcarrier_offset_msb: u8,
    pub type0_pdcch_repetition_enabled: bool,
}

/// Construct the eight timing-related PBCH bits in normative source order:
/// SFN[3:0], HRF, then the candidate-set-dependent SSB-index/reserved/config
/// bits. The 24 MIB bits are encoded separately by `MasterInformationBlock`.
pub fn encode_pbch_timing_bits(
    input: PbchTimingInput,
) -> Result<[u8; PBCH_TIMING_BITS], PbchDmrsError> {
    if input.system_frame_number > 1023 {
        return Err(PbchDmrsError::InvalidSystemFrameNumber(
            input.system_frame_number,
        ));
    }
    if input.half_frame > 1 {
        return Err(PbchDmrsError::InvalidHalfFrame(input.half_frame));
    }
    if input.candidate_index >= input.candidate_set.count() {
        return Err(PbchDmrsError::CandidateIndexOutOfRange {
            index: input.candidate_index,
            candidate_count: input.candidate_set.count(),
        });
    }
    if input.ssb_subcarrier_offset_msb > 1 {
        return Err(PbchDmrsError::InvalidSsbSubcarrierOffsetMsb(
            input.ssb_subcarrier_offset_msb,
        ));
    }

    let mut bits = [0; PBCH_TIMING_BITS];
    for bit in 0..4 {
        bits[bit] = ((input.system_frame_number >> (3 - bit)) & 1) as u8;
    }
    bits[4] = input.half_frame;
    match input.candidate_set {
        SsbCandidateSet::Four | SsbCandidateSet::Eight => {
            bits[5] = input.ssb_subcarrier_offset_msb;
            bits[6] = 0; // reserved
            bits[7] = u8::from(input.type0_pdcch_repetition_enabled);
        }
        SsbCandidateSet::Ten => {
            bits[5] = input.ssb_subcarrier_offset_msb;
            bits[6] = 0; // reserved
            bits[7] = (input.candidate_index >> 3) & 1;
        }
        SsbCandidateSet::Twenty => {
            bits[5] = input.ssb_subcarrier_offset_msb;
            bits[6] = (input.candidate_index >> 4) & 1;
            bits[7] = (input.candidate_index >> 3) & 1;
        }
        SsbCandidateSet::SixtyFour => {
            bits[5] = (input.candidate_index >> 5) & 1;
            bits[6] = (input.candidate_index >> 4) & 1;
            bits[7] = (input.candidate_index >> 3) & 1;
        }
    }
    Ok(bits)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PbchPayloadBuildError {
    Mib(MibEncodeError),
    Timing(PbchDmrsError),
    MibTimingFrameMismatch { mib_sfn: u16, timing_sfn: u16 },
}

impl From<MibEncodeError> for PbchPayloadBuildError {
    fn from(value: MibEncodeError) -> Self {
        Self::Mib(value)
    }
}

impl From<PbchDmrsError> for PbchPayloadBuildError {
    fn from(value: PbchDmrsError) -> Self {
        Self::Timing(value)
    }
}

/// Encode the MIB and timing fields, then apply field-category ordering,
/// interleaving, and exemption derivation to produce a ready-to-scramble BCH
/// payload.
pub fn build_pbch_payload(
    mib: MasterInformationBlock,
    timing: PbchTimingInput,
) -> Result<PbchPayload, PbchPayloadBuildError> {
    if mib.system_frame_number != timing.system_frame_number {
        return Err(PbchPayloadBuildError::MibTimingFrameMismatch {
            mib_sfn: mib.system_frame_number,
            timing_sfn: timing.system_frame_number,
        });
    }
    let higher_layer = mib.encode_bcch_bch()?;
    let additional_timing = encode_pbch_timing_bits(timing)?;
    let mut source = [0; PBCH_PAYLOAD_BITS];
    source[..PBCH_HIGHER_LAYER_BITS].copy_from_slice(&higher_layer);
    source[PBCH_HIGHER_LAYER_BITS..].copy_from_slice(&additional_timing);
    Ok(prepare_pbch_payload(source, timing.candidate_set)?)
}

impl PbchPayload {
    /// Apply §7.1.2 scrambling using `v` derived from the system frame number.
    pub fn scramble(
        &self,
        physical_cell_id: u16,
        system_frame_number: u16,
        candidate_set: SsbCandidateSet,
    ) -> Result<[u8; PBCH_PAYLOAD_BITS], PbchDmrsError> {
        pbch_payload_scramble_for_frame(
            self.bits,
            self.scramble_exempt,
            physical_cell_id,
            system_frame_number,
            candidate_set,
        )
    }
}

/// Scramble an interleaved PBCH payload according to TS 38.212 V19.4.0 §7.1.2.
///
/// `scramble_exempt[i]` must identify the interleaved payload bits belonging
/// to the SSB index, half-frame index, and SFN's second/third LSB. The standard
/// inserts zero scrambling bits at those positions. Use
/// [`prepare_pbch_payload`] to derive the mask from source-field positions;
/// this lower-level entry point also supports isolated sequence tests.
pub fn pbch_payload_scramble(
    payload: [u8; PBCH_PAYLOAD_BITS],
    scramble_exempt: [bool; PBCH_PAYLOAD_BITS],
    physical_cell_id: u16,
    v: u8,
    candidate_set: SsbCandidateSet,
) -> Result<[u8; PBCH_PAYLOAD_BITS], PbchDmrsError> {
    if physical_cell_id > 1007 {
        return Err(PbchDmrsError::InvalidPhysicalCellIdentity(physical_cell_id));
    }
    if v > 3 {
        return Err(PbchDmrsError::InvalidScramblingIndex(v));
    }
    for (index, bit) in payload.iter().enumerate() {
        if *bit > 1 {
            return Err(PbchDmrsError::NonBinaryPayloadBit { index, value: *bit });
        }
    }

    let exempt_count = scramble_exempt.iter().filter(|exempt| **exempt).count();
    let expected_exempt_count = match candidate_set {
        SsbCandidateSet::Four | SsbCandidateSet::Eight => 3,
        SsbCandidateSet::Ten => 4,
        SsbCandidateSet::Twenty => 5,
        SsbCandidateSet::SixtyFour => 6,
    };
    if exempt_count != expected_exempt_count {
        return Err(PbchDmrsError::InvalidExemptBitCount {
            expected: expected_exempt_count,
            actual: exempt_count,
        });
    }
    let count = payload.len() - exempt_count;
    let m = match candidate_set {
        SsbCandidateSet::Four | SsbCandidateSet::Eight => payload.len() - 3,
        SsbCandidateSet::Ten => payload.len() - 4,
        SsbCandidateSet::Twenty => payload.len() - 5,
        SsbCandidateSet::SixtyFour => payload.len() - 6,
    };
    let sequence = gold_sequence(u32::from(physical_cell_id), usize::from(v) * m + count)?;
    let mut j = 0;
    Ok(core::array::from_fn(|i| {
        if scramble_exempt[i] {
            payload[i]
        } else {
            let scrambling_bit = sequence[usize::from(v) * m + j];
            j += 1;
            payload[i] ^ scrambling_bit
        }
    }))
}

/// Derive the PBCH scrambling sequence index `v` from the 3rd and 2nd LSBs
/// of the radio frame number, as specified in TS 38.212 V19.4.0 §7.1.2.
pub fn pbch_scrambling_index_from_sfn(system_frame_number: u16) -> Result<u8, PbchDmrsError> {
    if system_frame_number > 1023 {
        return Err(PbchDmrsError::InvalidSystemFrameNumber(system_frame_number));
    }
    Ok(((system_frame_number >> 1) & 0b11) as u8)
}

/// Scramble a PBCH payload using `v` derived from the frame number. The
/// exemption mask remains explicit until the payload-category builder derives
/// it from the actual interleaved BCH fields.
pub fn pbch_payload_scramble_for_frame(
    payload: [u8; PBCH_PAYLOAD_BITS],
    scramble_exempt: [bool; PBCH_PAYLOAD_BITS],
    physical_cell_id: u16,
    system_frame_number: u16,
    candidate_set: SsbCandidateSet,
) -> Result<[u8; PBCH_PAYLOAD_BITS], PbchDmrsError> {
    let v = pbch_scrambling_index_from_sfn(system_frame_number)?;
    pbch_payload_scramble(payload, scramble_exempt, physical_cell_id, v, candidate_set)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SsbCandidateSet {
    Four,
    Eight,
    Ten,
    Twenty,
    SixtyFour,
}

impl SsbCandidateSet {
    const fn count(self) -> u8 {
        match self {
            Self::Four => 4,
            Self::Eight => 8,
            Self::Ten => 10,
            Self::Twenty => 20,
            Self::SixtyFour => 64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PbchDmrsError {
    InvalidPhysicalCellIdentity(u16),
    UnsupportedReceiveCandidateSet(SsbCandidateSet),
    InvalidSystemFrameNumber(u16),
    InvalidSsbSubcarrierOffsetMsb(u8),
    CandidateIndexOutOfRange { index: u8, candidate_count: u8 },
    InvalidHalfFrame(u8),
    InvalidScramblingIndex(u8),
    InvalidExemptBitCount { expected: usize, actual: usize },
    NonBinaryPayloadBit { index: usize, value: u8 },
    GoldSequence(GoldSequenceError),
}

impl From<GoldSequenceError> for PbchDmrsError {
    fn from(value: GoldSequenceError) -> Self {
        Self::GoldSequence(value)
    }
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PbchDmrsGrid {
    /// `None` means that this mapper did not populate the RE; it does not mean
    /// a transmitted zero. PSS, SSS, and PBCH data are separate mappings.
    pub resource_elements: [[Option<Complex64>; SSB_SUBCARRIERS]; SSB_SYMBOLS],
    pub(super) physical_cell_id: u16,
    pub(super) candidate_index: u8,
    pub(super) half_frame: u8,
    pub(super) candidate_set: SsbCandidateSet,
}

/// PBCH DM-RS hypothesis and per-symbol flat-channel estimate.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PbchDmrsDetection {
    pub candidate_index: u8,
    pub half_frame: u8,
    pub metric: f64,
    pub channel: [Complex64; SSB_SYMBOLS],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PbchReceiveError {
    InvalidCellIdentity(u16),
    MissingChannelEstimate { symbol: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PbchDecodeError {
    Reference(PbchDmrsError),
    NoReference,
    Equalization(PbchReceiveError),
    Polar(super::PolarError),
    CrcMismatch,
}

/// Decode a BCH transport block from an acquired SSB grid. The returned bits
/// are still payload-scrambled and include neither MIB parsing nor RRC state.
/// This single-path decoder assumes a flat channel per OFDM symbol.
pub fn decode_pbch_grid(
    grid: &[[Complex64; SSB_SUBCARRIERS]; SSB_SYMBOLS],
    physical_cell_id: u16,
    candidate_set: SsbCandidateSet,
) -> Result<([u8; PBCH_PAYLOAD_BITS], PbchDmrsDetection), PbchDecodeError> {
    let reference = detect_pbch_dmrs(grid, physical_cell_id, candidate_set)
        .map_err(PbchDecodeError::Reference)?
        .ok_or(PbchDecodeError::NoReference)?;
    let symbols = equalize_pbch_symbols(grid, physical_cell_id, &reference)
        .map_err(PbchDecodeError::Equalization)?;
    let soft = super::demap_pbch_soft(
        &symbols,
        physical_cell_id,
        reference.candidate_index,
        candidate_set,
    )
    .map_err(PbchDecodeError::Reference)?;
    let decoded = super::pbch_polar_decode_sc(&soft).map_err(PbchDecodeError::Polar)?;
    let parity =
        super::crc24c_parity(&decoded[..PBCH_PAYLOAD_BITS]).expect("polar decisions are binary");
    if decoded[PBCH_PAYLOAD_BITS..] != parity {
        return Err(PbchDecodeError::CrcMismatch);
    }
    let mut payload = [0; PBCH_PAYLOAD_BITS];
    payload.copy_from_slice(&decoded[..PBCH_PAYLOAD_BITS]);
    Ok((payload, reference))
}

/// Extract and equalize PBCH QPSK symbols in increasing k, then l order.
/// The supplied DM-RS estimates assume a flat channel per OFDM symbol.
pub fn equalize_pbch_symbols(
    grid: &[[Complex64; SSB_SUBCARRIERS]; SSB_SYMBOLS],
    physical_cell_id: u16,
    reference: &PbchDmrsDetection,
) -> Result<[Complex64; super::PBCH_MODULATED_SYMBOLS], PbchReceiveError> {
    if physical_cell_id > 1007 {
        return Err(PbchReceiveError::InvalidCellIdentity(physical_cell_id));
    }
    for l in 1..SSB_SYMBOLS {
        let h = reference.channel[l];
        let norm = h.re * h.re + h.im * h.im;
        if !norm.is_finite() || norm <= f64::MIN_POSITIVE {
            return Err(PbchReceiveError::MissingChannelEstimate { symbol: l });
        }
    }
    let mut output = [Complex64::ZERO; super::PBCH_MODULATED_SYMBOLS];
    // Same order as the mapper (TS 38.211 7.4.3.1.3: k first, then l).
    let mut index = 0;
    for l in 1..SSB_SYMBOLS {
        for k in 0..SSB_SUBCARRIERS {
            if super::ssb_grid::pbch_region(l, k)
                && !super::ssb_grid::is_dmrs_location(physical_cell_id, l, k)
            {
                let h = reference.channel[l];
                let sample = grid[l][k];
                let norm = h.re * h.re + h.im * h.im;
                output[index] = Complex64::new(
                    (sample.re * h.re + sample.im * h.im) / norm,
                    (sample.im * h.re - sample.re * h.im) / norm,
                );
                index += 1;
            }
        }
    }
    debug_assert_eq!(index, output.len());
    Ok(output)
}

/// Search the eight distinct PBCH DM-RS sequences in an extracted SSB grid.
/// For four candidates, the reference also identifies the half-frame bit;
/// for eight candidates it is not encoded in the DM-RS and is returned as 0.
/// The estimate assumes a flat channel across each OFDM symbol.
pub fn detect_pbch_dmrs(
    grid: &[[Complex64; SSB_SUBCARRIERS]; SSB_SYMBOLS],
    physical_cell_id: u16,
    candidate_set: SsbCandidateSet,
) -> Result<Option<PbchDmrsDetection>, PbchDmrsError> {
    if !matches!(
        candidate_set,
        SsbCandidateSet::Four | SsbCandidateSet::Eight
    ) {
        return Err(PbchDmrsError::UnsupportedReceiveCandidateSet(candidate_set));
    }
    let mut best: Option<PbchDmrsDetection> = None;
    for hypothesis in 0..8 {
        let (candidate_index, half_frame) = if candidate_set == SsbCandidateSet::Four {
            (hypothesis % 4, hypothesis / 4)
        } else {
            (hypothesis, 0)
        };
        let reference =
            map_pbch_dmrs(physical_cell_id, candidate_index, half_frame, candidate_set)?;
        let mut correlation = [Complex64::ZERO; SSB_SYMBOLS];
        let mut energy = 0.0;
        let mut count = [0usize; SSB_SYMBOLS];
        for l in 1..SSB_SYMBOLS {
            for k in 0..SSB_SUBCARRIERS {
                if let Some(r) = reference.resource_elements[l][k] {
                    let s = grid[l][k];
                    energy += s.re * s.re + s.im * s.im;
                    correlation[l].re += s.re * r.re + s.im * r.im;
                    correlation[l].im += s.im * r.re - s.re * r.im;
                    count[l] += 1;
                }
            }
        }
        if !energy.is_finite() || energy <= 0.0 {
            continue;
        }
        let mut channel = [Complex64::ZERO; SSB_SYMBOLS];
        let mut score = 0.0;
        for l in 1..SSB_SYMBOLS {
            let n = count[l] as f64;
            channel[l] = Complex64::new(correlation[l].re / n, correlation[l].im / n);
            score += (correlation[l].re.powi(2) + correlation[l].im.powi(2)) / n;
        }
        let result = PbchDmrsDetection {
            candidate_index,
            half_frame,
            metric: score / energy,
            channel,
        };
        if best.is_none_or(|previous| result.metric > previous.metric) {
            best = Some(result);
        }
    }
    Ok(best)
}

/// Compute c_init from TS 38.211 V19.5.0 §7.4.1.4.1.
/// For Lmax=4, `half_frame` participates in i_SSB; for larger candidate sets,
/// the standard uses only the three least significant candidate-index bits.
pub fn pbch_dmrs_c_init(
    physical_cell_id: u16,
    candidate_index: u8,
    half_frame: u8,
    candidate_set: SsbCandidateSet,
) -> Result<u32, PbchDmrsError> {
    validate_candidate(physical_cell_id, candidate_index, half_frame, candidate_set)?;
    let i_ssb = match candidate_set {
        SsbCandidateSet::Four => u64::from(half_frame) * 4 + u64::from(candidate_index & 0b11),
        SsbCandidateSet::Eight
        | SsbCandidateSet::Ten
        | SsbCandidateSet::Twenty
        | SsbCandidateSet::SixtyFour => u64::from(candidate_index & 0b111),
    };
    let cell_id = u64::from(physical_cell_id);
    let seed = (1_u64 << 11) * (i_ssb + 1) * (cell_id / 4 + 1)
        + (1_u64 << 6) * (i_ssb + 1)
        + (cell_id % 4);
    Ok((seed % (1_u64 << 31)) as u32)
}

/// Generate the 144 QPSK PBCH DM-RS symbols from TS 38.211 §§7.4.1.4.1 and 5.2.1.
pub fn pbch_dmrs_sequence(
    physical_cell_id: u16,
    candidate_index: u8,
    half_frame: u8,
    candidate_set: SsbCandidateSet,
) -> Result<[Complex64; PBCH_DMRS_SYMBOLS], PbchDmrsError> {
    let c_init = pbch_dmrs_c_init(physical_cell_id, candidate_index, half_frame, candidate_set)?;
    let bits = gold_sequence(c_init, PBCH_DMRS_SYMBOLS * 2)?;
    let scale = core::f64::consts::FRAC_1_SQRT_2;
    Ok(core::array::from_fn(|m| {
        Complex64::new(
            (1.0 - 2.0 * f64::from(bits[2 * m])) * scale,
            (1.0 - 2.0 * f64::from(bits[2 * m + 1])) * scale,
        )
    }))
}

/// Map the 144 PBCH DM-RS values into their 3GPP SS/PBCH-block RE locations.
///
/// The sequence is assigned in increasing subcarrier index, then increasing
/// OFDM symbol index, as specified in TS 38.211 §7.4.3.1.3.
pub fn map_pbch_dmrs(
    physical_cell_id: u16,
    candidate_index: u8,
    half_frame: u8,
    candidate_set: SsbCandidateSet,
) -> Result<PbchDmrsGrid, PbchDmrsError> {
    let sequence =
        pbch_dmrs_sequence(physical_cell_id, candidate_index, half_frame, candidate_set)?;
    let v = usize::from(physical_cell_id % 4);
    let mut resource_elements = [[None; SSB_SUBCARRIERS]; SSB_SYMBOLS];
    let mut m = 0;

    // TS 38.211 V19.5.0 7.4.3.1.3: DM-RS "in increasing order of first k and then l" (k fastest).
    for l in [1, 2, 3] {
        for k in 0..SSB_SUBCARRIERS {
            if k % 4 != v {
                continue;
            }
            if dmrs_re(l, k, v) {
                resource_elements[l][k] = Some(sequence[m]);
                m += 1;
            }
        }
    }

    debug_assert_eq!(m, PBCH_DMRS_SYMBOLS);
    Ok(PbchDmrsGrid {
        resource_elements,
        physical_cell_id,
        candidate_index,
        half_frame,
        candidate_set,
    })
}

fn dmrs_re(symbol: usize, subcarrier: usize, v: usize) -> bool {
    match symbol {
        1 | 3 => true,
        2 => (subcarrier <= v + 44) || (subcarrier >= 192 + v),
        _ => false,
    }
}

fn validate_candidate(
    physical_cell_id: u16,
    candidate_index: u8,
    half_frame: u8,
    candidate_set: SsbCandidateSet,
) -> Result<(), PbchDmrsError> {
    if physical_cell_id > 1007 {
        return Err(PbchDmrsError::InvalidPhysicalCellIdentity(physical_cell_id));
    }
    if half_frame > 1 {
        return Err(PbchDmrsError::InvalidHalfFrame(half_frame));
    }
    if candidate_index >= candidate_set.count() {
        return Err(PbchDmrsError::CandidateIndexOutOfRange {
            index: candidate_index,
            candidate_count: candidate_set.count(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_source_bits_for_all_sfn_scrambling_phases() {
        for set in [
            SsbCandidateSet::Four,
            SsbCandidateSet::Eight,
            SsbCandidateSet::Ten,
            SsbCandidateSet::Twenty,
            SsbCandidateSet::SixtyFour,
        ] {
            for sfn in 0..8u16 {
                let mut source = core::array::from_fn(|i| u8::from((i * 7 + 3) % 11 < 5));
                for bit in 0..4 {
                    source[24 + bit] = ((sfn >> (3 - bit)) & 1) as u8;
                }
                let payload = prepare_pbch_payload(source, set).unwrap();
                let scrambled = payload.scramble(321, sfn, set).unwrap();
                assert_eq!(
                    recover_pbch_source_bits(scrambled, 321, set).unwrap(),
                    source
                );
            }
        }
    }
    use crate::phy::mib::{CommonSubcarrierSpacing, DmrsTypeAPosition, PdcchConfigSib1};

    #[test]
    fn payload_scrambling_index_tracks_sfn_third_and_second_lsb() {
        for (sfn, expected) in [(0, 0), (2, 1), (4, 2), (6, 3), (1023, 3)] {
            assert_eq!(pbch_scrambling_index_from_sfn(sfn), Ok(expected));
        }
        assert_eq!(
            pbch_scrambling_index_from_sfn(1024),
            Err(PbchDmrsError::InvalidSystemFrameNumber(1024))
        );
    }

    #[test]
    fn payload_interleaver_matches_release_19_table_and_is_a_permutation() {
        let input = core::array::from_fn(|i| i as u8);
        let output = pbch_payload_interleave(input);
        for (i, &position) in PBCH_PAYLOAD_INTERLEAVER.iter().enumerate() {
            assert_eq!(output[position], i as u8);
        }
        let mut sorted = output;
        sorted.sort_unstable();
        assert_eq!(sorted, core::array::from_fn(|i| i as u8));
    }

    #[test]
    fn payload_interleaver_places_category_bits_at_table_outputs() {
        // TS 38.212 Table 7.1.1-1: G(0)=16, G(7)=6, G(14)=1.
        let mut categories = [0; PBCH_PAYLOAD_BITS];
        categories[0] = 1;
        categories[7] = 1;
        categories[14] = 1;
        let mut expected = [0; PBCH_PAYLOAD_BITS];
        expected[16] = 1;
        expected[6] = 1;
        expected[1] = 1;
        assert_eq!(pbch_payload_interleave(categories), expected);
    }

    #[test]
    fn payload_preparation_groups_standard_fields_and_derives_exemptions() {
        let source = [0; PBCH_PAYLOAD_BITS];
        let cases = [
            (SsbCandidateSet::Four, 3, [25, 26, 28, 0, 0, 0]),
            (SsbCandidateSet::Eight, 3, [25, 26, 28, 0, 0, 0]),
            (SsbCandidateSet::Ten, 4, [25, 26, 28, 31, 0, 0]),
            (SsbCandidateSet::Twenty, 5, [25, 26, 28, 30, 31, 0]),
            (SsbCandidateSet::SixtyFour, 6, [25, 26, 28, 29, 30, 31]),
        ];
        for (candidate_set, expected_count, source_positions) in cases {
            let prepared = prepare_pbch_payload(source, candidate_set).unwrap();
            assert_eq!(prepared.bits, [0; PBCH_PAYLOAD_BITS]);
            assert_eq!(
                prepared.scramble_exempt.iter().filter(|&&bit| bit).count(),
                expected_count
            );
            for source_position in source_positions.into_iter().filter(|&i| i != 0) {
                let category_position = match source_position {
                    25 | 26 => {
                        if source_position == 25 {
                            7
                        } else {
                            8
                        }
                    }
                    28 => 10,
                    29..=31 => 11 + (source_position - 29),
                    _ => unreachable!(),
                };
                let output_position = PBCH_PAYLOAD_INTERLEAVER[category_position];
                assert!(prepared.scramble_exempt[output_position]);
            }
            assert_eq!(
                prepared.scramble_exempt.iter().filter(|&&bit| bit).count(),
                expected_count
            );
        }
    }

    #[test]
    fn payload_preparation_rejects_non_binary_source_bits() {
        let mut source = [0; PBCH_PAYLOAD_BITS];
        source[27] = 2;
        assert_eq!(
            prepare_pbch_payload(source, SsbCandidateSet::Eight),
            Err(PbchDmrsError::NonBinaryPayloadBit {
                index: 27,
                value: 2
            })
        );
    }

    #[test]
    fn timing_bits_follow_sfn_half_frame_kssb_and_candidate_rules() {
        let common = |candidate_index, candidate_set| PbchTimingInput {
            system_frame_number: 0b10_1101_0110,
            half_frame: 1,
            candidate_index,
            candidate_set,
            ssb_subcarrier_offset_msb: 1,
            type0_pdcch_repetition_enabled: true,
        };
        assert_eq!(
            encode_pbch_timing_bits(common(3, SsbCandidateSet::Four)),
            Ok([0, 1, 1, 0, 1, 1, 0, 1])
        );
        assert_eq!(
            encode_pbch_timing_bits(common(7, SsbCandidateSet::Eight)),
            Ok([0, 1, 1, 0, 1, 1, 0, 1])
        );
        assert_eq!(
            encode_pbch_timing_bits(common(9, SsbCandidateSet::Ten)),
            Ok([0, 1, 1, 0, 1, 1, 0, 1])
        );
        assert_eq!(
            encode_pbch_timing_bits(common(19, SsbCandidateSet::Twenty)),
            Ok([0, 1, 1, 0, 1, 1, 1, 0])
        );
        assert_eq!(
            encode_pbch_timing_bits(common(63, SsbCandidateSet::SixtyFour)),
            Ok([0, 1, 1, 0, 1, 1, 1, 1])
        );
    }

    #[test]
    fn timing_bit_encoder_rejects_invalid_values() {
        let input = PbchTimingInput {
            system_frame_number: 1024,
            half_frame: 0,
            candidate_index: 0,
            candidate_set: SsbCandidateSet::Four,
            ssb_subcarrier_offset_msb: 0,
            type0_pdcch_repetition_enabled: false,
        };
        assert_eq!(
            encode_pbch_timing_bits(input),
            Err(PbchDmrsError::InvalidSystemFrameNumber(1024))
        );
        let input = PbchTimingInput {
            system_frame_number: 0,
            half_frame: 0,
            candidate_index: 4,
            candidate_set: SsbCandidateSet::Four,
            ssb_subcarrier_offset_msb: 0,
            type0_pdcch_repetition_enabled: false,
        };
        assert_eq!(
            encode_pbch_timing_bits(input),
            Err(PbchDmrsError::CandidateIndexOutOfRange {
                index: 4,
                candidate_count: 4
            })
        );
    }

    #[test]
    fn pbch_payload_builder_encodes_mib_and_timing_together() {
        let mib = MasterInformationBlock {
            system_frame_number: 0x2D6,
            common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
            ssb_subcarrier_offset: 10,
            dmrs_type_a_position: DmrsTypeAPosition::Symbol3,
            pdcch_config_sib1: PdcchConfigSib1 {
                control_resource_set_zero: 6,
                search_space_zero: 9,
            },
            cell_barred: false,
            intra_frequency_reselection_allowed: true,
            spare: 0,
        };
        let timing = PbchTimingInput {
            system_frame_number: 0x2D6,
            half_frame: 1,
            candidate_index: 7,
            candidate_set: SsbCandidateSet::Eight,
            ssb_subcarrier_offset_msb: 1,
            type0_pdcch_repetition_enabled: true,
        };
        let payload = build_pbch_payload(mib, timing).unwrap();
        assert_eq!(
            payload.scramble_exempt.iter().filter(|&&bit| bit).count(),
            3
        );
        assert_eq!(
            payload.scramble(321, 0x2D6, SsbCandidateSet::Eight),
            pbch_payload_scramble_for_frame(
                payload.bits,
                payload.scramble_exempt,
                321,
                0x2D6,
                SsbCandidateSet::Eight
            )
        );
        assert_eq!(
            build_pbch_payload(
                mib,
                PbchTimingInput {
                    system_frame_number: 0x2D7,
                    ..timing
                }
            ),
            Err(PbchPayloadBuildError::MibTimingFrameMismatch {
                mib_sfn: 0x2D6,
                timing_sfn: 0x2D7,
            })
        );
    }

    #[test]
    fn each_source_field_position_lands_in_its_release_19_category() {
        for source_index in 0..PBCH_PAYLOAD_BITS {
            let mut source = [0; PBCH_PAYLOAD_BITS];
            source[source_index] = 1;
            let prepared = prepare_pbch_payload(source, SsbCandidateSet::Four).unwrap();
            let category_position = match source_index {
                1..=6 => source_index - 1,
                24..=27 => source_index - 18,
                28 => 10,
                29..=31 => source_index - 18,
                0 => 14,
                7..=23 => source_index + 8,
                _ => unreachable!(),
            };
            let output_position = PBCH_PAYLOAD_INTERLEAVER[category_position];
            assert_eq!(
                prepared.bits[output_position], 1,
                "source bit {source_index}"
            );
            assert_eq!(
                prepared.bits.iter().filter(|&&bit| bit == 1).count(),
                1,
                "source bit {source_index}"
            );
        }
    }

    #[test]
    fn payload_scrambling_skips_exempt_bits_and_uses_v_offset() {
        let payload = core::array::from_fn(|i| (i % 2) as u8);
        let exempt = core::array::from_fn(|i| i % 8 == 0);
        let pci = 321;
        let v = 2;
        let lmax = SsbCandidateSet::Ten;
        let offset = usize::from(v) * (PBCH_PAYLOAD_BITS - 4);
        let n = exempt.iter().filter(|skip| !**skip).count();
        let seq = gold_sequence(pci as u32, offset + n).unwrap();
        let result = pbch_payload_scramble(payload, exempt, pci, v, lmax).unwrap();
        assert_eq!(
            pbch_payload_scramble_for_frame(payload, exempt, pci, 4, lmax),
            Ok(result)
        );
        let mut j = 0;
        for i in 0..PBCH_PAYLOAD_BITS {
            let expected = if exempt[i] {
                payload[i]
            } else {
                let bit = payload[i] ^ seq[offset + j];
                j += 1;
                bit
            };
            assert_eq!(result[i], expected);
        }
        assert_eq!(j, n);
    }

    #[test]
    fn payload_scrambling_rejects_invalid_parameters_and_bits() {
        let payload = [0; PBCH_PAYLOAD_BITS];
        let exempt = [false; PBCH_PAYLOAD_BITS];
        assert_eq!(
            pbch_payload_scramble(payload, exempt, 1008, 0, SsbCandidateSet::Four),
            Err(PbchDmrsError::InvalidPhysicalCellIdentity(1008))
        );
        assert_eq!(
            pbch_payload_scramble(payload, exempt, 1, 4, SsbCandidateSet::Four),
            Err(PbchDmrsError::InvalidScramblingIndex(4))
        );
        let mut non_binary = payload;
        non_binary[9] = 2;
        assert_eq!(
            pbch_payload_scramble(non_binary, exempt, 1, 0, SsbCandidateSet::Four),
            Err(PbchDmrsError::NonBinaryPayloadBit { index: 9, value: 2 })
        );
        assert_eq!(
            pbch_payload_scramble(
                payload,
                [false; PBCH_PAYLOAD_BITS],
                1,
                0,
                SsbCandidateSet::Four
            ),
            Err(PbchDmrsError::InvalidExemptBitCount {
                expected: 3,
                actual: 0,
            })
        );
    }

    #[test]
    fn candidate_index_selects_two_or_three_lsb_for_dmrs_seed() {
        let four = pbch_dmrs_c_init(1007, 0, 0, SsbCandidateSet::Four).unwrap();
        let four_second_half = pbch_dmrs_c_init(1007, 0, 1, SsbCandidateSet::Four).unwrap();
        let eight_a = pbch_dmrs_c_init(1007, 0, 0, SsbCandidateSet::Eight).unwrap();
        let eight_b = pbch_dmrs_c_init(1007, 4, 0, SsbCandidateSet::Eight).unwrap();
        assert_eq!(four, 516_163);
        assert_eq!(four_second_half, 2_580_803);
        assert_eq!(eight_a, 516_163);
        assert_eq!(eight_b, 2_580_803);
        assert_eq!(
            pbch_dmrs_c_init(1007, 0, 1, SsbCandidateSet::Eight).unwrap(),
            eight_a
        );
        assert_ne!(eight_a, eight_b);
    }

    #[test]
    fn dmrs_mapping_has_60_24_60_re_per_symbol_and_frequency_first_order() {
        let cell_id = 0;
        let sequence = pbch_dmrs_sequence(cell_id, 0, 0, SsbCandidateSet::Four).unwrap();
        let grid = map_pbch_dmrs(cell_id, 0, 0, SsbCandidateSet::Four).unwrap();
        let counts: Vec<_> = grid
            .resource_elements
            .iter()
            .map(|symbol| symbol.iter().filter(|re| re.is_some()).count())
            .collect();
        assert_eq!(counts, [0, 60, 24, 60]);
        // k runs fastest (TS 38.211 7.4.3.1.3; srsRAN_4G agrees, tests/polar_srsran_oracle.rs).
        assert_eq!(grid.resource_elements[1][0], Some(sequence[0]));
        assert_eq!(grid.resource_elements[1][4], Some(sequence[1]));
        assert_eq!(grid.resource_elements[1][236], Some(sequence[59]));
        assert_eq!(grid.resource_elements[2][0], Some(sequence[60]));
        assert_eq!(grid.resource_elements[2][236], Some(sequence[83]));
        assert_eq!(grid.resource_elements[3][0], Some(sequence[84]));
        assert_eq!(grid.resource_elements[3][236], Some(sequence[143]));
    }

    #[test]
    fn rejects_invalid_cell_identity_and_ssb_candidate_index() {
        assert_eq!(
            pbch_dmrs_sequence(1008, 0, 0, SsbCandidateSet::Four),
            Err(PbchDmrsError::InvalidPhysicalCellIdentity(1008))
        );
        assert_eq!(
            pbch_dmrs_sequence(0, 4, 0, SsbCandidateSet::Four),
            Err(PbchDmrsError::CandidateIndexOutOfRange {
                index: 4,
                candidate_count: 4,
            })
        );
        assert_eq!(
            pbch_dmrs_sequence(0, 0, 2, SsbCandidateSet::Four),
            Err(PbchDmrsError::InvalidHalfFrame(2))
        );
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
