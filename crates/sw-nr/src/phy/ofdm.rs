//! NR OFDM baseband generation for normal cyclic prefix.
//!
//! The symbol timing and CP lengths implement 3GPP TS 38.211 V19.5.0 clause
//! 5.3.1. Resource-element/channel mapping is deliberately a separate layer;
//! callers provide the already-mapped DFT-bin vector for each OFDM symbol.

use core::f64::consts::TAU;

pub const SYMBOLS_PER_SLOT: usize = 14;
const MIN_FFT_SIZE: usize = 2048;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Complex64 {
    pub re: f64,
    pub im: f64,
}

impl Complex64 {
    pub const ZERO: Self = Self { re: 0.0, im: 0.0 };

    pub const fn new(re: f64, im: f64) -> Self {
        Self { re, im }
    }

    fn add(self, rhs: Self) -> Self {
        Self::new(self.re + rhs.re, self.im + rhs.im)
    }

    fn sub(self, rhs: Self) -> Self {
        Self::new(self.re - rhs.re, self.im - rhs.im)
    }

    pub(super) fn mul(self, rhs: Self) -> Self {
        Self::new(
            self.re * rhs.re - self.im * rhs.im,
            self.re * rhs.im + self.im * rhs.re,
        )
    }

    fn scale(self, value: f64) -> Self {
        Self::new(self.re * value, self.im * value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum OfdmError {
    NumerologyOutOfRange(u8),
    UnsupportedFftSize(usize),
    SlotOutOfRange {
        numerology: u8,
        slot: usize,
    },
    WrongSymbolCount {
        expected: usize,
        actual: usize,
    },
    WrongBinCount {
        symbol: usize,
        expected: usize,
        actual: usize,
    },
    WrongSampleCount {
        expected: usize,
        actual: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct OfdmConfig {
    /// μ from TS 38.211, with SCS = 15 kHz × 2^μ.
    pub numerology: u8,
    /// Implementation-selected transform size. Must be a power of two and a
    /// multiple of 2048 so the TS 38.211 CP timing maps to integer samples.
    pub fft_size: usize,
}

impl OfdmConfig {
    pub fn validate(self) -> Result<Self, OfdmError> {
        if self.numerology > 4 {
            return Err(OfdmError::NumerologyOutOfRange(self.numerology));
        }
        if self.fft_size < MIN_FFT_SIZE
            || !self.fft_size.is_power_of_two()
            || self.fft_size % MIN_FFT_SIZE != 0
        {
            return Err(OfdmError::UnsupportedFftSize(self.fft_size));
        }
        Ok(self)
    }

    pub fn subcarrier_spacing_hz(self) -> Result<u64, OfdmError> {
        self.validate()?;
        Ok(15_000_u64 << self.numerology)
    }

    /// Sample rate chosen by this implementation: FFT size × subcarrier spacing.
    /// TS 38.211 specifies the waveform/timing, not this particular FFT size.
    pub fn sample_rate_hz(self) -> Result<u64, OfdmError> {
        self.validate()?;
        Ok((self.fft_size as u64) * (15_000_u64 << self.numerology))
    }

    pub fn slots_per_subframe(self) -> Result<usize, OfdmError> {
        self.validate()?;
        Ok(1_usize << self.numerology)
    }

    /// CP length in samples for an OFDM symbol within the current subframe.
    pub fn cyclic_prefix_samples(
        self,
        slot_in_subframe: usize,
        symbol_in_slot: usize,
    ) -> Result<usize, OfdmError> {
        self.validate()?;
        let slots = 1_usize << self.numerology;
        if slot_in_subframe >= slots {
            return Err(OfdmError::SlotOutOfRange {
                numerology: self.numerology,
                slot: slot_in_subframe,
            });
        }
        if symbol_in_slot >= SYMBOLS_PER_SLOT {
            return Err(OfdmError::WrongSymbolCount {
                expected: SYMBOLS_PER_SLOT,
                actual: symbol_in_slot + 1,
            });
        }

        let scale = self.fft_size / MIN_FFT_SIZE;
        let base_cp = 144 * scale;
        let long_cp_extra = 16 * scale * (1_usize << self.numerology);
        let symbol_in_subframe = slot_in_subframe * SYMBOLS_PER_SLOT + symbol_in_slot;
        let long_cp_period = 7 * (1_usize << self.numerology);
        let has_long_cp = symbol_in_subframe % long_cp_period == 0;
        Ok(base_cp + if has_long_cp { long_cp_extra } else { 0 })
    }
}

/// One slot of already-resource-mapped, frequency-domain OFDM symbols.
/// Each symbol contains exactly `config.fft_size` DFT bins in normal FFT order:
/// DC at bin 0, positive frequencies at low bins, negative frequencies at high bins.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct OfdmSlotGrid {
    pub config: OfdmConfig,
    pub slot_in_subframe: usize,
    pub symbols: Vec<Vec<Complex64>>,
}

impl OfdmSlotGrid {
    /// Demodulate one CP-aligned slot into frequency-domain symbols.
    ///
    /// The caller must provide exactly one slot beginning at the first sample
    /// of its cyclic prefix. Timing and carrier-frequency acquisition are not
    /// performed here.
    pub fn demodulate(
        config: OfdmConfig,
        slot_in_subframe: usize,
        samples: &[Complex64],
    ) -> Result<Self, OfdmError> {
        let config = config.validate()?;
        let slots = 1_usize << config.numerology;
        if slot_in_subframe >= slots {
            return Err(OfdmError::SlotOutOfRange {
                numerology: config.numerology,
                slot: slot_in_subframe,
            });
        }

        let mut expected = SYMBOLS_PER_SLOT * config.fft_size;
        for symbol in 0..SYMBOLS_PER_SLOT {
            expected += config.cyclic_prefix_samples(slot_in_subframe, symbol)?;
        }
        if samples.len() != expected {
            return Err(OfdmError::WrongSampleCount {
                expected,
                actual: samples.len(),
            });
        }

        let mut cursor = 0;
        let mut useful: Vec<&[Complex64]> = Vec::with_capacity(SYMBOLS_PER_SLOT);
        for symbol in 0..SYMBOLS_PER_SLOT {
            let cp_len = config.cyclic_prefix_samples(slot_in_subframe, symbol)?;
            cursor += cp_len;
            useful.push(&samples[cursor..cursor + config.fft_size]);
            cursor += config.fft_size;
        }
        let symbols = parallel_forward_fft(&useful);
        Ok(Self {
            config,
            slot_in_subframe,
            symbols,
        })
    }

    pub fn modulate(&self) -> Result<Vec<Complex64>, OfdmError> {
        let config = self.config.validate()?;
        let slots = 1_usize << config.numerology;
        if self.slot_in_subframe >= slots {
            return Err(OfdmError::SlotOutOfRange {
                numerology: config.numerology,
                slot: self.slot_in_subframe,
            });
        }
        if self.symbols.len() != SYMBOLS_PER_SLOT {
            return Err(OfdmError::WrongSymbolCount {
                expected: SYMBOLS_PER_SLOT,
                actual: self.symbols.len(),
            });
        }

        let mut waveform = Vec::with_capacity(self.slot_sample_count()?);
        for (symbol_index, bins) in self.symbols.iter().enumerate() {
            if bins.len() != config.fft_size {
                return Err(OfdmError::WrongBinCount {
                    symbol: symbol_index,
                    expected: config.fft_size,
                    actual: bins.len(),
                });
            }

            let useful = inverse_fft(bins);
            let cp_len = config.cyclic_prefix_samples(self.slot_in_subframe, symbol_index)?;
            waveform.extend_from_slice(&useful[useful.len() - cp_len..]);
            waveform.extend_from_slice(&useful);
        }
        Ok(waveform)
    }

    pub fn slot_sample_count(&self) -> Result<usize, OfdmError> {
        let config = self.config.validate()?;
        let mut total = SYMBOLS_PER_SLOT * config.fft_size;
        for symbol in 0..SYMBOLS_PER_SLOT {
            total += config.cyclic_prefix_samples(self.slot_in_subframe, symbol)?;
        }
        Ok(total)
    }
}

/// Modulate one already-mapped frequency-domain OFDM symbol, including its
/// normal cyclic prefix. This is the O-RU-side frequency-to-time operation
/// used when O-RAN Section Type 1 delivers symbols individually.
pub fn modulate_symbol(
    config: OfdmConfig,
    slot_in_subframe: usize,
    symbol_in_slot: usize,
    bins: &[Complex64],
) -> Result<Vec<Complex64>, OfdmError> {
    let config = config.validate()?;
    let slots = 1_usize << config.numerology;
    if slot_in_subframe >= slots {
        return Err(OfdmError::SlotOutOfRange {
            numerology: config.numerology,
            slot: slot_in_subframe,
        });
    }
    if symbol_in_slot >= SYMBOLS_PER_SLOT {
        return Err(OfdmError::WrongSymbolCount {
            expected: SYMBOLS_PER_SLOT,
            actual: symbol_in_slot + 1,
        });
    }
    if bins.len() != config.fft_size {
        return Err(OfdmError::WrongBinCount {
            symbol: symbol_in_slot,
            expected: config.fft_size,
            actual: bins.len(),
        });
    }
    let useful = inverse_fft(bins);
    let cp_len = config.cyclic_prefix_samples(slot_in_subframe, symbol_in_slot)?;
    let mut output = Vec::with_capacity(cp_len + config.fft_size);
    output.extend_from_slice(&useful[useful.len() - cp_len..]);
    output.extend_from_slice(&useful);
    Ok(output)
}

/// Demodulate one CP-aligned normal-CP OFDM symbol to its DFT bins. The input
/// starts at the first cyclic-prefix sample; timing and frequency acquisition
/// remain the caller's responsibility.
pub fn demodulate_symbol(
    config: OfdmConfig,
    slot_in_subframe: usize,
    symbol_in_slot: usize,
    samples: &[Complex64],
) -> Result<Vec<Complex64>, OfdmError> {
    let config = config.validate()?;
    let expected =
        config.cyclic_prefix_samples(slot_in_subframe, symbol_in_slot)? + config.fft_size;
    if samples.len() != expected {
        return Err(OfdmError::WrongSampleCount {
            expected,
            actual: samples.len(),
        });
    }
    Ok(forward_fft(&samples[expected - config.fft_size..]))
}

/// OFDM symbols per slot with the extended cyclic prefix (TS 38.211 V19.5.0 Table 4.3.2-2).
#[allow(dead_code)]
pub const SYMBOLS_PER_SLOT_EXT_CP: usize = 12;

impl OfdmConfig {
    /// Extended cyclic prefix length in samples (TS 38.211 V19.5.0 5.3.1: N_CP = 512 kappa 2^-mu for every symbol, against
    /// N_u = 2048 kappa 2^-mu, so a quarter of the transform size). Table 4.2-1 offers the extended CP only for mu = 2
    /// (60 kHz); other numerologies are rejected.
    pub fn extended_cyclic_prefix_samples(self) -> Result<usize, OfdmError> {
        self.validate()?;
        if self.numerology != 2 {
            return Err(OfdmError::NumerologyOutOfRange(self.numerology));
        }
        Ok(self.fft_size / 4)
    }
}

/// Modulate one extended-CP slot (mu = 2): `symbols` holds the 12 mapped DFT-bin vectors (same bin order as
/// [`OfdmSlotGrid`]). Every symbol carries the same CP, so the slot index within the subframe does not matter.
#[allow(dead_code)]
pub fn modulate_slot_extended_cp(config: OfdmConfig, symbols: &[Vec<Complex64>]) -> Result<Vec<Complex64>, OfdmError> {
    let cp = config.extended_cyclic_prefix_samples()?;
    if symbols.len() != SYMBOLS_PER_SLOT_EXT_CP {
        return Err(OfdmError::WrongSymbolCount { expected: SYMBOLS_PER_SLOT_EXT_CP, actual: symbols.len() });
    }
    let mut out = Vec::with_capacity(SYMBOLS_PER_SLOT_EXT_CP * (cp + config.fft_size));
    for (i, bins) in symbols.iter().enumerate() {
        if bins.len() != config.fft_size {
            return Err(OfdmError::WrongBinCount { symbol: i, expected: config.fft_size, actual: bins.len() });
        }
        let useful = inverse_fft(bins);
        out.extend_from_slice(&useful[useful.len() - cp..]);
        out.extend_from_slice(&useful);
    }
    Ok(out)
}

/// Demodulate one CP-aligned extended-CP slot (mu = 2) into its 12 DFT-bin vectors.
#[allow(dead_code)]
pub fn demodulate_slot_extended_cp(config: OfdmConfig, samples: &[Complex64]) -> Result<Vec<Vec<Complex64>>, OfdmError> {
    let cp = config.extended_cyclic_prefix_samples()?;
    let sym = cp + config.fft_size;
    let expected = SYMBOLS_PER_SLOT_EXT_CP * sym;
    if samples.len() != expected {
        return Err(OfdmError::WrongSampleCount { expected, actual: samples.len() });
    }
    let useful: Vec<&[Complex64]> = (0..SYMBOLS_PER_SLOT_EXT_CP).map(|i| &samples[i * sym + cp..(i + 1) * sym]).collect();
    Ok(parallel_forward_fft(&useful))
}

/// Cached radix-2 plan for one transform size: bit-reversal table and
/// per-stage twiddles stored contiguously (stage with half-width `h` at
/// offset `h - 1`), computed once per size and reused by every slot.
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct FftPlan {
    rev: Vec<u32>,
    forward: Vec<Complex64>,
    inverse: Vec<Complex64>,
}

impl FftPlan {
    fn new(n: usize) -> Self {
        assert!(n.is_power_of_two(), "FFT size must be a power of two");
        let bits = n.trailing_zeros();
        let rev = (0..n as u32).map(|i| if bits == 0 { 0 } else { i.reverse_bits() >> (32 - bits) }).collect();
        let mut forward = Vec::with_capacity(n.saturating_sub(1));
        let mut inverse = Vec::with_capacity(n.saturating_sub(1));
        let mut half = 1usize;
        while half < n {
            for k in 0..half {
                let angle = TAU * k as f64 / (2 * half) as f64;
                forward.push(Complex64::new(angle.cos(), -angle.sin()));
                inverse.push(Complex64::new(angle.cos(), angle.sin()));
            }
            half <<= 1;
        }
        Self { rev, forward, inverse }
    }
}

/// Plans are immutable and shared by all threads.
#[cfg(feature = "std")]
static FFT_PLANS: std::sync::Mutex<Option<std::collections::HashMap<usize, std::sync::Arc<FftPlan>>>> = std::sync::Mutex::new(None);

#[cfg(not(feature = "std"))]
fn fft_plan(n: usize) -> FftPlan {
    FftPlan::new(n)
}

#[cfg(feature = "std")]
fn fft_plan(n: usize) -> std::sync::Arc<FftPlan> {
    let mut guard = FFT_PLANS.lock().unwrap_or_else(|e| e.into_inner());
    guard.get_or_insert_with(Default::default).entry(n).or_insert_with(|| std::sync::Arc::new(FftPlan::new(n))).clone()
}

fn fft_run(input: &[Complex64], inverse: bool) -> Vec<Complex64> {
    let n = input.len();
    // An all-zero symbol (most of an O-RAN slot) transforms to zeros.
    if input.iter().all(|c| c.re == 0.0 && c.im == 0.0) {
        return vec![Complex64::ZERO; n];
    }
    let plan = fft_plan(n);
    let mut values = vec![Complex64::ZERO; n];
    for (i, &r) in plan.rev.iter().enumerate() {
        values[i] = input[r as usize];
    }
    let tw = if inverse { &plan.inverse } else { &plan.forward };
    let mut half = 1usize;
    while half < n {
        let stage = &tw[half - 1..2 * half - 1];
        for chunk in values.chunks_exact_mut(2 * half) {
            let (lo, hi) = chunk.split_at_mut(half);
            for ((a, b), w) in lo.iter_mut().zip(hi.iter_mut()).zip(stage) {
                let t = b.mul(*w);
                let u = *a;
                *a = u.add(t);
                *b = u.sub(t);
            }
        }
        half <<= 1;
    }
    if inverse {
        let scale = 1.0 / n as f64;
        for v in &mut values {
            *v = v.scale(scale);
        }
    }
    values
}

/// The per-symbol transforms of a slot are independent, so they run on a few
/// scoped threads; each output depends only on its own input, so the result
/// is bit-identical to the serial loop whatever the thread timing.
/// Worker threads for the per-symbol FFTs (0 = automatic, at most 4).
static FFT_THREADS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn set_fft_threads(n: usize) {
    FFT_THREADS.store(n, core::sync::atomic::Ordering::Relaxed);
}

fn parallel_forward_fft(inputs: &[&[Complex64]]) -> Vec<Vec<Complex64>> {
    parallel_map(inputs, forward_fft)
}

/// Unscaled-by-1/N inverse DFT of every input, in parallel (PRACH delay
/// search: correlation over all delays is one inverse DFT per preamble).
pub fn parallel_inverse_dft(inputs: &[&[Complex64]]) -> Vec<Vec<Complex64>> {
    parallel_map(inputs, inverse_fft)
}

#[cfg(not(feature = "std"))]
fn parallel_map(inputs: &[&[Complex64]], f: fn(&[Complex64]) -> Vec<Complex64>) -> Vec<Vec<Complex64>> {
    inputs.iter().map(|i| f(i)).collect()
}

#[cfg(feature = "std")]
fn parallel_map(inputs: &[&[Complex64]], f: fn(&[Complex64]) -> Vec<Complex64>) -> Vec<Vec<Complex64>> {
    let forced = FFT_THREADS.load(core::sync::atomic::Ordering::Relaxed);
    let threads = if forced > 0 { forced } else { std::thread::available_parallelism().map_or(1, |n| n.get()).min(4) };
    let big = inputs.first().map_or(false, |i| i.len() >= 1024);
    if threads < 2 || !big {
        return inputs.iter().map(|i| f(i)).collect();
    }
    let per = inputs.len().div_ceil(threads);
    let mut out: Vec<Vec<Complex64>> = Vec::with_capacity(inputs.len());
    std::thread::scope(|scope| {
        let handles: Vec<_> = inputs.chunks(per).map(|chunk| scope.spawn(move || chunk.iter().map(|i| f(i)).collect::<Vec<_>>())).collect();
        for h in handles {
            out.extend(h.join().expect("FFT worker"));
        }
    });
    out
}

pub(super) fn inverse_fft(input: &[Complex64]) -> Vec<Complex64> {
    fft_run(input, true)
}

pub(super) fn forward_fft(input: &[Complex64]) -> Vec<Complex64> {
    fft_run(input, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zero_grid(config: OfdmConfig, slot_in_subframe: usize) -> OfdmSlotGrid {
        OfdmSlotGrid {
            config,
            slot_in_subframe,
            symbols: vec![vec![Complex64::ZERO; config.fft_size]; SYMBOLS_PER_SLOT],
        }
    }

    #[test]
    fn normal_cp_lengths_follow_subframe_symbol_positions() {
        let mu0 = OfdmConfig {
            numerology: 0,
            fft_size: 2048,
        };
        assert_eq!(mu0.cyclic_prefix_samples(0, 0), Ok(160));
        assert_eq!(mu0.cyclic_prefix_samples(0, 6), Ok(144));
        assert_eq!(mu0.cyclic_prefix_samples(0, 7), Ok(160));

        let mu1 = OfdmConfig {
            numerology: 1,
            fft_size: 2048,
        };
        assert_eq!(mu1.cyclic_prefix_samples(0, 0), Ok(176));
        assert_eq!(mu1.cyclic_prefix_samples(1, 0), Ok(176));

        let mu2 = OfdmConfig {
            numerology: 2,
            fft_size: 2048,
        };
        assert_eq!(mu2.cyclic_prefix_samples(0, 0), Ok(208));
        assert_eq!(mu2.cyclic_prefix_samples(1, 0), Ok(144));
        assert_eq!(mu2.cyclic_prefix_samples(2, 0), Ok(208));
        assert_eq!(mu2.cyclic_prefix_samples(3, 0), Ok(144));
    }

    #[test]
    fn four_60khz_slots_make_one_millisecond_at_configured_sample_rate() {
        let config = OfdmConfig {
            numerology: 2,
            fft_size: 2048,
        };
        let samples: usize = (0..4)
            .map(|slot| zero_grid(config, slot).slot_sample_count().unwrap())
            .sum();
        assert_eq!(samples, 122_880);
        assert_eq!(config.sample_rate_hz(), Ok(122_880_000));
    }

    #[test]
    fn ifft_of_dc_bin_is_constant_and_slot_cp_copies_symbol_tail() {
        let config = OfdmConfig {
            numerology: 1,
            fft_size: 2048,
        };
        let mut grid = zero_grid(config, 0);
        grid.symbols[0][0] = Complex64::new(1.0, -0.5);

        let waveform = grid.modulate().unwrap();
        let cp = config.cyclic_prefix_samples(0, 0).unwrap();
        let scale = 1.0 / config.fft_size as f64;
        for sample in &waveform[..cp + config.fft_size] {
            assert!((sample.re - scale).abs() < 1e-12);
            assert!((sample.im + scale * 0.5).abs() < 1e-12);
        }
        assert_eq!(waveform.len(), grid.slot_sample_count().unwrap());
    }

    #[test]
    fn invalid_grid_dimensions_are_rejected() {
        let config = OfdmConfig {
            numerology: 0,
            fft_size: 2048,
        };
        let mut grid = zero_grid(config, 0);
        grid.symbols.pop();
        assert_eq!(
            grid.modulate(),
            Err(OfdmError::WrongSymbolCount {
                expected: SYMBOLS_PER_SLOT,
                actual: SYMBOLS_PER_SLOT - 1,
            })
        );
    }

    #[test]
    fn demodulator_removes_normal_cp_and_recovers_frequency_bins() {
        let config = OfdmConfig {
            numerology: 1,
            fft_size: 2048,
        };
        let mut grid = zero_grid(config, 0);
        for (symbol, bins) in grid.symbols.iter_mut().enumerate() {
            bins[3] = Complex64::new(symbol as f64 + 0.25, -0.5);
            bins[config.fft_size - 5] = Complex64::new(-0.75, symbol as f64 * 0.125);
        }

        let waveform = grid.modulate().unwrap();
        let recovered = OfdmSlotGrid::demodulate(config, 0, &waveform).unwrap();
        for (expected, actual) in grid.symbols.iter().zip(&recovered.symbols) {
            for (expected, actual) in expected.iter().zip(actual) {
                assert!((expected.re - actual.re).abs() < 1e-10);
                assert!((expected.im - actual.im).abs() < 1e-10);
            }
        }
    }

    /// Bins with a distinct value per (symbol, bin) on a few positive and negative frequencies.
    fn probe_bins(n: usize, symbol: usize) -> Vec<Complex64> {
        let mut b = vec![Complex64::ZERO; n];
        for (k, bin) in [1usize, 7, 300, n - 1, n - 299].into_iter().enumerate() {
            b[bin] = Complex64::new(symbol as f64 + 0.5 * k as f64, 0.25 - k as f64 * 0.125);
        }
        b
    }

    fn close(a: &[Complex64], b: &[Complex64]) -> bool {
        a.len() == b.len() && a.iter().zip(b).all(|(x, y)| (x.re - y.re).abs() < 1e-9 && (x.im - y.im).abs() < 1e-9)
    }

    /// TS 38.211 V19.5.0 4.2 / 5.3.1 for every numerology of Table 4.2-1: a subframe is 2^mu slots of 14 symbols and lasts
    /// exactly 1 ms (30720 kappa Tc = 1 ms with kappa = 64, Tc = 1 / (480 kHz x 4096)); the long CP (+16 kappa) falls on
    /// l = 0 and l = 7 x 2^mu of the subframe only.
    #[test]
    fn every_numerology_fills_one_millisecond_with_long_cp_at_l0_and_7_times_2_pow_mu() {
        for mu in 0u8..=4 {
            for fft in [2048usize, 4096] {
                let c = OfdmConfig { numerology: mu, fft_size: fft };
                let slots = c.slots_per_subframe().unwrap();
                assert_eq!(slots, 1 << mu);
                let mut total = 0usize;
                let mut long = vec![];
                for s in 0..slots {
                    for l in 0..SYMBOLS_PER_SLOT {
                        let cp = c.cyclic_prefix_samples(s, l).unwrap();
                        total += cp + fft;
                        if cp != 144 * fft / 2048 {
                            assert_eq!(cp, 144 * fft / 2048 + (16 << mu) * fft / 2048, "mu {mu} long CP");
                            long.push(s * SYMBOLS_PER_SLOT + l);
                        }
                    }
                }
                assert_eq!(total as u64, c.sample_rate_hz().unwrap() / 1000, "mu {mu} fft {fft}: subframe = 1 ms");
                assert_eq!(long, vec![0, 7 << mu], "mu {mu}: long-CP symbols of the subframe");
                assert_eq!(c.subcarrier_spacing_hz().unwrap(), 15_000 << mu);
            }
        }
        assert_eq!(OfdmConfig { numerology: 5, fft_size: 2048 }.validate(), Err(OfdmError::NumerologyOutOfRange(5)));
    }

    /// Modulate / demodulate round trip on every numerology, on the slots that hold a long-CP symbol and on one that does not.
    #[test]
    fn every_numerology_round_trips_a_slot() {
        for mu in 0u8..=4 {
            let c = OfdmConfig { numerology: mu, fft_size: 2048 };
            let slots = 1usize << mu;
            let mut picks = vec![0, (7usize << mu) / SYMBOLS_PER_SLOT];
            if slots > 2 {
                picks.push(slots - 1);
            }
            picks.dedup();
            for slot in picks {
                let grid = OfdmSlotGrid { config: c, slot_in_subframe: slot, symbols: (0..SYMBOLS_PER_SLOT).map(|l| probe_bins(2048, l)).collect() };
                let w = grid.modulate().unwrap();
                assert_eq!(w.len(), grid.slot_sample_count().unwrap());
                // each CP is a copy of its symbol's tail
                let mut at = 0;
                for l in 0..SYMBOLS_PER_SLOT {
                    let cp = c.cyclic_prefix_samples(slot, l).unwrap();
                    assert!(close(&w[at..at + cp], &w[at + 2048..at + 2048 + cp]), "mu {mu} slot {slot} symbol {l}: CP");
                    at += cp + 2048;
                }
                let r = OfdmSlotGrid::demodulate(c, slot, &w).unwrap();
                for l in 0..SYMBOLS_PER_SLOT {
                    assert!(close(&r.symbols[l], &grid.symbols[l]), "mu {mu} slot {slot} symbol {l}");
                }
            }
        }
    }

    /// Extended CP (TS 38.211 V19.5.0 Table 4.2-1, 4.3.2-2, 5.3.1): mu = 2 only, 12 symbols, N_CP = 512 kappa 2^-mu = N_u / 4;
    /// four slots are 1 ms.
    #[test]
    fn extended_cp_60khz_slot_timing_and_round_trip() {
        let c = OfdmConfig { numerology: 2, fft_size: 2048 };
        assert_eq!(c.extended_cyclic_prefix_samples(), Ok(512));
        assert_eq!(OfdmConfig { numerology: 2, fft_size: 4096 }.extended_cyclic_prefix_samples(), Ok(1024));
        for mu in [0u8, 1, 3, 4] {
            assert_eq!(OfdmConfig { numerology: mu, fft_size: 2048 }.extended_cyclic_prefix_samples(), Err(OfdmError::NumerologyOutOfRange(mu)));
        }
        let syms: Vec<Vec<Complex64>> = (0..SYMBOLS_PER_SLOT_EXT_CP).map(|l| probe_bins(2048, l)).collect();
        let w = modulate_slot_extended_cp(c, &syms).unwrap();
        assert_eq!(w.len(), 12 * (512 + 2048));
        assert_eq!(4 * w.len() as u64, c.sample_rate_hz().unwrap() / 1000, "4 extended-CP slots = 1 ms");
        for l in 0..12 {
            let at = l * 2560;
            assert!(close(&w[at..at + 512], &w[at + 2048..at + 2560]), "symbol {l}: CP");
        }
        let r = demodulate_slot_extended_cp(c, &w).unwrap();
        for l in 0..12 {
            assert!(close(&r[l], &syms[l]), "symbol {l}");
        }
        assert_eq!(modulate_slot_extended_cp(c, &syms[..11]), Err(OfdmError::WrongSymbolCount { expected: 12, actual: 11 }));
        assert_eq!(demodulate_slot_extended_cp(c, &w[1..]), Err(OfdmError::WrongSampleCount { expected: 30_720, actual: 30_719 }));
    }

    #[test]
    fn demodulator_rejects_truncated_slots() {
        let config = OfdmConfig {
            numerology: 0,
            fft_size: 2048,
        };
        assert_eq!(
            OfdmSlotGrid::demodulate(config, 0, &[]),
            Err(OfdmError::WrongSampleCount {
                expected: 30_720,
                actual: 0,
            })
        );
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
