//! PRACH waveform generation (TS 38.211 5.3.2, 6.3.3.2) and gNB-side detection for every format.
//!
//! Waveform: `s(t) = sum_k a_k exp(j 2 pi (k + K k_1 + k_bar) Delta f_RA (t - N_CP T_c - t_start))`
//! with `a_k = y_{u,v}(k)`; sampled at `fs = B * Delta f_RA` (B = FFT size, a free implementation
//! choice, the cyclic prefix must be an integer number of samples), a cyclic prefix of `N_CP^RA` and
//! `N_u` samples that repeat the `B`-sample period `N_u/B` times.
//!
//! Detection: coherent combining of the repetitions, `B`-point FFT, `L_RA` occupied bins, per-root
//! frequency-domain correlation with the root sequence, and a window search per preamble. The noise
//! level comes from the unoccupied bins; the threshold is `ln(N_windows / P_fa)` times the noise
//! power of a correlation output (exponentially distributed for noise only). The peak position gives
//! the delay in ZC chips (`1/(L_RA Delta f_RA)`), refined by parabolic interpolation.
//!
//! Stated targets (checked in the tests, own choice, not 3GPP test requirements): false alarm
//! probability per occasion <= 1e-2 at `P_fa = 1e-3` design; detection probability >= 0.99 and timing
//! error <= 1 chip at the SNRs listed there.

use super::prach_seq::{cadd, cmul, conj, dft, norm_sqr, zc_frequency, PreambleId, PrachFormat, RestrictedSet};
use super::Complex64;
use core::f64::consts::PI;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaveError {
    /// `N_CP` or `N_u` is not an integer number of samples at this sample rate.
    NonIntegerSamples { fs_hz: u32 },
    FftSizeTooSmall { fft: usize, l_ra: u16 },
    BinsOutsideFft,
    WrongSequenceLength { expected: usize, actual: usize },
    CaptureTooShort { need: usize, got: usize },
    NoPreambles,
}

/// Sample-level geometry of one preamble format at sample rate `fs = fft * Delta f_RA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaveGeom {
    pub format: PrachFormat,
    pub l_ra: u16,
    pub delta_f_ra_hz: u32,
    pub fft: usize,
    pub fs_hz: u32,
    pub cp: usize,
    /// Samples of the useful part, `repetitions * fft`.
    pub n_u: usize,
    pub repetitions: usize,
}

impl WaveGeom {
    pub fn new(format: PrachFormat, mu: u8, fft: usize) -> Result<WaveGeom, WaveError> {
        let p = format.params(mu);
        let fs = u64::from(p.delta_f_ra_hz) * fft as u64;
        let l_ra = p.l_ra;
        if fft < usize::from(l_ra) + 2 {
            return Err(WaveError::FftSizeTooSmall { fft, l_ra });
        }
        let num_cp = u64::from(p.n_cp) * fs;
        let num_nu = u64::from(p.n_u) * fs;
        let den = u64::from(super::prach_seq::KAPPA_TS_HZ);
        if num_cp % den != 0 || num_nu % den != 0 {
            return Err(WaveError::NonIntegerSamples { fs_hz: fs as u32 });
        }
        let n_u = (num_nu / den) as usize;
        Ok(WaveGeom {
            format,
            l_ra,
            delta_f_ra_hz: p.delta_f_ra_hz,
            fft,
            fs_hz: fs as u32,
            cp: (num_cp / den) as usize,
            n_u,
            repetitions: n_u / fft,
        })
    }

    pub fn total_samples(&self) -> usize {
        self.cp + self.n_u
    }

    /// One ZC chip in samples, `fft / L_RA`.
    pub fn chip_samples(&self) -> f64 {
        self.fft as f64 / f64::from(self.l_ra)
    }
}

/// CP + useful part for the frequency-domain sequence `y` (length `L_RA`) placed on bins
/// `first_bin + k` (modulo the FFT size; `first_bin` may be negative = below DC) with amplitude `amp`.
/// Sample `n` is `amp * sum_k y(k) exp(j 2 pi (first_bin + k) n / fft)` (no `1/fft` scaling).
pub fn generate_preamble(g: &WaveGeom, y: &[Complex64], first_bin: i32, amp: f64) -> Result<Vec<Complex64>, WaveError> {
    if y.len() != usize::from(g.l_ra) {
        return Err(WaveError::WrongSequenceLength { expected: usize::from(g.l_ra), actual: y.len() });
    }
    let n = g.fft as i64;
    let mut grid = vec![Complex64::ZERO; g.fft];
    for (k, v) in y.iter().enumerate() {
        let b = (i64::from(first_bin) + k as i64).rem_euclid(n);
        grid[b as usize] = *v;
    }
    let useful = dft(&grid, true);
    let scale = amp * g.fft as f64;
    let mut out = Vec::with_capacity(g.total_samples());
    let total = g.n_u;
    for i in 0..total {
        let v = useful[i % g.fft];
        out.push(Complex64::new(v.re * scale, v.im * scale));
    }
    let cp: Vec<Complex64> = out[total - g.cp..].to_vec();
    let mut full = cp;
    full.extend(out);
    Ok(full)
}

/// `y_{u,v}` for a [`PreambleId`].
pub fn preamble_frequency(l_ra: u16, p: &PreambleId) -> Vec<Complex64> {
    zc_frequency(l_ra, p.u, p.cyclic_shift)
}

/// Detector configuration (`first_bin` is the same placement used to generate).
#[derive(Debug, Clone)]
pub struct DetectorCfg {
    pub geom: WaveGeom,
    pub first_bin: i32,
    /// Preambles the cell listens for (all 64 or the CB/CF subset) with the cell's `N_CS`.
    pub preambles: Vec<PreambleId>,
    pub n_cs: u16,
    /// Restricted set type: windows are also searched at the Doppler images (+-1 type A, +-2 type B).
    pub restricted: RestrictedSet,
    /// Design false alarm probability per occasion.
    pub p_fa: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Detection {
    pub preamble_index: u8,
    /// Peak power over the noise power of a correlation output.
    pub peak_to_noise: f64,
    /// Delay estimate in ZC chips (`1/(L_RA Delta f_RA)`), fractional.
    pub delay_chips: f64,
    /// Delay in microseconds.
    pub delay_us: f64,
}

/// A configured detector with the per-root frequency-domain references precomputed.
pub struct Detector {
    cfg: DetectorCfg,
    /// `(u, conj(Y_u))` per distinct root.
    roots: Vec<(u16, Vec<Complex64>)>,
    threshold: f64,
}

impl Detector {
    pub fn new(cfg: DetectorCfg) -> Result<Detector, WaveError> {
        if cfg.preambles.is_empty() {
            return Err(WaveError::NoPreambles);
        }
        let l = usize::from(cfg.geom.l_ra);
        if l + 2 * (cfg.geom.fft / 12).max(4) >= cfg.geom.fft {
            return Err(WaveError::BinsOutsideFft);
        }
        let mut roots: Vec<(u16, Vec<Complex64>)> = Vec::new();
        for p in &cfg.preambles {
            if !roots.iter().any(|r| r.0 == p.u) {
                let y = zc_frequency(cfg.geom.l_ra, p.u, 0);
                roots.push((p.u, y.iter().map(|v| conj(*v)).collect()));
            }
        }
        // number of independent (preamble, delay) trials per occasion
        let window = if cfg.n_cs == 0 { l } else { usize::from(cfg.n_cs) };
        let images = match cfg.restricted {
            RestrictedSet::Unrestricted => 1,
            RestrictedSet::TypeA => 3,
            RestrictedSet::TypeB => 5,
        };
        let trials = (cfg.preambles.len() * window * images).max(1) as f64;
        let threshold = (trials / cfg.p_fa).ln();
        Ok(Detector { cfg, roots, threshold })
    }

    pub fn threshold(&self) -> f64 {
        self.threshold
    }

    /// Detect in `rx`, which starts at the first CP sample of the occasion (delays up to `N_CP` are
    /// absorbed by the cyclic prefix) and holds at least `cp + n_u` samples.
    pub fn detect(&self, rx: &[Complex64]) -> Result<Vec<Detection>, WaveError> {
        let g = &self.cfg.geom;
        let need = g.cp + g.n_u;
        if rx.len() < need {
            return Err(WaveError::CaptureTooShort { need, got: rx.len() });
        }
        // coherent combination of the repetitions
        let mut avg = vec![Complex64::ZERO; g.fft];
        for r in 0..g.repetitions {
            for (i, a) in avg.iter_mut().enumerate() {
                *a = cadd(*a, rx[g.cp + r * g.fft + i]);
            }
        }
        let inv = 1.0 / g.repetitions as f64;
        for a in avg.iter_mut() {
            *a = Complex64::new(a.re * inv, a.im * inv);
        }
        let spec = dft(&avg, false);
        let l = usize::from(g.l_ra);
        let n = g.fft as i64;
        let occupied: Vec<usize> = (0..l).map(|k| (i64::from(self.cfg.first_bin) + k as i64).rem_euclid(n) as usize).collect();
        let r_used: Vec<Complex64> = occupied.iter().map(|&b| spec[b]).collect();
        // noise per bin from the bins outside the occupied span, with a guard of 8 % of the FFT around it
        let mut is_used = vec![false; g.fft];
        let guard = (g.fft / 12).max(4) as i64;
        for k in -guard..(l as i64 + guard) {
            is_used[(i64::from(self.cfg.first_bin) + k).rem_euclid(n) as usize] = true;
        }
        let (mut ns, mut nc) = (0.0, 0usize);
        for (b, s) in spec.iter().enumerate() {
            if !is_used[b] {
                ns += norm_sqr(*s);
                nc += 1;
            }
        }
        // with repetitions the noise variance of an averaged bin is already reduced; the estimate
        // is taken on the averaged spectrum, so it needs no further scaling.
        let sigma2 = if nc >= 16 { ns / nc as f64 } else {
            // no free bins: estimate from the median-ish low quantile of the used bins
            let mut v: Vec<f64> = r_used.iter().map(|c| norm_sqr(*c)).collect();
            v.sort_by(|a, b| a.total_cmp(b));
            v[v.len() / 4] / 0.2877
        };
        // numerical floor so that a noiseless capture still has a finite threshold
        let used_power = r_used.iter().map(|c| norm_sqr(*c)).sum::<f64>() / l as f64;
        let sigma2 = sigma2.max(1e-8 * used_power);
        let noise_c = sigma2 * (l as f64) * (l as f64);
        let mut out = Vec::new();
        // correlation power per root over all lags (plain sum, not 1/L scaled)
        let powers: Vec<Vec<f64>> = self
            .roots
            .iter()
            .map(|(_, yconj)| {
                let z: Vec<Complex64> = r_used.iter().zip(yconj).map(|(r, y)| cmul(*r, *y)).collect();
                dft(&z, true).iter().map(|v| norm_sqr(*v) * (l * l) as f64).collect()
            })
            .collect();
        // Zadoff-Chu sequences of different prime-length roots correlate with constant magnitude: a
        // strong preamble of another root shows up at 1/L of its power at every lag. Candidates must
        // exceed 4/L of the strongest peak (6 dB over that level) as well as the noise threshold.
        let p_max = powers.iter().flat_map(|v| v.iter().copied()).fold(0.0f64, f64::max);
        let cross_floor = 4.0 * p_max / l as f64;
        for ((u, _), power) in self.roots.iter().zip(&powers) {
            for p in self.cfg.preambles.iter().filter(|p| p.u == *u) {
                let window = if self.cfg.n_cs == 0 { l } else { usize::from(self.cfg.n_cs) };
                // lag = (d - C_v + k q) mod L for delay d in [0, window) and Doppler image k
                // (a frequency offset of k subcarriers is a cyclic delay of -k q samples for prime L)
                let q = inverse_mod(*u, l as u16) as i64;
                let kmax: i64 = match self.cfg.restricted {
                    RestrictedSet::Unrestricted => 0,
                    RestrictedSet::TypeA => 1,
                    RestrictedSet::TypeB => 2,
                };
                let mut best = (0usize, 0.0f64, 0usize);
                for k in -kmax..=kmax {
                    for d in 0..window {
                        let lag = (d as i64 - i64::from(p.cyclic_shift) % l as i64 + k * q).rem_euclid(l as i64) as usize;
                        if power[lag] > best.1 {
                            best = (d, power[lag], lag);
                        }
                    }
                }
                let ratio = best.1 / noise_c;
                // the peak must be a local maximum: the side lobe of a neighbouring window's preamble
                // that leaks across a window edge is not a detection
                let local_max = best.1 >= power[(best.2 + 1) % l] && best.1 >= power[(best.2 + l - 1) % l];
                if ratio >= self.threshold && best.1 >= cross_floor && local_max {
                    // parabolic refinement on the correlation magnitudes around the peak lag
                    let lag = best.2;
                    let (a, b, cc) = (power[(lag + l - 1) % l].sqrt(), power[lag].sqrt(), power[(lag + 1) % l].sqrt());
                    let den = a - 2.0 * b + cc;
                    let frac = if den.abs() > 1e-12 { (0.5 * (a - cc) / den).clamp(-0.5, 0.5) } else { 0.0 };
                    let d = best.0 as f64 + frac;
                    out.push(Detection {
                        preamble_index: p.preamble_index,
                        peak_to_noise: ratio,
                        delay_chips: d,
                        delay_us: d * 1e6 / (f64::from(g.l_ra) * f64::from(g.delta_f_ra_hz)),
                    });
                }
            }
        }
        out.sort_by(|a, b| b.peak_to_noise.total_cmp(&a.peak_to_noise));
        Ok(out)
    }
}

fn inverse_mod(u: u16, l: u16) -> u16 {
    let mut q = 1u32;
    while (q * u32::from(u)) % u32::from(l) != 1 {
        q += 1;
    }
    q as u16
}

/// Apply an integer sample delay to a transmitted occasion inside a capture of `len` samples
/// (zero filled before the signal), for tests and the simulator's channel.
pub fn delay_signal(tx: &[Complex64], delay_samples: usize, len: usize) -> Vec<Complex64> {
    let mut rx = vec![Complex64::ZERO; len];
    for (i, s) in tx.iter().enumerate() {
        if i + delay_samples < len {
            rx[i + delay_samples] = *s;
        }
    }
    rx
}

/// Multiply by `exp(j 2 pi f n / fs)` (carrier frequency offset).
pub fn apply_cfo(x: &mut [Complex64], cfo_hz: f64, fs_hz: f64) {
    for (n, v) in x.iter_mut().enumerate() {
        let a = 2.0 * PI * cfo_hz * n as f64 / fs_hz;
        *v = cmul(*v, Complex64::new(a.cos(), a.sin()));
    }
}

#[cfg(test)]
mod tests {
    use super::super::prach_seq::{ncs, preamble_set, RestrictedSet};
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> f64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((self.0 >> 11) as f64 + 0.5) / (1u64 << 53) as f64
        }
        fn gauss(&mut self) -> (f64, f64) {
            let (a, b) = (self.next(), self.next());
            let r = (-2.0 * a.ln()).sqrt();
            (r * (2.0 * PI * b).cos(), r * (2.0 * PI * b).sin())
        }
    }

    fn mean_power(x: &[Complex64]) -> f64 {
        x.iter().map(|v| norm_sqr(*v)).sum::<f64>() / x.len() as f64
    }

    /// Add complex AWGN so that the SNR over the occupied bandwidth (`L_RA` subcarriers of an `fft`-bin
    /// grid) equals `snr_db`: noise variance per sample = signal power per sample * fft/L / snr.
    fn add_noise(rx: &mut [Complex64], sig_power: f64, g: &WaveGeom, snr_db: f64, rng: &mut Rng) {
        let var = sig_power * (g.fft as f64 / f64::from(g.l_ra)) / 10f64.powf(snr_db / 10.0);
        let s = (var / 2.0).sqrt();
        for v in rx.iter_mut() {
            let (a, b) = rng.gauss();
            v.re += s * a;
            v.im += s * b;
        }
    }

    struct Setup {
        g: WaveGeom,
        pre: Vec<PreambleId>,
        first_bin: i32,
        det: Detector,
        sig_power: f64,
    }

    fn setup(format: PrachFormat, fft: usize, zczc: u8, root: u16, rs: RestrictedSet) -> Setup {
        let g = WaveGeom::new(format, 0, fft).unwrap();
        let n = ncs(g.l_ra, g.delta_f_ra_hz, zczc, rs).unwrap();
        let pre = preamble_set(g.l_ra, root, n, rs).unwrap();
        let first_bin = -(i32::from(g.l_ra) / 2) + 37; // arbitrary placement (k + K k1 + k_bar)
        let det = Detector::new(DetectorCfg { geom: g, first_bin, preambles: pre.clone(), n_cs: n, restricted: rs, p_fa: 1e-3 }).unwrap();
        let sig = generate_preamble(&g, &preamble_frequency(g.l_ra, &pre[0]), first_bin, 1.0).unwrap();
        let sig_power = mean_power(&sig[g.cp..]);
        Setup { g, pre, first_bin, det, sig_power }
    }

    fn tx(s: &Setup, idx: usize) -> Vec<Complex64> {
        generate_preamble(&s.g, &preamble_frequency(s.g.l_ra, &s.pre[idx]), s.first_bin, 1.0).unwrap()
    }

    #[test]
    fn geometry_of_every_format() {
        // sample counts at 30.72 MHz equal the table's kappa units
        for (f, fft, cp, nu) in [
            (PrachFormat::F0, 24576usize, 3168usize, 24576usize),
            (PrachFormat::F1, 24576, 21024, 2 * 24576),
            (PrachFormat::F2, 24576, 4688, 4 * 24576),
            (PrachFormat::F3, 6144, 3168, 4 * 6144),
        ] {
            let g = WaveGeom::new(f, 0, fft).unwrap();
            assert_eq!((g.fs_hz, g.cp, g.n_u), (30_720_000, cp, nu), "{f:?}");
        }
        // short formats at mu=1, 61.44 MHz: A1 N_u = 2*2048*2^-1 kappa -> 4096 samples at 30.72 MHz
        let g = WaveGeom::new(PrachFormat::A1, 1, 2048).unwrap();
        assert_eq!((g.fs_hz, g.cp, g.n_u, g.repetitions), (61_440_000, 288, 4096, 2));
        // an FFT size that cannot hold an integer CP is refused: F2 CP 4688 kappa at B = 2048
        assert!(matches!(WaveGeom::new(PrachFormat::F2, 0, 2048), Err(WaveError::NonIntegerSamples { .. })));
        for f in [PrachFormat::A1, PrachFormat::A2, PrachFormat::A3, PrachFormat::B1, PrachFormat::B2, PrachFormat::B3, PrachFormat::B4, PrachFormat::C0, PrachFormat::C2] {
            for mu in 0..=3u8 {
                let g = WaveGeom::new(f, mu, 4096).unwrap_or_else(|e| panic!("{f:?} mu {mu}: {e:?}"));
                assert_eq!(g.n_u % g.fft, 0);
                assert_eq!(g.repetitions, f.params(mu).repetitions as usize, "{f:?}");
            }
        }
    }

    #[test]
    fn cyclic_prefix_is_a_copy_of_the_tail_and_repetitions_repeat() {
        let s = setup(PrachFormat::F1, 2048, 5, 10, RestrictedSet::Unrestricted);
        let w = tx(&s, 3);
        assert_eq!(w.len(), s.g.cp + 2 * 2048);
        for i in 0..s.g.cp {
            assert!((w[i].re - w[w.len() - s.g.cp + i].re).abs() < 1e-9);
        }
        for i in 0..2048 {
            assert!((w[s.g.cp + i].re - w[s.g.cp + 2048 + i].re).abs() < 1e-9);
        }
    }

    /// Spectrum of the waveform: the occupied bins carry exactly `y_{u,v}` and nothing else.
    #[test]
    fn generated_spectrum_is_the_zc_dft_on_the_placed_bins() {
        let s = setup(PrachFormat::F0, 2048, 3, 100, RestrictedSet::Unrestricted);
        let w = tx(&s, 7);
        let y = preamble_frequency(839, &s.pre[7]);
        let spec = dft(&w[s.g.cp..s.g.cp + 2048], false);
        let mut leak = 0.0;
        let mut seen = vec![false; 2048];
        for (k, v) in y.iter().enumerate() {
            let b = (i64::from(s.first_bin) + k as i64).rem_euclid(2048) as usize;
            seen[b] = true;
            let (re, im) = (spec[b].re / 2048.0, spec[b].im / 2048.0);
            assert!((re - v.re).abs() < 1e-6 && (im - v.im).abs() < 1e-6, "bin {k}");
        }
        for (b, v) in spec.iter().enumerate() {
            if !seen[b] {
                leak += norm_sqr(*v) / (2048.0 * 2048.0);
            }
        }
        assert!(leak < 1e-12);
    }

    #[test]
    fn noiseless_detection_gives_the_right_preamble_and_delay_for_each_format() {
        for (f, fft, zczc, root) in [
            (PrachFormat::F0, 2048usize, 5u8, 22u16),
            (PrachFormat::F1, 2048, 7, 300),
            (PrachFormat::F2, 3072, 9, 600),
            (PrachFormat::F3, 2048, 6, 40),
        ] {
            let s = setup(f, fft, zczc, root, RestrictedSet::Unrestricted);
            let n_cs = ncs(839, s.g.delta_f_ra_hz, zczc, RestrictedSet::Unrestricted).unwrap();
            for (idx, delay_chips) in [(0usize, 0usize), (5, 2), (17, 1), (s.pre.len() - 1, 3)] {
                if delay_chips >= usize::from(n_cs) {
                    continue;
                }
                // delay by whole chips: chip = fft/839 samples is fractional, so delay by whole samples
                let delay_samples = (delay_chips as f64 * s.g.chip_samples()).round() as usize;
                let rx = delay_signal(&tx(&s, idx), delay_samples, s.g.total_samples() + 64);
                let det = s.det.detect(&rx).unwrap();
                assert_eq!(det.first().map(|d| d.preamble_index), Some(idx as u8), "{f:?} idx {idx}: {det:?}");
                let err = (det[0].delay_chips - delay_samples as f64 / s.g.chip_samples()).abs();
                assert!(err < 0.35, "{f:?} idx {idx} delay {delay_samples}: {det:?}");
                // only one preamble (no cross-detections at this level)
                assert_eq!(det.len(), 1, "{f:?} {det:?}");
            }
        }
    }

    #[test]
    fn two_simultaneous_preambles_are_both_found() {
        let s = setup(PrachFormat::F0, 2048, 4, 5, RestrictedSet::Unrestricted);
        let a = tx(&s, 3);
        let b = tx(&s, 40);
        let mut rx = delay_signal(&a, 0, s.g.total_samples() + 32);
        let b2 = delay_signal(&b, 2, s.g.total_samples() + 32);
        for (x, y) in rx.iter_mut().zip(&b2) {
            *x = cadd(*x, *y);
        }
        let det = s.det.detect(&rx).unwrap();
        let ids: Vec<u8> = det.iter().map(|d| d.preamble_index).collect();
        assert!(ids.contains(&3) && ids.contains(&40) && det.len() == 2, "{ids:?}");
    }

    #[test]
    fn restricted_set_preambles_are_detected_with_doppler() {
        // Type A, one 1.25 kHz subcarrier of frequency offset: the preamble is still identified
        // (its image at +-d_u is outside every other preamble's window by construction).
        let s = setup(PrachFormat::F0, 2048, 3, 100, RestrictedSet::TypeA);
        let idx = 11;
        let mut rx = delay_signal(&tx(&s, idx), 0, s.g.total_samples() + 8);
        apply_cfo(&mut rx, 1250.0, f64::from(s.g.fs_hz));
        let det = s.det.detect(&rx).unwrap();
        assert!(!det.is_empty(), "no detection");
        // the strongest detection is a window of the right preamble's *image*: the image lies in the
        // window of the same preamble only for restricted sets, so no other preamble index appears
        assert!(det.iter().all(|d| d.preamble_index == idx as u8), "{det:?}");
    }

    /// Detection probability and timing accuracy in AWGN (stated targets, see module docs).
    #[test]
    fn awgn_detection_probability_and_timing_accuracy() {
        // (format, fft, zczc, in-band SNR dB, trials)
        for (f, fft, zczc, snr, trials) in [(PrachFormat::F0, 2048usize, 5u8, -8.0f64, 100usize), (PrachFormat::F1, 2048, 5, -11.0, 60), (PrachFormat::F3, 2048, 5, -8.0, 60)] {
            let s = setup(f, fft, zczc, 150, RestrictedSet::Unrestricted);
            let n_cs = ncs(839, s.g.delta_f_ra_hz, zczc, RestrictedSet::Unrestricted).unwrap();
            let mut rng = Rng(0x1234_5678_9abc_def0);
            let (mut hit, mut wrong) = (0, 0);
            let mut max_err = 0.0f64;
            for t in 0..trials {
                let idx = (t * 7) % s.pre.len();
                let delay_chips = (t % usize::from(n_cs.max(1))) as f64 * 0.5;
                let delay_samples = (delay_chips * s.g.chip_samples()).round() as usize;
                let mut rx = delay_signal(&tx(&s, idx), delay_samples, s.g.total_samples() + 64);
                add_noise(&mut rx, s.sig_power, &s.g, snr, &mut rng);
                let det = s.det.detect(&rx).unwrap();
                if let Some(d) = det.first() {
                    if usize::from(d.preamble_index) == idx {
                        hit += 1;
                        max_err = max_err.max((d.delay_chips - delay_samples as f64 / s.g.chip_samples()).abs());
                    } else {
                        wrong += 1;
                    }
                }
            }
            let pd = hit as f64 / trials as f64;
            assert!(pd >= 0.99, "{f:?} at {snr} dB: Pd {pd} ({wrong} wrong)");
            assert!(max_err <= 1.0, "{f:?}: timing error {max_err} chips");
        }
    }

    /// False alarm probability: noise only. The design target is 1e-3 per occasion; the test allows 1e-2
    /// because 500 trials only resolve a few events.
    #[test]
    fn awgn_false_alarm_probability() {
        let s = setup(PrachFormat::F0, 2048, 5, 150, RestrictedSet::Unrestricted);
        let mut rng = Rng(42);
        let trials = 500;
        let mut fa = 0;
        for _ in 0..trials {
            let mut rx = vec![Complex64::ZERO; s.g.total_samples() + 64];
            add_noise(&mut rx, s.sig_power, &s.g, 0.0, &mut rng);
            if !s.det.detect(&rx).unwrap().is_empty() {
                fa += 1;
            }
        }
        assert!(f64::from(fa) / f64::from(trials) <= 1e-2, "false alarms: {fa}/{trials}");
    }

    #[test]
    fn short_format_a1_and_c2_detect_across_numerologies() {
        for (f, mu) in [(PrachFormat::A1, 1u8), (PrachFormat::A3, 0), (PrachFormat::B4, 2), (PrachFormat::C0, 3), (PrachFormat::C2, 1)] {
            let g = WaveGeom::new(f, mu, 1024).unwrap();
            let n = ncs(139, g.delta_f_ra_hz, 10, RestrictedSet::Unrestricted).unwrap();
            let pre = preamble_set(139, 20, n, RestrictedSet::Unrestricted).unwrap();
            let first_bin = -70 + 5;
            let det = Detector::new(DetectorCfg { geom: g, first_bin, preambles: pre.clone(), n_cs: n, restricted: RestrictedSet::Unrestricted, p_fa: 1e-3 }).unwrap();
            let idx = 29;
            let w = generate_preamble(&g, &preamble_frequency(139, &pre[idx]), first_bin, 1.0).unwrap();
            let sig_power = mean_power(&w[g.cp..]);
            let mut rng = Rng(7 + u64::from(mu));
            let mut ok = 0;
            for _ in 0..20 {
                let mut rx = delay_signal(&w, 0, g.total_samples() + 16);
                add_noise(&mut rx, sig_power, &g, -2.0, &mut rng);
                if det.detect(&rx).unwrap().first().map(|d| usize::from(d.preamble_index)) == Some(idx) {
                    ok += 1;
                }
            }
            assert!(ok >= 19, "{f:?} mu {mu}: {ok}/20");
        }
    }

    /// Study printed for docs/modem-fw.md: Pd and timing error versus in-band SNR, false alarms.
    /// `cargo test -p sw-nr --release --lib prach_wave::tests::awgn_study -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn awgn_study() {
        for (f, fft, zczc) in [(PrachFormat::F0, 2048usize, 5u8), (PrachFormat::F1, 2048, 5), (PrachFormat::F2, 3072, 5), (PrachFormat::F3, 2048, 5)] {
            let s = setup(f, fft, zczc, 150, RestrictedSet::Unrestricted);
            let n_cs = ncs(839, s.g.delta_f_ra_hz, zczc, RestrictedSet::Unrestricted).unwrap();
            for snr in [-20.0f64, -18.0, -16.0, -14.0, -12.0, -10.0, -8.0] {
                let mut rng = Rng(99);
                let trials = 400;
                let (mut hit, mut wrong) = (0, 0);
                let (mut se, mut maxe) = (0.0f64, 0.0f64);
                for t in 0..trials {
                    let idx = (t * 7) % s.pre.len();
                    let dly = (t % usize::from(n_cs)) as f64 * 0.5;
                    let ds = (dly * s.g.chip_samples()).round() as usize;
                    let mut rx = delay_signal(&tx(&s, idx), ds, s.g.total_samples() + 64);
                    add_noise(&mut rx, s.sig_power, &s.g, snr, &mut rng);
                    if let Some(d) = s.det.detect(&rx).unwrap().first() {
                        if usize::from(d.preamble_index) == idx {
                            hit += 1;
                            let e = (d.delay_chips - ds as f64 / s.g.chip_samples()).abs();
                            se += e * e;
                            maxe = maxe.max(e);
                        } else {
                            wrong += 1;
                        }
                    }
                }
                println!("{f:?} SNR {snr:6.1} dB: Pd {:.3} wrong {wrong} rms err {:.3} chips max {:.3} chips ({:.3} us rms)", hit as f64 / trials as f64, (se / hit.max(1) as f64).sqrt(), maxe, (se / hit.max(1) as f64).sqrt() / (839.0 * f64::from(s.g.delta_f_ra_hz)) * 1e6);
            }
            let mut rng = Rng(5);
            let mut fa = 0;
            let n = 4000;
            for _ in 0..n {
                let mut rx = vec![Complex64::ZERO; s.g.total_samples() + 64];
                add_noise(&mut rx, s.sig_power, &s.g, 0.0, &mut rng);
                if !s.det.detect(&rx).unwrap().is_empty() {
                    fa += 1;
                }
            }
            println!("{f:?} noise only: {fa}/{n} false alarms (design P_fa 1e-3)");
        }
    }

    #[test]
    fn detector_input_checks() {
        let s = setup(PrachFormat::F0, 2048, 5, 1, RestrictedSet::Unrestricted);
        assert!(matches!(s.det.detect(&[Complex64::ZERO; 10]), Err(WaveError::CaptureTooShort { .. })));
        let g = s.g;
        assert!(matches!(generate_preamble(&g, &[Complex64::ZERO; 5], 0, 1.0), Err(WaveError::WrongSequenceLength { .. })));
        assert!(matches!(WaveGeom::new(PrachFormat::F0, 0, 512), Err(WaveError::FftSizeTooSmall { .. })));
        assert!(Detector::new(DetectorCfg { geom: g, first_bin: 0, preambles: vec![], n_cs: 1, restricted: RestrictedSet::Unrestricted, p_fa: 1e-3 }).is_err());
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
