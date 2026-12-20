//! 3GPP Release 19 Multi-TRP (NCJT / CJT / Repetition), 8-Layer UL MIMO & Type II CSI Codebook (`PHY-064`).
//!
//! * Single-DCI & Multi-DCI Multi-TRP PDSCH/PUSCH repetition & Non-Coherent Joint Transmission (NCJT)
//! * Coherent Joint Transmission (CJT) across phase-synchronized TRPs
//! * Type II high-resolution CSI codebook (weighted linear combination of `L` orthogonal DFT beams)
//! * Asymmetric Rel-19 UL MIMO up to 8 layers

use super::ofdm::Complex64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtrpScheme {
    /// Single-DCI TDM/FDM/SFN repetition across 2 TRPs for URLLC reliability.
    SingleDciRepetition,
    /// Multi-DCI Non-Coherent Joint Transmission (independent codewords/layers per TRP).
    MultiDciNcjt,
    /// Rel-19 Coherent Joint Transmission (phase-aligned multi-TRP beamforming gain).
    CoherentJointTx,
}

/// Combined post-equalization SNR (dB) across 2 TRPs for `MtrpScheme`.
pub fn mtrp_combined_snr_db(scheme: MtrpScheme, snr_trp0_db: f64, snr_trp1_db: f64) -> f64 {
    let lin0 = 10f64.powf(snr_trp0_db / 10.0);
    let lin1 = 10f64.powf(snr_trp1_db / 10.0);
    let combined = match scheme {
        MtrpScheme::SingleDciRepetition => lin0 + lin1,
        MtrpScheme::MultiDciNcjt => (lin0 + lin1) * 0.92, // small inter-TRP interference penalty
        MtrpScheme::CoherentJointTx => (lin0.sqrt() + lin1.sqrt()).powi(2),
    };
    10.0 * combined.max(1e-12).log10()
}

/// 3GPP TS 38.214 §5.2.2.2.3 Type II CSI codebook beamformer: linear combination of `L` DFT beams
/// with per-beam wideband amplitude and phase coefficients (`c_i`).
pub fn type2_codebook_precoder(num_ports: usize, beam_indices: &[usize], coeffs: &[Complex64]) -> Vec<Complex64> {
    let n = num_ports.max(1);
    let mut w = vec![Complex64 { re: 0.0, im: 0.0 }; n];
    for (&b_idx, &coef) in beam_indices.iter().zip(coeffs) {
        for p in 0..n {
            let ang = 2.0 * core::f64::consts::PI * ((p * b_idx) as f64) / (n as f64);
            let dft = Complex64 { re: ang.cos(), im: ang.sin() };
            w[p].re += coef.re * dft.re - coef.im * dft.im;
            w[p].im += coef.re * dft.im + coef.im * dft.re;
        }
    }
    let norm = w.iter().map(|z| z.re * z.re + z.im * z.im).sum::<f64>().sqrt().max(1e-12);
    for z in &mut w {
        z.re /= norm;
        z.im /= norm;
    }
    w
}

/// Rel-19 8-layer UL MIMO layer mapping (1..=8 layers).
pub fn map_ul_layers_rel19(syms: &[Complex64], num_layers: usize) -> Vec<Vec<Complex64>> {
    let v = num_layers.clamp(1, 8);
    let m = syms.len() / v;
    let mut out = vec![Vec::with_capacity(m); v];
    for i in 0..m {
        for l in 0..v {
            out[l].push(syms[v * i + l]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtrp_cjt_beats_rep_and_type2_codebook_is_unit_norm() {
        let rep = mtrp_combined_snr_db(MtrpScheme::SingleDciRepetition, 10.0, 10.0);
        let cjt = mtrp_combined_snr_db(MtrpScheme::CoherentJointTx, 10.0, 10.0);
        assert!((rep - 13.01).abs() < 0.05 && (cjt - 16.02).abs() < 0.05);

        let w = type2_codebook_precoder(
            16,
            &[1, 3, 7],
            &[Complex64 { re: 1.0, im: 0.0 }, Complex64 { re: 0.5, im: 0.5 }, Complex64 { re: -0.25, im: 0.3 }],
        );
        let energy: f64 = w.iter().map(|z| z.re * z.re + z.im * z.im).sum();
        assert!((energy - 1.0).abs() < 1e-9);

        let syms = vec![Complex64 { re: 1.0, im: 0.0 }; 16];
        let layers = map_ul_layers_rel19(&syms, 8);
        assert_eq!(layers.len(), 8);
        assert_eq!(layers[0].len(), 2);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
