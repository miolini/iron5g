//! Layer-1 measurements of TS 38.215 clause 5.1: RSRP (SS-RSRP, CSI-RSRP, SRS-RSRP: linear average
//! of the power of the reference-signal REs), RSSI, RSRQ = N x RSRP / RSSI, SINR = RSRP over the
//! noise-plus-interference power of the same REs, and the reporting-value mappings of TS 38.133
//! 10.1.6 / 10.1.7 / 10.1.11 (L3 SS-RSRP, SS-RSRQ, SS-SINR).
//!
//! Reference-signal REs are supplied by the caller as `(received, expected)` pairs: the received RE
//! of the measured grid and the unit-power reference value (SSS/PBCH DM-RS from `ssb.rs`, CSI-RS from
//! `csi_rs.rs`, SRS from `srs.rs`).

use crate::phy::pucch::cx::Cx;

/// Result of measuring a set of reference-signal REs (linear, per RE, in the grid's power unit).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RefMeasurement {
    /// signal power per RE (noise-corrected) -- the RSRP in W when the grid is scaled to volts
    pub rsrp: f64,
    /// noise-plus-interference power per RE from the residual
    pub noise: f64,
    pub n: usize,
}

impl RefMeasurement {
    pub fn sinr(&self) -> f64 {
        self.rsrp / self.noise.max(f64::MIN_POSITIVE)
    }
}

/// Measure `(received, expected)` pairs assuming a common complex gain over the set:
/// `h = mean(y conj(r)) / mean|r|^2`, noise `= sum |y - h r|^2 / (n - 1)`, RSRP `= max(|h|^2 mean|r|^2 - noise/n, 0)`.
pub fn measure_reference(res: &[(Cx, Cx)]) -> RefMeasurement {
    let n = res.len();
    let p_r = res.iter().map(|(_, r)| r.norm_sqr()).sum::<f64>() / n as f64;
    let h = res.iter().fold(Cx::ZERO, |a, (y, r)| a + *y * r.conj()).scale(1.0 / (n as f64 * p_r));
    let noise = res.iter().map(|(y, r)| (*y - h * *r).norm_sqr()).sum::<f64>() / (n.max(2) - 1) as f64;
    let rsrp = (h.norm_sqr() * p_r - noise / n as f64).max(0.0);
    RefMeasurement { rsrp, noise, n }
}

/// RSSI: linear average of the total received power per RE over the measurement symbols/RBs.
pub fn rssi(res: &[Cx]) -> f64 {
    res.iter().map(|c| c.norm_sqr()).sum::<f64>() / res.len() as f64
}

/// `RSRQ = N x RSRP / RSSI` (38.215 5.1.3): `rsrp_per_re` is the RSRP (power of one RE), `rssi_per_re` the mean
/// received power per RE over the measurement symbols; the RSSI is the total power over the `12 N` REs of the
/// `N` resource blocks, so `RSRQ = N rsrp / (12 N rssi_per_re)`. Dimensionless (linear).
pub fn rsrq_linear(n_rb: usize, rsrp_per_re: f64, rssi_per_re: f64) -> f64 {
    n_rb as f64 * rsrp_per_re / (12.0 * n_rb as f64 * rssi_per_re)
}

pub fn to_db(x: f64) -> f64 {
    10.0 * x.log10()
}

/// Reported value of L3 SS-RSRP/CSI-RSRP (Table 10.1.6.1-1): `RSRP_0 < -156`, `RSRP_i = [-157 + i, -156 + i)`
/// for i = 1..=125, `RSRP_126 >= -31` (`-31 <= x`).
pub fn rsrp_l3_index(rsrp_dbm: f64) -> u8 {
    if rsrp_dbm < -156.0 {
        0
    } else if rsrp_dbm >= -31.0 {
        126
    } else {
        (rsrp_dbm.floor() as i32 + 157) as u8
    }
}

/// Reported value of SS-RSRQ (TS 38.133 Table 10.1.7.1-1): `RSRQ_0 < -43 dB`, 0.5 dB steps, `RSRQ_127 >= 20 dB`.
pub fn rsrq_index(rsrq_db: f64) -> u8 {
    if rsrq_db < -43.0 {
        0
    } else if rsrq_db >= 20.0 {
        127
    } else {
        ((rsrq_db + 43.0) / 0.5).floor() as u8 + 1
    }
}

/// Reported value of SS-SINR (TS 38.133 10.1.11): `SINR_0 < -23 dB`, 0.5 dB steps, `SINR_127 >= 40 dB`.
pub fn sinr_index(sinr_db: f64) -> u8 {
    if sinr_db < -23.0 {
        0
    } else if sinr_db >= 40.0 {
        127
    } else {
        ((sinr_db + 23.0) / 0.5).floor() as u8 + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::pdsch_link::Rng;

    #[test]
    fn reference_measurement_recovers_power_and_noise() {
        let mut rng = Rng::new(9);
        let (gain, nv) = (Cx::new(0.3, -0.4), 0.02);
        let n = 4000;
        let res: Vec<(Cx, Cx)> = (0..n)
            .map(|i| {
                let r = Cx::cis(0.7 * i as f64);
                let w = Cx::new((nv / 2.0f64).sqrt() * rng.gauss(), (nv / 2.0f64).sqrt() * rng.gauss());
                (gain * r + w, r)
            })
            .collect();
        let m = measure_reference(&res);
        assert!((m.rsrp - 0.25).abs() < 0.005, "{}", m.rsrp);
        assert!((m.noise - nv).abs() < 0.002, "{}", m.noise);
        assert!((to_db(m.sinr()) - to_db(0.25 / nv)).abs() < 0.3);
        // pure noise measures (near) zero RSRP after noise correction
        let noise_only: Vec<(Cx, Cx)> = res.iter().map(|(y, r)| (*y - gain * *r, *r)).collect();
        assert!(measure_reference(&noise_only).rsrp < 2e-3);
    }

    #[test]
    fn rsrq_definition() {
        // all RE power from the reference signal and noise: RSRQ = N RSRP / RSSI with RSSI over 12 N REs
        let q = rsrq_linear(20, 1e-12, 1e-12);
        assert!((q - 1.0 / 12.0).abs() < 1e-12);
        assert!((to_db(q) + 10.79).abs() < 0.01);
    }

    #[test]
    fn report_mappings_follow_38133() {
        assert_eq!([-170.0, -156.0, -155.5, -155.0, -32.0, -31.0, 0.0].map(rsrp_l3_index), [0, 1, 1, 2, 125, 126, 126]);
        assert_eq!([-50.0, -43.0, -42.6, -42.5, 19.9, 20.0].map(rsrq_index), [0, 1, 1, 2, 126, 127]);
        assert_eq!([-30.0, -23.0, -22.6, -22.5, 39.9, 40.0].map(sinr_index), [0, 1, 1, 2, 126, 127]);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
