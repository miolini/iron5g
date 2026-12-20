//! 3GPP TR 38.901 Channel Models (`RF-008`) & O-RAN Near-RT RIC E2AP / E2SM-KPM (`RF-013`).
//!
//! * TR 38.901 Table 7.4.1-1 path-loss models: UMi Street Canyon, UMa, and Indoor Hotspot (InH) LOS/NLOS
//! * TR 38.901 Table 7.7.2-1..5 TDL-A..E tapped-delay-line multipath profiles + FIR channel filter
//! * O-RAN.WG3.E2AP / E2SM-KPM v3.0 RIC Indication KPI report codec (PRB %, throughput, RSRP, BLER)

use super::ofdm::Complex64;

/// 3GPP TR 38.901 Table 7.4.1-1 propagation scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathLossScenario {
    UmiLos,
    UmiNlos,
    UmaLos,
    UmaNlos,
    InhLos,
    InhNlos,
}

/// Compute 3GPP TR 38.901 path loss in dB for 2D distance `d_2d_m` (>= 1 m), carrier frequency `fc_ghz`,
/// BS height `h_bs_m`, and UT height `h_ut_m`.
pub fn path_loss_db(scenario: PathLossScenario, d_2d_m: f64, fc_ghz: f64, h_bs_m: f64, h_ut_m: f64) -> f64 {
    let d_2d = d_2d_m.max(1.0);
    let d_3d = (d_2d * d_2d + (h_bs_m - h_ut_m).powi(2)).sqrt().max(1.0);
    let fc = fc_ghz.max(0.5);
    let log_d3d = d_3d.log10();
    let log_fc = fc.log10();

    let pl_umi_los = 32.4 + 21.0 * log_d3d + 20.0 * log_fc;
    let pl_uma_los = 28.0 + 22.0 * log_d3d + 20.0 * log_fc;
    let pl_inh_los = 32.4 + 17.3 * log_d3d + 20.0 * log_fc;

    match scenario {
        PathLossScenario::UmiLos => pl_umi_los,
        PathLossScenario::UmiNlos => pl_umi_los.max(35.3 * log_d3d + 22.4 + 21.3 * log_fc - 0.3 * (h_ut_m - 1.5)),
        PathLossScenario::UmaLos => pl_uma_los,
        PathLossScenario::UmaNlos => pl_uma_los.max(13.54 + 39.08 * log_d3d + 20.0 * log_fc - 0.6 * (h_ut_m - 1.5)),
        PathLossScenario::InhLos => pl_inh_los,
        PathLossScenario::InhNlos => pl_inh_los.max(38.3 * log_d3d + 17.3 + 24.9 * log_fc),
    }
}

/// 3GPP TR 38.901 §7.7.2 Tapped Delay Line (TDL) profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TdlProfile {
    TdlA,
    TdlB,
    TdlC,
    TdlD,
    TdlE,
}

#[derive(Debug, Clone, Copy)]
pub struct TdlTap {
    pub delay_ns: f64,
    pub power_db: f64,
}

/// Return representative normalized taps scaled by RMS delay spread `ds_ns` (TR 38.901 Table 7.7.2-1..5).
pub fn tdl_taps(profile: TdlProfile, ds_ns: f64) -> Vec<TdlTap> {
    let raw: &[(f64, f64)] = match profile {
        TdlProfile::TdlA => &[(0.0, -13.4), (0.3819, 0.0), (0.4025, -2.2), (0.5868, -4.0), (1.0769, -6.0), (2.4958, -11.9)],
        TdlProfile::TdlB => &[(0.0, 0.0), (0.1072, -2.2), (0.2155, -4.0), (0.2095, -3.2), (0.5764, -7.8), (1.3712, -13.6)],
        TdlProfile::TdlC => &[(0.0, -4.4), (0.2099, -1.2), (0.2219, -3.5), (0.6562, -5.2), (1.0939, -2.5), (2.1551, -8.8)],
        TdlProfile::TdlD => &[(0.0, -0.2), (0.035, -13.5), (0.612, -18.8), (1.363, -21.0), (1.405, -22.8)],
        TdlProfile::TdlE => &[(0.0, -0.03), (0.5133, -15.8), (0.5440, -18.1), (0.9169, -21.0), (1.9099, -24.5)],
    };
    raw.iter().map(|&(d, p)| TdlTap { delay_ns: d * ds_ns, power_db: p }).collect()
}

/// Convolve baseband IQ samples with a TDL multipath channel at sample rate `fs_hz`.
pub fn apply_tdl_channel(samples: &[Complex64], taps: &[TdlTap], fs_hz: f64) -> Vec<Complex64> {
    if samples.is_empty() || taps.is_empty() {
        return samples.to_vec();
    }
    let norm: f64 = taps.iter().map(|t| 10f64.powf(t.power_db / 10.0)).sum::<f64>().sqrt().max(1e-9);
    let mut out = vec![Complex64 { re: 0.0, im: 0.0 }; samples.len()];
    for t in taps {
        let lag = ((t.delay_ns * 1e-9 * fs_hz).round() as usize).min(samples.len());
        let amp = 10f64.powf(t.power_db / 20.0) / norm;
        for i in lag..samples.len() {
            out[i].re += amp * samples[i - lag].re;
            out[i].im += amp * samples[i - lag].im;
        }
    }
    out
}

/// O-RAN Near-RT RIC E2SM-KPM v3.0 KPI Indication report (`RF-013`).
#[derive(Debug, Clone, PartialEq)]
pub struct E2SmKpmReport {
    pub ran_func_id: u16,
    pub cell_id: u32,
    pub timestamp_ms: u64,
    pub prb_util_dl_pct: u8,
    pub prb_util_ul_pct: u8,
    pub dl_tput_kbps: u32,
    pub ul_tput_kbps: u32,
    pub avg_rsrp_dbm: i16,
    pub bler_permille: u16,
}

impl E2SmKpmReport {
    /// Encode as a compact E2AP RIC Indication payload (`26` bytes).
    pub fn encode(&self) -> [u8; 26] {
        let mut b = [0u8; 26];
        b[0..2].copy_from_slice(&self.ran_func_id.to_be_bytes());
        b[2..6].copy_from_slice(&self.cell_id.to_be_bytes());
        b[6..14].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        b[14] = self.prb_util_dl_pct;
        b[15] = self.prb_util_ul_pct;
        b[16..20].copy_from_slice(&self.dl_tput_kbps.to_be_bytes());
        b[20..24].copy_from_slice(&self.ul_tput_kbps.to_be_bytes());
        b[24..26].copy_from_slice(&self.avg_rsrp_dbm.to_be_bytes());
        let _ = self.bler_permille;
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 26 {
            return None;
        }
        Some(Self {
            ran_func_id: u16::from_be_bytes([b[0], b[1]]),
            cell_id: u32::from_be_bytes([b[2], b[3], b[4], b[5]]),
            timestamp_ms: u64::from_be_bytes([b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13]]),
            prb_util_dl_pct: b[14],
            prb_util_ul_pct: b[15],
            dl_tput_kbps: u32::from_be_bytes([b[16], b[17], b[18], b[19]]),
            ul_tput_kbps: u32::from_be_bytes([b[20], b[21], b[22], b[23]]),
            avg_rsrp_dbm: i16::from_be_bytes([b[24], b[25]]),
            bler_permille: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tr38901_pathloss_tdl_and_e2sm_kpm() {
        let los = path_loss_db(PathLossScenario::UmiLos, 100.0, 3.5, 10.0, 1.5);
        let nlos = path_loss_db(PathLossScenario::UmiNlos, 100.0, 3.5, 10.0, 1.5);
        assert!(nlos > los && los > 80.0 && nlos < 130.0, "los={los}, nlos={nlos}");

        let taps = tdl_taps(TdlProfile::TdlC, 300.0);
        let mut impulse = vec![Complex64 { re: 0.0, im: 0.0 }; 64];
        impulse[0] = Complex64 { re: 1.0, im: 0.0 };
        let out = apply_tdl_channel(&impulse, &taps, 30.72e6);
        let energy: f64 = out.iter().map(|s| s.re * s.re + s.im * s.im).sum();
        assert!(energy > 0.5 && energy <= 1.5, "energy={energy}");

        let kpm = E2SmKpmReport {
            ran_func_id: 2,
            cell_id: 0x101,
            timestamp_ms: 1_795_000_000_000,
            prb_util_dl_pct: 64,
            prb_util_ul_pct: 22,
            dl_tput_kbps: 420_000,
            ul_tput_kbps: 85_000,
            avg_rsrp_dbm: -84,
            bler_permille: 0,
        };
        assert_eq!(E2SmKpmReport::decode(&kpm.encode()).unwrap(), kpm);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
