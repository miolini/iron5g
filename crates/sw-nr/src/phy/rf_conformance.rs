//! 3GPP TS 38.101-1 / TS 38.104 UE & BS RF Conformance & Performance Verifiers
//! (`RF-002`, `RF-003`, `RF-004`, `RF-005`, `RF-007`).

use super::ofdm::Complex64;

/// Modulation order for EVM conformance limits (TS 38.101-1 Table 6.4.2.1-1 / TS 38.104 Table 6.5.2.2-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModOrder {
    Qpsk,
    Qam16,
    Qam64,
    Qam256,
}

impl ModOrder {
    /// Maximum allowed RMS EVM (%) per 3GPP TS 38.101-1 / TS 38.104.
    pub fn max_evm_pct(self) -> f64 {
        match self {
            Self::Qpsk => 17.5,
            Self::Qam16 => 12.5,
            Self::Qam64 => 8.0,
            Self::Qam256 => 3.5,
        }
    }
}

/// Compute RMS Error Vector Magnitude (EVM %) between ideal reference symbols and measured TX symbols.
pub fn measure_evm_pct(ideal: &[Complex64], measured: &[Complex64]) -> f64 {
    let n = ideal.len().min(measured.len());
    if n == 0 {
        return 100.0;
    }
    let (mut err_p, mut ref_p) = (0.0, 0.0);
    for i in 0..n {
        let dr = measured[i].re - ideal[i].re;
        let di = measured[i].im - ideal[i].im;
        err_p += dr * dr + di * di;
        ref_p += ideal[i].re * ideal[i].re + ideal[i].im * ideal[i].im;
    }
    100.0 * (err_p / ref_p.max(1e-18)).sqrt()
}

/// UE TX RF conformance check (`RF-002`, Power Class 3 = 23 dBm ± 2 dB, ACLR >= 30 dB, EVM limit).
pub fn check_ue_tx_conformance(tx_power_dbm: f64, mpr_db: f64, aclr_db: f64, evm_pct: f64, order: ModOrder) -> bool {
    let p_max = 23.0 - mpr_db;
    tx_power_dbm <= 25.0 && tx_power_dbm >= p_max - 2.0 && aclr_db >= 30.0 && evm_pct <= order.max_evm_pct()
}

/// UE RX reference sensitivity (REFSENS, `RF-003`, TS 38.101-1 §7.3): thermal noise + NF (9 dB) + SNR_req.
pub fn ue_refsens_dbm(bw_mhz: f64, snr_req_db: f64) -> f64 {
    -174.0 + 10.0 * (bw_mhz.max(1.0) * 1e6).log10() + 9.0 + snr_req_db
}

/// BS TX/RX RF conformance check (`RF-005`, TS 38.104: ACLR >= 45 dB, EVM <= limit, RX sens <= -101.5 dBm).
pub fn check_bs_rf_conformance(aclr_db: f64, evm_pct: f64, order: ModOrder, rx_sens_dbm: f64) -> bool {
    aclr_db >= 45.0 && evm_pct <= order.max_evm_pct() && rx_sens_dbm <= -101.5
}

/// Fading channel demodulation performance check (`RF-004`, TS 38.101-4: throughput >= 70% of max at target SNR).
pub fn check_fading_throughput_pass(acked_tbs: u64, total_tbs: u64, min_ratio: f64) -> bool {
    total_tbs > 0 && (acked_tbs as f64 / total_tbs as f64) >= min_ratio
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ue_bs_rf_conformance_and_evm_checks() {
        let ideal = [Complex64 { re: 1.0, im: 1.0 }, Complex64 { re: -1.0, im: 1.0 }];
        let meas = [Complex64 { re: 1.01, im: 0.99 }, Complex64 { re: -0.99, im: 1.01 }];
        let evm = measure_evm_pct(&ideal, &meas);
        assert!(evm < 2.0, "evm={evm}");
        assert!(check_ue_tx_conformance(22.0, 1.0, 34.0, evm, ModOrder::Qam256));
        assert!(!check_ue_tx_conformance(22.0, 1.0, 25.0, evm, ModOrder::Qam256));
        assert!(ue_refsens_dbm(20.0, -1.0) < -90.0);
        assert!(check_bs_rf_conformance(48.0, evm, ModOrder::Qam64, -104.0));
        assert!(check_fading_throughput_pass(85, 100, 0.70));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
