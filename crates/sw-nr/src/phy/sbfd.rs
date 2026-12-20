//! 3GPP Release 19 Subband Non-Overlapping Full Duplex (SBFD / XDD, TS 38.211/213/214 Rel-19).
//!
//! Splits a TDD carrier bandwidth into non-overlapping `DL - UL - DL` frequency subbands within a
//! single TDD slot so uplink and downlink run simultaneously with guard bands, slashing TDD UL
//! latency while modeling Cross-Link Interference (CLI) and gNB Self-Interference Cancellation (SIC).

/// SBFD frequency partition of a TDD carrier (e.g. 273 PRBs = 100 MHz @ 30 kHz SCS: DL-UL-DL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbfdSubbandConfig {
    pub total_prbs: u16,
    /// UL subband start PRB (inclusive) and length in PRBs.
    pub ul_start_prb: u16,
    pub ul_prbs: u16,
    /// Guard band PRBs on each side of the UL subband to suppress adjacent-channel leakage.
    pub guard_prbs: u16,
    /// gNB self-interference cancellation capability (dB, typical 100..120 dB).
    pub gnb_sic_db: u16,
}

impl SbfdSubbandConfig {
    /// Standard 100 MHz (273 PRB) Rel-19 `D-U-D` SBFD configuration (68 UL PRBs centered, 7-PRB guards).
    pub fn standard_100mhz() -> Self {
        Self { total_prbs: 273, ul_start_prb: 102, ul_prbs: 68, guard_prbs: 7, gnb_sic_db: 110 }
    }

    /// Usable DL PRB ranges `(start, len)` on the lower and upper sides of the UL subband.
    pub fn dl_subbands(&self) -> [(u16, u16); 2] {
        let low_end = self.ul_start_prb.saturating_sub(self.guard_prbs);
        let high_start = (self.ul_start_prb + self.ul_prbs + self.guard_prbs).min(self.total_prbs);
        let high_len = self.total_prbs.saturating_sub(high_start);
        [(0, low_end), (high_start, high_len)]
    }

    /// True if a PRB range `[start, start+len)` is valid for UL inside an SBFD slot.
    pub fn is_valid_ul(&self, start: u16, len: u16) -> bool {
        len > 0 && start >= self.ul_start_prb && start + len <= self.ul_start_prb + self.ul_prbs
    }

    /// True if a PRB range `[start, start+len)` is valid for DL inside an SBFD slot (avoids UL + guards).
    pub fn is_valid_dl(&self, start: u16, len: u16) -> bool {
        if len == 0 {
            return false;
        }
        let end = start + len;
        let [lo, hi] = self.dl_subbands();
        (start >= lo.0 && end <= lo.0 + lo.1) || (start >= hi.0 && end <= hi.0 + hi.1)
    }

    /// Effective gNB UL SINR (dB) under SBFD self-interference from concurrent DL transmission.
    pub fn ul_sinr_db(&self, rx_ul_dbm: f64, tx_dl_dbm: f64, thermal_noise_dbm: f64) -> f64 {
        let residual_si_dbm = tx_dl_dbm - f64::from(self.gnb_sic_db);
        let noise_mw = 10f64.powf(thermal_noise_dbm / 10.0) + 10f64.powf(residual_si_dbm / 10.0);
        rx_ul_dbm - 10.0 * noise_mw.log10()
    }

    /// Effective UE DL SINR (dB) under UE-to-UE Cross-Link Interference (CLI) from a nearby UL UE.
    pub fn dl_sinr_with_cli_db(&self, rx_dl_dbm: f64, cli_dbm: f64, thermal_noise_dbm: f64) -> f64 {
        let intf_mw = 10f64.powf(thermal_noise_dbm / 10.0) + 10f64.powf(cli_dbm / 10.0);
        rx_dl_dbm - 10.0 * intf_mw.log10()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbfd_subbands_non_overlapping_and_sinr_under_sic_and_cli() {
        let cfg = SbfdSubbandConfig::standard_100mhz();
        let [lo, hi] = cfg.dl_subbands();
        assert_eq!(lo, (0, 95));
        assert_eq!(hi, (177, 96));
        assert!(cfg.is_valid_ul(102, 68));
        assert!(!cfg.is_valid_ul(95, 10)); // guard band
        assert!(cfg.is_valid_dl(0, 95) && cfg.is_valid_dl(177, 96));
        assert!(!cfg.is_valid_dl(96, 20)); // overlaps guard/UL

        // With 110 dB SIC, 43 dBm DL TX -> -67 dBm residual SI; strong -55 dBm UL RX still yields >11 dB SINR
        let ul_sinr = cfg.ul_sinr_db(-55.0, 43.0, -100.0);
        assert!(ul_sinr > 11.5 && ul_sinr < 12.5, "ul_sinr={ul_sinr}");
        let dl_sinr = cfg.dl_sinr_with_cli_db(-80.0, -95.0, -105.0);
        assert!(dl_sinr > 14.0 && dl_sinr < 15.0, "dl_sinr={dl_sinr}");
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
