//! Pinned NR radio-profile data and validation for the userspace simulator.
//!
//! This validates the channel/raster/numerology and frequency-grid subset.
//! TDD slot pattern, RRC configuration, and cell activation are not implemented.

pub const N48_CENTER_ARFCN: u32 = 640_000;
pub const N48_CHANNEL_BANDWIDTH_MHZ: u16 = 100;
pub const N48_SCS_KHZ: u16 = 30;
pub const N48_TRANSMISSION_BANDWIDTH_PRBS: u16 = 273;
pub const N48_SSB_GSCN: u16 = 7_886;
pub const N48_SSB_SCS_KHZ: u16 = 30;
pub const N48_POINT_A_ARFCN: u32 = 636_725;
pub const N48_OFFSET_TO_CARRIER_PRBS: u16 = 0;
pub const N48_OFFSET_TO_POINT_A_15KHZ_PRBS: u16 = 14;
pub const N48_K_SSB_15KHZ_SUBCARRIERS: u8 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Fr1Profile {
    pub band: u16,
    pub downlink_arfcn: u32,
    pub channel_bandwidth_mhz: u16,
    pub subcarrier_spacing_khz: u16,
    pub transmission_bandwidth_prbs: u16,
    pub ssb_gscn: u16,
    pub ssb_subcarrier_spacing_khz: u16,
    /// Absolute frequency of Point A (the center of subcarrier 0 in CRB 0).
    pub absolute_frequency_point_a_arfcn: u32,
    /// SCS-specific carrier offset from Point A, in PRBs at carrier SCS.
    pub offset_to_carrier_prbs: u16,
    /// FrequencyInfoDL-SIB offsetToPointA, in 15 kHz PRBs in FR1.
    pub offset_to_point_a_15khz_prbs: u16,
    /// Complete k_SSB value in 15 kHz subcarrier units (MIB low 4 bits plus
    /// the PBCH additional timing bit for this FR1 profile).
    pub k_ssb_15khz_subcarriers: u8,
}

/// n48 TDD, 100 MHz at 30 kHz, centered at 3600 MHz; SSB raster point at
/// GSCN 7886 (3557.28 MHz). Values are pinned to TS 38.104 V19.4.0.
pub const N48_3600_MHZ_PROFILE: Fr1Profile = Fr1Profile {
    band: 48,
    downlink_arfcn: N48_CENTER_ARFCN,
    channel_bandwidth_mhz: N48_CHANNEL_BANDWIDTH_MHZ,
    subcarrier_spacing_khz: N48_SCS_KHZ,
    transmission_bandwidth_prbs: N48_TRANSMISSION_BANDWIDTH_PRBS,
    ssb_gscn: N48_SSB_GSCN,
    ssb_subcarrier_spacing_khz: N48_SSB_SCS_KHZ,
    absolute_frequency_point_a_arfcn: N48_POINT_A_ARFCN,
    offset_to_carrier_prbs: N48_OFFSET_TO_CARRIER_PRBS,
    offset_to_point_a_15khz_prbs: N48_OFFSET_TO_POINT_A_15KHZ_PRBS,
    k_ssb_15khz_subcarriers: N48_K_SSB_15KHZ_SUBCARRIERS,
};

/// Candidate 40 MHz n48 primary-cell frequency grid. Release 20 and full
/// UE/gNB operating requirements still require separate validation.
pub const N48_3600_MHZ_40MHZ_PROFILE: Fr1Profile = Fr1Profile {
    band: 48,
    downlink_arfcn: 640_000,
    channel_bandwidth_mhz: 40,
    subcarrier_spacing_khz: 30,
    transmission_bandwidth_prbs: 106,
    ssb_gscn: 7_916,
    ssb_subcarrier_spacing_khz: 30,
    absolute_frequency_point_a_arfcn: 638_729,
    offset_to_carrier_prbs: 0,
    offset_to_point_a_15khz_prbs: 88,
    k_ssb_15khz_subcarriers: 8,
};

/// n78 TDD, 40 MHz at 30 kHz centred at 3500.01 MHz (NR-ARFCN 633334, the 30 kHz raster point nearest 3500 MHz), SS/PBCH
/// block at GSCN 7846 (3499.68 MHz); grid from [`Fr1Profile::derive`] (test `band_table_profiles_for_n48_n77_n78`).
pub const N78_3500_MHZ_40MHZ_PROFILE: Fr1Profile = Fr1Profile {
    band: 78,
    downlink_arfcn: 633_334,
    channel_bandwidth_mhz: 40,
    subcarrier_spacing_khz: 30,
    transmission_bandwidth_prbs: 106,
    ssb_gscn: 7_846,
    ssb_subcarrier_spacing_khz: 30,
    absolute_frequency_point_a_arfcn: 632_063,
    offset_to_carrier_prbs: 0,
    offset_to_point_a_15khz_prbs: 84,
    k_ssb_15khz_subcarriers: 2,
};

/// n77 TDD, 40 MHz at 30 kHz centred at 3800.01 MHz (NR-ARFCN 653334; above the n78 range), SS/PBCH block at GSCN 8055
/// (3800.64 MHz); grid from [`Fr1Profile::derive`].
pub const N77_3800_MHZ_40MHZ_PROFILE: Fr1Profile = Fr1Profile {
    band: 77,
    downlink_arfcn: 653_334,
    channel_bandwidth_mhz: 40,
    subcarrier_spacing_khz: 30,
    transmission_bandwidth_prbs: 106,
    ssb_gscn: 8_055,
    ssb_subcarrier_spacing_khz: 30,
    absolute_frequency_point_a_arfcn: 652_063,
    offset_to_carrier_prbs: 0,
    offset_to_point_a_15khz_prbs: 88,
    k_ssb_15khz_subcarriers: 18,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ProfileError {
    UnsupportedBand(u16),
    UnsupportedChannelConfiguration {
        bandwidth_mhz: u16,
        scs_khz: u16,
    },
    InvalidChannelRasterArfcn(u32),
    CarrierOutsideBand {
        arfcn: u32,
        center_frequency_hz: u64,
    },
    InvalidTransmissionBandwidth {
        expected_prbs: u16,
        actual_prbs: u16,
    },
    InvalidSsbRaster {
        gscn: u16,
        ssb_scs_khz: u16,
    },
    SsbOutsideChannel {
        ssb_center_hz: u64,
        channel_center_hz: u64,
    },
    InvalidPointAArfcn(u32),
    CarrierGridNotCentered {
        expected_center_hz: u64,
        actual_center_hz: u64,
    },
    InvalidOffsetToPointA {
        expected_15khz_prbs: u16,
        actual_15khz_prbs: u16,
    },
    InvalidKssb {
        expected_15khz_subcarriers: u8,
        actual_15khz_subcarriers: u8,
    },
}

/// One FR1 TDD operating band of TS 38.101-1 V19.7.0 (unpaired: the UL and DL ranges are equal) as the lab uses it:
/// Table 5.2-1 (range), Table 5.4.2.3-1 (channel raster per SCS: first, step, last NR-ARFCN), Table 5.4.3.3-1 (SS raster,
/// 30 kHz Case C GSCN range, step 1) and Table 5.3.5-1 (channel bandwidths at 30 kHz SCS). The rows are checked against the
/// cached spec text by `tools/ref/check_fr1_band_tables.py`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fr1Band {
    pub band: u16,
    pub f_low_mhz: u32,
    pub f_high_mhz: u32,
    pub raster_15khz: (u32, u32, u32),
    pub raster_30khz: (u32, u32, u32),
    pub gscn_30khz_case_c: (u16, u16),
    pub bandwidths_30khz_mhz: &'static [u16],
}

/// The FR1 bands of the lab profiles.
pub const FR1_BANDS: [Fr1Band; 3] = [
    Fr1Band { band: 48, f_low_mhz: 3550, f_high_mhz: 3700, raster_15khz: (636_667, 1, 646_666), raster_30khz: (636_668, 2, 646_666), gscn_30khz_case_c: (7884, 7982), bandwidths_30khz_mhz: &[10, 15, 20, 30, 40, 50, 60, 70, 80, 90, 100] },
    Fr1Band { band: 77, f_low_mhz: 3300, f_high_mhz: 4200, raster_15khz: (620_000, 1, 680_000), raster_30khz: (620_000, 2, 680_000), gscn_30khz_case_c: (7711, 8329), bandwidths_30khz_mhz: &[10, 15, 20, 25, 30, 40, 50, 60, 70, 80, 90, 100] },
    Fr1Band { band: 78, f_low_mhz: 3300, f_high_mhz: 3800, raster_15khz: (620_000, 1, 653_333), raster_30khz: (620_000, 2, 653_332), gscn_30khz_case_c: (7711, 8051), bandwidths_30khz_mhz: &[10, 15, 20, 25, 30, 40, 50, 60, 70, 80, 90, 100] },
];

/// Additional FR1 TDD band n79 (4400–5000 MHz, TS 38.101-1 Table 5.2-1).
pub const FR1_BAND_N79: Fr1Band = Fr1Band {
    band: 79,
    f_low_mhz: 4400,
    f_high_mhz: 5000,
    raster_15khz: (693_334, 1, 733_333),
    raster_30khz: (693_334, 2, 733_332),
    gscn_30khz_case_c: (8480, 8880),
    bandwidths_30khz_mhz: &[40, 50, 60, 70, 80, 90, 100],
};

/// TS 38.101-1 V19.7.0 Table 5.3.2-1: maximum transmission bandwidth configuration N_RB at 15 kHz SCS, `(MHz, N_RB)`.
pub const NRB_15KHZ: [(u16, u16); 10] = [(5, 25), (10, 52), (15, 79), (20, 106), (25, 133), (30, 160), (35, 188), (40, 216), (45, 242), (50, 270)];

/// TS 38.101-1 V19.7.0 Table 5.3.2-1: maximum transmission bandwidth configuration N_RB at 30 kHz SCS, `(MHz, N_RB)`.
pub const NRB_30KHZ: [(u16, u16); 15] = [(5, 11), (10, 24), (15, 38), (20, 51), (25, 65), (30, 78), (35, 92), (40, 106), (45, 119), (50, 133), (60, 162), (70, 189), (80, 217), (90, 245), (100, 273)];

/// N_RB at 15 kHz for a channel bandwidth (Table 5.3.2-1).
pub fn nrb_15khz(bw_mhz: u16) -> Option<u16> {
    NRB_15KHZ.iter().find(|(b, _)| *b == bw_mhz).map(|(_, n)| *n)
}

/// The band row of `band` in [`FR1_BANDS`].
pub fn fr1_band(band: u16) -> Option<&'static Fr1Band> {
    FR1_BANDS.iter().find(|b| b.band == band)
}

/// N_RB at 30 kHz for a channel bandwidth (Table 5.3.2-1).
pub fn nrb_30khz(bw_mhz: u16) -> Option<u16> {
    NRB_30KHZ.iter().find(|(b, _)| *b == bw_mhz).map(|(_, n)| *n)
}

/// Convert an NR-ARFCN to its exact RF reference frequency per TS 38.104
/// V19.4.0 §5.4.2.1.
pub fn nr_arfcn_to_frequency_hz(arfcn: u32) -> Option<u64> {
    match arfcn {
        0..=599_999 => Some(u64::from(arfcn) * 5_000),
        600_000..=2_016_666 => Some(3_000_000_000 + u64::from(arfcn - 600_000) * 15_000),
        2_016_667..=3_279_165 => Some(24_250_080_000 + u64::from(arfcn - 2_016_667) * 60_000),
        _ => None,
    }
}

/// Convert a global-raster GSCN to SS reference frequency per TS 38.104
/// V19.4.0 Table 5.4.3.1-1 (3 GHz to 24.25 GHz range).
pub fn gscn_to_frequency_hz(gscn: u16) -> Option<u64> {
    (7_499..=22_255)
        .contains(&gscn)
        .then(|| 3_000_000_000 + u64::from(gscn - 7_499) * 1_440_000)
}

impl Fr1Profile {
    /// Split the validated FR1 k_SSB value into the four-bit MIB field and
    /// its additional PBCH timing bit.
    pub const fn mib_ssb_subcarrier_offset(self) -> u8 {
        self.k_ssb_15khz_subcarriers & 0x0f
    }

    pub const fn pbch_ssb_subcarrier_offset_msb(self) -> u8 {
        (self.k_ssb_15khz_subcarriers >> 4) & 1
    }

    /// A 30 kHz carrier of `band` centred at `downlink_arfcn` with `bw_mhz` and its SS/PBCH block at `gscn` (30 kHz Case C):
    /// Point A at the lowest subcarrier of the carrier (offsetToCarrier 0), offsetToPointA and k_SSB from the SSB position
    /// (TS 38.211 4.4.4.2, TS 38.213 4.1), then [`Fr1Profile::validate`].
    pub fn derive(band: u16, downlink_arfcn: u32, bw_mhz: u16, gscn: u16) -> Result<Fr1Profile, ProfileError> {
        let n_rb = nrb_30khz(bw_mhz).ok_or(ProfileError::UnsupportedChannelConfiguration { bandwidth_mhz: bw_mhz, scs_khz: 30 })?;
        let center = nr_arfcn_to_frequency_hz(downlink_arfcn).ok_or(ProfileError::InvalidChannelRasterArfcn(downlink_arfcn))?;
        let scs = 30_000u64;
        let first = center - (u64::from(n_rb) * 12 - 1) * scs / 2;
        if first < 3_000_000_000 || (first - 3_000_000_000) % 15_000 != 0 {
            return Err(ProfileError::InvalidPointAArfcn(0));
        }
        let point_a_arfcn = 600_000 + ((first - 3_000_000_000) / 15_000) as u32;
        let ssb_center = gscn_to_frequency_hz(gscn).ok_or(ProfileError::InvalidSsbRaster { gscn, ssb_scs_khz: 30 })?;
        let ssb_first = ssb_center.checked_sub(239 * scs / 2).filter(|f| *f >= first).ok_or(ProfileError::SsbOutsideChannel { ssb_center_hz: ssb_center, channel_center_hz: center })?;
        let rb = (ssb_first - first) / (12 * scs);
        let k = (ssb_first - first - rb * 12 * scs) / 15_000;
        let p = Fr1Profile {
            band,
            downlink_arfcn,
            channel_bandwidth_mhz: bw_mhz,
            subcarrier_spacing_khz: 30,
            transmission_bandwidth_prbs: n_rb,
            ssb_gscn: gscn,
            ssb_subcarrier_spacing_khz: 30,
            absolute_frequency_point_a_arfcn: point_a_arfcn,
            offset_to_carrier_prbs: 0,
            offset_to_point_a_15khz_prbs: (rb * 2) as u16,
            k_ssb_15khz_subcarriers: k as u8,
        };
        p.validate()?;
        Ok(p)
    }

    pub fn validate(self) -> Result<(), ProfileError> {
        let b = fr1_band(self.band).ok_or(ProfileError::UnsupportedBand(self.band))?;
        // the lab carrier numerology: 30 kHz with a 30 kHz Case C SS/PBCH block; bandwidth from Table 5.3.5-1
        if !b.bandwidths_30khz_mhz.contains(&self.channel_bandwidth_mhz) || self.subcarrier_spacing_khz != 30 {
            return Err(ProfileError::UnsupportedChannelConfiguration {
                bandwidth_mhz: self.channel_bandwidth_mhz,
                scs_khz: self.subcarrier_spacing_khz,
            });
        }
        // Table 5.4.2.3-1: the band's 30 kHz channel raster
        let (first, step, last) = b.raster_30khz;
        if !(first..=last).contains(&self.downlink_arfcn) || (self.downlink_arfcn - first) % step != 0 {
            return Err(ProfileError::InvalidChannelRasterArfcn(self.downlink_arfcn));
        }
        let center = nr_arfcn_to_frequency_hz(self.downlink_arfcn)
            .expect("validated ARFCN is in the global NR-ARFCN range");
        // the whole channel inside the band (Table 5.2-1 edges)
        let half = u64::from(self.channel_bandwidth_mhz) * 500_000;
        if center < u64::from(b.f_low_mhz) * 1_000_000 + half || center + half > u64::from(b.f_high_mhz) * 1_000_000 {
            return Err(ProfileError::CarrierOutsideBand {
                arfcn: self.downlink_arfcn,
                center_frequency_hz: center,
            });
        }
        // Table 5.3.2-1: N_RB of the bandwidth at 30 kHz
        let expected_prbs = nrb_30khz(self.channel_bandwidth_mhz).unwrap_or(0);
        if self.transmission_bandwidth_prbs != expected_prbs {
            return Err(ProfileError::InvalidTransmissionBandwidth {
                expected_prbs,
                actual_prbs: self.transmission_bandwidth_prbs,
            });
        }
        // Table 5.4.3.3-1: the band's 30 kHz Case C GSCN range, step 1
        if self.ssb_subcarrier_spacing_khz != 30 || !(b.gscn_30khz_case_c.0..=b.gscn_30khz_case_c.1).contains(&self.ssb_gscn) {
            return Err(ProfileError::InvalidSsbRaster {
                gscn: self.ssb_gscn,
                ssb_scs_khz: self.ssb_subcarrier_spacing_khz,
            });
        }
        let ssb_center = gscn_to_frequency_hz(self.ssb_gscn)
            .expect("the band's synchronization raster is inside the global raster");
        let channel_half_width_hz = half;
        if ssb_center.abs_diff(center) + 3_600_000 > channel_half_width_hz {
            return Err(ProfileError::SsbOutsideChannel {
                ssb_center_hz: ssb_center,
                channel_center_hz: center,
            });
        }

        // Validate the configured carrier grid in the Point-A reference
        // system (TS 38.211 §4.4.4.2 and TS 38.331 §6.3.2).
        let point_a = nr_arfcn_to_frequency_hz(self.absolute_frequency_point_a_arfcn).ok_or(
            ProfileError::InvalidPointAArfcn(self.absolute_frequency_point_a_arfcn),
        )?;
        let carrier_scs_hz = u64::from(self.subcarrier_spacing_khz) * 1_000;
        let first_carrier_subcarrier =
            point_a + u64::from(self.offset_to_carrier_prbs) * 12 * carrier_scs_hz;
        let carrier_subcarrier_count = u64::from(self.transmission_bandwidth_prbs) * 12;
        let actual_center =
            first_carrier_subcarrier + (carrier_subcarrier_count - 1) * carrier_scs_hz / 2;
        if actual_center != center {
            return Err(ProfileError::CarrierGridNotCentered {
                expected_center_hz: center,
                actual_center_hz: actual_center,
            });
        }

        // The lowest SSB subcarrier overlaps common RB 7 for this profile.
        // offsetToPointA is expressed in 180 kHz units, while k_SSB is in
        // 15 kHz units in FR1. Check both against the raster-derived SSB.
        let ssb_scs_hz = u64::from(self.ssb_subcarrier_spacing_khz) * 1_000;
        let ssb_first_subcarrier = ssb_center - (239 * ssb_scs_hz / 2);
        if ssb_first_subcarrier < point_a {
            return Err(ProfileError::InvalidPointAArfcn(
                self.absolute_frequency_point_a_arfcn,
            ));
        }
        let common_rb_hz = 12 * carrier_scs_hz;
        let overlapping_rb = (ssb_first_subcarrier - point_a) / common_rb_hz;
        let expected_offset_to_point_a =
            overlapping_rb * u64::from(self.subcarrier_spacing_khz) / 15;
        if u64::from(self.offset_to_point_a_15khz_prbs) != expected_offset_to_point_a {
            return Err(ProfileError::InvalidOffsetToPointA {
                expected_15khz_prbs: expected_offset_to_point_a as u16,
                actual_15khz_prbs: self.offset_to_point_a_15khz_prbs,
            });
        }
        let overlapping_rb_subcarrier0 = point_a + overlapping_rb * common_rb_hz;
        let ssb_offset_hz = ssb_first_subcarrier - overlapping_rb_subcarrier0;
        if ssb_offset_hz % 15_000 != 0 {
            return Err(ProfileError::InvalidKssb {
                expected_15khz_subcarriers: u8::MAX,
                actual_15khz_subcarriers: self.k_ssb_15khz_subcarriers,
            });
        }
        let expected_k_ssb = (ssb_offset_hz / 15_000) as u8;
        if self.k_ssb_15khz_subcarriers != expected_k_ssb {
            return Err(ProfileError::InvalidKssb {
                expected_15khz_subcarriers: expected_k_ssb,
                actual_15khz_subcarriers: self.k_ssb_15khz_subcarriers,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_n48_40mhz_frequency_grid_is_aligned() {
        let profile = N48_3600_MHZ_40MHZ_PROFILE;
        assert_eq!(profile.validate(), Ok(()));
        assert_eq!(
            nr_arfcn_to_frequency_hz(profile.absolute_frequency_point_a_arfcn),
            Some(3_580_935_000)
        );
        assert_eq!(gscn_to_frequency_hz(profile.ssb_gscn), Some(3_600_480_000));
        assert_eq!(profile.transmission_bandwidth_prbs, 106);
        assert_eq!(profile.k_ssb_15khz_subcarriers, 8);
    }

    /// RF-001: the band table drives the validation; `derive` reproduces both pinned n48 grids and builds n77 / n78 ones.
    #[test]
    fn band_table_profiles_for_n48_n77_n78() {
        assert_eq!(Fr1Profile::derive(48, 640_000, 40, 7_916), Ok(N48_3600_MHZ_40MHZ_PROFILE));
        assert_eq!(Fr1Profile::derive(48, 640_000, 100, 7_886), Ok(N48_3600_MHZ_PROFILE));
        assert_eq!(Fr1Profile::derive(78, 633_334, 40, 7_846), Ok(N78_3500_MHZ_40MHZ_PROFILE));
        assert_eq!(Fr1Profile::derive(77, 653_334, 40, 8_055), Ok(N77_3800_MHZ_40MHZ_PROFILE));
        for p in [N78_3500_MHZ_40MHZ_PROFILE, N77_3800_MHZ_40MHZ_PROFILE] {
            let c = nr_arfcn_to_frequency_hz(p.downlink_arfcn).unwrap();
            let s = gscn_to_frequency_hz(p.ssb_gscn).unwrap();
            assert!(s.abs_diff(c) + 3_600_000 <= 20_000_000, "{p:?}");
            assert!(p.k_ssb_15khz_subcarriers < 24);
        }
        // the same carrier is valid in n77 but not in n78 (3800 MHz: n78 ends at 3800, the channel would cross it)
        assert!(Fr1Profile::derive(78, 653_334, 40, 8_055).is_err());
        // off the 30 kHz raster (odd step) / a bandwidth of no Table 5.3.5-1 entry / an SSB outside the band's GSCN range
        assert_eq!(Fr1Profile { downlink_arfcn: 633_335, ..N78_3500_MHZ_40MHZ_PROFILE }.validate(), Err(ProfileError::InvalidChannelRasterArfcn(633_335)));
        assert!(matches!(Fr1Profile { channel_bandwidth_mhz: 35, transmission_bandwidth_prbs: 92, ..N78_3500_MHZ_40MHZ_PROFILE }.validate(), Err(ProfileError::UnsupportedChannelConfiguration { .. })));
        assert!(matches!(Fr1Profile { ssb_gscn: 8_052, ..N78_3500_MHZ_40MHZ_PROFILE }.validate(), Err(ProfileError::InvalidSsbRaster { .. })));
        assert_eq!(Fr1Profile { band: 41, ..N78_3500_MHZ_40MHZ_PROFILE }.validate(), Err(ProfileError::UnsupportedBand(41)));
    }

    #[test]
    fn n48_profile_is_on_channel_and_sync_rasters() {
        let profile = N48_3600_MHZ_PROFILE;
        assert_eq!(
            nr_arfcn_to_frequency_hz(profile.downlink_arfcn),
            Some(3_600_000_000)
        );
        assert_eq!(gscn_to_frequency_hz(profile.ssb_gscn), Some(3_557_280_000));
        assert_eq!(
            nr_arfcn_to_frequency_hz(profile.absolute_frequency_point_a_arfcn),
            Some(3_550_875_000)
        );
        assert_eq!(profile.offset_to_point_a_15khz_prbs, 14);
        assert_eq!(profile.k_ssb_15khz_subcarriers, 20);
        assert_eq!(profile.mib_ssb_subcarrier_offset(), 4);
        assert_eq!(profile.pbch_ssb_subcarrier_offset_msb(), 1);
        assert_eq!(profile.validate(), Ok(()));
    }

    #[test]
    fn rejects_point_a_and_ssb_alignment_changes() {
        let mut profile = N48_3600_MHZ_PROFILE;
        profile.absolute_frequency_point_a_arfcn += 1;
        assert_eq!(
            profile.validate(),
            Err(ProfileError::CarrierGridNotCentered {
                expected_center_hz: 3_600_000_000,
                actual_center_hz: 3_600_015_000,
            })
        );

        profile = N48_3600_MHZ_PROFILE;
        profile.offset_to_point_a_15khz_prbs = 13;
        assert_eq!(
            profile.validate(),
            Err(ProfileError::InvalidOffsetToPointA {
                expected_15khz_prbs: 14,
                actual_15khz_prbs: 13,
            })
        );

        profile = N48_3600_MHZ_PROFILE;
        profile.k_ssb_15khz_subcarriers = 19;
        assert_eq!(
            profile.validate(),
            Err(ProfileError::InvalidKssb {
                expected_15khz_subcarriers: 20,
                actual_15khz_subcarriers: 19,
            })
        );
    }

    #[test]
    fn rejects_arfcn_off_raster_and_wrong_prb_count() {
        let mut profile = N48_3600_MHZ_PROFILE;
        profile.downlink_arfcn += 1;
        assert_eq!(
            profile.validate(),
            Err(ProfileError::InvalidChannelRasterArfcn(640_001))
        );
        profile = N48_3600_MHZ_PROFILE;
        profile.transmission_bandwidth_prbs = 272;
        assert_eq!(
            profile.validate(),
            Err(ProfileError::InvalidTransmissionBandwidth {
                expected_prbs: 273,
                actual_prbs: 272,
            })
        );
    }

    #[test]
    fn rejects_ssb_raster_outside_n48_or_channel() {
        let mut profile = N48_3600_MHZ_PROFILE;
        profile.ssb_gscn = 7_883;
        assert_eq!(
            profile.validate(),
            Err(ProfileError::InvalidSsbRaster {
                gscn: 7_883,
                ssb_scs_khz: 30,
            })
        );
        profile = N48_3600_MHZ_PROFILE;
        profile.ssb_gscn = 7_982;
        assert!(matches!(
            profile.validate(),
            Err(ProfileError::SsbOutsideChannel { .. })
        ));
    }
}
