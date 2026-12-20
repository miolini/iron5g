//! Timing advance (TS 38.211 4.3.1, TS 38.213 4.2), the common-TA polynomial, `K_offset` and `K_mac`.
//!
//! `T_TA = (N_TA + N_TA,offset + N_TA,adj^common + N_TA,adj^UE) T_c`: `N_TA,adj^UE` is the UE-computed service-link
//! round trip, `N_TA,adj^common` the two-way delay between the satellite and the uplink time-synchronisation reference
//! point (`2 Delay_common(t)`). The rounding of the adj terms to `T_c` is not stated in the text we read (TS 38.211
//! 4.3.1: "derived from"); this module keeps them in seconds and rounds only in [`seconds_to_samples`] (DESIGN).

use crate::consts::*;
use crate::ie::IeError;
use crate::math::*;
use crate::orbit::State;
use crate::vec3::V3;

/// Unquantised terms of `Delay_common(t) = TA/2 + drift/2 (t - t_epoch) + variant/2 (t - t_epoch)^2`: the Taylor
/// expansion of the one-way delay `d/c` between the satellite and the reference point: `ta = 2 d/c`, `drift = 2 (d/c)'`,
/// `variant = (d/c)''`. Seconds, s/s and s/s^2.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CommonTaTerms {
    pub ta_s: f64,
    pub drift: f64,
    pub variant: f64,
}

impl CommonTaTerms {
    /// From the satellite ECEF state/acceleration and the reference point (the gateway/gNB, D-N5).
    pub fn from_geometry(sat: State, accel: V3, rp_ecef: V3) -> CommonTaTerms {
        let rho = sat.r - rp_ecef;
        let d = rho.norm();
        let rr = rho.dot(sat.v) / d;
        let acc = (sat.v.dot(sat.v) + rho.dot(accel) - rr * rr) / d;
        CommonTaTerms { ta_s: 2.0 * d / C, drift: 2.0 * rr / C, variant: acc / C }
    }

    /// One-way `Delay_common(t)` at `dt = t - t_epoch` seconds.
    pub fn delay_common(&self, dt: f64) -> f64 {
        self.ta_s / 2.0 + self.drift / 2.0 * dt + self.variant / 2.0 * dt * dt
    }
}

/// `TA-Info-r17` (ta-Common, ta-CommonDrift, ta-CommonDriftVariant) as the integers of the IE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaInfo {
    /// 0..66,485,757 x 4.072e-3 us.
    pub ta_common: u32,
    /// -257,303..257,303 x 0.2e-3 us/s.
    pub drift: i32,
    /// 0..28,949 x 0.2e-4 us/s^2.
    pub variant: u32,
}

impl TaInfo {
    /// Quantise with the IE steps. `ta_common` and `drift` out of range are errors (the gateway must sit above
    /// 10.044 deg elevation for GEO, docs/ntn.md 5.1); the unsigned `variant` clamps negative values to 0.
    pub fn encode(t: &CommonTaTerms) -> Result<TaInfo, IeError> {
        let ta = round(t.ta_s / STEP_TA_COMMON_S);
        if !(0.0..=TA_COMMON_MAX as f64).contains(&ta) {
            return Err(IeError::OutOfRange("ta-Common"));
        }
        let dr = round(t.drift / STEP_TA_DRIFT_S_PER_S);
        if fabs(dr) > TA_DRIFT_MAX as f64 {
            return Err(IeError::OutOfRange("ta-CommonDrift"));
        }
        let va = round(t.variant / STEP_TA_VARIANT_S_PER_S2);
        if va > TA_VARIANT_MAX as f64 {
            return Err(IeError::OutOfRange("ta-CommonDriftVariant"));
        }
        Ok(TaInfo { ta_common: ta as u32, drift: dr as i32, variant: if va < 0.0 { 0 } else { va as u32 } })
    }

    /// Decode to physical terms.
    pub fn terms(&self) -> CommonTaTerms {
        CommonTaTerms {
            ta_s: self.ta_common as f64 * STEP_TA_COMMON_S,
            drift: self.drift as f64 * STEP_TA_DRIFT_S_PER_S,
            variant: self.variant as f64 * STEP_TA_VARIANT_S_PER_S2,
        }
    }

    /// `Delay_common(t)`, the one-way delay the UE derives (TS 38.213 4.2), at `dt = t - t_epoch` seconds.
    pub fn delay_common(&self, dt: f64) -> f64 {
        self.terms().delay_common(dt)
    }
}

/// UE uplink timing advance split into its terms (seconds). `n_ta_offset_s` is the `N_TA,offset` of the cell: the
/// FDD default lives in TS 38.133 (not read, Q-NTN9), so the caller passes it explicitly.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct UplinkTiming {
    pub n_ta_s: f64,
    pub n_ta_offset_s: f64,
    /// `N_TA,adj^common` = two-way delay satellite to reference point.
    pub adj_common_s: f64,
    /// `N_TA,adj^UE` = service-link round trip computed from the UE position and the ephemeris.
    pub adj_ue_s: f64,
}

impl UplinkTiming {
    /// `T_TA` in seconds.
    pub fn t_ta_s(&self) -> f64 {
        self.n_ta_s + self.n_ta_offset_s + self.adj_common_s + self.adj_ue_s
    }

    /// Build from the geometry: the UE term is `2 |sat - ue| / c`, the common term `2 Delay_common(dt)`.
    pub fn from_geometry(sat_r: V3, ue_ecef: V3, ta_info: &TaInfo, dt_since_epoch: f64, n_ta_s: f64, n_ta_offset_s: f64) -> UplinkTiming {
        UplinkTiming {
            n_ta_s,
            n_ta_offset_s,
            adj_common_s: 2.0 * ta_info.delay_common(dt_since_epoch),
            adj_ue_s: 2.0 * (sat_r - ue_ecef).norm() / C,
        }
    }
}

/// Seconds to samples at `fs` Hz, rounded to nearest (DESIGN, see the module note).
pub fn seconds_to_samples(t_s: f64, fs_hz: f64) -> i64 {
    round(t_s * fs_hz) as i64
}

/// `cellSpecificKoffset` in 15 kHz slots (1 ms): `ceil(RTT_max in ms)` (D-N5: gNB reference point, `kmac` absent, so
/// the offset must cover the whole UE-gNB round trip incl. the beam differential). Errors outside 1..1023.
pub fn cell_specific_koffset(rtt_max_s: f64) -> Result<u32, IeError> {
    // 1e-9 ms guard so an exact multiple of 1 ms does not round up on a last-bit difference
    let k = ceil(rtt_max_s * 1e3 - 1e-9);
    if k < 1.0 || k > K_OFFSET_MAX as f64 {
        return Err(IeError::OutOfRange("cellSpecificKoffset"));
    }
    Ok(k as u32)
}

/// `kmac` for an uplink reference point at the satellite (DL/UL not frame-aligned at the gNB): the feeder-link round
/// trip in 15 kHz slots. D-N5 puts the reference point at the gNB, where `kmac` is absent (= 0); this helper exists
/// for the alternative.
pub fn k_mac(feeder_rtt_s: f64) -> Result<u32, IeError> {
    let k = ceil(feeder_rtt_s * 1e3 - 1e-9);
    if k < 1.0 || k > K_MAC_MAX as f64 {
        return Err(IeError::OutOfRange("kmac"));
    }
    Ok(k as u32)
}

/// Causality condition of docs/ntn.md 5.2: a slot-FIFO simulator is causal iff `K_offset >= RTT` (ms), the same
/// relation that lets the UE schedule uplink after the grant arrives.
pub fn koffset_covers_rtt(k_offset_slots: u32, rtt_s: f64) -> bool {
    (k_offset_slots as f64) * 1e-3 >= rtt_s - 1e-12
}

/// Smallest gateway elevation (deg, spherical Earth of radius `r_earth`, circular orbit `r_orbit`) for which the
/// feeder round trip fits `ta-Common` (bisection on the slant-range formula).
pub fn min_gateway_elevation_for_ta_common(r_earth: f64, r_orbit: f64) -> f64 {
    let limit = TA_COMMON_MAX as f64 * STEP_TA_COMMON_S;
    let (mut lo, mut hi) = (0.0f64, 90.0f64);
    for _ in 0..80 {
        let mid = 0.5 * (lo + hi);
        if 2.0 * crate::link::slant_range_flat(mid, r_earth, r_orbit) / C > limit {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    hi
}
