//! UE-side recomputation of the serving-satellite link (what the modem firmware runs): propagate the broadcast
//! ephemeris to the current time, derive the service-link delay and Doppler for the UE's own position.
//!
//! The firmware core has no FPU: one [`UeSolution`] costs on the order of a hundred `f64` library calls, so it is
//! recomputed at most at [`MAX_RECOMPUTE_HZ`] and cached ([`RateLimited`], docs/ntn.md 7.1).

use crate::consts::*;
use crate::earth::Site;
use crate::ie::EphemerisInfo;
use crate::link::Link;
use crate::orbit::Elements;
use crate::ta::TaInfo;

/// Recomputation rate limit for TA/Doppler pre-compensation (docs/ntn.md 7.1: <= 10 Hz).
pub const MAX_RECOMPUTE_HZ: f64 = 10.0;

/// A serving satellite as the UE knows it from SIB19: ephemeris + common TA at the epoch time `t_epoch_s`
/// (seconds on the UE's time base, e.g. seconds since the simulation epoch).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ServingSatellite {
    pub t_epoch_s: f64,
    pub elements: Elements,
    pub ta_info: TaInfo,
}

impl ServingSatellite {
    /// Build from the SIB19 integers. The element epoch is `t_epoch_s`: the ephemeris is the satellite state at
    /// that instant (TS 38.101-5 Table G.4.1 NOTE 2), so propagation time is `t - t_epoch_s`.
    pub fn from_sib19(t_epoch_s: f64, eph: &EphemerisInfo, ta_info: TaInfo) -> ServingSatellite {
        ServingSatellite { t_epoch_s, elements: eph.elements(), ta_info }
    }
}

/// Result of one recomputation at time `t`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UeSolution {
    pub t_s: f64,
    pub link: Link,
    /// `N_TA,adj^UE`: service-link round trip, s.
    pub service_rtt_s: f64,
    /// `N_TA,adj^common`: `2 Delay_common(t)`, s.
    pub common_rtt_s: f64,
    /// Doppler of the downlink at `fc_dl_hz` as seen by the UE, Hz.
    pub doppler_dl_hz: f64,
    /// Offset the UE adds to its uplink carrier (`fc_ul_hz`) so the satellite receives it on frequency, Hz.
    pub doppler_ul_precomp_hz: f64,
}

impl ServingSatellite {
    pub fn solve(&self, t_s: f64, ue: &Site, fc_dl_hz: f64, fc_ul_hz: f64) -> UeSolution {
        let dt = t_s - self.t_epoch_s;
        let st = self.elements.state_ecef(dt);
        let link = Link::new(st.r, st.v, ue.ecef);
        UeSolution {
            t_s,
            link,
            service_rtt_s: 2.0 * link.range / C,
            common_rtt_s: 2.0 * self.ta_info.delay_common(dt),
            doppler_dl_hz: link.doppler_hz(fc_dl_hz),
            // the satellite would receive the uplink shifted by `doppler_hz(fc_ul)`; the UE transmits offset by the opposite
            doppler_ul_precomp_hz: -link.doppler_hz(fc_ul_hz),
        }
    }
}

/// Caches the last [`UeSolution`] and recomputes only when at least `1 / MAX_RECOMPUTE_HZ` seconds have passed.
#[derive(Clone, Copy, Debug, Default)]
pub struct RateLimited {
    last: Option<UeSolution>,
    pub recomputes: u32,
}

impl RateLimited {
    pub fn get(&mut self, sat: &ServingSatellite, t_s: f64, ue: &Site, fc_dl_hz: f64, fc_ul_hz: f64) -> UeSolution {
        if let Some(l) = self.last {
            if t_s >= l.t_s && t_s - l.t_s < 1.0 / MAX_RECOMPUTE_HZ {
                return l;
            }
        }
        let s = sat.solve(t_s, ue, fc_dl_hz, fc_ul_hz);
        self.recomputes += 1;
        self.last = Some(s);
        s
    }
}
