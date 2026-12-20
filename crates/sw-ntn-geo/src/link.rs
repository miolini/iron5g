//! Delay, Doppler, elevation (TS 38.101-5 G.3.2, G.3.3) and footprint differential delay.

use crate::consts::*;
use crate::earth::{Earth, Geodetic, Site};
use crate::math::*;
use crate::vec3::V3;

/// Range, range rate, one-way delays and Doppler between a satellite and a fixed Earth point.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Link {
    /// |rho|, m.
    pub range: f64,
    /// rho . v_ecef / |rho|, m/s (positive = receding).
    pub range_rate: f64,
    /// range / c, s (the figure the docs call "one-way delay").
    pub delay_oneway: f64,
    /// Downlink delay with the receiver-movement term of G.3.2: (|rho|/c) / (1 + v_eci . rho_hat / c).
    pub delay_dl: f64,
    /// Uplink delay: (|rho|/c) / (1 - v_eci . rho_hat / c).
    pub delay_ul: f64,
}

impl Link {
    /// G.3.2 with `rho = sat - point` (ECEF) and the satellite ECEF velocity.
    pub fn new(sat_r: V3, sat_v: V3, point: V3) -> Link {
        let rho = sat_r - point;
        let d = rho.norm();
        let rr = rho.dot(sat_v) / d;
        // v_eci = v_ecef + [0 0 w_E] x r_ecef = (vx - w y, vy + w x, vz)
        let v_eci = V3::new(sat_v.x - W_E * sat_r.y, sat_v.y + W_E * sat_r.x, sat_v.z);
        let k = v_eci.dot(rho * (1.0 / d)) / C;
        let one = d / C;
        Link { range: d, range_rate: rr, delay_oneway: one, delay_dl: one / (1.0 + k), delay_ul: one / (1.0 - k) }
    }

    /// Doppler shift at carrier `fc_hz`: `-RangeRate * fc / c`.
    pub fn doppler_hz(&self, fc_hz: f64) -> f64 {
        -self.range_rate * fc_hz / C
    }

    pub fn doppler_ppm(&self) -> f64 {
        -self.range_rate / C * 1e6
    }
}

/// Elevation, azimuth and range of a satellite as seen from a [`Site`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Look {
    pub elevation_deg: f64,
    /// 0..360 deg clockwise from north.
    pub azimuth_deg: f64,
    pub range: f64,
}

impl Look {
    pub fn new(site: &Site, sat_r: V3) -> Look {
        let rho = sat_r - site.ecef;
        let d = rho.norm();
        let el = to_deg(asin(rho.dot(site.up) / d));
        let mut az = to_deg(atan2(rho.dot(site.east), rho.dot(site.north)));
        if az < 0.0 {
            az += 360.0;
        }
        Look { elevation_deg: el, azimuth_deg: az, range: d }
    }
}

/// docs/ntn.md 2.1: slant range for elevation E, `sqrt(r^2 - (R cos E)^2) - R sin E` (spherical Earth of radius
/// `r_earth`, circular orbit of radius `r_orbit`).
pub fn slant_range_flat(elev_deg: f64, r_earth: f64, r_orbit: f64) -> f64 {
    let e = to_rad(elev_deg);
    let c = r_earth * cos(e);
    sqrt(r_orbit * r_orbit - c * c) - r_earth * sin(e)
}

/// Minimum and maximum satellite range (m) over the ground circle of diameter `diameter_m` around `center`
/// (including the centre point itself), sampled at `samples` points of the great circle on the local-radius sphere.
pub fn footprint_range_extent(earth: Earth, sat_r: V3, center: Geodetic, diameter_m: f64, samples: u32) -> (f64, f64) {
    let (la, lo) = (to_rad(center.lat_deg), to_rad(center.lon_deg));
    let ang = diameter_m / 2.0 / earth.local_radius(la);
    let (sa, ca, sl, cl) = (sin(ang), cos(ang), sin(la), cos(la));
    let dc = (sat_r - earth.to_ecef(center)).norm();
    let (mut dmin, mut dmax) = (dc, dc);
    let n = samples.max(8);
    for k in 0..n {
        let br = TWO_PI * (k as f64) / (n as f64);
        let la2 = asin(sl * ca + cl * sa * cos(br));
        let lo2 = lo + atan2(sin(br) * sa * cl, ca - sl * sin(la2));
        let p = earth.to_ecef(Geodetic::new(to_deg(la2), to_deg(lo2), 0.0));
        let d = (sat_r - p).norm();
        if d < dmin {
            dmin = d;
        }
        if d > dmax {
            dmax = d;
        }
    }
    (dmin, dmax)
}

/// Differential one-way delay (max - min, s) over the footprint ring (see [`footprint_range_extent`]; the ring
/// alone, as the table of docs/ntn.md 2.1 defines it: the centre never sets an extreme on a ring that is symmetric).
pub fn footprint_differential_delay(earth: Earth, sat_r: V3, center: Geodetic, diameter_m: f64, samples: u32) -> f64 {
    let (dmin, dmax) = footprint_range_extent(earth, sat_r, center, diameter_m, samples);
    (dmax - dmin) / C
}
