//! LEO constellation, a moving terminal (aircraft) and the exact one-way link between them (docs/ntn.md 10 "LEO",
//! scenario `LEO-AIRCRAFT`).
//!
//! * [`Walker`]: Walker-delta constellation `i: T/P/F` of circular orbits (all MODEL parameters of a scenario).
//! * [`GreatCircleTrack`]: a terminal flying a great circle at constant speed and altitude; ECEF position and velocity at
//!   any time (velocity by a central difference of the position, error below 1e-6 m/s for the step used).
//! * [`isa_speed_of_sound`]: speed of sound of the ICAO / ISO 2533 standard atmosphere, to turn a Mach number into m/s.
//! * [`OneWay`]: one transmission between a transmitter and a receiver, solved in the ECI frame with the light time
//!   (emission at `t_rx - tau`, `tau = |r_rx(t_rx) - r_tx(t_rx - tau)| / c`, fixed-point iteration), the special-relativistic
//!   Doppler of a moving transmitter and receiver and the first-order gravitational frequency shift. The first-order
//!   value `-range_rate fc / c` (TS 38.101-5 G.3.3) is reported next to it.
//!
//! Time `t` is seconds after the scenario epoch, at which the ECI and ECEF frames coincide (as in [`Elements`]).

use crate::consts::*;
use crate::earth::{Earth, Geodetic};
use crate::math::*;
use crate::orbit::Elements;
use crate::vec3::V3;

/// Walker-delta constellation `i: T/P/F` (T satellites, P equally spaced planes, phasing F) of circular orbits at
/// `altitude_m` above the WGS-84 equatorial radius.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Walker {
    pub total: u32,
    pub planes: u32,
    pub phasing: u32,
    pub inclination_deg: f64,
    pub altitude_m: f64,
}

impl Walker {
    pub fn satellites_per_plane(&self) -> u32 {
        self.total / self.planes
    }

    /// Orbital elements of satellite `idx` (0 .. total): plane `idx / S`, slot `idx % S`; RAAN `2 pi p / P`, mean anomaly at
    /// the epoch `2 pi s / S + 2 pi F p / T`.
    pub fn elements(&self, idx: u32) -> Elements {
        let s_per = self.satellites_per_plane().max(1);
        let (p, s) = (idx / s_per, idx % s_per);
        let raan = TWO_PI * f64::from(p) / f64::from(self.planes);
        let m0 = TWO_PI * f64::from(s) / f64::from(s_per) + TWO_PI * f64::from(self.phasing) * f64::from(p) / f64::from(self.total);
        Elements::new(WGS84_A + self.altitude_m, 0.0, to_rad(self.inclination_deg), raan, 0.0, wrap_2pi(m0))
    }
}

/// Elevation (deg) of `sat` (ECEF) seen from `point` (ECEF): angle above the plane normal to the geocentric radius of the
/// point (spherical local vertical; within 0.2 deg of the geodetic vertical).
pub fn elevation_deg(sat: V3, point: V3) -> f64 {
    let d = sat - point;
    to_deg(asin(d.dot(point) / (d.norm() * point.norm())))
}

/// Up to `max` satellites of `w` at or above `mask_deg` elevation from `point` at time `t`, highest first: (index, elevation).
/// The constellation is scanned in full (T orbit propagations).
pub fn tracked(w: &Walker, t: f64, point: V3, mask_deg: f64, out: &mut [(u32, f64)]) -> usize {
    let mut n = 0;
    for i in 0..w.total {
        let el = elevation_deg(w.elements(i).state_ecef(t).r, point);
        if el < mask_deg {
            continue;
        }
        // insertion into the sorted (descending) prefix, dropping the lowest when full
        let mut k = n.min(out.len());
        if k == out.len() && (k == 0 || out[k - 1].1 >= el) {
            continue;
        }
        if k == out.len() {
            k -= 1;
        } else {
            n += 1;
        }
        while k > 0 && out[k - 1].1 < el {
            out[k] = out[k - 1];
            k -= 1;
        }
        out[k] = (i, el);
    }
    n.min(out.len())
}

/// Number of satellites of `w` at or above `mask_deg` from `point` at `t` (no cap).
pub fn visible_count(w: &Walker, t: f64, point: V3, mask_deg: f64) -> u32 {
    (0..w.total).filter(|&i| elevation_deg(w.elements(i).state_ecef(t).r, point) >= mask_deg).count() as u32
}

/// Speed of sound (m/s) in the ICAO standard atmosphere (ISO 2533) at geopotential altitude `alt_m` (0 .. 47 km: the
/// troposphere lapse -6.5 K/km to 11 km, isothermal 216.65 K to 20 km, +1 K/km to 32 km, +2.8 K/km to 47 km).
pub fn isa_speed_of_sound(alt_m: f64) -> f64 {
    let h = alt_m.clamp(0.0, 47_000.0);
    let t = if h <= 11_000.0 {
        288.15 - 0.0065 * h
    } else if h <= 20_000.0 {
        216.65
    } else if h <= 32_000.0 {
        216.65 + 0.001 * (h - 20_000.0)
    } else {
        228.65 + 0.0028 * (h - 32_000.0)
    };
    sqrt(1.4 * 287.052_87 * t)
}

/// A terminal on a great circle of the sphere of radius `WGS84_A + altitude` at constant ground speed, starting at
/// `start` with initial heading `heading_deg` (0 = north, 90 = east); positions are converted to ECEF with `earth`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GreatCircleTrack {
    pub start: Geodetic,
    pub heading_deg: f64,
    pub speed_mps: f64,
    pub earth: Earth,
}

impl GreatCircleTrack {
    /// Geodetic position at `t` seconds after the start.
    pub fn geodetic(&self, t: f64) -> Geodetic {
        let r = WGS84_A + self.start.alt_m;
        let d = self.speed_mps * t / r;
        let (la1, lo1, b) = (to_rad(self.start.lat_deg), to_rad(self.start.lon_deg), to_rad(self.heading_deg));
        let la2 = asin(sin(la1) * cos(d) + cos(la1) * sin(d) * cos(b));
        let lo2 = lo1 + atan2(sin(b) * sin(d) * cos(la1), cos(d) - sin(la1) * sin(la2));
        Geodetic { lat_deg: to_deg(la2), lon_deg: to_deg(lo2), alt_m: self.start.alt_m }
    }

    pub fn ecef(&self, t: f64) -> V3 {
        self.earth.to_ecef(self.geodetic(t))
    }

    /// ECEF velocity at `t` (central difference over 1 ms: the error of the second-order formula is
    /// `|r'''| h^2 / 6`, below 1e-9 m/s on this track).
    pub fn velocity_ecef(&self, t: f64) -> V3 {
        let h = 1e-3;
        (self.ecef(t + h) - self.ecef(t - h)) * (1.0 / (2.0 * h))
    }
}

/// ECEF position / velocity -> ECI at `t` (the frames coincide at `t = 0`; `v_eci = R (v_ecef + w x r_ecef)`).
pub fn ecef_to_eci(t: f64, r: V3, v: V3) -> (V3, V3) {
    let th = W_E * t;
    let (c, s) = (cos(th), sin(th));
    let rot = |p: V3| V3::new(c * p.x - s * p.y, s * p.x + c * p.y, p.z);
    let w = V3::new(0.0, 0.0, W_E);
    (rot(r), rot(v + w.cross(r)))
}

/// One one-way transmission solved in ECI.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OneWay {
    /// Propagation time (light time) of the signal, s.
    pub tau_s: f64,
    /// Received minus transmitted frequency, Hz (special-relativistic Doppler of both ends and gravitational shift).
    pub doppler_hz: f64,
    /// First-order Doppler `-d|r|/dt fc / c` with the instantaneous geometry at the reception time (TS 38.101-5 G.3.3), Hz.
    pub doppler_first_order_hz: f64,
    /// Gravitational part of `doppler_hz` (`(U_tx - U_rx) / c^2 fc`, U = -GM / |r|), Hz.
    pub gravity_hz: f64,
    /// Range rate at the reception time (positive = receding), m/s.
    pub range_rate_mps: f64,
}

/// Solve a transmission received at `t_rx` by a receiver at ECI `rx` (position, velocity at `t_rx`) from a transmitter whose
/// ECI state at any time is `tx(t)`, at carrier `fc_hz` (the transmitter's proper frequency).
pub fn one_way(t_rx: f64, rx: (V3, V3), tx: &dyn Fn(f64) -> (V3, V3), fc_hz: f64) -> OneWay {
    let (r_rx, v_rx) = rx;
    let mut tau = (r_rx - tx(t_rx).0).norm() / C;
    for _ in 0..4 {
        tau = (r_rx - tx(t_rx - tau).0).norm() / C;
    }
    let (r_tx, v_tx) = tx(t_rx - tau);
    // n: unit vector from the transmitter (at emission) to the receiver (at reception)
    let n = (r_rx - r_tx).unit();
    let (b_tx, b_rx) = (v_tx * (1.0 / C), v_rx * (1.0 / C));
    let g = |b: V3| 1.0 / sqrt(1.0 - b.dot(b));
    // nu_rx / nu_tx = [gamma_rx (1 - n.beta_rx)] / [gamma_tx (1 - n.beta_tx)] for proper frequencies of the two clocks
    let ratio_sr = (1.0 - n.dot(b_rx)) / (1.0 - n.dot(b_tx)) * (g(b_tx) / g(b_rx));
    let grav = (-MU / r_tx.norm() + MU / r_rx.norm()) / (C * C);
    let ratio = ratio_sr * (1.0 + grav);
    // first-order value with the instantaneous geometry at t_rx
    let (r_now, v_now) = tx(t_rx);
    let rho = r_now - r_rx;
    let rr = rho.dot(v_now - v_rx) / rho.norm();
    OneWay { tau_s: tau, doppler_hz: (ratio - 1.0) * fc_hz, doppler_first_order_hz: -rr * fc_hz / C, gravity_hz: grav * fc_hz, range_rate_mps: rr }
}

/// Downlink at `t_rx`: satellite `el` (ECI state from its elements) to a terminal at ECEF `p`, `v` (at `t_rx`).
pub fn downlink(el: &Elements, t_rx: f64, p: V3, v: V3, fc_hz: f64) -> OneWay {
    let rx = ecef_to_eci(t_rx, p, v);
    let tx = |t: f64| {
        let s = el.state_eci(t);
        (s.r, s.v)
    };
    one_way(t_rx, rx, &tx, fc_hz)
}

/// Uplink transmitted at `t_tx` by the terminal (ECEF `p`, `v` at `t_tx`, moving with constant ECEF velocity `v` over the
/// light time, which is below 10 ms) and received by satellite `el`: frequency at the satellite minus `fc_hz`.
pub fn uplink(el: &Elements, t_tx: f64, p: V3, v: V3, fc_hz: f64) -> OneWay {
    // solved as a reception at the satellite: find the arrival time t_a = t_tx + tau with tau = |r_sat(t_a) - r_ue(t_tx)| / c
    let (r_ue, v_ue) = ecef_to_eci(t_tx, p, v);
    let mut tau = (el.state_eci(t_tx).r - r_ue).norm() / C;
    for _ in 0..4 {
        tau = (el.state_eci(t_tx + tau).r - r_ue).norm() / C;
    }
    let s = el.state_eci(t_tx + tau);
    let tx = |t: f64| (r_ue + v_ue * (t - t_tx), v_ue);
    let mut o = one_way(t_tx + tau, (s.r, s.v), &tx, fc_hz);
    // report the first-order value with the geometry at the transmission time
    let s0 = el.state_eci(t_tx);
    let rho = s0.r - r_ue;
    o.range_rate_mps = rho.dot(s0.v - v_ue) / rho.norm();
    o.doppler_first_order_hz = -o.range_rate_mps * fc_hz / C;
    o
}
