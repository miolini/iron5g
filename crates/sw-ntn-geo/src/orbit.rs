//! Keplerian orbit propagation by the TS 38.101-5 Annex G.2.1 Newton-Raphson method (ECI propagation, ECEF output).
//!
//! Conventions (G.2.1.1): the ECI x axis coincides with the ECEF x axis at the epoch `t = 0`; ECEF = ECI rotated
//! by `-w_E t` about z. Orbital elements are in the ECI frame. RK4 (G.2.2, for LEO with perturbations) is not
//! implemented (WP-NTN21).

use crate::consts::*;
use crate::math::*;
use crate::vec3::V3;

/// Position and velocity.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct State {
    pub r: V3,
    pub v: V3,
}

/// Classical orbital elements (a in m, angles in rad). `raan` is the "longitude of ascending node" of TS 38.331.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Elements {
    pub a: f64,
    pub e: f64,
    pub inc: f64,
    pub raan: f64,
    pub argp: f64,
    pub m0: f64,
}

/// Kepler's equation `E - e sin E = M` by Newton-Raphson from `E0 = M` (G.2.1.1 step 2-2), iterated to full precision
/// (at most 64 iterations; eccentric orbits start at pi).
pub fn solve_kepler(m: f64, e: f64) -> f64 {
    let m = wrap_2pi(m);
    let mut ea = if e < 0.8 { m } else { PI };
    for _ in 0..64 {
        let d = (ea - e * sin(ea) - m) / (1.0 - e * cos(ea));
        ea -= d;
        if fabs(d) < 1e-15 {
            break;
        }
    }
    ea
}

fn rz(a: f64, v: V3) -> V3 {
    let (c, s) = (cos(a), sin(a));
    V3::new(c * v.x - s * v.y, s * v.x + c * v.y, v.z)
}

fn rx(a: f64, v: V3) -> V3 {
    let (c, s) = (cos(a), sin(a));
    V3::new(v.x, c * v.y - s * v.z, s * v.y + c * v.z)
}

impl Elements {
    pub fn new(a: f64, e: f64, inc: f64, raan: f64, argp: f64, m0: f64) -> Elements {
        Elements { a, e, inc, raan, argp, m0 }
    }

    /// Satellite whose sub-satellite longitude at the epoch is `lon_deg`: `raan = lon - atan2(cos i sin u, cos u)`,
    /// `u = argp + nu` (so any inclination, eccentricity and phase keep the requested longitude at `t = 0`).
    pub fn with_subsatellite_longitude(a: f64, e: f64, inc_deg: f64, argp_deg: f64, m0_deg: f64, lon_deg: f64) -> Elements {
        let (inc, argp, m0) = (to_rad(inc_deg), to_rad(argp_deg), to_rad(m0_deg));
        let ea = solve_kepler(m0, e);
        let nu = 2.0 * atan2(sqrt(1.0 + e) * sin(ea / 2.0), sqrt(1.0 - e) * cos(ea / 2.0));
        let u = argp + nu;
        let raan = wrap_2pi(to_rad(lon_deg) - atan2(cos(inc) * sin(u), cos(u)));
        Elements { a, e, inc, raan, argp, m0 }
    }

    /// Geostationary (`inc_deg = 0`) or inclined geosynchronous satellite at sub-satellite longitude `lon_deg`
    /// (radius [`GEO_SMA_M`], circular).
    pub fn geo(lon_deg: f64, inc_deg: f64) -> Elements {
        Elements::with_subsatellite_longitude(GEO_SMA_M, 0.0, inc_deg, 0.0, 0.0, lon_deg)
    }

    /// Circular equatorial orbit at an arbitrary altitude above the WGS-84 equatorial radius (e.g. 38,000 km: not
    /// Earth-fixed, drifts relative to the ground), sub-satellite longitude `lon_deg` at the epoch.
    pub fn circular_equatorial(altitude_m: f64, lon_deg: f64) -> Elements {
        Elements::with_subsatellite_longitude(WGS84_A + altitude_m, 0.0, 0.0, 0.0, 0.0, lon_deg)
    }

    /// Orbital period 2 pi sqrt(a^3 / mu), s.
    pub fn period_s(&self) -> f64 {
        TWO_PI * sqrt(self.a * self.a * self.a / MU)
    }

    /// Mean motion, rad/s.
    pub fn mean_motion(&self) -> f64 {
        sqrt(MU / (self.a * self.a * self.a))
    }

    /// Basic sanity of the element set (finite, 0 <= e < 1, a > 0).
    pub fn is_valid(&self) -> bool {
        self.a.is_finite() && self.a > 0.0 && self.e >= 0.0 && self.e < 1.0 && self.inc.is_finite() && self.raan.is_finite()
            && self.argp.is_finite() && self.m0.is_finite()
    }

    /// G.2.1.1 steps 2-1..2-4: ECI position and velocity at `t` seconds after the epoch.
    pub fn state_eci(&self, t: f64) -> State {
        let mt = self.m0 + self.mean_motion() * t;
        let ea = solve_kepler(mt, self.e);
        let nu = 2.0 * atan2(sqrt(1.0 + self.e) * sin(ea / 2.0), sqrt(1.0 - self.e) * cos(ea / 2.0));
        let r = self.a * (1.0 - self.e * cos(ea));
        let (cn, sn) = (cos(nu), sin(nu));
        let pos_pqw = V3::new(r * cn, r * sn, 0.0);
        let k = sqrt(MU / (self.a * (1.0 - self.e * self.e)));
        let vel_pqw = V3::new(-k * sn, k * (self.e + cn), 0.0);
        let to_eci = |p: V3| rz(self.raan, rx(self.inc, rz(self.argp, p)));
        State { r: to_eci(pos_pqw), v: to_eci(vel_pqw) }
    }

    /// ECEF state at `t` seconds after the epoch (G.2.1.1 last step: rotate by `-w_E t`, subtract `w_E z x r`).
    pub fn state_ecef(&self, t: f64) -> State {
        let s = self.state_eci(t);
        let th = W_E * t;
        let r = rz(-th, s.r);
        let v = rz(-th, s.v) - V3::new(0.0, 0.0, W_E).cross(r);
        State { r, v }
    }

    /// ECEF acceleration (m/s^2) of the same trajectory: `R a_eci - 2 w x v_ecef - w x (w x r_ecef)`, with the
    /// two-body `a_eci = -mu r / |r|^3`. Feeds the `ta-CommonDriftVariant` term.
    pub fn accel_ecef(&self, t: f64) -> V3 {
        let s = self.state_eci(t);
        let rn = s.r.norm();
        let a_eci = s.r * (-MU / (rn * rn * rn));
        let th = W_E * t;
        let w = V3::new(0.0, 0.0, W_E);
        let e = self.state_ecef(t);
        rz(-th, a_eci) - w.cross(e.v) * 2.0 - w.cross(w.cross(e.r))
    }

    /// G.2.1.1 step 1: orbital elements from an ECEF state vector at `t = 0` (the ECI x axis equals the ECEF x axis).
    pub fn from_state_ecef(r: V3, v_ecef: V3) -> Elements {
        let v = V3::new(v_ecef.x - W_E * r.y, v_ecef.y + W_E * r.x, v_ecef.z);
        let (rn, vn) = (r.norm(), v.norm());
        let h = r.cross(v);
        let hn = h.norm();
        let ev = v.cross(h) * (1.0 / MU) - r * (1.0 / rn);
        let e = ev.norm();
        let a = hn * hn / (MU * (1.0 - e * e));
        let _ = vn;
        let inc = acos(h.z / hn);
        let node = V3::new(-h.y, h.x, 0.0);
        let nn = node.norm();
        let (nhat, raan) = if nn > 1e-9 * hn { (node * (1.0 / nn), wrap_2pi(atan2(node.y, node.x))) } else { (V3::new(1.0, 0.0, 0.0), 0.0) };
        let what = h.cross(nhat) * (1.0 / hn);
        let (pdir, argp) = if e > 1e-12 { (ev * (1.0 / e), wrap_2pi(atan2(ev.dot(what), ev.dot(nhat)))) } else { (nhat, 0.0) };
        let qdir = h.cross(pdir) * (1.0 / hn);
        let nu = atan2(r.dot(qdir), r.dot(pdir));
        let ea = 2.0 * atan2(sqrt(1.0 - e) * sin(nu / 2.0), sqrt(1.0 + e) * cos(nu / 2.0));
        Elements { a, e, inc, raan, argp, m0: wrap_2pi(ea - e * sin(ea)) }
    }
}
