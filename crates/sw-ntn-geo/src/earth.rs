//! Earth models: WGS-84 (TS 38.101-5 G.3.1) and spheres (TR 38.821 R_E = 6371 km, and the WGS-84 equatorial
//! radius as a sphere, which is what the tables of docs/ntn.md 2.1/2.2 use).

use crate::consts::*;
use crate::math::*;
use crate::vec3::V3;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Earth {
    Wgs84,
    /// Geodetic = geocentric on a sphere of this radius (m).
    Sphere(f64),
}

impl Earth {
    pub const SPHERE_TR38821: Earth = Earth::Sphere(R_TR38821);
    pub const SPHERE_EQUATORIAL: Earth = Earth::Sphere(WGS84_A);

    /// Radius of curvature in the prime vertical (WGS-84) or the sphere radius.
    pub fn local_radius(&self, lat_rad: f64) -> f64 {
        match *self {
            Earth::Wgs84 => {
                let s = sin(lat_rad);
                WGS84_A / sqrt(1.0 - WGS84_E2 * s * s)
            }
            Earth::Sphere(r) => r,
        }
    }

    /// G.3.1 geodetic -> ECEF.
    pub fn to_ecef(&self, g: Geodetic) -> V3 {
        let (la, lo) = (to_rad(g.lat_deg), to_rad(g.lon_deg));
        let n = self.local_radius(la);
        let k = match *self {
            Earth::Wgs84 => 1.0 - WGS84_E2,
            Earth::Sphere(_) => 1.0,
        };
        V3::new((n + g.alt_m) * cos(la) * cos(lo), (n + g.alt_m) * cos(la) * sin(lo), (n * k + g.alt_m) * sin(la))
    }

    /// ECEF -> geodetic (iterative for WGS-84, accurate to well below a millimetre).
    pub fn to_geodetic(&self, p: V3) -> Geodetic {
        let lon = atan2(p.y, p.x);
        let q = sqrt(p.x * p.x + p.y * p.y);
        match *self {
            Earth::Sphere(r) => {
                let rho = p.norm();
                Geodetic { lat_deg: to_deg(atan2(p.z, q)), lon_deg: to_deg(lon), alt_m: rho - r }
            }
            Earth::Wgs84 => {
                let mut lat = atan2(p.z, q * (1.0 - WGS84_E2));
                let mut alt = 0.0;
                for _ in 0..8 {
                    let n = self.local_radius(lat);
                    alt = if fabs(lat) < 1.4 { q / cos(lat) - n } else { p.z / sin(lat) - n * (1.0 - WGS84_E2) };
                    lat = atan2(p.z, q * (1.0 - WGS84_E2 * n / (n + alt)));
                }
                Geodetic { lat_deg: to_deg(lat), lon_deg: to_deg(lon), alt_m: alt }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Geodetic {
    pub lat_deg: f64,
    pub lon_deg: f64,
    pub alt_m: f64,
}

impl Geodetic {
    pub const fn new(lat_deg: f64, lon_deg: f64, alt_m: f64) -> Geodetic {
        Geodetic { lat_deg, lon_deg, alt_m }
    }
}

/// East, north and up unit vectors at a geodetic position (G.3.3).
pub fn enu_basis(lat_deg: f64, lon_deg: f64) -> (V3, V3, V3) {
    let (la, lo) = (to_rad(lat_deg), to_rad(lon_deg));
    let (sla, cla, slo, clo) = (sin(la), cos(la), sin(lo), cos(lo));
    (V3::new(-slo, clo, 0.0), V3::new(-sla * clo, -sla * slo, cla), V3::new(cla * clo, cla * slo, sla))
}

/// A fixed point on the Earth (UE, gateway, beam centre) with its ECEF position and local frame.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Site {
    pub geo: Geodetic,
    pub ecef: V3,
    pub east: V3,
    pub north: V3,
    pub up: V3,
}

impl Site {
    pub fn new(earth: Earth, geo: Geodetic) -> Site {
        let (east, north, up) = enu_basis(geo.lat_deg, geo.lon_deg);
        Site { geo, ecef: earth.to_ecef(geo), east, north, up }
    }
}
