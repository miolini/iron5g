//! Float helpers over the pure-Rust `libm` crate (no hardware intrinsics: identical bits everywhere).

pub use libm::{atan2, ceil, cos, fabs, floor, round, sin, sqrt};

use crate::consts::TWO_PI;

/// Wrap an angle into [0, 2 pi).
pub fn wrap_2pi(x: f64) -> f64 {
    let mut r = x - TWO_PI * floor(x / TWO_PI);
    if r >= TWO_PI {
        r -= TWO_PI;
    }
    if r < 0.0 {
        r = 0.0;
    }
    r
}

pub fn asin(x: f64) -> f64 {
    libm::asin(x.clamp(-1.0, 1.0))
}

pub fn acos(x: f64) -> f64 {
    libm::acos(x.clamp(-1.0, 1.0))
}

pub fn to_rad(deg: f64) -> f64 {
    deg * (core::f64::consts::PI / 180.0)
}

pub fn to_deg(rad: f64) -> f64 {
    rad * (180.0 / core::f64::consts::PI)
}
