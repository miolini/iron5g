//! SIB19 `EphemerisInfo-r17` quantisation (TS 38.331 6.3.2): exact step sizes and ranges, both formats.
//! This is the numeric layer; the ASN.1 PER codec is WP-NTN02 (`sw-nr/src/rrc/ntn.rs`).

use crate::consts::*;
use crate::math::*;
use crate::orbit::{Elements, State};
use crate::vec3::V3;

pub use crate::ta::TaInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IeError {
    /// The value does not fit the IE range (field name).
    OutOfRange(&'static str),
}

impl core::fmt::Display for IeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            IeError::OutOfRange(n) => write!(f, "{n} is outside the range of its information element"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for IeError {}

pub const POSITION_MIN: i64 = -33_554_432;
pub const POSITION_MAX: i64 = 33_554_431;
pub const VELOCITY_MIN: i64 = -131_072;
pub const VELOCITY_MAX: i64 = 131_071;
pub const SEMI_MAJOR_AXIS_MAX: u64 = 8_589_934_591;
pub const ECCENTRICITY_MAX: u32 = 1_048_575;
pub const ANGLE_MAX: u32 = 268_435_455;
pub const INCLINATION_MIN: i64 = -67_108_864;
pub const INCLINATION_MAX: i64 = 67_108_863;

/// `positionVelocity-r17` fields (ECEF).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PositionVelocity {
    pub x: i32,
    pub y: i32,
    pub z: i32,
    pub vx: i32,
    pub vy: i32,
    pub vz: i32,
}

/// `orbital-r17` fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Orbital {
    pub semi_major_axis: u64,
    pub eccentricity: u32,
    pub periapsis: u32,
    pub longitude: u32,
    pub inclination: i32,
    pub mean_anomaly: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EphemerisInfo {
    PositionVelocity(PositionVelocity),
    Orbital(Orbital),
}

fn q(v: f64, step: f64, lo: i64, hi: i64, name: &'static str) -> Result<i64, IeError> {
    let n = round(v / step);
    if !n.is_finite() || n < lo as f64 || n > hi as f64 {
        return Err(IeError::OutOfRange(name));
    }
    Ok(n as i64)
}

impl PositionVelocity {
    pub fn encode(s: &State) -> Result<PositionVelocity, IeError> {
        Ok(PositionVelocity {
            x: q(s.r.x, STEP_POSITION_M, POSITION_MIN, POSITION_MAX, "positionX")? as i32,
            y: q(s.r.y, STEP_POSITION_M, POSITION_MIN, POSITION_MAX, "positionY")? as i32,
            z: q(s.r.z, STEP_POSITION_M, POSITION_MIN, POSITION_MAX, "positionZ")? as i32,
            vx: q(s.v.x, STEP_VELOCITY_MPS, VELOCITY_MIN, VELOCITY_MAX, "velocityVX")? as i32,
            vy: q(s.v.y, STEP_VELOCITY_MPS, VELOCITY_MIN, VELOCITY_MAX, "velocityVY")? as i32,
            vz: q(s.v.z, STEP_VELOCITY_MPS, VELOCITY_MIN, VELOCITY_MAX, "velocityVZ")? as i32,
        })
    }

    /// ECEF position (m) and velocity (m/s).
    pub fn decode(&self) -> State {
        State {
            r: V3::new(self.x as f64 * STEP_POSITION_M, self.y as f64 * STEP_POSITION_M, self.z as f64 * STEP_POSITION_M),
            v: V3::new(self.vx as f64 * STEP_VELOCITY_MPS, self.vy as f64 * STEP_VELOCITY_MPS, self.vz as f64 * STEP_VELOCITY_MPS),
        }
    }
}

impl Orbital {
    pub fn encode(el: &Elements) -> Result<Orbital, IeError> {
        let sma = round((el.a - SEMI_MAJOR_AXIS_BASE_M) / STEP_SEMI_MAJOR_AXIS_M);
        if !(0.0..=SEMI_MAJOR_AXIS_MAX as f64).contains(&sma) {
            return Err(IeError::OutOfRange("semiMajorAxis"));
        }
        let ecc = q(el.e, STEP_ECCENTRICITY, 0, ECCENTRICITY_MAX as i64, "eccentricity")?;
        let ang = |v: f64, name| q(wrap_2pi(v), STEP_ANGLE_RAD, 0, ANGLE_MAX as i64, name);
        // inclination: 0..pi/2 positive, larger values as a negative field + pi (TS 38.331)
        let mut inc = round(el.inc / STEP_ANGLE_RAD);
        if inc > INCLINATION_MAX as f64 {
            inc = round((el.inc - PI) / STEP_ANGLE_RAD);
        }
        if inc < INCLINATION_MIN as f64 || inc > INCLINATION_MAX as f64 {
            return Err(IeError::OutOfRange("inclination"));
        }
        Ok(Orbital {
            semi_major_axis: sma as u64,
            eccentricity: ecc as u32,
            periapsis: ang(el.argp, "periapsis")? as u32,
            longitude: ang(el.raan, "longitude")? as u32,
            inclination: inc as i32,
            mean_anomaly: ang(el.m0, "meanAnomaly")? as u32,
        })
    }

    pub fn decode(&self) -> Elements {
        let inc = if self.inclination >= 0 { self.inclination as f64 * STEP_ANGLE_RAD } else { self.inclination as f64 * STEP_ANGLE_RAD + PI };
        Elements {
            a: SEMI_MAJOR_AXIS_BASE_M + self.semi_major_axis as f64 * STEP_SEMI_MAJOR_AXIS_M,
            e: self.eccentricity as f64 * STEP_ECCENTRICITY,
            inc,
            raan: self.longitude as f64 * STEP_ANGLE_RAD,
            argp: self.periapsis as f64 * STEP_ANGLE_RAD,
            m0: self.mean_anomaly as f64 * STEP_ANGLE_RAD,
        }
    }
}

impl EphemerisInfo {
    /// Orbital elements the UE propagates (state vectors are converted by G.2.1.1 step 1).
    pub fn elements(&self) -> Elements {
        match self {
            EphemerisInfo::Orbital(o) => o.decode(),
            EphemerisInfo::PositionVelocity(p) => {
                let s = p.decode();
                Elements::from_state_ecef(s.r, s.v)
            }
        }
    }
}
