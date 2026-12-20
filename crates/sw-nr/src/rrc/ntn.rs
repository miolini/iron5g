//! Typed NTN codec on top of the generic UPER engine (WP-NTN02; TS 38.331 V19.4.0 6.3.1 SIB19,
//! 6.3.2 NTN-Config / EphemerisInfo / EpochTime / TA-Info; 6.2.2 SIB1 `cellBarredNTN-r17`).
//!
//! * [`Sib19`], [`NtnConfig`], [`EphemerisInfo`] (both formats), [`EpochTime`], [`TaInfo`],
//!   [`NtnNeighCell`] with `to_v`/`from_v` onto the schema tables of [`super::ies_ntn`].
//! * Exact unit conversions: step sizes of the field descriptions, with the TS 38.101-5 Annex G.4.1
//!   published numbers as unit tests (positionX -2654549 -> -3,450,913.7 m, ...).
//! * Rel-18/19 SIB19 additions (`movingReferenceLocation`, `ntn-CovEnh`, `satSwitchWithReSync`,
//!   `refLocList`) are carried in [`Sib19::ext`] as raw [`V`] values: decoded, preserved, not interpreted.
//! * SIB1 helpers: `cellBarredNTN` (with the MIB `cellBarred` rule of 5.2.2.4.2 / TS 38.304 5.3.1) and the
//!   SIB19 entry of `si-SchedulingInfo-v1700`.
//!
//! `no_std` + `alloc` (runs in the RV64IMAC modem firmware: only `f64` add/mul, no libm).

#[allow(unused_imports)]
use crate::prelude::*;

use super::engine::{decode, encode, UperError, V};
use super::ies_ntn as ies;
use super::sibs;

/// Error of the typed NTN codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtnError {
    /// UPER engine error (truncated, constraint, ...).
    Uper(UperError),
    /// Decoded/encoded value does not have the expected shape.
    Shape(&'static str),
    /// A physical value does not fit the field range.
    Range(&'static str),
}

impl From<UperError> for NtnError {
    fn from(e: UperError) -> Self {
        NtnError::Uper(e)
    }
}

// ---------------------------------------------------------------------------------------------
// Unit conversions (TS 38.331 EphemerisInfo / NTN-Config field descriptions)
// ---------------------------------------------------------------------------------------------

/// Position state vector step: 1.3 m.
pub const POSITION_STEP_M: f64 = 1.3;
/// Velocity state vector step: 0.06 m/s.
pub const VELOCITY_STEP_MPS: f64 = 0.06;
/// Semi-major axis offset (6,500,000 m) and step (4.249e-3 m).
pub const SEMI_MAJOR_AXIS_BASE_M: f64 = 6_500_000.0;
pub const SEMI_MAJOR_AXIS_STEP_M: f64 = 4.249e-3;
/// Eccentricity step 1.431e-8.
pub const ECCENTRICITY_STEP: f64 = 1.431e-8;
/// Angle step (periapsis, longitude, inclination, mean anomaly) 2.341e-8 rad.
pub const ANGLE_STEP_RAD: f64 = 2.341e-8;
/// ta-Common granularity 4.072e-3 us, drift 0.2e-3 us/s, drift variant 0.2e-4 us/s^2.
pub const TA_COMMON_STEP_US: f64 = 4.072e-3;
pub const TA_DRIFT_STEP_US_PER_S: f64 = 0.2e-3;
pub const TA_DRIFT_VARIANT_STEP_US_PER_S2: f64 = 0.2e-4;
/// `t-Service` unit: 10 ms since 1900-01-01 00:00:00.
pub const T_SERVICE_UNIT_MS: u64 = 10;
/// `distanceThresh` step: 50 m.
pub const DISTANCE_THRESH_STEP_M: f64 = 50.0;
const PI: f64 = core::f64::consts::PI;

/// Round half away from zero without libm.
fn round_i64(x: f64) -> i64 {
    if x >= 0.0 {
        (x + 0.5) as i64
    } else {
        -((-x + 0.5) as i64)
    }
}

fn quantise(value: f64, step: f64, lo: i64, hi: i64, what: &'static str) -> Result<i64, NtnError> {
    let q = round_i64(value / step);
    if q < lo || q > hi {
        return Err(NtnError::Range(what));
    }
    Ok(q)
}

// ---------------------------------------------------------------------------------------------
// Typed IEs
// ---------------------------------------------------------------------------------------------

/// `EpochTime-r17`: start of a DL subframe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochTime {
    pub sfn: u16,
    pub subframe: u8,
}

/// `PositionVelocity-r17` raw state-vector fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PositionVelocity {
    pub x: i32,
    pub y: i32,
    pub z: i32,
    pub vx: i32,
    pub vy: i32,
    pub vz: i32,
}

impl PositionVelocity {
    /// From ECEF metres and m/s (quantised to the IE steps, error <= half a step).
    pub fn from_ecef(pos_m: [f64; 3], vel_mps: [f64; 3]) -> Result<Self, NtnError> {
        let p = |v: f64| quantise(v, POSITION_STEP_M, -33554432, 33554431, "position state vector").map(|q| q as i32);
        let s = |v: f64| quantise(v, VELOCITY_STEP_MPS, -131072, 131071, "velocity state vector").map(|q| q as i32);
        Ok(Self { x: p(pos_m[0])?, y: p(pos_m[1])?, z: p(pos_m[2])?, vx: s(vel_mps[0])?, vy: s(vel_mps[1])?, vz: s(vel_mps[2])? })
    }
    pub fn position_m(&self) -> [f64; 3] {
        [f64::from(self.x) * POSITION_STEP_M, f64::from(self.y) * POSITION_STEP_M, f64::from(self.z) * POSITION_STEP_M]
    }
    pub fn velocity_mps(&self) -> [f64; 3] {
        [f64::from(self.vx) * VELOCITY_STEP_MPS, f64::from(self.vy) * VELOCITY_STEP_MPS, f64::from(self.vz) * VELOCITY_STEP_MPS]
    }
}

/// `Orbital-r17` raw fields (ECI orbital elements at the epoch time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Orbital {
    pub semi_major_axis: u64,
    pub eccentricity: u32,
    pub periapsis: u32,
    pub longitude: u32,
    pub inclination: i32,
    pub mean_anomaly: u32,
}

/// Largest non-negative `inclination-r17` field value.
const INCLINATION_MAX_POS: i64 = 67108863;

impl Orbital {
    /// From physical elements (metres, radians). Angles are taken modulo 2 pi into [0, 2 pi)
    /// for periapsis/longitude/mean anomaly; the inclination must be in [0, pi].
    pub fn from_elements(a_m: f64, e: f64, periapsis_rad: f64, longitude_rad: f64, inclination_rad: f64, mean_anomaly_rad: f64) -> Result<Self, NtnError> {
        let sma = quantise(a_m - SEMI_MAJOR_AXIS_BASE_M, SEMI_MAJOR_AXIS_STEP_M, 0, 8589934591, "semiMajorAxis")?;
        let ecc = quantise(e, ECCENTRICITY_STEP, 0, 1048575, "eccentricity")?;
        let ang = |v: f64, what: &'static str| -> Result<u32, NtnError> {
            let two_pi = 2.0 * PI;
            let mut x = v;
            while x < 0.0 {
                x += two_pi;
            }
            while x >= two_pi {
                x -= two_pi;
            }
            quantise(x, ANGLE_STEP_RAD, 0, 268435455, what).map(|q| q as u32)
        };
        if !(0.0..=PI).contains(&inclination_rad) {
            return Err(NtnError::Range("inclination"));
        }
        // Positive field values cover [0, pi/2]; negative values encode `field * step + pi`.
        let inc = if inclination_rad <= PI / 2.0 {
            quantise(inclination_rad, ANGLE_STEP_RAD, 0, INCLINATION_MAX_POS, "inclination")?
        } else {
            quantise(inclination_rad - PI, ANGLE_STEP_RAD, -67108864, -1, "inclination")?
        };
        Ok(Self {
            semi_major_axis: sma as u64,
            eccentricity: ecc as u32,
            periapsis: ang(periapsis_rad, "periapsis")?,
            longitude: ang(longitude_rad, "longitude")?,
            inclination: inc as i32,
            mean_anomaly: ang(mean_anomaly_rad, "meanAnomaly")?,
        })
    }
    /// Semi-major axis in metres: `6,500,000 + field * 4.249e-3`.
    pub fn semi_major_axis_m(&self) -> f64 {
        SEMI_MAJOR_AXIS_BASE_M + self.semi_major_axis as f64 * SEMI_MAJOR_AXIS_STEP_M
    }
    pub fn eccentricity_value(&self) -> f64 {
        f64::from(self.eccentricity) * ECCENTRICITY_STEP
    }
    pub fn periapsis_rad(&self) -> f64 {
        f64::from(self.periapsis) * ANGLE_STEP_RAD
    }
    pub fn longitude_rad(&self) -> f64 {
        f64::from(self.longitude) * ANGLE_STEP_RAD
    }
    pub fn mean_anomaly_rad(&self) -> f64 {
        f64::from(self.mean_anomaly) * ANGLE_STEP_RAD
    }
    /// Inclination in radians: `field * step` for non-negative fields, `field * step + pi` for negative ones.
    pub fn inclination_rad(&self) -> f64 {
        let v = f64::from(self.inclination) * ANGLE_STEP_RAD;
        if self.inclination < 0 {
            v + PI
        } else {
            v
        }
    }
}

/// `EphemerisInfo-r17`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EphemerisInfo {
    PositionVelocity(PositionVelocity),
    Orbital(Orbital),
}

/// `TA-Info-r17`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaInfo {
    /// 0..66485757, 4.072e-3 us per step.
    pub ta_common: u32,
    /// -257303..257303, 0.2e-3 us/s per step (absent = 0).
    pub ta_common_drift: Option<i32>,
    /// 0..28949, 0.2e-4 us/s^2 per step (absent = 0).
    pub ta_common_drift_variant: Option<u32>,
}

impl TaInfo {
    /// From microseconds, us/s and us/s^2.
    pub fn from_us(common_us: f64, drift_us_per_s: f64, variant_us_per_s2: f64) -> Result<Self, NtnError> {
        let c = quantise(common_us, TA_COMMON_STEP_US, 0, 66485757, "ta-Common")? as u32;
        let d = quantise(drift_us_per_s, TA_DRIFT_STEP_US_PER_S, -257303, 257303, "ta-CommonDrift")? as i32;
        let v = quantise(variant_us_per_s2, TA_DRIFT_VARIANT_STEP_US_PER_S2, 0, 28949, "ta-CommonDriftVariant")? as u32;
        Ok(Self { ta_common: c, ta_common_drift: if d != 0 { Some(d) } else { None }, ta_common_drift_variant: if v != 0 { Some(v) } else { None } })
    }
    pub fn common_us(&self) -> f64 {
        f64::from(self.ta_common) * TA_COMMON_STEP_US
    }
    pub fn drift_us_per_s(&self) -> f64 {
        f64::from(self.ta_common_drift.unwrap_or(0)) * TA_DRIFT_STEP_US_PER_S
    }
    pub fn drift_variant_us_per_s2(&self) -> f64 {
        f64::from(self.ta_common_drift_variant.unwrap_or(0)) * TA_DRIFT_VARIANT_STEP_US_PER_S2
    }
}

/// `ntn-UlSyncValidityDuration-r17`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UlSyncValidity {
    S5,
    S10,
    S15,
    S20,
    S25,
    S30,
    S35,
    S40,
    S45,
    S50,
    S55,
    S60,
    S120,
    S180,
    S240,
    S900,
}

const VALIDITY_SECONDS: [u16; 16] = [5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 120, 180, 240, 900];
const VALIDITY_ALL: [UlSyncValidity; 16] = [
    UlSyncValidity::S5, UlSyncValidity::S10, UlSyncValidity::S15, UlSyncValidity::S20, UlSyncValidity::S25, UlSyncValidity::S30,
    UlSyncValidity::S35, UlSyncValidity::S40, UlSyncValidity::S45, UlSyncValidity::S50, UlSyncValidity::S55, UlSyncValidity::S60,
    UlSyncValidity::S120, UlSyncValidity::S180, UlSyncValidity::S240, UlSyncValidity::S900,
];

impl UlSyncValidity {
    pub fn seconds(self) -> u16 {
        VALIDITY_SECONDS[self as usize]
    }
    /// Smallest enumerated value >= `s` seconds (None if above 900).
    pub fn at_least(s: u32) -> Option<Self> {
        VALIDITY_ALL.iter().copied().find(|v| u32::from(v.seconds()) >= s)
    }
    fn index(self) -> u32 {
        self as u32
    }
    fn from_index(i: u32) -> Option<Self> {
        VALIDITY_ALL.get(i as usize).copied()
    }
}

/// `ntn-PolarizationDL/UL-r17`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Polarization {
    Rhcp,
    Lhcp,
    Linear,
}

impl Polarization {
    fn from_index(i: u32) -> Option<Self> {
        match i {
            0 => Some(Self::Rhcp),
            1 => Some(Self::Lhcp),
            2 => Some(Self::Linear),
            _ => None,
        }
    }
}

/// `ntn-LinearPolarizationDL/UL-r19`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinearPolarization {
    Xlp,
    Ylp,
}

impl LinearPolarization {
    fn from_index(i: u32) -> Option<Self> {
        match i {
            0 => Some(Self::Xlp),
            1 => Some(Self::Ylp),
            _ => None,
        }
    }
}

/// `NTN-Config-r17` (Rel-19 linear polarisation fields decoded and preserved).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NtnConfig {
    pub epoch_time: Option<EpochTime>,
    pub ul_sync_validity: Option<UlSyncValidity>,
    /// `cellSpecificKoffset-r17`, 1..1023 slots of 15 kHz (absent = 0).
    pub cell_specific_koffset: Option<u16>,
    /// `kmac-r17`, 1..512 slots of 15 kHz (absent = 0).
    pub kmac: Option<u16>,
    pub ta_info: Option<TaInfo>,
    pub polarization_dl: Option<Polarization>,
    pub polarization_ul: Option<Polarization>,
    pub ephemeris: Option<EphemerisInfo>,
    pub ta_report: bool,
    pub linear_polarization_dl: Option<LinearPolarization>,
    pub linear_polarization_ul: Option<LinearPolarization>,
}

/// `NTN-NeighCellConfig-r17`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NtnNeighCell {
    pub ntn_config: Option<NtnConfig>,
    pub carrier_freq: Option<u32>,
    pub phys_cell_id: Option<u16>,
}

/// `SIB19-r17`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Sib19 {
    pub ntn_config: Option<NtnConfig>,
    /// `t-Service-r17`: 10 ms units since 1900-01-01 00:00:00.
    pub t_service: Option<u64>,
    /// `referenceLocation-r17`: Ellipsoid-Point octets.
    pub reference_location: Option<Vec<u8>>,
    /// `distanceThresh-r17`: 50 m units.
    pub distance_thresh: Option<u16>,
    pub ntn_neigh_cells: Option<Vec<NtnNeighCell>>,
    /// `lateNonCriticalExtension`.
    pub late_non_critical: Option<Vec<u8>>,
    /// `ntn-NeighCellConfigListExt-v1720`.
    pub ntn_neigh_cells_ext: Option<Vec<NtnNeighCell>>,
    /// Rel-18/19 additions (`movingReferenceLocation-r18`, `ntn-CovEnh-r18`, `satSwitchWithReSync-r18`,
    /// `refLocList-r19`), raw and in schema order: decoded and preserved, not interpreted.
    pub ext: Vec<(&'static str, V)>,
}

// ---------------------------------------------------------------------------------------------
// V <-> typed
// ---------------------------------------------------------------------------------------------

fn int(v: &V, what: &'static str) -> Result<i64, NtnError> {
    v.int().ok_or(NtnError::Shape(what))
}

impl EpochTime {
    pub fn to_v(&self) -> V {
        V::seq(vec![("sfn-r17", V::Int(i64::from(self.sfn))), ("subFrameNR-r17", V::Int(i64::from(self.subframe)))])
    }
    pub fn from_v(v: &V) -> Result<Self, NtnError> {
        Ok(Self {
            sfn: int(v.get("sfn-r17").ok_or(NtnError::Shape("sfn"))?, "sfn")? as u16,
            subframe: int(v.get("subFrameNR-r17").ok_or(NtnError::Shape("subFrameNR"))?, "subFrameNR")? as u8,
        })
    }
}

impl EphemerisInfo {
    pub fn to_v(&self) -> V {
        match self {
            EphemerisInfo::PositionVelocity(p) => V::choice(
                "positionVelocity-r17",
                V::seq(vec![
                    ("positionX-r17", V::Int(i64::from(p.x))),
                    ("positionY-r17", V::Int(i64::from(p.y))),
                    ("positionZ-r17", V::Int(i64::from(p.z))),
                    ("velocityVX-r17", V::Int(i64::from(p.vx))),
                    ("velocityVY-r17", V::Int(i64::from(p.vy))),
                    ("velocityVZ-r17", V::Int(i64::from(p.vz))),
                ]),
            ),
            EphemerisInfo::Orbital(o) => V::choice(
                "orbital-r17",
                V::seq(vec![
                    ("semiMajorAxis-r17", V::Int(o.semi_major_axis as i64)),
                    ("eccentricity-r17", V::Int(i64::from(o.eccentricity))),
                    ("periapsis-r17", V::Int(i64::from(o.periapsis))),
                    ("longitude-r17", V::Int(i64::from(o.longitude))),
                    ("inclination-r17", V::Int(i64::from(o.inclination))),
                    ("meanAnomaly-r17", V::Int(i64::from(o.mean_anomaly))),
                ]),
            ),
        }
    }
    pub fn from_v(v: &V) -> Result<Self, NtnError> {
        let (name, inner) = v.alt().ok_or(NtnError::Shape("EphemerisInfo"))?;
        let g = |n: &'static str| -> Result<i64, NtnError> { int(inner.get(n).ok_or(NtnError::Shape(n))?, n) };
        match name {
            "positionVelocity-r17" => Ok(EphemerisInfo::PositionVelocity(PositionVelocity {
                x: g("positionX-r17")? as i32,
                y: g("positionY-r17")? as i32,
                z: g("positionZ-r17")? as i32,
                vx: g("velocityVX-r17")? as i32,
                vy: g("velocityVY-r17")? as i32,
                vz: g("velocityVZ-r17")? as i32,
            })),
            "orbital-r17" => Ok(EphemerisInfo::Orbital(Orbital {
                semi_major_axis: g("semiMajorAxis-r17")? as u64,
                eccentricity: g("eccentricity-r17")? as u32,
                periapsis: g("periapsis-r17")? as u32,
                longitude: g("longitude-r17")? as u32,
                inclination: g("inclination-r17")? as i32,
                mean_anomaly: g("meanAnomaly-r17")? as u32,
            })),
            _ => Err(NtnError::Shape("EphemerisInfo alternative")),
        }
    }
}

impl TaInfo {
    pub fn to_v(&self) -> V {
        let mut f = vec![("ta-Common-r17", V::Int(i64::from(self.ta_common)))];
        if let Some(d) = self.ta_common_drift {
            f.push(("ta-CommonDrift-r17", V::Int(i64::from(d))));
        }
        if let Some(d) = self.ta_common_drift_variant {
            f.push(("ta-CommonDriftVariant-r17", V::Int(i64::from(d))));
        }
        V::seq(f)
    }
    pub fn from_v(v: &V) -> Result<Self, NtnError> {
        Ok(Self {
            ta_common: int(v.get("ta-Common-r17").ok_or(NtnError::Shape("ta-Common"))?, "ta-Common")? as u32,
            ta_common_drift: v.get("ta-CommonDrift-r17").map(|x| int(x, "ta-CommonDrift")).transpose()?.map(|x| x as i32),
            ta_common_drift_variant: v.get("ta-CommonDriftVariant-r17").map(|x| int(x, "ta-CommonDriftVariant")).transpose()?.map(|x| x as u32),
        })
    }
}

fn enum_v(i: u32) -> V {
    V::Enum(i)
}

impl NtnConfig {
    pub fn to_v(&self) -> V {
        let mut f: Vec<(&'static str, V)> = Vec::new();
        if let Some(e) = &self.epoch_time {
            f.push(("epochTime-r17", e.to_v()));
        }
        if let Some(d) = self.ul_sync_validity {
            f.push(("ntn-UlSyncValidityDuration-r17", enum_v(d.index())));
        }
        if let Some(k) = self.cell_specific_koffset {
            f.push(("cellSpecificKoffset-r17", V::Int(i64::from(k))));
        }
        if let Some(k) = self.kmac {
            f.push(("kmac-r17", V::Int(i64::from(k))));
        }
        if let Some(t) = &self.ta_info {
            f.push(("ta-Info-r17", t.to_v()));
        }
        if let Some(p) = self.polarization_dl {
            f.push(("ntn-PolarizationDL-r17", enum_v(p as u32)));
        }
        if let Some(p) = self.polarization_ul {
            f.push(("ntn-PolarizationUL-r17", enum_v(p as u32)));
        }
        if let Some(e) = &self.ephemeris {
            f.push(("ephemerisInfo-r17", e.to_v()));
        }
        if self.ta_report {
            f.push(("ta-Report-r17", enum_v(0)));
        }
        if let Some(p) = self.linear_polarization_dl {
            f.push(("ntn-LinearPolarizationDL-r19", enum_v(p as u32)));
        }
        if let Some(p) = self.linear_polarization_ul {
            f.push(("ntn-LinearPolarizationUL-r19", enum_v(p as u32)));
        }
        V::seq(f)
    }

    pub fn from_v(v: &V) -> Result<Self, NtnError> {
        let en = |n: &'static str| -> Result<Option<u32>, NtnError> { v.get(n).map(|x| int(x, n).map(|i| i as u32)).transpose() };
        Ok(Self {
            epoch_time: v.get("epochTime-r17").map(EpochTime::from_v).transpose()?,
            ul_sync_validity: match en("ntn-UlSyncValidityDuration-r17")? {
                Some(i) => Some(UlSyncValidity::from_index(i).ok_or(NtnError::Shape("validity"))?),
                None => None,
            },
            cell_specific_koffset: v.get("cellSpecificKoffset-r17").map(|x| int(x, "koffset")).transpose()?.map(|x| x as u16),
            kmac: v.get("kmac-r17").map(|x| int(x, "kmac")).transpose()?.map(|x| x as u16),
            ta_info: v.get("ta-Info-r17").map(TaInfo::from_v).transpose()?,
            polarization_dl: match en("ntn-PolarizationDL-r17")? {
                Some(i) => Some(Polarization::from_index(i).ok_or(NtnError::Shape("pol"))?),
                None => None,
            },
            polarization_ul: match en("ntn-PolarizationUL-r17")? {
                Some(i) => Some(Polarization::from_index(i).ok_or(NtnError::Shape("pol"))?),
                None => None,
            },
            ephemeris: v.get("ephemerisInfo-r17").map(EphemerisInfo::from_v).transpose()?,
            ta_report: v.get("ta-Report-r17").is_some(),
            linear_polarization_dl: match en("ntn-LinearPolarizationDL-r19")? {
                Some(i) => Some(LinearPolarization::from_index(i).ok_or(NtnError::Shape("lin pol"))?),
                None => None,
            },
            linear_polarization_ul: match en("ntn-LinearPolarizationUL-r19")? {
                Some(i) => Some(LinearPolarization::from_index(i).ok_or(NtnError::Shape("lin pol"))?),
                None => None,
            },
        })
    }

    /// `K_offset` in slots of 15 kHz (absent field = 0, 38.331 field description).
    pub fn koffset_slots(&self) -> u16 {
        self.cell_specific_koffset.unwrap_or(0)
    }
    /// `K_mac` in slots of 15 kHz (absent field = 0).
    pub fn kmac_slots(&self) -> u16 {
        self.kmac.unwrap_or(0)
    }
}

impl NtnNeighCell {
    fn to_v(&self) -> V {
        let mut f = Vec::new();
        if let Some(c) = &self.ntn_config {
            f.push(("ntn-Config-r17", c.to_v()));
        }
        if let Some(c) = self.carrier_freq {
            f.push(("carrierFreq-r17", V::Int(i64::from(c))));
        }
        if let Some(p) = self.phys_cell_id {
            f.push(("physCellId-r17", V::Int(i64::from(p))));
        }
        V::seq(f)
    }
    fn from_v(v: &V) -> Result<Self, NtnError> {
        Ok(Self {
            ntn_config: v.get("ntn-Config-r17").map(NtnConfig::from_v).transpose()?,
            carrier_freq: v.get("carrierFreq-r17").map(|x| int(x, "carrierFreq")).transpose()?.map(|x| x as u32),
            phys_cell_id: v.get("physCellId-r17").map(|x| int(x, "physCellId")).transpose()?.map(|x| x as u16),
        })
    }
}

fn neigh_list_v(l: &[NtnNeighCell]) -> V {
    V::List(l.iter().map(NtnNeighCell::to_v).collect())
}

fn neigh_list_from_v(v: &V) -> Result<Vec<NtnNeighCell>, NtnError> {
    v.list().ok_or(NtnError::Shape("neigh list"))?.iter().map(NtnNeighCell::from_v).collect()
}

/// Names of the Rel-18/19 additions kept raw in [`Sib19::ext`], in schema order.
const SIB19_EXT_NAMES: [&str; 4] = ["movingReferenceLocation-r18", "ntn-CovEnh-r18", "satSwitchWithReSync-r18", "refLocList-r19"];

impl Sib19 {
    pub fn to_v(&self) -> V {
        let mut f: Vec<(&'static str, V)> = Vec::new();
        if let Some(c) = &self.ntn_config {
            f.push(("ntn-Config-r17", c.to_v()));
        }
        if let Some(t) = self.t_service {
            f.push(("t-Service-r17", V::Int(t as i64)));
        }
        if let Some(r) = &self.reference_location {
            f.push(("referenceLocation-r17", V::Octets(r.clone())));
        }
        if let Some(d) = self.distance_thresh {
            f.push(("distanceThresh-r17", V::Int(i64::from(d))));
        }
        if let Some(l) = &self.ntn_neigh_cells {
            f.push(("ntn-NeighCellConfigList-r17", neigh_list_v(l)));
        }
        if let Some(b) = &self.late_non_critical {
            f.push(("lateNonCriticalExtension", V::Octets(b.clone())));
        }
        if let Some(l) = &self.ntn_neigh_cells_ext {
            f.push(("ntn-NeighCellConfigListExt-v1720", neigh_list_v(l)));
        }
        for (n, v) in &self.ext {
            f.push((n, v.clone()));
        }
        V::seq(f)
    }

    pub fn from_v(v: &V) -> Result<Self, NtnError> {
        let mut ext = Vec::new();
        for n in SIB19_EXT_NAMES {
            if let Some(x) = v.get(n) {
                ext.push((n, x.clone()));
            }
        }
        Ok(Self {
            ntn_config: v.get("ntn-Config-r17").map(NtnConfig::from_v).transpose()?,
            t_service: v.get("t-Service-r17").map(|x| int(x, "t-Service")).transpose()?.map(|x| x as u64),
            reference_location: v.get("referenceLocation-r17").and_then(|x| x.octets()).map(|b| b.to_vec()),
            distance_thresh: v.get("distanceThresh-r17").map(|x| int(x, "distanceThresh")).transpose()?.map(|x| x as u16),
            ntn_neigh_cells: v.get("ntn-NeighCellConfigList-r17").map(neigh_list_from_v).transpose()?,
            late_non_critical: v.get("lateNonCriticalExtension").and_then(|x| x.octets()).map(|b| b.to_vec()),
            ntn_neigh_cells_ext: v.get("ntn-NeighCellConfigListExt-v1720").map(neigh_list_from_v).transpose()?,
            ext,
        })
    }

    /// `t-Service` as milliseconds since 1900-01-01 (upper bound of the stop instant; the exact stop is in
    /// `[value - 1, value]` units of 10 ms).
    pub fn t_service_ms(&self) -> Option<u64> {
        self.t_service.map(|t| t * T_SERVICE_UNIT_MS)
    }
    /// `distanceThresh` in metres (50 m per step).
    pub fn distance_thresh_m(&self) -> Option<f64> {
        self.distance_thresh.map(|d| f64::from(d) * DISTANCE_THRESH_STEP_M)
    }
}

/// UPER-encode a bare `SIB19-r17` value.
pub fn encode_sib19(s: &Sib19) -> Result<Vec<u8>, NtnError> {
    Ok(encode(&ies::SIB19, &s.to_v())?.0)
}

/// UPER-decode a bare `SIB19-r17` value.
pub fn decode_sib19(bytes: &[u8]) -> Result<Sib19, NtnError> {
    Sib19::from_v(&decode(&ies::SIB19, bytes)?)
}

/// Value of a `BCCH-DL-SCH-Message` carrying `SystemInformation` whose `sib-TypeAndInfo` holds `sib19`.
pub fn system_information_v(sib19: &Sib19) -> V {
    V::seq(vec![(
        "message",
        V::choice(
            "c1",
            V::choice(
                "systemInformation",
                V::seq(vec![(
                    "criticalExtensions",
                    V::choice("systemInformation", V::seq(vec![("sib-TypeAndInfo", V::List(vec![V::choice("sib19-v1700", sib19.to_v())]))])),
                )]),
            ),
        ),
    )])
}

/// Encode a SystemInformation PDU carrying SIB19 (BCCH-DL-SCH, one SI message).
pub fn encode_system_information_sib19(sib19: &Sib19) -> Result<Vec<u8>, NtnError> {
    Ok(encode(&sibs::BCCH_DL_SCH_MESSAGE, &system_information_v(sib19))?.0)
}

/// Decode a BCCH-DL-SCH PDU; returns the SIB19 if it is a SystemInformation message carrying one.
pub fn extract_sib19(bytes: &[u8]) -> Result<Option<Sib19>, NtnError> {
    let v = decode(&sibs::BCCH_DL_SCH_MESSAGE, bytes)?;
    let Some(list) = v.path("message.c1.systemInformation.criticalExtensions.systemInformation.sib-TypeAndInfo").and_then(|l| l.list()) else {
        return Ok(None);
    };
    for e in list {
        if let Some(("sib19-v1700", inner)) = e.alt() {
            return Sib19::from_v(inner).map(Some);
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------------------------
// ReferenceLocation (Ellipsoid-Point of TS 37.355, UPER, 6 octets; Wireshark decodes it as `Ellipsoid-Point`)
// ---------------------------------------------------------------------------------------------

fn floor_i64(x: f64) -> i64 {
    let t = x as i64;
    if (t as f64) > x {
        t - 1
    } else {
        t
    }
}

/// `ReferenceLocation-r17` octets for a point: the UPER encoding of the `Ellipsoid-Point` of TS 37.355
/// (38.331: "same as Ellipsoid-Point defined in TS 37.355"): `latitudeSign` (1 bit: 0 north, 1 south),
/// `degreesLatitude` INTEGER (0..8388607) with `N <= 2^23 |lat| / 90 < N + 1` (23 bits) and
/// `degreesLongitude` INTEGER (-8388608..8388607) with `N <= 2^24 lon / 360 < N + 1` (24 bits, offset
/// binary), 48 bits = 6 octets. TS 37.355 itself is not pinned (Q-NTN10); the Wireshark `nr-rrc` dissector
/// decodes this layout as `Ellipsoid-Point` and the tests compare its degrees.
pub fn reference_location_ellipsoid_point(lat_deg: f64, lon_deg: f64) -> Result<Vec<u8>, NtnError> {
    if !(-90.0..=90.0).contains(&lat_deg) || !(-180.0..180.0).contains(&lon_deg) {
        return Err(NtnError::Range("reference location"));
    }
    let south = lat_deg < 0.0;
    let la = floor_i64(8388608.0 * (if south { -lat_deg } else { lat_deg }) / 90.0).min(8388607);
    let lo = floor_i64(16777216.0 * lon_deg / 360.0);
    let la_word = (la as u32) | if south { 0x80_0000 } else { 0 };
    let lo_word = ((lo + 8388608) as u32) & 0xFF_FFFF;
    Ok(vec![(la_word >> 16) as u8, (la_word >> 8) as u8, la_word as u8, (lo_word >> 16) as u8, (lo_word >> 8) as u8, lo_word as u8])
}

/// Inverse of [`reference_location_ellipsoid_point`] (latitude, longitude in degrees).
pub fn decode_reference_location(b: &[u8]) -> Option<(f64, f64)> {
    if b.len() != 6 {
        return None;
    }
    let la_word = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
    let lat = f64::from(la_word & 0x7F_FFFF) * 90.0 / 8388608.0;
    let lo_word = (u32::from(b[3]) << 16) | (u32::from(b[4]) << 8) | u32::from(b[5]);
    let lo = lo_word as i32 - 0x80_0000;
    Some((if la_word & 0x80_0000 != 0 { -lat } else { lat }, f64::from(lo) * 360.0 / 16777216.0))
}

// ---------------------------------------------------------------------------------------------
// SIB1 helpers
// ---------------------------------------------------------------------------------------------

/// `cellBarredNTN-r17`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellBarredNtn {
    Barred,
    NotBarred,
}

/// SIB19 entry in `si-SchedulingInfo-v1700` (`SchedulingInfo2-r17` with `sibType19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib19Scheduling {
    /// `si-WindowPosition-r17` 1..256.
    pub window_position: u16,
    /// `si-Periodicity-r17` index (rf8 = 0, rf16, rf32, rf64, rf128, rf256, rf512 = 6).
    pub periodicity_index: u8,
    /// `valueTag-r17` (SIB19 content that is not excluded from change detection).
    pub value_tag: Option<u8>,
}

impl Sib19Scheduling {
    /// Periodicity in radio frames.
    pub fn periodicity_frames(&self) -> u32 {
        8u32 << self.periodicity_index
    }
    /// Default of `docs/ntn.md` 5.4: rf256 = 2.56 s.
    pub const DEFAULT: Sib19Scheduling = Sib19Scheduling { window_position: 1, periodicity_index: 5, value_tag: None };
}

/// `nonCriticalExtension` chain (SIB1-v1610 -> v1630 -> v1700) value for a SIB1 of an NTN cell:
/// always `cellBarredNTN` (5.2.2.4.2 field description: "network always includes cellBarredNTN") and
/// optionally the SIB19 scheduling entry. Assign it to the SIB1 field `nonCriticalExtension`.
pub fn sib1_ntn_extension_v(barred: CellBarredNtn, sib19: Option<Sib19Scheduling>) -> V {
    let mut v1700: Vec<(&'static str, V)> = Vec::new();
    if let Some(s) = sib19 {
        let mut ti = vec![("sibType-r17", V::choice("type1-r17", V::Enum(4)))];
        if let Some(t) = s.value_tag {
            ti.push(("valueTag-r17", V::Int(i64::from(t))));
        }
        v1700.push((
            "si-SchedulingInfo-v1700",
            V::seq(vec![(
                "schedulingInfoList2-r17",
                V::List(vec![V::seq(vec![
                    ("si-BroadcastStatus-r17", V::Enum(0)),
                    ("si-WindowPosition-r17", V::Int(i64::from(s.window_position))),
                    ("si-Periodicity-r17", V::Enum(u32::from(s.periodicity_index))),
                    ("sib-MappingInfo-r17", V::List(vec![V::seq(ti)])),
                ])]),
            )]),
        ));
    }
    v1700.push(("cellBarredNTN-r17", V::Enum(match barred {
        CellBarredNtn::Barred => 0,
        CellBarredNtn::NotBarred => 1,
    })));
    V::seq(vec![("nonCriticalExtension", V::seq(vec![("nonCriticalExtension", V::seq(v1700))]))])
}

fn sib1_v1700(sib1: &V) -> Option<&V> {
    sib1.get("nonCriticalExtension")?.get("nonCriticalExtension")?.get("nonCriticalExtension")
}

/// `cellBarredNTN-r17` of a decoded SIB1 value (`None` = field absent).
pub fn sib1_cell_barred_ntn(sib1: &V) -> Option<CellBarredNtn> {
    match sib1_v1700(sib1)?.get("cellBarredNTN-r17")?.int()? {
        0 => Some(CellBarredNtn::Barred),
        1 => Some(CellBarredNtn::NotBarred),
        _ => None,
    }
}

/// `cellBarredNTN-r17` of a BCCH-DL-SCH PDU carrying SIB1 (`Ok(None)`: no SIB1 or the field is absent, i.e. not an NTN cell).
pub fn sib1_pdu_cell_barred_ntn(bytes: &[u8]) -> Result<Option<CellBarredNtn>, NtnError> {
    let v = decode(&sibs::BCCH_DL_SCH_MESSAGE, bytes)?;
    Ok(v.path("message.c1.systemInformationBlockType1").and_then(sib1_cell_barred_ntn))
}

/// SIB19 scheduling entry of a decoded SIB1 value, if `si-SchedulingInfo-v1700` maps `sibType19`.
pub fn sib1_sib19_scheduling(sib1: &V) -> Option<Sib19Scheduling> {
    let list = sib1_v1700(sib1)?.get("si-SchedulingInfo-v1700")?.get("schedulingInfoList2-r17")?.list()?;
    for si in list {
        let status = si.get("si-BroadcastStatus-r17")?.int()?;
        for ti in si.get("sib-MappingInfo-r17")?.list()? {
            let Some(("type1-r17", t)) = ti.get("sibType-r17")?.alt() else { continue };
            if t.int() == Some(4) && status == 0 {
                return Some(Sib19Scheduling {
                    window_position: si.get("si-WindowPosition-r17")?.int()? as u16,
                    periodicity_index: si.get("si-Periodicity-r17")?.int()? as u8,
                    value_tag: ti.get("valueTag-r17").and_then(|v| v.int()).map(|x| x as u8),
                });
            }
        }
    }
    None
}

/// Cell access decision of an NTN-capable UE for a cell (TS 38.331 5.2.2.4.2, TS 38.304 5.3.1): the cell is
/// usable for NTN access only when SIB1 includes `cellBarredNTN = notBarred`. The MIB `cellBarred` is
/// ignored by NTN-capable UEs (an NTN cell always sets it to `barred`, which keeps legacy UEs off).
pub fn ntn_access_allowed(cell_barred_ntn: Option<CellBarredNtn>) -> bool {
    cell_barred_ntn == Some(CellBarredNtn::NotBarred)
}
