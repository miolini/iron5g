//! Constants with their source. SI units (m, s, rad).

/// Speed of light (TS 38.101-5 Table G.3.2-3: 299792.458 km/s; TR 38.821 Table 4.2-2 note 4).
pub const C: f64 = 299_792_458.0;
/// Earth gravitational parameter, m^3/s^2 (TS 38.101-5 Table G.2-5: 3.986004418e5 km^3/s^2).
pub const MU: f64 = 3.986004418e14;
/// Earth angular speed, rad/s (TS 38.101-5 Table G.2-5).
pub const W_E: f64 = 7.2921151467e-5;
/// WGS-84 equatorial radius, m (TS 38.101-5 Table G.3.1-3: 6378.137 km).
pub const WGS84_A: f64 = 6_378_137.0;
/// WGS-84 first eccentricity squared (TS 38.101-5 Table G.3.1-3).
pub const WGS84_E2: f64 = 6.6943799014e-3;
/// Earth radius of TR 38.821 (Table 4.2-2 numbers are reproduced with it, docs/ntn.md 2.1).
pub const R_TR38821: f64 = 6_371_000.0;
/// GEO altitude above the equator, m (TS 22.261 / TS 38.108, 35,786 km).
pub const GEO_ALTITUDE_M: f64 = 35_786_000.0;
/// GEO orbit radius used by the simulator, m = WGS-84 equatorial radius + 35,786 km (docs/ntn.md 2.1).
pub const GEO_SMA_M: f64 = WGS84_A + GEO_ALTITUDE_M;
pub const PI: f64 = core::f64::consts::PI;
pub const TWO_PI: f64 = 2.0 * core::f64::consts::PI;

// ---- TS 38.331 6.3.2 EphemerisInfo / TA-Info step sizes ----
pub const STEP_POSITION_M: f64 = 1.3;
pub const STEP_VELOCITY_MPS: f64 = 0.06;
pub const STEP_SEMI_MAJOR_AXIS_M: f64 = 4.249e-3;
pub const SEMI_MAJOR_AXIS_BASE_M: f64 = 6_500_000.0;
pub const STEP_ECCENTRICITY: f64 = 1.431e-8;
pub const STEP_ANGLE_RAD: f64 = 2.341e-8;
/// ta-Common granularity, 4.072e-3 us (TS 38.331 NTN-Config field description).
pub const STEP_TA_COMMON_S: f64 = 4.072e-9;
/// ta-CommonDrift granularity, 0.2e-3 us/s.
pub const STEP_TA_DRIFT_S_PER_S: f64 = 0.2e-9;
/// ta-CommonDriftVariant granularity, 0.2e-4 us/s^2.
pub const STEP_TA_VARIANT_S_PER_S2: f64 = 0.2e-10;
pub const TA_COMMON_MAX: u32 = 66_485_757;
pub const TA_DRIFT_MAX: i32 = 257_303;
pub const TA_VARIANT_MAX: u32 = 28_949;
/// NR basic time unit T_c = 1 / (480e3 * 4096) s (TS 38.211 4.1).
pub const T_C_S: f64 = 1.0 / (480_000.0 * 4096.0);
/// `cellSpecificKoffset` range 1..1023 and `kmac` 1..512 (TS 38.331 NTN-Config), 15 kHz slots = 1 ms.
pub const K_OFFSET_MAX: u32 = 1023;
pub const K_MAC_MAX: u32 = 512;
