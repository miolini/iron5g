//! NTN geometry engine (WP-NTN01, docs/ntn.md 2, docs/ntn-roadmap.md).
//!
//! Satellite orbit propagation by the TS 38.101-5 Annex G.2.1 Newton-Raphson Keplerian method, WGS-84 and
//! spherical Earth models, elevation/azimuth/slant range, one-way/downlink/uplink delay and Doppler (Annex G.3),
//! the common-TA polynomial `Delay_common(t)` of TS 38.213 4.2, UE TA terms, `K_offset`/`K_mac` helpers,
//! the SIB19 `EphemerisInfo`/`TA-Info` step sizes of TS 38.331 and the GEO timer profile (`GeoProfile`).
//!
//! `#![no_std]` without the default `std` feature: this crate is meant to be shared by the modem firmware
//! (RV64IMAC, no FPU: every `f64` operation is a soft-float library call, so recomputation is rate limited,
//! see [`ue::RateLimited`]) and the std simulation services (`sw-ntn`). It has no allocation at all and no
//! dependency except the pure-Rust `libm` (no hardware intrinsics), so results are bit-identical on every host
//! and in the firmware. The crate sits below `sw-nr` and `sw-fabric` in the dependency graph on purpose: the
//! roadmap's `sw-nr/src/ntn/` location would make a `sw-nr -> sw-ntn` dependency (UE side) cyclic.
//!
//! The independent oracle is `tools/ref/ntn_geometry_ref.py` (shares no code) with committed vectors.

#![cfg_attr(not(feature = "std"), no_std)]

/// NTN satellite operating bands (TS 38.101-5 V20.1.0 band table) and carrier arithmetic.
pub mod band;
pub mod consts;
pub mod earth;
pub mod ie;
pub mod leo;
pub mod link;
pub mod math;
pub mod orbit;
pub mod profile;
pub mod ta;
pub mod ue;
pub mod vec3;

pub use consts::*;
pub use earth::{Earth, Geodetic, Site};
pub use link::{footprint_differential_delay, footprint_range_extent, slant_range_flat, Link, Look};
pub use orbit::{Elements, State};
pub use vec3::V3;
