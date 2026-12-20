//! gNB / NTN-gateway side SIB19 generation (WP-NTN02; `docs/ntn.md` 5.4 and 7.4).
//!
//! The geometry engine (WP-NTN01, `crates/sw-ntn` + `sw-nr/src/ntn/`) is not wired here: the generator depends
//! only on the small input structs below ([`NtnCellParams`], implemented later by a `SatelliteNode` /
//! `NtnGateway` through [`NtnCellSource`]). Everything is deterministic and arithmetic-only (`no_std` + alloc).
//!
//! Rules implemented (TS 38.331 V19.4.0 field descriptions of NTN-Config / SIB19):
//! * `ephemerisInfo`, `epochTime`, `ta-Info` and `ntn-UlSyncValidityDuration` (and `movingReferenceLocation`) are
//!   excluded from SI-change detection: refreshing them every SIB19 cycle changes neither the SIB1 `valueTag`
//!   nor requires a modification period ([`si_change_key`], [`Sib19Generator::refresh`]);
//!   `cellSpecificKoffset`, `kmac`, polarisation, `t-Service`, reference location, distance threshold and the
//!   neighbour list stay in the change detection.
//! * `cellSpecificKoffset` = ceil(max UE-gNB round trip in the cell, in 1 ms slots of 15 kHz) + margin
//!   (RP at the gNB, D-N5: `K_cell >= RTT`; `docs/ntn.md` 5.1: 508 for `GEO-S1`).
//! * An NTN cell always includes `cellBarredNTN` in SIB1 and sets the MIB `cellBarred` to barred.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::rrc::engine::V;
use crate::rrc::ntn::*;

/// MIB `cellBarred` of an NTN cell (5.2.2.4.2 field description of `cellBarredNTN`): always barred.
pub const NTN_MIB_CELL_BARRED: bool = true;

/// Satellite state at the epoch, in the format the gateway holds it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SatelliteState {
    /// ECEF position (m) and velocity (m/s).
    Ecef { pos_m: [f64; 3], vel_mps: [f64; 3] },
    /// ECI orbital elements at the epoch (m, radians).
    Orbit { semi_major_axis_m: f64, eccentricity: f64, periapsis_rad: f64, longitude_rad: f64, inclination_rad: f64, mean_anomaly_rad: f64 },
}

/// Which `EphemerisInfo` CHOICE the cell broadcasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EphemerisFormat {
    PositionVelocity,
    Orbital,
}

/// Link parameters of one `NTN-Config` (serving cell or neighbour).
#[derive(Debug, Clone, PartialEq)]
pub struct NtnConfigParams {
    pub satellite: SatelliteState,
    pub format: EphemerisFormat,
    /// `epochTime`: the subframe the ephemeris/TA values are valid at (`None` = end of the SI window).
    pub epoch_time: Option<EpochTime>,
    /// Common TA at the epoch (feeder-link RTT to the reference point), us; drift us/s; drift variant us/s^2.
    pub ta_common_us: f64,
    pub ta_common_drift_us_per_s: f64,
    pub ta_common_drift_variant_us_per_s2: f64,
    /// Largest UE-gNB round trip inside the cell (service link both ways + common TA), us.
    pub max_cell_rtt_us: f64,
    /// Extra `K_offset` slots on top of `ceil(max_cell_rtt)` (scheduler processing margin; 0 = none).
    pub koffset_margin_slots: u16,
    pub kmac_slots: Option<u16>,
    pub ul_sync_validity: UlSyncValidity,
    pub polarization_dl: Option<Polarization>,
    pub polarization_ul: Option<Polarization>,
    pub ta_report: bool,
}

/// A neighbour entry (`NTN-NeighCellConfig-r17`).
#[derive(Debug, Clone, PartialEq)]
pub struct NtnNeighbourParams {
    pub config: NtnConfigParams,
    pub carrier_freq: Option<u32>,
    pub phys_cell_id: Option<u16>,
}

/// Everything the gateway/gNB needs to generate SIB19 for a cell.
#[derive(Debug, Clone, PartialEq)]
pub struct NtnCellParams {
    pub config: NtnConfigParams,
    /// `t-Service` in 10 ms units since 1900-01-01 (absent for an Earth-fixed GEO cell, `docs/ntn.md` 5.5).
    pub t_service_10ms: Option<u64>,
    /// Reference location of the serving cell (latitude, longitude in degrees).
    pub reference_location_deg: Option<(f64, f64)>,
    /// `distanceThresh` in metres (quantised to 50 m).
    pub distance_thresh_m: Option<f64>,
    pub neighbours: Vec<NtnNeighbourParams>,
}

/// Source of the cell parameters at a virtual time (implemented later by `SatelliteNode`/`NtnGateway`).
pub trait NtnCellSource {
    fn cell_params(&self, now_us: u64) -> NtnCellParams;
}

/// Fixed parameters (tests, scenario files before the geometry engine is wired).
impl NtnCellSource for NtnCellParams {
    fn cell_params(&self, _now_us: u64) -> NtnCellParams {
        self.clone()
    }
}

fn ceil_u64(x: f64) -> u64 {
    let t = x as u64;
    if (t as f64) < x {
        t + 1
    } else {
        t
    }
}

/// `cellSpecificKoffset-r17` in slots of 15 kHz: `ceil(rtt_us / 1000) + margin` (`K_cell >= RTT`, D-N5).
pub fn cell_specific_koffset(max_cell_rtt_us: f64, margin_slots: u16) -> Result<u16, NtnError> {
    if !(max_cell_rtt_us >= 0.0) {
        return Err(NtnError::Range("cell RTT"));
    }
    let k = ceil_u64(max_cell_rtt_us / 1000.0) + u64::from(margin_slots);
    if !(1..=1023).contains(&k) {
        return Err(NtnError::Range("cellSpecificKoffset"));
    }
    Ok(k as u16)
}

/// `NTN-Config-r17` for the link parameters.
pub fn build_ntn_config(p: &NtnConfigParams) -> Result<NtnConfig, NtnError> {
    let ephemeris = match (p.satellite, p.format) {
        (SatelliteState::Ecef { pos_m, vel_mps }, EphemerisFormat::PositionVelocity) => EphemerisInfo::PositionVelocity(PositionVelocity::from_ecef(pos_m, vel_mps)?),
        (
            SatelliteState::Orbit { semi_major_axis_m, eccentricity, periapsis_rad, longitude_rad, inclination_rad, mean_anomaly_rad },
            EphemerisFormat::Orbital,
        ) => EphemerisInfo::Orbital(Orbital::from_elements(semi_major_axis_m, eccentricity, periapsis_rad, longitude_rad, inclination_rad, mean_anomaly_rad)?),
        // converting between ECEF state vectors and ECI elements is the geometry engine's job (WP-NTN01)
        _ => return Err(NtnError::Shape("satellite state does not match the broadcast ephemeris format")),
    };
    if let Some(k) = p.kmac_slots {
        if !(1..=512).contains(&k) {
            return Err(NtnError::Range("kmac"));
        }
    }
    Ok(NtnConfig {
        epoch_time: p.epoch_time,
        ul_sync_validity: Some(p.ul_sync_validity),
        cell_specific_koffset: Some(cell_specific_koffset(p.max_cell_rtt_us, p.koffset_margin_slots)?),
        kmac: p.kmac_slots,
        ta_info: Some(TaInfo::from_us(p.ta_common_us, p.ta_common_drift_us_per_s, p.ta_common_drift_variant_us_per_s2)?),
        polarization_dl: p.polarization_dl,
        polarization_ul: p.polarization_ul,
        ephemeris: Some(ephemeris),
        ta_report: p.ta_report,
        linear_polarization_dl: None,
        linear_polarization_ul: None,
    })
}

/// `SIB19-r17` for the cell parameters.
pub fn build_sib19(p: &NtnCellParams) -> Result<Sib19, NtnError> {
    let neigh = if p.neighbours.is_empty() {
        None
    } else {
        let mut l = Vec::new();
        for n in &p.neighbours {
            l.push(NtnNeighCell { ntn_config: Some(build_ntn_config(&n.config)?), carrier_freq: n.carrier_freq, phys_cell_id: n.phys_cell_id });
        }
        Some(l)
    };
    let reference_location = match p.reference_location_deg {
        Some((la, lo)) => Some(reference_location_ellipsoid_point(la, lo)?),
        None => None,
    };
    let distance_thresh = match p.distance_thresh_m {
        Some(d) => {
            let q = (d / DISTANCE_THRESH_STEP_M + 0.5) as i64;
            if d < 0.0 || q > 65525 {
                return Err(NtnError::Range("distanceThresh"));
            }
            Some(q as u16)
        }
        None => None,
    };
    Ok(Sib19 {
        ntn_config: Some(build_ntn_config(&p.config)?),
        t_service: p.t_service_10ms,
        reference_location,
        distance_thresh,
        ntn_neigh_cells: neigh,
        late_non_critical: None,
        ntn_neigh_cells_ext: None,
        ext: Vec::new(),
    })
}

fn strip_volatile(c: &mut NtnConfig) {
    c.epoch_time = None;
    c.ul_sync_validity = None;
    c.ta_info = None;
    c.ephemeris = None;
}

/// The SIB19 with every field excluded from SI-change detection removed: two SIB19 whose keys are equal differ
/// only by refreshable content (no `valueTag` change, no modification period).
pub fn si_change_key(s: &Sib19) -> Sib19 {
    let mut k = s.clone();
    if let Some(c) = k.ntn_config.as_mut() {
        strip_volatile(c);
    }
    for list in [k.ntn_neigh_cells.as_mut(), k.ntn_neigh_cells_ext.as_mut()].into_iter().flatten() {
        for n in list.iter_mut() {
            if let Some(c) = n.ntn_config.as_mut() {
                strip_volatile(c);
            }
        }
    }
    k.ext.retain(|(n, _)| *n != "movingReferenceLocation-r18");
    k
}

/// Result of one SIB19 refresh.
#[derive(Debug, Clone, PartialEq)]
pub struct Sib19Update {
    pub sib19: Sib19,
    /// SystemInformation (BCCH-DL-SCH) PDU carrying the SIB19.
    pub pdu: Vec<u8>,
    /// Current SIB1 `valueTag-r17` of the SIB19 mapping.
    pub value_tag: u8,
    /// SI content that takes part in change detection changed (valueTag incremented; needs the modification
    /// period / short message). `false` for pure ephemeris/epoch/TA/validity refreshes.
    pub si_changed: bool,
}

/// SIB19 generator of a cell: produces a fresh SIB19 each cycle and maintains the SIB1 `valueTag-r17`.
#[derive(Debug, Clone)]
pub struct Sib19Generator {
    /// SIB19 entry placement in SIB1 `si-SchedulingInfo-v1700` (period default rf256, `docs/ntn.md` 5.4).
    pub scheduling: Sib19Scheduling,
    last_key: Option<Sib19>,
    value_tag: u8,
}

impl Sib19Generator {
    pub fn new(scheduling: Sib19Scheduling) -> Self {
        Self { scheduling, last_key: None, value_tag: scheduling.value_tag.unwrap_or(0) }
    }

    /// Generate SIB19 for `now_us` from the source. The first call establishes the baseline (no change).
    pub fn refresh(&mut self, src: &dyn NtnCellSource, now_us: u64) -> Result<Sib19Update, NtnError> {
        let params = src.cell_params(now_us);
        let sib19 = build_sib19(&params)?;
        let key = si_change_key(&sib19);
        let changed = match &self.last_key {
            Some(prev) => *prev != key,
            None => false,
        };
        if changed {
            self.value_tag = (self.value_tag + 1) % 32;
        }
        self.last_key = Some(key);
        let pdu = encode_system_information_sib19(&sib19)?;
        Ok(Sib19Update { sib19, pdu, value_tag: self.value_tag, si_changed: changed })
    }

    /// Value of SIB1 `nonCriticalExtension` for the NTN cell: `cellBarredNTN = notBarred` and the SIB19 scheduling
    /// entry with the current `valueTag` (`NTN_MIB_CELL_BARRED` must be applied to the MIB).
    pub fn sib1_extension(&self) -> V {
        let mut s = self.scheduling;
        s.value_tag = Some(self.value_tag);
        sib1_ntn_extension_v(CellBarredNtn::NotBarred, Some(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rrc::engine::{decode, encode};
    use crate::rrc::sibs;

    /// GEO-S1 of `docs/ntn.md` 2.2: satellite at 0 E, 0 N, 42,164.137 km; feeder RTT 256.478 ms; UE-gNB RTT 506.670 ms
    /// plus 1.06 ms differential (450 km beam at 45 deg) -> cellSpecificKoffset 508.
    fn geo_s1() -> NtnCellParams {
        NtnCellParams {
            config: NtnConfigParams {
                satellite: SatelliteState::Ecef { pos_m: [42_164_137.0, 0.0, 0.0], vel_mps: [0.0, 0.0, 0.0] },
                format: EphemerisFormat::PositionVelocity,
                epoch_time: Some(EpochTime { sfn: 12, subframe: 0 }),
                ta_common_us: 256_478.0,
                ta_common_drift_us_per_s: 0.0,
                ta_common_drift_variant_us_per_s2: 0.0,
                max_cell_rtt_us: 506_670.0 + 1_060.0,
                koffset_margin_slots: 0,
                kmac_slots: None,
                ul_sync_validity: UlSyncValidity::S60,
                polarization_dl: Some(Polarization::Rhcp),
                polarization_ul: Some(Polarization::Rhcp),
                ta_report: true,
            },
            t_service_10ms: None,
            reference_location_deg: Some((40.0, 0.0)),
            distance_thresh_m: Some(250_000.0),
            neighbours: Vec::new(),
        }
    }

    #[test]
    fn geo_s1_koffset_is_508() {
        assert_eq!(cell_specific_koffset(506_670.0 + 1_060.0, 0).unwrap(), 508);
        assert_eq!(cell_specific_koffset(541_523.0, 0).unwrap(), 542); // worst case 10 deg both links (docs/ntn.md 5.1)
        assert_eq!(cell_specific_koffset(1000.0, 0).unwrap(), 1); // exact multiples do not round up
        assert_eq!(cell_specific_koffset(1000.5, 2).unwrap(), 4);
        assert!(cell_specific_koffset(1_024_000.0, 0).is_err());
        assert!(cell_specific_koffset(-1.0, 0).is_err());
        assert!(cell_specific_koffset(0.0, 0).is_err()); // K_offset 0 is not encodable (1..1023)
    }

    #[test]
    fn geo_s1_sib19_content() {
        let s = build_sib19(&geo_s1()).unwrap();
        let c = s.ntn_config.as_ref().unwrap();
        assert_eq!(c.cell_specific_koffset, Some(508));
        assert_eq!(c.kmac, None); // RP at the gNB: kmac absent (D-N5)
        assert!((c.ta_info.unwrap().common_us() - 256_478.0).abs() < 0.003);
        assert_eq!(s.distance_thresh, Some(5000));
        let EphemerisInfo::PositionVelocity(p) = c.ephemeris.unwrap() else { panic!() };
        assert!((p.position_m()[0] - 42_164_137.0).abs() < 0.65);
        // GEO in orbital format fits the 33-bit semi-major axis field (docs/ntn.md 5.4)
        let mut g = geo_s1();
        g.config.format = EphemerisFormat::Orbital;
        g.config.satellite = SatelliteState::Orbit { semi_major_axis_m: 42_164_137.0, eccentricity: 0.0, periapsis_rad: 0.0, longitude_rad: 0.0, inclination_rad: 0.0, mean_anomaly_rad: 0.0 };
        let s = build_sib19(&g).unwrap();
        let EphemerisInfo::Orbital(o) = s.ntn_config.unwrap().ephemeris.unwrap() else { panic!() };
        assert_eq!(o.semi_major_axis, 8_393_536_597);
        // format/state mismatch is refused
        let mut bad = geo_s1();
        bad.config.format = EphemerisFormat::Orbital;
        assert!(build_sib19(&bad).is_err());
        let mut bad = geo_s1();
        bad.config.kmac_slots = Some(0);
        assert!(build_sib19(&bad).is_err());
    }

    #[test]
    fn refresh_of_volatile_fields_keeps_value_tag_but_koffset_change_bumps_it() {
        let mut g = Sib19Generator::new(Sib19Scheduling::DEFAULT);
        let mut p = geo_s1();
        let u0 = g.refresh(&p, 0).unwrap();
        assert!(!u0.si_changed);
        let tag0 = u0.value_tag;
        // new epoch, ephemeris, common TA, drift and validity: no change
        p.config.epoch_time = Some(EpochTime { sfn: 300, subframe: 4 });
        p.config.satellite = SatelliteState::Ecef { pos_m: [42_164_137.0, 1_300.0, -650.0], vel_mps: [0.06, 0.12, 0.0] };
        p.config.ta_common_us = 256_500.0;
        p.config.ta_common_drift_us_per_s = 0.001;
        p.config.ul_sync_validity = UlSyncValidity::S120;
        let u1 = g.refresh(&p, 2_560_000).unwrap();
        assert!(!u1.si_changed);
        assert_eq!(u1.value_tag, tag0);
        assert_ne!(u1.sib19, u0.sib19);
        assert_ne!(u1.pdu, u0.pdu);
        // K_offset is part of change detection
        p.config.max_cell_rtt_us = 541_523.0;
        let u2 = g.refresh(&p, 5_120_000).unwrap();
        assert!(u2.si_changed);
        assert_eq!(u2.value_tag, (tag0 + 1) % 32);
        // polarisation, t-Service, kmac and the neighbour list are too
        for f in [
            (|p: &mut NtnCellParams| p.config.polarization_dl = Some(Polarization::Lhcp)) as fn(&mut NtnCellParams),
            |p| p.t_service_10ms = Some(123),
            |p| p.config.kmac_slots = Some(5),
            |p| p.neighbours.push(NtnNeighbourParams { config: p.config.clone(), carrier_freq: Some(437000), phys_cell_id: Some(2) }),
        ] {
            let mut q = p.clone();
            f(&mut q);
            let mut gg = Sib19Generator::new(Sib19Scheduling::DEFAULT);
            gg.refresh(&p, 0).unwrap();
            assert!(gg.refresh(&q, 1).unwrap().si_changed);
        }
        // value tag wraps at 32
        let mut gg = Sib19Generator::new(Sib19Scheduling { value_tag: Some(31), ..Sib19Scheduling::DEFAULT });
        gg.refresh(&p, 0).unwrap();
        p.t_service_10ms = Some(1);
        assert_eq!(gg.refresh(&p, 1).unwrap().value_tag, 0);
    }

    #[test]
    fn generated_pdu_round_trips_and_sib1_extension_is_consistent() {
        let mut g = Sib19Generator::new(Sib19Scheduling::DEFAULT);
        let u = g.refresh(&geo_s1(), 0).unwrap();
        assert_eq!(extract_sib19(&u.pdu).unwrap(), Some(u.sib19.clone()));
        let ext = g.sib1_extension();
        let sib1 = V::seq(vec![
            (
                "cellAccessRelatedInfo",
                V::seq(vec![(
                    "plmn-IdentityInfoList",
                    V::List(vec![V::seq(vec![
                        ("plmn-IdentityList", V::List(vec![V::seq(vec![("mnc", V::List(vec![V::Int(0), V::Int(1)]))])])),
                        ("cellIdentity", V::Bits(vec![0, 0, 0, 0, 0x10], 36)),
                        ("cellReservedForOperatorUse", V::Enum(1)),
                    ])]),
                )]),
            ),
            ("nonCriticalExtension", ext),
        ]);
        let (b, _) = encode(&sibs::SIB1, &sib1).unwrap();
        let back = decode(&sibs::SIB1, &b).unwrap();
        assert_eq!(sib1_cell_barred_ntn(&back), Some(CellBarredNtn::NotBarred));
        assert_eq!(sib1_sib19_scheduling(&back).unwrap().periodicity_frames(), 256);
        assert!(NTN_MIB_CELL_BARRED);
    }

    #[test]
    fn neighbour_cells_use_the_orbital_format() {
        let mut p = geo_s1();
        let mut n = p.config.clone();
        n.format = EphemerisFormat::Orbital;
        n.satellite = SatelliteState::Orbit { semi_major_axis_m: 42_164_137.0, eccentricity: 0.0001, periapsis_rad: 1.0, longitude_rad: 2.0, inclination_rad: 0.001, mean_anomaly_rad: 3.0 };
        p.neighbours.push(NtnNeighbourParams { config: n, carrier_freq: Some(437000), phys_cell_id: Some(77) });
        let s = build_sib19(&p).unwrap();
        let l = s.ntn_neigh_cells.as_ref().unwrap();
        assert_eq!(l.len(), 1);
        assert!(matches!(l[0].ntn_config.as_ref().unwrap().ephemeris, Some(EphemerisInfo::Orbital(_))));
        assert_eq!(decode_sib19(&encode_sib19(&s).unwrap()).unwrap(), s);
        // a fifth neighbour exceeds maxCellNTN-r17 = 4
        for i in 0..4 {
            p.neighbours.push(NtnNeighbourParams { config: p.config.clone(), carrier_freq: None, phys_cell_id: Some(i) });
        }
        assert!(encode_sib19(&build_sib19(&p).unwrap()).is_err());
    }
}
