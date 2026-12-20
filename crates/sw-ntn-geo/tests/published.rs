//! Published oracles (TS 38.101-5 Annex G, TR 38.821, docs/ntn.md 2.1/2.2) against the Rust engine.

use sw_ntn_geo::ie::*;
use sw_ntn_geo::ta::*;
use sw_ntn_geo::*;

const UE_LEO: Geodetic = Geodetic::new(25.08439333, 121.56076999, 0.0);

fn leo_state() -> State {
    PositionVelocity { x: -2654549, y: 4386991, z: 1594205, vx: 14581, vy: -34487, vz: 120182 }.decode()
}

#[test]
fn g41_state_vector_conversion_and_ue_position() {
    let s = leo_state();
    assert!((s.r - V3::new(-3450913.7, 5703088.3, 2072466.5)).norm() < 0.1, "{:?}", s.r);
    assert!((s.v - V3::new(874.86, -2069.22, 7210.92)).norm() < 0.01, "{:?}", s.v);
    let ue = Site::new(Earth::Wgs84, UE_LEO);
    // G.4.2 prints (-3025296.935779, 4925102.789830, 2687544.210048) m; the spec rounds E^2, we agree to 0.1 mm
    assert!((ue.ecef - V3::new(-3025296.935779, 4925102.789830, 2687544.210048)).norm() < 1e-3, "{:?}", ue.ecef);
}

#[test]
fn leo600_elevation_delay_doppler() {
    let s = leo_state();
    let ue = Site::new(Earth::Wgs84, UE_LEO);
    let lk = Link::new(s.r, s.v, ue.ecef);
    let look = Look::new(&ue, s.r);
    assert!((look.elevation_deg - 30.11).abs() < 0.01, "{}", look.elevation_deg);
    assert!((lk.delay_oneway * 1e3 - 3.60).abs() < 0.005, "{}", lk.delay_oneway * 1e3);
    assert!((lk.doppler_ppm() - 19.83).abs() < 0.005, "{}", lk.doppler_ppm());
    // the downlink/uplink delays differ from range/c by the receiver-movement term (v_eci . rho_hat / c ~ 1e-5)
    assert!((lk.delay_dl / lk.delay_oneway - 1.0).abs() < 3e-5 && lk.delay_dl != lk.delay_ul);
}

#[test]
fn g41_orbital_format_integers_and_elements() {
    let o = Orbital { semi_major_axis: 127437262, eccentricity: 625825, periapsis: 1514099, longitude: 88985152, inclination: 62744502, mean_anomaly: 11230448 };
    let el = o.decode();
    // published converted orbital elements (G.4.1): the integers reproduce them exactly with the TS 38.331 steps
    assert!((el.a - 7041480.926238).abs() < 1e-6, "{}", el.a);
    assert!((el.e - 0.00895555575).abs() < 1e-10);
    assert!((el.inc - 1.46884879182).abs() < 1e-10);
    assert!((el.raan - 2.08314240832).abs() < 1e-10);
    assert!((el.argp - 0.03544505759).abs() < 1e-10);
    assert!((el.m0 - 0.26290478768).abs() < 1e-10);
    // state-vector -> elements (step 1) agrees within one IE step, and the two formats give the same satellite
    let from_sv = Elements::from_state_ecef(leo_state().r, leo_state().v);
    assert!((from_sv.a - el.a).abs() < 0.01 && (from_sv.e - el.e).abs() < 1e-8);
    assert!((from_sv.inc - el.inc).abs() < 1e-8 && (from_sv.raan - el.raan).abs() < 1e-8);
    assert!((from_sv.argp - el.argp).abs() < 1e-8 && (from_sv.m0 - el.m0).abs() < 1e-8);
    let s0 = el.state_ecef(0.0);
    assert!((s0.r - leo_state().r).norm() < 2.0 && (s0.v - leo_state().v).norm() < 0.01);
    for t in [10.0, 100.0, 250.0] {
        let a = from_sv.state_ecef(t);
        let b = el.state_ecef(t);
        assert!((a.r - b.r).norm() < 5.0, "t={t}: {}", (a.r - b.r).norm());
    }
    // encode round trip of the published integers
    assert_eq!(Orbital::encode(&el).unwrap(), o);
    // state vector encode round trip: positionX -2654549 -> -3,450,913.7 m, velocityVX 14581 -> 874.86 m/s
    let pv = PositionVelocity::encode(&leo_state()).unwrap();
    assert_eq!((pv.x, pv.vx), (-2654549, 14581));
}

#[test]
fn g5_accuracy_gate_with_rate_limited_recomputation() {
    // Baseline: the engine evaluated every 1 ms. "Interp": the UE recomputes once per second (10x slower than the
    // 10 Hz limit) and interpolates linearly, as a rate-limited firmware would. G.5: mean abs Doppler error < 1 Hz
    // and mean abs delay error < 0.05 us, averaged over each second, for the whole 250 s LEO-600 pass.
    let el = Elements::from_state_ecef(leo_state().r, leo_state().v);
    let ue = Site::new(Earth::Wgs84, UE_LEO);
    let at = |t: f64| {
        let s = el.state_ecef(t);
        let l = Link::new(s.r, s.v, ue.ecef);
        (l.doppler_hz(2.0e9), l.delay_dl)
    };
    let (mut worst_dop, mut worst_del) = (0.0f64, 0.0f64);
    for sec in 0..250 {
        let (d0, y0) = at(sec as f64);
        let (d1, y1) = at(sec as f64 + 1.0);
        let (mut ed, mut ey) = (0.0, 0.0);
        for n in 1..=1000 {
            let f = n as f64 / 1000.0;
            let (db, yb) = at(sec as f64 + f);
            ed += (db - (d0 + (d1 - d0) * f)).abs();
            ey += (yb - (y0 + (y1 - y0) * f)).abs();
        }
        worst_dop = worst_dop.max(ed / 1000.0);
        worst_del = worst_del.max(ey / 1000.0);
    }
    assert!(worst_dop < 1.0, "mean abs Doppler error {worst_dop} Hz");
    assert!(worst_del < 0.05e-6, "mean abs delay error {worst_del} s");
    eprintln!("G.5: worst per-second mean abs Doppler error {worst_dop:.4} Hz, delay error {:.3e} us", worst_del * 1e6);
}

#[test]
fn geo_table_of_ntn_md_2_1() {
    // WGS-84 equatorial radius (docs/ntn.md 2.1 table)
    for (e, d_km, ow_ms, rtt_ms) in [(90.0, 35786.0, 119.369, 238.738), (45.0, 37412.2, 124.794, 249.587), (30.0, 38611.7, 128.795, 257.590),
                                      (20.0, 39554.5, 131.940, 263.879), (12.5, 40321.3, 134.497, 268.995), (10.0, 40586.1, 135.381, 270.761)] {
        let d = slant_range_flat(e, WGS84_A, GEO_SMA_M);
        assert!((d / 1e3 - d_km).abs() < 0.06, "{e}: {}", d / 1e3);
        assert!((d / C * 1e3 - ow_ms).abs() < 0.0006 && (2.0 * d / C * 1e3 - rtt_ms).abs() < 0.0012);
    }
    // 90 deg: 4 d/c = 477.477 ms (TR min 477.48)
    assert!((4.0 * slant_range_flat(90.0, WGS84_A, GEO_SMA_M) / C * 1e3 - 477.477).abs() < 0.001);
}

#[test]
fn tr38821_numbers_with_6371_km() {
    let r_orb = R_TR38821 + GEO_ALTITUDE_M;
    let d10 = slant_range_flat(10.0, R_TR38821, r_orb);
    assert!((d10 / 1e3 - 40581.2).abs() < 0.1, "{}", d10 / 1e3); // TR: 40,581 km
    assert!((4.0 * d10 / C * 1e3 - 541.46).abs() < 0.01); // TR: max RTT 541.46 ms
    assert!((4.0 * slant_range_flat(90.0, R_TR38821, r_orb) / C * 1e3 - 477.48).abs() < 0.01); // TR: min 477.48 ms
}

#[test]
fn geo_s1_scenario_numbers() {
    // docs/ntn.md 2.2 prints the values for a SPHERE of radius 6378.137 km; the WGS-84 ellipsoid gives 506.538 ms
    let sat = Elements::geo(0.0, 0.0).state_ecef(0.0);
    assert!((sat.r - V3::new(42_164_137.0, 0.0, 0.0)).norm() < 1e-3, "{:?}", sat.r);
    // the 42,164,137 m radius is not exactly synchronous (period 86,163.99 s vs 86,164.09 s sidereal): 3.9 mm/s residual
    assert!(sat.v.norm() < 0.005, "geostationary: ECEF velocity {:?}", sat.v);
    for (earth, ue_d, ue_el, gw_d, gw_el, rtt) in [
        (Earth::SPHERE_EQUATORIAL, 37_503.0, 43.72, 38_445.0, 31.89, 506.670),
        (Earth::Wgs84, 37_493.9, 43.756, 38_434.2, 31.927, 506.538),
    ] {
        let ue = Site::new(earth, Geodetic::new(40.0, 0.0, 0.0));
        let gw = Site::new(earth, Geodetic::new(50.0, 10.0, 0.0));
        let (lu, lg) = (Look::new(&ue, sat.r), Look::new(&gw, sat.r));
        assert!((lu.range / 1e3 - ue_d).abs() < 0.1 && (lu.elevation_deg - ue_el).abs() < 0.01, "{earth:?} UE {lu:?}");
        assert!((lg.range / 1e3 - gw_d).abs() < 0.1 && (lg.elevation_deg - gw_el).abs() < 0.01, "{earth:?} GW {lg:?}");
        assert!((2.0 * (lu.range + lg.range) / C * 1e3 - rtt).abs() < 0.002);
    }
}

#[test]
fn gateway_elevation_limit_for_ta_common() {
    assert!((TA_COMMON_MAX as f64 * STEP_TA_COMMON_S * 1e3 - 270.730).abs() < 0.001);
    let e = min_gateway_elevation_for_ta_common(WGS84_A, GEO_SMA_M);
    assert!((e - 10.044).abs() < 0.001, "{e}");
}

#[test]
fn koffset_derivation() {
    assert_eq!(cell_specific_koffset(0.50667 + 1.06e-3).unwrap(), 508); // docs/ntn.md 5.1 GEO-S1, 450 km beam at 45 deg
    assert_eq!(cell_specific_koffset(0.541523).unwrap(), 542); // 10 deg corner, both links
    assert_eq!(cell_specific_koffset(0.508).unwrap(), 508); // exact multiple does not round up
    assert!(cell_specific_koffset(1.2).is_err() && cell_specific_koffset(0.0).is_err());
    assert!(koffset_covers_rtt(508, 0.50667) && !koffset_covers_rtt(506, 0.50667));
    assert_eq!(k_mac(0.2565).unwrap(), 257);
}

#[test]
fn footprint_differential_delay_matches_ntn_md() {
    // beam centre at 45 / 10 deg elevation seen from a GEO satellite at 0N 0E; docs/ntn.md 2.1 table (R_E 6371 km)
    let sat = Elements::geo(0.0, 0.0).state_ecef(0.0).r;
    let centre_at = |elev: f64| {
        let (mut lo, mut hi) = (0.0f64, 80.0f64);
        for _ in 0..60 {
            let mid = 0.5 * (lo + hi);
            let site = Site::new(Earth::SPHERE_TR38821, Geodetic::new(mid, 0.0, 0.0));
            if Look::new(&site, sat).elevation_deg > elev { lo = mid } else { hi = mid }
        }
        Geodetic::new(lo, 0.0, 0.0)
    };
    for (d_km, e, want_ms) in [(250.0, 10.0, 0.82), (250.0, 45.0, 0.59), (450.0, 10.0, 1.48), (450.0, 45.0, 1.06), (1000.0, 10.0, 3.28), (1000.0, 45.0, 2.36), (3500.0, 10.0, 11.34), (3500.0, 45.0, 8.11)] {
        let dd = footprint_differential_delay(Earth::SPHERE_TR38821, sat, centre_at(e), d_km * 1e3, 720) * 1e3;
        assert!((dd - want_ms).abs() < 0.006, "{d_km} km at {e} deg: {dd} vs {want_ms}");
    }
}

#[test]
fn inclined_geo_doppler_envelope() {
    // docs/ntn.md 2.3: UE at 45 N, same longitude, 2 GHz: peak Doppler 1.0 deg -> 42.6 Hz, 3.0 deg -> 127.8 Hz,
    // 0.1 deg -> 4.3 Hz (figures computed there with the sidereal rate and a circular inclined orbit).
    let ue = Site::new(Earth::SPHERE_EQUATORIAL, Geodetic::new(45.0, 0.0, 0.0));
    for (inc, want_hz) in [(0.1, 4.3), (1.0, 42.6), (3.0, 127.8)] {
        let el = Elements::geo(0.0, inc);
        let mut peak = 0.0f64;
        let mut t = 0.0;
        while t < 86_164.0 {
            let s = el.state_ecef(t);
            peak = peak.max(Link::new(s.r, s.v, ue.ecef).doppler_hz(2.0e9).abs());
            t += 60.0;
        }
        assert!((peak - want_hz).abs() / want_hz < 0.05, "i={inc}: peak {peak} Hz vs {want_hz}");
    }
}

#[test]
fn arbitrary_altitude_38000_km() {
    // docs/ntn.md 10: radius 44,378 km, period about 25.8 h, nadir one-way delay 126.8 ms, drifts ~1 deg/h westwards
    let el = Elements::circular_equatorial(38_000_000.0, 0.0);
    assert!((el.period_s() / 3600.0 - 25.8).abs() < 0.1, "{}", el.period_s() / 3600.0);
    let s = el.state_ecef(0.0);
    assert!((s.r.norm() / 1e3 - 44_378.137).abs() < 0.01);
    let nadir = (s.r - Site::new(Earth::SPHERE_EQUATORIAL, Geodetic::new(0.0, 0.0, 0.0)).ecef).norm() / C * 1e3;
    assert!((nadir - 126.75).abs() < 0.1, "{nadir}");
    let s1 = el.state_ecef(3600.0);
    let lon_drift = Earth::Wgs84.to_geodetic(s1.r).lon_deg;
    assert!(lon_drift < -0.5 && lon_drift > -1.5, "{lon_drift} deg/h should be about -1");
    // the SIB19 formats cannot carry it: a above 6.5e6 + 8589934591 * 4.249e-3 = 43.0e6 m, and the 38,000 km orbit
    // radius 44.378e6 m does not fit semiMajorAxis (33 bits); the state-vector format needs each ECEF axis < 43.6e6 m
    assert_eq!(Orbital::encode(&el), Err(IeError::OutOfRange("semiMajorAxis")));
    assert_eq!(PositionVelocity::encode(&el.state_ecef(0.0)), Err(IeError::OutOfRange("positionX")));
    // while a GEO fits both formats (docs/ntn.md 5.4: field = 8,393,536,597)
    let geo = Elements::geo(0.0, 0.0);
    assert_eq!(Orbital::encode(&geo).unwrap().semi_major_axis, 8_393_536_597);
    assert!(PositionVelocity::encode(&geo.state_ecef(0.0)).is_ok());
}

#[test]
fn geo_sidereal_period_and_station_keeping() {
    let el = Elements::geo(10.0, 0.0);
    assert!((el.period_s() - 86_163.99).abs() < 0.05, "{}", el.period_s());
    // stays over 10 E: ECEF drift over a day is below a metre per second and the position barely moves
    let s = el.state_ecef(43_200.0);
    let g = Earth::Wgs84.to_geodetic(s.r);
    assert!((g.lon_deg - 10.0).abs() < 0.02 && g.lat_deg.abs() < 1e-6, "{g:?}");
}

#[test]
fn common_ta_polynomial_tracks_geometry() {
    // an inclined GEO: Delay_common from the quantised TA-Info follows the true feeder delay over +-30 s
    let el = Elements::geo(0.0, 3.0);
    let gw = Site::new(Earth::Wgs84, Geodetic::new(50.0, 10.0, 0.0));
    let t0 = 1000.0;
    let terms = CommonTaTerms::from_geometry(el.state_ecef(t0), el.accel_ecef(t0), gw.ecef);
    let info = TaInfo::encode(&terms).unwrap();
    for dt in [-30.0, -10.0, 0.0, 10.0, 30.0] {
        let s = el.state_ecef(t0 + dt);
        let truth = (s.r - gw.ecef).norm() / C;
        let model = info.delay_common(dt);
        assert!((truth - model).abs() < 0.02e-6, "dt={dt}: {} ns", (truth - model) * 1e9);
    }
    // quantisation: ta-Common step 4.072 ns bounds the error at the epoch (one-way: half the step)
    assert!((info.delay_common(0.0) - (el.state_ecef(t0).r - gw.ecef).norm() / C).abs() < 2.1e-9);
    // IE ranges
    let bad = CommonTaTerms { ta_s: 0.3, ..Default::default() };
    assert_eq!(TaInfo::encode(&bad), Err(IeError::OutOfRange("ta-Common")));
}

#[test]
fn uplink_timing_terms_of_geo_s1() {
    let sat = Elements::geo(0.0, 0.0).state_ecef(0.0);
    let earth = Earth::SPHERE_EQUATORIAL;
    let ue = Site::new(earth, Geodetic::new(40.0, 0.0, 0.0));
    let gw = Site::new(earth, Geodetic::new(50.0, 10.0, 0.0));
    let info = TaInfo::encode(&CommonTaTerms::from_geometry(sat, Elements::geo(0.0, 0.0).accel_ecef(0.0), gw.ecef)).unwrap();
    let t = UplinkTiming::from_geometry(sat.r, ue.ecef, &info, 0.0, 0.0, 0.0);
    // docs/ntn.md 2.2: service RTT 250.193 ms, feeder RTT 256.478 ms
    assert!((t.adj_ue_s * 1e3 - 250.193).abs() < 0.002, "{}", t.adj_ue_s * 1e3);
    assert!((t.adj_common_s * 1e3 - 256.478).abs() < 0.002, "{}", t.adj_common_s * 1e3);
    assert!((t.t_ta_s() * 1e3 - 506.670).abs() < 0.003);
    // at 15.36 MS/s one sample is 65.1 ns: the quantisation of ta-Common (4.072 ns) is far below it
    assert_eq!(seconds_to_samples(t.t_ta_s(), 15.36e6), (t.t_ta_s() * 15.36e6).round() as i64);
}

#[test]
fn geodetic_round_trip() {
    for earth in [Earth::Wgs84, Earth::SPHERE_TR38821] {
        for (la, lo, h) in [(0.0, 0.0, 0.0), (45.0, 90.0, 100.0), (-33.5, -70.2, 2500.0), (80.0, 179.0, 10.0), (-89.0, 5.0, 0.0)] {
            let g = Geodetic::new(la, lo, h);
            let r = earth.to_geodetic(earth.to_ecef(g));
            assert!((r.lat_deg - la).abs() < 1e-9 && (r.lon_deg - lo).abs() < 1e-9 && (r.alt_m - h).abs() < 1e-3, "{earth:?} {g:?} -> {r:?}");
        }
    }
}

#[test]
fn ie_ranges_and_inclination_sign_rule() {
    // inclination above pi/2 encodes as a negative field + pi (TS 38.331)
    let el = Elements::new(7.0e6, 0.001, 2.0, 1.0, 0.5, 0.1);
    let o = Orbital::encode(&el).unwrap();
    assert!(o.inclination < 0);
    assert!((o.decode().inc - 2.0).abs() < 2.4e-8);
    assert_eq!(Orbital::encode(&Elements::new(7.0e6, 0.02, 1.0, 0.0, 0.0, 0.0)), Err(IeError::OutOfRange("eccentricity")));
    assert_eq!(PositionVelocity::encode(&State { r: V3::new(5.0e7, 0.0, 0.0), v: V3::ZERO }), Err(IeError::OutOfRange("positionX")));
    assert_eq!(PositionVelocity::encode(&State { r: V3::ZERO, v: V3::new(1.0e4, 0.0, 0.0) }), Err(IeError::OutOfRange("velocityVX")));
}

#[test]
fn ue_solution_is_rate_limited_and_matches_the_direct_computation() {
    use sw_ntn_geo::ue::*;
    let el = Elements::geo(0.0, 3.0);
    let gw = Site::new(Earth::Wgs84, Geodetic::new(50.0, 10.0, 0.0));
    let t0 = 100.0;
    let info = TaInfo::encode(&CommonTaTerms::from_geometry(el.state_ecef(t0), el.accel_ecef(t0), gw.ecef)).unwrap();
    let eph = EphemerisInfo::Orbital(Orbital::encode(&Elements::from_state_ecef(el.state_ecef(t0).r, el.state_ecef(t0).v)).unwrap());
    let sat = ServingSatellite::from_sib19(t0, &eph, info);
    let ue = Site::new(Earth::Wgs84, Geodetic::new(40.0, 0.0, 0.0));
    let (fdl, ful) = (2.185e9, 1.995e9);
    let s = sat.solve(t0 + 30.0, &ue, fdl, ful);
    // direct: the true satellite 30 s after the epoch (the broadcast ephemeris is quantised: tens of metres at most)
    let truth = Link::new(el.state_ecef(t0 + 30.0).r, el.state_ecef(t0 + 30.0).v, ue.ecef);
    assert!((s.link.range - truth.range).abs() < 30.0, "{}", s.link.range - truth.range);
    assert!((s.service_rtt_s - 2.0 * s.link.range / C).abs() < 1e-15);
    assert!((s.doppler_dl_hz - truth.doppler_hz(fdl)).abs() < 0.05, "{} Hz", s.doppler_dl_hz - truth.doppler_hz(fdl));
    assert_eq!(s.doppler_ul_precomp_hz, -s.link.doppler_hz(ful));
    // common RTT: 2 Delay_common tracks the feeder round trip
    let feeder = 2.0 * (el.state_ecef(t0 + 30.0).r - gw.ecef).norm() / C;
    assert!((s.common_rtt_s - feeder).abs() < 0.05e-6, "{} ns", (s.common_rtt_s - feeder) * 1e9);
    // rate limit: at most 10 recomputations per second, cached in between
    let mut rl = RateLimited::default();
    for k in 0..100 {
        rl.get(&sat, t0 + k as f64 * 0.01, &ue, fdl, ful); // 100 Hz asks over 1 s
    }
    assert_eq!(rl.recomputes, 10);
}

#[test]
fn geo_profile_constants_of_ntn_md() {
    use sw_ntn_geo::profile::*;
    let p = GEO_PROFILE;
    // docs/ntn.md 5.4-5.7: every request/response timer must exceed the 0.48-0.54 s round trip
    assert_eq!((p.rrc.t300_ms, p.rrc.t301_ms, p.rrc.t304_ms, p.rrc.t310_ms, p.rrc.t311_ms, p.rrc.t319_ms), (2000, 2000, 2000, 4000, 3000, 2000));
    assert_eq!((p.rlc_t_poll_retransmit_ms, p.rlc_t_status_prohibit_ms, p.pdcp_t_reordering_ms, p.pdcp_discard_timer_ms), (1000, 800, 1500, None));
    assert_eq!((p.harq_processes, p.harq_process_number_bits, p.ul_sync_validity_s, p.sib19_period_rf, p.gnss_cold_start_max_s), (32, 5, 60, 256, 100));
    // TS 24.501 V19.8.0 satellite values: T3510 27 s, T3550 11 s, T3580 21 s, T3592 22 s; terrestrial for comparison
    let (n, t) = (p.nas, NasTimers::TERRESTRIAL);
    assert_eq!((n.t3510, n.amf_t3522_t3550_t3555_t3560_t3565_t3570, n.t3580_t3581_t3582, n.t3591_t3592), (27, 11, 21, 22));
    assert_eq!((t.t3510, t.amf_t3522_t3550_t3555_t3560_t3565_t3570, t.t3580_t3581_t3582, t.t3591_t3592), (15, 6, 16, 16));
    // the RRC timers cover the maximum round trip with margin; T3510 covers it plus the 100 s GNSS cold start only
    // because it starts at transmission (24.501 5.1.1 NOTE), so the 100 s is NOT added to it
    assert!(p.rrc.t300_ms as f64 > 541.5 && p.rrc.t310_ms > p.rrc.t300_ms);
}
