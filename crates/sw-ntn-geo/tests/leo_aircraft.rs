//! Scenario LEO-AIRCRAFT (sw-ntn-geo leo.rs) against the independent Python reference `tools/ref/leo_aircraft_ref.py`:
//! Walker-delta 53 deg: 1584/72/1 at 500 km (MODEL), an aircraft at Mach 10 at 30 km (ISA speed of sound, 3018 m/s) flying
//! east from 40 N 0 E on a sphere of the WGS-84 equatorial radius, elevation mask 20 deg (MODEL), the router tracks the five
//! highest satellites. Expected values are the reference's output (rerun the script to regenerate them).

use sw_ntn_geo::leo::*;
use sw_ntn_geo::{Earth, Geodetic};

const W: Walker = Walker { total: 1584, planes: 72, phasing: 1, inclination_deg: 53.0, altitude_m: 500e3 };

fn track() -> GreatCircleTrack {
    GreatCircleTrack { start: Geodetic { lat_deg: 40.0, lon_deg: 0.0, alt_m: 30e3 }, heading_deg: 90.0, speed_mps: 10.0 * isa_speed_of_sound(30e3), earth: Earth::SPHERE_EQUATORIAL }
}

/// (t, visible above 20 deg, five highest (index, elevation deg), DL light time s, DL Doppler Hz at 2185 MHz of the highest,
/// UL light time s, UL Doppler Hz at 1995 MHz)
#[allow(clippy::type_complexity)]
const REF: &[(f64, u32, &[(u32, f64)], f64, f64, f64, f64)] = &[
    (0.0, 11, &[(975, 69.78536), (997, 49.558162), (1432, 42.240719), (1454, 38.577814), (953, 36.399441)], 0.0016629993297759742, 12097.860432811469, 0.0016629730471829016, 11043.21775969641),
    (60.0, 14, &[(975, 72.412219), (1432, 69.423113), (953, 44.228917), (1454, 44.07298), (997, 39.488875)], 0.0016390116750783616, -10550.117468250963, 0.0016390303881764889, -9635.389033320063),
    (300.0, 14, &[(1018, 84.501468), (1475, 69.397613), (996, 44.754225), (1497, 44.43774), (1040, 41.244035)], 0.0015744965835828774, -3205.7525937195796, 0.001574503455075614, -2929.64741899715),
    (900.0, 11, &[(1082, 70.981643), (1104, 50.964625), (43, 39.483768), (65, 36.113242), (1060, 33.847149)], 0.001651595762041511, 262.10310706820115, 0.0016515863317409262, 236.71589273743797),
    (1800.0, 10, &[(193, 64.55977), (215, 44.328794), (1189, 42.542317), (1167, 37.669702), (171, 31.371025)], 0.0017228684067306028, -13389.6455487309, 0.0017228742840821843, -12228.583692298067),
];

#[test]
fn mach_10_at_30_km_is_3018_m_per_s() {
    assert!((isa_speed_of_sound(30e3) - 301.80).abs() < 0.01, "{}", isa_speed_of_sound(30e3));
    assert!((isa_speed_of_sound(0.0) - 340.29).abs() < 0.01);
    assert!((track().speed_mps - 3018.025).abs() < 0.01);
    // the track keeps its speed: |v_ecef| = ground speed (no Earth rotation in ECEF velocity)
    let v = track().velocity_ecef(600.0).norm();
    assert!((v - 3018.025).abs() < 1e-3, "{v}");
}

#[test]
fn visibility_and_the_five_tracked_satellites_match_the_reference() {
    for (t, visible, top, ..) in REF {
        let p = track().ecef(*t);
        assert_eq!(visible_count(&W, *t, p, 20.0), *visible, "t = {t}");
        let mut out = [(0u32, 0.0f64); 5];
        let n = tracked(&W, *t, p, 20.0, &mut out);
        assert_eq!(n, 5, "always five satellites in the router's view at t = {t}");
        for (k, ((i, e), (ri, re))) in out.iter().zip(top.iter()).enumerate() {
            assert_eq!(i, ri, "satellite {k} at t = {t}");
            assert!((e - re).abs() < 1e-5, "elevation {e} vs {re} at t = {t}");
        }
    }
}

#[test]
fn exact_doppler_and_light_time_match_the_reference() {
    for (t, _, top, dl_tau, dl_hz, ul_tau, ul_hz) in REF {
        let el = W.elements(top[0].0);
        let (p, v) = (track().ecef(*t), track().velocity_ecef(*t));
        let d = downlink(&el, *t, p, v, 2185e6);
        assert!((d.tau_s - dl_tau).abs() < 1e-11, "DL light time {} vs {dl_tau}", d.tau_s);
        assert!((d.doppler_hz - dl_hz).abs() < 0.01, "DL Doppler {} vs {dl_hz} Hz at t = {t}", d.doppler_hz);
        let u = uplink(&el, *t, p, v, 1995e6);
        assert!((u.tau_s - ul_tau).abs() < 1e-11, "UL light time {} vs {ul_tau}", u.tau_s);
        assert!((u.doppler_hz - ul_hz).abs() < 0.01, "UL Doppler {} vs {ul_hz} Hz at t = {t}", u.doppler_hz);
        // the first-order G.3.3 value differs from the exact one only by light-time and relativistic terms: a few Hz
        assert!((d.doppler_hz - d.doppler_first_order_hz).abs() < 10.0, "{d:?}");
        // gravitational blue shift going down: ~0.11 Hz at 2185 MHz from 500 km
        assert!(d.gravity_hz > 0.09 && d.gravity_hz < 0.13, "{}", d.gravity_hz);
    }
}

#[test]
fn aircraft_velocity_contributes_its_line_of_sight_share() {
    // same instant, the terminal at rest versus at Mach 10: the difference is the aircraft's velocity projected on the line of
    // sight (up to 3018 m/s -> +-22 kHz at 2185 MHz)
    let t = 60.0;
    let el = W.elements(REF[1].2[0].0);
    let p = track().ecef(t);
    let moving = downlink(&el, t, p, track().velocity_ecef(t), 2185e6);
    let still = downlink(&el, t, p, sw_ntn_geo::V3::new(0.0, 0.0, 0.0), 2185e6);
    let diff = moving.doppler_hz - still.doppler_hz;
    assert!(diff.abs() > 100.0 && diff.abs() < 3018.1 / 299_792_458.0 * 2185e6, "{diff}");
}
