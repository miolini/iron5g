//! Rust engine vs the independent Python reference (`tools/ref/ntn_geometry_ref.py`) on 1000 random
//! (elements, time, UE position, gateway) points: satellite and UE positions to 1 mm, derived quantities to
//! 1e-12 relative (plus a floor of 1e-9 of the unit for values that are differences of large products:
//! range rate m/s, Doppler Hz, angles deg).

use sw_ntn_geo::ta::CommonTaTerms;
use sw_ntn_geo::*;

type Vecs = Vec<(Vec<f64>, Vec<f64>)>;

fn load() -> Vecs {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../tools/ref/ntn_geometry_vectors.txt");
    let text = std::fs::read_to_string(path).expect("tools/ref/ntn_geometry_vectors.txt (regenerate: ntn_geometry_ref.py vectors)");
    text.lines()
        .filter(|l| l.starts_with("V "))
        .map(|l| {
            let (a, b) = l[2..].split_once('|').unwrap();
            let p = |s: &str| s.split_whitespace().map(|x| x.parse::<f64>().unwrap()).collect::<Vec<_>>();
            (p(a), p(b))
        })
        .collect()
}

fn close(name: &str, k: usize, got: f64, want: f64, rel: f64, floor: f64, worst: &mut f64) {
    let e = (got - want).abs() / (want.abs() + floor / rel);
    *worst = worst.max(e / rel);
    assert!(e <= rel, "vector {k}: {name} {got:?} vs reference {want:?} (error {e:e} > {rel:e} relative)");
}

#[test]
fn rust_matches_python_reference_on_1000_points() {
    let vecs = load();
    assert_eq!(vecs.len(), 1000);
    let (mut worst_pos, mut worst) = (0.0f64, 0.0f64);
    for (k, (i, o)) in vecs.iter().enumerate() {
        let earth = match i[0] as u32 {
            0 => Earth::Wgs84,
            1 => Earth::SPHERE_TR38821,
            _ => Earth::SPHERE_EQUATORIAL,
        };
        let el = Elements::new(i[1], i[2], i[3], i[4], i[5], i[6]);
        let (t, fc) = (i[7], i[11]);
        let ue = Site::new(earth, Geodetic::new(i[8], i[9], i[10]));
        let gw = Site::new(earth, Geodetic::new(i[12], i[13], 0.0));
        let st = el.state_ecef(t);
        let dp = (st.r - V3::new(o[0], o[1], o[2])).norm();
        worst_pos = worst_pos.max(dp);
        assert!(dp < 1e-3, "vector {k}: satellite position differs by {dp} m");
        let dpu = (ue.ecef - V3::new(o[6], o[7], o[8])).norm();
        assert!(dpu < 1e-3, "vector {k}: UE position differs by {dpu} m");
        let dv = (st.v - V3::new(o[3], o[4], o[5])).norm();
        assert!(dv < 1e-9, "vector {k}: satellite velocity differs by {dv} m/s");
        let lk = Link::new(st.r, st.v, ue.ecef);
        let look = Look::new(&ue, st.r);
        let r = 1e-12;
        close("range", k, lk.range, o[9], r, 0.0, &mut worst);
        close("range rate", k, lk.range_rate, o[10], r, 1e-9, &mut worst);
        close("elevation", k, look.elevation_deg, o[11], r, 1e-9, &mut worst);
        close("azimuth", k, look.azimuth_deg, o[12], r, 1e-9, &mut worst);
        close("doppler", k, lk.doppler_hz(fc), o[13], r, 1e-9, &mut worst);
        close("delay one-way", k, lk.delay_oneway, o[14], r, 0.0, &mut worst);
        close("delay DL (G.3.2)", k, lk.delay_dl, o[15], r, 0.0, &mut worst);
        close("delay UL (G.3.2)", k, lk.delay_ul, o[16], r, 0.0, &mut worst);
        close("gateway range", k, (st.r - gw.ecef).norm(), o[17], r, 0.0, &mut worst);
        // common TA terms: the reference differentiates numerically (0.5 s central difference of the ECEF velocity),
        // the Rust side uses the analytic acceleration, so the variant is compared at 1e-6 relative
        let terms = CommonTaTerms::from_geometry(st, el.accel_ecef(t), gw.ecef);
        close("ta-Common seconds", k, terms.ta_s, o[18], r, 0.0, &mut worst);
        close("ta drift", k, terms.drift, o[19], r, 1e-18, &mut worst);
        let (e, f) = ((terms.variant - o[20]).abs(), 1e-6 * o[20].abs() + 1e-15);
        assert!(e <= f, "vector {k}: ta variant {} vs {} ", terms.variant, o[20]);
    }
    eprintln!("worst position error {worst_pos:e} m; worst derived error {:.3} of the 1e-12 gate", worst);
}
