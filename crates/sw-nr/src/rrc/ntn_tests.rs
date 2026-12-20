//! WP-NTN02 tests: SIB19 / NTN-Config codec, TS 38.101-5 Annex G.4.1 vectors, tshark `nr-rrc` oracle.
//!
//! Independent evidence: Wireshark's `nr-rrc` dissector decodes every PDU built here (no malformed or
//! error-level expert items; every leaf compared by name and value), and the numeric conversions are
//! checked against the values printed in TS 38.101-5 V19.6.0 G.4.1.
use super::engine::*;
use super::ies_ntn as ies;
use super::ntn::*;
use super::oracle;
use super::sibs;

fn close(a: f64, b: f64, tol: f64) -> bool {
    (a - b).abs() <= tol
}

fn annex_g_state_vector() -> PositionVelocity {
    // TS 38.101-5 Table G.4.1-1 (LEO-600 maximum Doppler, state vector format).
    PositionVelocity { x: -2654549, y: 4386991, z: 1594205, vx: 14581, vy: -34487, vz: 120182 }
}

fn annex_g_orbital() -> Orbital {
    // TS 38.101-5 Table G.4.1-2 (same satellite, orbital parameter format).
    Orbital { semi_major_axis: 127437262, eccentricity: 625825, periapsis: 1514099, longitude: 88985152, inclination: 62744502, mean_anomaly: 11230448 }
}

fn full_cfg() -> NtnConfig {
    NtnConfig {
        epoch_time: Some(EpochTime { sfn: 513, subframe: 7 }),
        ul_sync_validity: Some(UlSyncValidity::S60),
        cell_specific_koffset: Some(508),
        kmac: Some(3),
        ta_info: Some(TaInfo { ta_common: 62_815_000, ta_common_drift: Some(-1234), ta_common_drift_variant: Some(77) }),
        polarization_dl: Some(Polarization::Rhcp),
        polarization_ul: Some(Polarization::Lhcp),
        ephemeris: Some(EphemerisInfo::PositionVelocity(annex_g_state_vector())),
        ta_report: true,
        linear_polarization_dl: None,
        linear_polarization_ul: None,
    }
}

fn full_sib19() -> Sib19 {
    let mut orbital_cfg = full_cfg();
    orbital_cfg.ephemeris = Some(EphemerisInfo::Orbital(annex_g_orbital()));
    orbital_cfg.epoch_time = None;
    Sib19 {
        ntn_config: Some(full_cfg()),
        t_service: Some(0x7F_FFFF_FFFF),
        reference_location: Some(reference_location_ellipsoid_point(40.0, 0.0).unwrap()),
        distance_thresh: Some(400),
        ntn_neigh_cells: Some(vec![
            NtnNeighCell { ntn_config: Some(orbital_cfg), carrier_freq: Some(437000), phys_cell_id: Some(11) },
            NtnNeighCell { ntn_config: None, carrier_freq: None, phys_cell_id: Some(1007) },
        ]),
        late_non_critical: None,
        ntn_neigh_cells_ext: Some(vec![NtnNeighCell { ntn_config: None, carrier_freq: Some(3279165), phys_cell_id: None }]),
        ext: vec![],
    }
}

// ---- Annex G.4.1 conversion vectors -------------------------------------------------------

#[test]
fn annex_g_state_vector_converts_to_published_ecef() {
    let p = annex_g_state_vector();
    let (pos, vel) = (p.position_m(), p.velocity_mps());
    // Published: (-3450913.7, 5703088.3, 2072466.5) m and (874.86, -2069.22, 7210.92) m/s.
    assert!(close(pos[0], -3_450_913.7, 0.05), "{pos:?}");
    assert!(close(pos[1], 5_703_088.3, 0.05), "{pos:?}");
    assert!(close(pos[2], 2_072_466.5, 0.05), "{pos:?}");
    assert!(close(vel[0], 874.86, 0.005), "{vel:?}");
    assert!(close(vel[1], -2069.22, 0.005), "{vel:?}");
    assert!(close(vel[2], 7210.92, 0.005), "{vel:?}");
    // and back: the published ECEF values quantise to the published fields
    assert_eq!(PositionVelocity::from_ecef([-3_450_913.7, 5_703_088.3, 2_072_466.5], [874.86, -2069.22, 7210.92]).unwrap(), p);
}

#[test]
fn annex_g_orbital_converts_to_published_elements() {
    let o = annex_g_orbital();
    assert!(close(o.semi_major_axis_m(), 7_041_480.926238, 1e-6), "{}", o.semi_major_axis_m());
    assert!(close(o.eccentricity_value(), 0.00895555575, 1e-11), "{}", o.eccentricity_value());
    assert!(close(o.inclination_rad(), 1.46884879182, 1e-10), "{}", o.inclination_rad());
    assert!(close(o.longitude_rad(), 2.08314240832, 1e-10), "{}", o.longitude_rad());
    assert!(close(o.periapsis_rad(), 0.03544505759, 1e-10), "{}", o.periapsis_rad());
    assert!(close(o.mean_anomaly_rad(), 0.26290478768, 1e-10), "{}", o.mean_anomaly_rad());
    // the published elements quantise to the published fields
    let back = Orbital::from_elements(7_041_480.926238, 0.00895555575, 0.03544505759, 2.08314240832, 1.46884879182, 0.26290478768).unwrap();
    assert_eq!(back, o);
}

#[test]
fn inclination_sign_rule_adds_pi_for_negative_fields() {
    // negative field: value = field * step + pi (EphemerisInfo field description)
    let o = Orbital { semi_major_axis: 0, eccentricity: 0, periapsis: 0, longitude: 0, inclination: -1000, mean_anomaly: 0 };
    assert!(close(o.inclination_rad(), -1000.0 * 2.341e-8 + core::f64::consts::PI, 1e-12));
    // encode side: 2.8 rad lies above pi/2 and takes the negative branch, 1.0 rad the positive one
    let hi = Orbital::from_elements(42_164_137.0, 0.0, 0.0, 0.0, 2.8, 0.0).unwrap();
    assert!(hi.inclination < 0);
    assert!(close(hi.inclination_rad(), 2.8, 2.341e-8));
    let lo = Orbital::from_elements(42_164_137.0, 0.0, 0.0, 0.0, 1.0, 0.0).unwrap();
    assert!(lo.inclination > 0);
    assert!(close(lo.inclination_rad(), 1.0, 2.341e-8));
    // extremes of the field range survive a PDU round trip
    for inc in [-67108864, -1, 0, 1, 67108863] {
        let o = Orbital { inclination: inc, ..o };
        let s = Sib19 { ntn_config: Some(NtnConfig { ephemeris: Some(EphemerisInfo::Orbital(o)), ..Default::default() }), ..Default::default() };
        let back = decode_sib19(&encode_sib19(&s).unwrap()).unwrap();
        assert_eq!(back, s);
    }
    assert!(Orbital::from_elements(42_164_137.0, 0.0, 0.0, 0.0, 3.5, 0.0).is_err());
}

#[test]
fn geo_orbit_fits_the_33_bit_semi_major_axis_field() {
    // docs/ntn.md 5.4: (42,164,137 - 6,500,000) / 4.249e-3 = 8,393,536,597 < 8,589,934,591
    let o = Orbital::from_elements(42_164_137.0, 0.0, 0.0, 0.0, 0.0, 0.0).unwrap();
    assert_eq!(o.semi_major_axis, 8_393_536_597);
    assert!(o.semi_major_axis <= 8_589_934_591);
    assert!(close(o.semi_major_axis_m(), 42_164_137.0, 4.249e-3 / 2.0 + 1e-6));
    // the largest encodable axis is 6,500,000 + 8589934591 * 4.249e-3 = 42,998,632.077 m
    assert!(close(Orbital { semi_major_axis: 8_589_934_591, ..o }.semi_major_axis_m(), 42_998_632.077, 0.001));
    assert!(Orbital::from_elements(43_100_000.0, 0.0, 0.0, 0.0, 0.0, 0.0).is_err());
    assert!(Orbital::from_elements(6_000_000.0, 0.0, 0.0, 0.0, 0.0, 0.0).is_err());
}

#[test]
fn ta_info_units_and_range() {
    // ta-Common max 66,485,757 steps of 4.072e-3 us = 270.73 ms (docs/ntn.md 5.1)
    let t = TaInfo { ta_common: 66_485_757, ta_common_drift: None, ta_common_drift_variant: None };
    assert!(close(t.common_us(), 270_730.0025, 0.001), "{}", t.common_us());
    // GEO-S1 feeder RTT 256.478 ms
    let g = TaInfo::from_us(256_478.0, -0.4, 0.002).unwrap();
    assert!(close(g.common_us(), 256_478.0, 0.003));
    assert_eq!(g.ta_common_drift, Some(-2000));
    assert_eq!(g.ta_common_drift_variant, Some(100));
    assert!(close(g.drift_us_per_s(), -0.4, 1e-9));
    assert!(close(g.drift_variant_us_per_s2(), 0.002, 1e-9));
    assert!(TaInfo::from_us(271_000.0, 0.0, 0.0).is_err());
    assert!(TaInfo::from_us(100.0, 60.0, 0.0).is_err()); // drift above 257303 * 0.2e-3 = 51.46 us/s
    assert!(TaInfo::from_us(-1.0, 0.0, 0.0).is_err());
}

#[test]
fn validity_t_service_and_distance_units() {
    assert_eq!(UlSyncValidity::S900.seconds(), 900);
    assert_eq!(UlSyncValidity::S60.seconds(), 60);
    assert_eq!(UlSyncValidity::S120.seconds(), 120);
    assert_eq!(UlSyncValidity::at_least(61), Some(UlSyncValidity::S120));
    assert_eq!(UlSyncValidity::at_least(1), Some(UlSyncValidity::S5));
    assert_eq!(UlSyncValidity::at_least(901), None);
    let s = Sib19 { t_service: Some(123), distance_thresh: Some(65525), ..Default::default() };
    assert_eq!(s.t_service_ms(), Some(1230));
    assert!(close(s.distance_thresh_m().unwrap(), 3_276_250.0, 1e-6));
}

#[test]
fn reference_location_round_trip() {
    for (la, lo) in [(40.0, 0.0), (-33.5, 151.2), (89.9, -179.9), (0.0, 0.0)] {
        let b = reference_location_ellipsoid_point(la, lo).unwrap();
        let (la2, lo2) = decode_reference_location(&b).unwrap();
        assert!(close(la, la2, 90.0 / 8388608.0), "{la} {la2}");
        assert!(close(lo, lo2, 360.0 / 16777216.0), "{lo} {lo2}");
    }
    assert!(reference_location_ellipsoid_point(91.0, 0.0).is_err());
    assert_eq!(decode_reference_location(&[1, 2]), None);
    // south latitude and negative longitude
    let b = reference_location_ellipsoid_point(-45.0, -90.0).unwrap();
    assert_eq!(b, vec![0xC0, 0x00, 0x00, 0x40, 0x00, 0x00]);
}

// ---- codec ---------------------------------------------------------------------------------

#[test]
fn full_sib19_round_trip_and_defaults() {
    let s = full_sib19();
    let b = encode_sib19(&s).unwrap();
    assert_eq!(decode_sib19(&b).unwrap(), s);
    // absent fields mean the documented defaults
    let d = NtnConfig::default();
    assert_eq!((d.koffset_slots(), d.kmac_slots()), (0, 0));
    let empty = Sib19::default();
    assert_eq!(decode_sib19(&encode_sib19(&empty).unwrap()).unwrap(), empty);
    // the SystemInformation wrapper
    let pdu = encode_system_information_sib19(&s).unwrap();
    assert_eq!(extract_sib19(&pdu).unwrap(), Some(s));
}

#[test]
fn sib19_fuzz_round_trip_1000() {
    // schema level (engine) and typed level (to_v(from_v(v)) == v) on 1000 random valid SIB19 values
    fuzz_round_trip(&ies::SIB19, 1000, 0x5B19).unwrap();
    let mut rng = Rng(0x19_19 | 1);
    for i in 0..1000 {
        let mut v = random_value(&mut rng, &ies::SIB19, 0);
        prune_unsupported(&ies::SIB19, &mut v);
        let t = Sib19::from_v(&v).unwrap_or_else(|e| panic!("{i}: {e:?}"));
        let back = t.to_v();
        // Rel-18/19 additions are kept raw: schema order of present fields is preserved
        assert_eq!(back, v, "typed round trip {i}");
        let b = encode_sib19(&t).unwrap();
        assert_eq!(decode_sib19(&b).unwrap(), t);
    }
}

#[test]
fn malformed_and_oversized_sib19_rejected() {
    let s = full_sib19();
    let b = encode_sib19(&s).unwrap();
    // truncation: every prefix shorter than the content must not decode to the full value
    for n in 0..b.len() {
        match decode_sib19(&b[..n]) {
            Ok(x) => assert_ne!(x, s, "prefix {n} decoded to the full value"),
            Err(_) => {}
        }
    }
    assert!(decode_sib19(&b[..b.len() / 2]).is_err());
    assert!(decode_sib19(&[]).is_err());
    // values outside the constraints are rejected by the encoder
    let mut c = full_cfg();
    c.kmac = Some(513);
    assert!(encode_sib19(&Sib19 { ntn_config: Some(c), ..Default::default() }).is_err());
    let mut c = full_cfg();
    c.cell_specific_koffset = Some(1024);
    assert!(encode_sib19(&Sib19 { ntn_config: Some(c), ..Default::default() }).is_err());
    let mut c = full_cfg();
    c.cell_specific_koffset = Some(0);
    assert!(encode_sib19(&Sib19 { ntn_config: Some(c), ..Default::default() }).is_err());
    let mut c = full_cfg();
    c.ta_info = Some(TaInfo { ta_common: 66_485_758, ta_common_drift: None, ta_common_drift_variant: None });
    assert!(encode_sib19(&Sib19 { ntn_config: Some(c), ..Default::default() }).is_err());
    let mut c = full_cfg();
    c.epoch_time = Some(EpochTime { sfn: 1024, subframe: 0 });
    assert!(encode_sib19(&Sib19 { ntn_config: Some(c), ..Default::default() }).is_err());
    assert!(encode_sib19(&Sib19 { distance_thresh: Some(65526), ..Default::default() }).is_err());
    assert!(encode_sib19(&Sib19 { t_service: Some(549_755_813_888), ..Default::default() }).is_err());
    let five = vec![NtnNeighCell::default(); 5]; // maxCellNTN-r17 = 4
    assert!(encode_sib19(&Sib19 { ntn_neigh_cells: Some(five), ..Default::default() }).is_err());
    assert!(encode_sib19(&Sib19 { ntn_neigh_cells: Some(vec![]), ..Default::default() }).is_err());
    // position state vector beyond +-2^25 * 1.3 m cannot be represented
    assert!(PositionVelocity::from_ecef([44_000_000.0, 0.0, 0.0], [0.0; 3]).is_err());
    // a SystemInformation PDU without SIB19 gives None
    let other = V::seq(vec![("message", V::choice("c1", V::choice("systemInformation", V::seq(vec![(
        "criticalExtensions",
        V::choice("systemInformation", V::seq(vec![("sib-TypeAndInfo", V::List(vec![V::choice("sib9", V::seq(vec![]))]))])),
    )]))))]);
    let (pdu, _) = encode(&sibs::BCCH_DL_SCH_MESSAGE, &other).unwrap();
    assert_eq!(extract_sib19(&pdu).unwrap(), None);
}

#[test]
fn rel18_rel19_fields_are_skipped_without_error_and_preserved() {
    // Rel-18/19 additions: kept raw and re-encoded identically
    let ext = vec![
        ("movingReferenceLocation-r18", V::Octets(reference_location_ellipsoid_point(10.0, 20.0).unwrap())),
        ("ntn-CovEnh-r18", V::seq(vec![("numberOfMsg4HARQ-ACK-Repetitions-r18", V::Bits(vec![0b1010_0000], 4)), ("rsrp-ThresholdMsg4HARQ-ACK-r18", V::Int(77))])),
        ("satSwitchWithReSync-r18", V::seq(vec![("ntn-Config-r18", full_cfg().to_v()), ("t-ServiceStart-r18", V::Int(99)), ("ssb-TimeOffset-r18", V::Int(5))])),
        ("refLocList-r19", V::List(vec![V::seq(vec![("refLoc-r19", V::Octets(vec![0x10, 0, 0, 1, 0, 0, 1]))]), V::seq(vec![])])),
    ];
    let mut s = full_sib19();
    s.ext = ext;
    s.ntn_config.as_mut().unwrap().linear_polarization_dl = Some(LinearPolarization::Ylp);
    let b = encode_sib19(&s).unwrap();
    let back = decode_sib19(&b).unwrap();
    assert_eq!(back, s);
    assert_eq!(back.ext.len(), 4);
    let (root_only, _) = encode(&ies::SIB19, &V::seq(vec![("distanceThresh-r17", V::Int(1))])).unwrap();
    assert_eq!(decode_sib19(&root_only).unwrap().distance_thresh, Some(1));
    // tshark decodes the Rel-18 additions of a Rel-17-capable dissector without malformed items
    if oracle::tshark_available() {
        let pdu = encode_system_information_sib19(&s).unwrap();
        let frame = oracle::dissect("nr-rrc.bcch.dl.sch", &[pdu]).unwrap_or_else(|e| panic!("{e}")).remove(0);
        assert!(frame.contains("ntn-CovEnh-r18"), "{frame}");
        assert!(frame.contains("satSwitchWithReSync-r18"), "{frame}");
    }
}

// ---- tshark oracle ---------------------------------------------------------------------------

fn dissect_sib19(s: &Sib19) -> Option<String> {
    if !oracle::tshark_available() {
        eprintln!("SKIP: tshark/text2pcap not installed");
        return None;
    }
    let pdu = encode_system_information_sib19(s).unwrap();
    let frame = oracle::dissect("nr-rrc.bcch.dl.sch", &[pdu]).unwrap_or_else(|e| panic!("{e}")).remove(0);
    // every integer/enum/boolean leaf by name and value
    oracle::compare(&sibs::BCCH_DL_SCH_MESSAGE, &system_information_v(s), &frame, &[]).unwrap_or_else(|e| panic!("{e}\n{frame}"));
    Some(frame)
}

#[test]
fn tshark_decodes_every_sib19_field() {
    let s = full_sib19();
    let Some(f) = dissect_sib19(&s) else { return };
    for needle in [
        "sib19-v1700", "epochTime-r17", "sfn-r17: 513", "subFrameNR-r17: 7", "ntn-UlSyncValidityDuration-r17: s60 (11)",
        "cellSpecificKoffset-r17: 508", "kmac-r17: 3", "ta-Common-r17: 62815000", "ta-CommonDrift-r17: -1234",
        "ta-CommonDriftVariant-r17: 77", "ntn-PolarizationDL-r17: rhcp (0)", "ntn-PolarizationUL-r17: lhcp (1)",
        "positionX-r17: -2654549", "positionY-r17: 4386991", "positionZ-r17: 1594205", "velocityVX-r17: 14581",
        "velocityVY-r17: -34487", "velocityVZ-r17: 120182", "ta-Report-r17: enabled (0)", "t-Service-r17: 549755813887",
        "distanceThresh-r17: 400", "ntn-NeighCellConfigList-r17: 2 items", "carrierFreq-r17: 437000", "physCellId-r17: 11",
        "physCellId-r17: 1007", "ntn-NeighCellConfigListExt-v1720: 1 item", "carrierFreq-r17: 3279165",
        "orbital-r17", "semiMajorAxis-r17: 127437262", "eccentricity-r17: 625825", "periapsis-r17: 1514099",
        "longitude-r17: 88985152", "inclination-r17: 62744502", "meanAnomaly-r17: 11230448",
        "Ellipsoid-Point", "latitudeSign: north (0)", "degreesLongitude: 0.000000 degrees (0)",
    ] {
        assert!(f.contains(needle), "tshark text lacks {needle:?}\n{f}");
    }
    // the reference location decodes to 40 N (N = floor(2^23 * 40 / 90) = 3728270)
    assert!(f.contains("degreesLatitude: 40.000002 degrees (3728270)"), "{f}");
}

#[test]
fn tshark_decodes_annex_g_vectors_in_a_sib19() {
    // TS 38.101-5 Table G.4.1-1 and G.4.1-2, as SIB19 PDUs with an epochTime (NOTE 2)
    let epoch = Some(EpochTime { sfn: 100, subframe: 0 });
    for (eph, needles) in [
        (
            EphemerisInfo::PositionVelocity(annex_g_state_vector()),
            vec!["positionX-r17: -2654549", "positionY-r17: 4386991", "positionZ-r17: 1594205", "velocityVX-r17: 14581", "velocityVY-r17: -34487", "velocityVZ-r17: 120182"],
        ),
        (
            EphemerisInfo::Orbital(annex_g_orbital()),
            vec!["semiMajorAxis-r17: 127437262", "eccentricity-r17: 625825", "periapsis-r17: 1514099", "longitude-r17: 88985152", "inclination-r17: 62744502", "meanAnomaly-r17: 11230448"],
        ),
    ] {
        let s = Sib19 { ntn_config: Some(NtnConfig { epoch_time: epoch, ephemeris: Some(eph), ul_sync_validity: Some(UlSyncValidity::S10), ..Default::default() }), ..Default::default() };
        let Some(f) = dissect_sib19(&s) else { return };
        for n in needles {
            assert!(f.contains(n), "{n}\n{f}");
        }
    }
}

#[test]
fn tshark_decodes_geo_orbit_in_orbital_format() {
    let o = Orbital::from_elements(42_164_137.0, 0.0002, 1.0, 2.0, 0.0, 3.0).unwrap();
    let s = Sib19 { ntn_config: Some(NtnConfig { ephemeris: Some(EphemerisInfo::Orbital(o)), ul_sync_validity: Some(UlSyncValidity::S60), ..Default::default() }), ..Default::default() };
    let Some(f) = dissect_sib19(&s) else { return };
    assert!(f.contains("semiMajorAxis-r17: 8393536597"), "{f}");
}

fn sib1_value(ext: V) -> V {
    V::seq(vec![
        (
            "cellAccessRelatedInfo",
            V::seq(vec![(
                "plmn-IdentityInfoList",
                V::List(vec![V::seq(vec![
                    ("plmn-IdentityList", V::List(vec![V::seq(vec![("mcc", V::List(vec![V::Int(0), V::Int(0), V::Int(1)])), ("mnc", V::List(vec![V::Int(0), V::Int(1)]))])])),
                    ("trackingAreaCode", V::Bits(vec![0, 0, 7], 24)),
                    ("cellIdentity", V::Bits(vec![0, 0, 0, 0, 0x10], 36)),
                    ("cellReservedForOperatorUse", V::Enum(1)),
                ])]),
            )]),
        ),
        ("nonCriticalExtension", ext),
    ])
}

#[test]
fn sib1_cell_barred_ntn_and_sib19_scheduling() {
    for (barred, sched) in [
        (CellBarredNtn::NotBarred, Some(Sib19Scheduling { window_position: 7, periodicity_index: 5, value_tag: Some(3) })),
        (CellBarredNtn::Barred, Some(Sib19Scheduling::DEFAULT)),
        (CellBarredNtn::NotBarred, None),
    ] {
        let v = sib1_value(sib1_ntn_extension_v(barred, sched));
        let (bytes, _) = encode(&sibs::SIB1, &v).unwrap();
        let back = decode(&sibs::SIB1, &bytes).unwrap();
        assert_eq!(back, v);
        assert_eq!(sib1_cell_barred_ntn(&back), Some(barred));
        assert_eq!(sib1_sib19_scheduling(&back), sched);
        assert_eq!(ntn_access_allowed(sib1_cell_barred_ntn(&back)), barred == CellBarredNtn::NotBarred);
        if oracle::tshark_available() {
            let f = oracle::dissect("nr-rrc.sib1", &[bytes]).unwrap_or_else(|e| panic!("{e}")).remove(0);
            oracle::compare(&sibs::SIB1, &v, &f, &[]).unwrap_or_else(|e| panic!("{e}\n{f}"));
            let want = if barred == CellBarredNtn::Barred { "cellBarredNTN-r17: barred (0)" } else { "cellBarredNTN-r17: notBarred (1)" };
            assert!(f.contains(want), "{f}");
            if let Some(s) = sched {
                for n in ["schedulingInfoList2-r17", "sibType19 (4)", &format!("si-WindowPosition-r17: {}", s.window_position), "si-Periodicity-r17: rf256 (5)", "si-BroadcastStatus-r17: broadcasting (0)"] {
                    assert!(f.contains(n), "{n}\n{f}");
                }
            }
        }
    }
    // SIB1 without the extension: NTN access is not allowed (TS 38.331 5.2.2.4.2: absent = barred)
    let plain = sib1_value(V::seq(vec![]));
    assert_eq!(sib1_cell_barred_ntn(&plain), None);
    assert!(!ntn_access_allowed(None));
    assert!(!ntn_access_allowed(Some(CellBarredNtn::Barred)));
    assert!(ntn_access_allowed(Some(CellBarredNtn::NotBarred)));
    assert_eq!(Sib19Scheduling::DEFAULT.periodicity_frames(), 256);
}

#[test]
fn serving_cell_config_common_carries_ntn_config() {
    // dedicated ServingCellConfigCommon addition group (reconfigurationWithSync / NTN handover): ntn-Config-r17
    use super::ies_bwp::SERVING_CELL_CONFIG_COMMON;
    let v = V::seq(vec![
        ("dmrs-TypeA-Position", V::Enum(0)),
        ("ss-PBCH-BlockPower", V::Int(-10)),
        ("ntn-Config-r17", full_cfg().to_v()),
    ]);
    let (b, _) = encode(&SERVING_CELL_CONFIG_COMMON, &v).unwrap();
    let back = decode(&SERVING_CELL_CONFIG_COMMON, &b).unwrap();
    assert_eq!(back, v);
    assert_eq!(NtnConfig::from_v(back.get("ntn-Config-r17").unwrap()).unwrap(), full_cfg());
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
