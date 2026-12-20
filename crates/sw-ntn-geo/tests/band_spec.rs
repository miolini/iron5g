//! `sw_ntn_geo::band` against the text of TS 38.101-5 V20.1.0 (docs/ntn.md 4.1): the oracle is the specification itself,
//! extracted from the 3GPP Word file by `tools/spec_text.sh 38101-5r20` (one line per paragraph / table cell, cached in
//! `tools/ref/spec_cache/`, not committed). Every table the band module carries is parsed here and compared value by value;
//! footnote markers glued to the numbers by the extraction ("127502,3 MHz" = 12750 MHz + notes 2, 3; "n5121" = n512 + note
//! 1; "2001" = 200 MHz + note 1) are split by the known value sets. Without the cached text the test prints SKIP and passes.
//! Plus the independent consistency checks of the advisor review: ARFCN first/last against the band edges through the
//! global raster, every GSCN range inside the DL band, and the sign of the Tx-Rx separation.

use sw_ntn_geo::band::*;

fn spec_lines() -> Option<Vec<String>> {
    let p = std::env::var("SW_SPEC_38101_5").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../tools/ref/spec_cache/ts_38101-5v200100.txt").into());
    match std::fs::read_to_string(&p) {
        Ok(t) => Some(t.lines().map(|l| l.trim().to_string()).collect()),
        Err(_) => {
            eprintln!("SKIP: {p} not cached (run tools/spec_text.sh 38101-5r20)");
            None
        }
    }
}

/// The cells of the table titled `title` (up to the first NOTE or the next table / clause heading).
fn table<'a>(l: &'a [String], title: &str) -> Vec<&'a str> {
    let i = l.iter().position(|x| x.starts_with(title)).unwrap_or_else(|| panic!("{title} not found"));
    l[i + 1..]
        .iter()
        .map(|s| s.as_str())
        .take_while(|s| !s.starts_with("NOTE") && !s.starts_with("Table ") && !is_heading(s))
        .collect()
}

/// A clause heading as the extraction writes it: "5.4.3Synchronization raster".
fn is_heading(s: &str) -> bool {
    let num: String = s.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    num.contains('.') && s[num.len()..].chars().next().is_some_and(|c| c.is_ascii_uppercase())
}

fn band_cell(s: &str) -> Option<u16> {
    let b = s.strip_prefix('n')?;
    let d: String = b.chars().take(3).collect();
    (d.len() == 3 && d.chars().all(|c| c.is_ascii_digit())).then(|| d.parse().ok()).flatten()
}

/// "1626.5 MHz" / "127502,3 MHz" -> kHz.
fn mhz_khz(s: &str) -> u32 {
    let mut t = s.replace("MHz", "").trim().to_string();
    if let Some(i) = t.find(',') {
        t.truncate(i - 1); // the digit before ',' is the first note number
    }
    (t.trim().parse::<f64>().unwrap() * 1000.0).round() as u32
}

fn range_khz(s: &str) -> (u32, u32) {
    let p: Vec<&str> = s.split(['–', '-']).map(|x| x.trim()).filter(|x| !x.is_empty()).collect();
    assert_eq!(p.len(), 2, "{s}");
    (mhz_khz(p[0]), mhz_khz(p[1]))
}

/// "396000 – <20> – 402000" -> Raster.
fn raster(s: &str) -> Raster {
    let n: Vec<u32> = s.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).map(|x| x.parse().unwrap()).collect();
    assert_eq!(n.len(), 3, "{s}");
    Raster::new(n[0], n[1], n[2])
}

fn bands_of(c: &[&str]) -> Vec<u16> {
    c.iter().filter_map(|s| band_cell(s)).collect()
}

#[test]
fn operating_bands_tables_5_2_2_1_and_5_2_3_1() {
    let Some(l) = spec_lines() else { return };
    let mut seen = vec![];
    for title in ["Table 5.2.2-1:", "Table 5.2.3-1:"] {
        let c = table(&l, title);
        for (i, s) in c.iter().enumerate() {
            let Some(n) = band_cell(s) else { continue };
            let b = band(n).unwrap_or_else(|| panic!("n{n} of {title} missing in BANDS"));
            assert_eq!(range_khz(c[i + 1]), b.ul_khz, "n{n} UL");
            assert_eq!(range_khz(c[i + 2]), b.dl_khz, "n{n} DL");
            assert_eq!(c[i + 3], "FDD", "n{n} duplex");
            assert_eq!(b.fr, if title.contains("5.2.2") { FreqRange::Fr1Ntn } else { FreqRange::Fr2Ntn }, "n{n}");
            seen.push(n);
        }
    }
    assert_eq!(seen, BAND_NUMBERS.to_vec(), "every band of the spec, in table order");
    assert_eq!(BANDS.map(|b| b.band), BAND_NUMBERS);
}

#[test]
fn channel_raster_tables_5_4_2_3_1_to_3() {
    let Some(l) = spec_lines() else { return };
    for title in ["Table 5.4.2.3-1:", "Table 5.4.2.3-3:"] {
        let c = table(&l, title);
        let mut cur: Option<u16> = None;
        let mut got: Vec<(u16, ChannelRaster)> = vec![];
        let mut i = 0;
        while i < c.len() {
            if let Some(n) = band_cell(c[i]) {
                cur = Some(n);
                i += 1;
                continue;
            }
            if cur.is_some() && c[i].chars().all(|x| x.is_ascii_digit()) && i + 2 < c.len() && c[i + 1].contains('<') {
                let d: u16 = c[i].parse().unwrap();
                got.push((cur.unwrap(), ChannelRaster { delta_raster_khz: d, scs_khz: None, ul: raster(c[i + 1]), dl: raster(c[i + 2]) }));
                i += 3;
                continue;
            }
            i += 1;
        }
        let mine: Vec<(u16, ChannelRaster)> =
            BANDS.iter().filter(|b| (b.fr == FreqRange::Fr1Ntn) == title.contains("-1:")).flat_map(|b| b.raster.iter().map(move |r| (b.band, ChannelRaster { scs_khz: None, ..*r }))).collect();
        assert_eq!(got, mine, "{title}");
        // the per-SCS rows carry the SCS of their raster (Ku / FR2) or apply to every SCS (100 kHz)
        for b in BANDS {
            for r in b.raster {
                assert_eq!(r.scs_khz, (r.delta_raster_khz != 100).then_some(r.delta_raster_khz), "n{}", b.band);
            }
        }
    }
    let c = table(&l, "Table 5.4.2.3-2:");
    let mut n = 0;
    for (i, s) in c.iter().enumerate() {
        let Some(bn) = band_cell(s) else { continue };
        let e = band(bn).unwrap().enhanced_raster.unwrap_or_else(|| panic!("n{bn}: enhanced raster"));
        assert_eq!((c[i + 1], raster(c[i + 2]), raster(c[i + 3]), c[i + 4]), ("10", e.ul, e.dl, "Yes"), "n{bn}");
        n += 1;
    }
    assert_eq!(n, BANDS.iter().filter(|b| b.enhanced_raster.is_some()).count());
}

#[test]
fn ss_raster_tables_5_4_3_3_1_1a_2() {
    let Some(l) = spec_lines() else { return };
    let pat = |s: &str| match s.trim_start_matches("Case ").trim() {
        "A" => SsbPattern::A,
        "B" => SsbPattern::B,
        "C" => SsbPattern::C,
        "D" => SsbPattern::D,
        "E" => SsbPattern::E,
        x => panic!("pattern {x}"),
    };
    for (title, three) in [("Table 5.4.3.3-1:", false), ("Table 5.4.3.3-1a:", true), ("Table 5.4.3.3-2:", false)] {
        let c = table(&l, title);
        let mut cur = None;
        let mut got: Vec<(u16, SsRaster)> = vec![];
        let mut i = 0;
        while i < c.len() {
            if let Some(n) = band_cell(c[i]) {
                cur = Some(n);
            } else if c[i].ends_with("kHz") && cur.is_some() && i + 2 < c.len() && c[i + 1].starts_with("Case") {
                got.push((cur.unwrap(), SsRaster { ssb_scs_khz: c[i].trim_end_matches("kHz").trim().parse().unwrap(), pattern: pat(c[i + 1]), gscn: raster(c[i + 2]) }));
                i += 3;
                continue;
            }
            i += 1;
        }
        got.sort_by_key(|g| (core::cmp::Reverse(g.0), g.1.ssb_scs_khz));
        let mut mine: Vec<(u16, SsRaster)> = if three {
            BANDS.iter().filter_map(|b| b.ss_raster_3mhz.map(|s| (b.band, s))).collect()
        } else {
            BANDS.iter().filter(|b| (b.fr == FreqRange::Fr1Ntn) == title.contains("-1:")).flat_map(|b| b.ss_raster.iter().map(move |s| (b.band, *s))).collect()
        };
        mine.sort_by_key(|g| (core::cmp::Reverse(g.0), g.1.ssb_scs_khz));
        assert_eq!(got, mine, "{title}");
    }
}

#[test]
fn txrx_separation_tables_5_4_4_1_and_2() {
    let Some(l) = spec_lines() else { return };
    let num = |s: &str| -> f64 { s.replace("MHz", "").trim().parse().unwrap() };
    for title in ["Table 5.4.4-1:", "Table 5.4.4-2:"] {
        let c = table(&l, title);
        let mut n = 0;
        for (i, s) in c.iter().enumerate() {
            let Some(bn) = band_cell(s) else { continue };
            let b = band(bn).unwrap();
            let mut j = i + 1;
            if !c[j].contains(" to ") && !c[j][1..].contains('–') {
                // "190 MHz1": default with note 1
                let d = num(c[j].trim_end_matches('1'));
                assert_eq!(b.txrx_default_khz, Some((d * 1000.0).round() as i32), "n{bn} default");
                j += 1;
            } else {
                assert_eq!(b.txrx_default_khz, None, "n{bn}");
            }
            let t = c[j].trim_end_matches('2').replace(" to ", "|").replace(" – ", "|");
            let mut v: Vec<i32> = t.split('|').map(|x| (num(x) * 1000.0).round() as i32).collect();
            v.sort();
            assert_eq!(b.txrx_range_khz, Some((v[0], v[1])), "n{bn} range");
            n += 1;
        }
        assert!(n > 0);
    }
    for b in [510u16, 511, 512] {
        assert_eq!(band(b).unwrap().txrx_range_khz, None, "n{b}: no row in Table 5.4.4-2");
    }
}

/// Channel bandwidth tables as the extraction serialises them: per SCS row "SCS, bandwidths (with note digits)"; the band
/// cell sits somewhere among its rows, so the band cells are compared in order and removed, then the token streams match.
fn bw_stream(fr: FreqRange) -> (Vec<u16>, Vec<String>) {
    let mut toks = vec![];
    let scs_rows: &[u16] = match fr {
        FreqRange::Fr1Ntn => &[15, 30, 60],
        FreqRange::Fr2Ntn => &[60, 120],
    };
    let mut order = vec![];
    for b in BANDS.iter().filter(|b| b.fr == fr) {
        order.push(b.band);
        for &scs in scs_rows {
            let cells: Vec<&ChannelBw> = b.bws.iter().filter(|c| c.scs_khz == scs).collect();
            // FR1 Ku bands and FR2 Ku bands print only the SCS rows they have
            if cells.is_empty() && (b.band < 250 || b.band == 509 || b.band == 508) {
                continue;
            }
            toks.push(scs.to_string());
            for c in cells {
                let note = match (fr, c.note) {
                    (_, BwNote::None) => "",
                    (FreqRange::Fr1Ntn, BwNote::Optional) => "2",
                    (FreqRange::Fr1Ntn, BwNote::DlOnly) => "3",
                    (FreqRange::Fr2Ntn, BwNote::Optional) => "1",
                    (FreqRange::Fr2Ntn, BwNote::DlOnly) => "2",
                    (_, BwNote::OptionalDlOnly) => "1,2",
                };
                toks.push(format!("{}{note}", c.bw_mhz));
            }
        }
    }
    (order, toks)
}

#[test]
fn channel_bandwidth_tables_5_3_5_1_and_2() {
    let Some(l) = spec_lines() else { return };
    for (title, fr, header_end) in [("Table 5.3.5-1:", FreqRange::Fr1Ntn, "100"), ("Table 5.3.5-2:", FreqRange::Fr2Ntn, "400")] {
        let c = table(&l, title);
        let start = c.iter().position(|s| *s == header_end).unwrap() + 1;
        let body = &c[start..];
        let (order, toks) = bw_stream(fr);
        assert_eq!(bands_of(body), order, "{title} band order");
        let got: Vec<String> = body.iter().filter(|s| band_cell(s).is_none()).map(|s| s.to_string()).collect();
        assert_eq!(got, toks, "{title}");
    }
}

#[test]
fn nrb_tables_5_3_2_1_and_2() {
    let Some(l) = spec_lines() else { return };
    let c = table(&l, "Table 5.3.2-1:");
    let i = c.iter().rposition(|s| *s == "NRB").unwrap() + 1;
    let mut want = vec![];
    for (scs, row) in NRB_FR1 {
        want.push(scs.to_string());
        want.extend(row.iter().map(|(_, n)| if *n == 0 { "N/A".to_string() } else { n.to_string() }));
    }
    assert_eq!(c[i..i + want.len()].to_vec(), want.iter().map(|s| s.as_str()).collect::<Vec<_>>());
    let c = table(&l, "Table 5.3.2-2:");
    let i = c.iter().rposition(|s| *s == "NRB").unwrap() + 1;
    let mut want = vec![];
    for (scs, row) in NRB_FR2 {
        want.push(scs.to_string());
        want.extend(row.iter().map(|(_, n)| if *n == 0 { "N/A".to_string() } else { n.to_string() }));
    }
    assert_eq!(c[i..i + want.len()].to_vec(), want.iter().map(|s| s.as_str()).collect::<Vec<_>>());
}

// ---- independent consistency checks (no spec text needed) ----

#[test]
fn arfcn_ranges_match_the_band_edges() {
    for b in BANDS {
        for r in b.raster.iter().chain(b.enhanced_raster.iter()) {
            for (rr, edges, what) in [(r.ul, b.ul_khz, "UL"), (r.dl, b.dl_khz, "DL")] {
                let lo = arfcn_to_khz(rr.first).unwrap();
                let hi = arfcn_to_khz(rr.last).unwrap();
                // first/last are the raster points at (or one global-raster step inside) the band edges
                let g = if lo < 3_000_000 { 5 } else if lo < 24_250_080 { 15 } else { 60 };
                assert!(lo >= edges.0 && lo - edges.0 < u32::from(r.delta_raster_khz).max(g) * 2, "n{} {what} first {lo} vs {}", b.band, edges.0);
                assert!(hi <= edges.1 && edges.1 - hi < u32::from(r.delta_raster_khz).max(g) * 2, "n{} {what} last {hi} vs {}", b.band, edges.1);
                assert_eq!((rr.last - rr.first) % rr.step, 0, "n{} {what} last on the step", b.band);
            }
        }
    }
}

#[test]
fn gscn_ranges_are_inside_the_dl_band() {
    for b in BANDS {
        // the 3 MHz table (punctured PBCH, TS 38.211 7.4.3.1) is checked for SS_REF only: its edge entries put the 240
        // subcarrier SSB grid up to 100 kHz past the band edge (n256 GSCN 37492: 2171.25 MHz)
        for (s, full) in b.ss_raster.iter().map(|s| (s, true)).chain(b.ss_raster_3mhz.iter().map(|s| (s, false))) {
            let lo = gscn_to_khz(s.gscn.first).unwrap();
            let hi = gscn_to_khz(s.gscn.last).unwrap();
            let half = if full { 120 * u32::from(s.ssb_scs_khz) } else { 0 };
            assert!(lo - half >= b.dl_khz.0 && hi + half <= b.dl_khz.1, "n{} SSB {} kHz GSCN {:?}: {lo}..{hi} kHz vs DL {:?}", b.band, s.ssb_scs_khz, s.gscn, b.dl_khz);
        }
    }
}

#[test]
fn txrx_sign_is_dl_minus_ul() {
    // Table 5.4.4-1 prints "TX - RX" but its values are F_DL - F_UL: positive where the DL is above the UL (n256, n254,
    // n252), negative where the UL is above (n255, n253, n251, n250, Ku)
    for b in BANDS {
        let span = (i64::from(b.dl_khz.0) - i64::from(b.ul_khz.1), i64::from(b.dl_khz.1) - i64::from(b.ul_khz.0));
        if let Some(d) = b.txrx_default_khz {
            assert!(i64::from(d) > span.0 && i64::from(d) < span.1, "n{}: default {d} outside the band-edge span {span:?}", b.band);
        }
        if let Some((lo, hi)) = b.txrx_range_khz {
            assert!(i64::from(lo) >= span.0 && i64::from(hi) <= span.1 && lo < hi, "n{}: range outside {span:?}", b.band);
        }
    }
}

#[test]
fn docs_gscn_5460_does_not_fit_the_n256_carrier() {
    // docs/ntn.md 4 (round 1) named GSCN 5460 "to be derived": with Point A of the 24 PRB / 30 kHz carrier at 2185 MHz the
    // SSB subcarrier 0 of GSCN 5460 (2184.15 MHz, M = 3) is 10 kHz off the 15 kHz grid; the derived GSCN is 5464 (M = 5)
    let c = default_carrier(256).unwrap();
    assert_eq!(c.gscn, 5_464);
    let sub0 = gscn_to_khz(5_460).unwrap() - 120 * 15;
    assert_ne!((sub0 - arfcn_to_khz(c.point_a_dl_arfcn).unwrap()) % 15, 0);
}
