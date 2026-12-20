//! NR NTN satellite operating bands (docs/ntn.md 4.1): the band table of **3GPP TS 38.101-5 V20.1.0 (2026-09)**, every row
//! of the FR1-NTN and FR2-NTN tables (Rel-17 n254-n256, Rel-18 n510-n512, Rel-19 n250-n253, n247/n248 and n508/n509), and
//! the carrier arithmetic built on it: global frequency raster (Table 5.4.2.1-1), synchronization raster (Tables 5.4.3.1-1/-2),
//! channel raster to RE mapping and SS raster to SSB RE mapping (TS 38.101-1 V19.7.0 Tables 5.4.2.2-1 / 5.4.3.2-1, which
//! TS 38.101-5 5.4.2.2 / 5.4.3.2 refer to), `offsetToPointA` / `k_SSB` (TS 38.211 4.4.4.2, 7.4.3.1).
//!
//! Sources (cited per table below): `tools/spec_text.sh 38101-5r20` (3GPP archive Word file 38101-5-k10, V20.1.0) is the
//! source; ETSI TS 138 101-5 V19.6.0 (`tools/spec_text.sh 3810105`) was compared table by table: identical except that
//! V20.1.0 adds the optional 3 MHz channel bandwidth (15 kHz) to n250-n253 in Table 5.3.5-1 and their rows in Table
//! 5.4.3.3-1a. The test `tests/band_spec.rs` parses the cached spec text and checks every value here against it.
//!
//! Integer arithmetic only (kHz): no floats, no allocation (`no_std` firmware crate).

/// Source of every number in this module.
pub const SPEC: &str = "3GPP TS 38.101-5 V20.1.0 (2026-09)";

/// Frequency range of an NTN band (TS 38.101-5 5.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreqRange {
    Fr1Ntn,
    Fr2Ntn,
}

/// `First - <Step size> - Last` entry of an NR-ARFCN or GSCN table (inclusive).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Raster {
    pub first: u32,
    pub step: u32,
    pub last: u32,
}

impl Raster {
    pub const fn new(first: u32, step: u32, last: u32) -> Raster {
        Raster { first, step, last }
    }
    pub fn contains(&self, n: u32) -> bool {
        n >= self.first && n <= self.last && (n - self.first) % self.step == 0
    }
}

/// Note of a Table 5.3.5-1 / 5.3.5-2 cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BwNote {
    /// No note.
    None,
    /// "This UE channel bandwidth is optional in this release of the specification."
    Optional,
    /// "This UE channel bandwidth is applicable only to downlink."
    DlOnly,
    /// Both notes (n508 400 MHz).
    OptionalDlOnly,
}

/// One cell of Table 5.3.5-1 / 5.3.5-2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelBw {
    pub scs_khz: u16,
    pub bw_mhz: u16,
    pub note: BwNote,
}

/// One row of Table 5.4.2.3-1 / -2 / -3: the channel raster `delta_raster_khz` for channels of SCS `scs_khz` (`None`: any
/// SCS of the band, FR1 100 kHz and enhanced raster), UL and DL NR-ARFCN ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelRaster {
    pub delta_raster_khz: u16,
    pub scs_khz: Option<u16>,
    pub ul: Raster,
    pub dl: Raster,
}

/// SS/PBCH block pattern (TS 38.213 4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsbPattern {
    A,
    B,
    C,
    D,
    E,
}

/// One row of Table 5.4.3.3-1 / -1a / -2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SsRaster {
    pub ssb_scs_khz: u16,
    pub pattern: SsbPattern,
    pub gscn: Raster,
}

/// One NTN satellite operating band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtnBand {
    pub band: u16,
    pub fr: FreqRange,
    /// UE transmit (satellite access node receive), kHz, Table 5.2.2-1 / 5.2.3-1. All NTN bands are FDD.
    pub ul_khz: (u32, u32),
    /// UE receive (SAN transmit), kHz.
    pub dl_khz: (u32, u32),
    /// Table 5.3.5-1 / 5.3.5-2.
    pub bws: &'static [ChannelBw],
    /// Table 5.4.2.3-1 (FR1-NTN) / 5.4.2.3-3 (FR2-NTN).
    pub raster: &'static [ChannelRaster],
    /// Table 5.4.2.3-2: enhanced channel raster (10 kHz, mandatory) of the FR1-NTN 100 kHz bands.
    pub enhanced_raster: Option<ChannelRaster>,
    /// Table 5.4.3.3-1 (FR1-NTN, above 3 MHz) / 5.4.3.3-2 (FR2-NTN).
    pub ss_raster: &'static [SsRaster],
    /// Table 5.4.3.3-1a (FR1-NTN, 3 MHz channel bandwidth).
    pub ss_raster_3mhz: Option<SsRaster>,
    /// Table 5.4.4-1 default "TX - RX carrier centre frequency separation", kHz, as printed. The printed sign is F_DL - F_UL
    /// (n256: +190 MHz with UL below DL; n255: -101.5 MHz with UL above DL), see `txrx_sign_is_dl_minus_ul` in the tests.
    pub txrx_default_khz: Option<i32>,
    /// Table 5.4.4-1 / 5.4.4-2 range (lower, upper), kHz, same sign convention. `None`: the table has no row (n510-n512).
    pub txrx_range_khz: Option<(i32, i32)>,
    /// Applicability notes of Table 5.2.2-1 / 5.2.3-1.
    pub note: &'static str,
}

const fn bw(scs_khz: u16, bw_mhz: u16) -> ChannelBw {
    ChannelBw { scs_khz, bw_mhz, note: BwNote::None }
}
const fn bwo(scs_khz: u16, bw_mhz: u16) -> ChannelBw {
    ChannelBw { scs_khz, bw_mhz, note: BwNote::Optional }
}
const fn bwd(scs_khz: u16, bw_mhz: u16) -> ChannelBw {
    ChannelBw { scs_khz, bw_mhz, note: BwNote::DlOnly }
}
const fn r(first: u32, step: u32, last: u32) -> Raster {
    Raster::new(first, step, last)
}
const fn cr(delta_raster_khz: u16, scs_khz: Option<u16>, ul: Raster, dl: Raster) -> ChannelRaster {
    ChannelRaster { delta_raster_khz, scs_khz, ul, dl }
}
const fn ss(ssb_scs_khz: u16, pattern: SsbPattern, gscn: Raster) -> SsRaster {
    SsRaster { ssb_scs_khz, pattern, gscn }
}

// Table 5.3.5-1 (FR1-NTN) and 5.3.5-2 (FR2-NTN) rows.
const BW_S_L_20: [ChannelBw; 11] = [bwo(15, 3), bw(15, 5), bw(15, 10), bw(15, 15), bw(15, 20), bw(30, 10), bw(30, 15), bw(30, 20), bw(60, 10), bw(60, 15), bw(60, 20)];
const BW_N254: [ChannelBw; 8] = [bwo(15, 3), bw(15, 5), bw(15, 10), bw(15, 15), bw(30, 10), bw(30, 15), bw(60, 10), bw(60, 15)];
const BW_N253: [ChannelBw; 2] = [bwo(15, 3), bw(15, 5)];
const BW_N250: [ChannelBw; 11] = [bwo(15, 3), bw(15, 5), bwd(15, 10), bwd(15, 15), bwd(15, 20), bwd(30, 10), bwd(30, 15), bwd(30, 20), bwd(60, 10), bwd(60, 15), bwd(60, 20)];
const BW_KU_FR1: [ChannelBw; 12] = [bw(15, 10), bw(15, 15), bw(15, 25), bw(15, 35), bw(15, 50), bw(30, 10), bw(30, 20), bw(30, 25), bw(30, 35), bw(30, 50), bw(30, 70), bw(30, 100)];
const BW_KA: [ChannelBw; 7] = [bw(60, 50), bw(60, 100), bwo(60, 200), bw(120, 50), bw(120, 100), bwo(120, 200), bwo(120, 400)];
const BW_N509: [ChannelBw; 4] = [bw(120, 50), bw(120, 100), bwo(120, 200), bwo(120, 400)];
const BW_N508: [ChannelBw; 4] = [bw(120, 50), bw(120, 100), bwo(120, 200), ChannelBw { scs_khz: 120, bw_mhz: 400, note: BwNote::OptionalDlOnly }];

// Table 5.4.2.3-1 (100 kHz rows and Ku 15/30 kHz rows) and 5.4.2.3-3 (FR2-NTN).
const RA_N256: [ChannelRaster; 1] = [cr(100, None, r(396_000, 20, 402_000), r(434_000, 20, 440_000))];
const RA_N255: [ChannelRaster; 1] = [cr(100, None, r(325_300, 20, 332_100), r(305_000, 20, 311_800))];
const RA_N254: [ChannelRaster; 1] = [cr(100, None, r(322_000, 20, 325_300), r(496_700, 20, 500_000))];
const RA_N253: [ChannelRaster; 1] = [cr(100, None, r(333_600, 20, 335_000), r(303_600, 20, 305_000))];
const RA_N252: [ChannelRaster; 1] = [cr(100, None, r(400_000, 20, 404_000), r(436_000, 20, 440_000))];
const RA_N251: [ChannelRaster; 1] = [cr(100, None, r(325_300, 20, 332_100), r(303_600, 20, 311_800))];
const RA_N250: [ChannelRaster; 1] = [cr(100, None, r(333_600, 20, 335_000), r(303_600, 20, 311_800))];
const RA_N248: [ChannelRaster; 2] =
    [cr(15, Some(15), r(1_333_334, 1, 1_366_666), r(1_113_334, 1, 1_250_000)), cr(30, Some(30), r(1_333_334, 2, 1_366_666), r(1_113_334, 2, 1_250_000))];
const RA_N247: [ChannelRaster; 2] =
    [cr(15, Some(15), r(1_316_667, 1, 1_333_333), r(1_113_334, 1, 1_250_000)), cr(30, Some(30), r(1_316_668, 2, 1_333_332), r(1_113_334, 2, 1_250_000))];
const RA_N512: [ChannelRaster; 2] =
    [cr(60, Some(60), r(2_070_833, 1, 2_112_499), r(1_553_336, 4, 1_746_664)), cr(120, Some(120), r(2_070_833, 2, 2_112_499), r(1_553_336, 8, 1_746_664))];
const RA_N511: [ChannelRaster; 2] =
    [cr(60, Some(60), r(2_084_999, 1, 2_112_499), r(1_553_336, 4, 1_746_664)), cr(120, Some(120), r(2_084_999, 2, 2_112_499), r(1_553_336, 8, 1_746_664))];
const RA_N510: [ChannelRaster; 2] =
    [cr(60, Some(60), r(2_070_833, 1, 2_084_999), r(1_553_336, 4, 1_746_664)), cr(120, Some(120), r(2_070_833, 2, 2_084_999), r(1_553_336, 8, 1_746_664))];
const RA_N509: [ChannelRaster; 1] = [cr(120, Some(120), r(1_333_336, 8, 1_366_664), r(1_113_336, 8, 1_250_000))];
const RA_N508: [ChannelRaster; 1] = [cr(120, Some(120), r(1_316_672, 8, 1_333_328), r(1_113_336, 8, 1_250_000))];

/// Table 5.4.2.3-2: the enhanced (10 kHz) raster has the ranges of the 100 kHz raster with step 2.
const fn enhanced(c: ChannelRaster) -> Option<ChannelRaster> {
    Some(cr(10, None, r(c.ul.first, 2, c.ul.last), r(c.dl.first, 2, c.dl.last)))
}

// Table 5.4.3.3-1 / -2 (SS raster) rows.
use SsbPattern::{A, B, C, D, E};
const SS_N256: [SsRaster; 1] = [ss(15, A, r(5_429, 1, 5_494))];
const SS_N255: [SsRaster; 2] = [ss(15, A, r(3_818, 1, 3_892)), ss(30, B, r(3_824, 1, 3_886))];
const SS_N254: [SsRaster; 2] = [ss(15, A, r(6_215, 1, 6_244)), ss(30, C, r(6_220, 1, 6_238))];
const SS_N253: [SsRaster; 1] = [ss(15, A, r(3_800, 1, 3_807))];
const SS_N252: [SsRaster; 1] = [ss(15, A, r(5_456, 1, 5_494))];
const SS_N251_N250: [SsRaster; 2] = [ss(15, A, r(3_800, 1, 3_892)), ss(30, B, r(3_806, 1, 3_886))];
/// n247/n248 (Note 2: "The SCS for the SSB shall be the same as the SCS for the data channel").
const SS_KU_FR1: [SsRaster; 2] = [ss(15, A, r(12_848, 1, 14_268)), ss(30, C, r(12_850, 1, 14_266))];
const SS_KA: [SsRaster; 2] = [ss(120, D, r(17_448, 12, 19_428)), ss(240, E, r(17_472, 24, 19_416))];
const SS_KU_FR2: [SsRaster; 1] = [ss(120, D, r(12_864, 12, 14_256))];

const KU_DL_NOTE: &str = "Region 2: DL limited to 10700-12700 MHz; US: DL limited to 10700-12200 MHz for Mobile VSAT";

/// Every NTN satellite operating band of TS 38.101-5 V20.1.0 Tables 5.2.2-1 (FR1-NTN; n200 is a reserved value, not a band)
/// and 5.2.3-1 (FR2-NTN), in the order of the tables.
pub const BANDS: [NtnBand; 14] = [
    NtnBand {
        band: 256,
        fr: FreqRange::Fr1Ntn,
        ul_khz: (1_980_000, 2_010_000),
        dl_khz: (2_170_000, 2_200_000),
        bws: &BW_S_L_20,
        raster: &RA_N256,
        enhanced_raster: enhanced(RA_N256[0]),
        ss_raster: &SS_N256,
        ss_raster_3mhz: Some(ss(15, A, r(37_492, 1, 37_629))),
        txrx_default_khz: Some(190_000),
        txrx_range_khz: Some((165_000, 215_000)),
        note: "S-band",
    },
    NtnBand {
        band: 255,
        fr: FreqRange::Fr1Ntn,
        ul_khz: (1_626_500, 1_660_500),
        dl_khz: (1_525_000, 1_559_000),
        bws: &BW_S_L_20,
        raster: &RA_N255,
        enhanced_raster: enhanced(RA_N255[0]),
        ss_raster: &SS_N255,
        ss_raster_3mhz: Some(ss(15, A, r(34_267, 1, 34_424))),
        txrx_default_khz: Some(-101_500),
        txrx_range_khz: Some((-130_500, -72_500)),
        note: "L-band",
    },
    NtnBand {
        band: 254,
        fr: FreqRange::Fr1Ntn,
        ul_khz: (1_610_000, 1_626_500),
        dl_khz: (2_483_500, 2_500_000),
        bws: &BW_N254,
        raster: &RA_N254,
        enhanced_raster: enhanced(RA_N254[0]),
        ss_raster: &SS_N254,
        ss_raster_3mhz: Some(ss(15, A, r(39_060, 1, 39_129))),
        txrx_default_khz: Some(873_500),
        txrx_range_khz: Some((862_000, 885_000)),
        note: "L-band UL / S-band DL",
    },
    NtnBand {
        band: 253,
        fr: FreqRange::Fr1Ntn,
        ul_khz: (1_668_000, 1_675_000),
        dl_khz: (1_518_000, 1_525_000),
        bws: &BW_N253,
        raster: &RA_N253,
        enhanced_raster: enhanced(RA_N253[0]),
        ss_raster: &SS_N253,
        ss_raster_3mhz: Some(ss(15, A, r(34_233, 1, 34_254))),
        txrx_default_khz: Some(-150_000),
        txrx_range_khz: Some((-152_000, -148_000)),
        note: "L-band",
    },
    NtnBand {
        band: 252,
        fr: FreqRange::Fr1Ntn,
        ul_khz: (2_000_000, 2_020_000),
        dl_khz: (2_180_000, 2_200_000),
        bws: &BW_S_L_20,
        raster: &RA_N252,
        enhanced_raster: enhanced(RA_N252[0]),
        ss_raster: &SS_N252,
        ss_raster_3mhz: Some(ss(15, A, r(37_541, 1, 37_629))),
        txrx_default_khz: Some(180_000),
        txrx_range_khz: Some((165_000, 195_000)),
        note: "S-band",
    },
    NtnBand {
        band: 251,
        fr: FreqRange::Fr1Ntn,
        ul_khz: (1_626_500, 1_660_500),
        dl_khz: (1_518_000, 1_559_000),
        bws: &BW_S_L_20,
        raster: &RA_N251,
        enhanced_raster: enhanced(RA_N251[0]),
        ss_raster: &SS_N251_N250,
        ss_raster_3mhz: Some(ss(15, A, r(34_233, 1, 34_424))),
        txrx_default_khz: Some(-108_500),
        txrx_range_khz: Some((-137_500, -72_500)),
        note: "L-band",
    },
    NtnBand {
        band: 250,
        fr: FreqRange::Fr1Ntn,
        ul_khz: (1_668_000, 1_675_000),
        dl_khz: (1_518_000, 1_559_000),
        bws: &BW_N250,
        raster: &RA_N250,
        enhanced_raster: enhanced(RA_N250[0]),
        ss_raster: &SS_N251_N250,
        ss_raster_3mhz: Some(ss(15, A, r(34_233, 1, 34_424))),
        txrx_default_khz: Some(-150_000),
        txrx_range_khz: Some((-152_000, -114_000)),
        note: "L-band",
    },
    NtnBand {
        band: 248,
        fr: FreqRange::Fr1Ntn,
        ul_khz: (14_000_000, 14_500_000),
        dl_khz: (10_700_000, 12_750_000),
        bws: &BW_KU_FR1,
        raster: &RA_N248,
        enhanced_raster: None,
        ss_raster: &SS_KU_FR1,
        ss_raster_3mhz: None,
        txrx_default_khz: None,
        txrx_range_khz: Some((-3_795_000, -1_255_000)),
        note: KU_DL_NOTE,
    },
    NtnBand {
        band: 247,
        fr: FreqRange::Fr1Ntn,
        ul_khz: (13_750_000, 14_000_000),
        dl_khz: (10_700_000, 12_750_000),
        bws: &BW_KU_FR1,
        raster: &RA_N247,
        enhanced_raster: None,
        ss_raster: &SS_KU_FR1,
        ss_raster_3mhz: None,
        txrx_default_khz: None,
        txrx_range_khz: Some((-3_295_000, -1_005_000)),
        note: KU_DL_NOTE,
    },
    NtnBand {
        band: 512,
        fr: FreqRange::Fr2Ntn,
        ul_khz: (27_500_000, 30_000_000),
        dl_khz: (17_300_000, 20_200_000),
        bws: &BW_KA,
        raster: &RA_N512,
        enhanced_raster: None,
        ss_raster: &SS_KA,
        ss_raster_3mhz: None,
        txrx_default_khz: None,
        txrx_range_khz: None,
        note: "Ka-band; countries subject to or referring to CEPT ECC Decision(05)01 and ECC Decision (13)01",
    },
    NtnBand {
        band: 511,
        fr: FreqRange::Fr2Ntn,
        ul_khz: (28_350_000, 30_000_000),
        dl_khz: (17_300_000, 20_200_000),
        bws: &BW_KA,
        raster: &RA_N511,
        enhanced_raster: None,
        ss_raster: &SS_KA,
        ss_raster_3mhz: None,
        txrx_default_khz: None,
        txrx_range_khz: None,
        note: "Ka-band; countries subject to or referring to FCC 47 CFR part 25",
    },
    NtnBand {
        band: 510,
        fr: FreqRange::Fr2Ntn,
        ul_khz: (27_500_000, 28_350_000),
        dl_khz: (17_300_000, 20_200_000),
        bws: &BW_KA,
        raster: &RA_N510,
        enhanced_raster: None,
        ss_raster: &SS_KA,
        ss_raster_3mhz: None,
        txrx_default_khz: None,
        txrx_range_khz: None,
        note: "Ka-band; Earth Station operations in the USA subject to FCC 47 CFR part 25 (no ESIM operations, 47 CFR 25.202)",
    },
    NtnBand {
        band: 509,
        fr: FreqRange::Fr2Ntn,
        ul_khz: (14_000_000, 14_500_000),
        dl_khz: (10_700_000, 12_750_000),
        bws: &BW_N509,
        raster: &RA_N509,
        enhanced_raster: None,
        ss_raster: &SS_KU_FR2,
        ss_raster_3mhz: None,
        txrx_default_khz: None,
        txrx_range_khz: Some((-3_750_000, -1_300_000)),
        note: KU_DL_NOTE,
    },
    NtnBand {
        band: 508,
        fr: FreqRange::Fr2Ntn,
        ul_khz: (13_750_000, 14_000_000),
        dl_khz: (10_700_000, 12_750_000),
        bws: &BW_N508,
        raster: &RA_N508,
        enhanced_raster: None,
        ss_raster: &SS_KU_FR2,
        ss_raster_3mhz: None,
        txrx_default_khz: None,
        txrx_range_khz: Some((-3_250_000, -1_050_000)),
        note: KU_DL_NOTE,
    },
];

/// Band numbers of [`BANDS`] (`FreqBandIndicatorNR` values, TS 38.331: INTEGER (1..1024)).
pub const BAND_NUMBERS: [u16; 14] = [256, 255, 254, 253, 252, 251, 250, 248, 247, 512, 511, 510, 509, 508];

/// Table 5.3.2-1 (FR1-NTN) maximum transmission bandwidth configuration N_RB: (SCS kHz, [(MHz, N_RB)]).
pub const NRB_FR1: [(u16, [(u16, u16); 11]); 3] = [
    (15, [(3, 15), (5, 25), (10, 52), (15, 79), (20, 106), (25, 133), (30, 160), (35, 188), (50, 270), (70, 0), (100, 0)]),
    (30, [(3, 0), (5, 11), (10, 24), (15, 38), (20, 51), (25, 65), (30, 78), (35, 92), (50, 133), (70, 189), (100, 273)]),
    (60, [(3, 0), (5, 0), (10, 11), (15, 18), (20, 24), (25, 31), (30, 38), (35, 44), (50, 65), (70, 93), (100, 135)]),
];
/// Table 5.3.2-2 (FR2-NTN); 0 = N/A.
pub const NRB_FR2: [(u16, [(u16, u16); 4]); 2] = [(60, [(50, 66), (100, 132), (200, 264), (400, 0)]), (120, [(50, 32), (100, 66), (200, 132), (400, 264)])];

/// N_RB for a channel bandwidth and SCS (Table 5.3.2-1 / 5.3.2-2); `None` = N/A.
pub fn n_rb(fr: FreqRange, scs_khz: u16, bw_mhz: u16) -> Option<u16> {
    let v = match fr {
        FreqRange::Fr1Ntn => NRB_FR1.iter().find(|r| r.0 == scs_khz)?.1.iter().find(|c| c.0 == bw_mhz)?.1,
        FreqRange::Fr2Ntn => NRB_FR2.iter().find(|r| r.0 == scs_khz)?.1.iter().find(|c| c.0 == bw_mhz)?.1,
    };
    (v > 0).then_some(v)
}

pub fn band(n: u16) -> Option<&'static NtnBand> {
    BANDS.iter().find(|b| b.band == n)
}

/// `"n255"` / `"255"` -> the band.
pub fn parse_band(s: &str) -> Option<&'static NtnBand> {
    let t = s.trim();
    let t = t.strip_prefix('n').or_else(|| t.strip_prefix('N')).unwrap_or(t);
    band(t.parse().ok()?)
}

/// NR-ARFCN -> F_REF, kHz (TS 38.101-5 Table 5.4.2.1-1: 0-3000 MHz 5 kHz, 3000-24250 MHz 15 kHz, 24250-30000 MHz 60 kHz
/// with F_REF-Offs 24250.08 MHz).
pub fn arfcn_to_khz(n: u32) -> Option<u32> {
    match n {
        0..=599_999 => Some(n * 5),
        600_000..=2_016_666 => Some(3_000_000 + (n - 600_000) * 15),
        2_016_667..=2_112_499 => Some(24_250_080 + (n - 2_016_667) * 60),
        _ => None,
    }
}

/// F_REF (kHz) -> NR-ARFCN when it is on the global raster.
pub fn khz_to_arfcn(khz: u32) -> Option<u32> {
    let n = if khz < 3_000_000 {
        (khz % 5 == 0).then(|| khz / 5)?
    } else if khz < 24_250_080 {
        ((khz - 3_000_000) % 15 == 0).then(|| 600_000 + (khz - 3_000_000) / 15)?
    } else {
        ((khz - 24_250_080) % 60 == 0).then(|| 2_016_667 + (khz - 24_250_080) / 60)?
    };
    (arfcn_to_khz(n) == Some(khz)).then_some(n)
}

/// GSCN -> SS_REF, kHz. Above 3 MHz channel bandwidth (Table 5.4.3.1-1): 0-3000 MHz `N * 1200 kHz + M * 50 kHz` with
/// GSCN = 3N + (M-3)/2, M in {1, 3, 5}; 3000-24250 MHz `3000 MHz + N * 1.44 MHz`, GSCN = 7499 + N. 3 MHz channel bandwidth
/// (Table 5.4.3.1-2): `N * 600 kHz + M * 50 kHz + 300 kHz`, GSCN = 26638 + 3N + (M-3)/2.
pub fn gscn_to_khz(gscn: u32) -> Option<u32> {
    let nm = |g: u32| -> (u32, u32) {
        match g % 3 {
            0 => (g / 3, 3),
            2 => ((g + 1) / 3, 1),
            _ => ((g - 1) / 3, 5),
        }
    };
    match gscn {
        2..=7_498 => {
            let (n, m) = nm(gscn);
            (1..=2_499).contains(&n).then_some(n * 1_200 + m * 50)
        }
        7_499..=22_255 => Some(3_000_000 + (gscn - 7_499) * 1_440),
        26_640..=41_636 => {
            let (n, m) = nm(gscn - 26_638);
            (1..=4_999).contains(&n).then_some(n * 600 + m * 50 + 300)
        }
        _ => None,
    }
}

/// Why a carrier is not valid for its band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BandError {
    UnknownBand(u16),
    /// (SCS, bandwidth) is not in Table 5.3.5-1 / 5.3.5-2 for the band (or only for the downlink).
    ChannelBandwidth { scs_khz: u16, bw_mhz: u16 },
    /// The NR-ARFCN is not an applicable channel raster entry of the band (Table 5.4.2.3-1 / -3) for the SCS.
    Raster { arfcn: u32, uplink: bool },
    /// The channel (F_REF +- BW/2) extends beyond the band edge (note of Table 5.4.2.3-1).
    OutsideBand { arfcn: u32, uplink: bool },
    /// F_DL - F_UL outside the Table 5.4.4-1 / 5.4.4-2 range.
    TxRxSeparation { dl_minus_ul_khz: i64 },
    /// No band SS raster entry with this SSB SCS.
    SsbScs(u16),
    /// No GSCN of the band places the SSB inside the carrier on the carrier's subcarrier grid with k_SSB < 16 (FR1, MIB
    /// field without the PBCH bit) / < 12 (FR2).
    NoSsbPosition,
}

/// One FDD NTN carrier (the satellite cell's DL/UL channel) with its frequency-domain signalling, all derived from the band
/// table: DL/UL F_REF, Point A of each direction (TS 38.101-1 Table 5.4.2.2-1: F_REF is RE k = 0 of PRB N_RB/2 for even
/// N_RB, k = 6 of PRB floor(N_RB/2) for odd N_RB, so Point A = F_REF - 6 N_RB SCS), the SSB on the synchronization raster
/// (SS_REF = SSB subcarrier 120, TS 38.101-1 Table 5.4.3.2-1), `offsetToPointA` (TS 38.331 FrequencyInfoDL-SIB: 15 kHz RBs
/// in FR1, 60 kHz RBs in FR2) and `k_SSB` (TS 38.211 7.4.3.1: 15 kHz units in FR1, subCarrierSpacingCommon units in FR2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carrier {
    pub band: u16,
    pub fr: FreqRange,
    pub dl_arfcn: u32,
    pub ul_arfcn: u32,
    pub dl_khz: u32,
    pub ul_khz: u32,
    pub scs_khz: u16,
    pub bw_mhz: u16,
    pub n_rb: u16,
    pub ssb_scs_khz: u16,
    pub ssb_pattern: SsbPattern,
    pub gscn: u32,
    pub ssref_khz: u32,
    pub point_a_dl_arfcn: u32,
    pub point_a_ul_arfcn: u32,
    pub offset_to_point_a: u16,
    pub k_ssb: u8,
}

fn bw_ok(b: &NtnBand, scs_khz: u16, bw_mhz: u16) -> bool {
    // a symmetric FDD carrier: the bandwidth must be valid for the uplink too
    b.bws.iter().any(|c| c.scs_khz == scs_khz && c.bw_mhz == bw_mhz && matches!(c.note, BwNote::None | BwNote::Optional))
}

fn raster_ok(b: &NtnBand, scs_khz: u16, arfcn: u32, uplink: bool) -> bool {
    let hit = |c: &ChannelRaster| (if uplink { c.ul } else { c.dl }).contains(arfcn);
    b.raster.iter().filter(|c| c.scs_khz.map_or(true, |s| s == scs_khz)).any(hit) || b.enhanced_raster.as_ref().is_some_and(hit)
}

impl Carrier {
    /// A carrier of `band` at `dl_arfcn` / `ul_arfcn`, SCS and channel bandwidth (both directions), SSB SCS `ssb_scs_khz`
    /// (the GSCN nearest to the DL F_REF that satisfies the placement rules is chosen), validated against the band table.
    pub fn new(band_n: u16, dl_arfcn: u32, ul_arfcn: u32, scs_khz: u16, bw_mhz: u16, ssb_scs_khz: u16) -> Result<Carrier, BandError> {
        let b = band(band_n).ok_or(BandError::UnknownBand(band_n))?;
        if !bw_ok(b, scs_khz, bw_mhz) {
            return Err(BandError::ChannelBandwidth { scs_khz, bw_mhz });
        }
        let n_rb = n_rb(b.fr, scs_khz, bw_mhz).ok_or(BandError::ChannelBandwidth { scs_khz, bw_mhz })?;
        let half = u32::from(bw_mhz) * 500;
        for (arfcn, uplink, edges) in [(dl_arfcn, false, b.dl_khz), (ul_arfcn, true, b.ul_khz)] {
            if !raster_ok(b, scs_khz, arfcn, uplink) {
                return Err(BandError::Raster { arfcn, uplink });
            }
            let f = arfcn_to_khz(arfcn).ok_or(BandError::Raster { arfcn, uplink })?;
            if f < edges.0 + half || f + half > edges.1 {
                return Err(BandError::OutsideBand { arfcn, uplink });
            }
        }
        let dl_khz = arfcn_to_khz(dl_arfcn).unwrap();
        let ul_khz = arfcn_to_khz(ul_arfcn).unwrap();
        let sep = i64::from(dl_khz) - i64::from(ul_khz);
        if let Some((lo, hi)) = b.txrx_range_khz {
            if sep < i64::from(lo) || sep > i64::from(hi) {
                return Err(BandError::TxRxSeparation { dl_minus_ul_khz: sep });
            }
        }
        let grid = 6 * u32::from(n_rb) * u32::from(scs_khz);
        let point_a_dl = dl_khz - grid;
        let point_a_ul = ul_khz - grid;
        let point_a_dl_arfcn = khz_to_arfcn(point_a_dl).ok_or(BandError::Raster { arfcn: dl_arfcn, uplink: false })?;
        let point_a_ul_arfcn = khz_to_arfcn(point_a_ul).ok_or(BandError::Raster { arfcn: ul_arfcn, uplink: true })?;
        let ssr = if bw_mhz == 3 { b.ss_raster_3mhz.filter(|s| s.ssb_scs_khz == ssb_scs_khz) } else { b.ss_raster.iter().copied().find(|s| s.ssb_scs_khz == ssb_scs_khz) };
        let ssr = ssr.ok_or(BandError::SsbScs(ssb_scs_khz))?;
        // SSB placement: inside the carrier's RBs, SSB subcarrier 0 on the CRB grid's subcarrier raster (15 kHz units in FR1,
        // the common SCS in FR2), k_SSB within the MIB field
        let (unit_khz, kmax, off_unit_khz) = match b.fr {
            FreqRange::Fr1Ntn => (15u32, 16u32, 180u32),
            FreqRange::Fr2Ntn => (u32::from(scs_khz), 12, 720),
        };
        let rb_khz = 12 * u32::from(scs_khz);
        let carrier_hi = point_a_dl + u32::from(n_rb) * rb_khz;
        let ssb_w = 240 * u32::from(ssb_scs_khz);
        let mut best: Option<(u32, u32, u16, u8)> = None;
        let mut g = ssr.gscn.first;
        while g <= ssr.gscn.last {
            if let Some(ssref) = gscn_to_khz(g) {
                let sub0 = ssref.wrapping_sub(120 * u32::from(ssb_scs_khz));
                if ssref >= 120 * u32::from(ssb_scs_khz) && sub0 >= point_a_dl && sub0 + ssb_w <= carrier_hi && (sub0 - point_a_dl) % unit_khz == 0 {
                    let rb = (sub0 - point_a_dl) / rb_khz;
                    let k = (sub0 - point_a_dl - rb * rb_khz) / unit_khz;
                    if k < kmax {
                        let d = ssref.abs_diff(dl_khz);
                        if best.map_or(true, |(_, bd, _, _)| d < bd) {
                            best = Some((g, d, (rb * rb_khz / off_unit_khz) as u16, k as u8));
                        }
                    }
                }
            }
            g += ssr.gscn.step;
        }
        let (gscn, _, offset_to_point_a, k_ssb) = best.ok_or(BandError::NoSsbPosition)?;
        Ok(Carrier {
            band: band_n,
            fr: b.fr,
            dl_arfcn,
            ul_arfcn,
            dl_khz,
            ul_khz,
            scs_khz,
            bw_mhz,
            n_rb,
            ssb_scs_khz,
            ssb_pattern: ssr.pattern,
            gscn,
            ssref_khz: gscn_to_khz(gscn).unwrap(),
            point_a_dl_arfcn,
            point_a_ul_arfcn,
            offset_to_point_a,
            k_ssb,
        })
    }

    pub fn band_info(&self) -> &'static NtnBand {
        band(self.band).expect("validated band")
    }

    /// DL / UL carrier centre (F_REF), Hz.
    pub fn dl_hz(&self) -> f64 {
        f64::from(self.dl_khz) * 1e3
    }
    pub fn ul_hz(&self) -> f64 {
        f64::from(self.ul_khz) * 1e3
    }

    /// Slots per second of the carrier numerology (1000 x 2^mu).
    pub fn slots_per_s(&self) -> u32 {
        u32::from(self.scs_khz) / 15 * 1_000
    }

    /// Ka-band (n510-n512) service link: the TR 38.821 VSAT terminal and payload, rain on the service link.
    pub fn is_ka(&self) -> bool {
        matches!(self.band, 510..=512)
    }

    /// Ku-band bands (n247, n248, n508, n509).
    pub fn is_ku(&self) -> bool {
        matches!(self.band, 247 | 248 | 508 | 509)
    }
}

/// The lab's carrier of each band (DESIGN, docs/ntn.md 4.1): DL F_REF near the band centre on the 100 kHz / FR2 raster, UL at
/// the Table 5.4.4-1 default separation (FR2 Ka: no default in the spec, UL chosen in the band's UL range), SCS 30 kHz /
/// 10 MHz where the band allows it (the sim's 0.5 ms radio slot), else 15 kHz / 5 MHz (n253; n250, whose 10-20 MHz are
/// downlink only); Ka 120 kHz / 50 MHz. `None` for the Ku bands: the sim has no Ku-band link budget source (TBD).
pub fn default_carrier(band_n: u16) -> Option<Carrier> {
    let (dl, ul, scs, bw, ssb) = match band_n {
        256 => (437_000, 399_000, 30, 10, 15),
        255 => (308_400, 328_700, 30, 10, 30),
        254 => (498_400, 323_700, 30, 10, 30),
        253 => (304_300, 334_300, 15, 5, 15),
        252 => (438_000, 402_000, 30, 10, 15),
        251 => (308_400, 330_100, 30, 10, 30),
        250 => (304_300, 334_300, 15, 5, 15),
        512 | 511 => (1_700_000, 2_097_499, 120, 50, 120),
        510 => (1_700_000, 2_077_499, 120, 50, 120),
        _ => return None,
    };
    Carrier::new(band_n, dl, ul, scs, bw, ssb).ok()
}

/// The UL NR-ARFCN at the band's default Tx-Rx separation for a DL NR-ARFCN (FR1-NTN bands with a Table 5.4.4-1 default).
pub fn default_ul_arfcn(band_n: u16, dl_arfcn: u32) -> Option<u32> {
    let b = band(band_n)?;
    let dl = i64::from(arfcn_to_khz(dl_arfcn)?);
    let ul = dl - i64::from(b.txrx_default_khz?);
    khz_to_arfcn(u32::try_from(ul).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn n256_default_is_the_round_1_carrier() {
        let c = default_carrier(256).unwrap();
        assert_eq!((c.dl_khz, c.ul_khz, c.n_rb), (2_185_000, 1_995_000, 24));
        // Point A = 2185 MHz - 6 x 24 x 30 kHz = 2180.68 MHz; SSB 15 kHz, SS_REF = 1200 N + 250 kHz (M = 5) so that SSB
        // subcarrier 0 is on the 15 kHz CRB grid from Point A
        assert_eq!((c.point_a_dl_arfcn, c.gscn, c.ssref_khz, c.offset_to_point_a, c.k_ssb), (436_136, 5_464, 2_185_450, 16, 6));
        assert_eq!(default_ul_arfcn(256, 437_000), Some(399_000));
    }

    #[test]
    fn every_default_carrier_is_valid_and_ku_has_none() {
        for b in BANDS {
            let c = default_carrier(b.band);
            assert_eq!(c.is_none(), matches!(b.band, 247 | 248 | 508 | 509), "n{}", b.band);
        }
        let ka = default_carrier(511).unwrap();
        assert_eq!((ka.dl_khz, ka.ul_khz, ka.n_rb, ka.gscn, ka.offset_to_point_a, ka.k_ssb), (19_500_000, 29_100_000, 32, 18_960, 16, 8));
        let l = default_carrier(255).unwrap();
        assert_eq!((l.dl_khz, l.ul_khz, l.ssb_pattern), (1_542_000, 1_643_500, SsbPattern::B));
    }

    #[test]
    fn carrier_validation_rejects_off_table_values() {
        assert_eq!(Carrier::new(253, 304_300, 334_300, 30, 10, 15), Err(BandError::ChannelBandwidth { scs_khz: 30, bw_mhz: 10 }));
        assert_eq!(Carrier::new(250, 304_300, 334_300, 15, 10, 15), Err(BandError::ChannelBandwidth { scs_khz: 15, bw_mhz: 10 })); // DL only
        assert_eq!(Carrier::new(256, 437_001, 399_000, 30, 10, 15), Err(BandError::Raster { arfcn: 437_001, uplink: false }));
        assert_eq!(Carrier::new(256, 434_000, 396_000, 30, 10, 15), Err(BandError::OutsideBand { arfcn: 434_000, uplink: false }));
        // (the Table 5.4.4-1 ranges equal the band-edge span for these bandwidths, so TxRxSeparation needs off-band values)
        assert_eq!(Carrier::new(256, 437_000, 399_000, 30, 10, 30), Err(BandError::SsbScs(30)));
        assert_eq!(Carrier::new(511, 1_700_000, 2_077_499, 120, 50, 120), Err(BandError::Raster { arfcn: 2_077_499, uplink: true })); // n510 UL
        assert_eq!(Carrier::new(511, 1_700_000, 2_097_499, 30, 50, 120), Err(BandError::ChannelBandwidth { scs_khz: 30, bw_mhz: 50 }));
        assert_eq!(parse_band("n511").map(|b| b.band), Some(511));
        assert!(parse_band("n200").is_none() && parse_band("n249").is_none());
    }

    #[test]
    fn global_rasters_round_trip() {
        for n in [0u32, 599_999, 600_000, 2_016_666, 2_016_667, 2_112_499] {
            assert_eq!(khz_to_arfcn(arfcn_to_khz(n).unwrap()), Some(n));
        }
        assert_eq!(gscn_to_khz(5_460), Some(2_184_150));
        assert_eq!(gscn_to_khz(7_499), Some(3_000_000));
        assert_eq!(gscn_to_khz(26_640), Some(950)); // 3 MHz table: GSCN 26638 + 3N + (M-3)/2 = 26640 -> N 1, M 1: 600 + 50 + 300 kHz
    }
}
