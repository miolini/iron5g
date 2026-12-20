//! MAC Control Elements (TS 38.321 V19.4.0 clause 6.1.3) and the LCID tables of 6.2.1.
//!
//! Payload layouts follow the figures of 6.1.3.x; every layout is checked against Wireshark's
//! mac-nr dissector in `tests/mac_oracle.rs` (field values asserted, malformed/expert items
//! fail the test). Implemented CEs (28):
//!
//! * DL-SCH: Recommended bit rate, SP ZP CSI-RS resource set A/D, PUCCH spatial relation A/D,
//!   SP SRS A/D, SP CSI reporting on PUCCH A/D, TCI state indication (PDCCH), TCI states A/D
//!   (PDSCH), aperiodic CSI trigger state subselection, SP CSI-RS/CSI-IM A/D, duplication A/D,
//!   SCell A/D (1 and 4 octet), Long DRX command, DRX command, timing advance command, UE
//!   contention resolution identity.
//! * UL-SCH: CCCH 48 and 64 bit, C-RNTI, short / long / short truncated / long truncated BSR,
//!   single entry PHR, multiple entry PHR (1 and 4 octet Ci), configured grant confirmation,
//!   recommended bit rate query.
//!
//! * NTN (Rel-17): Timing Advance Report (UL LCID 44, 6.1.3.56) and Differential Koffset (DL one-octet eLCID 230,
//!   6.1.3.57; subheader R/LCID 34 + eLCID octet), oracle `tests/ntn_mac_oracle.rs`.
//!
//! Not implemented (reserved/unknown LCIDs and eLCIDs are rejected, never skipped): the other eLCID-indexed CEs of
//! Rel-16 onwards (e.g. enhanced BFR, LBT failure, positioning SRS, sidelink, LTM, Rel-18/19 additions) and the
//! two-octet eLCID subheader.

#[allow(unused_imports)]
use crate::prelude::*;

/// Direction of the shared channel a MAC PDU is carried on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacDir {
    Ul,
    Dl,
}

/// UL-SCH LCIDs (Table 6.2.1-2).
pub mod ul_lcid {
    pub const CCCH_64: u8 = 0;
    pub const CCCH_48: u8 = 52;
    pub const RECOMMENDED_BIT_RATE_QUERY: u8 = 53;
    pub const ME_PHR_4: u8 = 54;
    pub const CG_CONFIRMATION: u8 = 55;
    pub const ME_PHR_1: u8 = 56;
    pub const SE_PHR: u8 = 57;
    pub const C_RNTI: u8 = 58;
    pub const SHORT_TRUNC_BSR: u8 = 59;
    pub const LONG_TRUNC_BSR: u8 = 60;
    pub const SHORT_BSR: u8 = 61;
    pub const LONG_BSR: u8 = 62;
    /// Timing Advance Report (6.1.3.56; NTN/ATG, Rel-17).
    pub const TA_REPORT: u8 = 44;
}

/// DL-SCH LCIDs (Table 6.2.1-1).
pub mod dl_lcid {
    pub const CCCH: u8 = 0;
    pub const RECOMMENDED_BIT_RATE: u8 = 47;
    pub const SP_ZP_CSI_RS: u8 = 48;
    pub const PUCCH_SPATIAL_RELATION: u8 = 49;
    pub const SP_SRS: u8 = 50;
    pub const SP_CSI_REPORT_PUCCH: u8 = 51;
    pub const TCI_STATE_PDCCH: u8 = 52;
    pub const TCI_STATES_PDSCH: u8 = 53;
    pub const APERIODIC_CSI_TRIGGER: u8 = 54;
    pub const SP_CSI_RS_IM: u8 = 55;
    pub const DUPLICATION: u8 = 56;
    pub const SCELL_4: u8 = 57;
    pub const SCELL_1: u8 = 58;
    pub const LONG_DRX: u8 = 59;
    pub const DRX: u8 = 60;
    pub const TIMING_ADVANCE: u8 = 61;
    pub const CONTENTION_RESOLUTION: u8 = 62;
}

/// DL-SCH extended LCIDs (Table 6.2.1-1b; one-octet eLCID field, subheader LCID 34). The eLCID field carries the
/// codepoint (index = codepoint + 64).
pub mod dl_elcid {
    /// LCID value of the subheader that is followed by a one-octet eLCID (Table 6.2.1-1).
    pub const ONE_OCTET: u8 = 34;
    /// Differential Koffset (6.1.3.57; NTN, Rel-17): codepoint 230, index 294.
    pub const DIFFERENTIAL_KOFFSET: u8 = 230;
}

/// Size class of a MAC CE: fixed size takes the R/LCID(/eLCID) subheader, variable size the R/F/LCID(/eLCID)/L one
/// (TS 38.321 V19.4.0 6.1.2, Figures 6.1.2-1..3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeSize {
    Fixed(usize),
    Variable,
}

/// UL-SCH one-octet extended LCIDs (TS 38.321 V19.4.0 Table 6.2.1-2b; subheader LCID 34, eLCID field = codepoint,
/// index = codepoint + 64). Codepoints 0..=214 are reserved.
pub mod ul_elcid {
    use super::CeSize::{self, Fixed, Variable};

    /// LCID value of the subheader that is followed by a one-octet eLCID (Table 6.2.1-2).
    pub const ONE_OCTET: u8 = 34;
    /// LCID value of the subheader that is followed by a two-octet eLCID (Table 6.2.1-2). Not supported here: per
    /// 6.2.1 NOTE 2 it is used only for IAB backhaul (owner scope question Q-R19-6).
    pub const TWO_OCTET: u8 = 33;
    pub const EXTENDED_SHORT_BSR: u8 = 247;
    pub const EXTENDED_LONG_BSR: u8 = 248;

    /// (codepoint, Table 6.2.1-2b name, size). The size class comes from each CE's own clause:
    /// 6.1.3.1 BSR formats (Extended Short / Short Truncated: 8-bit LCG ID + 8-bit Buffer Size = 2 octets, fixed; the
    /// long, refined and pre-emptive formats variable), 6.1.3.22 Guard Symbols (fixed, 4 octets), 6.1.3.23 BFR
    /// (variable), 6.1.3.31 Multiple Entry CG Confirmation (fixed, 4 octets), 6.1.3.34 SL CG Confirmation (one octet,
    /// Figure 6.1.3.34-1), 6.1.3.37 Guard Symbols Case-6/7 (fixed, 3 octets), 6.1.3.39 Case-6 Timing Request (fixed,
    /// zero bits), 6.1.3.40 Positioning MG Request (fixed, 8 bits), 6.1.3.43 Enhanced BFR (variable), 6.1.3.48/49
    /// Enhanced SE/ME PHR (variable), 6.1.3.50 Enhanced SE PHR mTRP (fixed, 3 octets), 6.1.3.51 (variable), 6.1.3.62/63/64
    /// IAB-MT beam, DL Tx power, PSD range (variable), 6.1.3.69 SL LBT failure (fixed, 8 bits), 6.1.3.72 DSR
    /// (variable), 6.1.3.74 SL-PRS Resource Request (variable), 6.1.3.78/79 PHR with assumed PUSCH (variable),
    /// 6.1.3.81 Enhanced SE PHR mTRP STx2P (fixed, 4 octets), 6.1.3.82 (variable), 6.1.3.84 Event Triggered L1
    /// Measurement Report (variable), 6.1.3.86 UL Rate Control (variable). Names are checked against the spec text by
    /// tools/ref/check_mac_tables.py.
    pub const TABLE: [(u8, &str, CeSize); 41] = [
        (215, "Multiple Entry Delay Status Report", Variable),
        (216, "UL Rate Control", Variable),
        (217, "Event Triggered L1 Measurement Report", Variable),
        (218, "Truncated Event Triggered L1 Measurement Report", Variable),
        (219, "Enhanced Multiple Entry PHR for multiple TRP STx2P (four octets Ci)", Variable),
        (220, "Enhanced Multiple Entry PHR for multiple TRP STx2P (one octets Ci)", Variable),
        (221, "Enhanced Single Entry PHR for multiple TRP STx2P", Fixed(4)),
        (222, "SL LBT Failure", Fixed(1)),
        (223, "Multiple Entry PHR with assumed PUSCH (four octets Ci)", Variable),
        (224, "Multiple Entry PHR with assumed PUSCH (one octets Ci)", Variable),
        (225, "Single Entry PHR with assumed PUSCH", Variable),
        (226, "SL-PRS Resource Request", Variable),
        (227, "Refined Long BSR", Variable),
        (228, "Single Entry Delay Status Report", Variable),
        (229, "Enhanced Multiple Entry PHR for multiple TRP (four octets Ci)", Variable),
        (230, "Enhanced Multiple Entry PHR for multiple TRP (one octets Ci)", Variable),
        (231, "Enhanced Single Entry PHR for multiple TRP", Fixed(3)),
        (232, "Enhanced Multiple Entry PHR (four octets Ci)", Variable),
        (233, "Enhanced Multiple Entry PHR (one octets Ci)", Variable),
        (234, "Enhanced Single Entry PHR", Variable),
        (235, "Enhanced BFR (one octet Ci)", Variable),
        (236, "Enhanced BFR (four octet Ci)", Variable),
        (237, "Truncated Enhanced BFR (four octet Ci)", Variable),
        (238, "Positioning Measurement Gap Activation/Deactivation Request", Fixed(1)),
        (239, "IAB-MT Recommended Beam Indication", Variable),
        (240, "Desired IAB-MT PSD range", Variable),
        (241, "Desired DL Tx Power Adjustment", Variable),
        (242, "Case-6 Timing Request", Fixed(0)),
        (243, "Desired Guard Symbols for Case 6 timing", Fixed(3)),
        (244, "Desired Guard Symbols for Case 7 timing", Fixed(3)),
        (245, "Extended Short Truncated BSR", Fixed(2)),
        (246, "Extended Long Truncated BSR", Variable),
        (247, "Extended Short BSR", Fixed(2)),
        (248, "Extended Long BSR", Variable),
        (249, "Extended Pre-emptive BSR", Variable),
        (250, "BFR (four octets Ci)", Variable),
        (251, "Truncated BFR (four octets Ci)", Variable),
        (252, "Multiple Entry Configured Grant Confirmation", Fixed(4)),
        (253, "Sidelink Configured Grant Confirmation", Fixed(1)),
        (254, "Desired Guard Symbols", Fixed(4)),
        (255, "Pre-emptive BSR", Variable),
    ];

    /// Size class of UL one-octet eLCID `codepoint`; `None` = reserved.
    pub fn size(codepoint: u8) -> Option<CeSize> {
        TABLE.iter().find(|t| t.0 == codepoint).map(|t| t.2)
    }

    /// Table 6.2.1-2b name of `codepoint`; `None` = reserved.
    pub fn name(codepoint: u8) -> Option<&'static str> {
        TABLE.iter().find(|t| t.0 == codepoint).map(|t| t.1)
    }
}

/// Padding subPDU (both directions).
pub const LCID_PADDING: u8 = 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeError {
    /// Payload shorter/longer than the CE's figure allows.
    BadLength { lcid: u8, len: usize },
    /// A field does not fit its bit width.
    FieldRange(&'static str),
    /// LCID is not a MAC CE implemented here for this direction.
    UnsupportedLcid(u8),
}

/// Recommended bit rate (DL) / recommended bit rate query (UL), 6.1.3.20/6.1.3.21: LCID (6),
/// UL/DL (1), Bit Rate (6), then 3 reserved bits (written as 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecommendedBitRate {
    pub lcid: u8,
    /// UL/DL bit: 0 = DL, 1 = UL.
    pub uplink: bool,
    pub bit_rate: u8,
}

/// One Power Headroom entry of the multiple entry PHR (6.1.3.9): P, V, PH(6) and, when V=0,
/// a second octet with Pcmax,f,c(6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhrEntry {
    pub p: bool,
    pub v: bool,
    pub ph: u8,
    /// Present iff `v == false`.
    pub pcmax: Option<u8>,
}

/// Multiple entry PHR MAC CE. `ci` bit i (1..=31) says SCell index i is reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiEntryPhr {
    /// LCID 54 (four octets of Ci, SCell indexes up to 31) instead of LCID 56 (one octet, up to 7).
    pub four_octet: bool,
    pub ci: u32,
    /// Type 2 PH of the SpCell of the other MAC entity; present iff phr-Type2OtherCell is set.
    pub type2_spcell: Option<PhrEntry>,
    pub type1_pcell: PhrEntry,
    /// One entry per set Ci bit in ascending SCell index order.
    pub scells: Vec<PhrEntry>,
}

/// Long BSR / Long Truncated BSR (6.1.3.1): LCG bitmap (LCG7 is the MSB) and one 8-bit buffer
/// size index per set bit in ascending LCG order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LongBsr {
    pub bitmap: u8,
    pub bs: Vec<u8>,
}

/// SP SRS Activation/Deactivation (6.1.3.17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpSrs {
    pub activate: bool,
    pub cell: u8,
    pub bwp: u8,
    pub sul: bool,
    pub set_id: u8,
    /// Activation only: (F, resource id 7 bit) per resource and optionally (cell, bwp) each
    /// (octets present iff `c` is set, in which case every resource has a pair).
    pub resources: Vec<SpSrsResource>,
    pub c: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpSrsResource {
    /// F = 1: NZP CSI-RS resource index, F = 0: SSB index / SRS resource index (Wireshark shows the
    /// F=0 index with 6 bits; values >= 64 with F=0 are not covered by the oracle vectors).
    pub f: bool,
    pub resource_id: u8,
    pub cell_bwp: Option<(u8, u8)>,
}

/// SP CSI-RS / CSI-IM resource set A/D (6.1.3.12, Figure 6.1.3.12-1; verified against the V19.4.0 text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpCsiRsIm {
    pub activate: bool,
    pub cell: u8,
    pub bwp: u8,
    pub csi_rs_set: u8,
    /// Some(id) iff the IM bit is set.
    pub csi_im_set: Option<u8>,
    /// Activation only: TCI state ids (7 bit), one octet each.
    pub tci_states: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacCe {
    // ---- UL-SCH ----
    Ccch48([u8; 6]),
    Ccch64([u8; 8]),
    CRnti(u16),
    ShortBsr { lcg: u8, bs: u8 },
    ShortTruncatedBsr { lcg: u8, bs: u8 },
    LongBsr(LongBsr),
    LongTruncatedBsr(LongBsr),
    SingleEntryPhr { ph: u8, pcmax: u8 },
    MultiEntryPhr(MultiEntryPhr),
    ConfiguredGrantConfirmation,
    RecommendedBitRateQuery(RecommendedBitRate),
    // ---- DL-SCH ----
    RecommendedBitRate(RecommendedBitRate),
    SpZpCsiRs { activate: bool, cell: u8, bwp: u8, set_id: u8 },
    PucchSpatialRelation { cell: u8, bwp: u8, pucch_resource: u8, bitmap: u8 },
    SpSrs(SpSrs),
    SpCsiReportPucch { cell: u8, bwp: u8, bitmap: u8 },
    TciStatePdcch { cell: u8, coreset: u8, tci_state: u8 },
    /// Bitmap octets T(N+7)..T(N) each, first octet = TCI states 0..7.
    TciStatesPdsch { cell: u8, bwp: u8, bitmap: Vec<u8> },
    AperiodicCsiTrigger { cell: u8, bwp: u8, bitmap: Vec<u8> },
    SpCsiRsIm(SpCsiRsIm),
    /// D1..D7 of DRB 1..7; DRB i is bit i (bit 0 is reserved).
    Duplication { drb_bitmap: u8 },
    /// `four_octet`: LCID 57 (C1..C31), else LCID 58 (C1..C7); bit i of `cells` = C_i.
    SCellActDeact { four_octet: bool, cells: u32 },
    LongDrx,
    Drx,
    TimingAdvance { tag: u8, ta: u8 },
    ContentionResolution([u8; 6]),
    // ---- NTN (Rel-17) ----
    /// UL: Timing Advance Report (6.1.3.56): R R + 14-bit TA = least integer number of 15 kHz slots >= T_TA.
    TimingAdvanceReport { ta_slots: u16 },
    /// DL (eLCID 230): Differential Koffset (6.1.3.57): R R + 6-bit K_UE,offset in 15 kHz slots (38.213 4.2).
    DifferentialKoffset { koffset: u8 },
}

/// Decode-time context that the bit stream alone does not carry.
#[derive(Debug, Clone, Copy, Default)]
pub struct CeContext {
    /// phr-Type2OtherCell: the multiple entry PHR starts with a Type 2 SpCell entry.
    pub phr_type2_other_cell: bool,
}

fn chk(v: u32, bits: u32, what: &'static str) -> Result<u8, CeError> {
    if v >= (1 << bits) {
        Err(CeError::FieldRange(what))
    } else {
        Ok(v as u8)
    }
}

fn enc_phr_entry(e: &PhrEntry, out: &mut Vec<u8>) -> Result<(), CeError> {
    let ph = chk(u32::from(e.ph), 6, "PH")?;
    out.push((u8::from(e.p) << 7) | (u8::from(e.v) << 6) | ph);
    match (e.v, e.pcmax) {
        (false, Some(pc)) => out.push(chk(u32::from(pc), 6, "Pcmax")?),
        (true, None) => {}
        _ => return Err(CeError::FieldRange("PHR entry: Pcmax present iff V=0")),
    }
    Ok(())
}

fn dec_phr_entry(b: &[u8], i: &mut usize, lcid: u8) -> Result<PhrEntry, CeError> {
    let bad = CeError::BadLength { lcid, len: b.len() };
    let o = *b.get(*i).ok_or(bad)?;
    *i += 1;
    let v = o & 0x40 != 0;
    let pcmax = if v {
        None
    } else {
        let p = *b.get(*i).ok_or(bad)?;
        *i += 1;
        Some(p & 0x3f)
    };
    Ok(PhrEntry { p: o & 0x80 != 0, v, ph: o & 0x3f, pcmax })
}

impl MacCe {
    /// LCID of the CE's subheader.
    pub fn lcid(&self) -> u8 {
        use MacCe::*;
        match self {
            Ccch48(_) => ul_lcid::CCCH_48,
            Ccch64(_) => ul_lcid::CCCH_64,
            CRnti(_) => ul_lcid::C_RNTI,
            ShortBsr { .. } => ul_lcid::SHORT_BSR,
            ShortTruncatedBsr { .. } => ul_lcid::SHORT_TRUNC_BSR,
            LongBsr(_) => ul_lcid::LONG_BSR,
            LongTruncatedBsr(_) => ul_lcid::LONG_TRUNC_BSR,
            SingleEntryPhr { .. } => ul_lcid::SE_PHR,
            MultiEntryPhr(m) => {
                if m.four_octet {
                    ul_lcid::ME_PHR_4
                } else {
                    ul_lcid::ME_PHR_1
                }
            }
            ConfiguredGrantConfirmation => ul_lcid::CG_CONFIRMATION,
            RecommendedBitRateQuery(_) => ul_lcid::RECOMMENDED_BIT_RATE_QUERY,
            RecommendedBitRate(_) => dl_lcid::RECOMMENDED_BIT_RATE,
            SpZpCsiRs { .. } => dl_lcid::SP_ZP_CSI_RS,
            PucchSpatialRelation { .. } => dl_lcid::PUCCH_SPATIAL_RELATION,
            SpSrs(_) => dl_lcid::SP_SRS,
            SpCsiReportPucch { .. } => dl_lcid::SP_CSI_REPORT_PUCCH,
            TciStatePdcch { .. } => dl_lcid::TCI_STATE_PDCCH,
            TciStatesPdsch { .. } => dl_lcid::TCI_STATES_PDSCH,
            AperiodicCsiTrigger { .. } => dl_lcid::APERIODIC_CSI_TRIGGER,
            SpCsiRsIm(_) => dl_lcid::SP_CSI_RS_IM,
            Duplication { .. } => dl_lcid::DUPLICATION,
            SCellActDeact { four_octet, .. } => {
                if *four_octet {
                    dl_lcid::SCELL_4
                } else {
                    dl_lcid::SCELL_1
                }
            }
            LongDrx => dl_lcid::LONG_DRX,
            Drx => dl_lcid::DRX,
            TimingAdvance { .. } => dl_lcid::TIMING_ADVANCE,
            ContentionResolution(_) => dl_lcid::CONTENTION_RESOLUTION,
            TimingAdvanceReport { .. } => ul_lcid::TA_REPORT,
            DifferentialKoffset { .. } => dl_elcid::ONE_OCTET,
        }
    }

    /// One-octet eLCID that follows the subheader (LCID 34), for eLCID-indexed CEs.
    pub fn elcid(&self) -> Option<u8> {
        match self {
            MacCe::DifferentialKoffset { .. } => Some(dl_elcid::DIFFERENTIAL_KOFFSET),
            _ => None,
        }
    }

    /// Decode the payload of a DL one-octet-eLCID CE (subheader LCID 34 + eLCID `elcid`).
    pub fn decode_elcid1_payload(dir: MacDir, elcid: u8, p: &[u8]) -> Result<MacCe, CeError> {
        match (dir, elcid) {
            (MacDir::Dl, dl_elcid::DIFFERENTIAL_KOFFSET) => {
                if p.len() != 1 {
                    return Err(CeError::BadLength { lcid: dl_elcid::ONE_OCTET, len: p.len() });
                }
                if p[0] & 0xc0 != 0 {
                    return Err(CeError::FieldRange("Differential Koffset: R bits set"));
                }
                Ok(MacCe::DifferentialKoffset { koffset: p[0] & 0x3f })
            }
            _ => Err(CeError::UnsupportedLcid(elcid)),
        }
    }

    /// Direction the CE is valid on.
    pub fn dir(&self) -> MacDir {
        use MacCe::*;
        match self {
            Ccch48(_) | Ccch64(_) | CRnti(_) | ShortBsr { .. } | ShortTruncatedBsr { .. } | LongBsr(_)
            | LongTruncatedBsr(_) | SingleEntryPhr { .. } | MultiEntryPhr(_) | ConfiguredGrantConfirmation
            | RecommendedBitRateQuery(_) | TimingAdvanceReport { .. } => MacDir::Ul,
            _ => MacDir::Dl,
        }
    }

    /// Payload octets (without subheader).
    pub fn encode_payload(&self) -> Result<Vec<u8>, CeError> {
        use MacCe::*;
        let mut o = Vec::new();
        match self {
            Ccch48(s) => o.extend_from_slice(s),
            Ccch64(s) => o.extend_from_slice(s),
            CRnti(r) => o.extend_from_slice(&r.to_be_bytes()),
            ShortBsr { lcg, bs } | ShortTruncatedBsr { lcg, bs } => {
                o.push((chk(u32::from(*lcg), 3, "LCG ID")? << 5) | chk(u32::from(*bs), 5, "BS")?)
            }
            LongBsr(l) | LongTruncatedBsr(l) => {
                if l.bs.len() != l.bitmap.count_ones() as usize {
                    return Err(CeError::FieldRange("long BSR: one BS per set LCG bit"));
                }
                o.push(l.bitmap);
                o.extend_from_slice(&l.bs);
            }
            SingleEntryPhr { ph, pcmax } => {
                o.push(chk(u32::from(*ph), 6, "PH")?);
                o.push(chk(u32::from(*pcmax), 6, "Pcmax")?);
            }
            MultiEntryPhr(m) => {
                if m.ci & 1 != 0 || (!m.four_octet && m.ci > 0xff) {
                    return Err(CeError::FieldRange("Ci"));
                }
                if m.scells.len() != m.ci.count_ones() as usize {
                    return Err(CeError::FieldRange("multiple entry PHR: one entry per set Ci"));
                }
                // Octet 1: C7..C1 R; octets 2..4: C15..C8, C23..C16, C31..C24.
                o.push((m.ci & 0xff) as u8);
                if m.four_octet {
                    o.push((m.ci >> 8) as u8);
                    o.push((m.ci >> 16) as u8);
                    o.push((m.ci >> 24) as u8);
                }
                if let Some(e) = &m.type2_spcell {
                    enc_phr_entry(e, &mut o)?;
                }
                enc_phr_entry(&m.type1_pcell, &mut o)?;
                for e in &m.scells {
                    enc_phr_entry(e, &mut o)?;
                }
            }
            ConfiguredGrantConfirmation | LongDrx | Drx => {}
            RecommendedBitRateQuery(r) | RecommendedBitRate(r) => {
                let lcid = chk(u32::from(r.lcid), 6, "LCID")?;
                let br = chk(u32::from(r.bit_rate), 6, "Bit Rate")?;
                o.push((lcid << 2) | (u8::from(r.uplink) << 1) | (br >> 5));
                o.push((br & 0x1f) << 3);
            }
            SpZpCsiRs { activate, cell, bwp, set_id } => {
                o.push((u8::from(*activate) << 7) | (chk(u32::from(*cell), 5, "cell")? << 2) | chk(u32::from(*bwp), 2, "bwp")?);
                o.push(chk(u32::from(*set_id), 4, "set id")?);
            }
            PucchSpatialRelation { cell, bwp, pucch_resource, bitmap } => {
                o.push((chk(u32::from(*cell), 5, "cell")? << 2) | chk(u32::from(*bwp), 2, "bwp")?);
                o.push(chk(u32::from(*pucch_resource), 7, "PUCCH resource")?);
                o.push(*bitmap);
            }
            SpSrs(s) => {
                o.push((u8::from(s.activate) << 7) | (chk(u32::from(s.cell), 5, "cell")? << 2) | chk(u32::from(s.bwp), 2, "bwp")?);
                o.push((u8::from(s.c) << 5) | (u8::from(s.sul) << 4) | chk(u32::from(s.set_id), 4, "set id")?);
                if s.activate {
                    for r in &s.resources {
                        o.push((u8::from(r.f) << 7) | chk(u32::from(r.resource_id), 7, "resource id")?);
                    }
                    if s.c {
                        for r in &s.resources {
                            let (c, b) = r.cell_bwp.ok_or(CeError::FieldRange("SP SRS: C set needs cell/bwp per resource"))?;
                            o.push((chk(u32::from(c), 5, "res cell")? << 2) | chk(u32::from(b), 2, "res bwp")?);
                        }
                    }
                } else if !s.resources.is_empty() {
                    return Err(CeError::FieldRange("SP SRS deactivation carries no resources"));
                }
            }
            SpCsiReportPucch { cell, bwp, bitmap } => {
                o.push((chk(u32::from(*cell), 5, "cell")? << 2) | chk(u32::from(*bwp), 2, "bwp")?);
                o.push(*bitmap);
            }
            TciStatePdcch { cell, coreset, tci_state } => {
                let cs = chk(u32::from(*coreset), 4, "CORESET")?;
                o.push((chk(u32::from(*cell), 5, "cell")? << 3) | (cs >> 1));
                o.push(((cs & 1) << 7) | chk(u32::from(*tci_state), 7, "TCI state")?);
            }
            TciStatesPdsch { cell, bwp, bitmap } | AperiodicCsiTrigger { cell, bwp, bitmap } => {
                if bitmap.is_empty() {
                    return Err(CeError::FieldRange("bitmap octets"));
                }
                o.push((chk(u32::from(*cell), 5, "cell")? << 2) | chk(u32::from(*bwp), 2, "bwp")?);
                o.extend_from_slice(bitmap);
            }
            SpCsiRsIm(s) => {
                o.push((u8::from(s.activate) << 7) | (chk(u32::from(s.cell), 5, "cell")? << 2) | chk(u32::from(s.bwp), 2, "bwp")?);
                // Figure 6.1.3.12-1: Oct 2 = R | IM | SP CSI-RS resource set ID (6 bit), Oct 3 = R R | SP CSI-IM set ID (6 bit).
                o.push((u8::from(s.csi_im_set.is_some()) << 6) | chk(u32::from(s.csi_rs_set), 6, "CSI-RS set")?);
                if let Some(im) = s.csi_im_set {
                    o.push(chk(u32::from(im), 6, "CSI-IM set")?);
                }
                if s.activate {
                    for t in &s.tci_states {
                        o.push(chk(u32::from(*t), 7, "TCI state")?);
                    }
                } else if !s.tci_states.is_empty() {
                    return Err(CeError::FieldRange("deactivation carries no TCI states"));
                }
            }
            Duplication { drb_bitmap } => {
                if drb_bitmap & 1 != 0 {
                    return Err(CeError::FieldRange("duplication: bit 0 is reserved"));
                }
                o.push(*drb_bitmap)
            }
            SCellActDeact { four_octet, cells } => {
                if cells & 1 != 0 || (!four_octet && *cells > 0xff) {
                    return Err(CeError::FieldRange("SCell bitmap"));
                }
                o.push((*cells & 0xff) as u8);
                if *four_octet {
                    o.extend_from_slice(&[(*cells >> 8) as u8, (*cells >> 16) as u8, (*cells >> 24) as u8]);
                }
            }
            TimingAdvance { tag, ta } => o.push((chk(u32::from(*tag), 2, "TAG ID")? << 6) | chk(u32::from(*ta), 6, "TA command")?),
            ContentionResolution(id) => o.extend_from_slice(id),
            TimingAdvanceReport { ta_slots } => {
                if *ta_slots >= 1 << 14 {
                    return Err(CeError::FieldRange("Timing Advance Report: 14-bit TA"));
                }
                o.extend_from_slice(&ta_slots.to_be_bytes())
            }
            DifferentialKoffset { koffset } => o.push(chk(u32::from(*koffset), 6, "Differential Koffset")?),
        }
        Ok(o)
    }

    /// Decode a payload for `lcid` on `dir`.
    pub fn decode_payload(dir: MacDir, lcid: u8, p: &[u8], ctx: CeContext) -> Result<MacCe, CeError> {
        let bad = CeError::BadLength { lcid, len: p.len() };
        let need = |n: usize| if p.len() == n { Ok(()) } else { Err(bad) };
        Ok(match (dir, lcid) {
            (MacDir::Ul, ul_lcid::CCCH_48) => {
                need(6)?;
                MacCe::Ccch48(p.try_into().unwrap())
            }
            (MacDir::Ul, ul_lcid::CCCH_64) => {
                need(8)?;
                MacCe::Ccch64(p.try_into().unwrap())
            }
            (MacDir::Ul, ul_lcid::C_RNTI) => {
                need(2)?;
                MacCe::CRnti(u16::from_be_bytes([p[0], p[1]]))
            }
            (MacDir::Ul, ul_lcid::TA_REPORT) => {
                need(2)?;
                if p[0] & 0xc0 != 0 {
                    return Err(CeError::FieldRange("Timing Advance Report: R bits set"));
                }
                MacCe::TimingAdvanceReport { ta_slots: u16::from_be_bytes([p[0], p[1]]) }
            }
            (MacDir::Ul, ul_lcid::SHORT_BSR) | (MacDir::Ul, ul_lcid::SHORT_TRUNC_BSR) => {
                need(1)?;
                let (lcg, bs) = (p[0] >> 5, p[0] & 0x1f);
                if lcid == ul_lcid::SHORT_BSR {
                    MacCe::ShortBsr { lcg, bs }
                } else {
                    MacCe::ShortTruncatedBsr { lcg, bs }
                }
            }
            (MacDir::Ul, ul_lcid::LONG_BSR) | (MacDir::Ul, ul_lcid::LONG_TRUNC_BSR) => {
                let bitmap = *p.first().ok_or(bad)?;
                if p.len() != 1 + bitmap.count_ones() as usize {
                    return Err(bad);
                }
                let l = LongBsr { bitmap, bs: p[1..].to_vec() };
                if lcid == ul_lcid::LONG_BSR {
                    MacCe::LongBsr(l)
                } else {
                    MacCe::LongTruncatedBsr(l)
                }
            }
            (MacDir::Ul, ul_lcid::SE_PHR) => {
                need(2)?;
                MacCe::SingleEntryPhr { ph: p[0] & 0x3f, pcmax: p[1] & 0x3f }
            }
            (MacDir::Ul, ul_lcid::ME_PHR_1) | (MacDir::Ul, ul_lcid::ME_PHR_4) => {
                let four = lcid == ul_lcid::ME_PHR_4;
                let nci = if four { 4 } else { 1 };
                if p.len() < nci {
                    return Err(bad);
                }
                let mut ci = 0u32;
                for (k, b) in p[..nci].iter().enumerate() {
                    ci |= u32::from(*b) << (8 * k);
                }
                ci &= !1;
                let mut i = nci;
                let type2_spcell = if ctx.phr_type2_other_cell { Some(dec_phr_entry(p, &mut i, lcid)?) } else { None };
                let type1_pcell = dec_phr_entry(p, &mut i, lcid)?;
                let mut scells = Vec::new();
                for _ in 0..ci.count_ones() {
                    scells.push(dec_phr_entry(p, &mut i, lcid)?);
                }
                if i != p.len() {
                    return Err(bad);
                }
                MacCe::MultiEntryPhr(MultiEntryPhr { four_octet: four, ci, type2_spcell, type1_pcell, scells })
            }
            (MacDir::Ul, ul_lcid::CG_CONFIRMATION) => {
                need(0)?;
                MacCe::ConfiguredGrantConfirmation
            }
            (MacDir::Ul, ul_lcid::RECOMMENDED_BIT_RATE_QUERY) | (MacDir::Dl, dl_lcid::RECOMMENDED_BIT_RATE) => {
                need(2)?;
                let r = RecommendedBitRate {
                    lcid: p[0] >> 2,
                    uplink: p[0] & 2 != 0,
                    bit_rate: ((p[0] & 1) << 5) | (p[1] >> 3),
                };
                if dir == MacDir::Ul {
                    MacCe::RecommendedBitRateQuery(r)
                } else {
                    MacCe::RecommendedBitRate(r)
                }
            }
            (MacDir::Dl, dl_lcid::SP_ZP_CSI_RS) => {
                need(2)?;
                MacCe::SpZpCsiRs { activate: p[0] & 0x80 != 0, cell: (p[0] >> 2) & 0x1f, bwp: p[0] & 3, set_id: p[1] & 0x0f }
            }
            (MacDir::Dl, dl_lcid::PUCCH_SPATIAL_RELATION) => {
                need(3)?;
                MacCe::PucchSpatialRelation { cell: (p[0] >> 2) & 0x1f, bwp: p[0] & 3, pucch_resource: p[1] & 0x7f, bitmap: p[2] }
            }
            (MacDir::Dl, dl_lcid::SP_SRS) => {
                if p.len() < 2 {
                    return Err(bad);
                }
                let activate = p[0] & 0x80 != 0;
                let c = p[1] & 0x20 != 0;
                let mut resources = Vec::new();
                if activate {
                    let rest = p.len() - 2;
                    let per = if c { 2 } else { 1 };
                    if rest % per != 0 {
                        return Err(bad);
                    }
                    let n = rest / per;
                    for k in 0..n {
                        let o = p[2 + k];
                        let cell_bwp = if c {
                            let q = p[2 + n + k];
                            Some(((q >> 2) & 0x1f, q & 3))
                        } else {
                            None
                        };
                        resources.push(SpSrsResource { f: o & 0x80 != 0, resource_id: o & 0x7f, cell_bwp });
                    }
                } else if p.len() != 2 {
                    return Err(bad);
                }
                MacCe::SpSrs(SpSrs {
                    activate,
                    cell: (p[0] >> 2) & 0x1f,
                    bwp: p[0] & 3,
                    sul: p[1] & 0x10 != 0,
                    set_id: p[1] & 0x0f,
                    resources,
                    c,
                })
            }
            (MacDir::Dl, dl_lcid::SP_CSI_REPORT_PUCCH) => {
                need(2)?;
                MacCe::SpCsiReportPucch { cell: (p[0] >> 2) & 0x1f, bwp: p[0] & 3, bitmap: p[1] }
            }
            (MacDir::Dl, dl_lcid::TCI_STATE_PDCCH) => {
                need(2)?;
                MacCe::TciStatePdcch { cell: p[0] >> 3, coreset: ((p[0] & 7) << 1) | (p[1] >> 7), tci_state: p[1] & 0x7f }
            }
            (MacDir::Dl, dl_lcid::TCI_STATES_PDSCH) | (MacDir::Dl, dl_lcid::APERIODIC_CSI_TRIGGER) => {
                if p.len() < 2 {
                    return Err(bad);
                }
                let (cell, bwp, bitmap) = ((p[0] >> 2) & 0x1f, p[0] & 3, p[1..].to_vec());
                if lcid == dl_lcid::TCI_STATES_PDSCH {
                    MacCe::TciStatesPdsch { cell, bwp, bitmap }
                } else {
                    MacCe::AperiodicCsiTrigger { cell, bwp, bitmap }
                }
            }
            (MacDir::Dl, dl_lcid::SP_CSI_RS_IM) => {
                if p.len() < 2 {
                    return Err(bad);
                }
                let activate = p[0] & 0x80 != 0;
                let im = p[1] & 0x40 != 0;
                let mut i = 2;
                let csi_im_set = if im {
                    let v = *p.get(i).ok_or(bad)?;
                    i += 1;
                    Some(v & 0x3f)
                } else {
                    None
                };
                let tci_states = if activate { p[i..].iter().map(|b| b & 0x7f).collect() } else {
                    if i != p.len() {
                        return Err(bad);
                    }
                    Vec::new()
                };
                MacCe::SpCsiRsIm(SpCsiRsIm { activate, cell: (p[0] >> 2) & 0x1f, bwp: p[0] & 3, csi_rs_set: p[1] & 0x3f, csi_im_set, tci_states })
            }
            (MacDir::Dl, dl_lcid::DUPLICATION) => {
                need(1)?;
                MacCe::Duplication { drb_bitmap: p[0] & !1 }
            }
            (MacDir::Dl, dl_lcid::SCELL_1) => {
                need(1)?;
                MacCe::SCellActDeact { four_octet: false, cells: u32::from(p[0] & !1) }
            }
            (MacDir::Dl, dl_lcid::SCELL_4) => {
                need(4)?;
                MacCe::SCellActDeact { four_octet: true, cells: u32::from_le_bytes([p[0] & !1, p[1], p[2], p[3]]) }
            }
            (MacDir::Dl, dl_lcid::LONG_DRX) => {
                need(0)?;
                MacCe::LongDrx
            }
            (MacDir::Dl, dl_lcid::DRX) => {
                need(0)?;
                MacCe::Drx
            }
            (MacDir::Dl, dl_lcid::TIMING_ADVANCE) => {
                need(1)?;
                MacCe::TimingAdvance { tag: p[0] >> 6, ta: p[0] & 0x3f }
            }
            (MacDir::Dl, dl_lcid::CONTENTION_RESOLUTION) => {
                need(6)?;
                MacCe::ContentionResolution(p.try_into().unwrap())
            }
            _ => return Err(CeError::UnsupportedLcid(lcid)),
        })
    }
}

/// Fixed payload size of the CE with this LCID, or `None` when the subheader carries an L field
/// (variable-size CE) or the LCID is not a CE here. Returns `Some(len)` for fixed-size ones.
pub fn fixed_ce_len(dir: MacDir, lcid: u8) -> Option<usize> {
    match (dir, lcid) {
        (MacDir::Ul, ul_lcid::CCCH_64) => Some(8),
        (MacDir::Ul, ul_lcid::CCCH_48) => Some(6),
        (MacDir::Ul, ul_lcid::RECOMMENDED_BIT_RATE_QUERY) => Some(2),
        (MacDir::Ul, ul_lcid::CG_CONFIRMATION) => Some(0),
        (MacDir::Ul, ul_lcid::SE_PHR) => Some(2),
        (MacDir::Ul, ul_lcid::C_RNTI) => Some(2),
        (MacDir::Ul, ul_lcid::TA_REPORT) => Some(2),
        (MacDir::Ul, ul_lcid::SHORT_TRUNC_BSR) | (MacDir::Ul, ul_lcid::SHORT_BSR) => Some(1),
        (MacDir::Dl, dl_lcid::RECOMMENDED_BIT_RATE) => Some(2),
        (MacDir::Dl, dl_lcid::SP_ZP_CSI_RS) => Some(2),
        (MacDir::Dl, dl_lcid::PUCCH_SPATIAL_RELATION) => Some(3),
        (MacDir::Dl, dl_lcid::SP_CSI_REPORT_PUCCH) => Some(2),
        (MacDir::Dl, dl_lcid::TCI_STATE_PDCCH) => Some(2),
        (MacDir::Dl, dl_lcid::DUPLICATION) => Some(1),
        (MacDir::Dl, dl_lcid::SCELL_4) => Some(4),
        (MacDir::Dl, dl_lcid::SCELL_1) => Some(1),
        (MacDir::Dl, dl_lcid::LONG_DRX) | (MacDir::Dl, dl_lcid::DRX) => Some(0),
        (MacDir::Dl, dl_lcid::TIMING_ADVANCE) => Some(1),
        (MacDir::Dl, dl_lcid::CONTENTION_RESOLUTION) => Some(6),
        _ => None,
    }
}

/// True if `lcid` is a variable-size CE (subheader has F and L) on `dir`.
pub fn variable_ce(dir: MacDir, lcid: u8) -> bool {
    match dir {
        MacDir::Ul => matches!(
            lcid,
            ul_lcid::ME_PHR_4 | ul_lcid::ME_PHR_1 | ul_lcid::LONG_TRUNC_BSR | ul_lcid::LONG_BSR
        ),
        MacDir::Dl => matches!(
            lcid,
            dl_lcid::SP_SRS | dl_lcid::TCI_STATES_PDSCH | dl_lcid::APERIODIC_CSI_TRIGGER | dl_lcid::SP_CSI_RS_IM
        ),
    }
}

/// Power headroom report index (38.133 Table 10.1.17.1-1 as used by 38.321 6.1.3.8): `ph_db`
/// in dB; index 0 is < -32 dB, 1..=54 are 1 dB steps from -32 dB, 55..=62 are 2 dB steps from
/// 22 dB, 63 is >= 38 dB. The table was cross-checked against Wireshark mac-nr (all 64 labels).
pub fn ph_index(ph_db: f32) -> u8 {
    if ph_db < -32.0 {
        0
    } else if ph_db < 22.0 {
        (libm_floor(ph_db) as i32 + 33) as u8
    } else if ph_db < 38.0 {
        (55 + libm_floor((ph_db - 22.0) / 2.0) as i32) as u8
    } else {
        63
    }
}

/// Lower bound in dB of PH index `idx` (the range is `[lo, hi)`); index 0 has no lower bound.
pub fn ph_range_db(idx: u8) -> (Option<i32>, Option<i32>) {
    match idx {
        0 => (None, Some(-32)),
        1..=54 => (Some(i32::from(idx) - 33), Some(i32::from(idx) - 32)),
        55..=62 => (Some(22 + 2 * (i32::from(idx) - 55)), Some(24 + 2 * (i32::from(idx) - 55))),
        _ => (Some(38), None),
    }
}

/// Pcmax,f,c report index: 0 is < -29 dBm, 1..=62 are 1 dB steps from -29 dBm, 63 is >= 33 dBm.
pub fn pcmax_index(pcmax_dbm: f32) -> u8 {
    if pcmax_dbm < -29.0 {
        0
    } else if pcmax_dbm >= 33.0 {
        63
    } else {
        (libm_floor(pcmax_dbm) as i32 + 30) as u8
    }
}

/// `f32::floor` is not in `core`; this avoids a libm dependency for the no_std build.
fn libm_floor(x: f32) -> f32 {
    let t = x as i32 as f32;
    if t > x {
        t - 1.0
    } else {
        t
    }
}

/// Upper bound (bytes, inclusive) of 5-bit buffer size index (Table 6.1.3.1-1); `u32::MAX` for
/// the open-ended top index.
pub fn bs5_upper(index: u8) -> u32 {
    super::bsr_tables::BS_5BIT_UPPER[usize::from(index & 0x1f)]
}

/// Smallest 5-bit index whose range covers `bytes`.
pub fn bs5_index(bytes: u32) -> u8 {
    super::bsr_tables::BS_5BIT_UPPER.iter().position(|&u| bytes <= u).unwrap_or(31) as u8
}

/// Upper bound (bytes, inclusive) of 8-bit index (Table 6.1.3.1-2); index 254 is open-ended
/// (`u32::MAX`), 255 is reserved and treated as 254.
pub fn bs8_upper(index: u8) -> u32 {
    super::bsr_tables::BS_8BIT_UPPER[usize::from(index.min(254))]
}

pub fn bs8_index(bytes: u32) -> u8 {
    super::bsr_tables::BS_8BIT_UPPER.iter().position(|&u| bytes <= u).unwrap_or(254) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(ce: MacCe) {
        let p = ce.encode_payload().unwrap();
        let ctx = CeContext { phr_type2_other_cell: matches!(&ce, MacCe::MultiEntryPhr(m) if m.type2_spcell.is_some()) };
        assert_eq!(MacCe::decode_payload(ce.dir(), ce.lcid(), &p, ctx).unwrap(), ce, "{ce:?}");
        if let Some(n) = fixed_ce_len(ce.dir(), ce.lcid()) {
            assert_eq!(p.len(), n, "{ce:?}");
            assert!(!variable_ce(ce.dir(), ce.lcid()));
        }
    }

    #[test]
    fn roundtrips() {
        rt(MacCe::CRnti(0x4601));
        rt(MacCe::ShortBsr { lcg: 5, bs: 17 });
        rt(MacCe::LongBsr(LongBsr { bitmap: 0b1000_0101, bs: vec![1, 2, 254] }));
        rt(MacCe::SingleEntryPhr { ph: 33, pcmax: 40 });
        rt(MacCe::TimingAdvance { tag: 2, ta: 45 });
        rt(MacCe::ContentionResolution([1, 2, 3, 4, 5, 6]));
        rt(MacCe::Drx);
        rt(MacCe::SCellActDeact { four_octet: true, cells: 0x8000_0102 });
        rt(MacCe::TciStatePdcch { cell: 31, coreset: 9, tci_state: 100 });
        rt(MacCe::SpSrs(SpSrs {
            activate: true,
            cell: 3,
            bwp: 1,
            sul: true,
            set_id: 7,
            c: true,
            resources: vec![
                SpSrsResource { f: true, resource_id: 5, cell_bwp: Some((4, 2)) },
                SpSrsResource { f: false, resource_id: 99, cell_bwp: Some((30, 0)) },
            ],
        }));
        rt(MacCe::SpCsiRsIm(SpCsiRsIm { activate: true, cell: 2, bwp: 1, csi_rs_set: 3, csi_im_set: Some(4), tci_states: vec![1, 2, 3] }));
    }

    /// TS 38.321 V19.4.0 Figure 6.1.3.12-1: Oct 2 = R|IM|set(6), Oct 3 = R R|set(6), IM=0 omits Oct 3.
    #[test]
    fn sp_csi_rs_im_layout_matches_spec_figure() {
        let ce = MacCe::SpCsiRsIm(SpCsiRsIm { activate: true, cell: 2, bwp: 1, csi_rs_set: 0x2a, csi_im_set: Some(0x35), tci_states: vec![0x7f] });
        assert_eq!(ce.encode_payload().unwrap(), vec![0x80 | (2 << 2) | 1, 0x40 | 0x2a, 0x35, 0x7f]);
        let no_im = MacCe::SpCsiRsIm(SpCsiRsIm { activate: true, cell: 2, bwp: 1, csi_rs_set: 0x3f, csi_im_set: None, tci_states: vec![9] });
        assert_eq!(no_im.encode_payload().unwrap(), vec![0x80 | (2 << 2) | 1, 0x3f, 9]);
        for ce in [ce, no_im] {
            let b = ce.encode_payload().unwrap();
            assert_eq!(MacCe::decode_payload(MacDir::Dl, dl_lcid::SP_CSI_RS_IM, &b, CeContext::default()).unwrap(), ce);
        }
    }

    #[test]
    fn bs_tables_are_monotonic() {
        for w in super::super::bsr_tables::BS_5BIT_UPPER.windows(2) {
            assert!(w[0] < w[1]);
        }
        for w in super::super::bsr_tables::BS_8BIT_UPPER.windows(2) {
            assert!(w[0] < w[1]);
        }
        assert_eq!(bs5_index(0), 0);
        assert_eq!(bs5_index(1), 1);
        assert_eq!(bs5_index(10), 1);
        assert_eq!(bs5_index(11), 2);
        assert_eq!(bs5_index(150_001), 31);
        assert_eq!(bs8_index(81_338_368), 253);
        assert_eq!(bs8_index(81_338_369), 254);
    }

    #[test]
    fn phr_indices() {
        assert_eq!(ph_index(-40.0), 0);
        assert_eq!(ph_index(-32.0), 1);
        assert_eq!(ph_index(21.5), 54);
        assert_eq!(ph_index(22.0), 55);
        assert_eq!(ph_index(37.9), 62);
        assert_eq!(ph_index(38.0), 63);
        assert_eq!(pcmax_index(-30.0), 0);
        assert_eq!(pcmax_index(-29.0), 1);
        assert_eq!(pcmax_index(23.0), 53);
        assert_eq!(pcmax_index(33.0), 63);
        assert_eq!(ph_range_db(54), (Some(21), Some(22)));
        assert_eq!(ph_range_db(55), (Some(22), Some(24)));
        assert_eq!(ph_range_db(62), (Some(36), Some(38)));
    }
}
