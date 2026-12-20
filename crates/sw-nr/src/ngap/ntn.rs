//! NGAP and AMF-side support for NR satellite access (WP-NTN08; TS 38.413 V19.4.0, TS 23.501 V19.9.0 5.3.4.1, 5.4.10, 5.4.11).
//!
//! * `RAT-Information` (9.3.1.125) in the `Supported TA List` item extension (NG Setup, RAN Configuration Update):
//!   `nR-GEO` for the TACs of a GEO cell.
//! * `NR NTN TAI Information` (9.3.3.53) in the `User Location Information NR` extension of the Initial UE Message:
//!   serving PLMN, 1..12 TACs broadcast in the cell and the optional UE-location-derived TAC.
//! * RAT restrictions with the `nR-GEO` bit (RAT Restriction Information and Extended RAT Restriction Information,
//!   9.3.1.126: "If this IE is included, the RAT Restriction Information IE is ignored").
//! * [`NtnAmfPolicy`]: the AMF determines the RAT type NR(GEO) from the gNB's RAT Information / the NR NTN TAI Information,
//!   checks the TA separation rule of 23.501 5.4.10, enforces the restriction bit and keeps registration telemetry.
//! * The Mapped Cell ID construction of TS 38.300 16.14.5 is in [`mapped_cell_id`].
//!
//! The extension values are APER open types inside `iE-Extensions` (the container is raw in the engine): the typed
//! encode/decode below goes through the tables of `schema.rs` (`RAT_INFORMATION`, `NR_NTN_TAI_INFORMATION`,
//! `EXTENDED_RAT_RESTRICTION_INFORMATION`, rows `NTN_EXT_IES`), which `tools/ref/check_ngap_schema.py` compares with the ASN.1.

use alloc::collections::BTreeMap;

use super::aper::*;
use super::ids::*;
use super::msg::{bit_string, oct, snssai};
use super::schema::*;
use crate::nas_proc::ntn::{AccessInfo, SatRat};

/// NGAP `RAT-Information` (indices of the ENUMERATED: `unlicensed`, `nb-IoT` root; the rest extension additions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RatInformation {
    Unlicensed = 0,
    NbIot = 1,
    NrLeo = 2,
    NrMeo = 3,
    NrGeo = 4,
    NrOtherSat = 5,
}

impl RatInformation {
    pub fn from_index(i: u16) -> Option<Self> {
        Some(match i {
            0 => Self::Unlicensed,
            1 => Self::NbIot,
            2 => Self::NrLeo,
            3 => Self::NrMeo,
            4 => Self::NrGeo,
            5 => Self::NrOtherSat,
            _ => return None,
        })
    }
    pub fn is_nr_satellite(self) -> bool {
        matches!(self, Self::NrLeo | Self::NrMeo | Self::NrGeo | Self::NrOtherSat)
    }
}

/// RAT type as determined by the AMF (TS 23.501 5.4.10 / 5.4.11.2; TS 29.571 `RatType` for the SBI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RatType {
    /// Terrestrial NR.
    Nr,
    NrLeo,
    NrMeo,
    NrGeo,
    NrOtherSat,
    /// 3GPP Rel-17 NR RedCap (TS 29.571 `NR_REDCAP`).
    NrRedcap,
    /// 3GPP Rel-18 NR eRedCap (5 MHz baseband, TS 29.571 `NR_EREDCAP`).
    NrERedcap,
}

impl RatType {
    /// SBI `RatType` string of TS 29.571 (checked against the spec text by `tools/ref/check_ngap_schema.py`).
    pub fn sbi_name(self) -> &'static str {
        match self {
            RatType::Nr => "NR",
            RatType::NrLeo => "NR_LEO",
            RatType::NrMeo => "NR_MEO",
            RatType::NrGeo => "NR_GEO",
            RatType::NrOtherSat => "NR_OTHER_SAT",
            RatType::NrRedcap => "NR_REDCAP",
            RatType::NrERedcap => "NR_EREDCAP",
        }
    }
    pub fn is_satellite(self) -> bool {
        matches!(self, RatType::NrLeo | RatType::NrMeo | RatType::NrGeo | RatType::NrOtherSat)
    }
    pub fn is_redcap(self) -> bool {
        matches!(self, RatType::NrRedcap | RatType::NrERedcap)
    }
    /// The NAS view (`nas_proc::ntn`): satellite flag and satellite RAT type.
    pub fn access_info(self) -> AccessInfo {
        match self {
            RatType::Nr | RatType::NrRedcap | RatType::NrERedcap => AccessInfo::TERRESTRIAL,
            RatType::NrLeo => AccessInfo { satellite: true, rat: SatRat::Leo },
            RatType::NrMeo => AccessInfo { satellite: true, rat: SatRat::Meo },
            RatType::NrGeo => AccessInfo { satellite: true, rat: SatRat::Geo },
            RatType::NrOtherSat => AccessInfo { satellite: true, rat: SatRat::OtherSat },
        }
    }
    /// Bit of the (Extended) RAT Restriction primary bitmap that restricts this RAT type (9.3.1.126: nR (1) restricts
    /// terrestrial NR; 23.501 5.3.4.1.1: "NR not allowed as primary RAT, however any of the NR categories listed below
    /// may still be allowed", so the satellite and RedCap categories have their own bits).
    pub fn restriction_bit(self) -> u8 {
        match self {
            RatType::Nr => rat_bit::NR,
            RatType::NrLeo => rat_bit::NR_LEO,
            RatType::NrMeo => rat_bit::NR_MEO,
            RatType::NrGeo => rat_bit::NR_GEO,
            RatType::NrOtherSat => rat_bit::NR_OTHERSAT,
            RatType::NrRedcap | RatType::NrERedcap => rat_bit::NR_REDCAP,
        }
    }
}

impl From<RatInformation> for Option<RatType> {
    fn from(r: RatInformation) -> Option<RatType> {
        match r {
            RatInformation::NrLeo => Some(RatType::NrLeo),
            RatInformation::NrMeo => Some(RatType::NrMeo),
            RatInformation::NrGeo => Some(RatType::NrGeo),
            RatInformation::NrOtherSat => Some(RatType::NrOtherSat),
            RatInformation::Unlicensed | RatInformation::NbIot => None,
        }
    }
}

/// Bit positions (0 = most significant) of the primary RAT restriction bitmap (9.3.1.126, RAT Restriction Information).
pub mod rat_bit {
    pub const E_UTRA: u8 = 0;
    pub const NR: u8 = 1;
    pub const NR_UNLICENSED: u8 = 2;
    pub const NR_LEO: u8 = 3;
    pub const NR_MEO: u8 = 4;
    pub const NR_GEO: u8 = 5;
    pub const NR_OTHERSAT: u8 = 6;
    /// TS 38.413 9.3.1.126: bit 7 restricts NR RedCap / eRedCap access.
    pub const NR_REDCAP: u8 = 7;
}

/// Bitmap octet with the given bit positions set (position 0 = MSB).
pub fn rat_bitmap(bits: &[u8]) -> u8 {
    bits.iter().fold(0u8, |a, b| a | (0x80u8 >> b))
}

/// Typed failure of the NTN NGAP helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NtnNgError {
    Aper(AperError),
    Shape(&'static str),
}

impl From<AperError> for NtnNgError {
    fn from(e: AperError) -> Self {
        NtnNgError::Aper(e)
    }
}

// ---- RAT-Information in the Supported TA item -------------------------------------------------------------

/// `(id, criticality, APER open type)` of the `RAT-Information` extension of a `SupportedTAItem`.
pub fn rat_information_ext(r: RatInformation) -> Result<(u16, Crit, Vec<u8>), NtnNgError> {
    Ok((ID_RAT_INFORMATION, Crit::Reject, encode_standalone(&RAT_INFORMATION, &V::Enum(r as u16))?))
}

/// One `BroadcastPLMNItem`: PLMN and its slices `(SST, optional SD)`.
pub fn broadcast_plmn_item(plmn: [u8; 3], slices: &[(u8, Option<[u8; 3]>)]) -> V {
    V::seq(vec![
        ("pLMNIdentity", oct(&plmn)),
        ("tAISliceSupportList", V::List(slices.iter().map(|(sst, sd)| V::seq(vec![("s-NSSAI", snssai(*sst, *sd))])).collect())),
    ])
}

/// `SupportedTAItem` for `tac`, with `RAT-Information` in `iE-Extensions` when `rat` is given.
pub fn supported_ta_item(tac: [u8; 3], broadcast_plmns: Vec<V>, rat: Option<RatInformation>) -> Result<V, NtnNgError> {
    let mut f = vec![("tAC", oct(&tac)), ("broadcastPLMNList", V::List(broadcast_plmns))];
    if let Some(r) = rat {
        f.push(("iE-Extensions", V::Ext(vec![rat_information_ext(r)?])));
    }
    Ok(V::seq(f))
}

fn ext_of<'a>(v: &'a V, id: u16) -> Option<&'a (u16, Crit, Vec<u8>)> {
    match v.get("iE-Extensions")? {
        V::Ext(items) => items.iter().find(|(i, _, _)| *i == id),
        _ => None,
    }
}

/// `RAT-Information` of a decoded `SupportedTAItem` (None if absent).
pub fn rat_information_of_item(item: &V) -> Result<Option<RatInformation>, NtnNgError> {
    let Some((_, _, raw)) = ext_of(item, ID_RAT_INFORMATION) else { return Ok(None) };
    let v = decode_standalone(&RAT_INFORMATION, raw)?;
    RatInformation::from_index(v.en().ok_or(NtnNgError::Shape("RAT-Information"))?).map(Some).ok_or(NtnNgError::Shape("RAT-Information value"))
}

// ---- NR NTN TAI Information -------------------------------------------------------------------------------

/// `NRNTNTAIInformation` (9.3.3.53). `tacs` has 1..12 entries (`maxnoofTACsinNTN`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NrNtnTaiInformation {
    pub serving_plmn: [u8; 3],
    pub tacs: Vec<[u8; 3]>,
    pub ue_location_derived_tac: Option<[u8; 3]>,
}

impl NrNtnTaiInformation {
    pub fn to_v(&self) -> V {
        let mut f = vec![("servingPLMN", oct(&self.serving_plmn)), ("tACListInNRNTN", V::List(self.tacs.iter().map(|t| oct(t)).collect()))];
        if let Some(t) = self.ue_location_derived_tac {
            f.push(("uELocationDerivedTACInNRNTN", oct(&t)));
        }
        V::seq(f)
    }
    pub fn encode(&self) -> Result<Vec<u8>, NtnNgError> {
        Ok(encode_standalone(&NR_NTN_TAI_INFORMATION, &self.to_v())?)
    }
    pub fn from_v(v: &V) -> Result<Self, NtnNgError> {
        let tac = |b: &V| -> Result<[u8; 3], NtnNgError> {
            let b = b.bytes().ok_or(NtnNgError::Shape("TAC"))?;
            b.try_into().map_err(|_| NtnNgError::Shape("TAC length"))
        };
        Ok(Self {
            serving_plmn: tac(v.get("servingPLMN").ok_or(NtnNgError::Shape("servingPLMN"))?)?,
            tacs: v.get("tACListInNRNTN").ok_or(NtnNgError::Shape("tACListInNRNTN"))?.items().iter().map(tac).collect::<Result<_, _>>()?,
            ue_location_derived_tac: v.get("uELocationDerivedTACInNRNTN").map(tac).transpose()?,
        })
    }
    pub fn decode(raw: &[u8]) -> Result<Self, NtnNgError> {
        Self::from_v(&decode_standalone(&NR_NTN_TAI_INFORMATION, raw)?)
    }
}

/// `UserLocationInformation` CHOICE value (`userLocationInformationNR`) carrying `NR NTN TAI Information`. `tai_tac` is the
/// mandatory TAI of the NR location, "ignored if the NR NTN TAI Information IE is present" (9.3.2 ULI NR): the first
/// broadcast TAC is the natural choice.
pub fn uli_nr_ntn(plmn: [u8; 3], nci: u64, tai_tac: [u8; 3], info: &NrNtnTaiInformation) -> Result<V, NtnNgError> {
    let ext = (ID_NRNTNTAI_INFORMATION, Crit::Ignore, info.encode()?);
    Ok(V::choice(
        "userLocationInformationNR",
        V::seq(vec![
            ("nR-CGI", V::seq(vec![("pLMNIdentity", oct(&plmn)), ("nRCellIdentity", bit_string(nci, 36))])),
            ("tAI", V::seq(vec![("pLMNIdentity", oct(&plmn)), ("tAC", oct(&tai_tac))])),
            ("iE-Extensions", V::Ext(vec![ext])),
        ]),
    ))
}

/// The inner `UserLocationInformationNR` SEQUENCE of a ULI value.
fn uli_nr_inner(uli: &V) -> Option<&V> {
    match uli {
        V::Choice("userLocationInformationNR", inner) => Some(inner),
        _ => None,
    }
}

/// `NR NTN TAI Information` of a decoded User Location Information value (None if absent).
pub fn nr_ntn_tai_of_uli(uli: &V) -> Result<Option<NrNtnTaiInformation>, NtnNgError> {
    let Some(inner) = uli_nr_inner(uli) else { return Ok(None) };
    let Some((_, _, raw)) = ext_of(inner, ID_NRNTNTAI_INFORMATION) else { return Ok(None) };
    NrNtnTaiInformation::decode(raw).map(Some)
}

/// Mapped Cell ID (TS 38.300 16.14.5): the NR cell identity reported to the core for a satellite cell, constructed by the
/// gNB from the UE location (geographic mapping configured in RAN and CN). Here the mapping is a configured grid: the
/// 36-bit NCI is `gnb_id (gnb_id_bits) | cell_id`, with the cell id taken from the grid cell index of the UE location
/// (`grid_cells` entries of `(min_lat_e6, max_lat_e6, min_lon_e6, max_lon_e6)` in micro-degrees; the first containing
/// entry wins, the beam's own `fallback_cell` otherwise). Returns the NCI.
pub fn mapped_cell_id(gnb_id: u32, gnb_id_bits: u32, grid_cells: &[(i32, i32, i32, i32)], ue_lat_lon_e6: Option<(i32, i32)>, fallback_cell: u32) -> u64 {
    let cell_bits = 36 - gnb_id_bits;
    let cell = ue_lat_lon_e6
        .and_then(|(la, lo)| grid_cells.iter().position(|&(la0, la1, lo0, lo1)| la >= la0 && la < la1 && lo >= lo0 && lo < lo1))
        .map_or(fallback_cell, |i| i as u32);
    (u64::from(gnb_id) << cell_bits) | (u64::from(cell) & ((1u64 << cell_bits) - 1))
}

// ---- RAT restrictions -------------------------------------------------------------------------------------

/// One `RATRestrictions-Item` value: PLMN, the 8-bit RAT Restriction Information and, when `extended` is given,
/// `ExtendedRATRestrictionInformation` (primary, secondary bitmaps) in `iE-Extensions`.
pub fn rat_restrictions_item(plmn: [u8; 3], restriction: u8, extended: Option<(u8, u8)>) -> Result<V, NtnNgError> {
    let mut f = vec![("pLMNIdentity", oct(&plmn)), ("rATRestrictionInformation", V::Bits(vec![restriction], 8))];
    if let Some((p, s)) = extended {
        let raw = encode_standalone(
            &EXTENDED_RAT_RESTRICTION_INFORMATION,
            &V::seq(vec![("primaryRATRestriction", V::Bits(vec![p], 8)), ("secondaryRATRestriction", V::Bits(vec![s], 8))]),
        )?;
        f.push(("iE-Extensions", V::Ext(vec![(ID_EXTENDED_RAT_RESTRICTION_INFORMATION, Crit::Ignore, raw)])));
    }
    Ok(V::seq(f))
}

/// The primary RAT restriction bitmap in force for a `RATRestrictions-Item`: the extended one when present ("the RAT
/// Restriction Information IE is ignored"), else the plain one.
pub fn primary_restriction(item: &V) -> Result<u8, NtnNgError> {
    if let Some((_, _, raw)) = ext_of(item, ID_EXTENDED_RAT_RESTRICTION_INFORMATION) {
        let v = decode_standalone(&EXTENDED_RAT_RESTRICTION_INFORMATION, raw)?;
        return v.get("primaryRATRestriction").and_then(|b| b.bytes()).and_then(|b| b.first().copied()).ok_or(NtnNgError::Shape("primaryRATRestriction"));
    }
    item.get("rATRestrictionInformation").and_then(|b| b.bytes()).and_then(|b| b.first().copied()).ok_or(NtnNgError::Shape("rATRestrictionInformation"))
}

/// Is `rat` restricted for the UE by the item (bit set to "1" = restricted)?
pub fn rat_restricted(item: &V, rat: RatType) -> Result<bool, NtnNgError> {
    let m = primary_restriction(item)?;
    Ok(m & (0x80 >> rat.restriction_bit()) != 0)
}

/// `MobilityRestrictionList` value for the serving PLMN with `RATRestrictions` items (forbidden/service areas not modelled).
pub fn mobility_restriction_list_v(serving_plmn: [u8; 3], rat_items: Vec<V>) -> V {
    let mut f = vec![("servingPLMN", oct(&serving_plmn))];
    if !rat_items.is_empty() {
        f.push(("rATRestrictions", V::List(rat_items)));
    }
    V::seq(f)
}

/// `(id, criticality, APER open type)` of a Mobility Restriction List to inject into a message as a raw IE
/// (`Pdu::with_raw`): the table engine does not model the IE in the message tables.
pub fn mobility_restriction_list_ie(serving_plmn: [u8; 3], rat_items: Vec<V>) -> Result<(u16, Crit, Vec<u8>), NtnNgError> {
    Ok((ID_MOBILITY_RESTRICTION_LIST, Crit::Ignore, encode_standalone(&MOBILITY_RESTRICTION_LIST, &mobility_restriction_list_v(serving_plmn, rat_items))?))
}

/// The `RATRestrictions-Item` of `plmn` in a decoded `MobilityRestrictionList` value.
pub fn rat_item_for_plmn(mrl: &V, plmn: [u8; 3]) -> Option<&V> {
    mrl.get("rATRestrictions")?.items().iter().find(|i| i.get("pLMNIdentity").and_then(|p| p.bytes()) == Some(&plmn[..]))
}

// ---- AMF policy -------------------------------------------------------------------------------------------

/// 5GMM cause the AMF uses when the UE's access RAT is restricted by subscription. TS 24.501 does not fix a cause for
/// RAT-restriction (TS 23.501 5.3.4.1.1: the subscriber "shall not be allowed to access the network in TAs using the
/// particular RAT"); the lab choice is #11 "PLMN not allowed" (Q-NTN10).
pub const RAT_RESTRICTED_NAS_CAUSE: u8 = 11;

/// A violation of the TA separation rule (TS 23.501 5.4.10): a TAC announced for more than one RAT class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaSeparationViolation {
    pub tac: [u8; 3],
    pub classes: Vec<Option<RatInformation>>,
}

/// AMF decision for an access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessDecision {
    Allowed,
    /// Registration/service rejected: 5GMM cause.
    Rejected { nas_cause: u8 },
}

/// One registration record of the AMF telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatTelemetry {
    pub ue: u64,
    pub gnb: u32,
    pub rat: RatType,
    pub tac: Option<[u8; 3]>,
}

/// What the AMF derived from an Initial UE Message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UeAccess {
    pub rat: RatType,
    /// The TAC the AMF uses as the UE's current TA: the UE-location-derived TAC when present, else the first TAC.
    pub tac: Option<[u8; 3]>,
    pub ntn: Option<NrNtnTaiInformation>,
    pub access_info: AccessInfo,
}

/// AMF-side NTN state: RAT information per gNB/TAC from NG Setup and RAN Configuration Update, RAT type derivation,
/// restriction enforcement and telemetry.
#[derive(Debug, Default)]
pub struct NtnAmfPolicy {
    tac_rat: BTreeMap<u32, BTreeMap<[u8; 3], Option<RatInformation>>>,
    pub telemetry: Vec<RatTelemetry>,
    /// Policy Control Function stub: the RAT types of the AM policy associations (`ratType`), per UE.
    pub pcf_rat: BTreeMap<u64, RatType>,
}

impl NtnAmfPolicy {
    /// Record the `Supported TA List` of a gNB (NG Setup Request or RAN Configuration Update) and return the TA separation
    /// violations over all gNBs known so far.
    pub fn observe_supported_ta_list(&mut self, gnb: u32, list: &V) -> Result<Vec<TaSeparationViolation>, NtnNgError> {
        let mut m = BTreeMap::new();
        for item in list.items() {
            let tac: [u8; 3] = item.get("tAC").and_then(|t| t.bytes()).ok_or(NtnNgError::Shape("tAC"))?.try_into().map_err(|_| NtnNgError::Shape("tAC"))?;
            m.insert(tac, rat_information_of_item(item)?);
        }
        self.tac_rat.insert(gnb, m);
        Ok(self.ta_separation_violations())
    }

    /// TS 23.501 5.4.10: cells of each NR satellite RAT type must be in TAs different from the TAs of other satellite RAT types
    /// and of terrestrial access.
    pub fn ta_separation_violations(&self) -> Vec<TaSeparationViolation> {
        let mut by_tac: BTreeMap<[u8; 3], Vec<Option<RatInformation>>> = BTreeMap::new();
        for m in self.tac_rat.values() {
            for (tac, r) in m {
                // terrestrial NR (no RAT Information), `unlicensed` and `nb-IoT` count as non-satellite classes
                let class = r.filter(|r| r.is_nr_satellite());
                let e = by_tac.entry(*tac).or_default();
                if !e.contains(&class) {
                    e.push(class);
                }
            }
        }
        by_tac.into_iter().filter(|(_, c)| c.len() > 1).map(|(tac, classes)| TaSeparationViolation { tac, classes }).collect()
    }

    /// The RAT type of a TAC as declared by `gnb` (None: no satellite RAT Information, i.e. terrestrial).
    pub fn rat_of_tac(&self, gnb: u32, tac: [u8; 3]) -> Option<RatType> {
        self.tac_rat.get(&gnb)?.get(&tac).copied().flatten().and_then(Into::into)
    }

    /// Determine the access of an Initial UE Message from its `User Location Information` value: with NR NTN TAI Information
    /// the RAT type of the broadcast TACs (the UE-location-derived TAC first), else the RAT type of the TAI's TAC.
    pub fn access_of_initial_ue(&self, gnb: u32, uli: &V) -> Result<UeAccess, NtnNgError> {
        let ntn = nr_ntn_tai_of_uli(uli)?;
        let (tac, rat) = match &ntn {
            Some(n) => {
                let tac = n.ue_location_derived_tac.or_else(|| n.tacs.first().copied());
                let rat = n
                    .ue_location_derived_tac
                    .iter()
                    .chain(n.tacs.iter())
                    .find_map(|t| self.rat_of_tac(gnb, *t))
                    .unwrap_or(RatType::Nr);
                (tac, rat)
            }
            None => {
                let tac = uli_nr_inner(uli)
                    .and_then(|i| i.get("tAI"))
                    .and_then(|t| t.get("tAC"))
                    .and_then(|t| t.bytes())
                    .and_then(|b| <[u8; 3]>::try_from(b).ok());
                (tac, tac.and_then(|t| self.rat_of_tac(gnb, t)).unwrap_or(RatType::Nr))
            }
        };
        Ok(UeAccess { rat, tac, ntn, access_info: rat.access_info() })
    }

    /// Enforce the subscription's RAT restriction (`RATRestrictions-Item` of the UE's Mobility Restriction List for the
    /// serving PLMN; None = unrestricted).
    pub fn check_access(&self, rat: RatType, restrictions: Option<&V>) -> Result<AccessDecision, NtnNgError> {
        match restrictions {
            Some(item) if rat_restricted(item, rat)? => Ok(AccessDecision::Rejected { nas_cause: RAT_RESTRICTED_NAS_CAUSE }),
            _ => Ok(AccessDecision::Allowed),
        }
    }

    /// Registration telemetry and the PCF stub's `ratType` record (TS 23.501 5.4.10: the AMF provides the RAT type to the PCF).
    pub fn record_registration(&mut self, ue: u64, gnb: u32, a: &UeAccess) {
        self.telemetry.push(RatTelemetry { ue, gnb, rat: a.rat, tac: a.tac });
        self.pcf_rat.insert(ue, a.rat);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
