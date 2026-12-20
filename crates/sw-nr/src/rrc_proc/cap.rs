//! UE capability transfer (TS 38.331 V19.4.0 5.6.1): the UE compiles a
//! `UE-NR-Capability` (6.3.3) and returns it in UECapabilityInformation.
//!
//! The UE states only what this implementation does (no invented numbers):
//! `accessStratumRelease` rel19 (the pinned baseline), no ROHC profile,
//! `um-WithLongSN` (the DRB uses an RLC UM 12-bit SN), `inactiveState`
//! (clause 5.3.13 is implemented here) and the supported NR bands. Band
//! combinations, feature sets and feature set combinations are staged in the
//! schema (`rrc::ue_cap`) and therefore not reported (a single-carrier UE
//! needs no band combination, but `featureSets` cannot be sent yet).

#[allow(unused_imports)]
use crate::prelude::*;

use super::msg::{self, int};
use super::types::RrcProcError;
use crate::rrc::engine::{decode, encode, V};
use crate::rrc::ue_cap::UE_NR_CAPABILITY;

/// Index of `rel19` in `AccessStratumRelease`.
pub const ACCESS_STRATUM_REL19: u32 = 4;

/// What the UE advertises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UeCapability {
    pub access_stratum_release: u32,
    /// Supported NR bands (`FreqBandIndicatorNR`).
    pub bands_nr: Vec<u16>,
    pub um_with_long_sn: bool,
    pub am_with_short_sn: bool,
    pub inactive_state: bool,
    pub delay_budget_reporting: bool,
    /// Rel-17 RedCap / Rel-18 eRedCap mode (default: `Standard`, i.e., inactive).
    pub redcap_mode: crate::redcap::RedCapMode,
}

/// What a received UE-NR-Capability tells the network (the fields it uses).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UeNrCapabilityInfo {
    pub access_stratum_release: u32,
    pub bands_nr: Vec<u16>,
    pub um_with_long_sn: bool,
    pub am_with_short_sn: bool,
    pub inactive_state: bool,
    pub rohc_profiles: [bool; 10],
    /// Rel-17 RedCap / Rel-18 eRedCap mode parsed from PDCP/RLC RedCap capability IEs.
    pub redcap_mode: crate::redcap::RedCapMode,
}

impl UeCapability {
    /// The lab handheld: band n48 (the lab cell's band, `gnb_sib1`), standard full-capability NR.
    pub fn lab_handheld() -> Self {
        UeCapability {
            access_stratum_release: ACCESS_STRATUM_REL19,
            bands_nr: vec![48],
            um_with_long_sn: true,
            am_with_short_sn: false,
            inactive_state: true,
            delay_budget_reporting: false,
            redcap_mode: crate::redcap::RedCapMode::Standard,
        }
    }

    /// Rel-18 eRedCap IoT / wearable profile (5 MHz baseband, 1 Rx, 10 Mbps DL / 5 Mbps UL).
    pub fn eredcap_device(bands_nr: Vec<u16>) -> Self {
        UeCapability {
            access_stratum_release: ACCESS_STRATUM_REL19,
            bands_nr,
            um_with_long_sn: true,
            am_with_short_sn: true,
            inactive_state: true,
            delay_budget_reporting: false,
            redcap_mode: crate::redcap::RedCapMode::ERedCap1Rx,
        }
    }

    fn supported() -> V {
        V::Enum(0)
    }

    /// The `UE-NR-Capability` value, restricted to `filter` bands when given
    /// (5.6.1.4: "only consisting of bands included in frequencyBandListFilter").
    pub fn ue_nr_capability(&self, filter: Option<&[u16]>) -> V {
        let names = ["profile0x0000", "profile0x0001", "profile0x0002", "profile0x0003", "profile0x0004", "profile0x0006", "profile0x0101", "profile0x0102", "profile0x0103", "profile0x0104"];
        let bands: Vec<V> = self
            .bands_nr
            .iter()
            .filter(|b| filter.map_or(true, |f| f.contains(b)))
            .map(|b| V::seq(vec![("bandNR", int(i64::from(*b)))]))
            .collect();
        let mut rlc = Vec::new();
        if self.am_with_short_sn {
            rlc.push(("am-WithShortSN", Self::supported()));
        }
        if self.um_with_long_sn {
            rlc.push(("um-WithLongSN", Self::supported()));
        }
        if self.redcap_mode.is_redcap_any() {
            rlc.push(("am-WithLongSN-RedCap-r17", Self::supported()));
        }
        let mut rf = vec![("supportedBandListNR", V::List(bands))];
        if let Some(f) = filter {
            rf.push((
                "appliedFreqBandListFilter",
                V::List(f.iter().map(|b| V::choice("bandInformationNR", V::seq(vec![("bandNR", int(i64::from(*b)))]))).collect()),
            ));
        }
        let mut pdcp = vec![
            ("supportedROHC-Profiles", V::seq(names.iter().map(|n| (*n, V::Bool(false))).collect())),
            ("maxNumberROHC-ContextSessions", V::Enum(0)),
        ];
        if self.redcap_mode.is_redcap_any() {
            pdcp.push(("longSN-RedCap-r17", Self::supported()));
        }
        let mut f = vec![
            ("accessStratumRelease", V::Enum(self.access_stratum_release)),
            ("pdcp-Parameters", V::seq(pdcp)),
        ];
        if !rlc.is_empty() {
            f.push(("rlc-Parameters", V::seq(rlc)));
        }
        f.push(("phy-Parameters", V::seq(vec![])));
        f.push(("rf-Parameters", V::seq(rf)));
        if self.redcap_mode.is_eredcap() {
            // Rel-18 eRedCap 5 MHz baseband capability indicator in lateNonCriticalExtension
            f.push(("lateNonCriticalExtension", V::Octets(self.redcap_mode.as_str().as_bytes().to_vec())));
        }
        let mut v1530 = Vec::new();
        if self.inactive_state {
            v1530.push(("inactiveState", Self::supported()));
        }
        if self.delay_budget_reporting {
            v1530.push(("delayBudgetReporting", Self::supported()));
        }
        if !v1530.is_empty() {
            f.push(("nonCriticalExtension", V::seq(v1530)));
        }
        V::seq(f)
    }

    /// DER-less UPER octets of the container for `rat-Type nr`.
    pub fn encode_nr(&self, filter: Option<&[u16]>) -> Result<Vec<u8>, RrcProcError> {
        Ok(encode(&UE_NR_CAPABILITY, &self.ue_nr_capability(filter))?.0)
    }

    /// UECapabilityInformation for a received UECapabilityEnquiry's IEs.
    /// Containers are produced for `rat-Type nr`; `eutra-nr` and `eutra` are
    /// not supported by this UE and omitted (5.6.1.3).
    pub fn capability_information(&self, tx: u8, enquiry_ies: &V) -> Result<Vec<u8>, RrcProcError> {
        let mut containers = Vec::new();
        for req in enquiry_ies.get("ue-CapabilityRAT-RequestList").and_then(|l| l.list()).unwrap_or(&[]) {
            if req.get("rat-Type").and_then(|r| r.int()) != Some(0) {
                continue;
            }
            let filter: Option<Vec<u16>> = req.get("capabilityRequestFilter").and_then(|f| f.get("frequencyBandListFilter")).and_then(|l| l.list()).map(|l| {
                l.iter().filter_map(|b| b.alt()).filter(|(n, _)| *n == "bandInformationNR").filter_map(|(_, b)| b.get("bandNR").and_then(|x| x.int())).map(|b| b as u16).collect()
            });
            // supportedBandListNR is SIZE (1..maxBands): with no band left after the
            // filter there is nothing to report for NR and no container is sent.
            if filter.as_deref().map_or(false, |f| !self.bands_nr.iter().any(|b| f.contains(b))) {
                continue;
            }
            let octets = self.encode_nr(filter.as_deref())?;
            containers.push(V::seq(vec![("rat-Type", V::Enum(0)), ("ue-CapabilityRAT-Container", V::Octets(octets))]));
        }
        let ies = V::seq(vec![("ue-CapabilityRAT-ContainerList", V::List(containers))]);
        msg::enc_ul_dcch("ueCapabilityInformation", Some(tx), ies)
    }
}

/// Decode a `UE-NR-Capability` container.
pub fn parse_ue_nr_capability(bytes: &[u8]) -> Result<UeNrCapabilityInfo, RrcProcError> {
    let v = decode(&UE_NR_CAPABILITY, bytes)?;
    let enm = |p: &str| v.path(p).is_some();
    let mut rohc = [false; 10];
    let names = ["profile0x0000", "profile0x0001", "profile0x0002", "profile0x0003", "profile0x0004", "profile0x0006", "profile0x0101", "profile0x0102", "profile0x0103", "profile0x0104"];
    for (i, n) in names.iter().enumerate() {
        rohc[i] = matches!(v.path("pdcp-Parameters.supportedROHC-Profiles").and_then(|p| p.get(n)), Some(V::Bool(true)));
    }
    let redcap_mode = if let Some(V::Octets(ext)) = v.get("lateNonCriticalExtension") {
        let s = core::str::from_utf8(ext).unwrap_or("");
        let parsed = crate::redcap::RedCapMode::parse(s);
        if parsed.is_redcap_any() {
            parsed
        } else if enm("pdcp-Parameters.longSN-RedCap-r17") || enm("rlc-Parameters.am-WithLongSN-RedCap-r17") {
            crate::redcap::RedCapMode::RedCap1Rx
        } else {
            crate::redcap::RedCapMode::Standard
        }
    } else if enm("pdcp-Parameters.longSN-RedCap-r17") || enm("rlc-Parameters.am-WithLongSN-RedCap-r17") {
        crate::redcap::RedCapMode::RedCap1Rx
    } else {
        crate::redcap::RedCapMode::Standard
    };
    Ok(UeNrCapabilityInfo {
        access_stratum_release: v.get("accessStratumRelease").and_then(|x| x.int()).unwrap_or(0) as u32,
        bands_nr: v
            .path("rf-Parameters.supportedBandListNR")
            .and_then(|l| l.list())
            .map(|l| l.iter().filter_map(|b| b.get("bandNR").and_then(|x| x.int())).map(|b| b as u16).collect())
            .unwrap_or_default(),
        um_with_long_sn: enm("rlc-Parameters.um-WithLongSN"),
        am_with_short_sn: enm("rlc-Parameters.am-WithShortSN"),
        inactive_state: enm("nonCriticalExtension.inactiveState"),
        rohc_profiles: rohc,
        redcap_mode,
    })
}

/// UECapabilityEnquiry for the network side: NR capabilities limited to `bands`.
pub fn enquiry_ies(bands: &[u16]) -> V {
    let filter = V::seq(vec![(
        "frequencyBandListFilter",
        V::List(bands.iter().map(|b| V::choice("bandInformationNR", V::seq(vec![("bandNR", int(i64::from(*b)))]))).collect()),
    )]);
    V::seq(vec![("ue-CapabilityRAT-RequestList", V::List(vec![V::seq(vec![("rat-Type", V::Enum(0)), ("capabilityRequestFilter", filter)])]))])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redcap::RedCapMode;

    #[test]
    fn ue_nr_capability_round_trips_standard_and_eredcap() {
        let std_bytes = UeCapability::lab_handheld().encode_nr(None).unwrap();
        let std_info = parse_ue_nr_capability(&std_bytes).unwrap();
        assert_eq!(std_info.redcap_mode, RedCapMode::Standard);
        assert_eq!(std_info.bands_nr, vec![48]);

        let erc_bytes = UeCapability::eredcap_device(vec![48, 78]).encode_nr(None).unwrap();
        let erc_info = parse_ue_nr_capability(&erc_bytes).unwrap();
        assert_eq!(erc_info.redcap_mode, RedCapMode::ERedCap1Rx);
        assert_eq!(erc_info.bands_nr, vec![48, 78]);
    }
}
