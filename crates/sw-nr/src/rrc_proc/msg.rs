//! RRC PDU construction and inspection over the generic UPER engine
//! (TS 38.331 clause 6.2): thin helpers shared by the UE and gNB halves.

#[allow(unused_imports)]
use crate::prelude::*;

use super::types::RrcProcError;
use crate::rrc::engine::{decode, encode, Field, SeqDef, Ty, V};
use crate::rrc::ies_common::{CELL_IDENTITY, PHYS_CELL_ID, RNTI_VALUE};
use crate::rrc::messages::{DL_CCCH_MESSAGE, DL_DCCH_MESSAGE, UL_CCCH1_MESSAGE, UL_CCCH_MESSAGE, UL_DCCH_MESSAGE};

pub fn int(i: i64) -> V {
    V::Int(i)
}

/// `message c1 <alt> { [rrc-TransactionIdentifier,] criticalExtensions <alt> ies }`.
pub fn dcch_v(alt: &'static str, tx: Option<u8>, ies: V) -> V {
    let mut f = Vec::new();
    if let Some(t) = tx {
        f.push(("rrc-TransactionIdentifier", V::Int(i64::from(t))));
    }
    f.push(("criticalExtensions", V::choice(alt, ies)));
    V::seq(vec![("message", V::choice("c1", V::choice(alt, V::seq(f))))])
}

/// `message c1 <alt> { <alt> ies }` (UL-CCCH, UL-CCCH1).
pub fn ccch_v(alt: &'static str, ies: V) -> V {
    V::seq(vec![("message", V::choice("c1", V::choice(alt, V::seq(vec![(alt, ies)]))))])
}

fn enc(ty: &Ty, v: &V) -> Result<Vec<u8>, RrcProcError> {
    Ok(encode(ty, v)?.0)
}

pub fn enc_dl_dcch(alt: &'static str, tx: Option<u8>, ies: V) -> Result<Vec<u8>, RrcProcError> {
    enc(&DL_DCCH_MESSAGE, &dcch_v(alt, tx, ies))
}

pub fn enc_ul_dcch(alt: &'static str, tx: Option<u8>, ies: V) -> Result<Vec<u8>, RrcProcError> {
    enc(&UL_DCCH_MESSAGE, &dcch_v(alt, tx, ies))
}

pub fn enc_ul_ccch(alt: &'static str, ies: V) -> Result<Vec<u8>, RrcProcError> {
    enc(&UL_CCCH_MESSAGE, &ccch_v(alt, ies))
}

pub fn enc_ul_ccch1(ies: V) -> Result<Vec<u8>, RrcProcError> {
    enc(&UL_CCCH1_MESSAGE, &ccch_v("rrcResumeRequest1", ies))
}

/// DL-CCCH `c1` messages: rrcReject, rrcSetup.
pub fn enc_dl_ccch(alt: &'static str, tx: Option<u8>, ies: V) -> Result<Vec<u8>, RrcProcError> {
    let mut f = Vec::new();
    if let Some(t) = tx {
        f.push(("rrc-TransactionIdentifier", V::Int(i64::from(t))));
    }
    f.push(("criticalExtensions", V::choice(alt, ies)));
    enc(&DL_CCCH_MESSAGE, &V::seq(vec![("message", V::choice("c1", V::choice(alt, V::seq(f))))]))
}

/// The (alternative name, message body) of a decoded `message c1 <alt>`.
fn c1_body(v: &V) -> Result<(&'static str, V), RrcProcError> {
    let (outer, inner) = v.get("message").and_then(|m| m.alt()).ok_or(RrcProcError::Unexpected("not a c1 message"))?;
    if outer != "c1" {
        return Err(RrcProcError::Unexpected("messageClassExtension"));
    }
    let (alt, body) = inner.alt().ok_or(RrcProcError::Unexpected("c1"))?;
    Ok((alt, body.clone()))
}

pub fn peek_dl_dcch(bytes: &[u8]) -> Result<(&'static str, V), RrcProcError> {
    c1_body(&decode(&DL_DCCH_MESSAGE, bytes)?)
}

pub fn peek_ul_dcch(bytes: &[u8]) -> Result<(&'static str, V), RrcProcError> {
    c1_body(&decode(&UL_DCCH_MESSAGE, bytes)?)
}

pub fn peek_ul_ccch(bytes: &[u8]) -> Result<(&'static str, V), RrcProcError> {
    c1_body(&decode(&UL_CCCH_MESSAGE, bytes)?)
}

pub fn peek_ul_ccch1(bytes: &[u8]) -> Result<(&'static str, V), RrcProcError> {
    c1_body(&decode(&UL_CCCH1_MESSAGE, bytes)?)
}

pub fn peek_dl_ccch(bytes: &[u8]) -> Result<(&'static str, V), RrcProcError> {
    c1_body(&decode(&DL_CCCH_MESSAGE, bytes)?)
}

/// The `rrc-TransactionIdentifier` of a message body.
pub fn tx_id(body: &V) -> u8 {
    body.get("rrc-TransactionIdentifier").and_then(|t| t.int()).unwrap_or(0) as u8
}

/// The IEs of `criticalExtensions <alt>` of a message body.
pub fn crit_ies<'a>(body: &'a V, alt: &str) -> Result<&'a V, RrcProcError> {
    match body.get("criticalExtensions").and_then(|c| c.alt()) {
        Some((n, ies)) if n == alt => Ok(ies),
        _ => Err(RrcProcError::Unexpected("criticalExtensionsFuture")),
    }
}

/// `t304` of ReconfigurationWithSync in ms (ENUMERATED ms50 .. ms10000, TS 38.331 ReconfigurationWithSync).
pub const T304_VALUES_MS: [u32; 8] = [50, 100, 150, 200, 500, 1000, 2000, 10000];

/// UE side (no_std): the `reconfigurationWithSync` of the MCG and `masterKeyUpdate` of an RRCReconfiguration (TS 38.331
/// 5.3.5.5.2, 5.3.5.7), with the target cell's NTN-Config (`spCellConfigCommon.ntn-Config-r17`) when present. `None` for any
/// other DL-DCCH message. The target ARFCN is `source_arfcn` (frequencyInfoDL of the target is not read).
pub fn parse_reconfiguration_with_sync(dl_dcch: &[u8], source_arfcn: u32) -> Option<(u8, super::types::ReconfigWithSync, Option<crate::rrc::ntn::NtnConfig>)> {
    let (alt, body) = peek_dl_dcch(dl_dcch).ok()?;
    if alt != "rrcReconfiguration" {
        return None;
    }
    let ies = crit_ies(&body, alt).ok()?;
    let ext = ies.get("nonCriticalExtension")?;
    let sync = ext.path("masterCellGroup.spCellConfig.reconfigurationWithSync")?;
    let cfra = match sync.path("rach-ConfigDedicated.uplink.cfra.resources.ssb.ssb-ResourceList") {
        Some(l) => {
            let r = l.list()?.first()?;
            Some((r.get("ssb")?.int()? as u8, r.get("ra-PreambleIndex")?.int()? as u8))
        }
        None => None,
    };
    let ntn = sync.path("spCellConfigCommon.ntn-Config-r17").and_then(|c| crate::rrc::ntn::NtnConfig::from_v(c).ok());
    Some((
        tx_id(&body),
        super::types::ReconfigWithSync {
            target_pci: sync.path("spCellConfigCommon.physCellId")?.int()? as u16,
            target_arfcn_dl: source_arfcn,
            new_c_rnti: sync.get("newUE-Identity")?.int()? as u16,
            t304_ms: *T304_VALUES_MS.get(sync.get("t304")?.int()? as usize)?,
            ncc: ext.path("masterKeyUpdate.nextHopChainingCount").and_then(|n| n.int()).map(|n| n as u8),
            cfra,
        },
        ntn,
    ))
}

/// The target cell's `RACH-ConfigCommon` of an RRCReconfiguration with reconfigurationWithSync (spCellConfigCommon ->
/// uplinkConfigCommon -> initialUplinkBWP -> rach-ConfigCommon `setup`, TS 38.331 V19.4.0 ServingCellConfigCommon): the
/// common RACH configuration the UE uses on the target SpCell (5.3.5.5.2; TS 38.300 V19.4.0 9.2.3.2.1: "Common RACH
/// configuration" in the Handover Command). `None` when the command carries none.
pub fn target_rach_config_common(dl_dcch: &[u8]) -> Option<crate::phy::Sib1RachConfigCommon> {
    let (alt, body) = peek_dl_dcch(dl_dcch).ok()?;
    if alt != "rrcReconfiguration" {
        return None;
    }
    let ies = crit_ies(&body, alt).ok()?;
    let r = ies.path("nonCriticalExtension.masterCellGroup.spCellConfig.reconfigurationWithSync.spCellConfigCommon.uplinkConfigCommon.initialUplinkBWP.rach-ConfigCommon")?;
    let V::Choice(c, v) = r else { return None };
    if *c != "setup" {
        return None;
    }
    let (bytes, bits) = encode(&crate::rrc::ies_bwp::RACH_CONFIG_COMMON, v).ok()?;
    crate::phy::decode_sib1_rach_config_common(&crate::phy::UperBitString { bytes, bit_len: bits }).ok()
}

/// `VarShortMAC-Input` / `VarResumeMAC-Input` (same layout, TS 38.331 clause 7.4).
static MAC_INPUT_FIELDS: [Field; 3] = [
    crate::rrc::engine::r("sourcePhysCellId", &PHYS_CELL_ID),
    crate::rrc::engine::r("targetCellIdentity", &CELL_IDENTITY),
    crate::rrc::engine::r("source-c-RNTI", &RNTI_VALUE),
];
static MAC_INPUT: Ty = Ty::Seq(&SeqDef { ext: false, root: &MAC_INPUT_FIELDS, adds: &[] });

/// ASN.1 encoding (a multiple of 8 bits) of the MAC input variable.
pub fn mac_input(source_pci: u16, target_cell_identity: u64, source_c_rnti: u16) -> Result<Vec<u8>, RrcProcError> {
    let id = target_cell_identity & 0xf_ffff_ffff;
    let mut b = vec![0u8; 5];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = ((id << 4) >> (8 * (4 - i))) as u8;
    }
    let v = V::seq(vec![
        ("sourcePhysCellId", V::Int(i64::from(source_pci))),
        ("targetCellIdentity", V::Bits(b, 36)),
        ("source-c-RNTI", V::Int(i64::from(source_c_rnti))),
    ]);
    enc(&MAC_INPUT, &v)
}

/// `CELL-IDENTITY` bit string (36 bits) from a number.
pub fn cell_identity_bits(id: u64) -> V {
    let id = id & 0xf_ffff_ffff;
    let mut b = vec![0u8; 5];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = ((id << 4) >> (8 * (4 - i))) as u8;
    }
    V::Bits(b, 36)
}

pub fn bits(bytes: &[u8], n: usize) -> V {
    V::Bits(bytes.to_vec(), n)
}
