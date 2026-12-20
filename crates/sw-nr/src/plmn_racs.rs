//! NAS PLMN Selection & Steering of Roaming (`L23-047`, TS 23.122 / TS 33.501 Annex A.17)
//! + UE Radio Capability Handling (`CORE-012`, RACS `RCI`, Mobility Restrictions & `RFSP` Index).

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;
use crate::crypto::{ct_eq, hmac_sha256};

/// PLMN selector with priority lists & Forbidden PLMN/TAI filtering (3GPP TS 23.122 §4.4.3).
#[derive(Debug, Clone)]
pub struct PlmnSelector {
    pub hplmn: String,
    pub ehplmns: Vec<String>,
    pub uplmns: Vec<String>,
    pub oplmns: Vec<String>,
    pub forbidden_plmns: Vec<String>,
    pub forbidden_tais: Vec<(String, u32)>,
    pub sor_counter: u16,
}

impl PlmnSelector {
    pub fn new(hplmn: impl Into<String>) -> Self {
        Self {
            hplmn: hplmn.into(),
            ehplmns: Vec::new(),
            uplmns: Vec::new(),
            oplmns: Vec::new(),
            forbidden_plmns: Vec::new(),
            forbidden_tais: Vec::new(),
            sor_counter: 0,
        }
    }

    /// Select the highest-priority non-forbidden PLMN from `available` `(plmn_id, tac, rsrp_dbm)`.
    pub fn select_best<'a>(&self, available: &'a [(String, u32, i16)]) -> Option<&'a str> {
        let allowed = |p: &str, tac: u32| {
            !self.forbidden_plmns.iter().any(|f| f == p)
                && !self.forbidden_tais.iter().any(|(fp, ft)| fp == p && *ft == tac)
        };
        let rank = |p: &str| -> u8 {
            if p == self.hplmn || self.ehplmns.iter().any(|e| e == p) {
                0
            } else if self.uplmns.iter().any(|u| u == p) {
                1
            } else if self.oplmns.iter().any(|o| o == p) {
                2
            } else {
                3
            }
        };
        available
            .iter()
            .filter(|(p, tac, _)| allowed(p, *tac))
            .min_by(|a, b| rank(&a.0).cmp(&rank(&b.0)).then_with(|| b.2.cmp(&a.2)))
            .map(|(p, _, _)| p.as_str())
    }

    /// Verify a 3GPP TS 33.501 Annex A.17 Steering of Roaming (`SOR-MAC-IAUSF`) update and install
    /// the new preferred OPLMN list if valid.
    pub fn apply_sor_update(&mut self, k_ausf: &[u8; 32], counter: u16, new_oplmns: Vec<String>, mac_16: &[u8; 16]) -> bool {
        if counter <= self.sor_counter {
            return false;
        }
        let mut msg = counter.to_be_bytes().to_vec();
        for p in &new_oplmns {
            msg.extend_from_slice(p.as_bytes());
        }
        let expected = hmac_sha256(k_ausf, &msg);
        if !ct_eq(&expected[..16], mac_16) {
            return false;
        }
        self.sor_counter = counter;
        self.oplmns = new_oplmns;
        true
    }
}

/// 3GPP TS 23.501 §5.4.4.1a Radio Capability Signalling Optimization (RACS) & RFSP Index (`CORE-012`).
#[derive(Debug, Default, Clone)]
pub struct RacsRegistry {
    /// UE Radio Capability ID (`RCI`) -> serialized `UE-NR-Capability` bytes.
    pub capabilities: BTreeMap<String, Vec<u8>>,
    /// SUPI -> (RFSP Index 1..=256, allowed TACs; empty = unrestricted).
    pub mobility_policy: BTreeMap<String, (u16, Vec<u32>)>,
}

impl RacsRegistry {
    pub fn store_rci(&mut self, rci: impl Into<String>, ue_nr_cap: Vec<u8>) {
        self.capabilities.insert(rci.into(), ue_nr_cap);
    }

    pub fn lookup_rci(&self, rci: &str) -> Option<&[u8]> {
        self.capabilities.get(rci).map(Vec::as_slice)
    }

    pub fn set_mobility_policy(&mut self, supi: impl Into<String>, rfsp_index: u16, allowed_tacs: Vec<u32>) {
        self.mobility_policy.insert(supi.into(), (rfsp_index.clamp(1, 256), allowed_tacs));
    }

    pub fn is_tac_allowed(&self, supi: &str, tac: u32) -> bool {
        match self.mobility_policy.get(supi) {
            Some((_, tacs)) if !tacs.is_empty() => tacs.contains(&tac),
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plmn_selection_sor_and_racs_rfsp() {
        let mut sel = PlmnSelector::new("99970");
        sel.forbidden_plmns.push("00102".into());
        let k_ausf = [0x42u8; 32];
        let mut msg = 1u16.to_be_bytes().to_vec();
        msg.extend_from_slice(b"310260");
        let mac: [u8; 16] = hmac_sha256(&k_ausf, &msg)[..16].try_into().unwrap();
        assert!(sel.apply_sor_update(&k_ausf, 1, vec!["310260".into()], &mac));

        let avail = vec![("00102".into(), 1, -70), ("310260".into(), 1, -85), ("310410".into(), 1, -75)];
        assert_eq!(sel.select_best(&avail), Some("310260"));

        let mut racs = RacsRegistry::default();
        racs.store_rci("RCI-SW1-REL19", vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(racs.lookup_rci("RCI-SW1-REL19"), Some(&[0xde, 0xad, 0xbe, 0xef][..]));
        racs.set_mobility_policy("imsi-999700000000901", 10, vec![1, 2]);
        assert!(racs.is_tac_allowed("imsi-999700000000901", 2));
        assert!(!racs.is_tac_allowed("imsi-999700000000901", 99));
    }
}
