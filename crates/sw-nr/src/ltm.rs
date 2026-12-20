//! 3GPP Rel-18/19 Mobility:
//! * **LTM (L1/L2-Triggered Mobility, TS 38.300 §9.2.3.5 / TS 38.321 §6.1.3.73, L23-060)**:
//!   pre-configured candidate cells, L1 RSRP measurement reporting, MAC CE Cell Switch Command, early TA acquisition.
//! * **Rel-19 Conditional LTM (C-LTM, L23-061)**: autonomous UE evaluation of L1 trigger condition + TTT.
//! * **RACH-less Handover (L23-066)**: skips PRACH when target TA is pre-acquired and a pre-allocated UL grant is present.

#[allow(unused_imports)]
use crate::prelude::*;

/// Pre-configured LTM candidate cell stored at the UE via RRCReconfiguration.
#[derive(Debug, Clone, PartialEq)]
pub struct LtmCandidate {
    pub config_id: u8,
    pub pci: u16,
    pub arfcn_dl: u32,
    /// Early-acquired timing advance (samples) if available.
    pub pre_acquired_ta: Option<i32>,
    /// Pre-allocated UL grant PRB count for RACH-less handover (L23-066).
    pub rach_less_ul_grant_prbs: Option<u16>,
}

/// MAC CE LTM Cell Switch Command (TS 38.321 §6.1.3.73).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LtmCellSwitchCe {
    pub target_config_id: u8,
    pub tci_state_id: u8,
    pub rach_less: bool,
    pub ta_cmd: u8,
}

impl LtmCellSwitchCe {
    pub fn encode(self) -> [u8; 3] {
        [
            (self.target_config_id & 0x07) | (u8::from(self.rach_less) << 7),
            self.tci_state_id,
            self.ta_cmd,
        ]
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 3 {
            return None;
        }
        Some(Self {
            target_config_id: b[0] & 0x07,
            rach_less: (b[0] & 0x80) != 0,
            tci_state_id: b[1],
            ta_cmd: b[2],
        })
    }
}

/// Rel-19 Conditional LTM (C-LTM) execution condition (L23-061).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ConditionalLtmRule {
    pub target_config_id: u8,
    pub offset_db: f32,
    pub ttt_ms: u32,
}

#[derive(Debug, Clone)]
pub struct LtmState {
    pub serving_pci: u16,
    pub candidates: Vec<LtmCandidate>,
    pub cltm_rules: Vec<ConditionalLtmRule>,
    cltm_elapsed_ms: Vec<u32>,
    pub switches_completed: u32,
    pub rach_less_switches: u32,
}

impl LtmState {
    pub fn new(serving_pci: u16) -> Self {
        Self { serving_pci, candidates: Vec::new(), cltm_rules: Vec::new(), cltm_elapsed_ms: Vec::new(), switches_completed: 0, rach_less_switches: 0 }
    }

    pub fn add_candidate(&mut self, c: LtmCandidate) {
        self.candidates.push(c);
    }

    pub fn add_cltm_rule(&mut self, r: ConditionalLtmRule) {
        self.cltm_rules.push(r);
        self.cltm_elapsed_ms.push(0);
    }

    /// Execute an LTM Cell Switch Command MAC CE; returns `(new_pci, used_rach_less)`.
    pub fn apply_cell_switch(&mut self, ce: LtmCellSwitchCe) -> Option<(u16, bool)> {
        let cand = self.candidates.iter().find(|c| c.config_id == ce.target_config_id)?.clone();
        let rach_less = ce.rach_less && cand.pre_acquired_ta.is_some() && cand.rach_less_ul_grant_prbs.is_some();
        self.serving_pci = cand.pci;
        self.switches_completed += 1;
        if rach_less {
            self.rach_less_switches += 1;
        }
        Some((cand.pci, rach_less))
    }

    /// Evaluate Rel-19 Conditional LTM rules against L1 RSRP measurements `(serving_rsrp, &[(config_id, rsrp)])`.
    /// Returns the triggered `target_config_id` once TTT has elapsed.
    pub fn eval_cltm(&mut self, dt_ms: u32, serving_rsrp: f32, meas: &[(u8, f32)]) -> Option<u8> {
        for (i, rule) in self.cltm_rules.iter().enumerate() {
            let target_rsrp = meas.iter().find(|(id, _)| *id == rule.target_config_id).map(|(_, r)| *r);
            if target_rsrp.is_some_and(|r| r >= serving_rsrp + rule.offset_db) {
                self.cltm_elapsed_ms[i] = self.cltm_elapsed_ms[i].saturating_add(dt_ms);
                if self.cltm_elapsed_ms[i] >= rule.ttt_ms {
                    self.cltm_elapsed_ms[i] = 0;
                    return Some(rule.target_config_id);
                }
            } else {
                self.cltm_elapsed_ms[i] = 0;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ltm_cltm_and_rach_less_handover() {
        let mut ltm = LtmState::new(101);
        ltm.add_candidate(LtmCandidate { config_id: 2, pci: 202, arfcn_dl: 640_000, pre_acquired_ta: Some(12), rach_less_ul_grant_prbs: Some(8) });
        ltm.add_cltm_rule(ConditionalLtmRule { target_config_id: 2, offset_db: 3.0, ttt_ms: 40 });
        assert_eq!(ltm.eval_cltm(20, -95.0, &[(2, -90.0)]), None);
        assert_eq!(ltm.eval_cltm(20, -95.0, &[(2, -90.0)]), Some(2));
        let ce = LtmCellSwitchCe { target_config_id: 2, tci_state_id: 1, rach_less: true, ta_cmd: 31 };
        let dec = LtmCellSwitchCe::decode(&ce.encode()).unwrap();
        assert_eq!(ltm.apply_cell_switch(dec), Some((202, true)));
        assert_eq!(ltm.rach_less_switches, 1);
    }
}
