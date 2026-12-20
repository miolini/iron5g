//! 3GPP Release 19 AI/ML for NG-RAN Air Interface & Mobility Lifecycle Management (LCM)
//! (TS 38.300 / TR 38.843 Rel-19).
//!
//! Manages AI/ML models for CSI feedback compression, spatial/temporal beam prediction, and
//! positioning: registration (`MLModelTransfer`), activation/deactivation, continuous online
//! KPI accuracy monitoring, and automatic fallback to legacy 3GPP procedures on model drift.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AimlFunctionality {
    CsiCompression,
    BeamPrediction,
    Positioning,
    MobilityPrediction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelState {
    Registered,
    Active,
    FallbackLegacy,
}

#[derive(Debug, Clone)]
pub struct AimlModel {
    pub model_id: u32,
    pub func: AimlFunctionality,
    pub state: ModelState,
    /// Minimum acceptable accuracy / top-1 score (permille, e.g. 850 = 85.0%).
    pub min_accuracy_permille: u16,
    pub last_accuracy_permille: u16,
    pub consecutive_degraded: u8,
}

/// Rel-19 AI/ML Lifecycle Management (LCM) controller for UE/gNB.
#[derive(Debug, Default, Clone)]
pub struct AimlLcm {
    pub models: BTreeMap<u32, AimlModel>,
    pub fallbacks_triggered: u32,
    pub activations: u32,
}

impl AimlLcm {
    pub fn register(&mut self, model_id: u32, func: AimlFunctionality, min_accuracy_permille: u16) {
        self.models.insert(
            model_id,
            AimlModel {
                model_id,
                func,
                state: ModelState::Registered,
                min_accuracy_permille,
                last_accuracy_permille: 1000,
                consecutive_degraded: 0,
            },
        );
    }

    pub fn activate(&mut self, model_id: u32) -> bool {
        if let Some(m) = self.models.get_mut(&model_id) {
            m.state = ModelState::Active;
            m.consecutive_degraded = 0;
            self.activations += 1;
            true
        } else {
            false
        }
    }

    /// Feed an online monitoring KPI sample (e.g. CSI SGCS or top-1 beam accuracy in permille).
    /// Triggers automatic fallback to legacy 3GPP procedure after 3 consecutive degraded windows.
    pub fn report_kpi(&mut self, model_id: u32, accuracy_permille: u16) -> Option<ModelState> {
        let m = self.models.get_mut(&model_id)?;
        m.last_accuracy_permille = accuracy_permille;
        if m.state == ModelState::Active {
            if accuracy_permille < m.min_accuracy_permille {
                m.consecutive_degraded = m.consecutive_degraded.saturating_add(1);
                if m.consecutive_degraded >= 3 {
                    m.state = ModelState::FallbackLegacy;
                    self.fallbacks_triggered += 1;
                }
            } else {
                m.consecutive_degraded = 0;
            }
        }
        Some(m.state)
    }

    /// Lightweight AI/ML temporal beam predictor: extrapolates best beam index from recent RSRP slopes.
    pub fn predict_best_beam(beam_rsrp_prev: &[(u8, i16)], beam_rsrp_curr: &[(u8, i16)]) -> Option<u8> {
        beam_rsrp_curr
            .iter()
            .map(|&(id, curr)| {
                let prev = beam_rsrp_prev.iter().find(|&&(p_id, _)| p_id == id).map_or(curr, |&(_, v)| v);
                let pred = i32::from(curr) + (i32::from(curr) - i32::from(prev));
                (id, pred)
            })
            .max_by_key(|&(_, score)| score)
            .map(|(id, _)| id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aiml_lcm_monitoring_fallback_and_beam_prediction() {
        let mut lcm = AimlLcm::default();
        lcm.register(10, AimlFunctionality::BeamPrediction, 850);
        assert!(lcm.activate(10));
        assert_eq!(lcm.report_kpi(10, 910), Some(ModelState::Active));
        assert_eq!(lcm.report_kpi(10, 700), Some(ModelState::Active));
        assert_eq!(lcm.report_kpi(10, 680), Some(ModelState::Active));
        assert_eq!(lcm.report_kpi(10, 650), Some(ModelState::FallbackLegacy));
        assert_eq!(lcm.fallbacks_triggered, 1);

        // Beam 2 is rising rapidly (-95 -> -82 => pred -69) while beam 1 is falling (-80 -> -85 => pred -90)
        let best = AimlLcm::predict_best_beam(&[(1, -80), (2, -95)], &[(1, -85), (2, -82)]);
        assert_eq!(best, Some(2));
    }
}
