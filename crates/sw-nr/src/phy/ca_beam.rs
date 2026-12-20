//! 5G NR Carrier Aggregation, BWP Switching, Beam Management / BFR, SPS / Configured Grants,
//! and Positioning Reference Signal (PRS) (`PHY-006`, `PHY-062`, `PHY-016`, `L23-010`).

use super::gold::gold_sequence;
use super::ofdm::Complex64;

/// State of a Secondary Cell (SCell) in Carrier Aggregation (TS 38.321 §5.9 / §6.1.3.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScellState {
    Deactivated,
    Dormant,
    Active,
}

#[derive(Debug, Clone)]
pub struct ComponentCarrier {
    pub serv_cell_idx: u8,
    pub arfcn: u32,
    pub bw_mhz: u16,
    pub state: ScellState,
}

/// Carrier Aggregation controller (PCell + up to 7 SCells).
#[derive(Debug, Clone)]
pub struct CarrierAggState {
    pub pcell_bw_mhz: u16,
    pub scells: Vec<ComponentCarrier>,
}

impl CarrierAggState {
    pub fn new(pcell_bw_mhz: u16) -> Self {
        Self { pcell_bw_mhz, scells: Vec::new() }
    }

    pub fn add_scell(&mut self, serv_cell_idx: u8, arfcn: u32, bw_mhz: u16) {
        self.scells.push(ComponentCarrier { serv_cell_idx, arfcn, bw_mhz, state: ScellState::Deactivated });
    }

    /// Apply a 1-octet SCell Activation/Deactivation MAC CE (LCID 57, TS 38.321 §6.1.3.10).
    pub fn apply_activation_ce(&mut self, ce_byte: u8) {
        for sc in &mut self.scells {
            if sc.serv_cell_idx >= 1 && sc.serv_cell_idx <= 7 {
                sc.state = if (ce_byte & (1 << sc.serv_cell_idx)) != 0 {
                    ScellState::Active
                } else {
                    ScellState::Deactivated
                };
            }
        }
    }

    pub fn total_active_bw_mhz(&self) -> u16 {
        self.pcell_bw_mhz
            + self
                .scells
                .iter()
                .filter(|s| s.state == ScellState::Active)
                .map(|s| s.bw_mhz)
                .sum::<u16>()
    }
}

/// Dynamic BWP Manager with `bwp-InactivityTimer` fallback to default BWP (TS 38.321 §5.15).
#[derive(Debug, Clone)]
pub struct BwpManager {
    pub active_bwp_id: u8,
    pub default_bwp_id: u8,
    pub inactivity_limit_ms: u32,
    pub idle_ms: u32,
    pub switches: u32,
}

impl BwpManager {
    pub fn new(default_bwp_id: u8, inactivity_limit_ms: u32) -> Self {
        Self { active_bwp_id: default_bwp_id, default_bwp_id, inactivity_limit_ms, idle_ms: 0, switches: 0 }
    }

    pub fn switch_to(&mut self, bwp_id: u8) {
        if self.active_bwp_id != bwp_id {
            self.active_bwp_id = bwp_id;
            self.switches += 1;
        }
        self.idle_ms = 0;
    }

    /// Advance timer by `dt_ms` when no PDCCH/PDSCH activity occurred; falls back to `default_bwp_id`.
    pub fn tick_idle(&mut self, dt_ms: u32) -> bool {
        if self.active_bwp_id == self.default_bwp_id {
            return false;
        }
        self.idle_ms = self.idle_ms.saturating_add(dt_ms);
        if self.idle_ms >= self.inactivity_limit_ms {
            self.active_bwp_id = self.default_bwp_id;
            self.idle_ms = 0;
            self.switches += 1;
            return true;
        }
        false
    }
}

/// Beam Management, TCI State & Beam Failure Recovery (BFR, TS 38.321 §5.17, TS 38.213 §6).
#[derive(Debug, Clone)]
pub struct BeamManager {
    pub active_tci_state: u8,
    pub bfi_counter: u8,
    pub bfi_max_count: u8,
    pub q_out_rsrp_dbm: f64,
    pub q_in_rsrp_dbm: f64,
    pub bfr_triggered: u32,
}

impl BeamManager {
    pub fn new(initial_tci: u8, bfi_max_count: u8) -> Self {
        Self {
            active_tci_state: initial_tci,
            bfi_counter: 0,
            bfi_max_count: bfi_max_count.max(1),
            q_out_rsrp_dbm: -115.0,
            q_in_rsrp_dbm: -105.0,
            bfr_triggered: 0,
        }
    }

    /// Feed serving-beam RSRP and candidate `(tci_state, rsrp_dbm)` measurements.
    /// Returns `Some(new_tci)` if Beam Failure Recovery switches beams.
    pub fn on_measurements(&mut self, serving_rsrp_dbm: f64, candidates: &[(u8, f64)]) -> Option<u8> {
        if serving_rsrp_dbm < self.q_out_rsrp_dbm {
            self.bfi_counter = self.bfi_counter.saturating_add(1);
            if self.bfi_counter >= self.bfi_max_count {
                let best = candidates
                    .iter()
                    .filter(|(_, r)| *r >= self.q_in_rsrp_dbm)
                    .max_by(|a, b| a.1.total_cmp(&b.1))
                    .map(|(tci, _)| *tci)?;
                self.active_tci_state = best;
                self.bfi_counter = 0;
                self.bfr_triggered += 1;
                return Some(best);
            }
        } else {
            self.bfi_counter = 0;
        }
        None
    }
}

/// Semi-Persistent Scheduling (DL SPS) / Configured Grant Type 1 & Type 2 (UL CG, TS 38.321 §5.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfiguredGrant {
    pub cg_type: u8, // 1 = RRC-configured, 2 = DCI-activated
    pub periodicity_slots: u32,
    pub offset_slot: u32,
    pub active: bool,
    pub prb_start: u16,
    pub prb_len: u16,
}

impl ConfiguredGrant {
    pub fn is_grant_slot(&self, slot: u32) -> bool {
        self.active && self.periodicity_slots > 0 && slot >= self.offset_slot && (slot - self.offset_slot) % self.periodicity_slots == 0
    }
}

/// Generate a 3GPP TS 38.211 §7.4.1.7.2 Positioning Reference Signal (PRS) QPSK sequence.
pub fn prs_sequence(n_id_prs: u16, slot: u8, sym: u8, len: usize) -> Vec<Complex64> {
    let c_init = (((1u32 << 22) * ((u32::from(n_id_prs) / 1024) & 0x3))
        + ((1u32 << 10) * (14 * u32::from(slot) + u32::from(sym) + 1) * (2 * (u32::from(n_id_prs) % 1024) + 1))
        + (u32::from(n_id_prs) % 1024))
        & 0x7fff_ffff;
    let bits = gold_sequence(c_init, 2 * len).unwrap_or_else(|_| vec![0; 2 * len]);
    let s = core::f64::consts::FRAC_1_SQRT_2;
    (0..len)
        .map(|m| Complex64 {
            re: s * (1.0 - 2.0 * f64::from(bits[2 * m])),
            im: s * (1.0 - 2.0 * f64::from(bits[2 * m + 1])),
        })
        .collect()
}

/// Correlate received PRS samples against reference sequence to estimate Time-of-Arrival (ToA) lag in samples.
pub fn estimate_toa_samples(rx: &[Complex64], prs_ref: &[Complex64]) -> Option<usize> {
    if prs_ref.is_empty() || rx.len() < prs_ref.len() {
        return None;
    }
    let mut best_lag = 0;
    let mut best_mag2 = -1.0f64;
    for lag in 0..=(rx.len() - prs_ref.len()) {
        let (mut re, mut im) = (0.0, 0.0);
        for (a, b) in rx[lag..lag + prs_ref.len()].iter().zip(prs_ref) {
            re += a.re * b.re + a.im * b.im;
            im += a.im * b.re - a.re * b.im;
        }
        let mag2 = re * re + im * im;
        if mag2 > best_mag2 {
            best_mag2 = mag2;
            best_lag = lag;
        }
    }
    Some(best_lag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_bwp_beam_cg_and_prs_toa() {
        // Carrier Aggregation
        let mut ca = CarrierAggState::new(40);
        ca.add_scell(1, 636_000, 100);
        ca.add_scell(2, 642_000, 100);
        assert_eq!(ca.total_active_bw_mhz(), 40);
        ca.apply_activation_ce(0b0000_0110); // activate SCell 1 & 2
        assert_eq!(ca.total_active_bw_mhz(), 240);

        // BWP inactivity fallback
        let mut bwp = BwpManager::new(0, 40);
        bwp.switch_to(1);
        assert!(!bwp.tick_idle(20));
        assert!(bwp.tick_idle(20));
        assert_eq!(bwp.active_bwp_id, 0);

        // Beam Failure Recovery
        let mut bm = BeamManager::new(0, 3);
        let cands = [(1, -110.0), (2, -88.0)];
        assert_eq!(bm.on_measurements(-120.0, &cands), None);
        assert_eq!(bm.on_measurements(-121.0, &cands), None);
        assert_eq!(bm.on_measurements(-122.0, &cands), Some(2));
        assert_eq!(bm.active_tci_state, 2);

        // Configured Grant Type 1
        let cg = ConfiguredGrant { cg_type: 1, periodicity_slots: 10, offset_slot: 3, active: true, prb_start: 0, prb_len: 12 };
        assert!(cg.is_grant_slot(3) && cg.is_grant_slot(23) && !cg.is_grant_slot(14));

        // PRS ToA estimation
        let prs = prs_sequence(42, 0, 2, 32);
        let mut rx = vec![Complex64 { re: 0.0, im: 0.0 }; 11];
        rx.extend_from_slice(&prs);
        rx.extend(vec![Complex64 { re: 0.0, im: 0.0 }; 5]);
        assert_eq!(estimate_toa_samples(&rx, &prs), Some(11));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
