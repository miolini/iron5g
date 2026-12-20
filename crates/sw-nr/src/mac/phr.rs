//! Power Headroom Reporting (TS 38.321 V19.4.0 clause 5.4.6): triggers (phr-PeriodicTimer,
//! phr-ProhibitTimer with path-loss or power-backoff change above phr-Tx-PowerFactorChange,
//! (re)configuration, SCell activation), Single Entry and Multiple Entry PHR MAC CEs.
//!
//! Power quantities come from the PHY through [`PowerSource`] (WP-04/WP-10 interface, mocked).

#[allow(unused_imports)]
use crate::prelude::*;

use super::ce::{pcmax_index, ph_index, MacCe, MultiEntryPhr, PhrEntry};
use super::timer::{ms_to_slots, Timer};
use super::traits::{PhType, PowerSource};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PhrConfig {
    /// phr-PeriodicTimer in ms (None = infinity).
    pub periodic_ms: Option<u32>,
    /// phr-ProhibitTimer in ms.
    pub prohibit_ms: u32,
    /// phr-Tx-PowerFactorChange in dB.
    pub power_factor_change_db: f32,
    /// multiplePHR: use the Multiple Entry PHR MAC CE.
    pub multiple: bool,
    /// phr-Type2OtherCell: Multiple Entry PHR starts with a Type 2 SpCell entry.
    pub type2_other_cell: bool,
}

/// Serving cell as seen by PHR: index 0 is the PCell, 1..=31 are SCell indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhrCell {
    pub index: u8,
    /// Activated with configured uplink (counts for path-loss triggering and Multiple Entry PHR).
    pub active: bool,
    /// Real transmission (V=0, Pcmax present) rather than a virtual report (V=1).
    pub real: bool,
}

#[derive(Debug, Clone)]
pub struct PhrEntity {
    cfg: PhrConfig,
    mu: u8,
    periodic: Timer,
    prohibit: Timer,
    triggered: bool,
    /// Path loss / backoff at the last PHR transmission, per cell index.
    last_pathloss: Vec<(u8, f32)>,
    last_backoff: Vec<(u8, f32)>,
}

impl PhrEntity {
    /// Created on (re)configuration, which triggers a PHR (5.4.6) unless it disables PHR.
    pub fn new(cfg: PhrConfig, mu: u8) -> Self {
        Self { cfg, mu, periodic: Timer::new(), prohibit: Timer::new(), triggered: true, last_pathloss: Vec::new(), last_backoff: Vec::new() }
    }

    pub fn triggered(&self) -> bool {
        self.triggered
    }

    /// SCell with configured uplink activated, or PSCell added: triggers a PHR.
    pub fn on_scell_activated(&mut self) {
        self.triggered = true;
    }

    /// Slot poll: periodic timer expiry and the path-loss / power-backoff change rule.
    pub fn poll(&mut self, now: u64, cells: &[PhrCell], power: &dyn PowerSource) {
        if self.periodic.fire(now) {
            self.triggered = true;
        }
        let prohibit_over = !self.prohibit.active(now);
        if prohibit_over {
            self.prohibit.fire(now);
            let thr = self.cfg.power_factor_change_db;
            for c in cells.iter().filter(|c| c.active) {
                let pl = power.pathloss_db(c.index);
                if let Some((_, last)) = self.last_pathloss.iter().find(|(i, _)| *i == c.index) {
                    if abs(pl - last) > thr {
                        self.triggered = true;
                    }
                }
                let bo = power.power_backoff_db(c.index);
                if let Some((_, last)) = self.last_backoff.iter().find(|(i, _)| *i == c.index) {
                    if abs(bo - last) > thr {
                        self.triggered = true;
                    }
                }
            }
        }
    }

    /// Called when a new-transmission UL grant is being assembled and this is the first UL
    /// resource since the PHR was triggered. Returns the PHR CE and restarts the timers.
    pub fn take_report(&mut self, now: u64, cells: &[PhrCell], power: &dyn PowerSource) -> Option<MacCe> {
        if !self.triggered {
            return None;
        }
        let entry = |c: &PhrCell, kind: PhType| -> PhrEntry {
            let ph = ph_index(power.power_headroom_db(c.index, kind));
            PhrEntry {
                p: power.power_backoff_db(c.index) > 0.0,
                v: !c.real,
                ph,
                pcmax: if c.real { Some(pcmax_index(power.pcmax_dbm(c.index))) } else { None },
            }
        };
        let pcell = cells.iter().find(|c| c.index == 0).copied().unwrap_or(PhrCell { index: 0, active: true, real: true });
        let ce = if self.cfg.multiple {
            let scells: Vec<&PhrCell> = cells.iter().filter(|c| c.index != 0 && c.active).collect();
            let mut ci = 0u32;
            for c in &scells {
                ci |= 1 << c.index;
            }
            let mut sorted = scells.clone();
            sorted.sort_by_key(|c| c.index);
            MacCe::MultiEntryPhr(MultiEntryPhr {
                four_octet: ci > 0xff,
                ci,
                type2_spcell: self.cfg.type2_other_cell.then(|| entry(&pcell, PhType::Type2)),
                type1_pcell: entry(&pcell, PhType::Type1),
                scells: sorted.into_iter().map(|c| entry(c, PhType::Type1)).collect(),
            })
        } else {
            MacCe::SingleEntryPhr { ph: ph_index(power.power_headroom_db(0, PhType::Type1)), pcmax: pcmax_index(power.pcmax_dbm(0)) }
        };
        if let Some(ms) = self.cfg.periodic_ms {
            self.periodic.start(now, ms_to_slots(ms, self.mu));
        }
        self.prohibit.start(now, ms_to_slots(self.cfg.prohibit_ms, self.mu));
        self.triggered = false;
        self.last_pathloss = cells.iter().filter(|c| c.active).map(|c| (c.index, power.pathloss_db(c.index))).collect();
        self.last_backoff = cells.iter().filter(|c| c.active).map(|c| (c.index, power.power_backoff_db(c.index))).collect();
        Some(ce)
    }
}

fn abs(x: f32) -> f32 {
    if x < 0.0 {
        -x
    } else {
        x
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::mock::MockPower;

    fn cfg(multiple: bool) -> PhrConfig {
        PhrConfig { periodic_ms: Some(20), prohibit_ms: 5, power_factor_change_db: 3.0, multiple, type2_other_cell: false }
    }
    const P: PhrCell = PhrCell { index: 0, active: true, real: true };

    #[test]
    fn configuration_triggers_then_single_entry_report() {
        let mut pw = MockPower::default();
        pw.set(0, 80.0, 10.4, 20.0, 0.0);
        let mut p = PhrEntity::new(cfg(false), 0);
        assert!(p.triggered());
        let ce = p.take_report(0, &[P], &pw).unwrap();
        assert_eq!(ce, MacCe::SingleEntryPhr { ph: ph_index(10.4), pcmax: pcmax_index(20.0) });
        assert!(!p.triggered());
        assert!(p.take_report(1, &[P], &pw).is_none());
    }

    #[test]
    fn periodic_and_pathloss_change_with_prohibit() {
        let mut pw = MockPower::default();
        pw.set(0, 80.0, 10.0, 20.0, 0.0);
        let mut p = PhrEntity::new(cfg(false), 0);
        p.take_report(0, &[P], &pw).unwrap();
        // path loss changes by 4 dB at slot 2 but phr-ProhibitTimer (5 ms) still runs
        pw.set(0, 84.0, 10.0, 20.0, 0.0);
        p.poll(2, &[P], &pw);
        assert!(!p.triggered());
        p.poll(5, &[P], &pw);
        assert!(p.triggered());
        p.take_report(5, &[P], &pw).unwrap();
        // 3 dB is not "more than" 3 dB
        pw.set(0, 87.0, 10.0, 20.0, 0.0);
        p.poll(11, &[P], &pw);
        assert!(!p.triggered());
        // periodic timer (20 ms from 5)
        p.poll(25, &[P], &pw);
        assert!(p.triggered());
    }

    #[test]
    fn backoff_change_and_scell_activation() {
        let mut pw = MockPower::default();
        pw.set(0, 80.0, 10.0, 20.0, 0.0);
        let mut p = PhrEntity::new(cfg(false), 0);
        p.take_report(0, &[P], &pw).unwrap();
        pw.set(0, 80.0, 10.0, 20.0, 4.0);
        p.poll(6, &[P], &pw);
        assert!(p.triggered());
        p.take_report(6, &[P], &pw).unwrap();
        p.on_scell_activated();
        assert!(p.triggered());
    }

    #[test]
    fn multiple_entry_report() {
        let mut pw = MockPower::default();
        pw.set(0, 80.0, 5.0, 23.0, 1.0);
        pw.set(2, 90.0, -3.0, 21.0, 0.0);
        let cells = [P, PhrCell { index: 2, active: true, real: true }, PhrCell { index: 9, active: true, real: false }];
        pw.set(9, 90.0, 7.0, 21.0, 0.0);
        let mut p = PhrEntity::new(PhrConfig { type2_other_cell: true, ..cfg(true) }, 0);
        match p.take_report(0, &cells, &pw).unwrap() {
            MacCe::MultiEntryPhr(m) => {
                assert!(m.four_octet);
                assert_eq!(m.ci, (1 << 2) | (1 << 9));
                assert!(m.type2_spcell.is_some());
                assert!(m.type1_pcell.p && m.type1_pcell.pcmax == Some(pcmax_index(23.0)));
                assert_eq!(m.scells.len(), 2);
                assert_eq!(m.scells[0].ph, ph_index(-3.0));
                assert!(m.scells[1].v && m.scells[1].pcmax.is_none());
            }
            x => panic!("{x:?}"),
        }
    }
}
