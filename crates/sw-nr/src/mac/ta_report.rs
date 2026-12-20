//! Timing Advance reporting (TS 38.321 V19.4.0 5.4.8) and the Differential Koffset update (5.18.24, TS 38.213 V19.5.0 4.2)
//! for a non-terrestrial network.
//!
//! RRC configures `offsetThresholdTA-r17` (TS 38.331 V19.4.0: ms0dot5 = 0.5 ms, ms1 = 1 ms, ... ms15) and `timingAdvanceSR-r17`.
//! A Timing Advance report (TAR) is triggered by an upper-layer indication, by the configuration of offsetThresholdTA when
//! nothing was reported to the serving cell yet, or when the current T_TA estimate differs from the last reported one by at
//! least the threshold. A triggered TAR goes out in the next MAC PDU that can hold the CE (2 octets + 1 octet subheader),
//! otherwise it triggers an SR when timingAdvanceSR is enabled; all triggered TARs are cancelled by a PDU that carries the CE.
//! The CE carries the least integer number of 15 kHz slots (1 ms) >= T_TA (6.1.3.56; the ATG symbol variant is not modelled).
//!
//! K_offset of a serving cell = K_cell,offset (cellSpecificKoffset) - K_UE,offset (Differential Koffset MAC CE), each 0 when not
//! provided (38.213 4.2).

#[allow(unused_imports)]
use crate::prelude::*;

use super::ce::MacCe;

/// Octets the Timing Advance Report MAC CE needs in a MAC PDU (subheader + payload).
pub const TA_REPORT_CE_OCTETS: usize = 3;
/// 14-bit field of the CE.
pub const TA_REPORT_MAX_SLOTS: u16 = (1 << 14) - 1;

/// `offsetThresholdTA-r17` enumeration index (0 = ms0dot5, k = k ms for 1..=15) to nanoseconds.
pub fn offset_threshold_ta_ns(index: u8) -> Option<u64> {
    match index {
        0 => Some(500_000),
        1..=15 => Some(u64::from(index) * 1_000_000),
        _ => None, // spare values
    }
}

/// T_TA (ns) to the 14-bit field: least integer number of 15 kHz slots (1 ms each) greater than or equal to T_TA.
pub fn ta_report_slots(t_ta_ns: u64) -> u16 {
    let slots = t_ta_ns.div_ceil(1_000_000);
    slots.min(u64::from(TA_REPORT_MAX_SLOTS)) as u16
}

/// Effective K_offset (slots) of 38.213 4.2: cellSpecificKoffset minus the Differential Koffset, each 0 when absent.
pub fn effective_koffset(cell_specific_koffset: Option<u16>, differential_koffset: Option<u8>) -> i32 {
    i32::from(cell_specific_koffset.unwrap_or(0)) - i32::from(differential_koffset.unwrap_or(0))
}

/// What the MAC entity does in this PDU opportunity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TarAction {
    None,
    /// Put this CE into the MAC PDU being assembled.
    Include(MacCe),
    /// No room (or no UL-SCH resource): trigger a Scheduling Request (timingAdvanceSR enabled).
    TriggerSr,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaReporting {
    /// offsetThresholdTA (ns) when configured.
    pub threshold_ns: Option<u64>,
    pub timing_advance_sr: bool,
    /// T_TA value (ns) of the last report sent to the current serving cell.
    pub last_reported_ns: Option<u64>,
    pub triggered: bool,
    /// Differential Koffset received from the serving cell (5.18.24), indicated to lower layers.
    pub differential_koffset: Option<u8>,
}

impl TaReporting {
    /// RRC configures offsetThresholdTA (index of the enumeration) and timingAdvanceSR; a report is triggered when nothing
    /// was reported to the current serving cell yet.
    pub fn configure(&mut self, offset_threshold_index: Option<u8>, timing_advance_sr: bool) {
        self.threshold_ns = offset_threshold_index.and_then(offset_threshold_ta_ns);
        self.timing_advance_sr = timing_advance_sr;
        if self.threshold_ns.is_some() && self.last_reported_ns.is_none() {
            self.triggered = true;
        }
    }

    /// Upper layers ask for a report.
    pub fn trigger(&mut self) {
        self.triggered = true;
    }

    /// MAC reset (5.12: "clear, if any, Differential Koffset", "cancel, if any, triggered Timing Advance Reporting
    /// procedure") for a new serving cell: nothing has been reported to it yet.
    pub fn new_serving_cell(&mut self) {
        self.triggered = false;
        self.last_reported_ns = None;
        self.differential_koffset = None;
    }

    /// The UE's current T_TA estimate changed: trigger when it moved by at least offsetThresholdTA from the last report.
    pub fn on_estimate(&mut self, t_ta_ns: u64) {
        if let (Some(th), Some(last)) = (self.threshold_ns, self.last_reported_ns) {
            if t_ta_ns.abs_diff(last) >= th {
                self.triggered = true;
            }
        }
    }

    /// One MAC PDU assembly: `room` = octets left for the CE after LCP (None = no UL-SCH resource available).
    pub fn on_pdu(&mut self, room: Option<usize>, t_ta_ns: u64) -> TarAction {
        if !self.triggered {
            return TarAction::None;
        }
        match room {
            Some(r) if r >= TA_REPORT_CE_OCTETS => TarAction::Include(MacCe::TimingAdvanceReport { ta_slots: ta_report_slots(t_ta_ns) }),
            _ if self.timing_advance_sr => TarAction::TriggerSr,
            _ => TarAction::None,
        }
    }

    /// The PDU carrying the CE was transmitted: all triggered TARs are cancelled.
    pub fn on_report_sent(&mut self, t_ta_ns: u64) {
        self.triggered = false;
        self.last_reported_ns = Some(t_ta_ns);
    }

    /// A Differential Koffset MAC CE arrived on the serving cell (5.18.24).
    pub fn on_differential_koffset(&mut self, ce: &MacCe) {
        if let MacCe::DifferentialKoffset { koffset } = ce {
            self.differential_koffset = Some(*koffset);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    #[test]
    fn threshold_enumeration_and_slot_rounding() {
        assert_eq!(offset_threshold_ta_ns(0), Some(MS / 2));
        assert_eq!(offset_threshold_ta_ns(1), Some(MS));
        assert_eq!(offset_threshold_ta_ns(15), Some(15 * MS));
        assert_eq!(offset_threshold_ta_ns(16), None);
        // GEO-S1 UE-gNB RTT 246.628 ms (docs/ntn.md 16.4) -> 247 slots of 1 ms; exact multiples are not rounded up
        assert_eq!(ta_report_slots(246_628_000), 247);
        assert_eq!(ta_report_slots(246 * MS), 246);
        assert_eq!(ta_report_slots(1), 1);
        assert_eq!(ta_report_slots(u64::MAX / 2), TA_REPORT_MAX_SLOTS);
    }

    #[test]
    fn configuration_triggers_once_then_threshold_crossings_trigger() {
        let mut t = TaReporting::default();
        t.configure(Some(2), false); // ms2
        assert!(t.triggered, "first configuration with nothing reported triggers");
        let a = t.on_pdu(Some(10), 246_628_000);
        assert_eq!(a, TarAction::Include(MacCe::TimingAdvanceReport { ta_slots: 247 }));
        t.on_report_sent(246_628_000);
        assert!(!t.triggered);
        t.on_estimate(246_628_000 + 2 * MS - 1);
        assert!(!t.triggered, "below offsetThresholdTA");
        t.on_estimate(246_628_000 + 2 * MS);
        assert!(t.triggered, "equal to the threshold triggers");
        // reconfiguration after a report does not trigger by itself
        let mut u = TaReporting { last_reported_ns: Some(0), ..Default::default() };
        u.configure(Some(1), false);
        assert!(!u.triggered);
    }

    #[test]
    fn no_room_triggers_sr_only_when_timing_advance_sr_is_enabled() {
        let mut t = TaReporting::default();
        t.trigger();
        assert_eq!(t.on_pdu(Some(2), 5 * MS), TarAction::None, "CE + subheader need 3 octets");
        assert_eq!(t.on_pdu(None, 5 * MS), TarAction::None);
        t.configure(None, true);
        assert_eq!(t.on_pdu(Some(2), 5 * MS), TarAction::TriggerSr);
        assert!(t.triggered, "still pending until a PDU carries the CE");
    }

    #[test]
    fn differential_koffset_is_subtracted_from_the_cell_specific_koffset() {
        let mut t = TaReporting::default();
        assert_eq!(effective_koffset(Some(248), t.differential_koffset), 248);
        t.on_differential_koffset(&MacCe::DifferentialKoffset { koffset: 5 });
        assert_eq!(effective_koffset(Some(248), t.differential_koffset), 243);
        assert_eq!(effective_koffset(None, None), 0);
        t.new_serving_cell();
        assert_eq!(t.differential_koffset, None);
    }
}
