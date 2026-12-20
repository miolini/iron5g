//! TCI states and the quasi co-location assumption for PDSCH reception (PHY-055): TS 38.214 V19.5.0 5.1.5,
//! TS 38.321 V19.4.0 6.1.3.14 / 6.1.3.15 (activation MAC CEs), TS 38.331 V19.4.0 (TCI-State, timeDurationForQCL).
//!
//! * A TCI state relates the PDSCH / PDCCH DM-RS to one or two downlink reference signals with a QCL type each
//!   (typeA {Doppler shift, Doppler spread, average delay, delay spread}, typeB {Doppler shift, Doppler spread},
//!   typeC {Doppler shift, average delay}, typeD {spatial Rx parameter}); with two reference signals the types differ.
//! * The TCI States Activation/Deactivation MAC CE activates up to 8 states; the n-th state with T_i = 1 is codepoint
//!   n - 1 of the DCI field 'Transmission Configuration Indication'. The mapping applies from the first slot after
//!   slot `n + 3 N_slot^subframe,mu` (n = slot of the PUCCH with the HARQ-ACK of the PDSCH that carried the command;
//!   the K_mac term is zero outside NTN).
//! * Which QCL a PDSCH has ([`TciEntity::pdsch_qcl`]):
//!   1. TCI states configured but no activation command yet: the SS/PBCH block of the initial access (typeA and,
//!      when applicable, typeD).
//!   2. offset between the DCI and the PDSCH below timeDurationForQCL while some configured state has typeD: the QCL
//!      of the CORESET with the lowest controlResourceSetId monitored in the latest slot.
//!   3. else, TCI field present (tci-PresentInDCI): the activated state of that codepoint.
//!   4. else: the TCI state or QCL assumption of the CORESET that carried the PDCCH.
//!
//! Unified TCI (dl-OrJointTCI-StateList), two TCI states per codepoint, multi-TRP / CORESET pools, cross-carrier
//! scheduling and the per-RS-kind restrictions on which QCL combinations a TCI state may hold are outside this module.

use alloc::collections::BTreeMap;

/// States the TCI States Activation MAC CE can activate at a time (TS 38.321 6.1.3.14).
pub const MAX_ACTIVATED: usize = 8;
/// TCI-StateId range 0..127 (TS 38.331 maxNrofTCI-States = 128).
pub const MAX_TCI_STATES: usize = 128;
/// timeDurationForQCL capability values in OFDM symbols (TS 38.331 UE capability: scs-60kHz {s7, s14, s28},
/// scs-120kHz {s14, s28}).
pub const TIME_DURATION_FOR_QCL_60KHZ: [u32; 3] = [7, 14, 28];
pub const TIME_DURATION_FOR_QCL_120KHZ: [u32; 2] = [14, 28];
/// Subframes between the HARQ-ACK of the activation command and the first slot the new mapping applies after.
pub const ACTIVATION_DELAY_SUBFRAMES: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QclType {
    A,
    B,
    C,
    D,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefSignal {
    Ssb(u8),
    CsiRs(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QclInfo {
    pub rs: RefSignal,
    pub ty: QclType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TciState {
    pub id: u8,
    pub qcl1: QclInfo,
    pub qcl2: Option<QclInfo>,
}

impl TciState {
    pub fn has_type_d(&self) -> bool {
        self.qcl1.ty == QclType::D || self.qcl2.is_some_and(|q| q.ty == QclType::D)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TciError {
    /// TCI-StateId above 127 or used twice.
    BadId(u8),
    /// Both QCL-Info of a state have the same qcl-Type (5.1.5: "the QCL types shall not be the same").
    SameQclType(u8),
    /// The activation bitmap has more than 8 states set.
    TooManyActivated(usize),
    /// A DCI codepoint with no activated state, or a CORESET indication naming a state that is not configured.
    NotConfigured(u8),
}

/// The QCL assumption of one PDSCH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qcl {
    /// The SS/PBCH block of the initial access (typeA and, when applicable, typeD).
    InitialAccessSsb(u8),
    /// A TCI state: indicated by the DCI, or the one of a CORESET.
    State(TciState),
}

/// How the PDSCH was scheduled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdschScheduling {
    /// Slot of the PDSCH (for which activation applies).
    pub slot: u64,
    /// 'Transmission Configuration Indication' value when the field is present in the DCI.
    pub tci_field: Option<u8>,
    /// Symbols between the end of the PDCCH and the start of the PDSCH.
    pub offset_symbols: u32,
    /// CORESET that carried the PDCCH.
    pub coreset: u8,
    /// Lowest controlResourceSetId among the CORESETs monitored in the latest slot.
    pub lowest_coreset: u8,
}

#[derive(Debug, Clone)]
pub struct TciEntity {
    states: BTreeMap<u8, TciState>,
    /// SS/PBCH block index of the initial access.
    ssb: u8,
    /// timeDurationForQCL in symbols (`None`: not applicable, e.g. FR1 without typeD).
    time_duration_for_qcl: Option<u32>,
    /// Activated states in codepoint order.
    active: Vec<u8>,
    /// An activation command not yet applied: (first slot it applies in, states).
    pending: Option<(u64, Vec<u8>)>,
    /// TCI state per CORESET (TCI State Indication for UE-specific PDCCH MAC CE), with its pending change.
    coreset: BTreeMap<u8, u8>,
    coreset_pending: Vec<(u64, u8, u8)>,
    mu: u8,
}

impl TciEntity {
    /// `states`: tci-StatesToAddModList of PDSCH-Config; `ssb`: the block of the initial access; `mu`: numerology of the
    /// PUCCH (activation timing); `time_duration_for_qcl`: the reported capability in symbols when applicable.
    pub fn new(states: &[TciState], ssb: u8, mu: u8, time_duration_for_qcl: Option<u32>) -> Result<Self, TciError> {
        let mut m = BTreeMap::new();
        for s in states {
            if usize::from(s.id) >= MAX_TCI_STATES || m.insert(s.id, *s).is_some() {
                return Err(TciError::BadId(s.id));
            }
            if s.qcl2.is_some_and(|q| q.ty == s.qcl1.ty) {
                return Err(TciError::SameQclType(s.id));
            }
        }
        Ok(Self { states: m, ssb, time_duration_for_qcl, active: Vec::new(), pending: None, coreset: BTreeMap::new(), coreset_pending: Vec::new(), mu })
    }

    fn apply_slot(&self, harq_ack_slot: u64) -> u64 {
        harq_ack_slot + (ACTIVATION_DELAY_SUBFRAMES << self.mu) + 1
    }

    /// TCI States Activation/Deactivation for UE-specific PDSCH MAC CE (`MacCe::TciStatesPdsch`): `bitmap[k]` bit `j`
    /// is T_(8k + j). T_i of a state that is not configured is ignored. `harq_ack_slot`: slot n of the PUCCH with the
    /// HARQ-ACK for the PDSCH that carried the command. Returns the first slot the mapping applies in.
    pub fn on_activation_ce(&mut self, harq_ack_slot: u64, bitmap: &[u8]) -> Result<u64, TciError> {
        let ids: Vec<u8> = (0..(bitmap.len() * 8).min(MAX_TCI_STATES)).filter(|i| bitmap[i / 8] >> (i % 8) & 1 == 1).map(|i| i as u8).filter(|i| self.states.contains_key(i)).collect();
        if ids.len() > MAX_ACTIVATED {
            return Err(TciError::TooManyActivated(ids.len()));
        }
        let at = self.apply_slot(harq_ack_slot);
        self.pending = Some((at, ids));
        Ok(at)
    }

    /// TCI State Indication for UE-specific PDCCH MAC CE (`MacCe::TciStatePdcch`): the TCI state of a CORESET, applied
    /// with the same delay.
    pub fn on_coreset_ce(&mut self, harq_ack_slot: u64, coreset: u8, tci_state: u8) -> Result<u64, TciError> {
        if !self.states.contains_key(&tci_state) {
            return Err(TciError::NotConfigured(tci_state));
        }
        let at = self.apply_slot(harq_ack_slot);
        self.coreset_pending.push((at, coreset, tci_state));
        Ok(at)
    }

    fn settle(&mut self, slot: u64) {
        if self.pending.as_ref().is_some_and(|(at, _)| slot >= *at) {
            self.active = self.pending.take().unwrap().1;
        }
        let (due, rest): (Vec<_>, Vec<_>) = core::mem::take(&mut self.coreset_pending).into_iter().partition(|(at, _, _)| slot >= *at);
        self.coreset_pending = rest;
        for (_, c, s) in due {
            self.coreset.insert(c, s);
        }
    }

    /// Activated states in codepoint order as of `slot`.
    pub fn activated(&mut self, slot: u64) -> &[u8] {
        self.settle(slot);
        &self.active
    }

    fn coreset_qcl(&self, coreset: u8) -> Qcl {
        // a CORESET without an indicated TCI state keeps the SS/PBCH block of the initial access (TS 38.213 10.1)
        self.coreset.get(&coreset).and_then(|s| self.states.get(s)).map_or(Qcl::InitialAccessSsb(self.ssb), |s| Qcl::State(*s))
    }

    /// The QCL assumption for the DM-RS ports of a PDSCH (rules 1 to 4 of the module text).
    pub fn pdsch_qcl(&mut self, p: &PdschScheduling) -> Result<Qcl, TciError> {
        self.settle(p.slot);
        if self.states.is_empty() {
            return Ok(Qcl::InitialAccessSsb(self.ssb));
        }
        let below = self.time_duration_for_qcl.is_some_and(|t| p.offset_symbols < t) && self.states.values().any(TciState::has_type_d);
        if below {
            return Ok(self.coreset_qcl(p.lowest_coreset));
        }
        match p.tci_field {
            Some(_) if self.active.is_empty() => Ok(Qcl::InitialAccessSsb(self.ssb)),
            Some(cp) => {
                let id = *self.active.get(usize::from(cp)).ok_or(TciError::NotConfigured(cp))?;
                Ok(Qcl::State(self.states[&id]))
            }
            None => Ok(self.coreset_qcl(p.coreset)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::ce::{MacCe, MacDir};
    use crate::mac::pdu::{build_pdu, parse_pdu, SubPdu};

    fn st(id: u8, rs: RefSignal, d: bool) -> TciState {
        TciState { id, qcl1: QclInfo { rs, ty: QclType::A }, qcl2: d.then_some(QclInfo { rs, ty: QclType::D }) }
    }

    fn sched(slot: u64, tci: Option<u8>, offset: u32, coreset: u8) -> PdschScheduling {
        PdschScheduling { slot, tci_field: tci, offset_symbols: offset, coreset, lowest_coreset: 0 }
    }

    #[test]
    fn configuration_rules() {
        let a = st(3, RefSignal::CsiRs(1), true);
        assert!(TciEntity::new(&[a, st(4, RefSignal::Ssb(0), false)], 0, 1, None).is_ok());
        assert_eq!(TciEntity::new(&[a, a], 0, 1, None).err(), Some(TciError::BadId(3)));
        assert_eq!(TciEntity::new(&[st(128, RefSignal::Ssb(0), false)], 0, 1, None).err(), Some(TciError::BadId(128)));
        let same = TciState { id: 1, qcl1: QclInfo { rs: RefSignal::CsiRs(1), ty: QclType::A }, qcl2: Some(QclInfo { rs: RefSignal::CsiRs(2), ty: QclType::A }) };
        assert_eq!(TciEntity::new(&[same], 0, 1, None).err(), Some(TciError::SameQclType(1)));
        assert!(a.has_type_d() && !st(4, RefSignal::Ssb(0), false).has_type_d());
    }

    /// FR1-like cell (no typeD, no threshold): before the activation command the SS/PBCH block of the initial access;
    /// the command applies from the first slot after n + 3 subframes (6 slots at 30 kHz); codepoints follow the order of
    /// the set bits; without the TCI field the CORESET's state applies.
    #[test]
    fn activation_timing_and_codepoints() {
        let states: Vec<TciState> = [2u8, 5, 9, 17].iter().map(|i| st(*i, RefSignal::CsiRs(*i), false)).collect();
        let mut e = TciEntity::new(&states, 3, 1, None).unwrap();
        assert_eq!(e.pdsch_qcl(&sched(10, Some(0), 0, 1)).unwrap(), Qcl::InitialAccessSsb(3));
        // T5, T9, T17 and T40 (not configured: ignored) -> codepoints 0, 1, 2
        let mut bitmap = vec![0u8; 6];
        for i in [5usize, 9, 17, 40] {
            bitmap[i / 8] |= 1 << (i % 8);
        }
        assert_eq!(e.on_activation_ce(100, &bitmap).unwrap(), 107);
        assert_eq!(e.pdsch_qcl(&sched(106, Some(1), 0, 1)).unwrap(), Qcl::InitialAccessSsb(3), "not yet applied in slot n + 6");
        assert_eq!(e.activated(107), &[5, 9, 17]);
        assert_eq!(e.pdsch_qcl(&sched(107, Some(1), 0, 1)).unwrap(), Qcl::State(states[2]));
        assert_eq!(e.pdsch_qcl(&sched(108, Some(2), 0, 1)).unwrap(), Qcl::State(states[3]));
        assert_eq!(e.pdsch_qcl(&sched(108, Some(3), 0, 1)), Err(TciError::NotConfigured(3)), "codepoint without a state");
        // DCI without the field: the CORESET's QCL (none indicated yet: the initial access block), then its TCI state
        assert_eq!(e.pdsch_qcl(&sched(109, None, 0, 1)).unwrap(), Qcl::InitialAccessSsb(3));
        assert_eq!(e.on_coreset_ce(110, 1, 2).unwrap(), 117);
        assert_eq!(e.pdsch_qcl(&sched(116, None, 0, 1)).unwrap(), Qcl::InitialAccessSsb(3));
        assert_eq!(e.pdsch_qcl(&sched(117, None, 0, 1)).unwrap(), Qcl::State(states[0]));
        assert_eq!(e.on_coreset_ce(120, 1, 7), Err(TciError::NotConfigured(7)));
        // more than eight activated states are refused and change nothing
        let many: Vec<TciState> = (0..12).map(|i| st(i, RefSignal::CsiRs(i), false)).collect();
        let mut m = TciEntity::new(&many, 0, 1, None).unwrap();
        assert_eq!(m.on_activation_ce(0, &[0xff, 0x01]), Err(TciError::TooManyActivated(9)));
        assert_eq!(m.on_activation_ce(0, &[0xff]).unwrap(), 7);
        assert_eq!(m.activated(7).len(), 8);
        // mu = 3 (120 kHz): 24 slots
        let mut f = TciEntity::new(&many, 0, 3, Some(28)).unwrap();
        assert_eq!(f.on_activation_ce(1000, &[0x03]).unwrap(), 1025);
    }

    /// FR2-like cell (typeD configured, timeDurationForQCL 28 symbols): a PDSCH closer than the threshold takes the QCL
    /// of the lowest CORESET of the latest slot whatever the DCI says; at or beyond the threshold the DCI decides.
    #[test]
    fn scheduling_offset_below_time_duration_for_qcl_uses_the_default_beam() {
        let states = [st(0, RefSignal::CsiRs(10), true), st(1, RefSignal::CsiRs(11), true), st(2, RefSignal::CsiRs(12), true)];
        let mut e = TciEntity::new(&states, 0, 3, Some(28)).unwrap();
        e.on_activation_ce(0, &[0b0000_0110]).unwrap();
        e.on_coreset_ce(0, 0, 0).unwrap();
        let s = PdschScheduling { slot: 100, tci_field: Some(1), offset_symbols: 27, coreset: 2, lowest_coreset: 0 };
        assert_eq!(e.pdsch_qcl(&s).unwrap(), Qcl::State(states[0]), "below the threshold: CORESET 0's beam");
        assert_eq!(e.pdsch_qcl(&PdschScheduling { offset_symbols: 28, ..s }).unwrap(), Qcl::State(states[2]), "at the threshold: codepoint 1 = T2");
        assert_eq!(e.pdsch_qcl(&PdschScheduling { offset_symbols: 28, tci_field: None, ..s }).unwrap(), Qcl::InitialAccessSsb(0), "no field: CORESET 2, which has no TCI state");
        // without any typeD state the threshold does not apply
        let plain = [st(0, RefSignal::CsiRs(10), false), st(1, RefSignal::CsiRs(11), false)];
        let mut p = TciEntity::new(&plain, 0, 3, Some(28)).unwrap();
        p.on_activation_ce(0, &[0b11]).unwrap();
        assert_eq!(p.pdsch_qcl(&PdschScheduling { slot: 100, tci_field: Some(1), offset_symbols: 0, coreset: 0, lowest_coreset: 0 }).unwrap(), Qcl::State(plain[1]));
        assert_eq!(TIME_DURATION_FOR_QCL_60KHZ, [7, 14, 28]);
        assert_eq!(TIME_DURATION_FOR_QCL_120KHZ, [14, 28]);
    }

    /// The two MAC CEs as they come out of a MAC PDU (LCID 53 / 52, TS 38.321 6.1.3.14 / 6.1.3.15) drive the entity.
    #[test]
    fn mac_ces_from_a_pdu_drive_the_entity() {
        let states: Vec<TciState> = (0..16).map(|i| st(i, RefSignal::CsiRs(i), false)).collect();
        let mut e = TciEntity::new(&states, 0, 1, None).unwrap();
        let tb = build_pdu(MacDir::Dl, &[SubPdu::Ce(MacCe::TciStatesPdsch { cell: 0, bwp: 0, bitmap: vec![0b1000_0001, 0b0000_0010] }), SubPdu::Ce(MacCe::TciStatePdcch { cell: 0, coreset: 1, tci_state: 7 })], 16).unwrap();
        for sub in parse_pdu(MacDir::Dl, &tb).unwrap() {
            match sub {
                SubPdu::Ce(MacCe::TciStatesPdsch { bitmap, .. }) => {
                    e.on_activation_ce(50, &bitmap).unwrap();
                }
                SubPdu::Ce(MacCe::TciStatePdcch { coreset, tci_state, .. }) => {
                    e.on_coreset_ce(50, coreset, tci_state).unwrap();
                }
                _ => {}
            }
        }
        assert_eq!(e.activated(57), &[0, 7, 9]);
        assert_eq!(e.pdsch_qcl(&sched(60, None, 0, 1)).unwrap(), Qcl::State(states[7]));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
