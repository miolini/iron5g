//! Bandwidth part operation (PHY-005): TS 38.321 V19.4.0 5.15.1, TS 38.213 V19.5.0 clause 12, TS 38.212 V19.4.0
//! 7.3.1.1.2 (Bandwidth part indicator), TS 38.133 V19.6.0 8.6.2 (BWP switch delay).
//!
//! * Up to four configured BWPs per direction on a serving cell besides the initial one (BWP-Id 0); one DL and one UL
//!   BWP active at a time. `locationAndBandwidth` is a resource indication value with `N_BWP^size = 275` (TS 38.213
//!   clause 12, TS 38.214 5.1.2.2.2): [`location_and_bandwidth`].
//! * Switching: by RRC (firstActiveDownlinkBWP-Id / firstActiveUplinkBWP-Id: active without a PDCCH), by the PDCCH
//!   bandwidth part indicator, by `bwp-InactivityTimer` (back to the default DL BWP, else the initial one), and by the
//!   MAC entity at random access (no PRACH occasions on the active UL BWP: both directions to the initial BWP; else
//!   the DL BWP follows the UL BWP-Id). In unpaired spectrum a DL BWP is paired with the UL BWP of the same id and
//!   switching is common.
//! * A PDCCH for BWP switching during an ongoing random access: this implementation ignores it (allowed, "up to UE
//!   implementation") unless it is the C-RNTI PDCCH that completes the procedure; an RRC switch during random access
//!   stops the procedure and asks for a new one after the switch.
//!
//! Dormant BWPs, RedCap initial BWPs, SCells, consistent LBT failure and configured grants are outside this module.
//! The tables are checked against the specification text by `tools/ref/check_bwp_tables.py`.

#[allow(unused_imports)]
use crate::prelude::*;

use super::timer::{ms_to_slots, Timer};

/// `N_BWP^size` used to interpret `locationAndBandwidth` as a RIV (TS 38.213 clause 12).
pub const RIV_N_SIZE: u32 = 275;
/// Configured BWPs per direction besides the initial BWP (TS 38.213 clause 12: "at most four").
pub const MAX_CONFIGURED_BWPS: usize = 4;
/// BWP switch delay T_BWPswitchDelay in slots, index mu = 0..3: (type 1, type 2) (TS 38.133 Table 8.6.2-1).
pub const BWP_SWITCH_DELAY_SLOTS: [(u32, u32); 4] = [(1, 3), (2, 5), (3, 9), (6, 18)];

/// (RB_start, L_RBs) of a `locationAndBandwidth` value: RIV with N = 275 (TS 38.214 5.1.2.2.2: `RIV = N (L - 1) +
/// RB_start` if `L - 1 <= floor(N / 2)`, else `N (N - L + 1) + (N - 1 - RB_start)`). `None` for a value no (start,
/// length) with `start + L <= 275` produces.
pub fn location_and_bandwidth(riv: u32) -> Option<(u16, u16)> {
    let n = RIV_N_SIZE;
    let (a, b) = (riv / n, riv % n);
    // first form: L - 1 = a, start = b; second form: L - 1 = n - a, start = n - 1 - b
    let (l, start) = if a + b < n { (a + 1, b) } else { (n - a + 1, n - 1 - b) };
    (l >= 1 && l <= n && start + l <= n && riv_of(start, l) == Some(riv)).then_some((start as u16, l as u16))
}

/// `locationAndBandwidth` of (RB_start, L_RBs).
pub fn riv_of(start: u32, l: u32) -> Option<u32> {
    let n = RIV_N_SIZE;
    if l == 0 || start + l > n {
        return None;
    }
    Some(if l - 1 <= n / 2 { n * (l - 1) + start } else { n * (n - l + 1) + (n - 1 - start) })
}

/// Width in bits of the DCI Bandwidth part indicator for `n_rrc` BWPs configured by higher layers besides the initial
/// one (TS 38.212 7.3.1.1.2): `ceil(log2(n_BWP))`, `n_BWP = n_rrc + 1` if `n_rrc <= 3`, else `n_rrc`.
pub fn indicator_bits(n_rrc: usize) -> u8 {
    let n = if n_rrc <= 3 { n_rrc + 1 } else { n_rrc };
    match n {
        0 | 1 => 0,
        2 => 1,
        _ => 2,
    }
}

/// BWP-Id a Bandwidth part indicator value selects: the BWP-Id itself for up to three configured BWPs ("equivalent to
/// the ascending order of the higher layer parameter BWP-Id"), Table 7.3.1.1.2-1 (00 -> 1 .. 11 -> 4) for four.
pub fn indicated_bwp_id(n_rrc: usize, value: u8) -> Option<u8> {
    if value >= 1 << indicator_bits(n_rrc) {
        return None;
    }
    if n_rrc <= 3 {
        (usize::from(value) <= n_rrc).then_some(value)
    } else {
        Some(value + 1)
    }
}

/// T_BWPswitchDelay in slots (TS 38.133 Table 8.6.2-1); with a change of SCS the smaller SCS decides (NOTE 2), so the
/// caller passes the smaller mu. `type2`: the UE capability of the slower switch.
pub fn switch_delay_slots(mu: u8, type2: bool) -> Option<u32> {
    BWP_SWITCH_DELAY_SLOTS.get(usize::from(mu)).map(|d| if type2 { d.1 } else { d.0 })
}

/// One bandwidth part of a direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Bwp {
    /// BWP-Id: 0 = the initial BWP, 1..=4 configured.
    pub id: u8,
    pub start_rb: u16,
    pub size_rb: u16,
    pub mu: u8,
    /// UL only: PRACH occasions are configured on this BWP (rach-ConfigCommon present).
    pub prach: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct BwpConfig {
    /// DL and UL BWPs including the initial one (id 0).
    pub dl: Vec<Bwp>,
    pub ul: Vec<Bwp>,
    pub first_active_dl: Option<u8>,
    pub first_active_ul: Option<u8>,
    /// defaultDownlinkBWP-Id.
    pub default_dl: Option<u8>,
    /// bwp-InactivityTimer in ms (`None` = not configured).
    pub inactivity_ms: Option<u32>,
    /// Unpaired spectrum (TDD): DL and UL BWPs of one id are a pair and switch together.
    pub unpaired: bool,
    /// UE capability: BWP switch delay type 2 (TS 38.133 8.6.2).
    pub delay_type2: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BwpError {
    /// No initial BWP (id 0) in a direction, an id above 4, a duplicate id or more than four configured BWPs.
    BadSet,
    /// An id that is not in the configured set.
    Unknown(u8),
    /// Unpaired spectrum needs the same ids in both directions.
    Unpaired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchCause {
    Rrc,
    Pdcch,
    InactivityTimer,
    RandomAccess,
}

/// A BWP switch the MAC entity performed: the new active BWPs and the slot from which the UE can use them
/// (`now + T_BWPswitchDelay`; an RRC switch has its own RRC procedure delay and gives `now`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switched {
    pub dl: u8,
    pub ul: u8,
    pub cause: SwitchCause,
    pub usable_from: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdcchOutcome {
    Switched(Switched),
    /// The indicated BWP is the active one.
    NoChange,
    /// Random access is ongoing: the PDCCH for BWP switching is ignored and the procedure continues.
    IgnoredDuringRandomAccess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RrcOutcome {
    Switched(Switched),
    NoChange,
    /// Random access was ongoing: stopped; initiate a new one on the new BWP (5.15.1).
    SwitchedRestartRandomAccess(Switched),
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct BwpEntity {
    cfg: BwpConfig,
    active_dl: u8,
    active_ul: u8,
    timer: Timer,
    ra_ongoing: bool,
    /// Switches performed, by cause (RRC, PDCCH, timer, random access).
    pub switches: [u32; 4],
}

fn check_set(v: &[Bwp]) -> Result<(), BwpError> {
    let ok = v.iter().any(|b| b.id == 0)
        && v.iter().all(|b| b.id <= 4 && b.size_rb >= 1 && u32::from(b.start_rb) + u32::from(b.size_rb) <= RIV_N_SIZE)
        && v.iter().filter(|b| b.id != 0).count() <= MAX_CONFIGURED_BWPS
        && v.iter().all(|b| v.iter().filter(|o| o.id == b.id).count() == 1);
    if ok { Ok(()) } else { Err(BwpError::BadSet) }
}

impl BwpEntity {
    /// RRC configuration: the first active BWPs are active at once (no PDCCH needed); without them the initial BWPs.
    pub fn new(cfg: BwpConfig) -> Result<Self, BwpError> {
        check_set(&cfg.dl)?;
        check_set(&cfg.ul)?;
        let has = |v: &[Bwp], id: u8| v.iter().any(|b| b.id == id);
        for id in [cfg.first_active_dl, cfg.default_dl].into_iter().flatten() {
            if !has(&cfg.dl, id) {
                return Err(BwpError::Unknown(id));
            }
        }
        if let Some(id) = cfg.first_active_ul {
            if !has(&cfg.ul, id) {
                return Err(BwpError::Unknown(id));
            }
        }
        let (dl, ul) = (cfg.first_active_dl.unwrap_or(0), cfg.first_active_ul.unwrap_or(0));
        if cfg.unpaired && (dl != ul || cfg.dl.iter().any(|b| !has(&cfg.ul, b.id)) || cfg.ul.iter().any(|b| !has(&cfg.dl, b.id))) {
            return Err(BwpError::Unpaired);
        }
        Ok(Self { cfg, active_dl: dl, active_ul: ul, timer: Timer::new(), ra_ongoing: false, switches: [0; 4] })
    }

    pub fn active_dl(&self) -> Bwp {
        *self.cfg.dl.iter().find(|b| b.id == self.active_dl).expect("active DL BWP is configured")
    }

    pub fn active_ul(&self) -> Bwp {
        *self.cfg.ul.iter().find(|b| b.id == self.active_ul).expect("active UL BWP is configured")
    }

    pub fn timer_running(&self) -> bool {
        self.timer.running()
    }

    /// BWPs configured besides the initial one, per direction (what sizes the DCI indicator).
    pub fn n_rrc(&self, uplink: bool) -> usize {
        if uplink { &self.cfg.ul } else { &self.cfg.dl }.iter().filter(|b| b.id != 0).count()
    }

    /// The BWP the inactivity timer falls back to: defaultDownlinkBWP-Id, else the initial DL BWP.
    fn fallback_dl(&self) -> u8 {
        self.cfg.default_dl.unwrap_or(0)
    }

    fn delay(&self, from_mu: u8, to_mu: u8) -> u64 {
        u64::from(switch_delay_slots(from_mu.min(to_mu), self.cfg.delay_type2).unwrap_or(0))
    }

    fn switch(&mut self, now: u64, dl: u8, ul: u8, cause: SwitchCause) -> Switched {
        let (old_dl, old_ul) = (self.active_dl().mu, self.active_ul().mu);
        self.active_dl = dl;
        self.active_ul = ul;
        let delay = if cause == SwitchCause::Rrc { 0 } else { self.delay(old_dl, self.active_dl().mu).max(self.delay(old_ul, self.active_ul().mu)) };
        self.switches[cause as usize] += 1;
        // 5.15.1: on a PDCCH switch of the DL BWP to one that is not the default / initial BWP the timer (re)starts;
        // on any other BWP it does not run
        if self.cfg.inactivity_ms.is_some() && dl != self.fallback_dl() && cause == SwitchCause::Pdcch {
            self.start_timer(now);
        } else if dl == self.fallback_dl() || cause != SwitchCause::Pdcch {
            self.timer.stop();
        }
        Switched { dl, ul, cause, usable_from: now + delay }
    }

    fn start_timer(&mut self, now: u64) {
        if let Some(ms) = self.cfg.inactivity_ms {
            let mu = self.active_dl().mu;
            self.timer.start(now, ms_to_slots(ms, mu));
        }
    }

    /// RRC (re-)configuration of firstActiveDownlinkBWP-Id / firstActiveUplinkBWP-Id.
    pub fn on_rrc_switch(&mut self, now: u64, dl: Option<u8>, ul: Option<u8>) -> Result<RrcOutcome, BwpError> {
        let (mut d, mut u) = (dl.unwrap_or(self.active_dl), ul.unwrap_or(self.active_ul));
        if self.cfg.unpaired {
            // one id for the pair: whichever was given
            let id = dl.or(ul).unwrap_or(self.active_dl);
            (d, u) = (id, id);
        }
        if !self.cfg.dl.iter().any(|b| b.id == d) {
            return Err(BwpError::Unknown(d));
        }
        if !self.cfg.ul.iter().any(|b| b.id == u) {
            return Err(BwpError::Unknown(u));
        }
        if (d, u) == (self.active_dl, self.active_ul) {
            return Ok(RrcOutcome::NoChange);
        }
        let s = self.switch(now, d, u, SwitchCause::Rrc);
        if self.ra_ongoing {
            self.ra_ongoing = false;
            return Ok(RrcOutcome::SwitchedRestartRandomAccess(s));
        }
        Ok(RrcOutcome::Switched(s))
    }

    /// A PDCCH whose Bandwidth part indicator `value` is for the DL (DCI 1_1 / 1_2) or the UL (DCI 0_1 / 0_2).
    /// `completes_ra`: it is the PDCCH addressed to the C-RNTI that successfully completes the ongoing random access.
    pub fn on_pdcch_indicator(&mut self, now: u64, uplink: bool, value: u8, completes_ra: bool) -> Result<PdcchOutcome, BwpError> {
        let id = indicated_bwp_id(self.n_rrc(uplink), value).ok_or(BwpError::Unknown(value))?;
        let set = if uplink { &self.cfg.ul } else { &self.cfg.dl };
        if !set.iter().any(|b| b.id == id) {
            return Err(BwpError::Unknown(id));
        }
        if self.ra_ongoing && !completes_ra {
            return Ok(PdcchOutcome::IgnoredDuringRandomAccess);
        }
        if completes_ra {
            self.ra_ongoing = false;
        }
        let (d, u) = if self.cfg.unpaired { (id, id) } else if uplink { (self.active_dl, id) } else { (id, self.active_ul) };
        if (d, u) == (self.active_dl, self.active_ul) {
            self.on_pdcch_scheduling(now);
            return Ok(PdcchOutcome::NoChange);
        }
        Ok(PdcchOutcome::Switched(self.switch(now, d, u, SwitchCause::Pdcch)))
    }

    /// A PDCCH addressed to C-RNTI / CS-RNTI with a downlink assignment or an uplink grant on or for the active BWP:
    /// (re)starts bwp-InactivityTimer when the active DL BWP is not the default (else initial) BWP and no random access
    /// is ongoing.
    pub fn on_pdcch_scheduling(&mut self, now: u64) {
        if self.cfg.inactivity_ms.is_some() && self.active_dl != self.fallback_dl() && !self.ra_ongoing {
            self.start_timer(now);
        }
    }

    /// Initiation of the random access procedure on the SpCell: no PRACH occasions on the active UL BWP -> both
    /// directions switch to the initial BWP; else the DL BWP takes the id of the UL BWP. The inactivity timer stops.
    pub fn on_random_access_initiated(&mut self, now: u64) -> Option<Switched> {
        self.ra_ongoing = true;
        let (d, u) = if !self.active_ul().prach { (0, 0) } else { (self.active_ul, self.active_ul) };
        let s = ((d, u) != (self.active_dl, self.active_ul)).then(|| self.switch(now, d, u, SwitchCause::RandomAccess));
        self.timer.stop();
        s
    }

    /// The random access procedure ended (success without a switching PDCCH, or failure).
    pub fn on_random_access_ended(&mut self) {
        self.ra_ongoing = false;
    }

    /// Slot tick: expiry of bwp-InactivityTimer switches the DL BWP (in unpaired spectrum the pair) to the default DL
    /// BWP, else to the initial one.
    pub fn tick(&mut self, now: u64) -> Option<Switched> {
        if !self.timer.fire(now) {
            return None;
        }
        let d = self.fallback_dl();
        if d == self.active_dl {
            return None;
        }
        let u = if self.cfg.unpaired { d } else { self.active_ul };
        Some(self.switch(now, d, u, SwitchCause::InactivityTimer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(id: u8, start: u16, size: u16, prach: bool) -> Bwp {
        Bwp { id, start_rb: start, size_rb: size, mu: 1, prach }
    }

    /// Lab-like TDD cell: initial 24 PRB (PRACH), BWP 1 = 106 PRB (no PRACH), BWP 2 = 52 PRB (PRACH).
    fn cfg() -> BwpConfig {
        let set = vec![b(0, 0, 24, true), b(1, 0, 106, false), b(2, 27, 52, true)];
        BwpConfig { dl: set.clone(), ul: set, first_active_dl: Some(1), first_active_ul: Some(1), default_dl: None, inactivity_ms: Some(20), unpaired: true, delay_type2: false }
    }

    #[test]
    fn location_and_bandwidth_is_a_riv_over_275_rbs() {
        // the n48 40 MHz lab carrier: 106 PRBs from 0 -> 275 * 105 + 0 = 28875 (`275 (N - 1)`, as the lab SIB1 has it)
        assert_eq!(riv_of(0, 106), Some(28875));
        assert_eq!(location_and_bandwidth(28875), Some((0, 106)));
        // 24 PRBs from CRB 0 and the full 275
        assert_eq!(riv_of(0, 24), Some(6325));
        assert_eq!(location_and_bandwidth(riv_of(0, 275).unwrap()), Some((0, 275)));
        // second form (L - 1 > 137): 200 PRBs from 10
        let r = riv_of(10, 200).unwrap();
        assert_eq!(r, 275 * (275 - 200 + 1) + (274 - 10));
        assert_eq!(location_and_bandwidth(r), Some((10, 200)));
        // every valid pair round-trips and no two pairs share a value
        let mut seen = alloc::collections::BTreeSet::new();
        for l in 1..=275u32 {
            for s in 0..=(275 - l) {
                let r = riv_of(s, l).unwrap();
                assert!(seen.insert(r), "RIV {r} twice");
                assert_eq!(location_and_bandwidth(r), Some((s as u16, l as u16)));
            }
        }
        assert_eq!(seen.len(), 275 * 276 / 2);
        // the largest value is the upper bound of the ASN.1 type: locationAndBandwidth INTEGER (0..37949), TS 38.331
        assert_eq!(seen.iter().max(), Some(&37949));
        assert_eq!(riv_of(200, 100), None);
        assert_eq!(riv_of(0, 0), None);
        let unused = (0..275 * 275).filter(|r| !seen.contains(r)).take(50).all(|r| location_and_bandwidth(r).is_none());
        assert!(unused);
    }

    #[test]
    fn indicator_width_and_mapping_follow_38212() {
        assert_eq!([0, 1, 2, 3, 4].map(indicator_bits), [0, 1, 2, 2, 2]);
        // up to three configured BWPs: the value is the BWP-Id (0 = initial)
        assert_eq!(indicated_bwp_id(1, 0), Some(0));
        assert_eq!(indicated_bwp_id(1, 1), Some(1));
        assert_eq!(indicated_bwp_id(1, 2), None);
        assert_eq!(indicated_bwp_id(2, 3), None);
        assert_eq!(indicated_bwp_id(3, 3), Some(3));
        // four configured BWPs: Table 7.3.1.1.2-1, the initial BWP cannot be indicated
        assert_eq!([0, 1, 2, 3].map(|v| indicated_bwp_id(4, v)), [Some(1), Some(2), Some(3), Some(4)]);
        assert_eq!(indicated_bwp_id(0, 0), Some(0));
        assert_eq!(indicated_bwp_id(0, 1), None);
        assert_eq!([0, 1, 2, 3].map(|mu| switch_delay_slots(mu, false).unwrap()), [1, 2, 3, 6]);
        assert_eq!([0, 1, 2, 3].map(|mu| switch_delay_slots(mu, true).unwrap()), [3, 5, 9, 18]);
        assert_eq!(switch_delay_slots(4, false), None);
    }

    #[test]
    fn configuration_rules() {
        let e = BwpEntity::new(cfg()).unwrap();
        assert_eq!((e.active_dl().id, e.active_ul().id, e.n_rrc(false)), (1, 1, 2));
        let mut c = cfg();
        c.first_active_dl = None;
        assert_eq!(BwpEntity::new(c).err(), Some(BwpError::Unpaired), "TDD: first active DL and UL are one pair");
        let mut c = cfg();
        c.first_active_dl = Some(3);
        assert_eq!(BwpEntity::new(c).err(), Some(BwpError::Unknown(3)));
        let mut c = cfg();
        c.dl.retain(|x| x.id != 0);
        assert_eq!(BwpEntity::new(c).err(), Some(BwpError::BadSet), "the initial BWP is always there");
        let mut c = cfg();
        c.dl.push(b(1, 0, 10, false));
        assert_eq!(BwpEntity::new(c).err(), Some(BwpError::BadSet), "duplicate BWP-Id");
        let mut c = cfg();
        for id in [3, 4] {
            c.dl.push(b(id, 0, 10, false));
            c.ul.push(b(id, 0, 10, false));
        }
        assert_eq!(BwpEntity::new(c.clone()).unwrap().n_rrc(true), 4);
        c.dl.push(b(5, 0, 10, false));
        assert_eq!(BwpEntity::new(c).err(), Some(BwpError::BadSet), "at most four besides the initial BWP");
        let mut c = cfg();
        c.dl[1].size_rb = 276;
        assert_eq!(BwpEntity::new(c).err(), Some(BwpError::BadSet));
    }

    #[test]
    fn pdcch_switch_starts_the_inactivity_timer_and_its_expiry_falls_back_to_the_initial_bwp() {
        let mut e = BwpEntity::new(cfg()).unwrap();
        // activated by RRC: the timer starts with the first scheduling PDCCH (20 ms = 40 slots at 30 kHz)
        assert!(!e.timer_running());
        e.on_pdcch_scheduling(100);
        assert!(e.timer_running());
        assert_eq!(e.tick(139), None);
        // a grant restarts it
        e.on_pdcch_scheduling(130);
        assert_eq!(e.tick(140), None);
        assert_eq!(e.tick(169), None);
        let s = e.tick(170).unwrap();
        assert_eq!((s.dl, s.ul, s.cause, s.usable_from), (0, 0, SwitchCause::InactivityTimer, 172));
        assert_eq!((e.active_dl().size_rb, e.active_ul().size_rb), (24, 24));
        // on the initial (fallback) BWP the timer does not run
        e.on_pdcch_scheduling(200);
        assert!(!e.timer_running());
        // DCI 1_1 with indicator 2: the pair switches after T_BWPswitchDelay (2 slots, type 1), timer running
        let PdcchOutcome::Switched(s) = e.on_pdcch_indicator(300, false, 2, false).unwrap() else { panic!() };
        assert_eq!((s.dl, s.ul, s.cause, s.usable_from), (2, 2, SwitchCause::Pdcch, 302));
        assert!(e.timer_running());
        // the active BWP indicated again: no switch, counts as scheduling
        assert_eq!(e.on_pdcch_indicator(310, true, 2, false).unwrap(), PdcchOutcome::NoChange);
        assert_eq!(e.tick(349), None);
        assert!(e.tick(350).is_some());
        // an indicator value outside the field / an unconfigured BWP
        assert_eq!(e.on_pdcch_indicator(400, false, 3, false), Err(BwpError::Unknown(3)));
        assert_eq!(e.switches, [0, 1, 2, 0]);
    }

    #[test]
    fn default_bwp_and_type2_delay() {
        let mut c = cfg();
        c.default_dl = Some(2);
        c.delay_type2 = true;
        let mut e = BwpEntity::new(c).unwrap();
        e.on_pdcch_scheduling(0);
        let s = e.tick(40).unwrap();
        assert_eq!((s.dl, s.usable_from), (2, 45), "defaultDownlinkBWP-Id, type 2 delay 5 slots");
        e.on_pdcch_scheduling(50);
        assert!(!e.timer_running(), "the default BWP has no inactivity timer");
        // back to the initial BWP by PDCCH: not the default, so the timer runs there
        assert!(matches!(e.on_pdcch_indicator(60, false, 0, false).unwrap(), PdcchOutcome::Switched(_)));
        assert!(e.timer_running());
    }

    #[test]
    fn random_access_moves_to_a_bwp_with_prach_occasions() {
        // BWP 1 has no PRACH occasions: both directions go to the initial BWP, the timer stops
        let mut e = BwpEntity::new(cfg()).unwrap();
        e.on_pdcch_scheduling(0);
        let s = e.on_random_access_initiated(10).unwrap();
        assert_eq!((s.dl, s.ul, s.cause), (0, 0, SwitchCause::RandomAccess));
        assert!(!e.timer_running());
        // a PDCCH for BWP switching during the procedure is ignored ...
        assert_eq!(e.on_pdcch_indicator(20, false, 2, false).unwrap(), PdcchOutcome::IgnoredDuringRandomAccess);
        assert_eq!(e.active_dl().id, 0);
        // ... unless it is the C-RNTI PDCCH that completes it
        assert!(matches!(e.on_pdcch_indicator(30, false, 2, true).unwrap(), PdcchOutcome::Switched(Switched { dl: 2, ul: 2, .. })));
        // BWP 2 has PRACH occasions: random access stays there
        assert_eq!(e.on_random_access_initiated(40), None);
        assert_eq!(e.active_ul().id, 2);
        // an RRC switch during random access stops it and asks for a new one
        assert!(matches!(e.on_rrc_switch(50, Some(1), None).unwrap(), RrcOutcome::SwitchedRestartRandomAccess(Switched { dl: 1, ul: 1, usable_from: 50, .. })));
        assert_eq!(e.on_rrc_switch(60, Some(1), Some(1)).unwrap(), RrcOutcome::NoChange);
        assert_eq!(e.on_rrc_switch(60, Some(4), None), Err(BwpError::Unknown(4)));
        e.on_random_access_ended();
    }

    #[test]
    fn paired_spectrum_switches_each_direction_alone() {
        let mut c = cfg();
        c.unpaired = false;
        c.first_active_ul = Some(0);
        let mut e = BwpEntity::new(c).unwrap();
        assert_eq!((e.active_dl().id, e.active_ul().id), (1, 0));
        assert!(matches!(e.on_pdcch_indicator(0, true, 2, false).unwrap(), PdcchOutcome::Switched(Switched { dl: 1, ul: 2, .. })));
        // random access on UL BWP 2 (PRACH occasions): the DL BWP takes the same id
        let s = e.on_random_access_initiated(10).unwrap();
        assert_eq!((s.dl, s.ul), (2, 2));
        e.on_random_access_ended();
        // the timer moves only the DL BWP
        e.on_pdcch_scheduling(20);
        let s = e.tick(60).unwrap();
        assert_eq!((s.dl, s.ul), (0, 2));
    }
}
