//! UE MAC entity: composes HARQ, LCP/multiplexing, BSR, SR, PHR, TA and DRX into the per-slot
//! behaviour of TS 38.321 (`no_std + alloc`). Everything the PHY/RRC owners will provide comes in
//! through the traits of `traits.rs`.
//!
//! Per slot the caller invokes [`UeMac::slot`]; for every UL grant [`UeMac::on_ul_grant`] returns the
//! MAC PDU to transmit (new data from multiplexing, or the stored PDU on retransmission); for
//! every DL transport block [`UeMac::on_dl_tb`] runs the HARQ entity, disassembles the PDU and
//! executes the MAC CEs that act inside MAC (TA command, DRX commands).

#[allow(unused_imports)]
use crate::prelude::*;

use super::bsr::{bsr_size, lcg_count_with_data, BsrConfig, BsrDecision, BsrEntity, BsrFormat, LcView};
use super::ce::{CeContext, MacCe, MacDir};
use super::drx::{DrxConfig, DrxEntity};
use super::harq::{DlAssignment, UeDlHarq, UeUlHarq, UlGrantHarq, UlHarqAction};
use super::lcp::{GrantRestrictions, LcConfig, Lcp};
use super::pdu::{build_pdu, receive_pdu, subpdu_size, PduError, Received, SubPdu};
use super::phr::{PhrCell, PhrConfig, PhrEntity};
use super::sr::{SrConfig, SrEntity, SrEnv};
use super::ta::{TaEntity, TaEvent, TagConfig};
use super::traits::{LogicalChannel, PowerSource, RrcNotify, SoftCombiner, UciTx};

#[derive(Debug, Clone)]
pub struct UeMacConfig {
    pub mu: u8,
    pub lcs: Vec<LcConfig>,
    pub bsr: BsrConfig,
    pub sr: Vec<SrConfig>,
    pub phr: Option<PhrConfig>,
    pub phr_cells: Vec<PhrCell>,
    pub tags: Vec<TagConfig>,
    pub drx: Option<DrxConfig>,
    pub harq_processes: usize,
}

/// An UL grant for a new transmission or retransmission, as decoded from DCI/RAR/configured grant.
#[derive(Debug, Clone, Copy)]
pub struct UlGrant {
    pub harq: UlGrantHarq,
    pub tb_bytes: usize,
    pub restrictions: GrantRestrictions,
    /// Slot of the PUSCH (drives drx-HARQ-RTT-TimerUL).
    pub pusch_slot: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UlTb {
    pub pid: u8,
    pub rv: u8,
    pub new_tx: bool,
    pub tb: Vec<u8>,
    /// MAC CEs placed in the PDU (for inspection/tracing).
    pub ces: Vec<MacCe>,
    pub bsr: Option<BsrDecision>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UeMacEvent {
    TaExpired(TaEvent),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SlotOutcome {
    /// DRX Active Time: the UE monitors PDCCH in this slot.
    pub drx_active: bool,
    pub events: Vec<UeMacEvent>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DlTbResult {
    pub ack: bool,
    pub new_transmission: bool,
    /// MAC SDUs per logical channel, delivered once per new TB.
    pub sdus: Vec<(u8, Vec<u8>)>,
    /// UE Contention Resolution Identity CE, if present (consumed by the RACH procedure).
    pub contention_identity: Option<[u8; 6]>,
    /// CEs that MAC does not execute itself (CSI-RS/TCI/SCell/duplication/bit rate...), for RRC/PHY.
    pub other_ces: Vec<MacCe>,
    /// Malformed PDU: HARQ ACK was already given (CRC passed) but the content was dropped.
    pub parse_error: Option<PduError>,
}

pub struct UeMac {
    cfg: UeMacConfig,
    lcp: Lcp,
    bsr: BsrEntity,
    sr: SrEntity,
    phr: Option<PhrEntity>,
    ta: TaEntity,
    drx: Option<DrxEntity>,
    ul_harq: UeUlHarq,
    dl_harq: UeDlHarq,
    c_rnti_ce: Option<u16>,
}

impl UeMac {
    pub fn new(cfg: UeMacConfig, now: u64) -> Self {
        let lcp = Lcp::new(cfg.mu, cfg.lcs.clone());
        Self {
            lcp,
            bsr: BsrEntity::new(cfg.bsr, cfg.mu, now),
            sr: SrEntity::new(cfg.mu, cfg.sr.clone()),
            phr: cfg.phr.map(|p| PhrEntity::new(p, cfg.mu)),
            ta: TaEntity::new(cfg.mu, cfg.tags.clone()),
            drx: cfg.drx.clone().map(DrxEntity::new),
            ul_harq: UeUlHarq::new(cfg.harq_processes),
            dl_harq: UeDlHarq::new(cfg.harq_processes),
            c_rnti_ce: None,
            cfg,
        }
    }

    pub fn ta(&self) -> &TaEntity {
        &self.ta
    }
    pub fn ta_mut(&mut self) -> &mut TaEntity {
        &mut self.ta
    }
    pub fn drx(&self) -> Option<&DrxEntity> {
        self.drx.as_ref()
    }
    pub fn sr(&self) -> &SrEntity {
        &self.sr
    }
    pub fn bsr(&self) -> &BsrEntity {
        &self.bsr
    }
    pub fn lcp(&self) -> &Lcp {
        &self.lcp
    }

    /// Include a C-RNTI MAC CE in the next UL PDU (RACH completion for a C-RNTI-based access).
    pub fn queue_c_rnti_ce(&mut self, c_rnti: u16) {
        self.c_rnti_ce = Some(c_rnti);
    }

    fn views(&self, sources: &[&mut dyn LogicalChannel]) -> Vec<LcView> {
        self.cfg
            .lcs
            .iter()
            .zip(sources)
            .map(|(c, s)| LcView {
                lcid: c.lcid,
                lcg: c.lcg,
                priority: c.priority,
                pending: u32::try_from(s.pending_bytes()).unwrap_or(u32::MAX),
                sr_mask: c.sr_mask,
                has_sr_resource: c.sr_config.map_or(false, |id| self.cfg.sr.iter().any(|s| s.id == id && s.occasion.is_some())),
                sr_config: c.sr_config,
                sr_delay_slots: c.sr_delay_ms.map(|ms| super::timer::ms_to_slots(ms, self.cfg.mu)),
            })
            .collect()
    }

    /// Per-slot processing in the order: Bj update, DRX, TA timers, BSR/PHR triggers, SR procedure.
    pub fn slot(
        &mut self,
        now: u64,
        sources: &mut [&mut dyn LogicalChannel],
        uci: &mut dyn UciTx,
        rrc: &mut dyn RrcNotify,
        power: &dyn PowerSource,
    ) -> SlotOutcome {
        let mut out = SlotOutcome::default();
        self.lcp.tick_slot();
        for ev in self.ta.poll(now) {
            if let TaEvent::Expired { primary: true, .. } = ev {
                // 5.2: flush HARQ buffers, release PUCCH/SRS, clear grants and assignments.
                self.ul_harq.flush_all();
                rrc.release_pucch_srs();
                rrc.clear_configured_grants();
            }
            out.events.push(UeMacEvent::TaExpired(ev));
        }
        let views = self.views(sources);
        let poll = self.bsr.poll(now, &views);
        for id in poll.trigger_sr {
            self.sr.trigger(id);
        }
        if let (Some(p), cells) = (self.phr.as_mut(), &self.cfg.phr_cells) {
            p.poll(now, cells, power);
        }
        self.sr.poll(now, SrEnv::default(), uci, rrc);
        if let Some(d) = self.drx.as_mut() {
            d.set_extra_active(self.sr.any_pending());
            out.drx_active = d.advance(now).active;
        } else {
            out.drx_active = true;
        }
        out
    }

    /// Process an UL grant: HARQ decision, then multiplexing and assembly for new data.
    pub fn on_ul_grant(
        &mut self,
        now: u64,
        g: &UlGrant,
        sources: &mut [&mut dyn LogicalChannel],
        power: &dyn PowerSource,
    ) -> Option<UlTb> {
        if let Some(d) = self.drx.as_mut() {
            d.on_pdcch_new_tx(now);
            d.on_ul_grant(g.harq.pid, g.pusch_slot + 1);
        }
        match self.ul_harq.on_grant(&g.harq) {
            UlHarqAction::Retx { pid, rv, pdu } => Some(UlTb { pid, rv, new_tx: false, tb: pdu, ces: Vec::new(), bsr: None }),
            UlHarqAction::NoPdu { .. } => None,
            UlHarqAction::NewTx { pid, rv } => {
                let t = self.assemble(now, g, sources, power).ok()?;
                self.ul_harq.store(pid, t.0.clone());
                Some(UlTb { pid, rv, new_tx: true, tb: t.0, ces: t.1, bsr: t.2 })
            }
        }
    }

    fn assemble(
        &mut self,
        now: u64,
        g: &UlGrant,
        sources: &mut [&mut dyn LogicalChannel],
        power: &dyn PowerSource,
    ) -> Result<(Vec<u8>, Vec<MacCe>, Option<BsrDecision>), PduError> {
        self.bsr.on_new_data_grant(now);
        let tb_bytes = g.tb_bytes;
        let views = self.views(sources);
        let mut ces: Vec<MacCe> = Vec::new();
        let mut reserved = 0usize;
        // 1. C-RNTI MAC CE (highest priority).
        if let Some(r) = self.c_rnti_ce.take() {
            let ce = MacCe::CRnti(r);
            reserved += subpdu_size(&SubPdu::Ce(ce.clone()))?;
            ces.push(ce);
        }
        // 2. Regular/Periodic BSR (format chosen before LCP, values after).
        let mut decision = self.bsr.decide_regular_periodic(tb_bytes.saturating_sub(reserved), &views);
        if let Some(d) = &decision {
            reserved += bsr_size(&d.format, lcg_count_with_data(&views));
        }
        // 3. PHR if triggered and room remains.
        if let Some(p) = self.phr.as_mut() {
            if p.triggered() {
                if let Some(ce) = p.take_report(now, &self.cfg.phr_cells, power) {
                    let sz = subpdu_size(&SubPdu::Ce(ce.clone()))?;
                    if reserved + sz <= tb_bytes {
                        reserved += sz;
                        ces.push(ce);
                    }
                }
            }
        }
        // 4. Data by LCP.
        let lcp_out = self.lcp.assemble(tb_bytes.saturating_sub(reserved), &g.restrictions, sources);
        let used_data = lcp_out.used;
        let views_after = self.views(sources);
        // 5. BSR values after LCP; or padding BSR in the room left.
        if let Some(d) = &decision {
            ces.push(BsrEntity::build_ce(&d.format, &views_after));
        } else {
            let pad = tb_bytes.saturating_sub(reserved + used_data);
            if let Some(d) = self.bsr.decide_padding(pad, &views_after) {
                ces.push(BsrEntity::build_ce(&d.format, &views_after));
                decision = Some(d);
            }
        }
        if let Some(d) = &decision {
            self.bsr.on_bsr_included(now, d);
            if !matches!(d.format, BsrFormat::LongTruncated { .. }) {
                self.sr.cancel_all();
            }
        }
        // Grant accommodated all pending data: pending SRs are cancelled (5.4.4).
        if views_after.iter().all(|v| v.pending == 0) {
            self.sr.cancel_all();
        }
        let mut items = lcp_out.into_subpdus();
        items.extend(ces.iter().cloned().map(SubPdu::Ce));
        let tb = build_pdu(MacDir::Ul, &items, tb_bytes)?;
        Ok((tb, ces, decision))
    }

    /// Process one DL-SCH reception. `feedback_slot` is the slot of the PUCCH with the HARQ-ACK
    /// (from K1) and drives drx-HARQ-RTT-TimerDL.
    pub fn on_dl_tb<S: SoftCombiner>(
        &mut self,
        now: u64,
        a: &DlAssignment,
        feedback_slot: u64,
        rx: &S::Rx,
        soft: &mut S,
        uci: &mut dyn UciTx,
    ) -> DlTbResult {
        let r = self.dl_harq.receive(soft, a, rx);
        uci.send_harq_ack(a.pid, r.ack);
        if let Some(d) = self.drx.as_mut() {
            d.on_pdcch_new_tx(now);
            d.on_dl_assignment(a.pid, feedback_slot + 1);
            d.set_dl_decoded(a.pid, r.ack);
        }
        let mut out = DlTbResult { ack: r.ack, new_transmission: r.new_transmission, ..Default::default() };
        let Some(tb) = r.deliver else { return out };
        // TS 38.321 V19.4.0 5.13: a reserved/unsupported LCID or eLCID discards that subPDU and the remaining ones; the
        // subPDUs before it are still delivered.
        match receive_pdu(MacDir::Dl, &tb, CeContext::default()) {
            Err(e) => out.parse_error = Some(e),
            Ok(Received { subs: items, discarded }) => {
                out.parse_error = discarded;
                for it in items {
                    match it {
                        SubPdu::Sdu { lcid, data } => out.sdus.push((lcid, data)),
                        SubPdu::Padding(_) | SubPdu::ElcidCe { .. } => {}
                        SubPdu::Ce(ce) => match ce {
                            MacCe::TimingAdvance { tag, ta } => {
                                self.ta.on_ta_command(now, tag, ta);
                            }
                            MacCe::Drx => {
                                if let Some(d) = self.drx.as_mut() {
                                    d.on_drx_command(now);
                                }
                            }
                            MacCe::LongDrx => {
                                if let Some(d) = self.drx.as_mut() {
                                    d.on_long_drx_command();
                                }
                            }
                            MacCe::ContentionResolution(id) => out.contention_identity = Some(id),
                            other => out.other_ces.push(other),
                        },
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::bsr::BsrConfig;
    use crate::mac::lcp::testutil::Buf;
    use crate::mac::mock::{MockPower, MockRrc, MockSoftCombiner, MockUci};
    use crate::mac::pdu::parse_pdu;

    fn cfg() -> UeMacConfig {
        UeMacConfig {
            mu: 0,
            lcs: vec![LcConfig::new(1, 1, 0), LcConfig::new(4, 5, 1)],
            bsr: BsrConfig { periodic_ms: Some(100), retx_ms: Some(200) },
            sr: vec![SrConfig { id: 0, prohibit_ms: Some(1), trans_max: 4, occasion: Some((4, 0)) }],
            phr: None,
            phr_cells: vec![],
            tags: vec![TagConfig { tag_id: 0, timer_ms: Some(50) }],
            drx: None,
            harq_processes: 16,
        }
    }

    #[test]
    fn data_arrival_triggers_bsr_then_sr_then_grant_carries_bsr_and_cancels_sr() {
        let mut ue = UeMac::new(cfg(), 0);
        let (mut uci, mut rrc, pw) = (MockUci::default(), MockRrc::default(), MockPower::default());
        let (mut a, mut b) = (Buf::new(0), Buf::new(0));
        for now in 0..2 {
            ue.slot(now, &mut [&mut a, &mut b], &mut uci, &mut rrc, &pw);
        }
        b.pending = 500; // data on the low-priority DRB
        for now in 2..6 {
            ue.slot(now, &mut [&mut a, &mut b], &mut uci, &mut rrc, &pw);
        }
        assert_eq!(uci.srs, vec![0]); // SR on the occasion at slot 4
        assert!(ue.sr().is_pending(0));
        // small grant: enough for the data of 100 bytes plus a Short BSR (500 does not fit)
        let g = UlGrant {
            harq: UlGrantHarq { pid: 0, ndi: true, rv: 0 },
            tb_bytes: 110,
            restrictions: GrantRestrictions::default(),
            pusch_slot: 8,
        };
        let t = ue.on_ul_grant(7, &g, &mut [&mut a, &mut b], &pw).unwrap();
        assert!(t.new_tx);
        let items = parse_pdu(MacDir::Ul, &t.tb).unwrap();
        assert!(matches!(items[0], SubPdu::Sdu { lcid: 4, .. }));
        // BSR reports the rest of LCG 1: 500 - 105 pulled = 395 (+0 after) in the 5-bit table
        let bsr = items.iter().find_map(|i| if let SubPdu::Ce(MacCe::ShortBsr { lcg, bs }) = i { Some((*lcg, *bs)) } else { None });
        assert_eq!(bsr, Some((1, crate::mac::ce::bs5_index(b.pending as u32))));
        assert!(!ue.sr().any_pending());
        assert!(!ue.bsr().any_pending());
        // padded to the TB size with an LCID 63 subPDU if needed, exact size
        assert_eq!(t.tb.len(), 110);
        // retransmission returns the identical stored PDU with the new RV
        let g2 = UlGrant { harq: UlGrantHarq { pid: 0, ndi: true, rv: 2 }, ..g };
        let r = ue.on_ul_grant(9, &g2, &mut [&mut a, &mut b], &pw).unwrap();
        assert!(!r.new_tx && r.rv == 2 && r.tb == t.tb);
    }

    #[test]
    fn grant_fitting_all_data_but_not_bsr_cancels_bsr_and_sr() {
        let mut ue = UeMac::new(cfg(), 0);
        let (mut uci, mut rrc, pw) = (MockUci::default(), MockRrc::default(), MockPower::default());
        let (mut a, mut b) = (Buf::new(0), Buf::new(0));
        ue.slot(0, &mut [&mut a, &mut b], &mut uci, &mut rrc, &pw);
        a.pending = 40;
        ue.slot(1, &mut [&mut a, &mut b], &mut uci, &mut rrc, &pw);
        assert!(ue.bsr().regular_pending() && ue.sr().any_pending());
        let g = UlGrant { harq: UlGrantHarq { pid: 3, ndi: true, rv: 0 }, tb_bytes: 42, restrictions: GrantRestrictions::default(), pusch_slot: 5 };
        let t = ue.on_ul_grant(2, &g, &mut [&mut a, &mut b], &pw).unwrap();
        assert!(t.bsr.is_none() && t.ces.is_empty());
        assert!(!ue.bsr().any_pending() && !ue.sr().any_pending());
        assert_eq!(parse_pdu(MacDir::Ul, &t.tb).unwrap().len(), 1);
    }

    #[test]
    fn padding_bsr_fills_leftover() {
        let mut ue = UeMac::new(cfg(), 0);
        let pw = MockPower::default();
        let (mut a, mut b) = (Buf::new(10), Buf::new(10));
        let g = UlGrant { harq: UlGrantHarq { pid: 1, ndi: true, rv: 0 }, tb_bytes: 100, restrictions: GrantRestrictions::default(), pusch_slot: 5 };
        let t = ue.on_ul_grant(1, &g, &mut [&mut a, &mut b], &pw).unwrap();
        // all data (2 x 12 octets) sent; the 76 octets left carry a padding Short BSR reporting 0 and LCID 63 padding
        let d = t.bsr.expect("padding BSR");
        assert_eq!(d.trigger, crate::mac::bsr::BsrTrigger::Padding);
        let items = parse_pdu(MacDir::Ul, &t.tb).unwrap();
        assert!(items.iter().any(|i| matches!(i, SubPdu::Ce(MacCe::ShortBsr { bs: 0, .. }))));
        assert!(matches!(items.last(), Some(SubPdu::Padding(_))));
        assert_eq!(t.tb.len(), 100);
    }

    #[test]
    fn ta_expiry_flushes_and_notifies_rrc() {
        let mut ue = UeMac::new(cfg(), 0);
        let (mut uci, mut rrc, pw) = (MockUci::default(), MockRrc::default(), MockPower::default());
        let (mut a, mut b) = (Buf::new(0), Buf::new(0));
        ue.ta_mut().on_rar(0, 10);
        for now in 0..55 {
            let o = ue.slot(now, &mut [&mut a, &mut b], &mut uci, &mut rrc, &pw);
            if now == 50 {
                assert_eq!(o.events, vec![UeMacEvent::TaExpired(TaEvent::Expired { tag_id: 0, primary: true })]);
            }
        }
        assert_eq!((rrc.released_pucch, rrc.cleared_grants), (1, 1));
    }

    #[test]
    fn dl_tb_executes_ta_and_delivers_sdus_once() {
        let mut ue = UeMac::new(cfg(), 0);
        let mut uci = MockUci::default();
        let mut soft = MockSoftCombiner::new(1);
        let tb = build_pdu(
            MacDir::Dl,
            &[SubPdu::Ce(MacCe::TimingAdvance { tag: 0, ta: 35 }), SubPdu::Sdu { lcid: 4, data: vec![7; 20] }, SubPdu::Ce(MacCe::ContentionResolution([1, 2, 3, 4, 5, 6]))],
            64,
        )
        .unwrap();
        soft.tb[5] = Some(tb);
        ue.ta_mut().on_rar(0, 31);
        let a = DlAssignment { pid: 5, ndi: true, rv: 0 };
        let r = ue.on_dl_tb(3, &a, 5, &true, &mut soft, &mut uci);
        assert!(r.ack && r.new_transmission);
        assert_eq!(r.sdus, vec![(4, vec![7; 20])]);
        assert_eq!(r.contention_identity, Some([1, 2, 3, 4, 5, 6]));
        assert_eq!(ue.ta().n_ta(0), Some(35 * 1024));
        assert_eq!(uci.acks, vec![(5, true)]);
        // lost ACK, gNB retransmits: re-ACK, no second delivery or TA application
        let r = ue.on_dl_tb(4, &a, 6, &true, &mut soft, &mut uci);
        assert!(r.ack && r.sdus.is_empty());
        assert_eq!(ue.ta().n_ta(0), Some(35 * 1024));
    }

    #[test]
    fn dl_tb_with_a_reserved_lcid_keeps_the_subpdus_before_it() {
        // TS 38.321 V19.4.0 5.13: TA Command, SDU on LCID 4, reserved LCID 40, SDU on LCID 5. The TA command and the
        // first SDU are acted on; the reserved subPDU and the SDU after it are discarded and reported.
        let mut ue = UeMac::new(cfg(), 0);
        let mut uci = MockUci::default();
        let mut soft = MockSoftCombiner::new(1);
        soft.tb[2] = Some(vec![61, 35, 4, 2, 9, 9, 40, 5, 1, 8]);
        ue.ta_mut().on_rar(0, 31);
        let a = DlAssignment { pid: 2, ndi: true, rv: 0 };
        let r = ue.on_dl_tb(3, &a, 5, &true, &mut soft, &mut uci);
        assert_eq!(r.sdus, vec![(4, vec![9, 9])]);
        assert_eq!(r.parse_error, Some(PduError::ReservedLcid(40)));
        assert_eq!(ue.ta().n_ta(0), Some(35 * 1024));
    }
}

