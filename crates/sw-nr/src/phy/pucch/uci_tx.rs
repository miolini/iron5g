//! UE side of the MAC -> PHY uplink-control interface: [`UciTxQueue`] implements `mac::traits::UciTx`
//! (SR and HARQ-ACK requests) and turns the queued requests into a PUCCH transmission per slot, using
//! the multiplexing rules of TS 38.213 9.2.4/9.2.5.1 (see `resource::sr_with_harq`).
//!
//! HARQ-ACK bits are sent in the order MAC queued them; mapping a process id to a codebook position
//! (Type-1/2/3, `codebook.rs`) is the scheduler/RRC integration of WP-16.

use super::f0::Pucch0;
use super::f1::Pucch1;
use super::f2::Pucch2;
use super::f34::Pucch34;
use super::grid::UlGrid;
use super::resource::{sr_with_harq, SrHarqAction, SrOccasion};
use crate::mac::traits::UciTx;
use crate::phy::uci::{encode_uci, sr_bits, sr_value, uci_sequence};

#[derive(Debug, Clone, PartialEq)]
pub enum Resource {
    F0(Pucch0),
    F1(Pucch1),
    F2(Pucch2),
    F34(Pucch34),
}

impl Resource {
    pub fn format(&self) -> u8 {
        match self {
            Resource::F0(_) => 0,
            Resource::F1(_) => 1,
            Resource::F2(_) => 2,
            Resource::F34(c) => c.format,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SrResource {
    /// `schedulingRequestResourceId` / configuration index passed by MAC
    pub config: u8,
    pub resource: Resource,
    pub occasion: SrOccasion,
}

/// What was transmitted in a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    pub format: u8,
    pub harq: Vec<u8>,
    pub sr_positive: bool,
    /// the UCI bit sequence for formats 2-4 (HARQ-ACK, SR bits)
    pub payload: Vec<u8>,
}

#[derive(Debug, Default, Clone)]
pub struct UciTxQueue {
    sr: Vec<u8>,
    harq: Vec<(u8, bool)>,
}

impl UciTx for UciTxQueue {
    fn send_sr(&mut self, sr_config: u8) {
        if !self.sr.contains(&sr_config) {
            self.sr.push(sr_config);
        }
    }
    fn send_harq_ack(&mut self, pid: u8, ack: bool) {
        self.harq.push((pid, ack));
    }
}

impl UciTxQueue {
    pub fn pending(&self) -> (usize, usize) {
        (self.harq.len(), self.sr.len())
    }

    /// Build and map the PUCCH of slot `slot` (slot in frame; `abs_slot` counts slots for the SR
    /// periodicity, `spf` slots per frame). `harq_res` carries the HARQ-ACK payload (formats 0/1 for at
    /// most 2 bits, else 2/3/4); queued requests that cannot be sent in this slot stay queued (an SR
    /// outside its occasion; HARQ-ACK without resource).
    pub fn transmit(&mut self, grid: &mut UlGrid, slot: u16, abs_slot: u32, spf: u32, harq_res: Option<&Resource>, sr_cfgs: &[SrResource]) -> Option<Sent> {
        // SRs whose occasion is this slot
        let active_sr: Vec<&SrResource> = sr_cfgs.iter().filter(|r| self.sr.contains(&r.config) && r.occasion.is_occasion(abs_slot / spf, abs_slot % spf, spf)).collect();
        let harq: Vec<u8> = self.harq.iter().map(|&(_, a)| a as u8).collect();
        let sent = match (harq_res, harq.is_empty(), active_sr.first()) {
            (None, _, None) => return None,
            (None, true, Some(sr)) => self.send_sr_only(grid, slot, sr),
            (None, false, _) => return None,
            (Some(_), true, None) => return None,
            (Some(_), true, Some(sr)) => self.send_sr_only(grid, slot, sr),
            (Some(h), false, sr) => self.send_with_harq(grid, slot, h, &harq, sr.copied(), sr_cfgs.len()),
        };
        if sent.is_some() {
            self.harq.clear();
            self.sr.retain(|c| !active_sr.iter().any(|r| r.config == *c));
        }
        sent
    }

    fn send_sr_only(&self, grid: &mut UlGrid, slot: u16, sr: &SrResource) -> Option<Sent> {
        match &sr.resource {
            Resource::F0(c) => c.tx(grid, slot, &[], true),
            // 9.2.4: positive SR on format 1: b(0) = 0 with m_0 as configured
            Resource::F1(c) => c.tx(grid, slot, &[0]),
            _ => return None,
        }
        Some(Sent { format: sr.resource.format(), harq: vec![], sr_positive: true, payload: vec![] })
    }

    fn send_with_harq(&self, grid: &mut UlGrid, slot: u16, h: &Resource, harq: &[u8], sr: Option<&SrResource>, k_sr: usize) -> Option<Sent> {
        let positive = sr.is_some();
        match h {
            Resource::F0(c) => {
                if harq.len() > 2 {
                    return None;
                }
                // 9.2.5.1: positive SR with <= 2 HARQ-ACK bits on format 0: HARQ resource, m_cs of Tables 9.2.5-1/-2
                c.tx(grid, slot, harq, positive);
                Some(Sent { format: 0, harq: harq.to_vec(), sr_positive: positive, payload: vec![] })
            }
            Resource::F1(c) => {
                if harq.len() > 2 {
                    return None;
                }
                match sr_with_harq(sr.map_or(1, |s| s.resource.format()), 1, positive, k_sr) {
                    SrHarqAction::Format1OnSrResource => {
                        if let Some(Resource::F1(sc)) = sr.map(|s| &s.resource) {
                            sc.tx(grid, slot, harq);
                        }
                    }
                    _ => c.tx(grid, slot, harq),
                }
                Some(Sent { format: 1, harq: harq.to_vec(), sr_positive: positive, payload: vec![] })
            }
            Resource::F2(_) | Resource::F34(_) => {
                // SR bits are appended to the HARQ-ACK bits: ceil(log2(K+1)) bits, all zero = negative
                let srv = sr_value(k_sr, sr.map(|s| (0..k_sr).position(|i| i as u8 == s.config).unwrap_or(0)));
                let a = uci_sequence(harq, &srv, &[]);
                debug_assert_eq!(srv.len(), sr_bits(k_sr));
                let (e, qm) = match h {
                    Resource::F2(c) => (c.e_tot(), 2),
                    Resource::F34(c) => (c.e_tot(), if c.pi2_bpsk { 1 } else { 2 }),
                    _ => unreachable!(),
                };
                let tags = encode_uci(&a, e, qm);
                match h {
                    Resource::F2(c) => c.tx(grid, slot, &tags),
                    Resource::F34(c) => c.tx(grid, slot, &tags),
                    _ => unreachable!(),
                }
                Some(Sent { format: h.format(), harq: harq.to_vec(), sr_positive: positive, payload: a })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::pucch::seq::{GroupHopping, Hopping};

    fn hop() -> Hopping {
        Hopping { n_id: 3, group: GroupHopping::Neither }
    }
    fn f0(prb: u16, m0: u8) -> Pucch0 {
        Pucch0 { hop: hop(), first_symbol: 12, n_symb: 2, prb, prb2: Some(prb + 20), m0 }
    }

    #[test]
    fn harq_acks_and_positive_sr_share_a_format_0_pucch() {
        let mut q = UciTxQueue::default();
        q.send_harq_ack(2, true);
        q.send_harq_ack(5, false);
        q.send_sr(0);
        let sr = SrResource { config: 0, resource: Resource::F0(f0(8, 0)), occasion: SrOccasion { period_slots: 10, offset: 3 } };
        let harq = Resource::F0(f0(1, 0));
        // slot 13 is an SR occasion: positive SR + 2 HARQ bits on the HARQ resource (m_cs 10 for {1, 0}... bits [1,0])
        let mut grid = UlGrid::new(40);
        let sent = q.transmit(&mut grid, 13, 13, 20, Some(&harq), &[sr.clone()]).unwrap();
        assert_eq!(sent, Sent { format: 0, harq: vec![1, 0], sr_positive: true, payload: vec![] });
        let Resource::F0(c) = &harq else { unreachable!() };
        let d = c.rx(&grid, 13, 2, true, 1e-3, 0.005);
        assert_eq!((d.present, d.harq, d.sr_positive), (true, vec![1, 0], true));
        assert_eq!(q.pending(), (0, 0));
        // an SR request outside its occasion stays queued and nothing is sent without HARQ-ACK
        q.send_sr(0);
        let mut g2 = UlGrid::new(40);
        assert_eq!(q.transmit(&mut g2, 14, 14, 20, Some(&harq), &[sr.clone()]), None);
        assert_eq!(q.pending(), (0, 1));
        // at the next occasion the SR alone goes out on its own resource
        let sent = q.transmit(&mut g2, 3, 23, 20, None, &[sr.clone()]).unwrap();
        assert_eq!((sent.format, sent.sr_positive, sent.harq.len()), (0, true, 0));
        let Resource::F0(sc) = &sr.resource else { unreachable!() };
        let d = sc.rx(&g2, 3, 0, true, 1e-3, 0.005);
        assert!(d.present && d.sr_positive);
    }

    #[test]
    fn many_harq_bits_use_format_2_with_sr_bits_appended() {
        let mut q = UciTxQueue::default();
        let acks = [true, false, true, true, false];
        for (i, a) in acks.iter().enumerate() {
            q.send_harq_ack(i as u8, *a);
        }
        let c = Pucch2 { n_id: 1, n_rnti: 77, n_id0: 0, first_symbol: 12, n_symb: 2, prb: 0, prb2: Some(20), n_prb: 2 };
        let h = Resource::F2(c);
        let mut grid = UlGrid::new(40);
        // 2 SR configurations configured (K = 2): 2 SR bits, negative
        let srs = [
            SrResource { config: 0, resource: Resource::F0(f0(8, 0)), occasion: SrOccasion { period_slots: 10, offset: 0 } },
            SrResource { config: 1, resource: Resource::F0(f0(9, 0)), occasion: SrOccasion { period_slots: 10, offset: 5 } },
        ];
        let sent = q.transmit(&mut grid, 2, 2, 20, Some(&h), &srs).unwrap();
        assert_eq!(sent.payload, vec![1, 0, 1, 1, 0, 0, 0]);
        let llr = c.rx_llr(&grid, 2, 1e-4);
        let sc = crate::phy::pucch::seq::c_bits(((c.n_rnti as u32) << 15) + c.n_id as u32, llr.len());
        assert_eq!(crate::phy::uci::decode_uci(7, &llr, Some(&sc), 2, 8), crate::phy::uci::UciDecode::Ok(sent.payload));
    }

    #[test]
    fn positive_sr_on_format_1_uses_the_sr_resource() {
        let f1 = |prb: u16| Pucch1 { hop: hop(), first_symbol: 0, n_symb: 14, prb, prb2: Some(prb + 20), m0: 0, occ: 0 };
        let sr = SrResource { config: 0, resource: Resource::F1(f1(5)), occasion: SrOccasion { period_slots: 1, offset: 0 } };
        let harq = Resource::F1(f1(2));
        let mut q = UciTxQueue::default();
        q.send_harq_ack(1, true);
        q.send_sr(0);
        let mut grid = UlGrid::new(40);
        q.transmit(&mut grid, 0, 0, 20, Some(&harq), &[sr.clone()]).unwrap();
        // 9.2.5.1: the HARQ-ACK bits go out on the SR resource (PRB 5), not on the HARQ resource (PRB 2)
        let Resource::F1(on_sr) = &sr.resource else { unreachable!() };
        let Resource::F1(on_h) = &harq else { unreachable!() };
        let d = on_sr.rx(&grid, 0, 1, 1e-3, 0.005);
        assert!(d.present);
        assert_eq!(d.bits, vec![1]);
        assert!(!on_h.rx(&grid, 0, 1, 1e-3, 0.005).present);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
