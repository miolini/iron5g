//! WP-11 end-to-end MAC tests in virtual time: gNB scheduler + UE MAC entity with the PHY mocked
//! through `SoftCombiner` (WP-09) and `UciTx` (WP-10). Loss is injected per transmission.

use sw_nr::mac::bsr::BsrConfig;
use sw_nr::mac::ce::{bs8_upper, MacCe, MacDir};
use sw_nr::mac::drx::{DrxConfig, DrxEntity};
use sw_nr::mac::harq::{DlAssignment, HarqConfig, UlGrantHarq};
use sw_nr::mac::lcp::{GrantRestrictions, LcConfig};
use sw_nr::mac::mock::{MockPower, MockRrc, MockSoftCombiner, MockUci};
use sw_nr::mac::pdu::{build_pdu, parse_pdu, SubPdu};
use sw_nr::mac::scheduler::{Dir, Duplex, LinearTbs, Policy, Scheduler, SchedulerConfig, Timing};
use sw_nr::mac::sr::SrConfig;
use sw_nr::mac::ta::TagConfig;
use sw_nr::mac::traits::LogicalChannel;
use sw_nr::mac::ue::{UeMac, UeMacConfig, UlGrant};

const UE: u16 = 7;

fn ue_cfg(drx: Option<DrxConfig>) -> UeMacConfig {
    UeMacConfig {
        mu: 0,
        lcs: vec![LcConfig::new(4, 5, 1)],
        bsr: BsrConfig { periodic_ms: None, retx_ms: None },
        sr: vec![SrConfig { id: 0, prohibit_ms: Some(1), trans_max: 8, occasion: Some((2, 0)) }],
        phr: None,
        phr_cells: vec![],
        tags: vec![TagConfig { tag_id: 0, timer_ms: None }],
        drx,
        harq_processes: 16,
    }
}

fn sched(k1: u8, max_tx: u8) -> Scheduler<LinearTbs> {
    let mut t = LinearTbs::default();
    t.set(UE, Dir::Dl, 10);
    t.set(UE, Dir::Ul, 10);
    let cfg = SchedulerConfig {
        n_prb: 20,
        duplex: Duplex::Fdd,
        timing: Timing { k0: 0, k1_min: k1, k1_max: k1, k2_min: 1, k2_max: 1 },
        policy: Policy::RoundRobin,
        max_ues_per_slot: 2,
        sr_grant_bytes: 40,
        harq: HarqConfig { max_tx, ..HarqConfig::default() },
    };
    let mut s = Scheduler::new(cfg, t);
    s.add_ue(UE);
    s
}

/// Pending-bytes buffer standing in for the RLC/PDCP of one UE logical channel.
struct Buf {
    data: Vec<u8>,
}
impl LogicalChannel for Buf {
    fn pending_bytes(&self) -> usize {
        self.data.len()
    }
    fn pull(&mut self, max_pdu: usize) -> Option<Vec<u8>> {
        let n = self.data.len().min(max_pdu);
        (n > 0).then(|| self.data.drain(..n).collect())
    }
}

struct DlOutcome {
    delivered: Vec<(u8, Vec<u8>)>,
    rvs: Vec<u8>,
    pids: Vec<u8>,
    ndis: Vec<bool>,
    flushes: usize,
    retx: u64,
    dropped: u64,
    ue_acks: Vec<bool>,
}

/// Send one DL TB of `payload` bytes. `lose_tx(n)` = transmission number n (1 based) does not reach
/// the receiver; `lose_ack(n)` = the HARQ feedback of transmission n is lost (DTX at the gNB).
fn run_dl(payload: Vec<u8>, needed: u8, max_tx: u8, lose_tx: impl Fn(u8) -> bool, lose_ack: impl Fn(u8) -> bool) -> DlOutcome {
    let mut s = sched(1, max_tx);
    let mut ue = UeMac::new(ue_cfg(None), 0);
    let mut soft = MockSoftCombiner::new(needed);
    let mut uci = MockUci::default();
    let mut tb_store: Vec<Option<Vec<u8>>> = vec![None; 16];
    let mut feedback: Vec<(u64, u8, Option<bool>)> = Vec::new();
    let mut tx_count = [0u8; 16];
    let (mut delivered, mut pids, mut ndis) = (Vec::new(), Vec::new(), Vec::new());
    s.set_dl_buffer(UE, payload.len() as u64 + 2); // + 2-octet MAC subheader
    let mut sent = false;
    for now in 0..40u64 {
        // HARQ feedback due now reaches the gNB before it schedules.
        for &(slot, pid, ack) in feedback.iter().filter(|f| f.0 == now) {
            let _ = slot;
            s.dl_feedback(UE, pid, ack);
        }
        feedback.retain(|f| f.0 != now);
        let sch = s.schedule(now);
        for a in sch.dl {
            if a.new_tx {
                assert!(!sent, "TB must be sent once");
                sent = true;
                let tb = build_pdu(MacDir::Dl, &[SubPdu::Sdu { lcid: 4, data: payload.clone() }], a.meta.tbs_bytes as usize).unwrap();
                tb_store[usize::from(a.pid)] = Some(tb);
                tx_count[usize::from(a.pid)] = 0;
            }
            tx_count[usize::from(a.pid)] += 1;
            let n = tx_count[usize::from(a.pid)];
            // The PHY of the UE knows the TB content only if it decodes; model via the mock's `tb`.
            soft.tb[usize::from(a.pid)] = tb_store[usize::from(a.pid)].clone();
            let received = !lose_tx(n);
            let r = ue.on_dl_tb(now, &DlAssignment { pid: a.pid, ndi: a.ndi, rv: a.rv }, a.ack_slot, &received, &mut soft, &mut uci);
            pids.push(a.pid);
            ndis.push(a.ndi);
            delivered.extend(r.sdus);
            let ack = if lose_ack(n) { None } else { Some(r.ack) };
            feedback.push((a.ack_slot, a.pid, ack));
        }
    }
    DlOutcome {
        delivered,
        rvs: soft.rvs(pids[0]),
        pids,
        ndis,
        flushes: soft.flushes.len(),
        retx: s.stats(UE).dl_retx,
        dropped: s.stats(UE).dl_dropped,
        ue_acks: uci.acks.iter().map(|a| a.1).collect(),
    }
}

#[test]
fn dl_harq_recovers_injected_loss_with_rv_order_0_2_3() {
    let payload: Vec<u8> = (0..150u8).collect();
    // First transmission lost; with soft combining the 2nd (RV2) alone is not enough, the 3rd (RV3) decodes.
    let o = run_dl(payload.clone(), 2, 4, |n| n == 1, |_| false);
    assert_eq!(o.rvs, vec![0, 2, 3], "RV order of the redundancy versions");
    assert_eq!(o.ue_acks, vec![false, false, true]);
    assert_eq!(o.delivered, vec![(4, payload)], "SDU delivered exactly once, bit exact");
    assert_eq!(o.pids, vec![0, 0, 0], "retransmissions stay in the HARQ process");
    assert_eq!(o.ndis, vec![true, true, true], "NDI not toggled for retransmissions");
    assert_eq!(o.flushes, 1, "soft buffer flushed only at the new transmission");
    assert_eq!(o.retx, 2);
}

#[test]
fn dl_harq_four_transmissions_follow_0_2_3_1() {
    let payload = vec![0x5a; 60];
    // needs 4 received transmissions: all four RVs of the sequence are used
    let o = run_dl(payload.clone(), 4, 4, |_| false, |_| false);
    assert_eq!(o.rvs, vec![0, 2, 3, 1]);
    assert_eq!(o.delivered, vec![(4, payload)]);
}

#[test]
fn dl_harq_lost_ack_gives_reack_without_duplicate_delivery() {
    let payload = vec![9; 80];
    // UE decodes at tx 1 but the ACK is lost twice: the gNB retransmits, the UE re-ACKs, nothing is delivered twice.
    let o = run_dl(payload.clone(), 1, 4, |_| false, |n| n <= 2);
    assert_eq!(o.rvs.len(), 1, "decoded TB is not combined again");
    assert_eq!(o.ue_acks, vec![true, true, true]);
    assert_eq!(o.delivered, vec![(4, payload)]);
    assert_eq!(o.retx, 2);
}

#[test]
fn dl_harq_gives_up_after_max_transmissions() {
    let o = run_dl(vec![1; 50], 1, 4, |_| true, |_| false);
    assert!(o.delivered.is_empty());
    assert_eq!(o.rvs, vec![0, 2, 3, 1]);
    assert_eq!(o.dropped, 1, "TB dropped at max_tx, upper layer (RLC) recovers");
    assert_eq!(o.retx, 3);
}

#[test]
fn ul_sr_grant_bsr_and_harq_retransmission_with_injected_crc_failure() {
    let mut s = sched(1, 4);
    let mut ue = UeMac::new(ue_cfg(None), 0);
    let (mut uci, mut rrc, pw) = (MockUci::default(), MockRrc::default(), MockPower::default());
    let mut buf = Buf { data: Vec::new() };
    let data: Vec<u8> = (0..100u8).collect();
    let mut rx_pdus: Vec<Vec<u8>> = Vec::new();
    let mut rvs = Vec::new();
    let mut ul_decoded: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut bsr_seen: Vec<MacCe> = Vec::new();
    let mut crc_fail_first = true;
    for now in 0..60u64 {
        if now == 3 {
            buf.data = data.clone(); // UL data arrives
        }
        let sr_before = uci.srs.len();
        ue.slot(now, &mut [&mut buf as &mut dyn LogicalChannel], &mut uci, &mut rrc, &pw);
        if uci.srs.len() > sr_before {
            s.on_sr(UE);
        }
        for g in s.schedule(now).ul {
            // The UE gets the grant now and transmits at the PUSCH slot (here the same virtual slot).
            let ug = UlGrant {
                harq: UlGrantHarq { pid: g.pid, ndi: g.ndi, rv: g.rv },
                tb_bytes: g.meta.tbs_bytes as usize,
                restrictions: GrantRestrictions::default(),
                pusch_slot: g.pusch_slot,
            };
            let tb = ue.on_ul_grant(now, &ug, &mut [&mut buf as &mut dyn LogicalChannel], &pw).expect("UE transmits");
            assert_eq!(tb.new_tx, g.new_tx);
            if g.new_tx {
                assert_eq!(tb.tb.len(), g.meta.tbs_bytes as usize);
            }
            rvs.push(g.rv);
            if crc_fail_first && g.new_tx && g.reason == sw_nr::mac::scheduler::GrantReason::Data {
                crc_fail_first = false;
                rx_pdus.push(tb.tb.clone());
                s.ul_result(UE, g.pid, false);
                continue;
            }
            if !g.new_tx {
                assert_eq!(&tb.tb, rx_pdus.last().unwrap(), "retransmission repeats the stored MAC PDU");
            }
            s.ul_result(UE, g.pid, true);
            for it in parse_pdu(MacDir::Ul, &tb.tb).unwrap() {
                match it {
                    SubPdu::Sdu { lcid, data } => ul_decoded.push((lcid, data)),
                    SubPdu::Ce(ce @ MacCe::ShortBsr { lcg, bs }) => {
                        // gNB: BSR index -> upper bound estimate of the remaining data
                        s.report_ul_buffer(UE, if bs == 0 { 0 } else { u64::from(sw_nr::mac::ce::bs5_upper(bs)).min(1 << 20) });
                        let _ = lcg;
                        bsr_seen.push(ce);
                    }
                    SubPdu::Ce(ce @ MacCe::LongBsr(_)) => bsr_seen.push(ce),
                    _ => {}
                }
            }
        }
    }
    let _ = bs8_upper(1);
    // Whatever order the grants came in, all 100 bytes arrive exactly once, in order, on LCID 4.
    let all: Vec<u8> = ul_decoded.iter().flat_map(|d| d.1.clone()).collect();
    assert_eq!(all, data);
    assert!(ul_decoded.iter().all(|d| d.0 == 4));
    // The failed new transmission was retransmitted with RV 2 (RV order 0 then 2).
    let first_retx = rvs.iter().position(|&r| r != 0).expect("a retransmission happened");
    assert_eq!(rvs[first_retx], 2);
    assert_eq!(rvs[first_retx - 1], 0);
    assert!(!uci.srs.is_empty(), "SR was signalled on the PUCCH occasion first");
    assert!(rrc.random_access.is_empty());
}

fn drx_cfg(on_ms: u32, cycle_ms: u32) -> DrxConfig {
    DrxConfig {
        mu: 0,
        on_duration_x32: on_ms * 32,
        inactivity_ms: 4,
        harq_rtt_dl_symbols: 14,
        harq_rtt_ul_symbols: 14,
        retx_dl_slots: 4,
        retx_ul_slots: 4,
        long_cycle_ms: cycle_ms,
        start_offset_ms: 0,
        slot_offset_x32: 0,
        short: None,
        harq_processes: 16,
    }
}

/// DL packets every 97 ms for 2 s. Returns (delivered, mean latency slots, UE active fraction).
fn run_drx(drx: Option<DrxConfig>) -> (usize, f64, f64) {
    let mut s = sched(1, 4);
    let mut ue = UeMac::new(ue_cfg(drx.clone()), 0);
    let mut mirror = drx.map(DrxEntity::new);
    let (mut uci, mut rrc, pw) = (MockUci::default(), MockRrc::default(), MockPower::default());
    let mut soft = MockSoftCombiner::new(1);
    let mut buf = Buf { data: Vec::new() };
    let mut arrivals: Vec<u64> = Vec::new();
    let mut lat: Vec<u64> = Vec::new();
    let mut feedback: Vec<(u64, u8, bool)> = Vec::new();
    let mut payloads: Vec<Option<Vec<u8>>> = vec![None; 16];
    let (mut active, mut total) = (0u64, 0u64);
    for now in 0..2000u64 {
        if now % 97 == 5 {
            s.set_dl_buffer(UE, 100);
            arrivals.push(now);
        }
        for &(_, pid, ack) in feedback.iter().filter(|f| f.0 == now) {
            s.dl_feedback(UE, pid, Some(ack));
            if let Some(m) = mirror.as_mut() {
                m.set_dl_decoded(pid, ack);
            }
        }
        feedback.retain(|f| f.0 != now);
        let ue_active = ue.slot(now, &mut [&mut buf as &mut dyn LogicalChannel], &mut uci, &mut rrc, &pw).drx_active;
        let gnb_active = mirror.as_mut().map_or(true, |m| m.advance(now).active);
        assert_eq!(ue_active, gnb_active, "gNB DRX mirror and UE agree in slot {now}");
        s.set_awake(UE, gnb_active);
        active += u64::from(ue_active);
        total += 1;
        for a in s.schedule(now).dl {
            assert!(ue_active, "never scheduled while the UE sleeps (slot {now})");
            if let Some(m) = mirror.as_mut() {
                m.on_pdcch_new_tx(now);
                m.on_dl_assignment(a.pid, a.ack_slot + 1);
            }
            let tb = build_pdu(MacDir::Dl, &[SubPdu::Sdu { lcid: 4, data: vec![1; a.meta.tbs_bytes as usize - 2] }], a.meta.tbs_bytes as usize).unwrap();
            payloads[usize::from(a.pid)] = Some(tb);
            soft.tb[usize::from(a.pid)] = payloads[usize::from(a.pid)].clone();
            let r = ue.on_dl_tb(now, &DlAssignment { pid: a.pid, ndi: a.ndi, rv: a.rv }, a.ack_slot, &true, &mut soft, &mut uci);
            if !r.sdus.is_empty() {
                let t0 = arrivals.iter().rev().find(|&&t| t <= now).copied().unwrap();
                lat.push(now - t0);
            }
            feedback.push((a.ack_slot, a.pid, r.ack));
        }
    }
    let mean = lat.iter().sum::<u64>() as f64 / lat.len().max(1) as f64;
    (lat.len(), mean, active as f64 / total as f64)
}

#[test]
fn drx_saves_power_and_still_delivers_everything() {
    let (n_on, lat_on, act_on) = run_drx(None);
    let (n_drx, lat_drx, act_drx) = run_drx(Some(drx_cfg(4, 40)));
    assert_eq!(n_on, n_drx, "same number of packets delivered");
    assert!(n_drx >= 20);
    assert!((act_on - 1.0).abs() < 1e-9);
    assert!(act_drx < 0.30, "DRX active fraction {act_drx}");
    // Power saving costs latency but bounded by the cycle length (plus HARQ).
    assert!(lat_drx > lat_on);
    assert!(lat_drx < 45.0, "mean latency {lat_drx}");
}
