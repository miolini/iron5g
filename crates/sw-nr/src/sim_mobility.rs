//! WP-17 on the live `SimNetwork` path: UE measurements, event A3, MeasurementReport over SRB1 and an N2-based
//! handover between two gNBs with the UE staying attached (TS 23.502 4.9.1.3, TS 38.413 8.4, TS 38.331 5.3.5.5.2,
//! TS 33.501 6.9.2).
//!
//! Included as a child module of `sim_network` (it needs the private fields of [`SimNetwork`]).
//!
//! Flow of one handover (`SimNetwork::execute_handover`), all message bodies are the real encodings:
//!  1. UE L1 measures both cells, L3 filter and event A3 run in the UE (`mobility::MeasEngine`, configured by an
//!     RRCReconfiguration with `measConfig` that crossed SRB1); the triggered `measurementReport` crosses SRB1/PHY.
//!  2. Source gNB decides (best reported neighbour above `MIN_TARGET_RSRP_DBM`), sends NGAP Handover Required;
//!     the AMF (`AmfNgap`) sends Handover Request to the target gNB (`GnbNgap`), which admits the session and answers
//!     with Handover Request Acknowledge carrying its RRCReconfiguration (`reconfigurationWithSync`, new C-RNTI,
//!     T304, NCC) in the Target-to-Source transparent container; the AMF sends Handover Command.
//!  3. Source sends that RRCReconfiguration to the UE on SRB1. The UE derives K_gNB* (vertical derivation from NH,
//!     TS 33.501 A.11) for the target PCI, re-keys SRB1/DRB1 and answers RRCReconfigurationComplete on the target's
//!     SRB1; the target derives the same key from the NH in its Handover Request.
//!  4. Target sends Handover Notify, the AMF releases the source context; the SMF/UPF path is switched to the target
//!     N3 endpoint (UPF session re-installed with the target's downlink TEID).
//!
//! Xn path (`Mobility::path = HoPath::Xn`, `execute_xn_handover`): XnAP HANDOVER REQUEST / ACKNOWLEDGE (TS 38.423
//! 8.2.1) carry {K_NG-RAN*, NCC} and the target's HandoverCommand; the UE's `RrcUe` runs reconfiguration with sync with
//! T304 from the signalled `t304` (TS 38.331 5.3.5.5.2), contention-free random access on the target in virtual time
//! (PRACH waveform generated and detected with `phy::prach`, RAR MAC PDU over the fixed PDSCH), T304 stopped by the RA
//! success, NGAP Path Switch through `AmfNgap`, XnAP UE CONTEXT RELEASE; on T304 expiry 5.3.5.8.3 revert and
//! re-establishment on the source (`RrcGnb` verifies the shortMAC-I). Xn simplifications: XnAP PDUs in-process (no SCTP,
//! no fabric); the RRCReestablishmentRequest crosses the fixed PUSCH without a CBRA/Msg3 procedure; no XnAP HANDOVER
//! CANCEL after a failure; no SN STATUS TRANSFER; CBRA handover (C-RNTI MAC CE) not modelled; the target's RACH config
//! is the lab SIB1's (not signalled in spCellConfigCommon).
//!
//! Simplifications of the N2 path (PROGRESS.md Q-W17): the N2 handover PDUs are exchanged in-process between `AmfNgap`
//! and the two `GnbNgap` (no SCTP association for the second gNB, not on the sw-fabric); the N2 path runs no random
//! access, so T304 is started and stopped by the Complete there; no data forwarding or SN status transfer (SimNetwork transfers are synchronous, nothing is in flight at the
//! execution instant, bearers restart with fresh PDCP state under the new keys); the transparent source-to-target
//! container carries a one-byte placeholder instead of HandoverPreparationInformation; the lab cells share ARFCN 0 and
//! TAC 1 (no mobility registration update); the UPF address in the N2 SM transfer is an IPv4 placeholder.

use super::*;

use crate::kdf5g::{k_ng_ran_star, NhChain};
use crate::mobility::{measure_cell_dbm, encode_measurement_report, meas_config_reconfiguration, parse_meas_config, rsrp_index_dbm, HoCommand, MeasEngine, MeasReportValues, MeasSpec, RfScenario};
use crate::ngap::msg::{cause_radio, radio, src_to_tgt_container_sessions, tr_setup_request, PduSessionResourceInformation};
use crate::ngap::pdu::peek;
use crate::ngap::proc::{AmfNgap, GnbConfig, GnbNgap, NgEvent, SessionInfo, UeInfo};
use crate::phy::pdsch_link::Rng;
use crate::rrc::engine::V;
use crate::rrc_proc::msg;
use crate::rrc_proc::types::ReconfigWithSync;
use crate::rrc_proc::ue::{derive_security, AsSecurity};

/// The gNB only hands over to a neighbour reported at or above this SS-RSRP (lab policy, not a spec value).
pub const MIN_TARGET_RSRP_DBM: f64 = -112.0;
/// T304 signalled by the target (ms; lab value).
pub const T304_LAB_MS: u32 = 1000;
const TAC: [u8; 3] = [0, 0, 1];
const SOURCE_PCI: u16 = PCI;
/// DL ARFCN used in the K_gNB* derivations: the lab cells share ARFCN 0 (see the module comment).
const LAB_ARFCN_DL: u32 = 0;
const TARGET_PCI: u16 = PCI + 1;

#[derive(Debug, Clone, PartialEq)]
pub struct HandoverRecord {
    pub via: HoPath,
    pub at_ms: u64,
    pub from_pci: u16,
    pub to_pci: u16,
    pub new_c_rnti: u16,
    pub t304_ms: u32,
    /// DL/UL TBs (PHY slots) used from the Handover Command on SRB1 to the UE's RRCReconfigurationComplete at the target.
    pub interruption_slots: u64,
    pub target_dl_teid: u32,
    /// Xn path: (T304 start, random access on the target completed = T304 stop) in virtual ms; preambles sent.
    pub t304_run_ms: Option<(u64, u64)>,
    pub preambles: u8,
}

/// Which handover procedure the source gNB runs (TS 38.300 9.2.3.2 Xn, 9.2.3.3 NG).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoPath {
    N2,
    Xn,
}

/// Target-side settings of the Xn handover (what the target puts in its HandoverCommand) and fault hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XnConfig {
    /// `t304` signalled in reconfigurationWithSync: one of `mobility::T304_MS` (ms50 .. ms10000).
    pub t304_ms: u32,
    /// Dedicated preamble the target allocates (rach-ConfigDedicated CFRA on SSB 0). CBRA handover (Msg3 with a
    /// C-RNTI MAC CE) is not modelled, so the Xn path requires it.
    pub cfra_preamble: u8,
    /// Fault injection: the target detects none of the UE's preambles (UE outside the target's coverage).
    pub target_deaf: bool,
    /// Policy: the target refuses admission with this CauseRadioNetworkLayer index (HANDOVER PREPARATION FAILURE).
    pub refuse: Option<u16>,
}

impl Default for XnConfig {
    fn default() -> Self {
        // Preamble 63: the lab RACH-ConfigCommon omits totalNumberOfRA-Preambles and the CB-preambles-per-SSB split, so
        // no preamble range is reserved for contention-free access (TBD in PROGRESS Q-W17); 63 is the last index.
        XnConfig { t304_ms: T304_LAB_MS, cfra_preamble: 63, target_deaf: false, refuse: None }
    }
}

/// A reconfiguration with sync that failed (T304 expiry) and the re-establishment that followed (TS 38.331 5.3.5.8.3).
#[derive(Debug, Clone, PartialEq)]
pub struct HoFailureRecord {
    pub at_ms: u64,
    pub target_pci: u16,
    pub t304_ms: u32,
    /// (T304 start, T304 expiry) in virtual ms.
    pub t304_run_ms: (u64, u64),
    /// Preambles the MAC sent before it reported the random access problem.
    pub preambles: u8,
    /// Virtual ms at which the MAC reported the random access problem (ignored by RRC while T304 runs).
    pub ra_problem_ms: Option<u64>,
    /// RRCReestablishmentRequest cause index (1 = handoverFailure) and whether the source completed the re-establishment.
    pub reestablishment_cause: Option<i64>,
    pub reestablished: bool,
}

struct CellCtx {
    pci: u16,
    n3: SocketAddr,
}

/// Mobility state of the live network: the room RF, the UE measurement engine, the second gNB and the AMF's N2
/// handover state machine.
pub struct Mobility {
    pub rf: RfScenario,
    pub spec: MeasSpec,
    engine: Option<MeasEngine>,
    cells: [CellCtx; 2],
    serving: usize,
    amf: AmfNgap,
    gnbs: [GnbNgap; 2],
    /// RAN UE NGAP id of the UE at each gNB.
    ran_ids: [u32; 2],
    amf_nh: NhChain,
    ue_sec: AsSecurity,
    rng: Rng,
    next_c_rnti: u16,
    next_tx: u8,
    pub handovers: Vec<HandoverRecord>,
    /// Every NGAP PDU of the handover exchanges, in order, with its message name (for oracle checks).
    pub ngap_trace: Vec<(String, Vec<u8>)>,
    /// Every RRC PDU the handover exchanged: (name, UL=true/DL=false, bytes).
    pub rrc_trace: Vec<(String, bool, Vec<u8>)>,
    pub log: Vec<String>,
    /// Handover procedure of the next execution (default N2, the WP-17 path).
    pub path: HoPath,
    pub xn: XnConfig,
    /// UE RRC entity for the Xn path's reconfiguration with sync, T304 and re-establishment (TS 38.331 5.3.5.5.2,
    /// 5.3.5.8.3, 5.3.7), in RRC_CONNECTED with the UE's AS security.
    rrc_ue: RrcUe,
    /// Random-access configuration of the lab cells (from the lab SIB1, the same for both cells).
    rach: crate::ue_rach::RachParams,
    /// Unused {NCC, NH} pair each gNB received in a Path Switch Request Acknowledge (TS 33.501 6.9.2.3.2).
    gnb_nh: [Option<(u8, [u8; 32])>; 2],
    /// NCC of the K_gNB in use at each gNB.
    gnb_ncc: [u8; 2],
    next_xn_teid: u32,
    /// Every XnAP PDU, in order, with its message name (for oracle checks).
    pub xn_trace: Vec<(String, Vec<u8>)>,
    pub failures: Vec<HoFailureRecord>,
}

impl Mobility {
    pub fn serving_pci(&self) -> u16 {
        self.cells[self.serving].pci
    }
    pub fn gnb(&self, i: usize) -> &GnbNgap {
        &self.gnbs[i]
    }
    /// Policy hooks of the gNBs (e.g. `refuse_handover`).
    pub fn gnb_mut(&mut self, i: usize) -> &mut GnbNgap {
        &mut self.gnbs[i]
    }
    pub fn amf(&self) -> &AmfNgap {
        &self.amf
    }
    pub fn ue_security(&self) -> &AsSecurity {
        &self.ue_sec
    }
    pub fn meas_log(&self) -> Vec<String> {
        self.engine.as_ref().map(|e| e.log.clone()).unwrap_or_default()
    }
}

fn gnb_cfg(i: u32, plmn: [u8; 3]) -> GnbConfig {
    GnbConfig { plmn, gnb_id: i, gnb_id_bits: 22, tac: TAC, nci: u64::from(i), gnb_ip: [192, 0, 2, 10 + i as u8] }
}

impl SimNetwork {
    /// Bring up the second cell and the measurement configuration for the attached UE: the N2 handover plane is
    /// created and the UE's context registered at the source gNB and the AMF; the gNB sends the `measConfig`
    /// RRCReconfiguration and the UE answers with RRCReconfigurationComplete (both over SRB1 and the PHY).
    pub fn enable_mobility(&mut self, rf: RfScenario, spec: MeasSpec) -> R<()> {
        if !self.is_active() {
            return Err(SimNetworkError("mobility needs an attached UE with a PDU session".into()));
        }
        let k_gnb = self.gnb_k_gnb.ok_or_else(|| SimNetworkError("no K_gNB".into()))?;
        let k_amf = self.core.k_amf(RAN_UE).ok_or_else(|| SimNetworkError("no K_AMF".into()))?;
        let ue_k_amf = self.ue.mm_ref().sec.as_ref().map(|s| *s.k_amf()).ok_or_else(|| SimNetworkError("UE has no K_AMF".into()))?;
        let ue_k = self.ue.k_gnb().ok_or_else(|| SimNetworkError("UE has no K_gNB".into()))?;
        let t = self.core.tunnels.get(&RAN_UE).cloned().ok_or_else(|| SimNetworkError("no tunnel".into()))?;

        let g1 = GnbNgap::new(gnb_cfg(1, self.plmn));
        let g2 = GnbNgap::new(gnb_cfg(2, self.plmn));
        let mut amf = AmfNgap::new();
        amf.add_gnb(1, g1.cfg.gnb_id, vec![TAC]);
        amf.add_gnb(2, g2.cfg.gnb_id, vec![TAC]);
        let mut amf_nh = NhChain::new(k_amf, k_gnb);
        let (ncc, nh) = amf_nh.next_hop();
        let info = UeInfo {
            ambr: (1_000_000, 2_000_000),
            sec_cap: [0x4000, 0x4000, 0, 0],
            ncc,
            nh,
            k_amf: None, // the NH chain of this simulation is NhChain (amf_nh)
            guami: (self.plmn, 2, 1, 0),
            allowed: vec![(1, None)],
            sessions: [(1u8, SessionInfo { snssai: (1, None), setup_transfer: tr_setup_request([198, 51, 100, 1], t.uplink_teid, t.qfi, 9), up_policy: None })]
                .into_iter()
                .collect(),
            ho_optional: Default::default(),
        };
        amf.register_ue(1, RAN_UE, AMF_UE, info);
        let mut gnbs = [g1, g2];
        gnbs[0].register_ue(RAN_UE, AMF_UE, &[1]);
        // The UE's RRC entity for the Xn path: RRC_CONNECTED on the source with the AS security of the attach.
        let mut rrc_ue = RrcUe::new(UeCapability::lab_handheld(), BearerProfile::drb_bearer_v1(), UeTimerConfig::lab());
        rrc_ue.connection_request(0).map_err(|e| SimNetworkError(format!("RRC: {e:?}")))?;
        rrc_ue.on_rrc_setup(0);
        rrc_ue.set_cell_context(crate::rrc_proc::ue::ConnContext { c_rnti: C_RNTI, pci: SOURCE_PCI, cell_identity: 1, arfcn_dl: LAB_ARFCN_DL });
        rrc_ue.set_as_security(ue_k, 2, 2, Some(ue_k_amf));
        let sib1 = crate::gnb_sib1::build_lab_sib1_bcch(self.mcc, &self.mnc, 1, 1).map_err(SimNetworkError)?;
        let rach = crate::ue_rach::CellConfig::from_sib1(&sib1.bytes).map_err(|e| SimNetworkError(format!("lab SIB1 RACH: {e:?}")))?.rach;
        let m = Mobility {
            rf,
            spec,
            engine: None,
            cells: [CellCtx { pci: SOURCE_PCI, n3: self.gnb_n3 }, CellCtx { pci: TARGET_PCI, n3: "[fd00::3]:2152".parse().unwrap() }],
            serving: 0,
            amf,
            gnbs,
            ran_ids: [RAN_UE, 0],
            amf_nh,
            ue_sec: AsSecurity { k_gnb: ue_k, ciphering: 2, integrity: 2, ncc: 0, nh: Some(NhChain::new(ue_k_amf, ue_k)) },
            rng: Rng::new(0x17),
            next_c_rnti: C_RNTI + 1,
            next_tx: 1,
            handovers: Vec::new(),
            ngap_trace: Vec::new(),
            rrc_trace: Vec::new(),
            log: Vec::new(),
            path: HoPath::N2,
            xn: XnConfig::default(),
            rrc_ue,
            rach,
            gnb_nh: [None, None],
            gnb_ncc: [0, 0],
            next_xn_teid: 0x6000,
            xn_trace: Vec::new(),
            failures: Vec::new(),
        };
        self.mobility = Some(m);

        // measConfig over SRB1 (DL), applied by the UE, acknowledged (UL).
        let cfg = meas_config_reconfiguration(&spec, 0).map_err(err("measConfig"))?;
        self.mob_mut().rrc_trace.push(("rrcReconfiguration(measConfig)".into(), false, cfg.clone()));
        let tbs = self.gnb_srb.send(&cfg).map_err(err("gNB SRB1"))?;
        let (_, at_ue) = self.air(vec![], tbs)?;
        let rx = at_ue.first().ok_or_else(|| SimNetworkError("measConfig lost".into()))?;
        let ue_spec = parse_meas_config(rx).ok_or_else(|| SimNetworkError("UE could not read measConfig".into()))?;
        self.mob_mut().engine = Some(MeasEngine::new(ue_spec));
        let done = msg::enc_ul_dcch("rrcReconfigurationComplete", Some(0), V::seq(vec![])).map_err(err("RRC"))?;
        self.mob_mut().rrc_trace.push(("rrcReconfigurationComplete".into(), true, done.clone()));
        let tbs = self.ue_srb.send(&done).map_err(err("UE SRB1"))?;
        let (at_gnb, _) = self.air(tbs, vec![])?;
        let (alt, _) = msg::peek_ul_dcch(at_gnb.first().ok_or_else(|| SimNetworkError("Complete lost".into()))?).map_err(err("RRC"))?;
        if alt != "rrcReconfigurationComplete" {
            return Err(SimNetworkError(format!("expected rrcReconfigurationComplete, got {alt}")));
        }
        self.log.push(format!("gNB: measConfig (event A3 offset {} x0.5 dB, hysteresis {} x0.5 dB, TTT {} ms) acknowledged by the UE", spec.a3.offset_half_db, spec.a3.hysteresis_half_db, spec.a3.ttt_ms));
        Ok(())
    }

    fn mob_mut(&mut self) -> &mut Mobility {
        self.mobility.as_mut().expect("mobility enabled")
    }

    /// One measurement occasion at virtual time `now_ms`. Returns the handover if this occasion completed one.
    pub fn mobility_step(&mut self, now_ms: u64) -> R<Option<HandoverRecord>> {
        let Some(m) = self.mobility.as_mut() else { return Ok(None) };
        let (s, o) = (m.cells[m.serving].pci, m.cells[1 - m.serving].pci);
        let (ts, to) = (m.rf.rsrp_dbm(s, now_ms), m.rf.rsrp_dbm(o, now_ms));
        let (Some(ts), Some(to), Some(mut engine)) = (ts, to, m.engine.take()) else { return Ok(None) };
        let ms = measure_cell_dbm(s, ts, &mut m.rng);
        let mn = measure_cell_dbm(o, to, &mut m.rng);
        let report = engine.sample(now_ms, (s, ms), &[(o, mn)]);
        m.engine = Some(engine);
        let Some(report) = report else { return Ok(None) };

        // UE -> gNB: MeasurementReport on SRB1.
        let pdu = encode_measurement_report(&report).map_err(err("measurementReport"))?;
        self.mob_mut().rrc_trace.push(("measurementReport".into(), true, pdu.clone()));
        let tbs = self.ue_srb.send(&pdu).map_err(err("UE SRB1"))?;
        let (at_gnb, _) = self.air(tbs, vec![])?;
        let rx = at_gnb.first().ok_or_else(|| SimNetworkError("measurementReport lost".into()))?;
        let (alt, body) = msg::peek_ul_dcch(rx).map_err(err("RRC"))?;
        let got = (alt == "measurementReport").then(|| msg::crit_ies(&body, alt).ok().and_then(MeasReportValues::from_ie)).flatten();
        let Some(got) = got else { return Err(SimNetworkError(format!("gNB expected a measurementReport, got {alt}"))) };
        self.mob_mut().log.push(format!("gNB: measurementReport measId {} serving PCI {} neighbours {:?}", got.meas_id, got.serving.0, got.neighbours));
        // Decision: best reported neighbour above the lab threshold.
        let best = got.neighbours.iter().filter(|(_, idx)| rsrp_index_dbm(*idx) >= MIN_TARGET_RSRP_DBM).max_by_key(|(_, idx)| *idx);
        let Some(&(target_pci, _)) = best else {
            self.mob_mut().log.push("gNB: no neighbour above the handover threshold, staying".into());
            return Ok(None);
        };
        let tgt = self.mobility.as_ref().unwrap().cells.iter().position(|c| c.pci == target_pci).filter(|&i| i != self.mobility.as_ref().unwrap().serving);
        let Some(tgt) = tgt else { return Ok(None) };
        match self.mobility.as_ref().unwrap().path {
            HoPath::N2 => self.execute_handover(now_ms, tgt),
            HoPath::Xn => self.execute_xn_handover(now_ms, tgt),
        }
    }

    /// Deliver `first` to its destination and everything it triggers until quiet (the in-process N2 of the lab).
    fn ngap_run(&mut self, first: Vec<(usize, bool, Vec<u8>)>) -> Vec<NgEvent> {
        // (gNB index or AMF-from index, to_amf, bytes)
        let m = self.mob_mut();
        let mut queue = alloc::collections::VecDeque::from(first);
        let mut events = Vec::new();
        let mut guard = 0;
        while let Some((g, to_amf, bytes)) = queue.pop_front() {
            guard += 1;
            assert!(guard < 64, "N2 message storm");
            let name = peek(&bytes).map_or("garbage".to_string(), |(k, p)| format!("{p}_{k:?}"));
            m.ngap_trace.push((name, bytes.clone()));
            if to_amf {
                let out = m.amf.handle(g as u32 + 1, &bytes);
                for (to, b) in out.to {
                    queue.push_back((to as usize - 1, false, b));
                }
                events.extend(out.events);
            } else {
                let r = m.gnbs[g].handle(&bytes);
                for b in r.replies {
                    queue.push_back((g, true, b));
                }
                events.extend(r.events);
            }
        }
        events
    }

    fn execute_handover(&mut self, now_ms: u64, tgt: usize) -> R<Option<HandoverRecord>> {
        let slots_start = self.phy.slots;
        let src = self.mobility.as_ref().unwrap().serving;
        let (src_pci, tgt_pci, tgt_n3) = {
            let m = self.mobility.as_ref().unwrap();
            (m.cells[src].pci, m.cells[tgt].pci, m.cells[tgt].n3)
        };
        // Target side: the RRCReconfiguration it will hand over (new C-RNTI, T304, NCC of the NH in the Handover Request).
        let (new_c_rnti, info_ncc, info_nh) = {
            let m = self.mobility.as_mut().unwrap();
            let info = &m.amf.ues[&AMF_UE].info;
            let rnti = m.next_c_rnti;
            m.next_c_rnti += 1;
            (rnti, info.ncc, info.nh)
        };
        let cmd = HoCommand { target_pci: tgt_pci, new_c_rnti, t304_ms: T304_LAB_MS, ncc: info_ncc, cfra: None };
        let tx = {
            let m = self.mob_mut();
            let t = m.next_tx;
            m.next_tx = (m.next_tx + 1) & 3;
            t
        };
        let cmd_pdu = cmd.encode(tx).map_err(err("HO RRCReconfiguration"))?;
        self.mob_mut().gnbs[tgt].ho_command_rrc = Some(cmd_pdu);

        // N2 handover preparation.
        let (src_ran, tgt_gnb_id) = {
            let m = self.mobility.as_ref().unwrap();
            (m.ran_ids[src], m.gnbs[tgt].cfg.gnb_id)
        };
        // Source to Target container with the PDU Session Resource Information List (TS 38.413 V19.4.0 9.3.1.29): session 1's QoS
        // flow with DL forwarding proposed, mapped to DRB 1.
        let qfi = self.gnb_up.as_ref().map_or(1, |u| u.qfi);
        let info = [PduSessionResourceInformation { session: 1, flows: vec![qfi], dl_forwarding: vec![qfi], drbs: vec![(1, vec![qfi])] }];
        let container = src_to_tgt_container_sessions(&[0x00], self.plmn, tgt as u64 + 1, src as u64 + 1, &info);
        let required = self
            .mob_mut()
            .gnbs[src]
            .handover_required(src_ran, (tgt_gnb_id, 22), TAC, cause_radio(radio::NG_INTRA_SYSTEM_HANDOVER_TRIGGERED), &container)
            .map_err(|e| SimNetworkError(format!("Handover Required: {e:?}")))?;
        let ev = self.ngap_run(vec![(src, true, required)]);
        if let Some(cause) = ev.iter().find_map(|e| if let NgEvent::HandoverPreparationFailed { cause, .. } = e { Some(cause.clone()) } else { None }) {
            // 8.4.1.3: the source stays serving; the UE keeps its configuration and will report again after TTT.
            let m = self.mob_mut();
            m.gnbs[tgt].ho_command_rrc = None;
            if let Some(e) = m.engine.as_mut() {
                e.serving_changed();
            }
            m.log.push(format!("N2: Handover Preparation Failure ({cause:?}); UE stays on PCI {src_pci}"));
            return Ok(None);
        }
        let target_ran = ev
            .iter()
            .find_map(|e| if let NgEvent::HandoverAdmitted { target_ran, .. } = e { Some(*target_ran) } else { None })
            .ok_or_else(|| SimNetworkError(format!("handover not admitted: {ev:?}")))?;
        if !ev.iter().any(|e| matches!(e, NgEvent::HandoverCommand { .. })) {
            return Err(SimNetworkError("no Handover Command".into()));
        }
        let rrc = self.mob_mut().gnbs[src].last_command_rrc.clone().ok_or_else(|| SimNetworkError("Handover Command without RRC container".into()))?;
        self.mob_mut().log.push(format!("N2: handover admitted by gNB {} (RAN UE {target_ran}), Handover Command received by the source", tgt + 1));
        // The forwarding tunnels of the Handover Command Transfer (8.4.1.2; no data is forwarded in this simulation).
        let fwd = self.mobility.as_ref().unwrap().gnbs[src].ues.get(&src_ran).map(|u| u.ho.forwarding.clone()).unwrap_or_default();
        if let Some((s, t)) = fwd.first() {
            self.mob_mut().log.push(format!("N2: forwarding offered for session {s}: DL tunnel {:?}, flows {:?}, DRBs {:?}", t.dl_forwarding, t.flows, t.drb_forwarding));
        }

        // Execution: the source forwards the RRCReconfiguration on SRB1 (source keys).
        self.mob_mut().rrc_trace.push(("rrcReconfiguration(reconfigurationWithSync)".into(), false, rrc.clone()));
        let tbs = self.gnb_srb.send(&rrc).map_err(err("gNB SRB1"))?;
        let (_, at_ue) = self.air(vec![], tbs)?;
        let rx = at_ue.first().ok_or_else(|| SimNetworkError("HO RRCReconfiguration lost".into()))?;
        let (ue_tx, ue_cmd) = HoCommand::parse(rx).ok_or_else(|| SimNetworkError("UE: not a handover command".into()))?;
        // UE: T304 starts, K_gNB* by vertical derivation from NH(NCC) for the target PCI.
        let new_sec = {
            let m = self.mobility.as_ref().unwrap();
            derive_security(&m.ue_sec, ue_cmd.ncc, ue_cmd.target_pci, 0).map_err(|e| SimNetworkError(format!("UE key derivation: {e:?}")))?
        };
        // Target gNB: the same key from the NH in the Handover Request.
        let tgt_key = k_ng_ran_star(&info_nh, tgt_pci, 0);
        if new_sec.k_gnb != tgt_key {
            return Err(SimNetworkError("UE and target gNB derived different K_gNB*".into()));
        }
        self.mob_mut().log.push(format!(
            "UE: T304 {} ms started, RRCReconfiguration with sync to PCI {} (C-RNTI {:#x}), K_gNB* derived (NCC {})",
            ue_cmd.t304_ms, ue_cmd.target_pci, ue_cmd.new_c_rnti, ue_cmd.ncc
        ));
        // Both ends restart SRB1/DRB1 (PDCP re-establishment) under the new keys; the C-RNTI/PCI of the PHY change.
        let (ul_tb, dl_tb) = (self.phy.ul_bytes, self.phy.dl_bytes);
        self.ue_srb = Srb1Bearer::new(true, ul_tb);
        self.gnb_srb = Srb1Bearer::new(false, dl_tb);
        self.ue_srb.set_security(Self::rrc_keys(&new_sec.k_gnb, 2));
        self.gnb_srb.set_security(Self::rrc_keys(&tgt_key, 2));
        self.ue_drb = Some(DrbBearer::new(true, Self::up_keys(&new_sec.k_gnb), LCID_DRB1, ul_tb));
        self.gnb_drb = Some(DrbBearer::new(false, Self::up_keys(&tgt_key), LCID_DRB1, dl_tb));
        if let Some(d) = self.phy.dynamic.as_mut() {
            d.set_c_rnti(ue_cmd.new_c_rnti);
            d.cell_id = ue_cmd.target_pci;
        }
        // UE -> target: RRCReconfigurationComplete (MAC random access success stops T304).
        let done = msg::enc_ul_dcch("rrcReconfigurationComplete", Some(ue_tx), V::seq(vec![])).map_err(err("RRC"))?;
        self.mob_mut().rrc_trace.push(("rrcReconfigurationComplete(target)".into(), true, done.clone()));
        let tbs = self.ue_srb.send(&done).map_err(err("UE SRB1"))?;
        let (at_gnb, _) = self.air(tbs, vec![])?;
        let (alt, _) = msg::peek_ul_dcch(at_gnb.first().ok_or_else(|| SimNetworkError("Complete lost at the target".into()))?).map_err(err("RRC"))?;
        if alt != "rrcReconfigurationComplete" {
            return Err(SimNetworkError(format!("target expected rrcReconfigurationComplete, got {alt}")));
        }
        let interruption_slots = self.phy.slots - slots_start;

        // Target -> AMF: Handover Notify; the AMF releases the source.
        let notify = self.mob_mut().gnbs[tgt].handover_notify(target_ran).map_err(|e| SimNetworkError(format!("Handover Notify: {e:?}")))?;
        let ev = self.ngap_run(vec![(tgt, true, notify)]);
        if !ev.iter().any(|e| matches!(e, NgEvent::HandoverCompleted { .. })) {
            return Err(SimNetworkError(format!("handover not completed at the AMF: {ev:?}")));
        }

        // User plane: switch the N3 downlink to the target (UPF session re-installed with the target's TEID).
        let dl_teid = self.mobility.as_ref().unwrap().gnbs[tgt].admitted_teids.iter().rev().find(|(r, s, _)| *r == target_ran && *s == 1).map(|x| x.2).ok_or_else(|| SimNetworkError("no admitted DL TEID".into()))?;
        let old = self.gnb_up.take().ok_or_else(|| SimNetworkError("no gNB user plane".into()))?;
        let mut session = self.core.upf.remove_session(old.uplink_teid).ok_or_else(|| SimNetworkError("UPF session missing".into()))?;
        session.gnb_n3_peer = tgt_n3;
        session.downlink_teid = dl_teid;
        self.core.upf.install_session(session).map_err(|e| SimNetworkError(format!("UPF path switch: {e:?}")))?;
        if let Some(t) = self.core.tunnels.get_mut(&RAN_UE) {
            t.downlink_teid = dl_teid;
        }
        self.gnb_up = Some(GnbUserPlane { uplink_teid: old.uplink_teid, downlink_teid: dl_teid, qfi: old.qfi });
        self.gnb_n3 = tgt_n3;
        self.gnb_k_gnb = Some(tgt_key);

        // Bookkeeping: serving cell, next NH for a later handover, UE security, measurements re-armed.
        {
            let m = self.mob_mut();
            m.serving = tgt;
            m.ran_ids[tgt] = target_ran;
            m.ue_sec = new_sec;
            let (ncc, nh) = m.amf_nh.next_hop();
            if let Some(u) = m.amf.ues.get_mut(&AMF_UE) {
                u.info.ncc = ncc;
                u.info.nh = nh;
            }
            if let Some(e) = m.engine.as_mut() {
                e.serving_changed();
            }
        }
        let rec = HandoverRecord {
            via: HoPath::N2,
            at_ms: now_ms,
            from_pci: src_pci,
            to_pci: tgt_pci,
            new_c_rnti,
            t304_ms: ue_cmd.t304_ms,
            interruption_slots,
            target_dl_teid: dl_teid,
            t304_run_ms: None,
            preambles: 0,
        };
        self.log.push(format!("handover PCI {src_pci} -> {tgt_pci} at {now_ms} ms: {interruption_slots} slots from Handover Command to RRCReconfigurationComplete, N3 path switched (DL TEID {dl_teid:#x})"));
        self.mob_mut().handovers.push(rec.clone());
        Ok(Some(rec))
    }
}

// ------------------------------------------------------------------------------------------------------ Xn handover

/// Slot duration of the lab carrier (30 kHz SCS, mu = 1: 2 slots per 1 ms subframe, TS 38.211 4.3.2) in us.
const SLOT_US: u64 = 500;
/// Slots per 10 ms frame at mu = 1 (TS 38.211 Table 4.3.2-1).
const SLOTS_PER_FRAME: u64 = 20;
/// PRACH occasion of the lab cell (the `ran_core` accelerator's): configuration index 67, subframe 9 slot 1, i.e. slot
/// t_id 19 of the frame, first symbol s_id 0, f_id 0, normal UL carrier; the RA-RNTI follows from it (TS 38.321 5.1.3).
const PRACH_T_ID: u8 = 19;
const PRACH_S_ID: u8 = 0;
/// Detection threshold of `detect_sib1_short_prach_preambles` used by `ran_core` (normalised correlation metric).
const PRACH_DETECT_THRESHOLD: f64 = 0.8;

/// Outcome of the random access on the target while T304 runs.
enum TargetRa {
    /// RA completed at this virtual ms (T304 stopped by RRC); preambles sent.
    Done { at_ms: u64, preambles: u8 },
    /// T304 expired at this virtual ms with the RRC actions of 5.3.5.8.3; MAC random-access problem time if any.
    T304Expired { at_ms: u64, actions: Vec<UeAction>, preambles: u8, ra_problem_ms: Option<u64> },
}

impl SimNetwork {
    /// Handover over Xn (TS 38.300 9.2.3.2, TS 38.423 8.2.1): XnAP HANDOVER REQUEST / ACKNOWLEDGE between the two gNBs,
    /// the target's HandoverCommand forwarded on SRB1, the UE runs reconfiguration with sync with T304 (RrcUe) and
    /// contention-free random access on the target in virtual time; success: RRCReconfigurationComplete on the
    /// target's SRB1, NGAP Path Switch Request/Ack through the AMF, N3 path switch, XnAP UE CONTEXT RELEASE to the source.
    /// T304 expiry: 5.3.5.8.3 revert and RRC re-establishment towards the source cell (`xn_reestablish`).
    fn execute_xn_handover(&mut self, now_ms: u64, tgt: usize) -> R<Option<HandoverRecord>> {
        use crate::kdf5g::{k_gnb_star_horizontal, k_gnb_star_vertical};
        use crate::xnap::{self, from_ngap_sec_cap, HandoverRequest, HandoverRequestAck, XnSession};
        let xerr = |what: &'static str| move |e: xnap::XnError| SimNetworkError(format!("{what}: {e:?}"));
        let slots_start = self.phy.slots;
        let src = self.mobility.as_ref().unwrap().serving;
        let src_key = self.gnb_k_gnb.ok_or_else(|| SimNetworkError("no K_gNB at the source".into()))?;
        let tunnel = self.core.tunnels.get(&RAN_UE).cloned().ok_or_else(|| SimNetworkError("no tunnel".into()))?;
        let (src_pci, tgt_pci, tgt_n3, src_ran, cfg, info, src_nci, tgt_nci, src_ip, tgt_ip) = {
            let m = self.mobility.as_ref().unwrap();
            (
                m.cells[src].pci,
                m.cells[tgt].pci,
                m.cells[tgt].n3,
                m.ran_ids[src],
                m.xn,
                m.amf.ues[&AMF_UE].info.clone(),
                m.gnbs[src].cfg.nci,
                m.gnbs[tgt].cfg.nci,
                m.gnbs[src].cfg.gnb_ip,
                m.gnbs[tgt].cfg.gnb_ip,
            )
        };
        // TS 33.501 6.9.2.3.2: vertical derivation from an unused {NH, NCC} pair, else horizontal from the active K_gNB.
        let (ncc, k_star, how) = {
            let m = self.mob_mut();
            match m.gnb_nh[src].take() {
                Some((ncc, nh)) => (ncc, k_gnb_star_vertical(&nh, tgt_pci, LAB_ARFCN_DL), "vertical"),
                None => (m.gnb_ncc[src], k_gnb_star_horizontal(&src_key, tgt_pci, LAB_ARFCN_DL), "horizontal"),
            }
        };
        let session_type = if tunnel.ue_address.is_ipv4() { 0 } else { 1 };
        let req = HandoverRequest {
            source_ue_id: src_ran,
            cause_radio: xnap::radio::HANDOVER_DESIRABLE_FOR_RADIO_REASONS,
            target_plmn: self.plmn,
            target_nci: tgt_nci,
            guami: info.guami,
            amf_ue_ngap_id: AMF_UE,
            source_cp_address: src_ip.to_vec(),
            sec_cap: info.sec_cap.map(from_ngap_sec_cap),
            k_ng_ran_star: k_star,
            ncc,
            ue_ambr: info.ambr,
            // UL NG-U at the UPF: the same IPv4 placeholder address as the N2 path's SM transfer (module comment)
            sessions: vec![XnSession { id: 1, sst: 1, sd: None, ul_upf: (vec![198, 51, 100, 1], tunnel.uplink_teid), session_type, flows: vec![(tunnel.qfi, 9, 8)], dl_forwarding: Vec::new(), security: None }],
            rrc_context: crate::mobility::handover_preparation_information().map_err(err("HandoverPreparationInformation"))?,
            history: vec![crate::mobility::last_visited_ngran_cell(self.plmn, src_nci, (now_ms / 1000).min(4095) as u16)],
        };
        let req_pdu = req.encode().map_err(xerr("HANDOVER REQUEST"))?;
        self.mob_mut().xn_trace.push(("HandoverRequest".into(), req_pdu.clone()));
        self.mob_mut().log.push(format!("Xn: HANDOVER REQUEST source UE {src_ran} -> gNB {} (K_NG-RAN* {how}, NCC {ncc})", tgt + 1));

        // Target: admission control on the decoded request.
        let got = HandoverRequest::from_pdu(&xnap::decode(&req_pdu).map_err(xerr("target decode"))?).map_err(xerr("target decode"))?;
        if let Some(cause) = cfg.refuse {
            let f = xnap::handover_preparation_failure(got.source_ue_id, cause).map_err(xerr("HANDOVER PREPARATION FAILURE"))?;
            self.mob_mut().xn_trace.push(("HandoverPreparationFailure".into(), f.clone()));
            let back = xnap::decode(&f).map_err(xerr("source decode"))?;
            let m = self.mob_mut();
            m.gnb_nh[src] = None; // the pair was used for this preparation only if vertical; keep NCC
            if let Some(e) = m.engine.as_mut() {
                e.serving_changed();
            }
            m.log.push(format!("Xn: HANDOVER PREPARATION FAILURE (radioNetwork cause {:?}); UE stays on PCI {src_pci}", xnap::failure_cause(&back)));
            return Ok(None);
        }
        let (new_c_rnti, target_ue_id, tx) = {
            let m = self.mob_mut();
            let rnti = m.next_c_rnti;
            m.next_c_rnti += 1;
            let t = m.next_tx;
            m.next_tx = (m.next_tx + 1) & 3;
            (rnti, got.source_ue_id.wrapping_add(1000 * (tgt as u32 + 1)), t)
        };
        // The target uses the received K_NG-RAN* directly as K_gNB and returns the received NCC (6.9.2.3.2).
        let tgt_key = got.k_ng_ran_star;
        let cmd = HoCommand { target_pci: tgt_pci, new_c_rnti, t304_ms: cfg.t304_ms, ncc: got.ncc, cfra: Some((0, cfg.cfra_preamble)) };
        let ack = HandoverRequestAck {
            source_ue_id: got.source_ue_id,
            target_ue_id,
            admitted: got.sessions.iter().map(|s| (s.id, s.flows.iter().map(|f| f.0).collect())).collect(),
            container: cmd.handover_command(tx).map_err(err("HandoverCommand"))?,
            forwarding: Vec::new(),
        };
        let ack_pdu = ack.encode().map_err(xerr("HANDOVER REQUEST ACKNOWLEDGE"))?;
        self.mob_mut().xn_trace.push(("HandoverRequestAcknowledge".into(), ack_pdu.clone()));

        // Source: forward the RRCReconfiguration of the HandoverCommand on SRB1 (source keys).
        let ack = HandoverRequestAck::from_pdu(&xnap::decode(&ack_pdu).map_err(xerr("source decode"))?).map_err(xerr("source decode"))?;
        let rrc = HoCommand::dl_dcch_from_handover_command(&ack.container).map_err(err("HandoverCommand"))?;
        self.mob_mut().log.push(format!("Xn: HANDOVER REQUEST ACKNOWLEDGE from gNB {} (target UE {}), RRCReconfiguration forwarded", tgt + 1, ack.target_ue_id));
        self.mob_mut().rrc_trace.push(("rrcReconfiguration(reconfigurationWithSync, Xn)".into(), false, rrc.clone()));
        let tbs = self.gnb_srb.send(&rrc).map_err(err("gNB SRB1"))?;
        let (_, at_ue) = self.air(vec![], tbs)?;
        let rx = at_ue.first().ok_or_else(|| SimNetworkError("HO RRCReconfiguration lost".into()))?;
        let (ue_tx, ue_cmd) = HoCommand::parse(rx).ok_or_else(|| SimNetworkError("UE: not a handover command".into()))?;
        let cfra = ue_cmd.cfra.ok_or_else(|| SimNetworkError("handover without rach-ConfigDedicated: CBRA handover is not modelled".into()))?;

        // UE RRC: 5.3.5.5.2 (T304 starts with the signalled t304; masterKeyUpdate -> K_gNB*).
        let sync = ReconfigWithSync { target_pci: ue_cmd.target_pci, target_arfcn_dl: LAB_ARFCN_DL, new_c_rnti: ue_cmd.new_c_rnti, t304_ms: ue_cmd.t304_ms, ncc: Some(ue_cmd.ncc), cfra: Some(cfra) };
        let actions = self.mob_mut().rrc_ue.on_reconfiguration_with_sync(now_ms, ue_tx, &sync).map_err(|e| SimNetworkError(format!("UE RRC: {e:?}")))?;
        let ue_key = actions.iter().find_map(|a| if let UeAction::SetSecurity { k_gnb, .. } = a { Some(*k_gnb) } else { None }).ok_or_else(|| SimNetworkError("UE derived no key".into()))?;
        let complete = actions.iter().find_map(|a| if let UeAction::SendDcch(b) = a { Some(b.clone()) } else { None }).ok_or_else(|| SimNetworkError("no RRCReconfigurationComplete".into()))?;
        if ue_key != tgt_key {
            return Err(SimNetworkError("UE and target derived different K_gNB*".into()));
        }
        self.mob_mut().log.push(format!("UE: T304 {} ms started at {now_ms} ms, reconfiguration with sync to PCI {} (C-RNTI {:#x}, CFRA preamble {})", ue_cmd.t304_ms, ue_cmd.target_pci, ue_cmd.new_c_rnti, cfra.1));

        // Lower layers move to the target (keys, C-RNTI, PCI); the source bearers are kept for 5.3.5.8.3.
        let (ul_tb, dl_tb) = (self.phy.ul_bytes, self.phy.dl_bytes);
        let mut t_ue_srb = Srb1Bearer::new(true, ul_tb);
        let mut t_gnb_srb = Srb1Bearer::new(false, dl_tb);
        t_ue_srb.set_security(Self::rrc_keys(&ue_key, 2));
        t_gnb_srb.set_security(Self::rrc_keys(&tgt_key, 2));
        let source = (
            core::mem::replace(&mut self.ue_srb, t_ue_srb),
            core::mem::replace(&mut self.gnb_srb, t_gnb_srb),
            core::mem::replace(&mut self.ue_drb, Some(DrbBearer::new(true, Self::up_keys(&ue_key), LCID_DRB1, ul_tb))),
            core::mem::replace(&mut self.gnb_drb, Some(DrbBearer::new(false, Self::up_keys(&tgt_key), LCID_DRB1, dl_tb))),
        );
        if let Some(d) = self.phy.dynamic.as_mut() {
            d.set_c_rnti(ue_cmd.new_c_rnti);
            d.cell_id = ue_cmd.target_pci;
        }

        match self.xn_random_access(now_ms, tgt_pci, ue_cmd.new_c_rnti, cfra, cfg.target_deaf)? {
            TargetRa::T304Expired { at_ms, actions, preambles, ra_problem_ms } => {
                // 5.3.5.8.3: revert to the source configuration (bearers, keys, C-RNTI/PCI), then re-establishment.
                (self.ue_srb, self.gnb_srb, self.ue_drb, self.gnb_drb) = source;
                if let Some(d) = self.phy.dynamic.as_mut() {
                    d.set_c_rnti(reverted_c_rnti(&actions).unwrap_or(C_RNTI));
                    d.cell_id = src_pci;
                }
                self.mob_mut().log.push(format!("UE: T304 expired at {at_ms} ms ({} ms after the start): reconfiguration with sync failure, back to PCI {src_pci}", at_ms - now_ms));
                self.mob_mut().log.push("Xn: the target's prepared context is not cancelled (XnAP HANDOVER CANCEL not modelled: TBD)".into());
                let (cause, ok) = self.xn_reestablish(at_ms, src, src_key)?;
                let m = self.mob_mut();
                if let Some(e) = m.engine.as_mut() {
                    e.serving_changed();
                }
                m.failures.push(HoFailureRecord {
                    at_ms: now_ms,
                    target_pci: tgt_pci,
                    t304_ms: ue_cmd.t304_ms,
                    t304_run_ms: (now_ms, at_ms),
                    preambles,
                    ra_problem_ms,
                    reestablishment_cause: cause,
                    reestablished: ok,
                });
                Ok(None)
            }
            TargetRa::Done { at_ms, preambles } => {
                // RRCReconfigurationComplete on the target's SRB1 (target keys).
                self.mob_mut().rrc_trace.push(("rrcReconfigurationComplete(target, Xn)".into(), true, complete.clone()));
                let tbs = self.ue_srb.send(&complete).map_err(err("UE SRB1"))?;
                let (at_gnb, _) = self.air(tbs, vec![])?;
                let (alt, _) = msg::peek_ul_dcch(at_gnb.first().ok_or_else(|| SimNetworkError("Complete lost at the target".into()))?).map_err(err("RRC"))?;
                if alt != "rrcReconfigurationComplete" {
                    return Err(SimNetworkError(format!("target expected rrcReconfigurationComplete, got {alt}")));
                }
                let interruption_slots = self.phy.slots - slots_start;
                // NGAP Path Switch (TS 38.413 8.4.4): the target's DL NG-U endpoint; the AMF answers with a fresh {NH, NCC}.
                let dl_teid = {
                    let m = self.mob_mut();
                    let t = m.next_xn_teid;
                    m.next_xn_teid += 1;
                    m.gnbs[tgt].register_ue(target_ue_id, AMF_UE, &[1]);
                    // AmfNgap::on_path_switch advances its stored NCC by one and returns its stored NH (proc.rs 8.4.4.2
                    // simplification): store the pair of the A.10 chain one count back so that it returns {NH, NCC} as computed.
                    let u = m.amf.ues.get_mut(&AMF_UE).unwrap();
                    u.info.ncc = (u.info.ncc + 7) % 8;
                    t
                };
                let sec = crate::ngap::msg::sec_cap(info.sec_cap[0], info.sec_cap[1], info.sec_cap[2], info.sec_cap[3]);
                let psr = self
                    .mob_mut()
                    .gnbs[tgt]
                    .path_switch_request(target_ue_id, AMF_UE, sec, &[(1, crate::ngap::msg::tr_path_switch_request(tgt_ip, dl_teid, &[tunnel.qfi]))])
                    .map_err(|e| SimNetworkError(format!("Path Switch Request: {e:?}")))?;
                let first = self.mobility.as_ref().unwrap().ngap_trace.len();
                let ev = self.ngap_run(vec![(tgt, true, psr)]);
                if !ev.iter().any(|e| matches!(e, NgEvent::PathSwitched { .. })) {
                    return Err(SimNetworkError(format!("path switch failed: {ev:?}")));
                }
                // The target stores the {NH, NCC} of the Path Switch Request Acknowledge for the next handover.
                let new_pair = self.mobility.as_ref().unwrap().ngap_trace[first..].iter().find_map(|(_, b)| match crate::ngap::pdu::decode(b) {
                    Ok(crate::ngap::pdu::Decoded::Msg(p, _)) if p.proc == crate::ngap::ids::PROC_PATH_SWITCH_REQUEST => p.get(crate::ngap::ids::ID_SECURITY_CONTEXT).and_then(|s| {
                        let ncc = s.get("nextHopChainingCount")?.int()? as u8;
                        let nh: [u8; 32] = s.get("nextHopNH")?.bytes()?.try_into().ok()?;
                        Some((ncc, nh))
                    }),
                    _ => None,
                });
                // User plane: N3 downlink to the target.
                let old = self.gnb_up.take().ok_or_else(|| SimNetworkError("no gNB user plane".into()))?;
                let mut session = self.core.upf.remove_session(old.uplink_teid).ok_or_else(|| SimNetworkError("UPF session missing".into()))?;
                session.gnb_n3_peer = tgt_n3;
                session.downlink_teid = dl_teid;
                self.core.upf.install_session(session).map_err(|e| SimNetworkError(format!("UPF path switch: {e:?}")))?;
                if let Some(t) = self.core.tunnels.get_mut(&RAN_UE) {
                    t.downlink_teid = dl_teid;
                }
                self.gnb_up = Some(GnbUserPlane { uplink_teid: old.uplink_teid, downlink_teid: dl_teid, qfi: old.qfi });
                self.gnb_n3 = tgt_n3;
                self.gnb_k_gnb = Some(tgt_key);
                // XnAP UE CONTEXT RELEASE target -> source; the source releases the UE's resources (8.2.7).
                let rel = xnap::ue_context_release(ack.source_ue_id, ack.target_ue_id).map_err(xerr("UE CONTEXT RELEASE"))?;
                xnap::decode(&rel).map_err(xerr("source decode"))?;
                let ue_sec = self.mobility.as_ref().unwrap().rrc_ue.security().cloned().ok_or_else(|| SimNetworkError("UE lost AS security".into()))?;
                {
                    let m = self.mob_mut();
                    m.xn_trace.push(("UEContextRelease".into(), rel));
                    m.gnbs[src].ues.remove(&src_ran);
                    m.serving = tgt;
                    m.ran_ids[tgt] = target_ue_id;
                    m.gnb_ncc[tgt] = got.ncc;
                    m.gnb_nh[tgt] = new_pair;
                    m.ue_sec = ue_sec;
                    m.rrc_ue.ctx.cell_identity = tgt_nci;
                    // the AMF's next unused pair for a later handover (as the N2 bookkeeping)
                    let (n2, nh2) = m.amf_nh.next_hop();
                    if let Some(u) = m.amf.ues.get_mut(&AMF_UE) {
                        u.info.ncc = n2;
                        u.info.nh = nh2;
                    }
                    if let Some(e) = m.engine.as_mut() {
                        e.serving_changed();
                    }
                }
                let rec = HandoverRecord {
                    via: HoPath::Xn,
                    at_ms: now_ms,
                    from_pci: src_pci,
                    to_pci: tgt_pci,
                    new_c_rnti,
                    t304_ms: ue_cmd.t304_ms,
                    interruption_slots,
                    target_dl_teid: dl_teid,
                    t304_run_ms: Some((now_ms, at_ms)),
                    preambles,
                };
                self.log.push(format!(
                    "Xn handover PCI {src_pci} -> {tgt_pci} at {now_ms} ms: RA done after {} ms ({preambles} preamble(s)), T304 stopped, path switched (DL TEID {dl_teid:#x}), next {{NH, NCC}} {:?}",
                    at_ms - now_ms,
                    new_pair.map(|p| p.0)
                ));
                self.mob_mut().handovers.push(rec.clone());
                Ok(Some(rec))
            }
        }
    }

    /// MAC random access on the target SpCell (TS 38.321 5.1, contention-free) in virtual time, slot by slot, with the
    /// UE's RRC timers running: PRACH waveform generated and detected by the target (`phy::prach`), RAR MAC PDU over the
    /// fixed PDSCH allocation. Ends when RRC sees the RA success (T304 stop) or T304 expiry.
    fn xn_random_access(&mut self, start_ms: u64, target_pci: u16, new_c_rnti: u16, cfra: (u8, u8), deaf: bool) -> R<TargetRa> {
        use crate::mac::{encode_random_access_response_transport_block, RandomAccessResponse};
        use crate::phy::prach::{detect_sib1_short_prach_preambles, generate_sib1_short_prach_preamble};
        use crate::ue_rach::{ra_rnti, RaCompletion, RaState, RandomAccess};
        let rach_cfg = crate::gnb_sib1::lab_rach_config_common();
        let (params, seed) = {
            let m = self.mobility.as_ref().unwrap();
            (m.rach.clone(), start_ms ^ u64::from(target_pci))
        };
        let mut rng = Rng::new(seed);
        let mut ra = RandomAccess::new(params);
        ra.begin_with(crate::ra_proc::Initiation::Dedicated { per_ssb: vec![cfra] }, &mut || rng.next_u64() as u32);
        let rnti = ra_rnti(PRACH_S_ID, PRACH_T_ID, 0, 0).ok_or_else(|| SimNetworkError("RA-RNTI".into()))?;
        let first_slot = start_ms * 1000 / SLOT_US;
        let mut pending_rar: Option<(u64, Vec<u8>)> = None;
        let mut ra_problem_ms = None;
        for slot in first_slot..first_slot + 2_000_000 {
            let now_ms = slot * SLOT_US / 1000;
            let s32 = slot as u32;
            // RRC timers first: T304 expiry ends the procedure.
            let acts = self.mob_mut().rrc_ue.tick(now_ms);
            if acts.iter().any(|a| matches!(a, UeAction::RevertToSourceConfig { .. })) {
                return Ok(TargetRa::T304Expired { at_ms: now_ms, actions: acts, preambles: ra.preamble_counter, ra_problem_ms });
            }
            // PRACH occasion: the pending preamble goes on the air; the target correlates it against its root sequences.
            if ra.state == RaState::AwaitPrachSent && slot % SLOTS_PER_FRAME == u64::from(PRACH_T_ID) {
                let sent = ra.out.iter().rev().find(|i| i.kind == ItemKind::UlPrach).map(|i| i.flags).ok_or_else(|| SimNetworkError("no preamble".into()))?;
                ra.out.clear();
                ra.on_prach_sent(&RadioItem::new(ItemKind::DlPrachSent, vec![]).with_slot(s32).with_info(u32::from(PRACH_S_ID) | u32::from(PRACH_T_ID) << 8));
                let pre = generate_sib1_short_prach_preamble(rach_cfg, sent).map_err(err("PRACH preamble"))?;
                let n = pre.samples.len();
                let observed: Vec<Complex64> = (0..n)
                    .map(|bin| {
                        let mut a = Complex64::ZERO;
                        if deaf {
                            return a; // nothing reaches the target's receiver
                        }
                        for (k, x) in pre.samples.iter().enumerate() {
                            let ph = -core::f64::consts::TAU * ((bin * k) % n) as f64 / n as f64;
                            let (c, sn) = (ph.cos(), ph.sin());
                            a.re += x.re * c - x.im * sn;
                            a.im += x.re * sn + x.im * c;
                        }
                        a
                    })
                    .collect();
                let det = detect_sib1_short_prach_preambles(rach_cfg, &observed, PRACH_DETECT_THRESHOLD).map_err(err("PRACH detect"))?;
                match det.first() {
                    Some(d) => {
                        self.mob_mut().log.push(format!("target: preamble {} detected at {now_ms} ms (metric {:.3})", d.preamble_index, d.metric));
                        // Lab scheduler: the RAR goes out in the next slot (inside ra-ResponseWindow). TA 0: no propagation
                        // delay is modelled on this path. The grant is the fixed Msg3 allocation of the PHY.
                        let grant = self.phy.msg3_rar_grant(1, 0)?;
                        let rar = RandomAccessResponse { rapid: d.preamble_index, timing_advance_command: 0, uplink_grant: grant, temporary_c_rnti: new_c_rnti };
                        let tb = encode_random_access_response_transport_block(rar, self.phy.dl_bytes * 8).map_err(|e| SimNetworkError(format!("RAR: {e:?}")))?;
                        pending_rar = Some((slot + 1, tb));
                    }
                    None => self.mob_mut().log.push(format!("target: no preamble detected at {now_ms} ms")),
                }
            }
            if let Some((at, tb)) = pending_rar.clone() {
                if at == slot {
                    pending_rar = None;
                    let rx = self.phy.downlink_fixed(&tb)?;
                    let it = RadioItem::new(ItemKind::DlRar, rx).with_rnti(rnti).with_slot(s32).with_info(self.phy.ul_bytes as u32);
                    ra.on_rar(&it, &mut || rng.next_u64() as u32);
                }
            }
            ra.tick(s32, &mut || rng.next_u64() as u32);
            if let Some(RaCompletion::ContentionFree { .. }) = ra.completion {
                let stopped = self.mob_mut().rrc_ue.on_random_access_success(now_ms);
                if !stopped {
                    return Err(SimNetworkError("RA completed but T304 was not running".into()));
                }
                let log = core::mem::take(&mut ra.log);
                self.mob_mut().log.extend(log);
                return Ok(TargetRa::Done { at_ms: now_ms, preambles: ra.preamble_counter });
            }
            if ra.state == RaState::Failed && ra_problem_ms.is_none() {
                // 5.3.10.3: no RLF while T304 runs; RRC ignores the indication, T304 decides
                ra_problem_ms = Some(now_ms);
                let a = self.mob_mut().rrc_ue.on_random_access_problem(now_ms);
                let log = core::mem::take(&mut ra.log);
                let m = self.mob_mut();
                m.log.extend(log);
                m.log.push(format!("UE MAC: random access problem at {now_ms} ms; RRC actions {a:?} (T304 running)"));
            }
        }
        Err(SimNetworkError("random access on the target did not end".into()))
    }

    /// 5.3.7 after a reconfiguration with sync failure: cell selection finds the source cell, RRCReestablishmentRequest
    /// (UL-CCCH over the fixed PUSCH allocation: SimNetwork has no CBRA/Msg3 path), the source gNB checks the
    /// shortMAC-I with its stored context (`RrcGnb`), RRCReestablishment / Complete on SRB1 under the new K_gNB*.
    /// Returns (reestablishmentCause index, completed).
    fn xn_reestablish(&mut self, now_ms: u64, src: usize, src_key: [u8; 32]) -> R<(Option<i64>, bool)> {
        let (src_pci, src_nci) = {
            let m = self.mobility.as_ref().unwrap();
            (m.cells[src].pci, m.gnbs[src].cfg.nci)
        };
        let cell = crate::rrc_proc::ue::CellInfo { pci: src_pci, cell_identity: src_nci, arfcn_dl: LAB_ARFCN_DL, suitable: true };
        let a = self.mob_mut().rrc_ue.on_cell_selected(now_ms, cell).map_err(|e| SimNetworkError(format!("UE RRC: {e:?}")))?;
        let req = a.iter().find_map(|x| if let UeAction::SendCcch(b) = x { Some(b.clone()) } else { None }).ok_or_else(|| SimNetworkError("no RRCReestablishmentRequest".into()))?;
        let mut tb = req.clone();
        tb.resize(self.phy.ul_bytes, 0);
        let rx = self.phy.uplink_fixed(&tb)?;
        let (_, body) = msg::peek_ul_ccch(&rx[..req.len()]).map_err(err("UL-CCCH"))?;
        let cause = body.path("rrcReestablishmentRequest.reestablishmentCause").and_then(|x| x.int());
        self.mob_mut().rrc_trace.push(("rrcReestablishmentRequest".into(), true, req.clone()));
        // Source gNB RRC with the UE context it kept (keys of the source, the UE's source C-RNTI).
        let c_rnti = self.mobility.as_ref().unwrap().rrc_ue.ctx.c_rnti;
        let mut gnb = RrcGnb::new(GnbCell { pci: src_pci, cell_identity: src_nci, arfcn_dl: LAB_ARFCN_DL }, c_rnti);
        gnb.on_rrc_setup_complete();
        gnb.set_security(src_key, 2, 2, None);
        let crate::rrc_proc::gnb::CcchOutcome::Accept { pdu } = gnb.on_reestablishment_request(&rx[..req.len()]).map_err(|e| SimNetworkError(format!("gNB RRC: {e:?}")))? else {
            self.mob_mut().log.push("source gNB: RRCReestablishmentRequest not accepted (fallback to RRCSetup not modelled here)".into());
            return Ok((cause, false));
        };
        let new_key = gnb.security().map(|s| s.k_gnb).ok_or_else(|| SimNetworkError("gNB has no key".into()))?;
        // RRCReestablishment: SRB1 re-established; the lab sends it without PDCP security and asserts the integrity
        // verdict (the UE derives the key it would check it with from the NCC inside).
        let (ul_tb, dl_tb) = (self.phy.ul_bytes, self.phy.dl_bytes);
        self.ue_srb = Srb1Bearer::new(true, ul_tb);
        self.gnb_srb = Srb1Bearer::new(false, dl_tb);
        self.mob_mut().rrc_trace.push(("rrcReestablishment".into(), false, pdu.clone()));
        let tbs = self.gnb_srb.send(&pdu).map_err(err("gNB SRB1"))?;
        let (_, at_ue) = self.air(vec![], tbs)?;
        let rx = at_ue.first().ok_or_else(|| SimNetworkError("RRCReestablishment lost".into()))?;
        let a = self.mob_mut().rrc_ue.on_dl_dcch(now_ms, rx, true).map_err(|e| SimNetworkError(format!("UE RRC: {e:?}")))?.unwrap_or_default();
        let ue_key = a.iter().find_map(|x| if let UeAction::SetSecurity { k_gnb, .. } = x { Some(*k_gnb) } else { None }).ok_or_else(|| SimNetworkError("UE derived no key".into()))?;
        if ue_key != new_key {
            return Err(SimNetworkError("UE and source gNB derived different K_gNB* at re-establishment".into()));
        }
        let complete = a.iter().find_map(|x| if let UeAction::SendDcch(b) = x { Some(b.clone()) } else { None }).ok_or_else(|| SimNetworkError("no RRCReestablishmentComplete".into()))?;
        self.ue_srb.set_security(Self::rrc_keys(&ue_key, 2));
        self.gnb_srb.set_security(Self::rrc_keys(&new_key, 2));
        self.mob_mut().rrc_trace.push(("rrcReestablishmentComplete".into(), true, complete.clone()));
        let tbs = self.ue_srb.send(&complete).map_err(err("UE SRB1"))?;
        let (at_gnb, _) = self.air(tbs, vec![])?;
        let ev = gnb.on_ul_dcch(at_gnb.first().ok_or_else(|| SimNetworkError("Complete lost".into()))?).map_err(|e| SimNetworkError(format!("gNB RRC: {e:?}")))?;
        let ok = matches!(ev, GnbEvent::ReestablishmentComplete { .. });
        // DRB1 continues under the new keys (its resumption by the next RRCReconfiguration is not modelled).
        self.ue_drb = Some(DrbBearer::new(true, Self::up_keys(&ue_key), LCID_DRB1, ul_tb));
        self.gnb_drb = Some(DrbBearer::new(false, Self::up_keys(&new_key), LCID_DRB1, dl_tb));
        self.gnb_k_gnb = Some(new_key);
        let ue_sec = self.mobility.as_ref().unwrap().rrc_ue.security().cloned().ok_or_else(|| SimNetworkError("UE lost AS security".into()))?;
        self.mob_mut().ue_sec = ue_sec;
        self.mob_mut().log.push(format!("UE: RRC re-establishment on PCI {src_pci} (cause {cause:?}) completed: {ok}"));
        Ok((cause, ok))
    }
}

/// The C-RNTI the 5.3.5.8.3 actions revert to.
fn reverted_c_rnti(a: &[UeAction]) -> Option<u16> {
    a.iter().find_map(|x| if let UeAction::RevertToSourceConfig { c_rnti, .. } = x { Some(*c_rnti) } else { None })
}

#[cfg(test)]
mod xn_tests {
    use super::*;
    use crate::milenage::derive_opc;
    use crate::mobility::{MeasSpec, RfScenario};
    use crate::rrc::oracle::{dissect, tshark_available};

    fn net() -> SimNetwork {
        let k = [0x46; 16];
        let sub = Subscriber { supi: "001010000000001".into(), k, opc: derive_opc(&k, &[0xcd; 16]) };
        let id = InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0; 4], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
        let mut n = SimNetwork::new(sub, id, 0).unwrap();
        n.attach(PduSessionType::Ipv6).unwrap();
        n.enable_mobility(RfScenario::two_cells(PCI, PCI + 1, 30.0), MeasSpec::lab()).unwrap();
        n
    }

    fn v6(src: core::net::Ipv6Addr, dst: core::net::Ipv6Addr, tag: u8) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0, 0, 208, 58, 64];
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        p.extend_from_slice(&[128, 0, 0, 0, 0, 1, 0, tag]);
        p.extend((0..200).map(|i: usize| (i as u8).wrapping_mul(31).wrapping_add(tag)));
        p
    }

    fn echo(n: &mut SimNetwork, tag: u8) -> bool {
        let ue: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let up = v6(ue, dst, tag);
        if n.send_uplink(&up).ok().flatten().as_ref() != Some(&up) {
            return false;
        }
        let down = v6(dst, ue, tag);
        n.deliver_downlink(&down).ok() == Some(vec![down])
    }

    /// Walk until the first handover attempt (success or failure); echo every 200 ms.
    fn walk(n: &mut SimNetwork) -> (u64, u32) {
        let (mut t, mut failed) = (0u64, 0u32);
        while t <= 20_000 {
            n.mobility_step(t).unwrap();
            let m = n.mobility.as_ref().unwrap();
            if !m.handovers.is_empty() || !m.failures.is_empty() {
                return (t, failed);
            }
            if t % 200 == 0 && !echo(n, (t / 200) as u8) {
                failed += 1;
            }
            t += 40;
        }
        panic!("no handover attempt: {:#?}", n.mobility.as_ref().unwrap().log);
    }

    fn xn_oracle(m: &Mobility) {
        let names: Vec<&str> = m.xn_trace.iter().map(|(n, _)| n.as_str()).collect();
        for (name, pdu) in &m.xn_trace {
            crate::xnap::tests::tshark_check(name, pdu, &[]);
        }
        for (name, pdu) in &m.ngap_trace {
            crate::ngap::oracle::check(name, pdu, &[]);
        }
        if tshark_available() {
            for (name, ul, pdu) in &m.rrc_trace {
                let d = match (name.as_str(), ul) {
                    ("rrcReestablishmentRequest", _) => "nr-rrc.ul.ccch",
                    (_, true) => "nr-rrc.ul.dcch",
                    (_, false) => "nr-rrc.dl.dcch",
                };
                dissect(d, &[pdu.clone()]).unwrap_or_else(|e| panic!("{name}: {e}"));
            }
        }
        eprintln!("XnAP PDUs {names:?}\nlog:\n{}", m.log.join("\n"));
    }

    /// Xn handover success path: XnAP HANDOVER REQUEST/ACK, RRCReconfiguration with reconfigurationWithSync and CFRA,
    /// T304 started with the signalled value, PRACH detected by the target, RAR, T304 stopped by the RA success, the
    /// Complete on the target, NGAP Path Switch, N3 switched, XnAP UE CONTEXT RELEASE; the session survives.
    #[test]
    fn xn_handover_completes_with_cfra_and_t304_stop() {
        let mut n = net();
        {
            let m = n.mobility.as_mut().unwrap();
            m.path = HoPath::Xn;
            m.xn.t304_ms = 200; // ms200 of the enumeration
        }
        let k_before = n.gnb_k_gnb.unwrap();
        assert!(echo(&mut n, 1));
        let (_, failed) = walk(&mut n);
        assert_eq!(failed, 0, "every echo before the handover answered");
        let m = n.mobility.as_ref().unwrap();
        assert!(m.failures.is_empty(), "{:#?}", m.log);
        let rec = m.handovers[0].clone();
        assert_eq!((rec.via, rec.from_pci, rec.to_pci, rec.t304_ms), (HoPath::Xn, PCI, PCI + 1, 200));
        let (start, stop) = rec.t304_run_ms.unwrap();
        assert!(stop > start && stop - start < 200, "RA done within T304: {start}..{stop}");
        assert_eq!(rec.preambles, 1, "first preamble answered");
        assert!(!m.rrc_ue.timers().is_running(crate::rrc_proc::types::TimerId::T304), "T304 stopped");
        assert_eq!(m.serving_pci(), PCI + 1);
        // keys: horizontal K_NG-RAN* (no unused NH at the source after the attach), UE and target agree
        let k_star = crate::kdf5g::k_gnb_star_horizontal(&k_before, PCI + 1, LAB_ARFCN_DL);
        assert_eq!(n.gnb_k_gnb.unwrap(), k_star);
        assert_eq!(m.ue_security().k_gnb, k_star);
        // the target keeps the {NH, NCC = 1} of the Path Switch Request Acknowledge for the next handover
        assert_eq!(m.gnb_nh[1].map(|p| p.0), Some(1));
        assert_eq!(m.amf().ues[&AMF_UE].gnb, 2, "AMF moved the UE to gNB 2");
        assert!(m.gnb(0).ues.is_empty(), "source released the context on XnAP UE CONTEXT RELEASE");
        let names: Vec<&str> = m.xn_trace.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["HandoverRequest", "HandoverRequestAcknowledge", "UEContextRelease"]);
        assert!(m.log.iter().any(|l| l.contains("preamble 63 detected")), "{:#?}", m.log);
        assert!(m.log.iter().any(|l| l.contains("contention-free random access completed")), "{:#?}", m.log);
        xn_oracle(m);
        assert_eq!(n.gnb_n3, "[fd00::3]:2152".parse::<SocketAddr>().unwrap());
        assert!(echo(&mut n, 250), "session survives the Xn handover");
    }

    /// T304 expiry path: the target never detects the UE's dedicated preamble; the MAC gives up after preambleTransMax
    /// (ignored by RRC while T304 runs), T304 expires exactly t304 after the start, the UE reverts to the source and
    /// re-establishes there with cause handoverFailure; the session continues on the source cell.
    #[test]
    fn xn_handover_t304_expiry_reestablishes_on_the_source() {
        let mut n = net();
        {
            let m = n.mobility.as_mut().unwrap();
            m.path = HoPath::Xn;
            m.xn.t304_ms = 500; // ms500: longer than the MAC's preambleTransMax n3 attempts take here
            m.xn.target_deaf = true;
        }
        let k_before = n.gnb_k_gnb.unwrap();
        walk(&mut n);
        let m = n.mobility.as_ref().unwrap();
        assert!(m.handovers.is_empty());
        let f = m.failures[0].clone();
        assert_eq!(f.t304_ms, 500);
        assert_eq!(f.t304_run_ms.1 - f.t304_run_ms.0, 500, "expiry exactly t304 after the start (virtual time)");
        let problem = f.ra_problem_ms.expect("MAC reported a random access problem first");
        assert!(problem < f.t304_run_ms.1, "RA problem at {problem} ms before T304 expiry");
        assert_eq!(f.preambles, 4, "preambleTransMax n3: counter reaches 3 + 1");
        assert_eq!(f.reestablishment_cause, Some(1), "reestablishmentCause handoverFailure");
        assert!(f.reestablished);
        assert_eq!(m.serving_pci(), PCI, "back on the source");
        let r = m.rrc_ue.vars.rlf_report.clone().unwrap();
        assert_eq!((r.cause, r.pci), (crate::rrc_proc::types::RlfCause::HandoverFailure, PCI + 1));
        // re-establishment key: horizontal K_gNB* of the source cell from the source K_gNB (NCC 0)
        assert_eq!(n.gnb_k_gnb.unwrap(), crate::kdf5g::k_gnb_star_horizontal(&k_before, PCI, LAB_ARFCN_DL));
        assert_eq!(m.ue_security().k_gnb, n.gnb_k_gnb.unwrap());
        assert_eq!(m.amf().ues[&AMF_UE].gnb, 1, "no path switch");
        assert!(m.log.iter().any(|l| l.contains("no preamble detected")), "{:#?}", m.log);
        let names: Vec<&str> = m.xn_trace.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["HandoverRequest", "HandoverRequestAcknowledge"]);
        xn_oracle(m);
        if tshark_available() {
            let req = &m.rrc_trace.iter().find(|t| t.0 == "rrcReestablishmentRequest").unwrap().2;
            let t = dissect("nr-rrc.ul.ccch", &[req.clone()]).unwrap().remove(0);
            assert!(t.contains("reestablishmentCause: handoverFailure") && t.contains("physCellId: 321"), "{t}");
        }
        assert!(echo(&mut n, 251), "session continues on the source after the re-establishment");
    }

    #[test]
    fn xn_preparation_failure_keeps_the_ue_on_the_source() {
        let mut n = net();
        {
            let m = n.mobility.as_mut().unwrap();
            m.path = HoPath::Xn;
            m.xn.refuse = Some(crate::xnap::radio::NO_RADIO_RESOURCES_AVAILABLE_IN_TARGET_CELL);
        }
        let mut t = 0;
        while t <= 13_000 && !n.mobility.as_ref().unwrap().xn_trace.iter().any(|x| x.0 == "HandoverPreparationFailure") {
            n.mobility_step(t).unwrap();
            t += 40;
        }
        let m = n.mobility.as_ref().unwrap();
        assert!(m.handovers.is_empty() && m.failures.is_empty());
        assert_eq!(m.serving_pci(), PCI);
        xn_oracle(m);
        assert!(echo(&mut n, 9));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
