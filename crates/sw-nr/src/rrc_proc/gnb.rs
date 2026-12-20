//! gNB-side RRC for one UE (TS 38.331 V19.4.0 clause 5, network side) and
//! configuration generation for SRBs and DRBs (clauses 5.3.5, 5.3.7, 5.3.8,
//! 5.3.13, 5.6.1, 5.3.6). `std` only (rule: gNB code is std).
//!
//! Configuration values below that the specification leaves to the network
//! (logical channel priority, PBR, t-Reassembly, ...) are lab choices, named
//! as such; the values that must agree with the UE data plane
//! ([`BearerProfile`]) are fixed by it.

use super::cap::{self, UeNrCapabilityInfo};
use super::config::{BearerProfile, RadioConfig, RlfTimers};
use super::msg::{self, bits, int};
use super::types::*;
use super::ue::{derive_security, mac_i_16, AsSecurity};
use crate::rrc::engine::V;

/// The serving cell as the gNB knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct GnbCell {
    pub pci: u16,
    pub cell_identity: u64,
    pub arfcn_dl: u32,
}

/// A DRB to set up for a PDU session (one QoS flow, default DRB).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrbSpec {
    pub drb_id: u8,
    pub pdu_session_id: u8,
    pub qfi: u8,
    pub lcid: u8,
}

/// Lab values of the DRB radio configuration: what `drb_bearer::DrbBearer`
/// implements (UM 12-bit, PDCP 18-bit, no ROHC, SDAP header absent) plus
/// network-chosen parameters the bearer does not consume yet. These are not
/// spec constants. Enumerator indices refer to the ASN.1 enumerations.
pub mod lab {
    /// `DiscardTimer infinity`.
    pub const DISCARD_TIMER_INFINITY: u32 = 15;
    /// `PDCP-Config t-Reordering ms100` (= `drb_bearer::T_REORDERING_SLOTS`, 200 slots of 0.5 ms).
    pub const T_REORDERING_MS100: u32 = 14;
    /// `T-Reassembly ms50`.
    pub const T_REASSEMBLY_MS50: u32 = 10;
    /// `LogicalChannelConfig priority`.
    pub const LC_PRIORITY: i64 = 4;
    /// `PrioritisedBitRate infinity`.
    pub const PBR_INFINITY: u32 = 15;
    /// `BucketSizeDuration ms100`.
    pub const BSD_MS100: u32 = 4;
    /// Logical channel group of the DRB (LCG 0 is left for the SRBs).
    pub const LCG: i64 = 1;
}

/// Enumerator index of PDCP `t-Reordering` `ms<ms>` (`None` when the enumeration has no such value).
pub fn t_reordering_index(ms: u32) -> Option<u32> {
    match &crate::rrc::ies_common::T_REORDERING {
        crate::rrc::engine::Ty::Enum(d) => d.names.iter().position(|n| *n == format!("ms{ms}")).map(|i| i as u32),
        _ => None,
    }
}

fn drb_to_add_mod(d: &DrbSpec, t_reordering_ms: Option<u32>) -> V {
    V::seq(vec![
        (
            "cnAssociation",
            V::choice(
                "sdap-Config",
                V::seq(vec![
                    ("pdu-Session", int(i64::from(d.pdu_session_id))),
                    ("sdap-HeaderDL", V::Enum(1)),
                    ("sdap-HeaderUL", V::Enum(1)),
                    ("defaultDRB", V::Bool(true)),
                    ("mappedQoS-FlowsToAdd", V::List(vec![int(i64::from(d.qfi))])),
                ]),
            ),
        ),
        ("drb-Identity", int(i64::from(d.drb_id))),
        (
            "pdcp-Config",
            V::seq(vec![
                (
                    "drb",
                    V::seq(vec![
                        ("discardTimer", V::Enum(lab::DISCARD_TIMER_INFINITY)),
                        ("pdcp-SN-SizeUL", V::Enum(1)),
                        ("pdcp-SN-SizeDL", V::Enum(1)),
                        ("headerCompression", V::choice("notUsed", V::Null)),
                    ]),
                ),
                ("t-Reordering", V::Enum(t_reordering_ms.and_then(t_reordering_index).unwrap_or(lab::T_REORDERING_MS100))),
            ]),
        ),
    ])
}

fn rlc_bearer_for_drb(d: &DrbSpec) -> V {
    V::seq(vec![
        ("logicalChannelIdentity", int(i64::from(d.lcid))),
        ("servedRadioBearer", V::choice("drb-Identity", int(i64::from(d.drb_id)))),
        (
            "rlc-Config",
            V::choice(
                "um-Bi-Directional",
                V::seq(vec![
                    ("ul-UM-RLC", V::seq(vec![("sn-FieldLength", V::Enum(1))])),
                    ("dl-UM-RLC", V::seq(vec![("sn-FieldLength", V::Enum(1)), ("t-Reassembly", V::Enum(lab::T_REASSEMBLY_MS50))])),
                ]),
            ),
        ),
        (
            "mac-LogicalChannelConfig",
            V::seq(vec![(
                "ul-SpecificParameters",
                V::seq(vec![
                    ("priority", int(lab::LC_PRIORITY)),
                    ("prioritisedBitRate", V::Enum(lab::PBR_INFINITY)),
                    ("bucketSizeDuration", V::Enum(lab::BSD_MS100)),
                    ("logicalChannelGroup", int(lab::LCG)),
                    ("schedulingRequestID", int(0)),
                    ("logicalChannelSR-Mask", V::Bool(false)),
                    ("logicalChannelSR-DelayTimerApplied", V::Bool(false)),
                ]),
            )]),
        ),
    ])
}

/// `ServingCellConfig` carrying the HARQ fields of `h` (TS 38.331 6.3.2, Rel-17 NTN extension groups): `uplinkConfig`
/// `pusch-ServingCellConfig` (`nrofHARQ-ProcessesForPUSCH-r17`, `uplinkHARQ-mode-r17`) and `pdsch-ServingCellConfig`
/// (`downlinkHARQ-FeedbackDisabled-r17`, `nrofHARQ-ProcessesForPDSCH-v1700`); `tag-Id` 0 (the one TAG of the cell).
fn harq_serving_cell_config(h: &super::config::HarqConfig) -> V {
    let bm = |b: u32| V::choice("setup", V::Bits(b.to_be_bytes().to_vec(), 32));
    let mut pusch = Vec::new();
    if h.ul_processes == 32 {
        pusch.push(("nrofHARQ-ProcessesForPUSCH-r17", V::Enum(0)));
    }
    pusch.push(("uplinkHARQ-mode-r17", bm(h.ul_mode_a)));
    let mut pdsch = vec![("downlinkHARQ-FeedbackDisabled-r17", bm(h.dl_feedback_disabled))];
    if h.dl_processes == 32 {
        pdsch.push(("nrofHARQ-ProcessesForPDSCH-v1700", V::Enum(0)));
    }
    V::seq(vec![
        ("uplinkConfig", V::seq(vec![("pusch-ServingCellConfig", V::choice("setup", V::seq(pusch)))])),
        ("pdsch-ServingCellConfig", V::choice("setup", V::seq(pdsch))),
        ("tag-Id", int(0)),
    ])
}

fn rlc_bearer_for_srb2() -> V {
    V::seq(vec![("logicalChannelIdentity", int(2)), ("servedRadioBearer", V::choice("srb-Identity", int(2)))])
}

/// What an RRCReconfiguration should change.
#[derive(Debug, Clone, Default)]
pub struct ReconfigRequest {
    pub add_srb2: bool,
    pub add_drbs: Vec<DrbSpec>,
    pub release_drbs: Vec<u8>,
    /// Dedicated NAS messages (e.g. PDU Session Establishment Accept).
    pub nas: Vec<Vec<u8>>,
    pub rlf_timers: Option<RlfTimers>,
    /// PDCP `t-Reordering` (ms) of the DRBs added by this reconfiguration; `None` = the lab ms100. Must be a value of the
    /// enumeration (TS 38.331 V19.4.0 PDCP-Config); another value falls back to ms100.
    pub pdcp_t_reordering_ms: Option<u32>,
    /// `masterKeyUpdate`: (keySetChangeIndicator, nextHopChainingCount).
    pub master_key_update: Option<(bool, u8)>,
    /// NR NTN cell: the SpCell's HARQ configuration (32 processes, DL feedback disabled / UL HARQ mode per process).
    pub harq: Option<super::config::HarqConfig>,
    /// Bandwidth parts of the SpCell besides the initial one, with the first active BWP and the inactivity timer.
    pub bwp: Option<super::config::BwpPlan>,
    /// Current DRBs to re-establish (drb-Identity, LCID of its RLC bearer): `reestablishPDCP` in drb-ToAddModList
    /// (5.3.5.6.5) and `reestablishRLC` in rlc-BearerToAddModList (5.3.5.5.4); the first RRCReconfiguration after an RRC
    /// re-establishment, which also resumes the suspended DRBs (5.3.5.3).
    pub reestablish_drbs: Vec<(u8, u8)>,
}

/// Events the gNB learns from a UL-DCCH message.
#[derive(Debug, Clone, PartialEq)]
pub enum GnbEvent {
    ReconfigurationComplete { tx: u8, added_drbs: Vec<u8>, released_drbs: Vec<u8> },
    CapabilityInformation(Vec<UeNrCapabilityInfo>),
    ReestablishmentComplete { conn_est_fail_info: bool, rlf_info: bool },
    ResumeComplete,
    CounterCheckResponse(Vec<(u8, u32, u32)>),
    FailureInformation { cell_group_id: u8, lcid: u8 },
    MeasurementReport(V),
    Other(&'static str),
}

/// What to do after an RRCReestablishmentRequest / RRCResumeRequest.
#[derive(Debug, Clone, PartialEq)]
pub enum CcchOutcome {
    /// DL-DCCH message (RRCReestablishment / RRCResume) to send on SRB1 with the new keys.
    Accept { pdu: Vec<u8> },
    /// Context unknown or verification failed: fall back to RRCSetup (5.3.7, 5.3.13.7).
    FallbackToSetup,
    /// RRCRelease back to RRC_INACTIVE / RRC_IDLE (resume refused).
    Release { pdu: Vec<u8> },
}

/// How to release the UE (5.3.8.2).
#[derive(Debug, Clone, PartialEq)]
pub enum ReleaseRequest {
    Idle { wait_time_s: Option<u8> },
    Redirect(Redirect),
    Suspend { full_i_rnti: [u8; 5], ran_paging_cycle: u32, t380_index: Option<u32>, wait_time_s: Option<u8> },
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct PendingReconf {
    tx: u8,
    after: RadioConfig,
    added: Vec<u8>,
    released: Vec<u8>,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct GnbInactive {
    full_i_rnti: [u8; 5],
    ncc: u8,
    config: RadioConfig,
    sec: AsSecurity,
    c_rnti: u16,
    pci: u16,
}

/// Per-UE gNB RRC entity. Saved in snapshots (a restored gNB must keep its
/// RRC state, security and radio configuration: PROGRESS Q-snapshot RRC).
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RrcGnb {
    pub cell: GnbCell,
    pub c_rnti: u16,
    pub state: RrcState,
    sec: Option<AsSecurity>,
    config: RadioConfig,
    next_tx: u8,
    pending: Vec<PendingReconf>,
    pub capabilities: Vec<UeNrCapabilityInfo>,
    inactive: Option<GnbInactive>,
    counter_msb: Vec<(u8, u32, u32)>,
    pub log: Vec<String>,
    /// Test aid: when `Some`, every DL-DCCH PDU built and every UL-DCCH PDU
    /// accepted here is recorded (`true` = downlink).
    #[cfg_attr(feature = "snap", snap(skip))]
    pub trace: Option<Vec<(bool, Vec<u8>)>>,
}

impl Default for RrcGnb {
    fn default() -> Self {
        RrcGnb::new(GnbCell { pci: 0, cell_identity: 0, arfcn_dl: 0 }, 0)
    }
}

fn tx_check(t: u8) -> u8 {
    t & 3
}

impl RrcGnb {
    /// The initial BWPs of this cell (as its SIB1 has them): needed before a bandwidth part plan can be configured.
    pub fn set_initial_bwp(&mut self, i: Option<super::config::InitialBwp>) {
        self.config.initial_bwp = i;
    }

    pub fn new(cell: GnbCell, c_rnti: u16) -> Self {
        RrcGnb { cell, c_rnti, state: RrcState::Idle, sec: None, config: RadioConfig::default(), next_tx: 0, pending: Vec::new(), capabilities: Vec::new(), inactive: None, counter_msb: Vec::new(), log: Vec::new(), trace: None }
    }

    /// RRCSetupComplete received: RRC_CONNECTED with the default SRB1.
    pub fn on_rrc_setup_complete(&mut self) {
        self.state = RrcState::Connected;
        self.config = RadioConfig::after_setup();
    }

    pub fn set_security(&mut self, k_gnb: [u8; 32], ciphering: u8, integrity: u8, k_amf: Option<[u8; 32]>) {
        let nh = k_amf.map(|k| crate::kdf5g::NhChain::new(k, k_gnb));
        self.sec = Some(AsSecurity { k_gnb, ciphering, integrity, ncc: 0, nh });
    }

    pub fn security(&self) -> Option<&AsSecurity> {
        self.sec.as_ref()
    }

    /// The configuration the UE has acknowledged.
    pub fn config(&self) -> &RadioConfig {
        &self.config
    }

    fn dl(&mut self, pdu: Result<Vec<u8>, RrcProcError>) -> Result<Vec<u8>, RrcProcError> {
        if let (Some(t), Ok(p)) = (self.trace.as_mut(), pdu.as_ref()) {
            t.push((true, p.clone()));
        }
        pdu
    }

    fn alloc_tx(&mut self) -> u8 {
        let t = self.next_tx;
        self.next_tx = tx_check(self.next_tx + 1);
        t
    }

    /// `radioBearerConfig` + `masterCellGroup` + NAS for `req` as RRCReconfiguration-IEs.
    pub fn reconfiguration_ies(req: &ReconfigRequest) -> V {
        let mut rbc = Vec::new();
        if req.add_srb2 {
            rbc.push(("srb-ToAddModList", V::List(vec![V::seq(vec![("srb-Identity", int(2))])])));
        }
        if !req.add_drbs.is_empty() || !req.reestablish_drbs.is_empty() {
            let mut l: Vec<V> = req.add_drbs.iter().map(|d| drb_to_add_mod(d, req.pdcp_t_reordering_ms)).collect();
            // modification of a current DRB: drb-Identity + reestablishPDCP only (cnAssociation / pdcp-Config kept, Need M)
            l.extend(req.reestablish_drbs.iter().map(|(d, _)| V::seq(vec![("drb-Identity", int(i64::from(*d))), ("reestablishPDCP", V::Enum(0))])));
            rbc.push(("drb-ToAddModList", V::List(l)));
        }
        if !req.release_drbs.is_empty() {
            rbc.push(("drb-ToReleaseList", V::List(req.release_drbs.iter().map(|d| int(i64::from(*d))).collect())));
        }
        let mut cg = vec![("cellGroupId", int(0))];
        let mut bearers: Vec<V> = Vec::new();
        if req.add_srb2 {
            bearers.push(rlc_bearer_for_srb2());
        }
        bearers.extend(req.add_drbs.iter().map(rlc_bearer_for_drb));
        bearers.extend(req.reestablish_drbs.iter().map(|(d, lcid)| {
            V::seq(vec![("logicalChannelIdentity", int(i64::from(*lcid))), ("servedRadioBearer", V::choice("drb-Identity", int(i64::from(*d)))), ("reestablishRLC", V::Enum(0))])
        }));
        if !bearers.is_empty() {
            cg.push(("rlc-BearerToAddModList", V::List(bearers)));
        }
        if !req.release_drbs.is_empty() {
            // the RLC bearers of released DRBs go with them (5.3.5.6.4 releases PDCP; the RLC bearer is released here)
        }
        let mut sp: Vec<(&'static str, V)> = Vec::new();
        if let Some(t) = req.rlf_timers {
            let idx = |tab: &[u32], v: u32| tab.iter().position(|x| *x == v).unwrap_or(0) as u32;
            let n310 = super::types::N310_VALUES.iter().position(|x| *x == t.n310).unwrap_or(0) as u32;
            let n311 = super::types::N311_VALUES.iter().position(|x| *x == t.n311).unwrap_or(0) as u32;
            let mut s = vec![("t310", V::Enum(idx(&super::types::T310_RLF_MS, t.t310_ms))), ("n310", V::Enum(n310)), ("n311", V::Enum(n311))];
            if let Some(t311) = t.t311_ms {
                // t311 is an extension addition of RLF-TimersAndConstants
                s.push(("t311", V::Enum(idx(&super::types::T311_MS, t311))));
            }
            sp.push(("rlf-TimersAndConstants", V::choice("setup", V::seq(s))));
        }
        if req.harq.is_some() || req.bwp.is_some() {
            // one ServingCellConfig: the HARQ fields (NTN) and / or the bandwidth parts
            let mut scc: Vec<(&'static str, V)> = Vec::new();
            let mut ul: Vec<(&'static str, V)> = Vec::new();
            if let Some(h) = req.harq {
                if let V::Seq(f) = harq_serving_cell_config(&h) {
                    for (n, v) in f {
                        match (n, v) {
                            ("uplinkConfig", V::Seq(u)) => ul.extend(u),
                            ("tag-Id", _) => {}
                            (n, v) => scc.push((n, v)),
                        }
                    }
                }
            }
            if let Some(b) = &req.bwp {
                // a plan that does not encode (a timer value outside the enumeration, RBs beyond 275) is left out
                if let Ok((d, u)) = b.fields() {
                    scc.extend(d);
                    ul.extend(u);
                }
            }
            if !ul.is_empty() {
                scc.push(("uplinkConfig", V::seq(ul)));
            }
            scc.push(("tag-Id", int(0)));
            sp.push(("spCellConfigDedicated", V::seq(scc)));
        }
        if !sp.is_empty() {
            cg.push(("spCellConfig", V::seq(sp)));
        }
        let mut f: Vec<(&'static str, V)> = Vec::new();
        if !rbc.is_empty() {
            f.push(("radioBearerConfig", V::seq(rbc)));
        }
        let mut ext: Vec<(&'static str, V)> = Vec::new();
        if cg.len() > 1 {
            ext.push(("masterCellGroup", V::seq(cg)));
        }
        if !req.nas.is_empty() {
            ext.push(("dedicatedNAS-MessageList", V::List(req.nas.iter().map(|n| V::Octets(n.clone())).collect())));
        }
        if let Some((ksc, ncc)) = req.master_key_update {
            ext.push(("masterKeyUpdate", V::seq(vec![("keySetChangeIndicator", V::Bool(ksc)), ("nextHopChainingCount", int(i64::from(ncc)))])));
        }
        if !ext.is_empty() {
            // field order of RRCReconfiguration-v1530-IEs
            let order = ["masterCellGroup", "fullConfig", "dedicatedNAS-MessageList", "masterKeyUpdate"];
            ext.sort_by_key(|(n, _)| order.iter().position(|o| o == n).unwrap_or(99));
            f.push(("nonCriticalExtension", V::seq(ext)));
        }
        V::seq(f)
    }

    /// Build an RRCReconfiguration for `req` (5.3.5.2). Returns the DL-DCCH PDU.
    pub fn reconfigure(&mut self, req: &ReconfigRequest) -> Result<Vec<u8>, RrcProcError> {
        if self.state != RrcState::Connected {
            return Err(RrcProcError::Unexpected("RRCReconfiguration outside RRC_CONNECTED"));
        }
        let tx = self.alloc_tx();
        let ies = Self::reconfiguration_ies(req);
        // the configuration the UE will hold once it completes
        let profile = BearerProfile { rlc_um: true, rlc_am: true, rlc_um_sn_bits: vec![6, 12], rlc_am_sn_bits: vec![12, 18], pdcp_sn_bits: vec![12, 18], sdap_header: true, rohc: true, max_drbs: 29 };
        let applied = self.config.apply_reconfiguration(&ies, &profile).map_err(|e| RrcProcError::Invalid(format!("{e:?}")))?;
        self.pending.push(PendingReconf { tx, after: applied.config, added: req.add_drbs.iter().map(|d| d.drb_id).collect(), released: req.release_drbs.clone() });
        self.log.push(format!(
            "gNB RRC: RRCReconfiguration tx {tx}: +DRB {:?} -DRB {:?} srb2 {} re-establish DRB {:?}",
            req.add_drbs.iter().map(|d| d.drb_id).collect::<Vec<_>>(),
            req.release_drbs,
            req.add_srb2,
            req.reestablish_drbs.iter().map(|d| d.0).collect::<Vec<_>>()
        ));
        let pdu = msg::enc_dl_dcch("rrcReconfiguration", Some(tx), ies);
        self.dl(pdu)
    }

    /// Transaction of an RRCReconfiguration built outside this entity (the reconfigurationWithSync of a handover command,
    /// `mobility::HoCommand`, TS 38.331 V19.4.0 5.3.5.5.2): registered as pending without a bearer change, so that its
    /// RRCReconfigurationComplete is reported as [`GnbEvent::ReconfigurationComplete`].
    pub fn reserve_reconfiguration(&mut self) -> Result<u8, RrcProcError> {
        if self.state != RrcState::Connected {
            return Err(RrcProcError::Unexpected("RRCReconfiguration outside RRC_CONNECTED"));
        }
        let tx = self.alloc_tx();
        self.pending.push(PendingReconf { tx, after: self.config.clone(), added: Vec::new(), released: Vec::new() });
        self.log.push(format!("gNB RRC: RRCReconfiguration tx {tx}: reconfigurationWithSync"));
        Ok(tx)
    }

    /// Target gNB of an inter-gNB handover (TS 38.300 V19.4.0 9.2.3.2.1 steps 3-5): the UE context of the HANDOVER REQUEST
    /// becomes this entity's: RRC_CONNECTED with SRB1, SRB2 and the source's DRBs (the sourceConfig of the
    /// HandoverPreparationInformation, as the UE holds them), AS security on K_NG-RAN* (used as K_gNB after the access).
    pub fn adopt_handover(&mut self, sec: AsSecurity, drbs: &[DrbSpec]) -> Result<(), RrcProcError> {
        let req = ReconfigRequest { add_srb2: true, add_drbs: drbs.to_vec(), ..Default::default() };
        let ies = Self::reconfiguration_ies(&req);
        let profile = BearerProfile { rlc_um: true, rlc_am: true, rlc_um_sn_bits: vec![6, 12], rlc_am_sn_bits: vec![12, 18], pdcp_sn_bits: vec![12, 18], sdap_header: true, rohc: true, max_drbs: 29 };
        let applied = RadioConfig::after_setup().apply_reconfiguration(&ies, &profile).map_err(|e| RrcProcError::Invalid(format!("{e:?}")))?;
        self.state = RrcState::Connected;
        self.config = applied.config;
        self.config.ciphering = Some(sec.ciphering);
        self.config.integrity = Some(sec.integrity);
        self.sec = Some(sec);
        self.log.push(format!("gNB RRC: UE context of an inter-gNB handover adopted: SRB1, SRB2, DRB {:?}", drbs.iter().map(|d| d.drb_id).collect::<Vec<_>>()));
        Ok(())
    }

    /// The UE accessed the target SpCell of a handover: from now on the UE context runs on the target's K_gNB* (TS 33.501
    /// V19.7.0 6.9.2.3.1: "use the KNG-RAN* as the KgNB, after handover") and the C-RNTI of `newUE-Identity`.
    pub fn apply_handover(&mut self, sec: AsSecurity, c_rnti: u16) {
        self.sec = Some(sec);
        self.c_rnti = c_rnti;
    }

    /// Record a DL-DCCH PDU built outside this entity in the test trace (`trace`).
    pub fn record_dl(&mut self, pdu: &[u8]) {
        if let Some(t) = self.trace.as_mut() {
            t.push((true, pdu.to_vec()));
        }
    }

    /// Transaction identifier of the last RRCReconfiguration not yet completed.
    pub fn last_reconfiguration_tx(&self) -> Option<u8> {
        self.pending.last().map(|p| p.tx)
    }

    /// UECapabilityEnquiry for NR with a band filter (5.6.1.2: after AS security).
    pub fn capability_enquiry(&mut self, bands: &[u16]) -> Result<Vec<u8>, RrcProcError> {
        let tx = self.alloc_tx();
        let pdu = msg::enc_dl_dcch("ueCapabilityEnquiry", Some(tx), cap::enquiry_ies(bands));
        self.dl(pdu)
    }

    /// CounterCheck for the gNB's COUNT view of each DRB: (drb, UL COUNT, DL COUNT).
    pub fn counter_check(&mut self, counts: &[(u8, u32, u32)]) -> Result<Vec<u8>, RrcProcError> {
        let tx = self.alloc_tx();
        self.counter_msb = counts.to_vec();
        let items = counts.iter().map(|(d, ul, dl)| V::seq(vec![("drb-Identity", int(i64::from(*d))), ("countMSB-Uplink", int(i64::from(ul >> 7))), ("countMSB-Downlink", int(i64::from(dl >> 7)))])).collect();
        let pdu = msg::enc_dl_dcch("counterCheck", Some(tx), V::seq(vec![("drb-CountMSB-InfoList", V::List(items))]));
        self.dl(pdu)
    }

    /// One UL-DCCH message of this module's procedures.
    pub fn on_ul_dcch(&mut self, bytes: &[u8]) -> Result<GnbEvent, RrcProcError> {
        let (alt, body) = msg::peek_ul_dcch(bytes)?;
        let tx = msg::tx_id(&body);
        if let Some(t) = self.trace.as_mut() {
            if matches!(alt, "rrcReconfigurationComplete" | "ueCapabilityInformation" | "counterCheckResponse" | "failureInformation" | "rrcReestablishmentComplete" | "rrcResumeComplete" | "measurementReport") {
                t.push((false, bytes.to_vec()));
            }
        }
        Ok(match alt {
            "rrcReconfigurationComplete" => {
                let pos = self.pending.iter().position(|p| p.tx == tx).ok_or(RrcProcError::Unexpected("RRCReconfigurationComplete with unknown transaction"))?;
                let p = self.pending.remove(pos);
                self.config = p.after;
                GnbEvent::ReconfigurationComplete { tx, added_drbs: p.added, released_drbs: p.released }
            }
            "ueCapabilityInformation" => {
                let ies = msg::crit_ies(&body, alt)?;
                let mut out = Vec::new();
                for c in ies.get("ue-CapabilityRAT-ContainerList").and_then(|l| l.list()).unwrap_or(&[]) {
                    if c.get("rat-Type").and_then(|r| r.int()) == Some(0) {
                        if let Some(o) = c.get("ue-CapabilityRAT-Container").and_then(|x| x.octets()) {
                            out.push(cap::parse_ue_nr_capability(o)?);
                        }
                    }
                }
                self.capabilities = out.clone();
                GnbEvent::CapabilityInformation(out)
            }
            "rrcReestablishmentComplete" => {
                let m = msg::crit_ies(&body, alt)?.path("nonCriticalExtension.ue-MeasurementsAvailable-r16");
                GnbEvent::ReestablishmentComplete { conn_est_fail_info: m.and_then(|x| x.get("connEstFailInfoAvailable-r16")).is_some(), rlf_info: m.and_then(|x| x.get("rlf-InfoAvailable-r16")).is_some() }
            }
            "rrcResumeComplete" => {
                self.state = RrcState::Connected;
                GnbEvent::ResumeComplete
            }
            "counterCheckResponse" => {
                let ies = msg::crit_ies(&body, alt)?;
                let l = ies.get("drb-CountInfoList").and_then(|l| l.list()).unwrap_or(&[]);
                GnbEvent::CounterCheckResponse(l.iter().filter_map(|i| Some((i.get("drb-Identity")?.int()? as u8, i.get("count-Uplink")?.int()? as u32, i.get("count-Downlink")?.int()? as u32))).collect())
            }
            "failureInformation" => {
                let f = msg::crit_ies(&body, alt)?.get("failureInfoRLC-Bearer");
                GnbEvent::FailureInformation { cell_group_id: f.and_then(|x| x.get("cellGroupId")).and_then(|x| x.int()).unwrap_or(0) as u8, lcid: f.and_then(|x| x.get("logicalChannelIdentity")).and_then(|x| x.int()).unwrap_or(0) as u8 }
            }
            "measurementReport" => GnbEvent::MeasurementReport(msg::crit_ies(&body, alt)?.clone()),
            _ => GnbEvent::Other(alt),
        })
    }

    /// RRCRelease (5.3.8.2). For `Suspend` the UE context is stored for a later resume.
    pub fn release(&mut self, req: &ReleaseRequest) -> Result<Vec<u8>, RrcProcError> {
        let tx = self.alloc_tx();
        let mut f: Vec<(&'static str, V)> = Vec::new();
        let mut wait = None;
        match req {
            ReleaseRequest::Idle { wait_time_s } => wait = *wait_time_s,
            ReleaseRequest::Redirect(r) => {
                let v = match r {
                    Redirect::Nr { arfcn, ssb_scs_index } => V::choice("nr", V::seq(vec![("carrierFreq", int(i64::from(*arfcn))), ("ssbSubcarrierSpacing", V::Enum(*ssb_scs_index))])),
                    Redirect::Eutra { earfcn, cn_type_5gc } => {
                        let mut e = vec![("eutraFrequency", int(i64::from(*earfcn)))];
                        e.push(("cnType", V::Enum(cn_type_5gc.map_or(0, |b| u32::from(b)))));
                        V::choice("eutra", V::seq(e))
                    }
                };
                f.push(("redirectedCarrierInfo", v));
            }
            ReleaseRequest::Suspend { full_i_rnti, ran_paging_cycle, t380_index, wait_time_s } => {
                let sec = self.sec.clone().ok_or(RrcProcError::NoContext("AS security"))?;
                let short = [full_i_rnti[0] ^ full_i_rnti[3], full_i_rnti[1] ^ full_i_rnti[4], full_i_rnti[2]];
                let mut s = vec![("fullI-RNTI", bits(full_i_rnti, 40)), ("shortI-RNTI", bits(&short, 24)), ("ran-PagingCycle", V::Enum(*ran_paging_cycle))];
                if let Some(t) = t380_index {
                    s.push(("t380", V::Enum(*t)));
                }
                s.push(("nextHopChainingCount", int(i64::from(sec.ncc))));
                f.push(("suspendConfig", V::seq(s)));
                wait = *wait_time_s;
                self.inactive = Some(GnbInactive { full_i_rnti: *full_i_rnti, ncc: sec.ncc, config: self.config.clone(), sec, c_rnti: self.c_rnti, pci: self.cell.pci });
                self.state = RrcState::Inactive;
            }
        }
        if let Some(w) = wait {
            f.push(("nonCriticalExtension", V::seq(vec![("waitTime", int(i64::from(w)))])));
        }
        if !matches!(req, ReleaseRequest::Suspend { .. }) {
            self.state = RrcState::Idle;
        }
        let pdu = msg::enc_dl_dcch("rrcRelease", Some(tx), V::seq(f));
        self.dl(pdu)
    }

    /// RRCReject on DL-CCCH (5.3.15): `wait_time_s` is the `waitTime` (1..16 s).
    pub fn reject(wait_time_s: Option<u8>) -> Result<Vec<u8>, RrcProcError> {
        let mut f = Vec::new();
        if let Some(w) = wait_time_s {
            if !(1..=16).contains(&w) {
                return Err(RrcProcError::Invalid("waitTime".into()));
            }
            f.push(("waitTime", int(i64::from(w))));
        }
        msg::enc_dl_ccch("rrcReject", None, V::seq(f))
    }

    /// RRCReestablishmentRequest on UL-CCCH (5.3.7.2 network side): verify
    /// shortMAC-I against the stored context (the network needs the UE's
    /// context under (PCI, C-RNTI)); on success answer RRCReestablishment
    /// with `nextHopChainingCount` and switch to the K_gNB* of this cell.
    /// The UE's C-RNTI changed (random access during re-establishment): the next shortMAC-I check uses it.
    pub fn set_c_rnti(&mut self, c_rnti: u16) {
        self.c_rnti = c_rnti;
    }

    pub fn on_reestablishment_request(&mut self, bytes: &[u8]) -> Result<CcchOutcome, RrcProcError> {
        let (alt, body) = msg::peek_ul_ccch(bytes)?;
        if alt != "rrcReestablishmentRequest" {
            return Err(RrcProcError::Unexpected("not an RRCReestablishmentRequest"));
        }
        let ies = body.get(alt).ok_or(RrcProcError::Unexpected("rrcReestablishmentRequest"))?;
        let id = ies.get("ue-Identity").ok_or(RrcProcError::Invalid("ue-Identity".into()))?;
        let c_rnti = id.get("c-RNTI").and_then(|x| x.int()).unwrap_or(-1);
        let pci = id.get("physCellId").and_then(|x| x.int()).unwrap_or(-1);
        let mac = id.get("shortMAC-I").and_then(|x| x.octets()).map(|b| b.to_vec()).unwrap_or_default();
        let (Some(sec), true) = (self.sec.clone(), c_rnti == i64::from(self.c_rnti)) else { return Ok(CcchOutcome::FallbackToSetup) };
        let expect = mac_i_16(&sec, pci as u16, self.cell.cell_identity, c_rnti as u16)?;
        if mac != expect {
            self.log.push("gNB RRC: shortMAC-I mismatch, RRCSetup fallback".into());
            return Ok(CcchOutcome::FallbackToSetup);
        }
        let ncc = sec.ncc;
        let new = derive_security(&sec, ncc, self.cell.pci, self.cell.arfcn_dl)?;
        self.sec = Some(new);
        let tx = self.alloc_tx();
        let pdu = msg::enc_dl_dcch("rrcReestablishment", Some(tx), V::seq(vec![("nextHopChainingCount", int(i64::from(ncc)))]))?;
        Ok(CcchOutcome::Accept { pdu })
    }

    /// RRCResumeRequest / RRCResumeRequest1 (5.3.13): `identity` is the
    /// 24-bit shortI-RNTI or the 40-bit fullI-RNTI, `mac` the resumeMAC-I.
    pub fn on_resume_request(&mut self, identity: &[u8], mac: &[u8], ue_source: (u16, u16)) -> Result<CcchOutcome, RrcProcError> {
        self.on_resume_request_reestablishing(identity, mac, ue_source, &[])
    }

    /// As [`RrcGnb::on_resume_request`]; the RRCResume also carries `reestablishPDCP` (radioBearerConfig) and `reestablishRLC`
    /// (masterCellGroup) for the current DRBs `drbs` = (drb-Identity, LCID) (RRCResume-IEs, TS 38.331 V19.4.0 6.2.2; applied by
    /// 5.3.13.4 with the keys of the new K_gNB): the lab DRB entities cannot change keys in the middle of a COUNT space, so both
    /// ends restart them with the new K_UPenc, as after an RRC re-establishment (5.3.5.6.5).
    pub fn on_resume_request_reestablishing(&mut self, identity: &[u8], mac: &[u8], ue_source: (u16, u16), drbs: &[(u8, u8)]) -> Result<CcchOutcome, RrcProcError> {
        let Some(ictx) = self.inactive.clone() else { return Ok(CcchOutcome::FallbackToSetup) };
        let short = [ictx.full_i_rnti[0] ^ ictx.full_i_rnti[3], ictx.full_i_rnti[1] ^ ictx.full_i_rnti[4], ictx.full_i_rnti[2]];
        let known = (identity.len() == 5 && identity == ictx.full_i_rnti) || (identity.len() == 3 && identity == short);
        if !known || ue_source != (ictx.c_rnti, ictx.pci) {
            return Ok(CcchOutcome::FallbackToSetup);
        }
        let expect = mac_i_16(&ictx.sec, ictx.pci, self.cell.cell_identity, ictx.c_rnti)?;
        if mac != expect {
            return Ok(CcchOutcome::FallbackToSetup);
        }
        let new = derive_security(&ictx.sec, ictx.ncc, self.cell.pci, self.cell.arfcn_dl)?;
        self.sec = Some(new);
        self.config = ictx.config;
        self.inactive = None;
        let tx = self.alloc_tx();
        let mut f: Vec<(&'static str, V)> = Vec::new();
        if !drbs.is_empty() {
            // RRCReconfiguration-IEs carry masterCellGroup in their v1530 extension; RRCResume-IEs right after radioBearerConfig
            let r = Self::reconfiguration_ies(&ReconfigRequest { reestablish_drbs: drbs.to_vec(), ..Default::default() });
            if let Some(rbc) = r.get("radioBearerConfig") {
                f.push(("radioBearerConfig", rbc.clone()));
            }
            if let Some(cg) = r.get("nonCriticalExtension").and_then(|x| x.get("masterCellGroup")) {
                f.push(("masterCellGroup", cg.clone()));
            }
            self.log.push(format!("gNB RRC: RRCResume tx {tx}: re-establish DRB {:?}", drbs.iter().map(|d| d.0).collect::<Vec<_>>()));
        }
        let pdu = self.dl(msg::enc_dl_dcch("rrcResume", Some(tx), V::seq(f)))?;
        Ok(CcchOutcome::Accept { pdu })
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
