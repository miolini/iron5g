//! Radio configuration model and RRCReconfiguration application
//! (TS 38.331 V19.4.0 5.3.5.3, 5.3.5.5, 5.3.5.6, 5.3.5.7).
//!
//! The UE keeps a [`RadioConfig`]. A received RRCReconfiguration is applied to
//! a *copy*: either the whole message is accepted (and the changes are
//! returned as [`BearerChange`]s in the order the spec lists them) or the UE
//! "continues using the configuration used prior to the reception"
//! (5.3.5.8.2). [`BearerProfile`] describes what the UE's data plane can
//! realise; anything outside it is an inability to comply.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::rrc::engine::{Ty, V};
use crate::rrc::ies_cell::{LOGICAL_CHANNEL_CONFIG, RLC_CONFIG};

/// What the configuration can not be applied for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// A field that must be present for the requested change is absent.
    Missing(&'static str),
    /// A valid but unsupported configuration (inability to comply).
    Unsupported(String),
    /// A semantically invalid configuration.
    Invalid(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RlcMode {
    Am,
    UmBi,
    UmUl,
    UmDl,
}

/// RLC-Config (6.3.2) reduced to the parameters the entities consume. Timer
/// values are the numbers of the enumerator names (`ms50` -> 50).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RlcConfig {
    pub mode: RlcMode,
    pub ul_sn_bits: Option<u8>,
    pub dl_sn_bits: Option<u8>,
    pub t_reassembly_ms: Option<u32>,
    pub t_poll_retransmit_ms: Option<u32>,
    pub t_status_prohibit_ms: Option<u32>,
    pub max_retx_threshold: Option<u8>,
}

/// LogicalChannelConfig (`ul-SpecificParameters`), enumerator indices kept
/// raw because TS 38.321 owns their meaning.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct LogicalChannelConfig {
    pub priority: u8,
    pub prioritised_bit_rate_index: u32,
    pub bucket_size_duration_index: u32,
    pub logical_channel_group: Option<u8>,
    pub scheduling_request_id: Option<u8>,
}

/// One RLC bearer of a cell group (RLC-BearerConfig).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RlcBearer {
    pub lcid: u8,
    pub served: Option<Served>,
    pub rlc: Option<RlcConfig>,
    pub lc: Option<LogicalChannelConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Served {
    Srb(u8),
    Drb(u8),
}

/// PDCP-Config `drb` part plus `t-Reordering`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdcpDrbConfig {
    /// `None` = infinity.
    pub discard_timer_ms: Option<u32>,
    pub sn_ul_bits: u8,
    pub sn_dl_bits: u8,
    pub rohc: bool,
    pub integrity_protection: bool,
    pub status_report_required: bool,
    pub out_of_order_delivery: bool,
    pub t_reordering_ms: Option<u32>,
    pub ciphering_disabled: bool,
}

/// DRB-ToAddMod: cnAssociation sdap-Config + pdcp-Config.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DrbPdcpSdap {
    pub drb_id: u8,
    pub pdu_session: u8,
    pub sdap_header_dl: bool,
    pub sdap_header_ul: bool,
    pub default_drb: bool,
    pub qfis: Vec<u8>,
    pub pdcp: PdcpDrbConfig,
}

/// A complete DRB as the data plane needs it (PDCP + SDAP + RLC bearer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrbConfig {
    pub drb_id: u8,
    pub pdu_session: u8,
    pub sdap_header_dl: bool,
    pub sdap_header_ul: bool,
    pub default_drb: bool,
    pub qfis: Vec<u8>,
    pub pdcp: PdcpDrbConfig,
    pub lcid: u8,
    pub rlc: RlcConfig,
    pub lc: Option<LogicalChannelConfig>,
}

/// `RLF-TimersAndConstants` as received (setup) in an SpCellConfig.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RlfTimers {
    pub t310_ms: u32,
    pub n310: u8,
    pub n311: u8,
    pub t311_ms: Option<u32>,
}

/// The current radio configuration of the UE (master cell group + bearers).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RadioConfig {
    pub srbs: Vec<u8>,
    pub rlc_bearers: Vec<RlcBearer>,
    pub drbs: Vec<DrbPdcpSdap>,
    pub ciphering: Option<u8>,
    pub integrity: Option<u8>,
    pub cell_group_id: Option<u8>,
    pub rlf: Option<RlfTimers>,
    pub nas_container_forwarded: bool,
    /// NR NTN HARQ configuration of the SpCell (Rel-17, docs/ntn.md 16.4), `None` = 8 HARQ processes with feedback.
    pub harq: Option<HarqConfig>,
    /// The initial BWPs of the serving cell (BWP-Id 0, from SIB1), set by the owner of the RRC entity before a dedicated
    /// BWP configuration can be applied.
    pub initial_bwp: Option<InitialBwp>,
    /// MAC bandwidth part configuration of the SpCell (TS 38.321 5.15.1), `None` = the initial BWPs only.
    pub bwp: Option<crate::mac::bwp::BwpConfig>,
}

/// The initial DL / UL BWPs of a cell and whether its spectrum is unpaired (TDD: a DL BWP is paired with the UL BWP of
/// the same id).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct InitialBwp {
    pub dl: crate::mac::bwp::Bwp,
    pub ul: crate::mac::bwp::Bwp,
    pub unpaired: bool,
}

/// What the gNB puts into spCellConfigDedicated for bandwidth parts: the BWPs besides the initial one (same list for DL and
/// UL), the first active BWP-Id (both directions), defaultDownlinkBWP-Id and bwp-InactivityTimer (one of
/// [`BWP_INACTIVITY_TIMER_MS`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct BwpPlan {
    pub bwps: Vec<crate::mac::bwp::Bwp>,
    pub first_active: u8,
    pub default_dl: Option<u8>,
    pub inactivity_ms: Option<u32>,
}

impl BwpPlan {
    /// The lab cell's plan (MODEL: a lab choice, no specification value): BWP 1 = the whole n48 40 MHz carrier (106 PRBs at
    /// 30 kHz, the same span as the initial BWP of the lab SIB1, so the fixed allocations of the lab PHYs stay inside the
    /// active BWP whichever of the two is active), active from the start, bwp-InactivityTimer 100 ms back to the initial
    /// BWP. It exercises configuration, activation, the timer and the random access rule end to end; a narrower BWP
    /// needs a PHY that maps resources relative to the active BWP.
    pub fn lab_carrier() -> Self {
        BwpPlan { bwps: vec![crate::mac::bwp::Bwp { id: 1, start_rb: 0, size_rb: 106, mu: 1, prach: false }], first_active: 1, default_dl: None, inactivity_ms: Some(100) }
    }

    /// The ServingCellConfig fields of the plan (downlinkBWP-ToAddModList, firstActiveDownlinkBWP-Id, bwp-InactivityTimer,
    /// defaultDownlinkBWP-Id) and the uplinkConfig fields (uplinkBWP-ToAddModList, firstActiveUplinkBWP-Id).
    pub fn fields(&self) -> Result<(Vec<(&'static str, V)>, Vec<(&'static str, V)>), ConfigError> {
        let generic = |b: &crate::mac::bwp::Bwp| -> Result<V, ConfigError> {
            let riv = crate::mac::bwp::riv_of(u32::from(b.start_rb), u32::from(b.size_rb)).ok_or_else(|| ConfigError::Invalid(format!("BWP {} RBs from {}", b.size_rb, b.start_rb)))?;
            Ok(V::seq(vec![("locationAndBandwidth", V::Int(i64::from(riv))), ("subcarrierSpacing", V::Enum(u32::from(b.mu)))]))
        };
        let mut dl = Vec::new();
        let mut ul = Vec::new();
        for b in &self.bwps {
            let common = V::seq(vec![("genericParameters", generic(b)?)]);
            dl.push(V::seq(vec![("bwp-Id", V::Int(i64::from(b.id))), ("bwp-Common", common.clone())]));
            ul.push(V::seq(vec![("bwp-Id", V::Int(i64::from(b.id))), ("bwp-Common", common)]));
        }
        let mut d = vec![("downlinkBWP-ToAddModList", V::List(dl)), ("firstActiveDownlinkBWP-Id", V::Int(i64::from(self.first_active)))];
        if let Some(ms) = self.inactivity_ms {
            let i = BWP_INACTIVITY_TIMER_MS.iter().position(|x| *x == ms).ok_or_else(|| ConfigError::Invalid(format!("bwp-InactivityTimer {ms} ms")))?;
            d.push(("bwp-InactivityTimer", V::Enum(i as u32)));
        }
        if let Some(id) = self.default_dl {
            d.push(("defaultDownlinkBWP-Id", V::Int(i64::from(id))));
        }
        Ok((d, vec![("uplinkBWP-ToAddModList", V::List(ul)), ("firstActiveUplinkBWP-Id", V::Int(i64::from(self.first_active)))]))
    }
}

/// HARQ processes and per-process feedback / mode of the SpCell (TS 38.331 PDSCH-ServingCellConfig and
/// PUSCH-ServingCellConfig, Rel-17 NTN fields; TS 38.321 5.3.2 / 5.4.2.1). Bit i of a bitmap (MSB first) = HARQ process i.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct HarqConfig {
    /// DL HARQ processes (`nrofHARQ-ProcessesForPDSCH(-v1700)`; absent = 8, TS 38.214 5.1).
    pub dl_processes: u8,
    /// UL HARQ processes (`nrofHARQ-ProcessesForPUSCH-r17`; absent = 16, TS 38.214 6.1).
    pub ul_processes: u8,
    /// `downlinkHARQ-FeedbackDisabled-r17`: bit set = no HARQ-ACK for that process.
    pub dl_feedback_disabled: u32,
    /// `uplinkHARQ-mode-r17`: bit set = HARQmodeA, clear = HARQmodeB.
    pub ul_mode_a: u32,
}

impl HarqConfig {
    /// The NTN configuration of docs/ntn.md 16.4 / D-N7: 32 processes, DL feedback disabled and UL HARQ mode B on all.
    pub const NTN_GEO: HarqConfig = HarqConfig { dl_processes: 32, ul_processes: 32, dl_feedback_disabled: u32::MAX, ul_mode_a: 0 };
}

/// The bearer realisations a UE data plane supports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerProfile {
    pub rlc_um: bool,
    pub rlc_am: bool,
    pub rlc_um_sn_bits: Vec<u8>,
    pub rlc_am_sn_bits: Vec<u8>,
    pub pdcp_sn_bits: Vec<u8>,
    pub sdap_header: bool,
    pub rohc: bool,
    pub max_drbs: u8,
}

impl BearerProfile {
    /// What `drb_bearer::DrbBearer` implements: RLC UM with a 12-bit SN, PDCP
    /// with an 18-bit SN, no ROHC, no SDAP header (TS 37.324 allows the
    /// header to be absent for a DRB with a single QoS flow).
    pub fn drb_bearer_v1() -> Self {
        BearerProfile { rlc_um: true, rlc_am: false, rlc_um_sn_bits: vec![12], rlc_am_sn_bits: vec![], pdcp_sn_bits: vec![18], sdap_header: false, rohc: false, max_drbs: 1 }
    }
}

/// A change to apply to the UE data plane / lower layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BearerChange {
    SrbAdded(u8),
    SrbModified(u8),
    DrbAdded(DrbConfig),
    DrbModified(DrbConfig),
    DrbReleased(u8),
    /// `reestablishPDCP` for a DRB of the current configuration (5.3.5.6.5): re-establish its PDCP entity (TS 38.323 5.1.2)
    /// with K_UPenc of the current K_gNB; reported before the DrbModified of the same DRB.
    DrbPdcpReestablish(u8),
    /// `reestablishRLC` for an RLC bearer of the current configuration (5.3.5.5.4): re-establish the RLC entity (TS 38.322
    /// 5.1.2).
    RlcReestablish(u8),
    RlcBearerReleased(u8),
    /// `securityAlgorithmConfig` received in radioBearerConfig.
    SecurityAlgorithms { ciphering: u8, integrity: Option<u8> },
    /// New RLF timers/constants (5.3.5.5.6).
    RlfTimers(RlfTimers),
    /// Bandwidth part configuration of the SpCell (5.3.5.5.7): MAC activates the first active BWPs.
    Bwp(crate::mac::bwp::BwpConfig),
    /// masterKeyUpdate (5.3.5.7), processed by the RRC entity.
    MasterKeyUpdate { key_set_change: bool, next_hop_chaining_count: u8, nas_container: Option<Vec<u8>> },
}

/// Everything one RRCReconfiguration changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub config: RadioConfig,
    pub changes: Vec<BearerChange>,
    pub nas: Vec<Vec<u8>>,
    pub meas_config: Option<V>,
}

fn enum_name(ty: &'static Ty, i: i64) -> &'static str {
    match ty {
        Ty::Enum(d) => d.names.get(i as usize).copied().unwrap_or(""),
        _ => "",
    }
}

fn num_after_prefix(name: &str, prefix: &str) -> Option<u32> {
    name.strip_prefix(prefix).and_then(|n| n.parse().ok())
}

fn ms_of(ty: &'static Ty, v: &V) -> Option<u32> {
    let n = enum_name(ty, v.int()?);
    num_after_prefix(n, "ms")
}

fn parse_rlc(v: &V) -> Result<RlcConfig, ConfigError> {
    use crate::rrc::ies_cell::{T_POLL_RETRANSMIT, T_REASSEMBLY, T_STATUS_PROHIBIT};
    let (alt, inner) = v.alt().ok_or(ConfigError::Invalid("rlc-Config".into()))?;
    let um_bits = |x: &V| -> Option<u8> { x.get("sn-FieldLength").and_then(|s| s.int()).map(|i| if i == 0 { 6 } else { 12 }) };
    let am_bits = |x: &V| -> Option<u8> { x.get("sn-FieldLength").and_then(|s| s.int()).map(|i| if i == 0 { 12 } else { 18 }) };
    let mut c = RlcConfig { mode: RlcMode::UmBi, ul_sn_bits: None, dl_sn_bits: None, t_reassembly_ms: None, t_poll_retransmit_ms: None, t_status_prohibit_ms: None, max_retx_threshold: None };
    match alt {
        "am" => {
            c.mode = RlcMode::Am;
            let ul = inner.get("ul-AM-RLC").ok_or(ConfigError::Missing("ul-AM-RLC"))?;
            let dl = inner.get("dl-AM-RLC").ok_or(ConfigError::Missing("dl-AM-RLC"))?;
            c.ul_sn_bits = am_bits(ul);
            c.dl_sn_bits = am_bits(dl);
            c.t_poll_retransmit_ms = ul.get("t-PollRetransmit").and_then(|x| ms_of(&T_POLL_RETRANSMIT, x));
            c.max_retx_threshold = ul.get("maxRetxThreshold").and_then(|x| x.int()).and_then(|i| [1u8, 2, 3, 4, 6, 8, 16, 32].get(i as usize).copied());
            c.t_reassembly_ms = dl.get("t-Reassembly").and_then(|x| ms_of(&T_REASSEMBLY, x));
            c.t_status_prohibit_ms = dl.get("t-StatusProhibit").and_then(|x| ms_of(&T_STATUS_PROHIBIT, x));
        }
        "um-Bi-Directional" => {
            c.ul_sn_bits = um_bits(inner.get("ul-UM-RLC").ok_or(ConfigError::Missing("ul-UM-RLC"))?);
            let dl = inner.get("dl-UM-RLC").ok_or(ConfigError::Missing("dl-UM-RLC"))?;
            c.dl_sn_bits = um_bits(dl);
            c.t_reassembly_ms = dl.get("t-Reassembly").and_then(|x| ms_of(&T_REASSEMBLY, x));
        }
        "um-Uni-Directional-UL" => {
            c.mode = RlcMode::UmUl;
            c.ul_sn_bits = um_bits(inner.get("ul-UM-RLC").ok_or(ConfigError::Missing("ul-UM-RLC"))?);
        }
        "um-Uni-Directional-DL" => {
            c.mode = RlcMode::UmDl;
            let dl = inner.get("dl-UM-RLC").ok_or(ConfigError::Missing("dl-UM-RLC"))?;
            c.dl_sn_bits = um_bits(dl);
            c.t_reassembly_ms = dl.get("t-Reassembly").and_then(|x| ms_of(&T_REASSEMBLY, x));
        }
        other => return Err(ConfigError::Unsupported(format!("rlc-Config {other}"))),
    }
    Ok(c)
}

fn parse_lc(v: &V) -> Option<LogicalChannelConfig> {
    let ul = v.get("ul-SpecificParameters")?;
    Some(LogicalChannelConfig {
        priority: ul.get("priority")?.int()? as u8,
        prioritised_bit_rate_index: ul.get("prioritisedBitRate")?.int()? as u32,
        bucket_size_duration_index: ul.get("bucketSizeDuration")?.int()? as u32,
        logical_channel_group: ul.get("logicalChannelGroup").and_then(|x| x.int()).map(|i| i as u8),
        scheduling_request_id: ul.get("schedulingRequestID").and_then(|x| x.int()).map(|i| i as u8),
    })
}

fn parse_pdcp(v: &V) -> Result<PdcpDrbConfig, ConfigError> {
    use crate::rrc::ies_common::{DISCARD_TIMER, T_REORDERING};
    let drb = v.get("drb").ok_or(ConfigError::Missing("pdcp-Config.drb"))?;
    let sn = |n: &'static str| -> Result<u8, ConfigError> {
        drb.get(n).and_then(|x| x.int()).map(|i| if i == 0 { 12 } else { 18 }).ok_or(ConfigError::Missing(n))
    };
    let hc = drb.get("headerCompression").and_then(|x| x.alt()).ok_or(ConfigError::Missing("headerCompression"))?;
    Ok(PdcpDrbConfig {
        discard_timer_ms: drb.get("discardTimer").and_then(|x| ms_of(&DISCARD_TIMER, x)),
        sn_ul_bits: sn("pdcp-SN-SizeUL")?,
        sn_dl_bits: sn("pdcp-SN-SizeDL")?,
        rohc: hc.0 != "notUsed",
        integrity_protection: drb.get("integrityProtection").is_some(),
        status_report_required: drb.get("statusReportRequired").is_some(),
        out_of_order_delivery: drb.get("outOfOrderDelivery").is_some(),
        t_reordering_ms: v.get("t-Reordering").and_then(|x| ms_of(&T_REORDERING, x)),
        ciphering_disabled: v.get("cipheringDisabled").is_some(),
    })
}

fn parse_drb(v: &V) -> Result<DrbPdcpSdap, ConfigError> {
    let drb_id = v.get("drb-Identity").and_then(|x| x.int()).ok_or(ConfigError::Missing("drb-Identity"))? as u8;
    let (alt, sdap) = v.get("cnAssociation").and_then(|x| x.alt()).ok_or(ConfigError::Missing("cnAssociation"))?;
    if alt != "sdap-Config" {
        return Err(ConfigError::Unsupported("eps-BearerIdentity (5GC only)".into()));
    }
    let pdcp = parse_pdcp(v.get("pdcp-Config").ok_or(ConfigError::Missing("pdcp-Config"))?)?;
    let present = |n: &'static str| -> Result<bool, ConfigError> { Ok(sdap.get(n).and_then(|x| x.int()).ok_or(ConfigError::Missing(n))? == 0) };
    Ok(DrbPdcpSdap {
        drb_id,
        pdu_session: sdap.get("pdu-Session").and_then(|x| x.int()).ok_or(ConfigError::Missing("pdu-Session"))? as u8,
        sdap_header_dl: present("sdap-HeaderDL")?,
        sdap_header_ul: present("sdap-HeaderUL")?,
        default_drb: matches!(sdap.get("defaultDRB"), Some(V::Bool(true))),
        qfis: sdap.get("mappedQoS-FlowsToAdd").and_then(|l| l.list()).map(|l| l.iter().filter_map(|q| q.int()).map(|q| q as u8).collect()).unwrap_or_default(),
        pdcp,
    })
}

impl RadioConfig {
    /// The configuration after RRCSetup: SRB1 with the default configuration.
    pub fn after_setup() -> Self {
        RadioConfig { srbs: vec![1], ..Default::default() }
    }

    /// The DRB with `id` assembled from its PDCP/SDAP and RLC parts.
    pub fn drb(&self, id: u8) -> Option<DrbConfig> {
        let p = self.drbs.iter().find(|d| d.drb_id == id)?;
        let b = self.rlc_bearers.iter().find(|b| b.served == Some(Served::Drb(id)))?;
        Some(DrbConfig {
            drb_id: id,
            pdu_session: p.pdu_session,
            sdap_header_dl: p.sdap_header_dl,
            sdap_header_ul: p.sdap_header_ul,
            default_drb: p.default_drb,
            qfis: p.qfis.clone(),
            pdcp: p.pdcp.clone(),
            lcid: b.lcid,
            rlc: b.rlc.clone()?,
            lc: b.lc.clone(),
        })
    }

    /// All complete DRBs.
    pub fn complete_drbs(&self) -> Vec<DrbConfig> {
        self.drbs.iter().filter_map(|d| self.drb(d.drb_id)).collect()
    }

    /// SRB2 and at least one DRB established (condition of 5.3.10.3).
    pub fn srb2_and_drb(&self) -> bool {
        self.srbs.contains(&2) && !self.complete_drbs().is_empty()
    }

    fn check_drb(d: &DrbConfig, profile: &BearerProfile) -> Result<(), ConfigError> {
        let um = matches!(d.rlc.mode, RlcMode::UmBi | RlcMode::UmUl | RlcMode::UmDl);
        if (um && !profile.rlc_um) || (d.rlc.mode == RlcMode::Am && !profile.rlc_am) {
            return Err(ConfigError::Unsupported(format!("RLC mode {:?}", d.rlc.mode)));
        }
        let allowed = if um { &profile.rlc_um_sn_bits } else { &profile.rlc_am_sn_bits };
        for b in [d.rlc.ul_sn_bits, d.rlc.dl_sn_bits].into_iter().flatten() {
            if !allowed.contains(&b) {
                return Err(ConfigError::Unsupported(format!("RLC SN length {b}")));
            }
        }
        for b in [d.pdcp.sn_ul_bits, d.pdcp.sn_dl_bits] {
            if !profile.pdcp_sn_bits.contains(&b) {
                return Err(ConfigError::Unsupported(format!("PDCP SN length {b}")));
            }
        }
        if d.pdcp.rohc && !profile.rohc {
            return Err(ConfigError::Unsupported("ROHC".into()));
        }
        if (d.sdap_header_dl || d.sdap_header_ul) && !profile.sdap_header {
            return Err(ConfigError::Unsupported("SDAP header".into()));
        }
        if d.pdcp.integrity_protection {
            return Err(ConfigError::Unsupported("DRB integrity protection".into()));
        }
        if d.lcid < 4 {
            return Err(ConfigError::Invalid(format!("DRB on LCID {}", d.lcid)));
        }
        Ok(())
    }

    /// Apply the IEs of an RRCReconfiguration (the `RRCReconfiguration-IEs`
    /// SEQUENCE) in the order of TS 38.331 5.3.5.3: masterCellGroup,
    /// masterKeyUpdate, radioBearerConfig, measConfig, dedicatedNAS-MessageList.
    pub fn apply_reconfiguration(&self, ies: &V, profile: &BearerProfile) -> Result<Applied, ConfigError> {
        let v1530 = ies.get("nonCriticalExtension");
        if v1530.and_then(|x| x.get("fullConfig")).is_some() {
            return Err(ConfigError::Unsupported("fullConfig".into()));
        }
        if ies.get("secondaryCellGroup").is_some() {
            return Err(ConfigError::Unsupported("secondaryCellGroup (MR-DC)".into()));
        }
        let mut cfg = self.clone();
        let mut changes = Vec::new();
        let mut touched_drbs: Vec<u8> = Vec::new();

        // 5.3.5.5 cell group configuration
        if let Some(cg) = v1530.and_then(|x| x.get("masterCellGroup")) {
            cfg.apply_cell_group(cg, &mut changes, &mut touched_drbs)?;
        }
        // 5.3.5.7 masterKeyUpdate
        if let Some(mku) = v1530.and_then(|x| x.get("masterKeyUpdate")) {
            changes.push(BearerChange::MasterKeyUpdate {
                key_set_change: matches!(mku.get("keySetChangeIndicator"), Some(V::Bool(true))),
                next_hop_chaining_count: mku.get("nextHopChainingCount").and_then(|x| x.int()).ok_or(ConfigError::Missing("nextHopChainingCount"))? as u8,
                nas_container: mku.get("nas-Container").and_then(|x| x.octets()).map(|b| b.to_vec()),
            });
        }
        // 5.3.5.6 radio bearer configuration (radioBearerConfig, then radioBearerConfig2)
        let rbc2 = v1530.and_then(|x| x.get("nonCriticalExtension")).and_then(|x| x.get("nonCriticalExtension")).and_then(|x| x.get("radioBearerConfig2"));
        for rbc in [ies.get("radioBearerConfig"), rbc2].into_iter().flatten() {
            cfg.apply_radio_bearer_config(rbc, &mut changes, &mut touched_drbs)?;
        }
        // Every touched DRB must now be complete and realisable.
        for id in &touched_drbs {
            if cfg.drbs.iter().any(|d| d.drb_id == *id) {
                let d = cfg.drb(*id).ok_or(ConfigError::Missing("RLC bearer for DRB"))?;
                Self::check_drb(&d, profile)?;
                if cfg.complete_drbs().len() > profile.max_drbs as usize {
                    return Err(ConfigError::Unsupported("too many DRBs".into()));
                }
                let existed = self.drbs.iter().any(|x| x.drb_id == *id);
                let ch = if existed { BearerChange::DrbModified(d) } else { BearerChange::DrbAdded(d) };
                // place the DRB change after the cell group / key changes, before NAS
                changes.push(ch);
            }
        }
        let nas = v1530.and_then(|x| x.get("dedicatedNAS-MessageList")).and_then(|l| l.list()).map(|l| l.iter().filter_map(|n| n.octets()).map(|b| b.to_vec()).collect()).unwrap_or_default();
        Ok(Applied { config: cfg, changes, nas, meas_config: ies.get("measConfig").cloned() })
    }

    fn apply_cell_group(&mut self, cg: &V, changes: &mut Vec<BearerChange>, touched: &mut Vec<u8>) -> Result<(), ConfigError> {
        let _ = (&LOGICAL_CHANNEL_CONFIG, &RLC_CONFIG);
        self.cell_group_id = cg.get("cellGroupId").and_then(|x| x.int()).map(|i| i as u8);
        // 5.3.5.5.3 RLC bearer release
        if let Some(l) = cg.get("rlc-BearerToReleaseList").and_then(|x| x.list()) {
            for x in l {
                let lcid = x.int().ok_or(ConfigError::Invalid("lcid".into()))? as u8;
                if let Some(pos) = self.rlc_bearers.iter().position(|b| b.lcid == lcid) {
                    self.rlc_bearers.remove(pos);
                    changes.push(BearerChange::RlcBearerReleased(lcid));
                }
            }
        }
        // 5.3.5.5.4 RLC bearer addition/modification
        if let Some(l) = cg.get("rlc-BearerToAddModList").and_then(|x| x.list()) {
            for x in l {
                let lcid = x.get("logicalChannelIdentity").and_then(|v| v.int()).ok_or(ConfigError::Missing("logicalChannelIdentity"))? as u8;
                let served = match x.get("servedRadioBearer").and_then(|v| v.alt()) {
                    Some(("srb-Identity", v)) => Some(Served::Srb(v.int().unwrap_or(0) as u8)),
                    Some(("drb-Identity", v)) => Some(Served::Drb(v.int().unwrap_or(0) as u8)),
                    _ => None,
                };
                let rlc = x.get("rlc-Config").map(parse_rlc).transpose()?;
                let lc = x.get("mac-LogicalChannelConfig").and_then(parse_lc);
                if let Some(Served::Drb(id)) = served {
                    if !touched.contains(&id) {
                        touched.push(id);
                    }
                }
                if let Some(b) = self.rlc_bearers.iter_mut().find(|b| b.lcid == lcid) {
                    // modification: unchanged fields keep their values
                    if x.get("reestablishRLC").is_some() {
                        changes.push(BearerChange::RlcReestablish(lcid));
                    }
                    if rlc.is_some() {
                        b.rlc = rlc;
                    }
                    if lc.is_some() {
                        b.lc = lc;
                    }
                    if let Some(Served::Drb(id)) = b.served {
                        if !touched.contains(&id) {
                            touched.push(id);
                        }
                    }
                } else {
                    if served.is_none() {
                        return Err(ConfigError::Missing("servedRadioBearer for a new RLC bearer"));
                    }
                    if matches!(served, Some(Served::Drb(_))) && rlc.is_none() {
                        return Err(ConfigError::Missing("rlc-Config for a new DRB RLC bearer"));
                    }
                    self.rlc_bearers.push(RlcBearer { lcid, served, rlc, lc });
                }
            }
        }
        // 5.3.5.5.7 SpCell dedicated configuration: the Rel-17 NTN HARQ fields (PDSCH- / PUSCH-ServingCellConfig)
        if let Some(d) = cg.get("spCellConfig").and_then(|s| s.get("spCellConfigDedicated")) {
            let bitmap = |v: Option<&V>| -> Option<u32> {
                match v?.alt()? {
                    ("setup", V::Bits(b, 32)) if b.len() == 4 => Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]])),
                    _ => None,
                }
            };
            let pdsch = d.get("pdsch-ServingCellConfig").and_then(|x| x.alt()).and_then(|(a, v)| (a == "setup").then_some(v));
            let pusch = d.get("uplinkConfig").and_then(|u| u.get("pusch-ServingCellConfig")).and_then(|x| x.alt()).and_then(|(a, v)| (a == "setup").then_some(v));
            if pdsch.is_some() || pusch.is_some() {
                let mut h = self.harq.unwrap_or(HarqConfig { dl_processes: 8, ul_processes: 16, dl_feedback_disabled: 0, ul_mode_a: u32::MAX });
                if let Some(p) = pdsch {
                    if p.get("nrofHARQ-ProcessesForPDSCH-v1700").is_some() {
                        h.dl_processes = 32;
                    } else if let Some(i) = p.get("nrofHARQ-ProcessesForPDSCH").and_then(|x| x.int()) {
                        h.dl_processes = [2, 4, 6, 10, 12, 16].get(i as usize).copied().unwrap_or(8);
                    }
                    if let Some(b) = bitmap(p.get("downlinkHARQ-FeedbackDisabled-r17")) {
                        h.dl_feedback_disabled = b;
                    }
                }
                if let Some(p) = pusch {
                    if p.get("nrofHARQ-ProcessesForPUSCH-r17").is_some() {
                        h.ul_processes = 32;
                    }
                    if let Some(b) = bitmap(p.get("uplinkHARQ-mode-r17")) {
                        h.ul_mode_a = b;
                    }
                }
                self.harq = Some(h);
            }
        }
        // 5.3.5.5.7 SpCell dedicated configuration: bandwidth parts (TS 38.321 5.15.1; the first active BWPs are active at once)
        if let Some(d) = cg.get("spCellConfig").and_then(|s| s.get("spCellConfigDedicated")) {
            let touches = d.get("downlinkBWP-ToAddModList").is_some() || d.get("firstActiveDownlinkBWP-Id").is_some() || d.get("bwp-InactivityTimer").is_some() || d.get("defaultDownlinkBWP-Id").is_some() || d.get("uplinkConfig").is_some_and(|u| u.get("uplinkBWP-ToAddModList").is_some() || u.get("firstActiveUplinkBWP-Id").is_some());
            if touches {
                let i = self.initial_bwp.ok_or(ConfigError::Unsupported("BWP configuration before the initial BWP of the cell is known".into()))?;
                if let Some(b) = bwp_config(d, i.dl, i.ul, i.unpaired, false)? {
                    self.bwp = Some(b.clone());
                    changes.push(BearerChange::Bwp(b));
                }
            }
        }
        // 5.3.5.5.6 RLF timers & constants
        if let Some(rlf) = cg.get("spCellConfig").and_then(|s| s.get("rlf-TimersAndConstants")) {
            match rlf.alt() {
                Some(("setup", s)) => {
                    use super::types::{N310_VALUES, N311_VALUES, T310_RLF_MS, T311_MS};
                    let t = RlfTimers {
                        t310_ms: *T310_RLF_MS.get(s.get("t310").and_then(|x| x.int()).ok_or(ConfigError::Missing("t310"))? as usize).ok_or(ConfigError::Invalid("t310".into()))?,
                        n310: *N310_VALUES.get(s.get("n310").and_then(|x| x.int()).ok_or(ConfigError::Missing("n310"))? as usize).ok_or(ConfigError::Invalid("n310".into()))?,
                        n311: *N311_VALUES.get(s.get("n311").and_then(|x| x.int()).ok_or(ConfigError::Missing("n311"))? as usize).ok_or(ConfigError::Invalid("n311".into()))?,
                        t311_ms: s.get("t311").and_then(|x| x.int()).and_then(|i| T311_MS.get(i as usize).copied()),
                    };
                    self.rlf = Some(t);
                    changes.push(BearerChange::RlfTimers(t));
                }
                _ => self.rlf = None,
            }
        }
        Ok(())
    }

    fn apply_radio_bearer_config(&mut self, rbc: &V, changes: &mut Vec<BearerChange>, touched: &mut Vec<u8>) -> Result<(), ConfigError> {
        // 5.3.5.6.2 / 5.3.5.6.4 release
        if rbc.get("srb3-ToRelease").is_some() {
            return Err(ConfigError::Unsupported("SRB3".into()));
        }
        if let Some(l) = rbc.get("drb-ToReleaseList").and_then(|x| x.list()) {
            for x in l {
                let id = x.int().ok_or(ConfigError::Invalid("drb-Identity".into()))? as u8;
                if self.drbs.iter().any(|d| d.drb_id == id) {
                    self.drbs.retain(|d| d.drb_id != id);
                    self.rlc_bearers.retain(|b| b.served != Some(Served::Drb(id)));
                    touched.retain(|t| *t != id);
                    changes.push(BearerChange::DrbReleased(id));
                }
            }
        }
        // 5.3.5.6.3 SRB addition/modification
        if let Some(l) = rbc.get("srb-ToAddModList").and_then(|x| x.list()) {
            for x in l {
                let id = x.get("srb-Identity").and_then(|v| v.int()).ok_or(ConfigError::Missing("srb-Identity"))? as u8;
                if !(1..=2).contains(&id) {
                    return Err(ConfigError::Unsupported(format!("SRB{id}")));
                }
                if self.srbs.contains(&id) {
                    changes.push(BearerChange::SrbModified(id));
                } else {
                    self.srbs.push(id);
                    changes.push(BearerChange::SrbAdded(id));
                }
            }
        }
        // 5.3.5.6.5 DRB addition/modification
        if let Some(l) = rbc.get("drb-ToAddModList").and_then(|x| x.list()) {
            for x in l {
                let id = x.get("drb-Identity").and_then(|v| v.int()).ok_or(ConfigError::Missing("drb-Identity"))? as u8;
                let existing = self.drbs.iter().position(|o| o.drb_id == id);
                if !touched.contains(&id) {
                    touched.push(id);
                }
                match existing {
                    // modification of a current DRB: cnAssociation (Cond DRBSetup) and pdcp-Config (Cond PDCP) may be absent,
                    // the DRB keeps them
                    Some(i) if x.get("cnAssociation").is_none() => {
                        if let Some(p) = x.get("pdcp-Config") {
                            self.drbs[i].pdcp = parse_pdcp(p)?;
                        }
                    }
                    Some(i) => self.drbs[i] = parse_drb(x)?,
                    None => self.drbs.push(parse_drb(x)?),
                }
                if existing.is_some() && x.get("reestablishPDCP").is_some() {
                    changes.push(BearerChange::DrbPdcpReestablish(id));
                }
            }
        }
        if let Some(sc) = rbc.get("securityConfig") {
            if let Some(a) = sc.get("securityAlgorithmConfig") {
                let c = a.get("cipheringAlgorithm").and_then(|x| x.int()).ok_or(ConfigError::Missing("cipheringAlgorithm"))? as u8;
                let i = a.get("integrityProtAlgorithm").and_then(|x| x.int()).map(|i| i as u8);
                self.ciphering = Some(c);
                if i.is_some() {
                    self.integrity = i;
                }
                changes.push(BearerChange::SecurityAlgorithms { ciphering: c, integrity: i });
            }
        }
        Ok(())
    }
}

/// bwp-InactivityTimer values in ms (TS 38.331 V19.4.0 ServingCellConfig: ms2 .. ms2560; the spare values give `None`).
pub const BWP_INACTIVITY_TIMER_MS: [u32; 21] = [2, 3, 4, 5, 6, 8, 10, 20, 30, 40, 50, 60, 80, 100, 200, 300, 500, 750, 1280, 1920, 2560];

/// The MAC bandwidth part configuration (`mac::bwp`, TS 38.321 5.15.1) of a decoded ServingCellConfig (the
/// spCellConfigDedicated of a CellGroupConfig): downlinkBWP-ToAddModList and uplinkConfig.uplinkBWP-ToAddModList (each
/// entry needs its bwp-Common here), firstActiveDownlinkBWP-Id / firstActiveUplinkBWP-Id, defaultDownlinkBWP-Id and
/// bwp-InactivityTimer. `initial_dl` / `initial_ul` are the initial BWPs (BWP-Id 0) the UE has from SIB1.
/// `Ok(None)` when the configuration has no BWP field at all.
pub fn bwp_config(d: &V, initial_dl: crate::mac::bwp::Bwp, initial_ul: crate::mac::bwp::Bwp, unpaired: bool, delay_type2: bool) -> Result<Option<crate::mac::bwp::BwpConfig>, ConfigError> {
    use crate::mac::bwp::{location_and_bandwidth, Bwp, BwpConfig, BwpEntity};
    let ul_cfg = d.get("uplinkConfig");
    let (dl_list, ul_list) = (d.get("downlinkBWP-ToAddModList").and_then(V::list), ul_cfg.and_then(|u| u.get("uplinkBWP-ToAddModList")).and_then(V::list));
    let id = |v: Option<&V>, what: &'static str| -> Result<Option<u8>, ConfigError> {
        match v {
            None => Ok(None),
            Some(x) => u8::try_from(x.int().ok_or(ConfigError::Missing(what))?).map(Some).map_err(|_| ConfigError::Invalid(what.into())),
        }
    };
    let (first_dl, first_ul) = (id(d.get("firstActiveDownlinkBWP-Id"), "firstActiveDownlinkBWP-Id")?, id(ul_cfg.and_then(|u| u.get("firstActiveUplinkBWP-Id")), "firstActiveUplinkBWP-Id")?);
    let default_dl = id(d.get("defaultDownlinkBWP-Id"), "defaultDownlinkBWP-Id")?;
    let timer = d.get("bwp-InactivityTimer").and_then(V::int);
    if dl_list.is_none() && ul_list.is_none() && first_dl.is_none() && first_ul.is_none() && default_dl.is_none() && timer.is_none() {
        return Ok(None);
    }
    let one = |e: &V, uplink: bool| -> Result<Bwp, ConfigError> {
        let bid = id(e.get("bwp-Id"), "bwp-Id")?.ok_or(ConfigError::Missing("bwp-Id"))?;
        let c = e.get("bwp-Common").ok_or(ConfigError::Unsupported("BWP without bwp-Common (delta configuration of a BWP)".into()))?;
        let g = c.get("genericParameters").ok_or(ConfigError::Missing("genericParameters"))?;
        let riv = g.get("locationAndBandwidth").and_then(V::int).ok_or(ConfigError::Missing("locationAndBandwidth"))?;
        let (start_rb, size_rb) = location_and_bandwidth(riv as u32).ok_or_else(|| ConfigError::Invalid(format!("locationAndBandwidth {riv}")))?;
        let mu = g.get("subcarrierSpacing").and_then(V::int).ok_or(ConfigError::Missing("subcarrierSpacing"))?;
        if !(0..=3).contains(&mu) {
            return Err(ConfigError::Unsupported(format!("BWP subcarrier spacing index {mu}")));
        }
        let prach = uplink && c.get("rach-ConfigCommon").and_then(V::alt).is_some_and(|(a, _)| a == "setup");
        Ok(Bwp { id: bid, start_rb, size_rb, mu: mu as u8, prach })
    };
    let mut cfg = BwpConfig {
        dl: vec![initial_dl],
        ul: vec![initial_ul],
        first_active_dl: first_dl,
        first_active_ul: first_ul,
        default_dl,
        inactivity_ms: match timer {
            None => None,
            Some(i) => Some(*BWP_INACTIVITY_TIMER_MS.get(i as usize).ok_or(ConfigError::Invalid("bwp-InactivityTimer (spare value)".into()))?),
        },
        unpaired,
        delay_type2,
    };
    for e in dl_list.unwrap_or(&[]) {
        cfg.dl.push(one(e, false)?);
    }
    for e in ul_list.unwrap_or(&[]) {
        cfg.ul.push(one(e, true)?);
    }
    BwpEntity::new(cfg.clone()).map_err(|e| ConfigError::Invalid(format!("BWP configuration: {e:?}")))?;
    Ok(Some(cfg))
}

#[cfg(test)]
mod bwp_tests {
    use super::*;
    use crate::mac::bwp::{riv_of, Bwp, BwpEntity, PdcchOutcome};
    use crate::rrc::engine::{decode, encode};
    use crate::rrc::ies_dedicated::SERVING_CELL_CONFIG_IE;

    fn generic(start: u32, size: u32) -> V {
        V::seq(vec![("locationAndBandwidth", V::Int(i64::from(riv_of(start, size).unwrap()))), ("subcarrierSpacing", V::Enum(1))])
    }

    fn scc(first: i64, timer: Option<u32>) -> V {
        let dl = |id: i64, start, size| V::seq(vec![("bwp-Id", V::Int(id)), ("bwp-Common", V::seq(vec![("genericParameters", generic(start, size))]))]);
        let ul = |id: i64, start, size| V::seq(vec![("bwp-Id", V::Int(id)), ("bwp-Common", V::seq(vec![("genericParameters", generic(start, size))]))]);
        let mut f = vec![("downlinkBWP-ToAddModList", V::List(vec![dl(1, 0, 106), dl(2, 27, 52)])), ("firstActiveDownlinkBWP-Id", V::Int(first))];
        if let Some(t) = timer {
            f.push(("bwp-InactivityTimer", V::Enum(t)));
        }
        f.push(("defaultDownlinkBWP-Id", V::Int(2)));
        f.push(("uplinkConfig", V::seq(vec![("uplinkBWP-ToAddModList", V::List(vec![ul(1, 0, 106), ul(2, 27, 52)])), ("firstActiveUplinkBWP-Id", V::Int(first))])));
        f.push(("tag-Id", V::Int(0)));
        V::seq(f)
    }

    /// PHY-005: a ServingCellConfig with two more BWPs per direction goes through the UPER codec, becomes the MAC
    /// configuration (RIV, SCS, ids, default BWP, timer ms20 = index 7) and drives a BWP entity: active on BWP 1 by RRC,
    /// back to the default BWP 2 when the timer expires, to BWP 1 again by a DCI indicator.
    #[test]
    fn serving_cell_config_becomes_the_mac_bwp_configuration() {
        let v = scc(1, Some(7));
        let (bytes, bits) = encode(&SERVING_CELL_CONFIG_IE, &v).unwrap();
        assert!(bits > 100, "{bits} bits");
        let d = decode(&SERVING_CELL_CONFIG_IE, &bytes).unwrap();
        let init = Bwp { id: 0, start_rb: 0, size_rb: 24, mu: 1, prach: true };
        let cfg = bwp_config(&d, init, init, true, false).unwrap().unwrap();
        assert_eq!(cfg.dl.iter().map(|b| (b.id, b.start_rb, b.size_rb, b.mu)).collect::<Vec<_>>(), vec![(0, 0, 24, 1), (1, 0, 106, 1), (2, 27, 52, 1)]);
        assert_eq!(cfg.ul.iter().map(|b| (b.id, b.size_rb, b.prach)).collect::<Vec<_>>(), vec![(0, 24, true), (1, 106, false), (2, 52, false)]);
        assert_eq!((cfg.first_active_dl, cfg.first_active_ul, cfg.default_dl, cfg.inactivity_ms), (Some(1), Some(1), Some(2), Some(20)));
        let mut e = BwpEntity::new(cfg).unwrap();
        assert_eq!(e.active_dl().size_rb, 106);
        e.on_pdcch_scheduling(0);
        assert_eq!(e.tick(40).map(|s| (s.dl, s.ul)), Some((2, 2)));
        assert!(matches!(e.on_pdcch_indicator(50, false, 1, false).unwrap(), PdcchOutcome::Switched(_)));
        assert_eq!(e.active_ul().size_rb, 106);
        // nothing about BWPs: no configuration; a first active BWP that is not configured, a spare timer value and an
        // entry without bwp-Common are refused
        assert_eq!(bwp_config(&V::seq(vec![]), init, init, true, false).unwrap(), None);
        assert!(matches!(bwp_config(&scc(3, None), init, init, true, false), Err(ConfigError::Invalid(_))));
        assert!(matches!(bwp_config(&scc(1, Some(25)), init, init, true, false), Err(ConfigError::Invalid(_))));
        let bare = V::seq(vec![("downlinkBWP-ToAddModList", V::List(vec![V::seq(vec![("bwp-Id", V::Int(1))])]))]);
        assert!(matches!(bwp_config(&bare, init, init, false, false), Err(ConfigError::Unsupported(_))));
    }
}
