//! WP-17 mobility: UE measurements, event A3, MeasurementReport, handover decision inputs and the RRC messages of a
//! handover (TS 38.215, TS 38.331 5.5 and 5.3.5.5.2, TS 38.133 10.1.6, TS 33.501 6.9).
//!
//! * [`RfScenario`]: the room RF of two cells (log-distance path loss, a UE walking from one to the other).
//! * [`measure_cell_dbm`]: the UE measures a cell's SS-RSRP from `(received, expected)` reference REs with
//!   `phy::meas_l1::measure_reference` (the reference REs are synthetic QPSK, not the cell's SSB grid).
//! * [`MeasSpec`]: the `MeasConfig` the gNB sends (one NR measObject, one eventA3 reportConfig, one measId, layer-3
//!   filter) as RRC IEs, and read back by the UE from the decoded message.
//! * [`MeasEngine`]: UE-side L3 filtering (5.5.3.2), entering/leaving conditions of event A3 (5.5.4.4: `Mn + Ofn + Ocn
//!   - Hys > Mp + Ofp + Ocp + Off`, offsets and cell individual offsets 0 here), time-to-trigger, one report.
//! * [`HoCommand`]: RRCReconfiguration with `reconfigurationWithSync` (new C-RNTI, T304, target PCI) and
//!   `masterKeyUpdate` (NCC), built by the target gNB and applied by the UE.
//!
//! The handover itself (N2 preparation, execution, path switch) is orchestrated in `sim_network.rs`
//! (`SimNetwork::enable_mobility` / `mobility_step`).

use alloc::collections::BTreeMap;

use crate::phy::meas_l1::{measure_reference, rsrp_l3_index};
use crate::phy::pdsch_link::Rng;
use crate::phy::pucch::cx::Cx;
use crate::phy::gold_sequence;
use crate::rrc::engine::V;
use crate::rrc_proc::msg;
use crate::rrc_proc::types::RrcProcError;

/// `TimeToTrigger` enumeration of TS 38.331 6.3.2 in ms.
pub const TTT_MS: [u32; 16] = [0, 40, 64, 80, 100, 128, 160, 256, 320, 480, 512, 640, 1024, 1280, 2560, 5120];
/// `T304` enumeration in ms.
pub const T304_MS: [u32; 8] = [50, 100, 150, 200, 500, 1000, 2000, 10000];
/// Thermal noise per 30 kHz RE (-174 dBm/Hz + 44.8 dB) plus a 7 dB noise figure.
pub const NOISE_PER_RE_DBM: f64 = -122.2;
const REF_RES: usize = 144;

// ------------------------------------------------------------------ room RF ---

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RfCell {
    pub pci: u16,
    pub x_m: f64,
    /// SS-RSRP at 10 m.
    pub rsrp_at_10m_dbm: f64,
    pub path_loss_exponent: f64,
}

/// Cells on a line and a UE moving along it at constant speed.
#[derive(Debug, Clone, PartialEq)]
pub struct RfScenario {
    pub cells: Vec<RfCell>,
    pub ue_start_m: f64,
    pub speed_mps: f64,
}

impl RfScenario {
    /// Two cells 600 m apart, the UE starts at the first and walks to the second at `speed_mps`.
    pub fn two_cells(serving_pci: u16, target_pci: u16, speed_mps: f64) -> Self {
        let cell = |pci, x_m| RfCell { pci, x_m, rsrp_at_10m_dbm: -60.0, path_loss_exponent: 3.5 };
        RfScenario { cells: vec![cell(serving_pci, 0.0), cell(target_pci, 600.0)], ue_start_m: 0.0, speed_mps }
    }

    pub fn ue_x(&self, t_ms: u64) -> f64 {
        self.ue_start_m + self.speed_mps * t_ms as f64 / 1000.0
    }

    /// True SS-RSRP of `pci` at the UE at `t_ms`.
    pub fn rsrp_dbm(&self, pci: u16, t_ms: u64) -> Option<f64> {
        let c = self.cells.iter().find(|c| c.pci == pci)?;
        let d = (c.x_m - self.ue_x(t_ms)).abs().max(10.0);
        Some(c.rsrp_at_10m_dbm - 10.0 * c.path_loss_exponent * (d / 10.0).log10())
    }
}

/// UE L1 measurement of one cell: 144 reference REs (unit-power QPSK from the cell's PCI) received at `true_rsrp_dbm`
/// plus thermal noise, measured with `measure_reference` (38.215 5.1.1: linear average of the RE power).
pub fn measure_cell_dbm(pci: u16, true_rsrp_dbm: f64, rng: &mut Rng) -> f64 {
    let bits = gold_sequence(u32::from(pci) * 31 + 7, 2 * REF_RES).expect("gold");
    let amp = 10f64.powf(true_rsrp_dbm / 20.0);
    let sd = (10f64.powf(NOISE_PER_RE_DBM / 10.0) / 2.0).sqrt();
    let s = core::f64::consts::FRAC_1_SQRT_2;
    let pairs: Vec<(Cx, Cx)> = (0..REF_RES)
        .map(|i| {
            let r = Cx::new(s * (1.0 - 2.0 * f64::from(bits[2 * i])), s * (1.0 - 2.0 * f64::from(bits[2 * i + 1])));
            let y = Cx::new(amp * r.re + sd * rng.gauss(), amp * r.im + sd * rng.gauss());
            (y, r)
        })
        .collect();
    10.0 * measure_reference(&pairs).rsrp.max(1e-30).log10()
}

// ---------------------------------------------------------------- L3 filter ---

/// Layer-3 filter of TS 38.331 5.5.3.2: `F_n = (1 - a) F_{n-1} + a M_n`, `a = 1 / 2^(k / 4)`; the first measurement
/// initialises the filter.
#[derive(Debug, Clone, PartialEq)]
pub struct L3Filter {
    a: f64,
    value: Option<f64>,
}

impl L3Filter {
    /// `k` = the `filterCoefficient` value (fc4 = 4 ...).
    pub fn new(k: u8) -> Self {
        Self { a: 1.0 / 2f64.powf(f64::from(k) / 4.0), value: None }
    }
    pub fn update(&mut self, m: f64) -> f64 {
        let f = match self.value {
            None => m,
            Some(p) => (1.0 - self.a) * p + self.a * m,
        };
        self.value = Some(f);
        f
    }
}

/// The `filterCoefficientRSRP` enumeration (fc0..fc9, fc11, fc13, fc15, fc17, fc19).
pub const FILTER_COEFFICIENTS: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 13, 15, 17, 19];

// --------------------------------------------------------------- MeasConfig ---

/// Event A3 parameters as signalled (hysteresis and offset in 0.5 dB units).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct A3 {
    pub offset_half_db: i32,
    pub hysteresis_half_db: i32,
    pub ttt_ms: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasSpec {
    pub meas_id: u8,
    pub a3: A3,
    /// `filterCoefficientRSRP` enumerator index into [`FILTER_COEFFICIENTS`].
    pub filter_index: u8,
    pub max_report_cells: u8,
}

impl MeasSpec {
    /// Lab default: A3 offset 3 dB, hysteresis 1 dB, TTT 160 ms, fc4.
    pub fn lab() -> Self {
        MeasSpec { meas_id: 1, a3: A3 { offset_half_db: 6, hysteresis_half_db: 2, ttt_ms: 160 }, filter_index: 4, max_report_cells: 2 }
    }

    /// `MeasConfig` IE (TS 38.331 6.3.2).
    pub fn to_ie(&self) -> V {
        let ttt = TTT_MS.iter().position(|t| *t == self.a3.ttt_ms).expect("TimeToTrigger value") as u32;
        let object = V::seq(vec![
            ("measObjectId", V::Int(1)),
            (
                "measObject",
                V::choice(
                    "measObjectNR",
                    V::seq(vec![
                        ("referenceSignalConfig", V::seq(vec![("ssb-ConfigMobility", V::seq(vec![("deriveSSB-IndexFromCell", V::Bool(true))]))])),
                        ("quantityConfigIndex", V::Int(1)),
                        ("offsetMO", V::seq(vec![])),
                    ]),
                ),
            ),
        ]);
        let event = V::choice(
            "eventA3",
            V::seq(vec![
                ("a3-Offset", V::choice("rsrp", V::Int(i64::from(self.a3.offset_half_db)))),
                ("reportOnLeave", V::Bool(false)),
                ("hysteresis", V::Int(i64::from(self.a3.hysteresis_half_db))),
                ("timeToTrigger", V::Enum(ttt)),
                ("useAllowedCellList", V::Bool(false)),
            ]),
        );
        let report = V::seq(vec![
            ("reportConfigId", V::Int(1)),
            (
                "reportConfig",
                V::choice(
                    "reportConfigNR",
                    V::seq(vec![(
                        "reportType",
                        V::choice(
                            "eventTriggered",
                            V::seq(vec![
                                ("eventId", event),
                                ("rsType", V::Enum(0)),
                                ("reportInterval", V::Enum(0)),
                                ("reportAmount", V::Enum(0)),
                                ("reportQuantityCell", V::seq(vec![("rsrp", V::Bool(true)), ("rsrq", V::Bool(false)), ("sinr", V::Bool(false))])),
                                ("maxReportCells", V::Int(i64::from(self.max_report_cells))),
                                ("includeBeamMeasurements", V::Bool(false)),
                            ]),
                        ),
                    )]),
                ),
            ),
        ]);
        V::seq(vec![
            ("measObjectToAddModList", V::List(vec![object])),
            ("reportConfigToAddModList", V::List(vec![report])),
            ("measIdToAddModList", V::List(vec![V::seq(vec![("measId", V::Int(i64::from(self.meas_id))), ("measObjectId", V::Int(1)), ("reportConfigId", V::Int(1))])])),
            (
                "quantityConfig",
                V::seq(vec![(
                    "quantityConfigNR-List",
                    V::List(vec![V::seq(vec![(
                        "quantityConfigCell",
                        V::seq(vec![
                            ("ssb-FilterConfig", V::seq(vec![("filterCoefficientRSRP", V::Enum(u32::from(self.filter_index)))])),
                            ("csi-RS-FilterConfig", V::seq(vec![])),
                        ]),
                    )])]),
                )]),
            ),
        ])
    }

    /// The UE reads the configuration back from the decoded `MeasConfig`.
    pub fn from_ie(v: &V) -> Option<MeasSpec> {
        let id = v.get("measIdToAddModList")?.list()?.first()?;
        let meas_id = id.get("measId")?.int()? as u8;
        let rc = v.get("reportConfigToAddModList")?.list()?.first()?.get("reportConfig")?.alt()?.1;
        let (_, trig) = rc.get("reportType")?.alt()?;
        let (_, ev) = trig.get("eventId")?.alt()?;
        let max_report_cells = trig.get("maxReportCells")?.int()? as u8;
        let (_, off) = ev.get("a3-Offset")?.alt()?;
        let ttt = ev.get("timeToTrigger")?.int()? as u32;
        let filter_index = v
            .path("quantityConfig.quantityConfigNR-List")
            .and_then(|l| l.list())
            .and_then(|l| l.first())
            .and_then(|q| q.path("quantityConfigCell.ssb-FilterConfig"))
            .and_then(|f| f.get("filterCoefficientRSRP")).and_then(|f| f.int())
            .unwrap_or(4) as u8;
        Some(MeasSpec {
            meas_id,
            a3: A3 { offset_half_db: off.int()? as i32, hysteresis_half_db: ev.get("hysteresis")?.int()? as i32, ttt_ms: *TTT_MS.get(ttt as usize)? },
            filter_index,
            max_report_cells,
        })
    }
}

// ------------------------------------------------------------- UE engine ---

/// What a triggered report carries (reported values are the L3 index of Table 10.1.6.1-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasReportValues {
    pub meas_id: u8,
    pub serving: (u16, u8),
    pub neighbours: Vec<(u16, u8)>,
}

impl MeasReportValues {
    /// `MeasurementReport` IEs (`measResults`).
    pub fn to_ie(&self) -> V {
        let cell = |pci: u16, idx: u8| {
            V::seq(vec![("physCellId", V::Int(i64::from(pci))), ("measResult", V::seq(vec![("cellResults", V::seq(vec![("resultsSSB-Cell", V::seq(vec![("rsrp", V::Int(i64::from(idx)))]))]))]))])
        };
        let mut mr = vec![
            ("measId", V::Int(i64::from(self.meas_id))),
            ("measResultServingMOList", V::List(vec![V::seq(vec![("servCellId", V::Int(0)), ("measResultServingCell", cell(self.serving.0, self.serving.1))])])),
        ];
        if !self.neighbours.is_empty() {
            mr.push(("measResultNeighCells", V::choice("measResultListNR", V::List(self.neighbours.iter().map(|(p, i)| cell(*p, *i)).collect()))));
        }
        V::seq(vec![("measResults", V::seq(mr))])
    }

    /// gNB side: decode the IEs of a received `measurementReport`.
    pub fn from_ie(ies: &V) -> Option<MeasReportValues> {
        let mr = ies.get("measResults")?;
        let rsrp = |c: &V| c.path("measResult.cellResults.resultsSSB-Cell.rsrp").and_then(|r| r.int()).map(|r| r as u8);
        let pci = |c: &V| c.get("physCellId").and_then(|p| p.int()).map(|p| p as u16);
        let sc = mr.get("measResultServingMOList")?.list()?.first()?.get("measResultServingCell")?;
        let neighbours = match mr.get("measResultNeighCells").and_then(|n| n.alt()) {
            Some((_, l)) => l.list()?.iter().filter_map(|c| Some((pci(c)?, rsrp(c)?))).collect(),
            None => Vec::new(),
        };
        Some(MeasReportValues { meas_id: mr.get("measId")?.int()? as u8, serving: (pci(sc)?, rsrp(sc)?), neighbours })
    }
}

/// Lower bound in dBm of an L3 SS-RSRP reported value (Table 10.1.6.1-1: `RSRP_i = [-157 + i, -156 + i)`).
pub fn rsrp_index_dbm(idx: u8) -> f64 {
    f64::from(idx) - 157.0
}

#[derive(Debug, Clone)]
pub struct MeasEngine {
    spec: MeasSpec,
    filters: BTreeMap<u16, L3Filter>,
    /// Neighbour whose entering condition holds since `.1` ms.
    entering: BTreeMap<u16, u64>,
    reported: bool,
    pub log: Vec<String>,
}

impl MeasEngine {
    pub fn new(spec: MeasSpec) -> Self {
        Self { spec, filters: BTreeMap::new(), entering: BTreeMap::new(), reported: false, log: Vec::new() }
    }

    pub fn spec(&self) -> &MeasSpec {
        &self.spec
    }

    /// Latest filtered RSRP of `pci`.
    pub fn filtered(&self, pci: u16) -> Option<f64> {
        self.filters.get(&pci).and_then(|f| f.value)
    }

    /// The serving cell changed (handover done): re-arm the report and drop the TTT state.
    pub fn serving_changed(&mut self) {
        self.entering.clear();
        self.reported = false;
    }

    /// One measurement occasion at `now_ms`: raw L1 samples of the serving cell and neighbours. Returns the report when
    /// the entering condition of A3 has held for `TimeToTrigger` for some neighbour (once: `reportAmount r1`).
    pub fn sample(&mut self, now_ms: u64, serving: (u16, f64), neighbours: &[(u16, f64)]) -> Option<MeasReportValues> {
        let k = FILTER_COEFFICIENTS[usize::from(self.spec.filter_index)];
        let mp = self.filters.entry(serving.0).or_insert_with(|| L3Filter::new(k)).update(serving.1);
        let mut filtered = Vec::new();
        for (pci, m) in neighbours {
            filtered.push((*pci, self.filters.entry(*pci).or_insert_with(|| L3Filter::new(k)).update(*m)));
        }
        let hys = f64::from(self.spec.a3.hysteresis_half_db) / 2.0;
        let off = f64::from(self.spec.a3.offset_half_db) / 2.0;
        let mut ready = false;
        for (pci, mn) in &filtered {
            let entering = mn - hys > mp + off; // A3-1
            let leaving = mn + hys < mp + off; // A3-2
            if entering {
                let since = *self.entering.entry(*pci).or_insert(now_ms);
                if now_ms - since >= u64::from(self.spec.a3.ttt_ms) && !self.reported {
                    ready = true;
                }
            } else if leaving {
                self.entering.remove(pci);
            }
        }
        if !ready {
            return None;
        }
        self.reported = true;
        filtered.sort_by(|a, b| b.1.total_cmp(&a.1));
        let neighbours = filtered.iter().filter(|(p, _)| self.entering.contains_key(p)).take(usize::from(self.spec.max_report_cells)).map(|(p, m)| (*p, rsrp_l3_index(*m))).collect();
        self.log.push(format!("meas: A3 entering held {} ms at {now_ms} ms, report for measId {}", self.spec.a3.ttt_ms, self.spec.meas_id));
        Some(MeasReportValues { meas_id: self.spec.meas_id, serving: (serving.0, rsrp_l3_index(mp)), neighbours })
    }
}

// --------------------------------------------------------------- HO command ---

/// `reconfigurationWithSync` + `masterKeyUpdate` of a handover RRCReconfiguration (5.3.5.5.2, 5.3.5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoCommand {
    pub target_pci: u16,
    pub new_c_rnti: u16,
    /// T304 in ms: one of [`T304_MS`] (the `t304` enumeration of ReconfigurationWithSync).
    pub t304_ms: u32,
    /// `nextHopChainingCount` of the key the target derived K_gNB* from.
    pub ncc: u8,
    /// `rach-ConfigDedicated` (uplink) contention-free resource: (SSB index, ra-PreambleIndex); `None` = contention-based RA.
    pub cfra: Option<(u8, u8)>,
}

impl HoCommand {
    /// The criticalExtensions IEs of the RRCReconfiguration.
    fn ies(&self) -> Result<V, RrcProcError> {
        self.ies_with(None, None)
    }

    /// The criticalExtensions IEs with the target cell's NTN-Config in spCellConfigCommon (`ntn-Config-r17`, TS 38.331
    /// ServingCellConfigCommon): the UE starts T430 for the target cell from it (5.3.5.5.2).
    fn ies_with(&self, ntn: Option<&crate::rrc::ntn::NtnConfig>, common: Option<&TargetCommon>) -> Result<V, RrcProcError> {
        let t304 = T304_MS.iter().position(|t| *t == self.t304_ms).ok_or(RrcProcError::Invalid("t304".into()))? as u32;
        let mut scc = vec![("physCellId", V::Int(i64::from(self.target_pci)))];
        if let Some(c) = common {
            scc.push(("uplinkConfigCommon", c.uplink_config_common()?));
        }
        scc.extend([("dmrs-TypeA-Position", V::Enum(0)), ("ss-PBCH-BlockPower", V::Int(0))]);
        if let Some(c) = ntn {
            scc.push(("ntn-Config-r17", c.to_v()));
        }
        let mut sync = vec![
            ("spCellConfigCommon", V::seq(scc)),
            ("newUE-Identity", V::Int(i64::from(self.new_c_rnti))),
            ("t304", V::Enum(t304)),
        ];
        if let Some((ssb, preamble)) = self.cfra {
            // CFRA on one SSB resource; occasions absent (Need S: the RACH-ConfigCommon occasions of the target are used),
            // ra-ssb-OccasionMaskIndex 0 = all occasions of the SSB (TS 38.321 Table 7.4-1).
            let res = V::seq(vec![("ssb", V::Int(i64::from(ssb))), ("ra-PreambleIndex", V::Int(i64::from(preamble)))]);
            let cfra = V::seq(vec![("resources", V::choice("ssb", V::seq(vec![("ssb-ResourceList", V::List(vec![res])), ("ra-ssb-OccasionMaskIndex", V::Int(0))])))]);
            sync.push(("rach-ConfigDedicated", V::choice("uplink", V::seq(vec![("cfra", cfra)]))));
        }
        let cg = V::seq(vec![("cellGroupId", V::Int(0)), ("spCellConfig", V::seq(vec![("reconfigurationWithSync", V::seq(sync))]))]);
        Ok(V::seq(vec![(
            "nonCriticalExtension",
            V::seq(vec![
                ("masterCellGroup", cg),
                ("masterKeyUpdate", V::seq(vec![("keySetChangeIndicator", V::Bool(false)), ("nextHopChainingCount", V::Int(i64::from(self.ncc)))])),
            ]),
        )]))
    }

    /// The RRCReconfiguration (DL-DCCH) the target gNB hands to the source in the Handover Request Acknowledge.
    pub fn encode(&self, tx: u8) -> Result<Vec<u8>, RrcProcError> {
        msg::enc_dl_dcch("rrcReconfiguration", Some(tx), self.ies()?)
    }

    /// As [`HoCommand::encode`], to an NTN target cell: spCellConfigCommon carries the target's NTN-Config.
    pub fn encode_with_ntn(&self, tx: u8, ntn: &crate::rrc::ntn::NtnConfig) -> Result<Vec<u8>, RrcProcError> {
        msg::enc_dl_dcch("rrcReconfiguration", Some(tx), self.ies_with(Some(ntn), None)?)
    }

    /// The RRCReconfiguration of an inter-gNB handover built by the target gNB: spCellConfigCommon also carries the target
    /// cell's own common RACH configuration (uplinkConfigCommon initialUplinkBWP rach-ConfigCommon; TS 38.300 V19.4.0
    /// 9.2.3.2.1 RACH configuration i)/ii) of the Handover Command).
    pub fn encode_for_target(&self, tx: u8, common: &TargetCommon) -> Result<Vec<u8>, RrcProcError> {
        msg::enc_dl_dcch("rrcReconfiguration", Some(tx), self.ies_with(None, Some(common))?)
    }

    /// TS 38.331 11.2.2 HandoverCommand with [`HoCommand::encode_for_target`]'s RRCReconfiguration: the target's
    /// Target2SourceNG-RANnodeTranspContainer.
    pub fn handover_command_for_target(&self, tx: u8, common: &TargetCommon) -> Result<Vec<u8>, RrcProcError> {
        let reconf = V::seq(vec![("rrc-TransactionIdentifier", V::Int(i64::from(tx))), ("criticalExtensions", V::choice("rrcReconfiguration", self.ies_with(None, Some(common))?))]);
        let v = V::seq(vec![("criticalExtensions", V::choice("c1", V::choice("handoverCommand", V::seq(vec![("handoverCommandMessage", reconf)]))))]);
        Ok(crate::rrc::engine::encode(&crate::rrc::messages::HANDOVER_COMMAND, &v)?.0)
    }

    /// UE side: the target cell's NTN-Config (`spCellConfigCommon.ntn-Config-r17`) of a handover RRCReconfiguration, if any.
    pub fn target_ntn_config(dl_dcch: &[u8]) -> Option<crate::rrc::ntn::NtnConfig> {
        msg::parse_reconfiguration_with_sync(dl_dcch, 0).and_then(|(_, _, n)| n)
    }

    /// TS 38.331 11.2.2 HandoverCommand: `handoverCommandMessage` OCTET STRING (CONTAINING RRCReconfiguration), the
    /// Target2SourceNG-RANnodeTranspContainer of an Xn HANDOVER REQUEST ACKNOWLEDGE (TS 38.423 9.1.1.2).
    pub fn handover_command(&self, tx: u8) -> Result<Vec<u8>, RrcProcError> {
        let reconf = V::seq(vec![("rrc-TransactionIdentifier", V::Int(i64::from(tx))), ("criticalExtensions", V::choice("rrcReconfiguration", self.ies()?))]);
        let v = V::seq(vec![("criticalExtensions", V::choice("c1", V::choice("handoverCommand", V::seq(vec![("handoverCommandMessage", reconf)]))))]);
        Ok(crate::rrc::engine::encode(&crate::rrc::messages::HANDOVER_COMMAND, &v)?.0)
    }

    /// Source side: the DL-DCCH RRCReconfiguration carried by a HandoverCommand (sent unchanged to the UE, 38.300 9.2.3.2.1).
    pub fn dl_dcch_from_handover_command(container: &[u8]) -> Result<Vec<u8>, RrcProcError> {
        let v = crate::rrc::engine::decode(&crate::rrc::messages::HANDOVER_COMMAND, container)?;
        let reconf = v.path("criticalExtensions.c1.handoverCommand.handoverCommandMessage").ok_or(RrcProcError::Unexpected("HandoverCommand"))?;
        let dl = V::seq(vec![("message", V::choice("c1", V::choice("rrcReconfiguration", reconf.clone())))]);
        Ok(crate::rrc::engine::encode(&crate::rrc::messages::DL_DCCH_MESSAGE, &dl)?.0)
    }

    /// UE side: `Some` when the RRCReconfiguration carries `reconfigurationWithSync`; the transaction id with it.
    pub fn parse(dl_dcch: &[u8]) -> Option<(u8, HoCommand)> {
        let (alt, body) = msg::peek_dl_dcch(dl_dcch).ok()?;
        if alt != "rrcReconfiguration" {
            return None;
        }
        let ies = msg::crit_ies(&body, alt).ok()?;
        let ext = ies.get("nonCriticalExtension")?;
        let sync = ext.path("masterCellGroup.spCellConfig.reconfigurationWithSync")?;
        let t304 = sync.get("t304")?.int()? as u32;
        let cfra = match sync.path("rach-ConfigDedicated.uplink.cfra.resources.ssb.ssb-ResourceList") {
            Some(l) => {
                let r = l.list()?.first()?;
                Some((r.get("ssb")?.int()? as u8, r.get("ra-PreambleIndex")?.int()? as u8))
            }
            None => None,
        };
        Some((
            msg::tx_id(&body),
            HoCommand {
                target_pci: sync.path("spCellConfigCommon.physCellId")?.int()? as u16,
                new_c_rnti: sync.get("newUE-Identity")?.int()? as u16,
                t304_ms: *T304_MS.get(t304 as usize)?,
                ncc: ext.path("masterKeyUpdate.nextHopChainingCount")?.int()? as u8,
                cfra,
            },
        ))
    }
}

/// Common configuration of the target cell that its gNB puts into the handover command's spCellConfigCommon: the target's
/// own `RACH-ConfigCommon` (the one of its SIB1) on its initial UL BWP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetCommon {
    pub rach: crate::phy::Sib1RachConfigCommon,
    /// BWP-UplinkCommon genericParameters: locationAndBandwidth (RIV, TS 38.214 5.1.2.2.2) and subcarrierSpacing index
    /// (SubcarrierSpacing kHz15 = 0, kHz30 = 1, ...), as in the cell's SIB1.
    pub location_and_bandwidth: u16,
    pub scs: u32,
}

impl TargetCommon {
    /// UplinkConfigCommon (ServingCellConfigCommon) with the initialUplinkBWP carrying rach-ConfigCommon `setup`; `dummy`
    /// (TimeAlignmentTimer) infinity as the lab SIB1's timeAlignmentTimerCommon.
    fn uplink_config_common(&self) -> Result<V, RrcProcError> {
        let bits = crate::phy::encode_sib1_rach_config_common(self.rach).map_err(|e| RrcProcError::Invalid(format!("RACH-ConfigCommon: {e:?}")))?;
        let rach = crate::rrc::engine::decode(&crate::rrc::ies_bwp::RACH_CONFIG_COMMON, &bits.bytes)?;
        let bwp = V::seq(vec![
            ("genericParameters", V::seq(vec![("locationAndBandwidth", V::Int(i64::from(self.location_and_bandwidth))), ("subcarrierSpacing", V::Enum(self.scs))])),
            ("rach-ConfigCommon", V::choice("setup", rach)),
        ]);
        Ok(V::seq(vec![("initialUplinkBWP", bwp), ("dummy", V::Enum(7))]))
    }
}

/// HandoverPreparationInformation with `sourceConfig` (AS-Config, "Cond HO": present in a handover; TS 38.331 V19.4.0 11.2.2):
/// `rrcReconfiguration` = the source's current radio bearer configuration (radioBearerConfig with every DRB of the UE as a
/// drb-ToAddMod: drb-Identity, PDU session, mapped QoS flows), so the target configures the same DRBs. Empty
/// ue-CapabilityRAT-List as [`handover_preparation_information`].
pub fn handover_preparation_information_with(drbs: &[crate::rrc_proc::gnb::DrbSpec]) -> Result<Vec<u8>, RrcProcError> {
    let req = crate::rrc_proc::gnb::ReconfigRequest { add_srb2: true, add_drbs: drbs.to_vec(), ..Default::default() };
    let ies = crate::rrc_proc::gnb::RrcGnb::reconfiguration_ies(&req);
    let rbc = ies.get("radioBearerConfig").cloned().ok_or(RrcProcError::Unexpected("radioBearerConfig"))?;
    let reconf = V::seq(vec![("rrc-TransactionIdentifier", V::Int(0)), ("criticalExtensions", V::choice("rrcReconfiguration", V::seq(vec![("radioBearerConfig", rbc)])))]);
    let v = V::seq(vec![(
        "criticalExtensions",
        V::choice(
            "c1",
            V::choice("handoverPreparationInformation", V::seq(vec![("ue-CapabilityRAT-List", V::List(vec![])), ("sourceConfig", V::seq(vec![("rrcReconfiguration", reconf)]))])),
        ),
    )]);
    Ok(crate::rrc::engine::encode(&crate::rrc::messages::HANDOVER_PREPARATION_INFORMATION, &v)?.0)
}

/// Target side: the DRBs of the source configuration in a HandoverPreparationInformation (`sourceConfig.rrcReconfiguration`
/// radioBearerConfig drb-ToAddModList): (drb-Identity, PDU session, first mapped QFI). Empty without a sourceConfig.
pub fn source_drbs(hpi: &[u8]) -> Result<Vec<(u8, u8, u8)>, RrcProcError> {
    let v = crate::rrc::engine::decode(&crate::rrc::messages::HANDOVER_PREPARATION_INFORMATION, hpi)?;
    let Some(l) = v.path("criticalExtensions.c1.handoverPreparationInformation.sourceConfig.rrcReconfiguration.criticalExtensions.rrcReconfiguration.radioBearerConfig.drb-ToAddModList") else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for d in l.list().unwrap_or_default() {
        let id = d.get("drb-Identity").and_then(V::int).ok_or(RrcProcError::Unexpected("drb-Identity"))? as u8;
        let sdap = d.path("cnAssociation.sdap-Config").ok_or(RrcProcError::Unexpected("sdap-Config"))?;
        let psi = sdap.get("pdu-Session").and_then(V::int).ok_or(RrcProcError::Unexpected("pdu-Session"))? as u8;
        let qfi = sdap.get("mappedQoS-FlowsToAdd").and_then(V::list).and_then(|q| q.first()).and_then(V::int).unwrap_or(1) as u8;
        out.push((id, psi, qfi));
    }
    Ok(out)
}

/// TS 38.331 11.2.2 HandoverPreparationInformation (the `rrc-Context` of an Xn HANDOVER REQUEST): the lab sends an empty
/// `ue-CapabilityRAT-List` (UE capabilities are not forwarded between the lab gNBs: TBD, PROGRESS Q-W17) and no AS-Config.
pub fn handover_preparation_information() -> Result<Vec<u8>, RrcProcError> {
    let v = V::seq(vec![("criticalExtensions", V::choice("c1", V::choice("handoverPreparationInformation", V::seq(vec![("ue-CapabilityRAT-List", V::List(vec![]))]))))]);
    Ok(crate::rrc::engine::encode(&crate::rrc::messages::HANDOVER_PREPARATION_INFORMATION, &v)?.0)
}

/// TS 38.413 9.3.1.97 LastVisitedNGRANCellInformation (carried as an OCTET STRING in the XnAP UE History Information):
/// global cell id, cellSize `medium` (CellSize index 2, the value of the N2 container), time stayed in the cell in s (0..4095).
pub fn last_visited_ngran_cell(plmn: [u8; 3], nci: u64, stayed_s: u16) -> Vec<u8> {
    use crate::ngap::aper::V as A;
    let cgi = A::choice("nR-CGI", A::seq(vec![("pLMNIdentity", A::Octets(plmn.to_vec())), ("nRCellIdentity", crate::ngap::msg::bit_string(nci, 36))]));
    crate::ngap::msg::transfer(
        &crate::ngap::schema::LAST_VISITED_NGRAN_CELL,
        &A::seq(vec![("globalCellID", cgi), ("cellType", A::seq(vec![("cellSize", A::Enum(2))])), ("timeUEStayedInCell", A::Int(i64::from(stayed_s.min(4095))))]),
    )
}

/// The DL-DCCH RRCReconfiguration that configures measurements.
pub fn meas_config_reconfiguration(spec: &MeasSpec, tx: u8) -> Result<Vec<u8>, RrcProcError> {
    msg::enc_dl_dcch("rrcReconfiguration", Some(tx), V::seq(vec![("measConfig", spec.to_ie())]))
}

/// UE side: the `MeasSpec` of an RRCReconfiguration that carries `measConfig`.
pub fn parse_meas_config(dl_dcch: &[u8]) -> Option<MeasSpec> {
    let (alt, body) = msg::peek_dl_dcch(dl_dcch).ok()?;
    if alt != "rrcReconfiguration" {
        return None;
    }
    MeasSpec::from_ie(msg::crit_ies(&body, alt).ok()?.get("measConfig")?)
}

/// UL-DCCH `measurementReport`.
pub fn encode_measurement_report(r: &MeasReportValues) -> Result<Vec<u8>, RrcProcError> {
    msg::enc_ul_dcch("measurementReport", None, r.to_ie())
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
