//! `OranPhy`: the radio-slot driven air interface between `RanCore` and the
//! modem mailbox, built on the verified n48 40 MHz (106 PRB, 30 kHz, 7 DL / 3
//! UL TDD) PHY primitives and the O-RAN CUS-plane codecs.
//!
//! Direction of travel (docs/modem-fw.md has the figure):
//!
//! ```text
//! DL: RanCore -> dl_send -> DU scheduler -> grid (SSB / Type0 SIB1 / PDCCH+PDSCH)
//!       -> O-RAN Section Type 1 C/U-plane Ethernet frames -> AirEnv::du_tx
//!       (P4 port 0 -> 3 -> O-RU) -> AirEnv::dl_air (O-RU slot IQ -> room
//!       channel) -> modem accelerator: SSB timing/CFO, OFDM, blind PDCCH,
//!       PDSCH -> RadioItem -> modem mailbox.
//! UL: modem mailbox -> ue_ul_send -> accelerator (PRACH, PUSCH with TA/CFO
//!       precorrection) -> AirEnv::ul_air / ul_prach_air (room channel -> O-RU
//!       -> U-plane frames -> P4 port 3 -> 0) -> DU PUSCH/PRACH receive ->
//!       RadioItem -> RanCore.
//! ```
//!
//! Slot discipline: one call of [`RadioPhy::advance`] is one 0.5 ms slot of
//! the global radio clock. A slot with nothing scheduled costs nothing (no
//! IQ, no frames); only SSB/SIB1 (while the MAC broadcasts), PRACH occasions
//! and slots that carry a scheduled TB are processed.
//!
//! What stays idealized is listed in docs/modem-fw.md ("What remains
//! idealized"); the main items: the UE does not search absolute frame
//! alignment (the slot label of each delivered block comes from the shared
//! radio clock, SSB timing/CFO within it are estimated from IQ), UL grants
//! are conveyed to the accelerator out of band (no DCI 0_x PDCCH), the
//! scheduling request is a modeled flag (no PUCCH SR), UL DTX detection is
//! replaced by "the RU only returns IQ for granted slots the UE used", no
//! HARQ (first transmission only), single UE, one SSB beam.

use alloc::collections::{BTreeMap, VecDeque};

use crate::coreset::n48_40mhz_type0_frame_opportunities;
use crate::gnb_sib1::{
    encode_n48_sib1_type0_slot, lab_pusch_config_common, lab_ra_search_space, N48Sib1FronthaulConfig,
};
use crate::gnb_ssb::{encode_n48_ssb_slot_fronthaul, N48SsbBandwidthProfile, N48SsbFronthaulConfig, N48SsbSlotTime};
use crate::mac::decode_random_access_response_transport_block;
use crate::oran_fronthaul::{
    decode_ethernet_ecpri, decode_section_type3_uplink_iq, decode_type1_user_section, encode_ethernet_ecpri, encode_ethernet_section_pair,
    encode_n48_grid_symbol_pair_for_carrier, encode_n48_prach_a1_control_sections, encode_type1_uplink_control, split_n48_prach_a1_section_type3,
    Direction, EthernetConfig, IqQuantizationScale, SectionType3Config, SymbolTime,
};
use crate::phy::dci::{PdcchAggregationLevel, RaRntiDciFields, SiDciFields, SiIndicator, TcRntiDciFields};
use crate::phy::prach::{
    generate_prach_a1_waveform, generate_sib1_short_prach_preamble, resolve_n48_prach_a1_frequency_resource, resolve_n48_prach_a1_occasion,
    sib1_random_access_config_from_root, PrachA1FrequencyResource,
};
use crate::phy::{
    acquire_ssb_block_from_iq, derive_n48_msg3_pusch_coding_profile_for_grant, derive_n48_ra_rnti_pdsch_coding_profile,
    receive_n48_msg3_pusch_single_layer, receive_n48_ra_rnti_pdsch_transport_block, receive_n48_random_access_response,
    receive_n48_sib1_rrc_from_type0_occasion, receive_n48_tc_rnti_css_candidate, resolve_n48_msg3_rar_grant,
    resolve_n48_msg3_schedule_from_rar_grant, resolve_n48_ra_response_monitoring_window, resolve_n48_ra_rnti_pdsch_allocation,
    transmit_n48_msg3_pusch_single_layer, transmit_n48_ra_rnti_css_candidate, transmit_n48_ra_rnti_pdsch_single_layer,
    transmit_n48_tc_rnti_css_candidate, CommonSubcarrierSpacing, Complex64, DmrsTypeAPosition, MasterInformationBlock, N48Msg3GrantSchedule,
    NormalizedMinSumConfig, OfdmConfig, OfdmSlotGrid, PdcchConfigSib1, Sib1Message, Sib1RachConfigCommon,
    Sib1RaSearchSpace, Sib1PuschConfigCommon, SsbCandidateSet, SsbMib, N48_40MHZ_CARRIER_SUBCARRIERS, N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER,
    SYMBOLS_PER_SLOT,
};
use crate::radio::{gscn_to_frequency_hz, nr_arfcn_to_frequency_hz, N48_3600_MHZ_40MHZ_PROFILE};
use crate::radio_if::{ItemKind, RadioItem, SI_RNTI};
use crate::radio_phy::{AirEnv, PhyStats, RadioPhy, SlotTag, R};
use crate::ran_core::pack_mib_bits;
use crate::sim_network::SimNetworkError;
use crate::timing::N48_SSB_CANDIDATE_START_SYMBOLS;

const OFDM: OfdmConfig = OfdmConfig { numerology: 1, fft_size: 4096 };
const CARRIER_PRBS: u16 = 106;
const PCI: u16 = 321;
const SLOTS_PER_FRAME: u64 = 20;
const SFN_CYCLE_SLOTS: u64 = 1024 * SLOTS_PER_FRAME;
const IQ_SCALE: IqQuantizationScale = IqQuantizationScale { numerator: 4096, denominator: 1 };
const DECODER: NormalizedMinSumConfig = NormalizedMinSumConfig { max_iterations: 30, normalization: 0.8, llr_clip: 40.0 };
/// Receiver LLR scaling hint (the examples' value for the lab link).
const RX_NOISE_VARIANCE: f64 = 1.0e-3;
/// Unicast PDSCH allocation inside CORESET#0's 24 PRBs (DCI 1_0 RIV range),
/// QPSK MCS 9, TDA row 4 (same family as the verified RAR/Msg4 examples).
const DL_RBS: u8 = 24;
const DL_MCS: u8 = 9;
/// Msg3 / UL data PUSCH: PRBs 4..28, 14 symbols (common TDRA SLIV 13), QPSK MCS 4.
const UL_START_PRB: u16 = 4;
const UL_PRBS: u16 = 24;
const UL_MCS: u8 = 4;
const UL_DMRS_SYMBOLS: [u8; 1] = [2];
/// PUSCH K2 for scheduled data grants (slots between grant and PUSCH).
const UL_DATA_K2: u64 = 4;
/// PRACH: A1, config 67 => SFN % 16 == 1, subframe 9 slot 1 (slot 19).
const PRACH_SFN_MOD: u16 = 16;
const PRACH_SFN_RESIDUE: u16 = 1;
const PRACH_SLOT_IN_FRAME: u64 = 19;
const PRACH_SECTION_ID: u16 = 37;
const PRACH_AMPLITUDE: f64 = 0.1;
/// PRACH detection threshold on the normalized matched-filter metric
/// (`phy::prach` definition); noise-only maxima over the search are ~0.1.
const PRACH_METRIC_THRESHOLD: f64 = 0.5;
/// DU delay search range for PRACH timing (samples at 122.88 MHz, one-way
/// round trip as seen at the RU).
const PRACH_DELAY_SEARCH_SAMPLES: i32 = 320;
/// T_A granularity: N_TA = T_A * 16 * 64 / 2^mu Tc (TS 38.213 4.2); one OFDM
/// sample at 4096/30 kHz is 16 Tc, so T_A * 32 samples for mu = 1.
const TA_SAMPLES_PER_UNIT: i32 = 32;
const TA_MAX: i32 = 3846;
/// SSB search at the UE.
const SSB_MAX_TIMING_OFFSET: usize = 200;
const SSB_RETRACK_MARGIN: usize = 16;
const SSB_FREQUENCY_SEARCH_BINS: usize = 4;
const TX_POWER_DBM_NOTE: f32 = -30.0;

fn err<E: core::fmt::Debug>(what: &'static str) -> impl Fn(E) -> SimNetworkError {
    move |e| SimNetworkError(format!("{what}: {e:?}"))
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct SlotTime {
    sfn: u16,
    sif: u8,
}

fn slot_time(abs: u64) -> SlotTime {
    SlotTime { sfn: ((abs / SLOTS_PER_FRAME) % 1024) as u16, sif: (abs % SLOTS_PER_FRAME) as u8 }
}

fn is_dl(abs: u64) -> bool {
    abs % 10 < 7
}

fn tag_of(abs: u64) -> SlotTag {
    let t = slot_time(abs);
    SlotTag { eaxc_id: 0, frame_id: (t.sfn & 0xff) as u8, subframe_id: t.sif / 2, slot_id: t.sif % 2 }
}

fn symbol_time(abs: u64, symbol: u8) -> SymbolTime {
    let t = tag_of(abs);
    SymbolTime { frame_id: t.frame_id, subframe_id: t.subframe_id, slot_id: t.slot_id, symbol_id: symbol }
}

fn zero_grid(slot_in_subframe: usize) -> OfdmSlotGrid {
    OfdmSlotGrid { config: OFDM, slot_in_subframe, symbols: vec![vec![Complex64::ZERO; OFDM.fft_size]; SYMBOLS_PER_SLOT] }
}

/// FFT bin of carrier subcarrier `sc` (DC at the carrier centre).
fn bin_of_carrier_sc(sc: usize) -> usize {
    let dc = usize::from(CARRIER_PRBS) * 6;
    (sc + OFDM.fft_size - dc) % OFDM.fft_size
}

/// Per symbol, the contiguous PRB ranges that carry any non-zero RE.
fn occupied_prb_ranges(grid: &OfdmSlotGrid) -> Vec<Vec<(u16, u16)>> {
    let mut out = vec![Vec::new(); SYMBOLS_PER_SLOT];
    for (symbol, bins) in grid.symbols.iter().enumerate() {
        let mut run: Option<(u16, u16)> = None;
        for prb in 0..CARRIER_PRBS {
            let used = (0..12).any(|re| {
                let b = bins[bin_of_carrier_sc(usize::from(prb) * 12 + re)];
                b.re != 0.0 || b.im != 0.0
            });
            match (&mut run, used) {
                (Some(r), true) => r.1 += 1,
                (None, true) => run = Some((prb, 1)),
                (Some(_), false) => out[symbol].push(run.take().unwrap()),
                (None, false) => {}
            }
        }
        if let Some(r) = run {
            out[symbol].push(r);
        }
    }
    out
}

/// Multiply `iq[i]` by exp(j*w*i): exact sin/cos every 64 samples, a complex
/// recurrence in between (no trig per sample; deterministic).
fn rotate_phasor(iq: &mut [Complex64], w: f64) {
    let (ds, dc) = w.sin_cos();
    let (mut c, mut s) = (1.0f64, 0.0f64);
    for (i, x) in iq.iter_mut().enumerate() {
        if i % 64 == 0 {
            (s, c) = (w * i as f64).sin_cos();
        }
        *x = Complex64::new(x.re * c - x.im * s, x.re * s + x.im * c);
        (c, s) = (c * dc - s * ds, s * dc + c * ds);
    }
}

fn sw_nr_parallel_inverse(z: &[&[Complex64]]) -> Vec<Vec<Complex64>> {
    crate::phy::parallel_inverse_dft(z)
}

fn bits_to_bytes(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | (b & 1))).collect()
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct OranPhyConfig {
    pub du_mac: [u8; 6],
    pub ru_mac: [u8; 6],
    pub mcc: [u8; 3],
    pub mnc: Vec<u8>,
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct DlWork {
    kind: ItemKind,
    rnti: u16,
    tb: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
enum UlKind {
    Msg3,
    Data,
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct UlPlan {
    kind: UlKind,
    rnti: u16,
    schedule: N48Msg3GrantSchedule,
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Du {
    mib: MasterInformationBlock,
    sib1: Sib1Message,
    ssb_pending: bool,
    sib1_pending: bool,
    dl_q: VecDeque<DlWork>,
    c_seq: u8,
    u_seq: u8,
    ndi: u8,
    /// PRACH frequency placement and Type 3 base description.
    #[allow(dead_code)]
    prach_freq: PrachA1FrequencyResource,
    prach_sections: [SectionType3Config; 3],
    /// UL occasions the DU granted (key = absolute slot).
    ul_plans: BTreeMap<u64, UlPlan>,
    /// TC-RNTI of the last RAR (Msg3 scrambling; the C-RNTI afterwards).
    rnti: u16,
    out: VecDeque<RadioItem>,
    /// PRACH detection references: DFT of the 64 preambles.
    prach_refs: Vec<Vec<Complex64>>,
    /// Residual UL timing (samples, late) left after the quantised T_A, from
    /// the PRACH delay measurement; de-rotated out of the PUSCH grid.
    ul_residual_samples: i32,
    /// N_TA,offset of the cell in samples: the DU's uplink frame (its receive window) starts this much before its
    /// downlink frame (TS 38.211 4.3.1; the value SIB1 announces, or the TS 38.133 Table 7.1.2-2 default).
    n_ta_offset_samples: i32,
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Resolved {
    rach: Sib1RachConfigCommon,
    search_space: Sib1RaSearchSpace,
    pusch: Sib1PuschConfigCommon,
    ul_bwp_start_prb: u16,
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct UeSync {
    mib: SsbMib,
    sample_offset: usize,
    cfo_hz: f64,
    /// UE frame counter minus the shared radio clock's SFN (from PBCH).
    frame_offset: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
enum UeRnti {
    None,
    /// RAR received, contention not resolved: the next DL-SCH TB is Msg4.
    Tc,
    Connected,
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct RaWindow {
    ra_rnti: u16,
    start: u64,
    end: u64,
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Ue {
    sync: Option<UeSync>,
    sib1: Option<Resolved>,
    prach_req: Option<(u8, u8)>,
    sent_preamble: Option<u8>,
    window: Option<RaWindow>,
    rnti: Option<u16>,
    rnti_state: UeRnti,
    ul_q: VecDeque<RadioItem>,
    ul_grants: BTreeMap<u64, UlPlan>,
    ta_samples: i32,
    /// N_TA,offset the UE applies (samples): from n-TimingAdvanceOffset of the decoded SIB1, else the default.
    n_ta_offset_samples: i32,
    /// A 6-bit timing advance command waiting for its application slot (TS 38.213 4.2): uplink slot (0 = none) and
    /// the N_TA (samples) that applies from it.
    ta_pending_slot: u64,
    ta_pending_samples: i32,
    out: VecDeque<RadioItem>,
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]

pub struct OranPhy {
    #[allow(dead_code)]
    cfg: OranPhyConfig,
    eth: EthernetConfig,
    du: Du,
    ue: Ue,
    dl_dci: RaRntiDciFields,
    dl_bytes: usize,
    ul_schedule: N48Msg3GrantSchedule,
    ul_bytes: usize,
    ssb_center_fft_bin: isize,
    stats: PhyStats,
    abs: u64,
    pub log: Vec<String>,
    /// Test/impairment hook: drop (do not transmit) this many unicast DL
    /// TBs after scheduling them (a lost transmission, no HARQ).
    pub drop_dl_tbs: u32,
    /// Determinism trace (off by default): FNV-1a hash of the IQ of every
    /// DL slot at the handset and of every TB delivered by either side, as
    /// `(absolute slot, hash)`; kind 0 = DL IQ, 1 = UL IQ from the modem, 2 = DL TB to the modem, 3 = UL TB to the DU.
    pub trace: Option<Vec<(u8, u64, u64)>>,
    /// Fault injection (tests): the UE uses this N_TA,offset (T_c) whatever SIB1 says, as a UE that ignores
    /// n-TimingAdvanceOffset would.
    pub ue_n_ta_offset_override_tc: Option<u32>,
}

/// N_TA,offset in samples of the 122.88 MHz carrier for an announced n-TimingAdvanceOffset (FR1 band n48).
fn ta_offset_samples(announced: Option<crate::phy::Sib1TimingAdvanceOffset>) -> i32 {
    use crate::phy::Sib1TimingAdvanceOffset as O;
    let tc = announced.map(|o| match o {
        O::N0 => 0,
        O::N25600 => 25600,
        O::N39936 => 39936,
    });
    ta_tc_samples(i64::from(crate::phy::ta::n_ta_offset_tc(tc, crate::phy::ta::FrequencyRange::Fr1)))
}

fn ta_tc_samples(tc: i64) -> i32 {
    crate::phy::ta::tc_to_samples(tc, OFDM.sample_rate_hz().unwrap_or(122_880_000)) as i32
}

fn fnv_f64(h: &mut u64, v: f64) {
    for b in v.to_bits().to_le_bytes() {
        *h = (*h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
    }
}

fn hash_iq(iq: &[Complex64]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for c in iq {
        fnv_f64(&mut h, c.re);
        fnv_f64(&mut h, c.im);
    }
    h
}

fn hash_bytes(b: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &x in b {
        h = (h ^ u64::from(x)).wrapping_mul(0x100_0000_01b3);
    }
    h
}

impl OranPhy {
    pub fn new(cfg: OranPhyConfig) -> R<Self> {
        Self::new_with_ta_offset(cfg, None)
    }

    /// As [`OranPhy::new`] with n-TimingAdvanceOffset `ta_offset` in SIB1 (`None` = not announced: both ends use the
    /// 25600 T_c default of TS 38.133 Table 7.1.2-2 for an FR1 band).
    pub fn new_with_ta_offset(cfg: OranPhyConfig, ta_offset: Option<crate::phy::Sib1TimingAdvanceOffset>) -> R<Self> {
        let profile = N48_3600_MHZ_40MHZ_PROFILE;
        let mib = MasterInformationBlock {
            system_frame_number: 0,
            common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
            ssb_subcarrier_offset: profile.k_ssb_15khz_subcarriers & 0x0f,
            dmrs_type_a_position: DmrsTypeAPosition::Symbol2,
            // Table 13-11 index 5 gives Type0 occasions in DL slots of the
            // 7 DL / 3 UL pattern (index 0 lands in UL).
            pdcch_config_sib1: PdcchConfigSib1 { control_resource_set_zero: 0, search_space_zero: 5 },
            cell_barred: false,
            intra_frequency_reselection_allowed: true,
            spare: 0,
        };
        let idle = crate::gnb_sib1::LabIdleSib1 { timing_advance_offset: ta_offset, ..Default::default() };
        let sib1 = crate::gnb_sib1::build_lab_sib1_message_idle(cfg.mcc, &cfg.mnc, 1, 1, 5, &idle).map_err(SimNetworkError)?;
        let center_hz = nr_arfcn_to_frequency_hz(profile.downlink_arfcn).ok_or_else(|| SimNetworkError("n48 centre ARFCN".into()))?;
        let ssb_hz = gscn_to_frequency_hz(profile.ssb_gscn).ok_or_else(|| SimNetworkError("SSB GSCN".into()))?;
        let bin_hz = OFDM.sample_rate_hz().map_err(err("sample rate"))? as f64 / OFDM.fft_size as f64;
        let ssb_center_fft_bin = ((ssb_hz as i64 - center_hz as i64) as f64 / bin_hz).round() as isize;

        // Unicast DL allocation and its transport block size.
        let dl_dci = RaRntiDciFields {
            coreset_zero_index: 0,
            start_rb: 0,
            length_rbs: DL_RBS,
            time_domain_assignment: 4,
            vrb_to_prb_mapping: 0,
            mcs: DL_MCS,
            tb_scaling: 0,
        };
        let alloc = resolve_n48_ra_rnti_pdsch_allocation(mib, 8, dl_dci, None).map_err(err("DL allocation"))?;
        let re = usize::from(alloc.symbol_count) * 12 - usize::from(alloc.dmrs_cdm_groups_without_data) * 6;
        let dl = derive_n48_ra_rnti_pdsch_coding_profile(dl_dci, re, usize::from(alloc.prb_count)).map_err(err("DL TBS"))?;
        if dl.transport_block_size_bits % 8 != 0 {
            return Err(SimNetworkError("DL TB not byte aligned".into()));
        }
        // Msg3 / UL data allocation via the RAR grant resolver (RAR in slot 0).
        let pusch = lab_pusch_config_common();
        let ul_schedule = resolve_n48_msg3_rar_grant(0, 0, &pusch, CARRIER_PRBS, UL_START_PRB, UL_PRBS, UL_MCS, 0, 0).map_err(err("UL grant"))?;
        let ul = derive_n48_msg3_pusch_coding_profile_for_grant(ul_schedule, false, UL_DMRS_SYMBOLS.len() as u8, 1).map_err(err("UL TBS"))?;
        if ul.transport_block_size_bits % 8 != 0 {
            return Err(SimNetworkError("UL TB not byte aligned".into()));
        }

        let rach = crate::gnb_sib1::lab_rach_config_common();
        let prach_freq = resolve_n48_prach_a1_frequency_resource(rach, OFDM, CARRIER_PRBS, 0, 0).map_err(err("PRACH frequency"))?;
        let base = SectionType3Config {
            direction: Direction::Uplink,
            filter_index: 0,
            time: SymbolTime { frame_id: 0, subframe_id: 9, slot_id: 1, symbol_id: 0 },
            time_offset_ts: 0,
            frame_structure: (12 << 4) | OFDM.numerology,
            cp_length_ts: 576,
            section_id: PRACH_SECTION_ID,
            start_prb: prach_freq.first_prb_in_carrier,
            num_prbs: 12,
            re_mask: 0x0fff,
            num_symbols: 2,
            beam_id: 0,
            frequency_offset_half_subcarriers: 0,
        };
        let prach_sections = split_n48_prach_a1_section_type3(base, CARRIER_PRBS).map_err(err("PRACH sections"))?;
        let mut prach_refs = Vec::new();
        for idx in 0..rach.total_number_of_ra_preambles.unwrap_or(64) {
            let pre = generate_sib1_short_prach_preamble(rach, idx).map_err(err("PRACH reference"))?;
            let n = pre.samples.len();
            let r: Vec<Complex64> = (0..n)
                .map(|k| {
                    let mut a = Complex64::ZERO;
                    for (m, x) in pre.samples.iter().enumerate() {
                        let ph = -core::f64::consts::TAU * ((k * m) % n) as f64 / n as f64;
                        let (c, s) = (ph.cos(), ph.sin());
                        a.re += x.re * c - x.im * s;
                        a.im += x.re * s + x.im * c;
                    }
                    a
                })
                .collect();
            prach_refs.push(r);
        }
        let eth = EthernetConfig { destination: cfg.ru_mac, source: cfg.du_mac, vlan: None };
        Ok(OranPhy {
            cfg,
            eth,
            du: Du {
                mib,
                sib1,
                ssb_pending: false,
                sib1_pending: false,
                dl_q: VecDeque::new(),
                c_seq: 0,
                u_seq: 0,
                ndi: 0,
                prach_freq,
                prach_sections,
                ul_plans: BTreeMap::new(),
                rnti: 0,
                out: VecDeque::new(),
                prach_refs,
                ul_residual_samples: 0,
                n_ta_offset_samples: ta_offset_samples(ta_offset),
            },
            ue: Ue {
                sync: None,
                sib1: None,
                prach_req: None,
                sent_preamble: None,
                window: None,
                rnti: None,
                rnti_state: UeRnti::None,
                ul_q: VecDeque::new(),
                ul_grants: BTreeMap::new(),
                ta_samples: 0,
                n_ta_offset_samples: ta_offset_samples(None),
                ta_pending_slot: 0,
                ta_pending_samples: 0,
                out: VecDeque::new(),
            },
            dl_dci,
            dl_bytes: dl.transport_block_size_bits / 8,
            ul_schedule,
            ul_bytes: ul.transport_block_size_bits / 8,
            ssb_center_fft_bin,
            stats: PhyStats { name: "oran", ..Default::default() },
            abs: 0,
            log: Vec::new(),
            drop_dl_tbs: 0,
            trace: None,
            ue_n_ta_offset_override_tc: None,
        })
    }

    /// RF centre frequency of the n48 40 MHz carrier (the room channel input).
    pub fn center_frequency_hz() -> u64 {
        nr_arfcn_to_frequency_hz(N48_3600_MHZ_40MHZ_PROFILE.downlink_arfcn).unwrap_or(0)
    }

    pub fn tx_power_dbm() -> f32 {
        TX_POWER_DBM_NOTE
    }

    /// Modeled noise-free UL TB and DL TB sizes in bytes (for diagnostics).
    pub fn tb_sizes(&self) -> (usize, usize) {
        (self.dl_bytes, self.ul_bytes)
    }

    /// Wave 4: CSI-driven adaptive MCS selection (TS 38.214 5.2.2) from measured SS-SINR (dB).
    /// Returns `(cqi, mcs_index)` on MCS Table 2 (256QAM) for dynamic link adaptation.
    pub fn adapt_mcs_from_sinr_db(&self, sinr_db: f64) -> (u8, u8) {
        let thr = crate::phy::csi_report::CqiThresholds::default_for(crate::phy::csi_report::CqiTable::T2)
            .unwrap_or_else(|| crate::phy::csi_report::CqiThresholds::default_for(crate::phy::csi_report::CqiTable::T1).unwrap());
        let cqi = thr.cqi(sinr_db);
        let mcs = crate::phy::csi_report::cqi_to_mcs(
            crate::phy::csi_report::CqiTable::T2,
            cqi,
            crate::phy::pdsch_mcs::McsTable::Qam256,
        )
        .unwrap_or(0);
        (cqi, mcs)
    }

    /// Wave 4: Apply TR 38.901 TDL multipath fading channel (`TdlProfile`) to a slot IQ buffer.
    pub fn apply_tdl_multipath(iq: &[Complex64], profile: crate::phy::channel_38901::TdlProfile, ds_ns: f64) -> Vec<Complex64> {
        let taps = crate::phy::channel_38901::tdl_taps(profile, ds_ns);
        let fs_hz = (OFDM.fft_size as f64) * 30_000.0;
        crate::phy::channel_38901::apply_tdl_channel(iq, &taps, fs_hz)
    }

    /// Wave 4: Export O-RAN E2SM-KPM v3.0 KPI report from live `OranPhy` counters.
    pub fn e2sm_kpm_report(&self, avg_rsrp_dbm: i16) -> crate::phy::channel_38901::E2SmKpmReport {
        let total_dl = self.stats.dl_tbs_sent.max(1);
        let prb_util = ((self.dl_bytes * 100) / (usize::from(CARRIER_PRBS) * 40).max(1)).min(100) as u8;
        crate::phy::channel_38901::E2SmKpmReport {
            ran_func_id: 2, // E2SM-KPM
            cell_id: u32::from(PCI),
            timestamp_ms: self.abs / 2,
            prb_util_dl_pct: prb_util,
            prb_util_ul_pct: prb_util / 2,
            dl_tput_kbps: (self.stats.dl_tbs_sent * (self.dl_bytes as u64) * 8 / total_dl) as u32,
            ul_tput_kbps: (self.stats.ul_tbs_sent * (self.ul_bytes as u64) * 8 / total_dl) as u32,
            avg_rsrp_dbm,
            bler_permille: ((self.drop_dl_tbs as u64 * 1000) / total_dl).min(1000) as u16,
        }
    }

    // ------------------------------------------------------------------
    // DU transmit
    // ------------------------------------------------------------------

    fn cell_cfg(&self) -> N48SsbFronthaulConfig {
        N48SsbFronthaulConfig {
            bandwidth: N48SsbBandwidthProfile::Mhz40,
            physical_cell_id: PCI,
            mib: self.du.mib,
            type0_pdcch_repetition_enabled: false,
            ofdm: OFDM,
            eaxc_id: 0,
            cplane_sequence_id: self.du.c_seq,
            uplane_sequence_id: self.du.u_seq,
            control_ethernet: self.eth,
            user_ethernet: self.eth,
            iq_scale: IQ_SCALE,
        }
    }

    fn ssb_time(abs: u64) -> N48SsbSlotTime {
        let t = slot_time(abs);
        N48SsbSlotTime { system_frame_number: t.sfn, frame_id: (t.sfn & 0xff) as u8, subframe_id: t.sif / 2, slot_id: t.sif % 2 }
    }

    fn pairs_to_frames(&mut self, pairs: Vec<crate::oran_fronthaul::EthernetSectionPair>) -> Vec<Vec<u8>> {
        let mut frames = Vec::with_capacity(pairs.len() * 2);
        for p in pairs {
            self.du.c_seq = self.du.c_seq.wrapping_add(1);
            self.du.u_seq = self.du.u_seq.wrapping_add(1);
            frames.push(p.control_plane);
            frames.push(p.user_plane);
        }
        frames
    }

    /// SSB slot: candidates 0 and 1 (slot 0 of even frames).
    fn build_ssb(&mut self, abs: u64) -> R<Vec<Vec<u8>>> {
        let pairs = encode_n48_ssb_slot_fronthaul(self.cell_cfg(), Self::ssb_time(abs)).map_err(err("SSB slot"))?;
        Ok(self.pairs_to_frames(pairs))
    }

    /// SIB1 Type0 occasion for SSB 0 (slot 10 of even frames with MIB ssz 5).
    fn build_sib1(&mut self, abs: u64) -> R<Vec<Vec<u8>>> {
        let cfg = N48Sib1FronthaulConfig {
            cell: self.cell_cfg(),
            sib1: self.du.sib1.clone(),
            ssb_index: 0,
            dci: SiDciFields {
                coreset_zero_index: 0,
                start_rb: 0,
                length_rbs: 24,
                time_domain_assignment: 0,
                vrb_to_prb_mapping: 0,
                mcs: 4,
                redundancy_version: 0,
                si_indicator: SiIndicator::Sib1,
            },
            aggregation_level: PdcchAggregationLevel::Four,
            pdcch_candidate_index: 0,
            pdcch_dmrs_epre_to_sss_db: 0,
            data_scrambling_id: PCI,
            dmrs_scrambling_id: PCI,
            dmrs_n_scid: 0,
            data_amplitude_scale: 1.0,
            dmrs_amplitude_scale: 1.0,
        };
        let tx = encode_n48_sib1_type0_slot(cfg, Self::ssb_time(abs)).map_err(err("SIB1 slot"))?;
        Ok(self.pairs_to_frames(tx.ethernet_sections))
    }

    fn grid_frames(&mut self, abs: u64, grid: &OfdmSlotGrid) -> R<Vec<Vec<u8>>> {
        let ranges = occupied_prb_ranges(grid);
        let mut frames = Vec::new();
        let mut section_id = 0u16;
        for (symbol, rs) in ranges.iter().enumerate() {
            for &(start, count) in rs {
                let pair = encode_n48_grid_symbol_pair_for_carrier(
                    0,
                    self.du.c_seq,
                    self.du.u_seq,
                    section_id,
                    start,
                    count,
                    CARRIER_PRBS,
                    symbol_time(abs, symbol as u8),
                    grid,
                    IQ_SCALE,
                )
                .map_err(err("grid section"))?;
                let eth = encode_ethernet_section_pair(self.eth, self.eth, &pair).map_err(err("Ethernet"))?;
                self.du.c_seq = self.du.c_seq.wrapping_add(1);
                self.du.u_seq = self.du.u_seq.wrapping_add(1);
                section_id += 1;
                frames.push(eth.control_plane);
                frames.push(eth.user_plane);
            }
        }
        Ok(frames)
    }

    fn tc_dci(&mut self) -> TcRntiDciFields {
        self.du.ndi ^= 1;
        TcRntiDciFields {
            coreset_zero_index: 0,
            start_rb: self.dl_dci.start_rb,
            length_rbs: self.dl_dci.length_rbs,
            time_domain_assignment: self.dl_dci.time_domain_assignment,
            vrb_to_prb_mapping: self.dl_dci.vrb_to_prb_mapping,
            mcs: self.dl_dci.mcs,
            new_data_indicator: self.du.ndi,
            redundancy_version: 0,
            harq_process_number: 0,
            downlink_assignment_index: 0,
            msg4_ack_repetition_indicator: 0,
            pucch_tpc_command: 0,
            pucch_resource_indicator: 0,
            pdsch_to_harq_feedback_timing_indicator: 6,
        }
    }

    /// PDCCH (RA-RNTI or TC/C-RNTI DCI 1_0 in the Type 1 CSS) + PDSCH for one
    /// unicast TB in a DL slot.
    fn build_unicast(&mut self, abs: u64, w: &DlWork) -> R<Vec<Vec<u8>>> {
        let t = slot_time(abs);
        let mib = MasterInformationBlock { system_frame_number: t.sfn, ..self.du.mib };
        let ss = lab_ra_search_space();
        let mut grid = zero_grid(usize::from(t.sif % 2));
        let alloc = resolve_n48_ra_rnti_pdsch_allocation(mib, 8, self.dl_dci, None).map_err(err("DL allocation"))?;
        if w.kind == ItemKind::DlRar {
            transmit_n48_ra_rnti_css_candidate(&mut grid, u16::from(t.sif), 0, PCI, mib, 8, ss, self.dl_dci, w.rnti, PdcchAggregationLevel::Four, 0)
                .map_err(err("RA-RNTI PDCCH"))?;
        } else {
            let dci = self.tc_dci();
            transmit_n48_tc_rnti_css_candidate(&mut grid, u16::from(t.sif), 0, PCI, mib, 8, ss, dci, w.rnti, PdcchAggregationLevel::Four, 0)
                .map_err(err("TC/C-RNTI PDCCH"))?;
        }
        transmit_n48_ra_rnti_pdsch_single_layer(
            &mut grid,
            N48_40MHZ_CARRIER_SUBCARRIERS,
            N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER,
            u16::from(t.sif),
            self.dl_dci,
            alloc,
            w.rnti,
            PCI,
            PCI,
            0,
            1.0,
            1.0,
            &w.tb,
        )
        .map_err(err("PDSCH"))?;
        self.grid_frames(abs, &grid)
    }

    fn type1_ul_grant_frames(&mut self, plan_abs: u64, plan: &UlPlan) -> R<Vec<Vec<u8>>> {
        let s = plan.schedule;
        let mut frames = Vec::new();
        for symbol in s.start_symbol..s.start_symbol + s.symbol_count {
            let pdu = encode_type1_uplink_control(
                0,
                self.du.c_seq,
                u16::from(symbol),
                s.start_prb,
                s.prb_count,
                CARRIER_PRBS,
                symbol_time(plan_abs, symbol),
            )
            .map_err(err("UL C-plane"))?;
            self.du.c_seq = self.du.c_seq.wrapping_add(1);
            frames.push(encode_ethernet_ecpri(self.eth, &pdu).map_err(err("Ethernet"))?);
        }
        Ok(frames)
    }

    fn prach_control_frames(&mut self, sfn: u16) -> R<Vec<Vec<u8>>> {
        let mut base = self.du.prach_sections[0];
        base.num_prbs = 12;
        base.re_mask = 0x0fff;
        base.time.frame_id = (sfn & 0xff) as u8;
        let pdus = encode_n48_prach_a1_control_sections(0, self.du.c_seq, base, CARRIER_PRBS).map_err(err("PRACH C-plane"))?;
        self.du.c_seq = self.du.c_seq.wrapping_add(pdus.len() as u8);
        pdus.iter().map(|p| encode_ethernet_ecpri(self.eth, p).map_err(err("Ethernet"))).collect()
    }

    /// Modeled scheduling request (no PUCCH SR): the UE has UL TBs queued and
    /// no grant yet. The DU answers with a grant for the next free UL slot at
    /// least K2 slots away; the C-plane receive description goes to the O-RU
    /// now, the UE learns the grant out of band (no DCI 0_x PDCCH).
    fn schedule_ul(&mut self, abs: u64, frames: &mut Vec<Vec<u8>>) -> R<()> {
        let pending = self.ue.ul_q.iter().filter(|i| i.kind == ItemKind::UlDcch).count();
        let mut scheduled = self.ue.ul_grants.values().filter(|p| p.kind == UlKind::Data).count();
        let mut target = abs + UL_DATA_K2;
        while scheduled < pending {
            let sif = target % SLOTS_PER_FRAME;
            let eligible = !is_dl(target) && sif != PRACH_SLOT_IN_FRAME && !self.du.ul_plans.contains_key(&target);
            if eligible {
                let t = slot_time(target);
                let mut schedule = self.ul_schedule;
                schedule.target_system_frame_number = t.sfn;
                schedule.target_slot_in_frame = t.sif;
                let plan = UlPlan { kind: UlKind::Data, rnti: self.du.rnti, schedule };
                frames.extend(self.type1_ul_grant_frames(target, &plan)?);
                self.du.ul_plans.insert(target, plan);
                self.ue.ul_grants.insert(target, plan);
                scheduled += 1;
            }
            target += 1;
        }
        Ok(())
    }

    fn dl_slot(&mut self, abs: u64, env: &mut dyn AirEnv) -> R<()> {
        #[cfg(feature = "std")]
        let t0 = std::time::Instant::now();
        let t = slot_time(abs);
        let mut frames: Vec<Vec<u8>> = Vec::new();
        // PRACH receive description for this frame's occasion (SFN % 16 == 1).
        if t.sif == 16 && t.sfn % PRACH_SFN_MOD == PRACH_SFN_RESIDUE {
            frames.extend(self.prach_control_frames(t.sfn)?);
        }
        self.schedule_ul(abs, &mut frames)?;

        let mut transmitted = false;
        let mut rar_plan: Option<(u64, UlPlan)> = None;
        if t.sif == 0 && t.sfn % 2 == 0 && self.du.ssb_pending {
            self.du.ssb_pending = false;
            frames.extend(self.build_ssb(abs)?);
            transmitted = true;
        } else if t.sif == 10 && t.sfn % 2 == 0 && self.du.sib1_pending {
            self.du.sib1_pending = false;
            frames.extend(self.build_sib1(abs)?);
            transmitted = true;
        } else if let Some(w) = self.du.dl_q.front() {
            // RAR timing: Msg3 lands K2 + Delta = 7 slots later and must fall in UL.
            let ok = w.kind != ItemKind::DlRar || abs % 10 <= 2;
            if ok {
                let w = self.du.dl_q.pop_front().unwrap();
                self.stats.dl_tbs_sent += 1;
                if self.drop_dl_tbs > 0 && w.kind != ItemKind::DlRar && w.kind != ItemKind::DlCcch {
                    self.drop_dl_tbs -= 1;
                    self.stats.dl_tbs_failed += 1;
                    self.log.push(format!("DU: DL TB on RNTI {:#x} dropped (impairment hook)", w.rnti));
                } else {
                    frames.extend(self.build_unicast(abs, &w)?);
                    transmitted = true;
                    if w.kind == ItemKind::DlRar {
                        rar_plan = Some(self.plan_msg3(abs, &w)?);
                    }
                }
            }
        }
        if let Some((target, plan)) = rar_plan {
            frames.extend(self.type1_ul_grant_frames(target, &plan)?);
            self.du.ul_plans.insert(target, plan);
        }
        #[cfg(feature = "std")]
        { self.stats.stage_ns.du_build += t0.elapsed().as_nanos() as u64; }
        if frames.is_empty() {
            return Ok(());
        }
        #[cfg(feature = "std")]
        let t1 = std::time::Instant::now();
        env.du_tx(&frames).map_err(|e| SimNetworkError(format!("fronthaul DL: {e}")))?;
        #[cfg(feature = "std")]
        { self.stats.stage_ns.du_tx += t1.elapsed().as_nanos() as u64; }
        if transmitted {
            self.stats.dl_slots_active += 1;
            #[cfg(feature = "std")]
            let t2 = std::time::Instant::now();
            let iq = env.dl_air(tag_of(abs)).map_err(|e| SimNetworkError(format!("RF DL: {e}")))?;
            #[cfg(feature = "std")]
            { self.stats.stage_ns.air += t2.elapsed().as_nanos() as u64; }
            #[cfg(feature = "std")]
            let t3 = std::time::Instant::now();
            if let Some(t) = self.trace.as_mut() {
                t.push((0, abs, hash_iq(&iq)));
            }
            self.ue_receive_dl(abs, iq)?;
            #[cfg(feature = "std")]
            { self.stats.stage_ns.ue_rx += t3.elapsed().as_nanos() as u64; }
        }
        Ok(())
    }

    /// Msg3 occasion the RAR's UL grant resolves to (the UE derives the same
    /// schedule from the grant bits).
    fn plan_msg3(&mut self, abs: u64, w: &DlWork) -> R<(u64, UlPlan)> {
        let rar = decode_random_access_response_transport_block(&w.tb).map_err(err("RAR TB"))?;
        let t = slot_time(abs);
        let schedule = resolve_n48_msg3_schedule_from_rar_grant(rar.uplink_grant, t.sfn, t.sif, &lab_pusch_config_common(), CARRIER_PRBS, 0)
            .map_err(err("Msg3 schedule"))?;
        let now = u64::from(t.sfn) * SLOTS_PER_FRAME + u64::from(t.sif);
        let at = u64::from(schedule.target_system_frame_number) * SLOTS_PER_FRAME + u64::from(schedule.target_slot_in_frame);
        let target = abs + (at + SFN_CYCLE_SLOTS - now) % SFN_CYCLE_SLOTS;
        self.du.rnti = rar.temporary_c_rnti;
        Ok((target, UlPlan { kind: UlKind::Msg3, rnti: rar.temporary_c_rnti, schedule }))
    }

    // ------------------------------------------------------------------
    // Modem accelerator, downlink
    // ------------------------------------------------------------------

    fn frame_of(&self, abs: u64) -> (u16, u8) {
        let t = slot_time(abs);
        let offset = self.ue.sync.as_ref().map_or(0, |s| s.frame_offset);
        (((i32::from(t.sfn) + offset).rem_euclid(1024)) as u16, t.sif)
    }

    fn try_acquire(&mut self, abs: u64, iq: &[Complex64]) {
        let t = slot_time(abs);
        for (candidate, &symbol) in N48_SSB_CANDIDATE_START_SYMBOLS.iter().enumerate() {
            if u64::from(symbol / 14) != u64::from(t.sif) || candidate != 0 {
                continue; // the UE selects SSB 0
            }
            let first_symbol = usize::from(symbol % 14);
            let first_sample: usize = (0..first_symbol)
                .map(|s| OFDM.cyclic_prefix_samples(usize::from(t.sif % 2), s).map(|cp| OFDM.fft_size + cp).unwrap_or(0))
                .sum();
            let Some(capture) = iq.get(first_sample..) else { continue };
            let acq = match acquire_ssb_block_from_iq(
                capture,
                OFDM,
                usize::from(t.sif % 2),
                first_symbol,
                self.ssb_center_fft_bin,
                // Wide search for the first acquisition, a window around the
                // known offset afterwards (the search cost is linear in it).
                self.ue.sync.as_ref().map_or(SSB_MAX_TIMING_OFFSET, |sy| (sy.sample_offset + SSB_RETRACK_MARGIN).min(SSB_MAX_TIMING_OFFSET)),
                SSB_FREQUENCY_SEARCH_BINS,
            ) {
                Ok(a) => a,
                Err(e) => {
                    self.log.push(format!("UE: SSB search at slot {abs} failed: {e:?}"));
                    continue;
                }
            };
            let mib = match acq.decode_mib(SsbCandidateSet::Eight) {
                Ok(m) => m,
                Err(e) => {
                    self.log.push(format!("UE: PBCH decode at slot {abs} failed: {e:?} (PCI {}, offset {})", acq.cell_id.physical_cell_id, acq.sample_offset));
                    continue;
                }
            };
            if mib.reference.candidate_index != 0 || acq.cell_id.physical_cell_id != PCI {
                continue;
            }
            self.stats.ssb_acquisitions += 1;
            self.stats.dl_timing_offset_samples = acq.sample_offset as i32;
            self.stats.dl_cfo_hz = acq.total_frequency_offset_hz;
            let frame_offset = i32::from(mib.mib.system_frame_number) - i32::from(t.sfn);
            self.ue.sync = Some(UeSync { mib, sample_offset: acq.sample_offset, cfo_hz: acq.total_frequency_offset_hz, frame_offset });
            if let Ok(bits) = mib.mib.encode_bcch_bch() {
                // SS-SINR of the block for radio link monitoring (TS 38.213 clause 5, `phy::rlm`)
                let sinr = acq.ss_sinr_linear();
                if let Some(s) = sinr {
                    let cdb = if s > 0.0 { (1000.0 * s.log10()).round() as i32 } else { -9999 };
                    self.stats.ss_sinr_cdb = Some(cdb);
                    self.stats.ss_sinr_min_cdb = Some(self.stats.ss_sinr_min_cdb.map_or(cdb, |m| m.min(cdb)));
                }
                let info = sinr.map_or(0, |s| crate::radio_if::ss_sinr_info((s * 4096.0).round() as i64));
                self.ue
                    .out
                    .push_back(RadioItem::new(ItemKind::DlBcchBch, pack_mib_bits(&bits).to_vec()).with_flags(0).with_info(info).with_slot(abs as u32));
            }
            return;
        }
    }

    /// Timing and CFO correction of one received slot with the SSB-derived
    /// estimates, then OFDM demodulation.
    fn demod(&self, iq: &[Complex64], sync: &UeSync, slot_in_subframe: usize) -> R<OfdmSlotGrid> {
        let rate = OFDM.sample_rate_hz().map_err(err("rate"))? as f64;
        let n = iq.len();
        let mut corrected = Vec::with_capacity(n);
        let w = -core::f64::consts::TAU * sync.cfo_hz / rate;
        for i in 0..n {
            corrected.push(iq.get(i + sync.sample_offset).copied().unwrap_or(Complex64::ZERO));
        }
        if sync.cfo_hz != 0.0 {
            rotate_phasor(&mut corrected, w);
        }
        OfdmSlotGrid::demodulate(OFDM, slot_in_subframe, &corrected).map_err(err("OFDM"))
    }

    fn ue_receive_dl(&mut self, abs: u64, iq: Vec<Complex64>) -> R<()> {
        let t = slot_time(abs);
        if t.sfn % 2 == 0 && t.sif == 0 {
            // SSB occasion: (re)acquire timing/CFO; an SSB-only slot is done.
            let before = self.stats.ssb_acquisitions;
            self.try_acquire(abs, &iq);
            if self.stats.ssb_acquisitions != before {
                return Ok(());
            }
        }
        let Some(sync) = self.ue.sync.as_ref() else { return Ok(()) };
        let (sfn, sif) = self.frame_of(abs);
        let grid = self.demod(&iq, sync, usize::from(sif % 2))?;
        let mib = MasterInformationBlock { system_frame_number: sfn, ..sync.mib.mib };
        let ssb_off = 8u8;

        // SI-RNTI: Type0 occasion of SSB 0.
        if sfn % 2 == 0 {
            let opp = n48_40mhz_type0_frame_opportunities(&mib, sfn, crate::timing::N48_CELL_TIMING_PROFILE).unwrap_or_default();
            if opp.iter().any(|o| u16::from(o.slot) == u16::from(sif) && o.ssb_candidates.contains(&0)) {
                match receive_n48_sib1_rrc_from_type0_occasion(
                    &grid,
                    mib,
                    ssb_off,
                    u16::from(sif),
                    0,
                    PCI,
                    PCI,
                    PCI,
                    0,
                    1.0,
                    1.0,
                    RX_NOISE_VARIANCE,
                    None,
                    DECODER,
                ) {
                    Ok(rx) => {
                        let tb = bits_to_bytes(&rx.radio.pdsch.decoded.transport_block_bits);
                        if let Ok(res) = sib1_random_access_config_from_root(&rx.sib1) {
                            self.ue.sib1 = Some(Resolved {
                                rach: res.rach,
                                search_space: res.ra_search_space.unwrap_or_else(lab_ra_search_space),
                                pusch: res.pusch_config_common.unwrap_or_else(lab_pusch_config_common),
                                ul_bwp_start_prb: res.initial_ul_bwp.start_prb,
                            });
                            // TS 38.213 4.2: N_TA,offset from n-TimingAdvanceOffset, else the TS 38.133 default.
                            let announced = rx.sib1.serving_cell_config_common.as_ref().and_then(|s| s.timing_advance_offset);
                            self.ue.n_ta_offset_samples = match self.ue_n_ta_offset_override_tc {
                                Some(tc) => ta_tc_samples(i64::from(tc)),
                                None => ta_offset_samples(announced),
                            };
                        }
                        self.stats.dl_tbs_ok += 1;
                        self.ue.out.push_back(RadioItem::new(ItemKind::DlBcchDlSch, tb).with_rnti(SI_RNTI).with_slot(abs as u32));
                    }
                    // No SI-RNTI DCI in the occasion: the slot carries something
                    // else (RAR/Msg4/DCCH share these slots); keep looking.
                    Err(crate::phy::Sib1PdcchToPdschReceiveError::NoValidSib1Dci) => {}
                    Err(e) => {
                        self.stats.dl_tbs_failed += 1;
                        self.log.push(format!("UE: SIB1 receive failed at slot {abs}: {e:?}"));
                    }
                }
                if self.ue.out.back().is_some_and(|i| i.kind == ItemKind::DlBcchDlSch && i.slot == abs as u32) {
                    return Ok(());
                }
            }
        }
        let Some(res) = self.ue.sib1.as_ref() else { return Ok(()) };
        // RA-RNTI inside the RAR window.
        if let Some(w) = self.ue.window.as_ref() {
            if abs >= w.start && abs <= w.end {
                let ra_rnti = w.ra_rnti;
                match receive_n48_random_access_response(
                    &grid,
                    &grid,
                    u16::from(sif),
                    0,
                    u16::from(sif),
                    PCI,
                    mib,
                    ssb_off,
                    res.search_space,
                    None,
                    ra_rnti,
                    PCI,
                    PCI,
                    0,
                    1.0,
                    1.0,
                    RX_NOISE_VARIANCE,
                    DECODER,
                ) {
                    Ok(rx) if Some(rx.rar.rapid) == self.ue.sent_preamble => {
                        let tb = bits_to_bytes(&rx.pdsch.decoded.transport_block_bits);
                        let sched = resolve_n48_msg3_schedule_from_rar_grant(rx.rar.uplink_grant, sfn, sif, &res.pusch, CARRIER_PRBS, 0);
                        let sched = match sched {
                            Ok(s) => s,
                            Err(e) => {
                                self.log.push(format!("UE: RAR grant not resolvable: {e:?}"));
                                return Ok(());
                            }
                        };
                        let msg3_bytes = derive_n48_msg3_pusch_coding_profile_for_grant(sched, false, UL_DMRS_SYMBOLS.len() as u8, 1)
                            .map(|c| c.transport_block_size_bits / 8)
                            .unwrap_or(0);
                        let now = u64::from(sfn) * SLOTS_PER_FRAME + u64::from(sif);
                        let at = u64::from(sched.target_system_frame_number) * SLOTS_PER_FRAME + u64::from(sched.target_slot_in_frame);
                        let target = abs + (at + SFN_CYCLE_SLOTS - now) % SFN_CYCLE_SLOTS;
                        let tc = rx.rar.temporary_c_rnti;
                        self.ue.rnti = Some(tc);
                        self.ue.rnti_state = UeRnti::Tc;
                        self.ue.window = None;
                        self.ue.ul_grants.insert(target, UlPlan { kind: UlKind::Msg3, rnti: tc, schedule: sched });
                        self.stats.dl_tbs_ok += 1;
                        self.ue.out.push_back(RadioItem::new(ItemKind::DlRar, tb).with_rnti(ra_rnti).with_slot(abs as u32).with_info(msg3_bytes as u32));
                        return Ok(());
                    }
                    Ok(_) | Err(_) => {}
                }
            }
        }
        // TC-RNTI / C-RNTI DCI 1_0 in the common search space.
        if let Some(rnti) = self.ue.rnti {
            let ss = res.search_space;
            if let Ok((_pdcch, dci)) = receive_n48_tc_rnti_css_candidate(&grid, u16::from(sif), 0, PCI, mib, ssb_off, ss, PdcchAggregationLevel::Four, 0, rnti) {
                let as_ra = RaRntiDciFields {
                    coreset_zero_index: 0,
                    start_rb: dci.start_rb,
                    length_rbs: dci.length_rbs,
                    time_domain_assignment: dci.time_domain_assignment,
                    vrb_to_prb_mapping: dci.vrb_to_prb_mapping,
                    mcs: dci.mcs,
                    tb_scaling: 0,
                };
                match receive_n48_ra_rnti_pdsch_transport_block(&grid, mib, ssb_off, u16::from(sif), as_ra, None, rnti, PCI, PCI, 0, 1.0, 1.0, RX_NOISE_VARIANCE, DECODER) {
                    Ok(rx) if rx.decoded.transport_block_crc_valid => {
                        let tb = bits_to_bytes(&rx.decoded.transport_block_bits);
                        let kind = if self.ue.rnti_state == UeRnti::Tc { ItemKind::DlCcch } else { ItemKind::DlDcch };
                        if kind == ItemKind::DlCcch {
                            self.ue.rnti_state = UeRnti::Connected;
                        }
                        self.stats.dl_tbs_ok += 1;
                        self.ue.out.push_back(RadioItem::new(kind, tb).with_rnti(rnti).with_slot(abs as u32));
                    }
                    Ok(_) | Err(_) => {
                        self.stats.dl_tbs_failed += 1;
                        self.log.push(format!("UE: PDSCH CRC failure on RNTI {rnti:#x} at slot {abs}"));
                    }
                }
            } else {
                // No DCI for this RNTI in a slot that carried IQ: the PDCCH was lost.
                self.stats.dl_tbs_failed += 1;
                self.log.push(format!("UE: no valid DCI for RNTI {rnti:#x} at slot {abs}"));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Uplink: modem accelerator transmit, O-RU, DU receive
    // ------------------------------------------------------------------

    /// Net transmit advance in samples as seen in the DU's uplink receive window: the UE starts its uplink frame
    /// T_TA = N_TA + N_TA,offset before its received DL frame (TS 38.211 4.3.1; the DL frame arrives `dl` samples
    /// late), and the DU's uplink frame starts its own N_TA,offset before its DL frame. With both ends on the same
    /// offset the two cancel; a UE on another offset lands that much early or late.
    fn net_advance(&self) -> i32 {
        let dl = self.ue.sync.as_ref().map_or(0, |s| s.sample_offset as i32);
        self.ue.ta_samples + self.ue.n_ta_offset_samples - self.du.n_ta_offset_samples - dl
    }

    /// A pending 6-bit command takes effect from the beginning of its application slot (TS 38.213 4.2).
    fn apply_pending_ta(&mut self, abs: u64) {
        if self.ue.ta_pending_slot != 0 && abs >= self.ue.ta_pending_slot {
            self.ue.ta_samples = self.ue.ta_pending_samples;
            self.ue.ta_pending_slot = 0;
            self.log.push(format!("UE: timing advance adjusted to {} samples at slot {abs}", self.ue.ta_samples));
        }
    }

    fn shift_advance(iq: &[Complex64], advance: i32) -> Vec<Complex64> {
        let n = iq.len();
        let mut out = vec![Complex64::ZERO; n];
        if advance >= 0 {
            let a = advance as usize;
            if a < n {
                out[..n - a].copy_from_slice(&iq[a..]);
            }
        } else {
            let d = (-advance) as usize;
            if d < n {
                out[d..].copy_from_slice(&iq[..n - d]);
            }
        }
        out
    }

    /// UL carrier derived from the DL: pre-rotate the UL waveform by the
    /// CFO the UE estimated on the DL.
    fn precorrect_cfo(&self, iq: &mut [Complex64]) {
        let Some(sync) = self.ue.sync.as_ref() else { return };
        if sync.cfo_hz == 0.0 {
            return;
        }
        let rate = OFDM.sample_rate_hz().unwrap_or(122_880_000) as f64;
        let w = core::f64::consts::TAU * sync.cfo_hz / rate;
        rotate_phasor(iq, w);
    }

    fn ue_prach(&mut self, abs: u64, env: &mut dyn AirEnv) -> R<()> {
        let Some((preamble_index, _ssb)) = self.ue.prach_req.take() else { return Ok(()) };
        let Some(res) = self.ue.sib1.as_ref() else {
            self.log.push("UE: PRACH requested before SIB1; dropped".into());
            return Ok(());
        };
        let t = slot_time(abs);
        let (sfn, _) = self.frame_of(abs);
        let occasion = resolve_n48_prach_a1_occasion(res.rach, sfn, t.sif / 2, t.sif % 2, 0).map_err(err("PRACH occasion"))?;
        let freq = resolve_n48_prach_a1_frequency_resource(res.rach, OFDM, CARRIER_PRBS, res.ul_bwp_start_prb, 0).map_err(err("PRACH frequency"))?;
        let preamble = generate_sib1_short_prach_preamble(res.rach, preamble_index).map_err(err("PRACH preamble"))?;
        let wf = generate_prach_a1_waveform(&preamble, OFDM, freq.first_fft_bin, PRACH_AMPLITUDE).map_err(err("PRACH waveform"))?;
        // Msg1 is sent without timing advance (TS 38.213 4.2: N_TA = 0 until a RAR).
        let mut capture = Self::shift_advance(&wf.samples, self.net_advance() - self.ue.ta_samples);
        self.precorrect_cfo(&mut capture);
        self.stats.prach_sent += 1;
        self.ue.sent_preamble = Some(preamble_index);
        // RA window (TS 38.321 5.1.4): first CSS occasion after the PRACH.
        let window = resolve_n48_ra_response_monitoring_window(occasion, res.rach.generic.response_window, res.search_space, self.du.mib)
            .map_err(err("RA window"))?;
        let start = abs + u64::from(window.start.slots_after_prach);
        let end = start + u64::from(window.duration_slots).saturating_sub(1);
        let ra_rnti = crate::mac::compute_ra_rnti(occasion.first_symbol, occasion.subframe * 2 + occasion.slot, 0, 0).ok_or_else(|| SimNetworkError("RA-RNTI".into()))?;
        self.ue.window = Some(RaWindow { ra_rnti, start, end });
        let occ = u32::from(occasion.first_symbol) | u32::from(occasion.subframe * 2 + occasion.slot) << 8;
        self.ue.out.push_back(RadioItem::new(ItemKind::DlPrachSent, vec![]).with_slot(start as u32).with_info(occ));

        let tag = tag_of(abs);
        let frames = env
            .ul_prach_air(tag, PRACH_SECTION_ID, freq.first_prb_in_carrier, &capture, freq.first_fft_bin)
            .map_err(|e| SimNetworkError(format!("RF PRACH: {e}")))?;
        self.stats.ul_slots_active += 1;
        self.du_prach_receive(abs, frames)
    }

    fn du_prach_receive(&mut self, abs: u64, frames: Vec<Vec<u8>>) -> R<()> {
        let mut base = self.du.prach_sections[0];
        base.num_prbs = 12;
        base.re_mask = 0x0fff;
        base.time.frame_id = tag_of(abs).frame_id;
        let sections = split_n48_prach_a1_section_type3(base, CARRIER_PRBS).map_err(err("PRACH sections"))?;
        let mut reps = [vec![Complex64::ZERO; 139], vec![Complex64::ZERO; 139]];
        for (i, frame) in frames.iter().enumerate() {
            let pkt = decode_ethernet_ecpri(frame).map_err(err("PRACH Ethernet"))?;
            let rep = i / sections.len();
            let grant = sections[i % sections.len()];
            let d = decode_section_type3_uplink_iq(pkt.ecpri_pdu, grant, CARRIER_PRBS).map_err(err("PRACH U-plane"))?;
            let first_active = (0..12).find(|re| grant.re_mask & (1 << (11 - re)) != 0).unwrap_or(0);
            let offset = usize::from(grant.start_prb - sections[0].start_prb) * 12 + first_active - 2;
            for (k, s) in d.samples.iter().enumerate() {
                if rep < 2 && offset + k < 139 {
                    reps[rep][offset + k] = Complex64::new(f64::from(s.i), f64::from(s.q));
                }
            }
        }
        let y: Vec<Complex64> = reps[0].iter().zip(&reps[1]).map(|(a, b)| Complex64::new((a.re + b.re) * 0.5, (a.im + b.im) * 0.5)).collect();
        let energy: f64 = y.iter().map(|c| c.re * c.re + c.im * c.im).sum();
        if energy == 0.0 {
            return Ok(());
        }
        // Matched filter over (preamble, delay): a delay of tau samples
        // multiplies bin k by exp(-j 2 pi k tau / N_fft).
        // C_p(tau) = sum_k y_k conj(ref_pk) exp(+j 2 pi k tau / N_fft) is an
        // inverse DFT (times N_fft) of z_pk = y_k conj(ref_pk): one FFT per
        // preamble gives the correlation at every delay.
        let n_fft = OFDM.fft_size;
        let zs: Vec<Vec<Complex64>> = self
            .du
            .prach_refs
            .iter()
            .map(|reference| {
                let mut z = vec![Complex64::ZERO; n_fft];
                for (k, (a, b)) in y.iter().zip(reference).enumerate() {
                    z[k] = Complex64::new(a.re * b.re + a.im * b.im, a.im * b.re - a.re * b.im);
                }
                z
            })
            .collect();
        let z_refs: Vec<&[Complex64]> = zs.iter().map(|z| z.as_slice()).collect();
        let corr = sw_nr_parallel_inverse(&z_refs);
        let ref_energy: Vec<f64> = self.du.prach_refs.iter().map(|r| r.iter().map(|b| b.re * b.re + b.im * b.im).sum()).collect();
        let mut best: Option<(f64, u8, i32)> = None;
        for tau in 0..=PRACH_DELAY_SEARCH_SAMPLES {
            for (p, c) in corr.iter().enumerate() {
                let (cr, ci) = (c[tau as usize].re * n_fft as f64, c[tau as usize].im * n_fft as f64);
                let metric = (cr * cr + ci * ci) / (energy * ref_energy[p]);
                if best.map_or(true, |(m, _, _)| metric > m) {
                    best = Some((metric, p as u8, tau));
                }
            }
        }
        match best {
            Some((metric, rapid, tau)) if metric >= PRACH_METRIC_THRESHOLD => {
                // Round down: the residual stays a late arrival (inside the CP); an early
                // arrival would put the next symbol's samples into the FFT window.
                let ta = ((f64::from(tau) / f64::from(TA_SAMPLES_PER_UNIT)).floor() as i32).clamp(0, TA_MAX);
                self.stats.prach_detected += 1;
                self.du.ul_residual_samples = tau - ta * TA_SAMPLES_PER_UNIT as i32;
                self.stats.prach_delay_samples = Some(tau);
                self.log.push(format!("DU: PRACH preamble {rapid} detected, metric {metric:.3}, delay {tau} samples -> T_A {ta}"));
                self.du.out.push_back(RadioItem::new(ItemKind::UlPrach, vec![]).with_flags(rapid).with_info(ta as u32));
            }
            Some((metric, _, _)) => self.log.push(format!("DU: PRACH not detected (best metric {metric:.3})")),
            None => {}
        }
        Ok(())
    }

    fn ue_pusch(&mut self, abs: u64, plan: UlPlan, env: &mut dyn AirEnv) -> R<()> {
        let want = if plan.kind == UlKind::Msg3 { ItemKind::UlCcch } else { ItemKind::UlDcch };
        let Some(pos) = self.ue.ul_q.iter().position(|i| i.kind == want) else {
            self.log.push(format!("UE: UL grant at slot {abs} without data; not transmitted"));
            self.du.ul_plans.remove(&abs);
            return Ok(());
        };
        let item = self.ue.ul_q.remove(pos).unwrap();
        let mut tb = item.payload;
        let need = self.ul_bytes;
        if tb.len() > need {
            return Err(SimNetworkError(format!("UL TB {} bytes exceeds grant {need}", tb.len())));
        }
        tb.resize(need, 0);
        let tx = transmit_n48_msg3_pusch_single_layer(&tb, plan.schedule, plan.rnti, PCI, &UL_DMRS_SYMBOLS, 1, false, OFDM).map_err(err("PUSCH tx"))?;
        self.apply_pending_ta(abs);
        let mut iq = Self::shift_advance(&tx.iq_samples, self.net_advance());
        self.precorrect_cfo(&mut iq);
        self.stats.ul_tbs_sent += 1;
        self.stats.ul_slots_active += 1;
        if let Some(t) = self.trace.as_mut() {
            t.push((1, abs, hash_iq(&iq)));
        }
        let frames = env.ul_air(tag_of(abs), &iq).map_err(|e| SimNetworkError(format!("RF UL: {e}")))?;
        self.du_pusch_receive(abs, plan, frames)
    }

    fn du_pusch_receive(&mut self, abs: u64, plan: UlPlan, frames: Vec<Vec<u8>>) -> R<()> {
        let mut grid = zero_grid(usize::from(slot_time(abs).sif % 2));
        let dc = usize::from(CARRIER_PRBS) * 6;
        for frame in &frames {
            let eth = decode_ethernet_ecpri(frame).map_err(err("UL Ethernet"))?;
            let sec = decode_type1_user_section(eth.ecpri_pdu, Direction::Uplink, CARRIER_PRBS).map_err(err("UL U-plane"))?;
            let symbol = usize::from(sec.time.symbol_id);
            for (re, s) in sec.samples.iter().enumerate() {
                let sc = usize::from(sec.start_prb) * 12 + re;
                let bin = (sc as isize - dc as isize).rem_euclid(OFDM.fft_size as isize) as usize;
                grid.symbols[symbol][bin] = Complex64::new(
                    f64::from(s.i) * f64::from(IQ_SCALE.denominator) / f64::from(IQ_SCALE.numerator),
                    f64::from(s.q) * f64::from(IQ_SCALE.denominator) / f64::from(IQ_SCALE.numerator),
                );
            }
        }
        // A late arrival by r samples multiplies bin k by exp(-j 2 pi k r / N):
        // undo that slope (the timing the DU measured on the PRACH).
        let res = self.du.ul_residual_samples;
        if res != 0 {
            let n = OFDM.fft_size as isize;
            for sym in grid.symbols.iter_mut() {
                for (bin, v) in sym.iter_mut().enumerate() {
                    if v.re == 0.0 && v.im == 0.0 {
                        continue;
                    }
                    let k = if (bin as isize) < n / 2 { bin as isize } else { bin as isize - n };
                    let (sn, cs) = (core::f64::consts::TAU * k as f64 * f64::from(res) / n as f64).sin_cos();
                    *v = Complex64::new(v.re * cs - v.im * sn, v.re * sn + v.im * cs);
                }
            }
        }
        let rx = receive_n48_msg3_pusch_single_layer(&grid, plan.schedule, plan.rnti, PCI, &UL_DMRS_SYMBOLS, 1, false, RX_NOISE_VARIANCE, DECODER);
        match rx {
            Ok(rx) if rx.decoded.all_checks_pass() => {
                self.stats.ul_tbs_ok += 1;
                let kind = if plan.kind == UlKind::Msg3 { ItemKind::UlCcch } else { ItemKind::UlDcch };
                self.du.out.push_back(RadioItem::new(kind, rx.transport_block).with_rnti(plan.rnti).with_slot(abs as u32));
            }
            Ok(_) | Err(_) => {
                self.stats.ul_tbs_failed += 1;
                self.log.push(format!("DU: PUSCH CRC failure on RNTI {:#x} at slot {abs}", plan.rnti));
            }
        }
        Ok(())
    }

    fn ul_slot(&mut self, abs: u64, env: &mut dyn AirEnv) -> R<()> {
        let t = slot_time(abs);
        self.du.ul_plans.remove(&abs);
        if let Some(plan) = self.ue.ul_grants.remove(&abs) {
            self.ue_pusch(abs, plan, env)?;
        } else if u64::from(t.sif) == PRACH_SLOT_IN_FRAME && t.sfn % PRACH_SFN_MOD == PRACH_SFN_RESIDUE {
            self.ue_prach(abs, env)?;
        }
        env.expire_grants(tag_of(abs));
        Ok(())
    }
}

impl RadioPhy for OranPhy {
    fn name(&self) -> &'static str {
        "oran"
    }
    fn mib(&self) -> MasterInformationBlock {
        self.du.mib
    }
    fn dl_tb_bytes(&self) -> usize {
        self.dl_bytes
    }
    fn ul_tb_bytes(&self) -> usize {
        self.ul_bytes
    }
    fn msg3_rar_grant(&self, _rar_sfn: u16, _rar_slot: u8) -> R<u32> {
        Ok(self.ul_schedule.grant)
    }
    fn is_air_interface(&self) -> bool {
        true
    }
    fn dl_send(&mut self, it: RadioItem) -> R<()> {
        match it.kind {
            ItemKind::DlBcchBch => self.du.ssb_pending = true,
            ItemKind::DlBcchDlSch => self.du.sib1_pending = true,
            ItemKind::DlRar | ItemKind::DlCcch | ItemKind::DlDcch => {
                if it.payload.len() != self.dl_bytes {
                    return Err(SimNetworkError(format!("DL TB of {} bytes, allocation is {}", it.payload.len(), self.dl_bytes)));
                }
                self.du.dl_q.push_back(DlWork { kind: it.kind, rnti: it.rnti, tb: it.payload });
            }
            _ => {}
        }
        Ok(())
    }
    fn ue_ul_send(&mut self, it: RadioItem) -> R<()> {
        match it.kind {
            ItemKind::UlPrach => {
                // A new random access attempt drops the previous attempt's state.
                self.ue.prach_req = Some((it.flags, it.rnti as u8));
                self.ue.rnti = None;
                self.ue.rnti_state = UeRnti::None;
                self.ue.ul_q.retain(|i| i.kind != ItemKind::UlCcch);
                self.ue.ul_grants.retain(|_, p| p.kind != UlKind::Msg3);
            }
            ItemKind::UlCcch | ItemKind::UlDcch => self.ue.ul_q.push_back(it),
            ItemKind::UlTimingAdvance if it.flags != 0 => {
                // 6-bit Timing Advance Command MAC CE: N_TA_new = N_TA_old + (T_A - 31) * 16 * 64 / 2^mu from uplink
                // slot n + k + 1 (TS 38.213 4.2; mu = 1, K_offset = 0). A second command before the first applied
                // adjusts the pending value.
                let old = if self.ue.ta_pending_slot != 0 { self.ue.ta_pending_samples } else { self.ue.ta_samples };
                let old_tc = i64::from(old) * 16;
                match (crate::phy::ta::n_ta_adjusted(old_tc, it.info as u8, 1), crate::phy::ta::adjustment_slot(self.abs, 1, 0)) {
                    (Some(n_ta), Some(slot)) if it.info <= 63 => {
                        self.ue.ta_pending_samples = ta_tc_samples(n_ta);
                        self.ue.ta_pending_slot = slot;
                        self.log.push(format!("UE: timing advance command {} received at slot {}: N_TA {} T_c from slot {slot}", it.info, self.abs, n_ta));
                    }
                    _ => self.log.push(format!("UE: timing advance command {} ignored (N_TA would be negative or out of range)", it.info)),
                }
            }
            ItemKind::UlTimingAdvance => {
                let ta = (it.info as i32).clamp(0, TA_MAX);
                self.ue.ta_samples = ta * TA_SAMPLES_PER_UNIT;
                self.ue.ta_pending_slot = 0;
                self.stats.ta_applied = Some(ta as u16);
            }
            _ => {}
        }
        Ok(())
    }
    fn advance(&mut self, slot: u32, env: &mut dyn AirEnv) -> R<()> {
        self.abs = u64::from(slot);
        self.stats.slots_elapsed += 1;
        if is_dl(self.abs) {
            self.dl_slot(self.abs, env)
        } else {
            #[cfg(feature = "std")]
            let t = std::time::Instant::now();
            let r = self.ul_slot(self.abs, env);
            #[cfg(feature = "std")]
            { self.stats.stage_ns.ul += t.elapsed().as_nanos() as u64; }
            r
        }
    }
    fn dl_recv(&mut self) -> Option<RadioItem> {
        let it = self.ue.out.pop_front()?;
        if let Some(t) = self.trace.as_mut() {
            t.push((2, self.abs, hash_bytes(&it.encode())));
        }
        Some(it)
    }
    fn ul_recv(&mut self) -> Option<RadioItem> {
        let it = self.du.out.pop_front()?;
        if let Some(t) = self.trace.as_mut() {
            t.push((3, self.abs, hash_bytes(&it.encode())));
        }
        Some(it)
    }
    fn stats(&self) -> PhyStats {
        self.stats.clone()
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn core::any::Any {
        self
    }
}

#[cfg(test)]
mod ta_tests {
    use super::*;

    /// PHY-063, TS 38.213 V19.5.0 4.2: the RAR command applies at once, the 6-bit command from uplink slot n + k + 1
    /// (k = 5 at 30 kHz), a command that would make N_TA negative is ignored, and a RAR drops a pending adjustment.
    #[test]
    fn six_bit_command_applies_k_plus_one_slots_after_reception() {
        let mut p = OranPhy::new(OranPhyConfig { du_mac: [2, 0, 0, 0, 0, 1], ru_mac: [2, 0, 0, 0, 0, 2], mcc: [0, 0, 1], mnc: vec![0, 1] }).unwrap();
        assert_eq!((p.ue.n_ta_offset_samples, p.du.n_ta_offset_samples), (1600, 1600));
        let ta = |flags: u8, info: u32| RadioItem::new(ItemKind::UlTimingAdvance, Vec::new()).with_flags(flags).with_info(info);
        p.abs = 100;
        p.ue_ul_send(ta(0, 10)).unwrap();
        assert_eq!((p.ue.ta_samples, p.stats.ta_applied), (320, Some(10)));
        p.ue_ul_send(ta(1, 33)).unwrap();
        assert_eq!((p.ue.ta_samples, p.ue.ta_pending_slot, p.ue.ta_pending_samples), (320, 106, 320 + 2 * 32));
        // A second command before the first applied adjusts the pending value.
        p.abs = 102;
        p.ue_ul_send(ta(1, 30)).unwrap();
        assert_eq!((p.ue.ta_pending_slot, p.ue.ta_pending_samples), (108, 320 + 32));
        p.apply_pending_ta(107);
        assert_eq!(p.ue.ta_samples, 320);
        p.apply_pending_ta(108);
        assert_eq!((p.ue.ta_samples, p.ue.ta_pending_slot), (352, 0));
        // 352 samples = 11 steps: T_A = 0 asks for 31 steps back, which is not a valid timing.
        p.ue_ul_send(ta(1, 0)).unwrap();
        assert_eq!((p.ue.ta_samples, p.ue.ta_pending_slot), (352, 0));
        p.ue_ul_send(ta(1, 64)).unwrap();
        assert_eq!(p.ue.ta_pending_slot, 0);
        // A new RAR is absolute and cancels what was pending.
        p.ue_ul_send(ta(1, 32)).unwrap();
        assert_ne!(p.ue.ta_pending_slot, 0);
        p.ue_ul_send(ta(0, 3)).unwrap();
        assert_eq!((p.ue.ta_samples, p.ue.ta_pending_slot), (96, 0));
        // The offset moves the UE and the DU window together; only a difference shifts the capture.
        assert_eq!(p.net_advance(), 96);
        p.ue.n_ta_offset_samples = ta_tc_samples(39936);
        assert_eq!(p.net_advance(), 96 + 896);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
