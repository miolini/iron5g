//! WP-16: dynamic scheduling in the live modelled PHY (`SimPhy`, used by `SimNetwork` and the default
//! `RanCore`), replacing the fixed single-allocation schedule.
//!
//! One call moves one MAC transport block (an SRB1/DRB1 MAC PDU the bearers produced) over the air:
//!
//! * **gNB scheduler** (`mac::harq::HarqTxEntity`, `phy::csi_report::LinkAdaptation`): the smallest PRB
//!   allocation whose TBS (TS 38.214 5.1.3.2 via `pdsch_mcs`) carries the PDU at the MCS the UE's CQI and the
//!   outer loop select; a new HARQ transmission, or a retransmission with the next RV.
//! * **PDCCH**: DCI 1_0 / 0_0 with C-RNTI (TS 38.212 7.3.1), CRC24C masked with the C-RNTI, polar coded
//!   (`phy::dci::encode_pdcch_dci`), scrambled, QPSK, AWGN; the UE **blind-decodes** its UE-specific search
//!   space (`phy::search_space::plan_slot` / `blind_decode_slot`, TS 38.213 10.1) and takes the allocation, MCS,
//!   NDI, RV and HARQ process from what it decoded, never from the gNB's variables.
//! * **PDSCH / PUSCH**: LDPC, rate matching for the RV, 6-bit..QPSK constellation (`pdsch_link::transmit`),
//!   mapped onto the PRBs of the grant in an OFDM slot grid (4096-point FFT, mu = 1) with a DM-RS symbol, AWGN,
//!   soft demapping and HARQ soft combining across retransmissions (`phy::link_harq`).
//! * **Feedback**: HARQ-ACK on PUCCH format 0 (`phy::pucch::f0`, detected non-coherently by the gNB, DTX counts
//!   as NACK), scheduling request on PUCCH format 0, CQI from the DM-RS noise estimate of the received slot.
//!
//! Not modelled here (stated in docs/5g-nr-phy.md, WP-16 section): DM-RS based channel estimation and fading (the
//! channel is AWGN with perfect gain/timing), data scrambling, PDCCH REG/CCE interleaving onto OFDM REs (the
//! CCE bits are QPSK-modulated and noisy but not placed in the grid), CSI reporting on PUCCH/PUSCH (the CQI is a
//! direct value), BSR as a MAC CE (the grant is sized from the PDU length the BSR would carry), several UEs, TDD
//! slot pattern, more than one HARQ process in flight. Every transfer ends with all HARQ processes idle, so a
//! snapshot never needs the entities.

use crate::coreset::{CceRegMapping, ControlResourceSet, PrecoderGranularity};
use crate::mac::harq::{DlAssignment, FeedbackOutcome, HarqConfig, HarqTxEntity, UeDlHarq, UeUlHarq, UlGrantHarq, UlHarqAction};
use crate::mac::traits::SoftCombiner;
use crate::phy::csi_report::{CqiTable, CqiThresholds, LinkAdaptation, OuterLoop};
use crate::phy::dci::{encode_pdcch_dci, PdcchAggregationLevel};
use crate::phy::dci_formats::sched::{dci_0_0_size, dci_1_0_size, layout_dci_0_0, layout_dci_1_0, Dci10Rnti, FallbackConfig};
use crate::phy::link_harq::{receive_combining, SoftBuffer};
use crate::phy::pdsch_link::{transmit, LinkConfig, Rng, CHARACTERISATION_DECODER};
use crate::phy::pdsch_mcs::McsTable;
use crate::phy::pucch::f0::Pucch0;
use crate::phy::pucch::grid::UlGrid;
use crate::phy::pucch::seq::{GroupHopping, Hopping};
use crate::phy::qam::{demap_soft, Modulation};
use crate::phy::search_space::{
    blind_decode_slot, plan_slot, scrambling_identity, CceLlrSource, SearchSpaceKind, SearchSpaceSet, SlotContext, DEFAULT_LIST,
};
use crate::phy::{
    gold_sequence, map_pdsch_dmrs_type1_port1000, Complex64, OfdmConfig, OfdmSlotGrid, N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER,
    N48_CRB0_CARRIER_PRB,
};
use crate::sim_network::SimNetworkError;

type R<T> = Result<T, SimNetworkError>;

fn fail(what: impl Into<String>) -> SimNetworkError {
    SimNetworkError(what.into())
}

/// Carrier width in PRBs (lab n48 cell, 40 MHz, 30 kHz SCS) and DCI 1_0/0_0 bandwidth part size.
pub const BW_PRB: usize = 106;
const OFDM: OfdmConfig = OfdmConfig { numerology: 1, fft_size: 4096 };
const MU: u8 = 1;
const SLOTS_PER_FRAME: u32 = 20;
/// RRC lab configuration, row 0 of pdsch-TimeDomainAllocationList / pusch-TimeDomainAllocationList.
/// PDSCH: type A, symbols 2..=13 (L = 12), DM-RS on symbol 2 with two CDM groups without data.
/// PUSCH: type A, symbols 0..=13 (L = 14), DM-RS on symbol 2.
pub const PDSCH_SYMBOLS: [usize; 11] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
pub const PUSCH_SYMBOLS: [usize; 13] = [0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
const DMRS_SYMBOL: usize = 2;
const PDSCH_N_SYMB: usize = 12;
const PUSCH_N_SYMB: usize = 14;
const N_DMRS_PER_PRB: usize = 12;
const PADDING_LCID: u8 = 63;
const MAX_SR_ATTEMPTS: u32 = 8;
const HISTORY_CAP: usize = 8192;
/// CQI reported before the first measurement (conservative: QPSK, R about 0.3).
const INITIAL_CQI: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Dir {
    Dl,
    Ul,
}

impl Dir {
    fn ix(self) -> usize {
        self as usize
    }
}

/// One (re)transmission as scheduled (what the gNB put in the DCI) and how it ended.
#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    pub dir: Dir,
    pub slot: u32,
    pub pid: u8,
    /// 1 = first transmission of the TB.
    pub tx: u8,
    pub rv: u8,
    pub ndi: bool,
    pub mcs: u8,
    pub start_prb: u16,
    pub n_prb: u16,
    pub tbs_bits: u32,
    pub agg_cces: u8,
    /// The UE decoded the DCI (a missed PDCCH leaves the whole slot unused: DTX).
    pub pdcch_seen: bool,
    /// The TB decoded in this transmission (UL: gNB CRC; DL: HARQ-ACK as the gNB detected it).
    pub ok: bool,
    pub cqi: u8,
}

#[derive(Debug, Clone, Default, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DynStats {
    pub dl_tbs: u64,
    pub ul_tbs: u64,
    pub dl_transmissions: u64,
    pub ul_transmissions: u64,
    pub dl_retx: u64,
    pub ul_retx: u64,
    pub pdcch_sent: u64,
    pub pdcch_missed: u64,
    pub harq_ack_dtx: u64,
    pub sr_sent: u64,
    pub sr_missed: u64,
    pub dropped_tbs: u64,
    pub dl_prb_total: u64,
    pub ul_prb_total: u64,
    pub blind_decodes: u64,
}

/// The dynamic scheduler and link model of one UE on the lab cell.
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DynSched {
    pub dl_snr_db: f64,
    pub ul_snr_db: f64,
    seed: u64,
    draw: u64,
    /// Absolute slot counter (mu = 1, 0.5 ms), advanced by every PDCCH/PUSCH/PUCCH occasion used.
    pub slot: u32,
    pub c_rnti: u16,
    pub cell_id: u16,
    /// Latest CQI the UE reported (DL) / the gNB measured on PUSCH (UL).
    cqi: [u8; 2],
    olla_db: [f64; 2],
    /// Test hooks: corrupt the first transmission of the next N TBs (a deep fade) so HARQ must retransmit.
    pub inject_harq_failure: [u32; 2],
    /// Fill the CCEs of all other candidates with noise so the UE's blind decoder runs on every candidate.
    pub pdcch_noise_fill: bool,
    pub stats: DynStats,
    #[cfg_attr(feature = "snap", snap(skip))]
    pub history: Vec<Grant>,
    #[cfg_attr(feature = "snap", snap(skip, default = "new_gnb_dl()"))]
    gnb_dl: HarqTxEntity<Vec<u8>>,
    #[cfg_attr(feature = "snap", snap(skip, default = "new_gnb_ul()"))]
    gnb_ul: HarqTxEntity<()>,
    #[cfg_attr(feature = "snap", snap(skip, default = "UeDlHarq::new(16)"))]
    ue_dl: UeDlHarq,
    #[cfg_attr(feature = "snap", snap(skip, default = "UeUlHarq::new(16)"))]
    ue_ul: UeUlHarq,
}

fn new_gnb_dl() -> HarqTxEntity<Vec<u8>> {
    HarqTxEntity::new(HarqConfig::default())
}

fn new_gnb_ul() -> HarqTxEntity<()> {
    HarqTxEntity::new(HarqConfig::default())
}

// ------------------------------------------------------------------ helpers ---

/// RIV of TS 38.214 5.1.2.2.2 for `l` contiguous PRBs starting at `start` in a BWP of `n` PRBs.
pub fn riv_encode(n: u32, start: u32, l: u32) -> Option<u32> {
    if l == 0 || start + l > n {
        return None;
    }
    Some(if l - 1 <= n / 2 { n * (l - 1) + start } else { n * (n - l + 1) + (n - 1 - start) })
}

/// Inverse of [`riv_encode`]: `(start, l)`, `None` for a value outside the table.
pub fn riv_decode(n: u32, riv: u32) -> Option<(u32, u32)> {
    let (a, b) = (riv / n, riv % n);
    let (start, l) = if a + b < n { (b, a + 1) } else { (n - 1 - b, n - a + 1) };
    (l >= 1 && start + l <= n && riv_encode(n, start, l) == Some(riv)).then_some((start, l))
}

/// Length of the MAC PDU at the start of `tb`, without the trailing padding subPDU (TS 38.321 6.1.2: padding
/// is LCID 63 followed by zero octets). A TB that is not a single subPDU followed by padding keeps its length.
pub fn mac_pdu_len(tb: &[u8]) -> usize {
    let Some(&h) = tb.first() else { return 0 };
    if h & 0x80 != 0 {
        return tb.len();
    }
    let (len, start) = if h & 0x40 == 0 {
        match tb.get(1) {
            Some(&l) => (usize::from(l), 2),
            None => return tb.len(),
        }
    } else {
        match tb.get(1..3) {
            Some(b) => (usize::from(u16::from_be_bytes([b[0], b[1]])), 3),
            None => return tb.len(),
        }
    };
    let end = start + len;
    if end > tb.len() {
        return tb.len();
    }
    if end == tb.len() || (tb[end] == PADDING_LCID && tb[end + 1..].iter().all(|&b| b == 0)) {
        return end;
    }
    tb.len()
}

fn pad_pdu(mut pdu: Vec<u8>, len: usize) -> Vec<u8> {
    if pdu.len() < len {
        pdu.push(PADDING_LCID);
        pdu.resize(len, 0);
    }
    pdu
}

/// The TB as the receiving MAC sees it: the PDU with its padding re-formed to the bearer's TB length.
fn fit_len(mut out: Vec<u8>, len: usize) -> Vec<u8> {
    out.truncate(mac_pdu_len(&out));
    out.truncate(len);
    pad_pdu(out, len)
}

fn bytes_to_bits(b: &[u8]) -> Vec<u8> {
    b.iter().flat_map(|&x| (0..8).rev().map(move |s| (x >> s) & 1)).collect()
}

fn bits_to_bytes(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | (b & 1))).collect()
}

fn link(mcs: u8, n_prb: usize, dir: Dir, rv: u8) -> LinkConfig {
    LinkConfig {
        table: McsTable::Qam64,
        mcs,
        n_prb,
        n_symb: if dir == Dir::Dl { PDSCH_N_SYMB } else { PUSCH_N_SYMB },
        n_dmrs_per_prb: N_DMRS_PER_PRB,
        n_oh_per_prb: 0,
        redundancy_version: rv,
    }
}

/// Smallest allocation (PRBs) whose TBS at `mcs` holds `need_bits`.
fn fit_prbs(mcs: u8, need_bits: usize, dir: Dir) -> Option<(usize, usize)> {
    (1..=BW_PRB).find_map(|n| {
        let tbs = link(mcs, n, dir, 0).params().ok()?.tbs;
        (tbs >= need_bits).then_some((n, tbs))
    })
}

fn fallback_cfg() -> FallbackConfig {
    FallbackConfig { n_rb: BW_PRB as u16, channel_access_bits: 0 }
}

fn dci_size() -> usize {
    dci_1_0_size(fallback_cfg()).max(dci_0_0_size(fallback_cfg(), 0))
}

fn ue_search_space(c_rnti: u16) -> SearchSpaceSet {
    SearchSpaceSet {
        id: 2,
        coreset_id: 1,
        kind: SearchSpaceKind::UeSpecific,
        period_slots: 1,
        offset_slots: 0,
        duration_slots: 1,
        symbol_mask: 1,
        candidates: [2, 2, 2, 1, 0],
        dci_sizes: vec![dci_size()],
        rntis: vec![c_rnti],
    }
}

/// CORESET 1: 48 PRBs x 2 symbols = 16 CCEs, interleaved.
fn lab_coreset() -> ControlResourceSet {
    ControlResourceSet {
        id: 1,
        rb_groups: vec![true; 8],
        first_rb: 0,
        duration: 2,
        mapping: CceRegMapping::Interleaved { reg_bundle_size: 6, interleaver_size: 2, shift_index: None },
        precoder_granularity: PrecoderGranularity::SameAsRegBundle,
        dmrs_scrambling_id: None,
    }
}

/// CCE soft bits of one PDCCH transmission (plus optional noise on the other CCEs).
struct CceSource {
    tx: Vec<(u8, u8, u16, Vec<f64>)>,
    noise_fill: Option<(u64, f64)>,
}

impl CceLlrSource for CceSource {
    fn cce_llrs(&self, coreset_id: u8, first_symbol: u8, cce: u16) -> Option<Vec<f64>> {
        if let Some((_, _, _, l)) = self.tx.iter().find(|t| t.0 == coreset_id && t.1 == first_symbol && t.2 == cce) {
            return Some(l.clone());
        }
        let (seed, n0) = self.noise_fill?;
        let mut rng = Rng::new(seed ^ (u64::from(cce) << 40) ^ u64::from(first_symbol));
        let sd = (n0 / 2.0).sqrt();
        let syms: Vec<Complex64> = (0..54).map(|_| Complex64::new(sd * rng.gauss(), sd * rng.gauss())).collect();
        demap_soft(Modulation::Qpsk, &syms, &[n0]).ok()
    }
}

/// Soft combiner behind `UeDlHarq` / the gNB PUSCH receiver.
struct Soft {
    cfg: LinkConfig,
    bufs: Vec<Option<SoftBuffer>>,
    noise_var: f64,
}

impl Soft {
    fn new(cfg: LinkConfig) -> Self {
        Self { cfg, bufs: (0..16).map(|_| None).collect(), noise_var: 1.0 }
    }
}

impl SoftCombiner for Soft {
    type Rx = Vec<Complex64>;
    fn flush(&mut self, pid: u8) {
        self.bufs[usize::from(pid)] = None;
    }
    fn combine_and_decode(&mut self, pid: u8, rv: u8, rx: &Self::Rx) -> Option<Vec<u8>> {
        let mut cfg = self.cfg.clone();
        cfg.redundancy_version = rv;
        let bits = receive_combining(&cfg, rx, &[self.noise_var], CHARACTERISATION_DECODER, &mut self.bufs[usize::from(pid)]).ok()??;
        Some(bits_to_bytes(&bits))
    }
}

/// What the UE reads out of a decoded scheduling DCI.
struct DciRead {
    pid: u8,
    ndi: bool,
    rv: u8,
    mcs: u8,
    start_prb: usize,
    n_prb: usize,
}

impl DynSched {
    /// Lab defaults: 30 dB SNR both ways (a cabled link), C-RNTI 0x4601, PCI 321.
    pub fn lab() -> Self {
        Self {
            dl_snr_db: 30.0,
            ul_snr_db: 30.0,
            seed: 0x5357_5750_4857,
            draw: 0,
            slot: 0,
            c_rnti: 0x4601,
            cell_id: 321,
            cqi: [INITIAL_CQI; 2],
            olla_db: [0.0; 2],
            inject_harq_failure: [0; 2],
            pdcch_noise_fill: false,
            stats: DynStats::default(),
            history: Vec::new(),
            gnb_dl: new_gnb_dl(),
            gnb_ul: new_gnb_ul(),
            ue_dl: UeDlHarq::new(16),
            ue_ul: UeUlHarq::new(16),
        }
    }

    pub fn set_snr(&mut self, dl_db: f64, ul_db: f64) {
        self.dl_snr_db = dl_db;
        self.ul_snr_db = ul_db;
    }

    pub fn set_c_rnti(&mut self, rnti: u16) {
        self.c_rnti = rnti;
    }

    /// CQI the gNB currently uses for `dir`.
    pub fn cqi(&self, dir: Dir) -> u8 {
        self.cqi[dir.ix()]
    }

    fn rng(&mut self) -> Rng {
        self.draw += 1;
        Rng::new(self.seed ^ self.draw.wrapping_mul(0x9E37_79B9_7F4A_7C15))
    }

    fn la(&self, dir: Dir) -> LinkAdaptation {
        let thr = CqiThresholds::default_for(CqiTable::T1).expect("table 1 thresholds");
        let mut la = LinkAdaptation::new(thr, McsTable::Qam64, 0.2);
        la.olla = OuterLoop { offset_db: self.olla_db[dir.ix()], ..la.olla };
        la
    }

    fn select_mcs(&self, dir: Dir) -> u8 {
        self.la(dir).select_mcs(self.cqi[dir.ix()]).unwrap_or(0)
    }

    fn on_harq(&mut self, dir: Dir, ack: bool) {
        let mut la = self.la(dir);
        la.on_harq(ack);
        self.olla_db[dir.ix()] = la.olla.offset_db;
    }

    fn record(&mut self, g: Grant) {
        if self.history.len() >= HISTORY_CAP {
            self.history.drain(..HISTORY_CAP / 2);
        }
        self.history.push(g);
    }

    fn slot_in_frame(&self) -> u16 {
        (self.slot % SLOTS_PER_FRAME) as u16
    }

    fn aggregation_for(&self, dir: Dir) -> PdcchAggregationLevel {
        match self.cqi[dir.ix()] {
            0..=5 => PdcchAggregationLevel::Eight,
            6..=9 => PdcchAggregationLevel::Four,
            _ => PdcchAggregationLevel::Two,
        }
    }

    // ---------------------------------------------------------------- PDCCH ---

    /// gNB transmits `dci`, the UE blind-decodes its search space; `Some(payload)` when its C-RNTI DCI was found.
    fn pdcch(&mut self, dci: &[u8], al: PdcchAggregationLevel, snr_db: f64) -> R<Option<Vec<u8>>> {
        self.pdcch_for(dci, al, snr_db, self.c_rnti)
    }

    /// As [`DynSched::pdcch`] with the CRC masked by `tx_rnti` (the UE monitors its own C-RNTI).
    fn pdcch_for(&mut self, dci: &[u8], al: PdcchAggregationLevel, snr_db: f64, tx_rnti: u16) -> R<Option<Vec<u8>>> {
        let set = ue_search_space(self.c_rnti);
        self.pdcch_in(&set, dci, al, snr_db, tx_rnti)
    }

    /// PDCCH transmission in search space `set` (CRC masked with `tx_rnti`) and blind decoding by a UE monitoring
    /// `set.rntis`: `Some(payload)` for the first hit whose RNTI is monitored.
    fn pdcch_in(&mut self, set: &SearchSpaceSet, dci: &[u8], al: PdcchAggregationLevel, snr_db: f64, tx_rnti: u16) -> R<Option<Vec<u8>>> {
        self.stats.pdcch_sent += 1;
        let coreset = lab_coreset();
        let ctx = SlotContext { mu: MU, frame: (self.slot / SLOTS_PER_FRAME % 1024) as u16, slot_in_frame: self.slot_in_frame(), cell_id: self.cell_id, c_rnti: Some(self.c_rnti) };
        let plan = plan_slot(core::slice::from_ref(set), core::slice::from_ref(&coreset), &ctx).map_err(|e| fail(format!("PDCCH plan: {e:?}")))?;
        let cand = plan
            .candidates
            .iter()
            .find(|c| c.aggregation == al && c.candidate_index == 0)
            .ok_or_else(|| fail("no PDCCH candidate at the aggregation level"))?;
        let enc = encode_pdcch_dci(dci, tx_rnti, al).map_err(|e| fail(format!("PDCCH encode: {e:?}")))?;
        let (n_rnti, n_id) = scrambling_identity(set, &coreset, self.cell_id, Some(self.c_rnti));
        let c_init = ((u32::from(n_rnti) << 16) + u32::from(n_id)) % (1 << 31);
        let seq = gold_sequence(c_init, enc.rate_matched_bits.len()).map_err(|e| fail(format!("PDCCH scrambling: {e:?}")))?;
        let scrambled: Vec<u8> = enc.rate_matched_bits.iter().zip(&seq).map(|(a, b)| a ^ b).collect();
        let syms = crate::phy::pdcch::modulate_pdcch_qpsk(&scrambled).map_err(|e| fail(format!("PDCCH QPSK: {e:?}")))?;
        let n0 = 10f64.powf(-snr_db / 10.0);
        let sd = (n0 / 2.0).sqrt();
        let mut rng = self.rng();
        let noisy: Vec<Complex64> = syms.iter().map(|s| Complex64::new(s.re + sd * rng.gauss(), s.im + sd * rng.gauss())).collect();
        let llr = demap_soft(Modulation::Qpsk, &noisy, &[n0]).map_err(|e| fail(format!("PDCCH demap: {e:?}")))?;
        let tx = cand.cces.iter().enumerate().map(|(i, &cce)| (cand.coreset_id, cand.first_symbol, cce, llr[i * 108..(i + 1) * 108].to_vec())).collect();
        let fill_seed = self.seed ^ u64::from(self.slot).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        let source = CceSource { tx, noise_fill: self.pdcch_noise_fill.then_some((fill_seed, n0)) };
        let report = blind_decode_slot(&plan, core::slice::from_ref(set), core::slice::from_ref(&coreset), &ctx, &source, DEFAULT_LIST.min(4));
        self.stats.blind_decodes += report.polar_decodes as u64;
        Ok(report.hits.into_iter().find(|h| set.rntis.contains(&h.rnti) && h.dci_size == dci.len()).map(|h| h.payload))
    }

    fn dl_dci(&self, pid: u8, ndi: bool, rv: u8, mcs: u8, start: usize, n_prb: usize) -> R<Vec<u8>> {
        let layout = layout_dci_1_0(fallback_cfg(), Dci10Rnti::CRnti, Some(dci_size())).map_err(|e| fail(format!("DCI 1_0: {e:?}")))?;
        let riv = riv_encode(BW_PRB as u32, start as u32, n_prb as u32).ok_or_else(|| fail("RIV"))?;
        layout
            .pack(&[
                ("identifier", 1),
                ("fdra", riv),
                ("tdra", 0),
                ("vrb_to_prb", 0),
                ("mcs", u32::from(mcs)),
                ("ndi", u32::from(ndi)),
                ("rv", u32::from(rv)),
                ("harq_process", u32::from(pid)),
            ])
            .map_err(|e| fail(format!("DCI 1_0 pack: {e:?}")))
    }

    fn ul_dci(&self, pid: u8, ndi: bool, rv: u8, mcs: u8, start: usize, n_prb: usize) -> R<Vec<u8>> {
        let layout = layout_dci_0_0(fallback_cfg(), false, 0, Some(dci_size())).map_err(|e| fail(format!("DCI 0_0: {e:?}")))?;
        let riv = riv_encode(BW_PRB as u32, start as u32, n_prb as u32).ok_or_else(|| fail("RIV"))?;
        layout
            .pack(&[
                ("identifier", 0),
                ("fdra", riv),
                ("tdra", 0),
                ("mcs", u32::from(mcs)),
                ("ndi", u32::from(ndi)),
                ("rv", u32::from(rv)),
                ("harq_process", u32::from(pid)),
            ])
            .map_err(|e| fail(format!("DCI 0_0 pack: {e:?}")))
    }

    /// UE side: interpret a decoded DCI payload; `want_dl` selects the identifier bit it must carry.
    fn read_dci(payload: &[u8], want_dl: bool) -> R<Option<DciRead>> {
        let layout = if want_dl {
            layout_dci_1_0(fallback_cfg(), Dci10Rnti::CRnti, Some(dci_size())).map_err(|e| fail(format!("DCI 1_0: {e:?}")))?
        } else {
            layout_dci_0_0(fallback_cfg(), false, 0, Some(dci_size())).map_err(|e| fail(format!("DCI 0_0: {e:?}")))?
        };
        let v = layout.unpack(payload).map_err(|e| fail(format!("DCI unpack: {e:?}")))?;
        if v.get_or_zero("identifier") != u32::from(want_dl) {
            return Ok(None);
        }
        let Some((start, l)) = riv_decode(BW_PRB as u32, v.get_or_zero("fdra")) else { return Ok(None) };
        Ok(Some(DciRead {
            pid: v.get_or_zero("harq_process") as u8,
            ndi: v.get_or_zero("ndi") != 0,
            rv: v.get_or_zero("rv") as u8,
            mcs: v.get_or_zero("mcs") as u8,
            start_prb: start as usize,
            n_prb: l as usize,
        }))
    }

    // ---------------------------------------------------------- shared channel ---

    /// Send the TB symbols through the OFDM grid and AWGN: returns the data symbols the receiver sees and the noise
    /// variance it estimated from the DM-RS symbol.
    fn shared_channel(&mut self, dir: Dir, cfg: &LinkConfig, tb_bits: &[u8], start_prb: usize, n_prb: usize, snr_db: f64) -> R<(Vec<Complex64>, f64)> {
        let (syms, _) = transmit(cfg, tb_bits).map_err(|e| fail(format!("shared channel tx: {e:?}")))?;
        let data_symbols: &[usize] = if dir == Dir::Dl { &PDSCH_SYMBOLS } else { &PUSCH_SYMBOLS };
        if syms.len() != data_symbols.len() * 12 * n_prb {
            return Err(fail(format!("RE count {} does not match the allocation ({} PRBs)", syms.len(), n_prb)));
        }
        let carrier_sc = BW_PRB * 12;
        let bin = |sc: usize| (sc + OFDM.fft_size - N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER) % OFDM.fft_size;
        let slot_in_frame = self.slot_in_frame();
        // C-RNTI PDSCH / PUSCH without transform precoding: DM-RS reference point CRB 0 (TS 38.211 7.4.1.1.2, 6.4.1.1.3)
        let dmrs = map_pdsch_dmrs_type1_port1000(MU, slot_in_frame, DMRS_SYMBOL as u8, self.cell_id, 0, N48_CRB0_CARRIER_PRB, start_prb as u16, n_prb as u16).map_err(|e| fail(format!("DM-RS: {e:?}")))?;
        let mut grid = OfdmSlotGrid { config: OFDM, slot_in_subframe: usize::from(slot_in_frame % 2), symbols: vec![vec![Complex64::ZERO; OFDM.fft_size]; 14] };
        let mut at = 0;
        for &l in data_symbols {
            for sc in start_prb * 12..(start_prb + n_prb) * 12 {
                if sc >= carrier_sc {
                    return Err(fail("allocation outside the carrier"));
                }
                grid.symbols[l][bin(sc)] = syms[at];
                at += 1;
            }
        }
        for re in &dmrs {
            grid.symbols[usize::from(re.symbol)][bin(usize::from(re.prb) * 12 + usize::from(re.subcarrier))] = re.value;
        }
        let iq = grid.modulate().map_err(|e| fail(format!("OFDM modulate: {e:?}")))?;
        let rx_grid = OfdmSlotGrid::demodulate(OFDM, usize::from(slot_in_frame % 2), &iq).map_err(|e| fail(format!("OFDM demodulate: {e:?}")))?;
        // AWGN with unit-power constellations (N0 = 1 / SNR per RE, the pdsch_link convention).
        let n0 = 10f64.powf(-snr_db / 10.0);
        let sd = (n0 / 2.0).sqrt();
        let mut rng = self.rng();
        let mut noisy = |v: Complex64| Complex64::new(v.re + sd * rng.gauss(), v.im + sd * rng.gauss());
        let mut out = Vec::with_capacity(syms.len());
        for &l in data_symbols {
            for sc in start_prb * 12..(start_prb + n_prb) * 12 {
                out.push(noisy(rx_grid.symbols[l][bin(sc)]));
            }
        }
        let mut err = 0.0;
        for re in &dmrs {
            let y = noisy(rx_grid.symbols[usize::from(re.symbol)][bin(usize::from(re.prb) * 12 + usize::from(re.subcarrier))]);
            err += (y.re - re.value.re).powi(2) + (y.im - re.value.im).powi(2);
        }
        let est = (err / dmrs.len().max(1) as f64).max(1e-6);
        Ok((out, est))
    }

    /// CQI the receiver derives from a noise estimate (signal power 1 per RE).
    fn cqi_from_noise(est_n0: f64) -> u8 {
        let thr = CqiThresholds::default_for(CqiTable::T1).expect("table 1 thresholds");
        thr.cqi(-10.0 * est_n0.log10()).max(1)
    }

    /// PUCCH format 0 (one PRB, symbols 12-13) carrying `harq` and/or a positive SR; returns what the gNB detected.
    fn pucch0(&mut self, harq: &[u8], sr: bool, n_harq: usize, snr_db: f64) -> (bool, Vec<u8>, bool) {
        let p = Pucch0 { hop: Hopping { n_id: self.cell_id, group: GroupHopping::Neither }, first_symbol: 12, n_symb: 2, prb: 0, prb2: None, m0: 0 };
        let mut grid = UlGrid::new(1);
        let slot = self.slot_in_frame();
        p.tx(&mut grid, slot, harq, sr);
        let n0 = 10f64.powf(-snr_db / 10.0);
        let mut rng = self.rng();
        grid.add_noise(n0, &mut rng);
        let d = p.rx(&grid, slot, n_harq, sr && n_harq == 0, n0, 0.01);
        (d.present, d.harq, d.sr_positive)
    }

    // --------------------------------------------------------------- paging ---

    /// DCI format 1_0 with P-RNTI (TS 38.212 7.3.1.2.1: Short Messages Indicator, Short Messages, FDRA, TDRA, VRB-to-PRB, MCS, TB
    /// scaling) sent in the Type2 common search space on the UE's paging occasion and blind-decoded with the P-RNTI.
    /// Returns `(indicator, short_messages)` as the UE decoded them, `None` when the UE missed the DCI.
    pub fn paging_dci(&mut self, indicator: u8, short_messages: u8, start_prb: usize, n_prb: usize, mcs: u8) -> R<Option<(u8, u8)>> {
        let layout = layout_dci_1_0(fallback_cfg(), Dci10Rnti::PRnti { trs_bits: 0 }, Some(dci_size())).map_err(|e| fail(format!("DCI 1_0 P-RNTI: {e:?}")))?;
        let riv = riv_encode(BW_PRB as u32, start_prb as u32, n_prb as u32).ok_or_else(|| fail("RIV"))?;
        let bits = layout
            .pack(&[
                ("short_message_indicator", u32::from(indicator)),
                ("short_messages", u32::from(short_messages)),
                ("fdra", riv),
                ("tdra", 0),
                ("vrb_to_prb", 0),
                ("mcs", u32::from(mcs)),
            ])
            .map_err(|e| fail(format!("DCI 1_0 P-RNTI pack: {e:?}")))?;
        let set = SearchSpaceSet {
            id: 1,
            coreset_id: 1,
            kind: SearchSpaceKind::Common(crate::phy::search_space::CssType::Type2),
            period_slots: 1,
            offset_slots: 0,
            duration_slots: 1,
            symbol_mask: 1,
            candidates: [0, 0, 2, 1, 1],
            dci_sizes: vec![dci_size()],
            rntis: vec![crate::idle::gnb::P_RNTI],
        };
        let snr = self.dl_snr_db;
        self.slot += 1;
        let Some(payload) = self.pdcch_in(&set, &bits, PdcchAggregationLevel::Eight, snr, crate::idle::gnb::P_RNTI)? else { return Ok(None) };
        let v = layout.unpack(&payload).map_err(|e| fail(format!("DCI unpack: {e:?}")))?;
        Ok(Some((v.get_or_zero("short_message_indicator") as u8, v.get_or_zero("short_messages") as u8)))
    }

    // ------------------------------------------------------------------ DL ---

    /// Carry one downlink MAC PDU (C-RNTI PDSCH, DCI 1_0, HARQ with PUCCH feedback). Returns the TB the UE MAC receives.
    pub fn downlink(&mut self, tb: &[u8]) -> R<Vec<u8>> {
        let real = mac_pdu_len(tb);
        let mcs = self.select_mcs(Dir::Dl);
        let (n_prb, tbs) = fit_prbs(mcs, real * 8, Dir::Dl).ok_or_else(|| fail(format!("{real}-byte TB exceeds the cell capacity at MCS {mcs}")))?;
        let payload = pad_pdu(tb[..real].to_vec(), tbs / 8);
        let first = self.gnb_dl.new_transmission(payload).ok_or_else(|| fail("no free DL HARQ process"))?;
        let (pid, mut tx) = (first.pid, first);
        let start = (self.draw as usize * 7) % (BW_PRB - n_prb + 1);
        let mut soft = Soft::new(link(mcs, n_prb, Dir::Dl, 0));
        let mut delivered: Option<Vec<u8>> = None;
        self.stats.dl_tbs += 1;
        loop {
            self.slot += 1;
            self.stats.dl_transmissions += 1;
            self.stats.dl_prb_total += n_prb as u64;
            if tx.tx_number > 1 {
                self.stats.dl_retx += 1;
            }
            let al = self.aggregation_for(Dir::Dl);
            let dci = self.dl_dci(pid, tx.ndi, tx.rv, mcs, start, n_prb)?;
            let snr = self.dl_snr_db;
            let seen = self.pdcch(&dci, al, snr)?;
            let mut ue_ack: Option<bool> = None;
            if let Some(read) = seen.as_deref().map(|p| Self::read_dci(p, true)).transpose()?.flatten() {
                // The UE derives the TBS from what it decoded.
                let cfg = link(read.mcs, read.n_prb, Dir::Dl, read.rv);
                let corrupt = tx.tx_number == 1 && self.inject_harq_failure[Dir::Dl.ix()] > 0;
                if corrupt {
                    self.inject_harq_failure[Dir::Dl.ix()] -= 1;
                }
                let tx_snr = if corrupt { -6.0 } else { snr };
                let bits = bytes_to_bits(&tx.payload);
                let (rx, est) = self.shared_channel(Dir::Dl, &cfg, &bits, read.start_prb, read.n_prb, tx_snr)?;
                soft.cfg = link(read.mcs, read.n_prb, Dir::Dl, 0);
                soft.noise_var = est;
                let res = self.ue_dl.receive(&mut soft, &DlAssignment { pid: read.pid, ndi: read.ndi, rv: read.rv }, &rx);
                if res.deliver.is_some() {
                    delivered = res.deliver;
                }
                self.cqi[Dir::Dl.ix()] = Self::cqi_from_noise(est);
                ue_ack = Some(res.ack);
            } else {
                self.stats.pdcch_missed += 1;
            }
            // HARQ-ACK on PUCCH format 0 one slot later; no PUCCH when the UE saw no DCI (DTX).
            self.slot += 1;
            let gnb_ack = match ue_ack {
                Some(a) => {
                    let ul = self.ul_snr_db;
                    let (present, harq, _) = self.pucch0(&[u8::from(a)], false, 1, ul);
                    if !present {
                        self.stats.harq_ack_dtx += 1;
                    }
                    present && harq.first() == Some(&1)
                }
                None => {
                    self.stats.harq_ack_dtx += 1;
                    false
                }
            };
            let cqi = self.cqi[Dir::Dl.ix()];
            self.record(Grant { dir: Dir::Dl, slot: self.slot, pid, tx: tx.tx_number, rv: tx.rv, ndi: tx.ndi, mcs, start_prb: start as u16, n_prb: n_prb as u16, tbs_bits: tbs as u32, agg_cces: al.cces(), pdcch_seen: ue_ack.is_some(), ok: gnb_ack, cqi });
            self.on_harq(Dir::Dl, gnb_ack);
            match self.gnb_dl.on_feedback(pid, gnb_ack) {
                Some(FeedbackOutcome::Done) => {
                    let out = delivered.ok_or_else(|| fail("ACK without a delivered TB"))?;
                    return Ok(fit_len(out, tb.len()));
                }
                Some(FeedbackOutcome::Retransmit) => {
                    tx = self.gnb_dl.retransmission(pid).ok_or_else(|| fail("HARQ retransmission unavailable"))?;
                }
                Some(FeedbackOutcome::Dropped(_)) => {
                    self.stats.dropped_tbs += 1;
                    self.gnb_dl.flush_all();
                    self.ue_dl = UeDlHarq::new(16);
                    return Err(fail("PDSCH TB lost after the maximum number of HARQ transmissions"));
                }
                None => return Err(fail("HARQ feedback for an idle process")),
            }
        }
    }

    // ------------------------------------------------------------------ UL ---

    /// Carry one uplink MAC PDU: SR on PUCCH, DCI 0_0 grant sized from the buffer status, PUSCH with HARQ.
    pub fn uplink(&mut self, tb: &[u8]) -> R<Vec<u8>> {
        let real = mac_pdu_len(tb);
        let mut attempts = 0;
        loop {
            self.slot += 1;
            self.stats.sr_sent += 1;
            let ul = self.ul_snr_db;
            let (present, _, sr) = self.pucch0(&[], true, 0, ul);
            if present && sr {
                break;
            }
            self.stats.sr_missed += 1;
            attempts += 1;
            if attempts >= MAX_SR_ATTEMPTS {
                return Err(fail("scheduling request not detected (sr-TransMax)"));
            }
        }
        let mcs = self.select_mcs(Dir::Ul);
        let (n_prb, tbs) = fit_prbs(mcs, real * 8, Dir::Ul).ok_or_else(|| fail(format!("{real}-byte TB exceeds the cell capacity at MCS {mcs}")))?;
        let first = self.gnb_ul.new_transmission(()).ok_or_else(|| fail("no free UL HARQ process"))?;
        let (pid, mut tx) = (first.pid, first);
        let start = (self.draw as usize * 11) % (BW_PRB - n_prb + 1);
        let ue_pdu = pad_pdu(tb[..real].to_vec(), tbs / 8);
        let mut soft = Soft::new(link(mcs, n_prb, Dir::Ul, 0));
        let mut received: Option<Vec<u8>> = None;
        self.stats.ul_tbs += 1;
        loop {
            self.slot += 1;
            self.stats.ul_transmissions += 1;
            self.stats.ul_prb_total += n_prb as u64;
            if tx.tx_number > 1 {
                self.stats.ul_retx += 1;
            }
            let al = self.aggregation_for(Dir::Ul);
            let dci = self.ul_dci(pid, tx.ndi, tx.rv, mcs, start, n_prb)?;
            let dl = self.dl_snr_db;
            let seen = self.pdcch(&dci, al, dl)?;
            let mut crc_ok = false;
            let mut pdcch_seen = false;
            if let Some(read) = seen.as_deref().map(|p| Self::read_dci(p, false)).transpose()?.flatten() {
                pdcch_seen = true;
                let action = self.ue_ul.on_grant(&UlGrantHarq { pid: read.pid, ndi: read.ndi, rv: read.rv });
                let pdu = match action {
                    UlHarqAction::NewTx { pid, .. } => {
                        self.ue_ul.store(pid, ue_pdu.clone());
                        Some(ue_pdu.clone())
                    }
                    UlHarqAction::Retx { pdu, .. } => Some(pdu),
                    UlHarqAction::NoPdu { .. } => None,
                };
                if let Some(pdu) = pdu {
                    let cfg = link(read.mcs, read.n_prb, Dir::Ul, read.rv);
                    let corrupt = tx.tx_number == 1 && self.inject_harq_failure[Dir::Ul.ix()] > 0;
                    if corrupt {
                        self.inject_harq_failure[Dir::Ul.ix()] -= 1;
                    }
                    let tx_snr = if corrupt { -6.0 } else { self.ul_snr_db };
                    let (rx, est) = self.shared_channel(Dir::Ul, &cfg, &bytes_to_bits(&pdu), read.start_prb, read.n_prb, tx_snr)?;
                    soft.cfg = link(read.mcs, read.n_prb, Dir::Ul, 0);
                    soft.noise_var = est;
                    if let Some(bytes) = soft.combine_and_decode(read.pid, read.rv, &rx) {
                        received = Some(bytes);
                        crc_ok = true;
                    }
                    self.cqi[Dir::Ul.ix()] = Self::cqi_from_noise(est);
                }
            } else {
                self.stats.pdcch_missed += 1;
            }
            let cqi = self.cqi[Dir::Ul.ix()];
            self.record(Grant { dir: Dir::Ul, slot: self.slot, pid, tx: tx.tx_number, rv: tx.rv, ndi: tx.ndi, mcs, start_prb: start as u16, n_prb: n_prb as u16, tbs_bits: tbs as u32, agg_cces: al.cces(), pdcch_seen, ok: crc_ok, cqi });
            self.on_harq(Dir::Ul, crc_ok);
            match self.gnb_ul.on_feedback(pid, crc_ok) {
                Some(FeedbackOutcome::Done) => {
                    let out = received.ok_or_else(|| fail("CRC pass without a TB"))?;
                    return Ok(fit_len(out, tb.len()));
                }
                Some(FeedbackOutcome::Retransmit) => {
                    tx = self.gnb_ul.retransmission(pid).ok_or_else(|| fail("HARQ retransmission unavailable"))?;
                }
                Some(FeedbackOutcome::Dropped(())) => {
                    self.stats.dropped_tbs += 1;
                    self.gnb_ul.flush_all();
                    self.ue_ul = UeUlHarq::new(16);
                    return Err(fail("PUSCH TB lost after the maximum number of HARQ transmissions"));
                }
                None => return Err(fail("HARQ feedback for an idle process")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac_tb(lcid: u8, sdu_len: usize, tb_len: usize) -> Vec<u8> {
        let sdu: Vec<u8> = (0..sdu_len).map(|i| (i * 7 + 3) as u8).collect();
        crate::drb_bearer::encode_mac_sdu(lcid, &sdu, tb_len).unwrap()
    }

    #[test]
    fn riv_round_trips_over_the_whole_table() {
        for start in 0..BW_PRB as u32 {
            for l in 1..=(BW_PRB as u32 - start) {
                let riv = riv_encode(BW_PRB as u32, start, l).unwrap();
                assert_eq!(riv_decode(BW_PRB as u32, riv), Some((start, l)), "{start}+{l}");
            }
        }
        // TS 38.214 5.1.2.2.2 example values for N = 24 (CORESET 0 sized BWP used by the SIB1 tests).
        assert_eq!(riv_encode(24, 3, 4), Some(75));
        assert_eq!(riv_encode(106, 0, 1), Some(0));
        assert!(riv_encode(106, 100, 7).is_none());
        assert!(riv_decode(106, 106 * 106).is_none());
    }

    #[test]
    fn mac_padding_is_stripped_and_restored() {
        let tb = mac_tb(4, 40, 120);
        assert_eq!(mac_pdu_len(&tb), 42);
        assert_eq!(pad_pdu(tb[..42].to_vec(), 120), tb);
        assert_eq!(mac_pdu_len(&mac_tb(4, 40, 42)), 42); // no padding at all
        assert_eq!(mac_pdu_len(&[0x80, 1, 2, 3]), 4); // not a data subPDU: keep
    }

    #[test]
    fn downlink_tb_crosses_pdcch_and_pdsch_with_a_ue_derived_allocation() {
        let mut d = DynSched::lab();
        let tb = mac_tb(4, 200, 300);
        let rx = d.downlink(&tb).unwrap();
        assert_eq!(rx, tb);
        let g = d.history.last().unwrap();
        assert_eq!((g.dir, g.tx, g.pdcch_seen, g.ok), (Dir::Dl, 1, true, true));
        // The first TB uses the conservative initial CQI; the UE's DM-RS measurement then raises it.
        assert!(d.cqi(Dir::Dl) > INITIAL_CQI, "cqi {}", d.cqi(Dir::Dl));
        assert!(g.tbs_bits >= 202 * 8 && g.n_prb > 1);
        assert!(d.stats.blind_decodes >= 1);
        // The next TB is scheduled with a higher MCS and fewer PRBs for the same size.
        let rx = d.downlink(&tb).unwrap();
        assert_eq!(rx, tb);
        let (a, b) = (d.history[0].clone(), d.history[1].clone());
        assert!(b.mcs > a.mcs && b.n_prb < a.n_prb, "{a:?} {b:?}");
    }

    #[test]
    fn uplink_tb_uses_sr_then_a_dci_0_0_grant() {
        let mut d = DynSched::lab();
        let tb = mac_tb(1, 20, 80);
        assert_eq!(d.uplink(&tb).unwrap(), tb);
        assert_eq!(d.stats.sr_sent, 1);
        let g = d.history.last().unwrap();
        assert_eq!((g.dir, g.ok, g.pdcch_seen), (Dir::Ul, true, true));
    }

    #[test]
    fn injected_failure_is_recovered_by_harq_retransmission_with_the_next_rv() {
        for dir in [Dir::Dl, Dir::Ul] {
            let mut d = DynSched::lab();
            let tb = mac_tb(4, 150, 200);
            d.inject_harq_failure[dir.ix()] = 1;
            let rx = if dir == Dir::Dl { d.downlink(&tb) } else { d.uplink(&tb) }.unwrap();
            assert_eq!(rx, tb);
            let h: Vec<&Grant> = d.history.iter().filter(|g| g.dir == dir).collect();
            assert!(h.len() >= 2, "{dir:?}: {h:?}");
            assert_eq!((h[0].tx, h[0].rv, h[0].ok), (1, 0, false));
            assert_eq!((h[1].tx, h[1].rv), (2, 2));
            assert_eq!(h[0].ndi, h[1].ndi, "retransmission keeps NDI");
            assert!(h.last().unwrap().ok);
            assert!(if dir == Dir::Dl { d.stats.dl_retx } else { d.stats.ul_retx } >= 1);
        }
    }

    #[test]
    fn channel_degradation_moves_the_mcs_down_and_recovery_moves_it_up() {
        let mut d = DynSched::lab();
        let tb = mac_tb(4, 120, 200);
        for _ in 0..4 {
            d.downlink(&tb).unwrap();
        }
        let high = d.history.last().unwrap().mcs;
        d.set_snr(8.0, 30.0);
        for _ in 0..6 {
            let _ = d.downlink(&tb);
        }
        let low = d.history.last().unwrap().mcs;
        assert!(low < high, "mcs {high} -> {low} at 8 dB");
        d.set_snr(30.0, 30.0);
        for _ in 0..6 {
            let _ = d.downlink(&tb);
        }
        assert!(d.history.last().unwrap().mcs > low);
    }

    #[test]
    fn blind_decode_finds_the_dci_among_all_candidates_filled_with_noise() {
        let mut d = DynSched::lab();
        d.pdcch_noise_fill = true;
        let tb = mac_tb(4, 30, 64);
        assert_eq!(d.downlink(&tb).unwrap(), tb);
        assert!(d.stats.blind_decodes >= 7, "{}", d.stats.blind_decodes);
        assert_eq!(d.stats.pdcch_missed, 0);
    }

    #[test]
    fn dci_for_another_rnti_is_not_taken_but_the_own_one_is() {
        let mut d = DynSched::lab();
        let dci = d.dl_dci(0, true, 0, 5, 0, 4).unwrap();
        let own = d.c_rnti;
        assert_eq!(d.pdcch_for(&dci, PdcchAggregationLevel::Four, 30.0, own ^ 0x0101).unwrap(), None);
        assert_eq!(d.pdcch_for(&dci, PdcchAggregationLevel::Four, 30.0, own).unwrap().as_deref(), Some(&dci[..]));
        let read = DynSched::read_dci(&dci, true).unwrap().unwrap();
        assert_eq!((read.mcs, read.start_prb, read.n_prb, read.rv, read.ndi, read.pid), (5, 0, 4, 0, true, 0));
        // The same payload is not a downlink assignment when read as an UL grant.
        assert!(DynSched::read_dci(&dci, false).unwrap().is_none());
    }

    #[test]
    fn paging_dci_with_p_rnti_is_blind_decoded_in_the_common_search_space() {
        let mut d = DynSched::lab();
        // Indicator 3 (paging + short message), short messages 0x80 (system information modification).
        assert_eq!(d.paging_dci(3, 0x80, 0, 8, 0).unwrap(), Some((3, 0x80)));
        assert_eq!(d.paging_dci(1, 0, 4, 4, 2).unwrap(), Some((1, 0)));
        // At -20 dB the UE does not find it (and nothing else).
        d.set_snr(-20.0, 30.0);
        assert_eq!(d.paging_dci(1, 0, 0, 8, 0).unwrap(), None);
    }

    #[test]
    fn deterministic_for_equal_seeds() {
        let run = || {
            let mut d = DynSched::lab();
            d.set_snr(14.0, 14.0);
            let tb = mac_tb(4, 100, 160);
            for _ in 0..5 {
                let _ = d.downlink(&tb);
            }
            d.history.iter().map(|g| (g.mcs, g.n_prb, g.tx, g.ok)).collect::<Vec<_>>()
        };
        assert_eq!(run(), run());
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
