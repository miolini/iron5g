//! Radio link monitoring at layer 1 (PHY-042): in-sync / out-of-sync indications from the quality of the SS/PBCH block.
//!
//! * TS 38.213 V19.5.0 clause 5: the UE assesses the radio link quality of the RLM-RS once per indication period against
//!   Q_out and Q_in; worse than Q_out on all resources -> out-of-sync to higher layers, better than Q_in on any -> in-sync.
//! * TS 38.133 V19.6.0 8.1.1: Q_out / Q_in are the levels of 10 % / 2 % block error rate (Table 8.1.1-1, configuration 0) of
//!   a hypothetical PDCCH: DCI format 1-0, 24 PRB, 2 symbols, aggregation level 8 with PDCCH RE energy 4 dB above the average
//!   SSS RE energy for Q_out (Table 8.1.2.1-1), aggregation level 4 at 0 dB for Q_in (Table 8.1.2.1-2).
//! * TS 38.133 8.1.2.2 Table 8.1.2.2-1 (FR1): T_Evaluate_out_SSB = max(200, ceil(10 P) T_SSB) ms and T_Evaluate_in_SSB =
//!   max(100, ceil(5 P) T_SSB) ms without DRX; with a DRX cycle <= 320 ms max(200, ceil(15 P) max(T_DRX, T_SSB)) and
//!   max(100, ceil(7.5 P) max(T_DRX, T_SSB)); above 320 ms ceil(10 P) T_DRX and ceil(5 P) T_DRX.
//! * TS 38.133 8.1.6: two indications are at least T_Indication_interval apart: max(10 ms, T_RLM-RS) without DRX,
//!   max(10 ms, 1.5 T_DRX, 1.5 T_RLM-RS) with a DRX cycle <= 320 ms, T_DRX above; while T310 runs the no-DRX values apply.
//!
//! The specification fixes the block error rates, not an SINR: which SS-SINR gives 10 % / 2 % depends on the receiver.
//! [`Q_OUT_SS_SINR_CDB`] / [`Q_IN_SS_SINR_CDB`] are the levels of this crate's own PDCCH receiver (polar code of TS 38.212
//! 7.3 with the CRC-aided list decoder of `phy::dci`, list 8, QPSK in AWGN with known channel), measured by the test
//! `thresholds_match_the_block_error_rates_of_the_hypothetical_pdcch` below and `rlm_threshold_study`. They are MODEL values
//! of this receiver in AWGN, not specification values. The tables are checked against the specification text by
//! `tools/ref/check_rlm_tables.py`.

#[allow(unused_imports)]
use crate::prelude::*;

/// Block error rates of TS 38.133 Table 8.1.1-1, configuration 0, in percent.
pub const BLER_OUT_PERCENT: u32 = 10;
pub const BLER_IN_PERCENT: u32 = 2;
/// Hypothetical PDCCH of TS 38.133 Tables 8.1.2.1-1 / 8.1.2.1-2: aggregation level (CCEs) and the ratio of PDCCH RE energy
/// to the average SSS RE energy (dB), for out-of-sync and in-sync evaluation.
pub const HYP_OUT_AGGREGATION: u32 = 8;
pub const HYP_OUT_ENERGY_RATIO_DB: i32 = 4;
pub const HYP_IN_AGGREGATION: u32 = 4;
pub const HYP_IN_ENERGY_RATIO_DB: i32 = 0;
/// Bandwidth (PRBs) and number of control symbols of the hypothetical PDCCH.
pub const HYP_BANDWIDTH_PRBS: u32 = 24;
pub const HYP_CONTROL_SYMBOLS: u32 = 2;
/// Size of DCI format 1_0 with CRC scrambled by C-RNTI in a 24-PRB bandwidth part (TS 38.212 V19.4.0 7.3.1.2.1): identifier
/// 1, frequency domain assignment ceil(log2(24 * 25 / 2)) = 9, time domain assignment 4, VRB-to-PRB 1, MCS 5, NDI 1, RV 2,
/// HARQ process 4, DAI 2, TPC 2, PUCCH resource 3, HARQ timing 3.
pub const HYP_DCI_1_0_BITS: usize = 1 + 9 + 4 + 1 + 5 + 1 + 2 + 4 + 2 + 2 + 3 + 3;

/// Q_out and Q_in as SS-SINR in centi-dB for this receiver (MODEL, see the module text): the PDCCH RE SNR at which the
/// hypothetical PDCCH has 10 % (aggregation level 8) / 2 % (aggregation level 4) block error rate, minus the energy ratio.
pub const Q_OUT_SS_SINR_CDB: i32 = Q_OUT_PDCCH_SNR_CDB - HYP_OUT_ENERGY_RATIO_DB * 100;
pub const Q_IN_SS_SINR_CDB: i32 = Q_IN_PDCCH_SNR_CDB - HYP_IN_ENERGY_RATIO_DB * 100;
/// Es/N0 per PDCCH resource element (centi-dB) for 10 % BLER at aggregation level 8 and 2 % at aggregation level 4.
/// Study of 2026-11-24 (4000 trials per point, `rlm_threshold_study`): aggregation level 8 gives 11.7 % at -8.5 dB and 4.1 %
/// at -8.0 dB; aggregation level 4 gives 4.7 % at -5.0 dB and 1.6 % at -4.5 dB.
pub const Q_OUT_PDCCH_SNR_CDB: i32 = -840;
pub const Q_IN_PDCCH_SNR_CDB: i32 = -460;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Indication {
    InSync,
    OutOfSync,
}

fn ceil_x10(a_x10: u32, p_x10: u32) -> u32 {
    // ceil(a * P) with a and P in tenths
    (a_x10 * p_x10).div_ceil(100)
}

/// (T_Evaluate_out_SSB, T_Evaluate_in_SSB) in ms for FR1 (TS 38.133 Table 8.1.2.2-1). `p_x10` is the sharing factor P in
/// tenths (10 = no measurement gap overlap), `drx_ms` the DRX cycle when DRX is used.
pub fn evaluation_periods_ms(t_ssb_ms: u32, drx_ms: Option<u32>, p_x10: u32) -> (u32, u32) {
    match drx_ms {
        None => (200.max(ceil_x10(100, p_x10) * t_ssb_ms), 100.max(ceil_x10(50, p_x10) * t_ssb_ms)),
        Some(d) if d <= 320 => {
            let m = d.max(t_ssb_ms);
            (200.max(ceil_x10(150, p_x10) * m), 100.max(ceil_x10(75, p_x10) * m))
        }
        Some(d) => (ceil_x10(100, p_x10) * d, ceil_x10(50, p_x10) * d),
    }
}

/// T_Indication_interval in ms (TS 38.133 8.1.6).
pub fn indication_interval_ms(t_rs_ms: u32, drx_ms: Option<u32>) -> u32 {
    match drx_ms {
        None => 10.max(t_rs_ms),
        Some(d) if d <= 320 => 10.max(d * 3 / 2).max(t_rs_ms * 3 / 2),
        Some(d) => d,
    }
}

/// Centi-dB to a linear power ratio in Q16 (integer only: the firmware build has no libm). Piecewise: 10^(x/10) by
/// repeated multiplication with 10^(0.01/10) would be slow; a 1 dB table with linear interpolation is exact enough for
/// averaging SINR samples (interpolation error below 0.03 dB).
fn cdb_to_lin_q16(cdb: i32) -> u64 {
    // 10^(k/10) * 65536 for k = 0..9 dB
    const T: [u64; 11] = [65536, 82505, 103868, 130762, 164619, 207243, 260904, 328458, 413504, 520570, 655360];
    let c = cdb.clamp(-4000, 6000);
    let db = c.div_euclid(100);
    let frac = c.rem_euclid(100) as u64;
    let dec = db.div_euclid(10);
    let unit = db.rem_euclid(10) as usize;
    let v = T[unit] + (T[unit + 1] - T[unit]) * frac / 100;
    if dec >= 0 {
        v * 10u64.pow(dec as u32)
    } else {
        v / 10u64.pow((-dec) as u32)
    }
}

/// Layer-1 radio link monitoring of one SS/PBCH-block RLM-RS.
///
/// The PHY reports each received RLM-RS occasion with [`RlmEvaluator::on_rs`] (its SS-SINR); an occasion that was not
/// detected is simply not reported and counts as zero signal. [`RlmEvaluator::poll`] gives at most one indication per
/// T_Indication_interval: out-of-sync when the mean SINR (linear) over T_Evaluate_out is below Q_out, in-sync when the
/// mean over T_Evaluate_in is above Q_in, nothing in between (TS 38.213 clause 5).
#[derive(Debug, Clone)]
pub struct RlmEvaluator {
    t_ssb_ms: u32,
    drx_ms: Option<u32>,
    p_x10: u32,
    q_out_cdb: i32,
    q_in_cdb: i32,
    /// (time ms, linear SINR Q16) of the occasions received, oldest first. A single estimate can be negative at low SNR.
    samples: Vec<(u64, i64)>,
    started_ms: Option<u64>,
    next_ms: u64,
    /// T310 is running: the no-DRX periods apply (TS 38.133 8.1.6).
    pub t310_running: bool,
}

impl RlmEvaluator {
    pub fn new(t_ssb_ms: u32, drx_ms: Option<u32>) -> Self {
        Self { t_ssb_ms: t_ssb_ms.max(1), drx_ms, p_x10: 10, q_out_cdb: Q_OUT_SS_SINR_CDB, q_in_cdb: Q_IN_SS_SINR_CDB, samples: Vec::new(), started_ms: None, next_ms: 0, t310_running: false }
    }

    pub fn set_drx(&mut self, drx_ms: Option<u32>) {
        self.drx_ms = drx_ms;
    }

    fn drx(&self) -> Option<u32> {
        if self.t310_running { None } else { self.drx_ms }
    }

    pub fn periods_ms(&self) -> (u32, u32) {
        evaluation_periods_ms(self.t_ssb_ms, self.drx(), self.p_x10)
    }

    /// Forget everything (cell change, RRC release).
    pub fn reset(&mut self) {
        self.samples.clear();
        self.started_ms = None;
        self.next_ms = 0;
        self.t310_running = false;
    }

    /// One RLM-RS occasion received at `now_ms` with SS-SINR `sinr_cdb` (centi-dB).
    pub fn on_rs(&mut self, now_ms: u64, sinr_cdb: i32) {
        self.on_rs_linear(now_ms, cdb_to_lin_q16(sinr_cdb) as i64);
    }

    /// One RLM-RS occasion received at `now_ms` with the linear SS-SINR estimate `sinr_q16` of that block.
    pub fn on_rs_linear(&mut self, now_ms: u64, sinr_q16: i64) {
        self.started_ms.get_or_insert(now_ms);
        self.samples.push((now_ms, sinr_q16));
        let keep = u64::from(evaluation_periods_ms(self.t_ssb_ms, self.drx_ms, self.p_x10).0.max(self.periods_ms().0));
        let cut = now_ms.saturating_sub(keep);
        self.samples.retain(|(t, _)| *t >= cut);
    }

    /// Mean linear SINR (Q16) over the last `window_ms`: the sum of the received occasions over the number of occasions
    /// the window holds (a missed occasion contributes zero).
    fn mean(&self, now_ms: u64, window_ms: u32) -> i64 {
        let from = now_ms.saturating_sub(u64::from(window_ms));
        let sum: i64 = self.samples.iter().filter(|(t, _)| *t > from && *t <= now_ms).map(|(_, v)| *v).sum();
        sum / i64::from((window_ms / self.t_ssb_ms).max(1))
    }

    /// The indication due at `now_ms`, if any. Nothing before the first full out-of-sync evaluation period after the
    /// first occasion (the UE has no estimate yet).
    pub fn poll(&mut self, now_ms: u64) -> Option<Indication> {
        let start = self.started_ms?;
        if now_ms < self.next_ms {
            return None;
        }
        let (t_out, t_in) = self.periods_ms();
        if now_ms < start + u64::from(t_in) {
            return None;
        }
        self.next_ms = now_ms + u64::from(indication_interval_ms(self.t_ssb_ms, self.drx()));
        if now_ms >= start + u64::from(t_out) && self.mean(now_ms, t_out) < cdb_to_lin_q16(self.q_out_cdb) as i64 {
            return Some(Indication::OutOfSync);
        }
        if self.mean(now_ms, t_in) > cdb_to_lin_q16(self.q_in_cdb) as i64 {
            return Some(Indication::InSync);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::dci::{decode_pdcch_dci, encode_pdcch_dci, PdcchAggregationLevel};

    #[test]
    fn periods_follow_38133_table_8_1_2_2_1_and_8_1_6() {
        // no DRX: max(200, 10 T_SSB), max(100, 5 T_SSB)
        assert_eq!(evaluation_periods_ms(20, None, 10), (200, 100));
        assert_eq!(evaluation_periods_ms(5, None, 10), (200, 100));
        assert_eq!(evaluation_periods_ms(160, None, 10), (1600, 800));
        // P = 1.5 (gap sharing): ceil(15) and ceil(7.5) = 8 occasions
        assert_eq!(evaluation_periods_ms(40, None, 15), (600, 320));
        // DRX <= 320 ms: 15 and ceil(7.5) = 8 times max(T_DRX, T_SSB)
        assert_eq!(evaluation_periods_ms(20, Some(160), 10), (2400, 1280));
        assert_eq!(evaluation_periods_ms(20, Some(10), 10), (300, 160));
        // DRX > 320 ms: 10 and 5 DRX cycles
        assert_eq!(evaluation_periods_ms(20, Some(640), 10), (6400, 3200));
        assert_eq!(indication_interval_ms(20, None), 20);
        assert_eq!(indication_interval_ms(5, None), 10);
        assert_eq!(indication_interval_ms(20, Some(160)), 240);
        assert_eq!(indication_interval_ms(160, Some(40)), 240);
        assert_eq!(indication_interval_ms(20, Some(640)), 640);
        assert_eq!(HYP_DCI_1_0_BITS, 37);
    }

    #[test]
    fn linear_conversion_is_within_three_hundredths_of_a_db() {
        for cdb in (-3000..=4000).step_by(37) {
            let exact = 10f64.powf(f64::from(cdb) / 1000.0) * 65536.0;
            let got = cdb_to_lin_q16(cdb) as f64;
            let err_db = 10.0 * (got.max(1.0) / exact).log10();
            assert!(err_db.abs() < 0.03 || exact < 200.0, "{cdb}: {err_db}");
        }
    }

    /// Feed one occasion every 20 ms from `from` to `to` (exclusive) and poll every 10 ms; returns the indications.
    fn run(e: &mut RlmEvaluator, from: u64, to: u64, sinr_cdb: Option<i32>) -> Vec<(u64, Indication)> {
        let mut out = Vec::new();
        for t in (from..to).step_by(10) {
            if t % 20 == 0 {
                if let Some(s) = sinr_cdb {
                    e.on_rs(t, s);
                }
            }
            if let Some(i) = e.poll(t) {
                out.push((t, i));
            }
        }
        out
    }

    #[test]
    fn good_link_is_in_sync_and_a_lost_link_goes_out_of_sync_after_the_evaluation_period() {
        let mut e = RlmEvaluator::new(20, None);
        let good = run(&mut e, 0, 1000, Some(1500));
        // the first indication after T_Evaluate_in = 100 ms, then one per 20 ms, all in-sync
        assert_eq!(good.first(), Some(&(100, Indication::InSync)));
        assert!(good.iter().all(|(_, i)| *i == Indication::InSync));
        assert!(good.windows(2).all(|w| w[1].0 - w[0].0 == 20));
        // the SSB disappears at t = 1000: the mean over 100 ms stays above Q_in for a few occasions, then nothing is
        // indicated until the mean over 200 ms is below Q_out
        let lost = run(&mut e, 1000, 1600, None);
        let first_out = lost.iter().find(|(_, i)| *i == Indication::OutOfSync).unwrap().0;
        assert!((1100..=1200).contains(&first_out), "{lost:?}");
        assert!(lost.iter().filter(|(t, _)| *t > first_out).all(|(_, i)| *i == Indication::OutOfSync));
        // back: in-sync again within T_Evaluate_in
        let back = run(&mut e, 1600, 1900, Some(1500));
        let first_in = back.iter().find(|(_, i)| *i == Indication::InSync).unwrap().0;
        assert!(first_in <= 1700, "{back:?}");
    }

    #[test]
    fn between_the_thresholds_nothing_is_indicated_and_weak_signal_is_out_of_sync() {
        let mid = (Q_OUT_SS_SINR_CDB + Q_IN_SS_SINR_CDB) / 2;
        assert!(Q_OUT_SS_SINR_CDB < mid && mid < Q_IN_SS_SINR_CDB, "Q_out must be below Q_in");
        let mut e = RlmEvaluator::new(20, None);
        assert!(run(&mut e, 0, 1000, Some(mid)).is_empty());
        let mut e = RlmEvaluator::new(20, None);
        let weak = run(&mut e, 0, 1000, Some(Q_OUT_SS_SINR_CDB - 100));
        assert_eq!(weak.first(), Some(&(200, Indication::OutOfSync)));
        assert!(weak.iter().all(|(_, i)| *i == Indication::OutOfSync));
        let mut e = RlmEvaluator::new(20, None);
        assert!(run(&mut e, 0, 1000, Some(Q_IN_SS_SINR_CDB + 100)).iter().all(|(_, i)| *i == Indication::InSync));
        // DRX 160 ms: indications 240 ms apart; while T310 runs the no-DRX interval applies again
        let mut e = RlmEvaluator::new(20, Some(160));
        let d = run(&mut e, 0, 6000, Some(1500));
        assert!(d.windows(2).all(|w| w[1].0 - w[0].0 == 240), "{d:?}");
        e.t310_running = true;
        let d = run(&mut e, 6000, 6500, Some(1500));
        assert!(d.windows(2).all(|w| w[1].0 - w[0].0 == 20) && d.len() > 10, "{d:?}");
    }

    /// The RLM-RS period must be the cell's: a 160 ms SS/PBCH block at -3 dB SS-SINR (above Q_in) is in-sync for an evaluator
    /// built with 160 ms, while one that assumes 20 ms sees one block where it expects ten (mean -13 dB, below Q_out) and
    /// reports out-of-sync.
    #[test]
    fn evaluator_needs_the_cells_ssb_period() {
        let feed = |e: &mut RlmEvaluator| {
            let mut out = Vec::new();
            for t in (0..4000u64).step_by(10) {
                if t % 160 == 0 {
                    e.on_rs(t, -300);
                }
                if let Some(i) = e.poll(t) {
                    out.push(i);
                }
            }
            out
        };
        let right = feed(&mut RlmEvaluator::new(160, None));
        assert!(!right.is_empty() && right.iter().all(|i| *i == Indication::InSync), "{right:?}");
        let wrong = feed(&mut RlmEvaluator::new(20, None));
        assert!(wrong.iter().any(|i| *i == Indication::OutOfSync), "{wrong:?}");
    }

    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn uniform(&mut self) -> f64 {
            ((self.next() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
        }
        fn gaussian(&mut self) -> f64 {
            (-2.0 * self.uniform().ln()).sqrt() * (core::f64::consts::TAU * self.uniform()).cos()
        }
    }

    /// Block error rate of the hypothetical PDCCH (DCI 1_0, 37 bits) at `al` and Es/N0 `snr_cdb` per QPSK RE in AWGN.
    fn bler(al: PdcchAggregationLevel, snr_cdb: i32, trials: u32, seed: u64) -> f64 {
        let mut rng = XorShift(seed);
        let sigma2 = 10f64.powf(-f64::from(snr_cdb) / 1000.0) / 2.0;
        let a = core::f64::consts::FRAC_1_SQRT_2;
        let mut errors = 0;
        for _ in 0..trials {
            let payload: Vec<u8> = (0..HYP_DCI_1_0_BITS).map(|_| (rng.next() & 1) as u8).collect();
            let enc = encode_pdcch_dci(&payload, 0x4601, al).unwrap();
            let llr: Vec<f64> = enc.rate_matched_bits.iter().map(|b| 2.0 * a * (a * (1.0 - 2.0 * f64::from(*b)) + sigma2.sqrt() * rng.gaussian()) / sigma2).collect();
            if decode_pdcch_dci(&llr, HYP_DCI_1_0_BITS, 0x4601).ok().as_deref() != Some(&payload[..]) {
                errors += 1;
            }
        }
        f64::from(errors) / f64::from(trials)
    }

    /// The thresholds sit where this receiver's hypothetical PDCCH has the block error rates of Table 8.1.1-1: half a dB
    /// below the threshold the BLER is above the target, half a dB above it is below.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "needs --release (4 x 1500 list decodes)")]
    fn thresholds_match_the_block_error_rates_of_the_hypothetical_pdcch() {
        let (out, inn) = (f64::from(BLER_OUT_PERCENT) / 100.0, f64::from(BLER_IN_PERCENT) / 100.0);
        let lo = bler(PdcchAggregationLevel::Eight, Q_OUT_PDCCH_SNR_CDB - 50, 1500, 11);
        let hi = bler(PdcchAggregationLevel::Eight, Q_OUT_PDCCH_SNR_CDB + 50, 1500, 12);
        assert!(lo > out && hi < out, "AL8 around Q_out: {lo} / {hi}");
        let lo = bler(PdcchAggregationLevel::Four, Q_IN_PDCCH_SNR_CDB - 50, 1500, 13);
        let hi = bler(PdcchAggregationLevel::Four, Q_IN_PDCCH_SNR_CDB + 50, 1500, 14);
        assert!(lo > inn && hi < inn, "AL4 around Q_in: {lo} / {hi}");
    }

    /// The study behind the two constants: `cargo test -p sw-nr --release --lib rlm_threshold_study -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn rlm_threshold_study() {
        for (al, name) in [(PdcchAggregationLevel::Eight, "AL8"), (PdcchAggregationLevel::Four, "AL4")] {
            for snr in (-1000..=100).step_by(50) {
                println!("{name} Es/N0 {:>6.2} dB: BLER {:.4}", f64::from(snr) / 100.0, bler(al, snr, 4000, 7 + snr.unsigned_abs() as u64));
            }
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
