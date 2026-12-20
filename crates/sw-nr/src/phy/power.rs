//! Uplink power control (TS 38.213 clause 7): PUSCH (7.1.1), PUCCH (7.2.1), SRS (7.3.1), PRACH (7.4)
//! with `DELTA_PREAMBLE` of TS 38.321 7.3 and `PREAMBLE_RECEIVED_TARGET_POWER` of 38.321 5.1.3, Type 1
//! power headroom (7.7.1), TPC accumulation with the max/min-power freeze, and the [`PowerSource`]
//! implementation MAC uses for PHR.
//!
//! `P_CMAX` and the minimum output power are inputs (38.101 limits are not modelled). Not implemented:
//! multiple carriers/cells (7.5 prioritisation, 7.6), per-TCI-state power sets, `twoPHRMode`, SBFD.

use crate::mac::traits::{PhType, PowerSource};
use crate::phy::pucch::tables::{DELTA_PREAMBLE_LONG, DELTA_PREAMBLE_SHORT};

/// `PL = referenceSignalPower - higher-layer filtered RSRP` (7.1.1), dB.
pub fn pathloss_db(reference_signal_power_dbm: f64, filtered_rsrp_dbm: f64) -> f64 {
    reference_signal_power_dbm - filtered_rsrp_dbm
}

/// Table 7.1.1-1 / 7.2.1-1 TPC command to `delta` (dB): accumulated (`absolute = false`) or the
/// absolute PUSCH values `{-4, -1, 1, 4}`.
pub fn tpc_delta_db(cmd: u8, absolute: bool) -> f64 {
    if absolute {
        [-4.0, -1.0, 1.0, 4.0][cmd as usize]
    } else {
        [-1.0, 0.0, 1.0, 3.0][cmd as usize]
    }
}

/// Closed-loop adjustment state `f_{b,f,c}(i, l)` / `g_{b,f,c}(i, l)` / `h_{b,f,c}(i, l)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClosedLoop {
    pub value_db: f64,
    /// `tpc-Accumulation` configured (accumulation) or not (absolute values)
    pub accumulate: bool,
}

impl ClosedLoop {
    pub fn new(accumulate: bool) -> Self {
        ClosedLoop { value_db: 0.0, accumulate }
    }
    /// Reset (`f(0) = 0` at the first transmission or when the open-loop `P_O` changes; with
    /// accumulation, `f(0) = DeltaP_rampup + delta_msg2` after a random access response).
    pub fn reset(&mut self, initial_db: f64) {
        self.value_db = initial_db;
    }
    /// Apply the sum of the TPC commands received since the previous transmission occasion. With
    /// accumulation the sum is not applied when the UE is at maximum power and the sum is positive, or at
    /// minimum power and the sum is negative (7.1.1 / 7.2.1).
    pub fn apply(&mut self, cmds: &[u8], at_max_power: bool, at_min_power: bool) {
        if !self.accumulate {
            if let Some(&c) = cmds.last() {
                self.value_db = tpc_delta_db(c, true);
            }
            return;
        }
        let sum: f64 = cmds.iter().map(|&c| tpc_delta_db(c, false)).sum();
        if (at_max_power && sum >= 0.0) || (at_min_power && sum <= 0.0) {
            return;
        }
        self.value_db += sum;
    }
}

/// `BPRE` of 7.1.1: `sum_r K_r / N_RE` for PUSCH with UL-SCH data, `O_CSI / N_RE` for CSI on PUSCH without data.
pub fn bpre_ul_sch(code_block_sizes: &[usize], n_re: usize) -> f64 {
    code_block_sizes.iter().sum::<usize>() as f64 / n_re as f64
}
pub fn bpre_csi_only(o_csi_bits_with_crc: usize, n_re: usize) -> f64 {
    o_csi_bits_with_crc as f64 / n_re as f64
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PuschPower {
    /// `P_O_NOMINAL_PUSCH + P_O_UE_PUSCH` (dBm)
    pub p0_dbm: f64,
    /// `alpha` (0, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9 or 1)
    pub alpha: f64,
    /// `deltaMCS` enabled: `K_s = 1.25`
    pub delta_mcs: bool,
    /// SCS configuration `mu`
    pub mu: u8,
}

impl PuschPower {
    /// `Delta_TF` (7.1.1): `10 log10((2^{BPRE K_s} - 1) beta_offset)` for `K_s = 1.25`, else 0 (also 0 for more than one layer).
    pub fn delta_tf(&self, bpre: f64, beta_offset: f64, layers: usize) -> f64 {
        if !self.delta_mcs || layers > 1 {
            0.0
        } else {
            10.0 * ((2f64.powf(bpre * 1.25) - 1.0) * beta_offset).log10()
        }
    }
    /// `P_PUSCH = min(P_CMAX, P_O + 10 log10(2^mu M_RB) + alpha PL + Delta_TF + f)` in dBm.
    pub fn power_dbm(&self, p_cmax_dbm: f64, m_rb: usize, pl_db: f64, delta_tf_db: f64, f_db: f64) -> f64 {
        let un = self.p0_dbm + 10.0 * (2f64.powi(self.mu as i32) * m_rb as f64).log10() + self.alpha * pl_db + delta_tf_db + f_db;
        p_cmax_dbm.min(un)
    }
    /// Type 1 power headroom with an actual PUSCH transmission: `P_CMAX - (P_PUSCH without the min)`.
    pub fn ph_actual(&self, p_cmax_dbm: f64, m_rb: usize, pl_db: f64, delta_tf_db: f64, f_db: f64) -> f64 {
        p_cmax_dbm - (self.p0_dbm + 10.0 * (2f64.powi(self.mu as i32) * m_rb as f64).log10() + self.alpha * pl_db + delta_tf_db + f_db)
    }
    /// Type 1 virtual power headroom (no PUSCH, reference format): `P~_CMAX - (P_O + alpha PL + f)`.
    pub fn ph_virtual(&self, p_cmax_tilde_dbm: f64, pl_db: f64, f_db: f64) -> f64 {
        p_cmax_tilde_dbm - (self.p0_dbm + self.alpha * pl_db + f_db)
    }
}

/// PUCCH format for `Delta_TF` and `Delta_F_PUCCH`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PucchTf {
    pub format: u8,
    /// `N_symb^PUCCH(i)` (formats 0, 1) / `N_symb-UCI` (2, 3, 4)
    pub n_symb: usize,
    /// slots symbols `N_symb^slot` (14)
    pub n_symb_slot: usize,
    /// UCI payload bits `O_UCI` (format 1: `Delta_UCI = 10 log10 O_UCI`)
    pub o_uci: usize,
    /// `n_HARQ-ACK + O_SR + O_CSI`, `O_CRC`, `N_RE` for formats 2-4
    pub o_total: usize,
    pub o_crc: usize,
    pub n_re: usize,
}

impl PucchTf {
    /// `Delta_TF(i)` of 7.2.1.
    pub fn delta_tf_db(&self) -> f64 {
        match self.format {
            0 => 10.0 * (2.0 / self.n_symb as f64).log10(),
            1 => 10.0 * (self.n_symb_slot as f64 / self.n_symb as f64).log10() + 10.0 * (self.o_uci as f64).log10(),
            2..=4 => {
                if self.o_uci <= 11 {
                    10.0 * (6.0 * self.o_total as f64 / self.n_re as f64).log10()
                } else {
                    let bpre = (self.o_total + self.o_crc) as f64 / self.n_re as f64;
                    10.0 * (2f64.powf(bpre * 2.4) - 1.0).log10()
                }
            }
            _ => panic!("PUCCH format 0..=4"),
        }
    }
}

/// `P_PUCCH = min(P_CMAX, P_O_PUCCH + 10 log10(2^mu M_RB) + PL + Delta_F_PUCCH + Delta_TF + g)` in dBm.
pub fn pucch_power_dbm(p_cmax_dbm: f64, p0_dbm: f64, mu: u8, m_rb: usize, pl_db: f64, delta_f_db: f64, delta_tf_db: f64, g_db: f64) -> f64 {
    p_cmax_dbm.min(p0_dbm + 10.0 * (2f64.powi(mu as i32) * m_rb as f64).log10() + pl_db + delta_f_db + delta_tf_db + g_db)
}

/// `P_SRS = min(P_CMAX, P_O_SRS + 10 log10(2^mu M_RB^SRS) + alpha_SRS PL + h)` in dBm.
pub fn srs_power_dbm(p_cmax_dbm: f64, p0_dbm: f64, mu: u8, m_rb_srs: usize, alpha: f64, pl_db: f64, h_db: f64) -> f64 {
    p_cmax_dbm.min(p0_dbm + 10.0 * (2f64.powi(mu as i32) * m_rb_srs as f64).log10() + alpha * pl_db + h_db)
}

/// Preamble format for `DELTA_PREAMBLE` (TS 38.321 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreambleFormat {
    Long(u8),
    Short(&'static str),
}

/// `DELTA_PREAMBLE` in dB; `mu` is the msg1 subcarrier spacing configuration (short formats).
pub fn delta_preamble_db(fmt: PreambleFormat, mu: u8) -> i32 {
    match fmt {
        PreambleFormat::Long(f) => DELTA_PREAMBLE_LONG[f as usize] as i32,
        PreambleFormat::Short(name) => {
            let base = DELTA_PREAMBLE_SHORT.iter().find(|(n, _)| *n == name).expect("unknown short preamble format").1 as i32;
            base + 3 * mu as i32
        }
    }
}

/// `PREAMBLE_RECEIVED_TARGET_POWER` (TS 38.321 5.1.3): `preambleReceivedTargetPower + DELTA_PREAMBLE +
/// (PREAMBLE_POWER_RAMPING_COUNTER - 1) x PREAMBLE_POWER_RAMPING_STEP (+ POWER_OFFSET_2STEP_RA)`.
pub fn preamble_received_target_power_dbm(target_dbm: f64, delta_preamble: i32, ramping_counter: u32, ramping_step_db: f64, offset_2step_db: f64) -> f64 {
    target_dbm + delta_preamble as f64 + (ramping_counter.saturating_sub(1)) as f64 * ramping_step_db + offset_2step_db
}

/// `P_PRACH = min(P_CMAX, PREAMBLE_RECEIVED_TARGET_POWER + PL)` (7.4).
pub fn prach_power_dbm(p_cmax_dbm: f64, target_dbm: f64, pl_db: f64) -> f64 {
    p_cmax_dbm.min(target_dbm + pl_db)
}

/// Msg3 `P_O_NOMINAL_PUSCH(0) = P_O_PRE + Delta_PREAMBLE_Msg3` with `P_O_UE_PUSCH(0) = 0`, `alpha = 1`
/// (7.1.1, Type-1 random access without `P0-PUSCH-AlphaSet`).
pub fn msg3_p0_dbm(p0_pre_dbm: f64, delta_preamble_msg3_db: f64) -> f64 {
    p0_pre_dbm + delta_preamble_msg3_db
}

/// The UE's view of its transmit power quantities for `mac::phr`.
#[derive(Debug, Clone)]
pub struct UePowerState {
    pub p_cmax_dbm: f32,
    pub pl_db: f32,
    pub backoff_db: f32,
    pub pusch: PuschPower,
    pub f: ClosedLoop,
    /// last scheduled PUSCH `M_RB` (None: no PUSCH, report virtual PH)
    pub m_rb: Option<usize>,
    pub delta_tf_db: f64,
}

impl PowerSource for UePowerState {
    fn pathloss_db(&self, _cell: u8) -> f32 {
        self.pl_db
    }
    fn power_headroom_db(&self, _cell: u8, kind: PhType) -> f32 {
        match (kind, self.m_rb) {
            (PhType::Type1, Some(m)) => self.pusch.ph_actual(self.p_cmax_dbm as f64, m, self.pl_db as f64, self.delta_tf_db, self.f.value_db) as f32,
            (PhType::Type1, None) => self.pusch.ph_virtual(self.p_cmax_dbm as f64, self.pl_db as f64, self.f.value_db) as f32,
            // Type 2 / 3 need PUCCH / SRS state (not modelled): report the Type 1 value
            (_, Some(m)) => self.pusch.ph_actual(self.p_cmax_dbm as f64, m, self.pl_db as f64, self.delta_tf_db, self.f.value_db) as f32,
            (_, None) => self.pusch.ph_virtual(self.p_cmax_dbm as f64, self.pl_db as f64, self.f.value_db) as f32,
        }
    }
    fn pcmax_dbm(&self, _cell: u8) -> f32 {
        self.p_cmax_dbm
    }
    fn power_backoff_db(&self, _cell: u8) -> f32 {
        self.backoff_db
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_preamble_matches_38321_tables() {
        assert_eq!([0, 1, 2, 3].map(|f| delta_preamble_db(PreambleFormat::Long(f), 0)), [0, -3, -6, 0]);
        assert_eq!(delta_preamble_db(PreambleFormat::Short("A1"), 1), 8 + 3);
        assert_eq!(delta_preamble_db(PreambleFormat::Short("B4"), 3), 9);
        assert_eq!(delta_preamble_db(PreambleFormat::Short("C2"), 1), 5 + 3);
        assert_eq!(delta_preamble_db(PreambleFormat::Short("A3"), 0), 3);
    }

    #[test]
    fn prach_ramping_and_cap() {
        // preambleReceivedTargetPower -104 dBm, format A2 at mu = 1: DELTA 5 + 3 = 8 dB, step 2 dB, third attempt
        let t = preamble_received_target_power_dbm(-104.0, delta_preamble_db(PreambleFormat::Short("A2"), 1), 3, 2.0, 0.0);
        assert_eq!(t, -104.0 + 8.0 + 4.0);
        assert_eq!(prach_power_dbm(23.0, t, 100.0), 8.0);
        assert_eq!(prach_power_dbm(23.0, t, 130.0), 23.0, "capped at P_CMAX");
        assert_eq!(msg3_p0_dbm(-100.0, 3.0), -97.0);
    }

    #[test]
    fn pusch_open_loop_formula() {
        let p = PuschPower { p0_dbm: -80.0, alpha: 0.8, delta_mcs: false, mu: 1 };
        // 10 log10(2 * 24) = 16.8 dB; 0.8 * 90 = 72 dB: -80 + 16.81 + 72 = 8.81
        let v = p.power_dbm(23.0, 24, 90.0, 0.0, 0.0);
        assert!((v - (-80.0 + 10.0 * 48f64.log10() + 72.0)).abs() < 1e-9);
        assert_eq!(p.power_dbm(23.0, 24, 130.0, 0.0, 0.0), 23.0);
        // Delta_TF with K_s = 1.25: BPRE = 2: 10 log10(2^2.5 - 1)
        let q = PuschPower { delta_mcs: true, ..p };
        assert!((q.delta_tf(2.0, 1.0, 1) - 10.0 * (2f64.powf(2.5) - 1.0).log10()).abs() < 1e-12);
        assert_eq!(q.delta_tf(2.0, 1.0, 2), 0.0);
        assert!((q.delta_tf(2.0, 2.0, 1) - q.delta_tf(2.0, 1.0, 1) - 10.0 * 2f64.log10()).abs() < 1e-12);
        // headroom = P_CMAX - unconstrained power
        assert!((p.ph_actual(23.0, 24, 90.0, 0.0, 0.0) - (23.0 - (-80.0 + 10.0 * 48f64.log10() + 72.0))).abs() < 1e-9);
        assert!(p.ph_actual(23.0, 24, 130.0, 0.0, 0.0) < 0.0, "negative headroom when power limited");
    }

    #[test]
    fn tpc_accumulation_absolute_and_limits() {
        let mut f = ClosedLoop::new(true);
        f.apply(&[3, 3, 1, 0], false, false); // +3 +3 +0 -1
        assert_eq!(f.value_db, 5.0);
        f.apply(&[3], true, false);
        assert_eq!(f.value_db, 5.0, "positive commands ignored at maximum power");
        f.apply(&[0], true, false);
        assert_eq!(f.value_db, 4.0, "negative commands still apply at maximum power");
        f.apply(&[0], false, true);
        assert_eq!(f.value_db, 4.0, "negative commands ignored at minimum power");
        let mut a = ClosedLoop::new(false);
        a.apply(&[0, 3], false, false);
        assert_eq!(a.value_db, 4.0, "absolute: last command (+4 dB)");
        assert_eq!([0u8, 1, 2, 3].map(|c| tpc_delta_db(c, true)), [-4.0, -1.0, 1.0, 4.0]);
    }

    #[test]
    fn open_loop_plus_closed_loop_converges_to_target_received_power() {
        // network wants 1 dB more than the open loop gives; TPC +1 dB steps move f to +1
        let p = PuschPower { p0_dbm: -90.0, alpha: 1.0, delta_mcs: false, mu: 1 };
        let mut f = ClosedLoop::new(true);
        let (pl, m_rb) = (60.0, 12);
        let target_rx = -90.0 + 10.0 * 24f64.log10() + 1.0; // dBm received for the wanted PSD + 1 dB
        for _ in 0..10 {
            let tx = p.power_dbm(23.0, m_rb, pl, 0.0, f.value_db);
            let rx = tx - pl;
            let cmd = if rx < target_rx - 0.5 { 2 } else if rx > target_rx + 0.5 { 0 } else { 1 };
            f.apply(&[cmd], false, false);
        }
        assert_eq!(f.value_db, 1.0);
    }

    #[test]
    fn pucch_delta_tf_by_format() {
        let f0 = PucchTf { format: 0, n_symb: 2, n_symb_slot: 14, o_uci: 1, o_total: 1, o_crc: 0, n_re: 24 };
        assert!(f0.delta_tf_db().abs() < 1e-12, "N_ref = 2, N_symb = 2");
        let f1 = PucchTf { format: 1, n_symb: 14, n_symb_slot: 14, o_uci: 2, o_total: 2, o_crc: 0, n_re: 0 };
        assert!((f1.delta_tf_db() - 10.0 * 2f64.log10()).abs() < 1e-12);
        let f2s = PucchTf { format: 2, n_symb: 2, n_symb_slot: 14, o_uci: 4, o_total: 4, o_crc: 0, n_re: 8 * 2 * 2 };
        assert!((f2s.delta_tf_db() - 10.0 * (6.0 * 4.0 / 32.0f64).log10()).abs() < 1e-12);
        let f3l = PucchTf { format: 3, n_symb: 14, n_symb_slot: 14, o_uci: 40, o_total: 40, o_crc: 11, n_re: 12 * 12 * 2 };
        assert!((f3l.delta_tf_db() - 10.0 * (2f64.powf(51.0 / 288.0 * 2.4) - 1.0).log10()).abs() < 1e-12);
        let p = pucch_power_dbm(23.0, -100.0, 1, 1, 80.0, 1.0, f1.delta_tf_db(), 2.0);
        assert!((p - (-100.0 + 10.0 * 2f64.log10() + 80.0 + 1.0 + f1.delta_tf_db() + 2.0)).abs() < 1e-9);
    }

    #[test]
    fn srs_power_and_power_source_for_phr() {
        assert_eq!(srs_power_dbm(23.0, -85.0, 1, 24, 1.0, 140.0, 0.0), 23.0);
        let pw = PuschPower { p0_dbm: -80.0, alpha: 0.8, delta_mcs: false, mu: 1 };
        let st = UePowerState { p_cmax_dbm: 23.0, pl_db: 90.0, backoff_db: 0.0, pusch: pw, f: ClosedLoop::new(true), m_rb: Some(24), delta_tf_db: 0.0 };
        let ph = st.power_headroom_db(0, PhType::Type1);
        assert!((ph as f64 - pw.ph_actual(23.0, 24, 90.0, 0.0, 0.0)).abs() < 1e-3);
        assert_eq!(st.pathloss_db(0), 90.0);
        assert_eq!(st.pcmax_dbm(0), 23.0);
        let v = UePowerState { m_rb: None, ..st.clone() };
        assert!((v.power_headroom_db(0, PhType::Type1) as f64 - (23.0 - (-80.0 + 72.0))).abs() < 1e-3, "virtual PH");
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
