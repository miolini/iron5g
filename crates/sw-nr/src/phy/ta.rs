//! Uplink transmission timing at the physical layer (PHY-023 / PHY-063).
//!
//! * TS 38.211 V19.5.0 4.3.1: uplink frame i starts `T_TA = (N_TA + N_TA,offset + N_TA,adj^common + N_TA,adj^UE) T_c`
//!   before the corresponding downlink frame at the UE ([`t_ta_tc`]).
//! * TS 38.213 V19.5.0 4.2: `N_TA = T_A * 16 * 64 / 2^mu` from a random access response / absolute command
//!   ([`n_ta_absolute`], T_A = 0..3846), `N_TA_new = N_TA_old + (T_A - 31) * 16 * 64 / 2^mu` from the 6-bit command
//!   ([`n_ta_adjusted`]); a command received in uplink slot n applies from the beginning of uplink slot
//!   `n + k + 1 + 2^mu * K_offset`, `k = ceil(N_slot^subframe,mu * (N_T,1 + N_T,2 + N_TA,max + 0.5) / T_sf)`
//!   ([`adjustment_delay_slots`], [`adjustment_slot`]).
//! * TS 38.133 V19.6.0 Table 7.1.2-2: N_TA,offset ([`n_ta_offset_tc`]); the default without n-TimingAdvanceOffset is
//!   25600 for an FR1 band, FR2 uses 13792.
//! * TS 38.214 V19.5.0 Table 5.3-1 (N1, capability 1, additional PDSCH DM-RS; N1,0 = 14 for mu = 0 by TS 38.213 4.2)
//!   and Table 6.4-1 (N2, capability 1).
//!
//! All values are checked against the specification text by `tools/ref/check_ta_tables.py`. Everything is integer
//! arithmetic in units of `T_c = 1 / (480000 * 4096) s`.

/// T_c units per second (TS 38.211 4.1: `T_c = 1 / (480e3 * 4096)`).
pub const TC_PER_SECOND: u64 = 480_000 * 4096;
/// T_c units per millisecond (one subframe, T_sf).
pub const TC_PER_MS: u64 = TC_PER_SECOND / 1000;
/// Largest T_A of the 12-bit command (TS 38.213 4.2).
pub const TA_ABSOLUTE_MAX: u16 = 3846;
/// Largest T_A of the 6-bit command; 31 means "no change".
pub const TA_ADJUST_MAX: u8 = 63;

/// N_TA,offset values of TS 38.133 Table 7.1.2-2 (T_c).
pub const N_TA_OFFSET_FR1_DEFAULT: u32 = 25600;
pub const N_TA_OFFSET_FR1_FDD_COEX: u32 = 0;
pub const N_TA_OFFSET_FR1_TDD_COEX: u32 = 39936;
pub const N_TA_OFFSET_FR2: u32 = 13792;

/// PDSCH decoding time N1 (symbols) for capability 1 with additional DM-RS, index mu = 0..3 (TS 38.214 Table 5.3-1 right
/// column; mu = 0 is N1,0 = 14 as TS 38.213 4.2 assumes for the timing adjustment).
pub const N1_ADDITIONAL_DMRS: [u32; 4] = [14, 13, 20, 24];
/// PUSCH preparation time N2 (symbols) for capability 1, index mu = 0..3 (TS 38.214 Table 6.4-1).
pub const N2_CAPABILITY_1: [u32; 4] = [10, 12, 23, 36];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrequencyRange {
    Fr1,
    Fr2,
}

/// N_TA,offset in T_c: the value of n-TimingAdvanceOffset (`provided`, already in T_c: 0, 25600 or 39936) or the default
/// of TS 38.133 Table 7.1.2-2. FR2 has the single value 13792 (n-TimingAdvanceOffset has no FR2 value).
pub fn n_ta_offset_tc(provided: Option<u32>, fr: FrequencyRange) -> u32 {
    match fr {
        FrequencyRange::Fr2 => N_TA_OFFSET_FR2,
        FrequencyRange::Fr1 => provided.unwrap_or(N_TA_OFFSET_FR1_DEFAULT),
    }
}

/// `16 * 64 / 2^mu` T_c: the granularity of a timing advance command for SCS `2^mu * 15 kHz`.
pub fn ta_step_tc(mu: u8) -> Option<i64> {
    (mu <= 6).then(|| (16 * 64) >> mu)
}

/// N_TA from a 12-bit command (RAR, fallbackRAR, successRAR, absolute timing advance command MAC CE).
pub fn n_ta_absolute(t_a: u16, mu: u8) -> Option<i64> {
    if t_a > TA_ABSOLUTE_MAX {
        return None;
    }
    Some(i64::from(t_a) * ta_step_tc(mu)?)
}

/// N_TA_new from the 6-bit Timing Advance Command MAC CE. A result below zero is not a valid uplink timing (the
/// downlink frame would start after the uplink frame even without the offset) and gives `None`.
pub fn n_ta_adjusted(n_ta_old: i64, t_a: u8, mu: u8) -> Option<i64> {
    if t_a > TA_ADJUST_MAX {
        return None;
    }
    let n = n_ta_old + (i64::from(t_a) - 31) * ta_step_tc(mu)?;
    (n >= 0).then_some(n)
}

/// T_TA in T_c (TS 38.211 4.3.1). `adj_common` / `adj_ue` are the NTN terms (0 outside NTN). For the PRACH and for
/// msgA the caller passes `n_ta = 0`.
pub fn t_ta_tc(n_ta: i64, n_ta_offset: u32, adj_common: i64, adj_ue: i64) -> i64 {
    n_ta + i64::from(n_ta_offset) + adj_common + adj_ue
}

/// T_c to samples at `sample_rate_hz`, rounded to the nearest sample (exact when the rate divides 480000 * 4096, as the
/// 122.88 MHz of a 4096-point FFT at 30 kHz does: 16 T_c per sample).
pub fn tc_to_samples(tc: i64, sample_rate_hz: u64) -> i64 {
    let num = i128::from(tc) * i128::from(sample_rate_hz);
    let den = i128::from(TC_PER_SECOND);
    let half = if num >= 0 { den / 2 } else { -(den / 2) };
    ((num + half) / den) as i64
}

/// Duration of `symbols` OFDM symbols in T_c for SCS mu: `(2048 + 144) * kappa * 2^-mu` each (TS 38.214 5.3 / 6.4
/// definition of the processing times), kappa = 64.
fn symbols_tc(symbols: u32, mu: u8) -> u64 {
    (u64::from(symbols) * (2048 + 144) * 64) >> mu
}

/// `k` of TS 38.213 4.2 in slots of SCS mu (mu = 0..3; `None` otherwise: the tables this crate carries stop at 120 kHz).
pub fn adjustment_delay_slots(mu: u8) -> Option<u32> {
    let i = usize::from(mu);
    let (n1, n2) = (*N1_ADDITIONAL_DMRS.get(i)?, *N2_CAPABILITY_1.get(i)?);
    let ta_max = (u64::from(TA_ABSOLUTE_MAX) * 16 * 64) >> mu;
    let sum = symbols_tc(n1, mu) + symbols_tc(n2, mu) + ta_max + TC_PER_MS / 2;
    let slots_per_subframe = 1u64 << mu;
    Some((slots_per_subframe * sum).div_ceil(TC_PER_MS) as u32)
}

/// First uplink slot in which a timing advance command received in uplink slot `n` applies:
/// `n + k + 1 + 2^mu * K_offset` (K_offset = K_cell,offset - K_UE,offset, 0 outside NTN).
pub fn adjustment_slot(n: u64, mu: u8, k_offset: u32) -> Option<u64> {
    Some(n + u64::from(adjustment_delay_slots(mu)?) + 1 + (u64::from(k_offset) << mu))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_follow_38133_table_7_1_2_2() {
        assert_eq!(n_ta_offset_tc(None, FrequencyRange::Fr1), 25600);
        assert_eq!(n_ta_offset_tc(Some(0), FrequencyRange::Fr1), 0);
        assert_eq!(n_ta_offset_tc(Some(39936), FrequencyRange::Fr1), 39936);
        assert_eq!(n_ta_offset_tc(Some(39936), FrequencyRange::Fr2), 13792);
        // 25600 T_c = 13.02 us; at 122.88 MHz one sample is 16 T_c.
        assert_eq!(tc_to_samples(25600, 122_880_000), 1600);
        assert_eq!(tc_to_samples(39936, 122_880_000), 2496);
        assert_eq!(tc_to_samples(-25600, 122_880_000), -1600);
        assert_eq!(tc_to_samples(13792, 30_720_000), 216); // 215.5 rounds away from zero
    }

    #[test]
    fn commands_follow_38213_4_2() {
        // RAR: N_TA = T_A * 16 * 64 / 2^mu.
        assert_eq!(n_ta_absolute(0, 1), Some(0));
        assert_eq!(n_ta_absolute(1, 0), Some(1024));
        assert_eq!(n_ta_absolute(3846, 1), Some(3846 * 512));
        assert_eq!(n_ta_absolute(3847, 1), None);
        assert_eq!(n_ta_absolute(1, 7), None);
        // 6-bit command: 31 keeps, 63 advances by 32 steps, 0 delays by 31 steps.
        assert_eq!(n_ta_adjusted(5120, 31, 1), Some(5120));
        assert_eq!(n_ta_adjusted(5120, 63, 1), Some(5120 + 32 * 512));
        assert_eq!(n_ta_adjusted(31 * 512, 0, 1), Some(0));
        assert_eq!(n_ta_adjusted(30 * 512, 0, 1), None);
        assert_eq!(n_ta_adjusted(0, 64, 1), None);
        assert_eq!(t_ta_tc(5120, 25600, 0, 0), 30720);
        assert_eq!(t_ta_tc(0, 0, 100, -40), 60);
    }

    #[test]
    fn adjustment_applies_k_plus_one_slots_later() {
        // mu = 0: 14 + 10 symbols = 1.713 ms, N_TA,max = 2.003 ms, + 0.5 ms = 4.216 ms -> k = 5.
        // mu = 1: 13 + 12 symbols = 0.892 ms, 1.002 ms, + 0.5 = 2.394 ms -> k = ceil(4.787) = 5.
        // mu = 2: 20 + 23 symbols = 0.767 ms, 0.501 ms, + 0.5 = 1.768 ms -> k = ceil(7.07) = 8.
        // mu = 3: 24 + 36 symbols = 0.535 ms, 0.250 ms, + 0.5 = 1.286 ms -> k = ceil(10.28) = 11.
        assert_eq!([0, 1, 2, 3].map(|mu| adjustment_delay_slots(mu).unwrap()), [5, 5, 8, 11]);
        assert_eq!(adjustment_delay_slots(4), None);
        assert_eq!(adjustment_slot(100, 1, 0), Some(106));
        // NTN: K_offset in units of 15 kHz slots scales with 2^mu.
        assert_eq!(adjustment_slot(100, 1, 20), Some(146));
    }

    #[test]
    fn multi_tag_table_tracks_independent_timers_and_ta() {
        let mut t = TaGroupTable::new();
        t.apply_absolute(0, 10, 1, 100, 500).unwrap();
        t.apply_absolute(1, 20, 1, 100, 200).unwrap();
        assert!(t.is_ul_synced(0, 250));
        assert!(t.is_ul_synced(1, 250));
        // At slot 350: TAG 1 expired (100 + 200 = 300), TAG 0 still valid (100 + 500 = 600)
        assert!(t.is_ul_synced(0, 350));
        assert!(!t.is_ul_synced(1, 350));
        // Relative TA update on TAG 0 restarts its timer
        t.apply_relative(0, 33, 1, 350, 500).unwrap();
        assert_eq!(t.n_ta(0), Some(12 * 512));
        assert!(t.is_ul_synced(0, 800));
    }
}

/// Per-TAG (Timing Advance Group, `tag-Id 0..=3`, TS 38.321 §5.2) state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TaGroupState {
    pub n_ta: i64,
    pub tat_expiry_slot: Option<u32>,
}

/// Multi-TAG UE Timing Advance table (PTAG = 0, STAGs = 1..=3, `PHY-063`).
#[derive(Debug, Clone, Default)]
pub struct TaGroupTable {
    tags: [TaGroupState; 4],
}

impl TaGroupTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn apply_absolute(&mut self, tag_id: u8, t_a: u16, mu: u8, now_slot: u32, tat_slots: u32) -> Option<i64> {
        let g = self.tags.get_mut(usize::from(tag_id))?;
        let n_ta = n_ta_absolute(t_a, mu)?;
        g.n_ta = n_ta;
        g.tat_expiry_slot = Some(now_slot.wrapping_add(tat_slots));
        Some(n_ta)
    }

    pub fn apply_relative(&mut self, tag_id: u8, t_a: u8, mu: u8, now_slot: u32, tat_slots: u32) -> Option<i64> {
        let g = self.tags.get_mut(usize::from(tag_id))?;
        let n_ta = n_ta_adjusted(g.n_ta, t_a, mu)?;
        g.n_ta = n_ta;
        g.tat_expiry_slot = Some(now_slot.wrapping_add(tat_slots));
        Some(n_ta)
    }

    pub fn n_ta(&self, tag_id: u8) -> Option<i64> {
        self.tags.get(usize::from(tag_id)).map(|g| g.n_ta)
    }

    pub fn is_ul_synced(&self, tag_id: u8, now_slot: u32) -> bool {
        self.tags
            .get(usize::from(tag_id))
            .and_then(|g| g.tat_expiry_slot)
            .is_some_and(|exp| (exp.wrapping_sub(now_slot) as i32) > 0)
    }
}
