//! `GeoProfile`: the one place the GEO cell's RRC/RLC/PDCP/NAS timer sets live (D-N15), so the UE firmware and the
//! gNB cannot drift. Values are the DESIGN choices of docs/ntn.md 5.4-5.7 (RRC/RLC/PDCP) and the TS 24.501 V19.8.0
//! tables 10.2.1/10.2.2/10.3.1/10.3.2 values "for access via a satellite NG-RAN cell" (NAS). The NAS values are parsed
//! from the spec by `tools/ref/check_ntn_timers.py` (WP-NTN07), not by this crate.

/// RRC timers, milliseconds (TS 38.331 UE-TimersAndConstants / RLF-TimersAndConstants allowed values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RrcTimers {
    pub t300_ms: u32,
    pub t301_ms: u32,
    pub t304_ms: u32,
    pub t310_ms: u32,
    pub t311_ms: u32,
    pub t319_ms: u32,
}

/// NAS timers, seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NasTimers {
    /// UE 5GMM (table 10.2.1).
    pub t3510: u32,
    pub t3516: u32,
    pub t3517: u32,
    pub t3519: u32,
    pub t3520: u32,
    pub t3521: u32,
    /// AMF (table 10.2.2): T3522, T3550, T3555, T3560, T3565, T3570 share one value.
    pub amf_t3522_t3550_t3555_t3560_t3565_t3570: u32,
    /// AMF (table 10.2.2): T3575 (not a UE timer; `tools/ref/check_ntn_timers.py` of WP-NTN07 settled this).
    pub amf_t3575: u32,
    /// UE 5GSM (table 10.3.1): T3580, T3581, T3582.
    pub t3580_t3581_t3582: u32,
    pub t3586: u32,
    /// SMF (table 10.3.2).
    pub t3590_t3594: u32,
    pub t3591_t3592: u32,
}

impl NasTimers {
    /// Terrestrial defaults of the same tables (TS 24.501 V19.8.0), for the non-satellite comparison.
    pub const TERRESTRIAL: NasTimers = NasTimers {
        t3510: 15, t3516: 30, t3517: 15, t3519: 60, t3520: 15, t3521: 15,
        amf_t3522_t3550_t3555_t3560_t3565_t3570: 6, amf_t3575: 15, t3580_t3581_t3582: 16, t3586: 8, t3590_t3594: 15, t3591_t3592: 16,
    };
    /// Satellite NG-RAN cell, RAT type NR(GEO)/NR(MEO) only (not NR(LEO)).
    pub const SATELLITE_GEO: NasTimers = NasTimers {
        t3510: 27, t3516: 35, t3517: 27, t3519: 65, t3520: 20, t3521: 27,
        amf_t3522_t3550_t3555_t3560_t3565_t3570: 11, amf_t3575: 27, t3580_t3581_t3582: 21, t3586: 13, t3590_t3594: 21, t3591_t3592: 22,
    };
}

/// Everything configured for a GEO cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeoProfile {
    pub rrc: RrcTimers,
    /// RLC AM `t-PollRetransmit` / `t-StatusProhibit`, ms.
    pub rlc_t_poll_retransmit_ms: u32,
    pub rlc_t_status_prohibit_ms: u32,
    /// RLC UM `t-Reassembly` upper bound, ms (HARQ-level reordering only).
    pub rlc_um_t_reassembly_max_ms: u32,
    /// PDCP `t-Reordering`, ms.
    pub pdcp_t_reordering_ms: u32,
    /// PDCP `discardTimer`: `None` = infinity.
    pub pdcp_discard_timer_ms: Option<u32>,
    /// HARQ processes per direction (nrofHARQ-ProcessesForPDSCH-v1700 / PUSCH-r17 = n32) and DCI HARQ field bits.
    pub harq_processes: u8,
    pub harq_process_number_bits: u8,
    /// Default `ntn-UlSyncValidityDuration`, s (DESIGN; test variant 5 s).
    pub ul_sync_validity_s: u32,
    /// Default SIB19 period in radio frames (rf256 = 2.56 s, DESIGN).
    pub sib19_period_rf: u32,
    /// Longest GNSS time-to-first-fix a registration must tolerate (TS 24.501 5.1.1 NOTE: cold state up to 100 s).
    pub gnss_cold_start_max_s: u32,
    pub nas: NasTimers,
}

pub const GEO_PROFILE: GeoProfile = GeoProfile {
    rrc: RrcTimers { t300_ms: 2000, t301_ms: 2000, t304_ms: 2000, t310_ms: 4000, t311_ms: 3000, t319_ms: 2000 },
    rlc_t_poll_retransmit_ms: 1000,
    rlc_t_status_prohibit_ms: 800,
    rlc_um_t_reassembly_max_ms: 200,
    pdcp_t_reordering_ms: 1500,
    pdcp_discard_timer_ms: None,
    harq_processes: 32,
    harq_process_number_bits: 5,
    ul_sync_validity_s: 60,
    sib19_period_rf: 256,
    gnss_cold_start_max_s: 100,
    nas: NasTimers::SATELLITE_GEO,
};
