//! The PHY seam between the network side (`RanCore`: MAC/RRC/NAS/N2/N3) and
//! the UE modem's radio mailbox (docs/modem-fw.md, "PHY seam").
//!
//! [`RadioPhy`] carries [`RadioItem`]s in both directions and owns everything
//! below MAC on *both* ends of the air interface: the gNB (DU) physical layer
//! and the modem's PHY accelerator. Two implementations exist:
//!
//! * [`crate::sim_network::SimPhy`]: fast, in-process PUSCH/PDSCH + OFDM round
//!   trip (no fronthaul, no room channel, no radio time). Default for tests
//!   that do not exercise the O-RAN path.
//! * [`crate::oran_phy::OranPhy`]: radio-slot driven; O-DU eCPRI/O-RAN CUS
//!   frames, O-RU, room RF channel and the modem accelerator receiver.
//!
//! The physical world that the PHY needs but `sw-nr` cannot own (the P4
//! switch, the O-RU and the room channel live in `sw-p4`/`sw-rf`, which depend
//! on this crate) is reached through [`AirEnv`], lent to the PHY for one slot
//! at a time by the machine.

use crate::phy::{Complex64, MasterInformationBlock};
use crate::radio_if::RadioItem;
use crate::sim_network::SimNetworkError;

pub type R<T> = Result<T, SimNetworkError>;

/// O-RAN CUS-plane slot identity (eAxC + frame/subframe/slot), mirrors
/// `sw_rf::OranSlotKey` so `sw-nr` does not depend on `sw-rf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SlotTag {
    pub eaxc_id: u16,
    pub frame_id: u8,
    pub subframe_id: u8,
    pub slot_id: u8,
}

/// The fronthaul network, O-RU and room RF channel as seen by the PHY.
pub trait AirEnv {
    /// The shared radio clock (absolute 0.5 ms slot) for timestamps/captures.
    fn set_slot(&mut self, _slot: u64) {}
    /// O-DU -> O-RU: Ethernet II eCPRI frames, in order, through the P4
    /// switch (port 0 -> port 3) into the O-RU's CUS-plane receiver.
    fn du_tx(&mut self, frames: &[Vec<u8>]) -> Result<(), String>;
    /// O-RU flushes the DL slot, the room channel propagates the time-domain
    /// IQ to the handset; returns the handset's received samples.
    fn dl_air(&mut self, tag: SlotTag) -> Result<Vec<Complex64>, String>;
    /// Handset time-domain slot IQ through the room channel into the O-RU,
    /// which returns the granted U-plane sections as Ethernet frames through
    /// the P4 switch (port 3 -> port 0) to the O-DU. Returns what reached
    /// the O-DU.
    fn ul_air(&mut self, tag: SlotTag, iq: &[Complex64]) -> Result<Vec<Vec<u8>>, String>;
    /// As [`AirEnv::ul_air`] for an A1 PRACH capture (Section Type 3 return).
    fn ul_prach_air(
        &mut self,
        tag: SlotTag,
        base_section_id: u16,
        base_start_prb: u16,
        capture: &[Complex64],
        start_fft_bin: usize,
    ) -> Result<Vec<Vec<u8>>, String>;
    /// Drop receive grants for radio slots before `(frame_id, subframe, slot)`
    /// that no capture consumed (the RU would have returned noise-only U-plane).
    fn expire_grants(&mut self, tag: SlotTag);
}

/// Environment of a PHY that has no air interface (`SimPhy`).
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NoAir;

impl AirEnv for NoAir {
    fn du_tx(&mut self, _: &[Vec<u8>]) -> Result<(), String> {
        Err("no fronthaul".into())
    }
    fn dl_air(&mut self, _: SlotTag) -> Result<Vec<Complex64>, String> {
        Err("no fronthaul".into())
    }
    fn ul_air(&mut self, _: SlotTag, _: &[Complex64]) -> Result<Vec<Vec<u8>>, String> {
        Err("no fronthaul".into())
    }
    fn ul_prach_air(&mut self, _: SlotTag, _: u16, _: u16, _: &[Complex64], _: usize) -> Result<Vec<Vec<u8>>, String> {
        Err("no fronthaul".into())
    }
    fn expire_grants(&mut self, _: SlotTag) {}
}

/// Per-PHY counters (also surfaced in machine telemetry).
#[derive(Debug, Clone, Default, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PhyStats {
    #[cfg_attr(feature = "snap", snap(with = "sw_core::snap::static_str"))]
    pub name: &'static str,
    /// Radio slots in which the DU transmitted at least one section.
    pub dl_slots_active: u64,
    pub ul_slots_active: u64,
    /// Slots the clock advanced (active or idle).
    pub slots_elapsed: u64,
    pub dl_tbs_sent: u64,
    pub dl_tbs_ok: u64,
    pub dl_tbs_failed: u64,
    pub ul_tbs_sent: u64,
    pub ul_tbs_ok: u64,
    pub ul_tbs_failed: u64,
    pub prach_sent: u64,
    pub prach_detected: u64,
    pub ssb_acquisitions: u64,
    /// Last timing advance command (TS 38.213 T_A) the modem applied.
    pub ta_applied: Option<u16>,
    /// Last UE-measured downlink timing offset and CFO from the SSB.
    pub dl_timing_offset_samples: i32,
    pub dl_cfo_hz: f64,
    /// Last DU-measured PRACH delay (samples) and the T_A derived from it.
    pub prach_delay_samples: Option<i32>,
    /// SS-SINR the UE side measured on the SS/PBCH block (centi-dB; -9999 for a non-positive linear estimate): the last
    /// block and the lowest so far. `None` on a PHY that does not measure (radio link monitoring input, `phy::rlm`).
    pub ss_sinr_cdb: Option<i32>,
    pub ss_sinr_min_cdb: Option<i32>,
    /// Wall-clock nanoseconds spent per PHY stage (profiling aid): host timing, not state.
    #[cfg_attr(feature = "snap", snap(skip))]
    pub stage_ns: PhyStageTimes,
}

/// Cumulative wall-clock cost of the major PHY stages, in nanoseconds.
#[derive(Debug, Clone, Default, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PhyStageTimes {
    /// DU transmit-side processing (encode, mapping, eCPRI framing).
    pub du_build: u64,
    /// Fronthaul switch + O-RU ingest.
    pub du_tx: u64,
    /// O-RU slot flush and room channel.
    pub air: u64,
    /// Modem DL receive (acquisition, demod, decode).
    pub ue_rx: u64,
    /// UL transmit and DU receive (PRACH detect, PUSCH).
    pub ul: u64,
}

/// Everything below MAC between `RanCore` and the UE modem mailbox.
pub trait RadioPhy {
    fn name(&self) -> &'static str;
    /// The MIB the cell broadcasts (PBCH payload of the SSB).
    fn mib(&self) -> MasterInformationBlock;
    /// DL-SCH transport block size (bytes) of the unicast PDSCH allocation.
    fn dl_tb_bytes(&self) -> usize;
    /// UL-SCH transport block size (bytes) of the PUSCH allocation (Msg3 and
    /// scheduled UL data).
    fn ul_tb_bytes(&self) -> usize;
    /// The 27-bit RAR UL grant (TS 38.213 Table 8.2-1) for the Msg3 PUSCH.
    fn msg3_rar_grant(&self, rar_sfn: u16, rar_slot: u8) -> R<u32>;
    /// `true` when the PHY is a real air interface: it detects PRACH itself
    /// (UL `UlPrach` item: `flags` = detected RAPID, `info` = T_A command),
    /// emits the `DlPrachSent` L1 event, and consumes `UlTimingAdvance`.
    fn is_air_interface(&self) -> bool;
    /// gNB MAC -> PHY: schedule `it` for transmission to the UE.
    fn dl_send(&mut self, it: RadioItem) -> R<()>;
    /// UE modem -> PHY accelerator.
    fn ue_ul_send(&mut self, it: RadioItem) -> R<()>;
    /// Run radio slot `slot` (30 kHz SCS, 0.5 ms). The PHY decides what the
    /// slot carries; idle slots cost nothing.
    fn advance(&mut self, slot: u32, env: &mut dyn AirEnv) -> R<()>;
    /// Next item the UE accelerator delivers to the modem mailbox.
    fn dl_recv(&mut self) -> Option<RadioItem>;
    /// Next item the gNB PHY delivers to MAC.
    fn ul_recv(&mut self) -> Option<RadioItem>;
    fn stats(&self) -> PhyStats;
    /// Cell reset (`RanCore::reset_radio`: cell off, UE re-access): drop every transport block still queued, in flight or
    /// held below MAC (HARQ processes are flushed, TS 38.321 5.12 MAC reset). Default: nothing is kept between slots.
    fn reset(&mut self) {}
    /// Test hook: noise/impairment changes happen in the environment; this
    /// resets nothing and exists so tests can read PHY-level state.
    fn as_any(&self) -> &dyn core::any::Any;
    fn as_any_mut(&mut self) -> &mut dyn core::any::Any;
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
