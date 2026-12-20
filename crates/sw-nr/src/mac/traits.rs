//! Interfaces the MAC needs from packages that are not ready yet (WP-04 PHY control, WP-09 PHY
//! data, WP-10 PHY UCI/CSI, WP-08 RRC) plus the RLC-side interface. Defined first, mocked in
//! [`super::mock`]; the owners implement them later without touching MAC code.

#[allow(unused_imports)]
use crate::prelude::*;

/// WP-09 hook: HARQ soft buffer of the PHY. `Rx` is the PHY's received-TB handle (LLRs, CRC...).
///
/// MAC calls `flush` when a new transmission starts (TS 38.321 5.3.2.2) and
/// `combine_and_decode` for every reception; the PHY combines with its stored soft bits for
/// the same process and redundancy version and reports the decoded transport block or `None`
/// when the CRC fails. MAC never inspects soft bits.
pub trait SoftCombiner {
    type Rx;
    fn flush(&mut self, pid: u8);
    fn combine_and_decode(&mut self, pid: u8, rv: u8, rx: &Self::Rx) -> Option<Vec<u8>>;
}

/// WP-10 hook: uplink control transmissions requested by MAC.
pub trait UciTx {
    /// Signal a positive scheduling request on a valid PUCCH occasion of SR configuration `sr_config`.
    fn send_sr(&mut self, sr_config: u8);
    /// HARQ-ACK/NACK of a DL HARQ process (the PUCCH timing is the scheduler's K1).
    fn send_harq_ack(&mut self, pid: u8, ack: bool);
}

/// Power headroom report kind (TS 38.321 5.4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhType {
    Type1,
    Type2,
    Type3,
}

/// WP-04/WP-10 hook: transmit power quantities for PHR.
pub trait PowerSource {
    /// Path loss in dB of the DL reference of `cell` (changes drive PHR triggering).
    fn pathloss_db(&self, cell: u8) -> f32;
    /// Power headroom in dB of `cell` for the transmission of `kind` in this occasion.
    fn power_headroom_db(&self, cell: u8, kind: PhType) -> f32;
    /// Configured maximum output power PCMAX,f,c in dBm.
    fn pcmax_dbm(&self, cell: u8) -> f32;
    /// Power backoff (P-MPR) in dB currently required on `cell`.
    fn power_backoff_db(&self, cell: u8) -> f32;
}

/// Why MAC asks RRC/PHY for random access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaReason {
    /// sr-TransMax reached (TS 38.321 5.4.4).
    SchedulingRequestFailure,
    /// UL data with no PUCCH SR resource configured.
    NoSrResource,
}

/// WP-08 hook: actions MAC delegates to RRC on procedure failure or timer expiry.
pub trait RrcNotify {
    /// Release PUCCH for all Serving Cells and SRS (SR failure, timeAlignmentTimer of the PTAG).
    fn release_pucch_srs(&mut self);
    /// Clear configured downlink assignments and uplink grants.
    fn clear_configured_grants(&mut self);
    fn start_random_access(&mut self, reason: RaReason);
}

/// RLC/PDCP side of one logical channel as seen by LCP, BSR and the multiplexer.
pub trait LogicalChannel {
    /// Bytes available for transmission now, including RLC/PDCP headers still to be added and
    /// pending retransmissions (TS 38.321 5.4.5 "amount of data available").
    fn pending_bytes(&self) -> usize;
    /// Produce one MAC SDU (an RLC PDU) of at most `max_pdu` octets, segmenting if necessary;
    /// `None` if there is nothing to send or nothing fits (e.g. below the smallest RLC PDU).
    fn pull(&mut self, max_pdu: usize) -> Option<Vec<u8>>;
}
