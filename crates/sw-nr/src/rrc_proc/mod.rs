//! RRC procedures and state machines (TS 38.331 V19.4.0 clause 5), WP-08.
//!
//! `no_std` + `alloc` UE half (`ue`, `config`, `types`, `msg`, `cap`) used by
//! the modem firmware, and the `std` gNB half (`gnb`). Everything is a pure
//! state machine: inputs are decoded RRC PDUs, L1/L2 indications and
//! the current time in milliseconds; outputs are RRC PDUs to send and
//! [`types::UeAction`]s for the host (bearer changes, security, cell
//! selection, indications to upper layers). Time is a caller-supplied `u64`
//! of milliseconds, so every timer test runs in virtual time.
//!
//! * [`types`]: states, causes, timers (T300/T301/T302/T310/T311/T319/T320/T325/T380),
//!   [`types::UeAction`].
//! * [`config`]: radio configuration model, delta application of
//!   RRCReconfiguration (5.3.5.3-5.3.5.6) and the bearer profile a UE data
//!   plane supports ("inability to comply", 5.3.5.8.2).
//! * [`msg`]: RRC PDU builders/peekers over the generic UPER engine.
//! * [`cap`]: UE capability transfer (5.6.1): the UE-NR-Capability content.
//! * [`ue`]: the UE RRC entity (IDLE/INACTIVE/CONNECTED, 5.3.x).
//! * [`gnb`]: per-UE gNB RRC entity and configuration generation.

pub mod cap;
pub mod config;
pub mod gnb;
pub mod msg;
pub mod types;
pub mod ue;

#[cfg(all(test, feature = "std"))]
mod tests;
