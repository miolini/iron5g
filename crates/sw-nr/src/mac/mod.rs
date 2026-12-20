//! NR MAC (TS 38.321 V19.4.0).
//!
//! Split of the former single-file `mac.rs`; the public items below are re-exported
//! unchanged. The UE-side modules are `no_std + alloc` (sw-nr rule); `scheduler` and
//! `transparent` need `std`.
//!
//! * `rar`, `msgs`, `contention`, `transparent`: the access-procedure PDUs of the original module.
//! * `pdu`, `ce`: generic MAC PDU codec and every MAC CE implemented (clause 6).
//! * `harq`: HARQ entity (clause 5.3.2 / 5.4.2) with a soft-combining trait for the PHY.
//! * `lcp`: logical channel prioritisation and multiplexing (5.4.3).
//! * `bsr`, `sr`, `phr`, `ta`: reporting procedures (5.4.4 to 5.4.6, 5.2).
//! * `drx`: DRX (5.7). `scheduler`: gNB scheduler. `traits`: interfaces to PHY/RRC owners.

mod bsr_tables;
mod contention;
mod msgs;
mod rar;
mod transparent;

pub mod bsr;
/// Bandwidth part operation (5.15.1, TS 38.213 clause 12).
pub mod bwp;
pub mod ce;
pub mod drx;
pub mod harq;
pub mod lcp;
pub mod mock;
pub mod pdu;
pub mod phr;
pub mod multi_ue_sched;
pub mod scheduler;
pub mod sr;
pub mod ta;
/// NTN: Timing Advance reporting (5.4.8) and Differential Koffset (5.18.24).
pub mod ta_report;
pub mod timer;
pub mod traits;
pub mod ue;

pub use contention::*;
pub use msgs::*;
pub use rar::*;
pub use transparent::*;
