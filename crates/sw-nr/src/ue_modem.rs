//! Complete UE modem protocol stack above the PHY, `no_std` + `alloc`:
//! RRC (DCCH), SRB1 and DRB1 bearers (PDCP + RLC + MAC), AS security, and
//! UE NAS. Input and output are MAC transport blocks (to/from a PHY or PHY
//! accelerator) and user IP packets (to/from the host/guest).
//!
//! Before registration the modem acquires the cell and sets up the RRC
//! connection (`ue_rach`): MIB, SIB1 (PLMN match, RACH configuration),
//! 4-step random access (TS 38.321 5.1), Msg3 RRCSetupRequest, Msg4
//! contention resolution + RRCSetup (TS 38.331 5.3.3). The PHY seam is
//! `radio_if::RadioItem` (L1 events + MAC TBs); time is the L1 slot counter.
//!
//! Sequence: RRCSetupComplete carries the Registration Request on SRB1;
//! NAS rides DL/ULInformationTransfer; after the UE sends Registration
//! Complete it arms AS integrity (keys from K_gNB, TS 33.501 A.9/A.8) so the
//! network's integrity-protected RRC SecurityModeCommand verifies; after
//! SecurityModeComplete both directions are ciphered; the UE then requests a
//! PDU session and brings up DRB1 (ciphered with K_UPenc) once it is active.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::VecDeque;

use crate::aka::UsimPort;
use crate::drb_bearer::DrbBearer;
use crate::kdf5g::{k_as, AsKeyType};
use crate::nas::InitialRegistrationIdentity;
use crate::nas_session::PduSessionType;
use crate::pdcp::PdcpSecurity;
use crate::radio_if::{ItemKind, RadioItem, SI_RNTI};
use crate::rrc_dcch::{decode_dl_dcch, encode_ul_dcch, DlDcch, UlDcch};
use crate::ue_rach::{decode_mib, CellConfig, Mib, RaOutcome, RaState, RachError, RandomAccess};
use crate::srb1_bearer::{Srb1Bearer, LCID_SRB1};
use crate::rrc_proc::cap::UeCapability;
use crate::rrc_proc::config::{BearerChange, BearerProfile};
use crate::rrc_proc::types::{UeAction, UeTimerConfig, TimerId};
use crate::rrc_proc::ue::{ConnContext, RrcUe};
use crate::ue_nas::{UeNas, UeState};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModemError {
    Bearer(String),
    Rrc(String),
    Nas(String),
    Rach(RachError),
}

/// Whole-procedure limit: random access problems (TS 38.321 5.1.4/5.1.5)
/// the modem retries before giving up. TBD: the spec leaves the recovery to
/// RRC (T300, TS 38.331 5.3.3.7) and upper layers; implementation-defined here.
pub const MAX_RACH_PROCEDURES: u8 = 4;

/// Radio link monitoring (TS 38.133 8.1.2, TS 38.331 5.3.10.1): one in-sync / out-of-sync indication to RRC every 10 ms
/// (20 slots) while connected; out-of-sync when nothing was received from the serving cell (the SSB/MIB is broadcast every
/// 20 ms) for T_Evaluate_out = 200 ms (400 slots, the TS 38.133 8.1.2 floor; the noiseless sim PHY has no BLER to estimate).
pub const RLM_PERIOD_SLOTS: u32 = 20;
/// T_Evaluate_out at the default 20 ms SS/PBCH period; the modem uses the cell's own period (`rlm_eval_out_slots`).
pub const RLM_EVAL_OUT_SLOTS: u32 = 400;
/// Uplink IP packets the modem holds while a service request sets up the user plane (MODEL: lab buffer size, not a spec value;
/// the oldest packet is dropped beyond it).
pub const SERVICE_HOLD_MAX: usize = 32;
/// Modem log line of a SERVICE REQUEST sent in RRCSetupComplete (gates match this text).
pub const SERVICE_REQUEST_SENT_LOG: &str = "rrc: RRCSetupComplete with Service Request (service type data";
/// Log line (prefix) of the paging response: SERVICE REQUEST with service type "mobile terminated services".
pub const SERVICE_REQUEST_MT_LOG: &str = "rrc: RRCSetupComplete with Service Request (service type mobile terminated services";
/// Log line (prefix) of a SERVICE REQUEST in 5GMM-CONNECTED mode (UL NAS transfer).
pub const SERVICE_REQUEST_CONNECTED_LOG: &str = "nas: 5GMM-CONNECTED Service Request (service type data";
/// Log line (prefix) of a PCCH Paging message that carried this UE's identity.
pub const PAGED_LOG: &str = "rrc: Paging with this UE's identity";
/// P-RNTI (TS 38.321 V19.4.0 Table 7.1-1): the DL-SCH of the PCCH.
const P_RNTI: u16 = 0xFFFE;
/// resumeCause mt-Access (TS 38.331 V19.4.0 ResumeCause), after a RAN paging.
const RESUME_CAUSE_MT_ACCESS: u32 = 2;
/// Modem log line of an RRCResumeRequest built for Msg3 (gates match this text).
pub const RESUME_REQUEST_LOG: &str = "rrc: RRCResumeRequest (resumeCause mo-Data) in Msg3";
/// Log line (prefix) of the resume after a RAN paging.
pub const RESUME_REQUEST_MT_LOG: &str = "rrc: RRCResumeRequest (resumeCause mt-Access) in Msg3";
/// Modem log line of a completed RRC resume (gates match this text).
pub const RESUME_DONE_LOG: &str = "rrc: RRCResume applied, RRCResumeComplete sent";
/// Log line (prefix) of the RRCSetup fallback of a resume (TS 38.331 V19.4.0 5.3.13.7 -> 5.3.3.4).
pub const RESUME_FALLBACK_LOG: &str = "rrc: RRCSetup in answer to RRCResumeRequest (fallback)";
/// Log line (prefix) of a failed resume (T319 expiry, TS 38.331 V19.4.0 5.3.13.5).
pub const RESUME_FAILED_LOG: &str = "rrc: RRC resume failed (T319 expiry)";
/// ResumeCause mo-Data (TS 38.331 V19.4.0 ResumeCause, enumerator index 4).
const RESUME_CAUSE_MO_DATA: u32 = 4;
/// Log line (prefix) of a completed RRC re-establishment (gate marker, tools/simctl/link-blockage.sh).
pub const REESTABLISHMENT_COMPLETE_LOG: &str = "rrc: RRC re-establishment complete";
/// Log line (prefix) of the NAS access decision on an NR NTN cell (gate marker, tools/simctl/ntn-rf.sh).
pub const NTN_CELL_LOG: &str = "rrc: NR NTN cell (cellBarredNTN";
/// Log line (prefix) of the first T430 start of an RRC connection (gate marker).
pub const T430_STARTED_LOG: &str = "ntn: T430 started";
/// Log line (prefix) of the T430 expiry (gate marker).
pub const T430_EXPIRED_LOG: &str = "ntn: T430 expired at slot";
/// Log line (prefix) of the SIB19 re-acquisition after a T430 expiry (gate marker).
pub const SIB19_REACQUIRED_LOG: &str = "ntn: SIB19 re-acquired: UL synchronisation obtained";
/// Log line (prefix) of a T430 start for the target cell at a reconfiguration with sync (TS 38.331 5.3.5.5.2; gate marker).
pub const T430_TARGET_LOG: &str = "ntn: T430 started for the target cell";
/// Log line (prefix) of the execution of a reconfiguration with sync (handover command applied; gate marker).
pub const HANDOVER_EXEC_LOG: &str = "rrc: reconfiguration with sync executed";
/// Log line (prefix) of the uplink IP packets queued at a handover command and submitted again on the target.
pub const HANDOVER_UL_KEPT_LOG: &str = "pdcp: reconfiguration with sync";
/// Log line (prefix) of the target cell's rach-ConfigCommon taken from a handover command.
pub const HANDOVER_TARGET_RACH_LOG: &str = "mac: rach-ConfigCommon of the target cell from the handover command";
/// Log line (prefix) of a completed reconfiguration with sync: random access on the target SpCell successfully completed (TS 38.321
/// V19.4.0 5.1.4 / 5.1.6), T304 stopped (TS 38.331 V19.4.0 7.1.1), the held RRCReconfigurationComplete sent (gate marker).
pub const HANDOVER_DONE_LOG: &str = "rrc: reconfiguration with sync completed";
/// Log line (prefix) of a mobility registration update keeping the PDU sessions (gate marker).
pub const MOBILITY_UPDATE_LOG: &str = "rrc: RRCSetupComplete with Registration Request (mobility registration updating, Uplink data status";
/// Log line (prefix) of an active PDU session with its address (gate marker).
pub const PDU_SESSION_ACTIVE_LOG: &str = "nas: PDU session active, ";
/// Log line (prefix) of a SIB19 whose ephemeris describes another satellite than the previous one (satellite switch).
pub const NTN_SATELLITE_CHANGE_LOG: &str = "ntn: SIB19 of a new serving satellite";
/// Log line (prefix) of a cell treated as barred and excluded from cell selection for 300 s (TS 38.304 V19.3.0 5.3.1).
pub const CELL_EXCLUDED_LOG: &str = "rrc: SIB1: cell treated as barred";
/// Log line (prefix) of a Short Message systemInfoModification the UE acted on (TS 38.331 V19.4.0 5.2.2.2.2).
pub const SI_MODIFICATION_LOG: &str = "rrc: Short Message systemInfoModification";
/// Log line (prefix) of a SIB1 the UE (re)acquired in RRC_IDLE / RRC_INACTIVE.
pub const SI_ACQUIRED_LOG: &str = "rrc: SIB1 acquired";
/// Log line (prefix) of SIB1 ue-TimersAndConstants the UE applied.
pub const SIB1_UE_TIMERS_LOG: &str = "rrc: SIB1 ue-TimersAndConstants applied";
/// Access category of "MO data" (TS 24.501 V19.8.0 Table 4.5.2.2, rule 7).
pub const UAC_AC_MO_DATA: u8 = 7;
/// Log line (prefix) of an access attempt barred by unified access control (TS 38.331 V19.4.0 5.3.14).
pub const UAC_BARRED_LOG: &str = "rrc: UAC: access attempt barred";
/// Log line (prefix) of a barring alleviation (TS 38.331 V19.4.0 5.3.14.4).
pub const UAC_ALLEVIATED_LOG: &str = "rrc: UAC: barring alleviated";

fn e<E: core::fmt::Debug>(kind: fn(String) -> ModemError) -> impl Fn(E) -> ModemError {
    move |x| kind(format!("{x:?}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ModemPhase {
    Idle,
    /// Waiting for MIB and SIB1.
    CellSearch,
    /// Preamble / RAR stage of random access.
    RandomAccess,
    /// Msg3 sent: contention resolution and RRCSetup pending.
    RrcSetup,
    /// RRC connected, NAS registration in progress.
    Registering,
    AwaitingAsSecurity,
    AsSecure,
    SessionActive,
    /// Random access failed `MAX_RACH_PROCEDURES` times (or T300 expired).
    RachFailed,
    /// RRCRelease received: RRC_IDLE, bearers released.
    Released,
    /// RRCRelease with suspendConfig received: RRC_INACTIVE (TS 38.331 V19.4.0 5.3.8.3), UE Inactive AS context stored, SRB2 and
    /// the DRBs suspended; NAS stays 5GMM-CONNECTED with RRC inactive indication (TS 24.501 5.3.1.4).
    Inactive,
}

/// One data radio bearer of the UE and the PDU session it serves (TS 38.331 `DRB-ToAddMod` `cnAssociation`).
pub struct UeDrb {
    pub bearer: DrbBearer,
    pub lcid: u8,
    pub pdu_session: u8,
}

/// What the modem knows about one PDU session (docs/m2d.md 11.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: u8,
    pub state: crate::nas_proc::sm::PduState,
    /// PDU address IE value (type octet + address, TS 24.501 9.11.4.10); empty before the accept.
    pub address: Vec<u8>,
    pub dnn: Option<String>,
    /// A DRB serves the session.
    pub drb: bool,
    /// 5GSM cause of the last reject / release.
    pub cause: u8,
}

pub struct UeModem {
    pub ue: UeNas,
    srb: Srb1Bearer,
    /// DRBs by DRB identity (one per PDU session, docs/m2d.md 11.4).
    drbs: alloc::collections::BTreeMap<u8, UeDrb>,
    ul_tb_bytes: usize,
    session_type: PduSessionType,
    pub phase: ModemPhase,
    ul: VecDeque<Vec<u8>>,
    /// Uplink IP packets whose transport blocks are still queued in `ul` (not transmitted): (PSI, packet, number of `ul` blocks
    /// popped once its last block is out). At a reconfiguration with sync they are submitted again on the target (TS 38.323
    /// V19.1.0 5.1.2, UM DRB: SDUs not yet submitted to lower layers; the `ul` queue stands for the PDCP buffer of the item
    /// radio).
    ul_ip_pending: VecDeque<(u8, Vec<u8>, u64)>,
    /// Transport blocks taken from `ul` (popped or discarded) so far.
    ul_popped: u64,
    /// Uplink IP packets submitted again on the target after a reconfiguration with sync (telemetry, tests).
    pub ho_ul_resubmitted: u32,
    /// rach-ConfigCommon of the target cell from the handover command being executed (`begin_handover_access`).
    ho_rach: Option<crate::phy::Sib1RachConfigCommon>,
    /// L1 control items and Msg1/Msg3 (not DCCH TBs).
    ul_items: VecDeque<RadioItem>,
    /// Downlink IP packets with their PDU session ID.
    ip_in: VecDeque<(u8, Vec<u8>)>,
    pub log: Vec<String>,
    mcc: [u8; 3],
    mnc: Vec<u8>,
    mib: Option<Mib>,
    /// RRC_IDLE / RRC_INACTIVE system information (TS 38.331 V19.4.0 5.2.2): the stored SIB1 stays valid; it is (re)acquired
    /// from absolute frame `si_acquire_from` on: on entering RRC_IDLE / RRC_INACTIVE, and from the next BCCH modification
    /// boundary after a Short Message with systemInfoModification (5.2.2.2.2). `None` = stored SI valid, repetitions ignored.
    si_acquire_from: Option<u32>,
    si_was_idle: bool,
    /// BCCH modification period of the camped cell, frames (modificationPeriodCoeff x defaultPagingCycle of its SIB1).
    bcch_modification_frames: u32,
    /// pcch-Config of the camped cell's SIB1 (TS 38.304 V19.3.0 7.1): the UE monitors only its own paging frame.
    paging_params: Option<crate::idle::paging::PagingParams>,
    /// Short Messages (DCI 1_0 with P-RNTI) received since power on.
    pub short_messages: u32,
    /// The SIB1 ue-TimersAndConstants applied last (`None`: the lab choice).
    pub sib1_timers: Option<crate::rrc_proc::types::UeTimerConfig>,
    pub cell: Option<CellConfig>,
    ra: Option<RandomAccess>,
    now: u32,
    c_rnti: u16,
    rach_procedures: u8,
    /// NTN serving cell: UE-gNB round trip in radio slots (docs/ntn.md 16.4), 0 = terrestrial.
    ntn_rtt_slots: u32,
    /// The UE supports NR NTN access (`ntn-Parameters`, TS 38.306): it may camp on a cell whose MIB says `cellBarred` when
    /// SIB1 says `cellBarredNTN = notBarred` (TS 38.331 5.2.2.4.2, TS 38.304 5.3.1). The lab phone and router are.
    pub ntn_capable: bool,
    /// NR bands the UE supports (`supportedBandListNR` of its UE-NR-Capability; cell search camps only on a cell whose SIB1
    /// band list holds one, TS 38.331 5.2.2.4.2, [`sib1_access_bands`]): [`ue_bands`].
    supported_bands: Vec<u16>,
    /// NAS access type reported for an NTN serving cell (the satellite RAT class follows from the SIB19 ephemeris: GEO here).
    pub ntn_access: crate::nas_proc::ntn::AccessInfo,
    /// The cell found by the current cell search broadcast MIB `cellBarred`.
    mib_barred: bool,
    /// The serving cell is an NR NTN cell (SIB1 `cellBarredNTN = notBarred`).
    pub serving_ntn: bool,
    /// GNSS fix of the UE (latitude deg, longitude deg, altitude m), from the host (`set_gnss_fix`).
    gnss: Option<(f64, f64, f64)>,
    /// ECEF velocity of the terminal from its GNSS receiver (m/s); `None` = at rest (the fix carried no velocity).
    gnss_v: Option<[f64; 3]>,
    /// SIB19 of the serving NTN cell: satellite position/velocity (ECEF m, m/s) at the epoch, `ta-Common` (us), K_mac (ms).
    sib19: Option<([f64; 3], [f64; 3], f64, u16)>,
    /// The SIB19 ephemeris as orbital elements whose epoch (t = 0) is radio slot `.1` (epochTime, TS 38.331 5.2.2.4.21): the UE
    /// propagates it to the current time (TS 38.300 16.14.2.2; a LEO moves 7.6 km per second, docs/ntn.md 10 "LEO").
    sib19_el: Option<(sw_ntn_geo::orbit::Elements, u32)>,
    /// Slot of the last periodic NTN recomputation (TA, Doppler pre-compensation; at most 10 Hz, docs/ntn.md 7.1).
    ntn_recomputed_slot: u32,
    /// Centre frequency (Hz) of the serving cell's uplink carrier from SIB1 FrequencyInfoUL (FDD: absoluteFrequencyPointA,
    /// offsetToCarrier and carrierBandwidth of the first SCS-SpecificCarrier); `None` before SIB1 or without an UL point A.
    pub ul_carrier_hz: Option<f64>,
    /// Uplink frequency pre-compensation the UE applies on an NTN cell (Hz, TS 38.300 16.14.2.2): the opposite of the
    /// service-link Doppler of its uplink carrier, from the GNSS fix and the SIB19 ephemeris. `None` until all three are known.
    pub ntn_ul_precomp_hz: Option<f64>,
    /// ssb-PeriodicityServingCell of the serving cell's SIB1 in ms (20 until a SIB1 says otherwise): the RLM-RS period of the
    /// radio link monitoring (TS 38.133 8.1.2.2: T_Evaluate_out = max(200, 10 T_SSB) ms without DRX).
    pub ssb_period_ms: u32,
    /// T430 of the serving NTN cell (TS 38.331 5.2.2.4.21, 7.1): radio slot of its expiry = epoch + ntn-UlSyncValidityDuration.
    t430_expiry: Option<u32>,
    /// UL synchronisation lost at T430 expiry (5.2.2.6) until a new SIB19 is acquired: the MAC sends nothing (TS 38.321 5.2a).
    pub ul_sync_lost: bool,
    /// Set on T430 expiry so the lower-layer HARQ entity flushes all UL HARQ buffers (TS 38.321 §5.2a).
    pub harq_flush_pending: bool,
    /// Reconfiguration with sync in execution (TS 38.331 5.3.5.5.2, T304 running): (target PCI, new C-RNTI, CFRA resource).
    pub ho_target: Option<(u16, u16, Option<(u8, u8)>)>,
    /// UL-DCCH PDUs (the RRCReconfigurationComplete) held for the target cell until the random access there succeeds.
    ho_held_dcch: Vec<Vec<u8>>,
    /// Reconfigurations with sync executed (handover commands applied).
    pub handovers_started: u32,
    /// Reconfigurations with sync completed (random access on the target SpCell succeeded before T304 expiry).
    pub handovers_completed: u32,
    /// An NTN cell was selected (SIB1) but random access waits for a GNSS fix and SIB19 (TS 38.300 16.14.2.2).
    ntn_hold: bool,
    /// Unified access control (TS 38.331 V19.4.0 5.3.14): `uac-BarringInfo` of the serving cell's SIB1, T390 per access
    /// category, the access category whose attempt waits for barring alleviation (5.3.14.4) and the barred attempts so far.
    pub uac_info: Option<crate::idle::uac::UacInfo>,
    /// Cells treated as barred for 300 s (TS 38.304 V19.3.0 5.3.1: barred, or reserved for operator / other / future use for
    /// this UE), keyed by the NR cell identity (the item radio has one cell per carrier and no PCI in its items).
    pub cell_exclusions: crate::idle::sel::Exclusions,
    uac: crate::idle::uac::UacState,
    uac_wait: Option<u8>,
    pub uac_barred: u32,
    /// HARQ configuration applied from the last RRCReconfiguration (MAC: the item-level radio has no HARQ retransmission,
    /// the configuration is held and reported; docs/ntn.md 16.4).
    pub harq: Option<crate::rrc_proc::config::HarqConfig>,
    entropy: Option<Box<dyn FnMut() -> u32>>,
    /// RRC procedures (TS 38.331 clause 5): state machine, timers, configuration.
    pub rrc: RrcUe,
    /// Radio link monitoring: slot of the last downlink item from the serving cell, next indication slot.
    rlm_last_dl: u32,
    rlm_next: u32,
    /// L1 radio link monitoring on the SS-SINR of the serving cell's SS/PBCH block (`phy::rlm`, TS 38.213 clause 5),
    /// used once the PHY reports an SS-SINR with its BCCH-BCH items; `None` on a PHY that measures nothing.
    pub rlm: Option<crate::phy::rlm::RlmEvaluator>,
    /// Bandwidth part operation of the SpCell (TS 38.321 5.15.1) once RRC configured BWPs; `None` = the initial BWPs.
    pub bwp: Option<crate::mac::bwp::BwpEntity>,
    /// Initial BWPs of the serving cell from its SIB1 (BWP-Id 0 of a later dedicated configuration).
    pub initial_bwp: Option<crate::rrc_proc::config::InitialBwp>,
    /// BWP switches the MAC entity performed since power on (inactivity timer, random access).
    pub bwp_switches: u32,
    /// In-sync / out-of-sync indications L1 gave to RRC since power on.
    pub rlm_in_sync: u32,
    pub rlm_out_of_sync: u32,
    /// A radio link failure is being recovered (cell search, new RRC connection, registration).
    rlf: bool,
    /// Radio link failures detected since power on.
    pub rlf_count: u32,
    /// RRC re-establishment in progress (TS 38.331 5.3.7): T311 / T301 run, the AS context, SRB2 and the DRBs are kept.
    reest: bool,
    /// The RRCReestablishmentRequest (UL-CCCH, 48 bits) RRC built for Msg3.
    reest_ccch: Option<[u8; 6]>,
    /// Phase to return to when the re-establishment completes.
    reest_phase: ModemPhase,
    /// RRCReestablishment applied (SRB1 resumed on K_gNB*, 5.3.7.5); SRB2/DRBs wait for the first RRCReconfiguration.
    reest_srb1: bool,
    /// RRC re-establishments completed since power on.
    pub reestablishments: u32,
    /// The next RRC connection carries a mobility registration update (TS 24.501 5.5.1.3.2) that keeps the PDU sessions,
    /// with these PSIs in its Uplink data status IE (set by the RLF / release recovery of a registered UE).
    mobility_update: Option<Vec<u8>>,
    /// Mobility registration updates sent since power on (registration and PDU sessions kept across a cell change).
    pub mobility_updates: u32,
    /// Uplink user data is pending for these PDU sessions while the modem is in RRC_IDLE (5GMM-IDLE): the next RRC connection
    /// (establishmentCause mo-Data) carries a SERVICE REQUEST with service type "data" and this Uplink data status (TS 24.501
    /// V19.8.0 5.6.1.1 case d: user data pending in 5GMM-IDLE, 5.6.1.2.1). Cleared when the Service Accept / Reject arrives or the connection is released.
    service_pending: Option<Vec<u8>>,
    /// The SERVICE REQUEST of `service_pending` is out, the Service Accept not yet in.
    service_sent: bool,
    /// Uplink IP packets held while their PDU session has no DRB (the service request runs): (PSI, packet), oldest first, at
    /// most [`SERVICE_HOLD_MAX`]; sent on the session's DRB when the network sets it up.
    held_ul: VecDeque<(u8, Vec<u8>)>,
    /// Service requests sent since power on.
    pub service_requests: u32,
    /// An initial NAS message a 5GMM timer produced in RRC_IDLE (periodic registration at T3512 expiry, TS 24.501 5.3.7): the
    /// next RRC connection (mo-Signalling) carries it.
    idle_nas: Option<Vec<u8>>,
    /// RRC resume in progress (TS 38.331 5.3.13: RRCResumeRequest sent or about to be, T319 runs).
    resuming: bool,
    /// The RRCResumeRequest (UL-CCCH, 48 bits) RRC built for Msg3.
    resume_ccch: Option<[u8; 6]>,
    /// K_gNB* of the resume (from the stored nextHopChainingCount): SRB1 runs on it once its PDCP is re-established.
    resume_k: Option<[u8; 32]>,
    /// RRC resumes from RRC_INACTIVE completed since power on.
    pub resumes: u32,
    /// The pending SERVICE REQUEST (`service_pending`) answers a CN paging: service type "mobile terminated services",
    /// RRCSetupRequest establishmentCause mt-Access (TS 24.501 V19.8.0 5.6.2.2.1, Table 4.5.6.1).
    service_mt: bool,
    /// PCCH messages outside this UE's paging frame, not monitored (TS 38.304 7.1).
    pub pcch_outside_po: u64,
    /// PCCH Paging messages with this UE's identity acted on (CN paging -> service request, RAN paging -> resume) since power on.
    pub pagings_answered: u32,
    /// Uplink data status of the SERVICE REQUEST / mobility REGISTRATION REQUEST in flight.
    ul_requested: Vec<u8>,
    /// PSIs whose user plane the network accepted to re-establish (the accept's Uplink data status minus the PDU session
    /// reactivation result) and whose DRB has not come yet: uplink data for them is held for the DRB, no further service request.
    up_expected: Vec<u8>,
    /// SIB19 of the serving NTN cell carries `ta-Report` (TS 38.331 V19.4.0 SIB19 field description: TA reporting during random
    /// access for RRC connection establishment, resume and re-establishment).
    sib19_ta_report: bool,
    /// Timing Advance reporting of the MAC entity (TS 38.321 V19.4.0 5.4.8).
    pub tar: crate::mac::ta_report::TaReporting,
    /// Timing Advance Report MAC CEs transmitted since power on (Msg3 or a DCCH transport block).
    pub tar_sent: u32,
    /// Rel-18/19 L1/L2-Triggered Mobility (LTM) state machine (active when configured by RRC).
    pub ltm: Option<crate::ltm::LtmState>,
    /// Rel-18/19 Network Energy Saving Cell DTX/DRX state (active when configured by SIB1/RRC).
    pub cell_dtx: Option<crate::nes::CellDtxDrxConfig>,
    /// Rel-19 Low-Power Wake-Up Signal (LP-WUS) monitor frame.
    pub lp_wus: Option<crate::lp_wus::LpWusFrame>,
    /// Rel-19 XR Non-Integer DRX (60/90/120 fps) controller.
    pub xr_drx: Option<crate::xr_rel19::NonIntegerDrx>,
    /// Rel-19 AI/ML Air-Interface Lifecycle Management (LCM) controller.
    pub aiml: Option<crate::aiml_lcm::AimlLcm>,
    /// Rel-19 Ambient IoT (A-IoT) tag/reader state (TS 38.300 Rel-19).
    pub aiot: Option<crate::aiot::AiotDevice>,
    /// Rel-19 UAS/UAV aerial height-event measurement controller (H1/H2, TS 38.331).
    pub uas: Option<crate::uas::AerialMeasController>,
    /// Number of slots where Rel-18/19 features executed inside `UeModem::tick`.
    pub rel19_ticks: u64,
}

/// The lab modules' NR bands (DESIGN, docs/ntn.md 4.1): the terrestrial lab band n48 and, for an NTN-capable UE, every NTN
/// satellite band of TS 38.101-5 V20.1.0 (`sw_ntn_geo::band::BAND_NUMBERS`: FR1-NTN L/S/Ku and FR2-NTN Ka/Ku; the sim's modem
/// is a multi-band NTN modem, the Ka/Ku service links assume a VSAT antenna).
pub fn ue_bands(ntn: bool) -> Vec<u16> {
    let mut b = vec![48u16];
    if ntn {
        b.extend_from_slice(&sw_ntn_geo::band::BAND_NUMBERS);
    }
    b
}

/// The initial DL / UL BWPs of a SIB1 (ServingCellConfigCommonSIB: initialDownlinkBWP / initialUplinkBWP
/// genericParameters, TS 38.213 clause 12) and whether the cell is TDD (tdd-UL-DL-ConfigurationCommon present).
pub fn sib1_initial_bwps(tb: &[u8]) -> Option<crate::rrc_proc::config::InitialBwp> {
    use crate::mac::bwp::{location_and_bandwidth, Bwp};
    use crate::phy::{decode_bcch_dl_sch_sib1, decode_sib1_bwp_downlink_common, decode_sib1_bwp_uplink_common, decode_sib1_downlink_config_common, decode_sib1_uplink_config_common, Sib1SetupReleaseIe, Sib1SubcarrierSpacing, UperBitString};
    let sib1 = decode_bcch_dl_sch_sib1(&UperBitString { bytes: tb.to_vec(), bit_len: tb.len() * 8 }).ok()?;
    let s = sib1.serving_cell_config_common?;
    let mu = |scs: Sib1SubcarrierSpacing| match scs {
        Sib1SubcarrierSpacing::Khz15 => Some(0u8),
        Sib1SubcarrierSpacing::Khz30 => Some(1),
        Sib1SubcarrierSpacing::Khz60 => Some(2),
        Sib1SubcarrierSpacing::Khz120 => Some(3),
        _ => None,
    };
    let d = decode_sib1_bwp_downlink_common(&decode_sib1_downlink_config_common(&s.downlink_config_common).ok()?.initial_downlink_bwp).ok()?;
    let u = decode_sib1_bwp_uplink_common(&decode_sib1_uplink_config_common(s.uplink_config_common.as_ref()?).ok()?.initial_uplink_bwp).ok()?;
    let bwp = |g: &crate::phy::Sib1GenericBwp, prach: bool| -> Option<Bwp> {
        let (start_rb, size_rb) = location_and_bandwidth(u32::from(g.location_and_bandwidth))?;
        Some(Bwp { id: 0, start_rb, size_rb, mu: mu(g.subcarrier_spacing)?, prach })
    };
    Some(crate::rrc_proc::config::InitialBwp {
        dl: bwp(&d.generic_parameters, false)?,
        ul: bwp(&u.generic_parameters, matches!(u.rach_config_common, Some(Sib1SetupReleaseIe::Setup(_))))?,
        unpaired: s.tdd_ul_dl_configuration_common.is_some(),
    })
}

/// SS/PBCH periodicity a UE may assume for initial cell selection before it has a SIB1 (TS 38.213 V19.5.0 4.1): half frames
/// with SS/PBCH blocks every 2 frames (20 ms); for NTN additionally every 16 frames (160 ms). The dwell a cell search needs on
/// one frequency before it may conclude there is no cell.
pub const fn initial_search_ssb_period_ms(ntn: bool) -> u32 {
    if ntn { 160 } else { 20 }
}

/// ssb-PeriodicityServingCell (ms) of a SIB1's ServingCellConfigCommonSIB.
pub fn sib1_ssb_period_ms(tb: &[u8]) -> Option<u32> {
    use crate::phy::{decode_bcch_dl_sch_sib1, Sib1SsbPeriodicity as P, UperBitString};
    let sib1 = decode_bcch_dl_sch_sib1(&UperBitString { bytes: tb.to_vec(), bit_len: tb.len() * 8 }).ok()?;
    Some(match sib1.serving_cell_config_common?.ssb_periodicity {
        P::Ms5 => 5,
        P::Ms10 => 10,
        P::Ms20 => 20,
        P::Ms40 => 40,
        P::Ms80 => 80,
        P::Ms160 => 160,
    })
}

/// Centre frequency (Hz) of a SIB1's uplink carrier (FrequencyInfoUL-SIB: absoluteFrequencyPointA (NR-ARFCN, TS 38.104
/// 5.4.2.1), the first SCS-SpecificCarrier's offsetToCarrier and carrierBandwidth in PRBs of its SCS). `None` when the SIB1
/// has no uplink point A (absoluteFrequencyPointA is optional in FrequencyInfoUL-SIB).
pub fn sib1_ul_carrier_hz(tb: &[u8]) -> Option<f64> {
    use crate::phy::{decode_bcch_dl_sch_sib1, decode_sib1_frequency_info_ul, decode_sib1_uplink_config_common, Sib1SubcarrierSpacing, UperBitString};
    let sib1 = decode_bcch_dl_sch_sib1(&UperBitString { bytes: tb.to_vec(), bit_len: tb.len() * 8 }).ok()?;
    let s = sib1.serving_cell_config_common?;
    let f = decode_sib1_frequency_info_ul(&decode_sib1_uplink_config_common(s.uplink_config_common.as_ref()?).ok()?.frequency_info_ul).ok()?;
    let point_a_khz = sw_ntn_geo::band::arfcn_to_khz(f.absolute_frequency_point_a?)?;
    let c = f.scs_specific_carriers.first()?;
    let scs_khz = match c.subcarrier_spacing {
        Sib1SubcarrierSpacing::Khz15 => 15.0,
        Sib1SubcarrierSpacing::Khz30 => 30.0,
        Sib1SubcarrierSpacing::Khz60 => 60.0,
        Sib1SubcarrierSpacing::Khz120 => 120.0,
        _ => return None,
    };
    let prb_khz = 12.0 * scs_khz;
    Some((f64::from(point_a_khz) + prb_khz * (f64::from(c.offset_to_carrier) + f64::from(c.carrier_bandwidth_prbs) / 2.0)) * 1e3)
}

/// `frequencyBandList` of a SIB1's `FrequencyInfoDL-SIB` (TS 38.331 6.3.2).
pub fn sib1_dl_bands(tb: &[u8]) -> Option<Vec<u16>> {
    use crate::phy::{decode_bcch_dl_sch_sib1, decode_sib1_downlink_config_common, decode_sib1_frequency_info_dl, UperBitString};
    let sib1 = decode_bcch_dl_sch_sib1(&UperBitString { bytes: tb.to_vec(), bit_len: tb.len() * 8 }).ok()?;
    let dl = decode_sib1_downlink_config_common(&sib1.serving_cell_config_common?.downlink_config_common).ok()?;
    Some(decode_sib1_frequency_info_dl(&dl.frequency_info_dl).ok()?.frequency_bands)
}

/// The band list TS 38.331 V19.4.0 5.2.2.4.2 checks on SIB1 reception: `frequencyBandList` for downlink for TDD, for uplink
/// (`FrequencyInfoUL-SIB`) for FDD (a SIB1 without `tdd-UL-DL-ConfigurationCommon`, the NTN carriers); DL list as fallback.
pub fn sib1_access_bands(tb: &[u8]) -> Option<Vec<u16>> {
    use crate::phy::{decode_bcch_dl_sch_sib1, decode_sib1_frequency_info_ul, decode_sib1_uplink_config_common, UperBitString};
    let sib1 = decode_bcch_dl_sch_sib1(&UperBitString { bytes: tb.to_vec(), bit_len: tb.len() * 8 }).ok()?;
    let s = sib1.serving_cell_config_common?;
    if s.tdd_ul_dl_configuration_common.is_none() {
        if let Some(b) = s
            .uplink_config_common
            .as_ref()
            .and_then(|u| decode_sib1_uplink_config_common(u).ok())
            .and_then(|u| decode_sib1_frequency_info_ul(&u.frequency_info_ul).ok())
            .and_then(|f| f.frequency_bands)
        {
            return Some(b);
        }
    }
    sib1_dl_bands(tb)
}

/// Radio slot of the SIB19 epoch (TS 38.331 NTN-Config `epochTime`): `epoch` = (SFN, subframe) refers to the current or the
/// next upcoming frame with that SFN after the one the SIB19 was received in; absent = the end of the SI window of the SIB19
/// (deviation: the item radio has no SI window, the reception slot is used). Sim timing convention: SFN 0 starts at radio
/// slot 0, 30 kHz numerology (`SLOTS_PER_MS` slots per subframe, 10 subframes per frame, 1024 frames).
fn t430_epoch_slot(rx_slot: u32, epoch: Option<(u16, u8)>) -> u32 {
    let Some((sfn, subframe)) = epoch else { return rx_slot };
    let per_frame = 10 * crate::ue_rach::SLOTS_PER_MS;
    let frame = rx_slot / per_frame;
    let ahead = (u32::from(sfn) + 1024 - frame % 1024) % 1024;
    (frame + ahead) * per_frame + u32::from(subframe) * crate::ue_rach::SLOTS_PER_MS
}

#[cfg(test)]
#[test]
fn t430_epoch_is_the_current_or_next_frame_with_the_sfn() {
    // frame 5 = slots 100..119 (20 slots per frame at 30 kHz)
    assert_eq!(t430_epoch_slot(100, None), 100, "absent: the reception slot (SI window end not modelled)");
    assert_eq!(t430_epoch_slot(100, Some((5, 3))), 106, "current frame, subframe 3");
    assert_eq!(t430_epoch_slot(100, Some((6, 0))), 120, "next frame");
    assert_eq!(t430_epoch_slot(100, Some((4, 0))), (1024 + 4) * 20, "SFN 4 has passed: the next frame with SFN 4");
    assert_eq!(t430_epoch_slot(20 * 1023 + 5, Some((0, 1))), 20 * 1024 + 2, "across the SFN wrap");
}

fn rrc_keys(k_gnb: &[u8; 32], ciphering: u8) -> PdcpSecurity {
    rrc_keys_for(k_gnb, ciphering, 2)
}

/// SRB keys for the AS algorithms of the SecurityModeCommand (TS 33.501 V19.7.0 Annex A.8: the algorithm identity is a KDF
/// input).
fn rrc_keys_for(k_gnb: &[u8; 32], ciphering: u8, integrity: u8) -> PdcpSecurity {
    PdcpSecurity {
        ciphering,
        integrity,
        k_enc: k_as(k_gnb, AsKeyType::RrcEncryption, ciphering),
        k_int: k_as(k_gnb, AsKeyType::RrcIntegrity, integrity),
        rb_identity: 1,
    }
}

/// PDU session profile of a module (docs/core-network.md 15.5): what the modem asks the network for. The firmware reads it
/// from the eSIM (lab EF `6FF0`, TLV coded, [`SessionProfile::decode`]); without one the modem keeps the
/// handheld defaults (DNN "internet", S-NSSAI SST 1, the session type given to [`UeModem::new`], no always-on).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionProfile {
    pub dnn: String,
    /// S-NSSAI of the PDU session (TS 24.501 9.11.2.8).
    pub snssai: crate::nas_ie::Snssai,
    pub session_type: PduSessionType,
    /// SSC mode IE value (9.11.4.16), `None` = not requested.
    pub ssc_mode: Option<u8>,
    /// Always-on PDU session requested (9.11.4.4).
    pub always_on: bool,
    /// Requested NSSAI of the Registration Request (9.11.3.37); empty = the PDU session's S-NSSAI.
    pub requested_nssai: Vec<crate::nas_ie::Snssai>,
}

impl SessionProfile {
    pub const TAG_DNN: u8 = 1;
    pub const TAG_SNSSAI: u8 = 2;
    pub const TAG_SESSION_TYPE: u8 = 3;
    pub const TAG_SSC_MODE: u8 = 4;
    pub const TAG_ALWAYS_ON: u8 = 5;
    pub const TAG_REQUESTED_SNSSAI: u8 = 6;

    /// TLV coding of the lab EF (tag, length, value; one-octet lengths).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        let mut put = |t: u8, b: &[u8]| {
            v.push(t);
            v.push(b.len() as u8);
            v.extend_from_slice(b);
        };
        put(Self::TAG_DNN, self.dnn.as_bytes());
        if let Ok(s) = self.snssai.encode() {
            put(Self::TAG_SNSSAI, &s);
        }
        put(Self::TAG_SESSION_TYPE, &[self.session_type as u8]);
        if let Some(m) = self.ssc_mode {
            put(Self::TAG_SSC_MODE, &[m]);
        }
        if self.always_on {
            put(Self::TAG_ALWAYS_ON, &[1]);
        }
        for r in &self.requested_nssai {
            if let Ok(s) = r.encode() {
                put(Self::TAG_REQUESTED_SNSSAI, &s);
            }
        }
        v
    }

    /// Parse the EF body; trailing `FF` padding is ignored. `None` if the DNN or a length is malformed.
    pub fn decode(mut b: &[u8]) -> Option<SessionProfile> {
        let mut p = SessionProfile {
            dnn: String::new(),
            snssai: crate::nas_ie::Snssai::new(1, None),
            session_type: PduSessionType::Ipv6,
            ssc_mode: None,
            always_on: false,
            requested_nssai: Vec::new(),
        };
        while b.len() >= 2 && b[0] != 0xFF {
            let (t, l) = (b[0], b[1] as usize);
            let v = b.get(2..2 + l)?;
            match t {
                Self::TAG_DNN => p.dnn = String::from(core::str::from_utf8(v).ok()?),
                Self::TAG_SNSSAI => p.snssai = crate::nas_ie::Snssai::decode(v).ok()?,
                Self::TAG_SESSION_TYPE => p.session_type = crate::nas_proc::sm::pdu_session_type_from(*v.first()?)?,
                Self::TAG_SSC_MODE => p.ssc_mode = v.first().copied(),
                Self::TAG_ALWAYS_ON => p.always_on = v.first() == Some(&1),
                Self::TAG_REQUESTED_SNSSAI => p.requested_nssai.push(crate::nas_ie::Snssai::decode(v).ok()?),
                _ => {}
            }
            b = &b[2 + l..];
        }
        (!p.dnn.is_empty()).then_some(p)
    }
}

impl UeModem {
    pub fn new(identity: InitialRegistrationIdentity, usim: impl UsimPort + 'static, ul_tb_bytes: usize, session_type: PduSessionType) -> Self {
        UeModem {
            mcc: identity.mcc,
            mnc: identity.mnc.clone(),
            ue: UeNas::new(identity, usim),
            srb: Srb1Bearer::new(true, ul_tb_bytes),
            drbs: alloc::collections::BTreeMap::new(),
            ul_tb_bytes,
            session_type,
            phase: ModemPhase::Idle,
            ul: VecDeque::new(),
            ul_ip_pending: VecDeque::new(),
            ul_popped: 0,
            ho_ul_resubmitted: 0,
            ho_rach: None,
            ul_items: VecDeque::new(),
            ip_in: VecDeque::new(),
            log: Vec::new(),
            mib: None,
            si_acquire_from: None,
            si_was_idle: false,
            bcch_modification_frames: 128,
            paging_params: None,
            short_messages: 0,
            sib1_timers: None,
            cell: None,
            ra: None,
            now: 0,
            c_rnti: 0,
            rach_procedures: 0,
            ntn_rtt_slots: 0,
            ntn_capable: true,
            supported_bands: ue_bands(true),
            ntn_access: crate::nas_proc::ntn::AccessInfo::NR_GEO,
            mib_barred: false,
            serving_ntn: false,
            ul_carrier_hz: None,
            ntn_ul_precomp_hz: None,
            ssb_period_ms: 20,
            gnss: None,
            gnss_v: None,
            sib19: None,
            sib19_el: None,
            ntn_recomputed_slot: 0,
            t430_expiry: None,
            ul_sync_lost: false,
            harq_flush_pending: false,
            uac_info: None,
            cell_exclusions: Default::default(),
            uac: Default::default(),
            uac_wait: None,
            uac_barred: 0,
            ho_target: None,
            ho_held_dcch: Vec::new(),
            handovers_completed: 0,
            handovers_started: 0,
            sib19_ta_report: false,
            tar: Default::default(),
            tar_sent: 0,
            ntn_hold: false,
            harq: None,
            entropy: None,
            // one `DrbBearer` per DRB, one DRB per PDU session (PSI 1..=15, docs/m2d.md 11.4)
            rrc: RrcUe::new(UeCapability { bands_nr: ue_bands(true), ..UeCapability::lab_handheld() }, BearerProfile { max_drbs: 15, ..BearerProfile::drb_bearer_v1() }, UeTimerConfig::lab()),
            rlm_last_dl: 0,
            rlm_next: 0,
            rlm: None,
            bwp: None,
            initial_bwp: None,
            bwp_switches: 0,
            rlm_in_sync: 0,
            rlm_out_of_sync: 0,
            rlf: false,
            rlf_count: 0,
            reest: false,
            reest_ccch: None,
            reest_phase: ModemPhase::Idle,
            reest_srb1: false,
            reestablishments: 0,
            mobility_update: None,
            mobility_updates: 0,
            service_pending: None,
            service_sent: false,
            held_ul: VecDeque::new(),
            service_requests: 0,
            idle_nas: None,
            resuming: false,
            resume_ccch: None,
            resume_k: None,
            resumes: 0,
            service_mt: false,
            pagings_answered: 0,
            pcch_outside_po: 0,
            ul_requested: Vec::new(),
            up_expected: Vec::new(),
            ltm: None,
            cell_dtx: None,
            lp_wus: None,
            xr_drx: None,
            aiml: None,
            aiot: None,
            uas: None,
            rel19_ticks: 0,
        }
    }

    /// Enable SUCI concealment (ECIES Profile A / Profile B or hybrid PQC Profile C, TS 33.501 Annex C)
    /// on this modem's 5GMM registration requests.
    pub fn with_suci(mut self, suci: crate::nas_proc::ue_mm::SuciConfig) -> Self {
        self.ue.mm().cfg.suci = Some(suci);
        self
    }

    /// Update SUCI concealment configuration at runtime (e.g. after reading EF_SUCI_Calc_Info from eSIM).
    pub fn set_suci(&mut self, suci: crate::nas_proc::ue_mm::SuciConfig) {
        self.ue.mm().cfg.suci = Some(suci);
    }

    /// Enable the full 3GPP Release 19 UE runtime profile in one call: LTM, Cell DTX/DRX,
    /// XR Non-Integer DRX (`xr_fps` = 60/90/120), AI/ML Air-Interface LCM, and optional ECIES/PQC SUCI.
    pub fn enable_rel19_profile(&mut self, xr_fps: u64, suci: Option<crate::nas_proc::ue_mm::SuciConfig>) {
        if let Some(s) = suci {
            self.set_suci(s);
        }
        self.ltm = Some(crate::ltm::LtmState::new(1));
        self.cell_dtx = Some(crate::nes::CellDtxDrxConfig { periodicity_slots: 40, on_duration_slots: 10, start_offset_slots: 0 });
        self.xr_drx = Some(crate::xr_rel19::NonIntegerDrx::for_fps(xr_fps, 2_000));
        let mut lcm = crate::aiml_lcm::AimlLcm::default();
        lcm.register(1, crate::aiml_lcm::AimlFunctionality::BeamPrediction, 850);
        lcm.activate(1);
        self.aiml = Some(lcm);
        self.aiot = Some(crate::aiot::AiotDevice::new(1, crate::aiot::AiotDeviceClass::DeviceB, vec![0x53, 0x57]));
        self.uas = Some(crate::uas::AerialMeasController::new(100.0, 50.0, 5.0));
    }

    /// Concise live Rel-19 telemetry summary for UE/companion diagnostics.
    pub fn rel19_summary(&self) -> String {
        format!(
            "rel19: ltm={} nes={} xr_drx={} aiml={} aiot={} uas={} suci={} ticks={}",
            self.ltm.is_some(),
            self.cell_dtx.is_some(),
            self.xr_drx.is_some(),
            self.aiml.is_some(),
            self.aiot.is_some(),
            self.uas.is_some(),
            self.ue.mm_ref().cfg.suci.is_some(),
            self.rel19_ticks,
        )
    }

    /// The NR bands this UE supports (UE capability and cell-search filter). Only before the first connection: the RRC
    /// state machine is rebuilt with the new capability.
    pub fn set_supported_bands(&mut self, bands: Vec<u16>) {
        self.rrc = RrcUe::new(UeCapability { bands_nr: bands.clone(), ..UeCapability::lab_handheld() }, BearerProfile { max_drbs: 15, ..BearerProfile::drb_bearer_v1() }, UeTimerConfig::lab());
        self.supported_bands = bands;
    }

    pub fn supported_bands(&self) -> &[u16] {
        &self.supported_bands
    }

    /// RRC connected with the serving cell (the phases radio link monitoring runs in).
    fn rrc_connected(&self) -> bool {
        matches!(self.phase, ModemPhase::Registering | ModemPhase::AwaitingAsSecurity | ModemPhase::AsSecure | ModemPhase::SessionActive)
    }

    /// USIM presence (docs/sim-control.md 7.2: the eUICC VM switched off = the card is removed). Removal: the UE
    /// de-registers when it can (TS 24.501 5.5.2.2.1, normal de-registration on SRB1 while RRC connected), releases its
    /// PDU sessions and bearers locally and stays in `Idle` without a cell; insertion: cell search and an initial
    /// registration as after power on (the IMSI is the one read at boot: a different card needs a modem restart, TBD).
    pub fn set_usim_present(&mut self, present: bool) -> Result<(), ModemError> {
        let now_ms = self.now_ms();
        if !present {
            if self.phase == ModemPhase::Idle {
                return Ok(());
            }
            let pdus = self.ue.mm().deregister(now_ms, false);
            if self.rrc_connected() {
                for nas in pdus {
                    self.send_rrc(&UlDcch::UlInformationTransfer { nas })?;
                }
            }
            // the queued De-registration Request still leaves on SRB1 (c_rnti and the bearer are kept until the insertion)
            self.drbs.clear();
            self.ue.mm().sm.release_all_local();
            self.ra = None;
            self.phase = ModemPhase::Idle;
            self.log.push("usim: card removed: de-registration sent, modem idle (no cell search until a card is inserted)".into());
        } else if self.phase == ModemPhase::Idle && self.entropy.is_some() {
            self.log.push("usim: card inserted: RRC_IDLE, cell search and registration".into());
            // through RRC_IDLE (5.3.11) so the next RRCSetupRequest starts from a clean RRC entity; recover_after_rlf runs
            // on its cell selection action
            self.rlf = true;
            let acts = self.rrc.go_idle(now_ms, crate::rrc_proc::types::ReleaseCause::Other, None, None, true);
            self.apply_rrc_actions(acts)?;
        }
        Ok(())
    }

    /// Recovery from a radio link failure without a successful re-establishment, or from an RRCRelease with redirect (TS
    /// 38.331 5.3.10.3 -> 5.3.7.8 -> 5.3.11, 5.3.8.3): RRC_IDLE is entered, the modem searches a cell again (MIB, SIB1) and
    /// sets up a new RRC connection. A UE registered with a NAS security context and a 5G-GUTI keeps its registration and
    /// its PDU sessions and sends a mobility registration update (TS 24.501 V19.8.0 5.5.1.3.2 case f after the RRC connection
    /// failure; case a when the new cell's TAI is outside the TAI list) whose Uplink data status IE lists the PDU sessions
    /// whose user plane was active (a DRB) before; after a release (no DRB left) every active PDU session is listed
    /// (deviation, recorded in docs/m2d.md 7.1.4: the modem treats its sessions as having pending uplink data instead of
    /// tracking the host's queue or always-on acceptance). Otherwise (e.g. the USIM was re-inserted) the PDU sessions are
    /// released locally and an initial registration follows, then the default PDU session as at power on.
    fn recover_after_rlf(&mut self) {
        let up_before: Vec<u8> = self.drbs.values().map(|d| d.pdu_session).collect();
        self.up_expected.clear();
        self.ul_requested.clear();
        self.rlf = false;
        self.mib = None;
        self.cell = None;
        self.ra = None;
        self.rach_procedures = 0;
        self.c_rnti = 0;
        self.drbs.clear();
        self.srb = Srb1Bearer::new(true, self.ul_tb_bytes);
        self.ul_discard();
        self.ul_items.clear();
        let now_ms = self.now_ms();
        let mm = self.ue.mm();
        let _ = mm.lower_layer_failure(now_ms);
        if mm.is_registered() && mm.sec.is_some() && mm.guti.is_some() {
            let active: Vec<u8> = mm.sm.sessions.values().filter(|s| s.state == crate::nas_proc::sm::PduState::Active).map(|s| s.id).collect();
            let mut ul: Vec<u8> = if up_before.is_empty() { active } else { up_before.into_iter().filter(|p| active.contains(p)).collect() };
            ul.sort_unstable();
            ul.dedup();
            self.log.push(format!("rrc: RRC connection lost: cell search (MIB, SIB1), then a mobility registration update keeping the registration and the PDU sessions (Uplink data status {ul:?})"));
            self.mobility_update = Some(ul);
            self.phase = ModemPhase::CellSearch;
            return;
        }
        self.mobility_update = None;
        mm.sm.release_all_local();
        // the initial registration runs authentication and NAS security mode afresh (the old K_gNB is gone with the cell)
        mm.sec = None;
        mm.guti = None; // identified by SUCI; the 5G-GUTI of the Registration Accept marks the end of the registration
        self.ue.guti = None;
        self.phase = ModemPhase::CellSearch;
        self.log.push("rrc: radio link failure recovery: cell search (MIB, SIB1), then a new RRC connection and an initial registration".into());
    }

    /// NAS after a fallback indication or a failed resume of a UE in 5GMM-CONNECTED mode with RRC inactive indication (TS 24.501
    /// V19.8.0 5.3.1.4), once the NAS signalling connection is gone (5GMM-IDLE: `recover_after_rlf` or `rrc_connection_released`):
    /// with pending uplink user data the next RRC connection carries a SERVICE REQUEST (service type "data", 5.6.1.1 cases i/j for
    /// the resume failure) whose Uplink data status lists `up_before` (user-plane resources active before) and the sessions of
    /// the held packets; without, a registration update for mobility with `up_before` as its Uplink data status (case f of
    /// 5.5.1.3.2). A UE that is no longer registered drops its held packets (initial registration follows).
    fn nas_after_resume_failure(&mut self, up_before: Vec<u8>) {
        let mm = self.ue.mm_ref();
        let registered = mm.is_registered() && mm.sec.is_some() && mm.guti.is_some();
        let active: Vec<u8> = mm.sm.sessions.values().filter(|s| s.state == crate::nas_proc::sm::PduState::Active).map(|s| s.id).collect();
        if !registered {
            self.held_ul.clear();
            return;
        }
        let mut ul: Vec<u8> = up_before.into_iter().filter(|p| active.contains(p)).collect();
        if self.held_ul.is_empty() {
            ul.sort_unstable();
            ul.dedup();
            self.mobility_update = Some(ul);
            return;
        }
        ul.extend(self.held_ul.iter().map(|(p, _)| *p).filter(|p| active.contains(p)));
        ul.sort_unstable();
        ul.dedup();
        self.log.push(format!("nas: 5GMM-IDLE with pending uplink user data ({} packet(s)): service request, Uplink data status {ul:?}", self.held_ul.len()));
        self.mobility_update = None;
        self.service_pending = Some(ul);
        self.service_sent = false;
        self.service_mt = false;
    }

    /// The first RRCReconfiguration after the re-establishment was applied and its RRCReconfigurationComplete submitted
    /// (TS 38.331 5.3.5.3): resume the suspended DRBs, whose PDCP/RLC that message re-established (`reestablishPDCP`,
    /// 5.3.5.6.5; `DrbPdcpReestablish` above). SRB1 was resumed at the RRCReestablishment (5.3.7.5). The NAS registration
    /// and the PDU sessions are untouched.
    fn finish_reestablishment(&mut self) {
        self.reest = false;
        self.reest_ccch = None;
        self.rlf = false;
        self.reestablishments += 1;
        self.phase = if matches!(self.reest_phase, ModemPhase::SessionActive | ModemPhase::AsSecure) { self.reest_phase } else { ModemPhase::AsSecure };
        self.log.push(format!(
            "{REESTABLISHMENT_COMPLETE_LOG} (C-RNTI {:#06x}): SRB1 on K_gNB*, {} DRB(s) resumed by the RRCReconfiguration with reestablishPDCP, PDU sessions kept",
            self.c_rnti,
            self.drbs.len()
        ));
    }

    /// RRCReestablishment applied (TS 38.331 5.3.7.5: K_gNB* from its nextHopChainingCount, SRB1 integrity and ciphering
    /// resumed, RRCReestablishmentComplete submitted): the serving cell context follows the new C-RNTI (shortMAC-I input of a
    /// later re-establishment); SRB2 and the DRBs stay suspended until the first RRCReconfiguration (5.3.5.3).
    fn srb1_reestablished(&mut self) {
        self.reest_srb1 = true;
        let cell_identity = self.cell.as_ref().map_or(0, |c| c.cell_identity);
        self.rrc.set_cell_context(ConnContext { c_rnti: self.c_rnti, pci: 0, cell_identity, arfcn_dl: 0 });
        self.log.push(format!("rrc: RRCReestablishment (NCC {}): SRB1 resumed on K_gNB*, DRBs suspended until the RRCReconfiguration", self.rrc.security().map_or(0, |s| s.ncc)));
    }

    /// Apply a module session profile (before `start`): Requested NSSAI, DNN, S-NSSAI, session type, SSC mode, always-on.
    pub fn set_session_profile(&mut self, p: &SessionProfile) {
        self.session_type = p.session_type;
        let mm = self.ue.mm();
        let cfg = mm.config_mut();
        cfg.dnn = p.dnn.clone();
        cfg.pdu_snssai = p.snssai.clone();
        cfg.requested_nssai = if p.requested_nssai.is_empty() { vec![p.snssai.clone()] } else { p.requested_nssai.clone() };
        mm.sm.ssc_mode = p.ssc_mode;
        mm.sm.always_on_request = p.always_on;
    }

    /// Entropy source for the random preamble index, the random 39-bit
    /// ue-Identity (TS 38.331 5.3.3.3) and the backoff draw. Must be set
    /// before `start`; there is deliberately no built-in constant.
    pub fn set_entropy(&mut self, f: impl FnMut() -> u32 + 'static) {
        self.entropy = Some(Box::new(f));
    }

    /// SRB keys for K_gNB `k` with the AS algorithms of the SecurityModeCommand in use (NEA2 / NIA2 before one).
    fn srb_keys(&self, k: &[u8; 32]) -> PdcpSecurity {
        let (c, i) = self.rrc.security().map_or((2, 2), |s| (s.ciphering, s.integrity));
        rrc_keys_for(k, c, i)
    }

    fn send_rrc(&mut self, m: &UlDcch) -> Result<(), ModemError> {
        let rrc = encode_ul_dcch(m).map_err(e(ModemError::Rrc))?;
        let tbs = self.srb.send(&rrc.bytes).map_err(e(ModemError::Bearer))?;
        self.ul.extend(tbs);
        Ok(())
    }

    /// L1 slots are 0.5 ms (30 kHz SCS): the RRC timers run in milliseconds.
    fn now_ms(&self) -> u64 {
        u64::from(self.now) / 2
    }

    fn send_rrc_bytes(&mut self, rrc: &[u8]) -> Result<(), ModemError> {
        let tbs = self.srb.send(rrc).map_err(e(ModemError::Bearer))?;
        self.ul.extend(tbs);
        Ok(())
    }

    /// Phase and log line once both the NAS session and the DRB exist.
    fn update_session_phase(&mut self) {
        if self.ue.state == UeState::SessionActive && self.drb_of(1).is_some() && self.phase != ModemPhase::SessionActive {
            self.phase = ModemPhase::SessionActive;
            let addr = match (self.ue.address, self.ue.ipv6_iid) {
                (Some(a), _) => format!("{a}"),
                (None, Some(iid)) => format!("IPv6 interface id {:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}", iid[0], iid[1], iid[2], iid[3], iid[4], iid[5], iid[6], iid[7]),
                _ => "unknown".into(),
            };
            self.log.push(format!("{PDU_SESSION_ACTIVE_LOG}{addr}"));
        }
    }

    /// One downlink NAS PDU for the UE NAS entity (DLInformationTransfer or
    /// the dedicatedNAS-MessageList of an RRCReconfiguration).
    fn nas_downlink(&mut self, nas: &[u8]) -> Result<(), ModemError> {
        let reply = self.ue.downlink(nas).map_err(e(ModemError::Nas))?;
        if let Some(up) = reply {
            self.send_rrc(&UlDcch::UlInformationTransfer { nas: up })?;
        }
        let mm_state = self.ue.mm_ref().state;
        if self.service_sent && mm_state != crate::nas_proc::ue_mm::MmState::ServiceRequestInitiated {
            // the SERVICE REQUEST is answered (TS 24.501 5.6.1.4.1 / 5.6.1.5)
            self.service_sent = false;
            self.service_mt = false;
            let ul = self.service_pending.take().unwrap_or_default();
            if matches!(mm_state, crate::nas_proc::ue_mm::MmState::Registered(_)) {
                let failed = self.ue.mm_ref().reactivation_failed.clone();
                let kept: Vec<u8> = self.sessions().into_iter().filter(|s| s.state == crate::nas_proc::sm::PduState::Active).map(|s| s.id).collect();
                self.log.push(format!("nas: Service Accept: PDU sessions {kept:?} active, user plane of {ul:?} not re-established for {failed:?}"));
                // packets of a session the network released or could not re-activate are dropped
                self.held_ul.retain(|(p, _)| kept.contains(p) && !failed.contains(p));
            } else {
                self.log.push(format!("nas: service request not accepted (5GMM state {mm_state:?}): {} held uplink packet(s) dropped", self.held_ul.len()));
                self.held_ul.clear();
            }
        }
        // after the Registration Accept (5GMM-REGISTERED) or the Service Accept; a mobility update that kept a PDU session is
        // SessionActive already. Not while the SERVICE REQUEST waits for its accept (5GMM-SERVICE-REQUEST-INITIATED counts as
        // registered).
        if let (ModemPhase::Registering, UeState::Registered | UeState::SessionActive) = (self.phase, self.ue.state) {
            if self.ue.guti.is_some() && self.ue.mm_ref().is_registered() && mm_state != crate::nas_proc::ue_mm::MmState::ServiceRequestInitiated {
                // Registration Complete is queued; arm AS integrity for the
                // SecurityModeCommand that follows.
                let k = self.ue.k_gnb().ok_or_else(|| ModemError::Nas("no K_gNB".into()))?;
                self.srb.set_security(rrc_keys(&k, 0));
                self.phase = ModemPhase::AwaitingAsSecurity;
                // the accept's Uplink data status PSIs the network re-establishes: their DRBs follow the AS security mode
                let failed = self.ue.mm_ref().reactivation_failed.clone();
                let active: Vec<u8> = self.sessions().into_iter().filter(|s| s.state == crate::nas_proc::sm::PduState::Active).map(|s| s.id).collect();
                self.up_expected = core::mem::take(&mut self.ul_requested).into_iter().filter(|p| active.contains(p) && !failed.contains(p)).collect();
                self.log.push("nas: registered; AS integrity armed".into());
            }
        }
        self.update_session_phase();
        Ok(())
    }

    /// Perform what the RRC entity asked for (TS 38.331 clause 5).
    fn apply_rrc_actions(&mut self, actions: Vec<UeAction>) -> Result<(), ModemError> {
        // (PSI, DRB) of DRBs this message added: held uplink packets go once the message's own uplink answer is queued
        let mut flush: Vec<(u8, u8)> = Vec::new();
        // the resume failed (T319 expiry, TS 38.331 V19.4.0 5.3.13.5): RRC_IDLE follows in the same action list
        let mut resume_failed = false;
        // NAS recovery after the failed resume: a new RRC connection once the actions are applied
        let mut reconnect = false;
        for a in actions {
            match a {
                // TS 38.331 5.3.5.5.2 / 5.3.5.3: the RRCReconfigurationComplete of a reconfiguration with sync is submitted to
                // lower layers for the target cell: held until the random access on the target succeeds
                UeAction::SendDcch(b) if self.ho_target.is_some() => self.ho_held_dcch.push(b),
                UeAction::SendDcch(b) => self.send_rrc_bytes(&b)?,
                UeAction::ExecuteReconfigurationWithSync { target_pci, new_c_rnti, cfra } => {
                    // 5.3.5.5.2: MAC reset (UeAction::ResetMac before), the new C-RNTI, SRB1 and the DRBs continue on the keys of
                    // K_gNB* (masterKeyUpdate, 5.3.5.7; TS 33.501 6.9.2.3.3); uplink on the source stops (nothing queued is sent)
                    let k = self.rrc.security().map(|s| s.k_gnb).ok_or_else(|| ModemError::Rrc("reconfiguration with sync without AS security".into()))?;
                    let ciphering = self.rrc.security().map_or(2, |s| s.ciphering);
                    let tb = self.ul_tb_bytes;
                    self.srb = Srb1Bearer::new(true, tb);
                    let ks = self.srb_keys(&k);
                        self.srb.set_security(ks);
                    for (id, d) in self.drbs.iter_mut() {
                        let up = PdcpSecurity { ciphering, integrity: 0, k_enc: k_as(&k, AsKeyType::UpEncryption, ciphering), k_int: [0; 16], rb_identity: *id };
                        d.bearer = DrbBearer::new(true, up, d.lcid, tb).with_t_reordering_ms(Some(d.bearer.t_reordering_slots() / 2)).with_t_reassembly_ms(d.bearer.t_reassembly_ms());
                    }
                    // TS 38.323 V19.1.0 5.1.2 (UM DRB re-establishment): PDCP SDUs not yet submitted to lower layers go again,
                    // on the target keys; what had left the source is not repeated (TS 38.300 V19.4.0 9.2.3.2.2, RLC-UM)
                    let pending: Vec<(u8, Vec<u8>)> = self.ul_ip_pending.drain(..).map(|(p, ip, _)| (p, ip)).collect();
                    self.ul_discard();
                    self.ul_items.clear();
                    let mut again = 0;
                    for (psi, ip) in pending {
                        if let Some(id) = self.drb_of(psi) {
                            let tbs = self.drbs.get_mut(&id).expect("drb_of").bearer.send(&ip).map_err(e(ModemError::Bearer))?;
                            self.ul_push_ip(psi, ip, tbs);
                            again += 1;
                        }
                    }
                    self.ho_ul_resubmitted += again;
                    if again > 0 {
                        self.log.push(format!("{HANDOVER_UL_KEPT_LOG}: {again} uplink IP packet(s) queued at the command submitted again on the target keys"));
                    }
                    self.ra = None;
                    self.c_rnti = new_c_rnti;
                    self.ho_target = Some((target_pci, new_c_rnti, cfra));
                    self.handovers_started += 1;
                    self.log.push(format!("{HANDOVER_EXEC_LOG} to PCI {target_pci} (C-RNTI {new_c_rnti:#06x}, CFRA {cfra:?}): K_gNB* on SRB1 and DRBs {:?}, T304 running", self.drbs.keys().collect::<Vec<_>>()));
                    self.begin_handover_access(cfra)?;
                }
                UeAction::RevertToSourceConfig { pci, c_rnti } => {
                    // 5.3.5.8.3: T304 expired: back to the source configuration (the dedicated preambles are released: the random
                    // access on the target stops); the re-establishment that follows takes over
                    self.ho_target = None;
                    self.ho_held_dcch.clear();
                    self.ra = None;
                    self.c_rnti = c_rnti;
                    self.log.push(format!("rrc: T304 expired: configuration of the source PCI {pci} restored (C-RNTI {c_rnti:#06x}), re-establishment follows"));
                }
                UeAction::SendCcch(b) if self.reest => match <[u8; 6]>::try_from(b.as_slice()) {
                    Ok(sdu) => self.reest_ccch = Some(sdu),
                    Err(_) => self.log.push(format!("rrc: RRCReestablishmentRequest of {} bytes does not fit the 48-bit CCCH SDU", b.len())),
                },
                // TS 38.331 5.3.7.4: re-establish PDCP and RLC of SRB1, suspend SRB1 security (the request goes on SRB0)
                UeAction::ReestablishPdcpSrb1 | UeAction::ReestablishRlcSrb1 | UeAction::SuspendSrb1Security if self.reest => {
                    self.srb = Srb1Bearer::new(true, self.ul_tb_bytes);
                }
                UeAction::ResumeSrb1Security if self.reest => self.srb1_reestablished(),
                UeAction::ResumeRbs if self.reest => self.finish_reestablishment(),
                // ---- RRC resume (TS 38.331 V19.4.0 5.3.13.3): K_gNB* from the stored NCC, SRB1 PDCP re-established on it,
                // RRCResumeRequest (48-bit UL-CCCH SDU) in Msg3
                UeAction::SetSecurity { k_gnb, .. } if self.resuming => self.resume_k = Some(k_gnb),
                UeAction::ReestablishPdcpSrb1 if self.resuming => {
                    self.srb = Srb1Bearer::new(true, self.ul_tb_bytes);
                    if let Some(k) = self.resume_k {
                        let ks = self.srb_keys(&k);
                        self.srb.set_security(ks);
                    }
                }
                UeAction::SendCcch(b) if self.resuming => match <[u8; 6]>::try_from(b.as_slice()) {
                    Ok(sdu) => self.resume_ccch = Some(sdu),
                    Err(_) => self.log.push(format!("rrc: RRCResumeRequest of {} bytes does not fit the 48-bit CCCH SDU", b.len())),
                },
                UeAction::ResumeRbs if self.resuming => {
                    // 5.3.13.4: RRCResume applied (DRBs re-established on K_gNB* by its reestablishPDCP), RRC_CONNECTED
                    self.resuming = false;
                    self.resume_ccch = None;
                    self.resume_k = None;
                    self.resumes += 1;
                    self.phase = if self.ue.state == UeState::SessionActive && self.drb_of(1).is_some() { ModemPhase::SessionActive } else { ModemPhase::AsSecure };
                    self.log.push(format!("{RESUME_DONE_LOG}: RRC_CONNECTED, DRBs {:?} resumed on K_gNB*", self.drbs.keys().collect::<Vec<_>>()));
                    flush.extend(self.drbs.iter().map(|(id, d)| (d.pdu_session, *id)));
                }
                UeAction::SuspendRbs => {
                    self.log.push(format!("rrc: SRB2 and DRBs {:?} suspended (RRC_INACTIVE)", self.drbs.keys().collect::<Vec<_>>()));
                }
                UeAction::CellSelection(crate::rrc_proc::types::CellSelectionPurpose::Inactive) if !self.rlf => {
                    // 5.3.8.3 suspendConfig: RRC_INACTIVE on the cell the UE camps on; NAS stays 5GMM-CONNECTED with RRC inactive
                    // indication (TS 24.501 5.3.1.4): no N1 release
                    self.c_rnti = 0;
                    self.ul_discard();
                    self.ra = None;
                    self.phase = ModemPhase::Inactive;
                    let ictx = self.rrc.inactive_context().map(|c| (c.short_i_rnti.clone(), c.next_hop_chaining_count));
                    self.log.push(format!("rrc: RRC_INACTIVE (suspendConfig: shortI-RNTI {:02x?}, NCC {:?}): AS context stored", ictx.as_ref().map(|c| c.0.clone()), ictx.map(|c| c.1)));
                }
                UeAction::SendCcch(_) | UeAction::SendCcch1(_) => {
                    self.log.push("rrc: UL-CCCH request not sent (re-establishment/resume random access is not wired into the modem)".into());
                }
                UeAction::Bearer(BearerChange::DrbAdded(cfg)) => {
                    // K_UPenc from the AS key in use (K_gNB* after a re-establishment, TS 33.501 6.9.2.3.3)
                    let k = self.rrc.security().map(|s| s.k_gnb).or_else(|| self.ue.k_gnb()).ok_or_else(|| ModemError::Nas("no K_gNB".into()))?;
                    let ciphering = self.rrc.security().map_or(2, |s| s.ciphering);
                    let up = PdcpSecurity { ciphering, integrity: 0, k_enc: k_as(&k, AsKeyType::UpEncryption, ciphering), k_int: [0; 16], rb_identity: cfg.drb_id };
                    self.drbs.insert(cfg.drb_id, UeDrb { bearer: DrbBearer::new(true, up, cfg.lcid, self.ul_tb_bytes).with_t_reordering_ms(cfg.pdcp.t_reordering_ms).with_t_reassembly_ms(cfg.rlc.t_reassembly_ms), lcid: cfg.lcid, pdu_session: cfg.pdu_session });
                    self.log.push(format!(
                        "rrc: DRB{} established by RRCReconfiguration (LCID {}, PDU session {}, QFI {:?}, PDCP SN {} bit, RLC {:?} SN {:?} bit)",
                        cfg.drb_id, cfg.lcid, cfg.pdu_session, cfg.qfis, cfg.pdcp.sn_ul_bits, cfg.rlc.mode, cfg.rlc.ul_sn_bits
                    ));
                    // a PDU session kept by a mobility registration update gets its DRB without a NAS message
                    self.up_expected.retain(|p| *p != cfg.pdu_session);
                    self.update_session_phase();
                    // uplink packets held while the service request set the user plane up: sent after the
                    // RRCReconfigurationComplete of this message (the gNB's DRB is up from then on)
                    flush.push((cfg.pdu_session, cfg.drb_id));
                }
                UeAction::Bearer(BearerChange::DrbPdcpReestablish(id)) => {
                    // TS 38.331 5.3.5.6.5 reestablishPDCP, TS 38.323 5.1.2: the DRB's PDCP (and its RLC UM entity, reestablishRLC
                    // in the same message, TS 38.322 5.1.2) restart with K_UPenc of the K_gNB in use (K_gNB* after the
                    // re-establishment); the DRB stays suspended until ResumeRbs
                    let k = self.rrc.security().map(|s| s.k_gnb).ok_or_else(|| ModemError::Rrc("reestablishPDCP without AS security".into()))?;
                    let ciphering = self.rrc.security().map_or(2, |s| s.ciphering);
                    let tb = self.ul_tb_bytes;
                    if let Some(d) = self.drbs.get_mut(&id) {
                        let up = PdcpSecurity { ciphering, integrity: 0, k_enc: k_as(&k, AsKeyType::UpEncryption, ciphering), k_int: [0; 16], rb_identity: id };
                        d.bearer = DrbBearer::new(true, up, d.lcid, tb).with_t_reordering_ms(Some(d.bearer.t_reordering_slots() / 2)).with_t_reassembly_ms(d.bearer.t_reassembly_ms());
                        self.log.push(format!("rrc: DRB{id}: PDCP and RLC re-established by RRCReconfiguration (reestablishPDCP), K_UPenc of K_gNB*"));
                    }
                }
                UeAction::Bearer(BearerChange::RlcReestablish(_)) => {} // with the DRB's PDCP re-establishment (one DrbBearer)
                UeAction::Bearer(BearerChange::DrbReleased(id)) => {
                    self.drbs.remove(&id);
                    self.log.push(format!("rrc: DRB{id} released"));
                }
                UeAction::Bearer(BearerChange::Bwp(cfg)) => match crate::mac::bwp::BwpEntity::new(cfg) {
                    Ok(e) => {
                        let (d, u) = (e.active_dl(), e.active_ul());
                        self.log.push(format!(
                            "mac: BWP: {} DL / {} UL BWPs configured besides the initial ones; active DL BWP {} ({} PRBs from {}), UL BWP {} ({} PRBs from {})",
                            e.n_rrc(false), e.n_rrc(true), d.id, d.size_rb, d.start_rb, u.id, u.size_rb, u.start_rb
                        ));
                        self.bwp = Some(e);
                    }
                    Err(e) => self.log.push(format!("mac: BWP configuration not applied: {e:?}")),
                },
                UeAction::Bearer(BearerChange::SrbAdded(id)) => {
                    self.log.push(format!("rrc: SRB{id} added (carried on the SRB1 entity: the modem has a single SRB bearer)"));
                }
                UeAction::Bearer(_) => {}
                UeAction::DeliverNas(n) => self.nas_downlink(&n)?,
                UeAction::SetSecurity { k_gnb, .. } => {
                    let ks = self.srb_keys(&k_gnb);
                    self.srb.set_security(ks);
                    self.log.push("rrc: new K_gNB applied to SRB1".into());
                }
                UeAction::ReleaseAllBearers if resume_failed && self.resuming => {
                    // TS 24.501 V19.8.0 5.3.1.4: the resumption failed (no access barring): 5GMM-IDLE; with pending uplink user
                    // data a service request (5.6.1.1 case i/j), else a mobility registration update (5.5.1.3.2 case f), both
                    // with the Uplink data status of the sessions whose DRB was suspended. The held packets are kept for it
                    let up_before: Vec<u8> = self.drbs.values().map(|d| d.pdu_session).collect();
                    self.resuming = false;
                    self.resume_ccch = None;
                    self.resume_k = None;
                    self.ra = None;
                    self.drbs.clear();
                    self.srb = Srb1Bearer::new(true, self.ul_tb_bytes);
                    self.ul_discard();
                    self.ul_items.clear();
                    self.c_rnti = 0;
                    self.phase = ModemPhase::Released;
                    self.service_pending = None;
                    self.service_sent = false;
                    self.service_mt = false;
                    self.idle_nas = None;
                    let now_ms = self.now_ms();
                    self.ue.mm().rrc_connection_released(now_ms);
                    self.log.push(format!("{RESUME_FAILED_LOG}: RRC_IDLE, 5GMM-IDLE"));
                    self.nas_after_resume_failure(up_before);
                    reconnect = self.service_pending.is_some() || self.mobility_update.is_some();
                }
                UeAction::ReleaseAllBearers => {
                    self.reest = false;
                    self.reest_ccch = None;
                    self.drbs.clear();
                    self.srb = Srb1Bearer::new(true, self.ul_tb_bytes);
                    self.ul_discard();
                    self.c_rnti = 0;
                    self.phase = ModemPhase::Released;
                    self.log.push("rrc: RRC_IDLE: all radio bearers released".into());
                    // N1 NAS signalling connection released: 5GMM-IDLE (a service request still in flight is aborted; its held
                    // packets are dropped)
                    let now_ms = self.now_ms();
                    self.ue.mm().rrc_connection_released(now_ms);
                    if self.service_pending.take().is_some() || !self.held_ul.is_empty() {
                        self.log.push(format!("nas: RRC released during the service request: {} held uplink packet(s) dropped", self.held_ul.len()));
                    }
                    self.service_sent = false;
                    self.service_mt = false;
                    self.held_ul.clear();
                    self.up_expected.clear();
                    self.ul_requested.clear();
                    self.idle_nas = None;
                    // RRC_INACTIVE left for RRC_IDLE (T319 expiry, resume refused, T380 ...): the Inactive AS context is gone
                    self.resuming = false;
                    self.resume_ccch = None;
                    self.resume_k = None;
                }
                UeAction::AbortRandomAccess => {
                    self.ra = None;
                    self.phase = ModemPhase::RachFailed;
                    self.log.push("rrc: T300 expired: random access aborted".into());
                }
                UeAction::Indicate(i) => {
                    if matches!(i, crate::rrc_proc::types::UpperIndication::RadioLinkFailure(_)) {
                        self.rlf = true;
                        self.rlf_count += 1;
                    }
                    if matches!(i, crate::rrc_proc::types::UpperIndication::ResumeFailure) {
                        resume_failed = true;
                    }
                    self.log.push(format!("rrc: indication to upper layers: {i:?}"));
                }
                UeAction::CellSelection(crate::rrc_proc::types::CellSelectionPurpose::Reestablishment) => {
                    // TS 38.331 5.3.7.2/5.3.7.3: T311 runs, MAC reset, RBs except SRB0 suspended; cell selection (TS 38.304).
                    // The AS context, SRB2 and the DRBs stay; T311 / T301 expiry go to RRC_IDLE (5.3.7.6, 5.3.7.8) and the
                    // RLF recovery (`recover_after_rlf`) takes over from there.
                    self.rlf = true;
                    self.rlf_count += 1;
                    if !self.reest {
                        self.reest_phase = self.phase;
                    }
                    self.reest = true;
                    self.reest_srb1 = false;
                    self.reest_ccch = None;
                    self.mib = None;
                    self.cell = None;
                    self.ra = None;
                    self.rach_procedures = 0;
                    self.c_rnti = 0;
                    self.ul_discard();
                    self.ul_items.clear();
                    self.phase = ModemPhase::CellSearch;
                    self.log.push("rrc: radio link failure: RRC re-establishment (TS 38.331 5.3.7), T311 running, cell selection".into());
                }
                UeAction::CellSelection(_) if self.rlf => self.recover_after_rlf(),
                UeAction::CellSelection(crate::rrc_proc::types::CellSelectionPurpose::Redirect(r)) => {
                    // RRCRelease with redirectedCarrierInfo (TS 38.331 5.3.8.3, 5.3.11; TS 38.304 5.2.6): cell selection on the
                    // indicated carrier (the satellite gNB sends the UE back to the terrestrial cell, docs/ntn.md 16.5). The
                    // same recovery path as after a radio link failure (deviation recorded there: local PDU session release
                    // and an initial registration instead of a mobility registration update)
                    self.log.push(format!("rrc: RRCRelease with redirect to {r:?}: cell selection"));
                    self.recover_after_rlf();
                }
                UeAction::StateChanged { from, to } => self.log.push(format!("rrc: {from:?} -> {to:?}")),
                _ => {}
            }
        }
        for (psi, drb) in flush {
            let (mine, rest): (VecDeque<_>, VecDeque<_>) = core::mem::take(&mut self.held_ul).into_iter().partition(|(p, _)| *p == psi);
            self.held_ul = rest;
            if !mine.is_empty() {
                self.log.push(format!("nas: {} held uplink packet(s) of PDU session {psi} sent on DRB{drb}", mine.len()));
            }
            for (_, pkt) in mine {
                self.send_ip_on(psi, &pkt)?;
            }
        }
        if reconnect {
            self.connect_from_idle()?;
        }
        Ok(())
    }

    /// NTN serving cell (TS 38.321 5.1.4/5.1.5, TS 38.300 16.14.2; docs/ntn.md 16.4): the UE-gNB round trip `T_TA + K_mac` in
    /// radio slots, computed by the caller from its GNSS fix and the SIB19 ephemeris (`sw_ntn_geo`); every later random access
    /// offsets its RAR window and contention-resolution timer by it. 0 = terrestrial cell.
    pub fn set_ntn_rtt_slots(&mut self, slots: u32) {
        if slots != self.ntn_rtt_slots {
            self.ntn_rtt_slots = slots;
            self.log.push(format!("ntn: UE-gNB RTT {slots} slots applied to the RAR window and the contention-resolution timer"));
        }
    }

    /// GNSS position fix of the UE (docs/ntn.md 7.7, fw.shm tag 24 from the host): NTN access needs it (TS 38.300 16.14.2.2).
    pub fn set_gnss_fix(&mut self, lat_deg: f64, lon_deg: f64, alt_m: f64) -> Result<(), ModemError> {
        if self.gnss.is_none() {
            self.log.push(format!("ntn: GNSS fix {lat_deg:.4} {lon_deg:.4} {alt_m:.0} m"));
        }
        self.gnss = Some((lat_deg, lon_deg, alt_m));
        self.ntn_update()
    }

    /// GNSS fix with the terminal's ECEF velocity (m/s; a moving terminal, e.g. on an aircraft): the uplink Doppler
    /// pre-compensation includes the terminal's own motion (TS 38.300 16.14.2.2).
    pub fn set_gnss_fix_v(&mut self, lat_deg: f64, lon_deg: f64, alt_m: f64, v_ecef: [f64; 3]) -> Result<(), ModemError> {
        if self.gnss_v.is_none() {
            let s = sw_ntn_geo::vec3::V3::new(v_ecef[0], v_ecef[1], v_ecef[2]).norm();
            self.log.push(format!("ntn: GNSS fix with velocity {s:.1} m/s"));
        }
        self.gnss_v = Some(v_ecef);
        self.set_gnss_fix(lat_deg, lon_deg, alt_m)
    }

    /// Seconds from the SIB19 epoch to the current slot.
    fn ntn_since_epoch_s(&self, epoch_slot: u32) -> f64 {
        f64::from(self.now.wrapping_sub(epoch_slot) as i32) / (1000.0 * crate::ue_rach::SLOTS_PER_MS as f64)
    }

    /// The serving satellite's ECEF state now: the SIB19 ephemeris propagated from its epoch (two-body, TS 38.101-5 Annex G),
    /// or the epoch state when no epoch is known.
    fn ntn_sat_now(&self) -> Option<(sw_ntn_geo::orbit::Elements, f64)> {
        match self.sib19_el {
            Some((el, epoch)) => Some((el, self.ntn_since_epoch_s(epoch))),
            None => {
                let (p, v, _, _) = self.sib19?;
                use sw_ntn_geo::vec3::V3;
                Some((sw_ntn_geo::orbit::Elements::from_state_ecef(V3::new(p[0], p[1], p[2]), V3::new(v[0], v[1], v[2])), 0.0))
            }
        }
    }

    /// The terminal's ECEF position and velocity from its GNSS receiver.
    fn ntn_ue_now(&self) -> Option<(sw_ntn_geo::vec3::V3, sw_ntn_geo::vec3::V3)> {
        use sw_ntn_geo::earth::{Earth, Geodetic, Site};
        use sw_ntn_geo::vec3::V3;
        let (la, lo, h) = self.gnss?;
        let v = self.gnss_v.unwrap_or([0.0; 3]);
        Some((Site::new(Earth::Wgs84, Geodetic { lat_deg: la, lon_deg: lo, alt_m: h }).ecef, V3::new(v[0], v[1], v[2])))
    }

    /// UE-gNB round trip `T_TA + K_mac` (TS 38.321 3, TS 38.211 4.3.1) from the GNSS fix and the SIB19 ephemeris propagated to
    /// now: twice the service-link light time plus `ta-Common` and K_mac.
    pub fn ntn_ue_gnb_rtt_s(&self) -> Option<f64> {
        let (p, v) = self.ntn_ue_now()?;
        let (_, _, ta_us, kmac) = self.sib19?;
        let (el, dt) = self.ntn_sat_now()?;
        let dl = sw_ntn_geo::leo::downlink(&el, dt, p, v, 1.0);
        let ul = sw_ntn_geo::leo::uplink(&el, dt, p, v, 1.0);
        Some(dl.tau_s + ul.tau_s + ta_us * 1e-6 + f64::from(kmac) * 1e-3)
    }

    /// The UE's estimate of the downlink Doppler (Hz) of the serving satellite at the downlink carrier `fc_dl_hz` (exact
    /// one-way model, `sw_ntn_geo::leo`), from its GNSS fix and the propagated SIB19 ephemeris.
    pub fn ntn_dl_doppler_estimate_hz(&self, fc_dl_hz: f64) -> Option<f64> {
        let (p, v) = self.ntn_ue_now()?;
        let (el, dt) = self.ntn_sat_now()?;
        Some(sw_ntn_geo::leo::downlink(&el, dt, p, v, fc_dl_hz).doppler_hz)
    }

    /// UE autonomous uplink frequency pre-compensation of the service link (TS 38.300 V19.4.0 16.14.2.2: the UE pre-compensates
    /// the Doppler from its GNSS position and the serving satellite ephemeris): the satellite receives the UE's carrier
    /// `fc_ul` shifted by `-range_rate fc_ul / c`, so the UE offsets its transmit frequency by `+range_rate fc_ul / c`
    /// (`sw_ntn_geo::ue::UeSolution::doppler_ul_precomp_hz`). `None` without the GNSS fix, SIB19 or the uplink carrier.
    pub fn ntn_ul_doppler_precomp_hz(&self) -> Option<f64> {
        let (p, v) = self.ntn_ue_now()?;
        let fc = self.ul_carrier_hz?;
        let (el, dt) = self.ntn_sat_now()?;
        // the exact one-way uplink (light time, both velocities, relativistic and gravitational terms): the UE transmits offset
        // by the opposite of the shift the satellite would see
        Some(-sw_ntn_geo::leo::uplink(&el, dt, p, v, fc).doppler_hz)
    }

    /// Exact UE UL frame timing `T_TA = (N_TA + N_TA,offset + N_TA,adj^common + N_TA,adj^UE) * T_c`
    /// (TS 38.211 §4.3.1, TS 38.213 §4.2, NTN-008), where `T_c = 1 / (480e3 * 4096)` s.
    /// `n_ta` is the closed-loop TA index (16 * 64 / 2^mu * T_c units), `n_ta_offset` is in `T_c` units.
    pub fn ntn_t_ta_exact_s(&self, n_ta: i32, n_ta_offset: u32, scs_mu: u8) -> Option<f64> {
        const T_C: f64 = 1.0 / (480_000.0 * 4096.0);
        let kmac = self.sib19?.3;
        let common_plus_ue_s = self.ntn_ue_gnb_rtt_s()? - f64::from(kmac) * 1e-3;
        let step_tc = (16.0 * 64.0) / f64::from(1u32 << scs_mu.min(4));
        let closed_loop_s = (f64::from(n_ta) * step_tc + f64::from(n_ta_offset)) * T_C;
        Some((common_plus_ue_s + closed_loop_s).max(0.0))
    }

    /// The UE's T_TA estimate for the Timing Advance report (TS 38.321 V19.4.0 5.4.8: T_TA of the UE's TA formula, TS 38.211
    /// 4.3.1): uses [`Self::ntn_t_ta_exact_s`] with `N_TA = 0, N_TA,offset = 0` when closed-loop TA is not applied.
    pub fn ntn_t_ta_ns(&self) -> Option<u64> {
        Some((self.ntn_t_ta_exact_s(0, 0, 0)? * 1e9) as u64)
    }

    /// Consume the pending HARQ buffer flush flag raised on T430 expiry (TS 38.321 §5.2a).
    pub fn take_harq_flush_pending(&mut self) -> bool {
        core::mem::take(&mut self.harq_flush_pending)
    }

    /// A DCCH transport block about to be transmitted: with a triggered Timing Advance report and room for the CE (3 octets of
    /// the padding), the CE goes in before the padding (UL order of TS 38.321 6.1.2), and the triggered reports are cancelled.
    /// Deviation: the SRB1/DRB data in the block was segmented before the CE was considered (LCP of 5.4.3.1.3 ranks the CE
    /// higher); a block without room leaves the report pending for the next one (no Scheduling Request, timingAdvanceSR is not
    /// configured on this path).
    fn add_pending_tar(&mut self, tb: Vec<u8>) -> Vec<u8> {
        use crate::mac::ce::{MacCe, MacDir};
        use crate::mac::pdu::{build_pdu, parse_pdu, SubPdu};
        use crate::mac::ta_report::TarAction;
        if !self.tar.triggered {
            return tb;
        }
        let Some(t) = self.ntn_t_ta_ns() else { return tb };
        let Ok(subs) = parse_pdu(MacDir::Ul, &tb) else { return tb };
        let room = match subs.last() {
            Some(SubPdu::Padding(n)) => n + 1,
            _ => 0,
        };
        let TarAction::Include(MacCe::TimingAdvanceReport { ta_slots }) = self.tar.on_pdu(Some(room), t) else { return tb };
        let mut items: Vec<SubPdu> = subs.into_iter().filter(|s| !matches!(s, SubPdu::Padding(_))).collect();
        items.push(SubPdu::Ce(MacCe::TimingAdvanceReport { ta_slots }));
        match build_pdu(MacDir::Ul, &items, tb.len()) {
            Ok(out) => {
                self.tar.on_report_sent(t);
                self.tar_sent += 1;
                self.log.push(format!("mac: Timing Advance Report MAC CE ({ta_slots} slots) in a UL-SCH transport block"));
                out
            }
            Err(_) => tb,
        }
    }

    /// Apply the RTT and release a held random access once both the GNSS fix and SIB19 are there.
    /// Reception gap after which the PHY-less radio link monitoring reports out-of-sync: T_Evaluate_out_SSB of TS 38.133
    /// Table 8.1.2.2-1 for the cell's SS/PBCH periodicity (200 ms at 20 ms, 1600 ms at 160 ms), in radio slots.
    fn rlm_eval_out_slots(&self) -> u32 {
        crate::phy::rlm::evaluation_periods_ms(self.ssb_period_ms, None, 10).0 * crate::ue_rach::SLOTS_PER_MS
    }

    /// Recompute the uplink Doppler pre-compensation (GNSS fix, SIB19 or SIB1 changed).
    fn ntn_precomp_update(&mut self) {
        let pre = self.ntn_ul_doppler_precomp_hz();
        if pre.is_some() && self.ntn_ul_precomp_hz.is_none() {
            let (p, fc) = (pre.unwrap_or(0.0), self.ul_carrier_hz.unwrap_or(0.0));
            self.log.push(format!("ntn: uplink Doppler pre-compensation {:+.1} Hz on the {:.3} MHz uplink carrier", p, fc / 1e6));
        }
        self.ntn_ul_precomp_hz = pre;
    }

    fn ntn_update(&mut self) -> Result<(), ModemError> {
        self.ntn_precomp_update();
        if let Some(rtt) = self.ntn_ue_gnb_rtt_s() {
            let slots = (rtt * 1000.0 * crate::ue_rach::SLOTS_PER_MS as f64 + 0.5) as u32; // rtt >= 0; no f64::round in no_std
            if slots != self.ntn_rtt_slots {
                self.log.push(format!("ntn: UE-gNB RTT {:.3} ms from the GNSS fix and SIB19", rtt * 1e3));
            }
            self.set_ntn_rtt_slots(slots);
            if self.ntn_hold {
                self.ntn_hold = false;
                self.access_cell()?;
            }
        }
        Ok(())
    }

    /// SIB19 in a SystemInformation of the serving cell: keep the ephemeris (`positionVelocity`, or the orbital elements
    /// propagated to the epoch), `ta-Common` and K_mac.
    fn on_sib19(&mut self, s: &crate::rrc::ntn::Sib19) -> Result<(), ModemError> {
        let Some(c) = s.ntn_config.as_ref() else { return Ok(()) };
        let Some(e) = c.ephemeris.as_ref() else { return Ok(()) };
        let (p, v, el) = match e {
            crate::rrc::ntn::EphemerisInfo::PositionVelocity(pv) => {
                let (p, v) = (pv.position_m(), pv.velocity_mps());
                use sw_ntn_geo::vec3::V3;
                (p, v, sw_ntn_geo::orbit::Elements::from_state_ecef(V3::new(p[0], p[1], p[2]), V3::new(v[0], v[1], v[2])))
            }
            crate::rrc::ntn::EphemerisInfo::Orbital(o) => {
                let el = sw_ntn_geo::orbit::Elements::new(o.semi_major_axis_m(), o.eccentricity_value(), o.inclination_rad(), o.longitude_rad(), o.periapsis_rad(), o.mean_anomaly_rad());
                let st = el.state_ecef(0.0);
                ([st.r.x, st.r.y, st.r.z], [st.v.x, st.v.y, st.v.z], el)
            }
        };
        let first = self.sib19.is_none();
        let jump_m = self.sib19.map_or(0.0, |(p0, ..)| sw_ntn_geo::vec3::V3::new(p0[0] - p[0], p0[1] - p[1], p0[2] - p[2]).norm());
        // successive SIB19s of one satellite differ by its motion over the SI period (7.6 km/s x a few s): a jump of more than
        // 100 km is another satellite
        let changed = jump_m > 100_000.0;
        self.sib19 = Some((p, v, c.ta_info.map_or(0.0, |t| t.common_us()), c.kmac.unwrap_or(0)));
        // the ephemeris describes the satellite at epochTime (TS 38.331: the current or next frame with that SFN)
        self.sib19_el = Some((el, t430_epoch_slot(self.now, c.epoch_time.map(|e| (e.sfn, e.subframe)))));
        if changed {
            // a new serving satellite (satellite switch, TS 38.300 16.14.x): TA and pre-compensation follow the new ephemeris
            self.log.push(format!("{NTN_SATELLITE_CHANGE_LOG}: ephemeris {:.0} km from the previous one", jump_m / 1e3));
        }
        self.sib19_ta_report = c.ta_report;
        if first {
            self.log.push(format!("ntn: SIB19 (cellSpecificKoffset {:?}, kmac {:?})", c.cell_specific_koffset, c.kmac));
        }
        // TS 38.331 5.2.2.4.21: in RRC_CONNECTED, (re)start T430 = ntn-UlSyncValidityDuration from the subframe of epochTime
        if let (true, Some(d)) = (self.rrc_connected(), c.ul_sync_validity) {
            let epoch = t430_epoch_slot(self.now, c.epoch_time.map(|e| (e.sfn, e.subframe)));
            let was_running = self.t430_expiry.is_some();
            self.t430_expiry = Some(epoch.wrapping_add(u32::from(d.seconds()) * 1000 * crate::ue_rach::SLOTS_PER_MS));
            if !was_running && !self.ul_sync_lost {
                // first start in this RRC connection (restarts on every later SIB19 are not logged)
                self.log.push(format!("{T430_STARTED_LOG}: {} s from slot {epoch} (SIB19 in RRC_CONNECTED)", d.seconds()));
            }
            if self.ul_sync_lost {
                // 5.2.2.6: SIB19 acquired after the expiry: UL synchronisation obtained (TS 38.321 5.2a: uplink allowed again)
                self.ul_sync_lost = false;
                self.log.push(format!("{SIB19_REACQUIRED_LOG}, T430 {} s from slot {epoch}", d.seconds()));
            }
        }
        self.ntn_update()
    }

    /// RRCReconfiguration with `reconfigurationWithSync` (handover, TS 38.331 V19.4.0 5.3.5.5.2). T430: "stop timer T430 if
    /// running" and, "if NTN-Config is configured for the target cell", start T430 with ntn-UlSyncValidityDuration "from the
    /// subframe indicated by epochTime, according to the target cell NTN-Config" (7.1: T430 of the source stopped, of the target
    /// started on reception of the RRCReconfiguration). Then the RRC entity starts T304 and the modem executes the change.
    fn on_reconfiguration_with_sync(&mut self, tx: u8, sync: &crate::rrc_proc::types::ReconfigWithSync, ntn: Option<&crate::rrc::ntn::NtnConfig>) -> Result<(), ModemError> {
        // the RRC entity first: a message it cannot comply with (e.g. a nextHopChainingCount without a key) leaves T430 alone
        let now_ms = self.now_ms();
        let acts = self.rrc.on_reconfiguration_with_sync(now_ms, tx, sync).map_err(e(ModemError::Rrc))?;
        let was_running = self.t430_expiry.take().is_some();
        self.ul_sync_lost = false;
        match ntn.and_then(|c| c.ul_sync_validity.map(|d| (c, d))) {
            Some((c, d)) => {
                let epoch = t430_epoch_slot(self.now, c.epoch_time.map(|e| (e.sfn, e.subframe)));
                self.t430_expiry = Some(epoch.wrapping_add(u32::from(d.seconds()) * 1000 * crate::ue_rach::SLOTS_PER_MS));
                self.log.push(format!("{T430_TARGET_LOG} (PCI {}): {} s from slot {epoch} (source T430 {})", sync.target_pci, d.seconds(), if was_running { "stopped" } else { "not running" }));
            }
            None if was_running => self.log.push(format!("ntn: T430 stopped at the reconfiguration with sync to PCI {} (no NTN-Config for the target cell)", sync.target_pci)),
            None => {}
        }
        self.apply_rrc_actions(acts)
    }

    /// T430 of the serving NTN cell expired in RRC_CONNECTED (TS 38.331 5.2.2.6): UL synchronisation lost (the MAC suspends
    /// every uplink transmission, TS 38.321 5.2a), SIB19 is acquired again (the modem reads every SIB19 broadcast).
    fn poll_t430(&mut self, slot: u32) {
        if !self.rrc_connected() {
            // left RRC_CONNECTED (release, RLF): T430 stopped (5.3.11 NOTE 2 leaves it to the UE) and the UL synchronisation
            // loss ends with it: the next access starts from a fresh SIB19 and GNSS-based pre-compensation (random access)
            self.t430_expiry = None;
            if self.ul_sync_lost {
                self.ul_sync_lost = false;
                self.log.push("ntn: left RRC_CONNECTED: T430 stopped, UL synchronisation loss cleared".into());
            }
            return;
        }
        let Some(t) = self.t430_expiry else { return };
        if slot.wrapping_sub(t) as i32 >= 0 {
            self.t430_expiry = None;
            self.ul_sync_lost = true;
            self.harq_flush_pending = true;
            self.log.push(format!("{T430_EXPIRED_LOG} {slot}: UL synchronisation lost (TS 38.331 5.2.2.6), HARQ buffers flagged for flush (TS 38.321 5.2a), uplink suspended until SIB19 is acquired"));
        }
    }

    pub fn ntn_rtt_slots(&self) -> u32 {
        self.ntn_rtt_slots
    }

    /// Power on: begin cell search (MIB, then SIB1).
    pub fn start(&mut self) -> Result<(), ModemError> {
        if self.entropy.is_none() {
            return Err(ModemError::Rach(RachError::NoEntropy));
        }
        self.phase = ModemPhase::CellSearch;
        self.log.push("phy: cell search: waiting for MIB and SIB1".into());
        Ok(())
    }

    /// Uplink user data for PDU session `psi` in RRC_IDLE / 5GMM-IDLE (TS 24.501 V19.8.0 5.6.1.1: user data pending in 5GMM-IDLE): a new RRC connection
    /// (RRCSetupRequest establishmentCause mo-Data, TS 38.331 5.3.3.3) whose RRCSetupComplete carries a SERVICE REQUEST with
    /// service type "data" and the Uplink data status IE (5.6.1.2.1). The network re-activates the user plane (Service Accept with
    /// the PDU session reactivation result, AS security, DRB by RRCReconfiguration) and the held packets follow.
    fn wake_for_data(&mut self, psi: u8) -> Result<(), ModemError> {
        let mm = self.ue.mm_ref();
        if !mm.is_registered() || mm.sec.is_none() || mm.guti.is_none() || mm.conn != crate::nas_proc::ue_mm::ConnMode::Idle {
            self.log.push(format!("nas: uplink data for PDU session {psi} in RRC_IDLE, but no service request possible (5GMM state {:?}): held", mm.state));
            self.service_pending = Some(vec![psi]);
            return Ok(());
        }
        // merge: an attempt barred by UAC keeps the sessions it already holds data for (a second session's packet joins it)
        let mut pending = if self.uac_wait.is_some() { self.service_pending.take().unwrap_or_default() } else { Vec::new() };
        if !pending.contains(&psi) {
            pending.push(psi);
        }
        self.service_pending = Some(pending);
        self.service_sent = false;
        if self.uac_wait.is_some() {
            return Ok(()); // an attempt already waits for barring alleviation: the data joins it
        }
        if !self.uac_allows(UAC_AC_MO_DATA)? {
            return Ok(());
        }
        self.log.push(format!("nas: uplink data for PDU session {psi} in RRC_IDLE: service request (RRC connection, mo-Data)"));
        self.connect_from_idle()
    }

    /// Access barring check for a NAS-initiated access attempt in RRC_IDLE (TS 38.331 V19.4.0 5.3.14.2, 5.3.14.5) with the
    /// access category NAS derived (TS 24.501 V19.8.0 4.5.2, Table 4.5.2.2; the UE has no special access identities, so the
    /// list is empty: AI 0). A barred attempt waits for alleviation (T390 expiry, [`Self::uac_tick`]); the held packets stay.
    fn uac_allows(&mut self, ac: u8) -> Result<bool, ModemError> {
        let now_ms = self.now_ms();
        let t302 = self.rrc.timers().is_running(TimerId::T302);
        let Some(mut ent) = self.entropy.take() else { return Err(ModemError::Rach(RachError::NoEntropy)) };
        let r = self.uac.check(self.uac_info.as_ref(), ac, &[], 1, t302, now_ms, &mut || (ent() >> 8) as f32 / (1u32 << 24) as f32);
        self.entropy = Some(ent);
        if r == crate::idle::uac::UacResult::Allowed {
            return Ok(true);
        }
        self.uac_wait = Some(ac);
        self.uac_barred += 1;
        self.log.push(format!("{UAC_BARRED_LOG} (access category {ac}, {r:?}): held until barring alleviation (T390 running {})", self.uac.t390_running(ac, now_ms)));
        Ok(false)
    }

    /// 5.3.14.4 barring alleviation: T390 of the waiting category expired (T302 not running): the access attempt is made again
    /// (a new barring check, which may draw and bar again).
    fn uac_tick(&mut self, now_ms: u64) -> Result<(), ModemError> {
        let t302 = self.rrc.timers().is_running(TimerId::T302);
        let done = self.uac.alleviated(now_ms, t302);
        let Some(ac) = self.uac_wait.filter(|a| done.contains(a)) else { return Ok(()) };
        self.uac_wait = None;
        if self.phase != ModemPhase::Released || self.service_sent {
            return Ok(()); // the attempt went another way meanwhile (paging response)
        }
        self.log.push(format!("{UAC_ALLEVIATED_LOG} (access category {ac}): access attempt again"));
        let Some(ul) = self.service_pending.clone() else { return Ok(()) };
        if !self.uac_allows(ac)? {
            return Ok(()); // barred again: every held session stays in service_pending
        }
        self.log.push(format!("nas: uplink data for PDU sessions {ul:?} in RRC_IDLE: service request (RRC connection, mo-Data)"));
        self.connect_from_idle()
    }

    /// Uplink data in RRC_INACTIVE (TS 38.331 V19.4.0 5.3.13.1-5.3.13.3; TS 23.502 V19.9.0 4.8.2.2): RRC resume on the cell the UE
    /// camps on with resumeCause mo-Data: resumeMAC-I over the stored context, K_gNB* from the stored NCC, SRB1 PDCP re-established,
    /// RRCResumeRequest (shortI-RNTI, `useFullResumeID` is not broadcast by the lab SIB1) as the Msg3 CCCH SDU, T319.
    fn resume_for_data(&mut self) -> Result<(), ModemError> {
        self.resume_with(RESUME_CAUSE_MO_DATA)
    }

    /// RRC resume from RRC_INACTIVE with `cause` (mo-Data for uplink data, mt-Access after a RAN paging, TS 38.331 V19.4.0 5.3.2.3).
    fn resume_with(&mut self, cause: u32) -> Result<(), ModemError> {
        let now_ms = self.now_ms();
        let cell = crate::rrc_proc::ue::CellInfo { pci: 0, cell_identity: self.cell.as_ref().map_or(0, |c| c.cell_identity), arfcn_dl: 0, suitable: true };
        self.resuming = true;
        let acts = match self.rrc.request_resume(now_ms, cause, false, cell) {
            Ok(a) => a,
            Err(e) => {
                self.resuming = false;
                self.log.push(format!("rrc: resume not possible ({e:?}): {} held uplink packet(s) dropped", self.held_ul.len()));
                self.held_ul.clear();
                return Ok(());
            }
        };
        self.apply_rrc_actions(acts)?;
        if self.resume_ccch.is_none() {
            self.resuming = false;
            return Ok(());
        }
        if cause == RESUME_CAUSE_MT_ACCESS {
            self.log.push(format!("{RESUME_REQUEST_MT_LOG}, T319 running"));
        } else {
            self.log.push(format!("{RESUME_REQUEST_LOG}, T319 running"));
        }
        self.rach_procedures = 0;
        self.phase = ModemPhase::RandomAccess;
        self.begin_random_access()
    }

    /// PDCP t-Reordering (ms) the UE applies on DRB `drb_id` (RRC-configured, NTN-016), `None` without that DRB.
    pub fn drb_t_reordering_ms(&self, drb_id: u8) -> Option<u32> {
        self.drbs.get(&drb_id).map(|d| d.bearer.t_reordering_slots() / 2)
    }

    /// SIB1 `ue-TimersAndConstants` (TS 38.331 V19.4.0 5.2.2.4.2: the UE applies the broadcast T300 / T301 / T310 / N310 / T311 /
    /// N311 / T319); a SIB1 without it leaves the timers as they are (the lab choice, `UeTimerConfig::lab`).
    fn apply_sib1_ue_timers(&mut self, bcch: &[u8]) {
        let Some(t) = crate::idle::ue::decode_sib1(bcch).and_then(|v| v.path("ue-TimersAndConstants").and_then(crate::rrc_proc::types::UeTimerConfig::from_sib1_ue_timers)) else { return };
        if self.sib1_timers != Some(t) {
            self.sib1_timers = Some(t);
            self.rrc.set_timer_config(t);
            self.log.push(format!("{SIB1_UE_TIMERS_LOG}: T300 {} T301 {} T310 {} N310 {} T311 {} N311 {} T319 {} ms", t.t300, t.t301, t.t310, t.n310, t.t311, t.n311, t.t319));
        }
    }

    /// DCI 1_0 with P-RNTI and Short Messages (TS 38.331 V19.4.0 6.5, 5.2.2.2.2), monitored by a camped UE in every RRC state
    /// (the item radio delivers the paging occasions of the lab cell, N = T, Ns = 1). systemInfoModification: the SIB1 is
    /// re-acquired from the next BCCH modification boundary; etwsAndCmasIndication is logged (the lab cells schedule no SIB6-8).
    fn on_short_message_dci(&mut self, dci: &[u8]) {
        let Some(m) = self.mib.as_ref() else { return };
        let Some((ind, sm)) = crate::idle::paging::decode_short_message_dci(dci, crate::idle::paging::coreset0_rbs(m.coreset_zero)) else {
            self.log.push("rrc: DCI 1_0 P-RNTI undecodable".into());
            return;
        };
        if !crate::idle::paging::short_message_indicator(ind).1 {
            return;
        }
        self.short_messages = self.short_messages.wrapping_add(1);
        let frame = (self.now_ms() / 10) as u32;
        for e in crate::idle::paging::PagingUe::new().on_short_message(sm) {
            match e {
                crate::idle::paging::PagingEvent::SystemInfoModification => {
                    let at = crate::idle::si::next_modification_boundary(frame, self.bcch_modification_frames.max(1));
                    if self.si_acquire_from != Some(at) {
                        self.si_acquire_from = Some(at);
                        self.log.push(format!("{SI_MODIFICATION_LOG} at SFN {}: SIB1 re-acquisition from SFN {} ({:?})", frame % 1024, at % 1024, self.phase));
                    }
                }
                crate::idle::paging::PagingEvent::EtwsCmas => {
                    if self.short_messages % 64 == 1 {
                        self.log.push("rrc: Short Message etwsAndCmasIndication (no SIB6-8 scheduled by this cell)".into());
                    }
                }
                _ => {}
            }
        }
    }

    /// A PCCH Paging message (TS 38.331 V19.4.0 5.3.2.3) received in RRC_IDLE or RRC_INACTIVE. A PagingRecord with the stored
    /// fullI-RNTI (RRC_INACTIVE): RRC resume with resumeCause mt-Access (RAN paging, TS 23.502 V19.9.0 4.8.2.2a). A record with
    /// the UE's 5G-S-TMSI: forwarded to NAS (in RRC_INACTIVE after the actions upon going to RRC_IDLE with release cause
    /// "other"), which answers with a SERVICE REQUEST of service type "mobile terminated services" (TS 24.501 V19.8.0
    /// 5.6.2.2.1 a1) on a new RRC connection with establishmentCause mt-Access. Only the PCCH of the UE's own paging frame is
    /// monitored (TS 38.304 V19.3.0 7.1, `pcch_outside_po` counts the others); within the frame the item radio has one PO.
    fn on_pcch(&mut self, pcch: &[u8], slot: u32) -> Result<(), ModemError> {
        use crate::idle::paging::{PagingEvent, PagingState, PagingUe};
        let inactive = self.phase == ModemPhase::Inactive && !self.resuming;
        // an MO attempt barred by UAC (waiting for alleviation) does not stop the paging response: access category 0 is never
        // barred (TS 24.501 V19.8.0 Table 4.5.2.2, TS 38.331 5.3.14.2) and the held data goes in its Uplink data status
        let idle = self.phase == ModemPhase::Released && (self.service_pending.is_none() || self.uac_wait.is_some()) && self.idle_nas.is_none();
        if !(inactive || idle) {
            return Ok(());
        }
        let mut pg = PagingUe::new();
        pg.state = if inactive { PagingState::Inactive } else { PagingState::Idle };
        pg.s_tmsi = self.ue.mm_ref().guti.map(|g| (u64::from(g.amf_set & 0x3ff) << 38) | (u64::from(g.amf_pointer & 0x3f) << 32) | u64::from(g.tmsi));
        // TS 38.304 V19.3.0 7.1: one paging occasion per DRX cycle. PF: (SFN + PF_offset) mod T = (T div N) x (UE_ID mod N),
        // UE_ID = 5G-S-TMSI mod 1024, T = the shortest of the RRC_INACTIVE ran-PagingCycle, the UE specific DRX negotiated in
        // NAS and the SIB1 defaultPagingCycle. A PCCH outside the UE's paging frame is not monitored.
        if let (Some(pp), Some(st)) = (self.paging_params.as_ref(), pg.s_tmsi) {
            let mut cycles: Vec<u32> = if inactive { self.rrc.inactive_context().and_then(|c| [32u32, 64, 128, 256].get(c.ran_paging_cycle as usize).copied()).into_iter().collect() } else { vec![] };
            // the UE specific DRX negotiated in NAS (TS 24.501 V19.8.0 9.11.3.2A: 1..4 = 32 / 64 / 128 / 256 frames)
            cycles.extend(self.ue.mm_ref().negotiated_drx.and_then(|d| [32u32, 64, 128, 256].get(usize::from(d) - 1).copied()));
            let t = pp.t(&cycles);
            let sfn = (slot / (10 * crate::ue_rach::SLOTS_PER_MS)) % 1024;
            if !pp.is_paging_frame(sfn, t, crate::idle::paging::ue_id(st)) {
                self.pcch_outside_po += 1;
                return Ok(());
            }
        }
        pg.full_i_rnti = self.rrc.inactive_context().and_then(|c| c.full_i_rnti.get(..5).and_then(|b| b.try_into().ok()));
        let events = match pg.on_pcch(pcch) {
            Ok(e) => e,
            Err(e) => {
                self.log.push(format!("rrc: PCCH undecodable ({e:?})"));
                return Ok(());
            }
        };
        for ev in events {
            match ev {
                PagingEvent::RanPaging { resume_cause } => {
                    self.log.push(format!("{PAGED_LOG} (fullI-RNTI, RAN paging): RRC resume, resumeCause {resume_cause}"));
                    self.pagings_answered += 1;
                    return self.resume_with(resume_cause);
                }
                PagingEvent::CnPaging { s_tmsi, from_inactive, .. } => {
                    self.log.push(format!("{PAGED_LOG} (ng-5G-S-TMSI {s_tmsi:#014x}, CN paging{}): service request (mobile terminated services)", if from_inactive { ", from RRC_INACTIVE" } else { "" }));
                    self.pagings_answered += 1;
                    if from_inactive {
                        // 5.3.2.3: RRC_IDLE with release cause "other" (the Inactive AS context is gone, 5GMM-IDLE)
                        let now_ms = self.now_ms();
                        let acts = self.rrc.go_idle(now_ms, crate::rrc_proc::types::ReleaseCause::Other, None, None, true);
                        self.apply_rrc_actions(acts)?;
                    }
                    let held: Vec<u8> = self.held_ul.iter().map(|(p, _)| *p).collect();
                    self.service_pending = Some(held);
                    self.service_sent = false;
                    self.service_mt = true;
                    self.uac_wait = None; // the paging response (access category 0) carries the barred MO data
                    return self.connect_from_idle();
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// RRC connection establishment from RRC_IDLE on the cell the UE camps on (no new cell search when it is known).
    fn connect_from_idle(&mut self) -> Result<(), ModemError> {
        self.rach_procedures = 0;
        if self.cell.is_some() && !self.ntn_hold {
            self.access_cell()
        } else {
            self.phase = ModemPhase::CellSearch;
            Ok(())
        }
    }

    /// RRC connected (RRCSetup applied): send RRCSetupComplete carrying the
    /// Registration Request on SRB1.
    fn start_registration(&mut self) -> Result<(), ModemError> {
        // TS 38.331 V19.4.0 5.3.3.4 (RRCSetup received): T390 stopped for all access categories, barring alleviated (5.3.14.4)
        let stopped = self.uac.stop_all();
        if !stopped.is_empty() {
            self.uac_wait = None;
            self.log.push(format!("{UAC_ALLEVIATED_LOG} (RRCSetup: T390 stopped for access categories {stopped:?})"));
        }
        if let Some(nas) = self.idle_nas.take() {
            // an initial NAS message of a 5GMM timer (periodic registration) waited for this connection
            self.send_rrc(&UlDcch::RrcSetupComplete { transaction_id: 0, selected_plmn: 1, nas })?;
            self.phase = ModemPhase::Registering;
            self.log.push("rrc: RRCSetupComplete with the initial NAS message a 5GMM timer produced in RRC_IDLE".into());
            return Ok(());
        }
        if let Some(ul) = self.service_pending.clone().filter(|_| !self.service_sent && self.mobility_update.is_none()) {
            let sr = if self.service_mt { self.ue.service_request_mt(&ul) } else { self.ue.service_request(&ul) };
            if let Some(sr) = sr {
                self.send_rrc(&UlDcch::RrcSetupComplete { transaction_id: 0, selected_plmn: 1, nas: sr })?;
                self.phase = ModemPhase::Registering;
                self.service_sent = true;
                self.service_requests += 1;
                self.ul_requested = ul.clone();
                let what = if self.service_mt { SERVICE_REQUEST_MT_LOG } else { SERVICE_REQUEST_SENT_LOG };
                self.log.push(format!("{what}, Uplink data status {ul:?})"));
                return Ok(());
            }
            self.log.push(format!("nas: service request for {ul:?} not possible (5GMM state {:?}): held packets dropped", self.ue.mm_ref().state));
            self.service_pending = None;
            self.service_mt = false;
            self.held_ul.clear();
        }
        if let Some(ul) = self.mobility_update.take() {
            if let Some(reg) = self.ue.register_mobility(&ul) {
                self.send_rrc(&UlDcch::RrcSetupComplete { transaction_id: 0, selected_plmn: 1, nas: reg })?;
                self.phase = ModemPhase::Registering;
                self.mobility_updates += 1;
                self.ul_requested = ul.clone();
                self.log.push(format!("{MOBILITY_UPDATE_LOG} {ul:?}): PDU sessions kept"));
                return Ok(());
            }
            // not registered any more (e.g. a NAS procedure failed meanwhile): sessions released, initial registration
            self.ue.mm().sm.release_all_local();
            self.ue.mm().sec = None;
            self.ue.mm().guti = None;
            self.ue.guti = None;
        }
        let reg = self.ue.register().map_err(e(ModemError::Nas))?;
        self.send_rrc(&UlDcch::RrcSetupComplete { transaction_id: 0, selected_plmn: 1, nas: reg })?;
        self.phase = ModemPhase::Registering;
        self.log.push("rrc: RRCSetupComplete with Registration Request".into());
        Ok(())
    }

    /// A suitable cell was selected (SIB1, and on an NTN cell the GNSS fix and SIB19): start random access. While a
    /// re-establishment runs (T311) this is 5.3.7.3/5.3.7.4: RRCReestablishmentRequest (shortMAC-I over the source PCI / C-RNTI
    /// and this cell's identity) as the Msg3 CCCH SDU, T301. PCI and ARFCN are not known to the modem on this path (Q-W8b):
    /// 0 on both sides, like the gNB's lab cell.
    fn access_cell(&mut self) -> Result<(), ModemError> {
        if self.reest {
            let now_ms = self.now_ms();
            let info = crate::rrc_proc::ue::CellInfo { pci: 0, cell_identity: self.cell.as_ref().map_or(0, |c| c.cell_identity), arfcn_dl: 0, suitable: true };
            let acts = self.rrc.on_cell_selected(now_ms, info).map_err(e(ModemError::Rrc))?;
            self.apply_rrc_actions(acts)?;
            if self.reest_ccch.is_none() {
                return Ok(());
            }
            // the RRCReestablishment is integrity protected (not ciphered) with K_RRCint of K_gNB*, derived from the
            // nextHopChainingCount it carries (5.3.7.5): SRB1 reception reads the NCC before the check (on_dl_tb)
            self.log.push("rrc: RRCReestablishmentRequest (reestablishmentCause otherFailure) in Msg3, T301 running".into());
        }
        self.phase = ModemPhase::RandomAccess;
        self.begin_random_access()
    }

    fn begin_random_access(&mut self) -> Result<(), ModemError> {
        let cell = self.cell.clone().ok_or_else(|| ModemError::Rach(RachError::Sib1("no cell".into())))?;
        if !self.reest && !self.resuming && !self.rrc.timers().is_running(TimerId::T300) {
            // TS 38.331 5.3.3.2: T300 runs from the RRCSetupRequest until RRCSetup/RRCReject
            let now_ms = self.now_ms();
            let _ = self.rrc.connection_request(now_ms);
        }
        // TS 38.321 5.15.1: at the initiation of random access the active BWPs move to one with PRACH occasions
        if let Some(s) = self.bwp.as_mut().and_then(|b| b.on_random_access_initiated(u64::from(self.now))) {
            self.bwp_switches += 1;
            self.log.push(format!("mac: BWP switch at random access: DL BWP {}, UL BWP {} (usable from slot {})", s.dl, s.ul, s.usable_from));
        }
        let mut ra = RandomAccess::new(cell.rach);
        ra.ntn_offset_slots = self.ntn_rtt_slots;
        ra.set_ccch_sdu(if self.reest {
            self.reest_ccch
        } else if self.resuming {
            self.resume_ccch
        } else {
            None
        });
        // the RRCSetupComplete will carry the SERVICE REQUEST for pending uplink data (`start_registration`)
        ra.mo_data = !self.reest && !self.resuming && self.service_pending.is_some() && !self.service_sent && self.idle_nas.is_none() && self.mobility_update.is_none();
        ra.mt_access = ra.mo_data && self.service_mt;
        if self.serving_ntn && self.sib19_ta_report {
            // TS 38.331 V19.4.0 5.3.3.3 (RRCSetupRequest) / 5.3.7.4 (RRCReestablishmentRequest): ta-Report enabled and the UE
            // supports TA reporting -> indicate TA report initiation to lower layers; the MAC triggers a TAR (TS 38.321 5.4.8).
            // A new RRC connection on this cell: nothing reported to it yet (the MAC reset of 5.12 clears the Differential Koffset)
            self.tar.new_serving_cell();
            self.tar.trigger();
        }
        if let (true, Some(t)) = (self.tar.triggered, self.ntn_t_ta_ns()) {
            if let crate::mac::ta_report::TarAction::Include(crate::mac::ce::MacCe::TimingAdvanceReport { ta_slots }) = self.tar.on_pdu(Some(usize::MAX), t) {
                ra.tar_slots = Some(ta_slots);
            }
        }
        let f = self.entropy.as_mut().ok_or(ModemError::Rach(RachError::NoEntropy))?;
        ra.begin(f);
        self.ra = Some(ra);
        self.sync_ra()
    }

    /// Random access on the target SpCell of a reconfiguration with sync (TS 38.331 V19.4.0 5.3.5.5.2: "initiate the Random Access
    /// procedure on the SpCell"). With the rach-ConfigDedicated CFRA resource (SSB, ra-PreambleIndex) the MAC selects that
    /// preamble (TS 38.321 V19.4.0 5.1.2: contention-free, `ra_proc::Initiation::Dedicated`) and the procedure is complete at the
    /// first RAR with its RAPID (5.1.4: "the Random Access Preamble was not selected ... among the contention-based Random Access
    /// Preamble(s)"). Without a usable CFRA resource the access is contention-based: Msg3 carries the C-RNTI MAC CE of
    /// newUE-Identity and the PDCCH addressed to that C-RNTI resolves the contention (5.1.4 / 5.1.5, `RandomAccess::crnti_msg3`).
    /// The RACH configuration is the target cell's rach-ConfigCommon when the command's spCellConfigCommon carries one (an
    /// inter-gNB target, 5G session 12; it replaces the serving cell's from then on), else the serving cell's SIB1 one (the
    /// intra-gNB targets of the lab share the carrier). No uplink besides the random access until it completes
    /// (`poll_ul_item`); T304 keeps running.
    fn begin_handover_access(&mut self, cfra: Option<(u8, u8)>) -> Result<(), ModemError> {
        let Some(mut cell) = self.cell.clone() else {
            self.log.push("rrc: reconfiguration with sync without a serving cell configuration: no random access, T304 runs".into());
            return Ok(());
        };
        if let Some(r) = self.ho_rach.take() {
            match crate::ue_rach::RachParams::from_common(&r, cell.rach.msg3_delta_preamble_db) {
                Ok(p) => {
                    self.log.push(format!("{HANDOVER_TARGET_RACH_LOG}: {} contention-based preamble(s) per SSB of {}", p.layout.cb_per_ssb, p.layout.total));
                    cell.rach = p.clone();
                    if let Some(c) = self.cell.as_mut() {
                        c.rach = p;
                    }
                }
                Err(x) => self.log.push(format!("{HANDOVER_TARGET_RACH_LOG} not usable ({x:?}): the serving cell's is used")),
            }
        }
        let Some((_, c_rnti, _)) = self.ho_target else { return Ok(()) };
        // contention-free with a resource on an SSB the cell transmits (5.1.2: else contention-based selection)
        let cfra_ok = cfra.filter(|(s, _)| cell.rach.ssbs.contains(s));
        // TS 38.321 5.15.1: at the initiation of random access the active BWPs move to one with PRACH occasions
        if let Some(s) = self.bwp.as_mut().and_then(|b| b.on_random_access_initiated(u64::from(self.now))) {
            self.bwp_switches += 1;
            self.log.push(format!("mac: BWP switch at random access: DL BWP {}, UL BWP {} (usable from slot {})", s.dl, s.ul, s.usable_from));
        }
        let mut ra = RandomAccess::new(cell.rach);
        ra.ntn_offset_slots = self.ntn_rtt_slots;
        // the UE has a C-RNTI (newUE-Identity): a contention-based Msg3 carries the C-RNTI MAC CE, contention resolution is the
        // PDCCH addressed to it (TS 38.321 V19.4.0 5.1.4 / 5.1.5)
        ra.crnti_msg3 = Some(c_rnti);
        let f = self.entropy.as_mut().ok_or(ModemError::Rach(RachError::NoEntropy))?;
        match cfra_ok {
            Some((ssb, preamble)) => {
                ra.begin_with(crate::ra_proc::Initiation::Dedicated { per_ssb: vec![(ssb, preamble)] }, f);
                self.log.push(format!("mac: random access on the target SpCell: contention-free, SSB {ssb}, ra-PreambleIndex {preamble}"));
            }
            None => {
                ra.begin(f);
                self.log.push(format!("mac: random access on the target SpCell: contention-based (no usable CFRA resource: {cfra:?}), Msg3 with the C-RNTI MAC CE {c_rnti:#06x}"));
            }
        }
        self.ra = Some(ra);
        self.sync_ra()
    }

    /// The random access on the target SpCell completed successfully (TS 38.321 V19.4.0 5.1.4 contention-free / 5.1.6): RRC stops
    /// T304 (TS 38.331 V19.4.0 7.1.1), the source configuration is discarded, the RRCReconfigurationComplete submitted to lower
    /// layers for the target (5.3.5.3) goes now on SRB1 with the keys of K_gNB*.
    fn finish_handover(&mut self) -> Result<(), ModemError> {
        // contention-free (RAR with the dedicated RAPID) or contention-based (C-RNTI MAC CE, PDCCH on the C-RNTI)
        let how = self.ra.as_ref().is_some_and(|ra| matches!(ra.completion, Some(crate::ue_rach::RaCompletion::ContentionFree { .. })));
        let Some((pci, c_rnti, cfra)) = self.ho_target.take() else { return Ok(()) };
        let now_ms = self.now_ms();
        let stopped = self.rrc.on_random_access_success(now_ms);
        self.ra = None;
        self.handovers_completed += 1;
        let held = core::mem::take(&mut self.ho_held_dcch);
        self.log.push(format!(
            "{HANDOVER_DONE_LOG}: random access on PCI {pci} successfully completed ({}), T304 {}, C-RNTI {c_rnti:#06x}, {} held UL-DCCH message(s) (RRCReconfigurationComplete) sent",
            match (how, cfra) {
                (true, Some((_, p))) => format!("contention-free, preamble {p}"),
                _ => "contention-based, C-RNTI MAC CE".into(),
            },
            if stopped { "stopped" } else { "was not running" },
            held.len()
        ));
        for b in held {
            self.send_rrc_bytes(&b)?;
        }
        Ok(())
    }

    /// Move RA output to the uplink/log queues, derive the phase, and act on
    /// the outcome.
    fn sync_ra(&mut self) -> Result<(), ModemError> {
        self.sync_ra_with(None)
    }

    fn sync_ra_with(&mut self, outcome: Option<RaOutcome>) -> Result<(), ModemError> {
        let t_ta = self.ntn_t_ta_ns();
        if let Some(ra) = self.ra.as_mut() {
            self.ul_items.extend(ra.out.drain(..));
            self.log.extend(ra.log.drain(..));
            if core::mem::take(&mut ra.tar_sent) {
                // 5.4.8: a transmitted MAC PDU with the CE cancels all triggered reports
                let t = t_ta.unwrap_or_else(|| ra.tar_slots.map_or(0, |s| u64::from(s) * 1_000_000));
                self.tar.on_report_sent(t);
                self.tar_sent += 1;
            }
            if matches!(self.phase, ModemPhase::RandomAccess | ModemPhase::RrcSetup) {
                self.phase = if matches!(ra.state, RaState::AwaitContention { .. }) { ModemPhase::RrcSetup } else { ModemPhase::RandomAccess };
            }
        }
        if self.ho_target.is_some() {
            // random access on the target SpCell of a reconfiguration with sync (`begin_handover_access`)
            if self.ra.as_ref().is_some_and(|ra| matches!(ra.completion, Some(crate::ue_rach::RaCompletion::ContentionFree { .. } | crate::ue_rach::RaCompletion::CrntiResolved { .. }))) {
                return self.finish_handover();
            }
            if outcome == Some(RaOutcome::Problem) {
                // TS 38.331 V19.4.0 5.3.10.3: a random access problem while T304 runs is not a radio link failure (and no new
                // RRC connection is set up): the MAC stops, T304 expiry (5.3.5.8.3) decides
                self.ra = None;
                self.log.push("mac: random access problem on the target SpCell while T304 runs: waiting for T304".into());
            }
            return Ok(());
        }
        match outcome {
            Some(RaOutcome::Resolved { c_rnti }) if self.resuming => {
                // RRCResumeRequest answered by contention resolution: RRCResume follows on SRB1 (K_gNB*)
                self.c_rnti = c_rnti;
                self.ra = None;
                self.phase = ModemPhase::RrcSetup;
                self.log.push(format!("rrc: RRCResumeRequest contention resolved, C-RNTI {c_rnti:#06x}: waiting for RRCResume"));
            }
            Some(RaOutcome::Resolved { c_rnti }) => {
                // RRCReestablishmentRequest answered by contention resolution: RRCReestablishment follows on SRB1
                self.c_rnti = c_rnti;
                self.ra = None;
                self.phase = ModemPhase::RrcSetup;
                self.log.push(format!("rrc: RRCReestablishmentRequest contention resolved, C-RNTI {c_rnti:#06x}: waiting for RRCReestablishment"));
            }
            Some(RaOutcome::Connected { c_rnti, .. }) if self.resuming => {
                // RRCSetup in answer to RRCResumeRequest (TS 38.331 V19.4.0 5.3.13.7 -> 5.3.3.4: the UE discards the stored UE Inactive AS
                // context and indicates the fallback to upper layers). TS 24.501 V19.8.0 5.3.1.4: with pending uplink user data
                // and no pending NAS procedure the UE enters 5GMM-IDLE and starts a service request whose Uplink data status lists
                // the PDU sessions with user-plane resources before the fallback; without pending data, a mobility registration
                // update with that Uplink data status
                self.log.push(format!("{RESUME_FALLBACK_LOG}: Inactive AS context discarded"));
                self.resuming = false;
                self.resume_ccch = None;
                self.resume_k = None;
                let up_before: Vec<u8> = self.drbs.values().map(|d| d.pdu_session).collect();
                self.drbs.clear();
                // the RRCSetup came from this cell: the UE stays on it (its SIB1 configuration is the serving cell's, e.g. for
                // the random access of a later reconfiguration with sync)
                let cell = self.cell.take();
                self.recover_after_rlf();
                self.cell = cell;
                self.nas_after_resume_failure(up_before);
                self.c_rnti = c_rnti;
                self.ra = None;
                let now_ms = self.now_ms();
                let _ = self.rrc.go_idle(now_ms, crate::rrc_proc::types::ReleaseCause::RrcResumeFailure, None, None, true);
                self.rrc.set_cell_context(ConnContext { c_rnti, pci: 0, cell_identity: self.cell.as_ref().map_or(0, |c| c.cell_identity), arfcn_dl: 0 });
                let acts = self.rrc.on_rrc_setup(now_ms);
                self.apply_rrc_actions(acts)?;
                self.srb = Srb1Bearer::new(true, self.ul_tb_bytes);
                self.start_registration()?;
            }
            Some(RaOutcome::Connected { c_rnti, .. }) if self.reest => {
                // 5.3.3.4 (RRCSetup in answer to RRCReestablishmentRequest): the AS context is discarded; continue as after an
                // RLF without re-establishment (new registration)
                self.log.push("rrc: RRCSetup in answer to RRCReestablishmentRequest: AS context discarded".into());
                self.reest = false;
                self.reest_ccch = None;
                // connected to the cell that answered: keep its SIB1 configuration (session 11 fix: a later reconfiguration
                // with sync found no serving cell configuration and could not start the random access on the target)
                let cell = self.cell.take();
                self.recover_after_rlf();
                self.cell = cell;
                self.c_rnti = c_rnti;
                self.ra = None;
                let now_ms = self.now_ms();
                // leave the re-establishment state of the RRC entity (its RRC_IDLE actions are what recover_after_rlf did)
                let _ = self.rrc.go_idle(now_ms, crate::rrc_proc::types::ReleaseCause::RrcConnectionFailure, None, None, true);
                self.rrc.set_cell_context(ConnContext { c_rnti, pci: 0, cell_identity: self.cell.as_ref().map_or(0, |c| c.cell_identity), arfcn_dl: 0 });
                let acts = self.rrc.on_rrc_setup(now_ms);
                self.apply_rrc_actions(acts)?;
                self.srb = Srb1Bearer::new(true, self.ul_tb_bytes);
                self.start_registration()?;
            }
            Some(RaOutcome::Connected { c_rnti, .. }) => {
                self.c_rnti = c_rnti;
                self.ra = None;
                let now_ms = self.now_ms();
                // PCI and DL ARFCN are not known to the modem on this path (TBD, PROGRESS.md Q-W8b)
                self.rrc.set_cell_context(ConnContext { c_rnti, pci: 0, cell_identity: self.cell.as_ref().map_or(0, |c| c.cell_identity), arfcn_dl: 0 });
                let acts = self.rrc.on_rrc_setup(now_ms);
                self.apply_rrc_actions(acts)?;
                self.srb = Srb1Bearer::new(true, self.ul_tb_bytes);
                self.start_registration()?;
            }
            Some(RaOutcome::Problem) => {
                self.rach_procedures += 1;
                if self.rach_procedures >= MAX_RACH_PROCEDURES {
                    self.phase = ModemPhase::RachFailed;
                    self.ra = None;
                    self.log.push(format!("rrc: RRC connection establishment failed after {} random access procedures", self.rach_procedures));
                } else {
                    self.log.push(format!("rrc: restarting random access (procedure {}/{})", self.rach_procedures + 1, MAX_RACH_PROCEDURES));
                    self.begin_random_access()?;
                }
            }
            None => {}
        }
        Ok(())
    }

    /// Drive the 5GMM/5GSM timers (T3510, T3511, T3512, T3517, ...) from the L1 clock. PDUs a timer
    /// expiry produces (retransmissions, periodic registration) go out on SRB1 while RRC is connected;
    /// from RRC_IDLE they would need a new RRC connection (WP-18 idle mode), so they are logged and dropped.
    fn poll_nas(&mut self, now_ms: u64) -> Result<(), ModemError> {
        self.ue.set_time(now_ms);
        let pdus = self.ue.poll(now_ms);
        let connected = matches!(self.phase, ModemPhase::Registering | ModemPhase::AwaitingAsSecurity | ModemPhase::AsSecure | ModemPhase::SessionActive);
        for nas in pdus {
            if connected {
                self.log.push(format!("nas: timer expiry: {} byte NAS PDU sent on SRB1", nas.len()));
                self.send_rrc(&UlDcch::UlInformationTransfer { nas })?;
            } else if self.phase == ModemPhase::Released && self.idle_nas.is_none() && self.service_pending.is_none() {
                // an initial NAS message (periodic registration, T3512, TS 24.501 5.3.7) in RRC_IDLE: RRC connection for it
                self.log.push(format!("nas: timer expiry in RRC_IDLE: {} byte initial NAS message, RRC connection (mo-Signalling)", nas.len()));
                self.idle_nas = Some(nas);
                self.connect_from_idle()?;
            } else {
                self.log.push("nas: timer expiry in RRC_IDLE: PDU dropped (an RRC connection is being set up or none is possible)".into());
            }
        }
        Ok(())
    }

    /// L1 time (slot counter) advanced: run RAR window, contention timer and
    /// backoff.
    pub fn tick(&mut self, slot: u32) -> Result<(), ModemError> {
        self.now = slot;
        let now_ms = self.now_ms();
        if self.ltm.is_some() || self.cell_dtx.is_some() || self.lp_wus.is_some() || self.xr_drx.is_some() || self.aiml.is_some() {
            self.rel19_ticks += 1;
            if let Some(xr) = self.xr_drx.as_mut() {
                let now_us = u64::from(slot) * 500;
                xr.cycle_idx = (now_us * xr.fps) / xr.period_num_us;
            }
        }
        // entering RRC_IDLE / RRC_INACTIVE: acquire the camped cell's SIB1 (TS 38.331 V19.4.0 5.2.2.1)
        let idle = matches!(self.phase, ModemPhase::Released | ModemPhase::Inactive);
        if idle && !self.si_was_idle {
            self.si_acquire_from = Some(0);
        }
        self.si_was_idle = idle;
        let acts = self.rrc.tick(now_ms);
        self.apply_rrc_actions(acts)?;
        self.uac_tick(now_ms)?;
        // NTN: the serving satellite and the terminal move: recompute the TA and the uplink pre-compensation at 10 Hz from the
        // latest GNSS fix and the propagated SIB19 ephemeris (docs/ntn.md 7.1; a GEO with a fixed UE gives the same values)
        if self.serving_ntn && self.sib19.is_some() && self.now.wrapping_sub(self.ntn_recomputed_slot) >= 100 * crate::ue_rach::SLOTS_PER_MS {
            self.ntn_recomputed_slot = self.now;
            self.ntn_update()?;
        }
        let h = self.rrc.config.harq;
        if h != self.harq {
            self.harq = h;
            if let Some(h) = h {
                self.log.push(format!(
                    "mac: HARQ: {} DL / {} UL processes, DL feedback disabled {:#010x}, UL HARQ mode A {:#010x} (0 = mode B on all)",
                    h.dl_processes, h.ul_processes, h.dl_feedback_disabled, h.ul_mode_a
                ));
            }
        }
        if !self.rrc_connected() {
            self.bwp = None; // the dedicated configuration goes with the RRC connection
        } else if let Some(b) = self.bwp.as_mut() {
            if self.ra.is_none() {
                b.on_random_access_ended();
            }
            if let Some(s) = b.tick(u64::from(slot)) {
                self.bwp_switches += 1;
                self.log.push(format!("mac: bwp-InactivityTimer expired: DL BWP {}, UL BWP {} (usable from slot {})", s.dl, s.ul, s.usable_from));
            }
        }
        if self.rrc_connected() && slot.wrapping_sub(self.rlm_next) as i32 >= 0 {
            // radio link monitoring (RLM_* above): N310 out-of-sync indications start T310, its expiry is the RLF
            self.rlm_next = slot.wrapping_add(RLM_PERIOD_SLOTS);
            let t310 = self.rrc.t310_running();
            let eval_out = self.rlm_eval_out_slots();
            let ind = match self.rlm.as_mut() {
                // measured SS-SINR against Q_out / Q_in over the evaluation periods (TS 38.133 8.1.2.2)
                Some(e) => {
                    e.t310_running = t310;
                    e.poll(now_ms)
                }
                // a PHY without measurements: the reception gap stands for the link quality
                None if slot.wrapping_sub(self.rlm_last_dl) > eval_out => Some(crate::phy::rlm::Indication::OutOfSync),
                None => Some(crate::phy::rlm::Indication::InSync),
            };
            let acts = match ind {
                Some(crate::phy::rlm::Indication::OutOfSync) => {
                    self.rlm_out_of_sync = self.rlm_out_of_sync.wrapping_add(1);
                    if self.rlm.is_some() && self.rlm_out_of_sync % 16 == 1 {
                        self.log.push(format!("phy: radio link monitoring: out-of-sync (SS-SINR below Q_out {} cdB)", crate::phy::rlm::Q_OUT_SS_SINR_CDB));
                    }
                    self.rrc.on_out_of_sync(now_ms)
                }
                Some(crate::phy::rlm::Indication::InSync) => {
                    self.rlm_in_sync = self.rlm_in_sync.wrapping_add(1);
                    self.rrc.on_in_sync(now_ms)
                }
                None => Vec::new(),
            };
            self.apply_rrc_actions(acts)?;
        }
        self.poll_t430(slot);
        self.poll_nas(now_ms)?;
        for d in self.drbs.values_mut() {
            let ips = d.bearer.tick(slot);
            self.ip_in.extend(ips.into_iter().map(|p| (d.pdu_session, p)));
        }
        let outcome = match (self.ra.as_mut(), self.entropy.as_mut()) {
            (Some(ra), Some(f)) => ra.tick(slot, f),
            _ => None,
        };
        self.sync_ra_with(outcome)
    }

    /// Next uplink item for the PHY (L1 control, Msg1/Msg3, DCCH TBs).
    pub fn poll_ul_item(&mut self) -> Option<RadioItem> {
        if self.ul_sync_lost {
            // TS 38.321 5.2a: no uplink transmission on the serving cell (RACH, SR, UL-SCH) until UL synchronisation is obtained
            return None;
        }
        if let Some(i) = self.ul_items.pop_front() {
            return Some(i);
        }
        if self.ho_target.is_some() {
            // reconfiguration with sync in execution: the source is left, the target is accessed by the random access only
            // (Msg1 above); DCCH/DTCH wait for its completion (T304 running)
            return None;
        }
        let tb = self.ul_pop()?;
        let tb = self.add_pending_tar(tb);
        Some(RadioItem::new(ItemKind::UlDcch, tb).with_rnti(self.c_rnti))
    }

    /// One item from the PHY (BCCH, RAR, Msg4, DCCH TBs, L1 events).
    pub fn on_dl_item(&mut self, it: &RadioItem) -> Result<(), ModemError> {
        if it.slot.wrapping_sub(self.now) as i32 > 0 {
            self.now = it.slot;
        }
        // anything from the serving cell counts as in-sync for radio link monitoring
        self.rlm_last_dl = self.now;
        if it.kind == ItemKind::DlBcchBch {
            if let Some(q12) = crate::radio_if::info_ss_sinr(it.info) {
                // the SS/PBCH block is the RLM-RS (no RadioLinkMonitoringRS configured); its periodicity is the 20 ms the
                // UE assumes for the cell-defining block (TS 38.213 4.1) until ssb-periodicityServingCell says otherwise
                let now_ms = self.now_ms();
                self.rlm.get_or_insert_with(|| crate::phy::rlm::RlmEvaluator::new(self.ssb_period_ms, None)).on_rs_linear(now_ms, q12 * 16);
            }
        }
        match it.kind {
            ItemKind::DlBcchBch if self.phase == ModemPhase::CellSearch && self.mib.is_none() => {
                let m = decode_mib(&it.payload).map_err(ModemError::Rach)?;
                if m.cell_barred && !self.ntn_capable {
                    self.log.push("phy: MIB: cell barred, ignoring".into());
                    return Ok(());
                }
                // an NTN-capable UE reads SIB1 of a barred cell: cellBarredNTN decides (TS 38.331 5.2.2.4.2)
                self.mib_barred = m.cell_barred;
                self.ntn_hold = false;
                self.log.push(format!(
                    "phy: MIB received (SSB {}, SFN msb {}, CORESET#0 {}, SearchSpace#0 {})",
                    it.flags, m.system_frame_number_msb, m.coreset_zero, m.search_space_zero
                ));
                self.mib = Some(m);
            }
            // DCI 1_0 with P-RNTI carrying only Short Messages (TS 38.212 V19.4.0 7.3.1.2.1, indicator 10; no PDSCH)
            ItemKind::DlBcchDlSch if it.rnti == P_RNTI && it.flags == crate::idle::paging::SHORT_MESSAGE_ITEM_FLAG => self.on_short_message_dci(&it.payload),
            // PCCH on the DL-SCH of P-RNTI (TS 38.321 Table 7.1-1), monitored in RRC_IDLE and RRC_INACTIVE (TS 38.331 5.3.2.1)
            ItemKind::DlBcchDlSch if it.rnti == P_RNTI => self.on_pcch(&it.payload, it.slot)?,
            ItemKind::DlBcchDlSch if it.rnti == SI_RNTI && self.ntn_capable && matches!(crate::rrc::ntn::extract_sib19(&it.payload), Ok(Some(_))) => {
                if let Ok(Some(s)) = crate::rrc::ntn::extract_sib19(&it.payload) {
                    self.on_sib19(&s)?;
                }
            }
            // RRC_IDLE / RRC_INACTIVE on the camped cell: keep the stored SIB1's uac-BarringInfo current (TS 38.331 5.2.2.1: valid
            // SIB1 before an access attempt; 5.3.14.2 uses the latest received uac-BarringInfo)
            ItemKind::DlBcchDlSch if matches!(self.phase, ModemPhase::Released | ModemPhase::Inactive) && it.rnti == SI_RNTI && self.cell.is_some() => {
                let frame = (self.now_ms() / 10) as u32;
                if !self.si_acquire_from.is_some_and(|f| frame >= f) {
                    return Ok(()); // stored SIB1 valid: the repetition is not read
                }
                if let Some(v) = crate::idle::ue::decode_sib1(&it.payload) {
                    self.si_acquire_from = None;
                    self.bcch_modification_frames = bcch_modification_frames(&v).unwrap_or(self.bcch_modification_frames);
                    self.paging_params = crate::idle::paging::PagingParams::from_sib1(&v, 1, true).or(self.paging_params.clone());
                    self.log.push(format!("{SI_ACQUIRED_LOG} at SFN {} ({:?})", frame % 1024, self.phase));
                    self.apply_sib1_ue_timers(&it.payload);
                    let u = crate::idle::uac::UacInfo::from_sib1(&v);
                    if u != self.uac_info {
                        self.log.push(format!("rrc: SIB1 uac-BarringInfo {}", if u.is_some() { "updated" } else { "removed" }));
                        self.uac_info = u;
                    }
                }
            }
            ItemKind::DlBcchDlSch if self.phase == ModemPhase::CellSearch && self.mib.is_some() && it.rnti == SI_RNTI && !self.ntn_hold => {
                let cell = match CellConfig::from_sib1(&it.payload) {
                    Ok(c) => c,
                    Err(err) => {
                        self.log.push(format!("rrc: SIB1 undecodable: {err:?}"));
                        return Ok(());
                    }
                };
                let barred_ntn = crate::rrc::ntn::sib1_pdu_cell_barred_ntn(&it.payload).ok().flatten();
                self.paging_params = crate::idle::ue::decode_sib1(&it.payload).and_then(|v| crate::idle::paging::PagingParams::from_sib1(&v, 1, true));
                let now_ms = self.now_ms();
                let key = ((cell.cell_identity >> 16) as u32, (cell.cell_identity & 0xffff) as u16);
                if self.cell_exclusions.is_excluded(key.0, key.1, now_ms) {
                    // TS 38.304 V19.3.0 5.3.1: a cell treated as barred is not a candidate for 300 s
                    self.mib = None;
                    return Ok(());
                }
                if self.mib_barred && !crate::rrc::ntn::ntn_access_allowed(barred_ntn) {
                    self.log.push(format!("{CELL_EXCLUDED_LOG} (MIB cellBarred, cellBarredNTN {barred_ntn:?}): excluded for 300 s, back to cell search"));
                    self.cell_exclusions.exclude_cell(key.0, key.1, now_ms);
                    self.mib = None;
                    return Ok(());
                }
                if cell.mcc != self.mcc || cell.mnc != self.mnc {
                    self.log.push(format!("rrc: SIB1 PLMN {:?}-{:?} does not match the USIM PLMN, staying in cell search", cell.mcc, cell.mnc));
                    return Ok(());
                }
                // TS 38.304 V19.3.0 5.3.1: cellReservedForOperatorUse / OtherUse / FutureUse for this UE (Access Identity 0: not
                // 11 or 15) -> treated as barred, excluded for 300 s
                let status = crate::idle::ue::decode_sib1(&it.payload).and_then(|v| crate::idle::sel::CellStatus::from_sib1(false, self.mib.as_ref().is_none_or(|m| m.intra_freq_reselection_allowed), &v));
                if let Some(st) = status {
                    let plmn = crate::idle::Plmn::new(self.mcc, &self.mnc);
                    let id = crate::idle::sel::UeIdentity { ai_11_or_15: false, in_hplmn: true };
                    if let crate::idle::sel::CellAccess::Barred { .. } = crate::idle::sel::cell_access(&st, &plmn, id) {
                        self.log.push(format!("{CELL_EXCLUDED_LOG} (reserved: operator use {:?}, other use {}, future use {}): excluded for 300 s, back to cell search", st.plmns.iter().map(|(_, r)| *r).collect::<Vec<_>>(), st.reserved_other_use, st.reserved_future_use));
                        self.cell_exclusions.exclude_cell(key.0, key.1, now_ms);
                        self.mib = None;
                        return Ok(());
                    }
                }
                // band filter of cell search (docs/ntn.md 16.8, TS 38.331 5.2.2.4.2): the SIB1 band list (DL for TDD, UL for FDD)
                // must hold a band this UE supports
                let bands = sib1_access_bands(&it.payload).unwrap_or_default();
                let Some(band) = bands.iter().copied().find(|b| self.supported_bands.contains(b)) else {
                    self.log.push(format!("rrc: SIB1 frequencyBandList {bands:?}: no band this UE supports, back to cell search"));
                    self.mib = None;
                    return Ok(());
                };
                self.log.push(format!("rrc: SIB1 band n{band}"));
                self.log.push(format!(
                    "rrc: SIB1 received (PLMN {}{}{}-{}, TAC {}, cell {}, PRACH config {}, RAR window {} slots, preambleTransMax {})",
                    cell.mcc[0],
                    cell.mcc[1],
                    cell.mcc[2],
                    cell.mnc.iter().map(|d| d.to_string()).collect::<String>(),
                    cell.tac,
                    cell.cell_identity,
                    cell.rach.prach_configuration_index,
                    cell.rach.response_window_slots,
                    cell.rach.preamble_trans_max
                ));
                // NTN cell: SIB1 carries cellBarredNTN (the network always includes it in an NTN cell); NAS gets the access type
                // before the registration starts, so the satellite NAS timer set is latched (TS 24.501 4.23.3)
                self.serving_ntn = barred_ntn == Some(crate::rrc::ntn::CellBarredNtn::NotBarred);
                let acc = if self.serving_ntn { self.ntn_access } else { crate::nas_proc::ntn::AccessInfo::TERRESTRIAL };
                self.ue.mm().set_access(acc);
                if self.serving_ntn {
                    self.log.push(format!("{NTN_CELL_LOG} notBarred): NAS access {acc:?}"));
                }
                self.initial_bwp = sib1_initial_bwps(&it.payload);
                self.uac_info = crate::idle::ue::decode_sib1(&it.payload).and_then(|v| crate::idle::uac::UacInfo::from_sib1(&v));
                self.ul_carrier_hz = sib1_ul_carrier_hz(&it.payload);
                let p = sib1_ssb_period_ms(&it.payload).unwrap_or(20);
                if p != self.ssb_period_ms {
                    self.log.push(format!("phy: SS/PBCH block every {p} ms (SIB1 ssb-PeriodicityServingCell)"));
                    self.ssb_period_ms = p;
                    self.rlm = None; // a new RLM-RS period: the evaluator starts again
                }
                self.ntn_precomp_update();
                self.apply_sib1_ue_timers(&it.payload);
                self.cell = Some(cell);
                if self.serving_ntn && self.ntn_ue_gnb_rtt_s().is_none() {
                    // TS 38.300 16.14.2.2: no uplink on an NTN cell without a valid GNSS position and SIB19
                    self.ntn_hold = true;
                    self.log.push(format!("ntn: random access held until GNSS fix ({}) and SIB19 ({})", self.gnss.is_some(), self.sib19.is_some()));
                    return Ok(());
                }
                if !self.serving_ntn {
                    self.set_ntn_rtt_slots(0);
                    self.sib19 = None;
                    self.sib19_ta_report = false;
                    // TA reporting applies to an NTN serving cell (TS 38.321 5.4.8); a new cell has nothing reported yet
                    self.tar.new_serving_cell();
                    // a terrestrial serving cell has no T430 (TS 38.331 5.2.2.4.21 applies in an NTN cell)
                    self.t430_expiry = None;
                    self.ul_sync_lost = false;
                }
                self.access_cell()?;
            }
            ItemKind::DlPrachSent => {
                if let Some(ra) = self.ra.as_mut() {
                    ra.on_prach_sent(it);
                }
            }
            ItemKind::DlRar => {
                if let (Some(ra), Some(f)) = (self.ra.as_mut(), self.entropy.as_mut()) {
                    ra.on_rar(it, f);
                }
                self.sync_ra()?;
            }
            ItemKind::DlCcch => {
                let outcome = match (self.ra.as_mut(), self.entropy.as_mut()) {
                    (Some(ra), Some(f)) => ra.on_msg4(it, f),
                    _ => None,
                };
                self.sync_ra_with(outcome)?;
            }
            ItemKind::DlDcch if self.c_rnti != 0 && it.rnti == self.c_rnti => {
                if self.ho_target.is_some() && self.ra.as_mut().is_some_and(|ra| ra.on_pdcch_c_rnti(it)) {
                    // contention-based access on the target: the PDCCH addressed to the C-RNTI resolved the contention
                    self.sync_ra()?;
                }
                // a DL-SCH block on the C-RNTI stands for its PDCCH assignment (the item radio has no PDCCH): it restarts
                // bwp-InactivityTimer (TS 38.321 5.15.1)
                if let Some(b) = self.bwp.as_mut() {
                    b.on_pdcch_scheduling(u64::from(self.now));
                }
                self.on_dl_tb(&it.payload)?
            }
            _ => {}
        }
        Ok(())
    }

    /// Next uplink transport block for the PHY, if any.
    pub fn poll_ul(&mut self) -> Option<Vec<u8>> {
        self.ul_pop()
    }

    /// One transport block out of `ul`; uplink IP packets whose last block left are no longer pending.
    fn ul_pop(&mut self) -> Option<Vec<u8>> {
        let tb = self.ul.pop_front()?;
        self.ul_popped += 1;
        while self.ul_ip_pending.front().is_some_and(|p| p.2 <= self.ul_popped) {
            self.ul_ip_pending.pop_front();
        }
        Some(tb)
    }

    /// Everything queued in `ul` is dropped (MAC reset, release, re-establishment): no packet is pending any more.
    fn ul_discard(&mut self) {
        self.ul_popped += self.ul.len() as u64;
        self.ul.clear();
        self.ul_ip_pending.clear();
    }

    /// Queue the transport blocks of uplink IP packet `ip` of PDU session `psi` and remember it until its last block is out.
    fn ul_push_ip(&mut self, psi: u8, ip: Vec<u8>, tbs: Vec<Vec<u8>>) {
        self.ul.extend(tbs);
        let end = self.ul_popped + self.ul.len() as u64;
        self.ul_ip_pending.push_back((psi, ip, end));
    }

    /// User IP packet received over the PDU session.
    pub fn recv_ip(&mut self) -> Option<Vec<u8>> {
        self.ip_in.pop_front().map(|(_, p)| p)
    }

    /// User IP packet received over any PDU session, with its PDU session ID.
    pub fn recv_ip_tagged(&mut self) -> Option<(u8, Vec<u8>)> {
        self.ip_in.pop_front()
    }

    /// Number of DRBs the UE has configured (test and status helper).
    pub fn drb_count(&self) -> usize {
        self.drbs.len()
    }

    /// The DRB serving PDU session `psi`.
    fn drb_of(&self, psi: u8) -> Option<u8> {
        self.drbs.iter().find(|(_, d)| d.pdu_session == psi).map(|(id, _)| *id)
    }

    /// UE-requested establishment of PDU session `psi` (TS 24.501 6.4.1.2) with the DNN, S-NSSAI and session type of
    /// `p` (SSC mode / always-on of `p` are not applied per session). `Ok(false)` without AS security, when `psi` is not
    /// 1..=15 or the session is not inactive. PSI 1 is the session the modem establishes by itself after AS security.
    pub fn request_session(&mut self, psi: u8, p: &SessionProfile) -> Result<bool, ModemError> {
        if !matches!(self.phase, ModemPhase::AsSecure | ModemPhase::SessionActive) {
            return Ok(false);
        }
        let Ok(nas) = self.ue.request_pdu_session_on(psi, p.session_type, &p.dnn, Some(p.snssai.clone())) else { return Ok(false) };
        self.log.push(format!("nas: PDU session {psi} establishment requested (DNN {}, S-NSSAI {:?}, {:?})", p.dnn, p.snssai, p.session_type));
        self.send_rrc(&UlDcch::UlInformationTransfer { nas })?;
        Ok(true)
    }

    /// UE-requested release of PDU session `psi` (TS 24.501 6.4.3.2). `Ok(false)` when it is not active. The DRB is
    /// released by the network (RRCReconfiguration `drb-ToReleaseList`).
    pub fn release_session(&mut self, psi: u8) -> Result<bool, ModemError> {
        if self.c_rnti == 0 {
            return Ok(false);
        }
        let Ok(nas) = self.ue.release_pdu_session(psi) else { return Ok(false) };
        self.log.push(format!("nas: PDU session {psi} release requested"));
        self.send_rrc(&UlDcch::UlInformationTransfer { nas })?;
        Ok(true)
    }

    /// Join (`nas_mbs::OP_JOIN`) or leave a multicast MBS session on PDU session `psi` (TS 24.501 6.4.2.2, docs/mcptt.md 7).
    /// `Ok(false)` when there is no RRC connection or the session is not active.
    pub fn mbs(&mut self, psi: u8, op: u8, tmgi: crate::nas_mbs::Tmgi) -> Result<bool, ModemError> {
        if self.c_rnti == 0 {
            return Ok(false);
        }
        let Ok(nas) = self.ue.mbs(psi, op, tmgi) else { return Ok(false) };
        self.log.push(format!("nas: PDU session {psi} MBS {} TMGI {} requested", if op == crate::nas_mbs::OP_JOIN { "join" } else { "leave" }, tmgi.service_id_hex()));
        self.send_rrc(&UlDcch::UlInformationTransfer { nas })?;
        Ok(true)
    }

    /// Multicast MBS outcomes since the last call: (PDU session, MBS decision `nas_mbs::md`, rejection cause, MBS Service ID).
    pub fn take_mbs_events(&mut self) -> Vec<(u8, u8, u8, u32)> {
        self.ue.mbs_events.drain(..).collect()
    }

    /// Multicast MBS sessions PDU session `psi` has joined (Received MBS container, TS 24.501 6.3.2.3).
    pub fn session_mbs(&self, psi: u8) -> Vec<crate::nas_mbs::Tmgi> {
        self.ue.mm_ref().sm.sessions.get(&psi).map_or(vec![], |s| s.mbs.clone())
    }

    /// Every PDU session the 5GSM entity knows, by PDU session ID.
    pub fn sessions(&self) -> Vec<SessionInfo> {
        self.ue
            .mm_ref()
            .sm
            .sessions
            .values()
            .map(|s| SessionInfo { id: s.id, state: s.state, address: s.address.clone(), dnn: s.dnn.clone(), drb: self.drb_of(s.id).is_some(), cause: s.last_cause })
            .collect()
    }

    /// PDU session `psi` is active and has its DRB: user data can flow.
    /// P-CSCF IPv6 address of PDU session `psi` from the ePCO of its accept (TS 24.501 6.4.1.3), `None` when the request did not ask
    /// or the network gave none.
    pub fn session_pcscf(&self, psi: u8) -> Option<[u8; 16]> {
        self.ue.mm_ref().sm.sessions.get(&psi).and_then(|s| s.pcscf)
    }

    /// 5QIs of the QoS flows PDU session `psi` carries besides its default flow (authorized QoS flow descriptions of the accept /
    /// modification commands, TS 24.501 9.11.4.12; parameter 0x01 = 5QI, TS 24.501 table 9.11.4.12.1), in the order received.
    pub fn session_extra_5qis(&self, psi: u8) -> Vec<u8> {
        self.ue.mm_ref().sm.sessions.get(&psi).map_or(vec![], |s| s.flow_descs.iter().filter_map(|d| d.params.iter().find(|(id, _)| *id == 1).and_then(|(_, v)| v.first().copied())).collect())
    }

    /// Interface identifier the network gave PDU session `psi` (PDU address IE of an IPv6 / IPv4v6 accept, TS 24.501 9.11.4.10,
    /// TS 23.501 5.8.2.2.3), `None` before the accept or for an IPv4-only session.
    pub fn session_iid(&self, psi: u8) -> Option<[u8; 8]> {
        let a = &self.ue.mm_ref().sm.sessions.get(&psi)?.address;
        match (a.first(), a.len()) {
            (Some(2 | 3), n) if n >= 9 => a[1..9].try_into().ok(),
            _ => None,
        }
    }

    pub fn session_up(&self, psi: u8) -> bool {
        // PDU SESSION MODIFICATION PENDING (TS 24.501 6.1.3.2.1) is still an established session: user data keeps flowing while
        // a UE-requested modification (e.g. an MBS join, docs/mcptt.md 7.1) runs
        matches!(self.ue.mm_ref().sm.state(psi), crate::nas_proc::sm::PduState::Active | crate::nas_proc::sm::PduState::ModificationPending) && self.drb_of(psi).is_some()
    }

    /// Ask for SMS over NAS at the next registration ("SMS requested", TS 24.501 9.11.3.9A).
    pub fn request_sms(&mut self, on: bool) {
        self.ue.mm().sms_requested = on;
    }

    /// CP-PDUs that arrived in DL NAS TRANSPORT (payload container type SMS) for the SMS entity of the module.
    pub fn take_sms(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.ue.mm().sms_in)
    }

    /// Send a CP-PDU of the SMS entity in UL NAS TRANSPORT on SRB1 (TS 24.501 5.4.5.2). `Ok(false)` when SMS over NAS
    /// is not allowed or there is no RRC connection (a service request for MO SMS is not modelled).
    pub fn send_sms(&mut self, cp: &[u8]) -> Result<bool, ModemError> {
        if self.c_rnti == 0 {
            return Ok(false);
        }
        let Some(nas) = self.ue.mm().sms_uplink(cp) else { return Ok(false) };
        self.send_rrc(&UlDcch::UlInformationTransfer { nas })?;
        Ok(true)
    }

    /// Send a user IP packet over DRB1 (dropped before the session is up).
    pub fn send_ip(&mut self, packet: &[u8]) -> Result<bool, ModemError> {
        self.send_ip_on(1, packet)
    }

    /// Send a user IP packet over the DRB of PDU session `psi` (`Ok(false)`: no such session / DRB).
    /// In RRC_IDLE with the session active (5GMM-IDLE after an RRC release) the packet is held and a service request brings the
    /// user plane back (TS 24.501 V19.8.0 5.6.1.1, user data pending in 5GMM-IDLE; [`UeModem::wake_for_data`]); packets that arrive while it runs are held
    /// too. `Ok(true)` = sent or held.
    pub fn send_ip_on(&mut self, psi: u8, packet: &[u8]) -> Result<bool, ModemError> {
        if (self.phase == ModemPhase::Inactive || self.resuming) && self.drb_of(psi).is_some() {
            // RRC_INACTIVE: the DRB is suspended; the packet waits for the resume (TS 38.331 5.3.13.1: upper layers request the
            // resume for mobile originated data)
            if self.phase == ModemPhase::Inactive && !self.resuming && self.rrc.timers().is_running(TimerId::T302) {
                return Ok(false); // access barred while T302 runs (5.3.11), as in RRC_IDLE
            }
            if self.held_ul.len() >= SERVICE_HOLD_MAX {
                self.held_ul.pop_front();
            }
            self.held_ul.push_back((psi, packet.to_vec()));
            if !self.resuming {
                self.resume_for_data()?;
            }
            return Ok(true);
        }
        let Some(id) = self.drb_of(psi) else {
            let active = self.ue.mm_ref().sm.state(psi) == crate::nas_proc::sm::PduState::Active;
            if active && self.phase == ModemPhase::Released && self.rrc.timers().is_running(TimerId::T302) {
                // RRCRelease waitTime: T302 runs and access barring applies to all access categories but 0 and 2 (TS 38.331
                // V19.4.0 5.3.11). Deviation: the packet is dropped instead of held until T302 expiry (barring alleviation, 5.3.14.4)
                return Ok(false);
            }
            if active && self.up_expected.contains(&psi) && self.rrc_connected() {
                // the network accepted to re-establish this session's user plane, its DRB is on its way: hold the packet for it
                if self.held_ul.len() >= SERVICE_HOLD_MAX {
                    self.held_ul.pop_front();
                }
                self.held_ul.push_back((psi, packet.to_vec()));
                return Ok(true);
            }
            if active && matches!(self.phase, ModemPhase::AsSecure | ModemPhase::SessionActive) && !self.reest && !self.resuming && self.service_pending.is_none() {
                // 5GMM-CONNECTED with the session's user plane not established (e.g. after a paging response for signalling, or
                // a failed re-activation): SERVICE REQUEST on the existing NAS signalling connection (TS 24.501 V19.8.0 5.6.1.1 case e,
                // 5.6.1.2.1); the network sets the DRB up by RRCReconfiguration and the held packet follows
                let Some(sr) = self.ue.service_request_connected(&[psi]) else { return Ok(false) };
                self.send_rrc(&UlDcch::UlInformationTransfer { nas: sr })?;
                self.held_ul.push_back((psi, packet.to_vec()));
                self.service_pending = Some(vec![psi]);
                self.service_sent = true;
                self.service_mt = false;
                self.service_requests += 1;
                self.log.push(format!("{SERVICE_REQUEST_CONNECTED_LOG}, Uplink data status [{psi}])"));
                return Ok(true);
            }
            if active && (self.phase == ModemPhase::Released || self.service_pending.is_some()) {
                if self.held_ul.len() >= SERVICE_HOLD_MAX {
                    self.held_ul.pop_front();
                }
                self.held_ul.push_back((psi, packet.to_vec()));
                if self.phase == ModemPhase::Released {
                    self.wake_for_data(psi)?;
                } else if let Some(p) = self.service_pending.as_mut().filter(|p| !p.contains(&psi)) {
                    p.push(psi); // not sent yet: goes into the Uplink data status
                }
                return Ok(true);
            }
            return Ok(false);
        };
        let drb = self.drbs.get_mut(&id).expect("drb_of");
        let tbs = drb.bearer.send(packet).map_err(e(ModemError::Bearer))?;
        self.ul_push_ip(psi, packet.to_vec(), tbs);
        Ok(true)
    }

    /// Process one downlink transport block from the PHY.
    pub fn on_dl_tb(&mut self, tb: &[u8]) -> Result<(), ModemError> {
        match tb.first().map(|h| h & 0x3f) {
            Some(LCID_SRB1) if self.reest && !self.reest_srb1 => {
                // TS 38.331 5.3.7.5: K_gNB* (horizontal for the stored NCC, vertical from the NH chain of K_AMF otherwise) from
                // the nextHopChainingCount of the RRCReestablishment, then the integrity check with its K_RRCint
                let sec = self.rrc.security().cloned();
                let mut is_reestablishment = false;
                let keys = |sdu: &[u8]| -> Option<PdcpSecurity> {
                    let (alt, body) = crate::rrc_proc::msg::peek_dl_dcch(sdu).ok()?;
                    if alt != "rrcReestablishment" {
                        return None;
                    }
                    is_reestablishment = true;
                    let ncc = crate::rrc_proc::msg::crit_ies(&body, alt).ok()?.get("nextHopChainingCount")?.int()? as u8;
                    let n = crate::rrc_proc::ue::derive_security(sec.as_ref()?, ncc, 0, 0).ok()?;
                    Some(rrc_keys_for(&n.k_gnb, 0, sec.as_ref()?.integrity))
                };
                let r = self.srb.receive_keyed(tb, keys);
                let (msgs, replies) = match r {
                    Err(crate::srb1_bearer::Srb1BearerError::Pdcp(crate::pdcp::PdcpError::IntegrityFailure)) if !is_reestablishment => {
                        // not an RRCReestablishment (e.g. a stale SRB1 PDU from before the RLF): discarded, T301 keeps running
                        self.log.push("rrc: SRB1 PDU while waiting for RRCReestablishment discarded".into());
                        return Ok(());
                    }
                    Err(crate::srb1_bearer::Srb1BearerError::Pdcp(crate::pdcp::PdcpError::IntegrityFailure)) => {
                        // 5.3.7.5: the integrity check of the RRCReestablishment failed: RRC_IDLE (5.3.11, release cause RRC
                        // connection failure) at once, not at T301 expiry; recovery as after an RLF without re-establishment
                        self.log.push("rrc: RRCReestablishment integrity check failed: RRC_IDLE (RRC connection failure)".into());
                        self.reest = false;
                        self.reest_ccch = None;
                        self.recover_after_rlf();
                        // the RRC entity leaves the re-establishment (its RRC_IDLE actions are what recover_after_rlf did)
                        let now_ms = self.now_ms();
                        let _ = self.rrc.go_idle(now_ms, crate::rrc_proc::types::ReleaseCause::RrcConnectionFailure, None, None, true);
                        return Ok(());
                    }
                    r => r.map_err(e(ModemError::Bearer))?,
                };
                self.ul.extend(replies);
                for m in msgs {
                    self.on_rrc(&m)?;
                }
            }
            Some(LCID_SRB1) if self.phase == ModemPhase::AwaitingAsSecurity => {
                // TS 38.331 V19.4.0 5.3.4.3 / TS 33.501 V19.7.0 6.7.4: the SecurityModeCommand is integrity checked with
                // K_RRCint of the algorithm it indicates (any of the advertised NIA1-3), not a pre-armed NIA2
                let k = self.ue.k_gnb();
                let keys = |sdu: &[u8]| -> Option<PdcpSecurity> {
                    match crate::rrc_dcch::decode_dl_dcch(sdu).ok()? {
                        DlDcch::SecurityModeCommand { integrity, .. } if (1..=3).contains(&integrity) => Some(rrc_keys_for(&k?, 0, integrity)),
                        _ => None,
                    }
                };
                let (msgs, replies) = self.srb.receive_keyed(tb, keys).map_err(e(ModemError::Bearer))?;
                self.ul.extend(replies);
                for m in msgs {
                    self.on_rrc(&m)?;
                }
            }
            Some(LCID_SRB1) => {
                let (msgs, replies) = self.srb.receive(tb).map_err(e(ModemError::Bearer))?;
                self.ul.extend(replies);
                for m in msgs {
                    self.on_rrc(&m)?;
                }
            }
            Some(_) if self.reest => {} // suspended DRBs (TS 38.331 5.3.7.2) receive nothing until they resume
            Some(l) => {
                let now = self.now;
                if let Some(d) = self.drbs.values_mut().find(|d| d.lcid == l) {
                    let ips = d.bearer.receive_at(tb, now).map_err(e(ModemError::Bearer))?;
                    self.ip_in.extend(ips.into_iter().map(|p| (d.pdu_session, p)));
                }
            }
            _ => {} // padding-only or unknown logical channel
        }
        Ok(())
    }

    fn on_rrc(&mut self, rrc: &[u8]) -> Result<(), ModemError> {
        // RRC procedures of TS 38.331 clause 5 (reconfiguration, release,
        // capability enquiry, counter check, ...) go to the RRC entity; security
        // mode and NAS transfer stay with the dedicated handlers below.
        let now_ms = self.now_ms();
        if self.rrc_connected() {
            if let Some((tx, sync, ntn)) = crate::rrc_proc::msg::parse_reconfiguration_with_sync(rrc, 0) {
                self.ho_rach = crate::rrc_proc::msg::target_rach_config_common(rrc);
                return self.on_reconfiguration_with_sync(tx, &sync, ntn.as_ref());
            }
        }
        self.rrc.config.initial_bwp = self.initial_bwp;
        if let Ok(Some(acts)) = self.rrc.on_dl_dcch(now_ms, rrc, true) {
            return self.apply_rrc_actions(acts);
        }
        match decode_dl_dcch(rrc).map_err(e(ModemError::Rrc))? {
            DlDcch::DlInformationTransfer { nas, .. } => self.nas_downlink(&nas)?,
            DlDcch::SecurityModeCommand { transaction_id, ciphering, integrity } => {
                // any algorithm of the UE security capability this UE advertised (NEA0-3, NIA1-3; NIA0 only for emergency)
                if ciphering > 3 || !(1..=3).contains(&integrity) {
                    return Err(ModemError::Rrc(format!("unsupported AS algorithms NEA{ciphering} / NIA{integrity}")));
                }
                let k = self.ue.k_gnb().ok_or_else(|| ModemError::Nas("no K_gNB".into()))?;
                // the Complete is integrity protected (not ciphered) with the indicated algorithm; ciphering starts after it
                self.srb.set_security(rrc_keys_for(&k, 0, integrity));
                self.send_rrc(&UlDcch::SecurityModeComplete { transaction_id })?;
                self.srb.set_security(rrc_keys_for(&k, ciphering, integrity));
                // K_AMF roots the NH chain: an RRCReestablishment / handover with a new NCC derives K_gNB* vertically
                // (TS 33.501 6.9.2.1.1)
                self.rrc.set_as_security(k, ciphering, integrity, self.ue.k_amf());
                self.phase = ModemPhase::AsSecure;
                self.log.push(format!("rrc: AS security active (NIA{integrity}/NEA{ciphering})"));
                if self.ue.mm_ref().sm.state(1) == crate::nas_proc::sm::PduState::Active {
                    // kept by a mobility registration update: the network sets its DRB up (PDU Session Resource Setup)
                    let failed = &self.ue.mm_ref().reactivation_failed;
                    self.log.push(format!("nas: PDU session 1 kept (user plane {})", if failed.contains(&1) { "not re-established: PDU session reactivation result" } else { "re-established by the network" }));
                } else {
                    let req = self.ue.request_pdu_session_of_type(self.session_type).map_err(e(ModemError::Nas))?;
                    self.send_rrc(&UlDcch::UlInformationTransfer { nas: req })?;
                }
            }
        }
        Ok(())
    }
}

/// BCCH modification period (frames) of a decoded SIB1: modificationPeriodCoeff x defaultPagingCycle (TS 38.331 V19.4.0 5.2.2.2.2).
fn bcch_modification_frames(sib1: &crate::rrc::engine::V) -> Option<u32> {
    let d = sib1.path("servingCellConfigCommon.downlinkConfigCommon")?;
    let c = d.path("bcch-Config.modificationPeriodCoeff")?.int()? as usize;
    let t = d.path("pcch-Config.defaultPagingCycle")?.int()? as usize;
    crate::idle::si::modification_period_frames(c, t)
}
