//! Event-driven network side for one UE: PHY (PUSCH/PDSCH via `SimPhy`),
//! gNB (RRC relay, SRB1/DRB1, GTP-U), SCTP/NGAP N2, and the 5G core. It
//! consumes uplink transport blocks from a UE modem (e.g. modem firmware
//! running in its own VM) and produces downlink transport blocks, so the UE
//! side can be any implementation that speaks MAC transport blocks.
//!
//! Cell broadcast and random access (TS 38.321 5.1, TS 38.331 5.3.3): the
//! gNB broadcasts MIB and SIB1, detects the PRACH preamble, answers with a
//! RAR (TC-RNTI, Msg3 grant, TA), receives Msg3 (RRCSetupRequest) and sends
//! Msg4 (UE Contention Resolution Identity + RRCSetup). Only then does the
//! RRC/NAS flow below begin. The PHY seam is `radio_if::RadioItem`:
//! `on_ul_item` / `poll_dl_item` / `tick` are the whole radio interface.
//!
//! The gNB starts NGAP Initial Context Setup and RRC SecurityModeCommand
//! once the core has received Registration Complete, sets up DRB1 when the
//! core installs the UPF session, and relays user IP packets to/from N6.

use alloc::collections::VecDeque;

use crate::aka::Subscriber;
use crate::core_plane::{CorePlane, InProcessPlane, N3Session};
use crate::drb_bearer::{DrbBearer, GnbUserPlane, LCID_DRB1};
use crate::gnb_sib1::{build_lab_sib1_bcch, lab_rach_config_common};
use crate::mac::{
    compute_ra_rnti, decode_msg3_ccch_mac_pdu, encode_msg4_mac_pdu, encode_random_access_response_transport_block, RandomAccessResponse,
};
use crate::phy::prach::{detect_sib1_short_prach_preambles, generate_sib1_short_prach_preamble};
use crate::phy::{
    decode_rrc_setup_request, encode_initial_rrc_setup, Complex64, InitialUeIdentity, Sib1RachConfigCommon,
};
use crate::radio_if::{ItemKind, RadioItem, SI_RNTI};
use crate::kdf5g::{k_as, AsKeyType};
use crate::nas::InitialRegistrationIdentity;
use crate::ngap::{encode_initial_ue_message, encode_plmn, NgapInitialUeMessage, RrcEstablishmentCause};
use crate::ngap_context::{
    decode_initial_context_setup_request, encode_initial_context_setup_response,
};
use crate::ngap_nas::{cell_location, decode_ngap_ue_message, encode_uplink_nas_transport, NgapUeMessage};
use crate::ngap_pdu_session::{
    classify, decode_pdu_session_resource_setup_request, encode_pdu_session_resource_setup_response, GtpTunnel,
    PduSessionResourceSetupResponse,
};
use crate::ngap_setup::{BroadcastPlmn, NgSetupRequest, PagingDrx, Snssai, SupportedTa};
use crate::pdcp::PdcpSecurity;
use crate::rrc_dcch::{decode_ul_dcch, encode_dl_dcch, DlDcch, UlDcch};
use crate::rrc_proc::gnb::{DrbSpec, GnbCell, GnbEvent, ReconfigRequest, ReleaseRequest, RrcGnb};
use crate::radio_phy::{AirEnv, RadioPhy};
use crate::sim_network::{SimNetworkError, SimPhy};
use crate::srb1_bearer::{Srb1Bearer, LCID_SRB1};

/// N2 handover between two RanCores through the AMF (5G session 13).
#[path = "ran_core_n2.rs"]
mod n2;
pub use n2::{N2_ADMITTED_LOG, N2_COMMAND_LOG, N2_LOG, N2_NOTIFY_LOG, N2_RELEASED_LOG, N2_REQUIRED_LOG};

/// RAN UE NGAP ID of the UE of a single-UE `RanCore` (a multi-UE cell gives every UE leg its own, `set_ue_identity`).
const RAN_UE: u32 = 1;
/// AMF UE NGAP ID the lab AMF assigns to RAN UE NGAP ID `ran` (`amf::amf_ue_id`).
const fn amf_ue_of(ran: u32) -> u64 {
    0x1_0000 + ran as u64
}
/// Duration of one radio slot (30 kHz SCS) in microseconds.
const SLOT_US: u64 = 500;

type R<T> = Result<T, SimNetworkError>;

/// MIB repetition (SSB periodicity 20 ms = 40 slots at 30 kHz) and SIB1
/// repetition (160 ms = 320 slots, TS 38.331 5.2.1.2 default) while no UE is
/// connected.
const MIB_PERIOD_SLOTS: u32 = 40;
const SIB1_PERIOD_SLOTS: u32 = 320;
/// Modeled gNB scheduling delay between Msg1/Msg3 and the DL response (slots).
const DL_RESPONSE_DELAY_SLOTS: u32 = 2;
/// First TC-RNTI the gNB assigns (the modeled PUSCH/PDSCH scrambling uses a
/// fixed RNTI, see `SimPhy`); later attempts get the next value.
const FIRST_TC_RNTI: u16 = 0x4601;
/// PRACH occasion the modeled accelerator uses: configuration index 67,
/// subframe 9 slot 1 (t_id 19), first symbol 0, f_id 0, normal UL carrier.
const PRACH_S_ID: u8 = 0;
const PRACH_T_ID: u8 = 19;

/// Pack the 24 MIB bits (one per byte, MSB first) into the 3-byte BCCH-BCH TB.
pub fn pack_mib_bits(bits: &[u8; 24]) -> [u8; 3] {
    let mut o = [0u8; 3];
    for (i, b) in bits.iter().enumerate() {
        o[i / 8] |= (b & 1) << (7 - i % 8);
    }
    o
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
enum GnbRa {
    Idle,
    AwaitMsg3 { tc_rnti: u16 },
    Connected,
}

/// S-NSSAIs the lab cell supports in its TA (NG Setup Slice Support List, TS 38.413 9.3.1.17): SST 1 (the handheld's
/// slice), SST 1 / SD 00fa01, the FWA slice for home routers (docs/core-network.md 15.1), and SST 2 / SD 4d4358, the
/// mission-critical slice of push to talk (`fw_session::MC_SLICE`, docs/mcptt.md 9).
pub fn lab_cell_slices() -> Vec<Snssai> {
    let mc = crate::fw_session::MC_SLICE.1.unwrap_or(0).to_be_bytes();
    vec![Snssai { sst: 1, sd: None }, Snssai { sst: 1, sd: Some([0x00, 0xfa, 0x01]) }, Snssai { sst: crate::fw_session::MC_SLICE.0, sd: Some([mc[1], mc[2], mc[3]]) }]
}

/// The lab cell as RRC sees it. TBD: the physical cell identity and DL ARFCN
/// are not modelled by `SimPhy` (PROGRESS.md Q-W8b); they only enter the
/// K_gNB* derivation of re-establishment/resume.
fn lab_gnb_cell() -> GnbCell {
    GnbCell { pci: 0, cell_identity: 1, arfcn_dl: 0 }
}

/// Identity of the cell a `RanCore` serves (NG Setup, SIB1, Initial UE Message, UL NAS location). `CellIdentity::lab()` is
/// the terrestrial lab cell; a second gNB in the same core (the regenerative GEO satellite gNB, docs/ntn.md 16.5) needs its
/// own gNB-ID, NR cell identity and a TAC different from every terrestrial TAC (TS 23.501 5.4.10).
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct CellIdentity {
    pub gnb_id: u32,
    pub gnb_id_bits: u8,
    /// 36-bit NR cell identity (gNB-ID in the leading `gnb_id_bits`).
    pub nci: u64,
    /// 24-bit TAC.
    pub tac: u32,
    pub ran_node_name: String,
    /// NR NTN cell: `RAT-Information` of its TA in NG Setup (TS 38.413 9.3.1.125), `NR NTN TAI Information` in the Initial UE
    /// Message (9.3.3.53), SIB1 `cellBarredNTN = notBarred` with the SIB19 scheduling entry, MIB `cellBarred = barred` and the
    /// SIB19 SystemInformation broadcast.
    pub ntn: Option<NtnCell>,
}

/// The NTN part of a [`CellIdentity`].
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NtnCell {
    pub rat: crate::ngap::ntn::RatInformation,
    pub sib19_scheduling: crate::rrc::ntn::Sib19Scheduling,
    /// BCCH-DL-SCH SystemInformation carrying SIB19 (`rrc::ntn::encode_system_information_sib19`), broadcast every
    /// `si-Periodicity` (rf256 = 2.56 s by default) and in the first slot.
    pub sib19_pdu: Vec<u8>,
    /// The NTN carrier (band table `sw_ntn_geo::band`, docs/ntn.md 4.1): SIB1 frequency information, MIB SCS / k_SSB, the
    /// band of the UE capability enquiry.
    pub carrier: NtnCarrierConfig,
}

/// The inputs of a `sw_ntn_geo::band::Carrier` (snapshot-able primitives; the carrier is re-derived from the band table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct NtnCarrierConfig {
    pub band: u16,
    pub dl_arfcn: u32,
    pub ul_arfcn: u32,
    pub scs_khz: u16,
    pub bw_mhz: u16,
    pub ssb_scs_khz: u16,
}

impl NtnCarrierConfig {
    pub fn of(c: &sw_ntn_geo::band::Carrier) -> NtnCarrierConfig {
        NtnCarrierConfig { band: c.band, dl_arfcn: c.dl_arfcn, ul_arfcn: c.ul_arfcn, scs_khz: c.scs_khz, bw_mhz: c.bw_mhz, ssb_scs_khz: c.ssb_scs_khz }
    }
    pub fn carrier(&self) -> Result<sw_ntn_geo::band::Carrier, String> {
        sw_ntn_geo::band::Carrier::new(self.band, self.dl_arfcn, self.ul_arfcn, self.scs_khz, self.bw_mhz, self.ssb_scs_khz).map_err(|e| format!("NTN carrier n{}: {e:?}", self.band))
    }
    /// The round-1 n256 carrier (DL 2185 MHz, UL 1995 MHz, 30 kHz, 10 MHz, SSB 15 kHz).
    pub const N256: NtnCarrierConfig = NtnCarrierConfig { band: 256, dl_arfcn: 437_000, ul_arfcn: 399_000, scs_khz: 30, bw_mhz: 10, ssb_scs_khz: 15 };
}

impl CellIdentity {
    /// The terrestrial lab cell: gNB-ID 1 (22 bits), NCI 1, TAC 1.
    pub fn lab() -> CellIdentity {
        CellIdentity { gnb_id: 1, gnb_id_bits: 22, nci: 1, tac: 1, ran_node_name: "iron5g-gnb".into(), ntn: None }
    }
    /// The NG Setup Request of this cell for `plmn` (encoded PLMN): one TA (the cell's TAC) with the lab slices; an NTN cell
    /// adds `RAT-Information` [`CellIdentity::ng_setup_rat`] when encoding (`encode_ng_setup_request_rat`).
    pub fn ng_setup_request(&self, plmn: [u8; 3]) -> NgSetupRequest {
        NgSetupRequest {
            plmn,
            gnb_id: self.gnb_id,
            gnb_id_bits: self.gnb_id_bits,
            ran_node_name: Some(self.ran_node_name.clone()),
            supported_tas: vec![SupportedTa { tac: self.tac_bytes(), plmns: vec![BroadcastPlmn { plmn, slices: lab_cell_slices() }] }],
            default_paging_drx: PagingDrx::V128,
        }
    }

    /// RAT Information per TA of [`CellIdentity::ng_setup_request`].
    pub fn ng_setup_rat(&self) -> Vec<Option<crate::ngap::ntn::RatInformation>> {
        vec![self.ntn.as_ref().map(|n| n.rat)]
    }

    fn tac_bytes(&self) -> [u8; 3] {
        let b = self.tac.to_be_bytes();
        [b[1], b[2], b[3]]
    }
}

fn err<E: core::fmt::Debug>(what: &'static str) -> impl Fn(E) -> SimNetworkError {
    move |e| SimNetworkError(format!("{what}: {e:?}"))
}

/// A PDU session whose DRB is being set up by RRCReconfiguration: the NGAP
/// PDU Session Resource Setup Response follows RRCReconfigurationComplete
/// (TS 38.413 8.2.1).
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct PendingSession {
    amf_ue_ngap_id: u64,
    ran_ue_ngap_id: u32,
    pdu_session_id: u8,
    qfi: u8,
    dl_teid: u32,
    ul_teid: u32,
}

/// One gNB DRB and the N3 tunnel of the PDU session it serves (docs/m2d.md 11.4).
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct GnbDrb {
    bearer: DrbBearer,
    up: GnbUserPlane,
    lcid: u8,
    pdu_session_id: u8,
}

/// An intra-gNB handover in execution ([`RanCore::start_handover`]): the RRCReconfiguration with reconfigurationWithSync is out,
/// the UE's access to the target SpCell (and its RRCReconfigurationComplete) pending.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct GnbHandover {
    target_pci: u16,
    new_c_rnti: u16,
    /// ra-PreambleIndex of the rach-ConfigDedicated CFRA resource (`None`: contention-based access).
    preamble: Option<u8>,
    /// Transaction of the RRCReconfiguration (its Complete ends the handover).
    tx: u8,
    /// AS security of the target (K_gNB* for the target PCI, TS 33.501 V19.7.0 6.9.2.3.1).
    sec: crate::rrc_proc::ue::AsSecurity,
    /// The UE accessed the target (dedicated preamble received): bearers and C-RNTI switched.
    accessed: bool,
    /// The command carried the target cell's NTN-Config (spCellConfigCommon ntn-Config-r17).
    ntn: bool,
}

/// Prefix of every gNB log line of the intra-gNB handover (swm2d log whitelist, gate markers).
pub const HANDOVER_LOG: &str = "gNB: handover";
/// Log line (prefix) of the handover command sent.
pub const HANDOVER_COMMAND_LOG: &str = "gNB: handover: RRCReconfiguration with reconfigurationWithSync";
/// Log line (prefix) of the UE's access to the target SpCell (dedicated preamble, or Msg3 with its C-RNTI MAC CE).
pub const HANDOVER_ACCESS_LOG: &str = "gNB: handover: target accessed";
/// Log line (prefix) of the completed handover (RRCReconfigurationComplete on the target keys).
pub const HANDOVER_COMPLETE_LOG: &str = "gNB: handover complete";
/// ra-PreambleIndex the lab gNB gives as the CFRA resource of a handover. MODEL (lab choice, PROGRESS Q-R19-7): the lab
/// RACH-ConfigCommon (`gnb_sib1::lab_rach_config_common`) leaves totalNumberOfRA-Preambles and ssb-perRACH-OccasionAndCB-
/// PreamblesPerSSB absent, so all 64 preambles are contention-based and no range is reserved for contention-free access; the
/// last index is used (one UE per gNB leg: no collision with another UE's contention-based choice).
pub const LAB_HO_CFRA_PREAMBLE: u8 = 63;

/// Prefix of every gNB log line of the inter-gNB (Xn) handover (swm2d log whitelist, gate markers).
pub const XN_LOG: &str = "gNB: Xn handover";
/// Security Result of every DRB of this gNB (TS 38.413 V19.4.0 9.3.1.59): (integrity, confidentiality) protection result,
/// 0 performed / 1 not-performed. DRBs are ciphered with 128-NEA2 and carry no UP integrity protection (PdcpSecurity integrity 0).
pub const UP_SECURITY_RESULT: (u16, u16) = (1, 0);
/// Log of a PDU session refused because its UP security policy requires integrity protection (TS 38.413 V19.4.0 8.2.1.2).
/// Log of an Initial Context Setup refused for want of a common AS integrity algorithm (TS 38.413 V19.4.0 8.3.1.3).
pub const ICS_ALGORITHM_FAILURE_LOG: &str = "gNB: INITIAL CONTEXT SETUP FAILURE: no AS algorithm in common with the UE security capabilities";
/// The gNB got the PDU Session Resource Modify Confirm of its Modify Indication (TS 38.413 V19.4.0 8.2.5.2).
pub const MODIFY_CONFIRM_RX_LOG: &str = "gNB: PDU Session Resource Modify Confirm";
pub const UP_INTEGRITY_REJECT_LOG: &str = "gNB: PDU Session Resource Setup refused: UP integrity protection required, not possible here (up-integrity-protection-not-possible)";
/// Source: XnAP HANDOVER REQUEST sent.
pub const XN_REQUEST_LOG: &str = "gNB: Xn handover: HANDOVER REQUEST to the target";
/// Target: HANDOVER REQUEST admitted, HANDOVER REQUEST ACKNOWLEDGE with the HandoverCommand sent.
pub const XN_ADMITTED_LOG: &str = "gNB: Xn handover: HANDOVER REQUEST admitted";
/// Source: the target's RRCReconfiguration (HandoverCommand of the HANDOVER REQUEST ACKNOWLEDGE) sent to the UE.
pub const XN_COMMAND_LOG: &str = "gNB: Xn handover: HandoverCommand of the target sent to the UE";
/// Source: downlink user data forwarded to the target (count in the line).
pub const XN_FORWARD_LOG: &str = "gNB: Xn handover: downlink forwarded to the target";
/// Target: NGAP PATH SWITCH REQUEST sent (after the RRCReconfigurationComplete).
pub const XN_PATH_SWITCH_LOG: &str = "gNB: Xn handover: PATH SWITCH REQUEST";
/// Target: PATH SWITCH REQUEST ACKNOWLEDGE received ({NH, NCC} stored), XnAP UE CONTEXT RELEASE to the source.
pub const XN_PATH_SWITCH_ACK_LOG: &str = "gNB: Xn handover: PATH SWITCH REQUEST ACKNOWLEDGE";
/// Source: XnAP UE CONTEXT RELEASE received, the UE context released locally.
pub const XN_RELEASED_LOG: &str = "gNB: Xn handover: UE CONTEXT RELEASE from the target";
/// TEID of the in-process Xn-U downlink forwarding of PDU session `psi` (MODEL: the forwarding tunnel of
/// dataForwardingInfoFromTarget is not encoded in the HANDOVER REQUEST ACKNOWLEDGE, TS 38.423 not cached: PROGRESS Q-R19-9).
pub const fn xn_forward_teid(psi: u8) -> u32 {
    0x5857_0000 | psi as u32
}

/// UE-context facts of the NG association that a source gNB passes to an Xn target (from the Initial Context Setup and the
/// PDU Session Resource Setup Requests; not in the state snapshot).
#[derive(Debug, Clone, Default)]
struct XnUeFacts {
    amf_ue: Option<u64>,
    /// GUAMI: PLMN, AMF region ID, AMF set ID, AMF pointer.
    guami: Option<([u8; 3], u8, u16, u8)>,
    /// NGAP UE security capabilities (NR EA, NR IA, E-UTRA EA, E-UTRA IA).
    sec_cap: (u16, u16, u16, u16),
    /// Per PSI: (SST, SD, 5QI, UPF N3 address, PDU session type index of XnAP PDUSessionType).
    sessions: alloc::collections::BTreeMap<u8, (u8, Option<[u8; 3]>, u8, [u8; 4], u16)>,
    /// Per PSI: the UE's UP security policy (integrity, confidentiality protection indication) from the SMF's Security
    /// Indication or the Xn source (TS 33.501 V19.7.0 6.6.1); forwarded in XnAP and in the Path Switch Request.
    up_policy: alloc::collections::BTreeMap<u8, (u8, u8)>,
}

/// Source side of an Xn handover in preparation / execution.
#[derive(Debug, Clone)]
struct XnSource {
    target_pci: u16,
    /// HandoverCommand sent to the UE: downlink user data goes to the target from now on.
    command_sent: bool,
    forwarded: u32,
    /// N2 handover (HANDOVER REQUIRED sent): the AMF's UE Context Release Command ends it at the source.
    n2: bool,
}

/// Target side of an Xn handover: the UE context admitted, the path switch pending.
#[derive(Debug, Clone)]
struct XnTarget {
    source_ue: u32,
    amf_ue: u64,
    path_switch_sent: bool,
    /// The UE context came with an NGAP HANDOVER REQUEST (N2 handover): HANDOVER NOTIFY instead of the path switch.
    n2: bool,
}

/// LCID of DRB `drb_id` (DRB1 = LCID 4, `LCID_DRB1`; TS 38.321 table 6.2.1-1).
const fn drb_lcid(drb_id: u8) -> u8 {
    LCID_DRB1 - 1 + drb_id
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]

pub struct RanCore {
    /// N2/N3/N6 towards the 5G core: in-process or the network fabric.
    #[cfg_attr(feature = "snap", snap(with = "crate::snapshot::plane"))]
    plane: Box<dyn CorePlane>,
    /// The radio slot counter drives the plane's clock (500 us per `tick`);
    /// a host that owns simulated time turns this off and calls `advance_plane`.
    slot_clock_drives_plane: bool,
    next_dl_teid: u32,
    mcc: [u8; 3],
    mnc: Vec<u8>,
    /// The air interface below MAC: `SimPhy` (default) or `OranPhy`.
    #[cfg_attr(feature = "snap", snap(with = "crate::snapshot::phy"))]
    pub phy: Box<dyn RadioPhy>,
    srb: Srb1Bearer,
    /// DRBs by DRB identity, one per PDU session.
    drbs: alloc::collections::BTreeMap<u8, GnbDrb>,
    /// RRC procedures for the connected UE (TS 38.331 clause 5, gNB side).
    pub rrc: RrcGnb,
    /// PDU sessions whose DRB awaits RRCReconfigurationComplete, by DRB identity.
    pending_sessions: alloc::collections::BTreeMap<u8, PendingSession>,
    /// AS (ciphering, integrity) algorithms in use for the UE (TS 33.501 V19.7.0 6.7.3): selected at Initial Context Setup and
    /// on an Xn or N2 target (both through `xn_admit`) from the same priority lists; (2, 2) = 128-NEA2 / NIA2 before that.
    as_algs: (u8, u8),
    /// PDU Session Resource Release Commands waiting for the RRCReconfigurationComplete of their DRB release (TS 38.413 8.2.2):
    /// (AMF UE NGAP ID, RAN UE NGAP ID, PSIs).
    pending_releases: alloc::collections::VecDeque<(u64, u32, Vec<u8>)>,
    /// PDU Session Aggregate Maximum Bit Rate (DL, UL in bit/s) per PSI, from the last PDU Session Resource Modify Request
    /// that carried one (TS 38.413 8.2.3.2, 9.3.1.102): the network-side Session-AMBR the gNB holds for the session.
    session_ambr: alloc::collections::BTreeMap<u8, (u64, u64)>,
    /// NAS PDUs of DownlinkNASTransport that arrived between SecurityModeCommand and SecurityModeComplete: the UE ciphers
    /// everything after the SMC (TS 38.331 5.3.4.3) while this gNB's SRB1 starts ciphering at the SMC complete, so they wait.
    held_dl_nas: Vec<Vec<u8>>,
    /// PDU Session Resource Setup Requests that arrived before AS security was active (the user-plane activation of a
    /// mobility registration update follows the Initial Context Setup at once). TS 38.331 V19.4.0 5.3.1.1 lets the network
    /// establish DRBs before the UE confirms the initial AS security activation, ciphered and integrity protected; this gNB's
    /// SRB1 starts ciphering at SecurityModeComplete (as for `held_dl_nas`), so they wait for it.
    held_setups: Vec<Vec<u8>>,
    k_gnb: Option<[u8; 32]>,
    ue_context: bool,
    as_secure: bool,
    #[allow(dead_code)]
    rand: u8,
    dl: VecDeque<Vec<u8>>,
    pub log: Vec<String>,
    // --- cell broadcast / random access ---
    slot: u32,
    /// Control items (BCCH, RAR, Msg4, L1 events) waiting for `dl_send`.
    dl_ctl: VecDeque<RadioItem>,
    ra: GnbRa,
    c_rnti: u16,
    next_tc_rnti: u16,
    rach: Sib1RachConfigCommon,
    /// PRACH occasion `(s_id, t_id)` of the cell's RACH configuration (RA-RNTI of TS 38.321 5.1.3, the occasion the L1 event
    /// reports to the UE MAC).
    prach_occ: (u8, u8),
    mib_tb: [u8; 3],
    sib1_tb: Vec<u8>,
    /// The idle-mode SIB1 content the lab setters changed (UAC barring, cellReservedForOperatorUse), kept across setters. Not
    /// in snapshots (the broadcast `sib1_tb` is; a setter after a restore starts from the lab defaults).
    #[cfg_attr(feature = "snap", snap(skip))]
    sib1_idle: crate::gnb_sib1::LabIdleSib1,
    /// A changed SIB1 (`sib1_tb`) that applies at the start of absolute frame `.0`: the BCCH modification boundary after the
    /// Short Message notification (TS 38.331 V19.4.0 5.2.2.2.2).
    sib1_next: Option<(u32, Vec<u8>)>,
    /// Short Messages (TS 38.331 Table 6.5-1) sent in DCI 1_0 with P-RNTI in every paging occasion until absolute frame `.1`.
    short_msg: Option<(u8, u32)>,
    /// RBs of CORESET#0 (the DCI 1_0 P-RNTI frequency field width).
    coreset0_rbs: u16,
    /// Short Message DCIs sent since power on.
    pub short_messages_sent: u32,
    last_mib: Option<u32>,
    last_sib1: Option<u32>,
    last_sib19: Option<u32>,
    /// Fault injection: drop this many RARs (the UE must retransmit Msg1).
    pub drop_rar: u32,
    /// Backoff Indicator (TS 38.321 V19.4.0 6.1.5 / 6.2.2, Table 7.2-1 index 0..13) put as the first subPDU of every RAR, as a
    /// gNB under random-access load does ([`RanCore::set_rar_backoff`]); `None` = no BI subheader.
    pub rar_backoff_bi: Option<u8>,
    /// Fault injection: answer this many Msg3 with another UE's contention
    /// resolution identity (the UE must restart).
    pub mismatch_contention: u32,
    /// TA command (TS 38.321 6.2.3) the gNB puts in the RAR; the noiseless
    /// modeled PHY has no propagation delay, so 0.
    pub ta_command: u16,
    /// Last TA command the UE passed to L1.
    pub ta_applied: Option<u16>,
    /// Bandwidth parts this gNB configures for a UE with its first DRB (TS 38.331 ServingCellConfig; `None` = none: the UE
    /// stays on the initial BWPs).
    pub bwp_plan: Option<crate::rrc_proc::config::BwpPlan>,
    /// SS/PBCH block (MIB) period in radio slots: ssb-PeriodicityServingCell of the SIB1 (default 20 ms).
    ssb_period_slots: u32,
    /// The gNB's view of the connected UE's bandwidth part state (the same events as the UE's MAC entity: scheduled
    /// transport blocks restart bwp-InactivityTimer, its expiry falls back to the default / initial BWP).
    pub ue_bwp: Option<crate::mac::bwp::BwpEntity>,
    /// RAN UE NGAP ID of this UE (1 for a single-UE cell).
    ran_ue: u32,
    /// The served cell (NG Setup, SIB1, Initial UE Message).
    cell: CellIdentity,
    /// Scheduler hook: at most this many DCCH/DTCH transport blocks per slot for this UE (`None` = everything queued,
    /// the default; docs/core-network.md 15.2 T13: a TB budget, not a radio capacity).
    pub dl_tb_budget: Option<usize>,
    dl_sent: (u32, usize),
    /// DCCH/DTCH transport blocks sent / deferred by the budget (telemetry).
    pub dl_tbs_sent: u64,
    pub dl_tbs_deferred: u64,
    /// RRCReestablishment sent, RRCReestablishmentComplete pending.
    reest_pending: bool,
    /// Transaction of the RRCReconfiguration that re-establishes and resumes the DRBs after an RRC re-establishment
    /// (reestablishPDCP / reestablishRLC, TS 38.331 5.3.5.3, 5.3.5.6.5), until its RRCReconfigurationComplete.
    reest_resume_tx: Option<u8>,
    /// N3 downlink held while the UE's DRBs are suspended (accepted RRCReestablishmentRequest until the
    /// RRCReconfigurationComplete): (DRB, IP packet), at most `REEST_HOLD_MAX` (MODEL: lab buffer size, not a spec value).
    reest_held_dl: Vec<(u8, Vec<u8>)>,
    /// Last Timing Advance Report MAC CE of the UE (TS 38.321 V19.4.0 5.4.8, 6.1.3.56): T_TA in 15 kHz slots (NTN cell).
    pub ue_ta_report_slots: Option<u16>,
    /// Live Rel-18/19 gNB runtime: multi-UE scheduler (`L23-013`), Cell DTX/DRX (`L23-062`),
    /// XR PSDB queue (`xr_rel19`), CU/DU split & MBS (`ran_split`), NR-U LBT & U2U relay (`nru_u2u`).
    #[cfg_attr(feature = "snap", snap(skip))]
    pub rel19: Rel19GnbRuntime,
    /// gNB-requested UE context release in progress (UE Context Release Request sent, TS 38.413 8.3.2): the PDU sessions the
    /// Complete will list.
    ng_release: Option<Vec<u8>>,
    /// UE Context Release Commands still to come for associations that a new Initial Context Setup replaced while their
    /// gNB-requested release was pending (the old and the new association share the RAN / AMF UE NGAP IDs of this leg): such
    /// a late Command is not answered, so it cannot release the new UE as if it were AMF-initiated.
    late_release_cmds: u8,
    /// `establishmentCause` of the last RRCSetupRequest (TS 38.331 V19.4.0 5.3.3.3): the RRC Establishment Cause IE of the Initial
    /// UE Message (TS 38.413 V19.4.0 9.2.5.1, 9.3.1.111; the first ten values of both enumerations are the same list).
    rrc_cause: RrcEstablishmentCause,
    /// The UE is in RRC_INACTIVE (RRCRelease with suspendConfig, [`RanCore::suspend_ue`]): the C-RNTI of the suspended
    /// connection (resumeMAC-I input). The AS context, the DRB entities, the N3 tunnels and the NGAP UE association stay; the
    /// N3 downlink is held (`reest_held_dl`) until the RRCResumeComplete.
    suspended: Option<u16>,
    /// RRCResume sent, RRCResumeComplete pending.
    resume_pending: bool,
    /// The AMF released the UE association while the UE was RRC_INACTIVE: its Inactive AS context is kept only to page it and
    /// answer its RRCResumeRequest with an RRCRelease to RRC_IDLE (TS 38.300 V19.4.0 9.2.2.4: "in order to release UE explicitly").
    release_on_resume: bool,
    /// Core Network Assistance Information for RRC INACTIVE of the UE association (Initial Context Setup, TS 38.413 V19.4.0
    /// 8.3.1.2, 9.3.1.15): the UE Identity Index Value (UE_ID of the paging frame formula, TS 38.304 7.1), the UE specific DRX
    /// (frames), the TACs of the TAI List for RRC Inactive. `None`: the AMF gave none; the gNB then keeps the UE RRC_CONNECTED
    /// (TS 23.501 V19.9.0 5.3.3.2.5) and cannot page it.
    cn_inactive: Option<(u16, Option<u32>, Vec<[u8; 3]>)>,
    /// Paging records waiting for the UE's paging frame (TS 38.304 V19.3.0 7.1): (0 = ng-5G-S-TMSI / 1 = fullI-RNTI, the identity,
    /// UE_ID, DRX cycle T in frames).
    pages: Vec<(u8, Vec<u8>, u16, u32)>,
    /// RAN paging of the RRC_INACTIVE UE was sent for the downlink held now (one attempt per hold; repetition: TBD, PROGRESS Q-R19-3).
    ran_paged: bool,
    /// RRC inactivity trigger of the gNB: suspend the connected UE (RRC_INACTIVE, `suspend_ue`) after this many radio slots
    /// without a DCCH/DTCH transport block in either direction. The value is a gNB implementation choice (TS 38.300 / 38.331 give
    /// none); `None` (the default) = no trigger, the lab control `ue-suspend` only (PROGRESS Q-R19-3).
    pub inactivity_slots: Option<u32>,
    /// Slot of the last DCCH/DTCH transport block of the connected UE (UL or DL).
    last_activity: u32,
    /// Intra-gNB handover in execution ([`RanCore::start_handover`]).
    ho: Option<GnbHandover>,
    /// Intra-gNB handovers completed (RRCReconfigurationComplete received on the target).
    pub handovers: u32,
    // --- inter-gNB (Xn) handover, 5G session 12 (not in the state snapshot: a topology with a second gNB refuses snapshots) ---
    /// Physical cell identity of the served cell (shortMAC-I / K_gNB* inputs, the target PCI of an Xn handover command).
    #[cfg_attr(feature = "snap", snap(skip))]
    pci: u16,
    #[cfg_attr(feature = "snap", snap(skip))]
    xn_facts: XnUeFacts,
    #[cfg_attr(feature = "snap", snap(skip))]
    xn_src: Option<XnSource>,
    #[cfg_attr(feature = "snap", snap(skip))]
    xn_tgt: Option<XnTarget>,
    /// XnAP PDUs for the peer gNB (the host carries them, [`RanCore::on_xn`]).
    #[cfg_attr(feature = "snap", snap(skip))]
    pub xn_out: Vec<Vec<u8>>,
    /// Xn-U GTP-U G-PDUs (TS 29.281) of the downlink data forwarding for the peer gNB ([`RanCore::on_xn_u`]).
    #[cfg_attr(feature = "snap", snap(skip))]
    pub xn_u_out: Vec<Vec<u8>>,
    /// Unused {NCC, NH} pair from a PATH SWITCH REQUEST ACKNOWLEDGE (TS 33.501 V19.7.0 6.9.2.1.1): the next handover from this
    /// gNB derives K_gNB* vertically from it.
    #[cfg_attr(feature = "snap", snap(skip))]
    next_hop: Option<(u8, [u8; 32])>,
    /// Target decision for an Xn handover: give the UE a contention-free preamble (rach-ConfigDedicated) or not.
    #[cfg_attr(feature = "snap", snap(skip))]
    pub xn_cfra: bool,
    /// t304 (ms) this gNB puts into the handover command it builds as an Xn target (MODEL: the lab control's value).
    #[cfg_attr(feature = "snap", snap(skip))]
    pub xn_t304_ms: u32,
    /// Xn handovers completed as the target (PATH SWITCH REQUEST ACKNOWLEDGE received).
    #[cfg_attr(feature = "snap", snap(skip))]
    pub xn_handovers: u32,
    /// The UE left for an Xn target (HandoverCommand sent): the host routes the UE's random access to the target from now on.
    #[cfg_attr(feature = "snap", snap(skip))]
    pub xn_ue_left: bool,
    // --- N2 handover and target-allocated forwarding tunnels, 5G session 13 (`ran_core_n2.rs`) ---
    /// Source: the target's DL forwarding TEID per PSI (from the Handover Command Transfer).
    #[cfg_attr(feature = "snap", snap(skip))]
    fwd_tunnel: alloc::collections::BTreeMap<u8, u32>,
    /// Target: DL forwarding TEIDs this gNB allocated, with their PSI.
    #[cfg_attr(feature = "snap", snap(skip))]
    fwd_teids: alloc::collections::BTreeMap<u32, u8>,
    /// Target: PSIs whose QoS flows the source proposed for DL forwarding (Source to Target container, TS 38.413 9.3.1.29).
    #[cfg_attr(feature = "snap", snap(skip))]
    fwd_proposed: alloc::collections::BTreeSet<u8>,
    /// N2 handovers completed as the target (HANDOVER NOTIFY sent).
    #[cfg_attr(feature = "snap", snap(skip))]
    pub n2_handovers: u32,
}

/// PCCH configuration of the lab cells' SIB1 (`gnb_sib1::LabIdleSib1::default`: defaultPagingCycle rf64, nAndPagingFrameOffset
/// oneT, ns one; TS 38.331 V19.4.0 PCCH-Config): the paging frame / occasion parameters of TS 38.304 V19.3.0 7.1.
fn lab_paging_params() -> crate::idle::paging::PagingParams {
    crate::idle::paging::PagingParams { default_cycle: 64, n_div: 1, pf_offset: 0, ns: 1, first_pdcch_occasion: None, search_space_zero: true, ssb_count: 1, occasions_per_ssb: 1 }
}

/// SIB1 `ue-TimersAndConstants` of an NTN cell (NTN-016, docs/ntn.md 5.4): the RRC timers of the GEO profile
/// (`sw_ntn_geo::profile::GEO_PROFILE`, sized for a 0.48-0.54 s round trip: T300 / T301 / T319 2 s, T311 3 s; DESIGN), N310 /
/// N311 of the lab choice (`UeTimerConfig::lab`, the GEO profile names no counters). T310: the SIB1 enumeration ends at ms2000
/// (TS 38.331 V19.4.0 UE-TimersAndConstants), so the broadcast value is 2000 ms; the profile's 4000 ms needs the dedicated
/// RLF-TimersAndConstants (TBD, NTN-016). T304 is not a SIB1 field (it goes with reconfigurationWithSync).
pub fn ntn_ue_timers() -> crate::phy::Sib1UeTimersAndConstants {
    let g = sw_ntn_geo::profile::GEO_PROFILE.rrc;
    let lab = crate::rrc_proc::types::UeTimerConfig::lab();
    crate::phy::Sib1UeTimersAndConstants { t300_ms: g.t300_ms as u16, t301_ms: g.t301_ms as u16, t310_ms: g.t310_ms.min(2000) as u16, n310: lab.n310, t311_ms: g.t311_ms as u16, n311: lab.n311, t319_ms: g.t319_ms as u16 }
}

/// RLF-TimersAndConstants of an NTN cell's UEs (NTN-016): T310 and T311 of the GEO profile (4000 / 3000 ms), N310 / N311 of the lab
/// choice. Sent in the spCellConfig of the first DRB's RRCReconfiguration (TS 38.331 V19.4.0 5.3.5.5.6 overrides SIB1).
pub fn ntn_rlf_timers() -> crate::rrc_proc::config::RlfTimers {
    let g = sw_ntn_geo::profile::GEO_PROFILE.rrc;
    let lab = crate::rrc_proc::types::UeTimerConfig::lab();
    crate::rrc_proc::config::RlfTimers { t310_ms: g.t310_ms, n310: lab.n310, n311: lab.n311, t311_ms: Some(g.t311_ms) }
}

fn ntn_idle_sib1() -> crate::gnb_sib1::LabIdleSib1 {
    crate::gnb_sib1::LabIdleSib1 { ue_timers: Some(ntn_ue_timers()), ..Default::default() }
}

/// Log line (prefix) of a changed SIB1 the gNB starts to broadcast.
pub const SIB1_CHANGE_APPLIED_LOG: &str = "gNB: changed SIB1 applied";
/// BCCH modification period of the lab cells (TS 38.331 V19.4.0 5.2.2.2.2: modificationPeriodCoeff x defaultPagingCycle; the
/// lab SIB1 broadcasts n2 and rf64, `gnb_sib1::LabIdleSib1::default`), radio frames.
const LAB_BCCH_MODIFICATION_PERIOD_FRAMES: u32 = 2 * 64;

/// Log line (prefix) of a PCCH Paging message the gNB sends.
pub const PCCH_PAGING_LOG: &str = "gNB: PCCH Paging (P-RNTI)";
/// Log line (prefix) of a RAN paging the gNB starts for its RRC_INACTIVE UE.
pub const RAN_PAGING_LOG: &str = "gNB: RAN paging of the RRC_INACTIVE UE for held downlink data";
/// Log line (prefix) of an NGAP Paging (CN paging) the gNB queues for PCCH.
pub const CN_PAGING_LOG: &str = "gNB: NGAP Paging received";
/// Log line (prefix) of a gNB-requested UE Context Release (gate marker, tools/simctl/ntn-rf.sh); the cause name follows.
pub const RELEASE_REQUEST_LOG: &str = "gNB: UE Context Release Request (";
/// CauseRadioNetwork name of the release on radio link loss in that log line.
pub const RADIO_LINK_LOST_CAUSE: &str = "radio-connection-with-ue-lost";

/// Radio slots per 10 ms frame of the lab item radio (30 kHz SCS, `SLOT_US` = 500 us).
const SLOTS_PER_FRAME: u32 = 20;

/// ran-PagingCycle of the lab suspendConfig in radio frames (`LAB_RAN_PAGING_CYCLE` = rf128).
const LAB_RAN_PAGING_CYCLE_FRAMES: u32 = 128;

/// The gNB pages a UE in RRC_INACTIVE whose UE association the AMF released (TS 38.300 V19.4.0 9.2.2.4).
pub const INACTIVE_RELEASE_PAGING_LOG: &str = "gNB: UE Context Release Command for a UE in RRC_INACTIVE: RAN paging to release it explicitly";
/// ... and answers its RRCResumeRequest with an RRCRelease to RRC_IDLE (TS 38.331 V19.4.0 5.3.13.1).
pub const INACTIVE_RELEASED_LOG: &str = "gNB: RRCResumeRequest of a released UE answered with RRCRelease (RRC_IDLE)";

/// I-RNTI of the lab gNB's suspended UE (TS 38.331 `I-RNTI-Value`, 40 bits; TS 38.300 V19.4.0 Annex F: use and structure of the
/// I-RNTI, chosen by the network): "SW" + 0 + the RAN UE NGAP ID (MODEL value, not an Annex F reference profile). The shortI-RNTI is derived by `RrcGnb::release`.
fn lab_i_rnti(ran_ue: u32) -> [u8; 5] {
    [0x53, 0x57, 0, (ran_ue >> 8) as u8, ran_ue as u8]
}

/// `ran-PagingCycle` of the lab suspendConfig: rf128 (index 2 of PagingCycle, TS 38.331 V19.4.0; MODEL value: RAN paging is
/// not implemented, the cycle is only signalled).
const LAB_RAN_PAGING_CYCLE: u32 = 2;

/// A UL-SCH MAC PDU (TS 38.321 V19.4.0 6.1.2) split into its subPDUs: MAC SDUs by LCID, then MAC CEs (UL-CCCH counts as data and
/// comes back as `MacCe::Ccch48/Ccch64`). `None` = not a parseable MAC PDU.
fn split_ul_mac_pdu(tb: &[u8]) -> Option<(Vec<(u8, Vec<u8>)>, Vec<crate::mac::ce::MacCe>)> {
    use crate::mac::pdu::SubPdu;
    let subs = crate::mac::pdu::parse_pdu(crate::mac::ce::MacDir::Ul, tb).ok()?;
    let (mut sdus, mut ces) = (Vec::new(), Vec::new());
    for s in subs {
        match s {
            SubPdu::Sdu { lcid, data } => sdus.push((lcid, data)),
            SubPdu::Ce(c) => ces.push(c),
            // UL one-octet eLCID CEs (Table 6.2.1-2b) are only sent for features this gNB does not configure: sized
            // and skipped, so the SDUs and CEs around them are still delivered.
            SubPdu::Padding(_) | SubPdu::ElcidCe { .. } => {}
        }
    }
    Some((sdus, ces))
}

/// True when the transport block is one MAC subPDU (R/F/LCID/L + SDU) followed by nothing or an LCID 63 padding subPDU: the
/// single-SDU layout the SRB1/DRB bearers decode directly.
fn single_sdu_tb(tb: &[u8]) -> bool {
    let Some(&h) = tb.first() else { return false };
    let (len, start) = if h & 0x40 == 0 {
        match tb.get(1) {
            Some(&l) => (usize::from(l), 2),
            None => return false,
        }
    } else {
        match tb.get(1..3) {
            Some(b) => (usize::from(u16::from_be_bytes([b[0], b[1]])), 3),
            None => return false,
        }
    };
    let end = start + len;
    end == tb.len() || tb.get(end) == Some(&63)
}

/// Downlink packets held per UE while its DRBs are suspended by an RRC re-establishment (MODEL, lab value).
const REEST_HOLD_MAX: usize = 256;

/// Live 3GPP Release 18/19 gNB runtime modules attached to [`RanCore`].
pub struct Rel19GnbRuntime {
    pub multi_ue_sched: crate::mac::multi_ue_sched::MultiUeScheduler,
    pub cell_dtx: Option<crate::nes::CellDtxDrxConfig>,
    pub psdb: crate::xr_rel19::PsdbQueue,
    pub split: crate::ran_split::RanSplitNode,
    pub nru_lbt: crate::nru_u2u::NruLbtState,
    pub u2u_relay: crate::nru_u2u::U2uRelayRouter,
    pub sbfd_enabled: bool,
    pub dtx_sleep_slots: u64,
}

impl Default for Rel19GnbRuntime {
    fn default() -> Self {
        Self::new(106)
    }
}

impl Rel19GnbRuntime {
    pub fn new(total_prbs: u16) -> Self {
        Self {
            multi_ue_sched: crate::mac::multi_ue_sched::MultiUeScheduler::new(total_prbs),
            cell_dtx: None,
            psdb: crate::xr_rel19::PsdbQueue::new(10_000),
            split: crate::ran_split::RanSplitNode::default(),
            nru_lbt: crate::nru_u2u::NruLbtState::for_capc(2),
            u2u_relay: crate::nru_u2u::U2uRelayRouter::default(),
            sbfd_enabled: false,
            dtx_sleep_slots: 0,
        }
    }

    /// True if the cell is allowed to transmit on `slot` (respects Rel-18 Cell DTX if configured).
    pub fn dl_active(&mut self, slot: u64) -> bool {
        if let Some(cfg) = self.cell_dtx {
            if !cfg.is_active(slot) {
                self.dtx_sleep_slots += 1;
                return false;
            }
        }
        true
    }
}

impl RanCore {
    /// Network for `subscriber` (provisioned in the UDM with `sqn`), cell
    /// PLMN from `identity`; brings up SCTP and NG Setup.
    pub fn new(subscriber: Subscriber, identity: &InitialRegistrationIdentity, sqn: u64) -> R<Self> {
        Self::with_phy(subscriber, identity, sqn, Box::new(SimPhy::new()?))
    }

    /// As [`RanCore::new`] over a caller-chosen air interface.
    pub fn with_phy(subscriber: Subscriber, identity: &InitialRegistrationIdentity, sqn: u64, phy: Box<dyn RadioPhy>) -> R<Self> {
        let plane = InProcessPlane::new(subscriber, identity, sqn).map_err(SimNetworkError)?;
        Self::with_plane(identity, phy, Box::new(plane))
    }

    /// As [`RanCore::with_phy`] with a caller-chosen core plane (e.g. the
    /// network fabric); the plane already holds the provisioned subscriber.
    pub fn with_plane(identity: &InitialRegistrationIdentity, phy: Box<dyn RadioPhy>, plane: Box<dyn CorePlane>) -> R<Self> {
        Self::with_plane_cell(identity, phy, plane, CellIdentity::lab())
    }

    /// As [`RanCore::with_plane`] for the cell `cell` (its own gNB-ID / NCI / TAC; an NR NTN cell's NG Setup declares the
    /// RAT Information of its TA and its SIB1/MIB carry the NTN access fields, docs/ntn.md 16.5).
    pub fn with_plane_cell(identity: &InitialRegistrationIdentity, phy: Box<dyn RadioPhy>, mut plane: Box<dyn CorePlane>, cell: CellIdentity) -> R<Self> {
        let plmn = encode_plmn(identity.mcc, &identity.mnc).map_err(err("PLMN"))?;
        let mut mib = phy.mib();
        // TS 38.331 5.2.2.4.2 / TS 38.304 5.3.1: an NTN cell broadcasts cellBarred = barred (UEs without NTN support stay
        // off), NTN-capable UEs follow SIB1 cellBarredNTN instead
        mib.cell_barred = cell.ntn.is_some();
        let ntn_carrier = cell.ntn.as_ref().map(|n| n.carrier.carrier()).transpose().map_err(SimNetworkError)?;
        if let Some(c) = &ntn_carrier {
            // the NTN carrier's numerology (TS 38.331 MIB: scs15or60 / scs30or120) and k_SSB (4 LSBs, k_SSB < 16 by the
            // band module's SSB placement, docs/ntn.md 4.1.1)
            mib.common_subcarrier_spacing = if matches!(c.scs_khz, 15 | 60) { crate::phy::CommonSubcarrierSpacing::Khz15 } else { crate::phy::CommonSubcarrierSpacing::Khz30 };
            mib.ssb_subcarrier_offset = c.k_ssb & 0x0f;
        }
        let mib_tb = pack_mib_bits(&mib.encode_bcch_bch().map_err(err("MIB"))?);
        // the RACH configuration the SIB1 broadcasts: FR1 paired (NTN) cells use the paired-table index (gnb_sib1)
        let rach0 = match &ntn_carrier {
            Some(c) => crate::gnb_sib1::lab_rach_config_common_for(false, c.fr == sw_ntn_geo::band::FreqRange::Fr2Ntn),
            None => lab_rach_config_common(),
        };
        let paired = ntn_carrier.as_ref().is_some_and(|c| c.fr == sw_ntn_geo::band::FreqRange::Fr1Ntn);
        let prach_occ0 = if ntn_carrier.as_ref().is_some_and(|c| c.fr == sw_ntn_geo::band::FreqRange::Fr2Ntn) {
            (PRACH_S_ID, PRACH_T_ID) // FR2-NTN: lab index 67 kept, occasion as before (MODEL, see lab_rach_config_common_for)
        } else {
            crate::gnb_sib1::prach_occasion_ids(&rach0, paired).ok_or_else(|| SimNetworkError("PRACH configuration index without an occasion".into()))?
        };
        let sib1_tb = match (&cell.ntn, &ntn_carrier) {
            (Some(n), Some(c)) => crate::gnb_sib1::build_ntn_sib1_bcch_idle(identity.mcc, &identity.mnc, cell.tac, cell.nci, n.sib19_scheduling, c, &ntn_idle_sib1()),
            _ => build_lab_sib1_bcch(identity.mcc, &identity.mnc, cell.tac, cell.nci),
        }
        .map_err(SimNetworkError)?
        .bytes;
        let setup = cell.ng_setup_request(plmn);
        match &cell.ntn {
            None => plane.start(&setup),
            Some(_) => plane.start_rat(&setup, &cell.ng_setup_rat()),
        }
        .map_err(SimNetworkError)?;
        let mut log = Vec::new();
        log.extend(plane.take_log());
        Ok(RanCore {
            plane,
            slot_clock_drives_plane: true,
            next_dl_teid: 0xd000_0001,
            mcc: identity.mcc,
            mnc: identity.mnc.clone(),
            srb: Srb1Bearer::new(false, phy.dl_tb_bytes()),
            phy,
            drbs: alloc::collections::BTreeMap::new(),
            rrc: RrcGnb::new(GnbCell { cell_identity: cell.nci, ..lab_gnb_cell() }, 0),
            pending_sessions: alloc::collections::BTreeMap::new(),
            as_algs: (2, 2),
            pending_releases: alloc::collections::VecDeque::new(),
            session_ambr: alloc::collections::BTreeMap::new(),
            held_dl_nas: Vec::new(),
            held_setups: Vec::new(),
            k_gnb: None,
            ue_context: false,
            as_secure: false,
            rand: 0,
            dl: VecDeque::new(),
            log,
            slot: 0,
            dl_ctl: VecDeque::new(),
            ra: GnbRa::Idle,
            c_rnti: 0,
            next_tc_rnti: FIRST_TC_RNTI,
            rach: rach0,
            prach_occ: prach_occ0,
            mib_tb,
            sib1_tb,
            sib1_idle: crate::gnb_sib1::LabIdleSib1 { rach: Some(rach0), ..Default::default() },
            sib1_next: None,
            short_msg: None,
            coreset0_rbs: crate::idle::paging::coreset0_rbs(mib.pdcch_config_sib1.control_resource_set_zero),
            short_messages_sent: 0,
            last_mib: None,
            last_sib1: None,
            last_sib19: None,
            drop_rar: 0,
            rar_backoff_bi: None,
            mismatch_contention: 0,
            ta_command: 0,
            ta_applied: None,
            // terrestrial lab cell: one dedicated BWP (see `BwpPlan::lab_carrier`); the NTN carriers (FDD, 15 kHz) have none
            bwp_plan: cell.ntn.is_none().then(crate::rrc_proc::config::BwpPlan::lab_carrier),
            ssb_period_slots: MIB_PERIOD_SLOTS,
            ue_bwp: None,
            ran_ue: RAN_UE,
            cell,
            dl_tb_budget: None,
            dl_sent: (0, 0),
            dl_tbs_sent: 0,
            dl_tbs_deferred: 0,
            reest_pending: false,
            reest_resume_tx: None,
            reest_held_dl: Vec::new(),
            ue_ta_report_slots: None,
            rel19: Rel19GnbRuntime::new(106),
            ng_release: None,
            late_release_cmds: 0,
            rrc_cause: RrcEstablishmentCause::MoSignalling,
            suspended: None,
            resume_pending: false,
            release_on_resume: false,
            cn_inactive: None,
            pages: Vec::new(),
            ran_paged: false,
            inactivity_slots: None,
            last_activity: 0,
            ho: None,
            handovers: 0,
            pci: 0,
            xn_facts: XnUeFacts::default(),
            xn_src: None,
            xn_tgt: None,
            xn_out: Vec::new(),
            xn_u_out: Vec::new(),
            next_hop: None,
            xn_cfra: true,
            // NTN cell: T304 of the GEO profile (NTN-016, 2000 ms); else the lab value
            xn_t304_ms: if ntn_carrier.is_some() { sw_ntn_geo::profile::GEO_PROFILE.rrc.t304_ms } else { 1000 },
            xn_handovers: 0,
            xn_ue_left: false,
            fwd_tunnel: Default::default(),
            fwd_teids: Default::default(),
            fwd_proposed: Default::default(),
            n2_handovers: 0,
        })
    }

    /// Physical cell identity of the served cell (default 0, the lab cell; a second gNB of the lab gets its own).
    pub fn set_pci(&mut self, pci: u16) {
        self.pci = pci;
        self.rrc.cell.pci = pci;
    }

    pub fn pci(&self) -> u16 {
        self.pci
    }

    /// SS/PBCH block periodicity of the cell (ssb-PeriodicityServingCell: 5, 10, 20, 40, 80 or 160 ms, TS 38.331): the MIB is
    /// sent at that period and the SIB1 announces it. An NTN cell may use 160 ms: a UE doing initial cell selection for NTN
    /// may assume half frames with SS/PBCH blocks every 16 frames (TS 38.213 V19.5.0 4.1). Rebuilds the SIB1 broadcast.
    pub fn set_ssb_period_ms(&mut self, ms: u32) -> R<()> {
        use crate::phy::Sib1SsbPeriodicity as P;
        let p = match ms {
            5 => P::Ms5,
            10 => P::Ms10,
            20 => P::Ms20,
            40 => P::Ms40,
            80 => P::Ms80,
            160 => P::Ms160,
            _ => return Err(SimNetworkError(format!("ssb-PeriodicityServingCell {ms} ms is not one of 5..160"))),
        };
        let base = if self.cell.ntn.is_some() { ntn_idle_sib1() } else { Default::default() };
        let idle = crate::gnb_sib1::LabIdleSib1 { ssb_periodicity: Some(p), ..base };
        let bits = match (&self.cell.ntn, self.cell.ntn.as_ref().map(|n| n.carrier.carrier())) {
            (Some(n), Some(Ok(c))) => crate::gnb_sib1::build_ntn_sib1_bcch_idle(self.mcc, &self.mnc, self.cell.tac, self.cell.nci, n.sib19_scheduling, &c, &idle).map_err(SimNetworkError)?,
            (Some(_), _) => return Err(SimNetworkError("NTN carrier".into())),
            (None, _) => {
                let msg = crate::gnb_sib1::build_lab_sib1_message_idle(self.mcc, &self.mnc, self.cell.tac, self.cell.nci, 0, &idle).map_err(SimNetworkError)?;
                let sib1 = crate::phy::encode_sib1(&msg).map_err(|e| SimNetworkError(format!("SIB1: {e:?}")))?;
                crate::phy::encode_bcch_dl_sch_sib1(&sib1.bytes, sib1.bit_len).map_err(|e| SimNetworkError(format!("BCCH-DL-SCH: {e:?}")))?
            }
        };
        self.sib1_tb = bits.bytes;
        self.ssb_period_slots = ms * crate::ue_rach::SLOTS_PER_MS;
        self.log.push(format!("gNB: SS/PBCH block every {ms} ms (ssb-PeriodicityServingCell in SIB1)"));
        Ok(())
    }

    /// The cell's own common RACH configuration (SIB1 initial UL BWP; the rach-ConfigCommon of the handover commands this gNB
    /// builds as a target). Rebuilds the SIB1 broadcast. Terrestrial cells only.
    pub fn set_rach_config(&mut self, rach: crate::phy::Sib1RachConfigCommon) -> R<()> {
        if self.cell.ntn.is_some() {
            return Err(SimNetworkError("set_rach_config: NTN cell".into()));
        }
        let idle = crate::gnb_sib1::LabIdleSib1 { rach: Some(rach), ..Default::default() };
        let msg = crate::gnb_sib1::build_lab_sib1_message_idle(self.mcc, &self.mnc, self.cell.tac, self.cell.nci, 0, &idle).map_err(SimNetworkError)?;
        let sib1 = crate::phy::encode_sib1(&msg).map_err(|e| SimNetworkError(format!("SIB1: {e:?}")))?;
        self.sib1_tb = crate::phy::encode_bcch_dl_sch_sib1(&sib1.bytes, sib1.bit_len).map_err(|e| SimNetworkError(format!("BCCH-DL-SCH: {e:?}")))?.bytes;
        self.rach = rach;
        if let Some(o) = crate::gnb_sib1::prach_occasion_ids(&rach, false) {
            self.prach_occ = o;
        }
        self.log.push(format!("gNB: RACH-ConfigCommon of the cell: totalNumberOfRA-Preambles {:?}, ssb-perRACH-OccasionAndCB-PreamblesPerSSB {:?}", rach.total_number_of_ra_preambles, rach.ssb_per_rach_occasion));
        Ok(())
    }

    /// Replace the SystemInformation carrying the NTN cell's SIB19 (new epoch, ephemeris and common TA of the serving
    /// satellite; TS 38.331 V19.4.0 5.2.2.4.21: these fields do not change the SI value tag) and broadcast it in the next slot
    /// when `now`, else at the next si-Periodicity. No effect on a terrestrial cell.
    pub fn set_ntn_sib19(&mut self, pdu: Vec<u8>, now: bool) {
        if let Some(n) = self.cell.ntn.as_mut() {
            n.sib19_pdu = pdu;
            if now {
                self.last_sib19 = None;
            }
        }
    }

    /// `cellReservedForOperatorUse` of the cell's SIB1 (TS 38.331 V19.4.0 6.3.2 PLMN-IdentityInfo; TS 38.304 V19.3.0 5.3.1).
    /// Rebuilds the SIB1 broadcast with the cell's RACH configuration. Terrestrial cells only.
    pub fn set_reserved_for_operator_use(&mut self, reserved: bool) -> R<()> {
        if self.cell.ntn.is_some() {
            return Err(SimNetworkError("set_reserved_for_operator_use: NTN cell".into()));
        }
        self.sib1_idle.reserved_for_operator_use = reserved;
        let at = self.change_sib1()?;
        self.log.push(format!("gNB: SIB1 cellReservedForOperatorUse {} from SFN {} (systemInfoModification announced)", if reserved { "reserved" } else { "notReserved" }, at % 1024));
        Ok(())
    }

    /// Unified access control of the cell (TS 38.331 V19.4.0 SIB1 `uac-BarringInfo`, 5.3.14): `None` removes it. Rebuilds the
    /// SIB1 broadcast with the cell's RACH configuration; UEs camped in RRC_IDLE / RRC_INACTIVE pick it up from the next SIB1.
    /// Terrestrial cells only (MODEL: barring values are the caller's, no lab values are chosen).
    pub fn set_uac_barring(&mut self, uac: Option<crate::phy::Sib1UacBarringInfo>) -> R<()> {
        if self.cell.ntn.is_some() {
            return Err(SimNetworkError("set_uac_barring: NTN cell".into()));
        }
        let on = uac.is_some();
        self.sib1_idle.uac_barring = uac;
        let at = self.change_sib1()?;
        self.log.push(format!("gNB: SIB1 uac-BarringInfo {} from SFN {} (systemInfoModification announced)", if on { "broadcast" } else { "removed" }, at % 1024));
        Ok(())
    }

    /// A SIB1 content change (TS 38.331 V19.4.0 5.2.2.2.2): the new SIB1 applies from the first BCCH modification boundary at
    /// least one default paging cycle away (so every UE sees a paging occasion of the notification), and until then a Short
    /// Message with systemInfoModification goes out in every paging occasion. Returns the absolute frame it applies from.
    fn change_sib1(&mut self) -> R<u32> {
        self.sib1_idle.rach = Some(self.rach);
        let msg = crate::gnb_sib1::build_lab_sib1_message_idle(self.mcc, &self.mnc, self.cell.tac, self.cell.nci, 0, &self.sib1_idle).map_err(SimNetworkError)?;
        let sib1 = crate::phy::encode_sib1(&msg).map_err(|e| SimNetworkError(format!("SIB1: {e:?}")))?;
        let tb = crate::phy::encode_bcch_dl_sch_sib1(&sib1.bytes, sib1.bit_len).map_err(|e| SimNetworkError(format!("BCCH-DL-SCH: {e:?}")))?.bytes;
        let frame = self.slot / SLOTS_PER_FRAME;
        if self.last_mib.is_none() {
            // the cell is not on air yet (no SS/PBCH block sent): configuration, nobody to notify
            self.sib1_tb = tb;
            return Ok(frame);
        }
        let (m, t) = (LAB_BCCH_MODIFICATION_PERIOD_FRAMES, lab_paging_params().default_cycle);
        let mut at = crate::idle::si::next_modification_boundary(frame, m);
        if at - frame < t {
            at += m;
        }
        self.sib1_next = Some((at, tb));
        let sm = self.short_msg.map_or(0, |(s, _)| s) | crate::idle::paging::SM_SYSTEM_INFO_MODIFICATION;
        self.short_msg = Some((sm, at));
        Ok(at)
    }

    /// Contention-based preambles of the cell's RACH-ConfigCommon per SSB (TS 38.321 V19.4.0 5.1.1; one SSB in the lab).
    fn cb_preambles(&self) -> u8 {
        use crate::phy::Sib1SsbPerRachOccasion as S;
        let total = self.rach.total_number_of_ra_preambles.unwrap_or(64);
        match self.rach.ssb_per_rach_occasion {
            None => total,
            Some(S::OneEighth(c) | S::OneFourth(c) | S::OneHalf(c) | S::One(c) | S::Two(c) | S::Four(c) | S::Eight(c) | S::Sixteen(c)) => c,
        }
    }

    /// ra-PreambleIndex of a contention-free handover resource: the first preamble after the contention-based range (TS 38.321
    /// 5.1.1: the preambles of an SSB that are not contention-based), or [`LAB_HO_CFRA_PREAMBLE`] when the range is all 64.
    fn cfra_preamble(&self) -> u8 {
        let cb = self.cb_preambles();
        if cb < self.rach.total_number_of_ra_preambles.unwrap_or(64) { cb } else { LAB_HO_CFRA_PREAMBLE }
    }

    /// Identity of this UE in a multi-UE cell (one `RanCore` leg per UE on a shared core plane): RAN UE NGAP ID, first
    /// TC-RNTI and the first downlink TEID it hands out, so that legs never collide on N2/N3 or in the cell's RNTI space.
    pub fn set_ue_identity(&mut self, ran_ue: u32, first_tc_rnti: u16, first_dl_teid: u32) {
        self.ran_ue = ran_ue;
        self.next_tc_rnti = first_tc_rnti;
        self.next_dl_teid = first_dl_teid;
    }

    pub fn ran_ue_ngap_id(&self) -> u32 {
        self.ran_ue
    }

    /// The served cell.
    pub fn cell(&self) -> &CellIdentity {
        &self.cell
    }

    /// Initial UE Message of an NR NTN cell (TS 38.413 8.6.1, 9.2.5.1): User Location Information NR with the
    /// `NR NTN TAI Information` extension (9.3.3.53: serving PLMN and the TAC broadcast in the cell; no UE-location-derived
    /// TAC, the gNB has no UE location report), through the generic NGAP engine.
    fn initial_ue_message_ntn(&self, nas: Vec<u8>) -> R<Vec<u8>> {
        use crate::ngap::{ids, msg, ntn, pdu, schema};
        let plmn = encode_plmn(self.mcc, &self.mnc).map_err(err("PLMN"))?;
        let info = ntn::NrNtnTaiInformation { serving_plmn: plmn, tacs: vec![self.cell.tac_bytes()], ue_location_derived_tac: None };
        let uli = ntn::uli_nr_ntn(plmn, self.cell.nci, self.cell.tac_bytes(), &info).map_err(err("ULI NR NTN"))?;
        let p = pdu::Pdu::new(&schema::INITIAL_UE_MESSAGE)
            .with(ids::ID_RAN_UE_NGAP_ID, msg::ran_ue(self.ran_ue))
            .with(ids::ID_NAS_PDU, msg::oct(&nas))
            .with(ids::ID_USER_LOCATION_INFORMATION, uli)
            .with(ids::ID_RRC_ESTABLISHMENT_CAUSE, crate::ngap::aper::V::Enum(self.rrc_cause as u16));
        pdu::encode(&p).map_err(err("InitialUEMessage (NTN)"))
    }

    /// Let the host drive the core plane's clock (`advance_plane`) instead of
    /// the radio slot counter.
    pub fn set_plane_clock_external(&mut self, external: bool) {
        self.slot_clock_drives_plane = !external;
    }

    /// Advance the core plane by `dt_us` of simulated time and process what
    /// it delivered.
    pub fn advance_plane(&mut self, dt_us: u64) {
        self.plane.advance(dt_us);
        if let Err(e) = self.pump_core() {
            self.log.push(format!("gNB: core plane error: {}", e.0));
        }
    }

    /// The core plane (telemetry, tests).
    /// After a snapshot restore: the core's subscriber gets K/OPc back from the
    /// restoring side's eSIM provisioning (snapshots never contain them).
    pub fn reprovision_keys(&mut self, sub: &crate::aka::Subscriber) {
        self.plane.reprovision_keys(sub);
    }

    pub fn plane(&self) -> &dyn CorePlane {
        self.plane.as_ref()
    }

    pub fn plane_mut(&mut self) -> &mut dyn CorePlane {
        self.plane.as_mut()
    }

    /// Uplink transport-block size the UE must use (PUSCH TBS).
    pub fn ul_tb_bytes(&self) -> usize {
        self.phy.ul_tb_bytes()
    }

    pub fn ue_address(&self) -> Option<core::net::IpAddr> {
        self.plane.ue_address()
    }

    /// L1 slot counter (30 kHz SCS) advanced by the PHY: stamps outgoing
    /// items and schedules the periodic MIB/SIB1 broadcast.
    /// The UE's BWP entity as this gNB configures it with `plan`: the initial BWPs of the cell's SIB1 plus the plan.
    fn bwp_entity_for(&self, plan: &crate::rrc_proc::config::BwpPlan) -> Option<crate::mac::bwp::BwpEntity> {
        let i = crate::ue_modem::sib1_initial_bwps(&self.sib1_tb)?;
        let mut dl = vec![i.dl];
        let mut ul = vec![i.ul];
        dl.extend(plan.bwps.iter().copied());
        ul.extend(plan.bwps.iter().copied());
        crate::mac::bwp::BwpEntity::new(crate::mac::bwp::BwpConfig {
            dl,
            ul,
            first_active_dl: Some(plan.first_active),
            first_active_ul: Some(plan.first_active),
            default_dl: plan.default_dl,
            inactivity_ms: plan.inactivity_ms,
            unpaired: i.unpaired,
            delay_type2: false,
        })
        .ok()
    }

    /// A transport block was scheduled on the UE's C-RNTI in either direction: its PDCCH restarts bwp-InactivityTimer.
    fn bwp_scheduled(&mut self) {
        if let Some(b) = self.ue_bwp.as_mut() {
            b.on_pdcch_scheduling(u64::from(self.slot));
        }
    }

    pub fn tick(&mut self, slot: u32) {
        self.slot = slot;
        if self.ra != GnbRa::Connected {
            self.ue_bwp = None;
        } else if let Some(s) = self.ue_bwp.as_mut().and_then(|b| b.tick(u64::from(slot))) {
            self.log.push(format!("gNB: bwp-InactivityTimer of the UE expired: DL BWP {}, UL BWP {}", s.dl, s.ul));
        }
        // The core plane (network fabric) runs on the radio clock unless the
        // host drives it with simulated wall time.
        if self.slot_clock_drives_plane {
            self.plane.advance(SLOT_US);
        }
        if let Err(e) = self.pump_core() {
            self.log.push(format!("gNB: core plane error: {}", e.0));
        }
        let due = |last: Option<u32>, period: u32| last.map_or(true, |l| slot.wrapping_sub(l) >= period);
        // the SSB/MIB is always on (also while a UE is connected): the UE's radio link monitoring measures it (TS 38.133 8.1)
        if due(self.last_mib, self.ssb_period_slots) {
            self.last_mib = Some(slot);
            self.dl_ctl.push_back(RadioItem::new(ItemKind::DlBcchBch, self.mib_tb.to_vec()).with_slot(slot));
        }
        if let Some(n) = &self.cell.ntn {
            // SIB19 (TS 38.331 5.2.2.2.2: NTN UEs keep it valid in RRC_CONNECTED too): every si-Periodicity, 10 ms frames
            let period = n.sib19_scheduling.periodicity_frames() * 10 * crate::ue_rach::SLOTS_PER_MS;
            if due(self.last_sib19, period) {
                self.last_sib19 = Some(slot);
                self.dl_ctl.push_back(RadioItem::new(ItemKind::DlBcchDlSch, n.sib19_pdu.clone()).with_rnti(SI_RNTI).with_slot(slot));
            }
        }
        // SIB1 is broadcast while a UE is connected too (a UE that lost its connection without the gNB noticing, e.g. after
        // a SIM removal, needs it for its cell search; the connected UE ignores it)
        if due(self.last_sib1, SIB1_PERIOD_SLOTS) {
            self.last_sib1 = Some(slot);
            let it = RadioItem::new(ItemKind::DlBcchDlSch, self.sib1_tb.clone()).with_rnti(SI_RNTI).with_slot(slot);
            self.dl_ctl.push_back(it);
        }
        if slot % SLOTS_PER_FRAME == 0 {
            self.short_message_frame(slot);
        }
        if slot % SLOTS_PER_FRAME == 0 && !self.pages.is_empty() {
            self.paging_frame(slot);
        }
        self.inactivity_check(slot);
    }

    /// The configured RRC inactivity trigger (`inactivity_slots`): a connected UE with AS security, a DRB, the AMF's assistance
    /// information and no RRC procedure in flight that sent or received no DCCH/DTCH block for that long goes to RRC_INACTIVE.
    /// PDCP t-Reordering of the DRBs on an NTN cell: the GEO profile's 1500 ms (NTN-016); `None` = the lab ms100.
    fn ntn_pdcp_t_reordering_ms(&self) -> Option<u32> {
        self.cell.ntn.as_ref().map(|_| sw_ntn_geo::profile::GEO_PROFILE.pdcp_t_reordering_ms)
    }

    fn inactivity_check(&mut self, slot: u32) {
        let Some(n) = self.inactivity_slots else { return };
        if self.ra != GnbRa::Connected || !self.as_secure || self.drbs.is_empty() || self.suspended.is_some() || self.cn_inactive.is_none() {
            self.last_activity = slot;
            return;
        }
        let busy = self.resume_pending || self.reest_pending || self.reest_resume_tx.is_some() || !self.pending_sessions.is_empty() || !self.pending_releases.is_empty() || !self.dl.is_empty() || self.ng_release.is_some() || self.ho.is_some();
        if busy {
            self.last_activity = slot;
            return;
        }
        if slot.wrapping_sub(self.last_activity) >= n {
            self.log.push(format!("gNB: RRC inactivity ({n} slots without user or signalling data): suspending the UE"));
            if let Err(e) = self.suspend_ue() {
                self.log.push(format!("gNB: inactivity suspend failed: {}", e.0));
            }
            self.last_activity = slot;
        }
    }

    /// Frame start: a pending SIB1 change takes effect at its modification boundary (broadcast at once); while a Short Message
    /// is pending, the DCI 1_0 with P-RNTI and Short Messages Indicator 10 goes out in the frame's paging occasion (lab PCCH
    /// config: N = T, Ns = 1, so every frame has one PO; TS 38.304 V19.3.0 7.1). On the item radio the DCI is a P-RNTI
    /// BCCH-DL-SCH item with `SHORT_MESSAGE_ITEM_FLAG` and the packed DCI bits as payload (no PDSCH follows).
    fn short_message_frame(&mut self, slot: u32) {
        let frame = slot / SLOTS_PER_FRAME;
        if self.sib1_next.as_ref().is_some_and(|(at, _)| frame >= *at) {
            let (_, tb) = self.sib1_next.take().unwrap();
            self.sib1_tb = tb;
            self.last_sib1 = None;
            self.log.push(format!("{SIB1_CHANGE_APPLIED_LOG} at SFN {} (BCCH modification boundary)", frame % 1024));
        }
        match self.short_msg {
            Some((sm, until)) if frame < until => match crate::idle::paging::encode_short_message_dci(sm, self.coreset0_rbs) {
                Ok(dci) => {
                    self.short_messages_sent += 1;
                    let mut it = RadioItem::new(ItemKind::DlBcchDlSch, dci).with_rnti(crate::idle::gnb::P_RNTI).with_slot(slot);
                    it.flags = crate::idle::paging::SHORT_MESSAGE_ITEM_FLAG;
                    self.dl_ctl.push_back(it);
                }
                Err(e) => self.log.push(format!("gNB: Short Message DCI does not encode: {e}")),
            },
            Some(_) => self.short_msg = None,
            None => {}
        }
    }

    /// Paging occasions of the frame that starts at `slot` (TS 38.304 V19.3.0 7.1: PF where (SFN + PF_offset) mod T = (T div N) *
    /// (UE_ID mod N), PO i_s = floor(UE_ID / N) mod Ns; the lab cell has Ns = 1): one PCCH Paging message (TS 38.331 V19.4.0
    /// 5.3.2.2, at most 32 PagingRecords) with the records due, sent on the DL-SCH scheduled by P-RNTI (TS 38.321 Table 7.1-1;
    /// the item radio carries it like the SI-RNTI broadcast, `rnti` = P-RNTI).
    fn paging_frame(&mut self, slot: u32) {
        use crate::idle::gnb::{encode_pcch, PageTarget, MAX_RECORDS, P_RNTI};
        let p = lab_paging_params();
        let sfn = (slot / SLOTS_PER_FRAME) % 1024;
        let (due, rest): (Vec<_>, Vec<_>) = core::mem::take(&mut self.pages).into_iter().partition(|(_, _, ue_id, t)| p.is_paging_frame(sfn, *t, u32::from(*ue_id)));
        self.pages = rest;
        if due.is_empty() {
            return;
        }
        let mut targets = Vec::new();
        for (kind, id, _, _) in due.iter().take(MAX_RECORDS) {
            match (kind, id.len()) {
                (0, 6) => targets.push((PageTarget::STmsi(id.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b))), false)),
                (1, 5) => targets.push((PageTarget::IRnti(id[..].try_into().unwrap()), false)),
                _ => {}
            }
        }
        // PCCH is carried by an RLC TM entity (TS 38.322 V19.3.0 5.2.1.1.1; one Paging message per TB, never segmented).
        match encode_pcch(&targets).map_err(|e| format!("{e}")).and_then(|p| crate::rlc_um::RlcTm.transmit(&p, self.phy.dl_tb_bytes()).map_err(|e| format!("RLC TM {e:?}"))) {
            Ok(pcch) => {
                self.log.push(format!("{PCCH_PAGING_LOG} at SFN {sfn} (slot {slot}): {:?}", targets.iter().map(|t| &t.0).collect::<Vec<_>>()));
                self.dl_ctl.push_back(RadioItem::new(ItemKind::DlBcchDlSch, pcch).with_rnti(P_RNTI).with_slot(slot));
            }
            Err(e) => self.log.push(format!("gNB: PCCH Paging does not encode: {e}")),
        }
    }

    /// RAN paging of the UE in RRC_INACTIVE for held downlink data (TS 38.300 V19.4.0 9.2.2.4.2 / TS 23.502 V19.9.0 4.8.2.2a): a
    /// PagingRecord with the UE's fullI-RNTI at its paging occasion; UE_ID from the AMF's UE Identity Index Value, T = the
    /// shortest of ran-PagingCycle, the UE specific DRX of the AMF and the cell default (TS 38.304 7.1). Without the AMF's
    /// assistance information the UE cannot be paged (its PO is unknown here).
    fn ran_page(&mut self) {
        if self.ran_paged || self.suspended.is_none() {
            return;
        }
        self.ran_paged = true;
        let Some((ue_id, drx, _)) = self.cn_inactive.clone() else {
            self.log.push("gNB: downlink for the RRC_INACTIVE UE held, no UE Identity Index Value from the AMF: no RAN paging".into());
            return;
        };
        let t = lab_paging_params().t(&[Some(LAB_RAN_PAGING_CYCLE_FRAMES), drx].into_iter().flatten().collect::<Vec<_>>());
        self.pages.push((1, lab_i_rnti(self.ran_ue).to_vec(), ue_id, t));
        self.log.push(format!("{RAN_PAGING_LOG} (fullI-RNTI {:02x?}, UE_ID {ue_id}, T {t} frames)", lab_i_rnti(self.ran_ue)));
    }

    /// Hand everything the MAC has queued for the UE to the PHY.
    fn flush_dl(&mut self) -> R<()> {
        while let Some(it) = self.dl_ctl.pop_front() {
            self.phy.dl_send(it)?;
        }
        if self.dl_sent.0 != self.slot {
            self.dl_sent = (self.slot, 0);
        }
        if self.ho.as_ref().is_some_and(|h| !h.accessed) {
            // handover in execution: the UE left the source and is not on the target yet (nothing is scheduled for it until
            // its random access on the target, TS 38.300 V19.4.0 9.2.3.2.1)
            return Ok(());
        }
        if !self.rel19.dl_active(u64::from(self.slot)) {
            return Ok(());
        }
        while !self.dl.is_empty() {
            if self.dl_tb_budget.is_some_and(|b| self.dl_sent.1 >= b) {
                self.dl_tbs_deferred += 1;
                break;
            }
            let tb = self.dl.pop_front().unwrap();
            self.dl_sent.1 += 1;
            self.dl_tbs_sent += 1;
            self.last_activity = self.slot;
            self.bwp_scheduled();
            self.phy.dl_send(RadioItem::new(ItemKind::DlDcch, tb).with_rnti(self.c_rnti).with_slot(self.slot))?;
        }
        Ok(())
    }

    /// One radio slot with an air interface: MAC schedules (`tick`), the PHY
    /// runs the slot (`advance`: DU transmit, O-RU, room channel, modem
    /// accelerator, UE transmit, DU receive) and uplink arrivals reach MAC.
    pub fn tick_air(&mut self, slot: u32, env: &mut dyn AirEnv) -> R<()> {
        self.tick(slot);
        let ids: Vec<u8> = self.drbs.keys().copied().collect();
        for id in ids {
            let ips = self.drbs.get_mut(&id).map(|d| d.bearer.tick(slot)).unwrap_or_default();
            self.ul_ip_to_n3(id, ips)?;
        }
        self.flush_dl()?;
        self.phy.advance(slot, env)?;
        self.drain_ul()
    }

    /// A slot of a switched-off cell (docs/sim-control.md 7.1): nothing is transmitted or received; the core plane keeps
    /// its clock (when the slot drives it) and whatever reaches this gNB from the core is discarded.
    pub fn tick_off(&mut self, slot: u32) {
        self.slot = slot;
        if self.slot_clock_drives_plane {
            self.plane.advance(SLOT_US);
        }
        // NG-C stays up while the radio is off: the UE Context Release Command of a lost UE is answered, the rest dropped
        loop {
            let msgs = self.plane.ngap_from_amf();
            if msgs.is_empty() {
                break;
            }
            for m in msgs {
                if classify(&m) == Some((0, 41)) {
                    if let Err(e) = self.on_ue_context_release_command(&m) {
                        self.log.push(format!("gNB: {}", e.0));
                    }
                }
            }
        }
        // the core's log (AN release, CM-IDLE, SMF) also while the radio is off
        self.log.extend(self.plane.take_log());
        let _ = self.plane.n3_downlink();
        self.dl_ctl.clear();
        self.dl.clear();
    }

    /// Power loss of the cell (docs/sim-control.md 7.1): the radio side loses every UE context (random access, RRC, SRB1,
    /// DRBs, PDU sessions awaiting their DRB, AS keys) and the broadcast restarts from scratch when the cell is on again.
    pub fn reset_radio(&mut self) {
        // the NG-C side of the gNB stays up: it asks the AMF to release the lost UE (TS 23.502 4.2.6, AN release)
        if let Err(e) = self.request_ue_context_release() {
            self.log.push(format!("gNB: UE Context Release Request failed: {}", e.0));
        }
        self.ra = GnbRa::Idle;
        self.c_rnti = 0;
        self.srb = Srb1Bearer::new(false, self.phy.dl_tb_bytes());
        self.drbs.clear();
        self.pending_sessions.clear();
        self.held_setups.clear();
        self.k_gnb = None;
        self.ue_context = false;
        self.as_secure = false;
        self.dl.clear();
        self.dl_ctl.clear();
        self.last_mib = None;
        self.last_sib1 = None;
        self.phy.reset();
        while self.phy.dl_recv().is_some() || self.phy.ul_recv().is_some() {}
        let trace = self.rrc.trace.take();
        self.rrc = RrcGnb::new(self.rrc_cell(), 0);
        self.reest_pending = false;
        self.reest_resume_tx = None;
        self.reest_held_dl.clear();
        self.suspended = None;
        self.release_on_resume = false;
        self.resume_pending = false;
        self.cn_inactive = None;
        self.pages.clear();
        self.ran_paged = false;
        self.ho = None;
        self.rrc.trace = trace;
        self.log.push("gNB: radio-side UE contexts lost (cell off or UE re-access)".into());
    }

    /// Next downlink item the UE accelerator delivers to the modem mailbox
    /// (BCCH, RAR, Msg4, DCCH TBs, L1 events).
    pub fn poll_dl_item(&mut self) -> R<Option<RadioItem>> {
        self.flush_dl()?;
        Ok(self.phy.dl_recv())
    }

    /// One uplink item from the UE modem (Msg1, Msg3, TA command, DCCH TBs)
    /// handed to the PHY accelerator; with `SimPhy` it arrives immediately,
    /// with an air interface it arrives after the radio slots it needs.
    pub fn on_ul_item(&mut self, it: &RadioItem) -> R<()> {
        self.phy.ue_ul_send(it.clone())?;
        self.drain_ul()
    }

    fn drain_ul(&mut self) -> R<()> {
        while let Some(it) = self.phy.ul_recv() {
            self.handle_ul(&it)?;
        }
        Ok(())
    }

    fn handle_ul(&mut self, it: &RadioItem) -> R<()> {
        match it.kind {
            ItemKind::UlPrach => self.on_prach(it),
            ItemKind::UlCcch => self.on_msg3(it),
            ItemKind::UlTimingAdvance if it.flags != 0 => {
                self.log.push(format!("gNB: UE applied timing advance adjustment {}", it.info));
                Ok(())
            }
            ItemKind::UlTimingAdvance => {
                self.ta_applied = Some(it.info as u16);
                self.log.push(format!("gNB: UE applied timing advance command {}", it.info));
                Ok(())
            }
            ItemKind::UlDcch if self.ra == GnbRa::Connected && it.rnti == self.c_rnti => {
                self.last_activity = self.slot;
                self.bwp_scheduled();
                self.on_ul_tb(&it.payload)
            }
            _ => Ok(()),
        }
    }

    /// PRACH reception: the UE PHY's preamble (Zadoff-Chu sequence of the
    /// requested index) is detected by the gNB's correlator (`phy::prach`).
    fn on_prach(&mut self, it: &RadioItem) -> R<()> {
        if self.ra == GnbRa::Connected && self.ho.as_ref().is_none_or(|h| h.accessed) {
            // (an accessed handover whose Complete never came is dropped with the old C-RNTI)
            self.ho = None;
            // the cell's one UE accesses again: it lost the connection (RLF, card removed) without the gNB noticing. Its old
            // C-RNTI and the blocks queued for it are gone; the AS context (K_gNB, SRB2, DRBs, N3) is kept until Msg3 tells
            // RRCReestablishmentRequest (TS 38.331 5.3.7: the context is reused) from RRCSetupRequest (`on_msg3` drops it;
            // TBD: NGAP UE Context Release Request, cause radio-connection-with-ue-lost)
            self.log.push("gNB: random access from the connected UE: old C-RNTI released, AS context kept until Msg3".into());
            self.ra = GnbRa::Idle;
            self.c_rnti = 0;
            self.dl.clear();
            self.phy.reset();
        }
        let air = self.phy.is_air_interface();
        let (rapid, ta_command, note) = if air {
            // The DU PHY already detected the preamble from the O-RU's Type 3
            // U-plane IQ and measured its delay: `flags` = RAPID, `info` = T_A.
            (it.flags, it.info as u16, "O-RAN PRACH".to_string())
        } else {
            let sent = it.flags;
            let pre = generate_sib1_short_prach_preamble(self.rach, sent).map_err(err("PRACH preamble"))?;
            let n = pre.samples.len();
            let observed: Vec<Complex64> = (0..n)
                .map(|bin| {
                    let mut a = Complex64::ZERO;
                    for (k, x) in pre.samples.iter().enumerate() {
                        let ph = -core::f64::consts::TAU * ((bin * k) % n) as f64 / n as f64;
                        let (c, sn) = (ph.cos(), ph.sin());
                        a.re += x.re * c - x.im * sn;
                        a.im += x.re * sn + x.im * c;
                    }
                    a
                })
                .collect();
            let det = detect_sib1_short_prach_preambles(self.rach, &observed, 0.8).map_err(err("PRACH detect"))?;
            let Some(d) = det.first() else {
                self.log.push("gNB: PRACH not detected".into());
                return Ok(());
            };
            (d.preamble_index, self.ta_command, format!("ramping counter {}", it.info))
        };
        let ra_rnti = compute_ra_rnti(self.prach_occ.0, self.prach_occ.1, 0, 0).ok_or_else(|| SimNetworkError("RA-RNTI".into()))?;
        self.log.push(format!("gNB: PRACH preamble {rapid} detected (RA-RNTI {ra_rnti:#x}, {note})"));
        if !air {
            // L1 event for the UE MAC: the occasion it used (an air
            // interface's modem accelerator reports this itself).
            let occ = u32::from(self.prach_occ.0) | u32::from(self.prach_occ.1) << 8;
            self.dl_ctl.push_back(RadioItem::new(ItemKind::DlPrachSent, vec![]).with_slot(self.slot).with_info(occ));
        }
        if rapid >= self.cb_preambles() && self.ho.as_ref().is_none_or(|h| h.accessed || h.preamble != Some(rapid)) {
            // a preamble of the non-contention-based range of this cell (TS 38.321 V19.4.0 5.1.1) that no UE was given: no RAR
            self.log.push(format!("gNB: PRACH preamble {rapid} is outside the {} contention-based preambles and not assigned: no RAR", self.cb_preambles()));
            return Ok(());
        }
        if self.drop_rar > 0 {
            self.drop_rar -= 1;
            self.log.push(format!("gNB: RAR for preamble {rapid} dropped (fault injection)"));
            return Ok(());
        }
        if let Some(h) = self.ho.clone().filter(|h| !h.accessed) {
            if h.preamble == Some(rapid) {
                // contention-free access to the target SpCell (TS 38.321 V19.4.0 5.1.4: the RAR with the RAPID completes it): the
                // RAR's Temporary C-RNTI field carries the C-RNTI of newUE-Identity (the UE keeps that one)
                let rar_slot = self.slot + DL_RESPONSE_DELAY_SLOTS;
                let grant = self.phy.msg3_rar_grant(1, 0)?;
                let rar = RandomAccessResponse { rapid, timing_advance_command: ta_command, uplink_grant: grant, temporary_c_rnti: h.new_c_rnti };
                let tb = self.rar_tb(rar)?;
                self.dl_ctl.push_back(RadioItem::new(ItemKind::DlRar, tb).with_rnti(ra_rnti).with_slot(rar_slot).with_info(self.phy.ul_tb_bytes() as u32));
                return self.handover_access(&format!("contention-free, dedicated preamble {rapid}"), ta_command);
            }
            // a contention-based preamble while the handover runs: the UE's contention-based access to the target (Msg3 with the
            // C-RNTI MAC CE) or, after its T304 expiry (TS 38.331 5.3.5.8.3), the RRC re-establishment on the source
            // configuration: Msg3 tells (`on_msg3`); nothing is sent on the old C-RNTI any more
            self.ra = GnbRa::Idle;
            self.c_rnti = 0;
            self.log.push(format!("{HANDOVER_LOG} to PCI {}: contention-based preamble {rapid} (dedicated {:?}): Msg3 decides", h.target_pci, h.preamble));
        }
        let tc_rnti = self.next_tc_rnti;
        self.next_tc_rnti = self.next_tc_rnti.wrapping_add(1);
        let rar_slot = self.slot + DL_RESPONSE_DELAY_SLOTS;
        let grant = self.phy.msg3_rar_grant(1, 0)?;
        let rar = RandomAccessResponse { rapid, timing_advance_command: ta_command, uplink_grant: grant, temporary_c_rnti: tc_rnti };
        let tb = self.rar_tb(rar)?;
        self.dl_ctl.push_back(RadioItem::new(ItemKind::DlRar, tb).with_rnti(ra_rnti).with_slot(rar_slot).with_info(self.phy.ul_tb_bytes() as u32));
        self.ra = GnbRa::AwaitMsg3 { tc_rnti };
        self.log.push(format!("gNB: RAR sent (RAPID {rapid}, TC-RNTI {tc_rnti:#x}, TA {}, Msg3 grant {grant:#x} = {} bytes)", ta_command, self.phy.ul_tb_bytes()));
        Ok(())
    }

    /// Msg3 reception (RRCSetupRequest) and Msg4 (contention resolution
    /// identity + RRCSetup).
    fn on_msg3(&mut self, it: &RadioItem) -> R<()> {
        let GnbRa::AwaitMsg3 { tc_rnti } = self.ra else { return Ok(()) };
        if it.rnti != tc_rnti {
            return Ok(());
        }
        let tb = &it.payload;
        if let Some(h) = self.ho.clone().filter(|h| !h.accessed) {
            let crnti = split_ul_mac_pdu(tb).and_then(|(_, ces)| ces.iter().find_map(|c| if let crate::mac::ce::MacCe::CRnti(r) = c { Some(*r) } else { None }));
            if crnti == Some(h.new_c_rnti) {
                // contention-based access to the target: Msg3 with the C-RNTI MAC CE of newUE-Identity; contention resolution is a
                // PDCCH addressed to that C-RNTI (TS 38.321 V19.4.0 5.1.5; the item radio has no PDCCH: a padding-only DL-SCH
                // block on the C-RNTI stands for it), the TEMPORARY_C-RNTI is discarded
                let mut pad = vec![63u8];
                pad.resize(self.phy.dl_tb_bytes().max(1), 0);
                self.dl_ctl.push_back(RadioItem::new(ItemKind::DlDcch, pad).with_rnti(h.new_c_rnti).with_slot(self.slot + DL_RESPONSE_DELAY_SLOTS));
                return self.handover_access(&format!("contention-based, Msg3 C-RNTI MAC CE {:#06x} on TC-RNTI {tc_rnti:#06x}", h.new_c_rnti), self.ta_command);
            }
            // not the handover UE's C-RNTI: the re-establishment after a T304 expiry (or a new RRC setup): the handover is
            // abandoned, the source AS context stays for the RRCReestablishmentRequest
            self.ho = None;
            self.dl.clear();
            self.log.push(format!("{HANDOVER_LOG} to PCI {} abandoned: Msg3 without the C-RNTI MAC CE {:#06x} ({crnti:?})", h.target_pci, h.new_c_rnti));
        }
        let sdu = match decode_msg3_ccch_mac_pdu(tb) {
            Ok(s) => s,
            Err(e) => {
                // Msg3 with MAC CEs after the UL-CCCH SDU (TS 38.321 6.1.2 UL order; the NTN Timing Advance Report, 5.4.8)
                let Some((_, ces)) = split_ul_mac_pdu(tb) else { return Err(err("Msg3 MAC")(e)) };
                let Some(s) = ces.iter().find_map(|c| if let crate::mac::ce::MacCe::Ccch48(s) = c { Some(*s) } else { None }) else {
                    return Err(err("Msg3 MAC")(e));
                };
                for c in ces.iter().filter(|c| !matches!(c, crate::mac::ce::MacCe::Ccch48(_))) {
                    self.on_ul_ce(c);
                }
                s
            }
        };
        // UL-CCCH TMD PDU -> RLC TM entity -> RRC (TS 38.322 V19.3.0 5.2.1.2.1: delivered without modification).
        let sdu: [u8; 6] = crate::rlc_um::RlcTm
            .receive(&sdu)
            .map_err(err("Msg3 RLC TM"))?
            .try_into()
            .map_err(err("Msg3 RLC TM"))?;
        let reestablishment = matches!(crate::rrc_proc::msg::peek_ul_ccch(&sdu), Ok((alt, _)) if alt == "rrcReestablishmentRequest");
        let resume = matches!(crate::rrc_proc::msg::peek_ul_ccch(&sdu), Ok((alt, _)) if alt == "rrcResumeRequest");
        if resume {
            if self.resume(tc_rnti, &sdu)? {
                return Ok(());
            }
            self.suspended = None;
            self.release_on_resume = false;
            // the RRC Establishment Cause of the Initial UE Message after the fallback follows the resumeCause (TS 38.331 V19.4.0
            // ResumeCause and EstablishmentCause share their first eight values; rna-Update has no establishment cause:
            // mo-Signalling, a lab mapping; mps/mcs-PriorityAccess are 9/10 in ResumeCause, 8/9 in EstablishmentCause)
            let cause = crate::rrc_proc::msg::peek_ul_ccch(&sdu).ok().and_then(|(alt, b)| b.get(alt).and_then(|i| i.get("resumeCause")).and_then(|c| c.int()));
            self.rrc_cause = match cause {
                Some(0) => RrcEstablishmentCause::Emergency,
                Some(1) => RrcEstablishmentCause::HighPriorityAccess,
                Some(2) => RrcEstablishmentCause::MtAccess,
                Some(4) => RrcEstablishmentCause::MoData,
                Some(5) => RrcEstablishmentCause::MoVoiceCall,
                Some(6) => RrcEstablishmentCause::MoVideoCall,
                Some(7) => RrcEstablishmentCause::MoSms,
                Some(9) => RrcEstablishmentCause::MpsPriorityAccess,
                Some(10) => RrcEstablishmentCause::McsPriorityAccess,
                _ => RrcEstablishmentCause::MoSignalling,
            };
            self.log.push(format!("gNB: Msg3 on TC-RNTI {tc_rnti:#x}: RRCResumeRequest without a matching UE context: RRCSetup fallback (resumeCause {cause:?})"));
        } else if reestablishment {
            if self.reestablish(tc_rnti, &sdu)? {
                return Ok(());
            }
            // no context or shortMAC-I mismatch: RRCSetup (TS 38.331 5.3.7.4 network side, 5.3.3.4 on the UE)
            self.log.push(format!("gNB: Msg3 on TC-RNTI {tc_rnti:#x}: RRCReestablishmentRequest without a matching UE context: RRCSetup fallback"));
        } else {
            let req = decode_rrc_setup_request(&sdu).map_err(err("RRCSetupRequest"))?;
            let InitialUeIdentity::RandomValue(id) = req.ue_identity else {
                return Err(SimNetworkError("RRCSetupRequest without random ue-Identity".into()));
            };
            self.log.push(format!("gNB: Msg3 received on TC-RNTI {tc_rnti:#x}: RRCSetupRequest, ue-Identity random {id:#012x}, cause {:?}", req.establishment_cause));
            use crate::phy::RrcEstablishmentCause as Rrc;
            self.rrc_cause = match req.establishment_cause {
                Rrc::Emergency => RrcEstablishmentCause::Emergency,
                Rrc::HighPriorityAccess => RrcEstablishmentCause::HighPriorityAccess,
                Rrc::MobileTerminatedAccess => RrcEstablishmentCause::MtAccess,
                Rrc::MobileOriginatedData => RrcEstablishmentCause::MoData,
                Rrc::MobileOriginatedVoiceCall => RrcEstablishmentCause::MoVoiceCall,
                Rrc::MobileOriginatedVideoCall => RrcEstablishmentCause::MoVideoCall,
                Rrc::MobileOriginatedSms => RrcEstablishmentCause::MoSms,
                Rrc::MpsPriorityAccess => RrcEstablishmentCause::MpsPriorityAccess,
                Rrc::McsPriorityAccess => RrcEstablishmentCause::McsPriorityAccess,
                // mo-Signalling and the spare values (TS 38.331: spare values are not sent)
                _ => RrcEstablishmentCause::MoSignalling,
            };
        }
        if self.ue_context || self.k_gnb.is_some() {
            // A new RRC connection while the (single) UE's old one is still up here: the UE lost the radio link (TS 38.331
            // 5.3.10) and starts over with a fresh SRB1 (PDCP COUNTs from 0, no AS security, TS 38.323 5.1.1): drop the old
            // SRB1/AS/DRB state, or the first protected DL fails the UE's integrity check. TBD: NGAP UE Context Release Request
            // for the old UE association (TS 38.413 8.3.2).
            self.srb = Srb1Bearer::new(false, self.phy.dl_tb_bytes());
            self.drbs.clear();
            self.pending_sessions.clear();
            self.pending_releases.clear();
            self.session_ambr.clear();
            self.held_dl_nas.clear();
            self.held_setups.clear();
            self.k_gnb = None;
            self.ue_context = false;
            self.as_secure = false;
            // also a UE that was in RRC_INACTIVE here (its resume failed, e.g. T319 expiry, and it starts over from RRC_IDLE): the
            // Inactive AS context and the downlink held for it are gone, or the new connection's downlink would stay held
            self.suspended = None;
            self.release_on_resume = false;
            self.resume_pending = false;
            self.reest_pending = false;
            self.reest_resume_tx = None;
            self.reest_held_dl.clear();
            self.cn_inactive = None;
            self.pages.retain(|p| p.0 != 1);
            self.ran_paged = false;
            self.ho = None;
            self.log.push("gNB: RRCSetupRequest while the previous RRC connection was up: old SRB1/AS/DRB state dropped".into());
        }
        let (identity, restart) = if self.mismatch_contention > 0 {
            self.mismatch_contention -= 1;
            let mut other = sdu;
            other[0] ^= 0xff;
            self.log.push("gNB: contention resolved in favour of another UE (fault injection)".into());
            (other, true)
        } else {
            (sdu, false)
        };
        let setup = encode_initial_rrc_setup(0, 0).map_err(err("RRCSetup"))?;
        // DL-CCCH RRCSetup through the RLC TM entity: no header, no segmentation (TS 38.322 V19.3.0 5.2.1.1.1); an SDU larger
        // than the transport block (less the MAC subheader and the contention resolution CE) is refused, not segmented.
        let tmd = crate::rlc_um::RlcTm.transmit(&setup.bytes, (self.phy.dl_tb_bytes()).saturating_sub(9)).map_err(err("RRCSetup RLC TM"))?;
        let msg4 = encode_msg4_mac_pdu(identity, &tmd, self.phy.dl_tb_bytes() * 8).map_err(err("Msg4"))?;
        self.dl_ctl.push_back(RadioItem::new(ItemKind::DlCcch, msg4).with_rnti(tc_rnti).with_slot(self.slot + DL_RESPONSE_DELAY_SLOTS));
        if restart {
            self.ra = GnbRa::Idle;
        } else {
            self.ra = GnbRa::Connected;
            self.c_rnti = tc_rnti;
            self.srb = Srb1Bearer::new(false, self.phy.dl_tb_bytes());
            let trace = self.rrc.trace.take();
            self.rrc = RrcGnb::new(self.rrc_cell(), tc_rnti);
            self.rrc.trace = trace;
            self.log.push(format!("gNB: Msg4 sent (contention resolution + RRCSetup); C-RNTI {tc_rnti:#x}"));
        }
        Ok(())
    }

    /// Intra-gNB handover of the connected UE (TS 38.300 V19.4.0 9.2.3.2.1 without the Xn/N2 preparation; TS 38.331 V19.4.0
    /// 5.3.5.5.2 on the UE): one RRCReconfiguration on SRB1 (source keys, the source C-RNTI) whose masterCellGroup carries
    /// reconfigurationWithSync (spCellConfigCommon physCellId `target_pci`, newUE-Identity = a fresh C-RNTI, `t304_ms`, with `cfra`
    /// a rach-ConfigDedicated CFRA resource SSB 0 / [`LAB_HO_CFRA_PREAMBLE`]; an NTN cell adds its NTN-Config, the SIB19 one: same
    /// satellite) and masterKeyUpdate with the current NCC: no unused {NH, NCC} pair here (the gNB has no NH chain), so K_gNB* is
    /// the horizontal derivation from K_gNB for the target PCI and ARFCN-DL (TS 33.501 V19.7.0 6.9.2.3.1, Annex A.11; ARFCN 0 on
    /// both sides, Q-W8b). Until the UE accesses the target nothing is scheduled for it and the N3 downlink is held; at the
    /// dedicated preamble the gNB switches SRB1 and the DRBs (PDCP re-established) to K_gNB* and the C-RNTI; the
    /// RRCReconfigurationComplete on the new keys ends the handover. The RanCore models one cell: the target is a PCI of the same
    /// carrier, broadcast (MIB/SIB1), NR cell identity and TAC; no NGAP (intra-gNB). `cfra = false`: no rach-ConfigDedicated, the
    /// UE accesses the target contention-based (Msg3 with its C-RNTI MAC CE, `on_msg3`).
    pub fn start_handover(&mut self, target_pci: u16, cfra: bool, t304_ms: u32) -> R<String> {
        if !(self.ra == GnbRa::Connected && self.as_secure && self.k_gnb.is_some()) {
            return Err(SimNetworkError("handover: no connected UE with AS security".into()));
        }
        if self.ho.is_some() || self.suspended.is_some() || self.resume_pending || self.reest_pending || self.reest_resume_tx.is_some() || !self.pending_sessions.is_empty() || !self.pending_releases.is_empty() {
            return Err(SimNetworkError("handover: another RRC procedure is in progress".into()));
        }
        let sec = self.rrc.security().cloned().ok_or_else(|| SimNetworkError("handover without AS security".into()))?;
        let (target, ncc, how) = self.target_key(&sec, target_pci)?;
        let new_c_rnti = self.next_tc_rnti;
        self.next_tc_rnti = self.next_tc_rnti.wrapping_add(1);
        let preamble = cfra.then(|| self.cfra_preamble());
        let cmd = crate::mobility::HoCommand { target_pci, new_c_rnti, t304_ms, ncc, cfra: preamble.map(|p| (0, p)) };
        let ntn = self.cell.ntn.as_ref().and_then(|n| crate::rrc::ntn::extract_sib19(&n.sib19_pdu).ok().flatten()).and_then(|s| s.ntn_config);
        let tx = self.rrc.reserve_reconfiguration().map_err(err("RRCReconfiguration"))?;
        let pdu = match &ntn {
            Some(c) => cmd.encode_with_ntn(tx, c),
            None => cmd.encode(tx),
        }
        .map_err(err("RRCReconfiguration with reconfigurationWithSync"))?;
        self.rrc.record_dl(&pdu);
        self.send_rrc_bytes(&pdu)?;
        // everything queued for the UE goes now, on the source C-RNTI and keys, the command last (the scheduler budget does not
        // defer it: after the command the UE is not scheduled until it accesses the target)
        while let Some(tb) = self.dl.pop_front() {
            self.dl_tbs_sent += 1;
            self.bwp_scheduled();
            self.phy.dl_send(RadioItem::new(ItemKind::DlDcch, tb).with_rnti(self.c_rnti).with_slot(self.slot))?;
        }
        self.ho = Some(GnbHandover { target_pci, new_c_rnti, preamble, tx, sec: target, accessed: false, ntn: ntn.is_some() });
        let line = format!(
            "{HANDOVER_COMMAND_LOG} to PCI {target_pci} (intra-gNB, tx {tx}, newUE-Identity {new_c_rnti:#06x}, t304 {t304_ms} ms, {}, masterKeyUpdate NCC {ncc} {how}, NTN-Config {})",
            match preamble {
                Some(p) => format!("CFRA SSB 0 preamble {p}"),
                None => "contention-based".into(),
            },
            if ntn.is_some() { "of the target" } else { "none" }
        );
        self.log.push(line.clone());
        Ok(line)
    }

    /// The UE accessed the target SpCell (dedicated preamble, or Msg3 with its C-RNTI MAC CE): the C-RNTI of newUE-Identity, SRB1
    /// and every DRB on the keys of K_gNB* (PDCP re-established on both sides, like the RRC re-establishment / resume of this
    /// gNB), the held downlink goes.
    /// Set or clear the Backoff Indicator of the RARs (TS 38.321 V19.4.0 6.2.2: 4-bit index of Table 7.2-1, 14 and 15
    /// reserved); returns the log line.
    pub fn set_rar_backoff(&mut self, bi: Option<u8>) -> R<String> {
        if let Some(b) = bi {
            if crate::ra_proc::backoff_ms(b).is_none() {
                return Err(SimNetworkError(format!("RAR backoff indicator {b}: Table 7.2-1 index 0..13 (14, 15 reserved)")));
            }
        }
        self.rar_backoff_bi = bi;
        let l = match bi {
            Some(b) => format!("gNB: RARs carry the Backoff Indicator {b} ({} ms, TS 38.321 Table 7.2-1)", crate::ra_proc::backoff_ms(b).unwrap_or(0)),
            None => "gNB: RARs without a Backoff Indicator".to_string(),
        };
        self.log.push(l.clone());
        Ok(l)
    }

    /// The RAR transport block of one RAPID: the single-RAPID encoder, or with [`RanCore::rar_backoff_bi`] a BI subPDU first
    /// (TS 38.321 V19.4.0 6.1.5, Figure 6.1.5-3), padded to the DL TB size.
    fn rar_tb(&self, rar: RandomAccessResponse) -> R<Vec<u8>> {
        let err = |w: &'static str| move |e: crate::ra_proc::RaMacError| SimNetworkError(format!("{w}: {e:?}"));
        match self.rar_backoff_bi {
            None => encode_random_access_response_transport_block(rar, self.phy.dl_tb_bytes() * 8).map_err(|e| SimNetworkError(format!("RAR: {e:?}"))),
            Some(bi) => {
                let mac = crate::ra_proc::MacRar { ta_command: rar.timing_advance_command, ul_grant: rar.uplink_grant, temporary_c_rnti: rar.temporary_c_rnti };
                crate::ra_proc::encode_rar_pdu(&[crate::ra_proc::RarSub::Bi(bi), crate::ra_proc::RarSub::Rapid { rapid: rar.rapid, rar: mac }], self.phy.dl_tb_bytes()).map_err(err("RAR with BI"))
            }
        }
    }

    fn handover_access(&mut self, how: &str, ta: u16) -> R<()> {
        let Some(h) = self.ho.as_mut() else { return Ok(()) };
        h.accessed = true;
        let (c_rnti, sec, pci) = (h.new_c_rnti, h.sec.clone(), h.target_pci);
        let k = sec.k_gnb;
        self.ra = GnbRa::Connected;
        self.c_rnti = c_rnti;
        self.rrc.apply_handover(sec, c_rnti);
        self.k_gnb = Some(k);
        let tb = self.phy.dl_tb_bytes();
        self.srb = Srb1Bearer::new(false, tb);
        self.srb.set_security(rrc_keys(&k, self.as_algs.0, self.as_algs.1));
        for (id, d) in self.drbs.iter_mut() {
            let s = PdcpSecurity { ciphering: self.as_algs.0, integrity: 0, k_enc: k_as(&k, AsKeyType::UpEncryption, self.as_algs.0), k_int: [0; 16], rb_identity: *id };
            d.bearer = DrbBearer::new(false, s, d.lcid, tb);
        }
        let held = core::mem::take(&mut self.reest_held_dl);
        let n = held.len();
        for (id, ip) in held {
            if let Some(d) = self.drbs.get_mut(&id) {
                self.dl.extend(d.bearer.send(&ip).map_err(err("gNB DRB"))?);
            }
        }
        self.log.push(format!(
            "{HANDOVER_ACCESS_LOG} on PCI {pci} ({how}, TA {ta}): C-RNTI {c_rnti:#06x}, SRB1 and DRBs {:?} on K_gNB*, {n} held downlink packet(s) sent",
            self.drbs.keys().collect::<Vec<_>>()
        ));
        Ok(())
    }

    /// K_gNB* (K_NG-RAN*) for a handover to `pci` and the NCC of the command (TS 33.501 V19.7.0 6.9.2.3.2 / 6.9.2.3.1): vertical
    /// from an unused {NH, NCC} pair of a PATH SWITCH REQUEST ACKNOWLEDGE (consumed), else horizontal from K_gNB with the
    /// current NCC. ARFCN-DL 0 on both sides (Q-W8b).
    fn target_key(&mut self, sec: &crate::rrc_proc::ue::AsSecurity, pci: u16) -> R<(crate::rrc_proc::ue::AsSecurity, u8, &'static str)> {
        match self.next_hop.take() {
            Some((ncc, nh)) => Ok((
                crate::rrc_proc::ue::AsSecurity { k_gnb: crate::kdf5g::k_gnb_star_vertical(&nh, pci, 0), ciphering: sec.ciphering, integrity: sec.integrity, ncc, nh: None },
                ncc,
                "vertical K_gNB* from the NH of the path switch",
            )),
            None => Ok((crate::rrc_proc::ue::derive_security(sec, sec.ncc, pci, 0).map_err(err("K_gNB*"))?, sec.ncc, "horizontal K_gNB*")),
        }
    }

    /// Source gNB: start an Xn handover of the connected UE to cell `target_pci` / `target_nci` of a neighbour gNB (TS 38.300
    /// V19.4.0 9.2.3.2.1 step 3; TS 23.502 V19.9.0 4.9.1.2.2 step 0): XnAP HANDOVER REQUEST (`xn_out`) with the UE context: AMF UE
    /// NGAP ID and GUAMI of the NG association, UE security capabilities, {K_NG-RAN*, NCC} for the target PCI (vertical from an
    /// unused NH, else horizontal), the PDU sessions (S-NSSAI, UPF UL tunnel, type, QoS flow) and the HandoverPreparationInformation
    /// whose sourceConfig lists the UE's DRBs. Nothing changes for the UE until the target's HandoverCommand arrives
    /// ([`RanCore::on_xn`]).
    pub fn xn_handover_start(&mut self, target_pci: u16, target_nci: u64) -> R<String> {
        if !(self.ra == GnbRa::Connected && self.as_secure && self.k_gnb.is_some() && self.ue_context) {
            return Err(SimNetworkError("Xn handover: no connected UE with AS security".into()));
        }
        if self.ho.is_some() || self.xn_src.is_some() || self.xn_tgt.is_some() || self.suspended.is_some() || self.resume_pending || self.reest_pending || self.reest_resume_tx.is_some() || !self.pending_sessions.is_empty() || !self.pending_releases.is_empty() {
            return Err(SimNetworkError("Xn handover: another RRC procedure is in progress".into()));
        }
        let sec = self.rrc.security().cloned().ok_or_else(|| SimNetworkError("Xn handover without AS security".into()))?;
        let (amf_ue, guami) = match (self.xn_facts.amf_ue, self.xn_facts.guami) {
            (Some(a), Some(g)) => (a, g),
            _ => return Err(SimNetworkError("Xn handover: no Initial Context Setup facts (AMF UE NGAP ID, GUAMI)".into())),
        };
        let mut sessions = Vec::new();
        let mut specs = Vec::new();
        for (id, d) in &self.drbs {
            let Some(&(sst, sd, five_qi, addr, ty)) = self.xn_facts.sessions.get(&d.pdu_session_id) else {
                return Err(SimNetworkError(format!("Xn handover: no setup facts for PDU session {}", d.pdu_session_id)));
            };
            // ARP priority level 1: the lab's QoS flow ARP (as the N2 PDU Session Resource Setup encoder, `ngap_pdu_session`)
            sessions.push(crate::xnap::XnSession { id: d.pdu_session_id, sst, sd, ul_upf: (addr.to_vec(), d.up.uplink_teid), session_type: ty, flows: vec![(d.up.qfi, five_qi, 1)], dl_forwarding: vec![d.up.qfi], security: self.xn_facts.up_policy.get(&d.pdu_session_id).copied() });
            specs.push(DrbSpec { drb_id: *id, pdu_session_id: d.pdu_session_id, qfi: d.up.qfi, lcid: d.lcid });
        }
        let (target, ncc, how) = self.target_key(&sec, target_pci)?;
        let plmn = encode_plmn(self.mcc, &self.mnc).map_err(err("PLMN"))?;
        let c = self.xn_facts.sec_cap;
        let req = crate::xnap::HandoverRequest {
            source_ue_id: self.ran_ue,
            cause_radio: crate::xnap::radio::HANDOVER_DESIRABLE_FOR_RADIO_REASONS,
            target_plmn: plmn,
            target_nci,
            guami,
            amf_ue_ngap_id: amf_ue,
            source_cp_address: self.plane.gnb_n3_address().to_vec(),
            sec_cap: [crate::xnap::from_ngap_sec_cap(c.0), crate::xnap::from_ngap_sec_cap(c.1), crate::xnap::from_ngap_sec_cap(c.2), crate::xnap::from_ngap_sec_cap(c.3)],
            k_ng_ran_star: target.k_gnb,
            ncc,
            // UE-AMBR: the lab AMF signals none in the Initial Context Setup (TS 38.413 9.2.2.1 UE Aggregate Maximum Bit Rate
            // absent); 0/0 = not known (TBD: PROGRESS Q-R19-9)
            ue_ambr: (0, 0),
            sessions,
            rrc_context: crate::mobility::handover_preparation_information_with(&specs).map_err(err("HandoverPreparationInformation"))?,
            history: vec![crate::mobility::last_visited_ngran_cell(plmn, self.cell.nci, 0)],
        };
        self.xn_out.push(req.encode().map_err(|e| SimNetworkError(format!("XnAP HANDOVER REQUEST: {e:?}")))?);
        self.xn_src = Some(XnSource { target_pci, command_sent: false, forwarded: 0, n2: false });
        let line = format!("{XN_REQUEST_LOG} (target PCI {target_pci}, NCI {target_nci:#x}, source UE XnAP ID {}, AMF UE NGAP ID {amf_ue}, NCC {ncc} {how}, DRB {:?})", self.ran_ue, specs.iter().map(|s| s.drb_id).collect::<Vec<_>>());
        self.log.push(line.clone());
        Ok(line)
    }

    /// An XnAP PDU from the peer gNB: HANDOVER REQUEST (target), HANDOVER REQUEST ACKNOWLEDGE / PREPARATION FAILURE and UE
    /// CONTEXT RELEASE (source).
    pub fn on_xn(&mut self, bytes: &[u8]) -> R<()> {
        let p = crate::xnap::decode(bytes).map_err(|e| SimNetworkError(format!("XnAP: {e:?}")))?;
        match p.name() {
            "HandoverRequest" => {
                let req = crate::xnap::HandoverRequest::from_pdu(&p).map_err(|e| SimNetworkError(format!("XnAP HANDOVER REQUEST: {e:?}")))?;
                self.xn_admit(&req, false)
            }
            "HandoverRequestAcknowledge" => {
                let ack = crate::xnap::HandoverRequestAck::from_pdu(&p).map_err(|e| SimNetworkError(format!("XnAP HANDOVER REQUEST ACKNOWLEDGE: {e:?}")))?;
                self.xn_command(&ack)
            }
            "HandoverPreparationFailure" => {
                self.xn_src = None;
                self.log.push(format!("{XN_LOG}: HANDOVER PREPARATION FAILURE (radioNetwork cause {:?}): the UE stays here", crate::xnap::failure_cause(&p)));
                Ok(())
            }
            "UEContextRelease" => self.xn_release_source(),
            "HandoverCancel" => self.xn_on_cancel(&p),
            other => {
                self.log.push(format!("{XN_LOG}: XnAP {other} not handled"));
                Ok(())
            }
        }
    }

    /// Target gNB: admission of a HANDOVER REQUEST (TS 38.300 V19.4.0 9.2.3.2.1 steps 4-5). The UE context is created (AS
    /// security on K_NG-RAN*, the source's DRBs from the sourceConfig, one N3 downlink tunnel per PDU session, a new C-RNTI and,
    /// with `xn_cfra`, a contention-free preamble outside the cell's contention-based range) and the HANDOVER REQUEST
    /// ACKNOWLEDGE carries the HandoverCommand: an RRCReconfiguration with reconfigurationWithSync whose spCellConfigCommon holds
    /// this cell's PCI and its own rach-ConfigCommon. The UE is expected on this cell's PRACH (`ho`, as for the intra-gNB
    /// handover); downlink forwarded by the source is held until the access.
    /// With `n2` the request came as an NGAP HANDOVER REQUEST (`ran_core_n2.rs`): the answer is NGAP (HANDOVER REQUEST
    /// ACKNOWLEDGE / HANDOVER FAILURE to the AMF) instead of XnAP.
    fn xn_admit(&mut self, req: &crate::xnap::HandoverRequest, n2: bool) -> R<()> {
        let refuse = |me: &mut Self, why: &str| -> R<()> {
            if n2 {
                return me.n2_refuse(req.amf_ue_ngap_id, why);
            }
            let f = crate::xnap::handover_preparation_failure(req.source_ue_id, crate::xnap::radio::NO_RADIO_RESOURCES_AVAILABLE_IN_TARGET_CELL).map_err(|e| SimNetworkError(format!("XnAP: {e:?}")))?;
            me.xn_out.push(f);
            me.log.push(format!("{XN_LOG}: HANDOVER REQUEST refused ({why}): HANDOVER PREPARATION FAILURE"));
            Ok(())
        };
        if self.ue_context || self.ra != GnbRa::Idle || self.xn_tgt.is_some() {
            return refuse(self, "the cell serves its UE leg already");
        }
        if req.target_nci != self.cell.nci {
            return refuse(self, "target cell is not this cell");
        }
        let drbs = crate::mobility::source_drbs(&req.rrc_context).map_err(err("HandoverPreparationInformation"))?;
        let k = req.k_ng_ran_star;
        // TS 33.501 V19.7.0 6.7.3.1: the target selects from its own priority lists and the UE security capabilities of the
        // HANDOVER REQUEST (XnAP layout: one bit right of NGAP's). The lab gNBs share the lists, so the choice equals the
        // source's and the HandoverCommand carries no securityAlgorithmConfig (a different choice would need one: not done)
        let ca = select_as_algorithm(&AS_CIPHERING_PRIORITY, req.sec_cap[0] << 1).unwrap_or(2);
        let ia = select_as_algorithm(&AS_INTEGRITY_PRIORITY, req.sec_cap[1] << 1).unwrap_or(2);
        self.as_algs = (ca, ia);
        let sec = crate::rrc_proc::ue::AsSecurity { k_gnb: k, ciphering: ca, integrity: ia, ncc: req.ncc, nh: None };
        let new_c_rnti = self.next_tc_rnti;
        self.next_tc_rnti = self.next_tc_rnti.wrapping_add(1);
        let preamble = self.xn_cfra.then(|| self.cfra_preamble());
        let mut specs = Vec::new();
        let mut admitted = Vec::new();
        let tb = self.phy.dl_tb_bytes();
        self.drbs.clear();
        self.xn_facts = XnUeFacts { amf_ue: Some(req.amf_ue_ngap_id), guami: Some(req.guami), sec_cap: (req.sec_cap[0] << 1, req.sec_cap[1] << 1, req.sec_cap[2] << 1, req.sec_cap[3] << 1), sessions: Default::default(), up_policy: Default::default() };
        for s in &req.sessions {
            let Some(&(drb_id, _, qfi)) = drbs.iter().find(|d| d.1 == s.id) else { continue };
            let Ok(addr) = <[u8; 4]>::try_from(s.ul_upf.0.as_slice()) else { continue };
            let dl_teid = self.next_dl_teid;
            self.next_dl_teid += 1;
            self.plane.register_n3(&N3Session {
                amf_ue_ngap_id: req.amf_ue_ngap_id,
                ran_ue_ngap_id: self.ran_ue,
                pdu_session_id: s.id,
                qfi,
                ul: GtpTunnel { address: addr, teid: s.ul_upf.1 },
                additional_ul: Vec::new(),
                dl_teid,
            });
            let up = PdcpSecurity { ciphering: self.as_algs.0, integrity: 0, k_enc: k_as(&k, AsKeyType::UpEncryption, self.as_algs.0), k_int: [0; 16], rb_identity: drb_id };
            let lcid = drb_lcid(drb_id);
            self.drbs.insert(drb_id, GnbDrb { bearer: DrbBearer::new(false, up, lcid, tb).with_t_reordering_ms(self.ntn_pdcp_t_reordering_ms()), up: GnbUserPlane { uplink_teid: s.ul_upf.1, downlink_teid: dl_teid, qfi }, lcid, pdu_session_id: s.id });
            self.xn_facts.sessions.insert(s.id, (s.sst, s.sd, s.flows.first().map_or(9, |f| f.1), addr, s.session_type));
            if let Some(p) = s.security {
                self.xn_facts.up_policy.insert(s.id, p);
            }
            specs.push(DrbSpec { drb_id, pdu_session_id: s.id, qfi, lcid });
            admitted.push((s.id, vec![qfi]));
        }
        if admitted.is_empty() {
            return refuse(self, "no PDU session with a DRB of the source configuration");
        }
        self.rrc = RrcGnb::new(self.rrc_cell(), new_c_rnti);
        self.rrc.adopt_handover(sec.clone(), &specs).map_err(err("UE context"))?;
        let tx = self.rrc.reserve_reconfiguration().map_err(err("RRCReconfiguration"))?;
        let cmd = crate::mobility::HoCommand { target_pci: self.pci, new_c_rnti, t304_ms: self.xn_t304_ms, ncc: req.ncc, cfra: preamble.map(|p| (0, p)) };
        // the initial UL BWP of the lab carrier as in SIB1 (N48 40 MHz profile, 30 kHz: RIV 275 * (N_RB - 1), TS 38.214 5.1.2.2.2)
        let n_rb = crate::radio::N48_3600_MHZ_40MHZ_PROFILE.transmission_bandwidth_prbs;
        let common = crate::mobility::TargetCommon { rach: self.rach, location_and_bandwidth: 275 * (n_rb - 1), scs: 1 };
        let container = cmd.handover_command_for_target(tx, &common).map_err(err("HandoverCommand"))?;
        self.ho = Some(GnbHandover { target_pci: self.pci, new_c_rnti, preamble, tx, sec, accessed: false, ntn: false });
        self.ra = GnbRa::Connected;
        self.c_rnti = 0;
        self.ue_context = true;
        self.as_secure = true;
        self.k_gnb = Some(k);
        self.dl.clear();
        self.reest_held_dl.clear();
        self.xn_tgt = Some(XnTarget { source_ue: req.source_ue_id, amf_ue: req.amf_ue_ngap_id, path_switch_sent: false, n2 });
        if n2 {
            return self.n2_admitted(req, &admitted, &container, preamble.is_some());
        }
        // dataForwardingInfoFromTarget (TS 38.423 V19.4.0 8.2.1.2, 9.2.1.16): a PDU-session-level DL forwarding tunnel of this
        // gNB for every admitted session whose QoS flows the source proposed for DL forwarding
        let addr = self.plane.gnb_n3_address();
        let mut forwarding = Vec::new();
        for (psi, qfis) in &admitted {
            let Some(s) = req.sessions.iter().find(|s| s.id == *psi) else { continue };
            let acc: Vec<u8> = qfis.iter().copied().filter(|q| s.dl_forwarding.contains(q)).collect();
            if acc.is_empty() {
                continue;
            }
            let t = self.next_dl_teid;
            self.next_dl_teid += 1;
            self.fwd_teids.insert(t, *psi);
            forwarding.push((*psi, acc, (addr, t)));
        }
        let ack = crate::xnap::HandoverRequestAck { source_ue_id: req.source_ue_id, target_ue_id: self.ran_ue, admitted: admitted.clone(), container, forwarding };
        self.xn_out.push(ack.encode().map_err(|e| SimNetworkError(format!("XnAP HANDOVER REQUEST ACKNOWLEDGE: {e:?}")))?);
        self.log.push(format!(
            "{XN_ADMITTED_LOG} (source UE XnAP ID {}, target UE XnAP ID {}, PCI {}, newUE-Identity {new_c_rnti:#06x}, {}, own rach-ConfigCommon: {} contention-based preambles, NCC {}, PDU sessions {:?}): HANDOVER REQUEST ACKNOWLEDGE with the HandoverCommand",
            req.source_ue_id,
            self.ran_ue,
            self.pci,
            match preamble {
                Some(p) => format!("CFRA SSB 0 preamble {p}"),
                None => "contention-based".into(),
            },
            self.cb_preambles(),
            req.ncc,
            admitted.iter().map(|a| a.0).collect::<Vec<_>>()
        ));
        Ok(())
    }

    /// Source gNB: the HANDOVER REQUEST ACKNOWLEDGE arrived; the target's RRCReconfiguration (HandoverCommand container) goes to
    /// the UE unchanged on SRB1 with the source keys (TS 38.300 V19.4.0 9.2.3.2.1 step 6). Everything queued for the UE goes
    /// before it; from then on the UE is not scheduled here and its downlink user data is forwarded to the target (9.2.3.2.2:
    /// "Forwarding should take place in order"). SN STATUS TRANSFER (step 7) applies only to DRBs with PDCP status preservation
    /// (RLC AM); the lab DRBs are RLC UM (PDCP SN / HFN reset at the target, 9.2.3.2.2), so none is sent.
    fn xn_command(&mut self, ack: &crate::xnap::HandoverRequestAck) -> R<()> {
        let Some(x) = self.xn_src.as_mut() else {
            self.log.push(format!("{XN_LOG}: HANDOVER REQUEST ACKNOWLEDGE without a preparation"));
            return Ok(());
        };
        x.command_sent = true;
        let pci = x.target_pci;
        // the target's DL forwarding tunnels (dataForwardingInfoFromTarget, TS 38.423 V19.4.0 9.2.1.16)
        for (psi, _, (_, teid)) in &ack.forwarding {
            self.fwd_tunnel.insert(*psi, *teid);
        }
        let dl_dcch = crate::mobility::HoCommand::dl_dcch_from_handover_command(&ack.container).map_err(err("HandoverCommand"))?;
        self.rrc.record_dl(&dl_dcch);
        self.send_rrc_bytes(&dl_dcch)?;
        while let Some(tb) = self.dl.pop_front() {
            self.dl_tbs_sent += 1;
            self.bwp_scheduled();
            self.phy.dl_send(RadioItem::new(ItemKind::DlDcch, tb).with_rnti(self.c_rnti).with_slot(self.slot))?;
        }
        // downlink held meanwhile (none in the lab flow) goes to the target first
        for (id, ip) in core::mem::take(&mut self.reest_held_dl) {
            if let Some(psi) = self.drbs.get(&id).map(|d| d.pdu_session_id) {
                self.xn_forward(psi, ip)?;
            }
        }
        self.xn_ue_left = true;
        self.log.push(format!(
            "{XN_COMMAND_LOG} (target PCI {pci}, target UE XnAP ID {}, admitted PDU sessions {:?}, {} bytes on SRB1 with the source keys, DL forwarding TEIDs of the target {:x?}); no SN STATUS TRANSFER (RLC UM DRBs)",
            ack.target_ue_id,
            ack.admitted.iter().map(|a| a.0).collect::<Vec<_>>(),
            dl_dcch.len(),
            self.fwd_tunnel
        ));
        Ok(())
    }

    /// Source: one downlink packet of PDU session `psi` to the target over the in-process Xn-U (GTP-U G-PDU, TS 29.281, on the
    /// forwarding TEID [`xn_forward_teid`]).
    fn xn_forward(&mut self, psi: u8, ip: Vec<u8>) -> R<()> {
        // the target's DL forwarding tunnel when it gave one (N2: Handover Command Transfer dLForwardingUP-TNLInformation, TS
        // 38.413 V19.4.0 9.3.4.10), else the lab Xn-U convention
        let teid = self.fwd_tunnel.get(&psi).copied().unwrap_or(xn_forward_teid(psi));
        let g = crate::gtpu::GtpUPdu { teid, sequence_number: None, npdu_number: None, extension_headers: Vec::new(), payload: ip };
        self.xn_u_out.push(g.encode().map_err(|e| SimNetworkError(format!("Xn-U GTP-U: {e:?}")))?);
        if let Some(x) = self.xn_src.as_mut() {
            x.forwarded += 1;
            if x.forwarded == 1 || x.forwarded % 64 == 0 {
                self.log.push(format!("{XN_FORWARD_LOG}: {} packet(s) so far (PDU session {psi}, Xn-U TEID {teid:#x})", x.forwarded));
            }
        }
        Ok(())
    }

    /// Target: a forwarded downlink G-PDU from the source (in-process Xn-U). Before the UE's access it is held, after it sent
    /// on the DRB of its PDU session, ahead of the N3 downlink that follows the path switch (TS 38.300 V19.4.0 9.2.3.2.2).
    pub fn on_xn_u(&mut self, frame: &[u8]) -> R<()> {
        let g = crate::gtpu::GtpUPdu::parse(frame).map_err(|e| SimNetworkError(format!("Xn-U GTP-U: {e:?}")))?;
        let psi = match self.fwd_teids.get(&g.teid) {
            Some(p) => *p,
            None if g.teid == xn_forward_teid((g.teid & 0xff) as u8) => (g.teid & 0xff) as u8,
            None => return Ok(()),
        };
        let Some((&id, _)) = self.drbs.iter().find(|(_, d)| d.pdu_session_id == psi) else { return Ok(()) };
        if self.ho.as_ref().is_some_and(|h| !h.accessed) {
            if self.reest_held_dl.len() < REEST_HOLD_MAX {
                self.reest_held_dl.push((id, g.payload));
            }
            return Ok(());
        }
        let d = self.drbs.get_mut(&id).expect("drb");
        self.dl.extend(d.bearer.send(&g.payload).map_err(err("gNB DRB"))?);
        Ok(())
    }

    /// Target: the RRCReconfigurationComplete arrived (the UE is here): NGAP PATH SWITCH REQUEST (TS 38.413 V19.4.0 8.4.4.2;
    /// TS 23.502 V19.9.0 4.9.1.2.2 step 1b) with this gNB's RAN UE NGAP ID, the source AMF UE NGAP ID, the cell's User Location
    /// Information, the UE security capabilities and per PDU session a Path Switch Request Transfer (this gNB's N3 downlink
    /// tunnel, the accepted QoS flow).
    fn xn_path_switch(&mut self) -> R<()> {
        if self.xn_tgt.as_ref().is_some_and(|x| x.n2) {
            return self.n2_notify();
        }
        let Some(x) = self.xn_tgt.as_mut() else { return Ok(()) };
        x.path_switch_sent = true;
        let amf_ue = x.amf_ue;
        let plmn = encode_plmn(self.mcc, &self.mnc).map_err(err("PLMN"))?;
        let uli = crate::ngap::msg::uli_nr(plmn, self.cell.nci, self.cell.tac_bytes());
        let c = self.xn_facts.sec_cap;
        let sc = crate::ngap::msg::sec_cap(c.0, c.1, c.2, c.3);
        let addr = self.plane.gnb_n3_address();
        // TS 33.501 V19.7.0 6.6.1: "the target ng-eNB/gNB shall send the UE's UP security policy and corresponding PDU session ID
        // received from the source ng-eNB/gNB to the SMF", as the User Plane Security Information (TS 38.413 V19.4.0 9.3.1.60)
        // with the Security Result of this gNB's DRB: 128-NEA2 ciphering performed (0), no UP integrity protection (1).
        let sessions: Vec<(u8, Vec<u8>)> = self
            .drbs
            .values()
            .map(|d| {
                let t = match self.xn_facts.up_policy.get(&d.pdu_session_id) {
                    Some(&(ip, cp)) => crate::ngap::msg::tr_path_switch_request_sec(addr, d.up.downlink_teid, &[d.up.qfi], UP_SECURITY_RESULT, (u16::from(ip), u16::from(cp))),
                    None => crate::ngap::msg::tr_path_switch_request(addr, d.up.downlink_teid, &[d.up.qfi]),
                };
                (d.pdu_session_id, t)
            })
            .collect();
        let psis: Vec<u8> = sessions.iter().map(|s| s.0).collect();
        let pdu = crate::ngap::pdu::encode(&crate::ngap::msg::path_switch_request(self.ran_ue, amf_ue, uli, sc, &sessions)).map_err(err("PATH SWITCH REQUEST"))?;
        self.plane.ngap_to_amf(pdu).map_err(SimNetworkError)?;
        self.log.push(format!("{XN_PATH_SWITCH_LOG} (RAN UE NGAP ID {}, source AMF UE NGAP ID {amf_ue}, PDU sessions {psis:?} to N3 {addr:?})", self.ran_ue));
        Ok(())
    }

    /// Target: PATH SWITCH REQUEST ACKNOWLEDGE (TS 38.413 V19.4.0 8.4.4.2): the {NH, NCC} of its Security Context is kept for the
    /// next handover (TS 33.501 V19.7.0 6.9.2.1.1), and XnAP UE CONTEXT RELEASE tells the source the handover succeeded (TS 38.300
    /// V19.4.0 9.2.3.2.1 step 12).
    fn xn_path_switch_ack(&mut self, pdu: &[u8]) -> R<()> {
        use crate::ngap::aper::V as A;
        let Ok(crate::ngap::pdu::Decoded::Msg(m, _)) = crate::ngap::pdu::decode(pdu) else { return Err(SimNetworkError("PATH SWITCH REQUEST ACKNOWLEDGE undecodable".into())) };
        let sc = m.get(crate::ngap::ids::ID_SECURITY_CONTEXT).ok_or_else(|| SimNetworkError("PATH SWITCH REQUEST ACKNOWLEDGE without Security Context".into()))?;
        let ncc = sc.get("nextHopChainingCount").and_then(A::int).ok_or_else(|| SimNetworkError("Security Context: NCC".into()))? as u8;
        let nh: [u8; 32] = match sc.get("nextHopNH") {
            Some(A::Bits(b, 256)) => b.as_slice().try_into().map_err(|_| SimNetworkError("Security Context: NH".into()))?,
            _ => return Err(SimNetworkError("Security Context: NH".into())),
        };
        self.next_hop = Some((ncc, nh));
        if let Some(a) = m.amf_ue_id() {
            self.xn_facts.amf_ue = Some(a);
        }
        let Some(x) = self.xn_tgt.take() else { return Ok(()) };
        self.xn_out.push(crate::xnap::ue_context_release(x.source_ue, self.ran_ue).map_err(|e| SimNetworkError(format!("XnAP UE CONTEXT RELEASE: {e:?}")))?);
        self.xn_handovers += 1;
        self.log.push(format!("{XN_PATH_SWITCH_ACK_LOG}: {{NH, NCC {ncc}}} kept for the next handover; UE CONTEXT RELEASE to the source (UE XnAP IDs {} / {})", x.source_ue, self.ran_ue));
        Ok(())
    }

    /// Target: PATH SWITCH REQUEST FAILURE (TS 38.413 V19.4.0 8.4.4.3): the 5GC switched no PDU session. "The NG-RAN node shall
    /// release the corresponding QoS flows and regard the PDU session(s) indicated in the PDU Session Resource Released List IE
    /// ... as being released": the DRB of each listed session is released by RRCReconfiguration (one QoS flow per DRB here) and
    /// its session state dropped; no NGAP answer (class 1 outcome). The handover is not completed toward the source (no XnAP UE
    /// CONTEXT RELEASE); the UE context release that follows is the AMF's.
    fn xn_path_switch_failure(&mut self, pdu: &[u8]) -> R<()> {
        let Ok(crate::ngap::pdu::Decoded::Msg(m, _)) = crate::ngap::pdu::decode(pdu) else { return Err(SimNetworkError("PATH SWITCH REQUEST FAILURE undecodable".into())) };
        self.xn_tgt = None;
        let released = crate::ngap::msg::parse_path_switch_request_failure(&m);
        let psis: Vec<u8> = released.iter().map(|r| r.0).collect();
        let drbs: Vec<u8> = self.drbs.iter().filter(|(_, d)| psis.contains(&d.pdu_session_id)).map(|(id, _)| *id).collect();
        for id in &drbs {
            self.drbs.remove(id);
        }
        self.pending_sessions.retain(|_, s| !psis.contains(&s.pdu_session_id));
        self.session_ambr.retain(|psi, _| !psis.contains(psi));
        self.xn_facts.sessions.retain(|psi, _| !psis.contains(psi));
        let causes: Vec<String> = released.iter().map(|(p, c)| format!("PSI {p}: {}", c.as_ref().map_or("cause undecodable".to_string(), |c| format!("{c:?}")))).collect();
        self.log.push(format!("{XN_LOG}: PATH SWITCH REQUEST FAILURE from the AMF: PDU sessions released [{}], DRB {drbs:?} released", causes.join("; ")));
        if !drbs.is_empty() {
            let rr = ReconfigRequest { release_drbs: drbs, ..Default::default() };
            let rrc = self.rrc.reconfigure(&rr).map_err(err("RRCReconfiguration"))?;
            self.send_rrc_bytes(&rrc)?;
        }
        Ok(())
    }

    /// Source: XnAP UE CONTEXT RELEASE from the target (TS 38.300 V19.4.0 9.2.3.2.1 step 12): the radio and C-plane resources of
    /// the UE are released here without NGAP (the AMF moved the UE association to the target with the path switch).
    fn xn_release_source(&mut self) -> R<()> {
        let Some(x) = self.xn_src.take() else {
            self.log.push(format!("{XN_LOG}: UE CONTEXT RELEASE without a handover"));
            return Ok(());
        };
        let drbs: Vec<u8> = self.drbs.keys().copied().collect();
        self.drbs.clear();
        self.pending_sessions.clear();
        self.reest_held_dl.clear();
        self.dl.clear();
        self.ho = None;
        self.ue_context = false;
        self.as_secure = false;
        self.k_gnb = None;
        self.held_setups.clear();
        self.held_dl_nas.clear();
        self.cn_inactive = None;
        self.next_hop = None;
        self.xn_facts = XnUeFacts::default();
        self.ra = GnbRa::Idle;
        self.c_rnti = 0;
        self.srb = Srb1Bearer::new(false, self.phy.dl_tb_bytes());
        let trace = self.rrc.trace.take();
        self.rrc = RrcGnb::new(self.rrc_cell(), 0);
        self.rrc.trace = trace;
        self.xn_ue_left = false;
        self.fwd_tunnel.clear();
        self.log.push(format!("{XN_RELEASED_LOG}: UE context released (DRB {drbs:?}, {} downlink packet(s) forwarded to PCI {})", x.forwarded, x.target_pci));
        Ok(())
    }

    /// Xn handover as source in execution (the HandoverCommand went to the UE, the target's UE CONTEXT RELEASE not yet here).
    pub fn xn_source_active(&self) -> bool {
        self.xn_src.as_ref().is_some_and(|x| x.command_sent)
    }

    /// The served cell as the RRC entity sees it (shortMAC-I and K_gNB* inputs, TS 38.331 5.3.7, TS 33.501 6.9.2.3.3): PCI and
    /// DL ARFCN are not modelled on this path (0, Q-W8b), the cell identity is this cell's NCI.
    fn rrc_cell(&self) -> GnbCell {
        GnbCell { cell_identity: self.cell.nci, pci: self.pci, ..lab_gnb_cell() }
    }

    /// RRCReestablishmentRequest in Msg3 (TS 38.331 5.3.7, network side): with the UE's AS context still here (radio link
    /// failure without a cell reset) and a matching shortMAC-I, Msg4 resolves contention only (UE Contention Resolution
    /// Identity MAC CE, TS 38.321 6.1.3.3) and RRCReestablishment follows on SRB1, integrity protected with K_RRCint of
    /// K_gNB* and not ciphered (5.3.7.5); SRB1 then runs NEA2/NIA2 on K_gNB*. `Ok(false)`: no context, RRCSetup fallback.
    fn reestablish(&mut self, tc_rnti: u16, sdu: &[u8]) -> R<bool> {
        if !(self.ue_context && self.as_secure && self.k_gnb.is_some()) {
            return Ok(false);
        }
        let pdu = match self.rrc.on_reestablishment_request(sdu) {
            Ok(crate::rrc_proc::gnb::CcchOutcome::Accept { pdu }) => pdu,
            Ok(_) | Err(_) => return Ok(false),
        };
        let k = self.rrc.security().map(|s| s.k_gnb).ok_or_else(|| SimNetworkError("re-establishment without AS security".into()))?;
        let identity: [u8; 6] = sdu.get(..6).and_then(|b| b.try_into().ok()).ok_or_else(|| SimNetworkError("short CCCH SDU".into()))?;
        let mut msg4 = vec![62u8];
        msg4.extend_from_slice(&identity);
        msg4.push(63); // padding subheader
        msg4.resize(self.phy.dl_tb_bytes().max(msg4.len()), 0);
        self.dl_ctl.push_back(RadioItem::new(ItemKind::DlCcch, msg4).with_rnti(tc_rnti).with_slot(self.slot + DL_RESPONSE_DELAY_SLOTS));
        self.ra = GnbRa::Connected;
        self.c_rnti = tc_rnti;
        self.rrc.set_c_rnti(tc_rnti);
        self.srb = Srb1Bearer::new(false, self.phy.dl_tb_bytes());
        self.srb.set_security(rrc_keys(&k, 0, self.as_algs.1));
        self.send_rrc_bytes(&pdu)?;
        self.srb.set_security(rrc_keys(&k, self.as_algs.0, self.as_algs.1));
        self.k_gnb = Some(k);
        self.reest_pending = true;
        self.log.push(format!("gNB: RRCReestablishmentRequest accepted (shortMAC-I ok): Msg4 contention resolution, RRCReestablishment on SRB1, C-RNTI {tc_rnti:#x}"));
        Ok(true)
    }

    /// IP packets leaving the UPF towards N6.
    pub fn poll_n6(&mut self) -> Option<Vec<u8>> {
        self.plane.n6_poll()
    }

    /// N3 uplink: IP packets from the DRB go gNB -> UPF as GTP-U through the
    /// core plane and leave the UPF on N6 (`poll_n6`).
    fn ul_ip_to_n3(&mut self, drb_id: u8, ips: Vec<Vec<u8>>) -> R<()> {
        let Some(d) = self.drbs.get(&drb_id) else { return Ok(()) };
        let up = &d.up;
        // 5QI of the session's QoS flow (PDU Session Resource Setup Request): the plane's transport marking policy maps it to
        // the DSCP of the uplink G-PDUs (TS 29.281 4.4.1)
        let five_qi = self.xn_facts.sessions.get(&d.pdu_session_id).map(|s| s.2);
        for ip in ips {
            let n3 = up.to_n3(ip).map_err(err("N3"))?;
            self.plane.n3_uplink_qos(n3, five_qi).map_err(SimNetworkError)?;
        }
        Ok(())
    }

    /// One UL-SCH transport block of the connected UE (TS 38.321 V19.4.0 6.1.2): a block with several subPDUs (MAC SDUs of
    /// several logical channels, MAC CEs after them) is demultiplexed; each SDU goes to its bearer as a one-SDU block.
    fn on_ul_tb(&mut self, tb: &[u8]) -> R<()> {
        if single_sdu_tb(tb) {
            return self.on_ul_sdu_tb(tb);
        }
        let Some((sdus, ces)) = split_ul_mac_pdu(tb) else {
            return self.on_ul_sdu_tb(tb);
        };
        for (lcid, data) in sdus {
            let one = crate::mac::pdu::build_pdu(crate::mac::ce::MacDir::Ul, &[crate::mac::pdu::SubPdu::Sdu { lcid, data }], tb.len()).map_err(err("UL MAC SDU"))?;
            self.on_ul_sdu_tb(&one)?;
        }
        for c in &ces {
            self.on_ul_ce(c);
        }
        Ok(())
    }

    /// A UL MAC CE of the connected UE (or of Msg3).
    fn on_ul_ce(&mut self, ce: &crate::mac::ce::MacCe) {
        match ce {
            crate::mac::ce::MacCe::TimingAdvanceReport { ta_slots } => {
                // TS 38.321 5.4.8, 6.1.3.56: the UE's T_TA estimate, least number of 15 kHz slots >= T_TA
                self.ue_ta_report_slots = Some(*ta_slots);
                let k = self
                    .cell
                    .ntn
                    .as_ref()
                    .and_then(|n| crate::rrc::ntn::extract_sib19(&n.sib19_pdu).ok().flatten())
                    .and_then(|s| s.ntn_config)
                    .and_then(|c| c.cell_specific_koffset)
                    .map(|k| format!(" (SIB19 cellSpecificKoffset {k} slots)"))
                    .unwrap_or_default();
                self.log.push(format!("gNB: Timing Advance Report MAC CE: T_TA <= {ta_slots} slots of 15 kHz{k}"));
            }
            other => self.log.push(format!("gNB: UL MAC CE {other:?}")),
        }
    }

    fn on_ul_sdu_tb(&mut self, tb: &[u8]) -> R<()> {
        match tb.first().map(|h| h & 0x3f) {
            Some(LCID_SRB1) => {
                let (msgs, replies) = self.srb.receive(tb).map_err(err("gNB SRB1"))?;
                self.dl.extend(replies);
                for m in msgs {
                    self.on_rrc(&m)?;
                }
            }
            Some(l) => {
                let slot = self.slot;
                if let Some((id, d)) = self.drbs.iter_mut().find(|(_, d)| d.lcid == l) {
                    let id = *id;
                    let ips = d.bearer.receive_at(tb, slot).map_err(err("gNB DRB"))?;
                    self.ul_ip_to_n3(id, ips)?;
                }
            }
            None => {}
        }
        Ok(())
    }

    /// N6 → UPF → GTP-U → gNB → DRB1 downlink. Also without a DRB: the UPF decides (a CM-IDLE UE's session buffers the packet and
    /// the SMF triggers the paging, TS 23.502 V19.9.0 4.2.3.3; a session without a downlink tunnel drops it). Before, the packet
    /// never reached the UPF of an RRC_IDLE UE on the swm2d path ("no DRB").
    pub fn deliver_downlink(&mut self, ip: &[u8]) -> R<()> {
        self.plane.n6_deliver(ip).map_err(SimNetworkError)?;
        self.pump_core()
    }

    /// Process what the core sent: NGAP towards the gNB (NAS, Initial Context
    /// Setup, PDU Session Resource Setup) and N3 downlink GTP-U.
    pub fn pump_core(&mut self) -> R<()> {
        loop {
            let msgs = self.plane.ngap_from_amf();
            if msgs.is_empty() {
                break;
            }
            for m in msgs {
                self.on_ngap_from_amf(&m)?;
            }
        }
        let mut page = false;
        let forward = self.xn_source_active();
        let mut fwd = Vec::new();
        for g in self.plane.n3_downlink() {
            // demultiplex by the downlink TEID of each PDU session (TS 29.281 5.1)
            let teid = (g.len() >= 8).then(|| u32::from_be_bytes([g[4], g[5], g[6], g[7]]));
            let hold = self.reest_pending || self.reest_resume_tx.is_some() || self.suspended.is_some() || self.resume_pending || self.ho.as_ref().is_some_and(|h| !h.accessed);
            if let Some((id, d)) = self.drbs.iter_mut().find(|(_, d)| Some(d.up.downlink_teid) == teid) {
                let ip = d.up.from_n3(&g).map_err(err("N3"))?;
                if forward {
                    // Xn handover in execution: the source forwards what the UPF still sends here (TS 38.300 V19.4.0 9.2.3.2.2)
                    fwd.push((d.pdu_session_id, ip));
                } else if hold {
                    // the UE's DRBs are suspended (TS 38.331 5.3.7.2) until the RRCReconfiguration resumes them (5.3.5.3)
                    if self.reest_held_dl.len() < REEST_HOLD_MAX {
                        self.reest_held_dl.push((*id, ip));
                    }
                    page |= self.suspended.is_some();
                } else {
                    self.dl.extend(d.bearer.send(&ip).map_err(err("gNB DRB"))?);
                }
            }
        }
        for (psi, ip) in fwd {
            self.xn_forward(psi, ip)?;
        }
        if page {
            // downlink for a UE in RRC_INACTIVE: network triggered resume (TS 23.502 V19.9.0 4.8.2.2a)
            self.ran_page();
        }
        self.log.extend(self.plane.take_log());
        Ok(())
    }

    fn on_ngap_from_amf(&mut self, pdu: &[u8]) -> R<()> {
        match classify(pdu) {
            Some((0, 14)) => {
                let ics = decode_initial_context_setup_request(pdu).map_err(err("ICS request"))?;
                self.k_gnb = Some(ics.security_key);
                // UE context facts an Xn target needs (TS 38.300 9.2.3.2.1 step 3); a new K_gNB: no unused {NH, NCC} pair
                let c = &ics.security_capabilities;
                // TS 33.501 V19.7.0 6.7.3.0: AS algorithms from this gNB's priority lists and the UE 5G security capabilities
                let (Some(ca), Some(ia)) = (select_as_algorithm(&AS_CIPHERING_PRIORITY, c.nr_encryption), select_as_algorithm(&AS_INTEGRITY_PRIORITY, c.nr_integrity)) else {
                    // TS 38.413 V19.4.0 8.3.1.3: the UE context cannot be established: INITIAL CONTEXT SETUP FAILURE, cause
                    // radioNetwork encryption-and-or-integrity-protection-algorithms-not-supported
                    let cause = crate::ngap::msg::cause_radio(crate::ngap::msg::radio::ENCRYPTION_AND_OR_INTEGRITY_PROTECTION_ALGORITHMS_NOT_SUPPORTED);
                    let b = crate::ngap::pdu::encode(&crate::ngap::msg::initial_context_setup_failure(ics.amf_ue_ngap_id, ics.ran_ue_ngap_id, cause)).map_err(err("INITIAL CONTEXT SETUP FAILURE"))?;
                    self.plane.ngap_to_amf(b).map_err(SimNetworkError)?;
                    self.log.push(format!("{ICS_ALGORITHM_FAILURE_LOG} (UE NR EA {:#06x}, NR IA {:#06x})", c.nr_encryption, c.nr_integrity));
                    return Ok(());
                };
                self.as_algs = (ca, ia);
                self.xn_facts.amf_ue = Some(ics.amf_ue_ngap_id);
                self.xn_facts.guami = Some((ics.guami.plmn, ics.guami.amf_region_id, ics.guami.amf_set_id, ics.guami.amf_pointer));
                self.xn_facts.sec_cap = (c.nr_encryption, c.nr_integrity, c.eutra_encryption, c.eutra_integrity);
                self.next_hop = None;
                // TS 38.413 V19.4.0 8.3.1.2: Core Network Assistance Information for RRC INACTIVE stored in the UE context
                self.cn_inactive = crate::ngap_context::initial_context_setup_request_ie(pdu, crate::ngap::ids::ID_CORE_NETWORK_ASSISTANCE_INFORMATION_FOR_INACTIVE)
                    .and_then(|b| crate::ngap::msg::parse_cn_assist_inactive(&b))
                    .map(|c| (c.ue_id, c.ue_drx.and_then(|d| [32u32, 64, 128, 256].get(usize::from(d)).copied()), c.tais.iter().map(|t| t.1).collect()));
                if let Some((ue_id, drx, tacs)) = &self.cn_inactive {
                    self.log.push(format!("gNB: Core Network Assistance Information for RRC INACTIVE: UE Identity Index Value {ue_id}, UE specific DRX {drx:?}, TAI List for RRC Inactive TACs {tacs:02x?}"));
                }
                // a new UE association: a release this gNB requested for an earlier one is over (a late Command is not answered)
                self.new_ue_association();
                let resp = encode_initial_context_setup_response(ics.amf_ue_ngap_id, ics.ran_ue_ngap_id).map_err(err("ICS response"))?;
                self.plane.ngap_to_amf(resp).map_err(SimNetworkError)?;
                self.ue_context = true;
                self.srb.set_security(rrc_keys(&ics.security_key, 0, self.as_algs.1));
                self.send_rrc(&DlDcch::SecurityModeCommand { transaction_id: 1, ciphering: self.as_algs.0, integrity: self.as_algs.1 })?;
                self.log.push(format!("gNB: Initial Context Setup done; SecurityModeCommand sent (NEA{} / NIA{})", self.as_algs.0, self.as_algs.1));
            }
            Some((0, 29)) => {
                let req = decode_pdu_session_resource_setup_request(pdu).map_err(err("PDU Session Resource Setup"))?;
                if self.k_gnb.is_none() {
                    return Err(SimNetworkError("PDU session before Initial Context Setup".into()));
                }
                if !self.as_secure {
                    self.log.push(format!("gNB: PDU Session Resource Setup Request (PSI {}) before AS security: held until SecurityModeComplete", req.pdu_session_id));
                    self.held_setups.push(pdu.to_vec());
                    return Ok(());
                }
                // TS 38.413 V19.4.0 8.2.1.2: integrity protection "required" by the Security Indication and the gNB cannot
                // perform UP integrity protection (no DRB here has it, UP_SECURITY_RESULT): "it shall reject the setup of the
                // PDU session resources with an appropriate cause value" (radioNetwork up-integrity-protection-not-possible).
                // Confidentiality is always performed (128-NEA2), so "required" ciphering is met.
                if req.security.is_some_and(|(ip, _)| ip == 0) {
                    let cause = crate::ngap_pdu_session::Cause::RadioNetwork(crate::ngap::msg::radio::UP_INTEGRITY_PROTECTION_NOT_POSSIBLE as u8);
                    let f = crate::ngap_pdu_session::PduSessionResourceSetupFailed { amf_ue_ngap_id: req.amf_ue_ngap_id, ran_ue_ngap_id: req.ran_ue_ngap_id, pdu_session_id: req.pdu_session_id, cause };
                    let b = crate::ngap_pdu_session::encode_pdu_session_resource_setup_failed(&f).map_err(err("PDU Session Resource Setup Response (failed)"))?;
                    self.plane.ngap_to_amf(b).map_err(SimNetworkError)?;
                    self.log.push(format!("{UP_INTEGRITY_REJECT_LOG} (PSI {})", req.pdu_session_id));
                    return Ok(());
                }
                let dl_teid = self.next_dl_teid;
                self.next_dl_teid += 1;
                // one DRB per PDU session (docs/m2d.md 11.4): a PSI that already has one (set up again after a
                // UE-requested release whose N2 release did not reach the gNB) gets it replaced in the same reconfiguration
                let old: Vec<u8> = self.drbs.iter().filter(|(_, d)| d.pdu_session_id == req.pdu_session_id).map(|(id, _)| *id).collect();
                for id in &old {
                    self.drbs.remove(id);
                }
                let Some(drb_id) = (1..=29u8).find(|id| !self.drbs.contains_key(id) && !self.pending_sessions.contains_key(id) && !old.contains(id)).or(old.first().copied()) else {
                    return Err(SimNetworkError("no free DRB identity".into()));
                };
                self.plane.register_n3(&N3Session {
                    amf_ue_ngap_id: req.amf_ue_ngap_id,
                    ran_ue_ngap_id: req.ran_ue_ngap_id,
                    pdu_session_id: req.pdu_session_id,
                    qfi: req.qfi,
                    ul: req.ul_tunnel,
                    additional_ul: req.additional_ul_tunnels.clone(),
                    dl_teid,
                });
                let ty = match req.session_type {
                    crate::ngap_pdu_session::SessionType::Ipv4 => 0,
                    crate::ngap_pdu_session::SessionType::Ipv6 => 1,
                };
                self.xn_facts.sessions.insert(req.pdu_session_id, (req.snssai.sst, req.snssai.sd, req.five_qi, req.ul_tunnel.address, ty));
                match req.security {
                    Some(p) => self.xn_facts.up_policy.insert(req.pdu_session_id, p),
                    None => self.xn_facts.up_policy.remove(&req.pdu_session_id),
                };
                // The DRB is created by signalling: RRCReconfiguration carries
                // radioBearerConfig (SRB2, DRB with SDAP/PDCP), the cell group's
                // RLC bearer and the PDU Session Establishment Accept as
                // dedicated NAS (TS 38.331 5.3.5). The NGAP response follows
                // RRCReconfigurationComplete.
                let rr = ReconfigRequest {
                    add_srb2: !self.rrc.config().srbs.contains(&2),
                    add_drbs: vec![DrbSpec { drb_id, pdu_session_id: req.pdu_session_id, qfi: req.qfi, lcid: drb_lcid(drb_id) }],
                    release_drbs: old.iter().copied().filter(|id| *id != drb_id).collect(),
                    nas: req.nas_pdu.clone().into_iter().collect(),
                    // NR NTN cell (docs/ntn.md 16.4, D-N7): 32 HARQ processes, DL HARQ feedback disabled, UL HARQ mode B
                    harq: self.cell.ntn.as_ref().map(|_| crate::rrc_proc::config::HarqConfig::NTN_GEO),
                    // NR NTN cell (NTN-016, GEO profile of docs/ntn.md 5.4): PDCP t-Reordering for the long round trip and the
                    // RLF timers SIB1 cannot carry (T310 4000 ms, RLF-TimersAndConstants)
                    pdcp_t_reordering_ms: self.ntn_pdcp_t_reordering_ms(),
                    rlf_timers: self.cell.ntn.as_ref().map(|_| ntn_rlf_timers()),
                    // bandwidth parts with the first DRB only (the list is not repeated for further sessions)
                    bwp: if self.ue_bwp.is_none() { self.bwp_plan.clone() } else { None },
                    ..Default::default()
                };
                if let Some(plan) = rr.bwp.as_ref() {
                    self.ue_bwp = self.bwp_entity_for(plan);
                    self.rrc.set_initial_bwp(crate::ue_modem::sib1_initial_bwps(&self.sib1_tb));
                }
                let pdu = self.rrc.reconfigure(&rr).map_err(err("RRCReconfiguration"))?;
                self.send_rrc_bytes(&pdu)?;
                self.pending_sessions.insert(drb_id, PendingSession { amf_ue_ngap_id: req.amf_ue_ngap_id, ran_ue_ngap_id: req.ran_ue_ngap_id, pdu_session_id: req.pdu_session_id, qfi: req.qfi, dl_teid, ul_teid: req.ul_tunnel.teid });
                self.log.push(format!("gNB: RRCReconfiguration with DRB{drb_id} sent (PDU session {}, QFI {}, UL TEID {:#x}, DL TEID {:#x})", req.pdu_session_id, req.qfi, req.ul_tunnel.teid, dl_teid));
            }
            Some((0, 28)) => self.on_pdu_session_release_command(pdu)?,
            Some((0, 26)) => self.on_pdu_session_resource_modify_request(pdu)?,
            Some((0, 41)) => self.on_ue_context_release_command(pdu)?,
            Some((1, 25)) => self.xn_path_switch_ack(pdu)?,
            // PDU SESSION RESOURCE MODIFY CONFIRM (TS 38.413 V19.4.0 8.2.5.2): the answer to a Modify Indication of this gNB;
            // the UL tunnel is unchanged here (one UPF per session)
            Some((1, 27)) => self.log.push(MODIFY_CONFIRM_RX_LOG.into()),
            // N2 handover (`ran_core_n2.rs`)
            Some((0, 13)) => self.n2_on_handover_request(pdu)?,
            Some((1, 12)) => self.n2_on_handover_command(pdu)?,
            Some((2, 12)) => self.n2_on_preparation_failure(pdu),
            Some((1, 10)) => self.log.push(format!("{N2_LOG}: HANDOVER CANCEL ACKNOWLEDGE")),
            Some((2, 25)) => self.xn_path_switch_failure(pdu)?,
            // NGAP Paging (TS 38.413 V19.4.0 8.5.1): for a TAI of this cell, a PagingRecord with the UE's 5G-S-TMSI at its paging
            // occasion (TS 38.304 7.1: UE_ID = 5G-S-TMSI mod 1024; T = the shortest of the Paging DRX of the message and the cell
            // default)
            Some((0, 24)) => {
                let plmn = encode_plmn(self.mcc, &self.mnc).map_err(err("PLMN"))?;
                let tac = self.cell.tac.to_be_bytes();
                match crate::idle::gnb::decode_ngap_paging(pdu, (plmn, [tac[1], tac[2], tac[3]])) {
                    Ok(Some(pg)) => {
                        let ue_id = crate::idle::paging::ue_id(pg.s_tmsi) as u16;
                        let t = lab_paging_params().t(&pg.drx_frames.into_iter().collect::<Vec<_>>());
                        self.pages.push((0, pg.s_tmsi.to_be_bytes()[2..].to_vec(), ue_id, t));
                        self.log.push(format!("{CN_PAGING_LOG} for 5G-S-TMSI {:#014x}: PCCH at its paging frame (UE_ID {ue_id}, T {t} frames)", pg.s_tmsi));
                    }
                    Ok(None) => self.log.push(format!("{CN_PAGING_LOG}: no TAI of this cell in the TAI List for Paging")),
                    Err(e) => self.log.push(format!("{CN_PAGING_LOG}: undecodable ({e})")),
                }
            }
            _ => {
                if let Ok(NgapUeMessage::DownlinkNas { nas_pdu, .. }) = decode_ngap_ue_message(pdu) {
                    if self.suspended.is_some() || self.resume_pending {
                        // TS 23.502 V19.9.0 4.8.2.2a step 1a: an N1 NAS PDU for a UE in RRC_INACTIVE is buffered and triggers RAN
                        // paging; it goes after the RRCResumeComplete
                        self.log.push("gNB: DL NAS for the UE in RRC_INACTIVE: held, RAN paging".into());
                        self.held_dl_nas.push(nas_pdu);
                        self.ran_page();
                        return Ok(());
                    }
                    if self.ue_context && !self.as_secure {
                        self.log.push("gNB: DL NAS during the AS security mode command: held until SecurityModeComplete".into());
                        self.held_dl_nas.push(nas_pdu);
                        return Ok(());
                    }
                    self.send_rrc(&DlDcch::DlInformationTransfer { transaction_id: 0, nas: nas_pdu })?;
                } else {
                    return Err(SimNetworkError("gNB got unexpected NGAP PDU".into()));
                }
            }
        }
        Ok(())
    }

    /// The gNB lost the UE (TS 38.413 V19.4.0 8.3.2; TS 23.502 V19.9.0 4.2.6 step 1b: "(R)AN (e.g. Radio) Link Failure"): UE
    /// Context Release Request with cause radioNetwork radio-connection-with-ue-lost and the PDU sessions with an N3 user plane
    /// here. Only for a UE association with an Initial Context Setup done; the AMF answers with the UE Context Release Command.
    fn request_ue_context_release(&mut self) -> R<()> {
        let psis: Vec<u8> = self.drbs.values().map(|d| d.pdu_session_id).collect();
        self.request_ue_context_release_for(psis, crate::ngap::msg::radio::RADIO_CONNECTION_WITH_UE_LOST, RADIO_LINK_LOST_CAUSE)
    }

    /// A new UE association (Initial Context Setup): a release requested for the previous one is over; its Command, if still to
    /// come, is swallowed (`late_release_cmds`).
    fn new_ue_association(&mut self) {
        if self.ng_release.take().is_some() {
            self.late_release_cmds = self.late_release_cmds.saturating_add(1);
        }
    }

    /// UE Context Release Request (TS 38.413 V19.4.0 8.3.2) with CauseRadioNetwork `cause` (`name` for the log) listing `psis`.
    fn request_ue_context_release_for(&mut self, mut psis: Vec<u8>, cause: u16, name: &str) -> R<()> {
        use crate::ngap::msg::{cause_radio, ue_context_release_request};
        if !self.ue_context || self.ng_release.is_some() {
            return Ok(());
        }
        psis.sort_unstable();
        psis.dedup();
        // the AMF UE NGAP ID of the UE context (Initial Context Setup or handover), else the lab AMF's value for this RAN UE NGAP ID
        let amf_ue = self.xn_facts.amf_ue.unwrap_or(crate::amf::amf_ue_id(self.ran_ue));
        let m = ue_context_release_request(amf_ue, self.ran_ue, &psis, cause_radio(cause));
        let pdu = crate::ngap::pdu::encode(&m).map_err(err("UE Context Release Request"))?;
        self.plane.ngap_to_amf(pdu).map_err(SimNetworkError)?;
        self.log.push(format!("{RELEASE_REQUEST_LOG}{name}, PDU sessions {psis:?}) to the AMF"));
        self.ng_release = Some(psis);
        Ok(())
    }

    /// gNB-initiated release of a connected UE (TS 23.502 V19.9.0 4.2.6 step 1b, AN release): RRCRelease (TS 38.331 5.3.8,
    /// e.g. with `redirectedCarrierInfo`), then the UE Context Release Request with CauseRadioNetwork "redirection" for a
    /// redirect, else "release-due-to-ngran-generated-reason" (TS 38.413 V19.4.0 9.3.1.2), listing the PDU sessions that had a
    /// DRB here. The AMF answers with the UE Context Release Command, the Complete moves the UE to CM-IDLE and the SMF
    /// deactivates the user plane, so the UE's next registration (another cell / gNB) finds its stored 5GMM context.
    pub fn release_ue_ng(&mut self, req: &ReleaseRequest) -> R<()> {
        /// CauseRadioNetwork "redirection": index 41 of the root enumeration (TS 38.413 V19.4.0 9.4.5, ASN.1 CauseRadioNetwork).
        const REDIRECTION: u16 = 41;
        let psis: Vec<u8> = self.drbs.values().map(|d| d.pdu_session_id).chain(self.pending_sessions.values().map(|p| p.pdu_session_id)).collect();
        self.release_ue(req)?;
        let (cause, name) = match req {
            ReleaseRequest::Redirect(_) => (REDIRECTION, "redirection"),
            _ => (crate::ngap::msg::radio::RELEASE_DUE_TO_NGRAN_GENERATED_REASON, "release-due-to-ngran-generated-reason"),
        };
        self.request_ue_context_release_for(psis, cause, name)
    }

    /// UE Context Release Command (TS 38.413 V19.4.0 8.3.3). For the release this gNB requested the radio side is already gone,
    /// the UE association ends with the UE Context Release Complete listing the PDU sessions (23.502 4.2.6 steps 3-4). An
    /// AMF-initiated Command for the connected UE of this association (no request pending, TS 23.502 V19.9.0 4.2.6 step 2,
    /// e.g. the AMF releases the NAS signalling connection) releases the RRC connection first (RRCRelease, TS 38.331 5.3.8),
    /// then answers with the Complete listing the PDU sessions that had a DRB here. A Command for another UE association, or
    /// with no UE context here (a late Command for an association a new Initial Context Setup replaced), is logged only.
    fn on_ue_context_release_command(&mut self, pdu: &[u8]) -> R<()> {
        let Ok(crate::ngap::pdu::Decoded::Msg(m, _)) = crate::ngap::pdu::decode(pdu) else { return Err(SimNetworkError("UE Context Release Command undecodable".into())) };
        let ran = match m.ue_ngap_ids() {
            (_, Some(r)) => Some(r),
            // CHOICE UE NGAP IDs = the AMF UE NGAP ID alone (9.2.2.5): this gNB's association when it is the AMF's ID of it
            (Some(a), None) => (a == self.xn_facts.amf_ue.unwrap_or(crate::amf::amf_ue_id(self.ran_ue))).then_some(self.ran_ue),
            _ => None,
        };
        if ran != Some(self.ran_ue) {
            self.log.push(format!("gNB: UE Context Release Command for RAN UE {ran:?}: not this gNB's UE association, not answered"));
            return Ok(());
        }
        // a leg of an N2 handover: the source after the Notify, or a target whose preparation was cancelled (`ran_core_n2.rs`)
        if self.n2_leg_release(&m)? {
            return Ok(());
        }
        if self.ng_release.is_none() && self.late_release_cmds > 0 {
            // the Command answers a release requested for an association a new Initial Context Setup replaced (c70ad3d)
            self.late_release_cmds -= 1;
            self.log.push("gNB: late UE Context Release Command for the replaced UE association: not answered".into());
            return Ok(());
        }
        let psis = match self.ng_release.take() {
            Some(p) => p,
            None if self.ue_context => {
                let mut psis: Vec<u8> = self.drbs.values().map(|d| d.pdu_session_id).chain(self.pending_sessions.values().map(|p| p.pdu_session_id)).collect();
                psis.sort_unstable();
                psis.dedup();
                if self.suspended.is_some() {
                    // RRC_INACTIVE: the UE does not listen on SRB1; it is paged and released when it resumes (below)
                    self.drbs.clear();
                    self.pending_sessions.clear();
                    self.pending_releases.clear();
                    self.log.push(format!("gNB: AMF-initiated UE Context Release Command for the RRC_INACTIVE UE (PDU sessions {psis:?})"));
                } else {
                    self.release_ue(&ReleaseRequest::Idle { wait_time_s: None })?;
                    self.log.push(format!("gNB: AMF-initiated UE Context Release Command: RRCRelease sent to the connected UE (PDU sessions {psis:?})"));
                }
                psis
            }
            None => {
                self.log.push(format!("gNB: UE Context Release Command for RAN UE {ran:?} without a UE context or a pending request here: not answered"));
                return Ok(());
            }
        };
        // the UE association is over: no AS context is left here (an RRCRelease or the radio loss ended the RRC side). A UE in
        // RRC_INACTIVE is paged in order to release it explicitly (TS 38.300 V19.4.0 9.2.2.4): its Inactive AS context stays only
        // for that; the RRCResumeRequest it answers with gets an RRCRelease (`resume`). Without the AMF's assistance information
        // (no paging occasion known) the context is dropped and the UE falls back to RRCSetup at its next resume.
        let paged_release = self.suspended.is_some() && self.cn_inactive.is_some();
        if !paged_release && self.suspended.take().is_some() {
            self.log.push("gNB: UE Context Release Command for a UE in RRC_INACTIVE: Inactive AS context dropped (no paging occasion known)".into());
        }
        self.resume_pending = false;
        self.ue_context = false;
        self.as_secure = false;
        self.k_gnb = None;
        self.held_setups.clear();
        self.pages.retain(|p| p.0 != 1);
        self.ran_paged = false;
        if paged_release {
            self.release_on_resume = true;
            self.reest_held_dl.clear();
            self.log.push(format!("{INACTIVE_RELEASE_PAGING_LOG}"));
            self.ran_page();
        } else {
            self.cn_inactive = None;
        }
        // the AMF's UE NGAP ID from the Command (the AMF keys UEs independently of this gNB's RAN UE NGAP ID since session 13)
        let amf_ue = m.ue_ngap_ids().0.unwrap_or(crate::amf::amf_ue_id(self.ran_ue));
        let done = crate::ngap::msg::ue_context_release_complete(amf_ue, self.ran_ue, None, &psis);
        let out = crate::ngap::pdu::encode(&done).map_err(err("UE Context Release Complete"))?;
        self.plane.ngap_to_amf(out).map_err(SimNetworkError)?;
        self.log.push(format!("gNB: UE Context Release Command: UE Context Release Complete (PDU sessions {psis:?})"));
        Ok(())
    }

    fn send_rrc_bytes(&mut self, rrc: &[u8]) -> R<()> {
        self.dl.extend(self.srb.send(rrc).map_err(err("gNB SRB1"))?);
        Ok(())
    }

    /// Send one DL-DCCH RRC message (encoded) to the connected UE on SRB1 with the current keys: a handover source passes the
    /// RRCReconfiguration with reconfigurationWithSync of the target (TS 38.300 9.2.3.2.1) this way; tests and lab controls too.
    pub fn send_dl_dcch(&mut self, rrc: &[u8]) -> R<()> {
        self.send_rrc_bytes(rrc)?;
        self.log.push(format!("gNB: DL-DCCH message of {} bytes sent on SRB1", rrc.len()));
        Ok(())
    }

    /// PDU Session Resource Release Command (NGAP EP 28, TS 38.413 8.2.2): the DRBs of the listed PDU sessions are released
    /// in one RRCReconfiguration (`drb-ToReleaseList`, TS 38.331 5.3.5.6.4) that also carries the NAS-PDU (the 5GSM PDU Session
    /// Release Command) as dedicated NAS; the PDU Session Resource Release Response follows the UE's RRCReconfigurationComplete.
    fn on_pdu_session_release_command(&mut self, pdu: &[u8]) -> R<()> {
        use crate::ngap::aper::V;
        use crate::ngap::ids::{ID_NAS_PDU, ID_PDU_SESSION_RESOURCE_TO_RELEASE_LIST_REL_CMD};
        let crate::ngap::pdu::Decoded::Msg(p, _) = crate::ngap::pdu::decode(pdu).map_err(err("PDU Session Resource Release Command"))? else {
            return Err(SimNetworkError("PDU Session Resource Release Command: unknown procedure".into()));
        };
        let (Some(amf), Some(ran)) = (p.amf_ue_id(), p.ran_ue_id()) else { return Err(SimNetworkError("release command without UE NGAP IDs".into())) };
        let psis: Vec<u8> = p
            .get(ID_PDU_SESSION_RESOURCE_TO_RELEASE_LIST_REL_CMD)
            .map(|l| l.items().iter().filter_map(|i| i.get("pDUSessionID").and_then(V::int)).map(|x| x as u8).collect())
            .unwrap_or_default();
        let nas: Vec<Vec<u8>> = p.get(ID_NAS_PDU).and_then(V::bytes).map(|b| vec![b.to_vec()]).unwrap_or_default();
        let drbs: Vec<u8> = self.drbs.iter().filter(|(_, d)| psis.contains(&d.pdu_session_id)).map(|(id, _)| *id).collect();
        for id in &drbs {
            self.drbs.remove(id);
        }
        self.pending_sessions.retain(|_, s| !psis.contains(&s.pdu_session_id));
        self.session_ambr.retain(|psi, _| !psis.contains(psi));
        self.log.push(format!("gNB: PDU Session Resource Release Command for PSI {psis:?}: releasing DRB {drbs:?}"));
        if drbs.is_empty() {
            for n in nas {
                self.send_rrc(&DlDcch::DlInformationTransfer { transaction_id: 0, nas: n })?;
            }
            return self.send_release_response(amf, ran, &psis);
        }
        let rr = ReconfigRequest { release_drbs: drbs, nas, ..Default::default() };
        let rrc = self.rrc.reconfigure(&rr).map_err(err("RRCReconfiguration"))?;
        self.send_rrc_bytes(&rrc)?;
        self.pending_releases.push_back((amf, ran, psis));
        Ok(())
    }

    fn send_release_response(&mut self, amf: u64, ran: u32, psis: &[u8]) -> R<()> {
        let resp = crate::ngap::msg::pdu_session_resource_release_response(amf, ran, psis);
        let b = crate::ngap::pdu::encode(&resp).map_err(err("PDU Session Resource Release Response"))?;
        self.plane.ngap_to_amf(b).map_err(SimNetworkError)?;
        self.log.push(format!("gNB: PDU Session Resource Release Response for PSI {psis:?}"));
        Ok(())
    }

    /// PDU Session Resource Modify Request (NGAP EP 26, TS 38.413 8.2.3): for each listed session the gNB takes the PDU
    /// Session Aggregate Maximum Bit Rate of the PDUSessionResourceModifyRequestTransfer (9.3.4.3) as the session's AMBR,
    /// passes the NAS-PDU (the 5GSM PDU Session Modification Command) to the UE as dedicated NAS (DLInformationTransfer, no
    /// DRB change) and answers with PDU Session Resource Modify Response; a PSI without a DRB goes to the failed list
    /// (cause radioNetwork unknown-PDU-session-ID, 9.3.1.2). QoS flow add/modify/release lists are not applied (one DRB, one
    /// QoS flow per session in this gNB): the response transfer accepts no flow.
    fn on_pdu_session_resource_modify_request(&mut self, pdu: &[u8]) -> R<()> {
        use crate::ngap::aper::{decode_standalone, Fld, IeVal, Ty, V};
        use crate::ngap::ids::{ID_PDU_SESSION_AGGREGATE_MAXIMUM_BIT_RATE, ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_REQ};
        static AMBR: Ty = Ty::Seq {
            ext: true,
            fields: &[
                Fld::req("pDUSessionAggregateMaximumBitRateDL", &crate::ngap::schema::BIT_RATE),
                Fld::req("pDUSessionAggregateMaximumBitRateUL", &crate::ngap::schema::BIT_RATE),
                Fld::opt("iE-Extensions", &Ty::ExtIes),
            ],
        };
        let crate::ngap::pdu::Decoded::Msg(p, _) = crate::ngap::pdu::decode(pdu).map_err(err("PDU Session Resource Modify Request"))? else {
            return Err(SimNetworkError("PDU Session Resource Modify Request: unknown procedure".into()));
        };
        let (Some(amf), Some(ran)) = (p.amf_ue_id(), p.ran_ue_id()) else { return Err(SimNetworkError("modify request without UE NGAP IDs".into())) };
        let items: Vec<V> = p.get(ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_REQ).map(|l| l.items().to_vec()).unwrap_or_default();
        let (mut ok, mut failed) = (Vec::new(), Vec::new());
        for it in items {
            let Some(psi) = it.get("pDUSessionID").and_then(V::int).map(|x| x as u8) else { continue };
            if !self.drbs.values().any(|d| d.pdu_session_id == psi) {
                failed.push((psi, crate::ngap::msg::tr_mod_unsuccessful(crate::ngap::msg::cause_radio(26))));
                continue;
            }
            let ambr = it
                .get("pDUSessionResourceModifyRequestTransfer")
                .and_then(V::bytes)
                .and_then(|t| decode_standalone(&crate::ngap::schema::TR_IE_CONTAINER, t).ok())
                .and_then(|v| match v.get("protocolIEs") {
                    Some(V::Ies(ies)) => ies.iter().find(|i| i.id == ID_PDU_SESSION_AGGREGATE_MAXIMUM_BIT_RATE).and_then(|i| match &i.val {
                        IeVal::Raw(b) => decode_standalone(&AMBR, b).ok(),
                        IeVal::V(v) => Some(v.clone()),
                    }),
                    _ => None,
                })
                .and_then(|a| Some((a.get("pDUSessionAggregateMaximumBitRateDL")?.int()? as u64, a.get("pDUSessionAggregateMaximumBitRateUL")?.int()? as u64)));
            if let Some(a) = ambr {
                self.session_ambr.insert(psi, a);
            }
            if let Some(nas) = it.get("nAS-PDU").and_then(V::bytes) {
                self.send_rrc(&DlDcch::DlInformationTransfer { transaction_id: 0, nas: nas.to_vec() })?;
            }
            self.log.push(format!("gNB: PDU Session Resource Modify Request for PSI {psi}: session AMBR (DL, UL) {ambr:?} bit/s"));
            ok.push(psi);
        }
        let resp = crate::ngap::msg::pdu_session_resource_modify_response(amf, ran, &ok, &failed);
        let b = crate::ngap::pdu::encode(&resp).map_err(err("PDU Session Resource Modify Response"))?;
        self.plane.ngap_to_amf(b).map_err(SimNetworkError)?;
        self.log.push(format!("gNB: PDU Session Resource Modify Response (modified {ok:?}, failed {:?})", failed.iter().map(|f| f.0).collect::<Vec<_>>()));
        Ok(())
    }

    /// Session AMBR (DL, UL in bit/s) the gNB holds for PSI `psi` from PDU Session Resource Modify (TS 38.413 8.2.3).
    pub fn session_ambr(&self, psi: u8) -> Option<(u64, u64)> {
        self.session_ambr.get(&psi).copied()
    }

    /// (DRB identity, PSI) of every DRB that is up.
    pub fn drb_sessions(&self) -> Vec<(u8, u8)> {
        self.drbs.iter().map(|(id, d)| (*id, d.pdu_session_id)).collect()
    }

    /// RRCReconfigurationComplete received for the DRB setup: the gNB DRB entity
    /// starts and the NGAP PDU Session Resource Setup Response goes to the AMF.
    fn complete_session(&mut self, drb_id: u8) -> R<()> {
        let Some(k) = self.k_gnb else { return Ok(()) };
        let Some(p) = self.pending_sessions.remove(&drb_id) else { return Ok(()) };
        let sec = PdcpSecurity { ciphering: self.as_algs.0, integrity: 0, k_enc: k_as(&k, AsKeyType::UpEncryption, self.as_algs.0), k_int: [0; 16], rb_identity: drb_id };
        let up = GnbUserPlane { uplink_teid: p.ul_teid, downlink_teid: p.dl_teid, qfi: p.qfi };
        let lcid = drb_lcid(drb_id);
        self.drbs.insert(drb_id, GnbDrb { bearer: DrbBearer::new(false, sec, lcid, self.phy.dl_tb_bytes()).with_t_reordering_ms(self.ntn_pdcp_t_reordering_ms()), up, lcid, pdu_session_id: p.pdu_session_id });
        let resp = encode_pdu_session_resource_setup_response(&PduSessionResourceSetupResponse {
            amf_ue_ngap_id: p.amf_ue_ngap_id,
            ran_ue_ngap_id: p.ran_ue_ngap_id,
            pdu_session_id: p.pdu_session_id,
            dl_tunnel: GtpTunnel { address: self.plane.gnb_n3_address(), teid: p.dl_teid },
            qfi: p.qfi,
            // TS 38.413 V19.4.0 8.2.1.2: for a "preferred" integrity or confidentiality indication the gNB "shall notify whether
            // it performed" it in the Security Result (both results are mandatory members of the SEQUENCE)
            security_result: self
                .xn_facts
                .up_policy
                .get(&p.pdu_session_id)
                .filter(|(i, c)| *i == 1 || *c == 1)
                .map(|_| (UP_SECURITY_RESULT.0 as u8, UP_SECURITY_RESULT.1 as u8)),
        })
        .map_err(err("PDU Session Resource Setup Response"))?;
        self.plane.ngap_to_amf(resp).map_err(SimNetworkError)?;
        self.log.push(format!("gNB: RRCReconfigurationComplete: DRB{drb_id} up (PDU session {})", p.pdu_session_id));
        Ok(())
    }

    /// Release the UE's RRC connection (TS 38.331 5.3.8): sends RRCRelease and
    /// drops the radio-side bearers. (NGAP UE Context Release towards the AMF
    /// is a separate procedure, WP-06/WP-14.)
    /// Connection Inactive (TS 23.502 V19.9.0 4.8.1.1; TS 38.300 V19.4.0 9.2.2): RRCRelease with suspendConfig (fullI-RNTI / shortI-RNTI
    /// [`lab_i_rnti`], ran-PagingCycle, nextHopChainingCount; TS 38.331 V19.4.0 5.3.8.2) takes the connected UE to RRC_INACTIVE.
    /// The gNB keeps the UE Inactive AS context, the DRBs, the N3 tunnels and the NGAP UE association (the UE stays CM-CONNECTED,
    /// no NGAP message); downlink user data is held until the UE resumes (RAN paging of an RRC_INACTIVE UE is not implemented:
    /// TBD). Lab trigger (no RRC inactivity timer; the AMF sends no RRC Inactive Assistance Information, TS 23.501 5.3.3.2.5).
    pub fn suspend_ue(&mut self) -> R<()> {
        if !(self.ue_context && self.as_secure && self.ra == GnbRa::Connected) || self.suspended.is_some() {
            return Err(SimNetworkError("no connected UE with AS security to suspend".into()));
        }
        if self.cn_inactive.is_none() {
            // TS 23.501 V19.9.0 5.3.3.2.5 / TS 38.413 V19.4.0 8.3.1.2: the RRC_INACTIVE decision uses the AMF's assistance
            // information; without it (no UE Identity Index Value) the UE could not be paged in RRC_INACTIVE
            return Err(SimNetworkError("no Core Network Assistance Information for RRC INACTIVE from the AMF: the UE stays RRC_CONNECTED".into()));
        }
        self.ran_paged = false;
        let req = ReleaseRequest::Suspend { full_i_rnti: lab_i_rnti(self.ran_ue), ran_paging_cycle: LAB_RAN_PAGING_CYCLE, t380_index: None, wait_time_s: None };
        let pdu = self.rrc.release(&req).map_err(err("RRCRelease (suspend)"))?;
        self.send_rrc_bytes(&pdu)?;
        self.suspended = Some(self.c_rnti);
        self.log.push(format!("gNB: RRCRelease with suspendConfig (I-RNTI {:02x?}): UE to RRC_INACTIVE, DRBs {:?} and the NGAP association kept", lab_i_rnti(self.ran_ue), self.drbs.keys().collect::<Vec<_>>()));
        Ok(())
    }

    /// The UE is in RRC_INACTIVE here (`suspend_ue`, until its RRCResumeComplete).
    pub fn ue_suspended(&self) -> bool {
        self.suspended.is_some() || self.resume_pending
    }

    /// RRCResumeRequest in Msg3 (TS 38.331 V19.4.0 5.3.13; TS 23.502 V19.9.0 4.8.2.2, same gNB: no UE context retrieval, no path
    /// switch, no NGAP): shortI-RNTI and resumeMAC-I checked against the stored context (`RrcGnb::on_resume_request_reestablishing`),
    /// Msg4 resolves contention (UE Contention Resolution Identity), RRCResume on SRB1 with the keys of K_gNB* (derived from the
    /// stored NCC), carrying reestablishPDCP / reestablishRLC for every DRB; the gNB's DRB entities restart on K_UPenc of K_gNB*.
    /// `Ok(false)`: no suspended context or a check failed (RRCSetup fallback; the UE side is 5.3.13.7 / 5.3.3.4).
    fn resume(&mut self, tc_rnti: u16, sdu: &[u8]) -> R<bool> {
        let Some(old_c_rnti) = self.suspended else { return Ok(false) };
        let Ok((alt, body)) = crate::rrc_proc::msg::peek_ul_ccch(sdu) else { return Ok(false) };
        let Some(ies) = body.get(alt) else { return Ok(false) };
        let identity = ies.get("resumeIdentity").and_then(|x| x.octets()).map(|b| b.to_vec()).unwrap_or_default();
        let mac = ies.get("resumeMAC-I").and_then(|x| x.octets()).map(|b| b.to_vec()).unwrap_or_default();
        let cause = ies.get("resumeCause").and_then(|x| x.int()).unwrap_or(-1);
        let drbs: Vec<(u8, u8)> = self.drbs.iter().map(|(id, d)| (*id, d.lcid)).collect();
        let pdu = match self.rrc.on_resume_request_reestablishing(&identity, &mac, (old_c_rnti, self.rrc_cell().pci), &drbs) {
            Ok(crate::rrc_proc::gnb::CcchOutcome::Accept { pdu }) => pdu,
            other => {
                self.log.push(format!("gNB: RRCResumeRequest not accepted ({:?})", other.map(|_| ())));
                return Ok(false);
            }
        };
        let k = self.rrc.security().map(|s| s.k_gnb).ok_or_else(|| SimNetworkError("resume without AS security".into()))?;
        let release = self.release_on_resume;
        let identity6: [u8; 6] = sdu.get(..6).and_then(|b| b.try_into().ok()).ok_or_else(|| SimNetworkError("short CCCH SDU".into()))?;
        let mut msg4 = vec![62u8];
        msg4.extend_from_slice(&identity6);
        msg4.push(63); // padding subheader
        msg4.resize(self.phy.dl_tb_bytes().max(msg4.len()), 0);
        self.dl_ctl.push_back(RadioItem::new(ItemKind::DlCcch, msg4).with_rnti(tc_rnti).with_slot(self.slot + DL_RESPONSE_DELAY_SLOTS));
        self.ra = GnbRa::Connected;
        self.c_rnti = tc_rnti;
        self.rrc.set_c_rnti(tc_rnti);
        // SRB1: PDCP re-established, NIA2/NEA2 on K_gNB* (5.3.13.3 on the UE side; RRCResume is integrity protected and ciphered)
        self.srb = Srb1Bearer::new(false, self.phy.dl_tb_bytes());
        self.srb.set_security(rrc_keys(&k, self.as_algs.0, self.as_algs.1));
        if release {
            // TS 38.331 V19.4.0 5.3.13.1 / 5.3.8.3: the network answers the RRCResumeRequest with an RRCRelease (to RRC_IDLE, no
            // suspendConfig) on SRB1 under K_gNB*; the UE association at the AMF is already released
            let _ = pdu;
            self.release_ue(&ReleaseRequest::Idle { wait_time_s: None })?;
            self.suspended = None;
            self.release_on_resume = false;
            self.cn_inactive = None;
            self.pages.retain(|p| p.0 != 1);
            self.ran_paged = false;
            self.log.push(format!("{INACTIVE_RELEASED_LOG} (resumeCause {cause}, C-RNTI {tc_rnti:#x})"));
            return Ok(true);
        }
        self.send_rrc_bytes(&pdu)?;
        let tb = self.phy.dl_tb_bytes();
        for (id, d) in self.drbs.iter_mut() {
            let sec = PdcpSecurity { ciphering: self.as_algs.0, integrity: 0, k_enc: k_as(&k, AsKeyType::UpEncryption, self.as_algs.0), k_int: [0; 16], rb_identity: *id };
            d.bearer = DrbBearer::new(false, sec, d.lcid, tb);
        }
        self.k_gnb = Some(k);
        self.suspended = None;
        self.resume_pending = true;
        // the UE answered (or resumed by itself): no RAN paging record left for it
        self.pages.retain(|p| p.0 != 1);
        self.ran_paged = false;
        self.log.push(format!(
            "gNB: RRCResumeRequest accepted (resumeCause {cause}, resumeMAC-I ok): Msg4 contention resolution, RRCResume on SRB1 (K_gNB*, reestablishPDCP DRB {:?}), C-RNTI {tc_rnti:#x}",
            drbs.iter().map(|d| d.0).collect::<Vec<_>>()
        ));
        Ok(true)
    }

    pub fn release_ue(&mut self, req: &ReleaseRequest) -> R<()> {
        let pdu = self.rrc.release(req).map_err(err("RRCRelease"))?;
        self.send_rrc_bytes(&pdu)?;
        self.drbs.clear();
        self.pending_sessions.clear();
        self.pending_releases.clear();
        self.log.push(format!("gNB: RRCRelease sent ({req:?})"));
        Ok(())
    }

    fn send_rrc(&mut self, m: &DlDcch) -> R<()> {
        let rrc = encode_dl_dcch(m).map_err(err("RRC"))?;
        self.dl.extend(self.srb.send(&rrc.bytes).map_err(err("gNB SRB1"))?);
        Ok(())
    }

    fn on_rrc(&mut self, rrc: &[u8]) -> R<()> {
        let loc = cell_location(self.mcc, self.mnc.clone(), self.cell.nci, self.cell.tac);
        // RRC procedures of TS 38.331 clause 5 (reconfiguration complete,
        // capability information, ...) are handled by the RRC entity.
        match self.rrc.on_ul_dcch(rrc) {
            Ok(GnbEvent::Other(_)) | Err(_) => {}
            Ok(GnbEvent::ReconfigurationComplete { tx, .. }) if self.ho.as_ref().is_some_and(|h| h.accessed && h.tx == tx) => {
                // TS 38.331 V19.4.0 5.3.5.3 / TS 38.300 V19.4.0 9.2.3.2.1: the RRCReconfigurationComplete on the target ends the
                // handover (no Path Switch: intra-gNB)
                let h = self.ho.take().unwrap();
                self.handovers += 1;
                self.log.push(format!(
                    "{HANDOVER_COMPLETE_LOG}: RRCReconfigurationComplete (tx {tx}) on PCI {} with K_gNB* (C-RNTI {:#06x}{}), DRBs {:?} carry user data",
                    h.target_pci,
                    h.new_c_rnti,
                    if h.ntn { ", NTN-Config of the target" } else { "" },
                    self.drbs.keys().collect::<Vec<_>>()
                ));
                // inter-gNB: the target switches the user plane to itself (TS 38.300 V19.4.0 9.2.3.2.1 step 9)
                self.xn_path_switch()?;
                return self.pump_core();
            }
            Ok(GnbEvent::ReconfigurationComplete { tx, .. }) if Some(tx) == self.reest_resume_tx => {
                // the DRBs resumed (TS 38.331 5.3.5.3): send what was held for them
                self.reest_resume_tx = None;
                let held = core::mem::take(&mut self.reest_held_dl);
                let n = held.len();
                for (id, ip) in held {
                    if let Some(d) = self.drbs.get_mut(&id) {
                        self.dl.extend(d.bearer.send(&ip).map_err(err("gNB DRB"))?);
                    }
                }
                self.log.push(format!("gNB: RRCReconfigurationComplete after the re-establishment: {} DRB(s) resumed, {n} held downlink packet(s) sent", self.drbs.len()));
                return self.pump_core();
            }
            Ok(GnbEvent::ReconfigurationComplete { added_drbs, released_drbs, .. }) => {
                self.log.push(format!("gNB: RRCReconfigurationComplete (DRBs added {added_drbs:?})"));
                for id in added_drbs {
                    self.complete_session(id)?;
                }
                if !released_drbs.is_empty() {
                    if let Some((amf, ran, psis)) = self.pending_releases.pop_front() {
                        self.send_release_response(amf, ran, &psis)?;
                    }
                }
                return self.pump_core();
            }
            Ok(GnbEvent::ReestablishmentComplete { .. }) if self.reest_pending => {
                // TS 38.331 5.3.7.5 / 5.3.5.3: the first RRCReconfiguration after the re-establishment re-establishes PDCP
                // (reestablishPDCP, 5.3.5.6.5; TS 38.323 5.1.2) and RLC (reestablishRLC) of every DRB on K_UPenc of K_gNB*
                // and resumes them. The gNB's own DRB entities restart now (no UE DRB transmits before it resumes), the N3
                // downlink stays held until the RRCReconfigurationComplete. N3 tunnels and the NGAP UE association are
                // unchanged (intra-gNB re-establishment, no NGAP procedure)
                self.reest_pending = false;
                let ids: Vec<(u8, u8)> = self.drbs.iter().map(|(id, d)| (*id, d.lcid)).collect();
                if let Some(k) = self.k_gnb {
                    let tb = self.phy.dl_tb_bytes();
                    for (id, d) in self.drbs.iter_mut() {
                        let sec = PdcpSecurity { ciphering: self.as_algs.0, integrity: 0, k_enc: k_as(&k, AsKeyType::UpEncryption, self.as_algs.0), k_int: [0; 16], rb_identity: *id };
                        d.bearer = DrbBearer::new(false, sec, d.lcid, tb);
                    }
                }
                let rr = ReconfigRequest { reestablish_drbs: ids.clone(), ..Default::default() };
                let pdu = self.rrc.reconfigure(&rr).map_err(err("RRCReconfiguration"))?;
                self.reest_resume_tx = self.rrc.last_reconfiguration_tx();
                self.send_rrc_bytes(&pdu)?;
                self.log.push(format!(
                    "gNB: RRCReestablishmentComplete: RRCReconfiguration with reestablishPDCP/reestablishRLC for DRB {:?} on K_gNB*",
                    ids.iter().map(|d| d.0).collect::<Vec<_>>()
                ));
                return self.pump_core();
            }
            Ok(GnbEvent::ResumeComplete) if self.resume_pending => {
                // TS 38.331 5.3.13.4: the UE is RRC_CONNECTED again with its DRBs; the N3 downlink held while it was in RRC_INACTIVE
                // goes now
                self.resume_pending = false;
                for nas in core::mem::take(&mut self.held_dl_nas) {
                    self.send_rrc(&DlDcch::DlInformationTransfer { transaction_id: 0, nas })?;
                }
                let held = core::mem::take(&mut self.reest_held_dl);
                let n = held.len();
                for (id, ip) in held {
                    if let Some(d) = self.drbs.get_mut(&id) {
                        self.dl.extend(d.bearer.send(&ip).map_err(err("gNB DRB"))?);
                    }
                }
                self.log.push(format!("gNB: RRCResumeComplete: UE RRC_CONNECTED, DRBs {:?} resumed, {n} held downlink packet(s) sent", self.drbs.keys().collect::<Vec<_>>()));
                return self.pump_core();
            }
            Ok(GnbEvent::CapabilityInformation(c)) => {
                self.log.push(format!("gNB: UE capability information: {} NR container(s), bands {:?}", c.len(), c.iter().map(|x| x.bands_nr.clone()).collect::<Vec<_>>()));
                return Ok(());
            }
            Ok(other) => {
                self.log.push(format!("gNB: RRC {other:?}"));
                return Ok(());
            }
        }
        match decode_ul_dcch(rrc).map_err(err("RRC"))? {
            UlDcch::RrcSetupComplete { nas, .. } => {
                self.rrc.on_rrc_setup_complete();
                let m = match &self.cell.ntn {
                    None => encode_initial_ue_message(&NgapInitialUeMessage {
                        ran_ue_ngap_id: self.ran_ue,
                        nas_pdu: nas,
                        mcc: self.mcc,
                        mnc: self.mnc.clone(),
                        nr_cell_identity: self.cell.nci,
                        tracking_area_code: self.cell.tac,
                        rrc_establishment_cause: self.rrc_cause,
                    })
                    .map_err(err("InitialUEMessage"))?,
                    Some(_) => self.initial_ue_message_ntn(nas)?,
                };
                self.plane.ngap_to_amf(m).map_err(SimNetworkError)?;
            }
            UlDcch::UlInformationTransfer { nas } => {
                let m = encode_uplink_nas_transport(amf_ue_of(self.ran_ue), self.ran_ue, &nas, &loc).map_err(err("UL NAS"))?;
                self.plane.ngap_to_amf(m).map_err(SimNetworkError)?;
            }
            UlDcch::SecurityModeComplete { .. } => {
                let k = self.k_gnb.ok_or_else(|| SimNetworkError("SMC complete without K_gNB".into()))?;
                self.srb.set_security(rrc_keys(&k, self.as_algs.0, self.as_algs.1));
                self.as_secure = true;
                self.rrc.set_security(k, 2, 2, None);
                self.log.push("gNB: AS security active (NIA2/NEA2)".into());
                for nas in core::mem::take(&mut self.held_dl_nas) {
                    self.send_rrc(&DlDcch::DlInformationTransfer { transaction_id: 0, nas })?;
                }
                // TS 38.331 5.6.1.2: capabilities are retrieved after AS security activation
                // the band of the serving cell (n48 lab cell, or the NTN cell's band, docs/ntn.md 4.1)
                let band = self.cell.ntn.as_ref().map_or(48, |n| n.carrier.band);
                let pdu = self.rrc.capability_enquiry(&[band]).map_err(err("UECapabilityEnquiry"))?;
                self.send_rrc_bytes(&pdu)?;
                for setup in core::mem::take(&mut self.held_setups) {
                    self.on_ngap_from_amf(&setup)?;
                }
            }
        }
        self.pump_core()
    }
}

/// SRB keys for the selected AS algorithms (TS 33.501 V19.7.0 Annex A.8: the algorithm identity is a KDF input). `ciphering`
/// 0 = NEA0 (e.g. between the SMC and its completion).
fn rrc_keys(k_gnb: &[u8; 32], ciphering: u8, integrity: u8) -> PdcpSecurity {
    PdcpSecurity {
        ciphering,
        integrity,
        k_enc: k_as(k_gnb, AsKeyType::RrcEncryption, ciphering),
        k_int: k_as(k_gnb, AsKeyType::RrcIntegrity, integrity),
        rb_identity: 1,
    }
}

/// AS algorithm priority lists of this gNB (TS 33.501 V19.7.0 6.7.3.0: "configured via network management ... ordered
/// according to a priority decided by the operator"). DESIGN lab lists: 128-NEA2 / NIA2 first, then NEA3 / NIA3, NEA1 / NIA1;
/// NEA0 last for ciphering, NIA0 never (allowed only for unauthenticated emergency sessions, 5.11.1.1).
pub const AS_CIPHERING_PRIORITY: [u8; 4] = [2, 3, 1, 0];
pub const AS_INTEGRITY_PRIORITY: [u8; 3] = [2, 3, 1];

/// 6.7.3.0: the algorithm with the highest priority in `priority` that is "also present in the UE 5G security capabilities".
/// `bitmap` is the NGAP 16-bit layout (TS 38.413 V19.4.0 9.3.1.86: first bit = algorithm 1); algorithm 0 is always supported.
pub fn select_as_algorithm(priority: &[u8], bitmap: u16) -> Option<u8> {
    priority.iter().copied().find(|&a| a == 0 || (1..=3).contains(&a) && bitmap & (0x8000 >> (a - 1)) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aka::Usim;
    use crate::kdf5g::serving_network_name;
    use crate::milenage::derive_opc;
    use crate::rrc_proc::gnb::ReleaseRequest;
    use crate::ue_modem::{ModemPhase, UeModem};

    fn xorshift(seed: u32) -> impl FnMut() -> u32 {
        let mut x = seed;
        move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        }
    }

    struct Rig {
        ue: UeModem,
        net: RanCore,
        slot: u32,
    }

    impl Rig {
        fn new(seed: u32) -> Rig {
            Self::with_phy(seed, Box::new(SimPhy::new().unwrap()))
        }

        fn with_phy(seed: u32, phy: Box<dyn RadioPhy>) -> Rig {
            let k = [0x46; 16];
            let sub = Subscriber { supi: "001010000000001".into(), k, opc: derive_opc(&k, &[0xcd; 16]) };
            let id = InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0; 4], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
            let net = RanCore::with_phy(sub.clone(), &id, 0, phy).unwrap();
            let usim = Usim::new(sub, 0, &serving_network_name("001", "01"));
            let mut ue = UeModem::new(id, usim, net.ul_tb_bytes(), crate::nas_session::PduSessionType::Ipv6);
            ue.set_entropy(xorshift(seed));
            ue.start().unwrap();
            Rig { ue, net, slot: 0 }
        }

        /// One L1 slot: advance time, move items both ways.
        fn step(&mut self) -> bool {
            self.slot += 1;
            self.net.tick(self.slot);
            self.ue.tick(self.slot).unwrap();
            let mut moved = false;
            while let Some(it) = self.ue.poll_ul_item() {
                self.net.on_ul_item(&it).unwrap();
                moved = true;
            }
            while let Some(it) = self.net.poll_dl_item().unwrap() {
                self.ue.on_dl_item(&it).unwrap();
                moved = true;
            }
            moved
        }

        fn run_until(&mut self, max: u32, done: impl Fn(&UeModem) -> bool) {
            for _ in 0..max {
                self.step();
                if done(&self.ue) {
                    return;
                }
            }
            panic!("not reached in {max} slots; phase {:?}\nue: {:#?}\nue rrc: {:#?}\nnet: {:#?}\ngnb rrc: {:#?}", self.ue.phase, self.ue.log, self.ue.rrc.log, self.net.log, self.net.rrc.log);
        }

        fn settle(&mut self) {
            let mut quiet = 0;
            for _ in 0..2000 {
                quiet = if self.step() { 0 } else { quiet + 1 };
                if quiet >= 3 {
                    return;
                }
            }
            panic!("did not settle");
        }
    }

    fn pos(log: &[String], needle: &str) -> usize {
        log.iter().position(|l| l.contains(needle)).unwrap_or_else(|| panic!("missing {needle:?} in {log:#?}"))
    }

    fn assert_sequence(log: &[String]) {
        let seq = ["SIB1 received", "PRACH preamble", "RAR received", "Msg3 sent", "Msg4 contention resolved", "RRCSetup received", "RRCSetupComplete"];
        let mut last = 0;
        for n in seq {
            let p = pos(log, n);
            assert!(p >= last, "{n} out of order in {log:#?}");
            last = p;
        }
    }

    fn echo(src: core::net::Ipv6Addr, dst: core::net::Ipv6Addr, ty: u8) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0, 0, 8, 58, 64];
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        p.extend_from_slice(&[ty, 0, 0, 0, 0, 1, 0, 1]);
        p
    }

    /// One slot with a PHY that measures: every BCCH-BCH item reaches the UE with the SS-SINR `sinr_cdb` of its block.
    fn step_with_ss_sinr(r: &mut Rig, sinr_cdb: i32) {
        r.slot += 1;
        r.net.tick(r.slot);
        r.ue.tick(r.slot).unwrap();
        while let Some(it) = r.ue.poll_ul_item() {
            r.net.on_ul_item(&it).unwrap();
        }
        while let Some(mut it) = r.net.poll_dl_item().unwrap() {
            if it.kind == ItemKind::DlBcchBch {
                it.info = crate::radio_if::ss_sinr_info((10f64.powf(f64::from(sinr_cdb) / 1000.0) * 4096.0).round() as i64);
            }
            r.ue.on_dl_item(&it).unwrap();
        }
    }

    /// PHY-042 (TS 38.213 V19.5.0 clause 5, TS 38.133 V19.6.0 8.1): layer-1 radio link monitoring on the measured SS-SINR.
    /// Every transport block still arrives (the reception-gap model would never notice), only the SS-SINR of the SS/PBCH
    /// block changes. Strong signal: in-sync indications only. Between Q_out and Q_in: no indication, no failure. Below
    /// Q_out: out-of-sync after T_Evaluate_out, N310 of them start T310, its expiry is the radio link failure; with the
    /// signal back the UE re-establishes.
    #[test]
    fn measured_ss_sinr_drives_in_sync_out_of_sync_and_radio_link_failure() {
        use crate::phy::rlm::{Q_IN_SS_SINR_CDB, Q_OUT_SS_SINR_CDB};
        let mut r = Rig::new(0x0420_2611);
        r.run_until(4000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        assert!(r.ue.rlm.is_none(), "SimPhy reports no SS-SINR");
        // indications of the reception-gap model during the attach
        let (gap_in, gap_out) = (r.ue.rlm_in_sync, r.ue.rlm_out_of_sync);
        let ms = crate::ue_rach::SLOTS_PER_MS;
        for _ in 0..1000 * ms {
            step_with_ss_sinr(&mut r, 1500);
        }
        assert!(r.ue.rlm.is_some());
        let (i0, o0) = (r.ue.rlm_in_sync, r.ue.rlm_out_of_sync);
        assert!(i0 - gap_in >= 40 && o0 == gap_out, "1 s at 15 dB: {} in-sync, {} out-of-sync", i0 - gap_in, o0 - gap_out);
        // between the thresholds for 3 s: neither indication, the link stays up
        for _ in 0..3000 * ms {
            step_with_ss_sinr(&mut r, (Q_OUT_SS_SINR_CDB + Q_IN_SS_SINR_CDB) / 2);
        }
        assert_eq!((r.ue.rlm_out_of_sync, r.ue.rlf_count), (o0, 0));
        assert!(r.ue.rlm_in_sync - i0 <= 6, "only the tail of the 100 ms in-sync window: {}", r.ue.rlm_in_sync - i0);
        // 3 dB below Q_out: out-of-sync from T_Evaluate_out (200 ms) on, T310 (lab SIB1: 1000 ms after N310 = 4), RLF
        let t0 = r.slot;
        let mut first_out = None;
        while r.ue.rlf_count == 0 {
            step_with_ss_sinr(&mut r, Q_OUT_SS_SINR_CDB - 300);
            if first_out.is_none() && r.ue.rlm_out_of_sync > o0 {
                first_out = Some((r.slot - t0) / ms);
            }
            assert!(r.slot - t0 < 4000 * ms, "no RLF in 4 s: {:#?}", r.ue.rrc.log);
        }
        let (first_out, rlf_ms) = (first_out.unwrap(), (r.slot - t0) / ms);
        assert!((150..=260).contains(&first_out), "first out-of-sync after {first_out} ms");
        // 200 ms evaluation + 3 more indications (20 ms apart) + T310 1000 ms
        assert!((1200..=1400).contains(&rlf_ms), "RLF after {rlf_ms} ms");
        pos(&r.ue.log, "phy: radio link monitoring: out-of-sync");
        pos(&r.ue.rrc.log, "T310 started (N310 out-of-sync indications)");
        // the signal is back: re-establishment, session active again
        for _ in 0..8000 {
            step_with_ss_sinr(&mut r, 1500);
            if r.ue.reestablishments == 1 && r.ue.phase == ModemPhase::SessionActive {
                break;
            }
        }
        assert!(r.ue.reestablishments == 1 && r.ue.phase == ModemPhase::SessionActive, "{:#?}", r.ue.log);
    }

    /// PHY-005 on the UE / gNB path (TS 38.321 V19.4.0 5.15.1): the gNB configures BWP 1 (the 106-PRB carrier, like the
    /// initial BWP of the lab SIB1, so the item radio's fixed allocation stays true) as first active BWP with
    /// bwp-InactivityTimer 20 ms in the RRCReconfiguration of the first DRB. The modem reads the initial BWP from SIB1,
    /// activates BWP 1, restarts the timer with every scheduled block and falls back to the initial BWP 20 ms after the
    /// last one; the gNB's view of the UE does the same; traffic goes on. Without a plan nothing is configured.
    #[test]
    fn dedicated_bwp_is_configured_activated_and_left_by_the_inactivity_timer() {
        use crate::mac::bwp::Bwp;
        let mut r = Rig::new(0x0b57_0001);
        r.net.bwp_plan = Some(crate::rrc_proc::config::BwpPlan { bwps: vec![Bwp { id: 1, start_rb: 0, size_rb: 106, mu: 1, prach: false }], first_active: 1, default_dl: None, inactivity_ms: Some(20) });
        r.run_until(4000, |u| u.phase == ModemPhase::SessionActive);
        let i = r.ue.initial_bwp.expect("initial BWPs from SIB1");
        assert_eq!((i.dl.size_rb, i.ul.size_rb, i.dl.mu, i.ul.prach, i.unpaired), (106, 106, 1, true, true));
        pos(&r.ue.log, "mac: BWP: 1 DL / 1 UL BWPs configured besides the initial ones; active DL BWP 1 (106 PRBs from 0), UL BWP 1");
        // quiet for 60 ms: both timers expire, both sides are on the initial BWP
        for _ in 0..120 {
            r.step();
        }
        r.settle();
        for _ in 0..60 {
            r.step();
        }
        pos(&r.ue.log, "mac: bwp-InactivityTimer expired: DL BWP 0, UL BWP 0");
        pos(&r.net.log, "gNB: bwp-InactivityTimer of the UE expired: DL BWP 0, UL BWP 0");
        assert_eq!((r.ue.bwp.as_ref().unwrap().active_dl().id, r.net.ue_bwp.as_ref().unwrap().active_dl().id), (0, 0));
        assert!(r.ue.bwp_switches >= 1);
        // the session still carries data
        let guest: core::net::Ipv6Addr = match r.net.ue_address() {
            Some(core::net::IpAddr::V6(a)) => a,
            a => panic!("UE address {a:?}"),
        };
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert!(r.ue.send_ip(&echo(guest, dst, 128)).unwrap());
        r.settle();
        assert_eq!(r.ue.phase, ModemPhase::SessionActive);
        // a gNB without a plan configures nothing
        let mut plain = Rig::new(0x0b57_0002);
        plain.net.bwp_plan = None;
        plain.run_until(4000, |u| u.phase == ModemPhase::SessionActive);
        assert!(plain.ue.bwp.is_none() && plain.net.ue_bwp.is_none() && plain.ue.initial_bwp.is_some());
    }

    /// TS 38.331 V19.4.0 5.3.7 over the air: a radio blockage of 1.6 s (no item crosses either way) makes the UE declare a
    /// radio link failure (RLM out-of-sync, N310, T310 1000 ms); with AS security, SRB2 and a DRB it re-establishes
    /// instead of going to RRC_IDLE: cell selection (T311), Msg3 RRCReestablishmentRequest (shortMAC-I), Msg4 contention
    /// resolution, RRCReestablishment on SRB1 (K_RRCint of K_gNB*), RRCReestablishmentComplete; the DRB resumes on K_gNB*
    /// and the PDU session carries IPv6 both ways again without a new RRC setup or registration.
    #[test]
    fn radio_link_failure_is_recovered_by_rrc_reestablishment_keeping_the_session() {
        let mut r = Rig::new(0x1357_2468);
        r.run_until(4000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        let guest: core::net::Ipv6Addr = match r.net.ue_address() {
            Some(core::net::IpAddr::V6(a)) => a,
            a => panic!("UE address {a:?}"),
        };
        let k_before = r.net.k_gnb.unwrap();
        let setups = |net: &RanCore| net.log.iter().filter(|l| l.contains("RRCSetupRequest,")).count();
        let regs = |ue: &UeModem| ue.log.iter().filter(|l| l.contains("RRCSetupComplete with Registration Request")).count();
        let (setups0, regs0) = (setups(&r.net), regs(&r.ue));
        for _ in 0..1600 * crate::ue_rach::SLOTS_PER_MS {
            r.slot += 1;
            r.net.tick(r.slot);
            r.ue.tick(r.slot).unwrap();
            while r.ue.poll_ul_item().is_some() {}
            while r.net.poll_dl_item().unwrap().is_some() {}
        }
        assert_eq!(r.ue.rlf_count, 1, "{:#?}", r.ue.log);
        r.run_until(8000, |u| u.reestablishments == 1 && u.phase == ModemPhase::SessionActive);
        r.settle();
        for n in ["RRC re-establishment (TS 38.331 5.3.7)", "RRCReestablishmentRequest (reestablishmentCause otherFailure) in Msg3", "RRCReestablishmentRequest contention resolved", "RRC re-establishment complete"] {
            pos(&r.ue.log, n);
        }
        pos(&r.net.log, "RRCReestablishmentRequest accepted (shortMAC-I ok)");
        // DRB resume by the first RRCReconfiguration (TS 38.331 5.3.5.3) with reestablishPDCP / reestablishRLC
        let a = pos(&r.net.log, "RRCReestablishmentComplete: RRCReconfiguration with reestablishPDCP/reestablishRLC for DRB [1]");
        let b = pos(&r.net.log, "RRCReconfigurationComplete after the re-establishment: 1 DRB(s) resumed");
        assert!(a < b);
        assert!(pos(&r.ue.log, "DRB1: PDCP and RLC re-established by RRCReconfiguration (reestablishPDCP)") < pos(&r.ue.log, "RRC re-establishment complete"));
        assert_eq!((setups(&r.net), regs(&r.ue)), (setups0, regs0), "no new RRC setup, no new registration");
        assert_ne!(r.net.k_gnb.unwrap(), k_before, "K_gNB* in use");
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert!(r.ue.send_ip(&echo(guest, dst, 128)).unwrap());
        let mut up = None;
        for _ in 0..400 {
            r.step();
            if let Some(p) = r.net.poll_n6() {
                up = Some(p);
                break;
            }
        }
        assert_eq!(up, Some(echo(guest, dst, 128)), "uplink through the resumed DRB");
        r.net.deliver_downlink(&echo(dst, guest, 129)).unwrap();
        let mut down = None;
        for _ in 0..400 {
            r.step();
            if let Some(p) = r.ue.recv_ip() {
                down = Some(p);
                break;
            }
        }
        assert_eq!(down, Some(echo(dst, guest, 129)), "downlink through the resumed DRB");
        // a second blockage: the context now runs on the new C-RNTI and K_gNB*, and re-establishes again
        for _ in 0..1600 * crate::ue_rach::SLOTS_PER_MS {
            r.slot += 1;
            r.net.tick(r.slot);
            r.ue.tick(r.slot).unwrap();
            while r.ue.poll_ul_item().is_some() {}
            while r.net.poll_dl_item().unwrap().is_some() {}
        }
        r.run_until(8000, |u| u.reestablishments == 2 && u.phase == ModemPhase::SessionActive);
        assert_eq!((setups(&r.net), regs(&r.ue)), (setups0, regs0), "still no new RRC setup or registration");
    }

    /// The same blockage with a cell reset in the middle (the gNB lost the UE context): the RRCReestablishmentRequest finds
    /// no context, the gNB answers RRCSetup (fallback) and the UE discards its AS context (TS 38.331 5.3.3.4) and registers
    /// anew; the session is active again.
    #[test]
    fn reestablishment_without_a_gnb_context_falls_back_to_rrc_setup() {
        let mut r = Rig::new(0x2468_1357);
        r.run_until(4000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        for i in 0..1600 * crate::ue_rach::SLOTS_PER_MS {
            r.slot += 1;
            if i == 100 {
                r.net.reset_radio();
            }
            r.net.tick(r.slot);
            r.ue.tick(r.slot).unwrap();
            while r.ue.poll_ul_item().is_some() {}
            while r.net.poll_dl_item().unwrap().is_some() {}
        }
        r.run_until(12000, |u| u.phase == ModemPhase::SessionActive);
        pos(&r.ue.log, "RRCSetup in answer to RRCReestablishmentRequest: AS context discarded");
        pos(&r.net.log, "RRCReestablishmentRequest without a matching UE context: RRCSetup fallback");
        assert_eq!(r.ue.reestablishments, 0);
        assert_eq!(r.ue.log.iter().filter(|l| l.contains("RRCSetupComplete with Registration Request")).count(), 2, "a new registration");
    }

    /// TS 38.331 5.3.7.5: an RRCReestablishment that fails the integrity check sends the UE to RRC_IDLE at once (not at
    /// T301 expiry); it recovers with a new RRC connection and registration. The SRB1 TB of the RRCReestablishment is
    /// corrupted on the air (one MAC-I octet flipped: the message still decodes as RRCReestablishment).
    #[test]
    fn reestablishment_integrity_failure_goes_to_idle_at_once() {
        let mut r = Rig::new(0x1357_9bdf);
        r.run_until(4000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        for _ in 0..1600 * crate::ue_rach::SLOTS_PER_MS {
            r.slot += 1;
            r.net.tick(r.slot);
            r.ue.tick(r.slot).unwrap();
            while r.ue.poll_ul_item().is_some() {}
            while r.net.poll_dl_item().unwrap().is_some() {}
        }
        assert_eq!(r.ue.rlf_count, 1);
        let mut tampered_at = None;
        for _ in 0..8000 {
            r.slot += 1;
            r.net.tick(r.slot);
            r.ue.tick(r.slot).unwrap();
            while let Some(it) = r.ue.poll_ul_item() {
                r.net.on_ul_item(&it).unwrap();
            }
            if tampered_at.is_none() && r.net.reest_pending {
                let tb = r.net.dl.iter_mut().find(|t| t.first().map(|h| h & 0x3f) == Some(crate::srb1_bearer::LCID_SRB1)).expect("RRCReestablishment TB");
                // last octet of the RLC SDU = last MAC-I octet of the PDCP PDU (8-bit L field, one RLC PDU)
                let l = usize::from(tb[1]);
                tb[1 + l] ^= 0x40;
                tampered_at = Some(r.slot);
            }
            while let Some(it) = r.net.poll_dl_item().unwrap() {
                r.ue.on_dl_item(&it).unwrap();
            }
            if r.ue.log.iter().any(|l| l.contains("RRCReestablishment integrity check failed")) {
                break;
            }
        }
        let t = tampered_at.expect("the gNB accepted the RRCReestablishmentRequest");
        pos(&r.ue.log, "RRCReestablishment integrity check failed: RRC_IDLE");
        assert!(r.slot - t < 100, "RRC_IDLE within {} slots of the corrupted message (T301 is 1000 ms)", r.slot - t);
        r.run_until(12000, |u| u.phase == ModemPhase::SessionActive);
        assert_eq!(r.ue.reestablishments, 0);
        assert_eq!(r.ue.log.iter().filter(|l| l.contains("RRCSetupComplete with Registration Request")).count(), 2, "a new registration");
    }

    /// UeModem (the firmware's stack) cell-searches, runs the random access
    /// procedure, attaches through RanCore exchanging only radio items, then
    /// carries an IPv6 packet both ways.
    #[test]
    fn ue_modem_rach_attaches_and_carries_ip_through_ran_core() {
        let mut r = Rig::new(0x1234_5678);
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        assert_sequence(&r.ue.log);
        assert_eq!(r.ue.log.iter().filter(|l| l.contains("PRACH preamble")).count(), 1, "{:?}", r.ue.log);
        assert!(r.net.log.iter().any(|l| l.contains("Msg3 received")), "{:?}", r.net.log);
        assert_eq!(r.net.ta_applied, Some(0));
        let (ue, net) = (&mut r.ue, &mut r.net);
        let guest: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        assert_eq!(net.ue_address(), Some(guest.into()));
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut pkt = vec![0x60, 0, 0, 0, 0, 8, 58, 64];
        pkt.extend_from_slice(&guest.octets());
        pkt.extend_from_slice(&dst.octets());
        pkt.extend_from_slice(&[128, 0, 0, 0, 0, 1, 0, 1]);
        assert!(ue.send_ip(&pkt).unwrap());
        r.settle();
        assert_eq!(r.net.poll_n6(), Some(pkt.clone()));
        let mut reply = vec![0x60, 0, 0, 0, 0, 8, 58, 64];
        reply.extend_from_slice(&dst.octets());
        reply.extend_from_slice(&guest.octets());
        reply.extend_from_slice(&[129, 0, 0, 0, 0, 1, 0, 1]);
        r.net.deliver_downlink(&reply).unwrap();
        r.settle();
        assert_eq!(r.ue.recv_ip(), Some(reply));
    }

    fn icmp6(src: core::net::Ipv6Addr, dst: core::net::Ipv6Addr, ty: u8, seq: u8) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0, 0, 8, 58, 64];
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        p.extend_from_slice(&[ty, 0, 0, 0, 0, 1, 0, seq]);
        p
    }

    /// docs/m2d.md 11.4: PDU session 1 (internet) comes up by itself; the UE then requests session 2 (DNN ims) and session
    /// 3 on another S-NSSAI (SST 1 / SD 00fa01). The gNB sets up one DRB per PDU Session Resource Setup Request (DRB n,
    /// LCID 3 + n, own TEIDs), the core gives each session its own /64, and packets of each session cross only its DRB.
    /// Releasing session 2 (UE-requested, TS 24.501 6.4.3) and establishing it again replaces its DRB.
    #[test]
    fn several_pdu_sessions_each_with_its_own_drb() {
        use crate::nas_ie::Snssai;
        use crate::ue_modem::SessionProfile;
        let mut r = Rig::new(0x2468_ace1);
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        let prof = |dnn: &str, snssai: Snssai| SessionProfile { dnn: dnn.into(), snssai, session_type: crate::nas_session::PduSessionType::Ipv6, ssc_mode: None, always_on: false, requested_nssai: vec![] };
        assert!(r.ue.request_session(2, &prof("ims", Snssai::new(1, None))).unwrap());
        r.run_until(400, |u| u.session_up(2));
        // the in-process AMF allows SST 1 by configuration (it does not take part in slice selection); a UE only requests a session
        // on an allowed S-NSSAI (TS 23.501 5.15.5.3, ue_mm::establish_pdu_session_on), so the second slice is recorded as allowed
        r.ue.ue.mm().allowed_nssai.push(Snssai::new(1, Some(0x00fa01)));
        assert!(r.ue.request_session(3, &prof("internet", Snssai::new(1, Some(0x00fa01)))).unwrap());
        r.run_until(400, |u| u.session_up(3));
        r.settle();
        assert!(!r.ue.request_session(2, &prof("ims", Snssai::new(1, None))).unwrap(), "PSI 2 is active: no second establishment");
        let ss = r.ue.sessions();
        assert_eq!(ss.iter().map(|s| (s.id, s.drb, s.dnn.clone().unwrap_or_default())).collect::<Vec<_>>(), vec![(1, true, "internet".into()), (2, true, "ims".into()), (3, true, "internet".into())]);
        for n in 1..=3 {
            assert!(r.net.log.iter().any(|l| l.contains(&format!("RRCReconfigurationComplete: DRB{n} up (PDU session {n})"))), "{:#?}", r.net.log);
            assert!(r.ue.log.iter().any(|l| l.contains(&format!("DRB{n} established by RRCReconfiguration (LCID {}, PDU session {n}", 3 + n))), "{:#?}", r.ue.log);
        }
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let addr = |psi: u8| -> core::net::Ipv6Addr { format!("2001:db8:1:{}::17", psi - 1).parse().unwrap() };
        for round in 0..5u8 {
            for psi in 1..=3u8 {
                assert!(r.ue.send_ip_on(psi, &icmp6(addr(psi), dst, 128, round)).unwrap());
            }
            r.settle();
            let mut up = Vec::new();
            while let Some(p) = r.net.poll_n6() {
                up.push(p);
            }
            assert_eq!(up, (1..=3).map(|psi| icmp6(addr(psi), dst, 128, round)).collect::<Vec<_>>(), "uplink round {round}");
            for psi in [3u8, 1, 2] {
                r.net.deliver_downlink(&icmp6(dst, addr(psi), 129, round)).unwrap();
            }
            r.settle();
            let mut down = Vec::new();
            while let Some(x) = r.ue.recv_ip_tagged() {
                down.push(x);
            }
            down.sort();
            assert_eq!(down, (1..=3).map(|psi| (psi, icmp6(dst, addr(psi), 129, round))).collect::<Vec<_>>(), "downlink round {round}");
        }
        assert!(!r.ue.send_ip_on(4, &icmp6(addr(1), dst, 128, 9)).unwrap(), "no PDU session 4");
        // UE-requested release of PSI 2: the in-process AMF sends the 5GSM Release Command inside an NGAP PDU Session
        // Resource Release Command (TS 38.413 8.2.2), the gNB frees DRB2 and answers with the Release Response
        assert!(r.ue.release_session(2).unwrap());
        r.run_until(400, |u| !u.session_up(2) && u.sessions().iter().any(|s| s.id == 2 && s.state == crate::nas_proc::sm::PduState::Inactive));
        r.settle();
        assert!(r.net.log.iter().any(|l| l.contains("PDU Session Resource Release Command for PSI [2]: releasing DRB [2]")), "{:#?}", r.net.log);
        assert!(r.net.log.iter().any(|l| l.contains("PDU Session Resource Release Response for PSI [2]")), "{:#?}", r.net.log);
        let mut ds = r.net.drb_sessions();
        ds.sort();
        assert_eq!(ds, vec![(1, 1), (3, 3)], "gNB DRBs after the release");
        assert!(!r.ue.send_ip_on(2, &icmp6(addr(2), dst, 128, 8)).unwrap(), "PDU session 2 released in the UE");
        // the same PSI again: a new DRB (lowest free id, 2) and a new UPF session
        assert!(r.ue.request_session(2, &prof("ims", Snssai::new(1, None))).unwrap());
        r.run_until(400, |u| u.session_up(2));
        r.settle();
        assert_eq!(r.net.log.iter().filter(|l| l.contains("RRCReconfigurationComplete: DRB2 up (PDU session 2)")).count(), 2, "{:#?}", r.net.log);
        assert!(r.ue.send_ip_on(2, &icmp6(addr(2), dst, 128, 7)).unwrap());
        r.settle();
        assert_eq!(r.net.poll_n6(), Some(icmp6(addr(2), dst, 128, 7)));
        assert!(r.ue.session_up(1) && r.ue.session_up(3));
    }

    /// RAR lost once: the RAR window (8 slots) expires, the UE retransmits
    /// the preamble with the power-ramping counter incremented, and the
    /// attach still completes.
    #[test]
    fn lost_rar_is_retransmitted_and_attach_completes() {
        let mut r = Rig::new(7);
        r.net.drop_rar = 1;
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        assert_sequence(&r.ue.log);
        let sent = r.ue.log.iter().filter(|l| l.contains("PRACH preamble")).count();
        assert_eq!(sent, 2, "{:?}", r.ue.log);
        assert!(r.ue.log.iter().any(|l| l.contains("RAR window expired")));
        assert!(r.ue.log.iter().any(|l| l.contains("attempt 2/3") && l.contains("+ 2 dB ramp")), "{:?}", r.ue.log);
        assert!(r.net.log.iter().any(|l| l.contains("dropped (fault injection)")));
    }

    /// Msg4 carries another UE's contention resolution identity: the UE
    /// discards TC-RNTI, retransmits Msg1 and completes with a new TC-RNTI.
    #[test]
    fn contention_resolution_mismatch_restarts_the_procedure() {
        let mut r = Rig::new(99);
        r.net.mismatch_contention = 1;
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        assert_sequence(&r.ue.log);
        assert!(r.ue.log.iter().any(|l| l.contains("contention resolution failed")), "{:?}", r.ue.log);
        assert_eq!(r.ue.log.iter().filter(|l| l.contains("PRACH preamble")).count(), 2);
        assert_eq!(r.ue.log.iter().filter(|l| l.contains("Msg3 sent")).count(), 2);
        assert!(r.net.log.iter().any(|l| l.contains("C-RNTI 0x4602")), "second attempt gets the next TC-RNTI: {:?}", r.net.log);
    }

    /// L23-012 / TS 38.321 V19.4.0 6.1.5, 5.1.4, 5.1.5: the live gNB puts a Backoff Indicator subPDU before the MAC RAR. The UE
    /// takes PREAMBLE_BACKOFF from it, and after a failed contention resolution waits a uniform 0..PREAMBLE_BACKOFF before
    /// the next preamble (BI 7 = 120 ms, Table 7.2-1). Without a BI the backoff is 0.
    #[test]
    fn live_rar_backoff_indicator_delays_the_retransmission() {
        let backoffs = |bi: Option<u8>| {
            let mut v = vec![];
            for seed in 1..=12u32 {
                let mut r = Rig::new(seed);
                r.net.set_rar_backoff(bi).unwrap();
                r.net.mismatch_contention = 1;
                r.run_until(4000, |u| u.phase == ModemPhase::SessionActive);
                assert_sequence(&r.ue.log);
                let w: Vec<u32> = r.ue.log.iter().filter_map(|l| l.strip_prefix("mac: backoff ")?.split(' ').next()?.parse().ok()).collect();
                assert_eq!(w.len(), 1, "one contention failure, one backoff: {:?}", r.ue.log);
                v.push(w[0]);
            }
            v
        };
        assert!(backoffs(None).iter().all(|w| *w == 0));
        let with = backoffs(Some(7));
        assert!(with.iter().all(|w| *w <= 120) && with.iter().any(|w| *w > 0), "{with:?}");
        // reserved indices are refused
        assert!(Rig::new(1).net.set_rar_backoff(Some(14)).is_err());
        // the live RAR TB: BI first, then the RAPID subPDU with its MAC RAR (Wireshark mac-nr decodes the BI)
        let mut r = Rig::new(3);
        r.net.set_rar_backoff(Some(7)).unwrap();
        let mut rar = None;
        for _ in 0..400 {
            r.slot += 1;
            r.net.tick(r.slot);
            r.ue.tick(r.slot).unwrap();
            while let Some(it) = r.ue.poll_ul_item() {
                r.net.on_ul_item(&it).unwrap();
            }
            while let Some(it) = r.net.poll_dl_item().unwrap() {
                if it.kind == ItemKind::DlRar && rar.is_none() {
                    rar = Some(it.payload.clone());
                }
                r.ue.on_dl_item(&it).unwrap();
            }
            if rar.is_some() {
                break;
            }
        }
        let tb = rar.expect("a live RAR");
        assert_eq!(tb[0], 0x80 | 7, "E=1, T=0, BI 7 first");
        let subs = crate::ra_proc::parse_rar_pdu(&tb, &|_| false).unwrap();
        // same encoder (`ra_proc::encode_rar_pdu`) as the tshark mac-nr case ra.rar.bi_two_rapids of tests/ra_oracle.rs
        assert!(matches!(subs[0], crate::ra_proc::RarSub::Bi(7)) && matches!(subs[1], crate::ra_proc::RarSub::Rapid { .. }), "{subs:?}");
    }

    fn dissect_all(trace: &[(bool, Vec<u8>)]) -> Vec<String> {
        use crate::rrc::oracle::{dissect, tshark_available};
        if !tshark_available() {
            eprintln!("SKIP: tshark/text2pcap not installed");
            return Vec::new();
        }
        trace
            .iter()
            .map(|(dl, b)| dissect(if *dl { "nr-rrc.dl.dcch" } else { "nr-rrc.ul.dcch" }, &[b.clone()]).unwrap_or_else(|e| panic!("{e}")).remove(0))
            .collect()
    }

    /// Snapshot regression (guest HTTPS / snapshot_net root cause): the gNB RRC
    /// entity (state, AS security, radio configuration, capabilities) used to be
    /// `snap(skip)`, so a snapshot taken between RRCSetupComplete and the DRB
    /// reconfiguration restored a gNB whose RRC was Idle and the attach failed
    /// with "RRCReconfiguration outside RRC_CONNECTED". Save the network mid-attach
    /// (RRC connected, DRB not yet signalled), restore it into a fresh object, and
    /// the attach must finish and the restored state must equal the saved one.
    #[cfg(feature = "snap")]
    #[test]
    fn gnb_rrc_context_survives_snapshot_mid_attach() {
        use crate::rrc_proc::types::RrcState;
        use sw_core::snap::{Reader, Snap, Writer};
        let mut r = Rig::new(0x1357_9bdf);
        let mut slots = 0;
        while r.net.rrc.state != RrcState::Connected {
            assert!(slots < 2000, "gNB RRC never connected: {:#?}", r.net.log);
            r.step();
            slots += 1;
        }
        assert!(r.ue.phase != ModemPhase::SessionActive, "snapshot must be mid-attach");
        let mut w = Writer::new();
        Snap::save(&r.net, &mut w);
        let bytes = w.into_vec();
        let mut rd = Reader::new(&bytes, 1);
        let restored = <RanCore as Snap>::load(&mut rd).unwrap();
        rd.finish().unwrap();
        assert_eq!(restored.rrc.state, RrcState::Connected, "restored gNB RRC context");
        assert_eq!(restored.rrc.c_rnti, r.net.rrc.c_rnti);
        let mut w2 = Writer::new();
        Snap::save(&restored, &mut w2);
        assert!(w2.as_slice() == bytes.as_slice(), "restored state re-saves identically");
        r.net = restored;
        r.run_until(3000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        assert!(r.net.log.iter().any(|l| l.contains("RRCReconfigurationComplete: DRB1 up")), "{:#?}", r.net.log);
        assert!(!r.net.log.iter().any(|l| l.contains("outside RRC_CONNECTED")), "{:#?}", r.net.log);
    }

    /// WP-08: the DRB exists only because RRCReconfiguration (radioBearerConfig +
    /// CellGroupConfig RLC bearer + dedicated NAS) created it on both ends:
    /// attach -> RRCReconfiguration with DRB -> RRCReconfigurationComplete ->
    /// NGAP response -> data. Every RRC PDU of the sequence passes tshark.
    #[test]
    fn drb_is_created_by_rrc_reconfiguration_and_not_out_of_band() {
        let mut r = Rig::new(0x2468_ace1);
        r.net.rrc.trace = Some(Vec::new());
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        // UE side: bearer changes come from the RRC entity, in this order
        let (srb, drb, nas) = (pos(&r.ue.log, "SRB2 added"), pos(&r.ue.log, "DRB1 established by RRCReconfiguration"), pos(&r.ue.log, "PDU session active"));
        assert!(srb < drb && drb < nas, "{:#?}", r.ue.log);
        assert!(r.ue.log.iter().any(|l| l.contains("LCID 4") && l.contains("PDU session 1") && l.contains("PDCP SN 18 bit")), "{:#?}", r.ue.log);
        // gNB side: Reconfiguration sent, Complete received, only then the DRB entity and the NGAP response
        let (sent, done, up) = (pos(&r.net.log, "RRCReconfiguration with DRB1 sent"), pos(&r.net.log, "RRCReconfigurationComplete (DRBs added [1])"), pos(&r.net.log, "RRCReconfigurationComplete: DRB1 up"));
        assert!(sent < done && done < up, "{:#?}", r.net.log);
        assert!(!r.net.log.iter().any(|l| l.contains("gNB: DRB1 up (UL TEID")), "no out-of-band DRB creation");
        assert_eq!(r.ue.rrc.state(), crate::rrc_proc::types::RrcState::Connected);
        assert!(r.ue.rrc.config.srb2_and_drb());
        assert_eq!(r.net.rrc.config(), &r.ue.rrc.config, "both ends hold the same configuration");
        // UE capability transfer after AS security (5.6.1)
        assert_eq!(r.net.rrc.capabilities.len(), 1);
        assert_eq!(r.net.rrc.capabilities[0].bands_nr, vec![48]);
        assert!(r.net.log.iter().any(|l| l.contains("UE capability information: 1 NR container(s)")), "{:#?}", r.net.log);
        assert!(pos(&r.net.log, "AS security active") < pos(&r.net.log, "RRCReconfiguration with DRB1 sent"));
        // user data flows over the signalled DRB
        let guest: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut pkt = vec![0x60, 0, 0, 0, 0, 8, 58, 64];
        pkt.extend_from_slice(&guest.octets());
        pkt.extend_from_slice(&dst.octets());
        pkt.extend_from_slice(&[128, 0, 0, 0, 0, 1, 0, 1]);
        assert!(r.ue.send_ip(&pkt).unwrap());
        r.settle();
        assert_eq!(r.net.poll_n6(), Some(pkt));
        // independent dissection of every message of the sequence
        let trace = r.net.rrc.trace.take().unwrap();
        assert!(trace.len() >= 4, "enquiry, information, reconfiguration, complete: {}", trace.len());
        let texts = dissect_all(&trace);
        for needle in ["ueCapabilityEnquiry", "UE-NR-Capability", "rrcReconfiguration", "drb-Identity: 1", "logicalChannelIdentity: 4", "srb-Identity: 2", "pdu-Session: 1", "rrcReconfigurationComplete", "DedicatedNAS-Message"] {
            assert!(texts.is_empty() || texts.iter().any(|t| t.contains(needle)), "no PDU shows {needle:?}");
        }
    }

    /// RRC_INACTIVE over the air (TS 38.331 V19.4.0 5.3.8.3 suspendConfig, 5.3.13 resume; TS 23.502 4.8.1.1 / 4.8.2.2): the gNB
    /// suspends the connected UE, the UE resumes for uplink data, the DRB carries the packet again. Independent oracle: Wireshark's
    /// nr-rrc dissector on the DL-DCCH / UL-DCCH PDUs of the sequence (RRCRelease with suspendConfig and its I-RNTIs and NCC,
    /// RRCResume with reestablishPDCP / reestablishRLC for DRB1, RRCResumeComplete); negative control: the RRCRelease carries no
    /// reestablishPDCP and the RRCResume no suspendConfig.
    #[test]
    fn rrc_inactive_suspend_and_resume_over_the_air() {
        let mut r = Rig::new(0x2468_ace1);
        r.run_until(3000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        r.net.rrc.trace = Some(Vec::new());
        r.net.suspend_ue().unwrap();
        r.run_until(400, |u| u.phase == ModemPhase::Inactive);
        r.settle();
        assert_eq!(r.ue.rrc.state(), crate::rrc_proc::types::RrcState::Inactive);
        assert!(r.net.suspend_ue().is_err(), "already suspended");
        let guest: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut pkt = vec![0x60, 0, 0, 0, 0, 8, 58, 64];
        pkt.extend_from_slice(&guest.octets());
        pkt.extend_from_slice(&dst.octets());
        pkt.extend_from_slice(&[128, 0, 0, 0, 0, 1, 0, 1]);
        assert!(r.ue.send_ip(&pkt).unwrap());
        r.run_until(3000, |u| u.resumes == 1);
        r.settle();
        assert_eq!(r.ue.phase, ModemPhase::SessionActive);
        assert_eq!(r.ue.rrc.state(), crate::rrc_proc::types::RrcState::Connected);
        assert_eq!(r.net.poll_n6(), Some(pkt), "{:#?}\n{:#?}", r.ue.log, r.net.log);
        let trace = r.net.rrc.trace.take().unwrap();
        let texts = dissect_all(&trace);
        if texts.is_empty() {
            return; // tshark not installed (SKIP printed)
        }
        let rel = texts.iter().find(|t| t.contains("rrcRelease")).unwrap_or_else(|| panic!("no RRCRelease: {texts:#?}"));
        for n in ["suspendConfig", "fullI-RNTI: 5357000001", "shortI-RNTI", "ran-PagingCycle: rf128", "nextHopChainingCount: 0"] {
            assert!(rel.contains(n), "RRCRelease lacks {n:?}:\n{rel}");
        }
        assert!(!rel.contains("reestablishPDCP"), "negative control: {rel}");
        let res = texts.iter().find(|t| t.contains("rrcResume") && !t.contains("rrcResumeComplete")).unwrap_or_else(|| panic!("no RRCResume: {texts:#?}"));
        for n in ["drb-Identity: 1", "reestablishPDCP: true", "logicalChannelIdentity: 4", "reestablishRLC: true"] {
            assert!(res.contains(n), "RRCResume lacks {n:?}:\n{res}");
        }
        assert!(!res.contains("suspendConfig"), "negative control: {res}");
        assert!(texts.iter().any(|t| t.contains("rrcResumeComplete")), "{texts:#?}");
    }

    /// RRCRelease through the whole stack: the UE acts 60 ms later, drops the
    /// DRB and enters RRC_IDLE with T302 running for the waitTime.
    #[test]
    fn rrc_release_takes_the_ue_to_idle_and_drops_the_drb() {
        use crate::rrc_proc::types::{RrcState, TimerId};
        let mut r = Rig::new(0x1357_9bdf);
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        r.net.release_ue(&ReleaseRequest::Idle { wait_time_s: Some(2) }).unwrap();
        for _ in 0..400 {
            r.step();
        }
        assert_eq!(r.ue.rrc.state(), RrcState::Idle);
        assert_eq!(r.ue.phase, ModemPhase::Released);
        assert!(!r.ue.send_ip(&[0x60; 40]).unwrap(), "no DRB after release");
        assert!(r.ue.rrc.timers().is_running(TimerId::T302));
        assert!(r.ue.rrc.connection_request(0).is_err(), "access barred while T302 runs");
        assert_eq!(r.net.rrc.state, RrcState::Idle);
        assert!(r.ue.log.iter().any(|l| l.contains("RRC_IDLE: all radio bearers released")), "{:#?}", r.ue.log);
    }

    fn release_command(r: &RanCore, ids_pair: bool) -> Vec<u8> {
        use crate::ngap::msg::{cause_nas, nas_cause, ue_context_release_command};
        let ran = ids_pair.then_some(r.ran_ue);
        crate::ngap::pdu::encode(&ue_context_release_command(crate::amf::amf_ue_id(r.ran_ue), ran, cause_nas(nas_cause::NORMAL_RELEASE))).unwrap()
    }

    /// AMF-initiated UE Context Release Command (TS 38.413 8.3.3) for the connected UE, with the CHOICE UE NGAP IDs = the AMF UE
    /// NGAP ID alone (9.2.2.5): the gNB releases the RRC connection first and answers.
    #[test]
    fn amf_initiated_release_command_with_the_amf_ue_ngap_id_alone_releases_the_connected_ue() {
        let mut r = Rig::new(0x2468_ace0);
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        let cmd = release_command(&r.net, false);
        r.net.on_ngap_from_amf(&cmd).unwrap();
        assert!(r.net.log.iter().any(|l| l.contains("AMF-initiated UE Context Release Command: RRCRelease sent to the connected UE (PDU sessions [1])")), "{:#?}", r.net.log);
        for _ in 0..400 {
            r.step();
        }
        assert_eq!(r.ue.phase, ModemPhase::Released);
        assert!(r.net.drb_sessions().is_empty());
    }

    /// PATH SWITCH REQUEST FAILURE (TS 38.413 V19.4.0 8.4.4.3) listing PDU session 1 with its Path Switch Request Unsuccessful
    /// Transfer: the gNB regards the session as released, releases its DRB by RRCReconfiguration (the UE drops the bearer) and
    /// sends nothing back over NG; the cause of the transfer is read.
    #[test]
    fn path_switch_request_failure_releases_the_listed_pdu_sessions() {
        use crate::ngap::msg::{cause_radio, path_switch_request_failure, radio, tr_cause};
        let mut r = Rig::new(0x5eed_8443);
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        assert_eq!(r.net.drb_sessions().len(), 1);
        let fail = path_switch_request_failure(crate::amf::amf_ue_id(r.net.ran_ue), r.net.ran_ue, &[(1, tr_cause(cause_radio(radio::UNKNOWN_PDU_SESSION_ID)))]);
        let b = crate::ngap::pdu::encode(&fail).unwrap();
        let Ok(crate::ngap::pdu::Decoded::Msg(m, _)) = crate::ngap::pdu::decode(&b) else { panic!() };
        let parsed = crate::ngap::msg::parse_path_switch_request_failure(&m);
        assert_eq!(parsed.len(), 1);
        assert_eq!((parsed[0].0, parsed[0].1.is_some()), (1, true), "PSI and the decoded cause");
        r.net.on_ngap_from_amf(&b).unwrap();
        assert!(r.net.log.iter().any(|l| l.contains("PATH SWITCH REQUEST FAILURE from the AMF: PDU sessions released [PSI 1:") && l.contains("DRB [1] released")), "{:#?}", r.net.log);
        assert!(r.net.drb_sessions().is_empty());
        for _ in 0..400 {
            r.step();
        }
        assert_eq!(r.ue.drb_count(), 0, "{:#?}", r.ue.log);
        assert!(r.ue.log.iter().any(|l| l == "rrc: DRB1 released"), "{:#?}", r.ue.log);
        // a failure for an unknown session releases nothing
        let none = crate::ngap::pdu::encode(&path_switch_request_failure(crate::amf::amf_ue_id(r.net.ran_ue), r.net.ran_ue, &[(9, tr_cause(cause_radio(radio::UNKNOWN_PDU_SESSION_ID)))])).unwrap();
        r.net.on_ngap_from_amf(&none).unwrap();
        assert!(r.net.log.iter().any(|l| l.contains("PDU sessions released [PSI 9:") && l.contains("DRB [] released")), "{:#?}", r.net.log);
    }

    /// TS 33.501 V19.7.0 6.7.3.0: a UE whose 5G security capability lacks 128-NEA2 / NIA2 (EA0, EA1, EA3 / IA0, IA1, IA3) gets
    /// the next algorithms of the gNB's priority lists, NEA3 / NIA3; the UE checks the SecurityModeCommand with NIA3, the SRB and
    /// the DRB run ZUC both ways and an IPv6 packet round trip crosses the DRB. A default UE (all algorithms) gets NEA2 / NIA2.
    #[test]
    fn as_algorithms_follow_the_ue_security_capability() {
        assert_eq!(select_as_algorithm(&AS_CIPHERING_PRIORITY, 0xe000), Some(2));
        assert_eq!(select_as_algorithm(&AS_CIPHERING_PRIORITY, 0xa000), Some(3));
        assert_eq!(select_as_algorithm(&AS_CIPHERING_PRIORITY, 0x8000), Some(1));
        assert_eq!(select_as_algorithm(&AS_CIPHERING_PRIORITY, 0), Some(0), "NEA0 is always supported");
        assert_eq!(select_as_algorithm(&AS_INTEGRITY_PRIORITY, 0), None, "NIA0 is not in the integrity list");
        let k = [0x46; 16];
        let sub = Subscriber { supi: "001010000000001".into(), k, opc: derive_opc(&k, &[0xcd; 16]) };
        let id = InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0; 4], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
        let net = RanCore::with_phy(sub.clone(), &id, 0, Box::new(SimPhy::new().unwrap())).unwrap();
        let usim = || Usim::new(sub.clone(), 0, &serving_network_name("001", "01"));
        let mut ue = UeModem::new(id.clone(), usim(), net.ul_tb_bytes(), crate::nas_session::PduSessionType::Ipv6);
        let mut cfg = crate::nas_proc::ue_mm::UeConfig::new(id);
        // TS 24.501 9.11.3.54 octet 3/4: bit 8 = 5G-EA0 / 5G-IA0 ... bit 5 = 128-5G-EA3 / IA3; EA2 / IA2 (bit 6) cleared
        cfg.sec_caps = [0xd0, 0xd0];
        ue.ue = crate::ue_nas::UeNas::with_config(cfg, usim());
        ue.set_entropy(xorshift(0x2e3a_0003));
        ue.start().unwrap();
        let mut r = Rig { ue, net, slot: 0 };
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        assert!(r.net.log.iter().any(|l| l.contains("SecurityModeCommand sent (NEA3 / NIA3)")), "{:#?}", r.net.log);
        assert!(r.ue.log.iter().any(|l| l == "rrc: AS security active (NIA3/NEA3)"), "{:#?}", r.ue.log);
        let guest: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let ping = icmp6(guest, dst, 128, 1);
        assert!(r.ue.send_ip(&ping).unwrap());
        r.settle();
        assert_eq!(r.net.poll_n6(), Some(ping));
        let pong = icmp6(dst, guest, 129, 1);
        r.net.deliver_downlink(&pong).unwrap();
        r.settle();
        assert_eq!(r.ue.recv_ip(), Some(pong));
        // the default UE (EA0-3 / IA0-3) gets the top of the lists
        let mut d = Rig::new(0x2e3a_0004);
        d.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        assert!(d.net.log.iter().any(|l| l.contains("SecurityModeCommand sent (NEA2 / NIA2)")), "{:#?}", d.net.log);
    }

    /// TS 38.304 V19.3.0 7.1: the UE in RRC_IDLE monitors one paging occasion per DRX cycle. A PCCH Paging with its 5G-S-TMSI
    /// outside its paging frame is not monitored; the same message in its paging frame (lab SIB1: defaultPagingCycle rf64,
    /// oneT, so PF = UE_ID mod 64 with UE_ID = 5G-S-TMSI mod 1024) is answered.
    #[test]
    fn ue_monitors_only_its_paging_frame() {
        use crate::idle::gnb::{encode_pcch, PageTarget, P_RNTI};
        let mut r = Rig::new(0x0907_0001);
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        r.net.release_ue(&ReleaseRequest::Idle { wait_time_s: None }).unwrap();
        for _ in 0..400 {
            r.step();
        }
        assert_eq!(r.ue.phase, ModemPhase::Released);
        let g = r.ue.ue.mm_ref().guti.expect("5G-GUTI");
        let s_tmsi = (u64::from(g.amf_set & 0x3ff) << 38) | (u64::from(g.amf_pointer & 0x3f) << 32) | u64::from(g.tmsi);
        let pf = crate::idle::paging::ue_id(s_tmsi) % 64;
        let pcch = encode_pcch(&[(PageTarget::STmsi(s_tmsi), false)]).unwrap();
        let item = |frame: u32| RadioItem::new(ItemKind::DlBcchDlSch, pcch.clone()).with_rnti(P_RNTI).with_slot((1024 * 4 + frame) * SLOTS_PER_FRAME);
        let answered = r.ue.pagings_answered;
        r.ue.on_dl_item(&item((pf + 1) % 64)).unwrap();
        assert_eq!((r.ue.pcch_outside_po, r.ue.pagings_answered), (1, answered), "not its paging frame: not monitored");
        r.ue.on_dl_item(&item(pf)).unwrap();
        assert_eq!((r.ue.pcch_outside_po, r.ue.pagings_answered), (1, answered + 1), "its paging frame: answered");
    }

    /// TS 38.413 V19.4.0 8.3.1.3: an Initial Context Setup whose UE Security Capabilities have no integrity algorithm of this
    /// gNB's list is answered with INITIAL CONTEXT SETUP FAILURE (cause encryption-and-or-integrity-protection-algorithms-not-
    /// supported, checked by tshark), no SecurityModeCommand is sent and no UE context exists.
    #[test]
    fn initial_context_setup_without_a_common_integrity_algorithm_fails() {
        use crate::ngap_context::{encode_initial_context_setup_request, InitialContextSetupRequest, UeSecurityCapabilities};
        use crate::ngap_setup::Guami;
        let mut r = Rig::new(0x1c5f_0001);
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        let ics = InitialContextSetupRequest {
            amf_ue_ngap_id: crate::amf::amf_ue_id(r.net.ran_ue),
            ran_ue_ngap_id: r.net.ran_ue,
            guami: Guami { plmn: [0x00, 0xf1, 0x10], amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 },
            allowed_nssai: vec![crate::ngap_setup::Snssai { sst: 1, sd: None }],
            security_capabilities: UeSecurityCapabilities { nr_encryption: 0xe000, nr_integrity: 0, eutra_encryption: 0, eutra_integrity: 0 },
            security_key: [7; 32],
            nas_pdu: None,
        };
        let smcs = r.net.log.iter().filter(|l| l.contains("SecurityModeCommand sent")).count();
        r.net.on_ngap_from_amf(&encode_initial_context_setup_request(&ics).unwrap()).unwrap();
        assert!(r.net.log.iter().any(|l| l.contains(ICS_ALGORITHM_FAILURE_LOG)), "{:#?}", r.net.log);
        assert_eq!(r.net.log.iter().filter(|l| l.contains("SecurityModeCommand sent")).count(), smcs, "no new SecurityModeCommand");
        let fail = crate::ngap::pdu::encode(&crate::ngap::msg::initial_context_setup_failure(ics.amf_ue_ngap_id, ics.ran_ue_ngap_id, crate::ngap::msg::cause_radio(crate::ngap::msg::radio::ENCRYPTION_AND_OR_INTEGRITY_PROTECTION_ALGORITHMS_NOT_SUPPORTED))).unwrap();
        if std::process::Command::new("tshark").arg("-v").output().is_ok() {
            crate::ngap::oracle::check("ics_failure_algorithms", &fail, &[("ngap.procedureCode", "14"), ("ngap.radioNetwork", "30")]);
        }
    }

    /// TS 38.413 V19.4.0 8.2.1.2: a PDU session whose Security Indication requires UP integrity protection is refused (this gNB
    /// has none) with up-integrity-protection-not-possible; no DRB is added, the active session stays. The same request with
    /// integrity not-needed is accepted (round trip of the Security Indication through the hand-written codec first).
    #[test]
    fn pdu_session_requiring_up_integrity_is_refused() {
        use crate::ngap_pdu_session::{decode_pdu_session_resource_setup_request, encode_pdu_session_resource_setup_request, GtpTunnel, PduSessionResourceSetupRequest, SessionType};
        use crate::ngap_setup::Snssai;
        let mut r = Rig::new(0x0717_e9a1);
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        let req = |security| PduSessionResourceSetupRequest {
            amf_ue_ngap_id: crate::amf::amf_ue_id(r.net.ran_ue),
            ran_ue_ngap_id: r.net.ran_ue,
            pdu_session_id: 2,
            snssai: Snssai { sst: 1, sd: None },
            ul_tunnel: GtpTunnel { address: [198, 51, 100, 31], teid: 0x2002 },
            additional_ul_tunnels: vec![],
            session_type: SessionType::Ipv4,
            nas_pdu: None,
            qfi: 1,
            five_qi: 9,
            security,
        };
        for s in [Some((0, 0)), Some((1, 2)), Some((2, 0))] {
            let b = encode_pdu_session_resource_setup_request(&req(s)).unwrap();
            assert_eq!(decode_pdu_session_resource_setup_request(&b).unwrap().security, s);
        }
        let b = encode_pdu_session_resource_setup_request(&req(Some((0, 0)))).unwrap();
        // independent oracle: Wireshark's NGAP dissector reads the Security Indication (required, required) with the
        // Maximum Integrity Protected Data Rate UL maximum-UE-rate (1); the not-needed variant has no rate
        if std::process::Command::new("tshark").arg("-v").output().is_ok() {
            crate::ngap::oracle::check("setup_required_integrity", &b, &[("ngap.integrityProtectionIndication", "0"), ("ngap.confidentialityProtectionIndication", "0"), ("ngap.maximumIntegrityProtectedDataRate_UL", "1")]);
            crate::ngap::oracle::check("setup_not_needed_integrity", &encode_pdu_session_resource_setup_request(&req(Some((2, 0)))).unwrap(), &[("ngap.integrityProtectionIndication", "2"), ("ngap.confidentialityProtectionIndication", "0")]);
        }
        r.net.on_ngap_from_amf(&b).unwrap();
        assert!(r.net.log.iter().any(|l| l.contains(UP_INTEGRITY_REJECT_LOG) && l.contains("PSI 2")), "{:#?}", r.net.log);
        assert_eq!(r.net.drb_sessions().len(), 1, "no DRB for the refused session");
        assert!(r.net.pending_sessions.is_empty());
    }

    /// A late Command for an association that a new Initial Context Setup replaced while the gNB's own release request was
    /// pending (c70ad3d) is not taken for an AMF-initiated release of the new UE: the connected UE keeps its connection.
    #[test]
    fn late_release_command_for_a_replaced_association_does_not_release_the_new_ue() {
        let mut r = Rig::new(0x1122_3344);
        r.run_until(2000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        // the release this gNB requested for the old association, then the new association's Initial Context Setup
        r.net.ng_release = Some(vec![1]);
        r.net.new_ue_association();
        let cmd = release_command(&r.net, true);
        r.net.on_ngap_from_amf(&cmd).unwrap();
        assert!(r.net.log.iter().any(|l| l.contains("late UE Context Release Command for the replaced UE association: not answered")), "{:#?}", r.net.log);
        for _ in 0..400 {
            r.step();
        }
        assert_eq!(r.ue.phase, ModemPhase::SessionActive, "the new UE stays connected");
        assert_eq!(r.net.drb_sessions().len(), 1);
        // a later AMF-initiated Command is answered again
        r.net.on_ngap_from_amf(&cmd).unwrap();
        assert!(r.net.log.iter().any(|l| l.contains("AMF-initiated UE Context Release Command: RRCRelease sent")), "{:#?}", r.net.log);
    }

    /// T300 (TS 38.331 5.3.3.7) bounds the whole connection establishment: with
    /// every RAR lost and a short T300 the UE aborts random access on expiry.
    /// (20 ms is below the smallest SIB1 value, ms100: the lab's four failed
    /// random access procedures take only about 50 ms, so a legal T300 could
    /// not fire first.)
    #[test]
    fn t300_expiry_aborts_random_access() {
        use crate::rrc_proc::types::UeTimerConfig;
        let mut r = Rig::new(77);
        r.net.drop_rar = u32::MAX;
        r.ue.rrc.set_timer_config(UeTimerConfig { t300: 20, ..UeTimerConfig::lab() });
        r.run_until(2000, |u| u.phase == ModemPhase::RachFailed);
        assert!(r.ue.log.iter().any(|l| l.contains("T300 expired")), "{:#?}", r.ue.log);
        let slots = r.slot;
        // 20 ms of T300 = 40 slots from the first preamble: well before the 4 procedures end
        assert!((40..90).contains(&slots), "expired after {slots} slots");
        assert_eq!(r.ue.rrc.vars.conn_est_fail_report.as_ref().map(|x| x.number_of_conn_fail), Some(1));
    }

    /// Every RAR lost: preambleTransMax (3) transmissions, random access
    /// problem, procedure restarts up to the limit, then RachFailed.
    #[test]
    fn persistent_rar_loss_ends_in_rach_failed() {
        let mut r = Rig::new(5);
        r.net.drop_rar = u32::MAX;
        r.run_until(5000, |u| u.phase == ModemPhase::RachFailed);
        assert_eq!(r.ue.log.iter().filter(|l| l.contains("PRACH preamble")).count(), 3 * crate::ue_modem::MAX_RACH_PROCEDURES as usize);
        assert!(r.ue.log.iter().any(|l| l.contains("random access problem after 3")));
    }

    // ------------------------------------------------- intra-gNB handover (TS 38.331 V19.4.0 5.3.5.5.2, live UeModem path)

    fn session_rig(seed: u32, phy: Option<Box<dyn RadioPhy>>) -> (Rig, core::net::Ipv6Addr) {
        let mut r = match phy {
            Some(p) => Rig::with_phy(seed, p),
            None => Rig::new(seed),
        };
        r.run_until(4000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        let guest = match r.net.ue_address() {
            Some(core::net::IpAddr::V6(a)) => a,
            a => panic!("UE address {a:?}"),
        };
        (r, guest)
    }

    /// How a connected-mode test reaches RRC_CONNECTED with an active DRB (5G session 12, retrospective of session 11: the live
    /// NTN path connected through the re-establishment fallback and a modem state the connected UE needed was gone). Connected-
    /// mode features are tested from every path with [`connected_via`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ConnPath {
        /// RRCSetup + registration + PDU session (the attach).
        Setup,
        /// Radio link failure, then RRC re-establishment on the gNB that kept the context (TS 38.331 V19.4.0 5.3.7).
        Reestablishment,
        /// Radio link failure with a cell reset: the RRCReestablishmentRequest finds no context, RRCSetup fallback (5.3.3.4).
        ReestablishmentFallback,
        /// RRC_INACTIVE (RRCRelease with suspendConfig), then RRCResume for uplink data (5.3.13).
        Resume,
        /// RRC_INACTIVE, cell reset, RRCResumeRequest answered with RRCSetup (fallback, 5.3.13.7 -> 5.3.3.4).
        ResumeFallback,
    }

    const ALL_PATHS: [ConnPath; 5] = [ConnPath::Setup, ConnPath::Reestablishment, ConnPath::ReestablishmentFallback, ConnPath::Resume, ConnPath::ResumeFallback];

    /// The UE hears nothing and the gNB receives nothing for `slots` (radio-link blockage); with `reset_at` the cell resets its
    /// radio side (UE contexts lost) at that slot of the blockage.
    fn blackout(r: &mut Rig, slots: u32, reset_at: Option<u32>) {
        for i in 0..slots {
            r.slot += 1;
            if Some(i) == reset_at {
                r.net.reset_radio();
            }
            r.net.tick(r.slot);
            r.ue.tick(r.slot).unwrap();
            while r.ue.poll_ul_item().is_some() {}
            while r.net.poll_dl_item().unwrap().is_some() {}
        }
    }

    /// A rig whose UE is RRC_CONNECTED with an active PDU session and a DRB after connection path `path`; returns the UE's
    /// address (a fallback path may end with another PDU session).
    fn connected_via(path: ConnPath, seed: u32, phy: Option<Box<dyn RadioPhy>>) -> (Rig, core::net::Ipv6Addr) {
        let (mut r, guest) = session_rig(seed, phy);
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let blockage = 1600 * crate::ue_rach::SLOTS_PER_MS;
        match path {
            ConnPath::Setup => {}
            ConnPath::Reestablishment => {
                blackout(&mut r, blockage, None);
                r.run_until(8000, |u| u.reestablishments == 1 && u.phase == ModemPhase::SessionActive);
                pos(&r.ue.log, "RRC re-establishment complete");
            }
            ConnPath::ReestablishmentFallback => {
                blackout(&mut r, blockage, Some(100));
                r.run_until(12000, |u| u.phase == ModemPhase::SessionActive);
                pos(&r.ue.log, "RRCSetup in answer to RRCReestablishmentRequest: AS context discarded");
            }
            ConnPath::Resume | ConnPath::ResumeFallback => {
                r.net.suspend_ue().unwrap();
                r.run_until(400, |u| u.phase == ModemPhase::Inactive);
                r.settle();
                if path == ConnPath::ResumeFallback {
                    r.net.reset_radio();
                }
                assert!(r.ue.send_ip(&icmp6(guest, dst, 128, 200)).unwrap());
                r.run_until(12000, |u| u.phase == ModemPhase::SessionActive && u.rrc.state() == crate::rrc_proc::types::RrcState::Connected && u.drb_count() > 0);
                if path == ConnPath::Resume {
                    assert_eq!(r.ue.resumes, 1);
                } else {
                    pos(&r.ue.log, crate::ue_modem::RESUME_FALLBACK_LOG);
                }
            }
        }
        r.settle();
        while r.net.poll_n6().is_some() {}
        while r.ue.recv_ip().is_some() {}
        assert!(!r.net.drb_sessions().is_empty(), "{path:?}: no DRB at the gNB: {:#?}", r.net.log);
        let guest = match r.net.ue_address() {
            Some(core::net::IpAddr::V6(a)) => a,
            a => panic!("{path:?}: UE address {a:?}"),
        };
        (r, guest)
    }

    /// The helper itself: every path ends RRC_CONNECTED with a working PDU session (N6 round trip).
    #[test]
    fn every_connection_path_reaches_rrc_connected_with_a_drb() {
        for (i, p) in ALL_PATHS.into_iter().enumerate() {
            let (mut r, guest) = connected_via(p, 0x5e12_0100 + i as u32, None);
            n6_round_trip(&mut r, guest, 40 + i as u8);
        }
    }

    /// The intra-gNB handover (CFRA) from every connection path, then an N6 round trip on the target keys.
    #[test]
    fn intra_gnb_handover_from_every_connection_path() {
        for (i, p) in ALL_PATHS.into_iter().enumerate() {
            let (mut r, guest) = connected_via(p, 0x5e12_0200 + i as u32, None);
            r.net.start_handover(1, true, 1000).unwrap_or_else(|e| panic!("{p:?}: {e:?}"));
            r.run_until(1000, |u| u.handovers_completed == 1);
            r.settle();
            assert_eq!(r.net.handovers, 1, "{p:?}");
            n6_round_trip(&mut r, guest, 60 + i as u8);
        }
    }

    /// IPv6 echo both ways through the PDU session (N6 round trip).
    fn n6_round_trip(r: &mut Rig, guest: core::net::Ipv6Addr, seq: u8) {
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert!(r.ue.send_ip(&icmp6(guest, dst, 128, seq)).unwrap());
        let mut up = None;
        for _ in 0..400 {
            r.step();
            if let Some(p) = r.net.poll_n6() {
                up = Some(p);
                break;
            }
        }
        assert_eq!(up, Some(icmp6(guest, dst, 128, seq)), "uplink on N6: {:#?}", r.net.log);
        r.net.deliver_downlink(&icmp6(dst, guest, 129, seq)).unwrap();
        let mut down = None;
        for _ in 0..400 {
            r.step();
            if let Some(p) = r.ue.recv_ip() {
                down = Some(p);
                break;
            }
        }
        assert_eq!(down, Some(icmp6(dst, guest, 129, seq)), "downlink to the UE: {:#?}", r.ue.log);
    }

    /// One slot like `Rig::step`, keeping every downlink item (and every uplink item in `ul`) for the caller.
    fn step_keep(r: &mut Rig, seen: &mut Vec<RadioItem>) {
        step_keep_ul(r, seen, &mut Vec::new());
    }

    fn step_keep_ul(r: &mut Rig, seen: &mut Vec<RadioItem>, ul: &mut Vec<RadioItem>) {
        r.slot += 1;
        r.net.tick(r.slot);
        r.ue.tick(r.slot).unwrap();
        while let Some(it) = r.ue.poll_ul_item() {
            r.net.on_ul_item(&it).unwrap();
            ul.push(it);
        }
        while let Some(it) = r.net.poll_dl_item().unwrap() {
            r.ue.on_dl_item(&it).unwrap();
            seen.push(it);
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// The first live handover: the gNB sends RRCReconfiguration with reconfigurationWithSync (target PCI 1, newUE-Identity, t304
    /// ms1000, CFRA preamble 63 on SSB 0, masterKeyUpdate NCC 0); the UE (UeModem, the firmware's stack) applies K_gNB*, sends
    /// the dedicated preamble, the RAR with that RAPID completes the contention-free random access (TS 38.321 V19.4.0 5.1.4, no
    /// Msg3), T304 stops, the RRCReconfigurationComplete goes on the new keys and C-RNTI; the PDU session carries data both ways
    /// with no T304 expiry, re-establishment, new RRC setup or registration. tshark decodes the live RRCReconfiguration, its
    /// Complete and the RAR MAC PDU (values chosen here, not read from the encoder; negative controls).
    #[test]
    fn intra_gnb_handover_with_cfra_keeps_the_session() {
        let (mut r, guest) = session_rig(0x4f0e_1001, None);
        r.net.rrc.trace = Some(Vec::new());
        let k_before = r.net.k_gnb.unwrap();
        let c_before = r.net.c_rnti;
        let msg3s = r.ue.log.iter().filter(|l| l.contains("Msg3 sent")).count();
        let regs = r.ue.log.iter().filter(|l| l.contains("RRCSetupComplete with Registration Request")).count();
        let line = r.net.start_handover(1, true, 1000).unwrap();
        assert!(line.starts_with(HANDOVER_COMMAND_LOG) && line.contains("CFRA SSB 0 preamble 63"), "{line}");
        let new_c = r.net.ho.as_ref().unwrap().new_c_rnti;
        assert_ne!(new_c, c_before);
        assert!(r.net.start_handover(1, true, 1000).is_err(), "one handover at a time");
        let t0 = r.slot;
        let mut seen = Vec::new();
        while !(r.ue.handovers_completed == 1 && r.net.handovers == 1) && r.slot - t0 < 400 {
            step_keep(&mut r, &mut seen);
        }
        assert_eq!((r.ue.handovers_started, r.ue.handovers_completed, r.net.handovers), (1, 1, 1), "ue {:#?}\nnet {:#?}", r.ue.log, r.net.log);
        // well inside T304 (1000 ms = 2000 slots)
        assert!(r.slot - t0 < 100, "handover took {} slots", r.slot - t0);
        assert!(!r.ue.rrc.timers().is_running(crate::rrc_proc::types::TimerId::T304));
        assert_eq!(r.ue.ho_target, None);
        assert!(!r.ue.log.iter().any(|l| l.contains("T304 expired")));
        assert_eq!(r.ue.reestablishments, 0);
        assert_eq!(r.ue.log.iter().filter(|l| l.contains("Msg3 sent")).count(), msg3s, "contention-free: no Msg3");
        let ue_pre = pos(&r.ue.log, crate::ue_modem::HANDOVER_EXEC_LOG);
        let ue_ra = pos(&r.ue.log, "mac: PRACH preamble 63 sent");
        let ue_cf = pos(&r.ue.log, "mac: contention-free random access completed");
        let ue_done = pos(&r.ue.log, crate::ue_modem::HANDOVER_DONE_LOG);
        assert!(ue_pre < ue_ra && ue_ra < ue_cf && ue_cf < ue_done, "{:#?}", r.ue.log);
        pos(&r.ue.rrc.log, "random access on PCI 1 completed");
        let (a, b, c) = (pos(&r.net.log, HANDOVER_COMMAND_LOG), pos(&r.net.log, HANDOVER_ACCESS_LOG), pos(&r.net.log, HANDOVER_COMPLETE_LOG));
        assert!(a < b && b < c, "{:#?}", r.net.log);
        assert_eq!(r.net.c_rnti, new_c);
        assert_eq!(r.net.rrc.c_rnti, new_c);
        let k_star = crate::kdf5g::k_gnb_star_horizontal(&k_before, 1, 0);
        assert_eq!(r.net.k_gnb, Some(k_star), "horizontal K_gNB* for PCI 1, ARFCN-DL 0 (TS 33.501 A.11)");
        assert_eq!(r.ue.rrc.security().map(|s| s.k_gnb), Some(k_star));
        n6_round_trip(&mut r, guest, 1);
        assert_eq!(r.ue.log.iter().filter(|l| l.contains("RRCSetupComplete with Registration Request")).count(), regs, "no new registration");
        // the gNB is ready for the next one (back to PCI 0)
        r.net.start_handover(0, true, 1000).unwrap();
        r.run_until(400, |u| u.handovers_completed == 2);
        r.settle();
        assert_eq!(r.net.handovers, 2);
        n6_round_trip(&mut r, guest, 2);

        // oracles: the live frames of the first handover
        let trace = r.net.rrc.trace.take().unwrap();
        let dis = dissect_all(&trace);
        if !dis.is_empty() {
            let cmd = dis.iter().find(|t| t.contains("reconfigurationWithSync")).expect("the handover command in the trace");
            for f in ["physCellId: 1", &format!("newUE-Identity: {new_c}"), "t304: ms1000", "ra-PreambleIndex: 63", "nextHopChainingCount: 0", "keySetChangeIndicator: False"] {
                assert!(cmd.contains(f), "{f} not in {cmd}");
            }
            assert!(!cmd.contains("ra-PreambleIndex: 62") && !cmd.contains("physCellId: 2"));
            assert!(dis.iter().any(|t| t.contains("rrcReconfigurationComplete")));
            // negative control: the same command with another target PCI and preamble decodes to those values instead
            let other = crate::mobility::HoCommand { target_pci: 2, new_c_rnti: new_c, t304_ms: 1000, ncc: 0, cfra: Some((0, 62)) }.encode(0).unwrap();
            let o = crate::rrc::oracle::dissect("nr-rrc.dl.dcch", &[other]).unwrap().remove(0);
            assert!(o.contains("physCellId: 2") && o.contains("ra-PreambleIndex: 62") && !o.contains("physCellId: 1"), "{o}");
        }
        let rar = seen.iter().find(|i| i.kind == ItemKind::DlRar).expect("the live RAR of the handover access");
        let vectors = format!(
            concat!(
                r#"{{"name":"ho.rar.cfra","kind":"mac-nr","hex":"{h}","meta":{{"dir":"1","rnti_type":"2","rnti":"{rnti:#06x}"}},"expect":{{"mac-nr.rar.rapid":63,"mac-nr.rar.ta":0,"mac-nr.rar.temp_crnti":"{c:#06x}"}}}}"#,
                "\n",
                // negative control: expecting the RAPID of another preamble must fail
                r#"{{"name":"ho.rar.neg","kind":"mac-nr","hex":"{h}","meta":{{"dir":"1","rnti_type":"2","rnti":"{rnti:#06x}"}},"expect":{{"mac-nr.rar.rapid":62}}}}"#,
                "\n"
            ),
            h = hex(&rar.payload),
            rnti = rar.rnti,
            c = new_c
        );
        let have = |c: &str| std::process::Command::new(c).arg("--version").output().map(|o| o.status.success()).unwrap_or(false);
        if have("tshark") && have("python3") {
            let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/oracle/check_l2.py");
            let dir = std::env::temp_dir().join(format!("sw-ho-rar-oracle-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("ho_rar.jsonl");
            std::fs::write(&file, vectors).unwrap();
            let out = std::process::Command::new("python3").arg("-I").arg(&script).arg(&file).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            let _ = std::fs::remove_dir_all(&dir);
            assert!(text.contains("PASS ho.rar.cfra") && text.contains("FAIL ho.rar.neg") && text.contains("failed: 1"), "{text}");
        } else {
            eprintln!("SKIP: tshark or python3 not installed");
        }
    }

    /// The RARs of the target are lost: the UE sends the dedicated preamble preambleTransMax (3) times, the MAC reports a random
    /// access problem (not a radio link failure while T304 runs, TS 38.331 V19.4.0 5.3.10.3), T304 expires exactly t304 after the
    /// command, the UE reverts to the source configuration and re-establishes (5.3.5.8.3); the gNB drops the handover at the
    /// contention-based preamble of the re-establishment and accepts the RRCReestablishmentRequest on the source context.
    #[test]
    fn handover_without_a_rar_ends_in_t304_expiry_and_reestablishment() {
        let (mut r, guest) = session_rig(0x4f0e_1002, None);
        r.net.start_handover(1, true, 1000).unwrap();
        r.net.drop_rar = 3;
        r.run_until(400, |u| u.handovers_started == 1);
        let t0 = r.slot;
        r.run_until(3000, |u| u.log.iter().any(|l| l.contains("T304 expired")));
        let t = r.slot - t0;
        assert!((1990..=2010).contains(&t), "T304 1000 ms = 2000 slots, expired after {t}");
        pos(&r.ue.log, "random access problem on the target SpCell while T304 runs");
        assert_eq!(r.ue.log.iter().filter(|l| l.contains("PRACH preamble 63 sent")).count(), 3);
        r.run_until(8000, |u| u.reestablishments == 1 && u.phase == ModemPhase::SessionActive);
        r.settle();
        pos(&r.net.log, "abandoned: Msg3 without the C-RNTI MAC CE");
        pos(&r.net.log, "RRCReestablishmentRequest accepted (shortMAC-I ok)");
        assert_eq!((r.ue.handovers_completed, r.net.handovers), (0, 0));
        assert_eq!(r.ue.rrc.vars.rlf_report.as_ref().map(|x| x.pci), Some(1), "handover failure stored for the target PCI");
        n6_round_trip(&mut r, guest, 3);
    }

    /// After a handover the UE context runs on the new C-RNTI, PCI 1 and K_gNB*: a radio link failure then re-establishes on that
    /// context (shortMAC-I over source PCI 1 / the new C-RNTI) and the session continues.
    #[test]
    fn handover_then_radio_link_failure_reestablishes_on_the_new_context() {
        let (mut r, guest) = session_rig(0x4f0e_1003, None);
        r.net.start_handover(1, true, 1000).unwrap();
        r.run_until(400, |u| u.handovers_completed == 1);
        r.settle();
        for _ in 0..1600 * crate::ue_rach::SLOTS_PER_MS {
            r.slot += 1;
            r.net.tick(r.slot);
            r.ue.tick(r.slot).unwrap();
            while r.ue.poll_ul_item().is_some() {}
            while r.net.poll_dl_item().unwrap().is_some() {}
        }
        assert_eq!(r.ue.rlf_count, 1);
        r.run_until(8000, |u| u.reestablishments == 1 && u.phase == ModemPhase::SessionActive);
        r.settle();
        pos(&r.net.log, "RRCReestablishmentRequest accepted (shortMAC-I ok)");
        assert!(!r.ue.log.iter().any(|l| l.contains("RRCSetup in answer to RRCReestablishmentRequest")));
        n6_round_trip(&mut r, guest, 4);
    }

    /// Contention-based access to the target (no rach-ConfigDedicated in the command): the UE picks a contention-based preamble,
    /// its Msg3 carries the C-RNTI MAC CE of newUE-Identity (TS 38.321 V19.4.0 5.1.4), the gNB recognises the handover UE and
    /// resolves the contention with a DL transmission on that C-RNTI (5.1.5), T304 stops, the Complete goes on K_gNB*. tshark
    /// mac-nr decodes the live Msg3 (LCID 58, the C-RNTI value chosen by the gNB; negative control).
    #[test]
    fn intra_gnb_handover_contention_based_with_the_c_rnti_mac_ce() {
        let (mut r, guest) = session_rig(0x4f0e_1005, None);
        let line = r.net.start_handover(1, false, 1000).unwrap();
        assert!(line.contains("contention-based"), "{line}");
        let new_c = r.net.ho.as_ref().unwrap().new_c_rnti;
        let t0 = r.slot;
        let (mut dl, mut ul) = (Vec::new(), Vec::new());
        while r.net.handovers == 0 && r.slot - t0 < 600 {
            step_keep_ul(&mut r, &mut dl, &mut ul);
        }
        assert_eq!((r.ue.handovers_completed, r.net.handovers, r.ue.reestablishments), (1, 1, 0), "ue {:#?}\nnet {:#?}", r.ue.log, r.net.log);
        assert!(!r.ue.log.iter().any(|l| l.contains("T304 expired")));
        let m3 = pos(&r.ue.log, &format!("mac: Msg3 sent (C-RNTI MAC CE {new_c:#06x}"));
        let cr = pos(&r.ue.log, "contention resolution successful: PDCCH addressed to the C-RNTI");
        let done = pos(&r.ue.log, "contention-based, C-RNTI MAC CE), T304 stopped");
        assert!(pos(&r.ue.log, "random access on the target SpCell: contention-based") < m3 && m3 < cr && cr < done, "{:#?}", r.ue.log);
        assert!(pos(&r.net.log, "Msg3 decides") < pos(&r.net.log, "(contention-based, Msg3 C-RNTI MAC CE"));
        assert_eq!(r.net.c_rnti, new_c);
        n6_round_trip(&mut r, guest, 7);
        let msg3 = ul.iter().find(|i| i.kind == ItemKind::UlCcch).expect("the live Msg3 of the handover access");
        let vectors = format!(
            concat!(
                r#"{{"name":"ho.msg3.crnti","kind":"mac-nr","hex":"{h}","meta":{{"dir":"0","rnti_type":"3","rnti":"{t:#06x}"}},"expect":{{"mac-nr.ulsch.lcid":[58,63],"mac-nr.control.crnti":"{c:#06x}"}}}}"#,
                "\n",
                r#"{{"name":"ho.msg3.neg","kind":"mac-nr","hex":"{h}","meta":{{"dir":"0","rnti_type":"3","rnti":"{t:#06x}"}},"expect":{{"mac-nr.control.crnti":"{o:#06x}"}}}}"#,
                "\n"
            ),
            h = hex(&msg3.payload),
            t = msg3.rnti,
            c = new_c,
            o = new_c ^ 1
        );
        let have = |c: &str| std::process::Command::new(c).arg("--version").output().map(|o| o.status.success()).unwrap_or(false);
        if have("tshark") && have("python3") {
            let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/oracle/check_l2.py");
            let dir = std::env::temp_dir().join(format!("sw-ho-msg3-oracle-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("ho_msg3.jsonl");
            std::fs::write(&file, vectors).unwrap();
            let out = std::process::Command::new("python3").arg("-I").arg(&script).arg(&file).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            let _ = std::fs::remove_dir_all(&dir);
            assert!(text.contains("PASS ho.msg3.crnti") && text.contains("FAIL ho.msg3.neg") && text.contains("failed: 1"), "{text}");
        } else {
            eprintln!("SKIP: tshark or python3 not installed");
        }
    }

    /// Regression (5G session 11, ntn-rf gate): a UE connected through the RRCSetup fallback of a re-establishment kept no serving
    /// cell configuration (`recover_after_rlf` cleared it), so a later reconfiguration with sync started no random access and ended
    /// in T304 expiry. Fallback first (blockage with a cell reset), then the handover completes.
    #[test]
    fn handover_after_a_reestablishment_fallback_completes() {
        let (mut r, _) = session_rig(0x4f0e_1007, None);
        for i in 0..1600 * crate::ue_rach::SLOTS_PER_MS {
            r.slot += 1;
            if i == 100 {
                r.net.reset_radio();
            }
            r.net.tick(r.slot);
            r.ue.tick(r.slot).unwrap();
            while r.ue.poll_ul_item().is_some() {}
            while r.net.poll_dl_item().unwrap().is_some() {}
        }
        r.run_until(12000, |u| u.phase == ModemPhase::SessionActive);
        r.settle();
        pos(&r.ue.log, "RRCSetup in answer to RRCReestablishmentRequest: AS context discarded");
        let guest = match r.net.ue_address() {
            Some(core::net::IpAddr::V6(a)) => a,
            a => panic!("UE address {a:?}"),
        };
        r.net.start_handover(1, true, 1000).unwrap();
        r.run_until(400, |u| u.handovers_completed == 1);
        r.settle();
        assert!(!r.ue.log.iter().any(|l| l.contains("without a serving cell configuration")));
        assert_eq!(r.net.handovers, 1);
        n6_round_trip(&mut r, guest, 10);
    }

    /// AS key refresh (TS 33.501 V19.7.0 6.9.4.5: "based on an intra-cell handover", the gNB indicates a change of the current
    /// K_gNB): a reconfigurationWithSync to the serving PCI 0 itself; K_gNB* = KDF(K_gNB, PCI 0, ARFCN-DL 0) on both sides, a new
    /// C-RNTI, the session continues on the refreshed keys; a second refresh chains from the first.
    #[test]
    fn intra_cell_handover_refreshes_k_gnb() {
        let (mut r, guest) = session_rig(0x4f0e_1006, None);
        let k0 = r.net.k_gnb.unwrap();
        r.net.start_handover(0, true, 1000).unwrap();
        r.run_until(400, |u| u.handovers_completed == 1);
        r.settle();
        let k1 = crate::kdf5g::k_gnb_star_horizontal(&k0, 0, 0);
        assert_ne!(k1, k0);
        assert_eq!((r.net.k_gnb, r.ue.rrc.security().map(|s| s.k_gnb)), (Some(k1), Some(k1)));
        n6_round_trip(&mut r, guest, 8);
        r.net.start_handover(0, true, 1000).unwrap();
        r.run_until(400, |u| u.handovers_completed == 2);
        r.settle();
        assert_eq!(r.net.k_gnb, Some(crate::kdf5g::k_gnb_star_horizontal(&k1, 0, 0)), "chained from the refreshed K_gNB");
        assert_eq!((r.net.handovers, r.ue.reestablishments), (2, 0));
        n6_round_trip(&mut r, guest, 9);
    }

    /// The handover over the item-level HARQ air of swm2d (`[modem.fw] harq = "on"`, the default there).
    #[test]
    fn intra_gnb_handover_over_the_harq_item_radio() {
        let cfg = crate::harq_link::HarqItemConfig::parse("on").unwrap().unwrap();
        let phy = Box::new(crate::harq_link::HarqItemPhy::new(Box::new(SimPhy::new().unwrap()), cfg));
        let (mut r, guest) = session_rig(0x4f0e_1004, Some(phy));
        n6_round_trip(&mut r, guest, 5);
        r.net.start_handover(1, true, 1000).unwrap();
        r.run_until(1000, |u| u.handovers_completed == 1);
        r.settle();
        assert_eq!((r.net.handovers, r.ue.reestablishments), (1, 0), "{:#?}", r.net.log);
        n6_round_trip(&mut r, guest, 6);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
