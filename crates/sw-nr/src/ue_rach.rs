//! UE side of cell acquisition and 4-step random access, `no_std` + `alloc`.
//!
//! * Cell acquisition: MIB (BCCH-BCH, TS 38.331 6.2.2 `MIB`) then SIB1
//!   (BCCH-DL-SCH, TS 38.331 6.2.2 `SIB1`): PLMN match against the USIM IMSI,
//!   `RACH-ConfigCommon` and `PUSCH-ConfigCommon` of the initial UL BWP.
//! * Random access: contention-based 4-step procedure of TS 38.321 5.1
//!   (resource selection 5.1.2, preamble transmission 5.1.3, RAR reception
//!   5.1.4, Msg3 5.1.5/5.1.6, contention resolution 5.1.5, backoff 5.1.4).
//! * Msg3 = UL-CCCH RRCSetupRequest with a random 39-bit ue-Identity
//!   (TS 38.331 5.3.3.3, `InitialUE-Identity.randomValue`); Msg4 carries the
//!   UE Contention Resolution Identity CE (TS 38.321 6.1.3.3) and the
//!   DL-CCCH RRCSetup.
//!
//! Time is the L1 slot counter (30 kHz SCS, 0.5 ms) carried in
//! [`RadioItem::slot`] and `tick`. Wire codecs for RAR/Msg3/Msg4 mirror
//! `mac.rs` (std-only) and are cross-checked against it in the tests.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::phy::{
    decode_bcch_dl_sch_sib1, decode_initial_rrc_setup, decode_sib1_bwp_uplink_common, decode_sib1_pusch_config_common,
    decode_sib1_rach_config_common, decode_sib1_uplink_config_common, encode_rrc_setup_request, DecodedRrcSetup,
    RrcEstablishmentCause, Sib1RaContentionResolutionTimer, Sib1RachPowerRampingStep, Sib1RachPreambleTransMax,
    Sib1RachResponseWindow, Sib1SetupReleaseIe, Sib1SsbPerRachOccasion, UperBitString,
};
use crate::ra_proc::{self, GroupInput, Initiation, MsgbSub, PreambleLayout, RarSub, SsbPerRo};
use crate::radio_if::{ItemKind, RadioItem};

/// Slots per millisecond at 30 kHz SCS (mu = 1).
pub const SLOTS_PER_MS: u32 = 2;
/// MAC LCIDs used on the random-access path (TS 38.321 Tables 6.2.1-1/-2).
const LCID_CCCH: u8 = 0;
const LCID_TA_COMMAND: u8 = 61;
const LCID_UE_CONTENTION_RESOLUTION: u8 = 62;
const LCID_PADDING: u8 = 63;
const LCID_UL_CCCH_48: u8 = 52;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RachError {
    Mib(&'static str),
    Sib1(String),
    Rar(&'static str),
    Msg4(&'static str),
    RrcSetup(String),
    NoEntropy,
}

/// Decoded MIB fields the UE uses (TS 38.331 `MIB`, 24-bit BCCH-BCH message).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Mib {
    pub system_frame_number_msb: u8,
    pub scs_common_30khz: bool,
    pub ssb_subcarrier_offset: u8,
    pub dmrs_type_a_pos3: bool,
    pub coreset_zero: u8,
    pub search_space_zero: u8,
    pub cell_barred: bool,
    pub intra_freq_reselection_allowed: bool,
}

/// Decode the 3-byte BCCH-BCH TB (bit 0 = message choice, MSB first). Mirrors
/// `phy::decode_mib_source`; bit order per TS 38.331 `MIB`.
pub fn decode_mib(tb: &[u8]) -> Result<Mib, RachError> {
    if tb.len() != 3 {
        return Err(RachError::Mib("BCCH-BCH TB is not 24 bits"));
    }
    let bit = |i: usize| (tb[i / 8] >> (7 - i % 8)) & 1;
    let bits = |a: usize, b: usize| (a..b).fold(0u16, |v, i| (v << 1) | u16::from(bit(i)));
    if bit(0) != 0 {
        return Err(RachError::Mib("BCCH-BCH messageClassExtension"));
    }
    Ok(Mib {
        system_frame_number_msb: bits(1, 7) as u8,
        scs_common_30khz: bit(7) == 1,
        ssb_subcarrier_offset: bits(8, 12) as u8,
        dmrs_type_a_pos3: bit(12) == 1,
        coreset_zero: bits(13, 17) as u8,
        search_space_zero: bits(17, 21) as u8,
        // cellBarred ENUMERATED { barred(0), notBarred(1) }
        cell_barred: bit(21) == 0,
        intra_freq_reselection_allowed: bit(22) == 0,
    })
}

/// Random-access parameters from `RACH-ConfigCommon` (TS 38.331 6.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RachParams {
    pub preamble_trans_max: u8,
    pub ramping_step_db: u8,
    pub response_window_slots: u32,
    pub contention_timer_slots: u32,
    /// Preamble layout per SSB and group A/B split (TS 38.321 5.1.1, TS 38.213 8.1).
    pub layout: PreambleLayout,
    /// `ra-Msg3SizeGroupA` in bits (only meaningful with group B).
    pub msg3_size_group_a_bits: u32,
    /// `messagePowerOffsetGroupB` in dB (`i32::MIN / 4` for minusinfinity).
    pub message_power_offset_group_b_db: i32,
    /// `msg3-DeltaPreamble` in dB (PUSCH-ConfigCommon value * 2; 0 when absent).
    pub msg3_delta_preamble_db: i32,
    /// `rsrp-ThresholdSSB` (RSRP-Range index), `None` when absent: every SSB qualifies.
    pub rsrp_threshold_ssb: Option<u8>,
    /// Transmitted SSB indices (the SSB position selects the preamble block when N > 1).
    pub ssbs: Vec<u8>,
    pub target_power_dbm: i16,
    pub prach_configuration_index: u8,
}

/// 2-step random access parameters (`RACH-ConfigCommonTwoStepRA`, `RACH-ConfigGenericTwoStepRA`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct TwoStepParams {
    pub layout: PreambleLayout,
    /// `preambleTransMax` of `RACH-ConfigGenericTwoStepRA`.
    pub trans_max: u8,
    /// `msgA-TransMax`: after this many MsgA attempts the UE falls back to 4-step RA.
    pub msga_trans_max: Option<u8>,
    pub ramping_step_db: u8,
    pub msgb_window_slots: u32,
    pub target_power_dbm: i16,
    /// Size of the MsgA payload transport block in bytes.
    pub msga_tb_bytes: usize,
}

/// What the UE keeps from SIB1.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct CellConfig {
    pub mcc: [u8; 3],
    pub mnc: Vec<u8>,
    pub tac: u32,
    pub cell_identity: u64,
    pub rach: RachParams,
    /// `PUSCH-ConfigCommon` present (Msg3 time-domain allocation list).
    pub pusch_common: bool,
}

fn trans_max(v: Sib1RachPreambleTransMax) -> u8 {
    use Sib1RachPreambleTransMax::*;
    match v {
        N3 => 3,
        N4 => 4,
        N5 => 5,
        N6 => 6,
        N7 => 7,
        N8 => 8,
        N10 => 10,
        N20 => 20,
        N50 => 50,
        N100 => 100,
        N200 => 200,
    }
}

fn window_slots(v: Sib1RachResponseWindow) -> u32 {
    use Sib1RachResponseWindow::*;
    match v {
        Sl1 => 1,
        Sl2 => 2,
        Sl4 => 4,
        Sl8 => 8,
        Sl10 => 10,
        Sl20 => 20,
        Sl40 => 40,
        Sl80 => 80,
    }
}

fn timer_subframes(v: Sib1RaContentionResolutionTimer) -> u32 {
    use Sib1RaContentionResolutionTimer::*;
    match v {
        Sf8 => 8,
        Sf16 => 16,
        Sf24 => 24,
        Sf32 => 32,
        Sf40 => 40,
        Sf48 => 48,
        Sf56 => 56,
        Sf64 => 64,
    }
}

impl CellConfig {
    /// Parse a BCCH-DL-SCH SIB1 TB (transparent MAC, zero padded to the TB
    /// size) and resolve the random-access configuration of the initial UL
    /// BWP. Missing or released RACH configuration is an error, not a default.
    pub fn from_sib1(tb: &[u8]) -> Result<CellConfig, RachError> {
        let e = |m: &str, x: &dyn core::fmt::Debug| RachError::Sib1(format!("{m}: {x:?}"));
        let sib1 = decode_bcch_dl_sch_sib1(&UperBitString { bytes: tb.to_vec(), bit_len: tb.len() * 8 }).map_err(|x| e("SIB1 root", &x))?;
        let serving = sib1.serving_cell_config_common.as_ref().ok_or(RachError::Sib1("no servingCellConfigCommon".into()))?;
        let ul_bits = serving.uplink_config_common.as_ref().ok_or(RachError::Sib1("no uplinkConfigCommon".into()))?;
        let ul = decode_sib1_uplink_config_common(ul_bits).map_err(|x| e("UplinkConfigCommonSIB", &x))?;
        let bwp = decode_sib1_bwp_uplink_common(&ul.initial_uplink_bwp).map_err(|x| e("BWP-UplinkCommon", &x))?;
        let rach = match bwp.rach_config_common {
            Some(Sib1SetupReleaseIe::Setup(bits)) => decode_sib1_rach_config_common(&bits).map_err(|x| e("RACH-ConfigCommon", &x))?,
            _ => return Err(RachError::Sib1("RACH-ConfigCommon absent or released".into())),
        };
        let mut msg3_delta_db = 0i32;
        let pusch_common = match bwp.pusch_config_common {
            Some(Sib1SetupReleaseIe::Setup(bits)) => {
                let p = decode_sib1_pusch_config_common(&bits).map_err(|x| e("PUSCH-ConfigCommon", &x))?;
                // msg3-DeltaPreamble: actual value = field value * 2 dB (TS 38.331 PUSCH-ConfigCommon)
                msg3_delta_db = p.msg3_delta_preamble.map_or(0, |v| i32::from(v) * 2);
                true
            }
            _ => false,
        };
        Ok(CellConfig {
            mcc: sib1.cell_access_related_info.mcc,
            mnc: sib1.cell_access_related_info.mnc.clone(),
            tac: sib1.cell_access_related_info.tracking_area_code,
            cell_identity: sib1.cell_access_related_info.cell_identity,
            rach: RachParams::from_common(&rach, msg3_delta_db)?,
            pusch_common,
        })
    }
}

impl RachParams {
    /// The random-access parameters of a `RACH-ConfigCommon` (SIB1 initial UL BWP, or the target cell's in the
    /// spCellConfigCommon of a reconfigurationWithSync, TS 38.331 V19.4.0 5.3.5.5.2); `msg3_delta_db` from PUSCH-ConfigCommon.
    pub fn from_common(rach: &crate::phy::Sib1RachConfigCommon, msg3_delta_db: i32) -> Result<RachParams, RachError> {
        let e = |m: &str, x: &dyn core::fmt::Debug| RachError::Sib1(format!("{m}: {x:?}"));
        // totalNumberOfRA-Preambles absent => 64 (TS 38.331 `RACH-ConfigCommon`).
        let total = rach.total_number_of_ra_preambles.unwrap_or(64);
        let (n, per_ssb) = match rach.ssb_per_rach_occasion {
            None => (SsbPerRo::ONE, total),
            Some(Sib1SsbPerRachOccasion::OneEighth(c)) => (SsbPerRo::ONE_EIGHTH, c),
            Some(Sib1SsbPerRachOccasion::OneFourth(c)) => (SsbPerRo::ONE_QUARTER, c),
            Some(Sib1SsbPerRachOccasion::OneHalf(c)) => (SsbPerRo::ONE_HALF, c),
            Some(Sib1SsbPerRachOccasion::One(c)) => (SsbPerRo::ONE, c),
            Some(Sib1SsbPerRachOccasion::Two(c)) => (SsbPerRo::TWO, c),
            Some(Sib1SsbPerRachOccasion::Four(c)) => (SsbPerRo::FOUR, c),
            Some(Sib1SsbPerRachOccasion::Eight(c)) => (SsbPerRo::EIGHT, c),
            Some(Sib1SsbPerRachOccasion::Sixteen(c)) => (SsbPerRo::SIXTEEN, c),
        };
        let layout = PreambleLayout { total, n, cb_per_ssb: per_ssb, group_a: rach.group_b_configured.map(|g| g.number_of_preambles_group_a) };
        layout.validate().map_err(|x| e("RACH preamble layout", &x))?;
        if per_ssb == 0 || layout.group_a == Some(0) {
            return Err(RachError::Sib1("no contention-based preambles".into()));
        }
        let (msg3_bits, offset_b) = match rach.group_b_configured {
            None => (u32::MAX, 0),
            Some(g) => (
                match g.msg3_size_group_a {
                    crate::phy::Sib1RaMsg3SizeGroupA::B56 => 56,
                    crate::phy::Sib1RaMsg3SizeGroupA::B144 => 144,
                    crate::phy::Sib1RaMsg3SizeGroupA::B208 => 208,
                    crate::phy::Sib1RaMsg3SizeGroupA::B256 => 256,
                    crate::phy::Sib1RaMsg3SizeGroupA::B282 => 282,
                    crate::phy::Sib1RaMsg3SizeGroupA::B480 => 480,
                    crate::phy::Sib1RaMsg3SizeGroupA::B640 => 640,
                    crate::phy::Sib1RaMsg3SizeGroupA::B800 => 800,
                    crate::phy::Sib1RaMsg3SizeGroupA::B1000 => 1000,
                    crate::phy::Sib1RaMsg3SizeGroupA::B72 => 72,
                    _ => return Err(RachError::Sib1("spare ra-Msg3SizeGroupA".into())),
                },
                match g.message_power_offset {
                    crate::phy::Sib1MessagePowerOffsetGroupB::MinusInfinity => i32::MIN / 4,
                    crate::phy::Sib1MessagePowerOffsetGroupB::Db0 => 0,
                    crate::phy::Sib1MessagePowerOffsetGroupB::Db5 => 5,
                    crate::phy::Sib1MessagePowerOffsetGroupB::Db8 => 8,
                    crate::phy::Sib1MessagePowerOffsetGroupB::Db10 => 10,
                    crate::phy::Sib1MessagePowerOffsetGroupB::Db12 => 12,
                    crate::phy::Sib1MessagePowerOffsetGroupB::Db15 => 15,
                    crate::phy::Sib1MessagePowerOffsetGroupB::Db18 => 18,
                },
            ),
        };
        let step = match rach.generic.power_ramping_step {
            Sib1RachPowerRampingStep::Db0 => 0,
            Sib1RachPowerRampingStep::Db2 => 2,
            Sib1RachPowerRampingStep::Db4 => 4,
            Sib1RachPowerRampingStep::Db6 => 6,
        };
        Ok(RachParams {
            preamble_trans_max: trans_max(rach.generic.preamble_trans_max),
            ramping_step_db: step,
            response_window_slots: window_slots(rach.generic.response_window),
            contention_timer_slots: timer_subframes(rach.contention_resolution_timer) * SLOTS_PER_MS,
            layout,
            msg3_size_group_a_bits: msg3_bits,
            message_power_offset_group_b_db: offset_b,
            msg3_delta_preamble_db: msg3_delta_db,
            rsrp_threshold_ssb: rach.rsrp_threshold_ssb,
            ssbs: vec![0],
            target_power_dbm: rach.generic.preamble_received_target_power_dbm,
            prach_configuration_index: rach.generic.prach_configuration_index,
        })
    }
}

// ------------------------------------------------------------- MAC codecs

/// RA-RNTI of TS 38.321 5.1.3. `s_id` first OFDM symbol (0..13), `t_id` first
/// slot of the occasion in the system frame (0..79), `f_id` (0..7), carrier
/// 0 = NUL, 1 = SUL. Mirrors `mac::compute_ra_rnti`.
pub fn ra_rnti(s_id: u8, t_id: u8, f_id: u8, ul_carrier_id: u8) -> Option<u16> {
    ra_proc::ra_rnti(s_id, t_id, f_id, ul_carrier_id)
}

/// MsgB-RNTI of TS 38.321 5.1.3a.
pub fn msgb_rnti(s_id: u8, t_id: u8, f_id: u8, ul_carrier_id: u8) -> Option<u16> {
    ra_proc::msgb_rnti(s_id, t_id, f_id, ul_carrier_id)
}

/// BI -> PREAMBLE_BACKOFF in ms (TS 38.321 Table 7.2-1, re-verified against the V19.4.0 text by
/// `tools/ref/check_ra_tables.py`; indexes 14 and 15 are reserved).
pub fn backoff_ms(bi: u8) -> Option<u16> {
    ra_proc::backoff_ms(bi)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RarGrant {
    pub ta_command: u16,
    pub ul_grant: u32,
    pub temporary_c_rnti: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RarParse {
    /// BI subheader (TS 38.321 6.1.5, 6.2.2).
    pub backoff_indicator: Option<u8>,
    /// Payload of the subPDU whose RAPID equals the one transmitted.
    pub grant: Option<RarGrant>,
}

/// Parse a MAC PDU with RAR (TS 38.321 6.1.5): subPDUs in order, each an `E/T/R/R/BI` or `E/T/RAPID`
/// subheader followed (RAPID only) by its 7-octet MAC RAR (6.2.3: R, TA 12 bits, UL grant 27 bits,
/// Temporary C-RNTI 16 bits); remaining octets are padding. Every RAPID subPDU is assumed to carry a
/// MAC RAR; see [`parse_rar_ex`] for SI request preambles.
pub fn parse_rar(tb: &[u8], rapid: u8) -> Result<RarParse, RachError> {
    parse_rar_ex(tb, rapid, &|_| false)
}

/// [`parse_rar`] with the set of RAPIDs whose subPDU has no MAC RAR (SI request / SIB1 request).
pub fn parse_rar_ex(tb: &[u8], rapid: u8, payloadless: &dyn Fn(u8) -> bool) -> Result<RarParse, RachError> {
    let subs = ra_proc::parse_rar_pdu(tb, payloadless).map_err(|e| {
        RachError::Rar(match e {
            ra_proc::RaMacError::Truncated => "truncated RAR PDU",
            ra_proc::RaMacError::ReservedBitSet => "reserved bit set",
            ra_proc::RaMacError::ReservedBackoffIndex(_) => "reserved backoff indicator",
            ra_proc::RaMacError::BackoffNotFirst => "BI subPDU not first",
            _ => "invalid RAR PDU",
        })
    })?;
    let mut out = RarParse::default();
    for s in subs {
        match s {
            RarSub::Bi(bi) => out.backoff_indicator = Some(bi),
            RarSub::RapidOnly(_) => {}
            RarSub::Rapid { rapid: r, rar } if r == rapid => {
                out.grant = Some(RarGrant { ta_command: rar.ta_command, ul_grant: rar.ul_grant, temporary_c_rnti: rar.temporary_c_rnti });
            }
            RarSub::Rapid { .. } => {}
        }
    }
    Ok(out)
}

/// Log line (prefix) of a Timing Advance Report MAC CE the UE sent (gate marker, tools/simctl/ntn-rf.sh).
pub const TA_REPORT_LOG: &str = "mac: Timing Advance Report MAC CE";

/// Msg3 MAC PDU: UL-SCH subPDU LCID 52 (CCCH, 48 bits) + implicit zero
/// padding to the granted TB size. Mirrors `mac::encode_msg3_ccch_mac_pdu`.
pub fn encode_msg3(ccch_sdu: &[u8; 6], tb_bytes: usize) -> Option<Vec<u8>> {
    if tb_bytes < 7 {
        return None;
    }
    // UL-CCCH is carried by an RLC TM entity (TS 38.322 V19.3.0 5.2.1.1.1: the TMD PDU is the SDU, no header, no segmentation).
    let tmd = crate::rlc_um::RlcTm.transmit(ccch_sdu, tb_bytes - 1).ok()?;
    let mut v = Vec::with_capacity(tb_bytes);
    v.push(LCID_UL_CCCH_48);
    v.extend_from_slice(&tmd);
    // Unused TB tail is a padding subPDU: LCID 63 then zeros (TS 38.321 6.1.2).
    if v.len() < tb_bytes {
        v.push(63);
    }
    v.resize(tb_bytes, 0);
    Some(v)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Msg4 {
    pub contention_resolution_identity: Option<[u8; 6]>,
    pub timing_advance_command: Option<u8>,
    pub dl_ccch_sdu: Option<Vec<u8>>,
}

/// Parse a DL-SCH MAC PDU for Msg4 (TS 38.321 6.1.2): R/F/LCID subheaders
/// with 8- or 16-bit L for variable-length SDUs, fixed-size CEs for LCID 61
/// (TA command, 1 octet) and 62 (UE Contention Resolution Identity, 6
/// octets), LCID 63 padding to the end.
pub fn parse_msg4(tb: &[u8]) -> Result<Msg4, RachError> {
    let mut i = 0;
    let mut m = Msg4::default();
    while i < tb.len() {
        let h = tb[i];
        i += 1;
        let lcid = h & 0x3f;
        match lcid {
            LCID_PADDING => break,
            LCID_UE_CONTENTION_RESOLUTION => {
                let b = tb.get(i..i + 6).ok_or(RachError::Msg4("truncated contention resolution CE"))?;
                m.contention_resolution_identity = Some(b.try_into().unwrap());
                i += 6;
            }
            LCID_TA_COMMAND => {
                m.timing_advance_command = Some(*tb.get(i).ok_or(RachError::Msg4("truncated TA CE"))?);
                i += 1;
            }
            _ => {
                let f = h & 0x40 != 0;
                let len = if f {
                    let b = tb.get(i..i + 2).ok_or(RachError::Msg4("truncated L"))?;
                    i += 2;
                    usize::from(u16::from_be_bytes([b[0], b[1]]))
                } else {
                    let b = *tb.get(i).ok_or(RachError::Msg4("truncated L"))?;
                    i += 1;
                    usize::from(b)
                };
                let sdu = tb.get(i..i + len).ok_or(RachError::Msg4("SDU exceeds TB"))?;
                i += len;
                if lcid == LCID_CCCH {
                    // DL-CCCH TMD PDU -> RLC TM entity -> RRC (TS 38.322 V19.3.0 5.2.1.2.1: delivered without modification).
                    m.dl_ccch_sdu = crate::rlc_um::RlcTm.receive(sdu).ok();
                }
            }
        }
    }
    Ok(m)
}

// -------------------------------------------------------- RA state machine

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RaState {
    Idle,
    /// UL_PRACH sent, waiting for the accelerator to report the occasion.
    AwaitPrachSent,
    /// RA-RNTI known; monitoring for the RAR until `until`.
    AwaitRar { until: u32 },
    /// Msg3 sent; ra-ContentionResolutionTimer running until `until`.
    AwaitContention { until: u32 },
    /// Random backoff before the next preamble (TS 38.321 5.1.4).
    Backoff { until: u32 },
    Done,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RaOutcome {
    /// Contention resolved; TC-RNTI is now the C-RNTI; RRCSetup decoded.
    Connected { c_rnti: u16, setup: DecodedRrcSetup },
    /// PREAMBLE_TRANSMISSION_COUNTER reached preambleTransMax + 1
    /// (TS 38.321 5.1.4, 5.1.5): random access problem to upper layers.
    Problem,
    /// Contention resolved for a CCCH SDU given by RRC (`set_ccch_sdu`, e.g. RRCReestablishmentRequest, TS 38.331 5.3.7.4):
    /// TC-RNTI is now the C-RNTI; the RRC answer follows on SRB1 (RRCReestablishment is a DL-DCCH message).
    Resolved { c_rnti: u16 },
}

/// Random access types of TS 38.321 (`RA_TYPE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RaType {
    FourStep,
    TwoStep,
}

/// Completions that carry no RRC connection (read from [`RandomAccess::completion`]; the
/// [`RaOutcome`] of the contention-based paths is unchanged).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RaCompletion {
    /// RAR with a RAPID-only subPDU: acknowledgement of an SI request (TS 38.321 5.1.4).
    SiRequestAck,
    /// Contention-free preamble answered by a RAR (PDCCH order, dedicated resources): the procedure is
    /// complete, the grant is for the caller (TS 38.321 5.1.4).
    ContentionFree { grant: RarGrant },
    /// Beam failure recovery with a contention-free preamble answered by a PDCCH on the recovery
    /// search space addressed to the C-RNTI (TS 38.321 5.1.4).
    BeamFailureRecovered,
    /// 2-step RA completed by a successRAR without MAC SDUs (the C-RNTI of the successRAR).
    TwoStepSuccess { c_rnti: u16 },
    /// Contention-based RA of a UE with a C-RNTI (Msg3 carried the C-RNTI MAC CE, [`RandomAccess::crnti_msg3`]) resolved by
    /// the PDCCH addressed to that C-RNTI (TS 38.321 V19.4.0 5.1.5).
    CrntiResolved { c_rnti: u16 },
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RandomAccess {
    params: RachParams,
    two_step: Option<TwoStepParams>,
    pub ra_type: RaType,
    pub state: RaState,
    /// PREAMBLE_TRANSMISSION_COUNTER (TS 38.321 5.1.1).
    pub preamble_counter: u8,
    /// PREAMBLE_POWER_RAMPING_COUNTER.
    pub ramping_counter: u8,
    /// PREAMBLE_BACKOFF in ms (0 until a BI is received).
    backoff_ms: u16,
    preamble: u8,
    /// Selected SSB and preamble group of the last resource selection.
    pub selection: Option<ra_proc::Selection>,
    init: Initiation,
    /// SSB RSRP (RSRP-Range index) known to the MAC entity; set by L1 before `begin*`.
    pub ssb_rsrp: Vec<(u8, i16)>,
    /// Path loss and PCMAX (dB / dBm) for the group B decision; set by the caller.
    pub pathloss_db: i32,
    pub pcmax_dbm: i32,
    /// Potential Msg3 / MsgA size in bits for the group decision (CCCH SDU 48 bits + subheader by default).
    pub potential_size_bits: u32,
    ra_rnti: u16,
    msgb_rnti: u16,
    tc_rnti: u16,
    /// Msg3 buffer: the CCCH SDU persists across contention failures.
    msg3_sdu: Option<[u8; 6]>,
    /// CCCH SDU supplied by RRC for the next procedures (`None`: RRCSetupRequest with a random ue-Identity).
    ccch_sdu: Option<[u8; 6]>,
    /// Group used for the first Msg3 transmission (reused on retransmission, 5.1.2).
    group: Option<ra_proc::Group>,
    /// RAPIDs that identify SI-request preambles (RAR subPDUs without MAC RAR).
    si_rapids: Vec<u8>,
    pub completion: Option<RaCompletion>,
    pub out: Vec<RadioItem>,
    pub log: Vec<String>,
    /// NTN (TS 38.321 5.1.4/5.1.5, TS 38.213 8.2; docs/ntn.md 16.4): `T_TA + K_mac` in radio slots. The RAR/MsgB window and the
    /// ra-ContentionResolutionTimer start this much later (window lengths unchanged). 0 = terrestrial cell.
    pub ntn_offset_slots: u32,
    /// A triggered Timing Advance report (TS 38.321 5.4.8; RRC indicated TA report initiation, TS 38.331 5.3.3.3 / 5.3.7.4): the
    /// 14-bit T_TA in 15 kHz slots for the Msg3 MAC PDU. Logical channel prioritisation (5.4.3.1.3) ranks the CE right after
    /// UL-CCCH data, so it goes into Msg3 when the grant has room for it (CCCH 7 octets + CE 3 octets).
    pub tar_slots: Option<u16>,
    /// The Msg3 MAC PDU carried the Timing Advance Report MAC CE (the caller cancels the triggered reports).
    pub tar_sent: bool,
    /// RRCSetupRequest `establishmentCause` mo-Data instead of mo-Signalling (TS 38.331 V19.4.0 5.3.3.3: the cause the upper
    /// layers provide; TS 24.501 V19.8.0 Table 4.5.6.1: access category 7 MO_data, a service request for pending uplink user
    /// data -> mo-Data).
    pub mo_data: bool,
    /// RRCSetupRequest `establishmentCause` mt-Access (TS 24.501 V19.8.0 Table 4.5.6.1: access category 0, the response to
    /// paging -> mt-Access); takes precedence over `mo_data`.
    pub mt_access: bool,
    /// The UE has this C-RNTI (random access on the target SpCell of a reconfiguration with sync): a contention-based Msg3
    /// carries the C-RNTI MAC CE instead of a CCCH SDU (TS 38.321 V19.4.0 5.1.4: at the first RAR, "if the transmission is not
    /// being made for the CCCH logical channel: indicate to the Multiplexing and assembly entity to include a C-RNTI MAC CE in the
    /// subsequent uplink transmission"), and contention resolution is a PDCCH addressed to it (5.1.5, RA initiated by the RRC
    /// sublayer: "addressed to the C-RNTI and contains a UL grant for a new transmission"; [`RandomAccess::on_pdcch_c_rnti`]).
    pub crnti_msg3: Option<u16>,
}

fn after(now: u32, deadline: u32) -> bool {
    now.wrapping_sub(deadline) as i32 > 0
}

impl RandomAccess {
    pub fn new(params: RachParams) -> Self {
        RandomAccess {
            params,
            two_step: None,
            ra_type: RaType::FourStep,
            state: RaState::Idle,
            preamble_counter: 1,
            ramping_counter: 1,
            backoff_ms: 0,
            preamble: 0,
            selection: None,
            init: Initiation::ContentionBased { group: None, group_input: Self::empty_group_input() },
            ssb_rsrp: Vec::new(),
            pathloss_db: 0,
            pcmax_dbm: 23,
            potential_size_bits: 56,
            ra_rnti: 0,
            msgb_rnti: 0,
            tc_rnti: 0,
            msg3_sdu: None,
            ccch_sdu: None,
            group: None,
            si_rapids: Vec::new(),
            completion: None,
            out: Vec::new(),
            log: Vec::new(),
            ntn_offset_slots: 0,
            tar_slots: None,
            tar_sent: false,
            mo_data: false,
            mt_access: false,
            crnti_msg3: None,
        }
    }

    fn empty_group_input() -> GroupInput {
        GroupInput {
            group_b_configured: false,
            potential_size_bits: 0,
            size_group_a_bits: 0,
            pathloss_db: 0,
            pcmax_dbm: 0,
            target_power_dbm: 0,
            delta_preamble_db: 0,
            offset_group_b_db: 0,
            ccch: None,
        }
    }

    /// Provide the 2-step RA configuration (`RACH-ConfigCommonTwoStepRA`).
    pub fn set_two_step(&mut self, p: TwoStepParams) {
        self.two_step = Some(p);
    }

    /// Contention-based 4-step initialization (TS 38.321 5.1.1) and first resource selection.
    pub fn begin(&mut self, rng: &mut dyn FnMut() -> u32) {
        let gi = self.group_input(false);
        self.begin_with(Initiation::ContentionBased { group: None, group_input: gi }, rng);
    }

    /// The 48-bit UL-CCCH SDU RRC wants in Msg3 (RRCReestablishmentRequest, TS 38.331 5.3.7.4); call before `begin`.
    pub fn set_ccch_sdu(&mut self, sdu: Option<[u8; 6]>) {
        self.ccch_sdu = sdu;
    }

    /// Start a 4-step procedure for any initiation (PDCCH order, dedicated, BFR, SI request).
    pub fn begin_with(&mut self, init: Initiation, rng: &mut dyn FnMut() -> u32) {
        self.preamble_counter = 1;
        self.ramping_counter = 1;
        self.backoff_ms = 0;
        self.msg3_sdu = self.ccch_sdu;
        self.group = None;
        self.completion = None;
        self.ra_type = RaType::FourStep;
        self.si_rapids = match &init {
            Initiation::SiRequest { per_ssb } => per_ssb.iter().map(|p| p.1).collect(),
            _ => Vec::new(),
        };
        self.init = init;
        self.send_preamble(rng);
    }

    /// Start a 2-step procedure (TS 38.321 5.1.2a, 5.1.3a). `ccch_sdu` is the 48-bit UL CCCH SDU of the
    /// MsgA payload; `None` sends a C-RNTI MAC CE payload (not modelled here: the caller supplies the
    /// payload through `set_msga_payload`).
    pub fn begin_two_step(&mut self, init: Initiation, ccch_sdu: [u8; 6], rng: &mut dyn FnMut() -> u32) -> bool {
        if self.two_step.is_none() {
            return false;
        }
        self.preamble_counter = 1;
        self.ramping_counter = 1;
        self.backoff_ms = 0;
        self.msg3_sdu = Some(ccch_sdu);
        self.group = None;
        self.completion = None;
        self.ra_type = RaType::TwoStep;
        self.init = init;
        self.send_preamble(rng);
        true
    }

    fn group_input(&self, two_step: bool) -> GroupInput {
        let (layout, size_a, target, delta) = if two_step {
            let t = self.two_step.as_ref();
            (
                t.map(|t| t.layout),
                self.params.msg3_size_group_a_bits,
                t.map_or(0, |t| i32::from(t.target_power_dbm)),
                self.params.msg3_delta_preamble_db,
            )
        } else {
            (Some(self.params.layout), self.params.msg3_size_group_a_bits, i32::from(self.params.target_power_dbm), self.params.msg3_delta_preamble_db)
        };
        GroupInput {
            group_b_configured: layout.map_or(false, |l| l.group_a.is_some()),
            potential_size_bits: self.potential_size_bits,
            size_group_a_bits: size_a,
            pathloss_db: self.pathloss_db,
            pcmax_dbm: self.pcmax_dbm,
            target_power_dbm: target,
            delta_preamble_db: delta,
            offset_group_b_db: self.params.message_power_offset_group_b_db,
            ccch: Some(56),
        }
    }

    fn layout(&self) -> PreambleLayout {
        if self.ra_type == RaType::TwoStep {
            if let Some(t) = &self.two_step {
                return t.layout;
            }
        }
        self.params.layout
    }

    fn ramping_step(&self) -> u8 {
        match (&self.ra_type, &self.two_step) {
            (RaType::TwoStep, Some(t)) => t.ramping_step_db,
            _ => self.params.ramping_step_db,
        }
    }

    fn trans_max(&self) -> u8 {
        match (&self.ra_type, &self.two_step) {
            (RaType::TwoStep, Some(t)) => t.trans_max,
            _ => self.params.preamble_trans_max,
        }
    }

    /// RA resource selection (5.1.2 / 5.1.2a) and preamble transmission (5.1.3 / 5.1.3a).
    fn send_preamble(&mut self, rng: &mut dyn FnMut() -> u32) {
        // keep the group of the first Msg3 on retransmission (5.1.2: "Msg3 is being retransmitted")
        let two = self.ra_type == RaType::TwoStep;
        let init = match (&self.init, self.group) {
            (Initiation::ContentionBased { group_input, .. }, g) => {
                let gi = if two { self.group_input(true) } else { *group_input };
                Initiation::ContentionBased { group: g, group_input: GroupInput { potential_size_bits: self.potential_size_bits, pathloss_db: self.pathloss_db, pcmax_dbm: self.pcmax_dbm, ..gi } }
            }
            (other, _) => other.clone(),
        };
        let threshold = i16::from(self.params.rsrp_threshold_ssb.unwrap_or(0));
        // without rsrp-ThresholdSSB every SSB qualifies: use a threshold below any reported value
        let (rsrp, thr): (Vec<(u8, i16)>, i16) = if self.params.rsrp_threshold_ssb.is_none() || self.ssb_rsrp.is_empty() {
            (self.params.ssbs.iter().map(|&s| (s, 0)).collect(), -1)
        } else {
            (self.ssb_rsrp.clone(), threshold)
        };
        let sel = match ra_proc::select_resources(&init, &self.layout(), &self.params.ssbs, &rsrp, thr, rng) {
            Ok(Some(s)) => s,
            _ => {
                self.log.push("mac: no SSB/preamble available for random access".into());
                self.state = RaState::Failed;
                return;
            }
        };
        if sel.group.is_some() && self.group.is_none() {
            self.group = sel.group;
        }
        self.preamble = sel.preamble;
        self.selection = Some(sel.clone());
        let ramp = u16::from(self.ramping_counter - 1) * u16::from(self.ramping_step());
        self.out.push(
            RadioItem::new(ItemKind::UlPrach, Vec::new())
                .with_flags(self.preamble)
                .with_rnti(u16::from(sel.ssb))
                .with_info(u32::from(self.ramping_counter)),
        );
        if two {
            // MsgA payload on the PUSCH occasion mapped to this preamble (TS 38.213 8.1A): the CCCH SDU
            // MAC PDU, `flags = 1` marks it as MsgA (not Msg3)
            if let (Some(sdu), Some(t)) = (self.msg3_sdu, &self.two_step) {
                if let Some(tb) = encode_msg3(&sdu, t.msga_tb_bytes) {
                    self.out.push(RadioItem::new(ItemKind::UlCcch, tb).with_flags(1).with_info(t.msga_tb_bytes as u32));
                }
            }
        }
        self.log.push(format!(
            "mac: PRACH preamble {} sent (attempt {}/{}, SSB {}, {}, target {} dBm + {} dB ramp)",
            self.preamble,
            self.preamble_counter,
            self.trans_max(),
            sel.ssb,
            if two { "MsgA" } else { "Msg1" },
            match (&self.two_step, two) {
                (Some(t), true) => t.target_power_dbm,
                _ => self.params.target_power_dbm,
            },
            ramp
        ));
        self.state = RaState::AwaitPrachSent;
    }

    pub fn on_prach_sent(&mut self, it: &RadioItem) {
        if self.state != RaState::AwaitPrachSent {
            return;
        }
        let (s, t, f, c) = (it.info as u8, (it.info >> 8) as u8, (it.info >> 16) as u8, (it.info >> 24) as u8);
        let Some(r) = ra_rnti(s, t, f, c) else {
            self.log.push("mac: L1 reported an invalid PRACH occasion".into());
            return;
        };
        self.ra_rnti = r;
        self.msgb_rnti = msgb_rnti(s, t, f, c).unwrap_or(0);
        let window = match (&self.ra_type, &self.two_step) {
            (RaType::TwoStep, Some(t)) => t.msgb_window_slots,
            _ => self.params.response_window_slots,
        };
        self.state = RaState::AwaitRar { until: it.slot.wrapping_add(self.ntn_offset_slots).wrapping_add(window) };
    }

    /// DL RAR (4-step) or MsgB (2-step, addressed to the MsgB-RNTI).
    pub fn on_rar(&mut self, it: &RadioItem, rng: &mut dyn FnMut() -> u32) -> Option<RaOutcome> {
        let RaState::AwaitRar { until } = self.state else { return None };
        if after(it.slot, until) {
            return None;
        }
        if self.ra_type == RaType::TwoStep {
            if it.rnti != self.msgb_rnti {
                return None;
            }
            return self.on_msgb(it, rng);
        }
        if it.rnti != self.ra_rnti {
            return None;
        }
        let si = self.si_rapids.clone();
        let subs = match ra_proc::parse_rar_pdu(&it.payload, &|r| si.contains(&r)) {
            Ok(p) => p,
            Err(e) => {
                self.log.push(format!("mac: RAR discarded: {e:?}"));
                return None;
            }
        };
        // BI (6.1.5: first subPDU): PREAMBLE_BACKOFF = BI value * SCALING_FACTOR_BI (1 unless prioritised)
        self.backoff_ms = 0;
        for s in &subs {
            if let RarSub::Bi(bi) = s {
                if let Some(ms) = backoff_ms(*bi) {
                    self.backoff_ms = ms;
                }
            }
        }
        let mine = subs.iter().find_map(|s| match s {
            RarSub::RapidOnly(r) if *r == self.preamble => Some(None),
            RarSub::Rapid { rapid, rar } if *rapid == self.preamble => Some(Some(*rar)),
            _ => None,
        });
        let Some(found) = mine else { return None }; // RAPID mismatch: keep monitoring
        let Some(g) = found else {
            // RAPID-only subPDU: acknowledgement of the SI request (5.1.4)
            self.log.push(format!("mac: RAR with RAPID {} only: SI request acknowledged", self.preamble));
            self.completion = Some(RaCompletion::SiRequestAck);
            self.state = RaState::Done;
            return None;
        };
        let g = RarGrant { ta_command: g.ta_command, ul_grant: g.ul_grant, temporary_c_rnti: g.temporary_c_rnti };
        self.accept_grant(it, g, rng)
    }

    /// A RAR/fallbackRAR matched the preamble: TA, grant, then Msg3 (contention-based) or completion.
    fn accept_grant(&mut self, it: &RadioItem, g: RarGrant, rng: &mut dyn FnMut() -> u32) -> Option<RaOutcome> {
        let tbs = it.info as usize;
        self.log.push(format!(
            "mac: RAR received (RAPID {}, TA {}, UL grant {:#09x} = {} bytes, TC-RNTI {:#06x})",
            self.preamble, g.ta_command, g.ul_grant, tbs, g.temporary_c_rnti
        ));
        // Timing advance (TS 38.321 5.2): applied by L1.
        self.out.push(RadioItem::new(ItemKind::UlTimingAdvance, Vec::new()).with_rnti(g.temporary_c_rnti).with_info(u32::from(g.ta_command)));
        if self.selection.as_ref().map_or(false, |s| s.contention_free) {
            // preamble not selected among the contention-based ones: successfully completed (5.1.4)
            self.log.push("mac: contention-free random access completed".into());
            self.completion = Some(RaCompletion::ContentionFree { grant: g });
            self.state = RaState::Done;
            return None;
        }
        self.tc_rnti = g.temporary_c_rnti;
        if let Some(c) = self.crnti_msg3 {
            // not for the CCCH logical channel: Msg3 = the C-RNTI MAC CE (TS 38.321 V19.4.0 5.1.4, LCID 58 of Table 6.2.1-2)
            use crate::mac::ce::{MacCe, MacDir};
            use crate::mac::pdu::{build_pdu, SubPdu};
            let Ok(tb) = build_pdu(MacDir::Ul, &[SubPdu::Ce(MacCe::CRnti(c))], tbs) else {
                self.log.push(format!("mac: UL grant of {tbs} bytes cannot carry the C-RNTI MAC CE"));
                return self.fail_attempt(it.slot, rng);
            };
            self.out.push(RadioItem::new(ItemKind::UlCcch, tb).with_rnti(self.tc_rnti).with_info(tbs as u32).with_slot(it.slot));
            self.log.push(format!("mac: Msg3 sent (C-RNTI MAC CE {c:#06x}, {tbs} byte TB)"));
            self.state = RaState::AwaitContention { until: it.slot.wrapping_add(self.ntn_offset_slots).wrapping_add(self.params.contention_timer_slots) };
            return None;
        }
        if self.msg3_sdu.is_none() {
            // First Msg3 of this procedure: obtain the CCCH SDU from RRC.
            let mut id = u64::from(rng() & 0x7f) << 32;
            id |= u64::from(rng());
            let cause = if self.mt_access {
                RrcEstablishmentCause::MobileTerminatedAccess
            } else if self.mo_data {
                RrcEstablishmentCause::MobileOriginatedData
            } else {
                RrcEstablishmentCause::MobileOriginatedSignalling
            };
            match encode_rrc_setup_request(id, cause) {
                Ok(b) if b.bytes.len() == 6 => self.msg3_sdu = Some(b.bytes.try_into().unwrap()),
                _ => {
                    self.log.push("rrc: RRCSetupRequest encoding failed".into());
                    return self.fail_attempt(it.slot, rng);
                }
            }
        }
        let sdu = self.msg3_sdu.unwrap();
        let Some(mut tb) = encode_msg3(&sdu, tbs) else {
            self.log.push(format!("mac: UL grant of {tbs} bytes cannot carry Msg3 (56 bits needed)"));
            return self.fail_attempt(it.slot, rng);
        };
        if let Some(ta_slots) = self.tar_slots {
            // UL ordering of 6.1.2: the CCCH SDU, then the CE, then padding (crate::mac::pdu::build_pdu)
            use crate::mac::ce::{MacCe, MacDir};
            use crate::mac::pdu::{build_pdu, SubPdu};
            if tbs >= 7 + crate::mac::ta_report::TA_REPORT_CE_OCTETS {
                if let Ok(t) = build_pdu(MacDir::Ul, &[SubPdu::Ce(MacCe::Ccch48(sdu)), SubPdu::Ce(MacCe::TimingAdvanceReport { ta_slots })], tbs) {
                    tb = t;
                    self.tar_sent = true;
                    self.log.push(format!("{TA_REPORT_LOG} ({ta_slots} slots) in Msg3"));
                }
            }
        }
        self.out.push(RadioItem::new(ItemKind::UlCcch, tb).with_rnti(self.tc_rnti).with_info(tbs as u32).with_slot(it.slot));
        self.log.push(format!("mac: Msg3 sent ({}, {tbs} byte TB)", if self.ccch_sdu.is_some() { "CCCH SDU from RRC" } else { "RRCSetupRequest" }));
        self.state = RaState::AwaitContention { until: it.slot.wrapping_add(self.ntn_offset_slots).wrapping_add(self.params.contention_timer_slots) };
        None
    }

    /// MsgB (TS 38.321 5.1.4a): BI, fallbackRAR (continue as 4-step with Msg3 = MsgA payload) or
    /// successRAR with a matching contention resolution identity.
    fn on_msgb(&mut self, it: &RadioItem, rng: &mut dyn FnMut() -> u32) -> Option<RaOutcome> {
        let pdu = match ra_proc::parse_msgb_pdu(&it.payload) {
            Ok(p) => p,
            Err(e) => {
                self.log.push(format!("mac: MSGB discarded: {e:?}"));
                return None;
            }
        };
        self.backoff_ms = 0;
        for s in &pdu.subs {
            if let MsgbSub::Bi(bi) = s {
                if let Some(ms) = backoff_ms(*bi) {
                    self.backoff_ms = ms;
                }
            }
        }
        for s in &pdu.subs {
            match s {
                MsgbSub::FallbackRar { rapid, rar } if *rapid == self.preamble => {
                    self.log.push("mac: MSGB fallbackRAR: continuing with Msg3".into());
                    let g = RarGrant { ta_command: rar.ta_command, ul_grant: rar.ul_grant, temporary_c_rnti: rar.temporary_c_rnti };
                    // contention-based: the MsgA payload becomes the Msg3 buffer (already in msg3_sdu)
                    self.ra_type = RaType::FourStep;
                    return self.accept_grant(it, g, rng);
                }
                MsgbSub::SuccessRar { rar, .. } if Some(rar.contention_resolution_id) == self.msg3_sdu => {
                    self.out.push(RadioItem::new(ItemKind::UlTimingAdvance, Vec::new()).with_rnti(rar.c_rnti).with_info(u32::from(rar.ta_command)));
                    self.log.push(format!("mac: MSGB successRAR (C-RNTI {:#06x}, TA {})", rar.c_rnti, rar.ta_command));
                    let m = parse_msg4(&pdu.tail).unwrap_or_default();
                    return match m.dl_ccch_sdu.as_deref().map(decode_initial_rrc_setup) {
                        Some(Ok(setup)) => {
                            self.state = RaState::Done;
                            self.log.push(format!("rrc: RRCSetup received in MSGB (transaction {})", setup.transaction_identifier));
                            Some(RaOutcome::Connected { c_rnti: rar.c_rnti, setup })
                        }
                        _ => {
                            self.completion = Some(RaCompletion::TwoStepSuccess { c_rnti: rar.c_rnti });
                            self.state = RaState::Done;
                            None
                        }
                    };
                }
                _ => {}
            }
        }
        None
    }

    /// PDCCH on the recovery search space addressed to the C-RNTI (beam failure recovery, 5.1.4).
    pub fn on_bfr_pdcch(&mut self) {
        if matches!(self.init, Initiation::BeamFailure { .. }) && self.selection.as_ref().map_or(false, |s| s.contention_free) {
            if let RaState::AwaitRar { .. } = self.state {
                self.completion = Some(RaCompletion::BeamFailureRecovered);
                self.state = RaState::Done;
            }
        }
    }

    /// A downlink transmission addressed to the C-RNTI while the ra-ContentionResolutionTimer runs after a Msg3 with the C-RNTI MAC
    /// CE (TS 38.321 V19.4.0 5.1.5, RA initiated by RRC): contention resolution successful, TEMPORARY_C-RNTI discarded, procedure
    /// completed ([`RaCompletion::CrntiResolved`]). Deviation: the item radio has no PDCCH / DCI; any DL-SCH item on the C-RNTI
    /// stands for "the PDCCH transmission is addressed to the C-RNTI and contains a UL grant for a new transmission" (the item
    /// radio's uplink needs no grant). Returns true when it resolved the contention.
    pub fn on_pdcch_c_rnti(&mut self, it: &RadioItem) -> bool {
        let (Some(c), RaState::AwaitContention { until }) = (self.crnti_msg3, self.state) else { return false };
        if it.rnti != c || after(it.slot, until) {
            return false;
        }
        self.log.push(format!("mac: contention resolution successful: PDCCH addressed to the C-RNTI {c:#06x} (Msg3 carried the C-RNTI MAC CE)"));
        self.completion = Some(RaCompletion::CrntiResolved { c_rnti: c });
        self.state = RaState::Done;
        true
    }

    /// Msg4 (DL-SCH on TC-RNTI) during contention resolution (5.1.5).
    pub fn on_msg4(&mut self, it: &RadioItem, rng: &mut dyn FnMut() -> u32) -> Option<RaOutcome> {
        let RaState::AwaitContention { until } = self.state else { return None };
        if it.rnti != self.tc_rnti {
            return None;
        }
        if after(it.slot, until) {
            return self.tick(it.slot, rng);
        }
        let m = match parse_msg4(&it.payload) {
            Ok(m) => m,
            Err(e) => {
                self.log.push(format!("mac: Msg4 undecodable: {e:?}"));
                return None;
            }
        };
        let Some(id) = m.contention_resolution_identity else { return None };
        // Compare with the first 48 bits of the CCCH SDU sent in Msg3.
        if Some(id) != self.msg3_sdu {
            self.log.push("mac: contention resolution failed (UE Contention Resolution Identity mismatch); TC-RNTI discarded".into());
            return self.fail_attempt(it.slot, rng);
        }
        if let Some(ta) = m.timing_advance_command {
            self.log.push(format!("mac: Msg4 TA command CE {}", ta & 0x3f));
            // 6-bit command (TS 38.321 6.1.3.4): L1 adjusts N_TA from uplink slot n + k + 1 (TS 38.213 4.2).
            self.out.push(RadioItem::new(ItemKind::UlTimingAdvance, Vec::new()).with_rnti(self.tc_rnti).with_flags(1).with_info(u32::from(ta & 0x3f)));
        }
        self.log.push(format!("mac: Msg4 contention resolved (TC-RNTI {:#06x} becomes C-RNTI)", self.tc_rnti));
        if !self.si_rapids.is_empty() {
            self.completion = Some(RaCompletion::SiRequestAck);
            self.state = RaState::Done;
            return None;
        }
        let Some(sdu) = m.dl_ccch_sdu else {
            if self.ccch_sdu.is_some() {
                // RRCReestablishmentRequest: contention resolution only, RRCReestablishment follows on SRB1
                self.state = RaState::Done;
                return Some(RaOutcome::Resolved { c_rnti: self.tc_rnti });
            }
            self.log.push("rrc: Msg4 carries no DL-CCCH SDU".into());
            return self.fail_attempt(it.slot, rng);
        };
        match decode_initial_rrc_setup(&sdu) {
            Ok(setup) => {
                self.state = RaState::Done;
                self.log.push(format!("rrc: RRCSetup received (transaction {}, SRB1 default configuration)", setup.transaction_identifier));
                Some(RaOutcome::Connected { c_rnti: self.tc_rnti, setup })
            }
            Err(e) => {
                self.log.push(format!("rrc: RRCSetup rejected: {e:?}"));
                self.fail_attempt(it.slot, rng)
            }
        }
    }

    /// Advance time: RAR / MsgB window, contention timer, backoff expiry.
    pub fn tick(&mut self, now: u32, rng: &mut dyn FnMut() -> u32) -> Option<RaOutcome> {
        match self.state {
            RaState::AwaitRar { until } if after(now, until) => {
                self.log.push(format!("mac: RAR window expired without a matching RAR (attempt {})", self.preamble_counter));
                self.fail_attempt(now, rng)
            }
            RaState::AwaitContention { until } if after(now, until) => {
                self.log.push("mac: ra-ContentionResolutionTimer expired".into());
                self.fail_attempt(now, rng)
            }
            RaState::Backoff { until } if after(now, until) => {
                self.send_preamble(rng);
                None
            }
            _ => None,
        }
    }

    /// RAR/MsgB reception or contention resolution not successful (5.1.4/5.1.4a/5.1.5):
    /// count the attempt, then backoff and retransmit (or fall back from 2-step to 4-step), or give up.
    fn fail_attempt(&mut self, now: u32, rng: &mut dyn FnMut() -> u32) -> Option<RaOutcome> {
        self.preamble_counter += 1;
        if self.preamble_counter == self.trans_max().saturating_add(1) {
            self.state = RaState::Failed;
            self.log.push(format!("mac: random access problem after {} preamble transmissions", self.trans_max()));
            return Some(RaOutcome::Problem);
        }
        self.ramping_counter += 1;
        if self.ra_type == RaType::TwoStep {
            if let Some(max) = self.two_step.as_ref().and_then(|t| t.msga_trans_max) {
                if self.preamble_counter == max.saturating_add(1) {
                    // 5.1.4a: RA_TYPE -> 4-stepRA, Msg3 buffer takes the MsgA payload (msg3_sdu), explicit
                    // 2-step resources are discarded, resource selection restarts as in 5.1.2
                    self.log.push(format!("mac: msgA-TransMax reached after {max} MsgA attempts: falling back to 4-step RA"));
                    self.ra_type = RaType::FourStep;
                    self.group = None;
                    self.send_preamble(rng);
                    return None;
                }
            }
        }
        let wait_ms = rng() % (u32::from(self.backoff_ms) + 1);
        self.log.push(format!("mac: backoff {wait_ms} ms before preamble retransmission"));
        let until = now.wrapping_add(wait_ms * SLOTS_PER_MS);
        self.state = RaState::Backoff { until };
        if wait_ms == 0 {
            self.send_preamble(rng);
        }
        None
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::mac::{
        compute_ra_rnti, decode_msg3_ccch_mac_pdu, encode_msg3_ccch_mac_pdu, encode_msg4_mac_pdu, encode_random_access_response_transport_block,
        RandomAccessResponse,
    };
    use crate::phy::decode_rrc_setup_request;
    use crate::phy::{encode_initial_rrc_setup, MasterInformationBlock};

    fn params() -> RachParams {
        RachParams { preamble_trans_max: 3, ramping_step_db: 2, response_window_slots: 8, contention_timer_slots: 128, layout: PreambleLayout { total: 64, n: SsbPerRo::ONE, cb_per_ssb: 64, group_a: None }, msg3_size_group_a_bits: u32::MAX, message_power_offset_group_b_db: 0, msg3_delta_preamble_db: 0, rsrp_threshold_ssb: None, ssbs: vec![0], target_power_dbm: -100, prach_configuration_index: 67 }
    }

    fn rng() -> impl FnMut() -> u32 {
        let mut x = 0x1234_5678u32;
        move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        }
    }

    #[test]
    fn ra_rnti_matches_mac_rs() {
        for (s, t, f, c) in [(0, 19, 0, 0), (10, 79, 7, 1), (3, 0, 2, 0)] {
            assert_eq!(ra_rnti(s, t, f, c), compute_ra_rnti(s, t, f, c));
        }
        assert_eq!(ra_rnti(14, 0, 0, 0), None);
    }

    #[test]
    fn mib_matches_phy_encoder() {
        let m = MasterInformationBlock {
            system_frame_number: 0,
            common_subcarrier_spacing: crate::phy::CommonSubcarrierSpacing::Khz30,
            ssb_subcarrier_offset: 8,
            dmrs_type_a_position: crate::phy::DmrsTypeAPosition::Symbol2,
            pdcch_config_sib1: crate::phy::PdcchConfigSib1 { control_resource_set_zero: 3, search_space_zero: 5 },
            cell_barred: false,
            intra_frequency_reselection_allowed: true,
            spare: 0,
        };
        let bits = m.encode_bcch_bch().unwrap();
        let tb = crate::ran_core::pack_mib_bits(&bits);
        let d = decode_mib(&tb).unwrap();
        assert!(d.scs_common_30khz && !d.cell_barred && d.intra_freq_reselection_allowed);
        assert_eq!((d.ssb_subcarrier_offset, d.coreset_zero, d.search_space_zero), (8, 3, 5));
        let mut barred = tb;
        barred[2] ^= 0b0000_0100; // cellBarred bit 21
        assert!(decode_mib(&barred).unwrap().cell_barred);
    }

    #[test]
    fn rar_msg3_msg4_codecs_match_mac_rs() {
        let rar = RandomAccessResponse { rapid: 17, timing_advance_command: 1234, uplink_grant: 0x0123456, temporary_c_rnti: 0x4a5b };
        let tb = encode_random_access_response_transport_block(rar, 8 * 40).unwrap();
        let p = parse_rar(&tb, 17).unwrap();
        let g = p.grant.unwrap();
        assert_eq!((g.ta_command, g.ul_grant, g.temporary_c_rnti), (1234, 0x0123456, 0x4a5b));
        assert!(parse_rar(&tb, 18).unwrap().grant.is_none());
        // BI subPDU + two RAPID subPDUs, each subheader followed by its MAC RAR (Figure 6.1.5-3).
        let mut multi = vec![0x80 | 6, 0x80 | 0x40 | 5];
        multi.extend_from_slice(&[0, 0, 0, 0, 0, 0xaa, 0xbb]);
        multi.push(0x40 | 17);
        multi.extend_from_slice(&tb[1..8]);
        let p = parse_rar(&multi, 17).unwrap();
        assert_eq!(p.backoff_indicator, Some(6));
        assert_eq!(p.grant.unwrap().ta_command, 1234);
        // Msg3
        let sdu = encode_rrc_setup_request(0x5a_1234_5678, RrcEstablishmentCause::MobileOriginatedSignalling).unwrap().bytes;
        let sdu: [u8; 6] = sdu.try_into().unwrap();
        let m3 = encode_msg3(&sdu, 100).unwrap();
        assert_eq!(m3, encode_msg3_ccch_mac_pdu(&sdu, 800).unwrap());
        assert_eq!(decode_msg3_ccch_mac_pdu(&m3).unwrap(), sdu);
        assert_eq!(decode_rrc_setup_request(&sdu).unwrap().ue_identity, crate::phy::InitialUeIdentity::RandomValue(0x5a_1234_5678));
        // Msg4
        let setup = encode_initial_rrc_setup(0, 0).unwrap().bytes;
        let m4 = encode_msg4_mac_pdu(sdu, &setup, 8 * 80).unwrap();
        let p = parse_msg4(&m4).unwrap();
        assert_eq!(p.contention_resolution_identity, Some(sdu));
        assert_eq!(p.dl_ccch_sdu.as_deref(), Some(&setup[..]));
        assert!(decode_initial_rrc_setup(&setup).is_ok());
    }

    fn rar_item(ra: &RandomAccess, preamble: u8, slot: u32, tc: u16) -> RadioItem {
        let rar = RandomAccessResponse { rapid: preamble, timing_advance_command: 31, uplink_grant: 0x100, temporary_c_rnti: tc };
        RadioItem::new(ItemKind::DlRar, encode_random_access_response_transport_block(rar, 8 * 40).unwrap()).with_rnti(ra.ra_rnti).with_slot(slot).with_info(60)
    }

    fn prach_sent(slot: u32) -> RadioItem {
        RadioItem::new(ItemKind::DlPrachSent, vec![]).with_slot(slot).with_info(19 << 8)
    }

    #[test]
    fn happy_path_and_power_ramping() {
        let mut r = rng();
        let mut ra = RandomAccess::new(params());
        ra.begin(&mut r);
        assert_eq!(ra.out.len(), 1);
        let pre = ra.out[0].flags;
        ra.on_prach_sent(&prach_sent(100));
        // window expires: retransmit with ramping counter 2
        ra.out.clear();
        assert!(ra.tick(109, &mut r).is_none());
        assert_eq!(ra.preamble_counter, 2);
        assert_eq!(ra.out.len(), 1, "retransmitted immediately with BI 0 ms: {:?}", ra.state);
        assert_eq!(ra.out[0].info, 2, "power ramping counter");
        let pre2 = ra.out[0].flags;
        let _ = (pre, pre2);
        ra.on_prach_sent(&prach_sent(120));
        let it = rar_item(&ra, pre2, 123, 0x4601);
        ra.out.clear();
        ra.on_rar(&it, &mut r);
        assert!(ra.out.iter().any(|o| o.kind == ItemKind::UlTimingAdvance && o.info == 31));
        let msg3 = ra.out.iter().find(|o| o.kind == ItemKind::UlCcch).unwrap().clone();
        assert_eq!(msg3.payload.len(), 60);
        let sdu = decode_msg3_ccch_mac_pdu(&msg3.payload).unwrap();
        let m4 = encode_msg4_mac_pdu(sdu, &encode_initial_rrc_setup(1, 0).unwrap().bytes, 8 * 80).unwrap();
        let out = ra.on_msg4(&RadioItem::new(ItemKind::DlCcch, m4).with_rnti(0x4601).with_slot(130), &mut r);
        assert!(matches!(out, Some(RaOutcome::Connected { c_rnti: 0x4601, .. })));
        assert_eq!(ra.state, RaState::Done);
    }

    #[test]
    fn gives_up_after_preamble_trans_max_plus_one() {
        let mut r = rng();
        let mut ra = RandomAccess::new(params());
        ra.begin(&mut r);
        let mut now = 0;
        let mut outcome = None;
        for _ in 0..10 {
            ra.on_prach_sent(&prach_sent(now));
            now += 20;
            if let Some(o) = ra.tick(now, &mut r) {
                outcome = Some(o);
                break;
            }
        }
        assert_eq!(outcome, Some(RaOutcome::Problem));
        assert_eq!(ra.state, RaState::Failed);
        let sent = ra.log.iter().filter(|l| l.contains("PRACH preamble")).count();
        assert_eq!(sent, 3, "counter reaches preambleTransMax+1 after 3 transmissions: {:?}", ra.log);
    }

    #[test]
    fn contention_mismatch_restarts_with_same_msg3() {
        let mut r = rng();
        let mut ra = RandomAccess::new(params());
        ra.begin(&mut r);
        let pre = ra.out[0].flags;
        ra.on_prach_sent(&prach_sent(10));
        ra.on_rar(&rar_item(&ra, pre, 12, 0x4601), &mut r);
        let m3 = ra.out.iter().find(|o| o.kind == ItemKind::UlCcch).unwrap().payload.clone();
        ra.out.clear();
        let wrong = encode_msg4_mac_pdu([9; 6], &encode_initial_rrc_setup(0, 0).unwrap().bytes, 8 * 80).unwrap();
        assert!(ra.on_msg4(&RadioItem::new(ItemKind::DlCcch, wrong).with_rnti(0x4601).with_slot(14), &mut r).is_none());
        assert_eq!(ra.out.len(), 1, "preamble retransmitted");
        assert_eq!(ra.out[0].kind, ItemKind::UlPrach);
        ra.on_prach_sent(&prach_sent(20));
        let pre2 = ra.out[0].flags;
        ra.out.clear();
        ra.on_rar(&rar_item(&ra, pre2, 22, 0x4602), &mut r);
        assert_eq!(ra.out.iter().find(|o| o.kind == ItemKind::UlCcch).unwrap().payload, m3, "Msg3 buffer persists");
    }

    // ------------------------------------------------------------ WP-22 procedures

    use crate::ra_proc::{encode_msgb_pdu, encode_rar_pdu, Group, MsgbPdu, SuccessRar};

    fn rar_bytes(subs: &[RarSub], tb: usize) -> Vec<u8> {
        encode_rar_pdu(subs, tb).unwrap()
    }

    fn rar_it(ra: &RandomAccess, tb: Vec<u8>, slot: u32) -> RadioItem {
        RadioItem::new(ItemKind::DlRar, tb).with_rnti(ra.ra_rnti).with_slot(slot).with_info(60)
    }

    #[test]
    fn rar_without_matching_rapid_keeps_monitoring_and_bi_sets_backoff() {
        let mut r = rng();
        let mut ra = RandomAccess::new(params());
        ra.begin(&mut r);
        let pre = ra.out[0].flags;
        ra.on_prach_sent(&prach_sent(10));
        let other = (pre + 1) % 64;
        let pdu = rar_bytes(&[RarSub::Bi(4), RarSub::Rapid { rapid: other, rar: ra_proc::MacRar { ta_command: 1, ul_grant: 1, temporary_c_rnti: 9 } }], 40);
        ra.on_rar(&rar_it(&ra, pdu, 12), &mut r);
        assert!(matches!(ra.state, RaState::AwaitRar { .. }), "other UE's RAR: still waiting");
        assert_eq!(ra.backoff_ms, 40, "BI 4 = 40 ms (Table 7.2-1)");
        // window expiry now backs off at most 40 ms = 80 slots
        ra.out.clear();
        ra.tick(10 + 8 + 1, &mut r);
        assert_eq!(ra.preamble_counter, 2);
        assert!(matches!(ra.state, RaState::Backoff { .. }) || ra.out.len() == 1);
    }

    #[test]
    fn si_request_is_acknowledged_by_a_rapid_only_subpdu() {
        let mut r = rng();
        let mut ra = RandomAccess::new(params());
        ra.begin_with(Initiation::SiRequest { per_ssb: vec![(0, 60)] }, &mut r);
        assert_eq!((ra.out[0].flags, ra.out[0].rnti), (60, 0));
        ra.on_prach_sent(&prach_sent(10));
        // no MAC RAR: only E/T/RAPID with RAPID 60
        let pdu = rar_bytes(&[RarSub::RapidOnly(60)], 0);
        assert_eq!(pdu, vec![0x40 | 60]);
        ra.out.clear();
        ra.on_rar(&rar_it(&ra, pdu, 11), &mut r);
        assert_eq!(ra.completion, Some(RaCompletion::SiRequestAck));
        assert_eq!(ra.state, RaState::Done);
        assert!(ra.out.is_empty(), "no Msg3 for an SI request ack");
    }

    #[test]
    fn contention_free_pdcch_order_completes_without_msg3() {
        let mut r = rng();
        let mut ra = RandomAccess::new(params());
        ra.begin_with(Initiation::PdcchOrder { preamble: 23, ssb: 0 }, &mut r);
        assert_eq!(ra.out[0].flags, 23);
        ra.on_prach_sent(&prach_sent(10));
        ra.out.clear();
        ra.on_rar(&rar_item(&ra, 23, 12, 0x4601), &mut r);
        assert!(matches!(ra.completion, Some(RaCompletion::ContentionFree { grant }) if grant.temporary_c_rnti == 0x4601 && grant.ta_command == 31));
        assert_eq!(ra.state, RaState::Done);
        assert!(ra.out.iter().all(|o| o.kind != ItemKind::UlCcch), "no Msg3");
        assert!(ra.out.iter().any(|o| o.kind == ItemKind::UlTimingAdvance));
    }

    #[test]
    fn beam_failure_recovery_completes_on_pdcch_to_c_rnti() {
        let mut r = rng();
        let mut p = params();
        p.ssbs = vec![0, 1, 2];
        p.rsrp_threshold_ssb = Some(40);
        let mut ra = RandomAccess::new(p);
        ra.ssb_rsrp = vec![(0, 10), (1, 50), (2, 45)];
        ra.begin_with(Initiation::BeamFailure { candidates: vec![(1, 50), (2, 51)], timer_ok: true }, &mut r);
        assert_eq!((ra.out[0].flags, ra.out[0].rnti), (50, 1), "contention-free preamble of the first candidate beam above the threshold");
        ra.on_prach_sent(&prach_sent(10));
        ra.on_bfr_pdcch();
        assert_eq!(ra.completion, Some(RaCompletion::BeamFailureRecovered));
        assert_eq!(ra.state, RaState::Done);
    }

    #[test]
    fn group_b_is_chosen_for_large_msg3_and_kept_across_retries() {
        let mut r = rng();
        let mut p = params();
        p.layout = PreambleLayout { total: 64, n: SsbPerRo::ONE, cb_per_ssb: 32, group_a: Some(16) };
        p.msg3_size_group_a_bits = 56; // CCCH 48 bits + subheader 8 = 56: not greater
        p.message_power_offset_group_b_db = 0;
        let mut ra = RandomAccess::new(p.clone());
        ra.potential_size_bits = 400;
        ra.pathloss_db = 60;
        ra.begin(&mut r);
        let first = ra.out[0].flags;
        assert!((16..32).contains(&first), "group B = preambles 16..32, got {first}");
        assert_eq!(ra.selection.as_ref().unwrap().group, Some(Group::B));
        // a retry stays in group B
        ra.on_prach_sent(&prach_sent(10));
        ra.out.clear();
        ra.tick(10 + 9, &mut r);
        assert!((16..32).contains(&ra.out[0].flags));
        // CCCH only, small size: group A
        let mut ra = RandomAccess::new(p);
        ra.potential_size_bits = 56;
        ra.begin(&mut r);
        assert!(ra.out[0].flags < 16);
    }

    fn two_step() -> TwoStepParams {
        TwoStepParams {
            layout: PreambleLayout { total: 64, n: SsbPerRo::ONE, cb_per_ssb: 20, group_a: None },
            trans_max: 6,
            msga_trans_max: Some(2),
            ramping_step_db: 2,
            msgb_window_slots: 20,
            target_power_dbm: -96,
            msga_tb_bytes: 64,
        }
    }

    fn msgb_item(ra: &RandomAccess, pdu: &MsgbPdu, slot: u32) -> RadioItem {
        RadioItem::new(ItemKind::DlRar, encode_msgb_pdu(pdu, 0).unwrap()).with_rnti(ra.msgb_rnti).with_slot(slot).with_info(60)
    }

    #[test]
    fn two_step_success_rar_with_rrc_setup_connects_without_msg3() {
        let mut r = rng();
        let mut ra = RandomAccess::new(params());
        ra.set_two_step(two_step());
        let sdu = encode_rrc_setup_request(0x1234_5678_9a, RrcEstablishmentCause::MobileOriginatedSignalling).unwrap().bytes;
        let sdu: [u8; 6] = sdu.try_into().unwrap();
        assert!(ra.begin_two_step(Initiation::ContentionBased { group: None, group_input: RandomAccess::empty_group_input() }, sdu, &mut r));
        // MsgA = PRACH preamble from the 2-step partition (0..20) + payload on the PUSCH occasion
        assert_eq!(ra.out[0].kind, ItemKind::UlPrach);
        assert!(ra.out[0].flags < 20);
        let payload = &ra.out[1];
        assert_eq!((payload.kind, payload.flags, payload.payload.len()), (ItemKind::UlCcch, 1, 64));
        assert_eq!(decode_msg3_ccch_mac_pdu(&payload.payload).unwrap(), sdu);
        ra.on_prach_sent(&prach_sent(10));
        assert_eq!(ra.msgb_rnti, ra.ra_rnti + 14 * 80 * 8 * 2, "MsgB-RNTI adds 14*80*8*2");
        let setup = encode_initial_rrc_setup(2, 0).unwrap().bytes;
        // successRAR + DL-CCCH SDU subPDU (LCID 0, 8-bit L)
        let mut tail = vec![0x00, setup.len() as u8];
        tail.extend_from_slice(&setup);
        let pdu = MsgbPdu {
            subs: vec![MsgbSub::SuccessRar { rar: SuccessRar { contention_resolution_id: sdu, channel_access_cpext: 0, tpc: 1, harq_feedback_timing: 2, pucch_resource_indicator: 3, ta_command: 77, c_rnti: 0x5001 }, sdu_follow: true }],
            tail,
        };
        ra.out.clear();
        let out = ra.on_rar(&msgb_item(&ra, &pdu, 14), &mut r);
        assert!(matches!(out, Some(RaOutcome::Connected { c_rnti: 0x5001, .. })), "{:?} {:?}", out, ra.log);
        assert!(ra.out.iter().any(|o| o.kind == ItemKind::UlTimingAdvance && o.info == 77));
        assert_eq!(ra.state, RaState::Done);
        // a successRAR with another UE's identity is ignored
        let mut ra2 = RandomAccess::new(params());
        ra2.set_two_step(two_step());
        ra2.begin_two_step(Initiation::ContentionBased { group: None, group_input: RandomAccess::empty_group_input() }, sdu, &mut r);
        ra2.on_prach_sent(&prach_sent(10));
        let other = MsgbPdu { subs: vec![MsgbSub::SuccessRar { rar: SuccessRar { contention_resolution_id: [9; 6], channel_access_cpext: 0, tpc: 0, harq_feedback_timing: 0, pucch_resource_indicator: 0, ta_command: 1, c_rnti: 1 }, sdu_follow: false }], tail: vec![] };
        assert!(ra2.on_rar(&msgb_item(&ra2, &other, 14), &mut r).is_none());
        assert!(matches!(ra2.state, RaState::AwaitRar { .. }));
    }

    #[test]
    fn two_step_fallback_rar_continues_as_four_step_msg3_with_the_msga_payload() {
        let mut r = rng();
        let mut ra = RandomAccess::new(params());
        ra.set_two_step(two_step());
        let sdu = [1, 2, 3, 4, 5, 6];
        ra.begin_two_step(Initiation::ContentionBased { group: None, group_input: RandomAccess::empty_group_input() }, sdu, &mut r);
        let pre = ra.out[0].flags;
        ra.on_prach_sent(&prach_sent(10));
        let pdu = MsgbPdu { subs: vec![MsgbSub::Bi(2), MsgbSub::FallbackRar { rapid: pre, rar: ra_proc::MacRar { ta_command: 12, ul_grant: 0x100, temporary_c_rnti: 0x4abc } }], tail: vec![] };
        ra.out.clear();
        assert!(ra.on_rar(&msgb_item(&ra, &pdu, 12), &mut r).is_none());
        assert_eq!(ra.ra_type, RaType::FourStep);
        let m3 = ra.out.iter().find(|o| o.kind == ItemKind::UlCcch).expect("Msg3");
        assert_eq!((m3.rnti, m3.payload.len()), (0x4abc, 60));
        assert_eq!(decode_msg3_ccch_mac_pdu(&m3.payload).unwrap(), sdu, "the MsgA CCCH SDU is the Msg3 buffer");
        assert!(matches!(ra.state, RaState::AwaitContention { .. }));
    }

    #[test]
    fn two_step_falls_back_to_four_step_after_msga_trans_max() {
        let mut r = rng();
        let mut ra = RandomAccess::new(params());
        ra.set_two_step(two_step());
        ra.begin_two_step(Initiation::ContentionBased { group: None, group_input: RandomAccess::empty_group_input() }, [7; 6], &mut r);
        let mut now = 0;
        let mut guard = 0;
        while ra.ra_type == RaType::TwoStep && guard < 20 {
            ra.on_prach_sent(&prach_sent(now));
            now += 25; // beyond the 20-slot MsgB window
            ra.tick(now, &mut r);
            guard += 1;
            // let any backoff run out
            now += 4000;
            ra.tick(now, &mut r);
        }
        assert_eq!(ra.ra_type, RaType::FourStep, "msgA-TransMax = 2 reached");
        assert_eq!(ra.preamble_counter, 3);
        let last = ra.out.last().unwrap();
        assert_eq!(last.kind, ItemKind::UlPrach);
        assert!(ra.log.iter().any(|l| l.contains("falling back to 4-step")));
        assert_eq!(ra.log.iter().filter(|l| l.contains(", MsgA,")).count(), 2, "two MsgA attempts: {:?}", ra.log);
    }

    /// NTN (docs/ntn.md 16.4, TS 38.321 5.1.4/5.1.5): GEO service-link RTT 246.6 ms = 493 slots of 0.5 ms. Msg1 at slot 100, the
    /// RAR reaches the UE 493 + 2 slots later (gNB processing), Msg4 another round trip after Msg3. With the offset both windows hold;
    /// without it the 8-slot RAR window expires long before the RAR (negative control). Virtual slots, no radio.
    #[test]
    fn ntn_offset_admits_rar_and_msg4_after_the_geo_round_trip() {
        const RTT: u32 = 493;
        for offset in [RTT, 0] {
            let mut r = rng();
            let mut ra = RandomAccess::new(params());
            ra.ntn_offset_slots = offset;
            ra.begin(&mut r);
            let pre = ra.out[0].flags;
            ra.out.clear();
            ra.on_prach_sent(&prach_sent(100));
            let mut expired = false;
            for t in 101..100 + RTT + 2 {
                expired |= ra.tick(t, &mut r).is_some() || !matches!(ra.state, RaState::AwaitRar { .. });
            }
            if offset == 0 {
                assert!(expired, "no offset: the RAR window expires before the GEO round trip");
                continue;
            }
            assert!(!expired, "offset {offset}: still waiting for the RAR at slot {}", 100 + RTT + 1);
            let rar = rar_item(&ra, pre, 100 + RTT + 2, 0x4601);
            assert!(ra.on_rar(&rar, &mut r).is_none());
            assert!(matches!(ra.state, RaState::AwaitContention { until } if until == 100 + RTT + 2 + RTT + 128), "{:?}", ra.state);
            // Msg4 one round trip (+ processing) later: contention-resolution timer still running
            for t in 100 + RTT + 3..100 + 2 * RTT + 6 {
                assert!(ra.tick(t, &mut r).is_none() && matches!(ra.state, RaState::AwaitContention { .. }), "slot {t}");
            }
        }
    }

    #[test]
    fn two_step_rach_msga_occasion_and_msgb_rnti() {
        let occ = map_msga_pusch_occasion(7, 4, 2);
        assert_eq!(occ, MsgAPuschOccasion { pusch_occasion_idx: 3, dmrs_port: 1, dmrs_seq_idx: 1 });
        // TS 38.321 §5.1.3a: MsgB-RNTI
        assert!(msgb_rnti(2, 5, 1, 0).is_some());
    }
}

/// Mapped MsgA PUSCH occasion & DMRS resource for 2-step RACH (TS 38.213 §8.1A, `PHY-045`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsgAPuschOccasion {
    pub pusch_occasion_idx: u8,
    pub dmrs_port: u8,
    pub dmrs_seq_idx: u8,
}

pub fn map_msga_pusch_occasion(preamble_idx: u8, num_pusch_occasions: u8, dmrs_per_occasion: u8) -> MsgAPuschOccasion {
    let n_po = num_pusch_occasions.max(1);
    let n_dmrs = dmrs_per_occasion.max(1);
    let pusch_occasion_idx = preamble_idx % n_po;
    let dmrs_slot = (preamble_idx / n_po) % n_dmrs;
    MsgAPuschOccasion { pusch_occasion_idx, dmrs_port: dmrs_slot, dmrs_seq_idx: dmrs_slot }
}
