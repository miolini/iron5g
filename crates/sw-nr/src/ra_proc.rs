//! Random-access procedure logic shared by the UE MAC and the PHY resource mapping, `no_std` + `alloc`.
//!
//! * RA-RNTI and MsgB-RNTI (TS 38.321 5.1.3, 5.1.3a) and the Backoff Parameter table (7.2-1,
//!   re-verified against the V19.4.0 text by `tools/ref/check_ra_tables.py`).
//! * Preamble partition per SSB and group A/B selection (5.1.2, 5.1.2a, 38.213 8.1).
//! * Resource selection decision of 5.1.2 / 5.1.2a for contention-based, PDCCH-order / dedicated
//!   contention-free, beam failure recovery and SI request random access.
//! * MAC PDU codecs of the RAR (6.1.5, 6.2.2, 6.2.3: BI, RAPID-only, RAPID + MAC RAR) and of MSGB
//!   (6.1.5a, 6.2.2a, 6.2.3a: BI, fallbackRAR, successRAR and the trailing MAC SDU subPDUs).
//!
//! No physical-layer detail lives here: the PHY mapping of occasions is `phy::prach_cfg`.

#[allow(unused_imports)]
use crate::prelude::*;

/// `RA-RNTI = 1 + s_id + 14 t_id + 14*80 f_id + 14*80*8 ul_carrier_id` (5.1.3).
pub fn ra_rnti(s_id: u8, t_id: u8, f_id: u8, ul_carrier_id: u8) -> Option<u16> {
    if s_id >= 14 || t_id >= 80 || f_id >= 8 || ul_carrier_id >= 2 {
        return None;
    }
    Some(1 + u16::from(s_id) + 14 * u16::from(t_id) + 14 * 80 * u16::from(f_id) + 14 * 80 * 8 * u16::from(ul_carrier_id))
}

/// `MsgB-RNTI = RA-RNTI formula + 14*80*8*2` (5.1.3a).
pub fn msgb_rnti(s_id: u8, t_id: u8, f_id: u8, ul_carrier_id: u8) -> Option<u16> {
    ra_rnti(s_id, t_id, f_id, ul_carrier_id).map(|r| r + 14 * 80 * 8 * 2)
}

/// Backoff Parameter values of TS 38.321 Table 7.2-1 in ms; indexes 14 and 15 are reserved.
pub const BACKOFF_MS: [u16; 14] = [5, 10, 20, 30, 40, 60, 80, 120, 160, 240, 320, 480, 960, 1920];

pub fn backoff_ms(bi: u8) -> Option<u16> {
    BACKOFF_MS.get(usize::from(bi)).copied()
}

/// `N` of `ssb-perRACH-OccasionAndCB-PreamblesPerSSB`: SSBs per occasion `num/den`
/// (oneEighth .. sixteen).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SsbPerRo {
    pub num: u8,
    pub den: u8,
}

impl SsbPerRo {
    pub const ONE_EIGHTH: Self = Self { num: 1, den: 8 };
    pub const ONE_QUARTER: Self = Self { num: 1, den: 4 };
    pub const ONE_HALF: Self = Self { num: 1, den: 2 };
    pub const ONE: Self = Self { num: 1, den: 1 };
    pub const TWO: Self = Self { num: 2, den: 1 };
    pub const FOUR: Self = Self { num: 4, den: 1 };
    pub const EIGHT: Self = Self { num: 8, den: 1 };
    pub const SIXTEEN: Self = Self { num: 16, den: 1 };
}

/// Preamble groups (5.1.1: the first `numberOfRA-PreamblesGroupA` preambles of an SSB belong to A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Group {
    A,
    B,
}

/// The preamble layout of a cell for one RA type (`RACH-ConfigCommon` / `RACH-ConfigCommonTwoStepRA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PreambleLayout {
    /// `totalNumberOfRA-Preambles` (64 when absent), a multiple of N when N >= 1.
    pub total: u8,
    pub n: SsbPerRo,
    /// Contention-based preambles per SSB per RO (R).
    pub cb_per_ssb: u8,
    /// `numberOfRA-PreamblesGroupA` when group B is configured.
    pub group_a: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutError {
    TotalNotMultipleOfN,
    CbExceedsAvailable,
    GroupAExceedsCb,
    SsbPositionOutOfRange,
}

impl PreambleLayout {
    pub fn validate(&self) -> Result<(), LayoutError> {
        let avail = if self.n.num > 1 {
            if self.total % self.n.num != 0 {
                return Err(LayoutError::TotalNotMultipleOfN);
            }
            self.total / self.n.num
        } else {
            self.total
        };
        if self.cb_per_ssb > avail {
            return Err(LayoutError::CbExceedsAvailable);
        }
        if let Some(a) = self.group_a {
            if a > self.cb_per_ssb {
                return Err(LayoutError::GroupAExceedsCb);
            }
        }
        Ok(())
    }

    /// First preamble index and count of the contention-based preambles of the SSB at position
    /// `ssb_pos` (index among the transmitted SSBs) within an RO it is mapped to (38.213 8.1: for
    /// N >= 1 the j-th SSB of the RO starts at `j * total / N`, for N < 1 at 0).
    pub fn ssb_block(&self, ssb_pos: usize) -> Result<(u8, u8), LayoutError> {
        self.validate()?;
        let start = if self.n.num > 1 {
            let j = (ssb_pos % usize::from(self.n.num)) as u8;
            j * (self.total / self.n.num)
        } else {
            0
        };
        Ok((start, self.cb_per_ssb))
    }

    /// Range of one group inside the SSB's block; `None` for group B when it is not configured or empty.
    pub fn group_range(&self, ssb_pos: usize, group: Group) -> Result<Option<(u8, u8)>, LayoutError> {
        let (start, cb) = self.ssb_block(ssb_pos)?;
        Ok(match (group, self.group_a) {
            (Group::A, None) => Some((start, cb)),
            (Group::A, Some(a)) => Some((start, a)),
            (Group::B, None) => None,
            (Group::B, Some(a)) if a < cb => Some((start + a, cb - a)),
            (Group::B, Some(_)) => None,
        })
    }

    /// Select preamble uniformly from the group's range with the random value `r`.
    pub fn pick(&self, ssb_pos: usize, group: Group, r: u32) -> Result<Option<u8>, LayoutError> {
        Ok(self.group_range(ssb_pos, group)?.map(|(s, c)| s + (r % u32::from(c)) as u8))
    }

    /// Which group does preamble index `p` (of the SSB at `ssb_pos`) belong to?
    pub fn group_of(&self, ssb_pos: usize, p: u8) -> Result<Option<Group>, LayoutError> {
        for g in [Group::A, Group::B] {
            if let Some((s, c)) = self.group_range(ssb_pos, g)? {
                if p >= s && p < s + c {
                    return Ok(Some(g));
                }
            }
        }
        Ok(None)
    }
}

/// Inputs of the group A/B decision of 5.1.2 (4-step, "1st-RO" branch) and 5.1.2a (2-step).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct GroupInput {
    pub group_b_configured: bool,
    /// Potential Msg3 (MSGA payload) size in bits: UL data plus MAC subheaders and CEs.
    pub potential_size_bits: u32,
    /// `ra-Msg3SizeGroupA` / `ra-MsgA-SizeGroupA` in bits.
    pub size_group_a_bits: u32,
    /// Path loss, `PCMAX`, `preambleReceivedTargetPower`, `msg3-DeltaPreamble` (or `msgA-DeltaPreamble`)
    /// and `messagePowerOffsetGroupB` in dB / dBm.
    pub pathloss_db: i32,
    pub pcmax_dbm: i32,
    pub target_power_dbm: i32,
    pub delta_preamble_db: i32,
    pub offset_group_b_db: i32,
    /// RA initiated for the CCCH logical channel and the CCCH SDU size plus MAC subheader in bits.
    pub ccch: Option<u32>,
}

/// Group selection when the group has not yet been selected in this procedure (5.1.2, 5.1.2a).
pub fn select_group(i: &GroupInput) -> Group {
    if !i.group_b_configured {
        return Group::A;
    }
    let power_ok = i.pathloss_db < i.pcmax_dbm - i.target_power_dbm - i.delta_preamble_db - i.offset_group_b_db;
    if (i.potential_size_bits > i.size_group_a_bits && power_ok) || i.ccch.map_or(false, |c| c > i.size_group_a_bits) {
        Group::B
    } else {
        Group::A
    }
}

/// How the random access was initiated (the branches of 5.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Initiation {
    /// Contention-based (initial access, RRC re-establishment, UL data, ...).
    ContentionBased { group: Option<Group>, group_input: GroupInput },
    /// `ra-PreambleIndex` (non-zero) and SSB signalled by PDCCH order.
    PdcchOrder { preamble: u8, ssb: u8 },
    /// `rach-ConfigDedicated` contention-free resources, one preamble per SSB (SSB index, preamble).
    Dedicated { per_ssb: Vec<(u8, u8)> },
    /// Beam failure recovery: contention-free resources for candidate beams (SSB index, preamble).
    BeamFailure { candidates: Vec<(u8, u8)>, timer_ok: bool },
    /// SI request with dedicated resources: SSB index -> preamble (from `ra-PreambleStartIndex`).
    SiRequest { per_ssb: Vec<(u8, u8)> },
}

/// Result of resource selection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Selection {
    pub ssb: u8,
    pub preamble: u8,
    pub contention_free: bool,
    pub group: Option<Group>,
}

/// SS-RSRP of the SSBs that the UE measured, by SSB index, in dBm.
pub type SsbRsrp<'a> = &'a [(u8, i16)];

fn above(rsrp: SsbRsrp, ssb: u8, thr: i16) -> bool {
    rsrp.iter().any(|&(s, r)| s == ssb && r > thr)
}

fn first_above(rsrp: SsbRsrp, thr: i16) -> Option<u8> {
    rsrp.iter().find(|&&(_, r)| r > thr).map(|&(s, _)| s)
}

/// 5.1.2 for 4-step RA. `ssb_positions` lists transmitted SSB indices (the position in this list
/// is used for the preamble block), `thr` is `rsrp-ThresholdSSB`, `rng` yields uniform random words.
pub fn select_resources(
    init: &Initiation,
    layout: &PreambleLayout,
    ssb_positions: &[u8],
    rsrp: SsbRsrp,
    thr: i16,
    rng: &mut dyn FnMut() -> u32,
) -> Result<Option<Selection>, LayoutError> {
    match init {
        Initiation::BeamFailure { candidates, timer_ok } => {
            if *timer_ok {
                if let Some(&(ssb, pre)) = candidates.iter().find(|&&(s, _)| above(rsrp, s, thr)) {
                    return Ok(Some(Selection { ssb, preamble: pre, contention_free: true, group: None }));
                }
            }
            // fall through to contention-based selection (5.1.2 last branch)
            select_cb(layout, ssb_positions, rsrp, thr, None, None, rng)
        }
        Initiation::PdcchOrder { preamble, ssb } if *preamble != 0 => {
            Ok(Some(Selection { ssb: *ssb, preamble: *preamble, contention_free: true, group: None }))
        }
        Initiation::PdcchOrder { .. } => select_cb(layout, ssb_positions, rsrp, thr, None, None, rng),
        Initiation::Dedicated { per_ssb } => {
            if let Some(&(ssb, pre)) = per_ssb.iter().find(|&&(s, _)| above(rsrp, s, thr)) {
                return Ok(Some(Selection { ssb, preamble: pre, contention_free: true, group: None }));
            }
            select_cb(layout, ssb_positions, rsrp, thr, None, None, rng)
        }
        Initiation::SiRequest { per_ssb } => {
            // an SSB above threshold if any, otherwise any SSB (the first with a resource)
            let ssb = first_above(rsrp, thr).filter(|s| per_ssb.iter().any(|p| p.0 == *s)).or_else(|| per_ssb.first().map(|p| p.0));
            Ok(ssb.and_then(|s| per_ssb.iter().find(|p| p.0 == s)).map(|&(ssb, pre)| Selection { ssb, preamble: pre, contention_free: true, group: None }))
        }
        Initiation::ContentionBased { group, group_input } => select_cb(layout, ssb_positions, rsrp, thr, *group, Some(group_input), rng),
    }
}

fn select_cb(
    layout: &PreambleLayout,
    ssb_positions: &[u8],
    rsrp: SsbRsrp,
    thr: i16,
    keep_group: Option<Group>,
    gi: Option<&GroupInput>,
    rng: &mut dyn FnMut() -> u32,
) -> Result<Option<Selection>, LayoutError> {
    // an SSB above the threshold if available, otherwise any SSB
    let ssb = match first_above(rsrp, thr).filter(|s| ssb_positions.contains(s)) {
        Some(s) => s,
        None => match ssb_positions.first() {
            Some(&s) => s,
            None => return Ok(None),
        },
    };
    let pos = ssb_positions.iter().position(|&s| s == ssb).unwrap_or(0);
    // Msg3 retransmission / earlier selection: keep the group, else decide
    let group = match (keep_group, gi) {
        (Some(g), _) => g,
        (None, Some(i)) => select_group(i),
        (None, None) => Group::A,
    };
    let group = if layout.group_range(pos, group)?.is_some() { group } else { Group::A };
    let r = rng();
    let preamble = layout.pick(pos, group, r)?.unwrap_or(0);
    Ok(Some(Selection { ssb, preamble, contention_free: false, group: Some(group) }))
}

// ------------------------------------------------------------------ RAR MAC PDU

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaMacError {
    Truncated,
    ReservedBitSet,
    ReservedBackoffIndex(u8),
    BackoffNotFirst,
    TooManySuccessRar,
    SduWithoutSuccessRar,
    TooLong,
}

/// MAC RAR (6.2.3) / fallbackRAR (6.2.3a): TA command, 27-bit UL grant, Temporary C-RNTI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct MacRar {
    pub ta_command: u16,
    pub ul_grant: u32,
    pub temporary_c_rnti: u16,
}

impl MacRar {
    fn encode(&self, out: &mut Vec<u8>) {
        // Oct 1: R | TA[11:5]; Oct 2: TA[4:0] | grant[26:24]; Oct 3-5: grant[23:0]; Oct 6-7: Temporary C-RNTI
        let ta = self.ta_command & 0xfff;
        let g = self.ul_grant & 0x07ff_ffff;
        out.push((ta >> 5) as u8);
        out.push((((ta & 0x1f) as u8) << 3) | ((g >> 24) as u8 & 7));
        out.extend_from_slice(&[(g >> 16) as u8, (g >> 8) as u8, g as u8]);
        out.extend_from_slice(&self.temporary_c_rnti.to_be_bytes());
    }

    fn decode(p: &[u8]) -> Result<MacRar, RaMacError> {
        if p.len() < 7 {
            return Err(RaMacError::Truncated);
        }
        if p[0] & 0x80 != 0 {
            return Err(RaMacError::ReservedBitSet);
        }
        Ok(MacRar {
            ta_command: (u16::from(p[0]) << 5) | u16::from(p[1] >> 3),
            ul_grant: (u32::from(p[1] & 7) << 24) | (u32::from(p[2]) << 16) | (u32::from(p[3]) << 8) | u32::from(p[4]),
            temporary_c_rnti: u16::from_be_bytes([p[5], p[6]]),
        })
    }
}

/// One subPDU of a RAR MAC PDU (6.1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RarSub {
    Bi(u8),
    /// Acknowledgement of an SI request or SIB1 request (no MAC RAR).
    RapidOnly(u8),
    Rapid { rapid: u8, rar: MacRar },
}

/// Build a RAR MAC PDU padded to `tb` bytes (0 = no padding). The BI subPDU, if any, comes first;
/// every subPDU is its subheader immediately followed by its MAC RAR, if it has one (6.1.5, Figure
/// 6.1.5-3; Wireshark `mac-nr` decodes this layout).
pub fn encode_rar_pdu(subs: &[RarSub], tb: usize) -> Result<Vec<u8>, RaMacError> {
    let mut out = Vec::new();
    let mut ordered: Vec<&RarSub> = subs.iter().filter(|s| matches!(s, RarSub::Bi(_))).collect();
    ordered.extend(subs.iter().filter(|s| !matches!(s, RarSub::Bi(_))));
    for (i, s) in ordered.iter().enumerate() {
        let e = if i + 1 < ordered.len() { 0x80 } else { 0 };
        match **s {
            RarSub::Bi(bi) => out.push(e | (bi & 0x0f)),
            RarSub::RapidOnly(r) => out.push(e | 0x40 | (r & 0x3f)),
            RarSub::Rapid { rapid, rar } => {
                out.push(e | 0x40 | (rapid & 0x3f));
                rar.encode(&mut out);
            }
        }
    }
    if tb != 0 {
        if out.len() > tb {
            return Err(RaMacError::TooLong);
        }
        out.resize(tb, 0);
    }
    Ok(out)
}

/// Parse a RAR MAC PDU. `is_payloadless(rapid)` tells whether a RAPID belongs to the preambles
/// configured for SI request / SIB1 request (6.2.2: then the subPDU has no MAC RAR).
pub fn parse_rar_pdu(tb: &[u8], is_payloadless: &dyn Fn(u8) -> bool) -> Result<Vec<RarSub>, RaMacError> {
    let mut i = 0;
    let mut out: Vec<RarSub> = Vec::new();
    loop {
        let b = *tb.get(i).ok_or(RaMacError::Truncated)?;
        i += 1;
        let (e, t) = (b & 0x80 != 0, b & 0x40 != 0);
        if !t {
            if b & 0x30 != 0 {
                return Err(RaMacError::ReservedBitSet);
            }
            if !out.is_empty() {
                return Err(RaMacError::BackoffNotFirst);
            }
            if b & 0x0f > 13 {
                // reserved indexes 14, 15
                return Err(RaMacError::ReservedBackoffIndex(b & 0x0f));
            }
            out.push(RarSub::Bi(b & 0x0f));
        } else {
            let rapid = b & 0x3f;
            if is_payloadless(rapid) {
                out.push(RarSub::RapidOnly(rapid));
            } else {
                let p = tb.get(i..i + 7).ok_or(RaMacError::Truncated)?;
                i += 7;
                out.push(RarSub::Rapid { rapid, rar: MacRar::decode(p)? });
            }
        }
        if !e {
            return Ok(out);
        }
    }
}

// ------------------------------------------------------------------ MSGB MAC PDU

/// successRAR (6.2.3a): 11 octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SuccessRar {
    /// First 48 bits of the UL CCCH SDU sent in MSGA.
    pub contention_resolution_id: [u8; 6],
    /// 2-bit ChannelAccess-CPext (shared spectrum only; 0 otherwise).
    pub channel_access_cpext: u8,
    pub tpc: u8,
    pub harq_feedback_timing: u8,
    pub pucch_resource_indicator: u8,
    pub ta_command: u16,
    pub c_rnti: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsgbSub {
    Bi(u8),
    FallbackRar { rapid: u8, rar: MacRar },
    /// `sdu_follow` is the S bit: MAC SDU subPDUs follow in `MsgbPdu::sdus`.
    SuccessRar { rar: SuccessRar, sdu_follow: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MsgbPdu {
    pub subs: Vec<MsgbSub>,
    /// Bytes after the last E/T subPDU: MAC SDU subPDUs (R/F/LCID/L) and padding.
    pub tail: Vec<u8>,
}

impl SuccessRar {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.contention_resolution_id);
        out.push(((self.channel_access_cpext & 3) << 5) | ((self.tpc & 3) << 3) | (self.harq_feedback_timing & 7));
        out.push(((self.pucch_resource_indicator & 0x0f) << 4) | ((self.ta_command >> 8) & 0x0f) as u8);
        out.push((self.ta_command & 0xff) as u8);
        out.extend_from_slice(&self.c_rnti.to_be_bytes());
    }

    fn decode(p: &[u8]) -> Result<SuccessRar, RaMacError> {
        if p.len() < 11 {
            return Err(RaMacError::Truncated);
        }
        if p[6] & 0x80 != 0 {
            return Err(RaMacError::ReservedBitSet);
        }
        let mut id = [0u8; 6];
        id.copy_from_slice(&p[..6]);
        Ok(SuccessRar {
            contention_resolution_id: id,
            channel_access_cpext: (p[6] >> 5) & 3,
            tpc: (p[6] >> 3) & 3,
            harq_feedback_timing: p[6] & 7,
            pucch_resource_indicator: p[7] >> 4,
            ta_command: (u16::from(p[7] & 0x0f) << 8) | u16::from(p[8]),
            c_rnti: u16::from_be_bytes([p[9], p[10]]),
        })
    }
}

pub fn encode_msgb_pdu(pdu: &MsgbPdu, tb: usize) -> Result<Vec<u8>, RaMacError> {
    let mut ordered: Vec<&MsgbSub> = pdu.subs.iter().filter(|s| matches!(s, MsgbSub::Bi(_))).collect();
    ordered.extend(pdu.subs.iter().filter(|s| !matches!(s, MsgbSub::Bi(_))));
    if ordered.iter().filter(|s| matches!(s, MsgbSub::SuccessRar { .. })).count() > 1 {
        return Err(RaMacError::TooManySuccessRar);
    }
    let mut out = Vec::new();
    for (i, s) in ordered.iter().enumerate() {
        let e = if i + 1 < ordered.len() { 0x80 } else { 0 };
        match **s {
            // E T1=0 T2=0 R BI
            MsgbSub::Bi(bi) => out.push(e | (bi & 0x0f)),
            // E T1=1 RAPID, then the 7-octet fallbackRAR
            MsgbSub::FallbackRar { rapid, rar } => {
                out.push(e | 0x40 | (rapid & 0x3f));
                rar.encode(&mut out);
            }
            // E T1=0 T2=1 S R R R R, then the 11-octet successRAR
            MsgbSub::SuccessRar { rar, sdu_follow } => {
                out.push(e | 0x20 | if sdu_follow { 0x10 } else { 0 });
                rar.encode(&mut out);
            }
        }
    }
    out.extend_from_slice(&pdu.tail);
    if tb != 0 {
        if out.len() > tb {
            return Err(RaMacError::TooLong);
        }
        out.resize(tb, 0);
    }
    Ok(out)
}

/// Parse MSGB. The E/T1/T2 chain is walked subheader by subheader; each subheader's payload follows
/// immediately in this implementation's order (subheader, payload, ...) as in Figure 6.1.5a-4.
pub fn parse_msgb_pdu(tb: &[u8]) -> Result<MsgbPdu, RaMacError> {
    let mut i = 0;
    let mut pdu = MsgbPdu::default();
    let mut seen_success = false;
    loop {
        let b = *tb.get(i).ok_or(RaMacError::Truncated)?;
        i += 1;
        let (e, t1, t2) = (b & 0x80 != 0, b & 0x40 != 0, b & 0x20 != 0);
        if t1 {
            let p = tb.get(i..i + 7).ok_or(RaMacError::Truncated)?;
            i += 7;
            pdu.subs.push(MsgbSub::FallbackRar { rapid: b & 0x3f, rar: MacRar::decode(p)? });
        } else if !t2 {
            if b & 0x10 != 0 {
                return Err(RaMacError::ReservedBitSet);
            }
            if !pdu.subs.is_empty() {
                return Err(RaMacError::BackoffNotFirst);
            }
            if b & 0x0f > 13 {
                return Err(RaMacError::ReservedBackoffIndex(b & 0x0f));
            }
            pdu.subs.push(MsgbSub::Bi(b & 0x0f));
        } else {
            if b & 0x0f != 0 {
                return Err(RaMacError::ReservedBitSet);
            }
            if seen_success {
                return Err(RaMacError::TooManySuccessRar);
            }
            seen_success = true;
            let p = tb.get(i..i + 11).ok_or(RaMacError::Truncated)?;
            i += 11;
            pdu.subs.push(MsgbSub::SuccessRar { rar: SuccessRar::decode(p)?, sdu_follow: b & 0x10 != 0 });
        }
        if !e {
            break;
        }
    }
    pdu.tail = tb[i..].to_vec();
    Ok(pdu)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn rnti_formulas() {
        assert_eq!(ra_rnti(0, 0, 0, 0), Some(1));
        assert_eq!(ra_rnti(13, 79, 7, 1), Some(1 + 13 + 14 * 79 + 14 * 80 * 7 + 14 * 80 * 8));
        assert_eq!(ra_rnti(13, 79, 7, 1), Some(17920));
        assert_eq!(msgb_rnti(0, 0, 0, 0), Some(1 + 17920));
        assert_eq!(msgb_rnti(13, 79, 7, 1), Some(35840));
        assert_eq!(ra_rnti(14, 0, 0, 0), None);
        assert_eq!(ra_rnti(0, 80, 0, 0), None);
        assert_eq!(ra_rnti(0, 0, 8, 0), None);
        assert_eq!(ra_rnti(0, 0, 0, 2), None);
    }

    /// `tools/ref/check_ra_tables.py` extracts Table 7.2-1 and the RNTI constants from the TS 38.321 V19.4.0 text.
    #[test]
    fn backoff_and_rnti_constants_match_the_specification_text_extract() {
        let txt = include_str!("../../../tools/ref/phy_vectors/ra_tables.txt");
        let mut n = 0;
        for l in txt.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            match f[0] {
                "bi" => {
                    let i: u8 = f[1].parse().unwrap();
                    assert_eq!(backoff_ms(i), f[2].parse::<u16>().ok(), "BI {i}");
                    n += 1;
                }
                "rnti" if f[1] == "ra" => {
                    let c: Vec<u16> = f[2..].iter().map(|x| x.parse().unwrap()).collect();
                    // coefficients of s_id, t_id, f_id, ul_carrier_id
                    assert_eq!(ra_rnti(1, 0, 0, 0), Some(1 + c[0]));
                    assert_eq!(ra_rnti(0, 1, 0, 0), Some(1 + c[1]));
                    assert_eq!(ra_rnti(0, 0, 1, 0), Some(1 + c[2]));
                    assert_eq!(ra_rnti(0, 0, 0, 1), Some(1 + c[3]));
                    n += 1;
                }
                "rnti" => {
                    let off: u16 = f[f.len() - 1].parse().unwrap();
                    assert_eq!(msgb_rnti(0, 0, 0, 0), Some(1 + off));
                    n += 1;
                }
                _ => {}
            }
        }
        assert_eq!(n, 18);
    }

    #[test]
    fn backoff_table_matches_spec_text_values() {
        assert_eq!(BACKOFF_MS, [5, 10, 20, 30, 40, 60, 80, 120, 160, 240, 320, 480, 960, 1920]);
        assert_eq!(backoff_ms(13), Some(1920));
        assert_eq!(backoff_ms(14), None);
        assert_eq!(backoff_ms(15), None);
    }

    fn layout() -> PreambleLayout {
        PreambleLayout { total: 64, n: SsbPerRo::TWO, cb_per_ssb: 24, group_a: Some(16) }
    }

    #[test]
    fn preamble_blocks_and_groups() {
        let l = layout();
        // N=2: SSB at position 0 starts at 0, position 1 at 32, position 2 at 0 of the next RO
        assert_eq!(l.ssb_block(0), Ok((0, 24)));
        assert_eq!(l.ssb_block(1), Ok((32, 24)));
        assert_eq!(l.ssb_block(2), Ok((0, 24)));
        assert_eq!(l.group_range(1, Group::A), Ok(Some((32, 16))));
        assert_eq!(l.group_range(1, Group::B), Ok(Some((48, 8))));
        assert_eq!(l.group_of(1, 47), Ok(Some(Group::A)));
        assert_eq!(l.group_of(1, 48), Ok(Some(Group::B)));
        assert_eq!(l.group_of(1, 56), Ok(None));
        assert_eq!(l.group_of(1, 0), Ok(None));
        // N < 1: every RO of the SSB starts at 0
        let l = PreambleLayout { total: 64, n: SsbPerRo::ONE_HALF, cb_per_ssb: 64, group_a: None };
        assert_eq!(l.ssb_block(5), Ok((0, 64)));
        assert_eq!(l.group_range(0, Group::B), Ok(None));
        // validation
        assert_eq!(PreambleLayout { total: 63, n: SsbPerRo::TWO, cb_per_ssb: 8, group_a: None }.validate(), Err(LayoutError::TotalNotMultipleOfN));
        assert_eq!(PreambleLayout { total: 64, n: SsbPerRo::FOUR, cb_per_ssb: 17, group_a: None }.validate(), Err(LayoutError::CbExceedsAvailable));
        assert_eq!(PreambleLayout { total: 64, n: SsbPerRo::ONE, cb_per_ssb: 8, group_a: Some(9) }.validate(), Err(LayoutError::GroupAExceedsCb));
    }

    fn gi() -> GroupInput {
        GroupInput {
            group_b_configured: true,
            potential_size_bits: 600,
            size_group_a_bits: 400,
            pathloss_db: 70,
            pcmax_dbm: 23,
            target_power_dbm: -100,
            delta_preamble_db: 11,
            offset_group_b_db: 10,
            ccch: None,
        }
    }

    #[test]
    fn group_selection_follows_5_1_2() {
        // size above threshold and path loss 70 < 23 + 100 - 11 - 10 = 102 -> B
        assert_eq!(select_group(&gi()), Group::B);
        // path loss too large for the Msg3 power offset -> A
        assert_eq!(select_group(&GroupInput { pathloss_db: 102, ..gi() }), Group::A);
        // small payload -> A
        assert_eq!(select_group(&GroupInput { potential_size_bits: 300, ..gi() }), Group::A);
        // CCCH SDU larger than the threshold selects B regardless of power
        assert_eq!(select_group(&GroupInput { potential_size_bits: 300, pathloss_db: 120, ccch: Some(500), ..gi() }), Group::B);
        // no group B configured
        assert_eq!(select_group(&GroupInput { group_b_configured: false, ..gi() }), Group::A);
    }

    fn rng() -> impl FnMut() -> u32 {
        let mut x = 7u32;
        move || {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            x >> 8
        }
    }

    #[test]
    fn contention_based_selection_picks_inside_the_group_and_prefers_strong_ssb() {
        let l = layout();
        let ssbs = [0u8, 1, 2, 3];
        let rsrp = [(0u8, -120i16), (1, -90), (2, -80), (3, -130)];
        let mut r = rng();
        for _ in 0..200 {
            let s = select_resources(&Initiation::ContentionBased { group: None, group_input: gi() }, &l, &ssbs, &rsrp, -100, &mut r).unwrap().unwrap();
            assert_eq!(s.ssb, 1); // the first SSB above the threshold
            assert!(!s.contention_free);
            assert_eq!(s.group, Some(Group::B));
            assert!((48..56).contains(&s.preamble), "SSB 1 is position 1: group B is 48..56, got {}", s.preamble);
            // no SSB above threshold: any SSB (the first)
            let s = select_resources(&Initiation::ContentionBased { group: Some(Group::A), group_input: gi() }, &l, &ssbs, &[(0, -120)], -100, &mut r).unwrap().unwrap();
            assert_eq!((s.ssb, s.group), (0, Some(Group::A)));
            assert!((0..16).contains(&s.preamble));
        }
    }

    #[test]
    fn contention_free_selection_branches() {
        let l = layout();
        let ssbs = [0u8, 1];
        let mut r = rng();
        let rsrp = [(0u8, -90i16), (1, -95)];
        // PDCCH order with a non-zero preamble index: take SSB and preamble from the order
        let s = select_resources(&Initiation::PdcchOrder { preamble: 9, ssb: 1 }, &l, &ssbs, &rsrp, -100, &mut r).unwrap().unwrap();
        assert_eq!((s.ssb, s.preamble, s.contention_free), (1, 9, true));
        // PDCCH order with preamble 0b000000: contention-based
        let s = select_resources(&Initiation::PdcchOrder { preamble: 0, ssb: 1 }, &l, &ssbs, &rsrp, -100, &mut r).unwrap().unwrap();
        assert!(!s.contention_free);
        // dedicated: SSB above threshold from the configured list
        let d = Initiation::Dedicated { per_ssb: vec![(0, 40), (1, 41)] };
        let s = select_resources(&d, &l, &ssbs, &[(0, -120), (1, -95)], -100, &mut r).unwrap().unwrap();
        assert_eq!((s.ssb, s.preamble, s.contention_free), (1, 41, true));
        // none above the threshold: falls back to contention-based
        let s = select_resources(&d, &l, &ssbs, &[(0, -120), (1, -130)], -100, &mut r).unwrap().unwrap();
        assert!(!s.contention_free);
        // beam failure recovery with the timer running and a candidate above the threshold
        let b = Initiation::BeamFailure { candidates: vec![(1, 50)], timer_ok: true };
        let s = select_resources(&b, &l, &ssbs, &rsrp, -100, &mut r).unwrap().unwrap();
        assert_eq!((s.ssb, s.preamble, s.contention_free), (1, 50, true));
        // timer expired: contention-based
        let b = Initiation::BeamFailure { candidates: vec![(1, 50)], timer_ok: false };
        assert!(!select_resources(&b, &l, &ssbs, &rsrp, -100, &mut r).unwrap().unwrap().contention_free);
        // SI request: SSB above threshold, else any SSB with a resource
        let si = Initiation::SiRequest { per_ssb: vec![(0, 60), (1, 61)] };
        let s = select_resources(&si, &l, &ssbs, &[(1, -90)], -100, &mut r).unwrap().unwrap();
        assert_eq!((s.ssb, s.preamble), (1, 61));
        let s = select_resources(&si, &l, &ssbs, &[(1, -150)], -100, &mut r).unwrap().unwrap();
        assert_eq!((s.ssb, s.preamble), (0, 60));
    }

    #[test]
    fn rar_pdu_round_trip_and_layout() {
        let rar = MacRar { ta_command: 0xabc, ul_grant: 0x0123456, temporary_c_rnti: 0x4601 };
        let subs = [RarSub::Bi(5), RarSub::RapidOnly(60), RarSub::Rapid { rapid: 17, rar }];
        let pdu = encode_rar_pdu(&subs, 0).unwrap();
        // E/T/R/R/BI = 1 0 0 0 0101; E/T/RAPID = 1 1 111100; E/T/RAPID = 0 1 010001
        assert_eq!(&pdu[..3], &[0x85, 0xfc, 0x51]);
        // R=0, TA=0xabc: Oct1 = TA[11:5] = 0x55, Oct2 = TA[4:0] << 3 | grant[26:24] = 0xe0
        assert_eq!(pdu[3], 0x55);
        assert_eq!(pdu[4], 0x1c << 3);
        assert_eq!(&pdu[5..8], &[0x12, 0x34, 0x56]);
        assert_eq!(&pdu[8..10], &[0x46, 0x01]);
        assert_eq!(pdu.len(), 3 + 7);
        let back = parse_rar_pdu(&pdu, &|r| r >= 56).unwrap();
        assert_eq!(back, subs.to_vec());
        // padding to the transport block size parses the same
        let padded = encode_rar_pdu(&subs, 32).unwrap();
        assert_eq!(parse_rar_pdu(&padded, &|r| r >= 56).unwrap(), subs.to_vec());
    }

    #[test]
    fn rar_pdu_errors() {
        assert_eq!(parse_rar_pdu(&[], &|_| false), Err(RaMacError::Truncated));
        assert_eq!(parse_rar_pdu(&[0x40 | 3, 0, 0], &|_| false), Err(RaMacError::Truncated));
        assert_eq!(parse_rar_pdu(&[0x10], &|_| false), Err(RaMacError::ReservedBitSet));
        assert_eq!(parse_rar_pdu(&[0x8e, 0x41], &|_| true), Err(RaMacError::ReservedBackoffIndex(14)));
        assert_eq!(parse_rar_pdu(&[0xc3, 0x03], &|_| true), Err(RaMacError::BackoffNotFirst));
        // reserved bit of the MAC RAR
        let mut p = encode_rar_pdu(&[RarSub::Rapid { rapid: 1, rar: MacRar { ta_command: 1, ul_grant: 1, temporary_c_rnti: 1 } }], 0).unwrap();
        p[1] |= 0x80;
        assert_eq!(parse_rar_pdu(&p, &|_| false), Err(RaMacError::ReservedBitSet));
    }

    #[test]
    fn msgb_pdu_round_trip_and_layout() {
        let fb = MacRar { ta_command: 0x123, ul_grant: 0x0aaaaaa, temporary_c_rnti: 0x1234 };
        let ok = SuccessRar { contention_resolution_id: [1, 2, 3, 4, 5, 6], channel_access_cpext: 0, tpc: 2, harq_feedback_timing: 5, pucch_resource_indicator: 9, ta_command: 0x7fe, c_rnti: 0x4601 };
        let pdu = MsgbPdu { subs: vec![MsgbSub::Bi(3), MsgbSub::FallbackRar { rapid: 33, rar: fb }, MsgbSub::SuccessRar { rar: ok, sdu_follow: true }], tail: vec![0x34, 0x02, 0xaa, 0xbb] };
        let b = encode_msgb_pdu(&pdu, 0).unwrap();
        // BI: E=1 T1=0 T2=0 R=0 BI=3 -> 0x83; fallbackRAR: E=1 T1=1 RAPID=33 -> 0xe1; successRAR: E=0 T1=0 T2=1 S=1 -> 0x30
        assert_eq!(b[0], 0x83);
        assert_eq!(b[1], 0xe1);
        assert_eq!(b[1 + 1 + 7], 0x30);
        assert_eq!(b.len(), 1 + 8 + 12 + 4);
        let s = 1 + 8 + 1;
        assert_eq!(&b[s..s + 6], &[1, 2, 3, 4, 5, 6]);
        assert_eq!(b[s + 6], (2 << 3) | 5);
        assert_eq!(b[s + 7], (9 << 4) | 0x7);
        assert_eq!(b[s + 8], 0xfe);
        assert_eq!(&b[s + 9..s + 11], &[0x46, 0x01]);
        assert_eq!(parse_msgb_pdu(&b).unwrap(), pdu);
        // two successRARs are rejected on both sides
        let bad = MsgbPdu { subs: vec![MsgbSub::SuccessRar { rar: ok, sdu_follow: false }, MsgbSub::SuccessRar { rar: ok, sdu_follow: false }], tail: vec![] };
        assert_eq!(encode_msgb_pdu(&bad, 0), Err(RaMacError::TooManySuccessRar));
    }

    #[test]
    fn msgb_pdu_errors() {
        assert_eq!(parse_msgb_pdu(&[]), Err(RaMacError::Truncated));
        assert_eq!(parse_msgb_pdu(&[0x40, 1, 2]), Err(RaMacError::Truncated));
        assert_eq!(parse_msgb_pdu(&[0x20, 0, 0, 0]), Err(RaMacError::Truncated));
        assert_eq!(parse_msgb_pdu(&[0x10]), Err(RaMacError::ReservedBitSet));
        assert_eq!(parse_msgb_pdu(&[0x0f]), Err(RaMacError::ReservedBackoffIndex(15)));
        assert_eq!(parse_msgb_pdu(&[0x28]), Err(RaMacError::ReservedBitSet));
    }
}
