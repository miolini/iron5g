//! System information acquisition (TS 38.331 V19.4.0 5.2.2): SI scheduling from SIB1, SI-window arithmetic
//! (5.2.2.3.2), stored SIB validity by value tag and the 3 hour limit (5.2.2.2.1), SI change indication by
//! Short Message and modification period boundaries (5.2.2.2.2), and on-demand SI requests (5.2.2.3.3/4) by
//! Msg1 (RACH resources of `si-RequestConfig`, executed by `ue_rach::RandomAccess`
//! with `Initiation::SiRequest`) or Msg3 (RRCSystemInfoRequest on UL-CCCH).
//!
//! Not modelled: schedulingInfoList2 (Rel-17 type-1 SIBs), posSI, SUL/RedCap/Msg1-repetition request
//! configurations, SDT, SI acquisition in RRC_CONNECTED (DedicatedSIBRequest).

use super::Ms;
use crate::prelude::*;
use crate::rrc::engine::{decode, encode, V};
use crate::rrc::messages::UL_CCCH_MESSAGE;
use crate::rrc::sibs::BCCH_DL_SCH_MESSAGE;

/// `si-WindowLength` s5..s5120 (slots).
pub const SI_WINDOW_SLOTS: [u32; 11] = [5, 10, 20, 40, 80, 160, 320, 640, 1280, 2560, 5120];
/// `si-Periodicity` rf8..rf512 (radio frames).
pub const SI_PERIODICITY_FRAMES: [u32; 7] = [8, 16, 32, 64, 128, 256, 512];
/// A stored SIB is deleted 3 hours after it was last confirmed valid (5.2.2.2.1).
pub const SIB_VALIDITY_MS: Ms = 3 * 3600 * 1000;
/// `modificationPeriodCoeff` n2..n16.
pub const MOD_COEFF: [u32; 4] = [2, 4, 8, 16];
/// `defaultPagingCycle` rf32..rf256.
pub const PAGING_CYCLE_FRAMES: [u32; 4] = [32, 64, 128, 256];

/// SIB type numbers as in `sibType2..sibType14` (index + 2).
pub type SibNumber = u8;

#[derive(Debug, Clone, PartialEq)]
pub struct SiMessage {
    /// 1-based order in `schedulingInfoList`.
    pub n: usize,
    pub periodicity_frames: u32,
    pub broadcasting: bool,
    pub sibs: Vec<(SibNumber, Option<u8>)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SiRequestResource {
    pub preamble_start: u8,
    pub association_period_index: Option<u8>,
    pub ssb_occasion_mask_index: Option<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SiScheduling {
    pub messages: Vec<SiMessage>,
    pub window_slots: u32,
    /// `si-RequestConfig` (Msg1 based request); `None` = request by RRCSystemInfoRequest (Msg3).
    pub request_resources: Option<Vec<SiRequestResource>>,
}

impl SiScheduling {
    pub fn from_sib1(sib1: &V) -> Option<SiScheduling> {
        let si = sib1.get("si-SchedulingInfo")?;
        let mut messages = Vec::new();
        for (k, m) in si.get("schedulingInfoList")?.list()?.iter().enumerate() {
            let mut sibs = Vec::new();
            for s in m.get("sib-MappingInfo")?.list()? {
                sibs.push((s.get("type")?.int()? as u8 + 2, s.get("valueTag").and_then(|x| x.int()).map(|x| x as u8)));
            }
            messages.push(SiMessage {
                n: k + 1,
                periodicity_frames: *SI_PERIODICITY_FRAMES.get(m.get("si-Periodicity")?.int()? as usize)?,
                broadcasting: m.get("si-BroadcastStatus")?.int()? == 0,
                sibs,
            });
        }
        let request_resources = si.get("si-RequestConfig").and_then(|c| c.get("si-RequestResources")).and_then(|l| l.list()).map(|l| {
            l.iter()
                .filter_map(|r| {
                    Some(SiRequestResource {
                        preamble_start: r.get("ra-PreambleStartIndex")?.int()? as u8,
                        association_period_index: r.get("ra-AssociationPeriodIndex").and_then(|x| x.int()).map(|x| x as u8),
                        ssb_occasion_mask_index: r.get("ra-ssb-OccasionMaskIndex").and_then(|x| x.int()).map(|x| x as u8),
                    })
                })
                .collect()
        });
        Some(SiScheduling { messages, window_slots: *SI_WINDOW_SLOTS.get(si.get("si-WindowLength")?.int()? as usize)?, request_resources })
    }

    /// Start of the SI window of message `n` (5.2.2.3.2): returns `(a, frame_residue, T)`: the window starts at
    /// slot `a = x mod N` of every radio frame with `SFN mod T = floor(x / N)`, `x = (n-1) * w`.
    pub fn window_start(&self, n: usize, slots_per_frame: u32) -> Option<(u32, u32, u32)> {
        let m = self.messages.iter().find(|m| m.n == n)?;
        let x = (n as u32 - 1) * self.window_slots;
        Some((x % slots_per_frame, x / slots_per_frame, m.periodicity_frames))
    }

    /// The (frame, slot) at which a window of `n` starts at or after absolute frame `from_sfn`.
    pub fn next_window(&self, n: usize, slots_per_frame: u32, from_sfn: u32) -> Option<(u32, u32)> {
        let (a, res, t) = self.window_start(n, slots_per_frame)?;
        let base = from_sfn - from_sfn % t;
        let mut f = base + res;
        if f < from_sfn {
            f += t;
        }
        Some((f, a))
    }

    /// Which SI message carries `sib`.
    pub fn message_of(&self, sib: SibNumber) -> Option<&SiMessage> {
        self.messages.iter().find(|m| m.sibs.iter().any(|(s, _)| *s == sib))
    }

    /// Resources of the `k`-th (0-based) not-broadcast SI message: with one entry it applies to all, else the
    /// i-th entry belongs to the i-th notBroadcasting SI message (`si-RequestResources` field description).
    pub fn request_resource_for(&self, n: usize) -> Option<&SiRequestResource> {
        let res = self.request_resources.as_ref()?;
        if res.len() == 1 {
            return res.first();
        }
        let idx = self.messages.iter().filter(|m| !m.broadcasting).position(|m| m.n == n)?;
        res.get(idx)
    }
}

/// The preamble of an SI request for SSB index `i` of N SSBs per RACH occasion: `ra-PreambleStartIndex + i`
/// (N >= 1), `ra-PreambleStartIndex` for N < 1.
pub fn si_request_preamble(r: &SiRequestResource, ssb_index_in_ro: u8) -> u8 {
    r.preamble_start.saturating_add(ssb_index_in_ro)
}

/// BCCH modification period in radio frames: `modificationPeriodCoeff * defaultPagingCycle`.
pub fn modification_period_frames(coeff_index: usize, default_cycle_index: usize) -> Option<u32> {
    Some(MOD_COEFF.get(coeff_index)? * PAGING_CYCLE_FRAMES.get(default_cycle_index)?)
}

/// First frame of the modification period following the one containing `sfn` (boundaries: SFN mod m = 0).
pub fn next_modification_boundary(sfn: u32, m: u32) -> u32 {
    sfn - sfn % m + m
}

#[derive(Debug, Clone, PartialEq)]
pub struct StoredSib {
    pub sib: SibNumber,
    pub value: V,
    pub value_tag: Option<u8>,
    pub cell_identity: u64,
    pub confirmed_at: Ms,
}

/// Why SI must be (re)acquired: the data the host needs to schedule reception.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiAction {
    /// Receive SI message `n` in its window.
    Receive(usize),
    /// Request on-demand SI message(s) (list of `n`).
    Request(Vec<usize>),
    /// Re-read SIB1 now/at the boundary.
    ReacquireSib1,
}

/// SI acquisition state of the serving cell.
#[derive(Debug, Clone)]
pub struct SiAcquirer {
    pub sched: SiScheduling,
    pub required: Vec<SibNumber>,
    stored: Vec<StoredSib>,
    cell_identity: u64,
    requested: Vec<usize>,
    reacquire_at_sfn: Option<u32>,
}

impl SiAcquirer {
    /// `required`: SIBs the UE needs in this cell (SIB2, SIB3 and SIB4 when inter-frequency neighbours exist).
    pub fn new(sched: SiScheduling, cell_identity: u64, required: Vec<SibNumber>) -> Self {
        SiAcquirer { sched, required, stored: Vec::new(), cell_identity, requested: Vec::new(), reacquire_at_sfn: None }
    }

    /// A (new) SIB1 was received: stored SIBs stay valid only if the cell identity and value tag match
    /// (areaScope absent case). Returns the SIBs invalidated.
    pub fn on_sib1(&mut self, sched: SiScheduling, cell_identity: u64, now: Ms) -> Vec<SibNumber> {
        let mut gone = Vec::new();
        self.expire(now);
        let same_cell = cell_identity == self.cell_identity;
        self.stored.retain(|s| {
            let tag_now = sched.message_of(s.sib).and_then(|m| m.sibs.iter().find(|(n, _)| *n == s.sib)).and_then(|(_, t)| *t);
            let ok = same_cell && s.value_tag.is_some() && s.value_tag == tag_now;
            if !ok {
                gone.push(s.sib);
            }
            ok
        });
        for s in &mut self.stored {
            s.confirmed_at = now;
        }
        self.sched = sched;
        self.cell_identity = cell_identity;
        gone
    }

    pub fn expire(&mut self, now: Ms) {
        self.stored.retain(|s| now.saturating_sub(s.confirmed_at) < SIB_VALIDITY_MS);
    }

    pub fn stored(&self, sib: SibNumber) -> Option<&StoredSib> {
        self.stored.iter().find(|s| s.sib == sib)
    }

    pub fn have_all_required(&self) -> bool {
        self.required.iter().all(|s| self.stored(*s).is_some() || self.sched.message_of(*s).is_none())
    }

    /// SI messages that still have to be obtained, split into broadcast (receive in the window) and
    /// not-broadcast (request on demand).
    pub fn missing(&self) -> (Vec<usize>, Vec<usize>) {
        let mut bc = Vec::new();
        let mut od = Vec::new();
        for s in &self.required {
            if self.stored(*s).is_some() {
                continue;
            }
            if let Some(m) = self.sched.message_of(*s) {
                let list = if m.broadcasting { &mut bc } else { &mut od };
                if !list.contains(&m.n) {
                    list.push(m.n);
                }
            }
        }
        (bc, od)
    }

    /// Next steps (5.2.2.3.2/3): receive broadcast messages, request the on-demand ones not already requested.
    pub fn actions(&self) -> Vec<SiAction> {
        let (bc, od) = self.missing();
        let mut a: Vec<SiAction> = bc.into_iter().map(SiAction::Receive).collect();
        let new: Vec<usize> = od.into_iter().filter(|n| !self.requested.contains(n)).collect();
        if !new.is_empty() {
            a.push(SiAction::Request(new));
        }
        a
    }

    /// `requested-SI-List` BIT STRING(32): bit i (MSB first) = i-th SI message of `schedulingInfoList`.
    pub fn requested_si_list(msgs: &[usize]) -> [u8; 4] {
        let mut b = [0u8; 4];
        for n in msgs {
            if (1..=32).contains(n) {
                b[(n - 1) / 8] |= 0x80 >> ((n - 1) % 8);
            }
        }
        b
    }

    /// RRCSystemInfoRequest (UL-CCCH) for the given SI messages (5.2.2.3.4, Msg3 based request).
    pub fn build_system_info_request(msgs: &[usize]) -> Result<Vec<u8>, crate::rrc::engine::UperError> {
        let list = Self::requested_si_list(msgs);
        let ies = V::seq(vec![("requested-SI-List", V::Bits(list.to_vec(), 32)), ("spare", V::Bits(vec![0, 0], 12))]);
        let v = V::seq(vec![("message", V::choice("c1", V::choice("rrcSystemInfoRequest", V::seq(vec![("criticalExtensions", V::choice("rrcSystemInfoRequest", ies))]))))]);
        Ok(encode(&UL_CCCH_MESSAGE, &v)?.0)
    }

    /// The request was acknowledged (RACH Msg2 for Msg1 based, Msg4/contention resolution for Msg3 based):
    /// the UE acquires the requested messages immediately; remember it so it is not requested twice.
    pub fn on_request_acknowledged(&mut self, msgs: &[usize]) {
        for n in msgs {
            if !self.requested.contains(n) {
                self.requested.push(*n);
            }
        }
    }

    /// RACH failure of an SI request: it may be repeated (left to UE implementation).
    pub fn on_request_failed(&mut self, msgs: &[usize]) {
        self.requested.retain(|n| !msgs.contains(n));
    }

    /// A SystemInformation message (BCCH-DL-SCH) was received; stores the SIBs it carries. Returns the SIB
    /// numbers stored.
    pub fn on_system_information(&mut self, bytes: &[u8], now: Ms) -> Result<Vec<SibNumber>, crate::rrc::engine::UperError> {
        let v = decode(&BCCH_DL_SCH_MESSAGE, bytes)?;
        let mut out = Vec::new();
        let si = v.path("message.c1.systemInformation.criticalExtensions.systemInformation");
        let Some(list) = si.and_then(|s| s.get("sib-TypeAndInfo")).and_then(|l| l.list()) else { return Ok(out) };
        for item in list {
            let Some((name, val)) = item.alt() else { continue };
            let Some(num) = name.strip_prefix("sib").and_then(|r| r.split('-').next()).and_then(|r| r.parse::<u8>().ok()) else { continue };
            let tag = self.sched.message_of(num).and_then(|m| m.sibs.iter().find(|(n, _)| *n == num)).and_then(|(_, t)| *t);
            self.stored.retain(|s| s.sib != num);
            self.stored.push(StoredSib { sib: num, value: val.clone(), value_tag: tag, cell_identity: self.cell_identity, confirmed_at: now });
            out.push(num);
        }
        for m in self.sched.messages.iter().filter(|m| m.sibs.iter().any(|(s, _)| out.contains(s))) {
            self.requested.retain(|n| *n != m.n);
        }
        Ok(out)
    }

    /// Short Message bit 1 (systemInfoModification): re-acquire from the start of the next modification
    /// period (5.2.2.2.2); returns the frame of that boundary.
    pub fn on_si_modification_indication(&mut self, sfn: u32, mod_period_frames: u32) -> u32 {
        let b = next_modification_boundary(sfn, mod_period_frames);
        self.reacquire_at_sfn = Some(b);
        b
    }

    /// Advance the frame counter: at the boundary the UE re-reads SIB1 and compares value tags. `sfn` is
    /// a monotonically increasing frame count (not wrapped) so the boundary compares directly.
    pub fn tick(&mut self, sfn: u32) -> Option<SiAction> {
        match self.reacquire_at_sfn {
            Some(b) if sfn >= b => {
                self.reacquire_at_sfn = None;
                Some(SiAction::ReacquireSib1)
            }
            _ => None,
        }
    }
}
