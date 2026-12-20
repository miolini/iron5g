//! gNB paging (WP-18, std): NGAP Paging (TS 38.413 V19.4.0 8.5.1) to PCCH Paging messages on the UE's paging
//! occasion (TS 38.304 7.1), RAN paging of RRC_INACTIVE UEs (I-RNTI records, TS 38.331 5.3.2), SI change
//! Short Messages (6.5) and the DCI format 1_0 P-RNTI fields (TS 38.212 7.3.1.2.1).
//!
//! The scheduler is driven by an absolute radio frame count (SFN = count mod 1024); [`PagingGnb::tick`]
//! returns the transmissions of that frame. PDSCH/PDCCH mapping is the host's: [`PagingTx`] gives the PO
//! number, the PDCCH monitoring occasion range, the PCCH bytes and the DCI short message fields.

use super::paging::{encode_short_message_indicator, PagingParams};
use crate::ngap::aper::V as NV;
use crate::ngap::ids::*;
use crate::ngap::pdu::{decode, Decoded};
use crate::rrc::engine::{encode, V};
use crate::rrc::messages::PCCH_MESSAGE;

/// P-RNTI (TS 38.321 Table 7.1-1).
pub const P_RNTI: u16 = 0xFFFE;
/// At most 32 PagingRecords per Paging message (`maxNrofPageRec`).
pub const MAX_RECORDS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageTarget {
    /// 48-bit 5G-S-TMSI (CN paging, from NGAP).
    STmsi(u64),
    /// fullI-RNTI (RAN paging); the PO is still derived from the UE's 5G-S-TMSI.
    IRnti([u8; 5]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Page {
    target: PageTarget,
    ue_id: u32,
    t: u32,
    non3gpp: bool,
    /// NGAP Paging Priority, if given.
    priority: Option<u16>,
}

/// One paging transmission of a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagingTx {
    /// Absolute frame count.
    pub frame: u32,
    /// Paging occasion index within the PF (`i_s`).
    pub i_s: u32,
    /// First PDCCH monitoring occasion number of the PO and number of occasions (`S * X`).
    pub occasions: (u32, u32),
    /// Short Messages Indicator (01 paging only, 10 short message only, 11 both).
    pub indicator: u8,
    /// Short Messages byte (bit 1 = MSB).
    pub short_message: u8,
    /// UPER PCCH-Message when the indicator announces scheduling information for paging.
    pub pcch: Option<Vec<u8>>,
    pub paged: Vec<PageTarget>,
}

/// What an NGAP Paging carried (after the TAI filter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NgapPage {
    pub s_tmsi: u64,
    pub drx_frames: Option<u32>,
    pub priority: Option<u16>,
    pub non3gpp: bool,
}

/// Decode an NGAP Paging PDU and keep it only when `my_tai` (PLMN, TAC) is in its TAI list (8.5.1).
pub fn decode_ngap_paging(bytes: &[u8], my_tai: ([u8; 3], [u8; 3])) -> Result<Option<NgapPage>, String> {
    let Decoded::Msg(p, _) = decode(bytes).map_err(|e| format!("{e:?}"))? else { return Err("not a known NGAP PDU".into()) };
    if p.proc != PROC_PAGING {
        return Err("not a Paging PDU".into());
    }
    let id = match p.get(ID_UE_PAGING_IDENTITY) {
        Some(NV::Choice(_, v)) => v,
        _ => return Err("UEPagingIdentity missing".into()),
    };
    let bits_val = |v: &NV| -> u64 {
        match v {
            NV::Bits(b, n) => {
                let mut x = 0u64;
                for i in 0..*n as usize {
                    x = (x << 1) | u64::from((b[i / 8] >> (7 - i % 8)) & 1);
                }
                x
            }
            _ => 0,
        }
    };
    let set = bits_val(id.get("aMFSetID").ok_or("aMFSetID")?);
    let ptr = bits_val(id.get("aMFPointer").ok_or("aMFPointer")?);
    let tm = id.get("fiveG-TMSI").and_then(NV::bytes).ok_or("5G-TMSI")?;
    if tm.len() != 4 {
        return Err("5G-TMSI length".into());
    }
    let tmsi = u64::from(u32::from_be_bytes([tm[0], tm[1], tm[2], tm[3]]));
    let s_tmsi = (set << 38) | (ptr << 32) | tmsi;
    let in_list = p.get(ID_TAI_LIST_FOR_PAGING).map_or(false, |l| {
        l.items().iter().any(|i| {
            let t = i.get("tAI");
            t.and_then(|t| t.get("pLMNIdentity")).and_then(NV::bytes) == Some(&my_tai.0[..]) && t.and_then(|t| t.get("tAC")).and_then(NV::bytes) == Some(&my_tai.1[..])
        })
    });
    if !in_list {
        return Ok(None);
    }
    let drx_frames = p.get(ID_PAGING_DRX).and_then(NV::en).and_then(|e| [32u32, 64, 128, 256].get(usize::from(e)).copied());
    Ok(Some(NgapPage { s_tmsi, drx_frames, priority: p.get(ID_PAGING_PRIORITY).and_then(NV::en), non3gpp: p.get(ID_PAGING_ORIGIN).and_then(NV::en).is_some() }))
}

/// Build the PCCH-Message for a set of records.
pub fn encode_pcch(targets: &[(PageTarget, bool)]) -> Result<Vec<u8>, String> {
    let recs: Vec<V> = targets
        .iter()
        .map(|(t, non3gpp)| {
            let id = match t {
                PageTarget::STmsi(x) => V::choice("ng-5G-S-TMSI", V::Bits(x.to_be_bytes()[2..].to_vec(), 48)),
                PageTarget::IRnti(i) => V::choice("fullI-RNTI", V::Bits(i.to_vec(), 40)),
            };
            let mut f = vec![("ue-Identity", id)];
            if *non3gpp {
                f.push(("accessType", V::Enum(0)));
            }
            V::seq(f)
        })
        .collect();
    let v = V::seq(vec![("message", V::choice("c1", V::choice("paging", V::seq(vec![("pagingRecordList", V::List(recs))]))))]);
    encode(&PCCH_MESSAGE, &v).map(|x| x.0).map_err(|e| format!("{e:?}"))
}

/// Paging scheduler of one cell.
pub struct PagingGnb {
    pub params: PagingParams,
    pub tai: ([u8; 3], [u8; 3]),
    pages: Vec<Page>,
    /// SI change indication: (Short Message bits, send until this absolute frame).
    short: Option<(u8, u32)>,
    pub sent: Vec<PagingTx>,
}

impl PagingGnb {
    pub fn new(params: PagingParams, tai: ([u8; 3], [u8; 3])) -> Self {
        PagingGnb { params, tai, pages: Vec::new(), short: None, sent: Vec::new() }
    }

    /// NGAP Paging received from the AMF (8.5.1). Returns whether the page was queued (TAI matched).
    pub fn on_ngap_paging(&mut self, bytes: &[u8]) -> Result<bool, String> {
        let Some(p) = decode_ngap_paging(bytes, self.tai)? else { return Ok(false) };
        let t = self.params.t(&p.drx_frames.into_iter().collect::<Vec<_>>());
        self.pages.push(Page { target: PageTarget::STmsi(p.s_tmsi), ue_id: super::paging::ue_id(p.s_tmsi), t, non3gpp: p.non3gpp, priority: p.priority });
        Ok(true)
    }

    /// RAN paging of an RRC_INACTIVE UE: `s_tmsi` fixes the PO, `ran_paging_cycle` (frames) the UE specific T.
    pub fn page_inactive(&mut self, full_i_rnti: [u8; 5], s_tmsi: u64, ran_paging_cycle: u32) {
        let t = self.params.t(&[ran_paging_cycle]);
        self.pages.push(Page { target: PageTarget::IRnti(full_i_rnti), ue_id: super::paging::ue_id(s_tmsi), t, non3gpp: false, priority: None });
    }

    pub fn pending(&self) -> usize {
        self.pages.len()
    }

    /// Announce a BCCH modification (Short Message bit 1) in every paging occasion until `until_frame`
    /// (normally the start of the next modification period).
    pub fn announce_si_modification(&mut self, until_frame: u32) {
        let (sm, _) = self.short.unwrap_or((0, 0));
        self.short = Some((sm | 0x80, until_frame));
    }

    /// ETWS/CMAS indication (Short Message bit 2).
    pub fn announce_etws_cmas(&mut self, until_frame: u32) {
        let (sm, _) = self.short.unwrap_or((0, 0));
        self.short = Some((sm | 0x40, until_frame));
    }

    /// Transmissions of absolute frame `frame`.
    pub fn tick(&mut self, frame: u32) -> Vec<PagingTx> {
        let sfn = frame % 1024;
        let mut out = Vec::new();
        let short = self.short.filter(|(_, until)| frame < *until).map(|(s, _)| s);
        if self.short.is_some() && short.is_none() {
            self.short = None;
        }
        for i_s in 0..self.params.ns {
            // pages due in this PF/PO
            let mut due: Vec<usize> = Vec::new();
            for (k, p) in self.pages.iter().enumerate() {
                if self.params.is_paging_frame(sfn, p.t, p.ue_id) && self.params.i_s(p.t, p.ue_id) == i_s {
                    due.push(k);
                }
            }
            // short messages go out in every PO of every paging frame of the cell
            let po_frame_exists = {
                let t = self.params.default_cycle;
                let n = self.params.n(t);
                (0..n).any(|k| (sfn + self.params.pf_offset) % t == (t / n) * k)
            };
            if due.is_empty() && !(short.is_some() && po_frame_exists) {
                continue;
            }
            let mut by_prio: Vec<usize> = due.clone();
            by_prio.sort_by_key(|k| self.pages[*k].priority.unwrap_or(u16::MAX));
            by_prio.truncate(MAX_RECORDS);
            let targets: Vec<(PageTarget, bool)> = by_prio.iter().map(|k| (self.pages[*k].target.clone(), self.pages[*k].non3gpp)).collect();
            let pcch = if targets.is_empty() { None } else { encode_pcch(&targets).ok() };
            let tx = PagingTx {
                frame,
                i_s,
                occasions: self.params.occasions(i_s),
                indicator: encode_short_message_indicator(pcch.is_some(), short.is_some()),
                short_message: short.unwrap_or(0),
                paged: targets.iter().map(|t| t.0.clone()).collect(),
                pcch,
            };
            let mut gone: Vec<usize> = by_prio;
            gone.sort_unstable_by(|a, b| b.cmp(a));
            for k in gone {
                self.pages.remove(k);
            }
            self.sent.push(tx.clone());
            out.push(tx);
        }
        out
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
