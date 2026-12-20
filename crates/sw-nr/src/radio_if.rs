//! Radio mailbox item format: the seam between a UE modem (L2/L3, e.g. the
//! bare-metal modem firmware) and the physical layer (the modeled PHY
//! accelerator today; the O-RAN fronthaul / O-RU / room RF later).
//!
//! Everything crossing the seam is "L1 events + MAC transport blocks": a
//! fixed 12-byte header followed by the MAC TB (or nothing for pure L1
//! events). `no_std`; shared by `ue_modem`, the firmware, `RanCore` and
//! `sw-machine::modem_fw`. The wire layout is documented in
//! docs/modem-fw.md ("Radio item format").
//!
//! Header (little endian):
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 1 | `kind` ([`ItemKind`]) |
//! | 1 | 1 | `flags` (kind specific, see [`RadioItem`] constructors) |
//! | 2 | 2 | `rnti` (RA-RNTI / TC-RNTI / C-RNTI / SI-RNTI, kind specific) |
//! | 4 | 4 | `slot` (L1 slot counter, 30 kHz SCS, 0.5 ms) at the event |
//! | 8 | 4 | `info` (kind specific) |
//! | 12 | .. | payload |

#[allow(unused_imports)]
use crate::prelude::*;

pub const ITEM_HEADER_LEN: usize = 12;

/// SI-RNTI (TS 38.321 Table 7.1-1).
pub const SI_RNTI: u16 = 0xFFFF;

/// Item kinds. Downlink kinds are `0x01..0x7F`, uplink kinds `0x81..`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ItemKind {
    /// DL: BCCH-BCH TB (the 24-bit MIB, 3 bytes, MSB first) received on PBCH.
    /// `flags` = SSB index, `info` = the SS-SINR of the block when the PHY
    /// measures it ([`ss_sinr_info`]; 0 = not measured).
    DlBcchBch = 0x01,
    /// DL: BCCH-DL-SCH TB (SIB1, transparent MAC) on PDSCH scheduled by
    /// SI-RNTI. `rnti` = SI-RNTI.
    DlBcchDlSch = 0x02,
    /// DL: DL-SCH TB carrying a MAC RAR PDU (TS 38.321 6.1.5, 6.2.3).
    /// `rnti` = RA-RNTI it was addressed to, `info` = size in bytes of the
    /// transport block the UL grant in the RAR describes (the accelerator
    /// resolves the 27-bit grant per TS 38.213 8.2 / TS 38.214 6.1.4).
    DlRar = 0x03,
    /// DL: DL-SCH TB on the DL-CCCH/Msg4 path, addressed to TC-RNTI
    /// (`rnti`): contention resolution CE plus DL-CCCH SDU.
    DlCcch = 0x04,
    /// DL: DL-SCH TB addressed to the C-RNTI (`rnti`): SRB1/DRB1 MAC PDU.
    DlDcch = 0x05,
    /// DL L1 event: the accelerator transmitted the last PRACH. `slot` =
    /// slot of the PRACH end; `info` = `s_id | t_id << 8 | f_id << 16 |
    /// ul_carrier_id << 24`, the occasion indexes of TS 38.321 5.1.3.
    DlPrachSent = 0x06,
    /// UL: PRACH preamble request. `flags` = preamble index, `rnti` = SSB
    /// index, `info` = PREAMBLE_POWER_RAMPING_COUNTER.
    UlPrach = 0x81,
    /// UL: UL-SCH TB for Msg3 (CCCH). `info` = granted TB size in bytes.
    UlCcch = 0x82,
    /// UL: UL-SCH TB on the C-RNTI (`rnti`): SRB1/DRB1 MAC PDU.
    UlDcch = 0x83,
    /// UL: MAC -> L1 timing advance command (TS 38.321 5.2). `flags` = 0: the
    /// 12-bit command of a RAR, `info` = T_A (0..3846), `rnti` = TC-RNTI;
    /// N_TA = T_A * 16 * 64 / 2^mu (TS 38.213 4.2), applied to the first
    /// transmission after the RAR. `flags` = 1: the 6-bit Timing Advance
    /// Command MAC CE, `info` = T_A (0..63), N_TA += (T_A - 31) * 16 * 64 /
    /// 2^mu from uplink slot n + k + 1 (`phy::ta::adjustment_slot`).
    UlTimingAdvance = 0x84,
}

impl ItemKind {
    pub fn from_u8(v: u8) -> Option<ItemKind> {
        Some(match v {
            0x01 => ItemKind::DlBcchBch,
            0x02 => ItemKind::DlBcchDlSch,
            0x03 => ItemKind::DlRar,
            0x04 => ItemKind::DlCcch,
            0x05 => ItemKind::DlDcch,
            0x06 => ItemKind::DlPrachSent,
            0x81 => ItemKind::UlPrach,
            0x82 => ItemKind::UlCcch,
            0x83 => ItemKind::UlDcch,
            0x84 => ItemKind::UlTimingAdvance,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RadioItem {
    pub kind: ItemKind,
    pub flags: u8,
    pub rnti: u16,
    pub slot: u32,
    pub info: u32,
    pub payload: Vec<u8>,
}

/// `info` of a `DlBcchBch` item carrying the SS-SINR the PHY measured on that SS/PBCH block: bit 31 set, the low 31 bits
/// are the linear SINR in Q12 plus 2^20 (so a single-block estimate may be slightly negative at low SNR; range -256 ..
/// about 2.6e5 = 54 dB). `info` = 0 (PHYs without a measurement) means "not measured".
pub fn ss_sinr_info(linear_q12: i64) -> u32 {
    0x8000_0000 | (linear_q12.clamp(-(1 << 20), (1 << 30) - 1) + (1 << 20)) as u32
}

/// The linear SS-SINR (Q12) of a `DlBcchBch` item, if its PHY measured one ([`ss_sinr_info`]).
pub fn info_ss_sinr(info: u32) -> Option<i64> {
    (info & 0x8000_0000 != 0).then(|| i64::from(info & 0x7fff_ffff) - (1 << 20))
}

impl RadioItem {
    pub fn new(kind: ItemKind, payload: Vec<u8>) -> Self {
        RadioItem { kind, flags: 0, rnti: 0, slot: 0, info: 0, payload }
    }

    pub fn with_rnti(mut self, rnti: u16) -> Self {
        self.rnti = rnti;
        self
    }

    pub fn with_slot(mut self, slot: u32) -> Self {
        self.slot = slot;
        self
    }

    pub fn with_info(mut self, info: u32) -> Self {
        self.info = info;
        self
    }

    pub fn with_flags(mut self, flags: u8) -> Self {
        self.flags = flags;
        self
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(ITEM_HEADER_LEN + self.payload.len());
        v.push(self.kind as u8);
        v.push(self.flags);
        v.extend_from_slice(&self.rnti.to_le_bytes());
        v.extend_from_slice(&self.slot.to_le_bytes());
        v.extend_from_slice(&self.info.to_le_bytes());
        v.extend_from_slice(&self.payload);
        v
    }

    pub fn decode(b: &[u8]) -> Option<RadioItem> {
        if b.len() < ITEM_HEADER_LEN {
            return None;
        }
        Some(RadioItem {
            kind: ItemKind::from_u8(b[0])?,
            flags: b[1],
            rnti: u16::from_le_bytes([b[2], b[3]]),
            slot: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            info: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            payload: b[ITEM_HEADER_LEN..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_round_trips() {
        let i = RadioItem::new(ItemKind::DlRar, vec![1, 2, 3]).with_rnti(0x1234).with_slot(99).with_info(7).with_flags(5);
        assert_eq!(RadioItem::decode(&i.encode()), Some(i));
        assert!(RadioItem::decode(&[0x99; 12]).is_none());
        assert!(RadioItem::decode(&[0x01; 4]).is_none());
    }
}
