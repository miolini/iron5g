//! Group-common DCI formats 2_0 .. 2_6 (TS 38.212 V19.4.0 §7.3.1.3.1-7.3.1.3.7).
//!
//! These formats carry blocks addressed by RRC-configured starting positions
//! (`positionInDCI`, `startingBitOfFormat2-3`, `ps-PositionDCI-2-6`, ...), so a
//! payload is a fixed size plus a list of named blocks `(start_bit, width)`.
//! Unused bits are zero. Block semantics (SFI tables, pre-emption bitmaps,
//! TPC mapping) belong to TS 38.213 §11 and are exposed where they matter to
//! the receiver ([`sfi_field_bits`], [`Dci21Indication`]).

use super::{ceil_log2, DciFormatError};
use crate::prelude::*;

/// A block inside a group DCI payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    pub name: &'static str,
    /// Bit offset of the block's MSB in the payload (`a_0` = 0).
    pub start: u16,
    pub width: u8,
}

/// Fixed-size group-common payload with positioned blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupLayout {
    pub payload_bits: usize,
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupError {
    Format(DciFormatError),
    /// Blocks exceed the payload or overlap.
    BlockOutOfRange,
    BlocksOverlap,
    /// Payload size exceeds the format's maximum (128 or 126 bits).
    PayloadTooLarge { max: usize },
    /// Format 2_2/2_3 larger than DCI 1_0 in the same CSS.
    LargerThanFormat10 { payload: usize, format_1_0: usize },
}

impl From<DciFormatError> for GroupError {
    fn from(e: DciFormatError) -> Self {
        GroupError::Format(e)
    }
}

impl GroupLayout {
    pub fn new(payload_bits: usize) -> Self {
        Self { payload_bits, blocks: Vec::new() }
    }

    /// Add a block, validating range and overlap.
    pub fn add(&mut self, name: &'static str, start: u16, width: u8) -> Result<&mut Self, GroupError> {
        if width == 0 || width > 32 || usize::from(start) + usize::from(width) > self.payload_bits {
            return Err(GroupError::BlockOutOfRange);
        }
        let end = start + u16::from(width);
        if self
            .blocks
            .iter()
            .any(|b| start < b.start + u16::from(b.width) && b.start < end)
        {
            return Err(GroupError::BlocksOverlap);
        }
        self.blocks.push(Block { name, start, width });
        Ok(self)
    }

    /// Pack values by block name; unnamed bits are zero.
    pub fn pack(&self, values: &[(&str, u32)]) -> Result<Vec<u8>, GroupError> {
        let mut bits = vec![0u8; self.payload_bits];
        for (name, value) in values {
            let block = self
                .blocks
                .iter()
                .find(|b| b.name == *name)
                .ok_or(DciFormatError::UnknownField)?;
            if block.width < 32 && value >> block.width != 0 {
                return Err(DciFormatError::ValueOutOfRange { width: block.width, value: *value }.into());
            }
            for i in 0..block.width {
                bits[usize::from(block.start) + usize::from(i)] =
                    ((value >> (block.width - 1 - i)) & 1) as u8;
            }
        }
        Ok(bits)
    }

    /// Unpack all blocks by name.
    pub fn unpack(&self, bits: &[u8]) -> Result<Vec<(&'static str, u32)>, GroupError> {
        if bits.len() != self.payload_bits {
            return Err(DciFormatError::WrongLength { expected: self.payload_bits, actual: bits.len() }.into());
        }
        if let Some(index) = bits.iter().position(|&b| b > 1) {
            return Err(DciFormatError::NonBinaryBit { index }.into());
        }
        Ok(self
            .blocks
            .iter()
            .map(|b| {
                let mut v = 0u32;
                for i in 0..usize::from(b.width) {
                    v = (v << 1) | u32::from(bits[usize::from(b.start) + i]);
                }
                (b.name, v)
            })
            .collect())
    }
}

fn checked(payload: usize, max: usize) -> Result<usize, GroupError> {
    if payload > max {
        Err(GroupError::PayloadTooLarge { max })
    } else {
        Ok(payload.max(12))
    }
}

/// DCI 2_0 (SFI-RNTI): size configured by `dci-PayloadSize`, up to 128 bits.
pub fn layout_dci_2_0(payload_bits: usize) -> Result<GroupLayout, GroupError> {
    Ok(GroupLayout::new(checked(payload_bits, 128)?))
}

/// Width of an SFI-index field: `max(ceil(log2(maxSFIindex + 1)), 1)` bits
/// (TS 38.213 V19.5.0 §11.1.1).
pub fn sfi_field_bits(max_sfi_index: u32) -> u8 {
    ceil_log2(max_sfi_index + 1).max(1)
}

/// DCI 2_1 (INT-RNTI): `n` pre-emption indications of 14 bits each; size
/// configured by higher layers up to 126 bits.
pub fn layout_dci_2_1(payload_bits: usize, positions: &[u16]) -> Result<GroupLayout, GroupError> {
    let mut l = GroupLayout::new(checked(payload_bits, 126)?);
    for &p in positions {
        l.add("preemption_indication", p, 14)?;
    }
    Ok(l)
}

/// One DCI 2_1 pre-emption indication: 14 bits, one per reference time-
/// frequency partition (TS 38.213 §11.2: 14 x 1 symbol-group or 7 x 2 RB-group).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dci21Indication(pub u16);

impl Dci21Indication {
    /// Bit `i` (0 = MSB) of the 14-bit bitmap.
    pub fn bit(self, i: u8) -> bool {
        (self.0 >> (13 - i)) & 1 == 1
    }
}

/// DCI 2_2 block width: 2 bits (TPC) plus a closed-loop indicator bit when two
/// power-control adjustment states are configured (§7.3.1.3.3).
pub fn dci_2_2_block_bits(two_adjustment_states: bool) -> u8 {
    2 + u8::from(two_adjustment_states)
}

/// DCI 2_2 (TPC-PUSCH/PUCCH-RNTI): blocks at the RRC positions; zero-extended
/// to the payload size of DCI 1_0 in the common search space of the same cell.
pub fn layout_dci_2_2(
    blocks: &[(u16, bool)],
    format_1_0_css_bits: usize,
) -> Result<GroupLayout, GroupError> {
    let needed = blocks
        .iter()
        .map(|&(p, two)| usize::from(p) + usize::from(dci_2_2_block_bits(two)))
        .max()
        .unwrap_or(0);
    if needed > format_1_0_css_bits {
        return Err(GroupError::LargerThanFormat10 { payload: needed, format_1_0: format_1_0_css_bits });
    }
    let mut l = GroupLayout::new(format_1_0_css_bits);
    for &(p, two) in blocks {
        let w = dci_2_2_block_bits(two);
        if two {
            l.add("closed_loop_indicator", p, 1)?;
            l.add("tpc_command", p + 1, 2)?;
        } else {
            l.add("tpc_command", p, w)?;
        }
    }
    Ok(l)
}

/// One DCI 2_3 block (§7.3.1.3.4): optional 2-bit SRS request then TPC
/// commands (2 bits each) with optional 1-bit closed-loop indicators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dci23Block {
    pub start: u16,
    pub srs_request: bool,
    pub tpc_commands: u8,
    pub closed_loop_indicators: bool,
}

/// DCI 2_3 (TPC-SRS-RNTI) padded to the DCI 1_0 CSS payload size.
pub fn layout_dci_2_3(
    blocks: &[Dci23Block],
    format_1_0_css_bits: usize,
) -> Result<GroupLayout, GroupError> {
    let mut l = GroupLayout::new(format_1_0_css_bits);
    for b in blocks {
        let mut cursor = b.start;
        if b.srs_request {
            l.add("srs_request", cursor, 2)?;
            cursor += 2;
        }
        for _ in 0..b.tpc_commands {
            l.add("tpc_command", cursor, 2)?;
            cursor += 2;
            if b.closed_loop_indicators {
                l.add("closed_loop_indicator", cursor, 1)?;
                cursor += 1;
            }
        }
    }
    Ok(l)
}

/// DCI 2_4 (CI-RNTI): `dci-PayloadSizeForCI` up to 126 bits; one cancellation
/// indication of `ci_payload_size` bits per UL carrier.
pub fn layout_dci_2_4(
    payload_bits: usize,
    ci_payload_size: u8,
    position: u16,
) -> Result<GroupLayout, GroupError> {
    let mut l = GroupLayout::new(checked(payload_bits, 126)?);
    l.add("cancellation_indication", position, ci_payload_size)?;
    Ok(l)
}

/// DCI 2_5 (AI-RNTI): availability indicators, size up to 128 bits.
pub fn layout_dci_2_5(payload_bits: usize) -> Result<GroupLayout, GroupError> {
    Ok(GroupLayout::new(checked(payload_bits, 128)?))
}

/// DCI 2_6 (PS-RNTI): wake-up indication (1 bit) plus an optional SCell
/// dormancy bitmap of `dormancy_bits` (0-5) at `ps-PositionDCI-2-6`; size from
/// `sizeDCI-2-6`.
pub fn layout_dci_2_6(
    size_dci_2_6: usize,
    position: u16,
    dormancy_bits: u8,
) -> Result<GroupLayout, GroupError> {
    let mut l = GroupLayout::new(size_dci_2_6.max(12));
    l.add("wake_up_indication", position, 1)?;
    if dormancy_bits > 0 {
        l.add("scell_dormancy_bitmap", position + 1, dormancy_bits)?;
    }
    Ok(l)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dci_2_0_sfi_fields_roundtrip_at_rrc_positions() {
        let w = sfi_field_bits(55); // formats 0..55 -> 6 bits
        assert_eq!(w, 6);
        assert_eq!(sfi_field_bits(0), 1); // at least one bit
        let mut l = layout_dci_2_0(40).unwrap();
        l.add("sfi_1", 0, w).unwrap();
        l.add("sfi_2", 6, w).unwrap();
        l.add("switch_flag", 30, 1).unwrap();
        let bits = l.pack(&[("sfi_1", 54), ("sfi_2", 3), ("switch_flag", 1)]).unwrap();
        assert_eq!(bits.len(), 40);
        let v = l.unpack(&bits).unwrap();
        assert_eq!(v[0], ("sfi_1", 54));
        assert_eq!(v[1], ("sfi_2", 3));
        assert_eq!(v[2], ("switch_flag", 1));
        assert!(matches!(layout_dci_2_0(129), Err(GroupError::PayloadTooLarge { max: 128 })));
    }

    #[test]
    fn dci_2_1_carries_14_bit_indications() {
        let l = layout_dci_2_1(42, &[0, 14, 28]).unwrap();
        let bits = l
            .pack(&[("preemption_indication", 0b10_0000_0000_0001)])
            .unwrap();
        let v = l.unpack(&bits).unwrap();
        assert_eq!(v[0].1, 0b10_0000_0000_0001);
        assert!(Dci21Indication(v[0].1 as u16).bit(0));
        assert!(Dci21Indication(v[0].1 as u16).bit(13));
        assert!(layout_dci_2_1(127, &[]).is_err());
    }

    #[test]
    fn dci_2_2_pads_to_format_1_0_and_uses_3_bit_blocks_with_closed_loop() {
        let l = layout_dci_2_2(&[(0, false), (2, true)], 39).unwrap();
        assert_eq!(l.payload_bits, 39);
        let bits = l.pack(&[("tpc_command", 2)]).unwrap(); // first block
        assert_eq!(&bits[..2], &[1, 0]);
        assert_eq!(dci_2_2_block_bits(true), 3);
        assert!(matches!(
            layout_dci_2_2(&[(40, false)], 39),
            Err(GroupError::LargerThanFormat10 { .. })
        ));
    }

    #[test]
    fn dci_2_3_block_has_srs_request_then_tpc_commands() {
        let l = layout_dci_2_3(
            &[Dci23Block { start: 4, srs_request: true, tpc_commands: 2, closed_loop_indicators: true }],
            41,
        )
        .unwrap();
        // 2 + (2+1) + (2+1) = 8 bits from bit 4.
        assert_eq!(l.blocks.len(), 5);
        assert_eq!(l.blocks.last().unwrap().start, 4 + 2 + 3 + 2);
        assert!(l.pack(&[("srs_request", 3)]).is_ok());
    }

    #[test]
    fn dci_2_4_and_2_6_blocks() {
        let l = layout_dci_2_4(40, 5, 3).unwrap();
        assert_eq!(l.unpack(&l.pack(&[("cancellation_indication", 17)]).unwrap()).unwrap()[0].1, 17);
        let l = layout_dci_2_6(15, 2, 3).unwrap();
        let bits = l.pack(&[("wake_up_indication", 1), ("scell_dormancy_bitmap", 5)]).unwrap();
        assert_eq!(&bits[2..6], &[1, 1, 0, 1]);
        assert_eq!(layout_dci_2_5(100).unwrap().payload_bits, 100);
        assert!(layout_dci_2_5(129).is_err());
    }

    #[test]
    fn overlapping_or_out_of_range_blocks_are_rejected() {
        let mut l = GroupLayout::new(20);
        l.add("a", 0, 8).unwrap();
        assert_eq!(l.add("b", 4, 8).unwrap_err(), GroupError::BlocksOverlap);
        assert_eq!(l.add("c", 18, 4).unwrap_err(), GroupError::BlockOutOfRange);
    }
}
