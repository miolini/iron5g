//! BCCH-BCH MIB encoding for the fixed-size NR master information block.

use super::pbch::PBCH_HIGHER_LAYER_BITS;

/// Common SCS enumeration in an FR1 cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum CommonSubcarrierSpacing {
    Khz15,
    Khz30,
}

/// MIB's first PDSCH DM-RS position enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum DmrsTypeAPosition {
    Symbol2,
    Symbol3,
}

/// The two four-bit CORESET#0 and SearchSpace#0 table indexes carried in
/// the MIB's fixed-size SIB1 configuration field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdcchConfigSib1 {
    pub control_resource_set_zero: u8,
    pub search_space_zero: u8,
}

/// Release 19 BCCH-BCH MIB fields. This is deliberately an FR1 profile:
/// `scs15or60`/`scs30or120` map to 15/30 kHz, respectively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct MasterInformationBlock {
    pub system_frame_number: u16,
    pub common_subcarrier_spacing: CommonSubcarrierSpacing,
    pub ssb_subcarrier_offset: u8,
    pub dmrs_type_a_position: DmrsTypeAPosition,
    pub pdcch_config_sib1: PdcchConfigSib1,
    pub cell_barred: bool,
    pub intra_frequency_reselection_allowed: bool,
    pub spare: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum MibEncodeError {
    InvalidSystemFrameNumber(u16),
    InvalidSsbSubcarrierOffset(u8),
    InvalidControlResourceSetZero(u8),
    InvalidSearchSpaceZero(u8),
    InvalidSpareBit(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum MibDecodeError {
    NonBinary { index: usize, value: u8 },
    UnsupportedMessageChoice,
}

/// Decode the fixed FR1 MIB and additional timing bits from BCH source order.
/// The returned SSB offset contains the four MIB bits; source bit 29 carries
/// its extension for the applicable FR1 candidate profiles.
pub fn decode_mib_source(
    source: &[u8; 32],
) -> Result<(MasterInformationBlock, u8), MibDecodeError> {
    for (index, &value) in source.iter().enumerate() {
        if value > 1 {
            return Err(MibDecodeError::NonBinary { index, value });
        }
    }
    if source[0] != 0 {
        return Err(MibDecodeError::UnsupportedMessageChoice);
    }
    let bits = |start: usize, end: usize| -> u16 {
        source[start..end]
            .iter()
            .fold(0, |v, &bit| (v << 1) | u16::from(bit))
    };
    let mib = MasterInformationBlock {
        system_frame_number: (bits(1, 7) << 4) | bits(24, 28),
        common_subcarrier_spacing: if source[7] == 0 {
            CommonSubcarrierSpacing::Khz15
        } else {
            CommonSubcarrierSpacing::Khz30
        },
        ssb_subcarrier_offset: bits(8, 12) as u8,
        dmrs_type_a_position: if source[12] == 0 {
            DmrsTypeAPosition::Symbol2
        } else {
            DmrsTypeAPosition::Symbol3
        },
        pdcch_config_sib1: PdcchConfigSib1 {
            control_resource_set_zero: bits(13, 17) as u8,
            search_space_zero: bits(17, 21) as u8,
        },
        cell_barred: source[21] == 0,
        intra_frequency_reselection_allowed: source[22] == 0,
        spare: source[23],
    };
    Ok((mib, source[28]))
}

impl MasterInformationBlock {
    /// Encode `BCCH-BCH-Message { message: mib }` as the 24-bit unaligned PER
    /// sequence carried by the higher-layer BCH payload.
    pub fn encode_bcch_bch(self) -> Result<[u8; PBCH_HIGHER_LAYER_BITS], MibEncodeError> {
        if self.system_frame_number > 1023 {
            return Err(MibEncodeError::InvalidSystemFrameNumber(
                self.system_frame_number,
            ));
        }
        if self.ssb_subcarrier_offset > 15 {
            return Err(MibEncodeError::InvalidSsbSubcarrierOffset(
                self.ssb_subcarrier_offset,
            ));
        }
        if self.pdcch_config_sib1.control_resource_set_zero > 15 {
            return Err(MibEncodeError::InvalidControlResourceSetZero(
                self.pdcch_config_sib1.control_resource_set_zero,
            ));
        }
        if self.pdcch_config_sib1.search_space_zero > 15 {
            return Err(MibEncodeError::InvalidSearchSpaceZero(
                self.pdcch_config_sib1.search_space_zero,
            ));
        }
        if self.spare > 1 {
            return Err(MibEncodeError::InvalidSpareBit(self.spare));
        }

        let mut bits = [0; PBCH_HIGHER_LAYER_BITS];
        let mut cursor = 0;
        // BCCH-BCH-MessageType choice index 0 selects MIB.
        push_bits(&mut bits, &mut cursor, 0, 1);
        // MIB.systemFrameNumber is BIT STRING SIZE(6), MSB first.
        push_bits(&mut bits, &mut cursor, self.system_frame_number >> 4, 6);
        push_bits(
            &mut bits,
            &mut cursor,
            match self.common_subcarrier_spacing {
                CommonSubcarrierSpacing::Khz15 => 0,
                CommonSubcarrierSpacing::Khz30 => 1,
            },
            1,
        );
        push_bits(
            &mut bits,
            &mut cursor,
            u16::from(self.ssb_subcarrier_offset),
            4,
        );
        push_bits(
            &mut bits,
            &mut cursor,
            match self.dmrs_type_a_position {
                DmrsTypeAPosition::Symbol2 => 0,
                DmrsTypeAPosition::Symbol3 => 1,
            },
            1,
        );
        push_bits(
            &mut bits,
            &mut cursor,
            u16::from(self.pdcch_config_sib1.control_resource_set_zero),
            4,
        );
        push_bits(
            &mut bits,
            &mut cursor,
            u16::from(self.pdcch_config_sib1.search_space_zero),
            4,
        );
        push_bits(&mut bits, &mut cursor, u16::from(!self.cell_barred), 1);
        push_bits(
            &mut bits,
            &mut cursor,
            u16::from(!self.intra_frequency_reselection_allowed),
            1,
        );
        push_bits(&mut bits, &mut cursor, u16::from(self.spare), 1);
        debug_assert_eq!(cursor, PBCH_HIGHER_LAYER_BITS);
        Ok(bits)
    }
}

fn push_bits(
    destination: &mut [u8; PBCH_HIGHER_LAYER_BITS],
    cursor: &mut usize,
    value: u16,
    width: usize,
) {
    for shift in (0..width).rev() {
        destination[*cursor] = ((value >> shift) & 1) as u8;
        *cursor += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_mib() -> MasterInformationBlock {
        MasterInformationBlock {
            system_frame_number: 0b10_1101_0110,
            common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
            ssb_subcarrier_offset: 0b1010,
            dmrs_type_a_position: DmrsTypeAPosition::Symbol3,
            pdcch_config_sib1: PdcchConfigSib1 {
                control_resource_set_zero: 0b0110,
                search_space_zero: 0b1001,
            },
            cell_barred: false,
            intra_frequency_reselection_allowed: true,
            spare: 0,
        }
    }

    #[test]
    fn mib_is_encoded_msb_first_as_bcch_bch_choice_and_fixed_fields() {
        let encoded = sample_mib().encode_bcch_bch().unwrap();
        assert_eq!(
            encoded,
            [
                0, // MIB CHOICE
                1, 0, 1, 1, 0, 1, // SFN[9:4]
                1, // scs30or120
                1, 0, 1, 0, // ssb-SubcarrierOffset
                1, // pos3
                0, 1, 1, 0, // controlResourceSetZero
                1, 0, 0, 1, // searchSpaceZero
                1, // notBarred
                0, // allowed
                0, // spare
            ]
        );
        assert_eq!(encoded.len(), PBCH_HIGHER_LAYER_BITS);
    }

    #[test]
    fn mib_encoder_rejects_values_outside_constrained_fields() {
        let mut mib = sample_mib();
        mib.system_frame_number = 1024;
        assert_eq!(
            mib.encode_bcch_bch(),
            Err(MibEncodeError::InvalidSystemFrameNumber(1024))
        );
        let mut mib = sample_mib();
        mib.ssb_subcarrier_offset = 16;
        assert_eq!(
            mib.encode_bcch_bch(),
            Err(MibEncodeError::InvalidSsbSubcarrierOffset(16))
        );
    }
}
