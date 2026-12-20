//! O-RAN Open Fronthaul Section Type 1 codecs and bounded Type 3 scheduling encoder.
//!
//! Encoders emit one Ethernet-transport eCPRI v2.0 C-plane type-2 scheduling
//! message and one U-plane type-0 IQ message using O-RAN CUS v17.01 Section
//! Type 1. A single Section Type 3 C-plane encoder covers bounded PRACH/mixed-
//! numerology scheduling fields. M-plane setup, time synchronization, and
//! Ethernet framing are separate.

use crate::ecpri::{
    encode_pdu, parse_pdu, EncodeError as EcpriEncodeError, IqData, Message,
    ParseError as EcpriParseError,
};
use crate::phy::{
    demodulate_symbol, modulate_symbol, Complex64, OfdmConfig, OfdmError, OfdmSlotGrid,
    SYMBOLS_PER_SLOT,
};

const ECPRI_IQ_DATA: u8 = 0;
const ECPRI_REAL_TIME_CONTROL: u8 = 2;
const ORAN_PAYLOAD_VERSION: u8 = 1;
const ORAN_FILTER_INDEX: u8 = 0;
const ORAN_IQ_BYTES_PER_RE: usize = 4;
const RE_PER_PRB: usize = 12;
const N48_CARRIER_PRBS: usize = 273;
const ETHERTYPE_ECPRI: u16 = 0xaefe;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_PROVIDER_VLAN: u16 = 0x88a8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SymbolTime {
    /// O-RAN frame identifier, 8 bits.
    pub frame_id: u8,
    /// Subframe within the frame, 0..15.
    pub subframe_id: u8,
    /// Slot within the subframe, 0..63 on this interface.
    pub slot_id: u8,
    /// OFDM symbol within the slot, 0..63 on this interface.
    pub symbol_id: u8,
}

/// Section Type 3 scheduling parameters for a PRACH or mixed-numerology
/// receive section. Values use the units and bit encodings in O-RAN CUS
/// V17.01; `frame_structure` is FFT-size code in the high nibble and μ/SCS
/// code in the low nibble.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SectionType3Config {
    pub direction: Direction,
    pub filter_index: u8,
    pub time: SymbolTime,
    pub time_offset_ts: u16,
    pub frame_structure: u8,
    pub cp_length_ts: u16,
    pub section_id: u16,
    pub start_prb: u16,
    pub num_prbs: u8,
    pub re_mask: u16,
    pub num_symbols: u8,
    pub beam_id: u16,
    /// Signed number of half-subcarrier steps, encoded in 24-bit two's complement.
    pub frequency_offset_half_subcarriers: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedSectionType3Control {
    pub eaxc_id: u16,
    pub sequence_id: u8,
    pub config: SectionType3Config,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedSectionType3User {
    pub eaxc_id: u16,
    pub sequence_id: u8,
    pub time: SymbolTime,
    pub section_id: u16,
    pub start_prb: u16,
    pub num_prbs: u16,
    pub samples: Vec<IqSampleI16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct IqSampleI16 {
    pub i: i16,
    pub q: i16,
}

/// Explicit rational scale from the grid's floating point values to signed
/// 16-bit fronthaul sample units. It is configuration, not a radio standard
/// constant; values that would overflow are rejected rather than clipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct IqQuantizationScale {
    pub numerator: u32,
    pub denominator: u32,
}

/// O-RAN `dataDirection`: 0 is uplink and 1 is downlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum Direction {
    Uplink,
    Downlink,
}

impl Direction {
    const fn wire_bit(self) -> u8 {
        match self {
            Self::Uplink => 0,
            Self::Downlink => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SectionPair {
    pub direction: Direction,
    /// Send this C-plane description before its corresponding U-plane packet.
    pub control_plane: Vec<u8>,
    pub user_plane: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedSection {
    pub direction: Direction,
    pub eaxc_id: u16,
    pub control_sequence_id: u8,
    pub user_sequence_id: u8,
    pub time: SymbolTime,
    pub section_id: u16,
    pub start_prb: u16,
    pub num_prbs: u16,
    pub samples: Vec<IqSampleI16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedControlSection {
    pub direction: Direction,
    pub eaxc_id: u16,
    pub sequence_id: u8,
    pub time: SymbolTime,
    pub section_id: u16,
    pub start_prb: u16,
    pub num_prbs: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedUserSection {
    pub direction: Direction,
    pub eaxc_id: u16,
    pub sequence_id: u8,
    pub time: SymbolTime,
    pub section_id: u16,
    pub start_prb: u16,
    pub num_prbs: u16,
    pub samples: Vec<IqSampleI16>,
}

/// Ethernet II addressing and optional 802.1Q/802.1ad tags for a fronthaul
/// link. MAC addresses and tag values are deployment configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct EthernetConfig {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    pub vlan: Option<VlanTag>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct VlanTag {
    /// 0x8100 for customer VLAN or 0x88a8 for provider VLAN.
    pub tpid: u16,
    /// Full Tag Control Information field, including PCP/DEI/VID.
    pub tci: u16,
}

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum EthernetError {
    UnsupportedVlanProtocol(u16),
    TooManyVlanTags,
    NotEcpri(u16),
    Truncated,
    InvalidEcpri(EcpriParseError),
}

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SymbolTransformError {
    UnsupportedGridNumerology(u8),
    GridFftTooSmall { minimum: usize, actual: usize },
    InvalidScale,
    InvalidPrbRange,
    InvalidSectionType3,
    InvalidTime,
    InvalidSymbol(u8),
    WrongSampleCount { expected: usize, actual: usize },
    NonFiniteIq,
    IqOutOfRange,
    Ofdm(OfdmError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetEcpriFrame<'a> {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    pub vlan: Option<VlanTag>,
    pub ecpri_pdu: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct EthernetSectionPair {
    /// Transmit before `user_plane`, within the section's fronthaul deadline.
    pub control_plane: Vec<u8>,
    pub user_plane: Vec<u8>,
}

/// Backward-compatible name retained for the original downlink API.
pub type DownlinkSectionPair = SectionPair;
/// Backward-compatible name retained for the original downlink parser API.
pub type DecodedDownlinkSection = DecodedSection;

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum ParseError {
    Ecpri(EcpriParseError),
    UnexpectedMessageType { expected: u8, actual: u8 },
    MultipleMessages,
    TruncatedApplication,
    InvalidSequence(u16),
    UnsupportedHeader,
    UnsupportedSection,
    InvalidCarrierSize,
    InvalidPrbRange,
    InvalidSectionType3,
    WrongIqLength { expected: usize, actual: usize },
    ControlUserMismatch,
}

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum EncodeError {
    InvalidTime,
    InvalidSectionId,
    InvalidPrbRange,
    InvalidCarrierSize,
    UnsupportedGridNumerology(u8),
    InvalidGridConfig(OfdmError),
    GridFftTooSmall {
        minimum: usize,
        actual: usize,
    },
    GridSlotMismatch {
        expected: u8,
        actual: usize,
    },
    WrongGridSymbolCount {
        expected: usize,
        actual: usize,
    },
    WrongGridBinCount {
        symbol: usize,
        expected: usize,
        actual: usize,
    },
    InvalidQuantizationScale,
    NonFiniteIq,
    IqOutOfRange,
    WrongIqCount {
        expected: usize,
        actual: usize,
    },
    IqDataTooLong,
    ControlDataTooLong,
    InvalidSectionType3Config,
    Ecpri(EcpriEncodeError),
}

/// Encode one eCPRI type 2 C-plane message containing a single O-RAN Section
/// Type 3 scheduling section. The caller supplies the endpoint's negotiated
/// filter/FFT/SCS and radio-time values; unsupported sections/extensions are
/// intentionally not synthesized.
pub fn encode_section_type3_control(
    eaxc_id: u16,
    sequence_id: u8,
    config: SectionType3Config,
    carrier_prbs: u16,
) -> Result<Vec<u8>, EncodeError> {
    validate_section_type3_config(config, carrier_prbs)
        .map_err(|_| EncodeError::InvalidSectionType3Config)?;
    let time = config.time;
    let mut application = Vec::with_capacity(33);
    application.push(
        (config.direction.wire_bit() << 7) | (ORAN_PAYLOAD_VERSION << 4) | config.filter_index,
    );
    application.push(time.frame_id);
    application.push((time.subframe_id << 4) | (time.slot_id >> 2));
    application.push(((time.slot_id & 0x03) << 6) | time.symbol_id);
    application.push(1); // one section
    application.push(3); // Section Type 3
    application.extend_from_slice(&config.time_offset_ts.to_be_bytes());
    application.push(config.frame_structure);
    application.extend_from_slice(&config.cp_length_ts.to_be_bytes());
    application.push(0); // uncompressed 16-bit IQ

    application.push((config.section_id >> 4) as u8);
    application.push((((config.section_id & 0x0f) << 4) | (config.start_prb >> 8)) as u8);
    application.push(config.start_prb as u8);
    application.push(config.num_prbs);
    application.push((config.re_mask >> 4) as u8);
    application.push((((config.re_mask & 0x0f) << 4) | u16::from(config.num_symbols)) as u8);
    application.push((config.beam_id >> 8) as u8); // ef=0, beamId[14:8]
    application.push(config.beam_id as u8);
    let freq = (config.frequency_offset_half_subcarriers as u32) & 0x00ff_ffff;
    application.extend_from_slice(&freq.to_be_bytes()[1..]);
    application.push(0); // reserved

    let payload = encode_control_payload(eaxc_id, sequence_id, &application)?;
    encode_pdu(&[Message {
        message_type: ECPRI_REAL_TIME_CONTROL,
        payload: &payload,
    }])
    .map_err(EncodeError::Ecpri)
}

/// Encode the three Type 3 control descriptions for the edge/middle PRB RE
/// masks of an n48 L_RA=139 A1 allocation. The descriptions share one section
/// ID so the fragmented U-plane ranges cite the scheduled section correctly.
pub fn encode_n48_prach_a1_control_sections(
    eaxc_id: u16,
    first_sequence_id: u8,
    base: SectionType3Config,
    carrier_prbs: u16,
) -> Result<Vec<Vec<u8>>, EncodeError> {
    let sections = split_n48_prach_a1_section_type3(base, carrier_prbs)?;
    sections
        .into_iter()
        .enumerate()
        .map(|(index, config)| {
            encode_section_type3_control(
                eaxc_id,
                first_sequence_id.wrapping_add(index as u8),
                config,
                carrier_prbs,
            )
        })
        .collect()
}

fn validate_section_type3_config(config: SectionType3Config, carrier_prbs: u16) -> Result<(), ()> {
    let time = config.time;
    if time.subframe_id > 15
        || time.symbol_id > 13
        || config.filter_index > 0x0f
        || config.section_id > 0x0fff
        || config.start_prb > 0x03ff
        || config.num_prbs == 0
        || config.re_mask > 0x0fff
        || config.num_symbols == 0
        || config.num_symbols > 15
        || u16::from(time.symbol_id) + u16::from(config.num_symbols) > 14
        || config.beam_id > 0x7fff
        || !(-0x80_0000..=0x7f_ffff).contains(&config.frequency_offset_half_subcarriers)
        || carrier_prbs == 0
        || carrier_prbs > 1024
        || config.start_prb + u16::from(config.num_prbs) > carrier_prbs
    {
        return Err(());
    }
    let fft_code = config.frame_structure >> 4;
    let scs_code = config.frame_structure & 0x0f;
    if !(4..=14).contains(&fft_code) || scs_code > 4 {
        return Err(());
    }
    let slots_per_subframe = 1u32 << scs_code;
    let slot_length_ts = 30_720u32 / slots_per_subframe;
    if u32::from(time.slot_id) >= slots_per_subframe
        || u32::from(config.time_offset_ts) >= slot_length_ts
        || (config.direction == Direction::Downlink && config.cp_length_ts == 0)
    {
        return Err(());
    }
    Ok(())
}

/// Decode one unfragmented eCPRI type 2 C-plane message containing exactly
/// one Section Type 3 section. Unsupported extensions, compression, and
/// malformed reserved fields are rejected.
pub fn decode_section_type3_control(
    packet: &[u8],
    carrier_prbs: u16,
) -> Result<DecodedSectionType3Control, ParseError> {
    let message = single_ecpri_message(packet, ECPRI_REAL_TIME_CONTROL)?;
    let payload = message.payload;
    if payload.len() < 4 {
        return Err(ParseError::TruncatedApplication);
    }
    let eaxc_id = u16::from_be_bytes([payload[0], payload[1]]);
    let sequence_id = unfragmented_sequence(u16::from_be_bytes([payload[2], payload[3]]))?;
    let app = &payload[4..];
    if app.len() != 24 {
        return Err(ParseError::TruncatedApplication);
    }
    let direction = match app[0] >> 7 {
        0 => Direction::Uplink,
        1 => Direction::Downlink,
        _ => unreachable!(),
    };
    if (app[0] >> 4) & 0x07 != ORAN_PAYLOAD_VERSION || app[4] != 1 || app[5] != 3 {
        return Err(ParseError::UnsupportedHeader);
    }
    let time = SymbolTime {
        frame_id: app[1],
        subframe_id: app[2] >> 4,
        slot_id: ((app[2] & 0x0f) << 2) | (app[3] >> 6),
        symbol_id: app[3] & 0x3f,
    };
    if app[11] != 0 {
        return Err(ParseError::UnsupportedHeader);
    }
    let section = &app[12..24];
    let section_id = (u16::from(section[0]) << 4) | u16::from(section[1] >> 4);
    let rb = (section[1] >> 3) & 1;
    let sym_inc = (section[1] >> 2) & 1;
    let start_prb = (u16::from(section[1] & 0x03) << 8) | u16::from(section[2]);
    let re_mask = (u16::from(section[4]) << 4) | u16::from(section[5] >> 4);
    let extension_flag = section[6] >> 7;
    if rb != 0 || sym_inc != 0 || extension_flag != 0 || section[11] != 0 {
        return Err(ParseError::UnsupportedSection);
    }
    let raw_frequency_offset =
        (u32::from(section[8]) << 16) | (u32::from(section[9]) << 8) | u32::from(section[10]);
    let frequency_offset_half_subcarriers = if raw_frequency_offset & 0x80_0000 != 0 {
        (raw_frequency_offset | 0xff00_0000) as i32
    } else {
        raw_frequency_offset as i32
    };
    let config = SectionType3Config {
        direction,
        filter_index: app[0] & 0x0f,
        time,
        time_offset_ts: u16::from_be_bytes([app[6], app[7]]),
        frame_structure: app[8],
        cp_length_ts: u16::from_be_bytes([app[9], app[10]]),
        section_id,
        start_prb,
        num_prbs: section[3],
        re_mask,
        num_symbols: section[5] & 0x0f,
        beam_id: (u16::from(section[6] & 0x7f) << 8) | u16::from(section[7]),
        frequency_offset_half_subcarriers,
    };
    validate_section_type3_config(config, carrier_prbs)
        .map_err(|_| ParseError::InvalidSectionType3)?;
    Ok(DecodedSectionType3Control {
        eaxc_id,
        sequence_id,
        config,
    })
}

/// Decode one grant-matched O-RAN Section Type 3 uplink IQ eCPRI PDU.
/// `expected` is the corresponding C-plane section; its RE mask defines the
/// number of IQ values carried in this U-plane fragment.
pub fn decode_section_type3_uplink_iq(
    user_plane: &[u8],
    expected: SectionType3Config,
    carrier_prbs: u16,
) -> Result<DecodedSectionType3User, ParseError> {
    validate_section_type3_config(expected, carrier_prbs)
        .map_err(|_| ParseError::InvalidSectionType3)?;
    if expected.direction != Direction::Uplink {
        return Err(ParseError::InvalidSectionType3);
    }
    let messages = parse_pdu(user_plane).map_err(ParseError::Ecpri)?;
    if messages.len() != 1 {
        return Err(ParseError::MultipleMessages);
    }
    let message = &messages[0];
    if message.message_type != ECPRI_IQ_DATA {
        return Err(ParseError::UnexpectedMessageType {
            expected: ECPRI_IQ_DATA,
            actual: message.message_type,
        });
    }
    let iq = message.iq_data().ok_or(ParseError::TruncatedApplication)?;
    let sequence_id = unfragmented_sequence(iq.seq_id)?;
    let app = iq.data;
    if app.len() < 10 {
        return Err(ParseError::TruncatedApplication);
    }
    if app[0] >> 7 != Direction::Uplink.wire_bit()
        || (app[0] >> 4) & 0x07 != ORAN_PAYLOAD_VERSION
        || app[0] & 0x0f != expected.filter_index
        || app[8] != 0
        || app[9] != 0
    {
        return Err(ParseError::UnsupportedHeader);
    }
    let time = SymbolTime {
        frame_id: app[1],
        subframe_id: app[2] >> 4,
        slot_id: ((app[2] & 0x0f) << 2) | (app[3] >> 6),
        symbol_id: app[3] & 0x3f,
    };
    let section_id = (u16::from(app[4]) << 4) | u16::from(app[5] >> 4);
    let start_prb = (u16::from(app[5] & 0x0f) << 8) | u16::from(app[6]);
    let num_prbs = if app[7] == 0 { 256 } else { u16::from(app[7]) };
    if time.frame_id != expected.time.frame_id
        || time.subframe_id != expected.time.subframe_id
        || time.slot_id != expected.time.slot_id
        || !(expected.time.symbol_id..expected.time.symbol_id + expected.num_symbols)
            .contains(&time.symbol_id)
        || section_id != expected.section_id
        || start_prb != expected.start_prb
        || num_prbs != u16::from(expected.num_prbs)
    {
        return Err(ParseError::ControlUserMismatch);
    }
    validate_section(section_id, start_prb, num_prbs, carrier_prbs, time)
        .map_err(|_| ParseError::InvalidPrbRange)?;
    // O-RAN CUS (ETSI TS 103 859 v07.02 / O-RAN.WG4.CUS clause 8.3.3 "PRACH data is handled similarly"): the U-plane
    // always carries whole 12-RE blocks (numPrbu x 12 REs); REs the C-plane reMask does not select are sent as zero.
    // The decoded samples are the REs selected by `re_mask`.
    let expected_bytes = usize::from(num_prbs) * 12 * ORAN_IQ_BYTES_PER_RE;
    let iq_bytes = &app[10..];
    if iq_bytes.len() != expected_bytes {
        return Err(ParseError::WrongIqLength {
            expected: expected_bytes,
            actual: iq_bytes.len(),
        });
    }
    let samples = iq_bytes
        .chunks_exact(ORAN_IQ_BYTES_PER_RE)
        .enumerate()
        .filter(|(n, _)| expected.re_mask & (1 << (11 - n % 12)) != 0)
        .map(|(_, sample)| IqSampleI16 {
            i: i16::from_be_bytes([sample[0], sample[1]]),
            q: i16::from_be_bytes([sample[2], sample[3]]),
        })
        .collect();
    Ok(DecodedSectionType3User {
        eaxc_id: iq.pc_id,
        sequence_id,
        time,
        section_id,
        start_prb,
        num_prbs,
        samples,
    })
}

/// Encode one uncompressed 16-bit uplink U-plane section governed by an
/// O-RAN Section Type 3 grant. IQ samples are provided in ascending PRB and
/// ascending-frequency RE order, with only REs selected by `re_mask` present.
pub fn encode_section_type3_uplink_iq(
    eaxc_id: u16,
    sequence_id: u8,
    config: SectionType3Config,
    carrier_prbs: u16,
    samples: &[IqSampleI16],
) -> Result<Vec<u8>, EncodeError> {
    if config.direction != Direction::Uplink {
        return Err(EncodeError::InvalidSectionType3Config);
    }
    validate_section_type3_config(config, carrier_prbs)
        .map_err(|_| EncodeError::InvalidSectionType3Config)?;
    let num_prbs = u16::from(config.num_prbs);
    let encoded_num_prbs = validate_section(
        config.section_id,
        config.start_prb,
        num_prbs,
        carrier_prbs,
        config.time,
    )?;
    let re_per_prb = config.re_mask.count_ones() as usize;
    let expected_samples = usize::from(num_prbs)
        .checked_mul(re_per_prb)
        .ok_or(EncodeError::InvalidPrbRange)?;
    if samples.len() != expected_samples {
        return Err(EncodeError::WrongIqCount {
            expected: expected_samples,
            actual: samples.len(),
        });
    }

    let mut application = Vec::with_capacity(10 + usize::from(num_prbs) * 12 * ORAN_IQ_BYTES_PER_RE);
    application.push(
        (Direction::Uplink.wire_bit() << 7) | (ORAN_PAYLOAD_VERSION << 4) | config.filter_index,
    );
    application.push(config.time.frame_id);
    application.push((config.time.subframe_id << 4) | (config.time.slot_id >> 2));
    application.push(((config.time.slot_id & 0x03) << 6) | config.time.symbol_id);
    application.push((config.section_id >> 4) as u8);
    application.push((((config.section_id & 0x0f) << 4) | (config.start_prb >> 8)) as u8);
    application.push(config.start_prb as u8);
    application.push(encoded_num_prbs);
    application.push(0); // uncompressed 16-bit IQ
    application.push(0); // reserved octet
    // Whole 12-RE blocks on the wire (O-RAN CUS 8.3.3: PRACH REs are packaged into 12-RE blocks, REs not selected
    // by reMask are zero-valued REs); `samples` hold only the REs selected by `re_mask`.
    let mut next = samples.iter();
    for _ in 0..num_prbs {
        for re in 0..12 {
            let s = if config.re_mask & (1 << (11 - re)) != 0 { next.next().copied().unwrap_or(IqSampleI16 { i: 0, q: 0 }) } else { IqSampleI16 { i: 0, q: 0 } };
            application.extend_from_slice(&s.i.to_be_bytes());
            application.extend_from_slice(&s.q.to_be_bytes());
        }
    }
    let iq_payload = IqData {
        pc_id: eaxc_id,
        seq_id: (u16::from(sequence_id) << 8) | 0x80,
        data: &application,
    }
    .encode_payload()
    .map_err(|error| match error {
        EcpriEncodeError::PayloadTooLong => EncodeError::IqDataTooLong,
        other => EncodeError::Ecpri(other),
    })?;
    encode_pdu(&[Message {
        message_type: ECPRI_IQ_DATA,
        payload: &iq_payload,
    }])
    .map_err(EncodeError::Ecpri)
}

/// Split the n48 L_RA=139 A1 allocation into its three exact RE-mask regions:
/// 10 active tones in the first PRB, ten full PRBs, and 9 active tones in the
/// last PRB. This represents the k_bar=2 placement without inventing guard IQ.
pub fn split_n48_prach_a1_section_type3(
    base: SectionType3Config,
    carrier_prbs: u16,
) -> Result<[SectionType3Config; 3], EncodeError> {
    validate_section_type3_config(base, carrier_prbs)
        .map_err(|_| EncodeError::InvalidSectionType3Config)?;
    if base.num_prbs != 12 {
        return Err(EncodeError::InvalidSectionType3Config);
    }
    let mut first = base;
    first.num_prbs = 1;
    first.re_mask = 0x03ff;
    let mut middle = base;
    middle.start_prb += 1;
    middle.num_prbs = 10;
    middle.re_mask = 0x0fff;
    let mut last = base;
    last.start_prb += 11;
    last.num_prbs = 1;
    last.re_mask = 0x0ff8;
    Ok([first, middle, last])
}

/// Encode both A1 repetitions as six uncompressed Section Type 3 uplink
/// U-plane PDUs. The 139 active tones are split by RE mask across the first,
/// middle, and last PRBs; guard tones are omitted as required by each section's
/// reMask. Returned PDUs are ordered repetition first, then ascending PRB.
pub fn encode_n48_prach_a1_uplink_sections(
    eaxc_id: u16,
    first_sequence_id: u8,
    base: SectionType3Config,
    carrier_prbs: u16,
    repetitions: &[Vec<Complex64>; 2],
    iq_scale: IqQuantizationScale,
) -> Result<Vec<Vec<u8>>, EncodeError> {
    if base.num_symbols != 2 || iq_scale.numerator == 0 || iq_scale.denominator == 0 {
        return Err(EncodeError::InvalidSectionType3Config);
    }
    for repetition in repetitions {
        if repetition.len() != 139 {
            return Err(EncodeError::WrongIqCount {
                expected: 139,
                actual: repetition.len(),
            });
        }
    }
    let sections = split_n48_prach_a1_section_type3(base, carrier_prbs)?;
    let mut packets = Vec::with_capacity(6);
    for (repetition_index, repetition) in repetitions.iter().enumerate() {
        for section in sections {
            let first_active_re = (0..12)
                .find(|re| section.re_mask & (1 << (11 - re)) != 0)
                .ok_or(EncodeError::InvalidSectionType3Config)?;
            let prb_delta = section
                .start_prb
                .checked_sub(base.start_prb)
                .ok_or(EncodeError::InvalidPrbRange)?;
            let first_bin = usize::from(prb_delta) * 12 + first_active_re;
            let sequence_offset = first_bin
                .checked_sub(2)
                .ok_or(EncodeError::InvalidPrbRange)?;
            let sample_count =
                usize::from(section.num_prbs) * section.re_mask.count_ones() as usize;
            let samples = repetition
                .get(sequence_offset..sequence_offset + sample_count)
                .ok_or(EncodeError::WrongIqCount {
                    expected: sequence_offset + sample_count,
                    actual: repetition.len(),
                })?
                .iter()
                .map(|sample| {
                    Ok(IqSampleI16 {
                        i: quantize_component(sample.re, iq_scale)?,
                        q: quantize_component(sample.im, iq_scale)?,
                    })
                })
                .collect::<Result<Vec<_>, EncodeError>>()?;
            let mut user_section = section;
            user_section.time.symbol_id += repetition_index as u8;
            let sequence_id = first_sequence_id.wrapping_add(packets.len() as u8);
            packets.push(encode_section_type3_uplink_iq(
                eaxc_id,
                sequence_id,
                user_section,
                carrier_prbs,
                &samples,
            )?);
        }
    }
    Ok(packets)
}

impl From<EcpriEncodeError> for EncodeError {
    fn from(value: EcpriEncodeError) -> Self {
        Self::Ecpri(value)
    }
}

impl From<EcpriParseError> for ParseError {
    fn from(value: EcpriParseError) -> Self {
        Self::Ecpri(value)
    }
}

/// Encapsulate one complete eCPRI transport PDU in Ethernet II. The returned
/// bytes omit preamble, inter-frame gap, and FCS, as expected by the simulator
/// Ethernet switch frame interface.
pub fn encode_ethernet_ecpri(
    config: EthernetConfig,
    ecpri_pdu: &[u8],
) -> Result<Vec<u8>, EthernetError> {
    parse_pdu(ecpri_pdu).map_err(EthernetError::InvalidEcpri)?;
    let mut frame =
        Vec::with_capacity(14 + usize::from(config.vlan.is_some()) * 4 + ecpri_pdu.len());
    frame.extend_from_slice(&config.destination);
    frame.extend_from_slice(&config.source);
    if let Some(vlan) = config.vlan {
        if vlan.tpid != ETHERTYPE_VLAN && vlan.tpid != ETHERTYPE_PROVIDER_VLAN {
            return Err(EthernetError::UnsupportedVlanProtocol(vlan.tpid));
        }
        frame.extend_from_slice(&vlan.tpid.to_be_bytes());
        frame.extend_from_slice(&vlan.tci.to_be_bytes());
    }
    frame.extend_from_slice(&ETHERTYPE_ECPRI.to_be_bytes());
    frame.extend_from_slice(ecpri_pdu);
    Ok(frame)
}

/// Apply the configured Ethernet link header to a C/U-plane pair while
/// preserving the required C-plane-before-U-plane send order.
pub fn encode_ethernet_section_pair(
    control_config: EthernetConfig,
    user_config: EthernetConfig,
    pair: &SectionPair,
) -> Result<EthernetSectionPair, EthernetError> {
    Ok(EthernetSectionPair {
        control_plane: encode_ethernet_ecpri(control_config, &pair.control_plane)?,
        user_plane: encode_ethernet_ecpri(user_config, &pair.user_plane)?,
    })
}

/// Expand one decoded n48 Section Type 1 IQ span into an FFT-bin vector and
/// perform the O-RU IFFT/normal-CP transmit transform. The scale must be the
/// same explicit rational configuration used to quantize the Section Type 1
/// IQ; it is never inferred from observed samples.
pub fn n48_section_to_time_domain(
    section: &DecodedSection,
    config: OfdmConfig,
    scale: IqQuantizationScale,
) -> Result<Vec<Complex64>, SymbolTransformError> {
    n48_section_to_time_domain_for_carrier(section, config, N48_CARRIER_PRBS as u16, scale)
}

/// Carrier-width-generic Section Type 1 to O-RU transmit transform. The
/// carrier occupies a centered PRB grid in the configured FFT.
pub fn n48_section_to_time_domain_for_carrier(
    section: &DecodedSection,
    config: OfdmConfig,
    carrier_prbs: u16,
    scale: IqQuantizationScale,
) -> Result<Vec<Complex64>, SymbolTransformError> {
    validate_n48_transform_for_carrier(
        config,
        section.time,
        section.start_prb,
        section.num_prbs,
        carrier_prbs,
        scale,
    )?;
    let expected = usize::from(section.num_prbs) * RE_PER_PRB;
    if section.samples.len() != expected {
        return Err(SymbolTransformError::WrongSampleCount {
            expected,
            actual: section.samples.len(),
        });
    }
    let slots_per_subframe = 1usize << config.numerology;
    let carrier_dc_subcarrier = usize::from(carrier_prbs) * RE_PER_PRB / 2;
    let mut bins = vec![Complex64::ZERO; config.fft_size];
    for (index, sample) in section.samples.iter().enumerate() {
        let carrier_sc = usize::from(section.start_prb) * RE_PER_PRB + index;
        let fft_bin = (carrier_sc as isize - carrier_dc_subcarrier as isize)
            .rem_euclid(config.fft_size as isize) as usize;
        bins[fft_bin] = Complex64::new(
            f64::from(sample.i) * f64::from(scale.denominator) / f64::from(scale.numerator),
            f64::from(sample.q) * f64::from(scale.denominator) / f64::from(scale.numerator),
        );
    }
    modulate_symbol(
        config,
        usize::from(section.time.slot_id) % slots_per_subframe,
        usize::from(section.time.symbol_id),
        &bins,
    )
    .map_err(SymbolTransformError::Ofdm)
}

/// Perform the O-RU receive CP-removal/FFT transform and quantize one n48
/// carrier PRB span into Section Type 1 sample ordering.
pub fn n48_time_domain_to_section(
    time_samples: &[Complex64],
    config: OfdmConfig,
    time: SymbolTime,
    start_prb: u16,
    num_prbs: u16,
    scale: IqQuantizationScale,
) -> Result<Vec<IqSampleI16>, SymbolTransformError> {
    n48_time_domain_to_section_for_carrier(
        time_samples,
        config,
        time,
        start_prb,
        num_prbs,
        N48_CARRIER_PRBS as u16,
        scale,
    )
}

/// O-RU receive transform for a caller-selected n48 carrier PRB width.
pub fn n48_time_domain_to_section_for_carrier(
    time_samples: &[Complex64],
    config: OfdmConfig,
    time: SymbolTime,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    scale: IqQuantizationScale,
) -> Result<Vec<IqSampleI16>, SymbolTransformError> {
    validate_n48_transform_for_carrier(config, time, start_prb, num_prbs, carrier_prbs, scale)?;
    let bins = demodulate_symbol(
        config,
        usize::from(time.slot_id) % (1usize << config.numerology),
        usize::from(time.symbol_id),
        time_samples,
    )
    .map_err(SymbolTransformError::Ofdm)?;
    let mut samples = Vec::with_capacity(usize::from(num_prbs) * RE_PER_PRB);
    let carrier_dc_subcarrier = usize::from(carrier_prbs) * RE_PER_PRB / 2;
    for carrier_sc in
        usize::from(start_prb) * RE_PER_PRB..usize::from(start_prb + num_prbs) * RE_PER_PRB
    {
        let fft_bin = (carrier_sc as isize - carrier_dc_subcarrier as isize)
            .rem_euclid(config.fft_size as isize) as usize;
        samples.push(IqSampleI16 {
            i: quantize_component(bins[fft_bin].re, scale).map_err(map_quantization_error)?,
            q: quantize_component(bins[fft_bin].im, scale).map_err(map_quantization_error)?,
        });
    }
    Ok(samples)
}

fn map_quantization_error(error: EncodeError) -> SymbolTransformError {
    match error {
        EncodeError::NonFiniteIq => SymbolTransformError::NonFiniteIq,
        EncodeError::IqOutOfRange => SymbolTransformError::IqOutOfRange,
        _ => SymbolTransformError::InvalidScale,
    }
}

fn validate_n48_transform_for_carrier(
    config: OfdmConfig,
    time: SymbolTime,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    scale: IqQuantizationScale,
) -> Result<(), SymbolTransformError> {
    config.validate().map_err(SymbolTransformError::Ofdm)?;
    if config.numerology != 1 {
        return Err(SymbolTransformError::UnsupportedGridNumerology(
            config.numerology,
        ));
    }
    let carrier_subcarriers = usize::from(carrier_prbs) * RE_PER_PRB;
    if carrier_prbs == 0 || config.fft_size < carrier_subcarriers {
        return Err(SymbolTransformError::GridFftTooSmall {
            minimum: carrier_subcarriers,
            actual: config.fft_size,
        });
    }
    if time.subframe_id > 9 || usize::from(time.slot_id) >= (1usize << config.numerology) {
        return Err(SymbolTransformError::InvalidTime);
    }
    if usize::from(time.symbol_id) >= SYMBOLS_PER_SLOT {
        return Err(SymbolTransformError::InvalidSymbol(time.symbol_id));
    }
    if num_prbs == 0
        || start_prb
            .checked_add(num_prbs)
            .filter(|end| usize::from(*end) <= usize::from(carrier_prbs))
            .is_none()
    {
        return Err(SymbolTransformError::InvalidPrbRange);
    }
    if scale.numerator == 0 || scale.denominator == 0 {
        return Err(SymbolTransformError::InvalidScale);
    }
    Ok(())
}

/// Parse an Ethernet II eCPRI frame with zero or one configured VLAN tag.
/// Stacked tags are rejected until the selected fronthaul profile needs them.
pub fn decode_ethernet_ecpri(frame: &[u8]) -> Result<EthernetEcpriFrame<'_>, EthernetError> {
    if frame.len() < 14 {
        return Err(EthernetError::Truncated);
    }
    let destination = frame[0..6].try_into().expect("six bytes checked");
    let source = frame[6..12].try_into().expect("six bytes checked");
    let mut ether_type = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset = 14;
    let vlan = if ether_type == ETHERTYPE_VLAN || ether_type == ETHERTYPE_PROVIDER_VLAN {
        let tpid = ether_type;
        let tag = frame
            .get(offset..offset + 4)
            .ok_or(EthernetError::Truncated)?;
        let tci = u16::from_be_bytes([tag[0], tag[1]]);
        ether_type = u16::from_be_bytes([tag[2], tag[3]]);
        offset += 4;
        if ether_type == ETHERTYPE_VLAN || ether_type == ETHERTYPE_PROVIDER_VLAN {
            return Err(EthernetError::TooManyVlanTags);
        }
        Some(VlanTag { tpid, tci })
    } else {
        None
    };
    if ether_type != ETHERTYPE_ECPRI {
        return Err(EthernetError::NotEcpri(ether_type));
    }
    let ecpri_pdu = frame.get(offset..).ok_or(EthernetError::Truncated)?;
    parse_pdu(ecpri_pdu).map_err(EthernetError::InvalidEcpri)?;
    Ok(EthernetEcpriFrame {
        destination,
        source,
        vlan,
        ecpri_pdu,
    })
}

/// Encode one O-RAN Section Type 1 downlink U-plane packet.
///
/// `eaxc_id` and `sequence_id` are provisioned values from the endpoint and
/// sequence-counter configuration. IQ quantization/scaling must be performed
/// by the caller using an explicitly configured scale; this function accepts
/// already quantized samples and does not guess that scale.
///
/// The sample order is ascending PRB, then ascending subcarrier within each
/// PRB, with signed I followed by signed Q in network byte order. The Section
/// Type 1 control-plane description and the configured O-RU endpoint must
/// describe the same time, section ID, PRB range, and IQ format.
pub fn encode_type1_downlink_iq(
    eaxc_id: u16,
    sequence_id: u8,
    section_id: u16,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    time: SymbolTime,
    samples: &[IqSampleI16],
) -> Result<Vec<u8>, EncodeError> {
    encode_type1_iq(
        Direction::Downlink,
        eaxc_id,
        sequence_id,
        section_id,
        start_prb,
        num_prbs,
        carrier_prbs,
        time,
        samples,
    )
}

/// Encode one O-RAN Section Type 1 uplink U-plane packet.
pub fn encode_type1_uplink_iq(
    eaxc_id: u16,
    sequence_id: u8,
    section_id: u16,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    time: SymbolTime,
    samples: &[IqSampleI16],
) -> Result<Vec<u8>, EncodeError> {
    encode_type1_iq(
        Direction::Uplink,
        eaxc_id,
        sequence_id,
        section_id,
        start_prb,
        num_prbs,
        carrier_prbs,
        time,
        samples,
    )
}

fn encode_type1_iq(
    direction: Direction,
    eaxc_id: u16,
    sequence_id: u8,
    section_id: u16,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    time: SymbolTime,
    samples: &[IqSampleI16],
) -> Result<Vec<u8>, EncodeError> {
    let encoded_num_prbs = validate_section(section_id, start_prb, num_prbs, carrier_prbs, time)?;
    let expected = usize::from(num_prbs)
        .checked_mul(RE_PER_PRB)
        .ok_or(EncodeError::InvalidPrbRange)?;
    if samples.len() != expected {
        return Err(EncodeError::WrongIqCount {
            expected,
            actual: samples.len(),
        });
    }

    let mut application = Vec::with_capacity(10 + samples.len() * ORAN_IQ_BYTES_PER_RE);
    append_type1_uplane_headers(
        &mut application,
        section_id,
        start_prb,
        encoded_num_prbs,
        direction,
        time,
    );
    for sample in samples {
        application.extend_from_slice(&sample.i.to_be_bytes());
        application.extend_from_slice(&sample.q.to_be_bytes());
    }

    // eCPRI sequence ID: sequence number (8), then E (MSB) and subsequence
    // number (7). This packet is not radio-transport fragmented: E=1, subsequence=0.
    let seq_id = (u16::from(sequence_id) << 8) | 0x80;
    let ecpri_payload = IqData {
        pc_id: eaxc_id,
        seq_id,
        data: &application,
    }
    .encode_payload()
    .map_err(|error| match error {
        EcpriEncodeError::PayloadTooLong => EncodeError::IqDataTooLong,
        other => EncodeError::Ecpri(other),
    })?;
    encode_pdu(&[Message {
        message_type: ECPRI_IQ_DATA,
        payload: &ecpri_payload,
    }])
    .map_err(EncodeError::Ecpri)
}

/// Encode the required matching C-plane Section Type 1 control and U-plane IQ
/// packets. The C-plane and U-plane sequence counters are independent, as
/// required by the O-RAN endpoint sequence rules. The caller must transmit
/// `control_plane` before `user_plane` within the configured timing window.
pub fn encode_type1_downlink_pair(
    eaxc_id: u16,
    cplane_sequence_id: u8,
    uplane_sequence_id: u8,
    section_id: u16,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    time: SymbolTime,
    samples: &[IqSampleI16],
) -> Result<SectionPair, EncodeError> {
    encode_type1_pair(
        Direction::Downlink,
        eaxc_id,
        cplane_sequence_id,
        uplane_sequence_id,
        section_id,
        start_prb,
        num_prbs,
        carrier_prbs,
        time,
        samples,
    )
}

/// Encode an uplink C-plane grant and corresponding received IQ packet.
pub fn encode_type1_uplink_pair(
    eaxc_id: u16,
    cplane_sequence_id: u8,
    uplane_sequence_id: u8,
    section_id: u16,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    time: SymbolTime,
    samples: &[IqSampleI16],
) -> Result<SectionPair, EncodeError> {
    encode_type1_pair(
        Direction::Uplink,
        eaxc_id,
        cplane_sequence_id,
        uplane_sequence_id,
        section_id,
        start_prb,
        num_prbs,
        carrier_prbs,
        time,
        samples,
    )
}

fn encode_type1_pair(
    direction: Direction,
    eaxc_id: u16,
    cplane_sequence_id: u8,
    uplane_sequence_id: u8,
    section_id: u16,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    time: SymbolTime,
    samples: &[IqSampleI16],
) -> Result<SectionPair, EncodeError> {
    let control_plane = encode_type1_control_for_direction(
        direction,
        eaxc_id,
        cplane_sequence_id,
        section_id,
        start_prb,
        num_prbs,
        carrier_prbs,
        time,
    )?;
    let user_plane = encode_type1_iq(
        direction,
        eaxc_id,
        uplane_sequence_id,
        section_id,
        start_prb,
        num_prbs,
        carrier_prbs,
        time,
        samples,
    )?;
    Ok(SectionPair {
        direction,
        control_plane,
        user_plane,
    })
}

/// Quantize and serialize one n48 frequency-domain NR grid symbol as a paired
/// O-RAN Section Type 1 C/U-plane transmission. The supplied grid must be the
/// 30 kHz, 273-PRB carrier grid used by the current n48 profile, represented in
/// normal FFT-bin order. The rational quantization scale must come from the
/// active radio configuration; no default amplitude or clipping is applied.
pub fn encode_n48_grid_symbol_pair(
    eaxc_id: u16,
    cplane_sequence_id: u8,
    uplane_sequence_id: u8,
    section_id: u16,
    start_prb: u16,
    num_prbs: u16,
    time: SymbolTime,
    grid: &OfdmSlotGrid,
    scale: IqQuantizationScale,
) -> Result<SectionPair, EncodeError> {
    encode_n48_grid_symbol_pair_for_carrier(
        eaxc_id,
        cplane_sequence_id,
        uplane_sequence_id,
        section_id,
        start_prb,
        num_prbs,
        N48_CARRIER_PRBS as u16,
        time,
        grid,
        scale,
    )
}

/// Carrier-width-generic variant of [`encode_n48_grid_symbol_pair`].
pub fn encode_n48_grid_symbol_pair_for_carrier(
    eaxc_id: u16,
    cplane_sequence_id: u8,
    uplane_sequence_id: u8,
    section_id: u16,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    time: SymbolTime,
    grid: &OfdmSlotGrid,
    scale: IqQuantizationScale,
) -> Result<SectionPair, EncodeError> {
    grid.config
        .validate()
        .map_err(EncodeError::InvalidGridConfig)?;
    if grid.config.numerology != 1 {
        return Err(EncodeError::UnsupportedGridNumerology(
            grid.config.numerology,
        ));
    }
    let carrier_subcarriers = usize::from(carrier_prbs) * RE_PER_PRB;
    if carrier_prbs == 0 || grid.config.fft_size < carrier_subcarriers {
        return Err(EncodeError::GridFftTooSmall {
            minimum: carrier_subcarriers,
            actual: grid.config.fft_size,
        });
    }
    if usize::from(time.slot_id % 2) != grid.slot_in_subframe {
        return Err(EncodeError::GridSlotMismatch {
            expected: time.slot_id % 2,
            actual: grid.slot_in_subframe,
        });
    }
    if time.symbol_id as usize >= SYMBOLS_PER_SLOT {
        return Err(EncodeError::InvalidTime);
    }
    if grid.symbols.len() != SYMBOLS_PER_SLOT {
        return Err(EncodeError::WrongGridSymbolCount {
            expected: SYMBOLS_PER_SLOT,
            actual: grid.symbols.len(),
        });
    }
    for (symbol, bins) in grid.symbols.iter().enumerate() {
        if bins.len() != grid.config.fft_size {
            return Err(EncodeError::WrongGridBinCount {
                symbol,
                expected: grid.config.fft_size,
                actual: bins.len(),
            });
        }
    }
    if scale.numerator == 0 || scale.denominator == 0 {
        return Err(EncodeError::InvalidQuantizationScale);
    }
    let prb_end = start_prb
        .checked_add(num_prbs)
        .ok_or(EncodeError::InvalidPrbRange)?;
    if num_prbs == 0 || usize::from(prb_end) > usize::from(carrier_prbs) {
        return Err(EncodeError::InvalidPrbRange);
    }

    let symbol = &grid.symbols[usize::from(time.symbol_id)];
    let mut samples = Vec::with_capacity(usize::from(num_prbs) * RE_PER_PRB);
    let carrier_dc_subcarrier = carrier_subcarriers / 2;
    for carrier_sc in usize::from(start_prb) * RE_PER_PRB..usize::from(prb_end) * RE_PER_PRB {
        let signed_bin = carrier_sc as isize - carrier_dc_subcarrier as isize;
        let fft_bin = signed_bin.rem_euclid(grid.config.fft_size as isize) as usize;
        let value = symbol[fft_bin];
        samples.push(IqSampleI16 {
            i: quantize_component(value.re, scale)?,
            q: quantize_component(value.im, scale)?,
        });
    }

    encode_type1_downlink_pair(
        eaxc_id,
        cplane_sequence_id,
        uplane_sequence_id,
        section_id,
        start_prb,
        num_prbs,
        carrier_prbs,
        time,
        &samples,
    )
}

fn quantize_component(value: f64, scale: IqQuantizationScale) -> Result<i16, EncodeError> {
    if !value.is_finite() {
        return Err(EncodeError::NonFiniteIq);
    }
    let scaled = (value * f64::from(scale.numerator) / f64::from(scale.denominator)).round();
    if !(-32768.0..=32767.0).contains(&scaled) {
        return Err(EncodeError::IqOutOfRange);
    }
    Ok(scaled as i16)
}

/// Parse one C-plane and one U-plane eCPRI PDU and require that their O-RAN
/// Section Type 1 descriptions match exactly before returning the frequency-
/// domain IQ samples. Only the unfragmented, one-section, uncompressed 16-bit
/// profile emitted by this module is accepted.
pub fn decode_type1_downlink_pair(
    control_plane: &[u8],
    user_plane: &[u8],
    carrier_prbs: u16,
) -> Result<DecodedSection, ParseError> {
    decode_type1_pair(Direction::Downlink, control_plane, user_plane, carrier_prbs)
}

/// Decode one Section Type 1 C-plane packet independently of its U-plane IQ.
pub fn decode_type1_control_section(
    control_plane: &[u8],
    direction: Direction,
    carrier_prbs: u16,
) -> Result<DecodedControlSection, ParseError> {
    decode_control_section(control_plane, carrier_prbs, direction)
}

/// Decode one Section Type 1 U-plane packet independently of its C-plane
/// scheduling packet. The caller must match the returned metadata to a valid
/// C-plane grant before treating the samples as scheduled radio resources.
pub fn decode_type1_user_section(
    user_plane: &[u8],
    direction: Direction,
    carrier_prbs: u16,
) -> Result<DecodedUserSection, ParseError> {
    decode_user_section(user_plane, carrier_prbs, direction)
}

pub fn decode_type1_uplink_pair(
    control_plane: &[u8],
    user_plane: &[u8],
    carrier_prbs: u16,
) -> Result<DecodedSection, ParseError> {
    decode_type1_pair(Direction::Uplink, control_plane, user_plane, carrier_prbs)
}

fn decode_type1_pair(
    direction: Direction,
    control_plane: &[u8],
    user_plane: &[u8],
    carrier_prbs: u16,
) -> Result<DecodedSection, ParseError> {
    let control = decode_control_section(control_plane, carrier_prbs, direction)?;
    let user = decode_user_section(user_plane, carrier_prbs, direction)?;
    if control.eaxc_id != user.eaxc_id
        || control.time != user.time
        || control.section_id != user.section_id
        || control.start_prb != user.start_prb
        || control.num_prbs != user.num_prbs
    {
        return Err(ParseError::ControlUserMismatch);
    }
    Ok(DecodedSection {
        direction,
        eaxc_id: control.eaxc_id,
        control_sequence_id: control.sequence_id,
        user_sequence_id: user.sequence_id,
        time: control.time,
        section_id: control.section_id,
        start_prb: control.start_prb,
        num_prbs: control.num_prbs,
        samples: user.samples,
    })
}

fn decode_control_section(
    packet: &[u8],
    carrier_prbs: u16,
    direction: Direction,
) -> Result<DecodedControlSection, ParseError> {
    let message = single_ecpri_message(packet, ECPRI_REAL_TIME_CONTROL)?;
    let payload = message.payload;
    if payload.len() < 4 {
        return Err(ParseError::TruncatedApplication);
    }
    let eaxc_id = u16::from_be_bytes([payload[0], payload[1]]);
    let sequence_word = u16::from_be_bytes([payload[2], payload[3]]);
    let sequence_id = unfragmented_sequence(sequence_word)?;
    let app = &payload[4..];
    if app.len() != 16 {
        return Err(ParseError::TruncatedApplication);
    }
    let time = decode_common_time_header(&app[..4], direction)?;
    if app[4] != 1 || app[5] != 1 || app[6] != 0 || app[7] != 0 {
        return Err(ParseError::UnsupportedHeader);
    }
    let section = &app[8..16];
    let section_id = (u16::from(section[0]) << 4) | u16::from(section[1] >> 4);
    let rb = (section[1] >> 3) & 1;
    let sym_inc = (section[1] >> 2) & 1;
    let start_prb = (u16::from(section[1] & 0x03) << 8) | u16::from(section[2]);
    let encoded_num_prbs = section[3];
    let re_mask = (u16::from(section[4]) << 4) | u16::from(section[5] >> 4);
    let num_symbols = section[5] & 0x0f;
    let extension_flag = section[6] >> 7;
    let beam_id = (u16::from(section[6] & 0x7f) << 8) | u16::from(section[7]);
    if rb != 0
        || sym_inc != 0
        || re_mask != 0x0fff
        || num_symbols != 1
        || extension_flag != 0
        || beam_id != 0
    {
        return Err(ParseError::UnsupportedSection);
    }
    let num_prbs = expand_prb_count(start_prb, encoded_num_prbs, carrier_prbs)?;
    Ok(DecodedControlSection {
        direction,
        eaxc_id,
        sequence_id,
        time,
        section_id,
        start_prb,
        num_prbs,
    })
}

fn decode_user_section(
    packet: &[u8],
    carrier_prbs: u16,
    direction: Direction,
) -> Result<DecodedUserSection, ParseError> {
    let message = single_ecpri_message(packet, ECPRI_IQ_DATA)?;
    let iq = message.iq_data().ok_or(ParseError::TruncatedApplication)?;
    let sequence_id = unfragmented_sequence(iq.seq_id)?;
    let app = iq.data;
    if app.len() < 10 {
        return Err(ParseError::TruncatedApplication);
    }
    let time = decode_common_time_header(&app[..4], direction)?;
    let section = &app[4..8];
    let section_id = (u16::from(section[0]) << 4) | u16::from(section[1] >> 4);
    let rb = (section[1] >> 3) & 1;
    let sym_inc = (section[1] >> 2) & 1;
    let start_prb = (u16::from(section[1] & 0x03) << 8) | u16::from(section[2]);
    let encoded_num_prbs = section[3];
    if rb != 0 || sym_inc != 0 {
        return Err(ParseError::UnsupportedSection);
    }
    let num_prbs = expand_prb_count(start_prb, encoded_num_prbs, carrier_prbs)?;
    if app[8] != 0 || app[9] != 0 {
        return Err(ParseError::UnsupportedHeader);
    }
    let expected_samples = usize::from(num_prbs)
        .checked_mul(RE_PER_PRB)
        .ok_or(ParseError::InvalidPrbRange)?;
    let expected_bytes = expected_samples
        .checked_mul(ORAN_IQ_BYTES_PER_RE)
        .ok_or(ParseError::InvalidPrbRange)?;
    if app.len() - 10 != expected_bytes {
        return Err(ParseError::WrongIqLength {
            expected: expected_bytes,
            actual: app.len() - 10,
        });
    }
    let samples = app[10..]
        .chunks_exact(ORAN_IQ_BYTES_PER_RE)
        .map(|sample| IqSampleI16 {
            i: i16::from_be_bytes([sample[0], sample[1]]),
            q: i16::from_be_bytes([sample[2], sample[3]]),
        })
        .collect();
    Ok(DecodedUserSection {
        direction,
        eaxc_id: iq.pc_id,
        sequence_id,
        time,
        section_id,
        start_prb,
        num_prbs,
        samples,
    })
}

fn single_ecpri_message(packet: &[u8], expected_type: u8) -> Result<Message<'_>, ParseError> {
    let mut messages = parse_pdu(packet)?;
    if messages.len() != 1 {
        return Err(ParseError::MultipleMessages);
    }
    let message = messages.pop().expect("length checked");
    if message.message_type != expected_type {
        return Err(ParseError::UnexpectedMessageType {
            expected: expected_type,
            actual: message.message_type,
        });
    }
    Ok(message)
}

fn unfragmented_sequence(sequence_word: u16) -> Result<u8, ParseError> {
    let sequence = (sequence_word >> 8) as u8;
    let subsequence = sequence_word & 0x7f;
    let end_of_fragment = (sequence_word >> 7) & 1;
    if subsequence != 0 || end_of_fragment != 1 {
        return Err(ParseError::InvalidSequence(sequence_word));
    }
    Ok(sequence)
}

fn decode_common_time_header(
    header: &[u8],
    direction: Direction,
) -> Result<SymbolTime, ParseError> {
    if header.len() != 4 {
        return Err(ParseError::TruncatedApplication);
    }
    let data_direction = header[0] >> 7;
    let payload_version = (header[0] >> 4) & 0x07;
    let filter_index = header[0] & 0x0f;
    if data_direction != direction.wire_bit()
        || payload_version != ORAN_PAYLOAD_VERSION
        || filter_index != 0
    {
        return Err(ParseError::UnsupportedHeader);
    }
    Ok(SymbolTime {
        frame_id: header[1],
        subframe_id: header[2] >> 4,
        slot_id: ((header[2] & 0x0f) << 2) | (header[3] >> 6),
        symbol_id: header[3] & 0x3f,
    })
}

fn expand_prb_count(
    start_prb: u16,
    encoded_count: u8,
    carrier_prbs: u16,
) -> Result<u16, ParseError> {
    if carrier_prbs == 0 || carrier_prbs > 1024 {
        return Err(ParseError::InvalidCarrierSize);
    }
    let num_prbs = if encoded_count == 0 {
        if carrier_prbs <= u16::from(u8::MAX) || start_prb != 0 {
            return Err(ParseError::InvalidPrbRange);
        }
        carrier_prbs
    } else {
        u16::from(encoded_count)
    };
    if start_prb
        .checked_add(num_prbs)
        .filter(|end| *end <= carrier_prbs)
        .is_none()
    {
        return Err(ParseError::InvalidPrbRange);
    }
    Ok(num_prbs)
}

/// Encode one eCPRI type 2 C-plane message with an O-RAN Section Type 1
/// scheduling description for the matching downlink U-plane section.
pub fn encode_type1_downlink_control(
    eaxc_id: u16,
    sequence_id: u8,
    section_id: u16,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    time: SymbolTime,
) -> Result<Vec<u8>, EncodeError> {
    encode_type1_control_for_direction(
        Direction::Downlink,
        eaxc_id,
        sequence_id,
        section_id,
        start_prb,
        num_prbs,
        carrier_prbs,
        time,
    )
}

pub fn encode_type1_uplink_control(
    eaxc_id: u16,
    sequence_id: u8,
    section_id: u16,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    time: SymbolTime,
) -> Result<Vec<u8>, EncodeError> {
    encode_type1_control_for_direction(
        Direction::Uplink,
        eaxc_id,
        sequence_id,
        section_id,
        start_prb,
        num_prbs,
        carrier_prbs,
        time,
    )
}

fn encode_type1_control_for_direction(
    direction: Direction,
    eaxc_id: u16,
    sequence_id: u8,
    section_id: u16,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    time: SymbolTime,
) -> Result<Vec<u8>, EncodeError> {
    let encoded_num_prbs = validate_section(section_id, start_prb, num_prbs, carrier_prbs, time)?;
    let mut application = Vec::with_capacity(20);
    append_type1_cplane_headers(&mut application, direction, time);

    // Section Type 1 data section. The whole PRB RE mask applies, there is
    // exactly one symbol, no extensions, and beamId=0 means no beamforming.
    application.push((section_id >> 4) as u8);
    application.push((((section_id & 0x0f) << 4) | (start_prb >> 8)) as u8);
    application.push(start_prb as u8);
    application.push(encoded_num_prbs);
    application.push(0xff); // reMask[11:4]
    application.push(0xf1); // reMask[3:0]=0xf, numSymbol=1
    application.push(0); // ef=0, beamId[14:8]=0
    application.push(0); // beamId[7:0]=0

    let payload = encode_control_payload(eaxc_id, sequence_id, &application)?;
    encode_pdu(&[Message {
        message_type: ECPRI_REAL_TIME_CONTROL,
        payload: &payload,
    }])
    .map_err(EncodeError::Ecpri)
}

fn validate_section(
    section_id: u16,
    start_prb: u16,
    num_prbs: u16,
    carrier_prbs: u16,
    time: SymbolTime,
) -> Result<u8, EncodeError> {
    if time.subframe_id > 15 || time.slot_id > 63 || time.symbol_id > 63 {
        return Err(EncodeError::InvalidTime);
    }
    if section_id > 0x0fff {
        return Err(EncodeError::InvalidSectionId);
    }
    if carrier_prbs == 0 || carrier_prbs > 1024 {
        return Err(EncodeError::InvalidCarrierSize);
    }
    let prb_end = start_prb
        .checked_add(num_prbs)
        .ok_or(EncodeError::InvalidPrbRange)?;
    if num_prbs == 0 || start_prb > 0x03ff || prb_end > carrier_prbs {
        return Err(EncodeError::InvalidPrbRange);
    }

    // In O-RAN Section Type 1, numPrbu/numPrbc=0 denotes all PRBs. That
    // compact form is needed when the configured carrier has more than 255.
    let encoded_num_prbs = if num_prbs == carrier_prbs && carrier_prbs > u16::from(u8::MAX) {
        0
    } else {
        u8::try_from(num_prbs).map_err(|_| EncodeError::InvalidPrbRange)?
    };
    if encoded_num_prbs == 0 && (start_prb != 0 || num_prbs != carrier_prbs) {
        return Err(EncodeError::InvalidPrbRange);
    }
    Ok(encoded_num_prbs)
}

fn append_type1_uplane_headers(
    application: &mut Vec<u8>,
    section_id: u16,
    start_prb: u16,
    encoded_num_prbs: u8,
    direction: Direction,
    time: SymbolTime,
) {
    append_common_time_header(application, direction, time);
    // Section Type 1: sectionId, rb=0, symInc=0, and startPrbu.
    application.push((section_id >> 4) as u8);
    application.push((((section_id & 0x0f) << 4) | (start_prb >> 8)) as u8);
    application.push(start_prb as u8);
    application.push(encoded_num_prbs);
    // udCompHdr: udIqWidth=0 means 16 bits; udCompMeth=0 means no compression.
    application.push(0);
    // Reserved octet paired with udCompHdr.
    application.push(0);
}

fn append_type1_cplane_headers(application: &mut Vec<u8>, direction: Direction, time: SymbolTime) {
    append_common_time_header(application, direction, time);
    application.push(1); // numberOfSections
    application.push(1); // Section Type 1
    application.push(0); // udCompHdr: uncompressed, 16-bit IQ
    application.push(0); // reserved
}

fn append_common_time_header(application: &mut Vec<u8>, direction: Direction, time: SymbolTime) {
    application.push((direction.wire_bit() << 7) | (ORAN_PAYLOAD_VERSION << 4) | ORAN_FILTER_INDEX);
    application.push(time.frame_id);
    application.push((time.subframe_id << 4) | (time.slot_id >> 2));
    application.push(((time.slot_id & 0x03) << 6) | time.symbol_id);
}

fn encode_control_payload(
    eaxc_id: u16,
    sequence_id: u8,
    application: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    if application.len() > usize::from(u16::MAX) - 4 {
        return Err(EncodeError::ControlDataTooLong);
    }
    let mut payload = Vec::with_capacity(4 + application.len());
    payload.extend_from_slice(&eaxc_id.to_be_bytes()); // ecpriRtcid
                                                       // eCPRI sequence ID: sequence number (8), then E (MSB) and subsequence (7).
    payload.extend_from_slice(&((u16::from(sequence_id) << 8) | 0x80).to_be_bytes());
    payload.extend_from_slice(application);
    Ok(payload)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
