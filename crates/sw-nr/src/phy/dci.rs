//! DCI transport-block preparation for the PDCCH.

use super::crc::{crc24c_parity, CrcError};
use super::polar::{pdcch_polar_decode_scl, pdcch_polar_encode, PolarError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SiDciError {
    InvalidCoresetZeroIndex,
    InvalidResourceAllocation,
    FieldOutOfRange,
    InvalidPayloadLength { expected: usize, actual: usize },
    NonBinaryPayloadBit { index: usize, value: u8 },
    NonZeroReservedBit { index: usize, value: u8 },
}

/// Payload length for SI-RNTI DCI format 1_0 under one CORESET#0 size.
/// Deriving this before decoding avoids using guessed DCI values to size the
/// polar decoder input.
pub fn si_rnti_dci_1_0_payload_bits(coreset_zero_index: u8) -> Result<usize, SiDciError> {
    let coreset = crate::coreset::n48_coreset_zero(coreset_zero_index)
        .ok_or(SiDciError::InvalidCoresetZeroIndex)?;
    let n_rb = u16::from(coreset.resource_blocks);
    let riv_width = (n_rb * (n_rb + 1) / 2).next_power_of_two().trailing_zeros() as usize;
    Ok(riv_width + 28)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SiIndicator {
    Sib1,
    SiMessage,
}

/// Scheduling fields for DCI format 1_0 with CRC scrambled by SI-RNTI.
/// `start_rb` and `length_rbs` are relative to CORESET 0's resource-block
/// count, as required for this SI-RNTI DCI format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SiDciFields {
    pub coreset_zero_index: u8,
    pub start_rb: u8,
    pub length_rbs: u8,
    pub time_domain_assignment: u8,
    pub vrb_to_prb_mapping: u8,
    pub mcs: u8,
    pub redundancy_version: u8,
    pub si_indicator: SiIndicator,
}

/// Scheduling fields for DCI format 1_0 with a CRC scrambled by RA-RNTI or
/// MsgB-RNTI in the selected non-shared-spectrum FR1 profile. The short
/// response window uses no SFN-LSB field; the final 16 bits are reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct RaRntiDciFields {
    pub coreset_zero_index: u8,
    pub start_rb: u8,
    pub length_rbs: u8,
    pub time_domain_assignment: u8,
    pub vrb_to_prb_mapping: u8,
    pub mcs: u8,
    pub tb_scaling: u8,
}

/// Release 19 DCI format 1_0 fields for a TC-RNTI-scrambled Type 1 CSS
/// assignment. This bounded profile assumes FR1 without shared-spectrum
/// access and no configured Msg4 PUCCH repetition factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct TcRntiDciFields {
    pub coreset_zero_index: u8,
    pub start_rb: u8,
    pub length_rbs: u8,
    pub time_domain_assignment: u8,
    pub vrb_to_prb_mapping: u8,
    pub mcs: u8,
    pub new_data_indicator: u8,
    pub redundancy_version: u8,
    pub harq_process_number: u8,
    pub downlink_assignment_index: u8,
    /// Must be zero while Msg4 HARQ-ACK repetition is not configured.
    pub msg4_ack_repetition_indicator: u8,
    pub pucch_tpc_command: u8,
    pub pucch_resource_indicator: u8,
    pub pdsch_to_harq_feedback_timing_indicator: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RaDciError {
    InvalidCoresetZeroIndex,
    InvalidResourceAllocation,
    FieldOutOfRange,
    InvalidPayloadLength { expected: usize, actual: usize },
    NonBinaryPayloadBit { index: usize, value: u8 },
    NonZeroReservedBit { index: usize, value: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum TcDciError {
    InvalidCoresetZeroIndex,
    InvalidResourceAllocation,
    FieldOutOfRange,
    UnsupportedMsg4AckRepetitionConfiguration,
    InvalidPayloadLength { expected: usize, actual: usize },
    NonBinaryPayloadBit { index: usize, value: u8 },
    NonZeroReservedBit { index: usize, value: u8 },
}

/// Payload width for the bounded TC-RNTI DCI format 1_0 profile. TS 38.212
/// V19.4.0 §7.3.1.2.1 carries the format bit and TC-RNTI-specific HARQ/PUCCH
/// fields; the selected 24-PRB CORESET#0 gives a nine-bit type-1 RIV.
pub fn tc_rnti_dci_1_0_payload_bits(coreset_zero_index: u8) -> Result<usize, TcDciError> {
    let coreset = crate::coreset::n48_coreset_zero(coreset_zero_index)
        .ok_or(TcDciError::InvalidCoresetZeroIndex)?;
    let n_rb = u16::from(coreset.resource_blocks);
    let riv_width = (n_rb * (n_rb + 1) / 2).next_power_of_two().trailing_zeros() as usize;
    Ok(riv_width + 30)
}

/// Pack TC-RNTI DCI format 1_0 fields MSB first. The Msg4 ACK repetition
/// indicator is reserved in this profile and must be zero.
pub fn pack_tc_rnti_dci_1_0(fields: TcRntiDciFields) -> Result<Vec<u8>, TcDciError> {
    let coreset = crate::coreset::n48_coreset_zero(fields.coreset_zero_index)
        .ok_or(TcDciError::InvalidCoresetZeroIndex)?;
    let n_rb = u16::from(coreset.resource_blocks);
    let start = u16::from(fields.start_rb);
    let length = u16::from(fields.length_rbs);
    if length == 0 || start + length > n_rb {
        return Err(TcDciError::InvalidResourceAllocation);
    }
    if fields.time_domain_assignment > 15
        || fields.vrb_to_prb_mapping > 1
        || fields.mcs > 31
        || fields.new_data_indicator > 1
        || fields.redundancy_version > 3
        || fields.harq_process_number > 15
        || fields.downlink_assignment_index > 3
        || fields.msg4_ack_repetition_indicator > 3
        || fields.pucch_tpc_command > 3
        || fields.pucch_resource_indicator > 7
        || fields.pdsch_to_harq_feedback_timing_indicator > 7
    {
        return Err(TcDciError::FieldOutOfRange);
    }
    if fields.msg4_ack_repetition_indicator != 0 {
        return Err(TcDciError::UnsupportedMsg4AckRepetitionConfiguration);
    }
    let riv = if length - 1 <= n_rb / 2 {
        n_rb * (length - 1) + start
    } else {
        n_rb * (n_rb - length + 1) + (n_rb - 1 - start)
    };
    let riv_width = tc_rnti_dci_1_0_payload_bits(fields.coreset_zero_index)? - 30;
    let mut bits = Vec::with_capacity(riv_width + 30);
    push_bits(&mut bits, 1, 1); // DCI format identifier: DL format 1_0.
    push_bits(&mut bits, riv, riv_width);
    push_bits(&mut bits, u16::from(fields.time_domain_assignment), 4);
    push_bits(&mut bits, u16::from(fields.vrb_to_prb_mapping), 1);
    push_bits(&mut bits, u16::from(fields.mcs), 5);
    push_bits(&mut bits, u16::from(fields.new_data_indicator), 1);
    push_bits(&mut bits, u16::from(fields.redundancy_version), 2);
    push_bits(&mut bits, u16::from(fields.harq_process_number), 4);
    push_bits(&mut bits, u16::from(fields.downlink_assignment_index), 2);
    push_bits(
        &mut bits,
        u16::from(fields.msg4_ack_repetition_indicator),
        2,
    );
    push_bits(&mut bits, u16::from(fields.pucch_tpc_command), 2);
    push_bits(&mut bits, u16::from(fields.pucch_resource_indicator), 3);
    push_bits(
        &mut bits,
        u16::from(fields.pdsch_to_harq_feedback_timing_indicator),
        3,
    );
    Ok(bits)
}

/// Decode the selected TC-RNTI DCI 1_0 fields after PDCCH CRC validation.
pub fn unpack_tc_rnti_dci_1_0(
    payload: &[u8],
    coreset_zero_index: u8,
) -> Result<TcRntiDciFields, TcDciError> {
    let coreset = crate::coreset::n48_coreset_zero(coreset_zero_index)
        .ok_or(TcDciError::InvalidCoresetZeroIndex)?;
    let n_rb = u16::from(coreset.resource_blocks);
    let expected = tc_rnti_dci_1_0_payload_bits(coreset_zero_index)?;
    if payload.len() != expected {
        return Err(TcDciError::InvalidPayloadLength {
            expected,
            actual: payload.len(),
        });
    }
    for (index, &value) in payload.iter().enumerate() {
        if value > 1 {
            return Err(TcDciError::NonBinaryPayloadBit { index, value });
        }
    }
    let mut cursor = 0;
    let format_id = take_bits(payload, &mut cursor, 1).map_err(|_| TcDciError::FieldOutOfRange)?;
    if format_id != 1 {
        return Err(TcDciError::FieldOutOfRange);
    }
    let riv_width = expected - 30;
    let riv =
        take_bits(payload, &mut cursor, riv_width).map_err(|_| TcDciError::FieldOutOfRange)?;
    let time_domain_assignment =
        take_bits(payload, &mut cursor, 4).map_err(|_| TcDciError::FieldOutOfRange)? as u8;
    let vrb_to_prb_mapping =
        take_bits(payload, &mut cursor, 1).map_err(|_| TcDciError::FieldOutOfRange)? as u8;
    let mcs = take_bits(payload, &mut cursor, 5).map_err(|_| TcDciError::FieldOutOfRange)? as u8;
    let new_data_indicator =
        take_bits(payload, &mut cursor, 1).map_err(|_| TcDciError::FieldOutOfRange)? as u8;
    let redundancy_version =
        take_bits(payload, &mut cursor, 2).map_err(|_| TcDciError::FieldOutOfRange)? as u8;
    let harq_process_number =
        take_bits(payload, &mut cursor, 4).map_err(|_| TcDciError::FieldOutOfRange)? as u8;
    let downlink_assignment_index =
        take_bits(payload, &mut cursor, 2).map_err(|_| TcDciError::FieldOutOfRange)? as u8;
    let msg4_ack_repetition_indicator =
        take_bits(payload, &mut cursor, 2).map_err(|_| TcDciError::FieldOutOfRange)? as u8;
    if msg4_ack_repetition_indicator != 0 {
        return Err(TcDciError::UnsupportedMsg4AckRepetitionConfiguration);
    }
    let pucch_tpc_command =
        take_bits(payload, &mut cursor, 2).map_err(|_| TcDciError::FieldOutOfRange)? as u8;
    let pucch_resource_indicator =
        take_bits(payload, &mut cursor, 3).map_err(|_| TcDciError::FieldOutOfRange)? as u8;
    let pdsch_to_harq_feedback_timing_indicator =
        take_bits(payload, &mut cursor, 3).map_err(|_| TcDciError::FieldOutOfRange)? as u8;
    if cursor != payload.len() {
        return Err(TcDciError::NonZeroReservedBit {
            index: cursor,
            value: payload[cursor],
        });
    }
    let (start_rb, length_rbs) =
        decode_type1_riv(riv, n_rb).map_err(|_| TcDciError::InvalidResourceAllocation)?;
    Ok(TcRntiDciFields {
        coreset_zero_index,
        start_rb: start_rb as u8,
        length_rbs: length_rbs as u8,
        time_domain_assignment,
        vrb_to_prb_mapping,
        mcs,
        new_data_indicator,
        redundancy_version,
        harq_process_number,
        downlink_assignment_index,
        msg4_ack_repetition_indicator,
        pucch_tpc_command,
        pucch_resource_indicator,
        pdsch_to_harq_feedback_timing_indicator,
    })
}

/// Pack Release 19 DCI format 1_0 for an RA-RNTI/MsgB-RNTI common-search-space
/// assignment in the selected FR1 profile. TS 38.212 §7.3.1.2.1 gives this
/// the same total payload width as SI-RNTI DCI 1_0, with TB scaling replacing
/// the SI indicator and one additional reserved bit. SFN-LSB is absent for
/// the configured non-shared-spectrum, <=10 ms RAR response window.
pub fn pack_ra_rnti_dci_1_0(fields: RaRntiDciFields) -> Result<Vec<u8>, RaDciError> {
    let coreset = crate::coreset::n48_coreset_zero(fields.coreset_zero_index)
        .ok_or(RaDciError::InvalidCoresetZeroIndex)?;
    let n_rb = u16::from(coreset.resource_blocks);
    let start = u16::from(fields.start_rb);
    let length = u16::from(fields.length_rbs);
    if length == 0 || start + length > n_rb {
        return Err(RaDciError::InvalidResourceAllocation);
    }
    if fields.time_domain_assignment > 15
        || fields.vrb_to_prb_mapping > 1
        || fields.mcs > 31
        || fields.tb_scaling > 3
    {
        return Err(RaDciError::FieldOutOfRange);
    }
    let riv = if length - 1 <= n_rb / 2 {
        n_rb * (length - 1) + start
    } else {
        n_rb * (n_rb - length + 1) + (n_rb - 1 - start)
    };
    let payload_bits = si_rnti_dci_1_0_payload_bits(fields.coreset_zero_index)
        .map_err(|_| RaDciError::InvalidCoresetZeroIndex)?;
    let riv_width = payload_bits - 28;
    let mut bits = Vec::with_capacity(payload_bits);
    push_bits(&mut bits, riv, riv_width);
    push_bits(&mut bits, u16::from(fields.time_domain_assignment), 4);
    push_bits(&mut bits, u16::from(fields.vrb_to_prb_mapping), 1);
    push_bits(&mut bits, u16::from(fields.mcs), 5);
    push_bits(&mut bits, u16::from(fields.tb_scaling), 2);
    bits.extend(core::iter::repeat(0).take(16));
    Ok(bits)
}

/// Decode the selected FR1, non-shared-spectrum RA-RNTI/MsgB-RNTI DCI 1_0
/// payload after its PDCCH CRC has been validated against the corresponding
/// RNTI.
pub fn unpack_ra_rnti_dci_1_0(
    payload: &[u8],
    coreset_zero_index: u8,
) -> Result<RaRntiDciFields, RaDciError> {
    let coreset = crate::coreset::n48_coreset_zero(coreset_zero_index)
        .ok_or(RaDciError::InvalidCoresetZeroIndex)?;
    let n_rb = u16::from(coreset.resource_blocks);
    let expected = si_rnti_dci_1_0_payload_bits(coreset_zero_index)
        .map_err(|_| RaDciError::InvalidCoresetZeroIndex)?;
    if payload.len() != expected {
        return Err(RaDciError::InvalidPayloadLength {
            expected,
            actual: payload.len(),
        });
    }
    for (index, &value) in payload.iter().enumerate() {
        if value > 1 {
            return Err(RaDciError::NonBinaryPayloadBit { index, value });
        }
    }
    let riv_width = expected - 28;
    let mut cursor = 0;
    let riv =
        take_bits(payload, &mut cursor, riv_width).map_err(|_| RaDciError::FieldOutOfRange)?;
    let time_domain_assignment =
        take_bits(payload, &mut cursor, 4).map_err(|_| RaDciError::FieldOutOfRange)? as u8;
    let vrb_to_prb_mapping =
        take_bits(payload, &mut cursor, 1).map_err(|_| RaDciError::FieldOutOfRange)? as u8;
    let mcs = take_bits(payload, &mut cursor, 5).map_err(|_| RaDciError::FieldOutOfRange)? as u8;
    let tb_scaling =
        take_bits(payload, &mut cursor, 2).map_err(|_| RaDciError::FieldOutOfRange)? as u8;
    for (index, &value) in payload.iter().enumerate().skip(cursor) {
        if value != 0 {
            return Err(RaDciError::NonZeroReservedBit { index, value });
        }
    }
    let (start_rb, length_rbs) =
        decode_type1_riv(riv, n_rb).map_err(|_| RaDciError::InvalidResourceAllocation)?;
    Ok(RaRntiDciFields {
        coreset_zero_index,
        start_rb: start_rb as u8,
        length_rbs: length_rbs as u8,
        time_domain_assignment,
        vrb_to_prb_mapping,
        mcs,
        tb_scaling,
    })
}

/// Pack the SI-RNTI DCI format 1_0 payload, MSB first, for the selected n48
/// CORESET#0 table. The 15 reserved bits are zero for this non-shared-spectrum
/// FR1 profile. Pass the returned payload to `encode_pdcch_dci(..., 0xffff, …)`.
///
/// Field widths and ordering follow TS 38.212 V19.4.0 §7.3.1.2.1; the
/// resource-indication value follows TS 38.214 V19.4.0 §5.1.2.2.2.
pub fn pack_si_rnti_dci_1_0(fields: SiDciFields) -> Result<Vec<u8>, SiDciError> {
    let coreset = crate::coreset::n48_coreset_zero(fields.coreset_zero_index)
        .ok_or(SiDciError::InvalidCoresetZeroIndex)?;
    let n_rb = u16::from(coreset.resource_blocks);
    let start = u16::from(fields.start_rb);
    let length = u16::from(fields.length_rbs);
    if length == 0 || start + length > n_rb {
        return Err(SiDciError::InvalidResourceAllocation);
    }
    if fields.time_domain_assignment > 15
        || fields.vrb_to_prb_mapping > 1
        || fields.mcs > 31
        || fields.redundancy_version > 3
    {
        return Err(SiDciError::FieldOutOfRange);
    }

    let riv = if length - 1 <= n_rb / 2 {
        n_rb * (length - 1) + start
    } else {
        n_rb * (n_rb - length + 1) + (n_rb - 1 - start)
    };
    let payload_bits = si_rnti_dci_1_0_payload_bits(fields.coreset_zero_index)?;
    let riv_width = payload_bits - 28;

    let mut bits = Vec::with_capacity(payload_bits);
    push_bits(&mut bits, riv, riv_width);
    push_bits(&mut bits, u16::from(fields.time_domain_assignment), 4);
    push_bits(&mut bits, u16::from(fields.vrb_to_prb_mapping), 1);
    push_bits(&mut bits, u16::from(fields.mcs), 5);
    push_bits(&mut bits, u16::from(fields.redundancy_version), 2);
    push_bits(
        &mut bits,
        match fields.si_indicator {
            SiIndicator::Sib1 => 0,
            SiIndicator::SiMessage => 1,
        },
        1,
    );
    bits.extend(core::iter::repeat(0).take(15));
    Ok(bits)
}

/// Decode the SI-RNTI DCI format 1_0 payload fields used by the selected
/// n48 CORESET#0 profile. The input excludes the PDCCH CRC, which must already
/// have passed SI-RNTI CRC validation.
pub fn unpack_si_rnti_dci_1_0(
    payload: &[u8],
    coreset_zero_index: u8,
) -> Result<SiDciFields, SiDciError> {
    let coreset = crate::coreset::n48_coreset_zero(coreset_zero_index)
        .ok_or(SiDciError::InvalidCoresetZeroIndex)?;
    let n_rb = u16::from(coreset.resource_blocks);
    let expected = si_rnti_dci_1_0_payload_bits(coreset_zero_index)?;
    if payload.len() != expected {
        return Err(SiDciError::InvalidPayloadLength {
            expected,
            actual: payload.len(),
        });
    }
    let riv_width = expected - 28;
    for (index, &value) in payload.iter().enumerate() {
        if value > 1 {
            return Err(SiDciError::NonBinaryPayloadBit { index, value });
        }
    }

    let mut cursor = 0;
    let riv = take_bits(payload, &mut cursor, riv_width)?;
    let time_domain_assignment = take_bits(payload, &mut cursor, 4)? as u8;
    let vrb_to_prb_mapping = take_bits(payload, &mut cursor, 1)? as u8;
    let mcs = take_bits(payload, &mut cursor, 5)? as u8;
    let redundancy_version = take_bits(payload, &mut cursor, 2)? as u8;
    let si_indicator = match take_bits(payload, &mut cursor, 1)? {
        0 => SiIndicator::Sib1,
        1 => SiIndicator::SiMessage,
        _ => unreachable!("one-bit field has only two values"),
    };
    for (index, &value) in payload.iter().enumerate().skip(cursor) {
        if value != 0 {
            return Err(SiDciError::NonZeroReservedBit { index, value });
        }
    }
    let (start_rb, length_rbs) = decode_type1_riv(riv, n_rb)?;
    Ok(SiDciFields {
        coreset_zero_index,
        start_rb: start_rb as u8,
        length_rbs: length_rbs as u8,
        time_domain_assignment,
        vrb_to_prb_mapping,
        mcs,
        redundancy_version,
        si_indicator,
    })
}

fn take_bits(bits: &[u8], cursor: &mut usize, width: usize) -> Result<u16, SiDciError> {
    let end = cursor
        .checked_add(width)
        .ok_or(SiDciError::FieldOutOfRange)?;
    let slice = bits
        .get(*cursor..end)
        .ok_or(SiDciError::InvalidPayloadLength {
            expected: end,
            actual: bits.len(),
        })?;
    *cursor = end;
    Ok(slice
        .iter()
        .fold(0u16, |value, &bit| (value << 1) | u16::from(bit)))
}

fn decode_type1_riv(riv: u16, n_rb: u16) -> Result<(u16, u16), SiDciError> {
    if n_rb == 0 || riv >= n_rb * (n_rb + 1) / 2 {
        return Err(SiDciError::InvalidResourceAllocation);
    }
    let short_length = riv / n_rb + 1;
    let short_start = riv % n_rb;
    if short_length <= n_rb && short_start + short_length <= n_rb && short_length - 1 <= n_rb / 2 {
        return Ok((short_start, short_length));
    }

    let encoded_length_and_start = n_rb * (n_rb + 2) - 1 - riv;
    let length = encoded_length_and_start / n_rb;
    let start = encoded_length_and_start % n_rb;
    if length <= n_rb && start + length <= n_rb && length - 1 > n_rb / 2 {
        Ok((start, length))
    } else {
        Err(SiDciError::InvalidResourceAllocation)
    }
}

fn push_bits(bits: &mut Vec<u8>, value: u16, width: usize) {
    for shift in (0..width).rev() {
        bits.push(((value >> shift) & 1) as u8);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum DciCrcError {
    Crc(CrcError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DciPolarError {
    Crc(DciCrcError),
    Polar(PolarError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum DciDecodeError {
    Polar(PolarError),
    Crc(CrcError),
    CrcMismatch,
}

/// TS 38.212 V19.4.0 §7.3.2: CRC24C parity of a DCI payload. The CRC input is
/// 24 one-bits followed by the payload; the ones are not transmitted.
fn dci_crc24c_parity(payload: &[u8]) -> Result<[u8; 24], CrcError> {
    let mut input = Vec::with_capacity(payload.len() + 24);
    input.resize(24, 1);
    input.extend_from_slice(payload);
    crc24c_parity(&input).map_err(|CrcError::NonBinaryInput { index, value }| {
        // Report the index within the payload, not within the prefixed input.
        CrcError::NonBinaryInput { index: index - 24, value }
    })
}

/// Default SCL list size for DCI blind decoding (WP-04 requires L <= 8).
pub const DCI_SCL_LIST_SIZE: usize = 8;

/// Decode an RNTI-masked DCI polar codeword with the CRC-aided SCL decoder
/// (`L = DCI_SCL_LIST_SIZE`). `soft_bits` must have PDCCH descrambling removed
/// and positive LLRs must favor zero. A path is accepted only if its CRC24C
/// (24-ones prefix, RNTI-masked parity) matches; the best-metric passing path
/// is returned.
pub fn decode_pdcch_dci(
    soft_bits: &[f64],
    payload_bits: usize,
    rnti: u16,
) -> Result<Vec<u8>, DciDecodeError> {
    decode_pdcch_dci_with_list(soft_bits, payload_bits, rnti, DCI_SCL_LIST_SIZE)
}

/// As [`decode_pdcch_dci`] with an explicit list size (`1` = plain SC).
pub fn decode_pdcch_dci_with_list(
    soft_bits: &[f64],
    payload_bits: usize,
    rnti: u16,
    list: usize,
) -> Result<Vec<u8>, DciDecodeError> {
    if payload_bits == 0 || payload_bits > 140 {
        return Err(DciDecodeError::Polar(PolarError::InvalidInputLength(
            payload_bits + 24,
        )));
    }
    let candidates = pdcch_polar_decode_scl(soft_bits, payload_bits + 24, list)
        .map_err(DciDecodeError::Polar)?;
    let parity_start = payload_bits + 8;
    for mut decoded in candidates {
        for bit_index in 0..16 {
            decoded[parity_start + bit_index] ^= ((rnti >> (15 - bit_index)) & 1) as u8;
        }
        let parity = dci_crc24c_parity(&decoded[..payload_bits]).map_err(DciDecodeError::Crc)?;
        if decoded[payload_bits..] == parity {
            decoded.truncate(payload_bits);
            return Ok(decoded);
        }
    }
    Err(DciDecodeError::CrcMismatch)
}

/// Blind-decode helper: one polar/SCL decode, then the CRC is checked against
/// each RNTI in `rntis` (the CRC mask differs per RNTI, the polar block does
/// not). Returns the first matching `(rnti, payload)` in path-metric order.
pub fn decode_pdcch_dci_multi_rnti(
    soft_bits: &[f64],
    payload_bits: usize,
    rntis: &[u16],
    list: usize,
) -> Result<Option<(u16, Vec<u8>)>, DciDecodeError> {
    if payload_bits == 0 || payload_bits > 140 {
        return Err(DciDecodeError::Polar(PolarError::InvalidInputLength(
            payload_bits + 24,
        )));
    }
    let candidates = pdcch_polar_decode_scl(soft_bits, payload_bits + 24, list)
        .map_err(DciDecodeError::Polar)?;
    let parity_start = payload_bits + 8;
    for decoded in candidates {
        let parity = dci_crc24c_parity(&decoded[..payload_bits]).map_err(DciDecodeError::Crc)?;
        // CRC-aided: recover the RNTI implied by this path and test membership.
        let mut implied: u16 = 0;
        for bit_index in 0..16 {
            let masked = decoded[parity_start + bit_index] ^ parity[8 + bit_index];
            implied = (implied << 1) | u16::from(masked);
        }
        let upper_ok = decoded[payload_bits..parity_start] == parity[..8];
        if upper_ok && rntis.contains(&implied) {
            return Ok(Some((implied, decoded[..payload_bits].to_vec())));
        }
    }
    Ok(None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdcchAggregationLevel {
    One,
    Two,
    Four,
    Eight,
    Sixteen,
}

impl PdcchAggregationLevel {
    /// Number of CCEs in a PDCCH candidate.
    pub const fn cces(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Four => 4,
            Self::Eight => 8,
            Self::Sixteen => 16,
        }
    }

    /// PDCCH coded-bit output length E = 108 × aggregation level.
    pub const fn coded_bits(self) -> usize {
        108 * self.cces() as usize
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct EncodedPdcchDci {
    /// DCI payload with CRC24C attached and its last 16 parity bits RNTI-masked.
    pub crc_masked_bits: Vec<u8>,
    /// Polar-coded, rate-matched PDCCH bits, before TS 38.211 scrambling.
    pub rate_matched_bits: Vec<u8>,
    pub aggregation_level: PdcchAggregationLevel,
}

/// Attach CRC24C to a DCI payload and mask the last 16 parity bits with the
/// RNTI, as specified by TS 38.212 V19.4.0 §7.3.2.
///
/// The payload and CRC are MSB-first. The first `A + 8` bits are unchanged;
/// CRC parity bits `A+8` through `A+23` are XORed with RNTI bits 15 through 0.
/// This prepares the DCI input to polar coding; it does not encode or map a
/// PDCCH.
pub fn attach_dci_crc(payload: &[u8], rnti: u16) -> Result<Vec<u8>, DciCrcError> {
    let parity = dci_crc24c_parity(payload).map_err(DciCrcError::Crc)?;
    let mut codeword = payload.to_vec();
    codeword.extend_from_slice(&parity);
    let parity_start = payload.len() + 8;
    for bit_index in 0..16 {
        let rnti_bit = ((rnti >> (15 - bit_index)) & 1) as u8;
        codeword[parity_start + bit_index] ^= rnti_bit;
    }
    Ok(codeword)
}

/// Prepare DCI for PDCCH modulation: attach CRC24C, mask it with `rnti`,
/// polar encode, and rate match to the selected aggregation level. The DCI
/// payload's field layout and the subsequent TS 38.211 scrambling, QPSK,
/// DM-RS, CCE/REG mapping, and OFDM mapping are separate procedures.
pub fn encode_pdcch_dci(
    payload: &[u8],
    rnti: u16,
    aggregation_level: PdcchAggregationLevel,
) -> Result<EncodedPdcchDci, DciPolarError> {
    let crc_masked_bits = attach_dci_crc(payload, rnti).map_err(DciPolarError::Crc)?;
    let rate_matched_bits = pdcch_polar_encode(&crc_masked_bits, aggregation_level.coded_bits())
        .map_err(DciPolarError::Polar)?;
    Ok(EncodedPdcchDci {
        crc_masked_bits,
        rate_matched_bits,
        aggregation_level,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unpack_hex_bits(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .chunks_exact(2)
            .flat_map(|pair| {
                let byte = u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap();
                (0..8).rev().map(move |shift| (byte >> shift) & 1)
            })
            .collect()
    }

    #[test]
    fn si_rnti_dci_1_0_packs_coreset_relative_riv_and_fields_msb_first() {
        let bits = pack_si_rnti_dci_1_0(SiDciFields {
            coreset_zero_index: 0, // N_RB=24, RIV width=9
            start_rb: 3,
            length_rbs: 4,
            time_domain_assignment: 10,
            vrb_to_prb_mapping: 1,
            mcs: 21,
            redundancy_version: 2,
            si_indicator: SiIndicator::Sib1,
        })
        .unwrap();
        // TS 38.214 RIV = 24*(4-1)+3 = 75 (001001011).
        let expected_prefix = [
            0, 0, 1, 0, 0, 1, 0, 1, 1, // frequency assignment, RIV 75
            1, 0, 1, 0, // time-domain assignment 10
            1, // VRB-to-PRB mapping
            1, 0, 1, 0, 1, // MCS 21
            1, 0, // RV 2
            0, // SIB1 indicator
        ];
        assert_eq!(bits.len(), 37);
        assert_eq!(&bits[..expected_prefix.len()], &expected_prefix);
        assert_eq!(&bits[expected_prefix.len()..], &[0; 15]);
    }

    #[test]
    fn si_rnti_dci_1_0_uses_coreset_zero_size_for_riv_width() {
        let fields = SiDciFields {
            coreset_zero_index: 4, // N_RB=48, width=11 (not initial-BWP width)
            start_rb: 0,
            length_rbs: 1,
            time_domain_assignment: 0,
            vrb_to_prb_mapping: 0,
            mcs: 0,
            redundancy_version: 0,
            si_indicator: SiIndicator::SiMessage,
        };
        let bits = pack_si_rnti_dci_1_0(fields).unwrap();
        assert_eq!(bits.len(), 39);
        assert_eq!(&bits[..11], &[0; 11]); // RIV 0
        assert_eq!(bits[23], 1); // SI message indicator follows RV
    }

    #[test]
    fn si_rnti_dci_1_0_rejects_invalid_allocations_and_fields() {
        let base = SiDciFields {
            coreset_zero_index: 0,
            start_rb: 0,
            length_rbs: 1,
            time_domain_assignment: 0,
            vrb_to_prb_mapping: 0,
            mcs: 0,
            redundancy_version: 0,
            si_indicator: SiIndicator::Sib1,
        };
        assert_eq!(
            pack_si_rnti_dci_1_0(SiDciFields {
                start_rb: 23,
                length_rbs: 2,
                ..base
            }),
            Err(SiDciError::InvalidResourceAllocation)
        );
        assert_eq!(
            pack_si_rnti_dci_1_0(SiDciFields {
                length_rbs: 0,
                ..base
            }),
            Err(SiDciError::InvalidResourceAllocation)
        );
        assert_eq!(
            pack_si_rnti_dci_1_0(SiDciFields { mcs: 32, ..base }),
            Err(SiDciError::FieldOutOfRange)
        );
        assert_eq!(
            pack_si_rnti_dci_1_0(SiDciFields {
                coreset_zero_index: 16,
                ..base
            }),
            Err(SiDciError::InvalidCoresetZeroIndex)
        );
    }

    #[test]
    fn dci_crc24c_masks_last_sixteen_parity_bits_msb_first() {
        let payload = [1, 0, 1, 1, 0, 1, 1, 0];
        // Independently calculated by tools/ref/dci_polar_ref.py (TS 38.212
        // §7.3.2): CRC24C over 24 one-bits followed by the payload, then the
        // last 16 parity bits XORed with the RNTI.
        let expected = [
            1, 0, 1, 1, 0, 1, 1, 0, // payload
            0, 0, 1, 1, 1, 0, 0, 0, // CRC parity [23:16]
            1, 1, 0, 0, 1, 0, 1, 0, // CRC parity [15:8] XOR RNTI [15:8]
            1, 1, 0, 1, 1, 1, 1, 1, // CRC parity [7:0] XOR RNTI [7:0]
        ];
        assert_eq!(attach_dci_crc(&payload, 0x1234), Ok(expected.to_vec()));
    }

    #[test]
    fn dci_crc_rejects_non_binary_payload() {
        assert_eq!(
            attach_dci_crc(&[0, 2, 1], 0xffff),
            Err(DciCrcError::Crc(CrcError::NonBinaryInput {
                index: 1,
                value: 2,
            }))
        );
    }

    #[test]
    fn all_ones_si_rnti_inverts_the_masked_crc_parity() {
        let payload = [0, 1, 1, 0, 1];
        let unmasked = attach_dci_crc(&payload, 0).unwrap();
        let si_rnti = attach_dci_crc(&payload, 0xffff).unwrap();
        assert_eq!(
            &unmasked[..payload.len() + 8],
            &si_rnti[..payload.len() + 8]
        );
        for (&plain, &masked) in unmasked[payload.len() + 8..]
            .iter()
            .zip(&si_rnti[payload.len() + 8..])
        {
            assert_eq!(plain ^ masked, 1);
        }
    }

    #[test]
    fn pdcch_polar_output_lengths_follow_aggregation_level() {
        let payload = (0..26)
            .map(|i| ((i * 7 + 3) % 11 < 5) as u8)
            .collect::<Vec<_>>();
        for aggregation in [
            PdcchAggregationLevel::One,
            PdcchAggregationLevel::Two,
            PdcchAggregationLevel::Four,
            PdcchAggregationLevel::Eight,
            PdcchAggregationLevel::Sixteen,
        ] {
            let encoded = encode_pdcch_dci(&payload, 0xffff, aggregation).unwrap();
            assert_eq!(encoded.crc_masked_bits.len(), payload.len() + 24);
            assert_eq!(encoded.rate_matched_bits.len(), aggregation.coded_bits());
            assert!(encoded.rate_matched_bits.iter().all(|&bit| bit <= 1));
        }
    }

    #[test]
    fn repeated_output_at_aggregation_sixteen_has_code_length_periodicity() {
        let payload = (0..26)
            .map(|i| ((i * 7 + 3) % 11 < 5) as u8)
            .collect::<Vec<_>>();
        let encoded = encode_pdcch_dci(&payload, 0xffff, PdcchAggregationLevel::Sixteen).unwrap();
        for index in 512..encoded.rate_matched_bits.len() {
            assert_eq!(
                encoded.rate_matched_bits[index],
                encoded.rate_matched_bits[index % 512]
            );
        }
    }

    #[test]
    fn dci_polar_rate_matching_matches_independent_matrix_golden_vectors() {
        let payload = (0..26)
            .map(|i| ((i * 7 + 3) % 11 < 5) as u8)
            .collect::<Vec<_>>();
        // Independently calculated by tools/ref/dci_polar_ref.py from the
        // TS 38.212 V19.4.0 text (24-ones CRC prefix, Q_F,tmp puncturing and
        // shortening rules of §5.4.1.1; tables extracted from the spec PDF).
        // The earlier vectors omitted the CRC prefix and the Q_F,tmp rule.
        for (aggregation, expected_hex, expected_bits) in [
            (
                PdcchAggregationLevel::One,
                "05a63edac325e53fc501fd360de0",
                108,
            ),
            (
                PdcchAggregationLevel::Two,
                "cee68564df6ed5b902da61e65dec57c47fa71cfdf7207f43755d3e",
                216,
            ),
            (
                PdcchAggregationLevel::Four,
                "b9dae6ecc4a7dfd5464c02619bf85d57c4ce7f1ce685fdf7646e2043b9da7f75e6ec5d3ec4a7dfd502615d57fdf77f1c20437f755d3e",
                432,
            ),
        ] {
            let encoded = encode_pdcch_dci(&payload, 0xffff, aggregation).unwrap();
            let expected = unpack_hex_bits(expected_hex);
            assert!(expected[expected_bits..].iter().all(|&bit| bit == 0));
            assert_eq!(
                encoded.rate_matched_bits,
                expected[..expected_bits],
                "aggregation={aggregation:?}"
            );
        }
    }

    #[test]
    fn pdcch_dci_round_trips_only_after_rnti_masked_crc_validation() {
        let payload = (0..61)
            .map(|i| u8::from((i * 11 % 17) < 8))
            .collect::<Vec<_>>();
        for aggregation in [
            PdcchAggregationLevel::Four,
            PdcchAggregationLevel::Eight,
            PdcchAggregationLevel::Sixteen,
        ] {
            let encoded = encode_pdcch_dci(&payload, 0xffff, aggregation).unwrap();
            let soft = encoded
                .rate_matched_bits
                .iter()
                .map(|&bit| if bit == 0 { 30.0 } else { -30.0 })
                .collect::<Vec<_>>();
            assert_eq!(
                decode_pdcch_dci(&soft, payload.len(), 0xffff),
                Ok(payload.clone())
            );
            assert_eq!(
                decode_pdcch_dci(&soft, payload.len(), 0xfffe),
                Err(DciDecodeError::CrcMismatch)
            );
        }
    }
}

#[cfg(test)]
mod oracle_vector_tests {
    use super::*;
    use crate::phy::gold::gold_sequence;

    fn bits(s: &str) -> Vec<u8> {
        s.bytes().map(|b| b - b'0').collect()
    }

    /// Vectors from `tools/ref/dci_polar_ref.py` (independent, spec-derived
    /// reference; regenerate with `dci_polar_ref.py vectors <file>`). Covers
    /// repetition (E >= N), puncturing and shortening (E < N), all five
    /// aggregation levels, RNTI masking and PDCCH scrambling.
    #[test]
    fn encode_matches_independent_python_reference() {
        let text = include_str!("../../../../tools/ref/dci_polar_vectors.txt");
        let mut checked = 0;
        for line in text.lines().filter(|l| !l.is_empty()) {
            let get = |key: &str| -> &str {
                line.split_whitespace()
                    .find_map(|kv| kv.strip_prefix(key))
                    .unwrap_or_else(|| panic!("missing {key}"))
            };
            let e: usize = get("E=").parse().unwrap();
            let rnti = u16::from_str_radix(get("rnti="), 16).unwrap();
            let n_id: u32 = get("n_id=").parse().unwrap();
            let n_rnti: u32 = get("n_rnti=").parse().unwrap();
            let payload = bits(get("payload="));
            let want_f = bits(get("f="));
            let want_scr = bits(get("scr="));
            let level = match e {
                108 => PdcchAggregationLevel::One,
                216 => PdcchAggregationLevel::Two,
                432 => PdcchAggregationLevel::Four,
                864 => PdcchAggregationLevel::Eight,
                1728 => PdcchAggregationLevel::Sixteen,
                _ => panic!("E"),
            };
            let enc = encode_pdcch_dci(&payload, rnti, level).unwrap();
            assert_eq!(enc.rate_matched_bits, want_f, "polar/rate-match, line {line:.40}");
            // TS 38.211 §7.3.2.3 scrambling.
            let c = gold_sequence(((n_rnti << 16) + n_id) % (1 << 31), e).unwrap();
            let scr: Vec<u8> = enc.rate_matched_bits.iter().zip(&c).map(|(a, b)| a ^ b).collect();
            assert_eq!(scr, want_scr, "scrambling, line {line:.40}");
            // Round trip through the CRC-aided SCL decoder (noiseless).
            let soft: Vec<f64> = enc
                .rate_matched_bits
                .iter()
                .map(|&b| if b == 0 { 8.0 } else { -8.0 })
                .collect();
            assert_eq!(decode_pdcch_dci(&soft, payload.len(), rnti).unwrap(), payload);
            checked += 1;
        }
        assert!(checked >= 40, "only {checked} vectors");
    }

    #[test]
    fn rust_polar_tables_equal_the_tables_extracted_from_the_spec() {
        // The JSON is produced from the spec text by extract_38212_polar_tables.py.
        let json = include_str!("../../../../tools/ref/38212_polar_tables.json");
        let grab = |key: &str| -> Vec<usize> {
            let start = json.find(&format!("\"{key}\": [")).unwrap() + key.len() + 5;
            let end = json[start..].find(']').unwrap() + start;
            json[start..end]
                .split(',')
                .map(|v| v.trim().parse().unwrap())
                .collect()
        };
        let (pi, q, p) = crate::phy::polar::tables_for_tests();
        assert_eq!(grab("pi_il_max"), pi);
        assert_eq!(grab("q_1024"), q);
        assert_eq!(grab("p_subblock"), p);
    }

    #[test]
    fn scl_beats_sc_and_crc_rejects_wrong_rnti() {
        let payload: Vec<u8> = (0..39).map(|i| ((i * 5 + 1) % 7 < 3) as u8).collect();
        let enc = encode_pdcch_dci(&payload, 0x4601, PdcchAggregationLevel::Four).unwrap();
        // Deterministic noisy channel at low SNR.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut noise = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let u1 = ((state >> 11) as f64 + 1.0) / (1u64 << 53) as f64;
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let u2 = (state >> 11) as f64 / (1u64 << 53) as f64;
            (-2.0 * u1.ln()).sqrt() * (core::f64::consts::TAU * u2).cos()
        };
        let (mut sc_ok, mut scl_ok) = (0, 0);
        for _ in 0..40 {
            let soft: Vec<f64> = enc
                .rate_matched_bits
                .iter()
                .map(|&b| (if b == 0 { 1.0 } else { -1.0 }) + 1.15 * noise())
                .collect();
            if decode_pdcch_dci_with_list(&soft, 39, 0x4601, 1).ok().as_deref() == Some(&payload[..]) {
                sc_ok += 1;
            }
            if decode_pdcch_dci(&soft, 39, 0x4601).ok().as_deref() == Some(&payload[..]) {
                scl_ok += 1;
            }
            // Wrong RNTI never validates.
            assert!(decode_pdcch_dci(&soft, 39, 0x4602).is_err());
        }
        assert!(scl_ok >= sc_ok, "SCL {scl_ok} < SC {sc_ok}");
        assert!(scl_ok > 0);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
