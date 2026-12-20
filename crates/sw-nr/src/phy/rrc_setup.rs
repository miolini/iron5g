//! Initial UL-CCCH RRCSetupRequest encoding for a fresh ordinary UE.

#[allow(unused_imports)]
use crate::prelude::*;

use super::rrc::{BroadcastRrcError, UperBitString};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum InitialUeIdentity {
    Ng5gSTmsiPart1(u64),
    RandomValue(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedRrcSetupRequest {
    pub ue_identity: InitialUeIdentity,
    pub establishment_cause: RrcEstablishmentCause,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RrcSetupRequestDecodeError {
    InvalidLength(usize),
    WrongMessageType,
    NonZeroSpare,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RrcSetupEncodeError {
    TransactionIdentifierOutOfRange(u8),
    CellGroupIdentifierOutOfRange(u8),
    Per(BroadcastRrcError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RrcSetupDecodeError {
    InvalidMessage,
    InvalidSrbConfiguration,
    InvalidCellGroupConfiguration,
    InvalidPadding,
    Truncated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RrcSetupCompleteError {
    TransactionIdentifierOutOfRange(u8),
    SelectedPlmnOutOfRange(u8),
    EmptyDedicatedNas,
    Per(BroadcastRrcError),
    Decode(RrcSetupDecodeError),
    InvalidMessage,
    InvalidSelectedPlmn,
    InvalidDedicatedNas,
    Truncated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedRrcSetupComplete {
    pub transaction_identifier: u8,
    /// One-based index into the SIB1 PLMN identity list.
    pub selected_plmn_identity: u8,
    /// NAS is opaque to RRC, as specified for DedicatedNAS-Message.
    pub dedicated_nas_message: Vec<u8>,
}

impl From<RrcSetupDecodeError> for RrcSetupCompleteError {
    fn from(value: RrcSetupDecodeError) -> Self {
        Self::Decode(value)
    }
}

/// Encode the Release 19 UL-DCCH `RRCSetupComplete` root message using the
/// mandatory selected PLMN and NAS payload fields. The caller supplies a
/// complete NAS message; RRC does not interpret or alter its bytes.
pub fn encode_rrc_setup_complete(
    transaction_identifier: u8,
    selected_plmn_identity: u8,
    dedicated_nas_message: &[u8],
) -> Result<UperBitString, RrcSetupCompleteError> {
    if transaction_identifier > 3 {
        return Err(RrcSetupCompleteError::TransactionIdentifierOutOfRange(
            transaction_identifier,
        ));
    }
    if !(1..=12).contains(&selected_plmn_identity) {
        return Err(RrcSetupCompleteError::SelectedPlmnOutOfRange(
            selected_plmn_identity,
        ));
    }
    if dedicated_nas_message.is_empty() {
        return Err(RrcSetupCompleteError::EmptyDedicatedNas);
    }

    let encoded = crate::rrc_dcch::encode_ul_dcch(&crate::rrc_dcch::UlDcch::RrcSetupComplete {
        transaction_id: transaction_identifier,
        selected_plmn: selected_plmn_identity,
        nas: dedicated_nas_message.to_vec(),
    })
    .map_err(|_| RrcSetupCompleteError::InvalidMessage)?;
    Ok(UperBitString { bytes: encoded.bytes, bit_len: encoded.bit_len })
}

/// Decode the bounded Release 19 RRCSetupComplete profile emitted above.
/// Optional identity, slice, and extension fields are rejected because this
/// profile has no configuration with which to apply them.
pub fn decode_rrc_setup_complete(
    bytes: &[u8],
) -> Result<DecodedRrcSetupComplete, RrcSetupCompleteError> {
    let mut reader = SetupBitReader::new(bytes);
    if reader.read_bit()? || reader.read_constrained(0, 15)? != 2 {
        return Err(RrcSetupCompleteError::InvalidMessage);
    }
    let transaction_identifier = reader.read_constrained(0, 3)? as u8;
    if reader.read_bit()? {
        return Err(RrcSetupCompleteError::InvalidMessage);
    }
    let mut optional_present = false;
    for _ in 0..6 {
        optional_present |= reader.read_bit()?;
    }
    if optional_present {
        return Err(RrcSetupCompleteError::InvalidMessage);
    }
    let selected_plmn_identity = reader
        .read_constrained(1, 12)
        .map_err(|_| RrcSetupCompleteError::InvalidSelectedPlmn)?
        as u8;
    let nas_length = reader
        .read_length_determinant()
        .map_err(|_| RrcSetupCompleteError::InvalidDedicatedNas)?;
    if nas_length == 0 || nas_length > 16_383 {
        return Err(RrcSetupCompleteError::InvalidDedicatedNas);
    }
    let mut dedicated_nas_message = Vec::with_capacity(nas_length);
    for _ in 0..nas_length {
        dedicated_nas_message.push(
            reader
                .read_bits(8)
                .map_err(|_| RrcSetupCompleteError::Truncated)? as u8,
        );
    }
    reader
        .finish_zero_padding()
        .map_err(|_| RrcSetupCompleteError::InvalidMessage)?;
    Ok(DecodedRrcSetupComplete {
        transaction_identifier,
        selected_plmn_identity,
        dedicated_nas_message,
    })
}

/// The decoded, bounded initial-setup profile. It contains the ASN.1
/// CellGroupConfig that establishes SRB1, using the TS 38.331 default PDCP,
/// RLC AM, and logical-channel values where the corresponding optional
/// configuration fields are absent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedRrcSetup {
    pub transaction_identifier: u8,
    pub cell_group_id: u8,
    pub srb_identity: u8,
    pub logical_channel_identity: u8,
    pub cell_group_config: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RrcUeState {
    Idle,
    Connected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RrcSetupStateError {
    UnexpectedState(RrcUeState),
}

/// UE RRC connection state for the initial setup procedure. This records the
/// protocol transition and accepted configuration; it does not itself
/// implement PDCP/RLC packet processing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct InitialRrcUeContext {
    state: RrcUeState,
    setup: Option<DecodedRrcSetup>,
}

impl Default for InitialRrcUeContext {
    fn default() -> Self {
        Self {
            state: RrcUeState::Idle,
            setup: None,
        }
    }
}

impl InitialRrcUeContext {
    pub fn state(&self) -> RrcUeState {
        self.state
    }

    pub fn setup(&self) -> Option<&DecodedRrcSetup> {
        self.setup.as_ref()
    }

    /// Apply a successfully decoded RRCSetup received in response to the
    /// ordinary UE's RRCSetupRequest, entering RRC_CONNECTED per TS 38.331.
    pub fn receive_initial_setup(
        &mut self,
        message: DecodedRrcSetup,
    ) -> Result<(), RrcSetupStateError> {
        if self.state != RrcUeState::Idle {
            return Err(RrcSetupStateError::UnexpectedState(self.state));
        }
        self.setup = Some(message);
        self.state = RrcUeState::Connected;
        Ok(())
    }
}

/// Encode the Release 19 DL-CCCH RRCSetup with an initial SRB1 configuration.
/// The network includes the SRB1 identity in RadioBearerConfig and its RLC
/// bearer association in CellGroupConfig. Omitted PDCP/RLC/MAC logical-channel
/// details select the specification's default SRB1 configuration.
pub fn encode_initial_rrc_setup(
    transaction_identifier: u8,
    cell_group_id: u8,
) -> Result<UperBitString, RrcSetupEncodeError> {
    if transaction_identifier > 3 {
        return Err(RrcSetupEncodeError::TransactionIdentifierOutOfRange(
            transaction_identifier,
        ));
    }
    if cell_group_id > 3 {
        return Err(RrcSetupEncodeError::CellGroupIdentifierOutOfRange(
            cell_group_id,
        ));
    }
    use crate::rrc::engine::{encode, V};
    let rlc_bearer = V::seq(vec![
        ("logicalChannelIdentity", V::Int(1)),
        ("servedRadioBearer", V::choice("srb-Identity", V::Int(1))),
    ]);
    let cell_group = V::seq(vec![
        ("cellGroupId", V::Int(i64::from(cell_group_id))),
        ("rlc-BearerToAddModList", V::List(vec![rlc_bearer])),
    ]);
    let radio_bearer_config = V::seq(vec![(
        "srb-ToAddModList",
        V::List(vec![V::seq(vec![("srb-Identity", V::Int(1))])]),
    )]);
    let ies = V::seq(vec![("radioBearerConfig", radio_bearer_config), ("masterCellGroup", cell_group)]);
    let msg = V::seq(vec![(
        "message",
        V::choice(
            "c1",
            V::choice(
                "rrcSetup",
                V::seq(vec![
                    ("rrc-TransactionIdentifier", V::Int(i64::from(transaction_identifier))),
                    ("criticalExtensions", V::choice("rrcSetup", ies)),
                ]),
            ),
        ),
    )]);
    let (bytes, bit_len) = encode(&crate::rrc::messages::DL_CCCH_MESSAGE, &msg)
        .map_err(|_| RrcSetupEncodeError::Per(BroadcastRrcError::InvalidConfigurationValue("RRCSetup")))?;
    Ok(UperBitString { bytes, bit_len })
}

/// Decode the initial-SRB1 Release 19 DL-CCCH RRCSetup profile emitted above.
/// Unknown optional fields and alternative cell-group layouts are rejected so
/// the UE does not silently accept a configuration it cannot apply.
pub fn decode_initial_rrc_setup(bytes: &[u8]) -> Result<DecodedRrcSetup, RrcSetupDecodeError> {
    let mut reader = SetupBitReader::new(bytes);
    if reader.read_bit()? || reader.read_constrained(0, 3)? != 1 {
        return Err(RrcSetupDecodeError::InvalidMessage);
    }
    let transaction_identifier = reader.read_constrained(0, 3)? as u8;
    if reader.read_bit()? || reader.read_bit()? || reader.read_bit()? {
        return Err(RrcSetupDecodeError::InvalidMessage);
    }

    // RadioBearerConfig: only SRB-ToAddModList with SRB1; default PDCP.
    if reader.read_bit()? {
        return Err(RrcSetupDecodeError::InvalidSrbConfiguration);
    }
    let srb_list_present = reader.read_bit()?;
    let other_srb_fields = [
        reader.read_bit()?,
        reader.read_bit()?,
        reader.read_bit()?,
        reader.read_bit()?,
    ];
    if !srb_list_present || other_srb_fields.into_iter().any(|present| present) {
        return Err(RrcSetupDecodeError::InvalidSrbConfiguration);
    }
    if reader.read_constrained(1, 2)? != 1
        || reader.read_bit()?
        || reader.read_bit()?
        || reader.read_bit()?
        || reader.read_bit()?
        || reader.read_constrained(1, 3)? != 1
    {
        return Err(RrcSetupDecodeError::InvalidSrbConfiguration);
    }

    let cell_group_length = reader.read_length_determinant()?;
    if cell_group_length == 0 || cell_group_length > 64 {
        return Err(RrcSetupDecodeError::InvalidCellGroupConfiguration);
    }
    let mut cell_group_config = Vec::with_capacity(cell_group_length);
    for _ in 0..cell_group_length {
        cell_group_config.push(reader.read_bits(8)? as u8);
    }
    reader.finish_zero_padding()?;

    let mut cell_group = SetupBitReader::new(&cell_group_config);
    if cell_group.read_bit()? {
        return Err(RrcSetupDecodeError::InvalidCellGroupConfiguration);
    }
    let rlc_list_present = cell_group.read_bit()?;
    let other_cell_group_fields = [
        cell_group.read_bit()?,
        cell_group.read_bit()?,
        cell_group.read_bit()?,
        cell_group.read_bit()?,
        cell_group.read_bit()?,
        cell_group.read_bit()?,
    ];
    if !rlc_list_present || other_cell_group_fields.into_iter().any(|present| present) {
        return Err(RrcSetupDecodeError::InvalidCellGroupConfiguration);
    }
    let cell_group_id = cell_group.read_constrained(0, 3)? as u8;
    if cell_group.read_constrained(1, 32)? != 1
        || cell_group.read_bit()?
        || !cell_group.read_bit()?
        || cell_group.read_bit()?
        || cell_group.read_bit()?
        || cell_group.read_bit()?
        || cell_group.read_constrained(1, 32)? != 1
        || cell_group.read_bit()?
        || cell_group.read_constrained(1, 3)? != 1
    {
        return Err(RrcSetupDecodeError::InvalidCellGroupConfiguration);
    }
    cell_group.finish_zero_padding()?;

    Ok(DecodedRrcSetup {
        transaction_identifier,
        cell_group_id,
        srb_identity: 1,
        logical_channel_identity: 1,
        cell_group_config,
    })
}

struct SetupBitReader<'a> {
    bytes: &'a [u8],
    bit_offset: usize,
}

impl<'a> SetupBitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            bit_offset: 0,
        }
    }

    fn read_bit(&mut self) -> Result<bool, RrcSetupDecodeError> {
        if self.bit_offset >= self.bytes.len() * 8 {
            return Err(RrcSetupDecodeError::Truncated);
        }
        let bit = (self.bytes[self.bit_offset / 8] >> (7 - self.bit_offset % 8)) & 1;
        self.bit_offset += 1;
        Ok(bit != 0)
    }

    fn read_bits(&mut self, width: usize) -> Result<u64, RrcSetupDecodeError> {
        if width > 64 {
            return Err(RrcSetupDecodeError::InvalidMessage);
        }
        let mut value = 0;
        for _ in 0..width {
            value = (value << 1) | u64::from(self.read_bit()?);
        }
        Ok(value)
    }

    fn read_constrained(&mut self, lower: i64, upper: i64) -> Result<i64, RrcSetupDecodeError> {
        let range = (upper - lower + 1) as u64;
        let width = (64 - (range - 1).leading_zeros()) as usize;
        let offset = self.read_bits(width)?;
        if offset >= range {
            return Err(RrcSetupDecodeError::InvalidMessage);
        }
        Ok(lower + offset as i64)
    }

    fn read_length_determinant(&mut self) -> Result<usize, RrcSetupDecodeError> {
        if !self.read_bit()? {
            return Ok(self.read_bits(7)? as usize);
        }
        if self.read_bit()? {
            return Err(RrcSetupDecodeError::InvalidMessage);
        }
        Ok(self.read_bits(14)? as usize)
    }

    fn finish_zero_padding(&mut self) -> Result<(), RrcSetupDecodeError> {
        while self.bit_offset < self.bytes.len() * 8 {
            if self.read_bit()? {
                return Err(RrcSetupDecodeError::InvalidPadding);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RrcEstablishmentCause {
    Emergency = 0,
    HighPriorityAccess = 1,
    MobileTerminatedAccess = 2,
    MobileOriginatedSignalling = 3,
    MobileOriginatedData = 4,
    MobileOriginatedVoiceCall = 5,
    MobileOriginatedVideoCall = 6,
    MobileOriginatedSms = 7,
    MpsPriorityAccess = 8,
    McsPriorityAccess = 9,
    Spare6 = 10,
    Spare5 = 11,
    Spare4 = 12,
    Spare3 = 13,
    Spare2 = 14,
    Spare1 = 15,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RrcSetupRequestError {
    RandomIdentityOutOfRange(u64),
    Per(BroadcastRrcError),
    InvalidEncodedLength(usize),
}

/// Encode an ordinary UE's 48-bit UL-CCCH RRCSetupRequest using the random
/// 39-bit InitialUE-Identity alternative. The caller supplies the random
/// value; security-grade generation and identity lifecycle belong to the UE
/// access controller.
pub fn encode_rrc_setup_request(
    random_value: u64,
    establishment_cause: RrcEstablishmentCause,
) -> Result<UperBitString, RrcSetupRequestError> {
    if random_value >= (1u64 << 39) {
        return Err(RrcSetupRequestError::RandomIdentityOutOfRange(random_value));
    }

    use crate::rrc::engine::{encode, V};
    // 39-bit BIT STRING: the value's low 39 bits, MSB first.
    let identity = V::Bits((random_value << 25).to_be_bytes()[..5].to_vec(), 39);
    let ies = V::seq(vec![
        ("ue-Identity", V::choice("randomValue", identity)),
        ("establishmentCause", V::Enum(establishment_cause as u32)),
        ("spare", V::Bits(vec![0], 1)),
    ]);
    let msg = V::seq(vec![(
        "message",
        V::choice("c1", V::choice("rrcSetupRequest", V::seq(vec![("rrcSetupRequest", ies)]))),
    )]);
    let (bytes, bit_len) = encode(&crate::rrc::messages::UL_CCCH_MESSAGE, &msg)
        .map_err(|_| RrcSetupRequestError::InvalidEncodedLength(0))?;
    let encoded = UperBitString { bytes, bit_len };
    if encoded.bit_len != 48 || encoded.bytes.len() != 6 {
        return Err(RrcSetupRequestError::InvalidEncodedLength(encoded.bit_len));
    }
    Ok(encoded)
}

/// Decode the Release 19 UL-CCCH RRCSetupRequest root message carried as
/// exactly 48 bits. This profile supports both 39-bit InitialUE-Identity
/// alternatives and rejects other UL-CCCH message choices.
pub fn decode_rrc_setup_request(
    bytes: &[u8],
) -> Result<DecodedRrcSetupRequest, RrcSetupRequestDecodeError> {
    if bytes.len() != 6 {
        return Err(RrcSetupRequestDecodeError::InvalidLength(bytes.len()));
    }
    let mut bit_offset = 0;
    let read_bit = |offset: &mut usize| {
        let bit = (bytes[*offset / 8] >> (7 - *offset % 8)) & 1;
        *offset += 1;
        bit != 0
    };
    let read_bits = |offset: &mut usize, width: usize| {
        let mut value = 0_u64;
        for _ in 0..width {
            value = (value << 1) | u64::from(read_bit(offset));
        }
        value
    };

    // UL-CCCH-MessageType: c1 (0), then RRCSetupRequest (choice 0 of 4).
    if read_bit(&mut bit_offset) || read_bits(&mut bit_offset, 2) != 0 {
        return Err(RrcSetupRequestDecodeError::WrongMessageType);
    }
    let identity_choice = read_bit(&mut bit_offset);
    let identity_value = read_bits(&mut bit_offset, 39);
    let ue_identity = if identity_choice {
        InitialUeIdentity::RandomValue(identity_value)
    } else {
        InitialUeIdentity::Ng5gSTmsiPart1(identity_value)
    };
    let establishment_cause = match read_bits(&mut bit_offset, 4) as u8 {
        0 => RrcEstablishmentCause::Emergency,
        1 => RrcEstablishmentCause::HighPriorityAccess,
        2 => RrcEstablishmentCause::MobileTerminatedAccess,
        3 => RrcEstablishmentCause::MobileOriginatedSignalling,
        4 => RrcEstablishmentCause::MobileOriginatedData,
        5 => RrcEstablishmentCause::MobileOriginatedVoiceCall,
        6 => RrcEstablishmentCause::MobileOriginatedVideoCall,
        7 => RrcEstablishmentCause::MobileOriginatedSms,
        8 => RrcEstablishmentCause::MpsPriorityAccess,
        9 => RrcEstablishmentCause::McsPriorityAccess,
        10 => RrcEstablishmentCause::Spare6,
        11 => RrcEstablishmentCause::Spare5,
        12 => RrcEstablishmentCause::Spare4,
        13 => RrcEstablishmentCause::Spare3,
        14 => RrcEstablishmentCause::Spare2,
        15 => RrcEstablishmentCause::Spare1,
        _ => unreachable!("four-bit ENUMERATED value"),
    };
    if read_bit(&mut bit_offset) {
        return Err(RrcSetupRequestDecodeError::NonZeroSpare);
    }
    debug_assert_eq!(bit_offset, 48);
    Ok(DecodedRrcSetupRequest {
        ue_identity,
        establishment_cause,
    })
}
