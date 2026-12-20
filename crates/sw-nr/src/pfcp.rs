//! PFCP message and information-element framing.
//!
//! Implements PFCP v1 node/session header and generic IE TLV framing, plus a
//! bounded IPv4 session-establishment subset, against 3GPP TS 29.244 V20.1.0
//! §§7.2, 7.5.2–7.5.3 and applicable IE definitions in §8.2. Unsupported
//! semantics and procedures remain explicit errors, not implicit acceptance.

const PFCP_VERSION: u8 = 1;
const PFCP_VERSION_MASK: u8 = 0xe0;
const PFCP_SESSION_FLAG: u8 = 0x01;
const PFCP_UNSUPPORTED_FLAGS: u8 = 0x06; // FO and MP; optional formats not implemented.
const MANDATORY_HEADER_LEN: usize = 8;
const SESSION_HEADER_LEN: usize = 16;
const IE_HEADER_LEN: usize = 4;

pub const PFCP_SESSION_ESTABLISHMENT_REQUEST: u8 = 50;
pub const PFCP_SESSION_ESTABLISHMENT_RESPONSE: u8 = 51;

const IE_CREATE_PDR: u16 = 1;
const IE_PDI: u16 = 2;
const IE_CREATE_FAR: u16 = 3;
const IE_CREATED_PDR: u16 = 8;
const IE_CREATE_QER: u16 = 7;
const IE_FORWARDING_PARAMETERS: u16 = 4;
const IE_APPLY_ACTION: u16 = 44;
const IE_CAUSE: u16 = 19;
const IE_GATE_STATUS: u16 = 25;
const IE_PRECEDENCE: u16 = 29;
const IE_PDR_ID: u16 = 56;
const IE_F_SEID: u16 = 57;
const IE_NODE_ID: u16 = 60;
const IE_OUTER_HEADER_CREATION: u16 = 84;
const IE_UE_IP_ADDRESS: u16 = 93;
const IE_FAR_ID: u16 = 108;
const IE_QER_ID: u16 = 109;
const IE_QFI: u16 = 124;
const IE_SOURCE_INTERFACE: u16 = 20;
const IE_LOCAL_F_TEID: u16 = 21;
const IE_DESTINATION_INTERFACE: u16 = 42;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PfcpIe {
    pub ie_type: u16,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PfcpMessage {
    pub message_type: u8,
    /// Present for session-related messages. An establishment request carries
    /// SEID zero when the UP function has not yet assigned its local SEID.
    pub seid: Option<u64>,
    /// 24-bit sequence number, represented as a u32 for callers.
    pub sequence_number: u32,
    pub information_elements: Vec<PfcpIe>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PfcpNodeId {
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
    /// DNS wire-format labels, without the terminal root label.
    Fqdn(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PfcpFSeid {
    pub seid: u64,
    pub ipv4: Option<[u8; 4]>,
    pub ipv6: Option<[u8; 16]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PfcpCreatePdr {
    pub pdr_id: u16,
    pub information_elements: Vec<PfcpIe>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PfcpCreateFar {
    pub far_id: u32,
    pub information_elements: Vec<PfcpIe>,
}

/// Structurally validated N4 Session Establishment Request. Nested rule IEs
/// are retained so a later rule compiler can reject unsupported semantics;
/// parsing this type alone does not install or activate a UPF session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PfcpSessionEstablishmentRequest {
    pub sequence_number: u32,
    pub node_id: PfcpNodeId,
    pub cp_f_seid: PfcpFSeid,
    pub create_pdrs: Vec<PfcpCreatePdr>,
    pub create_fars: Vec<PfcpCreateFar>,
    pub other_information_elements: Vec<PfcpIe>,
}

/// The deliberately bounded PDR/FAR subset that can be represented by the
/// current single-QFI IPv4 UPF datapath. The F-TEID marked CHOOSE remains an
/// allocation request; callers must allocate it and include the result in the
/// Session Establishment Response before treating this plan as active.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PfcpIpv4SessionPlan {
    pub cp_f_seid: PfcpFSeid,
    pub access_pdr_id: u16,
    pub access_far_id: u32,
    pub core_pdr_id: u16,
    pub core_far_id: u32,
    pub qer_id: u32,
    pub ue_ipv4: [u8; 4],
    pub gnb_n3_ipv4: [u8; 4],
    pub gnb_downlink_teid: u32,
    pub qfi: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PfcpError {
    TruncatedHeader,
    UnsupportedVersion(u8),
    UnsupportedHeaderFlags(u8),
    LengthMismatch {
        declared: usize,
        actual: usize,
    },
    TruncatedSessionHeader,
    InvalidSequenceNumber(u32),
    TruncatedInformationElementHeader,
    TruncatedInformationElement {
        ie_type: u16,
        declared: usize,
        remaining: usize,
    },
    InformationElementTooLong {
        ie_type: u16,
        length: usize,
    },
    MessageTooLong(usize),
    WrongMessageType(u8),
    WrongSessionEstablishmentSeid(Option<u64>),
    MissingInformationElement(u16),
    DuplicateInformationElement(u16),
    InvalidNodeId,
    InvalidFSeid,
    InvalidGroupedInformationElement(u16),
    InvalidPdrId,
    InvalidFarId,
    UnsupportedSessionRule(&'static str),
}

impl PfcpIe {
    pub fn new(ie_type: u16, value: impl Into<Vec<u8>>) -> Self {
        Self {
            ie_type,
            value: value.into(),
        }
    }
}

impl PfcpMessage {
    /// Parse one complete PFCP message datagram. The decoder rejects optional
    /// header formats it does not implement and never accepts trailing bytes.
    pub fn parse(packet: &[u8]) -> Result<Self, PfcpError> {
        if packet.len() < MANDATORY_HEADER_LEN {
            return Err(PfcpError::TruncatedHeader);
        }
        let flags = packet[0];
        let version = (flags & PFCP_VERSION_MASK) >> 5;
        if version != PFCP_VERSION {
            return Err(PfcpError::UnsupportedVersion(version));
        }
        if flags & PFCP_UNSUPPORTED_FLAGS != 0 {
            return Err(PfcpError::UnsupportedHeaderFlags(
                flags & PFCP_UNSUPPORTED_FLAGS,
            ));
        }
        let has_seid = flags & PFCP_SESSION_FLAG != 0;
        let declared = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        let actual = packet.len() - 4;
        if declared != actual {
            return Err(PfcpError::LengthMismatch { declared, actual });
        }
        let header_len = if has_seid {
            SESSION_HEADER_LEN
        } else {
            MANDATORY_HEADER_LEN
        };
        if packet.len() < header_len {
            return Err(PfcpError::TruncatedSessionHeader);
        }
        let (seid, sequence_offset, spare_offset) = if has_seid {
            (
                Some(u64::from_be_bytes(
                    packet[4..12].try_into().expect("fixed-width SEID"),
                )),
                12,
                15,
            )
        } else {
            (None, 4, 7)
        };
        let sequence_number = (u32::from(packet[sequence_offset]) << 16)
            | (u32::from(packet[sequence_offset + 1]) << 8)
            | u32::from(packet[sequence_offset + 2]);
        let _spare = packet[spare_offset];
        let information_elements = parse_information_elements(&packet[header_len..])?;
        Ok(Self {
            message_type: packet[1],
            seid,
            sequence_number,
            information_elements,
        })
    }

    /// Encode a PFCP v1 message with FO=0 and MP=0.
    pub fn encode(&self) -> Result<Vec<u8>, PfcpError> {
        if self.sequence_number > 0x00ff_ffff {
            return Err(PfcpError::InvalidSequenceNumber(self.sequence_number));
        }
        let ies = encode_information_elements(&self.information_elements)?;
        let header_len = if self.seid.is_some() {
            SESSION_HEADER_LEN
        } else {
            MANDATORY_HEADER_LEN
        };
        let total_len = header_len
            .checked_add(ies.len())
            .ok_or(PfcpError::MessageTooLong(usize::MAX))?;
        let following_len = total_len - 4;
        let length =
            u16::try_from(following_len).map_err(|_| PfcpError::MessageTooLong(total_len))?;

        let mut packet = Vec::with_capacity(total_len);
        packet.push(
            (PFCP_VERSION << 5)
                | if self.seid.is_some() {
                    PFCP_SESSION_FLAG
                } else {
                    0
                },
        );
        packet.push(self.message_type);
        packet.extend_from_slice(&length.to_be_bytes());
        if let Some(seid) = self.seid {
            packet.extend_from_slice(&seid.to_be_bytes());
        }
        packet.push((self.sequence_number >> 16) as u8);
        packet.push((self.sequence_number >> 8) as u8);
        packet.push(self.sequence_number as u8);
        packet.push(0); // Spare octet.
        packet.extend_from_slice(&ies);
        Ok(packet)
    }
}

impl PfcpSessionEstablishmentRequest {
    /// Validate the mandatory N4 Session Establishment Request structure from
    /// TS 29.244. Unknown optional IEs remain available to the caller, while
    /// malformed or incomplete PDR/FAR groups fail closed.
    pub fn parse(message: &PfcpMessage) -> Result<Self, PfcpError> {
        if message.message_type != PFCP_SESSION_ESTABLISHMENT_REQUEST {
            return Err(PfcpError::WrongMessageType(message.message_type));
        }
        if message.seid != Some(0) {
            return Err(PfcpError::WrongSessionEstablishmentSeid(message.seid));
        }

        let node_ie = required_singleton(&message.information_elements, IE_NODE_ID)?;
        let cp_f_seid_ie = required_singleton(&message.information_elements, IE_F_SEID)?;
        let node_id = parse_node_id(&node_ie.value)?;
        let cp_f_seid = parse_f_seid(&cp_f_seid_ie.value)?;

        let mut create_pdrs = Vec::new();
        let mut create_fars = Vec::new();
        let mut other_information_elements = Vec::new();
        let mut pdr_ids = crate::maps::HashSet::new();
        let mut far_ids = crate::maps::HashSet::new();
        for ie in &message.information_elements {
            match ie.ie_type {
                IE_NODE_ID | IE_F_SEID => {}
                IE_CREATE_PDR => {
                    let children = parse_information_elements(&ie.value)
                        .map_err(|_| PfcpError::InvalidGroupedInformationElement(IE_CREATE_PDR))?;
                    let pdr_id_ie = required_singleton(&children, IE_PDR_ID)?;
                    if pdr_id_ie.value.len() != 2 {
                        return Err(PfcpError::InvalidPdrId);
                    }
                    let pdr_id = u16::from_be_bytes([pdr_id_ie.value[0], pdr_id_ie.value[1]]);
                    if !pdr_ids.insert(pdr_id) {
                        return Err(PfcpError::InvalidPdrId);
                    }
                    let precedence = required_singleton(&children, 29)?;
                    if precedence.value.len() != 4 {
                        return Err(PfcpError::InvalidGroupedInformationElement(IE_CREATE_PDR));
                    }
                    let pdi = required_singleton(&children, IE_PDI)?;
                    validate_pdi(&pdi.value)?;
                    required_singleton(&children, IE_FAR_ID)?;
                    create_pdrs.push(PfcpCreatePdr {
                        pdr_id,
                        information_elements: children,
                    });
                }
                IE_CREATE_FAR => {
                    let children = parse_information_elements(&ie.value)
                        .map_err(|_| PfcpError::InvalidGroupedInformationElement(IE_CREATE_FAR))?;
                    let far_id_ie = required_singleton(&children, IE_FAR_ID)?;
                    if far_id_ie.value.len() != 4 {
                        return Err(PfcpError::InvalidFarId);
                    }
                    let far_id = u32::from_be_bytes(far_id_ie.value[..4].try_into().unwrap());
                    if !far_ids.insert(far_id) {
                        return Err(PfcpError::InvalidFarId);
                    }
                    let apply_action = required_singleton(&children, IE_APPLY_ACTION)?;
                    if apply_action.value.len() != 1 {
                        return Err(PfcpError::InvalidGroupedInformationElement(IE_CREATE_FAR));
                    }
                    create_fars.push(PfcpCreateFar {
                        far_id,
                        information_elements: children,
                    });
                }
                _ => other_information_elements.push(ie.clone()),
            }
        }
        if create_pdrs.is_empty() {
            return Err(PfcpError::MissingInformationElement(IE_CREATE_PDR));
        }
        if create_fars.is_empty() {
            return Err(PfcpError::MissingInformationElement(IE_CREATE_FAR));
        }
        Ok(Self {
            sequence_number: message.sequence_number,
            node_id,
            cp_f_seid,
            create_pdrs,
            create_fars,
            other_information_elements,
        })
    }

    /// Compile the supported default-bearer-like N4 rules into the currently
    /// implemented IPv4 N3 UPF shape. Every association is resolved before a
    /// caller can mutate UPF state; all other rule combinations are rejected.
    pub fn compile_ipv4_single_qos_flow(&self) -> Result<PfcpIpv4SessionPlan, PfcpError> {
        if self.create_pdrs.len() != 2 {
            return Err(PfcpError::UnsupportedSessionRule(
                "exactly one Access and one Core PDR are required",
            ));
        }
        if self.create_fars.len() != 2 {
            return Err(PfcpError::UnsupportedSessionRule(
                "exactly one Core and one Access FAR are required",
            ));
        }
        let qers = self
            .other_information_elements
            .iter()
            .filter(|ie| ie.ie_type == IE_CREATE_QER)
            .collect::<Vec<_>>();
        if qers.len() != 1 {
            return Err(PfcpError::UnsupportedSessionRule(
                "exactly one Create QER is required",
            ));
        }
        if self
            .other_information_elements
            .iter()
            .any(|ie| ie.ie_type != IE_CREATE_QER)
        {
            return Err(PfcpError::UnsupportedSessionRule(
                "request contains unsupported top-level session IEs",
            ));
        }
        let qer_ies = parse_information_elements(&qers[0].value)
            .map_err(|_| PfcpError::InvalidGroupedInformationElement(IE_CREATE_QER))?;
        require_ie_set(
            &qer_ies,
            &[IE_QER_ID, IE_GATE_STATUS, IE_QFI],
            IE_CREATE_QER,
        )?;
        let qer_id_ie = required_singleton(&qer_ies, IE_QER_ID)?;
        if qer_id_ie.value.len() != 4 {
            return Err(PfcpError::UnsupportedSessionRule("invalid QER ID length"));
        }
        let qer_id = u32::from_be_bytes(qer_id_ie.value[..4].try_into().unwrap());
        let gate = required_singleton(&qer_ies, IE_GATE_STATUS)?;
        if gate.value.len() != 1 || gate.value[0] & 0x0f != 0 {
            return Err(PfcpError::UnsupportedSessionRule(
                "QER must have both UL and DL gates open",
            ));
        }
        let qfi = parse_qfi(&required_singleton(&qer_ies, IE_QFI)?.value)?;

        let qer_references = self
            .create_pdrs
            .iter()
            .map(|pdr| {
                let qer_ref = required_singleton(&pdr.information_elements, IE_QER_ID)?;
                if qer_ref.value.len() != 4 {
                    return Err(PfcpError::UnsupportedSessionRule(
                        "invalid PDR QER ID length",
                    ));
                }
                Ok(u32::from_be_bytes(qer_ref.value[..4].try_into().unwrap()))
            })
            .collect::<Result<Vec<_>, PfcpError>>()?;
        if qer_references.iter().any(|&reference| reference != qer_id) {
            return Err(PfcpError::UnsupportedSessionRule(
                "PDR references an absent or unsupported QER",
            ));
        }

        let fars = self
            .create_fars
            .iter()
            .map(parse_forwarding_far)
            .collect::<Result<Vec<_>, _>>()?;
        let mut access_pdr = None;
        let mut core_pdr = None;
        for pdr in &self.create_pdrs {
            require_ie_set(
                &pdr.information_elements,
                &[IE_PDR_ID, IE_PRECEDENCE, IE_PDI, IE_FAR_ID, IE_QER_ID],
                IE_CREATE_PDR,
            )?;
            let pdi = required_singleton(&pdr.information_elements, IE_PDI)?;
            let pdi_ies = parse_information_elements(&pdi.value)
                .map_err(|_| PfcpError::InvalidGroupedInformationElement(IE_PDI))?;
            let source = required_singleton(&pdi_ies, IE_SOURCE_INTERFACE)?;
            if source.value.len() != 1 || source.value[0] & 0xf0 != 0 {
                return Err(PfcpError::UnsupportedSessionRule(
                    "invalid Source Interface encoding",
                ));
            }
            let far_ref = required_singleton(&pdr.information_elements, IE_FAR_ID)?;
            if far_ref.value.len() != 4 {
                return Err(PfcpError::InvalidFarId);
            }
            let far_id = u32::from_be_bytes(far_ref.value[..4].try_into().unwrap());
            match source.value[0] & 0x0f {
                0 => {
                    require_ie_set(
                        &pdi_ies,
                        &[IE_SOURCE_INTERFACE, IE_LOCAL_F_TEID, IE_QFI],
                        IE_PDI,
                    )?;
                    let local_f_teid = required_singleton(&pdi_ies, IE_LOCAL_F_TEID)?;
                    if local_f_teid.value != [0x05] {
                        return Err(PfcpError::UnsupportedSessionRule(
                            "Access PDR must request UPF IPv4 F-TEID allocation",
                        ));
                    }
                    if parse_qfi(&required_singleton(&pdi_ies, IE_QFI)?.value)? != qfi {
                        return Err(PfcpError::UnsupportedSessionRule(
                            "Access PDR QFI must match the configured QER QFI",
                        ));
                    }
                    access_pdr = Some((pdr.pdr_id, far_id));
                }
                1 => {
                    require_ie_set(&pdi_ies, &[IE_SOURCE_INTERFACE, IE_UE_IP_ADDRESS], IE_PDI)?;
                    let ue_address = required_singleton(&pdi_ies, IE_UE_IP_ADDRESS)?;
                    let ue_ipv4 = parse_ue_ipv4_destination(&ue_address.value)?;
                    core_pdr = Some((pdr.pdr_id, far_id, ue_ipv4));
                }
                _ => {
                    return Err(PfcpError::UnsupportedSessionRule(
                        "only Access and Core source interfaces are supported",
                    ));
                }
            }
        }
        let (access_pdr_id, access_far_id) =
            access_pdr.ok_or(PfcpError::UnsupportedSessionRule("Access PDR is absent"))?;
        let (core_pdr_id, core_far_id, ue_ipv4) =
            core_pdr.ok_or(PfcpError::UnsupportedSessionRule("Core PDR is absent"))?;
        let access_far = fars.iter().find(|far| far.far_id == access_far_id).ok_or(
            PfcpError::UnsupportedSessionRule("Access PDR references an absent FAR"),
        )?;
        let core_far = fars.iter().find(|far| far.far_id == core_far_id).ok_or(
            PfcpError::UnsupportedSessionRule("Core PDR references an absent FAR"),
        )?;
        if access_far.destination_interface != 1 || access_far.outer_header.is_some() {
            return Err(PfcpError::UnsupportedSessionRule(
                "Access PDR FAR must forward to Core without outer-header creation",
            ));
        }
        if core_far.destination_interface != 0 {
            return Err(PfcpError::UnsupportedSessionRule(
                "Core PDR FAR must forward to Access",
            ));
        }
        if access_far.outer_header.is_some() || core_far.outer_header.is_none() {
            return Err(PfcpError::UnsupportedSessionRule(
                "only the Core PDR FAR may create the downlink GTP-U header",
            ));
        }
        let (gnb_n3_ipv4, gnb_downlink_teid) =
            core_far
                .outer_header
                .ok_or(PfcpError::UnsupportedSessionRule(
                    "Core PDR FAR must request GTP-U/UDP/IPv4 outer-header creation",
                ))?;
        Ok(PfcpIpv4SessionPlan {
            cp_f_seid: self.cp_f_seid.clone(),
            access_pdr_id,
            access_far_id,
            core_pdr_id,
            core_far_id,
            qer_id,
            ue_ipv4,
            gnb_n3_ipv4,
            gnb_downlink_teid,
            qfi,
        })
    }

    /// Build the success response for the compiled IPv4 profile, including
    /// the UP F-SEID and the Local F-TEID allocated for the Access PDR.
    pub fn success_response_ipv4(
        &self,
        plan: &PfcpIpv4SessionPlan,
        upf_node_id: &PfcpNodeId,
        up_seid: u64,
        up_n4_ipv4: [u8; 4],
        up_n3_ipv4: [u8; 4],
        local_teid: u32,
    ) -> Result<PfcpMessage, PfcpError> {
        if up_seid == 0 || local_teid == 0 {
            return Err(PfcpError::UnsupportedSessionRule(
                "UP F-SEID and Local F-TEID values must be nonzero",
            ));
        }
        let created_pdr = encode_information_elements(&[
            PfcpIe::new(IE_PDR_ID, plan.access_pdr_id.to_be_bytes()),
            PfcpIe::new(
                IE_LOCAL_F_TEID,
                [
                    vec![0x01],
                    local_teid.to_be_bytes().to_vec(),
                    up_n3_ipv4.to_vec(),
                ]
                .concat(),
            ),
        ])?;
        let mut up_f_seid = Vec::with_capacity(13);
        up_f_seid.push(0x02); // V4 present.
        up_f_seid.extend_from_slice(&up_seid.to_be_bytes());
        up_f_seid.extend_from_slice(&up_n4_ipv4);
        Ok(PfcpMessage {
            message_type: PFCP_SESSION_ESTABLISHMENT_RESPONSE,
            seid: Some(plan.cp_f_seid.seid),
            sequence_number: self.sequence_number,
            information_elements: vec![
                PfcpIe::new(IE_NODE_ID, encode_node_id(upf_node_id)?),
                PfcpIe::new(IE_CAUSE, [1]),
                PfcpIe::new(IE_F_SEID, up_f_seid),
                PfcpIe::new(IE_CREATED_PDR, created_pdr),
            ],
        })
    }
}

fn encode_node_id(node_id: &PfcpNodeId) -> Result<Vec<u8>, PfcpError> {
    let mut value = Vec::new();
    match node_id {
        PfcpNodeId::Ipv4(address) => {
            value.push(0);
            value.extend_from_slice(address);
        }
        PfcpNodeId::Ipv6(address) => {
            value.push(1);
            value.extend_from_slice(address);
        }
        PfcpNodeId::Fqdn(name) if valid_fqdn_wire(name) => {
            value.push(2);
            value.extend_from_slice(name);
        }
        PfcpNodeId::Fqdn(_) => return Err(PfcpError::InvalidNodeId),
    }
    Ok(value)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct ParsedFar {
    far_id: u32,
    destination_interface: u8,
    outer_header: Option<([u8; 4], u32)>,
}

fn parse_forwarding_far(far: &PfcpCreateFar) -> Result<ParsedFar, PfcpError> {
    require_ie_set(
        &far.information_elements,
        &[IE_FAR_ID, IE_APPLY_ACTION, IE_FORWARDING_PARAMETERS],
        IE_CREATE_FAR,
    )?;
    let apply_action = required_singleton(&far.information_elements, IE_APPLY_ACTION)?;
    if apply_action.value != [0x02] {
        return Err(PfcpError::UnsupportedSessionRule(
            "FAR must request forwarding only",
        ));
    }
    let parameters = required_singleton(&far.information_elements, IE_FORWARDING_PARAMETERS)?;
    let parameters = parse_information_elements(&parameters.value)
        .map_err(|_| PfcpError::InvalidGroupedInformationElement(IE_FORWARDING_PARAMETERS))?;
    let destination = required_singleton(&parameters, IE_DESTINATION_INTERFACE)?;
    if destination.value.len() != 1 || destination.value[0] & 0xf0 != 0 {
        return Err(PfcpError::UnsupportedSessionRule(
            "invalid Destination Interface encoding",
        ));
    }
    let destination_interface = destination.value[0] & 0x0f;
    let outer_header_ie = optional_singleton(&parameters, IE_OUTER_HEADER_CREATION)?;
    match destination_interface {
        0 => require_ie_set(
            &parameters,
            &[IE_DESTINATION_INTERFACE, IE_OUTER_HEADER_CREATION],
            IE_FORWARDING_PARAMETERS,
        )?,
        1 => require_ie_set(
            &parameters,
            &[IE_DESTINATION_INTERFACE],
            IE_FORWARDING_PARAMETERS,
        )?,
        _ => {
            return Err(PfcpError::UnsupportedSessionRule(
                "only Access and Core FAR destinations are supported",
            ));
        }
    }
    let outer_header = outer_header_ie
        .map(|ie| parse_gtpu_ipv4_outer_header(&ie.value))
        .transpose()?;
    Ok(ParsedFar {
        far_id: far.far_id,
        destination_interface,
        outer_header,
    })
}

fn parse_gtpu_ipv4_outer_header(value: &[u8]) -> Result<([u8; 4], u32), PfcpError> {
    // TS 29.244 Table 8.2.56-1: bit 1 requests GTP-U/UDP/IPv4.
    if value.len() != 10 || value[..2] != [0, 1] {
        return Err(PfcpError::UnsupportedSessionRule(
            "only GTP-U/UDP/IPv4 outer-header creation is supported",
        ));
    }
    let teid = u32::from_be_bytes(value[2..6].try_into().unwrap());
    if teid == 0 {
        return Err(PfcpError::UnsupportedSessionRule(
            "downlink peer TEID must be nonzero",
        ));
    }
    Ok((value[6..10].try_into().unwrap(), teid))
}

fn parse_ue_ipv4_destination(value: &[u8]) -> Result<[u8; 4], PfcpError> {
    // UE IP Address: V4=1, S/D=1 (destination), all other flags clear.
    if value.len() != 5 || value[0] != 0x06 {
        return Err(PfcpError::UnsupportedSessionRule(
            "Core PDR must match an IPv4 destination UE address",
        ));
    }
    Ok(value[1..5].try_into().unwrap())
}

fn parse_qfi(value: &[u8]) -> Result<u8, PfcpError> {
    if value.len() != 1 || value[0] & 0xc0 != 0 {
        return Err(PfcpError::UnsupportedSessionRule("invalid QFI encoding"));
    }
    let qfi = value[0] & 0x3f;
    if qfi == 0 {
        return Err(PfcpError::UnsupportedSessionRule("QFI zero is reserved"));
    }
    Ok(qfi)
}

fn required_singleton(ies: &[PfcpIe], ie_type: u16) -> Result<PfcpIe, PfcpError> {
    let mut found = ies.iter().filter(|ie| ie.ie_type == ie_type);
    let ie = found
        .next()
        .cloned()
        .ok_or(PfcpError::MissingInformationElement(ie_type))?;
    if found.next().is_some() {
        return Err(PfcpError::DuplicateInformationElement(ie_type));
    }
    Ok(ie)
}

fn optional_singleton(ies: &[PfcpIe], ie_type: u16) -> Result<Option<PfcpIe>, PfcpError> {
    let mut found = ies.iter().filter(|ie| ie.ie_type == ie_type);
    let first = found.next().cloned();
    if found.next().is_some() {
        return Err(PfcpError::DuplicateInformationElement(ie_type));
    }
    Ok(first)
}

fn require_ie_set(ies: &[PfcpIe], expected: &[u16], group: u16) -> Result<(), PfcpError> {
    if ies.len() != expected.len() || ies.iter().any(|ie| !expected.contains(&ie.ie_type)) {
        return Err(PfcpError::InvalidGroupedInformationElement(group));
    }
    for ie_type in expected {
        required_singleton(ies, *ie_type)?;
    }
    Ok(())
}

fn parse_node_id(value: &[u8]) -> Result<PfcpNodeId, PfcpError> {
    let (&type_octet, address) = value.split_first().ok_or(PfcpError::InvalidNodeId)?;
    if type_octet & 0xf0 != 0 {
        return Err(PfcpError::InvalidNodeId);
    }
    match type_octet & 0x0f {
        0 if address.len() == 4 => Ok(PfcpNodeId::Ipv4(address.try_into().unwrap())),
        1 if address.len() == 16 => Ok(PfcpNodeId::Ipv6(address.try_into().unwrap())),
        2 if valid_fqdn_wire(address) => Ok(PfcpNodeId::Fqdn(address.to_vec())),
        _ => Err(PfcpError::InvalidNodeId),
    }
}

fn valid_fqdn_wire(mut bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    while !bytes.is_empty() {
        let length = usize::from(bytes[0]);
        if length == 0 || length > 63 || bytes.len() < length + 1 {
            return false;
        }
        bytes = &bytes[length + 1..];
    }
    true
}

fn parse_f_seid(value: &[u8]) -> Result<PfcpFSeid, PfcpError> {
    if value.len() < 9 || value[0] & 0xfc != 0 {
        return Err(PfcpError::InvalidFSeid);
    }
    let has_v4 = value[0] & 0x02 != 0;
    let has_v6 = value[0] & 0x01 != 0;
    if !has_v4 && !has_v6 {
        return Err(PfcpError::InvalidFSeid);
    }
    let expected_len = 9 + usize::from(has_v4) * 4 + usize::from(has_v6) * 16;
    if value.len() != expected_len {
        return Err(PfcpError::InvalidFSeid);
    }
    let seid = u64::from_be_bytes(value[1..9].try_into().unwrap());
    let mut cursor = 9;
    let ipv4 = if has_v4 {
        let address = value[cursor..cursor + 4].try_into().unwrap();
        cursor += 4;
        Some(address)
    } else {
        None
    };
    let ipv6 = if has_v6 {
        Some(value[cursor..cursor + 16].try_into().unwrap())
    } else {
        None
    };
    Ok(PfcpFSeid { seid, ipv4, ipv6 })
}

fn validate_pdi(value: &[u8]) -> Result<(), PfcpError> {
    let children = parse_information_elements(value)
        .map_err(|_| PfcpError::InvalidGroupedInformationElement(IE_PDI))?;
    let source_interface = required_singleton(&children, 20)?;
    if source_interface.value.len() != 1 {
        return Err(PfcpError::InvalidGroupedInformationElement(IE_PDI));
    }
    Ok(())
}

/// Parse a sequence of PFCP IEs. Grouped IE values may be passed recursively
/// to this function; unknown IE types remain opaque to preserve forward
/// compatibility at the framing layer.
pub fn parse_information_elements(mut bytes: &[u8]) -> Result<Vec<PfcpIe>, PfcpError> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < IE_HEADER_LEN {
            return Err(PfcpError::TruncatedInformationElementHeader);
        }
        let ie_type = u16::from_be_bytes([bytes[0], bytes[1]]);
        let declared = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        let remaining = bytes.len() - IE_HEADER_LEN;
        if declared > remaining {
            return Err(PfcpError::TruncatedInformationElement {
                ie_type,
                declared,
                remaining,
            });
        }
        result.push(PfcpIe {
            ie_type,
            value: bytes[IE_HEADER_LEN..IE_HEADER_LEN + declared].to_vec(),
        });
        bytes = &bytes[IE_HEADER_LEN + declared..];
    }
    Ok(result)
}

pub fn encode_information_elements(ies: &[PfcpIe]) -> Result<Vec<u8>, PfcpError> {
    let mut encoded = Vec::new();
    for ie in ies {
        let length =
            u16::try_from(ie.value.len()).map_err(|_| PfcpError::InformationElementTooLong {
                ie_type: ie.ie_type,
                length: ie.value.len(),
            })?;
        encoded.extend_from_slice(&ie.ie_type.to_be_bytes());
        encoded.extend_from_slice(&length.to_be_bytes());
        encoded.extend_from_slice(&ie.value);
    }
    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_message_matches_pfcp_v1_heartbeat_header_bytes() {
        let message = PfcpMessage {
            message_type: 1,
            seid: None,
            sequence_number: 0x01_02_03,
            information_elements: vec![],
        };
        let expected = [0x20, 0x01, 0x00, 0x04, 0x01, 0x02, 0x03, 0x00];
        assert_eq!(message.encode().unwrap(), expected);
        assert_eq!(PfcpMessage::parse(&expected).unwrap(), message);
    }

    #[test]
    fn session_message_round_trips_seid_sequence_and_grouped_ie_bytes() {
        let message = PfcpMessage {
            message_type: PFCP_SESSION_ESTABLISHMENT_REQUEST,
            seid: Some(0),
            sequence_number: 0x12_34_56,
            information_elements: vec![
                PfcpIe::new(57, vec![0x01, 0x02, 0x03, 0x04]),
                PfcpIe::new(1, vec![0, 2, 0, 19, 0, 1, 1]),
            ],
        };
        let wire = message.encode().unwrap();
        assert_eq!(
            &wire[..16],
            &[0x21, 50, 0, 31, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 0x56, 0]
        );
        assert_eq!(PfcpMessage::parse(&wire).unwrap(), message);
    }

    #[test]
    fn malformed_lengths_and_header_flags_are_rejected() {
        assert_eq!(
            PfcpMessage::parse(&[0x20, 1, 0, 5, 0, 0, 0, 0]),
            Err(PfcpError::LengthMismatch {
                declared: 5,
                actual: 4
            })
        );
        assert_eq!(
            PfcpMessage::parse(&[0x22, 1, 0, 4, 0, 0, 0, 0]),
            Err(PfcpError::UnsupportedHeaderFlags(2))
        );
        assert_eq!(
            parse_information_elements(&[0, 1, 0, 2, 0]),
            Err(PfcpError::TruncatedInformationElement {
                ie_type: 1,
                declared: 2,
                remaining: 1
            })
        );
    }

    #[test]
    fn information_element_encoder_rejects_lengths_over_u16() {
        let ie = PfcpIe::new(19, vec![0; usize::from(u16::MAX) + 1]);
        assert!(matches!(
            encode_information_elements(&[ie]),
            Err(PfcpError::InformationElementTooLong { ie_type: 19, .. })
        ));
    }

    fn valid_session_establishment_request() -> PfcpMessage {
        let node_id = PfcpIe::new(IE_NODE_ID, [0, 192, 0, 2, 10]);
        let cp_f_seid = PfcpIe::new(IE_F_SEID, [0x02, 0, 0, 0, 0, 0, 0, 0, 7, 192, 0, 2, 11]);
        let pdi = encode_information_elements(&[PfcpIe::new(20, [0])]).unwrap();
        let pdr = encode_information_elements(&[
            PfcpIe::new(IE_PDR_ID, [0, 1]),
            PfcpIe::new(29, [0, 0, 0, 1]),
            PfcpIe::new(IE_PDI, pdi),
            PfcpIe::new(IE_FAR_ID, [0, 0, 0, 9]),
        ])
        .unwrap();
        let far = encode_information_elements(&[
            PfcpIe::new(IE_FAR_ID, [0, 0, 0, 9]),
            PfcpIe::new(IE_APPLY_ACTION, [2]),
        ])
        .unwrap();
        PfcpMessage {
            message_type: PFCP_SESSION_ESTABLISHMENT_REQUEST,
            seid: Some(0),
            sequence_number: 0x123456,
            information_elements: vec![
                node_id,
                cp_f_seid,
                PfcpIe::new(IE_CREATE_PDR, pdr),
                PfcpIe::new(IE_CREATE_FAR, far),
                PfcpIe::new(22, b"internet".to_vec()),
            ],
        }
    }

    fn valid_ipv4_session_establishment_request() -> PfcpMessage {
        let mut message = valid_session_establishment_request();
        let pdi_access = encode_information_elements(&[
            PfcpIe::new(IE_SOURCE_INTERFACE, [0]),
            PfcpIe::new(IE_LOCAL_F_TEID, [0x05]),
            PfcpIe::new(IE_QFI, [5]),
        ])
        .unwrap();
        let pdi_core = encode_information_elements(&[
            PfcpIe::new(IE_SOURCE_INTERFACE, [1]),
            PfcpIe::new(IE_UE_IP_ADDRESS, [0x06, 10, 0, 0, 7]),
        ])
        .unwrap();
        let access_pdr = encode_information_elements(&[
            PfcpIe::new(IE_PDR_ID, [0, 1]),
            PfcpIe::new(IE_PRECEDENCE, [0, 0, 0, 1]),
            PfcpIe::new(IE_PDI, pdi_access),
            PfcpIe::new(IE_FAR_ID, [0, 0, 0, 9]),
            PfcpIe::new(IE_QER_ID, [0, 0, 0, 7]),
        ])
        .unwrap();
        let core_pdr = encode_information_elements(&[
            PfcpIe::new(IE_PDR_ID, [0, 2]),
            PfcpIe::new(IE_PRECEDENCE, [0, 0, 0, 2]),
            PfcpIe::new(IE_PDI, pdi_core),
            PfcpIe::new(IE_FAR_ID, [0, 0, 0, 10]),
            PfcpIe::new(IE_QER_ID, [0, 0, 0, 7]),
        ])
        .unwrap();
        let core_forwarding =
            encode_information_elements(&[PfcpIe::new(IE_DESTINATION_INTERFACE, [1])]).unwrap();
        let access_forwarding = encode_information_elements(&[
            PfcpIe::new(IE_DESTINATION_INTERFACE, [0]),
            PfcpIe::new(IE_OUTER_HEADER_CREATION, [0, 1, 0, 0, 0, 22, 192, 0, 2, 22]),
        ])
        .unwrap();
        let access_far = encode_information_elements(&[
            PfcpIe::new(IE_FAR_ID, [0, 0, 0, 9]),
            PfcpIe::new(IE_APPLY_ACTION, [2]),
            PfcpIe::new(IE_FORWARDING_PARAMETERS, core_forwarding),
        ])
        .unwrap();
        let core_far = encode_information_elements(&[
            PfcpIe::new(IE_FAR_ID, [0, 0, 0, 10]),
            PfcpIe::new(IE_APPLY_ACTION, [2]),
            PfcpIe::new(IE_FORWARDING_PARAMETERS, access_forwarding),
        ])
        .unwrap();
        let qer = encode_information_elements(&[
            PfcpIe::new(IE_QER_ID, [0, 0, 0, 7]),
            PfcpIe::new(IE_GATE_STATUS, [0]),
            PfcpIe::new(IE_QFI, [5]),
        ])
        .unwrap();
        message
            .information_elements
            .retain(|ie| ![IE_CREATE_PDR, IE_CREATE_FAR].contains(&ie.ie_type) && ie.ie_type != 22);
        message.information_elements.extend([
            PfcpIe::new(IE_CREATE_PDR, access_pdr),
            PfcpIe::new(IE_CREATE_PDR, core_pdr),
            PfcpIe::new(IE_CREATE_FAR, access_far),
            PfcpIe::new(IE_CREATE_FAR, core_far),
            PfcpIe::new(IE_CREATE_QER, qer),
        ]);
        message
    }

    #[test]
    fn session_establishment_parser_validates_mandatory_n4_structure() {
        let request =
            PfcpSessionEstablishmentRequest::parse(&valid_session_establishment_request()).unwrap();
        assert_eq!(request.sequence_number, 0x123456);
        assert_eq!(request.node_id, PfcpNodeId::Ipv4([192, 0, 2, 10]));
        assert_eq!(request.cp_f_seid.seid, 7);
        assert_eq!(request.cp_f_seid.ipv4, Some([192, 0, 2, 11]));
        assert_eq!(request.create_pdrs.len(), 1);
        assert_eq!(request.create_pdrs[0].pdr_id, 1);
        assert_eq!(request.create_fars.len(), 1);
        assert_eq!(request.create_fars[0].far_id, 9);
        assert_eq!(request.other_information_elements[0].ie_type, 22);
    }

    #[test]
    fn session_establishment_parser_rejects_missing_or_malformed_rules() {
        let mut missing_far = valid_session_establishment_request();
        missing_far
            .information_elements
            .retain(|ie| ie.ie_type != IE_CREATE_FAR);
        assert_eq!(
            PfcpSessionEstablishmentRequest::parse(&missing_far),
            Err(PfcpError::MissingInformationElement(IE_CREATE_FAR))
        );

        let mut malformed_pdr = valid_session_establishment_request();
        malformed_pdr
            .information_elements
            .iter_mut()
            .find(|ie| ie.ie_type == IE_CREATE_PDR)
            .unwrap()
            .value = vec![0, 1, 0];
        assert!(matches!(
            PfcpSessionEstablishmentRequest::parse(&malformed_pdr),
            Err(PfcpError::InvalidGroupedInformationElement(IE_CREATE_PDR))
        ));

        let mut wrong_header = valid_session_establishment_request();
        wrong_header.seid = Some(8);
        assert_eq!(
            PfcpSessionEstablishmentRequest::parse(&wrong_header),
            Err(PfcpError::WrongSessionEstablishmentSeid(Some(8)))
        );
    }

    #[test]
    fn ipv4_default_qos_compiler_resolves_bidirectional_pdr_far_qer_rules() {
        let parsed =
            PfcpSessionEstablishmentRequest::parse(&valid_ipv4_session_establishment_request())
                .unwrap();
        let plan = parsed.compile_ipv4_single_qos_flow().unwrap();
        assert_eq!(plan.cp_f_seid.seid, 7);
        assert_eq!(plan.access_pdr_id, 1);
        assert_eq!(plan.access_far_id, 9);
        assert_eq!(plan.core_pdr_id, 2);
        assert_eq!(plan.core_far_id, 10);
        assert_eq!(plan.qer_id, 7);
        assert_eq!(plan.ue_ipv4, [10, 0, 0, 7]);
        assert_eq!(plan.gnb_n3_ipv4, [192, 0, 2, 22]);
        assert_eq!(plan.gnb_downlink_teid, 22);
        assert_eq!(plan.qfi, 5);
    }

    #[test]
    fn ipv4_default_qos_compiler_rejects_unhandled_qer_and_far_actions() {
        let parsed =
            PfcpSessionEstablishmentRequest::parse(&valid_ipv4_session_establishment_request())
                .unwrap();
        let mut closed_gate = parsed.clone();
        let qer = closed_gate
            .other_information_elements
            .iter_mut()
            .find(|ie| ie.ie_type == IE_CREATE_QER)
            .unwrap();
        let mut qer_ies = parse_information_elements(&qer.value).unwrap();
        qer_ies
            .iter_mut()
            .find(|ie| ie.ie_type == IE_GATE_STATUS)
            .unwrap()
            .value = vec![1];
        qer.value = encode_information_elements(&qer_ies).unwrap();
        assert!(matches!(
            closed_gate.compile_ipv4_single_qos_flow(),
            Err(PfcpError::UnsupportedSessionRule(_))
        ));

        let mut wrong_far = parsed;
        let far = wrong_far
            .create_fars
            .iter_mut()
            .find(|far| far.far_id == 9)
            .unwrap();
        far.information_elements
            .iter_mut()
            .find(|ie| ie.ie_type == IE_APPLY_ACTION)
            .unwrap()
            .value = vec![0];
        assert!(matches!(
            wrong_far.compile_ipv4_single_qos_flow(),
            Err(PfcpError::UnsupportedSessionRule(_))
        ));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
