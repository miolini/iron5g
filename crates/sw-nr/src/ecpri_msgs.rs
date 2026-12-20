//! eCPRI Specification V2.0 (2019-05-10) message types 0-7 (clause 3.2.4):
//! IQ data, bit sequence, real-time control data, generic data transfer,
//! remote memory access, one-way delay measurement, remote reset and event
//! indication. Types 8-11 (IWF) and vendor-specific types are carried opaquely
//! as [`EcpriMessage::Other`]. The common header and concatenation are in
//! [`crate::ecpri`]; this module owns the per-type payload formats.
//!
//! One-way delay (clause 3.2.4.6): `tD = (t2 - tCV2) - (t1 + tCV1)` with
//! timestamps in the IEEE 1588-2008 5.3.3 format (48-bit seconds, 32-bit
//! nanoseconds) and compensation values in nanoseconds * 2^16.

use crate::ecpri::{encode_pdu, EncodeError as PduEncodeError, Message, ParseError as PduParseError};

pub const TYPE_IQ_DATA: u8 = 0;
pub const TYPE_BIT_SEQUENCE: u8 = 1;
pub const TYPE_REAL_TIME_CONTROL: u8 = 2;
pub const TYPE_GENERIC_DATA: u8 = 3;
pub const TYPE_REMOTE_MEMORY_ACCESS: u8 = 4;
pub const TYPE_ONE_WAY_DELAY: u8 = 5;
pub const TYPE_REMOTE_RESET: u8 = 6;
pub const TYPE_EVENT_INDICATION: u8 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RwOp {
    Read,
    Write,
    WriteNoResp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReqResp {
    Request,
    Response,
    Failure,
}

/// One-way delay measurement `Action Type` (Table 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelayAction {
    Request,
    RequestWithFollowUp,
    Response,
    RemoteRequest,
    RemoteRequestWithFollowUp,
    FollowUp,
}

impl DelayAction {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Request,
            1 => Self::RequestWithFollowUp,
            2 => Self::Response,
            3 => Self::RemoteRequest,
            4 => Self::RemoteRequestWithFollowUp,
            5 => Self::FollowUp,
            _ => return None,
        })
    }
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Request => 0,
            Self::RequestWithFollowUp => 1,
            Self::Response => 2,
            Self::RemoteRequest => 3,
            Self::RemoteRequestWithFollowUp => 4,
            Self::FollowUp => 5,
        }
    }
}

/// IEEE 1588-2008 5.3.3 `Timestamp`: 48-bit seconds + 32-bit nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PtpTimestamp {
    pub seconds: u64,
    pub nanoseconds: u32,
}

impl PtpTimestamp {
    pub fn to_bytes(self) -> [u8; 10] {
        let mut b = [0u8; 10];
        b[..6].copy_from_slice(&self.seconds.to_be_bytes()[2..]);
        b[6..].copy_from_slice(&self.nanoseconds.to_be_bytes());
        b
    }
    pub fn from_bytes(b: &[u8]) -> Self {
        let mut s = [0u8; 8];
        s[2..].copy_from_slice(&b[..6]);
        Self { seconds: u64::from_be_bytes(s), nanoseconds: u32::from_be_bytes([b[6], b[7], b[8], b[9]]) }
    }
    pub fn as_ns(self) -> i128 {
        i128::from(self.seconds) * 1_000_000_000 + i128::from(self.nanoseconds)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultNotif {
    pub element_id: u16,
    /// 0 raise, 1 cease (Table 12); notifications use 0.
    pub raise_cease: u8,
    /// 12-bit fault / notification number (Table 13).
    pub number: u16,
    pub additional_info: [u8; 4],
}

/// Event Type (Table 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventType {
    FaultIndication,
    FaultIndicationAck,
    NotificationIndication,
    SyncRequest,
    SyncAck,
    SyncEndIndication,
}

impl EventType {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::FaultIndication,
            1 => Self::FaultIndicationAck,
            2 => Self::NotificationIndication,
            3 => Self::SyncRequest,
            4 => Self::SyncAck,
            5 => Self::SyncEndIndication,
            _ => return None,
        })
    }
    pub fn to_u8(self) -> u8 {
        match self {
            Self::FaultIndication => 0,
            Self::FaultIndicationAck => 1,
            Self::NotificationIndication => 2,
            Self::SyncRequest => 3,
            Self::SyncAck => 4,
            Self::SyncEndIndication => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcpriMessage {
    IqData { pc_id: u16, seq_id: u16, data: Vec<u8> },
    BitSequence { pc_id: u16, seq_id: u16, data: Vec<u8> },
    RealTimeControl { rtc_id: u16, seq_id: u16, data: Vec<u8> },
    GenericData { pc_id: u32, seq_id: u32, data: Vec<u8> },
    RemoteMemoryAccess {
        id: u8,
        rw: RwOp,
        req_resp: ReqResp,
        element_id: u16,
        /// 48-bit address.
        address: u64,
        /// The `Length` field (requested/actual byte count); a read request carries no data.
        length: u16,
        data: Vec<u8>,
    },
    OneWayDelay {
        measurement_id: u8,
        action: DelayAction,
        timestamp: PtpTimestamp,
        /// Compensation value in ns * 2^16 (IEEE 1588 correctionField format).
        compensation: i64,
        dummy: Vec<u8>,
    },
    RemoteReset { reset_id: u16, response: bool, vendor: Vec<u8> },
    EventIndication { event_id: u8, event_type: EventType, sequence: u8, items: Vec<FaultNotif> },
    /// Message types 8..=255 (IWF, reserved, vendor specific) with their raw payload.
    Other { message_type: u8, payload: Vec<u8> },
}

#[derive(Debug, PartialEq, Eq)]
pub enum MsgError {
    Truncated,
    BadField(&'static str),
    Pdu(PduParseError),
    Encode(PduEncodeError),
    TooLong,
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

impl EcpriMessage {
    pub fn message_type(&self) -> u8 {
        match self {
            Self::IqData { .. } => TYPE_IQ_DATA,
            Self::BitSequence { .. } => TYPE_BIT_SEQUENCE,
            Self::RealTimeControl { .. } => TYPE_REAL_TIME_CONTROL,
            Self::GenericData { .. } => TYPE_GENERIC_DATA,
            Self::RemoteMemoryAccess { .. } => TYPE_REMOTE_MEMORY_ACCESS,
            Self::OneWayDelay { .. } => TYPE_ONE_WAY_DELAY,
            Self::RemoteReset { .. } => TYPE_REMOTE_RESET,
            Self::EventIndication { .. } => TYPE_EVENT_INDICATION,
            Self::Other { message_type, .. } => *message_type,
        }
    }

    /// The eCPRI payload (without the 4-byte common header).
    pub fn encode_payload(&self) -> Result<Vec<u8>, MsgError> {
        let mut p = Vec::new();
        match self {
            Self::IqData { pc_id, seq_id, data } | Self::BitSequence { pc_id, seq_id, data } => {
                p.extend_from_slice(&pc_id.to_be_bytes());
                p.extend_from_slice(&seq_id.to_be_bytes());
                p.extend_from_slice(data);
            }
            Self::RealTimeControl { rtc_id, seq_id, data } => {
                p.extend_from_slice(&rtc_id.to_be_bytes());
                p.extend_from_slice(&seq_id.to_be_bytes());
                p.extend_from_slice(data);
            }
            Self::GenericData { pc_id, seq_id, data } => {
                p.extend_from_slice(&pc_id.to_be_bytes());
                p.extend_from_slice(&seq_id.to_be_bytes());
                p.extend_from_slice(data);
            }
            Self::RemoteMemoryAccess { id, rw, req_resp, element_id, address, length, data } => {
                if *address >> 48 != 0 {
                    return Err(MsgError::BadField("address is 48 bits"));
                }
                p.push(*id);
                let rw = match rw {
                    RwOp::Read => 0u8,
                    RwOp::Write => 1,
                    RwOp::WriteNoResp => 2,
                };
                let rr = match req_resp {
                    ReqResp::Request => 0u8,
                    ReqResp::Response => 1,
                    ReqResp::Failure => 2,
                };
                p.push((rw << 4) | rr);
                p.extend_from_slice(&element_id.to_be_bytes());
                p.extend_from_slice(&address.to_be_bytes()[2..]);
                p.extend_from_slice(&length.to_be_bytes());
                p.extend_from_slice(data);
            }
            Self::OneWayDelay { measurement_id, action, timestamp, compensation, dummy } => {
                if timestamp.seconds >> 48 != 0 {
                    return Err(MsgError::BadField("seconds is 48 bits"));
                }
                p.push(*measurement_id);
                p.push(action.to_u8());
                p.extend_from_slice(&timestamp.to_bytes());
                p.extend_from_slice(&compensation.to_be_bytes());
                p.extend_from_slice(dummy);
            }
            Self::RemoteReset { reset_id, response, vendor } => {
                p.extend_from_slice(&reset_id.to_be_bytes());
                p.push(if *response { 2 } else { 1 });
                p.extend_from_slice(vendor);
            }
            Self::EventIndication { event_id, event_type, sequence, items } => {
                if items.len() > 255 || items.iter().any(|i| i.number > 0x0fff || i.raise_cease > 0x0f) {
                    return Err(MsgError::BadField("event item"));
                }
                p.push(*event_id);
                p.push(event_type.to_u8());
                p.push(*sequence);
                p.push(items.len() as u8);
                for i in items {
                    p.extend_from_slice(&i.element_id.to_be_bytes());
                    p.push((i.raise_cease << 4) | (i.number >> 8) as u8);
                    p.push(i.number as u8);
                    p.extend_from_slice(&i.additional_info);
                }
            }
            Self::Other { payload, .. } => p.extend_from_slice(payload),
        }
        if p.len() > usize::from(u16::MAX) {
            return Err(MsgError::TooLong);
        }
        Ok(p)
    }

    /// Interpret one common-header-framed message.
    pub fn decode(m: &Message<'_>) -> Result<Self, MsgError> {
        let p = m.payload;
        let need = |n: usize| if p.len() < n { Err(MsgError::Truncated) } else { Ok(()) };
        Ok(match m.message_type {
            TYPE_IQ_DATA => {
                need(4)?;
                Self::IqData { pc_id: be16(p), seq_id: be16(&p[2..]), data: p[4..].to_vec() }
            }
            TYPE_BIT_SEQUENCE => {
                need(4)?;
                Self::BitSequence { pc_id: be16(p), seq_id: be16(&p[2..]), data: p[4..].to_vec() }
            }
            TYPE_REAL_TIME_CONTROL => {
                need(4)?;
                Self::RealTimeControl { rtc_id: be16(p), seq_id: be16(&p[2..]), data: p[4..].to_vec() }
            }
            TYPE_GENERIC_DATA => {
                need(8)?;
                Self::GenericData { pc_id: be32(p), seq_id: be32(&p[4..]), data: p[8..].to_vec() }
            }
            TYPE_REMOTE_MEMORY_ACCESS => {
                need(12)?;
                let rw = match p[1] >> 4 {
                    0 => RwOp::Read,
                    1 => RwOp::Write,
                    2 => RwOp::WriteNoResp,
                    _ => return Err(MsgError::BadField("read/write")),
                };
                let req_resp = match p[1] & 0x0f {
                    0 => ReqResp::Request,
                    1 => ReqResp::Response,
                    2 => ReqResp::Failure,
                    _ => return Err(MsgError::BadField("req/resp")),
                };
                let mut a = [0u8; 8];
                a[2..].copy_from_slice(&p[4..10]);
                Self::RemoteMemoryAccess {
                    id: p[0],
                    rw,
                    req_resp,
                    element_id: be16(&p[2..]),
                    address: u64::from_be_bytes(a),
                    length: be16(&p[10..]),
                    data: p[12..].to_vec(),
                }
            }
            TYPE_ONE_WAY_DELAY => {
                need(20)?;
                let action = DelayAction::from_u8(p[1]).ok_or(MsgError::BadField("action type"))?;
                let mut c = [0u8; 8];
                c.copy_from_slice(&p[12..20]);
                Self::OneWayDelay {
                    measurement_id: p[0],
                    action,
                    timestamp: PtpTimestamp::from_bytes(&p[2..12]),
                    compensation: i64::from_be_bytes(c),
                    dummy: p[20..].to_vec(),
                }
            }
            TYPE_REMOTE_RESET => {
                need(3)?;
                let response = match p[2] {
                    1 => false,
                    2 => true,
                    _ => return Err(MsgError::BadField("reset code op")),
                };
                Self::RemoteReset { reset_id: be16(p), response, vendor: p[3..].to_vec() }
            }
            TYPE_EVENT_INDICATION => {
                need(4)?;
                let event_type = EventType::from_u8(p[1]).ok_or(MsgError::BadField("event type"))?;
                let n = usize::from(p[3]);
                need(4 + 8 * n)?;
                let mut items = Vec::with_capacity(n);
                for k in 0..n {
                    let o = 4 + 8 * k;
                    items.push(FaultNotif {
                        element_id: be16(&p[o..]),
                        raise_cease: p[o + 2] >> 4,
                        number: (u16::from(p[o + 2] & 0x0f) << 8) | u16::from(p[o + 3]),
                        additional_info: [p[o + 4], p[o + 5], p[o + 6], p[o + 7]],
                    });
                }
                Self::EventIndication { event_id: p[0], event_type, sequence: p[2], items }
            }
            t => Self::Other { message_type: t, payload: p.to_vec() },
        })
    }
}

/// Encode a transport PDU holding all `messages` (concatenated per 3.2.3).
pub fn encode_messages(messages: &[EcpriMessage]) -> Result<Vec<u8>, MsgError> {
    let payloads: Result<Vec<Vec<u8>>, MsgError> = messages.iter().map(EcpriMessage::encode_payload).collect();
    let payloads = payloads?;
    let framed: Vec<Message<'_>> =
        messages.iter().zip(&payloads).map(|(m, p)| Message { message_type: m.message_type(), payload: p }).collect();
    encode_pdu(&framed).map_err(MsgError::Encode)
}

pub fn decode_messages(pdu: &[u8]) -> Result<Vec<EcpriMessage>, MsgError> {
    let msgs = crate::ecpri::parse_pdu(pdu).map_err(MsgError::Pdu)?;
    msgs.iter().map(EcpriMessage::decode).collect()
}

/// One-way delay `tD = (t2 - tCV2) - (t1 + tCV1)` in nanoseconds (equation (1)).
/// Compensation values are in ns * 2^16 as carried on the wire.
pub fn one_way_delay_ns(t1: PtpTimestamp, tcv1: i64, t2: PtpTimestamp, tcv2: i64) -> f64 {
    let t = (t2.as_ns() - t1.as_ns()) as f64;
    t - (tcv2 as f64 + tcv1 as f64) / 65536.0
}

/// Compensation value from nanoseconds (183.5 ns -> 0x0000_0000_00B7_8000).
pub fn compensation_from_ns(ns: f64) -> i64 {
    (ns * 65536.0).round() as i64
}

/// One-way delay measurement responder (receiver side, clause 3.2.4.6.3).
/// `now` is the local time `t2` at which the request was timestamped on arrival and
/// `tcv2` the receiver's compensation value. For a 2-step request (`RequestWithFollowUp`)
/// the response is produced when the Follow_Up carrying `t1` arrives via [`Self::on_follow_up`].
#[derive(Debug, Default)]
pub struct DelayResponder {
    pending: Vec<(u8, PtpTimestamp, i64)>,
    pub last_delay_ns: Option<f64>,
}

impl DelayResponder {
    /// Handle a Request/RequestWithFollowUp. Returns the Response to send (1-step) or `None` (2-step, wait for Follow_Up).
    pub fn on_request(&mut self, msg: &EcpriMessage, t2: PtpTimestamp, tcv2: i64) -> Option<EcpriMessage> {
        let EcpriMessage::OneWayDelay { measurement_id, action, timestamp, compensation, .. } = msg else { return None };
        match action {
            DelayAction::Request => {
                self.last_delay_ns = Some(one_way_delay_ns(*timestamp, *compensation, t2, tcv2));
                Some(EcpriMessage::OneWayDelay {
                    measurement_id: *measurement_id,
                    action: DelayAction::Response,
                    timestamp: t2,
                    compensation: tcv2,
                    dummy: Vec::new(),
                })
            }
            DelayAction::RequestWithFollowUp => {
                self.pending.push((*measurement_id, t2, tcv2));
                None
            }
            _ => None,
        }
    }

    /// Handle the Follow_Up (carries t1 and tCV1) of a 2-step measurement; returns the Response.
    pub fn on_follow_up(&mut self, msg: &EcpriMessage) -> Option<EcpriMessage> {
        let EcpriMessage::OneWayDelay { measurement_id, action: DelayAction::FollowUp, timestamp, compensation, .. } = msg else {
            return None;
        };
        let idx = self.pending.iter().position(|p| p.0 == *measurement_id)?;
        let (_, t2, tcv2) = self.pending.remove(idx);
        self.last_delay_ns = Some(one_way_delay_ns(*timestamp, *compensation, t2, tcv2));
        Some(EcpriMessage::OneWayDelay {
            measurement_id: *measurement_id,
            action: DelayAction::Response,
            timestamp: t2,
            compensation: tcv2,
            dummy: Vec::new(),
        })
    }
}

/// Byte-addressed memory model answering Remote Memory Access requests (clause 3.2.4.5).
/// Elements are independent flat memories; `write_failures` lets tests force the Failure response.
#[derive(Debug, Default)]
pub struct RemoteMemory {
    pub elements: alloc::collections::BTreeMap<u16, Vec<u8>>,
}

impl RemoteMemory {
    pub fn handle(&mut self, req: &EcpriMessage) -> Option<EcpriMessage> {
        let EcpriMessage::RemoteMemoryAccess { id, rw, req_resp: ReqResp::Request, element_id, address, length, data } = req else {
            return None;
        };
        let fail = EcpriMessage::RemoteMemoryAccess {
            id: *id,
            rw: *rw,
            req_resp: ReqResp::Failure,
            element_id: *element_id,
            address: *address,
            length: 0,
            data: Vec::new(),
        };
        let Some(mem) = self.elements.get_mut(element_id) else {
            return if *rw == RwOp::WriteNoResp { None } else { Some(fail) };
        };
        let start = *address as usize;
        match rw {
            RwOp::Read => {
                let end = start.saturating_add(usize::from(*length)).min(mem.len());
                if start > mem.len() {
                    return Some(fail);
                }
                let d = mem[start..end].to_vec();
                Some(EcpriMessage::RemoteMemoryAccess {
                    id: *id,
                    rw: RwOp::Read,
                    req_resp: ReqResp::Response,
                    element_id: *element_id,
                    address: *address,
                    length: d.len() as u16,
                    data: d,
                })
            }
            RwOp::Write | RwOp::WriteNoResp => {
                let n = data.len().min(usize::from(*length));
                let ok = start.saturating_add(n) <= mem.len();
                let written = if ok { n } else { 0 };
                if ok {
                    mem[start..start + n].copy_from_slice(&data[..n]);
                }
                if *rw == RwOp::WriteNoResp {
                    return None;
                }
                if !ok {
                    return Some(fail);
                }
                Some(EcpriMessage::RemoteMemoryAccess {
                    id: *id,
                    rw: RwOp::Write,
                    req_resp: ReqResp::Response,
                    element_id: *element_id,
                    address: *address,
                    length: written as u16,
                    data: Vec::new(),
                })
            }
        }
    }
}

/// Active-fault table of an eCPRI node implementing the Event Indication procedure
/// (clause 3.2.4.8): raise/cease bookkeeping keyed by `(element, number)` and
/// the Synchronization Request replay of currently active faults.
#[derive(Debug, Default)]
pub struct FaultTable {
    pub active: alloc::collections::BTreeMap<(u16, u16), [u8; 4]>,
    sequence: u8,
    next_event_id: u8,
}

impl FaultTable {
    /// Local fault raised or ceased: returns the Fault Indication to send (sequence incremented).
    pub fn local_event(&mut self, element_id: u16, number: u16, raise: bool, info: [u8; 4]) -> EcpriMessage {
        if raise {
            self.active.insert((element_id, number), info);
        } else {
            self.active.remove(&(element_id, number));
        }
        self.sequence = self.sequence.wrapping_add(1);
        self.next_event_id = self.next_event_id.wrapping_add(1);
        EcpriMessage::EventIndication {
            event_id: self.next_event_id,
            event_type: EventType::FaultIndication,
            sequence: self.sequence,
            items: vec![FaultNotif { element_id, raise_cease: u8::from(!raise), number, additional_info: info }],
        }
    }

    /// Peer sent a Synchronization Request: reply with Ack, the active faults, then End indication.
    pub fn on_sync_request(&mut self, req: &EcpriMessage) -> Vec<EcpriMessage> {
        let EcpriMessage::EventIndication { event_id, event_type: EventType::SyncRequest, .. } = req else {
            return Vec::new();
        };
        let mut out = vec![EcpriMessage::EventIndication {
            event_id: *event_id,
            event_type: EventType::SyncAck,
            sequence: 0,
            items: Vec::new(),
        }];
        for chunk in self.active.iter().collect::<Vec<_>>().chunks(100) {
            self.sequence = self.sequence.wrapping_add(1);
            self.next_event_id = self.next_event_id.wrapping_add(1);
            out.push(EcpriMessage::EventIndication {
                event_id: self.next_event_id,
                event_type: EventType::FaultIndication,
                sequence: self.sequence,
                items: chunk
                    .iter()
                    .map(|((e, n), info)| FaultNotif { element_id: *e, raise_cease: 0, number: *n, additional_info: **info })
                    .collect(),
            });
        }
        out.push(EcpriMessage::EventIndication {
            event_id: *event_id,
            event_type: EventType::SyncEndIndication,
            sequence: 0,
            items: Vec::new(),
        });
        out
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
