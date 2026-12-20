//! N2 (NG-C) link between a gNB and an AMF over one SCTP association.
//!
//! Composes the RFC 9260 handshake (`sctp`), DATA/SACK transfer
//! (`sctp_data`), and NGAP framing per TS 38.412 §7: PPID 60, stream 0 for
//! non-UE-associated signalling (NG Setup), nonzero streams for
//! UE-associated signalling. The gNB performs NG Setup (TS 38.413 §8.7.1)
//! before any UE-associated message is allowed.
//!
//! Packets are exchanged as encoded bytes so every hop is a wire round trip;
//! the IP layer and timers are the caller's. Tags, TSNs, and the cookie
//! secret are explicit inputs that the runtime must draw from a CSPRNG.

use core::net::SocketAddr;

use crate::ngap_setup::{
    decode_ng_setup_request, decode_ng_setup_response, encode_ng_setup_request,
    encode_ng_setup_response, NgSetupError, NgSetupRequest, NgSetupResponse,
};
use crate::ngap::aper::V;
use crate::ngap::msg::ng_setup_failure;
use crate::ngap::pdu::{encode as encode_pdu, peek};
use crate::ngap::schema::Kind;
use crate::sctp::{
    SctpAssociation, SctpAssociationState, SctpCodecError, SctpCookieAuthority, SctpInitChunk,
    SctpPacket, SCTP_PPID_NGAP,
};
use crate::sctp_data::{SctpDataEndpoint, SctpDataError, SctpDelivered};

pub const NGAP_SCTP_PORT: u16 = 38412;
const RECEIVER_WINDOW: u32 = 65_535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum NgLinkError {
    Sctp(SctpCodecError),
    Data(SctpDataError),
    Ngap(NgSetupError),
    NotEstablished,
    NgSetupNotComplete,
    UnexpectedMessage,
    InvalidStream(u16),
}

impl From<SctpCodecError> for NgLinkError {
    fn from(e: SctpCodecError) -> Self {
        NgLinkError::Sctp(e)
    }
}
impl From<SctpDataError> for NgLinkError {
    fn from(e: SctpDataError) -> Self {
        NgLinkError::Data(e)
    }
}
impl From<NgSetupError> for NgLinkError {
    fn from(e: NgSetupError) -> Self {
        NgLinkError::Ngap(e)
    }
}

fn to_wire(p: &SctpPacket) -> Result<Vec<u8>, NgLinkError> {
    Ok(p.encode()?)
}

fn from_wire(b: &[u8]) -> Result<SctpPacket, NgLinkError> {
    Ok(SctpPacket::parse(b)?)
}

/// gNB side of N2.
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct GnbN2 {
    assoc: SctpAssociation,
    data: Option<SctpDataEndpoint>,
    setup: Option<NgSetupResponse>,
    ue_messages: Vec<SctpDelivered>,
    /// NGSetupFailure PDU received from the AMF (TS 38.413 section 8.7.1.3).
    setup_failure: Option<Vec<u8>>,
    /// Non-UE-associated PDUs other than NG Setup (stream 0): NG Reset,
    /// Overload, AMF/RAN Configuration Update, Error Indication.
    non_ue_messages: Vec<SctpDelivered>,
}

impl GnbN2 {
    pub fn new(local_port: u16, init: SctpInitChunk) -> Result<Self, NgLinkError> {
        Ok(Self { assoc: SctpAssociation::active_open(local_port, NGAP_SCTP_PORT, init)?, data: None, setup: None, ue_messages: Vec::new(), setup_failure: None, non_ue_messages: Vec::new() })
    }

    pub fn connect(&mut self) -> Result<Vec<u8>, NgLinkError> {
        to_wire(&self.assoc.initiate()?)
    }

    /// Feed a packet from the AMF; returns packets to send back.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, NgLinkError> {
        let packet = from_wire(bytes)?;
        if self.data.is_none() {
            let reply = self.assoc.receive_handshake_packet(&packet)?;
            if self.assoc.state() == SctpAssociationState::Established {
                let (out_streams, in_streams) =
                    self.assoc.negotiated_streams().ok_or(NgLinkError::NotEstablished)?;
                self.data = Some(SctpDataEndpoint::new(
                    packet.destination_port,
                    packet.source_port,
                    self.assoc.local_tag(),
                    self.assoc.peer_tag().ok_or(NgLinkError::NotEstablished)?,
                    self.assoc.local_initial_tsn(),
                    self.assoc.peer_initial_tsn().ok_or(NgLinkError::NotEstablished)?,
                    out_streams,
                    in_streams,
                    RECEIVER_WINDOW,
                ));
            }
            return reply.map(|p| to_wire(&p)).into_iter().collect();
        }
        let data = self.data.as_mut().unwrap();
        let delivered = data.receive(&packet)?;
        let mut out = Vec::new();
        for m in delivered {
            if m.payload_protocol_id != SCTP_PPID_NGAP {
                return Err(NgLinkError::UnexpectedMessage);
            }
            if m.stream_id == 0 {
                match peek(&m.data) {
                    Some((Kind::Successful, crate::ngap::ids::PROC_NG_SETUP)) => {
                        self.setup = Some(decode_ng_setup_response(&m.data)?)
                    }
                    Some((Kind::Unsuccessful, crate::ngap::ids::PROC_NG_SETUP)) => self.setup_failure = Some(m.data.clone()),
                    Some(_) => self.non_ue_messages.push(m),
                    None => return Err(NgLinkError::UnexpectedMessage),
                }
            } else if self.setup.is_some() {
                self.ue_messages.push(m);
            } else {
                return Err(NgLinkError::NgSetupNotComplete);
            }
        }
        if data.sack_due() {
            out.push(to_wire(&data.build_sack()?)?);
        }
        Ok(out)
    }

    pub fn is_established(&self) -> bool {
        self.data.is_some()
    }

    pub fn ng_setup_response(&self) -> Option<&NgSetupResponse> {
        self.setup.as_ref()
    }

    /// The NGSetupFailure PDU, when the AMF refused NG Setup.
    pub fn ng_setup_failure(&self) -> Option<&[u8]> {
        self.setup_failure.as_deref()
    }

    /// Non-UE-associated NGAP PDUs received since the last call.
    pub fn take_non_ue_messages(&mut self) -> Vec<SctpDelivered> {
        core::mem::take(&mut self.non_ue_messages)
    }

    /// Send a non-UE-associated NGAP PDU (NG Reset, RAN Configuration Update,
    /// ...) on stream 0 after NG Setup completed.
    pub fn send_non_ue_associated(&mut self, pdu: &[u8]) -> Result<Vec<u8>, NgLinkError> {
        if self.setup.is_none() {
            return Err(NgLinkError::NgSetupNotComplete);
        }
        let data = self.data.as_mut().ok_or(NgLinkError::NotEstablished)?;
        to_wire(&data.send(0, SCTP_PPID_NGAP, pdu)?)
    }

    pub fn send_ng_setup(&mut self, request: &NgSetupRequest) -> Result<Vec<u8>, NgLinkError> {
        let pdu = encode_ng_setup_request(request)?;
        let data = self.data.as_mut().ok_or(NgLinkError::NotEstablished)?;
        to_wire(&data.send(0, SCTP_PPID_NGAP, &pdu)?)
    }

    /// Send a UE-associated NGAP PDU (e.g. InitialUEMessage) on `stream`.
    pub fn send_ue_associated(&mut self, stream: u16, pdu: &[u8]) -> Result<Vec<u8>, NgLinkError> {
        if self.setup.is_none() {
            return Err(NgLinkError::NgSetupNotComplete);
        }
        if stream == 0 {
            return Err(NgLinkError::InvalidStream(0));
        }
        let data = self.data.as_mut().ok_or(NgLinkError::NotEstablished)?;
        to_wire(&data.send(stream, SCTP_PPID_NGAP, pdu)?)
    }

    pub fn retransmit(&self) -> Option<Result<Vec<u8>, NgLinkError>> {
        self.data.as_ref()?.retransmit().map(|p| to_wire(&p))
    }

    pub fn outstanding(&self) -> usize {
        self.data.as_ref().map_or(0, SctpDataEndpoint::outstanding)
    }

    /// UE-associated NGAP PDUs received from the AMF since the last call.
    pub fn take_ue_messages(&mut self) -> Vec<SctpDelivered> {
        core::mem::take(&mut self.ue_messages)
    }
}

/// AMF side of N2: answers NG Setup and surfaces UE-associated NGAP PDUs.
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct AmfN2 {
    authority: SctpCookieAuthority,
    server_init: SctpInitChunk,
    server_address: SocketAddr,
    response: NgSetupResponse,
    data: Option<SctpDataEndpoint>,
    gnb: Option<NgSetupRequest>,
    ue_messages: Vec<SctpDelivered>,
    /// When set, NG Setup is answered with this NGSetupFailure PDU.
    refuse: Option<Vec<u8>>,
    non_ue_messages: Vec<SctpDelivered>,
}

impl AmfN2 {
    pub fn new(
        secret: [u8; 32],
        server_init: SctpInitChunk,
        server_address: SocketAddr,
        response: NgSetupResponse,
    ) -> Result<Self, NgLinkError> {
        Ok(Self {
            authority: SctpCookieAuthority::new(secret, 60)?,
            server_init,
            server_address,
            response,
            data: None,
            gnb: None,
            ue_messages: Vec::new(),
            refuse: None,
            non_ue_messages: Vec::new(),
        })
    }

    pub fn receive(&mut self, bytes: &[u8], from: SocketAddr, now_seconds: u64) -> Result<Vec<Vec<u8>>, NgLinkError> {
        let packet = from_wire(bytes)?;
        if self.data.is_none() {
            if packet.verification_tag == 0 {
                let ack = self.authority.receive_init(&packet, from, self.server_address, now_seconds, &self.server_init)?;
                return Ok(vec![to_wire(&ack)?]);
            }
            let (ack, peer) = self.authority.receive_cookie_echo(&packet, from, self.server_address, now_seconds)?;
            self.data = Some(SctpDataEndpoint::new(
                self.server_address.port(),
                from.port(),
                peer.server_initiate_tag,
                peer.client_initiate_tag,
                peer.server_initial_tsn,
                peer.client_initial_tsn,
                peer.outbound_streams,
                peer.inbound_streams,
                RECEIVER_WINDOW,
            ));
            return Ok(vec![to_wire(&ack)?]);
        }
        let data = self.data.as_mut().unwrap();
        let mut out = Vec::new();
        for m in data.receive(&packet)? {
            if m.payload_protocol_id != SCTP_PPID_NGAP {
                return Err(NgLinkError::UnexpectedMessage);
            }
            if m.stream_id == 0 {
                match peek(&m.data) {
                    Some((Kind::Initiating, crate::ngap::ids::PROC_NG_SETUP)) => {
                        let request = decode_ng_setup_request(&m.data)?;
                        let pdu = match &self.refuse {
                            Some(failure) => failure.clone(),
                            None => {
                                self.gnb = Some(request);
                                encode_ng_setup_response(&self.response)?
                            }
                        };
                        out.push(to_wire(&data.send(0, SCTP_PPID_NGAP, &pdu)?)?);
                    }
                    Some(_) if self.gnb.is_some() => self.non_ue_messages.push(m),
                    Some(_) => return Err(NgLinkError::NgSetupNotComplete),
                    None => return Err(NgLinkError::UnexpectedMessage),
                }
            } else if self.gnb.is_some() {
                self.ue_messages.push(m);
            } else {
                return Err(NgLinkError::NgSetupNotComplete);
            }
        }
        if data.sack_due() {
            out.insert(0, to_wire(&data.build_sack()?)?);
        }
        Ok(out)
    }

    /// Refuse NG Setup with NGSetupFailure (cause, optional TimeToWait index).
    pub fn refuse_setup(&mut self, cause: V, time_to_wait: Option<u16>) -> Result<(), NgLinkError> {
        let pdu = encode_pdu(&ng_setup_failure(cause, time_to_wait, None)).map_err(|_| NgLinkError::UnexpectedMessage)?;
        self.refuse = Some(pdu);
        Ok(())
    }

    /// Non-UE-associated NGAP PDUs received since the last call.
    pub fn take_non_ue_messages(&mut self) -> Vec<SctpDelivered> {
        core::mem::take(&mut self.non_ue_messages)
    }

    /// Send a non-UE-associated NGAP PDU (NG Reset, Overload Start, AMF
    /// Configuration Update, ...) on stream 0 after NG Setup.
    pub fn send_non_ue_associated(&mut self, pdu: &[u8]) -> Result<Vec<u8>, NgLinkError> {
        if self.gnb.is_none() {
            return Err(NgLinkError::NgSetupNotComplete);
        }
        let data = self.data.as_mut().ok_or(NgLinkError::NotEstablished)?;
        to_wire(&data.send(0, SCTP_PPID_NGAP, pdu)?)
    }

    pub fn connected_gnb(&self) -> Option<&NgSetupRequest> {
        self.gnb.as_ref()
    }

    pub fn take_ue_messages(&mut self) -> Vec<SctpDelivered> {
        core::mem::take(&mut self.ue_messages)
    }

    /// Send a UE-associated NGAP PDU (e.g. DownlinkNASTransport) on `stream`.
    pub fn send_ue_associated(&mut self, stream: u16, pdu: &[u8]) -> Result<Vec<u8>, NgLinkError> {
        if self.gnb.is_none() {
            return Err(NgLinkError::NgSetupNotComplete);
        }
        if stream == 0 {
            return Err(NgLinkError::InvalidStream(0));
        }
        let data = self.data.as_mut().ok_or(NgLinkError::NotEstablished)?;
        to_wire(&data.send(stream, SCTP_PPID_NGAP, pdu)?)
    }

    pub fn outstanding(&self) -> usize {
        self.data.as_ref().map_or(0, SctpDataEndpoint::outstanding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ngap::{encode_initial_ue_message, encode_plmn, NgapInitialUeMessage, RrcEstablishmentCause};
    use crate::ngap_setup::{BroadcastPlmn, Guami, PagingDrx, Snssai, SupportedTa};

    fn init(tag: u32, tsn: u32) -> SctpInitChunk {
        SctpInitChunk {
            initiate_tag: tag,
            advertised_receiver_window: RECEIVER_WINDOW,
            outbound_streams: 2,
            inbound_streams: 2,
            initial_tsn: tsn,
            parameters: vec![],
        }
    }

    fn setup_pair() -> (GnbN2, AmfN2, SocketAddr) {
        let plmn = encode_plmn([0, 0, 1], &[0, 1]).unwrap();
        let response = NgSetupResponse {
            amf_name: "sw-amf".into(),
            served_guamis: vec![Guami { plmn, amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 }],
            relative_amf_capacity: 255,
            plmn_support: vec![BroadcastPlmn { plmn, slices: vec![Snssai { sst: 1, sd: None }] }],
        };
        let gnb_addr: SocketAddr = "[fd00::2]:40000".parse().unwrap();
        let amf_addr: SocketAddr = "[fd00::1]:38412".parse().unwrap();
        let gnb = GnbN2::new(40000, init(0x1111_2222, 7_000)).unwrap();
        let amf = AmfN2::new([7; 32], init(0x3333_4444, 9_000), amf_addr, response).unwrap();
        (gnb, amf, gnb_addr)
    }

    fn request() -> NgSetupRequest {
        let plmn = encode_plmn([0, 0, 1], &[0, 1]).unwrap();
        NgSetupRequest {
            plmn,
            gnb_id: 1,
            gnb_id_bits: 22,
            ran_node_name: Some("iron5g-gnb".into()),
            supported_tas: vec![SupportedTa {
                tac: [0, 0, 1],
                plmns: vec![BroadcastPlmn { plmn, slices: vec![Snssai { sst: 1, sd: None }] }],
            }],
            default_paging_drx: PagingDrx::V128,
        }
    }

    /// Deliver every packet from `a` to the other side until both are quiet.
    fn pump(gnb: &mut GnbN2, amf: &mut AmfN2, from: SocketAddr, mut to_amf: Vec<Vec<u8>>, drop_first_data: &mut bool) {
        let mut to_gnb = Vec::new();
        for _ in 0..16 {
            for p in to_amf.drain(..) {
                if *drop_first_data && SctpPacket::parse(&p).unwrap().chunks[0].chunk_type == 0 {
                    *drop_first_data = false;
                    continue;
                }
                to_gnb.extend(amf.receive(&p, from, 100).unwrap());
            }
            for p in to_gnb.drain(..) {
                to_amf.extend(gnb.receive(&p).unwrap());
            }
            if to_amf.is_empty() && to_gnb.is_empty() {
                break;
            }
        }
    }

    #[test]
    fn ng_setup_and_initial_ue_message_over_sctp() {
        let (mut gnb, mut amf, from) = setup_pair();
        let mut drop = false;
        let init = gnb.connect().unwrap();
        pump(&mut gnb, &mut amf, from, vec![init], &mut drop);
        assert!(gnb.is_established());

        // UE-associated signalling is refused before NG Setup.
        assert_eq!(gnb.send_ue_associated(1, &[0]), Err(NgLinkError::NgSetupNotComplete));

        let req = gnb.send_ng_setup(&request()).unwrap();
        pump(&mut gnb, &mut amf, from, vec![req], &mut drop);
        assert_eq!(amf.connected_gnb(), Some(&request()));
        assert_eq!(gnb.ng_setup_response().unwrap().amf_name, "sw-amf");
        assert_eq!(gnb.outstanding(), 0);
        assert_eq!(amf.outstanding(), 0);

        let ue = encode_initial_ue_message(&NgapInitialUeMessage {
            ran_ue_ngap_id: 1,
            nas_pdu: vec![0x7e, 0x00, 0x41],
            mcc: [0, 0, 1],
            mnc: vec![0, 1],
            nr_cell_identity: 1,
            tracking_area_code: 1,
            rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
        })
        .unwrap();
        let p = gnb.send_ue_associated(1, &ue).unwrap();
        pump(&mut gnb, &mut amf, from, vec![p], &mut drop);
        let msgs = amf.take_ue_messages();
        assert_eq!(msgs.len(), 1);
        assert_eq!((msgs[0].stream_id, msgs[0].data.clone()), (1, ue));
        assert_eq!(gnb.outstanding(), 0);
    }

    #[test]
    fn ng_setup_survives_lost_data_via_retransmission() {
        let (mut gnb, mut amf, from) = setup_pair();
        let mut drop = false;
        let init = gnb.connect().unwrap();
        pump(&mut gnb, &mut amf, from, vec![init], &mut drop);
        drop = true;
        let req = gnb.send_ng_setup(&request()).unwrap();
        pump(&mut gnb, &mut amf, from, vec![req], &mut drop);
        assert!(gnb.ng_setup_response().is_none());
        assert_eq!(gnb.outstanding(), 1);
        // T3-rtx expiry.
        let retx = gnb.retransmit().unwrap().unwrap();
        pump(&mut gnb, &mut amf, from, vec![retx], &mut drop);
        assert!(gnb.ng_setup_response().is_some());
        assert_eq!(gnb.outstanding(), 0);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
