//! Session-bound UPF packet classification for N3 and N6.
//!
//! The packet and tunnel rules in this module implement the user-plane
//! forwarding boundary in TS 29.244 and TS 29.281. It does not open N6
//! interfaces, perform host routing/NAT, or implement PFCP; a control-plane
//! owner must install/remove sessions and a datapath must transmit the
//! returned packets.

use crate::gtpu::{GtpUError, GtpUPdu, PduSessionContainer, PduSessionDirection};
use crate::gtpu::GTP_U_UDP_PORT;
#[cfg(feature = "std")]
use crate::gtpu_udp::{GtpUUdpError, GtpUUdpSocket};
use crate::pfcp::{PfcpError, PfcpFSeid, PfcpMessage, PfcpNodeId, PfcpSessionEstablishmentRequest};
use crate::maps::HashMap;
use core::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UpfSession {
    /// Local UPF SEID used as an internal session correlation handle.
    pub session_id: u64,
    pub ue_address: IpAddr,
    /// Local UPF TEID used by the gNB for uplink G-PDUs.
    pub uplink_teid: u32,
    /// Peer gNB TEID used by the UPF for downlink G-PDUs.
    pub downlink_teid: u32,
    pub gnb_n3_peer: SocketAddr,
    pub qfi: u8,
    /// IPv6 PDU session: the UE owns the whole /64 of `ue_address`
    /// (TS 23.501 §5.8.2.2), so any interface identifier is accepted.
    pub ipv6_prefix_64: bool,
}

/// Key used to index a session by UE address: the /64 prefix for IPv6
/// prefix sessions, the exact address otherwise.
fn ue_key(address: IpAddr, prefix_64: bool) -> IpAddr {
    match address {
        IpAddr::V6(v6) if prefix_64 => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::V6(o.into())
        }
        other => other,
    }
}

fn source_matches(session: &UpfSession, source: IpAddr) -> bool {
    ue_key(source, session.ipv6_prefix_64) == ue_key(session.ue_address, session.ipv6_prefix_64)
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N6Packet {
    pub session_id: u64,
    pub packet: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N3Packet {
    pub peer: SocketAddr,
    pub pdu: GtpUPdu,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum UpfError {
    InvalidSessionId(u64),
    DuplicateSessionId(u64),
    InvalidTeid,
    InvalidQfi(u8),
    DuplicateTeid(u32),
    DuplicateUeAddress(IpAddr),
    UnknownUplinkTeid(u32),
    UnknownDownlinkAddress(IpAddr),
    WrongGnbPeer {
        expected: SocketAddr,
        actual: SocketAddr,
    },
    MissingPduSessionContainer,
    WrongPduSessionDirection(PduSessionDirection),
    WrongQfi {
        expected: u8,
        actual: u8,
    },
    WrongUeAddress {
        expected: IpAddr,
        actual: IpAddr,
    },
    InvalidIpPacket,
    GtpU(GtpUError),
}

#[derive(Debug)]
pub enum PfcpUpfControlError {
    Pfcp(PfcpError),
    Upf(UpfError),
    #[cfg(feature = "std")]
    GtpUUdp(GtpUUdpError),
    DuplicateCpFSeid(PfcpFSeid),
    IdentifierSpaceExhausted,
    InvalidN3SocketEndpoint(SocketAddr),
}

impl From<PfcpError> for PfcpUpfControlError {
    fn from(error: PfcpError) -> Self {
        Self::Pfcp(error)
    }
}

impl From<UpfError> for PfcpUpfControlError {
    fn from(error: UpfError) -> Self {
        Self::Upf(error)
    }
}

#[cfg(feature = "std")]
impl From<GtpUUdpError> for PfcpUpfControlError {
    fn from(error: GtpUUdpError) -> Self {
        Self::GtpUUdp(error)
    }
}

#[derive(Debug)]
pub enum UpfTransportError {
    Upf(UpfError),
    #[cfg(feature = "std")]
    GtpUUdp(GtpUUdpError),
}

impl From<UpfError> for UpfTransportError {
    fn from(error: UpfError) -> Self {
        Self::Upf(error)
    }
}

#[cfg(feature = "std")]
impl From<GtpUUdpError> for UpfTransportError {
    fn from(error: GtpUUdpError) -> Self {
        Self::GtpUUdp(error)
    }
}

impl From<GtpUError> for UpfError {
    fn from(error: GtpUError) -> Self {
        Self::GtpU(error)
    }
}

/// A single-process UPF session table. Session installation is explicit so
/// no TEID or UE address is fabricated by the packet path.
#[derive(Debug, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Upf {
    sessions_by_ul_teid: HashMap<u32, UpfSession>,
    sessions_by_dl_teid: HashMap<u32, u32>,
    sessions_by_ue: HashMap<IpAddr, u32>,
    pfcp_sessions_by_cp_f_seid: HashMap<PfcpFSeid, (u64, u32)>,
    pfcp_sessions_by_up_seid: HashMap<u64, PfcpFSeid>,
    next_local_seid: u64,
    next_local_teid: u32,
}

impl Upf {
    pub fn install_session(&mut self, session: UpfSession) -> Result<(), UpfError> {
        if session.session_id == 0 {
            return Err(UpfError::InvalidSessionId(session.session_id));
        }
        if self
            .sessions_by_ul_teid
            .values()
            .any(|existing| existing.session_id == session.session_id)
        {
            return Err(UpfError::DuplicateSessionId(session.session_id));
        }
        if session.uplink_teid == 0 || session.downlink_teid == 0 {
            return Err(UpfError::InvalidTeid);
        }
        if session.qfi == 0 || session.qfi > 63 {
            return Err(UpfError::InvalidQfi(session.qfi));
        }
        if self.sessions_by_ul_teid.contains_key(&session.uplink_teid) {
            return Err(UpfError::DuplicateTeid(session.uplink_teid));
        }
        if self
            .sessions_by_dl_teid
            .contains_key(&session.downlink_teid)
        {
            return Err(UpfError::DuplicateTeid(session.downlink_teid));
        }
        if self.sessions_by_ue.contains_key(&ue_key(session.ue_address, session.ipv6_prefix_64)) {
            return Err(UpfError::DuplicateUeAddress(session.ue_address));
        }
        self.sessions_by_dl_teid
            .insert(session.downlink_teid, session.uplink_teid);
        self.sessions_by_ue
            .insert(ue_key(session.ue_address, session.ipv6_prefix_64), session.uplink_teid);
        self.sessions_by_ul_teid
            .insert(session.uplink_teid, session);
        Ok(())
    }

    /// Apply a validated N4 establishment request as one UPF state change and
    /// return the corresponding PFCP success response. This profile accepts
    /// only one IPv4 UE, one QFI, and one Access/Core PDR+FAR pair. The response
    /// is built before state mutation; index/TEID conflicts therefore leave
    /// the session table unchanged.
    #[cfg(feature = "std")]
    pub fn process_pfcp_session_establishment(
        &mut self,
        message: &PfcpMessage,
        upf_node_id: &PfcpNodeId,
        up_n4_ipv4: [u8; 4],
        up_n3_ipv4: [u8; 4],
        n3_socket: &GtpUUdpSocket,
    ) -> Result<PfcpMessage, PfcpUpfControlError> {
        self.process_pfcp_at(message, upf_node_id, up_n4_ipv4, up_n3_ipv4, n3_socket.local_addr()?)
    }

    /// Apply the PFCP request using the local endpoint supplied by the N3 transport.
    pub fn process_pfcp_at(
        &mut self,
        message: &PfcpMessage,
        upf_node_id: &PfcpNodeId,
        up_n4_ipv4: [u8; 4],
        up_n3_ipv4: [u8; 4],
        local_n3_socket: SocketAddr,
    ) -> Result<PfcpMessage, PfcpUpfControlError> {
        let request = PfcpSessionEstablishmentRequest::parse(message)?;
        let plan = request.compile_ipv4_single_qos_flow()?;
        let configured_n3_ip = IpAddr::V4(core::net::Ipv4Addr::from(up_n3_ipv4));
        if local_n3_socket.port() != GTP_U_UDP_PORT || local_n3_socket.ip() != configured_n3_ip {
            return Err(PfcpUpfControlError::InvalidN3SocketEndpoint(
                local_n3_socket,
            ));
        }
        if self
            .pfcp_sessions_by_cp_f_seid
            .contains_key(&plan.cp_f_seid)
        {
            return Err(PfcpUpfControlError::DuplicateCpFSeid(
                plan.cp_f_seid.clone(),
            ));
        }

        let (up_seid, next_local_seid) = self.allocate_local_seid()?;
        let (local_teid, next_local_teid) = self.allocate_local_teid()?;
        let response = request.success_response_ipv4(
            &plan,
            upf_node_id,
            up_seid,
            up_n4_ipv4,
            up_n3_ipv4,
            local_teid,
        )?;
        let session = UpfSession {
            ipv6_prefix_64: false,
            session_id: up_seid,
            ue_address: IpAddr::V4(core::net::Ipv4Addr::from(plan.ue_ipv4)),
            uplink_teid: local_teid,
            downlink_teid: plan.gnb_downlink_teid,
            gnb_n3_peer: SocketAddr::new(
                IpAddr::V4(core::net::Ipv4Addr::from(plan.gnb_n3_ipv4)),
                2152,
            ),
            qfi: plan.qfi,
        };
        self.install_session(session)?;

        let cp_f_seid = plan.cp_f_seid;
        self.pfcp_sessions_by_cp_f_seid
            .insert(cp_f_seid.clone(), (up_seid, local_teid));
        self.pfcp_sessions_by_up_seid.insert(up_seid, cp_f_seid);
        self.next_local_seid = next_local_seid;
        self.next_local_teid = next_local_teid;
        Ok(response)
    }

    pub fn remove_pfcp_session(&mut self, cp_f_seid: &PfcpFSeid) -> Option<UpfSession> {
        let (up_seid, uplink_teid) = self.pfcp_sessions_by_cp_f_seid.remove(cp_f_seid)?;
        self.pfcp_sessions_by_up_seid.remove(&up_seid);
        self.remove_session(uplink_teid)
    }

    fn allocate_local_seid(&self) -> Result<(u64, u64), PfcpUpfControlError> {
        let mut candidate = self.next_local_seid;
        loop {
            candidate = candidate.wrapping_add(1);
            if candidate == 0 {
                candidate = 1;
            }
            if !self.pfcp_sessions_by_up_seid.contains_key(&candidate)
                && !self
                    .sessions_by_ul_teid
                    .values()
                    .any(|session| session.session_id == candidate)
            {
                return Ok((candidate, candidate));
            }
            if candidate == self.next_local_seid {
                return Err(PfcpUpfControlError::IdentifierSpaceExhausted);
            }
        }
    }

    fn allocate_local_teid(&self) -> Result<(u32, u32), PfcpUpfControlError> {
        let mut candidate = self.next_local_teid;
        loop {
            candidate = candidate.wrapping_add(1);
            if candidate == 0 {
                candidate = 1;
            }
            if !self.sessions_by_ul_teid.contains_key(&candidate) {
                return Ok((candidate, candidate));
            }
            if candidate == self.next_local_teid {
                return Err(PfcpUpfControlError::IdentifierSpaceExhausted);
            }
        }
    }

    /// Uplink TEID of the session with `session_id` (lookup for a replacement of the same PDU session).
    pub fn uplink_teid_of(&self, session_id: u64) -> Option<u32> {
        self.sessions_by_ul_teid.iter().find(|(_, s)| s.session_id == session_id).map(|(t, _)| *t)
    }

    pub fn remove_session(&mut self, uplink_teid: u32) -> Option<UpfSession> {
        let session = self.sessions_by_ul_teid.remove(&uplink_teid)?;
        self.sessions_by_dl_teid.remove(&session.downlink_teid);
        self.sessions_by_ue.remove(&ue_key(session.ue_address, session.ipv6_prefix_64));
        if let Some(cp_f_seid) = self.pfcp_sessions_by_up_seid.remove(&session.session_id) {
            self.pfcp_sessions_by_cp_f_seid.remove(&cp_f_seid);
        }
        Some(session)
    }

    /// Validate and decapsulate one uplink G-PDU for delivery to N6.
    fn receive_n3_uplink(&self, pdu: &GtpUPdu) -> Result<N6Packet, UpfError> {
        let session = self
            .sessions_by_ul_teid
            .get(&pdu.teid)
            .ok_or(UpfError::UnknownUplinkTeid(pdu.teid))?;
        let container = pdu
            .pdu_session_container()?
            .ok_or(UpfError::MissingPduSessionContainer)?;
        if container.direction != PduSessionDirection::Uplink {
            return Err(UpfError::WrongPduSessionDirection(container.direction));
        }
        if container.qfi != session.qfi {
            return Err(UpfError::WrongQfi {
                expected: session.qfi,
                actual: container.qfi,
            });
        }
        let (source, _) = ip_packet_addresses(&pdu.payload)?;
        if !source_matches(session, source) {
            return Err(UpfError::WrongUeAddress {
                expected: session.ue_address,
                actual: source,
            });
        }
        Ok(N6Packet {
            session_id: session.session_id,
            packet: pdu.payload.clone(),
        })
    }

    /// Receive and classify one G-PDU from the configured gNB peer.
    pub fn receive_n3_from(&self, peer: SocketAddr, pdu: &GtpUPdu) -> Result<N6Packet, UpfError> {
        let session = self
            .sessions_by_ul_teid
            .get(&pdu.teid)
            .ok_or(UpfError::UnknownUplinkTeid(pdu.teid))?;
        if peer != session.gnb_n3_peer {
            return Err(UpfError::WrongGnbPeer {
                expected: session.gnb_n3_peer,
                actual: peer,
            });
        }
        self.receive_n3_uplink(pdu)
    }

    /// Receive one UDP G-PDU and return its validated inner IP packet for N6.
    #[cfg(feature = "std")]
    pub fn receive_n3_udp(
        &self,
        socket: &GtpUUdpSocket,
        buffer: &mut [u8],
    ) -> Result<N6Packet, UpfTransportError> {
        let (pdu, peer) = socket.recv_from(buffer)?;
        Ok(self.receive_n3_from(peer, &pdu)?)
    }

    /// Classify an N6 packet by destination UE address and encapsulate it for
    /// the session's gNB peer using the negotiated downlink TEID and QFI.
    pub fn send_n6_downlink(&self, packet: &[u8]) -> Result<N3Packet, UpfError> {
        let (_, destination) = ip_packet_addresses(packet)?;
        let uplink_teid = *self
            .sessions_by_ue
            .get(&destination)
            .or_else(|| self.sessions_by_ue.get(&ue_key(destination, true)))
            .ok_or(UpfError::UnknownDownlinkAddress(destination))?;
        let session = &self.sessions_by_ul_teid[&uplink_teid];
        if !source_matches(session, destination) {
            return Err(UpfError::UnknownDownlinkAddress(destination));
        }
        let container = PduSessionContainer {
            direction: PduSessionDirection::Downlink,
            qfi: session.qfi,
            rqi: false,
        };
        Ok(N3Packet {
            peer: session.gnb_n3_peer,
            pdu: GtpUPdu {
                teid: session.downlink_teid,
                sequence_number: None,
                npdu_number: None,
                extension_headers: vec![container.to_extension_header()?],
                payload: packet.to_vec(),
            },
        })
    }

    /// Encapsulate and send one N6 packet to the session's configured N3 peer.
    #[cfg(feature = "std")]
    pub fn send_n6_downlink_udp(
        &self,
        socket: &GtpUUdpSocket,
        packet: &[u8],
    ) -> Result<(), UpfTransportError> {
        let n3 = self.send_n6_downlink(packet)?;
        socket.send_n3_to(n3.peer, &n3.pdu)?;
        Ok(())
    }

    pub fn session_count(&self) -> usize {
        self.sessions_by_ul_teid.len()
    }
}

fn ip_packet_addresses(packet: &[u8]) -> Result<(IpAddr, IpAddr), UpfError> {
    let version = packet.first().ok_or(UpfError::InvalidIpPacket)? >> 4;
    match version {
        4 if packet.len() >= 20 => {
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || header_len > packet.len() {
                return Err(UpfError::InvalidIpPacket);
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len != packet.len() || total_len < header_len {
                return Err(UpfError::InvalidIpPacket);
            }
            Ok((
                IpAddr::from([packet[12], packet[13], packet[14], packet[15]]),
                IpAddr::from([packet[16], packet[17], packet[18], packet[19]]),
            ))
        }
        6 if packet.len() >= 40 => {
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if packet.len() != 40 + payload_len {
                return Err(UpfError::InvalidIpPacket);
            }
            let mut source = [0; 16];
            let mut destination = [0; 16];
            source.copy_from_slice(&packet[8..24]);
            destination.copy_from_slice(&packet[24..40]);
            Ok((IpAddr::from(source), IpAddr::from(destination)))
        }
        _ => Err(UpfError::InvalidIpPacket),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "std")]
    use crate::gtpu_udp::GtpUUdpSocket;
    use crate::pfcp::{PfcpIe, PfcpMessage, PFCP_SESSION_ESTABLISHMENT_REQUEST};
    use core::net::{Ipv4Addr, SocketAddrV4};
    use std::time::Duration;

    fn session() -> UpfSession {
        UpfSession {
            ipv6_prefix_64: false,
            session_id: 1,
            ue_address: IpAddr::V4(Ipv4Addr::new(10, 45, 0, 17)),
            uplink_teid: 0x1001,
            downlink_teid: 0x2002,
            gnb_n3_peer: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2152)),
            qfi: 9,
        }
    }

    fn pfcp_ipv4_session_request(cp_seid: u64, ue_ipv4: [u8; 4]) -> PfcpMessage {
        let pdi_access = crate::pfcp::encode_information_elements(&[
            PfcpIe::new(20, [0]),
            PfcpIe::new(21, [0x05]),
            PfcpIe::new(124, [5]),
        ])
        .unwrap();
        let pdi_core = crate::pfcp::encode_information_elements(&[
            PfcpIe::new(20, [1]),
            PfcpIe::new(93, [0x06, ue_ipv4[0], ue_ipv4[1], ue_ipv4[2], ue_ipv4[3]]),
        ])
        .unwrap();
        let access_pdr = crate::pfcp::encode_information_elements(&[
            PfcpIe::new(56, [0, 1]),
            PfcpIe::new(29, [0, 0, 0, 1]),
            PfcpIe::new(2, pdi_access),
            PfcpIe::new(108, [0, 0, 0, 9]),
            PfcpIe::new(109, [0, 0, 0, 7]),
        ])
        .unwrap();
        let core_pdr = crate::pfcp::encode_information_elements(&[
            PfcpIe::new(56, [0, 2]),
            PfcpIe::new(29, [0, 0, 0, 2]),
            PfcpIe::new(2, pdi_core),
            PfcpIe::new(108, [0, 0, 0, 10]),
            PfcpIe::new(109, [0, 0, 0, 7]),
        ])
        .unwrap();
        let core_forwarding =
            crate::pfcp::encode_information_elements(&[PfcpIe::new(42, [1])]).unwrap();
        let access_forwarding = crate::pfcp::encode_information_elements(&[
            PfcpIe::new(42, [0]),
            PfcpIe::new(84, [0, 1, 0, 0, 0, 22, 127, 0, 0, 1]),
        ])
        .unwrap();
        let uplink_far = crate::pfcp::encode_information_elements(&[
            PfcpIe::new(108, [0, 0, 0, 9]),
            PfcpIe::new(44, [2]),
            PfcpIe::new(4, core_forwarding),
        ])
        .unwrap();
        let downlink_far = crate::pfcp::encode_information_elements(&[
            PfcpIe::new(108, [0, 0, 0, 10]),
            PfcpIe::new(44, [2]),
            PfcpIe::new(4, access_forwarding),
        ])
        .unwrap();
        let qer = crate::pfcp::encode_information_elements(&[
            PfcpIe::new(109, [0, 0, 0, 7]),
            PfcpIe::new(25, [0]),
            PfcpIe::new(124, [5]),
        ])
        .unwrap();
        let mut seid = vec![0x02];
        seid.extend_from_slice(&cp_seid.to_be_bytes());
        seid.extend_from_slice(&[192, 0, 2, 1]);
        PfcpMessage {
            message_type: PFCP_SESSION_ESTABLISHMENT_REQUEST,
            seid: Some(0),
            sequence_number: 0x102030,
            information_elements: vec![
                PfcpIe::new(60, [0, 192, 0, 2, 1]),
                PfcpIe::new(57, seid),
                PfcpIe::new(1, access_pdr),
                PfcpIe::new(1, core_pdr),
                PfcpIe::new(3, uplink_far),
                PfcpIe::new(3, downlink_far),
                PfcpIe::new(7, qer),
            ],
        }
    }

    fn ipv4(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet
    }

    fn gtpu(teid: u32, direction: PduSessionDirection, qfi: u8, payload: Vec<u8>) -> GtpUPdu {
        GtpUPdu {
            teid,
            sequence_number: None,
            npdu_number: None,
            extension_headers: vec![PduSessionContainer {
                direction,
                qfi,
                rqi: false,
            }
            .to_extension_header()
            .unwrap()],
            payload,
        }
    }

    #[test]
    fn session_teids_drive_uplink_decap_and_downlink_encap() {
        let mut upf = Upf::default();
        upf.install_session(session()).unwrap();
        let uplink = ipv4([10, 45, 0, 17], [192, 0, 2, 1]);
        let n6 = upf
            .receive_n3_uplink(&gtpu(
                0x1001,
                PduSessionDirection::Uplink,
                9,
                uplink.clone(),
            ))
            .unwrap();
        assert_eq!(n6.session_id, 1);
        assert_eq!(n6.packet, uplink);

        let downlink = ipv4([192, 0, 2, 1], [10, 45, 0, 17]);
        let n3 = upf.send_n6_downlink(&downlink).unwrap();
        assert_eq!(n3.peer, session().gnb_n3_peer);
        assert_eq!(n3.pdu.teid, 0x2002);
        assert_eq!(n3.pdu.payload, downlink);
        assert_eq!(
            n3.pdu.pdu_session_container().unwrap(),
            Some(PduSessionContainer {
                direction: PduSessionDirection::Downlink,
                qfi: 9,
                rqi: false,
            })
        );
    }

    #[test]
    fn uplink_rejects_unknown_teid_wrong_qfi_and_wrong_ue_address() {
        let mut upf = Upf::default();
        upf.install_session(session()).unwrap();
        let payload = ipv4([10, 45, 0, 17], [192, 0, 2, 1]);
        assert_eq!(
            upf.receive_n3_uplink(&gtpu(5, PduSessionDirection::Uplink, 9, payload.clone())),
            Err(UpfError::UnknownUplinkTeid(5))
        );
        assert!(matches!(
            upf.receive_n3_uplink(&gtpu(
                0x1001,
                PduSessionDirection::Uplink,
                8,
                payload.clone()
            )),
            Err(UpfError::WrongQfi {
                expected: 9,
                actual: 8
            })
        ));
        assert!(matches!(
            upf.receive_n3_uplink(&gtpu(
                0x1001,
                PduSessionDirection::Uplink,
                9,
                ipv4([10, 45, 0, 18], [192, 0, 2, 1])
            )),
            Err(UpfError::WrongUeAddress { .. })
        ));
    }

    #[test]
    fn uplink_requires_the_configured_gnb_peer() {
        let mut upf = Upf::default();
        upf.install_session(session()).unwrap();
        let payload = ipv4([10, 45, 0, 17], [192, 0, 2, 1]);
        let pdu = gtpu(0x1001, PduSessionDirection::Uplink, 9, payload);
        let wrong_peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2153));
        assert_eq!(
            upf.receive_n3_from(wrong_peer, &pdu),
            Err(UpfError::WrongGnbPeer {
                expected: session().gnb_n3_peer,
                actual: wrong_peer,
            })
        );
        assert!(upf.receive_n3_from(session().gnb_n3_peer, &pdu).is_ok());
    }

    #[test]
    fn n3_udp_datagram_is_parsed_peer_checked_and_decapsulated() {
        let gnb =
            GtpUUdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let upf_socket =
            GtpUUdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        upf_socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();

        let mut configured = session();
        configured.gnb_n3_peer = gnb.local_addr().unwrap();
        let mut upf = Upf::default();
        upf.install_session(configured).unwrap();

        let packet = ipv4([10, 45, 0, 17], [192, 0, 2, 1]);
        gnb.send_to(
            upf_socket.local_addr().unwrap(),
            &gtpu(0x1001, PduSessionDirection::Uplink, 9, packet.clone()),
        )
        .unwrap();
        let mut scratch = [0; 1500];
        let result = upf.receive_n3_udp(&upf_socket, &mut scratch).unwrap();
        assert_eq!(result.session_id, 1);
        assert_eq!(result.packet, packet);
    }

    #[test]
    fn removing_session_removes_both_directions() {
        let mut upf = Upf::default();
        upf.install_session(session()).unwrap();
        assert_eq!(upf.remove_session(0x1001), Some(session()));
        assert_eq!(upf.session_count(), 0);
        assert!(matches!(
            upf.send_n6_downlink(&ipv4([192, 0, 2, 1], [10, 45, 0, 17])),
            Err(UpfError::UnknownDownlinkAddress(_))
        ));
    }

    #[test]
    fn pfcp_establishment_installs_atomically_and_returns_assigned_fteid() {
        let n3_socket = GtpUUdpSocket::bind_n3(IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
        let mut upf = Upf::default();
        let request = pfcp_ipv4_session_request(7, [10, 0, 0, 7]);
        let response = upf
            .process_pfcp_session_establishment(
                &request,
                &PfcpNodeId::Ipv4([192, 0, 2, 2]),
                [192, 0, 2, 2],
                [127, 0, 0, 1],
                &n3_socket,
            )
            .unwrap();
        assert_eq!(upf.session_count(), 1);
        assert_eq!(response.message_type, 51);
        assert_eq!(response.seid, Some(7));
        assert_eq!(response.sequence_number, request.sequence_number);
        let created_pdr = response
            .information_elements
            .iter()
            .find(|ie| ie.ie_type == 8)
            .unwrap();
        let created_pdr_ies = crate::pfcp::parse_information_elements(&created_pdr.value).unwrap();
        assert_eq!(
            created_pdr_ies
                .iter()
                .find(|ie| ie.ie_type == 56)
                .unwrap()
                .value,
            [0, 1]
        );
        let local_f_teid = created_pdr_ies.iter().find(|ie| ie.ie_type == 21).unwrap();
        assert_eq!(local_f_teid.value[0], 0x01);
        let local_teid = u32::from_be_bytes(local_f_teid.value[1..5].try_into().unwrap());
        assert_ne!(local_teid, 0);
        assert_eq!(&local_f_teid.value[5..9], &[127, 0, 0, 1]);
        assert_eq!(
            PfcpMessage::parse(&response.encode().unwrap()).unwrap(),
            response
        );

        let n3 = upf
            .send_n6_downlink(&ipv4([198, 51, 100, 1], [10, 0, 0, 7]))
            .unwrap();
        assert_eq!(n3.pdu.teid, 22);
        assert_eq!(
            n3.peer,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2152)
        );
        assert_eq!(n3.pdu.pdu_session_container().unwrap().unwrap().qfi, 5);

        let conflict = upf.process_pfcp_session_establishment(
            &pfcp_ipv4_session_request(8, [10, 0, 0, 7]),
            &PfcpNodeId::Ipv4([192, 0, 2, 2]),
            [192, 0, 2, 2],
            [127, 0, 0, 1],
            &n3_socket,
        );
        assert!(matches!(conflict, Err(PfcpUpfControlError::Upf(_))));
        assert_eq!(upf.session_count(), 1);
        assert_eq!(
            upf.send_n6_downlink(&ipv4([198, 51, 100, 1], [10, 0, 0, 7]))
                .unwrap()
                .pdu
                .teid,
            22
        );
        assert!(upf.remove_session(local_teid).is_some());
        assert_eq!(upf.session_count(), 0);
        upf.process_pfcp_session_establishment(
            &request,
            &PfcpNodeId::Ipv4([192, 0, 2, 2]),
            [192, 0, 2, 2],
            [127, 0, 0, 1],
            &n3_socket,
        )
        .unwrap();
        assert_eq!(upf.session_count(), 1);
    }

    #[test]
    fn teid_namespaces_are_directional() {
        let mut upf = Upf::default();
        upf.install_session(session()).unwrap();
        let mut second = session();
        second.session_id = 2;
        second.ue_address = IpAddr::V4(Ipv4Addr::new(10, 45, 0, 18));
        second.uplink_teid = 0x3003;
        second.downlink_teid = 0x1001;
        upf.install_session(second).unwrap();
        assert_eq!(upf.session_count(), 2);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
