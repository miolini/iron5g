//! UDP transport for GTPv1-U N3/N9 G-PDUs.
//!
//! TS 29.281 V19.2.0 §4.4.2 assigns UDP port 2152 to GTP-U user-plane
//! messages. This adapter binds that port and carries the `GtpUPdu` wire
//! codec; it does not allocate TEIDs, maintain peer/path state, or implement
//! UPF forwarding and is not yet connected to the simulated RF route.

use crate::gtpu::{GtpUError, GtpUPdu};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};

pub use crate::gtpu::GTP_U_UDP_PORT;

#[derive(Debug)]
pub enum GtpUUdpError {
    Io(io::Error),
    Codec(GtpUError),
    WrongN3DestinationPort(u16),
    ShortDatagramWrite { expected: usize, actual: usize },
}

impl From<io::Error> for GtpUUdpError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<GtpUError> for GtpUUdpError {
    fn from(error: GtpUError) -> Self {
        Self::Codec(error)
    }
}

/// A UDP socket carrying GTP-U user-plane datagrams.
pub struct GtpUUdpSocket {
    socket: UdpSocket,
}

impl GtpUUdpSocket {
    /// Bind an N3/N9 GTP-U endpoint to the registered user-plane port 2152.
    pub fn bind_n3(local_ip: IpAddr) -> Result<Self, GtpUUdpError> {
        let local = SocketAddr::new(local_ip, GTP_U_UDP_PORT);
        Ok(Self {
            socket: UdpSocket::bind(local)?,
        })
    }

    /// Bind to a caller-selected local endpoint. This is useful for simulator
    /// orchestration and tests; use `bind_n3` for the registered port.
    pub fn bind(local: SocketAddr) -> Result<Self, GtpUUdpError> {
        Ok(Self {
            socket: UdpSocket::bind(local)?,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, GtpUUdpError> {
        Ok(self.socket.local_addr()?)
    }

    pub fn set_read_timeout(
        &self,
        timeout: Option<std::time::Duration>,
    ) -> Result<(), GtpUUdpError> {
        self.socket.set_read_timeout(timeout)?;
        Ok(())
    }

    /// Encode and send one G-PDU to the peer's registered GTP-U port.
    pub fn send_n3_to(&self, peer: SocketAddr, pdu: &GtpUPdu) -> Result<(), GtpUUdpError> {
        if peer.port() != GTP_U_UDP_PORT {
            return Err(GtpUUdpError::WrongN3DestinationPort(peer.port()));
        }
        self.send_to(peer, pdu)
    }

    /// Encode and send one G-PDU to a caller-selected UDP endpoint.
    /// `send_n3_to` enforces the registered port for an N3/N9 peer.
    pub fn send_to(&self, peer: SocketAddr, pdu: &GtpUPdu) -> Result<(), GtpUUdpError> {
        let datagram = pdu.encode()?;
        let sent = self.socket.send_to(&datagram, peer)?;
        if sent != datagram.len() {
            return Err(GtpUUdpError::ShortDatagramWrite {
                expected: datagram.len(),
                actual: sent,
            });
        }
        Ok(())
    }

    /// Receive one datagram, parse it as a complete G-PDU, and return the peer
    /// address. The caller supplies scratch space large enough for its UDP MTU.
    pub fn recv_from(&self, buffer: &mut [u8]) -> Result<(GtpUPdu, SocketAddr), GtpUUdpError> {
        let (received, peer) = self.socket.recv_from(buffer)?;
        let pdu = GtpUPdu::parse(&buffer[..received])?;
        Ok((pdu, peer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::time::Duration;

    #[test]
    fn g_pdu_round_trips_over_a_local_udp_datagram() {
        let receiver =
            GtpUUdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let sender =
            GtpUUdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let expected = GtpUPdu {
            teid: 0x1020_3040,
            sequence_number: None,
            npdu_number: None,
            extension_headers: vec![],
            payload: vec![0x45, 0x00, 0x00, 0x14],
        };
        let peer = receiver.local_addr().unwrap();
        sender.send_to(peer, &expected).unwrap();
        let mut scratch = [0u8; 1500];
        let (actual, source) = receiver.recv_from(&mut scratch).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(source, sender.local_addr().unwrap());
    }

    #[test]
    fn n3_send_rejects_a_non_registered_udp_destination_port() {
        let sender =
            GtpUUdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).unwrap();
        let pdu = GtpUPdu {
            teid: 1,
            sequence_number: None,
            npdu_number: None,
            extension_headers: vec![],
            payload: vec![0x45],
        };
        let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2153));
        assert!(matches!(
            sender.send_n3_to(peer, &pdu),
            Err(GtpUUdpError::WrongN3DestinationPort(2153))
        ));
    }
}
