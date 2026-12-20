//! Router Advertisement of the UPF for a UE's Router Solicitation (TS 23.501 5.8.2.2.3, RFC 4861, RFC 4862).
//!
//! A PDU session of type IPv6 carries no link layer: the UE builds its link-local address on the interface identifier the SMF gave
//! in the PDU address, sends a Router Solicitation (link-local source, to ff02::2, hop limit 255) and autoconfigures a global
//! address from the /64 prefix the network advertises. The UPF answers on the tunnel the solicitation came in on (the same shape
//! as the DHCPv6 answer of `upf_n4`), so no routing by link-local address is needed.
//!
//! Advertisement content (DESIGN, the lab values of RFC 4861 6.2.1 where they exist): router lifetime 1800 s, valid 30 days,
//! preferred 7 days, MTU 1280 (IPv6 minimum), prefix /64 with the autonomous flag only (not on-link: every destination is
//! reached through the router, as the UE has no neighbours on a point-to-point session), current hop limit 64, no M / O flags.

use core::net::Ipv6Addr;

/// The router's link-local address in the advertisement (fe80::1).
pub const ROUTER_LL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

fn sum16(mut acc: u32, b: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < b.len() {
        acc += u32::from(u16::from_be_bytes([b[i], b[i + 1]]));
        i += 2;
    }
    if i < b.len() {
        acc += u32::from(b[i]) << 8;
    }
    acc
}

/// A valid Router Solicitation (RFC 4861 6.1.1): IPv6, ICMPv6 type 133 code 0, hop limit 255, link-local (or unspecified) source,
/// at least the 8 octets of the message. Returns the source address.
pub fn solicitation_source(ip: &[u8]) -> Option<Ipv6Addr> {
    if ip.len() < 48 || ip[0] >> 4 != 6 || ip[6] != 58 || ip[7] != 255 || ip[40] != 133 || ip[41] != 0 {
        return None;
    }
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24]).ok()?);
    (src.segments()[0] & 0xffc0 == 0xfe80 || src.is_unspecified()).then_some(src)
}

/// The Router Advertisement (IPv6 packet) answering solicitation `rs` with the /64 of `prefix`, `None` if `rs` is not a valid
/// solicitation. It goes to the soliciting link-local address, or to all-nodes when the solicitation came from `::`.
pub fn advertisement_for(rs: &[u8], prefix: Ipv6Addr) -> Option<alloc::vec::Vec<u8>> {
    let src = solicitation_source(rs)?;
    let dst = if src.is_unspecified() { Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1) } else { src };
    let mut m = alloc::vec![134, 0, 0, 0, 64, 0]; // type, code, checksum, current hop limit, flags
    m.extend_from_slice(&1800u16.to_be_bytes()); // router lifetime
    m.extend_from_slice(&[0; 8]); // reachable time, retransmission timer: unspecified
    m.extend_from_slice(&[5, 1, 0, 0]); // MTU option (RFC 4861 4.6.4)
    m.extend_from_slice(&1280u32.to_be_bytes());
    m.extend_from_slice(&[3, 4, 64, 0x40]); // prefix information: /64, autonomous only (RFC 4861 4.6.2)
    m.extend_from_slice(&2_592_000u32.to_be_bytes());
    m.extend_from_slice(&604_800u32.to_be_bytes());
    m.extend_from_slice(&[0; 4]);
    m.extend_from_slice(&prefix.octets()[..8]);
    m.extend_from_slice(&[0; 8]);
    let len = m.len() as u32;
    let mut acc = sum16(0, &ROUTER_LL.octets());
    acc = sum16(acc, &dst.octets());
    acc += len + 58;
    acc = sum16(acc, &m);
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    let c = !(acc as u16);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    let mut ip = alloc::vec![0x60, 0, 0, 0];
    ip.extend_from_slice(&(len as u16).to_be_bytes());
    ip.push(58);
    ip.push(255);
    ip.extend_from_slice(&ROUTER_LL.octets());
    ip.extend_from_slice(&dst.octets());
    ip.extend_from_slice(&m);
    Some(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rs(src: Ipv6Addr, hop: u8, ty: u8) -> alloc::vec::Vec<u8> {
        let mut m = alloc::vec![ty, 0, 0, 0, 0, 0, 0, 0];
        let len = m.len() as u32;
        let mut acc = sum16(0, &src.octets());
        acc = sum16(acc, &Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2).octets());
        acc += len + 58;
        acc = sum16(acc, &m);
        while acc >> 16 != 0 {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        m[2..4].copy_from_slice(&(!(acc as u16)).to_be_bytes());
        let mut ip = alloc::vec![0x60, 0, 0, 0, 0, 8, 58, hop];
        ip.extend_from_slice(&src.octets());
        ip.extend_from_slice(&Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2).octets());
        ip.extend_from_slice(&m);
        ip
    }

    const LL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x200, 0xff, 0xfe00, 0x21);
    const PFX: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x5757, 1, 0, 0, 0, 0);

    #[test]
    fn answers_a_valid_solicitation_with_the_session_prefix() {
        let ra = advertisement_for(&rs(LL, 255, 133), PFX).unwrap();
        assert_eq!((ra[6], ra[7], ra[40], ra[41]), (58, 255, 134, 0));
        assert_eq!(&ra[8..24], &ROUTER_LL.octets());
        assert_eq!(&ra[24..40], &LL.octets(), "to the soliciting address");
        // the prefix information option: 40 (IPv6) + 16 (RA header) + 8 (MTU) = 64, option at 64..96
        assert_eq!((ra[64], ra[65], ra[66], ra[67]), (3, 4, 64, 0x40));
        assert_eq!(&ra[80..88], &PFX.octets()[..8]);
        // checksum verifies (sum over pseudo-header + message folds to 0xffff)
        let mut acc = sum16(0, &ra[8..40]);
        acc += (ra.len() - 40) as u32 + 58;
        acc = sum16(acc, &ra[40..]);
        while acc >> 16 != 0 {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        assert_eq!(acc as u16, 0xffff);
    }

    #[test]
    fn ignores_what_is_not_a_valid_solicitation() {
        assert!(advertisement_for(&rs(LL, 64, 133), PFX).is_none(), "hop limit must be 255 (RFC 4861 6.1.1)");
        assert!(advertisement_for(&rs(LL, 255, 128), PFX).is_none(), "an echo request is not a solicitation");
        assert!(advertisement_for(&rs("2001:db8::1".parse().unwrap(), 255, 133), PFX).is_none(), "a global source is not allowed");
        assert!(advertisement_for(&[0x60; 20], PFX).is_none(), "too short");
        // from :: the answer goes to all-nodes
        let ra = advertisement_for(&rs(Ipv6Addr::UNSPECIFIED, 255, 133), PFX).unwrap();
        assert_eq!(&ra[24..40], &Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).octets());
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
