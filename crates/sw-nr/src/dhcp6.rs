//! DHCPv6 delegating router for IPv6 prefix delegation over a PDU session (TS 23.501 V19.9.0 5.8.2.2.4; RFC 8415;
//! prefix exclusion RFC 6603). The UE (a home router, "Requesting Router") sends Solicit/Request/Renew/Rebind with
//! IA_PD from its link-local address to `ff02::1:2` (All_DHCP_Relay_Agents_and_Servers) over the PDU session; the
//! answer carries the network prefix the SMF assigned to the session (UE IP Address IE with IPv6D, TS 29.244 5.14):
//!
//! * the client asked for OPTION_PD_EXCLUDE in its ORO: the whole session prefix (e.g. the /56) with the default /64
//!   (used for SLAAC, 5.8.2.2.3) excluded (RFC 6603 4.2);
//! * otherwise: the upper half of the session prefix (e.g. a /57), which does not contain the default /64, so both stay
//!   inside the one aggregate the PDU session owns (5.8.2.2.4: "possible to aggregate into one IPv6 prefix").
//!
//! Deviation (docs/core-network.md 15.3): 23.501 places this server in the SMF, with the UPF relaying; here the PSA UPF
//! answers from the N4 state. Lifetimes are lab values (`Dhcp6Config::lab`). Pure functions over bytes, no I/O.

use crate::prelude::*;
use core::net::Ipv6Addr;

pub const CLIENT_PORT: u16 = 546;
pub const SERVER_PORT: u16 = 547;
/// All_DHCP_Relay_Agents_and_Servers (RFC 8415 7.1).
pub const ALL_RELAY_AGENTS_AND_SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

// message types (RFC 8415 7.3)
pub const SOLICIT: u8 = 1;
pub const ADVERTISE: u8 = 2;
pub const REQUEST: u8 = 3;
pub const CONFIRM: u8 = 4;
pub const RENEW: u8 = 5;
pub const REBIND: u8 = 6;
pub const REPLY: u8 = 7;
pub const RELEASE: u8 = 8;
pub const INFORMATION_REQUEST: u8 = 11;

// option codes (RFC 8415 21, RFC 6603, RFC 3646)
pub const OPT_CLIENTID: u16 = 1;
pub const OPT_SERVERID: u16 = 2;
pub const OPT_IA_NA: u16 = 3;
pub const OPT_ORO: u16 = 6;
pub const OPT_STATUS_CODE: u16 = 13;
pub const OPT_RAPID_COMMIT: u16 = 14;
pub const OPT_DNS_SERVERS: u16 = 23;
pub const OPT_IA_PD: u16 = 25;
pub const OPT_IAPREFIX: u16 = 26;
pub const OPT_PD_EXCLUDE: u16 = 67;

pub const STATUS_SUCCESS: u16 = 0;
pub const STATUS_NO_ADDRS_AVAIL: u16 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Dhcp6Config {
    /// DUID of the server (RFC 8415 11; DUID-LL, type 3).
    pub server_duid: Vec<u8>,
    /// Source address of the answers (the server's link-local address on the PDU session link).
    pub server_addr: Ipv6Addr,
    pub preferred_s: u32,
    pub valid_s: u32,
    pub dns: Vec<Ipv6Addr>,
}

impl Dhcp6Config {
    /// Lab values (not from a spec): DUID-LL of the lab MAC 02:53:57:00:fa:06, fe80::53:57ff:fe00:fa06, preferred 1 day,
    /// valid 2 days; T1/T2 = 0.5/0.8 of the preferred lifetime (RFC 8415 21.21 recommendation).
    pub fn lab(dns: Vec<Ipv6Addr>) -> Self {
        Self {
            server_duid: vec![0x00, 0x03, 0x00, 0x01, 0x02, 0x53, 0x57, 0x00, 0xfa, 0x06],
            server_addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0053, 0x57ff, 0xfe00, 0xfa06),
            preferred_s: 86_400,
            valid_s: 172_800,
            dns,
        }
    }
}

/// The prefix the session may delegate: the network prefix of the PDU session and its default /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPrefix {
    pub prefix: Ipv6Addr,
    pub len: u8,
    /// Default prefix (the /64 of the PDU address, SLAAC).
    pub default64: Ipv6Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcp6Msg {
    pub msg_type: u8,
    pub xid: [u8; 3],
    pub options: Vec<(u16, Vec<u8>)>,
}

impl Dhcp6Msg {
    pub fn decode(b: &[u8]) -> Option<Dhcp6Msg> {
        if b.len() < 4 {
            return None;
        }
        Some(Dhcp6Msg { msg_type: b[0], xid: [b[1], b[2], b[3]], options: decode_options(&b[4..])? })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![self.msg_type, self.xid[0], self.xid[1], self.xid[2]];
        for (c, d) in &self.options {
            put_opt(&mut v, *c, d);
        }
        v
    }
    pub fn opt(&self, code: u16) -> Option<&[u8]> {
        self.options.iter().find(|o| o.0 == code).map(|o| o.1.as_slice())
    }
    pub fn opts(&self, code: u16) -> impl Iterator<Item = &[u8]> {
        self.options.iter().filter(move |o| o.0 == code).map(|o| o.1.as_slice())
    }
}

pub fn decode_options(mut b: &[u8]) -> Option<Vec<(u16, Vec<u8>)>> {
    let mut v = Vec::new();
    while !b.is_empty() {
        if b.len() < 4 {
            return None;
        }
        let code = u16::from_be_bytes([b[0], b[1]]);
        let len = usize::from(u16::from_be_bytes([b[2], b[3]]));
        let d = b.get(4..4 + len)?;
        v.push((code, d.to_vec()));
        b = &b[4 + len..];
    }
    Some(v)
}

fn put_opt(v: &mut Vec<u8>, code: u16, d: &[u8]) {
    v.extend_from_slice(&code.to_be_bytes());
    v.extend_from_slice(&(d.len() as u16).to_be_bytes());
    v.extend_from_slice(d);
}

fn status(code: u16) -> Vec<u8> {
    code.to_be_bytes().to_vec()
}

fn mask(a: Ipv6Addr, len: u8) -> u128 {
    let m = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len.min(128))) };
    u128::from(a) & m
}

/// The delegated prefix for a client that does (`exclude`) or does not support PD_EXCLUDE.
pub fn delegation(p: &SessionPrefix, exclude: bool) -> (Ipv6Addr, u8, Option<(u8, Vec<u8>)>) {
    let base = mask(p.prefix, p.len);
    if exclude || p.len >= 64 {
        // RFC 6603 4.2: prefix-len of the excluded prefix, then the bits of the excluded prefix after the delegated
        // prefix length, left aligned, in ceil((excluded - delegated) / 8) octets.
        let bits = 64u32.saturating_sub(u32::from(p.len));
        if bits == 0 {
            return (Ipv6Addr::from(base), p.len, None);
        }
        let sub = (u128::from(p.default64) >> 64) & ((1u128 << bits) - 1);
        let n = bits.div_ceil(8) as usize;
        let left = sub << (8 * n as u32 - bits);
        let mut id = Vec::new();
        for i in (0..n).rev() {
            id.push((left >> (8 * i)) as u8);
        }
        (Ipv6Addr::from(base), p.len, Some((64, id)))
    } else {
        // the half of the session prefix that does not contain the default /64
        let half = 1u128 << (127 - u32::from(p.len));
        let upper = base | half;
        let lower = base;
        let d = mask(p.default64, p.len + 1);
        (Ipv6Addr::from(if d == upper { lower } else { upper }), p.len + 1, None)
    }
}

/// The server's answer to one client message (RFC 8415 18.3), or `None` (not for us / malformed / ignored).
pub fn serve(cfg: &Dhcp6Config, p: &SessionPrefix, req: &Dhcp6Msg) -> Option<Dhcp6Msg> {
    let rapid = req.opt(OPT_RAPID_COMMIT).is_some();
    let reply_type = match req.msg_type {
        SOLICIT if rapid => REPLY,
        SOLICIT => ADVERTISE,
        REQUEST | RENEW | REBIND | CONFIRM | RELEASE | INFORMATION_REQUEST => REPLY,
        _ => return None,
    };
    // RFC 8415 16: messages that need a client identifier and carry another server's identifier are discarded
    let client = req.opt(OPT_CLIENTID);
    if req.msg_type != INFORMATION_REQUEST && client.is_none() {
        return None;
    }
    if let Some(s) = req.opt(OPT_SERVERID) {
        if s != cfg.server_duid.as_slice() {
            return None;
        }
    }
    let mut out = Dhcp6Msg { msg_type: reply_type, xid: req.xid, options: Vec::new() };
    if let Some(c) = client {
        out.options.push((OPT_CLIENTID, c.to_vec()));
    }
    out.options.push((OPT_SERVERID, cfg.server_duid.clone()));
    if req.msg_type == SOLICIT && rapid {
        out.options.push((OPT_RAPID_COMMIT, Vec::new()));
    }
    let oro: Vec<u16> = req.opt(OPT_ORO).map(|o| o.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()).unwrap_or_default();
    let exclude = oro.contains(&OPT_PD_EXCLUDE);
    let release = req.msg_type == RELEASE;
    for ia in req.opts(OPT_IA_PD) {
        if ia.len() < 12 {
            continue;
        }
        let iaid = &ia[..4];
        let (pfx, len, ex) = delegation(p, exclude);
        let (t1, t2) = (cfg.preferred_s / 2, cfg.preferred_s / 5 * 4);
        let mut body = iaid.to_vec();
        body.extend_from_slice(&t1.to_be_bytes());
        body.extend_from_slice(&t2.to_be_bytes());
        if release {
            put_opt(&mut body, OPT_STATUS_CODE, &status(STATUS_SUCCESS));
        } else {
            let mut pr = Vec::new();
            pr.extend_from_slice(&cfg.preferred_s.to_be_bytes());
            pr.extend_from_slice(&cfg.valid_s.to_be_bytes());
            pr.push(len);
            pr.extend_from_slice(&pfx.octets());
            if let Some((xl, id)) = ex {
                let mut e = vec![xl];
                e.extend_from_slice(&id);
                put_opt(&mut pr, OPT_PD_EXCLUDE, &e);
            }
            put_opt(&mut body, OPT_IAPREFIX, &pr);
        }
        out.options.push((OPT_IA_PD, body));
    }
    for ia in req.opts(OPT_IA_NA) {
        // addresses come from the PDU session (NAS PDU address + SLAAC), not from DHCPv6
        if ia.len() >= 12 {
            let mut body = ia[..4].to_vec();
            body.extend_from_slice(&[0; 8]);
            put_opt(&mut body, OPT_STATUS_CODE, &status(STATUS_NO_ADDRS_AVAIL));
            out.options.push((OPT_IA_NA, body));
        }
    }
    if release {
        out.options.push((OPT_STATUS_CODE, status(STATUS_SUCCESS)));
    }
    if oro.contains(&OPT_DNS_SERVERS) && !cfg.dns.is_empty() {
        out.options.push((OPT_DNS_SERVERS, cfg.dns.iter().flat_map(|a| a.octets()).collect()));
    }
    Some(out)
}

/// UDP payload of an IPv6 packet from a DHCPv6 client to a server (port 546 -> 547), with the client's source address.
pub fn client_message(ip: &[u8]) -> Option<(Ipv6Addr, &[u8])> {
    if ip.len() < 48 || ip[0] >> 4 != 6 || ip[6] != 17 {
        return None;
    }
    let udp = &ip[40..];
    let (sp, dp) = (u16::from_be_bytes([udp[0], udp[1]]), u16::from_be_bytes([udp[2], udp[3]]));
    if dp != SERVER_PORT || sp != CLIENT_PORT {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24]).ok()?);
    Some((src, udp.get(8..len)?))
}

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

/// IPv6 + UDP packet (server port 547 -> client port 546) around `payload`, with the UDP checksum (RFC 8200 8.1).
pub fn udp6_packet(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let ulen = 8 + payload.len();
    let mut udp = Vec::with_capacity(ulen);
    udp.extend_from_slice(&SERVER_PORT.to_be_bytes());
    udp.extend_from_slice(&CLIENT_PORT.to_be_bytes());
    udp.extend_from_slice(&(ulen as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut acc = sum16(0, &src.octets());
    acc = sum16(acc, &dst.octets());
    acc += ulen as u32 + 17;
    acc = sum16(acc, &udp);
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    let mut c = !(acc as u16);
    if c == 0 {
        c = 0xffff;
    }
    udp[6..8].copy_from_slice(&c.to_be_bytes());
    let mut ip = vec![0x60, 0, 0, 0];
    ip.extend_from_slice(&(ulen as u16).to_be_bytes());
    ip.push(17);
    ip.push(64);
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    ip.extend_from_slice(&udp);
    ip
}

/// Answer one client packet (IPv6/UDP) for a session prefix: the IPv6 packet to send back to the client.
pub fn answer_packet(cfg: &Dhcp6Config, p: &SessionPrefix, ip: &[u8]) -> Option<Vec<u8>> {
    let (src, payload) = client_message(ip)?;
    let req = Dhcp6Msg::decode(payload)?;
    let rsp = serve(cfg, p, &req)?;
    Some(udp6_packet(cfg.server_addr, src, &rsp.encode()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sess() -> SessionPrefix {
        let p: Ipv6Addr = "2001:db8:fa00:100::".parse().unwrap();
        SessionPrefix { prefix: p, len: 56, default64: p }
    }

    fn solicit(oro: &[u16], rapid: bool) -> Dhcp6Msg {
        let mut o = vec![(OPT_CLIENTID, vec![0, 3, 0, 1, 2, 0x53, 0x57, 0, 0, 0x61])];
        if rapid {
            o.push((OPT_RAPID_COMMIT, vec![]));
        }
        o.push((OPT_ORO, oro.iter().flat_map(|c| c.to_be_bytes()).collect()));
        o.push((OPT_IA_PD, vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]));
        Dhcp6Msg { msg_type: SOLICIT, xid: [1, 2, 3], options: o }
    }

    fn iaprefix(m: &Dhcp6Msg) -> (u8, Ipv6Addr, Vec<(u16, Vec<u8>)>) {
        let ia = m.opt(OPT_IA_PD).unwrap();
        let o = decode_options(&ia[12..]).unwrap();
        let p = &o.iter().find(|x| x.0 == OPT_IAPREFIX).unwrap().1;
        (p[8], Ipv6Addr::from(<[u8; 16]>::try_from(&p[9..25]).unwrap()), decode_options(&p[25..]).unwrap())
    }

    #[test]
    fn solicit_with_pd_exclude_gets_the_whole_56_minus_the_default_64() {
        let cfg = Dhcp6Config::lab(vec![]);
        let r = serve(&cfg, &sess(), &solicit(&[OPT_PD_EXCLUDE, OPT_DNS_SERVERS], true)).unwrap();
        assert_eq!(r.msg_type, REPLY);
        assert!(r.opt(OPT_RAPID_COMMIT).is_some());
        let (len, pfx, sub) = iaprefix(&r);
        assert_eq!((len, pfx), (56, "2001:db8:fa00:100::".parse().unwrap()));
        // excluded /64 = the default prefix: subnet id bits 56..63 = 0x00, one octet (RFC 6603 4.2)
        assert_eq!(sub, vec![(OPT_PD_EXCLUDE, vec![64, 0x00])]);
    }

    #[test]
    fn solicit_without_exclusion_gets_the_upper_57() {
        let r = serve(&Dhcp6Config::lab(vec![]), &sess(), &solicit(&[], false)).unwrap();
        assert_eq!(r.msg_type, ADVERTISE);
        let (len, pfx, sub) = iaprefix(&r);
        assert_eq!((len, pfx), (57, "2001:db8:fa00:180::".parse().unwrap()));
        assert!(sub.is_empty());
    }

    #[test]
    fn packet_roundtrip_and_foreign_server_id_is_ignored() {
        let cfg = Dhcp6Config::lab(vec![]);
        let ll: Ipv6Addr = "fe80::53:57ff:fe00:61".parse().unwrap();
        let mut req = solicit(&[OPT_PD_EXCLUDE], true).encode();
        let mut ip = udp6_packet(ll, ALL_RELAY_AGENTS_AND_SERVERS, &req);
        ip[40..44].copy_from_slice(&[0x02, 0x22, 0x02, 0x23]); // 546 -> 547
        let out = answer_packet(&cfg, &sess(), &ip).expect("answer");
        assert_eq!(&out[24..40], &ll.octets());
        let m = Dhcp6Msg::decode(&out[48..]).unwrap();
        assert_eq!(m.xid, [1, 2, 3]);
        req = Dhcp6Msg { msg_type: REQUEST, xid: [9, 9, 9], options: vec![(OPT_CLIENTID, vec![1]), (OPT_SERVERID, vec![0, 3, 0, 1, 9, 9, 9, 9, 9, 9])] }.encode();
        assert!(serve(&cfg, &sess(), &Dhcp6Msg::decode(&req).unwrap()).is_none());
    }
}
