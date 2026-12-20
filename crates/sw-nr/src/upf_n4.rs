//! Full N4 UPF function (TS 29.244 V19.6.0, TS 23.501 5.8/5.7): PFCP association setup / update /
//! release, multi-PDR/FAR/QER/URR/BAR sessions with modification, UE IP address pool, TEID
//! allocation (CHOOSE), SDF filter matching, QER gate + MBR policing (also shared QERs for the
//! session AMBR), GBR admission, URR usage measurement with volume / periodic / immediate /
//! termination reports, and downlink data buffering with Session Report (DLDR).
//!
//! Pure state machine over virtual time (microseconds, caller-supplied) and byte buffers; the
//! caller moves PFCP datagrams (`handle_pfcp`, `take_outbox`) and user-plane packets
//! (`uplink`, `downlink`, `take_dp_out`). It does not own sockets (AGENTS 2b: the fabric carries
//! the frames). The older single-flow `upf::Upf` stays for the legacy gNB path.

use crate::pfcp::PfcpMessage;
use crate::pfcp_rules::*;
use crate::qos::Policer;
use alloc::collections::{BTreeMap, VecDeque};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UpfN4Config {
    pub n4_addr: Ipv4Addr,
    pub n3_addr: Ipv4Addr,
    pub recovery_ts: u32,
    pub first_teid: u32,
    /// UE IPv4 pool (network address, prefix length); hosts .1 and up are assigned (.0 and broadcast excluded).
    pub pool_v4: (Ipv4Addr, u8),
    /// UE IPv6 pool: a /48 (or shorter) from which one /64 per session is carved.
    pub pool_v6: Option<(Ipv6Addr, u8)>,
    /// Operator pool kept next to a delegated `pool_v6` (`UpfN4::set_pool_v6_delegated`): sessions the delegation has no /64
    /// left for get theirs here. A home router often delegates one /64: the internet session takes it and the IMS session
    /// (DNN ims, reaches only the operator's own IMS core) was rejected with 5GSM cause #26 (QA 2026-11-24).
    pub pool_v6_overflow: Option<(Ipv6Addr, u8)>,
    /// Sum of GBR (kbps, UL and DL counted separately) the UPF admits; `None` = unlimited.
    pub gbr_capacity_kbps: Option<u64>,
    /// Unix seconds that virtual time 0 corresponds to (for Start/End Time stamps).
    pub epoch_unix_s: u64,
    pub max_buffered_packets: usize,
    /// DHCPv6 delegating router answers for sessions with a delegated prefix (`dhcp6`, docs/core-network.md 15.3).
    pub dhcp6: crate::dhcp6::Dhcp6Config,
}

impl UpfN4Config {
    pub fn lab(n4: Ipv4Addr, n3: Ipv4Addr) -> Self {
        Self {
            n4_addr: n4,
            n3_addr: n3,
            recovery_ts: 0xE5A5_0001,
            first_teid: 0x1000,
            pool_v4: (Ipv4Addr::new(10, 45, 0, 0), 16),
            pool_v6: Some(("2001:db8:1::".parse().unwrap(), 48)),
            pool_v6_overflow: None,
            gbr_capacity_kbps: None,
            epoch_unix_s: 1_700_000_000,
            max_buffered_packets: 64,
            dhcp6: crate::dhcp6::Dhcp6Config::lab(vec!["2001:db8:1::1".parse().unwrap()]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Assoc {
    up_features: u16,
    cp_features: u8,
    recovery: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct QerState {
    def: Qer,
    ul: Policer,
    dl: Policer,
    gate_ul_closed: bool,
    gate_dl_closed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Counters {
    ul_bytes: u64,
    dl_bytes: u64,
    ul_pkts: u64,
    dl_pkts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct UrrState {
    def: Urr,
    c: Counters,
    start_us: u64,
    first_us: Option<u64>,
    last_us: Option<u64>,
    seqn: u32,
    next_periodic_us: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Buffered {
    pdr_id: u16,
    qfi: Option<u8>,
    packet: Vec<u8>,
}

/// A Framed-Route / Framed-IPv6-Route of a session (TS 23.501 5.6.14, TS 29.244 8.2.109/8.2.111).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct FramedNet {
    net: IpAddr,
    len: u8,
}

/// Network prefix of an RFC 2865 Framed-Route / RFC 3162 Framed-IPv6-Route value: the first token, "addr[/bits]"
/// (no bits: a host route).
pub fn parse_framed_route(text: &str) -> Option<(IpAddr, u8)> {
    let t = text.split_whitespace().next()?;
    let (a, l) = match t.split_once('/') {
        Some((a, l)) => (a, Some(l.parse::<u8>().ok()?)),
        None => (t, None),
    };
    let a: IpAddr = a.parse().ok()?;
    let max = if a.is_ipv4() { 32 } else { 128 };
    let l = l.unwrap_or(max);
    (l <= max).then_some((a, l))
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Session {
    cp_node: Ipv4Addr,
    cp_seid: u64,
    cp_addr: Ipv4Addr,
    pdrs: BTreeMap<u16, Pdr>,
    fars: BTreeMap<u32, Far>,
    qers: BTreeMap<u32, QerState>,
    urrs: BTreeMap<u32, UrrState>,
    bars: BTreeMap<u8, Bar>,
    /// ATSSS Multi-Access Rules (TS 29.244 §7.5.2.8, CORE-027).
    mars: BTreeMap<u16, crate::pfcp_rules::Mar>,
    /// local TEID per UL PDR
    teids: BTreeMap<u16, u32>,
    ue_v4: Option<Ipv4Addr>,
    ue_v6: Option<Ipv6Addr>,
    /// Length of the session's IPv6 network prefix: 64, or shorter with prefix delegation (IPv6D, 29.244 5.14).
    ue_v6_len: u8,
    /// Framed routes of the N6-side PDRs: networks behind the UE (23.501 5.6.14).
    framed: Vec<FramedNet>,
    buffer: VecDeque<Buffered>,
    notified: bool,
    created_us: u64,
}

impl Session {
    /// Does `a` belong to this session: the UE IPv4 address, the IPv6 network prefix (/64 or the delegated prefix), or a
    /// framed route (TS 29.244 Table 7.5.2.2-2 NOTE 5: a packet matches the UE IP address or the Framed-Route).
    fn covers(&self, a: IpAddr) -> bool {
        let ue = match a {
            IpAddr::V4(x) => self.ue_v4 == Some(x),
            IpAddr::V6(x) => self.ue_v6.is_some_and(|u| prefix_match(IpAddr::V6(x), IpAddr::V6(u), self.ue_v6_len)),
        };
        ue || self.framed.iter().any(|f| prefix_match(a, f.net, f.len))
    }
}

/// Results of the user-plane path.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum DpOut {
    ToN6 { up_seid: u64, packet: Vec<u8> },
    /// `tos`: ToS / Traffic Class octet for the outer IP header (Transport Level Marking of the FAR, 0 = none).
    ToN3 { up_seid: u64, peer: Ipv4Addr, teid: u32, qfi: u8, tos: u8, packet: Vec<u8> },
    Buffered { up_seid: u64 },
    Dropped { reason: DropReason },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum DropReason {
    NoPdr,
    NoFar,
    GateClosed,
    RateLimited,
    FarDrop,
    BufferFull,
    NoForwardingTarget,
    BadPacket,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UpfN4Stats {
    pub pfcp_in: u64,
    pub pfcp_out: u64,
    pub sessions_established: u64,
    pub sessions_deleted: u64,
    pub ul_forwarded: u64,
    pub dl_forwarded: u64,
    pub dropped: u64,
    /// Buffered downlink packets discarded on a PFCPSMReq-Flags DROBU (also counted in `dropped`).
    pub buffered_dropped: u64,
    pub reports_sent: u64,
    /// DHCPv6 answers sent for prefix delegation.
    pub dhcp6_replies: u64,
    /// Router Advertisements sent for UE Router Solicitations (TS 23.501 5.8.2.2.3).
    pub router_advertisements: u64,
    /// 5G-LAN local-switched packets between VN-group member PDU sessions (TS 23.501 5.29.4).
    pub lan_local_switched: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UpfN4 {
    cfg: UpfN4Config,
    assocs: BTreeMap<Ipv4Addr, Assoc>,
    sessions: BTreeMap<u64, Session>,
    by_cp: BTreeMap<(Ipv4Addr, u64), u64>,
    ue_v4_in_use: BTreeMap<Ipv4Addr, u64>,
    ue_v6_in_use: BTreeMap<u64, u64>, // /64 index -> up_seid
    next_seid: u64,
    next_teid: u32,
    next_seq: u32,
    outbox: Vec<(Ipv4Addr, Vec<u8>)>,
    dp_out: Vec<DpOut>,
    /// MBS Session Identifier -> local N19mb DL TEID: one tunnel per MBS session, shared by every associated PDU session
    /// (TS 29.244 5.34.3.1 / 5.34.3.2).
    mbs_tunnels: BTreeMap<Vec<u8>, u32>,
    /// 5G-LAN Ethernet VN group MAC learning table: (vn_group, mac) -> up_seid (TS 23.501 5.29.4).
    lan_macs: BTreeMap<(String, [u8; 6]), u64>,
    pub stats: UpfN4Stats,
}

// ---- packet helpers ----------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketKey {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
}

pub fn packet_key(p: &[u8]) -> Option<PacketKey> {
    match p.first()? >> 4 {
        4 => {
            if p.len() < 20 {
                return None;
            }
            let ihl = usize::from(p[0] & 0xf) * 4;
            let proto = p[9];
            let (sport, dport) = ports(proto, p.get(ihl..)?);
            Some(PacketKey { src: IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15])), dst: IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19])), proto, sport, dport })
        }
        6 => {
            if p.len() < 40 {
                return None;
            }
            let proto = p[6];
            let (sport, dport) = ports(proto, &p[40..]);
            Some(PacketKey { src: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&p[8..24]).unwrap())), dst: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).unwrap())), proto, sport, dport })
        }
        _ => None,
    }
}

fn ports(proto: u8, l4: &[u8]) -> (u16, u16) {
    if (proto == 6 || proto == 17) && l4.len() >= 4 {
        (u16::from_be_bytes([l4[0], l4[1]]), u16::from_be_bytes([l4[2], l4[3]]))
    } else {
        (0, 0)
    }
}

fn prefix_match(a: IpAddr, net: IpAddr, len: u8) -> bool {
    match (a, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let len = u32::from(len.min(32));
            let m = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            u32::from(a) & m == u32::from(n) & m
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let len = u32::from(len.min(128));
            let m = if len == 0 { 0 } else { u128::MAX << (128 - len) };
            u128::from(a) & m == u128::from(n) & m
        }
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Addr {
    Any,
    Assigned,
    Net(IpAddr, u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpFilter {
    proto: Option<u8>,
    src: Addr,
    sport: Vec<(u16, u16)>,
    dst: Addr,
    dport: Vec<(u16, u16)>,
}

fn parse_addr(s: &str) -> Option<Addr> {
    match s {
        "any" => Some(Addr::Any),
        "assigned" => Some(Addr::Assigned),
        _ => {
            let (a, l) = s.split_once('/').map_or((s, None), |(a, l)| (a, Some(l)));
            let ip: IpAddr = a.parse().ok()?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len = match l {
                Some(l) => l.parse::<u8>().ok().filter(|l| *l <= max)?,
                None => max,
            };
            Some(Addr::Net(ip, len))
        }
    }
}

fn parse_ports(s: &str) -> Option<Vec<(u16, u16)>> {
    s.split(',')
        .map(|r| match r.split_once('-') {
            Some((a, b)) => Some((a.parse().ok()?, b.parse().ok()?)),
            None => {
                let p: u16 = r.parse().ok()?;
                Some((p, p))
            }
        })
        .collect()
}

/// IPFilterRule of TS 29.212 5.4.2 / RFC 6733 (`permit out <proto> from <addr> [ports] to <addr> [ports]`).
pub fn parse_ip_filter(text: &str) -> Option<IpFilter> {
    let t: Vec<&str> = text.split_whitespace().collect();
    if t.len() < 7 || t[0] != "permit" || t[1] != "out" || t[3] != "from" {
        return None;
    }
    let proto = match t[2] {
        "ip" | "0" => None,
        p => Some(p.parse().ok()?),
    };
    let mut i = 4;
    let src = parse_addr(t[i])?;
    i += 1;
    let mut sport = vec![];
    if t.get(i) != Some(&"to") {
        sport = parse_ports(t.get(i)?)?;
        i += 1;
    }
    if t.get(i) != Some(&"to") {
        return None;
    }
    i += 1;
    let dst = parse_addr(t.get(i)?)?;
    i += 1;
    let dport = match t.get(i) {
        Some(p) => parse_ports(p)?,
        None => vec![],
    };
    Some(IpFilter { proto, src, sport, dst, dport })
}

impl IpFilter {
    /// `downlink`: apply as is; otherwise swap source and destination (TS 29.244 5.2.1A.2A).
    pub fn matches(&self, k: &PacketKey, downlink: bool, ue: (Option<Ipv4Addr>, Option<Ipv6Addr>)) -> bool {
        if self.proto.is_some_and(|p| p != k.proto) {
            return false;
        }
        let (src, dst, sport, dport) = if downlink { (k.src, k.dst, k.sport, k.dport) } else { (k.dst, k.src, k.dport, k.sport) };
        let ue_match = |a: IpAddr| match a {
            IpAddr::V4(a) => ue.0 == Some(a),
            IpAddr::V6(a) => ue.1.is_some_and(|u| prefix_match(IpAddr::V6(a), IpAddr::V6(u), 64)),
        };
        let am = |ad: &Addr, a: IpAddr| match ad {
            Addr::Any => true,
            Addr::Assigned => ue_match(a),
            Addr::Net(n, l) => prefix_match(a, *n, *l),
        };
        let pm = |r: &[(u16, u16)], p: u16| r.is_empty() || r.iter().any(|(a, b)| (*a..=*b).contains(&p));
        am(&self.src, src) && am(&self.dst, dst) && pm(&self.sport, sport) && pm(&self.dport, dport)
    }
}

// ---- engine ---------------------------------------------------------------------------------------------------------------------

fn ntp(cfg: &UpfN4Config, us: u64) -> u32 {
    ntp_seconds(cfg.epoch_unix_s + us / 1_000_000)
}

impl UpfN4 {
    /// Replace the UE IPv6 prefix pool (a topology prefix, or a DHCPv6-delegated prefix on the N6 side). Only while no IPv6
    /// address is allocated: allocated /64s are indexed relative to the pool. Returns whether the pool changed.
    pub fn set_pool_v6(&mut self, pool: (Ipv6Addr, u8)) -> bool {
        if !self.ue_v6_in_use.is_empty() || pool.1 > 64 {
            return false;
        }
        self.cfg.pool_v6 = Some(pool);
        true
    }

    /// Like `set_pool_v6` for a prefix delegated on the N6 side: the pool it replaces stays as the overflow pool.
    pub fn set_pool_v6_delegated(&mut self, pool: (Ipv6Addr, u8)) -> bool {
        let old = self.cfg.pool_v6;
        if !self.set_pool_v6(pool) {
            return false;
        }
        self.cfg.pool_v6_overflow = old.filter(|o| *o != pool);
        true
    }

    pub fn pool_v6(&self) -> Option<(Ipv6Addr, u8)> {
        self.cfg.pool_v6
    }

    pub fn new(cfg: UpfN4Config) -> Self {
        Self {
            next_teid: cfg.first_teid,
            cfg,
            assocs: BTreeMap::new(),
            sessions: BTreeMap::new(),
            by_cp: BTreeMap::new(),
            ue_v4_in_use: BTreeMap::new(),
            ue_v6_in_use: BTreeMap::new(),
            next_seid: 1,
            next_seq: 1,
            outbox: Vec::new(),
            dp_out: Vec::new(),
            mbs_tunnels: BTreeMap::new(),
            lan_macs: BTreeMap::new(),
            stats: UpfN4Stats::default(),
        }
    }

    pub fn config(&self) -> &UpfN4Config {
        &self.cfg
    }
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
    pub fn association_count(&self) -> usize {
        self.assocs.len()
    }
    pub fn associated(&self, cp: Ipv4Addr) -> bool {
        self.assocs.contains_key(&cp)
    }
    pub fn buffered_packets(&self, up_seid: u64) -> usize {
        self.sessions.get(&up_seid).map_or(0, |s| s.buffer.len())
    }
    pub fn session_ue_ips(&self, up_seid: u64) -> Option<(Option<Ipv4Addr>, Option<Ipv6Addr>)> {
        self.sessions.get(&up_seid).map(|s| (s.ue_v4, s.ue_v6))
    }
    pub fn pool_in_use(&self) -> usize {
        self.ue_v4_in_use.len() + self.ue_v6_in_use.len()
    }
    pub fn take_outbox(&mut self) -> Vec<(Ipv4Addr, Vec<u8>)> {
        core::mem::take(&mut self.outbox)
    }
    pub fn take_dp_out(&mut self) -> Vec<DpOut> {
        core::mem::take(&mut self.dp_out)
    }
    /// Policer counters of a QER direction: (passed bytes, dropped bytes).
    pub fn qer_counters(&self, up_seid: u64, qer: u32, uplink: bool) -> Option<(u64, u64)> {
        let q = self.sessions.get(&up_seid)?.qers.get(&qer)?;
        let p = if uplink { &q.ul } else { &q.dl };
        Some((p.passed_bytes, p.dropped_bytes))
    }

    /// MBR (uplink, downlink) kbit/s installed in a QER of a session (QER 1 = the session AMBR of the lab SMF).
    pub fn qer_mbr_kbps(&self, up_seid: u64, qer: u32) -> Option<(u64, u64)> {
        self.sessions.get(&up_seid)?.qers.get(&qer)?.def.mbr_kbps
    }
    /// Outer header creation (GTP-U peer address, TEID) of FAR `far` of session `up_seid` (for tests and status).
    pub fn far_tunnel(&self, up_seid: u64, far: u32) -> Option<(Ipv4Addr, u32)> {
        let o = self.sessions.get(&up_seid)?.fars.get(&far)?.fwd.as_ref()?.ohc.as_ref()?;
        Some((o.addr?, o.teid))
    }

    /// UP SEIDs of the sessions (for tests and status).
    pub fn session_seids(&self) -> Vec<u64> {
        self.sessions.keys().copied().collect()
    }

    /// ATSSS Multi-Access Rules installed on `up_seid` (TS 29.244 §7.5.2.8).
    pub fn session_mars(&self, up_seid: u64) -> Vec<crate::pfcp_rules::Mar> {
        self.sessions.get(&up_seid).map(|s| s.mars.values().cloned().collect()).unwrap_or_default()
    }

    /// Select the downlink FAR ID for an ATSSS MA-PDU session according to installed PFCP `Mar` `mar_id`
    /// (TS 23.501 §5.32.8 / TS 29.244 §7.5.2.8: 0=Active-Standby, 1=Smallest-Delay, 2=Load-Balancing, 3=Priority, 4=Redundant).
    pub fn steer_downlink(&self, up_seid: u64, mar_id: u16, tgpp_rtt_us: u64, non_tgpp_rtt_us: u64, pkt_idx: u64) -> Option<u32> {
        let mar = self.sessions.get(&up_seid)?.mars.get(&mar_id)?;
        match mar.steering_mode {
            0 | 3 => mar.tgpp_far_id.or(mar.non_tgpp_far_id), // Active-Standby / Priority-Based (3GPP primary)
            1 => {
                // Smallest Delay
                if tgpp_rtt_us <= non_tgpp_rtt_us {
                    mar.tgpp_far_id.or(mar.non_tgpp_far_id)
                } else {
                    mar.non_tgpp_far_id.or(mar.tgpp_far_id)
                }
            }
            2 => {
                // Weighted Load Balancing
                let w3 = u64::from(mar.tgpp_weight.unwrap_or(50));
                let wn = u64::from(mar.non_tgpp_weight.unwrap_or(50));
                let tot = (w3 + wn).max(1);
                if (pkt_idx % tot) < w3 {
                    mar.tgpp_far_id.or(mar.non_tgpp_far_id)
                } else {
                    mar.non_tgpp_far_id.or(mar.tgpp_far_id)
                }
            }
            _ => mar.tgpp_far_id.or(mar.non_tgpp_far_id),
        }
    }

    fn send(&mut self, to: Ipv4Addr, bytes: Vec<u8>) {
        self.stats.pfcp_out += 1;
        self.outbox.push((to, bytes));
    }

    fn seq(&mut self) -> u32 {
        let s = self.next_seq;
        self.next_seq = (self.next_seq + 1) & 0x00ff_ffff;
        s
    }

    /// Handle one received PFCP datagram; the returned datagrams are the response(s) to `from`.
    pub fn handle_pfcp(&mut self, now_us: u64, from: Ipv4Addr, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.stats.pfcp_in += 1;
        let Ok(m) = PfcpMessage::parse(bytes) else { return vec![] };
        let seq = m.sequence_number;
        let c = &m.information_elements;
        match m.message_type {
            MT_HEARTBEAT_REQUEST => vec![heartbeat_response(seq, self.cfg.recovery_ts)],
            MT_HEARTBEAT_RESPONSE | MT_SESSION_REPORT_RESPONSE => {
                if m.message_type == MT_SESSION_REPORT_RESPONSE {
                    self.on_report_response(now_us, from, &m);
                }
                vec![]
            }
            MT_ASSOCIATION_SETUP_REQUEST => {
                let Some(node) = find(c, IE_NODE_ID).and_then(|i| parse_node_id(i).ok()) else {
                    return vec![association_setup_response(seq, self.cfg.n4_addr, CAUSE_MANDATORY_IE_MISSING, self.cfg.recovery_ts, 0)];
                };
                // A setup from a node that is already associated replaces the old association (6.2.6.2.2: release then set up).
                if self.assocs.contains_key(&node) {
                    self.release_node(now_us, node);
                }
                let rec = find(c, IE_RECOVERY_TIME_STAMP).and_then(|i| i.value.get(..4)).map_or(0, |b| u32::from_be_bytes(b.try_into().unwrap()));
                let cpf = find(c, IE_CP_FUNCTION_FEATURES).and_then(|i| i.value.first().copied()).unwrap_or(0);
                self.assocs.insert(node, Assoc { up_features: self.features(), cp_features: cpf, recovery: rec });
                vec![association_setup_response(seq, self.cfg.n4_addr, CAUSE_ACCEPTED, self.cfg.recovery_ts, self.features())]
            }
            MT_ASSOCIATION_UPDATE_REQUEST => {
                let Some(node) = find(c, IE_NODE_ID).and_then(|i| parse_node_id(i).ok()) else {
                    return vec![association_update_response(seq, self.cfg.n4_addr, CAUSE_MANDATORY_IE_MISSING)];
                };
                match self.assocs.get_mut(&node) {
                    None => vec![association_update_response(seq, self.cfg.n4_addr, CAUSE_NO_ESTABLISHED_ASSOCIATION)],
                    Some(a) => {
                        if let Some(f) = find(c, IE_CP_FUNCTION_FEATURES).and_then(|i| i.value.first().copied()) {
                            a.cp_features = f;
                        }
                        vec![association_update_response(seq, self.cfg.n4_addr, CAUSE_ACCEPTED)]
                    }
                }
            }
            MT_ASSOCIATION_RELEASE_REQUEST => {
                let Some(node) = find(c, IE_NODE_ID).and_then(|i| parse_node_id(i).ok()) else {
                    return vec![association_release_response(seq, self.cfg.n4_addr, CAUSE_MANDATORY_IE_MISSING)];
                };
                if self.assocs.contains_key(&node) {
                    self.release_node(now_us, node);
                    vec![association_release_response(seq, self.cfg.n4_addr, CAUSE_ACCEPTED)]
                } else {
                    vec![association_release_response(seq, self.cfg.n4_addr, CAUSE_NO_ESTABLISHED_ASSOCIATION)]
                }
            }
            MT_SESSION_ESTABLISHMENT_REQUEST => vec![self.establish(now_us, from, &m)],
            MT_SESSION_MODIFICATION_REQUEST => vec![self.modify(now_us, from, &m)],
            MT_SESSION_DELETION_REQUEST => vec![self.delete(now_us, from, &m)],
            _ => vec![],
        }
    }

    fn features(&self) -> u16 {
        UPF_FEAT_BUCP | UPF_FEAT_DDND | UPF_FEAT_FTUP
    }

    fn release_node(&mut self, now_us: u64, node: Ipv4Addr) {
        self.assocs.remove(&node);
        let ids: Vec<u64> = self.sessions.iter().filter(|(_, s)| s.cp_node == node).map(|(k, _)| *k).collect();
        for id in ids {
            self.drop_session(now_us, id);
        }
        self.mbs_gc();
    }

    fn drop_session(&mut self, _now_us: u64, up_seid: u64) -> Option<Session> {
        let s = self.sessions.remove(&up_seid)?;
        self.by_cp.remove(&(s.cp_node, s.cp_seid));
        if let Some(a) = s.ue_v4 {
            self.ue_v4_in_use.remove(&a);
        }
        if let Some(a) = s.ue_v6 {
            self.ue_v6_in_use.remove(&v6_index(&self.cfg, a));
        }
        self.stats.sessions_deleted += 1;
        Some(s)
    }

    // ---- UE IP pool ----

    fn alloc_v4(&mut self, up_seid: u64) -> Option<Ipv4Addr> {
        let (net, len) = self.cfg.pool_v4;
        let base = u32::from(net) & (u32::MAX << (32 - u32::from(len.min(32))));
        let hosts = if len >= 31 { 1 } else { (1u64 << (32 - u32::from(len))) - 2 };
        (1..=hosts).map(|i| Ipv4Addr::from(base + i as u32)).find(|a| !self.ue_v4_in_use.contains_key(a)).inspect(|a| {
            self.ue_v4_in_use.insert(*a, up_seid);
        })
    }

    fn alloc_v6(&mut self, up_seid: u64) -> Option<Ipv6Addr> {
        let (net, len) = self.cfg.pool_v6?;
        let slots = 1u64 << (64 - u32::from(len.min(64))).min(20);
        if let Some(i) = (0..slots).find(|i| !self.ue_v6_in_use.contains_key(i)) {
            self.ue_v6_in_use.insert(i, up_seid);
            let base = u128::from(net) & (u128::MAX << (128 - u32::from(len)));
            return Some(Ipv6Addr::from(base | (u128::from(i) << 64)));
        }
        // the delegated pool is used up: the operator pool it replaced
        let (net, len) = self.cfg.pool_v6_overflow?;
        let slots = 1u64 << (64 - u32::from(len.min(64))).min(20);
        let i = (0..slots).find(|i| !self.ue_v6_in_use.contains_key(&(V6_OVERFLOW | i)))?;
        self.ue_v6_in_use.insert(V6_OVERFLOW | i, up_seid);
        let base = u128::from(net) & (u128::MAX << (128 - u32::from(len)));
        Some(Ipv6Addr::from(base | (u128::from(i) << 64)))
    }

    // ---- session establishment ----

    fn fail(&self, mt: u8, seq: u32, cp_seid: u64, cause: u8, off: Option<u16>) -> Vec<u8> {
        SessionResponse { offending_ie: off, ..SessionResponse::rejected(cause) }.encode(mt, seq, cp_seid, self.cfg.n4_addr)
    }

    fn establish(&mut self, now_us: u64, from: Ipv4Addr, m: &PfcpMessage) -> Vec<u8> {
        let seq = m.sequence_number;
        let mt = MT_SESSION_ESTABLISHMENT_RESPONSE;
        let cp_seid_hint = find(&m.information_elements, IE_F_SEID).and_then(|i| parse_f_seid(i).ok()).map_or(0, |x| x.0);
        let req = match SessionEstablishment::decode(m) {
            Ok(r) => r,
            Err(RuleError::Missing(w)) => {
                let off = match w {
                    "Node ID" => IE_NODE_ID,
                    "CP F-SEID" => IE_F_SEID,
                    "PDR ID" => IE_PDR_ID,
                    "PDI" => IE_PDI,
                    "FAR ID" => IE_FAR_ID,
                    _ => 0,
                };
                return self.fail(mt, seq, cp_seid_hint, CAUSE_MANDATORY_IE_MISSING, (off != 0).then_some(off));
            }
            Err(_) => return self.fail(mt, seq, cp_seid_hint, CAUSE_MANDATORY_IE_INCORRECT, None),
        };
        if !self.assocs.contains_key(&from) {
            return self.fail(mt, seq, req.cp_seid, CAUSE_NO_ESTABLISHED_ASSOCIATION, None);
        }
        if self.by_cp.contains_key(&(from, req.cp_seid)) {
            return self.fail(mt, seq, req.cp_seid, CAUSE_REJECTED, Some(IE_F_SEID));
        }
        let up_seid = self.next_seid;
        let mut s = Session {
            cp_node: from,
            cp_seid: req.cp_seid,
            cp_addr: req.cp_addr,
            pdrs: BTreeMap::new(),
            fars: BTreeMap::new(),
            qers: BTreeMap::new(),
            urrs: BTreeMap::new(),
            bars: BTreeMap::new(),
            mars: BTreeMap::new(),
            teids: BTreeMap::new(),
            ue_v4: None,
            ue_v6: None,
            ue_v6_len: 64,
            framed: Vec::new(),
            buffer: VecDeque::new(),
            notified: false,
            created_us: now_us,
        };
        self.next_seid += 1;
        // GBR admission first: the rules fail as a whole.
        if let Err(id) = self.admit_gbr(None, &req.rules.qers, &[]) {
            self.next_seid -= 1;
            return SessionResponse { failed_rule_id: Some((3, id)), ..SessionResponse::rejected(CAUSE_RULE_FAILURE) }.encode(mt, seq, req.cp_seid, self.cfg.n4_addr);
        }
        let mut created = Vec::new();
        match self.install(now_us, up_seid, &mut s, req.rules, &mut created) {
            Ok(()) => {}
            Err((cause, off)) => {
                self.release_alloc(up_seid, &s);
                return SessionResponse { offending_ie: off, ..SessionResponse::rejected(cause) }.encode(mt, seq, req.cp_seid, self.cfg.n4_addr);
            }
        }
        self.by_cp.insert((from, req.cp_seid), up_seid);
        self.sessions.insert(up_seid, s);
        self.stats.sessions_established += 1;
        let cp_seid = req.cp_seid;
        SessionResponse { up_fseid: Some((up_seid, self.cfg.n4_addr)), created_pdrs: created, ..SessionResponse::ok() }.encode(mt, seq, cp_seid, self.cfg.n4_addr)
    }

    fn release_alloc(&mut self, up_seid: u64, s: &Session) {
        if let Some(a) = s.ue_v4 {
            if self.ue_v4_in_use.get(&a) == Some(&up_seid) {
                self.ue_v4_in_use.remove(&a);
            }
        }
        if let Some(a) = s.ue_v6 {
            self.ue_v6_in_use.remove(&v6_index(&self.cfg, a));
        }
    }

    /// Add the Create* rules to `s` (used by establishment and modification).
    fn install(&mut self, now_us: u64, up_seid: u64, s: &mut Session, rules: Rules, created: &mut Vec<CreatedPdr>) -> Result<(), (u8, Option<u16>)> {
        for f in rules.fars {
            if s.fars.insert(f.id, f).is_some() {
                return Err((CAUSE_REJECTED, Some(IE_CREATE_FAR)));
            }
        }
        for b in rules.bars {
            s.bars.insert(b.id, b);
        }
        for m in rules.mars {
            s.mars.insert(m.id, m);
        }
        for q in rules.qers {
            let st = qer_state(&q);
            if s.qers.insert(q.id, st).is_some() {
                return Err((CAUSE_REJECTED, Some(IE_CREATE_QER)));
            }
        }
        for u in rules.urrs {
            let periodic = (u.triggers.unwrap_or(0) & TRG_PERIO != 0).then(|| u.measurement_period.map(|p| now_us + u64::from(p) * 1_000_000)).flatten();
            if s.urrs.insert(u.id, UrrState { def: u, c: Counters::default(), start_us: now_us, first_us: None, last_us: None, seqn: 0, next_periodic_us: periodic }).is_some() {
                return Err((CAUSE_REJECTED, Some(IE_CREATE_URR)));
            }
        }
        let mut chosen: BTreeMap<u8, u32> = BTreeMap::new();
        for mut p in rules.pdrs {
            if s.pdrs.contains_key(&p.id) {
                return Err((CAUSE_REJECTED, Some(IE_CREATE_PDR)));
            }
            let mut cp = CreatedPdr { pdr_id: p.id, ..Default::default() };
            if let Some(pdi) = p.pdi.as_mut() {
                if let (Some(ft), Some(mbs)) = (pdi.f_teid.as_mut(), pdi.mbs_session_id.as_ref()) {
                    // N19mb DL PDR (5.34.3.2): the MBS session's one tunnel, allocated by the first associated PDU session
                    if pdi.source_interface != IFACE_CORE {
                        return Err((CAUSE_RULE_FAILURE, Some(IE_SOURCE_INTERFACE)));
                    }
                    let teid = match (self.mbs_tunnels.get(mbs), ft.choose) {
                        (Some(t), _) => *t,
                        (None, true) => {
                            let t = self.next_teid;
                            self.next_teid += 1;
                            t
                        }
                        (None, false) => ft.teid,
                    };
                    self.mbs_tunnels.insert(mbs.clone(), teid);
                    *ft = FTeid::given(teid, self.cfg.n3_addr);
                } else if let Some(ft) = pdi.f_teid.as_mut() {
                    if ft.choose {
                        if !ft.want_v4 || ft.want_v6 {
                            return Err((CAUSE_INVALID_F_TEID_ALLOCATION, Some(IE_F_TEID)));
                        }
                        let teid = match ft.choose_id.and_then(|id| chosen.get(&id).copied()) {
                            Some(t) => t,
                            None => {
                                let t = self.next_teid;
                                self.next_teid += 1;
                                if let Some(id) = ft.choose_id {
                                    chosen.insert(id, t);
                                }
                                t
                            }
                        };
                        *ft = FTeid::given(teid, self.cfg.n3_addr);
                        cp.local_f_teid = Some(ft.clone());
                    }
                    s.teids.insert(p.id, ft.teid);
                }
                if let Some(ue) = pdi.ue_ip.as_mut() {
                    if ue.choose_v4 {
                        let a = match s.ue_v4 {
                            Some(a) => a,
                            None => self.alloc_v4(up_seid).ok_or((CAUSE_ALL_DYNAMIC_ADDRESSES_OCCUPIED, Some(IE_UE_IP_ADDRESS)))?,
                        };
                        s.ue_v4 = Some(a);
                        ue.choose_v4 = false;
                        ue.v4 = Some(a);
                        cp.ue_ips.push(UeIp { v4: Some(a), ..Default::default() });
                    }
                    if ue.choose_v6 {
                        let a = match s.ue_v6 {
                            Some(a) => a,
                            None => self.alloc_v6(up_seid).ok_or((CAUSE_ALL_DYNAMIC_ADDRESSES_OCCUPIED, Some(IE_UE_IP_ADDRESS)))?,
                        };
                        s.ue_v6 = Some(a);
                        ue.choose_v6 = false;
                        ue.v6 = Some(a);
                        ue.prefix_len = Some(64);
                        cp.ue_ips.push(UeIp { v6: Some(a), prefix_len: Some(64), ..Default::default() });
                    }
                    if let Some(a) = ue.v4 {
                        if s.ue_v4.is_none() {
                            if self.ue_v4_in_use.get(&a).is_some_and(|o| *o != up_seid) {
                                return Err((CAUSE_REJECTED, Some(IE_UE_IP_ADDRESS)));
                            }
                            self.ue_v4_in_use.insert(a, up_seid);
                            s.ue_v4 = Some(a);
                        }
                    }
                    if let Some(a) = ue.v6 {
                        if s.ue_v6.is_none() {
                            self.ue_v6_in_use.insert(v6_index(&self.cfg, a), up_seid);
                            s.ue_v6 = Some(a);
                            s.ue_v6_len = ue.v6_prefix_len();
                        }
                    }
                }
                for r in pdi.framed_routes.iter().chain(pdi.framed_ipv6_routes.iter()) {
                    match parse_framed_route(r) {
                        Some((net, len)) => {
                            let f = FramedNet { net, len };
                            if !s.framed.contains(&f) {
                                s.framed.push(f);
                            }
                        }
                        None => return Err((CAUSE_RULE_FAILURE, Some(if r.contains(':') { IE_FRAMED_IPV6_ROUTE } else { IE_FRAMED_ROUTE }))),
                    }
                }
            }
            for q in &p.qer_ids {
                if !s.qers.contains_key(q) {
                    return Err((CAUSE_RULE_FAILURE, Some(IE_QER_ID)));
                }
            }
            if p.far_id.is_some_and(|f| !s.fars.contains_key(&f)) {
                return Err((CAUSE_RULE_FAILURE, Some(IE_FAR_ID)));
            }
            s.pdrs.insert(p.id, p);
            if cp.local_f_teid.is_some() || !cp.ue_ips.is_empty() {
                created.push(cp);
            }
        }
        Ok(())
    }

    /// Sum of GBR (kbps) over all sessions' QERs, replaced/added by the given rules.
    fn admit_gbr(&self, session: Option<u64>, add: &[Qer], replaced: &[u32]) -> Result<(), u32> {
        let Some(cap) = self.cfg.gbr_capacity_kbps else { return Ok(()) };
        let mut used = 0u64;
        for (id, s) in &self.sessions {
            for (qid, q) in &s.qers {
                if Some(*id) == session && replaced.contains(qid) {
                    continue;
                }
                if let Some((u, d)) = q.def.gbr_kbps {
                    used += u.max(d);
                }
            }
        }
        for q in add {
            if let Some((u, d)) = q.gbr_kbps {
                used += u.max(d);
                if used > cap {
                    return Err(q.id);
                }
            }
        }
        Ok(())
    }

    // ---- session modification ----

    fn modify(&mut self, now_us: u64, from: Ipv4Addr, m: &PfcpMessage) -> Vec<u8> {
        let mt = MT_SESSION_MODIFICATION_RESPONSE;
        let seq = m.sequence_number;
        let up_seid = m.seid.unwrap_or(0);
        if self.sessions.get(&up_seid).is_none_or(|s| s.cp_node != from) {
            // unknown SEID: the response carries SEID 0 (7.2.2.4.2: session not found)
            return SessionResponse::rejected(CAUSE_SESSION_NOT_FOUND).encode(mt, seq, 0, self.cfg.n4_addr);
        }
        let mut s = self.sessions.remove(&up_seid).unwrap();
        let cp_seid = s.cp_seid;
        let req = match SessionModification::decode(m) {
            Ok(r) => r,
            Err(RuleError::Missing(_)) => {
                self.sessions.insert(up_seid, s);
                return SessionResponse::rejected(CAUSE_MANDATORY_IE_MISSING).encode(mt, seq, cp_seid, self.cfg.n4_addr);
            }
            Err(_) => {
                self.sessions.insert(up_seid, s);
                return SessionResponse::rejected(CAUSE_MANDATORY_IE_INCORRECT).encode(mt, seq, cp_seid, self.cfg.n4_addr);
            }
        };
        // work on a copy so a failing request leaves the session untouched (all-or-nothing)
        let backup = s.clone();
        let tunnels_before = self.mbs_tunnels.clone();
        let mut joined: Vec<Vec<u8>> = req.mbs_n4_control.clone();
        for p in req.create.pdrs.iter().chain(req.update.pdrs.iter()) {
            if let Some(m) = p.pdi.as_ref().and_then(|d| d.mbs_session_id.as_ref()) {
                if !joined.contains(m) {
                    joined.push(m.clone());
                }
            }
        }
        let result = self.apply_modification(now_us, up_seid, &mut s, req, m);
        match result {
            Ok((created, usage)) => {
                self.sessions.insert(up_seid, s);
                self.flush_if_forwarding(now_us, up_seid);
                // MBS Session N4 Information (5.34.3.2): the N19mb DL Tunnel ID of each joined MBS session (NN19DT when new) and
                // N19DTR for each tunnel no PFCP session uses any more
                let mut mbs_n4: Vec<MbsN4Info> = joined
                    .into_iter()
                    .filter_map(|id| {
                        let t = *self.mbs_tunnels.get(&id)?;
                        let flags = if tunnels_before.contains_key(&id) { 0 } else { MBSN4RESP_NN19DT };
                        Some(MbsN4Info { mbs_session_id: id, n19mb: Some(FTeid::given(t, self.cfg.n3_addr)), flags })
                    })
                    .collect();
                mbs_n4.extend(self.mbs_gc());
                SessionResponse { created_pdrs: created, usage_reports: usage, mbs_n4, ..SessionResponse::ok() }.encode(mt, seq, cp_seid, self.cfg.n4_addr)
            }
            Err((cause, off, failed)) => {
                self.mbs_tunnels = tunnels_before;
                self.release_new_alloc(up_seid, &backup, &s);
                self.sessions.insert(up_seid, backup);
                SessionResponse { offending_ie: off, failed_rule_id: failed, ..SessionResponse::rejected(cause) }.encode(mt, seq, cp_seid, self.cfg.n4_addr)
            }
        }
    }

    fn release_new_alloc(&mut self, up_seid: u64, before: &Session, after: &Session) {
        if before.ue_v4 != after.ue_v4 {
            if let Some(a) = after.ue_v4 {
                if self.ue_v4_in_use.get(&a) == Some(&up_seid) {
                    self.ue_v4_in_use.remove(&a);
                }
            }
        }
        if before.ue_v6 != after.ue_v6 {
            if let Some(a) = after.ue_v6 {
                self.ue_v6_in_use.remove(&v6_index(&self.cfg, a));
            }
        }
    }

    #[allow(clippy::type_complexity)]
    fn apply_modification(&mut self, now_us: u64, up_seid: u64, s: &mut Session, req: SessionModification, _m: &PfcpMessage) -> Result<(Vec<CreatedPdr>, Vec<UsageReport>), (u8, Option<u16>, Option<(u8, u32)>)> {
        let mut usage = Vec::new();
        let qref = req.query_reference;
        // PFCPSMReq-Flags DROBU (TS 29.244 V19.6.0 8.2.31 bit 1): drop all packets buffered for the session before the FAR
        // actions of this request apply; buffering restarts and the next first packet gives a new Downlink Data Report
        // (5.2.3.3 / 5.2.4.2: "start buffering any further DL data packets and send a new DL data report").
        if req.flags & 0x01 != 0 {
            self.stats.dropped += s.buffer.len() as u64;
            self.stats.buffered_dropped += s.buffer.len() as u64;
            s.buffer.clear();
            s.notified = false;
        }
        // queries first: report usage as it was before the modification takes effect (5.2.2.3)
        let query_all = req.flags & 0x04 != 0; // QAURR
        let queries: Vec<u32> = if query_all { s.urrs.keys().copied().collect() } else { req.query_urrs.clone() };
        for id in queries {
            let Some(u) = s.urrs.get_mut(&id) else { return Err((CAUSE_RULE_FAILURE, Some(IE_QUERY_URR), Some((2, id)))) };
            let mut r = make_report(&self.cfg, u, now_us, TRG_IMMER);
            r.query_urr_reference = qref;
            usage.push(r);
        }
        // removals
        for id in &req.remove_pdrs {
            if s.pdrs.remove(id).is_none() {
                return Err((CAUSE_RULE_FAILURE, Some(IE_REMOVE_PDR), Some((0, u32::from(*id)))));
            }
            s.teids.remove(id);
        }
        for id in &req.remove_fars {
            if s.pdrs.values().any(|p| p.far_id == Some(*id)) || s.fars.remove(id).is_none() {
                return Err((CAUSE_RULE_FAILURE, Some(IE_REMOVE_FAR), Some((1, *id))));
            }
        }
        for id in &req.remove_urrs {
            match s.urrs.remove(id) {
                Some(mut u) => usage.push(make_report(&self.cfg, &mut u, now_us, TRG_TERMR)),
                None => return Err((CAUSE_RULE_FAILURE, Some(IE_REMOVE_URR), Some((2, *id)))),
            }
            for p in s.pdrs.values_mut() {
                p.urr_ids.retain(|x| x != id);
            }
        }
        for id in &req.remove_qers {
            if s.qers.remove(id).is_none() {
                return Err((CAUSE_RULE_FAILURE, Some(IE_REMOVE_QER), Some((3, *id))));
            }
            for p in s.pdrs.values_mut() {
                p.qer_ids.retain(|x| x != id);
            }
        }
        for id in &req.remove_bars {
            s.bars.remove(id);
        }
        // GBR admission for new / changed QERs
        let changed: Vec<u32> = req.update.qers.iter().map(|q| q.id).collect();
        let mut gbr_add: Vec<Qer> = req.create.qers.clone();
        for q in &req.update.qers {
            let mut merged = s.qers.get(&q.id).map(|x| x.def.clone()).unwrap_or_default();
            merge_qer(&mut merged, q);
            gbr_add.push(merged);
        }
        // admission counts the session's other QERs as stored in `self.sessions` (this session was taken out), so add them
        let mut extra = 0u64;
        if self.cfg.gbr_capacity_kbps.is_some() {
            for (qid, q) in &s.qers {
                if !changed.contains(qid) {
                    if let Some((u, d)) = q.def.gbr_kbps {
                        extra += u.max(d);
                    }
                }
            }
        }
        if let Some(cap) = self.cfg.gbr_capacity_kbps {
            let others: u64 = self.sessions.values().flat_map(|x| x.qers.values()).filter_map(|q| q.def.gbr_kbps).map(|(u, d)| u.max(d)).sum();
            let mut used = others + extra;
            for q in &gbr_add {
                if let Some((u, d)) = q.gbr_kbps {
                    used += u.max(d);
                    if used > cap {
                        return Err((CAUSE_RULE_FAILURE, Some(IE_CREATE_QER), Some((3, q.id))));
                    }
                }
            }
        }
        // updates
        for q in req.update.qers {
            let Some(st) = s.qers.get_mut(&q.id) else { return Err((CAUSE_RULE_FAILURE, Some(IE_UPDATE_QER), Some((3, q.id)))) };
            merge_qer(&mut st.def, &q);
            apply_qer_def(st);
        }
        for u in req.update.urrs {
            let Some(st) = s.urrs.get_mut(&u.id) else { return Err((CAUSE_RULE_FAILURE, Some(IE_UPDATE_URR), Some((2, u.id)))) };
            if u.method.is_some() {
                st.def.method = u.method;
            }
            if u.triggers.is_some() {
                st.def.triggers = u.triggers;
            }
            if u.volume_threshold.is_some() {
                st.def.volume_threshold = u.volume_threshold;
            }
            if u.time_threshold.is_some() {
                st.def.time_threshold = u.time_threshold;
            }
            if u.measurement_period.is_some() {
                st.def.measurement_period = u.measurement_period;
                st.next_periodic_us = (st.def.triggers.unwrap_or(0) & TRG_PERIO != 0).then(|| now_us + u64::from(u.measurement_period.unwrap()) * 1_000_000);
            }
        }
        for b in req.update.bars {
            s.bars.insert(b.id, b);
        }
        for f in req.update.fars {
            let Some(cur) = s.fars.get_mut(&f.id) else { return Err((CAUSE_RULE_FAILURE, Some(IE_UPDATE_FAR), Some((1, f.id)))) };
            if f.apply_action.is_some() {
                cur.apply_action = f.apply_action;
            }
            if let Some(fw) = f.fwd {
                let t = cur.fwd.get_or_insert_with(Fwd::default);
                if fw.dest_interface.is_some() {
                    t.dest_interface = fw.dest_interface;
                }
                if fw.network_instance.is_some() {
                    t.network_instance = fw.network_instance;
                }
                if fw.ohc.is_some() {
                    t.ohc = fw.ohc;
                }
                // 5.4.13: the CP function changes the marking by changing the IE in the FAR
                if fw.tlm.is_some() {
                    t.tlm = fw.tlm;
                }
            }
            if f.bar_id.is_some() {
                cur.bar_id = f.bar_id;
            }
            s.notified = false;
        }
        for p in req.update.pdrs {
            let Some(cur) = s.pdrs.get_mut(&p.id) else { return Err((CAUSE_RULE_FAILURE, Some(IE_UPDATE_PDR), Some((0, u32::from(p.id))))) };
            if p.precedence.is_some() {
                cur.precedence = p.precedence;
            }
            if let Some(pdi) = p.pdi {
                cur.pdi = Some(pdi);
            }
            if p.far_id.is_some() {
                cur.far_id = p.far_id;
            }
            if !p.urr_ids.is_empty() {
                cur.urr_ids = p.urr_ids;
            }
            if !p.qer_ids.is_empty() {
                cur.qer_ids = p.qer_ids;
            }
            if p.outer_header_removal.is_some() {
                cur.outer_header_removal = p.outer_header_removal;
            }
        }
        // creates
        let mut created = Vec::new();
        self.install(now_us, up_seid, s, req.create, &mut created).map_err(|(c, o)| (c, o, None))?;
        // referential integrity after all changes
        for p in s.pdrs.values() {
            if p.far_id.is_some_and(|f| !s.fars.contains_key(&f)) {
                return Err((CAUSE_RULE_FAILURE, Some(IE_FAR_ID), Some((1, p.far_id.unwrap()))));
            }
            if let Some(q) = p.qer_ids.iter().find(|q| !s.qers.contains_key(q)) {
                return Err((CAUSE_RULE_FAILURE, Some(IE_QER_ID), Some((3, *q))));
            }
            if let Some(u) = p.urr_ids.iter().find(|u| !s.urrs.contains_key(u)) {
                return Err((CAUSE_RULE_FAILURE, Some(IE_URR_ID), Some((2, *u))));
            }
        }
        let _ = up_seid;
        Ok((created, usage))
    }

    fn delete(&mut self, now_us: u64, from: Ipv4Addr, m: &PfcpMessage) -> Vec<u8> {
        let mt = MT_SESSION_DELETION_RESPONSE;
        let seq = m.sequence_number;
        let up_seid = m.seid.unwrap_or(0);
        if self.sessions.get(&up_seid).is_none_or(|s| s.cp_node != from) {
            return SessionResponse::rejected(CAUSE_SESSION_NOT_FOUND).encode(mt, seq, 0, self.cfg.n4_addr);
        }
        let mut s = self.drop_session(now_us, up_seid).unwrap();
        let usage: Vec<UsageReport> = s.urrs.values_mut().map(|u| make_report(&self.cfg, u, now_us, TRG_TERMR)).collect();
        let mbs_n4 = self.mbs_gc();
        SessionResponse { usage_reports: usage, mbs_n4, ..SessionResponse::ok() }.encode(mt, seq, s.cp_seid, self.cfg.n4_addr)
    }

    /// Remove the N19mb tunnels no PDR refers to any more; their MBS Session N4 Information with N19DTR (5.34.3.2).
    fn mbs_gc(&mut self) -> Vec<MbsN4Info> {
        let used: Vec<Vec<u8>> = self.sessions.values().flat_map(|s| s.pdrs.values().filter_map(|p| p.pdi.as_ref()?.mbs_session_id.clone())).collect();
        let gone: Vec<Vec<u8>> = self.mbs_tunnels.keys().filter(|k| !used.contains(k)).cloned().collect();
        gone.into_iter()
            .map(|id| {
                self.mbs_tunnels.remove(&id);
                MbsN4Info { mbs_session_id: id, n19mb: None, flags: MBSN4RESP_N19DTR }
            })
            .collect()
    }

    /// Whether `teid` is the local TEID of an N19mb DL tunnel (checked before the N3 uplink tables: same GTP-U port).
    pub fn is_n19mb_teid(&self, teid: u32) -> bool {
        self.mbs_tunnels.values().any(|t| *t == teid)
    }

    /// N19mb DL tunnels (MBS Session Identifier, local TEID).
    pub fn n19mb_tunnels(&self) -> Vec<(Vec<u8>, u32)> {
        self.mbs_tunnels.iter().map(|(k, v)| (k.clone(), *v)).collect()
    }

    /// One MBS data packet from the MB-UPF on an N19mb tunnel (GTP-U decapsulated by the caller): one copy into every PDU
    /// session associated with the MBS session, through that session's DL PDR (multicast QFI), QER (associated QFI) and FAR
    /// (5.34.3.2). Sessions whose PDR has no forwarding FAR show up as `Dropped`.
    pub fn n19mb(&mut self, now_us: u64, teid: u32, qfi: Option<u8>, packet: &[u8]) -> Vec<DpOut> {
        let Some(k) = packet_key(packet) else { return vec![self.drop(DropReason::BadPacket)] };
        let Some(mbs) = self.mbs_tunnels.iter().find(|(_, t)| **t == teid).map(|(m, _)| m.clone()) else { return vec![self.drop(DropReason::NoPdr)] };
        let ids: Vec<u64> = self.sessions.iter().filter(|(_, s)| s.pdrs.values().any(|p| p.pdi.as_ref().and_then(|d| d.mbs_session_id.as_ref()) == Some(&mbs))).map(|(id, _)| *id).collect();
        ids.into_iter().map(|id| self.process(now_us, id, false, Some(teid), qfi, k, packet.to_vec())).collect()
    }

    // ---- reports ----

    fn on_report_response(&mut self, now_us: u64, from: Ipv4Addr, m: &PfcpMessage) {
        let Some(id) = m.seid.filter(|id| self.sessions.get(id).is_some_and(|s| s.cp_node == from)) else { return };
        // an Update BAR may adjust buffering parameters
        if let Some(b) = find(&m.information_elements, IE_UPDATE_BAR_SRR).and_then(|i| Bar::decode(i).ok()) {
            if let Some(s) = self.sessions.get_mut(&id) {
                s.bars.insert(b.id, b);
            }
        }
        let _ = now_us;
    }

    /// Periodic work: URR periodic / time-threshold reports.
    pub fn tick(&mut self, now_us: u64) {
        let ids: Vec<u64> = self.sessions.keys().copied().collect();
        for id in ids {
            let mut reports = Vec::new();
            {
                let cfg = self.cfg.clone();
                let s = self.sessions.get_mut(&id).unwrap();
                for u in s.urrs.values_mut() {
                    let periodic_due = u.next_periodic_us.is_some_and(|t| now_us >= t);
                    let time_due = u.def.time_threshold.is_some_and(|t| u.first_us.is_some() && now_us.saturating_sub(u.start_us) >= u64::from(t) * 1_000_000);
                    if periodic_due {
                        reports.push(make_report(&cfg, u, now_us, TRG_PERIO));
                        u.next_periodic_us = u.def.measurement_period.map(|p| now_us + u64::from(p) * 1_000_000);
                    } else if time_due && u.def.triggers.unwrap_or(0) & TRG_TIMTH != 0 {
                        reports.push(make_report(&cfg, u, now_us, TRG_TIMTH));
                    }
                }
            }
            if !reports.is_empty() {
                self.send_usage_report(id, reports);
            }
        }
    }

    fn send_usage_report(&mut self, up_seid: u64, usage: Vec<UsageReport>) {
        let Some(s) = self.sessions.get(&up_seid) else { return };
        let (to, cp_seid) = (s.cp_node, s.cp_seid);
        let seq = self.seq();
        let b = SessionReport { dl_data: None, usage }.encode(seq, cp_seid);
        self.stats.reports_sent += 1;
        self.send(to, b);
    }

    // ---- user plane ----

    fn pick_pdr(&self, s: &Session, uplink: bool, teid: Option<u32>, qfi: Option<u8>, k: &PacketKey) -> Option<u16> {
        let ue = (s.ue_v4, s.ue_v6);
        s.pdrs
            .values()
            .filter(|p| {
                let Some(pdi) = &p.pdi else { return false };
                if (pdi.source_interface == IFACE_ACCESS) != uplink {
                    return false;
                }
                if uplink {
                    match (&pdi.f_teid, teid) {
                        (Some(f), Some(t)) if f.teid == t => {}
                        _ => return false,
                    }
                    if let (Some(want), Some(got)) = (pdi.qfi, qfi) {
                        if want != got {
                            return false;
                        }
                    } else if pdi.qfi.is_some() && qfi.is_none() {
                        return false;
                    }
                    // the UE source address must be the session's (anti-spoofing, 5.8.2.x), incl. its framed routes
                    if !s.covers(k.src) {
                        return false;
                    }
                } else if let Some(t) = teid {
                    // N19mb (5.34.3.2): only the DL PDRs of that MBS session's tunnel; the destination is the multicast group, not
                    // the UE
                    if pdi.mbs_session_id.is_none() || pdi.f_teid.as_ref().map(|f| f.teid) != Some(t) {
                        return false;
                    }
                    if let (Some(want), Some(got)) = (pdi.qfi, qfi) {
                        if want != got {
                            return false;
                        }
                    }
                } else if pdi.mbs_session_id.is_some() || !s.covers(k.dst) {
                    return false;
                }
                if !pdi.sdf_filters.is_empty() {
                    let m = pdi.sdf_filters.iter().filter_map(|t| parse_ip_filter(t)).any(|f| f.matches(k, !uplink, ue));
                    if !m {
                        return false;
                    }
                }
                true
            })
            .min_by_key(|p| p.precedence.unwrap_or(u32::MAX))
            .map(|p| p.id)
    }

    /// One uplink packet received on N3 (GTP-U already decapsulated by the caller).
    pub fn uplink(&mut self, now_us: u64, teid: u32, qfi: Option<u8>, packet: &[u8]) -> DpOut {
        let Some(k) = packet_key(packet) else { return self.drop(DropReason::BadPacket) };
        let Some(id) = self.sessions.iter().find(|(_, s)| s.teids.values().any(|t| *t == teid)).map(|(id, _)| *id) else { return self.drop(DropReason::NoPdr) };
        if let Some(out) = self.dhcp6(id, packet) {
            return out;
        }
        if let Some(out) = self.router_solicitation(id, packet) {
            return out;
        }
        if let Some(out) = self.lan_local_switch(id, &k, packet) {
            return out;
        }
        self.process(now_us, id, true, Some(teid), qfi, k, packet.to_vec())
    }

    /// 5G-LAN VN group name of `s` (from the UL FAR's `network_instance = "5glan-..."`, TS 23.501 5.29).
    fn vn_group_of(s: &Session) -> Option<&str> {
        s.fars
            .values()
            .filter_map(|f| f.fwd.as_ref()?.network_instance.as_deref())
            .find(|ni| ni.starts_with("5glan-"))
    }

    fn dl_tunnel_of(s: &Session) -> Option<(Ipv4Addr, u32, u8)> {
        s.pdrs
            .values()
            .filter(|p| p.pdi.as_ref().is_some_and(|d| d.source_interface == IFACE_CORE))
            .min_by_key(|p| p.precedence.unwrap_or(u32::MAX))
            .and_then(|p| {
                let far = s.fars.get(&p.far_id?)?;
                let o = far.fwd.as_ref()?.ohc.as_ref()?;
                let qfi = p.qer_ids.iter().find_map(|q| s.qers.get(q).and_then(|x| x.def.qfi)).unwrap_or(1);
                Some((o.addr?, o.teid, qfi))
            })
    }

    /// 3GPP TS 23.501 5.29.4: UPF local switching for 5G-LAN IPv6 VN groups.
    /// Switches member-to-member packets directly down the peer's N3 tunnel without traversing N6,
    /// and answers ICMPv6 Echo Requests to the VN-group virtual gateway (`2001:db8:5a::1`).
    fn lan_local_switch(&mut self, src_seid: u64, k: &PacketKey, packet: &[u8]) -> Option<DpOut> {
        let group = Self::vn_group_of(self.sessions.get(&src_seid)?)?.to_string();
        // 1. Direct UE-to-UE local switch within the same 5G-LAN VN group
        if let Some((&peer_seid, peer_s)) = self
            .sessions
            .iter()
            .find(|(&id, s)| id != src_seid && Self::vn_group_of(s) == Some(group.as_str()) && s.covers(k.dst))
        {
            if let Some((peer, teid, qfi)) = Self::dl_tunnel_of(peer_s) {
                self.stats.lan_local_switched += 1;
                return Some(DpOut::ToN3 { up_seid: peer_seid, peer, teid, qfi, tos: 0, packet: packet.to_vec() });
            }
        }
        // 2. Virtual 5G-LAN VN-group gateway echo (`2001:db8:5a::1`) for liveness & RTT verification
        const LAN_GW: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x005a, 0, 0, 0, 0, 1);
        if k.dst == IpAddr::V6(LAN_GW) && packet.len() >= 48 && (packet[0] >> 4) == 6 && packet[6] == 58 && packet[40] == 128 {
            let mut reply = packet.to_vec();
            let src_ip = &packet[8..24];
            let dst_ip = &packet[24..40];
            reply[8..24].copy_from_slice(dst_ip);
            reply[24..40].copy_from_slice(src_ip);
            reply[40] = 129; // Echo Reply
            reply[42] = 0;
            reply[43] = 0;
            let icmp = &reply[40..];
            let mut sum: u32 = 0;
            for chunk in reply[8..40].chunks(2) {
                sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
            }
            sum += icmp.len() as u32;
            sum += 58u32;
            let mut i = 0;
            while i + 1 < icmp.len() {
                sum += u32::from(u16::from_be_bytes([icmp[i], icmp[i + 1]]));
                i += 2;
            }
            if i < icmp.len() {
                sum += u32::from(icmp[i]) << 8;
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let csum = !(sum as u16);
            reply[42..44].copy_from_slice(&csum.to_be_bytes());
            if let Some((peer, teid, qfi)) = Self::dl_tunnel_of(self.sessions.get(&src_seid)?) {
                self.stats.lan_local_switched += 1;
                return Some(DpOut::ToN3 { up_seid: src_seid, peer, teid, qfi, tos: 0, packet: reply });
            }
        }
        None
    }

    /// 3GPP TS 23.501 5.29.4: L2 Ethernet 5G-LAN local switch (MAC learning + unicast/broadcast/multicast flooding).
    pub fn uplink_ethernet(&mut self, teid: u32, frame: &[u8]) -> Vec<DpOut> {
        if frame.len() < 14 {
            return Vec::new();
        }
        let Some(src_seid) = self.sessions.iter().find(|(_, s)| s.teids.values().any(|t| *t == teid)).map(|(id, _)| *id) else {
            return Vec::new();
        };
        let Some(group) = self.sessions.get(&src_seid).and_then(Self::vn_group_of).map(str::to_string) else {
            return Vec::new();
        };
        let dst_mac: [u8; 6] = frame[0..6].try_into().unwrap();
        let src_mac: [u8; 6] = frame[6..12].try_into().unwrap();
        self.lan_macs.insert((group.clone(), src_mac), src_seid);
        let broadcast = (dst_mac[0] & 1) != 0;
        let target = if broadcast { None } else { self.lan_macs.get(&(group.clone(), dst_mac)).copied() };
        let mut out = Vec::new();
        for (&peer_seid, peer_s) in &self.sessions {
            if peer_seid == src_seid || Self::vn_group_of(peer_s) != Some(group.as_str()) {
                continue;
            }
            if let Some(t) = target {
                if peer_seid != t {
                    continue;
                }
            }
            if let Some((peer, dl_teid, qfi)) = Self::dl_tunnel_of(peer_s) {
                self.stats.lan_local_switched += 1;
                out.push(DpOut::ToN3 { up_seid: peer_seid, peer, teid: dl_teid, qfi, tos: 0, packet: frame.to_vec() });
            }
        }
        out
    }

    /// DHCPv6 from the UE of a session with a delegated prefix (IPv6D, shorter than /64): answered here from the N4 state
    /// (`dhcp6`, docs/core-network.md 15.3 deviation) and sent down the session's DL tunnel.
    fn dhcp6(&mut self, up_seid: u64, packet: &[u8]) -> Option<DpOut> {
        let s = self.sessions.get(&up_seid)?;
        let prefix = s.ue_v6.filter(|_| s.ue_v6_len < 64)?;
        crate::dhcp6::client_message(packet)?;
        let sp = crate::dhcp6::SessionPrefix { prefix, len: s.ue_v6_len, default64: prefix };
        let reply = crate::dhcp6::answer_packet(&self.cfg.dhcp6, &sp, packet)?;
        let (peer, teid, qfi) = s.pdrs.values().filter(|p| p.pdi.as_ref().is_some_and(|d| d.source_interface == IFACE_CORE)).min_by_key(|p| p.precedence.unwrap_or(u32::MAX)).and_then(|p| {
            let far = s.fars.get(&p.far_id?)?;
            let o = far.fwd.as_ref()?.ohc.as_ref()?;
            let qfi = p.qer_ids.iter().find_map(|q| s.qers.get(q).and_then(|x| x.def.qfi)).unwrap_or(1);
            Some((o.addr?, o.teid, qfi))
        })?;
        self.stats.dhcp6_replies += 1;
        Some(DpOut::ToN3 { up_seid, peer, teid, qfi, tos: 0, packet: reply })
    }

    /// Router Solicitation from the UE of a /64 session (TS 23.501 5.8.2.2.3): answered here with the session's prefix and sent down
    /// the session's DL tunnel, like the DHCPv6 answer; it never leaves through N6 (a link-local packet is not routed).
    fn router_solicitation(&mut self, up_seid: u64, packet: &[u8]) -> Option<DpOut> {
        crate::ra::solicitation_source(packet)?;
        let s = self.sessions.get(&up_seid)?;
        let prefix = s.ue_v6.filter(|_| s.ue_v6_len == 64)?;
        let ra = crate::ra::advertisement_for(packet, prefix)?;
        let (peer, teid, qfi) = s.pdrs.values().filter(|p| p.pdi.as_ref().is_some_and(|d| d.source_interface == IFACE_CORE)).min_by_key(|p| p.precedence.unwrap_or(u32::MAX)).and_then(|p| {
            let far = s.fars.get(&p.far_id?)?;
            let o = far.fwd.as_ref()?.ohc.as_ref()?;
            let qfi = p.qer_ids.iter().find_map(|q| s.qers.get(q).and_then(|x| x.def.qfi)).unwrap_or(1);
            Some((o.addr?, o.teid, qfi))
        })?;
        self.stats.router_advertisements += 1;
        Some(DpOut::ToN3 { up_seid, peer, teid, qfi, tos: 0, packet: ra })
    }

    /// One downlink packet received on N6.
    pub fn downlink(&mut self, now_us: u64, packet: &[u8]) -> DpOut {
        let Some(k) = packet_key(packet) else { return self.drop(DropReason::BadPacket) };
        let id = self.sessions.iter().find(|(_, s)| s.covers(k.dst));
        let Some((id, _)) = id.map(|(i, s)| (*i, s.cp_seid)) else { return self.drop(DropReason::NoPdr) };
        self.process(now_us, id, false, None, None, k, packet.to_vec())
    }

    fn drop(&mut self, reason: DropReason) -> DpOut {
        self.stats.dropped += 1;
        DpOut::Dropped { reason }
    }

    fn process(&mut self, now_us: u64, up_seid: u64, uplink: bool, teid: Option<u32>, qfi: Option<u8>, k: PacketKey, packet: Vec<u8>) -> DpOut {
        let pdr_id = {
            let s = &self.sessions[&up_seid];
            match self.pick_pdr(s, uplink, teid, qfi, &k) {
                Some(p) => p,
                None => return self.drop(DropReason::NoPdr),
            }
        };
        self.apply_pdr(now_us, up_seid, pdr_id, uplink, qfi, packet, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_pdr(&mut self, now_us: u64, up_seid: u64, pdr_id: u16, uplink: bool, qfi: Option<u8>, packet: Vec<u8>, from_buffer: bool) -> DpOut {
        let cfg = self.cfg.clone();
        let mut notify: Option<DlDataReport> = None;
        let mut reports: Vec<UsageReport> = Vec::new();
        let out;
        {
            let s = self.sessions.get_mut(&up_seid).unwrap();
            let pdr = s.pdrs[&pdr_id].clone();
            let Some(far) = pdr.far_id.and_then(|f| s.fars.get(&f)).cloned() else {
                self.stats.dropped += 1;
                return DpOut::Dropped { reason: DropReason::NoFar };
            };
            let act = far.apply_action.unwrap_or(ACT_DROP);
            if act & ACT_DROP != 0 && act & ACT_FORW == 0 && act & ACT_BUFF == 0 {
                self.stats.dropped += 1;
                return DpOut::Dropped { reason: DropReason::FarDrop };
            }
            // buffering happens before QoS enforcement (the packet is enforced when released)
            if act & ACT_BUFF != 0 {
                if s.buffer.len() >= cfg.max_buffered_packets.min(s.bars.get(&far.bar_id.unwrap_or(0)).and_then(|b| b.suggested_packets).map_or(usize::MAX, usize::from)) {
                    self.stats.dropped += 1;
                    return DpOut::Dropped { reason: DropReason::BufferFull };
                }
                s.buffer.push_back(Buffered { pdr_id, qfi, packet });
                if act & ACT_NOCP != 0 && !s.notified {
                    s.notified = true;
                    notify = Some(DlDataReport { pdr_ids: vec![pdr_id], qfi: vec![qfi.or(pdr.pdi.as_ref().and_then(|p| p.qfi))] });
                }
                out = DpOut::Buffered { up_seid };
            } else {
                // QER enforcement (every referenced QER must pass)
                let len = packet.len();
                for qid in &pdr.qer_ids {
                    let q = s.qers.get_mut(qid).unwrap();
                    let (closed, pol) = if uplink { (q.gate_ul_closed, &mut q.ul) } else { (q.gate_dl_closed, &mut q.dl) };
                    if closed {
                        self.stats.dropped += 1;
                        return DpOut::Dropped { reason: DropReason::GateClosed };
                    }
                    if !pol.admit(now_us, len) {
                        self.stats.dropped += 1;
                        return DpOut::Dropped { reason: DropReason::RateLimited };
                    }
                }
                // usage measurement counts packets that passed enforcement
                for uid in &pdr.urr_ids {
                    let u = s.urrs.get_mut(uid).unwrap();
                    if uplink {
                        u.c.ul_bytes += len as u64;
                        u.c.ul_pkts += 1;
                    } else {
                        u.c.dl_bytes += len as u64;
                        u.c.dl_pkts += 1;
                    }
                    u.first_us.get_or_insert(now_us);
                    u.last_us = Some(now_us);
                    if let Some(t) = &u.def.volume_threshold {
                        let tot = u.c.ul_bytes + u.c.dl_bytes;
                        if t.total.is_some_and(|x| tot >= x) || t.ul.is_some_and(|x| u.c.ul_bytes >= x) || t.dl.is_some_and(|x| u.c.dl_bytes >= x) {
                            reports.push(make_report(&cfg, u, now_us, TRG_VOLTH));
                        }
                    }
                }
                let to_core = far.fwd.as_ref().and_then(|f| f.dest_interface) == Some(IFACE_CORE);
                if act & ACT_FORW == 0 {
                    self.stats.dropped += 1;
                    return DpOut::Dropped { reason: DropReason::FarDrop };
                }
                if uplink || to_core {
                    self.stats.ul_forwarded += 1;
                    out = DpOut::ToN6 { up_seid, packet };
                } else {
                    match far.fwd.as_ref().and_then(|f| f.ohc.as_ref()).and_then(|o| o.addr.map(|a| (a, o.teid))) {
                        Some((peer, teid)) => {
                            self.stats.dl_forwarded += 1;
                            let qfi = pdr.qer_ids.iter().find_map(|q| s.qers[q].def.qfi).or(pdr.pdi.as_ref().and_then(|p| p.qfi)).unwrap_or(1);
                            let tos = far.fwd.as_ref().and_then(|f| f.tlm).unwrap_or(0);
                            out = DpOut::ToN3 { up_seid, peer, teid, qfi, tos, packet };
                        }
                        None => {
                            self.stats.dropped += 1;
                            return DpOut::Dropped { reason: DropReason::NoForwardingTarget };
                        }
                    }
                }
            }
        }
        if let Some(d) = notify {
            let (to, cp_seid) = {
                let s = &self.sessions[&up_seid];
                (s.cp_node, s.cp_seid)
            };
            let seq = self.seq();
            let b = SessionReport { dl_data: Some(d), usage: vec![] }.encode(seq, cp_seid);
            self.stats.reports_sent += 1;
            self.send(to, b);
        }
        if !reports.is_empty() {
            self.send_usage_report(up_seid, reports);
        }
        let _ = from_buffer;
        out
    }

    /// After a modification: release buffered packets whose FAR now forwards.
    fn flush_if_forwarding(&mut self, now_us: u64, up_seid: u64) {
        let Some(s) = self.sessions.get(&up_seid) else { return };
        if s.buffer.is_empty() {
            return;
        }
        let fwd = |s: &Session, pdr: u16| s.pdrs.get(&pdr).and_then(|p| p.far_id).and_then(|f| s.fars.get(&f)).and_then(|f| f.apply_action).is_some_and(|a| a & ACT_FORW != 0 && a & ACT_BUFF == 0);
        let mut ready = Vec::new();
        let s = self.sessions.get_mut(&up_seid).unwrap();
        let mut keep = VecDeque::new();
        while let Some(b) = s.buffer.pop_front() {
            if fwd(s, b.pdr_id) {
                ready.push(b);
            } else {
                keep.push_back(b);
            }
        }
        s.buffer = keep;
        for b in ready {
            let r = self.apply_pdr(now_us, up_seid, b.pdr_id, false, b.qfi, b.packet, true);
            self.dp_out.push(r);
        }
    }
}

/// Index space of the overflow pool in `ue_v6_in_use` (the pool itself has at most 2^20 slots).
const V6_OVERFLOW: u64 = 1 << 62;

fn v6_index(cfg: &UpfN4Config, a: Ipv6Addr) -> u64 {
    let inside = |p: (Ipv6Addr, u8)| (u128::from(a) ^ u128::from(p.0)) >> (128 - u32::from(p.1)) == 0;
    if let Some(o) = cfg.pool_v6_overflow.filter(|o| inside(*o) && !cfg.pool_v6.is_some_and(inside)) {
        let base = u128::from(o.0) & (u128::MAX << (128 - u32::from(o.1)));
        return V6_OVERFLOW | (((u128::from(a) - base) >> 64) as u64 & (V6_OVERFLOW - 1));
    }
    let len = cfg.pool_v6.map_or(48, |p| p.1);
    let base = u128::from(cfg.pool_v6.map_or(Ipv6Addr::UNSPECIFIED, |p| p.0)) & (u128::MAX << (128 - u32::from(len)));
    // CP-assigned prefixes may lie outside the pool (e.g. the FWA /56 pool of the SMF): no underflow
    (u128::from(a).wrapping_sub(base) >> 64) as u64
}

fn qer_state(q: &Qer) -> QerState {
    let mut st = QerState { def: q.clone(), ul: Policer::unlimited(), dl: Policer::unlimited(), gate_ul_closed: false, gate_dl_closed: false };
    apply_qer_def(&mut st);
    st
}

fn apply_qer_def(st: &mut QerState) {
    if let Some((ul, dl)) = st.def.gate {
        st.gate_ul_closed = ul;
        st.gate_dl_closed = dl;
    }
    let (ul, dl) = st.def.mbr_kbps.unwrap_or((0, 0));
    if st.ul.rate_bps() != ul * 1000 {
        st.ul.set_rate(ul * 1000);
    }
    if st.dl.rate_bps() != dl * 1000 {
        st.dl.set_rate(dl * 1000);
    }
}

fn merge_qer(dst: &mut Qer, upd: &Qer) {
    dst.id = upd.id;
    if upd.correlation_id.is_some() {
        dst.correlation_id = upd.correlation_id;
    }
    if upd.gate.is_some() {
        dst.gate = upd.gate;
    }
    if upd.mbr_kbps.is_some() {
        dst.mbr_kbps = upd.mbr_kbps;
    }
    if upd.gbr_kbps.is_some() {
        dst.gbr_kbps = upd.gbr_kbps;
    }
    if upd.qfi.is_some() {
        dst.qfi = upd.qfi;
    }
}

fn make_report(cfg: &UpfN4Config, u: &mut UrrState, now_us: u64, trigger: u16) -> UsageReport {
    let method = u.def.method.unwrap_or(2);
    let r = UsageReport {
        urr_id: u.def.id,
        ur_seqn: u.seqn,
        trigger,
        start_time: Some(ntp(cfg, u.start_us)),
        end_time: Some(ntp(cfg, now_us)),
        volume: (method & 2 != 0).then(|| VolMeasurement {
            total: u.c.ul_bytes + u.c.dl_bytes,
            ul: u.c.ul_bytes,
            dl: u.c.dl_bytes,
            total_pkts: u.c.ul_pkts + u.c.dl_pkts,
            ul_pkts: u.c.ul_pkts,
            dl_pkts: u.c.dl_pkts,
        }),
        duration_s: (method & 1 != 0).then(|| (now_us.saturating_sub(u.start_us) / 1_000_000) as u32),
        first_packet: u.first_us.map(|t| ntp(cfg, t)),
        last_packet: u.last_us.map(|t| ntp(cfg, t)),
        query_urr_reference: None,
    };
    u.seqn += 1;
    u.c = Counters::default();
    u.start_us = now_us;
    u.first_us = None;
    u.last_us = None;
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    const CP: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 21);
    const GNB: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 11);

    fn upf() -> UpfN4 {
        let mut u = UpfN4::new(UpfN4Config::lab(Ipv4Addr::new(10, 7, 0, 31), Ipv4Addr::new(10, 7, 1, 31)));
        let r = u.handle_pfcp(0, CP, &association_setup_request(1, CP, 7, 0));
        assert_eq!(cause_of(&PfcpMessage::parse(&r[0]).unwrap().information_elements), Some(CAUSE_ACCEPTED));
        u
    }

    fn pdr_ul(id: u16, far: u32, qfi: u8, qers: &[u32], urrs: &[u32], choose_id: Option<u8>) -> Pdr {
        Pdr {
            id,
            precedence: Some(100),
            pdi: Some(Pdi { source_interface: IFACE_ACCESS, f_teid: Some(FTeid { choose_id, ..FTeid::choose_v4() }), ue_ip: Some(UeIp { choose_v4: true, ..Default::default() }), qfi: Some(qfi), ..Default::default() }),
            outer_header_removal: Some(0),
            far_id: Some(far),
            urr_ids: urrs.to_vec(),
            qer_ids: qers.to_vec(),
        }
    }

    fn pdr_dl(id: u16, far: u32, qers: &[u32], urrs: &[u32], filters: &[&str], prec: u32) -> Pdr {
        Pdr {
            id,
            precedence: Some(prec),
            pdi: Some(Pdi { source_interface: IFACE_CORE, ue_ip: Some(UeIp { choose_v4: true, destination: true, ..Default::default() }), sdf_filters: filters.iter().map(|s| s.to_string()).collect(), ..Default::default() }),
            far_id: Some(far),
            urr_ids: urrs.to_vec(),
            qer_ids: qers.to_vec(),
            ..Default::default()
        }
    }

    fn est(u: &mut UpfN4, cp_seid: u64, rules: Rules) -> (u64, SessionResponse) {
        let r = SessionEstablishment { node: CP, cp_seid, cp_addr: CP, rules }.encode(2);
        let resp = u.handle_pfcp(0, CP, &r);
        let m = PfcpMessage::parse(&resp[0]).unwrap();
        let rsp = SessionResponse::decode(&m).unwrap();
        (rsp.up_fseid.map_or(0, |x| x.0), rsp)
    }

    fn base_rules() -> Rules {
        Rules {
            pdrs: vec![pdr_ul(1, 1, 1, &[1], &[1], Some(1)), pdr_dl(2, 2, &[1], &[1], &[], 100)],
            fars: vec![
                Far { id: 1, apply_action: Some(ACT_FORW), fwd: Some(Fwd { dest_interface: Some(IFACE_CORE), ..Default::default() }), bar_id: None },
                Far { id: 2, apply_action: Some(ACT_BUFF | ACT_NOCP), fwd: Some(Fwd { dest_interface: Some(IFACE_ACCESS), ..Default::default() }), bar_id: Some(1) },
            ],
            qers: vec![Qer { id: 1, gate: Some((false, false)), mbr_kbps: Some((1000, 1000)), qfi: Some(1), ..Default::default() }],
            urrs: vec![Urr { id: 1, method: Some(2), triggers: Some(TRG_VOLTH), volume_threshold: Some(VolThreshold { total: Some(10_000), ..Default::default() }), ..Default::default() }],
            bars: vec![Bar { id: 1, dl_notification_delay: None, suggested_packets: Some(4) }],
            mars: vec![],
        }
    }

    fn ip4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, sport: u16, dport: u16, len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len.max(28)];
        p[0] = 0x45;
        let l = p.len() as u16;
        p[2..4].copy_from_slice(&l.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    fn modify_fwd(u: &mut UpfN4, up_seid: u64, teid: u32) {
        let mut m = SessionModification::default();
        m.update.fars.push(Far { id: 2, apply_action: Some(ACT_FORW), fwd: Some(Fwd { dest_interface: Some(IFACE_ACCESS), network_instance: None, ohc: Some(Ohc { teid, addr: Some(GNB) }), tlm: None }), bar_id: None });
        let r = u.handle_pfcp(0, CP, &m.encode(5, up_seid));
        assert_eq!(cause_of(&PfcpMessage::parse(&r[0]).unwrap().information_elements), Some(CAUSE_ACCEPTED));
    }

    /// FWA session (docs/core-network.md 15): CP-assigned /56 with IPv6D (8 bits), IPv4 address and a Framed-Route in the
    /// PDIs; the UPF routes the delegated prefix and the framed network, accepts them as uplink sources, and answers DHCPv6.
    #[test]
    fn fwa_session_routes_the_delegated_prefix_and_framed_route_and_answers_dhcpv6() {
        let mut u = upf();
        let p56: Ipv6Addr = "2001:db8:fa00:100::".parse().unwrap();
        let v4 = Ipv4Addr::new(10, 48, 0, 2);
        let ue = UeIp { v4: Some(v4), v6: Some(p56), pd_bits: Some(8), ..Default::default() };
        // the IE round-trips with the IPv6D flag and 8 delegation bits (29.244 8.2.62)
        let e = ue.encode();
        assert_eq!(e.value[0], 0x0b);
        assert_eq!(*e.value.last().unwrap(), 8);
        assert_eq!(UeIp::decode(&e).unwrap(), ue);
        let mut r = base_rules();
        let fr = vec!["10.49.0.0/24 0.0.0.0 1".to_string()];
        for p in r.pdrs.iter_mut() {
            let pdi = p.pdi.as_mut().unwrap();
            pdi.ue_ip = Some(UeIp { destination: pdi.source_interface == IFACE_CORE, ..ue.clone() });
            pdi.framed_routes = fr.clone();
        }
        let (id, rsp) = est(&mut u, 9, r);
        assert_eq!(rsp.cause, CAUSE_ACCEPTED);
        let teid = rsp.created_pdrs.iter().find_map(|c| c.local_f_teid.as_ref().map(|f| f.teid)).unwrap();
        modify_fwd(&mut u, id, 0xd000_0002);
        let lan_host = Ipv4Addr::new(10, 49, 0, 20);
        // downlink to the framed network and to an address in the delegated /56 outside the default /64
        assert!(matches!(u.downlink(1, &ip4(Ipv4Addr::new(8, 8, 8, 8), lan_host, 17, 53, 4000, 60)), DpOut::ToN3 { teid: 0xd000_0002, .. }));
        let mut v6 = vec![0u8; 48];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&8u16.to_be_bytes());
        v6[6] = 17;
        v6[8..24].copy_from_slice(&"2001:db8:1::1".parse::<Ipv6Addr>().unwrap().octets());
        v6[24..40].copy_from_slice(&"2001:db8:fa00:1a0::5".parse::<Ipv6Addr>().unwrap().octets());
        assert!(matches!(u.downlink(2, &v6), DpOut::ToN3 { .. }));
        v6[24..40].copy_from_slice(&"2001:db8:fa00:200::5".parse::<Ipv6Addr>().unwrap().octets());
        assert!(matches!(u.downlink(3, &v6), DpOut::Dropped { .. }), "outside the /56");
        // uplink from a LAN host behind the router is accepted
        assert!(matches!(u.uplink(4, teid, Some(1), &ip4(lan_host, Ipv4Addr::new(8, 8, 8, 8), 17, 4000, 53, 60)), DpOut::ToN6 { .. }));
        assert!(matches!(u.uplink(5, teid, Some(1), &ip4(Ipv4Addr::new(10, 50, 0, 1), Ipv4Addr::new(8, 8, 8, 8), 17, 4000, 53, 60)), DpOut::Dropped { .. }), "spoofed source");
        // DHCPv6 Solicit with IA_PD + rapid commit + ORO(PD_EXCLUDE) from the router's link-local address
        let ll: Ipv6Addr = "fe80::53:57ff:fe00:61".parse().unwrap();
        let sol = crate::dhcp6::Dhcp6Msg {
            msg_type: crate::dhcp6::SOLICIT,
            xid: [7, 7, 7],
            options: vec![(1, vec![0, 3, 0, 1, 2, 0x53, 0x57, 0, 0, 0x61]), (14, vec![]), (6, vec![0, 67]), (25, vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0])],
        };
        let mut pkt = crate::dhcp6::udp6_packet(ll, crate::dhcp6::ALL_RELAY_AGENTS_AND_SERVERS, &sol.encode());
        pkt[40..44].copy_from_slice(&[0x02, 0x22, 0x02, 0x23]);
        let DpOut::ToN3 { teid: t, packet, .. } = u.uplink(6, teid, Some(1), &pkt) else { panic!("DHCPv6 answered down the tunnel") };
        assert_eq!(t, 0xd000_0002);
        let m = crate::dhcp6::Dhcp6Msg::decode(&packet[48..]).unwrap();
        assert_eq!(m.msg_type, crate::dhcp6::REPLY);
        let ia = m.opt(crate::dhcp6::OPT_IA_PD).unwrap();
        let pr = &crate::dhcp6::decode_options(&ia[12..]).unwrap()[0].1;
        assert_eq!((pr[8], Ipv6Addr::from(<[u8; 16]>::try_from(&pr[9..25]).unwrap())), (56, p56));
        assert_eq!(u.stats.dhcp6_replies, 1);
    }

    #[test]
    fn association_lifecycle_and_session_gating() {
        let mut u = UpfN4::new(UpfN4Config::lab(Ipv4Addr::new(10, 7, 0, 31), Ipv4Addr::new(10, 7, 1, 31)));
        // no association: establishment rejected with cause 72
        let (_, rsp) = est(&mut u, 1, base_rules());
        assert_eq!(rsp.cause, CAUSE_NO_ESTABLISHED_ASSOCIATION);
        u.handle_pfcp(0, CP, &association_setup_request(1, CP, 7, 0x01));
        assert!(u.associated(CP));
        let r = PfcpMessage::parse(&u.handle_pfcp(0, CP, &association_update_request(2, CP, None, Some(0x03), false))[0]).unwrap();
        assert_eq!((r.message_type, cause_of(&r.information_elements)), (MT_ASSOCIATION_UPDATE_RESPONSE, Some(CAUSE_ACCEPTED)));
        let (id, rsp) = est(&mut u, 1, base_rules());
        assert_eq!(rsp.cause, CAUSE_ACCEPTED);
        assert_eq!(u.session_count(), 1);
        // release removes the sessions of that node
        let r = PfcpMessage::parse(&u.handle_pfcp(0, CP, &association_release_request(3, CP))[0]).unwrap();
        assert_eq!((r.message_type, cause_of(&r.information_elements)), (MT_ASSOCIATION_RELEASE_RESPONSE, Some(CAUSE_ACCEPTED)));
        assert_eq!((u.session_count(), u.association_count(), u.pool_in_use()), (0, 0, 0));
        // update/release without association
        let r = PfcpMessage::parse(&u.handle_pfcp(0, CP, &association_update_request(4, CP, None, None, false))[0]).unwrap();
        assert_eq!(cause_of(&r.information_elements), Some(CAUSE_NO_ESTABLISHED_ASSOCIATION));
        let _ = id;
        // heartbeat
        let r = PfcpMessage::parse(&u.handle_pfcp(0, CP, &heartbeat_request(9, 1))[0]).unwrap();
        assert_eq!(r.message_type, MT_HEARTBEAT_RESPONSE);
    }

    #[test]
    fn ue_ip_pool_teid_choose_and_release() {
        let mut u = upf();
        let (id1, r1) = est(&mut u, 1, base_rules());
        let (_id2, r2) = est(&mut u, 2, base_rules());
        let ip = |r: &SessionResponse| r.created_pdrs.iter().flat_map(|c| c.ue_ips.iter()).find_map(|x| x.v4).unwrap();
        assert_eq!(ip(&r1), Ipv4Addr::new(10, 45, 0, 1));
        assert_eq!(ip(&r2), Ipv4Addr::new(10, 45, 0, 2));
        let t1 = r1.created_pdrs[0].local_f_teid.as_ref().unwrap();
        let t2 = r2.created_pdrs[0].local_f_teid.as_ref().unwrap();
        assert_ne!(t1.teid, t2.teid);
        assert_eq!(t1.v4, Some(Ipv4Addr::new(10, 7, 1, 31)));
        // delete frees the address, the next session reuses it
        let d = PfcpMessage::parse(&u.handle_pfcp(0, CP, &session_deletion_request(3, id1))[0]).unwrap();
        assert_eq!(cause_of(&d.information_elements), Some(CAUSE_ACCEPTED));
        let (_, r3) = est(&mut u, 3, base_rules());
        assert_eq!(ip(&r3), Ipv4Addr::new(10, 45, 0, 1));
        // unknown session
        let d = PfcpMessage::parse(&u.handle_pfcp(0, CP, &session_deletion_request(4, 999))[0]).unwrap();
        assert_eq!(cause_of(&d.information_elements), Some(CAUSE_SESSION_NOT_FOUND));
        // pool exhaustion: /30 pool has two hosts
        let mut cfg = UpfN4Config::lab(Ipv4Addr::new(10, 7, 0, 31), Ipv4Addr::new(10, 7, 1, 31));
        cfg.pool_v4 = (Ipv4Addr::new(10, 45, 0, 0), 30);
        let mut u = UpfN4::new(cfg);
        u.handle_pfcp(0, CP, &association_setup_request(1, CP, 7, 0));
        assert_eq!(est(&mut u, 1, base_rules()).1.cause, CAUSE_ACCEPTED);
        assert_eq!(est(&mut u, 2, base_rules()).1.cause, CAUSE_ACCEPTED);
        let (_, r) = est(&mut u, 3, base_rules());
        assert_eq!(r.cause, CAUSE_ALL_DYNAMIC_ADDRESSES_OCCUPIED);
        assert_eq!(u.session_count(), 2);
        assert_eq!(u.pool_in_use(), 2);
    }

    #[test]
    fn buffering_downlink_data_notification_and_flush() {
        let mut u = upf();
        let (id, r) = est(&mut u, 1, base_rules());
        let ue = r.created_pdrs.iter().flat_map(|c| c.ue_ips.iter()).find_map(|x| x.v4).unwrap();
        let server = Ipv4Addr::new(192, 0, 2, 1);
        // DL FAR buffers + NOCP: first packet triggers exactly one Session Report (DLDR) to the SMF
        for k in 0..3 {
            assert_eq!(u.downlink(k, &ip4(server, ue, 17, 53, 4000, 100)), DpOut::Buffered { up_seid: id });
        }
        let out = u.take_outbox();
        assert_eq!(out.len(), 1);
        let m = PfcpMessage::parse(&out[0].1).unwrap();
        assert_eq!((m.message_type, m.seid), (MT_SESSION_REPORT_REQUEST, Some(1)));
        let rep = SessionReport::decode(&m).unwrap();
        assert_eq!(rep.dl_data.unwrap().pdr_ids, vec![2]);
        // BAR limits the buffer to 4 packets
        assert_eq!(u.downlink(4, &ip4(server, ue, 17, 53, 4000, 100)), DpOut::Buffered { up_seid: id });
        assert_eq!(u.downlink(5, &ip4(server, ue, 17, 53, 4000, 100)), DpOut::Dropped { reason: DropReason::BufferFull });
        assert_eq!(u.buffered_packets(id), 4);
        // the SMF learns the gNB tunnel: buffered packets are released through the new tunnel
        modify_fwd(&mut u, id, 0xabc);
        let flushed = u.take_dp_out();
        assert_eq!(flushed.len(), 4);
        assert!(flushed.iter().all(|f| matches!(f, DpOut::ToN3 { peer, teid: 0xabc, .. } if *peer == GNB)));
        assert_eq!(u.buffered_packets(id), 0);
        // live traffic now forwards directly
        assert!(matches!(u.downlink(10, &ip4(server, ue, 17, 53, 4000, 100)), DpOut::ToN3 { .. }));
    }

    #[test]
    fn qer_mbr_enforced_and_gate_closes_per_direction() {
        let mut u = upf();
        let (id, r) = est(&mut u, 1, base_rules());
        let ue = r.created_pdrs.iter().flat_map(|c| c.ue_ips.iter()).find_map(|x| x.v4).unwrap();
        let teid = r.created_pdrs[0].local_f_teid.as_ref().unwrap().teid;
        modify_fwd(&mut u, id, 1);
        let dst = Ipv4Addr::new(192, 0, 2, 1);
        // UL offered 4 Mbps (1000 B / 2 ms) against MBR 1000 kbps for 2 s
        let mut passed = 0usize;
        for k in 0..1000u64 {
            if matches!(u.uplink(100_000 + k * 2000, teid, Some(1), &ip4(ue, dst, 17, 4000, 53, 1000)), DpOut::ToN6 { .. }) {
                passed += 1000;
            }
        }
        assert!((240_000..=260_000).contains(&passed), "passed {passed}");
        let (ok, dropped) = u.qer_counters(id, 1, true).unwrap();
        assert_eq!(ok as usize, passed);
        assert!(dropped > 0);
        // gate: close UL only
        let mut m = SessionModification::default();
        m.update.qers.push(Qer { id: 1, gate: Some((true, false)), ..Default::default() });
        u.handle_pfcp(0, CP, &m.encode(6, id));
        assert_eq!(u.uplink(9_000_000, teid, Some(1), &ip4(ue, dst, 17, 4000, 53, 100)), DpOut::Dropped { reason: DropReason::GateClosed });
        assert!(matches!(u.downlink(9_000_000, &ip4(dst, ue, 17, 53, 4000, 100)), DpOut::ToN3 { .. }));
        // anti-spoofing / unknown TEID
        assert_eq!(u.uplink(9_100_000, teid + 99, Some(1), &ip4(ue, dst, 17, 1, 2, 100)), DpOut::Dropped { reason: DropReason::NoPdr });
    }

    #[test]
    fn spoofed_source_and_wrong_qfi_match_no_pdr() {
        let mut u = upf();
        let (_id, r) = est(&mut u, 1, base_rules());
        let teid = r.created_pdrs[0].local_f_teid.as_ref().unwrap().teid;
        let dst = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(u.uplink(0, teid, Some(1), &ip4(Ipv4Addr::new(10, 45, 9, 9), dst, 17, 1, 2, 100)), DpOut::Dropped { reason: DropReason::NoPdr });
        let ue = r.created_pdrs.iter().flat_map(|c| c.ue_ips.iter()).find_map(|x| x.v4).unwrap();
        assert_eq!(u.uplink(0, teid, Some(5), &ip4(ue, dst, 17, 1, 2, 100)), DpOut::Dropped { reason: DropReason::NoPdr });
        assert_eq!(u.uplink(0, teid, Some(1), &[0x45, 0, 0]), DpOut::Dropped { reason: DropReason::BadPacket });
    }

    #[test]
    fn second_flow_pdr_with_sdf_filter_gets_its_own_qer_and_precedence() {
        let mut u = upf();
        let (id, r) = est(&mut u, 1, base_rules());
        let ue = r.created_pdrs.iter().flat_map(|c| c.ue_ips.iter()).find_map(|x| x.v4).unwrap();
        let teid = r.created_pdrs[0].local_f_teid.as_ref().unwrap().teid;
        modify_fwd(&mut u, id, 1);
        // create a GBR flow (QFI 2): UL+DL PDRs with SDF filter udp port 5004, QER 2 with MBR 128 kbps
        let mut m = SessionModification::default();
        m.create.qers.push(Qer { id: 2, gate: Some((false, false)), mbr_kbps: Some((128, 128)), gbr_kbps: Some((64, 64)), qfi: Some(2), ..Default::default() });
        m.create.fars.push(Far { id: 3, apply_action: Some(ACT_FORW), fwd: Some(Fwd { dest_interface: Some(IFACE_CORE), ..Default::default() }), bar_id: None });
        m.create.fars.push(Far { id: 4, apply_action: Some(ACT_FORW), fwd: Some(Fwd { dest_interface: Some(IFACE_ACCESS), network_instance: None, ohc: Some(Ohc { teid: 1, addr: Some(GNB) }), tlm: None }), bar_id: None });
        let mut ul = pdr_ul(3, 3, 2, &[2], &[], None);
        ul.precedence = Some(50);
        ul.pdi.as_mut().unwrap().f_teid = Some(FTeid::given(teid, Ipv4Addr::new(10, 7, 1, 31)));
        ul.pdi.as_mut().unwrap().ue_ip = Some(UeIp { v4: Some(ue), ..Default::default() });
        ul.pdi.as_mut().unwrap().sdf_filters = vec!["permit out 17 from 192.0.2.0/24 5004 to assigned".into()];
        m.create.pdrs.push(ul);
        m.create.pdrs.push(pdr_dl(4, 4, &[2], &[], &["permit out 17 from 192.0.2.0/24 5004 to assigned"], 50));
        let resp = PfcpMessage::parse(&u.handle_pfcp(0, CP, &m.encode(7, id))[0]).unwrap();
        assert_eq!(cause_of(&resp.information_elements), Some(CAUSE_ACCEPTED), "{resp:?}");
        let server = Ipv4Addr::new(192, 0, 2, 7);
        // UL RTP (QFI 2 -> port 5004 from the UE is the swapped match): src port 5004 -> dest port 5004 swap
        let mut got_qfi2 = 0;
        for k in 0..400u64 {
            // 1000 B every 5 ms = 1.6 Mbps offered to a 128 kbps flow over 2 s
            if matches!(u.downlink(1_000_000 + k * 5000, &ip4(server, ue, 17, 5004, 40000, 1000)), DpOut::ToN3 { qfi: 2, .. }) {
                got_qfi2 += 1000;
            }
        }
        // 128 kbps for 2 s = 32 kB (+ burst 3000 B)
        assert!((28_000..=36_500).contains(&got_qfi2), "qfi2 delivered {got_qfi2}");
        // default flow (other port) keeps its own 1 Mbps limiter and QFI 1
        assert!(matches!(u.downlink(5_000_000, &ip4(server, ue, 17, 9999, 40000, 500)), DpOut::ToN3 { qfi: 1, .. }));
        // uplink: UE sends to server:5004 -> matches the QFI-2 UL PDR only with QFI 2
        assert!(matches!(u.uplink(6_000_000, teid, Some(2), &ip4(ue, server, 17, 40000, 5004, 200)), DpOut::ToN6 { .. }));
        assert_eq!(u.uplink(6_000_100, teid, Some(2), &ip4(ue, server, 17, 40000, 80, 200)), DpOut::Dropped { reason: DropReason::NoPdr });
    }

    #[test]
    fn gbr_admission_rejects_over_capacity_and_leaves_session_intact() {
        let mut cfg = UpfN4Config::lab(Ipv4Addr::new(10, 7, 0, 31), Ipv4Addr::new(10, 7, 1, 31));
        cfg.gbr_capacity_kbps = Some(100);
        let mut u = UpfN4::new(cfg);
        u.handle_pfcp(0, CP, &association_setup_request(1, CP, 7, 0));
        let (id, r) = est(&mut u, 1, base_rules());
        assert_eq!(r.cause, CAUSE_ACCEPTED);
        let mut m = SessionModification::default();
        m.create.qers.push(Qer { id: 2, gate: Some((false, false)), gbr_kbps: Some((60, 60)), mbr_kbps: Some((60, 60)), qfi: Some(2), ..Default::default() });
        let ok = PfcpMessage::parse(&u.handle_pfcp(0, CP, &m.encode(2, id))[0]).unwrap();
        assert_eq!(cause_of(&ok.information_elements), Some(CAUSE_ACCEPTED));
        let mut m2 = SessionModification::default();
        m2.create.qers.push(Qer { id: 3, gate: Some((false, false)), gbr_kbps: Some((60, 60)), mbr_kbps: Some((60, 60)), qfi: Some(3), ..Default::default() });
        let bad = PfcpMessage::parse(&u.handle_pfcp(0, CP, &m2.encode(3, id))[0]).unwrap();
        let rsp = SessionResponse::decode(&bad).unwrap();
        assert_eq!((rsp.cause, rsp.failed_rule_id), (CAUSE_RULE_FAILURE, Some((3, 3))));
        // QER 3 was not installed; QER 2 still is
        assert!(u.qer_counters(id, 3, true).is_none() && u.qer_counters(id, 2, true).is_some());
    }

    #[test]
    fn usage_reports_volume_threshold_periodic_query_and_termination() {
        let mut u = upf();
        let mut rules = base_rules();
        rules.urrs = vec![
            Urr { id: 1, method: Some(3), triggers: Some(TRG_VOLTH | TRG_PERIO), measurement_period: Some(10), volume_threshold: Some(VolThreshold { total: Some(2500), ..Default::default() }), ..Default::default() },
        ];
        rules.qers[0].mbr_kbps = None;
        let (id, r) = est(&mut u, 1, rules);
        let ue = r.created_pdrs.iter().flat_map(|c| c.ue_ips.iter()).find_map(|x| x.v4).unwrap();
        let teid = r.created_pdrs[0].local_f_teid.as_ref().unwrap().teid;
        modify_fwd(&mut u, id, 1);
        let dst = Ipv4Addr::new(192, 0, 2, 1);
        for k in 0..3 {
            u.uplink(1_000_000 + k, teid, Some(1), &ip4(ue, dst, 17, 1, 2, 1000));
        }
        // threshold (2500 B total) crossed by the third packet: one Session Report with VOLTH
        let out = u.take_outbox();
        assert_eq!(out.len(), 1);
        let rep = SessionReport::decode(&PfcpMessage::parse(&out[0].1).unwrap()).unwrap();
        let ur = &rep.usage[0];
        assert_eq!((ur.urr_id, ur.ur_seqn, ur.trigger), (1, 0, TRG_VOLTH));
        let v = ur.volume.as_ref().unwrap();
        assert_eq!((v.total, v.ul, v.dl, v.total_pkts, v.ul_pkts), (3000, 3000, 0, 3, 3));
        // counters were reset: a query shows nothing but the sequence advanced
        let mut q = SessionModification::default();
        q.query_urrs = vec![1];
        q.query_reference = Some(5);
        let resp = SessionResponse::decode(&PfcpMessage::parse(&u.handle_pfcp(2_000_000, CP, &q.encode(4, id))[0]).unwrap()).unwrap();
        assert_eq!(resp.usage_reports[0].trigger, TRG_IMMER);
        assert_eq!((resp.usage_reports[0].ur_seqn, resp.usage_reports[0].query_urr_reference), (1, Some(5)));
        assert_eq!(resp.usage_reports[0].volume.as_ref().unwrap().total, 0);
        // periodic: strictly every Measurement Period (10 s) from creation
        u.uplink(3_000_000, teid, Some(1), &ip4(ue, dst, 17, 1, 2, 500));
        u.tick(9_000_000);
        assert!(u.take_outbox().is_empty());
        u.tick(10_000_001);
        let out = u.take_outbox();
        let rep = SessionReport::decode(&PfcpMessage::parse(&out[0].1).unwrap()).unwrap();
        assert_eq!((rep.usage[0].trigger, rep.usage[0].volume.as_ref().unwrap().total), (TRG_PERIO, 500));
        // termination report in the deletion response
        u.uplink(13_000_000, teid, Some(1), &ip4(ue, dst, 17, 1, 2, 700));
        let d = SessionResponse::decode(&PfcpMessage::parse(&u.handle_pfcp(14_000_000, CP, &session_deletion_request(9, id))[0]).unwrap()).unwrap();
        assert_eq!(d.usage_reports.len(), 1);
        assert_eq!((d.usage_reports[0].trigger, d.usage_reports[0].volume.as_ref().unwrap().total), (TRG_TERMR, 700));
    }

    #[test]
    fn failed_modification_is_atomic_and_unknown_ids_are_reported() {
        let mut u = upf();
        let (id, _) = est(&mut u, 1, base_rules());
        let mut m = SessionModification::default();
        m.remove_pdrs = vec![2]; // valid
        m.remove_qers = vec![77]; // unknown
        let rsp = SessionResponse::decode(&PfcpMessage::parse(&u.handle_pfcp(0, CP, &m.encode(2, id))[0]).unwrap()).unwrap();
        assert_eq!((rsp.cause, rsp.offending_ie, rsp.failed_rule_id), (CAUSE_RULE_FAILURE, Some(IE_REMOVE_QER), Some((3, 77))));
        // the valid removal was rolled back: DL traffic still hits PDR 2 (buffered)
        let ue = u.session_ue_ips(id).unwrap().0.unwrap();
        assert!(matches!(u.downlink(1, &ip4(Ipv4Addr::new(192, 0, 2, 1), ue, 17, 1, 2, 60)), DpOut::Buffered { .. }));
        // unknown session, wrong CP node
        let rsp = SessionResponse::decode(&PfcpMessage::parse(&u.handle_pfcp(0, CP, &m.encode(3, 424242))[0]).unwrap()).unwrap();
        assert_eq!(rsp.cause, CAUSE_SESSION_NOT_FOUND);
        let rsp = SessionResponse::decode(&PfcpMessage::parse(&u.handle_pfcp(0, Ipv4Addr::new(9, 9, 9, 9), &SessionModification::default().encode(4, id))[0]).unwrap()).unwrap();
        assert_eq!(rsp.cause, CAUSE_SESSION_NOT_FOUND);
        // removing a PDR's FAR while referenced is refused
        let mut m = SessionModification::default();
        m.remove_fars = vec![1];
        let rsp = SessionResponse::decode(&PfcpMessage::parse(&u.handle_pfcp(0, CP, &m.encode(5, id))[0]).unwrap()).unwrap();
        assert_eq!(rsp.cause, CAUSE_RULE_FAILURE);
    }

    #[test]
    fn malformed_pfcp_is_ignored_or_rejected_cleanly() {
        let mut u = upf();
        assert!(u.handle_pfcp(0, CP, &[1, 2, 3]).is_empty());
        let (_, r) = {
            let mut m = PfcpMessage::parse(&SessionEstablishment { node: CP, cp_seid: 5, cp_addr: CP, rules: base_rules() }.encode(1)).unwrap();
            m.information_elements.retain(|i| i.ie_type != IE_F_SEID);
            let resp = u.handle_pfcp(0, CP, &m.encode().unwrap());
            (0, SessionResponse::decode(&PfcpMessage::parse(&resp[0]).unwrap()).unwrap())
        };
        assert_eq!((r.cause, r.offending_ie), (CAUSE_MANDATORY_IE_MISSING, Some(IE_F_SEID)));
        // duplicate CP SEID from the same node is refused
        let (_, a) = est(&mut u, 9, base_rules());
        let (_, b) = est(&mut u, 9, base_rules());
        assert_eq!((a.cause, b.cause), (CAUSE_ACCEPTED, CAUSE_REJECTED));
        assert_eq!(u.session_count(), 1);
    }

    #[test]
    fn a_delegated_64_keeps_the_operator_pool_for_the_next_session() {
        let v6 = || {
            let mut rules = base_rules();
            rules.pdrs[0].pdi.as_mut().unwrap().ue_ip = Some(UeIp { choose_v6: true, prefix_len: Some(64), ..Default::default() });
            rules.pdrs[1].pdi.as_mut().unwrap().ue_ip = Some(UeIp { choose_v6: true, destination: true, prefix_len: Some(64), ..Default::default() });
            rules
        };
        let delegated: Ipv6Addr = "2600:1700:5390:daee::".parse().unwrap();
        // plain replacement (a topology pool): one /64, the second session is refused
        let mut u = upf();
        assert!(u.set_pool_v6((delegated, 64)));
        assert_eq!(est(&mut u, 1, v6()).1.cause, CAUSE_ACCEPTED);
        assert_eq!(est(&mut u, 2, v6()).1.cause, CAUSE_ALL_DYNAMIC_ADDRESSES_OCCUPIED);
        // delegated: the internet session gets the delegation, the next one (IMS) a /64 of the pool it replaced
        let mut u = upf();
        assert!(u.set_pool_v6_delegated((delegated, 64)));
        let (id1, r1) = est(&mut u, 1, v6());
        let (id2, r2) = est(&mut u, 2, v6());
        assert_eq!((r1.cause, r2.cause), (CAUSE_ACCEPTED, CAUSE_ACCEPTED));
        assert_eq!(u.session_ue_ips(id1).unwrap().1.unwrap(), delegated);
        let p2 = u.session_ue_ips(id2).unwrap().1.unwrap();
        assert_eq!(p2.segments()[..4], [0x2001, 0xdb8, 1, 0]);
        assert_eq!(u.pool_in_use(), 2);
        // the overflow /64 is released with its session and handed out again; the delegated one stays taken
        let d = PfcpMessage::parse(&u.handle_pfcp(0, CP, &session_deletion_request(3, id2))[0]).unwrap();
        assert_eq!(cause_of(&d.information_elements), Some(CAUSE_ACCEPTED));
        assert_eq!(u.pool_in_use(), 1);
        let (id3, r3) = est(&mut u, 4, v6());
        assert_eq!(r3.cause, CAUSE_ACCEPTED);
        assert_eq!(u.session_ue_ips(id3).unwrap().1.unwrap(), p2);
        // no change once an address is out
        assert!(!u.set_pool_v6_delegated(("2001:db8::".parse().unwrap(), 56)));
    }

    #[test]
    fn ipv6_prefix_session_forwards_by_prefix() {
        let mut u = upf();
        let mut rules = base_rules();
        rules.pdrs[0].pdi.as_mut().unwrap().ue_ip = Some(UeIp { choose_v6: true, prefix_len: Some(64), ..Default::default() });
        rules.pdrs[1].pdi.as_mut().unwrap().ue_ip = Some(UeIp { choose_v6: true, destination: true, prefix_len: Some(64), ..Default::default() });
        let (id, r) = est(&mut u, 1, rules);
        assert_eq!(r.cause, CAUSE_ACCEPTED);
        let pfx = u.session_ue_ips(id).unwrap().1.unwrap();
        assert_eq!(pfx.segments()[..4], [0x2001, 0xdb8, 1, 0]);
        let mut a = pfx.octets();
        a[15] = 0x42; // any interface identifier inside the /64
        let ue = Ipv6Addr::from(a);
        let mut p = vec![0u8; 60];
        p[0] = 0x60;
        p[6] = 17;
        p[8..24].copy_from_slice(&Ipv6Addr::from([0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).octets());
        p[24..40].copy_from_slice(&ue.octets());
        assert!(matches!(u.downlink(0, &p), DpOut::Buffered { .. }));
    }

    /// TS 29.244 5.34.3 (docs/mcptt.md 7): two of three PDU sessions join an MBS session. One N19mb tunnel (NN19DT only for the
    /// first), one copy per joined session with the multicast QFI remapped by the QER, nothing for the third session, nothing
    /// via N6 or the uplink tables; the last leave (here a session deletion) reports N19DTR and removes the tunnel.
    #[test]
    fn mbs_n19mb_one_tunnel_one_copy_per_joined_session() {
        let mut u = upf();
        let mut seids = vec![];
        for i in 0..3u32 {
            let (id, _) = est(&mut u, 10 + u64::from(i), base_rules());
            modify_fwd(&mut u, id, 0x100 + i);
            seids.push(id);
        }
        let mbs = mbs_session_id_tmgi([0, 0, 1], [0x99, 0xf9, 0x07]);
        let join = |u: &mut UpfN4, id: u64| -> SessionResponse {
            let mut m = SessionModification { mbs_n4_control: vec![mbs.clone()], ..Default::default() };
            m.create.qers.push(Qer { id: 10, gate: Some((false, false)), qfi: Some(5), ..Default::default() });
            m.create.pdrs.push(Pdr {
                id: 10,
                precedence: Some(50),
                pdi: Some(Pdi { source_interface: IFACE_CORE, f_teid: Some(FTeid::choose_v4()), qfi: Some(1), mbs_session_id: Some(mbs.clone()), ..Default::default() }),
                outer_header_removal: Some(0),
                far_id: Some(2),
                qer_ids: vec![10],
                ..Default::default()
            });
            let r = u.handle_pfcp(1, CP, &m.encode(20, id));
            SessionResponse::decode(&PfcpMessage::parse(&r[0]).unwrap()).unwrap()
        };
        let a = join(&mut u, seids[0]);
        assert_eq!(a.cause, CAUSE_ACCEPTED);
        let ia = &a.mbs_n4[0];
        assert_eq!((ia.mbs_session_id.clone(), ia.flags), (mbs.clone(), MBSN4RESP_NN19DT));
        let t = ia.n19mb.as_ref().unwrap().teid;
        let b = join(&mut u, seids[1]);
        assert_eq!((b.mbs_n4[0].flags, b.mbs_n4[0].n19mb.as_ref().unwrap().teid), (0, t), "same tunnel, not new");
        assert!(u.is_n19mb_teid(t));
        let g = ip4(Ipv4Addr::new(10, 60, 0, 1), Ipv4Addr::new(239, 1, 1, 1), 17, 5000, 5000, 80);
        let out = u.n19mb(2, t, Some(1), &g);
        let peers: Vec<(u32, u8)> = out.iter().filter_map(|o| if let DpOut::ToN3 { teid, qfi, .. } = o { Some((*teid, *qfi)) } else { None }).collect();
        assert_eq!(peers, vec![(0x100, 5), (0x101, 5)], "one copy per joined session, QFI 1 -> associated QFI 5");
        assert_eq!(u.downlink(3, &g), DpOut::Dropped { reason: DropReason::NoPdr }, "the MBS PDR is not an N6 PDR");
        assert_eq!(u.uplink(3, t, Some(1), &g), DpOut::Dropped { reason: DropReason::NoPdr }, "the N19mb TEID is not an N3 TEID");
        assert!(u.n19mb(3, t, Some(2), &g).iter().all(|o| matches!(o, DpOut::Dropped { .. })), "other multicast QFI: no PDR");
        // A leaves (PDR and QER removed): no N19DTR, one copy left
        let m = SessionModification { remove_pdrs: vec![10], remove_qers: vec![10], ..Default::default() };
        let r = SessionResponse::decode(&PfcpMessage::parse(&u.handle_pfcp(4, CP, &m.encode(21, seids[0]))[0]).unwrap()).unwrap();
        assert!(r.mbs_n4.is_empty());
        assert_eq!(u.n19mb(5, t, Some(1), &g).len(), 1);
        // B's PDU session is released: N19DTR, the tunnel is gone
        let r = SessionResponse::decode(&PfcpMessage::parse(&u.handle_pfcp(6, CP, &session_deletion_request(22, seids[1]))[0]).unwrap()).unwrap();
        assert_eq!(r.mbs_n4, vec![MbsN4Info { mbs_session_id: mbs.clone(), n19mb: None, flags: MBSN4RESP_N19DTR }]);
        assert!(!u.is_n19mb_teid(t) && u.n19mb_tunnels().is_empty());
        assert_eq!(u.n19mb(7, t, Some(1), &g), vec![DpOut::Dropped { reason: DropReason::NoPdr }]);
    }

    #[test]
    fn atsss_mar_steering_smallest_delay_and_load_balancing() {
        let mut u = upf();
        let mut r = base_rules();
        r.mars.push(Mar {
            id: 1,
            steering_functionality: 0, // ATSSS-LL
            steering_mode: 1,          // Smallest Delay
            tgpp_far_id: Some(2),
            tgpp_weight: Some(70),
            non_tgpp_far_id: Some(3),
            non_tgpp_weight: Some(30),
        });
        r.mars.push(Mar {
            id: 2,
            steering_functionality: 1, // MPTCP
            steering_mode: 2,          // Load Balancing 70/30
            tgpp_far_id: Some(2),
            tgpp_weight: Some(70),
            non_tgpp_far_id: Some(3),
            non_tgpp_weight: Some(30),
        });
        let (seid, rsp) = est(&mut u, 42, r);
        assert_eq!(rsp.cause, CAUSE_ACCEPTED);
        // Smallest Delay: pick 3GPP when RTT <= non-3GPP, else non-3GPP
        assert_eq!(u.steer_downlink(seid, 1, 12_000, 25_000, 0), Some(2));
        assert_eq!(u.steer_downlink(seid, 1, 40_000, 15_000, 0), Some(3));
        // Load Balancing 70/30 across 100 packets
        let tgpp_cnt = (0..100).filter(|&i| u.steer_downlink(seid, 2, 10_000, 10_000, i) == Some(2)).count();
        let non_cnt = (0..100).filter(|&i| u.steer_downlink(seid, 2, 10_000, 10_000, i) == Some(3)).count();
        assert_eq!((tgpp_cnt, non_cnt), (70, 30));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
