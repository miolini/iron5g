//! SCTP data transfer on an established association (RFC 9260 sections 6 and 7).
//!
//! Sender: TSN assignment, DATA fragmentation (6.9), per-path congestion
//! control with slow start, congestion avoidance, fast retransmit with HTNA
//! miss indications, fast recovery and T3-rtx handling (7.2, 6.3.3), RTO
//! estimation with Karn's rule (6.3.1), per-path T3 timers (6.3.2), rwnd
//! bookkeeping (6.2.1), Max.Burst, idle cwnd decay, zero window probing
//! (6.1 A), AMDCS-based chunk sizing (7.3) and PMTU updates.
//!
//! Receiver: cumulative TSN and gap-ack tracking, duplicate reporting,
//! reassembly of fragmented messages (ordered and unordered), per-stream
//! ordered delivery, delayed SACK (6.2: every second packet, at most
//! SACK.Delay, immediate on gaps / duplicates / I bit) and receive-window
//! accounting.
//!
//! The caller owns the clock (microseconds, any epoch), the IP layer and the
//! path error counters (8.1/8.2); this module owns everything that RFC 9260
//! defines per data stream or per destination address.
//!
//! Known deviations (also in docs/5g-conformance.md): Duplicate-TSN bytes do
//! not count towards partial_bytes_acked (7.2.2, slower growth only); no
//! partial reliability (RFC 3758) or I-DATA (RFC 8260); no receiver window
//! update SACKs (6.2) beyond the ones piggybacked on normal SACKs.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::sctp::{
    SctpChunk, SctpCodecError, SctpDataChunk, SctpGapAckBlock, SctpPacket, SctpSackChunk,
    SCTP_CHUNK_DATA, SCTP_CHUNK_SACK,
};

/// Largest user message carried unfragmented in a 1500-byte MTU IPv4 packet
/// (minus IPv4, SCTP common header, and DATA chunk header).
pub const SCTP_MAX_UNFRAGMENTED_MESSAGE: usize = 1500 - 20 - 12 - 16;
pub const SCTP_COMMON_HEADER_LEN: usize = 12;
pub const SCTP_DATA_CHUNK_HEADER_LEN: usize = 16;
pub const IPV4_HEADER_LEN: usize = 20;
pub const IPV6_HEADER_LEN: usize = 40;
/// Third consecutive miss indication triggers fast retransmit (7.2.4).
const FAST_RTX_MISS_THRESHOLD: u8 = 3;
/// Clock granularity G of rule G1 (the simulator clock ticks in microseconds).
const CLOCK_GRANULARITY_US: u64 = 1;
/// Maximum number of duplicate TSNs reported in one SACK.
const MAX_DUPLICATES_PER_SACK: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpDelivered {
    pub stream_id: u16,
    pub payload_protocol_id: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SctpDataError {
    Codec(SctpCodecError),
    MessageTooLarge(usize),
    EmptyMessage,
    InvalidStream(u16),
    WrongVerificationTag { expected: u32, received: u32 },
    WrongPorts,
    FragmentationUnsupported,
    /// The send queue plus outstanding data would exceed the send buffer.
    SendBufferFull,
    /// New data is refused once shutdown started (9.2).
    ShuttingDown,
    /// A received DATA chunk had no user data (6.2); ABORT with cause 9.
    NoUserData(u32),
    /// Inconsistent fragments of one message (6.9); ABORT with cause 13.
    ProtocolViolation,
}

impl From<SctpCodecError> for SctpDataError {
    fn from(e: SctpCodecError) -> Self {
        SctpDataError::Codec(e)
    }
}

/// Serial-number comparison for 32-bit TSNs (RFC 9260 section 1.6).
pub fn tsn_lt(a: u32, b: u32) -> bool {
    a != b && b.wrapping_sub(a) < 1 << 31
}

/// Tunables of one endpoint. Defaults are the RFC 9260 section 16 values
/// except `sack_delay_us` (0 = acknowledge every packet; RFC 9260 6.2 allows
/// lowering SACK.Delay, the recommended value is 200 ms), `send_buffer`
/// (implementation choice) and `receive_window`.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpDataParams {
    /// Number of destination addresses of the peer.
    pub paths: usize,
    /// PMTU of every path at start (IP MTU minus IP header), updated by
    /// `set_path_pmtu`.
    pub pmtu: usize,
    pub ipv6: bool,
    pub rto_initial_us: u64,
    pub rto_min_us: u64,
    pub rto_max_us: u64,
    pub sack_delay_us: u64,
    pub max_burst: usize,
    /// a_rwnd advertised in SACKs: receive buffer size of the association.
    pub receive_window: u32,
    /// Initial rwnd of the peer (INIT / INIT ACK advertised window).
    pub peer_rwnd: u32,
    /// Upper bound of queued plus outstanding user bytes.
    pub send_buffer: usize,
}

impl Default for SctpDataParams {
    fn default() -> Self {
        Self {
            paths: 1,
            pmtu: 1500 - IPV4_HEADER_LEN,
            ipv6: false,
            rto_initial_us: 1_000_000,
            rto_min_us: 1_000_000,
            rto_max_us: 60_000_000,
            sack_delay_us: 0,
            max_burst: 4,
            receive_window: 65_535,
            peer_rwnd: 65_535,
            send_buffer: 1 << 20,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
enum OutState {
    InFlight,
    GapAcked,
    Retransmit,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct Out {
    chunk: SctpDataChunk,
    /// Bytes on the wire including header and padding (the unit of cwnd).
    size: usize,
    path: usize,
    state: OutState,
    misses: u8,
    /// Marked by fast retransmit: ineligible for a further one (7.2.4 5).
    fast_rtxed: bool,
    retransmitted: bool,
    sent_at: u64,
}

fn wire_size(user_len: usize) -> usize {
    (SCTP_DATA_CHUNK_HEADER_LEN + user_len + 3) & !3
}

/// Congestion control, RTO and timer state of one destination address.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct PathCc {
    pmtu: usize,
    ipv6: bool,
    cwnd: usize,
    ssthresh: usize,
    pba: usize,
    srtt: Option<u64>,
    rttvar: u64,
    rto: u64,
    t3: Option<u64>,
    /// Time of the last data transmission or idle-decay step.
    last_activity: u64,
    /// One RTT measurement per round trip (6.3.1 C4): (extended TSN key, send time).
    probe: Option<(u64, u64)>,
    sent_data: bool,
}

impl PathCc {
    fn pmdcs(&self) -> usize {
        self.pmtu - SCTP_COMMON_HEADER_LEN
    }
    /// 7.2.1: min(4 * PMDCS, max(2 * PMDCS, 4404)) for IPv4, 4344 for IPv6.
    fn initial_cwnd(pmtu: usize, ipv6: bool) -> usize {
        let pmdcs = pmtu - SCTP_COMMON_HEADER_LEN;
        let floor = if ipv6 { 4344 } else { 4404 };
        (4 * pmdcs).min((2 * pmdcs).max(floor))
    }
}

/// A fragment of a received message awaiting reassembly or delivery.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
struct RxChunk {
    stream_id: u16,
    ssn: u16,
    ppid: u32,
    unordered: bool,
    beginning: bool,
    ending: bool,
    data: Vec<u8>,
}

/// T3-rtx expiry reported to the caller so it can count errors (8.1, 8.2)
/// and choose the retransmission path (6.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct T3Expiry {
    pub path: usize,
    /// The expiry was a zero window probe: errors must not be counted (6.1 A).
    pub zero_window_probe: bool,
}

/// What one received packet produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpRx {
    pub delivered: Vec<SctpDelivered>,
    /// Streams of DATA chunks that exceeded the inbound stream count: the
    /// caller answers with ERROR cause 1 (6.5 / 3.3.10.1).
    pub invalid_streams: Vec<u16>,
    /// Newly acknowledged payload bytes (any path) by a SACK in the packet.
    pub acked_bytes: usize,
    /// At least one data chunk was acknowledged cumulatively (error counters reset).
    pub progress: bool,
    /// Destination paths whose in-flight DATA was newly acknowledged by a SACK in the packet.
    pub acked_paths: Vec<usize>,
}

/// One direction-pair of data transfer state for an established association.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SctpDataEndpoint {
    params: SctpDataParams,
    local_port: u16,
    remote_port: u16,
    local_tag: u32,
    peer_tag: u32,
    outbound_streams: u16,
    inbound_streams: u16,
    // ---- sender ----
    next_tsn: u32,
    next_ssn: Vec<u16>,
    queue: VecDeque<SctpDataChunk>,
    queued_bytes: usize,
    /// Outstanding chunks keyed by extended TSN (monotonic across wrap-around).
    outstanding: BTreeMap<u64, Out>,
    /// Cumulative TSN Ack Point of the peer (6.2.1 D i) and its extended key.
    cum_ack_point: u32,
    cum_key: u64,
    rwnd: usize,
    /// Peer receive buffer size (INIT / INIT ACK a_rwnd): the largest message that can ever be reassembled.
    peer_buffer: usize,
    paths: Vec<PathCc>,
    fast_recovery_exit: Option<u64>,
    /// A fast retransmit or T3 retransmission packet must go out ignoring cwnd.
    forced_rtx: bool,
    zwp_outstanding: bool,
    shutdown_pending: bool,
    last_acked_paths: Vec<usize>,
    // ---- receiver ----
    cum_tsn: u32,
    /// Extended key of `cum_tsn`; keys above it index `above_cum` / `frags`.
    rx_cum_key: u64,
    highest_key: u64,
    above_cum: BTreeSet<u64>,
    duplicates: Vec<u32>,
    frags: BTreeMap<u64, RxChunk>,
    expected_ssn: Vec<u16>,
    reorder: Vec<BTreeMap<u16, SctpDelivered>>,
    rx_bytes: usize,
    sack_now: bool,
    sack_deadline: Option<u64>,
    packets_since_sack: u32,
    clock: u64,
}

impl SctpDataEndpoint {
    /// `local_initial_tsn` is the TSN this endpoint offered in INIT/INIT ACK;
    /// `peer_initial_tsn` is the one the peer offered. Uses default parameters
    /// (one path, 1500-byte MTU, immediate SACKs); `receiver_window` is the
    /// a_rwnd advertised in SACKs.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        local_port: u16,
        remote_port: u16,
        local_tag: u32,
        peer_tag: u32,
        local_initial_tsn: u32,
        peer_initial_tsn: u32,
        outbound_streams: u16,
        inbound_streams: u16,
        receiver_window: u32,
    ) -> Self {
        let params = SctpDataParams { receive_window: receiver_window, ..SctpDataParams::default() };
        Self::with_params(
            params,
            local_port,
            remote_port,
            local_tag,
            peer_tag,
            local_initial_tsn,
            peer_initial_tsn,
            outbound_streams,
            inbound_streams,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_params(
        params: SctpDataParams,
        local_port: u16,
        remote_port: u16,
        local_tag: u32,
        peer_tag: u32,
        local_initial_tsn: u32,
        peer_initial_tsn: u32,
        outbound_streams: u16,
        inbound_streams: u16,
    ) -> Self {
        let n = params.paths.max(1);
        let paths = (0..n)
            .map(|_| PathCc {
                pmtu: params.pmtu,
                ipv6: params.ipv6,
                cwnd: PathCc::initial_cwnd(params.pmtu, params.ipv6),
                // 7.2.1: ssthresh arbitrarily high (largest possible advertised window).
                ssthresh: u32::MAX as usize,
                pba: 0,
                srtt: None,
                rttvar: 0,
                rto: params.rto_initial_us,
                t3: None,
                last_activity: 0,
                probe: None,
                sent_data: false,
            })
            .collect();
        let rwnd = params.peer_rwnd as usize;
        Self {
            params,
            local_port,
            remote_port,
            local_tag,
            peer_tag,
            outbound_streams,
            inbound_streams,
            next_tsn: local_initial_tsn,
            next_ssn: vec![0; usize::from(outbound_streams)],
            queue: VecDeque::new(),
            queued_bytes: 0,
            outstanding: BTreeMap::new(),
            cum_ack_point: local_initial_tsn.wrapping_sub(1),
            cum_key: 0,
            rwnd,
            peer_buffer: rwnd,
            paths,
            fast_recovery_exit: None,
            forced_rtx: false,
            zwp_outstanding: false,
            shutdown_pending: false,
            last_acked_paths: Vec::new(),
            cum_tsn: peer_initial_tsn.wrapping_sub(1),
            rx_cum_key: 0,
            highest_key: 0,
            above_cum: BTreeSet::new(),
            duplicates: Vec::new(),
            frags: BTreeMap::new(),
            expected_ssn: vec![0; usize::from(inbound_streams)],
            reorder: vec![BTreeMap::new(); usize::from(inbound_streams)],
            rx_bytes: 0,
            sack_now: false,
            sack_deadline: None,
            packets_since_sack: 0,
            clock: 0,
        }
    }

    // ------------------------------------------------------------ accessors

    pub fn outstanding(&self) -> usize {
        self.outstanding.len()
    }

    /// Chunks accepted for sending but not yet transmitted.
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Nothing queued and nothing awaiting acknowledgement.
    pub fn all_acked(&self) -> bool {
        self.queue.is_empty() && self.outstanding.is_empty()
    }

    /// Last sequential TSN received from the peer (SHUTDOWN field, 3.3.8).
    pub fn cumulative_tsn(&self) -> u32 {
        self.cum_tsn
    }

    pub fn cwnd(&self, path: usize) -> usize {
        self.paths[path].cwnd
    }

    pub fn ssthresh(&self, path: usize) -> usize {
        self.paths[path].ssthresh
    }

    pub fn partial_bytes_acked(&self, path: usize) -> usize {
        self.paths[path].pba
    }

    pub fn rto(&self, path: usize) -> u64 {
        self.paths[path].rto
    }

    pub fn srtt(&self, path: usize) -> Option<u64> {
        self.paths[path].srtt
    }

    pub fn pmtu(&self, path: usize) -> usize {
        self.paths[path].pmtu
    }

    pub fn in_fast_recovery(&self) -> bool {
        self.fast_recovery_exit.is_some()
    }

    /// Peer receive window as tracked by the sender (6.2.1).
    pub fn peer_rwnd(&self) -> usize {
        self.rwnd
    }

    /// Bytes of DATA (wire size) in flight to `path`.
    pub fn flight_size(&self, path: usize) -> usize {
        self.outstanding.values().filter(|o| o.path == path && o.state == OutState::InFlight).map(|o| o.size).sum()
    }

    pub fn path_count(&self) -> usize {
        self.paths.len()
    }

    pub fn outbound_streams(&self) -> u16 {
        self.outbound_streams
    }

    /// Smallest PMDCS over all paths (AMDCS, 7.3 point 2).
    pub fn amdcs(&self) -> usize {
        self.paths.iter().map(PathCc::pmdcs).min().unwrap_or(0)
    }

    /// Largest user-data size of one DATA chunk: AMDCS minus the DATA header,
    /// rounded down to a multiple of four so inner fragments need no padding.
    pub fn max_fragment_len(&self) -> usize {
        (self.amdcs() - SCTP_DATA_CHUNK_HEADER_LEN) & !3
    }

    /// Peer buffer size from INIT / INIT ACK; also the initial rwnd (6.2.1 A).
    pub fn set_peer_rwnd(&mut self, rwnd: u32) {
        self.rwnd = rwnd as usize;
        self.peer_buffer = rwnd as usize;
    }

    /// Changed PMTU of one destination (7.3, RFC 8899 / RFC 1191 outcome).
    /// Congestion control of that path is not reset (the route is unchanged);
    /// chunks already fragmented keep their size (6.9: no re-fragmentation).
    pub fn set_path_pmtu(&mut self, path: usize, pmtu: usize) {
        let min = SCTP_COMMON_HEADER_LEN + SCTP_DATA_CHUNK_HEADER_LEN + 4;
        self.paths[path].pmtu = pmtu.max(min);
    }

    /// Reset congestion control of a path to initial values (7.2.5, route or
    /// DSCP change).
    pub fn reset_path_cc(&mut self, path: usize) {
        let p = &mut self.paths[path];
        p.cwnd = PathCc::initial_cwnd(p.pmtu, p.ipv6);
        p.ssthresh = u32::MAX as usize;
        p.pba = 0;
    }

    pub fn is_shutdown_pending(&self) -> bool {
        self.shutdown_pending
    }

    /// Stop accepting new user data (SHUTDOWN-PENDING and later states, 9.2).
    pub fn begin_shutdown(&mut self) {
        self.shutdown_pending = true;
    }

    fn packet(&self, chunks: Vec<SctpChunk>) -> SctpPacket {
        SctpPacket {
            source_port: self.local_port,
            destination_port: self.remote_port,
            verification_tag: self.peer_tag,
            chunks,
        }
    }

    // --------------------------------------------------------------- sender

    /// Accept one user message: fragment it by the AMDCS (6.9), assign TSNs
    /// (consecutive) and one SSN (ordered), and queue the chunks. Nothing is
    /// transmitted until `poll_transmit`.
    pub fn queue_message(
        &mut self,
        stream_id: u16,
        ppid: u32,
        unordered: bool,
        sack_immediately: bool,
        data: &[u8],
    ) -> Result<usize, SctpDataError> {
        if self.shutdown_pending {
            return Err(SctpDataError::ShuttingDown);
        }
        if data.is_empty() {
            return Err(SctpDataError::EmptyMessage);
        }
        if stream_id >= self.outbound_streams {
            return Err(SctpDataError::InvalidStream(stream_id));
        }
        // No partial delivery API: a message larger than the peer's receive buffer could never be reassembled.
        if data.len() > self.peer_buffer {
            return Err(SctpDataError::MessageTooLarge(data.len()));
        }
        let outstanding_bytes: usize = self.outstanding.values().map(|o| o.chunk.user_data.len()).sum();
        if self.queued_bytes + outstanding_bytes + data.len() > self.params.send_buffer {
            return Err(SctpDataError::SendBufferFull);
        }
        let frag = self.max_fragment_len();
        let ssn = if unordered {
            0
        } else {
            let s = &mut self.next_ssn[usize::from(stream_id)];
            let v = *s;
            *s = s.wrapping_add(1);
            v
        };
        let pieces: Vec<&[u8]> = data.chunks(frag).collect();
        let n = pieces.len();
        for (i, piece) in pieces.into_iter().enumerate() {
            self.queue.push_back(SctpDataChunk {
                tsn: self.next_tsn,
                stream_id,
                stream_sequence: ssn,
                payload_protocol_id: ppid,
                unordered,
                beginning: i == 0,
                ending: i + 1 == n,
                sack_immediately: sack_immediately && i + 1 == n,
                user_data: piece.to_vec(),
            });
            self.next_tsn = self.next_tsn.wrapping_add(1);
        }
        self.queued_bytes += data.len();
        Ok(n)
    }

    /// Queue one ordered, unfragmented user message and transmit it at once
    /// on path 0 when the windows allow (convenience for single-path use).
    pub fn send(&mut self, stream_id: u16, ppid: u32, data: &[u8]) -> Result<SctpPacket, SctpDataError> {
        if data.len() > self.max_fragment_len() {
            return Err(SctpDataError::MessageTooLarge(data.len()));
        }
        let before = self.clock;
        self.queue_message(stream_id, ppid, false, false, data)?;
        let mut pkts = self.poll_transmit(before, 0);
        if pkts.is_empty() {
            // Windows closed: the caller learns it through poll_transmit later.
            return Err(SctpDataError::SendBufferFull);
        }
        Ok(pkts.remove(0))
    }

    /// Extended (wrap-free) key of a TSN near the send window.
    fn key_of(&self, tsn: u32) -> u64 {
        (self.cum_key as i64 + i64::from(tsn.wrapping_sub(self.cum_ack_point) as i32)) as u64
    }

    /// Extended key of a received TSN relative to the receive cumulative point.
    fn rx_key_of(&self, tsn: u32) -> u64 {
        (self.rx_cum_key as i64 + i64::from(tsn.wrapping_sub(self.cum_tsn) as i32)) as u64
    }

    fn mark_retransmit(&mut self, key: u64) {
        if let Some(o) = self.outstanding.get_mut(&key) {
            if o.state == OutState::InFlight {
                o.state = OutState::Retransmit;
                self.rwnd += o.chunk.user_data.len(); // 6.2.1 C
            }
        }
    }

    /// 7.2.1/7.2.2: while no data is sent to a path, cwnd decays to
    /// max(cwnd / 2, 4 * PMDCS) once per RTO; ssthresh takes cwnd first.
    fn idle_decay(&mut self, now: u64, path: usize) {
        if self.outstanding.values().any(|o| o.path == path) {
            self.paths[path].last_activity = now;
            return;
        }
        let p = &mut self.paths[path];
        if !p.sent_data {
            return;
        }
        let mut steps = 0;
        while now.saturating_sub(p.last_activity) >= p.rto && steps < 64 {
            if steps == 0 {
                p.ssthresh = p.cwnd;
            }
            let floor = 4 * p.pmdcs();
            if p.cwnd > floor {
                p.cwnd = (p.cwnd / 2).max(floor);
            }
            p.last_activity += p.rto;
            steps += 1;
        }
    }

    /// Transmit what the windows allow to destination `path`: retransmissions
    /// first (rule C), then new data limited by rwnd (A), cwnd with one
    /// packet of overbooking (B) and Max.Burst (D). A pending fast retransmit
    /// or T3 retransmission goes out first as exactly one packet regardless of
    /// cwnd (7.2.4 step 3, 6.3.3 E3). Returns one SCTP packet per element,
    /// each at most PMTU bytes.
    pub fn poll_transmit(&mut self, now: u64, path: usize) -> Vec<SctpPacket> {
        self.clock = self.clock.max(now);
        let mut out = Vec::new();
        self.idle_decay(now, path);
        if self.forced_rtx {
            self.forced_rtx = false;
            if let Some(p) = self.build_packet(now, path, Mode::Retransmit) {
                out.push(p);
            }
        }
        // Rule C: remaining chunks marked for retransmission, limited by cwnd.
        while self.has_retransmit() && self.flight_size(path) < self.paths[path].cwnd {
            match self.build_packet(now, path, Mode::Retransmit) {
                Some(p) => out.push(p),
                None => break,
            }
        }
        // Rule D/E: new data.
        let mut burst = 0;
        while !self.queue.is_empty()
            && !self.has_retransmit()
            && burst < self.params.max_burst
            && self.flight_size(path) < self.paths[path].cwnd
        {
            match self.build_packet(now, path, Mode::New) {
                Some(p) => {
                    out.push(p);
                    burst += 1;
                }
                None => break,
            }
        }
        out
    }

    fn has_retransmit(&self) -> bool {
        self.outstanding.values().any(|o| o.state == OutState::Retransmit)
    }

    /// Assemble one packet of chunks for `path`; control chunks (a pending
    /// SACK) first (6.10), DATA in increasing TSN order.
    fn build_packet(&mut self, now: u64, path: usize, mode: Mode) -> Option<SctpPacket> {
        let pmtu = self.paths[path].pmtu;
        let mut room = pmtu.checked_sub(SCTP_COMMON_HEADER_LEN)?;
        let mut selected: Vec<u64> = Vec::new();
        match mode {
            Mode::Retransmit => {
                for (&key, o) in &self.outstanding {
                    if o.state != OutState::Retransmit {
                        continue;
                    }
                    if o.size > room {
                        if selected.is_empty() {
                            // A chunk larger than the (reduced) PMTU is sent alone (IP fragmentation, 6.9).
                            selected.push(key);
                        }
                        break;
                    }
                    room -= o.size;
                    selected.push(key);
                }
            }
            Mode::New => {
                let mut count = 0usize;
                let mut rwnd = self.rwnd;
                let none_in_flight = self.outstanding.values().all(|o| o.state != OutState::InFlight);
                let mut probe_sent = false;
                for c in &self.queue {
                    let size = wire_size(c.user_data.len());
                    let len = c.user_data.len();
                    // Rule A: rwnd smaller than the next chunk blocks new data, except a zero window probe.
                    let probe = count == 0 && rwnd < len && none_in_flight;
                    if rwnd < len && !probe {
                        break;
                    }
                    if size > room {
                        if count == 0 {
                            count = 1; // oversize after a PMTU decrease: alone
                        }
                        break;
                    }
                    room -= size;
                    rwnd = rwnd.saturating_sub(len);
                    count += 1;
                    if probe {
                        probe_sent = true;
                        break;
                    }
                }
                if probe_sent {
                    self.zwp_outstanding = true;
                }
                for _ in 0..count {
                    let c = self.queue.pop_front().unwrap();
                    self.queued_bytes -= c.user_data.len();
                    let size = wire_size(c.user_data.len());
                    let key = self.key_of(c.tsn);
                    self.outstanding.insert(
                        key,
                        Out {
                            chunk: c,
                            size,
                            path,
                            state: OutState::Retransmit, // overwritten to InFlight below
                            misses: 0,
                            fast_rtxed: false,
                            retransmitted: false,
                            sent_at: 0,
                        },
                    );
                    selected.push(key);
                }
            }
        }
        if selected.is_empty() {
            return None;
        }
        // Mark sent, update rwnd (6.2.1 B), timers (R1) and RTT probes.
        let lowest = self.outstanding.keys().next().copied();
        let mut chunks = Vec::new();
        for key in selected {
            let o = self.outstanding.get_mut(&key).unwrap();
            let was_new = mode == Mode::New;
            if !was_new {
                o.retransmitted = true;
            }
            o.state = OutState::InFlight;
            o.path = path;
            o.sent_at = now;
            let len = o.chunk.user_data.len();
            let tsn = o.chunk.tsn;
            chunks.push(o.chunk.encode());
            self.rwnd = self.rwnd.saturating_sub(len);
            let p = &mut self.paths[path];
            p.sent_data = true;
            p.last_activity = now;
            if was_new && p.probe.is_none() {
                p.probe = Some((key, now));
            }
            if !was_new {
                // Karn (C5): a retransmission invalidates measurements of TSNs >= tsn.
                for q in &mut self.paths {
                    if matches!(q.probe, Some((k, _)) if k >= key) {
                        q.probe = None;
                    }
                }
            }
            let _ = tsn;
            let p = &mut self.paths[path];
            match p.t3 {
                None => p.t3 = Some(now + p.rto),
                Some(_) if !was_new && Some(key) == lowest => p.t3 = Some(now + p.rto),
                _ => {}
            }
        }
        let mut with_sack = Vec::new();
        if self.sack_now || self.sack_deadline.is_some() {
            // 6.1: bundle a SACK before DATA when it fits in the PMTU.
            let sack_len = self.sack_wire_len();
            let data_len: usize = chunks.iter().map(|c| (c.wire_len() + 3) & !3).sum();
            if SCTP_COMMON_HEADER_LEN + sack_len + data_len <= pmtu {
                if let Ok(s) = self.make_sack_chunk() {
                    with_sack.push(s);
                }
            }
        }
        with_sack.extend(chunks);
        Some(self.packet(with_sack))
    }

    fn sack_wire_len(&self) -> usize {
        let dups = self.duplicates.len().min(MAX_DUPLICATES_PER_SACK);
        16 + 4 * (self.gap_blocks().len() + dups)
    }

    /// Earliest time a running T3-rtx, SACK delay timer fires.
    pub fn next_timer(&self) -> Option<u64> {
        self.paths.iter().filter_map(|p| p.t3).chain(self.sack_deadline).min()
    }

    pub fn t3_deadline(&self, path: usize) -> Option<u64> {
        self.paths[path].t3
    }

    /// Make the T3-rtx timer of `path` expire at `now` (lower-layer failure
    /// notification, RFC 9260 8.2): the next `on_timer` retransmits.
    pub fn force_t3(&mut self, path: usize, now: u64) {
        if self.paths[path].t3.is_some() {
            self.paths[path].t3 = Some(now);
        }
    }

    /// Run T3-rtx timers due at `now` (6.3.3): per expired path E1 (7.2.3
    /// slow start, cwnd = PMDCS), E2 (RTO doubled, bounded by RTO.Max); every
    /// chunk in flight to that path is marked for retransmission and a
    /// single-packet retransmission is armed for the next `poll_transmit`
    /// (E3, any path chosen by the caller, 6.4.1).
    pub fn on_timer(&mut self, now: u64) -> Vec<T3Expiry> {
        self.clock = self.clock.max(now);
        let mut expired = Vec::new();
        for pi in 0..self.paths.len() {
            match self.paths[pi].t3 {
                Some(d) if d <= now => {}
                _ => continue,
            }
            let in_flight: Vec<u64> = self
                .outstanding
                .iter()
                .filter(|(_, o)| o.path == pi && o.state == OutState::InFlight)
                .map(|(&t, _)| t)
                .collect();
            let zwp = self.zwp_outstanding && self.rwnd == 0;
            let max = self.params.rto_max_us;
            let p = &mut self.paths[pi];
            p.t3 = None;
            if in_flight.is_empty() {
                continue;
            }
            // E1
            p.ssthresh = (p.cwnd / 2).max(4 * p.pmdcs());
            p.cwnd = p.pmdcs();
            p.pba = 0;
            // E2
            p.rto = (p.rto * 2).min(max);
            p.probe = None;
            for t in in_flight {
                self.mark_retransmit(t);
            }
            self.forced_rtx = true;
            expired.push(T3Expiry { path: pi, zero_window_probe: zwp });
        }
        expired
    }

    /// A packet carrying a HEARTBEAT ACK / INIT exchange produced an RTT
    /// sample for `path` (6.3.1 C2/C3/C6/C7).
    pub fn rtt_sample(&mut self, path: usize, r: u64) {
        let (min, max) = (self.params.rto_min_us, self.params.rto_max_us);
        let p = &mut self.paths[path];
        match p.srtt {
            None => {
                p.srtt = Some(r);
                p.rttvar = r / 2;
            }
            Some(s) => {
                // RTTVAR uses SRTT before it is updated (note under C3). Beta = 1/4, Alpha = 1/8.
                let diff = s.abs_diff(r);
                p.rttvar = (3 * p.rttvar + diff) / 4;
                p.srtt = Some((7 * s + r) / 8);
            }
        }
        if p.rttvar == 0 {
            p.rttvar = CLOCK_GRANULARITY_US; // G1
        }
        p.rto = (p.srtt.unwrap() + 4 * p.rttvar).clamp(min, max);
    }

    /// SHUTDOWN received: acknowledge everything up to `cum` without gap
    /// information and without interpreting missing gaps as reneging (3.3.8).
    pub fn on_cumulative_ack(&mut self, now: u64, cum: u32) -> usize {
        let sack = SctpSackChunk {
            cumulative_tsn_ack: cum,
            advertised_receiver_window: u32::try_from(self.rwnd + self.outstanding_inflight_bytes()).unwrap_or(u32::MAX),
            gap_ack_blocks: Vec::new(),
            duplicate_tsns: Vec::new(),
        };
        self.process_sack(now, &sack, false).0
    }

    fn outstanding_inflight_bytes(&self) -> usize {
        self.outstanding.values().filter(|o| o.state == OutState::InFlight).map(|o| o.chunk.user_data.len()).sum()
    }

    /// T3-rtx retransmission or fast retransmit is waiting to be sent.
    pub fn retransmit_pending(&self) -> bool {
        self.forced_rtx || self.has_retransmit()
    }

    /// Old API: retransmit every outstanding chunk in one packet (kept for
    /// callers that drive T3 themselves). Prefer `on_timer` + `poll_transmit`.
    pub fn retransmit(&self) -> Option<SctpPacket> {
        if self.outstanding.is_empty() {
            return None;
        }
        Some(self.packet(self.outstanding.values().filter(|o| o.state != OutState::GapAcked).map(|o| o.chunk.encode()).collect::<Vec<_>>()))
            .filter(|p| !p.chunks.is_empty())
    }

    /// Returns (newly acknowledged payload bytes, cumulative TSN advanced).
    fn process_sack(&mut self, now: u64, sack: &SctpSackChunk, report_gaps: bool) -> (usize, bool) {
        let cum = sack.cumulative_tsn_ack;
        // 6.2.1 D i: out-of-order SACK.
        if tsn_lt(cum, self.cum_ack_point) {
            return (0, false);
        }
        let new_cum_key = self.key_of(cum);
        // A cumulative ack beyond anything sent is invalid; ignore it.
        let highest_sent = self.outstanding.keys().next_back().copied().unwrap_or(self.cum_key);
        if new_cum_key > highest_sent {
            return (0, false);
        }
        let npaths = self.paths.len();
        let flight_before: Vec<usize> = (0..npaths).map(|p| self.flight_size(p)).collect();
        let lowest_per_path: Vec<Option<u64>> = (0..npaths)
            .map(|p| self.outstanding.iter().find(|(_, o)| o.path == p && o.state != OutState::GapAcked).map(|(&k, _)| k))
            .collect();
        let advanced = new_cum_key > self.cum_key;
        let mut acked_cum = vec![0usize; npaths];
        let mut acked_any = vec![0usize; npaths];
        let mut acked_bytes = 0usize;
        let mut rtt: Vec<(usize, u64)> = Vec::new();
        let mut earliest_acked = vec![false; npaths];

        // Cumulative acknowledgement.
        let cum_acked: Vec<u64> = self.outstanding.keys().copied().take_while(|&k| k <= new_cum_key).collect();
        for k in cum_acked {
            let o = self.outstanding.remove(&k).unwrap();
            let len = o.chunk.user_data.len();
            if o.state == OutState::InFlight {
                acked_cum[o.path] += o.size;
                acked_any[o.path] += o.size;
            }
            if o.state != OutState::GapAcked {
                acked_bytes += len;
            }
            if lowest_per_path[o.path] == Some(k) {
                earliest_acked[o.path] = true;
            }
            if let Some((pk, sent)) = self.paths[o.path].probe {
                if pk == k {
                    if !o.retransmitted {
                        rtt.push((o.path, now.saturating_sub(sent)));
                    }
                    self.paths[o.path].probe = None;
                }
            }
        }
        self.cum_ack_point = cum;
        self.cum_key = new_cum_key;

        // Gap Ack Blocks (offsets relative to this SACK's cumulative TSN).
        let mut gap_set: BTreeSet<u64> = BTreeSet::new();
        let mut htna: Option<u64> = None;
        let mut highest_gap: Option<u64> = None;
        for g in &sack.gap_ack_blocks {
            let (a, b) = (self.cum_key + u64::from(g.start), self.cum_key + u64::from(g.end));
            for k in a..=b {
                gap_set.insert(k);
            }
            if highest_gap.map_or(true, |h| h < b) {
                highest_gap = Some(b);
            }
        }
        if report_gaps {
            let keys: Vec<u64> = self.outstanding.keys().copied().collect();
            for k in keys {
                let in_gap = gap_set.contains(&k);
                let o = self.outstanding.get_mut(&k).unwrap();
                match (in_gap, o.state) {
                    (true, OutState::GapAcked) => {}
                    (true, _) => {
                        // Newly acknowledged by a Gap Ack Block.
                        let was_flight = o.state == OutState::InFlight;
                        let (size, path, len) = (o.size, o.path, o.chunk.user_data.len());
                        let retransmitted = o.retransmitted;
                        o.state = OutState::GapAcked;
                        if was_flight {
                            acked_any[path] += size;
                        }
                        acked_bytes += len;
                        if htna.map_or(true, |h| h < k) {
                            htna = Some(k);
                        }
                        if lowest_per_path[path] == Some(k) {
                            earliest_acked[path] = true;
                        }
                        if let Some((pk, sent)) = self.paths[path].probe {
                            if pk == k {
                                if !retransmitted {
                                    rtt.push((path, now.saturating_sub(sent)));
                                }
                                self.paths[path].probe = None;
                            }
                        }
                    }
                    (false, OutState::GapAcked) => {
                        // Reneging (6.2.1 D iii): back in flight, one miss indication (R4).
                        o.state = OutState::InFlight;
                        o.misses = o.misses.saturating_add(1);
                        let p = &mut self.paths[o.path];
                        if p.t3.is_none() {
                            p.t3 = Some(now + p.rto);
                        }
                    }
                    _ => {}
                }
            }
        }

        self.last_acked_paths = (0..npaths).filter(|&p| acked_any[p] > 0 || acked_cum[p] > 0).collect();

        // RTT measurements and RTO update (C3).
        for (p, r) in rtt {
            self.rtt_sample(p, r);
        }

        // rwnd = a_rwnd - bytes still outstanding (6.2.1 D ii).
        let outstanding = self.outstanding_inflight_bytes();
        self.rwnd = (sack.advertised_receiver_window as usize).saturating_sub(outstanding);
        if self.rwnd > 0 {
            self.zwp_outstanding = false;
        }

        // Fast recovery exit (6.2.1 D iv).
        let in_fr = self.fast_recovery_exit.is_some();
        if let Some(exit) = self.fast_recovery_exit {
            if exit <= new_cum_key {
                self.fast_recovery_exit = None;
            }
        }

        // Congestion window (7.2.1, 7.2.2) before any loss reaction (7.2.4 note).
        for p in 0..npaths {
            let flight_after = self.flight_size(p);
            let any_left = self.outstanding.values().any(|o| o.path == p);
            let path = &mut self.paths[p];
            if path.cwnd <= path.ssthresh {
                // Slow start: cumulative advance, cwnd fully used, not in fast recovery.
                if advanced && acked_cum[p] > 0 && !in_fr && flight_before[p] >= path.cwnd {
                    path.cwnd += acked_cum[p].min(path.pmdcs()); // L = 1
                }
            } else {
                path.pba += acked_any[p];
                if path.pba >= path.cwnd {
                    if flight_before[p] >= path.cwnd {
                        path.pba -= path.cwnd;
                        path.cwnd += path.pmdcs();
                    } else {
                        path.pba = path.cwnd;
                    }
                }
            }
            if flight_after == 0 && !any_left {
                path.pba = 0;
            }
        }

        // Miss indications (HTNA) and fast retransmit (7.2.4).
        let bound = if in_fr && advanced { highest_gap } else { htna };
        let mut marked: Vec<u64> = Vec::new();
        if report_gaps {
            if let Some(b) = bound {
                for (&k, o) in self.outstanding.iter_mut() {
                    if k < b && o.state == OutState::InFlight {
                        o.misses = o.misses.saturating_add(1);
                        if o.misses >= FAST_RTX_MISS_THRESHOLD && !o.fast_rtxed {
                            marked.push(k);
                        }
                    }
                }
            }
        }
        if !marked.is_empty() {
            let paths_hit: BTreeSet<usize> = marked.iter().map(|k| self.outstanding[k].path).collect();
            let entering = self.fast_recovery_exit.is_none();
            if entering {
                for &p in &paths_hit {
                    let pc = &mut self.paths[p];
                    pc.ssthresh = (pc.cwnd / 2).max(4 * pc.pmdcs());
                    pc.cwnd = pc.ssthresh;
                    pc.pba = 0;
                }
                self.fast_recovery_exit = self.outstanding.keys().next_back().copied();
            }
            for &k in &marked {
                self.mark_retransmit(k);
                if let Some(o) = self.outstanding.get_mut(&k) {
                    o.fast_rtxed = true;
                }
            }
            if entering {
                self.forced_rtx = true;
            }
        }

        // Timer rules R2/R3 per path.
        for p in 0..npaths {
            let has = self.outstanding.values().any(|o| o.path == p && o.state != OutState::GapAcked);
            let pc = &mut self.paths[p];
            if !has {
                pc.t3 = None; // R2
            } else if earliest_acked[p] {
                pc.t3 = Some(now + pc.rto); // R3
            } else if pc.t3.is_none() {
                pc.t3 = Some(now + pc.rto);
            }
        }
        (acked_bytes, advanced)
    }

    // ------------------------------------------------------------- receiver

    /// Process an inbound packet: deliver reassembled, ordered user messages
    /// and apply SACKs. Uses the clock of the last `poll_transmit` /
    /// `receive_at`; prefer `receive_at`.
    pub fn receive(&mut self, packet: &SctpPacket) -> Result<Vec<SctpDelivered>, SctpDataError> {
        let now = self.clock;
        let rx = self.receive_at(now, packet)?;
        if let Some(&s) = rx.invalid_streams.first() {
            return Err(SctpDataError::InvalidStream(s));
        }
        Ok(rx.delivered)
    }

    pub fn receive_at(&mut self, now: u64, packet: &SctpPacket) -> Result<SctpRx, SctpDataError> {
        self.clock = self.clock.max(now);
        if packet.source_port != self.remote_port || packet.destination_port != self.local_port {
            return Err(SctpDataError::WrongPorts);
        }
        if packet.verification_tag != self.local_tag {
            return Err(SctpDataError::WrongVerificationTag {
                expected: self.local_tag,
                received: packet.verification_tag,
            });
        }
        let mut rx = SctpRx::default();
        let mut data_in_packet = false;
        let mut dup_only = true;
        let mut immediate = false;
        for chunk in &packet.chunks {
            match chunk.chunk_type {
                SCTP_CHUNK_DATA => {
                    let d = SctpDataChunk::parse(chunk)?;
                    if d.user_data.is_empty() {
                        return Err(SctpDataError::NoUserData(d.tsn));
                    }
                    data_in_packet = true;
                    if d.sack_immediately {
                        immediate = true;
                    }
                    let fresh = self.on_data(d, &mut rx)?;
                    if fresh {
                        dup_only = false;
                    }
                }
                SCTP_CHUNK_SACK => {
                    let (bytes, adv) = self.process_sack(now, &SctpSackChunk::parse(chunk)?, true);
                    rx.acked_bytes += bytes;
                    rx.progress |= adv;
                    for p in self.last_acked_paths.drain(..) {
                        if !rx.acked_paths.contains(&p) {
                            rx.acked_paths.push(p);
                        }
                    }
                }
                _ => {} // other control chunks belong to other layers
            }
        }
        if data_in_packet {
            self.packets_since_sack += 1;
            let gaps = !self.above_cum.is_empty();
            if immediate || gaps || (dup_only && !self.duplicates.is_empty()) || self.packets_since_sack >= 2 || self.params.sack_delay_us == 0 {
                self.sack_now = true;
            } else if self.sack_deadline.is_none() {
                self.sack_deadline = Some(now + self.params.sack_delay_us.min(500_000)); // SACK.Delay <= 500 ms
            }
        }
        Ok(rx)
    }

    /// Receive window to advertise: buffer size minus bytes held for
    /// reassembly or reordering (6.2 A-D).
    fn a_rwnd(&self) -> u32 {
        self.params.receive_window.saturating_sub(u32::try_from(self.rx_bytes).unwrap_or(u32::MAX))
    }

    fn on_data(&mut self, d: SctpDataChunk, rx: &mut SctpRx) -> Result<bool, SctpDataError> {
        let delta = i64::from(d.tsn.wrapping_sub(self.cum_tsn) as i32);
        let key = self.rx_key_of(d.tsn);
        // Duplicate or at/below the cumulative point.
        if delta <= 0 || self.above_cum.contains(&key) {
            if self.duplicates.len() < MAX_DUPLICATES_PER_SACK {
                self.duplicates.push(d.tsn);
            }
            return Ok(false);
        }
        // TSN window representable by Gap Ack Block offsets.
        if delta > 0xffff {
            return Ok(false);
        }
        // 6.2: with no buffer space drop DATA beyond the largest TSN received so far
        // (and do not report it); a SACK goes out immediately.
        if self.a_rwnd() == 0 && key > self.highest_key {
            self.sack_now = true;
            return Ok(false);
        }
        self.above_cum.insert(key);
        self.highest_key = self.highest_key.max(key);
        while self.above_cum.remove(&(self.rx_cum_key + 1)) {
            self.rx_cum_key += 1;
            self.cum_tsn = self.cum_tsn.wrapping_add(1);
        }
        if d.stream_id >= self.inbound_streams {
            // 6.5: acknowledge normally, report ERROR cause 1, do not deliver.
            rx.invalid_streams.push(d.stream_id);
            return Ok(true);
        }
        self.rx_bytes += d.user_data.len();
        self.frags.insert(
            key,
            RxChunk {
                stream_id: d.stream_id,
                ssn: d.stream_sequence,
                ppid: d.payload_protocol_id,
                unordered: d.unordered,
                beginning: d.beginning,
                ending: d.ending,
                data: d.user_data,
            },
        );
        self.try_reassemble(key, rx)?;
        Ok(true)
    }

    /// Reassemble the message containing the fragment at `key`, if complete
    /// (6.9), then hand it to ordered or unordered delivery.
    fn try_reassemble(&mut self, key: u64, rx: &mut SctpRx) -> Result<(), SctpDataError> {
        let (stream, ssn, unordered) = {
            let c = &self.frags[&key];
            (c.stream_id, c.ssn, c.unordered)
        };
        let same = |c: &RxChunk| c.stream_id == stream && c.unordered == unordered && (unordered || c.ssn == ssn);
        // Message boundaries must be consistent with the neighbouring TSNs (6.9): a B fragment
        // cannot follow a fragment that did not end its message, nor an E precede a non-B.
        let (is_begin, is_end) = (self.frags[&key].beginning, self.frags[&key].ending);
        if is_begin && key > 1 && self.frags.get(&(key - 1)).is_some_and(|p| !p.ending) {
            return Err(SctpDataError::ProtocolViolation);
        }
        if is_end && self.frags.get(&(key + 1)).is_some_and(|n| !n.beginning) {
            return Err(SctpDataError::ProtocolViolation);
        }
        // Walk back to a B fragment through contiguous TSNs.
        let mut first = key;
        while !self.frags[&first].beginning {
            match self.frags.get(&(first - 1)) {
                Some(p) if !p.ending => {
                    if !same(p) {
                        return Err(SctpDataError::ProtocolViolation);
                    }
                    first -= 1;
                }
                _ => return Ok(()), // missing, or the previous message ended: incomplete
            }
        }
        // Walk forward to an E fragment.
        let mut last = key;
        while !self.frags[&last].ending {
            match self.frags.get(&(last + 1)) {
                Some(n) if !n.beginning => {
                    if !same(n) {
                        return Err(SctpDataError::ProtocolViolation);
                    }
                    last += 1;
                }
                Some(_) => return Err(SctpDataError::ProtocolViolation), // new B before E
                None => return Ok(()),
            }
        }
        let mut data = Vec::new();
        let ppid = self.frags[&first].ppid;
        for k in first..=last {
            let c = self.frags.remove(&k).unwrap();
            self.rx_bytes -= c.data.len();
            data.extend_from_slice(&c.data);
        }
        let msg = SctpDelivered { stream_id: stream, payload_protocol_id: ppid, data };
        let s = usize::from(stream);
        if unordered {
            rx.delivered.push(msg);
            return Ok(());
        }
        self.rx_bytes += msg.data.len();
        self.reorder[s].insert(ssn, msg);
        while let Some(m) = self.reorder[s].remove(&self.expected_ssn[s]) {
            self.rx_bytes -= m.data.len();
            rx.delivered.push(m);
            self.expected_ssn[s] = self.expected_ssn[s].wrapping_add(1);
        }
        Ok(())
    }

    /// An immediate SACK is required, or the delayed-SACK timer expired.
    pub fn sack_ready(&self, now: u64) -> bool {
        self.sack_now || self.sack_deadline.is_some_and(|d| d <= now)
    }

    /// Whether DATA arrived since the last SACK (old API).
    pub fn sack_due(&self) -> bool {
        self.sack_now
    }

    pub fn sack_deadline(&self) -> Option<u64> {
        self.sack_deadline
    }

    fn gap_blocks(&self) -> Vec<SctpGapAckBlock> {
        let mut gaps = Vec::new();
        let mut run: Option<(u64, u64)> = None;
        for &k in &self.above_cum {
            let off = k - self.rx_cum_key;
            run = match run {
                Some((s, e)) if off == e + 1 => Some((s, off)),
                Some((s, e)) => {
                    gaps.push(SctpGapAckBlock { start: s as u16, end: e as u16 });
                    Some((off, off))
                }
                None => Some((off, off)),
            };
        }
        if let Some((s, e)) = run {
            gaps.push(SctpGapAckBlock { start: s as u16, end: e as u16 });
        }
        gaps
    }

    fn make_sack_chunk(&mut self) -> Result<SctpChunk, SctpDataError> {
        let min_pmtu = self.paths.iter().map(|p| p.pmtu).min().unwrap_or(1480);
        // SACK must fit the PMTU together with the common header: 16 octets fixed.
        let max_entries = (min_pmtu - SCTP_COMMON_HEADER_LEN - 16) / 4;
        let mut gaps = self.gap_blocks();
        gaps.truncate(max_entries);
        let dup_room = max_entries - gaps.len();
        let take = self.duplicates.len().min(dup_room).min(MAX_DUPLICATES_PER_SACK);
        let dups: Vec<u32> = self.duplicates.drain(..take).collect();
        self.duplicates.clear();
        let sack = SctpSackChunk {
            cumulative_tsn_ack: self.cum_tsn,
            advertised_receiver_window: self.a_rwnd(),
            gap_ack_blocks: gaps,
            duplicate_tsns: dups,
        };
        self.sack_now = false;
        self.sack_deadline = None;
        self.packets_since_sack = 0;
        Ok(sack.encode()?)
    }

    /// Build a SACK reporting the cumulative TSN, gap blocks, and duplicates.
    pub fn build_sack(&mut self) -> Result<SctpPacket, SctpDataError> {
        let c = self.make_sack_chunk()?;
        Ok(self.packet(vec![c]))
    }

    /// The SACK chunk alone (for bundling with SHUTDOWN, 9.2).
    pub fn take_sack_chunk(&mut self) -> Result<SctpChunk, SctpDataError> {
        self.make_sack_chunk()
    }

    /// Whether gaps or duplicates need a SACK next to a SHUTDOWN chunk (9.2).
    pub fn needs_sack_with_shutdown(&self) -> bool {
        !self.above_cum.is_empty() || !self.duplicates.is_empty()
    }

    /// Bytes buffered for reassembly / reordering (drives a_rwnd).
    pub fn rx_buffered(&self) -> usize {
        self.rx_bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    New,
    Retransmit,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (SctpDataEndpoint, SctpDataEndpoint) {
        let a = SctpDataEndpoint::new(40000, 38412, 0xa, 0xb, 1000, u32::MAX - 2, 2, 2, 65_535);
        let b = SctpDataEndpoint::new(38412, 40000, 0xb, 0xa, u32::MAX - 2, 1000, 2, 2, 65_535);
        (a, b)
    }

    fn wire(p: &SctpPacket) -> SctpPacket {
        SctpPacket::parse(&p.encode().unwrap()).unwrap()
    }

    #[test]
    fn delivers_in_order_and_acks() {
        let (mut a, mut b) = pair();
        let p = a.send(0, 60, b"hello").unwrap();
        let got = b.receive(&wire(&p)).unwrap();
        assert_eq!(got, vec![SctpDelivered { stream_id: 0, payload_protocol_id: 60, data: b"hello".to_vec() }]);
        assert!(b.sack_due());
        let sack = b.build_sack().unwrap();
        a.receive(&wire(&sack)).unwrap();
        assert_eq!(a.outstanding(), 0);
    }

    #[test]
    fn loss_is_reported_by_gap_blocks_and_recovered() {
        let (mut a, mut b) = pair();
        let mut sent = Vec::new();
        for i in 0..5u8 {
            sent.push(a.send(1, 60, &[i]).unwrap());
        }
        let mut got = Vec::new();
        for (i, p) in sent.iter().enumerate() {
            if i != 1 {
                got.extend(b.receive(&wire(p)).unwrap());
            }
        }
        assert_eq!(got.len(), 1); // only the first is deliverable in order
        let sack = SctpSackChunk::parse(&b.build_sack().unwrap().chunks[0]).unwrap();
        assert_eq!(sack.cumulative_tsn_ack, 1000);
        assert_eq!(sack.gap_ack_blocks, vec![SctpGapAckBlock { start: 2, end: 4 }]);
        // Gap-acked chunks are freed from flight; the lost one stays outstanding.
        a.receive(&wire(&b.build_sack().unwrap())).unwrap();
        assert!(a.outstanding() >= 1);
        let retx = a.retransmit().unwrap();
        got.extend(b.receive(&wire(&retx)).unwrap());
        assert_eq!(got.iter().map(|m| m.data[0]).collect::<Vec<_>>(), vec![0, 1, 2, 3, 4]);
        a.receive(&wire(&b.build_sack().unwrap())).unwrap();
        assert_eq!(a.outstanding(), 0);
    }

    #[test]
    fn duplicates_are_reported_and_tsn_wraps() {
        let (mut a, mut b) = pair();
        // b -> a starts at TSN u32::MAX-2 and wraps through zero.
        let mut got = Vec::new();
        for i in 0..6u8 {
            let p = b.send(0, 60, &[i]).unwrap();
            got.extend(a.receive(&wire(&p)).unwrap());
            if i == 2 {
                assert!(a.receive(&wire(&p)).unwrap().is_empty());
            }
        }
        assert_eq!(got.len(), 6);
        let sack = SctpSackChunk::parse(&a.build_sack().unwrap().chunks[0]).unwrap();
        assert_eq!(sack.cumulative_tsn_ack, 2);
        assert_eq!(sack.duplicate_tsns, vec![u32::MAX]);
        b.receive(&wire(&a.build_sack().unwrap())).unwrap();
        assert_eq!(b.outstanding(), 0);
    }

    #[test]
    fn rejects_wrong_tag_and_bad_stream() {
        let (mut a, mut b) = pair();
        let mut p = a.send(0, 60, &[1]).unwrap();
        p.verification_tag = 0xdead;
        assert!(matches!(b.receive(&p), Err(SctpDataError::WrongVerificationTag { .. })));
        assert_eq!(a.send(2, 60, &[1]), Err(SctpDataError::InvalidStream(2)));
        assert_eq!(a.send(0, 60, &[]), Err(SctpDataError::EmptyMessage));
    }
}


#[cfg(test)]
mod dynamics {
    //! Virtual-time link between two endpoints: RTT, loss patterns, cwnd traces.
    use super::*;

    const RTT_HALF: u64 = 50_000; // 100 ms RTT

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Dir {
        AtoB,
        BtoA,
    }

    struct Sim {
        a: SctpDataEndpoint,
        b: SctpDataEndpoint,
        now: u64,
        wire: Vec<(u64, u64, Dir, SctpPacket)>, // (deliver time, seq, dir, packet)
        seq: u64,
        /// Decide whether to drop a packet: (direction, packet, nth DATA packet A->B so far)
        drop: Box<dyn FnMut(Dir, &SctpPacket, usize) -> bool>,
        data_pkts: usize,
        delivered: Vec<SctpDelivered>,
        t3_expiries: usize,
        trace: Vec<(u64, usize, usize, bool)>, // (time, cwnd, ssthresh, in_fast_recovery)
        a_data_sent: Vec<(u64, Vec<u32>)>,     // (time, TSNs) of each DATA packet A sent
        /// Everything sent in [start, end) is lost in both directions.
        blackout: (u64, u64),
    }

    fn params() -> SctpDataParams {
        SctpDataParams { rto_initial_us: 1_000_000, rto_min_us: 1_000_000, receive_window: 1 << 20, peer_rwnd: 1 << 20, send_buffer: 4 << 20, ..SctpDataParams::default() }
    }

    fn sim(drop: Box<dyn FnMut(Dir, &SctpPacket, usize) -> bool>) -> Sim {
        sim_with(params(), params(), drop)
    }

    fn sim_with(pa: SctpDataParams, pb: SctpDataParams, drop: Box<dyn FnMut(Dir, &SctpPacket, usize) -> bool>) -> Sim {
        Sim {
            a: SctpDataEndpoint::with_params(pa, 40000, 38412, 0xa, 0xb, 1000, 5000, 8, 8),
            b: SctpDataEndpoint::with_params(pb, 38412, 40000, 0xb, 0xa, 5000, 1000, 8, 8),
            now: 1,
            wire: Vec::new(),
            seq: 0,
            drop,
            data_pkts: 0,
            delivered: Vec::new(),
            t3_expiries: 0,
            trace: Vec::new(),
            a_data_sent: Vec::new(),
            blackout: (0, 0),
        }
    }

    fn is_data(p: &SctpPacket) -> bool {
        p.chunks.iter().any(|c| c.chunk_type == SCTP_CHUNK_DATA)
    }

    impl Sim {
        fn tx(&mut self, dir: Dir, p: SctpPacket) {
            // Everything crosses the real codec (CRC32c included).
            let p = SctpPacket::parse(&p.encode().unwrap()).unwrap();
            let mut nth = 0;
            if dir == Dir::AtoB && is_data(&p) {
                self.data_pkts += 1;
                nth = self.data_pkts;
                let tsns = p.chunks.iter().filter(|c| c.chunk_type == SCTP_CHUNK_DATA).map(|c| SctpDataChunk::parse(c).unwrap().tsn).collect();
                self.a_data_sent.push((self.now, tsns));
            }
            if (self.drop)(dir, &p, nth) || (self.blackout.0 <= self.now && self.now < self.blackout.1) {
                return;
            }
            self.seq += 1;
            self.wire.push((self.now + RTT_HALF, self.seq, dir, p));
        }

        fn pump_a(&mut self) {
            for p in self.a.poll_transmit(self.now, 0) {
                self.tx(Dir::AtoB, p);
            }
        }

        fn pump_b(&mut self) {
            for p in self.b.poll_transmit(self.now, 0) {
                self.tx(Dir::BtoA, p);
            }
            if self.b.sack_ready(self.now) {
                let s = self.b.build_sack().unwrap();
                self.tx(Dir::BtoA, s);
            }
        }

        /// Run until nothing is in flight and no timer is pending, or `until`.
        fn run(&mut self, until: u64) {
            self.pump_a();
            self.pump_b();
            loop {
                let next_pkt = self.wire.iter().map(|w| (w.0, w.1)).min();
                let next_timer = [self.a.next_timer(), self.b.next_timer()].into_iter().flatten().min();
                let t = match (next_pkt.map(|p| p.0), next_timer) {
                    (Some(a), Some(b)) => a.min(b),
                    (Some(a), None) => a,
                    (None, Some(b)) => b,
                    (None, None) => break,
                };
                if t > until {
                    break;
                }
                self.now = self.now.max(t);
                if let Some(pos) = self.wire.iter().position(|w| (w.0, w.1) == next_pkt.unwrap_or((u64::MAX, 0)) && w.0 <= self.now) {
                    let (_, _, dir, p) = self.wire.remove(pos);
                    match dir {
                        Dir::AtoB => {
                            let rx = self.b.receive_at(self.now, &p).unwrap();
                            self.delivered.extend(rx.delivered);
                        }
                        Dir::BtoA => {
                            self.a.receive_at(self.now, &p).unwrap();
                            self.trace.push((self.now, self.a.cwnd(0), self.a.ssthresh(0), self.a.in_fast_recovery()));
                        }
                    }
                }
                self.t3_expiries += self.a.on_timer(self.now).len();
                self.pump_a();
                self.pump_b();
            }
        }
    }

    #[test]
    fn fragmentation_and_reassembly_of_ordered_and_unordered_messages() {
        let mut s = sim(Box::new(|_, _, _| false));
        let big: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        let frags = s.a.queue_message(1, 60, false, false, &big).unwrap();
        assert_eq!(frags, (20_000 + 1451) / 1452); // ceil(20000 / max_fragment_len)
        assert_eq!(s.a.max_fragment_len(), 1452);
        s.a.queue_message(2, 61, true, false, b"small-unordered").unwrap();
        s.run(10_000_000);
        assert!(s.a.all_acked());
        assert_eq!(s.delivered.len(), 2);
        let m = s.delivered.iter().find(|m| m.stream_id == 1).unwrap();
        assert_eq!(m.data, big);
        assert_eq!(m.payload_protocol_id, 60);
    }

    #[test]
    fn fragment_flags_follow_rfc_9260_section_6_9() {
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 4, 4, 65_535);
        a.queue_message(0, 60, true, true, &vec![7u8; 3000]).unwrap();
        let pkts = a.poll_transmit(0, 0);
        let chunks: Vec<SctpDataChunk> =
            pkts.iter().flat_map(|p| p.chunks.iter()).map(|c| SctpDataChunk::parse(c).unwrap()).collect();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks.iter().map(|c| c.tsn).collect::<Vec<_>>(), vec![100, 101, 102]);
        assert_eq!(chunks.iter().map(|c| (c.beginning, c.ending)).collect::<Vec<_>>(), vec![(true, false), (false, false), (false, true)]);
        assert!(chunks.iter().all(|c| c.unordered && c.stream_sequence == 0));
        // I bit only on the last fragment (6.1).
        assert_eq!(chunks.iter().map(|c| c.sack_immediately).collect::<Vec<_>>(), vec![false, false, true]);
        // Everything fit in packets not exceeding the PMTU.
        for p in &pkts {
            assert!(p.encode().unwrap().len() <= 1480);
        }
    }

    #[test]
    fn reassembly_waits_for_missing_fragment_and_ignores_other_stream_loss() {
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 4, 4, 65_535);
        let mut b = SctpDataEndpoint::new(2, 1, 0xb, 0xa, 200, 100, 4, 4, 65_535);
        a.queue_message(0, 60, false, false, &vec![1u8; 4000]).unwrap(); // TSN 100..102 on stream 0
        a.queue_message(1, 60, false, false, b"s1-first").unwrap(); // TSN 103 stream 1
        let pkts = a.poll_transmit(0, 0);
        let all: Vec<SctpChunk> = pkts.iter().flat_map(|p| p.chunks.clone()).collect();
        assert_eq!(all.len(), 4);
        let one = |c: &SctpChunk| SctpPacket { source_port: 1, destination_port: 2, verification_tag: 0xb, chunks: vec![c.clone()] };
        // Deliver fragments 0, 2 and the stream-1 message; fragment 1 is "lost".
        let mut got = Vec::new();
        for i in [0usize, 2, 3] {
            got.extend(b.receive_at(1, &one(&all[i])).unwrap().delivered);
        }
        // Stream 1 is not blocked by stream 0's incomplete message (multi-stream ordering, 6.5).
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].stream_id, 1);
        // The missing fragment completes the stream-0 message.
        got.extend(b.receive_at(2, &one(&all[1])).unwrap().delivered);
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].data.len(), 4000);
    }

    #[test]
    fn ordered_delivery_is_per_stream_by_ssn() {
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 4, 4, 65_535);
        let mut b = SctpDataEndpoint::new(2, 1, 0xb, 0xa, 200, 100, 4, 4, 65_535);
        for i in 0..3u8 {
            a.queue_message(0, 60, false, false, &[i]).unwrap();
        }
        a.queue_message(3, 60, false, false, b"other").unwrap();
        let chunks: Vec<SctpChunk> = a.poll_transmit(0, 0).iter().flat_map(|p| p.chunks.clone()).collect();
        let one = |c: &SctpChunk| SctpPacket { source_port: 1, destination_port: 2, verification_tag: 0xb, chunks: vec![c.clone()] };
        // Arrival order: ssn 2, ssn 1, other stream, ssn 0.
        let mut got = Vec::new();
        for i in [2usize, 1, 3, 0] {
            got.extend(b.receive_at(1, &one(&chunks[i])).unwrap().delivered.into_iter().map(|m| (m.stream_id, m.data[0])));
        }
        assert_eq!(got, vec![(3, b'o'), (0, 0), (0, 1), (0, 2)]);
    }

    #[test]
    fn inconsistent_fragments_are_a_protocol_violation() {
        let mut b = SctpDataEndpoint::new(2, 1, 0xb, 0xa, 200, 100, 4, 4, 65_535);
        let mk = |tsn, stream, begin, end| {
            let d = SctpDataChunk {
                tsn,
                stream_id: stream,
                stream_sequence: 0,
                payload_protocol_id: 60,
                unordered: false,
                beginning: begin,
                ending: end,
                sack_immediately: false,
                user_data: vec![1, 2, 3, 4],
            };
            SctpPacket { source_port: 1, destination_port: 2, verification_tag: 0xb, chunks: vec![d.encode()] }
        };
        b.receive_at(0, &mk(100, 0, true, false)).unwrap();
        assert_eq!(b.receive_at(0, &mk(101, 1, false, true)), Err(SctpDataError::ProtocolViolation));
        // New B before the previous message ended.
        let mut b2 = SctpDataEndpoint::new(2, 1, 0xb, 0xa, 200, 100, 4, 4, 65_535);
        b2.receive_at(0, &mk(100, 0, true, false)).unwrap();
        assert_eq!(b2.receive_at(0, &mk(101, 0, true, true)), Err(SctpDataError::ProtocolViolation));
    }

    #[test]
    fn empty_data_chunk_is_reported_for_abort() {
        let mut b = SctpDataEndpoint::new(2, 1, 0xb, 0xa, 200, 100, 4, 4, 65_535);
        let d = SctpDataChunk {
            tsn: 100,
            stream_id: 0,
            stream_sequence: 0,
            payload_protocol_id: 60,
            unordered: false,
            beginning: true,
            ending: true,
            sack_immediately: false,
            user_data: vec![],
        };
        let p = SctpPacket { source_port: 1, destination_port: 2, verification_tag: 0xb, chunks: vec![d.encode()] };
        assert_eq!(b.receive_at(0, &p), Err(SctpDataError::NoUserData(100)));
    }

    #[test]
    fn invalid_stream_is_acknowledged_and_reported() {
        let mut b = SctpDataEndpoint::new(2, 1, 0xb, 0xa, 200, 100, 4, 2, 65_535);
        let d = SctpDataChunk {
            tsn: 100,
            stream_id: 5,
            stream_sequence: 0,
            payload_protocol_id: 60,
            unordered: false,
            beginning: true,
            ending: true,
            sack_immediately: false,
            user_data: vec![1],
        };
        let p = SctpPacket { source_port: 1, destination_port: 2, verification_tag: 0xb, chunks: vec![d.encode()] };
        let rx = b.receive_at(0, &p).unwrap();
        assert_eq!(rx.invalid_streams, vec![5]);
        assert!(rx.delivered.is_empty());
        assert_eq!(b.cumulative_tsn(), 100); // acknowledged normally
    }

    #[test]
    fn initial_cwnd_and_ssthresh_follow_section_7_2_1() {
        let a = SctpDataEndpoint::new(1, 2, 1, 2, 100, 200, 1, 1, 65_535);
        // PMTU 1480: PMDCS 1468; min(4*1468, max(2*1468, 4404)) = 4404 (IPv4).
        assert_eq!(a.cwnd(0), 4404);
        assert_eq!(a.ssthresh(0), u32::MAX as usize);
        let v6 = SctpDataEndpoint::with_params(
            SctpDataParams { ipv6: true, pmtu: 1500 - IPV6_HEADER_LEN, ..SctpDataParams::default() },
            1, 2, 1, 2, 100, 200, 1, 1,
        );
        // PMTU 1460: PMDCS 1448; min(5792, max(2896, 4344)) = 4344 (IPv6).
        assert_eq!(v6.cwnd(0), 4344);
        // Small PMTU: min(4 * PMDCS, ...) bounds it.
        let small = SctpDataEndpoint::with_params(
            SctpDataParams { pmtu: 512, ..SctpDataParams::default() },
            1, 2, 1, 2, 100, 200, 1, 1,
        );
        assert_eq!(small.cwnd(0), 4 * 500);
    }

    #[test]
    fn slow_start_grows_by_acked_bytes_and_is_bounded_by_cwnd() {
        let mut s = sim(Box::new(|_, _, _| false));
        s.a.queue_message(0, 60, false, false, &vec![9u8; 400_000]).unwrap();
        s.run(30_000_000);
        assert!(s.a.all_acked());
        // First flight is bounded by the initial cwnd (4404 + one-packet overbooking) and Max.Burst.
        let first = &s.a_data_sent.iter().take_while(|(t, _)| *t == s.a_data_sent[0].0).count();
        assert!(*first <= 4, "Max.Burst of 4 packets per send opportunity, got {first}");
        // cwnd increased monotonically while no loss occurs and passed the initial value.
        let cw: Vec<usize> = s.trace.iter().map(|t| t.1).collect();
        assert!(cw.windows(2).all(|w| w[1] >= w[0]));
        assert!(*cw.last().unwrap() > 4 * 4404, "cwnd should have grown in slow start: {:?}", cw.last());
        // No increase may exceed PMDCS (L = 1) per SACK.
        assert!(cw.windows(2).all(|w| w[1] - w[0] <= 1468));
        assert_eq!(s.t3_expiries, 0);
        assert!(!s.trace.iter().any(|t| t.3));
    }

    #[test]
    fn fast_retransmit_halves_cwnd_and_exits_fast_recovery() {
        // Drop the 12th DATA packet once.
        let mut s = sim(Box::new(|d, _, n| d == Dir::AtoB && n == 12));
        s.a.queue_message(0, 60, false, false, &vec![5u8; 300_000]).unwrap();
        s.run(60_000_000);
        assert!(s.a.all_acked());
        assert_eq!(s.delivered.len(), 1);
        assert_eq!(s.delivered[0].data.len(), 300_000);
        assert_eq!(s.t3_expiries, 0, "a single loss must be repaired by fast retransmit, not by timeout");
        let enter = s.trace.iter().position(|t| t.3).expect("entered fast recovery");
        // ssthresh = max(cwnd / 2, 4 * PMDCS) and cwnd = ssthresh at entry (7.2.3).
        let before = s.trace[enter.saturating_sub(1)].1;
        let (_, cwnd, ssthresh, _) = s.trace[enter];
        assert_eq!(ssthresh, (before / 2).max(4 * 1468), "before={before}");
        assert_eq!(cwnd, ssthresh);
        // Fast recovery ends once the cumulative ack passes the exit point.
        assert!(s.trace.iter().skip(enter).any(|t| !t.3));
        // Congestion avoidance afterwards: growth per SACK is at most PMDCS and cwnd > ssthresh.
        let after: Vec<(usize, usize)> = s.trace.iter().skip(enter).filter(|t| !t.3).map(|t| (t.1, t.2)).collect();
        assert!(after.windows(2).all(|w| w[1].0 - w[0].0 <= 1468));
        assert!(after.last().unwrap().0 >= after[0].0);
    }

    #[test]
    fn fast_retransmit_needs_three_miss_indications() {
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 4, 4, 65_535);
        let mut b = SctpDataEndpoint::new(2, 1, 0xb, 0xa, 200, 100, 4, 4, 65_535);
        for i in 0..6u8 {
            a.queue_message(0, 60, false, false, &[i]).unwrap();
        }
        let pkts = a.poll_transmit(0, 0);
        let chunks: Vec<SctpChunk> = pkts.iter().flat_map(|p| p.chunks.clone()).collect();
        assert_eq!(chunks.len(), 6);
        let one = |c: &SctpChunk| SctpPacket { source_port: 1, destination_port: 2, verification_tag: 0xb, chunks: vec![c.clone()] };
        // TSN 100 lost; 101.. arrive one by one, each producing one SACK (one miss indication).
        for (n, i) in (1..6).enumerate() {
            b.receive_at(10, &one(&chunks[i])).unwrap();
            let sack = b.build_sack().unwrap();
            a.receive_at(10, &sack).unwrap();
            let fr = a.in_fast_recovery();
            let rtx = a.retransmit_pending();
            if n < 2 {
                assert!(!fr && !rtx, "no action after {} miss indication(s)", n + 1);
            }
            if n == 2 {
                assert!(fr && rtx, "third miss indication triggers fast retransmit + fast recovery");
            }
        }
        // The retransmission is exactly the missing chunk, sent ignoring cwnd.
        let r = a.poll_transmit(20, 0);
        let sent: Vec<u32> = r.iter().flat_map(|p| p.chunks.iter()).map(|c| SctpDataChunk::parse(c).unwrap().tsn).collect();
        assert_eq!(sent, vec![100]);
    }

    #[test]
    fn timeout_collapses_cwnd_to_one_packet_and_backs_off_rto() {
        // Drop the first transmission of everything in the second round (a burst loss) so no SACK returns.
        let mut s = sim(Box::new(|_, _, _| false));
        s.blackout = (400_000, 2_500_000);
        s.a.queue_message(0, 60, false, false, &vec![3u8; 200_000]).unwrap();
        s.run(120_000_000);
        assert!(s.a.all_acked());
        assert!(s.t3_expiries >= 1, "tail/burst loss is recovered by T3-rtx");
        assert_eq!(s.delivered[0].data.len(), 200_000);
        // After the expiry cwnd was PMDCS and ssthresh at least 4 * PMDCS.
        let min_cwnd = s.trace.iter().map(|t| t.1).min().unwrap();
        assert!(min_cwnd <= 1468 + 1468, "cwnd collapses to ~PMDCS after T3 expiry (min {min_cwnd})");
        assert!(s.trace.iter().any(|t| t.2 >= 4 * 1468 && t.2 < u32::MAX as usize));
    }

    #[test]
    fn rto_follows_rfc_9260_6_3_1() {
        let mut a = SctpDataEndpoint::new(1, 2, 1, 2, 100, 200, 1, 1, 65_535);
        assert_eq!(a.rto(0), 1_000_000); // C1: RTO.Initial
        a.rtt_sample(0, 3_000_000);
        // C2: SRTT = R, RTTVAR = R/2, RTO = SRTT + 4 * RTTVAR = 9 s.
        assert_eq!(a.srtt(0), Some(3_000_000));
        assert_eq!(a.rto(0), 9_000_000);
        a.rtt_sample(0, 1_000_000);
        // C3: RTTVAR = 3/4 * 1.5 s + 1/4 * 2 s = 1.625 s; SRTT = 7/8 * 3 + 1/8 * 1 = 2.75 s.
        assert_eq!(a.srtt(0), Some(2_750_000));
        assert_eq!(a.rto(0), 2_750_000 + 4 * 1_625_000);
        // C6: bounded below by RTO.Min.
        let mut b = SctpDataEndpoint::new(1, 2, 1, 2, 100, 200, 1, 1, 65_535);
        b.rtt_sample(0, 1_000);
        assert_eq!(b.rto(0), 1_000_000);
        // C7: and above by RTO.Max.
        b.rtt_sample(0, 100_000_000);
        assert_eq!(b.rto(0), 60_000_000);
    }

    #[test]
    fn karn_no_rtt_sample_from_retransmitted_chunks() {
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 1, 1, 65_535);
        let mut b = SctpDataEndpoint::new(2, 1, 0xb, 0xa, 200, 100, 1, 1, 65_535);
        a.queue_message(0, 60, false, false, b"x").unwrap();
        let p1 = a.poll_transmit(0, 0);
        assert_eq!(p1.len(), 1);
        // T3 expires, the chunk is retransmitted.
        let exp = a.on_timer(1_000_000);
        assert_eq!(exp, vec![T3Expiry { path: 0, zero_window_probe: false }]);
        let p2 = a.poll_transmit(1_000_000, 0);
        assert_eq!(p2.len(), 1);
        b.receive_at(1_050_000, &p2[0]).unwrap();
        let sack = b.build_sack().unwrap();
        a.receive_at(1_100_000, &sack).unwrap();
        assert_eq!(a.srtt(0), None, "ambiguous RTT must not be measured (C5)");
        assert_eq!(a.rto(0), 2_000_000, "RTO stays doubled until a valid sample (E2)");
    }

    #[test]
    fn t3_expiry_applies_e1_e2_and_retransmits_one_packet() {
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 1, 1, 65_535);
        a.queue_message(0, 60, false, false, &vec![0u8; 4000]).unwrap(); // 3 fragments
        let first = a.poll_transmit(0, 0);
        assert_eq!(first.iter().map(|p| p.chunks.len()).sum::<usize>(), 3);
        let cwnd_before = a.cwnd(0);
        assert_eq!(a.t3_deadline(0), Some(1_000_000));
        assert!(a.on_timer(999_999).is_empty());
        let exp = a.on_timer(1_000_000);
        assert_eq!(exp.len(), 1);
        // E1: ssthresh = max(cwnd/2, 4*PMDCS), cwnd = PMDCS. E2: RTO doubled.
        assert_eq!(a.ssthresh(0), (cwnd_before / 2).max(4 * 1468));
        assert_eq!(a.cwnd(0), 1468);
        assert_eq!(a.rto(0), 2_000_000);
        // E3/E4: one packet with the earliest chunks that fit; timer restarted with the doubled RTO.
        let r = a.poll_transmit(1_000_000, 0);
        assert_eq!(r.len(), 1);
        assert!(r[0].encode().unwrap().len() <= 1480);
        assert_eq!(a.t3_deadline(0), Some(3_000_000));
    }

    #[test]
    fn delayed_sack_every_second_packet_or_after_sack_delay() {
        let p = SctpDataParams { sack_delay_us: 200_000, ..SctpDataParams::default() };
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 1, 1, 65_535);
        let mut b = SctpDataEndpoint::with_params(p, 2, 1, 0xb, 0xa, 200, 100, 1, 1);
        for i in 0..3u8 {
            a.queue_message(0, 60, false, false, &[i]).unwrap();
        }
        let chunks: Vec<SctpChunk> = a.poll_transmit(0, 0).iter().flat_map(|p| p.chunks.clone()).collect();
        let one = |c: &SctpChunk| SctpPacket { source_port: 1, destination_port: 2, verification_tag: 0xb, chunks: vec![c.clone()] };
        b.receive_at(1_000, &one(&chunks[0])).unwrap();
        assert!(!b.sack_ready(1_000), "first packet: SACK delayed");
        assert_eq!(b.sack_deadline(), Some(201_000));
        b.receive_at(2_000, &one(&chunks[1])).unwrap();
        assert!(b.sack_ready(2_000), "every second packet is acknowledged at once");
        b.build_sack().unwrap();
        assert!(b.sack_deadline().is_none());
        b.receive_at(3_000, &one(&chunks[2])).unwrap();
        assert!(!b.sack_ready(3_000));
        assert!(b.sack_ready(203_000), "SACK.Delay expiry");
        // SACK.Delay never exceeds 500 ms even when configured higher.
        let p2 = SctpDataParams { sack_delay_us: 9_000_000, ..SctpDataParams::default() };
        let mut c = SctpDataEndpoint::with_params(p2, 2, 1, 0xb, 0xa, 200, 100, 1, 1);
        c.receive_at(0, &one(&chunks[0])).unwrap();
        assert_eq!(c.sack_deadline(), Some(500_000));
    }

    #[test]
    fn immediate_sack_on_gap_duplicate_and_i_bit() {
        let p = SctpDataParams { sack_delay_us: 200_000, ..SctpDataParams::default() };
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 1, 1, 65_535);
        let mut b = SctpDataEndpoint::with_params(p, 2, 1, 0xb, 0xa, 200, 100, 1, 1);
        for i in 0..4u8 {
            a.queue_message(0, 60, false, i == 3, &[i]).unwrap();
        }
        let chunks: Vec<SctpChunk> = a.poll_transmit(0, 0).iter().flat_map(|p| p.chunks.clone()).collect();
        let one = |c: &SctpChunk| SctpPacket { source_port: 1, destination_port: 2, verification_tag: 0xb, chunks: vec![c.clone()] };
        b.receive_at(1, &one(&chunks[1])).unwrap(); // gap (TSN 100 missing)
        assert!(b.sack_ready(1));
        b.build_sack().unwrap();
        b.receive_at(2, &one(&chunks[0])).unwrap(); // fills the gap, delayed again
        b.receive_at(3, &one(&chunks[0])).unwrap(); // duplicate-only packet: immediate
        assert!(b.sack_ready(3));
        let sack = SctpSackChunk::parse(&b.build_sack().unwrap().chunks[0]).unwrap();
        assert_eq!(sack.duplicate_tsns, vec![100]);
        b.receive_at(4, &one(&chunks[3])).unwrap(); // I bit set
        assert!(b.sack_ready(4));
    }

    #[test]
    fn zero_window_probing_resumes_after_window_opens() {
        let pb = SctpDataParams { receive_window: 3000, ..params() };
        let mut s = sim_with(params(), pb, Box::new(|_, _, _| false));
        s.a.set_peer_rwnd(3000);
        for _ in 0..40 {
            s.a.queue_message(0, 60, false, false, &vec![1u8; 500]).unwrap();
        }
        // A message larger than the peer buffer could never be reassembled.
        assert_eq!(s.a.queue_message(0, 60, false, false, &vec![1u8; 4000]), Err(SctpDataError::MessageTooLarge(4000)));
        s.run(60_000_000);
        assert!(s.a.all_acked());
        assert_eq!(s.delivered.len(), 40);
        assert_eq!(s.t3_expiries, 0);
    }

    #[test]
    fn rwnd_closed_sender_sends_one_probe_and_does_not_flood() {
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 1, 1, 65_535);
        a.queue_message(0, 60, false, false, &vec![1u8; 9000]).unwrap();
        a.set_peer_rwnd(0);
        let first = a.poll_transmit(0, 0);
        let n: usize = first.iter().map(|p| p.chunks.len()).sum();
        assert_eq!(n, 1, "zero window probe: exactly one chunk");
        let again = a.poll_transmit(1, 0);
        assert!(again.is_empty(), "no further data while the probe is unacknowledged");
        // The probe's T3 expiry does not count as an error.
        let exp = a.on_timer(1_000_000);
        assert_eq!(exp, vec![T3Expiry { path: 0, zero_window_probe: true }]);
    }

    #[test]
    fn idle_cwnd_decays_once_per_rto() {
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 1, 1, 65_535);
        let mut b = SctpDataEndpoint::new(2, 1, 0xb, 0xa, 200, 100, 1, 1, 65_535);
        // Grow cwnd with a big transfer.
        for _ in 0..5 {
            a.queue_message(0, 60, false, false, &vec![1u8; 20_000]).unwrap();
        }
        let mut now = 1u64;
        for _ in 0..400 {
            loop {
                let ps = a.poll_transmit(now, 0);
                if ps.is_empty() {
                    break;
                }
                for p in ps {
                    b.receive_at(now, &p).unwrap();
                }
            }
            if b.sack_ready(now) {
                let s = b.build_sack().unwrap();
                a.receive_at(now, &s).unwrap();
            }
            now += 1000;
            if a.all_acked() {
                break;
            }
        }
        assert!(a.all_acked());
        let grown = a.cwnd(0);
        assert!(grown > 2 * 4404);
        // Idle for exactly two RTOs: cwnd = max(cwnd/2, 4*PMDCS) twice; ssthresh set to the old cwnd first.
        a.queue_message(0, 60, false, false, b"later").unwrap();
        let t = now + 2 * a.rto(0);
        let _ = a.poll_transmit(t, 0);
        let step1 = (grown / 2).max(4 * 1468);
        let step2 = (step1 / 2).max(4 * 1468);
        assert_eq!(a.ssthresh(0), grown);
        assert_eq!(a.cwnd(0), step2);
    }

    #[test]
    fn pmtu_shrink_resizes_new_fragments_and_never_exceeds_it() {
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 1, 1, 65_535);
        a.set_path_pmtu(0, 600);
        assert_eq!(a.amdcs(), 588);
        assert_eq!(a.max_fragment_len(), 572);
        a.queue_message(0, 60, false, false, &vec![1u8; 2000]).unwrap();
        let pkts = a.poll_transmit(0, 0);
        for p in &pkts {
            assert!(p.encode().unwrap().len() <= 600, "packet exceeds PMTU");
        }
        assert!(pkts.iter().map(|p| p.chunks.len()).sum::<usize>() >= 4);
    }

    #[test]
    fn amdcs_is_the_smallest_pmdcs_over_all_paths() {
        let p = SctpDataParams { paths: 2, ..SctpDataParams::default() };
        let mut a = SctpDataEndpoint::with_params(p, 1, 2, 0xa, 0xb, 100, 200, 1, 1);
        a.set_path_pmtu(1, 1000);
        assert_eq!(a.amdcs(), 988);
        assert_eq!(a.max_fragment_len(), 972);
    }

    #[test]
    fn send_buffer_and_shutdown_refuse_new_data() {
        let p = SctpDataParams { send_buffer: 5000, ..SctpDataParams::default() };
        let mut a = SctpDataEndpoint::with_params(p, 1, 2, 0xa, 0xb, 100, 200, 1, 1);
        a.queue_message(0, 60, false, false, &vec![1u8; 4000]).unwrap();
        assert_eq!(a.queue_message(0, 60, false, false, &vec![1u8; 2000]), Err(SctpDataError::SendBufferFull));
        a.begin_shutdown();
        assert_eq!(a.queue_message(0, 60, false, false, &[1]), Err(SctpDataError::ShuttingDown));
    }

    #[test]
    fn congestion_avoidance_adds_one_pmdcs_per_cwnd_of_acked_data() {
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 1, 1, 1 << 20);
        let mut b = SctpDataEndpoint::new(2, 1, 0xb, 0xa, 200, 100, 1, 1, 1 << 20);
        a.set_peer_rwnd(1 << 20);
        // Force congestion avoidance: ssthresh below cwnd.
        a.paths[0].ssthresh = 4404;
        a.paths[0].cwnd = 8808;
        a.queue_message(0, 60, false, false, &vec![1u8; 200_000]).unwrap();
        let mut now = 1u64;
        let mut cw = vec![a.cwnd(0)];
        for _ in 0..4000 {
            loop {
                let ps = a.poll_transmit(now, 0);
                if ps.is_empty() {
                    break;
                }
                for p in ps {
                    b.receive_at(now, &p).unwrap();
                }
            }
            if b.sack_ready(now) {
                let s = b.build_sack().unwrap();
                a.receive_at(now, &s).unwrap();
                cw.push(a.cwnd(0));
            }
            now += 100_000;
            if a.all_acked() {
                break;
            }
        }
        assert!(a.all_acked());
        // Linear growth: every step is 0 or exactly PMDCS; never slow-start doubling.
        assert!(cw.windows(2).all(|w| w[1] == w[0] || w[1] == w[0] + 1468));
        assert!(*cw.last().unwrap() > 8808);
        assert!(*cw.last().unwrap() < 8808 + 40 * 1468);
    }

    #[test]
    fn reneging_sack_puts_chunk_back_in_flight() {
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 1, 1, 65_535);
        for i in 0..3u8 {
            a.queue_message(0, 60, false, false, &[i]).unwrap();
        }
        let _ = a.poll_transmit(0, 0);
        let mk = |cum, gaps: Vec<SctpGapAckBlock>| SctpSackChunk { cumulative_tsn_ack: cum, advertised_receiver_window: 65_535, gap_ack_blocks: gaps, duplicate_tsns: vec![] };
        let p = |c: SctpChunk| SctpPacket { source_port: 2, destination_port: 1, verification_tag: 0xa, chunks: vec![c] };
        a.receive_at(10, &p(mk(99, vec![SctpGapAckBlock { start: 2, end: 3 }]).encode().unwrap())).unwrap();
        assert_eq!(a.flight_size(0), 20); // TSN 100 only
        a.receive_at(20, &p(mk(99, vec![]).encode().unwrap())).unwrap(); // receiver reneged
        assert_eq!(a.flight_size(0), 60);
    }

    #[test]
    fn out_of_order_and_bogus_sacks_are_ignored() {
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 1, 1, 65_535);
        a.queue_message(0, 60, false, false, b"abc").unwrap();
        let _ = a.poll_transmit(0, 0);
        let mk = |cum| {
            SctpPacket {
                source_port: 2,
                destination_port: 1,
                verification_tag: 0xa,
                chunks: vec![SctpSackChunk { cumulative_tsn_ack: cum, advertised_receiver_window: 65_535, gap_ack_blocks: vec![], duplicate_tsns: vec![] }.encode().unwrap()],
            }
        };
        a.receive_at(1, &mk(5000)).unwrap(); // beyond anything sent
        assert_eq!(a.outstanding(), 1);
        a.receive_at(2, &mk(100)).unwrap();
        assert_eq!(a.outstanding(), 0);
        a.receive_at(3, &mk(50)).unwrap(); // stale (older than the cumulative point)
        assert_eq!(a.outstanding(), 0);
    }

    #[test]
    fn tsn_wraparound_during_bulk_transfer_with_loss() {
        let pa = params();
        let pb = params();
        let mut s = Sim {
            a: SctpDataEndpoint::with_params(pa, 40000, 38412, 0xa, 0xb, u32::MAX - 10, 5000, 8, 8),
            b: SctpDataEndpoint::with_params(pb, 38412, 40000, 0xb, 0xa, 5000, u32::MAX - 10, 8, 8),
            now: 1,
            wire: Vec::new(),
            seq: 0,
            drop: Box::new(|d, _, n| d == Dir::AtoB && (n == 3 || n == 9)),
            data_pkts: 0,
            delivered: Vec::new(),
            t3_expiries: 0,
            trace: Vec::new(),
            a_data_sent: Vec::new(),
            blackout: (0, 0),
        };
        s.a.queue_message(0, 60, false, false, &vec![4u8; 100_000]).unwrap();
        s.run(120_000_000);
        assert!(s.a.all_acked());
        assert_eq!(s.delivered.len(), 1);
        assert_eq!(s.delivered[0].data.len(), 100_000);
    }

    /// Deterministic xorshift for the fuzz tests.
    fn xs(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn fuzz_random_chunks_and_sacks_never_panic() {
        let mut st = 0x1234_5678_9abc_def1u64;
        let mut a = SctpDataEndpoint::new(1, 2, 0xa, 0xb, 100, 200, 4, 4, 65_535);
        a.queue_message(0, 60, false, false, &vec![1u8; 30_000]).unwrap();
        let mut now = 0u64;
        for _ in 0..20_000 {
            now += xs(&mut st) % 50_000;
            let kind = xs(&mut st) % 4;
            let chunk = match kind {
                0 => {
                    let n = (xs(&mut st) % 40) as usize;
                    let tsn = 190 + (xs(&mut st) % 30) as u32;
                    let d = SctpDataChunk {
                        tsn,
                        stream_id: (xs(&mut st) % 6) as u16,
                        stream_sequence: (xs(&mut st) % 4) as u16,
                        payload_protocol_id: 60,
                        unordered: xs(&mut st) % 2 == 0,
                        beginning: xs(&mut st) % 2 == 0,
                        ending: xs(&mut st) % 2 == 0,
                        sack_immediately: xs(&mut st) % 2 == 0,
                        user_data: vec![7u8; n],
                    };
                    d.encode()
                }
                1 => {
                    let gaps = (0..(xs(&mut st) % 4))
                        .scan(0u16, |p, _| {
                            let s = *p + 1 + (xs(&mut st) % 5) as u16;
                            let e = s + (xs(&mut st) % 4) as u16;
                            *p = e;
                            Some(SctpGapAckBlock { start: s, end: e })
                        })
                        .collect();
                    SctpSackChunk {
                        cumulative_tsn_ack: 95 + (xs(&mut st) % 90) as u32,
                        advertised_receiver_window: (xs(&mut st) % 70_000) as u32,
                        gap_ack_blocks: gaps,
                        duplicate_tsns: vec![],
                    }
                    .encode()
                    .unwrap()
                }
                2 => {
                    let n = (xs(&mut st) % 24) as usize;
                    let v: Vec<u8> = (0..n).map(|_| xs(&mut st) as u8).collect();
                    SctpChunk::new(if xs(&mut st) % 2 == 0 { SCTP_CHUNK_DATA } else { SCTP_CHUNK_SACK }, xs(&mut st) as u8, v)
                }
                _ => {
                    a.on_timer(now);
                    let _ = a.poll_transmit(now, 0);
                    continue;
                }
            };
            let p = SctpPacket { source_port: 2, destination_port: 1, verification_tag: 0xa, chunks: vec![chunk] };
            let _ = a.receive_at(now, &p);
            if a.sack_ready(now) {
                let _ = a.build_sack();
            }
            let _ = a.poll_transmit(now, 0);
        }
    }
}

#[cfg(test)]
mod wire_dump {
    use super::*;

    #[test]
    fn dump_gap_sack_for_wireshark() {
        let mut a = SctpDataEndpoint::new(40000, 38412, 0xa, 0xb, 1000, 5000, 2, 2, 65_535);
        let mut b = SctpDataEndpoint::new(38412, 40000, 0xb, 0xa, 5000, 1000, 2, 2, 65_535);
        let p: Vec<_> = (0..5u8).map(|i| a.send(1, 60, &[i]).unwrap()).collect();
        for (i, pk) in p.iter().enumerate() {
            if i != 1 {
                b.receive(pk).unwrap();
            }
        }
        b.receive(&p[3]).unwrap(); // duplicate
        let bytes = b.build_sack().unwrap().encode().unwrap();
        println!("SACK {}", bytes.iter().map(|x| format!("{x:02x}")).collect::<String>());
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
