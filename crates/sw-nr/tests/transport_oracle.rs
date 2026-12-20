//! WP-19 oracle vectors: SCTP (RFC 9260) control/data chunks and GTP-U (TS 29.281) messages
//! built by the sw-nr codecs, written to `$SW_ORACLE_OUT/transport.jsonl` (default: the
//! system temp dir) for `tools/oracle/check_transport.py`, which decodes each one with
//! tshark (`sctp`, `gtp`) and asserts the dissected field values.
//!
//! One JSON object per line: {"name", "kind" ("sctp" | "gtpu"), "hex", "expect": {field: [values]}}.

use std::io::Write;
use core::net::{IpAddr, Ipv4Addr};

use sw_nr::gtpu::GtpUPdu;
use sw_nr::gtpu_msg::{self, GtpuSignalling};
use sw_nr::sctp::{SctpChunk, SctpDataChunk, SctpGapAckBlock, SctpPacket, SctpSackChunk, SCTP_CHUNK_COOKIE_ECHO};
use sw_nr::sctp_ctl::{abort_chunk, error_chunk, heartbeat_ack_chunk, heartbeat_chunk, shutdown_ack_chunk, shutdown_chunk, shutdown_complete_chunk, SctpErrorCause};
use sw_nr::sctp_data::{SctpDataEndpoint, SctpDataParams};

struct Out {
    lines: Vec<String>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Out {
    fn add(&mut self, name: &str, kind: &str, bytes: &[u8], expect: &[(&str, &[&str])]) {
        self.add_with(name, kind, bytes, expect, "");
    }

    /// `extra` is appended verbatim inside the JSON object (e.g. `,"allow_expert":["regex"]`).
    fn add_with(&mut self, name: &str, kind: &str, bytes: &[u8], expect: &[(&str, &[&str])], extra: &str) {
        let exp: Vec<String> = expect
            .iter()
            .map(|(k, vs)| format!("\"{k}\":[{}]", vs.iter().map(|v| format!("\"{v}\"")).collect::<Vec<_>>().join(",")))
            .collect();
        self.lines.push(format!("{{\"name\":\"{name}\",\"kind\":\"{kind}\",\"hex\":\"{}\",\"expect\":{{{}}}{extra}}}", hex(bytes), exp.join(",")));
    }

    fn sctp(&mut self, name: &str, tag: u32, chunks: Vec<SctpChunk>, expect: &[(&str, &[&str])]) {
        // Ports 40001 / 40002: 38412 is the NGAP port and Wireshark would dissect the synthetic payloads as NGAP.
        let p = SctpPacket { source_port: 40001, destination_port: 40002, verification_tag: tag, chunks };
        self.add(name, "sctp", &p.encode().unwrap(), expect);
    }
}

#[test]
fn emit_transport_vectors() {
    let mut o = Out { lines: Vec::new() };
    let tag = 0x1122_3344u32;

    // ---- shutdown family (RFC 9260 3.3.8, 3.3.9, 3.3.13)
    o.sctp("sctp_shutdown", tag, vec![shutdown_chunk(0xdead_beef)], &[("sctp.chunk_type", &["7"]), ("sctp.shutdown_cumulative_tsn_ack", &["3735928559"])]);
    o.sctp("sctp_shutdown_ack", tag, vec![shutdown_ack_chunk()], &[("sctp.chunk_type", &["8"])]);
    o.sctp("sctp_shutdown_complete", tag, vec![shutdown_complete_chunk(false)], &[("sctp.chunk_type", &["14"]), ("sctp.shutdown_complete_t_bit", &["0"])]);
    o.sctp("sctp_shutdown_complete_t", tag, vec![shutdown_complete_chunk(true)], &[("sctp.chunk_type", &["14"]), ("sctp.shutdown_complete_t_bit", &["1"])]);

    // ---- ABORT and ERROR with causes (3.3.7, 3.3.10)
    o.sctp(
        "sctp_abort_user",
        tag,
        vec![abort_chunk(false, &[SctpErrorCause::user_initiated_abort(b"operator reset")])],
        &[("sctp.chunk_type", &["6"]), ("sctp.abort_t_bit", &["0"]), ("sctp.cause_code", &["12"])],
    );
    o.sctp("sctp_abort_t_bit_empty", tag, vec![abort_chunk(true, &[])], &[("sctp.chunk_type", &["6"]), ("sctp.abort_t_bit", &["1"])]);
    o.sctp(
        "sctp_abort_no_user_data",
        tag,
        vec![abort_chunk(false, &[SctpErrorCause::no_user_data(0x1000)])],
        &[("sctp.chunk_type", &["6"]), ("sctp.cause_code", &["9"])],
    );
    o.sctp(
        "sctp_abort_protocol_violation",
        tag,
        vec![abort_chunk(false, &[SctpErrorCause::protocol_violation(b"inconsistent fragments")])],
        &[("sctp.chunk_type", &["6"]), ("sctp.cause_code", &["13"])],
    );
    o.sctp(
        "sctp_error_invalid_stream_and_more",
        tag,
        vec![error_chunk(&[
            SctpErrorCause::invalid_stream(200),
            SctpErrorCause::stale_cookie(1234),
            SctpErrorCause::cookie_while_shutting_down(),
            SctpErrorCause::unrecognized_chunk(&SctpChunk::new(0x7f, 0, vec![9, 9, 9, 9])),
        ])],
        &[("sctp.chunk_type", &["9"]), ("sctp.cause_code", &["1", "3", "10", "6"])],
    );
    o.sctp(
        "sctp_shutdown_ack_with_error_cookie_while_shutting_down",
        tag,
        vec![shutdown_ack_chunk(), error_chunk(&[SctpErrorCause::cookie_while_shutting_down()])],
        &[("sctp.chunk_type", &["8", "9"]), ("sctp.cause_code", &["10"])],
    );

    // ---- HEARTBEAT / HEARTBEAT ACK (3.3.5, 3.3.6)
    let hb = heartbeat_chunk(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 10, 0, 0, 1]);
    o.sctp("sctp_heartbeat", tag, vec![hb.clone()], &[("sctp.chunk_type", &["4"]), ("sctp.parameter_type", &["1"])]);
    o.sctp("sctp_heartbeat_ack", tag, vec![heartbeat_ack_chunk(&hb).unwrap()], &[("sctp.chunk_type", &["5"]), ("sctp.parameter_type", &["1"])]);

    // ---- fragmented DATA: B/E bits, U bit, I bit, consecutive TSNs (3.3.1, 6.9)
    let mut ep = SctpDataEndpoint::with_params(
        SctpDataParams { receive_window: 65_535, peer_rwnd: 65_535, ..SctpDataParams::default() },
        40001,
        38412,
        0x55aa_55aa,
        tag,
        1000,
        2000,
        8,
        8,
    );
    ep.queue_message(3, 0, true, true, &vec![0xab; 3500]).unwrap();
    let frags: Vec<SctpDataChunk> = ep
        .poll_transmit(0, 0)
        .iter()
        .flat_map(|p| p.chunks.iter())
        .map(|c| SctpDataChunk::parse(c).unwrap())
        .collect();
    assert_eq!(frags.len(), 3);
    let first = frags[0].encode();
    let middle = frags[1].encode();
    let last = frags[2].encode();
    o.sctp(
        "sctp_data_fragment_begin_unordered",
        tag,
        vec![first],
        &[("sctp.data_b_bit", &["1"]), ("sctp.data_e_bit", &["0"]), ("sctp.data_u_bit", &["1"]), ("sctp.data_tsn_raw", &["1000"]), ("sctp.data_sid", &["3"]), ("sctp.data_payload_proto_id", &["0"])],
    );
    o.sctp("sctp_data_fragment_middle", tag, vec![middle], &[("sctp.data_b_bit", &["0"]), ("sctp.data_e_bit", &["0"]), ("sctp.data_tsn_raw", &["1001"])]);
    o.sctp(
        "sctp_data_fragment_end_with_i_bit",
        tag,
        vec![last],
        &[("sctp.data_b_bit", &["0"]), ("sctp.data_e_bit", &["1"]), ("sctp.data_i_bit", &["1"]), ("sctp.data_tsn_raw", &["1002"])],
    );
    // Ordered, unfragmented, with SSN.
    let d = SctpDataChunk { tsn: 77, stream_id: 5, stream_sequence: 9, payload_protocol_id: 0, unordered: false, beginning: true, ending: true, sack_immediately: false, user_data: vec![1, 2, 3, 4, 5] };
    o.sctp("sctp_data_ordered_ssn", tag, vec![d.encode()], &[("sctp.data_ssn", &["9"]), ("sctp.data_sid", &["5"]), ("sctp.data_u_bit", &["0"])]);

    // ---- SACK with duplicates and several gap blocks, bundled with DATA (control chunk first, 6.10)
    let sack = SctpSackChunk {
        cumulative_tsn_ack: 500,
        advertised_receiver_window: 30_000,
        gap_ack_blocks: vec![SctpGapAckBlock { start: 2, end: 3 }, SctpGapAckBlock { start: 6, end: 9 }],
        duplicate_tsns: vec![498, 499],
    };
    o.sctp(
        "sctp_sack_gaps_dups_bundled_with_data",
        tag,
        vec![sack.encode().unwrap(), d.encode()],
        &[("sctp.chunk_type", &["3", "0"]), ("sctp.sack_cumulative_tsn_ack_raw", &["500"]), ("sctp.sack_number_of_gap_blocks", &["2"]), ("sctp.sack_number_of_duplicated_tsns", &["2"]), ("sctp.sack_a_rwnd", &["30000"])],
    );
    // COOKIE ECHO is only here to keep the generic chunk walker honest next to the new chunk types.
    o.sctp("sctp_cookie_echo", tag, vec![SctpChunk::new(SCTP_CHUNK_COOKIE_ECHO, 0, vec![1; 24])], &[("sctp.chunk_type", &["10"])]);

    // ---- GTP-U (TS 29.281)
    let ts_ok = ",\"allow_expert\":[\"Unknown extension header\"]"; // Wireshark 4.6 lacks IE 231 (TS 29.281 8.8)
    o.add(
        "gtp_echo_request",
        "gtpu",
        &GtpuSignalling::echo_request(0x1234, None).encode().unwrap(),
        &[("gtp.message", &["0x01"]), ("gtp.seq_number", &["0x1234"]), ("gtp.teid", &["0x00000000"]), ("gtp.flags.s", &["1"])],
    );
    o.add(
        "gtp_echo_response_recovery",
        "gtpu",
        &GtpuSignalling::echo_response(0x1234, None).encode().unwrap(),
        &[("gtp.message", &["0x02"]), ("gtp.seq_number", &["0x1234"]), ("gtp.recovery", &["0"])],
    );
    o.add_with(
        "gtp_echo_request_with_recovery_time_stamp",
        "gtpu",
        &GtpuSignalling::echo_request(0x1234, Some(0xe5aa_0001)).encode().unwrap(),
        &[("gtp.message", &["0x01"]), ("gtp.seq_number", &["0x1234"])],
        ts_ok,
    );
    o.add_with(
        "gtp_echo_response_with_recovery_time_stamp",
        "gtpu",
        &GtpuSignalling::echo_response(0x1234, Some(0xe5aa_0001)).encode().unwrap(),
        &[("gtp.message", &["0x02"]), ("gtp.seq_number", &["0x1234"]), ("gtp.recovery", &["0"])],
        ts_ok,
    );
    o.add(
        "gtp_error_indication_ipv4_udp_port",
        "gtpu",
        &GtpuSignalling::error_indication(0x0102_0304, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), Some(2152), None).encode().unwrap(),
        &[("gtp.message", &["0x1a"]), ("gtp.teid", &["0x00000000"]), ("gtp.teid_data", &["0x01020304"]), ("gtp.gsn_ipv4", &["10.0.0.2"]), ("gtp.ext_hdr.udp_port", &["2152"]), ("gtp.flags.s", &["1"]), ("gtp.flags.e", &["1"])],
    );
    o.add(
        "gtp_error_indication_ipv6",
        "gtpu",
        &GtpuSignalling::error_indication(7, IpAddr::V6("2001:db8::1".parse().unwrap()), None, None).encode().unwrap(),
        &[("gtp.message", &["0x1a"]), ("gtp.teid_data", &["0x00000007"]), ("gtp.gsn_ipv6", &["2001:db8::1"])],
    );
    o.add(
        "gtp_end_marker",
        "gtpu",
        &GtpuSignalling::end_marker(0xaabb_ccdd, None).unwrap().encode().unwrap(),
        &[("gtp.message", &["0xfe"]), ("gtp.teid", &["0xaabbccdd"]), ("gtp.flags.s", &["0"])],
    );
    o.add(
        "gtp_end_marker_pdu_session_container",
        "gtpu",
        &GtpuSignalling::end_marker(0xaabb_ccdd, Some(9)).unwrap().encode().unwrap(),
        &[("gtp.message", &["0xfe"]), ("gtp.ext_hdr.pdu_ses_con.qos_flow_id", &["9"]), ("gtp.ext_hdr.pdu_ses_con.pdu_type", &["0"])],
    );
    o.add(
        "gtp_supported_extension_headers_notification",
        "gtpu",
        &GtpuSignalling::supported_extension_headers(&[0x85, 0x40, 0xc0]).encode().unwrap(),
        &[("gtp.message", &["0x1f"]), ("gtp.num_ext_hdr_types", &["3"]), ("gtp.ext_hdr_type", &["133", "64", "192"])],
    );
    // Wireshark 4.6.9 has no Tunnel Status dissector: the datagram shows up as raw data. Tracked as a known
    // decoder gap (xfail); the bytes are asserted against the TS 29.281 7.3.3 / 8.7 layout in unit tests.
    o.add_with(
        "gtp_tunnel_status",
        "gtpu",
        &GtpuSignalling::tunnel_status(5, true).encode().unwrap(),
        &[("gtp.message", &["0xfd"])],
        ",\"xfail_clean\":\"Wireshark 4.6.9 does not dissect GTP-U message type 253 (Tunnel Status)\"",
    );
    // G-PDU with sequence number and PDCP PDU Number / UDP Port extension headers.
    let pdcp = gtpu_msg::ext_pdcp_pdu_number_nr(0x0abc).unwrap();
    let gpdu = GtpUPdu { teid: 0x42, sequence_number: Some(0xfffe), npdu_number: None, extension_headers: vec![pdcp, gtpu_msg::ext_udp_port(2152)], payload: vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2] }
        .encode()
        .unwrap();
    o.add(
        "gtp_gpdu_seq_pdcp_number_udp_port_ext",
        "gtpu",
        &gpdu,
        &[("gtp.message", &["0xff"]), ("gtp.seq_number", &["0xfffe"]), ("gtp.ext_hdr.pdcp_sn", &["2748"]), ("gtp.ext_hdr.udp_port", &["2152"]), ("ip.dst", &["10.0.0.2"])],
    );
    let long = gtpu_msg::ext_long_pdcp_pdu_number(0x2_abcd).unwrap();
    let gpdu = GtpUPdu { teid: 0x43, sequence_number: None, npdu_number: None, extension_headers: vec![long], payload: vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2] }.encode().unwrap();
    o.add("gtp_gpdu_long_pdcp_pdu_number", "gtpu", &gpdu, &[("gtp.message", &["0xff"]), ("ip.src", &["10.0.0.1"])]);

    let dir = std::env::var("SW_ORACLE_OUT").map(std::path::PathBuf::from).unwrap_or_else(|_| std::env::temp_dir());
    std::fs::create_dir_all(&dir).unwrap();
    let mut f = std::fs::File::create(dir.join("transport.jsonl")).unwrap();
    for l in &o.lines {
        writeln!(f, "{l}").unwrap();
    }
    assert!(o.lines.len() >= 25);
}
