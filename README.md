# Iron5G

[![Sponsor miolini](https://img.shields.io/badge/Sponsor-miolini-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/miolini)

Iron5G is a Rust library for simulating a 5G standalone network. Start with
[the end-to-end test](crates/sw-nr/tests/iron5g.rs). It registers a simulated
UE, establishes an IPv6 PDU session and sends packets in both directions.

| Role | Entry point | Responsibilities |
| --- | --- | --- |
| UE | [UeModem](crates/sw-nr/src/ue_modem.rs) | Random access, RRC, NAS and radio bearers |
| gNodeB | [RanCore](crates/sw-nr/src/ran_core.rs) and [RRC](crates/sw-nr/src/rrc_proc/gnb.rs) | Cell broadcast, random access, RRC, N2 and N3 |
| 5G core | [Core](crates/sw-nr/src/core5g.rs) and [UPF](crates/sw-nr/src/upf.rs) | AMF, AUSF/UDM, SMF and user-plane forwarding |

[SimNetwork](crates/sw-nr/src/sim_network.rs) connects these roles in memory.
Its basic attach path models one UE and a noiseless radio channel. The library
does not provide a production cellular network, hardware drivers or a bootable image.

## Build and test

Use stable Rust and run from the workspace root.

```sh
rustup target add aarch64-unknown-none
./tools/check.sh
```

The default package is `sw-nr`. Keep default features for host tests, UDP sockets,
FFT worker threads and wall-clock profiling. Disable them to build all three
roles with `no_std` and `alloc`. Supply an allocator and transport in your
firmware. The portable path uses serial transforms, libm-backed floating-point
operations and caller-provided endpoints for PFCP via `Upf::process_pfcp_at`.
The smoke test runs the portable library with a host test harness.

The optional `snap` feature uses `sw-core` and `sw-snap-derive` for host
snapshots. `sw-ntn-geo` supplies satellite geometry. Some additional protocol
tests require external tools such as Python, tshark and text2pcap.

## License

[MIT](LICENSE)
