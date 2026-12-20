//! Microbenchmark: PDCP NEA2 cipher + NIA2 MAC-I per PDU (100-byte PDU), one bearer key context.
//! `cargo run --release -p sw-nr --example pdcp_aes_bench`
use std::time::Instant;
use sw_nr::pdcp::{PdcpCrypto, PdcpSecurity};

fn main() {
    let sec = PdcpSecurity { ciphering: 2, integrity: 2, k_enc: [0x11; 16], k_int: [0x22; 16], rb_identity: 1 };
    let n = 200_000u32;
    let mut buf = [0xa5u8; 100];
    let mut acc = 0u32;
    let t = Instant::now();
    for c in 0..n {
        sec.cipher(c, 0, 1, &mut buf);
        acc ^= u32::from_be_bytes(sec.integrity(c, 0, 1, &buf));
    }
    let dt = t.elapsed();
    println!("{} PDUs: {:?} total, {:.0} ns/PDU (cipher + integrity), checksum {acc:08x}", n, dt, dt.as_nanos() as f64 / n as f64);
}
