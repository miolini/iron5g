//! ROHC (RFC 3095 / TS 38.323 Profile 0x0002 IPv6/UDP, L23-022) Header Compression and
//! PDCP Duplication / Dual Connectivity (TS 38.323 §5.2.1 / §5.11, L23-023).

#[allow(unused_imports)]
use crate::prelude::*;
use alloc::collections::BTreeMap;

/// Static IPv6 + UDP context shared between ROHC compressor and decompressor (CID -> 48B template).
#[derive(Debug, Clone, Default)]
pub struct RohcContext {
    templates: BTreeMap<u8, [u8; 48]>,
}

impl RohcContext {
    /// Compress an IPv6+UDP packet (Profile 0x0002): first packet sends IR (`0xFC || cid || 48B hdr || payload`),
    /// subsequent packets on the same flow send UO-0 (`0x00 | (cid & 0x0f) || udp_csum(2) || payload`),
    /// shrinking the 48-byte IPv6+UDP header to 3 bytes!
    pub fn compress(&mut self, cid: u8, ipv6_udp: &[u8]) -> Vec<u8> {
        if ipv6_udp.len() < 48 || (ipv6_udp[0] >> 4) != 6 || ipv6_udp[6] != 17 {
            let mut raw = Vec::with_capacity(1 + ipv6_udp.len());
            raw.push(0xFF); // uncompressed fallback
            raw.extend_from_slice(ipv6_udp);
            return raw;
        }
        let hdr: [u8; 48] = ipv6_udp[..48].try_into().unwrap();
        let same_static = self.templates.get(&cid).is_some_and(|t| {
            t[8..44] == hdr[8..44] // src IPv6, dst IPv6, src port, dst port match
        });
        if same_static {
            let mut uo = Vec::with_capacity(3 + (ipv6_udp.len() - 48));
            uo.push(cid & 0x0f);
            uo.extend_from_slice(&ipv6_udp[46..48]); // UDP checksum
            uo.extend_from_slice(&ipv6_udp[48..]);
            uo
        } else {
            self.templates.insert(cid, hdr);
            let mut ir = Vec::with_capacity(2 + ipv6_udp.len());
            ir.push(0xFC);
            ir.push(cid);
            ir.extend_from_slice(ipv6_udp);
            ir
        }
    }

    /// Decompress an IR or UO-0 packet back to the exact original IPv6+UDP packet.
    pub fn decompress(&mut self, pkt: &[u8]) -> Option<Vec<u8>> {
        let first = *pkt.first()?;
        if first == 0xFF {
            return Some(pkt[1..].to_vec());
        }
        if first == 0xFC {
            if pkt.len() < 50 {
                return None;
            }
            let cid = pkt[1];
            let hdr: [u8; 48] = pkt[2..50].try_into().ok()?;
            self.templates.insert(cid, hdr);
            return Some(pkt[2..].to_vec());
        }
        let cid = first & 0x0f;
        let mut hdr = *self.templates.get(&cid)?;
        if pkt.len() < 3 {
            return None;
        }
        let payload = &pkt[3..];
        let udp_len = (8 + payload.len()) as u16;
        hdr[4..6].copy_from_slice(&udp_len.to_be_bytes());
        hdr[44..46].copy_from_slice(&udp_len.to_be_bytes());
        hdr[46..48].copy_from_slice(&pkt[1..3]);
        let mut out = Vec::with_capacity(48 + payload.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(payload);
        Some(out)
    }
}

/// PDCP Duplication controller (TS 38.323 §5.2.1 / §5.11, L23-023) for URLLC / Dual Connectivity:
/// duplicates TX PDUs across Master + Secondary RLC legs and discards duplicate PDCP SNs on RX.
#[derive(Debug, Clone, Default)]
pub struct PdcpDuplicator {
    pub active: bool,
    seen_sns: alloc::collections::BTreeSet<u32>,
    pub tx_duplicated: u64,
    pub rx_duplicates_discarded: u64,
}

impl PdcpDuplicator {
    pub fn new(active: bool) -> Self {
        Self { active, ..Default::default() }
    }

    /// Submit one PDCP PDU for TX: returns `(primary_leg, optional_secondary_leg)`.
    pub fn tx(&mut self, pdu: Vec<u8>) -> (Vec<u8>, Option<Vec<u8>>) {
        if self.active {
            self.tx_duplicated += 1;
            (pdu.clone(), Some(pdu))
        } else {
            (pdu, None)
        }
    }

    /// Receive a PDU from either RLC leg; returns `true` only on first arrival of `sn`.
    pub fn rx_accept(&mut self, sn: u32) -> bool {
        if self.seen_sns.insert(sn) {
            true
        } else {
            self.rx_duplicates_discarded += 1;
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rohc_ipv6_udp_compression_and_pdcp_duplication() {
        let mut tx = RohcContext::default();
        let mut rx = RohcContext::default();
        let mut pkt = vec![0u8; 68];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&28u16.to_be_bytes());
        pkt[6] = 17;
        pkt[23] = 1;
        pkt[39] = 2;
        pkt[40..42].copy_from_slice(&5004u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&5004u16.to_be_bytes());
        pkt[44..46].copy_from_slice(&28u16.to_be_bytes());
        pkt[46..48].copy_from_slice(&[0x12, 0x34]);
        pkt[48..].fill(0xab);

        let ir = tx.compress(1, &pkt);
        assert_eq!(rx.decompress(&ir).unwrap(), pkt);
        let uo = tx.compress(1, &pkt);
        assert_eq!(uo.len(), 3 + 20, "48-byte IPv6+UDP header compressed to 3 bytes");
        assert_eq!(rx.decompress(&uo).unwrap(), pkt);

        let mut dup = PdcpDuplicator::new(true);
        let (p1, p2) = dup.tx(vec![1, 2, 3]);
        assert!(p2.is_some() && p1 == p2.unwrap());
        assert!(dup.rx_accept(7));
        assert!(!dup.rx_accept(7));
        assert_eq!(dup.rx_duplicates_discarded, 1);
    }
}
