//! MBS containers of 5GSM (TS 24.501 V20.1.0): Requested MBS container (9.11.4.30, the UE joins or leaves multicast MBS sessions
//! in PDU SESSION ESTABLISHMENT / MODIFICATION REQUEST) and Received MBS container (9.11.4.31, the SMF's decision in the
//! ESTABLISHMENT ACCEPT / MODIFICATION COMMAND); docs/mcptt.md 7. TMGI coding: TS 24.008 10.5.6.13 from octet 2 (length, MBMS
//! Service ID, optional MCC / MNC), structure TS 23.003 15.2. Not modelled: MBS service area, MBS timers and the MBS security
//! container of the Received MBS information (the IE then carries MSAI = 00, MTI = 00, MSCI = 0); decoding stops with an error when
//! they are present.
//!
//! No Wireshark field exists for these IEs (tshark 4.6), so the tests use golden bytes written from the figures of 9.11.4.30 / 9.11.4.31.

use crate::prelude::*;

/// TS 23.003 15.2 TMGI: MBMS Service ID (3 octets) + optional PLMN (3 octets, TS 24.008 10.5.1.13 BCD order).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tmgi {
    pub service_id: [u8; 3],
    pub plmn: Option<[u8; 3]>,
}

impl Tmgi {
    /// TS 24.008 10.5.6.13 from octet 2: length of TMGI contents, MBMS Service ID, [MCC / MNC].
    pub fn encode(&self, v: &mut Vec<u8>) {
        v.push(if self.plmn.is_some() { 6 } else { 3 });
        v.extend_from_slice(&self.service_id);
        if let Some(p) = self.plmn {
            v.extend_from_slice(&p);
        }
    }
    fn decode(b: &[u8]) -> Result<(Tmgi, usize), &'static str> {
        let n = *b.first().ok_or("TMGI length")? as usize;
        if n != 3 && n != 6 || b.len() < 1 + n {
            return Err("TMGI length");
        }
        let service_id = [b[1], b[2], b[3]];
        let plmn = (n == 6).then(|| [b[4], b[5], b[6]]);
        Ok((Tmgi { service_id, plmn }, 1 + n))
    }
    /// TS 29.571 Tmgi JSON: mbsServiceId (6 hex digits) + PLMN (MCC / MNC).
    pub fn service_id_hex(&self) -> String {
        format!("{:02X}{:02X}{:02X}", self.service_id[0], self.service_id[1], self.service_id[2])
    }
}

/// Multicast MBS session ID (9.11.4.30.2 / .3 / .4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MbsSessionId {
    Tmgi(Tmgi),
    /// source specific multicast: (source, destination), IPv4 (4 + 4 octets) or IPv6 (16 + 16)
    Ssm(Vec<u8>, Vec<u8>),
}

/// MBS operation (bits 3-4 of octet 4).
pub const OP_JOIN: u8 = 1;
pub const OP_LEAVE: u8 = 2;

/// Requested MBS container contents (octets 3 onwards; the IEI and the 2-octet length are the message codec's).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestedMbs {
    /// one entry per multicast MBS session: (MBS operation, session ID)
    pub sessions: Vec<(u8, MbsSessionId)>,
}

impl RequestedMbs {
    pub fn join(tmgi: Tmgi) -> RequestedMbs {
        RequestedMbs { sessions: vec![(OP_JOIN, MbsSessionId::Tmgi(tmgi))] }
    }
    pub fn leave(tmgi: Tmgi) -> RequestedMbs {
        RequestedMbs { sessions: vec![(OP_LEAVE, MbsSessionId::Tmgi(tmgi))] }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for (op, id) in &self.sessions {
            // bits 1-2 type of ID: 01 TMGI, 10 SSM IPv4, 11 SSM IPv6; bits 3-4 MBS operation; bits 5-8 spare
            let ty = match id {
                MbsSessionId::Tmgi(_) => 1,
                MbsSessionId::Ssm(s, _) if s.len() == 4 => 2,
                MbsSessionId::Ssm(..) => 3,
            };
            v.push(((op & 3) << 2) | ty);
            match id {
                MbsSessionId::Tmgi(t) => t.encode(&mut v),
                MbsSessionId::Ssm(s, d) => {
                    v.extend_from_slice(s);
                    v.extend_from_slice(d);
                }
            }
        }
        v
    }
    pub fn decode(b: &[u8]) -> Result<RequestedMbs, &'static str> {
        let mut sessions = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let o = b[i];
            let (ty, op) = (o & 3, (o >> 2) & 3);
            if o >> 4 != 0 || ty == 0 || !(op == OP_JOIN || op == OP_LEAVE) {
                return Err("Requested MBS container: octet 4");
            }
            i += 1;
            let id = match ty {
                1 => {
                    let (t, n) = Tmgi::decode(&b[i..])?;
                    i += n;
                    MbsSessionId::Tmgi(t)
                }
                t => {
                    let n = if t == 2 { 4 } else { 16 };
                    let s = b.get(i..i + n).ok_or("SSM source")?.to_vec();
                    let d = b.get(i + n..i + 2 * n).ok_or("SSM destination")?.to_vec();
                    i += 2 * n;
                    MbsSessionId::Ssm(s, d)
                }
            };
            sessions.push((op, id));
        }
        if sessions.is_empty() {
            return Err("Requested MBS container: empty");
        }
        Ok(RequestedMbs { sessions })
    }
}

/// MBS decision (MD, bits 1-3 of octet 4 of the Received MBS information).
pub mod md {
    pub const SERVICE_AREA_UPDATE: u8 = 1;
    pub const JOIN_ACCEPTED: u8 = 2;
    pub const JOIN_REJECTED: u8 = 3;
    pub const REMOVED: u8 = 4;
    pub const SECURITY_UPDATE: u8 = 5;
}

/// Rejection cause (bits 6-8 of octet 4).
pub mod rej {
    pub const NO_INFO: u8 = 0;
    pub const INSUFFICIENT_RESOURCES: u8 = 1;
    pub const NOT_AUTHORIZED: u8 = 2;
    pub const NOT_STARTED: u8 = 3;
    pub const OUTSIDE_AREA: u8 = 4;
    pub const CONTEXT_NOT_FOUND: u8 = 5;
    pub const RELEASED: u8 = 6;
}

/// One Received MBS information (9.11.4.31.2) without service area, timers or security container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedMbsInfo {
    pub decision: u8,
    /// meaningful for "join rejected" / "removed"
    pub cause: u8,
    pub tmgi: Tmgi,
    /// (source, destination) copied from an SSM request
    pub ssm: Option<(Vec<u8>, Vec<u8>)>,
}

/// Received MBS container contents (octets 3 onwards).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedMbs {
    pub infos: Vec<ReceivedMbsInfo>,
}

impl ReceivedMbs {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for r in &self.infos {
            let cause = if matches!(r.decision, md::JOIN_REJECTED | md::REMOVED) { r.cause & 7 } else { 0 };
            // octet 4: MD bits 1-3, MSAI bits 4-5 (00: no service area), rejection cause bits 6-8
            v.push((cause << 5) | (r.decision & 7));
            // octet 5: IPAE bit 1, MTI bits 2-3 (00), MSCI bit 4 (0), IPAT bit 5, bits 6-8 spare
            let (ipae, ipat) = match &r.ssm {
                Some((s, _)) => (1, u8::from(s.len() == 16)),
                None => (0, 0),
            };
            v.push(ipae | (ipat << 4));
            r.tmgi.encode(&mut v);
            if let Some((s, d)) = &r.ssm {
                v.extend_from_slice(s);
                v.extend_from_slice(d);
            }
        }
        v
    }
    pub fn decode(b: &[u8]) -> Result<ReceivedMbs, &'static str> {
        let mut infos = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let (o4, o5) = (b[i], *b.get(i + 1).ok_or("Received MBS information: octet 5")?);
            let decision = o4 & 7;
            let msai = (o4 >> 3) & 3;
            let cause = o4 >> 5;
            let (ipae, mti, msci, ipat) = (o5 & 1, (o5 >> 1) & 3, (o5 >> 3) & 1, (o5 >> 4) & 1);
            if msai != 0 || mti != 0 || msci != 0 {
                return Err("Received MBS information: service area / timers / security not modelled");
            }
            i += 2;
            let (tmgi, n) = Tmgi::decode(&b[i..])?;
            i += n;
            let ssm = if ipae == 1 {
                let n = if ipat == 1 { 16 } else { 4 };
                let s = b.get(i..i + n).ok_or("source IP")?.to_vec();
                let d = b.get(i + n..i + 2 * n).ok_or("destination IP")?.to_vec();
                i += 2 * n;
                Some((s, d))
            } else {
                None
            };
            infos.push(ReceivedMbsInfo { decision, cause, tmgi, ssm });
        }
        if infos.is_empty() {
            return Err("Received MBS container: empty");
        }
        Ok(ReceivedMbs { infos })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // lab TMGI: MBMS Service ID 00 00 01, PLMN 999/70 (MCC 999 -> 99 F9, MNC 70 -> 07: TS 24.008 10.5.1.13 BCD)
    const T: Tmgi = Tmgi { service_id: [0, 0, 1], plmn: Some([0x99, 0xF9, 0x07]) };

    #[test]
    fn requested_join_golden() {
        // octet 4: spare 0000, MBS operation 01 (join), type 01 (TMGI) = 0000 0101; then TMGI from TS 24.008 octet 2
        let b = RequestedMbs::join(T).encode();
        assert_eq!(b, [0x05, 6, 0, 0, 1, 0x99, 0xF9, 0x07]);
        // with IEI + 2-octet length the minimum IE is 8 octets (9.11.4.30): TMGI without PLMN, 1 + 2 + 1 + 4
        let short = RequestedMbs::join(Tmgi { service_id: [0, 0, 1], plmn: None }).encode();
        assert_eq!(3 + short.len(), 8);
        assert_eq!(RequestedMbs::decode(&b).unwrap(), RequestedMbs::join(T));
        // leave: operation 10 -> 0000 1001
        assert_eq!(RequestedMbs::leave(T).encode()[0], 0x09);
        // SSM IPv6: type 11
        let ssm = RequestedMbs { sessions: vec![(OP_JOIN, MbsSessionId::Ssm(vec![0x20; 16], vec![0xff; 16]))] };
        let e = ssm.encode();
        assert_eq!((e[0], e.len()), (0x07, 33));
        assert_eq!(RequestedMbs::decode(&e).unwrap(), ssm);
    }

    #[test]
    fn received_accept_and_reject_golden() {
        let acc = ReceivedMbs { infos: vec![ReceivedMbsInfo { decision: md::JOIN_ACCEPTED, cause: 0, tmgi: T, ssm: None }] };
        // octet 4: cause 000, MSAI 00, MD 010 = 0x02; octet 5: all 0; TMGI
        assert_eq!(acc.encode(), [0x02, 0x00, 6, 0, 0, 1, 0x99, 0xF9, 0x07]);
        // minimum IE 9 octets (9.11.4.31): 1 + 2 + 2 + 4
        let min = ReceivedMbs { infos: vec![ReceivedMbsInfo { decision: md::JOIN_ACCEPTED, cause: 0, tmgi: Tmgi { service_id: [0, 0, 1], plmn: None }, ssm: None }] };
        assert_eq!(3 + min.encode().len(), 9);
        // rejected, "user is not authorized to use MBS service" (010): 010 00 011 = 0x43
        let rej = ReceivedMbs { infos: vec![ReceivedMbsInfo { decision: md::JOIN_REJECTED, cause: rej::NOT_AUTHORIZED, tmgi: T, ssm: None }] };
        assert_eq!(rej.encode()[0], 0x43);
        // removed, "multicast MBS session is released" (110): 110 00 100 = 0xC4
        let rm = ReceivedMbs { infos: vec![ReceivedMbsInfo { decision: md::REMOVED, cause: rej::RELEASED, tmgi: T, ssm: None }] };
        assert_eq!(rm.encode()[0], 0xC4);
        // SSM IPv6 copied back: IPAE 1, IPAT 1 -> octet 5 = 0001 0001
        let s = ReceivedMbs { infos: vec![ReceivedMbsInfo { decision: md::JOIN_ACCEPTED, cause: 0, tmgi: T, ssm: Some((vec![1; 16], vec![0xff; 16])) }] };
        let e = s.encode();
        assert_eq!(e[1], 0x11);
        for x in [acc, rej, rm, s] {
            assert_eq!(ReceivedMbs::decode(&x.encode()).unwrap(), x);
        }
        // negative: a service area present (MSAI 01) is refused, as is a bad TMGI length
        assert!(ReceivedMbs::decode(&[0x0A, 0x00, 3, 0, 0, 1]).is_err());
        assert!(RequestedMbs::decode(&[0x05, 4, 0, 0, 1, 2]).is_err());
    }
}
