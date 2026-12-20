//! Generic MAC PDU codec (TS 38.321 V19.4.0 clause 6.1.2): R/F/LCID/L subheaders, MAC SDUs,
//! MAC CEs and the LCID 63 padding subPDU.
//!
//! Ordering (6.1.2, confirmed against Wireshark mac-nr): DL-SCH PDUs carry CEs first and SDUs
//! after; UL-SCH PDUs carry SDUs first (UL CCCH counts as an SDU), then CEs, then padding.
//! [`build_pdu`] sorts subPDUs accordingly (stable) and always ends with a padding subPDU when
//! the transport block is not completely filled. This replaces the "bare zero octets" padding
//! of the first Msg3 encoder (defect recorded in tools/oracle/expectations.py, row L23-012).

#[allow(unused_imports)]
use crate::prelude::*;

use super::ce::{dl_elcid, fixed_ce_len, ul_elcid, variable_ce, CeContext, CeError, CeSize, MacCe, MacDir, LCID_PADDING};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubPdu {
    /// MAC SDU of logical channel `lcid` (1..=32; also LCID 0 = DL CCCH).
    Sdu { lcid: u8, data: Vec<u8> },
    Ce(MacCe),
    /// UL-SCH MAC CE with a one-octet eLCID (Table 6.2.1-2b) whose size class is known (`ul_elcid::TABLE`) but whose
    /// fields are not decoded here: carried as raw payload octets so the rest of the MAC PDU is still demultiplexed.
    ElcidCe { elcid: u8, data: Vec<u8> },
    /// Padding subPDU; the payload is `n` zero octets after the one-octet subheader.
    Padding(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PduError {
    Truncated,
    ReservedBitSet,
    ReservedLcid(u8),
    /// Reserved one-octet eLCID codepoint (UL: Table 6.2.1-2b codepoints 0..=214).
    ReservedElcid(u8),
    /// Fixed-size eLCID CE payload whose length differs from its clause.
    ElcidBadLength { elcid: u8, len: usize },
    EmptySdu,
    SduTooLong(usize),
    TbTooSmall { required: usize, actual: usize },
    PaddingNotZero,
    Ce(CeError),
}

impl From<CeError> for PduError {
    fn from(e: CeError) -> Self {
        PduError::Ce(e)
    }
}

/// Octets of subheader for a variable-length payload of `len` octets (R F LCID + 8/16-bit L).
pub fn variable_subheader_len(len: usize) -> usize {
    if len < 256 {
        2
    } else {
        3
    }
}

/// Total octets an SDU of `len` payload octets occupies in a MAC PDU.
pub fn sdu_size(len: usize) -> usize {
    variable_subheader_len(len) + len
}

fn push_variable(out: &mut Vec<u8>, lcid: u8, len: usize) -> Result<(), PduError> {
    if len == 0 {
        return Err(PduError::EmptySdu);
    }
    if len < 256 {
        out.push(lcid);
        out.push(len as u8);
    } else {
        let n = u16::try_from(len).map_err(|_| PduError::SduTooLong(len))?;
        out.push(0x40 | lcid);
        out.extend_from_slice(&n.to_be_bytes());
    }
    Ok(())
}

fn is_data(dir: MacDir, s: &SubPdu) -> bool {
    match s {
        SubPdu::Sdu { .. } => true,
        SubPdu::Ce(MacCe::Ccch48(_)) | SubPdu::Ce(MacCe::Ccch64(_)) => dir == MacDir::Ul,
        _ => false,
    }
}

/// Octets one subPDU takes (subheader + payload).
pub fn subpdu_size(s: &SubPdu) -> Result<usize, PduError> {
    Ok(match s {
        SubPdu::Sdu { data, .. } => sdu_size(data.len()),
        SubPdu::Padding(n) => 1 + n,
        SubPdu::ElcidCe { elcid, data } => match ul_elcid::size(*elcid).ok_or(PduError::ReservedElcid(*elcid))? {
            CeSize::Fixed(_) => 2 + data.len(),
            CeSize::Variable => 1 + variable_subheader_len(data.len()) + data.len(),
        },
        SubPdu::Ce(ce) => {
            let p = ce.encode_payload()?;
            if ce.elcid().is_some() {
                2 + p.len()
            } else if variable_ce(ce.dir(), ce.lcid()) {
                variable_subheader_len(p.len()) + p.len()
            } else {
                1 + p.len()
            }
        }
    })
}

/// Serialise `items` into a transport block of exactly `tb_bytes` octets (padding subPDU added if
/// space remains). `dir` selects the ordering rule; `items` order is kept within each class.
pub fn build_pdu(dir: MacDir, items: &[SubPdu], tb_bytes: usize) -> Result<Vec<u8>, PduError> {
    let mut order: Vec<&SubPdu> = Vec::with_capacity(items.len());
    let (data, ces): (Vec<&SubPdu>, Vec<&SubPdu>) = items.iter().filter(|s| !matches!(s, SubPdu::Padding(_))).partition(|s| is_data(dir, s));
    match dir {
        MacDir::Ul => {
            order.extend(data);
            order.extend(ces);
        }
        MacDir::Dl => {
            order.extend(ces);
            order.extend(data);
        }
    }
    let mut out = Vec::with_capacity(tb_bytes);
    for s in order {
        match s {
            SubPdu::Sdu { lcid, data } => {
                if *lcid > 32 {
                    return Err(PduError::ReservedLcid(*lcid));
                }
                push_variable(&mut out, *lcid, data.len())?;
                out.extend_from_slice(data);
            }
            SubPdu::Ce(ce) => {
                let p = ce.encode_payload()?;
                if let Some(e) = ce.elcid() {
                    // fixed-size eLCID CE: R/LCID(34) + eLCID octet (6.1.2, Figure 6.1.2-4)
                    out.push(ce.lcid());
                    out.push(e);
                } else if variable_ce(ce.dir(), ce.lcid()) {
                    push_variable(&mut out, ce.lcid(), p.len())?;
                } else {
                    out.push(ce.lcid());
                }
                out.extend_from_slice(&p);
            }
            SubPdu::ElcidCe { elcid, data } => match ul_elcid::size(*elcid).ok_or(PduError::ReservedElcid(*elcid))? {
                CeSize::Fixed(n) => {
                    if data.len() != n {
                        return Err(PduError::ElcidBadLength { elcid: *elcid, len: data.len() });
                    }
                    // R/LCID(34) + eLCID octet (Figure 6.1.2-3)
                    out.extend_from_slice(&[ul_elcid::ONE_OCTET, *elcid]);
                    out.extend_from_slice(data);
                }
                CeSize::Variable => {
                    // R/F/LCID(34) + eLCID octet + L (Figures 6.1.2-1/2)
                    let n = u16::try_from(data.len()).map_err(|_| PduError::SduTooLong(data.len()))?;
                    if n < 256 {
                        out.extend_from_slice(&[ul_elcid::ONE_OCTET, *elcid, n as u8]);
                    } else {
                        out.extend_from_slice(&[0x40 | ul_elcid::ONE_OCTET, *elcid]);
                        out.extend_from_slice(&n.to_be_bytes());
                    }
                    out.extend_from_slice(data);
                }
            },
            SubPdu::Padding(_) => {}
        }
    }
    if out.len() > tb_bytes {
        return Err(PduError::TbTooSmall { required: out.len(), actual: tb_bytes });
    }
    if out.len() < tb_bytes {
        out.push(LCID_PADDING);
        out.resize(tb_bytes, 0);
    }
    Ok(out)
}

/// Parse a transport block into subPDUs. Padding must be zero. Reserved LCIDs are errors.
pub fn parse_pdu(dir: MacDir, tb: &[u8]) -> Result<Vec<SubPdu>, PduError> {
    parse_pdu_with(dir, tb, CeContext::default())
}

pub fn parse_pdu_with(dir: MacDir, tb: &[u8], ctx: CeContext) -> Result<Vec<SubPdu>, PduError> {
    let mut out = Vec::new();
    parse_into(dir, tb, ctx, &mut out)?;
    Ok(out)
}

/// A MAC PDU received under TS 38.321 V19.4.0 5.13: the subPDUs before the first one with a reserved or unsupported
/// LCID/eLCID, and the error that made the MAC entity discard that subPDU and all remaining ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub subs: Vec<SubPdu>,
    pub discarded: Option<PduError>,
}

/// True for the errors 5.13 covers (reserved LCID/eLCID, or an LCID/eLCID the MAC entity does not support).
pub fn is_unknown_lcid(e: &PduError) -> bool {
    matches!(e, PduError::ReservedLcid(_) | PduError::ReservedElcid(_) | PduError::Ce(CeError::UnsupportedLcid(_)))
}

/// Receive a MAC PDU per 5.13 ("discard the received subPDU and any remaining subPDUs in the MAC PDU"): on a reserved
/// or unsupported LCID/eLCID the subPDUs before it are kept. Any other error (malformed PDU, truncation, non-zero
/// padding, bad CE length) discards the whole PDU (`Err`).
pub fn receive_pdu(dir: MacDir, tb: &[u8], ctx: CeContext) -> Result<Received, PduError> {
    let mut subs = Vec::new();
    match parse_into(dir, tb, ctx, &mut subs) {
        Ok(()) => Ok(Received { subs, discarded: None }),
        Err(e) if is_unknown_lcid(&e) => Ok(Received { subs, discarded: Some(e) }),
        Err(e) => Err(e),
    }
}

fn parse_into(dir: MacDir, tb: &[u8], ctx: CeContext, out: &mut Vec<SubPdu>) -> Result<(), PduError> {
    let mut i = 0;
    while i < tb.len() {
        let h = tb[i];
        i += 1;
        if h & 0x80 != 0 {
            return Err(PduError::ReservedBitSet);
        }
        let lcid = h & 0x3f;
        if lcid == LCID_PADDING {
            if tb[i..].iter().any(|&b| b != 0) {
                return Err(PduError::PaddingNotZero);
            }
            out.push(SubPdu::Padding(tb.len() - i));
            return Ok(());
        }
        if dir == MacDir::Ul && lcid == ul_elcid::ONE_OCTET {
            let e = *tb.get(i).ok_or(PduError::Truncated)?;
            i += 1;
            let len = match ul_elcid::size(e).ok_or(PduError::ReservedElcid(e))? {
                CeSize::Fixed(n) => {
                    if h & 0x40 != 0 {
                        // second bit of the R/LCID subheader of a fixed-size CE is R (Figure 6.1.2-3)
                        return Err(PduError::ReservedBitSet);
                    }
                    n
                }
                CeSize::Variable => {
                    if h & 0x40 == 0 {
                        let l = *tb.get(i).ok_or(PduError::Truncated)?;
                        i += 1;
                        usize::from(l)
                    } else {
                        let b = tb.get(i..i + 2).ok_or(PduError::Truncated)?;
                        i += 2;
                        usize::from(u16::from_be_bytes([b[0], b[1]]))
                    }
                }
            };
            let payload = tb.get(i..i + len).ok_or(PduError::Truncated)?;
            i += len;
            out.push(SubPdu::ElcidCe { elcid: e, data: payload.to_vec() });
            continue;
        }
        if dir == MacDir::Dl && lcid == dl_elcid::ONE_OCTET && h & 0x40 == 0 {
            // one-octet eLCID, fixed-size CE (only the eLCIDs implemented in ce.rs are understood)
            let e = *tb.get(i).ok_or(PduError::Truncated)?;
            i += 1;
            let len = match e {
                dl_elcid::DIFFERENTIAL_KOFFSET => 1,
                _ => return Err(PduError::Ce(CeError::UnsupportedLcid(e))),
            };
            let payload = tb.get(i..i + len).ok_or(PduError::Truncated)?;
            i += len;
            out.push(SubPdu::Ce(MacCe::decode_elcid1_payload(dir, e, payload)?));
            continue;
        }
        let is_sdu = (1..=32).contains(&lcid) || (dir == MacDir::Dl && lcid == 0);
        let len = if let Some(n) = if is_sdu { None } else { fixed_ce_len(dir, lcid) } {
            n
        } else if is_sdu || variable_ce(dir, lcid) {
            if h & 0x40 == 0 {
                let l = *tb.get(i).ok_or(PduError::Truncated)?;
                i += 1;
                usize::from(l)
            } else {
                let b = tb.get(i..i + 2).ok_or(PduError::Truncated)?;
                i += 2;
                usize::from(u16::from_be_bytes([b[0], b[1]]))
            }
        } else {
            // 33 (two-octet eLCID), 35..=51 (UL) and 33..=46 (DL, except the eLCIDs above) are reserved or not
            // implemented; a CE
            // LCID of the other direction is equally not understood here.
            return Err(PduError::ReservedLcid(lcid));
        };
        let payload = tb.get(i..i + len).ok_or(PduError::Truncated)?;
        i += len;
        if is_sdu {
            if len == 0 {
                return Err(PduError::EmptySdu);
            }
            out.push(SubPdu::Sdu { lcid, data: payload.to_vec() });
        } else {
            out.push(SubPdu::Ce(MacCe::decode_payload(dir, lcid, payload, ctx)?));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::ce::{LongBsr, MacCe};

    #[test]
    fn ul_order_sdus_then_ces_then_padding() {
        let items = [
            SubPdu::Ce(MacCe::ShortBsr { lcg: 1, bs: 9 }),
            SubPdu::Sdu { lcid: 4, data: vec![1; 10] },
            SubPdu::Ce(MacCe::CRnti(0x4601)),
            SubPdu::Sdu { lcid: 1, data: vec![2; 300] },
        ];
        let tb = build_pdu(MacDir::Ul, &items, 400).unwrap();
        assert_eq!(tb.len(), 400);
        let p = parse_pdu(MacDir::Ul, &tb).unwrap();
        assert!(matches!(p[0], SubPdu::Sdu { lcid: 4, .. }));
        assert!(matches!(p[1], SubPdu::Sdu { lcid: 1, .. }));
        assert!(matches!(p[2], SubPdu::Ce(MacCe::ShortBsr { .. })));
        assert!(matches!(p[3], SubPdu::Ce(MacCe::CRnti(0x4601))));
        let used: usize = items.iter().map(|s| subpdu_size(s).unwrap()).sum();
        assert_eq!(p[4], SubPdu::Padding(400 - used - 1));
    }

    #[test]
    fn dl_order_ces_first() {
        let items = [
            SubPdu::Sdu { lcid: 4, data: vec![1; 5] },
            SubPdu::Ce(MacCe::TimingAdvance { tag: 0, ta: 31 }),
        ];
        let tb = build_pdu(MacDir::Dl, &items, 20).unwrap();
        assert_eq!(tb[0], 61);
        assert_eq!(tb[1], 31);
        let p = parse_pdu(MacDir::Dl, &tb).unwrap();
        assert!(matches!(p[1], SubPdu::Sdu { lcid: 4, .. }));
    }

    #[test]
    fn exact_fit_has_no_padding_and_one_octet_padding_works() {
        let items = [SubPdu::Sdu { lcid: 1, data: vec![9; 3] }];
        assert_eq!(build_pdu(MacDir::Ul, &items, 5).unwrap(), vec![1, 3, 9, 9, 9]);
        assert_eq!(build_pdu(MacDir::Ul, &items, 6).unwrap(), vec![1, 3, 9, 9, 9, 63]);
        assert_eq!(build_pdu(MacDir::Ul, &items, 4), Err(PduError::TbTooSmall { required: 5, actual: 4 }));
    }

    #[test]
    fn msg3_pads_with_lcid63() {
        let tb = build_pdu(MacDir::Ul, &[SubPdu::Ce(MacCe::Ccch48([1, 2, 3, 4, 5, 6]))], 12).unwrap();
        assert_eq!(tb, vec![52, 1, 2, 3, 4, 5, 6, 63, 0, 0, 0, 0]);
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(parse_pdu(MacDir::Ul, &[0x80]), Err(PduError::ReservedBitSet));
        assert_eq!(parse_pdu(MacDir::Ul, &[1, 5, 0]), Err(PduError::Truncated));
        assert_eq!(parse_pdu(MacDir::Ul, &[63, 1]), Err(PduError::PaddingNotZero));
        assert_eq!(parse_pdu(MacDir::Ul, &[40]), Err(PduError::ReservedLcid(40)));
        assert_eq!(parse_pdu(MacDir::Ul, &[1, 0]), Err(PduError::EmptySdu));
        // DL-only CE LCID (47..=51 are DL CEs, reserved on UL) and reserved DL LCID
        assert_eq!(parse_pdu(MacDir::Ul, &[47, 0, 0]), Err(PduError::ReservedLcid(47)));
        assert_eq!(parse_pdu(MacDir::Dl, &[40]), Err(PduError::ReservedLcid(40)));
        // Long BSR whose length does not match the bitmap
        assert!(matches!(parse_pdu(MacDir::Ul, &[62, 2, 0b11, 5]), Err(PduError::Ce(_))));
        // Truncated 16-bit length
        assert_eq!(parse_pdu(MacDir::Ul, &[0x41, 0x01]), Err(PduError::Truncated));
    }

    #[test]
    fn ul_one_octet_elcid_fixed_and_variable_subheaders() {
        // Extended Short BSR (codepoint 247, fixed 2 octets: LCG ID 8 bits + Buffer Size 8 bits, Figure 6.1.3.1-3):
        // R/LCID(34)/eLCID, no L field (Figure 6.1.2-3)
        let esb = SubPdu::ElcidCe { elcid: ul_elcid::EXTENDED_SHORT_BSR, data: vec![17, 200] };
        // Extended Long BSR (248, variable): R/F/LCID(34)/eLCID/L (Figure 6.1.2-1)
        let elb = SubPdu::ElcidCe { elcid: ul_elcid::EXTENDED_LONG_BSR, data: vec![0, 0, 0, 0, 0, 0, 0, 0x81, 5, 6] };
        // Case-6 Timing Request (242): fixed size of zero bits (6.1.3.39)
        let c6 = SubPdu::ElcidCe { elcid: 242, data: vec![] };
        let items = [SubPdu::Sdu { lcid: 4, data: vec![7; 3] }, esb.clone(), elcid_big(), elb.clone(), c6.clone()];
        let used: usize = items.iter().map(|s| subpdu_size(s).unwrap()).sum();
        assert_eq!(used, 5 + 4 + (4 + 300) + 13 + 2);
        let tb = build_pdu(MacDir::Ul, &items, used + 3).unwrap();
        assert_eq!(&tb[5..9], &[34, 247, 17, 200]);
        assert_eq!(&tb[9..13], &[0x40 | 34, 236, 0x01, 0x2c], "16-bit L for 300 octets");
        assert_eq!(&tb[313..316], &[34, 248, 10]);
        assert_eq!(&tb[326..328], &[34, 242]);
        let p = parse_pdu(MacDir::Ul, &tb).unwrap();
        assert_eq!(p[1..5], [esb, elcid_big(), elb, c6]);
        assert_eq!(p[5], SubPdu::Padding(2));
        // a fixed-size eLCID CE with the second subheader bit set, a reserved codepoint, the two-octet eLCID
        assert_eq!(parse_pdu(MacDir::Ul, &[0x40 | 34, 247, 1, 2]), Err(PduError::ReservedBitSet));
        assert_eq!(parse_pdu(MacDir::Ul, &[34, 214, 0]), Err(PduError::ReservedElcid(214)));
        assert_eq!(parse_pdu(MacDir::Ul, &[33, 0, 1, 0]), Err(PduError::ReservedLcid(33)));
        assert_eq!(parse_pdu(MacDir::Ul, &[34, 247, 1]), Err(PduError::Truncated));
        assert_eq!(
            build_pdu(MacDir::Ul, &[SubPdu::ElcidCe { elcid: 247, data: vec![1] }], 8),
            Err(PduError::ElcidBadLength { elcid: 247, len: 1 })
        );
        assert_eq!(build_pdu(MacDir::Ul, &[SubPdu::ElcidCe { elcid: 3, data: vec![] }], 8), Err(PduError::ReservedElcid(3)));
    }

    fn elcid_big() -> SubPdu {
        // Enhanced BFR (four octet Ci) (236, variable, 6.1.3.43), long enough for a 16-bit L
        SubPdu::ElcidCe { elcid: 236, data: (0..300u32).map(|i| i as u8).collect() }
    }

    #[test]
    fn ul_elcid_table_covers_every_non_reserved_codepoint() {
        for cp in 0..=255u8 {
            assert_eq!(ul_elcid::size(cp).is_some(), cp >= 215, "codepoint {cp}");
        }
        assert_eq!(ul_elcid::name(255), Some("Pre-emptive BSR"));
    }

    #[test]
    fn unknown_lcid_discards_the_subpdu_and_the_rest_keeping_earlier_ones() {
        // TS 38.321 V19.4.0 5.13: DL PDU = TA Command CE, SDU on LCID 4, reserved LCID 40, SDU on LCID 5
        let tb = [61, 31, 4, 2, 9, 9, 40, 5, 1, 8];
        assert_eq!(parse_pdu(MacDir::Dl, &tb), Err(PduError::ReservedLcid(40)));
        let r = receive_pdu(MacDir::Dl, &tb, CeContext::default()).unwrap();
        assert_eq!(r.subs, vec![SubPdu::Ce(MacCe::TimingAdvance { tag: 0, ta: 31 }), SubPdu::Sdu { lcid: 4, data: vec![9, 9] }]);
        assert_eq!(r.discarded, Some(PduError::ReservedLcid(40)));
        // unsupported DL eLCID (231) after an SDU: the SDU is kept
        let r = receive_pdu(MacDir::Dl, &[4, 1, 7, 34, 231, 0, 63], CeContext::default()).unwrap();
        assert_eq!(r.subs, vec![SubPdu::Sdu { lcid: 4, data: vec![7] }]);
        assert_eq!(r.discarded, Some(PduError::Ce(CeError::UnsupportedLcid(231))));
        // a malformed PDU (truncated SDU) is still discarded whole
        assert_eq!(receive_pdu(MacDir::Dl, &[4, 1, 7, 5, 9], CeContext::default()), Err(PduError::Truncated));
        // a clean PDU has nothing discarded
        assert_eq!(receive_pdu(MacDir::Ul, &[1, 1, 3, 63], CeContext::default()).unwrap().discarded, None);
    }

    #[test]
    fn long_bsr_roundtrip_in_pdu() {
        let ce = MacCe::LongBsr(LongBsr { bitmap: 0b11, bs: vec![3, 4] });
        let tb = build_pdu(MacDir::Ul, &[SubPdu::Ce(ce.clone())], 8).unwrap();
        assert_eq!(&tb[..5], &[62, 3, 3, 3, 4]);
        assert_eq!(parse_pdu(MacDir::Ul, &tb).unwrap()[0], SubPdu::Ce(ce));
    }
}
