//! NGAP-PDU framing, generic encode/decode over the message tables, and the
//! abstract-syntax error handling of TS 38.413 clause 10 (criticality).

use super::aper::*;
use super::ids::*;
use super::schema::*;

/// A decoded or to-be-encoded NGAP PDU (clause 9.4 NGAP-PDU).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu {
    pub proc: u8,
    pub kind: Kind,
    /// Procedure criticality carried in the PDU header.
    pub crit: Crit,
    pub ies: Vec<Ie>,
}

impl Pdu {
    pub fn new(def: &'static MsgDef) -> Pdu {
        Pdu { proc: def.proc, kind: def.kind, crit: def.crit, ies: Vec::new() }
    }
    /// Append an IE using the criticality of the message table.
    pub fn with(mut self, id: u16, v: V) -> Pdu {
        let crit = lookup(self.proc, self.kind)
            .and_then(|d| ie_def(d, id))
            .map_or(Crit::Ignore, |d| d.crit);
        self.ies.push(Ie { id, crit, val: IeVal::V(v) });
        self
    }
    /// Append an IE only if `v` is `Some`.
    pub fn with_opt(self, id: u16, v: Option<V>) -> Pdu {
        match v {
            Some(v) => self.with(id, v),
            None => self,
        }
    }
    /// Put the IEs into the order of the message table (the ASN.1 order of the IE container; an optional IE appended with
    /// `with` after the builder lands where the table lists it). IEs unknown to the table keep their relative order at the end.
    pub fn ordered(mut self) -> Pdu {
        if let Some(d) = lookup(self.proc, self.kind) {
            self.ies.sort_by_key(|ie| d.ies.iter().position(|x| x.id == ie.id).unwrap_or(usize::MAX));
        }
        self
    }
    /// Inject an IE verbatim (unknown id, or to test clause 10 handling).
    pub fn with_raw(mut self, id: u16, crit: Crit, raw: &[u8]) -> Pdu {
        self.ies.push(Ie { id, crit, val: IeVal::Raw(raw.to_vec()) });
        self
    }
    pub fn get(&self, id: u16) -> Option<&V> {
        self.ies.iter().find(|i| i.id == id).and_then(|i| match &i.val {
            IeVal::V(v) => Some(v),
            IeVal::Raw(_) => None,
        })
    }
    pub fn def(&self) -> Option<&'static MsgDef> {
        lookup(self.proc, self.kind)
    }
    pub fn name(&self) -> &'static str {
        self.def().map_or("unknown", |d| d.name)
    }
    pub fn amf_ue_id(&self) -> Option<u64> {
        self.get(ID_AMF_UE_NGAP_ID).and_then(V::int).map(|v| v as u64)
    }
    pub fn ran_ue_id(&self) -> Option<u32> {
        self.get(ID_RAN_UE_NGAP_ID).and_then(V::int).map(|v| v as u32)
    }
    /// The (AMF, RAN) UE NGAP IDs of a UE-associated message wherever the message carries them: the top-level AMF-UE-NGAP-ID /
    /// RAN-UE-NGAP-ID IEs, else the UE NGAP IDs CHOICE of the UE Context Release Command (TS 38.413 V19.4.0 9.2.2.5, CHOICE UE NGAP IDs:
    /// uE-NGAP-ID-pair, or aMF-UE-NGAP-ID alone). The one helper every NGAP demultiplexer uses (5G sessions 4-9 process item).
    pub fn ue_ngap_ids(&self) -> (Option<u64>, Option<u32>) {
        let (a, r) = (self.amf_ue_id(), self.ran_ue_id());
        if a.is_some() || r.is_some() {
            return (a, r);
        }
        match self.get(ID_UE_NGAP_IDS) {
            Some(V::Choice("uE-NGAP-ID-pair", v)) => (
                v.get("aMF-UE-NGAP-ID").and_then(V::int).map(|x| x as u64),
                v.get("rAN-UE-NGAP-ID").and_then(V::int).map(|x| x as u32),
            ),
            Some(V::Choice("aMF-UE-NGAP-ID", v)) => (v.int().map(|x| x as u64), None),
            _ => (None, None),
        }
    }
}

/// (message type, procedure code) of an NGAP PDU without decoding the body.
pub fn peek(bytes: &[u8]) -> Option<(Kind, u8)> {
    let mut r = Reader::new(bytes);
    if r.bit().ok()? {
        return None;
    }
    let kind = Kind::from_u8(r.bits(2).ok()? as u8)?;
    let proc = r.constrained(256).ok()? as u8;
    Some((kind, proc))
}

/// The (AMF, RAN) UE NGAP IDs of any UE-associated NGAP PDU, the opaque messages of dedicated codecs (Initial Context Setup,
/// PDU Session Resource Setup / Modify Indication) included: the IE container is read without the message table (TS 38.413
/// V19.4.0 9.4 / X.691 open types), top-level AMF-UE-NGAP-ID / RAN-UE-NGAP-ID IEs first, else the UE-NGAP-IDs CHOICE.
pub fn any_ue_ngap_ids(bytes: &[u8]) -> (Option<u64>, Option<u32>) {
    let Ok((_, ies)) = raw_ies(bytes) else { return (None, None) };
    let raw = |id: u16| ies.iter().find(|i| i.id == id).and_then(|i| if let IeVal::Raw(r) = &i.val { Some(r.as_slice()) } else { None });
    let a = raw(ID_AMF_UE_NGAP_ID).and_then(|b| decode_value(&mut Reader::new(b), &AMF_UE_NGAP_ID).ok()).and_then(|v| v.int()).map(|x| x as u64);
    let r = raw(ID_RAN_UE_NGAP_ID).and_then(|b| decode_value(&mut Reader::new(b), &RAN_UE_NGAP_ID).ok()).and_then(|v| v.int()).map(|x| x as u32);
    if a.is_some() || r.is_some() {
        return (a, r);
    }
    match raw(ID_UE_NGAP_IDS).and_then(|b| decode_value(&mut Reader::new(b), &UE_NGAP_IDS).ok()) {
        Some(V::Choice("uE-NGAP-ID-pair", v)) => (v.get("aMF-UE-NGAP-ID").and_then(V::int).map(|x| x as u64), v.get("rAN-UE-NGAP-ID").and_then(V::int).map(|x| x as u32)),
        Some(V::Choice("aMF-UE-NGAP-ID", v)) => (v.int().map(|x| x as u64), None),
        _ => (None, None),
    }
}

/// Header ((kind, proc, crit)) and the IE container of an NGAP PDU, every IE kept raw.
fn raw_ies(bytes: &[u8]) -> Result<((Kind, u8, Crit), Vec<Ie>), AperError> {
    let mut r = Reader::new(bytes);
    if r.bit()? {
        return Err(AperError::Unsupported("NGAP-PDU extension alternative"));
    }
    let kind = Kind::from_u8(r.bits(2)? as u8).ok_or(AperError::Value("NGAP-PDU alternative"))?;
    let proc = r.constrained(256)? as u8;
    let crit = Crit::from_u8(r.bits(2)? as u8).ok_or(AperError::Value("criticality"))?;
    let inner = r.open_type()?;
    let mut ir = Reader::new(inner);
    if ir.bit()? {
        return Err(AperError::Unsupported("message extension"));
    }
    let (ies, ()) = decode_ies(&mut ir, &[])?;
    Ok(((kind, proc, crit), ies))
}

/// The same NGAP PDU with its RAN UE NGAP ID replaced by `ran` (the top-level RAN-UE-NGAP-ID IE, else the rAN-UE-NGAP-ID of a
/// uE-NGAP-ID-pair); every other IE is copied octet for octet (opaque messages included). `None`: the PDU carries no RAN UE
/// NGAP ID. Used by an AMF that keys its UEs independently of the gNB's RAN UE NGAP ID (translation at the N2 boundary).
pub fn with_ran_ue_id(bytes: &[u8], ran: u32) -> Result<Option<Vec<u8>>, AperError> {
    let ((kind, proc, crit), mut ies) = raw_ies(bytes)?;
    let enc = |ty: &'static Ty, v: &V| -> Result<Vec<u8>, AperError> {
        let mut w = Writer::default();
        encode_value(&mut w, ty, v)?;
        Ok(w.finish())
    };
    let mut done = false;
    for ie in &mut ies {
        if ie.id == ID_RAN_UE_NGAP_ID {
            ie.val = IeVal::Raw(enc(&RAN_UE_NGAP_ID, &V::Int(i64::from(ran)))?);
            done = true;
        }
    }
    if !done {
        for ie in &mut ies {
            if ie.id != ID_UE_NGAP_IDS {
                continue;
            }
            let IeVal::Raw(b) = &ie.val else { continue };
            if let V::Choice("uE-NGAP-ID-pair", v) = decode_value(&mut Reader::new(b), &UE_NGAP_IDS)? {
                let a = v.get("aMF-UE-NGAP-ID").cloned().ok_or(AperError::Value("UE-NGAP-ID-pair"))?;
                let pair = V::choice("uE-NGAP-ID-pair", V::seq(vec![("aMF-UE-NGAP-ID", a), ("rAN-UE-NGAP-ID", V::Int(i64::from(ran)))]));
                ie.val = IeVal::Raw(enc(&UE_NGAP_IDS, &pair)?);
                done = true;
            }
        }
    }
    if !done {
        return Ok(None);
    }
    let mut body = Writer::default();
    body.bit(false);
    encode_value(&mut body, &Ty::Ies(&[]), &V::Ies(ies))?;
    let body = body.finish();
    let mut w = Writer::default();
    w.bit(false);
    w.bits(kind as u64, 2);
    w.constrained(u64::from(proc), 256)?;
    w.bits(crit as u64, 2);
    w.open_type(&body)?;
    Ok(Some(w.finish()))
}

pub fn encode(pdu: &Pdu) -> Result<Vec<u8>, AperError> {
    let def = pdu.def().ok_or(AperError::UnknownMessage(pdu.proc, pdu.kind as u8))?;
    if def.opaque {
        return Err(AperError::Unsupported("opaque message: use its dedicated codec"));
    }
    for d in def.ies.iter().filter(|d| d.pres == Pres::Mandatory) {
        if !pdu.ies.iter().any(|i| i.id == d.id) {
            return Err(AperError::Missing(d.name));
        }
    }
    let mut body = Writer::default();
    body.bit(false); // message SEQUENCE extension marker
    encode_ies_public(&mut body, def, &pdu.ies)?;
    let body = body.finish();
    let mut w = Writer::default();
    // NGAP-PDU ::= CHOICE { initiatingMessage, successfulOutcome, unsuccessfulOutcome, ... }
    w.bit(false);
    w.bits(pdu.kind as u64, 2);
    w.constrained(u64::from(pdu.proc), 256)?;
    w.bits(pdu.crit as u64, 2);
    w.open_type(&body)?;
    Ok(w.finish())
}

fn encode_ies_public(w: &mut Writer, def: &'static MsgDef, ies: &[Ie]) -> Result<(), AperError> {
    // Reuse the table-driven container encoder through a one-field type.
    let ty = Ty::Ies(def.ies);
    encode_value(w, &ty, &V::Ies(ies.to_vec()))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Findings {
    /// Unknown IE ids with the criticality carried in the message.
    pub unknown: Vec<(u16, Crit)>,
    /// Mandatory IEs absent, with the criticality of the table.
    pub missing: Vec<(u16, Crit)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoded {
    Msg(Pdu, Findings),
    /// (procedure code, message type) not in the registry.
    UnknownProcedure { proc: u8, kind: Kind, crit: Crit },
}

pub fn decode(bytes: &[u8]) -> Result<Decoded, AperError> {
    let mut r = Reader::new(bytes);
    if r.bit()? {
        return Err(AperError::Unsupported("NGAP-PDU extension alternative"));
    }
    let kind = Kind::from_u8(r.bits(2)? as u8).ok_or(AperError::Value("NGAP-PDU alternative"))?;
    let proc = r.constrained(256)? as u8;
    let crit = Crit::from_u8(r.bits(2)? as u8).ok_or(AperError::Value("criticality"))?;
    let inner = r.open_type()?;
    let Some(def) = lookup(proc, kind) else {
        return Ok(Decoded::UnknownProcedure { proc, kind, crit });
    };
    let mut pdu = Pdu { proc, kind, crit, ies: Vec::new() };
    let mut f = Findings::default();
    if def.opaque {
        return Ok(Decoded::Msg(pdu, f));
    }
    let mut ir = Reader::new(inner);
    let _ext = ir.bit()?;
    let (ies, ()) = decode_ies(&mut ir, def.ies)?;
    for ie in &ies {
        if matches!(ie.val, IeVal::Raw(_)) {
            f.unknown.push((ie.id, ie.crit));
        }
    }
    for d in def.ies.iter().filter(|d| d.pres == Pres::Mandatory) {
        if !ies.iter().any(|i| i.id == d.id) {
            f.missing.push((d.id, d.crit));
        }
    }
    pdu.ies = ies;
    Ok(Decoded::Msg(pdu, f))
}

// ------------------------------------------------- clause 10 evaluation

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagItem {
    pub crit: Crit,
    pub id: u16,
    pub missing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CritDiag {
    pub proc: Option<u8>,
    pub trigger: Option<Kind>,
    pub proc_crit: Option<Crit>,
    pub items: Vec<DiagItem>,
}

impl CritDiag {
    pub fn to_v(&self) -> V {
        let mut f: Vec<(&'static str, V)> = Vec::new();
        if let Some(p) = self.proc {
            f.push(("procedureCode", V::Int(i64::from(p))));
        }
        if let Some(t) = self.trigger {
            f.push(("triggeringMessage", V::Enum(t as u16)));
        }
        if let Some(c) = self.proc_crit {
            f.push(("procedureCriticality", V::Enum(c as u16)));
        }
        if !self.items.is_empty() {
            let items = self
                .items
                .iter()
                .map(|i| {
                    V::seq(vec![
                        ("iECriticality", V::Enum(i.crit as u16)),
                        ("iE-ID", V::Int(i64::from(i.id))),
                        ("typeOfError", V::Enum(u16::from(i.missing))),
                    ])
                })
                .collect();
            f.push(("iEsCriticalityDiagnostics", V::List(items)));
        }
        V::Seq(f)
    }

    pub fn from_v(v: &V) -> Option<CritDiag> {
        let mut d = CritDiag::default();
        d.proc = v.get("procedureCode").and_then(V::int).map(|p| p as u8);
        d.trigger = v.get("triggeringMessage").and_then(V::en).and_then(|e| Kind::from_u8(e as u8));
        d.proc_crit = v.get("procedureCriticality").and_then(V::en).and_then(|e| Crit::from_u8(e as u8));
        if let Some(l) = v.get("iEsCriticalityDiagnostics") {
            for i in l.items() {
                d.items.push(DiagItem {
                    crit: Crit::from_u8(i.get("iECriticality")?.en()? as u8)?,
                    id: i.get("iE-ID")?.int()? as u16,
                    missing: i.get("typeOfError")?.en()? == 1,
                });
            }
        }
        Some(d)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Process normally.
    Proceed,
    /// Process, then report with Error Indication (cause ignore-and-notify).
    ProceedNotify(CritDiag),
    /// Do not process: answer with the failure message or Error Indication
    /// (cause abstract-syntax-error-reject).
    Reject(CritDiag),
    /// Unknown procedure with criticality notify: do not process, report.
    NotifyUnknownProcedure(CritDiag),
    /// Silently dropped (unknown procedure with criticality ignore).
    Ignore,
}

/// Apply TS 38.413 clause 10.3.4 to the findings of a decoded message
/// (unknown IEs and missing mandatory IEs) and clause 10.3.1/10.3.2 to an
/// unknown procedure code.
pub fn evaluate(d: &Decoded) -> Verdict {
    match d {
        Decoded::UnknownProcedure { proc, kind, crit } => {
            let diag = CritDiag { proc: Some(*proc), trigger: Some(*kind), proc_crit: Some(*crit), items: vec![] };
            match crit {
                Crit::Reject => Verdict::Reject(diag),
                Crit::Notify => Verdict::NotifyUnknownProcedure(diag),
                Crit::Ignore => Verdict::Ignore,
            }
        }
        Decoded::Msg(pdu, f) => {
            let mut items = Vec::new();
            let mut reject = false;
            let mut notify = false;
            for (id, c) in &f.unknown {
                match c {
                    Crit::Reject => {
                        reject = true;
                        items.push(DiagItem { crit: *c, id: *id, missing: false });
                    }
                    Crit::Notify => {
                        notify = true;
                        items.push(DiagItem { crit: *c, id: *id, missing: false });
                    }
                    Crit::Ignore => {}
                }
            }
            for (id, c) in &f.missing {
                match c {
                    Crit::Reject => {
                        reject = true;
                        items.push(DiagItem { crit: *c, id: *id, missing: true });
                    }
                    Crit::Notify => {
                        notify = true;
                        items.push(DiagItem { crit: *c, id: *id, missing: true });
                    }
                    Crit::Ignore => {}
                }
            }
            let diag = CritDiag { proc: Some(pdu.proc), trigger: Some(pdu.kind), proc_crit: Some(pdu.crit), items };
            if reject {
                Verdict::Reject(diag)
            } else if notify {
                Verdict::ProceedNotify(diag)
            } else {
                Verdict::Proceed
            }
        }
    }
}

/// Build the answer to a rejected message: the procedure's failure message
/// when it has one and the message is an initiating message, otherwise an
/// Error Indication (clause 10.3.4.1/10.4).
pub fn reject_reply(req_proc: u8, req_kind: Kind, ids: (Option<u64>, Option<u32>), diag: &CritDiag) -> Option<Pdu> {
    let cause = V::choice("protocol", V::Enum(PROTOCOL_ABSTRACT_SYNTAX_ERROR_REJECT));
    if req_kind == Kind::Initiating {
        if let Some(def) = lookup(req_proc, Kind::Unsuccessful) {
            let mut p = Pdu::new(def);
            for d in def.ies.iter().filter(|d| d.pres == Pres::Mandatory) {
                p = match d.id {
                    ID_AMF_UE_NGAP_ID => p.with(d.id, V::Int(ids.0.unwrap_or(0) as i64)),
                    ID_RAN_UE_NGAP_ID => p.with(d.id, V::Int(i64::from(ids.1.unwrap_or(0)))),
                    ID_CAUSE => p.with(d.id, cause.clone()),
                    _ => p,
                };
            }
            return Some(p.with(ID_CRITICALITY_DIAGNOSTICS, diag.to_v()));
        }
    }
    Some(error_indication(ids, Some(cause), Some(diag)))
}

pub fn notify_reply(ids: (Option<u64>, Option<u32>), diag: &CritDiag) -> Pdu {
    error_indication(ids, Some(V::choice("protocol", V::Enum(PROTOCOL_ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY))), Some(diag))
}

pub fn error_indication(ids: (Option<u64>, Option<u32>), cause: Option<V>, diag: Option<&CritDiag>) -> Pdu {
    Pdu::new(&ERROR_INDICATION)
        .with_opt(ID_AMF_UE_NGAP_ID, ids.0.map(|v| V::Int(v as i64)))
        .with_opt(ID_RAN_UE_NGAP_ID, ids.1.map(|v| V::Int(i64::from(v))))
        .with_opt(ID_CAUSE, cause)
        .with_opt(ID_CRITICALITY_DIAGNOSTICS, diag.map(CritDiag::to_v))
}

// CauseProtocol values (Wireshark ngap.protocol table).
pub const PROTOCOL_TRANSFER_SYNTAX_ERROR: u16 = 0;
pub const PROTOCOL_ABSTRACT_SYNTAX_ERROR_REJECT: u16 = 1;
pub const PROTOCOL_ABSTRACT_SYNTAX_ERROR_IGNORE_AND_NOTIFY: u16 = 2;
pub const PROTOCOL_MESSAGE_NOT_COMPATIBLE_WITH_RECEIVER_STATE: u16 = 3;
pub const PROTOCOL_SEMANTIC_ERROR: u16 = 4;
pub const PROTOCOL_UNSPECIFIED: u16 = 6;

#[cfg(test)]
mod ue_id_rewrite_tests {
    use super::*;
    use crate::ngap::msg;

    #[test]
    fn ran_ue_id_rewrite_generic_choice_and_opaque() {
        // generic message, top-level IEs
        let n = encode(&msg::handover_notify(0x1_0001, 7, msg::uli_nr([0x00, 0xf1, 0x10], 0x21, [0, 0, 1]))).unwrap();
        assert_eq!(any_ue_ngap_ids(&n), (Some(0x1_0001), Some(7)));
        let m = with_ran_ue_id(&n, 1).unwrap().unwrap();
        assert_eq!(any_ue_ngap_ids(&m), (Some(0x1_0001), Some(1)));
        let Decoded::Msg(p, f) = decode(&m).unwrap() else { panic!() };
        assert!(f.missing.is_empty() && f.unknown.is_empty());
        assert_eq!(p.get(ID_USER_LOCATION_INFORMATION), Some(&msg::uli_nr([0x00, 0xf1, 0x10], 0x21, [0, 0, 1])));
        // identical bytes when the value does not change
        assert_eq!(with_ran_ue_id(&n, 7).unwrap().unwrap(), n);
        // UE-NGAP-IDs CHOICE of the UE Context Release Command
        let c = encode(&msg::ue_context_release_command(0x1_0001, Some(1), msg::cause_radio(msg::radio::UNSPECIFIED))).unwrap();
        let c2 = with_ran_ue_id(&c, 0x4711).unwrap().unwrap();
        assert_eq!(any_ue_ngap_ids(&c2), (Some(0x1_0001), Some(0x4711)));
        assert_eq!(c2, encode(&msg::ue_context_release_command(0x1_0001, Some(0x4711), msg::cause_radio(msg::radio::UNSPECIFIED))).unwrap());
        // aMF-UE-NGAP-ID alone: nothing to rewrite
        let a = encode(&msg::ue_context_release_command(0x1_0001, None, msg::cause_radio(msg::radio::UNSPECIFIED))).unwrap();
        assert_eq!(with_ran_ue_id(&a, 3).unwrap(), None);
        // opaque message of a dedicated codec (PDU Session Resource Setup Response)
        let r = crate::ngap_pdu_session::PduSessionResourceSetupResponse { amf_ue_ngap_id: 0x1_0001, ran_ue_ngap_id: 9, pdu_session_id: 1, dl_tunnel: crate::ngap_pdu_session::GtpTunnel { address: [10, 0, 0, 2], teid: 0xd100_0001 }, qfi: 1, security_result: None };
        let b = crate::ngap_pdu_session::encode_pdu_session_resource_setup_response(&r).unwrap();
        let b2 = with_ran_ue_id(&b, 300_000).unwrap().unwrap();
        let d = crate::ngap_pdu_session::decode_pdu_session_resource_setup_response(&b2).unwrap();
        assert_eq!((d.ran_ue_ngap_id, d.amf_ue_ngap_id, d.dl_tunnel.teid, d.pdu_session_id), (300_000, 0x1_0001, 0xd100_0001, 1));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
