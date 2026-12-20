//! N2 handover of `RanCore` (5G Release 19 session 13): the gNB side of NGAP Handover Preparation, Handover Resource
//! Allocation, Handover Notification and Handover Cancel (TS 38.413 V19.4.0 8.4.1-8.4.3, 8.4.5; TS 38.300 V19.4.0 9.2.3.3;
//! TS 23.502 V19.9.0 4.9.1.3). Source: HANDOVER REQUIRED with the Source to Target container (HandoverPreparationInformation,
//! DL forwarding proposed for every QoS flow), HANDOVER COMMAND -> the target's RRCReconfiguration to the UE and downlink
//! forwarding to the target's DL forwarding tunnel, UE Context Release Command (successful-handover) -> local release.
//! Target: HANDOVER REQUEST -> the admission of the Xn target (`xn_admit`, K_NG-RAN* derived vertically from the {NH, NCC} of
//! the Security Context, TS 33.501 V19.7.0 6.9.2.3.3) -> HANDOVER REQUEST ACKNOWLEDGE with a Handover Request Acknowledge
//! Transfer per session (N3 DL tunnel, DL forwarding tunnel when the source proposed forwarding, TS 38.413 9.3.4.11), the
//! UE's RRCReconfigurationComplete -> HANDOVER NOTIFY.

use super::*;
use crate::ngap::aper::V;
use crate::ngap::ids::*;
use crate::ngap::msg as ngm;

/// Log line prefixes of the N2 handover (swm2d log whitelist, gate markers).
pub const N2_LOG: &str = "gNB: N2 handover";
pub const N2_REQUIRED_LOG: &str = "gNB: N2 handover: HANDOVER REQUIRED sent";
pub const N2_ADMITTED_LOG: &str = "gNB: N2 handover: HANDOVER REQUEST admitted";
pub const N2_COMMAND_LOG: &str = "gNB: N2 handover: HANDOVER COMMAND from the AMF";
pub const N2_NOTIFY_LOG: &str = "gNB: N2 handover: HANDOVER NOTIFY sent";
pub const N2_RELEASED_LOG: &str = "gNB: N2 handover: UE Context Release Command";

/// MSB-first value of an ASN.1 BIT STRING.
fn bits_u64(v: Option<&V>) -> Option<u64> {
    let V::Bits(b, n) = v? else { return None };
    let mut x = 0u64;
    for k in 0..*n as usize {
        x = (x << 1) | u64::from((b.get(k / 8)? >> (7 - k % 8)) & 1);
    }
    Some(x)
}

/// (UL NG-U tunnel, PDU session type index, [(QFI, 5QI)]) of a PDUSessionResourceSetupRequestTransfer (TS 38.413 9.3.4.1).
fn setup_transfer(b: &[u8]) -> Option<(([u8; 4], u32), u16, Vec<(u8, u8)>)> {
    use crate::ngap::aper::IeVal;
    let v = crate::ngap::aper::decode_standalone(&crate::ngap::schema::TR_SETUP_REQUEST, b).ok()?;
    let V::Ies(ies) = v.get("protocolIEs")? else { return None };
    let val = |id: u16| ies.iter().find(|x| x.id == id).and_then(|x| if let IeVal::V(v) = &x.val { Some(v) } else { None });
    let V::Choice(_, t) = val(ID_UL_NGU_UP_TNL_INFORMATION)? else { return None };
    let addr: [u8; 4] = t.get("transportLayerAddress")?.bytes()?.get(..4)?.try_into().ok()?;
    let teid = u32::from_be_bytes(t.get("gTP-TEID")?.bytes()?.try_into().ok()?);
    let ty = val(ID_PDU_SESSION_TYPE).and_then(V::en).unwrap_or(0);
    let flows = val(ID_QOS_FLOW_SETUP_REQUEST_LIST)
        .map(V::items)
        .unwrap_or_default()
        .iter()
        .filter_map(|f| {
            let q = f.get("qosFlowIdentifier").and_then(V::int)? as u8;
            let five = match f.get("qosFlowLevelQosParameters")?.get("qosCharacteristics")? {
                V::Choice(_, c) => c.get("fiveQI").and_then(V::int).unwrap_or(9) as u8,
                _ => 9,
            };
            Some((q, five))
        })
        .collect();
    Some(((addr, teid), ty, flows))
}

impl RanCore {
    /// Source gNB: start an N2 handover of the connected UE to cell `target_pci` / `target_nci` of gNB `target_gnb_id` (TS 38.300
    /// V19.4.0 9.2.3.3; TS 23.502 V19.9.0 4.9.1.3.2 step 1): HANDOVER REQUIRED (cause handover-desirable-for-radio-reason, Target
    /// ID with the cell's TAC, one Handover Required Transfer per PDU session, the Source to Target container with the
    /// HandoverPreparationInformation and DL forwarding proposed for each QoS flow).
    pub fn n2_handover_start(&mut self, target_gnb_id: u32, target_pci: u16, target_nci: u64) -> R<String> {
        if !(self.ra == GnbRa::Connected && self.as_secure && self.k_gnb.is_some() && self.ue_context) {
            return Err(SimNetworkError("N2 handover: no connected UE with AS security".into()));
        }
        if self.ho.is_some() || self.xn_src.is_some() || self.xn_tgt.is_some() || self.suspended.is_some() || self.resume_pending || self.reest_pending || self.reest_resume_tx.is_some() || !self.pending_sessions.is_empty() || !self.pending_releases.is_empty() {
            return Err(SimNetworkError("N2 handover: another RRC procedure is in progress".into()));
        }
        let amf_ue = self.xn_facts.amf_ue.ok_or_else(|| SimNetworkError("N2 handover: no AMF UE NGAP ID".into()))?;
        let mut specs = Vec::new();
        let mut info = Vec::new();
        for (id, d) in &self.drbs {
            specs.push(DrbSpec { drb_id: *id, pdu_session_id: d.pdu_session_id, qfi: d.up.qfi, lcid: d.lcid });
            info.push(ngm::PduSessionResourceInformation { session: d.pdu_session_id, flows: vec![d.up.qfi], dl_forwarding: vec![d.up.qfi], drbs: vec![(*id, vec![d.up.qfi])] });
        }
        if specs.is_empty() {
            return Err(SimNetworkError("N2 handover: no DRB".into()));
        }
        let plmn = encode_plmn(self.mcc, &self.mnc).map_err(err("PLMN"))?;
        let hpi = crate::mobility::handover_preparation_information_with(&specs).map_err(err("HandoverPreparationInformation"))?;
        let container = ngm::src_to_tgt_container_sessions(&hpi, plmn, target_nci, self.cell.nci, &info);
        let psis: Vec<u8> = info.iter().map(|i| i.session).collect();
        // CauseRadioNetwork handover-desirable-for-radio-reason (TS 38.413 V19.4.0 9.4.5 ASN.1: index 16)
        let req = ngm::handover_required(amf_ue, self.ran_ue, ngm::cause_radio(16), (plmn, target_gnb_id, u32::from(self.cell.gnb_id_bits), self.cell.tac_bytes()), &psis, &container);
        let pdu = crate::ngap::pdu::encode(&req).map_err(err("HANDOVER REQUIRED"))?;
        self.plane.ngap_to_amf(pdu).map_err(SimNetworkError)?;
        self.fwd_tunnel.clear();
        self.xn_src = Some(XnSource { target_pci, command_sent: false, forwarded: 0, n2: true });
        let line = format!("{N2_REQUIRED_LOG} (target gNB-ID {target_gnb_id}, PCI {target_pci}, NCI {target_nci:#x}, AMF UE NGAP ID {amf_ue}, RAN UE NGAP ID {}, PDU sessions {psis:?}, DL forwarding proposed)", self.ran_ue);
        self.log.push(line.clone());
        Ok(line)
    }

    /// Source gNB: cancel an N2 handover in preparation (TS 38.413 V19.4.0 8.4.5.2): HANDOVER CANCEL (cause handover-cancelled).
    pub fn n2_handover_cancel(&mut self) -> R<String> {
        if !self.xn_src.as_ref().is_some_and(|x| x.n2 && !x.command_sent) {
            return Err(SimNetworkError("N2 handover cancel: no handover in preparation".into()));
        }
        let amf_ue = self.xn_facts.amf_ue.unwrap_or(crate::amf::amf_ue_id(self.ran_ue));
        let pdu = crate::ngap::pdu::encode(&ngm::handover_cancel(amf_ue, self.ran_ue, ngm::cause_radio(ngm::radio::HANDOVER_CANCELLED))).map_err(err("HANDOVER CANCEL"))?;
        self.plane.ngap_to_amf(pdu).map_err(SimNetworkError)?;
        self.xn_src = None;
        let line = format!("{N2_LOG}: HANDOVER CANCEL sent (handover-cancelled)");
        self.log.push(line.clone());
        Ok(line)
    }

    /// Target gNB: HANDOVER REQUEST from the AMF (TS 38.413 V19.4.0 8.4.2.2). The UE context is admitted as for an Xn target;
    /// K_NG-RAN* = KDF(NH, PCI, ARFCN-DL) of the Security Context (TS 33.501 V19.7.0 6.9.2.3.3, A.11; ARFCN-DL 0, Q-W8b).
    pub(super) fn n2_on_handover_request(&mut self, pdu: &[u8]) -> R<()> {
        let Ok(crate::ngap::pdu::Decoded::Msg(m, _)) = crate::ngap::pdu::decode(pdu) else { return Err(SimNetworkError("HANDOVER REQUEST undecodable".into())) };
        let amf_ue = m.amf_ue_id().ok_or_else(|| SimNetworkError("HANDOVER REQUEST without AMF UE NGAP ID".into()))?;
        let sc = m.get(ID_SECURITY_CONTEXT);
        let ncc = sc.and_then(|s| s.get("nextHopChainingCount")).and_then(V::int).map(|n| n as u8);
        let nh: Option<[u8; 32]> = match sc.and_then(|s| s.get("nextHopNH")) {
            Some(V::Bits(b, 256)) => b.as_slice().try_into().ok(),
            _ => None,
        };
        let (Some(ncc), Some(nh)) = (ncc, nh) else { return self.n2_refuse(amf_ue, "no Security Context") };
        let cap = m.get(ID_UE_SECURITY_CAPABILITIES);
        let c = |f: &str| bits_u64(cap.and_then(|v| v.get(f))).unwrap_or(0) as u16;
        let ngap_cap = [c("nRencryptionAlgorithms"), c("nRintegrityProtectionAlgorithms"), c("eUTRAencryptionAlgorithms"), c("eUTRAintegrityProtectionAlgorithms")];
        let g = m.get(ID_GUAMI);
        let gb = |f: &str| bits_u64(g.and_then(|v| v.get(f))).unwrap_or(0);
        let plmn: [u8; 3] = g.and_then(|v| v.get("pLMNIdentity")).and_then(V::bytes).and_then(|b| b.try_into().ok()).unwrap_or_default();
        let guami = (plmn, gb("aMFRegionID") as u8, gb("aMFSetID") as u16, gb("aMFPointer") as u8);
        let container = m.get(ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER).and_then(V::bytes).unwrap_or_default().to_vec();
        let Ok(stt) = crate::ngap::aper::decode_standalone(&crate::ngap::schema::SRC_TO_TGT_CONTAINER, &container) else { return self.n2_refuse(amf_ue, "undecodable Source to Target container") };
        let hpi = stt.get("rRCContainer").and_then(V::bytes).unwrap_or_default().to_vec();
        let target_nci = match stt.get("targetCell-ID") {
            Some(V::Choice(_, c)) => bits_u64(c.get("nRCellIdentity")).unwrap_or(0),
            _ => 0,
        };
        self.fwd_proposed = ngm::parse_src_to_tgt_sessions(&container).into_iter().filter(|s| !s.dl_forwarding.is_empty()).map(|s| s.session).collect();
        let mut sessions = Vec::new();
        for it in m.get(ID_PDU_SESSION_RESOURCE_SETUP_LIST_HO_REQ).map(V::items).unwrap_or_default() {
            let Some(id) = it.get("pDUSessionID").and_then(V::int).map(|x| x as u8) else { continue };
            let Some((ul, ty, flows)) = it.get("handoverRequestTransfer").and_then(V::bytes).and_then(setup_transfer) else { continue };
            let n = it.get("s-NSSAI");
            let sst = n.and_then(|n| n.get("sST")).and_then(V::bytes).and_then(|b| b.first().copied()).unwrap_or(1);
            let sd = n.and_then(|n| n.get("sD")).and_then(V::bytes).and_then(|b| b.try_into().ok());
            // the UE UP security policy of the Handover Request Transfer's Security Indication (TS 38.413 V19.4.0 9.3.4.1; TS
            // 33.501 V19.7.0 6.6.1), kept for the session as on an Xn target
            let security = it.get("handoverRequestTransfer").and_then(V::bytes).and_then(|b| crate::ngap::msg::parse_setup_request_forwarding(b).1).map(|(i, c)| (i as u8, c as u8));
            // ARP priority level 1 as the Xn path (`xn_handover_start`); not used by the admission
            sessions.push(crate::xnap::XnSession { id, sst, sd, ul_upf: (ul.0.to_vec(), ul.1), session_type: ty, flows: flows.iter().map(|f| (f.0, f.1, 1)).collect(), dl_forwarding: Vec::new(), security });
        }
        let k = crate::kdf5g::k_gnb_star_vertical(&nh, self.pci, 0);
        let req = crate::xnap::HandoverRequest {
            source_ue_id: 0,
            cause_radio: 0,
            target_plmn: plmn,
            target_nci,
            guami,
            amf_ue_ngap_id: amf_ue,
            source_cp_address: Vec::new(),
            sec_cap: ngap_cap.map(crate::xnap::from_ngap_sec_cap),
            k_ng_ran_star: k,
            ncc,
            ue_ambr: (0, 0),
            sessions,
            rrc_context: hpi,
            history: Vec::new(),
        };
        self.log.push(format!("{N2_LOG}: HANDOVER REQUEST (AMF UE NGAP ID {amf_ue}, NCC {ncc}, K_NG-RAN* vertical from NH, PDU sessions {:?})", req.sessions.iter().map(|s| s.id).collect::<Vec<_>>()));
        self.fwd_teids.clear();
        self.xn_admit(&req, true)
    }

    /// Target: HANDOVER FAILURE (TS 38.413 V19.4.0 8.4.2.3, cause no-radio-resources-available-in-target-cell).
    pub(super) fn n2_refuse(&mut self, amf_ue: u64, why: &str) -> R<()> {
        let pdu = crate::ngap::pdu::encode(&ngm::handover_failure(amf_ue, ngm::cause_radio(ngm::radio::NO_RADIO_RESOURCES_IN_TARGET_CELL))).map_err(err("HANDOVER FAILURE"))?;
        self.plane.ngap_to_amf(pdu).map_err(SimNetworkError)?;
        self.log.push(format!("{N2_LOG}: HANDOVER REQUEST refused ({why}): HANDOVER FAILURE"));
        Ok(())
    }

    /// Target: the UE context is admitted (`xn_admit`): HANDOVER REQUEST ACKNOWLEDGE with this gNB's own RAN UE NGAP ID, per
    /// admitted session a Handover Request Acknowledge Transfer (N3 DL tunnel; a DL forwarding tunnel of this gNB with the flow's
    /// dataForwardingAccepted when the source proposed forwarding), the Target to Source container with the HandoverCommand.
    pub(super) fn n2_admitted(&mut self, req: &crate::xnap::HandoverRequest, admitted: &[(u8, Vec<u8>)], container: &[u8], cfra: bool) -> R<()> {
        let addr = self.plane.gnb_n3_address();
        let mut transfers = Vec::new();
        let mut fwd = Vec::new();
        for (psi, qfis) in admitted {
            let Some(d) = self.drbs.values().find(|d| d.pdu_session_id == *psi) else { continue };
            let dl = d.up.downlink_teid;
            let proposed = self.fwd_proposed.contains(psi);
            let dl_forwarding = proposed.then(|| {
                let t = self.next_dl_teid;
                self.next_dl_teid += 1;
                self.fwd_teids.insert(t, *psi);
                fwd.push((*psi, t));
                (addr, t)
            });
            let t = ngm::HoAckTransfer { dl: (addr, dl), dl_forwarding, security_result: None, flows: qfis.iter().map(|q| (*q, proposed)).collect(), failed: Vec::new(), drb_forwarding: Vec::new() };
            transfers.push((*psi, ngm::tr_handover_ack_full(&t)));
        }
        let ack = ngm::handover_request_ack(req.amf_ue_ngap_id, self.ran_ue, &transfers, &ngm::tgt_to_src_container(container));
        let pdu = crate::ngap::pdu::encode(&ack).map_err(err("HANDOVER REQUEST ACKNOWLEDGE"))?;
        self.plane.ngap_to_amf(pdu).map_err(SimNetworkError)?;
        self.log.push(format!(
            "{N2_ADMITTED_LOG} (AMF UE NGAP ID {}, own RAN UE NGAP ID {}, PCI {}, {}, NCC {}, PDU sessions {:?}, DL forwarding tunnels {fwd:x?}): HANDOVER REQUEST ACKNOWLEDGE with the HandoverCommand",
            req.amf_ue_ngap_id,
            self.ran_ue,
            self.pci,
            if cfra { "CFRA" } else { "contention-based" },
            req.ncc,
            admitted.iter().map(|a| a.0).collect::<Vec<_>>()
        ));
        Ok(())
    }

    /// Source: HANDOVER COMMAND (TS 38.413 V19.4.0 8.4.1.2): the target's DL forwarding tunnels of the Handover Command
    /// Transfers are kept, the RRCReconfiguration of the Target to Source container goes to the UE (as for Xn, `xn_command`).
    pub(super) fn n2_on_handover_command(&mut self, pdu: &[u8]) -> R<()> {
        if !self.xn_src.as_ref().is_some_and(|x| x.n2 && !x.command_sent) {
            self.log.push(format!("{N2_LOG}: HANDOVER COMMAND without a preparation"));
            return Ok(());
        }
        let Ok(crate::ngap::pdu::Decoded::Msg(m, _)) = crate::ngap::pdu::decode(pdu) else { return Err(SimNetworkError("HANDOVER COMMAND undecodable".into())) };
        let tts = m.get(ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER).and_then(V::bytes).unwrap_or_default();
        let hc = crate::ngap::aper::decode_standalone(&crate::ngap::schema::TGT_TO_SRC_CONTAINER, tts).ok().and_then(|v| v.get("rRCContainer").and_then(V::bytes).map(<[u8]>::to_vec)).ok_or_else(|| SimNetworkError("HANDOVER COMMAND: Target to Source container".into()))?;
        let mut admitted = Vec::new();
        for it in m.get(ID_PDU_SESSION_RESOURCE_HANDOVER_LIST).map(V::items).unwrap_or_default() {
            let Some(psi) = it.get("pDUSessionID").and_then(V::int).map(|x| x as u8) else { continue };
            if let Some((_, teid)) = it.get("handoverCommandTransfer").and_then(V::bytes).and_then(ngm::parse_tr_handover_command).and_then(|t| t.dl_forwarding) {
                self.fwd_tunnel.insert(psi, teid);
            }
            let qfis = self.drbs.values().filter(|d| d.pdu_session_id == psi).map(|d| d.up.qfi).collect();
            admitted.push((psi, qfis));
        }
        self.log.push(format!("{N2_COMMAND_LOG} (PDU sessions {:?}, DL forwarding TEIDs of the target {:x?})", admitted.iter().map(|a: &(u8, Vec<u8>)| a.0).collect::<Vec<_>>(), self.fwd_tunnel));
        let ack = crate::xnap::HandoverRequestAck { source_ue_id: self.ran_ue, target_ue_id: 0, admitted, container: hc, forwarding: Vec::new() };
        self.xn_command(&ack)
    }

    /// Source: HANDOVER PREPARATION FAILURE (8.4.1.3): the UE stays.
    pub(super) fn n2_on_preparation_failure(&mut self, pdu: &[u8]) {
        let cause = match crate::ngap::pdu::decode(pdu) {
            Ok(crate::ngap::pdu::Decoded::Msg(m, _)) => m.get(ID_CAUSE).cloned(),
            _ => None,
        };
        if self.xn_src.as_ref().is_some_and(|x| x.n2) {
            self.xn_src = None;
        }
        self.log.push(format!("{N2_LOG}: HANDOVER PREPARATION FAILURE ({cause:?}): the UE stays here"));
    }

    /// Target: the UE's RRCReconfigurationComplete (TS 38.300 V19.4.0 9.2.3.3): HANDOVER NOTIFY (TS 38.413 V19.4.0 8.4.3.2)
    /// with this cell's User Location Information.
    pub(super) fn n2_notify(&mut self) -> R<()> {
        let Some(x) = self.xn_tgt.take() else { return Ok(()) };
        let plmn = encode_plmn(self.mcc, &self.mnc).map_err(err("PLMN"))?;
        let uli = ngm::uli_nr(plmn, self.cell.nci, self.cell.tac_bytes());
        let pdu = crate::ngap::pdu::encode(&ngm::handover_notify(x.amf_ue, self.ran_ue, uli)).map_err(err("HANDOVER NOTIFY"))?;
        self.plane.ngap_to_amf(pdu).map_err(SimNetworkError)?;
        self.next_hop = None;
        self.n2_handovers += 1;
        self.log.push(format!("{N2_NOTIFY_LOG} (AMF UE NGAP ID {}, RAN UE NGAP ID {}, NCI {:#x})", x.amf_ue, self.ran_ue, self.cell.nci));
        Ok(())
    }

    /// Target: forget a UE context admitted for a handover whose UE never arrived (N2 or Xn cancel).
    fn drop_admitted_target(&mut self) {
        self.xn_tgt = None;
        self.ho = None;
        self.drbs.clear();
        self.dl.clear();
        self.reest_held_dl.clear();
        self.fwd_teids.clear();
        self.ue_context = false;
        self.as_secure = false;
        self.k_gnb = None;
        self.xn_facts = XnUeFacts::default();
        self.ra = GnbRa::Idle;
        let trace = self.rrc.trace.take();
        self.rrc = RrcGnb::new(self.rrc_cell(), 0);
        self.rrc.trace = trace;
    }

    /// Source gNB: cancel an Xn handover before the HandoverCommand went to the UE (TS 38.423 V19.4.0 8.2.3): XnAP HANDOVER
    /// CANCEL, cause procedure-cancelled. The UE stays here.
    pub fn xn_handover_cancel(&mut self) -> R<String> {
        if !self.xn_src.as_ref().is_some_and(|x| !x.n2 && !x.command_sent) {
            return Err(SimNetworkError("Xn handover cancel: no handover in preparation".into()));
        }
        self.xn_out.push(crate::xnap::handover_cancel(self.ran_ue, None, crate::xnap::radio::PROCEDURE_CANCELLED).map_err(|e| SimNetworkError(format!("XnAP HANDOVER CANCEL: {e:?}")))?);
        self.xn_src = None;
        let line = format!("{XN_LOG}: HANDOVER CANCEL sent (procedure-cancelled, source UE XnAP ID {})", self.ran_ue);
        self.log.push(line.clone());
        Ok(line)
    }

    /// Target: XnAP HANDOVER CANCEL (8.2.3.2): the UE context admitted for that source UE XnAP ID is released; one that does not
    /// exist (or whose UE already arrived) is ignored (8.2.3.4).
    pub(super) fn xn_on_cancel(&mut self, p: &crate::xnap::XnPdu) -> R<()> {
        let src = p.get(crate::xnap::ID_SOURCE_UE_XNAP_ID).and_then(V::int).map(|x| x as u32);
        let ours = self.xn_tgt.as_ref().is_some_and(|x| !x.n2 && Some(x.source_ue) == src) && self.ho.as_ref().is_some_and(|h| !h.accessed);
        if ours {
            self.drop_admitted_target();
        }
        self.log.push(format!("{XN_LOG}: HANDOVER CANCEL from the source (source UE XnAP ID {src:?}): {}", if ours { "admitted UE context released" } else { "no such context, ignored" }));
        Ok(())
    }

    /// UE Context Release Command for a leg of an N2 handover (TS 23.502 V19.9.0 4.9.1.3.3 step 6 / 4.9.1.4): at the source after
    /// the HANDOVER COMMAND (the UE left: local release, no RRCRelease), or at a target whose UE never arrived (cancelled). The
    /// Complete lists the PDU sessions that had a DRB here. `false`: not a handover leg.
    pub(super) fn n2_leg_release(&mut self, m: &crate::ngap::pdu::Pdu) -> R<bool> {
        let amf_ue = m.ue_ngap_ids().0.unwrap_or(crate::amf::amf_ue_id(self.ran_ue));
        let cause = m.get(ID_CAUSE).cloned();
        let psis: Vec<u8> = self.drbs.values().map(|d| d.pdu_session_id).collect();
        if self.xn_src.as_ref().is_some_and(|x| x.n2 && x.command_sent) {
            self.xn_release_source()?;
        } else if self.xn_tgt.as_ref().is_some_and(|x| x.n2) && self.ho.as_ref().is_some_and(|h| !h.accessed) {
            self.drop_admitted_target();
        } else {
            return Ok(false);
        }
        let done = crate::ngap::msg::ue_context_release_complete(amf_ue, self.ran_ue, None, &psis);
        self.plane.ngap_to_amf(crate::ngap::pdu::encode(&done).map_err(err("UE Context Release Complete"))?).map_err(SimNetworkError)?;
        self.log.push(format!("{N2_RELEASED_LOG} ({cause:?}): UE context released locally, UE Context Release Complete (PDU sessions {psis:?})"));
        Ok(true)
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
