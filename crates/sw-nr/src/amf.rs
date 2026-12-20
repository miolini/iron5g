//! AMF-side NGAP handling shared by the in-process core plane and the core
//! boxes of the network fabric (docs/core-network.md section 7).
//!
//! `Amf` wraps [`Core`] (NAS, AKA, SMF decisions) in external-UPF mode and
//! turns gNB NGAP into: NAS processing, Initial Context Setup after
//! Registration Complete, and PDU Session Resource Setup once the SMF/UPF has
//! an uplink tunnel. The caller (a plane or a box) owns transport, N4 and the
//! UPF.

use crate::maps::HashSet;
use core::net::SocketAddr;

use crate::aka::Subscriber;
use crate::core5g::{Core, SmfRequest};
use crate::nas::InitialRegistrationIdentity;
use crate::ngap::encode_plmn;
use crate::ngap_context::{InitialContextSetupRequest, UeSecurityCapabilities};
use crate::ngap_nas::{decode_ngap_ue_message, encode_downlink_nas_transport, NgapUeMessage};
use crate::ngap_pdu_session::{
    classify, decode_pdu_session_resource_modify_indication, decode_pdu_session_resource_setup_response,
    encode_pdu_session_resource_modify_confirm, encode_pdu_session_resource_setup_request, GtpTunnel,
    PduSessionResourceModifyConfirm,
    PduSessionResourceSetupRequest, SessionType,
};
use crate::ngap_setup::{BroadcastPlmn, Guami, NgSetupResponse, Snssai};

/// AMF UE NGAP ID of the UE with RAN UE NGAP ID `ran`.
pub fn amf_ue_id(ran: u32) -> u64 {
    0x1_0000 + u64::from(ran)
}

/// What one gNB message made the AMF/SMF do.
#[derive(Debug, Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct AmfOutput {
    /// NGAP PDUs for the gNB (UE-associated signalling).
    pub to_gnb: Vec<Vec<u8>>,
    /// Sessions the SMF must now establish on the UPF over N4.
    pub smf: Vec<SmfRequest>,
    /// gNB answers to PDU Session Resource Setup: (RAN UE ID, PDU session ID,
    /// gNB downlink tunnel). The SMF completes the UPF's downlink rules.
    pub setup_done: Vec<(u32, u8, GtpTunnel)>,
    /// gNB answers whose PDU session is in the Failed to Setup List (TS 38.413 V19.4.0 8.2.1.2): (RAN UE ID, PDU session ID, cause).
    pub setup_failed: Vec<(u32, u8, crate::ngap_pdu_session::Cause)>,
    /// RAN UE IDs whose Initial Context Setup failed (TS 38.413 V19.4.0 8.3.1.3).
    pub ics_failed: Vec<u32>,
    /// gNB-initiated downlink tunnel changes (PDU Session Resource Modify
    /// Indication): (RAN UE ID, PDU session ID, new gNB downlink tunnel, QFI).
    pub dl_update: Vec<(u32, u8, GtpTunnel, u8)>,
    /// Downlink NAS produced by timers or a late AUSF answer: (RAN UE key, NGAP DownlinkNASTransport).
    pub timer_down: Vec<(u32, Vec<u8>)>,
    /// PDU sessions the AMF released towards the gNB (PDU Session Resource Release Command sent): (RAN UE ID, PSI).
    /// The caller removes their UPF state (in-process N4).
    pub released: Vec<(u32, u8)>,
    /// gNB-requested UE context releases answered with a UE Context Release Command (RAN UE ID).
    pub release_requested: Vec<u32>,
    /// NAS connections whose N1 signalling connection the AMF releases (TS 24.501 V19.8.0 5.4.4.2 after a UE Configuration
    /// Update with "registration requested"; a procedure aborted on its fifth expiry).
    pub nas_release: Vec<u32>,
    /// AN releases completed (UE Context Release Complete, TS 23.502 4.2.6 step 4): (RAN UE ID, SUPI or "", PSIs whose user
    /// plane the caller deactivates).
    pub an_released: Vec<(u32, String, Vec<u8>)>,
}

/// A UE's location from NGAP User Location Information (TS 38.413 9.3.1.16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UeLocation {
    /// `userLocationInformationNR`: TAI (PLMN, TAC) and NR CGI (PLMN, 36-bit NR Cell Identity)
    Nr { plmn: [u8; 3], tac: [u8; 3], cell_plmn: [u8; 3], nci: u64 },
    /// `userLocationInformationN3IWF`: the UE's outer (NWu) IP address and UDP source port as the N3IWF saw them
    N3iwf { ip: Vec<u8>, port: u16 },
}

impl UeLocation {
    /// Parse a decoded `UserLocationInformation` CHOICE value; `None` for an E-UTRA or unmodelled location.
    pub fn of_uli(uli: &crate::ngap::aper::V) -> Option<UeLocation> {
        use crate::ngap::aper::V;
        match uli {
            V::Choice("userLocationInformationNR", inner) => {
                let cgi = inner.get("nR-CGI")?;
                let tai = inner.get("tAI")?;
                let p3 = |v: &V| -> Option<[u8; 3]> { v.bytes()?.try_into().ok() };
                let nci_bytes = cgi.get("nRCellIdentity")?.bytes()?;
                let mut n: u64 = 0;
                for b in nci_bytes.iter().take(5) {
                    n = (n << 8) | u64::from(*b);
                }
                let nci = n >> (5 * 8 - 36); // BIT STRING (SIZE (36)), most significant bits first
                Some(UeLocation::Nr { plmn: p3(tai.get("pLMNIdentity")?)?, tac: p3(tai.get("tAC")?)?, cell_plmn: p3(cgi.get("pLMNIdentity")?)?, nci })
            }
            V::Choice("userLocationInformationN3IWF", inner) => {
                let ip = inner.get("iPAddress")?.bytes()?.to_vec();
                let pb = inner.get("portNumber")?.bytes()?;
                Some(UeLocation::N3iwf { ip, port: u16::from_be_bytes([*pb.first()?, *pb.get(1)?]) })
            }
            _ => None,
        }
    }
}

/// (MCC, MNC) digit strings of a PLMN identity in TS 24.008 10.5.1.13 BCD (MNC digit 3 = F for a 2-digit MNC).
pub fn plmn_digits(p: [u8; 3]) -> (String, String) {
    let d = |n: u8| char::from(b'0' + (n & 0x0f));
    let mcc: String = [p[0] & 0x0f, p[0] >> 4, p[1] & 0x0f].iter().map(|&x| d(x)).collect();
    let mut mnc: String = [p[2] & 0x0f, p[2] >> 4].iter().map(|&x| d(x)).collect();
    if p[1] >> 4 != 0x0f {
        mnc.push(d(p[1] >> 4));
    }
    (mcc, mnc)
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Amf {
    pub core: Core,
    plmn: [u8; 3],
    rand: u8,
    ics_sent: HashSet<u32>,
    /// RAN UE key of the last UE-associated NAS message processed (the fabric box tags SBI calls with it).
    pub last_ran_ue: Option<u32>,
    /// NR satellite access (WP-NTN08, docs/ntn.md 16.5): RAT Information per gNB/TAC from NG Setup, RAT type of each UE from
    /// its Initial UE Message (TS 23.501 5.4.10/5.4.11), which selects the NAS timer set (TS 24.501 4.x NTN timers).
    #[cfg_attr(feature = "snap", snap(skip))]
    pub ntn: crate::ngap::ntn::NtnAmfPolicy,
    /// RAT type the AMF determined per RAN UE key (last Initial UE Message).
    #[cfg_attr(feature = "snap", snap(skip))]
    pub rat_of_ue: alloc::collections::BTreeMap<u32, crate::ngap::ntn::RatType>,
    /// Last User Location Information per RAN UE key (any UE-associated NGAP message that carries it, TS 38.413 9.3.1.16):
    /// Namf_EventExposure LOCATION_REPORT (TS 29.518 5.3).
    #[cfg_attr(feature = "snap", snap(skip))]
    pub location_of_ue: alloc::collections::BTreeMap<u32, UeLocation>,
    /// RAN-initiated UE context releases with an NGAP cause (SUPI with "imsi-", cause group 0..4, cause value), taken by the
    /// Namf_EventExposure COMMUNICATION_FAILURE_REPORT (TS 29.518 5.3, ranReleaseCode); the radio-network cause user-inactivity
    /// (a normal release, TS 38.413 9.3.1.2) is not recorded (DESIGN).
    #[cfg_attr(feature = "snap", snap(skip))]
    pub comm_failures: Vec<(String, u8, u16)>,
    /// gNB (its gNB-ID) the NGAP PDU being processed came from (set by the transport, `set_source_gnb`).
    #[cfg_attr(feature = "snap", snap(skip))]
    src_gnb: u32,
}

impl Amf {
    pub fn new(subscriber: Subscriber, identity: &InitialRegistrationIdentity, sqn: u64) -> Result<Self, String> {
        let plmn = encode_plmn(identity.mcc, &identity.mnc).map_err(|e| format!("PLMN: {e:?}"))?;
        let mcc: String = identity.mcc.iter().map(|d| char::from(b'0' + d)).collect();
        let mnc: String = identity.mnc.iter().map(|d| char::from(b'0' + d)).collect();
        let placeholder: SocketAddr = "[fd00::2]:2152".parse().unwrap();
        let mut core = Core::new(&mcc, &mnc, plmn, placeholder);
        core.external_upf = true;
        core.provision(subscriber, sqn);
        Ok(Self { core, plmn, rand: 0, ics_sent: HashSet::new(), last_ran_ue: None, ntn: Default::default(), rat_of_ue: Default::default(), location_of_ue: Default::default(), comm_failures: Vec::new(), src_gnb: 0 })
    }

    pub fn reprovision_keys(&mut self, sub: &Subscriber) {
        self.core.reprovision_keys(sub);
    }

    pub fn ng_setup_response(&self) -> NgSetupResponse {
        NgSetupResponse {
            amf_name: "sw-amf".into(),
            served_guamis: vec![Guami { plmn: self.plmn, amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 }],
            relative_amf_capacity: 255,
            plmn_support: vec![BroadcastPlmn { plmn: self.plmn, slices: vec![Snssai { sst: 1, sd: None }] }],
        }
    }

    /// Process one UE-associated NGAP PDU from the gNB.
    /// The gNB (gNB-ID) of the NGAP PDUs that follow (the N2 transport knows the association).
    pub fn set_source_gnb(&mut self, gnb_id: u32) {
        self.src_gnb = gnb_id;
    }

    /// NG Setup Request of gNB `gnb_id`: record the RAT Information of its supported TAs (TS 38.413 9.3.1.125) and return
    /// a log line (with TA separation violations of TS 23.501 5.4.10, if any).
    pub fn on_ng_setup(&mut self, gnb_id: u32, pdu: &[u8]) -> Result<String, String> {
        use crate::ngap::pdu::{decode, Decoded};
        let Ok(Decoded::Msg(p, _)) = decode(pdu) else { return Err("NG Setup: generic NGAP decode failed".into()) };
        let list = p.get(crate::ngap::ids::ID_SUPPORTED_TA_LIST).ok_or("NG Setup: no Supported TA List")?;
        let v = self.ntn.observe_supported_ta_list(gnb_id, list).map_err(|e| format!("NG Setup TA list: {e:?}"))?;
        let tas: Vec<String> = list
            .items()
            .iter()
            .map(|it| {
                let tac = it.get("tAC").and_then(|t| t.bytes()).map_or(0, |b| b.iter().fold(0u32, |a, x| a << 8 | u32::from(*x)));
                let rat = crate::ngap::ntn::rat_information_of_item(it).ok().flatten();
                format!("TAC {tac} {}", rat.map_or("terrestrial".to_string(), |r| format!("RAT-Information {r:?}")))
            })
            .collect();
        Ok(format!("NG Setup from gNB {gnb_id}: {}{}", tas.join(", "), if v.is_empty() { String::new() } else { format!("; TA separation violations {v:?}") }))
    }

    /// The last known location of every registered UE: (SUPI with "imsi-", location) of its NAS connection.
    pub fn ue_locations(&self) -> Vec<(String, UeLocation)> {
        self.location_of_ue
            .iter()
            .filter(|(r, _)| self.core.mm.is_registered(**r))
            .filter_map(|(r, l)| self.core.mm.supi(*r).map(|s| (if s.starts_with("imsi-") { s.to_string() } else { format!("imsi-{s}") }, l.clone())))
            .collect()
    }

    pub fn on_gnb_ngap(&mut self, pdu: &[u8]) -> Result<AmfOutput, String> {
        let mut out = AmfOutput::default();
        // TS 38.413 8.6.1: an Initial UE Message opens a new UE-associated logical connection; the one the AMF still holds for
        // this RAN UE NGAP ID (the gNB lost the UE: cell off, radio link failure) is replaced, so the registration that
        // follows ends with a new Initial Context Setup (docs/sim-control.md 7.2)
        if let Ok(NgapUeMessage::InitialUe { ran_ue_ngap_id, .. }) = decode_ngap_ue_message(pdu) {
            self.ics_sent.remove(&ran_ue_ngap_id);
            self.core.registration_complete.remove(&ran_ue_ngap_id);
            self.core.service_accepted.remove(&ran_ue_ngap_id);
        }
        // the latest User Location Information of the UE (Initial UE Message, Uplink NAS Transport, ...), TS 38.413 9.3.1.16
        if let Ok(crate::ngap::pdu::Decoded::Msg(m, _)) = crate::ngap::pdu::decode(pdu) {
            if let (Some(ran), Some(uli)) = (m.ran_ue_id(), m.get(crate::ngap::ids::ID_USER_LOCATION_INFORMATION)) {
                if let Some(l) = UeLocation::of_uli(uli) {
                    self.location_of_ue.insert(ran, l);
                }
            }
        }
        if crate::ngap::pdu::peek(pdu).is_some_and(|(_, p)| p == 15) {
            // Initial UE Message: the RAT type from the TAC / NR NTN TAI Information, before the first NAS timer starts
            if let Ok(crate::ngap::pdu::Decoded::Msg(m, _)) = crate::ngap::pdu::decode(pdu) {
                let ran = m.ran_ue_id();
                if let (Some(ran), Some(uli)) = (ran, m.get(crate::ngap::ids::ID_USER_LOCATION_INFORMATION)) {
                    // an N3IWF location: the N1 connection is over untrusted non-3GPP access (BEARER 0x02, K_N3IWF; docs/n3iwf.md P3)
                    if let crate::ngap::aper::V::Choice("userLocationInformationN3IWF", _) = uli {
                        self.core.mm.set_non_3gpp(ran);
                    } else {
                        self.core.mm.clear_non_3gpp(ran);
                    }
                    if let Ok(acc) = self.ntn.access_of_initial_ue(self.src_gnb, uli) {
                        self.core.mm.set_access(ran, acc.access_info);
                        self.ntn.record_registration(amf_ue_id(ran), self.src_gnb, &acc);
                        self.rat_of_ue.insert(ran, acc.rat);
                    }
                }
            }
        }
        match classify(pdu) {
            Some((0, 42)) => {
                // UE Context Release Request (TS 38.413 V19.4.0 8.3.2; TS 23.502 4.2.6 steps 1b-2): the AMF answers with a UE
                // Context Release Command carrying the gNB's cause
                use crate::ngap::msg::{cause_radio, radio, ue_context_release_command};
                let Ok(crate::ngap::pdu::Decoded::Msg(m, _)) = crate::ngap::pdu::decode(pdu) else { return Err("UE Context Release Request undecodable".into()) };
                let (Some(a), Some(r)) = (m.amf_ue_id(), m.ran_ue_id()) else { return Err("UE Context Release Request without the UE NGAP IDs".into()) };
                let cause = m.get(crate::ngap::ids::ID_CAUSE).cloned().unwrap_or_else(|| cause_radio(radio::UNSPECIFIED));
                // NgApCause (TS 29.571 5.4.4.12): group = index of the Cause CHOICE (0 radioNetwork .. 4 misc), value = enumeration
                if let crate::ngap::aper::V::Choice(g, inner) = &cause {
                    let group = ["radioNetwork", "transport", "nas", "protocol", "misc"].iter().position(|x| x == g);
                    if let (Some(group), Some(value)) = (group, inner.en()) {
                        let normal = group == 0 && value == radio::USER_INACTIVITY;
                        if let (false, Some(supi)) = (normal, self.core.mm.supi(r)) {
                            let supi = if supi.starts_with("imsi-") { supi.to_string() } else { format!("imsi-{supi}") };
                            self.comm_failures.push((supi, group as u8, value));
                            if self.comm_failures.len() > 64 {
                                self.comm_failures.remove(0); // nobody takes them (no SBA core): keep the latest only
                            }
                        }
                    }
                }
                out.to_gnb.push(crate::ngap::pdu::encode(&ue_context_release_command(a, Some(r), cause)).map_err(|e| format!("release command: {e:?}"))?);
                out.release_requested.push(r);
            }
            Some((1, 41)) => {
                // UE Context Release Complete (8.3.3; 23.502 4.2.6 step 4): the N2 UE association is gone, the UE is CM-IDLE;
                // a registered UE's 5GMM context is kept for its next initial NAS message (5GMM-IDLE). The caller deactivates
                // the user plane of the listed PDU sessions (step 5, UpdateSMContext upCnxState DEACTIVATED)
                let Ok(crate::ngap::pdu::Decoded::Msg(m, _)) = crate::ngap::pdu::decode(pdu) else { return Err("UE Context Release Complete undecodable".into()) };
                let Some(r) = m.ran_ue_id() else { return Err("UE Context Release Complete without RAN UE NGAP ID".into()) };
                let sessions: Vec<u8> = match m.get(crate::ngap::ids::ID_PDU_SESSION_RESOURCE_LIST_CXT_REL_CPL) {
                    Some(crate::ngap::aper::V::List(l)) => l.iter().filter_map(|i| i.get("pDUSessionID").and_then(crate::ngap::aper::V::int)).map(|p| p as u8).collect(),
                    _ => Vec::new(),
                };
                let supi = self.core.mm.supi(r).map(str::to_string).unwrap_or_default();
                self.core.mm.connection_released(r);
                self.ics_sent.remove(&r);
                self.core.registration_complete.remove(&r);
                self.core.service_accepted.remove(&r);
                out.an_released.push((r, supi, sessions));
            }
            Some((1, 14)) => {} // Initial Context Setup Response
            // Initial Context Setup Failure (TS 38.413 V19.4.0 8.3.1.3): the RAN could not establish the UE context
            Some((2, 14)) => {
                if let Ok(crate::ngap::pdu::Decoded::Msg(m, _)) = crate::ngap::pdu::decode(pdu) {
                    out.ics_failed.push(m.ran_ue_id().unwrap_or(0));
                }
            }
            Some((1, 28)) => {} // PDU Session Resource Release Response (TS 38.413 8.2.2): N2 leg of the release done
            Some((0, 27)) => {
                let m = decode_pdu_session_resource_modify_indication(pdu).map_err(|e| format!("Modify Indication: {e:?}"))?;
                out.dl_update.push((m.ran_ue_ngap_id, m.pdu_session_id, m.dl_tunnel, m.qfi));
            }
            Some((1, 29)) => {
                match decode_pdu_session_resource_setup_response(pdu) {
                    Ok(r) => out.setup_done.push((r.ran_ue_ngap_id, r.pdu_session_id, r.dl_tunnel)),
                    Err(e) => {
                        let f = crate::ngap_pdu_session::decode_pdu_session_resource_setup_failed(pdu).map_err(|_| format!("PDU setup response: {e:?}"))?;
                        out.setup_failed.push((f.ran_ue_ngap_id, f.pdu_session_id, f.cause));
                    }
                }
            }
            _ => {
                let (ran, nas) = match decode_ngap_ue_message(pdu).map_err(|e| format!("NGAP: {e:?}"))? {
                    NgapUeMessage::InitialUe { ran_ue_ngap_id, nas_pdu } => (ran_ue_ngap_id, nas_pdu),
                    NgapUeMessage::UplinkNas { ran_ue_ngap_id, nas_pdu, .. } => (ran_ue_ngap_id, nas_pdu),
                    other => return Err(format!("AMF got {other:?}")),
                };
                self.rand = self.rand.wrapping_add(1);
                self.last_ran_ue = Some(ran);
                // Simulator RAND: deterministic and distinct per challenge.
                let o = self.core.uplink_full(ran, &nas, [self.rand; 16]).map_err(|e| format!("core: {e:?}"))?;
                out.nas_release.extend(o.events.iter().filter_map(|e| if let crate::nas_proc::amf_mm::AmfEvent::ReleaseConnection { conn } = e { Some(*conn) } else { None }));
                for (conn, d) in &o.down {
                    out.to_gnb.push(encode_downlink_nas_transport(amf_ue_id(*conn), *conn, d).map_err(|e| format!("DL NAS: {e:?}"))?);
                }
                // UE-requested PDU session release (TS 23.502 4.3.4.2 step 3): the 5GSM Release Command goes to the UE as
                // NAS-PDU of an NGAP PDU Session Resource Release Command (TS 38.413 8.2.2), so the gNB frees the DRB and N3
                for (conn, psi, d) in &o.release_cmds {
                    let cmd = crate::ngap::msg::pdu_session_resource_release_command(amf_ue_id(*conn), *conn, Some(d), &[(*psi, crate::ngap::msg::cause_nas(0))]);
                    out.to_gnb.push(crate::ngap::pdu::encode(&cmd).map_err(|e| format!("release command: {e:?}"))?);
                    out.released.push((*conn, *psi));
                }
                if (self.core.registration_complete.contains(&ran) || self.core.service_accepted.contains(&ran)) && self.ics_sent.insert(ran) {
                    out.to_gnb.push(self.initial_context_setup(ran)?);
                }
            }
        }
        out.smf.append(&mut self.core.smf_requests);
        Ok(out)
    }

    /// Initial Context Setup Request (TS 38.413 V19.4.0 8.3.1) for `ran`: K_gNB of the NAS COUNT of its last initial NAS
    /// message, no NAS-PDU (the Registration / Service Accept went before in a DL NAS Transport).
    fn initial_context_setup(&self, ran: u32) -> Result<Vec<u8>, String> {
        let ics = InitialContextSetupRequest {
            amf_ue_ngap_id: amf_ue_id(ran),
            ran_ue_ngap_id: ran,
            guami: Guami { plmn: self.plmn, amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 },
            // Allowed NSSAI of the UE (TS 38.413 9.2.2.1); the NSSF's decision in a service-based core.
            allowed_nssai: self.core.mm.allowed_nssai(ran).iter().map(|s| Snssai { sst: s.sst, sd: s.sd }).collect(),
            // the UE 5G security capabilities of its Registration Request (TS 33.501 V19.7.0 6.7.3.0: "the AMF shall send the UE
            // 5G security capabilities to the gNB"); NEA2 / NIA2 when none is stored
            security_capabilities: self.core.mm.ue_security_capability(ran).map_or(UeSecurityCapabilities { nr_encryption: 0x4000, nr_integrity: 0x4000, eutra_encryption: 0, eutra_integrity: 0 }, UeSecurityCapabilities::from_nas),
            security_key: self.core.k_gnb(ran).ok_or("no K_gNB in core")?,
            nas_pdu: None,
        };
        // Core Network Assistance Information for RRC INACTIVE (TS 38.413 V19.4.0 8.3.1.2, 9.3.1.15; TS 23.501 5.3.3.2.5): UE
        // Identity Index Value = 5G-S-TMSI mod 1024 (TS 38.304 7.1: only the 10 LSBs of the 5G-TMSI matter), the T3512 code of
        // the Registration Accept as Periodic Registration Update Timer, the registration area (the AMF's one TAI) as TAI List
        let cfg = self.core.mm.cfg();
        let cn = self.core.mm.guti(ran).and_then(|g| {
            let tac = cfg.tac.to_be_bytes();
            // UE Specific DRX = the negotiated DRX (TS 38.413 V19.4.0 9.3.1.15; NAS DRX value 1..4 -> PagingDRX v32..v256)
            let drx = self.core.mm.ue_drx(ran).map(|d| u16::from(d - 1));
            crate::ngap::msg::cn_assist_inactive_drx((g.tmsi % 1024) as u16, drx, cfg.t3512_code, &[(self.plmn, [tac[1], tac[2], tac[3]])]).ok()
        });
        crate::ngap_context::encode_initial_context_setup_request_cn(&ics, cn.as_deref()).map_err(|e| format!("ICS: {e:?}"))
    }

    /// The UPF has an uplink tunnel for `req`: build the PDU Session Resource
    /// Setup Request (with the 5GSM accept as NAS-PDU) for the gNB.
    /// `ul_tunnels[0]` is the primary UPF N3 endpoint, the rest are alternates
    /// for the same TEID.
    fn emit_down(&mut self, o: crate::core5g::CoreOut, out: &mut AmfOutput) -> Result<(), String> {
        for (conn, d) in &o.down {
            out.timer_down.push((*conn, encode_downlink_nas_transport(amf_ue_id(*conn), *conn, d).map_err(|e| format!("DL NAS: {e:?}"))?));
        }
        // T3592 retransmission of a Release Command: the N2 resources are already released, so DL NAS alone
        for (conn, _, d) in &o.release_cmds {
            out.timer_down.push((*conn, encode_downlink_nas_transport(amf_ue_id(*conn), *conn, d).map_err(|e| format!("DL NAS: {e:?}"))?));
        }
        out.smf.append(&mut self.core.smf_requests);
        Ok(())
    }

    /// Run the NAS retransmission timers (T3550, T3560, ...) up to virtual time `now_ms` and encode what they emit.
    /// The caller delivers `to_gnb` on the association of the UE (`Core` keys UEs by RAN UE NGAP ID).
    pub fn poll(&mut self, now_ms: u64) -> Result<AmfOutput, String> {
        let mut out = AmfOutput::default();
        let o = self.core.poll(now_ms).map_err(|e| format!("core poll: {e:?}"))?;
        self.emit_down(o, &mut out)?;
        Ok(out)
    }

    /// Continue the registration of `ran_ue` after the AUSF answered an SBI request (fabric core).
    pub fn auth_resume(&mut self, ran_ue: u32, res: crate::nas_proc::amf_mm::AuthResume) -> Result<AmfOutput, String> {
        let mut out = AmfOutput::default();
        let o = self.core.auth_resume(ran_ue, res).map_err(|e| format!("core: {e:?}"))?;
        self.emit_down(o, &mut out)?;
        Ok(out)
    }

    pub fn set_time(&mut self, now_ms: u64) {
        self.core.set_time(now_ms);
    }

    /// Replace the in-process home network by an SBI backend (see `Core::set_auth_backend`).
    pub fn set_auth_backend(&mut self, b: Box<dyn crate::nas_proc::auth::AuthBackend + Send>) {
        self.core.set_auth_backend(b);
    }

    /// Service-based core: NSSF slice selection and a separate SMF (see `Core::set_sbi`).
    pub fn set_sbi(&mut self, on: bool) {
        self.core.set_sbi(on);
    }

    pub fn take_sbi_calls(&mut self) -> Vec<crate::nas_proc::amf_mm::SbiCall> {
        self.core.take_sbi_calls()
    }

    /// Network-initiated de-registration of `ran_ue` (TS 24.501 V19.8.0 5.5.2.3): the DEREGISTRATION REQUEST is in `timer_down`.
    /// UE Configuration Update of `ran_ue` after a network slicing subscription change (TS 23.502 V19.9.0 4.2.4.2, TS 24.501
    /// V19.8.0 5.4.4.2) as NGAP downlinks.
    pub fn slicing_change_update(&mut self, ran_ue: u32) -> Result<AmfOutput, String> {
        let mut out = AmfOutput::default();
        let o = self.core.slicing_change_update(ran_ue).map_err(|e| format!("core: {e:?}"))?;
        self.emit_down(o, &mut out)?;
        Ok(out)
    }

    pub fn network_deregister(&mut self, ran_ue: u32, reregistration: bool, cause: Option<u8>) -> Result<AmfOutput, String> {
        let mut out = AmfOutput::default();
        let o = self.core.network_deregister(ran_ue, reregistration, cause).map_err(|e| format!("core: {e:?}"))?;
        self.emit_down(o, &mut out)?;
        Ok(out)
    }

    /// Continue `ran_ue`'s registration with the NSSF answer; the Registration Accept / Reject is in `timer_down`.
    pub fn slices_resume(&mut self, ran_ue: u32, res: Result<crate::nas_proc::amf_mm::SliceResult, u8>) -> Result<AmfOutput, String> {
        let mut out = AmfOutput::default();
        let o = self.core.slices_resume(ran_ue, res).map_err(|e| format!("core: {e:?}"))?;
        self.emit_down(o, &mut out)?;
        Ok(out)
    }

    /// Continue `ran_ue`'s mobility/periodic registration parked on `SbiCall::Reactivate`; the accept is in `timer_down`.
    pub fn reactivation_resume(&mut self, ran_ue: u32, r: crate::nas_proc::amf_mm::Reactivation) -> Result<AmfOutput, String> {
        let mut out = AmfOutput::default();
        let o = self.core.reactivation_resume(ran_ue, r).map_err(|e| format!("core: {e:?}"))?;
        self.emit_down(o, &mut out)?;
        // a parked SERVICE ACCEPT went out (TS 23.502 V19.9.0 4.2.3.2 step 12): no uplink NAS message follows it, so the Initial
        // Context Setup goes now, behind the accept (both in `timer_down`, delivered in order on the UE's association)
        if self.core.service_accepted.contains(&ran_ue) && self.ics_sent.insert(ran_ue) {
            let ics = self.initial_context_setup(ran_ue)?;
            out.timer_down.push((ran_ue, ics));
        }
        Ok(out)
    }

    /// AMF-initiated release of `ran_ue`'s N2 UE association (TS 23.502 V19.9.0 4.2.6 step 2, TS 38.413 V19.4.0 8.3.3): the UE
    /// Context Release Command (UE NGAP ID pair, cause nas normal-release) for the gNB; its Complete moves the UE to CM-IDLE
    /// like a gNB-requested release (`an_released`).
    pub fn release_command(&self, ran_ue: u32) -> Result<Vec<u8>, String> {
        use crate::ngap::msg::{cause_nas, nas_cause, ue_context_release_command};
        crate::ngap::pdu::encode(&ue_context_release_command(amf_ue_id(ran_ue), Some(ran_ue), cause_nas(nas_cause::NORMAL_RELEASE))).map_err(|e| format!("release command: {e:?}"))
    }

    /// The Initial Context Setup Request went to the gNB for `ran_ue` on its current N2 connection (AS security follows):
    /// NGAP PDU Session Resource Setup for it may follow.
    pub fn ics_sent(&self, ran_ue: u32) -> bool {
        self.ics_sent.contains(&ran_ue)
    }

    /// The SMF's 5GSM message for PDU session `psi` as the protected NAS PDU (DL NAS TRANSPORT) the AMF sends to the UE,
    /// either inside N2 (PDU Session Resource Setup Request NAS-PDU, TS 23.502 4.3.2.2.1 step 12) or alone.
    pub fn sm_downlink(&mut self, ran_ue: u32, psi: u8, n1: &[u8]) -> Result<Vec<u8>, String> {
        self.core.mm.sm_downlink(ran_ue, psi, n1).ok_or_else(|| format!("no NAS security context for RAN UE {ran_ue}"))
    }

    /// NGAP DownlinkNASTransport carrying `nas` for `ran_ue`.
    pub fn downlink_nas(&self, ran_ue: u32, nas: &[u8]) -> Result<Vec<u8>, String> {
        encode_downlink_nas_transport(amf_ue_id(ran_ue), ran_ue, nas).map_err(|e| format!("DL NAS: {e:?}"))
    }

    /// PDU Session Resource Setup Request (TS 38.413 9.2.1.1) for a session an SBA SMF set up: N2 SM information
    /// re-encoded by the single-flow NGAP encoder (UL tunnel, PDU session type, first QoS flow), NAS-PDU = `nas`.
    #[allow(clippy::too_many_arguments)]
    pub fn sbi_session_setup(&self, ran_ue: u32, psi: u8, snssai: Snssai, ul_tunnels: &[GtpTunnel], ipv6: bool, qfi: u8, five_qi: u8, nas: Vec<u8>, ambr: Option<(u64, u64)>, security: Option<(u8, u8)>) -> Result<Vec<u8>, String> {
        self.sbi_session_setup_opt(ran_ue, psi, snssai, ul_tunnels, ipv6, qfi, five_qi, Some(nas), ambr, security)
    }

    /// As [`Amf::sbi_session_setup`] with an optional NAS-PDU: `None` for the user-plane activation of an existing PDU
    /// session (service request or mobility registration with Uplink data status, TS 23.502 4.2.3.2 step 12 / 4.2.2.2.2).
    /// `ambr`: the PDU Session Aggregate Maximum Bit Rate (DL, UL) of the SMF's N2 SM information, carried into the
    /// re-encoded transfer (TS 38.413 9.3.4.1: mandatory when a non-GBR QoS flow is set up).
    #[allow(clippy::too_many_arguments)]
    pub fn sbi_session_setup_opt(&self, ran_ue: u32, psi: u8, snssai: Snssai, ul_tunnels: &[GtpTunnel], ipv6: bool, qfi: u8, five_qi: u8, nas: Option<Vec<u8>>, ambr: Option<(u64, u64)>, security: Option<(u8, u8)>) -> Result<Vec<u8>, String> {
        let (primary, rest) = ul_tunnels.split_first().ok_or("no UPF tunnel")?;
        let m = PduSessionResourceSetupRequest {
            amf_ue_ngap_id: amf_ue_id(ran_ue),
            ran_ue_ngap_id: ran_ue,
            pdu_session_id: psi,
            snssai,
            ul_tunnel: *primary,
            additional_ul_tunnels: rest.to_vec(),
            session_type: if ipv6 { SessionType::Ipv6 } else { SessionType::Ipv4 },
            nas_pdu: nas,
            qfi,
            five_qi,
            // the SMF's UP security policy, passed through to the gNB (TS 33.501 V19.7.0 6.6.1)
            security,
        };
        crate::ngap_pdu_session::encode_pdu_session_resource_setup_request_ambr(&m, ambr).map_err(|e| format!("PDU setup request: {e:?}"))
    }

    pub fn session_ready(&self, req: &SmfRequest, ul_tunnels: &[GtpTunnel]) -> Result<Vec<u8>, String> {
        let (primary, rest) = ul_tunnels.split_first().ok_or("no UPF tunnel")?;
        let m = PduSessionResourceSetupRequest {
            amf_ue_ngap_id: amf_ue_id(req.ue_id),
            ran_ue_ngap_id: req.ue_id,
            pdu_session_id: req.pdu_session_id,
            snssai: Snssai { sst: 1, sd: None },
            ul_tunnel: *primary,
            additional_ul_tunnels: rest.to_vec(),
            session_type: if req.ue_address.is_ipv6() { SessionType::Ipv6 } else { SessionType::Ipv4 },
            nas_pdu: Some(req.nas_accept.clone()),
            qfi: req.qfi,
            five_qi: 9,
            security: None,
        };
        encode_pdu_session_resource_setup_request(&m).map_err(|e| format!("PDU setup request: {e:?}"))
    }

    /// The SMF updated the UPF for a modified downlink tunnel: confirm to the gNB.
    pub fn modify_confirm(&self, ran_ue: u32, pdu_session_id: u8, qfi: u8, ul_tunnel: GtpTunnel) -> Result<Vec<u8>, String> {
        encode_pdu_session_resource_modify_confirm(&PduSessionResourceModifyConfirm {
            amf_ue_ngap_id: amf_ue_id(ran_ue),
            ran_ue_ngap_id: ran_ue,
            pdu_session_id,
            qfi,
            ul_tunnel,
        })
        .map_err(|e| format!("Modify Confirm: {e:?}"))
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
