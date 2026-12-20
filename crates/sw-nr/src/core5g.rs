//! Minimal 5G core control plane (AMF + AUSF/UDM + SMF) driving the existing UPF.
//!
//! Since WP-14 the NAS behaviour is the AMF 5GMM machine ([`crate::nas_proc::amf_mm::AmfMm`]) and the 5GSM entity
//! of the SMF ([`crate::nas_proc::sm::SmfSm`]); the AMF is a consumer of AUSF/UDM through the
//! [`AuthBackend`](crate::nas_proc::auth::AuthBackend) trait (here the in-process [`InProcessHome`]; the fabric
//! uses the HTTP/2 AUSF client behind the same trait). This type keeps the single-UE-at-a-time call API the simulator,
//! the N2 tests and the fabric boxes use: [`Core::uplink`] for one NAS PDU in / one NAS PDU out and
//! [`Core::uplink_full`] for everything the AMF emits.
//!
//! Sequence (TS 23.502 4.2.2.2.2 registration, 4.3.2.2.1 PDU session): Registration Request -> 5G-AKA ->
//! Security Mode Command -> Security Mode Complete (carrying the full Registration Request) -> Registration Accept
//! -> Registration Complete -> UL NAS Transport (PDU Session Establishment Request) -> SMF allocates the UE address
//! and TEIDs and installs the UPF session -> DL NAS Transport (PDU Session Establishment Accept).
//!
//! Scope: one AMF instance, IMSI SUPI with null-scheme or ECIES SUCI (home network keys in
//! `Core::home().hn_keys`), PDU sessions IPv4 or IPv6.

use crate::maps::{HashMap, HashSet};
use core::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::aka::Subscriber;
use crate::nas_proc::amf_mm::{AmfCfg, AmfEvent, AmfMm, DownKind};
use crate::nas_proc::amf_mm::AuthResume;
use crate::nas_proc::auth::{AuthBackend, InProcessHome};
use crate::nas_proc::sm::{scause, SessionGrant, SessionReq, SmfBackend};
use crate::nas_session::PduSessionType;
use crate::upf::{Upf, UpfSession};
pub use crate::ue_nas::{CoreError, UeNas, UeState};

const DEFAULT_QFI: u8 = 9;

/// The gNB-side N3 tunnel that NGAP PDU Session Resource Setup would carry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N3Tunnel {
    pub ue_address: IpAddr,
    pub uplink_teid: u32,
    pub downlink_teid: u32,
    pub qfi: u8,
}

/// A PDU session the SMF wants a UPF to serve (N4 Session Establishment) when
/// the UPF is external to [`Core`] (`Core::external_upf`). `nas_accept` is the
/// protected 5GSM accept the AMF forwards in PDU Session Resource Setup.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SmfRequest {
    pub ue_id: u32,
    pub pdu_session_id: u8,
    pub ue_address: IpAddr,
    pub ipv6_prefix_64: bool,
    pub qfi: u8,
    pub nas_accept: Vec<u8>,
}

/// Everything one uplink PDU (or timer run) made the AMF emit.
#[derive(Debug, Default)]
pub struct CoreOut {
    /// Downlink NAS PDUs (RAN UE connection key = the `ue_id` passed in), in order.
    pub down: Vec<(u32, Vec<u8>)>,
    pub events: Vec<AmfEvent>,
    /// External-UPF (AMF) mode: 5GSM PDU Session Release Commands (connection, PSI, protected NAS PDU), not in `down`: the
    /// AMF sends them inside NGAP PDU Session Resource Release Command (TS 23.502 4.3.4.2 step 3, TS 38.413 8.2.2).
    pub release_cmds: Vec<(u32, u8, Vec<u8>)>,
}

/// AMF + AUSF/UDM + SMF for a set of provisioned subscribers.
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Core {
    /// The UPF is outside this struct (a fabric box or an in-process plane):
    /// sessions are queued in `smf_requests` instead of installed in `upf`.
    pub external_upf: bool,
    pub smf_requests: Vec<SmfRequest>,
    mcc: String,
    mnc: String,
    #[allow(dead_code)]
    plmn: [u8; 3],
    /// The 5GMM machine of the AMF with the SMF's 5GSM entity.
    pub mm: AmfMm,
    home: InProcessHome,
    /// Replaces `home` when set (the fabric core: HTTP/2 to AUSF/UDM/UDR, answers arrive through [`Core::auth_resume`]).
    #[cfg_attr(feature = "snap", snap(skip))]
    auth: Option<Box<dyn AuthBackend + Send>>,
    next_ip: u32,
    ipv6_prefix: [u8; 8],
    ipv6_iid: [u8; 8],
    next_teid: u32,
    gnb_n3: SocketAddr,
    pub upf: Upf,
    pub tunnels: HashMap<u32, N3Tunnel>,
    /// UEs whose Registration Complete has arrived (registration finished).
    pub registration_complete: HashSet<u32>,
    /// UEs whose Service Request was accepted since the last time the caller cleared the entry.
    pub service_accepted: HashSet<u32>,
    /// Virtual time (ms) for the NAS timers; the caller advances it with [`Core::set_time`] / [`Core::poll`].
    pub now_ms: u64,
}

impl Core {
    /// K_gNB for a UE that has a NAS security context (TS 33.501 A.9), derived with the uplink NAS COUNT of the
    /// NAS message that triggered AS security (0 for the Security Mode Complete of a new context).
    pub fn k_gnb(&self, ue_id: u32) -> Option<[u8; 32]> {
        self.mm.k_gnb(ue_id)
    }

    /// K_AMF of the UE's NAS security context (for NH derivation at handover).
    pub fn k_amf(&self, ue_id: u32) -> Option<[u8; 32]> {
        self.mm.k_amf(ue_id)
    }

    /// SUPI of a registered UE.
    pub fn registered_supi(&self, ue_id: u32) -> Option<&str> {
        if self.mm.is_registered(ue_id) {
            self.mm.supi(ue_id)
        } else {
            None
        }
    }

    /// The in-process AUSF/UDM (home network SUCI keys, counters).
    pub fn home(&mut self) -> &mut InProcessHome {
        &mut self.home
    }
}

/// SMF decisions and UPF/N4 side effects for one call of the AMF machine (disjoint borrows of [`Core`]).
struct CoreSmf<'a> {
    external_upf: bool,
    smf_requests: &'a mut Vec<SmfRequest>,
    next_ip: &'a mut u32,
    ipv6_prefix: [u8; 8],
    ipv6_iid: [u8; 8],
    next_teid: &'a mut u32,
    gnb_n3: SocketAddr,
    upf: &'a mut Upf,
    tunnels: &'a mut HashMap<u32, N3Tunnel>,
    error: Option<CoreError>,
}

impl SmfBackend for CoreSmf<'_> {
    fn establish(&mut self, req: &SessionReq) -> Result<SessionGrant, u8> {
        let ue_id = req.ue;
        let (ue_address, session_type, nas_address, prefix_64) = if req.session_type == PduSessionType::Ipv6 {
            // One /64 per IPv6 PDU session (TS 23.501 5.8.2.2.1); the UE is told only the interface identifier,
            // the prefix arrives by RA.
            let mut o = [0u8; 16];
            o[..8].copy_from_slice(&self.ipv6_prefix);
            // a /64 per PDU session: PSI n gets prefix + (n - 1) in the last prefix octet (PSI 1 = the configured prefix)
            o[7] = o[7].wrapping_add(req.pdu_session_id.wrapping_sub(1));
            o[8..].copy_from_slice(&self.ipv6_iid);
            (IpAddr::V6(o.into()), PduSessionType::Ipv6, self.ipv6_iid.to_vec(), true)
        } else {
            let ip = Ipv4Addr::from(*self.next_ip);
            if ip.octets()[3] == 255 {
                self.error = Some(CoreError::PoolExhausted);
                return Err(scause::INSUFFICIENT_RESOURCES);
            }
            *self.next_ip += 1;
            (IpAddr::V4(ip), PduSessionType::Ipv4, ip.octets().to_vec(), false)
        };
        if self.external_upf {
            self.smf_requests.push(SmfRequest { ue_id, pdu_session_id: req.pdu_session_id, ue_address, ipv6_prefix_64: prefix_64, qfi: DEFAULT_QFI, nas_accept: Vec::new() });
        } else {
            let (ul, dl) = (*self.next_teid, *self.next_teid + 1);
            *self.next_teid += 2;
            if let Err(e) = self.upf.install_session(UpfSession {
                session_id: u64::from(ue_id),
                ue_address,
                uplink_teid: ul,
                downlink_teid: dl,
                gnb_n3_peer: self.gnb_n3,
                qfi: DEFAULT_QFI,
                ipv6_prefix_64: prefix_64,
            }) {
                self.error = Some(CoreError::Upf(format!("{e:?}")));
                return Err(scause::INSUFFICIENT_RESOURCES);
            }
            self.tunnels.insert(ue_id, N3Tunnel { ue_address, uplink_teid: ul, downlink_teid: dl, qfi: DEFAULT_QFI });
        }
        Ok(SessionGrant { session_type, address: nas_address, qfi: DEFAULT_QFI, ambr_dl_kbps: 1_000_000, ambr_ul_kbps: 1_000_000, dnn: req.dnn.clone() })
    }

    fn release(&mut self, ue: u32, _pdu_session_id: u8) {
        if let Some(t) = self.tunnels.remove(&ue) {
            self.upf.remove_session(t.uplink_teid);
        }
    }
}

impl Core {
    pub fn new(mcc: &str, mnc: &str, plmn: [u8; 3], gnb_n3: SocketAddr) -> Self {
        let snn = crate::kdf5g::serving_network_name(mcc, mnc);
        Self {
            external_upf: false,
            smf_requests: Vec::new(),
            mcc: mcc.into(),
            mnc: mnc.into(),
            plmn,
            mm: AmfMm::new(AmfCfg::new(plmn, &snn)),
            home: InProcessHome::default(),
            auth: None,
            next_ip: u32::from(Ipv4Addr::new(10, 45, 0, 2)),
            ipv6_prefix: [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0, 0],
            ipv6_iid: [0, 0, 0, 0, 0, 0, 0, 0x17],
            next_teid: 0x100,
            gnb_n3,
            upf: Upf::default(),
            tunnels: HashMap::new(),
            registration_complete: HashSet::new(),
            service_accepted: HashSet::new(),
            now_ms: 0,
        }
    }

    fn snn(&self) -> String {
        crate::kdf5g::serving_network_name(&self.mcc, &self.mnc)
    }

    /// After a snapshot restore: give the provisioned subscriber its long-term
    /// keys back (the snapshot never contains K or OPc).
    pub fn reprovision_keys(&mut self, sub: &Subscriber) {
        self.home.reprovision_keys(sub);
    }

    pub fn provision(&mut self, sub: Subscriber, sqn: u64) {
        let snn = self.snn();
        self.home.provision(sub, sqn, &snn);
    }

    pub fn set_time(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    /// Authenticate through `b` instead of the in-process home network (provisioning then lives in the backend's
    /// AUSF/UDM/UDR services). Not snapshotted: the owner sets it again after a restore.
    pub fn set_auth_backend(&mut self, b: Box<dyn AuthBackend + Send>) {
        self.auth = Some(b);
    }

    pub fn has_auth_backend(&self) -> bool {
        self.auth.is_some()
    }

    /// Service-based core (fabric SBA): the AMF asks the NSSF for the Allowed NSSAI and forwards 5GSM to a separate
    /// SMF ([`AmfMm::set_sbi`](crate::nas_proc::amf_mm::AmfMm::set_sbi)); `smf_requests` stay empty in this mode.
    pub fn set_sbi(&mut self, on: bool) {
        self.mm.set_sbi(on);
    }

    pub fn take_sbi_calls(&mut self) -> Vec<crate::nas_proc::amf_mm::SbiCall> {
        self.mm.take_sbi_calls()
    }

    /// Network-initiated de-registration of `ue_id` (TS 24.501 V19.8.0 5.5.2.3): DEREGISTRATION REQUEST (UE terminated).
    pub fn network_deregister(&mut self, ue_id: u32, reregistration: bool, cause: Option<u8>) -> Result<CoreOut, CoreError> {
        let o = self.mm.network_deregister(self.now_ms, ue_id, reregistration, cause);
        self.collect(Some(ue_id), o, None)
    }

    /// UE Configuration Update of `ue_id` after a network slicing subscription change (TS 24.501 V19.8.0 5.4.4.2).
    pub fn slicing_change_update(&mut self, ue_id: u32) -> Result<CoreOut, CoreError> {
        let o = self.mm.slicing_change_update(self.now_ms, ue_id);
        self.collect(Some(ue_id), o, None)
    }

    /// The NSSF answered the slice selection of `ue_id`'s registration.
    pub fn slices_resume(&mut self, ue_id: u32, res: Result<crate::nas_proc::amf_mm::SliceResult, u8>) -> Result<CoreOut, CoreError> {
        let o = self.mm.slices_resume(self.now_ms, ue_id, res);
        self.collect(Some(ue_id), o, None)
    }

    /// The owner looked up the SM contexts / activated the user plane for a mobility or periodic registration update
    /// (`SbiCall::Reactivate`): continue with the Registration Accept.
    pub fn reactivation_resume(&mut self, ue_id: u32, r: crate::nas_proc::amf_mm::Reactivation) -> Result<CoreOut, CoreError> {
        let o = self.mm.reactivation_resume(self.now_ms, ue_id, r);
        self.collect(Some(ue_id), o, None)
    }

    /// The AUSF answered a request that returned `AuthError::Pending`: continue the 5GMM procedure of `ue_id`.
    pub fn auth_resume(&mut self, ue_id: u32, res: AuthResume) -> Result<CoreOut, CoreError> {
        let mut smf = CoreSmf {
            external_upf: self.external_upf,
            smf_requests: &mut self.smf_requests,
            next_ip: &mut self.next_ip,
            ipv6_prefix: self.ipv6_prefix,
            ipv6_iid: self.ipv6_iid,
            next_teid: &mut self.next_teid,
            gnb_n3: self.gnb_n3,
            upf: &mut self.upf,
            tunnels: &mut self.tunnels,
            error: None,
        };
        let auth: &mut dyn AuthBackend = match self.auth.as_mut() {
            Some(a) => &mut **a,
            None => &mut self.home,
        };
        let o = self.mm.auth_resume(self.now_ms, ue_id, res, auth);
        let _ = &mut smf;
        let err = smf.error.take();
        self.collect(Some(ue_id), o, err)
    }

    fn collect(&mut self, ue_id: Option<u32>, o: crate::nas_proc::amf_mm::AmfOut, smf_err: Option<CoreError>) -> Result<CoreOut, CoreError> {
        let mut out = CoreOut::default();
        for e in &o.events {
            match e {
                AmfEvent::RegistrationComplete { conn } => {
                    self.registration_complete.insert(*conn);
                }
                AmfEvent::ServiceAccepted { conn } => {
                    self.service_accepted.insert(*conn);
                }
                AmfEvent::Deregistered { conn } | AmfEvent::ReleaseConnection { conn } => {
                    self.registration_complete.remove(conn);
                    self.service_accepted.remove(conn);
                }
                _ => {}
            }
        }
        for d in o.down {
            // With an external UPF the accept travels in PDU Session Resource Setup once the UPF is ready.
            if let (true, DownKind::Sm { pdu_session_id, msg_type: 0xC2 }) = (self.external_upf, &d.kind) {
                if let Some(r) = self.smf_requests.iter_mut().rev().find(|r| r.ue_id == d.conn && r.nas_accept.is_empty()) {
                    r.nas_accept = d.pdu;
                    r.pdu_session_id = *pdu_session_id;
                    continue;
                }
            }
            if let (true, DownKind::Sm { pdu_session_id, msg_type: crate::nas_sm::MT_PDU_SESSION_RELEASE_COMMAND }) = (self.external_upf, &d.kind) {
                out.release_cmds.push((d.conn, *pdu_session_id, d.pdu));
                continue;
            }
            out.down.push((d.conn, d.pdu));
        }
        out.events = o.events;
        let _ = ue_id;
        match smf_err {
            Some(e) => Err(e),
            None => Ok(out),
        }
    }

    /// Process one uplink NAS PDU from UE `ue_id`; `rand` is fresh CSPRNG output used if a challenge is needed.
    /// Returns everything the AMF sent (several PDUs are possible: e.g. a Registration Reject after an
    /// Authentication Reject path, retransmissions).
    pub fn uplink_full(&mut self, ue_id: u32, pdu: &[u8], rand: [u8; 16]) -> Result<CoreOut, CoreError> {
        self.home.rand = rand;
        let mut smf = CoreSmf {
            external_upf: self.external_upf,
            smf_requests: &mut self.smf_requests,
            next_ip: &mut self.next_ip,
            ipv6_prefix: self.ipv6_prefix,
            ipv6_iid: self.ipv6_iid,
            next_teid: &mut self.next_teid,
            gnb_n3: self.gnb_n3,
            upf: &mut self.upf,
            tunnels: &mut self.tunnels,
            error: None,
        };
        let auth: &mut dyn AuthBackend = match self.auth.as_mut() {
            Some(a) => &mut **a,
            None => &mut self.home,
        };
        let o = self.mm.on_uplink(self.now_ms, ue_id, pdu, auth, &mut smf);
        let err = smf.error.take();
        self.collect(Some(ue_id), o, err)
    }

    /// Run the AMF/SMF retransmission timers up to `now_ms`.
    pub fn poll(&mut self, now_ms: u64) -> Result<CoreOut, CoreError> {
        self.now_ms = now_ms;
        let mut smf = CoreSmf {
            external_upf: self.external_upf,
            smf_requests: &mut self.smf_requests,
            next_ip: &mut self.next_ip,
            ipv6_prefix: self.ipv6_prefix,
            ipv6_iid: self.ipv6_iid,
            next_teid: &mut self.next_teid,
            gnb_n3: self.gnb_n3,
            upf: &mut self.upf,
            tunnels: &mut self.tunnels,
            error: None,
        };
        let o = self.mm.poll(now_ms, &mut smf);
        let err = smf.error.take();
        self.collect(None, o, err)
    }

    /// Process one uplink NAS PDU from UE `ue_id` and return the downlink NAS PDU, if any (the first one when the AMF
    /// emitted several; use [`Core::uplink_full`] to see all). An unknown subscriber or a failed authentication is
    /// reported as an error, as before the NAS procedures existed; the Registration Reject / Authentication Reject
    /// the AMF built is available through [`Core::uplink_full`].
    pub fn uplink(&mut self, ue_id: u32, pdu: &[u8], rand: [u8; 16]) -> Result<Option<Vec<u8>>, CoreError> {
        let o = self.uplink_full(ue_id, pdu, rand)?;
        for e in &o.events {
            match e {
                AmfEvent::UnknownSubscriber { id, .. } => return Err(CoreError::UnknownSubscriber(id.clone())),
                AmfEvent::AuthenticationRejected { .. } => return Err(CoreError::AuthenticationFailed),
                _ => {}
            }
        }
        Ok(o.down.into_iter().next().map(|d| d.1))
    }

    /// Configure the IPv6 /64 handed to IPv6 PDU sessions and the interface
    /// identifier given to the UE (default 2001:db8:1::/64, IID ::17).
    pub fn set_ipv6_session(&mut self, prefix: [u8; 8], iid: [u8; 8]) {
        self.ipv6_prefix = prefix;
        self.ipv6_iid = iid;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aka::Usim;
    use crate::gtpu::{GtpUPdu, PduSessionContainer, PduSessionDirection};
    use crate::milenage::derive_opc;
    use crate::nas::InitialRegistrationIdentity;
    use crate::ngap::encode_plmn;

    fn v4(a: IpAddr) -> Ipv4Addr {
        match a {
            IpAddr::V4(v) => v,
            other => panic!("expected IPv4, got {other}"),
        }
    }

    /// RFC 1071 one's-complement header checksum.
    fn ipv4_checksum(h: &[u8]) -> u16 {
        let mut sum = 0u32;
        for c in h.chunks(2) {
            sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn identity() -> InitialRegistrationIdentity {
        InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0, 0, 0, 0], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] }
    }

    fn subscriber() -> Subscriber {
        let k = [0x46; 16];
        Subscriber { supi: "001010000000001".into(), k, opc: derive_opc(&k, &[0xcd; 16]) }
    }

    fn setup(ue_sqn: u64, home_sqn: u64) -> (Core, UeNas) {
        let gnb: SocketAddr = "[fd00::2]:2152".parse().unwrap();
        let mut core = Core::new("001", "01", encode_plmn([0, 0, 1], &[0, 1]).unwrap(), gnb);
        core.provision(subscriber(), home_sqn);
        let snn = crate::kdf5g::serving_network_name("001", "01");
        (core, UeNas::new(identity(), Usim::new(subscriber(), ue_sqn, &snn)))
    }

    /// Ping-pong NAS between UE and core until neither side has more to say.
    fn run(core: &mut Core, ue: &mut UeNas, first: Vec<u8>) -> Result<(), CoreError> {
        let mut up = Some(first);
        let mut n = 0u8;
        while let Some(p) = up.take() {
            n += 1;
            match core.uplink(1, &p, [n; 16])? {
                Some(down) => up = ue.downlink(&down)?,
                None => break,
            }
        }
        Ok(())
    }

    #[test]
    fn registration_and_pdu_session_then_user_plane() {
        let (mut core, mut ue) = setup(0, 0);
        let first = ue.register().unwrap();
        run(&mut core, &mut ue, first).unwrap();
        assert_eq!(ue.state, UeState::Registered);
        assert_eq!(ue.guti.as_ref().unwrap().tmsi, 1);
        assert_eq!(core.registered_supi(1), Some("001010000000001"));

        let req = ue.request_pdu_session().unwrap();
        let down = core.uplink(1, &req, [0; 16]).unwrap().unwrap();
        assert_eq!(ue.downlink(&down).unwrap(), None);
        assert_eq!(ue.state, UeState::SessionActive);
        assert_eq!(ue.address, Some(IpAddr::V4(Ipv4Addr::new(10, 45, 0, 2))));

        // User plane: UE IPv4/UDP packet tunnelled by the gNB to the UPF (N3),
        // out to N6, and a reply back down the tunnel.
        let t = core.tunnels[&1].clone();
        let mut ip = vec![0x45, 0, 0, 29, 0, 0, 0x40, 0, 64, 17, 0, 0];
        ip.extend_from_slice(&v4(t.ue_address).octets());
        ip.extend_from_slice(&[8, 8, 8, 8]);
        ip.extend_from_slice(&[0x30, 0x39, 0, 53, 0, 9, 0, 0, b'x']);
        let csum = ipv4_checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        let container = PduSessionContainer { direction: PduSessionDirection::Uplink, qfi: t.qfi, rqi: false };
        let g = GtpUPdu {
            teid: t.uplink_teid,
            sequence_number: None,
            npdu_number: None,
            extension_headers: vec![container.to_extension_header().unwrap()],
            payload: ip.clone(),
        };
        let wire = g.encode().unwrap();
        let n6 = core.upf.receive_n3_from(core.gnb_n3, &GtpUPdu::parse(&wire).unwrap()).unwrap();
        assert_eq!(n6.packet, ip);

        let mut reply = ip.clone();
        reply[12..16].copy_from_slice(&[8, 8, 8, 8]);
        reply[16..20].copy_from_slice(&v4(t.ue_address).octets());
        reply[10..12].copy_from_slice(&[0, 0]);
        let csum = ipv4_checksum(&reply[..20]);
        reply[10..12].copy_from_slice(&csum.to_be_bytes());
        let n3 = core.upf.send_n6_downlink(&reply).unwrap();
        assert_eq!(n3.pdu.teid, t.downlink_teid);
        assert_eq!(n3.pdu.payload, reply);
    }

    #[test]
    fn stale_usim_resynchronises_during_registration() {
        let (mut core, mut ue) = setup(5000, 10);
        let first = ue.register().unwrap();
        run(&mut core, &mut ue, first).unwrap();
        assert_eq!(ue.state, UeState::Registered);
    }

    #[test]
    fn unknown_subscriber_and_wrong_key_are_refused() {
        let gnb: SocketAddr = "[fd00::2]:2152".parse().unwrap();
        let mut core = Core::new("001", "01", [0, 0xf1, 0x10], gnb);
        let snn = crate::kdf5g::serving_network_name("001", "01");
        let mut ue = UeNas::new(identity(), Usim::new(subscriber(), 0, &snn));
        let first = ue.register().unwrap();
        assert!(matches!(core.uplink(1, &first, [1; 16]), Err(CoreError::UnknownSubscriber(_))));

        let mut bad = subscriber();
        bad.k = [0x99; 16];
        core.provision(bad, 0);
        assert_eq!(run(&mut core, &mut ue, first), Err(CoreError::AuthenticationFailed));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
