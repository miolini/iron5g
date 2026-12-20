//! The seam between the gNB (`RanCore`) and the 5G core: N2 (NGAP), N3
//! (GTP-U) and N6 (IP). `InProcessPlane` runs AMF, SMF and UPF in the same
//! process (fast tests); the network fabric (`sw-fabric::FabricPlane`)
//! implements the same trait over simulated Ethernet switches.

use crate::maps::HashMap;
use alloc::collections::VecDeque;
use core::net::{IpAddr, SocketAddr};

use crate::aka::Subscriber;
use crate::amf::Amf;
use crate::core5g::SmfRequest;
use crate::gtpu::GtpUPdu;
use crate::nas::InitialRegistrationIdentity;
use crate::ng_link::{AmfN2, GnbN2};
use crate::ngap_pdu_session::GtpTunnel;
use crate::ngap_setup::NgSetupRequest;
use crate::sctp::SctpInitChunk;
use crate::upf::{Upf, UpfSession};

/// UPF N3 address the in-process plane puts in NGAP (TEST-NET-1; unused).
const IN_PROCESS_UPF_N3: [u8; 4] = [192, 0, 2, 1];

/// What the gNB tells its N3 transport about an accepted PDU session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N3Session {
    pub amf_ue_ngap_id: u64,
    pub ran_ue_ngap_id: u32,
    pub pdu_session_id: u8,
    pub qfi: u8,
    /// UPF uplink tunnel (primary N3 address) and alternates for the same TEID.
    pub ul: GtpTunnel,
    pub additional_ul: Vec<GtpTunnel>,
    pub dl_teid: u32,
}

pub trait CorePlane: Send {
    /// Connect to the AMF and complete NG Setup (blocks in simulated time).
    fn start(&mut self, setup: &NgSetupRequest) -> Result<(), String>;
    /// [`CorePlane::start`] for a cell that declares `RAT-Information` per supported TA (`rat[i]` for TA `i`, TS 38.413
    /// 9.3.1.125: an NR NTN cell, docs/ntn.md 16.5). Planes that encode the NG Setup themselves override it; the default
    /// drops the RAT information (an in-process core without NTN policy).
    fn start_rat(&mut self, setup: &NgSetupRequest, rat: &[Option<crate::ngap::ntn::RatInformation>]) -> Result<(), String> {
        let _ = rat;
        self.start(setup)
    }
    /// UE-associated NGAP PDU from the gNB to the AMF.
    fn ngap_to_amf(&mut self, pdu: Vec<u8>) -> Result<(), String>;
    /// NGAP PDUs from the AMF to the gNB, in order.
    fn ngap_from_amf(&mut self) -> Vec<Vec<u8>>;
    /// One GTP-U datagram (G-PDU) from the gNB towards the UPF.
    fn n3_uplink(&mut self, gtpu: Vec<u8>) -> Result<(), String>;
    /// [`CorePlane::n3_uplink`] with the 5QI of the QoS flow the G-PDU carries, so that a plane with a transport marking
    /// policy sets the DSCP of the outer header (TS 29.281 4.4.1; TS 23.501 5.7.1.x: the RAN maps the 5QI to the transport
    /// marking). The default ignores it.
    fn n3_uplink_qos(&mut self, gtpu: Vec<u8>, five_qi: Option<u8>) -> Result<(), String> {
        let _ = five_qi;
        self.n3_uplink(gtpu)
    }
    /// GTP-U datagrams from the UPF to the gNB.
    fn n3_downlink(&mut self) -> Vec<Vec<u8>>;
    /// IP packets leaving the UPF on N6.
    fn n6_poll(&mut self) -> Option<Vec<u8>>;
    /// An IP packet from the data network towards a UE.
    fn n6_deliver(&mut self, ip: &[u8]) -> Result<(), String>;
    /// The gNB's N3 transport address advertised in PDU Session Resource Setup.
    fn gnb_n3_address(&self) -> [u8; 4] {
        [192, 0, 2, 2]
    }
    /// The gNB accepted a PDU session: UPF uplink tunnel(s) and the gNB's own
    /// downlink TEID (the fabric gNB starts N3 path supervision here).
    fn register_n3(&mut self, _session: &N3Session) {}
    /// Advance simulated time by `dt_us` microseconds.
    fn advance(&mut self, dt_us: u64);
    /// Address of the UE's PDU session once established.
    fn ue_address(&self) -> Option<IpAddr>;
    /// Network-side log lines produced since the last call.
    fn take_log(&mut self) -> Vec<String>;
    /// Downcasting for tests and telemetry.
    fn as_any(&self) -> &dyn core::any::Any;
    fn as_any_mut(&mut self) -> &mut dyn core::any::Any;
    /// After a snapshot restore: restore the subscriber's long-term keys (never saved).
    fn reprovision_keys(&mut self, _sub: &crate::aka::Subscriber) {}
    /// Fabric telemetry; `None` for the in-process plane.
    fn telemetry(&self) -> Option<FabricTelemetry> {
        None
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PortTelemetry {
    pub up: bool,
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub dropped: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SwitchTelemetry {
    pub name: String,
    pub ports: Vec<PortTelemetry>,
    pub learned_macs: usize,
}

/// Snapshot of the fabric state exposed in machine telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct FabricTelemetry {
    pub time_us: u64,
    pub switches: Vec<SwitchTelemetry>,
    /// SCTP (N2) primary path of the gNB association, e.g. "198.51.100.21".
    pub n2_primary: String,
    pub n2_paths: Vec<(String, bool)>,
    /// GTP-U path state per UPF address as seen by the gNB (Echo supervision).
    pub n3_paths: Vec<(String, bool)>,
    pub n3_active: String,
    pub n3_failovers: u32,
    pub n4_associated: bool,
    pub n4_session_modifications: u32,
    pub upf_dl_peer: String,
}

#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct InProcessPlane {
    gnb_n2: GnbN2,
    amf_n2: AmfN2,
    gnb_addr: SocketAddr,
    gnb_n3: SocketAddr,
    amf: Amf,
    upf: Upf,
    to_gnb: VecDeque<Vec<u8>>,
    n6_out: VecDeque<Vec<u8>>,
    dl_gtpu: VecDeque<Vec<u8>>,
    next_ul_teid: u32,
    pending: HashMap<(u32, u8), (SmfRequest, u32)>,
    ue_addr: Option<IpAddr>,
    log: Vec<String>,
    /// Virtual time of the plane (microseconds); the AMF's NAS timers run on it.
    now_us: u64,
}

fn init(tag: u32, tsn: u32) -> SctpInitChunk {
    SctpInitChunk { initiate_tag: tag, advertised_receiver_window: 65_535, outbound_streams: 2, inbound_streams: 2, initial_tsn: tsn, parameters: vec![] }
}

impl InProcessPlane {
    pub fn new(subscriber: Subscriber, identity: &InitialRegistrationIdentity, sqn: u64) -> Result<Self, String> {
        let amf = Amf::new(subscriber, identity, sqn)?;
        Ok(Self {
            gnb_n2: GnbN2::new(40000, init(0x1111_2222, 7_000)).map_err(|e| format!("gNB N2: {e:?}"))?,
            amf_n2: AmfN2::new([7; 32], init(0x3333_4444, 9_000), "[fd00::1]:38412".parse().unwrap(), amf.ng_setup_response())
                .map_err(|e| format!("AMF N2: {e:?}"))?,
            gnb_addr: "[fd00::2]:40000".parse().unwrap(),
            gnb_n3: "[fd00::2]:2152".parse().unwrap(),
            amf,
            upf: Upf::default(),
            to_gnb: VecDeque::new(),
            n6_out: VecDeque::new(),
            dl_gtpu: VecDeque::new(),
            next_ul_teid: 0x100,
            pending: HashMap::new(),
            ue_addr: None,
            log: Vec::new(),
            now_us: 0,
        })
    }

    pub fn upf(&self) -> &Upf {
        &self.upf
    }

    pub fn amf(&self) -> &Amf {
        &self.amf
    }

    /// Run the SCTP/NGAP exchange until nothing is in flight.
    fn pump(&mut self, mut to_amf: Vec<Vec<u8>>) -> Result<(), String> {
        let mut to_gnb: Vec<Vec<u8>> = Vec::new();
        for _ in 0..64 {
            for p in to_amf.drain(..) {
                to_gnb.extend(self.amf_n2.receive(&p, self.gnb_addr, 100).map_err(|e| format!("AMF SCTP: {e:?}"))?);
            }
            for m in self.amf_n2.take_ue_messages() {
                let out = self.amf.on_gnb_ngap(&m.data)?;
                for pdu in out.to_gnb {
                    to_gnb.push(self.amf_n2.send_ue_associated(1, &pdu).map_err(|e| format!("AMF send: {e:?}"))?);
                }
                for req in out.smf {
                    // In-process SMF/UPF: allocate the uplink TEID (N4 CHOOSE).
                    let ul = self.next_ul_teid;
                    self.next_ul_teid += 1;
                    let tunnel = GtpTunnel { address: IN_PROCESS_UPF_N3, teid: ul };
                    let pdu = self.amf.session_ready(&req, &[tunnel])?;
                    to_gnb.push(self.amf_n2.send_ue_associated(1, &pdu).map_err(|e| format!("AMF send: {e:?}"))?);
                    self.pending.insert((req.ue_id, req.pdu_session_id), (req, ul));
                }
                for (ue, pdu_id) in out.released {
                    // N4 Session Deletion of the released PDU session (TS 23.502 4.3.4.2 step 2, in-process UPF)
                    if let Some(t) = self.upf.uplink_teid_of(u64::from(ue) << 8 | u64::from(pdu_id)) {
                        self.upf.remove_session(t);
                    }
                }
                for (ue, pdu_id, dl, qfi) in out.dl_update {
                    let _ = (ue, pdu_id, dl, qfi); // the in-process N3 has a single path
                }
                for (ue, pdu_id, dl) in out.setup_done {
                    let (req, ul) = self.pending.remove(&(ue, pdu_id)).ok_or("PDU session response without request")?;
                    // the same PDU session established again (after a UE-requested release, whose N4 removal the
                    // in-process plane does not model): the new tunnel replaces the old one
                    let sid = u64::from(ue) << 8 | u64::from(pdu_id);
                    if let Some(t) = self.upf.uplink_teid_of(sid) {
                        self.upf.remove_session(t);
                    }
                    self.upf
                        .install_session(UpfSession {
                            // one UPF session per PDU session (docs/m2d.md 11.4)
                            session_id: sid,
                            ue_address: req.ue_address,
                            uplink_teid: ul,
                            downlink_teid: dl.teid,
                            gnb_n3_peer: self.gnb_n3,
                            qfi: req.qfi,
                            ipv6_prefix_64: req.ipv6_prefix_64,
                        })
                        .map_err(|e| format!("UPF: {e:?}"))?;
                    if pdu_id == 1 || self.ue_addr.is_none() {
                        self.ue_addr = Some(req.ue_address);
                    }
                }
            }
            for p in to_gnb.drain(..) {
                to_amf.extend(self.gnb_n2.receive(&p).map_err(|e| format!("gNB SCTP: {e:?}"))?);
            }
            for m in self.gnb_n2.take_ue_messages() {
                self.to_gnb.push_back(m.data);
            }
            if to_amf.is_empty() && to_gnb.is_empty() {
                return Ok(());
            }
        }
        Err("N2 did not settle".into())
    }
}

impl CorePlane for InProcessPlane {
    fn reprovision_keys(&mut self, sub: &crate::aka::Subscriber) {
        self.amf.reprovision_keys(sub);
    }
    fn start(&mut self, setup: &NgSetupRequest) -> Result<(), String> {
        let p = self.gnb_n2.connect().map_err(|e| format!("SCTP connect: {e:?}"))?;
        self.pump(vec![p])?;
        let p = self.gnb_n2.send_ng_setup(setup).map_err(|e| format!("NG Setup: {e:?}"))?;
        self.pump(vec![p])?;
        if self.gnb_n2.ng_setup_response().is_none() {
            return Err("NG Setup failed".into());
        }
        self.log.push("gNB: NG Setup complete with AMF sw-amf".into());
        Ok(())
    }

    fn ngap_to_amf(&mut self, pdu: Vec<u8>) -> Result<(), String> {
        let p = self.gnb_n2.send_ue_associated(1, &pdu).map_err(|e| format!("gNB send: {e:?}"))?;
        self.pump(vec![p])
    }

    fn ngap_from_amf(&mut self) -> Vec<Vec<u8>> {
        self.to_gnb.drain(..).collect()
    }

    fn n3_uplink(&mut self, gtpu: Vec<u8>) -> Result<(), String> {
        let pdu = GtpUPdu::parse(&gtpu).map_err(|e| format!("GTP-U: {e:?}"))?;
        let n6 = self.upf.receive_n3_from(self.gnb_n3, &pdu).map_err(|e| format!("UPF: {e:?}"))?;
        self.n6_out.push_back(n6.packet);
        Ok(())
    }

    fn n3_downlink(&mut self) -> Vec<Vec<u8>> {
        self.dl_gtpu.drain(..).collect()
    }

    fn n6_poll(&mut self) -> Option<Vec<u8>> {
        self.n6_out.pop_front()
    }

    fn n6_deliver(&mut self, ip: &[u8]) -> Result<(), String> {
        let n3 = self.upf.send_n6_downlink(ip).map_err(|e| format!("UPF: {e:?}"))?;
        self.dl_gtpu.push_back(n3.pdu.encode().map_err(|e| format!("GTP-U: {e:?}"))?);
        Ok(())
    }

    fn advance(&mut self, dt_us: u64) {
        let before = self.now_us / 1000;
        self.now_us += dt_us;
        let now_ms = self.now_us / 1000;
        if now_ms == before {
            return;
        }
        // NAS timers of the AMF (T3550, T3560, ...): retransmissions go down the N2 association.
        self.amf.set_time(now_ms);
        match self.amf.poll(now_ms) {
            Ok(out) if !out.timer_down.is_empty() => {
                let mut to_gnb = Vec::new();
                for (_, pdu) in out.timer_down {
                    if let Ok(p) = self.amf_n2.send_ue_associated(1, &pdu) {
                        to_gnb.push(p);
                    }
                }
                // Deliver to the gNB side: reuse the pump with the packets as if they came from the AMF.
                for p in to_gnb {
                    if let Ok(v) = self.gnb_n2.receive(&p) {
                        let _ = self.pump(v);
                    }
                    for m in self.gnb_n2.take_ue_messages() {
                        self.to_gnb.push_back(m.data);
                    }
                }
            }
            Ok(_) => {}
            Err(e) => self.log.push(format!("AMF timers: {e}")),
        }
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn core::any::Any {
        self
    }

    fn ue_address(&self) -> Option<IpAddr> {
        self.ue_addr
    }

    fn take_log(&mut self) -> Vec<String> {
        core::mem::take(&mut self.log)
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
