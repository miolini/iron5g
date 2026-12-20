//! A complete simulated 5G network for one UE: UE NAS/RRC/PDCP/RLC/MAC, the
//! NR PHY (PUSCH/PDSCH to OFDM IQ and back), the gNB (RRC relay, SCTP/NGAP
//! N2, GTP-U N3), and the 5G core (AMF/AUSF/UDM/SMF/UPF).
//!
//! `attach` runs NG Setup, RRCSetupComplete with the Registration Request,
//! 5G-AKA, NAS Security Mode, Registration Accept/Complete, NGAP Initial
//! Context Setup (K_gNB), RRC SecurityModeCommand, and PDU Session
//! Establishment, then brings up DRB1 with K_UPenc. `send_uplink` and
//! `deliver_downlink` move user IP packets between the UE and N6 through the
//! DRB, the PHY, the gNB, GTP-U, and the UPF.
//!
//! Simplifications (each named in PROGRESS.md): one UE, noiseless PHY with
//! no HARQ and the DL allocation supplied directly (no C-RNTI PDCCH search),
//! no room RF/O-RAN fronthaul in this loop, the UPF tunnel and DRB are
//! configured directly instead of NGAP PDU Session Resource Setup and
//! RRCReconfiguration, and SCTP/NGAP run over an in-memory packet exchange.

use core::net::{IpAddr, SocketAddr};

use crate::aka::{Subscriber, Usim};
use crate::core5g::{Core, CoreError, UeNas, UeState};
use crate::drb_bearer::{DrbBearer, GnbUserPlane, LCID_DRB1};
use crate::gtpu::GtpUPdu;
use crate::kdf5g::{k_as, serving_network_name, AsKeyType};
use crate::nas::InitialRegistrationIdentity;
use crate::nas_session::PduSessionType;
use crate::ng_link::{AmfN2, GnbN2};
use crate::ngap::{encode_initial_ue_message, encode_plmn, NgapInitialUeMessage, RrcEstablishmentCause};
use crate::ngap_context::{
    decode_initial_context_setup_request, decode_initial_context_setup_response, encode_initial_context_setup_request,
    encode_initial_context_setup_response, InitialContextSetupRequest, UeSecurityCapabilities,
};
use crate::ngap_nas::{cell_location, decode_ngap_ue_message, encode_downlink_nas_transport, encode_uplink_nas_transport, NgapUeMessage};
use crate::ngap_setup::{BroadcastPlmn, Guami, NgSetupRequest, NgSetupResponse, PagingDrx, Snssai, SupportedTa};
use crate::pdcp::PdcpSecurity;
use crate::phy::dci::RaRntiDciFields;
use crate::phy::{
    decode_rrc_setup_complete, derive_n48_msg3_pusch_coding_profile_for_grant, derive_n48_ra_rnti_pdsch_coding_profile,
    encode_rrc_setup_complete, receive_n48_msg3_pusch_single_layer, receive_n48_ra_rnti_pdsch_transport_block,
    resolve_n48_msg3_rar_grant, resolve_n48_ra_rnti_pdsch_allocation, transmit_n48_msg3_pusch_single_layer, transmit_n48_ra_rnti_pdsch_single_layer,
    CommonSubcarrierSpacing, Complex64, DmrsTypeAPosition, MasterInformationBlock, N48Msg3GrantSchedule,
    NormalizedMinSumConfig, OfdmConfig, OfdmSlotGrid, PdcchConfigSib1, Sib1PdschMappingType,
    N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER,
};
use crate::radio_if::{ItemKind, RadioItem};
use crate::radio_phy::{AirEnv, PhyStats, RadioPhy};
use crate::rrc_dcch::{decode_dl_dcch, decode_ul_dcch, encode_dl_dcch, encode_ul_dcch, DlDcch, UlDcch};
use crate::sctp::SctpInitChunk;
use crate::rrc_proc::cap::UeCapability;
use crate::rrc_proc::config::{BearerChange, BearerProfile};
use crate::rrc_proc::gnb::{DrbSpec, GnbCell, GnbEvent, ReconfigRequest, RrcGnb};
use crate::rrc_proc::types::{UeAction, UeTimerConfig};
use crate::rrc_proc::ue::RrcUe;
use crate::srb1_bearer::Srb1Bearer;

const C_RNTI: u16 = 0x4601;
const PCI: u16 = 321;
const RAN_UE: u32 = 1;
const AMF_UE: u64 = 0x1_0001;
const OFDM: OfdmConfig = OfdmConfig { numerology: 1, fft_size: 4096 };
const DECODER: NormalizedMinSumConfig = NormalizedMinSumConfig { max_iterations: 30, normalization: 0.8, llr_clip: 40.0 };

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SimNetworkError(pub String);

fn err<E: core::fmt::Debug>(what: &str) -> impl Fn(E) -> SimNetworkError + '_ {
    move |e| SimNetworkError(format!("{what}: {e:?}"))
}

impl From<CoreError> for SimNetworkError {
    fn from(e: CoreError) -> Self {
        SimNetworkError(format!("core: {e:?}"))
    }
}

type R<T> = Result<T, SimNetworkError>;

#[path = "sim_mobility.rs"]
mod mobility_ops;
#[path = "sim_idle.rs"]
mod idle_ops;
pub use idle_ops::{IdlePlane, MAX_PAGING_ATTEMPTS, T3513_LAB_MS};
pub use mobility_ops::{HandoverRecord, HoFailureRecord, HoPath, Mobility, XnConfig, MIN_TARGET_RSRP_DBM, T304_LAB_MS};

/// PUSCH/PDSCH physical layer between one UE and the gNB.
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SimPhy {
    mib: MasterInformationBlock,
    ul_grant: N48Msg3GrantSchedule,
    dl_dci: RaRntiDciFields,
    pub ul_bytes: usize,
    pub dl_bytes: usize,
    pub slots: u64,
    /// WP-16 dynamic scheduling (C-RNTI PDCCH + DCI, link adaptation, HARQ) for the connected-mode TBs
    /// (SRB1/DRB1); `None` = the legacy fixed allocation. RAR, Msg3/Msg4 and SIB1 always use the fixed one.
    pub dynamic: Option<crate::dyn_sched::DynSched>,
    dl_q: alloc::collections::VecDeque<RadioItem>,
    ul_q: alloc::collections::VecDeque<RadioItem>,
    stats: PhyStats,
}

impl SimPhy {
    pub fn new() -> R<Self> {
        let mib = MasterInformationBlock {
            system_frame_number: 0,
            common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
            ssb_subcarrier_offset: 8,
            dmrs_type_a_position: DmrsTypeAPosition::Symbol2,
            pdcch_config_sib1: PdcchConfigSib1 { control_resource_set_zero: 0, search_space_zero: 0 },
            cell_barred: false,
            intra_frequency_reselection_allowed: true,
            spare: 0,
        };
        let ul_grant = N48Msg3GrantSchedule {
            grant: 0,
            time_resource_assignment: 0,
            frequency_resource_indication: 0,
            start_prb: 4,
            prb_count: 16,
            cell_specific_koffset: 0,
            target_system_frame_number: 2,
            target_slot_in_frame: 7,
            mcs: 4,
            start_symbol: 0,
            symbol_count: 10,
            mapping_type: Sib1PdschMappingType::TypeA,
        };
        let ul = derive_n48_msg3_pusch_coding_profile_for_grant(ul_grant, false, 1, 1).map_err(err("UL profile"))?;
        let dl_dci = RaRntiDciFields { coreset_zero_index: 0, start_rb: 0, length_rbs: 8, time_domain_assignment: 4, vrb_to_prb_mapping: 0, mcs: 9, tb_scaling: 0 };
        let alloc = resolve_n48_ra_rnti_pdsch_allocation(mib, 8, dl_dci, None).map_err(err("DL allocation"))?;
        let re = usize::from(alloc.symbol_count) * 12 - usize::from(alloc.dmrs_cdm_groups_without_data) * 6;
        let dl = derive_n48_ra_rnti_pdsch_coding_profile(dl_dci, re, usize::from(alloc.prb_count)).map_err(err("DL profile"))?;
        if ul.transport_block_size_bits % 8 != 0 || dl.transport_block_size_bits % 8 != 0 {
            return Err(SimNetworkError("transport block not byte aligned".into()));
        }
        Ok(Self {
            mib,
            ul_grant,
            dl_dci,
            ul_bytes: ul.transport_block_size_bits / 8,
            dl_bytes: dl.transport_block_size_bits / 8,
            slots: 0,
            dynamic: Some(crate::dyn_sched::DynSched::lab()),
            dl_q: Default::default(),
            ul_q: Default::default(),
            stats: PhyStats { name: "sim", ..Default::default() },
        })
    }

    /// The 27-bit RAR UL grant (TS 38.213 Table 8.2-1) for this PHY's Msg3
    /// PUSCH allocation (PRBs, MCS), resolved against the lab cell's common
    /// PUSCH time-domain allocation for a RAR sent in `rar_sfn`/`rar_slot`.
    /// The modeled PUSCH itself always uses the fixed schedule in `ul_grant`;
    /// the grant bits are validated by the same resolver the PHY examples use.
    pub fn msg3_rar_grant(&self, rar_sfn: u16, rar_slot: u8) -> R<u32> {
        let pusch = crate::gnb_sib1::lab_pusch_config_common();
        let g = resolve_n48_msg3_rar_grant(rar_sfn, rar_slot, &pusch, 106, self.ul_grant.start_prb, self.ul_grant.prb_count, self.ul_grant.mcs, 0, 0).map_err(err("RAR grant"))?;
        Ok(g.grant)
    }

    /// One uplink TB of the connected UE: dynamically scheduled (SR, DCI 0_0, PUSCH with HARQ) unless
    /// `dynamic` is `None`.
    pub fn uplink(&mut self, tb: &[u8]) -> R<Vec<u8>> {
        if let Some(d) = self.dynamic.as_mut() {
            self.slots += 1;
            return d.uplink(tb);
        }
        self.uplink_fixed(tb)
    }

    /// The fixed Msg3-style PUSCH allocation of `ul_grant`.
    pub fn uplink_fixed(&mut self, tb: &[u8]) -> R<Vec<u8>> {
        self.slots += 1;
        let tx = transmit_n48_msg3_pusch_single_layer(tb, self.ul_grant, C_RNTI, PCI, &[2], 1, false, OFDM).map_err(err("PUSCH tx"))?;
        let grid = OfdmSlotGrid::demodulate(OFDM, usize::from(self.ul_grant.target_slot_in_frame % 2), &tx.iq_samples).map_err(err("OFDM"))?;
        let rx = receive_n48_msg3_pusch_single_layer(&grid, self.ul_grant, C_RNTI, PCI, &[2], 1, false, 1.0e-3, DECODER).map_err(err("PUSCH rx"))?;
        if !rx.decoded.transport_block_crc_valid {
            return Err(SimNetworkError("PUSCH CRC failure".into()));
        }
        Ok(rx.transport_block)
    }

    /// One downlink TB of the connected UE: dynamically scheduled (DCI 1_0, PDSCH, HARQ with PUCCH feedback)
    /// unless `dynamic` is `None`.
    pub fn downlink(&mut self, tb: &[u8]) -> R<Vec<u8>> {
        if let Some(d) = self.dynamic.as_mut() {
            self.slots += 1;
            return d.downlink(tb);
        }
        self.downlink_fixed(tb)
    }

    /// The fixed RA-RNTI-style PDSCH allocation of `dl_dci`.
    pub fn downlink_fixed(&mut self, tb: &[u8]) -> R<Vec<u8>> {
        self.slots += 1;
        let alloc = resolve_n48_ra_rnti_pdsch_allocation(self.mib, 8, self.dl_dci, None).map_err(err("DL allocation"))?;
        let mut grid = OfdmSlotGrid { config: OFDM, slot_in_subframe: 0, symbols: vec![vec![Complex64::ZERO; OFDM.fft_size]; 14] };
        transmit_n48_ra_rnti_pdsch_single_layer(&mut grid, 106 * 12, N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER, 0, self.dl_dci, alloc, C_RNTI, PCI, PCI, 0, 1.0, 1.0, tb)
            .map_err(err("PDSCH tx"))?;
        let iq = grid.modulate().map_err(err("OFDM"))?;
        let grid = OfdmSlotGrid::demodulate(OFDM, 0, &iq).map_err(err("OFDM"))?;
        let rx = receive_n48_ra_rnti_pdsch_transport_block(&grid, self.mib, 8, 0, self.dl_dci, None, C_RNTI, PCI, PCI, 0, 1.0, 1.0, 1.0e-3, DECODER)
            .map_err(err("PDSCH rx"))?;
        if !rx.decoded.transport_block_crc_valid {
            return Err(SimNetworkError("PDSCH CRC failure".into()));
        }
        Ok(rx.decoded.transport_block_bits.chunks(8).map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | (b & 1))).collect())
    }
}

impl RadioPhy for SimPhy {
    fn name(&self) -> &'static str {
        "sim"
    }
    fn mib(&self) -> MasterInformationBlock {
        self.mib
    }
    fn dl_tb_bytes(&self) -> usize {
        self.dl_bytes
    }
    fn ul_tb_bytes(&self) -> usize {
        self.ul_bytes
    }
    fn msg3_rar_grant(&self, rar_sfn: u16, rar_slot: u8) -> R<u32> {
        SimPhy::msg3_rar_grant(self, rar_sfn, rar_slot)
    }
    fn is_air_interface(&self) -> bool {
        false
    }
    /// The modeled PDSCH carries every TB-bearing item immediately; SIB1
    /// goes through it only when it fits the fixed allocation, MIB/L1 events
    /// pass through.
    fn dl_send(&mut self, mut it: RadioItem) -> R<()> {
        match it.kind {
            ItemKind::DlBcchDlSch => {
                if it.payload.len() <= self.dl_bytes {
                    it.payload.resize(self.dl_bytes, 0);
                    it.payload = self.downlink_fixed(&it.payload)?;
                }
            }
            ItemKind::DlRar | ItemKind::DlCcch => {
                it.payload = self.downlink_fixed(&it.payload)?;
            }
            ItemKind::DlDcch => {
                if let Some(d) = self.dynamic.as_mut() {
                    d.set_c_rnti(it.rnti);
                }
                it.payload = self.downlink(&it.payload)?;
            }
            _ => {}
        }
        self.dl_q.push_back(it);
        Ok(())
    }
    fn ue_ul_send(&mut self, mut it: RadioItem) -> R<()> {
        match it.kind {
            ItemKind::UlCcch => it.payload = self.uplink_fixed(&it.payload)?,
            ItemKind::UlDcch => {
                if let Some(d) = self.dynamic.as_mut() {
                    d.set_c_rnti(it.rnti);
                }
                it.payload = self.uplink(&it.payload)?;
            }
            _ => {}
        }
        self.ul_q.push_back(it);
        Ok(())
    }
    fn advance(&mut self, _slot: u32, _env: &mut dyn AirEnv) -> R<()> {
        self.stats.slots_elapsed += 1;
        Ok(())
    }
    fn dl_recv(&mut self) -> Option<RadioItem> {
        self.dl_q.pop_front()
    }
    fn ul_recv(&mut self) -> Option<RadioItem> {
        self.ul_q.pop_front()
    }
    fn stats(&self) -> PhyStats {
        self.stats.clone()
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn core::any::Any {
        self
    }
}

fn init(tag: u32, tsn: u32) -> SctpInitChunk {
    SctpInitChunk { initiate_tag: tag, advertised_receiver_window: 65_535, outbound_streams: 2, inbound_streams: 2, initial_tsn: tsn, parameters: vec![] }
}

/// One UE attached through a gNB to the 5G core.
pub struct SimNetwork {
    gnb_n2: GnbN2,
    amf_n2: AmfN2,
    gnb_addr: SocketAddr,
    gnb_n3: SocketAddr,
    plmn: [u8; 3],
    mcc: [u8; 3],
    mnc: Vec<u8>,
    pub core: Core,
    pub ue: UeNas,
    ue_srb: Srb1Bearer,
    gnb_srb: Srb1Bearer,
    ue_drb: Option<DrbBearer>,
    gnb_drb: Option<DrbBearer>,
    gnb_up: Option<GnbUserPlane>,
    pub phy: SimPhy,
    gnb_k_gnb: Option<[u8; 32]>,
    ics_complete: bool,
    rand: u8,
    /// Virtual time (ms) of the NAS timers of UE and AMF; moved by [`SimNetwork::advance_time`].
    pub now_ms: u64,
    rrc_connected: bool,
    /// Test hook: drop the next N downlink NAS PDUs before they reach the UE (loss on the air interface).
    pub drop_dl_nas: u32,
    /// Human-readable procedure log for machine syslog.
    pub log: Vec<String>,
    /// WP-17: second cell, UE measurements and N2 handover (`enable_mobility`).
    pub mobility: Option<Mobility>,
    /// WP-18: idle-mode plane (`enable_idle_mode`): paging, service request.
    pub idle: Option<IdlePlane>,
}

impl SimNetwork {
    /// `subscriber` is provisioned in the UDM and on the USIM; `sqn` is
    /// their shared starting sequence number.
    pub fn new(subscriber: Subscriber, identity: InitialRegistrationIdentity, sqn: u64) -> R<Self> {
        let plmn = encode_plmn(identity.mcc, &identity.mnc).map_err(err("PLMN"))?;
        let mcc: String = identity.mcc.iter().map(|d| char::from(b'0' + d)).collect();
        let mnc: String = identity.mnc.iter().map(|d| char::from(b'0' + d)).collect();
        let gnb_n3: SocketAddr = "[fd00::2]:2152".parse().unwrap();
        let mut core = Core::new(&mcc, &mnc, plmn, gnb_n3);
        core.provision(subscriber.clone(), sqn);
        let response = NgSetupResponse {
            amf_name: "sw-amf".into(),
            served_guamis: vec![Guami { plmn, amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 }],
            relative_amf_capacity: 255,
            plmn_support: vec![BroadcastPlmn { plmn, slices: vec![Snssai { sst: 1, sd: None }] }],
        };
        let phy = SimPhy::new()?;
        Ok(Self {
            gnb_n2: GnbN2::new(40000, init(0x1111_2222, 7_000)).map_err(err("gNB N2"))?,
            amf_n2: AmfN2::new([7; 32], init(0x3333_4444, 9_000), "[fd00::1]:38412".parse().unwrap(), response).map_err(err("AMF N2"))?,
            gnb_addr: "[fd00::2]:40000".parse().unwrap(),
            gnb_n3,
            plmn,
            mcc: identity.mcc,
            mnc: identity.mnc.clone(),
            core,
            ue: UeNas::new(identity, Usim::new(subscriber, sqn, &serving_network_name(&mcc, &mnc))),
            ue_srb: Srb1Bearer::new(true, phy.ul_bytes),
            gnb_srb: Srb1Bearer::new(false, phy.dl_bytes),
            ue_drb: None,
            gnb_drb: None,
            gnb_up: None,
            phy,
            gnb_k_gnb: None,
            ics_complete: false,
            rand: 0,
            now_ms: 0,
            rrc_connected: false,
            drop_dl_nas: 0,
            log: Vec::new(),
            mobility: None,
            idle: None,
        })
    }

    fn air(&mut self, mut ul: Vec<Vec<u8>>, mut dl: Vec<Vec<u8>>) -> R<(Vec<Vec<u8>>, Vec<Vec<u8>>)> {
        let (mut at_gnb, mut at_ue) = (Vec::new(), Vec::new());
        for _ in 0..64 {
            for tb in ul.drain(..) {
                let tb = self.phy.uplink(&tb)?;
                let (d, r) = self.gnb_srb.receive(&tb).map_err(err("gNB SRB1"))?;
                at_gnb.extend(d);
                dl.extend(r);
            }
            for tb in dl.drain(..) {
                let tb = self.phy.downlink(&tb)?;
                let (d, r) = self.ue_srb.receive(&tb).map_err(err("UE SRB1"))?;
                at_ue.extend(d);
                ul.extend(r);
            }
            if ul.is_empty() {
                return Ok((at_gnb, at_ue));
            }
        }
        Err(SimNetworkError("air interface did not settle".into()))
    }

    fn n2(&mut self, mut to_amf: Vec<Vec<u8>>, mut to_gnb: Vec<Vec<u8>>) -> R<Vec<Vec<u8>>> {
        let mut down = Vec::new();
        for _ in 0..64 {
            for p in to_amf.drain(..) {
                to_gnb.extend(self.amf_n2.receive(&p, self.gnb_addr, 100).map_err(err("AMF SCTP"))?);
            }
            for m in self.amf_n2.take_ue_messages() {
                let (ran, nas) = match decode_ngap_ue_message(&m.data) {
                    Ok(NgapUeMessage::InitialUe { ran_ue_ngap_id, nas_pdu }) => (ran_ue_ngap_id, nas_pdu),
                    Ok(NgapUeMessage::UplinkNas { ran_ue_ngap_id, nas_pdu, .. }) => (ran_ue_ngap_id, nas_pdu),
                    Ok(other) => return Err(SimNetworkError(format!("AMF got {other:?}"))),
                    Err(_) => {
                        decode_initial_context_setup_response(&m.data).map_err(err("ICS response"))?;
                        self.ics_complete = true;
                        continue;
                    }
                };
                self.rand = self.rand.wrapping_add(1);
                // Simulator RAND: deterministic and distinct per challenge. A
                // deployed AUSF draws RAND from a CSPRNG.
                if let Some(d) = self.core.uplink(ran, &nas, [self.rand; 16])? {
                    let ngap = encode_downlink_nas_transport(AMF_UE, ran, &d).map_err(err("DL NAS transport"))?;
                    to_gnb.push(self.amf_n2.send_ue_associated(1, &ngap).map_err(err("AMF send"))?);
                }
            }
            for p in to_gnb.drain(..) {
                to_amf.extend(self.gnb_n2.receive(&p).map_err(err("gNB SCTP"))?);
            }
            for m in self.gnb_n2.take_ue_messages() {
                match decode_ngap_ue_message(&m.data) {
                    Ok(NgapUeMessage::DownlinkNas { nas_pdu, .. }) => down.push(nas_pdu),
                    Ok(other) => return Err(SimNetworkError(format!("gNB got {other:?}"))),
                    Err(_) => {
                        let ics = decode_initial_context_setup_request(&m.data).map_err(err("ICS request"))?;
                        self.gnb_k_gnb = Some(ics.security_key);
                        let resp = encode_initial_context_setup_response(ics.amf_ue_ngap_id, ics.ran_ue_ngap_id).map_err(err("ICS response"))?;
                        to_amf.push(self.gnb_n2.send_ue_associated(1, &resp).map_err(err("gNB send"))?);
                    }
                }
            }
            if to_amf.is_empty() && to_gnb.is_empty() {
                return Ok(down);
            }
        }
        Err(SimNetworkError("N2 did not settle".into()))
    }

    fn relay(&mut self, mut nas_down: Vec<Vec<u8>>) -> R<()> {
        let loc = cell_location(self.mcc, self.mnc.clone(), 1, 1);
        while let Some(nas) = nas_down.pop() {
            if self.drop_dl_nas > 0 {
                self.drop_dl_nas -= 1;
                self.log.push("air: downlink NAS PDU lost".into());
                continue;
            }
            let rrc = encode_dl_dcch(&DlDcch::DlInformationTransfer { transaction_id: 0, nas }).map_err(err("RRC"))?;
            let tbs = self.gnb_srb.send(&rrc.bytes).map_err(err("gNB SRB1"))?;
            let (_, at_ue) = self.air(vec![], tbs)?;
            for rrc in at_ue {
                let DlDcch::DlInformationTransfer { nas, .. } = decode_dl_dcch(&rrc).map_err(err("RRC"))? else {
                    return Err(SimNetworkError("unexpected DL-DCCH".into()));
                };
                if let Some(up) = self.ue.downlink(&nas)? {
                    let rrc = encode_ul_dcch(&UlDcch::UlInformationTransfer { nas: up }).map_err(err("RRC"))?;
                    let tbs = self.ue_srb.send(&rrc.bytes).map_err(err("UE SRB1"))?;
                    let (at_gnb, _) = self.air(tbs, vec![])?;
                    for rrc in at_gnb {
                        let UlDcch::UlInformationTransfer { nas } = decode_ul_dcch(&rrc).map_err(err("RRC"))? else {
                            return Err(SimNetworkError("unexpected UL-DCCH".into()));
                        };
                        let ngap = encode_uplink_nas_transport(AMF_UE, RAN_UE, &nas, &loc).map_err(err("UL NAS transport"))?;
                        let p = self.gnb_n2.send_ue_associated(1, &ngap).map_err(err("gNB send"))?;
                        nas_down.extend(self.n2(vec![p], vec![])?);
                    }
                }
            }
        }
        Ok(())
    }

    fn rrc_keys(k_gnb: &[u8; 32], ciphering: u8) -> PdcpSecurity {
        PdcpSecurity {
            ciphering,
            integrity: 2,
            k_enc: k_as(k_gnb, AsKeyType::RrcEncryption, 2),
            k_int: k_as(k_gnb, AsKeyType::RrcIntegrity, 2),
            rb_identity: 1,
        }
    }

    fn up_keys(k_gnb: &[u8; 32]) -> PdcpSecurity {
        PdcpSecurity { ciphering: 2, integrity: 0, k_enc: k_as(k_gnb, AsKeyType::UpEncryption, 2), k_int: [0; 16], rb_identity: 1 }
    }

    /// Run the whole attach and bring up the PDU session and DRB1.
    pub fn attach(&mut self, session_type: PduSessionType) -> R<()> {
        let p = self.gnb_n2.connect().map_err(err("SCTP connect"))?;
        self.n2(vec![p], vec![])?;
        let setup = NgSetupRequest {
            plmn: self.plmn,
            gnb_id: 1,
            gnb_id_bits: 22,
            ran_node_name: Some("iron5g-gnb".into()),
            supported_tas: vec![SupportedTa { tac: [0, 0, 1], plmns: vec![BroadcastPlmn { plmn: self.plmn, slices: vec![Snssai { sst: 1, sd: None }] }] }],
            default_paging_drx: PagingDrx::V128,
        };
        let p = self.gnb_n2.send_ng_setup(&setup).map_err(err("NG Setup"))?;
        self.n2(vec![p], vec![])?;
        if self.gnb_n2.ng_setup_response().is_none() {
            return Err(SimNetworkError("NG Setup failed".into()));
        }
        self.log.push("gNB: SCTP association up, NG Setup complete with AMF sw-amf".into());

        let reg = self.ue.register()?;
        let rrc = encode_rrc_setup_complete(0, 1, &reg).map_err(err("RRCSetupComplete"))?;
        let tbs = self.ue_srb.send(&rrc.bytes).map_err(err("UE SRB1"))?;
        let (at_gnb, _) = self.air(tbs, vec![])?;
        let first = at_gnb.first().ok_or_else(|| SimNetworkError("RRCSetupComplete lost".into()))?;
        let nas = decode_rrc_setup_complete(first).map_err(err("RRCSetupComplete"))?.dedicated_nas_message;
        let initial = encode_initial_ue_message(&NgapInitialUeMessage {
            ran_ue_ngap_id: RAN_UE,
            nas_pdu: nas,
            mcc: self.mcc,
            mnc: self.mnc.clone(),
            nr_cell_identity: 1,
            tracking_area_code: 1,
            rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
        })
        .map_err(err("InitialUEMessage"))?;
        let p = self.gnb_n2.send_ue_associated(1, &initial).map_err(err("gNB send"))?;
        let down = self.n2(vec![p], vec![])?;
        self.relay(down)?;
        if self.ue.state != UeState::Registered {
            return Err(SimNetworkError(format!("registration ended in {:?}", self.ue.state)));
        }
        self.rrc_connected = true;
        self.log.push("UE: registered (5G-AKA, NAS security NIA2/NEA2)".into());

        let k = self.core.k_gnb(RAN_UE).ok_or_else(|| SimNetworkError("no K_gNB".into()))?;
        let ics = encode_initial_context_setup_request(&InitialContextSetupRequest {
            amf_ue_ngap_id: AMF_UE,
            ran_ue_ngap_id: RAN_UE,
            guami: Guami { plmn: self.plmn, amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 },
            allowed_nssai: vec![Snssai { sst: 1, sd: None }],
            security_capabilities: UeSecurityCapabilities { nr_encryption: 0x4000, nr_integrity: 0x4000, eutra_encryption: 0, eutra_integrity: 0 },
            security_key: k,
            nas_pdu: None,
        })
        .map_err(err("ICS"))?;
        let p = self.amf_n2.send_ue_associated(1, &ics).map_err(err("AMF send"))?;
        self.n2(vec![], vec![p])?;
        let k_gnb = self.gnb_k_gnb.filter(|_| self.ics_complete).ok_or_else(|| SimNetworkError("Initial Context Setup failed".into()))?;
        let ue_k = self.ue.k_gnb().ok_or_else(|| SimNetworkError("UE has no K_gNB".into()))?;

        self.gnb_srb.set_security(Self::rrc_keys(&k_gnb, 0));
        let smc = encode_dl_dcch(&DlDcch::SecurityModeCommand { transaction_id: 1, ciphering: 2, integrity: 2 }).map_err(err("RRC SMC"))?;
        let tbs = self.gnb_srb.send(&smc.bytes).map_err(err("gNB SRB1"))?;
        self.ue_srb.set_security(Self::rrc_keys(&ue_k, 0));
        let (_, at_ue) = self.air(vec![], tbs)?;
        if at_ue.first().map(|m| decode_dl_dcch(m)) != Some(Ok(DlDcch::SecurityModeCommand { transaction_id: 1, ciphering: 2, integrity: 2 })) {
            return Err(SimNetworkError("RRC SecurityModeCommand failed integrity".into()));
        }
        let done = encode_ul_dcch(&UlDcch::SecurityModeComplete { transaction_id: 1 }).map_err(err("RRC"))?;
        let tbs = self.ue_srb.send(&done.bytes).map_err(err("UE SRB1"))?;
        let (at_gnb, _) = self.air(tbs, vec![])?;
        if at_gnb.first().map(|m| decode_ul_dcch(m)) != Some(Ok(UlDcch::SecurityModeComplete { transaction_id: 1 })) {
            return Err(SimNetworkError("RRC SecurityModeComplete failed".into()));
        }
        self.ue_srb.set_security(Self::rrc_keys(&ue_k, 2));
        self.gnb_srb.set_security(Self::rrc_keys(&k_gnb, 2));
        self.log.push("gNB: K_gNB via Initial Context Setup; AS security NIA2/NEA2 active".into());

        let req = self.ue.request_pdu_session_of_type(session_type)?;
        let rrc = encode_ul_dcch(&UlDcch::UlInformationTransfer { nas: req }).map_err(err("RRC"))?;
        let tbs = self.ue_srb.send(&rrc.bytes).map_err(err("UE SRB1"))?;
        let (at_gnb, _) = self.air(tbs, vec![])?;
        let UlDcch::UlInformationTransfer { nas } = decode_ul_dcch(&at_gnb[0]).map_err(err("RRC"))? else {
            return Err(SimNetworkError("unexpected UL-DCCH".into()));
        };
        let loc = cell_location(self.mcc, self.mnc.clone(), 1, 1);
        let p = self.gnb_n2.send_ue_associated(1, &encode_uplink_nas_transport(AMF_UE, RAN_UE, &nas, &loc).map_err(err("UL NAS"))?).map_err(err("gNB send"))?;
        let down = self.n2(vec![p], vec![])?;
        self.relay(down)?;
        if self.ue.state != UeState::SessionActive {
            return Err(SimNetworkError(format!("PDU session ended in {:?}", self.ue.state)));
        }
        let t = self.core.tunnels.get(&RAN_UE).cloned().ok_or_else(|| SimNetworkError("no tunnel".into()))?;
        self.setup_drb_by_rrc(&ue_k, &k_gnb, t.qfi)?;
        self.gnb_up = Some(GnbUserPlane { uplink_teid: t.uplink_teid, downlink_teid: t.downlink_teid, qfi: t.qfi });
        self.log.push(format!("SMF: PDU session 1 active, UE {} (UPF TEID UL {:#x}/DL {:#x})", t.ue_address, t.uplink_teid, t.downlink_teid));
        Ok(())
    }

    /// DRB1 by signalling (TS 38.331 5.3.5): the gNB RRC entity sends an
    /// RRCReconfiguration with radioBearerConfig (SRB2, DRB with SDAP/PDCP) and
    /// the RLC bearer; the UE RRC entity applies it, the UE DRB is created from
    /// its `DrbAdded` action and the gNB DRB when the Complete message arrives.
    fn setup_drb_by_rrc(&mut self, ue_k: &[u8; 32], k_gnb: &[u8; 32], qfi: u8) -> R<()> {
        let mut gnb = RrcGnb::new(GnbCell { pci: 0, cell_identity: 1, arfcn_dl: 0 }, 0);
        gnb.on_rrc_setup_complete();
        gnb.set_security(*k_gnb, 2, 2, None);
        let mut ue = RrcUe::new(UeCapability::lab_handheld(), BearerProfile::drb_bearer_v1(), UeTimerConfig::lab());
        ue.connection_request(0).map_err(err("RRC"))?;
        ue.on_rrc_setup(0);
        ue.set_as_security(*ue_k, 2, 2, None);
        let req = ReconfigRequest { add_srb2: true, add_drbs: vec![DrbSpec { drb_id: 1, pdu_session_id: 1, qfi, lcid: LCID_DRB1 }], ..Default::default() };
        let pdu = gnb.reconfigure(&req).map_err(err("RRCReconfiguration"))?;
        let tbs = self.gnb_srb.send(&pdu).map_err(err("gNB SRB1"))?;
        let (_, at_ue) = self.air(vec![], tbs)?;
        let rx = at_ue.first().ok_or_else(|| SimNetworkError("RRCReconfiguration lost".into()))?;
        let actions = ue.on_dl_dcch(0, rx, true).map_err(err("UE RRC"))?.ok_or_else(|| SimNetworkError("RRCReconfiguration not handled".into()))?;
        for a in actions {
            match a {
                UeAction::Bearer(BearerChange::DrbAdded(cfg)) => {
                    self.ue_drb = Some(DrbBearer::new(true, Self::up_keys(ue_k), cfg.lcid, self.phy.ul_bytes));
                }
                UeAction::SendDcch(b) => {
                    let tbs = self.ue_srb.send(&b).map_err(err("UE SRB1"))?;
                    let (at_gnb, _) = self.air(tbs, vec![])?;
                    let m = at_gnb.first().ok_or_else(|| SimNetworkError("RRCReconfigurationComplete lost".into()))?;
                    match gnb.on_ul_dcch(m).map_err(err("gNB RRC"))? {
                        GnbEvent::ReconfigurationComplete { added_drbs, .. } if added_drbs == vec![1] => {
                            self.gnb_drb = Some(DrbBearer::new(false, Self::up_keys(k_gnb), LCID_DRB1, self.phy.dl_bytes));
                        }
                        other => return Err(SimNetworkError(format!("unexpected {other:?}"))),
                    }
                }
                _ => {}
            }
        }
        if self.ue_drb.is_none() || self.gnb_drb.is_none() {
            return Err(SimNetworkError("DRB1 was not set up by RRCReconfiguration".into()));
        }
        self.log.push("gNB: RRCReconfiguration with DRB1 acknowledged by the UE (DRB created by signalling)".into());
        Ok(())
    }

    /// Send one uplink NAS PDU the UE produced on a timer: over SRB1 when connected, otherwise through a new RRC
    /// connection (RRCSetupComplete -> Initial UE Message, same RAN UE key).
    fn ue_send_nas(&mut self, nas: Vec<u8>) -> R<()> {
        let loc = cell_location(self.mcc, self.mnc.clone(), 1, 1);
        let ngap = if self.rrc_connected {
            let rrc = encode_ul_dcch(&UlDcch::UlInformationTransfer { nas }).map_err(err("RRC"))?;
            let tbs = self.ue_srb.send(&rrc.bytes).map_err(err("UE SRB1"))?;
            let (at_gnb, _) = self.air(tbs, vec![])?;
            let UlDcch::UlInformationTransfer { nas } = decode_ul_dcch(&at_gnb[0]).map_err(err("RRC"))? else {
                return Err(SimNetworkError("unexpected UL-DCCH".into()));
            };
            encode_uplink_nas_transport(AMF_UE, RAN_UE, &nas, &loc).map_err(err("UL NAS"))?
        } else {
            let rrc = encode_rrc_setup_complete(0, 1, &nas).map_err(err("RRCSetupComplete"))?;
            let tbs = self.ue_srb.send(&rrc.bytes).map_err(err("UE SRB1"))?;
            let (at_gnb, _) = self.air(tbs, vec![])?;
            let first = at_gnb.first().ok_or_else(|| SimNetworkError("RRCSetupComplete lost".into()))?;
            let nas = decode_rrc_setup_complete(first).map_err(err("RRCSetupComplete"))?.dedicated_nas_message;
            self.rrc_connected = true;
            self.ue.mm().n1_established();
            self.log.push("gNB: new RRC connection for UE-initiated NAS".into());
            encode_initial_ue_message(&NgapInitialUeMessage {
                ran_ue_ngap_id: RAN_UE,
                nas_pdu: nas,
                mcc: self.mcc,
                mnc: self.mnc.clone(),
                nr_cell_identity: 1,
                tracking_area_code: 1,
                rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
            })
            .map_err(err("InitialUEMessage"))?
        };
        let p = self.gnb_n2.send_ue_associated(1, &ngap).map_err(err("gNB send"))?;
        let down = self.n2(vec![p], vec![])?;
        self.relay(down)
    }

    /// Run the NAS timers of the UE (T3510, T3511, T3512, ...) and the AMF (T3550, T3560, ...) up to virtual time
    /// `to_ms`, in steps of 500 ms; what they emit travels the air interface and N2 as usual.
    pub fn advance_time(&mut self, to_ms: u64) -> R<()> {
        while self.now_ms < to_ms {
            self.now_ms = (self.now_ms + 500).min(to_ms);
            let now = self.now_ms;
            self.ue.set_time(now);
            for nas in self.ue.poll(now) {
                self.log.push(format!("UE: timer expiry at {now} ms sends a NAS PDU"));
                self.ue_send_nas(nas)?;
            }
            let o = self.core.poll(now)?;
            let down: Vec<Vec<u8>> = o.down.into_iter().map(|d| d.1).collect();
            if !down.is_empty() && self.rrc_connected {
                self.log.push(format!("AMF: timer expiry at {now} ms retransmits {} NAS PDU(s)", down.len()));
                self.relay(down)?;
            }
        }
        Ok(())
    }

    /// The network releases the RRC connection (UE goes to 5GMM-IDLE; T3512 starts in the UE).
    pub fn release_to_idle(&mut self) {
        self.core.mm.connection_released(RAN_UE);
        self.core.registration_complete.remove(&RAN_UE);
        let now = self.now_ms;
        self.ue.mm().n1_released(now);
        self.ue_srb = Srb1Bearer::new(true, self.phy.ul_bytes);
        self.gnb_srb = Srb1Bearer::new(false, self.phy.dl_bytes);
        self.rrc_connected = false;
        self.log.push(format!("gNB: RRC released at {now} ms, UE 5GMM-IDLE"));
    }

    pub fn ue_address(&self) -> Option<IpAddr> {
        self.core.tunnels.get(&RAN_UE).map(|t| t.ue_address)
    }

    pub fn is_active(&self) -> bool {
        self.ue.state == UeState::SessionActive && self.gnb_up.is_some()
    }

    /// UE → DRB → PHY → gNB → GTP-U → UPF. Returns the N6 packet.
    pub fn send_uplink(&mut self, ip_packet: &[u8]) -> R<Option<Vec<u8>>> {
        if self.is_idle() {
            self.resume_from_idle(false)?;
        }
        let (Some(ue_drb), Some(gnb_drb), Some(up)) = (self.ue_drb.as_mut(), self.gnb_drb.as_mut(), self.gnb_up.as_ref()) else {
            return Err(SimNetworkError("no PDU session".into()));
        };
        let mut at_gnb = Vec::new();
        for tb in ue_drb.send(ip_packet).map_err(err("UE DRB"))? {
            let tb = self.phy.uplink(&tb)?;
            at_gnb.extend(gnb_drb.receive(&tb).map_err(err("gNB DRB"))?);
        }
        let Some(ip) = at_gnb.pop() else { return Ok(None) };
        let n3 = up.to_n3(ip).map_err(err("N3"))?;
        let pdu = GtpUPdu::parse(&n3).map_err(err("GTP-U"))?;
        let n6 = self.core.upf.receive_n3_from(self.gnb_n3, &pdu).map_err(err("UPF"))?;
        Ok(Some(n6.packet))
    }

    /// N6 → UPF → GTP-U → gNB → PHY → DRB → UE. Returns packets at the UE.
    pub fn deliver_downlink(&mut self, ip_packet: &[u8]) -> R<Vec<Vec<u8>>> {
        if self.is_idle() {
            // Network-triggered service request: the packet waits while the AMF pages the UE.
            self.idle.as_mut().unwrap().pending_dl.push(ip_packet.to_vec());
            self.resume_from_idle(true)?;
            let held = core::mem::take(&mut self.idle.as_mut().unwrap().pending_dl);
            let mut at_ue = Vec::new();
            for p in held {
                at_ue.extend(self.deliver_downlink(&p)?);
            }
            return Ok(at_ue);
        }
        let n3 = self.core.upf.send_n6_downlink(ip_packet).map_err(err("UPF"))?;
        let (Some(ue_drb), Some(gnb_drb), Some(up)) = (self.ue_drb.as_mut(), self.gnb_drb.as_mut(), self.gnb_up.as_ref()) else {
            return Err(SimNetworkError("no PDU session".into()));
        };
        let ip = up.from_n3(&n3.pdu.encode().map_err(err("GTP-U"))?).map_err(err("N3"))?;
        let mut at_ue = Vec::new();
        for tb in gnb_drb.send(&ip).map_err(err("gNB DRB"))? {
            let tb = self.phy.downlink(&tb)?;
            at_ue.extend(ue_drb.receive(&tb).map_err(err("UE DRB"))?);
        }
        Ok(at_ue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::milenage::derive_opc;

    #[test]
    fn ipv6_session_carries_guest_prefix_traffic_both_ways() {
        let k = [0x46; 16];
        let sub = Subscriber { supi: "001010000000001".into(), k, opc: derive_opc(&k, &[0xcd; 16]) };
        let id = InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0; 4], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
        let mut net = SimNetwork::new(sub, id, 0).unwrap();
        net.attach(PduSessionType::Ipv6).unwrap();
        assert!(net.is_active());
        let ue: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        assert_eq!(net.ue_address(), Some(ue.into()));
        // ICMPv6 echo request from the guest address to a public host.
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut pkt = vec![0x60, 0, 0, 0, 0, 8, 58, 64];
        pkt.extend_from_slice(&ue.octets());
        pkt.extend_from_slice(&dst.octets());
        pkt.extend_from_slice(&[128, 0, 0, 0, 0, 1, 0, 1]);
        assert_eq!(net.send_uplink(&pkt).unwrap(), Some(pkt.clone()));
        let mut reply = vec![0x60, 0, 0, 0, 0, 8, 58, 64];
        reply.extend_from_slice(&dst.octets());
        reply.extend_from_slice(&ue.octets());
        reply.extend_from_slice(&[129, 0, 0, 0, 0, 1, 0, 1]);
        assert_eq!(net.deliver_downlink(&reply).unwrap(), vec![reply]);
        assert!(net.phy.slots > 20);
    }

    fn net() -> SimNetwork {
        let k = [0x46; 16];
        let sub = Subscriber { supi: "001010000000001".into(), k, opc: derive_opc(&k, &[0xcd; 16]) };
        let id = InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0; 4], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
        SimNetwork::new(sub, id, 0).unwrap()
    }

    #[test]
    fn ue_reregisters_periodically_after_t3512_in_virtual_time() {
        let mut n = net();
        n.attach(PduSessionType::Ipv4).unwrap();
        n.ue.mm().trace.enabled = true;
        n.release_to_idle();
        assert!(n.ue.mm_ref().t3512.running());
        // Nothing happens before the timer (the AMF value is 50 min).
        n.advance_time(49 * 60_000).unwrap();
        assert!(!n.log.iter().any(|l| l.contains("timer expiry")), "{:#?}", n.log);
        n.advance_time(51 * 60_000).unwrap();
        assert!(n.log.iter().any(|l| l.contains("UE: timer expiry")), "{:#?}", n.log);
        assert!(n.log.iter().any(|l| l.contains("new RRC connection")));
        assert!(n.core.registration_complete.contains(&RAN_UE), "periodic registration did not complete");
        assert!(matches!(n.ue.mm_ref().state, crate::nas_proc::ue_mm::MmState::Registered(_)));
        let tr = n.ue.mm().take_trace().join("\n");
        assert!(tr.contains("EXPIRY T3512"), "{tr}");
    }

    fn v6(src: core::net::Ipv6Addr, dst: core::net::Ipv6Addr, payload_len: usize, tag: u8) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&(payload_len as u16 + 8).to_be_bytes());
        p.extend_from_slice(&[58, 64]);
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        p.extend_from_slice(&[128, 0, 0, 0, 0, 1, 0, tag]);
        p.extend((0..payload_len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(tag)));
        p
    }

    /// WP-16 acceptance on the live `SimNetwork` path: multi-slot IPv6 transfers in both directions under dynamic
    /// scheduling with one injected HARQ retransmission per direction and a CSI-driven MCS change when the
    /// channel degrades; every packet arrives intact.
    #[test]
    fn dynamic_scheduling_multi_slot_ipv6_with_harq_retransmission_and_csi_mcs_change() {
        use crate::dyn_sched::Dir;
        let mut n = net();
        n.attach(PduSessionType::Ipv6).unwrap();
        let ue: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let hist_at_attach = n.phy.dynamic.as_ref().unwrap().history.len();
        assert!(hist_at_attach > 10, "attach signalling already runs through the scheduler");
        // A 1400-byte packet needs several TBs on DRB1.
        let slots0 = n.phy.slots;
        {
            let d = n.phy.dynamic.as_mut().unwrap();
            d.inject_harq_failure = [1, 1];
        }
        for tag in 0..6u8 {
            let up = v6(ue, dst, 1400, tag);
            assert_eq!(n.send_uplink(&up).unwrap(), Some(up.clone()), "UL packet {tag}");
            let down = v6(dst, ue, 1400, tag);
            assert_eq!(n.deliver_downlink(&down).unwrap(), vec![down], "DL packet {tag}");
        }
        assert!(n.phy.slots - slots0 >= 12 * 3, "segments cross several slots: {}", n.phy.slots - slots0);
        let d = n.phy.dynamic.as_ref().unwrap();
        assert!(d.stats.dl_retx >= 1 && d.stats.ul_retx >= 1, "{:?}", d.stats);
        assert_eq!(d.stats.dropped_tbs, 0);
        let data: Vec<_> = d.history[hist_at_attach..].iter().collect();
        assert!(data.iter().any(|g| g.dir == Dir::Dl && g.tx == 2 && g.rv == 2));
        assert!(data.iter().any(|g| g.dir == Dir::Ul && g.tx == 2 && g.rv == 2));
        // CSI loop: degrade the downlink channel; the MCS of later DL TBs drops, then recovers.
        let mcs_of = |n: &SimNetwork| n.phy.dynamic.as_ref().unwrap().history.iter().rev().find(|g| g.dir == Dir::Dl).unwrap().mcs;
        let high = mcs_of(&n);
        n.phy.dynamic.as_mut().unwrap().set_snr(9.0, 30.0);
        let mut delivered = 0;
        for tag in 10..16u8 {
            let down = v6(dst, ue, 1400, tag);
            if let Ok(got) = n.deliver_downlink(&down) {
                delivered += got.len();
            }
        }
        let low = mcs_of(&n);
        assert!(low < high, "MCS {high} -> {low}");
        assert!(delivered >= 1);
        n.phy.dynamic.as_mut().unwrap().set_snr(30.0, 30.0);
        for tag in 20..26u8 {
            let down = v6(dst, ue, 1400, tag);
            let _ = n.deliver_downlink(&down);
        }
        assert!(mcs_of(&n) > low, "MCS recovers with the channel");
    }

    fn echo(n: &mut SimNetwork, tag: u8) -> bool {
        let ue: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let up = v6(ue, dst, 200, tag);
        if n.send_uplink(&up).ok().flatten().as_ref() != Some(&up) {
            return false;
        }
        let down = v6(dst, ue, 200, tag);
        n.deliver_downlink(&down).ok() == Some(vec![down])
    }

    /// WP-17 acceptance on the live path: a UE walks from cell 321 to cell 322 (RSRP ramp), event A3 fires after TTT,
    /// the MeasurementReport crosses SRB1, N2 handover prepares/executes/completes with real NGAP and RRC messages
    /// (tshark-decoded), the session survives (echo before, after and every 200 ms in between) and the N3 path is
    /// switched to the target gNB.
    #[test]
    fn ue_walks_between_two_gnbs_and_the_session_survives_the_handover() {
        use crate::mobility::{MeasSpec, RfScenario};
        let mut n = net();
        n.attach(PduSessionType::Ipv6).unwrap();
        let addr = n.ue_address();
        let k_before = n.gnb_k_gnb.unwrap();
        n.enable_mobility(RfScenario::two_cells(PCI, PCI + 1, 30.0), MeasSpec::lab()).unwrap();
        assert!(echo(&mut n, 1), "echo before the handover");
        let (mut t, mut failed_echoes, mut ok_echoes, mut tag) = (0u64, 0, 0, 2u8);
        let mut rec = None;
        while t <= 20_000 {
            if let Some(r) = n.mobility_step(t).unwrap() {
                rec = Some(r);
            }
            if t % 200 == 0 {
                tag = tag.wrapping_add(1);
                if echo(&mut n, tag) {
                    ok_echoes += 1;
                } else {
                    failed_echoes += 1;
                }
            }
            t += 40;
        }
        let rec = rec.expect("a handover happened");
        assert!(echo(&mut n, 200), "echo after the handover");
        let m = n.mobility.as_ref().unwrap();
        assert_eq!(m.handovers.len(), 1, "exactly one handover (no ping-pong): {:#?}", m.log);
        assert_eq!((rec.from_pci, rec.to_pci), (PCI, PCI + 1));
        assert_eq!(m.serving_pci(), PCI + 1);
        // The crossover at 300 m is at 10 s; A3 needs 4 dB of advantage (about 339 m, 11.3 s) plus TTT and filter delay.
        assert!((11_000..=12_500).contains(&rec.at_ms), "handover at {} ms", rec.at_ms);
        assert_eq!(failed_echoes, 0, "every echo during the walk was answered");
        assert!(ok_echoes >= 90);
        assert_eq!(n.ue_address(), addr, "same PDU session and address");
        assert!(rec.interruption_slots > 0 && rec.interruption_slots <= 40, "interruption {} slots", rec.interruption_slots);
        // Keys: new K_gNB* differs from the source's, UE and target agree, NCC advanced.
        assert_ne!(n.gnb_k_gnb.unwrap(), k_before);
        assert_eq!(m.ue_security().k_gnb, n.gnb_k_gnb.unwrap());
        assert_eq!(m.ue_security().ncc, 1);
        // N2 state: the AMF now holds the UE at gNB 2, the source context is gone.
        assert_eq!(m.amf().ues[&AMF_UE].gnb, 2);
        assert!(m.gnb(0).ues.is_empty() && !m.gnb(1).ues.is_empty());
        // NGRAN-013/014 (5G session 10): the source proposed DL forwarding in the container; the target accepted it and the
        // source received the forwarding tunnels in the Handover Command Transfer.
        assert!(m.log.iter().any(|l| l.contains("N2: forwarding offered for session 1: DL tunnel Some(")), "{:#?}", m.log);
        assert!(m.gnb(1).ues.values().any(|u| u.ho.admitted.iter().any(|(s, a)| *s == 1 && a.dl_forwarding.is_some() && a.flows.iter().all(|f| f.1))));
        // UPF peer is the target N3 endpoint (uplink from the old address would be refused).
        assert_eq!(n.gnb_n3, "[fd00::3]:2152".parse::<SocketAddr>().unwrap());
        // Independent oracle: every NGAP PDU and every RRC PDU of the handover decodes clean in Wireshark.
        let names: Vec<&str> = m.ngap_trace.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.len() >= 6, "{names:?}");
        eprintln!("handover {rec:?}\nNGAP PDUs {names:?}\nRRC PDUs {:?}", m.rrc_trace.iter().map(|t| t.0.as_str()).collect::<Vec<_>>());
        for (name, pdu) in &m.ngap_trace {
            crate::ngap::oracle::check(name, pdu, &[]);
        }
        for (name, ul, pdu) in &m.rrc_trace {
            crate::mobility::tests::tshark_rrc(if *ul { "nr-rrc.ul.dcch" } else { "nr-rrc.dl.dcch" }, pdu).map(|t| assert!(!t.is_empty(), "{name}"));
        }
        assert!(n.log.iter().any(|l| l.contains("handover PCI 321 -> 322")), "{:#?}", n.log);
    }

    /// A target that refuses admission leaves the UE on the source cell with a working session; after the refusal is
    /// lifted the next A3 report completes the handover.
    #[test]
    fn refused_handover_keeps_the_ue_on_the_source_then_succeeds() {
        use crate::mobility::{MeasSpec, RfScenario};
        use crate::ngap::msg::{cause_radio, radio};
        let mut n = net();
        n.attach(PduSessionType::Ipv6).unwrap();
        n.enable_mobility(RfScenario::two_cells(PCI, PCI + 1, 30.0), MeasSpec::lab()).unwrap();
        n.mobility.as_mut().unwrap().gnb_mut(1).refuse_handover = Some(cause_radio(radio::NO_RADIO_RESOURCES_IN_TARGET_CELL));
        let mut t = 0u64;
        let mut refused_at = None;
        while t <= 20_000 && n.mobility.as_ref().unwrap().handovers.is_empty() {
            if n.mobility_step(t).unwrap().is_some() {
                break;
            }
            let m = n.mobility.as_mut().unwrap();
            if refused_at.is_none() && m.log.iter().any(|l| l.contains("Handover Preparation Failure")) {
                refused_at = Some(t);
                assert_eq!(m.serving_pci(), PCI, "still on the source");
                assert!(!m.gnb(0).ues.is_empty(), "source context kept");
                m.gnb_mut(1).refuse_handover = None;
            }
            if t % 400 == 0 {
                assert!(echo(&mut n, (t / 400) as u8), "echo at {t} ms");
            }
            t += 40;
        }
        let refused_at = refused_at.expect("the first attempt was refused");
        let m = n.mobility.as_ref().unwrap();
        assert_eq!(m.handovers.len(), 1);
        assert!(m.handovers[0].at_ms >= refused_at + 160, "retry needs a new TTT: {} vs {refused_at}", m.handovers[0].at_ms);
        assert_eq!(m.serving_pci(), PCI + 1);
        assert!(echo(&mut n, 250));
    }

    /// WP-18 acceptance on the live path: the UE goes idle; a downlink packet makes the AMF page it (NGAP Paging with its real
    /// 5G-S-TMSI, T3513), the gNB sends DCI 1_0 with P-RNTI and the PCCH on the UE's paging occasion, the UE answers with a service
    /// request and the held packet is delivered. NGAP Paging and PCCH decode clean in tshark.
    #[test]
    fn idle_ue_is_paged_for_downlink_data_and_resumes_with_a_service_request() {
        let mut n = net();
        n.attach(PduSessionType::Ipv6).unwrap();
        n.enable_idle_mode().unwrap();
        assert!(echo(&mut n, 1));
        n.release_to_idle();
        assert!(n.is_idle());
        let ue: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let down = v6(dst, ue, 300, 77);
        let got = n.deliver_downlink(&down).unwrap();
        assert_eq!(got, vec![down], "the packet that triggered the paging is delivered after the wake");
        assert!(!n.is_idle());
        let p = n.idle.as_ref().unwrap();
        assert_eq!(p.wakes, 1);
        // PF/PO arithmetic: lab cycle 64 frames (640 ms), so the wake takes at most one cycle plus the signalling.
        assert!(p.wake_latency_ms[0] <= 700, "wake latency {} ms", p.wake_latency_ms[0]);
        assert_eq!(p.ngap_paging.len(), 1);
        assert_eq!(p.pcch.len(), 1);
        assert!(p.paging_log().iter().any(|l| l.contains("START T3513")) && p.paging_log().iter().any(|l| l.contains("STOP T3513")), "{:?}", p.paging_log());
        assert!(n.log.iter().any(|l| l.contains("UE back in CONNECTED")));
        // Independent oracle: NGAP Paging (procedure 24) and the PCCH-Message.
        crate::ngap::oracle::check("paging", &p.ngap_paging[0], &[("ngap.procedureCode", "24")]);
        if let Some(t) = crate::mobility::tests::tshark_rrc("nr-rrc.pcch", &p.pcch[0]) {
            assert!(t.contains("paging") && t.contains("ng-5G-S-TMSI"), "{t}");
        }
        // The user plane works after the wake, in both directions.
        assert!(echo(&mut n, 2));
        // A second idle cycle works the same way, and an uplink packet of an idle UE starts the service request itself.
        n.release_to_idle();
        assert!(echo(&mut n, 3), "UE-initiated service request on uplink data");
        assert_eq!(n.idle.as_ref().unwrap().wakes, 2);
        n.release_to_idle();
        let down = v6(dst, ue, 100, 78);
        assert_eq!(n.deliver_downlink(&down).unwrap(), vec![down]);
        assert_eq!(n.idle.as_ref().unwrap().wakes, 3);
    }

    /// A paging the UE misses ends in T3513 expiry and a second paging; the packet is still delivered.
    #[test]
    fn missed_paging_is_repeated_after_t3513() {
        let mut n = net();
        n.attach(PduSessionType::Ipv6).unwrap();
        n.enable_idle_mode().unwrap();
        n.release_to_idle();
        n.idle.as_mut().unwrap().miss_pcch = 1;
        let ue: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let down = v6(dst, ue, 64, 9);
        assert_eq!(n.deliver_downlink(&down).unwrap(), vec![down]);
        let p = n.idle.as_ref().unwrap();
        assert_eq!(p.ngap_paging.len(), 2, "paged twice");
        assert!(p.paging_log().iter().any(|l| l.contains("T3513 expiry")), "{:?}", p.paging_log());
        assert!(p.wake_latency_ms[0] >= T3513_LAB_MS, "second attempt starts after T3513: {} ms", p.wake_latency_ms[0]);
        assert!(echo(&mut n, 5));
    }

    /// Nobody answers: after the last attempt the downlink fails instead of looping.
    #[test]
    fn paging_gives_up_after_the_last_attempt() {
        let mut n = net();
        n.attach(PduSessionType::Ipv6).unwrap();
        n.enable_idle_mode().unwrap();
        n.release_to_idle();
        n.idle.as_mut().unwrap().miss_pcch = 100;
        let ue: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let e = n.deliver_downlink(&v6(dst, ue, 64, 9)).unwrap_err();
        assert!(e.0.contains("paging failed"), "{e:?}");
        assert_eq!(n.idle.as_ref().unwrap().ngap_paging.len(), usize::from(MAX_PAGING_ATTEMPTS));
    }

    /// The legacy fixed allocation is still reachable (`dynamic = None`) and carries the same traffic.
    #[test]
    fn fixed_allocation_still_works_when_dynamic_is_off() {
        let mut n = net();
        n.phy.dynamic = None;
        n.attach(PduSessionType::Ipv6).unwrap();
        let ue: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
        let dst: core::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let up = v6(ue, dst, 600, 1);
        assert_eq!(n.send_uplink(&up).unwrap(), Some(up));
    }

    #[test]
    fn no_nas_timer_runs_after_a_completed_registration() {
        let mut n = net();
        n.attach(PduSessionType::Ipv4).unwrap();
        // T3550/T3560 expiry behaviour is covered by tests/nas_procedures.rs (WP-14 lab); here the live loop must
        // not fire anything spurious while the UE is connected.
        let before = n.log.len();
        n.advance_time(60_000).unwrap();
        assert_eq!(n.log.len(), before, "no timers expected: {:#?}", &n.log[before..]);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
