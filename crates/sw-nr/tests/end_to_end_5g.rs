//! UE ↔ gNB ↔ AMF/SMF/UPF end to end, with the radio bearer in the loop.
//!
//! UE NAS rides RRC (RRCSetupComplete, then DL/ULInformationTransfer) over a
//! stateful SRB1 (PDCP + RLC AM + MAC LCID 1) in fixed-size transport
//! blocks; the gNB relays NAS to and from the AMF over SCTP/NGAP. After NAS
//! registration the gNB activates AS security with RRC SecurityModeCommand
//! using K_RRCint/K_RRCenc derived from K_gNB, and the PDU session NAS then
//! runs over the integrity-protected and ciphered SRB1. Finally a user IP
//! packet crosses DRB1 (ciphered with K_UPenc) to the gNB, is tunnelled
//! over N3 to the UPF and out to N6, and the reply returns the same way.
//!
//! Every transport block crosses the NR PHY: UL-SCH/DL-SCH CRC, LDPC,
//! rate matching, C-RNTI scrambling, QPSK, DM-RS, and OFDM to IQ samples and
//! back (`Phy`). Not in this test: the room RF channel and O-RAN fronthaul
//! (used by the RACH examples), C-RNTI PDCCH search, MAC scheduling, HARQ,
//! and noise.

use core::net::{Ipv4Addr, SocketAddr};

use sw_nr::aka::{Subscriber, Usim};
use sw_nr::core5g::{Core, UeNas, UeState};
use sw_nr::drb_bearer::{DrbBearer, GnbUserPlane, LCID_DRB1};
use sw_nr::gtpu::GtpUPdu;
use sw_nr::kdf5g::{k_as, serving_network_name, AsKeyType};
use sw_nr::milenage::derive_opc;
use sw_nr::nas::InitialRegistrationIdentity;
use sw_nr::ng_link::{AmfN2, GnbN2};
use sw_nr::ngap::{encode_initial_ue_message, encode_plmn, NgapInitialUeMessage, RrcEstablishmentCause};
use sw_nr::ngap_context::{
    decode_initial_context_setup_request, decode_initial_context_setup_response, encode_initial_context_setup_request,
    encode_initial_context_setup_response, InitialContextSetupRequest, UeSecurityCapabilities,
};
use sw_nr::ngap_nas::{cell_location, decode_ngap_ue_message, encode_downlink_nas_transport, encode_uplink_nas_transport, NgapUeMessage};
use sw_nr::ngap_setup::{BroadcastPlmn, Guami, NgSetupRequest, NgSetupResponse, PagingDrx, Snssai, SupportedTa};
use sw_nr::pdcp::PdcpSecurity;
use sw_nr::phy::dci::RaRntiDciFields;
use sw_nr::phy::{
    decode_rrc_setup_complete, derive_n48_msg3_pusch_coding_profile_for_grant, derive_n48_ra_rnti_pdsch_coding_profile,
    encode_rrc_setup_complete, receive_n48_msg3_pusch_single_layer, receive_n48_ra_rnti_pdsch_transport_block,
    resolve_n48_ra_rnti_pdsch_allocation, transmit_n48_msg3_pusch_single_layer, transmit_n48_ra_rnti_pdsch_single_layer,
    CommonSubcarrierSpacing, Complex64, DmrsTypeAPosition, MasterInformationBlock, N48Msg3GrantSchedule,
    NormalizedMinSumConfig, OfdmConfig, OfdmSlotGrid, PdcchConfigSib1, Sib1PdschMappingType,
    N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER,
};
use sw_nr::rrc_dcch::{decode_dl_dcch, decode_ul_dcch, encode_dl_dcch, encode_ul_dcch, DlDcch, UlDcch};
use sw_nr::sctp::SctpInitChunk;
use sw_nr::srb1_bearer::Srb1Bearer;

const C_RNTI: u16 = 0x4601;
const PCI: u16 = 321;
const OFDM: OfdmConfig = OfdmConfig { numerology: 1, fft_size: 4096 };
const DECODER: NormalizedMinSumConfig = NormalizedMinSumConfig { max_iterations: 30, normalization: 0.8, llr_clip: 40.0 };

/// Physical layer for one UE: every transport block is LDPC-coded,
/// scrambled with the C-RNTI, QPSK-modulated with DM-RS, OFDM-modulated to
/// IQ, then demodulated, equalised, decoded, and CRC-checked.
/// UL uses PUSCH; DL uses PDSCH with a DCI 1_0-style allocation supplied
/// directly (no C-RNTI PDCCH search, no HARQ, noiseless channel).
struct Phy {
    mib: MasterInformationBlock,
    ul_grant: N48Msg3GrantSchedule,
    dl_dci: RaRntiDciFields,
    ul_bytes: usize,
    dl_bytes: usize,
    slots: usize,
}

impl Phy {
    fn new() -> Self {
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
        let ul = derive_n48_msg3_pusch_coding_profile_for_grant(ul_grant, false, 1, 1).unwrap();
        assert_eq!(ul.transport_block_size_bits % 8, 0);
        let dl_dci = RaRntiDciFields { coreset_zero_index: 0, start_rb: 0, length_rbs: 8, time_domain_assignment: 4, vrb_to_prb_mapping: 0, mcs: 9, tb_scaling: 0 };
        let alloc = resolve_n48_ra_rnti_pdsch_allocation(mib, 8, dl_dci, None).unwrap();
        let re = usize::from(alloc.symbol_count) * 12 - usize::from(alloc.dmrs_cdm_groups_without_data) * 6;
        let dl = derive_n48_ra_rnti_pdsch_coding_profile(dl_dci, re, usize::from(alloc.prb_count)).unwrap();
        assert_eq!(dl.transport_block_size_bits % 8, 0);
        Phy { mib, ul_grant, dl_dci, ul_bytes: ul.transport_block_size_bits / 8, dl_bytes: dl.transport_block_size_bits / 8, slots: 0 }
    }

    fn ul(&mut self, tb: &[u8]) -> Vec<u8> {
        assert_eq!(tb.len(), self.ul_bytes);
        self.slots += 1;
        let tx = transmit_n48_msg3_pusch_single_layer(tb, self.ul_grant, C_RNTI, PCI, &[2], 1, false, OFDM).unwrap();
        let grid = OfdmSlotGrid::demodulate(OFDM, usize::from(self.ul_grant.target_slot_in_frame % 2), &tx.iq_samples).unwrap();
        let rx = receive_n48_msg3_pusch_single_layer(&grid, self.ul_grant, C_RNTI, PCI, &[2], 1, false, 1.0e-3, DECODER).unwrap();
        assert!(rx.decoded.transport_block_crc_valid && rx.decoded.all_checks_pass());
        rx.transport_block
    }

    fn dl(&mut self, tb: &[u8]) -> Vec<u8> {
        assert_eq!(tb.len(), self.dl_bytes);
        self.slots += 1;
        let alloc = resolve_n48_ra_rnti_pdsch_allocation(self.mib, 8, self.dl_dci, None).unwrap();
        let mut grid = OfdmSlotGrid { config: OFDM, slot_in_subframe: 0, symbols: vec![vec![Complex64::ZERO; OFDM.fft_size]; 14] };
        transmit_n48_ra_rnti_pdsch_single_layer(
            &mut grid, 106 * 12, N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER, 0, self.dl_dci, alloc, C_RNTI, PCI, PCI, 0, 1.0, 1.0, tb,
        )
        .unwrap();
        let iq = grid.modulate().unwrap();
        let grid = OfdmSlotGrid::demodulate(OFDM, 0, &iq).unwrap();
        let rx = receive_n48_ra_rnti_pdsch_transport_block(&grid, self.mib, 8, 0, self.dl_dci, None, C_RNTI, PCI, PCI, 0, 1.0, 1.0, 1.0e-3, DECODER).unwrap();
        assert!(rx.decoded.transport_block_crc_valid);
        pack_bits(&rx.decoded.transport_block_bits)
    }
}

fn pack_bits(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | (b & 1))).collect()
}
const RAN_UE: u32 = 1;
const AMF_UE: u64 = 0x1_0001;

fn init(tag: u32, tsn: u32) -> SctpInitChunk {
    SctpInitChunk { initiate_tag: tag, advertised_receiver_window: 65_535, outbound_streams: 2, inbound_streams: 2, initial_tsn: tsn, parameters: vec![] }
}

struct World {
    gnb_n2: GnbN2,
    amf_n2: AmfN2,
    gnb_addr: SocketAddr,
    core: Core,
    ue: UeNas,
    ue_srb: Srb1Bearer,
    gnb_srb: Srb1Bearer,
    rand: u8,
    air_tbs: usize,
    phy: Phy,
    /// K_gNB as received by the gNB in NGAP Initial Context Setup.
    gnb_k_gnb: Option<[u8; 32]>,
    ics_complete: bool,
}

impl World {
    /// Carry TBs over the air both ways until quiet; returns RRC messages
    /// delivered at the gNB (uplink) and at the UE (downlink).
    fn air(&mut self, mut ul: Vec<Vec<u8>>, mut dl: Vec<Vec<u8>>) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let (mut at_gnb, mut at_ue) = (Vec::new(), Vec::new());
        for _ in 0..64 {
            for tb in ul.drain(..) {
                self.air_tbs += 1;
                let tb = self.phy.ul(&tb);
                let (d, r) = self.gnb_srb.receive(&tb).unwrap();
                at_gnb.extend(d);
                dl.extend(r);
            }
            for tb in dl.drain(..) {
                self.air_tbs += 1;
                let tb = self.phy.dl(&tb);
                let (d, r) = self.ue_srb.receive(&tb).unwrap();
                at_ue.extend(d);
                ul.extend(r);
            }
            if ul.is_empty() {
                return (at_gnb, at_ue);
            }
        }
        panic!("air interface did not settle");
    }

    /// N2: deliver SCTP packets both ways until quiet; returns NAS PDUs the
    /// AMF sent down for the UE.
    fn n2(&mut self, to_amf: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        self.n2_both(to_amf, Vec::new())
    }

    fn n2_both(&mut self, mut to_amf: Vec<Vec<u8>>, mut to_gnb: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let mut down = Vec::new();
        for _ in 0..64 {
            for p in to_amf.drain(..) {
                to_gnb.extend(self.amf_n2.receive(&p, self.gnb_addr, 100).unwrap());
            }
            for m in self.amf_n2.take_ue_messages() {
                let (ran, nas) = match decode_ngap_ue_message(&m.data) {
                    Ok(NgapUeMessage::InitialUe { ran_ue_ngap_id, nas_pdu }) => (ran_ue_ngap_id, nas_pdu),
                    Ok(NgapUeMessage::UplinkNas { ran_ue_ngap_id, nas_pdu, .. }) => (ran_ue_ngap_id, nas_pdu),
                    Ok(other) => panic!("{other:?}"),
                    Err(_) => {
                        assert_eq!(decode_initial_context_setup_response(&m.data).unwrap(), (AMF_UE, RAN_UE));
                        self.ics_complete = true;
                        continue;
                    }
                };
                self.rand += 1;
                if let Some(d) = self.core.uplink(ran, &nas, [self.rand; 16]).unwrap() {
                    let ngap = encode_downlink_nas_transport(AMF_UE, ran, &d).unwrap();
                    to_gnb.push(self.amf_n2.send_ue_associated(1, &ngap).unwrap());
                }
            }
            for p in to_gnb.drain(..) {
                to_amf.extend(self.gnb_n2.receive(&p).unwrap());
            }
            for m in self.gnb_n2.take_ue_messages() {
                match decode_ngap_ue_message(&m.data) {
                    Ok(NgapUeMessage::DownlinkNas { nas_pdu, .. }) => down.push(nas_pdu),
                    Ok(other) => panic!("{other:?}"),
                    Err(_) => {
                        let ics = decode_initial_context_setup_request(&m.data).unwrap();
                        assert_eq!(ics.security_capabilities.nr_integrity & 0x4000, 0x4000, "UE supports 128-NIA2");
                        self.gnb_k_gnb = Some(ics.security_key);
                        let resp = encode_initial_context_setup_response(ics.amf_ue_ngap_id, ics.ran_ue_ngap_id).unwrap();
                        to_amf.push(self.gnb_n2.send_ue_associated(1, &resp).unwrap());
                    }
                }
            }
            if to_amf.is_empty() && to_gnb.is_empty() {
                return down;
            }
        }
        panic!("N2 did not settle");
    }

    /// gNB relays NAS from the AMF to the UE over RRC/SRB1 and the UE's NAS
    /// replies back to the AMF, until the UE has nothing more to send.
    fn relay(&mut self, mut nas_down: Vec<Vec<u8>>) {
        let loc = cell_location([0, 0, 1], vec![0, 1], 1, 1);
        while let Some(nas) = nas_down.pop() {
            let rrc = encode_dl_dcch(&DlDcch::DlInformationTransfer { transaction_id: 0, nas }).unwrap();
            let tbs = self.gnb_srb.send(&rrc.bytes).unwrap();
            let (_, at_ue) = self.air(vec![], tbs);
            for rrc in at_ue {
                let DlDcch::DlInformationTransfer { nas, .. } = decode_dl_dcch(&rrc).unwrap() else { panic!() };
                if let Some(up) = self.ue.downlink(&nas).unwrap() {
                    let rrc = encode_ul_dcch(&UlDcch::UlInformationTransfer { nas: up }).unwrap();
                    let tbs = self.ue_srb.send(&rrc.bytes).unwrap();
                    let (at_gnb, _) = self.air(tbs, vec![]);
                    for rrc in at_gnb {
                        let UlDcch::UlInformationTransfer { nas } = decode_ul_dcch(&rrc).unwrap() else { panic!() };
                        let ngap = encode_uplink_nas_transport(AMF_UE, RAN_UE, &nas, &loc).unwrap();
                        let p = self.gnb_n2.send_ue_associated(1, &ngap).unwrap();
                        nas_down.extend(self.n2(vec![p]));
                    }
                }
            }
        }
    }
}

fn world() -> World {
    let plmn = encode_plmn([0, 0, 1], &[0, 1]).unwrap();
    let k = [0x46; 16];
    let sub = Subscriber { supi: "001010000000001".into(), k, opc: derive_opc(&k, &[0xcd; 16]) };
    let mut core = Core::new("001", "01", plmn, "[fd00::2]:2152".parse().unwrap());
    core.provision(sub.clone(), 0);
    let response = NgSetupResponse {
        amf_name: "sw-amf".into(),
        served_guamis: vec![Guami { plmn, amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 }],
        relative_amf_capacity: 255,
        plmn_support: vec![BroadcastPlmn { plmn, slices: vec![Snssai { sst: 1, sd: None }] }],
    };
    let phy = Phy::new();
    let identity = InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0; 4], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
    World {
        gnb_n2: GnbN2::new(40000, init(0x1111_2222, 7_000)).unwrap(),
        amf_n2: AmfN2::new([7; 32], init(0x3333_4444, 9_000), "[fd00::1]:38412".parse().unwrap(), response).unwrap(),
        gnb_addr: "[fd00::2]:40000".parse().unwrap(),
        core,
        ue: UeNas::new(identity, Usim::new(sub, 0, &serving_network_name("001", "01"))),
        ue_srb: Srb1Bearer::new(true, phy.ul_bytes),
        gnb_srb: Srb1Bearer::new(false, phy.dl_bytes),
        rand: 0,
        air_tbs: 0,
        phy,
        gnb_k_gnb: None,
        ics_complete: false,
    }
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

#[test]
fn ue_attaches_over_srb1_activates_as_security_and_sends_user_data() {
    let mut w = world();
    let p = w.gnb_n2.connect().unwrap();
    w.n2(vec![p]);
    let plmn = encode_plmn([0, 0, 1], &[0, 1]).unwrap();
    let setup = NgSetupRequest {
        plmn,
        gnb_id: 1,
        gnb_id_bits: 22,
        ran_node_name: Some("iron5g-gnb".into()),
        supported_tas: vec![SupportedTa { tac: [0, 0, 1], plmns: vec![BroadcastPlmn { plmn, slices: vec![Snssai { sst: 1, sd: None }] }] }],
        default_paging_drx: PagingDrx::V128,
    };
    let p = w.gnb_n2.send_ng_setup(&setup).unwrap();
    w.n2(vec![p]);

    // 1. RRCSetupComplete on SRB1 carries the Registration Request.
    let reg = w.ue.register().unwrap();
    let rrc = encode_rrc_setup_complete(0, 1, &reg).unwrap();
    let tbs = w.ue_srb.send(&rrc.bytes).unwrap();
    let (at_gnb, _) = w.air(tbs, vec![]);
    let nas = decode_rrc_setup_complete(&at_gnb[0]).unwrap().dedicated_nas_message;
    let initial = encode_initial_ue_message(&NgapInitialUeMessage {
        ran_ue_ngap_id: RAN_UE,
        nas_pdu: nas,
        mcc: [0, 0, 1],
        mnc: vec![0, 1],
        nr_cell_identity: 1,
        tracking_area_code: 1,
        rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
    })
    .unwrap();
    let p = w.gnb_n2.send_ue_associated(1, &initial).unwrap();
    let down = w.n2(vec![p]);

    // 2. NAS registration (5G-AKA, NAS SMC, Accept/Complete) over SRB1.
    w.relay(down);
    assert_eq!(w.ue.state, UeState::Registered);

    // 3. AS security: the AMF sends K_gNB to the gNB in NGAP Initial Context
    //    Setup; the UE derives the same K_gNB from its K_AMF. RRC
    //    SecurityModeCommand is integrity-protected, then ciphering starts.
    let ics = encode_initial_context_setup_request(&InitialContextSetupRequest {
        amf_ue_ngap_id: AMF_UE,
        ran_ue_ngap_id: RAN_UE,
        guami: Guami { plmn, amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 },
        allowed_nssai: vec![Snssai { sst: 1, sd: None }],
        security_capabilities: UeSecurityCapabilities { nr_encryption: 0x4000, nr_integrity: 0x4000, eutra_encryption: 0, eutra_integrity: 0 },
        security_key: w.core.k_gnb(RAN_UE).unwrap(),
        nas_pdu: None,
    })
    .unwrap();
    let p = w.amf_n2.send_ue_associated(1, &ics).unwrap();
    w.n2_both(vec![], vec![p]);
    assert!(w.ics_complete, "Initial Context Setup Response reached the AMF");
    let k_gnb = w.gnb_k_gnb.expect("gNB received K_gNB over NGAP");
    assert_eq!(w.ue.k_gnb(), Some(k_gnb));
    w.gnb_srb.set_security(rrc_keys(&k_gnb, 0));
    let smc = encode_dl_dcch(&DlDcch::SecurityModeCommand { transaction_id: 1, ciphering: 2, integrity: 2 }).unwrap();
    let tbs = w.gnb_srb.send(&smc.bytes).unwrap();
    w.ue_srb.set_security(rrc_keys(&w.ue.k_gnb().unwrap(), 0));
    let (_, at_ue) = w.air(vec![], tbs);
    assert_eq!(decode_dl_dcch(&at_ue[0]).unwrap(), DlDcch::SecurityModeCommand { transaction_id: 1, ciphering: 2, integrity: 2 });
    let done = encode_ul_dcch(&UlDcch::SecurityModeComplete { transaction_id: 1 }).unwrap();
    let tbs = w.ue_srb.send(&done.bytes).unwrap();
    let (at_gnb, _) = w.air(tbs, vec![]);
    assert_eq!(decode_ul_dcch(&at_gnb[0]).unwrap(), UlDcch::SecurityModeComplete { transaction_id: 1 });
    w.ue_srb.set_security(rrc_keys(&k_gnb, 2));
    w.gnb_srb.set_security(rrc_keys(&k_gnb, 2));

    // 4. PDU session over the AS-secured SRB1.
    let req = w.ue.request_pdu_session().unwrap();
    let rrc = encode_ul_dcch(&UlDcch::UlInformationTransfer { nas: req.clone() }).unwrap();
    let tbs = w.ue_srb.send(&rrc.bytes).unwrap();
    assert!(tbs.iter().all(|tb| !tb.windows(req.len()).any(|win| win == req.as_slice())), "NAS must not appear in clear on the air");
    let (at_gnb, _) = w.air(tbs, vec![]);
    let UlDcch::UlInformationTransfer { nas } = decode_ul_dcch(&at_gnb[0]).unwrap() else { panic!() };
    let loc = cell_location([0, 0, 1], vec![0, 1], 1, 1);
    let p = w.gnb_n2.send_ue_associated(1, &encode_uplink_nas_transport(AMF_UE, RAN_UE, &nas, &loc).unwrap()).unwrap();
    let down = w.n2(vec![p]);
    w.relay(down);
    assert_eq!(w.ue.state, UeState::SessionActive);
    let core::net::IpAddr::V4(ue_ip) = w.ue.address.unwrap() else { panic!("IPv4 session expected") };
    assert_eq!(ue_ip, Ipv4Addr::new(10, 45, 0, 2));
    assert_eq!(w.gnb_srb.unacknowledged() + w.ue_srb.unacknowledged(), 0);
    assert!(w.air_tbs > 20);

    // 5. User plane: DRB1 (PDCP ciphered with K_UPenc + RLC UM + MAC LCID 4)
    //    over the air, gNB GTP-U to the UPF (N3), out to N6, reply back down.
    let t = w.core.tunnels[&RAN_UE].clone();
    let up_keys = |k: &[u8; 32]| PdcpSecurity {
        ciphering: 2,
        integrity: 0,
        k_enc: k_as(k, AsKeyType::UpEncryption, 2),
        k_int: [0; 16],
        rb_identity: 1,
    };
    let mut ue_drb = DrbBearer::new(true, up_keys(&w.ue.k_gnb().unwrap()), LCID_DRB1, w.phy.ul_bytes);
    let mut gnb_drb = DrbBearer::new(false, up_keys(&k_gnb), LCID_DRB1, w.phy.dl_bytes);
    let gnb_up = GnbUserPlane { uplink_teid: t.uplink_teid, downlink_teid: t.downlink_teid, qfi: t.qfi };
    let gnb_n3: SocketAddr = "[fd00::2]:2152".parse().unwrap();

    let packet = ipv4_udp(ue_ip, Ipv4Addr::new(8, 8, 8, 8), b"ping over the DRB");
    let mut at_gnb = Vec::new();
    for tb in ue_drb.send(&packet).unwrap() {
        assert!(!tb.windows(4).any(|x| x == b"ping"), "user data must be ciphered on the air");
        let tb = w.phy.ul(&tb);
        at_gnb.extend(gnb_drb.receive(&tb).unwrap());
    }
    assert_eq!(at_gnb, vec![packet.clone()]);
    let n3_wire = gnb_up.to_n3(at_gnb.remove(0)).unwrap();
    let n6 = w.core.upf.receive_n3_from(gnb_n3, &GtpUPdu::parse(&n3_wire).unwrap()).unwrap();
    assert_eq!(n6.packet, packet);

    let reply = ipv4_udp(Ipv4Addr::new(8, 8, 8, 8), ue_ip, b"pong");
    let n3 = w.core.upf.send_n6_downlink(&reply).unwrap();
    assert_eq!(n3.peer, gnb_n3);
    let dl_ip = gnb_up.from_n3(&n3.pdu.encode().unwrap()).unwrap();
    let mut at_ue = Vec::new();
    for tb in gnb_drb.send(&dl_ip).unwrap() {
        let tb = w.phy.dl(&tb);
        at_ue.extend(ue_drb.receive(&tb).unwrap());
    }
    assert_eq!(at_ue, vec![reply]);
    println!(
        "UL TBS {} B, DL TBS {} B: {} PHY slots (LDPC/QPSK/OFDM) carried attach, AS security, PDU session and user data",
        w.phy.ul_bytes, w.phy.dl_bytes, w.phy.slots
    );
}

fn ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, data: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + data.len();
    let mut p = vec![0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0x40, 0, 64, 17, 0, 0];
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    let mut sum = 0u32;
    for c in p.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    p[10..12].copy_from_slice(&csum.to_be_bytes());
    let udp_len = 8 + data.len();
    p.extend_from_slice(&[0x30, 0x39, 0x30, 0x39, (udp_len >> 8) as u8, udp_len as u8, 0, 0]);
    p.extend_from_slice(data);
    p
}
