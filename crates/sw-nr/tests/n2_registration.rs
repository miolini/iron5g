//! End-to-end N2 control plane: a gNB and an AMF connected by one SCTP
//! association carry the UE's NAS over NGAP InitialUEMessage, Downlink and
//! Uplink NAS Transport through registration, 5G-AKA, Security Mode, and PDU
//! session establishment. Every hop is an encoded SCTP packet.

use core::net::{Ipv4Addr, SocketAddr};

use sw_nr::aka::{Subscriber, Usim};
use sw_nr::core5g::{Core, UeNas, UeState};
use sw_nr::kdf5g::serving_network_name;
use sw_nr::milenage::derive_opc;
use sw_nr::nas::InitialRegistrationIdentity;
use sw_nr::ng_link::{AmfN2, GnbN2};
use sw_nr::ngap::{encode_initial_ue_message, encode_plmn, NgapInitialUeMessage, RrcEstablishmentCause};
use sw_nr::ngap_nas::{cell_location, decode_ngap_ue_message, encode_downlink_nas_transport, encode_uplink_nas_transport, NgapUeMessage};
use sw_nr::ngap_setup::{BroadcastPlmn, Guami, NgSetupRequest, NgSetupResponse, PagingDrx, Snssai, SupportedTa};
use sw_nr::sctp::SctpInitChunk;

const AMF_UE_ID_BASE: u64 = 0x1_0000;

fn init(tag: u32, tsn: u32) -> SctpInitChunk {
    SctpInitChunk {
        initiate_tag: tag,
        advertised_receiver_window: 65_535,
        outbound_streams: 2,
        inbound_streams: 2,
        initial_tsn: tsn,
        parameters: vec![],
    }
}

struct Net {
    gnb: GnbN2,
    amf: AmfN2,
    gnb_addr: SocketAddr,
    core: Core,
    ue: UeNas,
    rand_counter: u8,
}

impl Net {
    /// Deliver SCTP packets both ways until quiet, running NGAP/NAS
    /// handlers on every delivered UE-associated message.
    fn pump(&mut self, mut to_amf: Vec<Vec<u8>>) {
        let mut to_gnb: Vec<Vec<u8>> = Vec::new();
        for _ in 0..64 {
            for p in to_amf.drain(..) {
                to_gnb.extend(self.amf.receive(&p, self.gnb_addr, 100).unwrap());
            }
            for m in self.amf.take_ue_messages() {
                let (ran, nas) = match decode_ngap_ue_message(&m.data).unwrap() {
                    NgapUeMessage::InitialUe { ran_ue_ngap_id, nas_pdu } => (ran_ue_ngap_id, nas_pdu),
                    NgapUeMessage::UplinkNas { amf_ue_ngap_id, ran_ue_ngap_id, nas_pdu } => {
                        assert_eq!(amf_ue_ngap_id, AMF_UE_ID_BASE + u64::from(ran_ue_ngap_id));
                        (ran_ue_ngap_id, nas_pdu)
                    }
                    other => panic!("AMF got {other:?}"),
                };
                self.rand_counter += 1;
                if let Some(down) = self.core.uplink(ran, &nas, [self.rand_counter; 16]).unwrap() {
                    let ngap = encode_downlink_nas_transport(AMF_UE_ID_BASE + u64::from(ran), ran, &down).unwrap();
                    to_gnb.push(self.amf.send_ue_associated(1, &ngap).unwrap());
                }
            }
            for p in to_gnb.drain(..) {
                to_amf.extend(self.gnb.receive(&p).unwrap());
            }
            for m in self.gnb.take_ue_messages() {
                let NgapUeMessage::DownlinkNas { amf_ue_ngap_id, ran_ue_ngap_id, nas_pdu } =
                    decode_ngap_ue_message(&m.data).unwrap()
                else {
                    panic!("gNB expected DownlinkNASTransport");
                };
                if let Some(up) = self.ue.downlink(&nas_pdu).unwrap() {
                    let loc = cell_location([0, 0, 1], vec![0, 1], 1, 1);
                    let ngap = encode_uplink_nas_transport(amf_ue_ngap_id, ran_ue_ngap_id, &up, &loc).unwrap();
                    to_amf.push(self.gnb.send_ue_associated(1, &ngap).unwrap());
                }
            }
            if to_amf.is_empty() && to_gnb.is_empty() {
                return;
            }
        }
        panic!("N2 exchange did not settle");
    }
}

fn network() -> Net {
    let plmn = encode_plmn([0, 0, 1], &[0, 1]).unwrap();
    let gnb_addr: SocketAddr = "[fd00::2]:40000".parse().unwrap();
    let amf_addr: SocketAddr = "[fd00::1]:38412".parse().unwrap();
    let response = NgSetupResponse {
        amf_name: "sw-amf".into(),
        served_guamis: vec![Guami { plmn, amf_region_id: 2, amf_set_id: 1, amf_pointer: 0 }],
        relative_amf_capacity: 255,
        plmn_support: vec![BroadcastPlmn { plmn, slices: vec![Snssai { sst: 1, sd: None }] }],
    };
    let k = [0x46; 16];
    let sub = Subscriber { supi: "001010000000001".into(), k, opc: derive_opc(&k, &[0xcd; 16]) };
    let mut core = Core::new("001", "01", plmn, "[fd00::2]:2152".parse().unwrap());
    core.provision(sub.clone(), 0);
    let identity = InitialRegistrationIdentity {
        mcc: [0, 0, 1],
        mnc: vec![0, 1],
        routing_indicator: [0; 4],
        msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    };
    Net {
        gnb: GnbN2::new(40000, init(0x1111_2222, 7_000)).unwrap(),
        amf: AmfN2::new([7; 32], init(0x3333_4444, 9_000), amf_addr, response).unwrap(),
        gnb_addr,
        core,
        ue: UeNas::new(identity, Usim::new(sub, 0, &serving_network_name("001", "01"))),
        rand_counter: 0,
    }
}

#[test]
fn ue_registers_and_gets_pdu_session_over_sctp_ngap() {
    let mut net = network();
    let p = net.gnb.connect().unwrap();
    net.pump(vec![p]);
    let plmn = encode_plmn([0, 0, 1], &[0, 1]).unwrap();
    let setup = NgSetupRequest {
        plmn,
        gnb_id: 1,
        gnb_id_bits: 22,
        ran_node_name: Some("iron5g-gnb".into()),
        supported_tas: vec![SupportedTa { tac: [0, 0, 1], plmns: vec![BroadcastPlmn { plmn, slices: vec![Snssai { sst: 1, sd: None }] }] }],
        default_paging_drx: PagingDrx::V128,
    };
    let p = net.gnb.send_ng_setup(&setup).unwrap();
    net.pump(vec![p]);
    assert!(net.gnb.ng_setup_response().is_some());

    // RRC delivered the Registration Request; the gNB opens the UE context.
    let reg = net.ue.register().unwrap();
    let initial = encode_initial_ue_message(&NgapInitialUeMessage {
        ran_ue_ngap_id: 1,
        nas_pdu: reg,
        mcc: [0, 0, 1],
        mnc: vec![0, 1],
        nr_cell_identity: 1,
        tracking_area_code: 1,
        rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
    })
    .unwrap();
    let p = net.gnb.send_ue_associated(1, &initial).unwrap();
    net.pump(vec![p]);
    assert_eq!(net.ue.state, UeState::Registered);
    assert_eq!(net.core.registered_supi(1), Some("001010000000001"));

    let req = net.ue.request_pdu_session().unwrap();
    let loc = cell_location([0, 0, 1], vec![0, 1], 1, 1);
    let ngap = encode_uplink_nas_transport(AMF_UE_ID_BASE + 1, 1, &req, &loc).unwrap();
    let p = net.gnb.send_ue_associated(1, &ngap).unwrap();
    net.pump(vec![p]);
    assert_eq!(net.ue.state, UeState::SessionActive);
    assert_eq!(net.ue.address, Some(Ipv4Addr::new(10, 45, 0, 2).into()));
    assert_eq!(net.core.upf.session_count(), 1);
    assert_eq!(net.gnb.outstanding(), 0);
    assert_eq!(net.amf.outstanding(), 0);
}
