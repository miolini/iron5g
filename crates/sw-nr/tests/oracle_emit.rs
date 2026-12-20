//! WP-07 oracle vector emitter. Runs the real codecs (and the SRB1/DRB/N2/N3
//! flow of `end_to_end_5g.rs`, without the PHY) and writes every PDU to
//! `$SW_ORACLE_OUT/vectors.jsonl`, one JSON object per line:
//!
//! `{"name":..,"kind":..,"hex":..,"meta":{k:v,...}}`
//!
//! `tools/oracle/check_vectors.py` feeds each line to Wireshark (tshark)
//! and asserts decoded field values; `tools/oracle/run_all.sh` drives both.
//! Without `SW_ORACLE_OUT` this test only checks that the vectors build.
//!
//! kinds: `nr-rrc.*` / `nas-5gs` (user-DLT dissectors), `sctp` (full SCTP
//! packet, N2), `gtpu` (N3 UDP payload), `pfcp` (N4 UDP payload), `mac-nr`,
//! `rlc-nr`, `pdcp-nr` (framing metadata in `meta`).

use core::fmt::Write as _;
use core::net::{Ipv4Addr, SocketAddr};

use sw_nr::aka::{Subscriber, Usim};
use sw_nr::core5g::{Core, UeNas};
use sw_nr::drb_bearer::{DrbBearer, GnbUserPlane, LCID_DRB1};
use sw_nr::gtpu::GtpUPdu;
use sw_nr::kdf5g::{k_as, serving_network_name, AsKeyType};
use sw_nr::mac::{
    encode_msg3_ccch_mac_pdu, encode_msg4_mac_pdu, encode_random_access_response_mac_pdu,
    encode_ue_contention_resolution_identity_mac_pdu, RandomAccessResponse,
};
use sw_nr::milenage::derive_opc;
use sw_nr::nas::InitialRegistrationIdentity;
use sw_nr::nas_security::{encode_security_mode_command, encode_security_mode_complete, NasAlgorithms, NasSecurityContext, SecurityModeCommand};
use sw_nr::nas_session::{
    encode_dl_nas_transport, encode_pdu_session_establishment_accept, encode_pdu_session_establishment_request,
    encode_registration_accept, encode_registration_complete, encode_ul_nas_transport, Guti, NasTransport,
    PduSessionEstablishmentAccept, PduSessionEstablishmentRequest, PduSessionType, RegistrationAccept,
};
use sw_nr::nas_auth::{
    encode_authentication_failure, encode_authentication_reject, encode_authentication_response, CAUSE_SYNCH_FAILURE,
};
use sw_nr::ng_link::{AmfN2, GnbN2};
use sw_nr::ngap::{encode_initial_ue_message, encode_plmn, NgapInitialUeMessage, RrcEstablishmentCause};
use sw_nr::ngap_context::{
    decode_initial_context_setup_request, decode_initial_context_setup_response, encode_initial_context_setup_request,
    encode_initial_context_setup_response, InitialContextSetupRequest, UeSecurityCapabilities,
};
use sw_nr::ngap_nas::{cell_location, decode_ngap_ue_message, encode_downlink_nas_transport, encode_uplink_nas_transport, NgapUeMessage};
use sw_nr::ngap_setup::{BroadcastPlmn, Guami, NgSetupRequest, NgSetupResponse, PagingDrx, Snssai, SupportedTa};
use sw_nr::pdcp::{encode_drb_data_pdu, PdcpSecurity, PdcpSnLen, PdcpSrb};
use sw_nr::pfcp::{PfcpIe, PfcpMessage};
use sw_nr::phy::{
    encode_initial_rrc_setup, encode_rrc_setup_complete, encode_rrc_setup_request, CommonSubcarrierSpacing,
    DmrsTypeAPosition, MasterInformationBlock, PdcchConfigSib1,
};
use sw_nr::phy::RrcEstablishmentCause as RrcCause;
use sw_nr::rlc_am::{AmRx, AmSnLen, AmTx};
use sw_nr::rlc_um::{SnLen, UmTx};
use sw_nr::rrc_dcch::{decode_dl_dcch, decode_ul_dcch, encode_dl_dcch, encode_ul_dcch, DlDcch, UlDcch};
use sw_nr::sctp::SctpInitChunk;
use sw_nr::srb1_bearer::Srb1Bearer;

const RAN_UE: u32 = 1;
mod mac_vectors;

const AMF_UE: u64 = 0x1_0001;
const TB: usize = 100;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Default)]
struct Out {
    lines: Vec<String>,
    counts: std::collections::BTreeMap<String, usize>,
}

impl Out {
    fn push(&mut self, base: &str, kind: &str, bytes: &[u8], meta: &[(&str, &str)]) {
        let n = self.counts.entry(base.to_string()).or_insert(0);
        *n += 1;
        let name = if *n == 1 { base.to_string() } else { format!("{base}#{n}") };
        let mut m = String::new();
        for (i, (k, v)) in meta.iter().enumerate() {
            if i > 0 {
                m.push(',');
            }
            write!(m, "\"{k}\":\"{v}\"").unwrap();
        }
        self.lines.push(format!("{{\"name\":\"{name}\",\"kind\":\"{kind}\",\"hex\":\"{}\",\"meta\":{{{m}}}}}", hex(bytes)));
    }
    fn finish(self) {
        assert!(self.lines.len() > 40, "unexpectedly few vectors: {}", self.lines.len());
        if let Ok(dir) = std::env::var("SW_ORACLE_OUT") {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(std::path::Path::new(&dir).join("vectors.jsonl"), self.lines.join("\n") + "\n").unwrap();
        }
    }
}

fn init(tag: u32, tsn: u32) -> SctpInitChunk {
    SctpInitChunk { initiate_tag: tag, advertised_receiver_window: 65_535, outbound_streams: 2, inbound_streams: 2, initial_tsn: tsn, parameters: vec![] }
}

fn pack_bits(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().enumerate().fold(0u8, |a, (i, &b)| a | ((b & 1) << (7 - i)))).collect()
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
    gnb_k_gnb: Option<[u8; 32]>,
    out: Out,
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

impl World {
    fn nas(&mut self, dir: &str, nas: &[u8]) {
        self.out.push("nas", "nas-5gs", nas, &[("dir", dir)]);
    }

    fn sctp(&mut self, dir: &str, p: &[u8]) {
        self.out.push("n2.sctp", "sctp", p, &[("dir", dir)]);
    }

    fn air(&mut self, mut ul: Vec<Vec<u8>>, mut dl: Vec<Vec<u8>>) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let (mut at_gnb, mut at_ue) = (Vec::new(), Vec::new());
        for _ in 0..64 {
            for tb in ul.drain(..) {
                self.out.push("mac.srb1.ul", "mac-nr", &tb, &[("dir", "0"), ("rnti_type", "3")]);
                let (d, r) = self.gnb_srb.receive(&tb).unwrap();
                at_gnb.extend(d);
                dl.extend(r);
            }
            for tb in dl.drain(..) {
                self.out.push("mac.srb1.dl", "mac-nr", &tb, &[("dir", "1"), ("rnti_type", "3")]);
                let (d, r) = self.ue_srb.receive(&tb).unwrap();
                at_ue.extend(d);
                ul.extend(r);
            }
            if ul.is_empty() {
                return (at_gnb, at_ue);
            }
        }
        panic!("air did not settle");
    }

    fn n2(&mut self, to_amf: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        self.n2_both(to_amf, Vec::new())
    }

    fn n2_both(&mut self, mut to_amf: Vec<Vec<u8>>, mut to_gnb: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let mut down = Vec::new();
        for _ in 0..64 {
            for p in to_amf.drain(..) {
                self.sctp("ul", &p);
                to_gnb.extend(self.amf_n2.receive(&p, self.gnb_addr, 100).unwrap());
            }
            for m in self.amf_n2.take_ue_messages() {
                let (ran, nas) = match decode_ngap_ue_message(&m.data) {
                    Ok(NgapUeMessage::InitialUe { ran_ue_ngap_id, nas_pdu }) => (ran_ue_ngap_id, nas_pdu),
                    Ok(NgapUeMessage::UplinkNas { ran_ue_ngap_id, nas_pdu, .. }) => (ran_ue_ngap_id, nas_pdu),
                    Ok(other) => panic!("{other:?}"),
                    Err(_) => {
                        assert_eq!(decode_initial_context_setup_response(&m.data).unwrap(), (AMF_UE, RAN_UE));
                        continue;
                    }
                };
                self.nas("ul", &nas);
                self.rand += 1;
                if let Some(d) = self.core.uplink(ran, &nas, [self.rand; 16]).unwrap() {
                    self.nas("dl", &d);
                    let ngap = encode_downlink_nas_transport(AMF_UE, ran, &d).unwrap();
                    to_gnb.push(self.amf_n2.send_ue_associated(1, &ngap).unwrap());
                }
            }
            for p in to_gnb.drain(..) {
                self.sctp("dl", &p);
                to_amf.extend(self.gnb_n2.receive(&p).unwrap());
            }
            for m in self.gnb_n2.take_ue_messages() {
                match decode_ngap_ue_message(&m.data) {
                    Ok(NgapUeMessage::DownlinkNas { nas_pdu, .. }) => down.push(nas_pdu),
                    Ok(other) => panic!("{other:?}"),
                    Err(_) => {
                        let ics = decode_initial_context_setup_request(&m.data).unwrap();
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

    fn relay(&mut self, mut nas_down: Vec<Vec<u8>>) {
        let loc = cell_location([0, 0, 1], vec![0, 1], 1, 1);
        while let Some(nas) = nas_down.pop() {
            let rrc = encode_dl_dcch(&DlDcch::DlInformationTransfer { transaction_id: 0, nas }).unwrap();
            self.out.push("rrc.dl.dcch.dlinfo", "nr-rrc.dl.dcch", &rrc.bytes, &[("bits", &rrc.bit_len.to_string())]);
            let tbs = self.gnb_srb.send(&rrc.bytes).unwrap();
            let (_, at_ue) = self.air(vec![], tbs);
            for rrc in at_ue {
                let DlDcch::DlInformationTransfer { nas, .. } = decode_dl_dcch(&rrc).unwrap() else { panic!() };
                if let Some(up) = self.ue.downlink(&nas).unwrap() {
                    let rrc = encode_ul_dcch(&UlDcch::UlInformationTransfer { nas: up }).unwrap();
                    self.out.push("rrc.ul.dcch.ulinfo", "nr-rrc.ul.dcch", &rrc.bytes, &[("bits", &rrc.bit_len.to_string())]);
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
    let identity = InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0; 4], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
    World {
        gnb_n2: GnbN2::new(40000, init(0x1111_2222, 7_000)).unwrap(),
        amf_n2: AmfN2::new([7; 32], init(0x3333_4444, 9_000), "[fd00::1]:38412".parse().unwrap(), response).unwrap(),
        gnb_addr: "[fd00::2]:40000".parse().unwrap(),
        core,
        ue: UeNas::new(identity, Usim::new(sub, 0, &serving_network_name("001", "01"))),
        ue_srb: Srb1Bearer::new(true, TB),
        gnb_srb: Srb1Bearer::new(false, TB),
        rand: 0,
        gnb_k_gnb: None,
        out: Out::default(),
    }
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

fn emit_static(out: &mut Out) {
    // MIB (BCCH-BCH, 24 bits = 3 bytes).
    let mib = MasterInformationBlock {
        system_frame_number: 0x2c0 >> 4 << 4 | 0,
        common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
        ssb_subcarrier_offset: 8,
        dmrs_type_a_position: DmrsTypeAPosition::Symbol2,
        pdcch_config_sib1: PdcchConfigSib1 { control_resource_set_zero: 0, search_space_zero: 0 },
        cell_barred: false,
        intra_frequency_reselection_allowed: true,
        spare: 0,
    };
    let bits = mib.encode_bcch_bch().unwrap();
    out.push("rrc.bcch.bch.mib", "nr-rrc.bcch.bch", &pack_bits(&bits), &[("sfn", &mib.system_frame_number.to_string())]);

    // SIB1 (BCCH-DL-SCH, transparent MAC).
    let sib1 = sw_nr::gnb_sib1::build_lab_sib1_bcch([0, 0, 1], &[0, 1], 1, 1).unwrap();
    out.push("rrc.bcch.dl.sch.sib1", "nr-rrc.bcch.dl.sch", &sib1.bytes, &[("bits", &sib1.bit_len.to_string())]);

    // CCCH.
    let req = encode_rrc_setup_request(0x12_3456_789a, RrcCause::MobileOriginatedSignalling).unwrap();
    out.push("rrc.ul.ccch.setuprequest", "nr-rrc.ul.ccch", &req.bytes, &[("bits", &req.bit_len.to_string())]);
    let setup = encode_initial_rrc_setup(1, 0).unwrap();
    out.push("rrc.dl.ccch.setup", "nr-rrc.dl.ccch", &setup.bytes, &[("bits", &setup.bit_len.to_string())]);

    // DCCH.
    let smc = encode_dl_dcch(&DlDcch::SecurityModeCommand { transaction_id: 1, ciphering: 2, integrity: 2 }).unwrap();
    out.push("rrc.dl.dcch.smc", "nr-rrc.dl.dcch", &smc.bytes, &[("bits", &smc.bit_len.to_string())]);
    let smc_c = encode_ul_dcch(&UlDcch::SecurityModeComplete { transaction_id: 1 }).unwrap();
    out.push("rrc.ul.dcch.smc_complete", "nr-rrc.ul.dcch", &smc_c.bytes, &[("bits", &smc_c.bit_len.to_string())]);

    // NAS failure/reject/response forms not reached by the happy-path flow.
    out.push("nas.auth_response", "nas-5gs", &encode_authentication_response(&[9; 16]), &[("dir", "ul")]);
    out.push("nas.auth_failure", "nas-5gs", &encode_authentication_failure(CAUSE_SYNCH_FAILURE, Some(&[1; 14])), &[("dir", "ul")]);
    out.push("nas.auth_reject", "nas-5gs", &encode_authentication_reject(), &[("dir", "dl")]);

    // Plain 5GMM/5GSM messages of the registration + PDU session procedures (the flow's copies are NEA2-ciphered).
    let reg_acc = encode_registration_accept(&RegistrationAccept {
        guti: Guti { plmn: [0x00, 0xf1, 0x10], amf_region_id: 2, amf_set_id: 1, amf_pointer: 0, tmsi: 0xc0ffee01 },
        allowed_nssai: vec![(1, None)],
    });
    out.push("nas.plain.registration_accept", "nas-5gs", &reg_acc, &[("dir", "dl")]);
    out.push("nas.plain.registration_complete", "nas-5gs", &encode_registration_complete(), &[("dir", "ul")]);
    let sm_req = encode_pdu_session_establishment_request(&PduSessionEstablishmentRequest { pdu_session_id: 1, pti: 1, session_type: PduSessionType::Ipv4 });
    out.push("nas.plain.pdu_session_est_request", "nas-5gs", &sm_req, &[("dir", "ul")]);
    let sm_acc = encode_pdu_session_establishment_accept(&PduSessionEstablishmentAccept {
        pdu_session_id: 1, pti: 1, session_type: PduSessionType::Ipv4, qfi: 9, ambr_dl_mbps: 1000, ambr_ul_mbps: 500, address: vec![10, 45, 0, 2],
    })
    .unwrap();
    out.push("nas.plain.pdu_session_est_accept", "nas-5gs", &sm_acc, &[("dir", "dl")]);
    let ul = encode_ul_nas_transport(&NasTransport { pdu_session_id: 1, n1_sm: sm_req.clone(), initial_request: true, dnn: Some(b"\x08internet".to_vec()) });
    out.push("nas.plain.ul_nas_transport", "nas-5gs", &ul, &[("dir", "ul")]);
    let dl = encode_dl_nas_transport(&NasTransport { pdu_session_id: 1, n1_sm: sm_acc, initial_request: false, dnn: None });
    out.push("nas.plain.dl_nas_transport", "nas-5gs", &dl, &[("dir", "dl")]);
    let nas_smc = encode_security_mode_command(&SecurityModeCommand {
        algorithms: NasAlgorithms { ciphering: 2, integrity: 2 },
        ngksi: 0,
        replayed_ue_security_capabilities: vec![0xa0, 0xa0],
    });
    out.push("nas.plain.security_mode_command", "nas-5gs", &nas_smc, &[("dir", "dl")]);
    out.push("nas.plain.security_mode_complete", "nas-5gs", &encode_security_mode_complete(None), &[("dir", "ul")]);
    // Integrity-protected (SHT 1) envelope with NIA2: inner message stays readable.
    let mut ctx = NasSecurityContext::new(NasAlgorithms { ciphering: 0, integrity: 2 }, [0; 16], [0x22; 16], true).unwrap();
    out.push("nas.protected.integrity", "nas-5gs", &ctx.protect(&encode_registration_complete(), 1), &[("dir", "ul")]);

    // MAC subPDUs (TS 38.321 6.1.2/6.2.1).
    let rar = RandomAccessResponse { rapid: 17, timing_advance_command: 31, uplink_grant: 0x1_2345, temporary_c_rnti: 0x4601 };
    let rar_pdu = encode_random_access_response_mac_pdu(rar).unwrap();
    out.push("mac.rar", "mac-nr", &rar_pdu, &[("dir", "1"), ("rnti_type", "2"), ("rnti", "0x0010")]);
    let ccch = req.bytes.clone();
    let msg3 = encode_msg3_ccch_mac_pdu(&ccch, 12 * 8).unwrap();
    out.push("mac.msg3_ccch", "mac-nr", &msg3, &[("dir", "0"), ("rnti_type", "3"), ("rnti", "0x4601")]);
    let cr = encode_ue_contention_resolution_identity_mac_pdu(&ccch).unwrap();
    out.push("mac.contention_resolution_id", "mac-nr", &cr, &[("dir", "1"), ("rnti_type", "3"), ("rnti", "0x4601")]);
    let msg4 = encode_msg4_mac_pdu(ccch[..6].try_into().unwrap(), &setup.bytes, 80 * 8).unwrap();
    out.push("mac.msg4", "mac-nr", &msg4, &[("dir", "1"), ("rnti_type", "3"), ("rnti", "0x4601")]);
    // WP-11: every MAC CE and multi-subPDU TBs (tests/mac_vectors/mod.rs).
    mac_vectors::emit(&mut |base, kind, bytes, meta| out.push(base, kind, bytes, meta));

    // RLC UM, both SN lengths: complete SDU and segmented SDU.
    let sdu: Vec<u8> = (0..60u8).collect();
    for (len, tag) in [(SnLen::Six, 6), (SnLen::Twelve, 12)] {
        let mut tx = UmTx::new(len);
        for (i, p) in tx.segment(&sdu[..10], 64).unwrap().iter().enumerate() {
            out.push(&format!("rlc.um{tag}.complete"), "rlc-nr", p, &[("mode", "2"), ("sn", &tag.to_string()), ("dir", "1"), ("seg", &i.to_string())]);
        }
        for p in tx.segment(&sdu, 20).unwrap().iter() {
            out.push(&format!("rlc.um{tag}.segment"), "rlc-nr", p, &[("mode", "2"), ("sn", &tag.to_string()), ("dir", "1")]);
        }
    }
    // RLC AM, both SN lengths: AMD segments + STATUS PDU.
    for (len, tag) in [(AmSnLen::Twelve, 12), (AmSnLen::Eighteen, 18)] {
        let mut tx = AmTx::new(len);
        let mut rx = AmRx::new(len);
        let pdus = tx.send(&sdu, 24).unwrap();
        assert!(pdus.len() > 1);
        for p in &pdus {
            out.push(&format!("rlc.am{tag}.amd"), "rlc-nr", p, &[("mode", "4"), ("sn", &tag.to_string()), ("dir", "1")]);
        }
        let last = pdus.len() - 1;
        for (i, p) in pdus.iter().enumerate() {
            if i != 1 {
                let _ = rx.receive(p).unwrap();
            }
        }
        let _ = last;
        let status = rx.build_status();
        out.push(&format!("rlc.am{tag}.status"), "rlc-nr", &status, &[("mode", "4"), ("sn", &tag.to_string()), ("dir", "0")]);
    }

    // PDCP DRB data PDUs (cipher disabled so the payload decodes as IP).
    let ip = ipv4_udp(Ipv4Addr::new(10, 45, 0, 2), Ipv4Addr::new(8, 8, 8, 8), b"oracle");
    for (len, tag) in [(PdcpSnLen::Twelve, 12), (PdcpSnLen::Eighteen, 18)] {
        let pdu = encode_drb_data_pdu(len, 0x123, &ip);
        out.push(&format!("pdcp.drb{tag}"), "pdcp-nr", &pdu, &[("plane", "2"), ("sn", &tag.to_string()), ("dir", "0"), ("ip", "1")]);
    }
    // PDCP SRB with MAC-I (NIA2, NEA0): RRC visible.
    let sec = PdcpSecurity { ciphering: 0, integrity: 2, k_enc: [0; 16], k_int: [0x11; 16], rb_identity: 1 };
    let mut srb = PdcpSrb::new(sec, false);
    let pdu = srb.protect(&smc.bytes).unwrap();
    out.push("pdcp.srb1.dl", "pdcp-nr", &pdu, &[("plane", "1"), ("dir", "1"), ("bearer_type", "1"), ("bearer_id", "1"), ("maci", "1"), ("rrc", "nr-rrc.dl.dcch")]);

    // PFCP (N4) heartbeat + association setup built from the real codec.
    let hb = PfcpMessage { message_type: 1, seid: None, sequence_number: 1, information_elements: vec![PfcpIe::new(96, vec![0xe8, 0x00, 0x00, 0x01])] };
    out.push("n4.pfcp.heartbeat_req", "pfcp", &hb.encode().unwrap(), &[]);
    let node = PfcpIe::new(60, vec![0, 10, 0, 0, 1]);
    let assoc = PfcpMessage { message_type: 5, seid: None, sequence_number: 2, information_elements: vec![node, PfcpIe::new(96, vec![0xe8, 0, 0, 1])] };
    out.push("n4.pfcp.assoc_setup_req", "pfcp", &assoc.encode().unwrap(), &[]);
}

#[test]
fn emit_oracle_vectors() {
    let mut out = Out::default();
    emit_static(&mut out);
    let mut w = world();
    w.out = out;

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

    let reg = w.ue.register().unwrap();
    let rrc = encode_rrc_setup_complete(0, 1, &reg).unwrap();
    w.out.push("rrc.ul.dcch.setupcomplete", "nr-rrc.ul.dcch", &rrc.bytes, &[("bits", &rrc.bit_len.to_string())]);
    let tbs = w.ue_srb.send(&rrc.bytes).unwrap();
    let (at_gnb, _) = w.air(tbs, vec![]);
    let nas = sw_nr::phy::decode_rrc_setup_complete(&at_gnb[0]).unwrap().dedicated_nas_message;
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
    w.relay(down);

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
    let k_gnb = w.gnb_k_gnb.expect("K_gNB");
    w.gnb_srb.set_security(rrc_keys(&k_gnb, 0));
    let smc = encode_dl_dcch(&DlDcch::SecurityModeCommand { transaction_id: 1, ciphering: 2, integrity: 2 }).unwrap();
    let tbs = w.gnb_srb.send(&smc.bytes).unwrap();
    w.ue_srb.set_security(rrc_keys(&w.ue.k_gnb().unwrap(), 0));
    let (_, at_ue) = w.air(vec![], tbs);
    assert!(decode_dl_dcch(&at_ue[0]).is_ok());
    let done = encode_ul_dcch(&UlDcch::SecurityModeComplete { transaction_id: 1 }).unwrap();
    let tbs = w.ue_srb.send(&done.bytes).unwrap();
    let _ = w.air(tbs, vec![]);
    w.ue_srb.set_security(rrc_keys(&k_gnb, 2));
    w.gnb_srb.set_security(rrc_keys(&k_gnb, 2));

    let req = w.ue.request_pdu_session().unwrap();
    let rrc = encode_ul_dcch(&UlDcch::UlInformationTransfer { nas: req }).unwrap();
    let tbs = w.ue_srb.send(&rrc.bytes).unwrap();
    let (at_gnb, _) = w.air(tbs, vec![]);
    let UlDcch::UlInformationTransfer { nas } = decode_ul_dcch(&at_gnb[0]).unwrap() else { panic!() };
    let loc = cell_location([0, 0, 1], vec![0, 1], 1, 1);
    let p = w.gnb_n2.send_ue_associated(1, &encode_uplink_nas_transport(AMF_UE, RAN_UE, &nas, &loc).unwrap()).unwrap();
    let down = w.n2(vec![p]);
    w.relay(down);
    let core::net::IpAddr::V4(ue_ip) = w.ue.address.unwrap() else { panic!("IPv4 session expected") };

    // User plane: DRB1 MAC TBs, N3 GTP-U both ways.
    let t = w.core.tunnels[&RAN_UE].clone();
    let up_keys = |k: &[u8; 32]| PdcpSecurity { ciphering: 2, integrity: 0, k_enc: k_as(k, AsKeyType::UpEncryption, 2), k_int: [0; 16], rb_identity: 1 };
    let mut ue_drb = DrbBearer::new(true, up_keys(&w.ue.k_gnb().unwrap()), LCID_DRB1, TB);
    let mut gnb_drb = DrbBearer::new(false, up_keys(&k_gnb), LCID_DRB1, TB);
    let gnb_up = GnbUserPlane { uplink_teid: t.uplink_teid, downlink_teid: t.downlink_teid, qfi: t.qfi };
    let gnb_n3: SocketAddr = "[fd00::2]:2152".parse().unwrap();
    let packet = ipv4_udp(ue_ip, Ipv4Addr::new(8, 8, 8, 8), b"ping over the DRB");
    let mut at_gnb = Vec::new();
    for tb in ue_drb.send(&packet).unwrap() {
        w.out.push("mac.drb1.ul", "mac-nr", &tb, &[("dir", "0"), ("rnti_type", "3")]);
        at_gnb.extend(gnb_drb.receive(&tb).unwrap());
    }
    assert_eq!(at_gnb, vec![packet.clone()]);
    let n3_wire = gnb_up.to_n3(at_gnb.remove(0)).unwrap();
    let teid_ul = format!("0x{:08x}", t.uplink_teid);
    let teid_dl = format!("0x{:08x}", t.downlink_teid);
    let qfi = t.qfi.to_string();
    let ip_s = ue_ip.to_string();
    w.out.push("n3.gtpu.ul", "gtpu", &n3_wire, &[("teid", &teid_ul), ("qfi", &qfi), ("pdu_type", "1"), ("inner_src", &ip_s), ("inner_dst", "8.8.8.8")]);
    let n6 = w.core.upf.receive_n3_from(gnb_n3, &GtpUPdu::parse(&n3_wire).unwrap()).unwrap();
    assert_eq!(n6.packet, packet);
    let reply = ipv4_udp(Ipv4Addr::new(8, 8, 8, 8), ue_ip, b"pong");
    let n3 = w.core.upf.send_n6_downlink(&reply).unwrap();
    let dl_wire = n3.pdu.encode().unwrap();
    w.out.push("n3.gtpu.dl", "gtpu", &dl_wire, &[("teid", &teid_dl), ("qfi", &qfi), ("pdu_type", "0"), ("inner_src", "8.8.8.8"), ("inner_dst", &ip_s)]);
    // TS 38.415 DL PDU SESSION INFORMATION with the Reflective QoS Indicator set (gtpu.rs encoder; the UPF path sends RQI 0)
    let rqi = sw_nr::gtpu::PduSessionContainer { direction: sw_nr::gtpu::PduSessionDirection::Downlink, qfi: 42, rqi: true };
    let rqi_pdu = GtpUPdu { teid: t.downlink_teid, sequence_number: None, npdu_number: None, extension_headers: vec![rqi.to_extension_header().unwrap()], payload: reply.clone() };
    w.out.push("n3.gtpu.dl.rqi", "gtpu", &rqi_pdu.encode().unwrap(), &[("teid", &teid_dl), ("qfi", "42"), ("pdu_type", "0"), ("inner_src", "8.8.8.8"), ("inner_dst", &ip_s)]);
    let dl_ip = gnb_up.from_n3(&dl_wire).unwrap();
    for tb in gnb_drb.send(&dl_ip).unwrap() {
        w.out.push("mac.drb1.dl", "mac-nr", &tb, &[("dir", "1"), ("rnti_type", "3")]);
        assert_eq!(ue_drb.receive(&tb).unwrap(), vec![reply.clone()]);
    }
    w.out.finish();
}
