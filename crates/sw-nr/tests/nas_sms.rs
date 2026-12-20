//! SMS over NAS between the UE and the AMF (TS 24.501 5.4.5 NAS transport, payload container type SMS, Table 9.11.3.40.1;
//! "SMS requested" 9.11.3.9A, "SMS allowed" 9.11.3.6; TS 23.502 4.13.3): registration with SMS, MT CP-DATA in DL NAS
//! TRANSPORT, the UE's CP-ACK in UL NAS TRANSPORT forwarded as an SMSF call, both NAS-protected.

use sw_nr::aka::{Subscriber, Usim};
use sw_nr::kdf5g::serving_network_name;
use sw_nr::milenage::derive_opc;
use sw_nr::nas::InitialRegistrationIdentity;
use sw_nr::nas_ie::{decode_pdu, NasPdu};
use sw_nr::nas_proc::amf_mm::*;
use sw_nr::nas_proc::auth::InProcessHome;
use sw_nr::nas_proc::sm::*;
use sw_nr::nas_proc::ue_mm::*;
use sw_nr::nas_proc::RegType;

fn identity() -> InitialRegistrationIdentity {
    InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0; 4], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] }
}

fn subscriber() -> Subscriber {
    let k = [0x46; 16];
    Subscriber { supi: "001010000000001".into(), k, opc: derive_opc(&k, &[0xcd; 16]) }
}

#[derive(Default)]
struct NoSmf;
impl SmfBackend for NoSmf {
    fn establish(&mut self, _req: &SessionReq) -> Result<SessionGrant, u8> {
        Err(27)
    }
    fn release(&mut self, _ue: u32, _id: u8) {}
}

struct Lab {
    amf: AmfMm,
    home: InProcessHome,
    smf: NoSmf,
    ue: UeMm,
    calls: Vec<SbiCall>,
}

impl Lab {
    fn new(sms_requested: bool, smsf: bool) -> Lab {
        let snn = serving_network_name("001", "01");
        let plmn = sw_nr::ngap::encode_plmn([0, 0, 1], &[0, 1]).unwrap();
        let mut home = InProcessHome::default();
        home.provision(subscriber(), 0, &snn);
        let mut amf = AmfMm::new(AmfCfg::new(plmn, &snn));
        amf.set_sbi(true);
        amf.set_sms(smsf);
        let mut ue = UeMm::new(UeConfig::new(identity()), Box::new(Usim::new(subscriber(), 0, &snn)));
        ue.sms_requested = sms_requested;
        Lab { amf, home, smf: NoSmf, ue, calls: vec![] }
    }

    fn pump(&mut self, mut ul: Vec<Vec<u8>>) {
        for _ in 0..50 {
            if ul.is_empty() {
                break;
            }
            let mut dl = vec![];
            for p in ul.drain(..) {
                dl.extend(self.amf.on_uplink(0, 1, &p, &mut self.home, &mut self.smf).down);
            }
            // SBA mode: the NSSF answer for the registration (TS 23.502 4.2.2.2.2 step 14).
            for c in self.amf.take_sbi_calls() {
                if let SbiCall::SelectSlices { conn, requested, .. } = &c {
                    let allowed = if requested.is_empty() { vec![sw_nr::nas_ie::Snssai::new(1, None)] } else { requested.clone() };
                    dl.extend(self.amf.slices_resume(0, *conn, Ok(SliceResult { allowed, rejected: vec![], configured: vec![] })).down);
                } else {
                    self.calls.push(c);
                }
            }
            for d in dl {
                ul.extend(self.ue.on_downlink(0, &d.pdu));
            }
        }
    }

    fn register(&mut self) {
        let ul = self.ue.start_registration(0, RegType::Initial);
        self.pump(ul);
        assert_eq!(self.ue.state, MmState::Registered(RegSub::NormalService));
    }
}

#[test]
fn sms_over_nas_registration_and_transport() {
    let mut l = Lab::new(true, true);
    l.register();
    assert!(l.ue.sms_allowed && l.amf.sms_allowed(1), "SMS allowed in the 5GS registration result");
    assert!(matches!(l.calls.as_slice(), [SbiCall::SmsActivate { conn: 1, supi }] if supi.ends_with("001010000000001")), "{:?}", l.calls);
    // MT: CP-DATA (TI 0, PD 9, CP-DATA 01, LV) from the SMSF.
    let cp = [0x09, 0x01, 0x03, 0x01, 0x07, 0x00];
    let pdu = l.amf.sms_downlink(1, &cp).expect("security context");
    assert!(matches!(decode_pdu(&pdu).unwrap(), NasPdu::Protected { .. }), "DL NAS TRANSPORT is integrity protected and ciphered");
    assert!(l.ue.on_downlink(0, &pdu).is_empty());
    assert_eq!(l.ue.sms_in, vec![cp.to_vec()]);
    // MO direction: the CP-ACK of the MS (TI flag set) in UL NAS TRANSPORT -> Nsmsf UplinkSMS call.
    let ack = [0x89, 0x04];
    let ul = l.ue.sms_uplink(&ack).expect("registered with SMS allowed");
    assert!(matches!(decode_pdu(&ul).unwrap(), NasPdu::Protected { .. }));
    l.calls.clear();
    l.pump(vec![ul]);
    assert!(matches!(l.calls.as_slice(), [SbiCall::SmsUplink { conn: 1, payload, .. }] if payload == &ack), "{:?}", l.calls);
}

#[test]
fn no_smsf_or_not_requested_means_not_allowed() {
    for (req, smsf) in [(true, false), (false, true)] {
        let mut l = Lab::new(req, smsf);
        l.register();
        assert!(!l.ue.sms_allowed && !l.amf.sms_allowed(1));
        assert!(l.calls.iter().all(|c| !matches!(c, SbiCall::SmsActivate { .. })));
        assert!(l.ue.sms_uplink(&[0x89, 0x04]).is_none());
    }
}
