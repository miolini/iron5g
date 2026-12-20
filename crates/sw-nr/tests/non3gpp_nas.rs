//! NAS over non-3GPP access (docs/n3iwf.md P3): the AMF and the UE use the non-3GPP NAS connection (BEARER 0x02, TS 33.501
//! 6.4.3.1) and agree on K_N3IWF = KDF(K_AMF, 0x6E, UL NAS COUNT, 0x02) (A.9) as the AN key; a UE that keeps BEARER 0x01 against
//! a non-3GPP AMF connection fails NAS integrity at the Security Mode procedure. Self-tested (the derivations are the A.9 KDF
//! of `kdf5g`, the BEARER is an input of the NIA/NEA algorithms already checked against the 33.501 Annex D vectors).

use sw_nr::aka::{Subscriber, Usim};
use sw_nr::core5g::{Core, UeNas};
use sw_nr::kdf5g::{k_gnb, k_n3iwf, serving_network_name};
use sw_nr::milenage::derive_opc;
use sw_nr::nas::InitialRegistrationIdentity;

fn setup(ue_non3gpp: bool) -> (Core, UeNas) {
    let k = [0x46; 16];
    let sub = Subscriber { supi: "001010000000001".into(), k, opc: derive_opc(&k, &[0xcd; 16]) };
    let plmn = sw_nr::ngap::encode_plmn([0, 0, 1], &[0, 1]).unwrap();
    let mut core = Core::new("001", "01", plmn, "[fd00::2]:2152".parse().unwrap());
    core.provision(sub.clone(), 0);
    core.mm.set_non_3gpp(1);
    let identity = InitialRegistrationIdentity { mcc: [0, 0, 1], mnc: vec![0, 1], routing_indicator: [0; 4], msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
    let mut ue = UeNas::new(identity, Usim::new(sub, 0, &serving_network_name("001", "01")));
    ue.mm().non3gpp = ue_non3gpp;
    (core, ue)
}

/// Run NAS between the UE and the AMF (connection 1) until nothing more is sent; returns the number of exchanges.
fn run(core: &mut Core, ue: &mut UeNas) -> usize {
    let mut up = vec![ue.register().unwrap()];
    let mut n = 0;
    while let Some(u) = up.pop() {
        n += 1;
        assert!(n < 30);
        if let Some(d) = core.uplink(1, &u, [n as u8; 16]).unwrap() {
            if let Some(r) = ue.downlink(&d).unwrap() {
                up.push(r);
            }
            up.extend(ue.take_pending());
        }
    }
    n
}

#[test]
fn registration_over_non_3gpp_uses_bearer_2_and_k_n3iwf() {
    let (mut core, mut ue) = setup(true);
    run(&mut core, &mut ue);
    assert!(core.mm.is_registered(1), "registered over non-3GPP access");
    let k_amf = core.k_amf(1).expect("K_AMF");
    assert_eq!(ue.k_amf(), Some(k_amf));
    let k_an_core = core.k_gnb(1).unwrap();
    let k_an_ue = ue.k_gnb().unwrap();
    assert_eq!(k_an_core, k_an_ue, "both sides derive the same AN key");
    assert_eq!(k_an_ue, ue.mm_ref().k_n3iwf().unwrap());
    assert!((0..4).any(|c| k_an_core == k_n3iwf(&k_amf, c)) && (0..4).all(|c| k_an_core != k_gnb(&k_amf, c)), "K_N3IWF, not K_gNB");
    assert_eq!(ue.mm_ref().sec.as_ref().unwrap().bearer(), 2);
}

#[test]
fn ue_on_bearer_1_against_a_non_3gpp_amf_fails_integrity() {
    let (mut core, mut ue) = setup(false);
    run(&mut core, &mut ue);
    assert!(!core.mm.is_registered(1), "BEARER mismatch must break NAS integrity");
}
