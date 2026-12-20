//! Run the same end-to-end path with either library feature set.
use sw_nr::{
    aka::Subscriber, milenage::derive_opc, nas::InitialRegistrationIdentity,
    nas_session::PduSessionType, sim_network::SimNetwork,
};

#[test]
fn ipv6_session_carries_guest_prefix_traffic_both_ways() {
    let k = [0x46; 16];
    let sub = Subscriber {
        supi: "001010000000001".into(),
        k,
        opc: derive_opc(&k, &[0xcd; 16]),
    };
    let id = InitialRegistrationIdentity {
        mcc: [0, 0, 1],
        mnc: vec![0, 1],
        routing_indicator: [0; 4],
        msin: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    };
    let mut net = SimNetwork::new(sub, id, 0).unwrap();
    net.attach(PduSessionType::Ipv6).unwrap();
    assert!(net.is_active());
    let ue: core::net::Ipv6Addr = "2001:db8:1::17".parse().unwrap();
    assert_eq!(net.ue_address(), Some(ue.into()));
    // ICMPv6 echo request from the guest address to a documentation address.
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
