use sw_nr::mac::{decode_msg3_ccch_mac_pdu, encode_msg3_ccch_mac_pdu};
use sw_nr::phy::{
    derive_n48_msg3_pusch_coding_profile_for_grant, encode_rrc_setup_request,
    receive_n48_msg3_pusch_single_layer, transmit_n48_msg3_pusch_single_layer,
    N48Msg3GrantSchedule, NormalizedMinSumConfig, OfdmConfig, RrcEstablishmentCause,
    Sib1PdschMappingType,
};

fn main() {
    let grant = N48Msg3GrantSchedule {
        grant: 0,
        time_resource_assignment: 0,
        frequency_resource_indication: 0,
        start_prb: 4,
        prb_count: 5,
        cell_specific_koffset: 0,
        target_system_frame_number: 2,
        target_slot_in_frame: 7,
        mcs: 0,
        start_symbol: 0,
        symbol_count: 10,
        mapping_type: Sib1PdschMappingType::TypeA,
    };
    let dmrs_symbols = [2];
    let coding_profile =
        derive_n48_msg3_pusch_coding_profile_for_grant(grant, false, dmrs_symbols.len() as u8, 1)
            .unwrap();
    assert_eq!(coding_profile.transport_block_size_bits % 8, 0);
    let rrc_request =
        encode_rrc_setup_request(0x1234_5678_9a, RrcEstablishmentCause::MobileOriginatedData)
            .unwrap();
    assert_eq!(rrc_request.bit_len, 48);
    let transport_block =
        encode_msg3_ccch_mac_pdu(&rrc_request.bytes, coding_profile.transport_block_size_bits)
            .unwrap();
    let ofdm = OfdmConfig {
        numerology: 1,
        fft_size: 4096,
    };
    let physical_cell_id = 321;
    let tc_rnti = 0x4601;
    let transmitted = transmit_n48_msg3_pusch_single_layer(
        &transport_block,
        grant,
        tc_rnti,
        physical_cell_id,
        &dmrs_symbols,
        1,
        false,
        ofdm,
    )
    .unwrap();
    let received_grid = sw_nr::phy::OfdmSlotGrid::demodulate(
        ofdm,
        usize::from(grant.target_slot_in_frame % 2),
        &transmitted.iq_samples,
    )
    .unwrap();
    let received = receive_n48_msg3_pusch_single_layer(
        &received_grid,
        grant,
        tc_rnti,
        physical_cell_id,
        &dmrs_symbols,
        1,
        false,
        1.0e-3,
        NormalizedMinSumConfig {
            max_iterations: 30,
            normalization: 0.8,
            llr_clip: 40.0,
        },
    )
    .unwrap();
    assert!(received.decoded.transport_block_crc_valid);
    assert!(received.decoded.all_checks_pass());
    assert_eq!(received.transport_block, transport_block);
    let decoded_ccch = decode_msg3_ccch_mac_pdu(&received.transport_block).unwrap();
    assert_eq!(decoded_ccch.as_slice(), rrc_request.bytes.as_slice());
    println!(
        "Msg3 PUSCH μ=1 slot {} PRBs {}..{}: RRCSetupRequest 48 bits inside TBS {} bits, {} data REs, {} IQ samples, UL-SCH CRC valid",
        grant.target_slot_in_frame,
        grant.start_prb,
        grant.start_prb + grant.prb_count - 1,
        coding_profile.transport_block_size_bits,
        received.data_re.len(),
        transmitted.iq_samples.len(),
    );
}
