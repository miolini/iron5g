use sw_nr::mac::{encode_random_access_response_transport_block, RandomAccessResponse};
use sw_nr::phy::dci::{PdcchAggregationLevel, RaRntiDciFields};
use sw_nr::phy::{
    derive_n48_ra_rnti_pdsch_coding_profile, receive_n48_random_access_response,
    resolve_n48_ra_rnti_pdsch_allocation, transmit_n48_ra_rnti_css_candidate,
    transmit_n48_ra_rnti_pdsch_single_layer, CommonSubcarrierSpacing, Complex64, DmrsTypeAPosition,
    MasterInformationBlock, NormalizedMinSumConfig, OfdmConfig, OfdmSlotGrid, PdcchConfigSib1,
    Sib1RaSearchSpace, N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER,
};

fn main() {
    let mib = MasterInformationBlock {
        system_frame_number: 0,
        common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
        ssb_subcarrier_offset: 8,
        dmrs_type_a_position: DmrsTypeAPosition::Symbol2,
        pdcch_config_sib1: PdcchConfigSib1 {
            control_resource_set_zero: 0,
            search_space_zero: 0,
        },
        cell_barred: false,
        intra_frequency_reselection_allowed: true,
        spare: 0,
    };
    let search_space = Sib1RaSearchSpace {
        search_space_id: 1,
        period_slots: 1,
        offset_slots: 0,
        monitoring_symbols: [true; 14],
        candidate_counts: [0, 0, 1, 0, 0],
    };
    let dci = RaRntiDciFields {
        coreset_zero_index: 0,
        start_rb: 0,
        length_rbs: 2,
        time_domain_assignment: 4,
        vrb_to_prb_mapping: 0,
        mcs: 9,
        tb_scaling: 0,
    };
    let allocation = resolve_n48_ra_rnti_pdsch_allocation(mib, 8, dci, None).unwrap();
    let data_re_per_prb = usize::from(allocation.symbol_count) * 12
        - usize::from(allocation.dmrs_cdm_groups_without_data) * 6;
    let coding = derive_n48_ra_rnti_pdsch_coding_profile(
        dci,
        data_re_per_prb,
        usize::from(allocation.prb_count),
    )
    .unwrap();
    let expected_rar = RandomAccessResponse {
        rapid: 7,
        timing_advance_command: 0x123,
        uplink_grant: 0x1234567,
        temporary_c_rnti: 0x4601,
    };
    let rar_tb = encode_random_access_response_transport_block(
        expected_rar,
        coding.transport_block_size_bits,
    )
    .unwrap();

    let config = OfdmConfig {
        numerology: 1,
        fft_size: 4096,
    };
    let mut grid = OfdmSlotGrid {
        config,
        slot_in_subframe: 0,
        symbols: vec![vec![Complex64::ZERO; config.fft_size]; 14],
    };
    let physical_cell_id = 321;
    let ra_rnti = 267;
    let pdcch = transmit_n48_ra_rnti_css_candidate(
        &mut grid,
        0,
        0,
        physical_cell_id,
        mib,
        8,
        search_space,
        dci,
        ra_rnti,
        PdcchAggregationLevel::Four,
        0,
    )
    .unwrap();
    let pdsch = transmit_n48_ra_rnti_pdsch_single_layer(
        &mut grid,
        106 * 12,
        N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER,
        0,
        dci,
        allocation,
        ra_rnti,
        physical_cell_id,
        physical_cell_id,
        0,
        1.0,
        1.0,
        &rar_tb,
    )
    .unwrap();
    let received = receive_n48_random_access_response(
        &grid,
        &grid,
        0,
        0,
        0,
        physical_cell_id,
        mib,
        8,
        search_space,
        None,
        ra_rnti,
        physical_cell_id,
        physical_cell_id,
        0,
        1.0,
        1.0,
        1.0e-3,
        NormalizedMinSumConfig {
            max_iterations: 30,
            normalization: 0.8,
            llr_clip: 40.0,
        },
    )
    .unwrap();
    assert!(received.pdsch.decoded.transport_block_crc_valid);
    assert_eq!(received.rar, expected_rar);
    println!(
        "RA-RNTI {ra_rnti}: CCEs {:?}, TBS {} bits, CRC valid, recovered RAPID {} TA {} UL grant 0x{:07x} temporary C-RNTI 0x{:04x}",
        pdcch.coreset_grid.cces,
        pdsch.coding_profile.transport_block_size_bits,
        received.rar.rapid,
        received.rar.timing_advance_command,
        received.rar.uplink_grant,
        received.rar.temporary_c_rnti
    );
}
