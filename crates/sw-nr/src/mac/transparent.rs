//! Transparent MAC for broadcast system information (TS 38.321 V19.4.0 section 6.1.4). `std`: uses the PHY PDSCH chain.

use crate::phy::dci::SiDciFields;
use crate::phy::{
    derive_n48_sib1_pdsch_coding_profile, encode_bcch_dl_sch_sib1, encode_sib1,
    prepare_n48_sib1_pdsch_codeword, transmit_prepared_n48_sib1_pdsch_single_layer,
    BroadcastRrcError, OfdmSlotGrid, PdschWaveformError, PreparedSib1PdschCodeword, Sib1Message,
    Sib1PdschAllocation, Sib1PdschTransmission, Sib1TbsError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransparentMacError {
    Rrc(BroadcastRrcError),
    Phy(Sib1TbsError),
    Waveform(PdschWaveformError),
    TransportBlockNotByteAligned(usize),
    EmptyMacSdu,
    MacSduExceedsTransportBlock { sdu_bytes: usize, tb_bytes: usize },
}


impl From<BroadcastRrcError> for TransparentMacError {
    fn from(value: BroadcastRrcError) -> Self {
        Self::Rrc(value)
    }
}

impl From<Sib1TbsError> for TransparentMacError {
    fn from(value: Sib1TbsError) -> Self {
        Self::Phy(value)
    }
}

impl From<PdschWaveformError> for TransparentMacError {
    fn from(value: PdschWaveformError) -> Self {
        Self::Waveform(value)
    }
}

/// Explicit transmit inputs not derived by the current serving-cell/RRC
/// profile composer.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Sib1PdschTransmitConfig {
    pub carrier_subcarriers: usize,
    pub zero_frequency_subcarrier: usize,
    pub slot_within_frame: u16,
    pub dci: SiDciFields,
    pub allocation: Sib1PdschAllocation,
    pub data_scrambling_id: u16,
    pub dmrs_scrambling_id: u16,
    pub dmrs_n_scid: u8,
    pub data_amplitude_scale: f64,
    pub dmrs_amplitude_scale: f64,
}

/// Compose a SIB1 BCCH-DL-SCH SDU into a TS 38.321 §6.1.4 transparent MAC
/// PDU with exactly the supplied transport-block size. Transparent MAC adds
/// no subheader; any remaining TB octets are implicit trailing padding.
pub fn encode_sib1_transparent_mac_pdu(
    sib1: &Sib1Message,
    transport_block_size_bits: usize,
) -> Result<Vec<u8>, TransparentMacError> {
    if transport_block_size_bits % 8 != 0 {
        return Err(TransparentMacError::TransportBlockNotByteAligned(
            transport_block_size_bits,
        ));
    }
    let sib1 = encode_sib1(sib1)?;
    let bcch = encode_bcch_dl_sch_sib1(&sib1.bytes, sib1.bit_len)?;
    let tb_bytes = transport_block_size_bits / 8;
    if bcch.bytes.is_empty() {
        return Err(TransparentMacError::EmptyMacSdu);
    }
    if bcch.bytes.len() > tb_bytes {
        return Err(TransparentMacError::MacSduExceedsTransportBlock {
            sdu_bytes: bcch.bytes.len(),
            tb_bytes,
        });
    }
    let mut pdu = bcch.bytes;
    pdu.resize(tb_bytes, 0);
    Ok(pdu)
}

/// Compose SIB1 RRC through the transparent MAC PDU and allocation-derived
/// DL-SCH coding/rate-matching stages. The returned codeword is ready for the
/// existing PDSCH scrambling and waveform mapper.
pub fn prepare_sib1_dl_sch_codeword(
    sib1: &Sib1Message,
    dci: SiDciFields,
    allocation: Sib1PdschAllocation,
) -> Result<PreparedSib1PdschCodeword, TransparentMacError> {
    let profile = derive_n48_sib1_pdsch_coding_profile(dci, allocation)?;
    let mac_pdu = encode_sib1_transparent_mac_pdu(sib1, profile.transport_block_size_bits)?;
    let transport_block_bits = mac_pdu
        .iter()
        .flat_map(|octet| (0..8).rev().map(move |shift| (octet >> shift) & 1))
        .collect::<Vec<_>>();
    Ok(prepare_n48_sib1_pdsch_codeword(
        &transport_block_bits,
        dci,
        allocation,
    )?)
}

/// Compose SIB1 RRC through transparent MAC, grant-sized DL-SCH coding, and
/// the current single-layer QPSK PDSCH waveform mapper.
pub fn transmit_sib1_pdsch(
    grid: &mut OfdmSlotGrid,
    sib1: &Sib1Message,
    config: Sib1PdschTransmitConfig,
) -> Result<Sib1PdschTransmission, TransparentMacError> {
    let codeword = prepare_sib1_dl_sch_codeword(sib1, config.dci, config.allocation)?;
    Ok(transmit_prepared_n48_sib1_pdsch_single_layer(
        grid,
        config.carrier_subcarriers,
        config.zero_frequency_subcarrier,
        config.slot_within_frame,
        crate::phy::sib1_coreset0_first_prb(config.dci, config.allocation)?,
        config.allocation,
        0xffff, // SI-RNTI
        config.data_scrambling_id,
        config.dmrs_scrambling_id,
        config.dmrs_n_scid,
        config.data_amplitude_scale,
        config.dmrs_amplitude_scale,
        codeword,
    )?)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
