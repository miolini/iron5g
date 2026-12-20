//! Release-19 n48 SSB construction at the gNB O-DU/O-RU boundary.
//!
//! This emits actual BCH/PBCH/PSS/SSS resource elements as O-RAN Section Type
//! 1 Ethernet frames. It is an SSB cell-broadcast slice, not a complete gNB.

use crate::oran_fronthaul::{
    encode_ethernet_section_pair, encode_n48_grid_symbol_pair_for_carrier, EncodeError,
    EthernetConfig, EthernetError, EthernetSectionPair, IqQuantizationScale, SymbolTime,
};
use crate::phy::{
    build_n48_40mhz_ssb_iq, build_n48_ssb_iq, Complex64, MasterInformationBlock, N48SsbTxConfig,
    N48SsbTxError, OfdmSlotGrid, SYMBOLS_PER_SLOT,
};
use crate::radio::{Fr1Profile, ProfileError, N48_3600_MHZ_40MHZ_PROFILE, N48_3600_MHZ_PROFILE};
use crate::timing::{TimingProfileError, N48_CELL_TIMING_PROFILE};

/// n48 carrier-width selection for the current frequency-grid implementations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum N48SsbBandwidthProfile {
    /// Candidate standalone-cell profile with 106 PRBs.
    Mhz40,
    /// 273-PRB laboratory prototype; standalone UE minimum requirements are
    /// restricted by the applicable band-combination note.
    Mhz100Experimental,
}

impl N48SsbBandwidthProfile {
    pub const fn radio_profile(self) -> Fr1Profile {
        match self {
            Self::Mhz40 => N48_3600_MHZ_40MHZ_PROFILE,
            Self::Mhz100Experimental => N48_3600_MHZ_PROFILE,
        }
    }

    pub const fn carrier_prbs(self) -> u16 {
        self.radio_profile().transmission_bandwidth_prbs
    }
}

/// Radio and transport configuration for one gNB SSB slot.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48SsbFronthaulConfig {
    pub bandwidth: N48SsbBandwidthProfile,
    pub physical_cell_id: u16,
    pub mib: MasterInformationBlock,
    pub type0_pdcch_repetition_enabled: bool,
    pub ofdm: crate::phy::OfdmConfig,
    pub eaxc_id: u16,
    pub cplane_sequence_id: u8,
    pub uplane_sequence_id: u8,
    pub control_ethernet: EthernetConfig,
    pub user_ethernet: EthernetConfig,
    pub iq_scale: IqQuantizationScale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48SsbSlotTime {
    /// SFN carried by PBCH; must match `frame_id` modulo 256.
    pub system_frame_number: u16,
    /// O-RAN's 8-bit frame identifier.
    pub frame_id: u8,
    pub subframe_id: u8,
    /// Slot within the subframe for μ=1 (0 or 1).
    pub slot_id: u8,
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum N48SsbFronthaulError {
    InvalidTime,
    Profile(ProfileError),
    Timing(TimingProfileError),
    Transmit(N48SsbTxError),
    Encode(EncodeError),
    Ethernet(EthernetError),
}

/// Build the scheduled n48 SSB sections for one μ=1 slot.
///
/// The caller supplies the SFN and radio transport parameters. Slots outside
/// the configured eight-candidate SSB window return an empty list. For a
/// scheduled slot, each emitted pair contains one Type 2 C-plane frame and
/// its matching Type 0 U-plane frame; send each pair in that order.
pub fn encode_n48_ssb_slot_fronthaul(
    config: N48SsbFronthaulConfig,
    time: N48SsbSlotTime,
) -> Result<Vec<EthernetSectionPair>, N48SsbFronthaulError> {
    if time.system_frame_number > 1023
        || time.frame_id != time.system_frame_number as u8
        || time.subframe_id > 9
        || time.slot_id > 1
    {
        return Err(N48SsbFronthaulError::InvalidTime);
    }
    let frequency = config.bandwidth.radio_profile();
    frequency
        .validate()
        .map_err(N48SsbFronthaulError::Profile)?;
    if time.system_frame_number % 2 != 0 {
        return Ok(Vec::new());
    }
    let schedules = N48_CELL_TIMING_PROFILE
        .candidate_times(frequency)
        .map_err(N48SsbFronthaulError::Timing)?;
    let slot_in_period = usize::from(time.subframe_id) * 2 + usize::from(time.slot_id);
    let scheduled: Vec<_> = schedules
        .into_iter()
        .filter(|candidate| usize::from(candidate.slot_in_period) == slot_in_period)
        .collect();
    if scheduled.is_empty() {
        return Ok(Vec::new());
    }

    let mib = MasterInformationBlock {
        system_frame_number: time.system_frame_number,
        ..config.mib
    };
    let mut composed = OfdmSlotGrid {
        config: config.ofdm,
        slot_in_subframe: usize::from(time.slot_id),
        symbols: vec![vec![Complex64::ZERO; config.ofdm.fft_size]; SYMBOLS_PER_SLOT],
    };
    let mut sections = Vec::new();
    let mut c_sequence = config.cplane_sequence_id;
    let mut u_sequence = config.uplane_sequence_id;

    for candidate in scheduled {
        let tx_config = N48SsbTxConfig {
            physical_cell_id: config.physical_cell_id,
            mib,
            candidate_index: candidate.candidate_index,
            type0_pdcch_repetition_enabled: config.type0_pdcch_repetition_enabled,
            ofdm: config.ofdm,
        };
        let transmission = match config.bandwidth {
            N48SsbBandwidthProfile::Mhz40 => build_n48_40mhz_ssb_iq(tx_config),
            N48SsbBandwidthProfile::Mhz100Experimental => build_n48_ssb_iq(tx_config),
        }
        .map_err(N48SsbFronthaulError::Transmit)?;
        let carrier_grid = &transmission.carrier_grid;
        let start_prb = carrier_grid.first_subcarrier / 12;
        let end_subcarrier = carrier_grid.first_subcarrier + 240;
        let end_prb = end_subcarrier.div_ceil(12);
        let num_prbs = end_prb - start_prb;
        for (destination, source) in composed
            .symbols
            .iter_mut()
            .zip(transmission.ofdm_slot.grid.symbols.iter())
        {
            for (destination_bin, source_bin) in destination.iter_mut().zip(source) {
                *destination_bin = Complex64::new(
                    destination_bin.re + source_bin.re,
                    destination_bin.im + source_bin.im,
                );
            }
        }
        for ssb_symbol in 0..4 {
            let symbol_id = usize::from(candidate.first_symbol_in_slot) + ssb_symbol;
            let radio_time = SymbolTime {
                frame_id: time.frame_id,
                subframe_id: time.subframe_id,
                slot_id: time.slot_id,
                symbol_id: symbol_id as u8,
            };
            let pair = encode_n48_grid_symbol_pair_for_carrier(
                config.eaxc_id,
                c_sequence,
                u_sequence,
                u16::from(candidate.candidate_index) * 4 + ssb_symbol as u16,
                start_prb as u16,
                num_prbs as u16,
                config.bandwidth.carrier_prbs(),
                radio_time,
                &composed,
                config.iq_scale,
            )
            .map_err(N48SsbFronthaulError::Encode)?;
            sections.push(
                encode_ethernet_section_pair(config.control_ethernet, config.user_ethernet, &pair)
                    .map_err(N48SsbFronthaulError::Ethernet)?,
            );
            c_sequence = c_sequence.wrapping_add(1);
            u_sequence = u_sequence.wrapping_add(1);
        }
    }
    Ok(sections)
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
