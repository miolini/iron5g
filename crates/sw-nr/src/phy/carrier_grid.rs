//! Frequency-domain placement of an SSB in the configured carrier grid.

use super::ssb_grid::SsbGrid;
use super::{Complex64, SSB_SUBCARRIERS, SSB_SYMBOLS};
use crate::radio::{Fr1Profile, ProfileError};

pub const N48_CARRIER_SUBCARRIERS: usize = 273 * 12;
/// Configured 40 MHz, 30 kHz SCS initial-BWP carrier used by CORESET#0 and
/// the current n48 random-access profile.
pub const N48_40MHZ_CARRIER_SUBCARRIERS: usize = 106 * 12;
pub const N48_40MHZ_CARRIER_ZERO_FREQUENCY_SUBCARRIER: usize = N48_40MHZ_CARRIER_SUBCARRIERS / 2;

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct CarrierSsbGrid {
    /// Four consecutive SSB symbols, represented over the full carrier's
    /// 273-PRB frequency grid. `None` is outside the SSB's 240-subcarrier span.
    pub resource_elements: Box<[[Option<Complex64>; N48_CARRIER_SUBCARRIERS]; SSB_SYMBOLS]>,
    pub first_subcarrier: usize,
    pub carrier_subcarriers: usize,
}

impl CarrierSsbGrid {
    pub fn empty(first_subcarrier: usize) -> Self {
        let elements = vec![[None; N48_CARRIER_SUBCARRIERS]; SSB_SYMBOLS].into_boxed_slice();
        let resource_elements = match elements.try_into() {
            Ok(elements) => elements,
            Err(_) => unreachable!("vector has exactly SSB_SYMBOLS entries"),
        };
        Self {
            resource_elements,
            first_subcarrier,
            carrier_subcarriers: N48_CARRIER_SUBCARRIERS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum CarrierGridError {
    Profile(ProfileError),
    UnsupportedCarrierGridSize(u16),
    SsbCarrierScsMismatch { ssb_khz: u16, carrier_khz: u16 },
    SsbNotSubcarrierAligned,
    SsbOutsideCarrier { first: usize, count: usize },
}

/// Place the standards-derived SSB into the carrier's frequency grid. The
/// profile must validate, and the SSB and carrier numerologies must match for
/// this frequency-domain view. OFDM symbol timing and frame/slot placement
/// remain separate procedures.
pub fn map_ssb_to_carrier(
    profile: Fr1Profile,
    ssb: &SsbGrid,
) -> Result<CarrierSsbGrid, CarrierGridError> {
    profile.validate().map_err(CarrierGridError::Profile)?;
    if !matches!(profile.transmission_bandwidth_prbs, 106 | 273) {
        return Err(CarrierGridError::UnsupportedCarrierGridSize(
            profile.transmission_bandwidth_prbs,
        ));
    }
    if profile.ssb_subcarrier_spacing_khz != profile.subcarrier_spacing_khz {
        return Err(CarrierGridError::SsbCarrierScsMismatch {
            ssb_khz: profile.ssb_subcarrier_spacing_khz,
            carrier_khz: profile.subcarrier_spacing_khz,
        });
    }

    let point_a_hz = crate::radio::nr_arfcn_to_frequency_hz(
        profile.absolute_frequency_point_a_arfcn,
    )
    .ok_or(CarrierGridError::Profile(ProfileError::InvalidPointAArfcn(
        profile.absolute_frequency_point_a_arfcn,
    )))?;
    let ssb_center_hz = crate::radio::gscn_to_frequency_hz(profile.ssb_gscn)
        .expect("validated profile has a valid GSCN");
    let ssb_scs_hz = u64::from(profile.ssb_subcarrier_spacing_khz) * 1_000;
    let ssb_lowest_hz = ssb_center_hz - (SSB_SUBCARRIERS as u64 - 1) * ssb_scs_hz / 2;
    let carrier_scs_hz = u64::from(profile.subcarrier_spacing_khz) * 1_000;
    let offset_hz = ssb_lowest_hz - point_a_hz;
    if offset_hz % carrier_scs_hz != 0 {
        return Err(CarrierGridError::SsbNotSubcarrierAligned);
    }
    let first_subcarrier =
        usize::try_from(offset_hz / carrier_scs_hz).expect("profile frequency offset fits usize");
    let carrier_subcarriers = usize::from(profile.transmission_bandwidth_prbs) * 12;
    if first_subcarrier + SSB_SUBCARRIERS > carrier_subcarriers {
        return Err(CarrierGridError::SsbOutsideCarrier {
            first: first_subcarrier,
            count: SSB_SUBCARRIERS,
        });
    }

    let mut carrier_grid = CarrierSsbGrid::empty(first_subcarrier);
    carrier_grid.carrier_subcarriers = carrier_subcarriers;
    for l in 0..SSB_SYMBOLS {
        for k in 0..SSB_SUBCARRIERS {
            carrier_grid.resource_elements[l][first_subcarrier + k] = ssb.resource_elements[l][k];
        }
    }
    Ok(carrier_grid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::{
        build_pbch_payload, map_pbch_dmrs, map_ssb_grid, CommonSubcarrierSpacing,
        DmrsTypeAPosition, MasterInformationBlock, PbchTimingInput, PdcchConfigSib1,
        SsbCandidateSet, SsbPowerFactors,
    };
    use crate::radio::N48_3600_MHZ_PROFILE;

    #[test]
    fn maps_the_ssb_to_subcarrier_94_of_the_n48_carrier() {
        let cell_id = 321;
        let candidate_set = SsbCandidateSet::Eight;
        let profile = N48_3600_MHZ_PROFILE;
        let mib = MasterInformationBlock {
            system_frame_number: 0,
            common_subcarrier_spacing: CommonSubcarrierSpacing::Khz30,
            ssb_subcarrier_offset: profile.mib_ssb_subcarrier_offset(),
            dmrs_type_a_position: DmrsTypeAPosition::Symbol2,
            pdcch_config_sib1: PdcchConfigSib1 {
                control_resource_set_zero: 0,
                search_space_zero: 0,
            },
            cell_barred: false,
            intra_frequency_reselection_allowed: true,
            spare: 0,
        };
        let timing = PbchTimingInput {
            system_frame_number: 0,
            half_frame: 0,
            candidate_index: 5,
            candidate_set,
            ssb_subcarrier_offset_msb: profile.pbch_ssb_subcarrier_offset_msb(),
            type0_pdcch_repetition_enabled: false,
        };
        let payload = build_pbch_payload(mib, timing)
            .unwrap()
            .encode(cell_id, 0, 5, candidate_set)
            .unwrap();
        let dmrs = map_pbch_dmrs(cell_id, 5, 0, candidate_set).unwrap();
        let ssb = map_ssb_grid(
            cell_id,
            &payload,
            &dmrs,
            SsbPowerFactors {
                sync: 1.0,
                pbch: 1.0,
                dmrs: 1.0,
            },
        )
        .unwrap();
        let carrier = map_ssb_to_carrier(profile, &ssb).unwrap();
        assert_eq!(carrier.first_subcarrier, 94);
        for l in 0..SSB_SYMBOLS {
            assert!(carrier.resource_elements[l][0].is_none());
            assert_eq!(
                carrier.resource_elements[l][94],
                ssb.resource_elements[l][0]
            );
            assert_eq!(
                carrier.resource_elements[l][333],
                ssb.resource_elements[l][239]
            );
            assert!(carrier.resource_elements[l][334].is_none());
        }
    }

    #[test]
    fn profile_rejects_unvalidated_carrier_placement() {
        let grid = SsbGrid {
            resource_elements: [[None; SSB_SUBCARRIERS]; SSB_SYMBOLS],
        };
        let mut profile = N48_3600_MHZ_PROFILE;
        profile.k_ssb_15khz_subcarriers = 19;
        assert!(matches!(
            map_ssb_to_carrier(profile, &grid),
            Err(CarrierGridError::Profile(ProfileError::InvalidKssb { .. }))
        ));
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
