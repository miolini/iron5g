//! Complete four-symbol SS/PBCH block RE assembly (TS 38.211 §7.4.3.1).

use super::pbch::{PbchDmrsError, PbchDmrsGrid};
use super::pbch_code::{PbchCodedSymbols, PBCH_MODULATED_SYMBOLS};
use super::ssb::{map_ssb_sync_signals, SsbSyncGrid, SSB_SUBCARRIERS, SSB_SYMBOLS};
use super::{Complex64, SyncSequenceError};

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SsbPowerFactors {
    /// Linear complex-amplitude scale for the PSS and SSS symbols.
    pub sync: f64,
    /// Linear complex-amplitude scale for PBCH data symbols.
    pub pbch: f64,
    /// Linear complex-amplitude scale for PBCH DM-RS symbols.
    pub dmrs: f64,
}

/// Selected relative EPRE profile: PSS, SSS, PBCH data, and PBCH DM-RS all
/// have equal EPRE. TS 38.213 permits PSS at 0 dB or +3 dB relative to SSS;
/// this profile selects 0 dB. Absolute `ss-PBCH-BlockPower` is not implied.
pub const N48_SSB_POWER_FACTORS: SsbPowerFactors = SsbPowerFactors {
    sync: 1.0,
    pbch: 1.0,
    dmrs: 1.0,
};

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SsbGrid {
    /// `None` is an RE outside the SSB's defined signal/zero regions.
    pub resource_elements: [[Option<Complex64>; SSB_SUBCARRIERS]; SSB_SYMBOLS],
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SsbGridError {
    Sync(SyncSequenceError),
    Dmrs(PbchDmrsError),
    InvalidPowerFactor,
    ParameterMismatch,
    InvalidPbchSymbol { index: usize, value: Complex64 },
    UnexpectedDmrsAt { symbol: usize, subcarrier: usize },
    MissingDmrsAt { symbol: usize, subcarrier: usize },
    PbchSymbolCount { expected: usize, actual: usize },
}

/// Assemble PSS, SSS, PBCH data, PBCH DM-RS, and TS 38.211 table-defined
/// zero REs into a single SSB grid. PBCH data order is increasing subcarrier
/// `k`, then symbol `l`, as specified by §7.4.3.1.3. Power factors come from
/// the caller's TS 38.213 power allocation profile.
pub fn map_ssb_grid(
    cell_id: u16,
    data: &PbchCodedSymbols,
    dmrs: &PbchDmrsGrid,
    power: SsbPowerFactors,
) -> Result<SsbGrid, SsbGridError> {
    if data.physical_cell_id != cell_id || dmrs.physical_cell_id != cell_id {
        return Err(SsbGridError::ParameterMismatch);
    }
    if data.candidate_set != dmrs.candidate_set {
        return Err(SsbGridError::ParameterMismatch);
    }
    if ![power.sync, power.pbch, power.dmrs]
        .into_iter()
        .all(|v| v.is_finite() && v >= 0.0)
    {
        return Err(SsbGridError::InvalidPowerFactor);
    }
    for (index, &value) in data.symbols.iter().enumerate() {
        if !value.re.is_finite() || !value.im.is_finite() {
            return Err(SsbGridError::InvalidPbchSymbol { index, value });
        }
    }
    let sync = map_ssb_sync_signals(cell_id).map_err(SsbGridError::Sync)?;
    let mut grid = [[None; SSB_SUBCARRIERS]; SSB_SYMBOLS];

    // Table 7.4.3.1-1 explicitly marks these REs as zero.
    for k in 0..SSB_SUBCARRIERS {
        if !matches!(k, 56..=182) {
            grid[0][k] = Some(Complex64::ZERO);
        }
    }
    for k in 48..56 {
        grid[2][k] = Some(Complex64::ZERO);
    }
    for k in 183..192 {
        grid[2][k] = Some(Complex64::ZERO);
    }

    place_sync(&mut grid, &sync, power.sync);

    // DM-RS table locations are a subset of PBCH's symbol/subcarrier regions.
    for l in 0..SSB_SYMBOLS {
        for k in 0..SSB_SUBCARRIERS {
            if let Some(value) = dmrs.resource_elements[l][k] {
                if !pbch_region(l, k) {
                    return Err(SsbGridError::UnexpectedDmrsAt {
                        symbol: l,
                        subcarrier: k,
                    });
                }
                grid[l][k] = Some(scale(value, power.dmrs));
            } else if is_dmrs_location(cell_id, l, k) {
                return Err(SsbGridError::MissingDmrsAt {
                    symbol: l,
                    subcarrier: k,
                });
            }
        }
    }

    // TS 38.211 V19.5.0 7.4.3.1.3: "in increasing order of first the index k and then the index l", i.e. k runs
    // fastest (frequency first). Checked against srsRAN_4G (sw-nr tests/polar_srsran_oracle.rs).
    let mut index = 0;
    for l in 0..SSB_SYMBOLS {
        for k in 0..SSB_SUBCARRIERS {
            if pbch_region(l, k) && dmrs.resource_elements[l][k].is_none() {
                if index >= PBCH_MODULATED_SYMBOLS {
                    return Err(SsbGridError::PbchSymbolCount {
                        expected: PBCH_MODULATED_SYMBOLS,
                        actual: index + 1,
                    });
                }
                grid[l][k] = Some(scale(data.symbols[index], power.pbch));
                index += 1;
            }
        }
    }
    if index != PBCH_MODULATED_SYMBOLS {
        return Err(SsbGridError::PbchSymbolCount {
            expected: PBCH_MODULATED_SYMBOLS,
            actual: index,
        });
    }
    Ok(SsbGrid {
        resource_elements: grid,
    })
}

fn place_sync(
    grid: &mut [[Option<Complex64>; SSB_SUBCARRIERS]; SSB_SYMBOLS],
    sync: &SsbSyncGrid,
    scale_factor: f64,
) {
    for l in [0, 2] {
        for k in 56..=182 {
            if let Some(value) = sync.resource_elements[l][k] {
                grid[l][k] = Some(Complex64::new(f64::from(value) * scale_factor, 0.0));
            }
        }
    }
}

pub(super) fn pbch_region(l: usize, k: usize) -> bool {
    match l {
        1 | 3 => true,
        2 => k <= 47 || (192..=239).contains(&k),
        _ => false,
    }
}

pub(super) fn is_dmrs_location(cell_id: u16, l: usize, k: usize) -> bool {
    if !matches!(l, 1..=3) || k % 4 != usize::from(cell_id % 4) {
        return false;
    }
    match l {
        1 | 3 => true,
        2 => {
            let v = usize::from(cell_id % 4);
            k <= v + 44 || k >= 192 + v
        }
        _ => false,
    }
}

fn scale(value: Complex64, factor: f64) -> Complex64 {
    Complex64::new(value.re * factor, value.im * factor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::{map_pbch_dmrs, prepare_pbch_payload, SsbCandidateSet, PBCH_PAYLOAD_BITS};

    #[test]
    fn maps_exact_ssb_signal_data_dmrs_and_zero_re_sets() {
        let cell_id = 1007;
        let candidate_index = 2;
        let half_frame = 0;
        let candidate_set = SsbCandidateSet::Four;
        let payload = prepare_pbch_payload([0; PBCH_PAYLOAD_BITS], candidate_set)
            .unwrap()
            .encode(cell_id, 0, candidate_index, candidate_set)
            .unwrap();
        let dmrs = map_pbch_dmrs(cell_id, candidate_index, half_frame, candidate_set).unwrap();
        let grid = map_ssb_grid(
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

        let mut data_count = 0;
        let mut dmrs_count = 0;
        for l in 0..SSB_SYMBOLS {
            for k in 0..SSB_SUBCARRIERS {
                let value = grid.resource_elements[l][k];
                if dmrs.resource_elements[l][k].is_some() {
                    dmrs_count += 1;
                    assert_eq!(value, dmrs.resource_elements[l][k]);
                } else if pbch_region(l, k) {
                    data_count += 1;
                    assert!(value.is_some());
                }
            }
        }
        assert_eq!(data_count, PBCH_MODULATED_SYMBOLS);
        assert_eq!(dmrs_count, 144);
        assert_eq!(grid.resource_elements[0][0], Some(Complex64::ZERO));
        assert_eq!(grid.resource_elements[2][50], Some(Complex64::ZERO));
        let sync = map_ssb_sync_signals(cell_id).unwrap();
        assert_eq!(
            grid.resource_elements[0][56],
            Some(Complex64::new(
                f64::from(sync.resource_elements[0][56].unwrap()),
                0.0
            ))
        );
        assert_eq!(
            grid.resource_elements[2][56],
            Some(Complex64::new(
                f64::from(sync.resource_elements[2][56].unwrap()),
                0.0
            ))
        );
    }

    #[test]
    fn rejects_invalid_power_and_missing_dmrs() {
        let candidate_set = SsbCandidateSet::Four;
        let payload = prepare_pbch_payload([0; PBCH_PAYLOAD_BITS], candidate_set)
            .unwrap()
            .encode(1, 0, 0, candidate_set)
            .unwrap();
        let mut dmrs = map_pbch_dmrs(1, 0, 0, candidate_set).unwrap();
        assert_eq!(
            map_ssb_grid(
                1,
                &payload,
                &dmrs,
                SsbPowerFactors {
                    sync: -1.0,
                    pbch: 1.0,
                    dmrs: 1.0
                }
            ),
            Err(SsbGridError::InvalidPowerFactor)
        );
        dmrs.resource_elements[1][1] = None;
        assert!(matches!(
            map_ssb_grid(
                1,
                &payload,
                &dmrs,
                SsbPowerFactors {
                    sync: 1.0,
                    pbch: 1.0,
                    dmrs: 1.0
                }
            ),
            Err(SsbGridError::MissingDmrsAt { .. })
        ));
    }

    #[test]
    fn rejects_data_and_dmrs_from_different_cells_or_profiles() {
        let four = SsbCandidateSet::Four;
        let data = prepare_pbch_payload([0; PBCH_PAYLOAD_BITS], four)
            .unwrap()
            .encode(1, 0, 0, four)
            .unwrap();
        let dmrs_other_cell = map_pbch_dmrs(2, 0, 0, four).unwrap();
        let power = SsbPowerFactors {
            sync: 1.0,
            pbch: 1.0,
            dmrs: 1.0,
        };
        assert_eq!(
            map_ssb_grid(1, &data, &dmrs_other_cell, power),
            Err(SsbGridError::ParameterMismatch)
        );

        let eight = SsbCandidateSet::Eight;
        let dmrs_other_profile = map_pbch_dmrs(1, 0, 0, eight).unwrap();
        assert_eq!(
            map_ssb_grid(1, &data, &dmrs_other_profile, power),
            Err(SsbGridError::ParameterMismatch)
        );
    }
}
