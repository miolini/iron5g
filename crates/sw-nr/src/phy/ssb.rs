//! Synchronization-signal placement in the NR SS/PBCH block resource grid.
//!
//! This module maps only PSS and SSS. `None` marks an RE not supplied by this
//! module; it does not mean that RE is a transmitted zero. PBCH and PBCH DM-RS
//! mapping are not implemented here.

use super::{pss_sequence, sss_sequence, SyncSequenceError};

pub const SSB_SYMBOLS: usize = 4;
pub const SSB_SUBCARRIERS: usize = 240;
pub const SYNC_SIGNAL_FIRST_SUBCARRIER: usize = 56;

/// PSS/SSS-only view of the 4-symbol × 240-subcarrier SSB grid.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SsbSyncGrid {
    pub resource_elements: [[Option<i8>; SSB_SUBCARRIERS]; SSB_SYMBOLS],
}

/// Place PSS and SSS according to TS 38.211 V19.5.0 §7.4.3.1, Table 7.4.3.1-1.
pub fn map_ssb_sync_signals(cell_id: u16) -> Result<SsbSyncGrid, SyncSequenceError> {
    let pss = pss_sequence((cell_id % 3) as u8)?;
    let sss = sss_sequence(cell_id)?;
    let mut resource_elements = [[None; SSB_SUBCARRIERS]; SSB_SYMBOLS];
    for index in 0..pss.len() {
        let subcarrier = SYNC_SIGNAL_FIRST_SUBCARRIER + index;
        resource_elements[0][subcarrier] = Some(pss[index]);
        resource_elements[2][subcarrier] = Some(sss[index]);
    }
    Ok(SsbSyncGrid { resource_elements })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_exact_127_symbol_sequences_to_the_normative_ssb_re_ranges() {
        let cell_id = 1007;
        let grid = map_ssb_sync_signals(cell_id).unwrap();
        let pss = pss_sequence((cell_id % 3) as u8).unwrap();
        let sss = sss_sequence(cell_id).unwrap();

        for index in 0..SSB_SUBCARRIERS {
            let pss_expected = if (56..=182).contains(&index) {
                Some(pss[index - SYNC_SIGNAL_FIRST_SUBCARRIER])
            } else {
                None
            };
            let sss_expected = if (56..=182).contains(&index) {
                Some(sss[index - SYNC_SIGNAL_FIRST_SUBCARRIER])
            } else {
                None
            };
            assert_eq!(grid.resource_elements[0][index], pss_expected);
            assert_eq!(grid.resource_elements[2][index], sss_expected);
            assert_eq!(grid.resource_elements[1][index], None);
            assert_eq!(grid.resource_elements[3][index], None);
        }
    }

    #[test]
    fn rejects_invalid_physical_cell_identity() {
        assert_eq!(
            map_ssb_sync_signals(1008),
            Err(SyncSequenceError::InvalidPhysicalCellIdentity(1008))
        );
    }

    #[test]
    fn ssb_candidate_first_symbols_cover_cases_a_through_e() {
        assert_eq!(ssb_first_symbols(SsbCase::A, 4), vec![2, 8, 16, 22]);
        assert_eq!(ssb_first_symbols(SsbCase::A, 8).len(), 8);
        assert_eq!(ssb_first_symbols(SsbCase::B, 4), vec![4, 8, 16, 20]);
        assert_eq!(ssb_first_symbols(SsbCase::C, 8), vec![2, 8, 16, 22, 30, 36, 44, 50]);
        assert_eq!(ssb_first_symbols(SsbCase::D, 64).len(), 64);
        assert_eq!(ssb_first_symbols(SsbCase::D, 64)[0..4], [4, 8, 16, 20]);
        assert_eq!(ssb_first_symbols(SsbCase::E, 64).len(), 64);
        assert_eq!(ssb_first_symbols(SsbCase::E, 64)[0..4], [8, 12, 16, 20]);
    }
}

/// SS/PBCH block subcarrier-spacing / half-frame mapping cases (TS 38.213 §4.1, `PHY-008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsbCase {
    /// 15 kHz SCS, Lmax = 4 or 8
    A,
    /// 30 kHz SCS, Lmax = 4 or 8
    B,
    /// 30 kHz SCS, Lmax = 4 or 8
    C,
    /// 120 kHz SCS (FR2), Lmax = 64
    D,
    /// 240 kHz SCS (FR2), Lmax = 64
    E,
}

/// First OFDM symbol index of every candidate SS/PBCH block in a half-frame (TS 38.213 §4.1).
pub fn ssb_first_symbols(case: SsbCase, l_max: u8) -> Vec<u16> {
    let mut syms = Vec::new();
    match case {
        SsbCase::A | SsbCase::C => {
            let n_vals: &[u16] = if l_max <= 4 { &[0, 1] } else { &[0, 1, 2, 3] };
            for &n in n_vals {
                syms.push(2 + 14 * n);
                syms.push(8 + 14 * n);
            }
        }
        SsbCase::B => {
            let n_vals: &[u16] = if l_max <= 4 { &[0] } else { &[0, 1] };
            for &n in n_vals {
                for base in [4, 8, 16, 20] {
                    syms.push(base + 28 * n);
                }
            }
        }
        SsbCase::D => {
            for &n in &[0u16, 1, 2, 3, 5, 6, 7, 8, 10, 11, 12, 13, 15, 16, 17, 18] {
                for base in [4, 8, 16, 20] {
                    syms.push(base + 28 * n);
                }
            }
        }
        SsbCase::E => {
            for &n in &[0u16, 1, 2, 3, 5, 6, 7, 8] {
                for base in [8, 12, 16, 20, 32, 36, 40, 44] {
                    syms.push(base + 56 * n);
                }
            }
        }
    }
    syms.truncate(usize::from(l_max));
    syms
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
