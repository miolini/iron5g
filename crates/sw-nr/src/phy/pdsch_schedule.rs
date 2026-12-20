//! Bounded common-search-space PDSCH scheduling derived from DCI format 1_0.

use super::dci::{RaRntiDciFields, SiDciFields, SiIndicator};
use super::rrc::{Sib1PdschMappingType, Sib1PdschTimeDomainAllocation};
use super::{DmrsTypeAPosition, MasterInformationBlock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PdschScheduleError {
    NotSib1,
    UnsupportedVrbToPrbMapping(u8),
    InvalidTimeDomainAssignment(u8),
    InvalidTimeDomainAllocationList,
    InvalidStartLengthIndicator(u8),
    DmrsOutsideAllocation {
        dmrs_symbol: u8,
        start_symbol: u8,
        symbol_count: u8,
    },
    CoresetPlacement(crate::coreset::CoresetPlacementError),
}

/// Compatibility name for the original SIB1-only scheduling entry point.
pub type Sib1ScheduleError = PdschScheduleError;

/// Resolved PDSCH resources in the selected n48 40 MHz carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PdschAllocation {
    /// Slot offset K0; zero means the PDSCH is in the PDCCH slot.
    pub slot_offset: u8,
    pub first_prb: u16,
    pub prb_count: u16,
    pub start_symbol: u8,
    pub symbol_count: u8,
    pub mapping_type: Sib1PdschMappingType,
    pub dmrs_symbol: u8,
    pub dmrs_cdm_groups_without_data: u8,
}

impl PdschAllocation {
    /// Whether DCI 1_0's assumed `dmrs-AdditionalPosition=pos2` keeps the
    /// allocation to its front-loaded DM-RS symbol under TS 38.211 Table
    /// 7.4.1.1.2-3.
    pub fn requires_additional_dmrs_for_dci_1_0(self) -> bool {
        match self.mapping_type {
            Sib1PdschMappingType::TypeA => {
                u16::from(self.start_symbol) + u16::from(self.symbol_count) > 7
            }
            Sib1PdschMappingType::TypeB => self.symbol_count > 4,
        }
    }
}

/// Compatibility name for the original SIB1 allocation type.
pub type Sib1PdschAllocation = PdschAllocation;

/// Resolve the SI-RNTI DCI allocation into carrier PRBs and the normal-CP
/// Default-A time-domain table from TS 38.214 Table 5.1.2.1.1-2. The selected
/// profile has K0=0, one layer, and non-interleaved VRB mapping.
pub fn resolve_n48_sib1_pdsch_allocation(
    mib: MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    dci: SiDciFields,
) -> Result<Sib1PdschAllocation, Sib1ScheduleError> {
    if dci.si_indicator != SiIndicator::Sib1 {
        return Err(PdschScheduleError::NotSib1);
    }
    resolve_n48_common_pdsch_allocation(
        mib,
        ssb_subcarrier_offset,
        dci.start_rb,
        dci.length_rbs,
        dci.time_domain_assignment,
        dci.vrb_to_prb_mapping,
        None,
    )
}

/// Resolve an RA-RNTI/MsgB-RNTI DCI 1_0 assignment. Pass the cell's
/// `pdsch-TimeDomainAllocationList` from PDSCH-ConfigCommon when present;
/// `None` selects the applicable normal-CP Default-A table. This bounded
/// profile supports non-interleaved VRB mapping.
pub fn resolve_n48_ra_rnti_pdsch_allocation(
    mib: MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    dci: RaRntiDciFields,
    time_domain_allocations: Option<&[Sib1PdschTimeDomainAllocation]>,
) -> Result<PdschAllocation, PdschScheduleError> {
    resolve_n48_common_pdsch_allocation(
        mib,
        ssb_subcarrier_offset,
        dci.start_rb,
        dci.length_rbs,
        dci.time_domain_assignment,
        dci.vrb_to_prb_mapping,
        time_domain_allocations,
    )
}

fn resolve_n48_common_pdsch_allocation(
    mib: MasterInformationBlock,
    ssb_subcarrier_offset: u8,
    start_rb: u8,
    length_rbs: u8,
    time_domain_assignment: u8,
    vrb_to_prb_mapping: u8,
    time_domain_allocations: Option<&[Sib1PdschTimeDomainAllocation]>,
) -> Result<PdschAllocation, PdschScheduleError> {
    if vrb_to_prb_mapping != 0 {
        return Err(PdschScheduleError::UnsupportedVrbToPrbMapping(
            vrb_to_prb_mapping,
        ));
    }
    let (coreset, coreset_first_prb) =
        crate::coreset::n48_40mhz_coreset_placement_for_mib(mib, ssb_subcarrier_offset)
            .map_err(PdschScheduleError::CoresetPlacement)?;
    let start_prb = u16::from(start_rb);
    let prb_count = u16::from(length_rbs);
    if prb_count == 0 || start_prb + prb_count > u16::from(coreset.resource_blocks) {
        return Err(PdschScheduleError::CoresetPlacement(
            crate::coreset::CoresetPlacementError::OutsideCarrier,
        ));
    }

    // Default-A normal-CP rows (m=0..15). Entries are (S,L) for
    // dmrs-TypeA-Position=2 and 3, from TS 38.214 Table 5.1.2.1.1-2.
    let pos2: [(u8, u8); 16] = [
        (2, 12),
        (2, 10),
        (2, 9),
        (2, 7),
        (2, 5),
        (9, 4),
        (4, 4),
        (5, 7),
        (5, 2),
        (9, 2),
        (12, 2),
        (1, 13),
        (1, 6),
        (2, 4),
        (4, 7),
        (8, 4),
    ];
    let pos3: [(u8, u8); 16] = [
        (3, 11),
        (3, 9),
        (3, 8),
        (3, 6),
        (3, 4),
        (10, 4),
        (6, 4),
        (5, 7),
        (5, 2),
        (9, 2),
        (12, 2),
        (1, 13),
        (1, 6),
        (2, 4),
        (4, 7),
        (8, 4),
    ];
    let index = usize::from(time_domain_assignment);
    let (slot_offset, start_symbol, symbol_count, mapping_type) =
        if let Some(allocations) = time_domain_allocations {
            if allocations.is_empty() || allocations.len() > 16 {
                return Err(PdschScheduleError::InvalidTimeDomainAllocationList);
            }
            let allocation =
                allocations
                    .get(index)
                    .ok_or(PdschScheduleError::InvalidTimeDomainAssignment(
                        time_domain_assignment,
                    ))?;
            let (start, length) = decode_sliv(allocation.start_symbol_and_length).ok_or(
                PdschScheduleError::InvalidStartLengthIndicator(allocation.start_symbol_and_length),
            )?;
            (
                allocation.k0.unwrap_or(0),
                start,
                length,
                allocation.mapping_type,
            )
        } else {
            if index >= 16 {
                return Err(PdschScheduleError::InvalidTimeDomainAssignment(
                    time_domain_assignment,
                ));
            }
            let (start, length) = match mib.dmrs_type_a_position {
                DmrsTypeAPosition::Symbol2 => pos2[index],
                DmrsTypeAPosition::Symbol3 => pos3[index],
            };
            let mapping = if matches!(index, 0..=4 | 11..=13) {
                Sib1PdschMappingType::TypeA
            } else {
                Sib1PdschMappingType::TypeB
            };
            (0, start, length, mapping)
        };
    let dmrs_symbol = match mapping_type {
        Sib1PdschMappingType::TypeA => match mib.dmrs_type_a_position {
            DmrsTypeAPosition::Symbol2 => 2,
            DmrsTypeAPosition::Symbol3 => 3,
        },
        Sib1PdschMappingType::TypeB => start_symbol,
    };
    if dmrs_symbol < start_symbol || dmrs_symbol >= start_symbol + symbol_count {
        return Err(PdschScheduleError::DmrsOutsideAllocation {
            dmrs_symbol,
            start_symbol,
            symbol_count,
        });
    }
    Ok(PdschAllocation {
        slot_offset,
        first_prb: coreset_first_prb + start_prb,
        prb_count,
        start_symbol,
        symbol_count,
        mapping_type,
        dmrs_symbol,
        dmrs_cdm_groups_without_data: if symbol_count == 2 { 1 } else { 2 },
    })
}

fn decode_sliv(sliv: u8) -> Option<(u8, u8)> {
    for start in 0..14u8 {
        for length in 1..=14 - start {
            let encoded = if length - 1 <= 7 {
                14 * (length - 1) + start
            } else {
                14 * (14 - length + 1) + (13 - start)
            };
            if encoded == sliv {
                return Some((start, length));
            }
        }
    }
    None
}

/// RRC `PDSCH-TimeDomainResourceAllocation` entry (TS 38.214 §5.1.2.1, `PHY-052`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdschTdraEntry {
    pub k0: u8,
    pub mapping_type_b: bool,
    pub sliv: u8,
}

/// Decode `(k0, mapping_type_b, start_symbol, length)` from an RRC TDRA list.
pub fn resolve_rrc_pdsch_tdra(list: &[PdschTdraEntry], row: usize) -> Option<(u8, bool, u8, u8)> {
    let e = *list.get(row)?;
    let (s, l) = decode_sliv(e.sliv)?;
    Some((e.k0, e.mapping_type_b, s, l))
}

/// Interleaved VRB-to-PRB mapping (TS 38.211 §7.3.1.6, `PHY-052`) for bundle size `L` ∈ {2, 4}.
pub fn vrb_to_prb_interleaved(vrb: u16, n_bwp_rb: u16, bundle_size: u16) -> Option<u16> {
    if !matches!(bundle_size, 2 | 4) || vrb >= n_bwp_rb {
        return None;
    }
    let n_bundle = (n_bwp_rb + bundle_size - 1) / bundle_size;
    let r = 2u16;
    let c = (n_bundle + r - 1) / r;
    let j = vrb / bundle_size;
    let offset = vrb % bundle_size;
    let f_j = (j % r) * c + (j / r);
    let prb = f_j * bundle_size + offset;
    Some(prb.min(n_bwp_rb - 1))
}

#[cfg(test)]
mod tdra_vrb_tests {
    use super::*;

    #[test]
    fn rrc_tdra_list_and_interleaved_vrb_mapping() {
        // S=2, L=12 (L-1=11 > 7): SLIV = 14*(14-12+1) + (13-2) = 53
        let list = [PdschTdraEntry { k0: 1, mapping_type_b: false, sliv: 53 }];
        assert_eq!(resolve_rrc_pdsch_tdra(&list, 0), Some((1, false, 2, 12)));
        assert_eq!(vrb_to_prb_interleaved(0, 16, 2), Some(0));
        assert_eq!(vrb_to_prb_interleaved(2, 16, 2), Some(8));
        assert_eq!(vrb_to_prb_interleaved(4, 16, 2), Some(2));
    }
}
