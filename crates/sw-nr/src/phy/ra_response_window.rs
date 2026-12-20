//! Release 19 Type 1 CSS monitoring window after an n48 short PRACH occasion.

use super::prach::{PrachA1Occasion, PrachA1OccasionError};
use super::{BroadcastRrcError, MasterInformationBlock, Sib1RaSearchSpace, Sib1RachResponseWindow};

const SLOTS_PER_FRAME: u64 = 20;
const SFN_CYCLE_SLOTS: u64 = 1024 * SLOTS_PER_FRAME;
const N48_TDD_PERIOD_SLOTS: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48RaResponsePdcchOccasion {
    pub system_frame_number: u16,
    pub slot_in_frame: u8,
    pub first_symbol: u8,
    /// Monotonic slot offset from the PRACH occasion within the SFN cycle.
    pub slots_after_prach: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48RaResponseMonitoringWindow {
    pub start: N48RaResponsePdcchOccasion,
    pub duration_slots: u8,
    /// Configured Type 1 CSS occasions in the window, in radio-time order.
    pub occasions: Vec<N48RaResponsePdcchOccasion>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum N48RaResponseWindowError {
    InvalidPrachOccasion(PrachA1OccasionError),
    InvalidSearchSpace(BroadcastRrcError),
    UnknownCoresetZeroIndex(u8),
    NoConfiguredPdcchCandidates,
    NoPdcchOccasionInSearchHorizon,
}

/// Resolve the Release 19 RAR monitoring window for the supported n48 μ=1
/// profile. The window begins at the first configured Type 1 CSS PDCCH
/// monitoring symbol at least one symbol after the PRACH occasion ends; its
/// configured length is measured in μ=1 slots. Only full downlink slots in the
/// selected 7-DL/3-UL pattern are returned.
pub fn resolve_n48_ra_response_monitoring_window(
    prach: PrachA1Occasion,
    response_window: Sib1RachResponseWindow,
    search_space: Sib1RaSearchSpace,
    mib: MasterInformationBlock,
) -> Result<N48RaResponseMonitoringWindow, N48RaResponseWindowError> {
    if prach.system_frame_number > 1023
        || prach.subframe > 9
        || prach.slot > 1
        || prach.first_symbol >= 14
        || prach.duration_symbols == 0
        || u16::from(prach.first_symbol) + u16::from(prach.duration_symbols) > 14
    {
        return Err(N48RaResponseWindowError::InvalidPrachOccasion(
            PrachA1OccasionError::InvalidRadioTime,
        ));
    }
    if search_space
        .candidate_counts
        .iter()
        .all(|&count| count == 0)
    {
        return Err(N48RaResponseWindowError::NoConfiguredPdcchCandidates);
    }
    let coreset_duration =
        crate::coreset::n48_coreset_zero(mib.pdcch_config_sib1.control_resource_set_zero)
            .ok_or(N48RaResponseWindowError::UnknownCoresetZeroIndex(
                mib.pdcch_config_sib1.control_resource_set_zero,
            ))?
            .duration_symbols;
    let duration_slots = response_window_slots(response_window);
    let start_abs_slot = u64::from(prach.system_frame_number) * SLOTS_PER_FRAME
        + u64::from(prach.subframe) * 2
        + u64::from(prach.slot);
    let last_prach_symbol = prach.first_symbol + prach.duration_symbols - 1;

    // The earliest configured occasion is no farther than one joint CSS/TDD
    // period away. Both periods are bounded by the encoded search-space table.
    let css_period = u64::from(search_space.period_slots.max(1));
    let horizon = lcm(css_period, N48_TDD_PERIOD_SLOTS).saturating_add(css_period);
    let mut first = None;
    for delta in 0..horizon {
        let absolute_slot = start_abs_slot + delta;
        if absolute_slot % N48_TDD_PERIOD_SLOTS >= 7 {
            continue;
        }
        let (sfn, slot) = split_absolute_slot(absolute_slot);
        let monitoring = search_space
            .monitoring_symbols_at(sfn, slot, 1)
            .map_err(N48RaResponseWindowError::InvalidSearchSpace)?;
        let Some(symbols) = monitoring else {
            continue;
        };
        let earliest_symbol = if delta == 0 {
            last_prach_symbol.saturating_add(1)
        } else {
            0
        };
        if let Some(symbol) = (earliest_symbol..14)
            .find(|&symbol| symbol + coreset_duration <= 14 && symbols[usize::from(symbol)])
        {
            first = Some(N48RaResponsePdcchOccasion {
                system_frame_number: sfn,
                slot_in_frame: slot as u8,
                first_symbol: symbol,
                slots_after_prach: delta as u16,
            });
            break;
        }
    }
    let first = first.ok_or(N48RaResponseWindowError::NoPdcchOccasionInSearchHorizon)?;
    let first_abs_slot = start_abs_slot + u64::from(first.slots_after_prach);
    let end_abs_slot = first_abs_slot + u64::from(duration_slots);
    let mut occasions = Vec::new();
    for absolute_slot in first_abs_slot..end_abs_slot {
        if absolute_slot % N48_TDD_PERIOD_SLOTS >= 7 {
            continue;
        }
        let (sfn, slot) = split_absolute_slot(absolute_slot);
        let monitoring = search_space
            .monitoring_symbols_at(sfn, slot, 1)
            .map_err(N48RaResponseWindowError::InvalidSearchSpace)?;
        let Some(symbols) = monitoring else {
            continue;
        };
        let min_symbol = if absolute_slot == first_abs_slot {
            first.first_symbol
        } else {
            0
        };
        for (symbol, monitored) in symbols
            .iter()
            .copied()
            .enumerate()
            .skip(usize::from(min_symbol))
        {
            if monitored && symbol + usize::from(coreset_duration) <= 14 {
                occasions.push(N48RaResponsePdcchOccasion {
                    system_frame_number: sfn,
                    slot_in_frame: slot as u8,
                    first_symbol: symbol as u8,
                    slots_after_prach: (absolute_slot - start_abs_slot) as u16,
                });
            }
        }
    }
    Ok(N48RaResponseMonitoringWindow {
        start: first,
        duration_slots,
        occasions,
    })
}

const fn response_window_slots(window: Sib1RachResponseWindow) -> u8 {
    match window {
        Sib1RachResponseWindow::Sl1 => 1,
        Sib1RachResponseWindow::Sl2 => 2,
        Sib1RachResponseWindow::Sl4 => 4,
        Sib1RachResponseWindow::Sl8 => 8,
        Sib1RachResponseWindow::Sl10 => 10,
        Sib1RachResponseWindow::Sl20 => 20,
        Sib1RachResponseWindow::Sl40 => 40,
        Sib1RachResponseWindow::Sl80 => 80,
    }
}

fn split_absolute_slot(absolute_slot: u64) -> (u16, u16) {
    let in_cycle = absolute_slot % SFN_CYCLE_SLOTS;
    (
        (in_cycle / SLOTS_PER_FRAME) as u16,
        (in_cycle % SLOTS_PER_FRAME) as u16,
    )
}

const fn lcm(a: u64, b: u64) -> u64 {
    (a / gcd(a, b)) * b
}

const fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let remainder = a % b;
        a = b;
        b = remainder;
    }
    a
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
