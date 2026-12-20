//! Explicit n48 TDD and SS/PBCH timing configuration.

use crate::radio::{Fr1Profile, ProfileError};

pub const N48_TDD_PERIOD_MS: u8 = 5;
pub const N48_TDD_REFERENCE_SCS_KHZ: u16 = 30;
pub const N48_TDD_DOWNLINK_SLOTS: u8 = 7;
pub const N48_TDD_UPLINK_SLOTS: u8 = 3;
pub const N48_SSB_PERIODICITY_MS: u16 = 20;
pub const N48_SSB_POSITIONS_IN_BURST: u8 = 0xff;
pub const N48_SSB_CANDIDATE_START_SYMBOLS: [u8; 8] = [2, 8, 16, 22, 30, 36, 44, 50];

/// One chosen, RRC-encodable network timing profile. The period is 5 ms at
/// 30 kHz reference SCS: ten slots, seven full DL slots, then three full UL
/// slots. These are selected cell parameters, not mandated n48 constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct TddUlDlPattern {
    pub reference_subcarrier_spacing_khz: u16,
    pub periodicity_ms: u8,
    pub downlink_slots: u8,
    pub downlink_symbols: u8,
    pub uplink_slots: u8,
    pub uplink_symbols: u8,
}

pub const N48_TDD_PATTERN: TddUlDlPattern = TddUlDlPattern {
    reference_subcarrier_spacing_khz: N48_TDD_REFERENCE_SCS_KHZ,
    periodicity_ms: N48_TDD_PERIOD_MS,
    downlink_slots: N48_TDD_DOWNLINK_SLOTS,
    downlink_symbols: 0,
    uplink_slots: N48_TDD_UPLINK_SLOTS,
    uplink_symbols: 0,
};

/// TS 38.213 Case C, 30 kHz SSB for unpaired FR1 above 1.88 GHz with no
/// shared-spectrum channel-access procedure. All eight allowed candidates
/// are enabled for the selected n48 cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct N48CellTimingProfile {
    pub tdd_pattern: TddUlDlPattern,
    pub ssb_periodicity_ms: u16,
    /// Medium bitmap, bit 7 is candidate 0 and bit 0 is candidate 7.
    pub ssb_positions_in_burst: u8,
    pub shared_spectrum_channel_access: bool,
}

pub const N48_CELL_TIMING_PROFILE: N48CellTimingProfile = N48CellTimingProfile {
    tdd_pattern: N48_TDD_PATTERN,
    ssb_periodicity_ms: N48_SSB_PERIODICITY_MS,
    ssb_positions_in_burst: N48_SSB_POSITIONS_IN_BURST,
    shared_spectrum_channel_access: false,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SsbCandidateTime {
    pub candidate_index: u8,
    /// Slot index in the first half-frame of the SSB periodicity window.
    pub slot_in_period: u8,
    pub first_symbol_in_slot: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum TimingProfileError {
    FrequencyProfile(ProfileError),
    UnsupportedTddPeriodicity(u8),
    UnsupportedReferenceScs(u16),
    ReferenceScsExceedsCarrier {
        reference_khz: u16,
        carrier_khz: u16,
    },
    InvalidSlotAllocation {
        period_slots: u8,
        allocated_slots: u8,
    },
    PartialSlotsUnsupported {
        downlink_symbols: u8,
        uplink_symbols: u8,
    },
    UnsupportedSsbPeriodicity(u16),
    SsbPeriodNotMultipleOfTdd,
    SharedSpectrumModeNotConfigured,
    InvalidSsbPositionsBitmap(u8),
    CandidateOutsideHalfFrame {
        index: u8,
        symbol: u8,
    },
    CandidateNotDownlink {
        index: u8,
        slot: u8,
    },
}

impl N48CellTimingProfile {
    pub fn validate(self, frequency: Fr1Profile) -> Result<(), TimingProfileError> {
        frequency
            .validate()
            .map_err(TimingProfileError::FrequencyProfile)?;
        if self.tdd_pattern.periodicity_ms != N48_TDD_PERIOD_MS {
            return Err(TimingProfileError::UnsupportedTddPeriodicity(
                self.tdd_pattern.periodicity_ms,
            ));
        }
        // This selected pattern is defined for μ_ref=1 (30 kHz). Supporting
        // other reference numerologies requires separate pattern parameters.
        if self.tdd_pattern.reference_subcarrier_spacing_khz != N48_TDD_REFERENCE_SCS_KHZ {
            return Err(TimingProfileError::UnsupportedReferenceScs(
                self.tdd_pattern.reference_subcarrier_spacing_khz,
            ));
        }
        if self.tdd_pattern.reference_subcarrier_spacing_khz > frequency.subcarrier_spacing_khz {
            return Err(TimingProfileError::ReferenceScsExceedsCarrier {
                reference_khz: self.tdd_pattern.reference_subcarrier_spacing_khz,
                carrier_khz: frequency.subcarrier_spacing_khz,
            });
        }
        // 5 ms × 2^μ, with μ=1 at 30 kHz, gives ten pattern slots.
        let period_slots = self.tdd_pattern.periodicity_ms * 2;
        let allocated_slots = self.tdd_pattern.downlink_slots + self.tdd_pattern.uplink_slots;
        if allocated_slots != period_slots {
            return Err(TimingProfileError::InvalidSlotAllocation {
                period_slots,
                allocated_slots,
            });
        }
        if self.tdd_pattern.downlink_symbols != 0 || self.tdd_pattern.uplink_symbols != 0 {
            return Err(TimingProfileError::PartialSlotsUnsupported {
                downlink_symbols: self.tdd_pattern.downlink_symbols,
                uplink_symbols: self.tdd_pattern.uplink_symbols,
            });
        }
        if !matches!(self.ssb_periodicity_ms, 5 | 10 | 20 | 40 | 80 | 160) {
            return Err(TimingProfileError::UnsupportedSsbPeriodicity(
                self.ssb_periodicity_ms,
            ));
        }
        if self.ssb_periodicity_ms % u16::from(self.tdd_pattern.periodicity_ms) != 0 {
            return Err(TimingProfileError::SsbPeriodNotMultipleOfTdd);
        }
        if self.shared_spectrum_channel_access {
            return Err(TimingProfileError::SharedSpectrumModeNotConfigured);
        }
        if self.ssb_positions_in_burst == 0 {
            return Err(TimingProfileError::InvalidSsbPositionsBitmap(0));
        }

        let half_frame_slots = 10;
        for (index, &first_symbol) in N48_SSB_CANDIDATE_START_SYMBOLS.iter().enumerate() {
            if self.ssb_positions_in_burst & (1 << (7 - index)) == 0 {
                continue;
            }
            let first_slot = first_symbol / 14;
            if first_symbol + 4 > half_frame_slots * 14 {
                return Err(TimingProfileError::CandidateOutsideHalfFrame {
                    index: index as u8,
                    symbol: first_symbol,
                });
            }
            // This profile has only full DL then full UL slots. Verify every
            // symbol of the four-symbol block is in a DL slot.
            for symbol in first_symbol..first_symbol + 4 {
                let slot = symbol / 14;
                if slot >= self.tdd_pattern.downlink_slots {
                    return Err(TimingProfileError::CandidateNotDownlink {
                        index: index as u8,
                        slot,
                    });
                }
            }
            debug_assert!(first_slot < half_frame_slots);
        }
        Ok(())
    }

    /// Return each enabled SSB candidate's slot/symbol position in one
    /// 20 ms cell-specific periodicity window.
    pub fn candidate_times(
        self,
        frequency: Fr1Profile,
    ) -> Result<Vec<SsbCandidateTime>, TimingProfileError> {
        self.validate(frequency)?;
        Ok(N48_SSB_CANDIDATE_START_SYMBOLS
            .iter()
            .enumerate()
            .filter(|(index, _)| self.ssb_positions_in_burst & (1 << (7 - index)) != 0)
            .map(|(index, &symbol)| SsbCandidateTime {
                candidate_index: index as u8,
                slot_in_period: symbol / 14,
                first_symbol_in_slot: symbol % 14,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::radio::N48_3600_MHZ_PROFILE;

    #[test]
    fn n48_case_c_ssbs_fit_the_selected_five_ms_tdd_pattern() {
        assert_eq!(
            N48_CELL_TIMING_PROFILE.validate(N48_3600_MHZ_PROFILE),
            Ok(())
        );
        let times = N48_CELL_TIMING_PROFILE
            .candidate_times(N48_3600_MHZ_PROFILE)
            .unwrap();
        assert_eq!(times.len(), 8);
        assert_eq!(
            times,
            [
                (0, 0, 2),
                (1, 0, 8),
                (2, 1, 2),
                (3, 1, 8),
                (4, 2, 2),
                (5, 2, 8),
                (6, 3, 2),
                (7, 3, 8),
            ]
            .map(|(candidate_index, slot_in_period, first_symbol_in_slot)| {
                SsbCandidateTime {
                    candidate_index,
                    slot_in_period,
                    first_symbol_in_slot,
                }
            })
        );
    }

    #[test]
    fn rejects_ssb_positions_that_overlap_uplink_slots() {
        let profile = N48CellTimingProfile {
            tdd_pattern: TddUlDlPattern {
                downlink_slots: 3,
                uplink_slots: 7,
                ..N48_TDD_PATTERN
            },
            ..N48_CELL_TIMING_PROFILE
        };
        assert_eq!(
            profile.validate(N48_3600_MHZ_PROFILE),
            Err(TimingProfileError::CandidateNotDownlink { index: 6, slot: 3 })
        );
    }

    #[test]
    fn rejects_shared_spectrum_without_its_distinct_case_c_ssb_profile() {
        let profile = N48CellTimingProfile {
            shared_spectrum_channel_access: true,
            ..N48_CELL_TIMING_PROFILE
        };
        assert_eq!(
            profile.validate(N48_3600_MHZ_PROFILE),
            Err(TimingProfileError::SharedSpectrumModeNotConfigured)
        );
    }

    #[test]
    fn rejects_a_reference_numerology_without_matching_slot_counts() {
        let profile = N48CellTimingProfile {
            tdd_pattern: TddUlDlPattern {
                reference_subcarrier_spacing_khz: 15,
                ..N48_TDD_PATTERN
            },
            ..N48_CELL_TIMING_PROFILE
        };
        assert_eq!(
            profile.validate(N48_3600_MHZ_PROFILE),
            Err(TimingProfileError::UnsupportedReferenceScs(15))
        );
    }
}

// ---------------------------------------------------------------------------
// General TDD slot-format determination (TS 38.213 V19.5.0 §11.1, §11.1.1)
// ---------------------------------------------------------------------------

/// Direction of one OFDM symbol (TS 38.213 §11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolDirection {
    Downlink,
    Uplink,
    Flexible,
}

/// Slot configuration period of one `TDD-UL-DL-Pattern`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TddPatternConfig {
    /// `dl-UL-TransmissionPeriodicity` in microseconds (625, 1250, 2500,
    /// 5000 or 10000 are valid per §11.1; 500, 1000, 2000, 3000, 4000 are the
    /// RRC enumeration values).
    pub periodicity_us: u32,
    /// `nrofDownlinkSlots`, `nrofDownlinkSymbols`, `nrofUplinkSlots`,
    /// `nrofUplinkSymbols`.
    pub dl_slots: u16,
    pub dl_symbols: u8,
    pub ul_slots: u16,
    pub ul_symbols: u8,
}

/// `tdd-UL-DL-ConfigurationCommon`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TddCommonConfig {
    /// Reference SCS configuration `mu_ref` (0..=3 FR1/FR2-1).
    pub reference_mu: u8,
    pub pattern1: TddPatternConfig,
    pub pattern2: Option<TddPatternConfig>,
}

/// `SlotSpecificConfiguration.symbols` of `tdd-UL-DL-ConfigurationDedicated`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedicatedSymbols {
    AllDownlink,
    AllUplink,
    /// First `dl` symbols downlink, last `ul` symbols uplink, rest flexible.
    Explicit { dl: u8, ul: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DedicatedSlot {
    /// `slotIndex` within the common configuration period (reference SCS).
    pub slot_index: u16,
    pub symbols: DedicatedSymbols,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotFormatError {
    InvalidPeriodicity(u32),
    /// Periodicity not valid for the reference SCS (§11.1 validity list).
    PeriodicityNotValidForScs { periodicity_us: u32, mu: u8 },
    /// `P + P2` does not divide 20 ms.
    PeriodsDoNotDivide20ms,
    InvalidSlotAllocation,
    /// Dedicated configuration marks a common DL/UL symbol as UL/DL.
    DedicatedConflictsWithCommon { slot_index: u16, symbol: u8 },
    /// SFI index 56..=254 (reserved).
    ReservedSlotFormat(u8),
    /// SFI would change a common/dedicated DL or UL symbol.
    SfiConflictsWithSemiStatic { symbol: u8 },
    /// `mu` smaller than the reference configuration.
    ScsBelowReference,
}

/// Slot formats of TS 38.213 V19.5.0 Table 11.1.1-1 (normal CP), formats
/// 0..=55, as `D`/`U`/`F` strings per symbol.
pub const SLOT_FORMATS: [&str; 56] = [
    "DDDDDDDDDDDDDD", "UUUUUUUUUUUUUU", "FFFFFFFFFFFFFF", "DDDDDDDDDDDDDF", "DDDDDDDDDDDDFF",
    "DDDDDDDDDDDFFF", "DDDDDDDDDDFFFF", "DDDDDDDDDFFFFF", "FFFFFFFFFFFFFU", "FFFFFFFFFFFFUU",
    "FUUUUUUUUUUUUU", "FFUUUUUUUUUUUU", "FFFUUUUUUUUUUU", "FFFFUUUUUUUUUU", "FFFFFUUUUUUUUU",
    "FFFFFFUUUUUUUU", "DFFFFFFFFFFFFF", "DDFFFFFFFFFFFF", "DDDFFFFFFFFFFF", "DFFFFFFFFFFFFU",
    "DDFFFFFFFFFFFU", "DDDFFFFFFFFFFU", "DFFFFFFFFFFFUU", "DDFFFFFFFFFFUU", "DDDFFFFFFFFFUU",
    "DFFFFFFFFFFUUU", "DDFFFFFFFFFUUU", "DDDFFFFFFFFUUU", "DDDDDDDDDDDDFU", "DDDDDDDDDDDFFU",
    "DDDDDDDDDDFFFU", "DDDDDDDDDDDFUU", "DDDDDDDDDDFFUU", "DDDDDDDDDFFFUU", "DFUUUUUUUUUUUU",
    "DDFUUUUUUUUUUU", "DDDFUUUUUUUUUU", "DFFUUUUUUUUUUU", "DDFFUUUUUUUUUU", "DDDFFUUUUUUUUU",
    "DFFFUUUUUUUUUU", "DDFFFUUUUUUUUU", "DDDFFFUUUUUUUU", "DDDDDDDDDFFFFU", "DDDDDDFFFFFFUU",
    "DDDDDDFFUUUUUU", "DDDDDFUDDDDDFU", "DDFUUUUDDFUUUU", "DFUUUUUDFUUUUU", "DDDDFFUDDDDFFU",
    "DDFFUUUDDFFUUU", "DFFUUUUDFFUUUU", "DFFFFFUDFFFFFU", "DDFFFFUDDFFFFU", "FFFFFFFDDDDDDD",
    "DDFFFUUUDDDDDD",
];

/// Symbols of slot format `index` (Table 11.1.1-1); 56..=254 are reserved and
/// 255 means "determined by tdd-UL-DL-Configuration* and DCI".
pub fn slot_format_symbols(index: u8) -> Result<Option<[SymbolDirection; 14]>, SlotFormatError> {
    if index == 255 {
        return Ok(None);
    }
    let s = SLOT_FORMATS
        .get(usize::from(index))
        .ok_or(SlotFormatError::ReservedSlotFormat(index))?;
    let mut out = [SymbolDirection::Flexible; 14];
    for (i, ch) in s.bytes().enumerate() {
        out[i] = match ch {
            b'D' => SymbolDirection::Downlink,
            b'U' => SymbolDirection::Uplink,
            _ => SymbolDirection::Flexible,
        };
    }
    Ok(Some(out))
}

fn pattern_valid_for_mu(period_us: u32, mu: u8) -> bool {
    // §11.1: 0.625 ms: mu_ref 3, 5, 6; 1.25 ms: 2, 3, 5, 6; 2.5 ms: 1, 2, 3, 5, 6;
    // 10 ms: 0, 1, 2, 3 or 5 (and 5 ms, 1/2/3 ms etc. per RRC enumeration).
    match period_us {
        625 => matches!(mu, 3 | 5 | 6),
        1250 => matches!(mu, 2 | 3 | 5 | 6),
        2500 => matches!(mu, 1 | 2 | 3 | 5 | 6),
        10000 => matches!(mu, 0 | 1 | 2 | 3 | 5),
        _ => true,
    }
}

impl TddPatternConfig {
    /// `S = P * 2^mu_ref` slots in the pattern.
    fn slots(&self, mu_ref: u8) -> Result<u32, SlotFormatError> {
        let total = self.periodicity_us * (1u32 << mu_ref);
        if self.periodicity_us == 0 || total % 1000 != 0 {
            return Err(SlotFormatError::InvalidPeriodicity(self.periodicity_us));
        }
        let s = total / 1000;
        let used = u32::from(self.dl_slots) + u32::from(self.ul_slots);
        let sym_ok = u32::from(self.dl_symbols) + u32::from(self.ul_symbols) <= 14
            || used < s;
        if used > s || !sym_ok {
            return Err(SlotFormatError::InvalidSlotAllocation);
        }
        Ok(s)
    }

    /// Directions of slot `slot` (0-based within this pattern) of `s` slots.
    fn slot_symbols(&self, slot: u32, s: u32) -> [SymbolDirection; 14] {
        let dl_slots = u32::from(self.dl_slots);
        let ul_slots = u32::from(self.ul_slots);
        let mut out = [SymbolDirection::Flexible; 14];
        if slot < dl_slots {
            out = [SymbolDirection::Downlink; 14];
        } else if slot >= s - ul_slots {
            out = [SymbolDirection::Uplink; 14];
        } else if slot == dl_slots && self.dl_symbols > 0 {
            for d in out.iter_mut().take(usize::from(self.dl_symbols)) {
                *d = SymbolDirection::Downlink;
            }
        }
        // Partial UL symbols sit before the last n_ul_slots slots, i.e. in the
        // slot directly preceding them (the last flexible-capable slot).
        if self.ul_symbols > 0 && slot + ul_slots + 1 == s && slot >= dl_slots {
            for d in out.iter_mut().skip(14 - usize::from(self.ul_symbols)) {
                *d = SymbolDirection::Uplink;
            }
        }
        out
    }
}

/// Directions of the 14 symbols of slot `slot` (SCS configuration `mu`,
/// counted from a common period start such as an even SFN boundary) under
/// `tdd-UL-DL-ConfigurationCommon` plus optional `tdd-UL-DL-ConfigurationDedicated`.
///
/// Reference slots scale to `mu >= mu_ref`: every reference slot covers
/// `2^(mu - mu_ref)` slots and each reference symbol `2^(mu - mu_ref)`
/// consecutive symbols (§11.1).
pub fn tdd_slot_symbols(
    common: &TddCommonConfig,
    dedicated: &[DedicatedSlot],
    mu: u8,
    slot: u32,
) -> Result<[SymbolDirection; 14], SlotFormatError> {
    if mu < common.reference_mu {
        return Err(SlotFormatError::ScsBelowReference);
    }
    for p in [Some(common.pattern1), common.pattern2].into_iter().flatten() {
        if !pattern_valid_for_mu(p.periodicity_us, common.reference_mu) {
            return Err(SlotFormatError::PeriodicityNotValidForScs {
                periodicity_us: p.periodicity_us,
                mu: common.reference_mu,
            });
        }
    }
    let s1 = common.pattern1.slots(common.reference_mu)?;
    let (s2, p2) = match &common.pattern2 {
        Some(p) => (p.slots(common.reference_mu)?, p.periodicity_us),
        None => (0, 0),
    };
    if 20_000 % (common.pattern1.periodicity_us + p2) != 0 {
        return Err(SlotFormatError::PeriodsDoNotDivide20ms);
    }
    let shift = u32::from(mu - common.reference_mu);
    let scale = 1u32 << shift;
    let ref_slot = (slot / scale) % (s1 + s2);
    let sub_slot = slot % scale; // position inside the reference slot
    let (pattern, local, size) = if ref_slot < s1 {
        (&common.pattern1, ref_slot, s1)
    } else {
        (common.pattern2.as_ref().unwrap(), ref_slot - s1, s2)
    };
    let mut ref_symbols = pattern.slot_symbols(local, size);
    // Dedicated configuration overrides only flexible symbols.
    if let Some(d) = dedicated.iter().find(|d| u32::from(d.slot_index) == ref_slot) {
        let mut ded = [SymbolDirection::Flexible; 14];
        match d.symbols {
            DedicatedSymbols::AllDownlink => ded = [SymbolDirection::Downlink; 14],
            DedicatedSymbols::AllUplink => ded = [SymbolDirection::Uplink; 14],
            DedicatedSymbols::Explicit { dl, ul } => {
                for x in ded.iter_mut().take(usize::from(dl)) {
                    *x = SymbolDirection::Downlink;
                }
                for x in ded.iter_mut().skip(14 - usize::from(ul.min(14))) {
                    *x = SymbolDirection::Uplink;
                }
            }
        }
        for (i, sym) in ref_symbols.iter_mut().enumerate() {
            match (*sym, ded[i]) {
                (SymbolDirection::Flexible, v) => *sym = v,
                (SymbolDirection::Downlink, SymbolDirection::Uplink)
                | (SymbolDirection::Uplink, SymbolDirection::Downlink) => {
                    return Err(SlotFormatError::DedicatedConflictsWithCommon {
                        slot_index: d.slot_index,
                        symbol: i as u8,
                    });
                }
                _ => {}
            }
        }
    }
    // Scale symbols: slot (mu) symbol j -> reference symbol (sub_slot*14 + j) / scale.
    let mut out = [SymbolDirection::Flexible; 14];
    for (j, o) in out.iter_mut().enumerate() {
        *o = ref_symbols[(sub_slot as usize * 14 + j) / scale as usize];
    }
    Ok(out)
}

/// Apply a DCI 2_0 slot format indication (Table 11.1.1-1 index) to the
/// semi-static direction of a slot (§11.1.1): only flexible symbols change;
/// index 255 or `None` leaves the semi-static result untouched. A format that
/// contradicts a semi-static DL/UL symbol is an error (the UE does not expect it).
pub fn apply_slot_format_indication(
    semi_static: [SymbolDirection; 14],
    sfi: Option<u8>,
) -> Result<[SymbolDirection; 14], SlotFormatError> {
    let Some(index) = sfi else {
        return Ok(semi_static);
    };
    let Some(format) = slot_format_symbols(index)? else {
        return Ok(semi_static);
    };
    let mut out = semi_static;
    for (i, (s, f)) in semi_static.iter().zip(format.iter()).enumerate() {
        match s {
            SymbolDirection::Flexible => out[i] = *f,
            other if other != f => {
                return Err(SlotFormatError::SfiConflictsWithSemiStatic { symbol: i as u8 });
            }
            _ => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
mod slot_format_tests {
    use super::*;
    use SymbolDirection::*;

    fn dddsu() -> TddCommonConfig {
        // 5 ms at 30 kHz: 7 DL slots, 6 DL symbols, 4 UL symbols, 2 UL slots.
        TddCommonConfig {
            reference_mu: 1,
            pattern1: TddPatternConfig {
                periodicity_us: 5000,
                dl_slots: 7,
                dl_symbols: 6,
                ul_slots: 2,
                ul_symbols: 4,
            },
            pattern2: None,
        }
    }

    #[test]
    fn table_11_1_1_1_spot_checks() {
        for (i, s) in SLOT_FORMATS.iter().enumerate() {
            assert_eq!(s.len(), 14, "format {i}");
        }
        let f = |i| slot_format_symbols(i).unwrap().unwrap();
        assert_eq!(f(0), [Downlink; 14]);
        assert_eq!(f(1), [Uplink; 14]);
        assert_eq!(f(2), [Flexible; 14]);
        // Format 46: D D D D D F U D D D D D F U.
        assert_eq!(&SLOT_FORMATS[46], &"DDDDDFUDDDDDFU");
        // Format 55: D D F F F U U U D D D D D D.
        assert_eq!(&SLOT_FORMATS[55], &"DDFFFUUUDDDDDD");
        assert_eq!(slot_format_symbols(255).unwrap(), None);
        assert_eq!(slot_format_symbols(56), Err(SlotFormatError::ReservedSlotFormat(56)));
    }

    #[test]
    fn common_pattern_has_dl_partial_ul_slots() {
        let c = dddsu();
        let s0 = tdd_slot_symbols(&c, &[], 1, 0).unwrap();
        assert_eq!(s0, [Downlink; 14]);
        // Slot 7: 6 DL symbols, 4 flexible.. wait, 6 DL + 4 UL, 4 flexible between.
        let s7 = tdd_slot_symbols(&c, &[], 1, 7).unwrap();
        assert_eq!(&s7[..6], &[Downlink; 6]);
        assert_eq!(&s7[6..10], &[Flexible; 4]);
        assert_eq!(&s7[10..], &[Uplink; 4]);
        assert_eq!(tdd_slot_symbols(&c, &[], 1, 8).unwrap(), [Uplink; 14]);
        assert_eq!(tdd_slot_symbols(&c, &[], 1, 9).unwrap(), [Uplink; 14]);
        // Next period (10 slots at 30 kHz, 5 ms pattern, 20 slots/frame x 2 periods).
        assert_eq!(tdd_slot_symbols(&c, &[], 1, 10).unwrap(), [Downlink; 14]);
    }

    #[test]
    fn dedicated_configuration_overrides_only_flexible_symbols() {
        let c = dddsu();
        let ded = [DedicatedSlot { slot_index: 7, symbols: DedicatedSymbols::Explicit { dl: 8, ul: 4 } }];
        let s7 = tdd_slot_symbols(&c, &ded, 1, 7).unwrap();
        assert_eq!(&s7[..8], &[Downlink; 8]);
        assert_eq!(&s7[8..10], &[Flexible; 2]);
        let bad = [DedicatedSlot { slot_index: 0, symbols: DedicatedSymbols::AllUplink }];
        assert!(matches!(
            tdd_slot_symbols(&c, &bad, 1, 0),
            Err(SlotFormatError::DedicatedConflictsWithCommon { .. })
        ));
    }

    #[test]
    fn higher_scs_scales_slots_and_symbols() {
        // 30 kHz reference, 60 kHz BWP: each reference slot is 2 slots and each
        // reference symbol 2 consecutive symbols. Reference slot 7 has DL
        // symbols 0..5, flexible 6..9 and UL 10..13.
        let c = dddsu();
        assert_eq!(tdd_slot_symbols(&c, &[], 2, 0).unwrap(), [Downlink; 14]);
        let first = tdd_slot_symbols(&c, &[], 2, 14).unwrap(); // ref symbols 0..6
        assert_eq!(first[11], Downlink); // ref symbol 5
        assert_eq!(first[12], Flexible); // ref symbol 6
        let second = tdd_slot_symbols(&c, &[], 2, 15).unwrap(); // ref symbols 7..13
        assert_eq!(second[5], Flexible); // ref symbol 9
        assert_eq!(second[6], Uplink); // ref symbol 10
        assert!(tdd_slot_symbols(&c, &[], 0, 0).is_err());
    }

    #[test]
    fn two_patterns_and_period_checks() {
        let mut c = dddsu();
        c.pattern2 = Some(TddPatternConfig { periodicity_us: 5000, dl_slots: 2, dl_symbols: 0, ul_slots: 6, ul_symbols: 0 });
        assert_eq!(tdd_slot_symbols(&c, &[], 1, 10).unwrap(), [Downlink; 14]);
        assert_eq!(tdd_slot_symbols(&c, &[], 1, 12).unwrap(), [Flexible; 14]);
        assert_eq!(tdd_slot_symbols(&c, &[], 1, 19).unwrap(), [Uplink; 14]);
        {
            let p2 = c.pattern2.as_mut().unwrap();
            p2.periodicity_us = 3000; // 5 + 3 does not divide 20
            p2.dl_slots = 2;
            p2.ul_slots = 2;
        }
        assert_eq!(tdd_slot_symbols(&c, &[], 1, 0), Err(SlotFormatError::PeriodsDoNotDivide20ms));
        let mut bad = dddsu();
        bad.pattern1.periodicity_us = 625; // not valid for mu_ref = 1
        assert!(matches!(
            tdd_slot_symbols(&bad, &[], 1, 0),
            Err(SlotFormatError::PeriodicityNotValidForScs { .. })
        ));
    }

    #[test]
    fn sfi_overrides_flexible_only() {
        let c = dddsu();
        let semi = tdd_slot_symbols(&c, &[], 1, 7).unwrap();
        // Format 48 = D F U U U U U D F U U U U U is not compatible: symbol 0..5 DL ok? symbol 1 'F' vs DL.
        assert!(apply_slot_format_indication(semi, Some(48)).is_err());
        let all_f = [Flexible; 14];
        assert_eq!(apply_slot_format_indication(all_f, Some(0)).unwrap(), [Downlink; 14]);
        assert_eq!(apply_slot_format_indication(all_f, Some(255)).unwrap(), all_f);
        assert_eq!(apply_slot_format_indication(all_f, None).unwrap(), all_f);
        // Flexible symbols of the special slot become DL under format 16-like override
        // when the semi-static DL part agrees: format 6 = 10 D + 4 F is too many DL (UL part conflicts).
        assert!(apply_slot_format_indication(semi, Some(6)).is_err());
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
