//! Place one frequency-mapped n48 SSB into an NR OFDM slot grid.

use super::{
    CarrierSsbGrid, Complex64, OfdmConfig, OfdmError, OfdmSlotGrid, N48_CARRIER_SUBCARRIERS,
    SYMBOLS_PER_SLOT,
};
use crate::timing::SsbCandidateTime;

/// Carrier subcarrier 1638 is the FFT DC bin when the implementation's
/// complex baseband reference is 15 kHz above the nominal 3600 MHz channel
/// center. This preserves the half-subcarrier centered 273-PRB grid.
pub const N48_CARRIER_ZERO_FREQUENCY_SUBCARRIER: usize = N48_CARRIER_SUBCARRIERS / 2;

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct OfdmSsbSlot {
    /// Slot within the configured 20 ms SSB periodicity window.
    pub slot_in_period: u8,
    /// Slot in its 1 ms subframe, used by normal-CP timing.
    pub slot_in_subframe: usize,
    pub candidate_index: u8,
    pub first_symbol_in_slot: u8,
    pub grid: OfdmSlotGrid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SsbWaveformError {
    Ofdm(OfdmError),
    WrongNumerology(u8),
    FftTooSmall {
        fft_size: usize,
        carrier_subcarriers: usize,
    },
    SsbSymbolOutOfSlot(u8),
}

/// Place the already encoded and carrier-mapped SSB into its four consecutive
/// OFDM symbols. This is one scheduled slot, not a complete 20 ms waveform.
/// The selected profile uses μ=1 (30 kHz); the FFT size and sample rate are
/// implementation choices, with 4096 bins requiring 122.88 Msamples/s.
pub fn map_carrier_ssb_to_ofdm_slot(
    config: OfdmConfig,
    timing: SsbCandidateTime,
    carrier: &CarrierSsbGrid,
) -> Result<OfdmSsbSlot, SsbWaveformError> {
    config.validate().map_err(SsbWaveformError::Ofdm)?;
    if config.numerology != 1 {
        return Err(SsbWaveformError::WrongNumerology(config.numerology));
    }
    if config.fft_size < carrier.carrier_subcarriers {
        return Err(SsbWaveformError::FftTooSmall {
            fft_size: config.fft_size,
            carrier_subcarriers: carrier.carrier_subcarriers,
        });
    }
    if usize::from(timing.first_symbol_in_slot) + 4 > SYMBOLS_PER_SLOT {
        return Err(SsbWaveformError::SsbSymbolOutOfSlot(
            timing.first_symbol_in_slot,
        ));
    }

    let slot_in_subframe = usize::from(timing.slot_in_period) % 2;
    let mut grid = OfdmSlotGrid {
        config,
        slot_in_subframe,
        symbols: vec![vec![Complex64::ZERO; config.fft_size]; SYMBOLS_PER_SLOT],
    };
    for ssb_symbol in 0..4 {
        let ofdm_symbol = usize::from(timing.first_symbol_in_slot) + ssb_symbol;
        for carrier_subcarrier in 0..carrier.carrier_subcarriers {
            if let Some(value) = carrier.resource_elements[ssb_symbol][carrier_subcarrier] {
                let signed_bin =
                    carrier_subcarrier as isize - (carrier.carrier_subcarriers / 2) as isize;
                let fft_bin = signed_bin.rem_euclid(config.fft_size as isize) as usize;
                grid.symbols[ofdm_symbol][fft_bin] = value;
            }
        }
    }
    Ok(OfdmSsbSlot {
        slot_in_period: timing.slot_in_period,
        slot_in_subframe,
        candidate_index: timing.candidate_index,
        first_symbol_in_slot: timing.first_symbol_in_slot,
        grid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_carrier_grid_in_candidate_ofdm_symbols_and_modulates_it() {
        let config = OfdmConfig {
            numerology: 1,
            fft_size: 4096,
        };
        let mut carrier = CarrierSsbGrid::empty(94);
        for symbol in 0..4 {
            carrier.resource_elements[symbol][94] = Some(Complex64::new(symbol as f64 + 1.0, 0.0));
        }
        let scheduled = map_carrier_ssb_to_ofdm_slot(
            config,
            SsbCandidateTime {
                candidate_index: 0,
                slot_in_period: 0,
                first_symbol_in_slot: 2,
            },
            &carrier,
        )
        .unwrap();

        let fft_bin =
            (94 + config.fft_size - N48_CARRIER_ZERO_FREQUENCY_SUBCARRIER) % config.fft_size;
        for symbol in 0..4 {
            assert_eq!(
                scheduled.grid.symbols[2 + symbol][fft_bin],
                Complex64::new(symbol as f64 + 1.0, 0.0)
            );
        }
        assert_eq!(scheduled.grid.symbols[1][fft_bin], Complex64::ZERO);
        assert_eq!(
            scheduled.grid.modulate().unwrap().len(),
            scheduled.grid.slot_sample_count().unwrap()
        );
    }

    #[test]
    fn rejects_non_profile_numerology_and_ssb_crossing_slot_boundary() {
        let carrier = CarrierSsbGrid::empty(94);
        let timing = SsbCandidateTime {
            candidate_index: 0,
            slot_in_period: 0,
            first_symbol_in_slot: 11,
        };
        assert_eq!(
            map_carrier_ssb_to_ofdm_slot(
                OfdmConfig {
                    numerology: 0,
                    fft_size: 4096
                },
                timing,
                &carrier,
            ),
            Err(SsbWaveformError::WrongNumerology(0))
        );
        assert_eq!(
            map_carrier_ssb_to_ofdm_slot(
                OfdmConfig {
                    numerology: 1,
                    fft_size: 4096
                },
                timing,
                &carrier,
            ),
            Err(SsbWaveformError::SsbSymbolOutOfSlot(11))
        );
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
