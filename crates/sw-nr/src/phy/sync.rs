//! NR primary and secondary synchronization sequence generation.
//!
//! Sequence equations and initialization follow 3GPP TS 38.211 V19.5.0
//! clauses 7.4.2.2.1 and 7.4.2.3.1. Resource mapping is a separate operation.

pub const SYNC_SEQUENCE_LEN: usize = 127;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum SyncSequenceError {
    InvalidPssIdentity(u8),
    InvalidPhysicalCellIdentity(u16),
    WrongPssBinCount { actual: usize },
    WrongSssBinCount { actual: usize },
    NoPssSignal,
    NoSssSignal,
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct PssDetection {
    pub n_id_2: u8,
    /// Normalized matched-filter power, in [0, 1] for finite input samples.
    pub metric: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct CellIdDetection {
    pub physical_cell_id: u16,
    /// Normalized matched-filter power, in [0, 1] for finite input samples.
    pub metric: f64,
}

/// Generate the 127 BPSK symbols of the PSS for N_ID^(2) in 0..=2.
pub fn pss_sequence(n_id_2: u8) -> Result<[i8; SYNC_SEQUENCE_LEN], SyncSequenceError> {
    if n_id_2 > 2 {
        return Err(SyncSequenceError::InvalidPssIdentity(n_id_2));
    }

    // TS 38.211 clause 7.4.2.2.1: x(0..6) = [0,1,1,0,1,1,1],
    // x(i+7) = x(i+4) + x(i) mod 2.
    let x = m_sequence([0, 1, 1, 0, 1, 1, 1], |x, i| x[i + 4] ^ x[i]);
    Ok(core::array::from_fn(|n| {
        1 - 2 * x[(n + 43 * usize::from(n_id_2)) % SYNC_SEQUENCE_LEN] as i8
    }))
}

/// Detect N_ID^(2) from 127 extracted frequency-domain PSS subcarriers.
///
/// Input must already be aligned to the PSS allocation and compensated for
/// carrier-frequency offset. This does not perform time-domain acquisition or
/// search for the PSS resource within an OFDM symbol.
pub fn detect_pss(received: &[super::Complex64]) -> Result<PssDetection, SyncSequenceError> {
    if received.len() != SYNC_SEQUENCE_LEN {
        return Err(SyncSequenceError::WrongPssBinCount {
            actual: received.len(),
        });
    }

    let energy: f64 = received
        .iter()
        .map(|sample| sample.re * sample.re + sample.im * sample.im)
        .sum();
    if energy == 0.0 || !energy.is_finite() {
        return Err(SyncSequenceError::NoPssSignal);
    }

    let mut best = PssDetection {
        n_id_2: 0,
        metric: 0.0,
    };
    for n_id_2 in 0..=2 {
        let reference = pss_sequence(n_id_2).expect("bounded PSS identity");
        let mut corr_re = 0.0;
        let mut corr_im = 0.0;
        for (sample, symbol) in received.iter().zip(reference) {
            corr_re += f64::from(symbol) * sample.re;
            corr_im += f64::from(symbol) * sample.im;
        }
        let metric = (corr_re * corr_re + corr_im * corr_im) / (SYNC_SEQUENCE_LEN as f64 * energy);
        if metric > best.metric {
            best = PssDetection { n_id_2, metric };
        }
    }
    Ok(best)
}

/// Detect the full physical cell identity from 127 extracted SSS subcarriers.
///
/// `n_id_2` must already be identified from PSS. The received symbols must be
/// aligned to the SSS allocation and compensated for carrier-frequency offset.
/// This does not perform IQ acquisition or extract the SSS resource elements.
pub fn detect_sss(
    received: &[super::Complex64],
    n_id_2: u8,
) -> Result<CellIdDetection, SyncSequenceError> {
    if received.len() != SYNC_SEQUENCE_LEN {
        return Err(SyncSequenceError::WrongSssBinCount {
            actual: received.len(),
        });
    }
    if n_id_2 > 2 {
        return Err(SyncSequenceError::InvalidPssIdentity(n_id_2));
    }
    let energy = sequence_energy(received);
    if energy == 0.0 || !energy.is_finite() {
        return Err(SyncSequenceError::NoSssSignal);
    }

    let mut best = CellIdDetection {
        physical_cell_id: n_id_2 as u16,
        metric: 0.0,
    };
    for n_id_1 in 0..336_u16 {
        let physical_cell_id = 3 * n_id_1 + u16::from(n_id_2);
        let reference = sss_sequence(physical_cell_id).expect("bounded physical cell identity");
        let metric = matched_filter_metric(received, &reference, energy);
        if metric > best.metric {
            best = CellIdDetection {
                physical_cell_id,
                metric,
            };
        }
    }
    Ok(best)
}

fn sequence_energy(received: &[super::Complex64]) -> f64 {
    received
        .iter()
        .map(|sample| sample.re * sample.re + sample.im * sample.im)
        .sum()
}

fn matched_filter_metric(
    received: &[super::Complex64],
    reference: &[i8; SYNC_SEQUENCE_LEN],
    energy: f64,
) -> f64 {
    let mut corr_re = 0.0;
    let mut corr_im = 0.0;
    for (sample, symbol) in received.iter().zip(reference) {
        corr_re += f64::from(*symbol) * sample.re;
        corr_im += f64::from(*symbol) * sample.im;
    }
    (corr_re * corr_re + corr_im * corr_im) / (SYNC_SEQUENCE_LEN as f64 * energy)
}

/// Generate the 127 BPSK symbols of the SSS for physical cell identity 0..=1007.
pub fn sss_sequence(physical_cell_id: u16) -> Result<[i8; SYNC_SEQUENCE_LEN], SyncSequenceError> {
    if physical_cell_id > 1007 {
        return Err(SyncSequenceError::InvalidPhysicalCellIdentity(
            physical_cell_id,
        ));
    }

    let n_id_1 = usize::from(physical_cell_id / 3);
    let n_id_2 = usize::from(physical_cell_id % 3);

    // TS 38.211 clause 7.4.2.3.1: both sequences start with [0,0,0,0,0,0,1].
    // x0(i+7) = x0(i+4) + x0(i); x1(i+7) = x1(i+1) + x1(i), modulo 2.
    // TS 38.211 writes [x(6)..x(0)] = [0,0,0,0,0,0,1]; this state
    // array is indexed [x(0)..x(6)], so the one is at index zero.
    let initial = [1, 0, 0, 0, 0, 0, 0];
    let x0 = m_sequence(initial, |x, i| x[i + 4] ^ x[i]);
    let x1 = m_sequence(initial, |x, i| x[i + 1] ^ x[i]);
    let m0 = 15 * (n_id_1 / 112) + 5 * n_id_2;
    let m1 = n_id_1 % 112;

    Ok(core::array::from_fn(|n| {
        let a = 1 - 2 * x0[(n + m0) % SYNC_SEQUENCE_LEN] as i8;
        let b = 1 - 2 * x1[(n + m1) % SYNC_SEQUENCE_LEN] as i8;
        a * b
    }))
}

fn m_sequence(
    initial: [u8; 7],
    feedback: impl Fn(&[u8; SYNC_SEQUENCE_LEN], usize) -> u8,
) -> [u8; SYNC_SEQUENCE_LEN] {
    let mut state = [0; SYNC_SEQUENCE_LEN];
    state[..7].copy_from_slice(&initial);
    for i in 0..(SYNC_SEQUENCE_LEN - 7) {
        state[i + 7] = feedback(&state, i);
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pss_matches_release_19_equation_derived_prefixes() {
        let expected_prefixes = [
            [1, -1, -1, 1, -1, -1, -1, -1, 1, 1, -1, -1],
            [1, 1, 1, -1, -1, 1, 1, -1, 1, 1, 1, -1],
            [-1, -1, -1, -1, -1, -1, 1, 1, 1, -1, -1, -1],
        ];
        for (n_id_2, expected) in expected_prefixes.iter().enumerate() {
            let actual = pss_sequence(n_id_2 as u8).unwrap();
            assert_eq!(&actual[..expected.len()], expected);
            assert!(actual.iter().all(|symbol| matches!(symbol, -1 | 1)));
        }
    }

    #[test]
    fn sss_matches_release_19_equation_derived_prefixes_at_identity_boundaries() {
        for (cell_id, expected_prefix) in [
            (0, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, 1]),
            (1007, [-1, 1, -1, -1, -1, -1, 1, 1, -1, 1, 1, -1]),
        ] {
            let actual = sss_sequence(cell_id).unwrap();
            assert_eq!(&actual[..expected_prefix.len()], &expected_prefix);
            assert!(actual.iter().all(|symbol| matches!(symbol, -1 | 1)));
        }
    }

    #[test]
    fn invalid_cell_identities_are_rejected() {
        assert_eq!(
            pss_sequence(3),
            Err(SyncSequenceError::InvalidPssIdentity(3))
        );
        assert_eq!(
            sss_sequence(1008),
            Err(SyncSequenceError::InvalidPhysicalCellIdentity(1008))
        );
    }

    #[test]
    fn pss_detector_identifies_sequence_under_common_complex_gain() {
        let sequence = pss_sequence(2).unwrap();
        let received: Vec<_> = sequence
            .iter()
            .map(|symbol| {
                super::super::Complex64::new(0.3 * f64::from(*symbol), 0.7 * f64::from(*symbol))
            })
            .collect();
        let detection = detect_pss(&received).unwrap();
        assert_eq!(detection.n_id_2, 2);
        assert!((detection.metric - 1.0).abs() < 1e-12);
    }

    #[test]
    fn pss_detector_rejects_missing_or_malformed_input() {
        assert_eq!(
            detect_pss(&[]),
            Err(SyncSequenceError::WrongPssBinCount { actual: 0 })
        );
        assert_eq!(
            detect_pss(&[super::super::Complex64::ZERO; SYNC_SEQUENCE_LEN]),
            Err(SyncSequenceError::NoPssSignal)
        );
    }

    #[test]
    fn sss_detector_identifies_full_cell_id_under_complex_gain() {
        for cell_id in [0, 334, 335, 336, 1007] {
            let n_id_2 = (cell_id % 3) as u8;
            let sequence = sss_sequence(cell_id).unwrap();
            let received: Vec<_> = sequence
                .iter()
                .map(|symbol| {
                    super::super::Complex64::new(
                        -0.2 * f64::from(*symbol),
                        0.9 * f64::from(*symbol),
                    )
                })
                .collect();
            let detection = detect_sss(&received, n_id_2).unwrap();
            assert_eq!(detection.physical_cell_id, cell_id);
            assert!((detection.metric - 1.0).abs() < 1e-12);
        }
    }

    #[test]
    fn sss_detector_rejects_missing_or_malformed_input() {
        assert_eq!(
            detect_sss(&[], 0),
            Err(SyncSequenceError::WrongSssBinCount { actual: 0 })
        );
        assert_eq!(
            detect_sss(&[super::super::Complex64::ZERO; SYNC_SEQUENCE_LEN], 0),
            Err(SyncSequenceError::NoSssSignal)
        );
        assert_eq!(
            detect_sss(
                &[super::super::Complex64::new(1.0, 0.0); SYNC_SEQUENCE_LEN],
                3
            ),
            Err(SyncSequenceError::InvalidPssIdentity(3))
        );
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
