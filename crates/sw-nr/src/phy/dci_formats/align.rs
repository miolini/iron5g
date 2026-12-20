//! DCI size alignment (TS 38.212 V19.4.0 §7.3.1.0, steps 0-4C) and the
//! per-cell size-budget limits (TS 38.213 V19.5.0 §10.1: at most 4 DCI sizes,
//! at most 3 of them with C-RNTI).
//!
//! Not modelled: supplementary-uplink size equalisation beyond the 0_0 UL/SUL
//! bit, DCI 0_3/1_3 (steps 2B/4D). Sidelink formats use
//! [`align_sidelink_size`] (§7.3.1.0.1).

use super::sched::{dci_0_0_size, dci_1_0_size, FallbackConfig};
use crate::prelude::*;

/// Inputs of the size alignment procedure for one serving cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlignInput {
    /// Channel access CP-extension bits (0 or 2) of the fallback formats.
    pub channel_access_bits: u8,
    /// Step 0: `N_RB^{UL,BWP}` of the initial UL BWP.
    pub initial_ul_bwp_rb: u16,
    /// Step 0/4A: size of CORESET 0 if configured, else the initial DL BWP.
    pub css_dl_rb: u16,
    /// Step 1: active UL / DL BWP sizes.
    pub active_ul_bwp_rb: u16,
    pub active_dl_bwp_rb: u16,
    /// DCI 0_0/1_0 monitored in a common search space.
    pub css_fallback: bool,
    /// ...and C-RNTI-scrambled in that CSS (counts toward the C-RNTI limit).
    pub css_fallback_c_rnti: bool,
    /// DCI 0_0/1_0 monitored in a UE-specific search space.
    pub uss_fallback: bool,
    /// Cell has two ULs (adds the 0_0 UL/SUL bit when 1_0 is larger).
    pub sul: bool,
    /// Unpadded sizes of the non-fallback formats, `None` if not monitored.
    pub size_0_1: Option<usize>,
    pub size_1_1: Option<usize>,
    pub size_0_2: Option<usize>,
    pub size_1_2: Option<usize>,
    /// Sizes of group-common/other DCI formats monitored in the cell (2_x, ...);
    /// they count toward the 4-size limit but not the C-RNTI limit.
    pub other_sizes: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlignedSizes {
    pub size_0_0_css: Option<usize>,
    pub size_1_0_css: Option<usize>,
    pub size_0_0_uss: Option<usize>,
    pub size_1_0_uss: Option<usize>,
    pub size_0_1: Option<usize>,
    pub size_1_1: Option<usize>,
    pub size_0_2: Option<usize>,
    pub size_1_2: Option<usize>,
    /// Bits of FDRA MSBs removed from 0_0 (CSS, USS) by truncation.
    pub truncate_0_0_css: u8,
    pub truncate_0_0_uss: u8,
    /// UL/SUL bit present in 0_0 (CSS, USS).
    pub sul_0_0_css: bool,
    pub sul_0_0_uss: bool,
    pub distinct_sizes: usize,
    pub distinct_c_rnti_sizes: usize,
    /// `'3'` if the procedure completed at step 3, `'4'` if steps 4x ran.
    pub finished_in_step: char,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlignError {
    /// More than 4 sizes (or more than 3 with C-RNTI) remain after step 4C.
    TooManySizes { distinct: usize, c_rnti: usize },
    /// A non-fallback format in a USS has the size of 0_0/1_0 in a USS, which
    /// the UE is not expected to handle (§7.3.1.0, last list).
    FallbackSizeEqualsNonFallback,
}

/// Returns `(size_0_0, size_1_0, truncated_fdra_bits, ul_sul_bit)` after pairing.
fn fallback_pair(ul: FallbackConfig, dl: FallbackConfig, sul: bool) -> (usize, usize, u8, bool) {
    let s00 = dci_0_0_size(ul, 0);
    let s10 = dci_1_0_size(dl);
    if s00 < s10 {
        (s10, s10, 0, sul) // 0_0 zero-padded (UL/SUL bit last, after padding)
    } else if s00 > s10 {
        (s10, s10, (s00 - s10) as u8, false) // FDRA MSBs truncated
    } else {
        (s10, s10, 0, false)
    }
}

/// Run §7.3.1.0 steps 0-4C. Returns the final per-format sizes.
pub fn align_dci_sizes(input: &AlignInput) -> Result<AlignedSizes, AlignError> {
    let ca = input.channel_access_bits;
    let cfg = |rb| FallbackConfig { n_rb: rb, channel_access_bits: ca };

    // Step 0: CSS fallback formats.
    let (mut s00_css, mut s10_css, mut t_css, mut sul_css) = (None, None, 0u8, false);
    if input.css_fallback {
        let (a, b, t, s) = fallback_pair(cfg(input.initial_ul_bwp_rb), cfg(input.css_dl_rb), input.sul);
        (s00_css, s10_css, t_css, sul_css) = (Some(a), Some(b), t, s);
    }
    // Step 1: USS fallback formats with active BWP sizes.
    let (mut s00_uss, mut s10_uss, mut t_uss, mut sul_uss) = (None, None, 0u8, false);
    if input.uss_fallback {
        let (a, b, t, s) =
            fallback_pair(cfg(input.active_ul_bwp_rb), cfg(input.active_dl_bwp_rb), input.sul);
        (s00_uss, s10_uss, t_uss, sul_uss) = (Some(a), Some(b), t, s);
    }
    // Step 2: one zero bit when 0_1 / 1_1 collide with a fallback USS size.
    let mut s01 = input.size_0_1;
    let mut s11 = input.size_1_1;
    let (mut pad01, mut pad11) = (false, false);
    if let Some(v) = s01 {
        if Some(v) == s00_uss || Some(v) == s10_uss {
            s01 = Some(v + 1);
            pad01 = true;
        }
    }
    if let Some(v) = s11 {
        if Some(v) == s00_uss || Some(v) == s10_uss {
            s11 = Some(v + 1);
            pad11 = true;
        }
    }
    let mut s02 = input.size_0_2;
    let mut s12 = input.size_1_2;

    let css_c = input.css_fallback_c_rnti;
    let count = |sizes: [(Option<usize>, bool); 8]| -> (usize, usize) {
        let mut all: Vec<usize> = input.other_sizes.clone();
        let mut crnti: Vec<usize> = Vec::new();
        for (s, c) in sizes {
            if let Some(v) = s {
                all.push(v);
                if c {
                    crnti.push(v);
                }
            }
        }
        all.sort_unstable();
        all.dedup();
        crnti.sort_unstable();
        crnti.dedup();
        (all.len(), crnti.len())
    };
    macro_rules! recount {
        () => {
            count([
                (s00_css, css_c),
                (s10_css, css_c),
                (s00_uss, true),
                (s10_uss, true),
                (s01, true),
                (s11, true),
                (s02, true),
                (s12, true),
            ])
        };
    }

    let (mut n, mut nc) = recount!();
    let mut finished = '3';
    if n > 4 || nc > 3 {
        finished = '4';
        // Step 4A: remove step-2 padding; USS fallback re-derived with the
        // CSS-bandwidth rules (initial UL BWP, CORESET0/initial DL BWP).
        if pad01 {
            s01 = input.size_0_1;
        }
        if pad11 {
            s11 = input.size_1_1;
        }
        if input.uss_fallback {
            let (a, b, t, s) = fallback_pair(cfg(input.initial_ul_bwp_rb), cfg(input.css_dl_rb), input.sul);
            (s00_uss, s10_uss, t_uss, sul_uss) = (Some(a), Some(b), t, s);
        }
        (n, nc) = recount!();
        // Step 4B: align 0_2 and 1_2.
        if n > 4 || nc > 3 {
            if let (Some(a), Some(b)) = (s02, s12) {
                let m = a.max(b);
                s02 = Some(m);
                s12 = Some(m);
            }
            (n, nc) = recount!();
        }
        // Step 4C: align 0_1 and 1_1.
        if n > 4 || nc > 3 {
            if let (Some(a), Some(b)) = (s01, s11) {
                let m = a.max(b);
                s01 = Some(m);
                s11 = Some(m);
            }
            (n, nc) = recount!();
        }
        if n > 4 || nc > 3 {
            return Err(AlignError::TooManySizes { distinct: n, c_rnti: nc });
        }
    }
    for (nf, fb) in [(s01, s00_uss), (s01, s10_uss), (s11, s00_uss), (s11, s10_uss)] {
        if let (Some(a), Some(b)) = (nf, fb) {
            if a == b {
                return Err(AlignError::FallbackSizeEqualsNonFallback);
            }
        }
    }
    let _ = (&mut s00_css, &mut s10_css, &mut t_css, &mut sul_css);
    Ok(AlignedSizes {
        size_0_0_css: s00_css,
        size_1_0_css: s10_css,
        size_0_0_uss: s00_uss,
        size_1_0_uss: s10_uss,
        size_0_1: s01,
        size_1_1: s11,
        size_0_2: s02,
        size_1_2: s12,
        truncate_0_0_css: t_css,
        truncate_0_0_uss: t_uss,
        sul_0_0_css: sul_css,
        sul_0_0_uss: sul_uss,
        distinct_sizes: n,
        distinct_c_rnti_sizes: nc,
        finished_in_step: finished,
    })
}

/// §7.3.1.0.1 for DCI 3_x: if the number of distinct sizes (cell formats plus
/// 3_x) exceeds 4, zero-extend 3_x to the smallest other size larger than it.
pub fn align_sidelink_size(size_3x: usize, cell_sizes: &[usize]) -> Result<usize, AlignError> {
    let mut all: Vec<usize> = cell_sizes.to_vec();
    all.push(size_3x);
    all.sort_unstable();
    all.dedup();
    if all.len() <= 4 {
        return Ok(size_3x);
    }
    match cell_sizes.iter().copied().filter(|&s| s > size_3x).min() {
        Some(bigger) => Ok(bigger),
        None => Err(AlignError::TooManySizes { distinct: all.len(), c_rnti: 0 }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> AlignInput {
        AlignInput {
            channel_access_bits: 0,
            initial_ul_bwp_rb: 106,
            css_dl_rb: 48,
            active_ul_bwp_rb: 106,
            active_dl_bwp_rb: 106,
            css_fallback: true,
            css_fallback_c_rnti: true,
            uss_fallback: true,
            sul: false,
            size_0_1: Some(60),
            size_1_1: Some(70),
            size_0_2: None,
            size_1_2: None,
            other_sizes: vec![],
        }
    }

    #[test]
    fn fallback_pair_is_equalised_to_1_0_size() {
        let mut i = base();
        i.size_1_1 = None;
        let s = align_dci_sizes(&i).unwrap();
        // CSS: 1_0 on CORESET0 48 RB = 28 + 11 = 39; 0_0 (106 RB = 20 + 13 = 33) padded to 39.
        assert_eq!(s.size_1_0_css, Some(39));
        assert_eq!(s.size_0_0_css, Some(39));
        // USS: 1_0 = 28 + 13 = 41, 0_0 padded to 41.
        assert_eq!(s.size_1_0_uss, Some(41));
        assert_eq!(s.size_0_0_uss, Some(41));
        assert_eq!(s.size_0_1, Some(60));
        assert_eq!(s.distinct_sizes, 3);
    }

    #[test]
    fn four_c_rnti_sizes_trigger_step_4_and_fit_in_three() {
        // 39, 41, 60, 70 are 4 C-RNTI sizes -> step 4A merges USS fallback with CSS size 39.
        let s = align_dci_sizes(&base()).unwrap();
        assert_eq!(s.finished_in_step, '4');
        assert_eq!(s.size_0_0_uss, s.size_1_0_uss);
        assert_eq!(s.size_1_0_uss, Some(39));
        assert!(s.distinct_c_rnti_sizes <= 3);
    }

    #[test]
    fn oversize_ul_fallback_is_truncated_in_the_fdra() {
        let mut i = base();
        i.size_0_1 = None;
        i.size_1_1 = None;
        i.uss_fallback = false;
        i.initial_ul_bwp_rb = 273; // RIV 16 bits: 0_0 = 36
        i.css_dl_rb = 24; // 1_0 = 37 -> pad
        let s = align_dci_sizes(&i).unwrap();
        assert_eq!(s.size_0_0_css, Some(37));
        assert_eq!(s.truncate_0_0_css, 0);
        i.css_dl_rb = 6; // RIV 5 bits: 1_0 = 33 -> truncate 3 FDRA MSBs
        let s = align_dci_sizes(&i).unwrap();
        assert_eq!(s.size_0_0_css, Some(33));
        assert_eq!(s.truncate_0_0_css, 3);
    }

    #[test]
    fn non_fallback_size_equal_to_fallback_gets_one_pad_bit() {
        let mut i = base();
        i.css_fallback = false;
        i.size_1_1 = None;
        i.size_0_1 = Some(41); // equals USS fallback
        let s = align_dci_sizes(&i).unwrap();
        assert_eq!(s.size_0_1, Some(42));
    }

    #[test]
    fn too_many_sizes_is_reported() {
        let mut i = base();
        i.other_sizes = vec![20, 21, 22, 23, 24];
        assert!(matches!(align_dci_sizes(&i), Err(AlignError::TooManySizes { .. })));
    }

    #[test]
    fn sidelink_alignment_pads_to_next_larger_size() {
        assert_eq!(align_sidelink_size(30, &[39, 41, 60]), Ok(30));
        assert_eq!(align_sidelink_size(30, &[39, 41, 60, 70]), Ok(39));
        assert!(align_sidelink_size(100, &[39, 41, 60, 70]).is_err());
    }
}
