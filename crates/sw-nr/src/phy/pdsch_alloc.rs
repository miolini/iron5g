//! Frequency-domain resource allocation for PDSCH/PUSCH: resource allocation
//! type 0 (RBG bitmap, TS 38.214 5.1.2.2.1 / 6.1.2.2.1) and type 1
//! (contiguous RIV, 5.1.2.2.2 / 6.1.2.2.2), and VRB-to-PRB mapping
//! (non-interleaved and interleaved, TS 38.211 7.3.1.6).
//!
//! All indices are BWP-relative unless stated. Provenance: formulas and the
//! RBG-size table are transcribed from the specification text (no machine-
//! readable copy in-repo); verified by exhaustive self-consistency tests
//! (bijection, round-trip) and `tools/ref/nr_phy_ref.py` vectors
//! (SELF-TESTED).

/// `rbg-Size` RRC choice (configuration 1 or 2 of Table 5.1.2.2.1-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RbgConfig {
    Config1,
    Config2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocError {
    InvalidBwpSize(usize),
    BitmapLength {
        expected: usize,
        actual: usize,
    },
    InvalidRiv {
        riv: usize,
        bwp_size: usize,
    },
    InvalidAllocation {
        start: usize,
        length: usize,
        bwp_size: usize,
    },
    InvalidBundleSize(usize),
    EmptyAllocation,
}

/// Nominal RBG size P of Table 5.1.2.2.1-1.
pub fn rbg_size(bwp_size: usize, config: RbgConfig) -> Result<usize, AllocError> {
    let p = match (config, bwp_size) {
        (_, 0) => return Err(AllocError::InvalidBwpSize(bwp_size)),
        (RbgConfig::Config1, 1..=36) => 2,
        (RbgConfig::Config1, 37..=72) => 4,
        (RbgConfig::Config1, 73..=144) => 8,
        (RbgConfig::Config1, 145..=275) => 16,
        (RbgConfig::Config2, 1..=36) => 4,
        (RbgConfig::Config2, 37..=72) => 8,
        (RbgConfig::Config2, 73..=144) => 16,
        (RbgConfig::Config2, 145..=275) => 16,
        _ => return Err(AllocError::InvalidBwpSize(bwp_size)),
    };
    Ok(p)
}

/// Number of RBGs: `ceil((N_BWP,size + (N_BWP,start mod P)) / P)`.
pub fn rbg_count(
    bwp_start: usize,
    bwp_size: usize,
    config: RbgConfig,
) -> Result<usize, AllocError> {
    let p = rbg_size(bwp_size, config)?;
    Ok((bwp_size + bwp_start % p).div_ceil(p))
}

/// Size of RBG `i` (first RBG: `P - N_start mod P`; last: `(N_start+N_size)
/// mod P` if non-zero else `P`; others `P`).
pub fn rbg_len(
    i: usize,
    bwp_start: usize,
    bwp_size: usize,
    config: RbgConfig,
) -> Result<usize, AllocError> {
    let p = rbg_size(bwp_size, config)?;
    let n = rbg_count(bwp_start, bwp_size, config)?;
    if i >= n {
        return Err(AllocError::InvalidBwpSize(bwp_size));
    }
    let first = p - bwp_start % p;
    let last = if (bwp_start + bwp_size) % p == 0 {
        p
    } else {
        (bwp_start + bwp_size) % p
    };
    Ok(if n == 1 {
        bwp_size
    } else if i == 0 {
        first
    } else if i == n - 1 {
        last
    } else {
        p
    })
}

/// Type 0: expand an RBG bitmap (MSB of the field = RBG 0, so `bitmap[0]`
/// is RBG 0) to the allocated VRB indices (BWP-relative, ascending).
pub fn ra_type0_vrbs(
    bitmap: &[bool],
    bwp_start: usize,
    bwp_size: usize,
    config: RbgConfig,
) -> Result<Vec<usize>, AllocError> {
    let n = rbg_count(bwp_start, bwp_size, config)?;
    if bitmap.len() != n {
        return Err(AllocError::BitmapLength {
            expected: n,
            actual: bitmap.len(),
        });
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    for (i, &set) in bitmap.iter().enumerate() {
        let len = rbg_len(i, bwp_start, bwp_size, config)?;
        if set {
            out.extend(start..start + len);
        }
        start += len;
    }
    if out.is_empty() {
        return Err(AllocError::EmptyAllocation);
    }
    Ok(out)
}

/// Type 1: RIV for (start RB, length L) in a BWP of `n` RBs.
pub fn riv_encode(start: usize, length: usize, n: usize) -> Result<usize, AllocError> {
    if n == 0 || length == 0 || start >= n || start + length > n {
        return Err(AllocError::InvalidAllocation {
            start,
            length,
            bwp_size: n,
        });
    }
    Ok(if length - 1 <= n / 2 {
        n * (length - 1) + start
    } else {
        n * (n - length + 1) + (n - 1 - start)
    })
}

/// Type 1: decode RIV to `(start, length)`.
pub fn riv_decode(riv: usize, n: usize) -> Result<(usize, usize), AllocError> {
    if n == 0 {
        return Err(AllocError::InvalidBwpSize(n));
    }
    let q = riv / n;
    let r = riv % n;
    let (start, length) = if q + r < n {
        (r, q + 1)
    } else {
        (n - 1 - r, n - q + 1)
    };
    if length == 0 || start + length > n || riv_encode(start, length, n).ok() != Some(riv) {
        return Err(AllocError::InvalidRiv { riv, bwp_size: n });
    }
    Ok((start, length))
}

/// VRB-to-PRB mapping (TS 38.211 7.3.1.6). `vrbs` are BWP-relative VRB
/// indices; `bwp_start` is `N_BWP,start` (CRB offset, used only through
/// `mod L`); `bundle` is `None` for non-interleaved mapping or
/// `Some(L)` with `L` in {2, 4} (vrb-ToPRB-Interleaver) for interleaved.
pub fn vrb_to_prb(
    vrbs: &[usize],
    bwp_start: usize,
    bwp_size: usize,
    bundle: Option<usize>,
) -> Result<Vec<usize>, AllocError> {
    if bwp_size == 0 {
        return Err(AllocError::InvalidBwpSize(bwp_size));
    }
    if let Some(&v) = vrbs.iter().find(|&&v| v >= bwp_size) {
        return Err(AllocError::InvalidAllocation {
            start: v,
            length: 1,
            bwp_size,
        });
    }
    let Some(l) = bundle else {
        return Ok(vrbs.to_vec());
    };
    if l != 2 && l != 4 {
        return Err(AllocError::InvalidBundleSize(l));
    }
    let off = bwp_start % l;
    let n_bundle = (bwp_size + off).div_ceil(l);
    let r = 2usize;
    let c = n_bundle / r;
    // f(j): j = c_idx*R + r_idx -> r_idx*C + c_idx; last bundle fixed.
    let f = |j: usize| -> usize {
        if j == n_bundle - 1 || j >= r * c {
            n_bundle - 1
        } else {
            (j % r) * c + j / r
        }
    };
    // PRB start of bundle p
    let bundle_start = |p: usize| -> usize {
        if p == 0 {
            0
        } else {
            (l - off) + (p - 1) * l
        }
    };
    Ok(vrbs
        .iter()
        .map(|&v| {
            let j = (v + off) / l;
            let within = if j == 0 { v } else { (v + off) % l };
            bundle_start(f(j)) + within
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rbg_sizes_follow_table_5_1_2_2_1_1() {
        assert_eq!(rbg_size(1, RbgConfig::Config1), Ok(2));
        assert_eq!(rbg_size(36, RbgConfig::Config1), Ok(2));
        assert_eq!(rbg_size(37, RbgConfig::Config1), Ok(4));
        assert_eq!(rbg_size(72, RbgConfig::Config1), Ok(4));
        assert_eq!(rbg_size(73, RbgConfig::Config1), Ok(8));
        assert_eq!(rbg_size(144, RbgConfig::Config1), Ok(8));
        assert_eq!(rbg_size(145, RbgConfig::Config1), Ok(16));
        assert_eq!(rbg_size(36, RbgConfig::Config2), Ok(4));
        assert_eq!(rbg_size(72, RbgConfig::Config2), Ok(8));
        assert_eq!(rbg_size(144, RbgConfig::Config2), Ok(16));
        assert_eq!(rbg_size(275, RbgConfig::Config2), Ok(16));
        assert!(rbg_size(276, RbgConfig::Config1).is_err());
        assert!(rbg_size(0, RbgConfig::Config1).is_err());
    }

    #[test]
    fn type0_rbgs_partition_the_bwp_for_all_sizes_and_starts() {
        for config in [RbgConfig::Config1, RbgConfig::Config2] {
            for size in 1..=275usize {
                for start in [0usize, 1, 3, 7, 16, 100] {
                    let n = rbg_count(start, size, config).unwrap();
                    let total: usize = (0..n)
                        .map(|i| rbg_len(i, start, size, config).unwrap())
                        .sum();
                    assert_eq!(total, size, "{config:?} {size} {start}");
                    let all = ra_type0_vrbs(&vec![true; n], start, size, config).unwrap();
                    assert_eq!(all, (0..size).collect::<Vec<_>>());
                }
            }
        }
    }

    #[test]
    fn type0_hand_example_bwp52_config1() {
        // N=52, start 0, P=4 -> 13 RBGs of 4 PRBs; bitmap 1010... selects
        // RBG0 (PRB0-3) and RBG2 (PRB8-11).
        let mut b = vec![false; 13];
        b[0] = true;
        b[2] = true;
        let v = ra_type0_vrbs(&b, 0, 52, RbgConfig::Config1).unwrap();
        assert_eq!(v, vec![0, 1, 2, 3, 8, 9, 10, 11]);
        // start 6 (mod 4 = 2): first RBG has 2 PRBs, last RBG (6+52)%4=2
        let n = rbg_count(6, 52, RbgConfig::Config1).unwrap();
        assert_eq!(n, 14);
        assert_eq!(rbg_len(0, 6, 52, RbgConfig::Config1), Ok(2));
        assert_eq!(rbg_len(13, 6, 52, RbgConfig::Config1), Ok(2));
        assert!(ra_type0_vrbs(&vec![false; 14], 6, 52, RbgConfig::Config1).is_err());
        assert!(ra_type0_vrbs(&[true; 3], 6, 52, RbgConfig::Config1).is_err());
    }

    #[test]
    fn riv_roundtrip_exhaustive_small_and_sampled_large() {
        for n in [1usize, 2, 3, 5, 24, 25, 52, 106] {
            let mut seen = alloc::collections::BTreeSet::new();
            for start in 0..n {
                for len in 1..=(n - start) {
                    let riv = riv_encode(start, len, n).unwrap();
                    assert!(seen.insert(riv), "RIV not unique n={n}");
                    assert_eq!(riv_decode(riv, n), Ok((start, len)));
                }
            }
            // RIV space is n(n+1)/2 values
            assert_eq!(seen.len(), n * (n + 1) / 2);
        }
        let n = 273;
        for (s, l) in [(0, 273), (272, 1), (100, 100), (0, 1), (136, 137)] {
            let r = riv_encode(s, l, n).unwrap();
            assert_eq!(riv_decode(r, n), Ok((s, l)));
        }
        assert!(riv_encode(0, 0, 10).is_err());
        assert!(riv_encode(5, 6, 10).is_err());
    }

    #[test]
    fn riv_invalid_values_rejected() {
        // n=10: valid RIV values map back; out-of-set values must be rejected
        let n = 10;
        let valid: alloc::collections::BTreeSet<_> = (0..n)
            .flat_map(|s| (1..=n - s).map(move |l| riv_encode(s, l, n).unwrap()))
            .collect();
        for riv in 0..n * n {
            assert_eq!(riv_decode(riv, n).is_ok(), valid.contains(&riv), "{riv}");
        }
    }

    #[test]
    fn non_interleaved_is_identity() {
        let v = vec![3usize, 4, 5, 9];
        assert_eq!(vrb_to_prb(&v, 0, 52, None).unwrap(), v);
    }

    #[test]
    fn interleaved_mapping_is_a_bijection_and_preserves_bundles() {
        for l in [2usize, 4] {
            for size in 1..=110usize {
                for start in [0usize, 1, 3, 5, 100] {
                    let all: Vec<usize> = (0..size).collect();
                    let prb = vrb_to_prb(&all, start, size, Some(l)).unwrap();
                    let mut sorted = prb.clone();
                    sorted.sort_unstable();
                    assert_eq!(sorted, all, "L={l} size={size} start={start}");
                    // consecutive VRBs in the same bundle stay consecutive
                    for v in 0..size - 1 {
                        if (v + start % l) / l == (v + 1 + start % l) / l {
                            assert_eq!(prb[v] + 1, prb[v + 1]);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn interleaved_hand_example_n8_l2() {
        // N=8,L=2,start 0: 4 bundles, R=2, C=2: VRB bundles 0,1,2,3 ->
        // PRB bundles f(j): j=0->0, j=1 (c=0,r=1)->1*2+0=2, j=2 (c=1,r=0)->1,
        // j=3 -> 3 (last). So VRBs [0..8] -> PRBs 0,1, 4,5, 2,3, 6,7.
        let all: Vec<usize> = (0..8).collect();
        assert_eq!(
            vrb_to_prb(&all, 0, 8, Some(2)).unwrap(),
            vec![0, 1, 4, 5, 2, 3, 6, 7]
        );
        assert!(vrb_to_prb(&all, 0, 8, Some(3)).is_err());
        assert!(vrb_to_prb(&[8], 0, 8, None).is_err());
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
