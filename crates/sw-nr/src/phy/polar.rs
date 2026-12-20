//! BCH polar coding and rate matching from TS 38.212 V19.4.0 §§5.3.1, 5.4.1,
//! and 7.1.4. This is the PBCH profile only: K=56, E=864, nMax=9, IIL=1,
//! nPC=0, and BIL=0.

const INPUT_INTERLEAVER_MAX: [usize; 164] = [
    0, 2, 4, 7, 9, 14, 19, 20, 24, 25, 26, 28, 31, 34, 42, 45, 49, 50, 51, 53, 54, 56, 58, 59, 61,
    62, 65, 66, 67, 69, 70, 71, 72, 76, 77, 81, 82, 83, 87, 88, 89, 91, 93, 95, 98, 101, 104, 106,
    108, 110, 111, 113, 115, 118, 119, 120, 122, 123, 126, 127, 129, 132, 134, 138, 139, 140, 1, 3,
    5, 8, 10, 15, 21, 27, 29, 32, 35, 43, 46, 52, 55, 57, 60, 63, 68, 73, 78, 84, 90, 92, 94, 96,
    99, 102, 105, 107, 109, 112, 114, 116, 121, 124, 128, 130, 133, 135, 141, 6, 11, 16, 22, 30,
    33, 36, 44, 47, 64, 74, 79, 85, 97, 100, 103, 117, 125, 131, 136, 142, 12, 17, 23, 37, 48, 75,
    80, 86, 137, 143, 13, 18, 38, 144, 39, 145, 40, 146, 41, 147, 148, 149, 150, 151, 152, 153,
    154, 155, 156, 157, 158, 159, 160, 161, 162, 163,
];

const SUBBLOCK_PERMUTATION: [usize; 32] = [
    0, 1, 2, 4, 3, 5, 6, 7, 8, 16, 9, 17, 10, 18, 11, 19, 12, 20, 13, 21, 14, 22, 15, 23, 24, 25,
    26, 28, 27, 29, 30, 31,
];

// Q_0^1024 from TS 38.212 Table 5.3.1.2-1 (generated directly from the
// 1024 table pairs; the array stores the Q index at each reliability rank).
const RELIABILITY_1024: [u16; 1024] = [
    0, 1, 2, 4, 8, 16, 32, 3, 5, 64, 9, 6, 17, 10, 18, 128, 12, 33, 65, 20, 256, 34, 24, 36, 7,
    129, 66, 512, 11, 40, 68, 130, 19, 13, 48, 14, 72, 257, 21, 132, 35, 258, 26, 513, 80, 37, 25,
    22, 136, 260, 264, 38, 514, 96, 67, 41, 144, 28, 69, 42, 516, 49, 74, 272, 160, 520, 288, 528,
    192, 544, 70, 44, 131, 81, 50, 73, 15, 320, 133, 52, 23, 134, 384, 76, 137, 82, 56, 27, 97, 39,
    259, 84, 138, 145, 261, 29, 43, 98, 515, 88, 140, 30, 146, 71, 262, 265, 161, 576, 45, 100,
    640, 51, 148, 46, 75, 266, 273, 517, 104, 162, 53, 193, 152, 77, 164, 768, 268, 274, 518, 54,
    83, 57, 521, 112, 135, 78, 289, 194, 85, 276, 522, 58, 168, 139, 99, 86, 60, 280, 89, 290, 529,
    524, 196, 141, 101, 147, 176, 142, 530, 321, 31, 200, 90, 545, 292, 322, 532, 263, 149, 102,
    105, 304, 296, 163, 92, 47, 267, 385, 546, 324, 208, 386, 150, 153, 165, 106, 55, 328, 536,
    577, 548, 113, 154, 79, 269, 108, 578, 224, 166, 519, 552, 195, 270, 641, 523, 275, 580, 291,
    59, 169, 560, 114, 277, 156, 87, 197, 116, 170, 61, 531, 525, 642, 281, 278, 526, 177, 293,
    388, 91, 584, 769, 198, 172, 120, 201, 336, 62, 282, 143, 103, 178, 294, 93, 644, 202, 592,
    323, 392, 297, 770, 107, 180, 151, 209, 284, 648, 94, 204, 298, 400, 608, 352, 325, 533, 155,
    210, 305, 547, 300, 109, 184, 534, 537, 115, 167, 225, 326, 306, 772, 157, 656, 329, 110, 117,
    212, 171, 776, 330, 226, 549, 538, 387, 308, 216, 416, 271, 279, 158, 337, 550, 672, 118, 332,
    579, 540, 389, 173, 121, 553, 199, 784, 179, 228, 338, 312, 704, 390, 174, 554, 581, 393, 283,
    122, 448, 353, 561, 203, 63, 340, 394, 527, 582, 556, 181, 295, 285, 232, 124, 205, 182, 643,
    562, 286, 585, 299, 354, 211, 401, 185, 396, 344, 586, 645, 593, 535, 240, 206, 95, 327, 564,
    800, 402, 356, 307, 301, 417, 213, 568, 832, 588, 186, 646, 404, 227, 896, 594, 418, 302, 649,
    771, 360, 539, 111, 331, 214, 309, 188, 449, 217, 408, 609, 596, 551, 650, 229, 159, 420, 310,
    541, 773, 610, 657, 333, 119, 600, 339, 218, 368, 652, 230, 391, 313, 450, 542, 334, 233, 555,
    774, 175, 123, 658, 612, 341, 777, 220, 314, 424, 395, 673, 583, 355, 287, 183, 234, 125, 557,
    660, 616, 342, 316, 241, 778, 563, 345, 452, 397, 403, 207, 674, 558, 785, 432, 357, 187, 236,
    664, 624, 587, 780, 705, 126, 242, 565, 398, 346, 456, 358, 405, 303, 569, 244, 595, 189, 566,
    676, 361, 706, 589, 215, 786, 647, 348, 419, 406, 464, 680, 801, 362, 590, 409, 570, 788, 597,
    572, 219, 311, 708, 598, 601, 651, 421, 792, 802, 611, 602, 410, 231, 688, 653, 248, 369, 190,
    364, 654, 659, 335, 480, 315, 221, 370, 613, 422, 425, 451, 614, 543, 235, 412, 343, 372, 775,
    317, 222, 426, 453, 237, 559, 833, 804, 712, 834, 661, 808, 779, 617, 604, 433, 720, 816, 836,
    347, 897, 243, 662, 454, 318, 675, 618, 898, 781, 376, 428, 665, 736, 567, 840, 625, 238, 359,
    457, 399, 787, 591, 678, 434, 677, 349, 245, 458, 666, 620, 363, 127, 191, 782, 407, 436, 626,
    571, 465, 681, 246, 707, 350, 599, 668, 790, 460, 249, 682, 573, 411, 803, 789, 709, 365, 440,
    628, 689, 374, 423, 466, 793, 250, 371, 481, 574, 413, 603, 366, 468, 655, 900, 805, 615, 684,
    710, 429, 794, 252, 373, 605, 848, 690, 713, 632, 482, 806, 427, 904, 414, 223, 663, 692, 835,
    619, 472, 455, 796, 809, 714, 721, 837, 716, 864, 810, 606, 912, 722, 696, 377, 435, 817, 319,
    621, 812, 484, 430, 838, 667, 488, 239, 378, 459, 622, 627, 437, 380, 818, 461, 496, 669, 679,
    724, 841, 629, 351, 467, 438, 737, 251, 462, 442, 441, 469, 247, 683, 842, 738, 899, 670, 783,
    849, 820, 728, 928, 791, 367, 901, 630, 685, 844, 633, 711, 253, 691, 824, 902, 686, 740, 850,
    375, 444, 470, 483, 415, 485, 905, 795, 473, 634, 744, 852, 960, 865, 693, 797, 906, 715, 807,
    474, 636, 694, 254, 717, 575, 913, 798, 811, 379, 697, 431, 607, 489, 866, 723, 486, 908, 718,
    813, 476, 856, 839, 725, 698, 914, 752, 868, 819, 814, 439, 929, 490, 623, 671, 739, 916, 463,
    843, 381, 497, 930, 821, 726, 961, 872, 492, 631, 729, 700, 443, 741, 845, 920, 382, 822, 851,
    730, 498, 880, 742, 445, 471, 635, 932, 687, 903, 825, 500, 846, 745, 826, 732, 446, 962, 936,
    475, 853, 867, 637, 907, 487, 695, 746, 828, 753, 854, 857, 504, 799, 255, 964, 909, 719, 477,
    915, 638, 748, 944, 869, 491, 699, 754, 858, 478, 968, 383, 910, 815, 976, 870, 917, 727, 493,
    873, 701, 931, 756, 860, 499, 731, 823, 922, 874, 918, 502, 933, 743, 760, 881, 494, 702, 921,
    501, 876, 847, 992, 447, 733, 827, 934, 882, 937, 963, 747, 505, 855, 924, 734, 829, 965, 938,
    884, 506, 749, 945, 966, 755, 859, 940, 830, 911, 871, 639, 888, 479, 946, 750, 969, 508, 861,
    757, 970, 919, 875, 862, 758, 948, 977, 923, 972, 761, 877, 952, 495, 703, 935, 978, 883, 762,
    503, 925, 878, 735, 993, 885, 939, 994, 980, 926, 764, 941, 967, 886, 831, 947, 507, 889, 984,
    751, 942, 996, 971, 890, 509, 949, 973, 1000, 892, 950, 863, 759, 1008, 510, 979, 953, 763,
    974, 954, 879, 981, 982, 927, 995, 765, 956, 887, 985, 997, 986, 943, 891, 998, 766, 511, 988,
    1001, 951, 1002, 893, 975, 894, 1009, 955, 1004, 1010, 957, 983, 958, 987, 1012, 999, 1016,
    767, 989, 1003, 990, 1005, 959, 1011, 1013, 895, 1006, 1014, 1017, 1018, 991, 1020, 1007, 1015,
    1019, 1021, 1022, 1023,
];

pub const PBCH_POLAR_INPUT_BITS: usize = 56;
pub const PBCH_POLAR_CODE_BITS: usize = 512;
pub const PBCH_RATE_MATCHED_BITS: usize = 864;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum PolarError {
    NonBinaryInput { index: usize, value: u8 },
    NonFiniteSoftInput { index: usize },
    InvalidInputLength(usize),
    InvalidRateMatchedLength(usize),
    InputExceedsCodeLength { input_bits: usize, code_bits: usize },
}

/// Code geometry shared by the DCI polar encoder and decoders
/// (TS 38.212 V19.4.0 §§5.3.1, 5.4.1.1, 5.4.1.2 with `n_max=9`, `n_PC=0`).
struct DciPolarGeometry {
    code_bits: usize,
    /// `J(n)` of §5.4.1.1: `y_n = d_{J(n)}`.
    subblock: Vec<usize>,
    /// `Q_I^N` as a membership flag per bit index.
    information: Vec<bool>,
}

fn ceil_log2(value: usize) -> u32 {
    if value <= 1 {
        0
    } else {
        usize::BITS - (value - 1).leading_zeros()
    }
}

fn dci_polar_geometry(k: usize, e: usize) -> Result<DciPolarGeometry, PolarError> {
    if k == 0 || k > 164 {
        return Err(PolarError::InvalidInputLength(k));
    }
    if e == 0 || e > 8192 {
        return Err(PolarError::InvalidRateMatchedLength(e));
    }
    // §5.3.1: n1 = ceil(log2 E) - 1 if E <= (9/8) 2^(ceil(log2 E)-1) and K/E < 9/16.
    let e_log = ceil_log2(e);
    let puncture_n1 = e_log > 0 && 8 * e <= 9 * (1usize << (e_log - 1)) && 16 * k < 9 * e;
    let n1 = e_log - u32::from(puncture_n1);
    let n2 = ceil_log2(8 * k); // R_min = 1/8
    let n = 5u32.max(n1.min(n2).min(9)); // n_min = 5, n_max = 9
    let code_bits = 1usize << n;
    if k > code_bits {
        return Err(PolarError::InputExceedsCodeLength {
            input_bits: k,
            code_bits,
        });
    }
    let block = code_bits / 32;
    let subblock: Vec<usize> = (0..code_bits)
        .map(|index| SUBBLOCK_PERMUTATION[index / block] * block + index % block)
        .collect();
    // §5.4.1.1: frozen candidates caused by puncturing / shortening.
    let mut frozen = vec![false; code_bits];
    if e < code_bits {
        if 16 * k <= 7 * e {
            // puncturing
            for &j in &subblock[..code_bits - e] {
                frozen[j] = true;
            }
            // E >= 3N/4: ceil(3N/4 - E/2); otherwise ceil(9N/16 - E/4).
            let top = if 4 * e >= 3 * code_bits {
                (3 * code_bits - 2 * e).div_ceil(4)
            } else {
                (9 * code_bits - 4 * e).div_ceil(16)
            };
            for item in frozen.iter_mut().take(top) {
                *item = true;
            }
        } else {
            // shortening
            for &j in &subblock[e..] {
                frozen[j] = true;
            }
        }
    }
    let available: Vec<usize> = RELIABILITY_1024
        .iter()
        .copied()
        .map(usize::from)
        .filter(|&index| index < code_bits && !frozen[index])
        .collect();
    if k > available.len() {
        return Err(PolarError::InputExceedsCodeLength {
            input_bits: k,
            code_bits: available.len(),
        });
    }
    let mut information = vec![false; code_bits];
    for &index in &available[available.len() - k..] {
        information[index] = true;
    }
    Ok(DciPolarGeometry {
        code_bits,
        subblock,
        information,
    })
}

/// Encode a DCI CRC-attached sequence for PDCCH using TS 38.212 §§5.3.1,
/// 5.4.1, and 7.3.3–7.3.4. `E` is the PDCCH rate-matched output length and
/// PDCCH uses input interleaving (`I_IL=1`) and no coded-bit interleaving
/// (`I_BIL=0`). The returned sequence is before TS 38.211 scrambling.
pub(super) fn pdcch_polar_encode(input: &[u8], e: usize) -> Result<Vec<u8>, PolarError> {
    if input.is_empty() || input.len() > 164 {
        return Err(PolarError::InvalidInputLength(input.len()));
    }
    for (index, &value) in input.iter().enumerate() {
        if value > 1 {
            return Err(PolarError::NonBinaryInput { index, value });
        }
    }
    let k = input.len();
    let geometry = dci_polar_geometry(k, e)?;
    let code_bits = geometry.code_bits;

    // TS 38.212 §5.3.1.1, input interleaver with K_IL^max=164.
    let threshold = 164 - k;
    let mut interleaved = Vec::with_capacity(k);
    for &value in &INPUT_INTERLEAVER_MAX {
        if value >= threshold {
            interleaved.push(input[value - threshold]);
        }
    }
    debug_assert_eq!(interleaved.len(), k);

    let mut u = vec![0u8; code_bits];
    let mut input_index = 0;
    for index in 0..code_bits {
        if geometry.information[index] {
            u[index] = interleaved[input_index];
            input_index += 1;
        }
    }
    debug_assert_eq!(input_index, k);

    // Polar transform d = u G_N over GF(2), G_N = G_2^⊗n.
    let mut d = u;
    let mut stride = 1;
    while stride < code_bits {
        for base in (0..code_bits).step_by(stride * 2) {
            for offset in 0..stride {
                d[base + offset] ^= d[base + stride + offset];
            }
        }
        stride *= 2;
    }

    // TS 38.212 §5.4.1.1 sub-block interleaver y(n)=d(J(n)).
    let y: Vec<u8> = geometry.subblock.iter().map(|&j| d[j]).collect();

    // TS 38.212 §5.4.1.2: repetition when E>=N; otherwise puncture when
    // K/E<=7/16, and shorten in the remaining case.
    let output = if e >= code_bits {
        (0..e).map(|index| y[index % code_bits]).collect()
    } else if 16 * k <= 7 * e {
        y[code_bits - e..].to_vec()
    } else {
        y[..e].to_vec()
    };
    Ok(output)
}

/// Rate-recover a DCI polar block to the `d` domain (positive LLR favors 0):
/// repetition is combined, punctured bits get LLR 0 and shortened bits are
/// known zeros (very large positive LLR).
fn dci_rate_recover(
    input: &[f64],
    k: usize,
    geometry: &DciPolarGeometry,
) -> Result<Vec<f64>, PolarError> {
    let code_bits = geometry.code_bits;
    let e = input.len();
    for (index, &value) in input.iter().enumerate() {
        if !value.is_finite() {
            return Err(PolarError::NonFiniteSoftInput { index });
        }
    }
    let mut y = vec![0.0; code_bits];
    if e >= code_bits {
        for (index, &llr) in input.iter().enumerate() {
            y[index % code_bits] += llr;
        }
    } else if 16 * k <= 7 * e {
        y[code_bits - e..].copy_from_slice(input);
    } else {
        y[..e].copy_from_slice(input);
        y[e..].fill(SHORTENED_LLR);
    }
    let mut recovered = vec![0.0; code_bits];
    for (index, &j) in geometry.subblock.iter().enumerate() {
        recovered[j] = y[index];
    }
    Ok(recovered)
}

const SHORTENED_LLR: f64 = 1.0e9;

/// Undo the `I_IL=1` input interleaver on the information-bit decisions.
fn dci_deinterleave(information_bits: &[u8], k: usize) -> Vec<u8> {
    let threshold = 164 - k;
    let mut output = vec![0; k];
    let mut cursor = 0;
    for &permuted in &INPUT_INTERLEAVER_MAX {
        if permuted >= threshold {
            output[permuted - threshold] = information_bits[cursor];
            cursor += 1;
        }
    }
    output
}

/// Rate recover and successive-cancellation decode a DCI polar block. The
/// input contains soft values after PDCCH descrambling; positive favors zero.
/// This is a basic SC decoder; see [`pdcch_polar_decode_scl`] for the
/// CRC-aided list decoder used for blind decoding.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn pdcch_polar_decode_sc(input: &[f64], k: usize) -> Result<Vec<u8>, PolarError> {
    if k == 0 || k > 164 {
        return Err(PolarError::InvalidInputLength(k));
    }
    let geometry = dci_polar_geometry(k, input.len())?;
    let recovered = dci_rate_recover(input, k, &geometry)?;
    let mut decisions = vec![0u8; geometry.code_bits];
    sc_decode_node(&recovered, &geometry.information, &mut decisions);
    let interleaved: Vec<u8> = decisions
        .iter()
        .zip(&geometry.information)
        .filter_map(|(&bit, &is_information)| is_information.then_some(bit))
        .collect();
    Ok(dci_deinterleave(&interleaved, k))
}

/// Maximum SCL list size supported (TS 38.212 leaves the decoder to
/// implementation; L <= 8 is the WP-04 requirement).
pub const POLAR_MAX_LIST: usize = 8;

/// One surviving SCL path.
#[derive(Clone)]
struct SclPath {
    metric: f64,
    /// Channel/intermediate LLRs per layer; layer 0 has `N` entries.
    llr: Vec<Vec<f64>>,
    /// Left-sibling partial codewords per layer (size `N >> layer`).
    left: Vec<Vec<u8>>,
    /// u-domain decisions so far.
    decisions: Vec<u8>,
}

fn scl_f(a: f64, b: f64) -> f64 {
    let magnitude = a.abs().min(b.abs());
    if (a < 0.0) != (b < 0.0) {
        -magnitude
    } else {
        magnitude
    }
}

/// CRC-aided successive-cancellation list decoding of a DCI polar block.
///
/// Returns the information-bit candidates (de-interleaved, length `k`) of all
/// surviving paths ordered by increasing path metric (best first). `list` is
/// clamped to `1..=POLAR_MAX_LIST`. The caller applies the CRC/RNTI check and
/// takes the first passing candidate, which is the CRC-aided selection.
pub(super) fn pdcch_polar_decode_scl(
    input: &[f64],
    k: usize,
    list: usize,
) -> Result<Vec<Vec<u8>>, PolarError> {
    if k == 0 || k > 164 {
        return Err(PolarError::InvalidInputLength(k));
    }
    let geometry = dci_polar_geometry(k, input.len())?;
    let channel = dci_rate_recover(input, k, &geometry)?;
    let n_bits = geometry.code_bits;
    let m = n_bits.trailing_zeros() as usize;
    let list = list.clamp(1, POLAR_MAX_LIST);

    let mut llr_layers: Vec<Vec<f64>> = (0..=m).map(|layer| vec![0.0; n_bits >> layer]).collect();
    llr_layers[0] = channel;
    let left_layers: Vec<Vec<u8>> = (0..=m).map(|layer| vec![0u8; n_bits >> layer]).collect();
    let mut paths = vec![SclPath {
        metric: 0.0,
        llr: llr_layers,
        left: left_layers,
        decisions: vec![0u8; n_bits],
    }];

    for phi in 0..n_bits {
        // Recompute LLR layers below the highest changed branching bit.
        let first_layer = if phi == 0 {
            0
        } else {
            m - 1 - phi.trailing_zeros() as usize
        };
        for path in &mut paths {
            for layer in first_layer..m {
                let size = n_bits >> (layer + 1);
                let right = (phi >> (m - 1 - layer)) & 1 == 1;
                let (upper, lower) = path.llr.split_at_mut(layer + 1);
                let parent = &upper[layer];
                let child = &mut lower[0];
                if right {
                    let left = &path.left[layer + 1];
                    for beta in 0..size {
                        let sign = if left[beta] == 0 { 1.0 } else { -1.0 };
                        child[beta] = parent[beta + size] + sign * parent[beta];
                    }
                } else {
                    for beta in 0..size {
                        child[beta] = scl_f(parent[beta], parent[beta + size]);
                    }
                }
            }
        }
        let llr_at = |path: &SclPath| path.llr[m][0];
        let mut next: Vec<(SclPath, u8)> = Vec::with_capacity(paths.len() * 2);
        if geometry.information[phi] {
            let mut candidates: Vec<(f64, usize, u8)> = Vec::with_capacity(paths.len() * 2);
            for (index, path) in paths.iter().enumerate() {
                let llr = llr_at(path);
                candidates.push((path.metric + if llr < 0.0 { -llr } else { 0.0 }, index, 0));
                candidates.push((path.metric + if llr > 0.0 { llr } else { 0.0 }, index, 1));
            }
            candidates.sort_by(|a, b| a.0.total_cmp(&b.0));
            candidates.truncate(list);
            let mut used = vec![0usize; paths.len()];
            for &(_, index, _) in &candidates {
                used[index] += 1;
            }
            let mut taken = vec![0usize; paths.len()];
            for (metric, index, bit) in candidates {
                taken[index] += 1;
                let mut path = if taken[index] == used[index] {
                    core::mem::replace(
                        &mut paths[index],
                        SclPath {
                            metric: 0.0,
                            llr: Vec::new(),
                            left: Vec::new(),
                            decisions: Vec::new(),
                        },
                    )
                } else {
                    paths[index].clone()
                };
                path.metric = metric;
                next.push((path, bit));
            }
        } else {
            for mut path in paths.drain(..) {
                let llr = llr_at(&path);
                if llr < 0.0 {
                    path.metric += -llr;
                }
                next.push((path, 0));
            }
        }
        paths = Vec::with_capacity(next.len());
        for (mut path, bit) in next {
            path.decisions[phi] = bit;
            // Propagate partial sums up the tree.
            let mut codeword = vec![bit];
            for layer in (1..=m).rev() {
                if (phi >> (m - layer)) & 1 == 0 {
                    path.left[layer] = codeword;
                    break;
                }
                let left = &path.left[layer];
                let mut combined = vec![0u8; codeword.len() * 2];
                for (i, &r) in codeword.iter().enumerate() {
                    combined[i] = left[i] ^ r;
                    combined[i + codeword.len()] = r;
                }
                codeword = combined;
            }
            paths.push(path);
        }
    }
    paths.sort_by(|a, b| a.metric.total_cmp(&b.metric));
    Ok(paths
        .into_iter()
        .map(|path| {
            let interleaved: Vec<u8> = path
                .decisions
                .iter()
                .zip(&geometry.information)
                .filter_map(|(&bit, &info)| info.then_some(bit))
                .collect();
            dci_deinterleave(&interleaved, k)
        })
        .collect())
}

/// Recover PBCH's N=512 polar codeword soft values from E=864 demapped
/// values. Repeated observations are added, then the TS 38.212 §5.4.1.1
/// sub-block permutation is reversed. Positive values favor zero.
pub fn pbch_rate_recover(
    input: &[f64; PBCH_RATE_MATCHED_BITS],
) -> Result<[f64; PBCH_POLAR_CODE_BITS], PolarError> {
    let mut combined = [0.0; PBCH_POLAR_CODE_BITS];
    for (index, &value) in input.iter().enumerate() {
        if !value.is_finite() {
            return Err(PolarError::NonFiniteSoftInput { index });
        }
        combined[index % PBCH_POLAR_CODE_BITS] += value;
    }
    let mut recovered = [0.0; PBCH_POLAR_CODE_BITS];
    for n in 0..PBCH_POLAR_CODE_BITS {
        let j = SUBBLOCK_PERMUTATION[n / 16] * 16 + n % 16;
        recovered[j] = combined[n];
    }
    Ok(recovered)
}

/// Decode PBCH polar soft values with successive cancellation. This is a
/// single-path decoder; a CRC-aided list decoder is needed for robust reception.
/// The result includes the 32 scrambled BCH payload bits and 24 CRC bits.
pub fn pbch_polar_decode_sc(
    input: &[f64; PBCH_RATE_MATCHED_BITS],
) -> Result<[u8; PBCH_POLAR_INPUT_BITS], PolarError> {
    let recovered = pbch_rate_recover(input)?;
    let mut reliability = [0usize; PBCH_POLAR_CODE_BITS];
    for (out, value) in reliability
        .iter_mut()
        .zip(RELIABILITY_1024.iter().copied().filter(|&q| q < 512))
    {
        *out = value as usize;
    }
    let mut information = [false; PBCH_POLAR_CODE_BITS];
    for &index in &reliability[PBCH_POLAR_CODE_BITS - PBCH_POLAR_INPUT_BITS..] {
        information[index] = true;
    }
    let mut decisions = [0u8; PBCH_POLAR_CODE_BITS];
    sc_decode_node(&recovered, &information, &mut decisions);
    let mut interleaved = [0u8; PBCH_POLAR_INPUT_BITS];
    let mut cursor = 0;
    for (index, &is_information) in information.iter().enumerate() {
        if is_information {
            interleaved[cursor] = decisions[index];
            cursor += 1;
        }
    }
    let mut output = [0u8; PBCH_POLAR_INPUT_BITS];
    let mut cursor = 0;
    for &value in &INPUT_INTERLEAVER_MAX {
        if value >= 164 - PBCH_POLAR_INPUT_BITS {
            output[value - (164 - PBCH_POLAR_INPUT_BITS)] = interleaved[cursor];
            cursor += 1;
        }
    }
    Ok(output)
}

// Recursively decode a polar node. Return its partial sums to its parent while
// storing the original u decisions in their natural order.
fn sc_decode_node(llr: &[f64], information: &[bool], decisions: &mut [u8]) -> Vec<u8> {
    if llr.len() == 1 {
        let bit = u8::from(information[0] && llr[0] < 0.0);
        decisions[0] = bit;
        return vec![bit];
    }
    let half = llr.len() / 2;
    let mut left_llr = vec![0.0; half];
    for i in 0..half {
        let a = llr[i];
        let b = llr[i + half];
        left_llr[i] = a.signum() * b.signum() * a.abs().min(b.abs());
    }
    let (left_decisions, right_decisions) = decisions.split_at_mut(half);
    let left = sc_decode_node(&left_llr, &information[..half], left_decisions);
    let mut right_llr = vec![0.0; half];
    for i in 0..half {
        right_llr[i] = llr[i + half] + if left[i] == 0 { llr[i] } else { -llr[i] };
    }
    let right = sc_decode_node(&right_llr, &information[half..], right_decisions);
    let mut partial = vec![0; llr.len()];
    for i in 0..half {
        partial[i] = left[i] ^ right[i];
        partial[i + half] = right[i];
    }
    partial
}

/// Encode the 32-bit interleaved BCH payload plus its 24-bit CRC into the
/// 864 PBCH coded bits. The input is the 56-bit CRC-attached sequence.
pub fn pbch_polar_encode(
    input: [u8; PBCH_POLAR_INPUT_BITS],
) -> Result<[u8; PBCH_RATE_MATCHED_BITS], PolarError> {
    for (index, &value) in input.iter().enumerate() {
        if value > 1 {
            return Err(PolarError::NonBinaryInput { index, value });
        }
    }

    // TS 38.212 §5.3.1.1, I_IL=1 and K_IL^max=164.
    let threshold = 164 - PBCH_POLAR_INPUT_BITS;
    let mut interleaver = [0usize; PBCH_POLAR_INPUT_BITS];
    let mut count = 0;
    for &value in &INPUT_INTERLEAVER_MAX {
        if value >= threshold {
            interleaver[count] = value - threshold;
            count += 1;
        }
    }
    debug_assert_eq!(count, PBCH_POLAR_INPUT_BITS);
    let interleaved: [u8; PBCH_POLAR_INPUT_BITS] = core::array::from_fn(|i| input[interleaver[i]]);

    // For BCH, nMax=9. E>N, so n=9 and N=512. Q_I is the 56 most
    // reliable entries of Q_0^512; information indices are assigned in
    // ascending bit-index order as specified by §5.4.1.1.
    let mut reliability = RELIABILITY_1024.iter().copied().filter(|&q| q < 512);
    let mut sequence = [0usize; 512];
    for item in &mut sequence {
        *item = reliability
            .next()
            .expect("512 filtered reliability indices") as usize;
    }
    debug_assert!(reliability.next().is_none());
    let mut info = [false; 512];
    for &index in sequence.iter().skip(512 - PBCH_POLAR_INPUT_BITS) {
        info[index] = true;
    }

    let mut u = [0u8; 512];
    let mut k = 0;
    for index in 0..512 {
        if info[index] {
            u[index] = interleaved[k];
            k += 1;
        }
    }
    debug_assert_eq!(k, PBCH_POLAR_INPUT_BITS);

    // In-place butterfly is multiplication by G_2^⊗9 over GF(2).
    let mut d = u;
    let mut stride = 1;
    while stride < 512 {
        for base in (0..512).step_by(stride * 2) {
            for offset in 0..stride {
                d[base + offset] ^= d[base + stride + offset];
            }
        }
        stride *= 2;
    }

    // §5.4.1.1 sub-block interleaving, followed by repetition because E=864>N.
    let mut y = [0u8; 512];
    for n in 0..512 {
        let j = SUBBLOCK_PERMUTATION[n / 16] * 16 + n % 16;
        // TS 38.212 §5.4.1.1 defines y(n) = d(J(n)); write the
        // permuted source bit at each output position (do not invert Π).
        y[n] = d[j];
    }
    Ok(core::array::from_fn(|i| y[i % 512]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_path_decoder_recovers_noiseless_pbch_inputs() {
        for seed in 0..16 {
            let input = core::array::from_fn(|i| u8::from(((i * 37 + seed * 13) % 17) < 8));
            let encoded = pbch_polar_encode(input).unwrap();
            let soft = encoded.map(|bit| if bit == 0 { 1.0 } else { -1.0 });
            assert_eq!(pbch_polar_decode_sc(&soft).unwrap(), input);
        }
    }

    #[test]
    fn rate_recovery_combines_repetitions_and_places_subblocks() {
        let input: [f64; PBCH_RATE_MATCHED_BITS] = core::array::from_fn(|i| (i + 1) as f64);
        let recovered = pbch_rate_recover(&input).unwrap();
        // P(9)=16: output positions 144..159 map to codeword 256..271.
        assert_eq!(recovered[256], input[144] + input[656]);
        // P(24)=24: index 384 has no repeated observation.
        assert_eq!(recovered[384], input[384]);
        let mut invalid = input;
        invalid[4] = f64::NAN;
        assert_eq!(
            pbch_rate_recover(&invalid),
            Err(PolarError::NonFiniteSoftInput { index: 4 })
        );
    }

    #[test]
    fn standard_tables_are_permutations() {
        let mut seen = [false; 1024];
        for &value in &RELIABILITY_1024 {
            assert!(!seen[value as usize]);
            seen[value as usize] = true;
        }
        assert!(seen.into_iter().all(|value| value));
        let mut seen = [false; 164];
        for &value in &INPUT_INTERLEAVER_MAX {
            assert!(!seen[value]);
            seen[value] = true;
        }
        assert!(seen.into_iter().all(|value| value));
    }

    #[test]
    fn pbch_output_has_standard_length_and_repeats_after_512() {
        let mut input = [0; PBCH_POLAR_INPUT_BITS];
        input[0] = 1;
        let output = pbch_polar_encode(input).unwrap();
        assert_eq!(output.len(), 864);
        assert_eq!(&output[0..352], &output[512..864]);
    }

    #[test]
    fn rejects_nonbinary_input() {
        let mut input = [0; PBCH_POLAR_INPUT_BITS];
        input[17] = 2;
        assert_eq!(
            pbch_polar_encode(input),
            Err(PolarError::NonBinaryInput {
                index: 17,
                value: 2
            })
        );
    }

    #[test]
    fn dci_sc_decoder_recovers_noiseless_blocks_for_type0_aggregation_levels() {
        let payload = (0..37)
            .map(|i| u8::from((i * 7 % 13) < 6))
            .collect::<Vec<_>>();
        let input = crate::phy::crc::crc24c_attach(&payload).unwrap();
        for e in [432, 864, 1728] {
            let encoded = pdcch_polar_encode(&input, e).unwrap();
            let soft = encoded
                .iter()
                .map(|&bit| if bit == 0 { 30.0 } else { -30.0 })
                .collect::<Vec<_>>();
            assert_eq!(
                pdcch_polar_decode_sc(&soft, input.len()).unwrap(),
                input,
                "E={e}"
            );
        }
    }
}

/// Spec tables for cross-checking against the independently extracted copy.
#[cfg(test)]
pub(super) fn tables_for_tests() -> (Vec<usize>, Vec<usize>, Vec<usize>) {
    (
        INPUT_INTERLEAVER_MAX.to_vec(),
        RELIABILITY_1024.iter().map(|&v| usize::from(v)).collect(),
        SUBBLOCK_PERMUTATION.to_vec(),
    )
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
