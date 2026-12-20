//! MCS index tables and the transport block size procedure (PDSCH and PUSCH).
//!
//! * TS 38.214 V19.5.0 Tables 5.1.3.1-1 (64QAM), 5.1.3.1-2 (256QAM),
//!   5.1.3.1-3 (64QAM low spectral efficiency), 5.1.3.1-4 (1024QAM) and, for
//!   DFT-s-OFDM PUSCH, Tables 6.1.4.1-1 and 6.1.4.1-2 (64QAM / low-SE with transform precoding, q = 1
//!   or 2 from `pi2BPSK`). CP-OFDM PUSCH uses the PDSCH tables (6.1.4.1).
//! * TBS determination: TS 38.214 5.1.3.2 (also used by 6.1.4.2): step 1
//!   `N_RE`, step 2 `N_info`, step 3 table lookup (`N_info <= 3824`) or
//!   closed-form with code-block rounding (`N_info > 3824`).
//!
//! Target code rates are stored as `R x 1024 x 2` (`rate_x2048`) because
//! 256QAM/1024QAM entries have half-integer rates (e.g. 682.5/1024). All
//! arithmetic is exact integer arithmetic; `N_info` is carried as a rational.
//!
//! Provenance: every table cell and the Table 5.1.3.2-1 TBS values are
//! checked against the text of TS 38.214 V19.5.0 by
//! `tools/ref/verify_phy_tables.py` (which extracts them from the
//! `pdftotext` output and fails on any difference), and the whole procedure
//! against the independent implementation in `tools/ref/nr_phy_ref.py`.

/// One MCS table row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McsEntry {
    /// Modulation order Qm (1 = pi/2-BPSK, 2, 4, 6, 8, 10).
    pub qm: u8,
    /// Target code rate R x 1024 x 2.
    pub rate_x2048: u16,
}

impl McsEntry {
    /// R x 1024 rounded down (diagnostic; use `rate_x2048` for exact maths).
    pub const fn rate_x1024_floor(self) -> u16 {
        self.rate_x2048 / 2
    }
}

/// Result of an MCS-index lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McsLookup {
    /// Valid entry (new transmission).
    Valid(McsEntry),
    /// Reserved index: only the modulation order is defined and the entry may
    /// be used for a retransmission with the TBS of the initial transmission.
    Reserved { qm: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McsTable {
    /// TS 38.214 Table 5.1.3.1-1 (also PUSCH CP-OFDM without 256QAM).
    Qam64,
    /// Table 5.1.3.1-2.
    Qam256,
    /// Table 5.1.3.1-3 (low spectral efficiency).
    Qam64LowSe,
    /// Table 5.1.3.1-4 (1024QAM, Rel-17).
    Qam1024,
    /// Table 6.1.4.1-1 (PUSCH, transform precoding, 64QAM). `pi2_bpsk=true`
    /// gives q = 1 (Qm = 1, pi/2-BPSK) for MCS 0 and 1, else q = 2 (QPSK).
    TransformPrecodingQam64 { pi2_bpsk: bool },
    /// Table 6.1.4.1-2 (PUSCH, transform precoding, low spectral efficiency);
    /// `pi2_bpsk` selects q as above.
    TransformPrecodingLowSe { pi2_bpsk: bool },
}

const fn e(qm: u8, rate_x1024: u16) -> McsEntry {
    McsEntry {
        qm,
        rate_x2048: rate_x1024 * 2,
    }
}
/// Entry with a half-integer rate given as R x 2048.
const fn eh(qm: u8, rate_x2048: u16) -> McsEntry {
    McsEntry { qm, rate_x2048 }
}

// Table 5.1.3.1-1, indices 0..=28 valid, 29..=31 reserved (Qm 2, 4, 6).
const T1: [McsEntry; 29] = [
    e(2, 120),
    e(2, 157),
    e(2, 193),
    e(2, 251),
    e(2, 308),
    e(2, 379),
    e(2, 449),
    e(2, 526),
    e(2, 602),
    e(2, 679),
    e(4, 340),
    e(4, 378),
    e(4, 434),
    e(4, 490),
    e(4, 553),
    e(4, 616),
    e(4, 658),
    e(6, 438),
    e(6, 466),
    e(6, 517),
    e(6, 567),
    e(6, 616),
    e(6, 666),
    e(6, 719),
    e(6, 772),
    e(6, 822),
    e(6, 873),
    e(6, 910),
    e(6, 948),
];
const T1_RESERVED: [u8; 3] = [2, 4, 6];

// Table 5.1.3.1-2, indices 0..=27 valid, 28..=31 reserved (Qm 2, 4, 6, 8).
const T2: [McsEntry; 28] = [
    e(2, 120),
    e(2, 193),
    e(2, 308),
    e(2, 449),
    e(2, 602),
    e(4, 378),
    e(4, 434),
    e(4, 490),
    e(4, 553),
    e(4, 616),
    e(4, 658),
    e(6, 466),
    e(6, 517),
    e(6, 567),
    e(6, 616),
    e(6, 666),
    e(6, 719),
    e(6, 772),
    e(6, 822),
    e(6, 873),
    eh(8, 1365), // 682.5
    e(8, 711),
    e(8, 754),
    e(8, 797),
    e(8, 841),
    e(8, 885),
    eh(8, 1833), // 916.5
    e(8, 948),
];
const T2_RESERVED: [u8; 4] = [2, 4, 6, 8];

// Table 5.1.3.1-3, indices 0..=28 valid, 29..=31 reserved (Qm 2, 4, 6).
const T3: [McsEntry; 29] = [
    e(2, 30),
    e(2, 40),
    e(2, 50),
    e(2, 64),
    e(2, 78),
    e(2, 99),
    e(2, 120),
    e(2, 157),
    e(2, 193),
    e(2, 251),
    e(2, 308),
    e(2, 379),
    e(2, 449),
    e(2, 526),
    e(2, 602),
    e(4, 340),
    e(4, 378),
    e(4, 434),
    e(4, 490),
    e(4, 553),
    e(4, 616),
    e(6, 438),
    e(6, 466),
    e(6, 517),
    e(6, 567),
    e(6, 616),
    e(6, 666),
    e(6, 719),
    e(6, 772),
];
const T3_RESERVED: [u8; 3] = [2, 4, 6];

// Table 5.1.3.1-4, indices 0..=26 valid, 27..=31 reserved (Qm 2, 4, 6, 8, 10).
const T4: [McsEntry; 27] = [
    e(2, 120),
    e(2, 193),
    e(2, 449),
    e(4, 378),
    e(4, 490),
    e(4, 616),
    e(6, 466),
    e(6, 517),
    e(6, 567),
    e(6, 616),
    e(6, 666),
    e(6, 719),
    e(6, 772),
    e(6, 822),
    e(6, 873),
    eh(8, 1365), // 682.5
    e(8, 711),
    e(8, 754),
    e(8, 797),
    e(8, 841),
    e(8, 885),
    eh(8, 1833), // 916.5
    e(8, 948),
    eh(10, 1611), // 805.5
    e(10, 853),
    eh(10, 1801), // 900.5
    e(10, 948),
];
const T4_RESERVED: [u8; 5] = [2, 4, 6, 8, 10];

// Table 6.1.4.1-1 indices 2..=27 (index 0/1 depend on q); 28..=31 reserved.
const TP1_TAIL: [McsEntry; 26] = [
    e(2, 193),
    e(2, 251),
    e(2, 308),
    e(2, 379),
    e(2, 449),
    e(2, 526),
    e(2, 602),
    e(2, 679),
    e(4, 340),
    e(4, 378),
    e(4, 434),
    e(4, 490),
    e(4, 553),
    e(4, 616),
    e(4, 658),
    e(6, 466),
    e(6, 517),
    e(6, 567),
    e(6, 616),
    e(6, 666),
    e(6, 719),
    e(6, 772),
    e(6, 822),
    e(6, 873),
    e(6, 910),
    e(6, 948),
];

// Table 6.1.4.1-2 indices 6..=27 (indices 0..=5 depend on q); 28..=31 reserved.
const TP2_TAIL: [McsEntry; 22] = [
    e(2, 120),
    e(2, 157),
    e(2, 193),
    e(2, 251),
    e(2, 308),
    e(2, 379),
    e(2, 449),
    e(2, 526),
    e(2, 602),
    e(2, 679),
    e(4, 378),
    e(4, 434),
    e(4, 490),
    e(4, 553),
    e(4, 616),
    e(4, 658),
    e(4, 699),
    e(4, 772),
    e(6, 567),
    e(6, 616),
    e(6, 666),
    e(6, 772),
];
const TP2_HEAD_X1024_Q: [u16; 6] = [60, 80, 100, 128, 156, 198];

impl McsTable {
    /// Number of non-reserved indices.
    pub fn valid_count(self) -> usize {
        match self {
            McsTable::Qam64 | McsTable::Qam64LowSe => 29,
            McsTable::Qam256 => 28,
            McsTable::Qam1024 => 27,
            McsTable::TransformPrecodingQam64 { .. } | McsTable::TransformPrecodingLowSe { .. } => {
                28
            }
        }
    }

    /// Look up an MCS index (0..=31). `None` if the index is out of range.
    pub fn lookup(self, index: u8) -> Option<McsLookup> {
        let i = usize::from(index);
        if i > 31 {
            return None;
        }
        if let McsTable::TransformPrecodingLowSe { pi2_bpsk } = self {
            let q: u8 = if pi2_bpsk { 1 } else { 2 };
            return Some(match i {
                0..=5 => McsLookup::Valid(McsEntry {
                    qm: q,
                    rate_x2048: 2 * TP2_HEAD_X1024_Q[i] / u16::from(q),
                }),
                6..=27 => McsLookup::Valid(TP2_TAIL[i - 6]),
                28 => McsLookup::Reserved { qm: q },
                29 => McsLookup::Reserved { qm: 2 },
                30 => McsLookup::Reserved { qm: 4 },
                _ => McsLookup::Reserved { qm: 6 },
            });
        }
        let (valid, reserved): (&[McsEntry], &[u8]) = match self {
            McsTable::Qam64 => (&T1, &T1_RESERVED),
            McsTable::Qam256 => (&T2, &T2_RESERVED),
            McsTable::Qam64LowSe => (&T3, &T3_RESERVED),
            McsTable::Qam1024 => (&T4, &T4_RESERVED),
            McsTable::TransformPrecodingLowSe { .. } => unreachable!(),
            McsTable::TransformPrecodingQam64 { pi2_bpsk } => {
                let q: u8 = if pi2_bpsk { 1 } else { 2 };
                return Some(match i {
                    0 => McsLookup::Valid(McsEntry {
                        qm: q,
                        rate_x2048: 2 * 240 / u16::from(q),
                    }),
                    1 => McsLookup::Valid(McsEntry {
                        qm: q,
                        rate_x2048: 2 * 314 / u16::from(q),
                    }),
                    2..=27 => McsLookup::Valid(TP1_TAIL[i - 2]),
                    28 => McsLookup::Reserved { qm: q },
                    29 => McsLookup::Reserved { qm: 2 },
                    30 => McsLookup::Reserved { qm: 4 },
                    _ => McsLookup::Reserved { qm: 6 },
                });
            }
        };
        if i < valid.len() {
            Some(McsLookup::Valid(valid[i]))
        } else {
            let r = reserved[i - valid.len()];
            Some(McsLookup::Reserved { qm: r })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TbsError {
    /// Zero REs, layers, or rate.
    InvalidInput,
    ArithmeticOverflow,
}

/// TS 38.214 Table 5.1.3.2-1: TBS for `N_info <= 3824`.
pub const TBS_TABLE_5_1_3_2_1: [u32; 93] = [
    24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144, 152, 160, 168, 176, 184,
    192, 208, 224, 240, 256, 272, 288, 304, 320, 336, 352, 368, 384, 408, 432, 456, 480, 504, 528,
    552, 576, 608, 640, 672, 704, 736, 768, 808, 848, 888, 928, 984, 1032, 1064, 1128, 1160, 1192,
    1224, 1256, 1288, 1320, 1352, 1416, 1480, 1544, 1608, 1672, 1736, 1800, 1864, 1928, 2024, 2088,
    2152, 2216, 2280, 2408, 2472, 2536, 2600, 2664, 2728, 2792, 2856, 2976, 3104, 3240, 3368, 3496,
    3624, 3752, 3824,
];

/// Step 1 of 5.1.3.2: `N_RE = min(156, N'_RE) * n_PRB` with
/// `N'_RE = 12*N_symb - N_DMRS - N_oh`.
pub fn n_re(
    n_prb: usize,
    n_symb: usize,
    n_dmrs_per_prb: usize,
    n_oh_per_prb: usize,
) -> Result<usize, TbsError> {
    let gross = n_symb.checked_mul(12).ok_or(TbsError::ArithmeticOverflow)?;
    let net = gross
        .checked_sub(n_dmrs_per_prb + n_oh_per_prb)
        .filter(|v| *v > 0)
        .ok_or(TbsError::InvalidInput)?;
    net.min(156)
        .checked_mul(n_prb)
        .ok_or(TbsError::ArithmeticOverflow)
}

fn floor_log2_rational(num: u128, den: u128) -> u32 {
    // largest e with 2^e * den <= num (num >= den assumed, else 0)
    let mut e = 0u32;
    while (1u128 << (e + 1)) * den <= num {
        e += 1;
    }
    e
}

/// Steps 2-4 of 5.1.3.2. `scale_x4` is the TB scaling factor S x 4 (4 = 1,
/// 2 = 1/2, 1 = 1/4; 4 for everything but DCI 1_0 with RA-RNTI / P-RNTI).
/// Returns the transport block size in bits.
pub fn tbs_bits(
    n_re_total: usize,
    entry: McsEntry,
    layers: u8,
    scale_x4: u8,
) -> Result<usize, TbsError> {
    if n_re_total == 0 || layers == 0 || scale_x4 == 0 || entry.rate_x2048 == 0 || entry.qm == 0 {
        return Err(TbsError::InvalidInput);
    }
    // N_info = N_RE * R * Qm * v * S  =  num / den
    let num = (n_re_total as u128)
        * u128::from(entry.rate_x2048)
        * u128::from(entry.qm)
        * u128::from(layers)
        * u128::from(scale_x4);
    let den: u128 = 2048 * 4;
    let rate_le_quarter = u32::from(entry.rate_x2048) <= 2048 / 4; // R <= 1/4
    if num <= 3824 * den {
        // N'_info = max(24, 2^n * floor(N_info / 2^n)), n = max(3, floor(log2 N_info) - 6)
        let log2 = if num >= den {
            floor_log2_rational(num, den)
        } else {
            0
        };
        let n = log2.saturating_sub(6).max(3);
        let unit = 1u128 << n;
        let n_info_prime = 24u128.max(num / (den * unit) * unit);
        let found = TBS_TABLE_5_1_3_2_1
            .iter()
            .copied()
            .find(|&t| u128::from(t) >= n_info_prime)
            .ok_or(TbsError::ArithmeticOverflow)?;
        return Ok(found as usize);
    }
    // N_info > 3824: n = floor(log2(N_info - 24)) - 5,
    // N'_info = max(3840, 2^n * round((N_info - 24)/2^n))
    let minus = num - 24 * den;
    let n = floor_log2_rational(minus, den).saturating_sub(5);
    let unit = 1u128 << n;
    let d = den * unit;
    let rounded = (minus + d / 2) / d; // round half up
    let n_info_prime = 3840u128.max(rounded * unit);
    let plus = n_info_prime + 24;
    let tbs = if rate_le_quarter {
        let c = plus.div_ceil(3816);
        8 * c * plus.div_ceil(8 * c) - 24
    } else if n_info_prime > 8424 {
        let c = plus.div_ceil(8424);
        8 * c * plus.div_ceil(8 * c) - 24
    } else {
        8 * plus.div_ceil(8) - 24
    };
    usize::try_from(tbs).map_err(|_| TbsError::ArithmeticOverflow)
}

/// TBS for a scheduled allocation: MCS-table lookup plus the full procedure.
/// Returns `Ok(None)` for a reserved MCS index (no new TBS is defined).
#[allow(clippy::too_many_arguments)]
pub fn tbs_for_allocation(
    table: McsTable,
    mcs: u8,
    n_prb: usize,
    n_symb: usize,
    n_dmrs_per_prb: usize,
    n_oh_per_prb: usize,
    layers: u8,
    scale_x4: u8,
) -> Result<Option<(McsEntry, usize)>, TbsError> {
    match table.lookup(mcs) {
        Some(McsLookup::Valid(entry)) => {
            let n = n_re(n_prb, n_symb, n_dmrs_per_prb, n_oh_per_prb)?;
            Ok(Some((entry, tbs_bits(n, entry, layers, scale_x4)?)))
        }
        Some(McsLookup::Reserved { .. }) => Ok(None),
        None => Err(TbsError::InvalidInput),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLES: [McsTable; 8] = [
        McsTable::Qam64,
        McsTable::Qam256,
        McsTable::Qam64LowSe,
        McsTable::Qam1024,
        McsTable::TransformPrecodingQam64 { pi2_bpsk: false },
        McsTable::TransformPrecodingQam64 { pi2_bpsk: true },
        McsTable::TransformPrecodingLowSe { pi2_bpsk: false },
        McsTable::TransformPrecodingLowSe { pi2_bpsk: true },
    ];

    #[test]
    fn table_sizes_and_reserved_rows() {
        assert_eq!(McsTable::Qam64.valid_count(), 29);
        assert_eq!(McsTable::Qam256.valid_count(), 28);
        assert_eq!(McsTable::Qam1024.valid_count(), 27);
        for t in TABLES {
            for i in 0..=31u8 {
                let l = t.lookup(i).unwrap();
                assert_eq!(
                    matches!(l, McsLookup::Valid(_)),
                    usize::from(i) < t.valid_count(),
                    "{t:?} {i}"
                );
            }
            assert!(t.lookup(32).is_none());
        }
        // reserved Qm sequences
        assert_eq!(
            McsTable::Qam256.lookup(31),
            Some(McsLookup::Reserved { qm: 8 })
        );
        assert_eq!(
            McsTable::Qam1024.lookup(31),
            Some(McsLookup::Reserved { qm: 10 })
        );
        assert_eq!(
            McsTable::Qam64.lookup(29),
            Some(McsLookup::Reserved { qm: 2 })
        );
    }

    #[test]
    fn spectral_efficiency_is_monotonic_within_table() {
        // Qm*R is non-decreasing with the MCS index within one modulation
        // order; at a Qm step the spec ladder dips by <1% (e.g. Table 5.1.3.1-1
        // MCS16 -> MCS17 is 2.5703 -> 2.5664 bit/RE).
        for t in TABLES {
            let mut prev = 0u32;
            let mut prev_qm = 0u8;
            for i in 0..t.valid_count() {
                let McsLookup::Valid(en) = t.lookup(i as u8).unwrap() else {
                    panic!()
                };
                let se = u32::from(en.qm) * u32::from(en.rate_x2048);
                if en.qm == prev_qm {
                    assert!(se >= prev, "{t:?} idx {i}: {se} < {prev}");
                } else {
                    assert!(se * 100 >= prev * 99, "{t:?} idx {i}: {se} << {prev}");
                }
                prev = se;
                prev_qm = en.qm;
            }
        }
    }

    #[test]
    fn rates_are_below_one_and_modulation_matches_table_family() {
        for t in TABLES {
            for i in 0..t.valid_count() {
                let McsLookup::Valid(en) = t.lookup(i as u8).unwrap() else {
                    panic!()
                };
                assert!(en.rate_x2048 <= 2 * 948 && en.rate_x2048 > 0);
                let max_qm = match t {
                    McsTable::Qam256 => 8,
                    McsTable::Qam1024 => 10,
                    _ => 6,
                };
                assert!(en.qm <= max_qm);
            }
        }
        let McsLookup::Valid(a) = McsTable::TransformPrecodingQam64 { pi2_bpsk: true }
            .lookup(0)
            .unwrap()
        else {
            panic!()
        };
        // q=1: R = 240/1/1024 -> pi/2-BPSK with rate 240/1024
        assert_eq!((a.qm, a.rate_x2048), (1, 480));
        let McsLookup::Valid(b) = McsTable::TransformPrecodingQam64 { pi2_bpsk: false }
            .lookup(1)
            .unwrap()
        else {
            panic!()
        };
        assert_eq!((b.qm, b.rate_x2048), (2, 314));
    }

    #[test]
    fn tbs_invariants_hold_for_all_mcs_and_many_allocations() {
        // Properties of the procedure independent of any table: TBS is a
        // multiple of 8, >= 24; for TBS > 3824 (TBS+24) divides into C equal
        // byte-aligned blocks; TBS never exceeds N_info (approximately) by more
        // than the rounding slack; and increases monotonically with PRBs.
        for t in TABLES {
            for i in 0..t.valid_count() {
                let mut prev = 0usize;
                for &prb in &[1usize, 2, 3, 6, 10, 25, 50, 106, 217, 273] {
                    let (en, tbs) = tbs_for_allocation(t, i as u8, prb, 14, 12, 0, 1, 4)
                        .unwrap()
                        .unwrap();
                    assert_eq!(tbs % 8, 0, "{t:?} {i} {prb}");
                    assert!(tbs >= 24);
                    assert!(tbs >= prev, "{t:?} {i} {prb}");
                    prev = tbs;
                    let n = n_re(prb, 14, 12, 0).unwrap();
                    let n_info = n as f64 * f64::from(en.rate_x2048) / 2048.0 * f64::from(en.qm);
                    // within 2% + 64 bits of N_info (rounding quantum is 2^n with n up to log2(N_info)-5)
                    assert!(
                        (tbs as f64 - n_info).abs() <= 0.02 * n_info + 64.0,
                        "{t:?} {i} {prb}: tbs {tbs} n_info {n_info}"
                    );
                }
            }
        }
    }

    #[test]
    fn tbs_scaling_factor_matches_integer_hand_values() {
        // N_info < 3824 branch with S=1/4 (RA-RNTI): 1 PRB, 14 sym, 12 DMRS:
        // N_RE=156, MCS0 Table1: 156*0.1171875*2*0.25=9.14 -> N'info=24 -> 24
        let (_, tbs) = tbs_for_allocation(McsTable::Qam64, 0, 1, 14, 12, 0, 1, 1)
            .unwrap()
            .unwrap();
        assert_eq!(tbs, 24);
        // S=1: N_info = 156*0.1171875*2 = 36.56; n=3 -> 8*floor(36.56/8)=32 -> 32
        let (_, tbs) = tbs_for_allocation(McsTable::Qam64, 0, 1, 14, 12, 0, 1, 4)
            .unwrap()
            .unwrap();
        assert_eq!(tbs, 32);
    }

    #[test]
    fn reserved_index_yields_no_tbs() {
        assert_eq!(
            tbs_for_allocation(McsTable::Qam256, 30, 10, 14, 12, 0, 1, 4).unwrap(),
            None
        );
    }

    #[test]
    fn rejects_degenerate_inputs() {
        assert_eq!(n_re(1, 1, 12, 0), Err(TbsError::InvalidInput));
        assert_eq!(
            tbs_bits(
                0,
                McsEntry {
                    qm: 2,
                    rate_x2048: 240
                },
                1,
                4
            ),
            Err(TbsError::InvalidInput)
        );
    }

    const VECTORS: &str = include_str!("../../../../tools/ref/phy_vectors/tbs.txt");

    fn table_of(name: &str) -> McsTable {
        match name {
            "t1" => McsTable::Qam64,
            "t2" => McsTable::Qam256,
            "t3" => McsTable::Qam64LowSe,
            "t4" => McsTable::Qam1024,
            "tp1q2" => McsTable::TransformPrecodingQam64 { pi2_bpsk: false },
            "tp1q1" => McsTable::TransformPrecodingQam64 { pi2_bpsk: true },
            "tp2q2" => McsTable::TransformPrecodingLowSe { pi2_bpsk: false },
            "tp2q1" => McsTable::TransformPrecodingLowSe { pi2_bpsk: true },
            _ => panic!("{name}"),
        }
    }

    #[test]
    fn mcs_tables_and_tbs_match_independent_python_reference_for_all_indices() {
        let (mut n_tbs, mut n_mcs) = (0, 0);
        for line in VECTORS.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            match f[0] {
                "mcs" => {
                    let t = table_of(f[1]);
                    let idx: u8 = f[2].parse().unwrap();
                    let McsLookup::Valid(e) = t.lookup(idx).unwrap() else {
                        panic!("{line}")
                    };
                    assert_eq!(u32::from(e.qm), f[3].parse::<u32>().unwrap(), "{line}");
                    assert_eq!(
                        u32::from(e.rate_x2048),
                        f[4].parse::<u32>().unwrap(),
                        "{line}"
                    );
                    n_mcs += 1;
                }
                "tbs" => {
                    let t = table_of(f[1]);
                    let v: Vec<usize> = f[2..].iter().map(|x| x.parse().unwrap()).collect();
                    let (mcs, prb, sym, dmrs, oh, layers, scale4, qm, want) =
                        (v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8]);
                    let (e, got) = tbs_for_allocation(
                        t,
                        mcs as u8,
                        prb,
                        sym,
                        dmrs,
                        oh,
                        layers as u8,
                        scale4 as u8,
                    )
                    .unwrap()
                    .unwrap();
                    assert_eq!(usize::from(e.qm), qm, "{line}");
                    assert_eq!(got, want, "{line}");
                    n_tbs += 1;
                }
                _ => panic!("{line}"),
            }
        }
        // every valid index of all eight tables (29+28+29+27+28+28+28+28) and 16 allocations each
        assert_eq!(n_mcs, 29 + 28 + 29 + 27 + 28 + 28 + 28 + 28);
        assert_eq!(n_tbs, n_mcs * 16);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
