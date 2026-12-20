//! DL-SCH limited-buffer-rate-matching profile from TS 38.212 §5.4.2.1 and
//! the transport-block-size procedure in TS 38.214 §5.1.3.2.

/// Inputs that determine the unicast DL-SCH TBS_LBRM for one serving cell.
/// These values describe the configured cell/UE profile, not an individual
/// PDSCH allocation. `max_prbs_across_bwps` is the maximum configured PRB
/// count across the carrier's DL and UL BWPs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DlSchLbrmProfile {
    pub max_prbs_across_bwps: u16,
    /// TS 38.212 LBRM layer value min(X, 4), from configured maxMIMO-Layers
    /// or the UE's supported maximum.
    pub max_layers: u8,
    /// Maximum DL-SCH modulation order inferred from the configured MCS table
    /// and applicable UE capability (6, 8, or 10).
    pub max_modulation_order: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum DlSchLbrmError {
    InvalidPrbCount,
    InvalidLayerCount(u8),
    InvalidModulationOrder(u8),
    ArithmeticOverflow,
}

/// Derive the unicast DL-SCH TBS_LBRM in bits.
///
/// This uses n_PRB,LBRM from TS 38.212 Table 5.4.2.1-1, N_RE=156*n_PRB,
/// R=948/1024, and the supplied maximum Qm and layer count. With the minimum
/// table value n_PRB,LBRM=32 and the DL-SCH minimum Qm=6, N_info is always
/// greater than 8424, so the large-TBS branch of TS 38.214 §5.1.3.2 applies.
/// Non-unicast/multicast LBRM profiles are not represented by this type.
pub fn derive_dl_sch_tbs_lbrm(profile: DlSchLbrmProfile) -> Result<usize, DlSchLbrmError> {
    let configured_prbs = usize::from(profile.max_prbs_across_bwps);
    if configured_prbs == 0 {
        return Err(DlSchLbrmError::InvalidPrbCount);
    }
    if !(1..=4).contains(&profile.max_layers) {
        return Err(DlSchLbrmError::InvalidLayerCount(profile.max_layers));
    }
    if !matches!(profile.max_modulation_order, 6 | 8 | 10) {
        return Err(DlSchLbrmError::InvalidModulationOrder(
            profile.max_modulation_order,
        ));
    }

    let n_prb_lbrm = match configured_prbs {
        0..=32 => 32usize,
        33..=66 => 66,
        67..=107 => 107,
        108..=135 => 135,
        136..=162 => 162,
        163..=217 => 217,
        _ => 273,
    };

    // Keep N_info as the exact rational N_RE * 948/1024 * Qm * layers.
    let numerator = 156usize
        .checked_mul(n_prb_lbrm)
        .and_then(|v| v.checked_mul(948))
        .and_then(|v| v.checked_mul(usize::from(profile.max_modulation_order)))
        .and_then(|v| v.checked_mul(usize::from(profile.max_layers)))
        .ok_or(DlSchLbrmError::ArithmeticOverflow)?;
    let denominator = 1024usize;
    let n_info_minus_24_num = numerator
        .checked_sub(24 * denominator)
        .ok_or(DlSchLbrmError::ArithmeticOverflow)?;

    // n=floor(log2(N_info-24))-5, calculated against the exact rational.
    let mut log2_floor = 0u32;
    while (1usize << (log2_floor + 1))
        .checked_mul(denominator)
        .is_some_and(|threshold| threshold <= n_info_minus_24_num)
    {
        log2_floor += 1;
    }
    let shift = log2_floor.saturating_sub(5);
    let quantization = 1usize
        .checked_shl(shift)
        .ok_or(DlSchLbrmError::ArithmeticOverflow)?;

    // N_info' = max(3840, 2^n * round((N_info-24)/2^n)). The rational
    // rounding is nearest integer, with exact halves rounded upward.
    let rounded_units = n_info_minus_24_num
        .checked_add(denominator * quantization / 2)
        .ok_or(DlSchLbrmError::ArithmeticOverflow)?
        / (denominator * quantization);
    let n_info_prime = 3840usize.max(
        rounded_units
            .checked_mul(quantization)
            .ok_or(DlSchLbrmError::ArithmeticOverflow)?,
    );

    // The profile bounds above guarantee N_info' > 8424. Apply the large
    // transport-block branch: C=ceil((N_info'+24)/8424), then byte-align each
    // code block and remove the 24-bit transport-block CRC.
    let tbs_plus_crc = n_info_prime
        .checked_add(24)
        .ok_or(DlSchLbrmError::ArithmeticOverflow)?;
    let c = tbs_plus_crc
        .checked_add(8423)
        .ok_or(DlSchLbrmError::ArithmeticOverflow)?
        / 8424;
    let per_code_block_bytes = tbs_plus_crc
        .checked_add(8 * c - 1)
        .ok_or(DlSchLbrmError::ArithmeticOverflow)?
        / (8 * c);
    8usize
        .checked_mul(c)
        .and_then(|v| v.checked_mul(per_code_block_bytes))
        .and_then(|v| v.checked_sub(24))
        .ok_or(DlSchLbrmError::ArithmeticOverflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(prbs: u16, layers: u8, qm: u8) -> DlSchLbrmProfile {
        DlSchLbrmProfile {
            max_prbs_across_bwps: prbs,
            max_layers: layers,
            max_modulation_order: qm,
        }
    }

    #[test]
    fn prb_thresholds_select_the_standard_lbrm_bucket() {
        let cases = [
            (1, 32),
            (32, 32),
            (33, 66),
            (66, 66),
            (67, 107),
            (108, 135),
            (136, 162),
            (163, 217),
            (218, 273),
            (275, 273),
        ];
        for (input, bucket) in cases {
            let actual = derive_dl_sch_tbs_lbrm(profile(input, 1, 6)).unwrap();
            let expected = derive_dl_sch_tbs_lbrm(profile(bucket, 1, 6)).unwrap();
            assert_eq!(actual, expected, "configured PRBs {input} map to {bucket}");
        }
    }

    #[test]
    fn tbs_lbrm_changes_with_rank_and_modulation_profile() {
        let one_layer = derive_dl_sch_tbs_lbrm(profile(100, 1, 6)).unwrap();
        let two_layers = derive_dl_sch_tbs_lbrm(profile(100, 2, 6)).unwrap();
        let qam256 = derive_dl_sch_tbs_lbrm(profile(100, 1, 8)).unwrap();
        let qam1024 = derive_dl_sch_tbs_lbrm(profile(100, 1, 10)).unwrap();
        assert!(two_layers > one_layer);
        assert!(qam256 > one_layer);
        assert!(qam1024 > qam256);
        assert_eq!(one_layer % 8, 0);
        assert_eq!(two_layers % 8, 0);
        assert_eq!(derive_dl_sch_tbs_lbrm(profile(32, 1, 6)), Ok(27_656));
        assert_eq!(derive_dl_sch_tbs_lbrm(profile(273, 4, 10)), Ok(1_573_768));
    }

    #[test]
    fn invalid_profile_values_are_rejected() {
        assert_eq!(
            derive_dl_sch_tbs_lbrm(profile(0, 1, 6)),
            Err(DlSchLbrmError::InvalidPrbCount)
        );
        assert_eq!(
            derive_dl_sch_tbs_lbrm(profile(10, 0, 6)),
            Err(DlSchLbrmError::InvalidLayerCount(0))
        );
        assert_eq!(
            derive_dl_sch_tbs_lbrm(profile(10, 5, 6)),
            Err(DlSchLbrmError::InvalidLayerCount(5))
        );
        assert_eq!(
            derive_dl_sch_tbs_lbrm(profile(10, 1, 4)),
            Err(DlSchLbrmError::InvalidModulationOrder(4))
        );
    }
}
