//! DCI format 3_0 (TS 38.212 V19.4.0 §7.3.1.4.1): scheduling of NR sidelink
//! PSCCH/PSSCH in one cell (CRC scrambled by SL-RNTI or SL-CS-RNTI).
//!
//! The embedded SCI format 1-A frequency/time resource assignment widths follow
//! §8.3.1.1 of the same specification.

use super::{ceil_log2, DciFormatError, Layout};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlTransmissionStructure {
    /// `sl-TransmissionStructureForPSCCHandPSSCH` absent or `contiguousRB`.
    ContiguousRb,
    /// `interlaceRB` with `N_RBset` RB sets in the resource pool.
    InterlaceRb { n_rb_set: u16 },
}

/// RRC inputs of DCI 3_0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dci30Config {
    /// Total number of TX resource pools (`sl-TxPoolScheduling` plus
    /// `sl-DiscTxPoolScheduling`), `I` in the resource pool index width.
    pub tx_resource_pools: u16,
    /// `N_subChannel^SL` of the resource pool.
    pub n_subchannel: u16,
    pub structure: SlTransmissionStructure,
    /// `sl-MaxNumPerReserve`: 2 or 3.
    pub max_num_per_reserve: u8,
    /// Number of entries in `sl-PSFCH-ToPUCCH` (`N_fb_timing`).
    pub psfch_to_pucch_entries: u16,
    /// UE monitors DCI 3_0 with SL-CS-RNTI (adds the 3-bit configuration index).
    pub sl_cs_rnti_configured: bool,
    /// Total size to zero-extend to (pool-size / 3_1 / 3_2 alignment); `None`
    /// keeps the natural size.
    pub pad_to: Option<usize>,
}

/// `floor(log2(x))`-free helper: bits of `ceil(log2(x))` for 64-bit values.
fn clog2(x: u64) -> u8 {
    if x <= 1 {
        0
    } else {
        (64 - (x - 1).leading_zeros()) as u8
    }
}

/// Frequency-resource assignment bits of SCI 1-A for `n` subchannels (§8.3.1.1):
/// `ceil(log2(n(n+1)/2))` for max 2 reservations, `ceil(log2(n(n+1)(2n+1)/6))`
/// for 3.
pub fn sci_1a_freq_bits(n: u16, max_num_per_reserve: u8) -> u8 {
    let n = u64::from(n);
    if max_num_per_reserve == 3 {
        clog2(n * (n + 1) * (2 * n + 1) / 6)
    } else {
        clog2(n * (n + 1) / 2)
    }
}

/// Layout of DCI 3_0.
pub fn layout_dci_3_0(cfg: &Dci30Config) -> Result<Layout, DciFormatError> {
    let mut l = Layout::default();
    l.push("resource_pool_index", ceil_log2(u32::from(cfg.tx_resource_pools)))
        .push("time_gap", 3)
        .push("harq_process", 4)
        .push("ndi", 1)
        .push("lowest_subchannel_index", ceil_log2(u32::from(cfg.n_subchannel)));
    let freq_bits = match cfg.structure {
        SlTransmissionStructure::ContiguousRb => sci_1a_freq_bits(cfg.n_subchannel, cfg.max_num_per_reserve),
        SlTransmissionStructure::InterlaceRb { n_rb_set } => {
            l.push("lowest_rb_set_index", ceil_log2(u32::from(n_rb_set)));
            // X (RB set) + Y (sub-channel) bits.
            sci_1a_freq_bits(n_rb_set, cfg.max_num_per_reserve)
                + sci_1a_freq_bits(cfg.n_subchannel, cfg.max_num_per_reserve)
        }
    };
    l.push("sci_frequency_resource", freq_bits)
        .push("sci_time_resource", if cfg.max_num_per_reserve == 3 { 9 } else { 5 })
        .push("psfch_to_harq_timing", ceil_log2(u32::from(cfg.psfch_to_pucch_entries)))
        .push("pucch_resource", 3)
        .push("configuration_index", if cfg.sl_cs_rnti_configured { 3 } else { 0 })
        .push("counter_sidelink_assignment_index", 2);
    if let Some(t) = cfg.pad_to {
        l.pad_to(t)?;
    }
    l.pad_min_12();
    Ok(l)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Dci30Config {
        Dci30Config {
            tx_resource_pools: 2,
            n_subchannel: 10,
            structure: SlTransmissionStructure::ContiguousRb,
            max_num_per_reserve: 2,
            psfch_to_pucch_entries: 8,
            sl_cs_rnti_configured: false,
            pad_to: None,
        }
    }

    #[test]
    fn dci_3_0_width_formulas() {
        // N=10: ceil(log2(55)) = 6; N=10, 3 reservations: 10*11*21/6 = 385 -> 9.
        assert_eq!(sci_1a_freq_bits(10, 2), 6);
        assert_eq!(sci_1a_freq_bits(10, 3), 9);
        let l = layout_dci_3_0(&cfg()).unwrap();
        // pool 1 + gap 3 + harq 4 + ndi 1 + lowest subch 4 + freq 6 + time 5 + psfch 3 + pucch 3 + counter 2
        assert_eq!(l.bits(), 1 + 3 + 4 + 1 + 4 + 6 + 5 + 3 + 3 + 2);
        let mut c = cfg();
        c.sl_cs_rnti_configured = true;
        c.max_num_per_reserve = 3;
        assert_eq!(layout_dci_3_0(&c).unwrap().bits(), 1 + 3 + 4 + 1 + 4 + 9 + 9 + 3 + 3 + 3 + 2);
    }

    #[test]
    fn dci_3_0_roundtrips_and_pads() {
        let mut c = cfg();
        c.pad_to = Some(48);
        let l = layout_dci_3_0(&c).unwrap();
        assert_eq!(l.bits(), 48);
        let bits = l
            .pack(&[("resource_pool_index", 1), ("harq_process", 9), ("ndi", 1), ("counter_sidelink_assignment_index", 3)])
            .unwrap();
        let v = l.unpack(&bits).unwrap();
        assert_eq!(v.get("harq_process"), Some(9));
        assert_eq!(v.get("counter_sidelink_assignment_index"), Some(3));
        let mut i = cfg();
        i.structure = SlTransmissionStructure::InterlaceRb { n_rb_set: 5 };
        assert!(layout_dci_3_0(&i).unwrap().fields.iter().any(|f| f.name == "lowest_rb_set_index"));
    }
}
