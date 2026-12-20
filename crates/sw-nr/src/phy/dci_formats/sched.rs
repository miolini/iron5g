//! Scheduling DCI formats 0_0, 0_1, 0_2, 1_0, 1_1, 1_2 (TS 38.212 V19.4.0
//! §§7.3.1.1.1-7.3.1.1.3, 7.3.1.2.1-7.3.1.2.3).
//!
//! Scope: FR1/FR2-1 operation without the Rel-18/19 extension fields that are
//! gated by features this simulator does not model (interlaced PUSCH, EarlyUL
//! sync, SBFD, LTM, multi-cell DCI 0_3/1_3). Those fields appear only as
//! zero-width entries in the width structs below.

use super::{format_widths, riv_bits, DciFormatError, Layout, Values};
use crate::prelude::*;

// ---------------------------------------------------------------------------
// Fallback formats 0_0 and 1_0
// ---------------------------------------------------------------------------

/// Inputs shared by the fallback formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallbackConfig {
    /// `N_RB^{UL,BWP}` (DCI 0_0) / `N_RB^{DL,BWP}` (DCI 1_0): the bandwidth
    /// that applies per §7.3.1.0 (CORESET#0 or initial BWP for CSS).
    pub n_rb: u16,
    /// `ChannelAccess-CPext` bits: 2 in FR1 shared spectrum, else 0.
    pub channel_access_bits: u8,
}

/// DCI format 1_0 variants by CRC scrambling RNTI (§7.3.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dci10Rnti {
    /// C-RNTI, CS-RNTI or MCS-C-RNTI (PDSCH assignment).
    CRnti,
    /// P-RNTI; `trs_bits` is the TRS availability indication width `M` (0-6).
    PRnti { trs_bits: u8 },
    SiRnti,
    /// RA-RNTI / MsgB-RNTI; `sfn_lsb_bits` is 0 or 2.
    RaRnti { sfn_lsb_bits: u8 },
    TcRnti,
}

/// Layout of DCI format 1_0 for `rnti`; `pad_to` extends with trailing zeros
/// (size alignment) and the 12-bit minimum is always applied.
pub fn layout_dci_1_0(
    cfg: FallbackConfig,
    rnti: Dci10Rnti,
    pad_to: Option<usize>,
) -> Result<Layout, DciFormatError> {
    let shared = cfg.channel_access_bits != 0;
    let fdra = riv_bits(cfg.n_rb);
    let mut l = Layout::default();
    match rnti {
        Dci10Rnti::CRnti | Dci10Rnti::TcRnti => {
            l.push("identifier", 1)
                .push("fdra", fdra)
                .push("tdra", 4)
                .push("vrb_to_prb", 1)
                .push("mcs", 5)
                .push("ndi", 1)
                .push("rv", 2)
                .push("harq_process", 4)
                .push("dai", 2)
                .push("tpc_pucch", 2)
                .push("pucch_resource", 3)
                .push("harq_timing", 3)
                .push("channel_access_cpext", cfg.channel_access_bits);
        }
        Dci10Rnti::PRnti { trs_bits } => {
            let m = trs_bits.min(6);
            l.push("short_message_indicator", 2)
                .push("short_messages", 8)
                .push("fdra", fdra)
                .push("tdra", 4)
                .push("vrb_to_prb", 1)
                .push("mcs", 5)
                .push("tb_scaling", 2)
                .push("trs_availability", m)
                .push("reserved", if shared { 8 - m } else { 6 - m });
        }
        Dci10Rnti::SiRnti => {
            l.push("fdra", fdra)
                .push("tdra", 4)
                .push("vrb_to_prb", 1)
                .push("mcs", 5)
                .push("rv", 2)
                .push("si_indicator", 1)
                .push("reserved", if shared { 17 } else { 15 });
        }
        Dci10Rnti::RaRnti { sfn_lsb_bits } => {
            let a = sfn_lsb_bits.min(2);
            l.push("fdra", fdra)
                .push("tdra", 4)
                .push("vrb_to_prb", 1)
                .push("mcs", 5)
                .push("tb_scaling", 2)
                .push("sfn_lsb", a)
                .push("reserved", if shared { 18 - a } else { 16 - a });
        }
    }
    finish(l, pad_to)
}

/// DCI format 1_0 with C-RNTI whose FDRA is all ones: PDCCH order for random
/// access (§7.3.1.2.1). `fdra_bits` is the FDRA width of the carrying format.
pub fn layout_dci_1_0_pdcch_order(
    cfg: FallbackConfig,
    pad_to: Option<usize>,
) -> Result<Layout, DciFormatError> {
    let mut l = Layout::default();
    l.push("identifier", 1)
        .push("fdra", riv_bits(cfg.n_rb))
        .push("ra_preamble_index", 6)
        .push("ul_sul", 1)
        .push("ssb_index", 6)
        .push("prach_mask_index", 4)
        // (10 - ...) reserved bits with no EarlyUL/PRACH-adaptation fields;
        // 12 with shared-spectrum channel access.
        .push("reserved", if cfg.channel_access_bits != 0 { 12 } else { 10 });
    finish(l, pad_to)
}

/// Pack DCI 1_0 with C-RNTI as a PDCCH order: FDRA is forced to all ones.
pub fn pack_pdcch_order(
    cfg: FallbackConfig,
    preamble_index: u8,
    ul_sul: u8,
    ssb_index: u8,
    prach_mask_index: u8,
    pad_to: Option<usize>,
) -> Result<Vec<u8>, DciFormatError> {
    let layout = layout_dci_1_0_pdcch_order(cfg, pad_to)?;
    let all_ones = if riv_bits(cfg.n_rb) >= 32 {
        u32::MAX
    } else {
        (1u32 << riv_bits(cfg.n_rb)) - 1
    };
    layout.pack(&[
        ("identifier", 1),
        ("fdra", all_ones),
        ("ra_preamble_index", u32::from(preamble_index)),
        ("ul_sul", u32::from(ul_sul)),
        ("ssb_index", u32::from(ssb_index)),
        ("prach_mask_index", u32::from(prach_mask_index)),
    ])
}

/// Result of decoding a C-RNTI DCI 1_0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dci10CRnti {
    Pdsch(Values),
    PdcchOrder(Values),
}

/// Unpack a C-RNTI DCI 1_0, detecting the PDCCH-order form by an all-ones FDRA.
pub fn unpack_dci_1_0_c_rnti(
    cfg: FallbackConfig,
    bits: &[u8],
    pad_to: Option<usize>,
) -> Result<Dci10CRnti, DciFormatError> {
    let normal = layout_dci_1_0(cfg, Dci10Rnti::CRnti, pad_to)?;
    let values = normal.unpack(bits)?;
    let w = riv_bits(cfg.n_rb);
    let ones = if w >= 32 { u32::MAX } else { (1u32 << w) - 1 };
    if values.get("fdra") == Some(ones) {
        let order = layout_dci_1_0_pdcch_order(cfg, pad_to)?.unpack(bits)?;
        Ok(Dci10CRnti::PdcchOrder(order))
    } else {
        Ok(Dci10CRnti::Pdsch(values))
    }
}

/// Layout of DCI format 0_0 (C-RNTI, CS-RNTI, MCS-C-RNTI or TC-RNTI; the field
/// set is identical, NDI/HARQ are reserved for TC-RNTI). `sul` appends the
/// UL/SUL indicator as the last bit after padding (§7.3.1.1.1); `fdra_truncate`
/// removes MSBs of the FDRA (size alignment step 0/4A); `pad_to` is the final
/// size including the UL/SUL bit.
pub fn layout_dci_0_0(
    cfg: FallbackConfig,
    sul: bool,
    fdra_truncate: u8,
    pad_to: Option<usize>,
) -> Result<Layout, DciFormatError> {
    let fdra = riv_bits(cfg.n_rb).saturating_sub(fdra_truncate);
    let mut l = Layout::default();
    l.push("identifier", 1)
        .push("fdra", fdra)
        .push("tdra", 4)
        .push("freq_hopping", 1)
        .push("mcs", 5)
        .push("ndi", 1)
        .push("rv", 2)
        .push("harq_process", 4)
        .push("tpc_pusch", 2)
        .push("channel_access_cpext", cfg.channel_access_bits);
    if let Some(target) = pad_to {
        l.pad_to(target - usize::from(sul))?;
    } else {
        l.pad_min_12();
    }
    l.push("ul_sul", u8::from(sul));
    Ok(l)
}

fn finish(mut l: Layout, pad_to: Option<usize>) -> Result<Layout, DciFormatError> {
    if let Some(target) = pad_to {
        l.pad_to(target)?;
    }
    l.pad_min_12();
    Ok(l)
}

/// Unpadded size of DCI 1_0 (any RNTI variant has the same size).
pub fn dci_1_0_size(cfg: FallbackConfig) -> usize {
    layout_dci_1_0(cfg, Dci10Rnti::CRnti, None)
        .map(|l| l.bits())
        .unwrap_or(0)
}

/// Unpadded size of DCI 0_0 including the UL/SUL bit if `sul` (before alignment
/// the UL/SUL bit is only present when 1_0 is larger; see `align`).
pub fn dci_0_0_size(cfg: FallbackConfig, fdra_truncate: u8) -> usize {
    layout_dci_0_0(cfg, false, fdra_truncate, None)
        .map(|l| l.bits())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// DCI 0_1 (§7.3.1.1.2)
// ---------------------------------------------------------------------------

format_widths! {
    /// RRC-derived field widths of DCI format 0_1 (C-RNTI, CS-RNTI, SP-CSI-RNTI,
    /// MCS-C-RNTI). Fields appear in clause order. Table-derived widths
    /// (`srs_resource_indicator`, `second_srs_resource_indicator`,
    /// `precoding_layers`, `antenna_ports`, `ptrs_dmrs`, `second_ptrs_dmrs`) are
    /// supplied by the caller.
    Dci01Widths {
        identifier = 1,
        carrier_indicator = 0,
        dfi_flag = 0,
        ul_sul = 0,
        bwp_indicator = 0,
        fdra = 0,
        tdra = 0,
        freq_hopping = 0,
        mcs1 = 5,
        ndi1 = 1,
        rv1 = 2,
        mcs2 = 0,
        ndi2 = 0,
        rv2 = 0,
        transform_precoder = 0,
        harq_process = 4,
        dai1 = 0,
        dai2 = 0,
        dai3 = 0,
        tpc_pusch = 2,
        second_tpc_pusch = 0,
        srs_resource_set_indicator = 0,
        srs_resource_indicator = 0,
        second_srs_resource_indicator = 0,
        precoding_layers = 0,
        antenna_ports = 0,
        srs_request = 2,
        srs_offset_indicator = 0,
        csi_request = 0,
        cbgti = 0,
        ptrs_dmrs = 0,
        second_ptrs_dmrs = 0,
        beta_offset_indicator = 0,
        dmrs_sequence_init = 0,
        ul_sch_indicator = 1,
        channel_access_cpext_capc = 0,
        olpc_parameter_set = 0,
        priority_indicator = 0,
        invalid_symbol_pattern = 0,
        min_sched_offset = 0,
        scell_dormancy = 0,
        sidelink_assignment_index = 0,
        pdcch_monitoring_adaptation = 0,
        mg_cancellation = 0,
    }
}

format_widths! {
    /// Field widths for the CG-DFI form of DCI 0_1 (CS-RNTI, DFI flag = 1):
    /// `identifier`, `carrier_indicator`, `dfi_flag`, `harq_ack_bitmap`
    /// (16 or 32), `tpc_pusch`, remaining bits zero up to the format size.
    Dci01DfiWidths {
        identifier = 1,
        carrier_indicator = 0,
        dfi_flag = 1,
        harq_ack_bitmap = 16,
        tpc_pusch = 2,
    }
}

impl Dci01DfiWidths {
    /// Layout padded with zeros to the (aligned) size of the carrying DCI 0_1.
    pub fn layout_padded(&self, size: usize) -> Result<Layout, DciFormatError> {
        let mut l = self.layout();
        l.pad_to(size)?;
        Ok(l)
    }
}

// ---------------------------------------------------------------------------
// DCI 1_1 (§7.3.1.2.2)
// ---------------------------------------------------------------------------

format_widths! {
    /// RRC-derived field widths of DCI format 1_1 (C-RNTI, CS-RNTI, MCS-C-RNTI),
    /// clause order. Transport block 2 fields are present only when
    /// `maxNrofCodeWordsScheduledByDCI = 2`.
    Dci11Widths {
        identifier = 1,
        carrier_indicator = 0,
        bwp_indicator = 0,
        fdra = 0,
        tdra = 0,
        vrb_to_prb = 0,
        prb_bundling_size = 0,
        rate_matching_indicator = 0,
        zp_csi_rs_trigger = 0,
        mcs1 = 5,
        ndi1 = 1,
        rv1 = 2,
        mcs2 = 0,
        ndi2 = 0,
        rv2 = 0,
        harq_process = 4,
        dai = 0,
        tpc_pucch = 2,
        second_tpc_pucch = 0,
        pucch_resource = 3,
        harq_timing = 0,
        one_shot_harq_request = 0,
        enhanced_type3_indicator = 0,
        pdsch_group_index = 0,
        new_feedback_indicator = 0,
        requested_pdsch_groups = 0,
        harq_retransmission_indicator = 0,
        antenna_ports = 0,
        tci = 0,
        tci_selection = 0,
        srs_request = 2,
        srs_offset_indicator = 0,
        cbgti = 0,
        cbgfi = 0,
        dmrs_sequence_init = 1,
        priority_indicator = 0,
        channel_access_cpext = 0,
        min_sched_offset = 0,
        scell_dormancy = 0,
        pdcch_monitoring_adaptation = 0,
        pucch_cell_indicator = 0,
        co_scheduled_ue_info = 0,
        tpc_srs = 0,
        mg_cancellation = 0,
    }
}

// ---------------------------------------------------------------------------
// DCI 0_2 (§7.3.1.1.3)
// ---------------------------------------------------------------------------

format_widths! {
    /// RRC-derived field widths of DCI format 0_2, clause order.
    Dci02Widths {
        identifier = 1,
        carrier_indicator = 0,
        ul_sul = 0,
        bwp_indicator = 0,
        fdra = 0,
        tdra = 0,
        freq_hopping = 0,
        mcs = 5,
        ndi = 1,
        rv = 0,
        transform_precoder = 0,
        harq_process = 4,
        dai = 0,
        tpc_pusch = 2,
        second_tpc_pusch = 0,
        srs_resource_set_indicator = 0,
        srs_resource_indicator = 0,
        second_srs_resource_indicator = 0,
        precoding_layers = 0,
        second_precoding = 0,
        antenna_ports = 0,
        srs_request = 0,
        srs_offset_indicator = 0,
        csi_request = 0,
        ptrs_dmrs = 0,
        second_ptrs_dmrs = 0,
        beta_offset_indicator = 0,
        dmrs_sequence_init = 0,
        ul_sch_indicator = 1,
        channel_access_cpext_capc = 0,
        olpc_parameter_set = 0,
        priority_indicator = 0,
        invalid_symbol_pattern = 0,
        pdcch_monitoring_adaptation = 0,
        mg_cancellation = 0,
    }
}

// ---------------------------------------------------------------------------
// DCI 1_2 (§7.3.1.2.3)
// ---------------------------------------------------------------------------

format_widths! {
    /// RRC-derived field widths of DCI format 1_2, clause order.
    Dci12Widths {
        identifier = 1,
        carrier_indicator = 0,
        bwp_indicator = 0,
        fdra = 0,
        tdra = 0,
        vrb_to_prb = 0,
        prb_bundling_size = 0,
        rate_matching_indicator = 0,
        zp_csi_rs_trigger = 0,
        mcs = 5,
        ndi = 1,
        rv = 0,
        harq_process = 4,
        dai = 0,
        tpc_pucch = 2,
        second_tpc_pucch = 0,
        pucch_resource = 0,
        harq_timing = 0,
        one_shot_harq_request = 0,
        enhanced_type3_indicator = 0,
        harq_retransmission_indicator = 0,
        antenna_ports = 0,
        tci = 0,
        tci_selection = 0,
        srs_request = 0,
        srs_offset_indicator = 0,
        dmrs_sequence_init = 0,
        priority_indicator = 0,
        pdcch_monitoring_adaptation = 0,
        channel_access_cpext = 0,
        pucch_cell_indicator = 0,
        mg_cancellation = 0,
    }
}

/// Layout of a width struct extended with trailing zero padding (§7.3.1.0
/// steps that append zeros) and with the 12-bit minimum applied.
pub fn padded(layout: Layout, pad_to: Option<usize>) -> Result<Layout, DciFormatError> {
    finish(layout, pad_to)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(n: u16) -> FallbackConfig {
        FallbackConfig { n_rb: n, channel_access_bits: 0 }
    }

    #[test]
    fn fallback_sizes_follow_clause_field_lists() {
        // 1_0: 1 + N + 4+1+5+1+2+4+2+2+3+3 = N + 28; 0_0: 1 + N + 4+1+5+1+2+4+2 = N + 20.
        for n in [24u16, 48, 106, 273] {
            let w = u32::from(riv_bits(n));
            assert_eq!(dci_1_0_size(cfg(n)) as u32, 28 + w);
            assert_eq!(dci_0_0_size(cfg(n), 0) as u32, 20 + w);
        }
        // Shared-spectrum ChannelAccess-CPext adds 2 bits to both.
        let sh = FallbackConfig { n_rb: 106, channel_access_bits: 2 };
        assert_eq!(dci_1_0_size(sh), 28 + 13 + 2);
        assert_eq!(dci_0_0_size(sh, 0), 20 + 13 + 2);
    }

    #[test]
    fn all_dci_1_0_rnti_variants_have_the_same_size() {
        // The clause assigns reserved bits so that every RNTI variant is N + 28.
        for n in [24u16, 48, 106] {
            let c = cfg(n);
            let want = dci_1_0_size(c);
            for r in [
                Dci10Rnti::CRnti,
                Dci10Rnti::TcRnti,
                Dci10Rnti::SiRnti,
                Dci10Rnti::RaRnti { sfn_lsb_bits: 0 },
                Dci10Rnti::PRnti { trs_bits: 0 },
                Dci10Rnti::PRnti { trs_bits: 3 },
            ] {
                assert_eq!(layout_dci_1_0(c, r, None).unwrap().bits(), want, "{r:?}");
            }
            assert_eq!(layout_dci_1_0_pdcch_order(c, None).unwrap().bits(), want);
        }
    }

    #[test]
    fn pdcch_order_is_detected_by_all_ones_fdra() {
        let c = cfg(48);
        let bits = pack_pdcch_order(c, 37, 1, 5, 9, None).unwrap();
        match unpack_dci_1_0_c_rnti(c, &bits, None).unwrap() {
            Dci10CRnti::PdcchOrder(v) => {
                assert_eq!(v.get("ra_preamble_index"), Some(37));
                assert_eq!(v.get("ssb_index"), Some(5));
                assert_eq!(v.get("prach_mask_index"), Some(9));
                assert_eq!(v.get("ul_sul"), Some(1));
            }
            other => panic!("{other:?}"),
        }
        let l = layout_dci_1_0(c, Dci10Rnti::CRnti, None).unwrap();
        let normal = l.pack(&[("identifier", 1), ("fdra", 5), ("mcs", 9)]).unwrap();
        assert!(matches!(
            unpack_dci_1_0_c_rnti(c, &normal, None).unwrap(),
            Dci10CRnti::Pdsch(_)
        ));
    }

    #[test]
    fn dci_0_0_places_ul_sul_after_padding_and_truncates_fdra() {
        let c = cfg(106);
        let l = layout_dci_0_0(c, true, 0, Some(50)).unwrap();
        assert_eq!(l.bits(), 50);
        assert_eq!(l.fields.last().unwrap().name, "ul_sul");
        let pad: usize = l
            .fields
            .iter()
            .filter(|f| f.name == "padding")
            .map(|f| usize::from(f.width))
            .sum();
        assert_eq!(pad, 50 - 1 - dci_0_0_size(c, 0));
        let t = layout_dci_0_0(c, false, 3, None).unwrap();
        assert_eq!(t.bits(), dci_0_0_size(c, 0) - 3);
    }

    #[test]
    fn zero_default_widths_give_minimal_formats() {
        // Fixed fields only: 0_1 = 1+5+1+2+4+2+2+1 = 18; 1_1 = 1+5+1+2+4+2+3+2+1 = 21.
        assert_eq!(Dci01Widths::default().layout().bits(), 18);
        assert_eq!(Dci11Widths::default().layout().bits(), 21);
    }
}
