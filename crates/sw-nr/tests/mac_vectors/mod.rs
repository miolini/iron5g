//! WP-11 oracle vectors: every MAC CE of `sw_nr::mac::ce` and multi-subPDU transport blocks,
//! emitted for the tshark `mac-nr` dissector by `oracle_emit.rs` (`tools/oracle/run_all.sh`).
//! Expected field values live in `tools/oracle/expectations.py` and are derived from the inputs
//! below (comments), never from the encoder output.

use sw_nr::mac::ce::*;
use sw_nr::mac::pdu::{build_pdu, SubPdu};

pub type Push<'a> = &'a mut dyn FnMut(&str, &str, &[u8], &[(&str, &str)]);

const TB: usize = 24;

fn one(push: &mut Push, name: &str, dir: MacDir, ce: MacCe) {
    let tb = build_pdu(dir, &[SubPdu::Ce(ce)], TB).expect(name);
    let d = if dir == MacDir::Dl { "1" } else { "0" };
    push(name, "mac-nr", &tb, &[("dir", d), ("rnti_type", "3"), ("rnti", "0x4601")]);
}

pub fn emit(push: Push) {
    let mut push = push;
    let p = &mut push;
    // ---- DL-SCH CEs ----
    one(p, "mac.ce.ta", MacDir::Dl, MacCe::TimingAdvance { tag: 2, ta: 45 });
    one(p, "mac.ce.drx", MacDir::Dl, MacCe::Drx);
    one(p, "mac.ce.long_drx", MacDir::Dl, MacCe::LongDrx);
    // SCell A/D 1 octet: C1, C3, C7. 4 octets: C1, C9, C31.
    one(p, "mac.ce.scell1", MacDir::Dl, MacCe::SCellActDeact { four_octet: false, cells: (1 << 1) | (1 << 3) | (1 << 7) });
    one(p, "mac.ce.scell4", MacDir::Dl, MacCe::SCellActDeact { four_octet: true, cells: (1 << 1) | (1 << 9) | (1 << 31) });
    // Duplication: DRB 1 and DRB 5.
    one(p, "mac.ce.duplication", MacDir::Dl, MacCe::Duplication { drb_bitmap: (1 << 1) | (1 << 5) });
    one(p, "mac.ce.recommended_bit_rate", MacDir::Dl, MacCe::RecommendedBitRate(RecommendedBitRate { lcid: 5, uplink: true, bit_rate: 33 }));
    one(p, "mac.ce.sp_zp_csi_rs", MacDir::Dl, MacCe::SpZpCsiRs { activate: true, cell: 3, bwp: 2, set_id: 7 });
    one(p, "mac.ce.pucch_spatial", MacDir::Dl, MacCe::PucchSpatialRelation { cell: 9, bwp: 1, pucch_resource: 100, bitmap: 0b1010_0101 });
    one(
        p,
        "mac.ce.sp_srs_act",
        MacDir::Dl,
        MacCe::SpSrs(SpSrs {
            activate: true,
            cell: 21,
            bwp: 2,
            sul: true,
            set_id: 9,
            c: true,
            resources: vec![
                SpSrsResource { f: true, resource_id: 5, cell_bwp: Some((4, 1)) },
                SpSrsResource { f: false, resource_id: 35, cell_bwp: Some((30, 3)) },
            ],
        }),
    );
    one(p, "mac.ce.sp_srs_deact", MacDir::Dl, MacCe::SpSrs(SpSrs { activate: false, cell: 21, bwp: 2, sul: false, set_id: 9, c: false, resources: vec![] }));
    one(p, "mac.ce.sp_csi_report_pucch", MacDir::Dl, MacCe::SpCsiReportPucch { cell: 17, bwp: 3, bitmap: 0b0000_0110 });
    one(p, "mac.ce.tci_state_pdcch", MacDir::Dl, MacCe::TciStatePdcch { cell: 31, coreset: 9, tci_state: 100 });
    one(p, "mac.ce.tci_states_pdsch", MacDir::Dl, MacCe::TciStatesPdsch { cell: 4, bwp: 2, bitmap: vec![0x11, 0x22] });
    one(p, "mac.ce.aperiodic_csi", MacDir::Dl, MacCe::AperiodicCsiTrigger { cell: 4, bwp: 2, bitmap: vec![0x01, 0x80] });
    one(
        p,
        "mac.ce.sp_csi_rs_im_act",
        MacDir::Dl,
        MacCe::SpCsiRsIm(SpCsiRsIm { activate: true, cell: 6, bwp: 1, csi_rs_set: 3, csi_im_set: Some(4), tci_states: vec![10, 20] }),
    );
    // Deactivation with IM=1. IM=0 is deliberately not emitted: tshark 4.6.9 reads the CSI-IM octet even
    // when IM=0 whereas TS 38.321 6.1.3.12 (as implemented) omits it; open question in PROGRESS.md.
    one(p, "mac.ce.sp_csi_rs_im_deact", MacDir::Dl, MacCe::SpCsiRsIm(SpCsiRsIm { activate: false, cell: 6, bwp: 1, csi_rs_set: 3, csi_im_set: Some(5), tci_states: vec![] }));
    // ---- UL-SCH CEs ----
    one(p, "mac.ce.c_rnti", MacDir::Ul, MacCe::CRnti(0x1234));
    one(p, "mac.ce.short_bsr", MacDir::Ul, MacCe::ShortBsr { lcg: 5, bs: 17 });
    one(p, "mac.ce.short_trunc_bsr", MacDir::Ul, MacCe::ShortTruncatedBsr { lcg: 2, bs: 9 });
    // LCG0, LCG2, LCG7 reported with indexes 1, 2, 200.
    one(p, "mac.ce.long_bsr", MacDir::Ul, MacCe::LongBsr(LongBsr { bitmap: 0b1000_0101, bs: vec![1, 2, 200] }));
    one(p, "mac.ce.long_trunc_bsr", MacDir::Ul, MacCe::LongTruncatedBsr(LongBsr { bitmap: 0b0000_0011, bs: vec![40, 50] }));
    one(p, "mac.ce.se_phr", MacDir::Ul, MacCe::SingleEntryPhr { ph: 33, pcmax: 40 });
    // Multiple entry PHR, one-octet Ci (SCell 1 and 3) and four-octet Ci (SCell 2 and 20).
    let pcell = PhrEntry { p: true, v: false, ph: 12, pcmax: Some(50) };
    one(
        p,
        "mac.ce.me_phr1",
        MacDir::Ul,
        MacCe::MultiEntryPhr(MultiEntryPhr {
            four_octet: false,
            ci: (1 << 1) | (1 << 3),
            type2_spcell: None,
            type1_pcell: pcell,
            scells: vec![PhrEntry { p: false, v: false, ph: 20, pcmax: Some(45) }, PhrEntry { p: false, v: true, ph: 30, pcmax: None }],
        }),
    );
    one(
        p,
        "mac.ce.me_phr4",
        MacDir::Ul,
        MacCe::MultiEntryPhr(MultiEntryPhr {
            four_octet: true,
            ci: (1 << 2) | (1 << 20),
            type2_spcell: None,
            type1_pcell: pcell,
            scells: vec![PhrEntry { p: false, v: false, ph: 21, pcmax: Some(46) }, PhrEntry { p: true, v: false, ph: 22, pcmax: Some(47) }],
        }),
    );
    one(p, "mac.ce.cg_confirmation", MacDir::Ul, MacCe::ConfiguredGrantConfirmation);
    one(p, "mac.ce.recommended_bit_rate_query", MacDir::Ul, MacCe::RecommendedBitRateQuery(RecommendedBitRate { lcid: 7, uplink: false, bit_rate: 12 }));
    one(p, "mac.ce.ccch48", MacDir::Ul, MacCe::Ccch48([1, 2, 3, 4, 5, 6]));
    one(p, "mac.ce.ccch64", MacDir::Ul, MacCe::Ccch64([1, 2, 3, 4, 5, 6, 7, 8]));
    // ---- Multi-subPDU transport blocks (ordering rules + LCID 63 padding) ----
    // UL: SDU(LCID 9, 5 B), SDU(LCID 5, 7 B), then CEs (C-RNTI, short BSR), then padding.
    // LCIDs without a configured RLC bearer in tshark, so the payload stays opaque.
    let ul = build_pdu(
        MacDir::Ul,
        &[
            SubPdu::Ce(MacCe::ShortBsr { lcg: 1, bs: 9 }),
            SubPdu::Sdu { lcid: 5, data: vec![0xb0; 7] },
            SubPdu::Ce(MacCe::CRnti(0x4601)),
            SubPdu::Sdu { lcid: 9, data: vec![0xa0; 5] },
        ],
        40,
    )
    .unwrap();
    push("mac.mux.ul", "mac-nr", &ul, &[("dir", "0"), ("rnti_type", "3"), ("rnti", "0x4601")]);
    // DL: CEs first (TA, DRX), then SDU LCID 5 (300 B, 16-bit L) and SDU LCID 9, then padding.
    let dl = build_pdu(
        MacDir::Dl,
        &[
            SubPdu::Sdu { lcid: 5, data: vec![0xc0; 300] },
            SubPdu::Ce(MacCe::TimingAdvance { tag: 0, ta: 31 }),
            SubPdu::Sdu { lcid: 9, data: vec![0xd0; 3] },
            SubPdu::Ce(MacCe::Drx),
        ],
        340,
    )
    .unwrap();
    push("mac.mux.dl", "mac-nr", &dl, &[("dir", "1"), ("rnti_type", "3"), ("rnti", "0x4601")]);
}
