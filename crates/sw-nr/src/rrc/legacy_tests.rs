//! Migration tests: the generic engine must reproduce the legacy hand-written
//! encoders byte for byte (std only: the legacy encoders live in `phy`).

use super::engine::*;
use super::oracle::*;
use super::sibs::BCCH_DL_SCH_MESSAGE;

/// The lab SIB1 (gnb_sib1 composer over the phy encoders) must be a clean
/// tshark nr-rrc decode, decode in the engine schema, and re-encode to the
/// same bytes. (Before WP-03 the root presence bitmap lacked the
/// cellSelectionInfo bit and FrequencyInfoUL-SIB had a spurious extension
/// bit; tshark flagged the message malformed.)
#[test]
fn lab_sib1_is_tshark_clean_and_engine_identical() {
    for (mcc, mnc) in [([0u8, 0, 1], vec![0u8, 1]), ([3, 1, 0], vec![2, 6, 0])] {
        let b = crate::gnb_sib1::build_lab_sib1_bcch(mcc, &mnc, 0x1234, 0x1_2345_6789).unwrap();
        println!("SIB1HEX {}", b.bytes.iter().map(|x| format!("{x:02x}")).collect::<String>());
        let v = decode(&BCCH_DL_SCH_MESSAGE, &b.bytes).expect("engine decodes legacy SIB1");
        let (re, bits) = encode(&BCCH_DL_SCH_MESSAGE, &v).unwrap();
        assert_eq!(bits, b.bit_len, "bit length");
        assert_eq!(&re[..], &b.bytes[..re.len()], "engine re-encode differs from composer bytes");
        let Some(t) = tshark_text("nr-rrc.bcch.dl.sch", &b.bytes) else { return };
        compare(&BCCH_DL_SCH_MESSAGE, &v, &t, &[]).unwrap();
        assert!(t.contains("systemInformationBlockType1"));
        assert!(t.contains("cellReservedForOperatorUse"));
    }
}

/// The legacy MIB encoder and the engine agree bit for bit, and the engine
/// output is a clean tshark BCCH-BCH decode with matching values.
#[test]
fn mib_legacy_encoder_matches_engine_and_tshark() {
    use crate::phy::{CommonSubcarrierSpacing, DmrsTypeAPosition, MasterInformationBlock, PdcchConfigSib1};
    let mibs = [
        (0u16, CommonSubcarrierSpacing::Khz15, 0u8, DmrsTypeAPosition::Symbol2, 0u8, 0u8, true, true, 0u8),
        (0x3ff, CommonSubcarrierSpacing::Khz30, 15, DmrsTypeAPosition::Symbol3, 15, 15, false, false, 1),
        (0x155, CommonSubcarrierSpacing::Khz30, 8, DmrsTypeAPosition::Symbol3, 3, 5, true, false, 0),
    ];
    for (sfn, scs, off, dmrs, cs0, ss0, barred, reselect, spare) in mibs {
        let mib = MasterInformationBlock {
            system_frame_number: sfn,
            common_subcarrier_spacing: scs,
            ssb_subcarrier_offset: off,
            dmrs_type_a_position: dmrs,
            pdcch_config_sib1: PdcchConfigSib1 { control_resource_set_zero: cs0, search_space_zero: ss0 },
            cell_barred: barred,
            intra_frequency_reselection_allowed: reselect,
            spare,
        };
        let bits = mib.encode_bcch_bch().unwrap();
        let mut legacy = vec![0u8; 3];
        for (i, b) in bits.iter().enumerate() {
            legacy[i / 8] |= b << (7 - i % 8);
        }
        let sfn6 = (sfn >> 4) as u8;
        let v = V::seq(vec![(
            "message",
            V::choice(
                "mib",
                V::seq(vec![
                    ("systemFrameNumber", V::Bits(vec![sfn6 << 2], 6)),
                    ("subCarrierSpacingCommon", V::Enum(u32::from(scs == CommonSubcarrierSpacing::Khz30))),
                    ("ssb-SubcarrierOffset", V::Int(i64::from(off))),
                    ("dmrs-TypeA-Position", V::Enum(u32::from(dmrs == DmrsTypeAPosition::Symbol3))),
                    (
                        "pdcch-ConfigSIB1",
                        V::seq(vec![("controlResourceSetZero", V::Int(i64::from(cs0))), ("searchSpaceZero", V::Int(i64::from(ss0)))]),
                    ),
                    ("cellBarred", V::Enum(u32::from(!barred))),
                    ("intraFreqReselection", V::Enum(u32::from(!reselect))),
                    ("spare", V::Bits(vec![spare << 7], 1)),
                ]),
            ),
        )]);
        let (eng, nbits) = encode(&super::messages::BCCH_BCH_MESSAGE, &v).unwrap();
        assert_eq!(nbits, 24);
        assert_eq!(eng, legacy, "MIB sfn={sfn:#x}");
        if let Some(t) = tshark_text("nr-rrc.bcch.bch", &eng) {
            compare(&super::messages::BCCH_BCH_MESSAGE, &v, &t, &[]).unwrap();
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
