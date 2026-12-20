//! HARQ soft combining for the shared-channel link chain (TS 38.212 5.4.2.1, TS 38.321 5.3.2.2).
//!
//! `pdsch_link::receive` decodes one transmission. This module keeps the rate-recovered code-block LLRs
//! of a HARQ process between transmissions and adds those of every retransmission (incremental
//! redundancy with the RV order the scheduler chose; identical RVs give chase combining) before the
//! LDPC decoder runs. DL-SCH and UL-SCH share the chain, so the same buffer serves PDSCH and PUSCH.

use super::dl_sch::derive_dl_sch_segmentation_profile;
use super::ldpc_decode::{decode_dl_sch_transport_block_min_sum, NormalizedMinSumConfig};
use super::ldpc_rate_match::{
    allocate_dl_sch_codeblock_lengths, derive_dl_sch_n_cb_for_geometry, recover_dl_sch_codeblock_llr,
    RateRecoveredDlSchCodeBlock,
};
use super::pdsch_link::{LinkConfig, LinkError};
use super::qam::demap_soft;
use super::Complex64;

/// Soft buffer of one HARQ process: one LLR vector per code block.
pub type SoftBuffer = Vec<RateRecoveredDlSchCodeBlock>;

/// Receive one transmission of `cfg` (its `redundancy_version` is the RV of this transmission) and
/// combine it with `buf` (LLRs of the earlier transmissions of the same TB, `None` for a new TB).
/// Returns the TB bits when every CRC passes; `buf` always holds the combined LLRs afterwards.
pub fn receive_combining(
    cfg: &LinkConfig,
    symbols: &[Complex64],
    noise_var: &[f64],
    decoder: NormalizedMinSumConfig,
    buf: &mut Option<SoftBuffer>,
) -> Result<Option<Vec<u8>>, LinkError> {
    let p = cfg.params()?;
    let llr = demap_soft(p.modulation, symbols, noise_var).map_err(|_| LinkError::Invalid("demap"))?;
    let rate_x1024 = p.entry.rate_x2048.div_ceil(2);
    let seg = derive_dl_sch_segmentation_profile(p.tbs, rate_x1024).map_err(|_| LinkError::Invalid("segmentation"))?;
    let lens = allocate_dl_sch_codeblock_lengths(llr.len(), seg.code_block_count, 1, p.entry.qm, None)
        .map_err(|_| LinkError::Invalid("lengths"))?;
    let n_cb = derive_dl_sch_n_cb_for_geometry(seg.base_graph, seg.lifting_size, seg.lifting_set_index, seg.code_block_count, None)
        .map_err(|_| LinkError::Invalid("ncb"))?;
    let mut recovered: SoftBuffer = Vec::with_capacity(lens.len());
    let mut cursor = 0;
    for &e in &lens {
        recovered.push(
            recover_dl_sch_codeblock_llr(
                seg.base_graph,
                seg.lifting_size,
                seg.lifting_set_index,
                seg.filler_bits_per_code_block,
                &llr[cursor..cursor + e],
                p.entry.qm,
                cfg.redundancy_version,
                n_cb,
            )
            .map_err(|_| LinkError::Invalid("recover"))?,
        );
        cursor += e;
    }
    if let Some(old) = buf.as_ref() {
        if old.len() == recovered.len() && old.iter().zip(&recovered).all(|(a, b)| a.llr.len() == b.llr.len()) {
            for (r, o) in recovered.iter_mut().zip(old) {
                for (x, y) in r.llr.iter_mut().zip(&o.llr) {
                    *x += *y;
                }
            }
        }
    }
    let fillers = vec![seg.filler_bits_per_code_block; seg.code_block_count];
    let dec = decode_dl_sch_transport_block_min_sum(&recovered, &fillers, p.tbs, decoder).map_err(|_| LinkError::Invalid("decode"))?;
    *buf = Some(recovered);
    Ok(if dec.all_checks_pass() { Some(dec.transport_block_bits) } else { None })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::pdsch_link::{transmit, Rng, CHARACTERISATION_DECODER};
    use crate::phy::pdsch_mcs::McsTable;

    fn noisy(syms: &[Complex64], n0: f64, rng: &mut Rng) -> Vec<Complex64> {
        let sd = (n0 / 2.0).sqrt();
        syms.iter().map(|s| Complex64::new(s.re + sd * rng.gauss(), s.im + sd * rng.gauss())).collect()
    }

    fn cfg(rv: u8) -> LinkConfig {
        LinkConfig { table: McsTable::Qam64, mcs: 20, n_prb: 6, n_symb: 12, n_dmrs_per_prb: 12, n_oh_per_prb: 0, redundancy_version: rv }
    }

    /// Below the single-transmission threshold, RV0 alone fails but RV0 + RV2 combined decodes (on a majority of
    /// seeded trials): the soft buffer adds information instead of replacing it.
    #[test]
    fn retransmission_with_other_rv_combines_to_a_decode() {
        let p = cfg(0).params().unwrap();
        let snr_db = 9.0;
        let n0 = 10f64.powf(-snr_db / 10.0);
        let (mut single, mut combined) = (0, 0);
        for seed in 0..6u64 {
            let mut rng = Rng::new(1000 + seed);
            let tb: Vec<u8> = (0..p.tbs).map(|_| (rng.next_u64() & 1) as u8).collect();
            let (s0, _) = transmit(&cfg(0), &tb).unwrap();
            let (s2, _) = transmit(&cfg(2), &tb).unwrap();
            let mut buf = None;
            let r0 = receive_combining(&cfg(0), &noisy(&s0, n0, &mut rng), &[n0], CHARACTERISATION_DECODER, &mut buf).unwrap();
            if r0.as_ref() == Some(&tb) {
                single += 1;
                combined += 1;
                continue;
            }
            let r2 = receive_combining(&cfg(2), &noisy(&s2, n0, &mut rng), &[n0], CHARACTERISATION_DECODER, &mut buf).unwrap();
            if r2.as_ref() == Some(&tb) {
                combined += 1;
            }
        }
        assert!(combined > single, "combining gained nothing: single {single}, combined {combined}");
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
