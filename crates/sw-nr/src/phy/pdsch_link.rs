//! Link-level PDSCH/PUSCH shared-channel chain for AWGN characterisation:
//! TB -> CRC/segmentation -> LDPC -> rate matching (TS 38.212 5.2-5.4) ->
//! modulation (38.211 5.1) -> AWGN -> max-log soft demap -> rate recovery ->
//! normalized min-sum LDPC decode -> CRC checks.
//!
//! SNR convention: `Es/N0` per data RE with unit-energy constellations, i.e.
//! complex noise variance `N0 = 1/snr_linear` per RE. Scrambling and
//! DM-RS are bypassed (they do not change AWGN performance); channel-estimation
//! loss is characterised separately in `chest`.

use super::dl_sch::prepare_dl_sch_codeblocks;
use super::ldpc::encode_dl_sch_codeblock;
use super::ldpc_decode::{decode_dl_sch_transport_block_min_sum, NormalizedMinSumConfig};
use super::ldpc_rate_match::{
    allocate_dl_sch_codeblock_lengths, derive_dl_sch_n_cb_for_geometry,
    rate_match_dl_sch_codeblocks, recover_dl_sch_codeblock_llr, RateRecoveredDlSchCodeBlock,
};
use super::pdsch_mcs::{n_re, tbs_bits, McsEntry, McsLookup, McsTable};
use super::qam::{demap_soft, modulate, Modulation};
use super::Complex64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    ReservedMcs,
    Invalid(&'static str),
}

/// Deterministic xorshift64* generator with Box-Muller Gaussians.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn uniform(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    /// Standard normal.
    pub fn gauss(&mut self) -> f64 {
        let u1 = 1.0 - self.uniform();
        let u2 = self.uniform();
        (-2.0 * u1.ln()).sqrt() * (core::f64::consts::TAU * u2).cos()
    }
}

/// A fully specified shared-channel transmission.
#[derive(Debug, Clone)]
pub struct LinkConfig {
    pub table: McsTable,
    pub mcs: u8,
    pub n_prb: usize,
    pub n_symb: usize,
    pub n_dmrs_per_prb: usize,
    pub n_oh_per_prb: usize,
    pub redundancy_version: u8,
}

/// Derived parameters of a [`LinkConfig`].
#[derive(Debug, Clone, Copy)]
pub struct LinkParams {
    pub entry: McsEntry,
    pub tbs: usize,
    pub n_re: usize,
    pub modulation: Modulation,
}

impl LinkConfig {
    pub fn params(&self) -> Result<LinkParams, LinkError> {
        let McsLookup::Valid(entry) = self
            .table
            .lookup(self.mcs)
            .ok_or(LinkError::Invalid("mcs"))?
        else {
            return Err(LinkError::ReservedMcs);
        };
        let n = n_re(
            self.n_prb,
            self.n_symb,
            self.n_dmrs_per_prb,
            self.n_oh_per_prb,
        )
        .map_err(|_| LinkError::Invalid("n_re"))?;
        let tbs = tbs_bits(n, entry, 1, 4).map_err(|_| LinkError::Invalid("tbs"))?;
        let modulation = Modulation::from_qm(entry.qm).map_err(|_| LinkError::Invalid("qm"))?;
        Ok(LinkParams {
            entry,
            tbs,
            n_re: n,
            modulation,
        })
    }
}

/// The decoder used for characterisation (normalized min-sum, 50 iterations,
/// normalisation 0.8, LLR clip 30). Implementation choice, not a spec item.
pub const CHARACTERISATION_DECODER: NormalizedMinSumConfig = NormalizedMinSumConfig {
    max_iterations: 50,
    normalization: 0.8,
    llr_clip: 30.0,
};

/// Transmit side: returns `(tb_bits, symbols)`.
pub fn transmit(cfg: &LinkConfig, tb: &[u8]) -> Result<(Vec<Complex64>, usize), LinkError> {
    let p = cfg.params()?;
    if tb.len() != p.tbs {
        return Err(LinkError::Invalid("tb length"));
    }
    let rate_x1024 = p.entry.rate_x2048.div_ceil(2);
    let set = prepare_dl_sch_codeblocks(tb, rate_x1024)
        .map_err(|_| LinkError::Invalid("segmentation"))?;
    let mut encoded = Vec::new();
    for cb in &set.code_blocks {
        encoded.push(encode_dl_sch_codeblock(cb).map_err(|_| LinkError::Invalid("ldpc"))?);
    }
    let g = p.n_re * usize::from(p.entry.qm);
    let rm = rate_match_dl_sch_codeblocks(
        &encoded,
        g,
        1,
        p.entry.qm,
        cfg.redundancy_version,
        None,
        None,
    )
    .map_err(|_| LinkError::Invalid("rate match"))?;
    let syms = modulate(p.modulation, &rm.bits).map_err(|_| LinkError::Invalid("modulate"))?;
    Ok((syms, set.code_blocks.len()))
}

/// Receive side from equalised symbols with per-symbol (or single) noise
/// variance. Returns `Some(tb_bits)` when all CRCs pass.
pub fn receive(
    cfg: &LinkConfig,
    symbols: &[Complex64],
    noise_var: &[f64],
    decoder: NormalizedMinSumConfig,
) -> Result<Option<Vec<u8>>, LinkError> {
    let p = cfg.params()?;
    let llr =
        demap_soft(p.modulation, symbols, noise_var).map_err(|_| LinkError::Invalid("demap"))?;
    let rate_x1024 = p.entry.rate_x2048.div_ceil(2);
    let seg = super::dl_sch::derive_dl_sch_segmentation_profile(p.tbs, rate_x1024)
        .map_err(|_| LinkError::Invalid("segmentation"))?;
    let lens =
        allocate_dl_sch_codeblock_lengths(llr.len(), seg.code_block_count, 1, p.entry.qm, None)
            .map_err(|_| LinkError::Invalid("lengths"))?;
    let n_cb = derive_dl_sch_n_cb_for_geometry(
        seg.base_graph,
        seg.lifting_size,
        seg.lifting_set_index,
        seg.code_block_count,
        None,
    )
    .map_err(|_| LinkError::Invalid("ncb"))?;
    let mut recovered: Vec<RateRecoveredDlSchCodeBlock> = Vec::new();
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
    let fillers = vec![seg.filler_bits_per_code_block; seg.code_block_count];
    let dec = decode_dl_sch_transport_block_min_sum(&recovered, &fillers, p.tbs, decoder)
        .map_err(|_| LinkError::Invalid("decode"))?;
    Ok(if dec.all_checks_pass() {
        Some(dec.transport_block_bits)
    } else {
        None
    })
}

/// Run `trials` AWGN transmissions at `snr_db` (Es/N0) and count block
/// errors (decoder failure or wrong bits).
pub fn awgn_block_errors(
    cfg: &LinkConfig,
    snr_db: f64,
    trials: usize,
    seed: u64,
    decoder: NormalizedMinSumConfig,
) -> Result<usize, LinkError> {
    let p = cfg.params()?;
    let mut rng = Rng::new(seed);
    let nv = 10f64.powf(-snr_db / 10.0);
    let sd = (nv / 2.0).sqrt();
    let mut errors = 0;
    for _ in 0..trials {
        let tb: Vec<u8> = (0..p.tbs).map(|_| (rng.next_u64() >> 63) as u8).collect();
        let (mut syms, _) = transmit(cfg, &tb)?;
        for s in &mut syms {
            s.re += sd * rng.gauss();
            s.im += sd * rng.gauss();
        }
        match receive(cfg, &syms, &[nv], decoder)? {
            Some(bits) if bits == tb => {}
            _ => errors += 1,
        }
    }
    Ok(errors)
}

/// Estimate the SNR (dB) at which BLER = `target`, scanning upward from
/// `start_db` in `step_db` steps with `trials` per point and interpolating
/// `log10(BLER)` linearly between the bracketing points. Returns the curve
/// as well. `None` if the target is not reached within `max_steps`.
pub fn snr_at_bler(
    cfg: &LinkConfig,
    target: f64,
    start_db: f64,
    step_db: f64,
    max_steps: usize,
    trials: usize,
    seed: u64,
    decoder: NormalizedMinSumConfig,
) -> Result<(Option<f64>, Vec<(f64, f64)>), LinkError> {
    let mut curve: Vec<(f64, f64)> = Vec::new();
    for i in 0..max_steps {
        let snr = start_db + step_db * i as f64;
        let errs = awgn_block_errors(cfg, snr, trials, seed.wrapping_add(i as u64), decoder)?;
        let bler = errs as f64 / trials as f64;
        curve.push((snr, bler));
        if bler <= target {
            if i == 0 {
                return Ok((Some(snr), curve));
            }
            let (s0, b0) = curve[i - 1];
            // log-linear interpolation; floor the lower value at 0.5/trials
            let l0 = b0.max(0.5 / trials as f64).log10();
            let l1 = bler.max(0.5 / trials as f64).log10();
            let lt = target.log10();
            let t = if (l0 - l1).abs() < 1e-12 {
                1.0
            } else {
                (l0 - lt) / (l0 - l1)
            };
            return Ok((Some(s0 + (snr - s0) * t.clamp(0.0, 1.0)), curve));
        }
    }
    Ok((None, curve))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(table: McsTable, mcs: u8, n_prb: usize) -> LinkConfig {
        LinkConfig {
            table,
            mcs,
            n_prb,
            n_symb: 12,
            n_dmrs_per_prb: 12,
            n_oh_per_prb: 0,
            redundancy_version: 0,
        }
    }

    #[test]
    fn noiseless_roundtrip_all_tables_and_every_valid_mcs_small_allocation() {
        let tables = [
            McsTable::Qam64,
            McsTable::Qam256,
            McsTable::Qam64LowSe,
            McsTable::Qam1024,
            McsTable::TransformPrecodingQam64 { pi2_bpsk: true },
            McsTable::TransformPrecodingQam64 { pi2_bpsk: false },
            McsTable::TransformPrecodingLowSe { pi2_bpsk: true },
            McsTable::TransformPrecodingLowSe { pi2_bpsk: false },
        ];
        let mut rng = Rng::new(1);
        for t in tables {
            for mcs in 0..t.valid_count() as u8 {
                let c = cfg(t, mcs, 4);
                let p = c.params().unwrap();
                let tb: Vec<u8> = (0..p.tbs).map(|_| (rng.next_u64() >> 63) as u8).collect();
                let (syms, _) = transmit(&c, &tb).unwrap();
                assert_eq!(syms.len(), p.n_re);
                let out = receive(&c, &syms, &[1e-3], CHARACTERISATION_DECODER).unwrap();
                assert_eq!(out.as_deref(), Some(&tb[..]), "{t:?} mcs {mcs}");
            }
        }
    }

    #[test]
    fn every_modulation_order_roundtrips_under_noise() {
        // (table, mcs, Es/N0 dB at which the chosen MCS decodes cleanly:
        // well above the capacity-bound waterfall for that Qm/rate)
        let cases = [
            (
                McsTable::TransformPrecodingQam64 { pi2_bpsk: true },
                0u8,
                3.0,
            ), // pi/2-BPSK R=0.23
            (McsTable::Qam64, 4, 4.0),     // QPSK
            (McsTable::Qam64, 14, 12.0),   // 16QAM
            (McsTable::Qam64, 22, 19.0),   // 64QAM
            (McsTable::Qam256, 24, 25.0),  // 256QAM
            (McsTable::Qam1024, 24, 31.0), // 1024QAM
        ];
        for (t, mcs, snr) in cases {
            let c = cfg(t, mcs, 6);
            let errs = awgn_block_errors(&c, snr, 20, 77, CHARACTERISATION_DECODER).unwrap();
            assert_eq!(errs, 0, "{t:?} mcs {mcs} at {snr} dB");
        }
    }

    #[test]
    fn bler_is_monotone_in_snr_and_bounded_by_noise() {
        let c = cfg(McsTable::Qam64, 9, 6);
        let low = awgn_block_errors(&c, -2.0, 30, 5, CHARACTERISATION_DECODER).unwrap();
        let high = awgn_block_errors(&c, 12.0, 30, 5, CHARACTERISATION_DECODER).unwrap();
        assert_eq!(low, 30, "hopeless SNR must always fail");
        assert_eq!(high, 0);
    }

    #[test]
    fn reserved_mcs_rejected() {
        let c = cfg(McsTable::Qam256, 30, 4);
        assert_eq!(c.params().unwrap_err(), LinkError::ReservedMcs);
    }

    #[test]
    fn rng_is_deterministic_and_gaussian() {
        let mut a = Rng::new(9);
        let mut b = Rng::new(9);
        assert_eq!(a.next_u64(), b.next_u64());
        let mut r = Rng::new(3);
        let n = 20000;
        let (mut m, mut v) = (0.0, 0.0);
        for _ in 0..n {
            let x = r.gauss();
            m += x;
            v += x * x;
        }
        assert!((m / n as f64).abs() < 0.03);
        assert!((v / n as f64 - 1.0).abs() < 0.05);
    }

    const NA: &str = include_str!("../../../../tools/ref/phy_vectors/bler_na.txt");

    fn table_of(name: &str) -> McsTable {
        match name {
            "t1" => McsTable::Qam64,
            "t2" => McsTable::Qam256,
            "t3" => McsTable::Qam64LowSe,
            "t4" => McsTable::Qam1024,
            "tp1q1" => McsTable::TransformPrecodingQam64 { pi2_bpsk: true },
            _ => panic!("{name}"),
        }
    }

    /// BLER-vs-SNR characterisation against the independent finite-blocklength
    /// normal approximation of the BICM-AWGN channel (`tools/ref/nr_phy_ref.py`).
    ///
    /// Target: SNR (Es/N0 per data RE) at which BLER = 10%. Reference: the SNR
    /// where the normal approximation `Q((nC - k + log2(n)/2)/sqrt(nV))` equals
    /// 10% with k = TBS + TB CRC. The approximation is not a decoder oracle, so
    /// the acceptance band is asymmetric and documented in docs/5g-nr-phy.md:
    /// no more than `LOWER_DB` below the reference (a decoder cannot beat the
    /// bound beyond the approximation's own error and Monte-Carlo noise) and no
    /// more than `UPPER_DB` above it (min-sum + max-log + finite-length loss;
    /// observed 0.68-0.81 dB for R >= 0.4), widened to `UPPER_LOW_RATE_DB` for
    /// R <= 0.25, where the observed gaps are 1.4-1.75 dB (min-sum with BG2 at
    /// very low rate, small blocks of 240 bits). These are tolerances derived from the
    /// observed results, not standard-mandated numbers.
    const LOWER_DB: f64 = 0.5;
    const UPPER_DB: f64 = 1.0;
    const UPPER_LOW_RATE_DB: f64 = 2.0;

    /// Full study over all seven reference cases (release build, about a
    /// minute): `cargo test -p sw-nr --release --lib bler_study -- --ignored
    /// --nocapture`.
    #[test]
    #[ignore = "BLER study: run in release (cargo test --release -- --ignored bler_study)"]
    fn bler_study_vs_independent_normal_approximation() {
        bler_vs_na(NA.lines().collect::<Vec<_>>().as_slice(), 120, 0.0);
    }

    /// Always-on subset: one QPSK case with fewer trials (extra 0.5 dB of
    /// Monte-Carlo slack on the upper bound).
    #[test]
    fn bler_quick_check_qpsk_against_normal_approximation() {
        let lines: Vec<&str> = NA.lines().filter(|l| l.starts_with("bler t1 9 ")).collect();
        assert_eq!(lines.len(), 1);
        bler_vs_na(&lines, 60, 0.5);
    }

    fn bler_vs_na(lines: &[&str], trials: usize, slack_db: f64) {
        let mut seen = 0;
        for line in lines.iter().copied() {
            let f: Vec<&str> = line.split_whitespace().collect();
            let table = table_of(f[1]);
            let mcs: u8 = f[2].parse().unwrap();
            let n_prb: usize = f[3].parse().unwrap();
            let c = LinkConfig {
                table,
                mcs,
                n_prb,
                n_symb: f[4].parse().unwrap(),
                n_dmrs_per_prb: f[5].parse().unwrap(),
                n_oh_per_prb: 0,
                redundancy_version: 0,
            };
            let p = c.params().unwrap();
            assert_eq!(p.n_re, f[7].parse::<usize>().unwrap(), "{line}");
            assert_eq!(p.tbs, f[8].parse::<usize>().unwrap(), "{line}");
            let reference: f64 = f[9].parse().unwrap();
            let (got, curve) = snr_at_bler(
                &c,
                0.1,
                reference - 1.0,
                0.25,
                20,
                trials,
                4242,
                CHARACTERISATION_DECODER,
            )
            .unwrap();
            let got =
                got.unwrap_or_else(|| panic!("{line}: 10% BLER not reached, curve {curve:?}"));
            let gap = got - reference;
            eprintln!(
                "BLER-CHAR {} mcs {} qm {} tbs {} ref {:.2} dB measured {:.2} dB gap {:+.2} dB",
                f[1], mcs, f[6], p.tbs, reference, got, gap
            );
            let upper = if p.entry.rate_x2048 <= 2 * 256 {
                UPPER_LOW_RATE_DB
            } else {
                UPPER_DB
            } + slack_db;
            assert!(
                (-LOWER_DB..=upper).contains(&gap),
                "{line}: measured {got:.2} dB, reference {reference:.2} dB, gap {gap:+.2}; curve {curve:?}"
            );
            seen += 1;
        }
        assert_eq!(seen, lines.len());
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
