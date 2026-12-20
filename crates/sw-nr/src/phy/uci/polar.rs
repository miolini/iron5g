//! UCI polar coding profile (TS 38.212 5.3.1 with `n_max = 10`, `I_IL = 0`, PC bits per 6.3.1.3.1,
//! rate matching 5.4.1 with `I_BIL = 1`) and a CRC-aided successive-cancellation-list decoder.
//!
//! The DCI/PBCH polar code of `phy/polar.rs` (WP-04) is not reused: it is a different profile and
//! its tables are private. The reliability sequence, interleaver pattern and sub-block pattern are
//! the tables of `tools/ref/38212_polar_tables.json` (extracted from the 38.212 text); `Q_1024`
//! and `P_SUB` are re-extracted into `polar_tables.rs` by `tools/ref/gen_polar_rs.py`.

use super::polar_tables::{P_SUB, Q_1024};

pub const N_MAX: usize = 10;
pub const N_MIN: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolarGeometry {
    pub n: usize,
    pub nn: usize,
    /// information (incl. PC) positions, ascending bit index
    pub info: Vec<bool>,
    pub pc: Vec<bool>,
    pub e: usize,
    pub k: usize,
    pub n_pc: usize,
    pub j: Vec<usize>,
}

fn ceil_log2(x: usize) -> usize {
    let mut n = 0;
    while (1usize << n) < x {
        n += 1;
    }
    n
}

/// Number of PC bits per 38.212 6.3.1.3.1 for `K_r` information bits (incl. CRC) and `E_r`.
pub fn pc_params(k: usize, e: usize) -> (usize, usize) {
    if (18..=25).contains(&k) {
        (3, if e + 3 > k + 192 { 1 } else { 0 })
    } else {
        (0, 0)
    }
}

/// Code geometry: `N`, `Q_I^N`, `Q_PC^N`, sub-block permutation `J`.
pub fn geometry(k: usize, e: usize) -> PolarGeometry {
    let (n_pc, n_pc_wm) = pc_params(k, e);
    // 5.3.1: n
    let e_log = ceil_log2(e);
    let n1 = if (e as f64) <= 1.125 * (1usize << (e_log - 1)) as f64 && (k as f64) / (e as f64) < 9.0 / 16.0 {
        e_log - 1
    } else {
        e_log
    };
    let n2 = ceil_log2(8 * k);
    let n = n1.min(n2).min(N_MAX).max(N_MIN);
    let nn = 1usize << n;
    // J(n): sub-block interleaver 5.4.1.1
    let j: Vec<usize> = (0..nn)
        .map(|i| {
            let sb = 32 * i / nn;
            P_SUB[sb] as usize * (nn / 32) + i % (nn / 32)
        })
        .collect();
    // Q^N_0: Q^1024 entries below N, ascending reliability
    let q: Vec<usize> = Q_1024.iter().map(|&x| x as usize).filter(|&x| x < nn).collect();
    // Q_F,tmp (5.4.1.1)
    let mut f_tmp = vec![false; nn];
    if e < nn {
        if (k as f64) / (e as f64) <= 7.0 / 16.0 {
            for i in 0..nn - e {
                f_tmp[j[i]] = true;
            }
            let upto = if 4 * e >= 3 * nn {
                // ceil(3N/4 - E/2) - 1
                (3.0 * nn as f64 / 4.0 - e as f64 / 2.0).ceil() as usize
            } else {
                (9.0 * nn as f64 / 16.0 - e as f64 / 4.0).ceil() as usize
            };
            for x in f_tmp.iter_mut().take(upto) {
                *x = true;
            }
        } else {
            for i in e..nn {
                f_tmp[j[i]] = true;
            }
        }
    }
    let cand: Vec<usize> = q.iter().copied().filter(|&x| !f_tmp[x]).collect();
    let n_info = k + n_pc;
    assert!(cand.len() >= n_info, "K + nPC > E not allowed");
    let sel: Vec<usize> = cand[cand.len() - n_info..].to_vec(); // most reliable (ascending reliability order kept)
    let mut info = vec![false; nn];
    for &x in &sel {
        info[x] = true;
    }
    // PC positions (5.3.1.2)
    let mut pc = vec![false; nn];
    if n_pc > 0 {
        // least reliable first
        for &x in sel.iter().take(n_pc - n_pc_wm) {
            pc[x] = true;
        }
        if n_pc_wm > 0 {
            // (|Q_I| - nPC) most reliable indices of Q_I
            let tilde: Vec<usize> = sel[n_pc..].to_vec();
            let min_w = tilde.iter().map(|&x| (x as u32).count_ones()).min().unwrap();
            // among minimum row weight (weight 2^popcount) choose the highest reliability
            let mut cnt = n_pc_wm;
            for &x in tilde.iter().rev() {
                if (x as u32).count_ones() == min_w && cnt > 0 {
                    pc[x] = true;
                    cnt -= 1;
                }
            }
        }
    }
    PolarGeometry { n, nn, info, pc, e, k, n_pc, j }
}

fn transform(u: &mut [u8]) {
    let n = u.len();
    let mut h = 1;
    while h < n {
        for i in (0..n).step_by(2 * h) {
            for t in i..i + h {
                u[t] ^= u[t + h];
            }
        }
        h *= 2;
    }
}

/// Polar encode `c` (K bits) and rate match to `e` bits (5.3.1.2 + 5.4.1, `I_BIL = 1`).
pub fn encode(c: &[u8], e: usize) -> Vec<u8> {
    let g = geometry(c.len(), e);
    let mut u = vec![0u8; g.nn];
    let mut y = [0u8; 5];
    let mut kk = 0;
    for n in 0..g.nn {
        let t = y[0];
        y.copy_within(1..5, 0);
        y[4] = t;
        if g.info[n] {
            if g.pc[n] {
                u[n] = y[0];
            } else {
                u[n] = c[kk];
                kk += 1;
                y[0] ^= u[n];
            }
        }
    }
    transform(&mut u);
    // sub-block interleave
    let yv: Vec<u8> = (0..g.nn).map(|i| u[g.j[i]]).collect();
    // bit selection
    let ev: Vec<u8> = if e >= g.nn {
        (0..e).map(|i| yv[i % g.nn]).collect()
    } else if (g.k as f64) / (e as f64) <= 7.0 / 16.0 {
        (0..e).map(|i| yv[i + g.nn - e]).collect()
    } else {
        yv[..e].to_vec()
    };
    bil_interleave(&ev)
}

fn tri_t(e: usize) -> usize {
    let mut t = 0;
    while t * (t + 1) / 2 < e {
        t += 1;
    }
    t
}

fn bil_interleave<T: Copy>(e: &[T]) -> Vec<T> {
    let n = e.len();
    let t = tri_t(n);
    // v[i][j] written row by row (j < t - i), read column by column
    let mut pos = vec![vec![usize::MAX; t]; t];
    let mut k = 0;
    for i in 0..t {
        for j in 0..t - i {
            if k < n {
                pos[i][j] = k;
            }
            k += 1;
        }
    }
    let mut out = Vec::with_capacity(n);
    for j in 0..t {
        for i in 0..t - j {
            if pos[i][j] != usize::MAX {
                out.push(e[pos[i][j]]);
            }
        }
    }
    out
}

fn bil_deinterleave<T: Copy + Default>(f: &[T]) -> Vec<T> {
    let n = f.len();
    let idx: Vec<usize> = (0..n).collect();
    let perm = bil_interleave(&idx); // perm[out_pos] = in_pos
    let mut e = vec![T::default(); n];
    for (o, &i) in perm.iter().enumerate() {
        e[i] = f[o];
    }
    e
}

/// Undo the rate matching: LLRs (positive = bit 0) of the rate-matched sequence to the `N`
/// coded-bit LLRs `d`. Punctured bits get LLR 0, shortened bits a large positive LLR.
pub fn rate_recover(llr: &[f64], g: &PolarGeometry) -> Vec<f64> {
    let e = llr.len();
    let ev = bil_deinterleave(llr);
    let mut yv = vec![0.0f64; g.nn];
    if e >= g.nn {
        for (i, &v) in ev.iter().enumerate() {
            yv[i % g.nn] += v;
        }
    } else if (g.k as f64) / (e as f64) <= 7.0 / 16.0 {
        for (i, &v) in ev.iter().enumerate() {
            yv[i + g.nn - e] = v;
        }
    } else {
        yv[..e].copy_from_slice(&ev);
        for x in yv.iter_mut().skip(e) {
            *x = 1e4;
        }
    }
    let mut d = vec![0.0f64; g.nn];
    for i in 0..g.nn {
        d[g.j[i]] = yv[i];
    }
    d
}

struct Path {
    pm: f64,
    llr: Vec<f64>, // layers concatenated: layer l at offset off[l], length N>>l
    c: Vec<[u8; 2]>,
    u: Vec<u8>,
    y: [u8; 5],
}

fn f_fn(a: f64, b: f64) -> f64 {
    let m = a.abs().min(b.abs());
    if (a < 0.0) != (b < 0.0) {
        -m
    } else {
        m
    }
}

struct Layout {
    off: Vec<usize>,
    n: usize,
    nn: usize,
}

impl Layout {
    fn new(n: usize) -> Self {
        let nn = 1usize << n;
        let mut off = Vec::new();
        let mut o = 0;
        for l in 0..=n {
            off.push(o);
            o += nn >> l;
        }
        Layout { off, n, nn }
    }
    fn total(&self) -> usize {
        self.off[self.n] + 1
    }
}

fn calc_llr(p: &mut Path, ly: &Layout, lam: usize, phi: usize) {
    if lam == 0 {
        return;
    }
    let psi = phi >> 1;
    if phi % 2 == 0 {
        calc_llr(p, ly, lam - 1, psi);
    }
    let size = ly.nn >> lam;
    let po = ly.off[lam - 1];
    let co = ly.off[lam];
    for b in 0..size {
        let a = p.llr[po + b];
        let bb = p.llr[po + b + size];
        p.llr[co + b] = if phi % 2 == 0 {
            f_fn(a, bb)
        } else {
            let u = p.c[co + b][0];
            bb + if u == 0 { a } else { -a }
        };
    }
}

fn update_c(p: &mut Path, ly: &Layout, lam: usize, phi: usize) {
    let psi = phi >> 1;
    let size = ly.nn >> lam;
    let po = ly.off[lam - 1];
    let co = ly.off[lam];
    for b in 0..size {
        let l = p.c[co + b][0];
        let r = p.c[co + b][1];
        p.c[po + b][psi % 2] = l ^ r;
        p.c[po + b + size][psi % 2] = r;
    }
    if psi % 2 == 1 && lam - 1 > 0 {
        update_c(p, ly, lam - 1, psi);
    }
}

/// CRC-aided SCL: returns candidate information vectors `c` (K bits) in ascending path metric.
pub fn decode_list(llr_rm: &[f64], k: usize, list: usize) -> Vec<Vec<u8>> {
    let e = llr_rm.len();
    let g = geometry(k, e);
    let d = rate_recover(llr_rm, &g);
    let ly = Layout::new(g.n);
    let mut init = Path {
        pm: 0.0,
        llr: vec![0.0; ly.total()],
        c: vec![[0, 0]; ly.total()],
        u: vec![0; g.nn],
        y: [0; 5],
    };
    init.llr[..g.nn].copy_from_slice(&d);
    let mut paths = vec![init];
    for i in 0..g.nn {
        for p in paths.iter_mut() {
            let t = p.y[0];
            p.y.copy_within(1..5, 0);
            p.y[4] = t;
            calc_llr(p, &ly, g.n, i);
        }
        let leaf = ly.off[g.n];
        if !g.info[i] {
            for p in paths.iter_mut() {
                let l = p.llr[leaf];
                if l < 0.0 {
                    p.pm += -l;
                }
                p.u[i] = 0;
                p.c[leaf][i % 2] = 0;
            }
        } else if g.pc[i] {
            for p in paths.iter_mut() {
                let l = p.llr[leaf];
                let bit = p.y[0];
                if (l < 0.0) != (bit == 1) {
                    p.pm += l.abs();
                }
                p.u[i] = bit;
                p.c[leaf][i % 2] = bit;
            }
        } else {
            let mut cand: Vec<(f64, usize, u8)> = Vec::with_capacity(paths.len() * 2);
            for (pi, p) in paths.iter().enumerate() {
                let l = p.llr[leaf];
                let hard = (l < 0.0) as u8;
                for bit in 0..2u8 {
                    let pen = if bit != hard { l.abs() } else { 0.0 };
                    cand.push((p.pm + pen, pi, bit));
                }
            }
            cand.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
            cand.truncate(list);
            let mut uses = vec![0usize; paths.len()];
            for c in &cand {
                uses[c.1] += 1;
            }
            let mut old: Vec<Option<Path>> = paths.into_iter().map(Some).collect();
            let mut newp: Vec<Path> = Vec::with_capacity(cand.len());
            let mut remaining = uses.clone();
            for (pm, pi, bit) in cand {
                remaining[pi] -= 1;
                let mut p = if remaining[pi] == 0 {
                    old[pi].take().unwrap()
                } else {
                    let o = old[pi].as_ref().unwrap();
                    Path { pm: o.pm, llr: o.llr.clone(), c: o.c.clone(), u: o.u.clone(), y: o.y }
                };
                p.pm = pm;
                p.u[i] = bit;
                p.c[leaf][i % 2] = bit;
                p.y[0] ^= bit;
                newp.push(p);
            }
            paths = newp;
        }
        if i % 2 == 1 {
            for p in paths.iter_mut() {
                update_c(p, &ly, g.n, i);
            }
        }
    }
    paths.sort_by(|a, b| a.pm.partial_cmp(&b.pm).unwrap());
    paths
        .into_iter()
        .map(|p| {
            let mut c = Vec::with_capacity(k);
            for n in 0..g.nn {
                if g.info[n] && !g.pc[n] {
                    c.push(p.u[n]);
                }
            }
            c
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geometry_pc_counts() {
        let g = geometry(20, 100);
        assert_eq!(g.n_pc, 3);
        assert_eq!(g.pc.iter().filter(|&&x| x).count(), 3);
        assert_eq!(g.info.iter().filter(|&&x| x).count(), 23);
        let g = geometry(40, 100);
        assert_eq!(g.n_pc, 0);
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
