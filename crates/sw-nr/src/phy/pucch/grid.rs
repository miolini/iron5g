//! A frequency-domain slot grid for the uplink control channels and reference signals.
//!
//! Subcarrier `k` is counted from subcarrier 0 of common resource block 0 (the reference
//! point of TS 38.211 6.3.2.5.3 / 7.4.1.5.3), `l` is the OFDM symbol in the slot.

use super::cx::Cx;
use crate::phy::pdsch_link::Rng;

pub const SYMBOLS: usize = 14;

#[derive(Debug, Clone, PartialEq)]
pub struct UlGrid {
    pub n_sc: usize,
    pub sym: Vec<Vec<Cx>>,
}

impl UlGrid {
    pub fn new(n_rb: usize) -> Self {
        UlGrid {
            n_sc: n_rb * 12,
            sym: vec![vec![Cx::ZERO; n_rb * 12]; SYMBOLS],
        }
    }
    pub fn n_rb(&self) -> usize {
        self.n_sc / 12
    }
    pub fn at(&self, l: usize, k: usize) -> Cx {
        self.sym[l][k]
    }
    pub fn put(&mut self, l: usize, k: usize, v: Cx) {
        self.sym[l][k] = v;
    }
    /// Add the contents of `other` (superposition of two transmitters).
    pub fn superpose(&mut self, other: &UlGrid) {
        for l in 0..SYMBOLS {
            for k in 0..self.n_sc {
                self.sym[l][k] += other.sym[l][k];
            }
        }
    }
    /// Multiply every RE by `h(l, k)` (a channel).
    pub fn apply_channel(&mut self, h: impl Fn(usize, usize) -> Cx) {
        for l in 0..SYMBOLS {
            for k in 0..self.n_sc {
                self.sym[l][k] = self.sym[l][k] * h(l, k);
            }
        }
    }
    /// Add circular complex Gaussian noise of variance `nvar` per RE.
    pub fn add_noise(&mut self, nvar: f64, rng: &mut Rng) {
        let sd = (nvar / 2.0).sqrt();
        for l in 0..SYMBOLS {
            for k in 0..self.n_sc {
                self.sym[l][k] += Cx::new(sd * rng.gauss(), sd * rng.gauss());
            }
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use num_traits::Float as _;
