//! PUCCH (TS 38.211 6.3.2, 38.212 6.3.1, 38.213 9.2) and the common uplink-control building
//! blocks of WP-10. Everything works on a frequency-domain [`grid::UlGrid`].

pub mod cx;
pub mod format0;
pub mod grid;
pub mod seq;
pub mod tables;
pub mod common;
pub mod f0;
pub mod f1;
pub mod f2;
pub mod f34;
#[cfg(test)]
mod link_tests;
#[cfg(test)]
mod vector_tests;
pub mod resource;
pub mod codebook;
pub mod uci_tx;
