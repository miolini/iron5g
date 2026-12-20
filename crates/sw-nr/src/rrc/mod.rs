//! RRC (TS 38.331 V19.4.0) generic UPER engine and message/IE library (WP-03).
//! `no_std` + `alloc`: usable by the UE modem firmware.
//!
//! * [`engine`]: table-driven UPER encoder/decoder/fuzz generator.
//! * schema modules (`ies_*`, `messages`, `sibs`): `static` [`engine::Ty`]
//!   tables transcribed from TS 38.331 clause 6 / Annex A.
//! * `oracle` (tests only): tshark `nr-rrc` cross-check harness.

/// Schema-definition macros (statics built from const constructors).
#[macro_use]
mod macros {
    macro_rules! int {
        ($n:ident, $lo:expr, $hi:expr) => {
            pub static $n: Ty = Ty::Int { lo: $lo, hi: $hi, ext: false };
        };
    }
    macro_rules! bits {
        ($n:ident, $lo:expr, $hi:expr) => {
            pub static $n: Ty = Ty::Bits(sz($lo, $hi));
        };
        ($n:ident, $fix:expr) => {
            pub static $n: Ty = Ty::Bits(fixed($fix));
        };
    }
    /// ENUMERATED: `en!(N, ["a","b"])`, extensible: `en!(N, ["a"], ext ["x"])`
    /// (extensible without additions: `en!(N, ["a"], ext [])`).
    macro_rules! en {
        ($n:ident, [$($x:literal),* $(,)?]) => {
            pub static $n: Ty = Ty::Enum(&EnumDef { names: &[$($x),*], root: <[&str]>::len(&[$($x),*]) as u32, ext: false });
        };
        ($n:ident, [$($x:literal),* $(,)?], ext [$($y:literal),* $(,)?]) => {
            pub static $n: Ty = Ty::Enum(&EnumDef { names: &[$($x,)* $($y),*], root: <[&str]>::len(&[$($x),*]) as u32, ext: true });
        };
    }
    macro_rules! seq {
        ($n:ident { $($f:expr),* $(,)? }) => {
            pub static $n: Ty = Ty::Seq(&SeqDef { ext: false, root: &[$($f),*], adds: &[] });
        };
        ($n:ident ext { $($f:expr),* $(,)? }) => {
            pub static $n: Ty = Ty::Seq(&SeqDef { ext: true, root: &[$($f),*], adds: &[] });
        };
        ($n:ident ext { $($f:expr),* $(,)? } adds { $($a:expr),* $(,)? }) => {
            pub static $n: Ty = Ty::Seq(&SeqDef { ext: true, root: &[$($f),*], adds: &[$($a),*] });
        };
    }
    macro_rules! choice {
        ($n:ident { $($a:expr),* $(,)? }) => {
            pub static $n: Ty = Ty::Choice(&ChoiceDef { ext: false, root: <[()]>::len(&[$(choice!(@u $a)),*]) as u32, alts: &[$($a),*] });
        };
        ($n:ident ext { $($a:expr),* $(,)? } adds { $($b:expr),* $(,)? }) => {
            pub static $n: Ty = Ty::Choice(&ChoiceDef { ext: true, root: <[()]>::len(&[$(choice!(@u $a)),*]) as u32, alts: &[$($a,)* $($b),*] });
        };
        (@u $a:expr) => { () };
    }
    macro_rules! list {
        ($n:ident, $lo:expr, $hi:expr, $e:expr) => {
            pub static $n: Ty = Ty::SeqOf { sz: sz($lo, $hi), elem: $e };
        };
    }
    /// `SetupRelease { T }`.
    macro_rules! setuprel {
        ($n:ident, $t:expr) => {
            pub static $n: Ty = Ty::Choice(&ChoiceDef {
                ext: false,
                root: 2,
                alts: &[("release", &super::ies_common::NULL), ("setup", $t)],
            });
        };
    }
}

pub mod engine;
pub mod ies_bwp;
pub mod ies_cell;
pub mod ies_dedicated;
pub mod ies_common;
pub mod ies_meas;
pub mod ies_ntn;
pub mod ntn;
pub mod messages;
pub mod sibs;
pub mod ue_cap;
#[cfg(test)]
pub(crate) mod oracle;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod ue_cap_tests;
#[cfg(all(test, feature = "std"))]
mod legacy_tests;
#[cfg(test)]
mod ntn_tests;
