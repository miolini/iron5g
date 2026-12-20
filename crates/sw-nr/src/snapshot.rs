//! Snapshot support for the trait-object seams of the RAN (docs/snapshots.md,
//! section 11): `Box<dyn CorePlane>` and `Box<dyn RadioPhy>`.
//!
//! A saved object is written as `u8 kind` + its derived `Snap` state. The
//! in-crate implementations (`InProcessPlane`, `SimPhy`, `OranPhy`) are known
//! here; implementations in other crates (`sw-fabric::FabricPlane`) register a
//! saver/loader pair with [`register_plane`].

use crate::core_plane::{CorePlane, InProcessPlane};
use crate::oran_phy::OranPhy;
use crate::radio_phy::RadioPhy;
use crate::sim_network::SimPhy;
use core::any::Any;
use std::sync::Mutex;
use sw_core::snap::{Reader, Snap, SnapError, SnapResult, Writer};

pub const PLANE_IN_PROCESS: u8 = 1;
pub const PLANE_FABRIC: u8 = 2;
pub const PHY_SIM: u8 = 1;
pub const PHY_ORAN: u8 = 2;

pub type PlaneSaver = fn(&dyn Any, &mut Writer) -> bool;
pub type PlaneLoader = fn(&mut Reader) -> SnapResult<Box<dyn CorePlane>>;

static PLANES: Mutex<Vec<(u8, PlaneSaver, PlaneLoader)>> = Mutex::new(Vec::new());

/// Register a `CorePlane` implementation that lives outside this crate.
pub fn register_plane(kind: u8, saver: PlaneSaver, loader: PlaneLoader) {
    let mut t = PLANES.lock().unwrap();
    if !t.iter().any(|e| e.0 == kind) {
        t.push((kind, saver, loader));
    }
}

fn in_process_saver(a: &dyn Any, w: &mut Writer) -> bool {
    match a.downcast_ref::<InProcessPlane>() {
        Some(p) => {
            p.save(w);
            true
        }
        None => false,
    }
}

fn in_process_loader(r: &mut Reader) -> SnapResult<Box<dyn CorePlane>> {
    Ok(Box::new(InProcessPlane::load(r)?))
}

/// `#[snap(with = "crate::snapshot::plane")]` for `Box<dyn CorePlane>`.
pub mod plane {
    use super::*;

    pub fn save(v: &Box<dyn CorePlane>, w: &mut Writer) {
        register_plane(PLANE_IN_PROCESS, in_process_saver, in_process_loader);
        let t = PLANES.lock().unwrap().clone();
        for (kind, saver, _) in t {
            let mut tmp = Writer::new();
            if saver(v.as_any(), &mut tmp) {
                w.u8(kind);
                w.raw(tmp.as_slice());
                return;
            }
        }
        w.u8(255); // unsupported implementation: load fails cleanly
    }

    pub fn load(r: &mut Reader) -> SnapResult<Box<dyn CorePlane>> {
        register_plane(PLANE_IN_PROCESS, in_process_saver, in_process_loader);
        let kind = r.u8()?;
        let t = PLANES.lock().unwrap().clone();
        match t.iter().find(|e| e.0 == kind) {
            Some((_, _, loader)) => loader(r),
            None => Err(SnapError::Mismatch(format!("core plane kind {kind} is not registered (fabric plane needs sw_fabric::register_snapshot())"))),
        }
    }
}

/// `#[snap(with = "crate::snapshot::phy")]` for `Box<dyn RadioPhy>`.
pub mod phy {
    use super::*;

    pub fn save(v: &Box<dyn RadioPhy>, w: &mut Writer) {
        if let Some(p) = v.as_any().downcast_ref::<SimPhy>() {
            w.u8(PHY_SIM);
            p.save(w);
        } else if let Some(p) = v.as_any().downcast_ref::<OranPhy>() {
            w.u8(PHY_ORAN);
            p.save(w);
        } else {
            w.u8(255);
        }
    }

    pub fn load(r: &mut Reader) -> SnapResult<Box<dyn RadioPhy>> {
        match r.u8()? {
            PHY_SIM => Ok(Box::new(SimPhy::load(r)?)),
            PHY_ORAN => Ok(Box::new(OranPhy::load(r)?)),
            x => Err(SnapError::Mismatch(format!("radio PHY kind {x} is not supported"))),
        }
    }
}
