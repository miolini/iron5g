//! 3GPP Release 19 UAS / UAV Aerial Vehicles (TS 23.256 / TS 38.331 Rel-19).
//!
//! * Altitude-triggered RRC measurement events `H1` (above threshold) and `H2` (below threshold)
//! * Flight-path waypoint reporting
//! * PC5 Remote ID / Detect-and-Avoid (DAA) broadcast frame codec

#[allow(unused_imports)]
use crate::prelude::*;

/// Altitude-triggered RRC measurement events (TS 38.331 §5.5.4.15a / §5.5.4.15b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AerialEvent {
    /// Event H1: UAV height rises above `h1_threshold_m + hysteresis_m`.
    H1AboveThreshold,
    /// Event H2: UAV height drops below `h2_threshold_m - hysteresis_m`.
    H2BelowThreshold,
}

#[derive(Debug, Clone)]
pub struct AerialMeasController {
    pub h1_threshold_m: f64,
    pub h2_threshold_m: f64,
    pub hysteresis_m: f64,
    pub airborne: bool,
}

impl AerialMeasController {
    pub fn new(h1_threshold_m: f64, h2_threshold_m: f64, hysteresis_m: f64) -> Self {
        Self { h1_threshold_m, h2_threshold_m, hysteresis_m, airborne: false }
    }

    pub fn evaluate_altitude(&mut self, alt_m: f64) -> Option<AerialEvent> {
        if !self.airborne && alt_m > self.h1_threshold_m + self.hysteresis_m {
            self.airborne = true;
            Some(AerialEvent::H1AboveThreshold)
        } else if self.airborne && alt_m < self.h2_threshold_m - self.hysteresis_m {
            self.airborne = false;
            Some(AerialEvent::H2BelowThreshold)
        } else {
            None
        }
    }
}

/// PC5 Remote ID + Detect-and-Avoid (DAA) broadcast message (TS 23.256 Rel-19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteIdBroadcast {
    pub caa_uav_id: String,
    pub lat_e6: i32,
    pub lon_e6: i32,
    pub alt_m: i32,
    pub speed_cm_s: u16,
    pub heading_deg: u16,
}

impl RemoteIdBroadcast {
    pub fn encode(&self) -> Vec<u8> {
        let id_b = self.caa_uav_id.as_bytes();
        let mut out = Vec::with_capacity(17 + id_b.len());
        out.push(id_b.len().min(64) as u8);
        out.extend_from_slice(&id_b[..id_b.len().min(64)]);
        out.extend_from_slice(&self.lat_e6.to_be_bytes());
        out.extend_from_slice(&self.lon_e6.to_be_bytes());
        out.extend_from_slice(&self.alt_m.to_be_bytes());
        out.extend_from_slice(&self.speed_cm_s.to_be_bytes());
        out.extend_from_slice(&self.heading_deg.to_be_bytes());
        out
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        let len = usize::from(*b.first()?);
        if b.len() < 1 + len + 16 {
            return None;
        }
        let caa_uav_id = core::str::from_utf8(&b[1..1 + len]).ok()?.into();
        let o = 1 + len;
        Some(Self {
            caa_uav_id,
            lat_e6: i32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]),
            lon_e6: i32::from_be_bytes([b[o + 4], b[o + 5], b[o + 6], b[o + 7]]),
            alt_m: i32::from_be_bytes([b[o + 8], b[o + 9], b[o + 10], b[o + 11]]),
            speed_cm_s: u16::from_be_bytes([b[o + 12], b[o + 13]]),
            heading_deg: u16::from_be_bytes([b[o + 14], b[o + 15]]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uas_h1_h2_events_and_remote_id_round_trip() {
        let mut ctl = AerialMeasController::new(50.0, 40.0, 2.0);
        assert_eq!(ctl.evaluate_altitude(51.0), None);
        assert_eq!(ctl.evaluate_altitude(55.0), Some(AerialEvent::H1AboveThreshold));
        assert_eq!(ctl.evaluate_altitude(39.0), None);
        assert_eq!(ctl.evaluate_altitude(35.0), Some(AerialEvent::H2BelowThreshold));

        let msg = RemoteIdBroadcast {
            caa_uav_id: "FAA-SW-001".into(),
            lat_e6: 32_959_500,
            lon_e6: -117_265_300,
            alt_m: 120,
            speed_cm_s: 1500,
            heading_deg: 270,
        };
        assert_eq!(RemoteIdBroadcast::decode(&msg.encode()).unwrap(), msg);
    }
}
