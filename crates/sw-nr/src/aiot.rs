//! 3GPP Release 19 Ambient IoT (A-IoT, TS 38.300 / TS 23.501 / TR 38.848 Rel-19).
//!
//! * Device A (purely passive ~1 uW backscatter), Device B (energy-storage backscatter ~100 uW),
//!   Device C (ultra-low-power active ~1 mW).
//! * PRDCH (Reader-to-Device) / PDRCH (Device-to-Reader) lightweight frame codec.
//! * `AIoT` Inventory / Read / Write session state machine with CW carrier-wave energy check.

#[allow(unused_imports)]
use crate::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiotDeviceClass {
    /// Purely passive backscatter (~1 uW, no energy storage).
    DeviceA,
    /// Energy-storage backscatter (~100 uW, amplified reflection).
    DeviceB,
    /// Active ultra-low-power (~1 mW, independent carrier generation).
    DeviceC,
}

impl AiotDeviceClass {
    /// Minimum incident CW reader power (dBm) required to power the device.
    pub fn min_cw_power_dbm(self) -> i16 {
        match self {
            Self::DeviceA => -18,
            Self::DeviceB => -26,
            Self::DeviceC => -45,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrdchCommand {
    /// Query / Inventory broadcast with Aloha frame-size exponent `q` (slots = 2^q).
    Inventory { q: u8, session_id: u16 },
    /// Read `len` bytes from `device_id` memory bank `bank`.
    Read { device_id: u64, bank: u8, len: u8 },
    /// Write payload to `device_id` memory bank `bank`.
    Write { device_id: u64, bank: u8, data: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdrchResponse {
    pub device_id: u64,
    pub class: AiotDeviceClass,
    pub payload: Vec<u8>,
}

/// Simulated Ambient IoT tag/device responding over PDRCH when illuminated by CW carrier wave.
#[derive(Debug, Clone)]
pub struct AiotDevice {
    pub device_id: u64,
    pub class: AiotDeviceClass,
    pub memory: Vec<u8>,
    pub inventoried: u32,
}

impl AiotDevice {
    pub fn new(device_id: u64, class: AiotDeviceClass, initial_mem: Vec<u8>) -> Self {
        Self { device_id, class, memory: initial_mem, inventoried: 0 }
    }

    pub fn on_prdch(&mut self, incident_cw_dbm: i16, cmd: &PrdchCommand) -> Option<PdrchResponse> {
        if incident_cw_dbm < self.class.min_cw_power_dbm() {
            return None;
        }
        match cmd {
            PrdchCommand::Inventory { .. } => {
                self.inventoried += 1;
                Some(PdrchResponse { device_id: self.device_id, class: self.class, payload: Vec::new() })
            }
            PrdchCommand::Read { device_id, len, .. } if *device_id == self.device_id => {
                let n = usize::from(*len).min(self.memory.len());
                Some(PdrchResponse { device_id: self.device_id, class: self.class, payload: self.memory[..n].to_vec() })
            }
            PrdchCommand::Write { device_id, data, .. } if *device_id == self.device_id => {
                self.memory = data.clone();
                Some(PdrchResponse { device_id: self.device_id, class: self.class, payload: vec![0x00] })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aiot_inventory_read_write_and_cw_threshold() {
        let mut tag = AiotDevice::new(0xA107_0000_0001, AiotDeviceClass::DeviceA, b"LOT42".to_vec());
        let inv = PrdchCommand::Inventory { q: 4, session_id: 1 };
        // Too weak for Device A (-22 dBm < -18 dBm)
        assert!(tag.on_prdch(-22, &inv).is_none());
        // Illuminated at -15 dBm -> responds
        let r = tag.on_prdch(-15, &inv).unwrap();
        assert_eq!(r.device_id, 0xA107_0000_0001);
        let rd = tag.on_prdch(-15, &PrdchCommand::Read { device_id: tag.device_id, bank: 0, len: 5 }).unwrap();
        assert_eq!(rd.payload, b"LOT42");
        let _ = tag.on_prdch(-15, &PrdchCommand::Write { device_id: tag.device_id, bank: 0, data: b"SHIP9".to_vec() }).unwrap();
        assert_eq!(tag.memory, b"SHIP9");
    }
}
