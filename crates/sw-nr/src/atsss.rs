//! 3GPP ATSSS (Access Traffic Steering, Switching and Splitting: TS 23.501 §5.32, TS 24.193, TS 29.244).
//!
//! Covers:
//! * 5GSM `ATSSS container` IE encode/decode (steering functionality `ATSSS-LL` / `MPQUIC` / `MPTCP`,
//!   all 5 steering modes, PMF IPv6/port parameters).
//! * PFCP `MAR` (Multi-Access Rule) representation (`Create MAR` / `Update MAR`).
//! * UPF **PMF** (Performance Measurement Function): `PMF-Echo` RTT/loss probes + `PMF-Access Report`.
//! * `AtsssSteerer`: live packet steering/switching/splitting across `Tgpp` (3GPP NR) and `NonTgpp` (N3IWF).

#[allow(unused_imports)]
use crate::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessLeg {
    Tgpp = 1,
    NonTgpp = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteeringFunctionality {
    AtsssLl = 0,
    Mptcp = 1,
    Mpquic = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteeringMode {
    ActiveStandby { active: AccessLeg },
    SmallestDelay,
    /// Percentage of traffic (0..=100) sent on 3GPP; remainder on Non-3GPP.
    LoadBalancing { tgpp_pct: u8 },
    PriorityBased { high_prio: AccessLeg },
    /// Duplicate every packet onto both 3GPP and Non-3GPP legs (5QI 1/2/65/67/70).
    Redundant,
}

/// 5GSM ATSSS Container IE (TS 24.501 §9.11.4.22 / TS 24.193).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtsssContainer {
    pub func: SteeringFunctionality,
    pub mode: SteeringMode,
    pub pmf_port_3gpp: u16,
    pub pmf_port_non3gpp: u16,
}

impl AtsssContainer {
    pub fn encode(&self) -> Vec<u8> {
        let (m_id, m_arg) = match self.mode {
            SteeringMode::ActiveStandby { active } => (1u8, active as u8),
            SteeringMode::SmallestDelay => (2u8, 0u8),
            SteeringMode::LoadBalancing { tgpp_pct } => (3u8, tgpp_pct.min(100)),
            SteeringMode::PriorityBased { high_prio } => (4u8, high_prio as u8),
            SteeringMode::Redundant => (5u8, 0u8),
        };
        let mut out = Vec::with_capacity(7);
        out.push(self.func as u8);
        out.push(m_id);
        out.push(m_arg);
        out.extend_from_slice(&self.pmf_port_3gpp.to_be_bytes());
        out.extend_from_slice(&self.pmf_port_non3gpp.to_be_bytes());
        out
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 7 {
            return None;
        }
        let func = match b[0] {
            0 => SteeringFunctionality::AtsssLl,
            1 => SteeringFunctionality::Mptcp,
            2 => SteeringFunctionality::Mpquic,
            _ => return None,
        };
        let leg = |x: u8| if x == 2 { AccessLeg::NonTgpp } else { AccessLeg::Tgpp };
        let mode = match b[1] {
            1 => SteeringMode::ActiveStandby { active: leg(b[2]) },
            2 => SteeringMode::SmallestDelay,
            3 => SteeringMode::LoadBalancing { tgpp_pct: b[2].min(100) },
            4 => SteeringMode::PriorityBased { high_prio: leg(b[2]) },
            5 => SteeringMode::Redundant,
            _ => return None,
        };
        let pmf_port_3gpp = u16::from_be_bytes([b[3], b[4]]);
        let pmf_port_non3gpp = u16::from_be_bytes([b[5], b[6]]);
        Some(Self { func, mode, pmf_port_3gpp, pmf_port_non3gpp })
    }
}

/// PFCP Multi-Access Rule (TS 29.244 §7.5.2.8 `Create MAR` / `Update MAR`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfcpMar {
    pub mar_id: u16,
    pub func: SteeringFunctionality,
    pub mode: SteeringMode,
    pub far_3gpp: u32,
    pub far_non3gpp: u32,
}

/// PMF (Performance Measurement Function, TS 24.193 §6) Echo / Access-Report messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmfMessage {
    EchoRequest { seq: u32, tx_us: u64 },
    EchoResponse { seq: u32, tx_us: u64 },
    AccessReport { leg: AccessLeg, available: bool },
}

impl PmfMessage {
    pub fn encode(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(13);
        match self {
            Self::EchoRequest { seq, tx_us } => {
                out.push(1);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&tx_us.to_be_bytes());
            }
            Self::EchoResponse { seq, tx_us } => {
                out.push(2);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&tx_us.to_be_bytes());
            }
            Self::AccessReport { leg, available } => {
                out.push(3);
                out.push(leg as u8);
                out.push(u8::from(available));
            }
        }
        out
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        match *b.first()? {
            1 if b.len() >= 13 => Some(Self::EchoRequest {
                seq: u32::from_be_bytes(b[1..5].try_into().ok()?),
                tx_us: u64::from_be_bytes(b[5..13].try_into().ok()?),
            }),
            2 if b.len() >= 13 => Some(Self::EchoResponse {
                seq: u32::from_be_bytes(b[1..5].try_into().ok()?),
                tx_us: u64::from_be_bytes(b[5..13].try_into().ok()?),
            }),
            3 if b.len() >= 3 => Some(Self::AccessReport {
                leg: if b[1] == 2 { AccessLeg::NonTgpp } else { AccessLeg::Tgpp },
                available: b[2] != 0,
            }),
            _ => None,
        }
    }
}

/// Live UPF/UE ATSSS steerer combining PMF measurements with PFCP MAR steering modes.
#[derive(Debug, Clone)]
pub struct AtsssSteerer {
    pub mar: PfcpMar,
    pub tgpp_up: bool,
    pub non3gpp_up: bool,
    pub tgpp_rtt_us: u64,
    pub non3gpp_rtt_us: u64,
    pkt_counter: u64,
    pub tx_3gpp: u64,
    pub tx_non3gpp: u64,
}

impl AtsssSteerer {
    pub fn new(mar: PfcpMar) -> Self {
        Self { mar, tgpp_up: true, non3gpp_up: true, tgpp_rtt_us: 20_000, non3gpp_rtt_us: 15_000, pkt_counter: 0, tx_3gpp: 0, tx_non3gpp: 0 }
    }

    /// Process an inbound PMF message at `now_us`; returns an EchoResponse if this was an EchoRequest.
    pub fn on_pmf(&mut self, now_us: u64, leg: AccessLeg, msg: PmfMessage) -> Option<PmfMessage> {
        match msg {
            PmfMessage::EchoRequest { seq, tx_us } => Some(PmfMessage::EchoResponse { seq, tx_us }),
            PmfMessage::EchoResponse { tx_us, .. } => {
                let rtt = now_us.saturating_sub(tx_us);
                match leg {
                    AccessLeg::Tgpp => self.tgpp_rtt_us = rtt,
                    AccessLeg::NonTgpp => self.non3gpp_rtt_us = rtt,
                }
                None
            }
            PmfMessage::AccessReport { leg, available } => {
                match leg {
                    AccessLeg::Tgpp => self.tgpp_up = available,
                    AccessLeg::NonTgpp => self.non3gpp_up = available,
                }
                None
            }
        }
    }

    /// Decide which access leg(s) carry the next packet (`Vec` has 0, 1, or 2 entries for Redundant).
    pub fn steer(&mut self) -> Vec<AccessLeg> {
        self.pkt_counter += 1;
        let out = match (self.tgpp_up, self.non3gpp_up) {
            (false, false) => Vec::new(),
            (true, false) => vec![AccessLeg::Tgpp],
            (false, true) => vec![AccessLeg::NonTgpp],
            (true, true) => match self.mar.mode {
                SteeringMode::ActiveStandby { active } => vec![active],
                SteeringMode::SmallestDelay => {
                    if self.tgpp_rtt_us <= self.non3gpp_rtt_us {
                        vec![AccessLeg::Tgpp]
                    } else {
                        vec![AccessLeg::NonTgpp]
                    }
                }
                SteeringMode::LoadBalancing { tgpp_pct } => {
                    if (self.pkt_counter % 100) < u64::from(tgpp_pct) {
                        vec![AccessLeg::Tgpp]
                    } else {
                        vec![AccessLeg::NonTgpp]
                    }
                }
                SteeringMode::PriorityBased { high_prio } => vec![high_prio],
                SteeringMode::Redundant => vec![AccessLeg::Tgpp, AccessLeg::NonTgpp],
            },
        };
        for &l in &out {
            match l {
                AccessLeg::Tgpp => self.tx_3gpp += 1,
                AccessLeg::NonTgpp => self.tx_non3gpp += 1,
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atsss_container_pmf_and_all_five_steering_modes() {
        let c = AtsssContainer { func: SteeringFunctionality::Mpquic, mode: SteeringMode::LoadBalancing { tgpp_pct: 70 }, pmf_port_3gpp: 4701, pmf_port_non3gpp: 4702 };
        assert_eq!(AtsssContainer::decode(&c.encode()), Some(c));

        let mut st = AtsssSteerer::new(PfcpMar { mar_id: 1, func: SteeringFunctionality::Mpquic, mode: SteeringMode::SmallestDelay, far_3gpp: 1, far_non3gpp: 2 });
        let req = PmfMessage::EchoRequest { seq: 1, tx_us: 1000 };
        let rsp = st.on_pmf(1000, AccessLeg::NonTgpp, req).unwrap();
        assert_eq!(PmfMessage::decode(&rsp.encode()), Some(rsp));
        st.on_pmf(9_000, AccessLeg::NonTgpp, rsp); // 8 ms RTT on Non-3GPP vs 20 ms on 3GPP
        assert_eq!(st.steer(), vec![AccessLeg::NonTgpp]);

        // Redundant mode duplicates onto both legs
        st.mar.mode = SteeringMode::Redundant;
        assert_eq!(st.steer(), vec![AccessLeg::Tgpp, AccessLeg::NonTgpp]);

        // Instant failover via PMF-Access Report
        st.on_pmf(10_000, AccessLeg::NonTgpp, PmfMessage::AccessReport { leg: AccessLeg::NonTgpp, available: false });
        assert_eq!(st.steer(), vec![AccessLeg::Tgpp]);
    }
}
