//! fw.shm framing of several PDU sessions between the modem firmware and its module host (docs/m2d.md 11.4), `no_std`.
//!
//! The VMM's modem device forwards only tags 6 (data) and 9 (SMS) down on the DATA window, so host -> firmware session
//! records are in-band in tag 6, told apart from a PSI 1 IP packet by the first byte (an IP packet starts with version
//! nibble 4 or 6). Firmware -> host records use their own tags (the firmware sets TX_TAG).
//!
//! ```text
//!  host -> fw, tag 6: 0x4_/0x6_ ...                               IP packet of PSI 1
//!                     0x01 psi | IP packet                        IP packet of PSI psi
//!                     0x02 op psi type sst sdflag sd[3] n dnn[n]  session request (op 1 establish, 2 release)
//!  fw -> host, tag 5: IP packet of PSI 1;  tag 10: psi | IP packet;  tag 11: psi state cause n address[n]
//! ```

#[allow(unused_imports)]
use crate::prelude::*;

use crate::nas_ie::Snssai;
use crate::nas_proc::sm::{pdu_session_type_from, PduState};
use crate::nas_session::PduSessionType;
use crate::ue_modem::{SessionInfo, SessionProfile};

/// fw -> host: IP packet of PSI >= 2, `psi | packet`.
pub const TAG_PDU_DATA_TO_HOST: u32 = 10;
/// fw -> host: session state record.
pub const TAG_PDU_STATE: u32 = 11;
/// In-band marker (tag 6) of a data record for PSI `psi`.
pub const MARK_DATA: u8 = 0x01;
/// In-band marker (tag 6) of a session request.
pub const MARK_CTL: u8 = 0x02;
pub const OP_ESTABLISH: u8 = 1;
pub const OP_RELEASE: u8 = 2;

/// Session state codes of [`TAG_PDU_STATE`].
pub const ST_INACTIVE: u8 = 0;
pub const ST_PENDING: u8 = 1;
pub const ST_ACTIVE: u8 = 2;
pub const ST_REJECTED: u8 = 3;

/// A host -> firmware record of tag 6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Down<'a> {
    Data { psi: u8, ip: &'a [u8] },
    Establish { psi: u8, profile: SessionProfile },
    Release { psi: u8 },
}

/// Data record for PSI `psi` (PSI 1 = the bare packet, as single-session firmware expects).
pub fn encode_data_down(psi: u8, ip: &[u8]) -> Vec<u8> {
    if psi == 1 {
        return ip.to_vec();
    }
    let mut v = Vec::with_capacity(ip.len() + 2);
    v.extend_from_slice(&[MARK_DATA, psi]);
    v.extend_from_slice(ip);
    v
}

pub fn encode_establish(psi: u8, p: &SessionProfile) -> Vec<u8> {
    let sd = p.snssai.sd;
    let mut v = vec![MARK_CTL, OP_ESTABLISH, psi, p.session_type as u8, p.snssai.sst, u8::from(sd.is_some())];
    v.extend_from_slice(&sd.unwrap_or([0; 3]));
    let dnn = p.dnn.as_bytes();
    v.push(dnn.len().min(100) as u8);
    v.extend_from_slice(&dnn[..dnn.len().min(100)]);
    v
}

pub fn encode_release(psi: u8) -> Vec<u8> {
    vec![MARK_CTL, OP_RELEASE, psi, 0, 0, 0, 0, 0, 0, 0]
}

/// Parse a tag 6 record. `None` = malformed.
pub fn decode_down(b: &[u8]) -> Option<Down<'_>> {
    match *b.first()? {
        x if x >> 4 == 4 || x >> 4 == 6 => Some(Down::Data { psi: 1, ip: b }),
        MARK_DATA if b.len() > 2 => Some(Down::Data { psi: b[1], ip: &b[2..] }),
        MARK_CTL if b.len() >= 10 => {
            let psi = b[2];
            match b[1] {
                OP_RELEASE => Some(Down::Release { psi }),
                OP_ESTABLISH => {
                    let n = usize::from(b[9]);
                    let dnn = core::str::from_utf8(b.get(10..10 + n)?).ok()?;
                    let sd = (b[5] != 0).then(|| [b[6], b[7], b[8]]);
                    let profile = SessionProfile {
                        dnn: String::from(dnn),
                        snssai: Snssai { sst: b[4], sd, mapped_sst: None, mapped_sd: None },
                        session_type: pdu_session_type_from(b[3])?,
                        ssc_mode: None,
                        always_on: false,
                        requested_nssai: Vec::new(),
                    };
                    Some(Down::Establish { psi, profile })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// A session state record (fw -> host, [`TAG_PDU_STATE`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub psi: u8,
    pub state: u8,
    pub cause: u8,
    /// PDU address IE value (TS 24.501 9.11.4.10), type octet first; empty when not active.
    pub address: Vec<u8>,
}

impl State {
    /// The record for one session as the modem sees it: active only with its DRB; inactive with a cause = rejected.
    pub fn of(s: &SessionInfo) -> State {
        let state = match s.state {
            PduState::Active | PduState::ModificationPending if s.drb => ST_ACTIVE,
            PduState::Active | PduState::ModificationPending | PduState::ActivePending => ST_PENDING,
            PduState::InactivePending => ST_PENDING,
            PduState::Inactive if s.cause != 0 => ST_REJECTED,
            PduState::Inactive => ST_INACTIVE,
        };
        let address = if state == ST_ACTIVE { s.address.clone() } else { Vec::new() };
        State { psi: s.id, state, cause: s.cause, address }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![self.psi, self.state, self.cause, self.address.len() as u8];
        v.extend_from_slice(&self.address);
        v
    }

    pub fn decode(b: &[u8]) -> Option<State> {
        let n = usize::from(*b.get(3)?);
        Some(State { psi: b[0], state: b[1], cause: b[2], address: b.get(4..4 + n)?.to_vec() })
    }
}

/// Firmware-side helper: emits a [`TAG_PDU_STATE`] record whenever a session's state record changes (PSI >= 2 and PSI 1).
#[derive(Default)]
pub struct StateReporter {
    last: alloc::collections::BTreeMap<u8, State>,
}

impl StateReporter {
    pub fn changes(&mut self, sessions: &[SessionInfo]) -> Vec<State> {
        let mut out = Vec::new();
        for s in sessions {
            let st = State::of(s);
            if self.last.get(&s.id) != Some(&st) {
                self.last.insert(s.id, st.clone());
                out.push(st);
            }
        }
        out
    }
}

/// Default session type of host-requested sessions (the handheld firmware's PDU sessions are IPv6, docs/m2d.md 7).
pub const DEFAULT_TYPE: PduSessionType = PduSessionType::Ipv6;

/// Second network slice of the handheld lab subscription (docs/m2d.md 11.4): SST 2 "URLLC" (TS 23.501 V19.9.0 table
/// 5.15.2.2-1), no SD. Lab value, not an operator's.
pub const SECOND_SLICE: (u8, Option<u32>) = (2, None);
/// DNN served on [`SECOND_SLICE`] (lab value).
pub const SECOND_SLICE_DNN: &str = "urllc";

/// Mission-critical slice of the handheld lab subscription (docs/mcptt.md 9, docs/core-network.md 17): push to talk (MCPTT
/// signalling and media) runs on its own PDU session in its own network slice. TS 23.501 V19.9.0 table 5.15.2.2-1 has no
/// mission-critical SST, so the slice is SST 2 (URLLC: the 5QI 65 / 69 MC flows are low-latency, Table 5.7.4-1) with the
/// operator SD `4d4358` ("MCX" in ASCII), distinct from [`SECOND_SLICE`] (SST 2 without SD). Lab values (DESIGN).
pub const MC_SLICE: (u8, Option<u32>) = (2, Some(0x4d_4358));
/// DNN of the mission-critical services (MCX, TS 23.280 / TS 23.289: the MC service UE uses a PDU session to the DNN of the MC
/// services; lab name `mcx`, served only on [`MC_SLICE`]).
pub const MC_DNN: &str = "mcx";

/// S-NSSAI for a host-requested DNN (lab stand-in for a URSP rule, TS 24.526: route selection descriptor with an S-NSSAI per
/// DNN): [`SECOND_SLICE_DNN`] on [`SECOND_SLICE`], [`MC_DNN`] on [`MC_SLICE`], every other DNN on SST 1 without SD.
pub fn snssai_for_dnn(dnn: &str) -> Snssai {
    if dnn.eq_ignore_ascii_case(SECOND_SLICE_DNN) {
        Snssai::new(SECOND_SLICE.0, SECOND_SLICE.1)
    } else if dnn.eq_ignore_ascii_case(MC_DNN) {
        Snssai::new(MC_SLICE.0, MC_SLICE.1)
    } else {
        Snssai::new(1, None)
    }
}

/// The handheld firmware's session profile when the card has no module session profile EF: DNN `internet`, S-NSSAI SST 1,
/// IPv6, and as Requested NSSAI the Default Configured NSSAI of the handheld (TS 23.501 V19.9.0 5.15.4.1.1: pre-configured in
/// the UE, used until a serving PLMN sends a Configured NSSAI; TS 24.501 V19.8.0 4.6.2.3): SST 1, [`SECOND_SLICE`] and
/// [`MC_SLICE`] (lab values): one SIM, three slices.
pub fn handheld_profile() -> SessionProfile {
    SessionProfile {
        dnn: "internet".into(),
        snssai: Snssai::new(1, None),
        session_type: DEFAULT_TYPE,
        ssc_mode: None,
        always_on: false,
        requested_nssai: handheld_nssai(),
    }
}

/// The handheld's Default Configured NSSAI (see [`handheld_profile`]).
pub fn handheld_nssai() -> Vec<Snssai> {
    vec![Snssai::new(1, None), Snssai::new(SECOND_SLICE.0, SECOND_SLICE.1), Snssai::new(MC_SLICE.0, MC_SLICE.1)]
}

/// The session profile of the mission-critical PDU session (DNN [`MC_DNN`] on [`MC_SLICE`], IPv6).
pub fn mc_profile() -> SessionProfile {
    SessionProfile { dnn: MC_DNN.into(), snssai: Snssai::new(MC_SLICE.0, MC_SLICE.1), session_type: PduSessionType::Ipv6, ssc_mode: None, always_on: false, requested_nssai: vec![] }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_round_trip() {
        let ip6 = [0x60u8, 0, 0, 0, 0, 0, 59, 64];
        assert_eq!(encode_data_down(1, &ip6), ip6.to_vec());
        assert_eq!(decode_down(&encode_data_down(1, &ip6)), Some(Down::Data { psi: 1, ip: &ip6 }));
        let r = encode_data_down(3, &ip6);
        assert_eq!(decode_down(&r), Some(Down::Data { psi: 3, ip: &ip6 }));
        let p = SessionProfile { dnn: "ims".into(), snssai: Snssai::new(1, Some(0x00fa01)), session_type: PduSessionType::Ipv6, ssc_mode: None, always_on: false, requested_nssai: vec![] };
        assert_eq!(decode_down(&encode_establish(2, &p)), Some(Down::Establish { psi: 2, profile: p }));
        assert_eq!(decode_down(&encode_release(2)), Some(Down::Release { psi: 2 }));
        assert_eq!(decode_down(&[0x02, 1, 2]), None);
        let s = State { psi: 2, state: ST_ACTIVE, cause: 0, address: vec![2, 0, 0, 0, 0, 0, 0, 0, 0x11] };
        assert_eq!(State::decode(&s.encode()), Some(s));
    }
}
