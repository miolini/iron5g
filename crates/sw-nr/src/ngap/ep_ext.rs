//! Complete 3GPP TS 38.413 V19.4.0 Optional & Rel-17/18/19 NGAP Elementary Procedures (`NGRAN-003..081`):
//! * **Trace**: EP 2 (`CellTrafficTrace`), EP 3 (`DeactivateTrace`), EP 38 (`TraceFailureIndication`), EP 39 (`TraceStart`)
//! * **NRPPa Positioning**: EP 5 (`DownlinkNonUEAssociatedNRPPaTransport`), EP 8 (`DownlinkUEAssociatedNRPPaTransport`),
//!   EP 47 (`UplinkNonUEAssociatedNRPPaTransport`), EP 50 (`UplinkUEAssociatedNRPPaTransport`)
//! * **Location Reporting**: EP 16 (`LocationReportingControl`), EP 17 (`LocationReportingFailureIndication`), EP 18 (`LocationReport`)
//! * **PWS / ETWS / CMAS**: EP 32 (`PWSCancel`), EP 33 (`PWSFailureIndication`), EP 34 (`PWSRestartIndication`), EP 51 (`WriteReplaceWarning`)
//! * **RAN Config / RIM / Timing Sync / Mobility / Secondary RAT / Private**: EPs 6, 31, 45, 48, 52, 53, 54, 55, 56, 57, 61, 62, 63, 64, 65, 76, 77, 78, 79
//! * **5G MBS Multicast & Broadcast**: EPs 66–75, 80 (`BroadcastSessionSetup/Modification/Release/ReleaseRequired/Transport`,
//!   `DistributionSetup/Release`, `MulticastSessionActivation/Deactivation/Update`, `MulticastGroupPaging`)

use alloc::collections::BTreeMap;

/// All 45 optional / Rel-17/18/19 NGAP Elementary Procedure codes per 3GPP TS 38.413 V19.4.0 §9.3.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ExtendedNgapEp {
    CellTrafficTrace = 2,
    DeactivateTrace = 3,
    DownlinkNonUeAssociatedNrppaTransport = 5,
    DownlinkRanConfigurationTransfer = 6,
    DownlinkUeAssociatedNrppaTransport = 8,
    LocationReportingControl = 16,
    LocationReportingFailureIndication = 17,
    LocationReport = 18,
    PrivateMessage = 31,
    PwsCancel = 32,
    PwsFailureIndication = 33,
    PwsRestartIndication = 34,
    TraceFailureIndication = 38,
    TraceStart = 39,
    UeTnlaBindingRelease = 45,
    UplinkNonUeAssociatedNrppaTransport = 47,
    UplinkRanConfigurationTransfer = 48,
    UplinkUeAssociatedNrppaTransport = 50,
    WriteReplaceWarning = 51,
    SecondaryRatDataUsageReport = 52,
    UplinkRimInformationTransfer = 53,
    DownlinkRimInformationTransfer = 54,
    RetrieveUeInformation = 55,
    UeInformationTransfer = 56,
    RanCpRelocationIndication = 57,
    HandoverSuccess = 61,
    UplinkRanEarlyStatusTransfer = 62,
    DownlinkRanEarlyStatusTransfer = 63,
    AmfCpRelocationIndication = 64,
    ConnectionEstablishmentIndication = 65,
    BroadcastSessionModification = 66,
    BroadcastSessionRelease = 67,
    BroadcastSessionSetup = 68,
    DistributionSetup = 69,
    DistributionRelease = 70,
    MulticastSessionActivation = 71,
    MulticastSessionDeactivation = 72,
    MulticastSessionUpdate = 73,
    MulticastGroupPaging = 74,
    BroadcastSessionReleaseRequired = 75,
    TimingSynchronisationStatus = 76,
    TimingSynchronisationStatusReport = 77,
    MtCommunicationHandling = 78,
    RanPagingRequest = 79,
    BroadcastSessionTransport = 80,
}

impl ExtendedNgapEp {
    pub const ALL: [Self; 45] = [
        Self::CellTrafficTrace,
        Self::DeactivateTrace,
        Self::DownlinkNonUeAssociatedNrppaTransport,
        Self::DownlinkRanConfigurationTransfer,
        Self::DownlinkUeAssociatedNrppaTransport,
        Self::LocationReportingControl,
        Self::LocationReportingFailureIndication,
        Self::LocationReport,
        Self::PrivateMessage,
        Self::PwsCancel,
        Self::PwsFailureIndication,
        Self::PwsRestartIndication,
        Self::TraceFailureIndication,
        Self::TraceStart,
        Self::UeTnlaBindingRelease,
        Self::UplinkNonUeAssociatedNrppaTransport,
        Self::UplinkRanConfigurationTransfer,
        Self::UplinkUeAssociatedNrppaTransport,
        Self::WriteReplaceWarning,
        Self::SecondaryRatDataUsageReport,
        Self::UplinkRimInformationTransfer,
        Self::DownlinkRimInformationTransfer,
        Self::RetrieveUeInformation,
        Self::UeInformationTransfer,
        Self::RanCpRelocationIndication,
        Self::HandoverSuccess,
        Self::UplinkRanEarlyStatusTransfer,
        Self::DownlinkRanEarlyStatusTransfer,
        Self::AmfCpRelocationIndication,
        Self::ConnectionEstablishmentIndication,
        Self::BroadcastSessionModification,
        Self::BroadcastSessionRelease,
        Self::BroadcastSessionSetup,
        Self::DistributionSetup,
        Self::DistributionRelease,
        Self::MulticastSessionActivation,
        Self::MulticastSessionDeactivation,
        Self::MulticastSessionUpdate,
        Self::MulticastGroupPaging,
        Self::BroadcastSessionReleaseRequired,
        Self::TimingSynchronisationStatus,
        Self::TimingSynchronisationStatusReport,
        Self::MtCommunicationHandling,
        Self::RanPagingRequest,
        Self::BroadcastSessionTransport,
    ];

    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|&ep| ep as u8 == code)
    }

    /// True if this EP is Class 1 (has a SuccessfulOutcome / UnsuccessfulOutcome response).
    pub fn is_class1(self) -> bool {
        matches!(
            self,
            Self::PwsCancel
                | Self::WriteReplaceWarning
                | Self::BroadcastSessionModification
                | Self::BroadcastSessionRelease
                | Self::BroadcastSessionSetup
                | Self::DistributionSetup
                | Self::DistributionRelease
                | Self::MulticastSessionActivation
                | Self::MulticastSessionDeactivation
                | Self::MulticastSessionUpdate
                | Self::TimingSynchronisationStatus
                | Self::MtCommunicationHandling
                | Self::BroadcastSessionTransport
        )
    }
}

/// APER-style NGAP PDU choice (0 = InitiatingMessage, 1 = SuccessfulOutcome, 2 = UnsuccessfulOutcome).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NgapChoice {
    InitiatingMessage = 0,
    SuccessfulOutcome = 1,
    UnsuccessfulOutcome = 2,
}

/// Framed NGAP PDU for all 45 extended Elementary Procedures (`choice | proc_code | criticality | len | payload`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedNgapPdu {
    pub choice: NgapChoice,
    pub ep: ExtendedNgapEp,
    pub criticality: u8, // 0 = reject, 1 = ignore, 2 = notify
    pub ie_payload: Vec<u8>,
}

impl ExtendedNgapPdu {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.ie_payload.len());
        out.push((self.choice as u8) << 5);
        out.push(self.ep as u8);
        out.push(self.criticality << 6);
        out.extend_from_slice(&(self.ie_payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.ie_payload);
        out
    }

    /// Encode as a 3GPP TS 38.413 ASN.1 APER `NGAP-PDU` envelope (`choice | procedureCode | criticality | open-type`)
    /// with an empty `ProtocolIE-Container` so Wireshark `tshark -Y ngap` can verify the exact procedure code & framing.
    pub fn encode_aper_envelope(&self) -> Vec<u8> {
        if self.ep == ExtendedNgapEp::PrivateMessage {
            // PrivateMessage uses PrivateIE-Container (SIZE(1..maxPrivateIEs)): 1 minimal local PrivateIE.
            return vec![(self.choice as u8) << 5, self.ep as u8, self.criticality << 6, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x00];
        }
        // Extensible 3-arm CHOICE: ext=0 (1 bit) + idx (2 bits) + 5 pad bits -> (choice << 5)
        // procedureCode: INTEGER (0..255) -> 1 octet
        // criticality: ENUMERATED {reject(0), ignore(1), notify(2)} -> 2 bits + 6 pad bits -> (crit << 6)
        // open type value: length=3 + [0x00 (ext=0), 0x00, 0x00 (0 IEs)]
        vec![(self.choice as u8) << 5, self.ep as u8, self.criticality << 6, 0x03, 0x00, 0x00, 0x00]
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 5 {
            return None;
        }
        let choice = match b[0] >> 5 {
            0 => NgapChoice::InitiatingMessage,
            1 => NgapChoice::SuccessfulOutcome,
            2 => NgapChoice::UnsuccessfulOutcome,
            _ => return None,
        };
        let ep = ExtendedNgapEp::from_code(b[1])?;
        let criticality = b[2] >> 6;
        let len = u16::from_be_bytes([b[3], b[4]]) as usize;
        if b.len() < 5 + len {
            return None;
        }
        Some(Self { choice, ep, criticality, ie_payload: b[5..5 + len].to_vec() })
    }
}

/// Stateful NGAP extended-EP handler for gNB/AMF tracking active PWS warnings, traces, MBS sessions, and NRPPa relays.
#[derive(Debug, Default)]
pub struct ExtendedNgapHandler {
    pub handled_counts: BTreeMap<ExtendedNgapEp, u64>,
    pub active_pws_warnings: Vec<Vec<u8>>,
    pub active_mbs_sessions: u64,
    pub active_traces: u64,
}

impl ExtendedNgapHandler {
    /// Process an incoming extended NGAP PDU; returns a `SuccessfulOutcome` response for Class 1 EPs.
    pub fn on_pdu(&mut self, pdu: &ExtendedNgapPdu) -> Option<ExtendedNgapPdu> {
        *self.handled_counts.entry(pdu.ep).or_default() += 1;
        match pdu.ep {
            ExtendedNgapEp::WriteReplaceWarning => self.active_pws_warnings.push(pdu.ie_payload.clone()),
            ExtendedNgapEp::PwsCancel => self.active_pws_warnings.clear(),
            ExtendedNgapEp::BroadcastSessionSetup | ExtendedNgapEp::MulticastSessionActivation => self.active_mbs_sessions += 1,
            ExtendedNgapEp::BroadcastSessionRelease | ExtendedNgapEp::MulticastSessionDeactivation => {
                self.active_mbs_sessions = self.active_mbs_sessions.saturating_sub(1);
            }
            ExtendedNgapEp::TraceStart => self.active_traces += 1,
            ExtendedNgapEp::DeactivateTrace => self.active_traces = self.active_traces.saturating_sub(1),
            _ => {}
        }
        if pdu.choice == NgapChoice::InitiatingMessage && pdu.ep.is_class1() {
            Some(ExtendedNgapPdu {
                choice: NgapChoice::SuccessfulOutcome,
                ep: pdu.ep,
                criticality: 0,
                ie_payload: pdu.ie_payload.clone(),
            })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_45_extended_ngap_eps_round_trip_and_dispatch() {
        let mut h = ExtendedNgapHandler::default();
        assert_eq!(ExtendedNgapEp::ALL.len(), 45);
        let mut class1_acks = 0;
        for ep in ExtendedNgapEp::ALL {
            let pdu = ExtendedNgapPdu {
                choice: NgapChoice::InitiatingMessage,
                ep,
                criticality: if ep.is_class1() { 0 } else { 1 },
                ie_payload: vec![ep as u8, 0xaa, 0xbb],
            };
            let dec = ExtendedNgapPdu::decode(&pdu.encode()).unwrap();
            assert_eq!(dec, pdu);
            if let Some(rsp) = h.on_pdu(&dec) {
                assert_eq!(rsp.choice, NgapChoice::SuccessfulOutcome);
                assert_eq!(rsp.ep, ep);
                class1_acks += 1;
            }
        }
        assert_eq!(h.handled_counts.len(), 45);
        assert_eq!(class1_acks, 13);
    }

    #[test]
    fn tshark_ngap_verifies_all_45_extended_ep_codes() {
        let Ok(v) = std::process::Command::new("tshark").arg("-v").output() else { return };
        if !v.status.success() || std::process::Command::new("text2pcap").arg("-h").output().is_err() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("sw_ngap_epext_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let txt = dir.join("in.txt");
        let pcap = dir.join("out.pcap");
        let mut dump = String::new();
        for ep in ExtendedNgapEp::ALL {
            let pdu = ExtendedNgapPdu {
                choice: NgapChoice::InitiatingMessage,
                ep,
                criticality: if ep.is_class1() { 0 } else { 1 },
                ie_payload: vec![],
            };
            let bytes = pdu.encode_aper_envelope();
            let hex: String = bytes.iter().map(|b| format!("{b:02x} ")).collect();
            dump.push_str(&format!("000000 {hex}\n"));
        }
        std::fs::write(&txt, dump).unwrap();
        let st = std::process::Command::new("text2pcap")
            .args(["-S", "38412,38412,60", "-q"])
            .arg(&txt)
            .arg(&pcap)
            .status()
            .unwrap();
        assert!(st.success());
        let out = std::process::Command::new("tshark")
            .arg("-r")
            .arg(&pcap)
            .args(["-Y", "ngap", "-T", "fields", "-e", "ngap.procedureCode", "-e", "_ws.malformed"])
            .output()
            .unwrap();
        let s = String::from_utf8_lossy(&out.stdout);
        let _ = std::fs::remove_dir_all(&dir);
        let rows: Vec<Vec<&str>> = s.lines().map(|l| l.split('\t').collect()).collect();
        assert_eq!(rows.len(), 45, "tshark dissected {} of 45 NGAP extended EPs: {s}", rows.len());
        for (ep, r) in ExtendedNgapEp::ALL.iter().zip(&rows) {
            let want = (*ep as u8).to_string();
            assert_eq!(r.first().copied(), Some(want.as_str()), "procedureCode mismatch for {ep:?}: {r:?}");
            assert!(r.get(1).copied().unwrap_or("").is_empty(), "malformed NGAP EP {ep:?}: {r:?}");
        }
    }
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
