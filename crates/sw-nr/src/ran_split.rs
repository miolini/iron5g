//! NG-RAN Split & Extended NGAP Procedures:
//! * **CU / DU F1AP (TS 38.473, NGRAN-088)**: F1 Setup, Initial UL RRC Transfer, DL RRC Transfer, UE Context Setup.
//! * **CU-CP / CU-UP E1AP (TS 38.463, NGRAN-089)**: E1 Setup, Bearer Context Setup / Modify / Release.
//! * **5G MBS NGAP EPs 66–75, 80 (TS 38.413, NGRAN-067..081)**: Broadcast / Multicast Session Setup, Modify, Release,
//!   Activation, Deactivation, Distribution Setup.
//! * **Optional NGAP EPs**: PWS / ETWS / CMAS warning broadcast, Trace Start, NRPPa Transport, Timing Sync.

#[allow(unused_imports)]
use crate::prelude::*;

/// F1AP (CU-CP <-> DU, TS 38.473, NGRAN-088).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum F1Ap {
    F1SetupRequest { du_id: u64, du_name: String, cells: Vec<u16> },
    F1SetupResponse { cu_name: String, active_cells: Vec<u16> },
    InitialUlRrcTransfer { du_ue_f1ap_id: u32, rnti: u16, rrc_container: Vec<u8> },
    DlRrcTransfer { cu_ue_f1ap_id: u32, du_ue_f1ap_id: u32, srb_id: u8, rrc_container: Vec<u8> },
    UeContextSetupRequest { cu_ue_f1ap_id: u32, du_ue_f1ap_id: u32, drb_ids: Vec<u8> },
    UeContextSetupResponse { cu_ue_f1ap_id: u32, du_ue_f1ap_id: u32, drb_ids: Vec<u8> },
}

/// E1AP (CU-CP <-> CU-UP, TS 38.463, NGRAN-089).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum E1Ap {
    E1SetupRequest { cu_up_id: u64, supported_plmns: Vec<String> },
    E1SetupResponse { cu_cp_name: String },
    BearerContextSetupRequest { cu_cp_ue_e1ap_id: u32, pdu_session_id: u8, ul_teid: u32 },
    BearerContextSetupResponse { cu_cp_ue_e1ap_id: u32, cu_up_ue_e1ap_id: u32, dl_teid: u32 },
    BearerContextReleaseCommand { cu_cp_ue_e1ap_id: u32, cu_up_ue_e1ap_id: u32 },
}

/// 5G MBS & Extended NGAP Elementary Procedures (TS 38.413 EPs 66–75, 80 + PWS/Trace/NRPPa).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedNgapEp {
    /// EP 66: BroadcastSessionSetupRequest
    BroadcastSessionSetup { tmgi: [u8; 6], area_tac: u32 },
    /// EP 67: BroadcastSessionModificationRequest
    BroadcastSessionModify { tmgi: [u8; 6], qfi: u8 },
    /// EP 68: BroadcastSessionReleaseRequest
    BroadcastSessionRelease { tmgi: [u8; 6] },
    /// EP 71: MulticastSessionActivationRequest
    MulticastSessionActivate { tmgi: [u8; 6], group_teid: u32 },
    /// EP 72: MulticastSessionDeactivationRequest
    MulticastSessionDeactivate { tmgi: [u8; 6] },
    /// EP 80: DistributionSetupRequest
    DistributionSetup { tmgi: [u8; 6], mbs_area_id: u16 },
    /// PWS / ETWS / CMAS Write-Replace Warning Request (EP 51)
    PwsWarningBroadcast { message_id: u16, serial_number: u16, warning_text: String },
    /// Trace Start (EP 44)
    TraceStart { ran_ue_ngap_id: u32, trace_id: [u8; 8] },
    /// NRPPa Transport (EP 52/53)
    NrppaTransport { routing_id: u8, nrppa_pdu: Vec<u8> },
}

/// Minimal stateful CU-CP + DU + CU-UP split orchestrator for F1AP/E1AP verification.
#[derive(Debug, Default)]
pub struct RanSplitNode {
    pub f1_ready: bool,
    pub e1_ready: bool,
    pub active_mbs_sessions: Vec<[u8; 6]>,
    pub active_pws_warnings: Vec<u16>,
    pub bearer_contexts: Vec<(u32, u8, u32)>,
}

impl RanSplitNode {
    pub fn on_f1(&mut self, msg: &F1Ap) -> Option<F1Ap> {
        match msg {
            F1Ap::F1SetupRequest { cells, .. } => {
                self.f1_ready = true;
                Some(F1Ap::F1SetupResponse { cu_name: "sw-cu-cp".into(), active_cells: cells.clone() })
            }
            F1Ap::UeContextSetupRequest { cu_ue_f1ap_id, du_ue_f1ap_id, drb_ids } => {
                Some(F1Ap::UeContextSetupResponse { cu_ue_f1ap_id: *cu_ue_f1ap_id, du_ue_f1ap_id: *du_ue_f1ap_id, drb_ids: drb_ids.clone() })
            }
            _ => None,
        }
    }

    pub fn on_e1(&mut self, msg: &E1Ap) -> Option<E1Ap> {
        match msg {
            E1Ap::E1SetupRequest { .. } => {
                self.e1_ready = true;
                Some(E1Ap::E1SetupResponse { cu_cp_name: "sw-cu-cp".into() })
            }
            E1Ap::BearerContextSetupRequest { cu_cp_ue_e1ap_id, pdu_session_id, ul_teid } => {
                let dl_teid = ul_teid ^ 0x8000_0000;
                self.bearer_contexts.push((*cu_cp_ue_e1ap_id, *pdu_session_id, dl_teid));
                Some(E1Ap::BearerContextSetupResponse { cu_cp_ue_e1ap_id: *cu_cp_ue_e1ap_id, cu_up_ue_e1ap_id: *cu_cp_ue_e1ap_id + 100, dl_teid })
            }
            _ => None,
        }
    }

    pub fn on_extended_ngap(&mut self, ep: &ExtendedNgapEp) {
        match ep {
            ExtendedNgapEp::BroadcastSessionSetup { tmgi, .. } | ExtendedNgapEp::MulticastSessionActivate { tmgi, .. } => {
                if !self.active_mbs_sessions.contains(tmgi) {
                    self.active_mbs_sessions.push(*tmgi);
                }
            }
            ExtendedNgapEp::BroadcastSessionRelease { tmgi } | ExtendedNgapEp::MulticastSessionDeactivate { tmgi } => {
                self.active_mbs_sessions.retain(|t| t != tmgi);
            }
            ExtendedNgapEp::PwsWarningBroadcast { message_id, .. } => {
                self.active_pws_warnings.push(*message_id);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f1_e1_split_and_mbs_pws_ngap_eps() {
        let mut node = RanSplitNode::default();
        assert!(matches!(node.on_f1(&F1Ap::F1SetupRequest { du_id: 1, du_name: "du-1".into(), cells: vec![101] }), Some(F1Ap::F1SetupResponse { .. })));
        assert!(matches!(node.on_e1(&E1Ap::E1SetupRequest { cu_up_id: 1, supported_plmns: vec!["99970".into()] }), Some(E1Ap::E1SetupResponse { .. })));
        assert!(node.f1_ready && node.e1_ready);
        let br = node.on_e1(&E1Ap::BearerContextSetupRequest { cu_cp_ue_e1ap_id: 1, pdu_session_id: 1, ul_teid: 0x1000 });
        assert!(matches!(br, Some(E1Ap::BearerContextSetupResponse { .. })));
        node.on_extended_ngap(&ExtendedNgapEp::BroadcastSessionSetup { tmgi: [0, 0, 0, 0, 0, 1], area_tac: 1 });
        node.on_extended_ngap(&ExtendedNgapEp::PwsWarningBroadcast { message_id: 0x1112, serial_number: 1, warning_text: "ETWS TEST".into() });
        assert_eq!(node.active_mbs_sessions.len(), 1);
        assert_eq!(node.active_pws_warnings, vec![0x1112]);
    }
}
