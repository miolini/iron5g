//! Typed constructors for the Phase A NGAP messages (TS 38.413 clause 9.2),
//! building [`Pdu`] value trees against the tables in `schema.rs`.

use super::aper::*;
use super::ids::*;
use super::pdu::*;
use super::schema::*;

// ---- value helpers -------------------------------------------------------

pub fn i(v: u64) -> V {
    V::Int(v as i64)
}
pub fn amf_ue(v: u64) -> V {
    V::Int(v as i64)
}
pub fn ran_ue(v: u32) -> V {
    V::Int(i64::from(v))
}
pub fn oct(b: &[u8]) -> V {
    V::Octets(b.to_vec())
}
pub fn bit_string(value: u64, n: u32) -> V {
    let bytes = (n as usize).div_ceil(8);
    let mut v = vec![0u8; bytes];
    for k in 0..n as usize {
        if (value >> (n as usize - 1 - k)) & 1 != 0 {
            v[k / 8] |= 0x80 >> (k % 8);
        }
    }
    V::Bits(v, n)
}

pub fn cause_radio(c: u16) -> V {
    V::choice("radioNetwork", V::Enum(c))
}
pub fn cause_transport(c: u16) -> V {
    V::choice("transport", V::Enum(c))
}
pub fn cause_nas(c: u16) -> V {
    V::choice("nas", V::Enum(c))
}
pub fn cause_protocol(c: u16) -> V {
    V::choice("protocol", V::Enum(c))
}
pub fn cause_misc(c: u16) -> V {
    V::choice("misc", V::Enum(c))
}

/// CauseRadioNetwork values used by Phase A (Wireshark ngap.radioNetwork).
pub mod radio {
    pub const UNSPECIFIED: u16 = 0;
    pub const SUCCESSFUL_HANDOVER: u16 = 2;
    pub const RELEASE_DUE_TO_NGRAN_GENERATED_REASON: u16 = 3;
    pub const HANDOVER_CANCELLED: u16 = 5;
    pub const HO_TARGET_NOT_ALLOWED: u16 = 8;
    pub const TNGRELOCOVERALL_EXPIRY: u16 = 9;
    pub const TNGRELOCPREP_EXPIRY: u16 = 10;
    pub const UNKNOWN_TARGET_ID: u16 = 12;
    pub const INTERACTION_WITH_OTHER_PROCEDURE: u16 = 25;
    pub const NO_RADIO_RESOURCES_IN_TARGET_CELL: u16 = 13;
    pub const UNKNOWN_LOCAL_UE_NGAP_ID: u16 = 14;
    pub const INCONSISTENT_REMOTE_UE_NGAP_ID: u16 = 15;
    pub const USER_INACTIVITY: u16 = 20;
    pub const RADIO_CONNECTION_WITH_UE_LOST: u16 = 21;
    pub const UNKNOWN_PDU_SESSION_ID: u16 = 26;
    pub const UP_INTEGRITY_PROTECTION_NOT_POSSIBLE: u16 = 37;
    /// encryption-and-or-integrity-protection-algorithms-not-supported (CauseRadioNetwork root index 30).
    pub const ENCRYPTION_AND_OR_INTEGRITY_PROTECTION_ALGORITHMS_NOT_SUPPORTED: u16 = 30;
    pub const NG_INTRA_SYSTEM_HANDOVER_TRIGGERED: u16 = 31;
    pub const UE_IN_RRC_INACTIVE_STATE_NOT_REACHABLE: u16 = 40;
}
pub mod nas_cause {
    pub const NORMAL_RELEASE: u16 = 0;
    pub const DEREGISTER: u16 = 2;
}
pub mod transport {
    pub const UNAVAILABLE: u16 = 0;
}
pub mod misc {
    pub const CONTROL_PROCESSING_OVERLOAD: u16 = 0;
    pub const UNSPECIFIED: u16 = 5;
}

pub fn tai(plmn: [u8; 3], tac: [u8; 3]) -> V {
    V::seq(vec![("pLMNIdentity", oct(&plmn)), ("tAC", oct(&tac))])
}
pub fn nr_cgi(plmn: [u8; 3], nci: u64) -> V {
    V::seq(vec![("pLMNIdentity", oct(&plmn)), ("nRCellIdentity", bit_string(nci, 36))])
}
pub fn uli_nr(plmn: [u8; 3], nci: u64, tac: [u8; 3]) -> V {
    V::choice("userLocationInformationNR", V::seq(vec![("nR-CGI", nr_cgi(plmn, nci)), ("tAI", tai(plmn, tac))]))
}
pub fn gtp_tunnel(addr: [u8; 4], teid: u32) -> V {
    V::choice(
        "gTPTunnel",
        V::seq(vec![
            ("transportLayerAddress", V::Bits(addr.to_vec(), 32)),
            ("gTP-TEID", oct(&teid.to_be_bytes())),
        ]),
    )
}
pub fn snssai(sst: u8, sd: Option<[u8; 3]>) -> V {
    let mut f = vec![("sST", oct(&[sst]))];
    if let Some(sd) = sd {
        f.push(("sD", oct(&sd)));
    }
    V::seq(f)
}
pub fn guami(plmn: [u8; 3], region: u8, set: u16, ptr: u8) -> V {
    V::seq(vec![
        ("pLMNIdentity", oct(&plmn)),
        ("aMFRegionID", bit_string(u64::from(region), 8)),
        ("aMFSetID", bit_string(u64::from(set), 10)),
        ("aMFPointer", bit_string(u64::from(ptr), 6)),
    ])
}
pub fn five_g_s_tmsi(set: u16, ptr: u8, tmsi: u32) -> V {
    V::seq(vec![
        ("aMFSetID", bit_string(u64::from(set), 10)),
        ("aMFPointer", bit_string(u64::from(ptr), 6)),
        ("fiveG-TMSI", oct(&tmsi.to_be_bytes())),
    ])
}
pub fn pdu_item(id: u8, transfer_name: &'static str, transfer: &[u8]) -> V {
    V::seq(vec![("pDUSessionID", i(u64::from(id))), (transfer_name, oct(transfer))])
}
pub fn pdu_item_cause(id: u8, cause: V) -> V {
    V::seq(vec![("pDUSessionID", i(u64::from(id))), ("cause", cause)])
}
pub fn pdu_item_only(id: u8) -> V {
    V::seq(vec![("pDUSessionID", i(u64::from(id)))])
}
pub fn sec_cap(nr_enc: u16, nr_int: u16, eutra_enc: u16, eutra_int: u16) -> V {
    let b = |v: u16| V::Bits(v.to_be_bytes().to_vec(), 16);
    V::seq(vec![
        ("nRencryptionAlgorithms", b(nr_enc)),
        ("nRintegrityProtectionAlgorithms", b(nr_int)),
        ("eUTRAencryptionAlgorithms", b(eutra_enc)),
        ("eUTRAintegrityProtectionAlgorithms", b(eutra_int)),
    ])
}
pub fn security_context(ncc: u8, nh: [u8; 32]) -> V {
    V::seq(vec![("nextHopChainingCount", i(u64::from(ncc))), ("nextHopNH", V::Bits(nh.to_vec(), 256))])
}
pub fn ambr(dl: u64, ul: u64) -> V {
    V::seq(vec![("uEAggregateMaximumBitRateDL", i(dl)), ("uEAggregateMaximumBitRateUL", i(ul))])
}

fn ids(p: Pdu, amf: u64, ran: u32) -> Pdu {
    p.with(ID_AMF_UE_NGAP_ID, amf_ue(amf)).with(ID_RAN_UE_NGAP_ID, ran_ue(ran))
}

/// Encode a standalone transfer value of the given table type.
pub fn transfer(ty: &Ty, v: &V) -> Vec<u8> {
    encode_standalone(ty, v).expect("transfer encodes")
}
pub fn tr_release_command(cause: V) -> Vec<u8> {
    transfer(&TR_RELEASE_CMD, &V::seq(vec![("cause", cause)]))
}
/// PDUSessionResourceModifyRequestTransfer with no optional IEs.
pub fn tr_modify_request_empty() -> Vec<u8> {
    transfer(&TR_IE_CONTAINER, &V::seq(vec![("protocolIEs", V::Ies(vec![]))]))
}
pub fn tr_empty() -> Vec<u8> {
    transfer(&TR_EMPTY, &V::seq(vec![]))
}
/// PDUSessionResourceNotifyTransfer (TS 38.413 V19.4.0 9.3.4.5): `notify` = (QFI, Notification Cause: 0 fulfilled,
/// 1 not-fulfilled), `released` = (QFI, Cause).
pub fn tr_notify(notify: &[(u8, u16)], released: &[(u8, V)]) -> Vec<u8> {
    let mut f = Vec::new();
    if !notify.is_empty() {
        f.push((
            "qosFlowNotifyList",
            V::List(notify.iter().map(|(q, c)| V::seq(vec![("qosFlowIdentifier", i(u64::from(*q))), ("notificationCause", V::Enum(*c))])).collect()),
        ));
    }
    if !released.is_empty() {
        f.push((
            "qosFlowReleasedList",
            V::List(released.iter().map(|(q, c)| V::seq(vec![("qosFlowIdentifier", i(u64::from(*q))), ("cause", c.clone())])).collect()),
        ));
    }
    transfer(&TR_NOTIFY, &V::Seq(f))
}
/// Decoded PDUSessionResourceNotifyTransfer: (QFI, Notification Cause) and (QFI, Cause) lists.
pub type NotifyTransfer = (Vec<(u8, u16)>, Vec<(u8, V)>);
pub fn parse_tr_notify(b: &[u8]) -> Option<NotifyTransfer> {
    let v = decode_standalone(&TR_NOTIFY, b).ok()?;
    let qfi = |i: &V| i.get("qosFlowIdentifier").and_then(V::int).map(|q| q as u8);
    let n = v.get("qosFlowNotifyList").map(V::items).unwrap_or_default().iter().filter_map(|i| Some((qfi(i)?, i.get("notificationCause")?.en()?))).collect();
    let r = v.get("qosFlowReleasedList").map(V::items).unwrap_or_default().iter().filter_map(|i| Some((qfi(i)?, i.get("cause")?.clone()))).collect();
    Some((n, r))
}
/// One Overload Start NSSAI List item: overloaded slices (SST, SD), optional Slice Overload Response action and Slice
/// Traffic Load Reduction Indication (percent).
pub fn overload_start_nssai_item(slices: &[(u8, Option<[u8; 3]>)], action: Option<u16>, reduction: Option<u8>) -> V {
    let mut f = vec![("sliceOverloadList", V::List(slices.iter().map(|(s, d)| V::seq(vec![("s-NSSAI", snssai(*s, *d))])).collect()))];
    if let Some(a) = action {
        f.push(("sliceOverloadResponse", V::choice("overloadAction", V::Enum(a))));
    }
    if let Some(r) = reduction {
        f.push(("sliceTrafficLoadReductionIndication", i(u64::from(r))));
    }
    V::seq(f)
}

// ---- non-UE-associated ---------------------------------------------------

/// NG REMOVAL REQUEST (8.7.9, NG-RAN node -> AMF): the Global RAN Node ID of the requesting gNB.
pub fn ng_removal_request(plmn: [u8; 3], gnb_id: u32, gnb_id_bits: u32) -> Pdu {
    Pdu::new(&NG_REMOVAL_REQUEST).with(ID_GLOBAL_RAN_NODE_ID, V::choice("globalGNB-ID", V::seq(vec![("pLMNIdentity", oct(&plmn)), ("gNB-ID", V::choice("gNB-ID", bit_string(u64::from(gnb_id), gnb_id_bits)))])))
}
/// NG REMOVAL RESPONSE: the AMF Name (mandatory).
pub fn ng_removal_response(amf_name: &str) -> Pdu {
    Pdu::new(&NG_REMOVAL_RESPONSE).with(ID_AMF_NAME, V::Str(amf_name.to_string()))
}
/// NG REMOVAL FAILURE: the AMF cannot accept the removal (8.7.9.3).
pub fn ng_removal_failure(cause: V) -> Pdu {
    Pdu::new(&NG_REMOVAL_FAILURE).with(ID_CAUSE, cause)
}
pub fn ng_setup_failure(cause: V, wait: Option<u16>, diag: Option<&CritDiag>) -> Pdu {
    Pdu::new(&NG_SETUP_FAILURE)
        .with(ID_CAUSE, cause)
        .with_opt(ID_TIME_TO_WAIT, wait.map(V::Enum))
        .with_opt(ID_CRITICALITY_DIAGNOSTICS, diag.map(CritDiag::to_v))
}
pub fn ng_reset_all(cause: V) -> Pdu {
    Pdu::new(&NG_RESET)
        .with(ID_CAUSE, cause)
        .with(ID_RESET_TYPE, V::choice("nG-Interface", V::Enum(0)))
}
pub fn conn_item(amf: Option<u64>, ran: Option<u32>) -> V {
    let mut f = Vec::new();
    if let Some(a) = amf {
        f.push(("aMF-UE-NGAP-ID", amf_ue(a)));
    }
    if let Some(r) = ran {
        f.push(("rAN-UE-NGAP-ID", ran_ue(r)));
    }
    V::seq(f)
}
pub fn ng_reset_part(cause: V, conns: Vec<V>) -> Pdu {
    Pdu::new(&NG_RESET).with(ID_CAUSE, cause).with(ID_RESET_TYPE, V::choice("partOfNG-Interface", V::List(conns)))
}
pub fn ng_reset_ack(conns: Option<Vec<V>>) -> Pdu {
    Pdu::new(&NG_RESET_ACK).with_opt(ID_UE_ASSOCIATED_LOGICAL_NG_CONNECTION_LIST, conns.map(V::List))
}
pub fn overload_start(action: Option<u16>, reduction: Option<u8>) -> Pdu {
    Pdu::new(&OVERLOAD_START)
        .with_opt(ID_AMF_OVERLOAD_RESPONSE, action.map(|a| V::choice("overloadAction", V::Enum(a))))
        .with_opt(ID_AMF_TRAFFIC_LOAD_REDUCTION_INDICATION, reduction.map(|r| i(u64::from(r))))
}
pub fn overload_stop() -> Pdu {
    Pdu::new(&OVERLOAD_STOP)
}
/// A GUAMI the AMF announces as unavailable (AMF STATUS INDICATION, TS 38.413 V19.4.0 8.7.6 / 9.2.6.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnavailableGuami {
    pub plmn: [u8; 3],
    pub region: u8,
    pub set: u16,
    pub ptr: u8,
    /// Timer Approach for GUAMI Removal = "apply-timer".
    pub apply_timer: bool,
    pub backup_amf: Option<String>,
}
/// AMF STATUS INDICATION (procedure 1, class 2, AMF -> NG-RAN node): the Unavailable GUAMI List.
pub fn amf_status_indication(items: &[UnavailableGuami]) -> Pdu {
    let l = items
        .iter()
        .map(|g| {
            let mut f = vec![("gUAMI", guami(g.plmn, g.region, g.set, g.ptr))];
            if g.apply_timer {
                f.push(("timerApproachForGUAMIRemoval", V::Enum(0)));
            }
            if let Some(n) = &g.backup_amf {
                f.push(("backupAMFName", V::Str(n.clone())));
            }
            V::seq(f)
        })
        .collect();
    Pdu::new(&AMF_STATUS_INDICATION).with(ID_UNAVAILABLE_GUAMI_LIST, V::List(l))
}
/// The items of a decoded Unavailable GUAMI List.
pub fn parse_unavailable_guamis(v: &V) -> Vec<UnavailableGuami> {
    let bits = |v: Option<&V>| -> u64 {
        match v {
            Some(V::Bits(b, n)) => b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)) >> (b.len() as u32 * 8 - *n),
            _ => 0,
        }
    };
    v.items()
        .iter()
        .filter_map(|it| {
            let g = it.get("gUAMI")?;
            Some(UnavailableGuami {
                plmn: g.get("pLMNIdentity")?.bytes()?.try_into().ok()?,
                region: bits(g.get("aMFRegionID")) as u8,
                set: bits(g.get("aMFSetID")) as u16,
                ptr: bits(g.get("aMFPointer")) as u8,
                apply_timer: it.get("timerApproachForGUAMIRemoval").is_some(),
                backup_amf: match it.get("backupAMFName") {
                    Some(V::Str(s)) => Some(s.clone()),
                    _ => None,
                },
            })
        })
        .collect()
}
/// Core Network Assistance Information for RRC INACTIVE (TS 38.413 V19.4.0 9.3.1.15) as the APER value of IE 18: UE Identity Index
/// Value = 5G-S-TMSI mod 1024 (`ue_id`, 9.3.3.23 / TS 38.304 7.1), Periodic Registration Update Timer (`periodic`, the GPRS timer 3
/// code of T3512, 9.3.3.24), TAI List for RRC Inactive (`tais`, the UE's registration area).
pub fn cn_assist_inactive(ue_id: u16, periodic: u8, tais: &[([u8; 3], [u8; 3])]) -> Result<Vec<u8>, String> {
    cn_assist_inactive_drx(ue_id, None, periodic, tais)
}

/// As [`cn_assist_inactive`] with the UE Specific DRX (PagingDRX v32 / v64 / v128 / v256 = 0..3; the UE's negotiated DRX).
pub fn cn_assist_inactive_drx(ue_id: u16, ue_drx: Option<u16>, periodic: u8, tais: &[([u8; 3], [u8; 3])]) -> Result<Vec<u8>, String> {
    let mut f = vec![("uEIdentityIndexValue", V::choice("indexLength10", bit_string(u64::from(ue_id & 0x3ff), 10)))];
    if let Some(d) = ue_drx {
        f.push(("uESpecificDRX", V::Enum(d)));
    }
    f.push(("periodicRegistrationUpdateTimer", bit_string(u64::from(periodic), 8)));
    f.push(("tAIListForInactive", V::List(tais.iter().map(|(p, t)| V::seq(vec![("tAI", tai(*p, *t))])).collect())));
    let v = V::Seq(f);
    super::aper::encode_standalone(&CN_ASSIST_INACTIVE, &v).map_err(|e| format!("CoreNetworkAssistanceInformationForInactive: {e:?}"))
}

/// What a gNB keeps of the Core Network Assistance Information for RRC INACTIVE (TS 38.413 V19.4.0 8.3.1.2: stored in the UE
/// context, used for the RRC_INACTIVE decision, the RNA and RAN paging).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CnAssistInactive {
    /// UE Identity Index Value (10 bits): the UE_ID of the paging frame formula (TS 38.304 7.1).
    pub ue_id: u16,
    /// UE Specific DRX (PagingDRX index: v32, v64, v128, v256), if given.
    pub ue_drx: Option<u16>,
    /// Periodic Registration Update Timer (8 bits, 9.3.3.24).
    pub periodic: u8,
    /// TAI List for RRC Inactive: (PLMN, TAC).
    pub tais: Vec<([u8; 3], [u8; 3])>,
}

/// Decode the APER value of IE 18.
pub fn parse_cn_assist_inactive(b: &[u8]) -> Option<CnAssistInactive> {
    let v = super::aper::decode_standalone(&CN_ASSIST_INACTIVE, b).ok()?;
    let ue_id = match v.get("uEIdentityIndexValue")? {
        V::Choice("indexLength10", x) => {
            let b = x.bytes()?;
            (u16::from(*b.first()?) << 2) | u16::from(b.get(1).copied().unwrap_or(0) >> 6)
        }
        _ => return None,
    };
    let periodic = *v.get("periodicRegistrationUpdateTimer")?.bytes()?.first()?;
    let tais = v
        .get("tAIListForInactive")?
        .items()
        .iter()
        .filter_map(|i| {
            let t = i.get("tAI")?;
            Some((t.get("pLMNIdentity")?.bytes()?.try_into().ok()?, t.get("tAC")?.bytes()?.try_into().ok()?))
        })
        .collect();
    Some(CnAssistInactive { ue_id, ue_drx: v.get("uESpecificDRX").and_then(V::en), periodic, tais })
}

pub fn paging(tmsi: V, tais: Vec<([u8; 3], [u8; 3])>, drx: Option<u16>, prio: Option<u16>, origin: Option<u16>) -> Pdu {
    Pdu::new(&PAGING)
        .with(ID_UE_PAGING_IDENTITY, V::choice("fiveG-S-TMSI", tmsi))
        .with_opt(ID_PAGING_DRX, drx.map(V::Enum))
        .with(
            ID_TAI_LIST_FOR_PAGING,
            V::List(tais.into_iter().map(|(p, t)| V::seq(vec![("tAI", tai(p, t))])).collect()),
        )
        .with_opt(ID_PAGING_PRIORITY, prio.map(V::Enum))
        .with_opt(ID_PAGING_ORIGIN, origin.map(V::Enum))
}
pub fn ran_configuration_update(name: Option<&str>, tas: Option<V>, drx: Option<u16>) -> Pdu {
    Pdu::new(&RAN_CONFIG_UPDATE)
        .with_opt(ID_RAN_NODE_NAME, name.map(|n| V::Str(n.to_string())))
        .with_opt(ID_SUPPORTED_TA_LIST, tas)
        .with_opt(ID_DEFAULT_PAGING_DRX, drx.map(V::Enum))
}
pub fn ran_configuration_update_ack() -> Pdu {
    Pdu::new(&RAN_CONFIG_UPDATE_ACK)
}
pub fn ran_configuration_update_failure(cause: V, wait: Option<u16>) -> Pdu {
    Pdu::new(&RAN_CONFIG_UPDATE_FAIL).with(ID_CAUSE, cause).with_opt(ID_TIME_TO_WAIT, wait.map(V::Enum))
}
pub fn amf_configuration_update(name: Option<&str>, guamis: Option<V>, capacity: Option<u8>, plmns: Option<V>) -> Pdu {
    Pdu::new(&AMF_CONFIG_UPDATE)
        .with_opt(ID_AMF_NAME, name.map(|n| V::Str(n.to_string())))
        .with_opt(ID_SERVED_GUAMI_LIST, guamis)
        .with_opt(ID_RELATIVE_AMF_CAPACITY, capacity.map(|c| i(u64::from(c))))
        .with_opt(ID_PLMN_SUPPORT_LIST, plmns)
}
pub fn amf_configuration_update_ack() -> Pdu {
    Pdu::new(&AMF_CONFIG_UPDATE_ACK)
}
/// AMF Configuration Update Acknowledge with the AMF TNL Association Setup List (`setup`: AMF endpoint IP addresses) and the
/// AMF TNL Association Failed to Setup List (`failed`: address + cause), TS 38.413 V19.4.0 9.2.6.8 / 8.7.3.2.
pub fn amf_configuration_update_ack_tnl(setup: &[Vec<u8>], failed: &[(Vec<u8>, V)]) -> Pdu {
    let p = Pdu::new(&AMF_CONFIG_UPDATE_ACK);
    let p = if setup.is_empty() {
        p
    } else {
        p.with(
            ID_AMF_TNL_ASSOCIATION_SETUP_LIST,
            V::List(setup.iter().map(|a| V::seq(vec![("aMF-TNLAssociationAddress", cp_tnl(a))])).collect()),
        )
    };
    if failed.is_empty() {
        p
    } else {
        p.with(
            ID_AMF_TNL_ASSOCIATION_FAILED_TO_SETUP_LIST,
            V::List(failed.iter().map(|(a, c)| V::seq(vec![("tNLAssociationAddress", cp_tnl(a)), ("cause", c.clone())])).collect()),
        )
    }
}
/// CPTransportLayerInformation (9.3.2.6) endpointIPAddress: TransportLayerAddress (9.3.2.4) = the IPv4 (32 bits) or IPv6
/// (128 bits) address octets.
pub fn cp_tnl(addr: &[u8]) -> V {
    V::choice("endpointIPAddress", V::Bits(addr.to_vec(), addr.len() as u32 * 8))
}
/// The endpoint IP address octets of a CPTransportLayerInformation value (None for the choice-Extensions alternative).
pub fn cp_tnl_addr(v: &V) -> Option<Vec<u8>> {
    match v {
        V::Choice("endpointIPAddress", a) => a.bytes().map(<[u8]>::to_vec),
        _ => None,
    }
}
/// Extended RAN Node Name (9.3.1.193, `ran` true) / Extended AMF Name (9.3.3.51): VisibleString and/or UTF8String form.
pub fn extended_name(ran: bool, visible: Option<&str>, utf8: Option<&str>) -> V {
    let (vn, un) = if ran { ("rANNodeNameVisibleString", "rANNodeNameUTF8String") } else { ("aMFNameVisibleString", "aMFNameUTF8String") };
    let mut f = Vec::new();
    if let Some(s) = visible {
        f.push((vn, V::Str(s.to_string())));
    }
    if let Some(s) = utf8 {
        f.push((un, oct(s.as_bytes())));
    }
    V::seq(f)
}
/// The human-readable name of an Extended RAN Node Name / Extended AMF Name value: the UTF8String form if present (it is the
/// richer one), else the VisibleString form.
pub fn extended_name_text(v: &V) -> Option<String> {
    let s = |n: &str| v.get(n);
    if let Some(u) = s("rANNodeNameUTF8String").or_else(|| s("aMFNameUTF8String")).and_then(V::bytes) {
        return String::from_utf8(u.to_vec()).ok();
    }
    match s("rANNodeNameVisibleString").or_else(|| s("aMFNameVisibleString")) {
        Some(V::Str(t)) => Some(t.clone()),
        _ => None,
    }
}
/// Emergency Fallback Indicator (9.3.1.26): emergency-fallback-requested, with the Emergency Service Target CN (0 fiveGC,
/// 1 epc) if given.
pub fn emergency_fallback(target: Option<u16>) -> V {
    let mut f = vec![("emergencyFallbackRequestIndicator", V::Enum(0))];
    if let Some(t) = target {
        f.push(("emergencyServiceTargetCN", V::Enum(t)));
    }
    V::seq(f)
}
pub fn amf_configuration_update_failure(cause: V, wait: Option<u16>) -> Pdu {
    Pdu::new(&AMF_CONFIG_UPDATE_FAIL).with(ID_CAUSE, cause).with_opt(ID_TIME_TO_WAIT, wait.map(V::Enum))
}

// ---- UE-associated -------------------------------------------------------

pub fn nas_non_delivery(amf: u64, ran: u32, nas: &[u8], cause: V) -> Pdu {
    ids(Pdu::new(&NAS_NON_DELIVERY), amf, ran).with(ID_NAS_PDU, oct(nas)).with(ID_CAUSE, cause)
}
pub fn reroute_nas_request(ran: u32, amf: Option<u64>, ngap_message: &[u8], set: u16) -> Pdu {
    Pdu::new(&REROUTE_NAS_REQUEST)
        .with(ID_RAN_UE_NGAP_ID, ran_ue(ran))
        .with_opt(ID_AMF_UE_NGAP_ID, amf.map(amf_ue))
        .with(ID_NGAP_MESSAGE, oct(ngap_message))
        .with(ID_AMF_SET_ID, bit_string(u64::from(set), 10))
}
pub fn ue_context_release_request(amf: u64, ran: u32, sessions: &[u8], cause: V) -> Pdu {
    let p = ids(Pdu::new(&UE_CTX_RELEASE_REQUEST), amf, ran);
    let p = if sessions.is_empty() {
        p
    } else {
        p.with(
            ID_PDU_SESSION_RESOURCE_LIST_CXT_REL_REQ,
            V::List(sessions.iter().map(|s| pdu_item_only(*s)).collect()),
        )
    };
    p.with(ID_CAUSE, cause)
}
pub fn ue_context_release_command(amf: u64, ran: Option<u32>, cause: V) -> Pdu {
    let ids = match ran {
        Some(r) => V::choice("uE-NGAP-ID-pair", V::seq(vec![("aMF-UE-NGAP-ID", amf_ue(amf)), ("rAN-UE-NGAP-ID", ran_ue(r))])),
        None => V::choice("aMF-UE-NGAP-ID", amf_ue(amf)),
    };
    Pdu::new(&UE_CTX_RELEASE_COMMAND).with(ID_UE_NGAP_IDS, ids).with(ID_CAUSE, cause)
}
pub fn ue_context_release_complete(amf: u64, ran: u32, uli: Option<V>, sessions: &[u8]) -> Pdu {
    let p = ids(Pdu::new(&UE_CTX_RELEASE_COMPLETE), amf, ran).with_opt(ID_USER_LOCATION_INFORMATION, uli);
    if sessions.is_empty() {
        p
    } else {
        p.with(ID_PDU_SESSION_RESOURCE_LIST_CXT_REL_CPL, V::List(sessions.iter().map(|s| pdu_item_only(*s)).collect()))
    }
}
pub fn ue_context_modification_request(amf: u64, ran: u32) -> Pdu {
    ids(Pdu::new(&UE_CTX_MOD_REQUEST), amf, ran)
}
pub fn ue_context_modification_response(amf: u64, ran: u32, state: Option<u16>) -> Pdu {
    ids(Pdu::new(&UE_CTX_MOD_RESPONSE), amf, ran).with_opt(ID_RRC_STATE, state.map(V::Enum))
}
pub fn ue_context_modification_failure(amf: u64, ran: u32, cause: V) -> Pdu {
    ids(Pdu::new(&UE_CTX_MOD_FAILURE), amf, ran).with(ID_CAUSE, cause)
}
pub fn pdu_session_resource_modify_request(amf: u64, ran: u32, items: Vec<(u8, Option<Vec<u8>>, Vec<u8>)>) -> Pdu {
    let l = items
        .into_iter()
        .map(|(id, nas, tr)| {
            let mut f = vec![("pDUSessionID", i(u64::from(id)))];
            if let Some(n) = nas {
                f.push(("nAS-PDU", oct(&n)));
            }
            f.push(("pDUSessionResourceModifyRequestTransfer", oct(&tr)));
            V::seq(f)
        })
        .collect();
    ids(Pdu::new(&PDU_RES_MODIFY_REQUEST), amf, ran).with(ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_REQ, V::List(l))
}
pub fn pdu_session_resource_modify_response(amf: u64, ran: u32, ok: &[u8], failed: &[(u8, Vec<u8>)]) -> Pdu {
    let p = ids(Pdu::new(&PDU_RES_MODIFY_RESPONSE), amf, ran);
    let p = if ok.is_empty() {
        p
    } else {
        p.with(
            ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_RES,
            V::List(ok.iter().map(|s| pdu_item(*s, "pDUSessionResourceModifyResponseTransfer", &tr_empty())).collect()),
        )
    };
    if failed.is_empty() {
        p
    } else {
        p.with(
            ID_PDU_SESSION_RESOURCE_FAILED_TO_MODIFY_LIST_MOD_RES,
            V::List(failed.iter().map(|(s, t)| pdu_item(*s, "pDUSessionResourceModifyUnsuccessfulTransfer", t)).collect()),
        )
    }
}
pub fn pdu_session_resource_release_command(amf: u64, ran: u32, nas: Option<&[u8]>, sessions: &[(u8, V)]) -> Pdu {
    ids(Pdu::new(&PDU_RES_RELEASE_COMMAND), amf, ran)
        .with_opt(ID_NAS_PDU, nas.map(oct))
        .with(
            ID_PDU_SESSION_RESOURCE_TO_RELEASE_LIST_REL_CMD,
            V::List(
                sessions
                    .iter()
                    .map(|(s, c)| pdu_item(*s, "pDUSessionResourceReleaseCommandTransfer", &tr_release_command(c.clone())))
                    .collect(),
            ),
        )
}
pub fn pdu_session_resource_release_response(amf: u64, ran: u32, sessions: &[u8]) -> Pdu {
    ids(Pdu::new(&PDU_RES_RELEASE_RESPONSE), amf, ran).with(
        ID_PDU_SESSION_RESOURCE_RELEASED_LIST_REL_RES,
        V::List(sessions.iter().map(|s| pdu_item(*s, "pDUSessionResourceReleaseResponseTransfer", &tr_empty())).collect()),
    )
}
/// `notify` carries (session, notify transfer); `released` (session, cause).
pub fn pdu_session_resource_notify(amf: u64, ran: u32, notify: &[(u8, Vec<u8>)], released: &[(u8, V)]) -> Pdu {
    let p = ids(Pdu::new(&PDU_RES_NOTIFY), amf, ran);
    let p = if notify.is_empty() {
        p
    } else {
        p.with(
            ID_PDU_SESSION_RESOURCE_NOTIFY_LIST,
            V::List(notify.iter().map(|(s, t)| pdu_item(*s, "pDUSessionResourceNotifyTransfer", t)).collect()),
        )
    };
    if released.is_empty() {
        p
    } else {
        p.with(
            ID_PDU_SESSION_RESOURCE_RELEASED_LIST_NOT,
            V::List(
                released
                    .iter()
                    .map(|(s, c)| {
                        pdu_item(*s, "pDUSessionResourceNotifyReleasedTransfer", &transfer(&TR_RELEASE_CMD, &V::seq(vec![("cause", c.clone())])))
                    })
                    .collect(),
            ),
        )
    }
}
pub fn handover_required(
    amf: u64,
    ran: u32,
    cause: V,
    target_gnb: (/* plmn */ [u8; 3], /* gNB-ID */ u32, /* bits */ u32, [u8; 3]),
    sessions: &[u8],
    container: &[u8],
) -> Pdu {
    let (plmn, gnb, gnb_bits, tac) = target_gnb;
    let target = V::choice(
        "targetRANNodeID",
        V::seq(vec![
            (
                "globalRANNodeID",
                V::choice(
                    "globalGNB-ID",
                    V::seq(vec![("pLMNIdentity", oct(&plmn)), ("gNB-ID", V::choice("gNB-ID", bit_string(u64::from(gnb), gnb_bits)))]),
                ),
            ),
            ("selectedTAI", tai(plmn, tac)),
        ]),
    );
    ids(Pdu::new(&HANDOVER_REQUIRED), amf, ran)
        .with(ID_HANDOVER_TYPE, V::Enum(0))
        .with(ID_CAUSE, cause)
        .with(ID_TARGET_ID, target)
        .with(
            ID_PDU_SESSION_RESOURCE_LIST_HO_RQD,
            V::List(
                sessions
                    .iter()
                    .map(|s| pdu_item(*s, "handoverRequiredTransfer", &transfer(&TR_HO_REQUIRED, &V::seq(vec![]))))
                    .collect(),
            ),
        )
        .with(ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER, oct(container))
}
pub fn handover_command(amf: u64, ran: u32, container: &[u8], forwarded: &[u8]) -> Pdu {
    let p = ids(Pdu::new(&HANDOVER_COMMAND), amf, ran).with(ID_HANDOVER_TYPE, V::Enum(0));
    let p = if forwarded.is_empty() {
        p
    } else {
        p.with(
            ID_PDU_SESSION_RESOURCE_HANDOVER_LIST,
            V::List(forwarded.iter().map(|s| pdu_item(*s, "handoverCommandTransfer", &transfer(&TR_HO_CMD, &V::seq(vec![])))).collect()),
        )
    };
    p.with(ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER, oct(container))
}
pub fn handover_preparation_failure(amf: u64, ran: u32, cause: V) -> Pdu {
    ids(Pdu::new(&HANDOVER_PREP_FAILURE), amf, ran).with(ID_CAUSE, cause)
}
#[allow(clippy::too_many_arguments)]
pub fn handover_request(
    amf: u64,
    cause: V,
    ue_ambr: (u64, u64),
    sec_cap_v: V,
    sec_ctx: V,
    sessions: &[(u8, V, Vec<u8>)],
    allowed: &[V],
    container: &[u8],
    guami_v: V,
) -> Pdu {
    Pdu::new(&HANDOVER_REQUEST)
        .with(ID_AMF_UE_NGAP_ID, amf_ue(amf))
        .with(ID_HANDOVER_TYPE, V::Enum(0))
        .with(ID_CAUSE, cause)
        .with(ID_UE_AGGREGATE_MAXIMUM_BIT_RATE, ambr(ue_ambr.0, ue_ambr.1))
        .with(ID_UE_SECURITY_CAPABILITIES, sec_cap_v)
        .with(ID_SECURITY_CONTEXT, sec_ctx)
        .with(
            ID_PDU_SESSION_RESOURCE_SETUP_LIST_HO_REQ,
            V::List(
                sessions
                    .iter()
                    .map(|(s, n, t)| V::seq(vec![("pDUSessionID", i(u64::from(*s))), ("s-NSSAI", n.clone()), ("handoverRequestTransfer", oct(t))]))
                    .collect(),
            ),
        )
        .with(ID_ALLOWED_NSSAI, V::List(allowed.iter().map(|n| V::seq(vec![("s-NSSAI", n.clone())])).collect()))
        .with(ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER, oct(container))
        .with(ID_GUAMI, guami_v)
}
/// Trace Activation content (ASN.1 TraceActivation; TS 32.422 for the meaning of the fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceActivationInfo {
    /// NG-RAN Trace ID (8 octets: trace reference + trace recording session reference).
    pub trace_id: [u8; 8],
    /// Interfaces To Trace (bit string of 8: NG-C, Xn-C, Uu, F1-C, E1, ...).
    pub interfaces: u8,
    /// Trace Depth (ENUMERATED index: 0 minimum, 1 medium, 2 maximum, ...).
    pub depth: u16,
    /// Trace Collection Entity IPv4 address.
    pub tce: [u8; 4],
}
pub fn trace_activation(t: &TraceActivationInfo) -> V {
    V::seq(vec![
        ("nGRANTraceID", oct(&t.trace_id)),
        ("interfacesToTrace", bit_string(u64::from(t.interfaces), 8)),
        ("traceDepth", V::Enum(t.depth)),
        ("traceCollectionEntityIPAddress", V::Bits(t.tce.to_vec(), 32)),
    ])
}
pub fn parse_trace_activation(v: &V) -> Option<TraceActivationInfo> {
    let tce = v.get("traceCollectionEntityIPAddress")?.bytes()?;
    Some(TraceActivationInfo {
        trace_id: v.get("nGRANTraceID")?.bytes()?.try_into().ok()?,
        interfaces: *v.get("interfacesToTrace")?.bytes()?.first()?,
        depth: v.get("traceDepth")?.en()?,
        tce: tce.get(..4)?.try_into().ok()?,
    })
}
/// Location Reporting Request Type (TS 38.413 V19.4.0 9.3.1.65): Event Type index (0 direct, 1 change of serving cell, 2 UE
/// presence in the area of interest, 3 stop change of serving cell, 4 stop UE presence, 5 cancel location reporting), Report
/// Area index (0 cell), Location Reporting Reference ID to be Cancelled (present for event 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationReportingRequest {
    pub event: u16,
    pub area: u16,
    pub cancel_ref: Option<u8>,
}
pub fn location_reporting_request_type(l: &LocationReportingRequest) -> V {
    let mut f = vec![("eventType", V::Enum(l.event)), ("reportArea", V::Enum(l.area))];
    if let Some(r) = l.cancel_ref {
        f.push(("locationReportingReferenceIDToBeCancelled", i(u64::from(r))));
    }
    V::seq(f)
}
pub fn parse_location_reporting_request_type(v: &V) -> Option<LocationReportingRequest> {
    Some(LocationReportingRequest {
        event: v.get("eventType")?.en()?,
        area: v.get("reportArea")?.en()?,
        cancel_ref: v.get("locationReportingReferenceIDToBeCancelled").and_then(V::int).map(|x| x as u8),
    })
}
/// Mobility Restriction List (9.3.1.85) as the target stores it: serving PLMN, equivalent PLMNs, RAT restrictions
/// (PLMN, 8-bit RAT Restriction Information). Forbidden / service area information is not modelled.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MobilityRestriction {
    pub serving: [u8; 3],
    pub equivalent: Vec<[u8; 3]>,
    pub rat: Vec<([u8; 3], u8)>,
}
pub fn mobility_restriction_list(m: &MobilityRestriction) -> V {
    let mut f = vec![("servingPLMN", oct(&m.serving))];
    if !m.equivalent.is_empty() {
        f.push(("equivalentPLMNs", V::List(m.equivalent.iter().map(|p| oct(p)).collect())));
    }
    if !m.rat.is_empty() {
        f.push((
            "rATRestrictions",
            V::List(m.rat.iter().map(|(p, r)| V::seq(vec![("pLMNIdentity", oct(p)), ("rATRestrictionInformation", V::Bits(vec![*r], 8))])).collect()),
        ));
    }
    V::seq(f)
}
pub fn parse_mobility_restriction_list(v: &V) -> Option<MobilityRestriction> {
    let p3 = |x: &V| -> Option<[u8; 3]> { x.bytes()?.try_into().ok() };
    Some(MobilityRestriction {
        serving: p3(v.get("servingPLMN")?)?,
        equivalent: v.get("equivalentPLMNs").map(|l| l.items().iter().filter_map(p3).collect()).unwrap_or_default(),
        rat: v
            .get("rATRestrictions")
            .map(|l| {
                l.items()
                    .iter()
                    .filter_map(|it| Some((p3(it.get("pLMNIdentity")?)?, *it.get("rATRestrictionInformation")?.bytes()?.first()?)))
                    .collect()
            })
            .unwrap_or_default(),
    })
}
/// Optional IEs of HANDOVER REQUEST that the AMF passes from the UE context (TS 38.413 V19.4.0 9.2.3.4; 8.4.2.2 says what the
/// target does with each): Core Network Assistance Information for RRC INACTIVE (the APER value of [`cn_assist_inactive`]),
/// Trace Activation, Mobility Restriction List, Location Reporting Request Type.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HoRequestOptional {
    pub cn_assist: Option<Vec<u8>>,
    pub trace: Option<TraceActivationInfo>,
    pub mobility_restriction: Option<MobilityRestriction>,
    pub location_reporting: Option<LocationReportingRequest>,
}
/// Add the optional IEs to a HANDOVER REQUEST in the order of the ASN.1 IE container.
pub fn handover_request_optional(p: Pdu, o: &HoRequestOptional) -> Pdu {
    let cn = o.cn_assist.as_deref().and_then(|b| decode_standalone(&CN_ASSIST_INACTIVE, b).ok());
    p.with_opt(ID_CORE_NETWORK_ASSISTANCE_INFORMATION_FOR_INACTIVE, cn)
        .with_opt(ID_TRACE_ACTIVATION, o.trace.as_ref().map(trace_activation))
        .with_opt(ID_MOBILITY_RESTRICTION_LIST, o.mobility_restriction.as_ref().map(mobility_restriction_list))
        .with_opt(ID_LOCATION_REPORTING_REQUEST_TYPE, o.location_reporting.as_ref().map(location_reporting_request_type))
        .ordered()
}
/// PDU Session Resource Information Item of the Source to Target container (9.3.1.29): the session's QoS flows, each with DL
/// Forwarding "dl-forwarding-proposed" when `dl_forwarding` lists it, and the DRB to QoS flow mapping (DRB, QFIs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PduSessionResourceInformation {
    pub session: u8,
    pub flows: Vec<u8>,
    pub dl_forwarding: Vec<u8>,
    pub drbs: Vec<(u8, Vec<u8>)>,
}
fn pdu_session_resource_information(s: &PduSessionResourceInformation) -> V {
    let flows = s
        .flows
        .iter()
        .map(|q| {
            let mut f = vec![("qosFlowIdentifier", i(u64::from(*q)))];
            if s.dl_forwarding.contains(q) {
                f.push(("dLForwarding", V::Enum(0)));
            }
            V::seq(f)
        })
        .collect();
    let mut f = vec![("pDUSessionID", i(u64::from(s.session))), ("qosFlowInformationList", V::List(flows))];
    if !s.drbs.is_empty() {
        f.push((
            "dRBsToQosFlowsMappingList",
            V::List(
                s.drbs
                    .iter()
                    .map(|(d, qs)| {
                        V::seq(vec![
                            ("dRB-ID", i(u64::from(*d))),
                            ("associatedQosFlowList", V::List(qs.iter().map(|q| V::seq(vec![("qosFlowIdentifier", i(u64::from(*q)))])).collect())),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    V::seq(f)
}
/// SourceNGRANNode-ToTargetNGRANNode-TransparentContainer with the UE History Information (9.3.1.95: last visited NR cells
/// (NR Cell Identity, time the UE stayed in the cell in s, 0..4095), most recent first, at most maxnoofCellsinUEHistoryInfo =
/// 16) and the PDU Session Resource Information List.
pub fn src_to_tgt_container_history(rrc: &[u8], plmn: [u8; 3], target_nci: u64, history: &[(u64, u16)], sessions: &[PduSessionResourceInformation]) -> Vec<u8> {
    let cell = |nci: u64| V::choice("nR-CGI", V::seq(vec![("pLMNIdentity", oct(&plmn)), ("nRCellIdentity", bit_string(nci, 36))]));
    let hist = history
        .iter()
        .take(16)
        .map(|(nci, secs)| {
            V::seq(vec![(
                "lastVisitedCellInformation",
                V::choice(
                    "nGRANCell",
                    V::seq(vec![("globalCellID", cell(*nci)), ("cellType", V::seq(vec![("cellSize", V::Enum(2))])), ("timeUEStayedInCell", i(u64::from((*secs).min(4095))))]),
                ),
            )])
        })
        .collect();
    let mut f = vec![("rRCContainer", oct(rrc))];
    if !sessions.is_empty() {
        f.push(("pDUSessionResourceInformationList", V::List(sessions.iter().map(pdu_session_resource_information).collect())));
    }
    f.push(("targetCell-ID", cell(target_nci)));
    f.push(("uEHistoryInformation", V::List(hist)));
    transfer(&SRC_TO_TGT_CONTAINER, &V::Seq(f))
}
/// The UE History Information of a Source to Target container: (NR Cell Identity, time stayed in s), most recent first.
pub fn parse_src_to_tgt_history(container: &[u8]) -> Vec<(u64, u16)> {
    let Ok(v) = decode_standalone(&SRC_TO_TGT_CONTAINER, container) else { return Vec::new() };
    v.get("uEHistoryInformation")
        .map(V::items)
        .unwrap_or_default()
        .iter()
        .filter_map(|it| {
            let V::Choice("nGRANCell", c) = it.get("lastVisitedCellInformation")? else { return None };
            let V::Choice("nR-CGI", g) = c.get("globalCellID")? else { return None };
            let b = g.get("nRCellIdentity")?.bytes()?;
            let mut nci = 0u64;
            for k in 0..36 {
                nci = (nci << 1) | u64::from((b.get(k / 8)? >> (7 - k % 8)) & 1);
            }
            Some((nci, c.get("timeUEStayedInCell")?.int()? as u16))
        })
        .collect()
}
/// SourceNGRANNode-ToTargetNGRANNode-TransparentContainer with the PDU Session Resource Information List.
pub fn src_to_tgt_container_sessions(rrc: &[u8], plmn: [u8; 3], target_nci: u64, history_nci: u64, sessions: &[PduSessionResourceInformation]) -> Vec<u8> {
    let base = src_to_tgt_container(rrc, plmn, target_nci, history_nci);
    if sessions.is_empty() {
        return base;
    }
    let Ok(V::Seq(mut f)) = decode_standalone(&SRC_TO_TGT_CONTAINER, &base) else { return base };
    f.insert(1, ("pDUSessionResourceInformationList", V::List(sessions.iter().map(pdu_session_resource_information).collect())));
    transfer(&SRC_TO_TGT_CONTAINER, &V::Seq(f))
}
/// The PDU Session Resource Information List of a Source to Target container.
pub fn parse_src_to_tgt_sessions(container: &[u8]) -> Vec<PduSessionResourceInformation> {
    let Ok(v) = decode_standalone(&SRC_TO_TGT_CONTAINER, container) else { return Vec::new() };
    let n = |x: Option<&V>| x.and_then(V::int).map_or(0, |k| k as u8);
    v.get("pDUSessionResourceInformationList")
        .map(V::items)
        .unwrap_or_default()
        .iter()
        .map(|it| {
            let flows = it.get("qosFlowInformationList").map(V::items).unwrap_or_default();
            PduSessionResourceInformation {
                session: n(it.get("pDUSessionID")),
                flows: flows.iter().map(|f| n(f.get("qosFlowIdentifier"))).collect(),
                dl_forwarding: flows.iter().filter(|f| f.get("dLForwarding").is_some()).map(|f| n(f.get("qosFlowIdentifier"))).collect(),
                drbs: it
                    .get("dRBsToQosFlowsMappingList")
                    .map(V::items)
                    .unwrap_or_default()
                    .iter()
                    .map(|d| (n(d.get("dRB-ID")), d.get("associatedQosFlowList").map(V::items).unwrap_or_default().iter().map(|q| n(q.get("qosFlowIdentifier"))).collect()))
                    .collect(),
            }
        })
        .collect()
}
/// Handover Request Acknowledge Transfer content (9.3.4.11) as the target builds it: DL NG-U tunnel, DL forwarding tunnel (when
/// it accepts DL forwarding for at least one flow), Security Result (integrity, confidentiality: 0 performed, 1 not-performed),
/// set-up QoS flows with Data Forwarding Accepted, failed flows with cause, Data Forwarding Response DRB List (DRB, DL forwarding
/// tunnel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoAckTransfer {
    pub dl: ([u8; 4], u32),
    pub dl_forwarding: Option<([u8; 4], u32)>,
    pub security_result: Option<(u16, u16)>,
    pub flows: Vec<(u8, bool)>,
    pub failed: Vec<(u8, V)>,
    pub drb_forwarding: Vec<(u8, ([u8; 4], u32))>,
}
pub fn tr_handover_ack_full(t: &HoAckTransfer) -> Vec<u8> {
    let mut f = vec![("dL-NGU-UP-TNLInformation", gtp_tunnel(t.dl.0, t.dl.1))];
    if let Some((a, k)) = t.dl_forwarding {
        f.push(("dLForwardingUP-TNLInformation", gtp_tunnel(a, k)));
    }
    if let Some((ip, cp)) = t.security_result {
        f.push(("securityResult", V::seq(vec![("integrityProtectionResult", V::Enum(ip)), ("confidentialityProtectionResult", V::Enum(cp))])));
    }
    f.push((
        "qosFlowSetupResponseList",
        V::List(
            t.flows
                .iter()
                .map(|(q, acc)| {
                    let mut g = vec![("qosFlowIdentifier", i(u64::from(*q)))];
                    if *acc {
                        g.push(("dataForwardingAccepted", V::Enum(0)));
                    }
                    V::seq(g)
                })
                .collect(),
        ),
    ));
    if !t.failed.is_empty() {
        f.push(("qosFlowFailedToSetupList", V::List(t.failed.iter().map(|(q, c)| V::seq(vec![("qosFlowIdentifier", i(u64::from(*q))), ("cause", c.clone())])).collect())));
    }
    if !t.drb_forwarding.is_empty() {
        f.push(("dataForwardingResponseDRBList", drb_forwarding_list(&t.drb_forwarding)));
    }
    transfer(&TR_HO_ACK, &V::Seq(f))
}
fn drb_forwarding_list(l: &[(u8, ([u8; 4], u32))]) -> V {
    V::List(l.iter().map(|(d, (a, k))| V::seq(vec![("dRB-ID", i(u64::from(*d))), ("dLForwardingUP-TNLInformation", gtp_tunnel(*a, *k))])).collect())
}
fn tunnel_of(v: &V) -> Option<([u8; 4], u32)> {
    let V::Choice(_, t) = v else { return None };
    let a = t.get("transportLayerAddress")?.bytes()?;
    let k = t.get("gTP-TEID")?.bytes()?;
    Some((a.get(..4)?.try_into().ok()?, u32::from_be_bytes(k.try_into().ok()?)))
}
pub fn parse_tr_handover_ack(b: &[u8]) -> Option<HoAckTransfer> {
    let v = decode_standalone(&TR_HO_ACK, b).ok()?;
    let n = |x: Option<&V>| x.and_then(V::int).map_or(0, |k| k as u8);
    Some(HoAckTransfer {
        dl: tunnel_of(v.get("dL-NGU-UP-TNLInformation")?)?,
        dl_forwarding: v.get("dLForwardingUP-TNLInformation").and_then(tunnel_of),
        security_result: v.get("securityResult").and_then(|s| Some((s.get("integrityProtectionResult")?.en()?, s.get("confidentialityProtectionResult")?.en()?))),
        flows: v.get("qosFlowSetupResponseList").map(V::items).unwrap_or_default().iter().map(|f| (n(f.get("qosFlowIdentifier")), f.get("dataForwardingAccepted").is_some())).collect(),
        failed: v
            .get("qosFlowFailedToSetupList")
            .map(V::items)
            .unwrap_or_default()
            .iter()
            .filter_map(|f| Some((n(f.get("qosFlowIdentifier")), f.get("cause")?.clone())))
            .collect(),
        drb_forwarding: v
            .get("dataForwardingResponseDRBList")
            .map(V::items)
            .unwrap_or_default()
            .iter()
            .filter_map(|d| Some((n(d.get("dRB-ID")), tunnel_of(d.get("dLForwardingUP-TNLInformation")?)?)))
            .collect(),
    })
}
/// Handover Command Transfer (9.3.4.10): DL forwarding tunnel, QoS flows to be forwarded, Data Forwarding Response DRB List.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HoCommandTransfer {
    pub dl_forwarding: Option<([u8; 4], u32)>,
    pub flows: Vec<u8>,
    pub drb_forwarding: Vec<(u8, ([u8; 4], u32))>,
}
pub fn tr_handover_command(t: &HoCommandTransfer) -> Vec<u8> {
    let mut f = Vec::new();
    if let Some((a, k)) = t.dl_forwarding {
        f.push(("dLForwardingUP-TNLInformation", gtp_tunnel(a, k)));
    }
    if !t.flows.is_empty() {
        f.push(("qosFlowToBeForwardedList", V::List(t.flows.iter().map(|q| V::seq(vec![("qosFlowIdentifier", i(u64::from(*q)))])).collect())));
    }
    if !t.drb_forwarding.is_empty() {
        f.push(("dataForwardingResponseDRBList", drb_forwarding_list(&t.drb_forwarding)));
    }
    transfer(&TR_HO_CMD, &V::Seq(f))
}
pub fn parse_tr_handover_command(b: &[u8]) -> Option<HoCommandTransfer> {
    let v = decode_standalone(&TR_HO_CMD, b).ok()?;
    let n = |x: Option<&V>| x.and_then(V::int).map_or(0, |k| k as u8);
    Some(HoCommandTransfer {
        dl_forwarding: v.get("dLForwardingUP-TNLInformation").and_then(tunnel_of),
        flows: v.get("qosFlowToBeForwardedList").map(V::items).unwrap_or_default().iter().map(|f| n(f.get("qosFlowIdentifier"))).collect(),
        drb_forwarding: v
            .get("dataForwardingResponseDRBList")
            .map(V::items)
            .unwrap_or_default()
            .iter()
            .filter_map(|d| Some((n(d.get("dRB-ID")), tunnel_of(d.get("dLForwardingUP-TNLInformation")?)?)))
            .collect(),
    })
}
/// HANDOVER COMMAND whose PDU Session Resource Handover List carries each session's Handover Command Transfer.
pub fn handover_command_transfers(amf: u64, ran: u32, container: &[u8], forwarded: &[(u8, Vec<u8>)]) -> Pdu {
    let p = ids(Pdu::new(&HANDOVER_COMMAND), amf, ran).with(ID_HANDOVER_TYPE, V::Enum(0));
    let p = if forwarded.is_empty() {
        p
    } else {
        p.with(ID_PDU_SESSION_RESOURCE_HANDOVER_LIST, V::List(forwarded.iter().map(|(s, t)| pdu_item(*s, "handoverCommandTransfer", t)).collect()))
    };
    p.with(ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER, oct(container))
}
/// PDUSessionResourceSetupRequestTransfer with the Data Forwarding Not Possible IE (`no_forwarding`) and the UP Security
/// Indication (`security`: integrity, confidentiality indication 0 required / 1 preferred / 2 not-needed).
pub fn tr_setup_request_ext(upf: [u8; 4], teid: u32, qfi: u8, five_qi: u8, no_forwarding: bool, security: Option<(u16, u16)>) -> Vec<u8> {
    let Ok(V::Seq(f)) = decode_standalone(&TR_SETUP_REQUEST, &tr_setup_request(upf, teid, qfi, five_qi)) else { unreachable!() };
    let Some((_, V::Ies(mut ies))) = f.into_iter().next() else { unreachable!() };
    if no_forwarding {
        ies.insert(1, Ie { id: ID_DATA_FORWARDING_NOT_POSSIBLE, crit: Crit::Reject, val: IeVal::V(V::Enum(0)) });
    }
    if let Some((ip, cp)) = security {
        let at = ies.iter().position(|x| x.id == ID_PDU_SESSION_TYPE).map_or(ies.len(), |k| k + 1);
        ies.insert(at, Ie { id: ID_SECURITY_INDICATION, crit: Crit::Reject, val: IeVal::V(security_indication(ip, cp)) });
    }
    transfer(&TR_SETUP_REQUEST, &V::seq(vec![("protocolIEs", V::Ies(ies))]))
}
/// (Data Forwarding Not Possible, Security Indication, QFIs) of a PDUSessionResourceSetupRequestTransfer (the
/// handoverRequestTransfer of a HANDOVER REQUEST).
pub fn parse_setup_request_forwarding(b: &[u8]) -> (bool, Option<(u16, u16)>, Vec<u8>) {
    let Ok(v) = decode_standalone(&TR_SETUP_REQUEST, b) else { return (false, None, Vec::new()) };
    let Some(V::Ies(ies)) = v.get("protocolIEs") else { return (false, None, Vec::new()) };
    let val = |id: u16| ies.iter().find(|x| x.id == id).and_then(|x| if let IeVal::V(v) = &x.val { Some(v) } else { None });
    let sec = val(ID_SECURITY_INDICATION).and_then(|s| Some((s.get("integrityProtectionIndication")?.en()?, s.get("confidentialityProtectionIndication")?.en()?)));
    let qfis = val(ID_QOS_FLOW_SETUP_REQUEST_LIST)
        .map(V::items)
        .unwrap_or_default()
        .iter()
        .filter_map(|f| f.get("qosFlowIdentifier").and_then(V::int).map(|q| q as u8))
        .collect();
    (val(ID_DATA_FORWARDING_NOT_POSSIBLE).is_some(), sec, qfis)
}
/// HANDOVER REQUEST ACKNOWLEDGE with the PDU Session Resource Failed to Setup List (session, Handover Resource Allocation
/// Unsuccessful Transfer).
pub fn handover_request_ack_failed(amf: u64, ran: u32, admitted: &[(u8, Vec<u8>)], failed: &[(u8, Vec<u8>)], container: &[u8]) -> Pdu {
    let p = handover_request_ack(amf, ran, admitted, container);
    if failed.is_empty() {
        return p;
    }
    p.with(
        ID_PDU_SESSION_RESOURCE_FAILED_TO_SETUP_LIST_HO_ACK,
        V::List(failed.iter().map(|(s, t)| pdu_item(*s, "handoverResourceAllocationUnsuccessfulTransfer", t)).collect()),
    )
    .ordered()
}
pub fn handover_request_ack(amf: u64, ran: u32, admitted: &[(u8, Vec<u8>)], container: &[u8]) -> Pdu {
    ids(Pdu::new(&HANDOVER_REQUEST_ACK), amf, ran)
        .with(
            ID_PDU_SESSION_RESOURCE_ADMITTED_LIST,
            V::List(admitted.iter().map(|(s, t)| pdu_item(*s, "handoverRequestAcknowledgeTransfer", t)).collect()),
        )
        .with(ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER, oct(container))
}
pub fn handover_failure(amf: u64, cause: V) -> Pdu {
    Pdu::new(&HANDOVER_FAILURE).with(ID_AMF_UE_NGAP_ID, amf_ue(amf)).with(ID_CAUSE, cause)
}
pub fn handover_notify(amf: u64, ran: u32, uli: V) -> Pdu {
    ids(Pdu::new(&HANDOVER_NOTIFY), amf, ran).with(ID_USER_LOCATION_INFORMATION, uli)
}
pub fn handover_cancel(amf: u64, ran: u32, cause: V) -> Pdu {
    ids(Pdu::new(&HANDOVER_CANCEL), amf, ran).with(ID_CAUSE, cause)
}
pub fn handover_cancel_ack(amf: u64, ran: u32) -> Pdu {
    ids(Pdu::new(&HANDOVER_CANCEL_ACK), amf, ran)
}
pub fn path_switch_request(ran: u32, source_amf: u64, uli: V, sec: V, sessions: &[(u8, Vec<u8>)]) -> Pdu {
    Pdu::new(&PATH_SWITCH_REQUEST)
        .with(ID_RAN_UE_NGAP_ID, ran_ue(ran))
        .with(ID_SOURCE_AMF_UE_NGAP_ID, amf_ue(source_amf))
        .with(ID_USER_LOCATION_INFORMATION, uli)
        .with(ID_UE_SECURITY_CAPABILITIES, sec)
        .with(
            ID_PDU_SESSION_RESOURCE_TO_BE_SWITCHED_DL_LIST,
            V::List(sessions.iter().map(|(s, t)| pdu_item(*s, "pathSwitchRequestTransfer", t)).collect()),
        )
}
/// Security Indication (9.3.1.27): integrity / confidentiality protection indication (0 required, 1 preferred, 2 not-needed).
pub fn security_indication(integrity: u16, confidentiality: u16) -> V {
    V::seq(vec![("integrityProtectionIndication", V::Enum(integrity)), ("confidentialityProtectionIndication", V::Enum(confidentiality))])
}
/// Path Switch Request Transfer with the User Plane Security Information (9.3.1.60): `result` = (integrity, confidentiality)
/// protection result (0 performed, 1 not-performed), `policy` = the UE's UP security policy received from the source node.
pub fn tr_path_switch_request_sec(addr: [u8; 4], teid: u32, qfis: &[u8], result: (u16, u16), policy: (u16, u16)) -> Vec<u8> {
    let upsec = V::seq(vec![
        ("securityResult", V::seq(vec![("integrityProtectionResult", V::Enum(result.0)), ("confidentialityProtectionResult", V::Enum(result.1))])),
        ("securityIndication", security_indication(policy.0, policy.1)),
    ]);
    transfer(
        &TR_PS_REQ,
        &V::seq(vec![
            ("dL-NGU-UP-TNLInformation", gtp_tunnel(addr, teid)),
            ("userPlaneSecurityInformation", upsec),
            (
                "qosFlowAcceptedList",
                V::List(qfis.iter().map(|q| V::seq(vec![("qosFlowIdentifier", i(u64::from(*q)))])).collect()),
            ),
        ]),
    )
}
/// Path Switch Request Acknowledge Transfer with the SMF's stored UP security policy (sent on a mismatch, TS 33.501 6.6.1).
pub fn tr_path_switch_ack_sec(ul: Option<([u8; 4], u32)>, policy: Option<(u16, u16)>) -> Vec<u8> {
    let mut f = Vec::new();
    if let Some((a, t)) = ul {
        f.push(("uL-NGU-UP-TNLInformation", gtp_tunnel(a, t)));
    }
    if let Some((ip, cp)) = policy {
        f.push(("securityIndication", security_indication(ip, cp)));
    }
    transfer(&TR_PS_ACK, &V::Seq(f))
}
pub fn tr_path_switch_request(addr: [u8; 4], teid: u32, qfis: &[u8]) -> Vec<u8> {
    transfer(
        &TR_PS_REQ,
        &V::seq(vec![
            ("dL-NGU-UP-TNLInformation", gtp_tunnel(addr, teid)),
            (
                "qosFlowAcceptedList",
                V::List(qfis.iter().map(|q| V::seq(vec![("qosFlowIdentifier", i(u64::from(*q)))])).collect()),
            ),
        ]),
    )
}
pub fn tr_path_switch_ack(ul: Option<([u8; 4], u32)>) -> Vec<u8> {
    let mut f = Vec::new();
    if let Some((a, t)) = ul {
        f.push(("uL-NGU-UP-TNLInformation", gtp_tunnel(a, t)));
    }
    transfer(&TR_PS_ACK, &V::Seq(f))
}
/// One QoS Flow Add or Modify Request Item (9.3.4.3): QFI and, when given, the QoS Flow Level QoS Parameters as a non-dynamic
/// 5QI with ARP priority level (pre-emption capability "shall-not-trigger", vulnerability "pre-emptable", as tr_setup_request).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QosFlowAddOrModify {
    pub qfi: u8,
    pub params: Option<(u16, u8)>,
}
/// PDU Session Resource Modify Request Transfer (9.3.4.3) content.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModifyRequestTransfer {
    pub session_ambr: Option<(u64, u64)>,
    pub add_or_modify: Vec<QosFlowAddOrModify>,
    pub release: Vec<(u8, V)>,
}
fn qos_flow_level_params(five_qi: u16, arp: u8) -> V {
    V::seq(vec![
        ("qosCharacteristics", V::choice("nonDynamic5QI", V::seq(vec![("fiveQI", i(u64::from(five_qi)))]))),
        ("allocationAndRetentionPriority", V::seq(vec![("priorityLevelARP", i(u64::from(arp))), ("pre-emptionCapability", V::Enum(0)), ("pre-emptionVulnerability", V::Enum(1))])),
    ])
}
pub fn tr_modify_request(t: &ModifyRequestTransfer) -> Vec<u8> {
    let mut ies = Vec::new();
    if let Some((dl, ul)) = t.session_ambr {
        ies.push(Ie {
            id: ID_PDU_SESSION_AGGREGATE_MAXIMUM_BIT_RATE,
            crit: Crit::Reject,
            val: IeVal::V(V::seq(vec![("pDUSessionAggregateMaximumBitRateDL", i(dl)), ("pDUSessionAggregateMaximumBitRateUL", i(ul))])),
        });
    }
    if !t.add_or_modify.is_empty() {
        let l = t
            .add_or_modify
            .iter()
            .map(|f| {
                let mut g = vec![("qosFlowIdentifier", i(u64::from(f.qfi)))];
                if let Some((q, arp)) = f.params {
                    g.push(("qosFlowLevelQosParameters", qos_flow_level_params(q, arp)));
                }
                V::seq(g)
            })
            .collect();
        ies.push(Ie { id: ID_QOS_FLOW_ADD_OR_MODIFY_REQUEST_LIST, crit: Crit::Reject, val: IeVal::V(V::List(l)) });
    }
    if !t.release.is_empty() {
        let l = t.release.iter().map(|(q, c)| V::seq(vec![("qosFlowIdentifier", i(u64::from(*q))), ("cause", c.clone())])).collect();
        ies.push(Ie { id: ID_QOS_FLOW_TO_RELEASE_LIST, crit: Crit::Reject, val: IeVal::V(V::List(l)) });
    }
    transfer(&TR_MOD_REQUEST, &V::seq(vec![("protocolIEs", V::Ies(ies))]))
}
pub fn parse_tr_modify_request(b: &[u8]) -> Option<ModifyRequestTransfer> {
    let v = decode_standalone(&TR_MOD_REQUEST, b).ok()?;
    let Some(V::Ies(ies)) = v.get("protocolIEs") else { return None };
    let val = |id: u16| ies.iter().find(|x| x.id == id).and_then(|x| if let IeVal::V(v) = &x.val { Some(v) } else { None });
    let n = |x: Option<&V>| x.and_then(V::int).map_or(0, |k| k as u8);
    Some(ModifyRequestTransfer {
        session_ambr: val(ID_PDU_SESSION_AGGREGATE_MAXIMUM_BIT_RATE)
            .and_then(|a| Some((a.get("pDUSessionAggregateMaximumBitRateDL")?.int()? as u64, a.get("pDUSessionAggregateMaximumBitRateUL")?.int()? as u64))),
        add_or_modify: val(ID_QOS_FLOW_ADD_OR_MODIFY_REQUEST_LIST)
            .map(V::items)
            .unwrap_or_default()
            .iter()
            .map(|f| QosFlowAddOrModify {
                qfi: n(f.get("qosFlowIdentifier")),
                params: f.get("qosFlowLevelQosParameters").and_then(|p| {
                    let q = match p.get("qosCharacteristics")? {
                        V::Choice("nonDynamic5QI", d) => d.get("fiveQI")?.int()? as u16,
                        _ => return None,
                    };
                    Some((q, p.get("allocationAndRetentionPriority")?.get("priorityLevelARP")?.int()? as u8))
                }),
            })
            .collect(),
        release: val(ID_QOS_FLOW_TO_RELEASE_LIST)
            .map(V::items)
            .unwrap_or_default()
            .iter()
            .filter_map(|f| Some((n(f.get("qosFlowIdentifier")), f.get("cause")?.clone())))
            .collect(),
    })
}
/// PDU Session Resource Modify Response Transfer (9.3.4.4): QoS flows set up or modified, QoS flows failed with cause.
pub fn tr_modify_response(ok: &[u8], failed: &[(u8, V)]) -> Vec<u8> {
    let mut f = Vec::new();
    if !ok.is_empty() {
        f.push(("qosFlowAddOrModifyResponseList", V::List(ok.iter().map(|q| V::seq(vec![("qosFlowIdentifier", i(u64::from(*q)))])).collect())));
    }
    if !failed.is_empty() {
        f.push(("qosFlowFailedToAddOrModifyList", V::List(failed.iter().map(|(q, c)| V::seq(vec![("qosFlowIdentifier", i(u64::from(*q))), ("cause", c.clone())])).collect())));
    }
    transfer(&TR_MOD_RESPONSE, &V::Seq(f))
}
/// (QoS flows set up or modified, QoS flows failed with cause) of a PDU Session Resource Modify Response Transfer.
pub fn parse_tr_modify_response(b: &[u8]) -> Option<(Vec<u8>, Vec<(u8, V)>)> {
    let v = decode_standalone(&TR_MOD_RESPONSE, b).ok()?;
    let n = |x: Option<&V>| x.and_then(V::int).map_or(0, |k| k as u8);
    Some((
        v.get("qosFlowAddOrModifyResponseList").map(V::items).unwrap_or_default().iter().map(|f| n(f.get("qosFlowIdentifier"))).collect(),
        v.get("qosFlowFailedToAddOrModifyList").map(V::items).unwrap_or_default().iter().filter_map(|f| Some((n(f.get("qosFlowIdentifier")), f.get("cause")?.clone()))).collect(),
    ))
}
/// PDU SESSION RESOURCE MODIFY RESPONSE whose Modify List carries each session's Modify Response Transfer.
pub fn pdu_session_resource_modify_response_transfers(amf: u64, ran: u32, ok: &[(u8, Vec<u8>)], failed: &[(u8, Vec<u8>)]) -> Pdu {
    let p = ids(Pdu::new(&PDU_RES_MODIFY_RESPONSE), amf, ran);
    let p = if ok.is_empty() { p } else { p.with(ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_RES, V::List(ok.iter().map(|(s, t)| pdu_item(*s, "pDUSessionResourceModifyResponseTransfer", t)).collect())) };
    if failed.is_empty() {
        p
    } else {
        p.with(ID_PDU_SESSION_RESOURCE_FAILED_TO_MODIFY_LIST_MOD_RES, V::List(failed.iter().map(|(s, t)| pdu_item(*s, "pDUSessionResourceModifyUnsuccessfulTransfer", t)).collect()))
    }
}
/// PDUSessionResourceModifyUnsuccessfulTransfer (cause, optional diagnostics).
pub fn tr_mod_unsuccessful(cause: V) -> Vec<u8> {
    transfer(&TR_MOD_UNSUCC, &V::seq(vec![("cause", cause)]))
}
/// Transfers that carry only a Cause (path switch unsuccessful, notify released, ...).
pub fn tr_cause(cause: V) -> Vec<u8> {
    transfer(&TR_RELEASE_CMD, &V::seq(vec![("cause", cause)]))
}
/// The Cause of a cause-only transfer (Path Switch Request Unsuccessful Transfer, TS 38.413 V19.4.0 9.3.4.20).
pub fn parse_tr_cause(b: &[u8]) -> Option<V> {
    decode_standalone(&TR_RELEASE_CMD, b).ok()?.get("cause").cloned()
}
/// PDU sessions of a PATH SWITCH REQUEST FAILURE (TS 38.413 V19.4.0 9.2.3.10): (PDU Session ID, Cause of its Path Switch Request
/// Unsuccessful Transfer, `None` when the transfer does not decode).
pub fn parse_path_switch_request_failure(p: &Pdu) -> Vec<(u8, Option<V>)> {
    p.get(ID_PDU_SESSION_RESOURCE_RELEASED_LIST_PS_FAIL)
        .map(V::items)
        .unwrap_or_default()
        .iter()
        .filter_map(|it| {
            let psi = it.get("pDUSessionID").and_then(V::int)? as u8;
            Some((psi, it.get("pathSwitchRequestUnsuccessfulTransfer").and_then(V::bytes).and_then(parse_tr_cause)))
        })
        .collect()
}
pub fn path_switch_request_ack(amf: u64, ran: u32, sec: V, switched: &[(u8, Vec<u8>)], allowed: &[V]) -> Pdu {
    ids(Pdu::new(&PATH_SWITCH_REQUEST_ACK), amf, ran)
        .with(ID_SECURITY_CONTEXT, sec)
        .with(
            ID_PDU_SESSION_RESOURCE_SWITCHED_LIST,
            V::List(switched.iter().map(|(s, t)| pdu_item(*s, "pathSwitchRequestAcknowledgeTransfer", t)).collect()),
        )
        .with(ID_ALLOWED_NSSAI, V::List(allowed.iter().map(|n| V::seq(vec![("s-NSSAI", n.clone())])).collect()))
}
/// INITIAL CONTEXT SETUP FAILURE (TS 38.413 V19.4.0 8.3.1.3, 9.2.2.3) with `cause`.
pub fn initial_context_setup_failure(amf: u64, ran: u32, cause: V) -> Pdu {
    ids(Pdu::new(&ICS_FAILURE), amf, ran).with(ID_CAUSE, cause)
}
pub fn path_switch_request_failure(amf: u64, ran: u32, released: &[(u8, Vec<u8>)]) -> Pdu {
    ids(Pdu::new(&PATH_SWITCH_REQUEST_FAILURE), amf, ran).with(
        ID_PDU_SESSION_RESOURCE_RELEASED_LIST_PS_FAIL,
        V::List(released.iter().map(|(s, t)| pdu_item(*s, "pathSwitchRequestUnsuccessfulTransfer", t)).collect()),
    )
}
/// DRB status entry for the RAN status transfer: 12-bit SNs.
pub fn drb_status12(drb: u8, ul: (u16, u32), dl: (u16, u32), ul_bitmap: Option<(Vec<u8>, u32)>) -> V {
    let count = |c: (u16, u32)| V::seq(vec![("pDCP-SN12", i(u64::from(c.0))), ("hFN-PDCP-SN12", i(u64::from(c.1)))]);
    let mut ulf = vec![("uL-COUNTValue", count(ul))];
    if let Some((b, n)) = ul_bitmap {
        ulf.push(("receiveStatusOfUL-PDCP-SDUs", V::Bits(b, n)));
    }
    V::seq(vec![
        ("dRB-ID", i(u64::from(drb))),
        ("dRBStatusUL", V::choice("dRBStatusUL12", V::Seq(ulf))),
        ("dRBStatusDL", V::choice("dRBStatusDL12", V::seq(vec![("dL-COUNTValue", count(dl))]))),
    ])
}
pub fn ran_status_transfer(uplink: bool, amf: u64, ran: u32, drbs: Vec<V>) -> Pdu {
    let def: &'static MsgDef = if uplink { &UL_RAN_STATUS_TRANSFER } else { &DL_RAN_STATUS_TRANSFER };
    ids(Pdu::new(def), amf, ran).with(
        ID_RAN_STATUS_TRANSFER_TRANSPARENT_CONTAINER,
        V::seq(vec![("dRBsSubjectToStatusTransferList", V::List(drbs))]),
    )
}
pub fn ue_radio_capability_info_indication(amf: u64, ran: u32, cap: &[u8]) -> Pdu {
    ids(Pdu::new(&UE_RADIO_CAP_INFO_INDICATION), amf, ran).with(ID_UE_RADIO_CAPABILITY, oct(cap))
}
/// UE Radio Capability Info Indication (TS 38.413 V19.4.0 9.2.13.1) with the UE Radio Capability for Paging (9.3.1.68:
/// `paging_nr` = an encoded UERadioPagingInformation, `paging_eutra` = the E-UTRA one) and the UE Radio Capability - E-UTRA
/// Format (`eutra`: an E-UTRA UERadioAccessCapabilityInformation, TS 36.331), each when known.
pub fn ue_radio_capability_info_indication_full(amf: u64, ran: u32, cap: &[u8], paging_nr: Option<&[u8]>, paging_eutra: Option<&[u8]>, eutra: Option<&[u8]>) -> Pdu {
    let mut f = Vec::new();
    if let Some(b) = paging_nr {
        f.push(("uERadioCapabilityForPagingOfNR", oct(b)));
    }
    if let Some(b) = paging_eutra {
        f.push(("uERadioCapabilityForPagingOfEUTRA", oct(b)));
    }
    ue_radio_capability_info_indication(amf, ran, cap)
        .with_opt(ID_UE_RADIO_CAPABILITY_FOR_PAGING, (!f.is_empty()).then(|| V::seq(f)))
        .with_opt(ID_UE_RADIO_CAPABILITY_EUTRA_FORMAT, eutra.map(oct))
}
pub fn ue_radio_capability_check_request(amf: u64, ran: u32, cap: Option<&[u8]>) -> Pdu {
    ids(Pdu::new(&UE_RADIO_CAP_CHECK_REQUEST), amf, ran).with_opt(ID_UE_RADIO_CAPABILITY, cap.map(oct))
}
pub fn ue_radio_capability_check_response(amf: u64, ran: u32, ims_voice_supported: bool) -> Pdu {
    ids(Pdu::new(&UE_RADIO_CAP_CHECK_RESPONSE), amf, ran).with(ID_IMS_VOICE_SUPPORT_INDICATOR, V::Enum(u16::from(!ims_voice_supported)))
}
pub fn rrc_inactive_transition_report(amf: u64, ran: u32, connected: bool, uli: V) -> Pdu {
    ids(Pdu::new(&RRC_INACTIVE_TRANSITION_REPORT), amf, ran)
        .with(ID_RRC_STATE, V::Enum(u16::from(connected)))
        .with(ID_USER_LOCATION_INFORMATION, uli)
}
pub fn ue_context_suspend_request(amf: u64, ran: u32, sessions: &[u8]) -> Pdu {
    let p = ids(Pdu::new(&UE_CTX_SUSPEND_REQUEST), amf, ran);
    if sessions.is_empty() {
        p
    } else {
        p.with(
            ID_PDU_SESSION_RESOURCE_SUSPEND_LIST_SUS_REQ,
            V::List(sessions.iter().map(|s| pdu_item(*s, "uEContextSuspendRequestTransfer", &transfer(&TR_SUSPEND, &V::seq(vec![])))).collect()),
        )
    }
}
pub fn ue_context_suspend_response(amf: u64, ran: u32, sec: Option<V>) -> Pdu {
    ids(Pdu::new(&UE_CTX_SUSPEND_RESPONSE), amf, ran).with_opt(ID_SECURITY_CONTEXT, sec)
}
pub fn ue_context_suspend_failure(amf: u64, ran: u32, cause: V) -> Pdu {
    ids(Pdu::new(&UE_CTX_SUSPEND_FAILURE), amf, ran).with(ID_CAUSE, cause)
}
pub fn ue_context_resume_request(amf: u64, ran: u32, sessions: &[u8], failed: &[(u8, V)]) -> Pdu {
    // RRC-Resume-Cause is mandatory (TS 38.413 9.2.2.? ASN.1: id-RRC-Resume-Cause, ignore, mandatory); 4 = mo-Data.
    let p = ids(Pdu::new(&UE_CTX_RESUME_REQUEST), amf, ran).with(ID_RRC_RESUME_CAUSE, V::Enum(4));
    let p = if sessions.is_empty() {
        p
    } else {
        p.with(
            ID_PDU_SESSION_RESOURCE_RESUME_LIST_RES_REQ,
            V::List(sessions.iter().map(|s| pdu_item(*s, "uEContextResumeRequestTransfer", &tr_empty())).collect()),
        )
    };
    if failed.is_empty() {
        p
    } else {
        p.with(
            ID_PDU_SESSION_RESOURCE_FAILED_TO_RESUME_LIST_RES_REQ,
            V::List(failed.iter().map(|(s, c)| pdu_item_cause(*s, c.clone())).collect()),
        )
    }
}
pub fn ue_context_resume_response(amf: u64, ran: u32, sessions: &[u8], sec: Option<V>) -> Pdu {
    let p = ids(Pdu::new(&UE_CTX_RESUME_RESPONSE), amf, ran);
    let p = if sessions.is_empty() {
        p
    } else {
        p.with(
            ID_PDU_SESSION_RESOURCE_RESUME_LIST_RES_RES,
            V::List(sessions.iter().map(|s| pdu_item(*s, "uEContextResumeResponseTransfer", &tr_empty())).collect()),
        )
    };
    p.with_opt(ID_SECURITY_CONTEXT, sec)
}
pub fn ue_context_resume_failure(amf: u64, ran: u32, cause: V) -> Pdu {
    ids(Pdu::new(&UE_CTX_RESUME_FAILURE), amf, ran).with(ID_CAUSE, cause)
}
pub fn error_indication_msg(amf: Option<u64>, ran: Option<u32>, cause: Option<V>) -> Pdu {
    error_indication((amf, ran), cause, None)
}

/// SourceNGRANNode-ToTargetNGRANNode-TransparentContainer (one NR history cell).
pub fn src_to_tgt_container(rrc: &[u8], plmn: [u8; 3], target_nci: u64, history_nci: u64) -> Vec<u8> {
    let cell = |nci: u64| V::choice("nR-CGI", V::seq(vec![("pLMNIdentity", oct(&plmn)), ("nRCellIdentity", bit_string(nci, 36))]));
    transfer(
        &SRC_TO_TGT_CONTAINER,
        &V::seq(vec![
            ("rRCContainer", oct(rrc)),
            ("targetCell-ID", cell(target_nci)),
            (
                "uEHistoryInformation",
                V::List(vec![V::seq(vec![(
                    "lastVisitedCellInformation",
                    V::choice(
                        "nGRANCell",
                        V::seq(vec![
                            ("globalCellID", cell(history_nci)),
                            ("cellType", V::seq(vec![("cellSize", V::Enum(2))])),
                            ("timeUEStayedInCell", i(60)),
                        ]),
                    ),
                )])]),
            ),
        ]),
    )
}
pub fn tgt_to_src_container(rrc: &[u8]) -> Vec<u8> {
    transfer(&TGT_TO_SRC_CONTAINER, &V::seq(vec![("rRCContainer", oct(rrc))]))
}

/// PDUSessionResourceSetupRequestTransfer: one IPv4 session, one non-dynamic QoS flow.
pub fn tr_setup_request(upf: [u8; 4], teid: u32, qfi: u8, five_qi: u8) -> Vec<u8> {
    let flow = V::seq(vec![
        ("qosFlowIdentifier", i(u64::from(qfi))),
        (
            "qosFlowLevelQosParameters",
            V::seq(vec![
                ("qosCharacteristics", V::choice("nonDynamic5QI", V::seq(vec![("fiveQI", i(u64::from(five_qi)))]))),
                (
                    "allocationAndRetentionPriority",
                    V::seq(vec![("priorityLevelARP", i(8)), ("pre-emptionCapability", V::Enum(0)), ("pre-emptionVulnerability", V::Enum(1))]),
                ),
            ]),
        ),
    ]);
    let ies = vec![
        Ie { id: ID_UL_NGU_UP_TNL_INFORMATION, crit: Crit::Reject, val: IeVal::V(gtp_tunnel(upf, teid)) },
        Ie { id: ID_PDU_SESSION_TYPE, crit: Crit::Reject, val: IeVal::V(V::Enum(0)) },
        Ie { id: ID_QOS_FLOW_SETUP_REQUEST_LIST, crit: Crit::Reject, val: IeVal::V(V::List(vec![flow])) },
    ];
    transfer(&TR_SETUP_REQUEST, &V::seq(vec![("protocolIEs", V::Ies(ies))]))
}
/// HandoverRequestAcknowledgeTransfer with one accepted flow.
pub fn tr_handover_ack(gnb: [u8; 4], teid: u32, qfi: u8) -> Vec<u8> {
    transfer(
        &TR_HO_ACK,
        &V::seq(vec![
            ("dL-NGU-UP-TNLInformation", gtp_tunnel(gnb, teid)),
            ("qosFlowSetupResponseList", V::List(vec![V::seq(vec![("qosFlowIdentifier", i(u64::from(qfi)))])])),
        ]),
    )
}

#[cfg(not(feature = "std"))]
#[allow(unused_imports)]
use crate::prelude::*;
