//! RRC dedicated-control messages on SRB1 (TS 38.331 §6.2.2, UPER):
//! DLInformationTransfer and ULInformationTransfer carrying NAS, and the AS
//! SecurityModeCommand / SecurityModeComplete.
//!
//! DL-DCCH c1 indices: securityModeCommand 4, dlInformationTransfer 5.
//! UL-DCCH c1 indices: securityModeComplete 5, ulInformationTransfer 7.
//! Non-critical extensions are never emitted and are rejected on decode.

#[allow(unused_imports)]
use crate::prelude::*;

/// Encoded UPER message (bytes, zero-padded to a byte boundary).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct UperBitString {
    pub bytes: Vec<u8>,
    pub bit_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum RrcDcchError {
    Encode,
    Truncated,
    InvalidMessage,
    UnsupportedExtension,
    EmptyNas,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum DlDcch {
    SecurityModeCommand { transaction_id: u8, ciphering: u8, integrity: u8 },
    DlInformationTransfer { transaction_id: u8, nas: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum UlDcch {
    /// RRCSetupComplete (c1 index 2): selected PLMN (1..=12) and the initial NAS.
    RrcSetupComplete { transaction_id: u8, selected_plmn: u8, nas: Vec<u8> },
    SecurityModeComplete { transaction_id: u8 },
    UlInformationTransfer { nas: Vec<u8> },
}

use crate::rrc::engine::{decode, encode, UperError, V};
use crate::rrc::messages::{DL_DCCH_MESSAGE, UL_DCCH_MESSAGE};

fn txid(t: u8) -> V {
    V::Int(i64::from(t))
}

fn nas_octets(nas: &[u8]) -> Result<V, RrcDcchError> {
    if nas.is_empty() {
        return Err(RrcDcchError::EmptyNas);
    }
    Ok(V::Octets(nas.to_vec()))
}

fn to_bits(bytes: Vec<u8>, bit_len: usize) -> UperBitString {
    UperBitString { bytes, bit_len }
}

/// `message c1 <alt> { [rrc-TransactionIdentifier,] criticalExtensions <alt> ies }`.
fn dcch_msg(alt: &'static str, tx: Option<u8>, ies: V) -> V {
    let mut f = Vec::new();
    if let Some(t) = tx {
        f.push(("rrc-TransactionIdentifier", txid(t)));
    }
    f.push(("criticalExtensions", V::choice(alt, ies)));
    V::seq(vec![("message", V::choice("c1", V::choice(alt, V::seq(f))))])
}

pub fn encode_dl_dcch(m: &DlDcch) -> Result<UperBitString, RrcDcchError> {
    let v = match m {
        DlDcch::SecurityModeCommand { transaction_id, ciphering, integrity } => {
            if *ciphering > 3 || *integrity > 3 || *transaction_id > 3 {
                return Err(RrcDcchError::InvalidMessage);
            }
            let algo = V::seq(vec![
                ("cipheringAlgorithm", V::Enum(u32::from(*ciphering))),
                ("integrityProtAlgorithm", V::Enum(u32::from(*integrity))),
            ]);
            let ies = V::seq(vec![("securityConfigSMC", V::seq(vec![("securityAlgorithmConfig", algo)]))]);
            dcch_msg("securityModeCommand", Some(*transaction_id), ies)
        }
        DlDcch::DlInformationTransfer { transaction_id, nas } => {
            if *transaction_id > 3 {
                return Err(RrcDcchError::InvalidMessage);
            }
            let ies = V::seq(vec![("dedicatedNAS-Message", nas_octets(nas)?)]);
            dcch_msg("dlInformationTransfer", Some(*transaction_id), ies)
        }
    };
    let (b, n) = encode(&DL_DCCH_MESSAGE, &v).map_err(|_| RrcDcchError::Encode)?;
    Ok(to_bits(b, n))
}

pub fn encode_ul_dcch(m: &UlDcch) -> Result<UperBitString, RrcDcchError> {
    let v = match m {
        UlDcch::RrcSetupComplete { transaction_id, selected_plmn, nas } => {
            if *transaction_id > 3 || !(1..=12).contains(selected_plmn) {
                return Err(RrcDcchError::InvalidMessage);
            }
            let ies = V::seq(vec![
                ("selectedPLMN-Identity", V::Int(i64::from(*selected_plmn))),
                ("dedicatedNAS-Message", nas_octets(nas)?),
            ]);
            dcch_msg("rrcSetupComplete", Some(*transaction_id), ies)
        }
        UlDcch::SecurityModeComplete { transaction_id } => {
            if *transaction_id > 3 {
                return Err(RrcDcchError::InvalidMessage);
            }
            dcch_msg("securityModeComplete", Some(*transaction_id), V::seq(vec![]))
        }
        UlDcch::UlInformationTransfer { nas } => {
            let ies = V::seq(vec![("dedicatedNAS-Message", nas_octets(nas)?)]);
            dcch_msg("ulInformationTransfer", None, ies)
        }
    };
    let (b, n) = encode(&UL_DCCH_MESSAGE, &v).map_err(|_| RrcDcchError::Encode)?;
    Ok(to_bits(b, n))
}

fn map_err(e: UperError) -> RrcDcchError {
    match e {
        UperError::Truncated => RrcDcchError::Truncated,
        UperError::Unsupported => RrcDcchError::UnsupportedExtension,
        _ => RrcDcchError::InvalidMessage,
    }
}

/// Reject `lateNonCriticalExtension` / `nonCriticalExtension` content: this
/// profile has nothing to apply it to.
fn no_ext(ies: &V) -> Result<(), RrcDcchError> {
    if ies.get("lateNonCriticalExtension").is_some() || ies.get("nonCriticalExtension").is_some() {
        return Err(RrcDcchError::UnsupportedExtension);
    }
    Ok(())
}

/// First five bits: messageClassExtension flag and the c1 index.
fn peek_c1(bytes: &[u8]) -> Result<(bool, u8), RrcDcchError> {
    let b = *bytes.first().ok_or(RrcDcchError::Truncated)?;
    Ok((b & 0x80 != 0, (b >> 3) & 0x0f))
}

pub fn decode_dl_dcch(bytes: &[u8]) -> Result<DlDcch, RrcDcchError> {
    let (ext, idx) = peek_c1(bytes)?;
    if ext {
        return Err(RrcDcchError::UnsupportedExtension);
    }
    if idx != 4 && idx != 5 {
        return Err(RrcDcchError::InvalidMessage);
    }
    let v = decode(&DL_DCCH_MESSAGE, bytes).map_err(map_err)?;
    let (alt, body) = v.path("message.c1").and_then(|c| c.alt()).ok_or(RrcDcchError::InvalidMessage)?;
    let tx = body.get("rrc-TransactionIdentifier").and_then(V::int).ok_or(RrcDcchError::InvalidMessage)? as u8;
    let ies = body.path(&format!("criticalExtensions.{alt}")).ok_or(RrcDcchError::InvalidMessage)?;
    no_ext(ies)?;
    match alt {
        "securityModeCommand" => {
            let algo = ies.path("securityConfigSMC.securityAlgorithmConfig").ok_or(RrcDcchError::InvalidMessage)?;
            let ciphering = algo.get("cipheringAlgorithm").and_then(V::int).ok_or(RrcDcchError::InvalidMessage)?;
            let integrity = algo.get("integrityProtAlgorithm").and_then(V::int).unwrap_or(0);
            if ciphering > 3 || integrity > 3 {
                return Err(RrcDcchError::InvalidMessage);
            }
            Ok(DlDcch::SecurityModeCommand { transaction_id: tx, ciphering: ciphering as u8, integrity: integrity as u8 })
        }
        _ => {
            let nas = ies.get("dedicatedNAS-Message").and_then(V::octets).ok_or(RrcDcchError::EmptyNas)?;
            Ok(DlDcch::DlInformationTransfer { transaction_id: tx, nas: nas.to_vec() })
        }
    }
}

pub fn decode_ul_dcch(bytes: &[u8]) -> Result<UlDcch, RrcDcchError> {
    let (ext, idx) = peek_c1(bytes)?;
    if ext {
        return Err(RrcDcchError::UnsupportedExtension);
    }
    if idx != 2 && idx != 5 && idx != 7 {
        return Err(RrcDcchError::InvalidMessage);
    }
    let v = decode(&UL_DCCH_MESSAGE, bytes).map_err(map_err)?;
    let (alt, body) = v.path("message.c1").and_then(|c| c.alt()).ok_or(RrcDcchError::InvalidMessage)?;
    let ies = body.path(&format!("criticalExtensions.{alt}")).ok_or(RrcDcchError::InvalidMessage)?;
    no_ext(ies)?;
    let tx = || body.get("rrc-TransactionIdentifier").and_then(V::int).map(|t| t as u8).ok_or(RrcDcchError::InvalidMessage);
    match alt {
        "rrcSetupComplete" => {
            let selected_plmn = ies.get("selectedPLMN-Identity").and_then(V::int).ok_or(RrcDcchError::InvalidMessage)? as u8;
            let nas = ies.get("dedicatedNAS-Message").and_then(V::octets).ok_or(RrcDcchError::InvalidMessage)?;
            for opt in ["registeredAMF", "guami-Type", "s-NSSAI-List", "ng-5G-S-TMSI-Value"] {
                if ies.get(opt).is_some() {
                    return Err(RrcDcchError::UnsupportedExtension);
                }
            }
            Ok(UlDcch::RrcSetupComplete { transaction_id: tx()?, selected_plmn, nas: nas.to_vec() })
        }
        "securityModeComplete" => Ok(UlDcch::SecurityModeComplete { transaction_id: tx()? }),
        _ => {
            let nas = ies.get("dedicatedNAS-Message").and_then(V::octets).ok_or(RrcDcchError::EmptyNas)?;
            Ok(UlDcch::UlInformationTransfer { nas: nas.to_vec() })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn samples() -> (Vec<DlDcch>, Vec<UlDcch>) {
        let auth = crate::nas_auth::encode_authentication_request(&crate::nas_auth::AuthenticationRequest {
            ngksi: 0,
            abba: vec![0, 0],
            rand: [0x23; 16],
            autn: [0x55; 16],
        })
        .unwrap();
        let res = crate::nas_auth::encode_authentication_response(&[9; 16]);
        (
            vec![
                DlDcch::SecurityModeCommand { transaction_id: 1, ciphering: 2, integrity: 2 },
                DlDcch::DlInformationTransfer { transaction_id: 2, nas: auth },
            ],
            vec![UlDcch::SecurityModeComplete { transaction_id: 1 }, UlDcch::UlInformationTransfer { nas: res }],
        )
    }

    #[test]
    fn round_trips() {
        let (dl, ul) = samples();
        for m in dl {
            let e = encode_dl_dcch(&m).unwrap();
            println!("DLDCCH {}", hex(&e.bytes));
            assert_eq!(decode_dl_dcch(&e.bytes).unwrap(), m);
        }
        for m in ul {
            let e = encode_ul_dcch(&m).unwrap();
            println!("ULDCCH {}", hex(&e.bytes));
            assert_eq!(decode_ul_dcch(&e.bytes).unwrap(), m);
        }
    }

    /// Bytes decoded field-for-field by the Wireshark 4.6.9 NR-RRC DL/UL-DCCH
    /// dissectors (including the nested NAS-5GS payloads).
    #[test]
    fn wireshark_checked_vectors() {
        let (dl, ul) = samples();
        let got: Vec<String> = dl
            .iter()
            .map(|m| hex(&encode_dl_dcch(m).unwrap().bytes))
            .chain(ul.iter().map(|m| hex(&encode_ul_dcch(m).unwrap().bytes)))
            .collect();
        assert_eq!(
            got,
            [
                "220910",
                "2c854fc00ac0004000042464646464646464646464646464646464020aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0",
                "2a00",
                "3a0abf002b96880484848484848484848484848484848480",
            ]
        );
    }

    /// RRCSetupComplete matches the PHY-crate encoder bit for bit.
    #[cfg(feature = "std")]
    #[test]
    fn rrc_setup_complete_matches_phy_encoder() {
        let nas = vec![0x7e, 0x00, 0x41, 0x79, 0x00, 0x0d, 0x01];
        let ours = encode_ul_dcch(&UlDcch::RrcSetupComplete { transaction_id: 1, selected_plmn: 1, nas: nas.clone() }).unwrap();
        let phy = crate::phy::encode_rrc_setup_complete(1, 1, &nas).unwrap();
        assert_eq!((ours.bytes.clone(), ours.bit_len), (phy.bytes, phy.bit_len));
        assert_eq!(decode_ul_dcch(&ours.bytes).unwrap(), UlDcch::RrcSetupComplete { transaction_id: 1, selected_plmn: 1, nas });
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(
            encode_ul_dcch(&UlDcch::UlInformationTransfer { nas: vec![] }).map(|_| ()),
            Err(RrcDcchError::EmptyNas)
        );
        assert_eq!(decode_dl_dcch(&[0x80]), Err(RrcDcchError::UnsupportedExtension));
        assert_eq!(decode_ul_dcch(&[0x08]), Err(RrcDcchError::InvalidMessage)); // c1 index 1: unsupported here
    }
}
