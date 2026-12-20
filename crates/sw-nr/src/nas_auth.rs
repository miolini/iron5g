//! 5GMM authentication messages for 5G-AKA (TS 24.501 §§8.2.1–8.2.5,
//! procedure §5.4.1.3), plain NAS (security header type 0).
//!
//! Authentication Request: EPD 0x7E, type 0x56, ngKSI (half octet) + spare,
//! ABBA (LV), RAND (TV, IEI 0x21), AUTN (TLV, IEI 0x20).
//! Authentication Response: type 0x57, Authentication response parameter
//! (TLV, IEI 0x2D) carrying RES*.
//! Authentication Failure: type 0x59, 5GMM cause (V), AUTS (TLV, IEI 0x30).
//! Authentication Reject: type 0x58. EAP-based methods are not covered.

#[allow(unused_imports)]
use crate::prelude::*;

const EPD_5GMM: u8 = 0x7e;
const PLAIN: u8 = 0x00;
pub const MSG_AUTH_REQUEST: u8 = 0x56;
pub const MSG_AUTH_RESPONSE: u8 = 0x57;
pub const MSG_AUTH_REJECT: u8 = 0x58;
pub const MSG_AUTH_FAILURE: u8 = 0x59;

/// 5GMM causes used by authentication failure (TS 24.501 §9.11.3.2).
pub const CAUSE_MAC_FAILURE: u8 = 20;
pub const CAUSE_SYNCH_FAILURE: u8 = 21;
pub const CAUSE_NON_5G_AUTH_UNACCEPTABLE: u8 = 26;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum NasAuthError {
    Truncated,
    WrongHeader,
    WrongMessageType(u8),
    InvalidNgKsi(u8),
    MissingIe(u8),
    InvalidLength,
    UnknownIe(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct AuthenticationRequest {
    /// TSC (bit 4) and NAS key set identifier (bits 1–3); 7 means "no key".
    pub ngksi: u8,
    pub abba: Vec<u8>,
    pub rand: [u8; 16],
    pub autn: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum AuthenticationOutcome {
    Response { res_star: [u8; 16] },
    Failure { cause: u8, auts: Option<[u8; 14]> },
}

fn header(t: u8) -> Vec<u8> {
    vec![EPD_5GMM, PLAIN, t]
}

fn check_header(m: &[u8]) -> Result<u8, NasAuthError> {
    if m.len() < 3 {
        return Err(NasAuthError::Truncated);
    }
    if m[0] != EPD_5GMM || m[1] != PLAIN {
        return Err(NasAuthError::WrongHeader);
    }
    Ok(m[2])
}

pub fn encode_authentication_request(r: &AuthenticationRequest) -> Result<Vec<u8>, NasAuthError> {
    if r.ngksi > 0x0f {
        return Err(NasAuthError::InvalidNgKsi(r.ngksi));
    }
    if r.abba.len() < 2 || r.abba.len() > 255 {
        return Err(NasAuthError::InvalidLength);
    }
    let mut m = header(MSG_AUTH_REQUEST);
    m.push(r.ngksi); // spare half octet (high nibble) is zero
    m.push(r.abba.len() as u8);
    m.extend_from_slice(&r.abba);
    m.push(0x21);
    m.extend_from_slice(&r.rand);
    m.push(0x20);
    m.push(16);
    m.extend_from_slice(&r.autn);
    Ok(m)
}

pub fn decode_authentication_request(m: &[u8]) -> Result<AuthenticationRequest, NasAuthError> {
    let t = check_header(m)?;
    if t != MSG_AUTH_REQUEST {
        return Err(NasAuthError::WrongMessageType(t));
    }
    let ngksi = *m.get(3).ok_or(NasAuthError::Truncated)? & 0x0f;
    let abba_len = usize::from(*m.get(4).ok_or(NasAuthError::Truncated)?);
    let abba = m.get(5..5 + abba_len).ok_or(NasAuthError::Truncated)?.to_vec();
    if abba_len < 2 {
        return Err(NasAuthError::InvalidLength);
    }
    let (mut rand, mut autn) = (None, None);
    let mut i = 5 + abba_len;
    while i < m.len() {
        match m[i] {
            0x21 => {
                rand = Some(m.get(i + 1..i + 17).ok_or(NasAuthError::Truncated)?.try_into().unwrap());
                i += 17;
            }
            0x20 => {
                if m.get(i + 1) != Some(&16) {
                    return Err(NasAuthError::InvalidLength);
                }
                autn = Some(m.get(i + 2..i + 18).ok_or(NasAuthError::Truncated)?.try_into().unwrap());
                i += 18;
            }
            iei => return Err(NasAuthError::UnknownIe(iei)),
        }
    }
    Ok(AuthenticationRequest {
        ngksi,
        abba,
        rand: rand.ok_or(NasAuthError::MissingIe(0x21))?,
        autn: autn.ok_or(NasAuthError::MissingIe(0x20))?,
    })
}

pub fn encode_authentication_response(res_star: &[u8; 16]) -> Vec<u8> {
    let mut m = header(MSG_AUTH_RESPONSE);
    m.extend_from_slice(&[0x2d, 16]);
    m.extend_from_slice(res_star);
    m
}

pub fn encode_authentication_failure(cause: u8, auts: Option<&[u8; 14]>) -> Vec<u8> {
    let mut m = header(MSG_AUTH_FAILURE);
    m.push(cause);
    if let Some(a) = auts {
        m.extend_from_slice(&[0x30, 14]);
        m.extend_from_slice(a);
    }
    m
}

pub fn encode_authentication_reject() -> Vec<u8> {
    header(MSG_AUTH_REJECT)
}

/// Decode the UE's answer to an Authentication Request.
pub fn decode_authentication_outcome(m: &[u8]) -> Result<AuthenticationOutcome, NasAuthError> {
    match check_header(m)? {
        MSG_AUTH_RESPONSE => {
            if m.len() != 3 + 18 || m[3] != 0x2d || m[4] != 16 {
                return Err(NasAuthError::MissingIe(0x2d));
            }
            Ok(AuthenticationOutcome::Response { res_star: m[5..21].try_into().unwrap() })
        }
        MSG_AUTH_FAILURE => {
            let cause = *m.get(3).ok_or(NasAuthError::Truncated)?;
            let auts = match m.get(4) {
                None => None,
                Some(0x30) => {
                    if m.get(5) != Some(&14) || m.len() != 20 {
                        return Err(NasAuthError::InvalidLength);
                    }
                    Some(m[6..20].try_into().unwrap())
                }
                Some(&iei) => return Err(NasAuthError::UnknownIe(iei)),
            };
            Ok(AuthenticationOutcome::Failure { cause, auts })
        }
        t => Err(NasAuthError::WrongMessageType(t)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample() -> AuthenticationRequest {
        AuthenticationRequest {
            ngksi: 0,
            abba: vec![0, 0],
            rand: [0x23; 16],
            autn: [0x55; 16],
        }
    }

    #[test]
    fn request_layout_and_round_trip() {
        let m = encode_authentication_request(&sample()).unwrap();
        assert_eq!(&m[..7], &[0x7e, 0x00, 0x56, 0x00, 0x02, 0x00, 0x00]);
        assert_eq!(m[7], 0x21);
        assert_eq!(&m[24..26], &[0x20, 16]);
        assert_eq!(m.len(), 42);
        assert_eq!(decode_authentication_request(&m).unwrap(), sample());
    }

    #[test]
    fn response_and_failure_round_trip() {
        let r = encode_authentication_response(&[9; 16]);
        assert_eq!(decode_authentication_outcome(&r).unwrap(), AuthenticationOutcome::Response { res_star: [9; 16] });
        let f = encode_authentication_failure(CAUSE_SYNCH_FAILURE, Some(&[1; 14]));
        assert_eq!(
            decode_authentication_outcome(&f).unwrap(),
            AuthenticationOutcome::Failure { cause: 21, auts: Some([1; 14]) }
        );
        let f = encode_authentication_failure(CAUSE_MAC_FAILURE, None);
        assert_eq!(decode_authentication_outcome(&f).unwrap(), AuthenticationOutcome::Failure { cause: 20, auts: None });
        assert_eq!(encode_authentication_reject(), vec![0x7e, 0, 0x58]);
    }

    #[test]
    fn rejects_malformed() {
        let mut m = encode_authentication_request(&sample()).unwrap();
        m.truncate(30);
        assert_eq!(decode_authentication_request(&m), Err(NasAuthError::Truncated));
        assert_eq!(decode_authentication_outcome(&[0x7e, 1, 0x57]), Err(NasAuthError::WrongHeader));
        assert_eq!(decode_authentication_outcome(&[0x7e, 0, 0x41]), Err(NasAuthError::WrongMessageType(0x41)));
    }
}

#[cfg(test)]
mod wire_dump {
    use super::*;

    #[test]
    fn dump_for_wireshark() {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        println!("NASHEX {}", hex(&encode_authentication_request(&tests::sample()).unwrap()));
        println!("NASHEX {}", hex(&encode_authentication_response(&[9; 16])));
        println!("NASHEX {}", hex(&encode_authentication_failure(CAUSE_SYNCH_FAILURE, Some(&[1; 14]))));
        println!("NASHEX {}", hex(&encode_authentication_reject()));
    }
}
