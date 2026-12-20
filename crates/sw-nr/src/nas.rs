//! Bounded 5GS NAS wire codecs for initial registration.
//!
//! The current UE sends a plain 5GMM Registration Request with the mandatory
//! fields only and a null-scheme SUCI. This is an explicit lab profile; it
//! exposes the supplied SUPI and does not provide NAS security.

#[allow(unused_imports)]
use crate::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct InitialRegistrationIdentity {
    pub mcc: [u8; 3],
    pub mnc: Vec<u8>,
    /// Four decimal routing-indicator digits, including leading zeroes.
    pub routing_indicator: [u8; 4],
    /// Decimal MSIN digits from the provisioned IMSI/SUPI.
    pub msin: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum NasRegistrationError {
    InvalidMccDigit(u8),
    InvalidMncLength(usize),
    InvalidMncDigit(u8),
    InvalidRoutingIndicatorDigit(u8),
    InvalidMsinLength(usize),
    InvalidMsinDigit(u8),
    InvalidMessage,
    Truncated,
    UnsupportedOptionalIe(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct DecodedInitialRegistrationRequest {
    pub ngksi: u8,
    pub follow_on_request: bool,
    pub identity: InitialRegistrationIdentity,
}

/// Encode the minimum plain initial Registration Request from TS 24.501
/// §8.2.6.1 using a SUCI with IMSI format and null protection scheme.
/// Optional registration IEs are deliberately omitted. The supplied identity
/// must be a simulator subscriber provisioned in the corresponding core.
pub fn encode_initial_registration_request(
    identity: &InitialRegistrationIdentity,
    ngksi: u8,
    follow_on_request: bool,
) -> Result<Vec<u8>, NasRegistrationError> {
    validate_identity(identity)?;
    if ngksi > 7 {
        return Err(NasRegistrationError::InvalidMessage);
    }

    let mut mobile_identity = Vec::new();
    mobile_identity.push(0x01); // SUPI format IMSI, SUCI identity type.
    let mnc_3 = if identity.mnc.len() == 2 {
        0x0f
    } else {
        identity.mnc[2]
    };
    mobile_identity.push((identity.mcc[1] << 4) | identity.mcc[0]);
    mobile_identity.push((mnc_3 << 4) | identity.mcc[2]);
    mobile_identity.push((identity.mnc[1] << 4) | identity.mnc[0]);
    mobile_identity.push((identity.routing_indicator[1] << 4) | identity.routing_indicator[0]);
    mobile_identity.push((identity.routing_indicator[3] << 4) | identity.routing_indicator[2]);
    mobile_identity.push(0x00); // Null SUCI protection scheme.
    mobile_identity.push(0x00); // Home-network public-key identifier unused by null scheme.
    for pair in identity.msin.chunks(2) {
        let high = pair.get(1).copied().unwrap_or(0x0f);
        mobile_identity.push((high << 4) | pair[0]);
    }
    let mobile_identity_len = u16::try_from(mobile_identity.len())
        .map_err(|_| NasRegistrationError::InvalidMsinLength(identity.msin.len()))?;

    let mut message = Vec::with_capacity(7 + mobile_identity.len());
    message.extend_from_slice(&[
        0x7e, // 5GMM extended protocol discriminator.
        0x00, // Plain NAS security header; spare nibble zero.
        0x41, // REGISTRATION REQUEST.
        (ngksi << 4) | (u8::from(follow_on_request) << 3) | 0x01,
    ]);
    message.extend_from_slice(&mobile_identity_len.to_be_bytes());
    message.extend_from_slice(&mobile_identity);
    Ok(message)
}

/// Decode the mandatory-fields-only plain initial Registration Request
/// profile emitted by `encode_initial_registration_request`.
pub fn decode_initial_registration_request(
    message: &[u8],
) -> Result<DecodedInitialRegistrationRequest, NasRegistrationError> {
    if message.len() < 7 || message[0..3] != [0x7e, 0x00, 0x41] {
        return Err(NasRegistrationError::InvalidMessage);
    }
    let registration = message[3];
    let ngksi = registration >> 4;
    let follow_on_request = registration & 0x08 != 0;
    if registration & 0x07 != 1 || registration & 0x80 != 0 {
        return Err(NasRegistrationError::InvalidMessage);
    }
    let mobile_identity_len = u16::from_be_bytes([message[4], message[5]]) as usize;
    let end = 6usize
        .checked_add(mobile_identity_len)
        .ok_or(NasRegistrationError::Truncated)?;
    if end > message.len() || end < message.len() {
        return Err(NasRegistrationError::Truncated);
    }
    let mobile_identity = &message[6..end];
    if mobile_identity.len() < 9 || mobile_identity[0] != 0x01 {
        return Err(NasRegistrationError::InvalidMessage);
    }
    let mcc = [
        mobile_identity[1] & 0x0f,
        mobile_identity[1] >> 4,
        mobile_identity[2] & 0x0f,
    ];
    let mnc_3 = mobile_identity[2] >> 4;
    let mnc = if mnc_3 == 0x0f {
        vec![mobile_identity[3] & 0x0f, mobile_identity[3] >> 4]
    } else {
        vec![mobile_identity[3] & 0x0f, mobile_identity[3] >> 4, mnc_3]
    };
    let routing_indicator = [
        mobile_identity[4] & 0x0f,
        mobile_identity[4] >> 4,
        mobile_identity[5] & 0x0f,
        mobile_identity[5] >> 4,
    ];
    if mobile_identity[6..8] != [0x00, 0x00] {
        return Err(NasRegistrationError::InvalidMessage);
    }
    let mut msin = Vec::with_capacity((mobile_identity.len() - 8) * 2);
    for (index, &octet) in mobile_identity[8..].iter().enumerate() {
        msin.push(octet & 0x0f);
        let high = octet >> 4;
        if high == 0x0f && index + 1 == mobile_identity.len() - 8 {
            break;
        }
        msin.push(high);
    }
    let identity = InitialRegistrationIdentity {
        mcc,
        mnc,
        routing_indicator,
        msin,
    };
    validate_identity(&identity)?;
    Ok(DecodedInitialRegistrationRequest {
        ngksi,
        follow_on_request,
        identity,
    })
}

fn validate_identity(identity: &InitialRegistrationIdentity) -> Result<(), NasRegistrationError> {
    for &digit in &identity.mcc {
        if digit > 9 {
            return Err(NasRegistrationError::InvalidMccDigit(digit));
        }
    }
    if !matches!(identity.mnc.len(), 2 | 3) {
        return Err(NasRegistrationError::InvalidMncLength(identity.mnc.len()));
    }
    for &digit in &identity.mnc {
        if digit > 9 {
            return Err(NasRegistrationError::InvalidMncDigit(digit));
        }
    }
    for &digit in &identity.routing_indicator {
        if digit > 9 {
            return Err(NasRegistrationError::InvalidRoutingIndicatorDigit(digit));
        }
    }
    if identity.msin.is_empty() || identity.msin.len() > 10 {
        return Err(NasRegistrationError::InvalidMsinLength(identity.msin.len()));
    }
    for &digit in &identity.msin {
        if digit > 9 {
            return Err(NasRegistrationError::InvalidMsinDigit(digit));
        }
    }
    Ok(())
}
