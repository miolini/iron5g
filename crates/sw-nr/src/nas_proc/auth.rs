//! AMF-side authentication through the Nausf_UEAuthentication service shape (TS 29.509, TS 33.501 6.1.3.2).
//!
//! `sw-fabric` depends on `sw-nr`, so the AMF cannot name `sw_fabric::nf::ausf::AusfClient`; this module defines
//! the identical consumer trait [`AuthBackend`] and the SEAF logic ([`Seaf`]: HRES* check, K_AMF derivation) over
//! it. `sw-fabric` provides `AusfBackend<C: AusfClient>` (HTTP/2 to the fabric AUSF) and this module provides
//! [`InProcessHome`], an in-process AUSF/UDM/SIDF built on `aka::HomeNetwork` and `suci::deconceal` so single-process
//! simulations and the existing tests keep working through the same trait.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;

use crate::aka::{HomeChallenge, HomeNetwork, Subscriber};
use crate::kdf5g::{h_res_star, k_amf};
use crate::suci::{deconceal, scheme_input_to_msin, ProtectionScheme};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    UserNotFound,
    NotAuthorized,
    Rejected(String),
    Transport,
    Protocol(String),
    /// The answer will arrive later (SBI request in flight on the fabric): the AMF parks the procedure and
    /// continues it with `AmfMm::auth_resume` when the response is in. Never returned by in-process backends.
    Pending,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthChallenge {
    pub ctx_id: String,
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub hxres_star: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSuccess {
    /// SUPI in `imsi-<digits>` form (TS 29.509).
    pub supi: String,
    pub kseaf: [u8; 32],
}

/// The AUSF's answer to the Authenticate request: the method the UDM selected (TS 33.501 6.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Challenge {
    /// 5G-AKA (6.1.3.2): RAND, AUTN, HXRES*.
    Aka(AuthChallenge),
    /// EAP-AKA' (6.1.3.1): the first EAP-Request/AKA'-Challenge for the UE; `ctx_id` names the eap-session.
    Eap { ctx_id: String, eap: Vec<u8> },
}

/// One EAP-AKA' round through the AUSF (Nausf_UEAuthentication eap-session, TS 29.509 6.1.3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EapStep {
    /// A further EAP-Request for the UE (e.g. a new challenge after a synchronization failure).
    Continue(Vec<u8>),
    /// AUTHENTICATION_SUCCESS: the EAP-Success for the UE, the SUPI (`imsi-...`) and K_SEAF.
    Success { eap: Vec<u8>, supi: String, kseaf: [u8; 32] },
    /// AUTHENTICATION_FAILURE: the EAP-Failure for the UE.
    Failure(Vec<u8>),
}

/// What the AMF needs from AUSF/UDM (same shape as `sw_fabric::nf::ausf::AusfClient`).
pub trait AuthBackend {
    /// Nausf_UEAuthentication_Authenticate request for a SUCI string (`suci-0-...`) or SUPI (`imsi-...`).
    fn start(&mut self, supi_or_suci: &str, snn: &str, resync: Option<([u8; 16], [u8; 14])>) -> Result<AuthChallenge, AuthError>;
    /// Forward RES*; `Ok(None)` is an authentication failure.
    fn confirm(&mut self, ctx_id: &str, res_star: &[u8; 16]) -> Result<Option<AuthSuccess>, AuthError>;
    /// Authenticate with whatever method the home network selects; backends without EAP-AKA' answer 5G-AKA only.
    fn start_any(&mut self, supi_or_suci: &str, snn: &str, resync: Option<([u8; 16], [u8; 14])>) -> Result<Challenge, AuthError> {
        self.start(supi_or_suci, snn, resync).map(Challenge::Aka)
    }
    /// Forward the UE's EAP-Response of an EAP-AKA' authentication to the AUSF.
    fn eap_round(&mut self, _ctx_id: &str, _eap: &[u8]) -> Result<EapStep, AuthError> {
        Err(AuthError::Protocol("EAP-AKA' not offered by this backend".into()))
    }
}

/// An authentication in flight at the SEAF.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct SeafAttempt {
    pub ctx_id: String,
    pub ngksi: u8,
    pub abba: Vec<u8>,
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub hxres_star: [u8; 16],
    /// True when this challenge followed a resynchronisation.
    pub resynced: bool,
    /// EAP-AKA' (TS 33.501 6.1.3.1): `ctx_id` is the AUSF eap-session; RAND / AUTN / HXRES* are unused.
    pub eap: bool,
}

pub struct Seaf;

impl Seaf {
    pub fn challenge(
        ausf: &mut dyn AuthBackend,
        supi_or_suci: &str,
        snn: &str,
        ngksi: u8,
        abba: &[u8],
        resync: Option<([u8; 16], [u8; 14])>,
    ) -> Result<SeafAttempt, AuthError> {
        let resynced = resync.is_some();
        let c = ausf.start(supi_or_suci, snn, resync)?;
        Ok(SeafAttempt { ctx_id: c.ctx_id, ngksi, abba: abba.to_vec(), rand: c.rand, autn: c.autn, hxres_star: c.hxres_star, resynced, eap: false })
    }

    /// Build the attempt from a challenge the backend answered (also used when the answer came late).
    pub fn attempt(c: AuthChallenge, ngksi: u8, abba: &[u8], resynced: bool) -> SeafAttempt {
        SeafAttempt { ctx_id: c.ctx_id, ngksi, abba: abba.to_vec(), rand: c.rand, autn: c.autn, hxres_star: c.hxres_star, resynced, eap: false }
    }

    /// The attempt of an EAP-AKA' authentication (the AUSF holds the state; the SEAF keeps the eap-session id and ABBA).
    pub fn eap_attempt(ctx_id: String, ngksi: u8, abba: &[u8], resynced: bool) -> SeafAttempt {
        SeafAttempt { ctx_id, ngksi, abba: abba.to_vec(), rand: [0; 16], autn: [0; 16], hxres_star: [0; 16], resynced, eap: true }
    }

    /// K_AMF from the K_SEAF of a successful EAP-AKA' authentication (TS 33.501 6.1.3.1 step 11, A.7).
    pub fn eap_finish(a: &SeafAttempt, supi: &str, kseaf: &[u8; 32]) -> (String, [u8; 32]) {
        let digits = supi.strip_prefix("imsi-").unwrap_or(supi).to_string();
        let k = k_amf(kseaf, &digits, &a.abba);
        (digits, k)
    }

    /// Second half of [`Seaf::finish`] once the AUSF confirmation result is known (K_AMF derivation).
    pub fn finish_with(a: &SeafAttempt, confirmed: Result<Option<AuthSuccess>, AuthError>) -> Result<Option<(String, [u8; 32])>, AuthError> {
        let Some(ok) = confirmed? else { return Ok(None) };
        let digits = ok.supi.strip_prefix("imsi-").unwrap_or(&ok.supi).to_string();
        Ok(Some((digits.clone(), k_amf(&ok.kseaf, &digits, &a.abba))))
    }

    /// HRES* check, AUSF confirmation, K_AMF (TS 33.501 6.1.3.2.0). `Ok(None)`: authentication failed.
    pub fn finish(ausf: &mut dyn AuthBackend, a: &SeafAttempt, res_star: &[u8; 16]) -> Result<Option<(String, [u8; 32])>, AuthError> {
        if h_res_star(&a.rand, res_star) != a.hxres_star {
            return Ok(None);
        }
        let Some(ok) = ausf.confirm(&a.ctx_id, res_star)? else { return Ok(None) };
        let digits = ok.supi.strip_prefix("imsi-").unwrap_or(&ok.supi).to_string();
        Ok(Some((digits.clone(), k_amf(&ok.kseaf, &digits, &a.abba))))
    }
}

/// `suci-0-<mcc>-<mnc>-<routing indicator>-<scheme>-<key id>-<output>` (TS 23.003 2.2B) from the pieces of a
/// SUCI mobile identity. Null scheme: output is the MSIN digits; otherwise lowercase hex.
pub fn suci_string(mcc: &[u8; 3], mnc: &[u8], routing_indicator: &[u8], scheme: u8, key_id: u8, output: &[u8]) -> String {
    let digits = |d: &[u8]| d.iter().map(|x| char::from(b'0' + (x & 15))).collect::<String>();
    let out = if scheme == 0 {
        let mut s = String::new();
        for b in output {
            s.push(char::from(b'0' + (b & 15)));
            if b >> 4 != 0xf {
                s.push(char::from(b'0' + (b >> 4)));
            }
        }
        s
    } else {
        output.iter().map(|b| format!("{b:02x}")).collect()
    };
    let ri = if routing_indicator.is_empty() { "0".to_string() } else { digits(routing_indicator) };
    format!("suci-0-{}-{}-{}-{}-{}-{}", digits(mcc), digits(mnc), ri, scheme, key_id, out)
}

/// In-process AUSF + UDM/ARPF + SIDF (the legacy `HomeNetwork` behind the SBI trait).
#[derive(Default)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct InProcessHome {
    homes: BTreeMap<String, HomeNetwork>,
    pending: BTreeMap<u64, (String, HomeChallenge)>,
    next_ctx: u64,
    /// Fresh RAND for the next challenge (the simulator supplies deterministic values).
    pub rand: [u8; 16],
    /// Home network private keys by key identifier: (scheme id, private key). Not snapshotted.
    #[cfg_attr(feature = "snap", snap(skip))]
    pub hn_keys: BTreeMap<u8, (u8, [u8; 32])>,
    /// Counters for tests.
    pub starts: u64,
    pub confirms_ok: u64,
    pub confirms_failed: u64,
}

impl InProcessHome {
    pub fn provision(&mut self, sub: Subscriber, sqn: u64, snn: &str) {
        self.homes.insert(sub.supi.clone(), HomeNetwork::new(sub, sqn, snn));
    }

    pub fn reprovision_keys(&mut self, sub: &Subscriber) {
        if let Some(h) = self.homes.get_mut(&sub.supi) {
            h.set_keys(sub.k, sub.opc);
        }
    }

    pub fn knows(&self, supi: &str) -> bool {
        self.homes.contains_key(supi)
    }

    /// SIDF: SUPI digits from a `suci-0-...` or `imsi-...` string.
    fn resolve(&self, s: &str) -> Result<String, AuthError> {
        if let Some(d) = s.strip_prefix("imsi-") {
            return Ok(d.to_string());
        }
        let p: Vec<&str> = s.split('-').collect();
        if p.len() != 8 || p[0] != "suci" || p[1] != "0" {
            return Err(AuthError::Rejected("unsupported SUPI/SUCI format".into()));
        }
        let msin = match p[5] {
            "0" => p[7].to_string(),
            sch => {
                let scheme = sch.parse::<u8>().ok().and_then(ProtectionScheme::from_id).ok_or_else(|| AuthError::Rejected("scheme".into()))?;
                let (s_id, key) = p[6].parse::<u8>().ok().and_then(|k| self.hn_keys.get(&k)).ok_or_else(|| AuthError::Rejected("unknown home network key id".into()))?;
                if ProtectionScheme::from_id(*s_id) != Some(scheme) {
                    return Err(AuthError::Rejected("scheme does not match key".into()));
                }
                let bytes: Vec<u8> = (0..p[7].len() / 2).map(|i| u8::from_str_radix(&p[7][2 * i..2 * i + 2], 16).unwrap_or(0)).collect();
                let input = deconceal(scheme, &bytes, key).map_err(|_| AuthError::Rejected("SUCI de-concealment failed".into()))?;
                scheme_input_to_msin(&input).map_err(|_| AuthError::Rejected("bad MSIN".into()))?
            }
        };
        Ok(format!("{}{}{}", p[2], p[3], msin))
    }
}

impl AuthBackend for InProcessHome {
    fn start(&mut self, supi_or_suci: &str, _snn: &str, resync: Option<([u8; 16], [u8; 14])>) -> Result<AuthChallenge, AuthError> {
        self.starts += 1;
        let supi = self.resolve(supi_or_suci)?;
        let rand = self.rand;
        let home = self.homes.get_mut(&supi).ok_or(AuthError::UserNotFound)?;
        if let Some((r, auts)) = resync {
            home.resynchronise(&r, &auts).map_err(|_| AuthError::Rejected("AUTHENTICATION_REJECTED".into()))?;
        }
        let c = home.challenge(rand);
        self.next_ctx += 1;
        let id = self.next_ctx;
        let out = AuthChallenge { ctx_id: format!("{id}"), rand: c.rand, autn: c.autn, hxres_star: c.hxres_star };
        self.pending.insert(id, (supi, c));
        Ok(out)
    }

    fn confirm(&mut self, ctx_id: &str, res_star: &[u8; 16]) -> Result<Option<AuthSuccess>, AuthError> {
        let id: u64 = ctx_id.parse().map_err(|_| AuthError::Protocol("ctx id".into()))?;
        let (supi, c) = self.pending.remove(&id).ok_or(AuthError::UserNotFound)?;
        let home = self.homes.get(&supi).ok_or(AuthError::UserNotFound)?;
        match home.confirm_kseaf(&c, res_star) {
            Ok(kseaf) => {
                self.confirms_ok += 1;
                Ok(Some(AuthSuccess { supi: format!("imsi-{supi}"), kseaf }))
            }
            Err(_) => {
                self.confirms_failed += 1;
                Ok(None)
            }
        }
    }
}
