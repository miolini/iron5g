//! 5G-AKA (TS 33.501 §6.1.3.2) between a home network and a USIM, with
//! the USIM checks and resynchronisation of TS 33.102 §§6.3.3, 6.3.5.
//!
//! Home network (UDM/ARPF + AUSF + SEAF): generates the HE AV from MILENAGE,
//! gives the SEAF HXRES*, checks HRES* then RES* against XRES*, and derives
//! K_SEAF and K_AMF. USIM: recovers SQN, verifies MAC-A, requires the AMF
//! separation bit, checks SQN freshness, and returns RES* or a failure with
//! AUTS. SQN uses a plain counter (no IND/array scheme of TS 33.102 Annex C)
//! and freshness is "strictly greater than SQN_MS" with a bounded delta.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::kdf5g::{autn, h_res_star, k_amf, k_ausf, k_seaf, res_star, sqn_xor_ak};
use crate::milenage::milenage;
use crate::nas_auth::{
    AuthenticationOutcome, AuthenticationRequest, CAUSE_MAC_FAILURE, CAUSE_NON_5G_AUTH_UNACCEPTABLE,
    CAUSE_SYNCH_FAILURE,
};

/// AMF field with the separation bit (bit 0 of the first octet's MSB) set,
/// as required for 5G (TS 33.501 Annex A.1 / TS 33.102 Annex F).
pub const AMF_5G: [u8; 2] = [0x80, 0x00];
/// Largest accepted SQN jump (TS 33.102 Annex C.2.2 "delta").
pub const SQN_DELTA: u64 = 1 << 28;

fn sqn_bytes(v: u64) -> [u8; 6] {
    v.to_be_bytes()[2..].try_into().unwrap()
}

fn sqn_value(b: &[u8; 6]) -> u64 {
    let mut x = [0u8; 8];
    x[2..].copy_from_slice(b);
    u64::from_be_bytes(x)
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Subscriber {
    pub supi: String,
    /// Long-term secrets are never written to snapshots (docs/snapshots.md section 5):
    /// they come back from the restoring side's eSIM provisioning (`reprovision_keys`).
    #[cfg_attr(feature = "snap", snap(skip))]
    pub k: [u8; 16],
    #[cfg_attr(feature = "snap", snap(skip))]
    pub opc: [u8; 16],
}

/// Pending challenge state held by the home network for one attempt.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct HomeChallenge {
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub hxres_star: [u8; 16],
    xres_star: [u8; 16],
    k_ausf: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum AkaError {
    ResMismatch,
    MacSFailure,
    SqnOutOfRange,
}

/// UDM/ARPF + AUSF + SEAF for one subscriber.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct HomeNetwork {
    sub: Subscriber,
    sqn: u64,
    snn: String,
}

impl HomeNetwork {
    pub fn new(sub: Subscriber, initial_sqn: u64, serving_network_name: &str) -> Self {
        Self { sub, sqn: initial_sqn, snn: serving_network_name.into() }
    }

    pub fn sqn(&self) -> u64 {
        self.sqn
    }

    /// Put the long-term keys back after a snapshot restore.
    pub fn set_keys(&mut self, k: [u8; 16], opc: [u8; 16]) {
        self.sub.k = k;
        self.sub.opc = opc;
    }

    /// Generate a fresh HE AV; `rand` must come from the runtime's CSPRNG.
    pub fn challenge(&mut self, rand: [u8; 16]) -> HomeChallenge {
        self.sqn = (self.sqn + 1) & ((1 << 48) - 1);
        let sqn = sqn_bytes(self.sqn);
        let v = milenage(&self.sub.k, &self.sub.opc, &rand, &sqn, &AMF_5G);
        let xres_star = res_star(&v, &self.snn, &rand);
        HomeChallenge {
            rand,
            autn: autn(&sqn, &AMF_5G, &v),
            hxres_star: h_res_star(&rand, &xres_star),
            xres_star,
            k_ausf: k_ausf(&v, &self.snn, &sqn_xor_ak(&sqn, &v.ak)),
        }
    }

    pub fn nas_request(c: &HomeChallenge, ngksi: u8) -> AuthenticationRequest {
        AuthenticationRequest { ngksi, abba: vec![0, 0], rand: c.rand, autn: c.autn }
    }

    /// SEAF check of HRES* against HXRES*, then AUSF check of RES* against
    /// XRES*. Returns K_AMF for the serving AMF on success.
    pub fn confirm(&self, c: &HomeChallenge, res_star_ue: &[u8; 16], abba: &[u8]) -> Result<[u8; 32], AkaError> {
        if h_res_star(&c.rand, res_star_ue) != c.hxres_star || *res_star_ue != c.xres_star {
            return Err(AkaError::ResMismatch);
        }
        let kseaf = k_seaf(&c.k_ausf, &self.snn);
        Ok(k_amf(&kseaf, &self.sub.supi, abba))
    }

    /// AUSF part of the confirmation only (TS 33.501 6.1.3.2.0 step 8): RES* against XRES*, K_SEAF out. The AMF
    /// (SEAF) derives K_AMF itself (WP-14 `nas_proc::auth`).
    pub fn confirm_kseaf(&self, c: &HomeChallenge, res_star_ue: &[u8; 16]) -> Result<[u8; 32], AkaError> {
        if *res_star_ue != c.xres_star {
            return Err(AkaError::ResMismatch);
        }
        Ok(k_seaf(&c.k_ausf, &self.snn))
    }

    /// Resynchronise from AUTS (TS 33.102 §6.3.5): verify MAC-S and adopt
    /// SQN_MS so the next challenge is fresh for the USIM.
    pub fn resynchronise(&mut self, rand: &[u8; 16], auts: &[u8; 14]) -> Result<(), AkaError> {
        let ak_star = milenage(&self.sub.k, &self.sub.opc, rand, &[0; 6], &[0; 2]).ak_star;
        let conc: [u8; 6] = auts[..6].try_into().unwrap();
        let sqn_ms = sqn_xor_ak(&conc, &ak_star);
        let mac_s = milenage(&self.sub.k, &self.sub.opc, rand, &sqn_ms, &[0, 0]).mac_s;
        if mac_s != auts[6..] {
            return Err(AkaError::MacSFailure);
        }
        self.sqn = sqn_value(&sqn_ms);
        Ok(())
    }
}

/// UE-side USIM with its highest accepted sequence number.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct Usim {
    sub: Subscriber,
    sqn_ms: u64,
    snn: String,
    k_amf: Option<[u8; 32]>,
}

impl Usim {
    pub fn new(sub: Subscriber, sqn_ms: u64, serving_network_name: &str) -> Self {
        Self { sub, sqn_ms, snn: serving_network_name.into(), k_amf: None }
    }

    pub fn sqn_ms(&self) -> u64 {
        self.sqn_ms
    }

    pub fn k_amf(&self) -> Option<[u8; 32]> {
        self.k_amf
    }

    /// Process an Authentication Request and return the NAS outcome.
    pub fn authenticate(&mut self, req: &AuthenticationRequest) -> AuthenticationOutcome {
        let conc: [u8; 6] = req.autn[..6].try_into().unwrap();
        let amf: [u8; 2] = req.autn[6..8].try_into().unwrap();
        let ak = milenage(&self.sub.k, &self.sub.opc, &req.rand, &[0; 6], &amf).ak;
        let sqn = sqn_xor_ak(&conc, &ak);
        let v = milenage(&self.sub.k, &self.sub.opc, &req.rand, &sqn, &amf);
        if v.mac_a != req.autn[8..] {
            return AuthenticationOutcome::Failure { cause: CAUSE_MAC_FAILURE, auts: None };
        }
        if amf[0] & 0x80 == 0 {
            return AuthenticationOutcome::Failure { cause: CAUSE_NON_5G_AUTH_UNACCEPTABLE, auts: None };
        }
        let sqn_v = sqn_value(&sqn);
        if sqn_v <= self.sqn_ms || sqn_v - self.sqn_ms > SQN_DELTA {
            let ms = sqn_bytes(self.sqn_ms);
            let r = milenage(&self.sub.k, &self.sub.opc, &req.rand, &ms, &[0, 0]);
            let mut auts = [0u8; 14];
            auts[..6].copy_from_slice(&sqn_xor_ak(&ms, &r.ak_star));
            auts[6..].copy_from_slice(&r.mac_s);
            return AuthenticationOutcome::Failure { cause: CAUSE_SYNCH_FAILURE, auts: Some(auts) };
        }
        self.sqn_ms = sqn_v;
        let rs = res_star(&v, &self.snn, &req.rand);
        let kausf = k_ausf(&v, &self.snn, &conc);
        self.k_amf = Some(k_amf(&k_seaf(&kausf, &self.snn), &self.sub.supi, &req.abba));
        AuthenticationOutcome::Response { res_star: rs }
    }
}

/// The USIM as seen by the UE NAS: answers an Authentication Request and
/// then holds the K_AMF of the resulting security context.
pub trait UsimPort {
    fn authenticate(&mut self, req: &AuthenticationRequest) -> AuthenticationOutcome;
    fn k_amf(&self) -> Option<[u8; 32]>;
    /// The USIM AUTHENTICATE alone (TS 31.102 7.1.2, 3G context: RES, CK, IK, or MAC / sync failure) for EAP-AKA'
    /// (TS 33.501 6.1.3.1), where the ME derives CK' / IK' itself. `None`: this USIM offers no raw access.
    fn card_auth(&mut self, _rand: &[u8; 16], _autn: &[u8; 16]) -> Option<CardAuth> {
        None
    }
    /// SUPI digits of the subscription (the EAP-AKA' key identity of TS 33.501 Annex F.3, K_AMF derivation).
    fn supi(&self) -> Option<String> {
        None
    }
}

impl UsimPort for Usim {
    fn authenticate(&mut self, req: &AuthenticationRequest) -> AuthenticationOutcome {
        Usim::authenticate(self, req)
    }
    fn k_amf(&self) -> Option<[u8; 32]> {
        Usim::k_amf(self)
    }
    fn card_auth(&mut self, rand: &[u8; 16], autn: &[u8; 16]) -> Option<CardAuth> {
        Some(Usim::card_auth(self, rand, autn))
    }
    fn supi(&self) -> Option<String> {
        Some(self.sub.supi.clone())
    }
}

impl Usim {
    /// AUTHENTICATE in the 3G context: AUTN MAC and SQN freshness as in [`Usim::authenticate`], answer RES / CK / IK.
    pub fn card_auth(&mut self, rand: &[u8; 16], autn: &[u8; 16]) -> CardAuth {
        let conc: [u8; 6] = autn[..6].try_into().unwrap();
        let amf: [u8; 2] = autn[6..8].try_into().unwrap();
        let ak = milenage(&self.sub.k, &self.sub.opc, rand, &[0; 6], &amf).ak;
        let sqn = sqn_xor_ak(&conc, &ak);
        let v = milenage(&self.sub.k, &self.sub.opc, rand, &sqn, &amf);
        if v.mac_a != autn[8..] {
            return CardAuth::MacFailure;
        }
        let sqn_v = sqn_value(&sqn);
        if sqn_v <= self.sqn_ms || sqn_v - self.sqn_ms > SQN_DELTA {
            let ms = sqn_bytes(self.sqn_ms);
            let r = milenage(&self.sub.k, &self.sub.opc, rand, &ms, &[0, 0]);
            let mut auts = [0u8; 14];
            auts[..6].copy_from_slice(&sqn_xor_ak(&ms, &r.ak_star));
            auts[6..].copy_from_slice(&r.mac_s);
            return CardAuth::SyncFailure { auts };
        }
        self.sqn_ms = sqn_v;
        CardAuth::Success { res: v.res, ck: v.ck, ik: v.ik }
    }
}

/// Result of an ISO 7816-4 AUTHENTICATE on a separate USIM (TS 31.102 §7.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub enum CardAuth {
    /// Tag `DB`: RES, CK, IK.
    Success { res: [u8; 8], ck: [u8; 16], ik: [u8; 16] },
    /// Status `98 62`: authentication error, incorrect MAC -> 5GMM cause #20.
    MacFailure,
    /// Tag `DC`: synchronisation failure with AUTS -> 5GMM cause #21.
    SyncFailure { auts: [u8; 14] },
}

/// Parse an AUTHENTICATE R-APDU (data + SW1 SW2) per TS 31.102 §7.1.2.
/// Anything that is not a well-formed success or sync failure is treated as
/// a MAC failure: the modem cannot use the card's answer, and TS 24.501
/// §5.4.1.3.7 has no cause for "card error" (TBD: docs/esim.md open items).
pub fn parse_card_auth(r: &[u8]) -> CardAuth {
    if r.len() >= 46 && r[0] == 0xDB && r[1] == 8 && r[10] == 16 && r[27] == 16 && r[44..46] == [0x90, 0x00] {
        let (Ok(res), Ok(ck), Ok(ik)) = (r[2..10].try_into(), r[11..27].try_into(), r[28..44].try_into()) else {
            return CardAuth::MacFailure;
        };
        return CardAuth::Success { res, ck, ik };
    }
    if r.len() == 18 && r[0] == 0xDC && r[1] == 14 && r[16..] == [0x90, 0x00] {
        if let Ok(auts) = r[2..16].try_into() {
            return CardAuth::SyncFailure { auts };
        }
    }
    CardAuth::MacFailure
}

/// What a card callback may return: a [`CardAuth`], or the legacy
/// `Option<(RES, CK, IK)>` (`None` = card rejected AUTN = MAC failure).
pub trait IntoCardAuth {
    fn into_card_auth(self) -> CardAuth;
}

impl IntoCardAuth for CardAuth {
    fn into_card_auth(self) -> CardAuth {
        self
    }
}

impl IntoCardAuth for Option<([u8; 8], [u8; 16], [u8; 16])> {
    fn into_card_auth(self) -> CardAuth {
        match self {
            Some((res, ck, ik)) => CardAuth::Success { res, ck, ik },
            None => CardAuth::MacFailure,
        }
    }
}

/// A USIM on a separate card reached through ISO 7816-4 AUTHENTICATE: the
/// card verifies AUTN's MAC and SQN freshness and returns RES, CK, IK; the
/// modem derives the 5G keys (TS 33.501 Annex A.2/A.4/A.6/A.7). The card
/// callback `card(rand, autn)` reports success, MAC failure or sync failure
/// with AUTS; the latter two become the 5GMM Authentication Failure causes
/// #20 and #21 (TS 24.501 §5.4.1.3.7), and the network resynchronises from
/// AUTS (`HomeNetwork::resynchronise`). SQN freshness and AUTS generation are
/// the card's job (`sw-esim` implements them).
#[cfg_attr(feature = "snap", derive(sw_core::snap::Snap))]
pub struct CardUsim<F> {
    supi: String,
    snn: String,
    card: F,
    k_amf: Option<[u8; 32]>,
}

impl<F> CardUsim<F> {
    pub fn new(supi: &str, serving_network_name: &str, card: F) -> Self {
        CardUsim { supi: supi.into(), snn: serving_network_name.into(), card, k_amf: None }
    }
}

impl<F, R> UsimPort for CardUsim<F>
where
    F: FnMut(&[u8; 16], &[u8; 16]) -> R,
    R: IntoCardAuth,
{
    fn authenticate(&mut self, req: &AuthenticationRequest) -> AuthenticationOutcome {
        // The ME checks the AMF separation bit (TS 33.501 §6.1.3.1).
        if req.autn[6] & 0x80 == 0 {
            return AuthenticationOutcome::Failure { cause: CAUSE_NON_5G_AUTH_UNACCEPTABLE, auts: None };
        }
        let (res, ck, ik) = match (self.card)(&req.rand, &req.autn).into_card_auth() {
            CardAuth::Success { res, ck, ik } => (res, ck, ik),
            CardAuth::MacFailure => return AuthenticationOutcome::Failure { cause: CAUSE_MAC_FAILURE, auts: None },
            CardAuth::SyncFailure { auts } => {
                return AuthenticationOutcome::Failure { cause: CAUSE_SYNCH_FAILURE, auts: Some(auts) }
            }
        };
        let v = crate::milenage::MilenageOutput { mac_a: [0; 8], mac_s: [0; 8], res, ck, ik, ak: [0; 6], ak_star: [0; 6] };
        let conc: [u8; 6] = req.autn[..6].try_into().unwrap();
        let rs = res_star(&v, &self.snn, &req.rand);
        let kausf = k_ausf(&v, &self.snn, &conc);
        self.k_amf = Some(k_amf(&k_seaf(&kausf, &self.snn), &self.supi, &req.abba));
        AuthenticationOutcome::Response { res_star: rs }
    }
    fn k_amf(&self) -> Option<[u8; 32]> {
        self.k_amf
    }
    fn card_auth(&mut self, rand: &[u8; 16], autn: &[u8; 16]) -> Option<CardAuth> {
        Some((self.card)(rand, autn).into_card_auth())
    }
    fn supi(&self) -> Option<String> {
        Some(self.supi.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf5g::serving_network_name;
    use crate::milenage::derive_opc;
    use crate::nas_auth::{
        decode_authentication_outcome, decode_authentication_request, encode_authentication_failure,
        encode_authentication_request, encode_authentication_response,
    };

    fn sub(k: u8) -> Subscriber {
        let key = [k; 16];
        Subscriber { supi: "001010000000001".into(), k: key, opc: derive_opc(&key, &[0x11; 16]) }
    }

    /// Run one NAS round trip: AMF -> UE request, UE -> AMF outcome.
    fn exchange(home: &mut HomeNetwork, usim: &mut Usim, rand: u8) -> (HomeChallenge, AuthenticationOutcome) {
        let c = home.challenge([rand; 16]);
        let wire = encode_authentication_request(&HomeNetwork::nas_request(&c, 0)).unwrap();
        let outcome = usim.authenticate(&decode_authentication_request(&wire).unwrap());
        let back = match &outcome {
            AuthenticationOutcome::Response { res_star } => encode_authentication_response(res_star),
            AuthenticationOutcome::Failure { cause, auts } => encode_authentication_failure(*cause, auts.as_ref()),
        };
        (c, decode_authentication_outcome(&back).unwrap())
    }

    #[test]
    fn successful_5g_aka_yields_matching_k_amf() {
        let snn = serving_network_name("001", "01");
        let mut home = HomeNetwork::new(sub(1), 100, &snn);
        let mut usim = Usim::new(sub(1), 100, &snn);
        let (c, out) = exchange(&mut home, &mut usim, 7);
        let AuthenticationOutcome::Response { res_star } = out else { panic!("{out:?}") };
        let kamf = home.confirm(&c, &res_star, &[0, 0]).unwrap();
        assert_eq!(usim.k_amf(), Some(kamf));
        assert_eq!(usim.sqn_ms(), 101);
    }

    #[test]
    fn wrong_key_gives_mac_failure_and_wrong_res_is_rejected() {
        let snn = serving_network_name("001", "01");
        let mut home = HomeNetwork::new(sub(1), 0, &snn);
        let mut usim = Usim::new(sub(2), 0, &snn);
        let (c, out) = exchange(&mut home, &mut usim, 7);
        assert_eq!(out, AuthenticationOutcome::Failure { cause: CAUSE_MAC_FAILURE, auts: None });
        assert_eq!(home.confirm(&c, &[0; 16], &[0, 0]), Err(AkaError::ResMismatch));
    }

    #[test]
    fn stale_sqn_triggers_resynchronisation_then_success() {
        let snn = serving_network_name("001", "01");
        let mut home = HomeNetwork::new(sub(3), 5, &snn);
        let mut usim = Usim::new(sub(3), 900, &snn);
        let (c, out) = exchange(&mut home, &mut usim, 1);
        let AuthenticationOutcome::Failure { cause: CAUSE_SYNCH_FAILURE, auts: Some(auts) } = out else {
            panic!("{out:?}")
        };
        home.resynchronise(&c.rand, &auts).unwrap();
        assert_eq!(home.sqn(), 900);
        let (c, out) = exchange(&mut home, &mut usim, 2);
        let AuthenticationOutcome::Response { res_star } = out else { panic!("{out:?}") };
        assert_eq!(usim.k_amf(), Some(home.confirm(&c, &res_star, &[0, 0]).unwrap()));
        // Tampered AUTS is refused.
        let mut bad = auts;
        bad[13] ^= 1;
        assert_eq!(home.resynchronise(&c.rand, &bad), Err(AkaError::MacSFailure));
    }

    /// A card-backed USIM (RES/CK/IK from the card) reaches the same RES*
    /// and K_AMF as the integrated USIM model.
    #[test]
    fn card_usim_matches_integrated_usim() {
        let snn = serving_network_name("001", "01");
        let mut home = HomeNetwork::new(sub(5), 0, &snn);
        let c = home.challenge([3; 16]);
        let req = HomeNetwork::nas_request(&c, 0);
        let s5 = sub(5);
        let mut card = CardUsim::new(&s5.supi, &snn, move |rand: &[u8; 16], autn: &[u8; 16]| {
            let ak = milenage(&s5.k, &s5.opc, rand, &[0; 6], &[0; 2]).ak;
            let sqn = sqn_xor_ak(&autn[..6].try_into().unwrap(), &ak);
            let v = milenage(&s5.k, &s5.opc, rand, &sqn, &autn[6..8].try_into().unwrap());
            (v.mac_a == autn[8..]).then_some((v.res, v.ck, v.ik))
        });
        let AuthenticationOutcome::Response { res_star } = UsimPort::authenticate(&mut card, &req) else { panic!() };
        let kamf = home.confirm(&c, &res_star, &[0, 0]).unwrap();
        assert_eq!(UsimPort::k_amf(&card), Some(kamf));
        // A rejecting card gives MAC failure.
        let mut bad = CardUsim::new("001010000000001", &snn, |_: &[u8; 16], _: &[u8; 16]| None);
        assert_eq!(UsimPort::authenticate(&mut bad, &req), AuthenticationOutcome::Failure { cause: CAUSE_MAC_FAILURE, auts: None });
    }

    #[test]
    fn card_responses_map_to_5gmm_causes() {
        let snn = serving_network_name("001", "01");
        let mut home = HomeNetwork::new(sub(6), 0, &snn);
        let req = HomeNetwork::nas_request(&home.challenge([4; 16]), 0);
        let mut ok = [0u8; 46];
        ok[0] = 0xDB;
        ok[1] = 8;
        ok[10] = 16;
        ok[27] = 16;
        ok[44] = 0x90;
        assert!(matches!(parse_card_auth(&ok), CardAuth::Success { .. }));
        assert_eq!(parse_card_auth(&[0x98, 0x62]), CardAuth::MacFailure);
        assert_eq!(parse_card_auth(&[0x69, 0x85]), CardAuth::MacFailure);
        let mut sync = vec![0xDC, 14];
        sync.extend_from_slice(&[7; 14]);
        sync.extend_from_slice(&[0x90, 0x00]);
        assert_eq!(parse_card_auth(&sync), CardAuth::SyncFailure { auts: [7; 14] });
        sync[1] = 13;
        assert_eq!(parse_card_auth(&sync), CardAuth::MacFailure);
        let mut c = CardUsim::new("001010000000001", &snn, |_: &[u8; 16], _: &[u8; 16]| CardAuth::SyncFailure { auts: [7; 14] });
        assert_eq!(
            UsimPort::authenticate(&mut c, &req),
            AuthenticationOutcome::Failure { cause: CAUSE_SYNCH_FAILURE, auts: Some([7; 14]) }
        );
        let mut c = CardUsim::new("001010000000001", &snn, |_: &[u8; 16], _: &[u8; 16]| CardAuth::MacFailure);
        assert_eq!(UsimPort::authenticate(&mut c, &req), AuthenticationOutcome::Failure { cause: CAUSE_MAC_FAILURE, auts: None });
    }

    #[test]
    fn replayed_challenge_is_refused() {
        let snn = serving_network_name("001", "01");
        let mut home = HomeNetwork::new(sub(4), 0, &snn);
        let mut usim = Usim::new(sub(4), 0, &snn);
        let c = home.challenge([9; 16]);
        let req = HomeNetwork::nas_request(&c, 0);
        assert!(matches!(usim.authenticate(&req), AuthenticationOutcome::Response { .. }));
        assert!(matches!(
            usim.authenticate(&req),
            AuthenticationOutcome::Failure { cause: CAUSE_SYNCH_FAILURE, auts: Some(_) }
        ));
    }
}
