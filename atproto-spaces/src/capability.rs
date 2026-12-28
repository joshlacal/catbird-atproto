//! Option #1 (`CB-45`) domain-separated Ed25519 capability grants for Labyrinth conversation Spaces.
//!
//! Derives a deterministic Ed25519 capability keypair `(sk_seed, pk_bytes)` from a conversation's
//! generation secret `gen_secret` strictly domain-separated from MEK derivation, and mints /
//! verifies short-lived (`<= 60s`) audience- and Space-bound `catbird-space-read-cap+jwt` proofs.

use crate::tokens::{MAX_COMPACT_JWT_BYTES, MAX_JTI_BYTES};
use crate::{Result, SpacesError};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL, Engine as _};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize as _, Zeroizing};

pub const SPACE_READ_CAP_SALT: &[u8] = b"catbird.labyrinth.space-read-cap.v1";
pub const SPACE_READ_CAP_TYP: &str = "catbird-space-read-cap+jwt";
pub const SPACE_READ_CAP_MAX_LIFETIME_SECS: i64 = 60;
const SPACE_READ_CAP_ALG: &str = "EdDSA";
const MAX_IAT_SKEW_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceReadCapClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct CapJoseHeader {
    alg: String,
    typ: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
    #[serde(default, skip_serializing)]
    jwk: Option<serde_json::Value>,
    #[serde(default, skip_serializing)]
    crit: Option<serde_json::Value>,
    #[serde(default, skip_serializing)]
    b64: Option<serde_json::Value>,
}

fn encode_hex_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// A `catbird-space-read-cap+jwt` compact JWS whose base64url parts, JOSE header,
/// signature bytes, and claims have been parsed once so callers can verify the Ed25519
/// signature against one or more candidate public keys without re-decoding.
#[derive(Debug, Clone)]
pub struct ParsedSpaceReadCapJwt {
    kid: Option<String>,
    signing_input: Vec<u8>,
    signature: Signature,
    claims: Result<SpaceReadCapClaims>,
}

impl ParsedSpaceReadCapJwt {
    /// Optional JOSE `kid` header carrying the 64-character hex Ed25519 capability public key.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// Verify only the Ed25519 signature against `expected_pk` without re-decoding the JWT.
    pub fn verify_signature(&self, expected_pk: &[u8; 32]) -> Result<()> {
        let vk = VerifyingKey::from_bytes(expected_pk).map_err(|e| {
            SpacesError::BadSpaceSignature(format!("invalid Ed25519 capability public key: {e}"))
        })?;
        vk.verify_strict(&self.signing_input, &self.signature)
            .map_err(|_| {
                SpacesError::BadSpaceSignature("capability JWT Ed25519 signature invalid".into())
            })
    }

    /// Validate the already-parsed claims against `expected_aud`, `expected_sub`, and `now_secs`.
    pub fn validate_claims(
        &self,
        expected_aud: &str,
        expected_sub: &str,
        now_secs: i64,
    ) -> Result<&SpaceReadCapClaims> {
        let claims = match &self.claims {
            Ok(c) => c,
            Err(e) => return Err(e.clone()),
        };
        if expected_aud.is_empty() || claims.aud != expected_aud {
            return Err(SpacesError::InvalidDelegationToken(format!(
                "capability aud {:?} != expected {:?}",
                claims.aud, expected_aud
            )));
        }
        if expected_sub.is_empty() || claims.sub != expected_sub {
            return Err(SpacesError::InvalidDelegationToken(format!(
                "capability sub {:?} != expected {:?}",
                claims.sub, expected_sub
            )));
        }
        if claims.exp <= now_secs {
            return Err(SpacesError::InvalidDelegationToken(
                "capability JWT is expired".into(),
            ));
        }
        if now_secs > 0 && claims.iat > now_secs.saturating_add(MAX_IAT_SKEW_SECS) {
            return Err(SpacesError::InvalidDelegationToken(
                "capability JWT iat is in the future beyond allowed skew".into(),
            ));
        }
        Ok(claims)
    }

    /// Verify the Ed25519 signature against `expected_pk` and validate all claims.
    pub fn verify_with_key(
        &self,
        expected_pk: &[u8; 32],
        expected_aud: &str,
        expected_sub: &str,
        now_secs: i64,
    ) -> Result<SpaceReadCapClaims> {
        self.verify_signature(expected_pk)?;
        self.validate_claims(expected_aud, expected_sub, now_secs)
            .cloned()
    }
}

/// Derive a deterministic `(sk_seed, pk_bytes)` Ed25519 capability keypair from `gen_secret`,
/// `conversation_id`, and `generation`, zeroizing intermediate HKDF/signing material.
pub fn derive_space_read_capability_keypair(
    gen_secret: &[u8],
    conversation_id: &str,
    generation: u64,
) -> ([u8; 32], [u8; 32]) {
    let (mut prk, hk) = Hkdf::<Sha256>::extract(Some(SPACE_READ_CAP_SALT), gen_secret);
    let info = format!("space-read-cap|conv={conversation_id}|gen={generation}");
    let mut sk_seed = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), &mut *sk_seed)
        .expect("32-byte HKDF-SHA256 output is always valid");
    let signing_key = SigningKey::from_bytes(&sk_seed);
    let pk_bytes = signing_key.verifying_key().to_bytes();
    prk[..].zeroize();
    drop(signing_key);
    (*sk_seed, pk_bytes)
}

/// Mint a compact `EdDSA` JWS (`typ: "catbird-space-read-cap+jwt"`) signed by `sk_seed`.
pub fn mint_space_read_cap_jwt(sk_seed: &[u8; 32], claims: &SpaceReadCapClaims) -> Result<String> {
    validate_cap_claims(claims)?;
    let signing_key = SigningKey::from_bytes(sk_seed);
    let pk_bytes = signing_key.verifying_key().to_bytes();
    let header = CapJoseHeader {
        alg: SPACE_READ_CAP_ALG.to_string(),
        typ: SPACE_READ_CAP_TYP.to_string(),
        kid: Some(encode_hex_lower(&pk_bytes)),
        jwk: None,
        crit: None,
        b64: None,
    };
    let hdr_b64 = BASE64URL.encode(
        serde_json::to_vec(&header)
            .map_err(|e| SpacesError::InvalidDelegationToken(format!("header encode: {e}")))?,
    );
    let claims_b64 = BASE64URL.encode(
        serde_json::to_vec(claims)
            .map_err(|e| SpacesError::InvalidDelegationToken(format!("claims encode: {e}")))?,
    );
    let signing_input = format!("{hdr_b64}.{claims_b64}");
    let sig_bytes = signing_key.sign(signing_input.as_bytes()).to_bytes();
    let sig_b64 = BASE64URL.encode(sig_bytes);
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Parse and structurally validate a `catbird-space-read-cap+jwt` compact JWS once without
/// checking the Ed25519 signature yet.
pub fn parse_space_read_cap_jwt(token: &str) -> Result<ParsedSpaceReadCapJwt> {
    if token.is_empty() || token.len() > MAX_COMPACT_JWT_BYTES {
        return Err(SpacesError::BadSpaceSignature(
            "empty or oversized capability JWT".into(),
        ));
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(SpacesError::BadSpaceSignature(
            "capability JWT must have 3 non-empty dot-separated parts".into(),
        ));
    }
    if parts[0].len() > 4096 || parts[1].len() > 4096 {
        return Err(SpacesError::BadSpaceSignature(
            "capability JWT header or payload exceeds 4 KiB".into(),
        ));
    }

    let hdr_bytes = BASE64URL
        .decode(parts[0])
        .map_err(|e| SpacesError::BadSpaceSignature(format!("invalid header base64url: {e}")))?;
    let payload_bytes = BASE64URL
        .decode(parts[1])
        .map_err(|e| SpacesError::BadSpaceSignature(format!("invalid payload base64url: {e}")))?;
    let sig_bytes = BASE64URL
        .decode(parts[2])
        .map_err(|e| SpacesError::BadSpaceSignature(format!("invalid signature base64url: {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        SpacesError::BadSpaceSignature("capability JWT signature must be 64 raw bytes".into())
    })?;

    let header: CapJoseHeader = serde_json::from_slice(&hdr_bytes).map_err(|e| {
        SpacesError::BadSpaceSignature(format!("malformed capability JOSE header: {e}"))
    })?;
    if header.jwk.is_some() || header.crit.is_some() || header.b64.is_some() {
        return Err(SpacesError::BadSpaceSignature(
            "embedded jwk, crit, and b64 headers are forbidden".into(),
        ));
    }
    if header.alg != SPACE_READ_CAP_ALG {
        return Err(SpacesError::BadSpaceSignature(format!(
            "unexpected capability alg {:?}, expected {SPACE_READ_CAP_ALG}",
            header.alg
        )));
    }
    if header.typ != SPACE_READ_CAP_TYP {
        return Err(SpacesError::BadSpaceSignature(format!(
            "unexpected capability typ {:?}, expected {SPACE_READ_CAP_TYP}",
            header.typ
        )));
    }

    let claims = serde_json::from_slice::<SpaceReadCapClaims>(&payload_bytes)
        .map_err(|e| {
            SpacesError::InvalidDelegationToken(format!("malformed capability claims JSON: {e}"))
        })
        .and_then(|c| {
            validate_cap_claims(&c)?;
            Ok(c)
        });

    let mut signing_input = Vec::with_capacity(parts[0].len() + 1 + parts[1].len());
    signing_input.extend_from_slice(parts[0].as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(parts[1].as_bytes());

    Ok(ParsedSpaceReadCapJwt {
        kid: header.kid,
        signing_input,
        signature: Signature::from_bytes(&sig_arr),
        claims,
    })
}

/// Verify a `catbird-space-read-cap+jwt` compact JWS against `expected_pk`, `expected_aud`,
/// `expected_sub`, and `now_secs`.
pub fn verify_space_read_cap_jwt(
    token: &str,
    expected_pk: &[u8; 32],
    expected_aud: &str,
    expected_sub: &str,
    now_secs: i64,
) -> Result<SpaceReadCapClaims> {
    let parsed = parse_space_read_cap_jwt(token)?;
    parsed.verify_with_key(expected_pk, expected_aud, expected_sub, now_secs)
}

fn validate_cap_claims(claims: &SpaceReadCapClaims) -> Result<()> {
    if claims.aud.is_empty() {
        return Err(SpacesError::InvalidDelegationToken(
            "capability aud must be non-empty".into(),
        ));
    }
    if claims.sub.is_empty() {
        return Err(SpacesError::InvalidDelegationToken(
            "capability sub must be non-empty".into(),
        ));
    }
    if claims.jti.is_empty()
        || claims.jti.len() > MAX_JTI_BYTES
        || claims.jti.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(SpacesError::InvalidDelegationToken(
            "capability jti must be non-empty printable ASCII <= 512 bytes".into(),
        ));
    }
    if claims.iat < 0 || claims.exp <= claims.iat {
        return Err(SpacesError::InvalidDelegationToken(
            "capability JWT must have 0 <= iat < exp".into(),
        ));
    }
    let lifetime = claims.exp - claims.iat;
    if lifetime > SPACE_READ_CAP_MAX_LIFETIME_SECS {
        return Err(SpacesError::InvalidDelegationToken(format!(
            "capability lifetime {lifetime}s exceeds {SPACE_READ_CAP_MAX_LIFETIME_SECS}s"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SPACE: &str =
        "at:space/did:plc:alice00000000000000000000/blue.catbird.partridge.conversation/conv1-1";
    const TEST_AUD: &str = "did:web:spaces.example";
    const TEST_ISS: &str = "did:plc:bob0000000000000000000000";

    #[test]
    fn capability_keypair_derivation_is_deterministic_and_domain_separated() {
        let gen_secret = [0x42u8; 32];
        let (sk_a1, pk_a1) = derive_space_read_capability_keypair(&gen_secret, "conv-a", 1);
        let (sk_a1_again, pk_a1_again) =
            derive_space_read_capability_keypair(&gen_secret, "conv-a", 1);
        assert_eq!(sk_a1, sk_a1_again);
        assert_eq!(pk_a1, pk_a1_again);

        let (sk_b1, pk_b1) = derive_space_read_capability_keypair(&gen_secret, "conv-b", 1);
        let (sk_a2, pk_a2) = derive_space_read_capability_keypair(&gen_secret, "conv-a", 2);
        let (sk_other, pk_other) = derive_space_read_capability_keypair(&[0x43u8; 32], "conv-a", 1);

        assert_ne!(sk_a1, sk_b1);
        assert_ne!(pk_a1, pk_b1);
        assert_ne!(sk_a1, sk_a2);
        assert_ne!(pk_a1, pk_a2);
        assert_ne!(sk_a1, sk_other);
        assert_ne!(pk_a1, pk_other);
    }

    #[test]
    fn capability_jwt_roundtrip_and_rejections() {
        let (sk_seed, pk) = derive_space_read_capability_keypair(&[0x11u8; 32], "conv1", 1);
        let now = 1_762_000_000i64;
        let claims = SpaceReadCapClaims {
            iss: TEST_ISS.to_string(),
            aud: TEST_AUD.to_string(),
            sub: TEST_SPACE.to_string(),
            jti: "cap-jti-001".to_string(),
            iat: now,
            exp: now + 60,
        };

        let token = mint_space_read_cap_jwt(&sk_seed, &claims).expect("mint capability jwt");
        let verified = verify_space_read_cap_jwt(&token, &pk, TEST_AUD, TEST_SPACE, now + 10)
            .expect("verify capability jwt");
        assert_eq!(verified, claims);

        // Wrong public key
        let (_, wrong_pk) = derive_space_read_capability_keypair(&[0x22u8; 32], "conv1", 1);
        assert!(matches!(
            verify_space_read_cap_jwt(&token, &wrong_pk, TEST_AUD, TEST_SPACE, now + 10),
            Err(SpacesError::BadSpaceSignature(_))
        ));

        // Wrong audience
        assert!(matches!(
            verify_space_read_cap_jwt(&token, &pk, "did:web:other.example", TEST_SPACE, now + 10),
            Err(SpacesError::InvalidDelegationToken(_))
        ));

        // Wrong subject space
        assert!(matches!(
            verify_space_read_cap_jwt(
                &token,
                &pk,
                TEST_AUD,
                "at:space/did:plc:mallory/blue.catbird.partridge.conversation/conv1-1",
                now + 10
            ),
            Err(SpacesError::InvalidDelegationToken(_))
        ));

        // Expired (exp == now and now > exp)
        assert!(matches!(
            verify_space_read_cap_jwt(&token, &pk, TEST_AUD, TEST_SPACE, now + 60),
            Err(SpacesError::InvalidDelegationToken(_))
        ));
        assert!(matches!(
            verify_space_read_cap_jwt(&token, &pk, TEST_AUD, TEST_SPACE, now + 61),
            Err(SpacesError::InvalidDelegationToken(_))
        ));

        // Lifetime > 60s rejected
        let long_claims = SpaceReadCapClaims {
            exp: now + 61,
            ..claims.clone()
        };
        assert!(mint_space_read_cap_jwt(&sk_seed, &long_claims).is_err());

        // Empty jti rejected
        let empty_jti_claims = SpaceReadCapClaims {
            jti: String::new(),
            ..claims
        };
        assert!(mint_space_read_cap_jwt(&sk_seed, &empty_jti_claims).is_err());

        // Wrong JOSE typ rejected even with valid signature
        let bad_hdr = BASE64URL.encode(br#"{"alg":"EdDSA","typ":"atproto-space-delegation+jwt"}"#);
        let parts: Vec<&str> = token.split('.').collect();
        let signing_input = format!("{bad_hdr}.{}", parts[1]);
        let bad_sig = BASE64URL.encode(
            SigningKey::from_bytes(&sk_seed)
                .sign(signing_input.as_bytes())
                .to_bytes(),
        );
        let bad_token = format!("{signing_input}.{bad_sig}");
        assert!(matches!(
            verify_space_read_cap_jwt(&bad_token, &pk, TEST_AUD, TEST_SPACE, now + 10),
            Err(SpacesError::BadSpaceSignature(_))
        ));
    }

    #[test]
    fn mint_populates_kid_single_parse_matches_verify_and_legacy_without_kid_verifies() {
        let (sk_seed, pk) = derive_space_read_capability_keypair(&[0x33u8; 32], "conv-kid", 2);
        let (_, wrong_pk) = derive_space_read_capability_keypair(&[0x44u8; 32], "conv-kid", 2);
        let now = 1_762_000_000i64;
        let claims = SpaceReadCapClaims {
            iss: TEST_ISS.to_string(),
            aud: TEST_AUD.to_string(),
            sub: TEST_SPACE.to_string(),
            jti: "cap-jti-kid-001".to_string(),
            iat: now,
            exp: now + 60,
        };

        let token = mint_space_read_cap_jwt(&sk_seed, &claims).expect("mint capability jwt");
        let parsed = parse_space_read_cap_jwt(&token).expect("parse capability jwt");
        assert_eq!(parsed.kid(), Some(encode_hex_lower(&pk).as_str()));
        assert_eq!(parsed.kid().unwrap().len(), 64);

        // Single-parse verification matches verify_space_read_cap_jwt on success and failure.
        assert_eq!(
            parsed.verify_with_key(&pk, TEST_AUD, TEST_SPACE, now + 10),
            verify_space_read_cap_jwt(&token, &pk, TEST_AUD, TEST_SPACE, now + 10)
        );
        assert_eq!(
            parsed.verify_with_key(&wrong_pk, TEST_AUD, TEST_SPACE, now + 10),
            verify_space_read_cap_jwt(&token, &wrong_pk, TEST_AUD, TEST_SPACE, now + 10)
        );
        assert_eq!(
            parsed.verify_with_key(&pk, "did:web:other.example", TEST_SPACE, now + 10),
            verify_space_read_cap_jwt(&token, &pk, "did:web:other.example", TEST_SPACE, now + 10)
        );
        assert_eq!(
            parsed.verify_with_key(&pk, TEST_AUD, TEST_SPACE, now + 60),
            verify_space_read_cap_jwt(&token, &pk, TEST_AUD, TEST_SPACE, now + 60)
        );

        // Legacy token without `kid` header still parses (kid == None) and verifies.
        let legacy_hdr = BASE64URL.encode(
            serde_json::to_vec(&serde_json::json!({
                "alg": SPACE_READ_CAP_ALG,
                "typ": SPACE_READ_CAP_TYP,
            }))
            .unwrap(),
        );
        let claims_b64 = BASE64URL.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{legacy_hdr}.{claims_b64}");
        let sig = SigningKey::from_bytes(&sk_seed)
            .sign(signing_input.as_bytes())
            .to_bytes();
        let legacy_token = format!("{signing_input}.{}", BASE64URL.encode(sig));

        let parsed_legacy =
            parse_space_read_cap_jwt(&legacy_token).expect("parse legacy capability jwt");
        assert_eq!(parsed_legacy.kid(), None);
        assert_eq!(
            parsed_legacy
                .verify_with_key(&pk, TEST_AUD, TEST_SPACE, now + 10)
                .expect("verify legacy capability jwt"),
            claims
        );
        assert_eq!(
            verify_space_read_cap_jwt(&legacy_token, &pk, TEST_AUD, TEST_SPACE, now + 10)
                .expect("verify_space_read_cap_jwt legacy"),
            claims
        );
    }
}
