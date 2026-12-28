use crate::{SpacesdError, SpacesdState};
use atproto_spaces::http_signature::verify_credential_request;
use atproto_spaces::signature_replay::check_presentation_replay;
use atproto_spaces::tokens::{
    inspect_untrusted_delegated_space_credential, verify_delegated_space_credential,
    SpaceTokenClaims, SpaceVerifyingKey, CLIENT_ATTESTATION_JWT_TYP, CREDENTIAL_JWT_TYP,
    DELEGATION_JWT_TYP, MAX_COMPACT_JWT_BYTES, MAX_JTI_BYTES,
};
use atproto_spaces::{is_valid_did, SpacesError, SPACE_READ_CAP_TYP};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL, Engine as _};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use http::{header::AUTHORIZATION, HeaderMap, StatusCode};
use petrel_crypto::{
    ATProtoKeyCurve, PublicKey as PetrelPublicKey, ServiceAuthAudience, ServiceAuthError,
    ServiceAuthKeyResolver, ServiceAuthMethodPolicy, ServiceAuthRequiredClaims,
    ServiceAuthVerifier, ServiceAuthVerifierConfig,
};
use rusqlite::{params, ErrorCode, Transaction};
use serde::Deserialize;
use std::future::Future;
use std::pin::{pin, Pin};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, UNIX_EPOCH};
use tokio::sync::watch;

const OWNER_JWT_MAX_LIFETIME_SECS: i64 = 60;
const OWNER_JWT_MAX_CLOCK_SKEW_SECS: i64 = 30;
const MAX_DID_DOCUMENT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct ResolvedOwnerKey {
    pub(crate) kid: Option<String>,
    pub(crate) key: OwnerVerifyingKey,
}

#[derive(Debug, Clone)]
pub enum OwnerVerifyingKey {
    Space(SpaceVerifyingKey),
    Ed25519(EdVerifyingKey),
}

impl OwnerVerifyingKey {
    fn verify_raw(&self, alg: &str, signing_input: &[u8], sig_bytes: &[u8]) -> bool {
        match self {
            Self::Space(vk) => vk.verify_raw(alg, signing_input, sig_bytes),
            Self::Ed25519(vk) => {
                if alg != "EdDSA" {
                    return false;
                }
                let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes) else {
                    return false;
                };
                let sig = EdSignature::from_bytes(&sig_arr);
                vk.verify_strict(signing_input, &sig).is_ok()
            }
        }
    }

    fn to_petrel_public_key(&self) -> Option<PetrelPublicKey> {
        match self {
            Self::Space(SpaceVerifyingKey::P256(vk)) => {
                PetrelPublicKey::from_sec1(ATProtoKeyCurve::P256, vk.to_sec1_bytes().as_ref()).ok()
            }
            Self::Space(SpaceVerifyingKey::K256(vk)) => {
                PetrelPublicKey::from_sec1(ATProtoKeyCurve::Secp256k1, vk.to_sec1_bytes().as_ref())
                    .ok()
            }
            Self::Ed25519(_) => None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct OwnerJwtHeader {
    alg: String,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    jwk: Option<serde_json::Value>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
    #[serde(default)]
    b64: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct OwnerJwtClaims {
    iss: String,
    #[serde(default)]
    aud: Option<String>,
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    lxm: Option<String>,
    #[serde(default)]
    iat: Option<i64>,
    exp: i64,
    #[serde(default)]
    jti: Option<String>,
}

pub(crate) struct VerifiedOwnerProof {
    pub owner_did: String,
    pub jti: String,
    pub exp: i64,
}

/// Record a single-use JWT `jti` in `space_used_jtis` inside an existing `BEGIN IMMEDIATE`
/// transaction, optionally pruning expired rows and rejecting replays.
pub(crate) fn consume_used_jti_in_tx(
    tx: &Transaction<'_>,
    jti: &str,
    exp: i64,
    now_secs: i64,
    prune_expired: bool,
    replay_code: &'static str,
    replay_message: &'static str,
) -> Result<(), SpacesdError> {
    if prune_expired {
        tx.execute(
            "DELETE FROM space_used_jtis WHERE expires_at <= ?1",
            params![now_secs],
        )?;
    }
    match tx.execute(
        "INSERT INTO space_used_jtis (jti, expires_at) VALUES (?1, ?2)",
        params![jti, exp],
    ) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(err, _))
            if err.code == ErrorCode::ConstraintViolation =>
        {
            Err(SpacesdError::unauthorized(replay_code, replay_message))
        }
        Err(e) => Err(e.into()),
    }
}

/// Cryptographically verify an owner request's `Authorization: Bearer <jwt>` (and optional
/// matching `X-Space-Owner-Did` header) without touching SQLite. Callers must record the
/// returned `jti` via [`consume_used_jti_in_tx`] inside their mutation transaction.
pub(crate) async fn verify_owner_request(
    state: &SpacesdState,
    headers: &HeaderMap,
    expected_lxm: &str,
    now_secs: i64,
) -> Result<VerifiedOwnerProof, SpacesdError> {
    let header_owner_did = extract_optional_owner_header(headers)?;
    let jwt = extract_bearer_jwt(headers)?;
    verify_owner_jwt(
        state,
        jwt,
        header_owner_did.as_deref(),
        expected_lxm,
        false,
        None,
        now_secs,
    )
    .await
}

/// Verify an owner delegation or service-auth JWT inside `authorizeSpaceSync`.
pub(crate) async fn verify_owner_auth_or_delegation(
    state: &SpacesdState,
    headers: &HeaderMap,
    delegation_token: Option<&str>,
    expected_space_authority: &str,
    expected_space_uri: &str,
    now_secs: i64,
) -> Result<VerifiedOwnerProof, SpacesdError> {
    let header_owner_did = extract_optional_owner_header(headers)?;
    if let Some(auth_hdr) = headers.get(AUTHORIZATION) {
        let raw = auth_hdr.to_str().map_err(|_| {
            SpacesdError::unauthorized("InvalidToken", "non-ASCII Authorization header")
        })?;
        let trimmed = raw.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let jwt = trimmed[7..].trim();
            return verify_owner_jwt(
                state,
                jwt,
                header_owner_did.as_deref(),
                "com.atproto.space.authorizeSpaceSync",
                true,
                Some(expected_space_uri),
                now_secs,
            )
            .await;
        }
    }

    if let Some(del_jwt) = delegation_token {
        let proof = verify_owner_jwt(
            state,
            del_jwt,
            header_owner_did.as_deref(),
            "com.atproto.space.authorizeSpaceSync",
            true,
            Some(expected_space_uri),
            now_secs,
        )
        .await?;
        if proof.owner_did != expected_space_authority {
            return Err(SpacesdError::forbidden(
                "AccountNotAuthorized",
                "delegation issuer is not Space authority",
            ));
        }
        return Ok(proof);
    }

    Err(SpacesdError::forbidden(
        "AccountNotAuthorized",
        "owner proof or capabilityProof required",
    ))
}

fn extract_optional_owner_header(headers: &HeaderMap) -> Result<Option<String>, SpacesdError> {
    let Some(val) = headers.get("x-space-owner-did") else {
        return Ok(None);
    };
    let s = val
        .to_str()
        .map_err(|_| SpacesdError::bad_request("InvalidRequest", "non-ASCII X-Space-Owner-Did"))?
        .trim();
    if !is_valid_did(s) {
        return Err(SpacesdError::bad_request(
            "InvalidRequest",
            "X-Space-Owner-Did must be a valid DID",
        ));
    }
    Ok(Some(s.to_string()))
}

fn extract_bearer_jwt(headers: &HeaderMap) -> Result<&str, SpacesdError> {
    let raw = headers
        .get(AUTHORIZATION)
        .ok_or_else(|| {
            SpacesdError::unauthorized("AuthRequired", "missing Authorization Bearer token")
        })?
        .to_str()
        .map_err(|_| SpacesdError::unauthorized("InvalidToken", "non-ASCII Authorization header"))?
        .trim();
    if raw.len() <= 7 || !raw[..7].eq_ignore_ascii_case("bearer ") {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "Authorization header must use Bearer scheme",
        ));
    }
    let jwt = raw[7..].trim();
    if jwt.is_empty() {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "empty Bearer JWT",
        ));
    }
    Ok(jwt)
}

fn is_petrel_service_auth_typ(typ: Option<&str>) -> bool {
    match typ {
        None => true,
        Some(t) => {
            let media = t.split_once(';').map_or(t, |(b, _)| b.trim_end());
            media.eq_ignore_ascii_case("jwt") || media.eq_ignore_ascii_case("application/jwt")
        }
    }
}

/// Adapts `SpacesdState`'s pre-registered owner keys and `HttpDidResolver` to
/// `petrel_crypto::ServiceAuthKeyResolver`.
struct SpacesdServiceAuthKeyResolver<'a> {
    state: &'a SpacesdState,
    expected_alg: String,
}

impl ServiceAuthKeyResolver for SpacesdServiceAuthKeyResolver<'_> {
    fn signing_key<'a>(
        &'a self,
        did: &'a str,
        force_refresh: bool,
    ) -> Pin<Box<dyn Future<Output = Result<PetrelPublicKey, ServiceAuthError>> + Send + 'a>> {
        Box::pin(async move {
            if !force_refresh {
                if let Some(keys) = self.state.owner_keys_for(did) {
                    for entry in &keys {
                        if let Some(pk) = entry.key.to_petrel_public_key() {
                            if pk.jwt_algorithm() == self.expected_alg {
                                return Ok(pk);
                            }
                        }
                    }
                }
            }
            let (keys, _) = resolve_remote_owner_keys(self.state, did, force_refresh)
                .await
                .map_err(|e| ServiceAuthError::KeyResolutionFailed {
                    did: did.to_owned(),
                    key_id: "#atproto".to_owned(),
                    reason: e.to_string(),
                })?;
            for entry in keys.iter() {
                if let Some(pk) = entry.key.to_petrel_public_key() {
                    if pk.jwt_algorithm() == self.expected_alg {
                        return Ok(pk);
                    }
                }
            }
            Err(ServiceAuthError::KeyResolutionFailed {
                did: did.to_owned(),
                key_id: "#atproto".to_owned(),
                reason: "DID document has no matching #atproto signing key".to_owned(),
            })
        })
    }
}

fn map_service_auth_error(err: ServiceAuthError) -> SpacesdError {
    match err {
        ServiceAuthError::Expired => SpacesdError::unauthorized("TokenExpired", err.to_string()),
        _ => SpacesdError::unauthorized("InvalidToken", err.to_string()),
    }
}

/// Verify an owner service-auth JWT or Space delegation JWT.
///
/// Standard AT Protocol service-auth JWTs (`ES256`/`ES256K` with standard `JWT` or omitted `typ`)
/// are verified directly by `petrel_crypto::ServiceAuthVerifier`. Spaces-specific owner proofs
/// (`EdDSA`, `at+jwt`, or `atproto-space-delegation+jwt`) share the same `HttpDidResolver` key
/// resolution and claim policy.
async fn verify_owner_jwt(
    state: &SpacesdState,
    jwt: &str,
    expected_owner_header: Option<&str>,
    expected_lxm: &str,
    allow_delegation_aud: bool,
    expected_delegation_sub: Option<&str>,
    now_secs: i64,
) -> Result<VerifiedOwnerProof, SpacesdError> {
    if jwt.is_empty() || jwt.len() > MAX_COMPACT_JWT_BYTES {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "empty or oversized owner JWT",
        ));
    }
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "owner JWT must have 3 parts",
        ));
    }
    let hdr_bytes = BASE64URL
        .decode(parts[0])
        .map_err(|e| SpacesdError::unauthorized("InvalidToken", format!("header base64: {e}")))?;
    let header: OwnerJwtHeader = serde_json::from_slice(&hdr_bytes).map_err(|e| {
        SpacesdError::unauthorized("InvalidToken", format!("malformed JWT header: {e}"))
    })?;
    if header.jwk.is_some() || header.crit.is_some() || header.b64.is_some() {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "embedded jwk, crit, and b64 headers are forbidden",
        ));
    }
    if matches!(
        header.typ.as_deref(),
        Some(CREDENTIAL_JWT_TYP | SPACE_READ_CAP_TYP | CLIENT_ATTESTATION_JWT_TYP)
    ) {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "credential/capability JWT cannot be used as owner proof",
        ));
    }

    // Standard AT Protocol service-auth JWTs delegate directly to `petrel_crypto::ServiceAuthVerifier`.
    let is_delegation = header.typ.as_deref() == Some(DELEGATION_JWT_TYP);
    if !is_delegation
        && matches!(header.alg.as_str(), "ES256" | "ES256K")
        && is_petrel_service_auth_typ(header.typ.as_deref())
    {
        return verify_via_petrel_service_auth(
            state,
            jwt,
            &header.alg,
            expected_owner_header,
            expected_lxm,
            now_secs,
        )
        .await;
    }

    // Spaces-specific owner proof path (`EdDSA`, `at+jwt`, or `atproto-space-delegation+jwt`),
    // backed by `atproto_spaces::did_resolver::HttpDidResolver`.
    let payload_bytes = BASE64URL
        .decode(parts[1])
        .map_err(|e| SpacesdError::unauthorized("InvalidToken", format!("payload base64: {e}")))?;
    let sig_bytes = BASE64URL
        .decode(parts[2])
        .map_err(|e| SpacesdError::unauthorized("InvalidToken", format!("sig base64: {e}")))?;
    if sig_bytes.len() != 64 {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "owner JWT signature must be 64 bytes",
        ));
    }
    if !matches!(header.alg.as_str(), "ES256" | "ES256K" | "EdDSA") {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            format!("unsupported owner JWT alg {}", header.alg),
        ));
    }
    if header.kid.as_deref().is_some_and(str::is_empty) {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "owner JWT kid must not be empty",
        ));
    }

    let claims: OwnerJwtClaims = serde_json::from_slice(&payload_bytes).map_err(|e| {
        SpacesdError::unauthorized("InvalidToken", format!("malformed JWT claims: {e}"))
    })?;
    if !is_valid_did(&claims.iss) {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "owner JWT iss must be a valid DID",
        ));
    }
    if let Some(expected_owner) = expected_owner_header {
        if claims.iss != expected_owner {
            return Err(SpacesdError::unauthorized(
                "InvalidToken",
                "owner JWT iss does not match X-Space-Owner-Did",
            ));
        }
    }

    if is_delegation && !allow_delegation_aud {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "delegation JWT is not valid for this endpoint",
        ));
    }
    let Some(aud) = claims.aud.as_deref() else {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "owner JWT requires aud",
        ));
    };
    let aud_did = aud.split('#').next().unwrap_or(aud);
    let delegation_self_aud = allow_delegation_aud
        && is_delegation
        && expected_delegation_sub.is_some()
        && aud == format!("{}#atproto_pds", claims.iss);
    if aud_did != state.service_did && !delegation_self_aud {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            format!("owner JWT aud {aud:?} != service DID {}", state.service_did),
        ));
    }

    if is_delegation {
        if let Some(lxm) = claims.lxm.as_deref() {
            if lxm != expected_lxm {
                return Err(SpacesdError::unauthorized(
                    "InvalidToken",
                    format!("owner JWT lxm {lxm:?} != {expected_lxm:?}"),
                ));
            }
        }
        if let Some(expected_sub) = expected_delegation_sub {
            if claims.sub.as_deref() != Some(expected_sub) {
                return Err(SpacesdError::unauthorized(
                    "InvalidDelegationToken",
                    "delegation sub does not match space",
                ));
            }
        }
    } else {
        let Some(lxm) = claims.lxm.as_deref() else {
            return Err(SpacesdError::unauthorized(
                "InvalidToken",
                "owner JWT missing required lxm",
            ));
        };
        if lxm != expected_lxm {
            return Err(SpacesdError::unauthorized(
                "InvalidToken",
                format!("owner JWT lxm {lxm:?} != {expected_lxm:?}"),
            ));
        }
    }

    let err_code = if is_delegation {
        "InvalidDelegationToken"
    } else {
        "InvalidToken"
    };
    let Some(iat) = claims.iat else {
        return Err(SpacesdError::unauthorized(
            err_code,
            "owner JWT missing iat",
        ));
    };
    let lifetime = claims.exp.checked_sub(iat);
    if iat < 0
        || iat > now_secs.saturating_add(OWNER_JWT_MAX_CLOCK_SKEW_SECS)
        || lifetime.is_none_or(|d| d <= 0 || d > OWNER_JWT_MAX_LIFETIME_SECS)
    {
        return Err(SpacesdError::unauthorized(
            err_code,
            "owner JWT iat/exp lifetime invalid",
        ));
    }
    let Some(jti) = claims.jti.filter(|j| !j.trim().is_empty()) else {
        return Err(SpacesdError::unauthorized(
            err_code,
            "owner JWT missing jti",
        ));
    };
    if jti.len() > MAX_JTI_BYTES {
        return Err(SpacesdError::unauthorized(
            err_code,
            "owner JWT jti exceeds maximum length",
        ));
    }
    if claims.exp <= now_secs {
        return Err(SpacesdError::unauthorized(
            "TokenExpired",
            "owner JWT expired",
        ));
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let verified = verify_with_owner_keys(
        state,
        &claims.iss,
        header.kid.as_deref(),
        &header.alg,
        signing_input.as_bytes(),
        &sig_bytes,
    )
    .await?;
    if !verified {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "owner JWT signature verification failed",
        ));
    }

    Ok(VerifiedOwnerProof {
        owner_did: claims.iss,
        jti,
        exp: claims.exp,
    })
}

async fn verify_via_petrel_service_auth(
    state: &SpacesdState,
    jwt: &str,
    alg: &str,
    expected_owner_header: Option<&str>,
    expected_lxm: &str,
    now_secs: i64,
) -> Result<VerifiedOwnerProof, SpacesdError> {
    // SAFETY-by-construction: `SpacesdState` outlives the verifier created for this call.
    // We build a lightweight per-request resolver referencing `state` using a scoped Arc wrapper.
    let mut config = ServiceAuthVerifierConfig::new(ServiceAuthAudience::any_of([
        state.service_did.clone(),
        format!("{}#atproto_spaces", state.service_did),
        format!("{}#atproto_space_host", state.service_did),
        format!("{}#atproto_pds", state.service_did),
    ]));
    config.required_claims =
        ServiceAuthRequiredClaims::ISSUED_AT | ServiceAuthRequiredClaims::NONCE;
    config.maximum_lifetime = Duration::from_secs(OWNER_JWT_MAX_LIFETIME_SECS as u64);
    config.clock_skew = Duration::ZERO;
    config.allow_development_dids = state.allow_insecure_http_did_web;

    // Resolve the issuer key via `state.owner_keys` + `state.did_resolver` and pass it into
    // `petrel_crypto::ServiceAuthVerifier` so `ServiceAuthVerifier` performs full JWT parsing,
    // signature verification, claim/time/audience/method validation.
    let inspection = petrel_crypto::ServiceJWT::inspect(jwt)
        .map_err(|e| SpacesdError::unauthorized("InvalidToken", e.to_string()))?;
    let issuer_did = inspection.issuer_did().to_owned();
    if let Some(expected_owner) = expected_owner_header {
        if issuer_did != expected_owner {
            return Err(SpacesdError::unauthorized(
                "InvalidToken",
                "owner JWT iss does not match X-Space-Owner-Did",
            ));
        }
    }
    if inspection.claims.exp <= now_secs {
        return Err(SpacesdError::unauthorized(
            "TokenExpired",
            "owner JWT expired",
        ));
    }
    let jti = inspection
        .claims
        .jti
        .as_deref()
        .filter(|j| !j.trim().is_empty())
        .ok_or_else(|| SpacesdError::unauthorized("InvalidToken", "owner JWT missing jti"))?;
    if jti.len() > MAX_JTI_BYTES {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "owner JWT jti exceeds maximum length",
        ));
    }

    let resolver = SpacesdServiceAuthKeyResolver {
        state,
        expected_alg: alg.to_owned(),
    };
    let mut candidate_keys = Vec::new();
    if let Ok(pk) = resolver.signing_key(&issuer_did, false).await {
        candidate_keys.push(pk);
    }
    let mut last_err = None;
    let now = UNIX_EPOCH + Duration::from_secs(u64::try_from(now_secs).unwrap_or(0));
    let method = ServiceAuthMethodPolicy::Exactly(expected_lxm.to_owned());

    for force_refresh in [false, true] {
        let key = if !force_refresh {
            match candidate_keys.pop() {
                Some(pk) => pk,
                None => continue,
            }
        } else {
            match resolver.signing_key(&issuer_did, true).await {
                Ok(pk) => pk,
                Err(err) => {
                    last_err = Some(err);
                    continue;
                }
            }
        };
        let static_resolver = Arc::new(petrel_crypto::StaticServiceAuthKeyResolver::new(
            std::iter::once((issuer_did.clone(), key)).collect(),
        ));
        let verifier = ServiceAuthVerifier::from_config(config.clone(), static_resolver, None);
        match verifier.verify_token_at(jwt, &method, now).await {
            Ok(verified) => {
                let verified_jti = verified.nonce.ok_or_else(|| {
                    SpacesdError::unauthorized("InvalidToken", "owner JWT missing jti")
                })?;
                let exp = verified
                    .expires_at
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(inspection.claims.exp);
                return Ok(VerifiedOwnerProof {
                    owner_did: verified.issuer,
                    jti: verified_jti,
                    exp,
                });
            }
            Err(ServiceAuthError::InvalidSignature) if !force_refresh => {
                last_err = Some(ServiceAuthError::InvalidSignature);
                continue;
            }
            Err(err) => return Err(map_service_auth_error(err)),
        }
    }

    Err(match last_err {
        Some(err) => map_service_auth_error(err),
        None => {
            SpacesdError::unauthorized("InvalidToken", "owner JWT signature verification failed")
        }
    })
}

fn kid_matches(did: &str, jwt_kid: &str, key_kid: Option<&str>) -> bool {
    let Some(key_kid) = key_kid else {
        return false;
    };
    if jwt_kid == key_kid {
        return true;
    }
    if jwt_kid.strip_prefix(did) == Some(key_kid) {
        return true;
    }
    if key_kid.strip_prefix(did) == Some(jwt_kid) {
        return true;
    }
    false
}

fn verify_against_resolved_keys(
    did: &str,
    kid: Option<&str>,
    keys: &[ResolvedOwnerKey],
    alg: &str,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> bool {
    keys.iter()
        .filter(|entry| match kid {
            Some(jwt_kid) => kid_matches(did, jwt_kid, entry.kid.as_deref()),
            None => true,
        })
        .any(|entry| entry.key.verify_raw(alg, signing_input, sig_bytes))
}

async fn verify_with_owner_keys(
    state: &SpacesdState,
    did: &str,
    kid: Option<&str>,
    alg: &str,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<bool, SpacesdError> {
    if let Some(keys) = state.owner_keys_for(did) {
        if verify_against_resolved_keys(did, kid, &keys, alg, signing_input, sig_bytes) {
            return Ok(true);
        }
    }

    let Ok((keys, from_cache)) = resolve_remote_owner_keys(state, did, false).await else {
        return Ok(false);
    };
    if verify_against_resolved_keys(did, kid, &keys, alg, signing_input, sig_bytes) {
        return Ok(true);
    }
    if !from_cache {
        return Ok(false);
    }

    let Ok((fresh_keys, _)) = resolve_remote_owner_keys(state, did, true).await else {
        return Ok(false);
    };
    Ok(verify_against_resolved_keys(
        did,
        kid,
        &fresh_keys,
        alg,
        signing_input,
        sig_bytes,
    ))
}

async fn fetch_did_document_bytes(
    http_client: &reqwest::Client,
    url: String,
) -> atproto_spaces::Result<Vec<u8>> {
    let mut resp = http_client
        .get(&url)
        .header(
            http::header::ACCEPT,
            "application/did+ld+json, application/json",
        )
        .send()
        .await
        .map_err(|e| SpacesError::DidResolution(format!("DID fetch: {e}")))?;
    if !resp.status().is_success() {
        return Err(SpacesError::DidResolution(format!(
            "DID resolution HTTP {}",
            resp.status().as_u16()
        )));
    }
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_DID_DOCUMENT_BYTES as u64)
    {
        return Err(SpacesError::DidResolution(
            "DID document exceeds 256 KiB".into(),
        ));
    }
    let initial_cap = resp
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map(|len| len.min(MAX_DID_DOCUMENT_BYTES))
        .unwrap_or(4096);
    let mut bytes = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SpacesError::DidResolution(format!("DID body: {e}")))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_DID_DOCUMENT_BYTES {
            return Err(SpacesError::DidResolution(
                "DID document exceeds 256 KiB".into(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn resolved_owner_keys_from_doc(
    doc: &atproto_spaces::did_resolver::DidDocument,
    ed25519_keys: &[(String, EdVerifyingKey)],
) -> Result<Arc<[ResolvedOwnerKey]>, String> {
    let mut keys = Vec::with_capacity(ed25519_keys.len() + usize::from(doc.atproto_key.is_some()));
    if let Some(k) = doc.atproto_key.clone() {
        keys.push(ResolvedOwnerKey {
            kid: Some("#atproto".to_string()),
            key: OwnerVerifyingKey::Space(k),
        });
    }
    for (frag, vk) in ed25519_keys {
        keys.push(ResolvedOwnerKey {
            kid: Some(frag.clone()),
            key: OwnerVerifyingKey::Ed25519(*vk),
        });
    }
    if keys.is_empty() {
        return Err("DID document contains no supported verification key".to_string());
    }
    Ok(Arc::from(keys))
}

struct DidSingleflightGuard<'a> {
    map: &'a crate::DidSingleflightMap,
    did: String,
    tx: Option<watch::Sender<Option<crate::DidSingleflightResult>>>,
}

impl<'a> DidSingleflightGuard<'a> {
    fn complete(mut self, result: crate::DidSingleflightResult) {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.did);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send_replace(Some(result));
        }
    }
}

impl Drop for DidSingleflightGuard<'_> {
    fn drop(&mut self) {
        if self.tx.take().is_some() {
            // Leader was cancelled or panicked before completing; remove entry so followers retry.
            self.map
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.did);
        }
    }
}

async fn resolve_remote_owner_keys(
    state: &SpacesdState,
    did: &str,
    force_refresh: bool,
) -> Result<(Arc<[ResolvedOwnerKey]>, bool), SpacesdError> {
    loop {
        if let Some((doc, ed25519_keys)) = state
            .did_resolver
            .get_cached_did_with_ed25519(did, force_refresh)
        {
            let keys = resolved_owner_keys_from_doc(&doc, &ed25519_keys)
                .map_err(|msg| SpacesdError::unauthorized("InvalidToken", msg))?;
            return Ok((keys, true));
        }

        enum FlightRole<'a> {
            Leader(DidSingleflightGuard<'a>),
            Follower(watch::Receiver<Option<crate::DidSingleflightResult>>),
            CacheHit(Arc<[ResolvedOwnerKey]>),
        }

        let role = {
            let mut in_flight = state
                .in_flight_did_fetches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(rx) = in_flight.get(did) {
                FlightRole::Follower(rx.clone())
            } else if let Some((doc, ed25519_keys)) = state
                .did_resolver
                .get_cached_did_with_ed25519(did, force_refresh)
            {
                let keys = resolved_owner_keys_from_doc(&doc, &ed25519_keys)
                    .map_err(|msg| SpacesdError::unauthorized("InvalidToken", msg))?;
                FlightRole::CacheHit(keys)
            } else {
                let (tx, rx) = watch::channel(None);
                in_flight.insert(did.to_string(), rx);
                FlightRole::Leader(DidSingleflightGuard {
                    map: &state.in_flight_did_fetches,
                    did: did.to_string(),
                    tx: Some(tx),
                })
            }
        };

        match role {
            FlightRole::CacheHit(keys) => return Ok((keys, true)),
            FlightRole::Follower(mut rx) => {
                match rx.wait_for(|v| v.is_some()).await {
                    Ok(guard) => {
                        let result = guard.as_ref().expect("wait_for ensured Some").clone();
                        return result
                            .map(|keys| (keys, false))
                            .map_err(|msg| SpacesdError::unauthorized("InvalidToken", msg));
                    }
                    Err(_) => {
                        // Leader was dropped before completing; retry loop.
                        continue;
                    }
                }
            }
            FlightRole::Leader(guard) => {
                let result: crate::DidSingleflightResult = async {
                    let url = state
                        .did_resolver
                        .resolution_url(did)
                        .map_err(|e| e.to_string())?;
                    let bytes = fetch_did_document_bytes(&state.http_client, url)
                        .await
                        .map_err(|e| e.to_string())?;
                    let (doc, ed25519_keys) = state
                        .did_resolver
                        .cache_did_bytes_with_ed25519(did, &bytes)
                        .map_err(|e| e.to_string())?;
                    resolved_owner_keys_from_doc(&doc, &ed25519_keys)
                }
                .await;
                guard.complete(result.clone());
                return result
                    .map(|keys| (keys, false))
                    .map_err(|msg| SpacesdError::unauthorized("InvalidToken", msg));
            }
        }
    }
}

/// Authenticate a read request (`getRecord`, `listRecords`, `listWriters`, `getSpace`) using
/// RFC 9421 PoP + `atproto-space-credential+jwt` verified against `state.service_did` via
/// `atproto_spaces::tokens::verify_delegated_space_credential`.
pub(crate) async fn authenticate_read_credential(
    state: &SpacesdState,
    headers: &HeaderMap,
    expected_space_uri: &str,
    now_secs: u64,
) -> Result<SpaceTokenClaims, SpacesdError> {
    let auth_hdr = headers
        .get(AUTHORIZATION)
        .ok_or_else(|| {
            SpacesdError::unauthorized("InvalidSpaceSignature", "missing Authorization header")
        })?
        .to_str()
        .map_err(|_| {
            SpacesdError::unauthorized("InvalidSpaceSignature", "non-ASCII Authorization header")
        })?
        .trim_matches([' ', '\t']);

    let prefix = "atproto-space-credential ";
    if auth_hdr.len() <= prefix.len() || !auth_hdr[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            "Authorization must use Atproto-Space-Credential scheme",
        ));
    }
    let raw_jwt = auth_hdr[prefix.len()..].trim_matches([' ', '\t']);

    let (_, untrusted_claims) =
        inspect_untrusted_delegated_space_credential(raw_jwt, &state.service_did, now_secs)
            .map_err(|e| SpacesdError::from_spaces_error(StatusCode::UNAUTHORIZED, e))?;
    let cnf_kid = untrusted_claims.cnf_kid.as_deref().ok_or_else(|| {
        SpacesdError::unauthorized("InvalidSpaceSignature", "credential missing cnf.kid")
    })?;

    let verified_sig = verify_credential_request(headers, cnf_kid, now_secs)
        .map_err(|e| SpacesdError::from_spaces_error(StatusCode::UNAUTHORIZED, e))?;
    if verified_sig.audience_did != state.service_did {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            format!(
                "Atproto-Space-Audience {:?} != {:?}",
                verified_sig.audience_did, state.service_did
            ),
        ));
    }

    let claims = poll_ready_sync(verify_delegated_space_credential(
        &verified_sig.credential_jwt,
        &state.service_did,
        &state.self_key_resolver,
        now_secs,
    ))
    .map_err(|e| SpacesdError::from_spaces_error(StatusCode::UNAUTHORIZED, e))?;

    if claims.sub != expected_space_uri {
        return Err(SpacesdError::forbidden(
            "AccountNotAuthorized",
            "credential sub does not match requested space",
        ));
    }

    check_presentation_replay(
        &state.signature_replay_cache,
        &claims,
        &verified_sig,
        now_secs,
    )
    .map_err(|e| SpacesdError::from_spaces_error(StatusCode::UNAUTHORIZED, e))?;

    state
        .ensure_credential_not_revoked(&claims.jti, expected_space_uri, now_secs)
        .await?;

    Ok(claims)
}

fn poll_ready_sync<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("self_key_resolver unexpectedly yielded Poll::Pending"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atproto_spaces::did_resolver::parse_ed25519_auth_keys;
    use ed25519_dalek::SigningKey;
    use petrel_crypto::{P256Keypair, ServiceJWT, ServiceJWTMintOptions, ServiceJWTSigningKey};
    use serde_json::json;

    fn ed25519_multibase(sk: &SigningKey) -> String {
        let mut raw = Vec::with_capacity(34);
        raw.extend_from_slice(&[0xed, 0x01]);
        raw.extend_from_slice(sk.verifying_key().as_bytes());
        multibase::encode(multibase::Base::Base58Btc, raw)
    }

    #[test]
    fn parse_ed25519_auth_keys_restricts_to_atproto_and_authentication() {
        let did = "did:web:alice.example";
        let atproto_sk = SigningKey::from_bytes(&[0x01; 32]);
        let auth_ref_sk = SigningKey::from_bytes(&[0x02; 32]);
        let auth_embed_sk = SigningKey::from_bytes(&[0x03; 32]);
        let unauth_sk = SigningKey::from_bytes(&[0x04; 32]);

        let doc = json!({
            "id": did,
            "verificationMethod": [
                {
                    "id": format!("{did}#atproto"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": ed25519_multibase(&atproto_sk),
                },
                {
                    "id": format!("{did}#auth-ref"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": ed25519_multibase(&auth_ref_sk),
                },
                {
                    "id": format!("{did}#assertion-only"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": ed25519_multibase(&unauth_sk),
                }
            ],
            "authentication": [
                format!("{did}#auth-ref"),
                {
                    "id": "#auth-embed",
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": ed25519_multibase(&auth_embed_sk),
                }
            ]
        });

        let keys = parse_ed25519_auth_keys(did, &serde_json::to_vec(&doc).unwrap());

        let kids: Vec<&str> = keys.iter().map(|(kid, _)| kid.as_str()).collect();
        assert_eq!(kids.len(), 3);
        assert!(kids.contains(&"#atproto"));
        assert!(kids.contains(&"#auth-ref"));
        assert!(kids.contains(&"#auth-embed"));
        assert!(!kids.contains(&"#assertion-only"));
    }

    #[test]
    fn kid_matches_fragment_and_full_did_url_and_rejects_mismatch() {
        let did = "did:web:alice.example";
        assert!(kid_matches(did, "#atproto", Some("#atproto")));
        assert!(kid_matches(
            did,
            "did:web:alice.example#atproto",
            Some("#atproto")
        ));
        assert!(kid_matches(
            did,
            "#auth-1",
            Some("did:web:alice.example#auth-1")
        ));
        assert!(!kid_matches(did, "#other", Some("#atproto")));
        assert!(!kid_matches(
            did,
            "did:web:bob.example#atproto",
            Some("#atproto")
        ));
        assert!(!kid_matches(did, "#atproto", None));
    }

    #[tokio::test]
    async fn standard_service_auth_jwt_verifies_through_petrel_verifier() {
        let state = SpacesdState::new("did:web:spaces.catbird.blue", ":memory:").unwrap();
        let owner_did = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
        let keypair = P256Keypair::generate().unwrap();
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(
            &keypair.public_key().uncompressed_representation(),
        )
        .unwrap();
        state.register_owner_space_key(owner_did, SpaceVerifyingKey::P256(vk));

        let now = std::time::SystemTime::now();
        let now_secs = now.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let mut opts = ServiceJWTMintOptions::new(
            owner_did,
            "did:web:spaces.catbird.blue#atproto_spaces",
            Some("com.atproto.space.putRecord"),
        );
        opts.now = now;
        opts.lifetime = Duration::from_secs(60);
        let jwt = ServiceJWT::mint_sync(&opts, ServiceJWTSigningKey::P256(&keypair)).unwrap();

        let proof = verify_owner_jwt(
            &state,
            &jwt,
            Some(owner_did),
            "com.atproto.space.putRecord",
            false,
            None,
            now_secs,
        )
        .await
        .unwrap();
        assert_eq!(proof.owner_did, owner_did);
    }
}
