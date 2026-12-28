use crate::capability::{MAX_COMPACT_JWT_BYTES, MAX_JTI_BYTES, SPACE_READ_CAP_TYP};
use crate::did_url::did_resolution_url;
use crate::{SpacesdError, SpacesdState};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL, Engine as _};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use http::{header::AUTHORIZATION, HeaderMap, StatusCode};
use petrel_core::Did;
use petrel_crypto::{
    ATProtoJWTVerificationKey, PublicKey as PetrelPublicKey, ServiceAuthAudience, ServiceAuthError,
    ServiceAuthKeyResolver, ServiceAuthMethodPolicy, ServiceAuthRequiredClaims,
    ServiceAuthVerifier, ServiceAuthVerifierConfig,
};
use petrel_spaces::{
    check_presentation_replay, extract_signing_key, verify_http_signature_against_key,
    CredentialClaims, SpaceDidDocument, SpaceError, CLIENT_ATTESTATION_JWT_TYP, CLOCK_SKEW_SECS,
    CREDENTIAL_JWT_TYP, DELEGATION_JWT_TYP, MAX_CREDENTIAL_LIFETIME_SECS,
    MAX_HTTP_SIGNATURE_AGE_SECS, MAX_HTTP_SIGNATURE_SKEW_SECS, MAX_NONCE_BYTES,
    SPACE_AUDIENCE_HEADER,
};
use rusqlite::{params, ErrorCode, TransactionBehavior};
use serde::Deserialize;
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

const OWNER_JWT_MAX_LIFETIME_SECS: i64 = 60;
const OWNER_JWT_MAX_CLOCK_SKEW_SECS: i64 = 30;
const MAX_DID_DOCUMENT_BYTES: usize = 256 * 1024;

fn is_valid_did(did: &str) -> bool {
    Did::parse(did).is_ok()
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedOwnerKey {
    pub(crate) kid: Option<String>,
    pub(crate) key: OwnerVerifyingKey,
}

#[derive(Debug, Clone)]
pub enum OwnerVerifyingKey {
    Space(ATProtoJWTVerificationKey),
    Ed25519(EdVerifyingKey),
}

impl OwnerVerifyingKey {
    fn verify_raw(&self, alg: &str, signing_input: &[u8], sig_bytes: &[u8]) -> bool {
        match self {
            Self::Space(vk) => vk.verify(sig_bytes, signing_input, alg).unwrap_or(false),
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
            Self::Space(vk) => vk.public_key().ok(),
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

/// Record a single-use JWT `jti` in `space_used_jtis`, pruning expired rows and rejecting replays.
pub(crate) async fn consume_used_jti(
    state: &SpacesdState,
    jti: &str,
    exp: i64,
    now_secs: i64,
    replay_code: &'static str,
    replay_message: &'static str,
) -> Result<(), SpacesdError> {
    let jti = jti.to_string();
    state
        .db
        .write(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM space_used_jtis WHERE expires_at <= ?1",
                params![now_secs],
            )?;
            match tx.execute(
                "INSERT INTO space_used_jtis (jti, expires_at) VALUES (?1, ?2)",
                params![jti, exp],
            ) {
                Ok(_) => {}
                Err(rusqlite::Error::SqliteFailure(err, _))
                    if err.code == ErrorCode::ConstraintViolation =>
                {
                    return Err(SpacesdError::unauthorized(replay_code, replay_message));
                }
                Err(e) => return Err(e.into()),
            }
            tx.commit()?;
            Ok(())
        })
        .await
}

/// Authenticate an owner request via `Authorization: Bearer <jwt>` (and optional matching
/// `X-Space-Owner-Did` header). Never trusts `X-Space-Owner-Did` without a valid cryptographic signature.
pub(crate) async fn authenticate_owner(
    state: &SpacesdState,
    headers: &HeaderMap,
    expected_lxm: &str,
    now_secs: i64,
) -> Result<String, SpacesdError> {
    let header_owner_did = extract_optional_owner_header(headers)?;
    let jwt = extract_bearer_jwt(headers)?;
    let proof = verify_owner_jwt(
        state,
        jwt,
        header_owner_did.as_deref(),
        expected_lxm,
        false,
        None,
        now_secs,
    )
    .await?;
    consume_used_jti(
        state,
        &proof.jti,
        proof.exp,
        now_secs,
        "InvalidToken",
        "replayed owner JWT jti",
    )
    .await?;
    Ok(proof.owner_did)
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
            for entry in &keys {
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
    // backed by `SpacesdState`'s bounded `RemoteOwnerKeyCache` and SSRF-hardened DID resolver.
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

async fn resolve_remote_owner_keys(
    state: &SpacesdState,
    did: &str,
    force_refresh: bool,
) -> Result<(Vec<ResolvedOwnerKey>, bool), SpacesdError> {
    if let Some((cached_keys, refresh_eligible)) = state.cached_remote_owner_keys(did) {
        if !force_refresh || !refresh_eligible {
            return Ok((cached_keys, true));
        }
    }
    let fresh_keys = fetch_remote_owner_keys(state, did).await?;
    Ok((fresh_keys, false))
}

async fn fetch_remote_owner_keys(
    state: &SpacesdState,
    did: &str,
) -> Result<Vec<ResolvedOwnerKey>, SpacesdError> {
    let url = did_resolution_url(
        did,
        &state.plc_directory_url,
        state.allow_insecure_http_did_web,
    )
    .map_err(|e| SpacesdError::unauthorized("InvalidToken", e.to_string()))?;
    let mut resp = state
        .http_client
        .get(&url)
        .header(
            http::header::ACCEPT,
            "application/did+ld+json, application/json",
        )
        .send()
        .await
        .map_err(|e| SpacesdError::unauthorized("InvalidToken", format!("DID fetch: {e}")))?;
    if !resp.status().is_success() {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            format!("DID resolution HTTP {}", resp.status().as_u16()),
        ));
    }
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_DID_DOCUMENT_BYTES as u64)
    {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "DID document exceeds 256 KiB",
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
        .map_err(|e| SpacesdError::unauthorized("InvalidToken", format!("DID body: {e}")))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_DID_DOCUMENT_BYTES {
            return Err(SpacesdError::unauthorized(
                "InvalidToken",
                "DID document exceeds 256 KiB",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }

    let mut keys = Vec::new();
    if let Ok(doc) = SpaceDidDocument::from_json_bytes(&bytes) {
        if doc.id.as_str() == did {
            if let Ok(k) = extract_signing_key(&doc, "#atproto") {
                keys.push(ResolvedOwnerKey {
                    kid: Some("#atproto".to_string()),
                    key: OwnerVerifyingKey::Space(k),
                });
            }
        }
    }
    extract_ed25519_keys_from_did_doc(did, &bytes, &mut keys);
    if keys.is_empty() {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "DID document contains no supported verification key",
        ));
    }
    state.cache_remote_owner_keys(did, keys.clone());
    Ok(keys)
}

fn normalize_did_fragment<'a>(expected_did: &str, id: &'a str) -> Option<&'a str> {
    if id.starts_with('#') && id.len() > 1 {
        return Some(id);
    }
    let rest = id.strip_prefix(expected_did)?;
    if rest.starts_with('#') && rest.len() > 1 {
        Some(rest)
    } else {
        None
    }
}

fn push_ed25519_vm_keys(
    frag: &str,
    public_key_multibase: Option<&str>,
    public_key_jwk: Option<&serde_json::Value>,
    out: &mut Vec<ResolvedOwnerKey>,
) {
    if let Some(mb) = public_key_multibase {
        if let Ok((_, raw)) = multibase::decode(mb) {
            if raw.len() == 34 && raw[..2] == [0xed, 0x01] {
                if let Ok(arr) = <[u8; 32]>::try_from(&raw[2..]) {
                    if let Ok(vk) = EdVerifyingKey::from_bytes(&arr) {
                        out.push(ResolvedOwnerKey {
                            kid: Some(frag.to_string()),
                            key: OwnerVerifyingKey::Ed25519(vk),
                        });
                    }
                }
            }
        }
    }
    if let Some(jwk) = public_key_jwk {
        if jwk.get("crv").and_then(|v| v.as_str()) == Some("Ed25519") {
            if let Some(x) = jwk.get("x").and_then(|v| v.as_str()) {
                if let Ok(raw) = BASE64URL.decode(x) {
                    if let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) {
                        if let Ok(vk) = EdVerifyingKey::from_bytes(&arr) {
                            out.push(ResolvedOwnerKey {
                                kid: Some(frag.to_string()),
                                key: OwnerVerifyingKey::Ed25519(vk),
                            });
                        }
                    }
                }
            }
        }
    }
}

fn extract_ed25519_keys_from_did_doc(
    expected_did: &str,
    bytes: &[u8],
    out: &mut Vec<ResolvedOwnerKey>,
) {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct WireDoc {
        id: String,
        #[serde(default)]
        verification_method: Vec<WireVm>,
        #[serde(default)]
        authentication: Vec<WireAuthEntry>,
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum WireAuthEntry {
        Ref(String),
        Embedded(WireVm),
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct WireVm {
        id: String,
        #[serde(default)]
        public_key_multibase: Option<String>,
        #[serde(default)]
        public_key_jwk: Option<serde_json::Value>,
    }

    let Ok(doc) = serde_json::from_slice::<WireDoc>(bytes) else {
        return;
    };
    if doc.id != expected_did {
        return;
    }

    let mut auth_fragments = HashSet::new();
    for entry in &doc.authentication {
        match entry {
            WireAuthEntry::Ref(reference) => {
                if let Some(frag) = normalize_did_fragment(expected_did, reference) {
                    auth_fragments.insert(frag.to_string());
                }
            }
            WireAuthEntry::Embedded(vm) => {
                if let Some(frag) = normalize_did_fragment(expected_did, &vm.id) {
                    push_ed25519_vm_keys(
                        frag,
                        vm.public_key_multibase.as_deref(),
                        vm.public_key_jwk.as_ref(),
                        out,
                    );
                }
            }
        }
    }

    for vm in &doc.verification_method {
        let Some(frag) = normalize_did_fragment(expected_did, &vm.id) else {
            continue;
        };
        if frag != "#atproto" && !auth_fragments.contains(frag) {
            continue;
        }
        push_ed25519_vm_keys(
            frag,
            vm.public_key_multibase.as_deref(),
            vm.public_key_jwk.as_ref(),
            out,
        );
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, SpacesdError> {
    let mut vals = headers.get_all(name).iter();
    let Some(first) = vals.next() else {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            format!("missing {name} header"),
        ));
    };
    if vals.next().is_some() {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            format!("duplicate {name} header"),
        ));
    }
    first.to_str().map_err(|_| {
        SpacesdError::unauthorized("InvalidSpaceSignature", format!("non-ASCII {name} header"))
    })
}

fn joined_header_str(headers: &HeaderMap, name: &str) -> Result<String, SpacesdError> {
    let mut parts = Vec::new();
    for val in headers.get_all(name) {
        let s = val.to_str().map_err(|_| {
            SpacesdError::unauthorized("InvalidSpaceSignature", format!("non-ASCII {name} header"))
        })?;
        parts.push(s);
    }
    if parts.is_empty() {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            format!("missing {name} header"),
        ));
    }
    Ok(parts.join(", "))
}

fn parse_delegated_credential_unverified(
    raw_jwt: &str,
) -> Result<(petrel_spaces::JwtHeader, CredentialClaims), SpacesdError> {
    if raw_jwt.is_empty() || raw_jwt.len() > MAX_COMPACT_JWT_BYTES {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            "empty or oversized credential JWT",
        ));
    }
    let parts: Vec<&str> = raw_jwt.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            "malformed credential JWT",
        ));
    }
    if parts[0].len() > 4096 || parts[1].len() > 4096 {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            "oversized credential JWT segment",
        ));
    }
    let hdr_bytes = BASE64URL.decode(parts[0]).map_err(|_| {
        SpacesdError::unauthorized("InvalidSpaceSignature", "invalid credential header base64")
    })?;
    let payload_bytes = BASE64URL.decode(parts[1]).map_err(|_| {
        SpacesdError::unauthorized("InvalidSpaceSignature", "invalid credential payload base64")
    })?;
    let hdr_obj: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&hdr_bytes)
        .map_err(|_| {
            SpacesdError::unauthorized("InvalidSpaceSignature", "malformed credential header JSON")
        })?;
    if ["jwk", "crit", "b64", "x5c", "jku"]
        .iter()
        .any(|k| hdr_obj.contains_key(*k))
    {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            "forbidden credential header parameter",
        ));
    }
    let header: petrel_spaces::JwtHeader =
        serde_json::from_value(hdr_obj.into()).map_err(|_| {
            SpacesdError::unauthorized("InvalidSpaceSignature", "malformed credential header")
        })?;
    let claims: CredentialClaims = serde_json::from_slice(&payload_bytes).map_err(|_| {
        SpacesdError::unauthorized("InvalidSpaceSignature", "malformed credential claims")
    })?;
    Ok((header, claims))
}

fn verify_self_issued_delegated_credential(
    state: &SpacesdState,
    raw_jwt: &str,
    now_secs: i64,
) -> Result<CredentialClaims, SpacesdError> {
    let (header, claims) = parse_delegated_credential_unverified(raw_jwt)?;
    if header.typ != CREDENTIAL_JWT_TYP {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            "unexpected credential JWT typ",
        ));
    }
    if claims.iss != state.service_did {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            format!(
                "credential issuer {:?} != service DID {:?}",
                claims.iss, state.service_did
            ),
        ));
    }
    if claims.jti.is_empty() || claims.jti.len() > MAX_JTI_BYTES {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            "invalid credential jti",
        ));
    }
    if claims.exp <= claims.iat
        || claims.exp - claims.iat > MAX_CREDENTIAL_LIFETIME_SECS
        || claims.iat > now_secs.saturating_add(CLOCK_SKEW_SECS)
        || now_secs > claims.exp.saturating_add(CLOCK_SKEW_SECS)
    {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            "credential JWT outside validity window",
        ));
    }
    if let Some(kid) = header.kid.as_deref() {
        if kid != "#atproto" && kid != format!("{}#atproto", state.service_did) {
            return Err(SpacesdError::unauthorized(
                "InvalidSpaceSignature",
                "unexpected credential JWT kid",
            ));
        }
    }
    let (signing_input, sig_b64) = raw_jwt.rsplit_once('.').ok_or_else(|| {
        SpacesdError::unauthorized("InvalidSpaceSignature", "malformed credential JWT")
    })?;
    let sig_bytes = BASE64URL.decode(sig_b64).map_err(|_| {
        SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            "invalid credential signature base64",
        )
    })?;
    let verify_key = ATProtoJWTVerificationKey::from_public_key(&state.signing_key.public_key());
    let ok = verify_key
        .verify(&sig_bytes, signing_input.as_bytes(), &header.alg)
        .unwrap_or(false);
    if !ok {
        return Err(SpacesdError::from_spaces_error(
            StatusCode::UNAUTHORIZED,
            SpaceError::InvalidSignature,
        ));
    }
    Ok(claims)
}

/// Authenticate a read request (`getRecord`, `listRecords`, `listWriters`, `getSpace`) using
/// RFC 9421 PoP + `atproto-space-credential+jwt` verified against `state.signing_key`.
pub(crate) async fn authenticate_read_credential(
    state: &SpacesdState,
    headers: &HeaderMap,
    expected_space_uri: &str,
    now_secs: u64,
) -> Result<CredentialClaims, SpacesdError> {
    let now_i64 = i64::try_from(now_secs).unwrap_or(i64::MAX);
    let auth_raw = header_str(headers, AUTHORIZATION.as_str())?;
    let auth_trimmed = auth_raw.trim_matches([' ', '\t']);

    let prefix = "atproto-space-credential ";
    if auth_trimmed.len() <= prefix.len()
        || !auth_trimmed[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        return Err(SpacesdError::unauthorized(
            "InvalidSpaceSignature",
            "Authorization must use Atproto-Space-Credential scheme",
        ));
    }
    let raw_jwt = auth_trimmed[prefix.len()..].trim_matches([' ', '\t']);

    let (_, untrusted_claims) = parse_delegated_credential_unverified(raw_jwt)?;
    let cnf_kid = &untrusted_claims.cnf.kid;

    let audience_raw = header_str(headers, SPACE_AUDIENCE_HEADER)?;
    let sig_input_raw = joined_header_str(headers, "signature-input")?;
    let sig_raw = joined_header_str(headers, "signature")?;

    let verified_sig = verify_http_signature_against_key(
        auth_raw,
        audience_raw,
        &sig_input_raw,
        &sig_raw,
        &state.service_did,
        cnf_kid,
        now_i64,
        MAX_HTTP_SIGNATURE_AGE_SECS,
        MAX_HTTP_SIGNATURE_SKEW_SECS,
        MAX_NONCE_BYTES,
    )
    .map_err(|e| SpacesdError::from_spaces_error(StatusCode::UNAUTHORIZED, e))?;

    let claims =
        verify_self_issued_delegated_credential(state, &verified_sig.credential_jwt, now_i64)?;

    if claims.sub != expected_space_uri {
        return Err(SpacesdError::forbidden(
            "AccountNotAuthorized",
            "credential sub does not match requested space",
        ));
    }

    check_presentation_replay(
        &state.signature_replay_cache,
        &claims.iss,
        verified_sig.nonce.as_deref(),
        verified_sig.created,
        verified_sig.expires,
        claims.exp,
        MAX_HTTP_SIGNATURE_AGE_SECS,
        MAX_HTTP_SIGNATURE_SKEW_SECS,
        CLOCK_SKEW_SECS,
        now_i64,
    )
    .await
    .map_err(|e| SpacesdError::from_spaces_error(StatusCode::UNAUTHORIZED, e))?;

    state
        .ensure_credential_not_revoked(&claims.jti, expected_space_uri, now_secs)
        .await?;

    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn extract_ed25519_keys_restricts_to_atproto_and_authentication() {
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

        let mut keys = Vec::new();
        extract_ed25519_keys_from_did_doc(did, &serde_json::to_vec(&doc).unwrap(), &mut keys);

        let kids: Vec<&str> = keys.iter().filter_map(|k| k.kid.as_deref()).collect();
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
        state.register_owner_space_key(
            owner_did,
            ATProtoJWTVerificationKey::from_public_key(keypair.public_key()),
        );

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
