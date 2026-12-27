use crate::{SpacesdError, SpacesdState};
use atproto_spaces::did_resolver::DidDocument;
use atproto_spaces::http_signature::verify_credential_request;
use atproto_spaces::signature_replay::check_presentation_replay;
use atproto_spaces::tokens::{
    inspect_untrusted_delegated_space_credential, verify_delegated_space_credential,
    SpaceTokenClaims, SpaceVerifyingKey, CLIENT_ATTESTATION_JWT_TYP, CREDENTIAL_JWT_TYP,
    DELEGATION_JWT_TYP, MAX_COMPACT_JWT_BYTES, MAX_JTI_BYTES,
};
use atproto_spaces::{is_valid_did, SPACE_READ_CAP_TYP};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL, Engine as _};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use http::{header::AUTHORIZATION, HeaderMap, StatusCode};
use rusqlite::{params, ErrorCode, TransactionBehavior};
use serde::Deserialize;
use std::collections::HashSet;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

const OWNER_JWT_MAX_LIFETIME_SECS: i64 = 60;
const OWNER_JWT_MAX_CLOCK_SKEW_SECS: i64 = 30;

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

    let header: OwnerJwtHeader = serde_json::from_slice(&hdr_bytes).map_err(|e| {
        SpacesdError::unauthorized("InvalidToken", format!("malformed JWT header: {e}"))
    })?;
    if header.jwk.is_some() || header.crit.is_some() || header.b64.is_some() {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "embedded jwk, crit, and b64 headers are forbidden",
        ));
    }
    if !matches!(header.alg.as_str(), "ES256" | "ES256K" | "EdDSA") {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            format!("unsupported owner JWT alg {}", header.alg),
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

    let is_delegation = header.typ.as_deref() == Some(DELEGATION_JWT_TYP);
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

    // Fallback to HTTP DID resolution (`did:web:` / `did:plc:`) if enabled.
    for force_refresh in [false, true] {
        let Ok(keys) = resolve_remote_owner_keys(state, did, force_refresh).await else {
            return Ok(false);
        };
        if verify_against_resolved_keys(did, kid, &keys, alg, signing_input, sig_bytes) {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn resolve_remote_owner_keys(
    state: &SpacesdState,
    did: &str,
    force_refresh: bool,
) -> Result<Vec<ResolvedOwnerKey>, SpacesdError> {
    if !force_refresh {
        if let Some(cached) = state.cached_remote_owner_keys(did) {
            return Ok(cached);
        }
    }

    let url = resolution_url(
        did,
        &state.plc_directory_url,
        state.allow_insecure_http_did_web,
    )?;
    let resp = state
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
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| SpacesdError::unauthorized("InvalidToken", format!("DID body: {e}")))?;
    if bytes.len() > 256 * 1024 {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "DID document exceeds 256 KiB",
        ));
    }

    let mut keys = Vec::new();
    if let Ok(doc) = DidDocument::parse_json(did, &bytes) {
        if let Some(k) = doc.atproto_key {
            keys.push(ResolvedOwnerKey {
                kid: Some("#atproto".to_string()),
                key: OwnerVerifyingKey::Space(k),
            });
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

fn resolution_url(
    did: &str,
    plc_directory_url: &str,
    allow_insecure_http_did_web: bool,
) -> Result<String, SpacesdError> {
    if did.starts_with("did:plc:") {
        return Ok(format!("{}/{did}", plc_directory_url.trim_end_matches('/')));
    }
    if let Some(web_specific) = did.strip_prefix("did:web:") {
        if web_specific.contains(':')
            && !web_specific.contains("%3A")
            && !web_specific.contains("%3a")
        {
            return Err(SpacesdError::unauthorized(
                "InvalidToken",
                "subpath did:web identifiers are unsupported",
            ));
        }
        let host = web_specific.replace("%3A", ":").replace("%3a", ":");
        let is_loopback = host.starts_with("localhost")
            || host.starts_with("127.0.0.1")
            || host.starts_with("[::1]");
        if !allow_insecure_http_did_web && is_loopback {
            return Err(SpacesdError::unauthorized(
                "InvalidToken",
                "loopback did:web resolution disabled",
            ));
        }
        let scheme = if allow_insecure_http_did_web && is_loopback {
            "http"
        } else {
            "https"
        };
        return Ok(format!("{scheme}://{host}/.well-known/did.json"));
    }
    Err(SpacesdError::unauthorized(
        "InvalidToken",
        "unsupported DID method",
    ))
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
    use ed25519_dalek::SigningKey;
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
}
