use crate::auth::{
    authenticate_read_credential, consume_used_jti_in_tx, verify_owner_auth_or_delegation,
    verify_owner_request, VerifiedOwnerProof,
};
use crate::capability::{parse_space_read_cap_jwt, CapabilityError, SpaceReadCapClaims};
use crate::db::{decode_tid_raw, next_monotonic_tid};
use crate::lthash::{
    compute_dagcbor_cid, compute_inventory_element_hash, LtHash, LTHASH_COMMITMENT_BYTES,
};
use crate::storage::{
    self, ensure_signed_after_deletion, ensure_space_signed_after_deletion, within_storage_limits,
};
use crate::{
    is_atproto_did, now_unix_i64, now_unix_u64, record_credential_binding_in_tx, SpacesdError,
    SpacesdState,
};
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header::VARY, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::{
    engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD as BASE64URL},
    Engine as _,
};
use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use p256::elliptic_curve::sec1::ToSec1Point;
use petrel_core::{AtUri, Cid as PetrelCid, Did, Nsid, RecordKey, SpaceRef, Tid};
use petrel_spaces::{
    decapsulate_p256, decode_p256_did_key, encode_p256_did_key, mint_credential_token,
    parse_accept_signature_for_profile, MacProfile, NamedMacRequest, SigningKeyPair,
    SpaceMacHeaders,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

const CREDENTIAL_DEFAULT_LIFETIME_SECS: u64 = 300;
const ACCEPT_SIGNATURE_HEADER: &str = "accept-signature";

fn is_valid_nsid(nsid: &str) -> bool {
    Nsid::parse(nsid).is_ok()
}

fn is_valid_rkey(rkey: &str) -> bool {
    rkey.parse::<RecordKey>().is_ok()
}

fn space_record_uri(
    space: &SpaceRef,
    author_did: &str,
    collection: &str,
    rkey: &str,
) -> Result<String, SpacesdError> {
    if Did::parse(author_did).is_err() || !is_valid_nsid(collection) || !is_valid_rkey(rkey) {
        return Err(SpacesdError::bad_request(
            "InvalidRequest",
            format!("{}/{author_did}/{collection}/{rkey}", space.as_str()),
        ));
    }
    Ok(format!(
        "{}/{author_did}/{collection}/{rkey}",
        space.as_str()
    ))
}

fn apply_mac_headers(
    headers: &mut HeaderMap,
    profile: MacProfile,
    mac: &SpaceMacHeaders,
) -> Result<(), SpacesdError> {
    headers.insert(
        http::header::HeaderName::from_static(profile.response_header()),
        HeaderValue::from_str(&mac.covered_signature)
            .map_err(|e| SpacesdError::Internal(e.to_string()))?,
    );
    headers.insert(
        http::header::HeaderName::from_static("signature-input"),
        HeaderValue::from_str(&mac.signature_input)
            .map_err(|e| SpacesdError::Internal(e.to_string()))?,
    );
    headers.insert(
        http::header::HeaderName::from_static("signature"),
        HeaderValue::from_str(&mac.signature).map_err(|e| SpacesdError::Internal(e.to_string()))?,
    );
    Ok(())
}

const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_LIST_RECORDS_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const LIST_RECORD_ROW_JSON_OVERHEAD_BYTES: usize = 64;
const EMPTY_SPACE_SNAPSHOT_REV: &str = "2222222222222";

pub(crate) async fn did_document(State(state): State<Arc<SpacesdState>>) -> Response {
    let atproto_multibase = encode_signing_verifying_multibase(&state.signing_key);
    let kem_compressed = state.kem_key.public_key().to_sec1_point(true);
    let kem_did_key = encode_p256_did_key(kem_compressed.as_bytes())
        .expect("P-256 compressed point encodes as did:key");
    let kem_multibase = kem_did_key.strip_prefix("did:key:").unwrap_or(&kem_did_key);
    let endpoint = state.endpoint_url();

    Json(json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": state.service_did,
        "verificationMethod": [
            {
                "id": format!("{}#atproto", state.service_did),
                "type": "Multikey",
                "controller": state.service_did,
                "publicKeyMultibase": atproto_multibase,
            },
            {
                "id": format!("{}#atproto_kem", state.service_did),
                "type": "Multikey",
                "controller": state.service_did,
                "publicKeyMultibase": kem_multibase,
            },
        ],
        "service": [
            {
                "id": "#atproto_spaces",
                "type": "AtprotoSpaces",
                "serviceEndpoint": endpoint,
            },
            {
                "id": "#atproto_space_host",
                "type": "AtprotoSpaceHost",
                "serviceEndpoint": endpoint,
            },
        ],
    }))
    .into_response()
}

fn encode_signing_verifying_multibase(signing_key: &SigningKeyPair) -> String {
    let did_key = signing_key
        .did_key()
        .expect("signing key encodes as did:key");
    did_key
        .strip_prefix("did:key:")
        .unwrap_or(&did_key)
        .to_string()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CapabilityInput {
    #[serde(alias = "spaceUri", alias = "space_uri")]
    space: String,
    #[serde(alias = "cap_pubkey_hex", alias = "publicKeyHex")]
    cap_pubkey_hex: String,
}

fn parse_cap_pubkey_hex(raw: &str) -> Result<String, SpacesdError> {
    let bytes = hex::decode(raw.trim()).map_err(|e| {
        SpacesdError::bad_request("InvalidRequest", format!("invalid cap_pubkey_hex: {e}"))
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        SpacesdError::bad_request(
            "InvalidRequest",
            "cap_pubkey_hex must be 32 bytes (64 hex chars)",
        )
    })?;
    EdVerifyingKey::from_bytes(&arr).map_err(|e| {
        SpacesdError::bad_request("InvalidRequest", format!("invalid Ed25519 public key: {e}"))
    })?;
    Ok(hex::encode(arr))
}

pub(crate) async fn register_capability(
    State(state): State<Arc<SpacesdState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match register_capability_inner(&state, &headers, &body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

/// Consume a single-use `jti` inside an already-open `BEGIN IMMEDIATE` transaction and
/// run `mutation` inside a nested `SAVEPOINT`, preserving `main`'s JTI consumption
/// contract across validation errors and mutation rollbacks:
///
/// 1. If `jti` was already consumed, returns `401` (`replay_code`) before inspecting
///    `validated_input` or executing `mutation`.
/// 2. If `validated_input` is `Err(e)`, commits the consumed `jti` and returns `Err(e)`.
/// 3. If `mutation` returns `Err(e)`, rolls back only the nested `SAVEPOINT` (undoing
///    any partial mutation writes), commits the consumed `jti`, and returns `Err(e)`.
/// 4. If `mutation` returns `Ok(val)`, commits both the `SAVEPOINT` and the outer
///    transaction in a single SQLite `COMMIT`.
#[allow(clippy::too_many_arguments)]
fn commit_with_consumed_jti<I, T, F>(
    mut tx: Transaction<'_>,
    jti: &str,
    exp: i64,
    now_secs: i64,
    prune_expired: bool,
    replay_code: &'static str,
    replay_message: &'static str,
    validated_input: Result<I, SpacesdError>,
    mutation: F,
) -> Result<T, SpacesdError>
where
    F: FnOnce(&Connection, I) -> Result<T, SpacesdError>,
{
    consume_used_jti_in_tx(
        &tx,
        jti,
        exp,
        now_secs,
        prune_expired,
        replay_code,
        replay_message,
    )?;
    let input = match validated_input {
        Ok(input) => input,
        Err(err) => {
            tx.commit()?;
            return Err(err);
        }
    };
    let res = {
        let mut sp = tx.savepoint()?;
        match mutation(&sp, input) {
            Ok(val) => {
                sp.commit()?;
                Ok(val)
            }
            Err(err) => {
                sp.rollback()?;
                Err(err)
            }
        }
    };
    tx.commit()?;
    res
}

/// Run one signed owner request against the database: consume its `jti`, refuse it if the account
/// or target Space was deleted after it was signed, and hold `mutation` to the storage limits.
async fn owner_write<I, T, S, F>(
    state: &SpacesdState,
    proof: VerifiedOwnerProof,
    validated_input: Result<I, SpacesdError>,
    space_uri: S,
    now_secs: i64,
    mutation: F,
) -> Result<T, SpacesdError>
where
    I: Send + 'static,
    T: Send + 'static,
    S: FnOnce(&I) -> &str + Send + 'static,
    F: FnOnce(&Connection, I) -> Result<T, SpacesdError> + Send + 'static,
{
    state.deletion_drainer.trigger_if_needed();
    let limits = state.storage_limits;
    let prune_jtis = state.should_prune_used_jtis(now_secs);
    state
        .db
        .write(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            commit_with_consumed_jti(
                tx,
                &proof.jti,
                proof.exp,
                now_secs,
                prune_jtis,
                "InvalidToken",
                "replayed owner JWT jti",
                validated_input,
                |conn, input| {
                    ensure_signed_after_deletion(conn, &proof.owner_did, proof.iat)?;
                    ensure_space_signed_after_deletion(conn, space_uri(&input), proof.iat)?;
                    within_storage_limits(conn, &proof.owner_did, limits, || mutation(conn, input))
                },
            )
        })
        .await
}

pub(crate) async fn register_capability_inner(
    state: &SpacesdState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, SpacesdError> {
    let now_i64 = now_unix_i64();
    let proof = verify_owner_request(
        state,
        headers,
        "com.atproto.space.registerCapability",
        now_i64,
    )
    .await?;

    let validated: Result<(String, String), SpacesdError> = (|| {
        let input: CapabilityInput = serde_json::from_slice(body)
            .map_err(|e| SpacesdError::bad_request("InvalidRequest", e.to_string()))?;
        let space = SpaceRef::parse(&input.space)
            .map_err(|e| SpacesdError::bad_request("InvalidSpaceUri", e.to_string()))?;
        if space.space_did().as_str() != proof.owner_did {
            return Err(SpacesdError::forbidden(
                "AccountNotAuthorized",
                "only the Space authority owner may register capabilities",
            ));
        }
        let cap_pubkey_hex = parse_cap_pubkey_hex(&input.cap_pubkey_hex)?;
        Ok((space.as_str().to_string(), cap_pubkey_hex))
    })();

    let owner_did = proof.owner_did.clone();
    let owner_did_db = owner_did.clone();
    let (space_str, cap_pubkey_hex) = owner_write(
        state,
        proof,
        validated,
        |(space_str, _)| space_str.as_str(),
        now_i64,
        move |conn, (space_str, cap_pubkey_hex)| {
            conn.execute(
                "INSERT INTO space_capabilities (space_uri, owner_did, cap_pubkey_hex, revoked, created_at)
                 VALUES (?1, ?2, ?3, 0, ?4)
                 ON CONFLICT (space_uri, cap_pubkey_hex) DO UPDATE SET
                     owner_did = excluded.owner_did,
                     revoked = 0,
                     created_at = excluded.created_at",
                params![space_str, owner_did_db, cap_pubkey_hex, now_i64],
            )?;
            Ok((space_str, cap_pubkey_hex))
        },
    )
    .await?;

    Ok((
        StatusCode::OK,
        Json(json!({
            "space": space_str,
            "ownerDid": owner_did,
            "capPubkeyHex": cap_pubkey_hex,
            "revoked": false,
        })),
    )
        .into_response())
}

pub(crate) async fn revoke_capability(
    State(state): State<Arc<SpacesdState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match revoke_capability_inner(&state, &headers, &body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

pub(crate) async fn revoke_capability_inner(
    state: &SpacesdState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, SpacesdError> {
    let now_i64 = now_unix_i64();
    let proof = verify_owner_request(
        state,
        headers,
        "com.atproto.space.revokeCapability",
        now_i64,
    )
    .await?;

    let validated: Result<(String, String), SpacesdError> = (|| {
        let input: CapabilityInput = serde_json::from_slice(body)
            .map_err(|e| SpacesdError::bad_request("InvalidRequest", e.to_string()))?;
        let space = SpaceRef::parse(&input.space)
            .map_err(|e| SpacesdError::bad_request("InvalidSpaceUri", e.to_string()))?;
        if space.space_did().as_str() != proof.owner_did {
            return Err(SpacesdError::forbidden(
                "AccountNotAuthorized",
                "only the Space authority owner may revoke capabilities",
            ));
        }
        let cap_pubkey_hex = parse_cap_pubkey_hex(&input.cap_pubkey_hex)?;
        Ok((space.as_str().to_string(), cap_pubkey_hex))
    })();

    let owner_did = proof.owner_did.clone();
    let (space_str, cap_pubkey_hex, updated) = owner_write(
        state,
        proof,
        validated,
        |(space_str, _)| space_str.as_str(),
        now_i64,
        move |conn, (space_str, cap_pubkey_hex)| {
            let n = conn.execute(
                "UPDATE space_capabilities
                    SET revoked = 1
                  WHERE space_uri = ?1 AND owner_did = ?2 AND cap_pubkey_hex = ?3",
                params![space_str, owner_did, cap_pubkey_hex],
            )?;
            Ok((space_str, cap_pubkey_hex, n))
        },
    )
    .await?;
    if updated == 0 {
        return Err(SpacesdError::not_found(
            "CapabilityNotFound",
            "capability not registered for this Space",
        ));
    }

    Ok((
        StatusCode::OK,
        Json(json!({
            "space": space_str,
            "capPubkeyHex": cap_pubkey_hex,
            "revoked": true,
        })),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthorizeSpaceSyncInput {
    space: String,
    credential_key: String,
    #[serde(default)]
    capability_proof: Option<String>,
    #[serde(default)]
    delegation_token: Option<String>,
}

pub(crate) async fn authorize_space_sync(
    State(state): State<Arc<SpacesdState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match authorize_space_sync_inner(&state, &headers, &body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

pub(crate) async fn authorize_space_sync_inner(
    state: &SpacesdState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, SpacesdError> {
    state.deletion_drainer.trigger_if_needed();
    let input: AuthorizeSpaceSyncInput = serde_json::from_slice(body)
        .map_err(|e| SpacesdError::bad_request("InvalidRequest", e.to_string()))?;
    let space = SpaceRef::parse(&input.space)
        .map_err(|e| SpacesdError::bad_request("InvalidSpaceUri", e.to_string()))?;
    decode_p256_did_key(&input.credential_key)
        .map_err(|e| SpacesdError::bad_request("InvalidDidKey", e.to_string()))?;

    let now_i64 = now_unix_i64();
    let now_u64 = now_i64.max(0) as u64;
    let space_uri = space.as_str();

    let (cap_binding, auth_jti, auth_exp, replay_message): (
        Option<String>,
        String,
        i64,
        &'static str,
    ) = if let Some(cap_jwt) = input.capability_proof.as_deref() {
        let parsed = parse_space_read_cap_jwt(cap_jwt)
            .map_err(|e| SpacesdError::from_capability_error(StatusCode::UNAUTHORIZED, e))?;

        let (pk_hex, revoked, claims) = if let Some(raw_kid) = parsed.kid() {
            let normalized_kid = raw_kid
                .trim()
                .len()
                .eq(&64)
                .then(|| raw_kid.trim().to_ascii_lowercase());
            let space_uri_db = space_uri.to_string();
            enum KidLookup {
                Found(String, i64),
                Missing { total: i64, active: i64 },
            }
            let lookup = state
                .db
                .read(move |db| {
                    if let Some(kid_hex) = normalized_kid {
                        if let Some((pk_hex, revoked)) = db
                            .query_row(
                                "SELECT cap_pubkey_hex, revoked
                                   FROM space_capabilities
                                  WHERE space_uri = ?1 AND cap_pubkey_hex = ?2",
                                params![space_uri_db, kid_hex],
                                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
                            )
                            .optional()?
                        {
                            return Ok(KidLookup::Found(pk_hex, revoked));
                        }
                    }
                    let (total, active): (i64, i64) = db.query_row(
                        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN revoked = 0 THEN 1 ELSE 0 END), 0)
                           FROM space_capabilities
                          WHERE space_uri = ?1",
                        params![space_uri_db],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )?;
                    Ok(KidLookup::Missing { total, active })
                })
                .await?;

            match lookup {
                KidLookup::Found(pk_hex, revoked) => {
                    let raw = hex::decode(&pk_hex).map_err(|_| {
                        SpacesdError::Internal("stored capability key is not valid hex".into())
                    })?;
                    let pk_arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
                        SpacesdError::Internal("stored capability key is not 32 bytes".into())
                    })?;
                    let claims = parsed
                        .verify_with_key(&pk_arr, &state.service_did, space_uri, now_i64)
                        .map_err(|e| {
                            SpacesdError::from_capability_error(StatusCode::UNAUTHORIZED, e)
                        })?;
                    (pk_hex, revoked, claims)
                }
                KidLookup::Missing { total: 0, .. } => {
                    return Err(SpacesdError::forbidden(
                        "AccountNotAuthorized",
                        "no read capability registered for this Space",
                    ));
                }
                KidLookup::Missing { active: 0, .. } => {
                    return Err(SpacesdError::forbidden(
                        "AccountNotAuthorized",
                        "all registered read capabilities for this Space have been revoked",
                    ));
                }
                KidLookup::Missing { .. } => {
                    return Err(SpacesdError::from_capability_error(
                        StatusCode::UNAUTHORIZED,
                        CapabilityError::BadSignature(
                            "capability proof verification failed".into(),
                        ),
                    ));
                }
            }
        } else {
            let space_uri_db = space_uri.to_string();
            let caps: Vec<(String, i64)> = state
                .db
                .read(move |db| {
                    let mut stmt = db.prepare(
                        "SELECT cap_pubkey_hex, revoked
                           FROM space_capabilities
                          WHERE space_uri = ?1
                          ORDER BY revoked ASC",
                    )?;
                    let rows = stmt
                        .query_map(params![space_uri_db], |row| Ok((row.get(0)?, row.get(1)?)))?;
                    let mut out = Vec::new();
                    for row in rows {
                        out.push(row?);
                    }
                    Ok(out)
                })
                .await?;
            if caps.is_empty() {
                return Err(SpacesdError::forbidden(
                    "AccountNotAuthorized",
                    "no read capability registered for this Space",
                ));
            }

            let mut matched: Option<(String, i64, SpaceReadCapClaims)> = None;
            let mut last_err: Option<CapabilityError> = None;
            for (pk_hex, revoked) in &caps {
                let Ok(raw) = hex::decode(pk_hex) else {
                    continue;
                };
                let Ok(pk_arr) = <[u8; 32]>::try_from(raw.as_slice()) else {
                    continue;
                };
                match parsed.verify_with_key(&pk_arr, &state.service_did, space_uri, now_i64) {
                    Ok(claims) => {
                        matched = Some((pk_hex.clone(), *revoked, claims));
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                    }
                }
            }

            let Some(m) = matched else {
                if caps.iter().all(|(_, rev)| *rev != 0) {
                    return Err(SpacesdError::forbidden(
                        "AccountNotAuthorized",
                        "all registered read capabilities for this Space have been revoked",
                    ));
                }
                let err = last_err.unwrap_or_else(|| {
                    CapabilityError::BadSignature("capability proof verification failed".into())
                });
                return Err(SpacesdError::from_capability_error(
                    StatusCode::UNAUTHORIZED,
                    err,
                ));
            };
            m
        };

        if revoked != 0 {
            return Err(SpacesdError::forbidden(
                "AccountNotAuthorized",
                "capability key has been revoked",
            ));
        }

        (
            Some(pk_hex),
            claims.jti,
            claims.exp,
            "replayed capability jti",
        )
    } else {
        let proof = verify_owner_auth_or_delegation(
            state,
            headers,
            input.delegation_token.as_deref(),
            space.space_did().as_str(),
            space_uri,
            now_i64,
        )
        .await?;
        if proof.owner_did != space.space_did().as_str() {
            return Err(SpacesdError::forbidden(
                "AccountNotAuthorized",
                "owner proof does not match Space authority",
            ));
        }
        (None, proof.jti, proof.exp, "replayed delegation jti")
    };

    let exp_u64 = now_u64 + CREDENTIAL_DEFAULT_LIFETIME_SECS;
    let exp_i64 = i64::try_from(exp_u64).unwrap_or(i64::MAX);
    let cred_jti = Uuid::new_v4().to_string();
    let mint_result = Did::parse(&state.service_did)
        .map_err(|e| SpacesdError::Internal(format!("invalid service DID: {e}")))
        .and_then(|iss_did| {
            mint_credential_token(
                &state.signing_key,
                &iss_did,
                &space,
                &input.credential_key,
                now_i64,
                exp_i64,
                Some(&cred_jti),
                Some("#atproto"),
            )
            .map_err(|e| SpacesdError::Internal(e.to_string()))
        });

    let space_uri_db = space_uri.to_string();
    let space_authority = space.space_did().as_str().to_string();
    let prune_jtis = state.should_prune_used_jtis(now_i64);
    let prune_bindings = state.should_prune_credential_bindings(now_i64);
    let (cred_jwt, latest_rev): (String, Option<String>) = state
        .db
        .write(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if let Some(ref pk_hex) = cap_binding {
                let current_revoked: Option<i64> = tx
                    .query_row(
                        "SELECT revoked FROM space_capabilities WHERE space_uri = ?1 AND cap_pubkey_hex = ?2",
                        params![space_uri_db, pk_hex],
                        |row| row.get(0),
                    )
                    .optional()?;
                if current_revoked != Some(0) {
                    return Err(SpacesdError::forbidden(
                        "AccountNotAuthorized",
                        "capability key has been revoked",
                    ));
                }
            }
            commit_with_consumed_jti(
                tx,
                &auth_jti,
                auth_exp,
                now_i64,
                prune_jtis,
                "InvalidDelegationToken",
                replay_message,
                mint_result,
                |conn, cred_jwt| {
                    storage::ensure_no_account_deletion_in_progress(conn, &space_authority)?;
                    record_credential_binding_in_tx(
                        conn,
                        &cred_jti,
                        &space_uri_db,
                        cap_binding.as_deref(),
                        exp_i64,
                        now_i64,
                        prune_bindings,
                    )?;
                    let latest_rev: Option<String> = conn
                        .query_row(
                            "SELECT latest_rev FROM space_inventory_state WHERE space_uri = ?1",
                            params![space_uri_db],
                            |row| row.get(0),
                        )
                        .optional()?;
                    Ok((cred_jwt, latest_rev))
                },
            )
        })
        .await?;

    let mut out = json!({ "credential": cred_jwt });
    if let Some(space_rev) = latest_rev {
        out["spaceRev"] = json!(space_rev);
    }
    Ok((StatusCode::OK, Json(out)).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutRecordInput {
    space: String,
    repo: String,
    collection: String,
    rkey: String,
    record: Box<RawValue>,
    #[serde(default)]
    rev: Option<String>,
}

fn validate_and_cid_record(record: Box<RawValue>) -> Result<(String, cid::Cid), SpacesdError> {
    if !record.get().trim_start().starts_with('{') {
        return Err(SpacesdError::bad_request(
            "InvalidRequest",
            "record must be a JSON object",
        ));
    }
    let record_json = Box::<str>::from(record).into_string();
    if record_json.len() > MAX_RECORD_BYTES {
        return Err(SpacesdError::bad_request(
            "InvalidRequest",
            format!("record exceeds {MAX_RECORD_BYTES} bytes"),
        ));
    }
    let val: petrel_core::Value = petrel_core::from_json_strict(record_json.as_bytes())
        .map_err(|e| SpacesdError::bad_request("InvalidRequest", format!("invalid record: {e}")))?;
    let dagcbor = petrel_core::to_dag_cbor(&val).map_err(|e| {
        SpacesdError::bad_request("InvalidRequest", format!("DAG-CBOR encode: {e}"))
    })?;
    if dagcbor.is_empty() || dagcbor.len() > MAX_RECORD_BYTES {
        return Err(SpacesdError::bad_request(
            "InvalidRequest",
            format!("encoded record exceeds {MAX_RECORD_BYTES} bytes"),
        ));
    }
    let cid = compute_dagcbor_cid(&dagcbor);
    Ok((record_json, cid))
}

enum RecordMutation {
    Put { record_json: String, cid: cid::Cid },
    Delete,
}

fn parse_commitment_bytes(bytes: Vec<u8>) -> Result<[u8; LTHASH_COMMITMENT_BYTES], SpacesdError> {
    bytes
        .try_into()
        .map_err(|_| SpacesdError::Internal("invalid materialized LtHash commitment length".into()))
}

#[allow(clippy::too_many_arguments)]
fn apply_materialized_record_mutation(
    tx: &Connection,
    space_uri: &str,
    writer_did: &str,
    collection: &str,
    rkey: &str,
    now_i64: i64,
    now_u64: u64,
    explicit_rev: Option<&str>,
    mutation: RecordMutation,
) -> Result<String, SpacesdError> {
    let existing_writer: Option<(String, Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT latest_rev, lthash_state, commitment
               FROM space_writers
              WHERE space_uri = ?1 AND writer_did = ?2",
            params![space_uri, writer_did],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;

    let prev_rev = existing_writer.as_ref().map(|(rev, _, _)| rev.as_str());
    let rev = resolve_next_rev(now_u64, prev_rev, explicit_rev)?;

    let mut writer_lt = match &existing_writer {
        Some((_, state_bytes, _)) => LtHash::from_bytes(state_bytes)
            .map_err(|e| SpacesdError::Internal(format!("invalid writer LtHash state: {e}")))?,
        None => LtHash::empty(),
    };

    let existing_record: Option<(i64, Option<String>)> = tx
        .query_row(
            "SELECT deleted, cid
               FROM space_records
              WHERE space_uri = ?1 AND writer_did = ?2 AND collection = ?3 AND rkey = ?4",
            params![space_uri, writer_did, collection, rkey],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    if let Some((0, ref old_cid_opt)) = existing_record {
        let old_cid_str = old_cid_opt
            .as_deref()
            .ok_or_else(|| SpacesdError::Internal("live record missing persisted cid".into()))?;
        let old_cid: cid::Cid = old_cid_str.parse().map_err(|e| {
            SpacesdError::Internal(format!("invalid persisted cid {old_cid_str}: {e}"))
        })?;
        writer_lt.remove_record(collection, rkey, &old_cid);
    }

    match mutation {
        RecordMutation::Put { record_json, cid } => {
            writer_lt.add_record(collection, rkey, &cid);
            tx.execute(
                "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, cid, rev, deleted, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)
                 ON CONFLICT (space_uri, writer_did, collection, rkey) DO UPDATE SET
                     record_json = excluded.record_json,
                     cid = excluded.cid,
                     rev = excluded.rev,
                     deleted = 0,
                     updated_at = excluded.updated_at",
                params![
                    space_uri,
                    writer_did,
                    collection,
                    rkey,
                    record_json,
                    cid.to_string(),
                    rev,
                    now_i64
                ],
            )?;
        }
        RecordMutation::Delete => {
            if existing_record.is_none() {
                return Ok(rev);
            }
            tx.execute(
                "DELETE FROM space_records
                  WHERE space_uri = ?1 AND writer_did = ?2 AND collection = ?3 AND rkey = ?4",
                params![space_uri, writer_did, collection, rkey],
            )?;
        }
    }

    let new_writer_state = writer_lt.checksum();
    let new_writer_commitment = writer_lt.commitment();
    tx.execute(
        "INSERT INTO space_writers (space_uri, writer_did, latest_rev, lthash_state, commitment)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (space_uri, writer_did) DO UPDATE SET
             latest_rev = excluded.latest_rev,
             lthash_state = excluded.lthash_state,
             commitment = excluded.commitment",
        params![
            space_uri,
            writer_did,
            rev,
            new_writer_state.as_slice(),
            new_writer_commitment.as_slice(),
        ],
    )?;

    let existing_inv: Option<(String, i64, Vec<u8>)> = tx
        .query_row(
            "SELECT latest_rev, writer_count, lthash_state
               FROM space_inventory_state
              WHERE space_uri = ?1",
            params![space_uri],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;

    let (mut inv_latest_rev, mut writer_count, mut inv_lt) = match existing_inv {
        Some((old_rev, count, state_bytes)) => {
            let lt = LtHash::from_bytes(&state_bytes).map_err(|e| {
                SpacesdError::Internal(format!("invalid inventory LtHash state: {e}"))
            })?;
            (old_rev, count, lt)
        }
        None => (String::new(), 0i64, LtHash::empty()),
    };
    if rev > inv_latest_rev {
        inv_latest_rev = rev.clone();
    }

    if let Some((old_writer_rev, _, old_commitment_bytes)) = existing_writer {
        let old_commitment = parse_commitment_bytes(old_commitment_bytes)?;
        let old_elem = compute_inventory_element_hash(
            writer_did,
            &old_writer_rev,
            &old_writer_rev,
            &old_commitment,
        )
        .map_err(|e| SpacesdError::Internal(e.to_string()))?;
        inv_lt.remove(&old_elem);
    } else {
        writer_count += 1;
    }

    let new_elem = compute_inventory_element_hash(writer_did, &rev, &rev, &new_writer_commitment)
        .map_err(|e| SpacesdError::Internal(e.to_string()))?;
    inv_lt.add(&new_elem);

    let new_inv_state = inv_lt.checksum();
    let new_inv_commitment = inv_lt.commitment();
    tx.execute(
        "INSERT INTO space_inventory_state (space_uri, latest_rev, writer_count, lthash_state, commitment)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (space_uri) DO UPDATE SET
             latest_rev = excluded.latest_rev,
             writer_count = excluded.writer_count,
             lthash_state = excluded.lthash_state,
             commitment = excluded.commitment",
        params![
            space_uri,
            inv_latest_rev,
            writer_count,
            new_inv_state.as_slice(),
            new_inv_commitment.as_slice(),
        ],
    )?;

    Ok(rev)
}

pub(crate) async fn put_record(
    State(state): State<Arc<SpacesdState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match put_record_inner(&state, &headers, body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

struct ValidatedPutRecord {
    space_str: String,
    collection: String,
    rkey: String,
    explicit_rev: Option<String>,
    record_uri: String,
    record_json: String,
    cid: cid::Cid,
    cid_str: String,
}

pub(crate) async fn put_record_inner(
    state: &SpacesdState,
    headers: &HeaderMap,
    body: Bytes,
) -> Result<Response, SpacesdError> {
    let now_i64 = now_unix_i64();
    let now_u64 = now_i64.max(0) as u64;
    let proof =
        verify_owner_request(state, headers, "com.atproto.space.putRecord", now_i64).await?;

    let owner_did_for_validation = proof.owner_did.clone();
    let validated: Result<ValidatedPutRecord, SpacesdError> =
        tokio::task::spawn_blocking(move || {
            let input: PutRecordInput = serde_json::from_slice(&body)
                .map_err(|e| SpacesdError::bad_request("InvalidRequest", e.to_string()))?;
            let space = SpaceRef::parse(&input.space)
                .map_err(|e| SpacesdError::bad_request("InvalidSpaceUri", e.to_string()))?;
            if space.space_did().as_str() != owner_did_for_validation
                || input.repo != owner_did_for_validation
            {
                return Err(SpacesdError::forbidden(
                    "AccountNotAuthorized",
                    "only the Space authority owner may write records",
                ));
            }
            if !is_valid_nsid(&input.collection)
                || input.collection.starts_with("com.atproto.space.")
                || !is_valid_rkey(&input.rkey)
            {
                return Err(SpacesdError::bad_request(
                    "InvalidRequest",
                    "invalid collection NSID or rkey",
                ));
            }
            let record_uri = space_record_uri(
                &space,
                &owner_did_for_validation,
                &input.collection,
                &input.rkey,
            )?;
            let (record_json, cid) = validate_and_cid_record(input.record)?;
            let cid_str = cid.to_string();
            Ok(ValidatedPutRecord {
                space_str: space.as_str().to_string(),
                collection: input.collection,
                rkey: input.rkey,
                explicit_rev: input.rev,
                record_uri,
                record_json,
                cid,
                cid_str,
            })
        })
        .await
        .map_err(|e| SpacesdError::Internal(format!("blocking compute task failed: {e}")))?;

    let owner_did = proof.owner_did.clone();
    let (record_uri, cid_str, rev) = owner_write(
        state,
        proof,
        validated,
        |v| v.space_str.as_str(),
        now_i64,
        move |conn, v| {
            let rev = apply_materialized_record_mutation(
                conn,
                &v.space_str,
                &owner_did,
                &v.collection,
                &v.rkey,
                now_i64,
                now_u64,
                v.explicit_rev.as_deref(),
                RecordMutation::Put {
                    record_json: v.record_json,
                    cid: v.cid,
                },
            )?;
            Ok((v.record_uri, v.cid_str, rev))
        },
    )
    .await?;

    Ok((
        StatusCode::OK,
        Json(json!({
            "uri": record_uri,
            "cid": cid_str,
            "validationStatus": "unknown",
            "rev": rev,
        })),
    )
        .into_response())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteRecordInput {
    space: String,
    repo: String,
    collection: String,
    rkey: String,
    #[serde(default)]
    rev: Option<String>,
}

pub(crate) async fn delete_record(
    State(state): State<Arc<SpacesdState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match delete_record_inner(&state, &headers, &body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

struct ValidatedDeleteRecord {
    space_str: String,
    collection: String,
    rkey: String,
    explicit_rev: Option<String>,
}

pub(crate) async fn delete_record_inner(
    state: &SpacesdState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, SpacesdError> {
    let now_i64 = now_unix_i64();
    let now_u64 = now_i64.max(0) as u64;
    let proof =
        verify_owner_request(state, headers, "com.atproto.space.deleteRecord", now_i64).await?;

    let validated: Result<ValidatedDeleteRecord, SpacesdError> = (|| {
        let input: DeleteRecordInput = serde_json::from_slice(body)
            .map_err(|e| SpacesdError::bad_request("InvalidRequest", e.to_string()))?;
        let space = SpaceRef::parse(&input.space)
            .map_err(|e| SpacesdError::bad_request("InvalidSpaceUri", e.to_string()))?;
        if space.space_did().as_str() != proof.owner_did || input.repo != proof.owner_did {
            return Err(SpacesdError::forbidden(
                "AccountNotAuthorized",
                "only the Space authority owner may delete records",
            ));
        }
        if !is_valid_nsid(&input.collection) || !is_valid_rkey(&input.rkey) {
            return Err(SpacesdError::bad_request(
                "InvalidRequest",
                "invalid collection NSID or rkey",
            ));
        }
        Ok(ValidatedDeleteRecord {
            space_str: space.as_str().to_string(),
            collection: input.collection,
            rkey: input.rkey,
            explicit_rev: input.rev,
        })
    })();

    let owner_did = proof.owner_did.clone();
    owner_write(
        state,
        proof,
        validated,
        |v| v.space_str.as_str(),
        now_i64,
        move |conn, v| {
            apply_materialized_record_mutation(
                conn,
                &v.space_str,
                &owner_did,
                &v.collection,
                &v.rkey,
                now_i64,
                now_u64,
                v.explicit_rev.as_deref(),
                RecordMutation::Delete,
            )?;
            Ok(())
        },
    )
    .await?;

    Ok((StatusCode::OK, Json(json!({}))).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteSpaceInput {
    space: String,
}

pub(crate) async fn delete_space(
    State(state): State<Arc<SpacesdState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match delete_space_inner(&state, &headers, &body).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

/// Delete a single Space owned by the signing account across all Space tables and refund its
/// storage charges. Succeeds idempotently if the Space is already absent.
pub(crate) async fn delete_space_inner(
    state: &SpacesdState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, SpacesdError> {
    state.deletion_drainer.trigger_if_needed();
    let now_i64 = now_unix_i64();
    let proof =
        verify_owner_request(state, headers, "com.atproto.space.deleteSpace", now_i64).await?;

    let validated: Result<String, SpacesdError> = (|| {
        let input: DeleteSpaceInput = serde_json::from_slice(body)
            .map_err(|e| SpacesdError::bad_request("InvalidRequest", e.to_string()))?;
        let space = SpaceRef::parse(&input.space)
            .map_err(|e| SpacesdError::bad_request("InvalidSpaceUri", e.to_string()))?;
        if space.space_did().as_str() != proof.owner_did {
            return Err(SpacesdError::forbidden(
                "NotAuthorized",
                "only the Space authority owner may delete a Space",
            ));
        }
        Ok(space.as_str().to_string())
    })();

    let prune_jtis = state.should_prune_used_jtis(now_i64);
    state
        .db
        .write(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            commit_with_consumed_jti(
                tx,
                &proof.jti,
                proof.exp,
                now_i64,
                prune_jtis,
                "InvalidToken",
                "replayed owner JWT jti",
                validated,
                |conn, space_str| {
                    ensure_signed_after_deletion(conn, &proof.owner_did, proof.iat)?;
                    ensure_space_signed_after_deletion(conn, &space_str, proof.iat)?;
                    storage::delete_space_data(conn, &space_str, &proof.owner_did, proof.iat)
                },
            )
        })
        .await?;

    Ok((StatusCode::OK, Json(json!({}))).into_response())
}

pub(crate) async fn delete_account_data(
    State(state): State<Arc<SpacesdState>>,
    headers: HeaderMap,
) -> Response {
    match delete_account_data_inner(&state, &headers).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

/// Delete everything the signing account stores here. Deleting an account that stores nothing
/// succeeds too, so a caller that lost the first answer can ask again.
pub(crate) async fn delete_account_data_inner(
    state: &SpacesdState,
    headers: &HeaderMap,
) -> Result<Response, SpacesdError> {
    let now_i64 = now_unix_i64();
    let proof = verify_owner_request(
        state,
        headers,
        "com.atproto.space.deleteAccountData",
        now_i64,
    )
    .await?;

    let owner_did = proof.owner_did.clone();
    let prune_jtis = state.should_prune_used_jtis(now_i64);
    let drainer = Arc::clone(&state.deletion_drainer);
    let batch_size = drainer.batch_size();
    state
        .db
        .write(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            commit_with_consumed_jti(
                tx,
                &proof.jti,
                proof.exp,
                now_i64,
                prune_jtis,
                "InvalidToken",
                "replayed owner JWT jti",
                Ok(()),
                |conn, ()| {
                    storage::begin_account_deletion_with_limit(
                        conn,
                        &proof.owner_did,
                        proof.iat,
                        batch_size,
                    )
                },
            )?;
            // Trigger the in-process drainer right after Transaction 1 commits inside the blocking
            // write task so even if the request future is cancelled before `.await` resumes, the
            // committed marker is scheduled to drain independently of this request.
            drainer.trigger();
            Ok(())
        })
        .await?;

    state.deletion_drainer.wait_for_owner(&owner_did).await?;

    Ok((StatusCode::OK, Json(json!({}))).into_response())
}

fn resolve_next_rev(
    now_u64: u64,
    prev_rev: Option<&str>,
    explicit_rev: Option<&str>,
) -> Result<String, SpacesdError> {
    if let Some(explicit) = explicit_rev {
        if decode_tid_raw(explicit).is_none() {
            return Err(SpacesdError::bad_request(
                "InvalidRequest",
                "rev must be a canonical 13-character TID",
            ));
        }
        if let Some(prev) = prev_rev {
            if explicit <= prev {
                return Err(SpacesdError::bad_request(
                    "FutureRev",
                    format!("non-monotonic rev {explicit} <= {prev}"),
                ));
            }
        }
        return Ok(explicit.to_string());
    }
    next_monotonic_tid(now_u64, prev_rev)
}

type NegotiatedMac = (NamedMacRequest, zeroize::Zeroizing<[u8; 32]>);

fn negotiate_mac(
    state: &SpacesdState,
    headers: &HeaderMap,
    profile: MacProfile,
) -> Result<Option<NegotiatedMac>, SpacesdError> {
    let Some(raw_sig) = headers.get(ACCEPT_SIGNATURE_HEADER) else {
        return Ok(None);
    };
    let sig_str = raw_sig
        .to_str()
        .map_err(|_| SpacesdError::bad_request("InvalidSpaceMac", "non-ASCII Accept-Signature"))?;
    let named = parse_accept_signature_for_profile(sig_str, profile)
        .map_err(|e| SpacesdError::bad_request("InvalidSpaceMac", e.to_string()))?;
    let kem_secret: [u8; 32] = state.kem_key.to_bytes().into();
    let shared_secret = decapsulate_p256(&kem_secret, named.keyid())
        .map_err(|e| SpacesdError::bad_request("InvalidSpaceMac", e.to_string()))?;
    Ok(Some((named, shared_secret)))
}

pub(crate) async fn get_record(
    State(state): State<Arc<SpacesdState>>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Response {
    match get_record_inner(&state, &headers, &params).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn get_record_inner(
    state: &SpacesdState,
    headers: &HeaderMap,
    params: &BTreeMap<String, String>,
) -> Result<Response, SpacesdError> {
    let (Some(raw_space), Some(repo), Some(collection), Some(rkey)) = (
        params.get("space"),
        params.get("repo"),
        params.get("collection"),
        params.get("rkey"),
    ) else {
        return Err(SpacesdError::bad_request(
            "InvalidRequest",
            "missing required query parameter (space, repo, collection, rkey)",
        ));
    };
    let space = SpaceRef::parse(raw_space)
        .map_err(|e| SpacesdError::bad_request("InvalidSpaceUri", e.to_string()))?;
    if !is_atproto_did(repo) || !is_valid_nsid(collection) || !is_valid_rkey(rkey) {
        return Err(SpacesdError::bad_request(
            "InvalidRequest",
            "invalid repo, collection, or rkey",
        ));
    }

    let now_u64 = now_unix_u64();
    authenticate_read_credential(state, headers, space.as_str(), now_u64).await?;
    let requested_mac = negotiate_mac(state, headers, MacProfile::Record)?;

    let space_str = space.as_str().to_string();
    let repo_db = repo.clone();
    let collection_db = collection.clone();
    let rkey_db = rkey.clone();
    let row: Option<(String, String, Option<String>)> = state
        .db
        .read(move |db| {
            db.query_row(
                "SELECT record_json, rev, cid
                   FROM space_records
                  WHERE space_uri = ?1 AND writer_did = ?2 AND collection = ?3 AND rkey = ?4 AND deleted = 0",
                params![space_str, repo_db, collection_db, rkey_db],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(SpacesdError::from)
        })
        .await?;

    let Some((record_json, rev, cid_opt)) = row else {
        return Err(SpacesdError::not_found(
            "RecordNotFound",
            format!("record not found: {repo}/{collection}/{rkey}"),
        ));
    };

    let cid_str =
        cid_opt.ok_or_else(|| SpacesdError::Internal("stored live record missing cid".into()))?;
    let value: Box<RawValue> = tokio::task::spawn_blocking(move || {
        RawValue::from_string(record_json)
            .map_err(|e| SpacesdError::Internal(format!("stored record JSON invalid: {e}")))
    })
    .await
    .map_err(|e| SpacesdError::Internal(format!("blocking compute task failed: {e}")))??;
    let record_uri = space_record_uri(&space, repo, collection, rkey)
        .map_err(|e| SpacesdError::Internal(e.to_string()))?;

    let mut response = (
        StatusCode::OK,
        Json(GetRecordResponse {
            uri: record_uri.clone(),
            cid: cid_str.clone(),
            value,
            rev,
        }),
    )
        .into_response();

    if let Some((named_mac, shared_secret)) = requested_mac {
        let at_uri = AtUri::parse(&record_uri)
            .map_err(|e| SpacesdError::Internal(format!("invalid record AtUri: {e}")))?;
        let petrel_cid = PetrelCid::parse(&cid_str)
            .map_err(|e| SpacesdError::Internal(format!("invalid record CID: {e}")))?;
        let mac_headers = named_mac
            .sign_record(&shared_secret, &at_uri, &petrel_cid)
            .map_err(|e| SpacesdError::Internal(e.to_string()))?;
        apply_mac_headers(response.headers_mut(), MacProfile::Record, &mac_headers)?;
    }
    response
        .headers_mut()
        .insert(VARY, HeaderValue::from_static("Accept-Signature"));
    Ok(response)
}

pub(crate) async fn list_records(
    State(state): State<Arc<SpacesdState>>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Response {
    match list_records_inner(&state, &headers, &params).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn list_records_inner(
    state: &SpacesdState,
    headers: &HeaderMap,
    params: &BTreeMap<String, String>,
) -> Result<Response, SpacesdError> {
    let Some(raw_space) = params.get("space") else {
        return Err(SpacesdError::bad_request("InvalidRequest", "missing space"));
    };
    let space = SpaceRef::parse(raw_space)
        .map_err(|e| SpacesdError::bad_request("InvalidSpaceUri", e.to_string()))?;
    let repo = params
        .get("repo")
        .map(String::as_str)
        .unwrap_or(space.space_did().as_str());
    if !is_atproto_did(repo) {
        return Err(SpacesdError::bad_request(
            "InvalidRequest",
            "invalid repo DID",
        ));
    }
    let collection_filter = params.get("collection").map(String::as_str);
    if let Some(col) = collection_filter {
        if !is_valid_nsid(col) {
            return Err(SpacesdError::bad_request(
                "InvalidRequest",
                "invalid collection NSID",
            ));
        }
    }
    let limit = match params.get("limit") {
        None => 50usize,
        Some(v) => v
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=1000).contains(n))
            .ok_or_else(|| SpacesdError::bad_request("InvalidRequest", "limit must be 1..=1000"))?,
    };
    let reverse = matches!(
        params.get("reverse").map(String::as_str),
        Some("true" | "1")
    );
    let exclude_values = matches!(
        params.get("excludeValues").map(String::as_str),
        Some("true" | "1")
    );
    let cursor = params
        .get("cursor")
        .map(|c| decode_record_cursor(c))
        .transpose()?;

    let now_u64 = now_unix_u64();
    authenticate_read_credential(state, headers, space.as_str(), now_u64).await?;

    let space_str = space.as_str().to_string();
    let repo_db = repo.to_string();
    let collection_db = collection_filter.map(str::to_string);
    let cursor_db = cursor;
    let page = state
        .db
        .read(move |db| {
            query_list_records_page(
                db,
                &space_str,
                &repo_db,
                collection_db.as_deref(),
                cursor_db.as_ref().map(|(c, r)| (c.as_str(), r.as_str())),
                reverse,
                exclude_values,
                limit,
            )
        })
        .await?;

    let out = tokio::task::spawn_blocking(move || -> Result<ListRecordsResponse, SpacesdError> {
        let next_cursor = if page.has_more {
            page.rows
                .last()
                .map(|r| encode_record_cursor(&r.collection, &r.rkey))
        } else {
            None
        };

        let mut records = Vec::with_capacity(page.rows.len());
        for row in page.rows {
            let cid = row
                .cid
                .ok_or_else(|| SpacesdError::Internal("stored live record missing cid".into()))?;
            let value = row
                .record_json
                .map(|record_json| {
                    RawValue::from_string(record_json).map_err(|e| {
                        SpacesdError::Internal(format!("stored record JSON invalid: {e}"))
                    })
                })
                .transpose()?;
            records.push(ListedRecordResponse {
                cid,
                collection: row.collection,
                rkey: row.rkey,
                rev: row.rev,
                value,
            });
        }

        Ok(ListRecordsResponse {
            records,
            cursor: next_cursor,
        })
    })
    .await
    .map_err(|e| SpacesdError::Internal(format!("blocking compute task failed: {e}")))??;

    Ok((StatusCode::OK, Json(out)).into_response())
}

#[derive(Serialize)]
struct GetRecordResponse {
    uri: String,
    cid: String,
    value: Box<RawValue>,
    rev: String,
}

#[derive(Serialize)]
struct ListRecordsResponse {
    records: Vec<ListedRecordResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
}

#[derive(Serialize)]
struct ListedRecordResponse {
    cid: String,
    collection: String,
    rkey: String,
    rev: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<Box<RawValue>>,
}

struct ListedRecordRow {
    collection: String,
    rkey: String,
    cid: Option<String>,
    rev: String,
    record_json: Option<String>,
}

impl ListedRecordRow {
    fn estimated_response_bytes(&self) -> usize {
        LIST_RECORD_ROW_JSON_OVERHEAD_BYTES
            .saturating_add(self.collection.len())
            .saturating_add(self.rkey.len())
            .saturating_add(self.cid.as_deref().map_or(0, str::len))
            .saturating_add(self.rev.len())
            .saturating_add(self.record_json.as_deref().map_or(0, str::len))
    }
}

struct ListRecordsPage {
    rows: Vec<ListedRecordRow>,
    has_more: bool,
}

fn collect_list_records_page<I>(
    mapped: I,
    limit: usize,
    max_response_bytes: usize,
) -> Result<ListRecordsPage, SpacesdError>
where
    I: Iterator<Item = rusqlite::Result<ListedRecordRow>>,
{
    let mut rows = Vec::with_capacity(limit.min(64));
    let mut cumulative_bytes = 0usize;
    let mut has_more = false;

    for item in mapped {
        let row = item?;
        if rows.len() >= limit {
            has_more = true;
            break;
        }
        let row_bytes = row.estimated_response_bytes();
        if !rows.is_empty() && cumulative_bytes.saturating_add(row_bytes) > max_response_bytes {
            has_more = true;
            break;
        }
        cumulative_bytes = cumulative_bytes.saturating_add(row_bytes);
        rows.push(row);
    }

    Ok(ListRecordsPage { rows, has_more })
}

#[allow(clippy::too_many_arguments)]
fn query_list_records_page(
    db: &rusqlite::Connection,
    space_uri: &str,
    repo: &str,
    collection_filter: Option<&str>,
    cursor: Option<(&str, &str)>,
    reverse: bool,
    exclude_values: bool,
    limit: usize,
) -> Result<ListRecordsPage, SpacesdError> {
    query_list_records_page_with_budget(
        db,
        space_uri,
        repo,
        collection_filter,
        cursor,
        reverse,
        exclude_values,
        limit,
        MAX_LIST_RECORDS_RESPONSE_BYTES,
    )
}

#[allow(clippy::too_many_arguments)]
fn query_list_records_page_with_budget(
    db: &rusqlite::Connection,
    space_uri: &str,
    repo: &str,
    collection_filter: Option<&str>,
    cursor: Option<(&str, &str)>,
    reverse: bool,
    exclude_values: bool,
    limit: usize,
    max_response_bytes: usize,
) -> Result<ListRecordsPage, SpacesdError> {
    let sql_limit = (limit + 1) as i64;
    let select_cols = if exclude_values {
        "SELECT collection, rkey, cid, rev"
    } else {
        "SELECT collection, rkey, cid, rev, record_json"
    };
    let order_by = if reverse {
        "ORDER BY collection DESC, rkey DESC"
    } else {
        "ORDER BY collection ASC, rkey ASC"
    };
    let cmp_op = if reverse { "<" } else { ">" };

    let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ListedRecordRow> {
        Ok(ListedRecordRow {
            collection: r.get(0)?,
            rkey: r.get(1)?,
            cid: r.get(2)?,
            rev: r.get(3)?,
            record_json: if exclude_values {
                None
            } else {
                Some(r.get(4)?)
            },
        })
    };

    if let Some(col) = collection_filter {
        let rkey_bound: Option<&str> = match cursor {
            None => None,
            Some((c_col, c_rkey)) => {
                if c_col == col {
                    Some(c_rkey)
                } else if (!reverse && c_col < col) || (reverse && c_col > col) {
                    None
                } else {
                    return Ok(ListRecordsPage {
                        rows: Vec::new(),
                        has_more: false,
                    });
                }
            }
        };
        if let Some(c_rkey) = rkey_bound {
            let sql = format!(
                "{select_cols}
                   FROM space_records
                  WHERE space_uri = ?1 AND writer_did = ?2 AND collection = ?3 AND rkey {cmp_op} ?4 AND deleted = 0
                  {order_by}
                  LIMIT ?5"
            );
            let mut stmt = db.prepare(&sql)?;
            let mapped =
                stmt.query_map(params![space_uri, repo, col, c_rkey, sql_limit], map_row)?;
            return collect_list_records_page(mapped, limit, max_response_bytes);
        }
        let sql = format!(
            "{select_cols}
               FROM space_records
              WHERE space_uri = ?1 AND writer_did = ?2 AND collection = ?3 AND deleted = 0
              {order_by}
              LIMIT ?4"
        );
        let mut stmt = db.prepare(&sql)?;
        let mapped = stmt.query_map(params![space_uri, repo, col, sql_limit], map_row)?;
        return collect_list_records_page(mapped, limit, max_response_bytes);
    }

    if let Some((c_col, c_rkey)) = cursor {
        let sql = format!(
            "{select_cols}
               FROM space_records
              WHERE space_uri = ?1 AND writer_did = ?2 AND (collection, rkey) {cmp_op} (?3, ?4) AND deleted = 0
              {order_by}
              LIMIT ?5"
        );
        let mut stmt = db.prepare(&sql)?;
        let mapped = stmt.query_map(params![space_uri, repo, c_col, c_rkey, sql_limit], map_row)?;
        return collect_list_records_page(mapped, limit, max_response_bytes);
    }

    let sql = format!(
        "{select_cols}
           FROM space_records
          WHERE space_uri = ?1 AND writer_did = ?2 AND deleted = 0
          {order_by}
          LIMIT ?3"
    );
    let mut stmt = db.prepare(&sql)?;
    let mapped = stmt.query_map(params![space_uri, repo, sql_limit], map_row)?;
    collect_list_records_page(mapped, limit, max_response_bytes)
}

fn encode_record_cursor(collection: &str, rkey: &str) -> String {
    BASE64URL.encode(format!("{collection}\0{rkey}"))
}

fn decode_record_cursor(cursor: &str) -> Result<(String, String), SpacesdError> {
    let raw = BASE64URL
        .decode(cursor)
        .map_err(|_| SpacesdError::bad_request("InvalidCursor", "invalid base64url cursor"))?;
    let s = String::from_utf8(raw)
        .map_err(|_| SpacesdError::bad_request("InvalidCursor", "cursor is not UTF-8"))?;
    let (col, rkey) = s
        .split_once('\0')
        .ok_or_else(|| SpacesdError::bad_request("InvalidCursor", "malformed record cursor"))?;
    Ok((col.to_string(), rkey.to_string()))
}

struct WriterEntry {
    did: String,
    repo_rev: String,
    space_rev: String,
    data: [u8; 32],
}

pub(crate) async fn list_writers(
    State(state): State<Arc<SpacesdState>>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Response {
    match list_writers_inner(&state, &headers, &params).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

fn space_exists(db: &rusqlite::Connection, space_uri: &str) -> Result<bool, SpacesdError> {
    let has_inv: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM space_inventory_state WHERE space_uri = ?1)",
        params![space_uri],
        |r| r.get(0),
    )?;
    if has_inv {
        return Ok(true);
    }
    let has_cap: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM space_capabilities WHERE space_uri = ?1)",
        params![space_uri],
        |r| r.get(0),
    )?;
    Ok(has_cap)
}

async fn list_writers_inner(
    state: &SpacesdState,
    headers: &HeaderMap,
    params: &BTreeMap<String, String>,
) -> Result<Response, SpacesdError> {
    let Some(raw_space) = params.get("space") else {
        return Err(SpacesdError::bad_request("InvalidRequest", "missing space"));
    };
    let space = SpaceRef::parse(raw_space)
        .map_err(|e| SpacesdError::bad_request("InvalidSpaceUri", e.to_string()))?;
    let limit = match params.get("limit") {
        None => 100usize,
        Some(v) => v
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=1000).contains(n))
            .ok_or_else(|| SpacesdError::bad_request("InvalidRequest", "limit must be 1..=1000"))?,
    };

    let now_u64 = now_unix_u64();
    authenticate_read_credential(state, headers, space.as_str(), now_u64).await?;
    let requested_mac = negotiate_mac(state, headers, MacProfile::Commit)?;

    if let Some((named_mac, shared_secret)) = requested_mac {
        // Snapshot mode (`Accept-Signature: atproto-space-commit`) orders by writer DID ASC.
        let offset = match params.get("cursor") {
            None => 0usize,
            Some(c) => c.parse::<usize>().map_err(|_| {
                SpacesdError::bad_request("InvalidCursor", "invalid snapshot cursor")
            })?,
        };

        let space_str = space.as_str().to_string();
        let (snapshot_rev, writer_count, commitment, writers) = state
            .db
            .read(move |db| {
                let inv_row: Option<(String, i64, Vec<u8>)> = db
                    .query_row(
                        "SELECT latest_rev, writer_count, commitment
                           FROM space_inventory_state
                          WHERE space_uri = ?1",
                        params![space_str],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .optional()?;

                let (snapshot_rev, writer_count, commitment) = match inv_row {
                    Some((latest_rev, count, commitment_bytes)) => {
                        let count_usize = usize::try_from(count).map_err(|_| {
                            SpacesdError::Internal("negative materialized writer_count".into())
                        })?;
                        let commitment = parse_commitment_bytes(commitment_bytes)?;
                        (latest_rev, count_usize, commitment)
                    }
                    None => {
                        let has_cap: bool = db.query_row(
                            "SELECT EXISTS(SELECT 1 FROM space_capabilities WHERE space_uri = ?1)",
                            params![space_str],
                            |r| r.get(0),
                        )?;
                        if !has_cap {
                            return Err(SpacesdError::not_found(
                                "SpaceNotFound",
                                format!("space not found: {space_str}"),
                            ));
                        }
                        (
                            EMPTY_SPACE_SNAPSHOT_REV.to_string(),
                            0usize,
                            LtHash::empty().commitment(),
                        )
                    }
                };

                if offset >= writer_count && !(offset == 0 && writer_count == 0) {
                    return Err(SpacesdError::bad_request(
                        "InvalidCursor",
                        "cursor past end of writer inventory",
                    ));
                }

                let mut writers = Vec::new();
                if writer_count > 0 {
                    let mut stmt = db.prepare(
                        "SELECT writer_did, latest_rev, commitment
                           FROM space_writers
                          WHERE space_uri = ?1
                          ORDER BY writer_did ASC
                          LIMIT ?2 OFFSET ?3",
                    )?;
                    let rows =
                        stmt.query_map(params![space_str, limit as i64, offset as i64], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, Vec<u8>>(2)?,
                            ))
                        })?;
                    for row in rows {
                        let (did, rev, commitment_bytes) = row?;
                        let data = parse_commitment_bytes(commitment_bytes)?;
                        writers.push(WriterEntry {
                            did,
                            repo_rev: rev.clone(),
                            space_rev: rev,
                            data,
                        });
                    }
                }
                Ok((snapshot_rev, writer_count, commitment, writers))
            })
            .await?;

        let end = offset.saturating_add(writers.len()).min(writer_count);
        let complete = end == writer_count;
        let repos: Vec<Value> = writers
            .iter()
            .map(|w| {
                json!({
                    "$type": "com.atproto.space.defs#repoWrite",
                    "repo": w.did,
                    "repoRev": w.repo_rev,
                    "spaceRev": w.space_rev,
                    "data": { "$bytes": BASE64_STANDARD.encode(w.data) },
                })
            })
            .collect();

        let mut output = json!({
            "repos": repos,
            "complete": complete,
            "commit": {
                "space": space.as_str(),
                "repo": &state.service_did,
                "rev": &snapshot_rev,
                "ver": 1,
                "data": { "$bytes": BASE64_STANDARD.encode(commitment) },
            },
        });
        if !complete {
            output["cursor"] = json!(end.to_string());
        }
        let repo_did = Did::parse(&state.service_did)
            .map_err(|e| SpacesdError::Internal(format!("invalid service DID: {e}")))?;
        let rev_tid = Tid::parse(&snapshot_rev)
            .map_err(|e| SpacesdError::Internal(format!("invalid snapshot rev TID: {e}")))?;
        let mac_headers = named_mac
            .sign_commit(&shared_secret, &space, &repo_did, &rev_tid, &commitment)
            .map_err(|e| SpacesdError::Internal(e.to_string()))?;
        let mut response = (StatusCode::OK, Json(output)).into_response();
        apply_mac_headers(response.headers_mut(), MacProfile::Commit, &mac_headers)?;
        response
            .headers_mut()
            .insert(VARY, HeaderValue::from_static("Accept-Signature"));
        return Ok(response);
    }

    let cursor = params.get("cursor").cloned();
    let sql_limit = (limit + 1) as i64;
    let space_str = space.as_str().to_string();
    let writers = state
        .db
        .read(move |db| {
            if !space_exists(db, &space_str)? {
                return Err(SpacesdError::not_found(
                    "SpaceNotFound",
                    format!("space not found: {space_str}"),
                ));
            }
            let mut out = Vec::with_capacity(limit + 1);
            if let Some(c) = cursor {
                let mut stmt = db.prepare(
                    "SELECT writer_did, latest_rev, commitment
                       FROM space_writers
                      WHERE space_uri = ?1 AND latest_rev > ?2
                      ORDER BY latest_rev ASC, writer_did ASC
                      LIMIT ?3",
                )?;
                let rows = stmt.query_map(params![space_str, c, sql_limit], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                })?;
                for row in rows {
                    let (did, rev, commitment_bytes) = row?;
                    let data = parse_commitment_bytes(commitment_bytes)?;
                    out.push(WriterEntry {
                        did,
                        repo_rev: rev.clone(),
                        space_rev: rev,
                        data,
                    });
                }
            } else {
                let mut stmt = db.prepare(
                    "SELECT writer_did, latest_rev, commitment
                       FROM space_writers
                      WHERE space_uri = ?1
                      ORDER BY latest_rev ASC, writer_did ASC
                      LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![space_str, sql_limit], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                })?;
                for row in rows {
                    let (did, rev, commitment_bytes) = row?;
                    let data = parse_commitment_bytes(commitment_bytes)?;
                    out.push(WriterEntry {
                        did,
                        repo_rev: rev.clone(),
                        space_rev: rev,
                        data,
                    });
                }
            }
            Ok(out)
        })
        .await?;

    let has_more = writers.len() > limit;
    let take_len = writers.len().min(limit);
    let next_cursor = if has_more {
        writers
            .get(take_len.saturating_sub(1))
            .map(|w| w.space_rev.clone())
    } else {
        None
    };

    let repos: Vec<Value> = writers
        .into_iter()
        .take(take_len)
        .map(|w| {
            json!({
                "$type": "com.atproto.space.defs#repoWrite",
                "repo": w.did,
                "repoRev": w.repo_rev,
                "spaceRev": w.space_rev,
                "data": { "$bytes": BASE64_STANDARD.encode(w.data) },
            })
        })
        .collect();

    let mut out = json!({ "repos": repos });
    if let Some(c) = next_cursor {
        out["cursor"] = json!(c);
    }
    let mut response = (StatusCode::OK, Json(out)).into_response();
    response
        .headers_mut()
        .insert(VARY, HeaderValue::from_static("Accept-Signature"));
    Ok(response)
}

pub(crate) async fn get_space(
    State(state): State<Arc<SpacesdState>>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Response {
    match get_space_inner(&state, &headers, &params).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn get_space_inner(
    state: &SpacesdState,
    headers: &HeaderMap,
    params: &BTreeMap<String, String>,
) -> Result<Response, SpacesdError> {
    let Some(raw_space) = params.get("space") else {
        return Err(SpacesdError::bad_request("InvalidRequest", "missing space"));
    };
    let space = SpaceRef::parse(raw_space)
        .map_err(|e| SpacesdError::bad_request("InvalidSpaceUri", e.to_string()))?;

    let now_u64 = now_unix_u64();
    authenticate_read_credential(state, headers, space.as_str(), now_u64).await?;

    let space_str = space.as_str().to_string();
    let exists = state
        .db
        .read(move |db| space_exists(db, &space_str))
        .await?;
    if !exists {
        return Err(SpacesdError::not_found(
            "SpaceNotFound",
            format!("space not found: {}", space.as_str()),
        ));
    }

    Ok((
        StatusCode::OK,
        Json(json!({
            "space": space.as_str(),
            "policy": {
                "$type": "com.atproto.personalspace.policy",
            },
        })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{cid_for_stored_json, init_connection, SpacesdDb};
    use crate::lthash::{compute_inventory_element_hash, LtHash};
    use crate::SpacesdState;
    use axum::body::to_bytes;
    use petrel_spaces::{mint_credential_token, sign_credential_request_minimal, SigningKeyPair};

    type WriterCommitments = BTreeMap<String, (String, [u8; 32])>;
    type InventorySummary = Option<(String, i64, [u8; 32])>;

    fn recompute_all_from_space_records(
        db: &rusqlite::Connection,
        space_uri: &str,
    ) -> (WriterCommitments, InventorySummary) {
        let mut stmt = db
            .prepare(
                "SELECT writer_did, collection, rkey, record_json, rev, deleted
                   FROM space_records
                  WHERE space_uri = ?1
                  ORDER BY writer_did ASC, collection ASC, rkey ASC",
            )
            .unwrap();
        let rows = stmt
            .query_map(params![space_uri], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })
            .unwrap();
        let mut grouped: BTreeMap<String, (String, LtHash)> = BTreeMap::new();
        for row in rows {
            let (writer_did, col, rkey, record_json, rev, deleted) = row.unwrap();
            let entry = grouped
                .entry(writer_did)
                .or_insert_with(|| (String::new(), LtHash::empty()));
            if rev > entry.0 {
                entry.0 = rev;
            }
            if deleted == 0 {
                let cid = cid_for_stored_json(&record_json).unwrap();
                entry.1.add_record(&col, &rkey, &cid);
            }
        }
        let mut writers = BTreeMap::new();
        let mut inv = LtHash::empty();
        let mut max_rev = String::new();
        for (did, (rev, lt)) in grouped {
            let commit = lt.commitment();
            if rev > max_rev {
                max_rev = rev.clone();
            }
            let elem = compute_inventory_element_hash(&did, &rev, &rev, &commit).unwrap();
            inv.add(&elem);
            writers.insert(did, (rev, commit));
        }
        let inv_summary = if writers.is_empty() {
            None
        } else {
            Some((max_rev, writers.len() as i64, inv.commitment()))
        };
        (writers, inv_summary)
    }

    fn assert_materialized_matches_recompute(db: &rusqlite::Connection, space_uri: &str) {
        let (live_writers, _) = recompute_all_from_space_records(db, space_uri);

        let mut stmt = db
            .prepare(
                "SELECT writer_did, latest_rev, commitment
                   FROM space_writers
                  WHERE space_uri = ?1
                  ORDER BY writer_did ASC",
            )
            .unwrap();
        let actual_writers: BTreeMap<String, (String, [u8; 32])> = stmt
            .query_map(params![space_uri], |r| {
                let did: String = r.get(0)?;
                let rev: String = r.get(1)?;
                let commit: Vec<u8> = r.get(2)?;
                Ok((did, (rev, parse_commitment_bytes(commit).unwrap())))
            })
            .unwrap()
            .map(|r| r.unwrap())
            .collect();

        // Every writer with live records must be in space_writers with matching LtHash commitment
        // and latest_rev >= max live record rev. Writers whose records were all deleted keep an
        // empty LtHash commitment and monotonic latest_rev.
        for (did, (live_rev, live_commit)) in &live_writers {
            let (actual_rev, actual_commit) = actual_writers
                .get(did)
                .expect("writer with live records missing from space_writers");
            assert_eq!(actual_commit, live_commit);
            assert!(actual_rev >= live_rev);
        }
        for (did, (_, actual_commit)) in &actual_writers {
            if !live_writers.contains_key(did) {
                assert_eq!(actual_commit, &LtHash::empty().commitment());
            }
        }

        // Inventory state must equal the LtHash over all materialized space_writers.
        let mut expected_inv_lt = LtHash::empty();
        let mut expected_inv_rev = String::new();
        for (did, (rev, commit)) in &actual_writers {
            if rev > &expected_inv_rev {
                expected_inv_rev = rev.clone();
            }
            let elem = compute_inventory_element_hash(did, rev, rev, commit).unwrap();
            expected_inv_lt.add(&elem);
        }
        let expected_inv = if actual_writers.is_empty() {
            None
        } else {
            Some((
                expected_inv_rev,
                actual_writers.len() as i64,
                expected_inv_lt.commitment(),
            ))
        };

        let actual_inv: Option<(String, i64, [u8; 32])> = db
            .query_row(
                "SELECT latest_rev, writer_count, commitment
                   FROM space_inventory_state
                  WHERE space_uri = ?1",
                params![space_uri],
                |r| {
                    let rev: String = r.get(0)?;
                    let count: i64 = r.get(1)?;
                    let commit: Vec<u8> = r.get(2)?;
                    Ok((rev, count, parse_commitment_bytes(commit).unwrap()))
                },
            )
            .optional()
            .unwrap();
        assert_eq!(actual_inv, expected_inv);
    }

    #[test]
    fn incremental_materialized_commitments_match_recompute_across_all_edge_cases() {
        let mut db = init_connection(&SpacesdDb::Memory).unwrap();
        let space =
            "at:space/did:plc:alice00000000000000000000/blue.catbird.partridge.conversation/conv-1";
        let alice = "did:plc:alice00000000000000000000";
        let bob = "did:plc:bob0000000000000000000000";

        let put = |db: &mut rusqlite::Connection,
                   writer: &str,
                   col: &str,
                   rkey: &str,
                   val: Value,
                   t: u64| {
            let (json, cid) =
                validate_and_cid_record(RawValue::from_string(val.to_string()).unwrap()).unwrap();
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            apply_materialized_record_mutation(
                &tx,
                space,
                writer,
                col,
                rkey,
                t as i64,
                t,
                None,
                RecordMutation::Put {
                    record_json: json,
                    cid,
                },
            )
            .unwrap();
            tx.commit().unwrap();
            assert_materialized_matches_recompute(db, space);
        };

        let del = |db: &mut rusqlite::Connection, writer: &str, col: &str, rkey: &str, t: u64| {
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            apply_materialized_record_mutation(
                &tx,
                space,
                writer,
                col,
                rkey,
                t as i64,
                t,
                None,
                RecordMutation::Delete,
            )
            .unwrap();
            tx.commit().unwrap();
            assert_materialized_matches_recompute(db, space);
        };

        // 1. Create records for Alice
        put(
            &mut db,
            alice,
            "app.bsky.feed.post",
            "r1",
            json!({"v": 1}),
            1_700_000_001,
        );
        put(
            &mut db,
            alice,
            "app.bsky.feed.post",
            "r2",
            json!({"v": 2}),
            1_700_000_002,
        );

        // 2. Overwrite existing live record with different content
        put(
            &mut db,
            alice,
            "app.bsky.feed.post",
            "r1",
            json!({"v": 10}),
            1_700_000_003,
        );

        // 3. Overwrite existing live record with identical content (same CID, new rev)
        put(
            &mut db,
            alice,
            "app.bsky.feed.post",
            "r1",
            json!({"v": 10}),
            1_700_000_004,
        );

        // 4. Delete existing live record
        del(&mut db, alice, "app.bsky.feed.post", "r1", 1_700_000_005);

        // 5. Delete already-deleted record (must not double-remove from LtHash)
        del(&mut db, alice, "app.bsky.feed.post", "r1", 1_700_000_006);

        // 6. Delete missing record for new writer Bob (must not underflow LtHash)
        del(&mut db, bob, "app.bsky.feed.post", "missing", 1_700_000_007);

        // 7. Re-create deleted tombstone for Alice and Bob
        put(
            &mut db,
            alice,
            "app.bsky.feed.post",
            "r1",
            json!({"v": 99}),
            1_700_000_008,
        );
        put(
            &mut db,
            bob,
            "app.bsky.feed.post",
            "missing",
            json!({"v": 42}),
            1_700_000_009,
        );

        // 8. Delete all of Alice's remaining live records -> Alice's LtHash returns to empty
        del(&mut db, alice, "app.bsky.feed.post", "r1", 1_700_000_010);
        del(&mut db, alice, "app.bsky.feed.post", "r2", 1_700_000_011);

        let alice_commit: Vec<u8> = db
            .query_row(
                "SELECT commitment FROM space_writers WHERE space_uri = ?1 AND writer_did = ?2",
                params![space, alice],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            alice_commit.as_slice(),
            LtHash::empty().commitment().as_slice()
        );
    }

    #[tokio::test]
    async fn read_handlers_use_persisted_cid_without_recomputing_or_reading_json_when_excluded() {
        let state = SpacesdState::new("did:web:test.example", SpacesdDb::Memory).unwrap();
        let space =
            "at:space/did:plc:alice00000000000000000000/blue.catbird.partridge.conversation/conv-1";
        let alice = "did:plc:alice00000000000000000000";

        let (record_json, cid) = validate_and_cid_record(
            RawValue::from_string(json!({"msg": "hello"}).to_string()).unwrap(),
        )
        .unwrap();
        let expected_cid = cid.to_string();
        {
            let mut db = state.db.writer_lock();
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            apply_materialized_record_mutation(
                &tx,
                space,
                alice,
                "blue.catbird.partridge.batch",
                "3l2aaaaaaaaa1",
                1_700_000_001,
                1_700_000_001,
                None,
                RecordMutation::Put { record_json, cid },
            )
            .unwrap();
            tx.commit().unwrap();
        }

        // Mint a valid read credential directly from state.
        let now = now_unix_u64();
        let eph = SigningKeyPair::generate_p256().unwrap();
        let kid = eph.did_key().unwrap();
        let iss_did = Did::parse(&state.service_did).unwrap();
        let space_ref = SpaceRef::parse(space).unwrap();
        let cred = mint_credential_token(
            &state.signing_key,
            &iss_did,
            &space_ref,
            &kid,
            now as i64,
            (now + 300) as i64,
            Some("unit-cred-1"),
            Some("#atproto"),
        )
        .unwrap();
        state
            .record_credential_binding("unit-cred-1", space, None, now + 300, now)
            .await
            .unwrap();

        // Corrupt record_json in SQLite to invalid JSON: list_records with excludeValues=true
        // must still succeed and return the persisted CID because it omits record_json from SQL.
        {
            let db = state.db.writer_lock();
            db.execute(
                "UPDATE space_records SET record_json = 'NOT_VALID_JSON{{{' WHERE rkey = '3l2aaaaaaaaa1'",
                [],
            )
            .unwrap();
        }

        let mut headers = HeaderMap::new();
        sign_credential_request_minimal(&cred, &eph, &state.service_did)
            .unwrap()
            .apply_to_header_map(&mut headers)
            .unwrap();
        let mut q = BTreeMap::new();
        q.insert("space".into(), space.into());
        q.insert("repo".into(), alice.into());
        q.insert("excludeValues".into(), "true".into());
        let resp = list_records_inner(&state, &headers, &q).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["records"][0]["cid"], expected_cid);
        assert!(body["records"][0].get("value").is_none());

        // Now store JSON that serde_json accepts in a single pass but petrel_core::from_json_strict
        // (called by cid_for_stored_json) rejects (floats are forbidden in ATProto IPLD).
        // Both get_record and list_records(excludeValues=false) must succeed, proving they never
        // call cid_for_stored_json and only parse record_json once via serde_json.
        {
            let db = state.db.writer_lock();
            db.execute(
                r#"UPDATE space_records SET record_json = '{"floatVal":1.5}' WHERE rkey = '3l2aaaaaaaaa1'"#,
                [],
            )
            .unwrap();
        }
        assert!(
            cid_for_stored_json(r#"{"floatVal":1.5}"#).is_err(),
            "sanity check: strict IPLD JSON rejects floats"
        );

        let mut headers2 = HeaderMap::new();
        sign_credential_request_minimal(&cred, &eph, &state.service_did)
            .unwrap()
            .apply_to_header_map(&mut headers2)
            .unwrap();
        let mut q_get = BTreeMap::new();
        q_get.insert("space".into(), space.into());
        q_get.insert("repo".into(), alice.into());
        q_get.insert("collection".into(), "blue.catbird.partridge.batch".into());
        q_get.insert("rkey".into(), "3l2aaaaaaaaa1".into());
        let get_resp = get_record_inner(&state, &headers2, &q_get).await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let get_body: Value =
            serde_json::from_slice(&to_bytes(get_resp.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(get_body["cid"], expected_cid);
        assert_eq!(get_body["value"], json!({"floatVal": 1.5}));

        let mut headers3 = HeaderMap::new();
        sign_credential_request_minimal(&cred, &eph, &state.service_did)
            .unwrap()
            .apply_to_header_map(&mut headers3)
            .unwrap();
        let mut q_list = BTreeMap::new();
        q_list.insert("space".into(), space.into());
        q_list.insert("repo".into(), alice.into());
        let list_resp = list_records_inner(&state, &headers3, &q_list)
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_body: Value =
            serde_json::from_slice(&to_bytes(list_resp.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(list_body["records"][0]["cid"], expected_cid);
        assert_eq!(list_body["records"][0]["value"], json!({"floatVal": 1.5}));
    }

    #[tokio::test]
    async fn mutating_handlers_and_authorize_space_sync_use_single_db_write_and_reject_replays() {
        use crate::capability::{
            derive_space_read_capability_keypair, mint_space_read_cap_jwt, SpaceReadCapClaims,
        };
        use ed25519_dalek::{Signer as _, SigningKey};
        use p256::elliptic_curve::Generate;
        use p256::SecretKey as P256SecretKey;

        let state = SpacesdState::new("did:web:single-write.example", SpacesdDb::Memory).unwrap();
        let alice = "did:plc:alice00000000000000000000";
        let owner_sk = SigningKey::from_bytes(&[0x55; 32]);
        state.register_owner_ed25519_key(alice, owner_sk.verifying_key());
        let space = format!("at:space/{alice}/blue.catbird.partridge.conversation/conv-sw");

        let mint_owner_headers = |lxm: &str, jti: &str| {
            let now = now_unix_i64();
            let hdr = BASE64URL
                .encode(serde_json::to_vec(&json!({ "alg": "EdDSA", "typ": "at+jwt" })).unwrap());
            let claims = BASE64URL.encode(
                serde_json::to_vec(&json!({
                    "iss": alice,
                    "aud": &state.service_did,
                    "lxm": lxm,
                    "iat": now,
                    "exp": now + 60,
                    "jti": jti,
                }))
                .unwrap(),
            );
            let signing_input = format!("{hdr}.{claims}");
            let sig = owner_sk.sign(signing_input.as_bytes()).to_bytes();
            let jwt = format!("{signing_input}.{}", BASE64URL.encode(sig));
            let mut h = HeaderMap::new();
            h.insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {jwt}")).unwrap(),
            );
            h
        };

        let (cap_sk, cap_pk) = derive_space_read_capability_keypair(&[0x77; 32], "conv-sw", 1);
        let cap_hex = hex::encode(cap_pk);

        // 1. registerCapability -> exactly 1 DbPool::write, replay rejected.
        state.db.reset_write_count();
        let reg_headers = mint_owner_headers("com.atproto.space.registerCapability", "jti-reg-1");
        let reg_body = serde_json::to_vec(&json!({
            "space": space,
            "capPubkeyHex": cap_hex,
        }))
        .unwrap();
        let resp = register_capability_inner(&state, &reg_headers, &reg_body)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(state.db.write_count(), 1);
        let replay = register_capability_inner(&state, &reg_headers, &reg_body).await;
        assert!(matches!(
            replay,
            Err(SpacesdError::Http {
                status: StatusCode::UNAUTHORIZED,
                code: "InvalidToken",
                ..
            })
        ));

        // 2. putRecord -> exactly 1 DbPool::write, replay rejected.
        state.db.reset_write_count();
        let put_headers = mint_owner_headers("com.atproto.space.putRecord", "jti-put-1");
        let put_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": space,
                "repo": alice,
                "collection": "blue.catbird.partridge.batch",
                "rkey": "rec-1",
                "record": { "$type": "blue.catbird.partridge.batch", "seq": 1 },
            }))
            .unwrap(),
        );
        let resp = put_record_inner(&state, &put_headers, put_body.clone())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(state.db.write_count(), 1);
        let replay = put_record_inner(&state, &put_headers, put_body).await;
        assert!(matches!(
            replay,
            Err(SpacesdError::Http {
                status: StatusCode::UNAUTHORIZED,
                code: "InvalidToken",
                ..
            })
        ));

        // 3. authorizeSpaceSync (capability proof) -> exactly 1 DbPool::write, returns spaceRev.
        state.db.reset_write_count();
        let eph = P256SecretKey::generate();
        let cred_key = encode_p256_did_key(eph.public_key().to_sec1_point(true).as_bytes())
            .expect("encode P-256 did:key");
        let now = now_unix_i64();
        let cap_jwt = mint_space_read_cap_jwt(
            &cap_sk,
            &SpaceReadCapClaims {
                iss: "did:plc:bob0000000000000000000000".into(),
                aud: state.service_did.clone(),
                sub: space.clone(),
                jti: "jti-cap-1".into(),
                iat: now,
                exp: now + 60,
            },
        )
        .unwrap();
        let auth_body = serde_json::to_vec(&json!({
            "space": space,
            "credentialKey": cred_key,
            "capabilityProof": cap_jwt,
        }))
        .unwrap();
        let resp = authorize_space_sync_inner(&state, &HeaderMap::new(), &auth_body)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(state.db.write_count(), 1);
        let auth_json: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert!(auth_json["credential"].as_str().is_some());
        assert!(auth_json["spaceRev"].as_str().is_some());

        // 4. deleteRecord -> exactly 1 DbPool::write, replay rejected.
        state.db.reset_write_count();
        let del_headers = mint_owner_headers("com.atproto.space.deleteRecord", "jti-del-1");
        let del_body = serde_json::to_vec(&json!({
            "space": space,
            "repo": alice,
            "collection": "blue.catbird.partridge.batch",
            "rkey": "rec-1",
        }))
        .unwrap();
        let resp = delete_record_inner(&state, &del_headers, &del_body)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(state.db.write_count(), 1);
        let replay = delete_record_inner(&state, &del_headers, &del_body).await;
        assert!(matches!(
            replay,
            Err(SpacesdError::Http {
                status: StatusCode::UNAUTHORIZED,
                code: "InvalidToken",
                ..
            })
        ));

        // 5. revokeCapability -> exactly 1 DbPool::write, replay rejected.
        state.db.reset_write_count();
        let rev_headers = mint_owner_headers("com.atproto.space.revokeCapability", "jti-rev-1");
        let rev_body = serde_json::to_vec(&json!({
            "space": space,
            "capPubkeyHex": cap_hex,
        }))
        .unwrap();
        let resp = revoke_capability_inner(&state, &rev_headers, &rev_body)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(state.db.write_count(), 1);
        let replay = revoke_capability_inner(&state, &rev_headers, &rev_body).await;
        assert!(matches!(
            replay,
            Err(SpacesdError::Http {
                status: StatusCode::UNAUTHORIZED,
                code: "InvalidToken",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn list_records_enforces_byte_budget_and_paginates_multi_megabyte_results() {
        let state = SpacesdState::new("did:web:test.example", SpacesdDb::Memory).unwrap();
        let space =
            "at:space/did:plc:alice00000000000000000000/blue.catbird.partridge.conversation/conv-budget";
        let alice = "did:plc:alice00000000000000000000";
        let collection = "blue.catbird.partridge.batch";

        // Insert 5 records of ~950 KiB each (~4.75 MiB total > 4 MiB byte budget).
        let payload = "a".repeat(950 * 1024);
        let mut expected_rkeys = Vec::new();
        let mut expected_cids = Vec::new();
        {
            let mut db = state.db.writer_lock();
            for i in 1..=5u64 {
                let rkey = format!("3l2aaaaaaaaa{i}");
                let (record_json, cid) = validate_and_cid_record(
                    RawValue::from_string(json!({ "seq": i, "pad": payload }).to_string()).unwrap(),
                )
                .unwrap();
                expected_rkeys.push(rkey.clone());
                expected_cids.push(cid.to_string());
                let tx = db
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .unwrap();
                apply_materialized_record_mutation(
                    &tx,
                    space,
                    alice,
                    collection,
                    &rkey,
                    (1_700_000_000 + i) as i64,
                    1_700_000_000 + i,
                    None,
                    RecordMutation::Put { record_json, cid },
                )
                .unwrap();
                tx.commit().unwrap();
            }
        }

        let now = now_unix_u64();
        let eph = SigningKeyPair::generate_p256().unwrap();
        let kid = eph.did_key().unwrap();
        let iss_did = Did::parse(&state.service_did).unwrap();
        let space_ref = SpaceRef::parse(space).unwrap();
        let cred = mint_credential_token(
            &state.signing_key,
            &iss_did,
            &space_ref,
            &kid,
            now as i64,
            (now + 300) as i64,
            Some("unit-budget-cred"),
            Some("#atproto"),
        )
        .unwrap();
        state
            .record_credential_binding("unit-budget-cred", space, None, now + 300, now)
            .await
            .unwrap();

        // Forward pagination with limit=1000 must split across multiple pages due to byte budget.
        let mut got_rkeys = Vec::new();
        let mut got_cids = Vec::new();
        let mut pages = 0usize;
        let mut cursor: Option<String> = None;
        loop {
            let mut headers = HeaderMap::new();
            petrel_spaces::sign_credential_request_minimal(&cred, &eph, &state.service_did)
                .unwrap()
                .apply_to_header_map(&mut headers)
                .unwrap();
            let mut q = BTreeMap::new();
            q.insert("space".into(), space.into());
            q.insert("repo".into(), alice.into());
            q.insert("limit".into(), "1000".into());
            if let Some(c) = &cursor {
                q.insert("cursor".into(), c.clone());
            }
            let resp = list_records_inner(&state, &headers, &q).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let raw_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert!(
                raw_bytes.len() <= MAX_LIST_RECORDS_RESPONSE_BYTES + 1024,
                "page exceeded response byte budget: {} bytes",
                raw_bytes.len()
            );
            let body: Value = serde_json::from_slice(&raw_bytes).unwrap();
            let recs = body["records"].as_array().unwrap();
            assert!(!recs.is_empty());
            for rec in recs {
                got_rkeys.push(rec["rkey"].as_str().unwrap().to_string());
                got_cids.push(rec["cid"].as_str().unwrap().to_string());
                assert_eq!(rec["value"]["pad"].as_str().unwrap().len(), 950 * 1024);
            }
            pages += 1;
            cursor = body["cursor"].as_str().map(str::to_string);
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(pages, 2, "5 x ~950 KiB records should split into 2 pages");
        assert_eq!(got_rkeys, expected_rkeys);
        assert_eq!(got_cids, expected_cids);

        // Reverse pagination with limit=1000 must also split cleanly and preserve descending order.
        let mut got_rev_rkeys = Vec::new();
        let mut rev_pages = 0usize;
        let mut rev_cursor: Option<String> = None;
        loop {
            let mut headers = HeaderMap::new();
            petrel_spaces::sign_credential_request_minimal(&cred, &eph, &state.service_did)
                .unwrap()
                .apply_to_header_map(&mut headers)
                .unwrap();
            let mut q = BTreeMap::new();
            q.insert("space".into(), space.into());
            q.insert("repo".into(), alice.into());
            q.insert("limit".into(), "1000".into());
            q.insert("reverse".into(), "true".into());
            if let Some(c) = &rev_cursor {
                q.insert("cursor".into(), c.clone());
            }
            let resp = list_records_inner(&state, &headers, &q).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body: Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap())
                    .unwrap();
            for rec in body["records"].as_array().unwrap() {
                got_rev_rkeys.push(rec["rkey"].as_str().unwrap().to_string());
            }
            rev_pages += 1;
            rev_cursor = body["cursor"].as_str().map(str::to_string);
            if rev_cursor.is_none() {
                break;
            }
        }
        assert_eq!(rev_pages, 2);
        let mut expected_rev = expected_rkeys.clone();
        expected_rev.reverse();
        assert_eq!(got_rev_rkeys, expected_rev);

        // excludeValues=true skips record_json so all 5 records fit in a single page with no cursor.
        let mut headers = HeaderMap::new();
        petrel_spaces::sign_credential_request_minimal(&cred, &eph, &state.service_did)
            .unwrap()
            .apply_to_header_map(&mut headers)
            .unwrap();
        let mut q = BTreeMap::new();
        q.insert("space".into(), space.into());
        q.insert("repo".into(), alice.into());
        q.insert("limit".into(), "1000".into());
        q.insert("excludeValues".into(), "true".into());
        let resp = list_records_inner(&state, &headers, &q).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert!(body.get("cursor").is_none());
        let recs = body["records"].as_array().unwrap();
        assert_eq!(recs.len(), 5);
        for rec in recs {
            assert!(rec.get("value").is_none());
        }
    }

    #[tokio::test]
    async fn list_records_single_max_size_record_makes_forward_progress() {
        let state = SpacesdState::new("did:web:test.example", SpacesdDb::Memory).unwrap();
        let space =
            "at:space/did:plc:alice00000000000000000000/blue.catbird.partridge.conversation/conv-maxrec";
        let alice = "did:plc:alice00000000000000000000";
        let collection = "blue.catbird.partridge.batch";

        // Build two records right at MAX_RECORD_BYTES (~1 MiB).
        let pad_len = MAX_RECORD_BYTES - 32;
        let pad = "b".repeat(pad_len);
        {
            let mut db = state.db.writer_lock();
            for i in 1..=2u64 {
                let rkey = format!("3l2bbbbbbbbb{i}");
                let (record_json, cid) = validate_and_cid_record(
                    RawValue::from_string(json!({ "seq": i, "p": pad }).to_string()).unwrap(),
                )
                .unwrap();
                assert!(record_json.len() <= MAX_RECORD_BYTES);
                assert!(record_json.len() > MAX_RECORD_BYTES - 64);
                let tx = db
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .unwrap();
                apply_materialized_record_mutation(
                    &tx,
                    space,
                    alice,
                    collection,
                    &rkey,
                    (1_700_000_000 + i) as i64,
                    1_700_000_000 + i,
                    None,
                    RecordMutation::Put { record_json, cid },
                )
                .unwrap();
                tx.commit().unwrap();
            }
        }

        // Even with a budget smaller than a single 1 MiB record, the first row is always returned
        // with has_more=true so pagination makes forward progress without stalling.
        let page1 = state
            .db
            .read({
                let space = space.to_string();
                let alice = alice.to_string();
                move |db| {
                    query_list_records_page_with_budget(
                        db,
                        &space,
                        &alice,
                        None,
                        None,
                        false,
                        false,
                        10,
                        512 * 1024,
                    )
                }
            })
            .await
            .unwrap();
        assert_eq!(page1.rows.len(), 1);
        assert_eq!(page1.rows[0].rkey, "3l2bbbbbbbbb1");
        assert!(page1.has_more);

        let cursor_col = page1.rows[0].collection.clone();
        let cursor_rkey = page1.rows[0].rkey.clone();
        let page2 = state
            .db
            .read({
                let space = space.to_string();
                let alice = alice.to_string();
                move |db| {
                    query_list_records_page_with_budget(
                        db,
                        &space,
                        &alice,
                        None,
                        Some((cursor_col.as_str(), cursor_rkey.as_str())),
                        false,
                        false,
                        10,
                        512 * 1024,
                    )
                }
            })
            .await
            .unwrap();
        assert_eq!(page2.rows.len(), 1);
        assert_eq!(page2.rows[0].rkey, "3l2bbbbbbbbb2");
        assert!(!page2.has_more);
    }

    #[tokio::test]
    async fn list_records_rejects_corrupt_stored_json_when_values_included() {
        let state = SpacesdState::new("did:web:test.example", SpacesdDb::Memory).unwrap();
        let space =
            "at:space/did:plc:alice00000000000000000000/blue.catbird.partridge.conversation/conv-corrupt";
        let alice = "did:plc:alice00000000000000000000";

        let (record_json, cid) = validate_and_cid_record(
            RawValue::from_string(json!({"msg": "ok"}).to_string()).unwrap(),
        )
        .unwrap();
        {
            let mut db = state.db.writer_lock();
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            apply_materialized_record_mutation(
                &tx,
                space,
                alice,
                "blue.catbird.partridge.batch",
                "3l2ccccccccc1",
                1_700_000_001,
                1_700_000_001,
                None,
                RecordMutation::Put { record_json, cid },
            )
            .unwrap();
            tx.commit().unwrap();
            db.execute(
                "UPDATE space_records SET record_json = 'NOT_VALID_JSON{{{' WHERE rkey = '3l2ccccccccc1'",
                [],
            )
            .unwrap();
        }

        let now = now_unix_u64();
        let eph = SigningKeyPair::generate_p256().unwrap();
        let kid = eph.did_key().unwrap();
        let iss_did = Did::parse(&state.service_did).unwrap();
        let space_ref = SpaceRef::parse(space).unwrap();
        let cred = mint_credential_token(
            &state.signing_key,
            &iss_did,
            &space_ref,
            &kid,
            now as i64,
            (now + 300) as i64,
            Some("unit-corrupt-cred"),
            Some("#atproto"),
        )
        .unwrap();
        state
            .record_credential_binding("unit-corrupt-cred", space, None, now + 300, now)
            .await
            .unwrap();

        let mut headers = HeaderMap::new();
        petrel_spaces::sign_credential_request_minimal(&cred, &eph, &state.service_did)
            .unwrap()
            .apply_to_header_map(&mut headers)
            .unwrap();
        let mut q = BTreeMap::new();
        q.insert("space".into(), space.into());
        q.insert("repo".into(), alice.into());
        let err = list_records_inner(&state, &headers, &q)
            .await
            .expect_err("corrupt stored JSON must fail when excludeValues=false");
        assert!(
            matches!(err, SpacesdError::Internal(ref msg) if msg.contains("stored record JSON invalid")),
            "expected Internal stored record JSON invalid error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn jti_consumption_contract_matches_main_across_validation_errors_and_replay_precedence()
    {
        use ed25519_dalek::{Signer as _, SigningKey};

        let state = SpacesdState::new("did:web:jti-compat.example", SpacesdDb::Memory).unwrap();
        let alice = "did:plc:alice00000000000000000000";
        let bob = "did:plc:bob0000000000000000000000";
        let owner_sk = SigningKey::from_bytes(&[0x61; 32]);
        state.register_owner_ed25519_key(alice, owner_sk.verifying_key());
        let alice_space = format!("at:space/{alice}/blue.catbird.partridge.conversation/conv-jti");
        let bob_space = format!("at:space/{bob}/blue.catbird.partridge.conversation/conv-jti");
        let (_, cap_pk) =
            crate::capability::derive_space_read_capability_keypair(&[0x63; 32], "conv-jti", 1);
        let valid_cap_hex = hex::encode(cap_pk);

        let mint_owner_headers = |lxm: &str, jti: &str| {
            let now = now_unix_i64();
            let hdr = BASE64URL
                .encode(serde_json::to_vec(&json!({ "alg": "EdDSA", "typ": "at+jwt" })).unwrap());
            let claims = BASE64URL.encode(
                serde_json::to_vec(&json!({
                    "iss": alice,
                    "aud": &state.service_did,
                    "lxm": lxm,
                    "iat": now,
                    "exp": now + 60,
                    "jti": jti,
                }))
                .unwrap(),
            );
            let signing_input = format!("{hdr}.{claims}");
            let sig = owner_sk.sign(signing_input.as_bytes()).to_bytes();
            let jwt = format!("{signing_input}.{}", BASE64URL.encode(sig));
            let mut h = HeaderMap::new();
            h.insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {jwt}")).unwrap(),
            );
            h
        };

        let assert_replayed_owner_jti = |err: SpacesdError, ctx: &str| {
            assert!(
                matches!(
                    err,
                    SpacesdError::Http {
                        status: StatusCode::UNAUTHORIZED,
                        code: "InvalidToken",
                        ..
                    }
                ),
                "{ctx}: expected 401 InvalidToken on replay, got {err:?}"
            );
        };

        // 1. registerCapability: invalid JSON consumes JTI; replay with valid body gets 401,
        //    and replay with invalid body ALSO gets 401 before body validation.
        let reg_bad_json_hdrs =
            mint_owner_headers("com.atproto.space.registerCapability", "jti-reg-bad-json");
        let err = register_capability_inner(&state, &reg_bad_json_hdrs, b"{not-json")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SpacesdError::Http {
                status: StatusCode::BAD_REQUEST,
                code: "InvalidRequest",
                ..
            }
        ));
        let valid_reg_body = serde_json::to_vec(&json!({
            "space": alice_space,
            "capPubkeyHex": valid_cap_hex,
        }))
        .unwrap();
        assert_replayed_owner_jti(
            register_capability_inner(&state, &reg_bad_json_hdrs, &valid_reg_body)
                .await
                .unwrap_err(),
            "registerCapability replay with valid body after bad JSON",
        );
        assert_replayed_owner_jti(
            register_capability_inner(&state, &reg_bad_json_hdrs, b"{not-json")
                .await
                .unwrap_err(),
            "registerCapability replay with invalid body must fail with 401 before 400",
        );

        // 2. registerCapability: wrong Space authority (403) consumes JTI.
        let reg_wrong_auth_hdrs =
            mint_owner_headers("com.atproto.space.registerCapability", "jti-reg-wrong-auth");
        let wrong_auth_body = serde_json::to_vec(&json!({
            "space": bob_space,
            "capPubkeyHex": valid_cap_hex,
        }))
        .unwrap();
        let err = register_capability_inner(&state, &reg_wrong_auth_hdrs, &wrong_auth_body)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SpacesdError::Http {
                status: StatusCode::FORBIDDEN,
                code: "AccountNotAuthorized",
                ..
            }
        ));
        assert_replayed_owner_jti(
            register_capability_inner(&state, &reg_wrong_auth_hdrs, &valid_reg_body)
                .await
                .unwrap_err(),
            "registerCapability replay after 403 wrong authority",
        );

        // 3. revokeCapability: invalid capPubkeyHex (400) and missing capability (404) both consume JTI.
        let rev_bad_hex_hdrs =
            mint_owner_headers("com.atproto.space.revokeCapability", "jti-rev-bad-hex");
        let bad_hex_body = serde_json::to_vec(&json!({
            "space": alice_space,
            "capPubkeyHex": "not-hex",
        }))
        .unwrap();
        let err = revoke_capability_inner(&state, &rev_bad_hex_hdrs, &bad_hex_body)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SpacesdError::Http {
                status: StatusCode::BAD_REQUEST,
                code: "InvalidRequest",
                ..
            }
        ));
        assert_replayed_owner_jti(
            revoke_capability_inner(&state, &rev_bad_hex_hdrs, &valid_reg_body)
                .await
                .unwrap_err(),
            "revokeCapability replay after 400 bad hex",
        );

        let rev_missing_hdrs =
            mint_owner_headers("com.atproto.space.revokeCapability", "jti-rev-missing");
        let err = revoke_capability_inner(&state, &rev_missing_hdrs, &valid_reg_body)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SpacesdError::Http {
                status: StatusCode::NOT_FOUND,
                code: "CapabilityNotFound",
                ..
            }
        ));
        assert_replayed_owner_jti(
            revoke_capability_inner(&state, &rev_missing_hdrs, &valid_reg_body)
                .await
                .unwrap_err(),
            "revokeCapability replay after 404 CapabilityNotFound",
        );

        // 4. putRecord: invalid NSID (400) and wrong repo (403) both consume JTI;
        //    replayed JTI with invalid body returns 401 before 400.
        let put_bad_nsid_hdrs =
            mint_owner_headers("com.atproto.space.putRecord", "jti-put-bad-nsid");
        let bad_nsid_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": alice_space,
                "repo": alice,
                "collection": "com.atproto.space.reserved",
                "rkey": "rec-1",
                "record": { "hello": "world" },
            }))
            .unwrap(),
        );
        let err = put_record_inner(&state, &put_bad_nsid_hdrs, bad_nsid_body.clone())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SpacesdError::Http {
                status: StatusCode::BAD_REQUEST,
                code: "InvalidRequest",
                ..
            }
        ));
        let valid_put_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": alice_space,
                "repo": alice,
                "collection": "blue.catbird.partridge.batch",
                "rkey": "rec-1",
                "record": { "$type": "blue.catbird.partridge.batch", "seq": 1 },
            }))
            .unwrap(),
        );
        assert_replayed_owner_jti(
            put_record_inner(&state, &put_bad_nsid_hdrs, valid_put_body)
                .await
                .unwrap_err(),
            "putRecord replay with valid body after 400 bad NSID",
        );
        assert_replayed_owner_jti(
            put_record_inner(&state, &put_bad_nsid_hdrs, bad_nsid_body)
                .await
                .unwrap_err(),
            "putRecord replay with invalid body must fail with 401 before 400",
        );

        // 5. deleteRecord: wrong authority (403) consumes JTI; replay returns 401 before 403.
        let del_wrong_auth_hdrs =
            mint_owner_headers("com.atproto.space.deleteRecord", "jti-del-wrong-auth");
        let del_wrong_auth_body = serde_json::to_vec(&json!({
            "space": bob_space,
            "repo": alice,
            "collection": "blue.catbird.partridge.batch",
            "rkey": "rec-1",
        }))
        .unwrap();
        let err = delete_record_inner(&state, &del_wrong_auth_hdrs, &del_wrong_auth_body)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SpacesdError::Http {
                status: StatusCode::FORBIDDEN,
                code: "AccountNotAuthorized",
                ..
            }
        ));
        assert_replayed_owner_jti(
            delete_record_inner(&state, &del_wrong_auth_hdrs, &del_wrong_auth_body)
                .await
                .unwrap_err(),
            "deleteRecord replay with wrong authority must fail with 401 before 403",
        );
    }

    #[tokio::test]
    async fn jti_consumption_contract_matches_main_on_transaction_rollback_paths() {
        use crate::capability::{
            derive_space_read_capability_keypair, mint_space_read_cap_jwt, SpaceReadCapClaims,
        };
        use ed25519_dalek::{Signer as _, SigningKey};
        use p256::elliptic_curve::Generate;
        use p256::SecretKey as P256SecretKey;

        let state = SpacesdState::new("did:web:jti-rollback.example", SpacesdDb::Memory).unwrap();
        let alice = "did:plc:alice00000000000000000000";
        let owner_sk = SigningKey::from_bytes(&[0x62; 32]);
        state.register_owner_ed25519_key(alice, owner_sk.verifying_key());
        let space = format!("at:space/{alice}/blue.catbird.partridge.conversation/conv-rb");

        let mint_owner_headers = |lxm: &str, jti: &str| {
            let now = now_unix_i64();
            let hdr = BASE64URL
                .encode(serde_json::to_vec(&json!({ "alg": "EdDSA", "typ": "at+jwt" })).unwrap());
            let claims = BASE64URL.encode(
                serde_json::to_vec(&json!({
                    "iss": alice,
                    "aud": &state.service_did,
                    "lxm": lxm,
                    "iat": now,
                    "exp": now + 60,
                    "jti": jti,
                }))
                .unwrap(),
            );
            let signing_input = format!("{hdr}.{claims}");
            let sig = owner_sk.sign(signing_input.as_bytes()).to_bytes();
            let jwt = format!("{signing_input}.{}", BASE64URL.encode(sig));
            let mut h = HeaderMap::new();
            h.insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {jwt}")).unwrap(),
            );
            h
        };

        // Seed an initial record at explicit rev `3l2aaaaaaaaa5`.
        let seed_hdrs = mint_owner_headers("com.atproto.space.putRecord", "jti-rb-seed");
        let seed_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": space,
                "repo": alice,
                "collection": "blue.catbird.partridge.batch",
                "rkey": "rec-1",
                "rev": "3l2aaaaaaaaa5",
                "record": { "$type": "blue.catbird.partridge.batch", "seq": 1 },
            }))
            .unwrap(),
        );
        let resp = put_record_inner(&state, &seed_hdrs, seed_body)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 1. putRecord FutureRev (non-monotonic explicit rev): mutation rejected, record unchanged,
        //    and JTI MUST remain consumed.
        let future_rev_put_hdrs =
            mint_owner_headers("com.atproto.space.putRecord", "jti-rb-put-future-rev");
        let future_rev_put_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": space,
                "repo": alice,
                "collection": "blue.catbird.partridge.batch",
                "rkey": "rec-1",
                "rev": "3l2aaaaaaaaa4",
                "record": { "$type": "blue.catbird.partridge.batch", "seq": 999 },
            }))
            .unwrap(),
        );
        let err = put_record_inner(&state, &future_rev_put_hdrs, future_rev_put_body)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SpacesdError::Http {
                status: StatusCode::BAD_REQUEST,
                code: "FutureRev",
                ..
            }
        ));
        let valid_put_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": space,
                "repo": alice,
                "collection": "blue.catbird.partridge.batch",
                "rkey": "rec-1",
                "rev": "3l2aaaaaaaaa6",
                "record": { "$type": "blue.catbird.partridge.batch", "seq": 2 },
            }))
            .unwrap(),
        );
        let replay = put_record_inner(&state, &future_rev_put_hdrs, valid_put_body.clone())
            .await
            .unwrap_err();
        assert!(matches!(
            replay,
            SpacesdError::Http {
                status: StatusCode::UNAUTHORIZED,
                code: "InvalidToken",
                ..
            }
        ));

        // 2. deleteRecord FutureRev: record stays live (deleted = 0), JTI stays consumed.
        let future_rev_del_hdrs =
            mint_owner_headers("com.atproto.space.deleteRecord", "jti-rb-del-future-rev");
        let future_rev_del_body = serde_json::to_vec(&json!({
            "space": space,
            "repo": alice,
            "collection": "blue.catbird.partridge.batch",
            "rkey": "rec-1",
            "rev": "3l2aaaaaaaaa5",
        }))
        .unwrap();
        let err = delete_record_inner(&state, &future_rev_del_hdrs, &future_rev_del_body)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SpacesdError::Http {
                status: StatusCode::BAD_REQUEST,
                code: "FutureRev",
                ..
            }
        ));
        {
            let db = state.db.writer_lock();
            let (deleted, rev): (i64, String) = db
                .query_row(
                    "SELECT deleted, rev FROM space_records
                      WHERE space_uri = ?1 AND writer_did = ?2 AND rkey = 'rec-1'",
                    params![space, alice],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(deleted, 0, "failed deleteRecord must not delete the record");
            assert_eq!(rev, "3l2aaaaaaaaa5");
        }
        let replay = delete_record_inner(&state, &future_rev_del_hdrs, &future_rev_del_body)
            .await
            .unwrap_err();
        assert!(matches!(
            replay,
            SpacesdError::Http {
                status: StatusCode::UNAUTHORIZED,
                code: "InvalidToken",
                ..
            }
        ));

        // 3. Mid-transaction mutation error AFTER partial writes to space_records & space_writers:
        //    corrupt space_inventory_state.lthash_state so apply_materialized_record_mutation fails
        //    after updating space_records and space_writers. The nested SAVEPOINT must roll back
        //    both table mutations while the outer transaction commits the consumed JTI.
        let saved_inv_state: Vec<u8> = {
            let db = state.db.writer_lock();
            let orig: Vec<u8> = db
                .query_row(
                    "SELECT lthash_state FROM space_inventory_state WHERE space_uri = ?1",
                    params![space],
                    |r| r.get(0),
                )
                .unwrap();
            db.execute(
                "UPDATE space_inventory_state SET lthash_state = X'deadbeef' WHERE space_uri = ?1",
                params![space],
            )
            .unwrap();
            orig
        };
        let mid_tx_fail_hdrs =
            mint_owner_headers("com.atproto.space.putRecord", "jti-rb-mid-tx-fail");
        let err = put_record_inner(&state, &mid_tx_fail_hdrs, valid_put_body.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(err, SpacesdError::Internal(ref msg) if msg.contains("invalid inventory LtHash state")),
            "expected internal inventory LtHash error, got {err:?}"
        );
        {
            let db = state.db.writer_lock();
            let rec_rev: String = db
                .query_row(
                    "SELECT rev FROM space_records
                      WHERE space_uri = ?1 AND writer_did = ?2 AND rkey = 'rec-1'",
                    params![space, alice],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                rec_rev, "3l2aaaaaaaaa5",
                "SAVEPOINT rollback must undo space_records update"
            );
            let writer_rev: String = db
                .query_row(
                    "SELECT latest_rev FROM space_writers
                      WHERE space_uri = ?1 AND writer_did = ?2",
                    params![space, alice],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                writer_rev, "3l2aaaaaaaaa5",
                "SAVEPOINT rollback must undo space_writers update"
            );
            let jti_count: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM space_used_jtis WHERE jti = 'jti-rb-mid-tx-fail'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                jti_count, 1,
                "outer transaction must still commit consumed JTI after SAVEPOINT rollback"
            );
            // Restore valid inventory state and verify replay is rejected as 401.
            db.execute(
                "UPDATE space_inventory_state SET lthash_state = ?1 WHERE space_uri = ?2",
                params![saved_inv_state, space],
            )
            .unwrap();
        }
        let replay = put_record_inner(&state, &mid_tx_fail_hdrs, valid_put_body)
            .await
            .unwrap_err();
        assert!(matches!(
            replay,
            SpacesdError::Http {
                status: StatusCode::UNAUTHORIZED,
                code: "InvalidToken",
                ..
            }
        ));

        // 4. authorizeSpaceSync rollback path:
        //    register a capability, then force record_credential_binding_in_tx to abort via a
        //    SQLite trigger. The binding must not persist, while the capability JTI MUST remain
        //    consumed so replaying the capability JWT after clearing the trigger returns 401.
        let (cap_sk, cap_pk) = derive_space_read_capability_keypair(&[0x79; 32], "conv-rb", 1);
        let cap_hex = hex::encode(cap_pk);
        let reg_hdrs = mint_owner_headers("com.atproto.space.registerCapability", "jti-rb-cap-reg");
        let reg_body = serde_json::to_vec(&json!({
            "space": space,
            "capPubkeyHex": cap_hex,
        }))
        .unwrap();
        register_capability_inner(&state, &reg_hdrs, &reg_body)
            .await
            .unwrap();

        {
            let db = state.db.writer_lock();
            db.execute_batch(
                "CREATE TRIGGER fail_binding_insert
                 BEFORE INSERT ON space_credential_bindings
                 BEGIN
                     SELECT RAISE(ABORT, 'simulated binding failure');
                 END;",
            )
            .unwrap();
        }
        let eph = P256SecretKey::generate();
        let cred_key = encode_p256_did_key(eph.public_key().to_sec1_point(true).as_bytes())
            .expect("encode P-256 did:key");
        let now = now_unix_i64();
        let cap_jwt = mint_space_read_cap_jwt(
            &cap_sk,
            &SpaceReadCapClaims {
                iss: "did:plc:bob0000000000000000000000".into(),
                aud: state.service_did.clone(),
                sub: space.clone(),
                jti: "jti-rb-cap-auth".into(),
                iat: now,
                exp: now + 60,
            },
        )
        .unwrap();
        let auth_body = serde_json::to_vec(&json!({
            "space": space,
            "credentialKey": cred_key,
            "capabilityProof": cap_jwt,
        }))
        .unwrap();
        let err = authorize_space_sync_inner(&state, &HeaderMap::new(), &auth_body)
            .await
            .unwrap_err();
        assert!(
            matches!(err, SpacesdError::Sqlite(_)),
            "expected SQLite error from simulated binding failure, got {err:?}"
        );
        {
            let db = state.db.writer_lock();
            db.execute_batch("DROP TRIGGER fail_binding_insert;")
                .unwrap();
            let binding_count: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM space_credential_bindings WHERE space_uri = ?1",
                    params![space],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(binding_count, 0, "aborted binding must not be persisted");
            let jti_count: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM space_used_jtis WHERE jti = 'jti-rb-cap-auth'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                jti_count, 1,
                "capability JTI must remain consumed when binding insert rolls back"
            );
        }
        let replay = authorize_space_sync_inner(&state, &HeaderMap::new(), &auth_body)
            .await
            .unwrap_err();
        assert!(matches!(
            replay,
            SpacesdError::Http {
                status: StatusCode::UNAUTHORIZED,
                code: "InvalidDelegationToken",
                ..
            }
        ));
    }

    #[test]
    fn validate_and_cid_record_rejects_non_object_and_oversized_and_accepts_whitespace() {
        for raw in ["[1, 2, 3]", "\"hello\"", "42", "true", "null", "  [1]  "] {
            let err = validate_and_cid_record(RawValue::from_string(raw.to_string()).unwrap())
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    SpacesdError::Http {
                        status: StatusCode::BAD_REQUEST,
                        code: "InvalidRequest",
                        ref message,
                    } if message == "record must be a JSON object"
                ),
                "expected InvalidRequest for non-object `{raw}`, got {err:?}"
            );
        }

        // Oversized raw JSON object (> MAX_RECORD_BYTES) must be rejected before IPLD parsing.
        let prefix = r#"{"p":""#;
        let suffix = r#""}"#;
        let oversized = format!(
            "{prefix}{}{suffix}",
            "x".repeat(MAX_RECORD_BYTES - prefix.len() - suffix.len() + 1)
        );
        assert_eq!(oversized.len(), MAX_RECORD_BYTES + 1);
        let err = validate_and_cid_record(RawValue::from_string(oversized).unwrap()).unwrap_err();
        assert!(
            matches!(
                err,
                SpacesdError::Http {
                    status: StatusCode::BAD_REQUEST,
                    code: "InvalidRequest",
                    ref message,
                } if message.contains(&MAX_RECORD_BYTES.to_string())
            ),
            "expected oversized InvalidRequest, got {err:?}"
        );

        // Whitespace-padded JSON object produces the exact same CID as compact JSON.
        let compact = r#"{"msg":"hello","seq":1}"#;
        let padded = "  \n\t { \"msg\": \"hello\", \"seq\": 1 } \r\n ";
        let (compact_json, compact_cid) =
            validate_and_cid_record(RawValue::from_string(compact.to_string()).unwrap()).unwrap();
        let (padded_json, padded_cid) =
            validate_and_cid_record(RawValue::from_string(padded.to_string()).unwrap()).unwrap();
        assert_eq!(compact_json, compact);
        assert_eq!(padded_json, padded.trim());
        assert_eq!(padded_cid, compact_cid);
    }

    #[tokio::test]
    async fn put_and_get_record_raw_value_edge_cases_and_json_parity() {
        use axum::body::to_bytes;
        use ed25519_dalek::{Signer as _, SigningKey};

        let state = SpacesdState::new("did:web:rawvalue.example", SpacesdDb::Memory).unwrap();
        let alice = "did:plc:alice00000000000000000000";
        let owner_sk = SigningKey::from_bytes(&[0x66; 32]);
        state.register_owner_ed25519_key(alice, owner_sk.verifying_key());
        let space = format!("at:space/{alice}/blue.catbird.partridge.conversation/conv-raw");
        let collection = "blue.catbird.partridge.batch";

        let mint_owner_headers = |lxm: &str, jti: &str| {
            let now = now_unix_i64();
            let hdr = BASE64URL
                .encode(serde_json::to_vec(&json!({ "alg": "EdDSA", "typ": "at+jwt" })).unwrap());
            let claims = BASE64URL.encode(
                serde_json::to_vec(&json!({
                    "iss": alice,
                    "aud": &state.service_did,
                    "lxm": lxm,
                    "iat": now,
                    "exp": now + 60,
                    "jti": jti,
                }))
                .unwrap(),
            );
            let signing_input = format!("{hdr}.{claims}");
            let sig = owner_sk.sign(signing_input.as_bytes()).to_bytes();
            let jwt = format!("{signing_input}.{}", BASE64URL.encode(sig));
            let mut h = HeaderMap::new();
            h.insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {jwt}")).unwrap(),
            );
            h
        };

        // 1. Non-object record rejected with 400 InvalidRequest and still consumes owner JTI.
        let non_obj_hdrs = mint_owner_headers("com.atproto.space.putRecord", "jti-raw-non-obj");
        let non_obj_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": space,
                "repo": alice,
                "collection": collection,
                "rkey": "rec-non-obj",
                "record": ["not", "an", "object"],
            }))
            .unwrap(),
        );
        let err = put_record_inner(&state, &non_obj_hdrs, non_obj_body.clone())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SpacesdError::Http {
                status: StatusCode::BAD_REQUEST,
                code: "InvalidRequest",
                ..
            }
        ));
        let replay = put_record_inner(&state, &non_obj_hdrs, non_obj_body)
            .await
            .unwrap_err();
        assert!(matches!(
            replay,
            SpacesdError::Http {
                status: StatusCode::UNAUTHORIZED,
                code: "InvalidToken",
                ..
            }
        ));

        // 2. Oversized raw JSON record rejected with 400 InvalidRequest.
        let oversize_hdrs = mint_owner_headers("com.atproto.space.putRecord", "jti-raw-oversize");
        let oversize_body = Bytes::from(format!(
            r#"{{"space":"{space}","repo":"{alice}","collection":"{collection}","rkey":"rec-big","record":{{"p":"{}"}}}}"#,
            "a".repeat(MAX_RECORD_BYTES)
        ));
        let err = put_record_inner(&state, &oversize_hdrs, oversize_body)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SpacesdError::Http {
                status: StatusCode::BAD_REQUEST,
                code: "InvalidRequest",
                ..
            }
        ));

        // 3. Whitespace-padded record accepted and round-trips with exact JSON parity via getRecord.
        let padded_hdrs = mint_owner_headers("com.atproto.space.putRecord", "jti-raw-padded");
        let padded_body = Bytes::from(format!(
            r#"{{"space":"{space}","repo":"{alice}","collection":"{collection}","rkey":"rec-padded","record":   {{ "$type": "{collection}", "nested": {{ "k": "v" }}, "seq": 7 }}   }}"#
        ));
        let put_resp = put_record_inner(&state, &padded_hdrs, padded_body)
            .await
            .unwrap();
        assert_eq!(put_resp.status(), StatusCode::OK);
        let put_json: Value =
            serde_json::from_slice(&to_bytes(put_resp.into_body(), usize::MAX).await.unwrap())
                .unwrap();

        let (_, expected_cid) = validate_and_cid_record(
            RawValue::from_string(
                json!({ "$type": collection, "nested": { "k": "v" }, "seq": 7 }).to_string(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(put_json["cid"], expected_cid.to_string());

        // Mint a read credential and fetch the record via get_record_inner.
        let now = now_unix_u64();
        let eph = SigningKeyPair::generate_p256().unwrap();
        let cred_key = eph.did_key().unwrap();
        let iss_did = Did::parse(&state.service_did).unwrap();
        let space_ref = SpaceRef::parse(&space).unwrap();
        let cred = mint_credential_token(
            &state.signing_key,
            &iss_did,
            &space_ref,
            &cred_key,
            now as i64,
            (now + 300) as i64,
            Some("rawvalue-cred-1"),
            Some("#atproto"),
        )
        .unwrap();
        state
            .record_credential_binding("rawvalue-cred-1", &space, None, now + 300, now)
            .await
            .unwrap();
        let mut read_hdrs = HeaderMap::new();
        sign_credential_request_minimal(&cred, &eph, &state.service_did)
            .unwrap()
            .apply_to_header_map(&mut read_hdrs)
            .unwrap();
        let mut q = BTreeMap::new();
        q.insert("space".into(), space.clone());
        q.insert("repo".into(), alice.into());
        q.insert("collection".into(), collection.into());
        q.insert("rkey".into(), "rec-padded".into());

        let get_resp = get_record_inner(&state, &read_hdrs, &q).await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let get_json: Value =
            serde_json::from_slice(&to_bytes(get_resp.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        let obj = get_json.as_object().unwrap();
        assert_eq!(
            obj.len(),
            4,
            "getRecord must emit exactly uri, cid, value, rev"
        );
        assert_eq!(get_json["uri"], put_json["uri"]);
        assert_eq!(get_json["cid"], put_json["cid"]);
        assert_eq!(get_json["rev"], put_json["rev"]);
        assert_eq!(
            get_json["value"],
            json!({ "$type": collection, "nested": { "k": "v" }, "seq": 7 })
        );
    }

    #[tokio::test]
    async fn write_path_monotonic_tid_rollover_max_and_legacy_head_rejection() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
        use base64::Engine as _;
        use ed25519_dalek::{Signer as _, SigningKey};

        let state = SpacesdState::new("did:web:tid-bounds.example", SpacesdDb::Memory).unwrap();
        let alice = "did:plc:alice00000000000000000000";
        let owner_sk = SigningKey::from_bytes(&[0x73; 32]);
        state.register_owner_ed25519_key(alice, owner_sk.verifying_key());
        let collection = "blue.catbird.partridge.batch";

        let mint_owner_headers = |lxm: &str, jti: &str| {
            let now = now_unix_i64();
            let hdr = BASE64URL
                .encode(serde_json::to_vec(&json!({ "alg": "EdDSA", "typ": "at+jwt" })).unwrap());
            let claims = BASE64URL.encode(
                serde_json::to_vec(&json!({
                    "iss": alice,
                    "aud": &state.service_did,
                    "lxm": lxm,
                    "iat": now,
                    "exp": now + 60,
                    "jti": jti,
                }))
                .unwrap(),
            );
            let signing_input = format!("{hdr}.{claims}");
            let sig = owner_sk.sign(signing_input.as_bytes()).to_bytes();
            let jwt = format!("{signing_input}.{}", BASE64URL.encode(sig));
            let mut h = HeaderMap::new();
            h.insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {jwt}")).unwrap(),
            );
            h
        };

        let snapshot_state = |space_uri: &str| -> (String, String, i64, i64, i64) {
            let db = state.db.writer_lock();
            let writer_rev: String = db
                .query_row(
                    "SELECT latest_rev FROM space_writers WHERE space_uri = ?1 AND writer_did = ?2",
                    params![space_uri, alice],
                    |r| r.get(0),
                )
                .unwrap();
            let inv_rev: String = db
                .query_row(
                    "SELECT latest_rev FROM space_inventory_state WHERE space_uri = ?1",
                    params![space_uri],
                    |r| r.get(0),
                )
                .unwrap();
            let live_count: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM space_records WHERE space_uri = ?1 AND writer_did = ?2 AND deleted = 0",
                    params![space_uri, alice],
                    |r| r.get(0),
                )
                .unwrap();
            let account_usage: i64 = db
                .query_row(
                    "SELECT stored_bytes FROM space_account_usage WHERE owner_did = ?1",
                    params![alice],
                    |r| r.get(0),
                )
                .unwrap();
            let total_usage: i64 = db
                .query_row("SELECT stored_bytes FROM space_total_usage", [], |r| {
                    r.get(0)
                })
                .unwrap();
            (writer_rev, inv_rev, live_count, account_usage, total_usage)
        };

        // 1. Normal clock-ID rollover on the write path: seed a future timestamp at clock_id = 0x3ff
        //    so automatic allocation must roll over into (timestamp_micros + 1, clock_id = 0).
        let rollover_space =
            format!("at:space/{alice}/blue.catbird.partridge.conversation/conv-rollover");
        let future_ts_micros: u64 = (now_unix_u64() + 3_600) * 1_000_000;
        let rollover_seed_rev = crate::db::encode_tid_raw((future_ts_micros << 10) | 0x3ff);
        let expected_rollover_rev = crate::db::encode_tid_raw((future_ts_micros + 1) << 10);

        let seed_hdrs = mint_owner_headers("com.atproto.space.putRecord", "jti-tid-rollover-seed");
        let seed_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": rollover_space,
                "repo": alice,
                "collection": collection,
                "rkey": "rec-1",
                "rev": rollover_seed_rev,
                "record": { "$type": collection, "seq": 1 },
            }))
            .unwrap(),
        );
        let resp = put_record_inner(&state, &seed_hdrs, seed_body)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let auto_hdrs = mint_owner_headers("com.atproto.space.putRecord", "jti-tid-rollover-auto");
        let auto_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": rollover_space,
                "repo": alice,
                "collection": collection,
                "rkey": "rec-2",
                "record": { "$type": collection, "seq": 2 },
            }))
            .unwrap(),
        );
        let resp = put_record_inner(&state, &auto_hdrs, auto_body)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let resp_json: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(resp_json["rev"], expected_rollover_rev);
        let (writer_rev, inv_rev, live_count, _, _) = snapshot_state(&rollover_space);
        assert_eq!(writer_rev, expected_rollover_rev);
        assert_eq!(inv_rev, expected_rollover_rev);
        assert_eq!(live_count, 2);

        // 2. Maximum canonical TID (`bzzzzzzzzzzzz`) followed by automatic allocation must fail
        //    explicitly on both putRecord and deleteRecord, leaving head and usage unchanged.
        let max_space = format!("at:space/{alice}/blue.catbird.partridge.conversation/conv-max");
        let max_rev = "bzzzzzzzzzzzz";
        let max_seed_hdrs = mint_owner_headers("com.atproto.space.putRecord", "jti-tid-max-seed");
        let max_seed_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": max_space,
                "repo": alice,
                "collection": collection,
                "rkey": "rec-max",
                "rev": max_rev,
                "record": { "$type": collection, "seq": 1 },
            }))
            .unwrap(),
        );
        let resp = put_record_inner(&state, &max_seed_hdrs, max_seed_body)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let before_max = snapshot_state(&max_space);
        assert_eq!(before_max.0, max_rev);
        assert_eq!(before_max.1, max_rev);
        assert_eq!(before_max.2, 1);

        let max_put_hdrs = mint_owner_headers("com.atproto.space.putRecord", "jti-tid-max-put");
        let max_put_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": max_space,
                "repo": alice,
                "collection": collection,
                "rkey": "rec-after-max",
                "record": { "$type": collection, "seq": 2, "pad": "extra-bytes-to-detect-usage-drift" },
            }))
            .unwrap(),
        );
        let err = put_record_inner(&state, &max_put_hdrs, max_put_body)
            .await
            .unwrap_err();
        assert!(
            matches!(err, SpacesdError::Internal(ref msg) if msg.contains("maximum rev")),
            "expected maximum rev error on putRecord, got {err:?}"
        );
        assert_eq!(
            snapshot_state(&max_space),
            before_max,
            "rejected putRecord at max TID must leave head, records, and usage unchanged"
        );

        let max_del_hdrs = mint_owner_headers("com.atproto.space.deleteRecord", "jti-tid-max-del");
        let max_del_body = serde_json::to_vec(&json!({
            "space": max_space,
            "repo": alice,
            "collection": collection,
            "rkey": "rec-max",
        }))
        .unwrap();
        let err = delete_record_inner(&state, &max_del_hdrs, &max_del_body)
            .await
            .unwrap_err();
        assert!(
            matches!(err, SpacesdError::Internal(ref msg) if msg.contains("maximum rev")),
            "expected maximum rev error on deleteRecord, got {err:?}"
        );
        assert_eq!(
            snapshot_state(&max_space),
            before_max,
            "rejected deleteRecord at max TID must leave head, records, and usage unchanged"
        );

        // 3. Previously stored legacy noncanonical head outside the canonical 53-bit range must
        //    fail explicitly on automatic allocation instead of falling through and moving
        //    backwards, leaving head and usage unchanged.
        let legacy_space =
            format!("at:space/{alice}/blue.catbird.partridge.conversation/conv-legacy");
        let legacy_seed_hdrs =
            mint_owner_headers("com.atproto.space.putRecord", "jti-tid-legacy-seed");
        let legacy_seed_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": legacy_space,
                "repo": alice,
                "collection": collection,
                "rkey": "rec-legacy",
                "record": { "$type": collection, "seq": 1 },
            }))
            .unwrap(),
        );
        let resp = put_record_inner(&state, &legacy_seed_hdrs, legacy_seed_body)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let legacy_head = "c222222222222";
        {
            let db = state.db.writer_lock();
            db.execute(
                "UPDATE space_writers SET latest_rev = ?1 WHERE space_uri = ?2 AND writer_did = ?3",
                params![legacy_head, legacy_space, alice],
            )
            .unwrap();
            db.execute(
                "UPDATE space_inventory_state SET latest_rev = ?1 WHERE space_uri = ?2",
                params![legacy_head, legacy_space],
            )
            .unwrap();
            db.execute(
                "UPDATE space_records SET rev = ?1 WHERE space_uri = ?2 AND writer_did = ?3",
                params![legacy_head, legacy_space, alice],
            )
            .unwrap();
        }

        let before_legacy = snapshot_state(&legacy_space);
        assert_eq!(before_legacy.0, legacy_head);
        assert_eq!(before_legacy.1, legacy_head);
        assert_eq!(before_legacy.2, 1);

        let legacy_put_hdrs =
            mint_owner_headers("com.atproto.space.putRecord", "jti-tid-legacy-put");
        let legacy_put_body = Bytes::from(
            serde_json::to_vec(&json!({
                "space": legacy_space,
                "repo": alice,
                "collection": collection,
                "rkey": "rec-after-legacy",
                "record": { "$type": collection, "seq": 2, "pad": "extra-bytes-to-detect-usage-drift" },
            }))
            .unwrap(),
        );
        let err = put_record_inner(&state, &legacy_put_hdrs, legacy_put_body)
            .await
            .unwrap_err();
        assert!(
            matches!(err, SpacesdError::Internal(ref msg) if msg.contains("canonical 13-character TID")),
            "expected noncanonical stored head error on putRecord, got {err:?}"
        );
        assert_eq!(
            snapshot_state(&legacy_space),
            before_legacy,
            "rejected putRecord on legacy head must leave head, records, and usage unchanged"
        );

        let legacy_del_hdrs =
            mint_owner_headers("com.atproto.space.deleteRecord", "jti-tid-legacy-del");
        let legacy_del_body = serde_json::to_vec(&json!({
            "space": legacy_space,
            "repo": alice,
            "collection": collection,
            "rkey": "rec-legacy",
        }))
        .unwrap();
        let err = delete_record_inner(&state, &legacy_del_hdrs, &legacy_del_body)
            .await
            .unwrap_err();
        assert!(
            matches!(err, SpacesdError::Internal(ref msg) if msg.contains("canonical 13-character TID")),
            "expected noncanonical stored head error on deleteRecord, got {err:?}"
        );
        assert_eq!(
            snapshot_state(&legacy_space),
            before_legacy,
            "rejected deleteRecord on legacy head must leave head, records, and usage unchanged"
        );
    }
}
