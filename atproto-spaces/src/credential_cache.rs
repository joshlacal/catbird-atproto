//! Ephemeral P-256 Space credential cache (`CredentialCache`).
//!
//! - Exchanges single-use delegation JWTs via `com.atproto.space.authorizeSpaceSync`.
//! - Generates 1 fresh ephemeral `P-256` keypair per minted Space credential.
//! - Verifies the returned `atproto-space-credential+jwt` signature + `iss`/`sub`/`exp`/`cnf.kid`
//!   against the Space authority's DID document BEFORE caching (Gate 7).
//! - Caches up to `min(exp - 30s, iat + 600s)` and evicts immediately on `401` / `CredentialRevoked`.

use crate::did_resolver::SpaceDidResolver;
use crate::http_signature::{sign_credential_request_minimal, SpaceRequestHeaders};
use crate::kem::{encode_p256_did_key, P256SecretKey};
use crate::sync_engine::SpaceTransport;
use crate::tokens::{verify_space_token, SpaceTokenKind};
use crate::{Result, SpaceUri, SpacesError};
use http::{HeaderMap, HeaderValue, Method};
use p256::elliptic_curve::Generate;
use petrel_api::generated::com::atproto::space::authorize_space_sync::{
    Input as AuthorizeSpaceSync, Notify, Output as AuthorizeSpaceSyncOutput,
};
use petrel_core::SpaceRef;
use petrel_core::Uri;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::{Arc, RwLock};

pub const CREDENTIAL_CACHE_MAX_TTL_SECS: u64 = 600;
pub const CREDENTIAL_EXPIRY_SAFETY_MARGIN_SECS: u64 = 30;

#[async_trait::async_trait(?Send)]
pub trait DelegationMinter {
    async fn mint_delegation_token(&self, space_uri: &str, authority_did: &str) -> Result<String>;
}

#[async_trait::async_trait(?Send)]
impl<M: DelegationMinter + ?Sized> DelegationMinter for Rc<M> {
    async fn mint_delegation_token(&self, space_uri: &str, authority_did: &str) -> Result<String> {
        (**self)
            .mint_delegation_token(space_uri, authority_did)
            .await
    }
}

#[async_trait::async_trait(?Send)]
impl<M: DelegationMinter + ?Sized> DelegationMinter for Arc<M> {
    async fn mint_delegation_token(&self, space_uri: &str, authority_did: &str) -> Result<String> {
        (**self)
            .mint_delegation_token(space_uri, authority_did)
            .await
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyRegistration {
    pub endpoint: String,
    pub token: String,
}

#[derive(Clone)]
struct CachedCredential {
    jwt: String,
    ephemeral_key: P256SecretKey,
    expires_at_sec: u64,
    space_rev: Option<String>,
}

pub struct CredentialCache<T, R, M> {
    transport: T,
    did_resolver: R,
    delegation_minter: M,
    client_attestation: Option<String>,
    notify: Option<NotifyRegistration>,
    entries: RwLock<BTreeMap<String, CachedCredential>>,
}

impl<T, R, M> CredentialCache<T, R, M>
where
    T: SpaceTransport,
    R: SpaceDidResolver,
    M: DelegationMinter,
{
    pub fn new(transport: T, did_resolver: R, delegation_minter: M) -> Self {
        Self {
            transport,
            did_resolver,
            delegation_minter,
            client_attestation: None,
            notify: None,
            entries: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn with_client_attestation(mut self, jwt: impl Into<String>) -> Self {
        self.client_attestation = Some(jwt.into());
        self
    }

    pub fn with_notify(mut self, endpoint: impl Into<String>, token: impl Into<String>) -> Self {
        self.notify = Some(NotifyRegistration {
            endpoint: endpoint.into(),
            token: token.into(),
        });
        self
    }

    pub fn evict(&self, space_uri: &str) {
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(space_uri);
    }

    /// Last `spaceRev` observed during `authorizeSpaceSync` for `space_uri`, if cached.
    pub fn cached_space_rev(&self, space_uri: &str) -> Option<String> {
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(space_uri)
            .and_then(|c| c.space_rev.clone())
    }

    /// Obtain signed RFC 9421 request headers for `space_uri` bound to `audience_did`,
    /// minting and Gate-7-verifying a fresh Space credential via `authorizeSpaceSync` if missing or expiring.
    pub async fn signed_headers_for_request(
        &self,
        space_uri: &str,
        audience_did: &str,
        now_sec: u64,
    ) -> Result<SpaceRequestHeaders> {
        let cred = self.get_or_mint(space_uri, now_sec).await?;
        sign_credential_request_minimal(&cred.ephemeral_key, &cred.jwt, audience_did)
    }

    async fn get_or_mint(&self, space_uri: &str, now_sec: u64) -> Result<CachedCredential> {
        let space = SpaceUri::parse(space_uri)?;
        let canonical_space = space.as_str();
        {
            let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get(canonical_space) {
                if now_sec < entry.expires_at_sec {
                    return Ok(entry.clone());
                }
            }
        }

        let authority_doc = self
            .did_resolver
            .resolve_did(&space.authority, false)
            .await?;
        let host_endpoint = authority_doc.space_host_endpoint()?.to_string();

        // Fresh ephemeral P-256 keypair per minted credential
        let ephemeral_key = P256SecretKey::generate();
        let cnf_did_key = encode_p256_did_key(&ephemeral_key.public_key());
        let delegation_jwt = self
            .delegation_minter
            .mint_delegation_token(canonical_space, &space.authority)
            .await?;

        let notify = match &self.notify {
            Some(reg) => Some(Notify {
                endpoint: Uri::parse(reg.endpoint.as_str()).map_err(|_| {
                    SpacesError::InvalidSpaceCredential(format!(
                        "invalid notify endpoint URI: {}",
                        reg.endpoint
                    ))
                })?,
                token: reg.token.as_str().into(),
                extra_data: None,
            }),
            None => None,
        };

        let req_body = AuthorizeSpaceSync {
            space: SpaceRef::parse(canonical_space)
                .map_err(|_| SpacesError::InvalidSpaceUri(canonical_space.to_string()))?,
            credential_key: cnf_did_key.as_str().into(),
            delegation_token: Some(delegation_jwt.as_str().into()),
            client_attestation: self.client_attestation.as_deref().map(Into::into),
            notify,
        };
        let payload = serde_json::to_vec(&req_body).map_err(|e| {
            SpacesError::InvalidSpaceCredential(format!("encode authorizeSpaceSync: {e}"))
        })?;

        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let url = format!("{host_endpoint}/xrpc/com.atproto.space.authorizeSpaceSync");
        let resp = self
            .transport
            .send_http(Method::POST, &url, &headers, Some(&payload))
            .await?;
        if resp.status != 200 {
            return Err(parse_xrpc_error(resp.status, &resp.body));
        }

        let out: AuthorizeSpaceSyncOutput = serde_json::from_slice(&resp.body).map_err(|e| {
            SpacesError::InvalidSpaceCredential(format!("decode authorizeSpaceSync response: {e}"))
        })?;
        let jwt = out.credential.as_str().to_string();
        let space_rev = out.space_rev.map(|t| t.as_str().to_string());

        // Gate 7: Verify Space credential JWT signature + iss/sub/exp/cnf.kid BEFORE caching!
        let verified_claims = verify_space_token(
            SpaceTokenKind::Credential,
            &jwt,
            &self.did_resolver,
            now_sec,
        )
        .await?;
        if verified_claims.iss != space.authority
            || verified_claims.sub != canonical_space
            || verified_claims.cnf_kid.as_deref() != Some(cnf_did_key.as_str())
        {
            return Err(SpacesError::InvalidSpaceCredential(
                "minted Space credential failed iss/sub/cnf.kid binding check".into(),
            ));
        }

        let safe_exp = verified_claims
            .exp
            .saturating_sub(CREDENTIAL_EXPIRY_SAFETY_MARGIN_SECS);
        let capped_exp = verified_claims
            .iat
            .saturating_add(CREDENTIAL_CACHE_MAX_TTL_SECS)
            .min(safe_exp)
            .max(now_sec.saturating_add(1));

        let cached = CachedCredential {
            jwt,
            ephemeral_key,
            expires_at_sec: capped_exp,
            space_rev,
        };
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(canonical_space.to_string(), cached.clone());
        Ok(cached)
    }
}

pub(crate) fn parse_xrpc_error(status: u16, body: &[u8]) -> SpacesError {
    #[derive(serde::Deserialize)]
    struct WireErr {
        error: Option<String>,
        message: Option<String>,
    }
    let parsed: Option<WireErr> = serde_json::from_slice(body).ok();
    let code = parsed.as_ref().and_then(|p| p.error.clone());
    let msg = parsed
        .as_ref()
        .and_then(|p| p.message.clone())
        .unwrap_or_else(|| format!("HTTP {status}"));

    match code.as_deref() {
        Some("CredentialRevoked") => return SpacesError::CredentialRevoked,
        Some("SpaceNotFound") => return SpacesError::SpaceNotFound(msg),
        Some("SpaceDeleted") => return SpacesError::SpaceDeleted(msg),
        Some("InvalidDelegationToken") => return SpacesError::InvalidDelegationToken(msg),
        Some("InvalidClientAttestation") => return SpacesError::InvalidClientAttestation(msg),
        Some("RegistrationNotConfirmed") => return SpacesError::RegistrationNotConfirmed(msg),
        Some("InvalidCursor") => return SpacesError::InvalidCursor(msg),
        Some("InvalidSpaceMac") | Some("BadSpaceMac") => return SpacesError::MacMismatch(msg),
        Some("InvalidSpaceSignature") | Some("BadSpaceSignature") => {
            return SpacesError::BadSpaceSignature(msg);
        }
        Some("FutureRev") => return SpacesError::FutureRev(msg),
        Some("AccountNotAuthorized")
        | Some("UserNotAuthorized")
        | Some("AppNotAuthorized")
        | Some("NotAuthorized") => return SpacesError::Forbidden(msg),
        _ => {}
    }

    match status {
        403 => SpacesError::Forbidden(msg),
        _ => SpacesError::Transport {
            status: Some(status),
            code,
            message: msg,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::parse_xrpc_error;
    use crate::SpacesError;

    #[test]
    fn parse_xrpc_error_matches_codes_before_http_401_fallback() {
        let token_expired = parse_xrpc_error(
            401,
            br#"{"error":"TokenExpired","message":"jwt exp in the past"}"#,
        );
        assert_eq!(
            token_expired,
            SpacesError::Transport {
                status: Some(401),
                code: Some("TokenExpired".into()),
                message: "jwt exp in the past".into(),
            }
        );

        let invalid_token = parse_xrpc_error(
            401,
            br#"{"error":"InvalidToken","message":"malformed jwt"}"#,
        );
        assert_eq!(
            invalid_token,
            SpacesError::Transport {
                status: Some(401),
                code: Some("InvalidToken".into()),
                message: "malformed jwt".into(),
            }
        );

        let invalid_delegation = parse_xrpc_error(
            401,
            br#"{"error":"InvalidDelegationToken","message":"delegation rejected"}"#,
        );
        assert_eq!(
            invalid_delegation,
            SpacesError::InvalidDelegationToken("delegation rejected".into())
        );

        let invalid_sig = parse_xrpc_error(
            401,
            br#"{"error":"InvalidSpaceSignature","message":"clock skew"}"#,
        );
        assert_eq!(
            invalid_sig,
            SpacesError::BadSpaceSignature("clock skew".into())
        );

        let bad_sig =
            parse_xrpc_error(401, br#"{"error":"BadSpaceSignature","message":"bad sig"}"#);
        assert_eq!(bad_sig, SpacesError::BadSpaceSignature("bad sig".into()));

        let bare_401 = parse_xrpc_error(401, b"");
        assert_eq!(
            bare_401,
            SpacesError::Transport {
                status: Some(401),
                code: None,
                message: "HTTP 401".into(),
            }
        );

        let revoked =
            parse_xrpc_error(401, br#"{"error":"CredentialRevoked","message":"revoked"}"#);
        assert_eq!(revoked, SpacesError::CredentialRevoked);

        let revoked_non_401 =
            parse_xrpc_error(400, br#"{"error":"CredentialRevoked","message":"revoked"}"#);
        assert_eq!(revoked_non_401, SpacesError::CredentialRevoked);
    }

    #[test]
    fn parse_xrpc_error_maps_cursor_future_rev_and_403_fallback() {
        assert_eq!(
            parse_xrpc_error(
                400,
                br#"{"error":"InvalidCursor","message":"cursor expired"}"#
            ),
            SpacesError::InvalidCursor("cursor expired".into())
        );
        assert_eq!(
            parse_xrpc_error(400, br#"{"error":"FutureRev","message":"rev ahead"}"#),
            SpacesError::FutureRev("rev ahead".into())
        );
        assert_eq!(
            parse_xrpc_error(403, br#"{"error":"SpaceNotFound","message":"missing"}"#),
            SpacesError::SpaceNotFound("missing".into())
        );
        assert_eq!(
            parse_xrpc_error(403, b""),
            SpacesError::Forbidden("HTTP 403".into())
        );
    }
}
