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
use std::future::poll_fn;
use std::rc::Rc;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Poll, Waker};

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
    /// Minimal RFC 9421 signed headers cached per `audience_did` for this `(space_uri, jwt)`.
    signed_headers: BTreeMap<String, SpaceRequestHeaders>,
}

struct MintGuard<'a> {
    in_flight: &'a Mutex<BTreeMap<String, Vec<Waker>>>,
    key: String,
}

impl Drop for MintGuard<'_> {
    fn drop(&mut self) {
        let waiters = self
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
        if let Some(waiters) = waiters {
            for waker in waiters {
                waker.wake();
            }
        }
    }
}

pub struct CredentialCache<T, R, M> {
    transport: T,
    did_resolver: R,
    delegation_minter: M,
    client_attestation: Option<String>,
    notify: Option<NotifyRegistration>,
    entries: RwLock<BTreeMap<String, CachedCredential>>,
    in_flight_mints: Mutex<BTreeMap<String, Vec<Waker>>>,
    #[cfg(test)]
    sign_count: std::sync::atomic::AtomicUsize,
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
            in_flight_mints: Mutex::new(BTreeMap::new()),
            #[cfg(test)]
            sign_count: std::sync::atomic::AtomicUsize::new(0),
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
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        guard.remove(space_uri);
        if let Ok(parsed) = SpaceUri::parse(space_uri) {
            if parsed.as_str() != space_uri {
                guard.remove(parsed.as_str());
            }
        }
    }

    /// Evict the cached credential (and its cached signed headers) for `space_uri` only if it
    /// still matches `authorization`. This prevents concurrent retries from evicting a fresh
    /// credential already minted by another in-flight request.
    pub(crate) fn evict_if_authorization(&self, space_uri: &str, authorization: &str) {
        let revoked_jwt = authorization
            .strip_prefix("Atproto-Space-Credential ")
            .unwrap_or(authorization);
        let key = SpaceUri::parse(space_uri)
            .map(|s| s.raw)
            .unwrap_or_else(|_| space_uri.to_string());
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        let should_remove = guard
            .get(&key)
            .is_some_and(|entry| entry.jwt == revoked_jwt);
        if should_remove {
            guard.remove(&key);
        }
    }

    /// Last `spaceRev` observed during `authorizeSpaceSync` for `space_uri`, if cached.
    pub fn cached_space_rev(&self, space_uri: &str) -> Option<String> {
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(space_uri)
            .and_then(|c| c.space_rev.clone())
    }

    #[cfg(test)]
    pub(crate) fn sign_count(&self) -> usize {
        self.sign_count.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Obtain signed RFC 9421 request headers for `space_uri` bound to `audience_did`,
    /// minting and Gate-7-verifying a fresh Space credential via `authorizeSpaceSync` if missing or expiring.
    ///
    /// Minimal RFC 9421 headers are cached per `(space_uri, audience_did, credential_jwt)` and
    /// automatically invalidated when the credential is evicted or refreshed.
    pub async fn signed_headers_for_request(
        &self,
        space_uri: &str,
        audience_did: &str,
        now_sec: u64,
    ) -> Result<SpaceRequestHeaders> {
        let space = SpaceUri::parse(space_uri)?;
        let canonical_space = space.as_str();
        {
            let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get(canonical_space) {
                if now_sec < entry.expires_at_sec {
                    if let Some(headers) = entry.signed_headers.get(audience_did) {
                        return Ok(headers.clone());
                    }
                }
            }
        }

        let cred = self.get_or_mint(space_uri, now_sec).await?;
        if let Some(headers) = cred.signed_headers.get(audience_did) {
            return Ok(headers.clone());
        }

        #[cfg(test)]
        self.sign_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let headers =
            sign_credential_request_minimal(&cred.ephemeral_key, &cred.jwt, audience_did)?;
        {
            let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get_mut(canonical_space) {
                if entry.jwt == cred.jwt {
                    entry
                        .signed_headers
                        .insert(audience_did.to_string(), headers.clone());
                }
            }
        }
        Ok(headers)
    }

    async fn get_or_mint(&self, space_uri: &str, now_sec: u64) -> Result<CachedCredential> {
        let space = SpaceUri::parse(space_uri)?;
        let canonical_space = space.as_str();
        let _mint_guard = loop {
            {
                let guard = self.entries.read().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = guard.get(canonical_space) {
                    if now_sec < entry.expires_at_sec {
                        return Ok(entry.clone());
                    }
                }
            }

            let is_leader = {
                let mut in_flight = self
                    .in_flight_mints
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if in_flight.contains_key(canonical_space) {
                    false
                } else {
                    in_flight.insert(canonical_space.to_string(), Vec::new());
                    true
                }
            };

            if is_leader {
                let guard = MintGuard {
                    in_flight: &self.in_flight_mints,
                    key: canonical_space.to_string(),
                };
                // Re-check cache after becoming leader to close any race with a finishing mint.
                let entries = self.entries.read().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = entries.get(canonical_space) {
                    if now_sec < entry.expires_at_sec {
                        return Ok(entry.clone());
                    }
                }
                drop(entries);
                break guard;
            }

            poll_fn(|cx| {
                let mut in_flight = self
                    .in_flight_mints
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(waiters) = in_flight.get_mut(canonical_space) {
                    waiters.push(cx.waker().clone());
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
        };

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
            signed_headers: BTreeMap::new(),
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

    #[test]
    fn signed_headers_cache_reuses_minimal_headers_and_invalidates_on_evict() {
        use crate::did_resolver::{DidDocument, StaticDidResolver};
        use crate::host::{InMemorySpaceHostBackend, SpaceHost, SpaceRecordPolicy};
        use crate::sync_engine::{HttpResponse, SpaceTransport};
        use crate::tokens::{mint_space_token, SpaceSigningKey, SpaceTokenClaims, SpaceTokenKind};
        use petrel_api::generated::com::atproto::space::authorize_space_sync::Input as AuthorizeSpaceSync;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::task::{Context, Poll, Waker};

        fn block_on<F: std::future::Future>(fut: F) -> F::Output {
            let mut cx = Context::from_waker(Waker::noop());
            let mut fut = Box::pin(fut);
            loop {
                if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                    return out;
                }
            }
        }

        struct TestMinter {
            user_did: String,
            user_key: SpaceSigningKey,
            now_sec: u64,
        }

        #[async_trait::async_trait(?Send)]
        impl super::DelegationMinter for TestMinter {
            async fn mint_delegation_token(
                &self,
                space_uri: &str,
                authority_did: &str,
            ) -> crate::Result<String> {
                let claims = SpaceTokenClaims {
                    iss: self.user_did.clone(),
                    sub: space_uri.to_string(),
                    aud: Some(format!("{authority_did}#atproto_pds")),
                    iat: self.now_sec,
                    exp: self.now_sec + 60,
                    jti: uuid::Uuid::new_v4().to_string(),
                    cnf_kid: None,
                };
                mint_space_token(SpaceTokenKind::Delegation, &self.user_key, &claims)
            }
        }

        struct AuthTransport {
            host: Arc<SpaceHost<InMemorySpaceHostBackend, Arc<StaticDidResolver>>>,
            now_sec: u64,
            authorize_calls: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait(?Send)]
        impl SpaceTransport for AuthTransport {
            async fn send_http(
                &self,
                method: http::Method,
                url: &str,
                _headers: &http::HeaderMap,
                body: Option<&[u8]>,
            ) -> crate::Result<HttpResponse> {
                assert_eq!(method, http::Method::POST);
                assert!(url.ends_with("/xrpc/com.atproto.space.authorizeSpaceSync"));
                self.authorize_calls.fetch_add(1, Ordering::SeqCst);
                let req: AuthorizeSpaceSync =
                    serde_json::from_slice(body.unwrap_or_default()).unwrap();
                let out = self
                    .host
                    .handle_authorize_space_sync(req, self.now_sec)
                    .await
                    .unwrap();
                Ok(HttpResponse {
                    status: 200,
                    headers: http::HeaderMap::new(),
                    body: serde_json::to_vec(&out).unwrap(),
                })
            }
        }

        block_on(async {
            let now_sec = 1_762_000_000u64;
            let authority_did = "did:web:mls.catbird.blue";
            let user_did = "did:plc:user000000000000000000000";
            let writer_a = "did:plc:writera000000000000000000";
            let writer_b = "did:plc:writerb000000000000000000";
            let space_uri =
                "at:space/did:web:mls.catbird.blue/blue.catbird.partridge.conversation/01980a99";

            let authority_sk = SpaceSigningKey::random_p256();
            let user_sk = SpaceSigningKey::random_p256();

            let resolver = Arc::new(StaticDidResolver::new());
            resolver.insert(DidDocument::with_keys(
                authority_did,
                authority_sk.verifying_key(),
                None,
                "https://mls.catbird.blue",
            ));
            resolver.insert(DidDocument::with_keys(
                user_did,
                user_sk.verifying_key(),
                None,
                "https://pds-user.example",
            ));

            let backend = InMemorySpaceHostBackend::new();
            backend.create_space(
                space_uri,
                authority_did,
                SpaceRecordPolicy::Members(vec![user_did.to_string()]),
            );
            let host = Arc::new(SpaceHost::new(
                authority_did.to_string(),
                authority_sk,
                resolver.clone(),
                backend,
            ));

            let authorize_calls = Arc::new(AtomicUsize::new(0));
            let transport = AuthTransport {
                host,
                now_sec,
                authorize_calls: authorize_calls.clone(),
            };
            let minter = TestMinter {
                user_did: user_did.to_string(),
                user_key: user_sk,
                now_sec,
            };
            let cache = super::CredentialCache::new(transport, resolver, minter);

            let h1 = cache
                .signed_headers_for_request(space_uri, writer_a, now_sec)
                .await
                .unwrap();
            let h2 = cache
                .signed_headers_for_request(space_uri, writer_a, now_sec)
                .await
                .unwrap();
            assert_eq!(h1, h2);
            assert_eq!(authorize_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                cache.sign_count(),
                1,
                "same (space_uri, audience_did, credential_jwt) must reuse cached signature"
            );

            let h_b1 = cache
                .signed_headers_for_request(space_uri, writer_b, now_sec)
                .await
                .unwrap();
            let h_b2 = cache
                .signed_headers_for_request(space_uri, writer_b, now_sec)
                .await
                .unwrap();
            assert_eq!(h_b1, h_b2);
            assert_eq!(h_b1.atproto_space_audience, writer_b);
            assert_ne!(h_b1.signature, h1.signature);
            assert_eq!(authorize_calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                cache.sign_count(),
                2,
                "new audience_did signs once and reuses thereafter"
            );

            // Evicting the space must invalidate cached headers and force a fresh mint + sign.
            cache.evict(space_uri);
            let h_after_evict = cache
                .signed_headers_for_request(space_uri, writer_a, now_sec)
                .await
                .unwrap();
            assert_eq!(authorize_calls.load(Ordering::SeqCst), 2);
            assert_eq!(cache.sign_count(), 3);
            assert_ne!(h_after_evict.authorization, h1.authorization);
            assert_ne!(h_after_evict.signature, h1.signature);
        });
    }
}
