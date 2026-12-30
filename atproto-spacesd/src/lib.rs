//! Standalone content-blind Proposal 0016 ATProto Space sidecar (`#atproto_spaces`).
//!
//! Zero MLS or Labyrinth protocol knowledge. Hosts personal mailbox Spaces and owner-authority
//! conversation shards with domain-separated Ed25519 capability grants (`catbird-space-read-cap+jwt`).

#![forbid(unsafe_code)]

pub mod auth;
pub mod capability;
pub mod db;
pub mod did_cache;
pub mod did_url;
pub mod handlers;
pub mod lthash;
pub mod service;
mod storage;

pub use auth::OwnerVerifyingKey;
use auth::ResolvedOwnerKey;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
pub use capability::{
    derive_space_read_capability_keypair, mint_space_read_cap_jwt, parse_space_read_cap_jwt,
    verify_space_read_cap_jwt, ParsedSpaceReadCapJwt, SpaceReadCapClaims,
    SPACE_READ_CAP_MAX_LIFETIME_SECS, SPACE_READ_CAP_SALT, SPACE_READ_CAP_TYP,
};
pub use db::SpacesdDb;
pub use did_cache::{
    RemoteOwnerKeyResolverConfig, DEFAULT_DID_FETCH_ACQUIRE_TIMEOUT_MS,
    DEFAULT_DID_FETCH_MAX_CONCURRENCY, DEFAULT_DID_FETCH_MAX_INFLIGHT,
    DEFAULT_REMOTE_OWNER_KEY_CACHE_CAPACITY, DEFAULT_REMOTE_OWNER_KEY_CACHE_TTL_SECS,
    DEFAULT_REMOTE_OWNER_KEY_NEGATIVE_CAPACITY, DEFAULT_REMOTE_OWNER_KEY_NEGATIVE_TTL_SECS,
    DEFAULT_REMOTE_OWNER_KEY_PROBATIONARY_CAPACITY, DEFAULT_REMOTE_OWNER_KEY_REFRESH_COOLDOWN_SECS,
};
use did_url::is_non_global_ip;
use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use p256::elliptic_curve::Generate;
use p256::SecretKey as P256SecretKey;
use petrel_core::Did;
use petrel_crypto::ATProtoJWTVerificationKey;
use petrel_spaces::{
    InMemorySignatureReplayCache, SigningKeyPair, SpaceError, DEFAULT_REPLAY_MAX_ENTRIES,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::json;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
pub use storage::StorageLimits;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub const DEFAULT_DB_PRUNE_INTERVAL_SECS: i64 = 30;
const DID_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DID_HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum SpacesdError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("HTTP error ({status} {code}): {message}")]
    Http {
        status: StatusCode,
        code: &'static str,
        message: String,
    },
    #[error("internal server error: {0}")]
    Internal(String),
    #[error("configuration error: {0}")]
    Config(String),
}

impl SpacesdError {
    pub(crate) fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::Http {
            status: StatusCode::BAD_REQUEST,
            code,
            message: message.into(),
        }
    }

    pub(crate) fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self::Http {
            status: StatusCode::UNAUTHORIZED,
            code,
            message: message.into(),
        }
    }

    pub(crate) fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::Http {
            status: StatusCode::FORBIDDEN,
            code,
            message: message.into(),
        }
    }

    pub(crate) fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::Http {
            status: StatusCode::NOT_FOUND,
            code,
            message: message.into(),
        }
    }

    pub(crate) fn from_spaces_error(status: StatusCode, err: SpaceError) -> Self {
        Self::Http {
            status,
            code: err.atproto_error_name(),
            message: err.to_string(),
        }
    }

    pub(crate) fn from_capability_error(
        status: StatusCode,
        err: capability::CapabilityError,
    ) -> Self {
        Self::Http {
            status,
            code: err.atproto_error_name(),
            message: err.to_string(),
        }
    }
}

impl IntoResponse for SpacesdError {
    fn into_response(self) -> Response {
        match self {
            Self::Http {
                status,
                code,
                message,
            } => (
                status,
                Json(json!({
                    "error": code,
                    "message": message,
                })),
            )
                .into_response(),
            Self::Sqlite(e) => {
                eprintln!("atproto-spacesd sqlite error: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "error": "InternalServerError",
                        "message": "internal database error",
                    })),
                )
                    .into_response()
            }
            Self::Internal(msg) | Self::Config(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": "InternalServerError",
                    "message": msg,
                })),
            )
                .into_response(),
        }
    }
}

struct SafeDidDnsResolver {
    allow_loopback: Arc<AtomicBool>,
}

fn validate_resolved_socket_addrs(
    host: &str,
    addrs: Vec<SocketAddr>,
    allow_loopback: bool,
) -> Result<reqwest::dns::Addrs, Box<dyn std::error::Error + Send + Sync>> {
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("DNS lookup returned no addresses for {host}"),
        )
        .into());
    }
    for addr in &addrs {
        let ip = addr.ip();
        let loopback_allowed =
            allow_loopback && host.eq_ignore_ascii_case("localhost") && ip.is_loopback();
        if !loopback_allowed && is_non_global_ip(ip) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing non-global resolved IP {ip} for {host}"),
            )
            .into());
        }
    }
    Ok(Box::new(addrs.into_iter()))
}

impl reqwest::dns::Resolve for SafeDidDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_loopback = self.allow_loopback.load(Ordering::Relaxed);
        Box::pin(async move {
            let host = name.as_str();
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, 0)).await?.collect();
            validate_resolved_socket_addrs(host, addrs, allow_loopback)
        })
    }
}

fn build_did_http_client(
    allow_loopback: Arc<AtomicBool>,
    request_timeout: Duration,
) -> Result<reqwest::Client, SpacesdError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(DID_HTTP_CONNECT_TIMEOUT)
        .timeout(request_timeout)
        .no_proxy()
        .dns_resolver(Arc::new(SafeDidDnsResolver { allow_loopback }))
        .build()
        .map_err(|e| SpacesdError::Internal(format!("build DID HTTP client: {e}")))
}

pub(crate) fn is_atproto_did(did: &str) -> bool {
    Did::parse(did).is_ok() && (did.starts_with("did:plc:") || did.starts_with("did:web:"))
}

pub struct SpacesdState {
    pub service_did: String,
    pub signing_key: SigningKeyPair,
    pub kem_key: P256SecretKey,
    pub(crate) db: db::DbPool,
    pub(crate) storage_limits: StorageLimits,
    pub(crate) endpoint_url: RwLock<String>,
    pub(crate) owner_keys: RwLock<HashMap<String, Vec<ResolvedOwnerKey>>>,
    pub(crate) remote_owner_keys: did_cache::RemoteOwnerKeyResolver,
    pub(crate) last_jti_prune_secs: AtomicI64,
    pub(crate) last_binding_prune_secs: AtomicI64,
    pub(crate) signature_replay_cache: InMemorySignatureReplayCache,
    pub(crate) http_client: reqwest::Client,
    pub(crate) allow_insecure_http_did_web: bool,
    pub(crate) allow_loopback_dns: Arc<AtomicBool>,
    pub(crate) pending_deletion_recovery_started: AtomicBool,
}

impl SpacesdState {
    pub fn new(
        service_did: impl Into<String>,
        db_target: impl Into<SpacesdDb>,
    ) -> Result<Self, SpacesdError> {
        let service_did = service_did.into();
        if !is_atproto_did(&service_did) {
            return Err(SpacesdError::bad_request(
                "InvalidRequest",
                format!("service_did must be a did:plc or did:web DID: {service_did}"),
            ));
        }
        let signing_key = SigningKeyPair::generate_p256()
            .map_err(|e| SpacesdError::Internal(format!("generate signing key: {e}")))?;
        let kem_key = P256SecretKey::generate();
        Self::with_keys(service_did, signing_key, kem_key, db_target)
    }

    pub fn with_keys(
        service_did: impl Into<String>,
        signing_key: SigningKeyPair,
        kem_key: P256SecretKey,
        db_target: impl Into<SpacesdDb>,
    ) -> Result<Self, SpacesdError> {
        let service_did = service_did.into();
        if !is_atproto_did(&service_did) {
            return Err(SpacesdError::bad_request(
                "InvalidRequest",
                format!("service_did must be a did:plc or did:web DID: {service_did}"),
            ));
        }
        let target = db_target.into();
        let db = db::DbPool::open(&target)?;
        let default_endpoint = derive_default_endpoint(&service_did);

        let allow_loopback_dns = Arc::new(AtomicBool::new(false));
        let http_client =
            build_did_http_client(Arc::clone(&allow_loopback_dns), DID_HTTP_REQUEST_TIMEOUT)?;

        let remote_owner_keys =
            did_cache::RemoteOwnerKeyResolver::new(RemoteOwnerKeyResolverConfig::default());

        Ok(Self {
            service_did,
            signing_key,
            kem_key,
            db,
            storage_limits: StorageLimits::default(),
            endpoint_url: RwLock::new(default_endpoint),
            owner_keys: RwLock::new(HashMap::new()),
            remote_owner_keys,
            last_jti_prune_secs: AtomicI64::new(i64::MIN),
            last_binding_prune_secs: AtomicI64::new(i64::MIN),
            signature_replay_cache: InMemorySignatureReplayCache::new(DEFAULT_REPLAY_MAX_ENTRIES),
            http_client,
            allow_insecure_http_did_web: false,
            allow_loopback_dns,
            pending_deletion_recovery_started: AtomicBool::new(false),
        })
    }

    /// Resume any account deletions that were interrupted before process restart, draining them in
    /// bounded write transactions so unrelated accounts stay writable.
    pub async fn resume_pending_account_deletions(&self) -> Result<usize, SpacesdError> {
        storage::resume_pending_account_deletions(&self.db, storage::DELETE_ACCOUNT_BATCH_SIZE)
            .await
    }

    /// Spawn background recovery for any account deletions left in progress before a restart.
    /// Idempotent: calling more than once on the same `SpacesdState` only spawns one task.
    pub fn spawn_pending_account_deletions(&self) {
        if self
            .pending_deletion_recovery_started
            .swap(true, Ordering::AcqRel)
        {
            return;
        }
        let db = self.db.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(err) = storage::resume_pending_account_deletions(
                    &db,
                    storage::DELETE_ACCOUNT_BATCH_SIZE,
                )
                .await
                {
                    eprintln!("atproto-spacesd pending account deletion recovery failed: {err}");
                }
            });
        }
    }

    pub fn set_storage_limits(&mut self, limits: StorageLimits) {
        self.storage_limits = limits;
    }

    pub fn set_endpoint_url(&self, endpoint: impl Into<String>) {
        let trimmed = endpoint.into().trim_end_matches('/').to_string();
        *self.endpoint_url.write().unwrap_or_else(|e| e.into_inner()) = trimmed;
    }

    pub fn endpoint_url(&self) -> String {
        self.endpoint_url
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_allow_insecure_http_did_web(&mut self, allow: bool) {
        self.allow_insecure_http_did_web = allow;
        self.allow_loopback_dns.store(allow, Ordering::Relaxed);
        self.remote_owner_keys
            .set_allow_insecure_http_did_web(allow);
    }

    pub fn set_remote_owner_key_resolver_config(&mut self, config: RemoteOwnerKeyResolverConfig) {
        let allow = self.remote_owner_keys.allow_insecure_http_did_web();
        let resolver = did_cache::RemoteOwnerKeyResolver::new(config);
        resolver.set_allow_insecure_http_did_web(allow);
        self.remote_owner_keys = resolver;
    }

    pub fn set_did_http_request_timeout(&mut self, timeout: Duration) -> Result<(), SpacesdError> {
        self.http_client = build_did_http_client(Arc::clone(&self.allow_loopback_dns), timeout)?;
        Ok(())
    }

    pub fn register_owner_space_key(
        &self,
        owner_did: impl Into<String>,
        key: ATProtoJWTVerificationKey,
    ) {
        self.owner_keys
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(owner_did.into())
            .or_default()
            .push(ResolvedOwnerKey {
                kid: Some("#atproto".to_string()),
                key: OwnerVerifyingKey::Space(key),
            });
    }

    pub fn register_owner_ed25519_key(&self, owner_did: impl Into<String>, key: EdVerifyingKey) {
        self.owner_keys
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(owner_did.into())
            .or_default()
            .push(ResolvedOwnerKey {
                kid: Some("#atproto".to_string()),
                key: OwnerVerifyingKey::Ed25519(key),
            });
    }

    pub(crate) fn owner_keys_for(&self, did: &str) -> Option<Vec<ResolvedOwnerKey>> {
        self.owner_keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(did)
            .cloned()
    }

    pub(crate) fn should_prune_used_jtis(&self, now_secs: i64) -> bool {
        try_claim_prune_slot(
            &self.last_jti_prune_secs,
            now_secs,
            DEFAULT_DB_PRUNE_INTERVAL_SECS,
        )
    }

    pub(crate) fn should_prune_credential_bindings(&self, now_secs: i64) -> bool {
        try_claim_prune_slot(
            &self.last_binding_prune_secs,
            now_secs,
            DEFAULT_DB_PRUNE_INTERVAL_SECS,
        )
    }

    #[cfg(test)]
    pub(crate) async fn record_credential_binding(
        &self,
        cred_jti: &str,
        space_uri: &str,
        cap_pubkey_hex: Option<&str>,
        exp: u64,
        now_secs: u64,
    ) -> Result<(), SpacesdError> {
        let now_i64 = i64::try_from(now_secs).unwrap_or(i64::MAX);
        let exp_i64 = i64::try_from(exp).unwrap_or(i64::MAX);
        let prune_expired = self.should_prune_credential_bindings(now_i64);
        let cred_jti = cred_jti.to_string();
        let space_uri = space_uri.to_string();
        let cap_pubkey_hex = cap_pubkey_hex.map(str::to_string);
        self.db
            .write(move |db| {
                let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                record_credential_binding_in_tx(
                    &tx,
                    &cred_jti,
                    &space_uri,
                    cap_pubkey_hex.as_deref(),
                    exp_i64,
                    now_i64,
                    prune_expired,
                )?;
                tx.commit()?;
                Ok(())
            })
            .await
    }

    pub(crate) async fn ensure_credential_not_revoked(
        &self,
        cred_jti: &str,
        space_uri: &str,
        now_secs: u64,
    ) -> Result<(), SpacesdError> {
        let now_i64 = i64::try_from(now_secs).unwrap_or(i64::MAX);
        let cred_jti = cred_jti.to_string();
        let space_uri = space_uri.to_string();
        self.db
            .read(move |db| {
                let binding: Option<(String, Option<String>, i64)> = db
                    .query_row(
                        "SELECT space_uri, cap_pubkey_hex, expires_at
                           FROM space_credential_bindings
                          WHERE cred_jti = ?1",
                        params![cred_jti],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let Some((bound_space, cap_pubkey_hex, exp)) = binding else {
                    return Err(SpacesdError::unauthorized(
                        "CredentialRevoked",
                        "credential binding not found",
                    ));
                };
                if exp <= now_i64 || bound_space != space_uri {
                    return Err(SpacesdError::unauthorized(
                        "CredentialRevoked",
                        "credential is expired or unbound",
                    ));
                }
                if let Some(cap_pubkey_hex) = cap_pubkey_hex {
                    let revoked: Option<i64> = db
                        .query_row(
                            "SELECT revoked FROM space_capabilities WHERE space_uri = ?1 AND cap_pubkey_hex = ?2",
                            params![space_uri, cap_pubkey_hex],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if revoked != Some(0) {
                        return Err(SpacesdError::unauthorized(
                            "CredentialRevoked",
                            "granting read capability has been revoked",
                        ));
                    }
                }
                Ok(())
            })
            .await
    }
}

fn try_claim_prune_slot(last_prune: &AtomicI64, now_secs: i64, interval_secs: i64) -> bool {
    let mut current = last_prune.load(Ordering::Relaxed);
    loop {
        if now_secs.saturating_sub(current) < interval_secs {
            return false;
        }
        match last_prune.compare_exchange_weak(
            current,
            now_secs,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

pub(crate) fn record_credential_binding_in_tx(
    tx: &Connection,
    cred_jti: &str,
    space_uri: &str,
    cap_pubkey_hex: Option<&str>,
    exp_i64: i64,
    now_i64: i64,
    prune_expired: bool,
) -> Result<(), SpacesdError> {
    if prune_expired {
        tx.execute(
            "DELETE FROM space_credential_bindings WHERE expires_at <= ?1",
            params![now_i64],
        )?;
    }
    tx.execute(
        "INSERT OR REPLACE INTO space_credential_bindings (cred_jti, space_uri, cap_pubkey_hex, expires_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![cred_jti, space_uri, cap_pubkey_hex, exp_i64],
    )?;
    Ok(())
}

fn derive_default_endpoint(service_did: &str) -> String {
    if let Some(host) = service_did.strip_prefix("did:web:") {
        let decoded = host.replace("%3A", ":").replace("%3a", ":");
        if decoded.starts_with("localhost") || decoded.starts_with("127.0.0.1") {
            return format!("http://{decoded}");
        }
        return format!("https://{decoded}");
    }
    "https://localhost".to_string()
}

pub fn router(state: Arc<SpacesdState>) -> Router {
    state.spawn_pending_account_deletions();
    Router::new()
        .route("/health", get(service::health))
        .route("/.well-known/did.json", get(handlers::did_document))
        .route(
            "/xrpc/com.atproto.space.registerCapability",
            post(handlers::register_capability),
        )
        .route(
            "/xrpc/com.atproto.space.revokeCapability",
            post(handlers::revoke_capability),
        )
        .route(
            "/xrpc/com.atproto.space.authorizeSpaceSync",
            post(handlers::authorize_space_sync),
        )
        .route(
            "/xrpc/com.atproto.space.putRecord",
            post(handlers::put_record),
        )
        .route(
            "/xrpc/com.atproto.space.deleteRecord",
            post(handlers::delete_record),
        )
        .route(
            "/xrpc/com.atproto.space.deleteSpace",
            post(handlers::delete_space),
        )
        .route(
            "/xrpc/com.atproto.space.deleteAccountData",
            post(handlers::delete_account_data),
        )
        .route(
            "/xrpc/com.atproto.space.getRecord",
            get(handlers::get_record),
        )
        .route(
            "/xrpc/com.atproto.space.listRecords",
            get(handlers::list_records),
        )
        .route(
            "/xrpc/com.atproto.space.listWriters",
            get(handlers::list_writers),
        )
        .route("/xrpc/com.atproto.space.getSpace", get(handlers::get_space))
        .with_state(state)
}

pub struct SpacesdServer {
    addr: SocketAddr,
    base_url: String,
    state: Arc<SpacesdState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<JoinHandle<()>>,
}

impl SpacesdServer {
    pub async fn start_ephemeral(
        service_did: impl Into<String>,
        db_path_or_mem: impl Into<SpacesdDb>,
    ) -> Result<Self, SpacesdError> {
        Self::start_ephemeral_with_config(
            service_did,
            db_path_or_mem,
            RemoteOwnerKeyResolverConfig::default(),
            None,
        )
        .await
    }

    pub async fn start_ephemeral_with_config(
        service_did: impl Into<String>,
        db_path_or_mem: impl Into<SpacesdDb>,
        resolver_config: RemoteOwnerKeyResolverConfig,
        did_http_request_timeout: Option<Duration>,
    ) -> Result<Self, SpacesdError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| SpacesdError::Internal(format!("bind ephemeral port: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| SpacesdError::Internal(format!("local_addr: {e}")))?;
        let base_url = format!("http://{addr}");

        let raw_did = service_did.into();
        let effective_did = if raw_did.trim().is_empty() {
            format!("did:web:127.0.0.1%3A{}", addr.port())
        } else {
            raw_did
        };

        let mut state = SpacesdState::new(effective_did, db_path_or_mem)?;
        state.set_remote_owner_key_resolver_config(resolver_config);
        state.set_allow_insecure_http_did_web(true);
        if let Some(timeout) = did_http_request_timeout {
            state.set_did_http_request_timeout(timeout)?;
        }
        state.set_endpoint_url(&base_url);
        let state = Arc::new(state);

        let app = router(Arc::clone(&state));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let join_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Ok(Self {
            addr,
            base_url,
            state,
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn service_did(&self) -> &str {
        &self.state.service_did
    }

    pub fn state(&self) -> &Arc<SpacesdState> {
        &self.state
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for SpacesdServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            handle.abort();
        }
    }
}

pub(crate) fn now_unix_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn now_unix_i64() -> i64 {
    now_unix_u64() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL, Engine as _};
    use ed25519_dalek::{Signer as _, SigningKey};
    use petrel_core::{Did, SpaceRef};
    use petrel_spaces::{mint_credential_token, sign_credential_request_minimal};
    use rusqlite::Connection;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn dns_resolver_rejects_non_global_ips_and_respects_loopback_policy() {
        let disallowed_ips: [IpAddr; 14] = [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6("fc00::1".parse().unwrap()),
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
            IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
        ];

        for ip in disallowed_ips {
            let addrs = vec![SocketAddr::new(ip, 0)];
            assert!(
                validate_resolved_socket_addrs("rebind.example", addrs, false).is_err(),
                "{ip} must be rejected when allow_loopback=false"
            );
        }

        // Mixed public + private answers must fail as a whole.
        let mixed = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 0),
        ];
        assert!(validate_resolved_socket_addrs("mixed.example", mixed, false).is_err());

        // Public IPv4 and IPv6 answers succeed.
        let public = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 0),
            SocketAddr::new(
                IpAddr::V6("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()),
                0,
            ),
        ];
        assert!(validate_resolved_socket_addrs("example.com", public, false).is_ok());

        // With allow_loopback=true, localhost -> loopback succeeds, while private IPs
        // and non-localhost -> loopback remain blocked.
        assert!(validate_resolved_socket_addrs(
            "localhost",
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
            true
        )
        .is_ok());
        assert!(validate_resolved_socket_addrs(
            "rebind.example",
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
            true
        )
        .is_err());
        assert!(validate_resolved_socket_addrs(
            "localhost",
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                0
            )],
            true
        )
        .is_err());
    }

    fn mint_owner_ed25519_bearer(sk: &SigningKey, iss: &str, aud: &str, lxm: &str) -> String {
        let now = now_unix_i64();
        let hdr = BASE64URL.encode(
            serde_json::to_vec(&json!({
                "alg": "EdDSA",
                "typ": "at+jwt",
            }))
            .unwrap(),
        );
        let claims = BASE64URL.encode(
            serde_json::to_vec(&json!({
                "iss": iss,
                "aud": aud,
                "lxm": lxm,
                "iat": now,
                "exp": now + 60,
                "jti": uuid::Uuid::new_v4().to_string(),
            }))
            .unwrap(),
        );
        let signing_input = format!("{hdr}.{claims}");
        let sig = sk.sign(signing_input.as_bytes()).to_bytes();
        format!("{signing_input}.{}", BASE64URL.encode(sig))
    }

    #[tokio::test]
    async fn file_pool_sets_wal_busy_timeout_and_query_only_and_memory_falls_back() {
        let mem = SpacesdState::new("did:web:mem.example", ":memory:").unwrap();
        assert_eq!(mem.db.reader_count(), 0);
        let mem_timeout: i64 = mem
            .db
            .read(|c| {
                c.pragma_query_value(None, "busy_timeout", |r| r.get(0))
                    .map_err(SpacesdError::from)
            })
            .await
            .unwrap();
        assert_eq!(mem_timeout, 5000);

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("spacesd.db");
        let file = SpacesdState::new("did:web:file.example", &db_path).unwrap();
        assert!(file.db.reader_count() >= 4);

        {
            let writer = file.db.writer_lock();
            let mode: String = writer
                .pragma_query_value(None, "journal_mode", |r| r.get(0))
                .unwrap();
            let timeout: i64 = writer
                .pragma_query_value(None, "busy_timeout", |r| r.get(0))
                .unwrap();
            assert_eq!(mode.to_ascii_lowercase(), "wal");
            assert_eq!(timeout, 5000);
        }

        let (reader_mode, reader_timeout, query_only, write_err) = file
            .db
            .read(|c| {
                let mode: String = c.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
                let timeout: i64 = c.pragma_query_value(None, "busy_timeout", |r| r.get(0))?;
                let qo: i64 = c.pragma_query_value(None, "query_only", |r| r.get(0))?;
                let err = c
                    .execute(
                        "INSERT INTO space_used_jtis (jti, expires_at) VALUES ('ro-test', 1)",
                        [],
                    )
                    .is_err();
                Ok((mode, timeout, qo, err))
            })
            .await
            .unwrap();
        assert_eq!(reader_mode.to_ascii_lowercase(), "wal");
        assert_eq!(reader_timeout, 5000);
        assert_eq!(query_only, 1);
        assert!(write_err, "reader connection must reject writes");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_reads_complete_while_write_transaction_is_held_open() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("spacesd_parallel.db");
        let server = SpacesdServer::start_ephemeral("", &db_path).await.unwrap();

        let owner_did = "did:plc:alice00000000000000000000";
        let owner_sk = SigningKey::from_bytes(&[0x33; 32]);
        server
            .state()
            .register_owner_ed25519_key(owner_did, owner_sk.verifying_key());

        let space_uri = format!("at:space/{owner_did}/blue.catbird.partridge.mailbox/main");
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = server.base_url().to_string();

        // Seed records via HTTP putRecord.
        for i in 0..4 {
            let bearer = mint_owner_ed25519_bearer(
                &owner_sk,
                owner_did,
                server.service_did(),
                "com.atproto.space.putRecord",
            );
            let res = client
                .post(format!("{base}/xrpc/com.atproto.space.putRecord"))
                .header("authorization", format!("Bearer {bearer}"))
                .json(&json!({
                    "space": space_uri,
                    "repo": owner_did,
                    "collection": "blue.catbird.partridge.item",
                    "rkey": format!("rec-{i}"),
                    "record": { "$type": "blue.catbird.partridge.item", "seq": i },
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }

        // Mint a delegated read credential for the Space and record its SQLite binding.
        let cred_key = SigningKeyPair::generate_p256().unwrap();
        let cred_did_key = cred_key.did_key().unwrap();
        let now = now_unix_u64();
        let cred_jti = uuid::Uuid::new_v4().to_string();
        let iss_did = Did::parse(server.service_did()).unwrap();
        let space_ref = SpaceRef::parse(&space_uri).unwrap();
        let cred_jwt = mint_credential_token(
            &server.state().signing_key,
            &iss_did,
            &space_ref,
            &cred_did_key,
            now as i64,
            (now + 300) as i64,
            Some(&cred_jti),
            Some("#atproto"),
        )
        .unwrap();
        server
            .state()
            .record_credential_binding(&cred_jti, &space_uri, None, now + 300, now)
            .await
            .unwrap();

        // Hold the SQLite writer connection inside an active BEGIN IMMEDIATE transaction
        // on a dedicated thread so no MutexGuard is held across an await point.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let state_for_writer = Arc::clone(server.state());
        let writer_thread = std::thread::spawn(move || {
            let writer_guard = state_for_writer.db.writer_lock();
            writer_guard.execute_batch("BEGIN IMMEDIATE;").unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            writer_guard.execute_batch("ROLLBACK;").unwrap();
        });
        locked_rx.recv().unwrap();

        // Concurrently fire multiple reads (listWriters, listRecords, getRecord, getSpace)
        // and verify ALL finish within 5 seconds while the writer lock is still held!
        let mut handles = Vec::new();
        for idx in 0..8 {
            let client = client.clone();
            let base = base.clone();
            let space_uri = space_uri.clone();
            let service_did = server.service_did().to_string();
            let cred_jwt = cred_jwt.clone();
            let cred_key = cred_key.clone();
            handles.push(tokio::spawn(async move {
                let path = match idx % 4 {
                    0 => format!("/xrpc/com.atproto.space.listWriters?space={space_uri}"),
                    1 => format!("/xrpc/com.atproto.space.listRecords?space={space_uri}"),
                    2 => format!(
                        "/xrpc/com.atproto.space.getRecord?space={space_uri}&repo={owner_did}&collection=blue.catbird.partridge.item&rkey=rec-0"
                    ),
                    _ => format!("/xrpc/com.atproto.space.getSpace?space={space_uri}"),
                };
                let mut hdrs = http::HeaderMap::new();
                sign_credential_request_minimal(&cred_jwt, &cred_key, &service_did)
                    .unwrap()
                    .apply_to_header_map(&mut hdrs)
                    .unwrap();
                let mut req = client.get(format!("{base}{path}"));
                for (k, v) in hdrs.iter() {
                    req = req.header(k.as_str(), v.as_bytes());
                }
                let resp = req.send().await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "read {idx} failed");
            }));
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            for h in handles {
                h.await.unwrap();
            }
        })
        .await
        .expect("WAL reads must not block behind an active write transaction");

        release_tx.send(()).unwrap();
        writer_thread.join().unwrap();
        server.shutdown().await;
    }

    #[tokio::test]
    async fn sqlite_error_response_is_sanitized() {
        let conn = Connection::open_in_memory().unwrap();
        let sql_err = conn
            .execute("SELECT * FROM nonexistent_secret_table_name", [])
            .unwrap_err();
        let raw_msg = sql_err.to_string();
        assert!(raw_msg.contains("nonexistent_secret_table_name"));

        let resp = SpacesdError::Sqlite(sql_err).into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let body = to_bytes(resp.into_body(), 16 * 1024).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["error"], "InternalServerError");
        assert_eq!(parsed["message"], "internal database error");
        let body_str = String::from_utf8_lossy(&body);
        assert!(!body_str.contains("nonexistent_secret_table_name"));
        assert!(!body_str.to_lowercase().contains("sqlite"));
    }

    #[tokio::test]
    async fn record_credential_binding_prunes_expired_rows() {
        let state = SpacesdState::new("did:web:prune.example", ":memory:").unwrap();
        let space =
            "at:space/did:plc:alice00000000000000000000/blue.catbird.partridge.conversation/c1";

        state
            .record_credential_binding("expired-jti", space, None, 100, 50)
            .await
            .unwrap();
        state
            .record_credential_binding("active-jti", space, None, 500, 200)
            .await
            .unwrap();

        let db = state.db.writer_lock();
        let count_expired: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM space_credential_bindings WHERE cred_jti = 'expired-jti'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let count_active: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM space_credential_bindings WHERE cred_jti = 'active-jti'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count_expired, 0);
        assert_eq!(count_active, 1);
    }

    #[tokio::test]
    async fn interval_gated_pruning_skips_deletes_within_window_and_prunes_after() {
        let state = SpacesdState::new("did:web:prune-gate.example", ":memory:").unwrap();
        let space =
            "at:space/did:plc:alice00000000000000000000/blue.catbird.partridge.conversation/c1";

        // First call at t=100 claims the prune slot.
        assert!(state.should_prune_used_jtis(100));
        // Calls within 30s do not claim the slot.
        assert!(!state.should_prune_used_jtis(100));
        assert!(!state.should_prune_used_jtis(129));
        // Call at t=130 (>= 30s) claims the slot again.
        assert!(state.should_prune_used_jtis(130));
        assert!(!state.should_prune_used_jtis(159));

        // Verify binding pruning skips DELETE within the 30s window and prunes once elapsed.
        state
            .record_credential_binding("b1", space, None, 105, 100)
            .await
            .unwrap();
        // t=110 is within 30s of t=100, so b1 (exp=105) is NOT deleted yet.
        state
            .record_credential_binding("b2", space, None, 500, 110)
            .await
            .unwrap();
        {
            let db = state.db.writer_lock();
            let count_b1: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM space_credential_bindings WHERE cred_jti = 'b1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count_b1, 1, "b1 should not be pruned inside 30s window");
        }
        // t=131 is >= 30s after t=100, so b1 is now pruned.
        state
            .record_credential_binding("b3", space, None, 500, 131)
            .await
            .unwrap();
        {
            let db = state.db.writer_lock();
            let count_b1: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM space_credential_bindings WHERE cred_jti = 'b1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count_b1, 0, "b1 must be pruned once 30s interval elapses");
        }
    }
}
