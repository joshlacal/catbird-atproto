//! Standalone content-blind Proposal 0016 ATProto Space sidecar (`#atproto_spaces`).
//!
//! Zero MLS or Labyrinth protocol knowledge. Hosts personal mailbox Spaces and owner-authority
//! conversation shards with domain-separated Ed25519 capability grants (`catbird-space-read-cap+jwt`).

#![forbid(unsafe_code)]

pub mod auth;
pub mod db;
pub mod handlers;

pub use auth::OwnerVerifyingKey;
pub use db::SpacesdDb;

use atproto_spaces::did_resolver::{DidDocument, StaticDidResolver, DEFAULT_PLC_DIRECTORY_URL};
use atproto_spaces::kem::P256SecretKey;
use atproto_spaces::signature_replay::InMemorySignatureReplayCache;
use atproto_spaces::tokens::{SpaceSigningKey, SpaceVerifyingKey};
use atproto_spaces::{is_atproto_did, SpacesError};
use auth::ResolvedOwnerKey;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use p256::elliptic_curve::Generate;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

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

    pub(crate) fn from_spaces_error(status: StatusCode, err: SpacesError) -> Self {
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
            Self::Internal(msg) => (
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

pub struct SpacesdState {
    pub service_did: String,
    pub signing_key: SpaceSigningKey,
    pub kem_key: P256SecretKey,
    pub(crate) db: Mutex<Connection>,
    pub(crate) endpoint_url: RwLock<String>,
    pub(crate) self_key_resolver: StaticDidResolver,
    pub(crate) owner_keys: RwLock<HashMap<String, Vec<ResolvedOwnerKey>>>,
    pub(crate) remote_owner_keys: RwLock<HashMap<String, Vec<ResolvedOwnerKey>>>,
    pub(crate) signature_replay_cache: InMemorySignatureReplayCache,
    pub(crate) http_client: reqwest::Client,
    pub(crate) plc_directory_url: String,
    pub(crate) allow_insecure_http_did_web: bool,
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
        let signing_key = SpaceSigningKey::random_p256();
        let kem_key = P256SecretKey::generate();
        Self::with_keys(service_did, signing_key, kem_key, db_target)
    }

    pub fn with_keys(
        service_did: impl Into<String>,
        signing_key: SpaceSigningKey,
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
        let conn = db::init_connection(&target)?;
        let default_endpoint = derive_default_endpoint(&service_did);

        let self_key_resolver = StaticDidResolver::new();
        self_key_resolver.insert(DidDocument::with_keys(
            &service_did,
            signing_key.verifying_key(),
            None,
            &default_endpoint,
        ));

        Ok(Self {
            service_did,
            signing_key,
            kem_key,
            db: Mutex::new(conn),
            endpoint_url: RwLock::new(default_endpoint),
            self_key_resolver,
            owner_keys: RwLock::new(HashMap::new()),
            remote_owner_keys: RwLock::new(HashMap::new()),
            signature_replay_cache: InMemorySignatureReplayCache::new(),
            http_client: reqwest::Client::new(),
            plc_directory_url: DEFAULT_PLC_DIRECTORY_URL.to_string(),
            allow_insecure_http_did_web: false,
        })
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
    }

    pub fn register_owner_space_key(&self, owner_did: impl Into<String>, key: SpaceVerifyingKey) {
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

    pub(crate) fn cached_remote_owner_keys(&self, did: &str) -> Option<Vec<ResolvedOwnerKey>> {
        self.remote_owner_keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(did)
            .cloned()
    }

    pub(crate) fn cache_remote_owner_keys(&self, did: &str, keys: Vec<ResolvedOwnerKey>) {
        self.remote_owner_keys
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(did.to_string(), keys);
    }

    pub(crate) fn record_credential_binding(
        &self,
        cred_jti: &str,
        space_uri: &str,
        cap_pubkey_hex: Option<&str>,
        exp: u64,
        now_secs: u64,
    ) -> Result<(), SpacesdError> {
        let now_i64 = i64::try_from(now_secs).unwrap_or(i64::MAX);
        let exp_i64 = i64::try_from(exp).unwrap_or(i64::MAX);
        let mut db = self.db.lock().expect("spacesd db mutex poisoned");
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM space_credential_bindings WHERE expires_at <= ?1",
            params![now_i64],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO space_credential_bindings (cred_jti, space_uri, cap_pubkey_hex, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![cred_jti, space_uri, cap_pubkey_hex, exp_i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn ensure_credential_not_revoked(
        &self,
        cred_jti: &str,
        space_uri: &str,
        now_secs: u64,
    ) -> Result<(), SpacesdError> {
        let now_i64 = i64::try_from(now_secs).unwrap_or(i64::MAX);
        let db = self.db.lock().expect("spacesd db mutex poisoned");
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
    }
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
    Router::new()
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
        state.set_allow_insecure_http_did_web(true);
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

    #[test]
    fn record_credential_binding_prunes_expired_rows() {
        let state = SpacesdState::new("did:web:prune.example", ":memory:").unwrap();
        let space =
            "at:space/did:plc:alice00000000000000000000/blue.catbird.partridge.conversation/c1";

        state
            .record_credential_binding("expired-jti", space, None, 100, 50)
            .unwrap();
        state
            .record_credential_binding("active-jti", space, None, 500, 200)
            .unwrap();

        let db = state.db.lock().unwrap();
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
}
