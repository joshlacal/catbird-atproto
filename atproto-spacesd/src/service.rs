//! Settings, key files, liveness and shutdown for the standalone `atproto-spacesd` process.
//!
//! Tests embed the router with random keys and an in-memory database. A process that serves a
//! public DID must not: other servers and clients pin the keys in its DID document, and the hosted
//! records exist nowhere else. [`ServiceConfig::from_env_with`] therefore refuses to start such a
//! process without key files and a database file.

use crate::{SpacesdDb, SpacesdError, SpacesdState, StorageLimits};
use atproto_spaces::is_atproto_did;
use atproto_spaces::kem::P256SecretKey;
use atproto_spaces::tokens::{SpaceSigningKey, ATPROTO_KEY_ID};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

const DEFAULT_BIND: &str = "127.0.0.1:4100";
/// A hex key plus a trailing newline is 66 bytes. Anything larger is the wrong file.
const MAX_KEY_FILE_BYTES: u64 = 128;

/// Validated settings for one `atproto-spacesd` process.
pub struct ServiceConfig {
    pub bind: SocketAddr,
    db: SpacesdDb,
    service_did: Option<String>,
    endpoint: Option<String>,
    allow_http_did_web: bool,
    keys: Option<(P256SecretKey, P256SecretKey)>,
    storage_limits: StorageLimits,
}

impl ServiceConfig {
    /// Read the `SPACESD_*` settings through `lookup`, treating blank values as unset.
    pub fn from_env_with(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, SpacesdError> {
        let setting = |name: &str| {
            lookup(name)
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        };

        let bind = setting("SPACESD_BIND").unwrap_or_else(|| DEFAULT_BIND.to_string());
        let bind = bind.parse().map_err(|_| {
            config_error(format!("SPACESD_BIND is not an address and port: {bind}"))
        })?;
        let db = SpacesdDb::from(setting("SPACESD_DB_PATH").unwrap_or_default());
        let service_did = setting("SPACESD_SERVICE_DID");
        if let Some(did) = service_did.as_deref().filter(|did| !is_atproto_did(did)) {
            return Err(config_error(format!(
                "SPACESD_SERVICE_DID must be a did:plc or did:web DID: {did}"
            )));
        }

        let keys = match (
            setting("SPACESD_SIGNING_KEY_FILE"),
            setting("SPACESD_KEM_KEY_FILE"),
        ) {
            (Some(signing), Some(kem)) => {
                let signing = load_p256_key_file("SPACESD_SIGNING_KEY_FILE", Path::new(&signing))?;
                let kem = load_p256_key_file("SPACESD_KEM_KEY_FILE", Path::new(&kem))?;
                if signing == kem {
                    return Err(config_error(
                        "SPACESD_SIGNING_KEY_FILE and SPACESD_KEM_KEY_FILE hold the same key",
                    ));
                }
                Some((signing, kem))
            }
            (None, None) => None,
            _ => {
                return Err(config_error(
                    "set SPACESD_SIGNING_KEY_FILE and SPACESD_KEM_KEY_FILE together",
                ))
            }
        };

        if let Some(did) = service_did.as_deref().filter(|did| !is_local_did(did)) {
            if keys.is_none() {
                return Err(config_error(format!(
                    "{did} is a public DID: set SPACESD_SIGNING_KEY_FILE and \
                     SPACESD_KEM_KEY_FILE so its keys survive a restart"
                )));
            }
            if db == SpacesdDb::Memory {
                return Err(config_error(format!(
                    "{did} is a public DID: set SPACESD_DB_PATH to a file so its records \
                     survive a restart"
                )));
            }
        }

        let limit = |name: &str, default: u64| match setting(name) {
            None => Ok(default),
            Some(raw) => raw.parse().ok().filter(|bytes| *bytes > 0).ok_or_else(|| {
                config_error(format!("{name} is not a number of bytes above 0: {raw}"))
            }),
        };
        let defaults = StorageLimits::default();
        let storage_limits = StorageLimits {
            account_bytes: limit(
                "SPACESD_ACCOUNT_STORAGE_LIMIT_BYTES",
                defaults.account_bytes,
            )?,
            total_bytes: limit("SPACESD_TOTAL_STORAGE_LIMIT_BYTES", defaults.total_bytes)?,
        };
        if storage_limits.account_bytes > storage_limits.total_bytes {
            return Err(config_error(
                "SPACESD_ACCOUNT_STORAGE_LIMIT_BYTES is above SPACESD_TOTAL_STORAGE_LIMIT_BYTES",
            ));
        }

        Ok(Self {
            bind,
            db,
            service_did,
            endpoint: setting("SPACESD_ENDPOINT"),
            allow_http_did_web: matches!(
                setting("SPACESD_ALLOW_HTTP_DID_WEB").as_deref(),
                Some("1" | "true")
            ),
            keys,
            storage_limits,
        })
    }

    /// Whether this process will generate keys that disappear when it stops.
    pub fn uses_temporary_keys(&self) -> bool {
        self.keys.is_none()
    }

    /// Open the database and build the state for a listener bound to `local_addr`.
    pub fn into_state(self, local_addr: SocketAddr) -> Result<SpacesdState, SpacesdError> {
        let service_did = self
            .service_did
            .unwrap_or_else(|| format!("did:web:127.0.0.1%3A{}", local_addr.port()));
        let mut state = match self.keys {
            Some((signing, kem)) => SpacesdState::with_keys(
                service_did,
                SpaceSigningKey::from_p256_secret(&signing, ATPROTO_KEY_ID),
                kem,
                self.db,
            )?,
            None => SpacesdState::new(service_did, self.db)?,
        };
        state.set_storage_limits(self.storage_limits);
        if self.allow_http_did_web {
            state.set_allow_insecure_http_did_web(true);
        }
        if let Some(endpoint) = self.endpoint {
            state.set_endpoint_url(endpoint);
        } else if local_addr.ip().is_loopback() && is_local_did(&state.service_did) {
            state.set_endpoint_url(format!("http://{local_addr}"));
        }
        Ok(state)
    }
}

fn config_error(message: impl Into<String>) -> SpacesdError {
    SpacesdError::Config(message.into())
}

/// `did:web` hosts that only this machine can resolve.
fn is_local_did(did: &str) -> bool {
    let Some(rest) = did.strip_prefix("did:web:") else {
        return false;
    };
    let authority = rest.split(':').next().unwrap_or_default();
    let host = authority
        .to_ascii_lowercase()
        .split("%3a")
        .next()
        .unwrap_or_default()
        .to_string();
    host == "localhost" || host == "127.0.0.1"
}

/// Load a P-256 secret stored as 32 raw bytes or 64 hex characters.
fn load_p256_key_file(name: &str, path: &Path) -> Result<P256SecretKey, SpacesdError> {
    let fail = |what: String| config_error(format!("{name} {}: {what}", path.display()));
    let file = std::fs::File::open(path).map_err(|e| fail(e.to_string()))?;
    let metadata = file.metadata().map_err(|e| fail(e.to_string()))?;
    if !metadata.is_file() {
        return Err(fail("not a regular file".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(fail(
                "readable by other accounts; set its mode to 0600 or 0400".into(),
            ));
        }
    }

    let mut bytes = Vec::new();
    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| fail(e.to_string()))?;
    let decoded = if bytes.len() == 32 {
        bytes
    } else {
        hex::decode(bytes.trim_ascii())
            .ok()
            .filter(|key| key.len() == 32)
            .ok_or_else(|| fail("must hold 32 raw bytes or 64 hex characters".into()))?
    };
    P256SecretKey::from_slice(&decoded).map_err(|_| fail("not a valid P-256 secret key".into()))
}

/// `GET /health`: 200 while stored data can be read, 503 otherwise.
///
/// The probe reads a table, because SQLite answers a bare `SELECT 1` without touching the file.
pub(crate) async fn health(State(state): State<Arc<SpacesdState>>) -> Response {
    let probe = state
        .db
        .read(|conn| {
            Ok(
                conn.query_row("SELECT EXISTS (SELECT 1 FROM space_records)", [], |row| {
                    row.get::<_, bool>(0)
                })?,
            )
        })
        .await;
    match probe {
        Ok(_) => Json(json!({ "status": "ok" })).into_response(),
        Err(error) => {
            eprintln!("atproto-spacesd health check failed: {error}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "unavailable" })),
            )
                .into_response()
        }
    }
}

/// Resolve on SIGTERM, which service managers and `docker stop` send, or on Ctrl-C.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    const SIGNING: [u8; 32] = [0x11; 32];
    const KEM: [u8; 32] = [0x22; 32];

    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
            }
        }

        fn write(&self, name: &str, contents: impl AsRef<[u8]>, mode: u32) -> String {
            let path = self.path(name);
            // An earlier write may have left the file read-only.
            if path.exists() {
                std::fs::remove_file(&path).unwrap();
            }
            std::fs::write(&path, contents).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path.display().to_string()
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn public_settings(&self) -> Vec<(&'static str, String)> {
            vec![
                ("SPACESD_SERVICE_DID", "did:web:spaces.example.com".into()),
                (
                    "SPACESD_SIGNING_KEY_FILE",
                    self.write("signing", SIGNING, 0o600),
                ),
                (
                    "SPACESD_KEM_KEY_FILE",
                    self.write("kem", format!("{}\n", hex::encode(KEM)), 0o400),
                ),
                (
                    "SPACESD_DB_PATH",
                    self.path("spaces.sqlite").display().to_string(),
                ),
            ]
        }
    }

    fn load(settings: &[(&'static str, String)]) -> Result<ServiceConfig, SpacesdError> {
        ServiceConfig::from_env_with(|name| {
            settings
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.clone())
        })
    }

    fn refusal(settings: &[(&'static str, String)]) -> String {
        load(settings)
            .err()
            .expect("settings must be refused")
            .to_string()
    }

    fn set(settings: &mut [(&'static str, String)], name: &str, value: &str) {
        settings.iter_mut().find(|(key, _)| *key == name).unwrap().1 = value.into();
    }

    #[test]
    fn storage_limits_are_byte_counts_with_defaults() {
        const ACCOUNT: &str = "SPACESD_ACCOUNT_STORAGE_LIMIT_BYTES";
        const TOTAL: &str = "SPACESD_TOTAL_STORAGE_LIMIT_BYTES";
        let addr: SocketAddr = "127.0.0.1:4100".parse().unwrap();
        let limits = |settings: &[(&'static str, String)]| {
            let state = load(settings).unwrap().into_state(addr).unwrap();
            (
                state.storage_limits.account_bytes,
                state.storage_limits.total_bytes,
            )
        };
        assert_eq!(limits(&[]), (1 << 30, 20 << 30));
        assert_eq!(
            limits(&[(ACCOUNT, "5000".into()), (TOTAL, "9000".into())]),
            (5000, 9000)
        );
        for wrong in ["0", "-1", "1GB", "1.5"] {
            assert!(refusal(&[(ACCOUNT, wrong.into())]).contains(ACCOUNT));
            assert!(refusal(&[(TOTAL, wrong.into())]).contains(TOTAL));
        }
        // One account's limit above everyone's would never be reached.
        assert!(refusal(&[(TOTAL, "9000".into())]).contains(TOTAL));
    }

    #[test]
    fn local_run_needs_no_settings() {
        let config = load(&[]).unwrap();
        assert!(config.uses_temporary_keys());
        let addr: SocketAddr = "127.0.0.1:4100".parse().unwrap();
        assert_eq!(config.bind, addr);
        let state = config.into_state(addr).unwrap();
        assert_eq!(state.service_did, "did:web:127.0.0.1%3A4100");
        assert_eq!(state.endpoint_url(), "http://127.0.0.1:4100");
    }

    #[test]
    fn local_dids_are_recognised_exactly() {
        for did in [
            "did:web:localhost",
            "did:web:localhost%3A4100",
            "did:web:127.0.0.1%3a4100",
        ] {
            assert!(is_local_did(did), "{did}");
        }
        for did in [
            "did:web:localhost.example.com",
            "did:web:127.0.0.1.example.com",
            "did:web:spaces.example.com",
            "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
        ] {
            assert!(!is_local_did(did), "{did}");
        }
    }

    #[test]
    fn public_did_keeps_its_keys_across_restarts() {
        let fixture = Fixture::new();
        let settings = fixture.public_settings();
        let addr: SocketAddr = "127.0.0.1:4100".parse().unwrap();
        for _ in 0..2 {
            let state = load(&settings).unwrap().into_state(addr).unwrap();
            assert_eq!(
                state.signing_key.verifying_key(),
                SpaceSigningKey::from_p256_secret(
                    &P256SecretKey::from_slice(&SIGNING).unwrap(),
                    ATPROTO_KEY_ID
                )
                .verifying_key()
            );
            assert_eq!(state.kem_key, P256SecretKey::from_slice(&KEM).unwrap());
            assert_eq!(
                state.endpoint_url(),
                "https://spaces.example.com",
                "a public DID behind a proxy must not advertise the loopback listener"
            );
        }
    }

    #[test]
    fn public_did_requires_key_files_and_a_database_file() {
        let fixture = Fixture::new();
        let mut settings = fixture.public_settings();
        settings.retain(|(name, _)| !name.ends_with("_KEY_FILE"));
        assert!(refusal(&settings).contains("SPACESD_SIGNING_KEY_FILE"));

        for memory in ["", ":memory:"] {
            let mut settings = fixture.public_settings();
            set(&mut settings, "SPACESD_DB_PATH", memory);
            assert!(refusal(&settings).contains("SPACESD_DB_PATH"));
        }
    }

    #[test]
    fn key_files_come_as_a_distinct_pair() {
        let fixture = Fixture::new();
        for missing in ["SPACESD_SIGNING_KEY_FILE", "SPACESD_KEM_KEY_FILE"] {
            let mut settings = fixture.public_settings();
            settings.retain(|(name, _)| *name != missing);
            assert!(refusal(&settings).contains("together"));
        }

        let mut settings = fixture.public_settings();
        let copy = fixture.write("copy", SIGNING, 0o600);
        set(&mut settings, "SPACESD_KEM_KEY_FILE", &copy);
        assert!(refusal(&settings).contains("same key"));
    }

    #[test]
    fn unsafe_or_malformed_key_files_are_refused() {
        let fixture = Fixture::new();
        let directory = fixture.path("directory");
        std::fs::create_dir(&directory).unwrap();
        for (path, reason) in [
            (fixture.write("shared", SIGNING, 0o640), "0600"),
            (fixture.write("short", [1u8; 31], 0o600), "32 raw bytes"),
            (
                fixture.write("long", "ab".repeat(33), 0o600),
                "32 raw bytes",
            ),
            (fixture.write("zero", [0u8; 32], 0o600), "P-256"),
            (directory.display().to_string(), "regular file"),
        ] {
            let mut settings = fixture.public_settings();
            set(&mut settings, "SPACESD_KEM_KEY_FILE", &path);
            let message = refusal(&settings);
            assert!(message.contains(reason), "{message}");
        }
    }

    #[test]
    fn malformed_address_and_did_are_refused() {
        assert!(refusal(&[("SPACESD_BIND", "4100".into())]).contains("SPACESD_BIND"));
        assert!(
            refusal(&[("SPACESD_SERVICE_DID", "spaces.example.com".into())])
                .contains("SPACESD_SERVICE_DID")
        );
    }

    #[test]
    fn new_database_file_is_private_and_commits_durably() {
        let fixture = Fixture::new();
        let path = fixture.path("nested/spaces.sqlite");
        let conn = crate::db::init_connection(&SpacesdDb::File(path.clone())).unwrap();
        let synchronous: i64 = conn
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .unwrap();
        assert_eq!(synchronous, 2, "commits must reach the disk before a reply");
        for name in ["", "-wal", "-shm"] {
            let file = PathBuf::from(format!("{}{name}", path.display()));
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", file.display());
        }
    }
}
