use crate::SpacesdError;
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpacesdDb {
    Memory,
    File(PathBuf),
}

impl From<&str> for SpacesdDb {
    fn from(s: &str) -> Self {
        if s.is_empty() || s == ":memory:" {
            Self::Memory
        } else {
            Self::File(PathBuf::from(s))
        }
    }
}

impl From<String> for SpacesdDb {
    fn from(s: String) -> Self {
        Self::from(s.as_str())
    }
}

impl From<&String> for SpacesdDb {
    fn from(s: &String) -> Self {
        Self::from(s.as_str())
    }
}

impl From<&Path> for SpacesdDb {
    fn from(p: &Path) -> Self {
        if p == Path::new(":memory:") {
            Self::Memory
        } else {
            Self::File(p.to_path_buf())
        }
    }
}

impl From<PathBuf> for SpacesdDb {
    fn from(p: PathBuf) -> Self {
        Self::from(p.as_path())
    }
}

impl From<&PathBuf> for SpacesdDb {
    fn from(p: &PathBuf) -> Self {
        Self::from(p.as_path())
    }
}

impl<T: Into<SpacesdDb>> From<Option<T>> for SpacesdDb {
    fn from(opt: Option<T>) -> Self {
        match opt {
            Some(v) => v.into(),
            None => Self::Memory,
        }
    }
}

fn default_reader_pool_size() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(4, 16)
}

#[derive(Clone)]
struct ReaderPool {
    conns: Arc<Mutex<Vec<Connection>>>,
    sem: Arc<Semaphore>,
}

struct PooledReader {
    conn: Option<Connection>,
    conns: Arc<Mutex<Vec<Connection>>>,
    _permit: OwnedSemaphorePermit,
}

impl PooledReader {
    fn as_ref(&self) -> &Connection {
        self.conn
            .as_ref()
            .expect("pooled reader connection missing")
    }
}

impl Drop for PooledReader {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.conns
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(conn);
        }
    }
}

/// Split SQLite pool: one serialized writer connection plus a bounded pool of read-only WAL
/// connections for file-backed databases, falling back to a single connection for `:memory:`.
#[derive(Clone)]
pub(crate) struct DbPool {
    writer: Arc<Mutex<Connection>>,
    write_sem: Arc<Semaphore>,
    readers: Option<ReaderPool>,
}

impl DbPool {
    pub(crate) fn open(target: &SpacesdDb) -> Result<Self, SpacesdError> {
        let writer = init_connection(target)?;
        let readers = match target {
            SpacesdDb::Memory => None,
            SpacesdDb::File(path) => {
                let pool_size = default_reader_pool_size();
                let mut conns = Vec::with_capacity(pool_size);
                for _ in 0..pool_size {
                    conns.push(open_reader_connection(path)?);
                }
                Some(ReaderPool {
                    conns: Arc::new(Mutex::new(conns)),
                    sem: Arc::new(Semaphore::new(pool_size)),
                })
            }
        };
        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            write_sem: Arc::new(Semaphore::new(1)),
            readers,
        })
    }

    pub(crate) async fn read<T, F>(&self, f: F) -> Result<T, SpacesdError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, SpacesdError> + Send + 'static,
    {
        if let Some(readers) = &self.readers {
            let permit = readers
                .sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| SpacesdError::Internal("reader pool closed".into()))?;
            let conns = Arc::clone(&readers.conns);
            tokio::task::spawn_blocking(move || {
                let conn = conns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pop()
                    .ok_or_else(|| SpacesdError::Internal("reader pool exhausted".into()))?;
                let guard = PooledReader {
                    conn: Some(conn),
                    conns,
                    _permit: permit,
                };
                f(guard.as_ref())
            })
            .await
            .map_err(|e| SpacesdError::Internal(format!("blocking read task failed: {e}")))?
        } else {
            let permit = self
                .write_sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| SpacesdError::Internal("writer pool closed".into()))?;
            let writer = Arc::clone(&self.writer);
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let conn = writer
                    .lock()
                    .map_err(|_| SpacesdError::Internal("spacesd db mutex poisoned".into()))?;
                f(&conn)
            })
            .await
            .map_err(|e| SpacesdError::Internal(format!("blocking read task failed: {e}")))?
        }
    }

    pub(crate) async fn write<T, F>(&self, f: F) -> Result<T, SpacesdError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, SpacesdError> + Send + 'static,
    {
        let permit = self
            .write_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| SpacesdError::Internal("writer pool closed".into()))?;
        let writer = Arc::clone(&self.writer);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut conn = writer
                .lock()
                .map_err(|_| SpacesdError::Internal("spacesd db mutex poisoned".into()))?;
            f(&mut conn)
        })
        .await
        .map_err(|e| SpacesdError::Internal(format!("blocking write task failed: {e}")))?
    }

    #[cfg(test)]
    pub(crate) fn writer_lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.writer.lock().expect("spacesd writer mutex poisoned")
    }

    #[cfg(test)]
    pub(crate) fn reader_count(&self) -> usize {
        self.readers.as_ref().map_or(0, |r| {
            r.conns.lock().unwrap_or_else(|e| e.into_inner()).len()
        })
    }
}

fn open_reader_connection(path: &Path) -> Result<Connection, SpacesdError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "query_only", "ON")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    Ok(conn)
}

pub(crate) fn init_connection(target: &SpacesdDb) -> Result<Connection, SpacesdError> {
    let conn = match target {
        SpacesdDb::Memory => Connection::open_in_memory()?,
        SpacesdDb::File(path) => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|e| {
                    SpacesdError::Internal(format!(
                        "create db parent dir {}: {e}",
                        parent.display()
                    ))
                })?;
            }
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            let conn = Connection::open_with_flags(path, flags)?;
            conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn
        }
    };
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS space_records (
             space_uri TEXT NOT NULL,
             writer_did TEXT NOT NULL,
             collection TEXT NOT NULL,
             rkey TEXT NOT NULL,
             record_json TEXT NOT NULL,
             rev TEXT NOT NULL,
             deleted INTEGER NOT NULL DEFAULT 0,
             updated_at INTEGER NOT NULL,
             PRIMARY KEY (space_uri, writer_did, collection, rkey)
         );
         CREATE INDEX IF NOT EXISTS idx_space_records_list
             ON space_records (space_uri, writer_did, collection, rkey);
         CREATE INDEX IF NOT EXISTS idx_space_records_rev
             ON space_records (space_uri, writer_did, rev);

         CREATE TABLE IF NOT EXISTS space_capabilities (
             space_uri TEXT NOT NULL,
             owner_did TEXT NOT NULL,
             cap_pubkey_hex TEXT NOT NULL,
             revoked INTEGER NOT NULL DEFAULT 0,
             created_at INTEGER NOT NULL,
             PRIMARY KEY (space_uri, cap_pubkey_hex)
         );
         CREATE INDEX IF NOT EXISTS idx_space_capabilities_owner
             ON space_capabilities (space_uri, owner_did);

         CREATE TABLE IF NOT EXISTS space_used_jtis (
             jti TEXT PRIMARY KEY,
             expires_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_space_used_jtis_exp
             ON space_used_jtis (expires_at);

         CREATE TABLE IF NOT EXISTS space_credential_bindings (
             cred_jti TEXT PRIMARY KEY,
             space_uri TEXT NOT NULL,
             cap_pubkey_hex TEXT,
             expires_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_space_credential_bindings_exp
             ON space_credential_bindings (expires_at);",
    )?;
    Ok(conn)
}

const TID_CHARS: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";

pub(crate) fn encode_tid_raw(val: u64) -> String {
    let masked = val & ((1u64 << 63) - 1);
    let mut out = [b'2'; 13];
    let mut cur = masked;
    for i in (0..13).rev() {
        out[i] = TID_CHARS[(cur & 0x1f) as usize];
        cur >>= 5;
    }
    String::from_utf8(out.to_vec()).expect("TID_CHARS is valid ASCII")
}

pub(crate) fn decode_tid_raw(tid: &str) -> Option<u64> {
    if tid.len() != 13 {
        return None;
    }
    let bytes = tid.as_bytes();
    if !matches!(bytes[0], b'2'..=b'7' | b'a'..=b'j') {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        let digit = TID_CHARS.iter().position(|&c| c == b)? as u64;
        acc = (acc << 5) | digit;
    }
    Some(acc)
}

pub(crate) fn next_monotonic_tid(now_secs: u64, prev_rev: Option<&str>) -> String {
    let now_micros = now_secs.saturating_mul(1_000_000);
    let candidate = (now_micros << 10) & ((1u64 << 63) - 1);
    let next = match prev_rev.and_then(decode_tid_raw) {
        Some(prev) if prev >= candidate => prev.saturating_add(1),
        _ => candidate,
    };
    encode_tid_raw(next)
}
