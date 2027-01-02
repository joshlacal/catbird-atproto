use crate::lthash::{
    compute_dagcbor_cid, compute_inventory_element_hash, LtHash, LTHASH_COMMITMENT_BYTES,
};
use crate::{storage, SpacesdError};
use rusqlite::{params, Connection, OpenFlags, Transaction, TransactionBehavior};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const WAL_SIZE_LIMIT_BYTES: i64 = 64 * 1024 * 1024;

pub(crate) const CURRENT_SCHEMA_VERSION: i32 = 3;

/// Named migration identifier for PR #84 so concurrent v3 schema migrations (e.g. PR #86) can
/// each run exactly once regardless of merge order or existing `user_version`.
pub(crate) const RECLAIM_DELETED_SPACE_STORAGE_MIGRATION: &str = "v3_reclaim_deleted_space_storage";

/// Named migration identifier for PR #86 so concurrent v3 schema migrations (e.g. PR #84) can
/// each run exactly once regardless of merge order or existing `user_version`.
pub(crate) const CHUNKED_ACCOUNT_DELETION_MIGRATION: &str = "v3_chunked_account_deletion";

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
    #[cfg(test)]
    write_count: Arc<std::sync::atomic::AtomicUsize>,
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
            #[cfg(test)]
            write_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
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
        #[cfg(test)]
        self.write_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
    pub(crate) fn write_count(&self) -> usize {
        self.write_count.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn reset_write_count(&self) {
        self.write_count
            .store(0, std::sync::atomic::Ordering::Relaxed);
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

pub(crate) fn cid_for_stored_json(record_json: &str) -> Result<cid::Cid, SpacesdError> {
    let val: petrel_core::Value = petrel_core::from_json_strict(record_json.as_bytes())
        .map_err(|e| SpacesdError::Internal(format!("stored record JSON invalid: {e}")))?;
    let dagcbor = petrel_core::to_dag_cbor(&val)
        .map_err(|e| SpacesdError::Internal(format!("stored record DAG-CBOR encode: {e}")))?;
    Ok(compute_dagcbor_cid(&dagcbor))
}

/// Create a missing database file for this account alone. SQLite copies its mode to the WAL files.
fn create_private_file(path: &Path) -> Result<(), SpacesdError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(SpacesdError::Internal(format!(
            "create db file {}: {e}",
            path.display()
        ))),
    }
}

pub(crate) fn init_connection(target: &SpacesdDb) -> Result<Connection, SpacesdError> {
    let mut conn = match target {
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
            create_private_file(path)?;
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
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    // Overwrite deleted rows, so that a deleted record does not stay readable in the file or in
    // later backups of it. Give the disk space of a large deletion's WAL back afterwards.
    conn.pragma_update(None, "secure_delete", "ON")?;
    conn.pragma_update(None, "journal_size_limit", WAL_SIZE_LIMIT_BYTES)?;
    migrate_if_needed(&mut conn)?;
    Ok(conn)
}

fn has_applied_migration(conn: &Connection, name: &str) -> Result<bool, SpacesdError> {
    let table_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'space_schema_migrations')",
        [],
        |row| row.get(0),
    )?;
    if !table_exists {
        return Ok(false);
    }
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM space_schema_migrations WHERE name = ?1)",
        params![name],
        |row| row.get(0),
    )?)
}

fn migrate_if_needed(conn: &mut Connection) -> Result<(), SpacesdError> {
    let version: i32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version >= CURRENT_SCHEMA_VERSION
        && has_applied_migration(conn, RECLAIM_DELETED_SPACE_STORAGE_MIGRATION)?
        && has_applied_migration(conn, CHUNKED_ACCOUNT_DELETION_MIGRATION)?
    {
        return Ok(());
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let tx_version: i32 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let reclaim_applied = has_applied_migration(&tx, RECLAIM_DELETED_SPACE_STORAGE_MIGRATION)?;
    let chunked_deletion_applied = has_applied_migration(&tx, CHUNKED_ACCOUNT_DELETION_MIGRATION)?;
    if tx_version >= CURRENT_SCHEMA_VERSION && reclaim_applied && chunked_deletion_applied {
        tx.commit()?;
        return Ok(());
    }

    if tx_version < 1 {
        create_space_tables(&tx)?;
    }
    if tx_version < 2 {
        storage::create_storage_accounting(&tx)?;
    }
    if !reclaim_applied || !chunked_deletion_applied {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS space_schema_migrations (
                 name TEXT PRIMARY KEY
             ) WITHOUT ROWID;",
        )?;
    }
    if !reclaim_applied {
        storage::migrate_reclaim_deleted_space_storage(&tx)?;
        tx.execute(
            "INSERT INTO space_schema_migrations (name) VALUES (?1)",
            params![RECLAIM_DELETED_SPACE_STORAGE_MIGRATION],
        )?;
    }
    if !chunked_deletion_applied {
        migrate_chunked_account_deletion(&tx)?;
        tx.execute(
            "INSERT INTO space_schema_migrations (name) VALUES (?1)",
            params![CHUNKED_ACCOUNT_DELETION_MIGRATION],
        )?;
    }

    if tx_version < CURRENT_SCHEMA_VERSION {
        tx.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)?;
    }
    tx.commit()?;
    Ok(())
}

/// Named migration for PR #86: index `space_credential_bindings(space_uri)` and install durable,
/// resumable chunked account deletion support (trigger suppression + pending deletion state).
fn migrate_chunked_account_deletion(tx: &Transaction<'_>) -> Result<(), SpacesdError> {
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_space_credential_bindings_space_uri
             ON space_credential_bindings (space_uri);",
    )?;
    storage::create_bulk_delete_support(tx)
}

/// Schema version 1: records, their materialized commitments, capabilities and replay state.
fn create_space_tables(tx: &Transaction<'_>) -> Result<(), SpacesdError> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS space_records (
             space_uri TEXT NOT NULL,
             writer_did TEXT NOT NULL,
             collection TEXT NOT NULL,
             rkey TEXT NOT NULL,
             record_json TEXT NOT NULL,
             cid TEXT,
             rev TEXT NOT NULL,
             deleted INTEGER NOT NULL DEFAULT 0,
             updated_at INTEGER NOT NULL,
             PRIMARY KEY (space_uri, writer_did, collection, rkey)
         );

         CREATE TABLE IF NOT EXISTS space_writers (
             space_uri TEXT NOT NULL,
             writer_did TEXT NOT NULL,
             latest_rev TEXT NOT NULL,
             lthash_state BLOB NOT NULL,
             commitment BLOB NOT NULL,
             PRIMARY KEY (space_uri, writer_did)
         );

         CREATE TABLE IF NOT EXISTS space_inventory_state (
             space_uri TEXT PRIMARY KEY,
             latest_rev TEXT NOT NULL,
             writer_count INTEGER NOT NULL,
             lthash_state BLOB NOT NULL,
             commitment BLOB NOT NULL
         );

         CREATE TABLE IF NOT EXISTS space_capabilities (
             space_uri TEXT NOT NULL,
             owner_did TEXT NOT NULL,
             cap_pubkey_hex TEXT NOT NULL,
             revoked INTEGER NOT NULL DEFAULT 0,
             created_at INTEGER NOT NULL,
             PRIMARY KEY (space_uri, cap_pubkey_hex)
         );

         CREATE TABLE IF NOT EXISTS space_used_jtis (
             jti TEXT PRIMARY KEY,
             expires_at INTEGER NOT NULL
         );",
    )?;

    if !table_has_column(tx, "space_records", "cid")? {
        tx.execute("ALTER TABLE space_records ADD COLUMN cid TEXT", [])?;
    }

    tx.execute_batch(
        "DROP INDEX IF EXISTS idx_space_records_list;
         CREATE INDEX IF NOT EXISTS idx_space_records_rev
             ON space_records (space_uri, writer_did, rev);
         CREATE INDEX IF NOT EXISTS idx_space_records_space_rev
             ON space_records (space_uri, rev);
         CREATE INDEX IF NOT EXISTS idx_space_writers_rev
             ON space_writers (space_uri, latest_rev, writer_did);
         CREATE INDEX IF NOT EXISTS idx_space_capabilities_owner
             ON space_capabilities (space_uri, owner_did);
         CREATE INDEX IF NOT EXISTS idx_space_used_jtis_exp
             ON space_used_jtis (expires_at);

         CREATE TABLE IF NOT EXISTS space_credential_bindings (
             cred_jti TEXT PRIMARY KEY,
             space_uri TEXT NOT NULL,
             cap_pubkey_hex TEXT,
             expires_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_space_credential_bindings_exp
             ON space_credential_bindings (expires_at);
         CREATE INDEX IF NOT EXISTS idx_space_credential_bindings_space_uri
             ON space_credential_bindings (space_uri);",
    )?;

    backfill_cids_and_commitments(tx)
}

fn table_has_column(tx: &Transaction<'_>, table: &str, column: &str) -> Result<bool, SpacesdError> {
    let mut stmt = tx.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn backfill_cids_and_commitments(tx: &Transaction<'_>) -> Result<(), SpacesdError> {
    // 1. Backfill missing CIDs on live rows and ensure deleted rows have NULL CID.
    let missing_cids: Vec<(String, String, String, String, String)> = {
        let mut stmt = tx.prepare(
            "SELECT space_uri, writer_did, collection, rkey, record_json
               FROM space_records
              WHERE deleted = 0 AND cid IS NULL",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };
    if !missing_cids.is_empty() {
        let mut update_stmt = tx.prepare(
            "UPDATE space_records
                SET cid = ?1
              WHERE space_uri = ?2 AND writer_did = ?3 AND collection = ?4 AND rkey = ?5",
        )?;
        for (space_uri, writer_did, collection, rkey, record_json) in missing_cids {
            let cid = cid_for_stored_json(&record_json)?;
            update_stmt.execute(params![
                cid.to_string(),
                space_uri,
                writer_did,
                collection,
                rkey
            ])?;
        }
    }
    tx.execute(
        "UPDATE space_records SET cid = NULL WHERE deleted != 0 AND cid IS NOT NULL",
        [],
    )?;

    // 2. Rebuild materialized space_writers and space_inventory_state from space_records.
    tx.execute("DELETE FROM space_writers", [])?;
    tx.execute("DELETE FROM space_inventory_state", [])?;

    let mut grouped: BTreeMap<(String, String), (String, LtHash)> = BTreeMap::new();
    {
        let mut stmt = tx.prepare(
            "SELECT space_uri, writer_did, collection, rkey, cid, rev, deleted
               FROM space_records
              ORDER BY space_uri ASC, writer_did ASC, collection ASC, rkey ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let space_uri: String = row.get(0)?;
            let writer_did: String = row.get(1)?;
            let collection: String = row.get(2)?;
            let rkey: String = row.get(3)?;
            let cid_opt: Option<String> = row.get(4)?;
            let rev: String = row.get(5)?;
            let deleted: i64 = row.get(6)?;

            let entry = grouped
                .entry((space_uri, writer_did))
                .or_insert_with(|| (String::new(), LtHash::empty()));
            if rev > entry.0 {
                entry.0 = rev;
            }
            if deleted == 0 {
                let cid_str = cid_opt.ok_or_else(|| {
                    SpacesdError::Internal("live record missing cid during migration".into())
                })?;
                let cid: cid::Cid = cid_str.parse().map_err(|e| {
                    SpacesdError::Internal(format!("invalid stored cid {cid_str}: {e}"))
                })?;
                entry.1.add_record(&collection, &rkey, &cid);
            }
        }
    }

    let mut spaces: BTreeMap<String, (String, i64, LtHash)> = BTreeMap::new();
    {
        let mut insert_writer = tx.prepare(
            "INSERT INTO space_writers (space_uri, writer_did, latest_rev, lthash_state, commitment)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for ((space_uri, writer_did), (latest_rev, writer_lt)) in grouped {
            let state_bytes = writer_lt.checksum();
            let commitment: [u8; LTHASH_COMMITMENT_BYTES] = writer_lt.commitment();
            insert_writer.execute(params![
                space_uri,
                writer_did,
                latest_rev,
                state_bytes.as_slice(),
                commitment.as_slice(),
            ])?;

            let elem =
                compute_inventory_element_hash(&writer_did, &latest_rev, &latest_rev, &commitment)
                    .map_err(|e| SpacesdError::Internal(e.to_string()))?;
            let space_entry = spaces
                .entry(space_uri)
                .or_insert_with(|| (String::new(), 0i64, LtHash::empty()));
            if latest_rev > space_entry.0 {
                space_entry.0 = latest_rev;
            }
            space_entry.1 += 1;
            space_entry.2.add(&elem);
        }
    }

    {
        let mut insert_inv = tx.prepare(
            "INSERT INTO space_inventory_state (space_uri, latest_rev, writer_count, lthash_state, commitment)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for (space_uri, (latest_rev, writer_count, inv_lt)) in spaces {
            let state_bytes = inv_lt.checksum();
            let commitment = inv_lt.commitment();
            insert_inv.execute(params![
                space_uri,
                latest_rev,
                writer_count,
                state_bytes.as_slice(),
                commitment.as_slice(),
            ])?;
        }
    }

    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lthash::{compute_inventory_element_hash, LtHash, STATE_BYTES as LTHASH_BYTES};
    use rusqlite::Connection;

    fn explain_plan(conn: &Connection, sql: &str) -> Vec<String> {
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .expect("prepare EXPLAIN QUERY PLAN");
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(3))
            .expect("query EXPLAIN QUERY PLAN");
        rows.map(|r| r.expect("plan row")).collect()
    }

    type WriterCommitments = BTreeMap<String, (String, [u8; LTHASH_COMMITMENT_BYTES])>;
    type InventorySummary = Option<(String, i64, [u8; LTHASH_COMMITMENT_BYTES])>;

    fn full_recompute_commitments(
        conn: &Connection,
        space_uri: &str,
    ) -> (WriterCommitments, InventorySummary) {
        let mut stmt = conn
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

    #[test]
    fn migration_backfills_pre_migration_db_and_is_idempotent() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();

        let space_a =
            "at:space/did:plc:alice00000000000000000000/blue.catbird.partridge.conversation/conv-1";
        let space_b =
            "at:space/did:plc:bob0000000000000000000000/blue.catbird.partridge.conversation/conv-2";
        let alice = "did:plc:alice00000000000000000000";
        let bob = "did:plc:bob0000000000000000000000";
        let carol = "did:plc:carol00000000000000000000";

        // Create a pre-migration database (user_version = 0, no cid column, idx_space_records_list present).
        {
            let raw = Connection::open(&path).unwrap();
            raw.execute_batch(
                "CREATE TABLE space_records (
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
                 CREATE INDEX idx_space_records_list
                     ON space_records (space_uri, writer_did, collection, rkey);
                 CREATE INDEX idx_space_records_rev
                     ON space_records (space_uri, writer_did, rev);
                 CREATE TABLE space_capabilities (
                     space_uri TEXT NOT NULL,
                     owner_did TEXT NOT NULL,
                     cap_pubkey_hex TEXT NOT NULL,
                     revoked INTEGER NOT NULL DEFAULT 0,
                     created_at INTEGER NOT NULL,
                     PRIMARY KEY (space_uri, cap_pubkey_hex)
                 );
                 CREATE INDEX idx_space_capabilities_owner
                     ON space_capabilities (space_uri, owner_did);
                 CREATE TABLE space_used_jtis (
                     jti TEXT PRIMARY KEY,
                     expires_at INTEGER NOT NULL
                 );
                 CREATE INDEX idx_space_used_jtis_exp
                     ON space_used_jtis (expires_at);",
            )
            .unwrap();

            // Space A: Alice has 2 live + 1 deleted; Bob has 1 live; Carol has only 1 deleted tombstone.
            raw.execute(
                "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, rev, deleted, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1000)",
                params![space_a, alice, "app.bsky.feed.post", "3l2aaaaaaaaa1", r#"{"seq":1}"#, "3l2aaaaaaaaa1", 0],
            ).unwrap();
            raw.execute(
                "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, rev, deleted, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1001)",
                params![space_a, alice, "app.bsky.feed.post", "3l2aaaaaaaaa2", r#"{"seq":2}"#, "3l2aaaaaaaaa2", 0],
            ).unwrap();
            raw.execute(
                "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, rev, deleted, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1002)",
                params![space_a, alice, "app.bsky.feed.post", "3l2aaaaaaaaa3", "{}", "3l2aaaaaaaaa5", 1],
            ).unwrap();
            raw.execute(
                "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, rev, deleted, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1003)",
                params![space_a, bob, "app.bsky.feed.like", "3l2aaaaaaaaa4", r#"{"like":true}"#, "3l2aaaaaaaaa4", 0],
            ).unwrap();
            raw.execute(
                "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, rev, deleted, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1004)",
                params![space_a, carol, "app.bsky.feed.post", "3l2aaaaaaaaa6", "{}", "3l2aaaaaaaaa6", 1],
            ).unwrap();
            // Space B: Bob has 1 live record.
            raw.execute(
                "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, rev, deleted, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1005)",
                params![space_b, bob, "app.bsky.feed.post", "3l2aaaaaaaaa7", r#"{"space":"b"}"#, "3l2aaaaaaaaa7", 0],
            ).unwrap();

            let v: i32 = raw
                .pragma_query_value(None, "user_version", |r| r.get(0))
                .unwrap();
            assert_eq!(v, 0);
        }

        // Open via init_connection to run migration.
        let conn = init_connection(&SpacesdDb::File(path.clone())).unwrap();
        let version: i32 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, CURRENT_SCHEMA_VERSION);

        // Verify redundant index dropped and new indexes exist.
        let idx_list_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_space_records_list')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!idx_list_exists, "idx_space_records_list must be dropped");

        for expected_idx in [
            "idx_space_records_rev",
            "idx_space_records_space_rev",
            "idx_space_writers_rev",
        ] {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name=?1)",
                    params![expected_idx],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(exists, "expected index {expected_idx} to exist");
        }

        // Verify CIDs backfilled on live records and pre-existing deleted tombstones purged by v3.
        let live_null_cids: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM space_records WHERE deleted = 0 AND cid IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(live_null_cids, 0);
        let deleted_rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM space_records WHERE deleted != 0",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            deleted_rows, 0,
            "v3 migration must purge deleted tombstones"
        );

        // Verify materialized commitments match full recomputation of live records, while
        // retaining writer latest_rev from pre-purge tombstones (Alice=3l2aaaaaaaaa5, Carol=3l2aaaaaaaaa6).
        for space in [space_a, space_b] {
            let (live_writers, _) = full_recompute_commitments(&conn, space);
            let mut stmt = conn
                .prepare(
                    "SELECT writer_did, latest_rev, lthash_state, commitment
                       FROM space_writers
                      WHERE space_uri = ?1
                      ORDER BY writer_did ASC",
                )
                .unwrap();
            let actual_writers: BTreeMap<String, (String, [u8; LTHASH_COMMITMENT_BYTES])> = stmt
                .query_map(params![space], |r| {
                    let did: String = r.get(0)?;
                    let rev: String = r.get(1)?;
                    let state: Vec<u8> = r.get(2)?;
                    let commit: Vec<u8> = r.get(3)?;
                    assert_eq!(state.len(), LTHASH_BYTES);
                    let arr: [u8; LTHASH_COMMITMENT_BYTES] = commit.try_into().unwrap();
                    Ok((did, (rev, arr)))
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            for (did, (actual_rev, actual_commit)) in &actual_writers {
                if let Some((live_rev, live_commit)) = live_writers.get(did) {
                    assert_eq!(actual_commit, live_commit);
                    assert!(actual_rev >= live_rev);
                } else {
                    // Carol had only a tombstone; commitment is empty LtHash.
                    assert_eq!(actual_commit, &LtHash::empty().commitment());
                }
            }
            if space == space_a {
                assert_eq!(actual_writers[alice].0, "3l2aaaaaaaaa5");
                assert_eq!(actual_writers[carol].0, "3l2aaaaaaaaa6");
            }

            let mut expected_inv_lt = LtHash::empty();
            let mut expected_inv_rev = String::new();
            for (did, (rev, commit)) in &actual_writers {
                if rev > &expected_inv_rev {
                    expected_inv_rev = rev.clone();
                }
                let elem = compute_inventory_element_hash(did, rev, rev, commit).unwrap();
                expected_inv_lt.add(&elem);
            }
            let (inv_rev, inv_count, inv_state, inv_commit): (String, i64, Vec<u8>, Vec<u8>) = conn
                .query_row(
                    "SELECT latest_rev, writer_count, lthash_state, commitment
                       FROM space_inventory_state
                      WHERE space_uri = ?1",
                    params![space],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .unwrap();
            assert_eq!(inv_state.len(), LTHASH_BYTES);
            let inv_arr: [u8; LTHASH_COMMITMENT_BYTES] = inv_commit.try_into().unwrap();
            assert_eq!(
                (inv_rev, inv_count, inv_arr),
                (
                    expected_inv_rev,
                    actual_writers.len() as i64,
                    expected_inv_lt.commitment()
                )
            );
        }
        drop(conn);

        // Re-opening is idempotent and preserves user_version.
        let conn2 = init_connection(&SpacesdDb::File(path)).unwrap();
        let version2: i32 = conn2
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version2, CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn explain_query_plan_verifies_index_usage_and_no_temp_btrees() {
        let conn = init_connection(&SpacesdDb::Memory).unwrap();

        let queries = [
            // list_records: no collection, no cursor, ASC & DESC
            "SELECT collection, rkey, cid, rev FROM space_records WHERE space_uri = 's' AND writer_did = 'w' AND deleted = 0 ORDER BY collection ASC, rkey ASC LIMIT 51",
            "SELECT collection, rkey, cid, rev FROM space_records WHERE space_uri = 's' AND writer_did = 'w' AND deleted = 0 ORDER BY collection DESC, rkey DESC LIMIT 51",
            // list_records: no collection, with cursor, ASC & DESC
            "SELECT collection, rkey, cid, rev FROM space_records WHERE space_uri = 's' AND writer_did = 'w' AND (collection, rkey) > ('c', 'r') AND deleted = 0 ORDER BY collection ASC, rkey ASC LIMIT 51",
            "SELECT collection, rkey, cid, rev FROM space_records WHERE space_uri = 's' AND writer_did = 'w' AND (collection, rkey) < ('c', 'r') AND deleted = 0 ORDER BY collection DESC, rkey DESC LIMIT 51",
            // list_records: with collection filter, no cursor & with cursor, ASC & DESC
            "SELECT collection, rkey, cid, rev, record_json FROM space_records WHERE space_uri = 's' AND writer_did = 'w' AND collection = 'c' AND deleted = 0 ORDER BY collection ASC, rkey ASC LIMIT 51",
            "SELECT collection, rkey, cid, rev, record_json FROM space_records WHERE space_uri = 's' AND writer_did = 'w' AND collection = 'c' AND rkey > 'r' AND deleted = 0 ORDER BY collection ASC, rkey ASC LIMIT 51",
            "SELECT collection, rkey, cid, rev, record_json FROM space_records WHERE space_uri = 's' AND writer_did = 'w' AND collection = 'c' AND rkey < 'r' AND deleted = 0 ORDER BY collection DESC, rkey DESC LIMIT 51",
            // list_writers: snapshot mode
            "SELECT writer_did, latest_rev, commitment FROM space_writers WHERE space_uri = 's' ORDER BY writer_did ASC LIMIT 100 OFFSET 0",
            // list_writers: incremental mode (no cursor & with cursor)
            "SELECT writer_did, latest_rev, commitment FROM space_writers WHERE space_uri = 's' ORDER BY latest_rev ASC, writer_did ASC LIMIT 101",
            "SELECT writer_did, latest_rev, commitment FROM space_writers WHERE space_uri = 's' AND latest_rev > '3l2aaaaaaaaaa' ORDER BY latest_rev ASC, writer_did ASC LIMIT 101",
            // authorize_space_sync: latest_rev from space_inventory_state
            "SELECT latest_rev FROM space_inventory_state WHERE space_uri = 's'",
            // (space_uri, rev) index check
            "SELECT MAX(rev) FROM space_records WHERE space_uri = 's'",
            // deleteAccountData: space_credential_bindings range delete and chunked rowid deletes
            "DELETE FROM space_credential_bindings WHERE space_uri >= 'a' AND space_uri < 'b'",
            "DELETE FROM space_credential_bindings WHERE rowid IN (SELECT rowid FROM space_credential_bindings WHERE space_uri >= 'a' AND space_uri < 'b' LIMIT 500)",
            "DELETE FROM space_capabilities WHERE rowid IN (SELECT rowid FROM space_capabilities WHERE space_uri >= 'a' AND space_uri < 'b' LIMIT 500)",
            "DELETE FROM space_records WHERE rowid IN (SELECT rowid FROM space_records WHERE space_uri >= 'a' AND space_uri < 'b' LIMIT 500)",
            "DELETE FROM space_inventory_state WHERE rowid IN (SELECT rowid FROM space_inventory_state WHERE space_uri >= 'a' AND space_uri < 'b' LIMIT 500)",
            "DELETE FROM space_writers WHERE rowid IN (SELECT rowid FROM space_writers WHERE space_uri >= 'a' AND space_uri < 'b' LIMIT 500)",
            // per-Space deletion tombstone lookup and bounded range cleanup
            "SELECT request_iat FROM space_deletions WHERE space_uri = 's'",
            "DELETE FROM space_deletions WHERE space_uri IN (SELECT space_uri FROM space_deletions WHERE space_uri >= 'a' AND space_uri < 'b' AND request_iat <= 100 LIMIT 500)",
        ];

        for sql in queries {
            let plan = explain_plan(&conn, sql);
            let joined = plan.join(" | ");
            assert!(
                joined.contains("SEARCH"),
                "expected SEARCH index usage for `{sql}`, got: {joined}"
            );
            assert!(
                !joined.contains("SCAN "),
                "unexpected full table SCAN for `{sql}`, got: {joined}"
            );
            assert!(
                !joined.contains("USE TEMP B-TREE"),
                "unexpected TEMP B-TREE sort for `{sql}`, got: {joined}"
            );
        }
    }

    #[test]
    fn migration_from_v2_and_v3_adds_binding_index_and_resumable_bulk_delete_with_combined_schema()
    {
        for (starting_version, has_pr84_schema) in [(2i32, false), (3i32, true)] {
            let tmp = tempfile::NamedTempFile::new().unwrap();
            let path = tmp.path().to_path_buf();

            let owner = "did:plc:alice00000000000000000000";
            let other_owner = "did:plc:bob0000000000000000000000";
            let space = format!("at:space/{owner}/blue.catbird.partridge.conversation/conv-1");
            let deleted_space_old =
                format!("at:space/{owner}/blue.catbird.partridge.conversation/conv-old");
            let deleted_space_new =
                format!("at:space/{owner}/blue.catbird.partridge.conversation/conv-new");
            let other_deleted_space =
                format!("at:space/{other_owner}/blue.catbird.partridge.conversation/conv-bob");

            // Start from an initialized DB and downgrade it to either a legacy v2 DB (pre-#84,
            // pre-#86) or a v3 DB already migrated by #84 (with `space_schema_migrations` and
            // `space_deletions`).
            let initial_usage: i64 = {
                let conn = init_connection(&SpacesdDb::File(path.clone())).unwrap();
                conn.execute(
                    "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, cid, rev, deleted, updated_at)
                     VALUES (?1, ?2, 'app.bsky.feed.post', '3l2aaaaaaaaa1', '{\"seq\":1}', NULL, '3l2aaaaaaaaa1', 0, 1000)",
                    params![space, owner],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO space_credential_bindings (cred_jti, space_uri, cap_pubkey_hex, expires_at)
                     VALUES ('jti-1', ?1, 'aa', 9999999999)",
                    params![space],
                )
                .unwrap();
                let usage: i64 = conn
                    .query_row(
                        "SELECT stored_bytes FROM space_account_usage WHERE owner_did = ?1",
                        params![owner],
                        |r| r.get(0),
                    )
                    .unwrap();

                // Revert PR #86's (and for v2, PR #84's) schema additions to simulate an existing
                // v2 or v3 (#84) database.
                conn.execute_batch(&format!(
                    "DROP INDEX idx_space_credential_bindings_space_uri;
                     DROP TABLE space_bulk_delete_owners;
                     DROP TABLE space_pending_account_deletions;
                     DROP TABLE space_deletions;
                     DROP TABLE space_schema_migrations;
                     DROP TRIGGER space_records_refund;
                     DROP TRIGGER space_writers_refund;
                     DROP TRIGGER space_capabilities_refund;
                     CREATE TRIGGER space_records_refund AFTER DELETE ON space_records BEGIN
                         UPDATE space_account_usage SET stored_bytes = stored_bytes - 1
                             WHERE owner_did = OLD.writer_did;
                         UPDATE space_total_usage SET stored_bytes = stored_bytes - 1;
                     END;
                     CREATE TRIGGER space_writers_refund AFTER DELETE ON space_writers BEGIN
                         UPDATE space_account_usage SET stored_bytes = stored_bytes - 1
                             WHERE owner_did = OLD.writer_did;
                         UPDATE space_total_usage SET stored_bytes = stored_bytes - 1;
                     END;
                     CREATE TRIGGER space_capabilities_refund AFTER DELETE ON space_capabilities BEGIN
                         UPDATE space_account_usage SET stored_bytes = stored_bytes - 1
                             WHERE owner_did = OLD.owner_did;
                         UPDATE space_total_usage SET stored_bytes = stored_bytes - 1;
                     END;
                     PRAGMA user_version = {starting_version};"
                ))
                .unwrap();

                if has_pr84_schema {
                    conn.execute_batch(
                        "CREATE TABLE space_schema_migrations (
                             name TEXT PRIMARY KEY
                         ) WITHOUT ROWID;
                         CREATE TABLE space_deletions (
                             space_uri TEXT PRIMARY KEY,
                             request_iat INTEGER NOT NULL
                         ) WITHOUT ROWID;",
                    )
                    .unwrap();
                    conn.execute(
                        "INSERT INTO space_schema_migrations (name) VALUES (?1)",
                        params![RECLAIM_DELETED_SPACE_STORAGE_MIGRATION],
                    )
                    .unwrap();
                    conn.execute(
                        "INSERT INTO space_deletions (space_uri, request_iat) VALUES (?1, 100), (?2, 300), (?3, 100)",
                        params![deleted_space_old, deleted_space_new, other_deleted_space],
                    )
                    .unwrap();
                }

                usage
            };

            // Re-open to trigger any missing v3 named migrations.
            let conn = init_connection(&SpacesdDb::File(path.clone())).unwrap();
            let version: i32 = conn
                .pragma_query_value(None, "user_version", |r| r.get(0))
                .unwrap();
            assert_eq!(version, CURRENT_SCHEMA_VERSION);

            // Both named migration markers are recorded.
            let migrations: Vec<String> = {
                let mut stmt = conn
                    .prepare("SELECT name FROM space_schema_migrations ORDER BY name")
                    .unwrap();
                stmt.query_map([], |r| r.get(0))
                    .unwrap()
                    .map(|r| r.unwrap())
                    .collect()
            };
            assert_eq!(
                migrations,
                vec![
                    CHUNKED_ACCOUNT_DELETION_MIGRATION.to_string(),
                    RECLAIM_DELETED_SPACE_STORAGE_MIGRATION.to_string(),
                ]
            );

            // Index on space_credential_bindings(space_uri) exists and is used by range deletes.
            let idx_exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_space_credential_bindings_space_uri')",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(idx_exists);
            let plan = explain_plan(
                &conn,
                "DELETE FROM space_credential_bindings WHERE space_uri >= 'a' AND space_uri < 'b'",
            )
            .join(" | ");
            assert!(plan.contains("SEARCH") && !plan.contains("SCAN "), "{plan}");

            // Both bulk-delete and pending-deletion tables exist, and all three refund triggers
            // guard on space_bulk_delete_owners.
            for table in [
                "space_bulk_delete_owners",
                "space_pending_account_deletions",
            ] {
                let exists: bool = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                        params![table],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(
                    exists,
                    "expected {table} to exist after migrating from v{starting_version}"
                );
            }
            for trigger in [
                "space_records_refund",
                "space_writers_refund",
                "space_capabilities_refund",
            ] {
                let sql: String = conn
                    .query_row(
                        "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?1",
                        params![trigger],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(
                    sql.contains("space_bulk_delete_owners"),
                    "expected {trigger} to guard on space_bulk_delete_owners, got: {sql}"
                );
            }

            // Existing usage was preserved without re-charging rows.
            let migrated_usage: i64 = conn
                .query_row(
                    "SELECT stored_bytes FROM space_account_usage WHERE owner_did = ?1",
                    params![owner],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(migrated_usage, initial_usage);

            // In the combined v3 schema, per-Space deletion markers survive migration, and
            // begin_account_deletion prunes only superseded markers (request_iat <= delete_iat)
            // for that owner.
            if has_pr84_schema {
                let markers_before: Vec<(String, i64)> = {
                    let mut stmt = conn
                        .prepare(
                            "SELECT space_uri, request_iat FROM space_deletions ORDER BY space_uri",
                        )
                        .unwrap();
                    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                        .unwrap()
                        .map(|r| r.unwrap())
                        .collect()
                };
                assert_eq!(
                    markers_before,
                    vec![
                        (deleted_space_new.clone(), 300),
                        (deleted_space_old.clone(), 100),
                        (other_deleted_space.clone(), 100),
                    ]
                );

                storage::begin_account_deletion(&conn, owner, 200).unwrap();

                let markers_after: Vec<(String, i64)> = {
                    let mut stmt = conn
                        .prepare(
                            "SELECT space_uri, request_iat FROM space_deletions ORDER BY space_uri",
                        )
                        .unwrap();
                    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                        .unwrap()
                        .map(|r| r.unwrap())
                        .collect()
                };
                assert_eq!(
                    markers_after,
                    vec![
                        (deleted_space_new.clone(), 300),
                        (other_deleted_space.clone(), 100),
                    ]
                );
            }

            // While owner is in space_bulk_delete_owners, deleting a record suppresses the trigger.
            conn.execute(
                "INSERT INTO space_bulk_delete_owners (owner_did) VALUES (?1)",
                params![owner],
            )
            .unwrap();
            conn.execute(
                "DELETE FROM space_records WHERE space_uri = ?1",
                params![space],
            )
            .unwrap();
            let after_suppressed: i64 = conn
                .query_row(
                    "SELECT stored_bytes FROM space_account_usage WHERE owner_did = ?1",
                    params![owner],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(after_suppressed, initial_usage);
            conn.execute(
                "DELETE FROM space_bulk_delete_owners WHERE owner_did = ?1",
                params![owner],
            )
            .unwrap();
            drop(conn);

            // Re-opening is idempotent.
            let conn2 = init_connection(&SpacesdDb::File(path.clone())).unwrap();
            let version2: i32 = conn2
                .pragma_query_value(None, "user_version", |r| r.get(0))
                .unwrap();
            assert_eq!(version2, CURRENT_SCHEMA_VERSION);

            // Simulate a higher user_version (e.g. 4) without PR #86's named migration applied:
            // PR #86's migration still runs once and never downgrades user_version.
            if has_pr84_schema {
                conn2
                    .execute(
                        "DELETE FROM space_schema_migrations WHERE name = ?1",
                        params![CHUNKED_ACCOUNT_DELETION_MIGRATION],
                    )
                    .unwrap();
                conn2.pragma_update(None, "user_version", 4).unwrap();
                drop(conn2);

                let conn3 = init_connection(&SpacesdDb::File(path)).unwrap();
                let version3: i32 = conn3
                    .pragma_query_value(None, "user_version", |r| r.get(0))
                    .unwrap();
                assert_eq!(version3, 4, "must not downgrade higher user_version");
                let applied: bool = conn3
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM space_schema_migrations WHERE name = ?1)",
                        params![CHUNKED_ACCOUNT_DELETION_MIGRATION],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(applied);
            }
        }
    }
}
