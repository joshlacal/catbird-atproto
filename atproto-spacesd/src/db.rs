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

const MAX_TID_RAW_VALUE: u64 = (petrel_core::Tid::MAX_TIMESTAMP_MICROS << 10) | 0x3ff;

/// SQLite read-only summary query matching [`preflight_revisions_connection`] for both
/// `space_writers.latest_rev` and `space_inventory_state.latest_rev`.
pub const REVISION_PREFLIGHT_SQL: &str = r#"WITH tables(table_name) AS (
  VALUES ('space_inventory_state'), ('space_writers')
),
classified AS (
  SELECT 'space_writers' AS table_name, latest_rev FROM space_writers
  UNION ALL
  SELECT 'space_inventory_state' AS table_name, latest_rev FROM space_inventory_state
)
SELECT
  t.table_name,
  COUNT(c.latest_rev) AS total_rows,
  COALESCE(SUM(CASE
    WHEN length(c.latest_rev) = 13
     AND substr(c.latest_rev, 1, 1) GLOB '[234567ab]'
     AND c.latest_rev NOT GLOB '*[^234567abcdefghijklmnopqrstuvwxyz]*'
     AND c.latest_rev <> 'bzzzzzzzzzzzz'
    THEN 1 ELSE 0
  END), 0) AS canonical_ok_count,
  COALESCE(SUM(CASE
    WHEN length(c.latest_rev) = 13
     AND substr(c.latest_rev, 1, 1) GLOB '[cdefghij]'
     AND c.latest_rev NOT GLOB '*[^234567abcdefghijklmnopqrstuvwxyz]*'
    THEN 1 ELSE 0
  END), 0) AS legacy_c_to_j_count,
  COALESCE(SUM(CASE
    WHEN c.latest_rev IS NOT NULL AND NOT (
      length(c.latest_rev) = 13
      AND substr(c.latest_rev, 1, 1) GLOB '[234567abcdefghij]'
      AND c.latest_rev NOT GLOB '*[^234567abcdefghijklmnopqrstuvwxyz]*'
    )
    THEN 1 ELSE 0
  END), 0) AS other_noncanonical_count,
  COALESCE(SUM(CASE
    WHEN c.latest_rev IS NOT NULL AND NOT (
      length(c.latest_rev) = 13
      AND substr(c.latest_rev, 1, 1) GLOB '[234567ab]'
      AND c.latest_rev NOT GLOB '*[^234567abcdefghijklmnopqrstuvwxyz]*'
    )
    THEN 1 ELSE 0
  END), 0) AS noncanonical_count,
  COALESCE(SUM(CASE WHEN c.latest_rev = 'bzzzzzzzzzzzz' THEN 1 ELSE 0 END), 0) AS exhausted_count,
  COALESCE(SUM(CASE
    WHEN c.latest_rev IS NOT NULL AND (
      c.latest_rev = 'bzzzzzzzzzzzz'
      OR NOT (
        length(c.latest_rev) = 13
        AND substr(c.latest_rev, 1, 1) GLOB '[234567ab]'
        AND c.latest_rev NOT GLOB '*[^234567abcdefghijklmnopqrstuvwxyz]*'
      )
    )
    THEN 1 ELSE 0
  END), 0) AS affected_count
FROM tables t
LEFT JOIN classified c ON c.table_name = t.table_name
GROUP BY t.table_name
ORDER BY t.table_name;"#;

/// Classification of a stored `latest_rev` value under canonical 53-bit TID rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevisionStatus {
    /// Canonical 13-character TID strictly below the maximum (`bzzzzzzzzzzzz`); writable.
    CanonicalOk,
    /// Canonical maximum TID (`bzzzzzzzzzzzz`); neither automatic nor explicit writes can advance.
    Exhausted,
    /// Legacy 13-character base32-sortable TID accepted by older servers (`c`..=`j` leading char).
    LegacyCToJ,
    /// Any other non-canonical revision string.
    OtherNonCanonical,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AffectedWriterRevision {
    pub space_uri: String,
    pub writer_did: String,
    pub latest_rev: String,
    pub status: RevisionStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AffectedInventoryRevision {
    pub space_uri: String,
    pub latest_rev: String,
    pub status: RevisionStatus,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RevisionTableSummary {
    pub total_rows: u64,
    pub canonical_ok_count: u64,
    pub legacy_c_to_j_count: u64,
    pub other_noncanonical_count: u64,
    pub noncanonical_count: u64,
    pub exhausted_count: u64,
    pub affected_count: u64,
}

impl RevisionTableSummary {
    fn record(&mut self, status: RevisionStatus) {
        self.total_rows += 1;
        match status {
            RevisionStatus::CanonicalOk => self.canonical_ok_count += 1,
            RevisionStatus::Exhausted => {
                self.exhausted_count += 1;
                self.affected_count += 1;
            }
            RevisionStatus::LegacyCToJ => {
                self.legacy_c_to_j_count += 1;
                self.noncanonical_count += 1;
                self.affected_count += 1;
            }
            RevisionStatus::OtherNonCanonical => {
                self.other_noncanonical_count += 1;
                self.noncanonical_count += 1;
                self.affected_count += 1;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RevisionPreflightReport {
    pub safe_to_rollout: bool,
    pub space_writers: RevisionTableSummary,
    pub space_inventory_state: RevisionTableSummary,
    pub affected_writers: Vec<AffectedWriterRevision>,
    pub affected_inventory_states: Vec<AffectedInventoryRevision>,
}

fn is_base32_sortable_byte(b: u8) -> bool {
    matches!(b, b'2'..=b'7' | b'a'..=b'z')
}

fn is_legacy_c_to_j_tid(rev: &str) -> bool {
    let bytes = rev.as_bytes();
    bytes.len() == 13
        && matches!(bytes[0], b'c'..=b'j')
        && bytes[1..].iter().all(|&b| is_base32_sortable_byte(b))
}

/// Classify a stored `latest_rev` value without mutating any state.
pub fn classify_stored_revision(rev: &str) -> RevisionStatus {
    match decode_tid_raw(rev) {
        Some(raw) if raw == MAX_TID_RAW_VALUE => RevisionStatus::Exhausted,
        Some(_) => RevisionStatus::CanonicalOk,
        None if is_legacy_c_to_j_tid(rev) => RevisionStatus::LegacyCToJ,
        None => RevisionStatus::OtherNonCanonical,
    }
}

/// Run the read-only revision preflight against an already-open SQLite connection.
///
/// Inspects both `space_writers.latest_rev` and `space_inventory_state.latest_rev` without
/// performing any writes or schema migrations.
pub fn preflight_revisions_connection(
    conn: &Connection,
) -> Result<RevisionPreflightReport, SpacesdError> {
    let mut space_writers = RevisionTableSummary::default();
    let mut affected_writers = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT space_uri, writer_did, latest_rev
               FROM space_writers
              ORDER BY space_uri ASC, writer_did ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let space_uri: String = row.get(0)?;
            let writer_did: String = row.get(1)?;
            let latest_rev: String = row.get(2)?;
            let status = classify_stored_revision(&latest_rev);
            space_writers.record(status);
            if status != RevisionStatus::CanonicalOk {
                affected_writers.push(AffectedWriterRevision {
                    space_uri,
                    writer_did,
                    latest_rev,
                    status,
                });
            }
        }
    }

    let mut space_inventory_state = RevisionTableSummary::default();
    let mut affected_inventory_states = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT space_uri, latest_rev
               FROM space_inventory_state
              ORDER BY space_uri ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let space_uri: String = row.get(0)?;
            let latest_rev: String = row.get(1)?;
            let status = classify_stored_revision(&latest_rev);
            space_inventory_state.record(status);
            if status != RevisionStatus::CanonicalOk {
                affected_inventory_states.push(AffectedInventoryRevision {
                    space_uri,
                    latest_rev,
                    status,
                });
            }
        }
    }

    let safe_to_rollout =
        space_writers.affected_count == 0 && space_inventory_state.affected_count == 0;

    Ok(RevisionPreflightReport {
        safe_to_rollout,
        space_writers,
        space_inventory_state,
        affected_writers,
        affected_inventory_states,
    })
}

/// Open an existing SQLite database file strictly read-only and run the revision preflight.
///
/// Never creates missing files, never runs schema migrations, and never modifies existing data.
pub fn preflight_revisions_readonly(path: &Path) -> Result<RevisionPreflightReport, SpacesdError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
    conn.pragma_update(None, "query_only", "ON")?;
    preflight_revisions_connection(&conn)
}

pub(crate) fn encode_tid_raw(val: u64) -> String {
    let timestamp_micros = (val >> 10) & petrel_core::Tid::MAX_TIMESTAMP_MICROS;
    let clock_id = (val & 0x3ff) as u16;
    petrel_core::Tid::from_parts(timestamp_micros, clock_id)
        .expect("53-bit timestamp and 10-bit clock ID always form a valid TID")
        .into_string()
}

pub(crate) fn decode_tid_raw(tid: &str) -> Option<u64> {
    petrel_core::Tid::parse(tid)
        .ok()
        .map(|parsed| parsed.value())
}

pub(crate) fn next_monotonic_tid(
    now_secs: u64,
    prev_rev: Option<&str>,
) -> Result<String, SpacesdError> {
    let now_micros = now_secs
        .saturating_mul(1_000_000)
        .min(petrel_core::Tid::MAX_TIMESTAMP_MICROS);
    let candidate = now_micros << 10;
    let next = match prev_rev {
        None => candidate,
        Some(prev_str) => {
            let prev = decode_tid_raw(prev_str).ok_or_else(|| {
                SpacesdError::Internal(format!(
                    "stored writer rev {prev_str:?} is not a canonical 13-character TID"
                ))
            })?;
            if prev >= candidate {
                prev.checked_add(1)
                    .filter(|&v| v <= MAX_TID_RAW_VALUE)
                    .ok_or_else(|| {
                        SpacesdError::Internal(format!(
                            "cannot allocate monotonic TID strictly greater than maximum rev {prev_str}"
                        ))
                    })?
            } else {
                candidate
            }
        }
    };
    Ok(encode_tid_raw(next))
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

    #[test]
    fn tid_codec_enforces_53_bit_timestamp_and_rejects_malformed_leading_chars() {
        assert_eq!(encode_tid_raw(0), "2222222222222");
        assert_eq!(decode_tid_raw("2222222222222"), Some(0));
        assert_eq!(encode_tid_raw(MAX_TID_RAW_VALUE), "bzzzzzzzzzzzz");
        assert_eq!(decode_tid_raw("bzzzzzzzzzzzz"), Some(MAX_TID_RAW_VALUE));

        // Bit 63 (above 53-bit timestamp + 10-bit clock ID) is stripped by encode_tid_raw.
        let with_high_bit = (1u64 << 63) | (1_700_000_000_123_456u64 << 10) | 42;
        let encoded = encode_tid_raw(with_high_bit);
        let parsed = petrel_core::Tid::parse(&encoded).expect("canonical TID");
        assert_eq!(parsed.timestamp_micros(), 1_700_000_000_123_456);
        assert_eq!(parsed.clock_id(), 42);
        assert_eq!(decode_tid_raw(&encoded), Some(parsed.value()));

        // Malformed lengths, invalid alphabet, and leading chars 'c'..'j' / 'z' are rejected.
        assert!(decode_tid_raw("short").is_none());
        assert!(decode_tid_raw("zzzzzzzzzzzzz").is_none());
        assert!(decode_tid_raw("c222222222222").is_none());
        assert!(decode_tid_raw("jzzzzzzzzzzzz").is_none());
        assert!(decode_tid_raw("0222222222222").is_none());

        // Monotonicity strictly increases even when clock stalls or moves backward.
        let t1 = next_monotonic_tid(1_700_000_000, None).expect("initial TID");
        let t2 = next_monotonic_tid(1_700_000_000, Some(&t1)).expect("stalled clock TID");
        let t3 = next_monotonic_tid(1_699_999_999, Some(&t2)).expect("backward clock TID");
        assert!(t2 > t1);
        assert!(t3 > t2);
        assert!(petrel_core::Tid::parse(&t1).is_ok());
        assert!(petrel_core::Tid::parse(&t2).is_ok());
        assert!(petrel_core::Tid::parse(&t3).is_ok());

        // Normal clock-ID rollover: 0x3ff increments into the next microsecond with clock_id = 0.
        let rollover_prev = encode_tid_raw((1_700_000_000_000_000u64 << 10) | 0x3ff);
        let rollover_next =
            next_monotonic_tid(1_700_000_000, Some(&rollover_prev)).expect("clock-id rollover");
        let rollover_parsed = petrel_core::Tid::parse(&rollover_next).expect("canonical rollover");
        assert!(rollover_next > rollover_prev);
        assert_eq!(rollover_parsed.timestamp_micros(), 1_700_000_000_000_001);
        assert_eq!(rollover_parsed.clock_id(), 0);

        // One below the maximum advances to the maximum, and the next allocation fails explicitly.
        let near_max = encode_tid_raw(MAX_TID_RAW_VALUE - 1);
        let max_tid = next_monotonic_tid(1_700_000_000, Some(&near_max)).expect("advance to max");
        assert_eq!(max_tid, "bzzzzzzzzzzzz");
        assert!(matches!(
            next_monotonic_tid(1_700_000_000, Some(&max_tid)),
            Err(SpacesdError::Internal(ref msg)) if msg.contains("maximum rev")
        ));
        assert!(matches!(
            next_monotonic_tid(u64::MAX, Some(&max_tid)),
            Err(SpacesdError::Internal(ref msg)) if msg.contains("maximum rev")
        ));

        // Legacy noncanonical heads outside the 53-bit canonical range must fail explicitly rather
        // than falling through to a smaller candidate TID.
        for legacy in ["c222222222222", "zzzzzzzzzzzzz", "0222222222222", "short"] {
            assert!(
                matches!(
                    next_monotonic_tid(1_700_000_000, Some(legacy)),
                    Err(SpacesdError::Internal(ref msg)) if msg.contains("canonical 13-character TID")
                ),
                "expected legacy head {legacy:?} to fail explicitly"
            );
        }
    }

    fn run_sql_preflight_summary(conn: &Connection) -> BTreeMap<String, RevisionTableSummary> {
        let mut stmt = conn.prepare(REVISION_PREFLIGHT_SQL).unwrap();
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                RevisionTableSummary {
                    total_rows: row.get::<_, i64>(1)? as u64,
                    canonical_ok_count: row.get::<_, i64>(2)? as u64,
                    legacy_c_to_j_count: row.get::<_, i64>(3)? as u64,
                    other_noncanonical_count: row.get::<_, i64>(4)? as u64,
                    noncanonical_count: row.get::<_, i64>(5)? as u64,
                    exhausted_count: row.get::<_, i64>(6)? as u64,
                    affected_count: row.get::<_, i64>(7)? as u64,
                },
            ))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
    }

    #[test]
    fn revision_preflight_synthetic_legacy_fixture_is_read_only_and_matches_sql() {
        // 1. Direct classifier edge cases.
        assert_eq!(
            classify_stored_revision("2222222222222"),
            RevisionStatus::CanonicalOk
        );
        assert_eq!(
            classify_stored_revision("3l2aaaaaaaaa2"),
            RevisionStatus::CanonicalOk
        );
        assert_eq!(
            classify_stored_revision("bzzzzzzzzzzzy"),
            RevisionStatus::CanonicalOk
        );
        assert_eq!(
            classify_stored_revision("bzzzzzzzzzzzz"),
            RevisionStatus::Exhausted
        );
        assert_eq!(
            classify_stored_revision("c222222222222"),
            RevisionStatus::LegacyCToJ
        );
        assert_eq!(
            classify_stored_revision("jzzzzzzzzzzzz"),
            RevisionStatus::LegacyCToJ
        );
        assert_eq!(
            classify_stored_revision("k222222222222"),
            RevisionStatus::OtherNonCanonical
        );
        assert_eq!(
            classify_stored_revision("zzzzzzzzzzzzz"),
            RevisionStatus::OtherNonCanonical
        );
        assert_eq!(
            classify_stored_revision("C222222222222"),
            RevisionStatus::OtherNonCanonical
        );
        assert_eq!(
            classify_stored_revision("3l2aaaaaaaaa1"),
            RevisionStatus::OtherNonCanonical
        );
        assert_eq!(
            classify_stored_revision("short"),
            RevisionStatus::OtherNonCanonical
        );

        // 2. Empty database: safe to roll out, SQL query matches Rust preflight.
        let empty_conn = init_connection(&SpacesdDb::Memory).unwrap();
        let empty_report = preflight_revisions_connection(&empty_conn).unwrap();
        assert!(empty_report.safe_to_rollout);
        assert_eq!(empty_report.space_writers, RevisionTableSummary::default());
        assert_eq!(
            empty_report.space_inventory_state,
            RevisionTableSummary::default()
        );
        let empty_sql = run_sql_preflight_summary(&empty_conn);
        assert_eq!(
            empty_sql.get("space_writers"),
            Some(&empty_report.space_writers)
        );
        assert_eq!(
            empty_sql.get("space_inventory_state"),
            Some(&empty_report.space_inventory_state)
        );

        // 3. Synthetic legacy SQLite fixture: offline standalone file (journal_mode = DELETE)
        //    with canonical, legacy c..j, exhausted max, and other noncanonical revisions across
        //    both space_writers and space_inventory_state.
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy-fixture.sqlite");
        {
            let conn = init_connection(&SpacesdDb::File(db_path.clone())).unwrap();
            let zero_state = vec![0u8; LTHASH_BYTES];
            let zero_commit = vec![0u8; LTHASH_COMMITMENT_BYTES];

            // Space 1: clean canonical writer.
            let s1 =
                "at:space/did:plc:clean00000000000000000000/blue.catbird.partridge.mailbox/main";
            // Space 2: one canonical writer + one legacy 'c' writer => inventory head is legacy 'c'.
            let s2 =
                "at:space/did:plc:legacyc000000000000000000/blue.catbird.partridge.conversation/c1";
            // Space 3: legacy 'j' writer => inventory head is legacy 'j'.
            let s3 =
                "at:space/did:plc:legacyj000000000000000000/blue.catbird.partridge.conversation/c2";
            // Space 4: exhausted maximum canonical TID writer => inventory head is exhausted.
            let s4 =
                "at:space/did:plc:exhaust000000000000000000/blue.catbird.partridge.conversation/c3";
            // Space 5: other malformed noncanonical head ('zzzzzzzzzzzzz').
            let s5 =
                "at:space/did:plc:malform000000000000000000/blue.catbird.partridge.conversation/c4";

            let writers = [
                (s1, "did:plc:clean00000000000000000000", "3l2aaaaaaaaa2"),
                (s2, "did:plc:peerok0000000000000000000", "3l2aaaaaaaaa3"),
                (s2, "did:plc:legacyc000000000000000000", "c222222222222"),
                (s3, "did:plc:legacyj000000000000000000", "jzzzzzzzzzzzz"),
                (s4, "did:plc:exhaust000000000000000000", "bzzzzzzzzzzzz"),
                (s5, "did:plc:malform000000000000000000", "zzzzzzzzzzzzz"),
            ];
            for (space_uri, writer_did, latest_rev) in writers {
                conn.execute(
                    "INSERT INTO space_writers (space_uri, writer_did, latest_rev, lthash_state, commitment)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![space_uri, writer_did, latest_rev, &zero_state, &zero_commit],
                )
                .unwrap();
            }

            let inventories = [
                (s1, "3l2aaaaaaaaa2", 1i64),
                (s2, "c222222222222", 2i64),
                (s3, "jzzzzzzzzzzzz", 1i64),
                (s4, "bzzzzzzzzzzzz", 1i64),
                (s5, "zzzzzzzzzzzzz", 1i64),
            ];
            for (space_uri, latest_rev, writer_count) in inventories {
                conn.execute(
                    "INSERT INTO space_inventory_state (space_uri, latest_rev, writer_count, lthash_state, commitment)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![space_uri, latest_rev, writer_count, &zero_state, &zero_commit],
                )
                .unwrap();
            }

            // Switch to DELETE journal mode like an offline SQLite backup copy so the file is
            // self-contained and can be verified byte-for-byte on a read-only filesystem.
            conn.pragma_update(None, "journal_mode", "DELETE").unwrap();
        }

        let bytes_before = std::fs::read(&db_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o444)).unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        }

        let report = preflight_revisions_readonly(&db_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        // Byte-for-byte identical: no automatic rewrites or metadata changes.
        let bytes_after = std::fs::read(&db_path).unwrap();
        assert_eq!(bytes_before, bytes_after);

        assert!(!report.safe_to_rollout);
        assert_eq!(
            report.space_writers,
            RevisionTableSummary {
                total_rows: 6,
                canonical_ok_count: 2,
                legacy_c_to_j_count: 2,
                other_noncanonical_count: 1,
                noncanonical_count: 3,
                exhausted_count: 1,
                affected_count: 4,
            }
        );
        assert_eq!(
            report.space_inventory_state,
            RevisionTableSummary {
                total_rows: 5,
                canonical_ok_count: 1,
                legacy_c_to_j_count: 2,
                other_noncanonical_count: 1,
                noncanonical_count: 3,
                exhausted_count: 1,
                affected_count: 4,
            }
        );
        assert_eq!(report.affected_writers.len(), 4);
        assert_eq!(report.affected_inventory_states.len(), 4);

        // Verify the documented SQL query produces identical counts on the same fixture.
        let ro_conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        let sql_summary = run_sql_preflight_summary(&ro_conn);
        assert_eq!(
            sql_summary.get("space_writers"),
            Some(&report.space_writers)
        );
        assert_eq!(
            sql_summary.get("space_inventory_state"),
            Some(&report.space_inventory_state)
        );
    }
}
