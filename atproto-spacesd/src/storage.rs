//! Per-account storage accounting, storage limits and whole-account deletion.
//!
//! Every hosted Space belongs to the account named in its URI, and only that account can write to
//! it, so everything an account stores can be charged to one owner. Triggers keep the charge in the
//! same transaction as the row it is for, whichever statement changed that row.

use crate::db::DbPool;
use crate::SpacesdError;
use axum::http::StatusCode;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, Notify};

/// Maximum rows deleted per write transaction during whole-account deletion so the single writer
/// semaphore yields to other tenants between chunks.
pub(crate) const DELETE_ACCOUNT_BATCH_SIZE: usize = 500;

/// Initial backoff before the in-process deletion drainer retries after a transient failure.
const DEFAULT_DRAINER_RETRY_DELAY_MS: u64 = 100;
/// Maximum backoff between transient failure retries in the in-process deletion drainer.
const MAX_DRAINER_RETRY_DELAY_MS: u64 = 2_000;

/// What one account may store when `SPACESD_ACCOUNT_STORAGE_LIMIT_BYTES` is unset: 1 GiB.
pub(crate) const DEFAULT_ACCOUNT_STORAGE_LIMIT_BYTES: u64 = 1 << 30;
/// What all accounts may store together when `SPACESD_TOTAL_STORAGE_LIMIT_BYTES` is unset: 20 GiB.
pub(crate) const DEFAULT_TOTAL_STORAGE_LIMIT_BYTES: u64 = 20 << 30;

/// How many bytes one account, and all accounts together, may store.
///
/// The total matters because any DID can open Spaces here. Without it, many small accounts could
/// fill the disk that every other account depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageLimits {
    pub account_bytes: u64,
    pub total_bytes: u64,
}

impl Default for StorageLimits {
    fn default() -> Self {
        Self {
            account_bytes: DEFAULT_ACCOUNT_STORAGE_LIMIT_BYTES,
            total_bytes: DEFAULT_TOTAL_STORAGE_LIMIT_BYTES,
        }
    }
}

/// Bytes charged for one `space_records` row: its JSON, its key (which the table, the primary key
/// and both `rev` indexes each hold a copy of), and a flat amount for everything else. Deleting a
/// record removes its row and refunds its full charge via the `space_records_refund` trigger.
fn record_charge(row: &str) -> String {
    format!(
        "(256 + length(CAST({row}.record_json AS BLOB)) \
          + 4 * (length(CAST({row}.space_uri AS BLOB)) + length(CAST({row}.writer_did AS BLOB))) \
          + 2 * (length(CAST({row}.collection AS BLOB)) + length(CAST({row}.rkey AS BLOB))))"
    )
}

/// Bytes charged for one Space: its writer row and its inventory row, which fill a page each.
fn space_charge(row: &str) -> String {
    format!(
        "(8192 + 4 * (length(CAST({row}.space_uri AS BLOB)) + length(CAST({row}.writer_did AS BLOB))))"
    )
}

/// Bytes charged for one registered read capability. Revoking one keeps its row and its charge.
fn capability_charge(row: &str) -> String {
    format!(
        "(512 + 3 * (length(CAST({row}.space_uri AS BLOB)) + length(CAST({row}.owner_did AS BLOB))))"
    )
}

struct ChargedTable {
    table: &'static str,
    owner: &'static str,
    charge: fn(&str) -> String,
}

const CHARGED_TABLES: [ChargedTable; 3] = [
    ChargedTable {
        table: "space_records",
        owner: "writer_did",
        charge: record_charge,
    },
    ChargedTable {
        table: "space_writers",
        owner: "writer_did",
        charge: space_charge,
    },
    ChargedTable {
        table: "space_capabilities",
        owner: "owner_did",
        charge: capability_charge,
    },
];

fn refund_trigger_sql(spec: &ChargedTable) -> String {
    let table = spec.table;
    let owner = spec.owner;
    format!(
        "DROP TRIGGER IF EXISTS {table}_refund;
         CREATE TRIGGER {table}_refund AFTER DELETE ON {table}
         WHEN NOT EXISTS (SELECT 1 FROM space_bulk_delete_owners WHERE owner_did = OLD.{owner})
         BEGIN
             UPDATE space_account_usage SET stored_bytes = stored_bytes - {old}
                 WHERE owner_did = OLD.{owner};
             UPDATE space_total_usage SET stored_bytes = stored_bytes - {old};
         END;",
        old = (spec.charge)("OLD"),
    )
}

/// Create `space_bulk_delete_owners` and `space_pending_account_deletions`, and install refund
/// triggers that skip per-row updates while an owner is being deleted in chunks.
pub(crate) fn create_bulk_delete_support(conn: &Connection) -> Result<(), SpacesdError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS space_bulk_delete_owners (
             owner_did TEXT PRIMARY KEY
         ) WITHOUT ROWID;

         CREATE TABLE IF NOT EXISTS space_pending_account_deletions (
             owner_did TEXT PRIMARY KEY,
             request_iat INTEGER NOT NULL
         ) WITHOUT ROWID;",
    )?;
    for spec in &CHARGED_TABLES {
        conn.execute_batch(&refund_trigger_sql(spec))?;
    }
    Ok(())
}

/// Create the accounting tables and triggers, and charge every row that is already stored.
pub(crate) fn create_storage_accounting(conn: &Connection) -> Result<(), SpacesdError> {
    conn.execute_batch(
        "CREATE TABLE space_account_usage (
             owner_did TEXT PRIMARY KEY,
             stored_bytes INTEGER NOT NULL
         ) WITHOUT ROWID;

         CREATE TABLE space_total_usage (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             stored_bytes INTEGER NOT NULL
         );

         CREATE TABLE space_account_deletions (
             owner_did TEXT PRIMARY KEY,
             request_iat INTEGER NOT NULL
         ) WITHOUT ROWID;

         CREATE TABLE IF NOT EXISTS space_bulk_delete_owners (
             owner_did TEXT PRIMARY KEY
         ) WITHOUT ROWID;

         CREATE TABLE IF NOT EXISTS space_pending_account_deletions (
             owner_did TEXT PRIMARY KEY,
             request_iat INTEGER NOT NULL
         ) WITHOUT ROWID;",
    )?;

    for spec in &CHARGED_TABLES {
        let table = spec.table;
        let owner = spec.owner;
        conn.execute_batch(&format!(
            "INSERT INTO space_account_usage (owner_did, stored_bytes)
                 SELECT r.{owner}, SUM({row}) FROM {table} AS r WHERE true GROUP BY r.{owner}
                 ON CONFLICT (owner_did) DO UPDATE
                     SET stored_bytes = stored_bytes + excluded.stored_bytes;

             CREATE TRIGGER {table}_charge AFTER INSERT ON {table} BEGIN
                 INSERT INTO space_account_usage (owner_did, stored_bytes)
                     VALUES (NEW.{owner}, {new})
                     ON CONFLICT (owner_did) DO UPDATE
                         SET stored_bytes = stored_bytes + excluded.stored_bytes;
                 UPDATE space_total_usage SET stored_bytes = stored_bytes + {new};
             END;

             {refund}",
            row = (spec.charge)("r"),
            new = (spec.charge)("NEW"),
            refund = refund_trigger_sql(spec),
        ))?;
    }

    // Only a record's JSON ever changes size in place. Its key is fixed.
    conn.execute_batch(
        "CREATE TRIGGER space_records_recharge AFTER UPDATE OF record_json ON space_records
         WHEN length(CAST(NEW.record_json AS BLOB)) <> length(CAST(OLD.record_json AS BLOB))
         BEGIN
             UPDATE space_account_usage
                 SET stored_bytes = stored_bytes + length(CAST(NEW.record_json AS BLOB))
                     - length(CAST(OLD.record_json AS BLOB))
                 WHERE owner_did = NEW.writer_did;
             UPDATE space_total_usage
                 SET stored_bytes = stored_bytes + length(CAST(NEW.record_json AS BLOB))
                     - length(CAST(OLD.record_json AS BLOB));
         END;

         INSERT INTO space_total_usage (id, stored_bytes)
             SELECT 1, COALESCE(SUM(stored_bytes), 0) FROM space_account_usage;",
    )?;
    Ok(())
}

fn account_usage(conn: &Connection, owner_did: &str) -> Result<i64, SpacesdError> {
    Ok(conn
        .prepare_cached("SELECT stored_bytes FROM space_account_usage WHERE owner_did = ?1")?
        .query_row(params![owner_did], |row| row.get(0))
        .optional()?
        .unwrap_or(0))
}

fn total_usage(conn: &Connection) -> Result<i64, SpacesdError> {
    Ok(conn
        .prepare_cached("SELECT stored_bytes FROM space_total_usage")?
        .query_row([], |row| row.get(0))?)
}

/// Run `change` for `owner_did` and refuse it if it grows the account past a storage limit.
///
/// A change that stores no more than before always goes through, so an account that is full can
/// still delete records and replace them with smaller ones. The caller must roll `conn` back when
/// this fails, because the change has already been made by then.
pub(crate) fn within_storage_limits<T>(
    conn: &Connection,
    owner_did: &str,
    limits: StorageLimits,
    change: impl FnOnce() -> Result<T, SpacesdError>,
) -> Result<T, SpacesdError> {
    let before = account_usage(conn, owner_did)?;
    let changed = change()?;
    let after = account_usage(conn, owner_did)?;
    if after <= before {
        return Ok(changed);
    }
    let exceeds = |stored: i64, limit: u64| u64::try_from(stored).is_ok_and(|s| s > limit);
    if exceeds(after, limits.account_bytes) {
        return Err(SpacesdError::bad_request(
            "StorageLimitExceeded",
            format!(
                "this account stores {before} bytes and may store {}; delete records to make room",
                limits.account_bytes
            ),
        ));
    }
    if exceeds(total_usage(conn)?, limits.total_bytes) {
        eprintln!(
            "atproto-spacesd refused a write: all accounts together reached {} bytes",
            limits.total_bytes
        );
        return Err(SpacesdError::Http {
            status: StatusCode::INSUFFICIENT_STORAGE,
            code: "HostStorageFull",
            message: "this Space host has no storage left".into(),
        });
    }
    Ok(changed)
}

fn delete_superseded_space_deletions_chunk(
    conn: &Connection,
    first: &str,
    end: &str,
    max_request_iat: i64,
    limit: usize,
) -> Result<usize, SpacesdError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    Ok(conn.execute(
        "DELETE FROM space_deletions
          WHERE space_uri IN (
              SELECT space_uri FROM space_deletions
               WHERE space_uri >= ?1 AND space_uri < ?2 AND request_iat <= ?3
               LIMIT ?4
          )",
        params![first, end, max_request_iat, limit_i64],
    )?)
}

/// Record the deletion tombstone and durable in-progress marker for `owner_did` before removing
/// its rows in batches.
///
/// `request_iat` is when the account's own server signed the deletion request. It is kept in
/// `space_account_deletions` until every request signed by then has expired, so that a delayed
/// write cannot bring data back. `space_pending_account_deletions` is kept until every Space row
/// for `owner_did` has been deleted, preventing newer writes from succeeding between chunks and
/// then being silently removed, and enabling resumption across process restarts.
#[cfg(test)]
pub(crate) fn begin_account_deletion(
    conn: &Connection,
    owner_did: &str,
    request_iat: i64,
) -> Result<(), SpacesdError> {
    begin_account_deletion_with_limit(conn, owner_did, request_iat, DELETE_ACCOUNT_BATCH_SIZE)
}

pub(crate) fn begin_account_deletion_with_limit(
    conn: &Connection,
    owner_did: &str,
    request_iat: i64,
    batch_size: usize,
) -> Result<(), SpacesdError> {
    let first = format!("at:space/{owner_did}/");
    let end = format!("at:space/{owner_did}0");
    let limit = batch_size.max(1);
    delete_superseded_space_deletions_chunk(conn, &first, &end, request_iat, limit)?;
    conn.execute(
        "INSERT INTO space_account_deletions (owner_did, request_iat) VALUES (?1, ?2)
             ON CONFLICT (owner_did) DO UPDATE
                 SET request_iat = max(request_iat, excluded.request_iat)",
        params![owner_did, request_iat],
    )?;
    conn.execute(
        "INSERT INTO space_pending_account_deletions (owner_did, request_iat) VALUES (?1, ?2)
             ON CONFLICT (owner_did) DO UPDATE
                 SET request_iat = max(request_iat, excluded.request_iat)",
        params![owner_did, request_iat],
    )?;
    Ok(())
}

fn delete_uncharged_chunk(
    conn: &Connection,
    table: &str,
    first: &str,
    end: &str,
    limit: usize,
) -> Result<usize, SpacesdError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "DELETE FROM {table}
          WHERE rowid IN (
              SELECT rowid FROM {table}
               WHERE space_uri >= ?1 AND space_uri < ?2
               LIMIT ?3
          )"
    );
    Ok(conn.execute(&sql, params![first, end, limit_i64])?)
}

#[allow(clippy::too_many_arguments)]
fn delete_charged_chunk(
    conn: &Connection,
    table: &str,
    owner_col: &str,
    charge_expr: &str,
    first: &str,
    end: &str,
    owner_did: &str,
    limit: usize,
) -> Result<(usize, i64), SpacesdError> {
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "DELETE FROM {table}
          WHERE rowid IN (
              SELECT rowid FROM {table}
               WHERE space_uri >= ?1 AND space_uri < ?2
               LIMIT ?3
          )
          RETURNING CASE WHEN {table}.{owner_col} = ?4 THEN {charge_expr} ELSE 0 END"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params![first, end, limit_i64, owner_did])?;
    let mut count = 0usize;
    let mut total_charge = 0i64;
    while let Some(row) = rows.next()? {
        count += 1;
        total_charge += row.get::<_, i64>(0)?;
    }
    Ok((count, total_charge))
}

/// Delete up to `batch_size` rows belonging to `owner_did` across all five Space tables within
/// the caller's write transaction, applying at most one usage update each to `space_account_usage`
/// and `space_total_usage`.
///
/// Only runs while `owner_did` is durably marked in `space_pending_account_deletions`, preventing
/// a trailing concurrent deletion task from removing post-deletion writes. Returns `Ok(true)` once
/// all five tables have zero matching rows, any superseded per-Space deletion markers and
/// `space_account_usage` (when `stored_bytes <= 0`) have been cleaned up, and `owner_did` has been
/// removed from `space_pending_account_deletions`.
pub(crate) fn delete_account_data_chunk(
    conn: &Connection,
    owner_did: &str,
    batch_size: usize,
) -> Result<bool, SpacesdError> {
    let pending_iat: Option<i64> = conn
        .prepare_cached(
            "SELECT request_iat FROM space_pending_account_deletions WHERE owner_did = ?1",
        )?
        .query_row(params![owner_did], |row| row.get(0))
        .optional()?;
    let Some(pending_iat) = pending_iat else {
        return Ok(true);
    };

    // Every Space URI of this account starts with `at:space/{did}/`, and `0` is the character after
    // `/`, so this range holds the account's Spaces and nobody else's.
    let first = format!("at:space/{owner_did}/");
    let end = format!("at:space/{owner_did}0");
    let mut remaining = batch_size.max(1);
    let mut chunk_charge: i64 = 0;
    let mut bulk_guard_active = false;

    if remaining > 0 {
        let deleted =
            delete_uncharged_chunk(conn, "space_credential_bindings", &first, &end, remaining)?;
        remaining = remaining.saturating_sub(deleted);
    }

    if remaining > 0 {
        conn.execute(
            "INSERT OR IGNORE INTO space_bulk_delete_owners (owner_did) VALUES (?1)",
            params![owner_did],
        )?;
        bulk_guard_active = true;
        let (deleted, charge) = delete_charged_chunk(
            conn,
            "space_capabilities",
            "owner_did",
            &capability_charge("space_capabilities"),
            &first,
            &end,
            owner_did,
            remaining,
        )?;
        chunk_charge += charge;
        remaining = remaining.saturating_sub(deleted);
    }

    if remaining > 0 {
        let (deleted, charge) = delete_charged_chunk(
            conn,
            "space_records",
            "writer_did",
            &record_charge("space_records"),
            &first,
            &end,
            owner_did,
            remaining,
        )?;
        chunk_charge += charge;
        remaining = remaining.saturating_sub(deleted);
    }

    if remaining > 0 {
        let deleted =
            delete_uncharged_chunk(conn, "space_inventory_state", &first, &end, remaining)?;
        remaining = remaining.saturating_sub(deleted);
    }

    if remaining > 0 {
        let (deleted, charge) = delete_charged_chunk(
            conn,
            "space_writers",
            "writer_did",
            &space_charge("space_writers"),
            &first,
            &end,
            owner_did,
            remaining,
        )?;
        chunk_charge += charge;
        remaining = remaining.saturating_sub(deleted);
    }

    if remaining > 0 {
        let deleted =
            delete_superseded_space_deletions_chunk(conn, &first, &end, pending_iat, remaining)?;
        remaining = remaining.saturating_sub(deleted);
    }

    if chunk_charge != 0 {
        conn.execute(
            "UPDATE space_account_usage SET stored_bytes = stored_bytes - ?1 WHERE owner_did = ?2",
            params![chunk_charge, owner_did],
        )?;
        conn.execute(
            "UPDATE space_total_usage SET stored_bytes = stored_bytes - ?1",
            params![chunk_charge],
        )?;
    }

    if bulk_guard_active {
        conn.execute(
            "DELETE FROM space_bulk_delete_owners WHERE owner_did = ?1",
            params![owner_did],
        )?;
    }

    if remaining > 0 {
        conn.execute(
            "DELETE FROM space_account_usage WHERE owner_did = ?1 AND stored_bytes <= 0",
            params![owner_did],
        )?;
        conn.execute(
            "DELETE FROM space_pending_account_deletions WHERE owner_did = ?1",
            params![owner_did],
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Delete everything stored for `owner_did` across bounded write transactions so `DbPool::write_sem`
/// yields to other tenants between chunks.
pub(crate) async fn delete_account_data_in_batches(
    db: &DbPool,
    owner_did: &str,
    batch_size: usize,
) -> Result<(), SpacesdError> {
    let owner_did = owner_did.to_string();
    loop {
        let owner = owner_did.clone();
        let done = db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let done = delete_account_data_chunk(&tx, &owner, batch_size)?;
                tx.commit()?;
                Ok(done)
            })
            .await?;
        if done {
            return Ok(());
        }
    }
}

/// List all accounts whose chunked deletion was interrupted before completion.
pub(crate) fn pending_account_deletions(conn: &Connection) -> Result<Vec<String>, SpacesdError> {
    let mut stmt = conn
        .prepare("SELECT owner_did FROM space_pending_account_deletions ORDER BY owner_did ASC")?;
    let owners = stmt
        .query_map([], |row| row.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    Ok(owners)
}

fn first_pending_account_deletion(conn: &Connection) -> Result<Option<String>, SpacesdError> {
    Ok(conn
        .prepare_cached(
            "SELECT owner_did FROM space_pending_account_deletions ORDER BY owner_did ASC LIMIT 1",
        )?
        .query_row([], |row| row.get(0))
        .optional()?)
}

fn is_account_deletion_pending(conn: &Connection, owner_did: &str) -> Result<bool, SpacesdError> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM space_pending_account_deletions WHERE owner_did = ?1)",
        )?
        .query_row(params![owner_did], |row| row.get(0))?)
}

/// Resume and finish every interrupted account deletion in bounded write transactions so unrelated
/// accounts remain writable during recovery. Returns the number of pending accounts processed.
pub(crate) async fn resume_pending_account_deletions(
    db: &DbPool,
    batch_size: usize,
) -> Result<usize, SpacesdError> {
    let owners = db.read(pending_account_deletions).await?;
    let count = owners.len();
    for owner_did in owners {
        delete_account_data_in_batches(db, &owner_did, batch_size).await?;
    }
    Ok(count)
}

struct DrainerState {
    worker_running: bool,
    dirty: bool,
    closed: bool,
}

enum DrainStep {
    DrainedAll,
    MadeProgress { owner_finished: bool },
}

/// In-process background drainer for committed `space_pending_account_deletions` markers.
///
/// Decouples the bounded chunk deletion loop from any individual HTTP request future so dropping
/// a request after Transaction 1 commits never leaves an account blocked on `409
/// AccountDeletionInProgress`. Handles unavailable Tokio runtimes (leaving `needs_spawn` armed
/// for retry once a runtime is active) and transient worker failures (retrying with bounded
/// backoff until drained).
pub(crate) struct AccountDeletionDrainer {
    db: DbPool,
    batch_size: AtomicUsize,
    retry_delay_ms: AtomicU64,
    needs_spawn: AtomicBool,
    state: Mutex<DrainerState>,
    close_notify: Notify,
    progress_tx: watch::Sender<u64>,
    #[cfg(test)]
    fail_next_chunks: AtomicUsize,
    #[cfg(test)]
    chunks_paused: AtomicBool,
    #[cfg(test)]
    resume_chunks_notify: Notify,
    #[cfg(test)]
    on_triggered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

struct WorkerGuard {
    drainer: Arc<AccountDeletionDrainer>,
    clean_exit: bool,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if !self.clean_exit {
            {
                let mut state = self.drainer.state.lock().unwrap_or_else(|e| e.into_inner());
                state.worker_running = false;
                if !state.closed {
                    state.dirty = true;
                    self.drainer.needs_spawn.store(true, Ordering::Release);
                }
            }
            self.drainer.notify_progress();
        }
    }
}

impl AccountDeletionDrainer {
    pub(crate) fn new(db: DbPool) -> Arc<Self> {
        let (progress_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            db,
            batch_size: AtomicUsize::new(DELETE_ACCOUNT_BATCH_SIZE),
            retry_delay_ms: AtomicU64::new(DEFAULT_DRAINER_RETRY_DELAY_MS),
            needs_spawn: AtomicBool::new(false),
            state: Mutex::new(DrainerState {
                worker_running: false,
                dirty: false,
                closed: false,
            }),
            close_notify: Notify::new(),
            progress_tx,
            #[cfg(test)]
            fail_next_chunks: AtomicUsize::new(0),
            #[cfg(test)]
            chunks_paused: AtomicBool::new(false),
            #[cfg(test)]
            resume_chunks_notify: Notify::new(),
            #[cfg(test)]
            on_triggered: Mutex::new(None),
        })
    }

    pub(crate) fn batch_size(&self) -> usize {
        self.batch_size.load(Ordering::Relaxed).max(1)
    }

    pub(crate) fn close(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        self.needs_spawn.store(false, Ordering::Release);
        self.close_notify.notify_waiters();
    }

    /// Cheap fast-path check used on request entry to retry spawning the drainer if an earlier
    /// trigger ran when no Tokio runtime was available (or a worker unwound unexpectedly).
    pub(crate) fn trigger_if_needed(self: &Arc<Self>) -> bool {
        if self.needs_spawn.load(Ordering::Acquire) {
            self.trigger()
        } else {
            true
        }
    }

    /// Ensure an in-process background worker is draining `space_pending_account_deletions`.
    /// Returns `true` if a worker is running or was spawned, or `false` if no Tokio runtime is
    /// currently available (leaving `needs_spawn` armed for retry) or the drainer is closed.
    pub(crate) fn trigger(self: &Arc<Self>) -> bool {
        #[cfg(test)]
        if let Some(tx) = self
            .on_triggered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = tx.send(());
        }

        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                return false;
            }
            state.dirty = true;
            if state.worker_running {
                return true;
            }
        }

        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !state.closed && !state.worker_running {
                self.needs_spawn.store(true, Ordering::Release);
            }
            return false;
        };

        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                return false;
            }
            state.dirty = true;
            if state.worker_running {
                return true;
            }
            state.worker_running = true;
            self.needs_spawn.store(false, Ordering::Release);
        }

        // Construct WorkerGuard before spawning and move it into the task so that if the
        // runtime is dropped before the spawned future is ever polled, Drop still resets
        // `worker_running = false` and re-arms `needs_spawn = true`.
        let guard = WorkerGuard {
            drainer: Arc::clone(self),
            clean_exit: false,
        };
        let drainer = Arc::clone(self);
        handle.spawn(async move {
            drainer.run_worker(guard).await;
        });
        true
    }

    /// Wait until `owner_did` is no longer present in `space_pending_account_deletions`.
    ///
    /// Dropping this future cancels only the caller's wait; the background worker continues
    /// draining the committed marker in-process independently.
    pub(crate) async fn wait_for_owner(
        self: &Arc<Self>,
        owner_did: &str,
    ) -> Result<(), SpacesdError> {
        let mut progress_rx = self.progress_tx.subscribe();
        self.trigger();
        loop {
            let _ = *progress_rx.borrow_and_update();
            let owner = owner_did.to_string();
            let still_pending = self
                .db
                .read(move |conn| is_account_deletion_pending(conn, &owner))
                .await?;
            if !still_pending {
                return Ok(());
            }
            if !self.trigger() {
                return Err(SpacesdError::Internal(
                    "account deletion drainer unavailable".into(),
                ));
            }
            if progress_rx.changed().await.is_err() {
                return Err(SpacesdError::Internal(
                    "account deletion drainer stopped".into(),
                ));
            }
        }
    }

    fn notify_progress(&self) {
        self.progress_tx.send_modify(|gen| {
            *gen = gen.wrapping_add(1);
        });
    }

    async fn drain_step(&self) -> Result<DrainStep, SpacesdError> {
        #[cfg(test)]
        while self.chunks_paused.load(Ordering::Acquire) {
            let notified = self.resume_chunks_notify.notified();
            if !self.chunks_paused.load(Ordering::Acquire) {
                break;
            }
            let closed = self.state.lock().unwrap_or_else(|e| e.into_inner()).closed;
            if closed {
                return Ok(DrainStep::DrainedAll);
            }
            tokio::select! {
                _ = notified => {}
                _ = self.close_notify.notified() => return Ok(DrainStep::DrainedAll),
            }
        }

        let Some(owner_did) = self.db.read(first_pending_account_deletion).await? else {
            return Ok(DrainStep::DrainedAll);
        };

        #[cfg(test)]
        if self
            .fail_next_chunks
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(SpacesdError::Internal(
                "injected transient account deletion worker failure".into(),
            ));
        }

        let batch_size = self.batch_size();
        let owner = owner_did.clone();
        let done = self
            .db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let done = delete_account_data_chunk(&tx, &owner, batch_size)?;
                tx.commit()?;
                Ok(done)
            })
            .await?;

        Ok(DrainStep::MadeProgress {
            owner_finished: done,
        })
    }

    async fn run_worker(self: Arc<Self>, mut guard: WorkerGuard) {
        let mut consecutive_failures: u32 = 0;

        loop {
            {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if state.closed {
                    state.worker_running = false;
                    guard.clean_exit = true;
                    return;
                }
                state.dirty = false;
            }

            match self.drain_step().await {
                Ok(DrainStep::DrainedAll) => {
                    consecutive_failures = 0;
                    self.notify_progress();
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if state.closed || !state.dirty {
                        state.worker_running = false;
                        guard.clean_exit = true;
                        return;
                    }
                }
                Ok(DrainStep::MadeProgress { owner_finished }) => {
                    consecutive_failures = 0;
                    if owner_finished {
                        self.notify_progress();
                    }
                    tokio::task::yield_now().await;
                }
                Err(err) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    eprintln!(
                        "atproto-spacesd pending account deletion worker failed (attempt {consecutive_failures}): {err}"
                    );
                    let base_ms = self.retry_delay_ms.load(Ordering::Relaxed).max(1);
                    let shift = consecutive_failures.saturating_sub(1).min(4);
                    let delay = Duration::from_millis(
                        base_ms
                            .saturating_mul(1u64 << shift)
                            .min(MAX_DRAINER_RETRY_DELAY_MS),
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = self.close_notify.notified() => {}
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn set_batch_size(&self, batch_size: usize) {
        self.batch_size.store(batch_size.max(1), Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn set_retry_delay(&self, delay: Duration) {
        let ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX).max(1);
        self.retry_delay_ms.store(ms, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn inject_transient_failures(&self, count: usize) {
        self.fail_next_chunks.store(count, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn pause_chunks(&self) {
        self.chunks_paused.store(true, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn resume_chunks(&self) {
        self.chunks_paused.store(false, Ordering::Release);
        self.resume_chunks_notify.notify_waiters();
    }

    #[cfg(test)]
    pub(crate) fn set_on_triggered(&self, tx: tokio::sync::oneshot::Sender<()>) {
        *self.on_triggered.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    }

    #[cfg(test)]
    pub(crate) fn needs_spawn(&self) -> bool {
        self.needs_spawn.load(Ordering::Acquire)
    }
}

/// Refuse writes for an account whose whole-account deletion is still draining in batches.
///
/// Unrelated accounts are unaffected and remain writable between deletion chunks.
pub(crate) fn ensure_no_account_deletion_in_progress(
    conn: &Connection,
    owner_did: &str,
) -> Result<(), SpacesdError> {
    let in_progress: bool = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM space_pending_account_deletions WHERE owner_did = ?1)",
        )?
        .query_row(params![owner_did], |row| row.get(0))?;
    if in_progress {
        return Err(SpacesdError::Http {
            status: StatusCode::CONFLICT,
            code: "AccountDeletionInProgress",
            message: "account data deletion is in progress; retry after deletion completes".into(),
        });
    }
    Ok(())
}

/// Schema migration for PR #84: install `space_deletions` for per-Space deletion ordering,
/// purge pre-existing `deleted != 0` tombstone rows from `space_records`, and reconcile
/// `space_account_usage` and `space_total_usage` against the remaining stored rows.
pub(crate) fn migrate_reclaim_deleted_space_storage(conn: &Connection) -> Result<(), SpacesdError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS space_deletions (
             space_uri TEXT PRIMARY KEY,
             request_iat INTEGER NOT NULL
         ) WITHOUT ROWID;",
    )?;
    conn.execute("DELETE FROM space_records WHERE deleted != 0", [])?;
    conn.execute("DELETE FROM space_account_usage", [])?;
    conn.execute(
        &format!(
            "INSERT INTO space_account_usage (owner_did, stored_bytes)
                 SELECT owner_did, SUM(bytes) FROM (
                     SELECT writer_did AS owner_did, {rec} AS bytes FROM space_records AS r
                     UNION ALL
                     SELECT writer_did AS owner_did, {spc} AS bytes FROM space_writers AS r
                     UNION ALL
                     SELECT owner_did AS owner_did, {cap} AS bytes FROM space_capabilities AS r
                 )
                 GROUP BY owner_did",
            rec = record_charge("r"),
            spc = space_charge("r"),
            cap = capability_charge("r"),
        ),
        [],
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO space_total_usage (id, stored_bytes)
             SELECT 1, COALESCE(SUM(stored_bytes), 0) FROM space_account_usage",
        [],
    )?;
    Ok(())
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct SpaceStorageUsage {
    space: String,
    stored_bytes: u64,
    record_count: u64,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct AccountStorageUsage {
    stored_bytes: u64,
    limit_bytes: u64,
    remaining_bytes: u64,
    spaces: Vec<SpaceStorageUsage>,
}

/// Service-private storage usage, quota limits, and per-Space breakdown for `owner_did`.
#[allow(dead_code)]
fn get_storage_usage(
    conn: &Connection,
    owner_did: &str,
    limits: StorageLimits,
) -> Result<AccountStorageUsage, SpacesdError> {
    let stored_bytes = u64::try_from(account_usage(conn, owner_did)?).unwrap_or(0);
    let limit_bytes = limits.account_bytes;
    let remaining_bytes = limit_bytes.saturating_sub(stored_bytes);

    let sql = format!(
        "SELECT space_uri, SUM(bytes) AS total_bytes, SUM(live_records) AS record_count
           FROM (
               SELECT space_uri, {rec} AS bytes,
                      CASE WHEN deleted = 0 THEN 1 ELSE 0 END AS live_records
                 FROM space_records AS r
                WHERE r.writer_did = ?1
               UNION ALL
               SELECT space_uri, {spc} AS bytes, 0 AS live_records
                 FROM space_writers AS r
                WHERE r.writer_did = ?1
               UNION ALL
               SELECT space_uri, {cap} AS bytes, 0 AS live_records
                 FROM space_capabilities AS r
                WHERE r.owner_did = ?1
           )
          GROUP BY space_uri
          ORDER BY total_bytes DESC, space_uri ASC",
        rec = record_charge("r"),
        spc = space_charge("r"),
        cap = capability_charge("r"),
    );
    let mut stmt = conn.prepare(&sql)?;
    let spaces = stmt
        .query_map(params![owner_did], |row| {
            let space: String = row.get(0)?;
            let bytes: i64 = row.get(1)?;
            let count: i64 = row.get(2)?;
            Ok(SpaceStorageUsage {
                space,
                stored_bytes: u64::try_from(bytes).unwrap_or(0),
                record_count: u64::try_from(count).unwrap_or(0),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(AccountStorageUsage {
        stored_bytes,
        limit_bytes,
        remaining_bytes,
        spaces,
    })
}

/// Delete all rows for a single `space_uri` across all five Space tables, refund its charges, and
/// record a per-Space deletion tombstone at `request_iat` so delayed writes signed earlier cannot
/// resurrect the Space.
///
/// Succeeds idempotently if the Space is already absent.
pub(crate) fn delete_space_data(
    conn: &Connection,
    space_uri: &str,
    owner_did: &str,
    request_iat: i64,
) -> Result<(), SpacesdError> {
    for table in [
        "space_credential_bindings",
        "space_capabilities",
        "space_records",
        "space_inventory_state",
        "space_writers",
    ] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE space_uri = ?1"),
            params![space_uri],
        )?;
    }
    conn.execute(
        "DELETE FROM space_account_usage WHERE owner_did = ?1 AND stored_bytes <= 0",
        params![owner_did],
    )?;
    conn.execute(
        "INSERT INTO space_deletions (space_uri, request_iat) VALUES (?1, ?2)
             ON CONFLICT (space_uri) DO UPDATE
                 SET request_iat = max(request_iat, excluded.request_iat)",
        params![space_uri, request_iat],
    )?;
    Ok(())
}

/// Refuse a request that was signed no later than the account's last deletion, or while a
/// whole-account deletion for `owner_did` is still in progress.
pub(crate) fn ensure_signed_after_deletion(
    conn: &Connection,
    owner_did: &str,
    request_iat: i64,
) -> Result<(), SpacesdError> {
    let deleted: Option<i64> = conn
        .prepare_cached("SELECT request_iat FROM space_account_deletions WHERE owner_did = ?1")?
        .query_row(params![owner_did], |row| row.get(0))
        .optional()?;
    if deleted.is_some_and(|deletion_iat| request_iat <= deletion_iat) {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "owner JWT was issued before this account's data was deleted",
        ));
    }
    ensure_no_account_deletion_in_progress(conn, owner_did)
}

/// Refuse a Space-scoped request that was signed no later than the Space's last deletion.
pub(crate) fn ensure_space_signed_after_deletion(
    conn: &Connection,
    space_uri: &str,
    request_iat: i64,
) -> Result<(), SpacesdError> {
    let deleted: Option<i64> = conn
        .prepare_cached("SELECT request_iat FROM space_deletions WHERE space_uri = ?1")?
        .query_row(params![space_uri], |row| row.get(0))
        .optional()?;
    if deleted.is_some_and(|deletion_iat| request_iat <= deletion_iat) {
        return Err(SpacesdError::unauthorized(
            "InvalidToken",
            "owner JWT was issued before this Space was deleted",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::{
        authorize_space_sync_inner, delete_account_data_inner, delete_record_inner,
        delete_space_inner, put_record_inner, register_capability_inner, revoke_capability_inner,
    };
    use crate::{
        derive_space_read_capability_keypair, mint_space_read_cap_jwt, now_unix_i64,
        SpaceReadCapClaims, SpacesdDb, SpacesdState,
    };
    use axum::body::Bytes;
    use axum::http::{header::AUTHORIZATION, HeaderMap, HeaderValue};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL, Engine as _};
    use ed25519_dalek::{Signer as _, SigningKey};
    use p256::elliptic_curve::{sec1::ToSec1Point, Generate};
    use p256::SecretKey as P256SecretKey;
    use petrel_spaces::encode_p256_did_key;
    use serde_json::{json, Value};

    const ALICE: &str = "did:plc:alice00000000000000000000";
    const BOB: &str = "did:plc:bob0000000000000000000000";
    /// Starts with Alice's whole DID, so a careless prefix match would take it for hers.
    const ALICE_LONGER: &str = "did:plc:alice000000000000000000001";
    const COLLECTION: &str = "blue.catbird.partridge.batch";
    const TABLES: [&str; 5] = [
        "space_records",
        "space_writers",
        "space_inventory_state",
        "space_capabilities",
        "space_credential_bindings",
    ];

    fn state_on(db: impl Into<SpacesdDb>, limits: StorageLimits) -> SpacesdState {
        let mut state = SpacesdState::new("did:web:storage.example", db).unwrap();
        state.set_storage_limits(limits);
        for (seed, did) in [(1u8, ALICE), (2, BOB), (3, ALICE_LONGER)] {
            state.register_owner_ed25519_key(
                did,
                SigningKey::from_bytes(&[seed; 32]).verifying_key(),
            );
        }
        state
    }

    fn state(limits: StorageLimits) -> SpacesdState {
        state_on(SpacesdDb::Memory, limits)
    }

    fn space(did: &str, name: &str) -> String {
        format!("at:space/{did}/blue.catbird.partridge.conversation/{name}")
    }

    fn signed_at(state: &SpacesdState, did: &str, method: &str, iat: i64) -> HeaderMap {
        let seed = match did {
            ALICE => 1u8,
            BOB => 2,
            _ => 3,
        };
        let segment = |value: Value| BASE64URL.encode(serde_json::to_vec(&value).unwrap());
        let signing_input = format!(
            "{}.{}",
            segment(json!({ "alg": "EdDSA", "typ": "at+jwt" })),
            segment(json!({
                "iss": did,
                "aud": state.service_did,
                "lxm": format!("com.atproto.space.{method}"),
                "iat": iat,
                "exp": iat + 60,
                "jti": uuid::Uuid::new_v4().to_string(),
            })),
        );
        let sig = SigningKey::from_bytes(&[seed; 32])
            .sign(signing_input.as_bytes())
            .to_bytes();
        let jwt = format!("Bearer {signing_input}.{}", BASE64URL.encode(sig));
        HeaderMap::from_iter([(AUTHORIZATION, HeaderValue::from_str(&jwt).unwrap())])
    }

    fn signed(state: &SpacesdState, did: &str, method: &str) -> HeaderMap {
        signed_at(state, did, method, now_unix_i64())
    }

    type Refusal = (StatusCode, &'static str);

    fn outcome(result: Result<axum::response::Response, SpacesdError>) -> Result<(), Refusal> {
        match result {
            Ok(response) => {
                assert_eq!(response.status(), StatusCode::OK);
                Ok(())
            }
            Err(SpacesdError::Http { status, code, .. }) => Err((status, code)),
            Err(other) => panic!("unexpected error: {other}"),
        }
    }

    fn put_body(did: &str, name: &str, rkey: &str, size: usize) -> Bytes {
        Bytes::from(
            serde_json::to_vec(&json!({
                "space": space(did, name),
                "repo": did,
                "collection": COLLECTION,
                "rkey": rkey,
                "record": { "$type": COLLECTION, "text": "x".repeat(size) },
            }))
            .unwrap(),
        )
    }

    async fn put(
        state: &SpacesdState,
        did: &str,
        name: &str,
        rkey: &str,
        size: usize,
    ) -> Result<(), Refusal> {
        let headers = signed(state, did, "putRecord");
        outcome(put_record_inner(state, &headers, put_body(did, name, rkey, size)).await)
    }

    async fn delete(
        state: &SpacesdState,
        did: &str,
        name: &str,
        rkey: &str,
    ) -> Result<(), Refusal> {
        let headers = signed(state, did, "deleteRecord");
        let body = serde_json::to_vec(&json!({
            "space": space(did, name),
            "repo": did,
            "collection": COLLECTION,
            "rkey": rkey,
        }))
        .unwrap();
        outcome(delete_record_inner(state, &headers, &body).await)
    }

    async fn capability(
        state: &SpacesdState,
        did: &str,
        name: &str,
        seed: u8,
        register: bool,
    ) -> Result<(), Refusal> {
        let (_, public) = derive_space_read_capability_keypair(&[seed; 32], name, 1);
        let body = serde_json::to_vec(&json!({
            "space": space(did, name),
            "capPubkeyHex": hex::encode(public),
        }))
        .unwrap();
        outcome(if register {
            let headers = signed(state, did, "registerCapability");
            register_capability_inner(state, &headers, &body).await
        } else {
            let headers = signed(state, did, "revokeCapability");
            revoke_capability_inner(state, &headers, &body).await
        })
    }

    /// Exchange the capability registered with `seed` for a read credential.
    async fn credential(
        state: &SpacesdState,
        did: &str,
        name: &str,
        seed: u8,
    ) -> Result<(), Refusal> {
        let (secret, _) = derive_space_read_capability_keypair(&[seed; 32], name, 1);
        let now = now_unix_i64();
        let proof = mint_space_read_cap_jwt(
            &secret,
            &SpaceReadCapClaims {
                iss: BOB.into(),
                aud: state.service_did.clone(),
                sub: space(did, name),
                jti: uuid::Uuid::new_v4().to_string(),
                iat: now,
                exp: now + 60,
            },
        )
        .unwrap();
        let body = serde_json::to_vec(&json!({
            "space": space(did, name),
            "credentialKey": encode_p256_did_key(
                P256SecretKey::generate()
                    .public_key()
                    .to_sec1_point(true)
                    .as_bytes(),
            )
            .unwrap(),
            "capabilityProof": proof,
        }))
        .unwrap();
        outcome(authorize_space_sync_inner(state, &HeaderMap::new(), &body).await)
    }

    async fn delete_all(state: &SpacesdState, did: &str) -> Result<(), Refusal> {
        let headers = signed(state, did, "deleteAccountData");
        outcome(delete_account_data_inner(state, &headers).await)
    }

    async fn usage(state: &SpacesdState, did: &'static str) -> i64 {
        state
            .db
            .read(move |conn| account_usage(conn, did))
            .await
            .unwrap()
    }

    async fn rows(state: &SpacesdState, did: &str) -> Vec<i64> {
        let prefix = format!("at:space/{did}/");
        state
            .db
            .read(move |conn| {
                TABLES
                    .iter()
                    .map(|table| {
                        Ok(conn.query_row(
                            &format!(
                                "SELECT count(*) FROM {table}
                                  WHERE substr(space_uri, 1, length(?1)) = ?1"
                            ),
                            params![prefix],
                            |row| row.get(0),
                        )?)
                    })
                    .collect()
            })
            .await
            .unwrap()
    }

    /// The kept totals must equal what charging every stored row again would give.
    async fn assert_usage_matches_rows(state: &SpacesdState) {
        state
            .db
            .read(|conn| {
                let mut kept: Vec<(String, i64)> = conn
                    .prepare("SELECT owner_did, stored_bytes FROM space_account_usage")?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<Result<_, _>>()?;
                kept.retain(|(_, bytes)| *bytes != 0);
                let recounted: Vec<(String, i64)> = conn
                    .prepare(&format!(
                        "SELECT owner, SUM(bytes) FROM (
                             SELECT writer_did AS owner, {} AS bytes FROM space_records AS r
                             UNION ALL SELECT writer_did, {} FROM space_writers AS r
                             UNION ALL SELECT owner_did, {} FROM space_capabilities AS r
                         ) GROUP BY owner ORDER BY owner",
                        record_charge("r"),
                        space_charge("r"),
                        capability_charge("r"),
                    ))?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<Result<_, _>>()?;
                assert_eq!(kept, recounted);
                let sum: i64 = recounted.iter().map(|(_, bytes)| bytes).sum();
                assert_eq!(total_usage(conn)?, sum);
                Ok(())
            })
            .await
            .unwrap();
    }

    const NO_LIMITS: StorageLimits = StorageLimits {
        account_bytes: u64::MAX,
        total_bytes: u64::MAX,
    };

    #[tokio::test]
    async fn usage_follows_every_kind_of_change() {
        let state = state(NO_LIMITS);
        assert_usage_matches_rows(&state).await;

        put(&state, ALICE, "a", "r1", 1000).await.unwrap();
        let with_one = usage(&state, ALICE).await;
        assert!(with_one > 1000 + 8192);
        assert_usage_matches_rows(&state).await;

        put(&state, ALICE, "a", "r1", 5000).await.unwrap();
        assert_eq!(usage(&state, ALICE).await, with_one + 4000);
        put(&state, ALICE, "a", "r1", 10).await.unwrap();
        assert_eq!(usage(&state, ALICE).await, with_one - 990);
        assert_usage_matches_rows(&state).await;

        // Deleting an existing record removes its row and refunds its full record_charge;
        // deleting a missing record is a zero-byte no-op.
        delete(&state, ALICE, "a", "r1").await.unwrap();
        let after_delete = usage(&state, ALICE).await;
        assert!(after_delete < with_one - 1000);
        delete(&state, ALICE, "a", "never").await.unwrap();
        assert_eq!(usage(&state, ALICE).await, after_delete);
        assert_usage_matches_rows(&state).await;

        capability(&state, ALICE, "a", 7, true).await.unwrap();
        let with_capability = usage(&state, ALICE).await;
        capability(&state, ALICE, "a", 7, false).await.unwrap();
        capability(&state, ALICE, "a", 7, true).await.ok();
        assert_eq!(usage(&state, ALICE).await, with_capability);

        put(&state, BOB, "b", "r1", 77).await.unwrap();
        put(&state, ALICE, "second", "r1", 77).await.unwrap();
        assert_usage_matches_rows(&state).await;

        delete_all(&state, ALICE).await.unwrap();
        assert_eq!(usage(&state, ALICE).await, 0);
        assert_usage_matches_rows(&state).await;
    }

    #[tokio::test]
    async fn a_full_account_is_refused_growth_but_can_make_room() {
        let state = state(StorageLimits {
            account_bytes: 30_000,
            total_bytes: u64::MAX,
        });
        let refused = Err((StatusCode::BAD_REQUEST, "StorageLimitExceeded"));
        put(&state, ALICE, "a", "r1", 9_000).await.unwrap();
        put(&state, ALICE, "a", "r2", 9_000).await.unwrap();
        let before = (usage(&state, ALICE).await, rows(&state, ALICE).await);

        // New records, bigger replacements, new Spaces and new capabilities all count.
        assert_eq!(put(&state, ALICE, "a", "r3", 9_000).await, refused);
        assert_eq!(put(&state, ALICE, "a", "r1", 18_000).await, refused);
        assert_eq!(put(&state, ALICE, "b", "r1", 1).await, refused);
        // Deleting a non-existent record at quota succeeds as a zero-byte no-op.
        delete(&state, ALICE, "b", "never").await.unwrap();
        // A refused write (and a no-op missing delete) leaves nothing behind.
        assert_eq!(
            before,
            (usage(&state, ALICE).await, rows(&state, ALICE).await)
        );
        assert_usage_matches_rows(&state).await;

        // Another account is not affected.
        put(&state, BOB, "b", "r1", 9_000).await.unwrap();

        // Smaller replacements and deletions go through, and what they free can be used again.
        put(&state, ALICE, "a", "r1", 5_000).await.unwrap();
        delete(&state, ALICE, "a", "r2").await.unwrap();
        put(&state, ALICE, "a", "r3", 9_000).await.unwrap();
    }

    #[tokio::test]
    async fn deleting_record_at_exact_quota_refunds_full_charge_for_equal_replacement() {
        let probe = state(NO_LIMITS);
        put(&probe, ALICE, "a", "r1", 4_000).await.unwrap();
        let exact_limit = usage(&probe, ALICE).await as u64;

        let state = state(StorageLimits {
            account_bytes: exact_limit,
            total_bytes: u64::MAX,
        });
        put(&state, ALICE, "a", "r1", 4_000).await.unwrap();
        assert_eq!(usage(&state, ALICE).await as u64, exact_limit);

        // At exact quota, another write is refused, but deleting a missing key is a 200 OK no-op.
        assert_eq!(
            put(&state, ALICE, "a", "r2", 1).await,
            Err((StatusCode::BAD_REQUEST, "StorageLimitExceeded"))
        );
        delete(&state, ALICE, "a", "missing").await.unwrap();
        assert_eq!(usage(&state, ALICE).await as u64, exact_limit);
        assert_eq!(rows(&state, ALICE).await[0], 1);

        // Deleting r1 refunds 100% of its record_charge, allowing an equal-sized record r2.
        delete(&state, ALICE, "a", "r1").await.unwrap();
        assert_eq!(rows(&state, ALICE).await[0], 0);
        put(&state, ALICE, "a", "r2", 4_000).await.unwrap();
        assert_eq!(usage(&state, ALICE).await as u64, exact_limit);
        assert_usage_matches_rows(&state).await;
    }

    #[tokio::test]
    async fn an_account_above_a_lowered_limit_can_still_shrink() {
        let mut state = state(NO_LIMITS);
        put(&state, ALICE, "a", "small", 0).await.unwrap();
        put(&state, ALICE, "a", "r1", 9_000).await.unwrap();
        state.set_storage_limits(StorageLimits {
            account_bytes: 1,
            total_bytes: 1,
        });
        put(&state, ALICE, "a", "r1", 8_000).await.unwrap();
        delete(&state, ALICE, "a", "r1").await.unwrap();
        delete(&state, ALICE, "a", "small").await.unwrap();
        delete_all(&state, ALICE).await.unwrap();
        assert_eq!(rows(&state, ALICE).await, [0; 5]);
    }

    #[tokio::test]
    async fn capabilities_fill_an_account_while_missing_deletes_do_not() {
        let state = state(StorageLimits {
            account_bytes: 12_000,
            total_bytes: u64::MAX,
        });
        let refused = Err((StatusCode::BAD_REQUEST, "StorageLimitExceeded"));
        let mut capabilities = 0u8;
        while capability(&state, ALICE, "a", capabilities, true)
            .await
            .is_ok()
        {
            capabilities += 1;
            assert!(capabilities < 100);
        }
        assert_eq!(
            capability(&state, ALICE, "a", capabilities, true).await,
            refused
        );

        put(&state, BOB, "b", "r1", 1).await.unwrap();
        let before = usage(&state, BOB).await;
        for i in 0..20 {
            delete(&state, BOB, "b", &format!("never{i}"))
                .await
                .unwrap();
        }
        assert_eq!(usage(&state, BOB).await, before);
        assert_eq!(rows(&state, BOB).await[0], 1);
        assert_usage_matches_rows(&state).await;
    }

    #[tokio::test]
    async fn a_full_host_refuses_every_account() {
        let state = state(StorageLimits {
            account_bytes: 30_000,
            total_bytes: 40_000,
        });
        put(&state, ALICE, "a", "r1", 15_000).await.unwrap();
        assert_eq!(
            put(&state, BOB, "b", "r1", 15_000).await,
            Err((StatusCode::INSUFFICIENT_STORAGE, "HostStorageFull"))
        );
        assert_eq!(rows(&state, BOB).await, [0; 5]);

        // Alice's deletion makes room for Bob.
        delete_all(&state, ALICE).await.unwrap();
        put(&state, BOB, "b", "r1", 15_000).await.unwrap();
    }

    #[tokio::test]
    async fn deletion_removes_one_account_whole_and_no_other() {
        let state = state(NO_LIMITS);
        for (did, seed) in [(ALICE, 10), (BOB, 20), (ALICE_LONGER, 30)] {
            for name in ["one", "two"] {
                put(&state, did, name, "r1", 10).await.unwrap();
                put(&state, did, name, "r2", 10).await.unwrap();
                delete(&state, did, name, "r2").await.unwrap();
                capability(&state, did, name, seed, true).await.unwrap();
                credential(&state, did, name, seed).await.unwrap();
            }
            // A Space that has a capability and no records.
            capability(&state, did, "empty", seed, true).await.unwrap();
            assert_eq!(rows(&state, did).await, [2, 2, 2, 3, 2]);
        }

        delete_all(&state, ALICE).await.unwrap();
        assert_eq!(rows(&state, ALICE).await, [0; 5]);
        for did in [BOB, ALICE_LONGER] {
            assert_eq!(rows(&state, did).await, [2, 2, 2, 3, 2]);
        }
        assert_usage_matches_rows(&state).await;

        // The capability is gone with the rest, so it opens nothing.
        assert!(credential(&state, ALICE, "one", 10).await.is_err());
        credential(&state, BOB, "one", 20).await.unwrap();

        // Asking again, or asking with nothing stored, succeeds.
        delete_all(&state, ALICE).await.unwrap();
    }

    /// `.` and `-` sort before the `/` that ends a DID in a Space URI, and digits sort after it.
    #[tokio::test]
    async fn deletion_leaves_accounts_whose_did_extends_the_deleted_one() {
        const SITE: &str = "did:web:alice.example";
        let longer = [
            "did:web:alice.example.org",
            "did:web:alice.example-two",
            "did:web:alice.example0",
        ];
        let state = state(NO_LIMITS);
        for did in longer.into_iter().chain([SITE]) {
            state.register_owner_ed25519_key(did, SigningKey::from_bytes(&[3; 32]).verifying_key());
            put(&state, did, "a", "r1", 10).await.unwrap();
        }

        delete_all(&state, SITE).await.unwrap();
        assert_eq!(rows(&state, SITE).await, [0; 5]);
        for did in longer {
            assert_eq!(rows(&state, did).await, [1, 1, 1, 0, 0], "{did}");
        }
        assert_usage_matches_rows(&state).await;
    }

    #[tokio::test]
    async fn a_request_signed_before_a_deletion_cannot_bring_data_back() {
        let state = state(NO_LIMITS);
        let refused = Err((StatusCode::UNAUTHORIZED, "InvalidToken"));
        let now = now_unix_i64();
        let body = put_body(ALICE, "a", "late", 10);

        let delete = signed_at(&state, ALICE, "deleteAccountData", now - 5);
        outcome(delete_account_data_inner(&state, &delete).await).unwrap();
        assert_eq!(
            outcome(delete_account_data_inner(&state, &delete).await),
            refused,
            "a deletion request works once"
        );
        for iat in [now - 10, now - 5] {
            let headers = signed_at(&state, ALICE, "putRecord", iat);
            assert_eq!(
                outcome(put_record_inner(&state, &headers, body.clone()).await),
                refused
            );
        }
        assert_eq!(rows(&state, ALICE).await, [0; 5]);

        // An older deletion that arrives late does not move the line back.
        let older = signed_at(&state, ALICE, "deleteAccountData", now - 20);
        outcome(delete_account_data_inner(&state, &older).await).unwrap();
        let headers = signed_at(&state, ALICE, "putRecord", now - 10);
        assert_eq!(
            outcome(put_record_inner(&state, &headers, body.clone()).await),
            refused
        );

        // Other accounts are not affected, and the account itself can start again.
        let headers = signed_at(&state, BOB, "putRecord", now - 10);
        let bobs = put_body(BOB, "b", "r1", 10);
        outcome(put_record_inner(&state, &headers, bobs).await).unwrap();
        let headers = signed_at(&state, ALICE, "putRecord", now);
        outcome(put_record_inner(&state, &headers, body).await).unwrap();
    }

    #[tokio::test]
    async fn a_deletion_needs_the_accounts_own_signature_for_that_method() {
        let state = state(NO_LIMITS);
        put(&state, ALICE, "a", "r1", 10).await.unwrap();
        for headers in [HeaderMap::new(), signed(&state, ALICE, "deleteRecord")] {
            let refusal = outcome(delete_account_data_inner(&state, &headers).await).unwrap_err();
            assert_eq!(refusal.0, StatusCode::UNAUTHORIZED);
        }
        delete_all(&state, BOB).await.unwrap();
        assert_eq!(rows(&state, ALICE).await[0], 1);
    }

    #[tokio::test]
    async fn a_deletion_is_forgotten_once_older_requests_have_expired() {
        let state = state(NO_LIMITS);
        delete_all(&state, ALICE).await.unwrap();
        let kept_at = |now_secs: i64| {
            state.db.write(move |conn| {
                let tx = conn.transaction()?;
                let jti = format!("prune-{now_secs}");
                crate::auth::consume_used_jti_in_tx(
                    &tx,
                    &jti,
                    now_secs + 60,
                    now_secs,
                    true,
                    "InvalidToken",
                    "replayed",
                )?;
                let kept: i64 =
                    tx.query_row("SELECT count(*) FROM space_account_deletions", [], |r| {
                        r.get(0)
                    })?;
                tx.commit()?;
                Ok(kept)
            })
        };
        let now = now_unix_i64();
        assert_eq!(kept_at(now + 50).await.unwrap(), 1);
        assert_eq!(kept_at(now + 61).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn an_existing_database_is_charged_for_what_it_already_holds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spaces.sqlite");
        let state = state_on(path.clone(), NO_LIMITS);
        for did in [ALICE, BOB] {
            put(&state, did, "a", "r1", 1234).await.unwrap();
            put(&state, did, "a", "r2", 10).await.unwrap();
            delete(&state, did, "a", "r2").await.unwrap();
            capability(&state, did, "a", 9, true).await.unwrap();
        }
        let expected = usage(&state, ALICE).await;
        drop(state);

        // Take the database back to schema version 1.
        let conn = Connection::open(&path).unwrap();
        for table in ["space_records", "space_writers", "space_capabilities"] {
            conn.execute_batch(&format!(
                "DROP TRIGGER {table}_charge; DROP TRIGGER {table}_refund;"
            ))
            .unwrap();
        }
        conn.execute_batch(
            "DROP TRIGGER space_records_recharge;
             DROP TABLE space_account_usage;
             DROP TABLE space_total_usage;
             DROP TABLE space_account_deletions;
             DROP TABLE IF EXISTS space_deletions;
             DROP TABLE IF EXISTS space_schema_migrations;
             PRAGMA user_version = 1;",
        )
        .unwrap();
        drop(conn);

        for _ in 0..2 {
            let state = state_on(path.clone(), NO_LIMITS);
            assert_eq!(usage(&state, ALICE).await, expected);
            assert_usage_matches_rows(&state).await;
        }
        let state = state_on(path.clone(), NO_LIMITS);
        delete_all(&state, ALICE).await.unwrap();
        assert_eq!(usage(&state, BOB).await, expected);
        drop(state);

        // The deletion, and the line it draws, survive a restart.
        let state = state_on(path, NO_LIMITS);
        assert_eq!(rows(&state, ALICE).await, [0; 5]);
        let headers = signed_at(&state, ALICE, "putRecord", now_unix_i64() - 2);
        assert_eq!(
            outcome(put_record_inner(&state, &headers, put_body(ALICE, "a", "r1", 1)).await),
            Err((StatusCode::UNAUTHORIZED, "InvalidToken"))
        );
    }

    #[tokio::test]
    async fn deleted_data_does_not_stay_readable_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spaces.sqlite");
        let state = state_on(path.clone(), NO_LIMITS);
        put(&state, ALICE, "a", "secret-rkey", 6_000).await.unwrap();
        let checkpoint = || {
            state.db.write(|conn| {
                Ok(conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?)
            })
        };
        let holds = |needle: &str| {
            let file = std::fs::read(&path).unwrap();
            file.windows(needle.len()).any(|w| w == needle.as_bytes())
        };
        checkpoint().await.unwrap();
        assert!(holds("secret-rkey") && holds(&"x".repeat(200)));
        delete_all(&state, ALICE).await.unwrap();
        checkpoint().await.unwrap();
        assert!(!holds("secret-rkey") && !holds(&"x".repeat(200)));
    }

    async fn bulk_delete_owners_count(state: &SpacesdState) -> i64 {
        state
            .db
            .read(|conn| {
                Ok(
                    conn.query_row("SELECT count(*) FROM space_bulk_delete_owners", [], |row| {
                        row.get(0)
                    })?,
                )
            })
            .await
            .unwrap()
    }

    async fn has_account_usage_row(state: &SpacesdState, did: &'static str) -> bool {
        state
            .db
            .read(move |conn| {
                Ok(conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM space_account_usage WHERE owner_did = ?1)",
                    params![did],
                    |row| row.get(0),
                )?)
            })
            .await
            .unwrap()
    }

    async fn space_deletion_markers(state: &SpacesdState) -> Vec<(String, i64)> {
        state
            .db
            .read(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT space_uri, request_iat FROM space_deletions ORDER BY space_uri ASC",
                )?;
                let rows = stmt
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
            .unwrap()
    }

    async fn delete_space_req(
        state: &SpacesdState,
        signer_did: &str,
        space_uri: &str,
    ) -> Result<(), Refusal> {
        let headers = signed(state, signer_did, "deleteSpace");
        let body = serde_json::to_vec(&json!({ "space": space_uri })).unwrap();
        outcome(delete_space_inner(state, &headers, &body).await)
    }

    async fn private_usage_report(state: &SpacesdState, did: &'static str) -> AccountStorageUsage {
        let limits = state.storage_limits;
        state
            .db
            .read(move |conn| get_storage_usage(conn, did, limits))
            .await
            .unwrap()
    }

    /// Seed `count` records for `did` directly in one transaction so multi-chunk tests stay fast.
    async fn seed_records(state: &SpacesdState, did: &str, space_name: &str, count: usize) {
        let space_uri = space(did, space_name);
        let owner = did.to_string();
        state
            .db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let mut stmt = tx.prepare(
                    "INSERT INTO space_records
                        (space_uri, writer_did, collection, rkey, record_json, cid, rev, deleted, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, 0, 1000)",
                )?;
                for i in 0..count {
                    let rkey = format!("rec{i:06}");
                    let rev = format!("3l2aaaa{i:06}");
                    let json = format!(r#"{{"$type":"{COLLECTION}","i":{i}}}"#);
                    stmt.execute(params![space_uri, owner, COLLECTION, rkey, json, rev])?;
                }
                drop(stmt);
                tx.commit()?;
                Ok(())
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn multi_chunk_deletion_keeps_usage_exact_and_cleans_bulk_guard() {
        let state = state(NO_LIMITS);
        // Create spaces, capabilities, credentials, and > DELETE_ACCOUNT_BATCH_SIZE records for Alice.
        for name in ["s1", "s2"] {
            put(&state, ALICE, name, "init", 128).await.unwrap();
            capability(&state, ALICE, name, 11, true).await.unwrap();
            credential(&state, ALICE, name, 11).await.unwrap();
        }
        seed_records(&state, ALICE, "s1", DELETE_ACCOUNT_BATCH_SIZE + 125).await;

        // Also store data for Bob across all 5 tables.
        put(&state, BOB, "b1", "r1", 256).await.unwrap();
        capability(&state, BOB, "b1", 22, true).await.unwrap();
        credential(&state, BOB, "b1", 22).await.unwrap();
        let bob_usage_before = usage(&state, BOB).await;
        let bob_rows_before = rows(&state, BOB).await;
        assert_usage_matches_rows(&state).await;

        state.db.reset_write_count();
        delete_all(&state, ALICE).await.unwrap();

        // 1 tombstone tx + at least 2 chunk txs for > 500 rows.
        assert!(
            state.db.write_count() >= 3,
            "expected multi-transaction deletion, got {} writes",
            state.db.write_count()
        );
        assert_eq!(rows(&state, ALICE).await, [0; 5]);
        assert_eq!(usage(&state, ALICE).await, 0);
        assert!(!has_account_usage_row(&state, ALICE).await);
        assert_eq!(bulk_delete_owners_count(&state).await, 0);

        assert_eq!(rows(&state, BOB).await, bob_rows_before);
        assert_eq!(usage(&state, BOB).await, bob_usage_before);
        assert_usage_matches_rows(&state).await;
    }

    #[tokio::test]
    async fn delete_space_removes_only_target_space_and_refunds_all_charges() {
        let state = state(NO_LIMITS);
        for name in ["one", "two"] {
            put(&state, ALICE, name, "r1", 500).await.unwrap();
            put(&state, ALICE, name, "r2", 300).await.unwrap();
            capability(&state, ALICE, name, 11, true).await.unwrap();
            credential(&state, ALICE, name, 11).await.unwrap();
        }
        put(&state, BOB, "one", "r1", 500).await.unwrap();
        assert_eq!(rows(&state, ALICE).await, [4, 2, 2, 2, 2]);

        // Bob cannot delete Alice's Space (Lexicon error: NotAuthorized).
        assert_eq!(
            delete_space_req(&state, BOB, &space(ALICE, "one")).await,
            Err((StatusCode::FORBIDDEN, "NotAuthorized"))
        );
        assert_eq!(rows(&state, ALICE).await, [4, 2, 2, 2, 2]);

        // Alice deletes Space "one"; Space "two" and Bob's Space stay intact.
        delete_space_req(&state, ALICE, &space(ALICE, "one"))
            .await
            .unwrap();
        assert_eq!(rows(&state, ALICE).await, [2, 1, 1, 1, 1]);
        assert_eq!(rows(&state, BOB).await, [1, 1, 1, 0, 0]);
        assert_usage_matches_rows(&state).await;

        // Capability for deleted Space "one" is gone, while Space "two" still works.
        assert!(credential(&state, ALICE, "one", 11).await.is_err());
        credential(&state, ALICE, "two", 11).await.unwrap();

        // Deleting an already-absent Space is idempotent when signed after the prior deletion.
        let later = signed_at(&state, ALICE, "deleteSpace", now_unix_i64() + 1);
        let body_one = serde_json::to_vec(&json!({ "space": space(ALICE, "one") })).unwrap();
        outcome(delete_space_inner(&state, &later, &body_one).await).unwrap();
        delete_space_req(&state, ALICE, &space(ALICE, "never-existed"))
            .await
            .unwrap();
        assert_usage_matches_rows(&state).await;

        // Deleting Alice's remaining Space brings her usage to zero.
        delete_space_req(&state, ALICE, &space(ALICE, "two"))
            .await
            .unwrap();
        assert_eq!(rows(&state, ALICE).await, [0; 5]);
        assert_eq!(usage(&state, ALICE).await, 0);
        assert_usage_matches_rows(&state).await;
    }

    #[tokio::test]
    async fn interrupted_chunked_deletion_keeps_exact_usage_and_resumes_cleanly() {
        let state = state(NO_LIMITS);
        for name in ["a", "b"] {
            put(&state, ALICE, name, "r0", 100).await.unwrap();
            capability(&state, ALICE, name, 5, true).await.unwrap();
            credential(&state, ALICE, name, 5).await.unwrap();
        }
        seed_records(&state, ALICE, "a", 25).await;
        put(&state, BOB, "b", "r1", 100).await.unwrap();

        let now = now_unix_i64();
        let delete_iat = now - 5;

        // Simulate transaction 1 (tombstone + durable in-progress state) followed by a single
        // partial chunk before a crash.
        state
            .db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                begin_account_deletion(&tx, ALICE, delete_iat)?;
                tx.commit()?;
                Ok(())
            })
            .await
            .unwrap();

        let done = state
            .db
            .write(|conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let done = delete_account_data_chunk(&tx, ALICE, 7)?;
                tx.commit()?;
                Ok(done)
            })
            .await
            .unwrap();
        assert!(!done, "first small chunk should leave remaining rows");

        // Mid-deletion invariants: accounting is exact, bulk guard is clean, and pending state is durable.
        assert_eq!(bulk_delete_owners_count(&state).await, 0);
        assert_eq!(
            state.db.read(pending_account_deletions).await.unwrap(),
            vec![ALICE.to_string()]
        );
        assert_usage_matches_rows(&state).await;
        assert!(usage(&state, ALICE).await > 0);

        // Delayed writes signed at or before delete_iat are rejected with InvalidToken.
        let delayed_headers = signed_at(&state, ALICE, "putRecord", delete_iat);
        assert_eq!(
            outcome(
                put_record_inner(&state, &delayed_headers, put_body(ALICE, "a", "late", 10)).await
            ),
            Err((StatusCode::UNAUTHORIZED, "InvalidToken"))
        );

        // Newer same-owner writes arriving between batches are rejected with Conflict so they can
        // never succeed and then be silently removed by subsequent chunks.
        let in_progress = Err((StatusCode::CONFLICT, "AccountDeletionInProgress"));
        let newer_put = signed_at(&state, ALICE, "putRecord", now);
        assert_eq!(
            outcome(
                put_record_inner(&state, &newer_put, put_body(ALICE, "fresh", "r1", 200)).await
            ),
            in_progress
        );
        let newer_del = signed_at(&state, ALICE, "deleteRecord", now);
        let del_body = serde_json::to_vec(&json!({
            "space": space(ALICE, "a"),
            "repo": ALICE,
            "collection": COLLECTION,
            "rkey": "r0",
        }))
        .unwrap();
        assert_eq!(
            outcome(delete_record_inner(&state, &newer_del, &del_body).await),
            in_progress
        );
        assert_eq!(
            capability(&state, ALICE, "fresh", 15, true).await,
            in_progress
        );
        assert_eq!(capability(&state, ALICE, "a", 5, false).await, in_progress);
        // Unrelated owner remains writable between batches.
        put(&state, BOB, "b", "r2", 100).await.unwrap();

        // Resuming deletion finishes cleanly and clears the pending marker.
        delete_account_data_in_batches(&state.db, ALICE, 7)
            .await
            .unwrap();
        assert_eq!(rows(&state, ALICE).await, [0; 5]);
        assert!(!has_account_usage_row(&state, ALICE).await);
        assert_eq!(bulk_delete_owners_count(&state).await, 0);
        assert!(state
            .db
            .read(pending_account_deletions)
            .await
            .unwrap()
            .is_empty());
        assert_usage_matches_rows(&state).await;

        // Once deletion finishes, a new write signed after delete_iat succeeds, persists, and is
        // immune to any trailing delete_account_data_chunk call.
        let fresh_headers = signed_at(&state, ALICE, "putRecord", now);
        outcome(
            put_record_inner(&state, &fresh_headers, put_body(ALICE, "fresh", "r1", 200)).await,
        )
        .unwrap();
        let fresh_usage = usage(&state, ALICE).await;
        assert!(fresh_usage > 0);
        let trailing_done = state
            .db
            .write(|conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let done = delete_account_data_chunk(&tx, ALICE, 7)?;
                tx.commit()?;
                Ok(done)
            })
            .await
            .unwrap();
        assert!(trailing_done);
        assert_eq!(rows(&state, ALICE).await, [1, 1, 1, 0, 0]);
        assert!(has_account_usage_row(&state, ALICE).await);
        assert_eq!(usage(&state, ALICE).await, fresh_usage);
        assert_usage_matches_rows(&state).await;
    }

    #[tokio::test]
    async fn process_restart_midway_resumes_deletion_and_recovers_quota_while_other_owners_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("restart-mid-delete.sqlite");

        let now = now_unix_i64();
        let delete_iat = now - 5;
        let bob_usage_initial;
        let host_limit;

        {
            let state = state_on(path.clone(), NO_LIMITS);
            for name in ["s1", "s2"] {
                put(&state, ALICE, name, "r0", 512).await.unwrap();
                capability(&state, ALICE, name, 4, true).await.unwrap();
                credential(&state, ALICE, name, 4).await.unwrap();
            }
            seed_records(&state, ALICE, "s1", 40).await;
            put(&state, BOB, "b", "r0", 256).await.unwrap();
            // Record pre-existing per-Space deletion markers for both Alice and Bob.
            let alice_del_space_headers = signed_at(&state, ALICE, "deleteSpace", now - 10);
            let alice_del_space_body =
                serde_json::to_vec(&json!({ "space": space(ALICE, "s-deleted") })).unwrap();
            outcome(
                delete_space_inner(&state, &alice_del_space_headers, &alice_del_space_body).await,
            )
            .unwrap();
            let bob_del_space_headers = signed_at(&state, BOB, "deleteSpace", now - 10);
            let bob_del_space_body =
                serde_json::to_vec(&json!({ "space": space(BOB, "b-deleted") })).unwrap();
            outcome(delete_space_inner(&state, &bob_del_space_headers, &bob_del_space_body).await)
                .unwrap();
            assert_eq!(
                space_deletion_markers(&state).await,
                vec![
                    (space(ALICE, "s-deleted"), now - 10),
                    (space(BOB, "b-deleted"), now - 10),
                ]
            );
            bob_usage_initial = usage(&state, BOB).await;
            let alice_usage_initial = usage(&state, ALICE).await;
            assert!(alice_usage_initial > 10_000);
            // Set a host total limit that has room for Bob + a small write, but NOT for Bob + a
            // large write while Alice's data is still only partially deleted.
            host_limit = (bob_usage_initial + alice_usage_initial) as u64;

            // Begin deletion and complete only one small chunk before simulating process exit.
            state
                .db
                .write(move |conn| {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    begin_account_deletion(&tx, ALICE, delete_iat)?;
                    tx.commit()?;
                    Ok(())
                })
                .await
                .unwrap();
            let done = state
                .db
                .write(|conn| {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let done = delete_account_data_chunk(&tx, ALICE, 5)?;
                    tx.commit()?;
                    Ok(done)
                })
                .await
                .unwrap();
            assert!(!done);
            assert!(usage(&state, ALICE).await > 0);
            assert_usage_matches_rows(&state).await;
            // Drop `state` to simulate process crash/restart midway.
        }

        // Restart process on the same SQLite database with the tight host storage limit.
        let restarted = state_on(
            path.clone(),
            StorageLimits {
                account_bytes: u64::MAX,
                total_bytes: host_limit,
            },
        );

        // Durable in-progress state survived restart: Alice's newer writes (including
        // authorizeSpaceSync) are still blocked, while Bob can still write within remaining room.
        assert_eq!(
            restarted.db.read(pending_account_deletions).await.unwrap(),
            vec![ALICE.to_string()]
        );
        let alice_newer = signed_at(&restarted, ALICE, "putRecord", now);
        assert_eq!(
            outcome(
                put_record_inner(&restarted, &alice_newer, put_body(ALICE, "s1", "new", 64)).await
            ),
            Err((StatusCode::CONFLICT, "AccountDeletionInProgress"))
        );
        let alice_del_space = signed_at(&restarted, ALICE, "deleteSpace", now);
        let alice_del_space_body =
            serde_json::to_vec(&json!({ "space": space(ALICE, "s1") })).unwrap();
        assert_eq!(
            outcome(delete_space_inner(&restarted, &alice_del_space, &alice_del_space_body).await),
            Err((StatusCode::CONFLICT, "AccountDeletionInProgress"))
        );
        let auth_sync_headers = signed_at(&restarted, ALICE, "authorizeSpaceSync", now);
        let auth_sync_body = serde_json::to_vec(&json!({
            "space": space(ALICE, "s2"),
            "credentialKey": encode_p256_did_key(
                P256SecretKey::generate()
                    .public_key()
                    .to_sec1_point(true)
                    .as_bytes(),
            )
            .unwrap(),
        }))
        .unwrap();
        assert_eq!(
            outcome(
                authorize_space_sync_inner(&restarted, &auth_sync_headers, &auth_sync_body).await
            ),
            Err((StatusCode::CONFLICT, "AccountDeletionInProgress"))
        );
        // Capability-based sync also fails (either capability already deleted or deletion in progress).
        assert!(credential(&restarted, ALICE, "s2", 4).await.is_err());
        put(&restarted, BOB, "b", "during-restart", 64)
            .await
            .unwrap();

        // While Alice's partial data still occupies host quota, a large write by Bob hits HostStorageFull.
        let big_payload = (host_limit as usize).saturating_sub(bob_usage_initial as usize + 16_000);
        assert_eq!(
            put(&restarted, BOB, "b", "big", big_payload).await,
            Err((StatusCode::INSUFFICIENT_STORAGE, "HostStorageFull"))
        );

        // Resume pending deletions in bounded chunks while Bob writes concurrently.
        let resumed = resume_pending_account_deletions(&restarted.db, 5)
            .await
            .unwrap();
        assert_eq!(resumed, 1);

        // Alice is fully deleted, pending marker is cleared, no per-Space deletion markers for
        // Alice are retained (Bob's survives), and final quota total is recovered.
        assert_eq!(rows(&restarted, ALICE).await, [0; 5]);
        assert_eq!(usage(&restarted, ALICE).await, 0);
        assert!(!has_account_usage_row(&restarted, ALICE).await);
        assert_eq!(bulk_delete_owners_count(&restarted).await, 0);
        assert_eq!(
            space_deletion_markers(&restarted).await,
            vec![(space(BOB, "b-deleted"), now - 10)]
        );
        assert!(restarted
            .db
            .read(pending_account_deletions)
            .await
            .unwrap()
            .is_empty());
        assert_usage_matches_rows(&restarted).await;

        // With Alice's quota fully recovered, Bob's large write now fits and Alice can write again.
        put(&restarted, BOB, "b", "big", big_payload).await.unwrap();
        let alice_after = signed_at(&restarted, ALICE, "putRecord", now);
        outcome(
            put_record_inner(&restarted, &alice_after, put_body(ALICE, "s1", "after", 64)).await,
        )
        .unwrap();
        assert_eq!(rows(&restarted, ALICE).await, [1, 1, 1, 0, 0]);
        assert_usage_matches_rows(&restarted).await;
    }

    #[tokio::test]
    async fn router_startup_automatically_resumes_interrupted_account_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auto-resume.sqlite");
        let now = now_unix_i64();

        {
            let state = state_on(path.clone(), NO_LIMITS);
            put(&state, ALICE, "a", "r0", 128).await.unwrap();
            seed_records(&state, ALICE, "a", 20).await;
            put(&state, BOB, "b", "r0", 128).await.unwrap();
            state
                .db
                .write(move |conn| {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    begin_account_deletion(&tx, ALICE, now - 5)?;
                    delete_account_data_chunk(&tx, ALICE, 4)?;
                    tx.commit()?;
                    Ok(())
                })
                .await
                .unwrap();
        }

        // Building the router on restart spawns background recovery automatically.
        let restarted = std::sync::Arc::new(state_on(path, NO_LIMITS));
        let _app = crate::router(std::sync::Arc::clone(&restarted));

        for _ in 0..100 {
            if restarted
                .db
                .read(pending_account_deletions)
                .await
                .unwrap()
                .is_empty()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        assert!(restarted
            .db
            .read(pending_account_deletions)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(rows(&restarted, ALICE).await, [0; 5]);
        assert_eq!(usage(&restarted, ALICE).await, 0);
        assert_eq!(rows(&restarted, BOB).await, [1, 1, 1, 0, 0]);
        assert_usage_matches_rows(&restarted).await;
    }

    #[tokio::test]
    async fn chunked_deletion_yields_write_permit_to_interleaved_tenant_writes() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("interleaved.sqlite");
        let state = Arc::new(state_on(path, NO_LIMITS));

        put(&state, ALICE, "a", "r0", 512).await.unwrap();
        capability(&state, ALICE, "a", 3, true).await.unwrap();
        credential(&state, ALICE, "a", 3).await.unwrap();
        seed_records(&state, ALICE, "a", 400).await;

        let now = now_unix_i64();
        state
            .db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                begin_account_deletion(&tx, ALICE, now)?;
                tx.commit()?;
                Ok(())
            })
            .await
            .unwrap();

        let deletion_finished = Arc::new(AtomicBool::new(false));
        let interleaved_bob_writes = Arc::new(AtomicUsize::new(0));

        let del_state = Arc::clone(&state);
        let del_flag = Arc::clone(&deletion_finished);
        let delete_task = tokio::spawn(async move {
            delete_account_data_in_batches(&del_state.db, ALICE, 10)
                .await
                .unwrap();
            del_flag.store(true, Ordering::SeqCst);
        });

        let bob_state = Arc::clone(&state);
        let bob_flag = Arc::clone(&deletion_finished);
        let bob_interleaved = Arc::clone(&interleaved_bob_writes);
        let bob_task = tokio::spawn(async move {
            for i in 0..20 {
                put(&bob_state, BOB, "b", &format!("r{i}"), 64)
                    .await
                    .unwrap();
                if !bob_flag.load(Ordering::SeqCst) {
                    bob_interleaved.fetch_add(1, Ordering::SeqCst);
                }
            }
        });

        let (del_res, bob_res) = tokio::join!(delete_task, bob_task);
        del_res.unwrap();
        bob_res.unwrap();

        assert!(
            interleaved_bob_writes.load(Ordering::SeqCst) > 0,
            "expected at least one Bob write to complete between Alice's deletion chunks"
        );
        assert_eq!(rows(&state, ALICE).await, [0; 5]);
        assert_eq!(rows(&state, BOB).await[0], 20);
        assert_eq!(bulk_delete_owners_count(&state).await, 0);
        assert_usage_matches_rows(&state).await;
    }

    #[tokio::test]
    async fn per_space_deletion_rejects_delayed_writes_while_keeping_quotas_and_surviving_spaces_intact(
    ) {
        let limit = 40_000;
        let state = state(StorageLimits {
            account_bytes: limit,
            total_bytes: u64::MAX,
        });
        let refused = Err((StatusCode::UNAUTHORIZED, "InvalidToken"));
        let now = now_unix_i64();

        // Populate two Spaces for Alice ("doomed" and "surviving") and one for Bob.
        put(&state, ALICE, "doomed", "r1", 5_000).await.unwrap();
        put(&state, ALICE, "surviving", "r1", 5_000).await.unwrap();
        capability(&state, ALICE, "surviving", 7, true)
            .await
            .unwrap();
        credential(&state, ALICE, "surviving", 7).await.unwrap();
        put(&state, BOB, "b1", "r1", 1_000).await.unwrap();

        let surviving_rows_before = rows(&state, ALICE).await;
        let bob_usage_before = usage(&state, BOB).await;

        // Pre-sign writes issued before Space "doomed" is deleted.
        let delayed_put_before = signed_at(&state, ALICE, "putRecord", now - 10);
        let delayed_put_same_iat = signed_at(&state, ALICE, "putRecord", now - 5);
        let delayed_cap_before = signed_at(&state, ALICE, "registerCapability", now - 10);
        let delayed_del_rec_before = signed_at(&state, ALICE, "deleteRecord", now - 10);
        let delayed_del_space_before = signed_at(&state, ALICE, "deleteSpace", now - 10);
        // Also pre-sign a write to the surviving Space at the same earlier timestamp.
        let surviving_put_before = signed_at(&state, ALICE, "putRecord", now - 10);

        // Delete Space "doomed" at iat = now - 5.
        let delete_doomed = signed_at(&state, ALICE, "deleteSpace", now - 5);
        let doomed_body = serde_json::to_vec(&json!({ "space": space(ALICE, "doomed") })).unwrap();
        outcome(delete_space_inner(&state, &delete_doomed, &doomed_body).await).unwrap();
        // Replaying the same deleteSpace JWT is rejected.
        assert_eq!(
            outcome(delete_space_inner(&state, &delete_doomed, &doomed_body).await),
            refused
        );

        let usage_after_delete = usage(&state, ALICE).await;
        assert!(usage_after_delete > 0);
        assert_eq!(rows(&state, ALICE).await, [1, 1, 1, 1, 1]);
        assert_usage_matches_rows(&state).await;

        // Delayed writes to the deleted Space (iat <= deletion_iat) are all rejected and
        // leave rows and account quota completely unchanged.
        let delayed_put_body = put_body(ALICE, "doomed", "late", 500);
        assert_eq!(
            outcome(put_record_inner(&state, &delayed_put_before, delayed_put_body.clone()).await),
            refused
        );
        assert_eq!(
            outcome(put_record_inner(&state, &delayed_put_same_iat, delayed_put_body).await),
            refused
        );
        let cap_body = serde_json::to_vec(&json!({
            "space": space(ALICE, "doomed"),
            "capPubkeyHex": hex::encode(SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes()),
        }))
        .unwrap();
        assert_eq!(
            outcome(register_capability_inner(&state, &delayed_cap_before, &cap_body).await),
            refused
        );
        let del_rec_body = serde_json::to_vec(&json!({
            "space": space(ALICE, "doomed"),
            "repo": ALICE,
            "collection": COLLECTION,
            "rkey": "r1",
        }))
        .unwrap();
        assert_eq!(
            outcome(delete_record_inner(&state, &delayed_del_rec_before, &del_rec_body).await),
            refused
        );
        assert_eq!(
            outcome(delete_space_inner(&state, &delayed_del_space_before, &doomed_body).await),
            refused
        );
        assert_eq!(rows(&state, ALICE).await, [1, 1, 1, 1, 1]);
        assert_eq!(usage(&state, ALICE).await, usage_after_delete);
        assert_usage_matches_rows(&state).await;

        // Surviving Space is unaffected: its capability still works, and even a write signed
        // before "doomed" was deleted still succeeds against "surviving".
        credential(&state, ALICE, "surviving", 7).await.unwrap();
        let surviving_put_body = put_body(ALICE, "surviving", "r2", 5_000);
        outcome(put_record_inner(&state, &surviving_put_before, surviving_put_body).await).unwrap();
        assert_eq!(rows(&state, ALICE).await[0], 2);
        assert_eq!(rows(&state, ALICE).await[1], 1);
        assert_eq!(surviving_rows_before[1], 2);
        assert_eq!(usage(&state, BOB).await, bob_usage_before);
        assert_usage_matches_rows(&state).await;

        // Account quota is still enforced accurately after reclaiming "doomed".
        let remaining = limit - u64::try_from(usage(&state, ALICE).await).unwrap();
        assert_eq!(
            put(
                &state,
                ALICE,
                "surviving",
                "too-big",
                (remaining + 1_000) as usize
            )
            .await,
            Err((StatusCode::BAD_REQUEST, "StorageLimitExceeded"))
        );

        // A fresh write signed AFTER the deletion (iat > deletion_iat) can recreate "doomed".
        let fresh_put = signed_at(&state, ALICE, "putRecord", now);
        let fresh_body = put_body(ALICE, "doomed", "reborn", 100);
        outcome(put_record_inner(&state, &fresh_put, fresh_body).await).unwrap();
        assert_eq!(rows(&state, ALICE).await[0], 3);
        assert_eq!(rows(&state, ALICE).await[1], 2);
        assert_usage_matches_rows(&state).await;

        // Per-Space deletion tombstones are pruned once older JWTs have expired.
        let kept_at = |prune_now: i64| {
            state.db.write(move |conn| {
                let tx = conn.transaction()?;
                let jti = format!("prune-space-del-{prune_now}");
                crate::auth::consume_used_jti_in_tx(
                    &tx,
                    &jti,
                    prune_now + 60,
                    prune_now,
                    true,
                    "InvalidToken",
                    "replayed",
                )?;
                let kept: i64 =
                    tx.query_row("SELECT count(*) FROM space_deletions", [], |r| r.get(0))?;
                tx.commit()?;
                Ok(kept)
            })
        };
        assert_eq!(kept_at(now + 50).await.unwrap(), 1);
        assert_eq!(kept_at(now + 61).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn private_storage_usage_reports_exact_totals_and_per_space_breakdown() {
        let limit = 100_000;
        let state = state(StorageLimits {
            account_bytes: limit,
            total_bytes: u64::MAX,
        });

        let empty = private_usage_report(&state, ALICE).await;
        assert_eq!(empty.stored_bytes, 0);
        assert_eq!(empty.limit_bytes, limit);
        assert_eq!(empty.remaining_bytes, limit);
        assert!(empty.spaces.is_empty());

        put(&state, ALICE, "small", "r1", 100).await.unwrap();
        put(&state, ALICE, "big", "r1", 4_000).await.unwrap();
        put(&state, ALICE, "big", "r2", 3_000).await.unwrap();
        capability(&state, ALICE, "cap-only", 5, true)
            .await
            .unwrap();

        let report = private_usage_report(&state, ALICE).await;
        let expected_total = usage(&state, ALICE).await as u64;
        assert_eq!(report.stored_bytes, expected_total);
        assert_eq!(report.limit_bytes, limit);
        assert_eq!(report.remaining_bytes, limit - expected_total);

        assert_eq!(report.spaces.len(), 3);
        // Ordered by stored_bytes DESC: "big", then "small", then "cap-only".
        assert_eq!(report.spaces[0].space, space(ALICE, "big"));
        assert_eq!(report.spaces[0].record_count, 2);
        assert_eq!(report.spaces[1].space, space(ALICE, "small"));
        assert_eq!(report.spaces[1].record_count, 1);
        assert_eq!(report.spaces[2].space, space(ALICE, "cap-only"));
        assert_eq!(report.spaces[2].record_count, 0);
        let sum_spaces: u64 = report.spaces.iter().map(|s| s.stored_bytes).sum();
        assert_eq!(sum_spaces, expected_total);

        // Account-level deletion still rejects earlier-signed deleteSpace requests.
        let now = now_unix_i64();
        let pre_del_space = signed_at(&state, ALICE, "deleteSpace", now - 10);
        delete_all(&state, ALICE).await.unwrap();
        let del_body = serde_json::to_vec(&json!({ "space": space(ALICE, "big") })).unwrap();
        assert_eq!(
            outcome(delete_space_inner(&state, &pre_del_space, &del_body).await),
            Err((StatusCode::UNAUTHORIZED, "InvalidToken"))
        );
    }

    #[tokio::test]
    async fn v2_to_v3_migration_purges_tombstones_and_reconciles_usage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spaces-v2.sqlite");
        let state = state_on(path.clone(), NO_LIMITS);
        put(&state, ALICE, "a", "live", 1_000).await.unwrap();
        let live_usage = usage(&state, ALICE).await;
        drop(state);

        // Simulate a v2 database containing legacy deleted=1 tombstone rows with charged usage.
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, cid, rev, deleted, updated_at)
             VALUES (?1, ?2, ?3, 'tombstone-1', '{}', NULL, '3l2aaaaaaaaa9', 1, 1000)",
            params![space(ALICE, "a"), ALICE, COLLECTION],
        )
        .unwrap();
        let inflated: i64 = account_usage(&conn, ALICE).unwrap();
        assert!(inflated > live_usage);
        conn.execute_batch(
            "DROP TABLE space_deletions;
             DROP TABLE space_schema_migrations;
             PRAGMA user_version = 2;",
        )
        .unwrap();
        drop(conn);

        // Re-opening runs PR #84's migration, purging tombstones and reconciling usage.
        let state = state_on(path.clone(), NO_LIMITS);
        assert_eq!(usage(&state, ALICE).await, live_usage);
        assert_eq!(rows(&state, ALICE).await[0], 1);
        assert_usage_matches_rows(&state).await;
        drop(state);

        // Simulate a DB already at user_version = 3 from PR #86 (without PR #84's migration):
        // PR #84's migration still runs exactly once and preserves other migration markers.
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO space_records (space_uri, writer_did, collection, rkey, record_json, cid, rev, deleted, updated_at)
             VALUES (?1, ?2, ?3, 'tombstone-from-v3', '{}', NULL, '3l2aaaaaaaaaa', 1, 1000)",
            params![space(ALICE, "a"), ALICE, COLLECTION],
        )
        .unwrap();
        conn.execute_batch(
            "DROP TABLE space_deletions;
             DELETE FROM space_schema_migrations;
             INSERT INTO space_schema_migrations (name) VALUES ('v3_chunked_account_deletion');
             PRAGMA user_version = 3;",
        )
        .unwrap();
        drop(conn);

        let state = state_on(path.clone(), NO_LIMITS);
        assert_eq!(usage(&state, ALICE).await, live_usage);
        assert_eq!(rows(&state, ALICE).await[0], 1);
        assert_usage_matches_rows(&state).await;
        drop(state);

        // Verify both migration markers exist and a higher user_version (e.g. 4) is never downgraded.
        let conn = Connection::open(&path).unwrap();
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
                "v3_chunked_account_deletion".to_string(),
                crate::db::RECLAIM_DELETED_SPACE_STORAGE_MIGRATION.to_string(),
            ]
        );

        // Simulate user_version = 4 without PR #84's migration applied yet.
        conn.execute(
            "DELETE FROM space_schema_migrations WHERE name = ?1",
            params![crate::db::RECLAIM_DELETED_SPACE_STORAGE_MIGRATION],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 4).unwrap();
        drop(conn);

        let state = state_on(path.clone(), NO_LIMITS);
        assert_usage_matches_rows(&state).await;
        drop(state);

        let conn = Connection::open(&path).unwrap();
        let version: i32 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 4, "must not downgrade higher user_version");
        let applied: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM space_schema_migrations WHERE name = ?1)",
                params![crate::db::RECLAIM_DELETED_SPACE_STORAGE_MIGRATION],
                |r| r.get(0),
            )
            .unwrap();
        assert!(applied);
    }

    #[tokio::test]
    async fn dropping_delete_request_after_first_commit_drains_in_process_while_other_tenant_writes(
    ) {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("drop-after-first-commit.sqlite");
        let state = Arc::new(state_on(path, NO_LIMITS));
        let now = now_unix_i64();

        // Populate Alice across all 5 tables plus 12 superseded space_deletions markers (> batch_size 5).
        put(&state, ALICE, "s1", "r0", 256).await.unwrap();
        capability(&state, ALICE, "s1", 3, true).await.unwrap();
        credential(&state, ALICE, "s1", 3).await.unwrap();
        seed_records(&state, ALICE, "s1", 120).await;
        for i in 0..12 {
            let del_space_headers = signed_at(&state, ALICE, "deleteSpace", now - 20);
            let body =
                serde_json::to_vec(&json!({ "space": space(ALICE, &format!("old-{i:02}")) }))
                    .unwrap();
            outcome(delete_space_inner(&state, &del_space_headers, &body).await).unwrap();
        }
        // Bob has data and a per-Space deletion marker that must remain untouched.
        put(&state, BOB, "b0", "r0", 128).await.unwrap();
        let bob_del_space = signed_at(&state, BOB, "deleteSpace", now - 20);
        let bob_del_body =
            serde_json::to_vec(&json!({ "space": space(BOB, "b-deleted") })).unwrap();
        outcome(delete_space_inner(&state, &bob_del_space, &bob_del_body).await).unwrap();

        // Configure small chunk size, pause chunks, and arm a notification right after Transaction 1 commits.
        state.deletion_drainer.set_batch_size(5);
        state.deletion_drainer.pause_chunks();
        let (first_commit_tx, first_commit_rx) = tokio::sync::oneshot::channel();
        state.deletion_drainer.set_on_triggered(first_commit_tx);

        // Start a real deleteAccountData request, then drop/abort it immediately after Transaction 1 commits.
        let req_state = Arc::clone(&state);
        let alice_del_headers = signed_at(&state, ALICE, "deleteAccountData", now - 5);
        let req_handle = tokio::spawn(async move {
            let _ = delete_account_data_inner(&req_state, &alice_del_headers).await;
        });
        first_commit_rx.await.unwrap();
        req_handle.abort();
        let _ = req_handle.await;

        // Transaction 1 committed the durable pending marker, blocked Alice's writes, and deleted
        // at most `batch_size` (5) of Alice's 12 superseded space_deletions markers.
        assert_eq!(
            state.db.read(pending_account_deletions).await.unwrap(),
            vec![ALICE.to_string()]
        );
        let alice_blocked = signed_at(&state, ALICE, "putRecord", now);
        assert_eq!(
            outcome(
                put_record_inner(&state, &alice_blocked, put_body(ALICE, "s1", "blocked", 64))
                    .await
            ),
            Err((StatusCode::CONFLICT, "AccountDeletionInProgress"))
        );
        let markers_after_tx1 = space_deletion_markers(&state).await;
        let alice_markers_after_tx1 = markers_after_tx1
            .iter()
            .filter(|(uri, _)| uri.starts_with(&format!("at:space/{ALICE}/")))
            .count();
        assert_eq!(
            alice_markers_after_tx1, 7,
            "Transaction 1 must bound space_deletions cleanup by the chunk limit (12 - 5 = 7)"
        );

        // Unpause the in-process worker and concurrently run Bob's writes — no restart and no second delete.
        let drain_finished = Arc::new(AtomicBool::new(false));
        let interleaved_bob_writes = Arc::new(AtomicUsize::new(0));
        state.deletion_drainer.resume_chunks();

        let bob_state = Arc::clone(&state);
        let bob_done_flag = Arc::clone(&drain_finished);
        let bob_interleaved = Arc::clone(&interleaved_bob_writes);
        let bob_task = tokio::spawn(async move {
            for i in 0..20 {
                put(&bob_state, BOB, "b0", &format!("concurrent-{i}"), 64)
                    .await
                    .unwrap();
                if !bob_done_flag.load(Ordering::SeqCst) {
                    bob_interleaved.fetch_add(1, Ordering::SeqCst);
                }
            }
        });

        // Wait for the in-process drainer to finish Alice without any restart.
        let mut drained = false;
        for _ in 0..500 {
            if state
                .db
                .read(pending_account_deletions)
                .await
                .unwrap()
                .is_empty()
            {
                drained = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drain_finished.store(true, Ordering::SeqCst);
        bob_task.await.unwrap();

        assert!(
            drained,
            "committed deletion marker must drain in-process after request cancellation"
        );
        assert!(
            interleaved_bob_writes.load(Ordering::SeqCst) > 0,
            "expected Bob's concurrent writes to interleave while Alice's cancelled deletion drained"
        );
        assert_eq!(rows(&state, ALICE).await, [0; 5]);
        assert_eq!(usage(&state, ALICE).await, 0);
        assert!(!has_account_usage_row(&state, ALICE).await);
        assert_eq!(bulk_delete_owners_count(&state).await, 0);
        assert_eq!(
            space_deletion_markers(&state).await,
            vec![(space(BOB, "b-deleted"), now - 20)]
        );
        assert_eq!(rows(&state, BOB).await[0], 21);
        assert_usage_matches_rows(&state).await;

        // Alice is unblocked without restart and can write again with a newer timestamp.
        let alice_after = signed_at(&state, ALICE, "putRecord", now);
        outcome(put_record_inner(&state, &alice_after, put_body(ALICE, "s1", "after", 64)).await)
            .unwrap();
        assert_eq!(rows(&state, ALICE).await, [1, 1, 1, 0, 0]);
        assert_usage_matches_rows(&state).await;
    }

    #[tokio::test]
    async fn drainer_retries_after_unavailable_runtime_and_transient_worker_failure() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("retry-drainer.sqlite");
        let now = now_unix_i64();

        // Part A: Seed a committed pending deletion before restart, then build `router(state)` on
        // a plain OS thread where no Tokio runtime is active.
        {
            let state = state_on(path.clone(), NO_LIMITS);
            put(&state, ALICE, "a", "r0", 128).await.unwrap();
            seed_records(&state, ALICE, "a", 25).await;
            put(&state, BOB, "b", "r0", 128).await.unwrap();
            state
                .db
                .write(move |conn| {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    begin_account_deletion(&tx, ALICE, now - 5)?;
                    tx.commit()?;
                    Ok(())
                })
                .await
                .unwrap();
        }

        let path_for_thread = path.clone();
        let (restarted, app) = std::thread::spawn(move || {
            let state = Arc::new(state_on(path_for_thread, NO_LIMITS));
            let app = crate::router(Arc::clone(&state));
            assert!(
                state.deletion_drainer.needs_spawn(),
                "triggering outside a Tokio runtime must stay armed for retry"
            );
            (state, app)
        })
        .join()
        .unwrap();

        // Serving a request on the router inside a Tokio runtime retries spawning the drainer.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let resp = reqwest::Client::new()
            .get(format!("http://{addr}/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let mut drained = false;
        for _ in 0..200 {
            if restarted
                .db
                .read(pending_account_deletions)
                .await
                .unwrap()
                .is_empty()
            {
                drained = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        server_task.abort();
        let _ = server_task.await;

        assert!(
            drained,
            "pending deletion must drain once a Tokio runtime becomes available"
        );
        assert_eq!(rows(&restarted, ALICE).await, [0; 5]);
        assert_eq!(usage(&restarted, ALICE).await, 0);
        assert_eq!(rows(&restarted, BOB).await, [1, 1, 1, 0, 0]);
        assert_usage_matches_rows(&restarted).await;

        // Part B: Transient worker failures are retried automatically in-process without restart.
        let alice_put = signed_at(&restarted, ALICE, "putRecord", now);
        outcome(put_record_inner(&restarted, &alice_put, put_body(ALICE, "a2", "r0", 128)).await)
            .unwrap();
        seed_records(&restarted, ALICE, "a2", 20).await;

        restarted.deletion_drainer.set_batch_size(5);
        restarted
            .deletion_drainer
            .set_retry_delay(Duration::from_millis(10));
        restarted.deletion_drainer.inject_transient_failures(2);
        let (first_commit_tx, first_commit_rx) = tokio::sync::oneshot::channel();
        restarted.deletion_drainer.set_on_triggered(first_commit_tx);

        let req_state = Arc::clone(&restarted);
        let del_headers = signed_at(&restarted, ALICE, "deleteAccountData", now + 1);
        let req_handle = tokio::spawn(async move {
            let _ = delete_account_data_inner(&req_state, &del_headers).await;
        });
        first_commit_rx.await.unwrap();
        req_handle.abort();
        let _ = req_handle.await;

        let mut recovered = false;
        for _ in 0..200 {
            if restarted
                .db
                .read(pending_account_deletions)
                .await
                .unwrap()
                .is_empty()
            {
                recovered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            recovered,
            "worker must retry after transient failures and finish draining in-process"
        );
        assert_eq!(rows(&restarted, ALICE).await, [0; 5]);
        assert_eq!(usage(&restarted, ALICE).await, 0);
        assert_eq!(rows(&restarted, BOB).await, [1, 1, 1, 0, 0]);
        assert_usage_matches_rows(&restarted).await;

        // Alice can write again after recovery without restart.
        let alice_after = signed_at(&restarted, ALICE, "putRecord", now + 2);
        outcome(
            put_record_inner(&restarted, &alice_after, put_body(ALICE, "a2", "after", 64)).await,
        )
        .unwrap();
        assert_eq!(rows(&restarted, ALICE).await, [1, 1, 1, 0, 0]);
    }

    #[tokio::test]
    async fn space_deletions_cleanup_is_bounded_by_chunk_limit_in_begin_and_chunk() {
        let state = state(NO_LIMITS);
        let now = now_unix_i64();

        state
            .db
            .write(move |conn| {
                for i in 0..12 {
                    conn.execute(
                        "INSERT INTO space_deletions (space_uri, request_iat) VALUES (?1, ?2)",
                        params![space(ALICE, &format!("old-{i:02}")), now - 20],
                    )?;
                }
                conn.execute(
                    "INSERT INTO space_deletions (space_uri, request_iat) VALUES (?1, ?2)",
                    params![space(ALICE, "newer"), now + 50],
                )?;
                conn.execute(
                    "INSERT INTO space_deletions (space_uri, request_iat) VALUES (?1, ?2)",
                    params![space(BOB, "bob-old"), now - 20],
                )?;
                Ok(())
            })
            .await
            .unwrap();

        // begin_account_deletion_with_limit deletes at most `batch_size` (5) superseded markers.
        state
            .db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                begin_account_deletion_with_limit(&tx, ALICE, now - 5, 5)?;
                tx.commit()?;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(space_deletion_markers(&state).await.len(), 9);

        // First chunk deletes 5 more superseded markers and keeps pending active (done == false).
        let done1 = state
            .db
            .write(|conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let done = delete_account_data_chunk(&tx, ALICE, 5)?;
                tx.commit()?;
                Ok(done)
            })
            .await
            .unwrap();
        assert!(!done1);
        assert_eq!(space_deletion_markers(&state).await.len(), 4);
        assert_eq!(
            state.db.read(pending_account_deletions).await.unwrap(),
            vec![ALICE.to_string()]
        );

        // Second chunk deletes the final 2 superseded markers and finishes (done == true).
        let done2 = state
            .db
            .write(|conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let done = delete_account_data_chunk(&tx, ALICE, 5)?;
                tx.commit()?;
                Ok(done)
            })
            .await
            .unwrap();
        assert!(done2);
        assert!(state
            .db
            .read(pending_account_deletions)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            space_deletion_markers(&state).await,
            vec![
                (space(ALICE, "newer"), now + 50),
                (space(BOB, "bob-old"), now - 20),
            ]
        );
    }

    #[test]
    fn drainer_recovers_after_unpolled_runtime_drop_reusing_same_state() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unpolled-runtime-drainer.sqlite");
        let now = now_unix_i64();

        // Populate a real database with Alice + Bob, then pick a tight host quota that Bob can
        // only fit into after Alice's pending deletion is drained.
        let (alice_usage_before, bob_usage_before, host_limit, account_limit) = {
            let setup_rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            setup_rt.block_on(async {
                let state = state_on(path.clone(), NO_LIMITS);
                put(&state, ALICE, "s1", "r0", 512).await.unwrap();
                capability(&state, ALICE, "s1", 3, true).await.unwrap();
                credential(&state, ALICE, "s1", 3).await.unwrap();
                seed_records(&state, ALICE, "s1", 40).await;
                for i in 0..8 {
                    let del_space_headers = signed_at(&state, ALICE, "deleteSpace", now - 20);
                    let body = serde_json::to_vec(
                        &json!({ "space": space(ALICE, &format!("old-{i:02}")) }),
                    )
                    .unwrap();
                    outcome(delete_space_inner(&state, &del_space_headers, &body).await).unwrap();
                }

                put(&state, BOB, "b0", "r0", 128).await.unwrap();
                let bob_del_space = signed_at(&state, BOB, "deleteSpace", now - 20);
                let bob_del_body =
                    serde_json::to_vec(&json!({ "space": space(BOB, "b-deleted") })).unwrap();
                outcome(delete_space_inner(&state, &bob_del_space, &bob_del_body).await).unwrap();

                let alice_usage = usage(&state, ALICE).await;
                let bob_usage = usage(&state, BOB).await;
                assert!(alice_usage > 4_000);

                // Commit Alice's durable pending marker (with chunk limit 5, leaving 3 of 8
                // superseded space_deletions markers and all of Alice's rows still in the DB).
                state
                    .db
                    .write(move |conn| {
                        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                        begin_account_deletion_with_limit(&tx, ALICE, now - 5, 5)?;
                        tx.commit()?;
                        Ok(())
                    })
                    .await
                    .unwrap();

                let host_limit = (alice_usage + bob_usage + 1_024) as u64;
                let account_limit = (alice_usage + 10_000) as u64;
                (alice_usage, bob_usage, host_limit, account_limit)
            })
        };

        // Construct a single SpacesdState that will be reused across an unpolled runtime and its
        // replacement.
        let state = Arc::new(state_on(
            path,
            StorageLimits {
                account_bytes: account_limit,
                total_bytes: host_limit,
            },
        ));
        state.deletion_drainer.set_batch_size(5);

        // Enter a current-thread runtime, trigger the drainer, and drop the runtime without ever
        // polling the spawned worker task.
        {
            let unpolled_rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let enter_guard = unpolled_rt.enter();
            assert!(
                state.deletion_drainer.trigger(),
                "trigger inside entered runtime must spawn the worker"
            );
            drop(enter_guard);
            drop(unpolled_rt);
        }

        // WorkerGuard must have run on unpolled future drop, resetting worker_running and
        // re-arming needs_spawn so the replacement runtime does not stall.
        assert!(
            state.deletion_drainer.needs_spawn(),
            "dropping an unpolled runtime must re-arm needs_spawn via WorkerGuard"
        );

        // Reuse the exact same state on a replacement runtime and verify the marker drains,
        // host/account quota is reclaimed, and superseded markers are removed.
        let replacement_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        replacement_rt.block_on(async {
            // Unpolled worker never ran, so Alice's marker and quota are still present and Bob's
            // larger write is still blocked by the host quota.
            assert_eq!(
                state.db.read(pending_account_deletions).await.unwrap(),
                vec![ALICE.to_string()]
            );
            assert_eq!(usage(&state, ALICE).await, alice_usage_before);
            assert_eq!(
                state.db.read(total_usage).await.unwrap(),
                alice_usage_before + bob_usage_before
            );
            assert_eq!(
                put(&state, BOB, "b0", "needs-freed-quota", 2_048).await,
                Err((StatusCode::INSUFFICIENT_STORAGE, "HostStorageFull"))
            );

            // Re-trigger via the fast-path `trigger_if_needed()` on the replacement runtime.
            assert!(state.deletion_drainer.trigger_if_needed());

            let mut drained = false;
            for _ in 0..300 {
                if state
                    .db
                    .read(pending_account_deletions)
                    .await
                    .unwrap()
                    .is_empty()
                {
                    drained = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                drained,
                "pending deletion marker must drain on replacement runtime after unpolled runtime drop"
            );

            // Marker and row assertions.
            assert!(state
                .db
                .read(pending_account_deletions)
                .await
                .unwrap()
                .is_empty());
            assert_eq!(rows(&state, ALICE).await, [0; 5]);
            assert_eq!(bulk_delete_owners_count(&state).await, 0);
            assert_eq!(
                space_deletion_markers(&state).await,
                vec![(space(BOB, "b-deleted"), now - 20)]
            );
            assert_eq!(rows(&state, BOB).await, [1, 1, 1, 0, 0]);

            // Quota assertions (account usage, private usage report, host total usage, and
            // unblocking Bob's quota-constrained write).
            assert_eq!(usage(&state, ALICE).await, 0);
            assert!(!has_account_usage_row(&state, ALICE).await);
            assert_eq!(usage(&state, BOB).await, bob_usage_before);
            assert_eq!(state.db.read(total_usage).await.unwrap(), bob_usage_before);
            let alice_report = private_usage_report(&state, ALICE).await;
            assert_eq!(alice_report.stored_bytes, 0);
            assert_eq!(alice_report.remaining_bytes, account_limit);
            assert!(alice_report.spaces.is_empty());
            assert_usage_matches_rows(&state).await;

            put(&state, BOB, "b0", "needs-freed-quota", 2_048)
                .await
                .unwrap();
            assert_usage_matches_rows(&state).await;

            // Alice is unblocked and can write again with a newer timestamp.
            let alice_after = signed_at(&state, ALICE, "putRecord", now);
            outcome(
                put_record_inner(&state, &alice_after, put_body(ALICE, "s1", "after", 64)).await,
            )
            .unwrap();
            assert_eq!(rows(&state, ALICE).await, [1, 1, 1, 0, 0]);
            assert_usage_matches_rows(&state).await;
        });
    }
}
