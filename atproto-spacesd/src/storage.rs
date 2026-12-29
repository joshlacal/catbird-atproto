//! Per-account storage accounting, storage limits and whole-account deletion.
//!
//! Every hosted Space belongs to the account named in its URI, and only that account can write to
//! it, so everything an account stores can be charged to one owner. Triggers keep the charge in the
//! same transaction as the row it is for, whichever statement changed that row.

use crate::SpacesdError;
use axum::http::StatusCode;
use rusqlite::{params, Connection, OptionalExtension};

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
/// and both `rev` indexes each hold a copy of), and a flat amount for everything else. A deleted
/// record keeps a row, so it keeps a charge.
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
         ) WITHOUT ROWID;",
    )?;

    let charged_tables = [
        (
            "space_records",
            "writer_did",
            record_charge as fn(&str) -> String,
        ),
        ("space_writers", "writer_did", space_charge),
        ("space_capabilities", "owner_did", capability_charge),
    ];
    for (table, owner, charge) in charged_tables {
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

             CREATE TRIGGER {table}_refund AFTER DELETE ON {table} BEGIN
                 UPDATE space_account_usage SET stored_bytes = stored_bytes - {old}
                     WHERE owner_did = OLD.{owner};
                 UPDATE space_total_usage SET stored_bytes = stored_bytes - {old};
             END;",
            row = charge("r"),
            new = charge("NEW"),
            old = charge("OLD"),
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

/// Delete everything stored for `owner_did`: its Spaces, records, read capabilities and the
/// read credentials minted for them.
///
/// `request_iat` is when the account's own server signed the deletion request. It is kept until
/// every request signed by then has expired, so that a delayed write cannot bring data back.
pub(crate) fn delete_account_data(
    conn: &Connection,
    owner_did: &str,
    request_iat: i64,
) -> Result<(), SpacesdError> {
    // Every Space URI of this account starts with `at:space/{did}/`, and `0` is the character after
    // `/`, so this range holds the account's Spaces and nobody else's.
    let first = format!("at:space/{owner_did}/");
    let end = format!("at:space/{owner_did}0");
    for table in [
        "space_credential_bindings",
        "space_capabilities",
        "space_records",
        "space_inventory_state",
        "space_writers",
    ] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE space_uri >= ?1 AND space_uri < ?2"),
            params![first, end],
        )?;
    }
    conn.execute(
        "DELETE FROM space_account_usage WHERE owner_did = ?1",
        params![owner_did],
    )?;
    conn.execute(
        "INSERT INTO space_account_deletions (owner_did, request_iat) VALUES (?1, ?2)
             ON CONFLICT (owner_did) DO UPDATE
                 SET request_iat = max(request_iat, excluded.request_iat)",
        params![owner_did, request_iat],
    )?;
    Ok(())
}

/// Refuse a request that was signed no later than the account's last deletion.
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::{
        authorize_space_sync_inner, delete_account_data_inner, delete_record_inner,
        put_record_inner, register_capability_inner, revoke_capability_inner,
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

        // A deleted record keeps a row, and so does deleting one that was never stored.
        delete(&state, ALICE, "a", "r1").await.unwrap();
        let tombstone = usage(&state, ALICE).await;
        delete(&state, ALICE, "a", "never").await.unwrap();
        assert!(usage(&state, ALICE).await > tombstone);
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
        assert_eq!(delete(&state, ALICE, "b", "never").await, refused);
        // A refused write leaves nothing behind.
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
    async fn capabilities_and_deletions_of_missing_records_fill_an_account_too() {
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
        let mut deletions = 0;
        while delete(&state, BOB, "b", &format!("never{deletions}"))
            .await
            .is_ok()
        {
            deletions += 1;
            assert!(deletions < 100);
        }
        assert_eq!(delete(&state, BOB, "b", "never").await, refused);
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
            assert_eq!(rows(&state, did).await, [4, 2, 2, 3, 2]);
        }

        delete_all(&state, ALICE).await.unwrap();
        assert_eq!(rows(&state, ALICE).await, [0; 5]);
        for did in [BOB, ALICE_LONGER] {
            assert_eq!(rows(&state, did).await, [4, 2, 2, 3, 2]);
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
}
