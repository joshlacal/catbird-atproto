# atproto-spacesd

`atproto-spacesd` is a standalone, content-blind Proposal 0016 ATProto Space host daemon and sidecar (`#atproto_spaces`).

Extracted during the December 13, 2026 5-plane `mls-ds` decoupling (`CB-44`–`CB-48`, `#28`), `atproto-spacesd` serves personal mailbox Spaces (`blue.catbird.partridge.mailbox`) and owner-authority conversation shards (`blue.catbird.partridge.conversation`) for accounts whose home PDS does not natively host ATProto Spaces.

## Design Properties

- **Content-blind & protocol-decoupled**: Has zero MLS or Partridge protocol knowledge. Stores and serves opaque Space records keyed by `(space_uri, repo_did, collection, rkey)` in SQLite (`rusqlite` bundled).
- **Memory safety**: Enforces `#![forbid(unsafe_code)]` across both library (`src/lib.rs`) and binary (`src/main.rs`) targets.
- **CB-45 capability authorization**: Authenticates owner writes and administrative calls against the space owner's registered or DID-resolved keys (`OwnerVerifyingKey`: P-256/K-256 Space keys or Ed25519 keys), and authorizes peer sync credentials (`authorizeSpaceSync`) against registered domain-separated Ed25519 read capabilities (`catbird-space-read-cap+jwt` via `atproto_spacesd::capability`).
- **Immediate capability revocation**: Binds issued `atproto-space-credential+jwt` `jti` identifiers to their granting capability public key (`cred_cap_bindings`), so calling `com.atproto.space.revokeCapability` immediately rejects subsequent reads presented under credentials minted from that capability with `401 CredentialRevoked`.
- **Storage limits**: Charges everything an account stores to that account and refuses writes past a limit per account and a limit for the whole host. See [Storage limits and account deletion](#storage-limits-and-account-deletion).
- **Replay protection**: Enforces RFC 9421 HTTP message signature freshness and replay rejection via `InMemorySignatureReplayCache`.

## HTTP & XRPC Surface

`atproto_spacesd::router(state)` mounts the following routes on `axum` `0.8`:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/.well-known/did.json` | Publishes the sidecar's `did:web` document (`#atproto` signing key, `#atproto_kem` P-256 HPKE key, and `#atproto_spaces` service endpoint) |
| `GET` | `/health` | `200 {"status":"ok"}` when the database can be read, otherwise `503 {"status":"unavailable"}` |
| `POST` | `/xrpc/com.atproto.space.registerCapability` | Owner-authenticated registration of a CB-45 Ed25519 read-capability public key for a `space_uri` |
| `POST` | `/xrpc/com.atproto.space.revokeCapability` | Owner-authenticated revocation of a registered capability key (immediately invalidating bound Space credentials) |
| `POST` | `/xrpc/com.atproto.space.authorizeSpaceSync` | Exchanges a valid delegation token or CB-45 capability grant + `credentialKey` for a short-lived `atproto-space-credential+jwt` |
| `POST` | `/xrpc/com.atproto.space.putRecord` | Writes or updates a record in a hosted Space |
| `POST` | `/xrpc/com.atproto.space.deleteRecord` | Deletes a record from a hosted Space |
| `POST` | `/xrpc/com.atproto.space.deleteAccountData` | Deletes everything the signing account stores here |
| `GET` | `/xrpc/com.atproto.space.getRecord` | Reads a single Space record (owner-authenticated or `Atproto-Space-Credential` + RFC 9421 signed, with HPKE response MAC when `Accept-Signature` is supplied) |
| `GET` | `/xrpc/com.atproto.space.listRecords` | Paginates records in a Space collection |
| `GET` | `/xrpc/com.atproto.space.listWriters` | Lists writer repositories and revisions in a Space |
| `GET` | `/xrpc/com.atproto.space.getSpace` | Returns Space metadata for the Space authority |

## Running It

[`deploy/`](deploy/README.md) has the systemd unit and the steps to install, back up, restore, run the offline `preflight-revisions` check before upgrading, and update the service.

| Setting | Default | Meaning |
| --- | --- | --- |
| `SPACESD_BIND` | `127.0.0.1:4100` | Address and port to listen on |
| `SPACESD_DB_PATH` | in memory | SQLite database file |
| `SPACESD_SERVICE_DID` | none | The service's `did:web` or `did:plc` |
| `SPACESD_SIGNING_KEY_FILE` | temporary key | P-256 key that signs credentials (`#atproto`) |
| `SPACESD_KEM_KEY_FILE` | temporary key | P-256 key for response encryption (`#atproto_kem`) |
| `SPACESD_ENDPOINT` | from the DID | Address to publish in the DID document |
| `SPACESD_ACCOUNT_STORAGE_LIMIT_BYTES` | `1073741824` (1 GiB) | What one account may store |
| `SPACESD_TOTAL_STORAGE_LIMIT_BYTES` | `21474836480` (20 GiB) | What all accounts may store together |
| `SPACESD_ALLOW_HTTP_DID_WEB` | off | `1` or `true` also resolves `did:web` over plain HTTP, for tests |

A key file holds 32 raw bytes or 64 hex characters, and only its owner may read it. Set both key files or neither.

With a public DID, the service refuses to start without both key files and a database file. Otherwise a restart would give it a new identity and lose the records it hosts. With no DID or a local one, it can run on temporary keys and an in-memory database.

Run one instance only: used request signatures are remembered in memory. The service finishes open requests and exits cleanly on `SIGTERM` and Ctrl-C.

## Storage limits and account deletion

An account is charged for the disk space its data takes: the JSON of each record, plus an allowance for the record's key, its Space and its read capabilities. A deleted record and a revoked capability keep a small row, so they keep a small charge.

| A write that | Is refused with |
| --- | --- |
| takes the account past its limit | `400 StorageLimitExceeded` |
| takes all accounts together past the host's limit | `507 HostStorageFull` |

A write that needs no more room than before always goes through, so a full account can still delete records or replace them with smaller ones.

`com.atproto.space.deleteAccountData` takes no body. The account signs it like any other owner request, with a token issued for that method. In one transaction it deletes the account's Spaces, records, read capabilities and credentials, and it frees the account's whole charge, including what deleted records left. It answers `200 {}`, also when nothing was stored, so a caller that lost the answer can ask again. Requests the account signed in the same second or earlier are refused from then on, so a delayed write cannot bring data back. The account can store data again with a newer request.

## Embedding in Tests

Integration suites can spin up an in-process ephemeral server backed by SQLite in memory or a temporary file via `SpacesdServer::start_ephemeral`:

```rust
use atproto_spacesd::{SpacesdDb, SpacesdServer};

let server = SpacesdServer::start_ephemeral("", SpacesdDb::Memory).await?;
let base_url = server.base_url();
let service_did = server.service_did();
// ... run Space client / Partridge archive tests against `base_url` ...
server.shutdown().await;
```

## Build, Run & Test

Check out `Petrel/` beside `catbird-atproto/` so Cargo resolves `petrel-core` and `petrel-api`:

```bash
# Run unit and integration tests
cargo test --locked -p atproto-spacesd

# Build or run the standalone sidecar binary
cargo build --release -p atproto-spacesd
```
