# atproto-spacesd

`atproto-spacesd` is a standalone, content-blind Proposal 0016 ATProto Space host daemon and sidecar (`#atproto_spaces`).

Extracted during the December 13, 2026 5-plane `mls-ds` decoupling (`CB-44`–`CB-48`, `#28`), `atproto-spacesd` serves personal mailbox Spaces (`blue.catbird.partridge.mailbox`) and owner-authority conversation shards (`blue.catbird.partridge.conversation`) for accounts whose home PDS does not natively host ATProto Spaces.

## Design Properties

- **Content-blind & protocol-decoupled**: Has zero MLS or Partridge protocol knowledge. Stores and serves opaque Space records keyed by `(space_uri, repo_did, collection, rkey)` in SQLite (`rusqlite` bundled).
- **Memory safety**: Enforces `#![forbid(unsafe_code)]` across both library (`src/lib.rs`) and binary (`src/main.rs`) targets.
- **CB-45 capability authorization**: Authenticates owner writes and administrative calls against the space owner's registered or DID-resolved keys (`OwnerVerifyingKey`: P-256/K-256 Space keys or Ed25519 keys), and authorizes peer sync credentials (`authorizeSpaceSync`) against registered domain-separated Ed25519 read capabilities (`catbird-space-read-cap+jwt` via `atproto_spacesd::capability`).
- **Immediate capability revocation**: Binds issued `atproto-space-credential+jwt` `jti` identifiers to their granting capability public key (`cred_cap_bindings`), so calling `com.atproto.space.revokeCapability` immediately rejects subsequent reads presented under credentials minted from that capability with `401 CredentialRevoked`.
- **Replay protection**: Enforces RFC 9421 HTTP message signature freshness and replay rejection via `InMemorySignatureReplayCache`.

## HTTP & XRPC Surface

`atproto_spacesd::router(state)` mounts the following routes on `axum` `0.8`:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/.well-known/did.json` | Publishes the sidecar's `did:web` document (`#atproto` signing key, `#atproto_kem` P-256 HPKE key, and `#atproto_spaces` service endpoint) |
| `POST` | `/xrpc/com.atproto.space.registerCapability` | Owner-authenticated registration of a CB-45 Ed25519 read-capability public key for a `space_uri` |
| `POST` | `/xrpc/com.atproto.space.revokeCapability` | Owner-authenticated revocation of a registered capability key (immediately invalidating bound Space credentials) |
| `POST` | `/xrpc/com.atproto.space.authorizeSpaceSync` | Exchanges a valid delegation token or CB-45 capability grant + `credentialKey` for a short-lived `atproto-space-credential+jwt` |
| `POST` | `/xrpc/com.atproto.space.putRecord` | Writes or updates a record in a hosted Space |
| `POST` | `/xrpc/com.atproto.space.deleteRecord` | Deletes a record from a hosted Space |
| `GET` | `/xrpc/com.atproto.space.getRecord` | Reads a single Space record (owner-authenticated or `Atproto-Space-Credential` + RFC 9421 signed, with HPKE response MAC when `Accept-Signature` is supplied) |
| `GET` | `/xrpc/com.atproto.space.listRecords` | Paginates records in a Space collection |
| `GET` | `/xrpc/com.atproto.space.listWriters` | Lists writer repositories and revisions in a Space |
| `GET` | `/xrpc/com.atproto.space.getSpace` | Returns Space metadata for the Space authority |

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
