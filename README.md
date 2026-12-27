# catbird-atproto

This virtual Cargo workspace contains two Petrel-backed Rust crates, both enforcing `#![forbid(unsafe_code)]` with zero Jacquard dependencies:

| Crate | Path | Purpose |
| --- | --- | --- |
| `atproto-spaces` | [atproto-spaces/](atproto-spaces/README.md) | Native and `wasm32-unknown-unknown` Proposal 0016 ATProto Spaces runtime: `at:space/` URIs, tokens, RFC 9421 HTTP signatures, HPKE P-256 export MACs, BLAKE3 LtHash, STAR archives, `SpaceHost`, sync engine, and CB-45 Ed25519 capability grants (`catbird-space-read-cap+jwt`), built on Petrel Rust (`petrel-core` + `petrel-api`) |
| `atproto-spacesd` | [atproto-spacesd/](atproto-spacesd/README.md) | Standalone, content-blind `#atproto_spaces` sidecar daemon (`axum` + SQLite) hosting personal mailbox Spaces and owner-authority conversation shards for accounts whose PDS does not natively host ATProto Spaces |

Check out `Petrel/` beside `catbird-atproto/` so Cargo resolves the `petrel-core` and `petrel-api` path dependencies used by `atproto-spaces` and `atproto-spacesd`.

## Positioning relative to Petrel Rust

For AT Protocol and Catbird lexicon models (`catbird-mls`, `catbird-mls-web`, `catmos`, `catmos-cli`, `BIRDaemon`, `mls-ds`, and `nest`), use `petrel` (`petrel-atproto`) + `petrel-api` from `Petrel/rust/` for public AT Protocol schemas and `petrel-catbird` from `PetrelCatbird/rust/petrel-catbird/` for Catbird's private overlay.

Use this workspace when you need:
- **`atproto-spaces` / `atproto-spacesd`**: Petrel-backed Spaces cryptography, synchronization, CB-45 capability grants (`catbird-space-read-cap+jwt`), or the standalone `#atproto_spaces` host daemon (extracted during the December 13, 2026 5-plane `mls-ds` decoupling, `CB-44`–`CB-48`). [Rust API reference](https://joshlacal.github.io/catbird-atproto/)

## Build & Test

```bash
cargo test --locked -p atproto-spaces
cargo test --locked -p atproto-spacesd
cargo check --target wasm32-unknown-unknown -p atproto-spaces --no-default-features
Scripts/build-docs-site.sh
```
