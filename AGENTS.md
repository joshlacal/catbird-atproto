# AGENTS.md

Agent instructions for this repository (`CLAUDE.md` imports this file).

## Overview

This virtual Cargo workspace (`Cargo.toml`) contains two Petrel-backed Rust crates, both enforcing `#![forbid(unsafe_code)]` with zero Jacquard dependencies:

1. **`atproto-spaces`** (`atproto-spaces/`): Native and `wasm32-unknown-unknown` Proposal 0016 ATProto Spaces cryptography, `at:space/` URIs (`SpaceUri`, `SpaceBlobLocator`), tokens, RFC 9421 HTTP signatures, HPKE P-256 export MACs, BLAKE3 LtHash, STAR archives, `SpaceHost`, `SpaceSyncEngine`, and CB-45 Ed25519 capability grants (`catbird-space-read-cap+jwt`). Uses Petrel Rust (`petrel-core` + `petrel-api`).
2. **`atproto-spacesd`** (`atproto-spacesd/`): Standalone, content-blind `#atproto_spaces` sidecar daemon (`axum` 0.8 + `tokio` + bundled `rusqlite`) extracted in `#28` during the December 13, 2026 5-plane `mls-ds` decoupling (`CB-44`–`CB-48`) for accounts whose home PDS does not natively host ATProto Spaces. Uses `atproto-spaces` and `petrel-core` with zero MLS or Partridge protocol knowledge.

- Check out `Petrel/` beside this repository so Cargo resolves `../../Petrel/rust/{petrel-core,petrel-api}` for `atproto-spaces` and `atproto-spacesd`.

## Build & Test

```bash
cd catbird-atproto
cargo build --workspace
cargo check --workspace
cargo test --locked -p atproto-spaces
cargo test --locked -p atproto-spacesd

# wasm32 check for atproto-spaces
cargo check --target wasm32-unknown-unknown -p atproto-spaces --no-default-features

# Rustdoc site (outputs _site/atproto_spaces/index.html)
Scripts/build-docs-site.sh

# Lint/format (all crates forbid unsafe_code)
cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features
```

## Source Map

```
catbird-atproto/
  Cargo.toml              Virtual workspace manifest (`atproto-spaces`, `atproto-spacesd`)
  atproto-spaces/         Petrel-backed Proposal 0016 Spaces library (#![forbid(unsafe_code)])
  atproto-spacesd/        Standalone #atproto_spaces sidecar daemon (#![forbid(unsafe_code)])
  Scripts/
    build-docs-site.sh    Builds rustdoc for the workspace and redirects index.html to atproto_spaces/
```

## Positioning & Consumers

- **Petrel-first Rust stack**: Catbird's Rust crates (`catbird-mls`, `catbird-mls-web`, `catmos`, `catmos-cli`, `BIRDaemon`, `mls-ds`, `nest`) use `Petrel` Rust (`petrel-atproto`, `petrel-core`, `petrel-api`, `petrel-spaces`) + `PetrelCatbird` (`petrel-catbird`) for AT Protocol and Catbird lexicon models.
- **`atproto-spaces` & `atproto-spacesd`**: Provide the Petrel-backed Spaces runtime, CB-45 `catbird-space-read-cap+jwt` capability grants, and standalone `#atproto_spaces` sidecar host without pulling in Jacquard (enforced by the `cargo tree` check in `.github/workflows/mls-contracts.yml`).
- The legacy root `catbird-atproto` Jacquard 0.13 crate was retired; downstream consumers needing AT Protocol or Catbird lexicon types should use `petrel-api` and `petrel-catbird`.

## Gotchas

- **`#![forbid(unsafe_code)]` is workspace-wide.** `atproto-spaces/src/lib.rs` and `atproto-spacesd/src/{lib,main}.rs` both forbid `unsafe`. Do not introduce `unsafe` blocks or FFI wrappers here.
- **Keep path layout stable.** Downstream workspaces (`catbird-mls`, `labyrinth`) depend on `atproto-spaces/` and `atproto-spacesd/` via relative path dependencies.
- **VCS convention:** Never run mutating `git` commands in colocated `jj` checkouts (`jj` is the sole VCS writer in developer workspaces).

## Coding Style

- `cargo fmt --all --check` and `cargo clippy --workspace --all-targets --all-features` clean before committing.
- Commit prefix: `atproto-spaces:` or `atproto-spacesd:` depending on the crate touched (or `catbird-atproto:` for workspace/CI changes).
