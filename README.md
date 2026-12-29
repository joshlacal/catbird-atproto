# catbird-atproto

This Cargo workspace contains three Rust crates, all enforcing `#![forbid(unsafe_code)]`:

| Crate | Path | Purpose |
| --- | --- | --- |
| `catbird-atproto` | [Cargo.toml](Cargo.toml) | Jacquard 0.13-generated AT Protocol and Catbird overlay types (`src/generated/`) plus hand-written `catbird::` shims for compatibility and wire-contract tests |
| `atproto-spaces` | [atproto-spaces/](atproto-spaces/README.md) | Native and `wasm32-unknown-unknown` Proposal 0016 ATProto Spaces runtime: `at:space/` URIs, tokens, RFC 9421 HTTP signatures, HPKE P-256 export MACs, BLAKE3 LtHash, STAR archives, `SpaceHost`, sync engine, and CB-45 Ed25519 capability grants (`catbird-space-read-cap+jwt`), built on Petrel Rust (`petrel-core` + `petrel-api`) |
| `atproto-spacesd` | [atproto-spacesd/](atproto-spacesd/README.md) | Standalone, content-blind `#atproto_spaces` sidecar daemon (`axum` + SQLite) hosting personal mailbox Spaces and owner-authority conversation shards for accounts whose PDS does not natively host ATProto Spaces |

Check out `Petrel/` beside `catbird-atproto/` so Cargo resolves the `petrel-core` and `petrel-api` path dependencies used by `atproto-spaces` and `atproto-spacesd`.

## Positioning relative to Petrel Rust

For active Petrel-based Rust targets (`catbird-mls`, `catbird-mls-web`, `catmos`, `catmos-cli`, `BIRDaemon`, `mls-ds`, and `nest`), use `petrel` (`petrel-atproto`) + `petrel-api` from `Petrel/rust/` for public AT Protocol schemas and `petrel-catbird` from `PetrelCatbird/rust/petrel-catbird/` for Catbird's private overlay.

Use this workspace when you need:
- **`atproto-spaces` / `atproto-spacesd`**: Petrel-backed Spaces cryptography, synchronization, CB-45 capability grants (`catbird-space-read-cap+jwt`), or the standalone `#atproto_spaces` host daemon (extracted during the December 13, 2026 5-plane `mls-ds` decoupling, `CB-44`–`CB-48`). Neither crate depends on Jacquard or root `catbird-atproto`.
- **`catbird-atproto` (root crate)**: Jacquard 0.13 compatibility models and contract tests. Default features enable `namespace-bluecatbird` (`app_bsky` and `blue_catbird`, including `blue.catbird.chat.*`, `blue.catbird.mlsDS.*`, `blue.catbird.partridge.*`, and `blue.catbird.circle.*`) and `namespace-atproto-space` (`com.atproto.{space,memberspace,managedspace,personalspace}`). Enable `namespace-site-standard` for `site_standard`, or `streaming` for Jacquard WebSockets and DAG-CBOR support. [Crate exports](src/lib.rs) · [Rust API reference](https://joshlacal.github.io/catbird-atproto/)

## Current schema surface

The generated tree reflects the December 14–15, 2026 Catbird overlay updates:
- **Partridge cutover (`#29`)**: `blue.catbird.partridge.*` replaces the retired `blue.catbird.labyrinth.*` schemas across `src/generated/blue_catbird/partridge.rs` and `atproto_spaces::SpaceUri` (`blue.catbird.partridge.mailbox` and `blue.catbird.partridge.conversation`).
- **Sequencer reset continuity (`#30`, P2-5a)**: optional `newSequencerDid` and `newSequencerTerm` fields on chat reset lexicons.
- **Workstream D (`#31`, D-1)**: Partridge epoch compaction cut fields and `ownerMessage` widened to version 6.

## Check or regenerate schema types

With `Petrel/`, `PetrelCatbird/`, and `mls-ds/` checked out beside this repository in the Catbird workspace, run `./scripts/regenerate-atproto-types.sh check` from the **workspace root** (or `python3 Scripts/regenerate.py check --generator ../mls-ds/target/debug/gen-lexicons` from this repo). It builds `gen-lexicons` (`mls-codegen`), stages output from `Petrel/generator/lexicons` and `PetrelCatbird/lexicons`, applies the `namespace-atproto-space` feature gate and `rustfmt --edition 2021`, and compares the result against `src/generated/`. For an intentional update, checkpoint this repository with `jj new` first and run the `generate` action. [Reproduction instructions and pinned inputs](CODEGEN_PROVENANCE.md)

## Pre-commit Hooks

Install [`lefthook`](https://github.com/evilmartians/lefthook) and enable the repository hooks (`lefthook.yml`) to run merge-conflict, `cargo fmt --all -- --check`, and `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` checks on staged Rust changes:

```bash
brew install lefthook
# or: go install github.com/evilmartians/lefthook@latest

lefthook install
```

## Coordinated root-crate retirement path

`atproto-spaces` and `atproto-spacesd` are already Petrel-only crates with zero dependency on Jacquard or root `catbird-atproto` (enforced via `cargo tree` in `.github/workflows/mls-contracts.yml`). The root `catbird-atproto` crate, `Scripts/regenerate.py`, and `tests/*.rs` remain preserved until all of the following prerequisites are complete:

1. **Replacement contract coverage**: Port the chat (`blue.catbird.*`), Space (`com.atproto.{space,memberspace,managedspace,personalspace}`), and `site.standard.*` surface checks currently in `tests/*.rs` to Petrel-backed test suites (`PetrelCatbird/rust/petrel-catbird`, `Petrel/rust/petrel-api`, and/or `atproto-spaces`).
2. **Workspace caller migration**: Retire or repoint the Catbird workspace's `scripts/regenerate-atproto-types.sh` entry point and the `PetrelCatbird/rust/parity` harness so nothing invokes `Scripts/regenerate.py` or depends on root `catbird-atproto`.
3. **Final Jacquard tag**: Publish a final Git tag on the last Jacquard `main` revision before converting `Cargo.toml` to a Petrel-only virtual workspace and pruning Jacquard-only advisory ignores from `deny.toml` and `osv-scanner.toml`.
