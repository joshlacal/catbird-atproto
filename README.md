# catbird-atproto

This Cargo workspace contains two libraries. The root `catbird-atproto` crate exposes Jacquard-generated AT Protocol types for compatibility and contract tests. The `atproto-spaces` crate provides Spaces cryptography, tokens, synchronization and host support. Its protocol types come from Petrel. Check out `Petrel/` beside this repository so Cargo can resolve that workspace member’s path dependencies. [Workspace manifest](Cargo.toml) · [Spaces manifest](atproto-spaces/Cargo.toml)

## Choose the types your code uses

For Petrel-based applications, use `petrel-api` for public schemas and `petrel-catbird` for Catbird’s overlay. For a Jacquard consumer, use the modules exported by `catbird_atproto`. The defaults enable `namespace-bluecatbird` (`app_bsky` and `blue_catbird`) and `namespace-atproto-space` for the four permissioned-data namespaces. Enable `namespace-site-standard` for `site_standard`, or `streaming` for Jacquard WebSockets and DAG-CBOR support. [Crate exports](src/lib.rs) · [Rust API reference](https://joshlacal.github.io/catbird-atproto/)

## Check a schema change

With the sibling repositories in the Catbird workspace, run `./scripts/regenerate-atproto-types.sh check` from the **workspace root**. It builds the generator from `mls-ds`, stages output from the Petrel and PetrelCatbird schemas and compares it with `src/generated/`. For an intentional update, checkpoint this repository first and use the wrapper’s `generate` action. [Reproduction instructions and pinned inputs](CODEGEN_PROVENANCE.md)
