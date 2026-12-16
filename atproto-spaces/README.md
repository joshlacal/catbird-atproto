# atproto-spaces

`atproto-spaces` provides native and `wasm32-unknown-unknown` Proposal 0016 ATProto Spaces cryptography, tokens, synchronization, and host support, built on Petrel Rust (`petrel-core` and `petrel-api` with `com_atproto`).

- **Safety**: Enforces `#![forbid(unsafe_code)]`.
- **Dependencies**: Uses `../../Petrel/rust/petrel-core` and `../../Petrel/rust/petrel-api` — zero dependency on Jacquard or the root `catbird-atproto` crate (enforced in CI).
- **Portability**: Compiles on native targets and `wasm32-unknown-unknown` (`--no-default-features` omits the `send` bound marker when needed).

## Capabilities & Modules

| Module | Responsibility |
| --- | --- |
| `SpaceUri` / `SpaceBlobLocator` (`lib.rs`) | Strict `at:space/{authority}/{space_type}/{skey}` parsing, record URI construction, pipe-delimited `{spaceURI}\|{repoDID}\|{cid}` blob locators, and Partridge space constants (`blue.catbird.partridge.mailbox`, `blue.catbird.partridge.conversation`) |
| `capability` | CB-45 domain-separated Ed25519 read-capability key derivation and `catbird-space-read-cap+jwt` minting/verification (`derive_space_read_capability_keypair`, `mint_space_read_cap_jwt`, `verify_space_read_cap_jwt`) |
| `tokens` & `credential_cache` | Space delegation tokens, `atproto-space-credential+jwt` issuance/validation (`ES256` / `ES256K`), and bounded TTL credential caching |
| `http_signature` & `signature_replay` | RFC 9421 HTTP message signatures (`atproto-space-credential`) and replay cache enforcement |
| `kem` & `mac` | RFC 9180 P-256 / HKDF-SHA256 export-only HPKE (`atproto-mac`) and `Atproto-Space-Commit` / `Atproto-Space-Record` response MACs |
| `lthash` & `star` | BLAKE3 set-digest (`LtHash`) and `application/vnd.dasl.star` archive encoding/verification |
| `did_resolver`, `host`, `sync_engine` | `#atproto` / `#atproto_kem` / `#atproto_spaces` DID resolution, `SpaceHost` record/repo serving, and incremental `SpaceSyncEngine` |

## Build & Test

Ensure `Petrel/` is checked out beside `catbird-atproto/`:

```bash
cargo test --locked -p atproto-spaces
cargo check --target wasm32-unknown-unknown -p atproto-spaces --no-default-features
```
