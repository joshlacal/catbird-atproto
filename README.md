# catbird-atproto

Shared generated AT Protocol Lexicon type surface (`716` generated Rust modules) for every Rust crate in the Catbird stack (`catbird-mls`, `catbird-mls-web`, `labyrinth`, `mls-ds`, `nest`, `catmos`, `catmos-cli`, and `BIRDaemon`).

## Namespaces & Features

- **Upstream Bluesky & AT Protocol:** Core `app_bsky` and `com_atproto` lexicons, with AT Protocol Spaces (`space`, `memberspace`, `managedspace`, `personalspace`) gated behind the `namespace-atproto-space` Cargo feature.
- **Clean-slate MLS chat:** `blue_catbird::chat` v2 messaging, `I13` receipts, device records, and encrypted group invite-link & join-request types.
- **Labyrinth history archive:** `blue_catbird::labyrinth` mailbox, epoch, recovery, and Space archive record definitions.

Regenerate exclusively via `Scripts/regenerate.py` (see [AGENTS.md](AGENTS.md) and [CODEGEN_PROVENANCE.md](CODEGEN_PROVENANCE.md)). Never hand-edit `src/generated/`.

## Documentation

Rust API documentation: <https://joshlacal.github.io/catbird-atproto/> (rustdoc, rebuilt from `main`; start at `catbird_atproto`).
